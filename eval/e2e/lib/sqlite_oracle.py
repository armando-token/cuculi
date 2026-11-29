#!/usr/bin/env python3
"""
Independent SQLite & canary leak oracle for Antropic_Apps E2E suite.
Zero external Python dependencies (Python 3.9+ stdlib only).

Subcommands:
  verify-pragmas   Check DB WAL header, integrity_check, FK check, and optional SUT runtime pragmas
  verify-schema    Check required tables & columns for app.sqlite or registry.sqlite
  verify-totals    Independently compute integer minor-unit sums grouped by currency
  verify-backup    Verify live + backup integrity_check, foreign_key_check, watermarks, totals & notes
  canary-scan      Scan files/dirs/SQLite/JSONL/.deskpkg ZIPs for leaked canary strings
  self-test        Run end-to-end oracle self-test on temporary Appendix A database
"""

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import urllib.parse
import zipfile
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


APP_SCHEMA_REQUIRED: Dict[str, List[str]] = {
    "schema_meta": [
        "key",
        "value",
    ],
    "records": [
        "id",
        "external_id",
        "batch_id",
        "sort_order",
        "source_fields_json",
        "category",
        "amount_minor",
        "currency",
        "review_status",
        "reviewer_note",
        "revision",
        "updated_at",
    ],
    "import_batches": [
        "batch_id",
        "input_hash",
        "mapping_hash",
        "row_count",
        "created_at",
    ],
    "mutations": [
        "seq",
        "operation_id",
        "input_hash",
        "record_id",
        "revision",
        "kind",
        "committed_at",
        "delta_json",
    ],
    "view_prefs": [
        "key",
        "value_json",
        "updated_at",
    ],
}

REGISTRY_TABLES_REQUIRED: List[str] = [
    "installs",
    "publisher_pins",
    "publisher_rotations",
    "blocked_digests",
    "pinned_digests",
    "grant_ledger",
    "grant_epochs",
    "tx_journal",
    "budget_ledger",
    "local_only_policy",
    "privacy_receipts",
    "window_sessions",
    "backup_receipts",
    "validation_receipts",
    "session_leases",
    "repair_jobs",
    "studio_operations",
    "behavioral_verdicts",
    "generation_jobs",
    "in_app_ai_config",
]

REGISTRY_COLUMNS_REQUIRED: Dict[str, List[str]] = {
    "installs": ["install_id", "app_id", "display_name", "publisher_key_id", "active_digest", "launcher_path"],
    "privacy_receipts": ["receipt_id", "grant_epoch", "payload_text"],
}


class _ReadOnlySnapshotConnection:
    """Wrapper ensuring disposable WAL+DB snapshot temp dir is cleaned up on close()."""

    def __init__(self, con: sqlite3.Connection, tmp_dir: tempfile.TemporaryDirectory, mode: str) -> None:
        self._con = con
        self._tmp_dir = tmp_dir
        self.observer_open_mode = mode

    def execute(self, *args: Any, **kwargs: Any) -> sqlite3.Cursor:
        return self._con.execute(*args, **kwargs)

    def cursor(self) -> sqlite3.Cursor:
        return self._con.cursor()

    def close(self) -> None:
        try:
            self._con.close()
        finally:
            self._tmp_dir.cleanup()

    def __enter__(self) -> "_ReadOnlySnapshotConnection":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()


def _connect(db_path: str) -> Any:
    abs_path = os.path.abspath(db_path)
    if not os.path.exists(abs_path):
        raise FileNotFoundError(f"Database file does not exist: {db_path}")
    # Strict read-only WAL-aware URI (never immutable=1, never RW on source DB)
    uri = f"file:{urllib.parse.quote(abs_path)}?mode=ro"
    con = sqlite3.connect(uri, uri=True, timeout=5.0)
    try:
        con.execute("PRAGMA query_only = ON;")
        con.execute("PRAGMA busy_timeout = 5000;")
        con.execute("PRAGMA journal_mode;").fetchone()
        return con
    except sqlite3.OperationalError as exc:
        con.close()
        if "unable to open database file" not in str(exc).lower():
            raise
        # SQLite refuses ?mode=ro on a WAL-mode DB when no writer holds -shm on disk.
        # Copy main DB + any -wal/-shm sidecars to a disposable dir (never mutating source, never immutable=1).
        tmp_dir = tempfile.TemporaryDirectory(prefix="ro_wal_snap_")
        try:
            snap_db = os.path.join(tmp_dir.name, os.path.basename(abs_path))
            shutil.copy2(abs_path, snap_db)
            for suffix in ("-wal", "-shm"):
                side = abs_path + suffix
                if os.path.exists(side):
                    shutil.copy2(side, snap_db + suffix)
            snap_con = sqlite3.connect(snap_db, timeout=5.0)
            snap_con.execute("PRAGMA query_only = ON;")
            snap_con.execute("PRAGMA busy_timeout = 5000;")
            return _ReadOnlySnapshotConnection(snap_con, tmp_dir, "ro-wal-snapshot")
        except Exception:
            tmp_dir.cleanup()
            raise


def _compute_totals(
    con: sqlite3.Connection,
    category: Optional[str] = None,
    filter_field: Optional[str] = None,
    filter_value: Optional[str] = None,
) -> Tuple[int, Dict[str, int]]:
    cur = con.cursor()
    effective_field = filter_field
    effective_value = filter_value
    if effective_field is None and category is not None:
        effective_field = "category"
        effective_value = category

    if effective_field is not None:
        if effective_value is None:
            raise ValueError("--filter-value is required when --filter-field is specified")
        if effective_field == "category":
            rows = cur.execute(
                "SELECT amount_minor, currency FROM records WHERE category = ?",
                (effective_value,),
            ).fetchall()
        elif effective_field == "status":
            rows = cur.execute(
                "SELECT amount_minor, currency FROM records WHERE review_status = ?",
                (effective_value,),
            ).fetchall()
        else:
            raise ValueError(f"Unsupported filter_field: {effective_field!r} (expected 'category' or 'status')")
    else:
        rows = cur.execute("SELECT amount_minor, currency FROM records").fetchall()

    sums: Dict[str, int] = defaultdict(int)
    for amt_raw, currency in rows:
        try:
            amt = int(str(amt_raw).strip())
        except ValueError as exc:
            raise AssertionError(f"Non-integer amount_minor found in records: {amt_raw!r}") from exc
        cur_code = str(currency or "USD")
        sums[cur_code] += amt
    return len(rows), dict(sums)


def _check_integrity_and_fk(con: sqlite3.Connection) -> Tuple[str, List[Tuple]]:
    ic = con.execute("PRAGMA integrity_check").fetchall()
    ic_val = ic[0][0] if ic else ""
    fk = con.execute("PRAGMA foreign_key_check").fetchall()
    return str(ic_val), fk


def cmd_verify_pragmas(args: argparse.Namespace) -> int:
    con = _connect(args.db)
    try:
        jm = str(con.execute("PRAGMA journal_mode").fetchone()[0]).lower()
        ic_val, fk = _check_integrity_and_fk(con)
        compile_opts = [r[0] for r in con.execute("PRAGMA compile_options").fetchall()]

        errors = []
        if jm != "wal":
            errors.append(f"Expected journal_mode == 'wal', got {jm!r}")
        if ic_val != "ok":
            errors.append(f"PRAGMA integrity_check failed: {ic_val!r}")
        if fk:
            errors.append(f"PRAGMA foreign_key_check violations: {fk!r}")

        sut_checked = False
        sut_pragmas = None
        if args.sut_pragmas:
            raw = args.sut_pragmas
            if os.path.isfile(raw):
                with open(raw, "r", encoding="utf-8") as f:
                    sut_pragmas = json.load(f)
            else:
                sut_pragmas = json.loads(raw)
            sut_checked = True

            s_jm = str(sut_pragmas.get("journal_mode", "")).lower()
            s_sync = sut_pragmas.get("synchronous")
            s_fk = sut_pragmas.get("foreign_keys")
            s_busy = sut_pragmas.get("busy_timeout")

            if s_jm != "wal":
                errors.append(f"SUT pragma journal_mode != 'wal': {s_jm!r}")
            if str(s_sync).upper() not in ("2", "FULL"):
                errors.append(f"SUT pragma synchronous != 2 (FULL): {s_sync!r}")
            if str(s_fk).upper() not in ("1", "TRUE", "ON"):
                errors.append(f"SUT pragma foreign_keys != 1 (ON): {s_fk!r}")
            if s_busy is not None and int(s_busy) <= 0:
                errors.append(f"SUT pragma busy_timeout <= 0: {s_busy!r}")

        out = {
            "db": args.db,
            "sqlite_version": sqlite3.sqlite_version,
            "journal_mode": jm,
            "integrity_check": ic_val,
            "foreign_key_violations": len(fk),
            "sut_pragmas_checked": sut_checked,
            "sut_pragmas": sut_pragmas,
            "compile_options_count": len(compile_opts),
            "ok": len(errors) == 0,
            "errors": errors,
        }
        print(json.dumps(out, indent=2))
        return 0 if not errors else 1
    finally:
        con.close()


def cmd_verify_schema(args: argparse.Namespace) -> int:
    con = _connect(args.db)
    try:
        tables = {
            r[0]
            for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        errors = []
        checked = {}

        if args.kind == "app":
            for tbl, req_cols in APP_SCHEMA_REQUIRED.items():
                if tbl not in tables:
                    errors.append(f"Missing table: {tbl}")
                    continue
                cols = [r[1] for r in con.execute(f"PRAGMA table_info({tbl})").fetchall()]
                checked[tbl] = cols
                for c in req_cols:
                    if c not in cols:
                        errors.append(f"Table {tbl} missing column: {c}")
        elif args.kind == "registry":
            for tbl in REGISTRY_TABLES_REQUIRED:
                if tbl not in tables:
                    errors.append(f"Missing registry table: {tbl}")
                else:
                    cols = [r[1] for r in con.execute(f"PRAGMA table_info({tbl})").fetchall()]
                    checked[tbl] = cols
                    for c in REGISTRY_COLUMNS_REQUIRED.get(tbl, []):
                        if c not in cols:
                            errors.append(f"Registry table {tbl} missing column: {c}")
        else:
            errors.append(f"Unknown schema kind: {args.kind}")

        out = {
            "db": args.db,
            "kind": args.kind,
            "tables_found": sorted(tables),
            "checked": checked,
            "ok": len(errors) == 0,
            "errors": errors,
        }
        print(json.dumps(out, indent=2))
        return 0 if not errors else 1
    finally:
        con.close()


def cmd_verify_totals(args: argparse.Namespace) -> int:
    con = _connect(args.db)
    try:
        filter_field = getattr(args, "filter_field", None)
        filter_value = getattr(args, "filter_value", None)
        count, by_currency = _compute_totals(
            con,
            category=args.category,
            filter_field=filter_field,
            filter_value=filter_value,
        )
        errors = []
        if args.expected_count is not None and count != args.expected_count:
            errors.append(f"Count mismatch: expected {args.expected_count}, got {count}")

        if args.expected_minor_by_currency:
            expected_map = {k: int(v) for k, v in json.loads(args.expected_minor_by_currency).items()}
            if by_currency != expected_map:
                errors.append(
                    f"Currency minor totals mismatch: expected {expected_map}, got {by_currency}"
                )

        out = {
            "db": args.db,
            "category": args.category,
            "filter_field": filter_field or ("category" if args.category is not None else None),
            "filter_value": filter_value if filter_field is not None else args.category,
            "count": count,
            "minor_by_currency": {k: str(v) for k, v in by_currency.items()},
            "ok": len(errors) == 0,
            "errors": errors,
        }
        print(json.dumps(out, indent=2))
        return 0 if not errors else 1
    finally:
        con.close()


def _max_mutation_seq(con: sqlite3.Connection) -> Optional[int]:
    row = con.execute("SELECT MAX(seq) FROM mutations").fetchone()
    return int(row[0]) if row and row[0] is not None else None


def _note_sha256(note: str) -> str:
    return hashlib.sha256(note.encode("utf-8")).hexdigest()


def _get_record_note(con: sqlite3.Connection, record_id: str) -> Optional[Tuple[str, Optional[str], str, int]]:
    row = con.execute(
        "SELECT id, external_id, reviewer_note, revision FROM records WHERE id = ?1 OR external_id = ?1 LIMIT 1",
        (record_id,),
    ).fetchone()
    if not row:
        return None
    return (str(row[0]), str(row[1]) if row[1] is not None else None, str(row[2] or ""), int(row[3]))


def cmd_verify_backup(args: argparse.Namespace) -> int:
    live_con = _connect(args.live_db)
    bak_con = _connect(args.backup_db)
    try:
        errors = []
        live_ic, live_fk = _check_integrity_and_fk(live_con)
        bak_ic, bak_fk = _check_integrity_and_fk(bak_con)
        if live_ic != "ok":
            errors.append(f"live-db integrity_check failed: {live_ic!r}")
        if live_fk:
            errors.append(f"live-db foreign_key_check violations: {live_fk!r}")
        if bak_ic != "ok":
            errors.append(f"backup-db integrity_check failed: {bak_ic!r}")
        if bak_fk:
            errors.append(f"backup-db foreign_key_check violations: {bak_fk!r}")

        live_count, live_sums = _compute_totals(live_con)
        bak_count, bak_sums = _compute_totals(bak_con)
        live_wm = _max_mutation_seq(live_con)
        bak_wm = _max_mutation_seq(bak_con)

        if args.expected_live_count is not None and live_count != args.expected_live_count:
            errors.append(f"live-db count mismatch: expected {args.expected_live_count}, got {live_count}")
        if args.expected_backup_count is not None and bak_count != args.expected_backup_count:
            errors.append(f"backup-db count mismatch: expected {args.expected_backup_count}, got {bak_count}")

        if args.expected_live_minor:
            exp_live = {k: int(v) for k, v in json.loads(args.expected_live_minor).items()}
            if live_sums != exp_live:
                errors.append(f"live-db minor totals mismatch: expected {exp_live}, got {live_sums}")
        if args.expected_backup_minor:
            exp_bak = {k: int(v) for k, v in json.loads(args.expected_backup_minor).items()}
            if bak_sums != exp_bak:
                errors.append(f"backup-db minor totals mismatch: expected {exp_bak}, got {bak_sums}")

        live_note = _get_record_note(live_con, args.record_id)
        bak_note = _get_record_note(bak_con, args.record_id)

        if args.expected_note_live is not None:
            if live_note is None:
                errors.append(f"Record {args.record_id!r} not found in live-db")
            elif live_note[2] != args.expected_note_live:
                errors.append(
                    f"live-db record {args.record_id!r} note mismatch: expected {args.expected_note_live!r}, got {live_note[2]!r}"
                )

        if args.expected_note_backup is not None:
            if bak_note is None:
                errors.append(f"Record {args.record_id!r} not found in backup-db")
            elif bak_note[2] != args.expected_note_backup:
                errors.append(
                    f"backup-db record {args.record_id!r} note mismatch: expected {args.expected_note_backup!r}, got {bak_note[2]!r}"
                )

        out = {
            "live_db": args.live_db,
            "backup_db": args.backup_db,
            "live": {
                "integrity": live_ic,
                "fk_violations": len(live_fk),
                "count": live_count,
                "minor_by_currency": {k: str(v) for k, v in live_sums.items()},
                "watermark_seq": live_wm,
                "record": (
                    {
                        "id": live_note[0],
                        "external_id": live_note[1],
                        "note": live_note[2],
                        "note_hash": _note_sha256(live_note[2]),
                        "revision": live_note[3],
                    }
                    if live_note
                    else None
                ),
            },
            "backup": {
                "integrity": bak_ic,
                "fk_violations": len(bak_fk),
                "count": bak_count,
                "minor_by_currency": {k: str(v) for k, v in bak_sums.items()},
                "watermark_seq": bak_wm,
                "record": (
                    {
                        "id": bak_note[0],
                        "external_id": bak_note[1],
                        "note": bak_note[2],
                        "note_hash": _note_sha256(bak_note[2]),
                        "revision": bak_note[3],
                    }
                    if bak_note
                    else None
                ),
            },
            "ok": len(errors) == 0,
            "errors": errors,
        }
        print(json.dumps(out, indent=2))
        return 0 if not errors else 1
    finally:
        live_con.close()
        bak_con.close()


def _scan_bytes_for_canaries(data: bytes, location: str, canary_bytes: List[Tuple[str, bytes]]) -> List[Dict[str, str]]:
    hits = []
    for canary_str, cb in canary_bytes:
        if cb in data:
            hits.append({"location": location, "canary": canary_str})
    return hits


def cmd_canary_scan(args: argparse.Namespace) -> int:
    canary_bytes = [(c, c.encode("utf-8")) for c in args.canaries if c]
    if not canary_bytes:
        print(json.dumps({"ok": False, "error": "No non-empty canaries specified"}))
        return 2

    hits: List[Dict[str, str]] = []
    files_scanned = 0

    def scan_file(fpath: Path) -> None:
        nonlocal files_scanned
        files_scanned += 1
        try:
            raw = fpath.read_bytes()
        except OSError as exc:
            hits.append({"location": str(fpath), "canary": f"READ_ERROR: {exc}"})
            return

        hits.extend(_scan_bytes_for_canaries(raw, str(fpath), canary_bytes))

        # Inspect ZIP / .deskpkg archives member-by-member (since compressed deflate hides literal bytes)
        if fpath.suffix.lower() in (".zip", ".deskpkg") or raw[:4] == b"PK\x03\x04":
            try:
                with zipfile.ZipFile(fpath, "r") as zf:
                    for info in zf.infolist():
                        hits.extend(
                            _scan_bytes_for_canaries(
                                info.filename.encode("utf-8", errors="replace"),
                                f"{fpath}::{info.filename} (filename)",
                                canary_bytes,
                            )
                        )
                        if not info.is_dir():
                            member_bytes = zf.read(info.filename)
                            hits.extend(
                                _scan_bytes_for_canaries(
                                    member_bytes,
                                    f"{fpath}::{info.filename}",
                                    canary_bytes,
                                )
                            )
            except zipfile.BadZipFile:
                pass

    for p_str in args.paths:
        p = Path(p_str)
        if not p.exists():
            continue
        if p.is_file():
            scan_file(p)
        elif p.is_dir():
            for sub in sorted(p.rglob("*")):
                if sub.is_file():
                    scan_file(sub)

    out = {
        "paths_checked": args.paths,
        "files_scanned": files_scanned,
        "canaries_checked": args.canaries,
        "leaks_found": len(hits),
        "hits": hits,
        "ok": len(hits) == 0,
    }
    print(json.dumps(out, indent=2))
    return 0 if not hits else 1


def cmd_self_test(_args: argparse.Namespace) -> int:
    with tempfile.TemporaryDirectory(prefix="sqlite_oracle_selftest_") as d:
        live_path = os.path.join(d, "app.sqlite")
        bak_path = os.path.join(d, "pre-update.sqlite")
        reg_path = os.path.join(d, "registry.sqlite")

        con = sqlite3.connect(live_path)
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=FULL")
        con.execute("PRAGMA foreign_keys=ON")
        con.executescript(
            """
            CREATE TABLE schema_meta (
              key TEXT PRIMARY KEY,
              value TEXT NOT NULL
            ) STRICT;
            CREATE TABLE import_batches (
              batch_id TEXT PRIMARY KEY,
              input_hash TEXT NOT NULL,
              mapping_hash TEXT NOT NULL,
              row_count INTEGER NOT NULL,
              created_at TEXT NOT NULL
            ) STRICT;
            CREATE TABLE records (
              id TEXT PRIMARY KEY,
              external_id TEXT UNIQUE,
              batch_id TEXT REFERENCES import_batches(batch_id) ON DELETE SET NULL,
              sort_order INTEGER NOT NULL DEFAULT 0,
              source_fields_json TEXT NOT NULL,
              category TEXT NOT NULL,
              amount_minor INTEGER NOT NULL,
              currency TEXT NOT NULL,
              review_status TEXT NOT NULL,
              reviewer_note TEXT NOT NULL,
              revision INTEGER NOT NULL,
              updated_at TEXT NOT NULL
            ) STRICT;
            CREATE TABLE mutations (
              seq INTEGER PRIMARY KEY AUTOINCREMENT,
              operation_id TEXT UNIQUE NOT NULL,
              input_hash TEXT NOT NULL,
              record_id TEXT NOT NULL REFERENCES records(id),
              revision INTEGER NOT NULL,
              kind TEXT NOT NULL,
              committed_at TEXT NOT NULL,
              delta_json TEXT NOT NULL
            ) STRICT;
            CREATE TABLE view_prefs (
              key TEXT PRIMARY KEY,
              value_json TEXT NOT NULL,
              updated_at TEXT NOT NULL
            ) STRICT;
            INSERT INTO import_batches VALUES ('b1', 'h1', 'm1', 3, '2026-11-28T00:00:00Z');
            INSERT INTO records VALUES
              ('rec-b1-00001', 'R01', 'b1', 0, '{}', 'Parts', 1050, 'USD', 'new', '', 0, '2026-11-28T00:00:00Z'),
              ('rec-b1-00002', 'R02', 'b1', 1, '{}', 'Labor', 2000, 'USD', 'hold', '', 0, '2026-11-28T00:00:00Z'),
              ('rec-b1-00003', 'R03', 'b1', 2, '{}', 'Parts', 525,  'USD', 'hold', '', 0, '2026-11-28T00:00:00Z');
            INSERT INTO schema_meta VALUES ('last_mutation_seq', '0');
            """
        )
        con.commit()

        # Take online backup before R03 note edit
        bak_con = sqlite3.connect(bak_path)
        con.backup(bak_con)
        bak_con.close()

        # Leave an active RW connection with committed WAL frames (without closing/checkpointing)
        con.execute("PRAGMA wal_autocheckpoint=0")
        con.execute(
            "UPDATE records SET reviewer_note = 'Saved under v1.1', revision = 1 WHERE external_id = 'R03'"
        )
        con.execute(
            "INSERT INTO mutations(operation_id, input_hash, record_id, revision, kind, committed_at, delta_json) "
            "VALUES ('appA-op1', 'ih1', 'rec-b1-00003', 1, 'update', '2026-11-28T00:01:00Z', '{\"note\":\"Saved under v1.1\"}')"
        )
        con.commit()

        # Verify ?mode=ro sees live uncheckpointed WAL data AND rejects writes
        ro_con = _connect(live_path)
        try:
            note_row = _get_record_note(ro_con, "R03")
            assert note_row is not None and note_row[2] == "Saved under v1.1"
            assert _note_sha256("Saved under v1.1") == hashlib.sha256(b"Saved under v1.1").hexdigest()
            wrote = False
            try:
                ro_con.execute("UPDATE records SET reviewer_note = 'ILLEGAL' WHERE external_id = 'R03'")
                wrote = True
            except sqlite3.OperationalError:
                wrote = False
            assert not wrote, "?mode=ro + query_only=ON must reject writes"
        finally:
            ro_con.close()

        con.close()

        # Verify pragmas + schema + totals (category & status) + backup (external_id fallback)
        sut_p = json.dumps({"journal_mode": "wal", "synchronous": 2, "foreign_keys": 1, "busy_timeout": 5000})
        assert cmd_verify_pragmas(argparse.Namespace(db=live_path, sut_pragmas=sut_p)) == 0
        bad_sut_p = json.dumps({"journal_mode": "wal", "synchronous": 1, "foreign_keys": 0, "busy_timeout": 5000})
        assert cmd_verify_pragmas(argparse.Namespace(db=live_path, sut_pragmas=bad_sut_p)) == 1
        assert cmd_verify_schema(argparse.Namespace(db=live_path, kind="app")) == 0
        assert cmd_verify_totals(argparse.Namespace(db=live_path, category=None, filter_field=None, filter_value=None, expected_count=3, expected_minor_by_currency='{"USD":3575}')) == 0
        assert cmd_verify_totals(argparse.Namespace(db=live_path, category="Parts", filter_field=None, filter_value=None, expected_count=2, expected_minor_by_currency='{"USD":1575}')) == 0
        assert cmd_verify_totals(argparse.Namespace(db=live_path, category=None, filter_field="status", filter_value="hold", expected_count=2, expected_minor_by_currency='{"USD":2525}')) == 0
        assert cmd_verify_backup(
            argparse.Namespace(
                live_db=live_path,
                backup_db=bak_path,
                record_id="R03",
                expected_note_live="Saved under v1.1",
                expected_note_backup="",
                expected_live_count=3,
                expected_backup_count=3,
                expected_live_minor='{"USD":3575}',
                expected_backup_minor='{"USD":3575}',
            )
        ) == 0

        # Verify registry v6 table + column validation
        rcon = sqlite3.connect(reg_path)
        for tbl in REGISTRY_TABLES_REQUIRED:
            if tbl == "installs":
                rcon.execute("CREATE TABLE installs (install_id TEXT PRIMARY KEY, app_id TEXT, display_name TEXT, publisher_key_id TEXT, active_digest TEXT, launcher_path TEXT)")
            elif tbl == "privacy_receipts":
                rcon.execute("CREATE TABLE privacy_receipts (receipt_id TEXT PRIMARY KEY, grant_epoch INTEGER, payload_text TEXT)")
            else:
                rcon.execute(f"CREATE TABLE {tbl} (id TEXT PRIMARY KEY)")
        rcon.commit()
        rcon.close()
        assert cmd_verify_schema(argparse.Namespace(db=reg_path, kind="registry")) == 0

        # Verify canary-scan clean vs leaked ZIP detection
        clean_file = os.path.join(d, "clean.jsonl")
        with open(clean_file, "w", encoding="utf-8") as f:
            f.write('{"msg":"redacted"}\n')
        assert cmd_canary_scan(argparse.Namespace(paths=[clean_file], canaries=["CANARY_KEY_999"])) == 0

        leaked_pkg = os.path.join(d, "leak.deskpkg")
        with zipfile.ZipFile(leaked_pkg, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("app/leak.txt", "oops CANARY_KEY_999 inside compressed zip")
        assert cmd_canary_scan(argparse.Namespace(paths=[leaked_pkg], canaries=["CANARY_KEY_999"])) == 1

        print("SELF_TEST_OK: sqlite_oracle verified ?mode=ro live-WAL, write-rejection, v6 registry, status filter, external_id, note_hash & ZIP canary scan")
        return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Independent SQLite & canary oracle for Antropic_Apps E2E")
    sub = p.add_subparsers(dest="subcmd", required=True)

    sp1 = sub.add_parser("verify-pragmas", help="Verify WAL header, integrity, FK check, and optional SUT pragmas")
    sp1.add_argument("--db", required=True)
    sp1.add_argument("--sut-pragmas", default=None, help="JSON string or path with SUT connection pragmas")

    sp2 = sub.add_parser("verify-schema", help="Verify app.sqlite or registry.sqlite tables & columns")
    sp2.add_argument("--db", required=True)
    sp2.add_argument("--kind", choices=["app", "registry"], default="app")

    sp3 = sub.add_parser("verify-totals", help="Independently compute integer minor-unit sums by currency")
    sp3.add_argument("--db", required=True)
    sp3.add_argument("--category", default=None)
    sp3.add_argument("--filter-field", choices=["category", "status"], default=None)
    sp3.add_argument("--filter-value", default=None)
    sp3.add_argument("--expected-count", type=int, default=None)
    sp3.add_argument("--expected-minor-by-currency", default=None)

    sp4 = sub.add_parser("verify-backup", help="Verify live & backup DB integrity, FK checks, totals & notes")
    sp4.add_argument("--live-db", required=True)
    sp4.add_argument("--backup-db", required=True)
    sp4.add_argument("--record-id", default="A1")
    sp4.add_argument("--expected-note-live", default=None)
    sp4.add_argument("--expected-note-backup", default=None)
    sp4.add_argument("--expected-live-count", type=int, default=None)
    sp4.add_argument("--expected-backup-count", type=int, default=None)
    sp4.add_argument("--expected-live-minor", default=None)
    sp4.add_argument("--expected-backup-minor", default=None)

    sp5 = sub.add_parser("canary-scan", help="Scan files/dirs/SQLite/ZIPs for leaked canary strings")
    sp5.add_argument("--paths", nargs="+", required=True)
    sp5.add_argument("--canaries", nargs="+", required=True)

    sub.add_parser("self-test", help="Run internal self-test")
    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.subcmd == "verify-pragmas":
        return cmd_verify_pragmas(args)
    if args.subcmd == "verify-schema":
        return cmd_verify_schema(args)
    if args.subcmd == "verify-totals":
        return cmd_verify_totals(args)
    if args.subcmd == "verify-backup":
        return cmd_verify_backup(args)
    if args.subcmd == "canary-scan":
        return cmd_canary_scan(args)
    if args.subcmd == "self-test":
        return cmd_self_test(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
