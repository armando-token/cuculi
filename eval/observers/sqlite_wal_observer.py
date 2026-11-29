#!/usr/bin/env python3
"""
Independent Read-Only SQLite & WAL Observer for Antropic_Apps Qualification (Megaplan §8 & §10).
Zero external dependencies (Python 3.9+ stdlib only).

Opens live databases read-only (?mode=ro URI + PRAGMA query_only=ON, never immutable=1, never RW
on source DBs). Verifies WAL mode, integrity_check, foreign_key_check, user_version, business
mutation watermark, exact integer minor-unit totals, category/status filters, content digests,
SHA-256 note hashes, and Q14 rollback snapshots.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import urllib.parse
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

APP_SCHEMA_REQUIRED: Dict[str, List[str]] = {
    "schema_meta": ["key", "value"],
    "import_batches": ["batch_id", "input_hash", "mapping_hash", "row_count", "created_at"],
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
    "view_prefs": ["key", "value_json", "updated_at"],
}


class ReadOnlyWalConnection:
    """Wrapper ensuring any disposable WAL snapshot temp dir is cleaned up on close()."""

    def __init__(self, con: sqlite3.Connection, tmp_dir: Optional[tempfile.TemporaryDirectory], open_mode: str) -> None:
        self._con = con
        self._tmp_dir = tmp_dir
        self.open_mode = open_mode

    def execute(self, *args: Any, **kwargs: Any) -> sqlite3.Cursor:
        return self._con.execute(*args, **kwargs)

    def cursor(self) -> sqlite3.Cursor:
        return self._con.cursor()

    def close(self) -> None:
        try:
            self._con.close()
        finally:
            if self._tmp_dir is not None:
                self._tmp_dir.cleanup()

    def __enter__(self) -> "ReadOnlyWalConnection":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()


def open_readonly_wal(db_path: Path) -> ReadOnlyWalConnection:
    """Open SQLite strictly read-only with WAL awareness (never immutable=1, never mutates source)."""
    abs_path = Path(db_path).resolve()
    if not abs_path.is_file():
        raise FileNotFoundError(f"Database file does not exist: {abs_path}")
    uri = f"file:{urllib.parse.quote(str(abs_path))}?mode=ro"
    con = sqlite3.connect(uri, uri=True, timeout=5.0)
    try:
        con.execute("PRAGMA query_only = ON;")
        con.execute("PRAGMA busy_timeout = 5000;")
        con.execute("PRAGMA journal_mode;").fetchone()
        return ReadOnlyWalConnection(con, None, "uri_ro_wal")
    except sqlite3.OperationalError as exc:
        con.close()
        if "unable to open database file" not in str(exc).lower():
            raise
        # SQLite refuses ?mode=ro on a WAL DB when no active writer holds -shm on disk.
        # Copy main DB + any -wal/-shm sidecars to a disposable temp dir (never mutating source, never immutable=1).
        tmp_dir = tempfile.TemporaryDirectory(prefix="obs_ro_wal_")
        try:
            snap_db = Path(tmp_dir.name) / abs_path.name
            shutil.copy2(abs_path, snap_db)
            for suffix in ("-wal", "-shm"):
                side = Path(str(abs_path) + suffix)
                if side.exists():
                    shutil.copy2(side, Path(str(snap_db) + suffix))
            snap_con = sqlite3.connect(str(snap_db), timeout=5.0)
            snap_con.execute("PRAGMA query_only = ON;")
            snap_con.execute("PRAGMA busy_timeout = 5000;")
            return ReadOnlyWalConnection(snap_con, tmp_dir, "ro_wal_snapshot")
        except Exception:
            tmp_dir.cleanup()
            raise


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def compute_records_content_digest(con: Any) -> str:
    """Match crates/storage/src/backup.rs:140-165 compute_records_content_digest byte-for-byte."""
    rows = con.execute(
        "SELECT id, COALESCE(external_id, ''), category, amount_minor, currency, review_status, reviewer_note, revision "
        "FROM records ORDER BY id ASC"
    ).fetchall()
    h = hashlib.sha256()
    for row in rows:
        rid, ext, cat, amt, cur, status, note, rev = row
        for s in (str(rid), str(ext), str(cat), str(cur), str(status), str(note)):
            b = s.encode("utf-8")
            h.update(len(b).to_bytes(8, "little", signed=False))
            h.update(b)
        h.update(int(amt).to_bytes(8, "little", signed=True))
        h.update(int(rev).to_bytes(8, "little", signed=True))
    return h.hexdigest()


def inspect_app_db(
    db_path: Path,
    *,
    filter_field: Optional[str] = None,
    filter_value: Optional[str] = None,
    record_selector: Optional[str] = None,
    include_note_preview: bool = False,
) -> Dict[str, Any]:
    abs_path = Path(db_path).resolve()
    wal_path = Path(str(abs_path) + "-wal")
    shm_path = Path(str(abs_path) + "-shm")
    wal_bytes = wal_path.stat().st_size if wal_path.exists() else 0
    shm_bytes = shm_path.stat().st_size if shm_path.exists() else 0

    errors: List[str] = []
    with open_readonly_wal(abs_path) as con:
        jm = str(con.execute("PRAGMA journal_mode").fetchone()[0]).lower()
        uv = int(con.execute("PRAGMA user_version").fetchone()[0])
        ic_rows = con.execute("PRAGMA integrity_check").fetchall()
        ic_val = str(ic_rows[0][0]) if ic_rows else ""
        fk_rows = con.execute("PRAGMA foreign_key_check").fetchall()

        if jm != "wal":
            errors.append(f"Expected journal_mode=='wal', got {jm!r}")
        if ic_val != "ok":
            errors.append(f"integrity_check failed: {ic_val!r}")
        if fk_rows:
            errors.append(f"foreign_key_check violations: {len(fk_rows)}")

        tables = {
            r[0]
            for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        schema_cols: Dict[str, List[str]] = {}
        for tbl, req_cols in APP_SCHEMA_REQUIRED.items():
            if tbl not in tables:
                errors.append(f"Missing table: {tbl}")
                continue
            cols = [r[1] for r in con.execute(f"PRAGMA table_info({tbl})").fetchall()]
            schema_cols[tbl] = cols
            for col in req_cols:
                if col not in cols:
                    errors.append(f"Table {tbl} missing column: {col}")

        mutation_watermark = 0
        schema_meta_last_seq: Optional[str] = None
        if "mutations" in tables:
            wm_row = con.execute("SELECT COALESCE(MAX(seq), 0) FROM mutations").fetchone()
            mutation_watermark = int(wm_row[0]) if wm_row else 0
        if "schema_meta" in tables:
            sm_row = con.execute(
                "SELECT value FROM schema_meta WHERE key = 'last_mutation_seq'"
            ).fetchone()
            if sm_row:
                schema_meta_last_seq = str(sm_row[0])

        records_summary: List[Dict[str, Any]] = []
        totals_by_currency: Dict[str, int] = defaultdict(int)
        filtered_totals_by_currency: Dict[str, int] = defaultdict(int)
        filtered_count: Optional[int] = None
        selected_record: Optional[Dict[str, Any]] = None
        content_digest: Optional[str] = None

        if "records" in tables:
            raw_rows = con.execute(
                "SELECT id, external_id, category, amount_minor, currency, review_status, reviewer_note, revision "
                "FROM records ORDER BY sort_order ASC, id ASC"
            ).fetchall()
            for rid, ext, cat, amt_raw, cur, rstat, note, rev in raw_rows:
                amt = int(str(amt_raw).strip())
                cur_code = str(cur or "USD")
                note_str = str(note or "")
                totals_by_currency[cur_code] += amt
                rec_entry: Dict[str, Any] = {
                    "id": str(rid),
                    "external_id": str(ext) if ext is not None else None,
                    "category": str(cat),
                    "amount_minor": amt,
                    "currency": cur_code,
                    "review_status": str(rstat),
                    "reviewer_note_sha256": _sha256_hex(note_str),
                    "revision": int(rev),
                }
                if include_note_preview:
                    rec_entry["reviewer_note_preview"] = note_str[:80]
                records_summary.append(rec_entry)
                if record_selector is not None and (
                    rec_entry["id"] == record_selector or rec_entry["external_id"] == record_selector
                ):
                    selected_record = rec_entry

            if filter_field is not None:
                if filter_value is None:
                    errors.append("filter_value required when filter_field is provided")
                elif filter_field == "category":
                    f_rows = con.execute(
                        "SELECT amount_minor, currency FROM records WHERE category = ?",
                        (filter_value,),
                    ).fetchall()
                    filtered_count = len(f_rows)
                    for a, c in f_rows:
                        filtered_totals_by_currency[str(c or "USD")] += int(str(a).strip())
                elif filter_field == "status":
                    f_rows = con.execute(
                        "SELECT amount_minor, currency FROM records WHERE review_status = ?",
                        (filter_value,),
                    ).fetchall()
                    filtered_count = len(f_rows)
                    for a, c in f_rows:
                        filtered_totals_by_currency[str(c or "USD")] += int(str(a).strip())
                else:
                    errors.append(f"Unsupported filter_field: {filter_field!r}")

            content_digest = compute_records_content_digest(con)

        return {
            "ok": len(errors) == 0,
            "errors": errors,
            "db_path": str(abs_path),
            "open_mode": con.open_mode,
            "wal_bytes": wal_bytes,
            "shm_bytes": shm_bytes,
            "journal_mode": jm,
            "user_version": uv,
            "integrity_check": ic_val,
            "foreign_key_violations": len(fk_rows),
            "mutation_watermark": mutation_watermark,
            "schema_meta_last_mutation_seq": schema_meta_last_seq,
            "row_count": len(records_summary),
            "totals_by_currency": dict(totals_by_currency),
            "totals_by_currency_str": {k: str(v) for k, v in totals_by_currency.items()},
            "filter_field": filter_field,
            "filter_value": filter_value,
            "filtered_count": filtered_count,
            "filtered_totals_by_currency": dict(filtered_totals_by_currency) if filter_field else None,
            "filtered_totals_by_currency_str": (
                {k: str(v) for k, v in filtered_totals_by_currency.items()} if filter_field else None
            ),
            "records_content_digest": content_digest,
            "selected_record": selected_record,
            "records": records_summary,
            "schema_columns": schema_cols,
        }


def inspect_registry_db(db_path: Path) -> Dict[str, Any]:
    abs_path = Path(db_path).resolve()
    wal_path = Path(str(abs_path) + "-wal")
    shm_path = Path(str(abs_path) + "-shm")
    with open_readonly_wal(abs_path) as con:
        jm = str(con.execute("PRAGMA journal_mode").fetchone()[0]).lower()
        uv = int(con.execute("PRAGMA user_version").fetchone()[0])
        ic_rows = con.execute("PRAGMA integrity_check").fetchall()
        ic_val = str(ic_rows[0][0]) if ic_rows else ""
        fk_rows = con.execute("PRAGMA foreign_key_check").fetchall()
        tables = sorted(
            r[0]
            for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        )
        ok = jm == "wal" and ic_val == "ok" and len(fk_rows) == 0
        return {
            "ok": ok,
            "db_path": str(abs_path),
            "open_mode": con.open_mode,
            "wal_bytes": wal_path.stat().st_size if wal_path.exists() else 0,
            "shm_bytes": shm_path.stat().st_size if shm_path.exists() else 0,
            "journal_mode": jm,
            "user_version": uv,
            "integrity_check": ic_val,
            "foreign_key_violations": len(fk_rows),
            "tables": tables,
        }


def _find_record(snap: Dict[str, Any], selector: str) -> Optional[Dict[str, Any]]:
    for r in snap.get("records", []):
        if r.get("id") == selector or r.get("external_id") == selector:
            return r
    return None


def compare_snapshots(
    before: Dict[str, Any],
    after: Dict[str, Any],
    *,
    record_selector: str,
    expect_note_hash: Optional[str] = None,
) -> Dict[str, Any]:
    errors: List[str] = []
    if not before.get("ok"):
        errors.append(f"Pre-rollback snapshot unhealthy: {before.get('errors')}")
    if not after.get("ok"):
        errors.append(f"Post-rollback snapshot unhealthy: {after.get('errors')}")

    pre_wm = int(before.get("mutation_watermark") or 0)
    post_wm = int(after.get("mutation_watermark") or 0)
    if post_wm < pre_wm:
        errors.append(f"Mutation watermark regressed: post={post_wm} < pre={pre_wm}")

    if after.get("row_count") != before.get("row_count"):
        errors.append(f"Row count changed across rollback: before={before.get('row_count')}, after={after.get('row_count')}")

    if after.get("totals_by_currency") != before.get("totals_by_currency"):
        errors.append(
            f"Totals changed across rollback: before={before.get('totals_by_currency')}, after={after.get('totals_by_currency')}"
        )

    rec_before = _find_record(before, record_selector)
    rec_after = _find_record(after, record_selector)
    if rec_before is None:
        errors.append(f"Record {record_selector!r} missing in before snapshot")
    if rec_after is None:
        errors.append(f"Record {record_selector!r} missing in after snapshot")

    note_hash_before = rec_before.get("reviewer_note_sha256") if rec_before else None
    note_hash_after = rec_after.get("reviewer_note_sha256") if rec_after else None
    rev_before = rec_before.get("revision") if rec_before else None
    rev_after = rec_after.get("revision") if rec_after else None

    if rec_before and rec_after:
        if note_hash_after != note_hash_before:
            errors.append(f"Note SHA-256 changed across rollback: {note_hash_before} != {note_hash_after}")
        if rev_after != rev_before:
            errors.append(f"Revision changed across rollback: {rev_before} != {rev_after}")
        if expect_note_hash is not None and note_hash_after != expect_note_hash:
            errors.append(f"Observed note_hash {note_hash_after} != expected {expect_note_hash}")

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "record_selector": record_selector,
        "pre_rollback_business_watermark": pre_wm,
        "post_rollback_business_watermark": post_wm,
        "row_count_before": before.get("row_count"),
        "row_count_after": after.get("row_count"),
        "note_hash_before": note_hash_before,
        "note_hash_after": note_hash_after,
        "revision_before": rev_before,
        "revision_after": rev_after,
        "totals_by_currency": after.get("totals_by_currency"),
        "records_content_digest_before": before.get("records_content_digest"),
        "records_content_digest_after": after.get("records_content_digest"),
    }


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="obs_wal_selftest_") as td:
        td_path = Path(td)
        db_path = td_path / "app.sqlite"
        con = sqlite3.connect(str(db_path))
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=FULL")
        con.execute("PRAGMA foreign_keys=ON")
        con.execute("PRAGMA user_version=1")
        con.executescript(
            """
            CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
            CREATE TABLE import_batches (batch_id TEXT PRIMARY KEY, input_hash TEXT NOT NULL, mapping_hash TEXT NOT NULL, row_count INTEGER NOT NULL, created_at TEXT NOT NULL) STRICT;
            CREATE TABLE records (
              id TEXT PRIMARY KEY, external_id TEXT UNIQUE, batch_id TEXT REFERENCES import_batches(batch_id) ON DELETE SET NULL,
              sort_order INTEGER NOT NULL DEFAULT 0, source_fields_json TEXT NOT NULL DEFAULT '{}',
              category TEXT NOT NULL, amount_minor INTEGER NOT NULL, currency TEXT NOT NULL,
              review_status TEXT NOT NULL, reviewer_note TEXT NOT NULL, revision INTEGER NOT NULL, updated_at TEXT NOT NULL
            ) STRICT;
            CREATE TABLE mutations (
              seq INTEGER PRIMARY KEY AUTOINCREMENT, operation_id TEXT NOT NULL UNIQUE, input_hash TEXT NOT NULL,
              record_id TEXT NOT NULL REFERENCES records(id) ON DELETE CASCADE, revision INTEGER NOT NULL,
              kind TEXT NOT NULL, committed_at TEXT NOT NULL, delta_json TEXT NOT NULL
            ) STRICT;
            CREATE TABLE view_prefs (key TEXT PRIMARY KEY, value_json TEXT NOT NULL, updated_at TEXT NOT NULL) STRICT;
            INSERT INTO import_batches VALUES ('b1', 'ih', 'mh', 2, '2026-11-28T00:00:00Z');
            INSERT INTO records VALUES
              ('rec-b1-00001', 'R01', 'b1', 0, '{}', 'Parts', 1234, 'USD', 'new', '', 0, '2026-11-28T00:00:00Z'),
              ('rec-b1-00002', 'R06', 'b1', 1, '{}', 'Parts', 375,  'USD', 'hold', 'Q14_NOTE_TEST', 1, '2026-11-28T00:00:00Z');
            INSERT INTO mutations(operation_id, input_hash, record_id, revision, kind, committed_at, delta_json)
              VALUES ('op1', 'ih1', 'rec-b1-00002', 1, 'update', '2026-11-28T00:01:00Z', '{}');
            INSERT INTO schema_meta VALUES ('last_mutation_seq', '1');
            """
        )
        con.commit()

        # Uncheckpointed WAL transaction while writer stays open
        con.execute("PRAGMA wal_autocheckpoint=0")
        con.execute("UPDATE records SET reviewer_note = 'Q14_NOTE_LIVE_WAL', revision = 2 WHERE external_id = 'R06'")
        con.execute(
            "INSERT INTO mutations(operation_id, input_hash, record_id, revision, kind, committed_at, delta_json) "
            "VALUES ('op2', 'ih2', 'rec-b1-00002', 2, 'update', '2026-11-28T00:02:00Z', '{}')"
        )
        con.commit()

        snap_before = inspect_app_db(db_path, filter_field="status", filter_value="hold", record_selector="R06")
        assert snap_before["ok"], snap_before
        assert snap_before["open_mode"] == "uri_ro_wal"
        assert snap_before["wal_bytes"] > 0
        assert snap_before["mutation_watermark"] == 2
        assert snap_before["filtered_count"] == 1
        assert snap_before["filtered_totals_by_currency"] == {"USD": 375}
        assert snap_before["totals_by_currency"] == {"USD": 1609}
        assert snap_before["selected_record"]["reviewer_note_sha256"] == _sha256_hex("Q14_NOTE_LIVE_WAL")
        assert "reviewer_note_preview" not in snap_before["selected_record"]

        # Verify write rejection on open_readonly_wal
        with open_readonly_wal(db_path) as ro:
            rejected = False
            try:
                ro.execute("DELETE FROM records")
            except sqlite3.OperationalError:
                rejected = True
            assert rejected, "open_readonly_wal must reject writes"

        con.close()

        # Verify closed WAL DB (after clean close) still inspects cleanly
        snap_after = inspect_app_db(db_path, record_selector="R06")
        cmp_res = compare_snapshots(
            snap_before,
            snap_after,
            record_selector="R06",
            expect_note_hash=_sha256_hex("Q14_NOTE_LIVE_WAL"),
        )
        assert cmp_res["ok"], cmp_res
        print("SELF_TEST_OK: sqlite_wal_observer verified live-WAL ?mode=ro, write rejection, totals, and rollback snapshot comparison")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Independent read-only SQLite/WAL observer")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_app = sub.add_parser("inspect-app")
    p_app.add_argument("--db", required=True)
    p_app.add_argument("--filter-field", choices=["category", "status"], default=None)
    p_app.add_argument("--filter-value", default=None)
    p_app.add_argument("--record-selector", default=None)
    p_app.add_argument("--include-note-preview", action="store_true")
    p_app.add_argument("--out", default=None)

    p_reg = sub.add_parser("inspect-registry")
    p_reg.add_argument("--db", required=True)
    p_reg.add_argument("--out", default=None)

    p_snap = sub.add_parser("snapshot")
    p_snap.add_argument("--db", required=True)
    p_snap.add_argument("--record-selector", default=None)
    p_snap.add_argument("--out", required=True)

    p_rb = sub.add_parser("verify-rollback")
    p_rb.add_argument("--before", required=True)
    p_rb.add_argument("--after-db", required=True)
    p_rb.add_argument("--record-selector", required=True)
    p_rb.add_argument("--expect-note-hash", default=None)
    p_rb.add_argument("--out", default=None)

    sub.add_parser("self-test")

    args = parser.parse_args(argv)
    if args.cmd == "self-test":
        return run_self_test()

    if args.cmd == "inspect-app":
        res = inspect_app_db(
            Path(args.db),
            filter_field=args.filter_field,
            filter_value=args.filter_value,
            record_selector=args.record_selector,
            include_note_preview=args.include_note_preview,
        )
    elif args.cmd == "inspect-registry":
        res = inspect_registry_db(Path(args.db))
    elif args.cmd == "snapshot":
        res = inspect_app_db(Path(args.db), record_selector=args.record_selector)
    elif args.cmd == "verify-rollback":
        before_doc = json.loads(Path(args.before).read_text(encoding="utf-8"))
        after_doc = inspect_app_db(Path(args.after_db), record_selector=args.record_selector)
        res = compare_snapshots(
            before_doc,
            after_doc,
            record_selector=args.record_selector,
            expect_note_hash=args.expect_note_hash,
        )
    else:
        return 2

    payload = json.dumps(res, indent=2)
    if getattr(args, "out", None):
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(payload + "\n", encoding="utf-8")
    print(payload)
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
