#!/usr/bin/env python3
"""
Deterministic, zero-external-dependency E2E fixture & golden vector generator
for Antropic_Apps (cuculi).

Supports both CLI usage:
    python3 eval/e2e/fixtures/generate_fixtures.py --out-dir <dir> --kind <all|csv|deskpkg|vectors>

And importable Python module usage:
    from generate_fixtures import (
        generate_all,
        generate_csv_fixtures,
        generate_deskpkg_fixtures,
        generate_bad_deskpkg,
        generate_vectors,
        build_valid_deskpkg,
        canonicalize_jcs_bytes,
    )
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import math
import random
import shutil
import struct
import subprocess
import sys
import zipfile
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

PACKAGE_SIGNING_DOMAIN = b"AntropicApps.Package.v1\x00"
KEY_ROTATION_SIGNING_DOMAIN = b"AntropicApps.KeyRotation.v1\x00"

MIB = 1024 * 1024
KIB = 1024

MAX_PACKAGE_BYTES = 16 * MIB
MAX_TOTAL_EXPANDED_BYTES = 64 * MIB
MAX_MEMBER_EXPANDED_BYTES = 8 * MIB
MAX_ENTRY_COUNT = 1024
MAX_EXPANSION_RATIO = 100

CSV_MAX_ROWS = 10000
CSV_MAX_BYTES = 10 * MIB
CSV_MAX_CELL_BYTES = 64 * KIB

DETERMINISTIC_ZIP_DT = (2026, 1, 1, 0, 0, 0)
DEFAULT_APP_ID = "4a8410cc-4132-47c7-8bbb-91a96b62863c"
PUBLISHER_A_SEED = b"antropic-e2e-fixture-publisher-a-v1"
PUBLISHER_B_SEED = b"antropic-e2e-fixture-publisher-b-v1"

BAD_DESKPKG_KINDS = (
    "zip_over_16mib",
    "expanded_over_64mib",
    "entry_over_8mib",
    "entries_over_1024",
    "ratio_over_100_to_1",
    "path_traversal",
    "absolute_path",
    "symlink_entry",
    "nested_zip",
    "case_collision",
    "unsorted_entries",
    "duplicate_json_keys",
    "unlisted_extra_member",
    "tampered_file_hash",
    "bad_ed25519_sig",
    "wrong_publisher_key",
    "binary_macho_member",
)


# ---------------------------------------------------------------------------
# Strict JSON & RFC 8785 JCS Canonicalization
# ---------------------------------------------------------------------------


def _reject_dup_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    obj: Dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON key detected: {k!r}")
        obj[k] = v
    return obj


def parse_strict_json(raw: str) -> Any:
    """Parse JSON while rejecting duplicate object keys and NaN/Infinity."""

    def _bad_const(c: str) -> None:
        raise ValueError(f"Non-finite JSON constant not allowed: {c}")

    return json.loads(
        raw,
        object_pairs_hook=_reject_dup_pairs,
        parse_constant=_bad_const,
    )


def _format_jcs_number(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        if -9007199254740991 <= val <= 9007199254740991:
            return str(val)
        return _format_jcs_number(float(val))
    if isinstance(val, float):
        if not math.isfinite(val):
            raise ValueError("Non-finite float not allowed in JCS")
        if val == 0.0:
            return "0"
        # Match ECMAScript Number.prototype.toString() (RFC 8785 Sec 3.2.2.3)
        s = repr(val)
        if "e" not in s and "E" not in s:
            if s.endswith(".0"):
                s = s[:-2]
            abs_v = abs(val)
            if abs_v >= 1e21:
                # repr on >=1e21 already uses scientific in Python, but guard anyway
                pass
            return s
        mantissa, exp_str = s.lower().split("e")
        exp = int(exp_str)
        if mantissa.endswith(".0"):
            mantissa = mantissa[:-2]
        digits = mantissa.replace("-", "").replace(".", "")
        neg = "-" if mantissa.startswith("-") else ""
        # Check if ES6 formats as fixed-point (-6 <= exp < 21)
        if -6 <= exp < 21:
            if exp >= len(digits) - 1:
                return neg + digits + ("0" * (exp - (len(digits) - 1)))
            if exp >= 0:
                idx = exp + 1
                return neg + digits[:idx] + "." + digits[idx:]
            return neg + "0." + ("0" * (-exp - 1)) + digits
        sign = "+" if exp >= 0 else "-"
        if len(digits) > 1:
            return f"{neg}{digits[0]}.{digits[1:]}e{sign}{abs(exp)}"
        return f"{neg}{digits}e{sign}{abs(exp)}"
    raise TypeError(f"Unsupported JCS number type: {type(val)}")


def _escape_jcs_string(s: str) -> str:
    out = ['"']
    for ch in s:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x0C:
            out.append("\\f")
        elif code == 0x0A:
            out.append("\\n")
        elif code == 0x0D:
            out.append("\\r")
        elif code == 0x09:
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def canonicalize_jcs_str(value: Any) -> str:
    """Canonicalize Python JSON data structure according to RFC 8785 (JCS)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _format_jcs_number(value)
    if isinstance(value, str):
        return _escape_jcs_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize_jcs_str(item) for item in value) + "]"
    if isinstance(value, dict):
        # RFC 8785 Sec 3.2.3: Sort keys by UTF-16 code units (big-endian unsigned 16-bit)
        items = sorted(value.items(), key=lambda kv: str(kv[0]).encode("utf-16-be"))
        parts = [f"{_escape_jcs_string(str(k))}:{canonicalize_jcs_str(v)}" for k, v in items]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"Unsupported type for JCS canonicalization: {type(value)}")


def canonicalize_jcs_bytes(value: Any) -> bytes:
    return canonicalize_jcs_str(value).encode("utf-8")


# ---------------------------------------------------------------------------
# Node 22 Ed25519 Helper (zero external Python deps)
# ---------------------------------------------------------------------------

_NODE_CRYPTO_SCRIPT = r"""
const crypto = require("node:crypto");

const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => { input += chunk; });
process.stdin.on("end", () => {
  const req = JSON.parse(input);
  const results = req.ops.map((op) => {
    if (op.op === "keygen") {
      const seed = crypto.createHash("sha256").update(Buffer.from(op.seed_hex, "hex")).digest();
      const priv = crypto.createPrivateKey({
        key: Buffer.concat([PKCS8_PREFIX, seed]),
        format: "der",
        type: "pkcs8",
      });
      const pubDer = crypto.createPublicKey(priv).export({ format: "der", type: "spki" });
      const pubRaw = pubDer.subarray(pubDer.length - 32);
      const keyId = crypto.createHash("sha256").update(pubRaw).digest("hex");
      return {
        seed_hex: seed.toString("hex"),
        pub_hex: pubRaw.toString("hex"),
        pub_spki_der_hex: pubDer.toString("hex"),
        key_id: keyId,
      };
    }
    if (op.op === "sign") {
      const seed = Buffer.from(op.seed_hex, "hex");
      const priv = crypto.createPrivateKey({
        key: Buffer.concat([PKCS8_PREFIX, seed]),
        format: "der",
        type: "pkcs8",
      });
      const msg = Buffer.from(op.message_hex, "hex");
      const sig = crypto.sign(null, msg, priv);
      return { sig_hex: sig.toString("hex") };
    }
    if (op.op === "verify") {
      const pubRaw = Buffer.from(op.pub_hex, "hex");
      const pub = crypto.createPublicKey({
        key: Buffer.concat([SPKI_PREFIX, pubRaw]),
        format: "der",
        type: "spki",
      });
      const msg = Buffer.from(op.message_hex, "hex");
      const sig = Buffer.from(op.sig_hex, "hex");
      return { valid: crypto.verify(null, msg, pub, sig) };
    }
    throw new Error("Unknown op: " + op.op);
  });
  process.stdout.write(JSON.stringify({ results }));
});
"""


def _run_node_crypto(ops: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    proc = subprocess.run(
        ["node", "-e", _NODE_CRYPTO_SCRIPT],
        input=json.dumps({"ops": ops}),
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Node crypto helper failed: {proc.stderr.strip()}")
    return json.loads(proc.stdout)["results"]


def derive_ed25519_keypair(seed_bytes: bytes) -> Dict[str, str]:
    res = _run_node_crypto([{"op": "keygen", "seed_hex": seed_bytes.hex()}])[0]
    return res


def sign_ed25519(seed_hex: str, message: bytes) -> bytes:
    res = _run_node_crypto(
        [{"op": "sign", "seed_hex": seed_hex, "message_hex": message.hex()}]
    )[0]
    return bytes.fromhex(res["sig_hex"])


def verify_ed25519(pub_bytes: bytes, message: bytes, sig_bytes: bytes) -> bool:
    res = _run_node_crypto(
        [
            {
                "op": "verify",
                "pub_hex": pub_bytes.hex(),
                "message_hex": message.hex(),
                "sig_hex": sig_bytes.hex(),
            }
        ]
    )[0]
    return bool(res["valid"])


# ---------------------------------------------------------------------------
# Minimal Deterministic PNG & Binary Builders
# ---------------------------------------------------------------------------


def build_minimal_png_bytes(width: int = 16, height: int = 16) -> bytes:
    """Create a valid RGBA PNG image using only Python stdlib (zlib + struct)."""

    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    # Deterministic teal/slate icon pixels
    row = b"\x00" + (b"\x14\x6e\x78\xff" * width)
    raw_pixels = row * height
    idat = zlib.compress(raw_pixels, level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", idat)
        + _chunk(b"IEND", b"")
    )


def build_minimal_nested_zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zi = zipfile.ZipInfo("nested.txt", date_time=DETERMINISTIC_ZIP_DT)
        zf.writestr(zi, b"nested archive payload")
    return buf.getvalue()


def build_fake_macho_arm64_bytes() -> bytes:
    """Minimal Mach-O 64-bit arm64 header (magic 0xFEEDFACF) for binary rejection tests."""
    # mach_header_64: magic=0xFEEDFACF, cputype=0x0100000C (ARM64), cpusubtype=0, filetype=2 (MH_EXECUTE)
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0)
    return header + (b"\x00" * 64)


# ---------------------------------------------------------------------------
# CSV / TSV Fixture Generators
# ---------------------------------------------------------------------------


def _write_csv_rows(path: Path, header: Sequence[str], rows: Sequence[Sequence[str]], *, lineterminator: str = "\n", bom: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator=lineterminator, quoting=csv.QUOTE_MINIMAL)
    writer.writerow(header)
    for r in rows:
        writer.writerow(r)
    raw = buf.getvalue().encode("utf-8")
    if bom:
        raw = b"\xef\xbb\xbf" + raw
    path.write_bytes(raw)


def generate_csv_fixtures(out_dir: Path) -> Dict[str, Path]:
    """Generate all 15 deterministic CSV/TSV fixtures under out_dir."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    generated: Dict[str, Path] = {}

    # 1. golden_3rows.csv (Megaplan Line 7 / Appendix A)
    p = out_dir / "golden_3rows.csv"
    _write_csv_rows(
        p,
        ["id", "category", "amount", "currency", "status", "note"],
        [
            ["A1", "Parts", "10.50", "USD", "new", ""],
            ["A2", "Labor", "20.00", "USD", "new", ""],
            ["A3", "Parts", "5.25", "USD", "new", ""],
        ],
    )
    generated["golden_3rows.csv"] = p

    # 2. invoice_40rows.csv (G7 40-row synthetic vendor invoice CSV, includes -15.75 credit note, UTF-8)
    p = out_dir / "invoice_40rows.csv"
    categories = ["Parts", "Labor", "Shipping", "Calibration", "Consulting"]
    memos = [
        "Replacement gasket kit — Café Müller",
        "On-site technician calibration",
        "Express air freight from Señorita Logistics",
        "Precision torque wrench inspection",
        "Control valve assembly batch",
        "Quarterly compliance review",
        "Thermal sensor harness",
        "Filter cartridge pack",
    ]
    rows_40: List[List[str]] = []
    for i in range(1, 41):
        rid = f"INV-{i:03d}"
        if i == 12:
            # Explicit negative credit note -15.75
            rows_40.append([rid, "Parts", "-15.75", "USD", "new", "Credit memo: returned gasket kit — Café Müller"])
        else:
            cat = categories[(i - 1) % len(categories)]
            cents = 1000 + ((i * 373) % 19500)
            amt = f"{cents // 100}.{cents % 100:02d}"
            memo = f"{memos[(i - 1) % len(memos)]} (#{i:02d})"
            rows_40.append([rid, cat, amt, "USD", "new", memo])
    _write_csv_rows(p, ["id", "category", "amount", "currency", "status", "note"], rows_40)
    generated["invoice_40rows.csv"] = p

    # 3. scale_500rows.csv
    p = out_dir / "scale_500rows.csv"
    rows_500 = [
        [
            f"S-{i:04d}",
            categories[(i - 1) % len(categories)],
            f"{((i * 137) % 50000 + 100) / 100:.2f}",
            "USD",
            "new",
            f"Scale benchmark line item {i}",
        ]
        for i in range(1, 501)
    ]
    _write_csv_rows(p, ["id", "category", "amount", "currency", "status", "note"], rows_500)
    generated["scale_500rows.csv"] = p

    # 4. limit_10000rows.csv (exact 10,000 data rows)
    p = out_dir / "limit_10000rows.csv"
    with p.open("w", encoding="utf-8", newline="") as f:
        f.write("id,category,amount,currency,status,note\n")
        for i in range(1, CSV_MAX_ROWS + 1):
            cat = "Parts" if (i & 1) else "Labor"
            f.write(f"R{i:05d},{cat},1.00,USD,new,row\n")
    generated["limit_10000rows.csv"] = p

    # 5. overlimit_10001rows.csv (exact 10,001 data rows)
    p = out_dir / "overlimit_10001rows.csv"
    with p.open("w", encoding="utf-8", newline="") as f:
        f.write("id,category,amount,currency,status,note\n")
        for i in range(1, CSV_MAX_ROWS + 2):
            cat = "Parts" if (i & 1) else "Labor"
            f.write(f"R{i:05d},{cat},1.00,USD,new,row\n")
    generated["overlimit_10001rows.csv"] = p

    # 6. overlimit_10mib.csv (exact 10 MiB + 1 B = 10,485,761 bytes, <10,000 rows, each cell <64 KiB)
    p = out_dir / "overlimit_10mib.csv"
    target_bytes = CSV_MAX_BYTES + 1
    header_bytes = b"id,category,amount,currency,status,note\n"
    # Use 400 rows (~26.2 KiB note each, well under 64 KiB cell limit and 10,000 rows)
    num_rows = 400
    prefixes = [f"M{i:04d},Parts,10.00,USD,new,".encode("utf-8") for i in range(1, num_rows + 1)]
    fixed_len = len(header_bytes) + sum(len(px) + 1 for px in prefixes)  # +1 for '\n'
    remaining = target_bytes - fixed_len
    base_pad = remaining // num_rows
    extra = remaining % num_rows
    with p.open("wb") as f:
        f.write(header_bytes)
        for idx, px in enumerate(prefixes):
            note_len = base_pad + (1 if idx < extra else 0)
            assert note_len < CSV_MAX_CELL_BYTES
            f.write(px + (b"a" * note_len) + b"\n")
    assert p.stat().st_size == target_bytes
    generated["overlimit_10mib.csv"] = p

    # 7. overlimit_cell_64kib.csv (exact 64 KiB + 1 B = 65,537 bytes in single cell)
    p = out_dir / "overlimit_cell_64kib.csv"
    big_cell = "X" * (CSV_MAX_CELL_BYTES + 1)
    _write_csv_rows(
        p,
        ["id", "category", "amount", "currency", "status", "note"],
        [["C1", "Parts", "10.00", "USD", "new", big_cell]],
    )
    generated["overlimit_cell_64kib.csv"] = p

    # 8. edge_bom_crlf_multiline.csv (UTF-8 BOM, CRLF, escaped quotes, quoted commas, multiline cells)
    p = out_dir / "edge_bom_crlf_multiline.csv"
    _write_csv_rows(
        p,
        ["id", "category", "amount", "currency", "status", "note"],
        [
            ["E1", "Parts", "12.34", "USD", "new", 'Quoted "alias" and, comma'],
            ["E2", "Labor", "45.67", "USD", "approved", "Line one\nLine two\nCafé Müller"],
            ["E3", "Shipping", "8.90", "USD", "hold", 'Acme, Inc. — "urgent"\nDock #4'],
        ],
        lineterminator="\r\n",
        bom=True,
    )
    generated["edge_bom_crlf_multiline.csv"] = p

    # 9. edge_tsv_custom_headers.tsv
    p = out_dir / "edge_tsv_custom_headers.tsv"
    tsv_lines = [
        "Dept\tCost\tState\tMemo",
        "Parts\t10.50\tnew\tBracket assembly",
        "Labor\t20.00\tnew\tInstallation labor",
        "Parts\t5.25\tnew\tFastener kit",
    ]
    p.write_text("\n".join(tsv_lines) + "\n", encoding="utf-8")
    generated["edge_tsv_custom_headers.tsv"] = p

    # 10. edge_formula_and_negative_money.csv
    p = out_dir / "edge_formula_and_negative_money.csv"
    _write_csv_rows(
        p,
        ["id", "category", "amount", "currency", "status", "note"],
        [
            ["F1", "Parts", "-15.75", "USD", "new", "Vendor credit note"],
            ["F2", "Parts", "10.00", "USD", "new", "=CMD|'/C calc'!A0"],
            ["F3", "Labor", "20.00", "USD", "new", "+SUM(1,2)"],
            ["F4", "Parts", "5.00", "USD", "new", "-1+1"],
            ["F5", "Labor", "8.00", "USD", "new", "@SUM(A1)"],
            ["F6", "Parts", "1.00", "USD", "new", "\t=1+1"],
            ["F7", "Parts", "2.00", "USD", "new", "-@SUM(A1)"],
        ],
    )
    generated["edge_formula_and_negative_money.csv"] = p

    # 11. invalid_dup_headers.csv
    p = out_dir / "invalid_dup_headers.csv"
    p.write_text(
        "id,category,amount,amount,status,note\n"
        "D1,Parts,10.00,10.00,new,dup header\n",
        encoding="utf-8",
    )
    generated["invalid_dup_headers.csv"] = p

    # 12. invalid_bad_utf8.csv
    p = out_dir / "invalid_bad_utf8.csv"
    p.write_bytes(
        b"id,category,amount,currency,status,note\n"
        b"U1,Parts,10.00,USD,new,bad_\xff\xfe_utf8\n"
    )
    generated["invalid_bad_utf8.csv"] = p

    # 13. invalid_dup_external_id.csv
    p = out_dir / "invalid_dup_external_id.csv"
    _write_csv_rows(
        p,
        ["id", "category", "amount", "currency", "status", "note"],
        [
            ["DUP-1", "Parts", "10.00", "USD", "new", "first row"],
            ["DUP-1", "Labor", "20.00", "USD", "new", "duplicate external id"],
        ],
    )
    generated["invalid_dup_external_id.csv"] = p

    # 14. invalid_mixed_currency_decimals.csv
    p = out_dir / "invalid_mixed_currency_decimals.csv"
    _write_csv_rows(
        p,
        ["id", "category", "amount", "currency", "status", "note"],
        [
            ["M1", "Parts", "10.555", "USD", "new", "three decimal places"],
            ["M2", "Labor", "20.00", "XYZ", "new", "unknown currency code"],
            ["M3", "Parts", "1.234,56", "EUR", "new", "locale comma decimal"],
        ],
    )
    generated["invalid_mixed_currency_decimals.csv"] = p

    # 15. canary_rows.csv
    p = out_dir / "canary_rows.csv"
    _write_csv_rows(
        p,
        ["id", "category", "amount", "currency", "status", "note"],
        [
            ["CN1", "Parts", "14.50", "USD", "new", "CANARY_ROW_ACME_991"],
            ["CN2", "Labor", "25.00", "USD", "new", "Standard inspection"],
        ],
    )
    generated["canary_rows.csv"] = p

    return generated


# ---------------------------------------------------------------------------
# .deskpkg Builders (Valid + 17 Malformed Variants + Key Rotation)
# ---------------------------------------------------------------------------


def _default_payload_files(version: str = "1.0.0", extra_files: Optional[Dict[str, bytes]] = None) -> Dict[str, bytes]:
    filter_cfg = (
        {"field": "category", "operator": "equals", "optional": True}
        if version != "1.0.0"
        else None
    )
    footer_scope = "filtered" if version != "1.0.0" else "all"
    view_obj: Dict[str, Any] = {
        "id": "ledger",
        "component": "ReviewTable",
        "columns": ["category", "amountMinor", "status", "note"],
        "footer": {"aggregate": "sum", "field": "amountMinor", "scope": footer_scope},
    }
    if filter_cfg is not None:
        view_obj["filter"] = filter_cfg

    app_spec = {
        "specVersion": 1,
        "archetype": "review-table",
        "entity": "records",
        "fields": [
            {"id": "category", "type": "text"},
            {"id": "amountMinor", "type": "money", "currency": "USD", "scale": 2},
            {"id": "status", "type": "enum", "values": ["new", "approved", "hold"]},
            {"id": "note", "type": "text", "editable": True},
        ],
        "views": [view_obj],
        "actions": [{"id": "save-review", "kind": "update", "fields": ["status", "note"]}],
    }

    records_schema = {
        "entity": "records",
        "fields": app_spec["fields"],
    }

    index_html = (
        "<!doctype html>\n"
        "<html lang=\"en\">\n"
        "<head><meta charset=\"utf-8\"><title>CSV Review</title></head>\n"
        f"<body><main data-version=\"{version}\"><h1>CSV Review</h1></main></body>\n"
        "</html>\n"
    ).encode("utf-8")

    files: Dict[str, bytes] = {
        "app/index.html": index_html,
        "app/spec.json": (json.dumps(app_spec, indent=2) + "\n").encode("utf-8"),
        "assets/icon.png": build_minimal_png_bytes(16, 16),
        "schema/records.json": (json.dumps(records_schema, indent=2) + "\n").encode("utf-8"),
    }
    if extra_files:
        files.update(extra_files)
    return files


def _build_manifest_dict(
    *,
    app_id: str,
    name: str,
    version: str,
    publisher_key_id: str,
    payload_files: Dict[str, bytes],
    capabilities: Optional[List[str]] = None,
) -> Dict[str, Any]:
    file_entries = []
    for path in sorted(payload_files.keys()):
        data = payload_files[path]
        file_entries.append(
            {
                "path": path,
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
    # Intentionally preserve spec order (unsorted top-level keys) so JCS verification
    # exercises real canonical key sorting.
    return {
        "format": 1,
        "appId": app_id,
        "name": name,
        "version": version,
        "hostRange": ">=0.1.0 <0.2.0",
        "sdkMajor": 1,
        "entry": "app/index.html",
        "publisherKeyId": publisher_key_id,
        "data": {"family": "review", "minRead": 1, "writeVersion": 1},
        "capabilities": capabilities or ["records.read", "records.write", "file.import", "file.export"],
        "files": file_entries,
    }


def _write_deterministic_zip(
    out_path: Path,
    entries: Sequence[Tuple[str, bytes, Optional[int], int]],
    *,
    sort_entries: bool = True,
) -> None:
    """
    Write ZIP archive from sequence of (arcname, data_bytes, external_attr, compress_type).
    """
    out_path.parent.mkdir(parents=True, exist_ok=True)
    ordered = sorted(entries, key=lambda item: item[0].encode("ascii")) if sort_entries else list(entries)
    with zipfile.ZipFile(out_path, "w") as zf:
        for arcname, data, ext_attr, compress_type in ordered:
            zi = zipfile.ZipInfo(arcname, date_time=DETERMINISTIC_ZIP_DT)
            zi.compress_type = compress_type
            zi.create_system = 3  # Unix permissions preserved
            zi.external_attr = ext_attr if ext_attr is not None else (0o100644 << 16)
            zf.writestr(zi, data, compress_type=compress_type)


def build_valid_deskpkg(
    out_path: Path,
    *,
    app_id: str = DEFAULT_APP_ID,
    name: str = "CSV Review",
    version: str = "1.0.0",
    key_seed: bytes = PUBLISHER_A_SEED,
    extra_files: Optional[Dict[str, bytes]] = None,
    capabilities: Optional[List[str]] = None,
) -> Dict[str, Any]:
    kp = derive_ed25519_keypair(key_seed)
    pub_bytes = bytes.fromhex(kp["pub_hex"])
    payload_files = _default_payload_files(version=version, extra_files=extra_files)
    manifest = _build_manifest_dict(
        app_id=app_id,
        name=name,
        version=version,
        publisher_key_id=kp["key_id"],
        payload_files=payload_files,
        capabilities=capabilities,
    )
    canonical_manifest = canonicalize_jcs_bytes(manifest)
    release_digest = hashlib.sha256(canonical_manifest).hexdigest()
    sig_bytes = sign_ed25519(kp["seed_hex"], PACKAGE_SIGNING_DOMAIN + canonical_manifest)
    manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")

    entries: List[Tuple[str, bytes, Optional[int], int]] = [
        ("META-INF/publisher.pub", pub_bytes, None, zipfile.ZIP_DEFLATED),
        ("META-INF/signature.ed25519", sig_bytes, None, zipfile.ZIP_DEFLATED),
        ("manifest.json", manifest_bytes, None, zipfile.ZIP_DEFLATED),
    ]
    for path, data in payload_files.items():
        entries.append((path, data, None, zipfile.ZIP_DEFLATED))

    _write_deterministic_zip(out_path, entries, sort_entries=True)
    return {
        "path": str(out_path),
        "app_id": app_id,
        "version": version,
        "publisher_key_id": kp["key_id"],
        "publisher_pub_hex": kp["pub_hex"],
        "release_digest_sha256": release_digest,
        "signature_hex": sig_bytes.hex(),
        "canonical_manifest_bytes": canonical_manifest,
    }


def generate_bad_deskpkg(kind: str, out_path: Path) -> Path:
    """Build one of the 17 malformed .deskpkg variants deterministically."""
    if kind not in BAD_DESKPKG_KINDS:
        raise ValueError(f"Unknown bad_deskpkg kind {kind!r}; valid: {BAD_DESKPKG_KINDS}")

    out_path = Path(out_path)
    kp = derive_ed25519_keypair(PUBLISHER_A_SEED)
    pub_bytes = bytes.fromhex(kp["pub_hex"])

    def _assemble_signed(
        payload_files: Dict[str, bytes],
        *,
        sort_entries: bool = True,
        compress_type: int = zipfile.ZIP_DEFLATED,
        extra_raw_entries: Optional[List[Tuple[str, bytes, Optional[int], int]]] = None,
        override_manifest_bytes: Optional[bytes] = None,
        override_sig_bytes: Optional[bytes] = None,
        tamper_payload: Optional[Dict[str, bytes]] = None,
        keypair: Dict[str, str] = kp,
    ) -> None:
        pb = bytes.fromhex(keypair["pub_hex"])
        manifest = _build_manifest_dict(
            app_id=DEFAULT_APP_ID,
            name="CSV Review",
            version="1.0.0",
            publisher_key_id=keypair["key_id"],
            payload_files=payload_files,
        )
        canonical_manifest = canonicalize_jcs_bytes(manifest)
        sig_bytes = override_sig_bytes or sign_ed25519(
            keypair["seed_hex"], PACKAGE_SIGNING_DOMAIN + canonical_manifest
        )
        manifest_bytes = override_manifest_bytes or (json.dumps(manifest, indent=2) + "\n").encode("utf-8")

        final_payload = dict(payload_files)
        if tamper_payload:
            final_payload.update(tamper_payload)

        entries: List[Tuple[str, bytes, Optional[int], int]] = [
            ("META-INF/publisher.pub", pb, None, zipfile.ZIP_DEFLATED),
            ("META-INF/signature.ed25519", sig_bytes, None, zipfile.ZIP_DEFLATED),
            ("manifest.json", manifest_bytes, None, zipfile.ZIP_DEFLATED),
        ]
        for path, data in final_payload.items():
            entries.append((path, data, None, compress_type))
        if extra_raw_entries:
            entries.extend(extra_raw_entries)
        _write_deterministic_zip(out_path, entries, sort_entries=sort_entries)

    if kind == "zip_over_16mib":
        # 3 incompressible JS chunks of ~5.6 MiB each (<8 MiB/entry, ~16.8 MiB total < 64 MiB, >16 MiB zip)
        rng = random.Random(101)
        chunk_size = 5_650_000
        extras = {
            f"app/assets/blob_{i}.bin": rng.randbytes(chunk_size)
            for i in range(1, 4)
        }
        payload = _default_payload_files(extra_files=extras)
        _assemble_signed(payload, compress_type=zipfile.ZIP_STORED)
        assert out_path.stat().st_size > MAX_PACKAGE_BYTES
        return out_path

    if kind == "expanded_over_64mib":
        # 11 entries x 6.25 MiB = 68.75 MiB expanded (> 64 MiB), each < 8 MiB, ratio ~20:1 (< 100:1), zip ~3.6 MiB (< 16 MiB)
        rng = random.Random(202)
        chunk_parts = [rng.randbytes(1024) + (b"A" * 19456) for _ in range(320)]
        base_chunk = b"".join(chunk_parts)  # 6,553,600 B (6.25 MiB)
        extras = {f"app/assets/chunk_{i:02d}.js": base_chunk for i in range(1, 12)}
        payload = _default_payload_files(extra_files=extras)
        _assemble_signed(payload)
        assert out_path.stat().st_size < MAX_PACKAGE_BYTES
        with zipfile.ZipFile(out_path, "r") as zf:
            total_exp = sum(i.file_size for i in zf.infolist())
            assert total_exp > MAX_TOTAL_EXPANDED_BYTES
            for info in zf.infolist():
                assert info.file_size <= MAX_MEMBER_EXPANDED_BYTES
                if info.compress_size > 0:
                    assert (info.file_size / info.compress_size) <= MAX_EXPANSION_RATIO
        return out_path

    if kind == "entry_over_8mib":
        # 1 entry of 8 MiB + 1 B = 8,388,609 B, ratio ~20:1 (< 100:1), zip ~420 KiB (< 16 MiB)
        rng = random.Random(303)
        chunk_parts = [rng.randbytes(1024) + (b"B" * 19456) for _ in range(410)]
        oversized = b"".join(chunk_parts)[: MAX_MEMBER_EXPANDED_BYTES + 1]
        payload = _default_payload_files(extra_files={"app/assets/huge.js": oversized})
        _assemble_signed(payload)
        assert out_path.stat().st_size < MAX_PACKAGE_BYTES
        with zipfile.ZipFile(out_path, "r") as zf:
            info = zf.getinfo("app/assets/huge.js")
            assert info.file_size == MAX_MEMBER_EXPANDED_BYTES + 1
            assert (info.file_size / max(1, info.compress_size)) <= MAX_EXPANSION_RATIO
        return out_path

    if kind == "entries_over_1024":
        # 1,018 extra assets + 4 base files + 3 metadata = 1,025 entries (> 1,024)
        extras = {f"app/assets/m_{i:04d}.js": b"export const x = 1;\n" for i in range(1018)}
        payload = _default_payload_files(extra_files=extras)
        _assemble_signed(payload)
        with zipfile.ZipFile(out_path, "r") as zf:
            assert len(zf.namelist()) == 1025
        return out_path

    if kind == "ratio_over_100_to_1":
        # Highly compressible zero-filled 8,000,000-byte entry (<= 8 MiB entry, <= 16 MiB zip, > 100:1 ratio)
        zeros = b"\x00" * 8_000_000
        payload = _default_payload_files(extra_files={"app/assets/zeros.txt": zeros})
        _assemble_signed(payload)
        with zipfile.ZipFile(out_path, "r") as zf:
            info = zf.getinfo("app/assets/zeros.txt")
            assert info.file_size / max(1, info.compress_size) > MAX_EXPANSION_RATIO
        return out_path

    if kind == "path_traversal":
        payload = _default_payload_files()
        _assemble_signed(
            payload,
            extra_raw_entries=[("../escape", b"pwned", None, zipfile.ZIP_DEFLATED)],
        )
        return out_path

    if kind == "absolute_path":
        payload = _default_payload_files()
        _assemble_signed(
            payload,
            extra_raw_entries=[("/etc/passwd", b"root:x:0:0:root:/root:/bin/sh\n", None, zipfile.ZIP_DEFLATED)],
        )
        return out_path

    if kind == "symlink_entry":
        payload = _default_payload_files()
        _assemble_signed(
            payload,
            extra_raw_entries=[("app/link", b"/etc/passwd", 0o120777 << 16, zipfile.ZIP_STORED)],
        )
        return out_path

    if kind == "nested_zip":
        payload = _default_payload_files(extra_files={"app/assets/payload.zip": build_minimal_nested_zip_bytes()})
        _assemble_signed(payload)
        return out_path

    if kind == "case_collision":
        payload = _default_payload_files(extra_files={"app/Index.html": b"<html>collision</html>"})
        _assemble_signed(payload)
        return out_path

    if kind == "unsorted_entries":
        payload = _default_payload_files(
            extra_files={
                "app/z_last.js": b"// z\n",
                "app/a_first.js": b"// a\n",
            }
        )
        # Write in reverse order so ZIP directory is explicitly unsorted
        manifest = _build_manifest_dict(
            app_id=DEFAULT_APP_ID,
            name="CSV Review",
            version="1.0.0",
            publisher_key_id=kp["key_id"],
            payload_files=payload,
        )
        canonical_manifest = canonicalize_jcs_bytes(manifest)
        sig_bytes = sign_ed25519(kp["seed_hex"], PACKAGE_SIGNING_DOMAIN + canonical_manifest)
        manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
        entries: List[Tuple[str, bytes, Optional[int], int]] = [
            ("app/z_last.js", payload["app/z_last.js"], None, zipfile.ZIP_DEFLATED),
            ("app/a_first.js", payload["app/a_first.js"], None, zipfile.ZIP_DEFLATED),
            ("manifest.json", manifest_bytes, None, zipfile.ZIP_DEFLATED),
            ("META-INF/signature.ed25519", sig_bytes, None, zipfile.ZIP_DEFLATED),
            ("META-INF/publisher.pub", pub_bytes, None, zipfile.ZIP_DEFLATED),
        ]
        for path, data in payload.items():
            if path not in ("app/z_last.js", "app/a_first.js"):
                entries.append((path, data, None, zipfile.ZIP_DEFLATED))
        _write_deterministic_zip(out_path, entries, sort_entries=False)
        return out_path

    if kind == "duplicate_json_keys":
        payload = _default_payload_files()
        manifest = _build_manifest_dict(
            app_id=DEFAULT_APP_ID,
            name="CSV Review",
            version="1.0.0",
            publisher_key_id=kp["key_id"],
            payload_files=payload,
        )
        canonical_manifest = canonicalize_jcs_bytes(manifest)
        sig_bytes = sign_ed25519(kp["seed_hex"], PACKAGE_SIGNING_DOMAIN + canonical_manifest)
        raw_manifest = (json.dumps(manifest, indent=2) + "\n").replace(
            '"format": 1,', '"format": 1,\n  "format": 1,', 1
        )
        _assemble_signed(
            payload,
            override_manifest_bytes=raw_manifest.encode("utf-8"),
            override_sig_bytes=sig_bytes,
        )
        return out_path

    if kind == "unlisted_extra_member":
        payload = _default_payload_files()
        _assemble_signed(
            payload,
            extra_raw_entries=[("app/unlisted.js", b"console.log('unlisted');\n", None, zipfile.ZIP_DEFLATED)],
        )
        return out_path

    if kind == "tampered_file_hash":
        payload = _default_payload_files()
        tampered = b"<!doctype html><html><body>TAMPERED</body></html>\n"
        _assemble_signed(payload, tamper_payload={"app/index.html": tampered})
        return out_path

    if kind == "bad_ed25519_sig":
        payload = _default_payload_files()
        manifest = _build_manifest_dict(
            app_id=DEFAULT_APP_ID,
            name="CSV Review",
            version="1.0.0",
            publisher_key_id=kp["key_id"],
            payload_files=payload,
        )
        canonical_manifest = canonicalize_jcs_bytes(manifest)
        sig = bytearray(sign_ed25519(kp["seed_hex"], PACKAGE_SIGNING_DOMAIN + canonical_manifest))
        sig[0] ^= 0x01  # Flip 1 bit
        _assemble_signed(payload, override_sig_bytes=bytes(sig))
        return out_path

    if kind == "wrong_publisher_key":
        # Self-consistent signed package for same appId using Publisher B's key (fork/mismatch test)
        kp_b = derive_ed25519_keypair(PUBLISHER_B_SEED)
        payload = _default_payload_files(version="1.1.0")
        _assemble_signed(payload, keypair=kp_b)
        return out_path

    if kind == "binary_macho_member":
        payload = _default_payload_files(extra_files={"app/assets/helper.dylib": build_fake_macho_arm64_bytes()})
        _assemble_signed(payload)
        return out_path

    raise AssertionError(f"Unhandled bad_deskpkg kind: {kind}")


def build_key_rotation_statement(
    *,
    app_id: str = DEFAULT_APP_ID,
    old_seed: bytes = PUBLISHER_A_SEED,
    new_seed: bytes = PUBLISHER_B_SEED,
    sequence: int = 1,
    effective_release: str = "1.1.0",
) -> Dict[str, Any]:
    old_kp = derive_ed25519_keypair(old_seed)
    new_kp = derive_ed25519_keypair(new_seed)
    statement = {
        "format": 1,
        "appId": app_id,
        "newKey": new_kp["pub_hex"],
        "sequence": sequence,
        "effectiveRelease": effective_release,
    }
    canonical = canonicalize_jcs_bytes(statement)
    sig = sign_ed25519(old_kp["seed_hex"], KEY_ROTATION_SIGNING_DOMAIN + canonical)
    return {
        "statement": statement,
        "oldKeyId": old_kp["key_id"],
        "newKeyId": new_kp["key_id"],
        "canonical_jcs_utf8": canonical.decode("utf-8"),
        "canonical_jcs_hex": canonical.hex(),
        "signing_domain_hex": KEY_ROTATION_SIGNING_DOMAIN.hex(),
        "old_publisher_pub_hex": old_kp["pub_hex"],
        "new_publisher_pub_hex": new_kp["pub_hex"],
        "signature_ed25519_hex": sig.hex(),
    }


def generate_deskpkg_fixtures(out_dir: Path) -> Dict[str, Path]:
    """Generate valid .deskpkg bundles, key rotation proof, and all 17 bad .deskpkg variants."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    generated: Dict[str, Path] = {}

    v1_path = out_dir / "valid_minimal_v1.0.0.deskpkg"
    v1_meta = build_valid_deskpkg(v1_path, version="1.0.0", key_seed=PUBLISHER_A_SEED)
    generated["valid_minimal_v1.0.0.deskpkg"] = v1_path

    v11_path = out_dir / "valid_minimal_v1.1.0.deskpkg"
    v11_meta = build_valid_deskpkg(v11_path, version="1.1.0", key_seed=PUBLISHER_A_SEED)
    generated["valid_minimal_v1.1.0.deskpkg"] = v11_path

    v11_rot_path = out_dir / "valid_minimal_v1.1.0_rotated.deskpkg"
    v11_rot_meta = build_valid_deskpkg(v11_rot_path, version="1.1.0", key_seed=PUBLISHER_B_SEED)
    generated["valid_minimal_v1.1.0_rotated.deskpkg"] = v11_rot_path

    rotation_proof = build_key_rotation_statement()
    rot_path = out_dir / "key_rotation_v1_to_v2.json"
    rot_path.write_text(json.dumps(rotation_proof, indent=2) + "\n", encoding="utf-8")
    generated["key_rotation_v1_to_v2.json"] = rot_path

    meta_path = out_dir / "valid_packages_meta.json"
    meta_path.write_text(
        json.dumps(
            {
                "v1_0_0": {k: (Path(v).name if k == "path" else v) for k, v in v1_meta.items() if k != "canonical_manifest_bytes"},
                "v1_1_0": {k: (Path(v).name if k == "path" else v) for k, v in v11_meta.items() if k != "canonical_manifest_bytes"},
                "v1_1_0_rotated": {k: (Path(v).name if k == "path" else v) for k, v in v11_rot_meta.items() if k != "canonical_manifest_bytes"},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    generated["valid_packages_meta.json"] = meta_path

    bad_dir = out_dir / "bad"
    bad_dir.mkdir(parents=True, exist_ok=True)
    for kind in BAD_DESKPKG_KINDS:
        bad_path = bad_dir / f"{kind}.deskpkg"
        generate_bad_deskpkg(kind, bad_path)
        generated[f"bad/{kind}.deskpkg"] = bad_path

    return generated


# ---------------------------------------------------------------------------
# Golden Vectors Generator (RFC 8785 JCS + SHA-256 + Ed25519)
# ---------------------------------------------------------------------------


def build_jcs_ed25519_vectors() -> Dict[str, Any]:
    """Compute genuine RFC 8785 JCS + SHA-256 + Ed25519 vectors using Node node:crypto."""
    kp_a = derive_ed25519_keypair(PUBLISHER_A_SEED)
    kp_b = derive_ed25519_keypair(PUBLISHER_B_SEED)

    payload_v1 = _default_payload_files(version="1.0.0")
    manifest_v1 = _build_manifest_dict(
        app_id=DEFAULT_APP_ID,
        name="CSV Review",
        version="1.0.0",
        publisher_key_id=kp_a["key_id"],
        payload_files=payload_v1,
    )
    canon_v1 = canonicalize_jcs_bytes(manifest_v1)
    digest_v1 = hashlib.sha256(canon_v1).hexdigest()
    signing_input_v1 = PACKAGE_SIGNING_DOMAIN + canon_v1
    sig_v1 = sign_ed25519(kp_a["seed_hex"], signing_input_v1)
    assert verify_ed25519(bytes.fromhex(kp_a["pub_hex"]), signing_input_v1, sig_v1)

    payload_v11 = _default_payload_files(version="1.1.0")
    manifest_v11 = _build_manifest_dict(
        app_id=DEFAULT_APP_ID,
        name="CSV Review",
        version="1.1.0",
        publisher_key_id=kp_a["key_id"],
        payload_files=payload_v11,
    )
    canon_v11 = canonicalize_jcs_bytes(manifest_v11)
    digest_v11 = hashlib.sha256(canon_v11).hexdigest()
    signing_input_v11 = PACKAGE_SIGNING_DOMAIN + canon_v11
    sig_v11 = sign_ed25519(kp_a["seed_hex"], signing_input_v11)
    assert verify_ed25519(bytes.fromhex(kp_a["pub_hex"]), signing_input_v11, sig_v11)

    # RFC 8785 Section 3.2.3 edge case: UTF-16 sorting ("😀" U+1F600 -> 0xD83D 0xDE00 < "\uE000")
    jcs_edge_input = {
        "\ue000": "private_use_e000",
        "\U0001f600": "surrogate_pair_d83d",
        "z": -0.0,
        "a": 1e21,
        "b": 1e-7,
        "c": 1e-6,
        "ctrl": "line1\nline2\t\"q\"\\\x08\x0c\x01",
    }
    jcs_edge_canon = canonicalize_jcs_bytes(jcs_edge_input)

    # Cross-check JCS output against Node JSON.stringify for numbers & strings
    node_check_script = (
        "const v = JSON.parse(process.argv[1]);"
        "const keys = Object.keys(v).sort();"
        "const out = {}; for (const k of keys) out[k] = v[k];"
        "process.stdout.write(JSON.stringify(out));"
    )
    node_proc = subprocess.run(
        ["node", "-e", node_check_script, jcs_edge_canon.decode("utf-8")],
        capture_output=True,
        text=True,
        check=True,
    )
    assert node_proc.stdout == jcs_edge_canon.decode("utf-8"), (
        f"JCS mismatch vs Node: {jcs_edge_canon.decode('utf-8')!r} != {node_proc.stdout!r}"
    )

    # Negative vectors
    sig_without_domain = sign_ed25519(kp_a["seed_hex"], canon_v1)
    sig_flipped = bytearray(sig_v1)
    sig_flipped[0] ^= 0x01

    rotation_vec = build_key_rotation_statement()

    return {
        "schema_version": 1,
        "description": "Genuine RFC 8785 JCS, SHA-256, and Ed25519 golden vectors for Rust/TS cross-verification",
        "signing_domain": {
            "ascii": "AntropicApps.Package.v1\\0",
            "hex": PACKAGE_SIGNING_DOMAIN.hex(),
        },
        "test_keys": {
            "publisher_a": {
                "pub_hex": kp_a["pub_hex"],
                "pub_spki_der_hex": kp_a["pub_spki_der_hex"],
                "key_id_sha256": kp_a["key_id"],
            },
            "publisher_b": {
                "pub_hex": kp_b["pub_hex"],
                "pub_spki_der_hex": kp_b["pub_spki_der_hex"],
                "key_id_sha256": kp_b["key_id"],
            },
        },
        "vectors": {
            "manifest_csv_review_v1_0_0": {
                "input_manifest": manifest_v1,
                "canonical_jcs_utf8": canon_v1.decode("utf-8"),
                "canonical_jcs_hex": canon_v1.hex(),
                "release_digest_sha256": digest_v1,
                "signing_input_hex": signing_input_v1.hex(),
                "publisher_pub_hex": kp_a["pub_hex"],
                "publisher_pub_spki_der_hex": kp_a["pub_spki_der_hex"],
                "publisher_key_id": kp_a["key_id"],
                "signature_ed25519_hex": sig_v1.hex(),
            },
            "manifest_csv_review_v1_1_0": {
                "input_manifest": manifest_v11,
                "canonical_jcs_utf8": canon_v11.decode("utf-8"),
                "canonical_jcs_hex": canon_v11.hex(),
                "release_digest_sha256": digest_v11,
                "signing_input_hex": signing_input_v11.hex(),
                "publisher_pub_hex": kp_a["pub_hex"],
                "publisher_pub_spki_der_hex": kp_a["pub_spki_der_hex"],
                "publisher_key_id": kp_a["key_id"],
                "signature_ed25519_hex": sig_v11.hex(),
            },
            "jcs_utf16_and_number_edges": {
                "input_json": jcs_edge_input,
                "canonical_jcs_utf8": jcs_edge_canon.decode("utf-8"),
                "canonical_jcs_hex": jcs_edge_canon.hex(),
                "sha256": hashlib.sha256(jcs_edge_canon).hexdigest(),
            },
            "key_rotation_statement": rotation_vec,
        },
        "negative_vectors": {
            "missing_domain_prefix_sig_hex": sig_without_domain.hex(),
            "flipped_bit_sig_hex": bytes(sig_flipped).hex(),
            "duplicate_json_key_raw": '{"format":1,"format":1}',
            "wrong_publisher_key_id": kp_b["key_id"],
        },
    }


def generate_vectors(out_dir: Path) -> Dict[str, Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    generated: Dict[str, Path] = {}

    vec_data = build_jcs_ed25519_vectors()
    jcs_path = out_dir / "jcs_ed25519_vectors.json"
    jcs_path.write_text(json.dumps(vec_data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    generated["jcs_ed25519_vectors.json"] = jcs_path

    # Copy static AppSpec & DesktopHost golden vectors if invoked into a custom out_dir
    static_gv_dir = Path(__file__).resolve().parent / "golden_vectors"
    for fname in ("appspec_v1_valid.json", "appspec_v1_invalid.json", "desktop_host_vectors.json"):
        src = static_gv_dir / fname
        dst = out_dir / fname
        if src.exists() and src.resolve() != dst.resolve():
            shutil.copy2(src, dst)
        if dst.exists():
            generated[fname] = dst

    return generated


def generate_all(out_dir: Path, kind: str = "all") -> Dict[str, Dict[str, str]]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    summary: Dict[str, Dict[str, str]] = {}

    if kind in ("all", "csv"):
        csv_map = generate_csv_fixtures(out_dir / "csv")
        summary["csv"] = {k: str(v) for k, v in csv_map.items()}

    if kind in ("all", "deskpkg"):
        pkg_map = generate_deskpkg_fixtures(out_dir / "deskpkg")
        summary["deskpkg"] = {k: str(v) for k, v in pkg_map.items()}

    if kind in ("all", "vectors"):
        vec_map = generate_vectors(out_dir / "vectors")
        summary["vectors"] = {k: str(v) for k, v in vec_map.items()}

    return summary


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic E2E fixture & golden vector generator for Antropic_Apps."
    )
    parser.add_argument("--out-dir", required=True, help="Target output directory")
    parser.add_argument(
        "--kind",
        choices=("all", "csv", "deskpkg", "vectors"),
        default="all",
        help="Fixture category to generate (default: all)",
    )
    args = parser.parse_args(argv)
    summary = generate_all(Path(args.out_dir), kind=args.kind)
    print(json.dumps({"status": "ok", "out_dir": args.out_dir, "kind": args.kind, "counts": {k: len(v) for k, v in summary.items()}}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
