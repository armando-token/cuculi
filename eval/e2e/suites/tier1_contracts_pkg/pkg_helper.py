#!/usr/bin/env python3
"""
Opaque-box E2E fixture builder & ZIP structure inspector for tier1_contracts_pkg.
Uses eval/e2e/fixtures/generate_fixtures.py and Python stdlib only.
Never implements SUT validation logic.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import random
import struct
import sys
import zipfile
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

E2E_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(E2E_ROOT / "fixtures"))

import generate_fixtures as gf  # noqa: E402


def _make_png_with_ihdr_dims(width: int, height: int) -> bytes:
    """Create a PNG with valid IHDR dimensions (without allocating pixel buffer)."""
    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(b"\x00\x00\x00\x00\x00", level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", idat)
        + _chunk(b"IEND", b"")
    )


def _assemble_custom_pkg(
    out_path: Path,
    *,
    payload_files: Dict[str, bytes],
    app_id: str = gf.DEFAULT_APP_ID,
    name: str = "CSV Review",
    version: str = "1.0.0",
    host_range: str = ">=0.1.0 <0.2.0",
    pkg_format: int = 1,
    sdk_major: int = 1,
    data_family: str = "review",
    min_read: int = 1,
    write_version: int = 1,
    capabilities: Optional[List[str]] = None,
    key_seed: bytes = gf.PUBLISHER_A_SEED,
    override_publisher_key_id: Optional[str] = None,
    extra_manifest_entries: Optional[List[Dict[str, Any]]] = None,
    extra_raw_entries: Optional[List[Tuple[str, bytes, Optional[int], int]]] = None,
    sort_entries: bool = True,
    compress_type: int = zipfile.ZIP_DEFLATED,
    omit_domain_prefix_sig: bool = False,
) -> Dict[str, Any]:
    kp = gf.derive_ed25519_keypair(key_seed)
    pub_bytes = bytes.fromhex(kp["pub_hex"])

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
    if extra_manifest_entries:
        file_entries.extend(extra_manifest_entries)
        file_entries.sort(key=lambda x: x["path"])

    manifest = {
        "format": pkg_format,
        "appId": app_id,
        "name": name,
        "version": version,
        "hostRange": host_range,
        "sdkMajor": sdk_major,
        "entry": "app/index.html",
        "publisherKeyId": override_publisher_key_id or kp["key_id"],
        "data": {
            "family": data_family,
            "minRead": min_read,
            "writeVersion": write_version,
        },
        "capabilities": capabilities
        if capabilities is not None
        else ["records.read", "records.write", "file.import", "file.export"],
        "files": file_entries,
    }

    canonical_manifest = gf.canonicalize_jcs_bytes(manifest)
    signing_msg = (
        canonical_manifest
        if omit_domain_prefix_sig
        else (gf.PACKAGE_SIGNING_DOMAIN + canonical_manifest)
    )
    sig_bytes = gf.sign_ed25519(kp["seed_hex"], signing_msg)
    manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")

    entries: List[Tuple[str, bytes, Optional[int], int]] = [
        ("META-INF/publisher.pub", pub_bytes, None, zipfile.ZIP_DEFLATED),
        ("META-INF/signature.ed25519", sig_bytes, None, zipfile.ZIP_DEFLATED),
        ("manifest.json", manifest_bytes, None, zipfile.ZIP_DEFLATED),
    ]
    for path, data in payload_files.items():
        entries.append((path, data, None, compress_type))
    if extra_raw_entries:
        entries.extend(extra_raw_entries)

    gf._write_deterministic_zip(out_path, entries, sort_entries=sort_entries)
    return {
        "path": str(out_path),
        "release_digest_sha256": hashlib.sha256(canonical_manifest).hexdigest(),
        "publisher_key_id": manifest["publisherKeyId"],
        "publisher_pub_hex": kp["pub_hex"],
        "signature_hex": sig_bytes.hex(),
    }


def _patch_spoofed_zip_bomb(pkg_path: Path, target_member: str, spoofed_uncompressed: int) -> None:
    """Patch local file header and central directory uncompressed size for target_member."""
    data = bytearray(pkg_path.read_bytes())
    name_bytes = target_member.encode("ascii")

    # Find End of Central Directory (PK\x05\x06)
    eocd_off = data.rfind(b"PK\x05\x06")
    if eocd_off < 0:
        raise RuntimeError("EOCD not found")
    cd_offset = struct.unpack_from("<I", data, eocd_off + 16)[0]
    cd_entries = struct.unpack_from("<H", data, eocd_off + 10)[0]

    pos = cd_offset
    found = False
    for _ in range(cd_entries):
        if data[pos : pos + 4] != b"PK\x01\x02":
            raise RuntimeError("Invalid CD signature")
        fname_len, extra_len, comment_len = struct.unpack_from("<HHH", data, pos + 28)
        local_off = struct.unpack_from("<I", data, pos + 42)[0]
        entry_name = bytes(data[pos + 46 : pos + 46 + fname_len])
        if entry_name == name_bytes:
            # Patch CD uncompressed size at offset +24
            struct.pack_into("<I", data, pos + 24, spoofed_uncompressed)
            # Patch Local File Header uncompressed size at offset +22
            if data[local_off : local_off + 4] != b"PK\x03\x04":
                raise RuntimeError("Invalid LFH signature")
            lfh_flags = struct.unpack_from("<H", data, local_off + 6)[0]
            if (lfh_flags & 0x08) == 0:
                struct.pack_into("<I", data, local_off + 22, spoofed_uncompressed)
            found = True
            break
        pos += 46 + fname_len + extra_len + comment_len

    if not found:
        raise RuntimeError(f"Member {target_member} not found in ZIP")
    pkg_path.write_bytes(bytes(data))


def cmd_gen_valid(args: argparse.Namespace) -> None:
    out_path = Path(args.out)
    extra: Dict[str, bytes] = {}
    if args.all_allowlisted:
        extra.update(
            {
                "app/assets/runtime.js": b"export const ok = true;\n",
                "notices/THIRD_PARTY.txt": b"MIT License\n",
                "sbom.cdx.json": json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5"}).encode("utf-8"),
                "src/main.ts": b"export const appName = 'CSV Review';\n",
            }
        )
    if args.nested_dirs:
        extra.update(
            {
                "app/assets/nested/widget.js": b"export const widget = 1;\n",
                "notices/licenses/mit.txt": b"Permission is hereby granted...\n",
                "src/views/SummaryBanner.ts": b"export const banner = 'ok';\n",
            }
        )
    payload = gf._default_payload_files(version=args.version, extra_files=extra or None)
    if args.icon_width and args.icon_height:
        if args.icon_width <= 4096 and args.icon_height <= 4096:
            payload["assets/icon.png"] = gf.build_minimal_png_bytes(args.icon_width, args.icon_height)
        else:
            payload["assets/icon.png"] = _make_png_with_ihdr_dims(args.icon_width, args.icon_height)

    meta = _assemble_custom_pkg(
        out_path,
        payload_files=payload,
        version=args.version,
        host_range=args.host_range,
        data_family=args.data_family,
        min_read=args.min_read,
        write_version=args.write_version,
    )
    print(json.dumps(meta))


def cmd_gen_boundary(args: argparse.Namespace) -> None:
    out_path = Path(args.out)
    kind = args.kind
    if kind == "exact_1024_entries":
        # 4 default files + 1017 assets + 3 envelope = 1024 entries
        extras = {f"app/assets/m_{i:04d}.js": b"export const x = 1;\n" for i in range(1017)}
        payload = gf._default_payload_files(extra_files=extras)
        meta = _assemble_custom_pkg(out_path, payload_files=payload)
    elif kind == "exact_8mib_entry":
        rng = random.Random(701)
        # 8,388,608 bytes (exact 8 MiB) with ~20:1 ratio (< 100:1)
        chunk_parts = [rng.randbytes(1024) + (b"C" * 19456) for _ in range(410)]
        exact_8mib = b"".join(chunk_parts)[: gf.MAX_MEMBER_EXPANDED_BYTES]
        assert len(exact_8mib) == gf.MAX_MEMBER_EXPANDED_BYTES
        payload = gf._default_payload_files(extra_files={"app/assets/exact8m.js": exact_8mib})
        meta = _assemble_custom_pkg(out_path, payload_files=payload)
    elif kind == "near_64mib_expanded":
        # 7 x 8 MiB + 1 x 8,000,000 B = 66,722,816 B + base (~1.6 KiB) <= 64 MiB (67,108,864 B)
        rng = random.Random(702)
        chunk_parts = [rng.randbytes(1024) + (b"D" * 19456) for _ in range(410)]
        eight_mib = b"".join(chunk_parts)[: gf.MAX_MEMBER_EXPANDED_BYTES]
        extras = {f"app/assets/seg_{i}.js": eight_mib for i in range(7)}
        extras["app/assets/seg_7.js"] = eight_mib[:8_000_000]
        payload = gf._default_payload_files(extra_files=extras)
        total_exp = sum(len(v) for v in payload.values())
        assert total_exp <= gf.MAX_TOTAL_EXPANDED_BYTES
        meta = _assemble_custom_pkg(out_path, payload_files=payload)
    elif kind == "near_16mib_zip":
        # ~15.2 MiB compressed (stored random chunks <= 8 MiB/entry, <= 16 MiB total zip)
        rng = random.Random(703)
        extras = {f"app/assets/r_{i}.txt": rng.randbytes(5_000_000) for i in range(3)}
        payload = gf._default_payload_files(extra_files=extras)
        meta = _assemble_custom_pkg(out_path, payload_files=payload, compress_type=zipfile.ZIP_STORED)
        assert out_path.stat().st_size <= gf.MAX_PACKAGE_BYTES
    else:
        raise ValueError(f"Unknown boundary kind: {kind}")
    print(json.dumps(meta))


def cmd_gen_bad(args: argparse.Namespace) -> None:
    out_path = Path(args.out)
    kind = args.kind

    if kind in gf.BAD_DESKPKG_KINDS:
        gf.generate_bad_deskpkg(kind, out_path)
        print(json.dumps({"path": str(out_path), "kind": kind}))
        return

    base = gf._default_payload_files()

    if kind == "missing_manifest_member":
        _assemble_custom_pkg(
            out_path,
            payload_files=base,
            extra_manifest_entries=[
                {
                    "path": "app/missing.js",
                    "bytes": 12,
                    "sha256": hashlib.sha256(b"missing file").hexdigest(),
                }
            ],
        )
    elif kind == "backslash_path":
        _assemble_custom_pkg(
            out_path,
            payload_files=base,
            extra_raw_entries=[(r"app\evil.js", b"// backslash\n", None, zipfile.ZIP_DEFLATED)],
        )
    elif kind == "non_ascii_path":
        # Build ZIP directly with UTF-8 sorted entries so non-ASCII entry is actually written
        entries: List[Tuple[str, bytes, Optional[int], int]] = []
        kp = gf.derive_ed25519_keypair(gf.PUBLISHER_A_SEED)
        pub_bytes = bytes.fromhex(kp["pub_hex"])
        payload_with_non_ascii = dict(base)
        payload_with_non_ascii["app/caf\u00e9.js"] = b"// non-ascii\n"
        file_entries = [
            {"path": p, "bytes": len(d), "sha256": hashlib.sha256(d).hexdigest()}
            for p, d in sorted(payload_with_non_ascii.items())
        ]
        manifest = gf._build_manifest_dict(
            app_id=gf.DEFAULT_APP_ID,
            name="CSV Review",
            version="1.0.0",
            publisher_key_id=kp["key_id"],
            payload_files=payload_with_non_ascii,
        )
        manifest["files"] = file_entries
        canon = gf.canonicalize_jcs_bytes(manifest)
        sig = gf.sign_ed25519(kp["seed_hex"], gf.PACKAGE_SIGNING_DOMAIN + canon)
        entries.append(("META-INF/publisher.pub", pub_bytes, None, zipfile.ZIP_DEFLATED))
        entries.append(("META-INF/signature.ed25519", sig, None, zipfile.ZIP_DEFLATED))
        entries.append(("manifest.json", (json.dumps(manifest, indent=2) + "\n").encode("utf-8"), None, zipfile.ZIP_DEFLATED))
        for p, d in sorted(payload_with_non_ascii.items()):
            entries.append((p, d, None, zipfile.ZIP_DEFLATED))
        entries.sort(key=lambda item: item[0].encode("utf-8"))
        gf._write_deterministic_zip(out_path, entries, sort_entries=False)
    elif kind == "tampered_same_len_hash":
        tampered = bytearray(base["app/index.html"])
        tampered[len(tampered) - 10] ^= 0x01
        assert len(tampered) == len(base["app/index.html"])
        kp = gf.derive_ed25519_keypair(gf.PUBLISHER_A_SEED)
        pub_bytes = bytes.fromhex(kp["pub_hex"])
        manifest = gf._build_manifest_dict(
            app_id=gf.DEFAULT_APP_ID,
            name="CSV Review",
            version="1.0.0",
            publisher_key_id=kp["key_id"],
            payload_files=base,
        )
        canon = gf.canonicalize_jcs_bytes(manifest)
        sig = gf.sign_ed25519(kp["seed_hex"], gf.PACKAGE_SIGNING_DOMAIN + canon)
        tampered_payload = dict(base)
        tampered_payload["app/index.html"] = bytes(tampered)
        entries = [
            ("META-INF/publisher.pub", pub_bytes, None, zipfile.ZIP_DEFLATED),
            ("META-INF/signature.ed25519", sig, None, zipfile.ZIP_DEFLATED),
            ("manifest.json", (json.dumps(manifest, indent=2) + "\n").encode("utf-8"), None, zipfile.ZIP_DEFLATED),
        ] + [(p, d, None, zipfile.ZIP_DEFLATED) for p, d in tampered_payload.items()]
        gf._write_deterministic_zip(out_path, entries, sort_entries=True)
    elif kind == "sig_missing_domain_prefix":
        _assemble_custom_pkg(out_path, payload_files=base, omit_domain_prefix_sig=True)
    elif kind == "wrong_publisher_key_id":
        kp_b = gf.derive_ed25519_keypair(gf.PUBLISHER_B_SEED)
        _assemble_custom_pkg(out_path, payload_files=base, override_publisher_key_id=kp_b["key_id"])
    elif kind == "spoofed_header_zip_bomb":
        zeros = b"\x00" * 8_000_000
        payload = gf._default_payload_files(extra_files={"app/assets/bomb.txt": zeros})
        _assemble_custom_pkg(out_path, payload_files=payload)
        _patch_spoofed_zip_bomb(out_path, "app/assets/bomb.txt", 1024)
    elif kind == "fifo_entry":
        _assemble_custom_pkg(
            out_path,
            payload_files=base,
            extra_raw_entries=[("app/pipe", b"", 0o010644 << 16, zipfile.ZIP_STORED)],
        )
    elif kind == "ds_store_entry":
        _assemble_custom_pkg(
            out_path,
            payload_files=base,
            extra_raw_entries=[("app/.DS_Store", b"Bud1", None, zipfile.ZIP_DEFLATED)],
        )
    elif kind == "macosx_entry":
        _assemble_custom_pkg(
            out_path,
            payload_files=base,
            extra_raw_entries=[("__MACOSX/app/._index.html", b"AppleDouble", None, zipfile.ZIP_DEFLATED)],
        )
    elif kind == "ext_node_entry":
        payload = gf._default_payload_files(extra_files={"app/assets/native.node": b"\x00"})
        _assemble_custom_pkg(out_path, payload_files=payload)
    elif kind == "ext_wasm_entry":
        payload = gf._default_payload_files(extra_files={"app/assets/mod.wasm": b"\x00asm\x01\x00\x00\x00"})
        _assemble_custom_pkg(out_path, payload_files=payload)
    elif kind == "ext_pkg_entry":
        payload = gf._default_payload_files(extra_files={"app/assets/inst.pkg": b"xar!"})
        _assemble_custom_pkg(out_path, payload_files=payload)
    elif kind == "ext_dmg_entry":
        payload = gf._default_payload_files(extra_files={"app/assets/disk.dmg": b"koly"})
        _assemble_custom_pkg(out_path, payload_files=payload)
    elif kind == "png_bomb_50000x50000":
        payload = gf._default_payload_files()
        payload["assets/icon.png"] = _make_png_with_ihdr_dims(50000, 50000)
        _assemble_custom_pkg(out_path, payload_files=payload)
    elif kind == "png_corrupt_header":
        payload = gf._default_payload_files()
        payload["assets/icon.png"] = b"NOT_A_VALID_PNG_HEADER_0123456789"
        _assemble_custom_pkg(out_path, payload_files=payload)
    elif kind == "format_2":
        _assemble_custom_pkg(out_path, payload_files=base, pkg_format=2)
    elif kind == "sdk_major_2":
        _assemble_custom_pkg(out_path, payload_files=base, sdk_major=2)
    elif kind == "host_range_or":
        _assemble_custom_pkg(out_path, payload_files=base, host_range=">=0.1.0 || >=0.2.0")
    elif kind.startswith("deferred_cap_"):
        cap_map = {
            "deferred_cap_shell_exec": "shell.exec",
            "deferred_cap_native_dylib": "native.dylib",
            "deferred_cap_wasi_worker": "wasi.worker",
            "deferred_cap_connector": "connector.unattended_write",
            "deferred_cap_sync": "sync.cloud",
        }
        _assemble_custom_pkg(out_path, payload_files=base, capabilities=["records.read", cap_map[kind]])
    else:
        raise ValueError(f"Unknown bad kind: {kind}")

    print(json.dumps({"path": str(out_path), "kind": kind}))


def cmd_inspect_zip(args: argparse.Namespace) -> None:
    pkg_path = Path(args.pkg)
    with zipfile.ZipFile(pkg_path, "r") as zf:
        names = zf.namelist()
        manifest_raw = zf.read("manifest.json").decode("utf-8")
        manifest = json.loads(manifest_raw)
        declared_paths = [f["path"] for f in manifest["files"]]
        envelope_set = {"manifest.json", "META-INF/publisher.pub", "META-INF/signature.ed25519"}
        outside_files = [n for n in names if n not in set(declared_paths)]
        sorted_ascii = names == sorted(names, key=lambda s: s.encode("ascii"))
        all_ascii = all(all(ord(c) < 128 for c in n) and "\\" not in n for n in names)
        print(
            json.dumps(
                {
                    "entryCount": len(names),
                    "sortedAscii": sorted_ascii,
                    "allAsciiForwardSlash": all_ascii,
                    "outsideFiles": sorted(outside_files),
                    "exactThreeEnvelope": set(outside_files) == envelope_set,
                    "declaredCount": len(declared_paths),
                    "manifest": manifest,
                }
            )
        )


def cmd_extract_envelope(args: argparse.Namespace) -> None:
    pkg_path = Path(args.pkg)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(pkg_path, "r") as zf:
        (out_dir / "manifest.json").write_bytes(zf.read("manifest.json"))
        pub_raw = zf.read("META-INF/publisher.pub")
        sig_raw = zf.read("META-INF/signature.ed25519")
        (out_dir / "publisher.pub.hex").write_text(pub_raw.hex(), encoding="utf-8")
        (out_dir / "signature.ed25519.hex").write_text(sig_raw.hex(), encoding="utf-8")
    print(json.dumps({"ok": True, "outDir": str(out_dir)}))


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_val = sub.add_parser("gen-valid")
    p_val.add_argument("--out", required=True)
    p_val.add_argument("--version", default="1.0.0")
    p_val.add_argument("--host-range", default=">=0.1.0 <0.2.0")
    p_val.add_argument("--data-family", default="review")
    p_val.add_argument("--min-read", type=int, default=1)
    p_val.add_argument("--write-version", type=int, default=1)
    p_val.add_argument("--all-allowlisted", action="store_true")
    p_val.add_argument("--nested-dirs", action="store_true")
    p_val.add_argument("--icon-width", type=int, default=0)
    p_val.add_argument("--icon-height", type=int, default=0)

    p_bnd = sub.add_parser("gen-boundary")
    p_bnd.add_argument("--kind", required=True)
    p_bnd.add_argument("--out", required=True)

    p_bad = sub.add_parser("gen-bad")
    p_bad.add_argument("--kind", required=True)
    p_bad.add_argument("--out", required=True)

    p_ins = sub.add_parser("inspect-zip")
    p_ins.add_argument("pkg")

    p_ext = sub.add_parser("extract-envelope")
    p_ext.add_argument("pkg")
    p_ext.add_argument("out_dir")

    args = parser.parse_args()
    if args.cmd == "gen-valid":
        cmd_gen_valid(args)
    elif args.cmd == "gen-boundary":
        cmd_gen_boundary(args)
    elif args.cmd == "gen-bad":
        cmd_gen_bad(args)
    elif args.cmd == "inspect-zip":
        cmd_inspect_zip(args)
    elif args.cmd == "extract-envelope":
        cmd_extract_envelope(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
