#!/usr/bin/env python3
"""Multimodal referee calibration pilot (referee-30) & deterministic failure override evaluator."""

from __future__ import annotations

import csv
import json
import struct
import tempfile
import uuid
import zlib
from decimal import Decimal
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from common_record import repo_root, resolve_bin, run_cmd


def evaluate_triples(triples: List[Dict[str, Any]]) -> Dict[str, Any]:
    evaluated: List[Dict[str, Any]] = []
    det_failures = 0
    agreements = 0
    for idx, t in enumerate(triples, start=1):
        item = dict(t)
        det_pass = bool(item.get("deterministic_pass", False))
        ref_verdict = str(item.get("referee_verdict", "FAIL")).upper()
        if not det_pass:
            # Deterministic failure ALWAYS forces FAIL regardless of multimodal referee verdict
            item["final_verdict"] = "FAIL"
            item["override_applied"] = ref_verdict == "PASS"
            det_failures += 1
        else:
            item["final_verdict"] = "PASS" if ref_verdict == "PASS" else "FAIL"
            item["override_applied"] = False
        if bool(item.get("agrees_with_human", False)):
            agreements += 1
        evaluated.append(item)

    return {
        "evaluated": evaluated,
        "total": len(evaluated),
        "agreements": agreements,
        "deterministic_failures": det_failures,
    }


def _compute_csv_oracle(
    csv_path: Path,
    *,
    delimiter: str = ",",
    mapping: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Independent Python csv + Decimal exact minor-unit oracle (zero broker code shared)."""
    cat_col = (mapping or {}).get("categoryColumn") or "category"
    amt_col = (mapping or {}).get("amountColumn") or "amount"
    cur_col = (mapping or {}).get("currencyColumn") or "currency"
    def_cur = (mapping or {}).get("defaultCurrency") or "USD"

    all_count = 0
    all_minor = 0
    by_cat_count: Dict[str, int] = {}
    by_cat_minor: Dict[str, int] = {}
    currencies: set = set()

    with csv_path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f, delimiter=delimiter)
        for row in reader:
            cat = (row.get(cat_col) or "").strip()
            amt_raw = (row.get(amt_col) or "0").strip()
            cur = (row.get(cur_col) or def_cur).strip() or def_cur
            minor = int((Decimal(amt_raw) * Decimal(100)).to_integral_exact())
            all_count += 1
            all_minor += minor
            currencies.add(cur)
            by_cat_count[cat] = by_cat_count.get(cat, 0) + 1
            by_cat_minor[cat] = by_cat_minor.get(cat, 0) + minor

    return {
        "all_count": all_count,
        "all_minor": str(all_minor),
        "by_cat_count": by_cat_count,
        "by_cat_minor": {k: str(v) for k, v in by_cat_minor.items()},
        "currency": next(iter(currencies)) if len(currencies) == 1 else "USD",
    }


def _format_minor_units(amount_minor_str: str, currency: str = "USD") -> str:
    val = int(amount_minor_str)
    neg = val < 0
    abs_val = -val if neg else val
    whole = abs_val // 100
    frac = abs_val % 100
    prefix = "-" if neg else ""
    sym_map = {"USD": "$", "EUR": "€", "GBP": "£", "JPY": "¥"}
    sym = sym_map.get(currency)
    if sym is not None:
        return f"{prefix}{sym}{whole}.{frac:02d}"
    return f"{prefix}{currency} {whole}.{frac:02d}"


def _paeth_predictor(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _decode_png_rgb(png_path: Path) -> Tuple[int, int, List[bytes]]:
    """Pure Python stdlib PNG decoder returning (width, height, list_of_rgb_rows)."""
    data = png_path.read_bytes()
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError(f"Invalid PNG signature in {png_path}")

    pos = 8
    width = height = 0
    bit_depth = color_type = interlace = 0
    idat_chunks: List[bytes] = []

    while pos + 8 <= len(data):
        length, ctype = struct.unpack(">I4s", data[pos:pos + 8])
        chunk_data = data[pos + 8:pos + 8 + length]
        pos += 12 + length
        if ctype == b"IHDR":
            width, height, bit_depth, color_type, _comp, _filt, interlace = struct.unpack(">IIBBBBB", chunk_data)
        elif ctype == b"IDAT":
            idat_chunks.append(chunk_data)
        elif ctype == b"IEND":
            break

    if bit_depth != 8 or interlace != 0 or color_type not in (2, 6):
        raise ValueError(f"Unsupported PNG format in {png_path}: bit_depth={bit_depth}, color_type={color_type}, interlace={interlace}")

    bpp = 3 if color_type == 2 else 4
    stride = width * bpp
    raw = zlib.decompress(b"".join(idat_chunks))

    rows: List[bytes] = []
    prev_row = bytearray(stride)
    idx = 0
    for _y in range(height):
        ftype = raw[idx]
        idx += 1
        scan = bytearray(raw[idx:idx + stride])
        idx += stride
        if ftype == 1:  # Sub
            for i in range(bpp, stride):
                scan[i] = (scan[i] + scan[i - bpp]) & 0xFF
        elif ftype == 2:  # Up
            for i in range(stride):
                scan[i] = (scan[i] + prev_row[i]) & 0xFF
        elif ftype == 3:  # Average
            for i in range(stride):
                left = scan[i - bpp] if i >= bpp else 0
                scan[i] = (scan[i] + ((left + prev_row[i]) >> 1)) & 0xFF
        elif ftype == 4:  # Paeth
            for i in range(stride):
                left = scan[i - bpp] if i >= bpp else 0
                up = prev_row[i]
                up_left = prev_row[i - bpp] if i >= bpp else 0
                scan[i] = (scan[i] + _paeth_predictor(left, up, up_left)) & 0xFF

        if bpp == 4:
            rgb = bytearray(width * 3)
            rgb[0::3] = scan[0::4]
            rgb[1::3] = scan[1::4]
            rgb[2::3] = scan[2::4]
            rows.append(bytes(rgb))
        else:
            rows.append(bytes(scan))
        prev_row = scan

    return width, height, rows


def _analyze_single_png(png_path: Path) -> Dict[str, Any]:
    """Inspect real rendered RGB pixel buffers of a screenshot without any case metadata."""
    w, h, rows = _decode_png_rgb(png_path)
    x_lo = int(w * 0.05)
    x_hi = int(w * 0.95)
    sample_step = 4

    total_samples = 0
    luma_sum = 0
    light_samples = 0

    for y in range(0, h, 2):
        row = rows[y]
        for x in range(x_lo, x_hi, sample_step):
            off = x * 3
            r, g, b = row[off], row[off + 1], row[off + 2]
            luma = (r * 299 + g * 587 + b * 114) // 1000
            luma_sum += luma
            total_samples += 1
            if luma >= 210:
                light_samples += 1

    mean_luma = luma_sum / max(1, total_samples)
    light_frac = light_samples / max(1, total_samples)

    # Scan y below header/toolbar/status banner (~23% height downward) for table structure
    y_start = int(h * 0.23)
    y_end = h - 2

    footer_bg_rows: List[int] = []
    ink_rows_by_y: Dict[int, int] = {}

    for y in range(y_start, y_end):
        row = rows[y]
        dark_px = 0
        footer_bg_px = 0
        span_samples = 0
        for x in range(x_lo, x_hi, 2):
            off = x * 3
            r, g, b = row[off], row[off + 1], row[off + 2]
            span_samples += 1
            luma = (r * 299 + g * 587 + b * 114) // 1000
            if luma < 175:
                dark_px += 1
            # Strictly --bg-footer: #eef2f7 (238, 242, 247), distinct from --bg-subtle: #f1f5f9 (241, 245, 249)
            if 232 <= r <= 240 and 236 <= g <= 245 and 242 <= b <= 250:
                footer_bg_px += 1

        ink_rows_by_y[y] = dark_px
        if span_samples > 0 and (footer_bg_px / span_samples) >= 0.45:
            footer_bg_rows.append(y)

    # Cluster footer_bg_rows into contiguous bands
    footer_bands: List[Tuple[int, int]] = []
    for y in footer_bg_rows:
        if not footer_bands or (y - footer_bands[-1][1]) >= 4:
            footer_bands.append((y, y))
        else:
            footer_bands[-1] = (footer_bands[-1][0], y)

    valid_footer_bands = [b for b in footer_bands if (b[1] - b[0] + 1) >= 12]
    has_visible_footer = len(valid_footer_bands) > 0

    # Check data rows between thead bottom (~y_start + 12px) and the visible footer band top
    body_start = y_start + int(h * 0.015)
    body_end = valid_footer_bands[-1][0] - 2 if valid_footer_bands else y_end
    body_ink_scanlines = sum(
        1 for y in range(body_start, max(body_start, body_end))
        if ink_rows_by_y.get(y, 0) >= 2 and y not in footer_bg_rows
    )

    return {
        "width": w,
        "height": h,
        "mean_luma": round(mean_luma, 2),
        "light_frac": round(light_frac, 4),
        "body_ink_scanlines": body_ink_scanlines,
        "has_visible_footer": has_visible_footer,
    }


def _blinded_visual_png_referee(before_png: Path, during_png: Path, after_png: Path) -> Tuple[str, str]:
    """
    Blinded visual referee operating strictly on the 3 rendered PNG screenshot files.
    Never inspects deterministic_pass, human_label, case_id, or fault_injection.
    """
    reasons: List[str] = []
    for phase, ppath in (("before", before_png), ("during", during_png), ("after", after_png)):
        if not ppath.is_file():
            return "FAIL", f"{phase}:missing_screenshot"
        stats = _analyze_single_png(ppath)
        if stats["mean_luma"] < 140.0 or stats["light_frac"] < 0.30:
            reasons.append(f"{phase}:opaque_overlay_or_dark_screen(luma={stats['mean_luma']})")
        elif stats["body_ink_scanlines"] < 8 and not stats["has_visible_footer"]:
            reasons.append(f"{phase}:empty_table_region")
        elif stats["body_ink_scanlines"] < 8:
            reasons.append(f"{phase}:collapsed_table_body(ink_scanlines={stats['body_ink_scanlines']})")
        elif not stats["has_visible_footer"]:
            reasons.append(f"{phase}:missing_or_clipped_footer")

    if reasons:
        return "FAIL", ";".join(reasons)
    return "PASS", "visual_layout_intact"


def run_referee_30(args: Any) -> int:
    root = repo_root()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    shots_root = out_dir / "screenshots"
    shots_root.mkdir(parents=True, exist_ok=True)

    installer_cli = resolve_bin("antropic-installer", "ANTROPIC_INSTALLER_CLI")
    broker_cli = resolve_bin("antropic-broker", "ANTROPIC_BROKER_CLI")
    if not installer_cli or not broker_cli:
        raise RuntimeError("SUT_MISSING: antropic-installer and antropic-broker required for referee-30")

    probe = root / "eval/runner/s2_webkit_probe.mjs"
    chk = run_cmd(["node", str(probe), "--mode", "check-webkit"])
    if chk.returncode != 0:
        print("INCONCLUSIVE: HARNESS_DEP_MISSING - Playwright WebKit binary not installed")
        return 2

    cases_doc = json.loads((root / "eval/fixtures/referee/cases_30.json").read_text(encoding="utf-8"))
    cases = cases_doc["cases"]
    spec_v10 = json.loads((root / "templates/csv-review/v1.0.0/app/spec.json").read_text(encoding="utf-8"))
    spec_v11 = json.loads((root / "templates/csv-review/v1.1.0/app/spec.json").read_text(encoding="utf-8"))

    batch_cases: List[Dict[str, Any]] = []
    case_oracle_info: Dict[str, Dict[str, Any]] = {}

    with tempfile.TemporaryDirectory(prefix="cuculi_ref30_") as td:
        td_path = Path(td)
        for c in cases:
            cid = c["case_id"]
            pkg_path = root / c["package"]
            csv_path = root / c["csv"]
            delim = c.get("delimiter", ",")
            mapping = c.get("mapping")
            cat_filter = c.get("category_filter")
            inj = c.get("fault_injection")
            app_spec = spec_v11 if "1.1.0" in c["package"] else spec_v10

            # 1. Independent Python csv + Decimal exact minor-unit oracle
            csv_oracle = _compute_csv_oracle(csv_path, delimiter=delim, mapping=mapping)

            # 2. Real antropic-installer + antropic-broker execution in isolated store
            c_root = td_path / cid
            c_root.mkdir(parents=True, exist_ok=True)
            ins_r = run_cmd([str(installer_cli), "install", "--package", str(pkg_path), "--approve", "--data-root", str(c_root)])
            if ins_r.returncode != 0:
                raise RuntimeError(f"referee-30 install failed for {cid}: {ins_r.stderr.strip()}")
            iid = json.loads(ins_r.stdout)["installId"]

            imp_cmd = [str(broker_cli), "files-import", "--install-id", iid, "--file", str(csv_path), "--data-root", str(c_root)]
            if delim != ",":
                imp_cmd.extend(["--delimiter", delim])
            if mapping:
                map_path = c_root / "mapping.json"
                map_path.write_text(json.dumps(mapping), encoding="utf-8")
                imp_cmd.extend(["--mapping-json", str(map_path)])
            imp_r = run_cmd(imp_cmd)
            if imp_r.returncode != 0:
                raise RuntimeError(f"referee-30 import failed for {cid}: {imp_r.stderr.strip()}")

            upd_spec = c.get("update")
            update_ok = True
            if upd_spec:
                upd_cmd = [
                    str(broker_cli),
                    "records-update",
                    "--install-id",
                    iid,
                    "--id",
                    str(upd_spec["id"]),
                    "--expected-revision",
                    "0",
                    "--operation-id",
                    f"ref-upd-{cid}-{uuid.uuid4().hex[:6]}",
                    "--data-root",
                    str(c_root),
                ]
                if "status" in upd_spec:
                    upd_cmd.extend(["--status", str(upd_spec["status"])])
                if "note" in upd_spec:
                    upd_cmd.extend(["--note", str(upd_spec["note"])])
                upd_r = run_cmd(upd_cmd)
                update_ok = upd_r.returncode == 0

            all_r = run_cmd([str(broker_cli), "records-list", "--install-id", iid, "--limit", "100", "--data-root", str(c_root)])
            all_page = json.loads(all_r.stdout) if all_r.returncode == 0 else {"rows": [], "filteredTotalMinor": "0"}

            filtered_pages: Dict[str, Any] = {}
            if cat_filter:
                flt_r = run_cmd([str(broker_cli), "records-list", "--install-id", iid, "--category", cat_filter, "--limit", "100", "--data-root", str(c_root)])
                flt_page = json.loads(flt_r.stdout) if flt_r.returncode == 0 else {"rows": [], "filteredTotalMinor": "0"}
                filtered_pages[cat_filter] = flt_page
            else:
                flt_page = all_page

            # Verify broker matches independent Python Decimal CSV oracle
            broker_all_ok = (
                len(all_page.get("rows", [])) == csv_oracle["all_count"]
                and str(all_page.get("filteredTotalMinor")) == csv_oracle["all_minor"]
            )
            if cat_filter:
                exp_fc = csv_oracle["by_cat_count"].get(cat_filter, 0)
                exp_fm = csv_oracle["by_cat_minor"].get(cat_filter, "0")
                broker_flt_ok = (
                    len(flt_page.get("rows", [])) == exp_fc
                    and str(flt_page.get("filteredTotalMinor")) == exp_fm
                )
            else:
                broker_flt_ok = True

            if upd_spec and update_ok:
                upd_row = next((r for r in all_page.get("rows", []) if r.get("id") == upd_spec["id"]), None)
                update_ok = (
                    upd_row is not None
                    and upd_row.get("status") == upd_spec.get("status")
                    and upd_row.get("note") == upd_spec.get("note")
                )

            broker_matches_csv = broker_all_ok and broker_flt_ok and update_ok

            # If case injects wt_01 displayed total drift, mutate only the renderer host payload (NOT the oracle!)
            render_all_page = dict(all_page)
            if inj and inj.get("defect_type") == "displayed_total_override":
                render_all_page["filteredTotalMinor"] = str(inj["override_minor"])
                if "filteredTotalsByCurrency" in render_all_page and isinstance(render_all_page["filteredTotalsByCurrency"], dict):
                    render_all_page["filteredTotalsByCurrency"] = {
                        csv_oracle["currency"]: str(inj["override_minor"])
                    }

            expected_before_footer = _format_minor_units(csv_oracle["all_minor"], csv_oracle["currency"])
            expected_during_footer = (
                _format_minor_units(csv_oracle["by_cat_minor"].get(cat_filter, "0"), csv_oracle["currency"])
                if (cat_filter and "1.1.0" in c["package"])
                else expected_before_footer
            )

            case_shots_dir = shots_root / cid
            batch_cases.append({
                "case_id": cid,
                "screenshots_dir": str(case_shots_dir),
                "app_spec": app_spec,
                "all_page": render_all_page,
                "filtered_pages": filtered_pages,
                "category_filter": cat_filter,
                "fault_injection": inj,
            })
            case_oracle_info[cid] = {
                "case": c,
                "csv_oracle": csv_oracle,
                "broker_matches_csv": broker_matches_csv,
                "expected_before_rows": csv_oracle["all_count"],
                "expected_during_rows": csv_oracle["by_cat_count"].get(cat_filter, 0) if cat_filter else csv_oracle["all_count"],
                "expected_before_footer": expected_before_footer,
                "expected_during_footer": expected_during_footer,
            }

        # 3. Real Playwright WebKit batch render & screenshot capture (30 x 3 = 90 PNGs)
        manifest_path = td_path / "referee_manifest.json"
        probe_out_path = td_path / "referee_probe_out.json"
        manifest_path.write_text(json.dumps({"cases": batch_cases}, indent=2), encoding="utf-8")

        wb_r = run_cmd(
            ["node", str(probe), "--mode", "referee-batch", "--manifest", str(manifest_path), "--out-json", str(probe_out_path)],
            timeout=240,
        )
        if wb_r.returncode == 2:
            print("INCONCLUSIVE: HARNESS_DEP_MISSING - Playwright WebKit binary not installed")
            return 2
        if wb_r.returncode != 0 or not probe_out_path.is_file():
            raise RuntimeError(f"s2_webkit_probe.mjs referee-batch failed (rc={wb_r.returncode}): {wb_r.stderr.strip()}")

        probe_out = json.loads(probe_out_path.read_text(encoding="utf-8"))

    # 4. Deterministic Oracle + Blinded Visual PNG Referee -> Triples
    triples: List[Dict[str, Any]] = []
    for p_case in probe_out.get("cases", []):
        cid = p_case["case_id"]
        info = case_oracle_info[cid]
        c = info["case"]

        det_reasons: List[str] = []
        if not info["broker_matches_csv"]:
            det_reasons.append("BROKER_CSV_ORACLE_MISMATCH")

        geom_issues = (
            list(p_case["before"].get("geomIssues", []))
            + list(p_case["during"].get("geomIssues", []))
            + list(p_case["after"].get("geomIssues", []))
        )
        if geom_issues:
            det_reasons.append(f"WEBKIT_GEOM_FAIL:{geom_issues[0]}")

        actual_before_footer = p_case["before"].get("footerText", "")
        if actual_before_footer != info["expected_before_footer"]:
            det_reasons.append(
                f"TOTAL_MISMATCH:{actual_before_footer}!={info['expected_before_footer']}"
            )

        actual_before_rows = int(p_case["before"].get("visibleRowCount", -1))
        if actual_before_rows != info["expected_before_rows"]:
            det_reasons.append(
                f"VISIBLE_ROWS_MISMATCH:{actual_before_rows}!={info['expected_before_rows']}"
            )

        det_pass = len(det_reasons) == 0
        det_reason = "; ".join(det_reasons) if det_reasons else None

        # Blinded visual PNG inspection (ONLY the 3 PNG file paths are passed!)
        shots = p_case["screenshots"]
        ref_verdict, ref_note = _blinded_visual_png_referee(
            Path(shots["before"]),
            Path(shots["during"]),
            Path(shots["after"]),
        )
        human_label = str(c["human_label"]).upper()
        agrees = ref_verdict == human_label

        triples.append({
            "triple_id": cid,
            "deterministic_pass": det_pass,
            "deterministic_reason": det_reason,
            "referee_verdict": ref_verdict,
            "referee_visual_note": ref_note,
            "human_label": human_label,
            "agrees_with_human": agrees,
            "screenshots": [shots["before"], shots["during"], shots["after"]],
        })

    res = evaluate_triples(triples)
    triples_path = Path(args.triples) if getattr(args, "triples", None) else (out_dir / "triples.json")
    triples_path.parent.mkdir(parents=True, exist_ok=True)
    triples_path.write_text(json.dumps(res["evaluated"], indent=2) + "\n", encoding="utf-8")

    agreement_rate = round(res["agreements"] / max(1, res["total"]), 4)
    ok = res["total"] >= 30 and agreement_rate >= 0.88
    print(json.dumps({
        "ok": ok,
        "triples": res["total"],
        "agreements": res["agreements"],
        "agreement_rate": agreement_rate,
        "deterministic_failures": res["deterministic_failures"],
        "overrides_applied": sum(1 for t in res["evaluated"] if t.get("override_applied")),
    }, indent=2))
    return 0 if ok else 1


def run_evaluate_referee(args: Any) -> int:
    in_path = Path(args.triples_in)
    out_path = Path(args.triples_out)
    raw = json.loads(in_path.read_text(encoding="utf-8"))
    triples = raw if isinstance(raw, list) else raw.get("triples", [])

    res = evaluate_triples(triples)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(res["evaluated"], indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "ok": res["deterministic_failures"] == 0,
        "triples": res["total"],
        "deterministic_failures": res["deterministic_failures"],
    }, indent=2))
    return 0 if res["deterministic_failures"] == 0 else 1
