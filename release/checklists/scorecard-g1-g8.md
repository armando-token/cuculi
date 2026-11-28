# Release Decision & Acceptance Scorecard (`G1–G8`)

**Source of Truth**: `Antropic_Apps_Engineering_Megaplan.md` Section 13.

## Gate Scorecard

| Gate | Requirement for Private Alpha Candidate | Evidence Owner | Required Evidence Artifacts |
|---|---|---|---|
| **G1** Security & Provenance | Zero unintended grants, cross-app reads, leaked synthetic secrets, unapproved egress, or accepted altered packages. All critical findings closed. | Native broker reviewer | `artifacts/runs/verify-native-latest.json`, `release/entitlements/policy.json`, `eval/e2e` F12–F14, F20–F23 |
| **G2** Data Integrity | 100% of acknowledged writes accounted for across crashes, rejected updates, and code rollback (including writes after activation). Zero automatic destructive restore. | Storage & installer owner | `artifacts/runs/verify-public-latest.json`, Appendix A & `eval/e2e` F15–F19, F27–F29 |
| **G3** Install & Offline | Clean recipient installs and launches verified artifacts. With Studio closed and network off, manual workflow makes 0 external calls. Target `<= 2.0 s` p95 cold launch (30 runs, OS/hardware recorded). | macOS release owner | `artifacts/runs/bench-runtime-latest.json`, TC09 clean-Mac evidence, `eval/e2e` F09–F11 |
| **G4** Generation | Two independent non-Anthropic backends generate and edit supported app passing identical deterministic suite. Record first/final pass and cost; qualify defaults against Sec 7. | Builder & economics owner | Economics pilot scorecard (`180` cells), `eval/e2e` F03–F07, F24–F26 |
| **G5** Evaluator | `TC01–TC12` green on stated targets, `60/60` known faults caught, `30/30` golden runs accepted, `0` reportable budget overruns, production `e2e` driver absent. | Independent QA owner | QA pilot scorecard (`135` runs), `S0–S5 + H` JSONL/checkpoint YAML, TC01 audit |
| **G6** Export & Recovery | Signed `.deskpkg` round-trips to 2nd Mac with empty DB and fresh grants. Source export builds elsewhere. Code rollback, rescue restore, and lost-host recovery rehearsed separately. | Release reviewer | 2-Mac drill report, source export offline build log, `eval/e2e` T4-06, T4-07, T4-09 |
| **G7** Usability | Cloud BYOK median `<= 4 min`, p80 `<= 5.5 min` (CSV -> first edit); `>= 95%` (`10/10`) unassisted offline relaunch; `>= 85%` (`9/10`) unassisted rollback within `90 s`. Report observed counts. | Product owner | Moderated 8–10 participant study report (8 GB & 16 GB Macs separated from >=24 GB local Builder cohort) |
| **G8** Supportability | Reproducible release declaration, exact artifact hashes, SBOM & notices, pricing snapshot, restore procedure, 14-day retention policy, known issues, accessible diagnostics. | Release owner | `release/sbom.cdx.json`, `release/notices/THIRD_PARTY.txt`, `staging_manifest.json`, `promotion_record.json` |

---

## Performance Disaggregation & Reporting Rules (Sec 13)
Always report these pairs **separately** (never conflate them):
1. **Cold launch** vs **in-process first render**.
2. **Whole-process-tree physical footprint** (`vmmap` / phys_footprint) vs **RSS** (target: `<= 110 MB` host + 1 simple app, `<= 260 MB` host + 4 apps).
3. **Rich Studio UI bundle size** vs **shared native runtime binary size** (target: `<= 10 MB` unpacked shared runtime).
4. **Registry commit latency** vs **end-to-end rollback duration** (and cross-window sync `<= 100 ms`).
5. **Key setup time** vs **CSV-to-first-edit clock** in usability timing.
6. **Hardware cohorts**: Report M1 8 GB and M1 Pro 16 GB separately from >=24 GB local Builder hardware; record OS build, warm/cold state, RAM pressure, and pageouts.

## Allowed Promotion Outcomes
`promotion_record.json` `classification` MUST be one of:
- `internal preview`
- `private alpha approved` (requires `status: "pass"` and non-empty `evidence` on **all** `G1–G8`)
- `hold for fix`
- `withdrawn`

Any single verified data loss is an absolute release blocker regardless of usability percentages. Security, data integrity, and unapproved spend/egress gates always require a passing retest.
