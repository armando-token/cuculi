import { describe, expect, it } from "vitest";
import { AsyncGuardTracker, formatStudioCategoryBanner } from "../src/asyncGuards.js";
import { TauriStudioBridge } from "../src/bridge.tauri.js";
import { BrowserFixtureBridge } from "../src/bridge.browser.js";
import {
  isLoopbackEndpoint,
  normalizeEndpointUrl,
  parseStudioErrorPayload,
  sanitizeStudioUiPrefs,
} from "../src/bridge.js";
import {
  computePageTotals,
  decodeUtf8Strict,
  exportRowsToSafeCsv,
  generateSyntheticSampleRows,
  mapRecordsToReviewRowsWithWarnings,
  neutralizeCsvFormula,
  parseDecimalToMinorUnits,
  parseSpreadsheetContent,
  sanitizeAppName,
} from "../src/csv.js";
import {
  LOCAL_MODEL_CATALOG,
  SPEC_V1_0,
  SPEC_V1_1,
  buildSanitizedBuilderPayload,
  computeSemanticDiff,
  getLocalModelMemoryWarning,
  redactHostPaths,
} from "../src/specs.js";

describe("@antropic/studio unit tests", () => {
  it("parses RFC-4180 CSV with UTF-8 BOM, CRLF, escaped quotes, and multiline cells", () => {
    const raw =
      "\uFEFFid,category,amount,currency,status,note\r\n" +
      'E1,Parts,12.34,USD,new,"Quoted ""alias"" and, comma"\r\n' +
      'E2,Labor,-15.75,USD,approved,"Line one\nLine two\nCafé Müller"\r\n';

    const parsed = parseSpreadsheetContent(raw, "auto");
    expect(parsed.error).toBeUndefined();
    expect(parsed.delimiter).toBe("comma");
    expect(parsed.mappedRows).toHaveLength(2);
    expect(parsed.mappedRows[0]?.amountMinor).toBe("1234");
    expect(parsed.mappedRows[0]?.note).toBe('Quoted "alias" and, comma');
    expect(parsed.mappedRows[1]?.amountMinor).toBe("-1575");
    expect(parsed.mappedRows[1]?.note).toContain("Café Müller");

    const totals = computePageTotals(parsed.mappedRows, "");
    expect(totals.filteredTotalMinor).toBe("-341");
  });

  it("parses TSV with custom headers and remaps columns accurately", () => {
    const tsv =
      "Dept\tCost\tState\tMemo\n" +
      "Parts\t10.50\tnew\tBracket assembly\n" +
      "Labor\t20.00\tapproved\tInstallation labor\n";
    const parsed = parseSpreadsheetContent(tsv, "tab", {
      Dept: "category",
      Cost: "amountMinor",
      State: "status",
      Memo: "note",
    });
    expect(parsed.delimiter).toBe("tab");
    expect(parsed.mappedRows[0]?.category).toBe("Parts");
    expect(parsed.mappedRows[0]?.amountMinor).toBe("1050");
    expect(parsed.mappedRows[0]?.note).toBe("Bracket assembly");
  });

  it("parses 500-row CSV rapidly and rejects invalid UTF-8 or duplicate headers", () => {
    const lines = ["id,category,amount,currency,status,note"];
    for (let i = 1; i <= 500; i++) {
      lines.push(`S-${i},Parts,1.00,USD,new,Item ${i}`);
    }
    const parsed = parseSpreadsheetContent(lines.join("\n"), "comma");
    expect(parsed.mappedRows).toHaveLength(500);
    expect(computePageTotals(parsed.mappedRows).filteredTotalMinor).toBe("50000");

    const dup = parseSpreadsheetContent("id,amount,amount\n1,10.00,10.00\n");
    expect(dup.error).toMatch(/Duplicate column header/);

    expect(() => decodeUtf8Strict(new Uint8Array([0xff, 0xfe]))).toThrow();
  });

  it("converts decimal amounts using BigInt without float drift", () => {
    expect(parseDecimalToMinorUnits("10.50", 2)).toBe("1050");
    expect(parseDecimalToMinorUnits("-15.75", 2)).toBe("-1575");
    expect(parseDecimalToMinorUnits("0.00", 2)).toBe("0");
    expect(() => parseDecimalToMinorUnits("10.555", 2)).toThrow();
  });

  it("neutralizes spreadsheet formula prefixes in exported CSV", () => {
    expect(neutralizeCsvFormula("=CMD|'/C calc'!A0")).toBe("'=CMD|'/C calc'!A0");
    expect(neutralizeCsvFormula("+SUM(1,2)")).toBe("'+SUM(1,2)");
    expect(neutralizeCsvFormula("-1+1")).toBe("'-1+1");
    expect(neutralizeCsvFormula("@SUM(A1)")).toBe("'@SUM(A1)");
    expect(neutralizeCsvFormula("\t=1+1")).toBe("'\t=1+1");

    const csv = exportRowsToSafeCsv([
      {
        id: "F2",
        category: "Parts",
        amountMinor: "1000",
        currency: "USD",
        status: "new",
        note: "=CMD|calc",
        revision: 0,
      },
    ]);
    expect(csv).toContain("'=CMD|calc");
  });

  it("sanitizes path traversal and null bytes in app install names", () => {
    const res = sanitizeAppName("../../evil\0name");
    expect(res.rejectedTraversal).toBe(true);
    expect(res.sanitized).not.toContain("..");
    expect(res.sanitized).not.toContain("/");
    expect(res.sanitized).not.toContain("\0");
  });

  it("never leaks canary row values or host paths into outgoing builder payload or synthetic preview", () => {
    const raw =
      "id,category,amount,currency,status,note\n" +
      "CN1,Parts,14.50,USD,new,CANARY_ROW_ACME_991\n";
    const parsed = parseSpreadsheetContent(raw, "comma");
    const payload = buildSanitizedBuilderPayload(
      "Review invoices from /Users/alice/private/caseDir/canary.csv",
      parsed.inferredSchemas,
    );
    const json = JSON.stringify(payload);
    expect(json).not.toContain("CANARY_ROW_ACME_991");
    expect(json).not.toContain("/Users/alice/private");
    expect(payload.realRowsIncluded).toBe(0);

    const synth = generateSyntheticSampleRows(parsed.inferredSchemas);
    expect(JSON.stringify(synth)).not.toContain("CANARY_ROW_ACME_991");
  });

  it("reports local model digests, measurement status, 8 GB warnings, and semantic diff", () => {
    expect(LOCAL_MODEL_CATALOG["qwen2.5-coder:3b"].digest).toMatch(/^sha256:/);
    expect(LOCAL_MODEL_CATALOG["qwen2.5-coder:3b"].measurement).toBe("unmeasured recommendation");
    expect(LOCAL_MODEL_CATALOG["qwen3.5:4b"].measurement).toBe("unmeasured recommendation");
    expect(getLocalModelMemoryWarning("qwen2.5-coder:3b", "8gb")).toBeNull();
    expect(getLocalModelMemoryWarning("qwen2.5-coder:9b-fp16", "8gb")).toMatch(/Memory warning/i);

    const diff = computeSemanticDiff(SPEC_V1_0, SPEC_V1_1);
    expect(diff.join(" ")).toContain("+1 filter: category");
    expect(diff.join(" ")).toContain("ai.suggest");
    expect(diff.join(" ")).not.toContain("file.export");

    const reordered = {
      ...SPEC_V1_1,
      views: [
        {
          ...SPEC_V1_1.views[0]!,
          columns: ["status", "category", "amountMinor", "note"],
          filter: { field: "status" as const, operator: "equals" as const, optional: false },
        },
      ],
    };
    const reorderDiff = computeSemanticDiff(SPEC_V1_1, reordered);
    expect(reorderDiff.join(" ")).toContain("reordered columns: status -> category -> amountMinor -> note");
    expect(reorderDiff.join(" ")).toContain("filter changed: category -> status");
    expect(computeSemanticDiff(SPEC_V1_0, SPEC_V1_0)).toEqual(["No behavioral or capability changes"]);
  });

  it("redacts POSIX and Windows host paths containing spaces", () => {
    const posixGoal = "Import /Users/armando silva/my secret/file.csv now";
    const redactedPosix = redactHostPaths(posixGoal);
    expect(redactedPosix).toBe("Import <redacted-path> now");
    expect(redactedPosix).not.toContain("armando");
    expect(redactedPosix).not.toContain("my secret");
    expect(redactedPosix).not.toContain("file.csv");

    const multi = redactHostPaths("Compare /Users/alice smith/a.csv and /Users/bob jones/b.csv");
    expect(multi).toBe("Compare <redacted-path> and <redacted-path>");

    const win = redactHostPaths("Load C:\\Users\\Armando Silva\\My Docs\\report.csv please");
    expect(win).toBe("Load <redacted-path> please");

    const payload = buildSanitizedBuilderPayload(posixGoal, []);
    expect(payload.goal).toBe("Import <redacted-path> now");
  });

  it("accumulates warnings for invalid decimal amounts and non-ISO-4217 currencies", () => {
    const csv =
      "id,category,amount,currency,status,note\n" +
      "M1,Parts,10.555,USD,new,three decimal places\n" +
      "M2,Labor,20.00,XYZ,new,unknown currency code\n" +
      'M3,Parts,"1.234,56",EUR,new,locale comma decimal\n';
    const parsed = parseSpreadsheetContent(csv, "comma");
    expect(parsed.error).toBeUndefined();
    expect(parsed.warnings).toBeDefined();
    expect(parsed.warnings).toHaveLength(3);
    expect(parsed.warnings?.join(" ")).toContain("10.555");
    expect(parsed.warnings?.join(" ")).toContain("XYZ");
    expect(parsed.warnings?.join(" ")).toContain("1.234,56");

    const mapped = mapRecordsToReviewRowsWithWarnings(
      ["id", "category", "amount", "currency", "status", "note"],
      [["M1", "Parts", "1.234,56", "ZZZ", "new", "bad"]],
      { id: "id", category: "category", amount: "amountMinor", currency: "currency", status: "status", note: "note" },
    );
    expect(mapped.warnings).toHaveLength(2);
    expect(mapped.rows[0]?.amountMinor).toBe("0");
    expect(mapped.rows[0]?.currency).toBe("USD");
  });

  it("normalizes scheme-less loopback endpoints while rejecting non-loopback hosts", () => {
    expect(normalizeEndpointUrl("127.0.0.1:11434")).toBe("http://127.0.0.1:11434");
    expect(normalizeEndpointUrl("localhost:11434")).toBe("http://localhost:11434");
    expect(normalizeEndpointUrl("[::1]:11434")).toBe("http://[::1]:11434");
    expect(isLoopbackEndpoint("127.0.0.1:11434")).toBe(true);
    expect(isLoopbackEndpoint("localhost:11434")).toBe(true);
    expect(isLoopbackEndpoint("[::1]:11434")).toBe(true);
    expect(isLoopbackEndpoint("https://openrouter.example.invalid/api/v1")).toBe(false);
    expect(isLoopbackEndpoint("example.com:11434")).toBe(false);
  });

  it("sanitizes localStorage UI prefs and strips injected domain state or secrets", () => {
    const dirty = {
      activeScreen: "invalid-screen",
      builderProvider: "anthropic",
      inAppProvider: "openai",
      builderEndpoint: "http://127.0.0.1:11434",
      destinationLabel: "relay-1",
      localModel: "qwen3.5:4b",
      hardwareProfile: "16gb",
      strictLocalOnly: true,
      installedApps: [{ installId: "11111111-1111-4111-8111-111111111111" }],
      versionHistory: [{ version: "1.0" }],
      secrets: { builder: "sk-leaked" },
      spreadsheetDraftMeta: {
        fileName: "test.csv",
        delimiter: "tab",
        detectedDelimiter: "tab",
        headers: ["a", 123],
        columnMappings: { a: "category", bad: "not-a-role" },
        inferredSchemas: [{ header: "a", role: "category", inferredType: "text" }],
        goalPrompt: "Summarize",
        rowCount: 999,
      },
    };
    const cleaned = sanitizeStudioUiPrefs(dirty);
    expect(cleaned.activeScreen).toBe("welcome");
    expect(cleaned.builderProvider).toBe("anthropic");
    expect(cleaned.strictLocalOnly).toBe(true);
    expect(cleaned.spreadsheetDraftMeta.rowCount).toBe(0);
    expect(cleaned.spreadsheetDraftMeta.headers).toEqual(["a"]);
    expect(cleaned.spreadsheetDraftMeta.columnMappings).toEqual({ a: "category" });
    expect((cleaned as Record<string, unknown>).installedApps).toBeUndefined();
    expect((cleaned as Record<string, unknown>).secrets).toBeUndefined();
  });

  it("maps DesktopHostError and StudioCommandErrorDto codes to StudioErrorCategory", () => {
    const kc = parseStudioErrorPayload(
      JSON.stringify({
        code: "CAPABILITY_UNAVAILABLE",
        reason: "USER_DENIED",
        retryable: false,
        requestId: "req-1",
        message: "OS Keychain is locked",
      }),
    );
    expect(kc.category).toBe("Keychain");
    expect(formatStudioCategoryBanner(kc.category, kc.message)).toBe(
      "[Keychain] OS Keychain is locked",
    );

    const conflict = parseStudioErrorPayload(
      JSON.stringify({
        code: "OPERATION_CONFLICT",
        retryable: false,
        requestId: "req-2",
        message: "duplicate op",
      }),
    );
    expect(conflict.category).toBe("Conflict");

    const disk = parseStudioErrorPayload(
      JSON.stringify({
        code: "STORAGE_ERROR",
        reason: "DISK_FULL",
        retryable: false,
        requestId: "req-3",
        message: "no space",
      }),
    );
    expect(disk.category).toBe("DiskCapacity");

    const nativeErr = parseStudioErrorPayload("Native Studio bridge is unavailable in this environment.");
    expect(nativeErr.category).toBe("NativeBridge");
  });

  it("enforces duplicate-click suppression, cancellation, and epoch stale-response guards", () => {
    const tracker = new AsyncGuardTracker();
    const seq1 = tracker.tryAcquire("probe");
    expect(seq1).toBe(1);
    expect(tracker.tryAcquire("probe")).toBeNull();

    const startDraft = tracker.bumpDraftEpoch();
    tracker.bumpDraftEpoch();
    expect(
      tracker.isStale({ slot: "probe", startSeq: seq1!, startDraftEpoch: startDraft }),
    ).toBe(true);

    tracker.markCanceled("op-1");
    expect(
      tracker.isStale({ slot: "probe", startSeq: seq1!, operationId: "op-1" }),
    ).toBe(true);

    tracker.release("probe");
    expect(tracker.tryAcquire("probe")).toBe(2);
  });

  it("wires TauriStudioBridge M3 commands and BrowserFixtureBridge status filter cleanly", async () => {
    const calls: Array<{ cmd: string; args: unknown }> = [];
    const g = globalThis as unknown as {
      __TAURI_INTERNALS__?: { invoke: (cmd: string, args?: unknown) => Promise<unknown> };
    };
    const prev = g.__TAURI_INTERNALS__;
    g.__TAURI_INTERNALS__ = {
      async invoke(cmd: string, args?: unknown) {
        calls.push({ cmd, args });
        if (cmd === "studio_keychain_status") {
          return {
            ok: true,
            status: "succeeded",
            keychain: {
              backend: "macos-keychain",
              unlocked: true,
              builderConfigured: true,
              inAppConfigured: false,
            },
          };
        }
        if (cmd === "studio_privacy_preview") {
          return {
            ok: true,
            canceled: false,
            receiptId: "rcpt-1",
            provider: "openai",
            model: "gpt-4o-mini",
            destination: "https://api.openai.com/v1",
            destinationDisplay: "https://api.openai.com/v1",
            purpose: "builder-generate",
            route: "cloud",
            dataCategories: ["goal"],
            realRowsIncluded: 0,
            estimatedTokens: 4000,
            estimatedCostUsd: "$0.0030",
            sanitizedPayload: { realRowsIncluded: 0 },
            payloadText: "{}",
            payloadDigest: "abc",
            expiresAt: "2026-11-29T00:00:00Z",
          };
        }
        if (cmd === "studio_generate_or_edit") {
          return {
            ok: true,
            jobId: "job-1",
            operationId: "op-1",
            status: "succeeded",
            mode: "generate",
            installId: "inst-1",
            candidateId: "cand-1",
            candidateDir: "/tmp/cand-1/build",
            candidatePackagePath: "/tmp/cand-1/cand-1.deskpkg",
            releaseDigest: "sha256:rel-1",
            specHash: "spec-1",
            treeDigest: "tree-1",
            spec: SPEC_V1_1,
            provider: "openai",
            model: "gpt-4o-mini",
            endpoint: "https://api.openai.com/v1",
            settledMicroUsd: 100,
            reservationHeld: false,
            costStatus: "final",
          };
        }
        if (cmd === "studio_evaluate_candidate") {
          return {
            ok: true,
            verdictId: "verd-1",
            candidateId: "cand-1",
            releaseDigest: "sha256:rel-1",
            specHash: "spec-1",
            treeDigest: "tree-1",
            evaluatorRevision: "cuculi-behavioral-eval-v1",
            publisherVerified: true,
            publisherKeyId: "pk-1",
            publisherStatus: "verified publisher",
            disposition: "ACCEPTED",
            accepted: true,
            checksRun: ["deskpkg_signature_and_manifest"],
            summary: "PASS",
            verdictPath: "/tmp/cand-1.verdict.json",
            webviewVerified: true,
          };
        }
        if (cmd === "studio_install_package") {
          return {
            ok: true,
            status: "succeeded",
            operationId: "op-inst-1",
            requestHash: "rh",
            installedApp: {
              installId: "inst-1",
              displayName: "Invoice Hold",
              sanitizedName: "Invoice Hold",
              launcherPath: "~/Applications/Invoice Hold.app",
              version: "1.0.0",
              activeDigest: "sha256:rel-1",
              capabilities: ["records.read"],
              installedAt: "2026-11-28T00:00:00Z",
              pinned: false,
              recordCount: 0,
              backupTimestamp: "",
              installState: "ACTIVE",
            },
          };
        }
        if (cmd === "studio_list_installed_records") {
          return {
            ok: true,
            installId: "inst-1",
            activeDigest: "sha256:rel-1",
            rows: [],
            totalRowCount: 0,
            filteredTotalMinor: "0",
          };
        }
        if (cmd === "studio_open_installed_app") {
          return {
            ok: true,
            status: "succeeded",
            installId: "inst-1",
            action: "launched",
            pid: 4242,
            bundlePath: "~/Applications/Invoice Hold.app",
            activeDigest: "sha256:rel-1",
            activeVersion: "1.0.0",
            origin: "antropic-app://inst-1.localhost",
            windowLabel: "guest-inst-1",
            readinessVerified: true,
            message: "Launched and verified guest process (pid 4242).",
          };
        }
        if (cmd === "studio_recreate_launcher") {
          return {
            ok: true,
            status: "succeeded",
            installId: "inst-1",
            launcherBundlePath: "~/Applications/Invoice Hold.app",
            launcherRepairPending: false,
            registrationStatus: "registered",
            message: "Launcher repaired.",
          };
        }
        throw new Error(`Unexpected command ${cmd}`);
      },
    };
    try {
      const tb = new TauriStudioBridge();
      const kc = await tb.getKeychainStatus({ scope: "builder", provider: "openai" });
      expect(kc.configured).toBe(true);
      const pv = await tb.previewPrivacyDisclosure({ goal: "test", fields: [] });
      expect(pv.realRowsIncluded).toBe(0);
      const gen = await tb.generateOrEditAppSpec({
        receiptId: pv.receiptId,
        payloadDigest: pv.payloadDigest,
        goal: "test",
        fields: [],
      });
      const ev = await tb.evaluateCandidate({
        candidateId: gen.candidateId,
        candidatePackagePath: gen.candidatePackagePath,
      });
      expect(ev.accepted).toBe(true);
      const inst = await tb.installPackage({
        operationId: "op-inst-1",
        displayName: "Invoice Hold",
        spec: SPEC_V1_1,
        candidateMode: "normal",
        updateMode: false,
        recordCount: 0,
        installId: gen.installId,
        candidateId: gen.candidateId,
        packagePath: gen.candidatePackagePath,
        expectedCandidateDigest: gen.releaseDigest,
        verdictPath: ev.verdictPath,
      });
      expect(inst.ok).toBe(true);
      await tb.listInstalledRecords({
        installId: "inst-1",
        filterField: "status",
        filterValue: "hold",
        limit: 50,
      });
      const openRes = await tb.openInstalledApp("inst-1");
      expect(openRes.ok).toBe(true);
      expect(openRes.pid).toBe(4242);
      expect(openRes.readinessVerified).toBe(true);
      const repairRes = await tb.recreateLauncher("inst-1");
      expect(repairRes.ok).toBe(true);
      expect(repairRes.registrationStatus).toBe("registered");
      expect(calls.map((c) => c.cmd)).toEqual([
        "studio_keychain_status",
        "studio_privacy_preview",
        "studio_generate_or_edit",
        "studio_evaluate_candidate",
        "studio_install_package",
        "studio_list_installed_records",
        "studio_open_installed_app",
        "studio_recreate_launcher",
      ]);
      const genCall = calls[2]!.args as { request: Record<string, unknown> };
      expect(genCall.request.fields).toEqual([]);
      const instCall = calls[4]!.args as { request: Record<string, unknown> };
      expect(instCall.request.verdictPath).toBe("/tmp/cand-1.verdict.json");
      expect(instCall.request.expectedCandidateDigest).toBe("sha256:rel-1");
    } finally {
      if (prev === undefined) delete g.__TAURI_INTERNALS__;
      else g.__TAURI_INTERNALS__ = prev;
    }

    const bb = new BrowserFixtureBridge();
    const holdRes = await bb.listInstalledRecords({
      installId: "11111111-1111-4111-8111-111111111111",
      filterField: "status",
      filterValue: "approved",
      limit: 50,
    });
    expect(holdRes.rows.every((r) => r.status === "approved")).toBe(true);
  });

  it("infers amount_usd as amountMinor for the public 7-row CSV", () => {
    const csvText = [
      "external_id,category,amount_usd",
      "R01,Parts,12.34",
      "R02,Labor,20.05",
      "R03,Parts,0.10",
      "R04,Freight,8.49",
      "R05,Labor,11.02",
      "R06,Parts,3.75",
      "R07,Freight,0.25",
    ].join("\n");
    const parsed = parseSpreadsheetContent(csvText, "auto");
    expect(parsed.error).toBeUndefined();
    expect(parsed.columnMappings["amount_usd"]).toBe("amountMinor");
    expect(parsed.mappedRows).toHaveLength(7);
    const total = parsed.mappedRows.reduce(
      (acc, r) => acc + BigInt(r.amountMinor),
      0n,
    );
    expect(total).toBe(5600n);
  });

  it("surfaces launcherRepairPending and installed_with_launcher_repair_pending in TauriStudioBridge", async () => {
    const g = globalThis as Record<string, unknown>;
    const prev = g.__TAURI_INTERNALS__;
    g.__TAURI_INTERNALS__ = {
      invoke: async () => ({
        ok: true,
        status: "succeeded",
        operationId: "op-repair-pending",
        requestHash: "rh",
        launcherRepairPending: true,
        installOutcomeStatus: "installed_with_launcher_repair_pending",
        installedApp: {
          installId: "inst-rp",
          displayName: "Repair Pending App",
          sanitizedName: "Repair Pending App",
          launcherPath: "",
          version: "1.0.0",
          activeDigest: "sha256:rel-rp",
          capabilities: ["records.read"],
          installedAt: "2026-11-28T00:00:00Z",
          pinned: false,
          recordCount: 0,
          backupTimestamp: "",
          installState: "ACTIVE",
          launcherRepairPending: true,
          registrationStatus: "installed_with_launcher_repair_pending",
        },
      }),
    };
    try {
      const tb = new TauriStudioBridge();
      const res = await tb.installPackage({
        operationId: "op-repair-pending",
        displayName: "Repair Pending App",
        spec: SPEC_V1_1,
        candidateMode: "normal",
        updateMode: false,
        recordCount: 0,
        candidateId: "cand-rp",
      });
      expect(res.ok).toBe(true);
      expect(res.launcherRepairPending).toBe(true);
      expect(res.installOutcomeStatus).toBe("installed_with_launcher_repair_pending");
      expect(res.message).toContain("installed_with_launcher_repair_pending");
    } finally {
      if (prev === undefined) delete g.__TAURI_INTERNALS__;
      else g.__TAURI_INTERNALS__ = prev;
    }
  });

  it("maps all F18-F22 TauriStudioBridge IPC commands and preserves request/response contracts", async () => {
    const g = globalThis as Record<string, unknown>;
    const prev = g.__TAURI_INTERNALS__;
    const calls: Array<{ cmd: string; args: unknown }> = [];
    g.__TAURI_INTERNALS__ = {
      invoke: async (cmd: string, args: unknown) => {
        calls.push({ cmd, args });
        switch (cmd) {
          case "studio_update_installed_app":
            return {
              ok: false,
              status: "blocked",
              operationId: "op-u1",
              requestHash: "rh-u1",
              installId: "inst-1",
              oldDigest: "sha256:stale",
              newDigest: "",
              version: "1.0.0",
              recordCount: 40,
              mutationWatermark: 7,
              activeInstallHistory: [],
              refreshedStateOnConflict: {
                installId: "inst-1",
                displayName: "Supplier",
                sanitizedName: "Supplier",
                launcherPath: "/Applications/Supplier.app",
                version: "1.1.0",
                activeDigest: "sha256:fresh",
                capabilities: ["records.read"],
                installedAt: "2026-11-28T00:00:00Z",
                pinned: false,
                recordCount: 40,
                backupTimestamp: "",
                installState: "ACTIVE",
              },
              error: {
                code: "CAS_CONFLICT",
                category: "Conflict",
                retryable: false,
                requestId: "req-1",
                reason: "CAS_CONFLICT",
                message: "Expected base digest mismatch.",
              },
            };
          case "studio_rollback_installed_app":
            return {
              ok: true,
              status: "succeeded",
              installId: "inst-1",
              activeVersion: "1.0.0",
              activeDigest: "sha256:v1",
              previousDigest: "sha256:v2",
              preservedRecordsCount: 41,
              mutationWatermark: 8,
              grantEpoch: 3,
              pinned: true,
              summary: "Rolled back to v1.0.0",
              guestRelaunchRequired: true,
            };
          case "studio_list_backups":
            return {
              ok: true,
              installId: "inst-1",
              liveRowCount: 41,
              liveMutationWatermark: 8,
              backups: [
                {
                  checkpointPath: "/tmp/cp1.sqlite",
                  checkpointName: "cp1.sqlite",
                  sha256: "abc",
                  watermarkSeq: 5,
                  rowCount: 40,
                  totalsByCurrency: { USD: "35.75" },
                  createdAt: "2026-11-28T00:00:00Z",
                  laterWritesAtRisk: 3,
                },
              ],
            };
          case "studio_restore_data_backup":
            return {
              ok: true,
              status: "succeeded",
              canceled: false,
              installId: "inst-1",
              rescueCheckpointId: "rescue-123",
              rescueBackupPath: "/tmp/rescue-123.sqlite",
              restoredFrom: "/tmp/cp1.sqlite",
              rowCount: 40,
              watermarkSeq: 5,
              totalsByCurrency: { USD: "35.75" },
              message: "Restored backup with rescue snapshot rescue-123.",
            };
          case "studio_pin_version":
            return {
              ok: true,
              status: "succeeded",
              installId: "inst-1",
              digest: "sha256:v1",
              pinned: true,
              activeInstallHistory: [],
              message: "Pinned sha256:v1",
            };
          case "studio_uninstall_app":
            return {
              ok: true,
              status: "succeeded",
              installId: "inst-1",
              dataRetained: true,
              dataDeleted: false,
              launcherRemoved: true,
              message: "Uninstalled launcher; data retained.",
            };
          case "studio_export_package":
            return {
              ok: true,
              status: "succeeded",
              canceled: false,
              installId: "inst-1",
              outPath: "/tmp/app.deskpkg",
              releaseDigest: "sha256:v1",
              archiveSha256: "sha256:arch",
              selectedRowsCount: 0,
              canaryClean: true,
              fileCount: 4,
              members: ["manifest.json"],
              message: "Exported .deskpkg",
            };
          case "studio_export_records_csv":
            return {
              ok: true,
              status: "succeeded",
              canceled: false,
              installId: "inst-1",
              outPath: "/tmp/rows.csv",
              written: 41,
              fileSha256: "sha256:csv",
              formulaNeutralized: true,
              message: "Exported CSV",
            };
          case "studio_export_source":
            return {
              ok: true,
              status: "succeeded",
              canceled: false,
              installId: "inst-1",
              outDir: "/tmp/src-out",
              canaryClean: true,
              fileCount: 6,
              lockfileSha256: "sha256:lock",
              files: ["Cargo.toml"],
              message: "Exported Source",
            };
          case "studio_set_in_app_ai_config":
            return {
              ok: true,
              status: "succeeded",
              config: {
                scopeId: "default",
                provider: "ollama",
                model: "qwen3.5:4b",
                endpoint: "http://127.0.0.1:11434",
                destinationLabel: "ollama",
                updatedAt: "2026-11-28T00:00:00Z",
              },
              keychain: {
                backend: "file-vault",
                unlocked: true,
                builderConfigured: false,
                inAppConfigured: true,
              },
            };
          case "studio_in_app_ai_suggest":
            return {
              ok: true,
              status: "succeeded",
              canceled: false,
              suggestion: "Categorize as Parts",
              route: "local",
              settledMicroUsd: 0,
              dailyTokensUsed: 120,
              message: "Local suggestion ready",
            };
          default:
            throw new Error(`Unexpected invoke: ${cmd}`);
        }
      },
    };
    try {
      const tb = new TauriStudioBridge();
      const upd = await tb.updateInstalledApp({
        operationId: "op-u1",
        installId: "inst-1",
        expectedBaseDigest: "sha256:stale",
        approve: true,
      });
      expect(upd.error?.reason).toBe("CAS_CONFLICT");
      expect(upd.refreshedStateOnConflict?.activeDigest).toBe("sha256:fresh");

      const rb = await tb.rollbackInstalledApp({ installId: "inst-1", pinTarget: true });
      expect(rb.guestRelaunchRequired).toBe(true);
      expect(rb.preservedRecordsCount).toBe(41);

      const backups = await tb.listBackups("inst-1");
      expect(backups.backups).toHaveLength(1);

      const rest = await tb.restoreDataBackup({
        installId: "inst-1",
        checkpointPath: "/tmp/cp1.sqlite",
        confirm: true,
      });
      expect(rest.rescueCheckpointId).toBe("rescue-123");

      const pin = await tb.pinVersion({
        installId: "inst-1",
        digest: "sha256:v1",
        pinned: true,
      });
      expect(pin.pinned).toBe(true);

      const uninst = await tb.uninstallApp({
        installId: "inst-1",
        keepData: true,
        confirmDeleteData: false,
      });
      expect(uninst.dataRetained).toBe(true);

      const pkg = await tb.exportPackage({ installId: "inst-1" });
      expect(pkg.selectedRowsCount).toBe(0);
      expect(pkg.canaryClean).toBe(true);

      const csvRes = await tb.exportRecordsCsv({ installId: "inst-1" });
      expect(csvRes.formulaNeutralized).toBe(true);

      const srcRes = await tb.exportSource({ installId: "inst-1" });
      expect(srcRes.canaryClean).toBe(true);

      const cfgRes = await tb.setInAppAiConfig({ provider: "ollama" });
      expect(cfgRes.config.provider).toBe("ollama");

      const aiRes = await tb.runInAppAiSuggest({
        operationId: "op-ai-1",
        installId: "inst-1",
        rowIds: ["R1"],
        rows: [
          {
            id: "R1",
            revision: 1,
            category: "Parts",
            amountMinor: "1234",
            currency: "USD",
            status: "new",
            note: "valve",
          },
        ],
        action: "use-local",
        strictLocalOnly: false,
        inAppProvider: "ollama",
        endpoint: "http://127.0.0.1:11434",
        destination: "ollama",
        aiOfflineSimulated: false,
      });
      expect(aiRes.ok).toBe(true);
      expect(aiRes.dailyTokensUsed).toBe(120);
      expect(calls.map((c) => c.cmd)).toEqual([
        "studio_update_installed_app",
        "studio_rollback_installed_app",
        "studio_list_backups",
        "studio_restore_data_backup",
        "studio_pin_version",
        "studio_uninstall_app",
        "studio_export_package",
        "studio_export_records_csv",
        "studio_export_source",
        "studio_set_in_app_ai_config",
        "studio_in_app_ai_suggest",
      ]);
    } finally {
      if (prev === undefined) delete g.__TAURI_INTERNALS__;
      else g.__TAURI_INTERNALS__ = prev;
    }
  });
});
