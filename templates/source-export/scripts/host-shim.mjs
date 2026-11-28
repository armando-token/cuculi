export function createHostShim(initialRows = DEFAULT_ROWS) {
  const rows = initialRows.map((r) => ({ ...r }));
  const seenOps = new Map();
  let readyCalled = false;

  function computeTotals(filtered) {
    const byCurrency = {};
    for (const row of filtered) {
      const prev = BigInt(byCurrency[row.currency] ?? "0");
      byCurrency[row.currency] = (prev + BigInt(row.amountMinor)).toString();
    }
    const keys = Object.keys(byCurrency);
    const filteredTotalMinor = keys.length === 1 ? byCurrency[keys[0]] : "0";
    return { filteredTotalMinor, filteredTotalsByCurrency: byCurrency };
  }

  return {
    isReady() {
      return readyCalled;
    },
    host: {
      records: {
        async list({ category, limit = 50 }) {
          const filtered = category ? rows.filter((r) => r.category === category) : rows.slice();
          const sliced = filtered.slice(0, limit);
          const { filteredTotalMinor, filteredTotalsByCurrency } = computeTotals(filtered);
          return { rows: sliced, filteredTotalMinor, filteredTotalsByCurrency };
        },
        async update({ id, expectedRevision, patch, operationId }) {
          if (seenOps.has(operationId)) {
            return seenOps.get(operationId);
          }
          const target = rows.find((r) => r.id === id);
          if (!target) {
            throw new Error(`VALIDATION_ERROR: record '${id}' not found`);
          }
          if (target.revision !== expectedRevision) {
            throw new Error(`REVISION_CONFLICT: currentRevision=${target.revision}`);
          }
          if (patch.status !== undefined) target.status = patch.status;
          if (patch.note !== undefined) target.note = patch.note;
          target.revision += 1;
          const snapshot = { ...target };
          seenOps.set(operationId, snapshot);
          return snapshot;
        },
      },
      files: {
        async importTable() {
          return { batchId: "shim-batch-1", rows: rows.length };
        },
        async exportView({ category }) {
          const count = category ? rows.filter((r) => r.category === category).length : rows.length;
          return { written: count };
        },
      },
      ai: {
        async suggest({ rowIds }) {
          return {
            suggestion: `Shim reviewed ${rowIds.length} row(s) offline`,
            route: "local",
            receiptId: "shim-receipt-1",
          };
        },
      },
      lifecycle: {
        async ready() {
          readyCalled = true;
        },
      },
    },
  };
}

const DEFAULT_ROWS = [
  { id: "A1", category: "Parts", amountMinor: "1050", currency: "USD", status: "new", note: "", revision: 0 },
  { id: "A2", category: "Labor", amountMinor: "2000", currency: "USD", status: "new", note: "", revision: 0 },
  { id: "A3", category: "Parts", amountMinor: "525", currency: "USD", status: "new", note: "", revision: 0 },
];

if (process.argv[1] && process.argv[1].endsWith("host-shim.mjs")) {
  const shim = createHostShim();
  const page = await shim.host.records.list({ limit: 50 });
  await shim.host.lifecycle.ready();
  console.log(JSON.stringify({ ok: true, mode: "offline-host-shim", page }));
}
