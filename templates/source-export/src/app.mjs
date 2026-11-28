import { validateAppSpec } from "../sdk/app-spec.mjs";

export function formatMinorUnits(amountMinorStr, currency = "USD") {
  const n = BigInt(String(amountMinorStr));
  const neg = n < 0n;
  const abs = neg ? -n : n;
  const whole = abs / 100n;
  const frac = (abs % 100n).toString().padStart(2, "0");
  return `${neg ? "-" : ""}${whole}.${frac} ${currency}`;
}

export async function mountExportedApp(host, rawSpec, rootElement) {
  const spec = validateAppSpec(rawSpec);
  const state = {
    category: undefined,
    page: { rows: [], filteredTotalMinor: "0" },
  };

  async function refresh() {
    state.page = await host.records.list({
      category: state.category,
      limit: 50,
    });
    if (rootElement && typeof rootElement.innerHTML === "string") {
      const view = spec.views[0];
      const rowsHtml = state.page.rows
        .map(
          (row) =>
            `<tr><td>${escapeHtml(row.id)}</td><td>${escapeHtml(row.category)}</td><td>${escapeHtml(
              formatMinorUnits(row.amountMinor, row.currency),
            )}</td><td>${escapeHtml(row.status)}</td><td>${escapeHtml(row.note)}</td></tr>`,
        )
        .join("");
      rootElement.innerHTML = `<section data-view="${escapeHtml(view.id)}"><table><tbody>${rowsHtml}</tbody></table><footer>Total: ${escapeHtml(
        formatMinorUnits(state.page.filteredTotalMinor, state.page.rows[0]?.currency ?? "USD"),
      )}</footer></section>`;
    }
  }

  await refresh();
  await host.lifecycle.ready();

  return {
    refresh,
    getSpec() {
      return spec;
    },
  };
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}
