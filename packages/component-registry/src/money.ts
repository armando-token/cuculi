import type { AppSpecV1, MoneyFieldSpec } from "@antropic/app-spec";
import {
  DesktopHostValidationError,
  parseMinorUnits,
  validateIso4217Currency,
  type Page,
  type Row,
} from "@antropic/sdk";

const CURRENCY_SYMBOLS: Record<string, string> = {
  USD: "$",
  EUR: "€",
  GBP: "£",
  JPY: "¥",
};

/**
 * Formats an exact signed base-10 minor-unit string using BigInt arithmetic only.
 * Never converts minor units to IEEE-754 Number.
 */
export function formatMinorUnits(
  amountMinor: string,
  currency: string,
  scale = 2,
): string {
  if (!Number.isInteger(scale) || scale < 0 || scale > 4) {
    throw new DesktopHostValidationError(`Currency scale must be integer 0..4, got ${String(scale)}`);
  }
  const iso = validateIso4217Currency(currency);
  const minor = parseMinorUnits(amountMinor);
  const negative = minor < 0n;
  const abs = negative ? -minor : minor;

  const divisor = 10n ** BigInt(scale);
  const whole = abs / divisor;
  const frac = abs % divisor;
  const numeric =
    scale === 0
      ? whole.toString()
      : `${whole.toString()}.${frac.toString().padStart(scale, "0")}`;

  const symbol = CURRENCY_SYMBOLS[iso];
  const prefix = negative ? "-" : "";
  if (symbol !== undefined) {
    return `${prefix}${symbol}${numeric}`;
  }
  return `${prefix}${iso} ${numeric}`;
}

export type CurrencyBucket = {
  currency: string;
  amountMinor: string;
  formatted: string;
};

export type FooterTotalsSummary = {
  scope: "all" | "filtered";
  rowCount: number;
  buckets: CurrencyBucket[];
  isMultiCurrency: boolean;
};

export function findPrimaryMoneyField(spec: AppSpecV1): MoneyFieldSpec {
  const view = spec.views[0];
  const footerFieldId = view?.footer?.field;
  for (const field of spec.fields) {
    if (field.type === "money" && (footerFieldId === undefined || field.id === footerFieldId)) {
      return field;
    }
  }
  for (const field of spec.fields) {
    if (field.type === "money") {
      return field;
    }
  }
  return {
    id: "amountMinor",
    type: "money",
    currency: "USD",
    scale: 2,
  };
}

export type TotalsInput = {
  totalMinor: string;
  totalsByCurrency?: Record<string, string>;
  rowCount: number;
};

export function computeFooterTotals(
  page: Page,
  rows: readonly Row[],
  spec: AppSpecV1,
  allTotals?: TotalsInput,
): FooterTotalsSummary {
  const view = spec.views[0];
  const scope: "all" | "filtered" = view?.footer?.scope ?? "filtered";
  const moneyField = findPrimaryMoneyField(spec);

  const sourceTotals: TotalsInput =
    scope === "all" && allTotals !== undefined
      ? allTotals
      : {
          totalMinor: page.filteredTotalMinor,
          totalsByCurrency: page.filteredTotalsByCurrency,
          rowCount: rows.length,
        };

  const byCurrency = sourceTotals.totalsByCurrency;
  if (byCurrency !== undefined) {
    const currencies = Object.keys(byCurrency).sort();
    if (currencies.length > 0) {
      const buckets: CurrencyBucket[] = currencies.map((cur) => {
        const amt = byCurrency[cur] ?? "0";
        return {
          currency: cur,
          amountMinor: amt,
          formatted: formatMinorUnits(amt, cur, moneyField.scale),
        };
      });
      return {
        scope,
        rowCount: sourceTotals.rowCount,
        buckets,
        isMultiCurrency: buckets.length > 1,
      };
    }
  }

  // Single-currency or empty page fallback
  const fallbackCurrency =
    sourceTotals.rowCount === 0
      ? moneyField.currency
      : (rows[0]?.currency ?? moneyField.currency);

  const totalMinor = sourceTotals.rowCount === 0 ? "0" : sourceTotals.totalMinor;
  return {
    scope,
    rowCount: sourceTotals.rowCount,
    buckets: [
      {
        currency: fallbackCurrency,
        amountMinor: totalMinor,
        formatted: formatMinorUnits(totalMinor, fallbackCurrency, moneyField.scale),
      },
    ],
    isMultiCurrency: false,
  };
}
