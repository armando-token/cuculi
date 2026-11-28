use std::collections::BTreeMap;

use antropic_contract::validate_iso4217_currency;

use crate::error::StorageError;

#[derive(Debug, Default, Clone)]
pub struct CurrencyAccumulator {
    totals: BTreeMap<String, i64>,
}

impl CurrencyAccumulator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, currency: &str, amount_minor: i64) -> Result<(), StorageError> {
        validate_iso4217_currency(currency)?;
        let entry = self.totals.entry(currency.to_owned()).or_insert(0);
        *entry = entry.checked_add(amount_minor).ok_or_else(|| {
            StorageError::NumericOverflow(format!(
                "currency '{currency}' sum overflowed signed 64-bit integer range"
            ))
        })?;
        Ok(())
    }

    pub fn into_map(self) -> BTreeMap<String, i64> {
        self.totals
    }

    pub fn to_page_totals(&self) -> (String, Option<BTreeMap<String, String>>) {
        let mut by_cur = BTreeMap::new();
        for (cur, val) in &self.totals {
            by_cur.insert(cur.clone(), val.to_string());
        }
        let filtered_total_minor = if self.totals.len() == 1 {
            self.totals
                .values()
                .next()
                .map(|v| v.to_string())
                .unwrap_or_else(|| "0".to_owned())
        } else {
            "0".to_owned()
        };
        (filtered_total_minor, Some(by_cur))
    }
}

pub fn checked_sum_i64<I>(values: I) -> Result<i64, StorageError>
where
    I: IntoIterator<Item = i64>,
{
    let mut acc: i64 = 0;
    for v in values {
        acc = acc.checked_add(v).ok_or_else(|| {
            StorageError::NumericOverflow("sum overflowed signed 64-bit integer range".to_owned())
        })?;
    }
    Ok(acc)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecimalParseErrorKind {
    Empty,
    LocaleAmbiguous(String),
    TooManyDecimals(String),
    InvalidSyntax(String),
    Overflow(String),
}

/// Parses a human-readable decimal monetary string (e.g. `"10.50"`, `"-15.75"`, `"20"`)
/// into exact signed minor units (`i64`, scale = 2) using integer math only.
pub fn parse_decimal_to_minor_units(raw: &str) -> Result<i64, StorageError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StorageError::InvalidData(
            "monetary amount cannot be empty".to_owned(),
        ));
    }

    // Reject locale-ambiguous separators (thousands commas, comma decimals, spaces)
    if trimmed.contains(',') || trimmed.contains(' ') || trimmed.contains('_') {
        return Err(StorageError::InvalidData(format!(
            "locale-ambiguous punctuation in amount '{trimmed}' (expected plain '.' decimal without thousands separators)"
        )));
    }

    if trimmed.starts_with('+') {
        return Err(StorageError::InvalidData(format!(
            "explicit '+' prefix in amount '{trimmed}' requires mapping confirmation"
        )));
    }

    let (negative, unsigned) = if let Some(rest) = trimmed.strip_prefix('-') {
        (true, rest)
    } else {
        (false, trimmed)
    };

    if unsigned.is_empty() {
        return Err(StorageError::InvalidData(format!(
            "invalid monetary amount '{trimmed}'"
        )));
    }

    let mut parts = unsigned.split('.');
    let whole_str = parts.next().unwrap_or("");
    let frac_opt = parts.next();
    if parts.next().is_some() {
        return Err(StorageError::InvalidData(format!(
            "multiple decimal points / locale-ambiguous syntax in amount '{trimmed}'"
        )));
    }

    if whole_str.is_empty() || !whole_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(StorageError::InvalidData(format!(
            "invalid integer part in amount '{trimmed}'"
        )));
    }

    let frac_minor: i64 = match frac_opt {
        None => 0,
        Some(frac) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return Err(StorageError::InvalidData(format!(
                    "invalid fractional part in amount '{trimmed}'"
                )));
            }
            if frac.len() > 2 {
                return Err(StorageError::InvalidData(format!(
                    "amount '{trimmed}' has more than 2 decimal places"
                )));
            }
            let parsed = frac.parse::<i64>().map_err(|e| {
                StorageError::InvalidData(format!("invalid fraction '{frac}': {e}"))
            })?;
            if frac.len() == 1 { parsed * 10 } else { parsed }
        }
    };

    let whole_val = whole_str.parse::<i64>().map_err(|_| {
        StorageError::NumericOverflow(format!("amount '{trimmed}' exceeds i64 range"))
    })?;
    let scaled_whole = whole_val.checked_mul(100).ok_or_else(|| {
        StorageError::NumericOverflow(format!("amount '{trimmed}' overflows i64 minor units"))
    })?;

    if negative {
        let neg_whole = scaled_whole.checked_neg().ok_or_else(|| {
            StorageError::NumericOverflow(format!("amount '{trimmed}' overflows i64 minor units"))
        })?;
        neg_whole.checked_sub(frac_minor).ok_or_else(|| {
            StorageError::NumericOverflow(format!("amount '{trimmed}' overflows i64 minor units"))
        })
    } else {
        scaled_whole.checked_add(frac_minor).ok_or_else(|| {
            StorageError::NumericOverflow(format!("amount '{trimmed}' overflows i64 minor units"))
        })
    }
}

pub fn format_minor_units(minor: i64) -> String {
    let neg = minor < 0;
    let abs = minor.unsigned_abs();
    let whole = abs / 100;
    let frac = abs % 100;
    if neg {
        format!("-{whole}.{frac:02}")
    } else {
        format!("{whole}.{frac:02}")
    }
}
