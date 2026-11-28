use std::collections::HashSet;
use std::fmt;

use serde::Deserializer;
use serde::de::{DeserializeSeed, Error as DeError, MapAccess, SeqAccess, Visitor};

use crate::error::ContractError;

const DUPLICATE_KEY_PREFIX: &str = "__ANTROPIC_DUPLICATE_KEY__:";

#[derive(Debug, Clone, PartialEq)]
pub enum StrictJsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<StrictJsonValue>),
    Object(Vec<(String, StrictJsonValue)>),
}

struct StrictJsonVisitor;

impl<'de> Visitor<'de> for StrictJsonVisitor {
    type Value = StrictJsonValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a valid strict JSON value with unique object keys")
    }

    fn visit_bool<E: DeError>(self, v: bool) -> Result<Self::Value, E> {
        Ok(StrictJsonValue::Bool(v))
    }

    fn visit_i64<E: DeError>(self, v: i64) -> Result<Self::Value, E> {
        let f = v as f64;
        if !f.is_finite() {
            return Err(E::custom("non-finite number"));
        }
        Ok(StrictJsonValue::Number(if f == 0.0 { 0.0 } else { f }))
    }

    fn visit_u64<E: DeError>(self, v: u64) -> Result<Self::Value, E> {
        let f = v as f64;
        if !f.is_finite() {
            return Err(E::custom("non-finite number"));
        }
        Ok(StrictJsonValue::Number(if f == 0.0 { 0.0 } else { f }))
    }

    fn visit_f64<E: DeError>(self, v: f64) -> Result<Self::Value, E> {
        if !v.is_finite() {
            return Err(E::custom("non-finite number"));
        }
        Ok(StrictJsonValue::Number(if v == 0.0 { 0.0 } else { v }))
    }

    fn visit_str<E: DeError>(self, v: &str) -> Result<Self::Value, E> {
        Ok(StrictJsonValue::String(v.to_owned()))
    }

    fn visit_string<E: DeError>(self, v: String) -> Result<Self::Value, E> {
        Ok(StrictJsonValue::String(v))
    }

    fn visit_unit<E: DeError>(self) -> Result<Self::Value, E> {
        Ok(StrictJsonValue::Null)
    }

    fn visit_none<E: DeError>(self) -> Result<Self::Value, E> {
        Ok(StrictJsonValue::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictJsonSeed)? {
            items.push(elem);
        }
        Ok(StrictJsonValue::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(A::Error::custom(format!("{DUPLICATE_KEY_PREFIX}{key}")));
            }
            let value = map.next_value_seed(StrictJsonSeed)?;
            entries.push((key, value));
        }
        Ok(StrictJsonValue::Object(entries))
    }
}

struct StrictJsonSeed;

impl<'de> DeserializeSeed<'de> for StrictJsonSeed {
    type Value = StrictJsonValue;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(StrictJsonVisitor)
    }
}

/// Parses JSON while rejecting duplicate keys at any object depth, trailing data, and non-finite numbers.
pub fn parse_strict_json(input: &str) -> Result<StrictJsonValue, ContractError> {
    let mut de = serde_json::Deserializer::from_str(input);
    let value = StrictJsonSeed.deserialize(&mut de).map_err(|err| {
        let msg = err.to_string();
        if let Some(pos) = msg.find(DUPLICATE_KEY_PREFIX) {
            let after = &msg[pos + DUPLICATE_KEY_PREFIX.len()..];
            // Strip optional serde_json line/column suffix
            let key = after
                .rsplit_once(" at line ")
                .map(|(prefix, _)| prefix)
                .unwrap_or(after);
            return ContractError::DuplicateJsonKey(key.to_owned());
        }
        ContractError::InvalidJson(msg)
    })?;
    de.end()
        .map_err(|err| ContractError::InvalidJson(err.to_string()))?;
    Ok(value)
}

/// Canonicalizes a strict JSON AST into an RFC 8785 JCS UTF-8 string.
pub fn canonicalize_jcs_string(value: &StrictJsonValue) -> Result<String, ContractError> {
    let mut out = String::new();
    write_jcs_value(value, &mut out)?;
    Ok(out)
}

/// Canonicalizes a strict JSON AST into RFC 8785 JCS UTF-8 bytes.
pub fn canonicalize_jcs_bytes(value: &StrictJsonValue) -> Result<Vec<u8>, ContractError> {
    Ok(canonicalize_jcs_string(value)?.into_bytes())
}

/// Parses strict JSON input and returns its RFC 8785 JCS UTF-8 bytes.
pub fn parse_and_canonicalize_jcs_bytes(input: &str) -> Result<Vec<u8>, ContractError> {
    let parsed = parse_strict_json(input)?;
    canonicalize_jcs_bytes(&parsed)
}

fn write_jcs_value(value: &StrictJsonValue, out: &mut String) -> Result<(), ContractError> {
    match value {
        StrictJsonValue::Null => out.push_str("null"),
        StrictJsonValue::Bool(true) => out.push_str("true"),
        StrictJsonValue::Bool(false) => out.push_str("false"),
        StrictJsonValue::Number(n) => {
            if !n.is_finite() {
                return Err(ContractError::NonFiniteNumber);
            }
            if *n == 0.0 {
                out.push('0');
            } else {
                let mut buf = ryu_js::Buffer::new();
                out.push_str(buf.format_finite(*n));
            }
        }
        StrictJsonValue::String(s) => write_jcs_string(s, out),
        StrictJsonValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_value(item, out)?;
            }
            out.push(']');
        }
        StrictJsonValue::Object(entries) => {
            let mut sorted: Vec<&(String, StrictJsonValue)> = entries.iter().collect();
            // RFC 8785 Section 3.2.3: sort by UTF-16 code units, NOT UTF-8 bytes.
            sorted.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push('{');
            for (idx, (key, val)) in sorted.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_string(key, out);
                out.push(':');
                write_jcs_value(val, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                let hi = char::from_digit((code >> 4) & 0xF, 16).unwrap_or('0');
                let lo = char::from_digit(code & 0xF, 16).unwrap_or('0');
                out.push_str("\\u00");
                out.push(hi);
                out.push(lo);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Converts a `StrictJsonValue` into a `serde_json::Value` for typed deserialization
/// after duplicate keys have already been rejected.
pub fn strict_to_serde_value(value: &StrictJsonValue) -> Result<serde_json::Value, ContractError> {
    match value {
        StrictJsonValue::Null => Ok(serde_json::Value::Null),
        StrictJsonValue::Bool(b) => Ok(serde_json::Value::Bool(*b)),
        StrictJsonValue::Number(n) => {
            if !n.is_finite() {
                return Err(ContractError::NonFiniteNumber);
            }
            // Preserve exact integer representation when possible so u32/u64 deserializers succeed
            let norm = if *n == 0.0 { 0.0 } else { *n };
            if norm.fract() == 0.0 && norm >= (i64::MIN as f64) && norm <= (i64::MAX as f64) {
                if norm >= 0.0 && norm <= (u64::MAX as f64) && norm <= 9_007_199_254_740_991.0 {
                    return Ok(serde_json::Value::Number(serde_json::Number::from(
                        norm as u64,
                    )));
                }
                if (-9_007_199_254_740_991.0..=9_007_199_254_740_991.0).contains(&norm) {
                    return Ok(serde_json::Value::Number(serde_json::Number::from(
                        norm as i64,
                    )));
                }
            }
            serde_json::Number::from_f64(norm)
                .map(serde_json::Value::Number)
                .ok_or(ContractError::NonFiniteNumber)
        }
        StrictJsonValue::String(s) => Ok(serde_json::Value::String(s.clone())),
        StrictJsonValue::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(strict_to_serde_value(item)?);
            }
            Ok(serde_json::Value::Array(out))
        }
        StrictJsonValue::Object(entries) => {
            let mut map = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                map.insert(k.clone(), strict_to_serde_value(v)?);
            }
            Ok(serde_json::Value::Object(map))
        }
    }
}
