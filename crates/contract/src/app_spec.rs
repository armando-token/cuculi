use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::error::ContractError;
use crate::json_jcs::{StrictJsonValue, parse_strict_json, strict_to_serde_value};

pub const APP_SPEC_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppSpecV1 {
    pub spec_version: u32,
    pub archetype: Archetype,
    pub entity: EntityKind,
    pub fields: Vec<FieldSpec>,
    pub views: Vec<ViewSpec>,
    pub actions: Vec<ActionSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Archetype {
    #[serde(rename = "review-table")]
    ReviewTable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntityKind {
    #[serde(rename = "records")]
    Records,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum FieldSpec {
    Text {
        id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        editable: Option<bool>,
    },
    Money {
        id: String,
        currency: String,
        scale: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        editable: Option<bool>,
    },
    Enum {
        id: String,
        values: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        editable: Option<bool>,
    },
}

impl FieldSpec {
    pub fn id(&self) -> &str {
        match self {
            FieldSpec::Text { id, .. }
            | FieldSpec::Money { id, .. }
            | FieldSpec::Enum { id, .. } => id,
        }
    }

    pub fn is_updatable(&self) -> bool {
        match self {
            FieldSpec::Money { .. } => false,
            FieldSpec::Text { editable, .. } => editable.unwrap_or(false),
            FieldSpec::Enum { editable, .. } => editable.unwrap_or(true),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ViewSpec {
    pub id: String,
    pub component: ViewComponent,
    pub columns: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<FilterSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub footer: Option<FooterSpec>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ViewComponent {
    ReviewTable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FilterSpec {
    pub field: String,
    pub operator: FilterOperator,
    pub optional: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FilterOperator {
    #[serde(rename = "equals")]
    Equals,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FooterSpec {
    pub aggregate: FooterAggregate,
    pub field: String,
    pub scope: FooterScope,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FooterAggregate {
    #[serde(rename = "sum")]
    Sum,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FooterScope {
    #[serde(rename = "filtered")]
    Filtered,
    #[serde(rename = "all")]
    All,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum ActionSpec {
    #[serde(rename = "update")]
    Update { id: String, fields: Vec<String> },
    #[serde(rename = "ai.suggest")]
    AiSuggest {
        id: String,
        purpose: AiPurpose,
        fields: Vec<String>,
    },
}

impl ActionSpec {
    pub fn id(&self) -> &str {
        match self {
            ActionSpec::Update { id, .. } | ActionSpec::AiSuggest { id, .. } => id,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AiPurpose {
    #[serde(rename = "review-anomaly")]
    ReviewAnomaly,
}

fn is_valid_identifier(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn is_valid_action_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
}

impl AppSpecV1 {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.spec_version != APP_SPEC_VERSION {
            return Err(ContractError::UnsupportedSpecVersion {
                expected: APP_SPEC_VERSION,
                actual: self.spec_version,
            });
        }

        if self.fields.is_empty() {
            return Err(ContractError::InvalidAppSpec(
                "fields must not be empty".to_owned(),
            ));
        }

        let mut field_map: HashMap<&str, &FieldSpec> = HashMap::new();
        for field in &self.fields {
            let id = field.id();
            if !is_valid_identifier(id) {
                return Err(ContractError::InvalidAppSpec(format!(
                    "invalid field id '{id}'"
                )));
            }
            if field_map.insert(id, field).is_some() {
                return Err(ContractError::InvalidAppSpec(format!(
                    "duplicate field id '{id}'"
                )));
            }
            match field {
                FieldSpec::Text { .. } => {}
                FieldSpec::Money {
                    currency,
                    scale,
                    editable,
                    ..
                } => {
                    if *editable == Some(true) {
                        return Err(ContractError::InvalidAppSpec(format!(
                            "money field '{id}' cannot set editable: true in v1 review-table"
                        )));
                    }
                    if currency.len() != 3 || !currency.bytes().all(|b| b.is_ascii_uppercase()) {
                        return Err(ContractError::InvalidAppSpec(format!(
                            "money field '{id}' currency '{currency}' must be 3-letter uppercase ISO-4217"
                        )));
                    }
                    if *scale > 4 {
                        return Err(ContractError::InvalidAppSpec(format!(
                            "money field '{id}' scale {scale} exceeds max 4"
                        )));
                    }
                }
                FieldSpec::Enum { values, .. } => {
                    if values.is_empty() {
                        return Err(ContractError::InvalidAppSpec(format!(
                            "enum field '{id}' values must not be empty"
                        )));
                    }
                    let mut seen_vals = HashSet::new();
                    for val in values {
                        if val.is_empty() || val.trim() != val {
                            return Err(ContractError::InvalidAppSpec(format!(
                                "enum field '{id}' contains empty or untrimmed value '{val}'"
                            )));
                        }
                        if !seen_vals.insert(val.as_str()) {
                            return Err(ContractError::InvalidAppSpec(format!(
                                "enum field '{id}' contains duplicate value '{val}'"
                            )));
                        }
                    }
                }
            }
        }

        if self.views.is_empty() {
            return Err(ContractError::InvalidAppSpec(
                "views must not be empty".to_owned(),
            ));
        }

        let mut view_ids = HashSet::new();
        for view in &self.views {
            if !is_valid_action_id(&view.id) {
                return Err(ContractError::InvalidAppSpec(format!(
                    "invalid view id '{}'",
                    view.id
                )));
            }
            if !view_ids.insert(view.id.as_str()) {
                return Err(ContractError::InvalidAppSpec(format!(
                    "duplicate view id '{}'",
                    view.id
                )));
            }
            if view.columns.is_empty() {
                return Err(ContractError::InvalidAppSpec(format!(
                    "view '{}' columns must not be empty",
                    view.id
                )));
            }
            let mut col_seen = HashSet::new();
            for col in &view.columns {
                if !field_map.contains_key(col.as_str()) {
                    return Err(ContractError::InvalidAppSpec(format!(
                        "view '{}' column '{}' references unknown field",
                        view.id, col
                    )));
                }
                if !col_seen.insert(col.as_str()) {
                    return Err(ContractError::InvalidAppSpec(format!(
                        "view '{}' has duplicate column '{}'",
                        view.id, col
                    )));
                }
            }

            if let Some(filter) = &view.filter
                && !field_map.contains_key(filter.field.as_str())
            {
                return Err(ContractError::InvalidAppSpec(format!(
                    "view '{}' filter references unknown field '{}'",
                    view.id, filter.field
                )));
            }

            if let Some(footer) = &view.footer {
                let target = field_map.get(footer.field.as_str()).ok_or_else(|| {
                    ContractError::InvalidAppSpec(format!(
                        "view '{}' footer references unknown field '{}'",
                        view.id, footer.field
                    ))
                })?;
                if !matches!(target, FieldSpec::Money { .. }) {
                    return Err(ContractError::InvalidAppSpec(format!(
                        "view '{}' footer sum requires money field, got '{}'",
                        view.id, footer.field
                    )));
                }
            }
        }

        let mut action_ids = HashSet::new();
        for action in &self.actions {
            let aid = action.id();
            if !is_valid_action_id(aid) {
                return Err(ContractError::InvalidAppSpec(format!(
                    "invalid action id '{aid}'"
                )));
            }
            if !action_ids.insert(aid) {
                return Err(ContractError::InvalidAppSpec(format!(
                    "duplicate action id '{aid}'"
                )));
            }

            match action {
                ActionSpec::Update { id, fields } => {
                    if fields.is_empty() {
                        return Err(ContractError::InvalidAppSpec(format!(
                            "action '{id}' fields must not be empty"
                        )));
                    }
                    let mut seen_fields = HashSet::new();
                    for fname in fields {
                        let f = field_map.get(fname.as_str()).ok_or_else(|| {
                            ContractError::InvalidAppSpec(format!(
                                "action '{id}' references unknown field '{fname}'"
                            ))
                        })?;
                        if !seen_fields.insert(fname.as_str()) {
                            return Err(ContractError::InvalidAppSpec(format!(
                                "action '{id}' contains duplicate field '{fname}'"
                            )));
                        }
                        if !f.is_updatable() {
                            return Err(ContractError::InvalidAppSpec(format!(
                                "action '{id}' targets non-updatable or money field '{fname}'"
                            )));
                        }
                    }
                }
                ActionSpec::AiSuggest { id, fields, .. } => {
                    if fields.is_empty() {
                        return Err(ContractError::InvalidAppSpec(format!(
                            "action '{id}' fields must not be empty"
                        )));
                    }
                    let mut seen_fields = HashSet::new();
                    for fname in fields {
                        if !field_map.contains_key(fname.as_str()) {
                            return Err(ContractError::InvalidAppSpec(format!(
                                "action '{id}' references unknown field '{fname}'"
                            )));
                        }
                        if !seen_fields.insert(fname.as_str()) {
                            return Err(ContractError::InvalidAppSpec(format!(
                                "action '{id}' contains duplicate field '{fname}'"
                            )));
                        }
                    }
                }
            }
        }

        Ok(())
    }
}

pub fn parse_and_validate_app_spec(raw_json: &str) -> Result<AppSpecV1, ContractError> {
    let strict = parse_strict_json(raw_json)?;
    let serde_val = strict_to_serde_value(&strict)?;

    if let Some(obj) = serde_val.as_object() {
        if let Some(v) = obj.get("specVersion").and_then(serde_json::Value::as_u64)
            && v != u64::from(APP_SPEC_VERSION)
        {
            return Err(ContractError::UnsupportedSpecVersion {
                expected: APP_SPEC_VERSION,
                actual: u32::try_from(v).unwrap_or(u32::MAX),
            });
        }
        if let Some(actions) = obj.get("actions").and_then(serde_json::Value::as_array) {
            for action in actions {
                if let Some(kind) = action.get("kind").and_then(serde_json::Value::as_str)
                    && kind != "update"
                    && kind != "ai.suggest"
                {
                    return Err(ContractError::InvalidAppSpec(format!(
                        "unsupported action kind '{kind}'"
                    )));
                }
            }
        }
    }

    let _ = StrictJsonValue::Null; // keep import cleanly referenced if needed
    let spec: AppSpecV1 = serde_json::from_value(serde_val)
        .map_err(|e| ContractError::InvalidAppSpec(e.to_string()))?;
    spec.validate()?;
    Ok(spec)
}
