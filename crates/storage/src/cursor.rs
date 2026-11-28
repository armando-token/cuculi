use antropic_contract::sha256_hex;

use crate::error::StorageError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SortKey {
    pub sort_order: i64,
    pub id: String,
}

fn query_binding_hash_filtered(install_id: &str, filter: Option<(&str, &str)>) -> String {
    let payload = match filter {
        None => format!("{install_id}\0"),
        Some(("category", v)) => format!("{install_id}\0{v}"),
        Some((f, v)) => format!("{install_id}\0{f}\0{v}"),
    };
    let full = sha256_hex(payload.as_bytes());
    full[..16].to_owned()
}

pub fn encode_cursor(
    install_id: &str,
    category: Option<&str>,
    key: &SortKey,
) -> Result<String, StorageError> {
    encode_cursor_filtered(install_id, category.map(|c| ("category", c)), key)
}

pub fn encode_cursor_filtered(
    install_id: &str,
    filter: Option<(&str, &str)>,
    key: &SortKey,
) -> Result<String, StorageError> {
    let hash = query_binding_hash_filtered(install_id, filter);
    let encoded_id = hex::encode(key.id.as_bytes());
    let token = format!("v1:{hash}:{}:{encoded_id}", key.sort_order);
    if token.len() > 1024 {
        return Err(StorageError::InvalidData(
            "encoded pagination cursor exceeds 1024-byte contract limit".to_owned(),
        ));
    }
    Ok(token)
}

pub fn decode_cursor(
    token: &str,
    expected_install_id: &str,
    expected_category: Option<&str>,
) -> Result<SortKey, StorageError> {
    decode_cursor_filtered(
        token,
        expected_install_id,
        expected_category.map(|c| ("category", c)),
    )
}

pub fn decode_cursor_filtered(
    token: &str,
    expected_install_id: &str,
    expected_filter: Option<(&str, &str)>,
) -> Result<SortKey, StorageError> {
    if token.is_empty() || token.len() > 1024 {
        return Err(StorageError::InvalidData(
            "cursor token must be 1..=1024 bytes".to_owned(),
        ));
    }
    let parts: Vec<&str> = token.split(':').collect();
    if parts.len() != 4 || parts[0] != "v1" {
        return Err(StorageError::InvalidData(
            "malformed pagination cursor".to_owned(),
        ));
    }

    let expected_hash = query_binding_hash_filtered(expected_install_id, expected_filter);
    if parts[1] != expected_hash {
        return Err(StorageError::InvalidData(
            "cursor is not bound to this app installation and query filter".to_owned(),
        ));
    }

    let sort_order = parts[2]
        .parse::<i64>()
        .map_err(|_| StorageError::InvalidData("invalid sort_order in cursor".to_owned()))?;

    let id_bytes = hex::decode(parts[3])
        .map_err(|_| StorageError::InvalidData("invalid hex id in cursor".to_owned()))?;
    let id = String::from_utf8(id_bytes)
        .map_err(|_| StorageError::InvalidData("non-UTF8 id in cursor".to_owned()))?;
    if id.is_empty() || id.len() > 256 {
        return Err(StorageError::InvalidData(
            "cursor record id out of bounds".to_owned(),
        ));
    }

    Ok(SortKey { sort_order, id })
}
