use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::mpsc::{self, Receiver, SyncSender};

use antropic_storage::AppDatabase;
use serde::{Deserialize, Serialize};

use crate::error::BrokerError;

const CHANNEL_CAPACITY: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordsChangedEvent {
    pub install_id: String,
    pub mutation_seq: i64,
    pub record_id: String,
    pub revision: u64,
    pub operation_id: String,
    pub committed_at: String,
}

#[derive(Debug, Default)]
pub struct BroadcastHub {
    subscribers: Mutex<HashMap<String, Vec<SyncSender<RecordsChangedEvent>>>>,
}

impl BroadcastHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn subscribe(&self, install_id: &str) -> Receiver<RecordsChangedEvent> {
        let (tx, rx) = mpsc::sync_channel(CHANNEL_CAPACITY);
        if let Ok(mut map) = self.subscribers.lock() {
            map.entry(install_id.to_owned()).or_default().push(tx);
        }
        rx
    }

    pub fn emit_after_commit(&self, event: RecordsChangedEvent) {
        if let Ok(mut map) = self.subscribers.lock()
            && let Some(list) = map.get_mut(&event.install_id)
        {
            list.retain(|tx| match tx.try_send(event.clone()) {
                Ok(()) => true,
                Err(mpsc::TrySendError::Full(_)) => true, // keep subscriber; it can refetch via events_since
                Err(mpsc::TrySendError::Disconnected(_)) => false,
            });
        }
    }
}

pub fn events_since(
    app_db: &AppDatabase,
    last_seq: i64,
) -> Result<Vec<RecordsChangedEvent>, BrokerError> {
    let mutations = app_db.mutations_since(last_seq)?;
    Ok(mutations
        .into_iter()
        .map(|m| RecordsChangedEvent {
            install_id: app_db.install_id().to_owned(),
            mutation_seq: m.seq,
            record_id: m.record_id,
            revision: m.revision,
            operation_id: m.operation_id,
            committed_at: m.committed_at,
        })
        .collect())
}
