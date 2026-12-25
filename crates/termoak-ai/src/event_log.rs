//! The persisted events of the tasks: numbered and saved in order, so an app
//! that comes back and asks for what it missed gets every one of them.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use parking_lot::Mutex;
use serde_json::Value;
use termoak_core::store::AiEventRow;
use termoak_core::time::now_ms;
use termoak_core::{Id, Store};

#[derive(Default)]
struct Queue {
    /// Last number given to each task.
    seqs: HashMap<Id, i64>,
    /// Not saved yet, in order.
    pending: VecDeque<AiEventRow>,
}

pub(crate) struct EventLog {
    store: Store,
    queue: Mutex<Queue>,
    /// Held while saving: one at a time keeps the order.
    saving: tokio::sync::Mutex<()>,
}

impl EventLog {
    pub fn new(store: Store) -> Arc<Self> {
        Arc::new(Self {
            store,
            queue: Mutex::default(),
            saving: tokio::sync::Mutex::new(()),
        })
    }

    /// Numbers an event and saves it in the background. Returns its number.
    pub fn add(self: &Arc<Self>, task_id: Id, kind: &str, data: Value) -> i64 {
        let seq = {
            let mut queue = self.queue.lock();
            let last = queue.seqs.entry(task_id).or_default();
            *last += 1;
            let seq = *last;
            queue.pending.push_back(AiEventRow {
                task_id,
                seq,
                kind: kind.to_string(),
                data,
                created_at: now_ms(),
            });
            seq
        };
        tokio::spawn(self.clone().save());
        seq
    }

    /// Waits until every event added so far is saved.
    pub async fn flush(self: &Arc<Self>) {
        // In its own task: a caller that goes away does not lose an event.
        let _ = tokio::spawn(self.clone().save()).await;
    }

    async fn save(self: Arc<Self>) {
        let _saving = self.saving.lock().await;
        loop {
            let Some(row) = self.queue.lock().pending.pop_front() else {
                return;
            };
            if let Err(e) = self.store.ai_append_event(row).await {
                tracing::warn!(error = %e, "could not save the AI event");
            }
        }
    }

    /// Goes on counting after the last event saved of a task: after a restart
    /// nothing is counted. It never goes back.
    pub async fn resume(self: &Arc<Self>, task_id: Id) {
        let last = self.store.ai_last_event_seq(task_id).await.unwrap_or(0);
        let mut queue = self.queue.lock();
        let seq = queue.seqs.entry(task_id).or_default();
        *seq = last.max(*seq);
    }

    /// Forgets a deleted task.
    pub fn forget(&self, task_id: Id) {
        self.queue.lock().seqs.remove(&task_id);
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use termoak_core::crypto::MasterKey;
    use termoak_core::new_id;
    use termoak_core::store::AiTaskRow;

    use super::*;

    async fn seqs(store: &Store, task: Id) -> Vec<i64> {
        let rows = store.ai_events_since(task, 0).await.unwrap();
        rows.iter().map(|r| r.seq).collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn events_are_saved_in_order_and_go_on_after_a_restart() {
        let store = Store::open_in_memory(MasterKey::generate()).unwrap();
        let owner = store
            .create_user("ops@example.com", "Ops", "a long password 123", false)
            .await
            .unwrap()
            .id;
        let task = new_id();
        store
            .ai_insert_task(AiTaskRow {
                id: task,
                owner_id: owner,
                title: "t".into(),
                prompt: "p".into(),
                status: "running".into(),
                mode: "ask".into(),
                provider: String::new(),
                used_provider: None,
                context: json!({}),
                messages: json!([]),
                usage: json!({}),
                cost_micros: 0,
                result: None,
                error: None,
                created_at: 1,
                updated_at: 1,
                finished_at: None,
            })
            .await
            .unwrap();

        let log = EventLog::new(store.clone());
        for i in 1..=200 {
            assert_eq!(log.add(task, "text", json!({ "i": i })), i);
        }
        log.flush().await;
        assert_eq!(seqs(&store, task).await, (1..=200).collect::<Vec<_>>());
        // Counting again from what is saved does not repeat a number.
        log.resume(task).await;
        assert_eq!(log.add(task, "text", json!({})), 201);
        log.flush().await;

        let restarted = EventLog::new(store.clone());
        restarted.resume(task).await;
        assert_eq!(restarted.add(task, "text", json!({})), 202);
        restarted.flush().await;
        assert_eq!(seqs(&store, task).await.last(), Some(&202));
    }
}
