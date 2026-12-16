//! WebSocket Rooms, Pub/Sub & Presence hub using `tokio::sync` channels.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, mpsc};

/// Presence metadata for a client connected to a room.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientPresence {
    pub client_id: String,
    pub meta: Value,
    pub joined_at: u64,
}

/// Message delivered to room subscribers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomMessage {
    pub room: String,
    pub sender_id: Option<String>,
    pub payload: Vec<u8>,
}

/// Handle returned by [`RoomHub::join`] for receiving room broadcasts.
pub struct RoomSubscription {
    pub room: String,
    pub client_id: String,
    rx: mpsc::Receiver<RoomMessage>,
    topic_rx: broadcast::Receiver<RoomMessage>,
}

impl RoomSubscription {
    /// Receive the next message targeted to this client (respecting `except_client_id` filtering).
    pub async fn recv(&mut self) -> Option<RoomMessage> {
        self.rx.recv().await
    }

    /// Receive from the underlying room `tokio::sync::broadcast` channel.
    pub async fn recv_broadcast(&mut self) -> Result<RoomMessage, broadcast::error::RecvError> {
        self.topic_rx.recv().await
    }
}

struct RoomClient {
    presence: ClientPresence,
    tx: mpsc::Sender<RoomMessage>,
}

struct RoomState {
    clients: HashMap<String, RoomClient>,
    topic_tx: broadcast::Sender<RoomMessage>,
}

/// Thread-safe multi-room WebSocket Pub/Sub & presence hub.
#[derive(Clone)]
pub struct RoomHub {
    rooms: Arc<RwLock<HashMap<String, RoomState>>>,
    capacity: usize,
}

impl Default for RoomHub {
    fn default() -> Self {
        Self::new()
    }
}

impl RoomHub {
    /// Create a new [`RoomHub`] with default per-client channel capacity (128).
    pub fn new() -> Self {
        Self {
            rooms: Arc::new(RwLock::new(HashMap::new())),
            capacity: 128,
        }
    }

    /// Create a new [`RoomHub`] with custom channel buffer capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            rooms: Arc::new(RwLock::new(HashMap::new())),
            capacity: capacity.max(1),
        }
    }

    /// Join `room` as `client_id` with arbitrary JSON `meta`, returning a [`RoomSubscription`].
    /// If `client_id` was already in `room`, its subscription and metadata are replaced.
    pub fn join(&self, room: &str, client_id: &str, meta: Value) -> RoomSubscription {
        let (tx, rx) = mpsc::channel(self.capacity);
        let joined_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut map = self.rooms.write().unwrap();
        let state = map.entry(room.to_string()).or_insert_with(|| {
            let (topic_tx, _) = broadcast::channel(self.capacity);
            RoomState {
                clients: HashMap::new(),
                topic_tx,
            }
        });

        let topic_rx = state.topic_tx.subscribe();
        state.clients.insert(
            client_id.to_string(),
            RoomClient {
                presence: ClientPresence {
                    client_id: client_id.to_string(),
                    meta,
                    joined_at,
                },
                tx,
            },
        );

        RoomSubscription {
            room: room.to_string(),
            client_id: client_id.to_string(),
            rx,
            topic_rx,
        }
    }

    /// Remove `client_id` from `room`. Cleans up empty rooms automatically.
    /// Returns `true` if the client was present.
    pub fn leave(&self, room: &str, client_id: &str) -> bool {
        let mut map = self.rooms.write().unwrap();
        let Some(state) = map.get_mut(room) else {
            return false;
        };
        let removed = state.clients.remove(client_id).is_some();
        if state.clients.is_empty() {
            map.remove(room);
        }
        removed
    }

    /// Broadcast `payload` to all clients in `room` except `except_client_id`.
    /// Returns the number of clients that received the message.
    pub fn broadcast(
        &self,
        room: &str,
        payload: impl Into<Vec<u8>>,
        except_client_id: Option<&str>,
    ) -> usize {
        let payload = payload.into();
        let msg = RoomMessage {
            room: room.to_string(),
            sender_id: except_client_id.map(|s| s.to_string()),
            payload,
        };

        let targets: Vec<(String, mpsc::Sender<RoomMessage>)> = {
            let map = self.rooms.read().unwrap();
            let Some(state) = map.get(room) else {
                return 0;
            };
            let _ = state.topic_tx.send(msg.clone());
            state
                .clients
                .iter()
                .filter(|(cid, _)| except_client_id != Some(cid.as_str()))
                .map(|(cid, c)| (cid.clone(), c.tx.clone()))
                .collect()
        };

        let mut delivered = 0usize;
        let mut disconnected = Vec::new();
        for (cid, tx) in targets {
            match tx.try_send(msg.clone()) {
                Ok(()) => delivered += 1,
                Err(mpsc::error::TrySendError::Closed(_)) => disconnected.push(cid),
                Err(mpsc::error::TrySendError::Full(_)) => {}
            }
        }

        if !disconnected.is_empty() {
            let mut map = self.rooms.write().unwrap();
            if let Some(state) = map.get_mut(room) {
                for cid in disconnected {
                    state.clients.remove(&cid);
                }
                if state.clients.is_empty() {
                    map.remove(room);
                }
            }
        }

        delivered
    }

    /// Return the current presence list for `room`, sorted by `client_id`.
    pub fn presence(&self, room: &str) -> Vec<ClientPresence> {
        let map = self.rooms.read().unwrap();
        let Some(state) = map.get(room) else {
            return Vec::new();
        };
        let mut list: Vec<ClientPresence> = state
            .clients
            .values()
            .map(|c| c.presence.clone())
            .collect();
        list.sort_by(|a, b| a.client_id.cmp(&b.client_id));
        list
    }

    /// Return sorted list of active room names.
    pub fn rooms(&self) -> Vec<String> {
        let map = self.rooms.read().unwrap();
        let mut names: Vec<String> = map.keys().cloned().collect();
        names.sort();
        names
    }

    /// Return the number of clients currently in `room`.
    pub fn room_size(&self, room: &str) -> usize {
        let map = self.rooms.read().unwrap();
        map.get(room).map(|r| r.clients.len()).unwrap_or(0)
    }
}
