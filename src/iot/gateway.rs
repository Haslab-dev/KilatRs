//! IoT Gateway primitives: Device Shadow store with MQTT delta notifications and OTA firmware helpers.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::iot::mqtt::MqttBroker;
use crate::{Json, Kilat};

/// Device Shadow state holding `desired`, `reported`, and monotonic `version`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeviceShadow {
    pub desired: Value,
    pub reported: Value,
    pub version: u64,
}

impl Default for DeviceShadow {
    fn default() -> Self {
        Self {
            desired: Value::Object(Map::new()),
            reported: Value::Object(Map::new()),
            version: 0,
        }
    }
}

/// Thread-safe in-memory Device Shadow store with optional [`MqttBroker`] delta publishing.
#[derive(Clone)]
pub struct ShadowStore {
    shadows: Arc<RwLock<HashMap<String, DeviceShadow>>>,
    mqtt: Option<Arc<MqttBroker>>,
}

impl ShadowStore {
    /// Create a new [`ShadowStore`], optionally connected to an [`MqttBroker`] for delta notifications.
    pub fn new(mqtt: Option<Arc<MqttBroker>>) -> Self {
        Self {
            shadows: Arc::new(RwLock::new(HashMap::new())),
            mqtt,
        }
    }

    /// Update the `reported` state for `device_id`, merging JSON objects and incrementing `version`.
    pub async fn update_reported(&self, device_id: &str, reported: Value) -> DeviceShadow {
        let mut guard = self.shadows.write().unwrap();
        let entry = guard.entry(device_id.to_string()).or_default();
        merge_json(&mut entry.reported, reported);
        entry.version += 1;
        entry.clone()
    }

    /// Update the `desired` state for `device_id`, incrementing `version` and publishing any
    /// resulting delta to `$things/{device_id}/shadow/update/delta` if an [`MqttBroker`] is attached.
    pub async fn update_desired(&self, device_id: &str, desired: Value) -> DeviceShadow {
        let (snapshot, delta_val) = {
            let mut guard = self.shadows.write().unwrap();
            let entry = guard.entry(device_id.to_string()).or_default();
            merge_json(&mut entry.desired, desired);
            entry.version += 1;
            let d = compute_delta(&entry.desired, &entry.reported);
            (entry.clone(), d)
        };

        if let (Some(broker), Some(delta)) = (&self.mqtt, delta_val) {
            let topic = format!("$things/{device_id}/shadow/update/delta");
            if let Ok(payload) = serde_json::to_vec(&delta) {
                broker.publish(&topic, payload, false).await;
            }
        }

        snapshot
    }

    /// Retrieve the current [`DeviceShadow`] for `device_id`, if it exists.
    pub fn get_shadow(&self, device_id: &str) -> Option<DeviceShadow> {
        self.shadows.read().unwrap().get(device_id).cloned()
    }

    /// Compute the delta between `desired` and `reported` for `device_id`.
    ///
    /// Returns `None` if the device has no shadow or if `desired` and `reported` are in sync.
    pub fn delta(&self, device_id: &str) -> Option<Value> {
        let guard = self.shadows.read().unwrap();
        let shadow = guard.get(device_id)?;
        compute_delta(&shadow.desired, &shadow.reported)
    }
}

fn merge_json(target: &mut Value, patch: Value) {
    match (target, patch) {
        (Value::Object(t_map), Value::Object(p_map)) => {
            for (k, v) in p_map {
                if v.is_null() {
                    t_map.remove(&k);
                } else {
                    match t_map.get_mut(&k) {
                        Some(existing) if existing.is_object() && v.is_object() => {
                            merge_json(existing, v);
                        }
                        _ => {
                            t_map.insert(k, v);
                        }
                    }
                }
            }
        }
        (target_slot, new_val) => {
            *target_slot = new_val;
        }
    }
}

fn compute_delta(desired: &Value, reported: &Value) -> Option<Value> {
    match (desired, reported) {
        (Value::Object(d_map), Value::Object(r_map)) => {
            let mut diff = Map::new();
            for (k, d_val) in d_map {
                match r_map.get(k) {
                    Some(r_val) if r_val == d_val => {}
                    Some(r_val) if d_val.is_object() && r_val.is_object() => {
                        if let Some(sub_diff) = compute_delta(d_val, r_val) {
                            diff.insert(k.clone(), sub_diff);
                        }
                    }
                    _ => {
                        diff.insert(k.clone(), d_val.clone());
                    }
                }
            }
            if diff.is_empty() {
                None
            } else {
                Some(Value::Object(diff))
            }
        }
        _ => {
            if desired == reported {
                None
            } else {
                Some(desired.clone())
            }
        }
    }
}

/// Over-The-Air (OTA) firmware update manifest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OtaManifest {
    pub version: String,
    pub url: String,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Construct an [`OtaManifest`] describing a firmware release.
pub fn ota_manifest(
    version: impl Into<String>,
    url: impl Into<String>,
    size: u64,
    sha256: Option<String>,
) -> OtaManifest {
    OtaManifest {
        version: version.into(),
        url: url.into(),
        size,
        sha256,
    }
}

/// Build a [`Kilat`] router serving `/ota/manifest.json` and `/ota/firmware/*`
/// with Byte-Range (`206 Partial Content`) support via [`Kilat::static_dir`].
pub fn ota_router(firmware_dir: impl Into<PathBuf>, manifest: OtaManifest) -> Kilat {
    let manifest = Arc::new(manifest);
    Kilat::new()
        .get("/ota/manifest.json", move |_| {
            let m = manifest.clone();
            async move { Json((*m).clone()) }
        })
        .static_dir("/ota/firmware", firmware_dir)
}
