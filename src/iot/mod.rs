//! Opt-in IoT protocol and gateway primitives for KilatRS.
//!
//! Includes:
//! - [`cbor`]: Pure-Rust RFC 8949 CBOR encoder/decoder and `serde_json::Value` conversions.
//! - [`mqtt`]: MQTT v3.1.1 wire codec, topic wildcard matcher, and async TCP broker.
//! - [`coap`]: Pure-Rust RFC 7252 CoAP packet codec and UDP router.
//! - [`gateway`]: Device Shadow store with MQTT delta notifications and OTA manifest/router helpers.

pub mod cbor;
pub mod coap;
pub mod gateway;
pub mod mqtt;

pub use cbor::{decode as cbor_decode, encode as cbor_encode, CborValue};
pub use coap::{CoapCode, CoapPacket, CoapRequest, CoapResponse, CoapRouter, CoapType};
pub use gateway::{ota_manifest, ota_router, DeviceShadow, OtaManifest, ShadowStore};
pub use mqtt::{match_topic, MqttBroker, MqttMessage, MqttPacket};
