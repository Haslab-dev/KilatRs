//! Opt-in IoT protocol and gateway primitives for KilatRS.
//!
//! Includes:
//! - [`cbor`]: Pure-Rust RFC 8949 CBOR encoder/decoder and `serde_json::Value` conversions.
//! - [`mqtt`]: MQTT v3.1.1 wire codec, topic wildcard matcher, and async TCP broker.
//! - [`mqtt_ws`]: RFC 6455 WebSocket handshake and binary frame codec for MQTT over WebSockets.
//! - [`mtls`]: Zero-trust mTLS client certificate identity extractor & middleware.
//! - [`rpc`]: Lightweight CBOR-RPC server, client, and codec over `application/cbor`.
//! - [`coap`]: Pure-Rust RFC 7252 CoAP packet codec and UDP router.
//! - [`gateway`]: Device Shadow store with MQTT delta notifications and OTA manifest/router helpers.

pub mod cbor;
pub mod coap;
pub mod gateway;
pub mod mqtt;
pub mod mqtt_ws;
pub mod mtls;
pub mod rpc;

pub use cbor::{decode as cbor_decode, encode as cbor_encode, CborValue};
pub use coap::{CoapCode, CoapPacket, CoapRequest, CoapResponse, CoapRouter, CoapType};
pub use gateway::{ota_manifest, ota_router, DeviceShadow, OtaManifest, ShadowStore};
pub use mqtt::{match_topic, MqttBroker, MqttMessage, MqttPacket};
pub use mqtt_ws::{compute_accept_key, decode_frame, encode_frame, WsFrame, WsOpcode};
pub use mtls::{mtls_auth, AllowedCNs, ClientCertInfo, MtlsAuth};
pub use rpc::{
    decode_rpc_request, decode_rpc_response, encode_rpc_request, encode_rpc_response,
    CborRpcClient, CborRpcError, CborRpcRequest, CborRpcServer,
};
