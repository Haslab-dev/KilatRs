//! Pure-Rust RFC 8949 CBOR encoder and decoder with `serde_json::Value` conversions.

/// A decoded or encodable CBOR value (RFC 8949).
#[derive(Debug, Clone, PartialEq)]
pub enum CborValue {
    /// Unsigned integer (major type 0).
    Unsigned(u64),
    /// Negative integer (major type 1).
    Negative(i64),
    /// Byte string (major type 2).
    Bytes(Vec<u8>),
    /// UTF-8 text string (major type 3).
    Text(String),
    /// Array of CBOR values (major type 4).
    Array(Vec<CborValue>),
    /// Map with string keys (major type 5).
    Map(Vec<(String, CborValue)>),
    /// Boolean simple value (major type 7, 20/21).
    Bool(bool),
    /// Null simple value (major type 7, 22).
    Null,
    /// IEEE 754 floating-point number (major type 7, 25/26/27).
    Float(f64),
}

impl CborValue {
    /// Convert a `serde_json::Value` into a `CborValue`.
    pub fn from_json(value: &serde_json::Value) -> Self {
        Self::from(value)
    }

    /// Convert this `CborValue` into a `serde_json::Value`.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::Value::from(self)
    }
}

/// Encode a [`CborValue`] into RFC 8949 CBOR bytes.
pub fn encode(value: &CborValue) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(value, &mut out);
    out
}

fn encode_into(value: &CborValue, out: &mut Vec<u8>) {
    match value {
        CborValue::Unsigned(n) => encode_head(0, *n, out),
        CborValue::Negative(n) => {
            if *n >= 0 {
                encode_head(0, *n as u64, out);
            } else {
                let encoded = (-1i128 - (*n as i128)) as u64;
                encode_head(1, encoded, out);
            }
        }
        CborValue::Bytes(bytes) => {
            encode_head(2, bytes.len() as u64, out);
            out.extend_from_slice(bytes);
        }
        CborValue::Text(text) => {
            encode_head(3, text.len() as u64, out);
            out.extend_from_slice(text.as_bytes());
        }
        CborValue::Array(items) => {
            encode_head(4, items.len() as u64, out);
            for item in items {
                encode_into(item, out);
            }
        }
        CborValue::Map(entries) => {
            encode_head(5, entries.len() as u64, out);
            for (k, v) in entries {
                encode_head(3, k.len() as u64, out);
                out.extend_from_slice(k.as_bytes());
                encode_into(v, out);
            }
        }
        CborValue::Bool(false) => out.push(0xf4),
        CborValue::Bool(true) => out.push(0xf5),
        CborValue::Null => out.push(0xf6),
        CborValue::Float(f) => {
            out.push(0xfb);
            out.extend_from_slice(&f.to_be_bytes());
        }
    }
}

fn encode_head(major: u8, arg: u64, out: &mut Vec<u8>) {
    let mt = major << 5;
    if arg <= 23 {
        out.push(mt | (arg as u8));
    } else if arg <= u8::MAX as u64 {
        out.push(mt | 24);
        out.push(arg as u8);
    } else if arg <= u16::MAX as u64 {
        out.push(mt | 25);
        out.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg <= u32::MAX as u64 {
        out.push(mt | 26);
        out.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        out.push(mt | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

/// Decode RFC 8949 CBOR bytes into a [`CborValue`].
pub fn decode(bytes: &[u8]) -> Result<CborValue, String> {
    if bytes.is_empty() {
        return Err("empty CBOR input".to_string());
    }
    let mut pos = 0;
    let val = decode_item(bytes, &mut pos)?;
    if pos != bytes.len() {
        return Err(format!(
            "trailing CBOR bytes: consumed {pos} of {}",
            bytes.len()
        ));
    }
    Ok(val)
}

fn read_bytes<'a>(buf: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], String> {
    if buf.len().saturating_sub(*pos) < len {
        return Err("unexpected end of CBOR input".to_string());
    }
    let slice = &buf[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

fn read_arg(buf: &[u8], pos: &mut usize, additional: u8) -> Result<u64, String> {
    match additional {
        0..=23 => Ok(additional as u64),
        24 => {
            let b = read_bytes(buf, pos, 1)?;
            Ok(b[0] as u64)
        }
        25 => {
            let b = read_bytes(buf, pos, 2)?;
            Ok(u16::from_be_bytes([b[0], b[1]]) as u64)
        }
        26 => {
            let b = read_bytes(buf, pos, 4)?;
            Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64)
        }
        27 => {
            let b = read_bytes(buf, pos, 8)?;
            Ok(u64::from_be_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]))
        }
        _ => Err(format!("invalid CBOR additional info: {additional}")),
    }
}

fn decode_item(buf: &[u8], pos: &mut usize) -> Result<CborValue, String> {
    let initial = read_bytes(buf, pos, 1)?[0];
    let major = initial >> 5;
    let additional = initial & 0x1f;

    match major {
        0 => {
            let n = read_arg(buf, pos, additional)?;
            Ok(CborValue::Unsigned(n))
        }
        1 => {
            let n = read_arg(buf, pos, additional)?;
            let val = -1i128 - (n as i128);
            if val < i64::MIN as i128 {
                return Err("CBOR negative integer underflows i64".to_string());
            }
            Ok(CborValue::Negative(val as i64))
        }
        2 => {
            if additional == 31 {
                let mut out = Vec::new();
                while buf.get(*pos) != Some(&0xff) {
                    match decode_item(buf, pos)? {
                        CborValue::Bytes(chunk) => out.extend_from_slice(&chunk),
                        _ => return Err("non-bytes chunk in indefinite byte string".to_string()),
                    }
                }
                *pos += 1;
                Ok(CborValue::Bytes(out))
            } else {
                let len = read_arg(buf, pos, additional)? as usize;
                let data = read_bytes(buf, pos, len)?;
                Ok(CborValue::Bytes(data.to_vec()))
            }
        }
        3 => {
            if additional == 31 {
                let mut out = String::new();
                while buf.get(*pos) != Some(&0xff) {
                    match decode_item(buf, pos)? {
                        CborValue::Text(chunk) => out.push_str(&chunk),
                        _ => return Err("non-text chunk in indefinite text string".to_string()),
                    }
                }
                *pos += 1;
                Ok(CborValue::Text(out))
            } else {
                let len = read_arg(buf, pos, additional)? as usize;
                let data = read_bytes(buf, pos, len)?;
                let s = std::str::from_utf8(data)
                    .map_err(|e| format!("invalid UTF-8 in CBOR text string: {e}"))?;
                Ok(CborValue::Text(s.to_string()))
            }
        }
        4 => {
            if additional == 31 {
                let mut items = Vec::new();
                while buf.get(*pos) != Some(&0xff) {
                    if *pos >= buf.len() {
                        return Err("unterminated indefinite CBOR array".to_string());
                    }
                    items.push(decode_item(buf, pos)?);
                }
                *pos += 1;
                Ok(CborValue::Array(items))
            } else {
                let len = read_arg(buf, pos, additional)? as usize;
                let mut items = Vec::with_capacity(len.min(1024));
                for _ in 0..len {
                    items.push(decode_item(buf, pos)?);
                }
                Ok(CborValue::Array(items))
            }
        }
        5 => {
            if additional == 31 {
                let mut entries = Vec::new();
                while buf.get(*pos) != Some(&0xff) {
                    if *pos >= buf.len() {
                        return Err("unterminated indefinite CBOR map".to_string());
                    }
                    let key = decode_map_key(buf, pos)?;
                    let val = decode_item(buf, pos)?;
                    entries.push((key, val));
                }
                *pos += 1;
                Ok(CborValue::Map(entries))
            } else {
                let len = read_arg(buf, pos, additional)? as usize;
                let mut entries = Vec::with_capacity(len.min(1024));
                for _ in 0..len {
                    let key = decode_map_key(buf, pos)?;
                    let val = decode_item(buf, pos)?;
                    entries.push((key, val));
                }
                Ok(CborValue::Map(entries))
            }
        }
        6 => {
            let _tag = read_arg(buf, pos, additional)?;
            decode_item(buf, pos)
        }
        7 => match additional {
            20 => Ok(CborValue::Bool(false)),
            21 => Ok(CborValue::Bool(true)),
            22 | 23 => Ok(CborValue::Null),
            24 => {
                let _simple = read_bytes(buf, pos, 1)?[0];
                Ok(CborValue::Null)
            }
            25 => {
                let b = read_bytes(buf, pos, 2)?;
                Ok(CborValue::Float(decode_f16(u16::from_be_bytes([b[0], b[1]]))))
            }
            26 => {
                let b = read_bytes(buf, pos, 4)?;
                let f = f32::from_be_bytes([b[0], b[1], b[2], b[3]]);
                Ok(CborValue::Float(f as f64))
            }
            27 => {
                let b = read_bytes(buf, pos, 8)?;
                let f = f64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                Ok(CborValue::Float(f))
            }
            _ => Err(format!("unsupported CBOR major 7 additional info: {additional}")),
        },
        _ => unreachable!(),
    }
}

fn decode_map_key(buf: &[u8], pos: &mut usize) -> Result<String, String> {
    match decode_item(buf, pos)? {
        CborValue::Text(s) => Ok(s),
        CborValue::Unsigned(u) => Ok(u.to_string()),
        CborValue::Negative(i) => Ok(i.to_string()),
        other => Err(format!("unsupported CBOR map key type: {other:?}")),
    }
}

fn decode_f16(bits: u16) -> f64 {
    let sign = ((bits >> 15) & 1) as u64;
    let exp = ((bits >> 10) & 0x1f) as i32;
    let mant = (bits & 0x03ff) as u64;

    if exp == 0 {
        if mant == 0 {
            f64::from_bits(sign << 63)
        } else {
            let val = (mant as f64) * 2.0_f64.powi(-24);
            if sign == 1 { -val } else { val }
        }
    } else if exp == 31 {
        if mant == 0 {
            if sign == 1 { f64::NEG_INFINITY } else { f64::INFINITY }
        } else {
            f64::NAN
        }
    } else {
        let f64_exp = ((exp - 15 + 1023) as u64) << 52;
        let f64_mant = mant << 42;
        f64::from_bits((sign << 63) | f64_exp | f64_mant)
    }
}

impl From<&serde_json::Value> for CborValue {
    fn from(value: &serde_json::Value) -> Self {
        match value {
            serde_json::Value::Null => CborValue::Null,
            serde_json::Value::Bool(b) => CborValue::Bool(*b),
            serde_json::Value::Number(n) => {
                if let Some(u) = n.as_u64() {
                    CborValue::Unsigned(u)
                } else if let Some(i) = n.as_i64() {
                    CborValue::Negative(i)
                } else {
                    CborValue::Float(n.as_f64().unwrap_or(0.0))
                }
            }
            serde_json::Value::String(s) => CborValue::Text(s.clone()),
            serde_json::Value::Array(arr) => {
                CborValue::Array(arr.iter().map(CborValue::from).collect())
            }
            serde_json::Value::Object(obj) => CborValue::Map(
                obj.iter()
                    .map(|(k, v)| (k.clone(), CborValue::from(v)))
                    .collect(),
            ),
        }
    }
}

impl From<serde_json::Value> for CborValue {
    fn from(value: serde_json::Value) -> Self {
        Self::from(&value)
    }
}

impl From<&CborValue> for serde_json::Value {
    fn from(value: &CborValue) -> Self {
        match value {
            CborValue::Null => serde_json::Value::Null,
            CborValue::Bool(b) => serde_json::Value::Bool(*b),
            CborValue::Unsigned(u) => serde_json::Value::Number((*u).into()),
            CborValue::Negative(i) => serde_json::Value::Number((*i).into()),
            CborValue::Float(f) => serde_json::Number::from_f64(*f)
                .map(serde_json::Value::Number)
                .unwrap_or(serde_json::Value::Null),
            CborValue::Text(s) => serde_json::Value::String(s.clone()),
            CborValue::Bytes(b) => serde_json::Value::Array(
                b.iter().map(|byte| serde_json::Value::Number((*byte).into())).collect(),
            ),
            CborValue::Array(arr) => {
                serde_json::Value::Array(arr.iter().map(serde_json::Value::from).collect())
            }
            CborValue::Map(entries) => {
                let mut map = serde_json::Map::with_capacity(entries.len());
                for (k, v) in entries {
                    map.insert(k.clone(), serde_json::Value::from(v));
                }
                serde_json::Value::Object(map)
            }
        }
    }
}

impl From<CborValue> for serde_json::Value {
    fn from(value: CborValue) -> Self {
        Self::from(&value)
    }
}
