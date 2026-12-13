//! Canonical byte-string primitives, manual length-prefixed signing layout,
//! and strict CBOR round-trip helpers.

use std::io::Cursor;

use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize, Serializer};

/// Generate a fixed-length byte-array newtype that always serializes as a
/// compact CBOR byte string (never an integer array).
macro_rules! define_fixed_bytes {
    ($(#[$meta:meta])* $name:ident, $len:expr) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
        pub struct $name(pub [u8; $len]);

        impl $name {
            pub const ZERO: Self = Self([0u8; $len]);

            pub fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            pub fn to_hex(&self) -> String {
                encode_hex(&self.0)
            }

            pub fn from_hex(s: &str) -> Result<Self, &'static str> {
                let bytes = decode_hex(s)?;
                let arr: [u8; $len] = bytes.try_into().map_err(|_| "wrong hex length")?;
                Ok(Self(arr))
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::ZERO
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_bytes(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct FixedVisitor;
                impl<'de> serde::de::Visitor<'de> for FixedVisitor {
                    type Value = $name;

                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        write!(f, "a {}-byte byte string", $len)
                    }

                    fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                        let arr: [u8; $len] = v
                            .try_into()
                            .map_err(|_| E::invalid_length(v.len(), &self))?;
                        Ok($name(arr))
                    }
                }
                deserializer.deserialize_bytes(FixedVisitor)
            }
        }
    };
}

define_fixed_bytes!(
    /// 32-byte BLAKE3 digest / content identifier.
    Hash32,
    32
);
define_fixed_bytes!(
    /// 32-byte Ed25519 verifying (public) key.
    PubKey,
    32
);
define_fixed_bytes!(
    /// 64-byte Ed25519 signature.
    Sig64,
    64
);
define_fixed_bytes!(
    /// 16-byte reduced perceptual hash (PDQ/pHash).
    PerceptualHash,
    16
);
define_fixed_bytes!(
    /// 2-byte ASCII ISO 639-1 language code (e.g., `b"en"`, `b"it"`).
    LangCode,
    2
);

/// Deterministic lowercase hexadecimal encoder (no external crate needed).
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Deterministic hexadecimal decoder.
pub fn decode_hex(s: &str) -> Result<Vec<u8>, &'static str> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err("odd hex length");
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, &'static str> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("invalid hex character"),
    }
}

/// Manual canonical binary layout writer for all signed payloads and IDs.
///
/// Every variable-length field is prefixed with `u32` little-endian length so
/// adjacent fields can never be re-split across a signature boundary.
#[derive(Clone, Debug, Default)]
pub struct CanonicalWriter {
    buf: Vec<u8>,
}

impl CanonicalWriter {
    pub fn with_domain(domain_tag: &[u8]) -> Self {
        let mut w = Self {
            buf: Vec::with_capacity(128),
        };
        w.write_bytes(domain_tag);
        w
    }

    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_fixed<const N: usize>(&mut self, bytes: &[u8; N]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        let len: u32 = bytes.len().try_into().expect("field exceeds u32::MAX");
        self.write_u32(len);
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_str(&mut self, s: &str) {
        self.write_bytes(s.as_bytes());
    }

    pub fn write_opt_fixed<const N: usize>(&mut self, opt: Option<&[u8; N]>) {
        match opt {
            None => self.write_u8(0),
            Some(bytes) => {
                self.write_u8(1);
                self.write_fixed(bytes);
            }
        }
    }

    pub fn write_opt_u16(&mut self, opt: Option<u16>) {
        match opt {
            None => self.write_u8(0),
            Some(v) => {
                self.write_u8(1);
                self.write_u16(v);
            }
        }
    }

    pub fn write_opt_u32(&mut self, opt: Option<u32>) {
        match opt {
            None => self.write_u8(0),
            Some(v) => {
                self.write_u8(1);
                self.write_u32(v);
            }
        }
    }

    pub fn write_opt_u64(&mut self, opt: Option<u64>) {
        match opt {
            None => self.write_u8(0),
            Some(v) => {
                self.write_u8(1);
                self.write_u64(v);
            }
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn hash_blake3(self) -> Hash32 {
        Hash32(*blake3::hash(&self.buf).as_bytes())
    }
}

/// Canonical CBOR serialization for contract state and messages.
pub fn cbor_encode_canonical<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).map_err(|e| format!("cbor encode: {e}"))?;
    Ok(out)
}

/// Strict CBOR deserialization that rejects trailing bytes and non-canonical
/// encodings (guarantees `merge(S, S)` never rewrites valid bytes).
pub fn cbor_decode_strict<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, String> {
    if bytes.is_empty() {
        return Err("empty cbor payload".to_string());
    }
    let mut cursor = Cursor::new(bytes);
    let value: T = ciborium::from_reader(&mut cursor).map_err(|e| format!("cbor decode: {e}"))?;
    if (cursor.position() as usize) != bytes.len() {
        return Err("trailing bytes in cbor payload".to_string());
    }
    let reencoded = cbor_encode_canonical(&value)?;
    if reencoded != bytes {
        return Err("non-canonical cbor encoding".to_string());
    }
    Ok(value)
}
