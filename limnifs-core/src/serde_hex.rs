//! Shared hex-encoded serde adapters for the JSON document types (#591):
//! hashes, ids and byte payloads serialize as lowercase hex strings.

use serde::{Deserialize, Deserializer, Serializer};

/// Lowercase hex encoding.
pub(crate) fn encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0F)]));
    }
    out
}

fn nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        other => Err(format!("invalid hex digit {:?}", other as char)),
    }
}

/// Decode a hex string (even length; uppercase accepted).
pub(crate) fn decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err(format!("hex string has odd length {}", s.len()));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks_exact(2) {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Ok(out)
}

/// Decode a 64-character hex string into 32 bytes.
pub(crate) fn decode_array32(s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 {
        return Err(format!("expected 64 hex characters, got {}", s.len()));
    }
    let bytes = decode(s)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// `serde(with = ...)` adapter: `Vec<u8>` ⇄ one hex string.
pub(crate) mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&super::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(deserializer)?;
        super::decode(&s).map_err(serde::de::Error::custom)
    }
}

/// `serde(with = ...)` adapter: `[u8; 32]` ⇄ a 64-character hex string.
pub(crate) mod hex_array32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&super::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(deserializer)?;
        super::decode_array32(&s).map_err(serde::de::Error::custom)
    }
}

/// `serde(with = ...)` adapter: `Vec<[u8; 32]>` ⇄ an array of hex
/// strings.
pub(crate) mod hex_vec32 {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(ids: &[[u8; 32]], serializer: S) -> Result<S::Ok, S::Error> {
        let hex: Vec<String> = ids.iter().map(|id| super::encode(id)).collect();
        hex.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<[u8; 32]>, D::Error> {
        let hex = Vec::<String>::deserialize(deserializer)?;
        hex.iter()
            .map(|s| super::decode_array32(s).map_err(serde::de::Error::custom))
            .collect()
    }
}

/// `serde(with = ...)` adapter: `DropId` ⇄ 64-char hex string.
pub(crate) mod drop_id_hex {
    use limnifs_format::DropId;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(id: &DropId, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&super::encode(id.as_bytes()))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<DropId, D::Error> {
        let s = String::deserialize(deserializer)?;
        super::decode_array32(&s)
            .map(DropId::from_bytes)
            .map_err(serde::de::Error::custom)
    }
}

/// `serde(with = ...)` adapter: `ManifestRoot` ⇄ 64-char hex string.
pub(crate) mod manifest_root_hex {
    use limnifs_format::ManifestRoot;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(root: &ManifestRoot, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&super::encode(root.as_bytes()))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<ManifestRoot, D::Error> {
        let s = String::deserialize(deserializer)?;
        super::decode_array32(&s)
            .map(ManifestRoot::from_bytes)
            .map_err(serde::de::Error::custom)
    }
}

/// `serde(with = ...)` adapter: `Vec<DropId>` ⇄ array of hex strings.
pub(crate) mod drop_id_vec_hex {
    use limnifs_format::DropId;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(ids: &[DropId], serializer: S) -> Result<S::Ok, S::Error> {
        let hex: Vec<String> = ids.iter().map(|id| super::encode(id.as_bytes())).collect();
        hex.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<DropId>, D::Error> {
        let hex = Vec::<String>::deserialize(deserializer)?;
        hex.iter()
            .map(|s| {
                super::decode_array32(s)
                    .map(DropId::from_bytes)
                    .map_err(serde::de::Error::custom)
            })
            .collect()
    }
}
