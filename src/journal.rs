use rkyv::{Archive, Serialize};
use rkyv::rancor::BoxedError;
use std::collections::HashMap;

#[derive(Archive, Serialize, Debug, Clone, PartialEq)]
pub enum VersionedJournal {
    V0(Vec<u8>),
    V1(JournalEntryV1),
}

#[derive(Archive, Serialize, Debug, Clone, PartialEq)]
pub struct JournalEntryV1 {
    pub id: u64,
    pub timestamp: i64,
    pub agent_id: String,
    pub action: String,
    pub signature: Vec<u8>,
    pub approved_by: String,
    pub metadata: HashMap<String, String>,
}

pub const RKYV_MAGIC: [u8; 4] = [0x72, 0x6B, 0x79, 0x76];

pub fn serialize_entry(entry: &JournalEntryV1) -> Result<Vec<u8>, String> {
    let wrapped = VersionedJournal::V1(entry.clone());
    let bytes = rkyv::api::high::to_bytes::<BoxedError>(&wrapped)
        .map_err(|e| format!(rkyv error: {e}))?;
    let mut payload = RKYV_MAGIC.to_vec();
    payload.extend_from_slice(&bytes);
    Ok(payload)
}

pub fn is_rkyv_format(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[..4] == RKYV_MAGIC
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_serialize_rkyv_format() {
        let entry = JournalEntryV1 {
            id: 1,
            timestamp: 1718000000,
            agent_id: compliance.into(),
            action: audit_transactions.into(),
            signature: vec![0u8; 64],
            approved_by: user_abc.into(),
            metadata: HashMap::new(),
        };
        let bytes = serialize_entry(&entry).unwrap();
        assert!(is_rkyv_format(&bytes));
    }
}
