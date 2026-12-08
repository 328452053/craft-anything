//! The journal record of one request to an AI backend. It must hold no prompt or reply text,
//! header, key, address or error message.

use crate::journal;
use craft_anything_evidence::ToolError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestType {
    #[default]
    ModelReply,
    Summary,
    ModelList,
    ContextSize,
    ConnectionTest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestResult {
    Success,
    Stopped,
    /// The service answered HTTP 429.
    RateLimited,
    Failed,
}

/// One finished request. A value that isn't known is absent, never zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiRequest {
    pub started: String,
    pub backend: String,
    pub model: String,
    #[serde(rename = "type")]
    pub request_type: RequestType,
    pub retry: bool,
    pub held_ms: u64,
    pub first_data_ms: Option<u64>,
    pub first_text_ms: Option<u64>,
    pub total_ms: u64,
    pub result: RequestResult,
    pub status: Option<u16>,
    pub retry_after_secs: Option<u64>,
    /// Every input token the service reported, cached ones included.
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
}

pub fn record(root: &Path, request: &AiRequest) {
    match serde_json::to_value(request) {
        Ok(entry) => journal::append(root, journal::AI_REQUEST, entry),
        Err(e) => log::warn!("couldn't record a request: {e}"),
    }
}

#[derive(Debug, Default)]
pub struct Recorded {
    pub requests: Vec<AiRequest>,
    /// Journal entries, whole journal days or reads of the journal folder that failed.
    pub unreadable: u64,
}

/// `days` are oldest first, as [`journal::days`] lists them.
pub fn read(root: &Path, days: &[String], mut check: impl FnMut() -> Result<(), ToolError>) -> Result<Recorded, ToolError> {
    let mut found = Recorded::default();
    for day in days.iter().rev() {
        let Ok(bytes) = journal::read_day_bytes(root, day) else {
            found.unreadable = found.unreadable.saturating_add(1);
            continue;
        };
        for line in bytes.split(|b| *b == b'\n').rev().filter(|line| !line.trim_ascii().is_empty()) {
            check()?;
            let Ok(entry) = serde_json::from_slice::<Value>(line) else {
                found.unreadable = found.unreadable.saturating_add(1);
                continue;
            };
            if entry.get("kind").and_then(Value::as_str) != Some(journal::AI_REQUEST) {
                continue;
            }
            match serde_json::from_value(entry) {
                Ok(request) => found.requests.push(request),
                Err(_) => found.unreadable = found.unreadable.saturating_add(1),
            }
        }
    }
    Ok(found)
}
