//! Provider-aware event model, independent of the legacy Sysmon projection.
//!
//! The JSON adapter accepts a decoded Windows event (e.g. a native EVTX
//! decoder's JSON output). It is not a binary EVTX parser. Preserve the
//! decoder's original JSON text and the structured value; do not call that
//! representation the original EVTX bytes or XML.

use crate::types::Timestamp;
use serde_json::Value;

/// Stable identity scoped to an import. Assign a distinct source ID to each
/// input, and an ordinal to each attempted record in that input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EventKey {
    pub source_id: u64,
    pub ordinal: u64,
}

/// Optional record-location metadata is deliberately not part of EventKey.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventLocator {
    pub source_id: u64,
    pub ordinal: u64,
    /// Record identifier reported by the decoder, if available.
    pub decoder_record_id: Option<u64>,
    /// Byte offset in the evidence, if the decoder supplies it.
    pub byte_offset: Option<u64>,
}

impl EventLocator {
    pub fn key(&self) -> EventKey {
        EventKey { source_id: self.source_id, ordinal: self.ordinal }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsEventHeader {
    pub provider: Option<String>,
    pub channel: Option<String>,
    pub computer: Option<String>,
    pub event_id: Option<u32>,
    pub version: Option<u32>,
    /// EventRecordID within this source log, not a global event identifier.
    pub event_record_id: Option<u64>,
    pub qualifiers: Option<u32>,
    pub level: Option<u32>,
    pub task: Option<u32>,
    pub opcode: Option<u32>,
    pub keywords: Option<String>,
    pub security_user_id: Option<String>,
    /// System.Execution ProcessID; not the process targeted by an event.
    pub execution_process_id: Option<u32>,
    pub execution_thread_id: Option<u32>,
    pub system_time_original: Option<String>,
    pub time_utc: Option<Timestamp>,
}

impl WindowsEventHeader {
    /// Do not interpret a numeric event ID as a Sysmon event without positive
    /// provider and channel identification.
    pub fn is_sysmon(&self) -> bool {
        self.provider.as_deref().is_some_and(|s| s.eq_ignore_ascii_case("Microsoft-Windows-Sysmon"))
            && self.channel.as_deref().is_some_and(|s| s.eq_ignore_ascii_case("Microsoft-Windows-Sysmon/Operational"))
    }
}

/// Non-fatal issues in a decoded event envelope. Missing optional values,
/// such as RenderingInfo or execution PID, do not constitute failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventDiagnostic {
    MissingSystem,
    MissingProvider,
    MissingChannel,
    MissingEventId,
    MissingRecordId,
    RecordIdMismatch,
    MissingTimestamp,
    InvalidTimestamp,
}

/// Generic decoded event. The parsed representation retains the structure of
/// EventData/UserData (including arrays, attributes and unnamed fields when
/// carried by the decoder). Exact input JSON is retained separately, including
/// any information not expressible in serde_json's object representation.
#[derive(Debug, Clone)]
pub struct WindowsEvent {
    pub locator: EventLocator,
    pub header: WindowsEventHeader,
    pub diagnostics: Vec<EventDiagnostic>,
    decoded_json: Value,
    decoded_json_text: String,
}

impl WindowsEvent {
    /// Accept either {"Event": {...}} or an event object containing "System".
    /// An unknown/malformed envelope is retained with diagnostics if it is
    /// valid JSON; invalid JSON returns an error for the import caller.
    pub fn from_decoded_json(locator: EventLocator, json: String) -> Result<Self, serde_json::Error> {
        let decoded_json: Value = serde_json::from_str(&json)?;
        let event = event_object(&decoded_json);
        let system = event.get("System");
        let mut diagnostics = Vec::new();
        if !system.is_some_and(Value::is_object) {
            diagnostics.push(EventDiagnostic::MissingSystem);
        }
        let missing_system = Value::Null;
        let sys = system.unwrap_or(&missing_system);

        let provider = attribute(sys, "Provider", "Name").and_then(text);
        let channel = sys.get("Channel").and_then(text);
        let computer = sys.get("Computer").and_then(text);
        let event_id = sys.get("EventID").and_then(number32);
        let version = sys.get("Version").and_then(number32);
        let event_record_id = sys.get("EventRecordID").and_then(number);
        let system_time_original = attribute(sys, "TimeCreated", "SystemTime").and_then(text);
        let time_utc = system_time_original.as_deref()
            .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
            .map(|value| value.with_timezone(&chrono::Utc));

        if provider.is_none() { diagnostics.push(EventDiagnostic::MissingProvider); }
        if channel.is_none() { diagnostics.push(EventDiagnostic::MissingChannel); }
        if event_id.is_none() { diagnostics.push(EventDiagnostic::MissingEventId); }
        if event_record_id.is_none() && locator.decoder_record_id.is_none() {
            diagnostics.push(EventDiagnostic::MissingRecordId);
        }
        if let (Some(xml_id), Some(decoder_id)) = (event_record_id, locator.decoder_record_id) {
            if xml_id != decoder_id { diagnostics.push(EventDiagnostic::RecordIdMismatch); }
        }
        if system_time_original.is_none() {
            diagnostics.push(EventDiagnostic::MissingTimestamp);
        } else if time_utc.is_none() {
            diagnostics.push(EventDiagnostic::InvalidTimestamp);
        }

        let header = WindowsEventHeader {
            provider, channel, computer, event_id, version, event_record_id,
            qualifiers: attribute(sys, "EventID", "Qualifiers").and_then(number32),
            level: sys.get("Level").and_then(number32),
            task: sys.get("Task").and_then(number32),
            opcode: sys.get("Opcode").and_then(number32),
            keywords: sys.get("Keywords").and_then(text),
            security_user_id: attribute(sys, "Security", "UserID").and_then(text),
            execution_process_id: attribute(sys, "Execution", "ProcessID").and_then(number32),
            execution_thread_id: attribute(sys, "Execution", "ThreadID").and_then(number32),
            system_time_original, time_utc,
        };

        Ok(Self { locator, header, diagnostics, decoded_json, decoded_json_text: json })
    }

    pub fn decoded_json(&self) -> &Value { &self.decoded_json }
    pub fn decoded_json_text(&self) -> &str { &self.decoded_json_text }
    pub fn event_data(&self) -> Option<&Value> { event_object(&self.decoded_json).get("EventData") }
    pub fn user_data(&self) -> Option<&Value> { event_object(&self.decoded_json).get("UserData") }
    pub fn rendering_info(&self) -> Option<&Value> { event_object(&self.decoded_json).get("RenderingInfo") }
}

fn event_object(value: &Value) -> &Value {
    value.get("Event").unwrap_or(value)
}

/// Handle both the decoder's inline #attributes and separate attributes
/// representation without flattening the stored original event.
fn attribute<'a>(system: &'a Value, element: &str, name: &str) -> Option<&'a Value> {
    system.get(element)
        .and_then(|entry| entry.get("#attributes"))
        .and_then(|attrs| attrs.get(name))
        .or_else(|| system.get(format!("{element}_attributes")).and_then(|attrs| attrs.get(name)))
}

fn scalar(value: &Value) -> &Value {
    value.get("#text").unwrap_or(value)
}

fn text(value: &Value) -> Option<String> {
    let value = scalar(value);
    match value {
        Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn number(value: &Value) -> Option<u64> {
    let value = scalar(value);
    if let Some(n) = value.as_u64() { return Some(n); }
    let s = value.as_str()?.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse().ok()
    }
}

fn number32(value: &Value) -> Option<u32> {
    number(value).and_then(|n| u32::try_from(n).ok())
}

/// Counts for attempted decoded records. A valid partial event remains
/// inspectable. A source-level failure is tracked separately by its caller.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ImportCounts {
    pub complete: u64,
    pub partial: u64,
    pub failed: u64,
}

impl ImportCounts {
    pub fn attempted(&self) -> u64 { self.complete + self.partial + self.failed }

    /// Account for each decoder adapter result exactly once.
    pub fn record(&mut self, result: &Result<WindowsEvent, serde_json::Error>) {
        match result {
            Ok(event) if event.diagnostics.is_empty() => self.complete += 1,
            Ok(_) => self.partial += 1,
            Err(_) => self.failed += 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locator(source_id: u64) -> EventLocator {
        EventLocator { source_id, ordinal: 1, decoder_record_id: None, byte_offset: None }
    }

    fn event(provider: &str, channel: &str, event_id: u32) -> String {
        serde_json::json!({"Event":{"System":{
            "Provider":{"#attributes":{"Name":provider}},
            "Channel":channel,"EventID":event_id,"Version":0,
            "Computer":"LAB-01","EventRecordID":77,
            "TimeCreated":{"#attributes":{"SystemTime":"2026-01-01T00:00:00.1234567Z"}}
        },"EventData":{"Data":[{"name":"RequestId","value":"12"},{"name":"RequestId","value":"13"}]}}}).to_string()
    }

    #[test]
    fn provider_channel_prevent_numeric_event_id_collision() {
        let sysmon = WindowsEvent::from_decoded_json(locator(1), event("Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational", 1)).unwrap();
        let security = WindowsEvent::from_decoded_json(locator(2), event("Other-Provider", "Security", 1)).unwrap();
        assert!(sysmon.header.is_sysmon());
        assert!(!security.header.is_sysmon());
        assert_eq!(sysmon.header.event_id, security.header.event_id);
        assert_eq!(sysmon.header.event_record_id, security.header.event_record_id);
        assert_ne!(sysmon.locator.key(), security.locator.key());
    }

    #[test]
    fn adcs_event_without_description_is_complete_and_keeps_fields() {
        let raw = event("Microsoft-Windows-Security-Auditing", "Security", 4887);
        let decoded = WindowsEvent::from_decoded_json(locator(1), raw.clone()).unwrap();
        assert!(!decoded.header.is_sysmon());
        assert_eq!(decoded.header.event_id, Some(4887));
        assert_eq!(decoded.event_data().unwrap()["Data"].as_array().unwrap().len(), 2);
        assert_eq!(decoded.decoded_json_text(), raw);
        assert!(decoded.rendering_info().is_none());
        assert!(decoded.diagnostics.is_empty());
        assert_eq!(decoded.header.time_utc.unwrap().timestamp_subsec_nanos(), 123456700);
    }

    #[test]
    fn separate_attributes_and_nested_user_data_remain_available() {
        let raw = r#"{"Event":{"System":{"Provider_attributes":{"Name":"Example-Provider"},"Channel":"Custom","EventID":"6009","EventID_attributes":{"Qualifiers":32768},"TimeCreated_attributes":{"SystemTime":"2026-01-01T07:00:00+07:00"},"EventRecordID":"42","Execution_attributes":{"ProcessID":"0x10","ThreadID":20},"Security_attributes":{"UserID":"S-1-5-18"}},"UserData":{"Example":{"Value":["a","b"]}},"RenderingInfo":{"Message":"Example rendered text"}}}"#.to_string();
        let decoded = WindowsEvent::from_decoded_json(locator(2), raw).unwrap();
        assert_eq!(decoded.header.event_id, Some(6009));
        assert_eq!(decoded.header.qualifiers, Some(32768));
        assert_eq!(decoded.header.execution_process_id, Some(16));
        assert_eq!(decoded.header.execution_thread_id, Some(20));
        assert_eq!(decoded.header.security_user_id.as_deref(), Some("S-1-5-18"));
        assert_eq!(decoded.header.time_utc.unwrap().to_rfc3339(), "2026-01-01T00:00:00+00:00");
        assert_eq!(decoded.user_data().unwrap()["Example"]["Value"].as_array().unwrap().len(), 2);
        assert_eq!(decoded.rendering_info().unwrap()["Message"], "Example rendered text");
        assert!(decoded.diagnostics.is_empty());
    }

    #[test]
    fn invalid_timestamp_and_record_id_mismatch_do_not_discard_event() {
        let raw = event("Example-Provider", "Custom", 8).replace("2026-01-01T00:00:00.1234567Z", "invalid");
        let loc = EventLocator { decoder_record_id: Some(78), ..locator(1) };
        let result = WindowsEvent::from_decoded_json(loc, raw).unwrap();
        assert!(result.header.time_utc.is_none());
        assert_eq!(result.header.system_time_original.as_deref(), Some("invalid"));
        assert_eq!(result.header.event_record_id, Some(77));
        assert_eq!(result.locator.decoder_record_id, Some(78));
        assert!(result.diagnostics.contains(&EventDiagnostic::InvalidTimestamp));
        assert!(result.diagnostics.contains(&EventDiagnostic::RecordIdMismatch));
    }

    #[test]
    fn import_counts_distinguish_complete_partial_and_failed() {
        let mut counts = ImportCounts::default();
        counts.record(&WindowsEvent::from_decoded_json(locator(1), event("P", "C", 7)));
        counts.record(&WindowsEvent::from_decoded_json(locator(1), "{}".to_owned()));
        counts.record(&WindowsEvent::from_decoded_json(locator(1), "{broken".to_owned()));
        assert_eq!(counts, ImportCounts { complete: 1, partial: 1, failed: 1 });
        assert_eq!(counts.attempted(), 3);
    }
}
