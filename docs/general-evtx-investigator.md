# SysTrace: General EVTX Investigator

**Decision:** SysTrace becomes an offline Windows event investigation workbench: ingest raw EVTX directly, normalize, search, pivot, correlate, inspect the original event and export in one application. An intermediate EVTXECmd export and a second viewer should not be required. Preserve Sysmon process genealogy as an optional investigative view. This is an original UI and not a visual clone of another product.

## Source audit (2027-01-01)

Baseline: [SysTrace main `4c553bd`](https://github.com/ChickenLoner/SysTrace/tree/4c553bdde13e21c98fb6f6ace1d475c0c6c98fbc); [EVTXECmd 2026.12.0](https://github.com/EricZimmerman/evtx/releases/tag/2026.12.0), upstream master `3bb1667f`. Source review only; no new differential corpus, performance run or usability test has been completed.

| Finding | Evidence | Consequence |
| --- | --- | --- |
| Native EVTX is Sysmon-only | [evtx/mod.rs:761–797](https://github.com/ChickenLoner/SysTrace/blob/4c553bdde13e21c98fb6f6ace1d475c0c6c98fbc/crates/systrace-core/src/evtx/mod.rs#L761-L797) | Security, System, PowerShell and custom provider events are not emitted. Removing the filter alone would misclassify numeric event IDs. |
| The decoder extracts a limited set of named EventData values | [evtx/mod.rs:60–67, 588–656](https://github.com/ChickenLoner/SysTrace/blob/4c553bdde13e21c98fb6f6ace1d475c0c6c98fbc/crates/systrace-core/src/evtx/mod.rs#L588-L656) | Channel, version, attributes, UserData, unnamed/repeated values and raw XML are not retained in the model. A flat map can overwrite duplicate fields. |
| NDJSON/CSV also produce typed Sysmon events without provider/channel validation | [parser.rs:241–279](https://github.com/ChickenLoner/SysTrace/blob/4c553bdde13e21c98fb6f6ace1d475c0c6c98fbc/crates/systrace-core/src/parser.rs#L241-L279) | General Windows events must not be treated as Sysmon simply because their numeric event IDs overlap. |
| Loader discards errors | [app.rs:267–287](https://github.com/ChickenLoner/SysTrace/blob/4c553bdde13e21c98fb6f6ace1d475c0c6c98fbc/crates/systrace-gui/src/app.rs#L267-L287) | Returned errors and fatal failures are currently discarded. This foundation PR reports these outcomes, but does not yet count decoder-level silent skips. |
| File tabs and index keys are process-centric | [event_store.rs:10–23](https://github.com/ChickenLoner/SysTrace/blob/4c553bdde13e21c98fb6f6ace1d475c0c6c98fbc/crates/systrace-core/src/event_store.rs#L10-L23), [app.rs:225–289](https://github.com/ChickenLoner/SysTrace/blob/4c553bdde13e21c98fb6f6ace1d475c0c6c98fbc/crates/systrace-gui/src/app.rs#L225-L289) | One file per tab and a numeric EventId index cannot safely support multi-channel case correlation. |
| Existing timeline is built from selected processes | [state.rs:160–170](https://github.com/ChickenLoner/SysTrace/blob/4c553bdde13e21c98fb6f6ace1d475c0c6c98fbc/crates/systrace-gui/src/state.rs#L160-L170) | Investigation requires process selection and events without a process relationship may be invisible. |
| Only tagged release builds are automated | [release.yml](https://github.com/ChickenLoner/SysTrace/blob/4c553bdde13e21c98fb6f6ace1d475c0c6c98fbc/.github/workflows/release.yml) | Establish non-release PR checks before changing the parser. |

## Product design: default workspace

Single open case contains many files/channels/hosts; no requirement for an account, online service, or external preprocessing. The all-events table is the default view, not a dashboard. Display real counts and source-specific errors; never present a partial parse as complete.

```text
+----------------------------------------------------------------------------+
| SysTrace        Open files/folder       [ Search events/fields...       ]  |
|                 Sources    Events    Processes    Detections    Bookmarks   |
+----------------+--------------------------------------+--------------------+
| Filters        | Events (all sources)                 | Selected event     |
| Time range     | UTC time | Host | Channel | ID | ... | Summary            |
| Host           | -------------------------------------| System metadata    |
| Channel        | virtualized, sortable event rows    | Event fields       |
| Provider       |                                      | Raw XML / original |
| Event ID       |                                      | Source locator     |
| More fields    |                                      | Pivot / bookmark   |
+----------------+--------------------------------------+--------------------+
| Loaded / skipped / failed                Shown / total         Export view  |
+----------------------------------------------------------------------------+
```

- Default columns: UTC timestamp, computer, channel, provider, Event ID, record ID, summary. Allow reorder/resize/hide, sort, keyboard navigation, copy a field/row, and add a filter by a selected value.
- Compact resizable filters and inspector, collapsible for smaller screens. Use neutral surfaces, consistent spacing, one selection accent. Reserve warning/error colors for meaningful clues. Avoid large cards, ornamental labels, duplicate controls and excessive color coding.
- One persistent search/time/filter state across views. Query immediately by plain keywords or explicit fields (e.g. `EventID=4624 AND Channel=Security`), with a clear invalid-query state; never discard unsaved state on view switch.
- All Events displays events with no process link, from every successfully parsed source. Process view only interprets verified Sysmon events; other channels remain available via explicit, evidence-backed joins. Show unmatched/ambiguous joins honestly.
- Export current selection/filtered results or all events deliberately. Preserve source identity and time semantics; include raw or mapped fields as explicit choices. Keep CSV spreadsheet-formula risks separate from raw evidence exports; no silent rewriting.

## Proposed core architecture

```text
Read-only EVTX / EVTXECmd CSV / NDJSON
   -> format-specific decoder + import diagnostics
   -> canonical WindowsEvent + SourceRef (immutable evidence)
   -> provider-aware optional normalization / map projection
   -> indexed case store + sorted event IDs
      -> Events / filters / inspector / export
      -> Sysmon projection -> current process analysis
      -> channel-constrained detection -> findings/bookmarks
```

- Use source ID plus record locator/ordinal for a stable internal event ID; RecordID alone is not globally unique and file duplicates must not be silently discarded. Retain original path, record number, offset when available, source type and import status. Preserve original timestamps/precision and distinguish missing timestamp from a synthesized value. UI timezone preference never changes canonical UTC.
- Generic event header carries provider, channel, computer, event ID/version, record ID, time, level/task/opcode/keywords, system execution identifiers and security SID (as available). Retain a structured payload supporting EventData, UserData, attributes, unnamed and repeated values; retain rendered XML or original input payload with honest provenance. Do not label reconstructed XML as original bytes.
- Distinguish common System.Execution ProcessID from observed process IDs inside EventData. Provider/channel/version are authoritative for semantic mappings. Keep process IDs scoped by host and lifetime, and namespace ProcessGuid per host when combining sources. Do not infer RDP or lateral movement simply from time proximity or a reused LogonId.
- Contract of decoder: output complete/partial/failed/skipped counts with bounded diagnostic samples, per-source progress and cancellation, checked record bounds, no panic/loop on corrupted input, retain partial successes. Review native decoder against a maintained general EVTX Rust library and documented limitations using a differential fixture set; choose by coverage, reliability, licensing, performance, and cross-platform support rather than rewrite by assumption. No dependency decision in this PR.
- Map reference: EVTXECmd [maps](https://github.com/EricZimmerman/evtx/tree/2026.12.0/evtx/Maps) are YAML with XPath-dependent output fields. Pin a map version and audit licenses before reuse; implement tested compatible projections incrementally without overwriting raw fields. Keep map errors/version visible, offline operation first. No claim of full XPath or EVTXECmd parity until validated.
- Index event identity, provider/channel/version, host, time and selected normalized fields. Store a stable chronological index with deterministic ties; filter/sort by ID references, virtualize visible rows, do expensive work outside UI thread. Benchmark large inputs before committing to memory model or disk-backed store; no performance claims yet.
- Keep existing Rust workspace and egui initially; split UI app into case ingestion, query/selection state and workspace views. Re-evaluate framework only if a measured limitation justifies cost. Avoid a simultaneous GUI framework rewrite.

## Event message rendering (optional enrichment)

A valid event can be parsed even when its human-readable Windows Event Viewer message is unavailable. Do not treat a missing message as a parse failure. Separate the canonical structured fields from a display-only message and record its provenance.

1. Preserve event-provided `RenderingInfo` where present (e.g. forwarded events), including language if available. Preserve imported messages as imported content, not locally reconstructed evidence.
2. On Windows, optionally use the installed provider metadata with `EvtOpenPublisherMetadata` / `EvtFormatMessage` for matching message resources. This is an optional local rendering adapter, not a dependency for parsing. Record the rendering host/provider version and locale; local resources may not match the evidence machine.
3. Evaluate an offline forensic resource pack later, using the evidence system's publisher manifests, registry metadata and matching message/parameter resources (DLL/EXE/MUI); inspect resources as inert data without executing/loading arbitrary evidence binaries as code. Resolve templates and insertion values safely; never fetch random DLLs or redistribute proprietary message files without permission. Resource version and locale discrepancies must be visible.
4. If resources do not exist or mapping fails, show structured fields and a clearly labeled map-derived summary; do not fabricate an Event Viewer message. Retain raw XML/payload and record locator regardless.

References: [Microsoft EvtFormatMessage](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtformatmessage), [legacy event message files](https://learn.microsoft.com/en-us/windows/win32/eventlog/message-files). Test same-provider events across versions, forwarded RenderingInfo, missing/mismatched resources, insertion parameters and locale; keep offline/cross-platform parsing independent. This layer is deferred until generic ingest is stable.

## Delivery checkpoints

| Phase | Deliverable | Acceptance gate |
| --- | --- | --- |
| 0 — foundation | This plan, real loader outcome and non-release CI | Malformed line and fatal-source tests; current Sysmon tests pass. No new channel support claimed. |
| 1 — generic ingest | Canonical WindowsEvent and source diagnostics; parser evaluation; independent new ingest/store while legacy Sysmon path remains | Verified Security, System, Application, PowerShell, TaskScheduler, RDP, Defender, Sysmon and custom/unknown channel fixtures; provider collision, UserData/repeated fields, malformed/truncated source, missing timestamp, event order and counts vs pinned reference. |
| 2 — all-events workstation | Multi-source import, virtualized table, search/filter/sort, event inspector, UTC and source awareness | Open a mixed folder and locate Security 4624 or PowerShell 4104 without requiring Sysmon; inspect raw XML/payload and export matching rows without mislabeling. Keyboard navigation, UI responsiveness and selection behavior tested on supported OSes. |
| 3 — correlate & enrich | Sysmon process view via provider-aware adapter; initial high-value EVTXECmd mappings; bookmarks, related event pivots and Sigma scope | Existing supported Sysmon workflows still work; numeric Event IDs never cross provider boundaries; explicit host/lifetime/logon scope, deterministic results, no duplicate correlation. |
| 4 — readiness | Differential corpus results, regression/desktop tests, documented limitations, user workflow validation | Compare normalized values and source counts by provider; benchmark 100k/1M+ events and memory/latency against phase-0 baseline; smoke-test Windows/Linux/macOS; no tag/release until owner accepts. |

## Validation corpus and open decisions

Create or use authorized, non-sensitive, versioned fixtures (synthetic where possible). Record hashes, channels, source/tool versions, expected counts and per-event comparisons. Do not commit production evidence or claim raw binary parity from CSV/NDJSON alone. Existing raw EVTX/CSV integration tests skip missing local fixtures; add committed safe fixtures before treating the suite as coverage of native EVTX.

Open decisions: decoder library vs extending existing decoder; exact map compatibility subset and distribution licensing; case persistence / disk backing based on benchmark; whether a minimal first-release scope should defer Sigma, bookmarks and advanced correlation. Design wireframe and roadmap are a review proposal, not delivered features.
