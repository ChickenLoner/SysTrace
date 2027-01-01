# Phase 1a: Generic model and decoder evaluation

Starting point: SysTrace foundation merged at `12c0588`. This PR adds a standalone generic Windows event model and a JSON adapter (not yet connected to the desktop application or binary EVTX reader). It preserves structured decoded JSON and exact decoder input text, not original EVTX bytes. Missing optional rendering metadata is normal, including AD CS events on systems without role-specific message files. Import counts account for adapter results; file/decoder failures, skipped records, partial imports, cancellation and bounded diagnostic samples still belong in the next integration layer. The synthetic unit cases are not actual forensic captures.

## Candidate binary decoder

[omerbenamram/evtx v0.18.0](https://github.com/omerbenamram/evtx/releases/tag/v0.18.0) is a candidate for a general-purpose Rust EVTX decoder. Its [tagged README](https://github.com/omerbenamram/evtx/blob/v0.18.0/README.md) and [Cargo manifest](https://github.com/omerbenamram/evtx/blob/v0.18.0/Cargo.toml) describe native cross-platform XML/JSON output, damaged-log diagnostics, recovery, and optional message resources/templates. It is dual MIT/Apache-2.0 according to its manifest. Those are upstream claims, not verified SysTrace results. The current SysTrace custom decoder is limited to Sysmon and does not retain the general event envelope. Compare both on Sysmon and the candidate against EVTXECmd 2026.12.0 on a controlled mixed-provider corpus before choosing a backend. Check the transitive license/MSRV, API, timestamp saturation behavior (retain raw FILETIME where available), XML fidelity, ordered/repeated values, diagnostics, memory, runtime, and builds on each supported OS. Do not enable recovery, disk carving, or third-party message lookup by default. No new Cargo dependency is added in this PR.

### Acceptance checks for Phase 1a

- Stable key is source ID + ordinal, not global RecordID or EventID.
- Other providers with the same numerical event ID never activate the Sysmon projection.
- Preserve decoded JSON, nested UserData, repeated array fields, raw timestamp text and both decoder and payload record identifiers when they disagree.
- Support inline and separate JSON attribute representations; do not fabricate missing metadata.
- Distinguish complete, partially decoded and invalid JSON results. Missing RenderingInfo does not block analysis.

### Phase 1b next

Implement a native binary decoder adapter only after candidate evaluation; establish fixtures and explicit per-source import accounting. Avoid rewriting legacy Sysmon ingest in place. Establish a unified streaming reader that feeds this model and adds an optional raw XML view and decoder/source diagnostics. Compare against the pinned upstream reference and retain explicit differences.
