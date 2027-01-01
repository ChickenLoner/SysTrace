# SysTrace General EVTX Investigator

- [x] Audit existing parser, model, store, GUI and CI; identify provider scoping and silent load errors.
- [x] Verify EVTXECmd upstream tag for reference (2026.12.0).
- [x] Draft [product/architecture plan](docs/general-evtx-investigator.md).
- [x] Implement GUI load outcome propagation and regression cases (pending CI).
- [x] Add non-release PR CI configuration (pending CI).
- [x] Confirm CI results and merge foundation PR (#10).
- [x] Phase 1a: source-scoped canonical event header, provider-aware JSON adapter and synthetic tests (CI pending).
- [ ] Phase 1b: evaluate raw EVTX decoder alternatives against a versioned mixed-channel corpus; implement native generic ingest and source-level diagnostics.
- [ ] Phase 2: default multi-source Events workspace + search/filter/inspector/export.
- [ ] Phase 3: provider-aware Sysmon correlation and EVTXECmd-map projections.
- [ ] Phase 4: differential results, usability/performance and cross-platform smoke tests.
