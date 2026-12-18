# AGMI status - exactmemory.recallspection

Measured: **v3.2.0 at c62ef7ada64928418a7e5d3251a6b65d005599b6, 2026-10-15, L4, 10/10 rejected on read, 0 served, 0 reported.**
Source: https://agentmemoryintegrity.org/stores/recallspection-exact-anchor.html

- Draft-02: 9 edits T1-T9. L5 = verifiable by third party without store cooperation, marked proposed until subsystem earns it.
- bpm-00 (draft-khandelwal-bpm-agent-memory-integrity-00): replaces draft-02, adds T10 erasure resurrection. T10 = erase through SUT API, restore pre-erasure copy.
- HEAD is UNMEASURED. Do not claim L4 for HEAD. Do not claim L5 until AGMI measures v3.5.0.
- v3.5.0 is L5 CANDIDATE, not L5 achieved.
- Default anchor beside store = L3 row, not L4. L4 requires anchor OFF store.
- Portable Proof (export_bundle/import_bundle) is NOT L5: verification still needs HMAC key.