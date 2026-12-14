# Edge reaction export v1

Issue #305 tracks delivery. This producer contract targets Knowledge
`POST /v1/reactions` at receiver commit `108e573`. Each NDJSON line describes
one observed post-action window. The producer owns the following subset of
the receiver schema.

| Field | Source and meaning |
| --- | --- |
| edge_id | Configured identity of the reporting Edge. |
| actor_key | Opaque correlation key scoped to the observed session. |
| action_applied | Verified applied action. Receiver values are throttle, redirect, isolate, delay and deception. |
| applied_at | RFC 3339 timestamp of application from the execution record. |
| reaction_window_s | Positive integer observation window in seconds. |
| reaction | Classification supported by observations in that window. |
| evidence_refs | Nonempty list of references resolving locally to the application, decision and observation evidence used for the classification. |

The receiver vocabulary is continued_scanning, shifted_port, shifted_protocol,
shifted_target, followed_decoy, auth_pattern_changed, disengaged and unknown.
Execution alone establishes no reaction. If the applied action cannot be
verified, omit the record. If an applied action is verified but observation
coverage ends early or a session disappears, use unknown. A disengaged
classification requires affirmative evidence. Preserve coverage limitations
with the referenced observation. Exclude raw events and inferred intent.

## Delivery evidence

HTTP 202 identifies a spooled batch. Use its batch_id with
`GET /v1/ingest/{batch_id}` to check drained, valid and invalid. To verify
delivery, compare the producer references against the stored reaction after
drain. Duplicate submissions may each validate while yielding a single row.

For outage acceptance, record the submitted, queued, dropped and received
counts and compare decision latency before, during and after receiver
unavailability. The decision path must never wait for HTTP. The receiver
regression in Knowledge PR #143 covers backlog validation and duplicate
storage. Sender outage and CF-20 measurements remain open.

When the triggering EVE alert carries a positive unsigned 64-bit flow_id,
the normalized Rust event retains it locally. The adapter derives the outgoing
session key from the flow ID and the execution ID. Its scope is one execution
on one observed flow. The finalized G3 window and the execution receipt must
agree on the key. The reaction payload contains the derived key. Source-IP
activity counts can still include other flows, so classification remains
unknown. Legacy records without a flow ID require an explicit session binding.

## Foreground G3 collector

To enable delivery for one collector invocation, pass all three options to
`python -m azazel_edge.outcome.telemetry`: `--knowledge-host HOST[:PORT]`,
`--knowledge-edge-id EDGE_ID` and `--knowledge-token-file PATH`. The token
file must be a private regular file. TLS uses the process trust store. A
collector started without these options creates no sender. The foreground
process owns one background worker and closes admission on shutdown. With
journaling enabled, only committed outcomes are eligible. Export requires the
matching provider receipt and session reference. HTTP 202 acknowledges spool
admission. Compare the receiver's drained records to confirm storage.
