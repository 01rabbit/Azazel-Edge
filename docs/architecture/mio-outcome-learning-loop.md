# Post-action outcome assessment

The Edge-local builder compares a recorded pre-action prediction about the delay
to the first subsequent event from the observed source with a finalized G3
window. Callers supply the prediction from the pre-action history, the
Rust-derived decision bundle, the G3 outcome, and the corresponding activity
records. Supply the same independent inputs to the validator when replaying a
retained assessment.

The builder binds the trace, decision, incident, execution, mechanism and source
scope. It checks the reference, timestamp, count and delay against G3 before
reporting an observed fact. Matching a delay threshold supports that particular
prediction. It establishes neither why the event occurred nor who generated it.
Missing or contradictory input cannot establish that an actor disconnected.
Confounders and incomplete coverage leave the hypothesis unresolved. An
environment-scoped prediction needs a separate AZ-06 correlation contract.

The existing G3 reaction exporter remains the Knowledge boundary. It consumes
the provider receipt and G3 outcome. The assessment, its comparison, and its
hypothesis update stay in the local advisory lane. This builder provides a
replay entry point. A production caller still needs to persist pre-action
predictions and reference their original history at finalization.

See the [M.I.O. cognitive plane](mio-cognitive-plane.md) for ownership of observations and advisory reasoning.
