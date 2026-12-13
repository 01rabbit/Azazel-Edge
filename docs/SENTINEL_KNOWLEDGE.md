# SENTINEL Knowledge advisory

The decision-loop tab of `/sentinel` displays the AZ-04 lookup for the current
Edge observation. The authenticated dashboard bundle includes `knowledge_advisory`.
The web process reads this from its local snapshot. It makes no lookup and adds
no polling loop. Knowledge match counts, behavioral classes and source groups
are advisory. An indicator count of zero describes an answered query.

## Activation and rollback

The integration ships disabled. External use is gated by the #305 contract
review and a separate check against the intended Knowledge deployment (#346).
For an approved deployment, the existing opt-in post-decision Knowledge worker
requires `AZAZEL_MIO_KNOWLEDGE_CONTEXT_ENABLED=1`, a numeric-loopback HTTP
endpoint in `AZAZEL_MIO_KNOWLEDGE_CONTEXT_ENDPOINT`, and its scoped
`AZAZEL_MIO_KNOWLEDGE_CONTEXT_QUERY_TOKEN`. Its existing request deadline,
single worker, endpoint and privacy rules also apply here. This feature makes
no changes to transport configuration, external reachability or system units.
The current client submits at most two IP indicators and leaves the optional
actor key empty. Behavioral CTI therefore commonly remains absent.

The additional opt-in, `AZAZEL_SENTINEL_KNOWLEDGE_ENABLED=1`, enables the
bounded console extension on the agent and the web process. Remove this option
and restart those processes to roll it back independently of the M.I.O. lane.
Keep credentials on the agent. The web process needs no query token.

## Operator semantics

A successful display requires the actual `/v1/context` receipt to bind to the
same event, generation, frame and trace as the current Edge/M.I.O. envelope.
The indicator count must match the response's `multi_ioc_scope.matched_count`.
The source groups are feed groups from the existing typed response projection;
the source identifier `knowledge-node` names the reporting service. Show the
producer's fixed advisory notice and the limitations of any supplied behavioral
classification. The optional behavioral class is the producer's enum. Raw
addresses, arbitrary remote prose and suggested actions are excluded.

The payload reports source observation time when supplied, lookup retrieval
time, expiry, and an explicit source trace for a bound result. Omitted fields
from older agents show as unobserved. A superseded, invalid, expired or
unavailable answer has no current match count. Permission failures, timeouts
and invalid replies have separate statuses. Revoking dashboard access clears
the rendered advisory. The page expires references locally even between polls.
