# docs/ — Document Index

Entry point for all documents in this directory.

---

## Architecture and Design

| File | Audience | Description | Last Updated |
|------|----------|-------------|--------------|
| [concepts/evolution-map.md](concepts/evolution-map.md) | Operator / Developer | Concept profile map for a single Azazel-Edge core platform | 2026-05-16 |
| [arsenal/README.md](arsenal/README.md) | Operator / Presenter | Public Black Hat Arsenal history and policy | 2026-05-16 |
| [architecture/scoped-temporary-actions.md](architecture/scoped-temporary-actions.md) | Developer / Operator / Reviewer | Design of the automatic temporary restriction and decoy redirect: protected communications set, flow scope, strength, TTL/extension/cumulative bounds, no automatic isolate, decoy preconditions, apply time bound and readback, release ledger generation migration, crash recovery | 2026-10-30 |
| [architecture/decision-loop.md](architecture/decision-loop.md) | Developer / Operator | Deterministic decision loop: the live Rust core path and the replay/dry-run path | 2026-10-27 |
| [architecture/mio-cognitive-plane.md](architecture/mio-cognitive-plane.md) | Developer / Reviewer | Canonical M.I.O. cognitive-plane architecture: components, data flow, authority matrix (decide/enforce/advise/display/audit), degradation ladder, trust boundaries, open work (#388) | 2026-10-27 |
| [architecture/local-ai-triage.md](architecture/local-ai-triage.md) | Developer / Operator | Optional local AI assist role and its boundaries | 2026-10-27 |
| [architecture/mio-cognitive-shadow-core.md](architecture/mio-cognitive-shadow-core.md) | Developer | M.I.O. cognitive core modules and the shadow/replay boundary | 2026-10-27 |
| [architecture/mio-situation-frame.md](architecture/mio-situation-frame.md) | Developer | SituationFrame contract `mio.situation_frame.v2` (reads v1): actors, actions, deception facts, budgets and optional dependencies (#383) | 2026-10-27 |
| [architecture/mio-capability-broker.md](architecture/mio-capability-broker.md) | Developer | Typed read-only Capability Broker: trust boundaries, budgets, audit (#384) | 2026-10-27 |
| [architecture/mio-reasoning-lifecycle.md](architecture/mio-reasoning-lifecycle.md) | Developer | Hypothesis lifecycle, supersession, restart and no-model handoff (#385) | 2026-10-27 |
| [architecture/mio-grounding-and-evidence-gaps.md](architecture/mio-grounding-and-evidence-gaps.md) | Developer | Evidence-gap scoring and claim-to-reference audit (#386) | 2026-10-27 |
| [architecture/mio-reasoning-playbooks.md](architecture/mio-reasoning-playbooks.md) | Developer | Reasoning playbooks, selection and provenance (#386) | 2026-10-27 |
| [architecture/mio-reasoning-trace.md](architecture/mio-reasoning-trace.md) | Developer | Reasoning trace identity, working memory, minimized audit and retention (#389) | 2026-10-27 |
| [reviews/mio-cognitive-plane-adversarial-review.md](reviews/mio-cognitive-plane-adversarial-review.md) | Owner / Reviewer | #373 adversarial review of the M.I.O. cognitive core: findings, probes, remaining owner decisions (no gate outcome) | 2026-10-28 |
| [architecture/booth-focus-decision-view.md](architecture/booth-focus-decision-view.md) | Developer / Presenter | Read-only Booth Focus projection over the decision pipeline | 2026-07-25 |
| [architecture/outcome-service-handoff.md](architecture/outcome-service-handoff.md) | Developer / Operator | Offline key quarantine, shared native exclusion and reviewed same-unit service handoff (#400) | 2026-11-10 |
| [architecture/outcome-service-confinement.md](architecture/outcome-service-confinement.md) | Developer / Operator | Registered capture AppArmor gate, named-account virtual commissioning, actual denials and unsupported native/namespace combinations (#400) | 2026-11-10 |
| [architecture/outcome-systemd-vm.md](architecture/outcome-systemd-vm.md) | Developer / Operator | Actual PID1 handoff, witness readiness, offline virtual OS reboots and explicit remaining target gates (#400) | 2026-11-10 |
| [architecture/outcome-live-origin.md](architecture/outcome-live-origin.md) | Developer / Operator | Enrolled normal-core private-channel capture; provider facts, separate signer and honest lifecycle gaps (#400) | 2026-11-10 |
| [architecture/outcome-registered-origin.md](architecture/outcome-registered-origin.md) | Developer / Operator | Offline public key/image registration and private-pipe read-only Rust origin; no live execution handoff (#400) | 2026-11-10 |
| [architecture/outcome-authenticated-input.md](architecture/outcome-authenticated-input.md) | Developer / Operator | Opt-in v3 signed capture, separate-UID offline witness, protected-prefix rollback detection and trust limits (#400) | 2026-11-10 |
| [architecture/outcome-input-resume.md](architecture/outcome-input-resume.md) | Developer / Operator | Opt-in v2 durable byte position, verified prefix resumption and honest restart losses (#400) | 2026-11-10 |
| [architecture/outcome-observation-journal.md](architecture/outcome-observation-journal.md) | Developer / Operator | Opt-in bounded G3 journal, durable begin/commit, conservative restart sealing and recovery limits (#400) | 2026-11-10 |
| [architecture/service-objective-declarations.md](architecture/service-objective-declarations.md) | Developer | Provisional per-action rollback completion bounds (OF-05), the enforced, provisional Core ingress quota and shedding (OF-06), the SO-02 lab harness, and why SO-05 has none | 2026-10-25 |
| [../concept_profiles/README.md](../concept_profiles/README.md) | Developer / Operator | Concept-to-configuration mapping layer | 2026-05-17 |
| [../demos/concepts/README.md](../demos/concepts/README.md) | Operator / Presenter | Concept-oriented demo scenario grouping | 2026-05-16 |
| [P0_RUNTIME_ARCHITECTURE.md](P0_RUNTIME_ARCHITECTURE.md) | Developer | Decision pipeline, implementation modules, and P0 constraints | 2026-03-10 |
| [AZAZEL_AGGREGATOR_ARCHITECTURE.md](AZAZEL_AGGREGATOR_ARCHITECTURE.md) | Developer / Operator | Multi-node Azazel Aggregator design baseline and phased roadmap | 2026-05-12 |
| [SOC_POLICY_GUIDE.md](SOC_POLICY_GUIDE.md) | Developer / Operator | Deterministic SOC policy tuning and safety constraints | 2026-05-12 |
| [TACTICAL_SCORER_CALIBRATION.md](TACTICAL_SCORER_CALIBRATION.md) | Developer | Rule-based first-pass scorer model, detection gate, and calibration decisions | 2026-06-29 |
| [ATTACK_MAPPING_GUIDE.md](ATTACK_MAPPING_GUIDE.md) | Developer / Operator | ATT&CK mapping rules, limits, and maintenance guidance | 2026-05-12 |
| [BENEFIT_COMPARISON.md](BENEFIT_COMPARISON.md) | Developer / Reviewer | Offline paired benefit metrics, bounded independent capture and honest pilot gates (#393) | 2026-11-10 |
| [BENCHMARK_DEFINITIONS.md](BENCHMARK_DEFINITIONS.md) | Developer / Operator | Reproducible benchmark definitions for operational, latency, power, and breach metrics | 2026-05-13 |
| [BENCHMARK_SCOPE_AND_HIL_PLAN.md](BENCHMARK_SCOPE_AND_HIL_PLAN.md) | Developer / Operator | Benchmark claim boundary and staged hardware-in-the-loop plan | 2026-05-14 |
| [POST_DEMO_MAIN_INTEGRATION_104.md](POST_DEMO_MAIN_INTEGRATION_104.md) | Developer | Integration boundary between exhibition-only assets and mainline | 2026-05-11 |
| [POST_DEMO_SOCKET_PERMISSION_MODEL_105.md](POST_DEMO_SOCKET_PERMISSION_MODEL_105.md) | Developer | Unix socket permission model decisions | - |
| [architecture/privilege-inventory.md](architecture/privilege-inventory.md) | Developer / Operator | Privilege inventory of the Edge units (files, sockets, child processes, devices) and the stage 1/2 plan for running the Web UI and the AI agent as non-root accounts (#471 stage 0, no behaviour change) | 2026-10-26 |
| [architecture/defensive-state-mode-inventory.md](architecture/defensive-state-mode-inventory.md) | Developer / Reviewer | Inventory and classification of every legacy `mode` (portal/shield/scapegoat) use, other keys called `mode`, the #515 false-green finding, and the owner decisions for the Defensive State migration (#390 stage 0, no behaviour change) | 2026-10-28 |
| [DEV_LOCAL_STACK.md](DEV_LOCAL_STACK.md) | Developer | macOS local dev stack launcher (`bin/azazel-edge-devstack`) usage (EN) | 2026-07-03 |
| [DEV_LOCAL_STACK_JA.md](DEV_LOCAL_STACK_JA.md) | Developer | ローカル開発スタック起動ツール利用手順（日本語版） | 2026-07-03 |
| [AZAZEL_COMMON_EDGE_ADAPTER_PLAN.md](AZAZEL_COMMON_EDGE_ADAPTER_PLAN.md) | Developer | Plan to serialize Edge decision/audit output and CTI payloads through the shared `azazel-common` schema (design note, no behavior change) — Azazel-Common is now Azazel-Fabric (AZ-05) | 2026-07-09 |

## AI Operations

| File | Audience | Description | Last Updated |
|------|----------|-------------|--------------|
| [AI_OPERATION_GUIDE.md](AI_OPERATION_GUIDE.md) | Operator / Developer | LLM thresholds, daily checks, and incident response (EN) | 2026-05-13 |
| [API_REFERENCE.md](API_REFERENCE.md) | Developer / Operator | API surface map and authoritative links | 2026-05-16 |
| [CONFIGURATION.md](CONFIGURATION.md) | Developer / Operator | Configuration surface map and authoritative links | 2026-05-16 |
| [AI_OPERATION_GUIDE_JA.md](AI_OPERATION_GUIDE_JA.md) | Operator / Developer | AI運用要領（日本語版） | 2026-03-10 |
| [AI_AGENT_BUILD_AND_OPERATION_DETAIL.md](AI_AGENT_BUILD_AND_OPERATION_DETAIL.md) | Developer | AI agent internals and build steps (EN) | 2026-05-13 |
| [AI_AGENT_BUILD_AND_OPERATION_DETAIL_JA.md](AI_AGENT_BUILD_AND_OPERATION_DETAIL_JA.md) | Developer | エージェントAI構築手順書（日本語版） | 2026-03-08 |
| [MIO_PERSONA_PROFILE.md](MIO_PERSONA_PROFILE.md) | Developer | M.I.O. operator persona design specification (EN) | 2026-10-27 |
| [MIO_PERSONA_PROFILE_JA.md](MIO_PERSONA_PROFILE_JA.md) | Developer | M.I.O.運用人格プロファイル（日本語版） | 2026-10-27 |

## Demo

| File | Audience | Description | Last Updated |
|------|----------|-------------|--------------|
| [DEMO_GUIDE.md](DEMO_GUIDE.md) | Operator | Deterministic demo replay walkthrough | - |
| [ARSENAL_DEMO_PROFILE.md](ARSENAL_DEMO_PROFILE.md) | Operator / Presenter | Fixed Black Hat Arsenal demo profile and fallback runbook | 2026-05-14 |
| [arsenal/blackhat-usa-2026.md](arsenal/blackhat-usa-2026.md) | Operator / Presenter | Accepted Black Hat USA 2026 public session entry | 2026-06-23 |
| [arsenal/bhusa-2026-booth-message.md](arsenal/bhusa-2026-booth-message.md) | Presenter | 90-second booth message and wording guardrails | 2026-06-23 |
| [arsenal/bhusa-2026-talk-track.md](arsenal/bhusa-2026-talk-track.md) | Presenter | Canonical diagram, 5-minute walkthrough, and full booth outline | 2026-06-23 |
| [arsenal/bhusa-2026-replay-runbook.md](arsenal/bhusa-2026-replay-runbook.md) | Operator / Presenter | Frozen replay scenario, repeatability, reset, and replay fallback steps | 2026-06-23 |
| [arsenal/bhusa-2026-audit-walkthrough.md](arsenal/bhusa-2026-audit-walkthrough.md) | Presenter / Reviewer | 2-minute audit walkthrough, negative-path note, and sample transcript | 2026-06-23 |
| [arsenal/bhusa-2026-live-boundary.md](arsenal/bhusa-2026-live-boundary.md) | Presenter / Operator | Live-assisted vs replay-only boundary and booth failure matrix | 2026-06-23 |
| [arsenal/bhusa-2026-booth-runbook.md](arsenal/bhusa-2026-booth-runbook.md) | Operator / Presenter | Booth health checks, fallback flow, rehearsal protocol, and reset steps | 2026-06-23 |
| [arsenal/bhusa-2026-freeze-candidate.md](arsenal/bhusa-2026-freeze-candidate.md) | Developer / Presenter | Freeze window, allowed changes, and booth-device verification gate | 2026-06-23 |
| [arsenal/bhusa-2026-final-command-sheet.md](arsenal/bhusa-2026-final-command-sheet.md) | Operator / Presenter | Single-page booth command reference for replay, audit, reset, and fallback | 2026-06-23 |

## Candidate CFP Drafts and Planning

Pre-acceptance planning material. These documents support submission preparation and candidate concepts only. They are not accepted-appearance records and must not be moved to `docs/arsenal/` unless accepted.

| File | Audience | Description | Last Updated |
|------|----------|-------------|--------------|
| [cfp/blackhat-europe-arsenal-auditable-edge-socnoc.md](cfp/blackhat-europe-arsenal-auditable-edge-socnoc.md) | Presenter / Reviewer | Candidate CFP draft for the Auditable Edge SOC/NOC profile (not accepted) | 2026-06-10 |
| [papers/auditable-edge-socnoc-paper.md](papers/auditable-edge-socnoc-paper.md) | Reviewer / Researcher | Paper-style technical description of the Auditable Edge SOC/NOC gateway concept | 2026-06-10 |
| [auditable-edge-socnoc-cfp-dry-run-checklist.md](auditable-edge-socnoc-cfp-dry-run-checklist.md) | Developer / Presenter | Pre-submission rehearsal checklist for the Auditable Edge SOC/NOC candidate CFP | 2026-06-11 |

## Archive

Historical planning and issue-body artifacts retained for traceability. These documents are archived because the associated work is complete or superseded; they remain in-repo so links, change history, and reviewer evidence stay intact.

| File | Audience | Description | Last Updated |
|------|----------|-------------|--------------|
| [archive/README.md](archive/README.md) | Developer / Reviewer | Archive policy and retained planning-material index | 2026-06-11 |
| [archive/roadmaps/auditable-edge-socnoc-cfp-roadmap.md](archive/roadmaps/auditable-edge-socnoc-cfp-roadmap.md) | Developer / Presenter | Archived submission-preparation roadmap for the Auditable Edge SOC/NOC profile | 2026-06-11 |
| [archive/issues/auditable-edge-socnoc/README.md](archive/issues/auditable-edge-socnoc/README.md) | Developer | Archived issue drafts for candidate CFP readiness work | 2026-06-11 |

## Planning and Records

| File | Audience | Description | Last Updated |
|------|----------|-------------|--------------|
| [NEXT_DEVELOPMENT_EXECUTION_INDEX_2026Q2.md](NEXT_DEVELOPMENT_EXECUTION_INDEX_2026Q2.md) | Developer | 2026Q2 implementation plan index | - |
| [IMPLEMENTATION_CYCLE_2026Q2_FEATURE_INVENTORY.md](IMPLEMENTATION_CYCLE_2026Q2_FEATURE_INVENTORY.md) | Developer / Operator | Verified feature inventory for Epic #196 delivery cycle | 2026-05-13 |
| [BENCHMARK_RESULTS.md](BENCHMARK_RESULTS.md) | Developer / Operator | Benchmark output template and generated reproducibility record | 2026-05-13 |
| [CHANGELOG.md](CHANGELOG.md) | Developer | PR and feature traceability history | - |
| [RELEASE_VERIFICATION_GUIDE.md](RELEASE_VERIFICATION_GUIDE.md) | Developer / Operator | Checksum, SBOM, and release verification baseline | 2026-05-12 |
| [refactor-proposals.md](refactor-proposals.md) | Developer | Proposal-only follow-up refactors from the safety-first pass | 2026-06-11 |

## Operations and Deployment

The `Audience` column says who a document was written for. It is not a claim
about who deploys this software, and it is not an affiliation: no document in
this repository claims endorsement by, or a relationship with, any armed
force, government body or humanitarian organization. The project is
MIT-licensed, so who may deploy it is not a question this repository answers.

A deployment operates in exactly one legal and operational context, which
decides the disclosure, retention and legal basis that apply to it.
[PRIVACY_AND_LEGAL.md](PRIVACY_AND_LEGAL.md) §3 holds the contexts and says
which of them cannot be combined.

| File | Audience | Description | Last Updated |
|------|----------|-------------|--------------|
| [OPERATOR_GUIDE.md](OPERATOR_GUIDE.md) | Shelter staff / volunteers | Operator guide for non-expert field teams (EN) | 2026-05-13 |
| [OPERATOR_GUIDE_JA.md](OPERATOR_GUIDE_JA.md) | Shelter staff / volunteers | 日本語運用マニュアル（非専門者向け） | 2026-05-13 |
| [STATUS_CARD.md](STATUS_CARD.md) | Shelter wall / laminated | e-Paper status quick-reference card | 2026-05-13 |
| [TOUCH_CONSOLE_KIOSK.md](TOUCH_CONSOLE_KIOSK.md) | Deployer / operators | Touch-panel console (`/touch`): screens, operations and confirmations, secrets, Chromium kiosk in the user session (EN, JA summary) | 2026-10-27 |
| [PHYSICAL_SETUP_GUIDE.md](PHYSICAL_SETUP_GUIDE.md) | Deployer | Hardware labeling and cable guide | 2026-05-13 |
| [POWER_PLAYBOOK.md](POWER_PLAYBOOK.md) | Deployer | Power configuration and runtime estimates | 2026-05-13 |
| [FIELD_DEPLOYMENT_GUIDE.md](FIELD_DEPLOYMENT_GUIDE.md) | First responder | Rapid deploy checklist | 2026-05-13 |
| [HARDWARE_FIRST_RUN_CHECKLIST.md](HARDWARE_FIRST_RUN_CHECKLIST.md) | Deployer / Developer | First install on a real Raspberry Pi 5 and the checks to run on it: services and accounts, sockets, internal AP, uplink Wi-Fi, EPD, SSH, WAN exposure, Mattermost, touch display, selftest, HIL bridge, R0 measurements, the #489 trial, and the open owner decisions (EN) | 2026-10-27 |
| [HARDWARE_FIRST_RUN_CHECKLIST_JA.md](HARDWARE_FIRST_RUN_CHECKLIST_JA.md) | Deployer / Developer | 実機初回検証チェックリスト（日本語版） | 2026-10-27 |
| [VEHICLE_DEPLOYMENT_GUIDE.md](VEHICLE_DEPLOYMENT_GUIDE.md) | Deployer / Vehicle installer | Vehicle deployment guide for constrained environments | 2026-05-13 |
| [WAZUH_INTEGRATION_GUIDE.md](WAZUH_INTEGRATION_GUIDE.md) | Developer / Integrator | Wazuh Agent and Vector integration guide (observation-only) | 2026-10-26 |
| [DEPLOYMENT_PROFILES.md](DEPLOYMENT_PROFILES.md) | Operator / Deployer | Core/Demo/SOC/NOC/Heavy-lab deployment matrix | 2026-05-14 |
| [HUMANITARIAN_PARTNER_GUIDE.md](HUMANITARIAN_PARTNER_GUIDE.md) | NGO / International org | Partner onboarding guide | 2026-05-13 |
| [PRIVACY_AND_LEGAL.md](PRIVACY_AND_LEGAL.md) | Municipal officer / Legal | Data handling and legal basis memo | 2026-05-13 |
| [MAINTENANCE_CHECKLIST.md](MAINTENANCE_CHECKLIST.md) | Operator / Asset manager | Scheduled maintenance procedures | 2026-05-13 |
| [DOCUMENT_LANGUAGE_POLICY.md](DOCUMENT_LANGUAGE_POLICY.md) | Developer / Operator | Repository-wide document language classification and maintenance policy | 2026-05-13 |

---

If `Last Updated` is `-`, check the target document metadata.

- [Offline session observations](SESSION_OBSERVATIONS.md) — bounded replay adapter and live integration limits.
- [Optional SOC overview](SOC_OVERVIEW.md) — read-only layout, evidence binding and limits.

- [Offline operator study](OPERATOR_STUDY.md) — anonymous capture, blinded scoring and participant-level paired comparison.

- [Recorded measurement path](MEASUREMENT_PATH.md) — frozen software pilot, independent capture API and exact evidence joins.
