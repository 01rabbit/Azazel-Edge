# Humanitarian Partner Guide

Last updated: 2026-05-13

This document explains how Azazel-Edge fits humanitarian and NGO field
operations, including deployment boundaries and obligations.

---

## 1. Operational Fit

Azazel-Edge is designed for temporary, resource-constrained operations:
- Approximate 100-person-scale temporary networks
- Typical use in registration sites, field clinics, and relief distribution
- 15-minute setup objective with offline-capable runtime
- Typical baseline power draw around 13W in non-AI-heavy mode

Design boundary:
- Azazel-Edge supplements field operations.
- It does not replace existing NGO or institutional IT systems.

Staffing model:
- Can be operated by volunteers without deep cybersecurity training
  through simplified operator workflows.

License model:
- MIT license, allowing use, modification, and distribution.

---

## 2. Recommended Scenarios

### Refugee registration support
- Gateway for tablet-based workflows
- Suricata-based alerting for suspicious credential activity

### Field hospital network
- Prioritize medical and coordination traffic stability
- Maintain deterministic response boundaries during incidents

### Relief distribution point
- Temporary Wi-Fi with captive consent for accountability
- Lightweight local SOC/NOC posture monitoring

### Emergency coordination hub
- Multi-node fleet visibility via aggregator features
- Node-level deterministic autonomy remains primary

---

## 3. Legal and Data Handling Obligations

- Monitoring disclosure is mandatory in deployment area.
  Use STATUS_CARD and captive consent page.
- Collected by default:
  - IP addresses
  - MAC addresses
  - Suricata alert metadata
- Not collected by default:
  - Packet payload content

Retention baseline:
- 7-day log rotation default
- Extended retention variable is `[planned]`

Equipment return / sanitization:
- Run validation and zeroization workflow before returning devices
  to storage pool or transferring ownership.

Emergency legal rationale reference:
- During declared emergency operations, vital-interest processing
  models may apply based on local jurisdiction.

---

## 4. Contribution and Support Paths

- Source repository:
  `https://github.com/01rabbit/Azazel-Edge`

- Deployment feedback path:
  - Open GitHub Issue with `[field-report]` style title/labeling policy

- Translation contributions:
  - Partial captive portal translations are accepted for initial rollout.

### Contributing translations

To add a new language to the captive portal:
1. Add the language code to `SUPPORTED_LANGS` in `py/azazel_edge/i18n.py`
2. Add a dict with the required `captive.consent.*` keys (minimum set)
3. Run `PYTHONPATH=. pytest tests/test_i18n_multilang_v1.py -v`
4. Submit a PR with the language code and sample render (`/captive?lang=<code>`)

- Commercial support:
  - No commercial support contract is currently provided
  - Community-supported model only

---

## 5. What this guide does not establish

This guide describes how Azazel-Edge can be deployed. It establishes none of
the following, and an operation that needs them should obtain them before
deployment rather than from this document.

- **Not a protection assessment.** Section 2 names refugee registration as a
  scenario, and section 3 records that IP and MAC addresses are collected by
  default. A MAC address is a persistent device identifier that can link a
  person's presence across sites and sessions. The retention baseline and the
  zeroization workflow in section 3 reduce exposure; they are not a substitute
  for the deploying organization's own data protection impact assessment,
  which belongs before this software touches a registration workflow rather
  than after.
- **Not neutrality, and not endorsement.** Nothing here states or implies a
  relationship with any humanitarian organization, or that deploying this
  software is consistent with an organization's own civil-military policy.
  The project is MIT-licensed and cannot restrict who else deploys it;
  whether that matters to an operation is that operation's determination.
- **Not a legal basis.** The basis is selected per deployment under
  [PRIVACY_AND_LEGAL.md](PRIVACY_AND_LEGAL.md) §3, which also records which
  operating contexts cannot be combined.
- **Not a support commitment.** Section 4 already states that no commercial
  support contract is provided.

---

## Supplementary (日本語)

Azazel-Edge は、人道支援現場の一時ネットワーク運用を補助するための
軽量ゲートウェイです。既存IT基盤を置き換えるものではなく、
現場初動の SOC/NOC 支援に特化しています。

運用時は、監視の告知とデータ取扱いの説明を必ず実施してください。
ログは既定で短期保持を前提とし、機材返却前には消去手順を適用します。

本書は配備の方法を説明するもので、保護影響評価・中立性・法的根拠のいずれも
与えるものではありません。難民登録のような業務に用いる場合は、配備の前に
組織側でデータ保護影響評価を実施してください。適用される法的根拠と、
組み合わせることのできない運用文脈は `PRIVACY_AND_LEGAL.md` §3 が持ちます。
