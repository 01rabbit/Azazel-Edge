from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import azazel_edge_web.app as webapp


class DashboardDataContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        now = time.time()

        self._orig = {
            "STATE_PATH": webapp.STATE_PATH,
            "FALLBACK_STATE_PATH": webapp.FALLBACK_STATE_PATH,
            "OPERATOR_PROGRESS_PATH": webapp.OPERATOR_PROGRESS_PATH,
            "AI_ADVISORY_PATH": webapp.AI_ADVISORY_PATH,
            "AI_METRICS_PATH": webapp.AI_METRICS_PATH,
            "AI_EVENT_LOG": webapp.AI_EVENT_LOG,
            "AI_LLM_LOG": webapp.AI_LLM_LOG,
            "RUNBOOK_EVENT_LOG": webapp.RUNBOOK_EVENT_LOG,
            "TRIAGE_AUDIT_LOG": webapp.TRIAGE_AUDIT_LOG,
            "DASHBOARD_TRENDS_PATH": webapp.DASHBOARD_TRENDS_PATH,
            "DASHBOARD_TRENDS_WRITE_INTERVAL_SEC": webapp.DASHBOARD_TRENDS_WRITE_INTERVAL_SEC,
            "_dashboard_trends_last_write_ts": webapp._dashboard_trends_last_write_ts,
            "ALERT_QUEUE_NOW_THRESHOLD": webapp.ALERT_QUEUE_NOW_THRESHOLD,
            "ALERT_QUEUE_WATCH_THRESHOLD": webapp.ALERT_QUEUE_WATCH_THRESHOLD,
            "ALERT_QUEUE_ESCALATE_THRESHOLD": webapp.ALERT_QUEUE_ESCALATE_THRESHOLD,
            "cp_read_snapshot_payload": webapp.cp_read_snapshot_payload,
            "load_token": webapp.load_token,
            "AUTH_FAIL_OPEN": webapp.AUTH_FAIL_OPEN,
            "get_monitoring_state": webapp.get_monitoring_state,
            "get_mode_state": webapp.get_mode_state,
            "_mattermost_ping": webapp._mattermost_ping,
            "_service_active": webapp._service_active,
            "_send_ai_manual_query": webapp._send_ai_manual_query,
            "send_control_command_with_params": webapp.send_control_command_with_params,
            "_mattermost_send_message": webapp._mattermost_send_message,
            "TOPOLITE_SEED_MODE_PATH": webapp.TOPOLITE_SEED_MODE_PATH,
        }

        webapp.STATE_PATH = root / "ui_snapshot.json"
        webapp.FALLBACK_STATE_PATH = root / "ui_snapshot_fallback.json"
        webapp.OPERATOR_PROGRESS_PATH = root / "operator_progress.json"
        webapp.AI_ADVISORY_PATH = root / "ai_advisory.json"
        webapp.AI_METRICS_PATH = root / "ai_metrics.json"
        webapp.AI_EVENT_LOG = root / "ai-events.jsonl"
        webapp.AI_LLM_LOG = root / "ai-llm.jsonl"
        webapp.RUNBOOK_EVENT_LOG = root / "runbook-events.jsonl"
        webapp.TRIAGE_AUDIT_LOG = root / "triage-audit.jsonl"
        webapp.DASHBOARD_TRENDS_PATH = root / "dashboard-trends.jsonl"
        webapp.DASHBOARD_TRENDS_WRITE_INTERVAL_SEC = 0.0
        webapp._dashboard_trends_last_write_ts = 0.0
        webapp.ALERT_QUEUE_NOW_THRESHOLD = 80
        webapp.ALERT_QUEUE_WATCH_THRESHOLD = 50
        webapp.ALERT_QUEUE_ESCALATE_THRESHOLD = 90
        webapp.TOPOLITE_SEED_MODE_PATH = root / "topolite_seed_mode.json"
        webapp.cp_read_snapshot_payload = None
        webapp.load_token = lambda: None
        webapp.AUTH_FAIL_OPEN = True
        webapp.get_monitoring_state = lambda: {
            "suricata": "ON",
            "opencanary": "OFF",
            "ntfy": "ON",
        }
        webapp.get_mode_state = lambda: {
            "ok": True,
            "mode": {
                "current_mode": "shield",
                "last_change": "2026-03-08T18:55:00",
                "requested_by": "webui",
            },
            "source": "TEST",
        }
        webapp._mattermost_ping = lambda: (True, {"status": "OK"})
        webapp._service_active = lambda name: name in {"azazel-edge-ai-agent", "azazel-edge-web"}

        state = {
            "ok": True,
            "snapshot_epoch": now,
            "now_time": "19:00:00",
            "ssid": "ETH:eth1",
            "up_if": "eth1",
            "up_ip": "192.168.40.89",
            "gateway_ip": "192.168.40.1",
            "user_state": "LIMITED",
            "recommendation": "Check DNS mismatch before mode change",
            "suricata_critical": 2,
            "suricata_warning": 1,
            "internal": {"state_name": "PROBE", "suspicion": 66, "decay": 0},
            "connection": {
                "uplink_type": "ethernet",
                "internet_check": "FAIL",
                "captive_portal": "NO",
            },
            "network_health": {
                "status": "SUSPECTED",
                "dns_mismatch": 2,
                "signals": ["dns_mismatch"],
            },
            "noc_capacity": {
                "state": "elevated",
                "mode": "utilization_known",
                "utilization_pct": 78.4,
                "top_sources": [{"src_ip": "192.168.40.12", "bytes": 4096}],
                "signals": ["capacity_elevated"],
            },
            "noc_client_inventory": {
                "current_client_count": 6,
                "new_client_count": 1,
                "unknown_client_count": 1,
                "unauthorized_client_count": 0,
                "inventory_mismatch_count": 1,
                "stale_session_count": 0,
            },
            "noc_client_sessions": [
                {
                    "session_key": "aa:bb:cc:dd:ee:01",
                    "mac": "aa:bb:cc:dd:ee:01",
                    "ip": "172.16.0.20",
                    "hostname": "client-a",
                    "interface_or_segment": "lan-main",
                    "last_seen": "2026-03-11T10:00:00+09:00",
                    "session_state": "authorized_present",
                    "sot_status": "known",
                },
                {
                    "session_key": "aa:bb:cc:dd:ee:02",
                    "mac": "aa:bb:cc:dd:ee:02",
                    "ip": "172.16.0.21",
                    "hostname": "unknown-client",
                    "interface_or_segment": "lan-main",
                    "last_seen": "2026-03-11T10:01:00+09:00",
                    "session_state": "unknown_present",
                    "sot_status": "unknown",
                },
                {
                    "session_key": "aa:bb:cc:dd:ee:03",
                    "mac": "aa:bb:cc:dd:ee:03",
                    "ip": "172.16.0.22",
                    "hostname": "mismatch-client",
                    "interface_or_segment": "lan-main",
                    "last_seen": "2026-03-11T10:02:00+09:00",
                    "session_state": "inventory_mismatch",
                    "sot_status": "known",
                },
            ],
            "noc_service_assurance": {
                "status": "degraded",
                "degraded_targets": ["resolver-tcp"],
            },
            "noc_resolution_assurance": {
                "status": "failed",
                "failed_targets": ["example.com"],
            },
            "noc_blast_radius": {
                "affected_uplinks": ["eth1"],
                "affected_segments": ["lan-main", "wan"],
                "related_service_targets": ["dns", "resolver-tcp"],
                "affected_client_count": 4,
                "critical_client_count": 1,
            },
            "noc_config_drift": {
                "status": "drift",
                "baseline_state": "present",
                "changed_fields": ["uplink_preference.preferred_uplink", "policy_markers.policy_version"],
                "rollback_hint": "review_changed_fields_and_restore_last_known_good",
            },
            "noc_incident_summary": {
                "incident_id": "incident:abc123",
                "probable_cause": "resolution_failure",
                "confidence": 0.88,
                "supporting_symptoms": [
                    "resolution_health:resolution_window_failed:example.com",
                    "service_health:service_window_down:resolver-tcp",
                ],
            },
            "evidence": ["net_health=SUSPECTED signals=dns_mismatch"],
            "llm": {"status": "skipped_non_ambiguous"},
            "mio_auxiliary": {"status": "complete", "authority": "read_only_advisory",
                              "knowledge": {"status": "not_provided", "refs": []},
                              "is_current": True, "advisory": {"hypotheses": []}},
        }
        advisory = {
            "ts": now - 3,
            "risk_score": 66,
            "risk_level": "MEDIUM",
            "state_name": "PROBE",
            "user_state": "LIMITED",
            "attack_type": "dns anomaly",
            "src_ip": "192.168.40.12",
            "dst_ip": "8.8.8.8",
            "suricata_sid": 210001,
            "suricata_severity": 2,
            "recommendation": "Verify uplink and DNS policy",
            "ops_coach": {
                "confidence": 0.74,
                "runbook_id": "rb.noc.dns.failure.check",
                "operator_note": "Confirm gateway and resolver mismatch.",
            },
            "decision_pipeline": {
                "first_pass": {"engine": "tactical_scorer_v1", "role": "first_minute_triage"},
                "second_pass": {"engine": "soc_evaluator_v1", "role": "second_pass_evaluation", "status": "completed", "evidence_count": 2, "flow_support_count": 1},
            },
            "second_pass": {
                "status": "completed",
                "evidence_count": 2,
                "flow_support_count": 1,
                "soc": {
                    "status": "high",
                    "attack_candidates": ["T1071 Application Layer Protocol"],
                    "ti_matches": [{"indicator_type": "ip", "value": "8.8.8.8"}],
                    "sigma_hits": [{"rule_id": "sig-1"}],
                    "yara_hits": [{"rule_id": "yara-1"}],
                    "correlation": {"status": "present", "reasons": ["cluster_detected"]},
                    "security_visibility_state": {"status": "partial", "missing_sources": ["syslog_min"], "stale_sources": []},
                    "suppression_exception_state": {"status": "partial", "suppressed_count": 2, "exception_count": 1},
                    "asset_target_criticality": {"status": "critical_targets_observed", "critical_target_count": 1},
                    "exposure_change_state": {"status": "expanding", "new_external_destinations": ["8.8.8.8"], "new_service_targets": ["8.8.8.8:443"]},
                    "confidence_provenance": {"status": "medium", "adjusted_score": 74, "supports": ["ti_match"], "weakens": ["limited_visibility"]},
                    "behavior_sequence_state": {"status": "multi_stage", "stage_sequence": ["recon", "access", "command"], "chain_hits": ["recon->access->command"]},
                    "triage_priority_state": {
                        "status": "now",
                        "score": 84,
                        "now": [{"id": "inc-1", "kind": "incident", "score": 92}],
                        "watch": [{"id": "ent-1", "kind": "entity", "score": 64}],
                        "backlog": [{"id": "ent-2", "kind": "entity", "score": 35}],
                        "top_priority_ids": ["inc-1", "ent-1"],
                    },
                    "incident_campaign_state": {"status": "active", "incident_count": 2, "active_count": 1},
                    "entity_risk_state": {"entity_count": 3},
                },
            },
        }
        metrics = {
            "queue_depth": 1,
            "queue_capacity": 8,
            "queue_max_seen": 3,
            "deferred_count": 2,
            "llm_requests": 4,
            "llm_completed": 3,
            "llm_failed": 1,
            "llm_fallback_rate": 0.25,
            "llm_latency_ms_last": 420,
            "llm_latency_ms_ema": 380.5,
            "manual_routed_count": 5,
            "policy_mode": "normal",
            "last_error": "",
            "last_update_ts": now,
        }

        webapp.STATE_PATH.write_text(json.dumps(state), encoding="utf-8")
        webapp.AI_ADVISORY_PATH.write_text(json.dumps(advisory), encoding="utf-8")
        webapp.AI_METRICS_PATH.write_text(json.dumps(metrics), encoding="utf-8")
        webapp.AI_EVENT_LOG.write_text(
            json.dumps({"event": {"normalized": {"sid": 210001, "severity": 2, "attack_type": "dns anomaly", "src_ip": "192.168.40.12", "dst_ip": "8.8.8.8"}}, "advisory": advisory}) + "\n",
            encoding="utf-8",
        )
        webapp.AI_LLM_LOG.write_text(
            json.dumps(
                {
                    "ts": now - 1,
                    "kind": "manual_query_routed",
                    "source": "ops-comm",
                    "sender": "M.I.O. Console",
                    "question": "DNS failure",
                    "model": "manual_router",
                    "response": {
                        "status": "routed",
                        "answer": "M.I.O.判断: DNS 経路と gateway の整合を先に確認します。",
                        "runbook_id": "rb.noc.dns.failure.check",
                        "operator_note": "Check gateway and resolver.",
                        "user_message": "通信経路を確認しています。しばらくお待ちください。",
                        "runbook_review": {"final_status": "approved"},
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )
        webapp.RUNBOOK_EVENT_LOG.write_text(
            json.dumps(
                {
                    "ts": now - 2,
                    "actor": "M.I.O. Console",
                    "action": "preview",
                    "runbook_id": "rb.noc.dns.failure.check",
                    "approved": False,
                    "ok": True,
                    "review_status": "approved",
                    "effect": "read_only",
                    "note": "ops-comm",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        webapp.TRIAGE_AUDIT_LOG.write_text(
            json.dumps(
                {
                    "ts": "2026-03-11T10:00:00+09:00",
                    "kind": "triage_runbook_proposed",
                    "trace_id": "triage-1",
                    "source": "triage_engine",
                    "session_id": "triage-1",
                    "intent_id": "dns_resolution",
                    "diagnostic_state": "dns_global_failure",
                    "proposed_runbooks": ["rb.noc.dns.failure.check"],
                }
            )
            + "\n",
            encoding="utf-8",
        )

        self.client = webapp.app.test_client()

    def tearDown(self) -> None:
        webapp.STATE_PATH = self._orig["STATE_PATH"]
        webapp.FALLBACK_STATE_PATH = self._orig["FALLBACK_STATE_PATH"]
        webapp.AI_ADVISORY_PATH = self._orig["AI_ADVISORY_PATH"]
        webapp.AI_METRICS_PATH = self._orig["AI_METRICS_PATH"]
        webapp.AI_EVENT_LOG = self._orig["AI_EVENT_LOG"]
        webapp.AI_LLM_LOG = self._orig["AI_LLM_LOG"]
        webapp.RUNBOOK_EVENT_LOG = self._orig["RUNBOOK_EVENT_LOG"]
        webapp.TRIAGE_AUDIT_LOG = self._orig["TRIAGE_AUDIT_LOG"]
        webapp.DASHBOARD_TRENDS_PATH = self._orig["DASHBOARD_TRENDS_PATH"]
        webapp.DASHBOARD_TRENDS_WRITE_INTERVAL_SEC = self._orig["DASHBOARD_TRENDS_WRITE_INTERVAL_SEC"]
        webapp._dashboard_trends_last_write_ts = self._orig["_dashboard_trends_last_write_ts"]
        webapp.ALERT_QUEUE_NOW_THRESHOLD = self._orig["ALERT_QUEUE_NOW_THRESHOLD"]
        webapp.ALERT_QUEUE_WATCH_THRESHOLD = self._orig["ALERT_QUEUE_WATCH_THRESHOLD"]
        webapp.ALERT_QUEUE_ESCALATE_THRESHOLD = self._orig["ALERT_QUEUE_ESCALATE_THRESHOLD"]
        webapp.cp_read_snapshot_payload = self._orig["cp_read_snapshot_payload"]
        webapp.load_token = self._orig["load_token"]
        webapp.AUTH_FAIL_OPEN = self._orig["AUTH_FAIL_OPEN"]
        webapp.get_monitoring_state = self._orig["get_monitoring_state"]
        webapp.get_mode_state = self._orig["get_mode_state"]
        webapp._mattermost_ping = self._orig["_mattermost_ping"]
        webapp._service_active = self._orig["_service_active"]
        webapp._send_ai_manual_query = self._orig["_send_ai_manual_query"]
        webapp.send_control_command_with_params = self._orig["send_control_command_with_params"]
        webapp.OPERATOR_PROGRESS_PATH = self._orig["OPERATOR_PROGRESS_PATH"]
        webapp._mattermost_send_message = self._orig["_mattermost_send_message"]
        webapp.TOPOLITE_SEED_MODE_PATH = self._orig["TOPOLITE_SEED_MODE_PATH"]
        self.tmp.cleanup()

    def test_dashboard_summary_contract(self) -> None:
        response = self.client.get("/api/dashboard/summary")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["mode"]["current_mode"], "shield")
        self.assertEqual(payload["uplink"]["up_if"], "eth1")
        self.assertEqual(payload["command_strip"]["direct_critical_count"], 2)
        self.assertAlmostEqual(payload["command_strip"]["ai_contribution_rate"], 0.75)
        self.assertAlmostEqual(payload["command_strip"]["ai_fallback_rate"], 0.25)
        self.assertEqual(payload["service_health_summary"]["ai_agent"], "ON")
        self.assertIn("soc_focus", payload)
        self.assertIn("noc_focus", payload)
        self.assertIn("decision_path", payload)
        self.assertEqual(payload["mio_auxiliary"]["knowledge_analysis"]["status"], "unavailable")
        self.assertNotIn("authority", payload["mio_auxiliary"])
        self.assertNotIn("advisory", payload["mio_auxiliary"])
        self.assertEqual(payload["soc_focus"]["attack_type"], "dns anomaly")
        self.assertEqual(payload["noc_focus"]["path_health"]["uplink"], "eth1")
        self.assertEqual(payload["noc_focus"]["capacity"]["state"], "elevated")
        self.assertEqual(payload["noc_focus"]["capacity"]["top_talker"], "192.168.40.12")
        self.assertEqual(payload["noc_focus"]["client_inventory"]["current_client_count"], 6)
        self.assertEqual(payload["noc_focus"]["client_inventory"]["inventory_mismatch_count"], 1)
        self.assertIn("client_identity_view", payload["noc_focus"])

        self.assertEqual(payload["noc_focus"]["client_identity_view"]["default_filter"], "attention_only")
        self.assertEqual(payload["noc_focus"]["client_identity_view"]["attention_count"], 2)
        self.assertEqual(payload["noc_focus"]["client_identity_view"]["normal_count"], 1)
        self.assertEqual(payload["noc_focus"]["client_identity_view"]["segment_counts"]["other"], 3)
        self.assertEqual(payload["noc_focus"]["client_identity_view"]["arp_only_count"], 0)
        self.assertEqual(payload["noc_focus"]["client_identity_view"]["infra_filtered_count"], 0)
        self.assertEqual(payload["noc_focus"]["client_identity_view"]["items"][0]["state"], "mismatch")
        self.assertEqual(payload["noc_focus"]["client_identity_view"]["items"][0]["masked_mac"], "aa:bb:**:**:**:03")
        self.assertEqual(payload["noc_focus"]["client_identity_view"]["items"][0]["interface_family"], "other")
        self.assertEqual(payload["noc_focus"]["client_identity_view"]["items"][0]["session_origin"], "unknown")
        self.assertTrue(payload["noc_focus"]["client_identity_view"]["items"][0]["trusted"])
        self.assertTrue(payload["noc_focus"]["client_identity_view"]["items"][0]["trust_eligible"])
        self.assertFalse(payload["noc_focus"]["client_identity_view"]["items"][1]["trusted"])
        self.assertTrue(payload["noc_focus"]["client_identity_view"]["items"][1]["trust_eligible"])
        self.assertEqual(payload["noc_focus"]["service_assurance"]["status"], "degraded")
        self.assertEqual(payload["noc_focus"]["resolution_health"]["status"], "failed")
        self.assertEqual(payload["noc_focus"]["blast_radius"]["affected_client_count"], 4)
        self.assertEqual(payload["noc_focus"]["blast_radius"]["related_service_targets"], ["dns", "resolver-tcp"])
        self.assertEqual(payload["noc_focus"]["config_drift"]["status"], "drift")
        self.assertEqual(payload["noc_focus"]["config_drift"]["rollback_hint"], "review_changed_fields_and_restore_last_known_good")
        self.assertEqual(payload["noc_focus"]["incident_summary"]["incident_id"], "incident:abc123")
        self.assertEqual(payload["noc_focus"]["incident_summary"]["probable_cause"], "resolution_failure")
        self.assertEqual(payload["decision_path"]["first_pass_engine"], "tactical_scorer_v1")
        self.assertEqual(payload["decision_path"]["second_pass_status"], "completed")
        self.assertIn("normal_assurance", payload)
        self.assertFalse(payload["normal_assurance"]["all_ok"])
        self.assertIn("no_direct_critical", payload["normal_assurance"]["failed_gates"])
        self.assertEqual(payload["soc_focus"]["visibility"]["status"], "partial")
        self.assertEqual(payload["soc_focus"]["suppression"]["suppressed_count"], 2)
        self.assertEqual(payload["soc_focus"]["triage_priority"]["status"], "now")
        self.assertEqual(payload["soc_focus"]["triage_priority"]["top_priority_ids"], ["inc-1", "ent-1"])
        self.assertEqual(payload["soc_focus"]["incident_campaign"]["incident_count"], 2)
        self.assertEqual(payload["soc_focus"]["entity_risk"]["entity_count"], 3)

    def test_dashboard_api_sanitizes_unbound_mio_auxiliary_before_serialization(self) -> None:
        state = json.loads(webapp.STATE_PATH.read_text(encoding="utf-8"))
        state["mio_auxiliary"] = {
            "status": "complete", "is_current": True, "generation": "secret-generation",
            "trace_id": "secret-trace", "max_age_seconds": 10,
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "edge_event": {"action": "notify", "mode": "dry_run", "result": "planned_not_applied",
                "trace_id": "secret-trace"},
            "source_context": {"event_key": "secret-event", "fields": {"attack_type": "secret-claim"}},
            "advisory": {"trace_id": "secret-mio-trace", "frame_id": "secret-frame",
                "handoff": {"summary": "secret-handoff"}},
            "handoff_binding": {"status": "matched", "valid": False,
                "generation": "secret-generation", "event_key": "secret-event", "edge_trace_id": "secret-trace",
                "edge_action": "notify", "edge_mode": "dry_run", "edge_result": "planned_not_applied",
                "mio_trace_id": "secret-mio-trace", "frame_id": "secret-frame"},
            "knowledge_analysis": {"schema_version": "azazel.mio_knowledge_analysis.v1",
                "authority": "read_only_advisory", "usage_status": "not_applicable",
                "status": "projected", "is_current": True, "generation": "secret-generation",
                "frame_generation": "secret-generation", "source_trace_id": "secret-trace",
                "trace_id": "secret-mio-trace", "frame_id": "secret-frame", "event_key": "secret-event",
                "source_freshness_verification": "reported_unverified_at_lookup",
                "projection": {"claim_status": "reported_unverified", "trust": "unverified_advisory_only",
                    "source_freshness": {"oldest_feed_days": 2, "attack_version": "18.1"},
                    "source_groups": ["secret-source"], "attack_techniques": ["T1059"]}},
            "model_analysis": {"summary": "secret-model"}}
        webapp.STATE_PATH.write_text(json.dumps(state), encoding="utf-8")
        response = self.client.get("/api/dashboard/summary")
        self.assertEqual(response.status_code, 200)
        mio = response.get_json()["mio_auxiliary"]
        self.assertEqual(mio["edge_event"], {"action": "notify", "mode": "dry_run", "result": "planned_not_applied"})
        self.assertEqual(mio["knowledge_analysis"], {"status": "projected", "is_current": False,
            "source_freshness": {"status": "unavailable", "oldest_feed_days": None, "attack_version": None}})
        self.assertNotIn("handoff_binding", mio)
        self.assertNotIn("source_context", mio)
        self.assertNotIn("advisory", mio)
        self.assertNotIn("model_analysis", mio)
        serialized = json.dumps(mio)
        for secret in ("secret-generation", "secret-trace", "secret-event",
            "secret-mio-trace", "secret-frame", "secret-claim", "secret-handoff", "secret-source", "secret-model"):
            self.assertNotIn(secret, serialized)

        # Expired last-report metadata is also filtered from the raw state and bundle
        # endpoints, which persist/return the operator snapshot without using summary().
        state = json.loads(webapp.STATE_PATH.read_text(encoding="utf-8"))
        receipt = state["mio_auxiliary"]["knowledge_analysis"]
        receipt.update(is_current=False, report_state="last_report", report_age_seconds=10,
            max_age_seconds=10, report_expires_at_ms=int(time.time() * 1000) - 1)
        webapp.STATE_PATH.write_text(json.dumps(state), encoding="utf-8")
        state_response = self.client.get("/api/state")
        self.assertEqual(state_response.status_code, 200)
        raw_state_mio = state_response.get_json()["mio_auxiliary"]
        self.assertNotIn("attack_techniques", raw_state_mio.get("knowledge_analysis", {}))
        self.assertNotIn("source_groups", raw_state_mio.get("knowledge_analysis", {}))
        bundle_response = self.client.get("/api/dashboard/bundle?session_id=ops-test&trends_limit=10")
        self.assertEqual(bundle_response.status_code, 200)
        bundled_mio = bundle_response.get_json()["state"]["mio_auxiliary"]
        self.assertNotIn("attack_techniques", bundled_mio.get("knowledge_analysis", {}))
        self.assertNotIn("source_groups", bundled_mio.get("knowledge_analysis", {}))

    def test_api_state_stream_sanitizes_expired_mio_report(self) -> None:
        snapshot = {"ok": True, "user_state": "CHECKING", "mio_auxiliary": {
            "status": "complete", "is_current": False, "max_age_seconds": 0,
            "edge_event": {"action": "notify", "mode": "dry_run", "result": "planned_not_applied"},
            "knowledge_analysis": {"status": "projected", "is_current": False,
                "report_state": "last_report", "claim_status": "reported_unverified",
                "trust": "unverified_advisory_only", "report_age_seconds": 10,
                "max_age_seconds": 10, "report_expires_at_ms": int(time.time() * 1000) - 1,
                "attack_techniques": ["T1059"], "source_groups": ["abusech"]}}}
        original_watch = webapp.cp_watch_snapshots
        def fake_watch(*, interval_sec=1.0, errors=None):
            yield snapshot
        webapp.cp_watch_snapshots = fake_watch
        try:
            response = self.client.get("/api/state/stream")
            body = response.get_data(as_text=True)
        finally:
            webapp.cp_watch_snapshots = original_watch
        self.assertEqual(response.status_code, 200)
        self.assertIn("event: state", body, body)
        state_event = json.loads(body.split("event: state\ndata: ", 1)[1].split("\n\n", 1)[0])
        knowledge = state_event["mio_auxiliary"]["knowledge_analysis"]
        self.assertNotIn("attack_techniques", knowledge)
        self.assertNotIn("source_groups", knowledge)


    def test_api_state_uses_current_now_time_instead_of_snapshot_time(self) -> None:
        original_strftime = webapp.time.strftime
        try:
            webapp.time.strftime = lambda fmt, *args: "23:59:58" if fmt == "%H:%M:%S" else original_strftime(fmt, *args)
            response = self.client.get("/api/state")
        finally:
            webapp.time.strftime = original_strftime
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["now_time"], "23:59:58")

    def test_api_state_cold_start_returns_checking_not_error(self) -> None:
        # Cold start: no snapshot on disk and no control-plane reader.
        webapp.cp_read_snapshot_payload = None
        webapp.STATE_PATH.unlink(missing_ok=True)
        webapp.FALLBACK_STATE_PATH.unlink(missing_ok=True)

        response = self.client.get("/api/state")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        # Must NOT be a hard error (that would trip the frontend error toast).
        self.assertTrue(payload["ok"])
        self.assertTrue(payload.get("bootstrap"))
        self.assertEqual(payload["user_state"], "CHECKING")
        self.assertEqual(payload["source"], "NONE")

        # The other required fetch (dashboard summary) must also stay ok on cold start.
        summary = self.client.get("/api/dashboard/summary")
        self.assertEqual(summary.status_code, 200)
        self.assertIsNot(summary.get_json().get("ok"), False)

    def test_read_state_read_failure_degrades_to_checking(self) -> None:
        # A genuine read failure should degrade to CHECKING rather than raise/error.
        webapp.cp_read_snapshot_payload = None
        webapp.STATE_PATH.write_text("{ not valid json", encoding="utf-8")
        webapp.FALLBACK_STATE_PATH.unlink(missing_ok=True)

        state = webapp.read_state()
        self.assertTrue(state["ok"])
        self.assertTrue(state.get("bootstrap"))
        self.assertEqual(state["user_state"], "CHECKING")
        self.assertEqual(state["source"], "ERROR")

    def test_stale_advisory_does_not_pin_threat_critical(self) -> None:
        # A live-but-idle snapshot whose advisory the daemon flagged as expired
        # must not keep the threat glance at CRITICAL from the old second-pass SOC.
        now = time.time()
        state = {
            "ok": True,
            "snapshot_epoch": now,
            "now_time": "12:00:00",
            "user_state": "CHECKING",
            "internal": {"state_name": "PROBE", "suspicion": 0, "decay": 0},
            "suricata_critical": 0,
            "suricata_warning": 0,
            "attack": {"stale_advisory_expired": True},
            "connection": {"internet_check": "UNKNOWN"},
            "network_health": {"status": "SUSPECTED", "signals": []},
        }
        advisory = {
            "ts": now - 90000,  # ~25h old
            "attack_type": "SSH Brute Force",
            "second_pass": {"status": "complete", "soc": {"status": "critical"}},
        }
        webapp.cp_read_snapshot_payload = None
        webapp.STATE_PATH.write_text(json.dumps(state), encoding="utf-8")
        webapp.AI_ADVISORY_PATH.write_text(json.dumps(advisory), encoding="utf-8")

        response = self.client.get("/api/dashboard/summary")
        self.assertEqual(response.status_code, 200)
        soc_focus = response.get_json()["soc_focus"]
        self.assertEqual(soc_focus["threat_level"], "quiet")
        # The expired advisory's attack label must not leak through either.
        self.assertNotIn("SSH Brute Force", str(soc_focus.get("attack_type", "")))

    def test_dev_healthy_baseline_reports_services_on(self) -> None:
        import os

        prev = os.environ.get("AZAZEL_DEV_HEALTHY_BASELINE")
        try:
            os.environ["AZAZEL_DEV_HEALTHY_BASELINE"] = "1"
            # setUp monkeypatches these; exercise the real implementations.
            real_service_active = self._orig["_service_active"]
            real_monitoring = self._orig["get_monitoring_state"]
            self.assertTrue(webapp._dev_healthy_baseline())
            self.assertTrue(real_service_active("azazel-edge-web"))
            monitoring = real_monitoring()
            self.assertEqual(monitoring["suricata"], "ON")
            self.assertEqual(monitoring["opencanary"], "ON")
            self.assertEqual(monitoring["ntfy"], "ON")
        finally:
            if prev is None:
                os.environ.pop("AZAZEL_DEV_HEALTHY_BASELINE", None)
            else:
                os.environ["AZAZEL_DEV_HEALTHY_BASELINE"] = prev

    def test_dev_healthy_baseline_off_by_default(self) -> None:
        import os

        prev = os.environ.get("AZAZEL_DEV_HEALTHY_BASELINE")
        try:
            os.environ.pop("AZAZEL_DEV_HEALTHY_BASELINE", None)
            self.assertFalse(webapp._dev_healthy_baseline())
        finally:
            if prev is not None:
                os.environ["AZAZEL_DEV_HEALTHY_BASELINE"] = prev

    def test_dashboard_summary_normal_assurance_stale_snapshot_cannot_be_normal(self) -> None:
        state = json.loads(webapp.STATE_PATH.read_text(encoding="utf-8"))
        metrics = json.loads(webapp.AI_METRICS_PATH.read_text(encoding="utf-8"))
        now = time.time()
        state["snapshot_epoch"] = now - (webapp.DASHBOARD_SNAPSHOT_STALE_SEC + 5)
        state["suricata_critical"] = 0
        state["suricata_warning"] = 0
        state["user_state"] = "SAFE"
        state["internal"] = {"state_name": "SAFE", "suspicion": 0, "decay": 0}
        state["network_health"] = {"status": "HEALTHY", "dns_mismatch": 0, "signals": []}
        metrics["deferred_count"] = 0
        metrics["queue_depth"] = 0
        metrics["queue_capacity"] = 8
        metrics["last_update_ts"] = now
        webapp.STATE_PATH.write_text(json.dumps(state), encoding="utf-8")
        webapp.AI_METRICS_PATH.write_text(json.dumps(metrics), encoding="utf-8")

        response = self.client.get("/api/dashboard/summary")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        assurance = payload["normal_assurance"]
        self.assertFalse(assurance["all_ok"])
        self.assertNotEqual(assurance["status"], "normal")
        self.assertIn("snapshot_fresh", assurance["failed_gates"])

    def test_dashboard_summary_normal_assurance_missing_ai_metrics_cannot_be_normal(self) -> None:
        state = json.loads(webapp.STATE_PATH.read_text(encoding="utf-8"))
        metrics = json.loads(webapp.AI_METRICS_PATH.read_text(encoding="utf-8"))
        now = time.time()
        state["snapshot_epoch"] = now
        state["suricata_critical"] = 0
        state["suricata_warning"] = 0
        state["user_state"] = "SAFE"
        state["internal"] = {"state_name": "SAFE", "suspicion": 0, "decay": 0}
        state["network_health"] = {"status": "HEALTHY", "dns_mismatch": 0, "signals": []}
        metrics["deferred_count"] = 0
        metrics["queue_depth"] = 0
        metrics["queue_capacity"] = 8
        metrics.pop("last_update_ts", None)
        webapp.STATE_PATH.write_text(json.dumps(state), encoding="utf-8")
        webapp.AI_METRICS_PATH.write_text(json.dumps(metrics), encoding="utf-8")

        response = self.client.get("/api/dashboard/summary")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        assurance = payload["normal_assurance"]
        self.assertFalse(assurance["all_ok"])
        self.assertNotEqual(assurance["status"], "normal")
        self.assertIn("ai_metrics_fresh", assurance["failed_gates"])

    def test_dashboard_actions_contract(self) -> None:
        response = self.client.get("/api/dashboard/actions")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["suggested_runbook"]["id"], "rb.noc.dns.failure.check")
        self.assertIn("通信経路を確認しています", payload["current_user_guidance"])
        self.assertTrue(payload["current_operator_actions"])
        self.assertTrue(payload["why_now"])
        self.assertTrue(payload["do_next"])
        self.assertTrue(payload["do_not_do"])
        self.assertTrue(payload["escalate_if"])
        self.assertIn("signals", " ".join(payload["why_now"]).lower())
        self.assertEqual(payload["mio"]["question"], "DNS failure")
        self.assertEqual(payload["mio"]["runbook"]["id"], "rb.noc.dns.failure.check")
        self.assertTrue(payload["mio"]["rationale"])
        self.assertEqual(payload["mio"]["handoff"]["ops_comm"], "/ops-comm")
        self.assertTrue(payload["rejected_stronger_actions"])
        self.assertEqual(payload["noc_runbook_support"]["runbook_candidate_id"], "rb.noc.dns.failure.check")
        self.assertTrue(payload["noc_runbook_support"]["operator_checks"])
        self.assertEqual(payload["decision_path"]["first_pass_role"], "first_minute_triage")
        self.assertEqual(payload["decision_path"]["second_pass_flow_support_count"], 1)
        self.assertEqual(payload["soc_priority"]["status"], "now")
        self.assertEqual(len(payload["soc_priority"]["now"]), 1)
        self.assertEqual(payload["soc_priority"]["top_priority_ids"], ["inc-1", "ent-1"])
        self.assertIn("primary_anomaly_card", payload)
        self.assertEqual(payload["primary_anomaly_card"]["status"], "anomaly")
        self.assertEqual(payload["primary_anomaly_card"]["severity"], "critical")
        self.assertTrue(payload["primary_anomaly_card"]["do_now"])
        self.assertTrue(payload["primary_anomaly_card"]["dont_do"])
        self.assertIn("decision_trust_capsule", payload)
        self.assertTrue(payload["decision_trust_capsule"]["beginner_summary"])
        self.assertTrue(payload["decision_trust_capsule"]["confidence_source"])
        self.assertIn("why_this", payload["decision_trust_capsule"])
        self.assertIn("unknowns", payload["decision_trust_capsule"])
        self.assertEqual(payload["decision_trust_capsule"]["evidence_count"], 2)
        self.assertIn("mio_message_profile", payload)
        self.assertEqual(payload["mio_message_profile"]["surface"], "dashboard")
        self.assertIn("mio_surface_messages", payload)
        self.assertIn("dashboard", payload["mio_surface_messages"])
        self.assertIn("ops-comm", payload["mio_surface_messages"])
        self.assertIn("mattermost", payload["mio_surface_messages"])
        self.assertIn("message_profile", payload["mio"])
        self.assertIn("surface_messages", payload["mio"])
        self.assertIn("dashboard", payload["mio"]["surface_messages"])

    def test_dashboard_actions_primary_anomaly_card_returns_none_when_no_anomaly(self) -> None:
        state = json.loads(webapp.STATE_PATH.read_text(encoding="utf-8"))
        advisory = json.loads(webapp.AI_ADVISORY_PATH.read_text(encoding="utf-8"))
        state["suricata_critical"] = 0
        state["suricata_warning"] = 0
        state["user_state"] = "SAFE"
        state["internal"] = {"state_name": "SAFE", "suspicion": 0, "decay": 0}
        state["network_health"] = {"status": "HEALTHY", "dns_mismatch": 0, "signals": []}
        state["connection"]["internet_check"] = "OK"
        state["noc_blast_radius"] = {
            "affected_uplinks": [],
            "affected_segments": [],
            "related_service_targets": [],
            "affected_client_count": 0,
            "critical_client_count": 0,
        }
        advisory["second_pass"]["soc"]["status"] = "quiet"
        webapp.STATE_PATH.write_text(json.dumps(state), encoding="utf-8")
        webapp.AI_ADVISORY_PATH.write_text(json.dumps(advisory), encoding="utf-8")

        response = self.client.get("/api/dashboard/actions")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["primary_anomaly_card"]["status"], "none")
        self.assertEqual(payload["primary_anomaly_card"]["severity"], "none")

    def test_dashboard_actions_falls_back_to_deterministic_noc_runbook_without_ai_context(self) -> None:
        webapp.AI_LLM_LOG.write_text("", encoding="utf-8")
        advisory = json.loads(webapp.AI_ADVISORY_PATH.read_text(encoding="utf-8"))
        advisory["ops_coach"]["runbook_id"] = ""
        webapp.AI_ADVISORY_PATH.write_text(json.dumps(advisory), encoding="utf-8")
        response = self.client.get("/api/dashboard/actions")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["suggested_runbook"]["id"], "rb.noc.dns.failure.check")
        self.assertIn("resolver", payload["noc_runbook_support"]["why_this_runbook"].lower())
        self.assertTrue(payload["current_operator_actions"])

    def test_dashboard_actions_trust_capsule_marks_unknowns_when_inputs_are_stale(self) -> None:
        state = json.loads(webapp.STATE_PATH.read_text(encoding="utf-8"))
        metrics = json.loads(webapp.AI_METRICS_PATH.read_text(encoding="utf-8"))
        state["snapshot_epoch"] = time.time() - (webapp.DASHBOARD_SNAPSHOT_STALE_SEC + 10)
        advisory = json.loads(webapp.AI_ADVISORY_PATH.read_text(encoding="utf-8"))
        advisory["second_pass"]["status"] = "pending"
        webapp.STATE_PATH.write_text(json.dumps(state), encoding="utf-8")
        metrics["last_update_ts"] = time.time() - (webapp.DASHBOARD_AI_STALE_SEC + 10)
        webapp.AI_METRICS_PATH.write_text(json.dumps(metrics), encoding="utf-8")
        webapp.AI_ADVISORY_PATH.write_text(json.dumps(advisory), encoding="utf-8")

        response = self.client.get("/api/dashboard/actions")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        capsule = payload["decision_trust_capsule"]
        self.assertGreaterEqual(len(capsule["unknowns"]), 2)
        self.assertEqual(capsule["tone"], "caution")

    def test_operator_progress_state_persists_and_restores(self) -> None:
        session_id = "ops-session-1"
        response = self.client.post(
            "/api/operator-progress",
            json={
                "session_id": session_id,
                "item_id": "baseline",
                "done": True,
                "blocked_reason": "waiting for user confirmation",
                "blocked_prompt": "Ask whether only one device is affected.",
            },
        )
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        progress = payload["operator_progress_state"]
        self.assertEqual(progress["session_id"], session_id)
        self.assertTrue(next(item for item in progress["items"] if item["id"] == "baseline")["done"])
        self.assertEqual(progress["blocked_reason"], "waiting for user confirmation")
        self.assertEqual(progress["blocked_prompt"], "Ask whether only one device is affected.")

        response = self.client.get(f"/api/operator-progress?session_id={session_id}")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        progress = payload["operator_progress_state"]
        self.assertEqual(progress["blocked_reason"], "waiting for user confirmation")
        self.assertTrue(next(item for item in progress["items"] if item["id"] == "baseline")["done"])

    def test_dashboard_handoff_contract_contains_minimum_fields(self) -> None:
        response = self.client.get("/api/dashboard/handoff?session_id=ops-session-2")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertTrue(payload["ok"])
        pack = payload["handoff_brief_pack"]
        self.assertIn("current_posture", pack)
        self.assertIn("primary_anomaly", pack)
        self.assertIn("affected_clients", pack)
        self.assertIn("do_now", pack)
        self.assertIn("stale_flags", pack)
        self.assertTrue(pack["brief_text"])
        self.assertIn("/ops-comm?", pack["ops_comm_url"])

    def test_dashboard_handoff_send_posts_to_mattermost(self) -> None:
        captured = {}

        def _fake_send_message(text: str, sender: str = "Azazel-Edge WebUI") -> dict:
            captured["text"] = text
            captured["sender"] = sender
            return {"ok": True, "mode": "webhook"}

        webapp._mattermost_send_message = _fake_send_message
        response = self.client.post("/api/dashboard/handoff", json={"session_id": "ops-session-3", "target": "mattermost"})
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertTrue(payload["ok"])
        self.assertIn("[Handoff Brief]", captured["text"])
        self.assertEqual(captured["sender"], "Azazel-Edge Handoff")

    def test_api_clients_trust_proxies_to_control_daemon(self) -> None:
        captured = {}

        def _fake_send(action: str, params: dict) -> dict:
            captured["action"] = action
            captured["params"] = params
            return {"ok": True, "trusted": True, "device": {"id": "unknown-client"}}

        webapp.send_control_command_with_params = _fake_send

        response = self.client.post(
            "/api/clients/trust",
            json={
                "trusted": True,
                "session_key": "aa:bb:cc:dd:ee:02",
                "ip": "172.16.0.21",
                "mac": "aa:bb:cc:dd:ee:02",
                "hostname": "unknown-client",
                "display_name": "unknown-client",
                "interface_or_segment": "lan-main",
                "expected_interface_or_segment": "eth0",
                "note": "known kiosk",
                "allowed_networks": "lan-main,guest-lan",
                "ignored": False,
            },
        )

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertTrue(payload["ok"])
        self.assertEqual(captured["action"], "sot_trust_client")
        self.assertTrue(captured["params"]["trusted"])
        self.assertEqual(captured["params"]["session_key"], "aa:bb:cc:dd:ee:02")
        self.assertEqual(captured["params"]["ip"], "172.16.0.21")
        self.assertEqual(captured["params"]["mac"], "aa:bb:cc:dd:ee:02")
        self.assertEqual(captured["params"]["expected_interface_or_segment"], "eth0")
        self.assertEqual(captured["params"]["note"], "known kiosk")
        self.assertEqual(captured["params"]["allowed_networks"], "lan-main,guest-lan")
        self.assertFalse(captured["params"]["ignored"])

    def test_api_clients_trust_requires_identifier(self) -> None:
        response = self.client.post("/api/clients/trust", json={"trusted": True})
        self.assertEqual(response.status_code, 400)
        payload = response.get_json()
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"], "session_key_or_ip_or_mac_required")

    def test_dashboard_summary_filters_gateway_from_client_identity_view(self) -> None:
        state = json.loads(webapp.STATE_PATH.read_text(encoding="utf-8"))
        sessions = list(state.get("noc_client_sessions") or [])
        sessions.append(
            {
                "session_key": "18:34:af:cb:4f:d1",
                "mac": "18:34:af:cb:4f:d1",
                "ip": "192.168.40.1",
                "hostname": "",
                "interface_or_segment": "eth1",
                "interface_family": "eth",
                "session_origin": "arp_only",
                "sources_present": ["arp"],
                "last_seen": "2026-03-11T10:03:00+09:00",
                "session_state": "unknown_present",
                "sot_status": "unknown",
            }
        )
        state["noc_client_sessions"] = sessions
        state["noc_client_inventory"]["current_client_count"] = 7
        state["noc_client_inventory"]["unknown_client_count"] = 2
        webapp.STATE_PATH.write_text(json.dumps(state), encoding="utf-8")

        response = self.client.get("/api/dashboard/summary")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        view = payload["noc_focus"]["client_identity_view"]
        ips = [item["ip"] for item in view["items"]]
        self.assertNotIn("192.168.40.1", ips)
        self.assertEqual(view["infra_filtered_count"], 1)

    def test_dashboard_summary_counts_wlan_client_in_client_identity_view(self) -> None:
        state = json.loads(webapp.STATE_PATH.read_text(encoding="utf-8"))
        sessions = list(state.get("noc_client_sessions") or [])
        sessions.append(
            {
                "session_key": "aa:bb:cc:dd:ee:44",
                "mac": "aa:bb:cc:dd:ee:44",
                "ip": "172.16.0.44",
                "hostname": "client-wlan",
                "interface_or_segment": "wlan0",
                "interface_family": "wlan",
                "session_origin": "dhcp_arp",
                "sources_present": ["dhcp", "arp"],
                "last_seen": "2026-03-11T10:04:00+09:00",
                "session_state": "authorized_present",
                "sot_status": "known",
            }
        )
        state["noc_client_sessions"] = sessions
        webapp.STATE_PATH.write_text(json.dumps(state), encoding="utf-8")

        response = self.client.get("/api/dashboard/summary")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        view = payload["noc_focus"]["client_identity_view"]
        self.assertEqual(view["segment_counts"]["wlan"], 1)
        wlan_rows = [item for item in view["items"] if item["ip"] == "172.16.0.44"]
        self.assertEqual(len(wlan_rows), 1)
        self.assertEqual(wlan_rows[0]["interface_family"], "wlan")

    def test_dashboard_summary_counts_expected_link_mismatch(self) -> None:
        state = json.loads(webapp.STATE_PATH.read_text(encoding="utf-8"))
        sessions = list(state.get("noc_client_sessions") or [])
        sessions.append(
            {
                "session_key": "aa:bb:cc:dd:ee:55",
                "mac": "aa:bb:cc:dd:ee:55",
                "ip": "172.16.0.55",
                "hostname": "client-drift",
                "interface_or_segment": "wlan0",
                "interface_family": "wlan",
                "session_origin": "dhcp_arp",
                "sources_present": ["dhcp", "arp"],
                "last_seen": "2026-03-11T10:04:00+09:00",
                "session_state": "inventory_mismatch",
                "sot_status": "known",
                "expected_interface_or_segment": "eth0",
                "expected_link_mismatch": True,
            }
        )
        state["noc_client_sessions"] = sessions
        webapp.STATE_PATH.write_text(json.dumps(state), encoding="utf-8")

        response = self.client.get("/api/dashboard/summary")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        view = payload["noc_focus"]["client_identity_view"]
        self.assertEqual(view["expected_link_mismatch_count"], 1)
        drift_rows = [item for item in view["items"] if item["ip"] == "172.16.0.55"]
        self.assertEqual(len(drift_rows), 1)
        self.assertTrue(drift_rows[0]["expected_link_mismatch"])

    def test_dashboard_summary_exposes_remote_peers_separately(self) -> None:
        state = json.loads(webapp.STATE_PATH.read_text(encoding="utf-8"))
        state["noc_capacity"]["top_sources"] = [
            {"src_ip": "8.8.8.8", "bytes": 4096, "packets": 40, "flows": 3},
            {"src_ip": "172.16.0.44", "bytes": 2048, "packets": 20, "flows": 2},
            {"src_ip": "1.1.1.1", "bytes": 1024, "packets": 10, "flows": 1},
        ]
        webapp.STATE_PATH.write_text(json.dumps(state), encoding="utf-8")

        response = self.client.get("/api/dashboard/summary")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        remote = payload["noc_focus"]["remote_peers"]
        self.assertEqual(remote["count"], 2)
        labels = [item["label"] for item in remote["items"]]
        self.assertEqual(labels, ["8.8.8.8", "1.1.1.1"])

    def test_dashboard_summary_exposes_managed_client_talkers(self) -> None:
        # Edge#344: managed clients are split out of the same top sources the
        # remote-peer view drops them from, using the existing managed scope.
        state = json.loads(webapp.STATE_PATH.read_text(encoding="utf-8"))
        state["noc_capacity"]["top_sources"] = [
            {"src_ip": "8.8.8.8", "bytes": 9000, "packets": 90, "flows": 9},
            {"src_ip": "172.16.0.44", "bytes": 4096, "packets": 40, "flows": 3},
            {"src_ip": "192.168.40.1", "bytes": 3000, "packets": 30, "flows": 3},
            {"src_ip": "172.16.0.45", "bytes": 2048, "packets": 20, "flows": 2},
            {"src_ip": "172.16.0.46", "bytes": 1024, "packets": 10, "flows": 1},
            {"src_ip": "172.16.0.47", "bytes": 512, "packets": 5, "flows": 1},
            {"src_ip": "1.1.1.1", "bytes": 256, "packets": 2, "flows": 1},
        ]
        webapp.STATE_PATH.write_text(json.dumps(state), encoding="utf-8")

        with patch.dict(os.environ, {"AZAZEL_MANAGED_CLIENT_CIDRS": "172.16.0.0/24"}):
            response = self.client.get("/api/dashboard/summary")
        self.assertEqual(response.status_code, 200)
        noc = response.get_json()["noc_focus"]
        managed = noc["managed_client_talkers"]
        self.assertEqual(managed["count"], 4)
        self.assertEqual(
            [item["label"] for item in managed["items"]],
            ["172.16.0.44", "172.16.0.45", "172.16.0.46", "172.16.0.47"],
        )
        self.assertEqual(managed["items"][0]["bytes"], 4096)
        self.assertEqual(managed["items"][0]["flows"], 3)
        # The gateway is neither a managed talker nor a remote peer.
        remote_labels = [item["label"] for item in noc["remote_peers"]["items"]]
        self.assertEqual(remote_labels, ["8.8.8.8", "1.1.1.1"])
        self.assertNotIn("192.168.40.1", remote_labels)

    def test_managed_client_talkers_follow_the_scan_window_and_item_cap(self) -> None:
        rows = [{"src_ip": f"172.16.0.{i}", "bytes": 1000 - i} for i in range(10, 25)]
        with patch.dict(os.environ, {"AZAZEL_MANAGED_CLIENT_CIDRS": "172.16.0.0/24"}):
            view = webapp._managed_client_talker_view_payload({"noc_capacity": {"top_sources": rows}})
            empty = webapp._managed_client_talker_view_payload({})
        self.assertEqual(view["count"], 12)
        self.assertEqual(len(view["items"]), 8)
        self.assertEqual(view["items"][0]["id"], "172.16.0.10")
        self.assertEqual(empty, {"count": 0, "items": []})

    def test_dashboard_evidence_contract(self) -> None:
        response = self.client.get("/api/dashboard/evidence")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["recent_alerts"][0]["sid"], 210001)
        self.assertIn("alert_queues", payload)
        self.assertIn("now", payload["alert_queues"])
        self.assertIn("watch", payload["alert_queues"])
        self.assertIn("backlog", payload["alert_queues"])
        self.assertIn("escalation_candidates", payload["alert_queues"])
        self.assertIn("alert_aggregation", payload)
        self.assertIn("groups", payload["alert_aggregation"])
        self.assertIn("escalation_queue", payload["alert_aggregation"])
        self.assertEqual(payload["alert_queues"]["thresholds"]["now"], 80)
        self.assertEqual(payload["alert_queues"]["thresholds"]["watch"], 50)
        self.assertEqual(payload["alert_queues"]["thresholds"]["escalate"], 90)
        self.assertEqual(payload["recent_ai_activity"][0]["runbook_id"], "rb.noc.dns.failure.check")
        self.assertEqual(payload["recent_runbook_events"][0]["action"], "preview")
        self.assertEqual(payload["recent_mode_changes"][0]["current_mode"], "shield")

    def test_dashboard_evidence_alert_queue_thresholds_are_tunable(self) -> None:
        webapp.ALERT_QUEUE_NOW_THRESHOLD = 60
        webapp.ALERT_QUEUE_WATCH_THRESHOLD = 40
        webapp.ALERT_QUEUE_ESCALATE_THRESHOLD = 70
        response = self.client.get("/api/dashboard/evidence")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        queues = payload["alert_queues"]
        self.assertEqual(queues["thresholds"]["now"], 60)
        self.assertEqual(queues["thresholds"]["watch"], 40)
        self.assertEqual(queues["thresholds"]["escalate"], 70)
        self.assertEqual(queues["now"]["count"], 1)

    def test_topolite_seed_mode_toggle_and_summary_reflection(self) -> None:
        get_before = self.client.get("/api/topolite/seed-mode")
        self.assertEqual(get_before.status_code, 200)
        before_payload = get_before.get_json()
        self.assertEqual(before_payload["topolite_seed_mode"]["mode"], "live")

        update = self.client.post(
            "/api/topolite/seed-mode",
            json={"mode": "synthetic", "seed_id": "seed-alpha", "updated_by": "test"},
        )
        self.assertEqual(update.status_code, 200)
        update_payload = update.get_json()
        self.assertEqual(update_payload["topolite_seed_mode"]["mode"], "synthetic")
        self.assertEqual(update_payload["topolite_seed_mode"]["seed_id"], "seed-alpha")
        self.assertIn("story", update_payload["topolite_seed_mode"])

        summary = self.client.get("/api/dashboard/summary")
        self.assertEqual(summary.status_code, 200)
        summary_payload = summary.get_json()
        self.assertEqual(summary_payload["topolite"]["mode"], "synthetic")
        self.assertEqual(summary_payload["topolite"]["data_source"], "synthetic")
        self.assertTrue(summary_payload["topolite"]["watermark"])

    def test_synthetic_mode_keeps_live_audit_sources_unchanged(self) -> None:
        self.client.post(
            "/api/topolite/seed-mode",
            json={"mode": "synthetic", "seed_id": "seed-bravo", "updated_by": "test"},
        )
        evidence = self.client.get("/api/dashboard/evidence")
        self.assertEqual(evidence.status_code, 200)
        payload = evidence.get_json()
        self.assertEqual(payload["data_source"], "synthetic")
        self.assertTrue(payload["watermark"])
        self.assertIn("synthetic_story", payload)

        triage_rows = payload.get("recent_triage_audit") or []
        if triage_rows:
            self.assertTrue(all(str(item.get("source") or "") != "topolite_synthetic" for item in triage_rows))
        self.assertTrue(payload["current_triggers"])
        self.assertTrue(payload["decision_changes"])
        self.assertTrue(payload["operator_interactions"])
        self.assertTrue(payload["background_history"])
        self.assertTrue(payload["triage_audit"])
        self.assertEqual(payload["recent_triage_audit"][0]["kind"], "triage_runbook_proposed")

    def test_dashboard_health_contract(self) -> None:
        response = self.client.get("/api/dashboard/health")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["queue"]["depth"], 1)
        self.assertAlmostEqual(payload["llm"]["fallback_rate"], 0.25)
        self.assertTrue(payload["mattermost"]["reachable"])
        self.assertFalse(payload["stale_flags"]["snapshot"])
        self.assertIn("idle_flags", payload)
        self.assertIn("ai_activity", payload["idle_flags"])
        self.assertIn("ai_governance", payload)
        self.assertIn("rates", payload["ai_governance"])
        self.assertIn("ai_contribution", payload["ai_governance"]["rates"])
        self.assertIn("fallback", payload["ai_governance"]["rates"])
        self.assertIn("manual_route", payload["ai_governance"]["rates"])
        self.assertTrue(webapp.DASHBOARD_TRENDS_PATH.exists())

    def test_dashboard_health_shows_the_core_ingress_shed_summary_read_only(self) -> None:
        # Edge#414 SO-11: no summary yet reads as not available, not as zero.
        payload = self.client.get("/api/dashboard/health").get_json()
        self.assertEqual(payload["ingress_shed"], {"available": False})
        metrics = json.loads(webapp.AI_METRICS_PATH.read_text(encoding="utf-8"))
        metrics["core_ingress_shed"] = {
            "schema": "azazel-edge/ingress-shed/v1", "emitted_epoch": 1790000000.5, "interval_end": "shutdown",
            "polls": 3, "shed_total": 50, "alerts_shed": 0, "admitted": 6, "alerts_admitted": 0, "examined": 56,
            "oversized_lines_skipped": 0, "unread_bytes_lost": 0, "cumulative_shed_total": 444,
            "shed_by_type": {"flow": 50, "dns": 0, "stats": 0, "other": 0, "unparseable": 0},
            "shed_by_reason": {"non_alert_rate": 50, "backlog": 0},
        }
        webapp.AI_METRICS_PATH.write_text(json.dumps(metrics), encoding="utf-8")
        before = self.client.get("/api/dashboard/health").get_json()
        shown = before["ingress_shed"]
        self.assertTrue(shown["available"])
        self.assertEqual(shown["shed_total"], 50)
        self.assertEqual(shown["cumulative_shed_total"], 444)
        self.assertEqual(shown["alerts_shed"], 0)
        self.assertEqual(shown["interval_end"], "shutdown")
        self.assertEqual(shown["shed_by_type"]["flow"], 50)
        self.assertEqual(shown["shed_by_reason"], {"non_alert_rate": 50, "backlog": 0})
        self.assertTrue(shown["emitted_at"])
        # Display only: nothing else in the health payload moves with it.
        for key in ("ok", "stale_flags", "queue", "llm", "policy_mode", "last_error"):
            self.assertEqual(before[key], payload[key], key)

    def test_dashboard_trends_endpoint_contract(self) -> None:
        self.client.get("/api/dashboard/health")
        self.client.get("/api/dashboard/health")
        response = self.client.get("/api/dashboard/trends?limit=10&window_sec=3600")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertTrue(payload["ok"])
        self.assertIn("status", payload)
        self.assertIn("storage_warning", payload)
        self.assertIn("points", payload)
        self.assertIn("summary", payload)
        self.assertGreaterEqual(payload["summary"]["samples"], 1)
        first = payload["points"][0]
        self.assertIn("queue_depth", first)
        self.assertIn("llm_fallback_rate", first)
        self.assertIn("stale_snapshot", first)
        self.assertIn("cpu_percent", first)
        self.assertIn("memory_percent", first)
        self.assertIn("temperature_c", first)

    def test_dashboard_trends_carry_daemon_runtime_values(self) -> None:
        # The control daemon writes cpu_percent / mem_percent / temp_c at the
        # top level of the snapshot (daemon._enrich_snapshot), not under
        # ``internal``. The trend point must carry those values, not 0.
        state = json.loads(webapp.STATE_PATH.read_text(encoding="utf-8"))
        state.update({"cpu_percent": 12.3, "mem_percent": 41, "mem_used_mb": 210, "mem_total_mb": 512, "temp_c": 52.4})
        webapp.STATE_PATH.write_text(json.dumps(state), encoding="utf-8")
        webapp._dashboard_trends_last_write_ts = 0.0
        self.client.get("/api/dashboard/health")
        payload = self.client.get("/api/dashboard/trends?limit=10&window_sec=3600").get_json()
        last = payload["points"][-1]
        self.assertEqual(last["cpu_percent"], 12.3)
        self.assertEqual(last["memory_percent"], 41.0)
        self.assertEqual(last["temperature_c"], 52.4)
        self.assertEqual(payload["summary"]["cpu_percent"]["max"], 12.3)

    def test_trend_point_prefers_top_level_and_keeps_internal_fallback(self) -> None:
        top = webapp._dashboard_trend_point_payload(
            {"cpu_percent": 7.5, "mem_percent": 33, "temp_c": 48.0,
             "internal": {"cpu_percent": 99.0, "memory_percent": 99.0, "temperature_c": 99.0}},
            {}, {}, now_epoch=1.0,
        )
        self.assertEqual((top["cpu_percent"], top["memory_percent"], top["temperature_c"]), (7.5, 33.0, 48.0))
        # A real 0 at the top level is the daemon's reading; it is not
        # replaced by an older ``internal`` value.
        zero = webapp._dashboard_trend_point_payload(
            {"cpu_percent": 0.0, "internal": {"cpu_percent": 99.0}}, {}, {}, now_epoch=1.0,
        )
        self.assertEqual(zero["cpu_percent"], 0.0)
        legacy = webapp._dashboard_trend_point_payload(
            {"internal": {"cpu_percent": 5.0, "mem_percent": 20, "temperature_c": 40.0}}, {}, {}, now_epoch=1.0,
        )
        self.assertEqual((legacy["cpu_percent"], legacy["memory_percent"], legacy["temperature_c"]), (5.0, 20.0, 40.0))
        absent = webapp._dashboard_trend_point_payload({}, {}, {}, now_epoch=1.0)
        self.assertEqual((absent["cpu_percent"], absent["memory_percent"], absent["temperature_c"]), (0.0, 0.0, 0.0))

    def test_dashboard_ai_governance_endpoint_contract(self) -> None:
        response = self.client.get("/api/dashboard/ai-governance")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertTrue(payload["ok"])
        self.assertIn(payload["status"], {"ok", "stale", "unknown"})
        self.assertIn("rates", payload)
        self.assertIn("counts", payload)
        self.assertIn("ai_contribution", payload["rates"])
        self.assertIn("fallback", payload["rates"])
        self.assertIn("manual_route", payload["rates"])

    def test_dashboard_bundle_contract(self) -> None:
        response = self.client.get("/api/dashboard/bundle?session_id=ops-test&trends_limit=10")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertTrue(payload["ok"])
        for key in (
            "summary",
            "actions",
            "health",
            "evidence",
            "trends",
            "activity",
            "decision_focus",
            "state",
            "topolite_seed_mode",
            "mattermost",
            "operator_progress_state",
            "handoff_brief_pack",
        ):
            self.assertIn(key, payload)
        # Activity aggregation: fixed windows, band-count buckets.
        activity = payload["activity"]
        self.assertEqual(activity["h1"]["window_sec"], 3600)
        self.assertEqual(activity["h1"]["bucket_sec"], 120)
        self.assertEqual(len(activity["h1"]["buckets"]), 30)
        self.assertEqual(activity["h6"]["window_sec"], 21600)
        self.assertEqual(len(activity["h6"]["buckets"]), 18)
        for bucket in activity["h1"]["buckets"]:
            self.assertEqual(set(bucket.keys()), {"normal", "watch", "critical"})
        # Bundle sub-payloads must keep the per-panel endpoints' shapes.
        summary = self.client.get("/api/dashboard/summary").get_json()
        self.assertEqual(set(payload["summary"].keys()), set(summary.keys()))
        state = self.client.get("/api/state").get_json()
        self.assertEqual(set(payload["state"].keys()), set(state.keys()))
        health = self.client.get("/api/dashboard/health").get_json()
        self.assertEqual(set(payload["health"].keys()), set(health.keys()))
        self.assertTrue(payload["mattermost"]["reachable"])
        # AUTH_FAIL_OPEN maps the caller to admin, so the role-gated blocks
        # must be present (a plain viewer would receive null for both).
        self.assertIsInstance(payload["operator_progress_state"], dict)
        self.assertIsInstance(payload["handoff_brief_pack"], dict)
        self.assertIn("brief_text", payload["handoff_brief_pack"])

    def test_dashboard_index_renders_new_sections(self) -> None:
        response = self.client.get("/?lang=en")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get("Content-Language"), "en")
        text = response.get_data(as_text=True)
        self.assertIn("Command Dashboard", text)
        self.assertIn('id="beginnerOnboarding"', text)
        self.assertIn('id="onboardingTitle"', text)
        self.assertIn('id="onboardingBody"', text)
        self.assertIn('id="onboardingNextBtn"', text)
        # SENTINEL decision console drives view state off the body's
        # data-audience mode (see static/sentinel.js), so the audience toggle
        # is part of the current contract.
        self.assertIn("data-audience", text)
        self.assertIn('id="audienceProfessional"', text)
        self.assertIn('id="audienceTemporary"', text)
        self.assertIn("Current Mission", text)
        self.assertIn("What the operator should do now", text)
        self.assertIn("Primary Objective", text)
        self.assertIn("SOC / NOC Split Board", text)
        self.assertIn('id="splitGlanceGrid"', text)
        self.assertIn('id="socGlanceCard"', text)
        self.assertIn('id="splitBoardDetails"', text)
        self.assertIn('id="splitBoardDetailsToggle"', text)
        self.assertIn('id="socGlanceThreat"', text)
        self.assertIn('id="socGlanceCorrelation"', text)
        self.assertIn('id="socGlanceTriage"', text)
        self.assertIn('id="socGlanceVisibility"', text)
        self.assertIn('id="nocGlanceCard"', text)
        self.assertIn('id="nocGlancePath"', text)
        self.assertIn('id="nocGlanceServices"', text)
        self.assertIn('id="nocGlanceCapacity"', text)
        self.assertIn('id="nocGlanceClients"', text)
        self.assertIn("Threat Evidence Summary", text)
        self.assertIn("Rejected Stronger Actions", text)
        self.assertIn('id="temporaryMissionHeadline"', text)
        self.assertIn("Immediate Action", text)
        self.assertIn('id="decisionTrustCapsule"', text)
        self.assertIn('id="trustCapsuleSummary"', text)
        self.assertIn('id="trustCapsuleConfidence"', text)
        self.assertIn('id="trustCapsuleUnknownList"', text)
        self.assertIn('id="actionBoardPrimaryDetails"', text)
        self.assertIn('id="actionBoardPrimaryDetailsToggle"', text)
        self.assertIn('id="actionBoardGuidanceDetails"', text)
        self.assertIn('id="actionBoardGuidanceDetailsToggle"', text)
        self.assertIn('id="progressChecklistList"', text)
        self.assertIn('id="actionBoardRunbookDetails"', text)
        self.assertIn('id="actionBoardRunbookDetailsToggle"', text)
        self.assertIn('id="actionBoardDecisionDetails"', text)
        self.assertIn('id="actionBoardDecisionDetailsToggle"', text)
        self.assertIn('id="actionBoardRejectedDetails"', text)
        self.assertIn('id="actionBoardRejectedDetailsToggle"', text)
        self.assertIn('id="actionBoardControlDetails"', text)
        self.assertIn('id="actionBoardControlDetailsToggle"', text)
        self.assertIn("Decision Path", text)
        self.assertIn("Snapshot", text)
        self.assertIn("AI Metrics", text)
        self.assertIn("AI Activity", text)
        self.assertIn("Runbook Event", text)
        self.assertIn("Visual Baseline", text)
        self.assertIn('id="commandGlanceHero"', text)
        self.assertIn('id="commandGlanceHeadline"', text)
        self.assertIn('id="commandHeatThreat"', text)
        self.assertIn('id="commandHeatTelemetry"', text)
        self.assertIn('id="commandHeatAi"', text)
        self.assertIn('id="stripAiContribution"', text)
        self.assertIn('id="stripAiFallback"', text)
        self.assertIn("Resource Guard", text)
        self.assertIn('id="resourceGuardHeadline"', text)
        self.assertIn('id="resourceGuardReasonList"', text)
        self.assertIn('id="resourceGuardQueueBar"', text)
        self.assertIn('id="resourceGuardFallbackBar"', text)
        self.assertIn('id="resourceGuardLatencyBar"', text)
        self.assertNotIn('id="normalAssuranceState"', text)
        self.assertNotIn('id="normalAssuranceFailedList"', text)
        self.assertNotIn('id="normalAssuranceGateList"', text)
        self.assertNotIn('id="primaryAnomalySeverity"', text)
        self.assertNotIn('id="primaryAnomalyDoNowList"', text)
        self.assertNotIn('id="primaryAnomalyDontDoList"', text)
        self.assertNotIn('id="modeLayerState"', text)
        self.assertNotIn('id="modeLayerVisibleList"', text)
        self.assertIn("Client Identity View", text)
        self.assertIn('id="clientIdentitySummary"', text)
        self.assertIn('id="clientIdentityToggle"', text)
        self.assertIn('id="clientIdentityCurrentTile"', text)
        self.assertIn('id="clientIdentityAnomalyTile"', text)
        self.assertIn('id="clientIdentityUnidentifiedTile"', text)
        self.assertIn('id="clientIdentityNormalTile"', text)
        self.assertIn('id="clientIdentityLegend"', text)
        self.assertIn("Trusted", text)
        self.assertIn("Unidentified", text)
        self.assertIn("Suspicious candidate", text)
        self.assertIn('id="clientIdentityDetails"', text)
        self.assertIn('id="clientIdentityDetailsToggle"', text)
        self.assertIn('id="clientIdentityList"', text)
        self.assertIn("Show remote peers", text)
        self.assertIn('id="remotePeersDetails"', text)
        self.assertIn('id="remotePeersDetailsToggle"', text)
        self.assertIn('id="remotePeersList"', text)
        self.assertIn("M.I.O. Assist", text)
        self.assertIn('id="handoffPackSummary"', text)
        self.assertIn('id="handoffCopyBtn"', text)
        self.assertIn('id="handoffMattermostBtn"', text)
        self.assertIn('id="handoffPreview"', text)
        self.assertIn('id="mioAssistDetails"', text)
        self.assertIn('id="mioAskForm"', text)
        self.assertIn("Recommended Runbook", text)
        self.assertIn("Open Ops Comm", text)
        self.assertIn('id="evidenceTimelineDetails"', text)
        self.assertIn('id="evidenceTimelineDetailsToggle"', text)
        self.assertIn('id="alertQueuesTimeline"', text)
        self.assertIn('id="dashboardTrendsTimeline"', text)
        self.assertIn("Current Triggers", text)
        self.assertIn("Decision Changes", text)
        self.assertIn("Operator Interactions", text)
        self.assertIn("Background History", text)
        self.assertIn("Triage Audit", text)
        self.assertIn("Supporting history and audit trail", text)
        self.assertIn('id="nocPathStrip"', text)
        self.assertIn('id="topoliteSingleScreen"', text)
        self.assertIn('id="topoliteTopologyCard"', text)
        self.assertIn('id="topoliteTimelineCard"', text)
        self.assertIn('id="topoliteTopologyTimeline"', text)
        self.assertIn('id="topoliteIncidentTimeline"', text)
        self.assertIn("temporaryOpsCommLink", text)
        self.assertIn('id="askMioLink"', text)
        self.assertIn("Why now", text)
        self.assertIn("Do Not Do", text)
        self.assertIn("Escalate if", text)
        self.assertIn("Portal", text)
        self.assertIn('id="modePortalBtn"', text)
        self.assertIn('id="modeShieldBtn"', text)
        self.assertIn('id="modeScapegoatBtn"', text)
        self.assertNotIn('id="demoRunForm"', text)
        self.assertNotIn('id="reviewPanel"', text)

    def test_dashboard_index_renders_japanese_labels_when_requested(self) -> None:
        response = self.client.get("/?lang=ja")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get("Content-Language"), "ja")
        text = response.get_data(as_text=True)
        self.assertIn("表示言語", text)
        # The SENTINEL console replaced the old workspace switcher (which
        # surfaced the 総合 / シンプル labels) with the tier-nav layout, so those
        # labels are no longer emitted; 表示言語 remains the localized language
        # control label. Operational headings stay English by design.
        self.assertIn("Service Health", text)
        self.assertIn("NOC Focus", text)
        self.assertIn("Action Board", text)
        self.assertNotIn("サービス健全性", text)
        self.assertNotIn("NOC 注視点", text)
        self.assertNotIn("アクションボード", text)

    def test_dashboard_index_renders_english_labels_without_japanese_heading_leakage(self) -> None:
        response = self.client.get("/?lang=en")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get("Content-Language"), "en")
        text = response.get_data(as_text=True)
        self.assertIn("Service Health", text)
        self.assertIn("Core daemons", text)
        self.assertIn("NOC Focus", text)
        self.assertIn("Action Board", text)
        self.assertIn("Uplink and route", text)
        self.assertIn("How should I guide a user who cannot connect to Wi-Fi?", text)
        self.assertNotIn("アップリンクと経路", text)
        self.assertNotIn("NOC 注視点", text)
        self.assertNotIn("アクションボード", text)
        self.assertNotIn("主要デーモン", text)
        self.assertNotIn("Wi-Fi に繋がらない利用者へどう案内するか", text)

    def test_manual_ai_ask_enriches_rationale_and_handoff(self) -> None:
        webapp._send_ai_manual_query = lambda **_: {
            "ok": True,
            "status": "routed",
            "model": "manual_router",
            "answer": "M.I.O.: DNS と gateway を確認します。",
            "runbook_id": "rb.noc.dns.failure.check",
            "user_message": "通信経路を確認しています。",
            "runbook_review": {"final_status": "approved", "findings": ["Resolver mismatch detected."]},
        }
        response = self.client.post(
            "/api/ai/ask",
            json={"question": "DNS が引けない", "sender": "tester", "source": "ops-comm"},
        )
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["handoff"]["ops_comm"], "/ops-comm")
        self.assertIn("rationale", payload)
        self.assertTrue(payload["rationale"])
        self.assertIn("mio_message_profile", payload)
        self.assertEqual(payload["mio_message_profile"]["surface"], "ops-comm")
        self.assertIn("surface_messages", payload)
        self.assertIn("ops-comm", payload["surface_messages"])
        self.assertIn("mattermost", payload["surface_messages"])

    def test_mattermost_response_includes_rationale_and_continue_hint(self) -> None:
        with webapp.app.test_request_context("/?lang=en"):
            text = webapp._format_mattermost_ai_response(
                {
                    "ok": True,
                    "status": "routed",
                    "answer": "M.I.O.: DNS と gateway を確認します。",
                    "user_message": "通信経路を確認しています。",
                    "runbook_id": "rb.noc.dns.failure.check",
                    "runbook_review": {"final_status": "approved"},
                    "rationale": ["Symptom router handled this request without waiting for LLM."],
                    "handoff": {"ops_comm": "/ops-comm", "mattermost": "http://example.invalid/mm"},
                },
                None,
                lang="en",
            )
        self.assertIn("Rationale:", text)
        self.assertIn("Continue:", text)


    def test_trend_store_write_failure_is_reported_not_a_500(self) -> None:
        # Edge#471 stage 0 found /api/dashboard/* answering 500 when the trend
        # store could not be written (the Web UI as a non-root account). The
        # dashboard must answer and say that the trends were not recorded.
        blocker = Path(self.tmp.name) / "not-a-directory"
        blocker.write_text("", encoding="utf-8")
        webapp.DASHBOARD_TRENDS_PATH = blocker / "dashboard-trends.jsonl"
        try:
            for path in ("/api/dashboard/health", "/api/dashboard/handoff?session_id=ops-test",
                         "/api/dashboard/bundle?session_id=ops-test&trends_limit=10"):
                webapp._dashboard_trends_last_write_ts = 0.0
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200, path)
            trends = self.client.get("/api/dashboard/trends?limit=10").get_json()
            self.assertEqual(trends["storage_warning"], "trend_storage_write_failed")
            self.assertIn("dashboard-trends.jsonl", trends["write_error"])
            bundle = self.client.get("/api/dashboard/bundle?session_id=ops-test&trends_limit=10").get_json()
            self.assertEqual(bundle["trends"]["storage_warning"], "trend_storage_write_failed")
        finally:
            webapp._dashboard_trends_state["write_error"] = ""


if __name__ == "__main__":
    unittest.main()

def test_missing_mode_sources_do_not_report_shield(monkeypatch, tmp_path):
    import azazel_edge_web.app as web
    state_file = tmp_path / "mode.json"
    monkeypatch.setattr(web, "mode_state_candidates", lambda: [state_file])
    monkeypatch.setattr(web, "send_control_command_with_params", lambda *_: {"ok": False})
    for payload in (None, "{}", '{"current_mode":null}', '{"current_mode":"unknown"}'):
        if payload is not None:
            state_file.write_text(payload)
        result = web.get_mode_state()
        assert result["ok"] is False
        assert result["mode"]["current_mode"] == "unknown"
    state_file.write_text('{"current_mode":"shield"}')
    assert web.get_mode_state()["mode"]["current_mode"] == "shield"
