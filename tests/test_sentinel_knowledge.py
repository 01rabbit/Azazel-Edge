"""The console reads one bounded post-decision receipt from the ordinary pipeline."""
import json
import time

import pytest

from azazel_edge_ai import agent
from azazel_edge_ai.mio_knowledge_lane import (
    ADVISORY_NOTICE, BEHAVIOR_LIMITATIONS, LiveMioKnowledgeLane, sentinel_context_summary,
)
from azazel_edge_ai.mio_live_auxiliary import LiveMioAuxiliary
from azazel_edge_web.knowledge_receipt import operator_mio_payload, sentinel_knowledge_advisory
from test_knowledge_receipt_operator import current
from test_knowledge_slow_lane import server


def response(count=1):
    return {
        'advisory_id': 'private-lookup-id',
        'advisory_notice': ADVISORY_NOTICE,
        'threat_context': {'ioc_matches': [
            {'type': 'ip', 'value': '192.0.2.13', 'sources': ['abusech']}
        ] * count},
        'multi_ioc_scope': {'matched_count': count},
        'threat_score': 15, 'confidence': 30,
        'reason': [], 'confidence_reason': [], 'recommendation': {},
        'source_freshness': {'oldest_feed_days': None, 'attack_version': None},
    }


def test_typed_summary_has_real_zero_and_optional_behavior():
    data = response(0)
    assert sentinel_context_summary(data) == {'status': 'reported', 'match_count': 0, 'behavior_class': None}
    data['threat_context']['behavioral_cti'] = {
        'behavior_seen_before': True, 'behavior_class': 'simple_scanner',
        'limitations': list(BEHAVIOR_LIMITATIONS), 'suggested_posture': 'untrusted',
    }
    summary = sentinel_context_summary(data)
    assert summary['behavior_class'] == 'simple_scanner'
    assert 'untrusted' not in str(summary)
    data['threat_context']['behavioral_cti']['limitations'] = []
    assert sentinel_context_summary(data)['status'] == 'malformed'


@pytest.mark.parametrize('change', [
    lambda d: d.pop('advisory_notice'), lambda d: d.update(advisory_notice='run this'),
    lambda d: d['multi_ioc_scope'].update(matched_count=True),
    lambda d: d['threat_context'].pop('ioc_matches'), lambda d: d['threat_context'].update(behavioral_cti={}),
    lambda d: d['multi_ioc_scope'].update(matched_count=2),
    lambda d: d['threat_context'].update(behavioral_cti={'behavior_seen_before': True, 'behavior_class': {}}),
    lambda d: d['threat_context'].update(behavioral_cti={'behavior_seen_before': True, 'behavior_class': []}),
])
def test_invalid_answer_does_not_become_no_matches(change):
    data = response()
    change(data)
    assert sentinel_context_summary(data) == {'status': 'malformed'}


def test_enabled_binding_age_and_revocation(monkeypatch):
    mio = current()
    display = lambda t: sentinel_knowledge_advisory(mio, operator_mio_payload(mio, now=t), now=t)
    monkeypatch.delenv('AZAZEL_SENTINEL_KNOWLEDGE_ENABLED', raising=False)
    assert display(101)['status'] == 'disabled'
    monkeypatch.setenv('AZAZEL_SENTINEL_KNOWLEDGE_ENABLED', '1')
    assert display(101)['status'] == 'unobserved'
    receipt = mio['knowledge_analysis']
    receipt.update(retrieved_at=101)
    receipt['projection']['sentinel_context'] = sentinel_context_summary(response(0))
    assert display(102)['match_count'] == 0
    assert display(102)['expires_at'] == 110
    assert display(102)['observed_at'] is None
    assert display(110)['status'] == 'stale'
    receipt['generation'] = 'wrong'
    assert display(102)['status'] == 'rejected'
    assert 'match_count' not in display(102)
    for status in ('timeout', 'malformed', 'unavailable', 'scope_rejected', 'disabled'):
        receipt['status'] = status
        output = display(102)
        assert output == {'status': status, 'source': 'knowledge-node', 'authority': 'advisory_only'}


@pytest.mark.parametrize('wire_body,expected', [
    (json.dumps(response()).encode(), 'reported'), (json.dumps(response(0)).encode(), 'reported'),
    (b'{}', 'rejected'), (b'{', 'malformed'),
])
def test_real_loopback_client_and_same_event_projection(monkeypatch, wire_body, expected):
    pytest.importorskip('azazel_mio.assistant')
    monkeypatch.setenv('AZAZEL_SENTINEL_KNOWLEDGE_ENABLED', '1')
    event = {'normalized': {'event_type': 'alert', 'sid': 1, 'severity': 2, 'src_ip': '192.0.2.13'},
             'defense': {'action': 'observe'},
             'enforcement': {'trace_id': 'fixture-edge', 'mode': 'dry_run', 'result': 'planned_not_applied'}}
    with server(monkeypatch, body=wire_body) as calls:
        auxiliary = LiveMioAuxiliary(knowledge_input_builder=agent._knowledge_private_input)
        result = auxiliary.submit(event, score=50, factors=[], risk_level='MEDIUM')
        lane = LiveMioKnowledgeLane(enabled=lambda: True, query=agent._query_knowledge_context,
            project=agent._project_mio_knowledge, fast_snapshot=auxiliary.snapshot,
            frame_snapshot=auxiliary.frame_snapshot, knowledge_input_snapshot=auxiliary.knowledge_input_snapshot,
            current_generation=auxiliary.current_generation)
        lane.submit(result['generation'], 'fixture-edge')
        until = time.monotonic() + 4
        while lane.snapshot()['status'] in ('starting', 'queued') and time.monotonic() < until:
            time.sleep(.01)
        fast = auxiliary.snapshot()
        baseline = json.dumps(operator_mio_payload(fast)['edge_event'], sort_keys=True).encode()
        mio = {**fast, 'knowledge_analysis': lane.snapshot()}
        ui = operator_mio_payload(mio)
        advisory = sentinel_knowledge_advisory(mio, ui)
        assert len(calls) == 1
        assert advisory['status'] == expected
        assert json.dumps(ui['edge_event'], sort_keys=True).encode() == baseline
        if expected == 'reported':
            assert advisory['match_count'] == json.loads(wire_body)['multi_ioc_scope']['matched_count']
            assert advisory['trace_id'] == 'fixture-edge'
            assert advisory['retrieved_at'] > 0
        assert '192.0.2.13' not in str(advisory)
        assert 'private-lookup-id' not in str(advisory)


def test_real_transport_timeout_remains_distinct_from_zero_matches(monkeypatch):
    with server(monkeypatch, delay=.12) as calls:
        status, data = agent._query_knowledge_context({}, deadline=time.monotonic() + .05,
                                                      stale_check=lambda: False)
        assert (status, data) == ('timeout', None)
        assert len(calls) == 1


def test_bundle_preserves_decision_bytes_with_and_without_advice(monkeypatch, tmp_path):
    from datetime import datetime, timezone
    from azazel_edge_web import app as web
    from test_dashboard_data_contract import DashboardDataContractTests

    case = DashboardDataContractTests()
    case.setUp()
    try:
        mio = current()
        now = time.time()
        mio['completed_at'] = datetime.fromtimestamp(now, timezone.utc).isoformat()
        receipt = mio['knowledge_analysis']
        receipt['retrieved_at'] = now
        receipt['projection']['sentinel_context'] = sentinel_context_summary(response())
        explanations = tmp_path / 'explanations.jsonl'
        explanations.write_text(json.dumps({'trace_id': 'edge-1', 'selected_action': 'notify',
            'reason': 'observed queue', 'policy_profile': 'fixture', 'config_hash': 'fixture'}) + '\n')
        monkeypatch.setattr(web, 'DECISION_EXPLANATIONS_PATH', explanations)
        monkeypatch.setattr(web, 'BOOTH_DEMO_EXPLANATIONS_PATH', tmp_path / 'absent')
        state = web.read_state()
        state['mio_auxiliary'] = mio
        monkeypatch.setattr(web, 'read_state', lambda: dict(state))
        def fetch():
            result = case.client.get('/api/dashboard/bundle')
            assert result.status_code == 200
            return result.get_json()
        def decision_bytes(payload):
            facts = [payload['decision_focus']['decision'], payload['state']['mio_auxiliary']['edge_event']]
            return json.dumps(facts, sort_keys=True, separators=(',', ':')).encode()
        monkeypatch.delenv('AZAZEL_SENTINEL_KNOWLEDGE_ENABLED', raising=False)
        baseline = fetch()
        assert baseline['knowledge_advisory']['status'] == 'disabled'
        monkeypatch.setenv('AZAZEL_SENTINEL_KNOWLEDGE_ENABLED', '1')
        for status in ('projected', 'timeout', 'malformed', 'unavailable'):
            receipt['status'] = status
            actual = fetch()
            assert actual['knowledge_advisory']['status'] == ('reported' if status == 'projected' else status)
            assert decision_bytes(actual) == decision_bytes(baseline)
    finally:
        case.tearDown()


@pytest.mark.parametrize('completed_at', [None, [], {}, '', 'not a timestamp', '2026-11-01T13:00:00'])
def test_malformed_clock_rejects_reference_data(monkeypatch, completed_at):
    monkeypatch.setenv('AZAZEL_SENTINEL_KNOWLEDGE_ENABLED', '1')
    mio = current()
    receipt = mio['knowledge_analysis']
    receipt.update(retrieved_at=101)
    receipt['projection']['sentinel_context'] = sentinel_context_summary(response())
    displayed = operator_mio_payload(mio, now=101)
    displayed['completed_at'] = completed_at
    output = sentinel_knowledge_advisory(mio, displayed, now=101)
    assert output == {'status': 'malformed', 'source': 'knowledge-node', 'authority': 'advisory_only'}
