import json
from datetime import datetime, timezone

import pytest

from azazel_edge.explanations.mio_operator import message_summary, reasoning_view
from azazel_edge.explanations.operator_history import read_history
from azazel_edge_web.knowledge_receipt import operator_mio_payload

from test_knowledge_receipt_operator import current
from test_mio_trace_lifecycle_389_v1 import _write_records


def envelope():
    raw = current()
    raw['frame_evidence_refs'] = ['suricata_sid:42']
    raw['advisory'].update(
        hypotheses=[{'statement': 'Check automation.', 'status': 'unresolved',
                     'supporting_evidence_refs': ['suricata_sid:42', 'ev:alert:999'],
                     'falsification_conditions': ['A confirmed manual request excludes automation.'],
                     'private_source': 'never publish'}],
        unknowns=['LIVE_ADAPTER_CONTEXT_LIMITED'], next_checks=['Confirm required communications remain reachable.'],
        recommendation={'summary': 'Verify the observation.'})
    return raw


def project(raw, now=101):
    return reasoning_view(raw, operator_mio_payload(raw, now=now), now=now)


def test_bound_hypothesis_has_declared_provenance_and_never_supplies_edge_control():
    view = project(envelope())
    assert view['source'] == 'edge_mio_auxiliary'
    assert view['authority'] == 'advisory_only'
    assert view['status'] == 'deterministic_only'
    assert view['recommendation'] == 'Verify the observation.'
    assert 'action' not in view and 'control' not in view
    hypothesis, = view['hypotheses']
    assert hypothesis['status'] == 'unresolved'
    assert hypothesis['supporting_evidence_refs'] == ['suricata_sid:42']
    assert hypothesis['falsification_conditions']
    assert 'private_source' not in hypothesis


@pytest.mark.parametrize('change,status', [
    ({'completed_at':'invalid'},'unavailable'), ({'completed_at':'2026-01-01'},'unavailable'),
    ({'completed_at':None},'unavailable'), ({'handoff_binding':{}},'unavailable'),
    ({'advisory':[]},'unavailable'), ({'max_age_seconds':0},'unavailable'),
])
def test_malformed_or_unbound_never_discloses_prose_or_links(change,status):
    raw = envelope()
    raw.update(change)
    view = project(raw)
    assert view == {'source':'edge_mio_auxiliary','authority':'advisory_only','status':status}


def test_expiry_includes_deadline_superseded_and_rejected_prose_is_hidden():
    raw = envelope()
    assert project(raw,109.99)['status'] == 'deterministic_only'
    assert project(raw,110)['status'] == 'stale'
    assert 'hypotheses' not in project(raw,110)
    raw['advisory']['cycle_disposition'] = 'superseded'
    assert 'edge_trace_id' not in project(raw)
    del raw['advisory']['cycle_disposition']
    raw['advisory']['state']='validation_rejected'
    assert project(raw)['status'] == 'rejected'
    assert 'Verify the observation' not in json.dumps(project(raw))


def test_model_hypotheses_reuse_fixed_slot_vocabulary_and_preserve_context_only_refs():
    raw = envelope()
    raw['model_analysis'] = {'status':'complete','is_current':True,'fast_generation':'1','trace_id':'mio-1',
        'frame_id':'frame-1','hypotheses':[{'hypothesis_alternative_id':'credential_attack',
        'statement':'sensitive private assertion', 'frame_refs':['suricata_sid:42','suricata_sid:100'],
        'supporting_evidence_refs':['suricata_sid:42'],'falsification_conditions':['private condition']}]}
    view = project(raw)
    h, = view['hypotheses']
    assert view['status'] == 'current' and h['origin'] == 'model'
    assert 'private' not in json.dumps(h)
    assert h['frame_refs'] == ['suricata_sid:42'] and 'supporting_evidence_refs' not in h
    raw['model_analysis']['status'] = []
    raw['model_analysis']['frame_id'] = 'wrong'
    assert project(raw)['status'] == 'deterministic_only'


def test_summary_is_shared_and_does_not_copy_web_or_model_prose(monkeypatch):
    import azazel_edge_web.app as web
    raw = envelope()
    raw['advisory']['next_checks'].insert(0, '@channel https://private.invalid')
    raw['completed_at'] = datetime.now(timezone.utc).isoformat()
    monkeypatch.setattr(web, 'read_state', lambda: {'mio_auxiliary':raw})
    with web.app.test_request_context('/'):
        data = web._enrich_ai_result({'answer':'Reply.'}, audience='operator', lang='en')
        summary = data['operator_reasoning_summary']
        assert data['surface_messages']['ops-comm'].startswith('Summary: Reply.')
        assert summary in web._format_mattermost_ai_response(data,{},'en')
        for expected in ('advisory','limited observation coverage','suricata_sid:42','Verify required communications'):
            assert expected in summary
        assert 'private' not in summary and '@channel' not in summary
        assert '証跡' in message_summary(project(envelope()), 'ja')


def test_archive_is_read_only_bounded_and_scoped_to_supplied_pair(tmp_path):
    path = _write_records(tmp_path, ('trace-1','trace-2'))
    rows = read_history('trace-1','frame-1',path=str(path))
    assert rows['status'] == 'retained'
    cycle, = rows['cycles']
    assert cycle['cycle_id'].startswith('trace-1:')
    assert cycle['hypothesis_audit'] and cycle['broker']
    assert cycle['edge_decision_ref'] == 'edge-dec:42'
    assert read_history('trace-1','frame-2',path=str(path))['cycles'] == []
    assert read_history([],None,path=str(path))['status'] == 'unbound'
    path.write_bytes(b'X'*(1+2**20))
    assert read_history('trace-2','frame-1',path=str(path))['status'] in {'partial','unavailable'}


def test_trace_option_requires_viewer_and_resolves_the_pair_from_the_current_envelope(monkeypatch, tmp_path):
    import azazel_edge_web.app as web
    from azazel_edge.explanations import operator_history
    token_file = tmp_path / 'token'
    token_file.write_text('test-viewer')
    monkeypatch.setattr(web, 'TOKEN_FILE', token_file)
    monkeypatch.setattr(web, 'AUTH_TOKENS_FILE', tmp_path / 'rbac.json')
    monkeypatch.setattr(web, 'AUTH_FAIL_OPEN', False)
    raw = envelope()
    raw['completed_at'] = datetime.now(timezone.utc).isoformat()
    monkeypatch.setattr(web, 'read_state', lambda: {'mio_auxiliary':raw})
    monkeypatch.setattr(web, '_decision_trace_report', lambda ids: {'traces':[{'trace_id':i} for i in ids]})
    seen = []
    def recorded(trace, frame):
        seen.append((trace, frame))
        return {'status':'no_match','cycles':[]}
    monkeypatch.setattr(operator_history, 'read_history', recorded)
    client = web.app.test_client()
    url = '/api/decision-trace?trace_id=edge-1'
    headers = {'X-Auth-Token':'test-viewer'}
    assert client.get(url + '&include_mio=1').status_code in {401,403}
    assert 'mio_history' not in client.get(url, headers=headers).json
    assert client.get(url + '&trace_id=edge-2&include_mio=1', headers=headers).json['mio_history']['status'] == 'unbound'
    assert seen == []
    resp = client.get(url + '&include_mio=1&mio_trace_id=forged&frame_id=forged',headers=headers)
    assert resp.json['mio_history']['status'] == 'no_match'
    assert resp.headers['Cache-Control'] == 'no-store'
    assert seen == [('mio-1','frame-1')]


def test_real_fast_producer_preserves_issued_evidence_for_sentinel():
    import time
    from azazel_edge_ai.mio_live_auxiliary import LiveMioAuxiliary
    producer = LiveMioAuxiliary()
    producer.submit({'normalized':{'event_type':'alert','sid':42},'defense':{'action':'notify'},
        'enforcement':{'trace_id':'edge-1','mode':'dry_run','result':'planned_not_applied'}},
        score=5, factors=[], risk_level='LOW')
    producer._queue.join()
    raw = producer.snapshot()
    view = project(raw, time.time())
    assert view['status'] == 'deterministic_only'
    assert 'suricata_sid:42' in view['evidence_refs']
    assert view['edge_trace_id'] == 'edge-1'


def test_panel_authority_and_expiry_in_both_languages():
    from pathlib import Path
    import shutil
    import subprocess
    node = shutil.which('node')
    if node is None:
        pytest.skip('Node unavailable')
    subprocess.run([node, str(Path(__file__).with_name('sentinel_mio_reasoning.test.js'))], check=True)


def test_two_missing_ids_cannot_bind_hypotheses():
    raw = envelope()
    del raw['advisory']['frame_id']
    del raw['handoff_binding']['frame_id']
    view = project(raw)
    assert view['status'] == 'unavailable' and 'hypotheses' not in view


@pytest.mark.parametrize('schema', ('mio.trace_audit.v1', 'mio.trace_audit.v2'))
def test_operator_archive_projects_closed_values_and_cycle_owned_links(tmp_path, schema):
    path = _write_records(tmp_path, ('trace-1',))
    row = json.loads(path.read_text())
    row['schema'] = schema
    if schema.endswith('.v1'):
        row.pop('digest_key')
    unsafe = 'operator-private-text'
    row['broker'][0].update(capability=unsafe, request_id='trace-2:e0:c1:req:1', evidence_refs=[unsafe])
    row['recommendation']['summary'] = unsafe
    row['errors'] = [unsafe]
    row['unreviewed'] = unsafe
    path.write_text(json.dumps(row) + '\n')
    report = read_history('trace-1', 'frame-1', path=path)
    assert report['status'] == 'retained'
    assert unsafe not in json.dumps(report)
    cycle, = report['cycles']
    assert cycle['broker'][0]['request_id'] == cycle['broker'][0]['capability'] == 'redacted'
    row['cycle_id'] = 'trace-2:e0:c1'
    path.write_text(json.dumps(row) + '\n')
    assert read_history('trace-1', 'frame-1', path=path)['status'] == 'unavailable'


def test_operator_archive_refuses_symlinks_and_limits_retained_matches(tmp_path):
    path = _write_records(tmp_path, ('trace-1',))
    link = tmp_path / 'archive-link'
    link.symlink_to(path.parent, target_is_directory=True)
    assert read_history('trace-1', 'frame-1', path=link / path.name)['status'] == 'unavailable'
    line = path.read_bytes()
    path.write_bytes(line * 9)
    report = read_history('trace-1', 'frame-1', path=path)
    assert report['status'] == 'partial' and len(report['cycles']) == 8


def test_installed_operator_history_reads_real_archive_without_optional_mio_package(tmp_path):
    import shutil
    import subprocess
    import sys
    from pathlib import Path
    from test_installer_module_coverage_477_v1 import _installer_sources
    root = Path(__file__).resolve().parents[1]
    install_root = tmp_path / 'installed'
    for relative in _installer_sources():
        if relative.startswith('py/') and relative.endswith('.py'):
            target = install_root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(root / relative, target)
    assert not (install_root / 'py/azazel_edge/mio').exists()
    archive = _write_records(tmp_path, ('trace-1',))
    script = """
import sys
sys.path.insert(0, sys.argv[1])
from azazel_edge.explanations.operator_history import read_history
report = read_history('trace-1', 'frame-1', path=sys.argv[2])
assert report['status'] == 'retained' and report['cycles'][0]['edge_decision_ref'] == 'edge-dec:42'
assert not any(name.startswith('azazel_edge.mio') for name in sys.modules)
"""
    subprocess.run([sys.executable, '-IS', '-c', script, str(install_root / 'py'), str(archive)], check=True)
