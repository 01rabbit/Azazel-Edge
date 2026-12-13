"""Read-only operator projection of retained M.I.O. audit observations."""
from collections import deque
import io
import json
import os
from pathlib import Path
import re
import stat

_ARCHIVE = '/var/lib/azazel-edge/mio/trace-audit.jsonl'
_FILE_LIMIT = 1 << 20
_TRACE = re.compile(r'(?:trace-[0-9]{1,12}|mio-[0-9a-f]{16}-[0-9]{1,4})')
_FRAME = re.compile(r'frame-[0-9]{1,12}')
_REF = re.compile(r'(?:ev:(?:alert|auth|dns|flow|http|ssh|tls):[0-9]{1,20}|suricata_sid:[0-9]{1,10})')
_STATES = {
    'frame_ready', 'hypotheses_ready', 'evidence_gaps_identified', 'request_planned',
    'evidence_collected', 'hypotheses_updated', 'recommendation_ready', 'complete',
    'insufficient_evidence', 'budget_exhausted', 'stale_superseded', 'operator_cancelled',
    'validation_rejected', 'dependency_unavailable', 'error_fallback',
}
_DISPOSITIONS = {'', 'in_flight', 'accepted', 'superseded', 'cancelled', 'abandoned_on_restart', 'restored_stale'}
_HYPOTHESES = {'proposed', 'active', 'weakened', 'strengthened', 'falsified', 'unresolved', 'superseded'}
_ERRORS = {
    'validation_rejected', 'model_dependency_unavailable', 'recorded_model_unavailable',
    'broker_budget_exhausted', 'broker_total_budget_exhausted', 'capability_budget_exhausted',
    'capability_unavailable', 'cycle_broker_budget_exhausted', 'step_budget_exhausted',
}


def _label(value, vocabulary):
    if not isinstance(value, str):
        raise ValueError
    return value if value in vocabulary else 'redacted'


def _identifier(value, pattern):
    if not isinstance(value, str):
        raise ValueError
    return value if re.fullmatch(pattern, value) else 'redacted'


def _items(value):
    if not isinstance(value, list) or len(value) > 16:
        raise ValueError
    return value


def _refs(row):
    return [_identifier(ref, _REF) for ref in _items(row['evidence_refs'])]


def _project(row, trace, frame):
    if not isinstance(row, dict) or row.get('authority') != 'advisory_only':
        raise ValueError
    schema = row.get('schema')
    if schema == 'mio.trace_audit.v2':
        if row.get('digest_key') not in ('persistent', 'ephemeral'):
            raise ValueError
    elif schema != 'mio.trace_audit.v1' or 'digest_key' in row:
        raise ValueError
    if row['trace_id'] != trace or row['frame_id'] != frame:
        return None
    cycle = row['cycle_id']
    if not isinstance(cycle, str) or not re.fullmatch(re.escape(trace) + r':e[0-9]{1,9}:c[0-9]{1,12}', cycle):
        raise ValueError
    gaps = row['evidence_gap_count']
    if type(gaps) is not int or not 0 <= gaps < (1 << 31):
        raise ValueError
    result = {
        'cycle_id': cycle, 'terminal_state': _label(row['terminal_state'], _STATES),
        'cycle_status': _label(row['cycle_status'], _DISPOSITIONS),
        'errors': [_label(item, _ERRORS) for item in _items(row['errors'])],
        'evidence_gap_count': gaps, 'hypothesis_audit': [], 'broker': [],
        'edge_decision_ref': None if row['edge_decision_ref'] is None else
        _identifier(row['edge_decision_ref'], r'edge-dec:[0-9]{1,20}'),
    }
    for revision in _items(row['hypothesis_audit']):
        result['hypothesis_audit'].append({
            'hypothesis_id': _identifier(revision['hypothesis_id'], r'h[0-9]{1,6}'),
            'from_status': _label(revision['from_status'], _HYPOTHESES | {''}),
            'to_status': _label(revision['to_status'], _HYPOTHESES),
            'reason': _label(revision['reason'], {'proposed_by_model', 'revised_by_evidence'}),
            'evidence_refs': _refs(revision),
        })
    for request in _items(row['broker']):
        result['broker'].append({
            'request_id': _identifier(request['request_id'], re.escape(cycle) + r':req:[0-9]{1,3}'),
            'capability': _label(request['capability'], {'query_flow_summary', 'query_recent_alerts'}),
            'result': _label(request['result'], {'ok', 'not_ok', 'missing'}),
            'evidence_refs': _refs(request),
        })
    advisory = row['recommendation']
    if advisory is not None:
        if advisory['executable'] is not False:
            raise ValueError
        result['advisory'] = {
            'advisory_id': _identifier(advisory['advisory_id'], re.escape(cycle) + ':advisory'),
            'recommended_action': _label(advisory['recommended_action'], {'observe', 'notify', 'throttle', 'redirect', 'isolate'}),
            'evidence_refs': _refs(advisory),
        }
    return result


def _read_segment(path):
    # Pin each parent directory so path swaps cannot redirect the read.
    path = Path(os.path.abspath(path))
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open('/', directory_flags)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, directory_flags, dir_fd=parent)
            os.close(parent)
            parent = child
        fd = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)
    finally:
        os.close(parent)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > _FILE_LIMIT:
            raise ValueError
        data = stream.read(_FILE_LIMIT + 1)
        if len(data) > _FILE_LIMIT:
            raise ValueError
        return data


def read_history(trace_id, frame_id, *, path=_ARCHIVE):
    """Look up at most eight cycles for an already bound live trace and frame."""
    if (not isinstance(trace_id, str) or not _TRACE.fullmatch(trace_id)
            or not isinstance(frame_id, str) or not (_FRAME.fullmatch(frame_id) or frame_id == trace_id + ':frame')):
        return {'status': 'unbound', 'cycles': []}
    cycles = deque(maxlen=8)
    read = False
    partial = False
    for segment in (str(path) + '.1', path):
        try:
            data = _read_segment(segment)
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            partial = True
            continue
        read = True
        for line in io.BytesIO(data):
            if not line.strip():
                continue
            try:
                if len(line) > 4096:
                    raise ValueError
                record = _project(json.loads(line.decode('ascii')), trace_id, frame_id)
            except (ValueError, KeyError, TypeError, RecursionError):
                partial = True
                continue
            if record is not None:
                partial |= len(cycles) == cycles.maxlen
                cycles.append(record)
    if not read or partial:
        status = 'partial' if cycles else 'unavailable'
    else:
        status = 'retained' if cycles else 'no_match'
    return {'status': status, 'cycles': list(cycles)}
