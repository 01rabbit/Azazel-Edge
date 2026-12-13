"""On-demand bounded viewer of the optional archive; never starts a recorder."""
from .trace_export import export_incident, valid_trace_selector

_ARCHIVE = '/var/lib/azazel-edge/mio/trace-audit.jsonl'


def read_history(trace_id, frame_id, *, path=_ARCHIVE):
    if not isinstance(frame_id, str) or not frame_id or not valid_trace_selector('trace_id', trace_id):
        return {'status': 'unbound', 'cycles': []}
    report = export_incident(path, trace_id=trace_id, limit=8, max_files=2, max_file_bytes=1 << 20)
    cycles = []
    for row in report['records']:
        if row['frame_id'] != frame_id:
            continue
        # Rows describe the historical cycle, even when one frame had several.
        cycles.append({key: row[key] for key in ('cycle_id', 'cycle_status', 'terminal_state', 'errors',
            'hypothesis_audit', 'broker', 'edge_decision_ref', 'evidence_gap_count')})
        recommendation = row['recommendation']
        if recommendation:
            cycles[-1]['advisory'] = {key: recommendation[key] for key in
                                       ('advisory_id', 'recommended_action', 'evidence_refs')}
    if not report['complete'] or not report['all_lines_valid'] or report['omitted']:
        status = 'partial' if cycles else 'unavailable'
    else:
        status = 'retained' if cycles else 'no_match'
    return {'status': status, 'cycles': cycles}
