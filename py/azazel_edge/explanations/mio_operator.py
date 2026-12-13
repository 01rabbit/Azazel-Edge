"""Read-only operator projection of a fast envelope admitted by operator_mio_payload."""
from __future__ import annotations

from datetime import datetime, timezone
import re

_STATUSES = {'active', 'proposed', 'strengthened', 'weakened', 'falsified', 'unresolved', 'superseded'}
_REF = re.compile(r'(?:suricata_sid:[0-9]{1,10}|ev:alert:[0-9]{1,20})')


def _texts(items, cap, width):
    if not isinstance(items, list):
        return []
    return [item for item in items[:cap] if isinstance(item, str) and 0 < len(item) <= width
            and all(char.isprintable() for char in item)]


def _ref_list(values, issued):
    return [item for item in _texts(values, 16, 96) if item in issued and _REF.fullmatch(item)]


def _timestamp(value):
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        instant = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return instant.timestamp() if instant.tzinfo else None
    except (ValueError, OverflowError, OSError):
        return None


def reasoning_view(raw, display, now=None):
    """The caller passes the raw envelope AND its validated, freshness-bound projection."""
    result = {'authority': 'advisory_only', 'source': 'edge_mio_auxiliary', 'status': 'unavailable'}
    if not isinstance(raw, dict) or not isinstance(display, dict):
        return result
    end = _timestamp(raw.get('completed_at'))
    ttl = raw.get('max_age_seconds')
    clock = datetime.now(timezone.utc).timestamp() if now is None else now
    if (raw.get('status') == 'complete' and end is not None and type(ttl) in (int, float)
            and 0 < ttl <= 10 and clock >= end + ttl):
        result['status'] = 'stale'
        return result
    if display.get('is_current') is not True:
        return result
    safe = display.get('advisory') or {}
    binding = display.get('handoff_binding') or {}
    # Missing IDs can compare equal on both sides of an older envelope.
    # Every selectable trace needs three explicit, projected identifiers.
    if (not binding.get('edge_trace_id') or not safe.get('trace_id') or not safe.get('frame_id')
            or not display.get('generation') or not (display.get('source_context') or {}).get('event_key')):
        return result
    model = display.get('model_analysis') or {}
    disposition = safe.get('cycle_disposition')
    if disposition and disposition != 'current':
        result['status'] = 'superseded'
        return result
    rejected = safe.get('state') == 'validation_rejected'
    model_current = model.get('is_current') is True
    rejected_model = model_current and (model.get('validation_rejection') or model.get('mio_state') == 'validation_rejected')
    result.update({
        'observed_at': display.get('completed_at'), 'max_age_seconds': display.get('max_age_seconds'),
        'model_status': model.get('status'), 'model': model.get('model'),
        'status': 'rejected' if rejected or rejected_model else 'current' if model_current else 'deterministic_only',
        'knowledge_status': (display.get('knowledge') or {}).get('status'),
        'frame_id': safe.get('frame_id'), 'mio_trace_id': safe.get('trace_id'),
        'edge_trace_id': (display.get('handoff_binding') or {}).get('edge_trace_id'),
    })
    if rejected or rejected_model:
        result['reason'] = model.get('validation_rejection') or 'validation_rejected'
        return result
    source = model if model_current else safe
    result['unknowns'] = _texts(source.get('unknowns'), 12, 160)
    result['next_checks'] = _texts(source.get('next_checks'), 4, 200)
    recommendation = source.get('recommendation')
    if isinstance(recommendation, dict):
        recommendation = recommendation.get('summary')
    if text := _texts([recommendation], 1, 480):
        result['recommendation'] = text[0]
    raw_advice = raw.get('advisory') or {}
    # Only admit references independently supplied with this exact frame. A raw
    # hypothesis's own list cannot establish that a referenced observation exists.
    issued = set(_texts(raw.get('frame_evidence_refs'), 32, 96))
    result['evidence_refs'] = sorted(ref for ref in issued if _REF.fullmatch(ref))
    hypotheses = []
    raw_source = (raw.get('model_analysis') if model_current else raw_advice) or {}
    supplied = raw_source.get('hypotheses')
    if model_current and isinstance(supplied, list):
        # Reapply the exact model-lane allowlist. The lane exposes fixed
        # unverified alternatives with context refs only, never model prose.
        from azazel_edge_ai.mio_model_lane import _bounded_hypotheses
        supplied = _bounded_hypotheses(supplied, {'evidence_refs': list(issued)})
    if isinstance(supplied, list):
        for item in supplied[:4]:
            if not isinstance(item, dict):
                continue
            statement = _texts([item.get('statement')], 1, 360)
            if not statement:
                continue
            h = {'statement': statement[0], 'origin': 'model' if model_current else 'fast'}
            status = item.get('status')
            if isinstance(status, str) and status in _STATUSES:
                h['status'] = status
            for name in ('supporting_evidence_refs', 'contradicting_evidence_refs', 'frame_refs'):
                if isinstance(item.get(name), list):
                    h[name] = _ref_list(item[name], issued)
            for name in ('falsification_conditions', 'missing_evidence'):
                if isinstance(item.get(name), list):
                    h[name] = _texts(item[name], 4, 160)
            hypotheses.append(h)
    result['hypotheses'] = hypotheses
    return result


def message_summary(view, lang):
    """Fixed text and producer-issued evidence IDs suitable for both chat surfaces."""
    ja = lang == 'ja'
    status = view.get('status')
    labels = {'current': ('現在の助言', 'current advisory'), 'rejected': ('検証棄却', 'validation rejected'),
              'deterministic_only': ('決定論的案内', 'deterministic guidance'), 'stale': ('期限切れ', 'expired'),
              'superseded': ('更新済み', 'superseded'), 'unavailable': ('未取得', 'unavailable')}
    label = labels.get(status, labels['unavailable'])[0 if ja else 1]
    refs = ', '.join(item for item in _texts(view.get('evidence_refs'), 3, 96) if _REF.fullmatch(item))
    # Chat is a separate audience. Emit only fixed wording, verified by an
    # exact match to a supplied, reviewed operator check or uncertainty.
    known_checks = {
        'Confirm required communications remain reachable.': ('必須の通信の到達性を確認', 'Verify required communications'),
        'Is the frame fresh and complete enough to reason about?': ('フレームの鮮度と網羅性を確認', 'Check frame freshness and coverage'),
        'Does timing/frequency match automation?': ('実行間隔を自動化の予定と照合', 'Compare timing with scheduled automation'),
        'This fast result did not query Knowledge; consult the separate validated Knowledge analysis lane for Knowledge context before relying on this assessment.':
            ('Knowledgeの別経路の観測結果を確認', 'Check the separate Knowledge reading'),
        'Check the latest observation and its timestamp with an authorized read-only source.':
            ('閲覧可能な情報源で観測値と時刻を確認', 'Check observation and time in the authorized source'),
    }
    recorded = _texts(view.get('next_checks'), 4, 200)
    check = next((known_checks[item][0 if ja else 1] for item in recorded if item in known_checks), None)
    unknowns = _texts(view.get('unknowns'), 12, 160)
    if 'LIVE_ADAPTER_CONTEXT_LIMITED' in unknowns:
        gap = '観測範囲が限定的' if ja else 'limited observation coverage'
    elif unknowns:
        gap = '未解決点あり' if ja else 'unresolved evidence gaps'
    else:
        gap = '未取得' if ja else 'not supplied'
    next_step = check or ('SENTINELで助言状態と証跡を確認' if ja else 'Review advisory status and evidence in SENTINEL')
    if ja:
        return f"ゲートウェイの最新観測（助言）: {label}。証跡: {refs or '未取得'}。不確実性: {gap}。次の確認: {next_step} (/sentinel#mio)"
    return f"Latest gateway observation (advisory): {label}. Evidence: {refs or 'unavailable'}. Uncertainty: {gap}. Next check: {next_step} (/sentinel#mio)"
