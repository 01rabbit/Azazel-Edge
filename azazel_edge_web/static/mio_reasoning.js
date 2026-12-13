/* Bound, read-only M.I.O. view. No timer and no network until an operator requests a trace. */
const MioReasoningPanel = (() => {
    const tr = (ja, en) => document.documentElement.lang.startsWith('ja') ? ja : en;
    const words = {
        unavailable: ['未取得', 'Unavailable'], deterministic_only: ['決定論的案内', 'Deterministic guidance'],
        stale: ['期限切れ', 'Expired'], rejected: ['検証棄却', 'Validation rejected'],
        superseded: ['更新済み', 'Superseded'], current: ['現在の助言', 'Current advisory'],
        partial: ['一部のみ', 'Partial coverage'], retained: ['保持記録', 'Retained records'],
        unbound: ['対応する参照なし', 'Unbound'], no_match: ['該当する保持記録なし', 'No retained match']
    };
    const label = code => words[code] ? tr(...words[code]) : code;
    const knowledgeLabels = {
        available: ['取得済み', 'Available'], unavailable: ['取得不能', 'Unavailable'],
        not_provided: ['未提供', 'Not provided'], timeout: ['タイムアウト', 'Timeout'],
        malformed: ['形式不正', 'Malformed']
    };
    const node = (tag, value) => {
        const el = document.createElement(tag);
        if (value !== undefined) el.textContent = value;
        return el;
    };
    function field(list, title, data) {
        const value = Array.isArray(data) ? data.join(' · ') : data;
        list.append(node('dt', title), node('dd', value || tr('未取得', 'Not supplied')));
    }
    let key = null, rendered = null, inFlight = null, deadline = null;
    function cancel() {
        if (inFlight) inFlight.abort();
        inFlight = null;
        if (deadline !== null) clearTimeout(deadline);
        deadline = null;
    }
    function render(view, offline) {
        const host = document.getElementById('mioReasoning');
        if (!host) return;
        const status = offline ? 'unavailable' : view?.status || 'unavailable';
        const expires = Date.parse(view?.observed_at) + Number(view?.max_age_seconds) * 1000;
        const show = !offline && Number.isFinite(expires) && expires > Date.now()
            && ['current', 'deterministic_only', 'rejected'].includes(status);
        const effective = !show && ['current', 'deterministic_only', 'rejected'].includes(status) ? 'stale' : status;
        const signature = JSON.stringify(show ? view : effective);
        if (signature === rendered) return;
        cancel();
        rendered = signature;
        key = show ? view.edge_trace_id : null;
        host.replaceChildren(node('h3', tr('M.I.O.の推論（助言）', 'M.I.O. reasoning (advisory)')));
        const meta = node('dl');
        meta.className = 'kv';
        host.append(meta);
        field(meta, tr('推論状態', 'Reasoning status'), label(effective));
        if (!show) return;
        // A ten-second advisory can expire even if the next dashboard read stalls.
        deadline = setTimeout(() => render({status:'stale'}, false), Math.max(0, expires - Date.now()));
        field(meta, tr('観測時刻', 'Observed at'), view.observed_at);
        field(meta, tr('モデル状態 / モデル', 'Model status / model'), [view.model_status, view.model].filter(Boolean));
        const knowledgeLabel = Object.hasOwn(knowledgeLabels, view.knowledge_status)
            ? tr(...knowledgeLabels[view.knowledge_status]) : view.knowledge_status;
        field(meta, tr('Knowledgeの取得状態', 'Knowledge status'), knowledgeLabel);
        field(meta, tr('状況フレーム', 'Situation frame'), view.frame_id);
        field(meta, tr('M.I.O.トレース', 'M.I.O. trace'), view.mio_trace_id);
        field(meta, tr('Edge判断トレース', 'Edge decision trace'), key);
        if (effective === 'rejected') {
            field(meta, tr('棄却理由', 'Rejection reason'), view.reason);
        } else {
            field(meta, tr('未解決点', 'Unknowns'), view.unknowns);
            field(meta, tr('次の確認', 'Next check'), view.next_checks);
            field(meta, tr('フレームの証跡', 'Frame evidence'), view.evidence_refs);
            if (view.recommendation) field(meta, tr('M.I.O.からの推奨（助言）', 'M.I.O. recommendation (advisory)'), view.recommendation);
            for (const h of view.hypotheses || []) {
                const details = node('details'), dl = node('dl');
                dl.className = 'kv';
                details.append(node('summary', tr('未検証の仮説 · ', 'Unverified hypothesis · ') + h.statement), dl);
                field(dl, tr('提案元', 'Proposed by'), h.origin === 'model' ? tr('モデル', 'Model') : tr('決定論的案内', 'Deterministic guidance'));
                field(dl, tr('状態', 'Hypothesis status'), h.status);
                field(dl, tr('支持する証跡', 'Supporting evidence'), h.supporting_evidence_refs);
                field(dl, tr('矛盾する証跡', 'Contradicting evidence'), h.contradicting_evidence_refs);
                field(dl, tr('参照したフレーム証跡', 'Frame context references'), h.frame_refs);
                field(dl, tr('反証条件', 'Falsification conditions'), h.falsification_conditions);
                field(dl, tr('不足する証拠', 'Missing evidence'), h.missing_evidence);
                host.append(details);
            }
        }
        if (!key) return;
        const button = node('button', tr('対応する判断・推論記録を読む', 'Read linked decision and reasoning history'));
        button.type = 'button';
        const output = node('div');
        output.setAttribute('role', 'status');
        button.onclick = () => lookup(key, button, output);
        host.append(button, output);
    }
    async function lookup(trace, button, output) {
        const controller = new AbortController();
        inFlight = controller;
        const timeout = setTimeout(() => controller.abort(), 5000);
        button.disabled = true;
        output.replaceChildren(node('p', tr('読込中', 'Loading')));
        try {
            const token = new URLSearchParams(location.search).get('token') || localStorage.getItem('azazel_token') || '';
            const query = new URLSearchParams({trace_id:trace, include_mio:'1'});
            const response = await fetch('/api/decision-trace?' + query, {cache:'no-store',
                headers:{'X-Auth-Token':token}, signal:controller.signal});
            if (inFlight !== controller) return;
            if ([401,403].includes(response.status)) { render(null, true); return; }
            if (!response.ok) throw new Error();
            const report = await response.json();
            if (inFlight !== controller || trace !== key) return;
            const decision = report.traces?.find(row => row.trace_id === trace);
            const dl = node('dl');
            dl.className = 'kv';
            field(dl, tr('Edge判断記録', 'Edge decision record'), decision?.explanation?.status);
            field(dl, tr('Edge選択アクション', 'Edge selected action'), decision?.explanation?.selected_action);
            field(dl, tr('Edge適用状態', 'Edge application state'), decision?.explanation?.applied_state);
            const history = report.mio_history || {};
            field(dl, tr('同一フレームの過去記録', 'Retained cycles for this frame'), label(history.status));
            for (const row of history.cycles || []) {
                field(dl, tr('推論サイクル / 結果', 'Reasoning cycle / outcome'), [row.cycle_id,row.terminal_state]);
                for (const rev of row.hypothesis_audit) {
                    field(dl, tr('仮説の改訂', 'Hypothesis revision'), [rev.hypothesis_id,rev.from_status,rev.to_status,rev.reason,...rev.evidence_refs].filter(Boolean));
                }
                for (const req of row.broker) {
                    field(dl, tr('証拠要求 / 結果', 'Evidence request / result'), [req.request_id,req.capability,req.result,...req.evidence_refs]);
                }
                field(dl, tr('棄却・縮退理由', 'Rejection or degradation reasons'), row.errors);
                field(dl, tr('助言の参照 / 推奨', 'Advisory reference / recommendation'), row.advisory && [row.advisory.advisory_id,row.advisory.recommended_action,...row.advisory.evidence_refs]);
                field(dl, tr('サイクルが参照したEdge判断', 'Edge decision referenced by cycle'), row.edge_decision_ref);
            }
            output.replaceChildren(dl);
        } catch {
            if (inFlight === controller) output.replaceChildren(node('p', tr('記録を取得できません', 'Records unavailable')));
        } finally {
            clearTimeout(timeout);
            if (inFlight === controller) { inFlight = null; button.disabled = false; }
        }
    }
    return {render};
})();
