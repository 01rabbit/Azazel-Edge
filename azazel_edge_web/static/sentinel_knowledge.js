/* Viewer-only Knowledge context. The page's authenticated bundle owns all I/O. */
(() => {
    'use strict';
    const ja = document.documentElement.lang.startsWith('ja');
    const label = (jp, en) => ja ? jp : en;
    const statuses = {
        disabled: label('無効', 'Disabled'),
        unobserved: label('未観測', 'Unobserved'),
        starting: label('起動中', 'Starting'),
        queued: label('照合待ち', 'Queued for lookup'),
        missing_token: label('認証情報未設定', 'Credentials unconfigured'),
        invalid_configuration: label('設定が無効', 'Invalid configuration'),
        timeout: label('照合タイムアウト', 'Lookup timed out'),
        unavailable: label('Knowledge を利用できません', 'Knowledge unavailable'),
        auth_rejected: label('認証拒否', 'Authentication denied'),
        scope_rejected: label('権限不足', 'Insufficient permission'),
        malformed: label('応答形式が不正', 'Invalid response'),
        oversized: label('応答サイズ超過', 'Oversized response'),
        rejected: label('照合結果が却下されました', 'Lookup rejected'),
        superseded: label('新しい観測で更新済み', 'Superseded'),
        redirect_rejected: label('転送先を拒否', 'Redirect rejected'),
        stale: label('期限切れ・現在の照合結果なし', 'Expired · no current lookup'),
        reported: label('照合結果を受信', 'Lookup reported'),
        offline: label('ダッシュボード接続断', 'Dashboard offline'),
        denied: label('ダッシュボード認証が必要', 'Dashboard access denied')
    };
    const classes = {
        simple_scanner: label('単純な走査', 'Simple scan'),
        scripted_automation: label('スクリプトによる自動化', 'Scripted automation'),
        adaptive_probe: label('適応的な探索', 'Adaptive probe'),
        decoy_engaged: label('おとりとの交信', 'Decoy interaction'),
        disengaged_after_friction: label('摩擦後に離脱', 'Disengaged after friction'),
        unknown: label('不明', 'Unknown')
    };

    let expiry;
    function render(advisory, {offline, accessDenied}) {
        clearTimeout(expiry);
        const panel = document.getElementById('panel-loop');
        let card = document.getElementById('sentinelKnowledgeAdvisory');
        if (!card) {
            card = document.createElement('article');
            card.id = 'sentinelKnowledgeAdvisory';
            card.className = 'card';
            panel.append(card);
        }
        const title = document.createElement('h3');
        title.textContent = label('Knowledge 助言', 'Knowledge advisory');
        const list = document.createElement('dl');
        list.className = 'kv';
        const row = (key, value) => {
            const term = document.createElement('dt'), detail = document.createElement('dd');
            term.textContent = key;
            detail.textContent = value;
            list.append(term, detail);
        };
        const status = accessDenied ? 'denied' : offline ? 'offline' : advisory?.status || 'unobserved';
        const ageLeft = (advisory?.expires_at || 0) * 1000 - Date.now();
        const current = status === 'reported' && ageLeft > 0;
        row(label('照合状態', 'Lookup status'), statuses[status === 'reported' && !current ? 'stale' : status] || statuses.unavailable);
        row(label('判断権限', 'Authority'), label('判断は Edge アービタが担当します。', 'Final authority: Azazel-Edge Deterministic Arbiter.'));
        if (current) {
            row(label('情報源', 'Source'), ['knowledge-node', ...advisory.source_groups].join(' · '));
            row(label('指標の一致件数', 'Indicator matches'), advisory.match_count);
            row(label('行動パターン', 'Behavioral pattern'),
                advisory.behavior_class ? classes[advisory.behavior_class] : label('報告なし', 'Not supplied'));
            row(label('観測時刻', 'Observation time'), advisory.observed_at || label('未提供', 'Not supplied'));
            row(label('取得時刻', 'Retrieval time'), new Date(advisory.retrieved_at * 1000).toLocaleString(ja ? 'ja-JP' : 'en-US'));
            row(label('証跡', 'Source trace'), advisory.trace_id);
            expiry = setTimeout(() => render(advisory, {offline, accessDenied}), Math.ceil(ageLeft) + 1);
        }
        const limit = current && advisory.behavior_class
            ? label('出典の報告は未検証です。行動の類似から実行主体やAIの利用は特定できません。',
                    'Source reports are unverified. Behavioral similarity is not attribution. AI usage is not directly proven.')
            : label('出典の報告は未検証です。照合範囲は Knowledge が受け取った指標に限られます。',
                    'Source reports are unverified. Coverage is limited to the indicators sent to Knowledge.');
        row(label('制約', 'Limitations'), limit);
        card.replaceChildren(title, list);
    }
    window.renderSentinelKnowledge = render;
})();
