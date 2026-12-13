/* Local OpenCanary decision status, shared by both read-only console views. */
(function () {
    'use strict';

    function describe(record, available, lang) {
        const ja = (lang || 'en').startsWith('ja');
        const label = (en, jp) => ja ? jp : en;
        const title = label('In-box OpenCanary', '内蔵 OpenCanary');
        const labels = {
            standby: label('Standby', '待機'),
            unconfirmed: label('Application unconfirmed', '適用未確認'),
            expired: label('Decision expired', '判断期限終了'),
            unknown: label('Unknown', '不明')
        };
        const reasons = {
            read_error: label('Read failed', '読み取り失敗'),
            permission_denied: label('Permission denied', '権限不足'),
            invalid_record: label('Invalid decision record', '判断記録が不正')
        };
        const known = available && record && Object.hasOwn(labels, record.status);
        const status = known ? record.status : 'unknown';
        const rows = [];
        if (known) {
            if (Object.hasOwn(reasons, record.reason)) {
                rows.push([label('Reason', '理由'), reasons[record.reason]]);
            }
            if (record.target_ip) rows.push([label('Decision target', '判断対象'), record.target_ip]);
            if (record.expires_at) rows.push([label('Decision expiry', '判断期限'), record.expires_at]);
            if (Number.isFinite(record.remaining_seconds)) {
                rows.push([label('Decision TTL at read', '取得時の判断残り時間'), record.remaining_seconds + label(' s', ' 秒')]);
            }
            if (record.trace_id) rows.push([label('Decision trace', '判断トレース'), record.trace_id]);
            if (record.evidence_ids?.length) rows.push([label('Evidence', '証跡'), record.evidence_ids.join(', ')]);
            if (record.source) rows.push([label('Source', '情報源'), record.source]);
            if (record.retrieved_at) rows.push([label('Retrieved', '取得時刻'), record.retrieved_at]);
        }
        return {title, status, badge: labels[status], rows};
    }

    function render(record, available) {
        const panel = document.getElementById('panel-loop');
        if (!panel) return;
        const view = describe(record, available, document.documentElement.lang);
        let card = document.getElementById('local-open-canary');
        if (!card) {
            card = document.createElement('article');
            card.id = 'local-open-canary';
            card.className = 'card';
            panel.appendChild(card);
        }
        const heading = document.createElement('h3');
        heading.textContent = view.title;
        const status = document.createElement('p');
        status.textContent = view.badge;
        const list = document.createElement('dl');
        list.className = 'kv';
        for (const [name, value] of view.rows) {
            const key = document.createElement('dt');
            const data = document.createElement('dd');
            key.textContent = name;
            data.textContent = value;
            list.append(key, data);
        }
        card.replaceChildren(heading, status, list);
    }

    if (typeof module !== 'undefined' && module.exports) module.exports = {describe};
    if (typeof window !== 'undefined') window.OpenCanaryView = {describe, render};
})();
