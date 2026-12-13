/* Read-only AZ-06 panel. Its source is the shared dashboard bundle. */
'use strict';
function renderAz06Peer(peer, offline) {
    const ja = document.documentElement.lang === 'ja';
    const word = (japanese, english) => ja ? japanese : english;
    const states = {
        unconfigured: word('未設定','Unconfigured'),
        unobserved: word('未観測','Not observed'),
        shadow: word('シャドー応答を受信','Shadow response received'),
        consistent: word('シャドー照合一致','Shadow reconciliation consistent'),
        mismatch: word('照合不一致','Reconciliation or identity mismatch'),
        invalid: word('記録を検証できません','Invalid observation'),
        stale: word('観測期限切れ','Observation expired'),
        unreachable: word('到達不能','Unreachable'),
        shadow_accepted: word('シャドー起動の模擬結果','Simulated activation'),
        shadow_terminated: word('シャドー終了の模擬結果','Simulated termination')
    };
    const label = status => states[status] || states.unobserved;
    let mount = document.getElementById('az06-peer');
    if (!mount) {
        const panel = document.getElementById('panel-loop');
        if (!panel) return;
        mount = document.createElement('article');
        mount.className = 'card';
        mount.id = 'az06-peer';
        const heading = document.createElement('h3');
        heading.textContent = word('外部 AZ-06', 'External AZ-06');
        const facts = document.createElement('dl');
        facts.className = 'kv';
        mount.append(heading, facts);
        panel.append(mount);
    }
    const lifecycle = peer?.lifecycle;
    const rows = [
        [word('観測状態','Observation status'), offline ? word('取得できません','Unavailable') : label(peer?.status)],
        [word('ノード識別子','Node ID'), peer?.node_id],
        [word('報告元','Reporting source'), peer?.heartbeat?.observed_at ? word('認証済みAZ-06シャドー応答','Authenticated AZ-06 shadow response') : null],
        [word('ハートビート観測時刻','Heartbeat observed at'), peer?.heartbeat?.observed_at],
        [word('Edge取得時刻','Received by Edge'), peer?.heartbeat?.retrieved_at],
        [word('シャドー照合','Shadow reconciliation'), label(peer?.reconcile?.status)],
        [word('直近の模擬ライフサイクル','Last simulated lifecycle'), label(lifecycle?.status)],
        [word('模擬環境 / 判断記録','Simulated environment / decision'), lifecycle?.decision_id ? lifecycle.environment_id + ' / ' + lifecycle.decision_id : null],
        [word('模擬結果の観測時刻','Lifecycle observed at'), lifecycle?.observed_at],
        [word('実行の確認','Live execution'), word('未確認','Unverified')]
    ];
    const list = mount.querySelector('dl');
    list.replaceChildren(...rows.flatMap(([name, value]) => {
        const dt = document.createElement('dt'), dd = document.createElement('dd');
        dt.textContent = name;
        dd.textContent = value ?? '—';
        return [dt, dd];
    }));
}
