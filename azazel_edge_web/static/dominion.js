/* DOMINION shell and presentation tokens follow Azazel-Nexus. Values come from Edge. */
'use strict';
const byId = id => document.getElementById(id);
const tabs = Array.from(document.querySelectorAll('#tabs button'));
const modes = Array.from(document.querySelectorAll('[id^="mode-"]'));
const language = document.documentElement.lang;
const labels = JSON.parse(byId('field-labels').textContent);
const label = key => labels['field.' + key];
const missing = label('missing');
const domains = [
    ['recovery', label('services'), label('snapshot'), 'activity'],
    ['soc', label('security'), label('queue'), 'shield'],
    ['noc', label('network'), label('path_state'), 'network'],
    ['sustainment', label('resources'), label('cpu'), 'gauge']
];
let bundle = {}, offline = false, accessDenied = false, nextPage = 'recovery';

function element(tag, cls, value) {
    const node = document.createElement(tag);
    node.className = cls;
    if (value !== undefined) node.textContent = value;
    return node;
}

function navigate(id) {
    const current = tabs.find(tab => tab.id === 'tab-' + id) || tabs[0];
    tabs.forEach(tab => {
        const active = tab === current;
        tab.setAttribute('aria-selected', String(active));
        tab.tabIndex = active ? 0 : -1;
        byId(tab.getAttribute('aria-controls')).hidden = !active;
    });
    byId('screenName').textContent = current.textContent.trim();
}

function go(id) { location.hash = id; navigate(id); }
tabs.forEach((tab, index) => {
    tab.onclick = () => go(tab.id.slice(4));
    tab.onkeydown = event => {
        const next = {
            Home: 0, End: tabs.length - 1,
            ArrowDown: (index + 1) % tabs.length,
            ArrowUp: (index - 1 + tabs.length) % tabs.length
        }[event.key];
        if (next === undefined) return;
        event.preventDefault();
        const target = tabs[next];
        target.focus();
        go(target.id.slice(4));
    };
});
window.addEventListener('hashchange', () => navigate(location.hash.slice(1)));
navigate(location.hash.slice(1));

modes.forEach(button => button.onclick = () => {
    modes.forEach(mode => {
        document.documentElement.classList.toggle(mode.id, mode === button);
        mode.setAttribute('aria-pressed', String(mode === button));
    });
});
for (const id of ['field', 'analyst']) {
    byId('view-' + id).onclick = () => {
        byId('analyst').hidden = id === 'field';
        for (const view of ['field', 'analyst']) byId('view-' + view).setAttribute('aria-pressed', String(view === id));
    };
}

function tile(parent, target, title, note, icon) {
    const button = element('button','aw');
    const head = element('span','aw-head');
    const glyph = document.createElementNS('http://www.w3.org/2000/svg','svg');
    glyph.setAttribute('class','ic');
    glyph.setAttribute('aria-hidden','true');
    const use = document.createElementNS(glyph.namespaceURI,'use');
    use.setAttribute('href','#i-' + icon);
    glyph.append(use);
    head.append(glyph, element('span','aw-ja',title));
    const value = element('strong','aw-value',missing);
    button.append(head,value,element('span','aw-note',note));
    button.onclick = () => go(target);
    byId(parent).append(button);
    return value;
}

const values = domains.map(([page,title,note,icon]) => tile('domains',page,title,note,icon));
const loop = [
    tile('chain','soc',label('intake'),label('retained_alerts'),'shield'),
    tile('chain','loop',label('decision'),label('arbiter'),'activity'),
    tile('chain','mio','M.I.O.',label('advice'),'info'),
    tile('chain','loop',label('audit'),label('trace'),'list-checks')
];
byId('next').onclick = () => go(nextPage);

function facts(id, pairs) {
    const list = byId(id).querySelector('dl');
    list.replaceChildren(...pairs.flatMap(([name,value]) => [
        element('dt','',name), element('dd','',value ?? missing)
    ]));
}

function render() {
    window.OpenCanaryView.render(bundle.opencanary_redirect, !offline && !accessDenied);
    const state = bundle.state || {}, path = bundle.summary?.noc_focus?.path_health || {};
    const decision = bundle.decision_focus?.decision || {}, trace = bundle.decision_focus?.audit?.trace_id;
    window.renderSentinelKnowledge(bundle.knowledge_advisory, {offline, accessDenied});
    const queues = bundle.evidence?.alert_queues || {};
    const count = Number.isInteger(queues.now?.count) && queues.now.count >= 0 ? queues.now.count : null;
    const epoch = state.snapshot_epoch;
    renderAz06Peer(bundle.deception_az06?.peer, offline);
    const age = Date.now()/1000 - epoch;
    const fresh = typeof epoch === 'number' && age >= -5 && age <= 30 && bundle.health?.stale_flags?.snapshot === false && !bundle.summary?.command_strip?.stale_warning;
    const status = accessDenied ? label('denied') : offline ? label('offline') : !epoch ? label('missing') : fresh ? label('current') : label('check_age');
    const urgent = fresh && !offline && count > 0;
    nextPage = fresh && !offline && count !== null ? 'soc' : 'recovery';
    byId('assessment').className = 'headline tone-' + (urgent ? 'warn' : nextPage === 'recovery' ? 'unknown' : 'info');
    byId('symbol').textContent = urgent ? '▲' : nextPage === 'recovery' ? '？' : '◆';
    byId('verdict').textContent = nextPage === 'recovery' ? label('no_assessment') : urgent ? label('urgent') : label('quiet');
    byId('nextHint').textContent = accessDenied ? label('auth_hint') : nextPage === 'recovery' ? label('recovery_hint') : label('soc_hint');
    const stamp = epoch ? new Date(epoch*1000).toLocaleString(language) : missing;
    byId('stamp').textContent = label('observed_prefix') + stamp;
    byId('conn').textContent = status;
    const cpu = Number.isFinite(state.cpu_percent) && state.cpu_percent > 0 && state.cpu_percent <= 100 ? state.cpu_percent + '%' : missing;
    MioReasoningPanel.render(bundle.mio_reasoning, offline || accessDenied);
    const alerts = bundle.evidence?.recent_alerts;
    const measured = [status,count,path.status,cpu];
    values.forEach((el,i) => el.textContent = measured[i] ?? missing);
    const advisory = bundle.summary?.decision_path?.second_pass_status;
    [Array.isArray(alerts) ? alerts.length : null,decision.action,advisory,trace ? label('recorded') : null].forEach((v,i) => loop[i].textContent = v ?? missing);
    facts('panel-soc',[[label('queue'),count],...(queues.now?.items || []).slice(0,24).map(row => [row.ts_iso || label('retained_alerts'),row.signature || row.attack_type])]);
    facts('panel-noc',[[label('path'),path.status],[label('internet'),path.internet_check]]);
    facts('panel-loop',[[label('decision'),decision.action],[label('reason'),decision.reason],[label('trace'),trace]]);
    facts('panel-sustainment',[[label('cpu'),cpu],[label('observed'),stamp]]);
    facts('panel-recovery',[[label('status'),status],[label('last_observed'),stamp]]);
    facts('panel-mio',[[label('advisory_status'),advisory],[label('authority'),label('edge_arbiter')]]);
    facts('analyst',[[label('observed'),stamp],[label('trace'),trace],[label('retained_count'),queues.now?.items?.length]]);
}

async function refresh() {
    try {
        const token = new URLSearchParams(location.search).get('token') || localStorage.getItem('azazel_token') || '';
        const response = await fetch('/api/dashboard/bundle?surface=dashboard&trends_limit=60', {
            cache:'no-store', headers:{'X-Auth-Token':token, 'X-AZAZEL-LANG':language}, signal:AbortSignal.timeout(12000)
        });
        accessDenied = [401, 403].includes(response.status);
        if (accessDenied) bundle = {};
        if (!response.ok) throw new Error('bundle unavailable');
        const result = await response.json();
        if (result.ok === false) throw new Error('bundle unavailable');
        bundle = result;
        offline = false;
    } catch { offline = true; }
    render();
    window.setTimeout(refresh, Number(document.body.dataset.pollMs) || 5000);
}
render();
refresh();
