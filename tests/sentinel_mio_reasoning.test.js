'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {Document, Element, parseInto} = require('./js_mini_dom');

Element.prototype.append = function (...nodes) { nodes.forEach(n => this.appendChild(n)); };
Element.prototype.replaceChildren = function (...nodes) { this.textContent = ''; this.append(...nodes); };
const source = fs.readFileSync(path.join(__dirname,'../azazel_edge_web/static/mio_reasoning.js'),'utf8');

async function run(lang) {
    const doc = new Document();
    doc.documentElement.lang = lang;
    parseInto(doc, doc.body, '<article id="mioReasoning"></article>');
    const host = doc.getElementById('mioReasoning');
    let finish, requests = 0, timer;
    const context = vm.createContext({document:doc, Date, AbortController, URLSearchParams,
        location:{search:''},localStorage:{getItem:()=>''},clearTimeout:()=>{},
        setTimeout:fn=>{timer=fn;return 1;}, fetch:()=>{requests++;return new Promise(resolve=>{finish=resolve;});}});
    const panel = vm.runInContext(source+'\nMioReasoningPanel',context);
    const view = {status:'deterministic_only',observed_at:new Date().toISOString(),max_age_seconds:10,
        knowledge_status:'timeout',edge_trace_id:'edge-1',mio_trace_id:'trace-1',frame_id:'frame-1',
        hypotheses:[{statement:'<img src=x onerror=y>',origin:'fast',status:'unresolved',falsification_conditions:['test condition']}],
        evidence_refs:['suricata_sid:42'],unknowns:['missing context'],next_checks:['check time']};
    panel.render(view,false);
    assert.equal(requests,0);
    assert.ok(host.textContent.includes('test condition'));
    assert.ok(host.textContent.includes(lang==='ja'?'タイムアウト':'Timeout'));
    panel.render({...view,knowledge_status:'unavailable'},false);
    assert.ok(host.textContent.includes(lang==='ja'?'取得不能':'Unavailable'));
    assert.equal(host.querySelectorAll('img').length,0);
    assert.ok(host.querySelector('summary').textContent.includes('<img'));
    const pending = host.querySelector('button').onclick();
    assert.equal(requests,1);
    panel.render(null,true);
    finish({ok:true, status:200, json:async()=>({traces:[],mio_history:{status:'retained',cycles:[]}})});
    await pending;
    assert.ok(!host.textContent.includes('edge-1'));
    assert.equal(host.querySelectorAll('button').length,0);
    panel.render({...view,status:'rejected',reason:'validation_rejected'},false);
    assert.ok(host.textContent.includes('validation_rejected'));
    assert.equal(host.querySelectorAll('summary').length,0);
    timer();
    assert.equal(host.querySelectorAll('button').length,0);
    assert.ok(!host.textContent.includes('edge-1'));
    assert.ok(host.textContent.includes(lang==='ja'?'期限切れ':'Expired'));
}

(async()=>{await run('ja'); await run('en');})().catch(error=>{console.error(error);process.exitCode=1;});
