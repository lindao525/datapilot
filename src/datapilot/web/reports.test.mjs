// Reproduce: node --test src/datapilot/web/reports.test.mjs
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {webcrypto} from 'node:crypto';
import {PendingSubmissions} from './submission.js';
import {validateReport,validateReportList,reportDownloadPath,createReportController,createReportDownloader,renderReportPanel} from './reports.js';

const qid='00000000-0000-4000-8000-000000000001',rid='00000000-0000-4000-8000-000000000002',other='00000000-0000-4000-8000-000000000003';
const sha='a'.repeat(64),identity={queryId:qid,resultSha256:sha};
const hex=buffer=>[...new Uint8Array(buffer)].map(n=>n.toString(16).padStart(2,'0')).join('');
const data=new TextEncoder().encode('<html><body>模拟数据</body></html>'),digest=hex(await webcrypto.subtle.digest('SHA-256',data));
function report(status='ready',id=rid,queryId=qid){
  const files=[['html','report.html','text/html; charset=utf-8'],['csv','data.csv','text/csv; charset=utf-8'],['evidence','evidence.json','application/json'],['charts','charts.json','application/json'],['manifest','manifest.json','application/json']].map(([kind,name,media_type])=>({file_id:kind,kind,name,size:data.length,sha256:digest,media_type,download_url:reportDownloadPath(queryId,id,kind)}));
  return {report_id:id,query_id:queryId,status,code:null,report_version:'datapilot-report-1.0.0',chart_version:'datapilot-charts-1.0.0',created_at:'2026-10-26T10:00:00Z',finished_at:status==='building'?null:'2026-10-26T10:00:01Z',result_sha256:sha,chart_sha256:status==='ready'?sha:null,manifest_sha256:status==='ready'?digest:null,files:status==='ready'?files:[]};
}
function pending(){let counter=0;return new PendingSubmissions(()=>`00000000-0000-4000-8000-${String(++counter).padStart(12,'0')}`);}
const clone=value=>structuredClone(value);
test('strict report identity, finite files, literal paths, names, media and byte limits',()=>{
  const good=report();assert.equal(validateReport(good,identity),good);assert.deepEqual(validateReportList({items:[good]},identity),[good]);
  for(const mutate of [r=>r.query_id=other,r=>r.result_sha256='b'.repeat(64),r=>r.status='done',r=>r.finished_at=null,r=>r.manifest_sha256=sha,r=>r.files.push(r.files[0]),r=>r.files.pop(),r=>r.created_at='tomorrow',r=>r.files[0].size=8*1024*1024+1,r=>r.files[0].size=1.5,r=>r.files[0].name='../report.html',r=>r.files[0].name='report.html\u202e.exe',r=>r.files[0].media_type='image/svg+xml',r=>r.files[0].sha256='A'.repeat(64),r=>r.files[0].file_id='unknown',r=>r.files[0].kind='__proto__']){
    const bad=clone(good);mutate(bad);assert.throws(()=>validateReport(bad,identity));
  }
  for(const url of ['https://evil.test/report.html',`//evil.test${good.files[0].download_url}`,`${good.files[0].download_url}?token=x`,`${good.files[0].download_url}#x`,good.files[0].download_url.replace('/html','/%68tml'),good.files[0].download_url.replace(rid,other),'/api/v1/tasks/../private']){
    const bad=clone(good);bad.files[0].download_url=url;assert.throws(()=>validateReport(bad,identity));
  }
  assert.throws(()=>reportDownloadPath(qid,rid,'../html'));assert.throws(()=>validateReportList({items:[good,good]},identity));
  validateReport(report('building'),identity);validateReport(report('failed'),identity);
  const svg=clone(good);svg.files.push({file_id:`svg-${sha}`,kind:'svg',name:`chart-${sha}.svg`,media_type:'image/svg+xml',size:1,sha256:digest,download_url:reportDownloadPath(qid,rid,`svg-${sha}`)});validateReport(svg,identity);
});

test('selection reads each identity once, refresh never POSTs and explicit generations get new UUIDs',async()=>{
  const calls=[],store=pending();let generated=rid;
  const c=createReportController({pendingSubmissions:store,request:async(path,options={})=>{calls.push({path,...options});if(options.method==='POST'){generated=options.idempotencyKey;return report('ready',generated);}return {items:options.signal?.aborted?[]:[report('ready',generated)]};}});
  await c.select(qid,sha);await c.select(qid,sha);assert.equal(calls.length,1);
  await c.refresh();assert.equal(calls.length,2);assert.ok(calls.every(call=>!call.method));
  await c.generate();await c.generate();const posts=calls.filter(call=>call.method==='POST');assert.equal(posts.length,2);assert.notEqual(posts[0].idempotencyKey,posts[1].idempotencyKey);assert.deepEqual(posts[0].body,{});assert.equal(c.snapshot().pending,false);
});

test('lost POST response keeps the exact key across selection and retries until generation plus list completes',async()=>{
  const calls=[],store=pending();let lost=true,failList=false,generated;
  const c=createReportController({pendingSubmissions:store,request:async(path,options={})=>{
    calls.push({path,...options});if(options.method==='POST'){generated=options.idempotencyKey;if(lost){lost=false;throw Error('response lost');}failList=true;return report('ready',generated);}
    if(failList){failList=false;throw Error('list lost');}return {items:generated?[report('ready',generated)]:[]};
  }});
  await c.select(qid,sha);await c.generate();assert.equal(c.snapshot().pending,true);
  c.reset();await c.select(qid,sha);await c.generate();let posts=calls.filter(x=>x.method==='POST');assert.equal(posts[0].idempotencyKey,posts[1].idempotencyKey);assert.equal(c.snapshot().pending,true);assert.equal(c.snapshot().items[0].status,'ready');
  await c.refresh();assert.equal(c.snapshot().pending,false);await c.generate();posts=calls.filter(x=>x.method==='POST');assert.notEqual(posts[2].idempotencyKey,posts[0].idempotencyKey);
});

test('building generation polls only GET detail, bounds waiting and exposes actual status for refresh',async()=>{
  const calls=[];let polls=0;
  const c=createReportController({pendingSubmissions:pending(),maxPolls:2,wait:async(ms)=>assert.equal(ms,1000),request:async(path,options={})=>{
    calls.push({path,...options});if(options.method==='POST')return report('building');if(path.endsWith(rid)){polls++;return report('building');}return {items:[report('building')]};
  }});
  await c.select(qid,sha);await c.generate();assert.equal(polls,2);assert.equal(calls.filter(x=>x.method==='POST').length,1);assert.equal(c.snapshot().items[0].status,'building');assert.match(c.snapshot().error,/刷新记录/);await c.refresh();assert.equal(calls.filter(x=>x.method==='POST').length,1);
});

test('terminal polling reconciles failure without hiding previous ready versions',async()=>{
  const c=createReportController({pendingSubmissions:pending(),wait:async()=>{},request:async(path,options={})=>options.method==='POST'?report('building',other):path.endsWith(other)?report('failed',other):{items:[report('failed',other),report()]}});
  await c.select(qid,sha);await c.generate();assert.deepEqual(c.snapshot().items.map(x=>x.status),['failed','ready']);assert.equal(c.snapshot().pending,false);
});

test('a real operation deadline aborts stalled requests, retains pending key and permits read refresh',async()=>{
  let expire,cancelled=false;const calls=[];
  const c=createReportController({pendingSubmissions:pending(),schedule:(callback,ms)=>{assert.equal(ms,60000);expire=callback;return 1;},cancel:()=>cancelled=true,request:async(path,options={})=>{
    calls.push({path,...options});if(options.method==='POST')return new Promise((resolve,reject)=>options.signal.addEventListener('abort',()=>reject(new DOMException('Aborted','AbortError')),{once:true}));return {items:[]};
  }});
  await c.select(qid,sha);const running=c.generate();expire();await running;assert.equal(c.snapshot().generating,false);assert.equal(c.snapshot().pending,true);assert.match(c.snapshot().error,/刷新记录/);assert.equal(cancelled,true);await c.refresh();assert.equal(calls.filter(x=>x.method==='POST').length,1);
});

test('late old-task list and POST responses cannot replace selected identity or mutate pending completion',async()=>{
  let resolveList,resolvePost,deferList=true;const events=[],store=pending();
  const c=createReportController({pendingSubmissions:store,onChange:s=>events.push(s),request:(path,options={})=>{
    if(options.method==='POST')return new Promise(resolve=>resolvePost=resolve);
    if(path.startsWith(`/${qid}`)&&deferList){deferList=false;return new Promise(resolve=>resolveList=resolve);}
    if(path.startsWith(`/${qid}`))return Promise.resolve({items:[report()]});
    return Promise.resolve({items:[report('ready',rid,other)]});
  }});
  const oldList=c.select(qid,sha);await c.select(other,sha);resolveList({items:[report()]});await oldList;assert.equal(c.snapshot().identity.queryId,other);
  await c.select(qid,sha);const oldPost=c.generate();assert.equal(c.snapshot().generating,true);await c.select(other,sha);resolvePost(report());await oldPost;
  assert.equal(c.snapshot().identity.queryId,other);assert.equal(c.snapshot().items[0].query_id,other);assert.ok(store.peek(`/${qid}/reports`));
});

test('auth, configuration and 404 errors delegate app clearing; integrity failures retain ready records',async()=>{
  for(const error of [{status:401},{status:403},{status:404},{code:'semantic_access_not_configured'}]){
    const errors=[],c=createReportController({pendingSubmissions:pending(),onError:e=>errors.push(e),request:async()=>{throw error;}});await c.select(qid,sha);assert.deepEqual(errors,[error]);
  }
  const c=createReportController({pendingSubmissions:pending(),request:async()=>({items:[report()]})});await c.select(qid,sha);const ready=c.snapshot().items[0];
  await c.download(ready,ready.files[0],async()=>{throw {status:409,code:'report_file_damaged'};});assert.match(c.snapshot().error,/文件校验失败/);assert.equal(c.snapshot().items[0],ready);
  await c.download({...ready,result_sha256:'b'.repeat(64)},ready.files[0],async()=>assert.fail('wrong identity download'));assert.match(c.snapshot().error,/来源摘要/);
});

test('generation and authorized-download auth failures reach the same disconnect callback',async()=>{
  for(const kind of ['generate','download']){
    const errors=[],c=createReportController({pendingSubmissions:pending(),onError:e=>errors.push(e),request:async(path,options={})=>{if(options.method==='POST')throw {status:403};return {items:[report()]};}});
    await c.select(qid,sha);if(kind==='generate')await c.generate();else{const ready=c.snapshot().items[0];await c.download(ready,ready.files[0],async()=>{throw {status:401};});}
    assert.equal(errors.length,1);assert.equal(errors[0].status,kind==='generate'?403:401);
  }
});

function downloadHarness(response=()=>new Response(data,{headers:{'Content-Length':String(data.length)}})){
  const opened=[],revoked=[],links=[],scheduled=new Map(),requests=[];let number=0;
  const doc={body:{append:link=>links.push(link)},createElement:()=>({click(){opened.push(this.href);},remove(){this.removed=true;}})};
  const d=createReportDownloader({cryptoApi:webcrypto,request:async(url,signal)=>{requests.push({url,signal});return response();},documentApi:doc,urlApi:{createObjectURL:blob=>{assert.equal(blob.size,data.length);return `blob:report-${++number}`;},revokeObjectURL:url=>revoked.push(url)},schedule:callback=>{const key=++number;scheduled.set(key,callback);return key;},cancel:key=>scheduled.delete(key)});
  return {d,opened,revoked,links,scheduled,requests};
}
test('bounded download verifies exact size and SHA-256 before Blob, cleans temporary links and URLs',async()=>{
  const r=report(),h=downloadHarness(),abort=new AbortController();await h.d.download(r,r.files[0],{...identity,signal:abort.signal});
  assert.equal(h.requests[0].url,r.files[0].download_url);assert.equal(h.requests[0].signal,abort.signal);assert.equal(h.links[0].download,`datapilot-${r.report_id}-report.html`);assert.equal(h.links[0].removed,true);assert.equal(h.opened.length,1);h.d.clear();assert.deepEqual(h.revoked,h.opened);assert.equal(h.scheduled.size,0);
  await h.d.download(r,r.files[0],identity);[...h.scheduled.values()][0]();assert.equal(h.revoked.length,2);
});
test('missing Content-Length is supported but byte overflow, truncation and digest mismatch never create a Blob',async()=>{
  const r=report();for(const response of [()=>new Response(data,{headers:{'Content-Length':String(data.length+1)}}),()=>new Response(new Uint8Array(data.length+1)),()=>new Response(data.slice(1)),()=>new Response(new Uint8Array(data.length))]){
    const h=downloadHarness(response);await assert.rejects(h.d.download(r,r.files[0],identity),error=>error.status===409);assert.equal(h.opened.length,0);assert.equal(h.links.length,0);
  }
  const h=downloadHarness(()=>new Response(data));await h.d.download(r,r.files[0],identity);assert.equal(h.opened.length,1);h.d.clear();
});
test('abort or stale identity during stream or SHA verification prevents download',async()=>{
  const r=report();let valid=true;const h=downloadHarness(()=>new Response(new ReadableStream({start(controller){valid=false;controller.enqueue(data);controller.close();}})));
  await assert.rejects(h.d.download(r,r.files[0],{...identity,valid:()=>valid}),error=>error.name==='AbortError');assert.equal(h.opened.length,0);
  const abort=new AbortController(),h2=downloadHarness();abort.abort();await assert.rejects(h2.d.download(r,r.files[0],{...identity,signal:abort.signal}),e=>e.name==='AbortError');assert.equal(h2.requests.length,0);
  for(const status of [401,403,404,409]){const h3=downloadHarness(()=>Response.json({code:'report_file_invalid'},{status}));await assert.rejects(h3.d.download(r,r.files[0],identity),e=>e.status===status);assert.equal(h3.opened.length,0);}
});

test('a DOM failure after Blob creation revokes the URL immediately',async()=>{
  const r=report(),revoked=[];
  const d=createReportDownloader({cryptoApi:webcrypto,request:async()=>new Response(data),documentApi:{createElement(){throw Error('page disposed');}},urlApi:{createObjectURL:()=> 'blob:disposed',revokeObjectURL:url=>revoked.push(url)}});
  await assert.rejects(d.download(r,r.files[0],identity),/page disposed/);assert.deepEqual(revoked,['blob:disposed']);d.clear();assert.equal(revoked.length,1);
});

// A minimal DOM rejects any HTML injection, while retaining native button actions.
class Node{
  constructor(tag){this.tagName=tag;this.childNodes=[];this.dataset={};this.listeners={};this.attributes={};this._text='';}
  set textContent(value){this._text=String(value);this.childNodes=[];}get textContent(){return this._text+this.childNodes.map(n=>n.textContent).join('');}
  set innerHTML(value){throw Error(`HTML injection: ${value}`);}set style(value){throw Error(`Inline style: ${value}`);}
  append(...nodes){this.childNodes.push(...nodes);}replaceChildren(...nodes){this.childNodes=nodes;this._text='';}setAttribute(key,value){this.attributes[key]=value;}addEventListener(name,callback){this.listeners[name]=callback;}click(){this.listeners.click?.();}
}
const find=(node,predicate)=>[...(predicate(node)?[node]:[]),...node.childNodes.flatMap(child=>find(child,predicate))];
test('report panel shows real file hashes, failed versions, accessible actions and inert server text',()=>{
  globalThis.document={createElement:tag=>new Node(tag)};const root=new Node('section'),ready=report(),failed=report('failed',other);failed.code='<img src=x onerror=alert(1)>';
  const actions=[];renderReportPanel(root,{items:[ready,failed],loading:false,generating:false,downloading:null,pending:false,error:''},{generate:()=>actions.push('generate'),refresh:()=>actions.push('refresh'),download:(r,f)=>actions.push(f.file_id)});
  assert.match(root.textContent,/生成不新增模型调用/);assert.match(root.textContent,/SHA-256/);assert.match(root.textContent,new RegExp(String(data.length)));assert.ok(root.textContent.includes(failed.code));assert.equal(find(root,n=>n.tagName==='img').length,0);
  const buttons=find(root,n=>n.tagName==='button');buttons[0].click();buttons[1].click();buttons[2].click();assert.deepEqual(actions,['generate','refresh','html']);assert.equal(find(root,n=>n.attributes['aria-live']==='polite').length,1);
});
