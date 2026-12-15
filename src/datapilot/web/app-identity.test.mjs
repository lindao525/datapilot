// Exercise actual app.js DOM listeners with deterministic API responses, no server.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {readFile} from 'node:fs/promises';
class Node{
  constructor(id=''){this.id=id;this.value='';this.hidden=false;this.disabled=false;this.dataset={};this.childNodes=[];this.listeners=new Map();this.attributes={};this.classList={add(){},remove(){}};this._text='';}
  set textContent(value){this._text=String(value);this.childNodes=[];}get textContent(){return this._text;}
  append(...nodes){this.childNodes.push(...nodes);}replaceChildren(...nodes){this.childNodes=[...nodes];this._text='';}
  addEventListener(name,fn){this.listeners.set(name,fn);}setAttribute(name,value){this.attributes[name]=value;}focus(){this.focused=true;}
  querySelector(selector){if(selector==='button'){if(!this.button)this.button=new Node();return this.button;}return null;}
  querySelectorAll(){return [];}get lastElementChild(){return this.childNodes.at(-1);}
  fire(name){return this.listeners.get(name)?.({preventDefault(){},persisted:false});}
}
const ok=(data,status=200)=>({ok:status<400,status,json:async()=>data});
const subject=(org='north')=>({user:{user_id:'u',username:'小林'},org:{org_id:org,name:org==='north'?'华北零售':'华南零售'},role:'analyst',scope:{org_id:org},orgs:[{org_id:'north',name:'华北零售',role:'analyst'},{org_id:'south',name:'华南零售',role:'viewer'}]});
const auth=(token='first',org='north')=>({access_token:token,token_type:'Bearer',expires_at:'2099-01-01T00:00:00Z',identity:subject(org)});
const deferred=()=>{let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return {promise,resolve,reject};};
const flush=async()=>{for(let i=0;i<8;i++)await new Promise(resolve=>setImmediate(resolve));};
let harnessId=0;
async function harness(handler){
  const html=await readFile(new URL('./index.html',import.meta.url),'utf8'),nodes=new Map([...html.matchAll(/<[^>]+\bid="([^"]+)"[^>]*>/g)].map(match=>{const node=new Node(match[1]);node.hidden=/\shidden(?:\s|>)/.test(match[0]);return [match[1],node];})),calls=[];
  globalThis.document={getElementById:id=>nodes.get(id)||null,createElement:()=>new Node(),body:new Node()};
  globalThis.window=new Node();globalThis.fetch=async(url,options)=>{calls.push({url,options});return handler(url,options,calls);};
  await import(`./app.js?identity-test=${++harnessId}`);await flush();
  return {get:id=>nodes.get(id),calls,async login(name='小林'){nodes.get('username').value=name;nodes.get('password').value='secret-password';nodes.get('login-form').fire('submit');assert.equal(nodes.get('password').value,'');await flush();},async close(){globalThis.window.fire('pagehide');await flush();}};
}

test('database UI signs in, displays server identity, then clears results before organization request',async()=>{
  const change=deferred();const ui=await harness((url)=>url.endsWith('config')?ok({mode:'database'}):url.endsWith('login')?ok(auth()):url.endsWith('organization')?change.promise:ok({items:[]}));
  assert.equal(ui.get('access-form').hidden,true);assert.equal(ui.get('login-form').hidden,false);await ui.login();
  assert.equal(ui.get('workspace').hidden,false);assert.match(ui.get('connection-label').textContent,/小林 · 华北零售 · 分析师/);
  ui.get('results').append(new Node());ui.get('timeline').append(new Node());ui.get('question').value='敏感问题';ui.get('organization').value='south';ui.get('organization').fire('change');
  assert.equal(ui.get('workspace').hidden,true);assert.equal(ui.get('results').childNodes.length,0);assert.equal(ui.get('timeline').childNodes.length,0);assert.equal(ui.get('question').value,'');
  assert.equal(ui.calls.at(-1).options.headers.Authorization,'Bearer first');change.resolve(ok(auth('second','south')));await flush();
  assert.match(ui.get('connection-label').textContent,/华南零售/);assert.equal(ui.calls.at(-1).options.headers.Authorization,'Bearer second');await ui.close();
});
test('403 task response keeps active identity, while 401 invalidates and clears it',async()=>{
  let status=200;const ui=await harness(url=>url.endsWith('config')?ok({mode:'database'}):url.endsWith('login')?ok(auth()):status===200?ok({items:[]}):ok({code:'identity_forbidden'},status));await ui.login();
  status=403;ui.get('refresh-history').fire('click');await flush();assert.equal(ui.get('workspace').hidden,false);assert.match(ui.get('notice').textContent,/无权/);
  status=401;ui.get('refresh-history').fire('click');await flush();assert.equal(ui.get('workspace').hidden,true);assert.equal(ui.get('disconnect').hidden,true);await ui.close();
});
test('old 401 JSON rejection cannot disconnect a new login',async()=>{
  const body=deferred();let stall=false,sequence=0;
  const ui=await harness(url=>url.endsWith('config')?ok({mode:'database'}):url.endsWith('login')?ok(auth(`login-${++sequence}`)):url.endsWith('logout')?ok(null,204):stall?{ok:false,status:401,json:()=>body.promise}:ok({items:[]}));
  await ui.login();stall=true;ui.get('refresh-history').fire('click');await flush();ui.get('disconnect').fire('click');stall=false;await ui.login('新用户');
  body.reject(new Error('invalid JSON'));await flush();assert.equal(ui.get('workspace').hidden,false);assert.equal(ui.get('access-error').textContent,'');assert.equal(ui.calls.at(-1).options.headers.Authorization,'Bearer login-2');await ui.close();
});
test('old POST completion does not issue history or select requests with a new token',async()=>{
  const submitted=deferred();let sequence=0;
  const ui=await harness((url,options)=>url.endsWith('config')?ok({mode:'database'}):url.endsWith('login')?ok(auth(`login-${++sequence}`)):url.endsWith('logout')?ok(null,204):options.method==='POST'?submitted.promise:ok({items:[]}));
  await ui.login();ui.get('question').value='9月净销售额';ui.get('reference-date').value='2026-10-23';ui.get('question-form').fire('submit');await flush();
  ui.get('disconnect').fire('click');await ui.login();const count=ui.calls.length;submitted.resolve(ok({query_id:'old-task'}));await flush();
  assert.equal(ui.calls.length,count);assert.equal(ui.get('workspace').hidden,false);assert.equal(ui.get('task-view').hidden,true);await ui.close();
});
test('identity change during POST follow-up history prevents old task selection',async()=>{
  const history=deferred();let hold=false;
  const ui=await harness((url,options)=>url.endsWith('config')?ok({mode:'database'}):url.endsWith('login')?ok(auth()):url.endsWith('logout')?ok(null,204):options.method==='POST'?ok({query_id:'old-task'}):hold?history.promise:ok({items:[]}));
  await ui.login();hold=true;ui.get('question').value='9月净销售额';ui.get('question-form').fire('submit');await flush();ui.get('disconnect').fire('click');hold=false;await ui.login();const count=ui.calls.length;
  history.resolve(ok({items:[{query_id:'old-task',question:'旧身份问题'}]}));await flush();assert.equal(ui.calls.length,count);assert.equal(ui.get('history').childNodes.length,0);await ui.close();
});
test('late logout failure cannot display error over a new login',async()=>{
  const logout=deferred();const ui=await harness(url=>url.endsWith('config')?ok({mode:'database'}):url.endsWith('login')?ok(auth()):url.endsWith('logout')?logout.promise:ok({items:[]}));
  await ui.login();ui.get('disconnect').fire('click');await ui.login();logout.reject(new Error('offline'));await flush();assert.equal(ui.get('access-error').textContent,'');assert.equal(ui.get('workspace').hidden,false);await ui.close();
});
test('failed organization change stays cleared and shows login; config failure offers no token fallback',async()=>{
  const ui=await harness(url=>url.endsWith('config')?ok({mode:'database'}):url.endsWith('login')?ok(auth()):url.endsWith('organization')?ok({code:'identity_forbidden'},403):ok({items:[]}));
  await ui.login();ui.get('organization').value='south';ui.get('organization').fire('change');await flush();assert.equal(ui.get('workspace').hidden,true);assert.equal(ui.get('login-form').hidden,false);assert.equal(ui.get('access-form').hidden,true);await ui.close();
  const unavailable=await harness(()=>{throw new Error('offline');});assert.equal(unavailable.get('login-form').hidden,true);assert.equal(unavailable.get('access-form').hidden,true);assert.match(unavailable.get('auth-loading').textContent,/无法读取/);await unavailable.close();
});
test('development mode is explicit, uses server me identity, and logs out without server revocation',async()=>{
  const ui=await harness(url=>url.endsWith('config')?ok({mode:'local_tokens'}):url.endsWith('me')?ok({...subject(),role:'developer'}):ok({items:[]}));
  assert.equal(ui.get('login-form').hidden,true);assert.equal(ui.get('access-form').hidden,false);assert.match(ui.get('access-mode').textContent,/开发令牌/);
  ui.get('token').value='local-only';ui.get('access-form').fire('submit');await flush();assert.equal(ui.get('token').value,'');assert.equal(ui.get('organization-controls').hidden,true);assert.match(ui.get('connection-label').textContent,/开发身份/);
  ui.get('disconnect').fire('click');await flush();assert.equal(ui.calls.some(call=>call.url.endsWith('logout')),false);assert.equal(ui.get('workspace').hidden,true);await ui.close();
});

test('old audit 401 JSON rejection cannot clear a new login or leak old audit content',async()=>{
  const auditBody=deferred(),stream=deferred();const queryId='11111111-1111-4111-8111-111111111111';let sequence=0;
  const ui=await harness(url=>url.endsWith('config')?ok({mode:'database'}):url.endsWith('login')?ok(auth(`login-${++sequence}`)):url.endsWith('logout')?ok(null,204):url.endsWith('/audit')?{ok:false,status:401,json:()=>auditBody.promise}:url.endsWith('/events')?stream.promise:url.endsWith(queryId)?ok({query_id:queryId,status:'suspended',result_status:'running'}):ok({items:[{query_id:queryId,question:'模拟任务',status:'suspended'}]}));
  await ui.login();ui.get('history').childNodes[0].childNodes[0].fire('click');await flush();const auditCall=ui.calls.find(call=>call.url.endsWith('/audit'));assert.ok(auditCall);assert.equal(auditCall.options.headers.Authorization,'Bearer login-1');assert.ok(ui.get('audit-slot').childNodes.length);
  ui.get('disconnect').fire('click');assert.equal(ui.get('audit-slot').childNodes.length,0);assert.equal(auditCall.options.signal.aborted,true);await ui.login();const count=ui.calls.length;auditBody.reject(new Error('old raw audit error'));await flush();assert.equal(ui.get('workspace').hidden,false);assert.equal(ui.get('audit-slot').childNodes.length,0);assert.equal(ui.get('access-error').textContent,'');assert.equal(ui.calls.length,count);await ui.close();
});

test('organization change aborts audit immediately; late audit success stays outside new organization',async()=>{
  const oldAudit=deferred(),stream=deferred();const queryId='11111111-1111-4111-8111-111111111111';
  const ui=await harness(url=>url.endsWith('config')?ok({mode:'database'}):url.endsWith('login')?ok(auth()):url.endsWith('organization')?ok(auth('second','south')):url.endsWith('/audit')?oldAudit.promise:url.endsWith('/events')?stream.promise:url.endsWith(queryId)?ok({query_id:queryId,status:'cancelled',result_status:'cancelled'}):ok({items:[{query_id:queryId,question:'旧组织任务',status:'cancelled'}]}));
  await ui.login();ui.get('history').childNodes[0].childNodes[0].fire('click');await flush();const auditCall=ui.calls.find(call=>call.url.endsWith('/audit'));assert.ok(auditCall);ui.get('organization').value='south';ui.get('organization').fire('change');assert.equal(auditCall.options.signal.aborted,true);assert.equal(ui.get('audit-slot').childNodes.length,0);await flush();oldAudit.resolve(ok({query_id:queryId,question:'old secret payload'}));await flush();assert.match(ui.get('connection-label').textContent,/华南零售/);assert.equal(ui.get('audit-slot').childNodes.length,0);assert.equal(ui.get('task-view').hidden,true);await ui.close();
});
