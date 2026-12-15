import assert from 'node:assert/strict';
import {test} from 'node:test';
import {validateAudit,formatMicro,createAuditController,renderAudit} from './audit.js';

const id='11111111-1111-4111-8111-111111111111',other='22222222-2222-4222-8222-222222222222';
const at='2026-10-26T01:02:03+00:00';
const limits={events:200,spans:512,model_calls:100,tool_calls:100,attempts:100,dispatches:100,reports:50,operations:200};
function fixture(queryId=id){return {version:'audit.v1',query_id:queryId,trace_id:queryId.replaceAll('-',''),as_of:at,coverage:{kind:'legacy_facts_only',limits:{...limits},truncated:Object.fromEntries(Object.keys(limits).map(key=>[key,false])),notes:['trace_id_is_correlation_only','no_inferred_durations','model_cost_from_budget_ledger_only','model_cost_is_displayed_linked_calls_only','historical_facts_without_spans']},summary:{status:'suspended',result_status:'running',started_at:at,finished_at:null,model_cost:{currency:'CNY',unit:'micro_CNY',calls:1,known_actual_micro:0,reserved_micro:1000001,uncertain_reserved_micro:0,unknown_actual_calls:1,input_tokens_known:0,output_tokens_known:0,unknown_input_token_calls:1,unknown_output_token_calls:1}},spans:[],events:[],model_calls:[{call_id:other,state:'uncertain',code:'model_timeout',estimated_micro:1000001,actual_micro:null,input_tokens:null,output_tokens:null,overrun:false,created_at:at,settled_at:null}],tool_calls:[],attempts:[],dispatches:[],reports:[],integrity:{ok:true,codes:[]}};}
const span=()=>({span_id:other,parent_span_id:null,kind:'node',name:'execute',status:'open',code:null,started_at:at,ended_at:null,duration_ms:null,attempt_id:null,dispatch_id:null,report_id:null,model_call_id:null,client_call_id:null,server_call_id:null,fence:null,claim_version:null});
const deferred=()=>{let resolve,reject;const promise=new Promise((yes,no)=>{resolve=yes;reject=no;});return {promise,resolve,reject};};
class Node{constructor(tag=''){this.tag=tag;this.childNodes=[];this.attributes={};this.listeners={};this._text='';}set textContent(value){this._text=String(value);this.childNodes=[];}get textContent(){return this._text;}append(...children){this.childNodes.push(...children);}replaceChildren(...children){this.childNodes=children;this._text='';}setAttribute(key,value){this.attributes[key]=value;}addEventListener(key,fn){this.listeners[key]=fn;}}
const text=node=>[node.textContent,...node.childNodes.map(text)].join(' ');
function rendered(audit){globalThis.document={createElement:tag=>new Node(tag)};const node=new Node();renderAudit(node,{queryId:id,audit,loading:false,error:''});return text(node);}

test('fixed projection preserves unknown cost/token and exact integer-string micro amounts',()=>{
  const raw=fixture();raw.summary.model_cost.known_actual_micro='9007199254740993123456';const audit=validateAudit(raw,id);
  assert.equal(audit.summary.model_cost.known_actual_micro,'9007199254740993123456');assert.equal(audit.model_calls[0].actual_micro,null);
  assert.equal(formatMicro('9007199254740993123456'),'9007199254740993.123456 元');assert.equal(formatMicro(1),'0.000001 元');assert.equal(formatMicro(null),'未确认');
  const output=rendered(audit);assert.match(output,/已知实际费用/);assert.match(output,/未确认/);assert.match(output,/历史事件仅证明发生顺序/);assert.match(output,/仅覆盖本次展示/);
});
test('schema rejects unsafe numbers, negative/nonfinite duration, malformed identifiers and oversized arrays',()=>{
  for(const mutate of [v=>v.summary.model_cost.calls=Number.MAX_SAFE_INTEGER+1,v=>v.summary.model_cost.known_actual_micro=-1,v=>v.summary.model_cost.unit='yuan',v=>v.trace_id='a'.repeat(32),v=>v.spans=[{...span(),duration_ms:Infinity}],v=>v.spans=[{...span(),duration_ms:-1}],v=>v.spans=[{...span(),name:'arbitrary_secret'}],v=>v.events=Array(201).fill({}),v=>v.coverage.limits.events=1000000]){const value=fixture();mutate(value);assert.throws(()=>validateAudit(value,id),{code:'audit_invalid'});}
});
test('unknown properties, unknown notes and business codes never expose raw payload or sensitive text',()=>{
  const value=fixture(),secret='never_expose_raw_secret';value.question=secret;value.sql=secret;value.prompt=secret;value.rawerror=secret;value.token=secret;value.summary.database_url=secret;value.model_calls[0].provider_request_id=secret;value.model_calls[0].code=secret;value.coverage.notes.push(secret);value.integrity.codes.push(secret);value.integrity.ok=false;
  const audit=validateAudit(value,id);assert.equal(audit.question,undefined);assert.equal(audit.model_calls[0].provider_request_id,undefined);assert.equal(audit.model_calls[0].code,'unrecognized_code');const output=rendered(audit);assert.equal(output.includes(secret),false);assert.match(output,/未识别的规范代码/);assert.match(output,/需要核验/);
  value.model_calls[0].code='<img src=x onerror=alert(1)>';assert.throws(()=>validateAudit(value,id),{code:'audit_invalid'});
});
test('failed, cancelled and suspended tasks render audit with actual node duration or explicit unknown',()=>{
  for(const state of ['failed','cancelled','suspended']){const value=fixture();value.summary.status=state;value.coverage.kind='partial';value.spans=[span(),{...span(),span_id:id,status:'success',duration_ms:12.345,ended_at:at}];const output=rendered(validateAudit(value,id));assert.match(output,/执行审计/);assert.match(output,/12.345 ms/);assert.match(output,/未确认/);assert.match(output,/实际节点与调用区间/);}
});
test('MCP shows client/server correlation and truthful open duration, dispatch and report facts',()=>{
  const value=fixture();value.tool_calls=[{client_call_id:other,server_call_id:null,tool:'query_metrics',status:'open',category:'state',code:'started',dispatched:false,uncertain:true,elapsed_ms:null,started_at:at,finished_at:null,duration_basis:'mcp_client_including_validation_and_audit'}];value.dispatches=[{dispatch_id:other,generation:1,status:'processing',publish_count:1,delivery_count:1,last_code:null,created_at:at,updated_at:at,finished_at:null}];value.reports=[{report_id:other,status:'failed',code:'report_render_failed',attempt_count:1,created_at:at,finished_at:at}];const output=rendered(validateAudit(value,id));assert.match(output,/Client ID/);assert.match(output,/Server ID/);assert.match(output,/客户端校验及审计/);assert.match(output,/报告生成事实/);assert.match(output,/不推算单次投递耗时/);
});
test('controller performs only GET-shaped reads; repeated selection and concurrent refresh are singleflight',async()=>{
  const first=deferred(),calls=[];const controller=createAuditController({request:(path,options)=>{calls.push({path,options});return first.promise;}});const selected=controller.select(id);const refreshed=controller.refresh();controller.select(id);assert.equal(calls.length,1);assert.equal(calls[0].path,`/${id}/audit`);assert.equal(calls[0].options.method,undefined);first.resolve(fixture());await Promise.all([selected,refreshed]);assert.equal(controller.snapshot().audit.query_id,id);await controller.select(id);assert.equal(calls.length,1);await controller.refresh();assert.equal(calls.length,2);controller.clear();assert.equal(controller.snapshot().audit,null);
});
test('clear or task switch aborts old read and discards late old data and old 401 errors',async()=>{
  const old=deferred(),calls=[],errors=[];const controller=createAuditController({request:(path,options)=>{calls.push({path,options});return calls.length===1?old.promise:Promise.resolve(fixture(other));},onError:error=>errors.push(error)});const first=controller.select(id);await controller.select(other);assert.equal(calls[0].options.signal.aborted,true);old.reject(Object.assign(new Error('old401'),{status:401}));await first;assert.equal(controller.snapshot().audit.query_id,other);assert.equal(errors.length,0);controller.clear();assert.equal(calls[1].options.signal.aborted,true);
});
test('current 401/403/404 invokes app boundary; invalid schema clears previous audit without raw error',async()=>{
  for(const status of [401,403,404]){const errors=[],controller=createAuditController({request:async()=>{throw Object.assign(new Error('sensitive-error'),{status});},onError:error=>errors.push(error)});await controller.select(id);assert.equal(errors[0].status,status);assert.equal(controller.snapshot().audit,null);assert.equal(controller.snapshot().error.includes('sensitive-error'),false);}
  let invalid=false;const controller=createAuditController({request:async()=>invalid?{question:'secret'}:fixture()});await controller.select(id);invalid=true;await controller.refresh();assert.equal(controller.snapshot().audit,null);assert.match(controller.snapshot().error,/未通过核验/);
});

test('terminal update queues one trailing read while a previous snapshot is in flight',async()=>{
  const first=deferred(),second=deferred();let calls=0,inFlight=0,maxInFlight=0;
  const controller=createAuditController({request:async()=>{calls++;inFlight++;maxInFlight=Math.max(maxInFlight,inFlight);const value=await (calls===1?first.promise:second.promise);inFlight--;return value;}});
  const initial=controller.select(id);controller.refresh({afterPending:true});controller.refresh({afterPending:true});assert.equal(calls,1);first.resolve(fixture());await new Promise(resolve=>setImmediate(resolve));assert.equal(calls,2);const terminal=fixture();terminal.summary.status='completed';terminal.summary.result_status='completed';second.resolve(terminal);await initial;assert.equal(maxInFlight,1);assert.equal(controller.snapshot().audit.summary.status,'completed');assert.equal(controller.snapshot().loading,false);
});
