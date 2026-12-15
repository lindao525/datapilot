import {followEvents} from './event-stream.js';
import {element,renderResults,businessState,canResume} from './render.js';
import {PendingSubmissions} from './submission.js';
import {createChartLoader,renderChartBundle,cleanupCharts} from './charts.js';
import {createReportController,createReportDownloader,renderReportPanel} from './reports.js';
import {createIdentitySession,assertIdentity} from './identity.js';
import {createAuditController,renderAudit} from './audit.js';

const $ = id => document.getElementById(id);
const terminal = new Set(['completed','clarification_required','unsupported','failed','cancelled']);
const statusNames = {ready:'等待调度',queued:'等待调度',running:'分析中',suspended:'执行已挂起',blocked:'恢复受阻',completed:'已完成',clarification_required:'待补充信息',unsupported:'暂不支持',failed:'分析失败',cancelled:'已取消'};
const stageNames = {started:'任务开始',model_intent:'理解分析问题',semantic_plan:'校验指标与计划',model_sql:'校验查询方案',query_metrics:'查询经营指标',query_sql:'执行受控查询',answer:'生成分析结果',finished:'执行结束',failure:'执行异常',cancelled:'取消已生效',plan_initial:'制定分析计划',select:'选择执行步骤',execute:'执行分析步骤',review:'复核与调整计划',compose:'汇总分析结果'};
const codeMessages = {
  unauthorized:'登录已失效，请重新登录。',invalid_token:'登录已失效，请重新登录。',forbidden:'当前身份无权执行此操作。',
  invalid_credentials:'用户名或密码不正确。',authentication_mode_unavailable:'当前登录入口不可用，请刷新页面。',identity_unavailable:'身份服务暂时不可用，请稍后重试。',
  semantic_access_not_configured:'本地访问配置已失效，连接已断开。请检查服务访问配置后重新连接。',
  queue_disabled:'后台任务尚未启用，请检查本地服务的任务配置。',platform_database_unavailable:'平台数据库当前不可用，请检查本地服务。',queue_unavailable:'任务队列暂时不可用，请稍后刷新。',
  queue_task_not_found:'当前身份无法访问此任务，请从任务台账重新选择。',recovery_not_found:'当前身份无法访问此任务，请从任务台账重新选择。',
  model_budget_exhausted:'模型预算已用尽，本次执行未继续调用模型。',model_budget_uncertain:'存在尚未确认的模型费用，需核验后再执行。',
  model_not_configured:'模型服务尚未配置，请检查本地服务。',model_provider_unavailable:'模型服务暂时不可用。',model_timeout:'模型响应超时，请查看执行轨迹与恢复状态。',
  recovery_binding_changed:'权限或运行配置已变化，当前任务不能直接恢复。',recovery_data_changed:'数据批次已变化，当前任务不能直接恢复。',
  recovery_lease_active:'任务正在执行，请等待当前执行结束。',recovery_not_resumable:'当前状态不支持恢复执行。',
  idempotency_conflict:'此次提交与已有请求不一致，请刷新任务台账核验。',request_validation_error:'提交内容不符合要求，请检查问题与日期。',
  plan_deadline_exceeded:'任务执行时间已达到限制。',plan_cost_limit:'任务已达到费用上限。',plan_model_limit:'任务已达到模型调用上限。',plan_tool_limit:'任务已达到工具调用上限。',
  clarification_required:'请补充分析信息，再创建关联任务。',unsupported:'当前指标或分析范围暂不支持。',
  stream_invalid:'执行轨迹格式异常，请刷新任务状态。',stream_http_error:'执行轨迹连接暂时不可用。',network_error:'连接中断。请先刷新任务台账核对是否已受理，再重试。',
  task_not_clarification:'此任务不处于待澄清状态，请刷新状态。',task_already_terminal:'任务已结束，请刷新查看最终状态。',cancel_requested:'取消请求已提交，等待执行端确认。'
};
let token = '', session = 0, selected = null, current = null, history = [], nextCursor = null, streamController = null;
const controllers = new Set();
const pendingSubmissions = new PendingSubmissions(uuid);
let taskVersion = 0, latestResultSignature = '';
let chartBundle=null,chartFailureKey='';
const audit=createAuditController({request:api,onError:handleError,onChange:state=>{
  const slot=$('audit-slot');if(!slot)return;
  if(!state.queryId){slot.replaceChildren();return;}
  if(state.queryId===selected)renderAudit(slot,state,{refresh:()=>audit.refresh()});
}});
const reportDownloader=createReportDownloader({request:async(url,signal)=>{
  const epoch=session;
  try{
    const response=await fetch(url,{headers:{Authorization:`Bearer ${token}`,Accept:'application/octet-stream'},signal,cache:'no-store',credentials:'same-origin',redirect:'error'});
    if(epoch!==session||signal?.aborted)throw new DOMException('Aborted','AbortError');
    return response;
  }catch(error){assertIdentity(()=>epoch===session&&!signal?.aborted);if(error.name==='AbortError')throw error;throw new ApiError('report_download_failed');}
}});
const reports=createReportController({request:api,pendingSubmissions,onError:handleError,onChange:state=>{
  const slot=$('reports-slot');if(!slot||state.identity?.queryId!==current?.query_id||state.identity?.resultSha256!==current?.result_sha256)return;
  renderReportPanel(slot,state,{generate:()=>reports.generate(),refresh:()=>reports.refresh(),download:(record,file)=>reports.download(record,file,reportDownloader.download)});
}});
function showReports(wrapper){
  const slot=$('reports-slot');if(!slot||businessState(wrapper)!=='completed')return;
  if(!/^[a-f0-9]{64}$/.test(wrapper.result_sha256||'')){reports.reset();reportDownloader.clear();slot.replaceChildren(element('p','reports-error','当前结果缺少可核验的来源摘要，暂不能生成报告。'));return;}
  const identity=reports.snapshot().identity;if(identity&&(identity.queryId!==wrapper.query_id||identity.resultSha256!==wrapper.result_sha256))reportDownloader.clear();
  reports.select(wrapper.query_id,wrapper.result_sha256).catch(handleError);
}
const chartLoader=createChartLoader({
  request:(id,signal)=>api(`/${encodeURIComponent(id)}/charts`,{signal}),
  onLoad:bundle=>{chartBundle=bundle;chartFailureKey='';if(current?.query_id===bundle.query_id&&current?.result_sha256===bundle.result_sha256)showCharts(current);},
  onError:error=>{if([401,403].includes(error.status)||error.code==='semantic_access_not_configured'){handleError(error);return;}if(current){chartFailureKey=`${current.query_id}/${current.result_sha256}`;showCharts(current);}}
});
function showCharts(wrapper){
  const slot=$('charts-slot');if(!slot||businessState(wrapper)!=='completed')return;
  const sha=wrapper.result_sha256;if(!/^[a-f0-9]{64}$/.test(sha||'')){cleanupCharts(slot);slot.replaceChildren(element('p','chart-empty','当前结果尚无可核验的图表摘要，原始结果保留。'));return;}
  if(chartFailureKey===`${wrapper.query_id}/${sha}`){cleanupCharts(slot);slot.replaceChildren(element('p','chart-error','图表暂时无法读取或未通过核验。原始结果与精确数据仍可查看。'));return;}
  if(chartBundle?.query_id===wrapper.query_id&&chartBundle.result_sha256===sha){if(slot.dataset.resultSha!==sha){renderChartBundle(slot,chartBundle,{queryId:wrapper.query_id,resultSha256:sha});slot.dataset.resultSha=sha;}return;}
  if(!slot.childNodes.length)slot.append(element('p','chart-loading','正在读取当前结果的图表与精确数据…'));
  chartLoader.load(wrapper.query_id,sha);
}

class ApiError extends Error { constructor(code,status=0) { super(code); this.code=code; this.status=status; } }
function message(error) {
  if (error.status === 401) return codeMessages.unauthorized;
  if (error.status === 403) return codeMessages.forbidden;
  if (error.status === 404) return codeMessages.queue_task_not_found;
  if (error.status === 422) return codeMessages.request_validation_error;
  return codeMessages[error.code] || (error.status ? `请求未完成（HTTP ${error.status}）。请刷新状态后重试。` : codeMessages.network_error);
}
function notice(value='') { $('notice').textContent=value; $('notice').hidden=!value; }
function abortStream() { streamController?.abort(); streamController=null; }
function clearTask() {
  audit.clear();
  reports.reset();reportDownloader.clear();
  cleanupCharts($('charts-slot'));
  chartLoader.reset();chartBundle=null;chartFailureKey='';
  abortStream(); taskVersion++; selected=null; current=null; latestResultSignature='';
  $('task-view').hidden=true; $('empty-analysis').hidden=false; $('results').replaceChildren(); $('timeline').replaceChildren();
  $('timeline-empty').hidden=false; $('stream-state').textContent='等待任务'; $('reconnect-stream').hidden=true;
  $('clarification-answer').value=''; renderHistory();
}
function resetWorkspace(reason='') {
  reports.clear();reportDownloader.clear();
  token=''; session++; pendingSubmissions.clear(); for (const controller of controllers) controller.abort(); controllers.clear();
  clearTask(); history=[]; nextCursor=null; $('history').replaceChildren(); $('token').value=''; $('question').value='';
  $('password').value='';$('organization-controls').hidden=true;$('organization').replaceChildren();
  $('workspace').hidden=true; $('access').hidden=false; $('disconnect').hidden=true; $('connection-label').textContent='尚未登录';
  $('access-error').textContent=reason; notice();
  for(const id of ['connect','login','create','refresh-history','more-history','refresh-task','resume-task','cancel-task'])$(id).disabled=false;
  $('clarification-form').querySelector('button').disabled=false;
}
const identity=createIdentitySession({onClear:resetWorkspace,onChange:renderIdentity});
function disconnect(reason=''){identity.clear(reason);}
function renderIdentity(state){
  const development=state.mode==='local_tokens';
  $('login-form').hidden=state.mode!=='database';$('access-form').hidden=!development;$('auth-loading').hidden=Boolean(state.mode);
  $('access-mode').textContent=development?'LOCAL DEVELOPMENT / 开发令牌':'ACCOUNT / 组织身份';
  if(!state.identity)return;
  token=state.token;
  const subject=state.identity,roles={org_admin:'组织管理员',analyst:'分析师',viewer:'查看者',developer:'开发身份'};
  $('connection-label').textContent=`${subject.user.username} · ${subject.org.name} · ${roles[subject.role]||'成员'}`;
  $('organization').replaceChildren();
  for(const org of subject.orgs){const option=element('option','',org.name);option.value=org.org_id;option.selected=org.org_id===subject.org.org_id;$('organization').append(option);}
  $('organization-controls').hidden=development;$('organization').disabled=subject.orgs.length<2;
  $('disconnect').textContent=development?'断开开发连接':'退出登录';
}
function handleError(error) {
  if (error.name === 'AbortError') return;
  if (error.status===401 || error.code==='semantic_access_not_configured') { disconnect(message(error)); return; }
  if (error.status === 404) clearTask();
  notice(message(error));
}
async function api(path, {method='GET',body, idempotencyKey,signal}={}) {
  const epoch=session, controller=new AbortController(); controllers.add(controller);
  const abort=()=>controller.abort();if(signal?.aborted)controller.abort();else signal?.addEventListener('abort',abort,{once:true});
  const headers={Authorization:`Bearer ${token}`,Accept:'application/json'};
  if (body !== undefined) headers['Content-Type']='application/json';
  if (idempotencyKey) headers['Idempotency-Key']=idempotencyKey;
  try {
    const response=await fetch(`/api/v1/tasks${path}`,{method,headers,body:body===undefined?undefined:JSON.stringify(body),signal:controller.signal,cache:'no-store',credentials:'same-origin',redirect:'error'});
    assertIdentity(()=>epoch===session&&!controller.signal.aborted);
    let data; try { data=await response.json(); } catch {assertIdentity(()=>epoch===session&&!controller.signal.aborted);throw new ApiError('invalid_response',response.status || 502); }
    assertIdentity(()=>epoch===session&&!controller.signal.aborted);
    if (!response.ok) throw new ApiError(typeof data?.code==='string'?data.code:typeof data?.error?.code==='string'?data.error.code:'request_failed',response.status);
    return data;
  } catch(error) {
    assertIdentity(()=>epoch===session&&!controller.signal.aborted);
    if (error.name==='AbortError' || error instanceof ApiError) throw error;
    throw new ApiError('network_error');
  } finally { controllers.delete(controller);signal?.removeEventListener('abort',abort); }
}
function statusName(value) { return statusNames[value] || '状态待核验'; }
function dateTime(value) { if (!value) return '时间未记录'; const date=new Date(value); return Number.isNaN(date.getTime())?'时间未记录':date.toLocaleString('zh-CN',{month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hour12:false}); }
function renderHistory() {
  $('history').replaceChildren(); $('history-empty').hidden=history.length>0; $('more-history').hidden=!nextCursor;
  for (const item of history) {
    const li=element('li'), button=element('button'); button.type='button'; button.dataset.queryId=item.query_id;
    button.setAttribute('aria-current',String(item.query_id===selected));
    button.append(element('span','history-question',item.question || '分析任务'));
    const meta=element('span','history-meta'); meta.append(element('span','',statusName(businessState(item))),element('time','',dateTime(item.created_at))); button.append(meta);
    button.addEventListener('click',()=>selectTask(item.query_id,item)); li.append(button); $('history').append(li);
  }
}
async function loadHistory(append=false) {
  const epoch=session;
  const result=await api(append&&nextCursor?`?limit=20&before=${encodeURIComponent(nextCursor)}`:'?limit=20');
  assertIdentity(()=>epoch===session);
  const items=Array.isArray(result.items)?result.items:[];
  history=append?[...history,...items.filter(item=>!history.some(existing=>existing.query_id===item.query_id))]:items;
  nextCursor=result.next_cursor || null; renderHistory();
}
function setStreamState(state) {
  const labels={connecting:'连接中',connected:'实时连接',retrying:'正在重连',finished:'记录已同步',stopped:'连接已暂停'};
  $('stream-state').textContent=labels[state] || state;
}
function appendEvent(event) {
  if ($('timeline').querySelector(`[data-sequence="${Number(event.sequence)}"]`)) return;
  const li=element('li'); li.dataset.sequence=String(event.sequence);
  const title=event.code==='cancel_requested'?'取消请求已提交':stageNames[event.stage] || '执行事件';
  li.append(element('span','sequence',event.sequence),element('p','event-title',title),element('time','event-time',dateTime(event.created_at)));
  li.append(element('span','event-code',event.code || event.stage || ''));
  if (event.links && typeof event.links==='object' && Object.keys(event.links).length) {
    const details=element('details','event-links'); details.append(element('summary','','调用关联 ID'));
    for (const key of ['model_call_id','client_call_id','server_call_id']) if (event.links[key]) details.append(element('p','',`${key}: ${event.links[key]}`)); li.append(details);
  }
  $('timeline').append(li); $('timeline-empty').hidden=true;
}
function taskMessage(wrapper) {
  const state=businessState(wrapper);
  if (wrapper.cancellation?.requested_at && !wrapper.cancellation?.acknowledged_at && !terminal.has(state)) return '取消请求已提交，等待执行端确认。任务可能正在完成当前安全步骤。';
  if (state==='cancelled') return '任务已取消；已发生的调用与费用记录仍可核验。';
  if (state==='completed') return '分析已完成。请结合指标口径、期间与核验记录阅读结果。';
  if (state==='clarification_required') return '需要补充信息。补充后会创建新任务，并保留本次记录。';
  if (state==='unsupported') return '当前指标或分析范围暂不支持，请结合任务说明重新提出问题。';
  if (state==='suspended') return '执行已挂起。可恢复同一任务，继续使用已有检查点与调用记录。';
  if (state==='blocked') return codeMessages[wrapper.code] || '执行已阻断，当前任务不能恢复。请核验失败原因后创建新分析。';
  if (wrapper.dispatch?.status==='dead'&&canResume(wrapper)) return '任务投递已停止，可恢复执行并继续使用已有记录。';
  if (state==='ready'||state==='queued') return '任务已受理，等待后台执行。可离开页面后从台账继续查看。';
  if (state==='running') return '后台正在执行。右侧轨迹仅显示服务端已记录的事件。';
  return codeMessages[wrapper.code] || (state==='failed'?'任务执行失败，请查看轨迹与调用证据。':'请查看任务状态与执行证据。');
}
function renderTask(wrapper) {
  if (!wrapper || wrapper.query_id!==selected) return;
  current=wrapper; const meta=history.find(item=>item.query_id===selected),state=businessState(wrapper);
  $('empty-analysis').hidden=true; $('task-view').hidden=false;
  $('task-id').textContent=wrapper.query_id; $('task-title').textContent=wrapper.question || meta?.question || '分析任务';
  $('task-status').textContent=statusName(state); $('task-status').dataset.state=state;
  const reference=wrapper.reference_date || meta?.reference_date;
  $('task-period').textContent=`${reference?`相对日期基准：${reference}`:'日期基准见原任务'}${wrapper.parent_query_id||meta?.parent_query_id?' · 补充信息后的关联分析':''}`;
  $('task-message').textContent=taskMessage(wrapper);
  $('resume-task').hidden=!canResume(wrapper);
  $('cancel-task').hidden=terminal.has(state);
  $('cancel-task').disabled=Boolean(wrapper.cancellation?.requested_at);
  $('cancel-task').textContent=wrapper.cancellation?.requested_at?'取消请求已提交':'取消任务';
  $('clarification-form').hidden=state!=='clarification_required';
  if(state==='clarification_required'&&!$('clarification-answer').value){
    const pending=pendingSubmissions.peek(`/${encodeURIComponent(wrapper.query_id)}/clarifications`);
    if(pending)$('clarification-answer').value=pending.body.answer;
  }
  $('clarification-question').textContent=wrapper.result?.clarification || '请补充明确的指标口径与分析期间。';
  const signature=JSON.stringify([wrapper.status,wrapper.result_status,wrapper.result,wrapper.budget,wrapper.cancellation,wrapper.dispatch]);
  if(signature!==latestResultSignature) { latestResultSignature=signature;cleanupCharts($('charts-slot'));renderResults($('results'),wrapper); }
  showCharts(wrapper);
  showReports(wrapper);
  if (meta) { meta.status=wrapper.status; meta.result_status=state; renderHistory(); }
}
function startStream() {
  abortStream(); if(!selected||!token) return;
  const id=selected, version=taskVersion, epoch=session, controller=new AbortController(); streamController=controller;
  $('reconnect-stream').hidden=true;
  const last=Number($('timeline').lastElementChild?.dataset.sequence || 0);
  const valid=()=>!controller.signal.aborted&&selected===id&&taskVersion===version&&session===epoch;
  followEvents({url:`/api/v1/tasks/${encodeURIComponent(id)}/events`,token,signal:controller.signal,lastEventId:last,
    onState:state=>{if(valid())setStreamState(state);},onProgress:event=>{if(valid())appendEvent(event);},
    onSnapshot:wrapper=>{if(valid()){renderTask(wrapper);audit.refresh();}},onDone:wrapper=>{if(valid()){renderTask(wrapper);audit.refresh({afterPending:true});loadHistory().catch(handleError);}}
  }).catch(error=>{
    if(!valid()||error.name==='AbortError')return;
    if([401,403,404].includes(error.status)||error.code==='semantic_access_not_configured'){handleError(error);return;}
    setStreamState('stopped');$('reconnect-stream').hidden=false;notice(`${message(error)} 可点击“重新连接轨迹”。`);
  });
}
async function selectTask(id, meta={}) {
  const epoch=session;clearTask(); selected=id; const version=taskVersion; notice(); renderHistory();
  $('empty-analysis').hidden=true;$('task-view').hidden=false;$('task-title').textContent=meta.question || '正在读取任务';$('task-id').textContent=id;
  $('task-status').textContent='读取中';$('task-message').textContent='正在读取服务端任务状态。';$('task-period').textContent='';
  $('clarification-form').hidden=true;$('resume-task').hidden=true;$('cancel-task').hidden=true;
  try { const wrapper=await api(`/${encodeURIComponent(id)}`);assertIdentity(()=>epoch===session);if(selected!==id||taskVersion!==version)return false;renderTask(wrapper);audit.select(id).catch(handleError);startStream();return true; }
  catch(error){if(epoch===session&&selected===id&&taskVersion===version)handleError(error);return false;}
}
function uuid() {
  if(globalThis.crypto?.randomUUID)return crypto.randomUUID();
  const bytes=crypto.getRandomValues(new Uint8Array(16));bytes[6]=(bytes[6]&15)|64;bytes[8]=(bytes[8]&63)|128;
  const hex=[...bytes].map(byte=>byte.toString(16).padStart(2,'0')).join('');return `${hex.slice(0,8)}-${hex.slice(8,12)}-${hex.slice(12,16)}-${hex.slice(16,20)}-${hex.slice(20)}`;
}
function validateQuestion(value) {
  if(!value.trim())throw new ApiError('request_validation_error',422);
  if(new TextEncoder().encode(value).length>2000)throw new ApiError('request_validation_error',422);
}
async function busy(button,action) { if(button.disabled)return;const epoch=session;button.disabled=true;try{await action();assertIdentity(()=>epoch===session);}catch(error){if(epoch===session)handleError(error);}finally{if(epoch===session)button.disabled=button.id==='cancel-task'&&Boolean(current?.cancellation?.requested_at);} }

async function establish(action,button,failurePrefix=''){
  const operation=action(),epoch=session;button.disabled=true;
  try{await operation;assertIdentity(()=>epoch===session);await loadHistory();assertIdentity(()=>epoch===session);$('access').hidden=true;$('workspace').hidden=false;$('disconnect').hidden=false;$('question').focus();}
  catch(error){if(epoch===session&&error.name!=='AbortError')disconnect(failurePrefix?`${failurePrefix}${message(error)}`:error.status===401&&identity.snapshot().mode==='database'?'用户名或密码不正确，或账户当前不可用。':message(error));}
  finally{if(epoch===session)button.disabled=false;}
}
$('login-form').addEventListener('submit',event=>{
  event.preventDefault();const username=$('username').value.trim(),password=$('password').value;$('password').value='';
  if(!username||!password)return;
  establish(()=>identity.login({username,password}),$('login'));
});
$('access-form').addEventListener('submit',event=>{
  event.preventDefault();const value=$('token').value.trim();$('token').value='';if(value)establish(()=>identity.connectLocal(value),$('connect'));
});
$('organization').addEventListener('change',()=>{
  const orgId=$('organization').value;
  establish(()=>identity.switchOrganization(orgId),$('login'),'组织切换未完成，请重新登录。');
});
$('disconnect').addEventListener('click',()=>{
  const operation=identity.logout(),epoch=session;
  operation.catch(error=>{if(epoch===session&&error.name!=='AbortError')$('access-error').textContent='本页已退出；服务端会话撤销未确认，请稍后重试登录。';});
});
$('question').addEventListener('input',()=>pendingSubmissions.invalidate(''));
$('reference-date').addEventListener('input',()=>pendingSubmissions.invalidate(''));
$('clarification-answer').addEventListener('input',()=>{if(selected)pendingSubmissions.invalidate(`/${encodeURIComponent(selected)}/clarifications`);});
$('new-task').addEventListener('click',()=>{clearTask();notice();$('question').focus();});
$('use-example').addEventListener('click',()=>{const example='对比 2026 年 9 月与 8 月的净销售额，并按渠道拆分变化。';if($('question').value!==example)pendingSubmissions.invalidate('');$('question').value=example;$('question').focus();});
$('refresh-history').addEventListener('click',()=>busy($('refresh-history'),()=>loadHistory()));
$('more-history').addEventListener('click',()=>busy($('more-history'),()=>loadHistory(true)));
$('question-form').addEventListener('submit',event=>{
  event.preventDefault();busy($('create'),async()=>{
    const epoch=session;
    const question=$('question').value.trim();validateQuestion(question);notice();const reference=$('reference-date').value;
    const pending=pendingSubmissions.capture('',{question,reference_date:reference});
    const wrapper=await api('',{method:'POST',body:pending.body,idempotencyKey:pending.idempotencyKey});
    assertIdentity(()=>epoch===session);await loadHistory();assertIdentity(()=>epoch===session);const chosen=await selectTask(wrapper.query_id,{question,reference_date:reference});assertIdentity(()=>epoch===session);if(chosen)pendingSubmissions.complete(pending);
  });
});
$('refresh-task').addEventListener('click',()=>busy($('refresh-task'),async()=>{const id=selected,version=taskVersion;if(!id)return;const wrapper=await api(`/${encodeURIComponent(id)}`);if(selected===id&&taskVersion===version){notice();renderTask(wrapper);await audit.refresh();}}));
$('resume-task').addEventListener('click',()=>busy($('resume-task'),async()=>{
  const id=selected,version=taskVersion;if(!id)return;const wrapper=await api(`/${encodeURIComponent(id)}/resume`,{method:'POST',body:{}});
  if(selected===id&&taskVersion===version){notice('恢复请求已受理。');renderTask(wrapper);startStream();}
}));
$('cancel-task').addEventListener('click',()=>busy($('cancel-task'),async()=>{
  const id=selected,version=taskVersion;if(!id)return;const wrapper=await api(`/${encodeURIComponent(id)}/cancel`,{method:'POST',body:{}});
  if(selected===id&&taskVersion===version){notice();renderTask(wrapper);startStream();}
}));
$('clarification-form').addEventListener('submit',event=>{
  event.preventDefault();const button=$('clarification-form').querySelector('button');busy(button,async()=>{
    const epoch=session;
    const id=selected,answer=$('clarification-answer').value.trim();if(!id)return;validateQuestion(answer);
    if(new TextEncoder().encode(answer).length>1000)throw new ApiError('request_validation_error',422);
    const endpoint=`/${encodeURIComponent(id)}/clarifications`,pending=pendingSubmissions.capture(endpoint,{answer});
    const wrapper=await api(endpoint,{method:'POST',body:pending.body,idempotencyKey:pending.idempotencyKey});
    assertIdentity(()=>epoch===session);await loadHistory();assertIdentity(()=>epoch===session);const chosen=await selectTask(wrapper.query_id);assertIdentity(()=>epoch===session);if(chosen){pendingSubmissions.complete(pending);notice('已创建关联分析任务，原澄清记录已保留。');}
  });
});
$('reconnect-stream').addEventListener('click',()=>{notice();startStream();});
window.addEventListener('pagehide',()=>disconnect());
window.addEventListener('pageshow',event=>{if(event.persisted)disconnect();});
identity.config().catch(error=>{if(error.name!=='AbortError'){$('auth-loading').textContent='无法读取登录方式，请刷新页面重试。';$('access-error').textContent=message(error);}});
