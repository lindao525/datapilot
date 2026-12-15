// Report indexes are untrusted API data. Credentials remain in app.js memory.
import {element} from './render.js';

const UUID=/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const HASH=/^[0-9a-f]{64}$/;
const VERSION=/^[a-z0-9][a-z0-9.-]{0,79}$/;
const MiB=1024*1024;
const limits={html:8*MiB,csv:8*MiB,evidence:4*MiB,charts:MiB,manifest:2*MiB,svg:MiB};
const names={html:'report.html',csv:'data.csv',evidence:'evidence.json',charts:'charts.json',manifest:'manifest.json'};
const media={html:'text/html; charset=utf-8',csv:'text/csv; charset=utf-8',evidence:'application/json',charts:'application/json',manifest:'application/json',svg:'image/svg+xml'};
const labels={html:'HTML 报告',csv:'CSV 数据',evidence:'溯源 JSON',charts:'图表 JSON',manifest:'清单',svg:'SVG 图表'};
function failure(code='report_index_invalid',status=0){return Object.assign(new Error(code),{code,status});}
function aborted(){return new DOMException('Aborted','AbortError');}
function validDate(value){return typeof value==='string'&&value.length<=40&&/T.*(?:Z|[+-]\d\d:\d\d)$/.test(value)&&Number.isFinite(Date.parse(value));}
export function reportEndpoint(queryId){if(!UUID.test(queryId||''))throw failure();return `/${queryId}/reports`;}
export function reportDownloadPath(queryId,reportId,fileId){
  if(!UUID.test(queryId||'')||!UUID.test(reportId||'')||!(/^(?:html|csv|evidence|charts|manifest|svg-[a-f0-9]{64})$/).test(fileId||''))throw failure();
  return `/api/v1/tasks/${queryId}/reports/${reportId}/files/${fileId}`;
}
export function validateReportFile(file,{queryId,reportId}){
  if(!file||typeof file!=='object'||!Object.hasOwn(limits,file.kind))throw failure();
  const svg=file.kind==='svg';
  if((svg?!/^svg-[a-f0-9]{64}$/.test(file.file_id||''):file.file_id!==file.kind)||
    file.name!==(svg?`chart-${file.file_id.slice(4)}.svg`:names[file.kind])||
    file.media_type!==media[file.kind]||!Number.isSafeInteger(file.size)||file.size<=0||file.size>limits[file.kind]||
    !HASH.test(file.sha256||'')||file.download_url!==reportDownloadPath(queryId,reportId,file.file_id))throw failure();
  return file;
}
export function validateReport(value,{queryId,resultSha256}){
  reportEndpoint(queryId);
  if(!HASH.test(resultSha256||'')||!value||value.query_id!==queryId||!UUID.test(value.report_id||'')||
    value.result_sha256!==resultSha256||!['building','ready','failed'].includes(value.status)||
    !VERSION.test(value.report_version||'')||!VERSION.test(value.chart_version||'')||!validDate(value.created_at)||
    (value.code!==null&&value.code!==undefined&&(typeof value.code!=='string'||!(/^[a-z0-9_]{1,100}$/).test(value.code)))||
    !Array.isArray(value.files)||value.files.length>69)throw failure();
  if(value.finished_at!==null&&value.finished_at!==undefined&&!validDate(value.finished_at))throw failure();
  if(value.status==='ready'){
    if(!validDate(value.finished_at)||!HASH.test(value.chart_sha256||'')||!HASH.test(value.manifest_sha256||''))throw failure();
    const ids=new Set();let total=0;
    for(const file of value.files){validateReportFile(file,{queryId,reportId:value.report_id});if(ids.has(file.file_id))throw failure();ids.add(file.file_id);total+=file.size;}
    if(!['html','csv','evidence','charts','manifest'].every(id=>ids.has(id))||total>34*MiB||value.files.find(f=>f.file_id==='manifest').sha256!==value.manifest_sha256)throw failure();
  }else if(value.files.length||value.status==='failed'&&!validDate(value.finished_at))throw failure();
  return value;
}
export function validateReportList(value,identity){
  if(!value||!Array.isArray(value.items)||value.items.length>20)throw failure();
  const ids=new Set();for(const item of value.items){validateReport(item,identity);if(ids.has(item.report_id))throw failure();ids.add(item.report_id);}
  return value.items;
}
export function reportMessage(error){
  if(error.status===409||['report_file_invalid','report_integrity_failed','report_digest_mismatch'].includes(error.code))return '文件校验失败，下载已停止。已有生成记录保留，可生成新版本。';
  if(error.code==='report_index_invalid')return '报告索引或来源摘要未通过核验，未开放下载。请刷新记录核验。';
  if(error.code==='report_poll_deadline')return '本轮等待已结束，生成状态尚待核验。点击“刷新记录”读取实际状态。';
  if(error.code==='report_download_failed')return '报告下载未完成，请刷新记录后重试。';
  return '报告请求未完成。请刷新记录核对，再重试生成请求。';
}
const pause=(ms,signal)=>new Promise((resolve,reject)=>{const done=()=>{signal.removeEventListener('abort',cancel);resolve();};const timer=setTimeout(done,ms);const cancel=()=>{clearTimeout(timer);reject(aborted());};if(signal.aborted)cancel();else signal.addEventListener('abort',cancel,{once:true});});
async function readBytes(response,max,check){
  if(!response.body?.getReader)throw failure('report_download_failed');
  const reader=response.body.getReader(),chunks=[];let size=0;
  try{while(true){check();const {done,value}=await reader.read();check();if(done)break;size+=value.byteLength;if(size>max)throw failure('report_digest_mismatch',409);chunks.push(value);}}
  finally{await reader.cancel().catch(()=>{});}
  const bytes=new Uint8Array(size);let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.byteLength;}return bytes;
}

// GET operations never create reports. A lost POST response reuses PendingSubmissions.
export function createReportController({request,pendingSubmissions,onChange=()=>{},onError=()=>{},wait=pause,maxPolls=60,deadlineMs=60000,schedule=setTimeout,cancel=clearTimeout}){
  let identity=null,epoch=0,controller=null,loaded=false;
  let state={items:[],loading:false,generating:false,downloading:null,error:'',pending:false};
  const accepted=new Map();
  const emit=()=>onChange({...state,identity});
  const active=(version)=>version===epoch&&identity&&!controller.signal.aborted;
  const endpoint=()=>reportEndpoint(identity.queryId);
  function reset(){controller?.abort();controller=null;epoch++;identity=null;loaded=false;state={items:[],loading:false,generating:false,downloading:null,error:'',pending:false};}
  function reportError(error,version){if(!active(version)||error.name==='AbortError')return;if([401,403,404].includes(error.status)||error.code==='semantic_access_not_configured'){onError(error);return;}state.error=reportMessage(error);emit();}
  function reconcilePending(){
    const match=accepted.get(endpoint());
    if(match&&state.items.some(item=>item.report_id===match.reportId&&item.status!=='building')){pendingSubmissions.complete(match.pending);accepted.delete(endpoint());}
    state.pending=Boolean(pendingSubmissions.peek(endpoint()));
  }
  async function list(version,signal=controller.signal){
    const data=await request(endpoint(),{signal});if(!active(version)||signal.aborted)throw aborted();
    const items=validateReportList(data,identity);state.items=items;loaded=true;reconcilePending();return items;
  }
  async function refresh(){
    if(!identity||state.loading||state.generating)return;
    const version=epoch;state.loading=true;state.error='';emit();
    try{await list(version);}catch(error){reportError(error,version);}finally{if(active(version)){state.loading=false;emit();}}
  }
  async function select(queryId,resultSha256){
    if(identity?.queryId===queryId&&identity?.resultSha256===resultSha256){emit();return;}
    reset();reportEndpoint(queryId);if(!HASH.test(resultSha256||''))throw failure();
    identity={queryId,resultSha256};controller=new AbortController();state.pending=Boolean(pendingSubmissions.peek(endpoint()));emit();await refresh();
  }
  async function generate(){
    if(!identity||state.generating||state.loading)return;
    const version=epoch,path=endpoint(),pending=pendingSubmissions.capture(path,{});
    const operation=new AbortController(),parentSignal=controller.signal,abort=()=>operation.abort();let timedOut=false;
    parentSignal.addEventListener('abort',abort,{once:true});
    const timer=schedule(()=>{timedOut=true;operation.abort();},deadlineMs);
    state.generating=true;state.pending=true;state.error='';emit();
    try{
      let record=await request(path,{method:'POST',body:pending.body,idempotencyKey:pending.idempotencyKey,signal:operation.signal});
      if(!active(version))return;if(operation.signal.aborted)throw aborted();validateReport(record,identity);accepted.set(path,{reportId:record.report_id,pending});
      state.items=[record,...state.items.filter(item=>item.report_id!==record.report_id)].slice(0,20);emit();
      for(let count=0;record.status==='building'&&count<maxPolls;count++){
        await wait(1000,operation.signal);if(!active(version))return;if(operation.signal.aborted)throw aborted();
        const next=await request(`${path}/${record.report_id}`,{signal:operation.signal});if(!active(version))return;if(operation.signal.aborted)throw aborted();
        validateReport(next,identity);if(next.report_id!==record.report_id)throw failure();record=next;
        state.items=[record,...state.items.filter(item=>item.report_id!==record.report_id)].slice(0,20);emit();
      }
      await list(version,operation.signal);if(record.status==='building')state.error=reportMessage(failure('report_poll_deadline'));
    }catch(error){reportError(timedOut?failure('report_poll_deadline'):error,version);}finally{cancel(timer);parentSignal.removeEventListener('abort',abort);if(active(version)){state.generating=false;state.pending=Boolean(pendingSubmissions.peek(path));emit();}}
  }
  async function download(record,file,downloadFile){
    if(!identity||state.downloading)return;
    const version=epoch;try{
      validateReport(record,identity);if(record.status!=='ready'||!record.files.includes(file)||!state.items.some(item=>item===record))throw failure();
      state.downloading=`${record.report_id}/${file.file_id}`;state.error='';emit();
      await downloadFile(record,file,{...identity,signal:controller.signal,valid:()=>active(version)});
    }catch(error){reportError(error,version);}finally{if(active(version)){state.downloading=null;emit();}}
  }
  return {select,refresh,generate,download,reset,clear(){reset();accepted.clear();},snapshot:()=>({...state,identity,loaded})};
}

// Verify bounded bytes before creating a Blob URL; never navigate to report HTML.
export function createReportDownloader({request,cryptoApi=globalThis.crypto,urlApi=globalThis.URL,documentApi=globalThis.document,schedule=setTimeout,cancel=clearTimeout}){
  const urls=new Map();
  const revoke=url=>{if(urls.has(url)){const timer=urls.get(url);if(timer!==null)cancel(timer);urls.delete(url);urlApi.revokeObjectURL(url);}};
  const clear=()=>{for(const url of [...urls.keys()])revoke(url);};
  async function download(record,file,{queryId,resultSha256,signal,valid=()=>true}){
    validateReport(record,{queryId,resultSha256});validateReportFile(file,{queryId,reportId:record.report_id});
    if(record.status!=='ready'||!record.files.includes(file))throw failure();
    const check=()=>{if(signal?.aborted||!valid())throw aborted();};check();
    const response=await request(file.download_url,signal);check();
    if(!response.ok){let code='report_download_failed';try{const bytes=await readBytes(response,64*1024,check),data=JSON.parse(new TextDecoder().decode(bytes));code=data.code||data.error?.code||code;}catch(error){if(error.name==='AbortError')throw error;}throw failure(code,response.status);}
    const length=response.headers.get('Content-Length');
    if(length!==null&&(!/^\d+$/.test(length)||Number(length)!==file.size)){await response.body?.cancel().catch(()=>{});throw failure('report_digest_mismatch',409);}
    const bytes=await readBytes(response,Math.min(file.size,limits[file.kind]),check);
    if(bytes.byteLength!==file.size)throw failure('report_digest_mismatch',409);
    const digest=[...new Uint8Array(await cryptoApi.subtle.digest('SHA-256',bytes))].map(byte=>byte.toString(16).padStart(2,'0')).join('');check();
    if(digest!==file.sha256)throw failure('report_digest_mismatch',409);
    const blob=new Blob([bytes],{type:file.media_type}),url=urlApi.createObjectURL(blob);urls.set(url,null);
    try{
      check();
      // No credentials, source HTML or arbitrary filename enters this link.
      const link=documentApi.createElement('a');link.href=url;link.download=`datapilot-${record.report_id}-${file.name}`;link.hidden=true;
      try{documentApi.body.append(link);link.click();}finally{link.remove();}
      urls.set(url,schedule(()=>revoke(url),30000));
    }catch(error){revoke(url);throw error;}
  }
  return {download,clear};
}

function row(dl,label,value,mono=false){dl.append(element('dt','',label),element('dd',mono?'mono':'',value??'—'));}
const timestamp=value=>new Date(value).toLocaleString('zh-CN',{year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false});
export function renderReportPanel(target,state,{generate,refresh,download}){
  target.replaceChildren();target.className='reports-panel';
  const head=element('div','reports-heading'),title=element('div');title.append(element('p','eyebrow','REPORT / 分析归档'),element('h3','','报告生成记录'));
  const actions=element('div','reports-actions'),make=element('button','secondary',state.generating?'正在生成…':state.pending?'重试生成请求':'生成新版本');
  make.type='button';make.id='generate-report';make.disabled=state.generating||state.loading;make.addEventListener('click',generate);
  const reload=element('button','quiet','刷新记录');reload.type='button';reload.id='refresh-reports';reload.disabled=state.loading||state.generating;reload.addEventListener('click',refresh);actions.append(make,reload);head.append(title,actions);target.append(head);
  target.append(element('p','reports-intro','将当前结果生成为离线 HTML 报告、CSV 与溯源文件。生成不新增模型调用；每次明确生成均保留独立版本。'));
  const status=element('p',state.error?'reports-error':'reports-status',state.error|| (state.generating?'服务端正在生成，按实际记录核验状态。':state.loading?'正在读取生成记录…':state.items.length?'文件下载前会核验字节数与 SHA-256。':'尚无报告记录，点击“生成新版本”保存当前分析。'));
  status.setAttribute('role','status');status.setAttribute('aria-live','polite');target.append(status);
  const records=element('ol','report-records');
  for(const record of state.items){
    const item=element('li','report-record');item.dataset.reportId=record.report_id;
    const heading=element('div','report-record-heading'),name=element('strong','',record.status==='ready'?'可下载版本':record.status==='failed'?'生成失败':'生成中');
    heading.append(name,element('time','',timestamp(record.created_at)));item.append(heading);
    item.append(element('p','mono report-id',record.report_id));
    const detail=element('details','report-source');detail.append(element('summary','','版本与来源摘要'));const dl=element('dl');
    row(dl,'报告版本',record.report_version,true);row(dl,'图表版本',record.chart_version,true);row(dl,'结果 SHA-256',record.result_sha256,true);
    if(record.chart_sha256)row(dl,'图表 SHA-256',record.chart_sha256,true);if(record.manifest_sha256)row(dl,'清单 SHA-256',record.manifest_sha256,true);
    if(record.finished_at)row(dl,'完成时间',timestamp(record.finished_at));detail.append(dl);item.append(detail);
    if(record.status==='failed')item.append(element('p','reports-error',`此版本生成失败（${record.code||'原因待核验'}）。可生成新版本，其他已完成版本仍可下载。`));
    if(record.status==='ready'){
      const files=element('div','report-files'),svg=element('details','report-svg');svg.append(element('summary','',`SVG 图表（${record.files.filter(f=>f.kind==='svg').length}）`));
      const addFile=(parent,file)=>{
        const fileRow=element('div','report-file'),button=element('button','quiet report-download',state.downloading===`${record.report_id}/${file.file_id}`?'校验并下载中…':`下载${labels[file.kind]}`);button.type='button';button.dataset.fileId=file.file_id;button.disabled=Boolean(state.downloading);button.addEventListener('click',()=>download(record,file));
        const meta=element('div','report-file-meta');meta.append(element('span','mono report-file-name',file.name),element('span','report-size',`${file.size.toLocaleString('zh-CN')} 字节`));
        const hash=element('code','report-file-hash',`SHA-256 ${file.sha256}`);fileRow.append(button,meta,hash);parent.append(fileRow);
      };
      for(const file of record.files)file.kind==='svg'?addFile(svg,file):addFile(files,file);item.append(files);if(record.files.some(f=>f.kind==='svg'))item.append(svg);
    }records.append(item);
  }target.append(records);
}
