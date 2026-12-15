/** Real Chromium/UI acceptance. Credentials are read only from a private access file. */
import fs from 'node:fs';
import path from 'node:path';
import {createRequire} from 'node:module';

const argv=process.argv.slice(2), option=(name,fallback)=>{const i=argv.indexOf(name);return i<0?fallback:argv[i+1];};
const mode=option('--mode','inspect'), base=new URL(option('--base-url','http://127.0.0.1:8000'));
const data=path.resolve(process.env.DATAPILOT_DATA_DIR || 'D:/Project/cr/datapilot/data');
const output=path.resolve(option('--output',path.join(data,'verification/16-browser-inspect.json')));
const validModes=new Set(['inspect','normal','clarify','queued-cancel']);
const normal='查询2026年9月按渠道分组的净销售额。仅执行一个查询步骤，展示各渠道净销售额与合计事实，不推断因果。';
const supplement='请查询2026年9月按渠道分组的净销售额，仅执行一个查询步骤，展示渠道与合计事实。';
const report={mode,started_at:new Date().toISOString(),submissions:[],stream_requests:[],page_error_count:0,console_error_count:0,expected_console_transport_error_count:0,expected_transport_failure_count:0,external_requests_blocked:0};
const stage=value=>{report.stage=value;save();};
function check(value,code){if(!value)throw new Error(code);}
function save(){fs.mkdirSync(path.dirname(output),{recursive:true});const tmp=output+'.pending';fs.writeFileSync(tmp,JSON.stringify(report,null,2)+'\n');fs.renameSync(tmp,output);}
let context;
try {
  check(validModes.has(mode),'invalid_mode');
  check(base.protocol==='http:'&&base.hostname==='127.0.0.1'&&!base.username&&!base.password&&!base.search,'loopback_only');
  check(path.relative(path.join(data,'verification'),output)&&!path.relative(path.join(data,'verification'),output).startsWith('..'),'output_outside_verification');
  check(data.slice(0,2).toUpperCase()==='D:','data_must_be_on_d_drive');
  process.env.PLAYWRIGHT_BROWSERS_PATH ||= path.join(data,'cache/ms-playwright');
  process.env.TEMP=process.env.TMP=path.join(data,'tmp');fs.mkdirSync(process.env.TEMP,{recursive:true});
  const runtime=process.env.DATAPILOT_PLAYWRIGHT_MODULE || 'C:/Users/31129/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright';
  const require=createRequire(import.meta.url), {chromium}=require(runtime), version=require(path.join(runtime,'package.json')).version;
  check(version==='1.62.1','unexpected_playwright_version');report.playwright_version=version;
  const privateFile=process.env.DATAPILOT_SEMANTIC_ACCESS_FILE;check(privateFile,'private_access_file_required');
  const access=JSON.parse(fs.readFileSync(privateFile,'utf8').replace(/^\uFEFF/,''));
  const principal=process.env.DATAPILOT_BROWSER_PRINCIPAL || 'local-reference';
  let credential=access.principals.find(item=>item.scope.principal_id===principal)?.token;
  check(typeof credential==='string'&&credential.length>=32,'private_principal_not_found');
  const privateBearer=credential;
  const profile=fs.mkdtempSync(path.join(data,'tmp/16-browser-'));
  stage('launch_browser');
  context=await chromium.launchPersistentContext(profile,{headless:true,viewport:{width:1440,height:1000},serviceWorkers:'block',args:['--disable-background-networking','--disable-component-update','--no-first-run']});
  report.browser_version=context.browser()?.version() || 'persistent Chromium';
  const page=context.pages()[0] || await context.newPage();page.setDefaultTimeout(30000);
  let droppedCreateRequest=null;
  page.on('pageerror',()=>report.page_error_count++);
  page.on('requestfailed',request=>{if(request===droppedCreateRequest)report.expected_transport_failure_count++;});
  page.on('console',entry=>{
    if(entry.type()!=='error')return;
    // Only the exact deliberately aborted endpoint and Chromium failure code
    // are expected. Never retain console text, URLs, tokens or headers.
    const location=entry.location().url;
    if(mode==='queued-cancel'&&report.lost_post&&location===new URL('/api/v1/tasks',base).href&&entry.text()==='Failed to load resource: net::ERR_FAILED')report.expected_console_transport_error_count++;
    else report.console_error_count++;
  });
  await context.route('**/*',route=>{const url=new URL(route.request().url());if(url.origin!==base.origin){report.external_requests_blocked++;return route.abort();}return route.continue();});
  page.on('request',request=>{if(new URL(request.url()).pathname.endsWith('/events'))report.stream_requests.push({query_id:new URL(request.url()).pathname.split('/').at(-2),last_event_id:request.headers()['last-event-id'] || null});});
  // Deliberately close one actual response after its first progress frame. The
  // application must reconnect to the real API with Last-Event-ID; no data is mocked.
  await page.addInitScript(()=>{
    const original=window.fetch;window.__stage16Cut=false;
    window.fetch=async(...args)=>{
      const response=await original(...args);
      if(!String(args[0]).endsWith('/events')||window.__stage16Cut||!response.ok||!response.body)return response;
      const reader=response.body.getReader();let held='';const decoder=new TextDecoder(),encoder=new TextEncoder();
      const body=new ReadableStream({async pull(controller){
        if(window.__stage16Cut){controller.close();return;}
        while(true){const part=await reader.read();if(part.done){controller.enqueue(encoder.encode(held));controller.close();return;}
          held+=decoder.decode(part.value,{stream:true});const match=/event: progress\r?\n[\s\S]*?\r?\n\r?\n/.exec(held);
          if(match){controller.enqueue(encoder.encode(held.slice(0,match.index+match[0].length)));window.__stage16Cut=true;await reader.cancel();controller.close();return;}
        }
      },cancel(){return reader.cancel();}});
      return new Response(body,{status:response.status,headers:response.headers});
    };
  });
  const pending=[];
  if(mode==='queued-cancel')await page.route(new URL('/api/v1/tasks',base).href,async route=>{
    const request=route.request();
    if(request.method()!=='POST'||droppedCreateRequest)return route.continue();
    droppedCreateRequest=request;
    // Commit the real API admission before dropping only its browser reply.
    // No Worker exists in this mode, so this fault cannot send a model request.
    const response=await route.fetch({maxRetries:0}),wrapper=await response.json();
    check(response.status()===202&&typeof wrapper.query_id==='string','lost_reply_admission_not_accepted');
    const submission={path:'/api/v1/tasks',body:request.postDataJSON(),idempotency_key:request.headers()['idempotency-key'] || null,http_status:response.status(),wrapper,response_lost:true};
    report.lost_post=submission;report.submissions.push(submission);save();
    await route.abort('failed');
  });
  page.on('response',response=>{
    const request=response.request(),url=new URL(response.url());
    if(request===droppedCreateRequest||request.method()!=='POST'||!url.pathname.startsWith('/api/v1/tasks'))return;
    const work=(async()=>{const body=request.postDataJSON(),wrapper=await response.json();
      report.submissions.push({path:url.pathname,body,idempotency_key:request.headers()['idempotency-key'] || null,http_status:response.status(),wrapper});save();})();pending.push(work);
  });
  stage('navigate_workbench');const navigation=await page.goto(new URL('/workbench',base).href,{waitUntil:'networkidle'});
  check(navigation.status()===200,'workbench_http_status');
  report.csp=Boolean(navigation.headers()['content-security-policy']?.includes("script-src 'self'"));
  stage('connect_workbench');await page.locator('#token').fill(credential);credential='';await page.locator('#connect').click();await page.locator('#workspace').waitFor({state:'visible'});
  check(await page.locator('#token').inputValue()==='','token_input_not_cleared');
  async function waitState(state){await page.waitForFunction(expected=>document.querySelector('#task-status')?.dataset.state===expected,state,{timeout:250000});}
  async function submit(question){await page.locator('#new-task').click();await page.locator('#question').fill(question);await page.locator('#reference-date').fill('2026-10-23');await page.locator('#create').click();await page.locator('#task-view').waitFor({state:'visible'});}
  async function select(queryId){
    check(/^[0-9a-f-]{36}$/.test(queryId),'invalid_query_id');
    while(await page.locator(`#history button[data-query-id="${queryId}"]`).count()===0){check(await page.locator('#more-history').isVisible(),'query_not_in_visible_history');await page.locator('#more-history').click();await page.waitForTimeout(100);}
    await page.locator(`#history button[data-query-id="${queryId}"]`).click();await page.waitForFunction(id=>document.querySelector('#task-id')?.textContent===id,queryId);
  }
  stage('exercise_ui');
  if(mode==='inspect'){const id=option('--query-id');check(id,'inspect_query_id_required');await select(id);await page.waitForFunction(()=>document.querySelector('#task-status')?.dataset.state);}
  if(mode==='normal'){await submit(normal);await waitState('completed');}
  if(mode==='clarify'){
    await submit('查询销售额');await waitState('clarification_required');
    report.parent_query_id=await page.locator('#task-id').textContent();
    const parentResponse=await context.request.get(new URL(`/api/v1/tasks/${report.parent_query_id}`,base).href,{headers:{Authorization:`Bearer ${privateBearer}`}});
    check(parentResponse.status()===200,'parent_snapshot_unavailable');report.parent_before=await parentResponse.json();save();
    await page.locator('#clarification-answer').fill(supplement);await page.locator('#clarification-form button').click();
    await page.waitForFunction(id=>document.querySelector('#task-id')?.textContent!==id,report.parent_query_id);await waitState('completed');
    report.child_query_id=await page.locator('#task-id').textContent();save();
  }
  if(mode==='queued-cancel'){
    stage('commit_then_drop_admission_reply');
    await page.locator('#new-task').click();await page.locator('#question').fill(normal);await page.locator('#reference-date').fill('2026-10-23');await page.locator('#create').click();
    await page.waitForFunction(()=>!document.querySelector('#notice').hidden&&document.querySelector('#notice').textContent==='连接中断。请先刷新任务台账核对是否已受理，再重试。'&&!document.querySelector('#create').disabled);
    check(Boolean(report.lost_post),'lost_reply_not_captured');report.network_error_visible=true;save();
    check(await page.locator('#question').inputValue()===normal,'lost_reply_question_changed');
    // Click the unchanged submission. No fill/input event may invalidate its key.
    stage('retry_same_pending_submission');await page.locator('#create').click();await page.locator('#task-view').waitFor({state:'visible'});
    await page.waitForFunction(id=>document.querySelector('#task-id')?.textContent===id,report.lost_post.wrapper.query_id);
    await Promise.all(pending);
    const creations=report.submissions.filter(item=>item.path==='/api/v1/tasks');
    check(creations.length===2,'lost_reply_creation_attempt_count');
    const [first,second]=creations;
    check(first.idempotency_key&&first.idempotency_key===second.idempotency_key,'lost_reply_idempotency_key_changed');
    check(first.wrapper.query_id===second.wrapper.query_id&&JSON.stringify(first.body)===JSON.stringify(second.body),'lost_reply_duplicate_task');
    check(await page.locator(`#history button[data-query-id="${first.wrapper.query_id}"]`).count()===1,'lost_reply_duplicate_history_row');
    report.lost_reply_recovered={same_idempotency_key:true,same_query_id:true,same_body:true,creation_requests:2,distinct_query_ids:1,history_rows:1};save();
    await page.locator('#cancel-task').waitFor({state:'visible'});await page.locator('#cancel-task').click();await waitState('cancelled');
  }
  report.query_id=await page.locator('#task-id').textContent();report.final_ui_state=await page.locator('#task-status').getAttribute('data-state');
  stage('verify_stream');
  // A deliberate transport closure is replayed without duplicate event rows.
  await page.waitForFunction(()=>document.querySelector('#stream-state')?.textContent==='记录已同步',{},{timeout:30000});
  report.transport_cut=await page.evaluate(()=>window.__stage16Cut);
  report.resume_last_event_id=report.stream_requests.some(request=>Number(request.last_event_id)>0);
  const sequences=await page.locator('#timeline > li').evaluateAll(items=>items.map(item=>Number(item.dataset.sequence)));
  check(sequences.length>0&&new Set(sequences).size===sequences.length,'timeline_duplicate_or_empty');report.timeline_unique=true;report.timeline_events=sequences.length;
  check(report.transport_cut&&report.resume_last_event_id,'sse_reconnect_cursor_missing');
  if(['normal','clarify'].includes(mode)){const rendered=await page.locator('#results').innerText();check(rendered.includes('250.00')&&rendered.includes('mall')&&rendered.includes('online')&&rendered.includes('store'),'expected_business_table_missing');report.expected_business_table=true;}
  // Renderer security probe is detached from the business result and never goes to a model.
  report.xss_text_probe=await page.evaluate(async()=>{const {renderResults}=await import('/workbench/assets/render.js');const node=document.createElement('div'),probe='<img src=x onerror="globalThis.__xss=1">';renderResults(node,{query_id:'probe',status:'completed',result:{answer:{summary:probe}}});return node.textContent.includes(probe)&&node.querySelector('img')===null&&globalThis.__xss===undefined;});
  check(report.xss_text_probe,'unsafe_text_render');
  report.layouts=[];
  stage('verify_layouts');
  for(const [label,width,height]of [['desktop',1440,1000],['mobile',390,844]]){
    await page.setViewportSize({width,height});await page.waitForTimeout(150);
    const privacy=await page.evaluate(()=>({local_keys:localStorage.length,session_keys:sessionStorage.length,token_empty:document.querySelector('#token').value==='',overflow:document.documentElement.scrollWidth>innerWidth,url_clean:location.search===''&&location.hash===''}));
    check(!privacy.overflow,'horizontal_overflow');check(privacy.local_keys===0&&privacy.session_keys===0&&privacy.token_empty&&privacy.url_clean,'credential_storage_or_url_violation');
    const prefix=['inspect','normal'].includes(mode)?'16':`16-${mode}`;
    const screenshot=path.join(data,`verification/${prefix}-${label}.png`);await page.screenshot({path:screenshot,fullPage:true});report.layouts.push({width,height,screenshot,...privacy});
  }
  await Promise.all(pending);check(report.page_error_count===0&&report.console_error_count===0,'browser_runtime_error');check(report.external_requests_blocked===0,'external_request_attempted');
  await page.locator('#disconnect').click();await page.locator('#access').waitFor({state:'visible'});report.disconnect_clears_workspace=await page.locator('#history').textContent()==='';
  check(report.disconnect_clears_workspace,'disconnect_not_cleared');report.status='passed';report.finished_at=new Date().toISOString();save();
  process.stdout.write(JSON.stringify({status:'passed',mode,query_id:report.query_id,report:output})+'\n');
}catch(error){report.status='failed';report.error_type=error?.constructor?.name || 'Error';report.error_code=/^[a-z0-9_]+$/.test(error.message)?error.message:'browser_operation_failed';save();process.stdout.write(JSON.stringify({status:'failed',error_code:report.error_code,report:output})+'\n');process.exitCode=1;}
finally{if(context)await context.close();}
