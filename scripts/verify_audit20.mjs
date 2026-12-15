// Lesson 20 browser audit acceptance; login values/tokens live only in RAM.
// No HAR, trace, video, storageState, model task admission, or external requests.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {createRequire} from 'node:module';

const option=(name,fallback)=>{const i=process.argv.indexOf(name);return i<0?fallback:process.argv[i+1];};
const base=new URL(option('--base-url','http://127.0.0.1:8000'));
const data=path.resolve(process.env.DATAPILOT_DATA_DIR||'D:/Project/cr/datapilot/data');
const output=path.resolve(option('--output',path.join(data,'verification/20-browser.json')));
const prefix=option('--artifact-prefix','20');
const report={lesson:20,status:'running',stage:'validate_inputs',started_at:new Date().toISOString(),files:[],layouts:[],operations:[],cleanup_errors:[],issued_session_key_fingerprints:[],external_requests_blocked:0,unexpected_mutations_blocked:0,page_errors:0};
const check=(value,code)=>{if(!value)throw new Error(code);};
const sha=raw=>crypto.createHash('sha256').update(raw).digest('hex');
const inside=(root,file)=>{const relative=path.relative(path.resolve(root),path.resolve(file));return relative&&!relative.startsWith('..')&&!path.isAbsolute(relative);};
const proof=file=>({path:file,bytes:fs.statSync(file).size,sha256:sha(fs.readFileSync(file))});
const save=()=>{fs.mkdirSync(path.dirname(output),{recursive:true});const pending=output+'.pending';fs.writeFileSync(pending,JSON.stringify(report,null,2)+'\n');fs.renameSync(pending,output);};
const stage=name=>{report.stage=name;save();};
let context,profile,failure,cleanupLogout;
let secrets=[],usernames=[];
let releaseHeld;
const authReads=[];
try{
  check(base.protocol==='http:'&&base.hostname==='127.0.0.1'&&!base.username&&!base.password&&!base.search&&!base.hash,'loopback_only');
  check(data.slice(0,2).toUpperCase()==='D:'&&inside(path.join(data,'verification'),output),'d_drive_evidence_required');
  check(!fs.existsSync(output),'existing_browser_evidence_no_automatic_replay');
  check(/^20(?:-[a-z0-9-]{1,64})?$/.test(prefix),'invalid_artifact_prefix');
  const serverFile=process.env.DATAPILOT_AUDIT20_SERVER_PROOF;
  check(serverFile&&inside(path.join(data,'verification'),serverFile),'owned_server_proof_required');
  const server=JSON.parse(fs.readFileSync(serverFile,'utf8'));
  check(new URL(server.base_url).href===base.href&&Number.isInteger(server.api_identity?.pid),'owned_server_mismatch');
  const {query_id:query,legacy_query_id:legacy,owner,other,expected_audit:expected}=server;
  const validId=value=>typeof value==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(value);
  check(validId(query)&&validId(legacy)&&query!==legacy&&expected?.query_id===query,'invalid_task_binding');
  report.api_identity=server.api_identity;report.query_id=query;report.legacy_query_id=legacy;
  const privateFile=process.env.DATAPILOT_IDENTITY_PASSWORD_FILE;
  check(privateFile&&inside(path.join(data,'secrets/identity'),privateFile),'private_identity_file_required');
  const passwords=JSON.parse(fs.readFileSync(privateFile,'utf8').replace(/^\uFEFF/,'')).temporary_passwords;
  check(typeof passwords?.[owner]==='string'&&typeof passwords?.[other]==='string','private_password_missing');
  secrets.push(...Object.values(passwords));usernames=[owner,other];
  process.env.PLAYWRIGHT_BROWSERS_PATH=path.join(data,'cache/ms-playwright');
  process.env.TEMP=process.env.TMP=path.join(data,'tmp');fs.mkdirSync(process.env.TEMP,{recursive:true});
  const runtime=process.env.DATAPILOT_PLAYWRIGHT_MODULE||'C:/Users/31129/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright';
  const require=createRequire(import.meta.url),{chromium}=require(runtime);
  report.node_version=process.version;report.playwright_version=require(path.join(runtime,'package.json')).version;
  report.browser_executable=chromium.executablePath();
  check(inside(process.env.PLAYWRIGHT_BROWSERS_PATH,report.browser_executable),'browser_cache_outside_d_drive');
  profile=fs.mkdtempSync(path.join(data,'tmp/20-browser-'));report.profile_path=profile;
  stage('launch_browser');
  context=await chromium.launchPersistentContext(profile,{headless:true,acceptDownloads:false,viewport:{width:1440,height:1000},serviceWorkers:'block',reducedMotion:'reduce',args:['--disable-background-networking','--disable-component-update','--no-first-run','--disable-save-password-bubble','--password-store=basic','--disable-features=PasswordManagerOnboarding,PasswordManagerEnableSaving']});
  const page=context.pages()[0]||await context.newPage();page.setDefaultTimeout(30000);
  page.on('pageerror',()=>report.page_errors++);
  page.on('response',response=>{
    const url=new URL(response.url());
    if(url.origin===base.origin&&url.pathname==='/api/v1/auth/login'&&response.status()===200){
      authReads.push(response.json().then(value=>{if(typeof value.access_token==='string'){secrets.push(value.access_token);report.issued_session_key_fingerprints.push(sha(Buffer.from(sha(Buffer.from(value.access_token)))));}}).catch(()=>{}));
    }
  });
  let permittedMutation=null;
  let holdPath=null,heldArrival,heldDone,heldSettled;
  const hold=endpoint=>{
    check(holdPath===null,'concurrent_held_audit');
    holdPath=endpoint;
    heldDone=new Promise(resolve=>{heldSettled=resolve;});
    return new Promise(resolve=>{heldArrival=resolve;});
  };
  await context.route('**/*',async route=>{
    const request=route.request(),url=new URL(request.url());
    if(url.origin!==base.origin){report.external_requests_blocked++;return route.abort();}
    check(!secrets.some(secret=>url.href.includes(secret)),'credential_in_request_url');
    if(!['GET','HEAD'].includes(request.method())){
      if(request.method()!=='POST'||url.pathname!==permittedMutation){report.unexpected_mutations_blocked++;return route.abort();}
      permittedMutation=null;
      report.operations.push({method:'POST',path:url.pathname,intent_saved_before_send:true});save();
    }
    if(request.method()==='GET'&&url.pathname===holdPath){
      holdPath=null;
      // Fetch a genuine authorized response before logout/task change, then
      // delay delivery. Never manufacture audit values or model results.
      const response=await route.fetch();
      check(response.status()===200,'held_audit_http_failed');
      const ready=new Promise(resolve=>{releaseHeld=resolve;});
      heldArrival();heldArrival=null;
      await ready;
      try{await route.fulfill({response});}catch{/* AbortController may cancel the obsolete request. */}finally{heldSettled();}
      return;
    }
    return route.continue();
  });
  const mutate=(endpoint,action)=>{check(permittedMutation===null,'concurrent_auth_mutation');permittedMutation=endpoint;return action();};
  const screenshot=async name=>{
    check(await page.locator('#password').inputValue()===''&&await page.locator('#username').inputValue()==='','credential_inputs_not_empty');
    const filename=path.join(data,'verification',`${prefix}-${name}.png`);
    check(!fs.existsSync(filename),'existing_screenshot_no_overwrite');
    await page.screenshot({path:filename,fullPage:true});report.files.push(proof(filename));save();
  };
  const login=async name=>{
    await page.locator('#username').fill(name);await page.locator('#password').fill(passwords[name]);
    await mutate('/api/v1/auth/login',()=>page.locator('#login').click());
    await page.locator('#workspace').waitFor({state:'visible'});
    await page.locator('#username').evaluate(input=>{input.value='';});
    check(await page.locator('#password').inputValue()==='','password_retained_after_login');
  };
  const logout=async()=>{
    const response=page.waitForResponse(item=>new URL(item.url()).pathname==='/api/v1/auth/logout');
    await mutate('/api/v1/auth/logout',()=>page.locator('#disconnect').click());
    check((await response).status()===204,'logout_failed');
    await page.locator('#login-form').waitFor({state:'visible'});
    check(await page.locator('#audit-slot').textContent()==='','logout_kept_old_audit');
  };
  cleanupLogout=async()=>{if(await page.locator('#workspace').isVisible())await logout();};
  const historyButton=async id=>{
    let count=0;
    const button=page.locator(`#history button[data-query-id="${id}"]`);
    while(await button.count()===0){
      check(++count<100&&await page.locator('#more-history').isVisible(),'task_not_in_owner_history');
      const response=page.waitForResponse(item=>new URL(item.url()).pathname==='/api/v1/tasks'&&item.request().method()==='GET');
      await page.locator('#more-history').click();await response;
    }
    return button;
  };
  const select=async id=>{
    await (await historyButton(id)).click();
    await page.waitForFunction(id=>document.querySelector('#audit-slot .audit-pairs')?.textContent.includes(id),id);
    check((await page.locator('#task-id').textContent()).includes(id),'selected_task_heading_mismatch');
  };
  const persistCheck=async()=>{
    const value=await page.evaluate(async()=>({local:localStorage.length,session:sessionStorage.length,cookies:document.cookie,indexed:(await indexedDB.databases()).length,caches:(await caches.keys()).length}));
    check(value.local===0&&value.session===0&&value.cookies===''&&value.indexed===0&&value.caches===0,'browser_credentials_persisted');
    check((await context.cookies()).length===0,'session_cookie_persisted');report.persistence=value;
  };
  const captureAudit=async(id,name)=>{
    // Persist only the real read-only audit response; auth responses stay in RAM.
    const response=await page.request.get(new URL(`/api/v1/tasks/${id}/audit`,base).href);
    // Browser auth is held in the application's closure, so direct Playwright
    // requests must remain unauthenticated. Obtain the export from page traffic.
    check(response.status()===401,'unexpected_persistent_browser_auth');
    const waiting=page.waitForResponse(item=>new URL(item.url()).pathname===`/api/v1/tasks/${id}/audit`&&item.status()===200);
    await page.locator('#audit-slot button').filter({hasText:'刷新审计'}).click();
    const value=await (await waiting).json();
    check(value.version==='audit.v1'&&value.query_id===id,'audit_export_binding_failed');
    const filename=path.join(data,'verification',`${prefix}-${name}-audit.json`);
    check(!fs.existsSync(filename),'existing_export_no_overwrite');
    fs.writeFileSync(filename,JSON.stringify(value,null,2)+'\n');report.files.push(proof(filename));save();return value;
  };
  stage('owner_login');
  await page.goto(new URL('/workbench',base).href,{waitUntil:'domcontentloaded'});
  await page.locator('#login-form').waitFor({state:'visible'});await login(owner);
  stage('legacy_audit_truthful_boundary');
  await select(legacy);
  const legacyText=await page.locator('#audit-slot').textContent();
  check(legacyText.includes('仅历史事实')&&legacyText.includes('没有可用的实际节点计时'),'legacy_duration_boundary_missing');
  const oldAudit=await captureAudit(legacy,'legacy');
  check(oldAudit.coverage.kind==='legacy_facts_only'&&oldAudit.spans.length===0,'legacy_spans_fabricated');
  await screenshot('legacy-1440');
  stage('new_audit_cost_tokens_and_details');
  await select(query);
  const newAudit=await captureAudit(query,'new');
  check(JSON.stringify(newAudit.summary.model_cost)===JSON.stringify(expected.summary.model_cost),'browser_cost_ledger_mismatch');
  check(newAudit.spans.length===expected.spans.length&&newAudit.trace_id===query.replaceAll('-',''),'browser_new_audit_binding');
  const text=await page.locator('#audit-slot').textContent();
  check(text.includes('已知实际费用')&&text.includes('输入 token 未确认的调用')&&text.includes('未记录的时长保持未确认'),'unknown_and_actual_semantics_missing');
  await page.locator('#audit-slot details').evaluateAll(nodes=>nodes.forEach(node=>{node.open=true;}));
  for(const call of expected.model_calls){
    check((await page.locator('#audit-slot').textContent()).includes(call.call_id),'model_call_detail_missing');
  }
  for(const width of [1440,390,320]){
    await page.setViewportSize({width,height:1000});
    const layout=await page.evaluate(()=>{
      const root=document.documentElement;
      const regions=[...document.querySelectorAll('#audit-slot .audit-table-scroll')].map(node=>({client_width:node.clientWidth,scroll_width:node.scrollWidth,overflow_x:getComputedStyle(node).overflowX,tab_index:node.tabIndex}));
      const ids=[...document.querySelectorAll('#audit-slot .audit-pairs dd')].map(node=>({width:node.getBoundingClientRect().width,scroll:node.scrollWidth,client:node.clientWidth,wrap:getComputedStyle(node).overflowWrap}));
      return {page_width:root.scrollWidth,viewport:window.innerWidth,regions,ids};
    });
    check(layout.page_width<=layout.viewport,'audit_page_horizontal_overflow');
    check(layout.regions.every(region=>['auto','scroll'].includes(region.overflow_x)&&region.tab_index===0),'audit_tables_not_local_keyboard_scroll');
    check(layout.ids.every(id=>id.scroll<=id.client+1),'long_identifier_not_wrapped');
    if(width<=390)check(layout.regions.some(region=>region.scroll_width>region.client_width),'narrow_detail_local_scroll_not_exercised');
    report.layouts.push({width,horizontal_overflow:false,local_table_scroll:true,long_ids_wrap:true,measurement:layout});
    await screenshot(`audit-expanded-${width}`);
  }
  stage('late_old_task_response_isolation');
  await page.setViewportSize({width:1440,height:1000});
  const heldOld=hold(`/api/v1/tasks/${legacy}/audit`);
  await (await historyButton(legacy)).click();await heldOld;
  await select(query);releaseHeld();releaseHeld=null;await heldDone;
  await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
  await page.locator('#audit-slot .audit-pairs').first().waitFor({state:'visible'});
  check((await page.locator('#audit-slot .audit-pairs').first().textContent()).includes(query),'late_task_audit_replaced_selection');
  report.late_task={real_response_held:true,new_task_preserved:true};
  stage('late_audit_logout_and_other_organization');
  const heldNew=hold(`/api/v1/tasks/${query}/audit`);
  await page.locator('#audit-slot button').filter({hasText:'刷新审计'}).click();await heldNew;
  const ownerOrg=await page.locator('#organization').inputValue();
  await logout();await login(other);
  const otherOrg=await page.locator('#organization').inputValue();
  check(ownerOrg!==otherOrg,'cross_organization_identity_not_exercised');
  releaseHeld();releaseHeld=null;await heldDone;
  await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
  check(await page.locator('#audit-slot').textContent()==='','late_foreign_audit_visible_after_login');
  check(await page.locator(`#history button[data-query-id="${query}"]`).count()===0,'foreign_task_in_other_history');
  report.late_identity={real_response_held:true,logout_clear:true,other_org_clear:true};
  await screenshot('other-org-no-foreign-audit');await persistCheck();
  await logout();await persistCheck();await Promise.all(authReads);
  // Double hash the DB session key for exact issuance provenance, without
  // exporting either an opaque session token or the database lookup key.
  check(report.unexpected_mutations_blocked===0&&report.page_errors===0,'unexpected_mutation_or_browser_error');
  report.checks={legacy_no_fabricated_timing:true,new_actual_cost_tokens:true,span_details_expanded:true,three_widths_no_page_overflow:true,keyboard_local_scroll:true,long_ids_wrap:true,late_task_isolation:true,late_identity_cross_org_isolation:true,memory_only_credentials:true,paid_task_posts:0,har_trace_video:false};
}catch(error){
  failure=/^[a-z0-9_]+$/.test(error.message||'')?error.message:(error.message||'').includes('strict mode violation')?'browser_strict_locator_failed':'browser_operation_failed';
  report.original_error={name:['Error','TypeError','ReferenceError','TimeoutError'].includes(error.name)?error.name:'BrowserError',message_sha256:sha(Buffer.from(String(error.message||''))),stage:report.stage};
}finally{
  if(releaseHeld)releaseHeld();
  if(context){
    try{if(cleanupLogout)await cleanupLogout();}catch{report.cleanup_errors.push('browser_logout_cleanup_failed');}
    try{await context.close();}catch{report.cleanup_errors.push('browser_close_failed');}
  }
  await Promise.all(authReads);
  if(report.cleanup_errors.length&&!failure)failure=report.cleanup_errors[0];
  const files=[];
  const collect=folder=>{if(!fs.existsSync(folder))return;for(const entry of fs.readdirSync(folder,{withFileTypes:true})){const filename=path.join(folder,entry.name);if(entry.isDirectory())collect(filename);else if(entry.isFile())files.push(filename);}};
  if(profile)collect(profile);
  files.push(...report.files.map(item=>item.path));
  try{
    let matches=0;
    for(const filename of files){const raw=fs.readFileSync(filename);for(const value of secrets)if(raw.includes(Buffer.from(value)))matches++;}
    for(const filename of files.filter(filename=>profile&&inside(profile,filename))){const raw=fs.readFileSync(filename);for(const value of usernames)if(raw.includes(Buffer.from(value)))matches++;}
    check(matches===0,'credentials_in_profile_or_artifact');
    report.secret_scan={files_checked:files.length,credential_matches:matches,profile_closed_before_scan:true};
  }catch{failure||='credential_leak_scan_failed';}
  report.status=failure?'failed':'passed';if(failure)report.safe_error_code=failure;
  report.finished_at=new Date().toISOString();if(!failure)report.stage='completed';save();secrets=[];
}
process.stdout.write(JSON.stringify({status:report.status,evidence:output})+'\n');
if(failure)process.exitCode=1;
