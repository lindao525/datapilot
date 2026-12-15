// Lesson 19 identity-only browser acceptance. Never enables HAR, trace or video.
// Login/password/session values are RAM only; only sanitized stages reach disk.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {createRequire} from 'node:module';

const option=(key,fallback)=>{const i=process.argv.indexOf(key);return i<0?fallback:process.argv[i+1];};
const base=new URL(option('--base-url','http://127.0.0.1:8000'));
const data=path.resolve(process.env.DATAPILOT_DATA_DIR||'D:/Project/cr/datapilot/data');
const output=path.resolve(option('--output',path.join(data,'verification/19-browser.json')));
const report={lesson:19,status:'running',stage:'validate_inputs',started_at:new Date().toISOString(),files:[],layouts:[],operations:[],external_requests_blocked:0,unexpected_mutations_blocked:0,page_errors:0};
const check=(value,code)=>{if(!value)throw new Error(code);};
const sha=raw=>crypto.createHash('sha256').update(raw).digest('hex');
const inside=(root,file)=>{const relative=path.relative(path.resolve(root),path.resolve(file));return relative&&!relative.startsWith('..')&&!path.isAbsolute(relative);};
const proof=file=>({path:file,bytes:fs.statSync(file).size,sha256:sha(fs.readFileSync(file))});
const save=()=>{fs.mkdirSync(path.dirname(output),{recursive:true});const pending=output+'.pending';fs.writeFileSync(pending,JSON.stringify(report,null,2)+'\n');fs.renameSync(pending,output);};
const stage=name=>{report.stage=name;save();};
let context,profile;
let secrets=[];
let inputNames=[];
let failure;
try{
  check(base.protocol==='http:'&&base.hostname==='127.0.0.1'&&!base.username&&!base.password&&!base.search&&!base.hash,'loopback_only');
  check(data.slice(0,2).toUpperCase()==='D:'&&inside(path.join(data,'verification'),output),'d_drive_verification_required');
  check(!fs.existsSync(output),'existing_browser_evidence_must_not_be_replayed');
  const serverFile=process.env.DATAPILOT_IDENTITY19_SERVER_PROOF;
  check(serverFile&&inside(path.join(data,'verification'),serverFile),'owned_server_proof_required');
  const server=JSON.parse(fs.readFileSync(serverFile,'utf8'));
  check(new URL(server.base_url).href===base.href&&Number.isInteger(server.api_identity?.pid),'server_identity_binding_mismatch');
  const {source,switcher}=server;
  check(/^[a-f0-9-]{36}$/.test(source.query_id)&&/^[a-f0-9-]{36}$/.test(source.report_id),'invalid_source_ids');
  report.api_identity=server.api_identity;report.source={query_id:source.query_id,report_id:source.report_id,result_sha256:source.result_sha256};
  const readPrivate=variable=>{
    const filename=process.env[variable];check(filename&&inside(path.join(data,'secrets/identity'),filename),'private_identity_file_required');
    const result=JSON.parse(fs.readFileSync(filename,'utf8').replace(/^\uFEFF/,'')).temporary_passwords;
    check(result&&typeof result==='object','private_passwords_missing');return result;
  };
  const ownerPasswords=readPrivate('DATAPILOT_IDENTITY_PASSWORD_FILE');
  const newPasswords=readPrivate('DATAPILOT_IDENTITY19_PASSWORD_FILE');
  const ownerPassword=ownerPasswords[source.username],newPassword=newPasswords[switcher];
  check(typeof ownerPassword==='string'&&typeof newPassword==='string','selected_private_password_missing');
  secrets.push(ownerPassword,newPassword);
  inputNames=[source.username,switcher];
  process.env.PLAYWRIGHT_BROWSERS_PATH=path.join(data,'cache/ms-playwright');
  process.env.TEMP=process.env.TMP=path.join(data,'tmp');fs.mkdirSync(process.env.TEMP,{recursive:true});
  const runtime=process.env.DATAPILOT_PLAYWRIGHT_MODULE||'C:/Users/31129/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright';
  const require=createRequire(import.meta.url),{chromium}=require(runtime);
  report.node_version=process.version;report.playwright_version=require(path.join(runtime,'package.json')).version;
  report.browser_executable=chromium.executablePath();
  check(inside(process.env.PLAYWRIGHT_BROWSERS_PATH,report.browser_executable),'browser_cache_outside_d_drive');
  profile=fs.mkdtempSync(path.join(data,'tmp/19-browser-'));report.profile_path=profile;
  stage('launch_browser');
  context=await chromium.launchPersistentContext(profile,{headless:true,acceptDownloads:false,viewport:{width:1440,height:1000},serviceWorkers:'block',reducedMotion:'reduce',args:['--disable-background-networking','--disable-component-update','--no-first-run','--disable-save-password-bubble','--password-store=basic','--disable-features=PasswordManagerOnboarding,PasswordManagerEnableSaving']});
  const page=context.pages()[0]||await context.newPage();page.setDefaultTimeout(30000);
  let permittedMutation=null;
  page.on('pageerror',()=>report.page_errors++);
  // Read only access_token from auth replies into RAM for a post-close leak scan.
  const authReads=[];
  page.on('response',response=>{
    const url=new URL(response.url());
    if(url.origin===base.origin&&['/api/v1/auth/login','/api/v1/auth/organization'].includes(url.pathname)&&response.status()===200){
      authReads.push(response.json().then(value=>{if(typeof value.access_token==='string')secrets.push(value.access_token);}).catch(()=>{}));
    }
  });
  await context.route('**/*',route=>{
    const request=route.request(),url=new URL(request.url());
    if(url.origin!==base.origin){report.external_requests_blocked++;return route.abort();}
    if(url.search){check(!secrets.some(value=>url.href.includes(value)),'credential_in_request_url');}
    if(!['GET','HEAD'].includes(request.method())){
      if(request.method()!=='POST'||url.pathname!==permittedMutation){report.unexpected_mutations_blocked++;return route.abort();}
      permittedMutation=null;
      report.operations.push({method:'POST',path:url.pathname,intent_saved_before_send:true});save();
    }
    return route.continue();
  });
  const mutate=(endpoint,action)=>{check(permittedMutation===null,'concurrent_identity_mutation');permittedMutation=endpoint;return action();};
  const screenshot=async name=>{
    check(await page.locator('#password').inputValue()===''&&await page.locator('#username').inputValue()==='','credential_inputs_must_be_empty_before_capture');
    const filename=path.join(data,'verification',`19-${name}.png`);
    await page.screenshot({path:filename,fullPage:true});report.files.push(proof(filename));save();
  };
  const noPersistentCredentials=async()=>{
    const value=await page.evaluate(async()=>({local:localStorage.length,session:sessionStorage.length,cookies:document.cookie,indexed:(await indexedDB.databases()).length,caches:(await caches.keys()).length}));
    check(value.local===0&&value.session===0&&value.cookies===''&&value.indexed===0&&value.caches===0,'browser_identity_persisted');
    check((await context.cookies()).length===0,'session_cookie_persisted');report.persistence=value;
  };
  stage('empty_login_form');
  await page.goto(new URL('/workbench',base).href,{waitUntil:'domcontentloaded'});
  await page.locator('#login-form').waitFor({state:'visible'});
  check(!await page.locator('#access-form').isVisible(),'legacy_static_token_form_visible');
  check(await page.locator('#password').getAttribute('type')==='password','password_input_not_masked');
  for(const width of [1440,390,320]){
    await page.setViewportSize({width,height:1000});
    check(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),'login_horizontal_overflow');
    await screenshot(`login-${width}`);report.layouts.push({state:'login',width,horizontal_overflow:false});
  }
  await page.setViewportSize({width:1440,height:1000});
  const login=async(username,password)=>{
    await page.locator('#username').fill(username);await page.locator('#password').fill(password);
    await mutate('/api/v1/auth/login',()=>page.locator('#login').click());
    await page.locator('#workspace').waitFor({state:'visible'});
    await page.locator('#username').evaluate(input=>{input.value='';});
    check(await page.locator('#password').inputValue()==='','password_retained_after_login');
  };
  stage('source_owner_login_and_old_report');
  await login(source.username,ownerPassword);
  check((await page.locator('#connection-label').textContent()).includes(source.username),'authenticated_username_not_displayed');
  check((await page.locator('#connection-label').textContent()).includes('分析师'),'authenticated_role_not_displayed');
  let pages=0;
  while(await page.locator(`#history button[data-query-id="${source.query_id}"]`).count()===0){
    check(++pages<100&&await page.locator('#more-history').isVisible(),'source_task_not_in_history');
    const response=page.waitForResponse(item=>new URL(item.url()).pathname==='/api/v1/tasks'&&item.request().method()==='GET');
    await page.locator('#more-history').click();await response;
  }
  await page.locator(`#history button[data-query-id="${source.query_id}"]`).click();
  await page.locator(`.report-record[data-report-id="${source.report_id}"]`).waitFor({state:'visible'});
  check(await page.locator('#results').textContent()!=='','old_report_results_not_rendered');
  await screenshot('owner-existing-report-1440');await noPersistentCredentials();
  stage('owner_logout_clears_old_results');
  const logout=page.waitForResponse(response=>new URL(response.url()).pathname==='/api/v1/auth/logout');
  await mutate('/api/v1/auth/logout',()=>page.locator('#disconnect').click());await logout;
  await page.locator('#login-form').waitFor({state:'visible'});
  check(await page.locator('#results').textContent()===''&&await page.locator('#history').textContent()==='','logout_kept_old_results');
  await screenshot('owner-logout');
  stage('new_user_isolated_history');
  await login(switcher,newPassword);
  check(await page.locator('#history button').count()===0&&await page.locator('#results').textContent()==='','new_user_received_old_task_or_results');
  const organizations=await page.locator('#organization option').evaluateAll(nodes=>nodes.map(node=>({id:node.value,text:node.textContent})));
  check(organizations.length===2,'dual_organization_memberships_missing');
  const originalOrg=await page.locator('#organization').inputValue();
  const other=organizations.find(item=>item.id!==originalOrg);check(other,'second_organization_missing');
  report.organizations={count:organizations.length,initial_org:originalOrg,switched_org:other.id};
  await screenshot('new-user-before-switch');
  await page.locator('#question').fill('切换组织应清除这段尚未提交的问题');
  stage('switch_organization_clears_workspace');
  const switched=page.waitForResponse(response=>new URL(response.url()).pathname==='/api/v1/auth/organization');
  await mutate('/api/v1/auth/organization',()=>page.locator('#organization').selectOption(other.id));
  check((await switched).status()===200,'organization_switch_http_failure');
  await page.locator('#workspace').waitFor({state:'visible'});
  check(await page.locator('#organization').inputValue()===other.id,'organization_selection_not_updated');
  check(await page.locator('#question').inputValue()===''&&await page.locator('#results').textContent()===''&&await page.locator('#history button').count()===0,'organization_switch_kept_old_workspace');
  check(!await page.locator(`.report-record[data-report-id="${source.report_id}"]`).count(),'old_report_visible_to_new_identity');
  for(const width of [1440,390,320]){
    await page.setViewportSize({width,height:1000});
    check(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),'authenticated_horizontal_overflow');
    await screenshot(`switched-${width}`);report.layouts.push({state:'switched',width,horizontal_overflow:false});
  }
  await noPersistentCredentials();
  stage('final_logout');
  const finalLogout=page.waitForResponse(response=>new URL(response.url()).pathname==='/api/v1/auth/logout');
  await mutate('/api/v1/auth/logout',()=>page.locator('#disconnect').click());await finalLogout;
  await page.locator('#login-form').waitFor({state:'visible'});
  await screenshot('final-logout-320');await noPersistentCredentials();
  check(report.unexpected_mutations_blocked===0&&report.page_errors===0,'unexpected_browser_side_effect_or_page_error');
  await Promise.all(authReads);
  check(secrets.length===5,'auth_reply_credential_scan_incomplete');
  check(report.operations.filter(item=>item.path==='/api/v1/auth/login').length===2&&report.operations.filter(item=>item.path==='/api/v1/auth/organization').length===1&&report.operations.filter(item=>item.path==='/api/v1/auth/logout').length===2,'unexpected_identity_mutation_count');
  report.checks={database_password_form:true,old_owner_report_readable:true,logout_clears_old_results:true,new_user_old_report_absent:true,organization_switch_clears_workspace:true,memory_only_credentials:true,mutating_business_requests:0,har_trace_video:false};
}catch(error){
  failure=/^[a-z0-9_]+$/.test(error.message||'')?error.message:'browser_operation_failed';
}finally{
  if(context){try{await context.close();}catch{failure||='browser_close_failed';}}
  // Chromium has closed before scanning every profile/cache file; no token list
  // or saved browser storage state is ever created to facilitate this scan.
  const scan=[];
  const collect=directory=>{if(!fs.existsSync(directory))return;for(const item of fs.readdirSync(directory,{withFileTypes:true})){const target=path.join(directory,item.name);if(item.isDirectory())collect(target);else if(item.isFile())scan.push(target);}};
  if(profile)collect(profile);
  for(const item of report.files)scan.push(item.path);
  try{
    let matches=0;
    for(const filename of scan){const raw=fs.readFileSync(filename);for(const secret of secrets){if(raw.includes(Buffer.from(secret)))matches++;}}
    for(const filename of scan.filter(item=>profile&&inside(profile,item))){const raw=fs.readFileSync(filename);for(const name of inputNames){if(raw.includes(Buffer.from(name)))matches++;}}
    check(matches===0,'credential_leak_in_closed_browser_profile_or_evidence');
    report.secret_scan={files_checked:scan.length,credential_matches:matches,profile_closed_before_scan:true};
  }catch{failure||='credential_leak_scan_failed';}
  report.status=failure?'failed':'passed';if(failure)report.safe_error_code=failure;
  report.stage=failure?report.stage:'completed';report.finished_at=new Date().toISOString();
  save();secrets=[];
}
process.stdout.write(JSON.stringify({status:report.status,evidence:output})+'\n');
if(failure)process.exitCode=1;
