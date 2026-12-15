// Only the explicit UI mode permits one report-publication POST. No model admission.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';

const option=(key,fallback)=>{const index=process.argv.indexOf(key);return index<0?fallback:process.argv[index+1];};
const base=new URL(option('--base-url','http://127.0.0.1:8000'));
const queryId=option('--query-id',''),reportId=option('--report-id',''),mode=option('--mode','inspect');
const uiGenerate=process.argv.includes('--ui-generate-new-version');
let activeReportId=option('--existing-ui-report-id',reportId),uiWindow=false,actualReportPosts=0;
const data=path.resolve(process.env.DATAPILOT_DATA_DIR||'D:/Project/cr/datapilot/data');
const output=path.resolve(option('--output',path.join(data,'verification/18-browser-inspect.json')));
const report={query_id:queryId,report_id:reportId,mode,started_at:new Date().toISOString(),stage:'validate_inputs',layouts:[],downloads:[],external_requests_blocked:0,mutation_requests_blocked:0,page_error_count:0,console_error_count:0};
const check=(value,code)=>{if(!value)throw new Error(code);};
const sha=value=>crypto.createHash('sha256').update(value).digest('hex');
function save(){fs.mkdirSync(path.dirname(output),{recursive:true});const pending=output+'.pending';fs.writeFileSync(pending,JSON.stringify(report,null,2)+'\n');fs.renameSync(pending,output);}
function stage(value){report.stage=value;save();}
let context,offlineContext;
try{
  const uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
  check(uuid.test(queryId)&&uuid.test(reportId),'invalid_identity');
  check(uuid.test(activeReportId)&&(!uiGenerate||mode==='comparison'&&activeReportId===reportId),'invalid_ui_generation_mode');
  check(base.protocol==='http:'&&base.hostname==='127.0.0.1'&&!base.username&&!base.password&&!base.search&&!base.hash,'loopback_only');
  check(data.slice(0,2).toUpperCase()==='D:','data_must_be_on_d_drive');
  const relative=path.relative(path.join(data,'verification'),output);check(relative&&!relative.startsWith('..')&&!path.isAbsolute(relative),'output_outside_verification');
  // Set all runtime caches before loading Playwright.
  process.env.PLAYWRIGHT_BROWSERS_PATH=path.join(data,'cache/ms-playwright');
  process.env.TEMP=process.env.TMP=path.join(data,'tmp');fs.mkdirSync(process.env.TEMP,{recursive:true});
  const runtime=process.env.DATAPILOT_PLAYWRIGHT_MODULE||'C:/Users/31129/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright';
  const require=createRequire(import.meta.url),{chromium}=require(runtime);
  report.node_version=process.version;report.playwright_version=require(path.join(runtime,'package.json')).version;
  report.browser_executable=chromium.executablePath();
  check(/^v24\./.test(process.version),'unexpected_node_major_version');
  check(report.playwright_version==='1.62.1','unexpected_playwright_version');
  check(path.resolve(report.browser_executable).startsWith(path.resolve(process.env.PLAYWRIGHT_BROWSERS_PATH)+path.sep),'browser_cache_outside_d_drive');
  const serverFile=process.env.DATAPILOT_REPORT_SERVER_PROOF;check(serverFile,'owned_server_proof_required');
  check(path.resolve(serverFile).startsWith(path.join(data,'verification')+path.sep),'server_proof_outside_verification');
  const server=JSON.parse(fs.readFileSync(serverFile,'utf8'));
  check(new URL(server.base_url).href===base.href&&server.query_id===queryId&&server.report_id===reportId&&Number.isInteger(server.api_identity?.pid),'server_identity_binding_mismatch');
  report.api_identity=server.api_identity;report.server_proof_file=serverFile;
  const privateFile=process.env.DATAPILOT_SEMANTIC_ACCESS_FILE;check(privateFile,'private_access_file_required');
  const access=JSON.parse(fs.readFileSync(privateFile,'utf8').replace(/^\uFEFF/,''));
  let token=access.principals.find(row=>row.scope.principal_id==='local-reference')?.token;
  check(typeof token==='string'&&token.length>=32,'private_principal_missing');
  const bearer=token,profile=fs.mkdtempSync(path.join(data,'tmp/18-browser-'));
  stage('launch_browser');
  context=await chromium.launchPersistentContext(profile,{headless:true,acceptDownloads:true,viewport:{width:1440,height:1000},serviceWorkers:'block',reducedMotion:'reduce',args:['--disable-background-networking','--disable-component-update','--no-first-run']});
  report.browser_version=context.browser()?.version()||'persistent Chromium';
  const page=context.pages()[0]||await context.newPage();page.setDefaultTimeout(30000);
  page.on('pageerror',()=>report.page_error_count++);
  page.on('console',item=>{if(item.type()==='error')report.console_error_count++;});
  await context.route('**/*',route=>{
    const url=new URL(route.request().url());
    if(url.origin!==base.origin){report.external_requests_blocked++;return route.abort();}
    if(!['GET','HEAD'].includes(route.request().method())){
      if(uiGenerate&&uiWindow&&actualReportPosts===0&&route.request().method()==='POST'&&url.pathname===`/api/v1/tasks/${queryId}/reports`&&!url.search){
        const key=route.request().headers()['idempotency-key'];
        if(!uuid.test(key||'')||route.request().postData()!=='{}'){report.mutation_requests_blocked++;return route.abort();}
        actualReportPosts++;
        report.ui_generation_request={query_id:queryId,idempotency_key:key,method:'POST',path:url.pathname,body:{},stage:'request_saved_before_send'};
        save();return route.continue();
      }
      report.mutation_requests_blocked++;return route.abort();
    }
    return route.continue();
  });
  const get=async endpoint=>{const response=await context.request.get(new URL(endpoint,base).href,{headers:{Authorization:`Bearer ${bearer}`}});check(response.status()===200,'authenticated_read_failed');return {json:await response.json(),bytes:await response.body()};};
  stage('load_existing_report');
  const task=(await get(`/api/v1/tasks/${queryId}`)).json;
  let dto=(await get(`/api/v1/tasks/${queryId}/reports/${activeReportId}`)).json;
  check(task.status==='completed'&&dto.status==='ready'&&dto.query_id===queryId&&dto.report_id===activeReportId&&dto.result_sha256===task.result_sha256,'report_source_binding_mismatch');
  report.source_result_sha256=task.result_sha256;report.file_count=dto.files.length;
  report.report_version=dto.report_version;
  const bytes=new Map();
  for(const file of dto.files){
    const response=await context.request.get(new URL(file.download_url,base).href,{headers:{Authorization:`Bearer ${bearer}`}});
    check(response.status()===200,'file_read_failed');const raw=await response.body();
    check(raw.length===file.size&&sha(raw)===file.sha256,'file_read_digest_mismatch');bytes.set(file.file_id,raw);
  }
  let evidence=JSON.parse(bytes.get('evidence')),bundle=JSON.parse(bytes.get('charts'));
  check(evidence.report_id===activeReportId&&evidence.query_id===queryId&&bundle.result_sha256===task.result_sha256,'evidence_identity_mismatch');
  stage('navigate_workbench');
  const navigation=await page.goto(new URL('/workbench',base).href,{waitUntil:'networkidle'});
  check(navigation.status()===200&&navigation.headers()['content-security-policy']?.includes("script-src 'self'"),'workbench_csp_missing');
  await page.locator('#token').fill(token);token='';await page.locator('#connect').click();await page.locator('#workspace').waitFor({state:'visible'});
  let pages=0;
  while(await page.locator(`#history button[data-query-id="${queryId}"]`).count()===0){
    check(++pages<100&&await page.locator('#more-history').isVisible(),'task_not_in_history');
    await page.locator('#more-history').click();await page.waitForTimeout(100);
  }
  await page.locator(`#history button[data-query-id="${queryId}"]`).click();
  let record=page.locator(`.report-record[data-report-id="${activeReportId}"]`);await record.waitFor({state:'visible'});
  check(await page.locator('#generate-report').isVisible(),'generate_action_missing');
  check(await record.locator('button.report-download').count()===dto.files.length,'report_download_button_count_mismatch');
  report.selection_implicit_posts=report.mutation_requests_blocked;check(report.selection_implicit_posts===0,'selection_implicitly_generated');
  if(uiGenerate){
    stage('explicit_ui_generate_new_version');
    const priorReportIds=await page.locator('.report-record').evaluateAll(nodes=>nodes.map(node=>node.dataset.reportId).sort());
    const responsePromise=page.waitForResponse(response=>response.url()===new URL(`/api/v1/tasks/${queryId}/reports`,base).href&&response.request().method()==='POST');
    uiWindow=true;await page.locator('#generate-report').click();
    const response=await responsePromise;uiWindow=false;
    report.ui_generation_request.response_status=response.status();save();
    check(response.ok(),'ui_generation_http_failed');
    const first=await response.json();
    check(uuid.test(first.report_id)&&first.report_id!==reportId&&first.query_id===queryId,'ui_generation_identity_mismatch');
    report.ui_generated_record={query_id:queryId,report_id:first.report_id,idempotency_key:report.ui_generation_request.idempotency_key,status:first.status,response_status:response.status()};save();
    activeReportId=first.report_id;
    record=page.locator(`.report-record[data-report-id="${activeReportId}"]`);
    await record.locator('button[data-file-id="html"]').waitFor({state:'visible'});
    dto=(await get(`/api/v1/tasks/${queryId}/reports/${activeReportId}`)).json;
    check(dto.status==='ready'&&dto.result_sha256===task.result_sha256,'ui_generation_not_ready');
    report.ui_generated_record.status=dto.status;report.ui_generated_record.dto=dto;
    const afterReportIds=await page.locator('.report-record').evaluateAll(nodes=>nodes.map(node=>node.dataset.reportId).sort());
    check(actualReportPosts===1&&await page.locator(`.report-record[data-report-id="${reportId}"]`).count()===1&&JSON.stringify(afterReportIds)===JSON.stringify([...priorReportIds,activeReportId].sort()),'ui_generation_prior_versions_not_preserved');
    report.ui_generation_request.stage='ready_index_preserves_all_prior_versions';
    report.ui_generation_request.prior_report_ids=priorReportIds;
    report.ui_generation_request.after_report_ids=afterReportIds;
    report.ui_generation_request.actual_post_count=actualReportPosts;
    bytes.clear();
    for(const file of dto.files){
      const downloaded=await context.request.get(new URL(file.download_url,base).href,{headers:{Authorization:`Bearer ${bearer}`}});
      check(downloaded.status()===200,'ui_version_file_read_failed');const raw=await downloaded.body();
      check(raw.length===file.size&&sha(raw)===file.sha256,'ui_version_file_digest_mismatch');bytes.set(file.file_id,raw);
    }
    evidence=JSON.parse(bytes.get('evidence'));bundle=JSON.parse(bytes.get('charts'));
    check(evidence.report_id===activeReportId&&evidence.query_id===queryId,'ui_version_evidence_identity_mismatch');
    save();
  }
  report.display_report_id=activeReportId;
  check(await record.locator('button.report-download').count()===dto.files.length,'active_report_download_count');
  await record.locator('.report-source summary').click();
  const metadata=await record.textContent();
  for(const value of [activeReportId,dto.result_sha256,dto.chart_sha256,dto.manifest_sha256,dto.report_version,dto.chart_version])check(metadata.includes(value),'report_metadata_missing');
  for(const file of dto.files){
    const row=record.locator(`.report-file:has(button[data-file-id="${file.file_id}"])`);
    check(await row.count()===1,'file_metadata_row_missing');
    const text=await row.textContent();check(text.includes(file.name)&&text.includes(file.sha256)&&text.includes(file.size.toLocaleString('zh-CN')),'file_metadata_mismatch');
  }
  stage('ui_real_downloads');
  const downloadDir=path.join(data,'verification/18-downloads',activeReportId);fs.mkdirSync(downloadDir,{recursive:true});
  for(const id of ['html','csv']){
    const file=dto.files.find(item=>item.file_id===id);
    const waiting=page.waitForEvent('download');await record.locator(`button[data-file-id="${id}"]`).click();const download=await waiting;
    const filename=`datapilot-${activeReportId}-${file.name}`;
    check(download.suggestedFilename()===filename,'ui_filename_mismatch');
    const target=path.join(downloadDir,filename);await download.saveAs(target);
    const actual=fs.readFileSync(target);check(actual.equals(bytes.get(id))&&sha(actual)===file.sha256,'ui_download_bytes_mismatch');
    report.downloads.push({file_id:id,path:target,size:actual.length,sha256:sha(actual),actual_browser_download_event:true});save();
  }
  stage('component_controller_lost_response_probe');
  report.controller_probe=await page.evaluate(async dto=>{
    const {createReportController,validateReport}=await import('/workbench/assets/reports.js');
    const {PendingSubmissions}=await import('/workbench/assets/submission.js');
    const pending=new PendingSubmissions(()=>crypto.randomUUID()),keys=[];let posts=0;
    const request=async(_endpoint,options={})=>{
      if(options.method==='POST'){keys.push(options.idempotencyKey);posts++;if(posts===1)throw new TypeError('simulated_lost_response');return structuredClone(dto);}
      return {items:posts>=2?[structuredClone(dto)]:[]};
    };
    const controller=createReportController({request,pendingSubmissions:pending});
    await controller.select(dto.query_id,dto.result_sha256);const noPostOnSelect=posts===0;
    await controller.generate();const retained=Boolean(pending.peek(`/${dto.query_id}/reports`));
    await controller.generate();const sameKey=keys.length===2&&keys[0]===keys[1],cleared=!pending.peek(`/${dto.query_id}/reports`);
    let wrongQueryRejected=false,urlRejected=false;
    try{validateReport({...dto,query_id:crypto.randomUUID()},{queryId:dto.query_id,resultSha256:dto.result_sha256});}catch{wrongQueryRejected=true;}
    const bad=structuredClone(dto);bad.files[0].download_url='https://example.invalid/leak';
    try{validateReport(bad,{queryId:dto.query_id,resultSha256:dto.result_sha256});}catch{urlRejected=true;}
    controller.clear();return {is_component_probe:true,real_model_business_case:false,no_post_on_select:noPostOnSelect,lost_response_retains_key:retained,retry_uses_same_key:sameKey,success_clears_pending:cleared,wrong_query_rejected:wrongQueryRejected,external_download_url_rejected:urlRejected};
  },dto);
  check(Object.entries(report.controller_probe).filter(([key])=>!['is_component_probe','real_model_business_case'].includes(key)).every(([,value])=>value===true),'controller_probe_failed');
  async function capture(surface,activePage,label,width,height){
    await activePage.setViewportSize({width,height});await activePage.waitForTimeout(150);
    const layout=await activePage.evaluate(()=>({overflow:document.documentElement.scrollWidth>innerWidth,minimum_svg_font_px:Math.min(...[...document.querySelectorAll('svg text')].map(node=>parseFloat(getComputedStyle(node).fontSize))),local_storage_keys:(()=>{try{return localStorage.length;}catch{return 0;}})(),session_storage_keys:(()=>{try{return sessionStorage.length;}catch{return 0;}})(),url_clean:!location.search&&!location.hash}));
    check(!layout.overflow,'page_horizontal_overflow');check(layout.minimum_svg_font_px>=12,'svg_font_below_12px');
    check(layout.local_storage_keys===0&&layout.session_storage_keys===0&&layout.url_clean,'credential_storage_or_url_violation');
    const screenshot=path.join(path.dirname(output),`${path.basename(output,path.extname(output))}-${surface}-${label}.png`);await activePage.screenshot({path:screenshot,fullPage:true});
    report.layouts.push({surface,label,width,height,screenshot,screenshot_sha256:sha(fs.readFileSync(screenshot)),...layout});save();
  }
  stage('workbench_responsive_layout');
  for(const [label,width,height]of [['desktop',1440,1000],['mobile',390,844],['small',320,740]])await capture('workbench',page,label,width,height);
  check(await page.locator('#token').inputValue()==='','token_input_not_cleared');
  stage('open_actual_saved_file_offline_no_javascript');
  offlineContext=await context.browser().newContext({javaScriptEnabled:false,viewport:{width:1440,height:1000},serviceWorkers:'block',reducedMotion:'reduce'});
  let offlineRequests=0;
  const savedHtml=report.downloads.find(file=>file.file_id==='html').path,fileURL=pathToFileURL(savedHtml).href;
  await offlineContext.route('**/*',route=>{if(route.request().url()!==fileURL){offlineRequests++;return route.abort();}return route.continue();});
  const offline=await offlineContext.newPage();await offline.goto(fileURL,{waitUntil:'load'});
  check(await offline.locator('script,iframe,img,object,embed,link,form,base').count()===0,'offline_active_resource_element');
  const observed=await offline.evaluate(()=>({csp:document.querySelector('meta[http-equiv="Content-Security-Policy"]')?.content,styles:[...document.querySelectorAll('style')].map(item=>item.textContent),background:getComputedStyle(document.documentElement).backgroundColor,applied_css_rules:[...document.styleSheets].reduce((sum,sheet)=>sum+sheet.cssRules.length,0),links:[...document.querySelectorAll('a')].map(item=>item.getAttribute('href')),evidence:[...document.querySelectorAll('tr.evidence')].map(item=>({id:item.id,text:item.textContent,cells:[...item.querySelectorAll('th,td')].map(cell=>cell.textContent)})),svg_count:document.querySelectorAll('svg.plot').length,svg_active:[...document.querySelectorAll('svg *')].filter(node=>[...node.attributes].some(attr=>attr.name.startsWith('on')||['href','xlink:href','style'].includes(attr.name))).length}));
  check(observed.styles.length===1,'offline_style_count');
  const styleHash=crypto.createHash('sha256').update(observed.styles[0]).digest('base64');
  check(observed.csp?.includes(`style-src 'sha256-${styleHash}'`)&&observed.csp.includes("script-src 'none'"),'offline_csp_style_hash_mismatch');
  check(observed.applied_css_rules>0&&observed.background!=='rgba(0, 0, 0, 0)','offline_csp_blocked_actual_styles');
  check(observed.svg_count===bundle.charts.length&&observed.svg_active===0,'offline_svg_contract_violation');
  const numeric=new Map(evidence.numeric_index.map(item=>[item.evidence_id,item]));
  check(observed.evidence.length===numeric.size,'offline_evidence_row_count');
  for(const row of observed.evidence){const item=numeric.get(row.id);check(item&&row.cells[3]===(item.exact_value??'不可计算')&&row.text.includes(item.source_path),'offline_numeric_evidence_mismatch');}
  check(observed.links.every(link=>link.startsWith('#')&&numeric.has(link.slice(1))),'offline_external_or_broken_link');
  // Recomputed source positions are checked against real inert DOM primitives.
  report.svg_geometry=[];
  const close=(actual,expected)=>Number.isFinite(actual)&&Math.abs(actual-expected)<0.00001;
  for(const [index,chart]of bundle.charts.entries()){
    const image=offline.locator('svg.plot').nth(index);
    const actual=await image.evaluate(node=>({rects:[...node.querySelectorAll('rect')].map(item=>({x:parseFloat(item.getAttribute('x')),width:parseFloat(item.getAttribute('width')),y:parseFloat(item.getAttribute('y'))})),circles:[...node.querySelectorAll('circle')].map(item=>({cx:parseFloat(item.getAttribute('cx')),cy:parseFloat(item.getAttribute('cy'))})),links:[...node.querySelectorAll('line[stroke-width="2"]')].map(item=>({x1:parseFloat(item.getAttribute('x1')),x2:parseFloat(item.getAttribute('x2')),y1:parseFloat(item.getAttribute('y1')),y2:parseFloat(item.getAttribute('y2'))}))}));
    const points=chart.points.filter(item=>item.position!==null);
    if(chart.type==='time_series'){
      check(actual.circles.length===points.length&&actual.links.length===chart.links.length,'offline_trend_marks_mismatch');
      for(const [i,point]of points.entries())check(close(actual.circles[i].cx,3+94*point.x)&&close(actual.circles[i].cy,220-186*point.position),'offline_trend_position_mismatch');
      for(const [i,link]of chart.links.entries()){const from=chart.points.find(p=>p.key===link.from_key),to=chart.points.find(p=>p.key===link.to_key),mark=actual.links[i];check(close(mark.x1,3+94*from.x)&&close(mark.x2,3+94*to.x)&&close(mark.y1,220-186*from.position)&&close(mark.y2,220-186*to.position),'offline_link_position_mismatch');}
    }else{
      const bars=points.filter(p=>p.position!==chart.axis.zero),zero=points.filter(p=>p.position===chart.axis.zero);
      check(actual.rects.length===bars.length&&actual.circles.length===zero.length,'offline_bar_mark_count');
      for(const [i,point]of bars.entries())check(close(actual.rects[i].x,3+94*Math.min(point.position,chart.axis.zero))&&close(actual.rects[i].width,94*Math.abs(point.position-chart.axis.zero)),'offline_bar_position_mismatch');
    }
    report.svg_geometry.push({chart_id:chart.id,type:chart.type,points:points.length,links:chart.links.length,positions_match_source:true});
  }
  if(mode==='comparison')check(new Set(bundle.charts.map(chart=>chart.type)).size===4,'comparison_four_chart_families_missing');
  if(mode==='gap_trend'){const trend=bundle.charts.find(chart=>chart.type==='time_series'&&chart.metric.id==='net_sales');check(trend&&trend.links.length===0&&trend.points.length===2,'gap_trend_joined_or_filled');}
  for(const [label,width,height]of [['desktop',1440,1000],['mobile',390,844],['small',320,740]])await capture('offline',offline,label,width,height);
  check(offlineRequests===0,'offline_outbound_attempt');
  check(report.page_error_count===0&&report.console_error_count===0,'workbench_runtime_error');
  check(report.external_requests_blocked===0&&report.mutation_requests_blocked===0,'unexpected_workbench_request');
  report.offline={actual_downloaded_file:savedHtml,sha256:sha(fs.readFileSync(savedHtml)),javascript_disabled:true,external_request_attempts:offlineRequests,csp_style_hash_applied:true,all_numeric_pointers_rendered:true,inert_svg:true};
  report.actual_report_post_count=actualReportPosts;
  await page.locator('#disconnect').click();await page.locator('#access').waitFor({state:'visible'});
  check(await page.locator('.report-record').count()===0,'disconnect_report_records_not_cleared');
  report.status='passed';report.finished_at=new Date().toISOString();save();
  process.stdout.write(JSON.stringify({status:'passed',query_id:queryId,report_id:reportId,report:output})+'\n');
}catch(error){report.status='failed';report.error_type=error?.constructor?.name||'Error';report.error_code=/^[a-z0-9_]+$/.test(error.message)?error.message:'browser_operation_failed';save();process.stdout.write(JSON.stringify({status:'failed',error_code:report.error_code,report:output})+'\n');process.exitCode=1;}
finally{if(offlineContext)await offlineContext.close();if(context)await context.close();}
