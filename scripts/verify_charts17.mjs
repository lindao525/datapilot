/** Real Chromium chart acceptance. This driver only performs GET requests. */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {createRequire} from 'node:module';

const args=process.argv.slice(2),option=(name,fallback)=>{const i=args.indexOf(name);return i<0?fallback:args[i+1];};
const mode=option('--mode','inspect'),base=new URL(option('--base-url','http://127.0.0.1:8000'));
const queryId=option('--query-id',''),data=path.resolve(process.env.DATAPILOT_DATA_DIR || 'D:/Project/cr/datapilot/data');
const output=path.resolve(option('--output',path.join(data,'verification/17-browser-inspect.json')));
const report={mode,query_id:queryId,started_at:new Date().toISOString(),stage:'validate_inputs',page_error_count:0,console_error_count:0,external_requests_blocked:0,mutation_requests_blocked:0,layouts:[]};
const check=(valid,code)=>{if(!valid)throw new Error(code);};
const sha=value=>crypto.createHash('sha256').update(value).digest('hex');
function save(){fs.mkdirSync(path.dirname(output),{recursive:true});const tmp=output+'.pending';fs.writeFileSync(tmp,JSON.stringify(report,null,2)+'\n');fs.renameSync(tmp,output);}
function stage(value){report.stage=value;save();}
let context;
try{
  check(['inspect','comparison','gap_trend'].includes(mode),'invalid_mode');
  check(/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(queryId),'invalid_query_id');
  check(base.protocol==='http:'&&base.hostname==='127.0.0.1'&&!base.username&&!base.password&&!base.search&&!base.hash,'loopback_only');
  const relative=path.relative(path.join(data,'verification'),output);
  check(relative&&!relative.startsWith('..')&&!path.isAbsolute(relative),'output_outside_verification');
  check(data.slice(0,2).toUpperCase()==='D:','data_must_be_on_d_drive');
  process.env.PLAYWRIGHT_BROWSERS_PATH=path.join(data,'cache/ms-playwright');
  process.env.TEMP=process.env.TMP=path.join(data,'tmp');fs.mkdirSync(process.env.TEMP,{recursive:true});
  const runtime=process.env.DATAPILOT_PLAYWRIGHT_MODULE || 'C:/Users/31129/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright';
  const require=createRequire(import.meta.url),{chromium}=require(runtime),version=require(path.join(runtime,'package.json')).version;
  check(version==='1.62.1','unexpected_playwright_version');report.playwright_version=version;
  report.browser_executable=chromium.executablePath();check(path.resolve(report.browser_executable).startsWith(path.resolve(process.env.PLAYWRIGHT_BROWSERS_PATH)+path.sep),'browser_cache_outside_d_drive');
  report.node_version=process.version;check(/^v24\./.test(process.version),'unexpected_node_major_version');
  const serverFile=process.env.DATAPILOT_CHART_SERVER_PROOF;check(serverFile,'owned_server_proof_required');
  check(path.resolve(serverFile).startsWith(path.join(data,'verification')+path.sep),'server_proof_outside_verification');
  const server=JSON.parse(fs.readFileSync(serverFile,'utf8'));
  check(new URL(server.base_url).href===base.href&&server.query_id===queryId&&Number.isInteger(server.api_identity?.pid),'server_identity_binding_mismatch');
  report.server_proof_file=serverFile;report.api_identity=server.api_identity;
  const privateFile=process.env.DATAPILOT_SEMANTIC_ACCESS_FILE;check(privateFile,'private_access_file_required');
  const access=JSON.parse(fs.readFileSync(privateFile,'utf8').replace(/^\uFEFF/,''));
  let token=access.principals.find(row=>row.scope.principal_id===(process.env.DATAPILOT_BROWSER_PRINCIPAL || 'local-reference'))?.token;
  check(typeof token==='string'&&token.length>=32,'private_principal_not_found');
  const privateBearer=token,profile=fs.mkdtempSync(path.join(data,'tmp/17-browser-'));
  stage('launch_browser');
  context=await chromium.launchPersistentContext(profile,{headless:true,viewport:{width:1440,height:1000},serviceWorkers:'block',reducedMotion:'reduce',args:['--disable-background-networking','--disable-component-update','--no-first-run']});
  report.browser_version=context.browser()?.version() || 'persistent Chromium';
  const page=context.pages()[0] || await context.newPage();page.setDefaultTimeout(30000);
  async function waitForResponsiveCharts(){
    await page.waitForFunction(()=>[...document.querySelectorAll('#charts-slot .chart-plot')].every(wrap=>{
      const image=wrap.querySelector('svg');return image&&image.hasAttribute('data-plot-left')&&image.hasAttribute('data-plot-width')&&Math.abs(Number(image.dataset.layoutWidth)-wrap.clientWidth)<=1&&Math.abs(image.getBoundingClientRect().width-wrap.clientWidth)<=1&&Math.abs(image.viewBox.baseVal.width-wrap.clientWidth)<=1;
    }),{},{timeout:10000});
  }
  async function verifyGeometry(chart,figure){
    if(chart.status!=='available')return {chart_id:chart.id,status:chart.status};
    const geometry=await figure.locator('.chart-plot > svg').evaluate(image=>{
      const wrap=image.closest('.chart-plot'),bounds=image.getBoundingClientRect(),viewport=wrap.getBoundingClientRect(),zero=image.querySelector('line.chart-zero');
      const numbers=node=>Object.fromEntries(['x','y','width','height','cx','cy','r','x1','x2','y1','y2'].map(key=>[key,node?.hasAttribute(key)?Number(node.getAttribute(key)):null]));
      return {left:Number(image.dataset.plotLeft),top:Number(image.dataset.plotTop),width:Number(image.dataset.plotWidth),height:Number(image.dataset.plotHeight),svg_width:image.viewBox.baseVal.width,svg_height:image.viewBox.baseVal.height,rendered_width:bounds.width,rendered_height:bounds.height,visible_width:wrap.clientWidth,wrap_scroll_width:wrap.scrollWidth,wrap_scroll_left:wrap.scrollLeft,svg_offset_left:bounds.left-viewport.left-wrap.clientLeft,zero:numbers(zero),marks:[...image.querySelectorAll('g.chart-mark')].map(mark=>{const primitive=mark.querySelector('rect,circle');return {key:mark.dataset.pointKey,tag:primitive.tagName,...numbers(primitive)};}),links:[...image.querySelectorAll('line.chart-series-line')].map(numbers)};
    });
    check(['left','top','width','height','svg_width','svg_height','rendered_width','rendered_height','visible_width'].every(key=>Number.isFinite(geometry[key]))&&geometry.width>0&&geometry.height>0,'responsive_geometry_missing_or_nonfinite');
    check(Math.abs(geometry.svg_width-geometry.visible_width)<=1&&Math.abs(geometry.rendered_width-geometry.visible_width)<=1&&Math.abs(geometry.rendered_height-geometry.svg_height)<=1,'plot_does_not_match_visible_width');
    check(geometry.wrap_scroll_width<=geometry.visible_width+1&&geometry.wrap_scroll_left===0&&Math.abs(geometry.svg_offset_left)<=1,'plot_requires_horizontal_scroll');
    check(geometry.left>=0&&geometry.top>=0&&geometry.left+geometry.width<=geometry.svg_width+0.001&&geometry.top+geometry.height<=geometry.svg_height+0.001,'plot_area_outside_visible_svg');
    const close=(actual,expected)=>Number.isFinite(actual)&&Math.abs(actual-expected)<0.001;
    const px=point=>geometry.left+point.x*geometry.width,py=point=>geometry.top+(1-point.position)*geometry.height;
    for(const point of chart.points.filter(point=>point.exact!==null)){
      const mark=geometry.marks.find(mark=>mark.key===point.key);check(mark,'chart_point_geometry_missing');
      if(chart.type==='time_series')check(mark.tag==='circle'&&close(mark.cx,px(point))&&close(mark.cy,py(point)),'time_point_geometry_mismatch');
      else check(mark.tag==='rect'&&close(mark.x,geometry.left+Math.min(point.position,chart.axis.zero)*geometry.width)&&close(mark.width,Math.abs(point.position-chart.axis.zero)*geometry.width),'bar_geometry_mismatch');
      const from=mark.tag==='circle'?mark.cx-mark.r:mark.x,to=mark.tag==='circle'?mark.cx+mark.r:mark.x+mark.width;
      check(from>=-0.001&&to<=geometry.visible_width+0.001,'business_mark_horizontally_clipped');
    }
    const zero=geometry.zero;
    check([zero.x1,zero.x2].every(value=>Number.isFinite(value)&&value>=0&&value<=geometry.visible_width),'zero_axis_horizontally_clipped');
    if(chart.type==='time_series')check(close(zero.x1,geometry.left)&&close(zero.x2,geometry.left+geometry.width)&&close(zero.y1,geometry.top+(1-chart.axis.zero)*geometry.height)&&close(zero.y2,zero.y1),'time_zero_axis_mismatch');
    else check(close(zero.x1,geometry.left+chart.axis.zero*geometry.width)&&close(zero.x2,zero.x1),'bar_zero_axis_mismatch');
    check(geometry.links.length===chart.links.length,'trend_link_geometry_count_mismatch');
    for(const [index,link]of chart.links.entries()){
      const from=chart.points.find(point=>point.key===link.from_key),to=chart.points.find(point=>point.key===link.to_key),actual=geometry.links[index];
      check(close(actual.x1,px(from))&&close(actual.y1,py(from))&&close(actual.x2,px(to))&&close(actual.y2,py(to)),'trend_link_geometry_mismatch');
    }
    const selected=chart.points.find(point=>point.exact!==null);
    if(selected){
      check(await figure.locator(`g.chart-mark[data-point-key="${selected.key}"].is-selected`).count()===1,'resize_lost_selected_mark');
      check(await figure.locator(`tr[data-point-key="${selected.key}"] button[aria-pressed="true"]`).count()===1,'resize_lost_selected_table_row');
      const locator=await figure.locator('line.chart-locator.is-visible').evaluate(node=>({x1:Number(node.getAttribute('x1')),x2:Number(node.getAttribute('x2'))}));
      const expected=chart.type==='time_series'?px(selected):geometry.left+selected.position*geometry.width;
      check(close(locator.x1,expected)&&close(locator.x2,expected),'resize_locator_geometry_mismatch');
    }
    return {chart_id:chart.id,plot_left:geometry.left,plot_top:geometry.top,plot_width:geometry.width,plot_height:geometry.height,visible_width:geometry.visible_width,svg_width:geometry.svg_width,svg_height:geometry.svg_height,marks_fully_visible:true,zero_fully_visible:true,geometry_matches_source:true,selection_preserved:true};
  }
  page.on('pageerror',()=>report.page_error_count++);
  page.on('console',entry=>{if(entry.type()==='error')report.console_error_count++;});
  await context.route('**/*',route=>{const url=new URL(route.request().url());
    if(url.origin!==base.origin){report.external_requests_blocked++;return route.abort();}
    if(!['GET','HEAD'].includes(route.request().method())){report.mutation_requests_blocked++;return route.abort();}
    return route.continue();});
  async function getJson(endpoint){const response=await context.request.get(new URL(endpoint,base).href,{headers:{Authorization:`Bearer ${privateBearer}`}});check(response.status()===200,'get_evidence_failed');return {json:await response.json(),body:await response.body()};}
  stage('read_chart_api');
  const task=await getJson(`/api/v1/tasks/${queryId}`),first=await getJson(`/api/v1/tasks/${queryId}/charts`),second=await getJson(`/api/v1/tasks/${queryId}/charts`),bundle=first.json;
  check(first.body.equals(second.body),'charts_api_bytes_changed');
  check(task.json.status==='completed'&&task.json.result?.status==='completed','task_not_completed');
  check(bundle.query_id===queryId&&bundle.result_sha256===task.json.result_sha256,'chart_source_identity_mismatch');
  report.chart_response_sha256=sha(first.body);report.source_result_sha256=bundle.result_sha256;
  report.chart_types=[...new Set(bundle.charts.map(chart=>chart.type))].sort();
  if(mode==='comparison')check(JSON.stringify(report.chart_types)===JSON.stringify(['contribution_bar','grouped_bar','period_comparison','time_series']),'comparison_chart_families_missing');
  if(mode==='gap_trend'){
    const trend=bundle.charts.find(chart=>chart.type==='time_series'&&chart.metric.id==='net_sales');
    check(trend&&trend.points.length===2&&trend.links.length===0,'gap_trend_connected_or_imputed');
    check(trend.points[0].period.start==='2026-08-01'&&trend.points[1].period.start==='2026-10-01','gap_trend_observations_changed');
  }
  stage('navigate_workbench');
  const navigation=await page.goto(new URL('/workbench',base).href,{waitUntil:'networkidle'});
  check(navigation.status()===200,'workbench_http_status');
  report.csp=Boolean(navigation.headers()['content-security-policy']?.includes("script-src 'self'"));check(report.csp,'csp_missing');
  report.chromium_user_agent=await page.evaluate(()=>navigator.userAgent);
  await page.locator('#token').fill(token);token='';await page.locator('#connect').click();await page.locator('#workspace').waitFor({state:'visible'});
  check(await page.locator('#token').inputValue()==='','token_input_not_cleared');
  stage('select_saved_task');
  while(await page.locator(`#history button[data-query-id="${queryId}"]`).count()===0){check(await page.locator('#more-history').isVisible(),'saved_task_not_in_history');await page.locator('#more-history').click();await page.waitForTimeout(100);}
  await page.locator(`#history button[data-query-id="${queryId}"]`).click();
  await page.waitForFunction(id=>document.querySelector('#task-id')?.textContent===id,queryId);
  await page.locator('#charts-slot figure.analysis-chart').first().waitFor({state:'visible'});
  stage('verify_real_marks_and_tables');report.chart_assertions=[];
  for(const chart of bundle.charts){
    const figure=page.locator(`#charts-slot figure[data-chart-id="${chart.id}"]`);
    check(await figure.count()===1,'chart_figure_missing');
    check(await figure.getAttribute('data-chart-type')===chart.type,'chart_type_mismatch');
    check(await figure.locator('table.chart-data tbody tr').count()===chart.points.length,'chart_table_count_mismatch');
    check(await figure.locator('svg .chart-mark').count()===chart.points.filter(point=>point.exact!==null).length,'chart_mark_count_mismatch');
    check(await figure.locator('line.chart-series-line').count()===chart.links.length,'trend_line_count_mismatch');
    for(const point of chart.points){
      const row=figure.locator(`table.chart-data tr[data-point-key="${point.key}"]`),cells=row.locator('td');
      check((await cells.nth(0).textContent()).includes(point.label),'point_label_mismatch');
      const fullDimensions=await row.locator('small.chart-dimension').allTextContents();
      for(const [name,value]of Object.entries(point.dimensions))check(fullDimensions.includes(`${{channel:'渠道',region:'区域',category:'品类'}[name]}：${JSON.stringify(value)}`),'full_dimension_identity_missing');
      check(await cells.nth(2).textContent()===point.display,'point_display_mismatch');
      const exact=await cells.nth(3).textContent();
      const unavailable={no_paid_orders:'没有成功支付订单，无法计算支付客单价',non_positive_baseline:'基期净销售额非正，变化率无定义',defined_for_groups_only:'此指标仅对分组定义',zero_total_change:'总体净销售额变化为零，变化贡献率无定义'};
      check(point.exact===null?exact===`不可计算：${unavailable[point.unavailable_reason]||point.unavailable_reason}`:exact===`${point.exact} ${chart.metric.unit}`,'point_exact_value_mismatch');
      if(point.contribution_ratio!==null)check(await cells.nth(4).textContent()===point.contribution_ratio,'contribution_ratio_mismatch');
      if(point.exact!==null){const mark=figure.locator(`g.chart-mark[data-point-key="${point.key}"]`),title=await mark.locator('title').textContent();check(title.includes(point.display),'mark_title_value_mismatch');
      }
    }
    const selected=chart.points.find(point=>point.exact!==null);
    if(selected){
      const row=figure.locator(`tr[data-point-key="${selected.key}"]`),button=row.locator('button.chart-select');
      await button.focus();await page.keyboard.press('Enter');
      check(await button.getAttribute('aria-pressed')==='true','keyboard_button_not_selected');
      check((await row.getAttribute('class') || '').includes('is-selected'),'keyboard_table_not_selected');
      check((await figure.locator(`g.chart-mark[data-point-key="${selected.key}"]`).getAttribute('class')).includes('is-selected'),'keyboard_mark_not_selected');
      check(await figure.locator('line.chart-locator.is-visible').count()===1,'keyboard_locator_missing');
      check((await figure.locator('.chart-selection').textContent()).includes(selected.exact),'keyboard_precise_selection_missing');
    }
    report.chart_assertions.push({id:chart.id,type:chart.type,metric:chart.metric.id,points:chart.points.length,links:chart.links.length,exact_table:true,marks:true,geometry:true,keyboard_selection:Boolean(selected)});
  }
  report.real_business_source=true;report.gap_has_no_fabricated_month=mode==='gap_trend'?true:null;
  stage('component_probes');
  report.component_probe=await page.evaluate(async original=>{
    let probeStep='import_module',root,cleanup=()=>{};
    try{
    const {renderChartBundle,validateChartBundle,cleanupCharts}=await import('/workbench/assets/charts.js');
    root=document.createElement('section');root.id='stage17-component-probe';document.body.append(root);
    cleanup=()=>cleanupCharts(root);
    const clone=()=>structuredClone(original),expected={queryId:original.query_id,resultSha256:original.result_sha256};
    const seed=original.charts.find(chart=>chart.points.some(point=>point.exact!==null));if(!seed)throw new Error('probe_seed_missing');
    function make(points){const value=clone(),chart=structuredClone(seed);chart.type='grouped_bar';chart.id='a'.repeat(64);chart.metric={id:'net_sales',title:'净销售额',unit:'CNY_cent',display_unit:'元'};chart.points=points;chart.point_count=points.length;chart.status=points.length?'available':'empty';chart.reason=points.length?null:'no_group_rows';chart.links=[];chart.omitted_count=0;chart.axis={min_exact:'-9007199254740993',max_exact:'9007199254740993',zero:0.5,ticks:[{position:0,exact:'-9007199254740993',label:'-90,071,992,547,409.93'},{position:0.5,exact:'0',label:'0.00'},{position:1,exact:'9007199254740993',label:'90,071,992,547,409.93'}]};value.charts=[chart];value.status=points.length?'available':'unavailable';value.reason=points.length?null:'all_values_unavailable';return value;}
    const point=(index,exact,position,label)=>({...structuredClone(seed.points.find(point=>point.exact!==null)),key:String(index).repeat(64),series:'value',exact,position,label,x:null,period:null,display:exact==='9007199254740993'?'90071992547409.93元':exact==='-9007199254740993'?'-90071992547409.93元':'0.00元',contribution_ratio:null,contribution_unavailable_reason:null,dimensions:{}});
    const malicious='<img src=x onerror="globalThis.__stage17xss=1">';
    probeStep='large_integer_and_inert_labels';
    const large=make([point(1,'9007199254740993',1,malicious),point(2,'-9007199254740993',0,'负值'),point(3,'0',0.5,'零值')]);
    renderChartBundle(root,large,expected);
    const large_exact=root.textContent.includes('9007199254740993 CNY_cent')&&root.textContent.includes('-9007199254740993 CNY_cent');
    const inert_labels=root.textContent.includes(malicious)&&!root.querySelector('img')&&globalThis.__stage17xss===undefined;
    const zero=root.querySelector('g[data-point-key="'+ '3'.repeat(64)+'"] rect');
    const zero_not_positive=zero?.getAttribute('width')==='0'&&root.querySelector('.chart-zero-point')!==null;
    probeStep='all_zero';
    const allzero=make([point(4,'0',0.5,'零一'),point(5,'0',0.5,'零二')]);allzero.charts[0].axis={min_exact:'-1',max_exact:'1',zero:0.5,ticks:[{position:0,exact:'-1',label:'-0.01'},{position:0.5,exact:'0',label:'0.00'},{position:1,exact:'1',label:'0.01'}]};renderChartBundle(root,allzero,expected);
    const all_zero_real_zero=root.querySelectorAll('.chart-mark rect').length===2&&[...root.querySelectorAll('.chart-mark rect')].every(rect=>rect.getAttribute('width')==='0');
    probeStep='empty_observations';
    const empty=make([]);empty.status='empty';empty.reason='no_chartable_observations';renderChartBundle(root,empty,expected);const empty_explicit=Boolean(root.querySelector('.chart-empty'))&&root.querySelectorAll('.chart-mark').length===0;
    probeStep='zero_total_change';
    const contribution=make([point(6,'9007199254740993',1,'增长项'),point(7,'-9007199254740993',0,'抵消项')]);contribution.charts[0].type='contribution_bar';contribution.charts[0].metric.id='net_sales_change';for(const p of contribution.charts[0].points)p.contribution_unavailable_reason='zero_total_change';renderChartBundle(root,contribution,expected);const zero_total_change_reason=root.textContent.includes('不可计算：总变化为零')&&root.querySelectorAll('.chart-mark').length===2;
    probeStep='same_start_distinct_end';
    const overlap=make([point(8,'0',0.5,'短累计'),point(9,'9007199254740993',1,'长累计')]);overlap.charts[0].type='time_series';overlap.charts[0].period={kind:'date_range',start:'2026-08-01',end:'2026-08-20'};for(const [i,p]of overlap.charts[0].points.entries()){p.period={kind:'month_to_date',start:'2026-08-01',end:i===0?'2026-08-10':'2026-08-20'};p.x=0.5;}renderChartBundle(root,overlap,expected);const same_start_distinct_end_kept=root.querySelectorAll('.chart-mark').length===2&&root.querySelectorAll('.chart-series-line').length===0;
    probeStep='unknown_fields_and_schema';
    const unknown=clone();unknown.version='unknown';let rejects_unknown=false;try{validateChartBundle(unknown,expected);}catch{rejects_unknown=true;}
    const extra=clone();extra.options={formatter:'arbitrary code'};let rejects_extra=false;try{validateChartBundle(extra,expected);}catch{rejects_extra=true;}
    cleanup();root.remove();return {is_component_probe:true,real_model_business_case:false,large_exact,inert_labels,zero_not_positive,all_zero_real_zero,empty_explicit,zero_total_change_reason,same_start_distinct_end_kept,rejects_unknown,rejects_extra};
    }catch{cleanup();root?.remove();return {is_component_probe:true,real_model_business_case:false,failed_probe:probeStep};}
  },bundle);
  check(Object.entries(report.component_probe).filter(([key])=>!['is_component_probe','real_model_business_case'].includes(key)).every(([,value])=>value===true),'component_probe_failed');
  stage('verify_responsive_layouts');
  for(const [label,width,height]of [['desktop',1440,1000],['mobile',390,844],['small',320,740]]){
    await page.setViewportSize({width,height});await waitForResponsiveCharts();
    const chartGeometry=[];
    for(const chart of bundle.charts)chartGeometry.push(await verifyGeometry(chart,page.locator(`#charts-slot figure[data-chart-id="${chart.id}"]`)));
    const layout=await page.evaluate(()=>{
      const chartText=[...document.querySelectorAll('#charts-slot svg text')];
      const computedFonts=chartText.map(node=>parseFloat(getComputedStyle(node).fontSize));
      const unsafe=[...document.querySelectorAll('#charts-slot a[href],#charts-slot img[src],#charts-slot iframe,#charts-slot script')];
      const animations=document.getAnimations().filter(item=>item.playState==='running');
      return {overflow:document.documentElement.scrollWidth>innerWidth,local_keys:localStorage.length,session_keys:sessionStorage.length,token_empty:document.querySelector('#token').value==='',url_clean:!location.search&&!location.hash,minimum_svg_font_px:Math.min(...computedFonts),unsafe_elements:unsafe.length,running_animations:animations.length,figures:document.querySelectorAll('#charts-slot figure.analysis-chart').length};
    });
    check(!layout.overflow,'page_horizontal_overflow');
    check(layout.minimum_svg_font_px>=12,'svg_font_below_12px');
    check(layout.local_keys===0&&layout.session_keys===0&&layout.token_empty&&layout.url_clean,'credential_storage_or_url_violation');
    check(layout.unsafe_elements===0&&layout.running_animations===0,'unsafe_chart_resource_or_animation');
    const screenshot=path.join(data,'verification',`${path.basename(output,path.extname(output))}-${label}.png`);await page.screenshot({path:screenshot,fullPage:true});
    report.layouts.push({label,width,height,screenshot,screenshot_sha256:sha(fs.readFileSync(screenshot)),chart_geometry:chartGeometry,...layout});save();
  }
  report.charts_fit_visible_width=true;
  check(report.page_error_count===0&&report.console_error_count===0,'browser_runtime_error');
  check(report.external_requests_blocked===0&&report.mutation_requests_blocked===0,'unexpected_network_request');
  await page.locator('#disconnect').click();await page.locator('#access').waitFor({state:'visible'});
  report.disconnect_clears_charts=await page.locator('#charts-slot').count()===0;
  check(report.disconnect_clears_charts,'disconnect_did_not_clear_charts');
  report.status='passed';report.finished_at=new Date().toISOString();save();
  process.stdout.write(JSON.stringify({status:'passed',mode,query_id:queryId,report:output})+'\n');
}catch(error){report.status='failed';report.error_type=error?.constructor?.name || 'Error';report.error_code=/^[a-z0-9_]+$/.test(error.message)?error.message:'browser_operation_failed';save();process.stdout.write(JSON.stringify({status:'failed',error_code:report.error_code,report:output})+'\n');process.exitCode=1;}
finally{if(context)await context.close();}
