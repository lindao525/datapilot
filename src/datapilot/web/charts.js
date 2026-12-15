// Chart geometry is a bounded server projection. Decimal strings remain strings
// throughout presentation; the browser never derives business amounts from floats.
import {element} from './render.js';

const VERSION='datapilot-charts-1.0.0';
const TYPES=new Set(['grouped_bar','period_comparison','contribution_bar','time_series']);
const METRICS=new Set(['paid_amount','refund_amount','net_sales','paid_order_count','paid_aov','net_sales_change','net_sales_growth','net_sales_contribution']);
const UNITS=new Set(['CNY_cent','CNY','orders','ratio']);
const STATES=new Set(['available','empty','unavailable']);
const HASH=/^[a-f0-9]{64}$/;
const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const DECIMAL=/^-?(?:0|[1-9]\d*)(?:\.\d+)?$/;
const NS='http://www.w3.org/2000/svg';
const SERIES={value:'观察值',current:'当前期',baseline:'基期'};
const REASONS={all_values_unavailable:'所有观察值均不可计算',no_group_rows:'没有可展示的分组',no_chartable_observations:'当前结果没有可绘制的观察值',bundle_byte_limit:'图表数据超过展示上限，请结合下方原始结果核验'};
const WARNINGS={label_truncated:'长标签已截短，请结合数据表核验',synthetic_data:'可复现模拟数据',independent_transactions:'不同时点查询，详见任务证据',incomparable_gaps:'不可比或缺失期间保留断点',non_additive_metric:'此指标不可按分组直接相加'};
const UNAVAILABLE={no_paid_orders:'没有成功支付订单，无法计算支付客单价',non_positive_baseline:'基期净销售额非正，变化率无定义',defined_for_groups_only:'此指标仅对分组定义',zero_total_change:'总体净销售额变化为零，变化贡献率无定义'};
const unavailableText=value=>UNAVAILABLE[value]||value;
const check=(valid)=>{if(!valid)throw new Error('invalid_chart_bundle');};
const str=(value,max=2000)=>typeof value==='string'&&value.length<=max;
const hash=value=>str(value,64)&&HASH.test(value);
const uuid=value=>str(value,36)&&UUID.test(value);
const list=(value,max)=>Array.isArray(value)&&value.length<=max;
const coord=value=>typeof value==='number'&&Number.isFinite(value)&&value>=0&&value<=1;
const integer=value=>Number.isSafeInteger(value)&&value>=0;
const decimal=value=>str(value,2048)&&DECIMAL.test(value);
function keys(value,names) {check(value!==null&&typeof value==='object'&&!Array.isArray(value));check(Object.keys(value).length===names.length&&names.every(name=>Object.hasOwn(value,name)));}
function fraction(value) {const neg=value.startsWith('-'),raw=neg?value.slice(1):value,[whole,part='']=raw.split('.');return [BigInt(`${neg?'-':''}${whole}${part}`),10n**BigInt(part.length)];}
function compare(a,b) {const [an,ad]=fraction(a),[bn,bd]=fraction(b);return an*bd<bn*ad?-1:an*bd>bn*ad?1:0;}
function normalized(exact,min,max) {const [n,d]=fraction(exact),[lo,ld]=fraction(min),[hi,hd]=fraction(max);const numerator=(n*ld-lo*d)*hd,denominator=d*(hi*ld-lo*hd);return Number(numerator*1000000000n/denominator)/1000000000;}
function date(value) {if(!str(value,10)||!/^\d{4}-\d{2}-\d{2}$/.test(value)||value.startsWith('0000'))return false;const day=new Date(`${value}T00:00:00Z`);return Number.isFinite(day.getTime())&&day.toISOString().slice(0,10)===value;}
function period(value) {keys(value,['kind','start','end']);check(['calendar_month','date_range','month_to_date'].includes(value.kind)&&date(value.start)&&date(value.end)&&value.start<value.end);}
function strings(value,max=100) {check(list(value,max)&&value.every(item=>str(item,2000)));}
function source(value) {
  keys(value,['catalog_version','catalog_sha256','step_ids','plan_ids','data_batch','model_call_refs']);
  check(str(value.catalog_version,160)&&hash(value.catalog_sha256));strings(value.step_ids,100);check(value.step_ids.every(id=>str(id,160)));
  check(list(value.plan_ids,100)&&value.plan_ids.every(hash));check(list(value.model_call_refs,1000)&&value.model_call_refs.every(uuid));
  if(value.data_batch!==null) {keys(value.data_batch,['dataset_id','manifest_sha256','imported_at']);check(str(value.data_batch.dataset_id,160)&&hash(value.data_batch.manifest_sha256)&&str(value.data_batch.imported_at,80));}
}

// Reject unknown fields (including backend bindings), wrong result identity,
// invalid scales, and inferred line connections before creating any DOM nodes.
export function validateChartBundle(bundle,expected) {
  check(new TextEncoder().encode(JSON.stringify(bundle)).length<=1024*1024);
  keys(bundle,['version','query_id','result_sha256','status','reason','charts','warnings','omitted_count','source']);
  check(bundle.version===VERSION&&uuid(bundle.query_id)&&hash(bundle.result_sha256));
  check(expected&&bundle.query_id===expected.queryId&&bundle.result_sha256===expected.resultSha256);
  check(STATES.has(bundle.status)&&(bundle.reason===null||Object.hasOwn(REASONS,bundle.reason))&&integer(bundle.omitted_count));strings(bundle.warnings,100);source(bundle.source);
  check(list(bundle.charts,64));const ids=new Set();
  for(const chart of bundle.charts) {
    keys(chart,['id','type','title','metric','status','reason','period','baseline_period','filters','points','axis','point_count','omitted_count','warnings','links']);
    check(hash(chart.id)&&!ids.has(chart.id));ids.add(chart.id);check(TYPES.has(chart.type)&&str(chart.title,240)&&STATES.has(chart.status));
    check(chart.reason===null||Object.hasOwn(REASONS,chart.reason));keys(chart.metric,['id','title','unit','display_unit']);check(METRICS.has(chart.metric.id)&&UNITS.has(chart.metric.unit)&&str(chart.metric.title,160)&&str(chart.metric.display_unit,80));
    period(chart.period);if(chart.baseline_period!==null)period(chart.baseline_period);
    check(list(chart.filters,16));for(const filter of chart.filters){keys(filter,['dimension','values']);check(str(filter.dimension,80));strings(filter.values,100);}
    check(list(chart.points,100)&&chart.point_count===chart.points.length&&integer(chart.omitted_count));strings(chart.warnings,100);
    keys(chart.axis,['min_exact','max_exact','zero','ticks']);const axis=chart.axis;
    check(decimal(axis.min_exact)&&decimal(axis.max_exact)&&compare(axis.min_exact,axis.max_exact)<0&&compare(axis.min_exact,'0')<=0&&compare(axis.max_exact,'0')>=0&&coord(axis.zero));
    check(Math.abs(axis.zero-normalized('0',axis.min_exact,axis.max_exact))<0.000002);
    check(list(axis.ticks,20));let last=-1;for(const tick of axis.ticks){keys(tick,['position','exact','label']);check(coord(tick.position)&&tick.position>last&&decimal(tick.exact)&&str(tick.label,160)&&compare(tick.exact,axis.min_exact)>=0&&compare(tick.exact,axis.max_exact)<=0);check(Math.abs(tick.position-normalized(tick.exact,axis.min_exact,axis.max_exact))<0.000002);last=tick.position;}
    const points=new Map();let numeric=0;
    for(const point of chart.points) {
      keys(point,['key','label','dimensions','series','exact','display','unavailable_reason','position','x','period','evidence','contribution_ratio','contribution_unavailable_reason']);
      check(hash(point.key)&&!points.has(point.key)&&str(point.label,160)&&Object.hasOwn(SERIES,point.series)&&str(point.display,2200));points.set(point.key,point);
      check(point.dimensions!==null&&typeof point.dimensions==='object'&&!Array.isArray(point.dimensions)&&Object.keys(point.dimensions).length<=3);for(const [name,value]of Object.entries(point.dimensions))check(['channel','region','category'].includes(name)&&str(value,100)&&value.length>0);
      check(point.unavailable_reason===null||str(point.unavailable_reason,500));if(point.period!==null)period(point.period);
      check(point.contribution_ratio===null||decimal(point.contribution_ratio));
      check(point.contribution_unavailable_reason===null||point.contribution_unavailable_reason==='zero_total_change');
      if(chart.type==='contribution_bar')check(point.contribution_ratio===null?point.contribution_unavailable_reason==='zero_total_change':point.contribution_unavailable_reason===null);
      else check(point.contribution_ratio===null&&point.contribution_unavailable_reason===null);
      check(list(point.evidence,100));for(const ref of point.evidence){keys(ref,['step_id','plan_id','component']);check(str(ref.step_id,160)&&hash(ref.plan_id)&&['current','baseline_inferred','group','change'].includes(ref.component)&&bundle.source.step_ids.includes(ref.step_id)&&bundle.source.plan_ids.includes(ref.plan_id));}
      if(point.exact===null)check(point.position===null&&point.unavailable_reason!==null);
      else {check(decimal(point.exact)&&coord(point.position)&&point.unavailable_reason===null&&compare(point.exact,axis.min_exact)>=0&&compare(point.exact,axis.max_exact)<=0);check(Math.abs(point.position-normalized(point.exact,axis.min_exact,axis.max_exact))<0.000002);numeric++;}
      if(chart.type==='time_series')check(point.series==='value'&&point.period!==null&&coord(point.x)&&Object.keys(point.dimensions).length===0);
      else check(point.x===null);
      if(chart.type!=='period_comparison')check(point.series==='value');
    }
    check(chart.status===(numeric?'available':chart.points.length?'unavailable':'empty'));
    check(chart.reason===(numeric?null:chart.points.length?'all_values_unavailable':'no_group_rows'));
    if(chart.type==='time_series'&&chart.points.length){const first=Date.parse(`${chart.points[0].period.start}T00:00:00Z`),lastDate=Date.parse(`${chart.points.at(-1).period.start}T00:00:00Z`);let previous=null;for(const point of chart.points){check((!previous||point.period.start>previous.start||(point.period.start===previous.start&&point.period.end>previous.end))&&point.period.kind===chart.points[0].period.kind);previous=point.period;const expectedX=lastDate===first ? .5 : (Date.parse(`${point.period.start}T00:00:00Z`)-first)/(lastDate-first);check(Math.abs(point.x-expectedX)<0.000002);}}
    check(list(chart.links,100));const links=new Set();
    for(const link of chart.links){keys(link,['from_key','to_key']);const a=points.get(link.from_key),b=points.get(link.to_key),key=`${link.from_key}/${link.to_key}`;check(hash(link.from_key)&&hash(link.to_key)&&chart.type==='time_series'&&a&&b&&a.exact!==null&&b.exact!==null&&a.x<b.x&&a.period.kind===b.period.kind&&a.period.end===b.period.start&&chart.points.indexOf(b)===chart.points.indexOf(a)+1&&!links.has(key));links.add(key);}
  }
  const available=bundle.charts.some(chart=>chart.status==='available'),unavailable=bundle.charts.some(chart=>chart.status==='unavailable');
  if(bundle.reason==='bundle_byte_limit')check(bundle.status==='unavailable'&&!bundle.charts.length&&bundle.omitted_count>0);
  else{check(bundle.status===(available?'available':unavailable?'unavailable':'empty'));check(bundle.reason===(available?null:unavailable?'all_values_unavailable':'no_chartable_observations'));}
  return bundle;
}

export function barGeometry(position,zero) {check(coord(position)&&coord(zero));return {start:Math.min(position,zero),width:Math.abs(position-zero)};}
export function explicitSegments(chart) {const points=new Map(chart.points.map(point=>[point.key,point]));return chart.links.map(link=>[points.get(link.from_key),points.get(link.to_key)]);}

export function chartLayout(visibleWidth,line,pointCount) {
  const width=typeof visibleWidth==='number'&&Number.isFinite(visibleWidth)&&visibleWidth>0?visibleWidth:640;
  const left=line?Math.min(80,Math.max(75,width*.2)):Math.min(160,Math.max(75,width*.25)),right=width<480?18:25,top=line?28:36,bottom=42;
  const height=line?270:Math.max(144,pointCount*36+top+bottom);
  return {width,left,right,top,bottom,height,plotWidth:Math.max(1,width-left-right),plotHeight:height-top-bottom,fontSize:12};
}

function axisLabel(tick,metric,limit) {
  if(tick.label.length<=limit)return tick.label;
  const negative=tick.exact.startsWith('-'),raw=negative?tick.exact.slice(1):tick.exact,[whole,part='']=raw.split('.'),digits=whole+part,first=digits.search(/[1-9]/);
  if(first<0)return '0';
  const exponent=whole.length-first-1+(metric.unit==='CNY_cent'?-2:metric.unit==='ratio'?2:0),sign=negative?'-':'',prefix=['CNY_cent','CNY'].includes(metric.unit)?'¥':'',suffix=metric.unit==='ratio'?'%':metric.unit==='orders'?'单':'';
  const significant=digits.slice(first,first+3).padEnd(3,'0'),mantissa=limit<11?significant[0]:`${significant[0]}.${significant.slice(1)}`;
  return `约${prefix}${sign}${mantissa}e${exponent}${suffix}`;
}

const bundleCleanups=new WeakMap();
export function cleanupCharts(target) {const cleanups=bundleCleanups.get(target);if(cleanups){for(const cleanup of cleanups)cleanup();bundleCleanups.delete(target);}}

// A separate generation guard protects against fetch implementations which do
// not honor AbortSignal. The caller keeps bearer credentials in its own closure.
export function createChartLoader({request,onLoad,onError}) {
  let generation=0,controller=null,identity='';
  return {
    reset(){generation++;controller?.abort();controller=null;identity='';},
    async load(queryId,resultSha256){
      const key=`${queryId}/${resultSha256}`;if(key===identity)return;identity=key;controller?.abort();controller=new AbortController();const version=++generation,signal=controller.signal;
      try{const bundle=await request(queryId,signal);if(signal.aborted||version!==generation)return;validateChartBundle(bundle,{queryId,resultSha256});if(version===generation&&!signal.aborted)onLoad(bundle);}
      catch(error){if(version===generation&&!signal.aborted&&error.name!=='AbortError')onError(error);}
    }
  };
}

function svg(tag,attrs={},text) {const node=document.createElementNS(NS,tag);for(const [key,value]of Object.entries(attrs))node.setAttribute(key,String(value));if(text!==undefined)node.textContent=text;return node;}
function periodText(value) {return value?`${value.start} 至 ${value.end}（不含）`:'—';}
function fullLabel(point) {const names={channel:'渠道',region:'区域',category:'品类'},entries=Object.entries(point.dimensions);return entries.length?entries.map(([key,value])=>`${names[key]} ${JSON.stringify(value)}`).join(' / '):point.label;}
function evidenceDetails(point) {const details=element('details','chart-evidence');details.append(element('summary','','核验关联记录'));for(const ref of point.evidence)details.append(element('p','mono',`${ref.step_id} · ${ref.component} · ${ref.plan_id}`));if(!point.evidence.length)details.append(element('p','','此观察值无额外关联记录'));return details;}
let sequence=0;
function renderChart(chart,bundle,cleanups) {
  const localId=`chart-${++sequence}`,figure=element('figure','analysis-chart');figure.dataset.chartId=chart.id;figure.dataset.chartType=chart.type;
  const heading=element('h4','',chart.title);heading.id=`${localId}-title`;figure.append(heading);
  const description=element('p','chart-description',chart.type==='time_series'?'按真实期间间距排列；仅连接服务端确认可比的相邻观察。':chart.type==='contribution_bar'?'以零为界展示变化金额；贡献比例保留原始正负值。':'横轴包含零；可在图形或下方表格定位同一条观察值。');description.id=`${localId}-desc`;figure.append(description);
  if(chart.type==='period_comparison'){const legend=element('p','chart-legend');legend.append(element('span','chart-legend-current','■ 当前期'),element('span','chart-legend-baseline','▧ 基期'));figure.append(legend);}
  const marks=new Map(),rows=new Map(),buttons=new Map();let selectionLine=null,positions=new Map(),selectedKey=null;
  const selection=element('p','chart-selection','选择图中观察值或表格中的“定位”，查看精确数值。');selection.setAttribute('role','status');selection.setAttribute('aria-live','polite');
  const syncSelection=()=>{for(const [key,node]of marks)node.classList.toggle('is-selected',key===selectedKey);for(const [key,node]of rows)node.classList.toggle('is-selected',key===selectedKey);for(const [key,node]of buttons)node.setAttribute('aria-pressed',String(key===selectedKey));
    const location=positions.get(selectedKey);if(selectionLine){selectionLine.classList.toggle('is-visible',Boolean(location));if(location){selectionLine.setAttribute('x1',String(location.x));selectionLine.setAttribute('x2',String(location.x));selectionLine.setAttribute('y1',String(location.top));selectionLine.setAttribute('y2',String(location.bottom));}}
  };
  const select=point=>{selectedKey=point.key;syncSelection();selection.textContent=`${fullLabel(point)} · ${SERIES[point.series]}：${point.display}${point.exact===null?`；${unavailableText(point.unavailable_reason)}`:`；精确值 ${point.exact} ${chart.metric.unit}`}${point.contribution_unavailable_reason==='zero_total_change'?'；贡献比例不可计算：总变化为零':''}`;};
  if(chart.status==='available'){
    const line=chart.type==='time_series';
    const wrap=element('div','chart-plot');wrap.tabIndex=0;wrap.setAttribute('role','region');wrap.setAttribute('aria-label',`${chart.title}图形，可滚动；下方提供同等数据表`);
    const axisNote=element('p','chart-axis-note','坐标轴较长数值使用约数；精确值请看下表。');axisNote.hidden=true;let lastWidth=0,active=true;
    const draw=visibleWidth=>{
    const layout=chartLayout(visibleWidth,line,chart.points.length),{width,left,right,plotWidth,top,bottom,height,plotHeight}=layout;
    if(width===lastWidth)return;lastWidth=width;marks.clear();positions.clear();let abbreviated=false;
    const image=svg('svg',{viewBox:`0 0 ${width} ${height}`,width,height,'data-plot-left':left,'data-plot-top':top,'data-plot-width':plotWidth,'data-plot-height':plotHeight,'data-layout-width':width,role:'img','aria-labelledby':`${localId}-svg-title ${localId}-svg-desc`});image.append(svg('title',{id:`${localId}-svg-title`},chart.title),svg('desc',{id:`${localId}-svg-desc`},description.textContent));
    const defs=svg('defs'),pattern=svg('pattern',{id:`${localId}-baseline`,width:6,height:6,patternUnits:'userSpaceOnUse'});pattern.append(svg('rect',{width:6,height:6,class:'chart-baseline-bg'}),svg('path',{d:'M-1 1L1 -1M0 6L6 0M5 7L7 5',class:'chart-baseline-hatch'}));defs.append(pattern);image.append(defs);
    for(const tick of chart.axis.ticks){const limit=Math.max(7,Math.floor((line?left-12:plotWidth/(chart.axis.ticks.length>2?2.3:1.8))/7.2)),labelText=axisLabel(tick,chart.metric,limit);abbreviated ||=labelText!==tick.label;
      const label=line?svg('text',{x:left-9,y:top+(1-tick.position)*plotHeight+4,'text-anchor':'end',class:'chart-axis-label'},labelText):svg('text',{x:left+tick.position*plotWidth,y:width<480&&tick.position>0&&tick.position<1&&compare(tick.exact,'0')===0?top-12:height-16,'text-anchor':tick.position===0?'start':tick.position===1?'end':'middle',class:'chart-axis-label'},labelText);
      label.append(svg('title',{},tick.label));
      if(line){const y=top+(1-tick.position)*plotHeight;image.append(svg('line',{x1:left,x2:width-right,y1:y,y2:y,class:'chart-grid'}),label);}else{const x=left+tick.position*plotWidth;image.append(svg('line',{x1:x,x2:x,y1:top,y2:height-bottom,class:'chart-grid'}),label);}}
    const zero=chart.axis.zero;image.append(line?svg('line',{x1:left,x2:width-right,y1:top+(1-zero)*plotHeight,y2:top+(1-zero)*plotHeight,class:'chart-zero'}):svg('line',{x1:left+zero*plotWidth,x2:left+zero*plotWidth,y1:top,y2:height-bottom,class:'chart-zero'}));
    if(line){for(const [a,b]of explicitSegments(chart))image.append(svg('line',{x1:left+a.x*plotWidth,y1:top+(1-a.position)*plotHeight,x2:left+b.x*plotWidth,y2:top+(1-b.position)*plotHeight,class:'chart-series-line'}));
      const dated=chart.points.filter(point=>point.x!==null),labels=(plotWidth>=300?[dated[0],dated[Math.floor((dated.length-1)/2)],dated.at(-1)]:[dated[0],dated.at(-1)]).filter(Boolean),seen=new Set();for(const point of labels){if(seen.has(point.period.start))continue;seen.add(point.period.start);image.append(svg('text',{x:left+point.x*plotWidth,y:height-15,'text-anchor':point.x===0?'start':point.x===1?'end':'middle',class:'chart-axis-label'},point.period.start));}}
    selectionLine=svg('line',{class:'chart-locator',x1:0,x2:0,y1:top,y2:height-bottom});image.append(selectionLine);
    chart.points.forEach((point,index)=>{
      if(!line){const maxChars=Math.max(4,Math.floor((left-16)/12)),label=svg('text',{x:left-10,y:top+index*36+15,'text-anchor':'end',class:'chart-row-label'},point.label.length>maxChars?`${point.label.slice(0,maxChars-1)}…`:point.label);label.append(svg('title',{},`${fullLabel(point)} · ${SERIES[point.series]}`));image.append(label);}
      if(point.exact===null)return;
      const negative=compare(point.exact,'0')<0,group=svg('g',{class:`chart-mark chart-series-${point.series}${negative?' chart-negative':''}`,'data-point-key':point.key});
      group.append(svg('title',{},`${fullLabel(point)} · ${SERIES[point.series]}：${point.display}`));
      if(line){const x=left+point.x*plotWidth,y=top+(1-point.position)*plotHeight;group.append(svg('circle',{cx:x,cy:y,r:5}));positions.set(point.key,{x,top,bottom:height-bottom});}
      else{const geometry=barGeometry(point.position,zero),y=top+index*36;const rect=svg('rect',{x:left+geometry.start*plotWidth,y,width:geometry.width*plotWidth,height:21});if(point.series==='baseline')rect.setAttribute('fill',`url(#${localId}-baseline)`);group.append(rect);if(geometry.width===0)group.append(svg('circle',{cx:left+zero*plotWidth,cy:y+10.5,r:3,class:'chart-zero-point'}));positions.set(point.key,{x:left+point.position*plotWidth,top:y-4,bottom:y+25});}
      group.addEventListener('click',()=>select(point));marks.set(point.key,group);image.append(group);
    });wrap.replaceChildren(image);axisNote.hidden=!abbreviated;syncSelection();
    };
    draw(wrap.clientWidth);
    if(typeof globalThis.ResizeObserver==='function'){const observer=new ResizeObserver(()=>{if(active)draw(wrap.clientWidth);});observer.observe(wrap);cleanups.add(()=>{active=false;observer.disconnect();});}
    figure.append(wrap,axisNote);
  }else figure.append(element('p','chart-empty',REASONS[chart.reason]||'当前图形不可用，保留下方精确数据。'));
  const caption=element('figcaption','chart-caption');caption.append(element('p','',`${periodText(chart.period)}${chart.baseline_period?` · 基期 ${periodText(chart.baseline_period)}`:''} · 单位：${chart.metric.display_unit}（${chart.metric.unit}）`));
  caption.append(element('p','',`来源：目录 ${bundle.source.catalog_version} · ${bundle.source.data_batch?`批次 ${bundle.source.data_batch.dataset_id}`:'批次见任务核验记录'}`));
  if(chart.filters.length)caption.append(element('p','',`筛选范围：${chart.filters.map(filter=>`${filter.dimension}=${filter.values.join('、')}`).join('；')}`));
  for(const warning of chart.warnings)caption.append(element('p','',WARNINGS[warning]||warning));if(chart.omitted_count)caption.append(element('p','',`另有 ${chart.omitted_count} 条观察值未展示，请结合原结果核验。`));figure.append(caption,selection);
  const tableWrap=element('div','chart-table-wrap');tableWrap.tabIndex=0;tableWrap.setAttribute('role','region');tableWrap.setAttribute('aria-label',`${chart.title}精确数据表`);
  const table=element('table','chart-data');table.append(element('caption','','精确数据 · 图表联动定位'));const head=element('thead'),header=element('tr');for(const label of ['观察值 / 期间','系列','显示值','精确值 / 原始单位','贡献比例','关联记录','定位']){const cell=element('th','',label);cell.scope='col';header.append(cell);}head.append(header);const body=element('tbody');
  for(const point of chart.points){const row=element('tr');row.dataset.pointKey=point.key;const label=element('td','chart-point-label',point.label);for(const [name,value]of Object.entries(point.dimensions))label.append(element('small','chart-dimension',`${{channel:'渠道',region:'区域',category:'品类'}[name]}：${JSON.stringify(value)}`));if(point.period)label.append(element('small','',periodText(point.period)));row.append(label,element('td','',SERIES[point.series]),element('td','chart-exact',point.display),element('td','chart-exact',point.exact===null?`不可计算：${unavailableText(point.unavailable_reason)}`:`${point.exact} ${chart.metric.unit}`),element('td','chart-exact',point.contribution_ratio===null?(point.contribution_unavailable_reason==='zero_total_change'?'不可计算：总变化为零':'—'):point.contribution_ratio));
    const refs=element('td');refs.append(evidenceDetails(point));const action=element('td'),button=element('button','chart-select','定位');button.type='button';button.setAttribute('aria-label',`定位 ${fullLabel(point)} ${SERIES[point.series]}`);button.setAttribute('aria-pressed','false');button.addEventListener('click',()=>select(point));action.append(button);row.append(refs,action);rows.set(point.key,row);buttons.set(point.key,button);body.append(row);}
  table.append(head,body);tableWrap.append(table);figure.append(tableWrap);return figure;
}

export function renderChartBundle(target,bundle,expected) {
  validateChartBundle(bundle,expected);cleanupCharts(target);target.replaceChildren();target.classList.add('chart-bundle');const cleanups=new Set();bundleCleanups.set(target,cleanups);
  target.append(element('h3','','图表与精确数据'));
  if(!bundle.charts.length)target.append(element('p','chart-empty',REASONS[bundle.reason]));
  for(const chart of bundle.charts)target.append(renderChart(chart,bundle,cleanups));
  if(bundle.omitted_count)target.append(element('p','chart-caption',`另有 ${bundle.omitted_count} 个图表未展示，原始结果仍保留。`));
  for(const warning of bundle.warnings)target.append(element('p','chart-caption',WARNINGS[warning]||warning));
}
