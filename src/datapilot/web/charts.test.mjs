// Reproduce with: node --test src/datapilot/web/charts.test.mjs
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {validateChartBundle,barGeometry,explicitSegments,chartLayout,createChartLoader,renderChartBundle,cleanupCharts} from './charts.js';
import {formatValue} from './render.js';

const hash=n=>n.toString(16).padStart(64,'0'),queryId='00000000-0000-4000-8000-000000000001',resultSha256=hash(999),identity={queryId,resultSha256};
const period=(start='2026-08-01',end='2026-09-01')=>({kind:'calendar_month',start,end});
const point=(n,exact='100',position=1)=>({key:hash(n),label:`渠道 ${n}`,dimensions:{},series:'value',exact,display:exact===null?'不可计算':`¥${exact}`,unavailable_reason:exact===null?'no_paid_orders':null,position,x:null,period:null,evidence:[{step_id:'s1',plan_id:hash(500),component:'group'}],contribution_ratio:null,contribution_unavailable_reason:null});
function chart(type='grouped_bar',id=100){return {id:hash(id),type,title:'净销售额分组',metric:{id:'net_sales',title:'净销售额',unit:'CNY_cent',display_unit:'元'},status:'available',reason:null,period:period(),baseline_period:null,filters:[],points:[point(1)],axis:{min_exact:'0',max_exact:'100',zero:0,ticks:[{position:0,exact:'0',label:'¥0.00'},{position:1,exact:'100',label:'¥1.00'}]},point_count:1,omitted_count:0,warnings:['synthetic_data'],links:[]};}
function bundle(charts=[chart()]){return {version:'datapilot-charts-1.0.0',query_id:queryId,result_sha256:resultSha256,status:'available',reason:null,charts,warnings:['synthetic_data'],omitted_count:0,source:{catalog_version:'1.0.0',catalog_sha256:hash(501),step_ids:['s1'],plan_ids:[hash(500)],data_batch:{dataset_id:'retail-v1',manifest_sha256:hash(502),imported_at:'2026-10-26T10:00:00Z'},model_call_refs:[]}};}
const clone=value=>structuredClone(value);
function trend(){const c=chart('time_series');c.points=[point(1),point(2,null,null),point(3)];c.points[0].period=period('2026-07-01','2026-08-01');c.points[1].period=period('2026-08-01','2026-09-01');c.points[2].period=period('2026-09-01','2026-10-01');c.points.forEach((p,i)=>p.x=[0,.5,1][i]);c.point_count=3;return c;}

test('all four finite chart families accept exact amounts, including beyond JS safe integers',()=>{
  const grouped=chart(),comparison=chart('period_comparison',101),contribution=chart('contribution_bar',102),series=trend();series.id=hash(103);
  comparison.points[0].series='current';comparison.baseline_period=period('2026-07-01','2026-08-01');contribution.points[0].contribution_ratio='-1.250000';
  validateChartBundle(bundle([grouped,comparison,contribution,series]),identity);
  const huge=chart();huge.points[0].exact='900719925474099312345678901234567890';huge.points[0].display='¥9,007,199,254,740,993,123,456,789,012,345,678.90';huge.axis.max_exact=huge.points[0].exact;huge.axis.ticks[1].exact=huge.points[0].exact;
  assert.equal(validateChartBundle(bundle([huge]),identity).charts[0].points[0].exact,huge.points[0].exact);
  assert.equal(formatValue({value:'900719925474099312345',unit:'CNY_cent'}),'¥9,007,199,254,740,993,123.45');
  assert.equal(formatValue({value:9007199254740992,unit:'CNY_cent'}),'精度不可确认（缺少精确显示值）');
  assert.equal(formatValue({value:9007199254740992,unit:'CNY_cent',display:'服务端精确显示'}),'服务端精确显示');
  assert.equal(formatValue({value:'-0.125000',unit:'ratio'}),'-12.50%');
});

test('invalid identity, arbitrary fields, NaN, out-of-bound scales and evidence fail before rendering',()=>{
  const mutations=[b=>b.query_id='00000000-0000-4000-8000-000000000002',b=>b.result_sha256=hash(998),b=>b.source.raw_binding={secret:'no'},b=>b.charts[0].options={script:'no'},b=>b.charts[0].type='pie',b=>b.charts[0].points[0].position=NaN,b=>b.charts[0].points[0].position=1.1,b=>b.charts[0].points[0].position=.1,b=>b.charts[0].axis.min_exact='2',b=>b.charts[0].points[0].exact='Infinity',b=>b.charts[0].points[0].exact='1e30',b=>b.charts[0].points[0].evidence[0].plan_id=hash(900),b=>b.charts[0].points.push(clone(b.charts[0].points[0])),b=>b.charts[0].points[0].label='x'.repeat(161),b=>b.charts[0].axis.ticks.reverse()];
  for(const mutate of mutations){const invalid=bundle();mutate(invalid);assert.throws(()=>validateChartBundle(invalid,identity),/invalid_chart_bundle/);}
});

test('zero widths stay zero, negative contributions diverge, and all-zero scales are usable',()=>{
  assert.deepEqual(barGeometry(.5,.5),{start:.5,width:0});assert.deepEqual(barGeometry(.1,.5),{start:.1,width:.4});assert.deepEqual(barGeometry(.9,.5),{start:.5,width:.4});
  assert.throws(()=>barGeometry(Infinity,.5));
  const c=chart('contribution_bar');c.axis={min_exact:'-100',max_exact:'100',zero:.5,ticks:[{position:0,exact:'-100',label:'-1'},{position:.5,exact:'0',label:'0'},{position:1,exact:'100',label:'1'}]};c.points=[point(1,'-100',0),point(2,'0',.5),point(3,'100',1)];c.points.forEach(p=>p.contribution_unavailable_reason='zero_total_change');c.point_count=3;validateChartBundle(bundle([c]),identity);
  c.axis={min_exact:'-1',max_exact:'1',zero:.5,ticks:[{position:0,exact:'-1',label:'-1'},{position:.5,exact:'0',label:'0'},{position:1,exact:'1',label:'1'}]};c.points=[point(1,'0',.5)];c.points[0].contribution_unavailable_reason='zero_total_change';c.point_count=1;validateChartBundle(bundle([c]),identity);
});

test('time coordinates use true dates; null observations and absent links preserve gaps',()=>{
  const c=trend();validateChartBundle(bundle([c]),identity);assert.equal(explicitSegments(c).length,0);
  c.links=[{from_key:c.points[0].key,to_key:c.points[2].key}];assert.throws(()=>validateChartBundle(bundle([c]),identity));c.links=[];
  c.points[1].x=.4;assert.throws(()=>validateChartBundle(bundle([c]),identity));
  c.points[1].x=.5;c.points[1].exact='100';c.points[1].position=1;c.points[1].unavailable_reason=null;c.links=[{from_key:c.points[0].key,to_key:c.points[1].key}];validateChartBundle(bundle([c]),identity);assert.equal(explicitSegments(c).length,1);
  c.points[1].period.end='2026-09-02';c.links.push({from_key:c.points[1].key,to_key:c.points[2].key});assert.throws(()=>validateChartBundle(bundle([c]),identity));
});

test('same-start month-to-date observations retain equal x with distinct ends and no connecting line',()=>{
  const c=chart('time_series');c.points=[point(1),point(2)];c.point_count=2;
  c.points[0].period={kind:'month_to_date',start:'2026-09-01',end:'2026-09-11'};c.points[1].period={kind:'month_to_date',start:'2026-09-01',end:'2026-09-21'};c.points.forEach(p=>p.x=.5);
  validateChartBundle(bundle([c]),identity);assert.deepEqual(explicitSegments(c),[]);
  c.links=[{from_key:c.points[0].key,to_key:c.points[1].key}];assert.throws(()=>validateChartBundle(bundle([c]),identity));c.links=[];
  c.points.reverse();assert.throws(()=>validateChartBundle(bundle([c]),identity));
});

test('responsive layouts fit the entire positive/negative domain and keep text at twelve pixels',()=>{
  for(const width of [234,260,320,390,640,980])for(const line of [false,true]){
    const layout=chartLayout(width,line,100);assert.equal(layout.width,width);assert.equal(layout.fontSize,12);assert.ok(layout.left>=62);assert.ok(layout.plotWidth>0);assert.ok(layout.left+layout.plotWidth<=width-layout.right);
    for(const zero of [0,.5,1])for(const value of [0,.2,.5,1]){const geometry=barGeometry(value,zero),start=layout.left+geometry.start*layout.plotWidth,end=start+geometry.width*layout.plotWidth;assert.ok(start>=0&&end<=width);}
  }
  assert.equal(chartLayout(undefined,false,1).width,640);
});

test('empty, unavailable and bounded omitted bundles explain the missing visualization',()=>{
  const empty=bundle([]);empty.status='empty';empty.reason='no_chartable_observations';validateChartBundle(empty,identity);
  const c=chart();c.points=[];c.point_count=0;c.status='empty';c.reason='no_group_rows';const b=bundle([c]);b.status='empty';b.reason='no_chartable_observations';validateChartBundle(b,identity);
  c.points=[point(1,null,null)];c.point_count=1;c.status='unavailable';c.reason='all_values_unavailable';b.status='unavailable';b.reason='all_values_unavailable';validateChartBundle(b,identity);
  const omitted=bundle([]);omitted.status='unavailable';omitted.reason='bundle_byte_limit';omitted.omitted_count=3;validateChartBundle(omitted,identity);
});

test('loader fetches each identity once and ignores late responses after task switch or reset',async()=>{
  const calls=[],loaded=[],errors=[];const loader=createChartLoader({request:(id,signal)=>new Promise(resolve=>calls.push({id,signal,resolve})),onLoad:b=>loaded.push(b),onError:e=>errors.push(e)});
  const a=loader.load(queryId,resultSha256);await loader.load(queryId,resultSha256);assert.equal(calls.length,1);
  const second='00000000-0000-4000-8000-000000000002',b=loader.load(second,resultSha256);assert.equal(calls[0].signal.aborted,true);
  calls[0].resolve(bundle());await a;assert.equal(loaded.length,0);const other=bundle();other.query_id=second;calls[1].resolve(other);await b;assert.deepEqual(loaded,[other]);
  const c=loader.load(queryId,resultSha256);loader.reset();calls[2].resolve(bundle());await c;assert.equal(loaded.length,1);assert.equal(errors.length,0);
});

test('malformed fetched bundles are surfaced as chart errors, never rendered',async()=>{
  const errors=[],loaded=[];const loader=createChartLoader({request:async()=>({...bundle(),result_sha256:hash(2)}),onLoad:b=>loaded.push(b),onError:e=>errors.push(e)});await loader.load(queryId,resultSha256);assert.equal(loaded.length,0);assert.equal(errors.length,1);
});

// Tiny DOM boundary probe: assigning HTML or style would fail. Browser QA tests
// native keyboard activation and responsive layout separately.
class Node {
  constructor(tag){this.tagName=tag;this.childNodes=[];this.attributes={};this.listeners={};this._text='';this.className='';this.dataset={};this.classList={add:(c)=>{this.className=`${this.className} ${c}`.trim();},toggle:(c,on)=>{const values=new Set(this.className.split(' ').filter(Boolean));on?values.add(c):values.delete(c);this.className=[...values].join(' ');},contains:c=>this.className.split(' ').includes(c)};}
  set textContent(value){this._text=String(value);this.childNodes=[];}get textContent(){return this._text+this.childNodes.map(n=>n.textContent).join('');}
  set innerHTML(value){throw Error(`HTML injection: ${value}`);}set style(value){throw Error(`inline style: ${value}`);}
  append(...nodes){this.childNodes.push(...nodes);}replaceChildren(...nodes){this.childNodes=[...nodes];this._text='';}setAttribute(k,v){this.attributes[k]=String(v);if(k==='class')this.className=String(v);}getAttribute(k){return this.attributes[k];}addEventListener(k,v){this.listeners[k]=v;}click(){this.listeners.click?.();}
}
const find=(node,predicate)=>[...(predicate(node)?[node]:[]),...node.childNodes.flatMap(child=>find(child,predicate))];
test('rendering keeps exact cells and hostile labels inert, with chart/table selection parity',()=>{
  globalThis.document={createElement:tag=>new Node(tag),createElementNS:(_,tag)=>new Node(tag)};
  const c=chart();c.points=[point(1,'0',0),point(2)];c.points[0].label='<script>alert(1)</script>';c.point_count=2;const root=new Node('section');renderChartBundle(root,bundle([c]),identity);
  assert.equal(find(root,n=>n.tagName==='script').length,0);assert.equal(find(root,n=>n.tagName==='table').length,1);assert.ok(root.textContent.includes('<script>alert(1)</script>'));
  const buttons=find(root,n=>n.tagName==='button');assert.equal(buttons.length,2);buttons[1].click();assert.equal(buttons[1].getAttribute('aria-pressed'),'true');assert.equal(buttons[0].getAttribute('aria-pressed'),'false');assert.equal(find(root,n=>n.tagName==='tr'&&n.classList.contains('is-selected')).length,1);
  const marks=find(root,n=>n.tagName==='g'&&n.classList.contains('chart-mark'));marks[0].click();assert.equal(buttons[0].getAttribute('aria-pressed'),'true');assert.equal(buttons[1].getAttribute('aria-pressed'),'false');
  assert.equal(find(root,n=>n.classList.contains('chart-locator')&&n.classList.contains('is-visible')).length,1);assert.ok(find(root,n=>n.classList.contains('chart-selection'))[0].textContent.includes('精确值 0 CNY_cent'));
  const zeroRect=find(marks[0],n=>n.tagName==='rect')[0];assert.equal(zeroRect.getAttribute('width'),'0');assert.equal(find(marks[0],n=>n.tagName==='circle').length,1);
  const invalid=bundle();invalid.source.raw_binding='private';assert.throws(()=>renderChartBundle(root,invalid,identity));assert.equal(find(root,n=>n.tagName==='table').length,1);
});

test('100 exact rows remain available and trend renderer draws only approved links',()=>{
  const c=chart();c.points=Array.from({length:100},(_,i)=>point(i+1));c.point_count=100;const root=new Node('section');renderChartBundle(root,bundle([c]),identity);assert.equal(find(root,n=>n.tagName==='button').length,100);
  const t=trend();renderChartBundle(root,bundle([t]),identity);assert.equal(find(root,n=>n.classList.contains('chart-series-line')).length,0);assert.equal(find(root,n=>n.classList.contains('chart-mark')).length,2);assert.equal(find(root,n=>n.tagName==='button').length,3);
});

test('full canonical dimension values survive truncated labels and zero total contribution is explicit',()=>{
  const c=chart('contribution_bar');c.points[0].dimensions={channel:'a / b',region:'华东 "门店"'};c.points[0].contribution_unavailable_reason='zero_total_change';
  const root=new Node('section');renderChartBundle(root,bundle([c]),identity);assert.ok(root.textContent.includes('渠道："a / b"'));assert.ok(root.textContent.includes('区域："华东 \\"门店\\""'));assert.ok(root.textContent.includes('不可计算：总变化为零'));
  const invalid=bundle([clone(c)]);invalid.charts[0].points[0].dimensions.raw_binding='private';assert.throws(()=>validateChartBundle(invalid,identity));
});

test('resize rebuilds geometry while preserving selection and cleanup disconnects observers',()=>{
  const observers=[];
  globalThis.ResizeObserver=class {constructor(callback){this.callback=callback;this.disconnected=false;observers.push(this);}observe(target){this.target=target;}disconnect(){this.disconnected=true;}};
  try{
    const c=chart();c.points=[point(1,'0',0),point(2)];c.point_count=2;const root=new Node('section');renderChartBundle(root,bundle([c]),identity);
    assert.equal(observers.length,1);const observer=observers[0],wrap=observer.target,button=find(root,n=>n.tagName==='button')[1];button.click();const oldText=find(root,n=>n.classList.contains('chart-selection'))[0].textContent;
    for(const width of [390,320,640]){wrap.clientWidth=width;observer.callback();const image=find(root,n=>n.tagName==='svg')[0],layout=chartLayout(width,false,2);assert.equal(image.getAttribute('width'),String(width));assert.equal(image.getAttribute('data-plot-width'),String(layout.plotWidth));assert.equal(button.getAttribute('aria-pressed'),'true');assert.equal(find(root,n=>n.classList.contains('chart-mark')&&n.classList.contains('is-selected')).length,1);const locator=find(root,n=>n.classList.contains('chart-locator'))[0];assert.equal(locator.getAttribute('x1'),String(layout.left+layout.plotWidth));assert.equal(find(root,n=>n.classList.contains('chart-selection'))[0].textContent,oldText);}
    renderChartBundle(root,bundle([c]),identity);assert.equal(observer.disconnected,true);assert.equal(observers.length,2);cleanupCharts(root);assert.equal(observers[1].disconnected,true);const image=find(root,n=>n.tagName==='svg')[0];observers[1].target.clientWidth=320;observers[1].callback();assert.equal(find(root,n=>n.tagName==='svg')[0],image);
  }finally{delete globalThis.ResizeObserver;}
});
