// All server/model text enters the document through textContent, never HTML.
const terminalStates = new Set(['completed','clarification_required','unsupported','failed','cancelled']);
export function businessState(task) {
  const outcome = task?.result?.status || task?.result_status;
  // A finished job can still require clarification. A running journal does not
  // override a suspended/blocked job's authoritative execution state.
  return outcome && outcome !== 'running' ? outcome : task?.status;
}
export function canResume(task) {
  return Boolean(task && task.status !== 'blocked' && !terminalStates.has(businessState(task)) &&
    !task.cancellation?.requested_at && (task.status === 'suspended' || task.dispatch?.status === 'dead'));
}
export function element(tag, className = '', text = '') {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}
const metricNames = {paid_amount:'支付金额',refund_amount:'退款金额',net_sales:'净销售额',paid_order_count:'支付订单数',paid_aov:'支付客单价',net_sales_change:'净销售额变化',net_sales_growth:'净销售额增长率',net_sales_contribution:'净销售额变化贡献'};
const checkNames = {paid_minus_refund_equals_net:'净销售额等于支付金额减退款金额',aov_uses_independent_distinct_order_total:'客单价使用独立去重订单总计',growth_recomputed_with_positive_baseline:'增长率已基于正基期重新核算',group_baselines_and_changes_reconciled:'分组基期与变化勾稽通过'};
export function metricName(id) { return metricNames[id] || id; }
function text(value) { return value === undefined || value === null ? '—' : String(value); }
export function formatValue(item) {
  if (!item) return '不可计算';
  if (typeof item.display === 'string') return item.display;
  if (item.value === null || item.value === undefined) return '不可计算';
  if (typeof item.value==='number'&&(!Number.isFinite(item.value)||Math.abs(item.value)>Number.MAX_SAFE_INTEGER)) return '精度不可确认（缺少精确显示值）';
  const exact=String(item.value);
  if(exact.length>2048||!(/^-?(?:0|[1-9]\d*)(?:\.\d+)?$/).test(exact))return '精度不可确认（缺少精确显示值）';
  const negative=exact.startsWith('-'),[whole,fraction='']=(negative?exact.slice(1):exact).split('.');
  const group=value=>value.replace(/\B(?=(\d{3})+(?!\d))/g,',');
  if(!['CNY_cent','CNY','ratio'].includes(item.unit))return `${negative?'-':''}${group(whole)}${fraction?`.${fraction}`:''}`;
  if(item.unit==='CNY_cent'&&fraction)return '精度不可确认（分单位必须为整数）';
  const coefficient=BigInt(whole+fraction),denominator=10n**BigInt(fraction.length),multiplier=item.unit==='CNY_cent'?1n:item.unit==='CNY'?100n:10000n;
  const numerator=coefficient*multiplier,rounded=(numerator+denominator/2n)/denominator,digits=rounded.toString().padStart(3,'0');
  const display=`${negative&&rounded!==0n?'-':''}${group(digits.slice(0,-2))}.${digits.slice(-2)}`;
  return item.unit==='ratio'?`${display}%`:`¥${display}`;
}
function periodLabel(period) { return period ? `${text(period.start_inclusive ?? period.start)}（含）— ${text(period.end_exclusive ?? period.end)}（不含）` : '期间见任务问题'; }
function detailRow(list, label, value, mono = false) {
  list.append(element('dt','',label), element('dd',mono ? 'mono' : '',text(value)));
}
function details(title) { const node = element('details','evidence'); node.append(element('summary','',title)); return node; }
function table(headers, rows, caption) {
  const wrap = element('div','table-scroll'); wrap.tabIndex = 0; wrap.setAttribute('role','region'); wrap.setAttribute('aria-label',caption);
  const result = element('table'); result.append(element('caption','',caption));
  const head = element('thead'), tr = element('tr');
  for (const heading of headers) { const cell = element('th',heading.numeric ? 'numeric' : '',heading.label); cell.scope = 'col'; tr.append(cell); }
  head.append(tr); const body = element('tbody');
  for (const row of rows) { const line = element('tr'); row.forEach((value,index) => line.append(element('td',headers[index]?.numeric ? 'numeric' : '',value))); body.append(line); }
  result.append(head,body); wrap.append(result); return wrap;
}
function appendComparison(container, comparison) {
  if (!comparison?.available) return;
  const wrap = element('div');
  wrap.append(element('h4','','与基期比较'));
  wrap.append(table([{label:'基期净销售额',numeric:true},{label:'变化金额',numeric:true},{label:'增长率',numeric:true}],[[formatValue({value:comparison.baseline,unit:'CNY_cent'}),formatValue({value:comparison.change,unit:'CNY_cent'}),formatValue({value:comparison.growth,unit:'ratio'})]],'服务端校验后的对比数据'));
  container.append(wrap);
}
function renderSection(section, index) {
  const answer = section.answer || {}, container = element('section','section-result');
  const title = element('h3'); title.append(element('span','step-label',section.step_id || `步骤 ${index + 1}`),element('span','','指标结果')); container.append(title);
  container.append(element('p','period-note',periodLabel(answer.period)));
  if (answer.comparison?.period) container.append(element('p','period-note',`对比期间：${periodLabel(answer.comparison.period)}`));
  if (answer.summary) container.append(element('p','',answer.summary));
  const totals = element('dl','totals'), metrics = Array.isArray(answer.metrics) ? answer.metrics : [];
  for (const [key,value] of Object.entries(answer.totals || {})) {
    const item = element('div'); item.append(element('dt','',metrics.find(metric => metric.id === key)?.title || metricName(key)),element('dd','',formatValue(value))); totals.append(item);
  }
  if (totals.children.length) container.append(totals);
  appendComparison(container, answer.analysis?.comparison);
  const grid = answer.table;
  if (grid && Array.isArray(grid.rows) && grid.rows.length) {
    const dims = Array.isArray(grid.dimensions) ? grid.dimensions : [], ids = Array.isArray(grid.metric_ids) ? grid.metric_ids : [];
    const headers = [...dims.map(dim => ({label:dim.title || dim.id})),...ids.map(id => ({label:metrics.find(metric => metric.id === id)?.title || metricName(id),numeric:true}))];
    container.append(table(headers,grid.rows.map(row => [...dims.map(dim => text(row.dimensions?.[dim.id])),...ids.map(id => formatValue(row.values?.[id]))]),`分组明细 · ${grid.row_count ?? grid.rows.length} 组`));
  }
  const checks = answer.analysis?.checks;
  if (Array.isArray(checks) && checks.length) container.append(element('p','checks',`✓ ${checks.map(check => checkNames[check] || (check.startsWith('group_sum_matches_total:') ? `${metricName(check.slice('group_sum_matches_total:'.length))}分组之和与总计一致` : check)).join('；')}`));
  const evidence = details('核验指标口径与来源'), definitions = element('dl');
  for (const metric of metrics) detailRow(definitions, metric.title || metric.id, `${text(metric.formula)}；单位 ${text(metric.display_unit || metric.unit)}`);
  detailRow(definitions,'业务时区',answer.period?.business_timezone || answer.period?.timezone || 'Asia/Shanghai');
  detailRow(definitions,'数据范围',answer.scope?.label);
  const source = answer.provenance || {};
  detailRow(definitions,'数据来源',source.source,true); detailRow(definitions,'目录版本',source.catalog_version,true); detailRow(definitions,'计划 ID',source.plan_id,true); detailRow(definitions,'目录摘要',source.catalog_sha256,true);
  evidence.append(definitions);
  const warnings = element('ul','evidence-list'); for (const warning of answer.warnings || []) warnings.append(element('li','',warning)); evidence.append(warnings); container.append(evidence);
  return container;
}
function seriesSection(series) {
  const section = element('section','section-result trend-section'); section.append(element('h3','',`${metricName(series.metric)} · 期间观察`));
  const points = Array.isArray(series.points) ? series.points : [];
  section.append(table([{label:'期间（含起始、不含结束）'},{label:metricName(series.metric),numeric:true}],points.map(point => [`${text(point.period?.start)} — ${text(point.period?.end)}`,formatValue({value:point.value,unit:series.unit})]),'服务端分析序列 · 未观测期间不补零'));
  for (const transition of series.transitions || []) {
    if (transition.comparable) section.append(element('p','subtle',`相邻观察期变化：${formatValue({value:transition.change,unit:series.unit})}；增长率：${formatValue({value:transition.growth,unit:'ratio'})}`));
    else section.append(element('p','subtle','相邻观察期不可比，未计算增长率。'));
  }
  return section;
}
export function renderResults(target, wrapper) {
  target.replaceChildren();
  const result = wrapper.result || {}, answer = result.answer;
  if (answer) {
    if (answer.is_synthetic === true) target.append(element('p','sample-label','以下为可复现模拟经营数据的计算结果'));
    if (answer.summary) target.append(element('p','result-summary',answer.summary));
    if (businessState(wrapper)==='completed') {const charts=element('section');charts.id='charts-slot';charts.setAttribute('aria-label','分析图表与精确数据');target.append(charts);}
    for (const series of answer.analysis?.series || []) target.append(seriesSection(series));
    for (const [index,section] of (answer.sections || []).entries()) target.append(renderSection(section,index));
    if (answer.totals) target.append(renderSection({answer},0));
    for (const limitation of answer.limitations || []) target.append(element('p','limitations',limitation));
  }
  if (result.plan?.length) {
    const plan = details('查看实际任务计划');
    plan.append(table([{label:'步骤'},{label:'指标'},{label:'期间'},{label:'依赖'}], result.plan.map(step => [step.step_id,(step.request?.metrics || []).map(metricName).join('、'),periodLabel(step.request?.period),(step.depends_on || []).join('、') || '无']),'服务端保存的计划步骤')); target.append(plan);
  }
  if (businessState(wrapper)==='completed') {const reports=element('section');reports.id='reports-slot';reports.setAttribute('aria-label','报告生成与文件下载');target.append(reports);}
  const evidence = details('任务与调用证据'), data = element('dl');
  detailRow(data,'任务 ID',wrapper.query_id,true);
  if (wrapper.parent_query_id) detailRow(data,'原澄清任务',wrapper.parent_query_id,true);
  detailRow(data,'任务调度状态',wrapper.status);
  detailRow(data,'分析结果状态',businessState(wrapper));
  const budget = wrapper.budget || result.evidence?.budget || {};
  detailRow(data,'模型调用尝试',budget.model_attempts ?? '—'); detailRow(data,'工具调用尝试',budget.tool_attempts ?? '—');
  if (budget.known_cost_micro_cny !== undefined) detailRow(data,'已知模型费用（元）',(Number(budget.known_cost_micro_cny) / 1000000).toFixed(6));
  if (budget.reserved_micro_cny !== undefined) detailRow(data,'预留模型费用（元）',(Number(budget.reserved_micro_cny) / 1000000).toFixed(6));
  if (result.evidence?.workflow) detailRow(data,'实际经过节点',(result.evidence.workflow.visited_nodes || []).join(' → '));
  if (result.evidence?.data_batch) detailRow(data,'数据批次',typeof result.evidence.data_batch === 'string' ? result.evidence.data_batch : result.evidence.data_batch.batch_id || result.evidence.data_batch.id || '见服务端批次记录',true);
  for (const ref of result.evidence?.model_call_refs || []) detailRow(data,'模型调用 ID',typeof ref === 'string' ? ref : ref.model_call_id || '已记录',true);
  evidence.append(data); target.append(evidence);
}
