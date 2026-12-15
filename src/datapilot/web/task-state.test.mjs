// Reproduce with: node src/datapilot/web/task-state.test.mjs
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {businessState,canResume} from './render.js';

test('completed job exposes clarification and unsupported business outcomes',()=>{
  assert.equal(businessState({status:'completed',result:{status:'clarification_required'}}),'clarification_required');
  assert.equal(businessState({status:'completed',result_status:'unsupported'}),'unsupported');
  assert.equal(businessState({status:'completed',result_status:'running',result:{status:'cancelled'}}),'cancelled');
});
test('running journal does not hide queued or suspended execution',()=>{
  assert.equal(businessState({status:'ready',result_status:'running'}),'ready');
  assert.equal(businessState({status:'suspended',result:{status:'running'}}),'suspended');
  assert.equal(businessState({status:'running'}),'running');
});
test('resume is limited to suspended or dead delivery and excludes blocked/terminal/cancelling',()=>{
  assert.equal(canResume({status:'suspended',result:{status:'running'}}),true);
  assert.equal(canResume({status:'ready',dispatch:{status:'dead'}}),true);
  for(const task of [{status:'blocked'},{status:'blocked',dispatch:{status:'dead'}},{status:'running',dispatch:{status:'processing'}},{status:'completed',result:{status:'clarification_required'}},{status:'suspended',cancellation:{requested_at:'2026-10-26'}}])assert.equal(canResume(task),false);
});
