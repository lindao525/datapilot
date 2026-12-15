// Reproduce with: node src/datapilot/web/submission.test.mjs
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {PendingSubmissions} from './submission.js';
function store() { let sequence=0;return new PendingSubmissions(()=>`test-key-${++sequence}`); }

test('same body retry retains key across lost POST or follow-up read failure',()=>{
  const pending=store(),first=pending.capture('',{question:'净销售额',reference_date:'2026-10-23'});
  // Failure never calls complete. Object property order is irrelevant.
  const retry=pending.capture('',{reference_date:'2026-10-23',question:'净销售额'});
  assert.equal(retry.idempotencyKey,first.idempotencyKey);assert.equal(retry,first);
});
test('edited body or explicit input change generates a new key',()=>{
  const pending=store(),first=pending.capture('',{question:'9月净销售额'}),edited=pending.capture('',{question:'8月净销售额'});
  assert.notEqual(edited.idempotencyKey,first.idempotencyKey);
  pending.invalidate('');assert.notEqual(pending.capture('',{question:'8月净销售额'}).idempotencyKey,edited.idempotencyKey);
});
test('successful whole UI update clears only the matching submission',()=>{
  const pending=store(),first=pending.capture('',{question:'9月'}),edited=pending.capture('',{question:'8月'});
  pending.complete(first);assert.equal(pending.peek(''),edited);
  pending.complete(edited);assert.equal(pending.peek(''),undefined);
  assert.notEqual(pending.capture('',{question:'8月'}).idempotencyKey,edited.idempotencyKey);
});
test('create and each clarification parent have separate pending keys',()=>{
  const pending=store(),create=pending.capture('',{answer:'净销售额'}),a=pending.capture('/a/clarifications',{answer:'净销售额'}),b=pending.capture('/b/clarifications',{answer:'净销售额'});
  assert.equal(new Set([create.idempotencyKey,a.idempotencyKey,b.idempotencyKey]).size,3);
  assert.equal(pending.capture('/a/clarifications',{answer:'净销售额'}),a);
});
test('payload snapshot resists caller mutation and logout clears every pending value',()=>{
  const pending=store(),body={answer:'9月'},first=pending.capture('/a/clarifications',body);body.answer='8月';
  assert.equal(first.body.answer,'9月');pending.capture('',{question:'净销售额'});pending.clear();
  assert.equal(pending.peek(''),undefined);assert.equal(pending.peek('/a/clarifications'),undefined);
  assert.notEqual(pending.capture('/a/clarifications',{answer:'9月'}).idempotencyKey,first.idempotencyKey);
});
test('storage and network APIs are never consulted by the memory store',()=>{
  const names=['localStorage','sessionStorage','fetch'],prior=names.map(name=>Object.getOwnPropertyDescriptor(globalThis,name));
  try{
    for(const name of names)Object.defineProperty(globalThis,name,{configurable:true,get(){throw new Error(`unexpected ${name}`);}});
    const pending=store(),entry=pending.capture('',{question:'内存中的模拟问题'});pending.capture('',entry.body);pending.complete(entry);pending.clear();
  }finally{names.forEach((name,index)=>prior[index]?Object.defineProperty(globalThis,name,prior[index]):delete globalThis[name]);}
});
