// Reproduce with: node src/datapilot/web/event-stream.test.mjs
// Uses in-memory streams; never connects to a service or supplies real credentials.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {SSEParser,followEvents} from './event-stream.js';

const frame = (event,payload) => `event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`;
const response = text => new Response(text,{headers:{'content-type':'text/event-stream'}});
const callbacks = () => ({url:'/events',token:'selftest-memory-value',signal:new AbortController().signal,onProgress(){},onSnapshot(){},onDone(){},onState(){}});

test('fragmented CRLF and multiline data decode without an incomplete frame',()=>{
  const frames=[],parser=new SSEParser(item=>frames.push(item));
  for(const chunk of [': heartbeat\r\n\r\nid: 7\r','\nevent: progress\r\ndata: {"sequence":','7}\r\n\r\nevent: snapshot\ndata: {\ndata: "query_id":"a"}\n\n'])parser.feed(chunk);
  assert.equal(frames.length,2);assert.equal(frames[0].id,'7');assert.equal(JSON.parse(frames[0].data).sequence,7);assert.equal(JSON.parse(frames[1].data).query_id,'a');
  parser.feed('data: incomplete',true);assert.equal(frames.length,2);
});

test('access_revoked stops on its first frame with no retry or later callback',async()=>{
  let attempts=0,progress=0;const states=[];
  await assert.rejects(followEvents({...callbacks(),onProgress(){progress++;},onState:state=>states.push(state),fetchImpl:async()=>{attempts++;return response(frame('access_revoked',{error:{code:'access_revoked'}})+`id: 1\n${frame('progress',{sequence:1})}`);}}),error=>error.status===401&&error.code==='access_revoked');
  assert.equal(attempts,1);assert.equal(progress,0);assert.ok(!states.includes('retrying'));
});

test('error frames consume the five bounded retries instead of healthy EOF resets',async()=>{
  const originalTimer=globalThis.setTimeout,delays=[];let attempts=0;
  // Resolve backoff immediately so the exact retry schedule is deterministic.
  globalThis.setTimeout=(callback,milliseconds)=>{delays.push(milliseconds);return originalTimer(callback,0);};
  try{
    await assert.rejects(followEvents({...callbacks(),fetchImpl:async()=>{attempts++;return response(frame('error',{error:{code:'task_stream_unavailable'}}));}}),error=>error.code==='task_stream_unavailable');
  }finally{globalThis.setTimeout=originalTimer;}
  assert.equal(attempts,6);assert.deepEqual(delays,[1000,2000,4000,8000,15000]);
});

test('missing access configuration stops immediately in SSE and HTTP errors',async()=>{
  for(const fetchImpl of [async()=>response(frame('error',{error:{code:'semantic_access_not_configured'}})),async()=>new Response(JSON.stringify({error:{code:'semantic_access_not_configured'}}),{status:503,headers:{'content-type':'application/json'}})]){
    const states=[];await assert.rejects(followEvents({...callbacks(),fetchImpl,onState:state=>states.push(state)}),error=>error.code==='semantic_access_not_configured');assert.ok(!states.includes('retrying'));
  }
});

test('replayed progress is deduplicated and cursor and Bearer remain headers',async()=>{
  const events=[];let headers;
  await followEvents({...callbacks(),lastEventId:7,onProgress:event=>events.push(event),fetchImpl:async(url,options)=>{headers=options.headers;return response(`id: 7\n${frame('progress',{sequence:7})}id: 8\n${frame('progress',{sequence:8})}${frame('done',{status:'completed'})}`);}});
  assert.deepEqual(events.map(event=>event.sequence),[8]);assert.equal(headers['Last-Event-ID'],'7');assert.equal(headers.Authorization,'Bearer selftest-memory-value');
});
