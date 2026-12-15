import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createIdentitySession} from './identity.js';

const subject=(org='north')=>({user:{user_id:'u1',username:'零售分析师'},org:{org_id:org,name:org},role:'analyst',scope:{org_id:org},orgs:[{org_id:'north',name:'north',role:'analyst'},{org_id:'south',name:'south',role:'viewer'}]});
const ok=(data,status=200)=>({ok:true,status,json:async()=>data});
const auth=(token='first',org='north')=>({access_token:token,token_type:'Bearer',expires_at:'2099-01-01T00:00:00Z',identity:subject(org)});
const deferred=()=>{let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return {promise,resolve,reject};};

test('config selects database login, login sends credentials only and exposes server identity',async()=>{
  const requests=[],session=createIdentitySession({fetcher:async(url,options)=>{requests.push({url,options});return ok(url.endsWith('config')?{mode:'database'}:auth());}});
  await session.config();await session.login({username:'零售分析师',password:'private-pass',role:'admin'});
  assert.deepEqual(JSON.parse(requests[1].options.body),{username:'零售分析师',password:'private-pass'});
  assert.equal(session.snapshot().identity.role,'analyst');assert.equal(session.snapshot().token,'first');
  assert.equal(requests[1].options.cache,'no-store');assert.equal(requests[1].options.redirect,'error');
});
test('organization change clears old identity immediately and uses captured old bearer',async()=>{
  const change=deferred(),calls=[],clears=[];
  const session=createIdentitySession({onClear:()=>clears.push(true),fetcher:async(url,options)=>{calls.push({url,options});return url.endsWith('config')?ok({mode:'database'}):url.endsWith('organization')?change.promise:ok(auth());}});
  await session.config();await session.login({username:'u',password:'p'});
  const operation=session.switchOrganization('south');assert.equal(session.snapshot().token,'');assert.equal(session.snapshot().identity,null);
  assert.equal(calls.at(-1).options.headers.Authorization,'Bearer first');assert.deepEqual(JSON.parse(calls.at(-1).options.body),{org_id:'south'});
  change.resolve(ok(auth('second','south')));await operation;assert.equal(session.snapshot().token,'second');assert.equal(clears.length,3);
});
test('failed organization change retains cleared state and never falls back to legacy authentication',async()=>{
  const session=createIdentitySession({fetcher:async url=>url.endsWith('config')?ok({mode:'database'}):url.endsWith('organization')?{ok:false,status:403,json:async()=>({code:'identity_forbidden'})}:ok(auth())});
  await session.config();await session.login({username:'u',password:'p'});
  await assert.rejects(session.switchOrganization('unknown'),{status:403});assert.equal(session.snapshot().identity,null);
  await assert.rejects(session.connectLocal('legacy'),{code:'authentication_mode_unavailable'});
});
test('late login body cannot restore an old identity after a second login',async()=>{
  const body=deferred();let count=0;
  const session=createIdentitySession({fetcher:async url=>url.endsWith('config')?ok({mode:'database'}):++count===1?{ok:true,status:200,json:()=>body.promise}:ok(auth('new'))});
  await session.config();const first=session.login({username:'a',password:'a'});const rejected=assert.rejects(first,{name:'AbortError'});
  await Promise.resolve();await session.login({username:'b',password:'b'});body.resolve(auth('old'));await rejected;
  assert.equal(session.snapshot().token,'new');
});
test('old 401 body parse failure and old network rejection cannot invalidate newer identity',async()=>{
  for(const jsonFailure of [true,false]){
    const stalled=deferred();let count=0;
    const session=createIdentitySession({fetcher:async url=>url.endsWith('config')?ok({mode:'database'}):++count===1?(jsonFailure?{ok:false,status:401,json:()=>stalled.promise}:stalled.promise):ok(auth('new'))});
    await session.config();const old=session.login({username:'a',password:'a'}),rejected=assert.rejects(old,{name:'AbortError'});
    await Promise.resolve();await session.login({username:'b',password:'b'});stalled.reject(new Error('late failure'));await rejected;assert.equal(session.snapshot().token,'new');
  }
});
test('logout immediately clears identity and its late error cannot affect new login',async()=>{
  const logout=deferred(),calls=[];
  const session=createIdentitySession({fetcher:async(url,options)=>{calls.push({url,options});return url.endsWith('config')?ok({mode:'database'}):url.endsWith('logout')?logout.promise:ok(auth('new'));}});
  await session.config();await session.login({username:'u',password:'p'});const operation=session.logout(),rejected=assert.rejects(operation,{name:'AbortError'});
  assert.equal(session.snapshot().token,'');assert.equal(calls.at(-1).options.headers.Authorization,'Bearer new');
  await session.login({username:'u',password:'p'});logout.resolve({status:401,ok:false,json:async()=>({code:'unauthenticated'})});await rejected;assert.equal(session.snapshot().token,'new');
});
test('explicit local token mode verifies identity via me and disconnects locally',async()=>{
  const calls=[],session=createIdentitySession({fetcher:async(url,options)=>{calls.push({url,options});return ok(url.endsWith('config')?{mode:'local_tokens'}:subject());}});
  await session.config();await session.connectLocal('development');assert.equal(calls[1].url,'/api/v1/auth/me');assert.equal(calls[1].options.headers.Authorization,'Bearer development');
  await session.logout();assert.equal(calls.length,2);assert.equal(session.snapshot().token,'');await assert.rejects(session.login({username:'u',password:'p'}),{code:'authentication_mode_unavailable'});
});
test('config failure does not enable a local-token fallback or access browser storage',async()=>{
  const descriptors=['localStorage','sessionStorage'].map(name=>Object.getOwnPropertyDescriptor(globalThis,name));
  try{
    for(const name of ['localStorage','sessionStorage'])Object.defineProperty(globalThis,name,{configurable:true,get(){throw new Error('storage forbidden');}});
    const session=createIdentitySession({fetcher:async()=>{throw new Error('offline');}});await assert.rejects(session.config(),{code:'network_error'});assert.equal(session.snapshot().mode,null);await assert.rejects(session.connectLocal('legacy'),{code:'authentication_mode_unavailable'});
  }finally{['localStorage','sessionStorage'].forEach((name,index)=>descriptors[index]?Object.defineProperty(globalThis,name,descriptors[index]):delete globalThis[name]);}
});
