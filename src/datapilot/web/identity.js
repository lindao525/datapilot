// Bearer credentials and identity epochs live only in this page's memory.
export class IdentityError extends Error {
  constructor(code,status=0){super(code);this.code=code;this.status=status;}
}
export const staleIdentity=()=>new DOMException('Aborted','AbortError');
export function assertIdentity(isCurrent){if(!isCurrent())throw staleIdentity();}
export async function identityRequest(fetcher,url,{isCurrent,signal,token='',method='GET',body}={}){
  const headers={Accept:'application/json'};
  if(token)headers.Authorization=`Bearer ${token}`;
  if(body!==undefined)headers['Content-Type']='application/json';
  try{
    assertIdentity(isCurrent);
    const response=await fetcher(url,{method,headers,body:body===undefined?undefined:JSON.stringify(body),signal,cache:'no-store',credentials:'same-origin',redirect:'error'});
    assertIdentity(isCurrent);
    if(response.status===204)return null;
    let data;
    try{data=await response.json();}catch{assertIdentity(isCurrent);throw new IdentityError('invalid_response',response.status||502);}
    assertIdentity(isCurrent);
    if(!response.ok)throw new IdentityError(data?.code||data?.error?.code||'request_failed',response.status);
    return data;
  }catch(error){
    assertIdentity(isCurrent);
    if(error.name==='AbortError'||error instanceof IdentityError)throw error;
    throw new IdentityError('network_error');
  }
}
export function createIdentitySession({fetcher=globalThis.fetch,onClear=()=>{},onChange=()=>{}}={}){
  let epoch=0,token='',identity=null,mode=null,controller=null;
  const snapshot=()=>({epoch,token,identity,mode});
  function clear(reason=''){
    epoch++;controller?.abort();controller=null;token='';identity=null;onClear(reason);return epoch;
  }
  function begin(){const version=clear();controller=new AbortController();return {version,signal:controller.signal,isCurrent:()=>epoch===version};}
  function accept(value,credential,operation){
    assertIdentity(operation.isCurrent);
    const subject=value?.identity??value;
    if(!subject?.user?.user_id||!subject?.user?.username||!subject?.org?.org_id||!subject?.org?.name||!subject?.role||!subject?.scope||!Array.isArray(subject?.orgs)||!credential)throw new IdentityError('invalid_response',502);
    token=credential;identity=subject;onChange(snapshot());return snapshot();
  }
  async function config(){
    const operation=begin();
    const value=await identityRequest(fetcher,'/api/v1/auth/config',operation);
    assertIdentity(operation.isCurrent);
    if(!['database','local_tokens'].includes(value?.mode))throw new IdentityError('invalid_response',502);
    mode=value.mode;onChange(snapshot());return mode;
  }
  async function login({username,password}){
    if(mode!=='database')throw new IdentityError('authentication_mode_unavailable');
    const operation=begin();
    const value=await identityRequest(fetcher,'/api/v1/auth/login',{...operation,method:'POST',body:{username,password}});
    return accept(value,value?.access_token,operation);
  }
  async function connectLocal(credential){
    if(mode!=='local_tokens')throw new IdentityError('authentication_mode_unavailable');
    const operation=begin();
    const value=await identityRequest(fetcher,'/api/v1/auth/me',{...operation,token:credential});
    return accept(value,credential,operation);
  }
  async function switchOrganization(orgId){
    if(mode!=='database'||!token)throw new IdentityError('unauthorized',401);
    const previous=token,operation=begin();
    try{
      const value=await identityRequest(fetcher,'/api/v1/auth/organization',{...operation,token:previous,method:'POST',body:{org_id:orgId}});
      return accept(value,value?.access_token,operation);
    }catch(error){assertIdentity(operation.isCurrent);throw error;}
  }
  async function logout(){
    const previous=token,previousMode=mode,operation=begin();
    if(!previous||previousMode!=='database')return;
    await identityRequest(fetcher,'/api/v1/auth/logout',{...operation,token:previous,method:'POST'});
  }
  return {snapshot,clear,config,login,connectLocal,switchOrganization,logout};
}
