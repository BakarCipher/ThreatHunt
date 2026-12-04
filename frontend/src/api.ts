export type Row = Record<string, any>;
let csrf = '';
export const setCsrf = (value:string) => { csrf=value; };
export async function api<T=any>(path:string, method='GET', body?:unknown):Promise<T> {
  const res=await fetch('/api'+path,{method,credentials:'include',headers:{'Content-Type':'application/json',...(method!=='GET'?{'X-CSRF-Token':csrf}:{})},body:body===undefined?undefined:JSON.stringify(body)});
  if(!res.ok){
    if(res.status===401 && path!=='/auth/login' && path!=='/auth/me') window.dispatchEvent(new Event('session-expired'));
    const error=await res.json().catch(()=>({detail:'Request failed. Check the backend connection.'}));
    throw new Error(typeof error.detail==='string'?error.detail: error.detail?.map((x:Row)=>x.msg).join('; ')||'Request failed');
  }
  return res.json();
}
export function date(value:string){return value?new Date(value).toLocaleString(): '—';}
