export type {Project, Run, Finding, Detail} from "../../../packages/contracts/client";
import type {Run} from "../../../packages/contracts/client";
let csrf = '';
export async function api<T>(path:string, data?:unknown, method?:string):Promise<T> {
  const multipart = data instanceof FormData;
  const response = await fetch('/api/v1'+path,{credentials:'same-origin',method:method ?? (data===undefined?'GET':'POST'),
    headers:{...(data===undefined||multipart?{}:{'Content-Type':'application/json'}),...(data===undefined?{}:{'X-CSRFToken':csrf})},
    body:data===undefined?undefined:multipart?data:JSON.stringify(data)});
  if(!response.ok) { const error = await response.json().catch(()=>({detail:'Сервис недоступен'}));throw new Error(typeof error.detail==='string'?error.detail:'Запрос отклонён. Проверьте данные и права доступа.'); }
  return response.status===204?undefined as T:response.json();
}
export async function session() {const s=await api<{authenticated:boolean;csrf_token:string;auth_mode:string;oidc_enabled:boolean}>('/session');csrf=s.csrf_token;return s;}
export async function signIn(username:string,password:string) {const s=await api<{csrf_token:string}>('/session/login',{username,password});csrf=s.csrf_token;}
export async function startRun(project:string,snapshot:string,key:string) {
 const response=await fetch(`/api/v1/projects/${project}/scan-runs`,{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-CSRFToken':csrf,'Idempotency-Key':key},body:JSON.stringify({snapshot_id:snapshot})});
 if(!response.ok) throw new Error('Не удалось создать сканирование');return response.json() as Promise<Run>;
}
export const terminal = (status:string) => ['completed','partial','failed','cancelled','timed_out'].includes(status);
export const statuses:Record<string,string>={pending:'Ожидает настройки сканера',queued:'В очереди',running:'Сканируется',processing:'Обработка',completed:'Завершено',partial:'Неполное покрытие',failed:'Ошибка',cancelled:'Отменено',timed_out:'Время истекло'};
