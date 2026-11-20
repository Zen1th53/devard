import {useRef,useState} from 'react';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {DastGatePanel} from './DastGatePanel';
import {api,type Project} from './api';
import type {DastSettings as Settings} from '../../../packages/contracts/client';

const skipLabels: Record<string,string> = {
 nonliteral_path:'шаблон или неоднозначный путь', excluded_path:'исключённый маршрут',
 invalid_operation:'некорректная операция', unresolved_reference:'ссылка на описание',
 requires_input:'нужны параметры или тело', unsupported_method:'метод вне профиля',
 path_limit:'превышен лимит путей',
};
type Run={id:string;target_id:string;scanner:string;status:string;coverage:string;diagnostic_code:string;created_at:string;finished_at:string|null;findings:number;health:{status_code?:number;auth_verified?:boolean;latency_ms?:number}};
export function DastScanning({project}:{project:Project}){
 const cache=useQueryClient();const base='/projects/'+project.id+'/dast';
 const targets=useQuery({queryKey:['dast-targets',project.id],queryFn:()=>api<Settings>(base+'/targets'),refetchInterval:10000});
 const runs=useQuery({queryKey:['dast-runs',project.id],queryFn:()=>api<{results:Run[]}>(base+'/runs'),refetchInterval:3000});
 const [name,setName]=useState('');const [network,setNetwork]=useState('');const [auth,setAuth]=useState('');const [rps,setRps]=useState(5);const [spec,setSpec]=useState<Record<string,unknown>|string>({});const [fileError,setFileError]=useState('');
 const fileRevision=useRef(0);
 const [readingSpec,setReadingSpec]=useState(false);
 async function readSpec(file?:File) {
   const revision=++fileRevision.current;
   setFileError('');setSpec({});setReadingSpec(!!file);
   if(!file)return;
   try {
     if(file.size>512*1024)throw new Error('OpenAPI не больше 512 KiB');
     const text=await file.text();
     if(/\.ya?ml$/i.test(file.name)) {
       if(revision===fileRevision.current)setSpec(text);
       return;
     }
     const value=JSON.parse(text);
     if(!value || typeof value.openapi!=='string' || !value.openapi.startsWith('3.') ||
        !value.paths || typeof value.paths!=='object' || Array.isArray(value.paths))
       throw new Error('Нужен документ OpenAPI 3 JSON с полем paths');
     if(revision===fileRevision.current)setSpec(value);
   } catch(error) {
     if(revision===fileRevision.current)setFileError(error instanceof SyntaxError?'Некорректный JSON':String((error as Error).message));
   } finally {
     if(revision===fileRevision.current)setReadingSpec(false);
   }
 }
 const [reason,setReason]=useState('');const [selected,setSelected]=useState('');const [scanner,setScanner]=useState('nuclei');
 const binding=targets.data?.bindings.find(b=>b.network_ref===(network||targets.data?.bindings[0]?.network_ref));
 const chosen=targets.data?.results.find(t=>t.id===(selected||targets.data.results.find(t=>t.approved)?.id));
 const tlsHealthOnly=chosen?.origin.startsWith("https://")??false;
 const refresh=()=>Promise.all(['dast-targets','dast-runs','activity','findings','overview'].map(k=>cache.invalidateQueries({queryKey:[k]})));
 const create=useMutation({mutationFn:()=>api(base+'/targets',{name,network_ref:binding!.network_ref,auth_ref:auth,max_rps:rps,...(typeof spec==="string"?{openapi_yaml:spec}:{openapi:spec})}),onSuccess:()=>{setName('');return refresh();}});
 const approve=useMutation({mutationFn:(id:string)=>api(base+'/targets/'+id+'/approve',{reason}),onSuccess:()=>{setReason('');return refresh();}});
 const start=useMutation({mutationFn:(mode:'baseline'|'healthcheck')=>api(base+'/runs',{target_id:chosen!.id,scanner:tlsHealthOnly?"zap":scanner,mode},'POST',{'Idempotency-Key':crypto.randomUUID()}),onSuccess:refresh});
 const cancel=useMutation({mutationFn:(id:string)=>api(base+'/runs/'+id+'/cancel',{}),onSuccess:refresh});
 const errors=[targets.error,runs.error,create.error,approve.error,start.error,cancel.error].filter(Boolean);
 return <div role="tabpanel" aria-label="Dynamic Analysis"><section className="card"><h2>Утверждённые DAST-цели</h2><p className="muted">Baseline: проверенные HTTP GET-проверки Nuclei и пассивный анализ ZAP. Цель находится в отдельной изолированной сети. Активные атаки, формы и произвольные внешние URL в этом профиле запрещены.</p><p className="notice">Связь окружения с Git commit пока не подтверждается: deployment provenance — unknown. Результат DAST не закрывает автоматически статические находки.</p>{errors.map((e,i)=><p role="alert" className="error" key={i}>{e!.message}</p>)}{fileError&&<p role="alert" className="error">{fileError}</p>}
 {!targets.data?.results.length?<p>Цели ещё не настроены. Maintainer выбирает сетевую привязку, подготовленную администратором; независимый Security Approver утверждает цель.</p>:<div className="table"><table><thead><tr><th>Цель</th><th>Статус</th><th>Ограничения</th><th>Действие</th></tr></thead><tbody>{targets.data.results.map(t=><tr key={t.id}><td>{t.name}<small><code>{t.origin}</code></small></td><td>{t.approved?'Утверждена':'Ожидает независимого утверждения'}</td><td>{t.max_rps} RPS · auth: {t.auth_ref||'none'} · {t.openapi_paths} путей OpenAPI{t.openapi_paths>0&&<small>В профиле GET · {t.eligible_gets}</small>}{Object.entries(t.skipped_operations??{}).map(([reason,count])=><small key={reason}>Пропущено · {skipLabels[reason]??reason} ({count})</small>)}</td><td>{!t.approved&&targets.data.can_approve&&<button disabled={approve.isPending||reason.trim().length<3} onClick={()=>approve.mutate(t.id)}>Утвердить цель</button>}</td></tr>)}</tbody></table></div>}
 {targets.data?.can_approve&&<label>Причина утверждения цели<input value={reason} onChange={e=>setReason(e.target.value)} minLength={3} maxLength={2000}/></label>}
 {targets.data?.can_manage&&<details><summary>Добавить цель и профиль авторизации</summary>{!targets.data.bindings.length?<p>Администратор должен подготовить изолированную сеть и pinned scanner profiles. URL сам по себе разрешения на сканирование не даёт.</p>:<form onSubmit={e=>{e.preventDefault();create.mutate();}}><div className="admin-grid"><label>Название окружения<input required value={name} onChange={e=>setName(e.target.value)} maxLength={200}/></label><label>Утверждённая сетевая привязка<select value={binding?.network_ref??''} onChange={e=>{setNetwork(e.target.value);setAuth('');}}>{targets.data.bindings.map(b=><option key={b.network_ref} value={b.network_ref}>{b.origin}</option>)}</select></label><label>Авторизация · secret reference<select value={auth} onChange={e=>setAuth(e.target.value)}><option value="">Без авторизации</option>{binding?.auth_refs.map(a=><option key={a}>{a}</option>)}</select></label></div><label>Максимальная частота: {rps} RPS<input type="range" min={1} max={25} value={rps} onChange={e=>setRps(Number(e.target.value))}/></label><label>OpenAPI 3 JSON / YAML · без внешних $ref<input type="file" accept=".json,.yml,.yaml,application/json,application/yaml" onChange={e=>void readSpec(e.target.files?.[0])}/></label><p className="muted">Исполняются только разрешённые конкретные GET paths. Параметризованные и изменяющие состояние операции не исполняются.</p><button disabled={create.isPending||readingSpec||!!fileError}>Создать цель для утверждения</button></form>}</details>}
 </section><section className="card"><h2>Проверка доступности и запуск</h2>{targets.data?.can_run?<><div className="admin-grid"><label>Утверждённая цель<select value={chosen?.id??''} onChange={e=>setSelected(e.target.value)}><option value="" disabled>Выберите цель</option>{targets.data.results.filter(t=>t.approved).map(t=><option key={t.id} value={t.id}>{t.name}</option>)}</select></label><label>Сканер<select disabled={tlsHealthOnly} value={tlsHealthOnly?"zap":scanner} onChange={e=>setScanner(e.target.value)}><option value="nuclei">Nuclei · reviewed baseline</option><option value="zap">OWASP ZAP · passive</option></select></label></div><p><button className="secondary" disabled={!chosen||start.isPending||!!(chosen.auth_ref&&!targets.data?.can_use_auth)} onClick={()=>start.mutate('healthcheck')}>Проверить доступность и авторизацию</button> <button disabled={tlsHealthOnly||!chosen||start.isPending||!!(chosen.auth_ref&&!targets.data?.can_use_auth)} onClick={()=>start.mutate('baseline')}>Запустить baseline DAST</button></p>{chosen?.auth_ref&&!targets.data?.can_use_auth&&<p className="notice">Для этого auth-профиля дополнительно требуется право authprofile:use (роль Security Analyst).</p>}{tlsHealthOnly&&<p className="notice">Для HTTPS доступна проверка соединения и авторизации. Сертификат проверяется по имени цели и CA из сетевой привязки.</p>}<p className="muted">Проверка выполняется на runner в сети цели; HTTP 200 не считается подтверждением входа. Для auth-профиля проверяется ожидаемая identity.</p></>:<p>Для запуска нужно право scan:run:dast.</p>}
 <h3>История динамических проверок</h3><div className="table"><table><thead><tr><th>Запуск</th><th>Статус и покрытие</th><th>Доступность</th><th>Результат</th><th/></tr></thead><tbody>{runs.data?.results.map(r=><tr key={r.id}><td>{r.scanner} · {r.id.slice(0,8)}<small>{new Date(r.created_at).toLocaleString('ru-RU')}</small></td><td>{r.status} · {r.coverage}<small>{r.diagnostic_code}</small></td><td>{r.health?.status_code?'HTTP '+r.health.status_code:'Ожидается'}{r.health?.auth_verified&&<small>Identity подтверждена</small>}{r.health?.latency_ms!=null&&<small>{r.health.latency_ms} мс</small>}</td><td><a href={'/projects/'+project.id+'/findings?source=dast'}>{r.findings} находок</a></td><td>{['queued','running'].includes(r.status)&&targets.data?.can_run&&<button className="secondary" disabled={cancel.isPending} onClick={()=>cancel.mutate(r.id)}>Остановить</button>}</td></tr>)}</tbody></table></div></section>{chosen&&!tlsHealthOnly&&<DastGatePanel projectId={project.id} targetId={chosen.id}/>}</div>;
}
