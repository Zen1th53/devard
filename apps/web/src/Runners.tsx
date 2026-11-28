import {useState} from 'react';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import type {Project} from '../../../packages/contracts/client';
import {api} from './api';
import {RunnerEnrollment} from './RunnerEnrollment';

type Runner={id:string;name:string;scanners:string[];created_by:string;last_seen_at:string|null;revoked_at:string|null;usable:boolean;admission:'pending'|'approved'|'rejected';admitted_by:string|null;admission_reason:string;paused:boolean;active_jobs:number};
type Settings={results:Runner[];can_manage:boolean;can_register:boolean};
export function Runners({project}:{project:Project}){
 const base=`/projects/${project.id}/runners`;
 const query=useQuery({queryKey:['runners',project.id],queryFn:()=>api<Settings>(base),refetchInterval:5000});
 return <section className="card runner-registry"><h2>Исполнители проекта</h2><p className="muted">Developer подключает подготовленную машину одноразовым токеном. Maintainer или Owner проверяет её и допускает к заданиям. Допуск предоставляет доступ к исходникам и необходимым для задания секретам.</p>
 {query.error&&<p className="error" role="alert">{query.error.message}</p>}
 {query.data?.can_register&&<RunnerEnrollment key={project.id} projectId={project.id}/>}
 {query.isPending?<p>Загрузка исполнителей…</p>:!query.data?.results.length?<p className="notice">Исполнителей пока нет. Подключите машину, затем дождитесь допуска. Регистрация не устанавливает Docker и сканеры на машине.</p>:query.data.results.map(r=><RunnerCard key={r.id} runner={r} base={base} canManage={query.data.can_manage}/>)}
 </section>;
}
function RunnerCard({runner:r,base,canManage}:{runner:Runner;base:string;canManage:boolean}){
 const cache=useQueryClient();const [reason,setReason]=useState('');
 const action=useMutation({mutationFn:(a:string)=>api(`${base}/${r.id}/${a==='revoke'?'revoke':'admission'}`,a==='revoke'?{}:{action:a,reason}),onSuccess:()=>cache.invalidateQueries({queryKey:['runners']})});
 const online=!!r.last_seen_at&&Date.now()-new Date(r.last_seen_at).getTime()<120000;
 const state=r.revoked_at?'Отозван':r.admission==='pending'?'Ожидает допуска':r.admission==='rejected'?'Допуск отклонён':!r.usable?'Требует проверки полномочий':r.paused?'На паузе':r.active_jobs?'Выполняет задания':online?'Готов':'Нет связи';
 return <article className="workflow-step"><div className="section-title"><h3>{r.name}</h3><strong>{state}</strong></div><p>{r.scanners.join(' · ')}</p><p className="muted">Подключил: {r.created_by} · Последний контакт: {r.last_seen_at?new Date(r.last_seen_at).toLocaleString('ru-RU'):'ещё не подключался'}</p>{r.admitted_by&&<p>Решение: {r.admitted_by} · {r.admission_reason}</p>}
 {canManage&&!r.revoked_at&&<>{r.admission==='pending'&&<><p>Проверьте владельца машины, установленное ПО и её сетевой доступ до допуска.</p><label>Основание решения<textarea minLength={3} maxLength={2000} value={reason} onChange={e=>setReason(e.target.value)}/></label><button disabled={action.isPending||reason.trim().length<3} onClick={()=>action.mutate('approve')}>Допустить к заданиям</button>{' '}<button className="secondary" disabled={action.isPending||reason.trim().length<3} onClick={()=>action.mutate('reject')}>Отклонить подключение</button></>}{r.admission==='approved'&&<><p className="muted">Отзыв немедленно прерывает задания этой машины. Для повторного подключения понадобится новый токен.</p><button className="ghost danger" disabled={action.isPending} onClick={()=>action.mutate('revoke')}>Отозвать исполнителя</button></>}</>}{action.error&&<p className="error" role="alert">{action.error.message}</p>}</article>;
}
