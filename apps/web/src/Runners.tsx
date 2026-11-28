import {type Pool,PoolStatus} from './RunnerPools';
import {useState} from 'react';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import type {Project} from '../../../packages/contracts/client';
import {api} from './api';
import {RunnerEnrollment} from './RunnerEnrollment';

type Runner={pool_id?:string|null;paused?:boolean;id:string;project_id:string;name:string;revision:number;scanners:string[];created_at:string;created_by:string;last_seen_at:string|null;revoked_at:string|null;usable:boolean};
type Settings={results:Runner[];can_manage:boolean};
type Issued={runner:Runner;token:string};
const scanners=['semgrep','gitleaks','syft','grype'];
const available=[...scanners,'trivy','osv','checkov','nuclei','zap','nikto','sonar','codeql'];
export function Runners({project}:{project:Project}){
 const cache=useQueryClient();const base='/projects/'+project.id+'/runners';
 const query=useQuery({queryKey:['runners',project.id],queryFn:()=>api<Settings>(base),refetchInterval:15000});
 const pools=useQuery({queryKey:['runner-pools',project.id],queryFn:()=>api<{results:Pool[]}>(`/projects/${project.id}/runner-pools`),refetchInterval:15000});
 const [name,setName]=useState('');const [selected,setSelected]=useState(scanners);const [issued,setIssued]=useState<Issued|null>(null);const [visible,setVisible]=useState(false);const [copied,setCopied]=useState(false);
 const refresh=()=>Promise.all(['runners','overview','activity'].map(key=>cache.invalidateQueries({queryKey:[key]})));
 const accept=(value:Issued)=>{setIssued(value);setVisible(false);setCopied(false);return refresh();};
 const enroll=useMutation({mutationFn:()=>api<Issued>(base,{name,scanners:selected}),onSuccess:value=>{setName('');return accept(value);}});
 const rotate=useMutation({mutationFn:(id:string)=>api<Issued>(base+'/'+id+'/rotate',{}),onSuccess:accept});
 const revoke=useMutation({mutationFn:(id:string)=>api<Runner>(base+'/'+id+'/revoke',{}),onSuccess:()=>refresh()});
 return <section className="card runner-registry"><h2>Исполнители анализа</h2><p className="muted">Проект может использовать собственных исполнителей и доступные ему пулы. Свободный исполнитель с нужным сканером получает задание автоматически. Пулами управляет администратор ASOC.</p>
 {pools.data?.results.map(p=><article className="workflow-step" key={p.id}><strong>{p.name}</strong><p>{p.network_zone} · {p.scanners.join(', ')}</p><PoolStatus pool={p}/></article>)}
 {(query.error||enroll.error||rotate.error||revoke.error)&&<p className="error" role="alert">{(query.error||enroll.error||rotate.error||revoke.error)!.message}</p>}
 {query.isPending?<p>Загрузка runner’ов…</p>:!query.data?.results.length?<p>Отдельных проектных исполнителей пока нет. Если выше доступен подходящий пул, статические задания могут выполнять его участники. Иначе обратитесь к администратору ASOC.</p>:<div className="table"><table><thead><tr><th>Runner</th><th>Разрешённые сканеры</th><th>Состояние</th><th>Последний контакт</th>{query.data.can_manage&&<th>Управление</th>}</tr></thead><tbody>{query.data.results.map(r=><tr key={r.id}><td>{r.name}<small><code>{r.id}</code> · revision {r.revision}</small></td><td>{r.scanners.join(', ')}</td><td>{r.revoked_at?'Отозван':r.paused?'На паузе':r.usable?'Зарегистрирован':'Полномочия владельца изменились'}</td><td>{r.last_seen_at?new Date(r.last_seen_at).toLocaleString('ru-RU'):'Ещё не подключался'}</td>{query.data.can_manage&&<td>{!r.revoked_at&&!r.pool_id&&<><button className="secondary" disabled={rotate.isPending||revoke.isPending} onClick={()=>rotate.mutate(r.id)}>Ротация credential</button> <button className="ghost danger" disabled={rotate.isPending||revoke.isPending} onClick={()=>revoke.mutate(r.id)}>Отозвать runner</button></>}</td>}</tr>)}</tbody></table></div>}
 {query.data?.can_manage&&<><RunnerEnrollment key={project.id} projectId={project.id}/><p className="muted">Ротация и отзыв прерывают текущие задания этого исполнителя. Отозванная запись не восстанавливается — зарегистрируйте новую.</p><details><summary>Зарегистрировать runner для проекта</summary><form onSubmit={e=>{e.preventDefault();enroll.mutate();}}><label>Название runner<input required maxLength={100} value={name} onChange={e=>setName(e.target.value)} placeholder="Например, linux-worker-01"/></label><fieldset><legend>Разрешённые сканеры</legend>{available.map(s=><label key={s}><input type="checkbox" checked={selected.includes(s)} onChange={e=>setSelected(prev=>e.target.checked?[...prev,s]:prev.filter(v=>v!==s))}/> {s}</label>)}</fieldset><button disabled={enroll.isPending||!name.trim()||!selected.length}>Зарегистрировать</button></form></details></>}
 {issued&&<div className="notice" aria-live="polite"><strong>Credential для {issued.runner.name} показан один раз.</strong><p>Передайте его администратору исполнителя через защищённый канал. Сохраните в приватной конфигурации runner; не добавляйте в исходники, CI artifacts или параметры командной строки.</p><label>Новый runner credential<input readOnly autoComplete="off" type={visible?'text':'password'} value={issued.token}/></label><button className="secondary" onClick={()=>setVisible(v=>!v)}>{visible?'Скрыть credential':'Показать credential'}</button> <button className="secondary" onClick={()=>{void navigator.clipboard.writeText(issued.token).then(()=>setCopied(true));}}>{copied?'Скопировано':'Скопировать credential'}</button> <button className="secondary" onClick={()=>setIssued(null)}>Credential сохранён — закрыть</button></div>}
 </section>;
}
