import React, {useState} from 'react';
import {createRoot} from 'react-dom/client';
import {BrowserRouter,Link,Route,Routes,useParams} from 'react-router-dom';
import {QueryClient,QueryClientProvider,useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {api,session,signIn,startRun,statuses,terminal,type Project,type Run,type Finding,type Detail} from './api';
import {ProjectCreator,ProjectMembers} from './ProjectAdmin';
import {useRunEvents} from './useRunEvents';
import {GroupsPage} from './GroupsPage';
import {RunPage,timestamp,duration} from './RunPage';
import './style.css';
const client=new QueryClient({defaultOptions:{queries:{retry:1,refetchOnWindowFocus:false}}});
function ErrorBox({error}:{error:unknown}){return error?<p className="error" role="alert">{error instanceof Error?error.message:'Не удалось загрузить данные'}</p>:null;}
function App(){
 const auth=useQuery({queryKey:['session'],queryFn:session});
 const cache=useQueryClient();
 if(auth.isPending)return <main>Подключение…</main>;
 if(auth.isError)return <main><ErrorBox error={auth.error}/><button onClick={()=>auth.refetch()}>Повторить</button></main>;
 return <><header><Link className="brand" to="/">◈ AppSec<span>Локальная платформа</span></Link>{auth.data.authenticated&&<button className="ghost" onClick={async()=>{const result=await api<{logout_url?:string}>('/session/logout',{});cache.clear();window.location.assign(result.logout_url??'/');}}>Выйти</button>}</header>{auth.data.authenticated?<Routes><Route path="/" element={<Projects/>}/><Route path="/projects/:id" element={<Workspace/>}/><Route path="/groups" element={<GroupsPage/>}/><Route path="/scan-runs/:id" element={<RunPage/>}/><Route path="/findings/:id" element={<FindingPage/>}/><Route path="*" element={<main><h1>Страница не найдена</h1><Link to="/">К проектам</Link></main>}/></Routes>:<Login mode={auth.data.auth_mode} oidc={auth.data.oidc_enabled}/>}</>;
}
function Login({mode,oidc}:{mode:string;oidc:boolean}){
 const [username,setUser]=useState('');const [password,setPassword]=useState('');const cache=useQueryClient();
 const login=useMutation({mutationFn:()=>signIn(username,password),onSuccess:()=>cache.invalidateQueries({queryKey:['session']})});
 return <main className="login"><div className="eyebrow">БЕЗОПАСНОСТЬ ПРИЛОЖЕНИЙ</div><h1>Войти в рабочее пространство</h1><p className="muted">Проекты, сканирования и находки в одном месте.</p>{oidc&&<a className="sso-button" href="/api/v1/auth/oidc/login">Войти через единый вход</a>}{mode==='local'&&<form onSubmit={e=>{e.preventDefault();login.mutate();}}><label>Имя пользователя<input autoComplete="username" required value={username} onChange={e=>setUser(e.target.value)}/></label><label>Пароль<input type="password" autoComplete="current-password" required value={password} onChange={e=>setPassword(e.target.value)}/></label><ErrorBox error={login.error}/><button disabled={login.isPending}>{login.isPending?'Вход…':'Войти'}</button></form>}</main>;
}
function Projects(){
 const projects=useQuery({queryKey:['projects'],queryFn:()=>api<{results:Project[]}>('/projects')});
 return <main><div className="eyebrow">РАБОЧЕЕ ПРОСТРАНСТВО</div><h1>Проекты</h1><nav className="workspace-actions" aria-label="Рабочее пространство"><Link to="/groups">Группы и доступ →</Link></nav><ProjectCreator/><p className="muted">Загрузите исходники и проверьте их локальным статическим анализом.</p><ErrorBox error={projects.error}/>{projects.isPending?<p>Загрузка…</p>:<div className="grid">{projects.data?.results.map(p=><Link className="card project" key={p.id} to={'/projects/'+p.id}><span className="icon">⌘</span><h2>{p.name}</h2><span className="muted">Открыть проект →</span></Link>)}{projects.data?.results.length===0&&<p>Нет доступных проектов. Обратитесь к владельцу стенда.</p>}</div>}</main>;
}
function Workspace(){const {id}=useParams();return <WorkspaceContent key={id} id={id!}/>;}
function WorkspaceContent({id}:{id:string}){
 const cache=useQueryClient();const [file,setFile]=useState<File|null>(null);const [snapshot,setSnapshot]=useState<string|null>(null);const [key,setKey]=useState(crypto.randomUUID());
 const projects=useQuery({queryKey:['project',id],queryFn:()=>api<Project>('/projects/'+id)});
 const project=projects.data;const writable=project?.permissions.includes('scan:run:static');
 const runs=useQuery({queryKey:['runs',id],queryFn:()=>api<{results:Run[]}>(`/projects/${id}/runs`),refetchInterval:q=>q.state.data?.results.some(r=>!terminal(r.status)&&r.status!=='pending')?2000:10000});
 useRunEvents(id,runs.data?.results);
 const [cursor,setCursor]=useState('');
 const findings=useQuery({queryKey:['findings',id,cursor],queryFn:()=>api<{results:Finding[];next_cursor:string|null}>(`/projects/${id}/findings${cursor?'?cursor='+cursor:''}`),refetchInterval:5000});
 const upload=useMutation({mutationFn:async()=>{if(!file)throw new Error('Выберите ZIP');const form=new FormData();form.set('archive',file);return api<{id:string;file_count:number}>(`/projects/${id}/snapshots`,form);},onSuccess:data=>{setSnapshot(data.id);setKey(crypto.randomUUID());}});
 const start=useMutation({mutationFn:()=>startRun(id!,snapshot!,key),onSuccess:()=>{setSnapshot(null);setFile(null);void cache.invalidateQueries({queryKey:['runs',id]});}});
 const cancel=useMutation({mutationFn:(run:string)=>api(`/scan-runs/${run}/cancel`,{}),onSuccess:()=>cache.invalidateQueries({queryKey:['runs',id]})});
 return <main><Link className="back" to="/">← Проекты</Link><div className="eyebrow">СТАТИЧЕСКИЙ АНАЛИЗ</div><h1>{project?.name??'Проект'}</h1><p className="muted">Python / JavaScript / TypeScript · Semgrep OSS · локальные правила</p><ErrorBox error={projects.error}/>
 {writable&&<section className="card upload"><div><h2>Проверить исходники</h2><p className="muted">ZIP до 250 MiB, после распаковки до 1 GiB, сжатие каждого файла до 100:1. Исключите зависимости, сборки и логи. Исходный код не отправляется внешним сервисам.</p></div><form onSubmit={e=>{e.preventDefault();upload.mutate();}}><label>Архив исходников<input aria-label="Архив исходников" type="file" accept=".zip,application/zip" onChange={e=>{setFile(e.target.files?.[0]??null);setSnapshot(null);}}/></label><button disabled={!file||upload.isPending||start.isPending}>{upload.isPending?'Проверяем архив…':'Загрузить ZIP'}</button></form>{snapshot&&<div className="ready"><span>Архив проверен · {upload.data?.file_count} файлов</span><button onClick={()=>start.mutate()} disabled={start.isPending}>{start.isPending?'Создание…':'Запустить Semgrep'}</button></div>}<ErrorBox error={upload.error||start.error}/></section>}
 {project?.permissions.includes("membership:manage")&&<ProjectMembers project={project}/>}
 <section><h2>Сканирования</h2><ErrorBox error={runs.error||cancel.error}/>{runs.isPending?<p>Загрузка…</p>:runs.data?.results.length===0?<p className="empty">Сканирований ещё нет.</p>:<div className="card table"><table><thead><tr><th>Запуск</th><th>Состояние</th><th>Покрытие</th><th/></tr></thead><tbody>{runs.data?.results.map(r=><tr key={r.id} data-testid={"run-"+r.id}><td><Link to={"/scan-runs/"+r.id}><code>{r.id.slice(0,8)}</code></Link><small>{timestamp(r.created_at)}</small><small>{duration(r)}</small></td><td><span className={'badge '+r.status}>{statuses[r.status]??r.status}</span></td><td>{r.coverage==='complete'?'Полное':r.coverage==='partial'?'Неполное':r.coverage==='unsupported'?'Язык не поддержан':'Не подтверждено'}</td><td>{writable&&!terminal(r.status)&&<button className="ghost" disabled={cancel.isPending} onClick={()=>cancel.mutate(r.id)}>Отменить</button>}</td></tr>)}</tbody></table></div>}</section>
 <section><div className="section-title"><h2>Находки</h2><span className="muted">Ноль находок не гарантирует отсутствие уязвимостей</span></div><ErrorBox error={findings.error}/>{findings.isPending?<p>Загрузка…</p>:findings.data?.results.length===0?<p className="empty">Находок на этой странице нет. Проверьте состояние и покрытие сканирования.</p>:<div className="card table"><table><thead><tr><th>Находка</th><th>Уровень</th><th>Файл</th></tr></thead><tbody>{findings.data?.results.map(f=><tr key={f.id}><td><Link to={'/findings/'+f.id}>{f.title}</Link><small>{f.rule_id}</small></td><td><span className={'badge '+f.severity}>{f.severity}</span></td><td><code>{f.path}</code></td></tr>)}</tbody></table></div>}{findings.data?.next_cursor&&<button onClick={()=>setCursor(findings.data!.next_cursor!)}>Далее</button>}{cursor&&<button className="ghost" onClick={()=>setCursor('')}>К началу</button>}</section></main>;
}
function FindingPage(){const {id}=useParams();const finding=useQuery({queryKey:['finding',id],queryFn:()=>api<Detail>('/findings/'+id)});const f=finding.data;
 return <main><button className="ghost" onClick={()=>history.back()}>← Назад</button><ErrorBox error={finding.error}/>{finding.isPending?<p>Загрузка…</p>:f&&<><div className="eyebrow">НАХОДКА SEMGREP</div><h1>{f.title}</h1><p><span className={'badge '+f.severity}>{f.severity}</span> <code>{f.rule_id}</code></p>{f.ambiguous&&<p className="notice">Контекст неоднозначен: автоматическое объединение отключено.</p>}{f.occurrences.map(o=><section className="card" key={o.id} data-testid={"occurrence-"+o.provenance.run_id}><h2>{f.path}:{o.location.start_line}</h2>{o.snippet!==undefined?<pre data-testid="snippet"><code>{o.snippet}</code></pre>:<p className="notice">Для просмотра кода требуется право source:read.</p>}<details><summary>Происхождение результата</summary><dl>{Object.entries(o.provenance).map(([key,value])=><React.Fragment key={key}><dt>{key}</dt><dd><code>{value}</code></dd></React.Fragment>)}</dl></details>{o.report_id&&<a className="download" href={'/api/v1/artifacts/'+o.report_id+'/download'}>Скачать отчёт Semgrep</a>}</section>)}</>}</main>;
}
createRoot(document.getElementById('root')!).render(<React.StrictMode><QueryClientProvider client={client}><BrowserRouter><App/></BrowserRouter></QueryClientProvider></React.StrictMode>);
