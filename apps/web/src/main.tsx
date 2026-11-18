import React, {useState} from 'react';
import {createRoot} from 'react-dom/client';
import {BrowserRouter,Link,Route,Routes,useParams} from 'react-router-dom';
import {QueryClient,QueryClientProvider,useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {api,session,signIn,type Project} from './api';
import {ProjectCreator} from './ProjectAdmin';
import {FindingContent} from './FindingContent';
import {Workspace} from './Workspace';
import {Shell} from './Shell';
import {GroupsPage} from './GroupsPage';
import {RunPage} from './RunPage';
import './style.css';
const client=new QueryClient({defaultOptions:{queries:{retry:1,refetchOnWindowFocus:false}}});
function ErrorBox({error}:{error:unknown}){return error?<p className="error" role="alert">{error instanceof Error?error.message:'Не удалось загрузить данные'}</p>:null;}
function App(){
 const auth=useQuery({queryKey:['session'],queryFn:session});
 if(auth.isPending)return <main>Подключение…</main>;
 if(auth.isError)return <main><ErrorBox error={auth.error}/><button onClick={()=>auth.refetch()}>Повторить</button></main>;
 return <>{!auth.data.authenticated&&<header className="login-header"><Link className="brand" to="/">◈ AppSec<span>Локальная платформа</span></Link></header>}{auth.data.authenticated?<Shell><Routes><Route path="/" element={<Projects/>}/><Route path="/projects/:id" element={<Workspace/>}/><Route path="/projects/:id/:tab" element={<Workspace/>}/><Route path="/groups" element={<GroupsPage/>}/><Route path="/scan-runs/:id" element={<RunPage/>}/><Route path="/findings/:id" element={<FindingPage/>}/><Route path="*" element={<main><h1>Страница не найдена</h1><Link to="/">К проектам</Link></main>}/></Routes></Shell>:<Login mode={auth.data.auth_mode} oidc={auth.data.oidc_enabled}/>}</>;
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
function FindingPage(){const {id}=useParams();return <main><Link className="back" to="/">← Проекты</Link><FindingContent id={id!}/></main>;}
createRoot(document.getElementById('root')!).render(<React.StrictMode><QueryClientProvider client={client}><BrowserRouter><App/></BrowserRouter></QueryClientProvider></React.StrictMode>);
