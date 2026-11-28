import {Link} from 'react-router-dom';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {api,type Project} from './api';
import {Icon} from './Icons';
import {useHeaderMenu} from './useHeaderMenu';
import type {UserProfile} from '../../../packages/contracts/client';

export const roleNames:Record<string,string>={asoc_administrator:'ASOC Administrator',viewer:'Viewer',developer:'Developer',security_analyst:'Security Analyst',maintainer:'Maintainer',owner:'Owner',security_approver:'Security Approver',group_owner:'Group Owner',member:'Участник'};
export function useProfile(){return useQuery({queryKey:['me'],queryFn:()=>api<UserProfile>('/me'),refetchInterval:30000,refetchOnWindowFocus:true});}
export function Avatar({profile,large=false}:{profile:UserProfile;large?:boolean}){
 const name=profile.display_name||profile.username;
 return <span className={'user-avatar'+(large?' large':'')}>{profile.avatar_url?<img src={profile.avatar_url} alt={`Аватар ${name}`}/>:<span aria-hidden="true">{name.slice(0,2).toUpperCase()}</span>}</span>;
}
export function UserMenu({project}:{project?:Project}){
 const query=useProfile();const cache=useQueryClient();const menu=useHeaderMenu();
 const logout=useMutation({mutationFn:()=>api<{logout_url?:string}>('/session/logout',{}),onSuccess:r=>{cache.clear();window.location.assign(r.logout_url??'/');}});
 if(query.isPending)return <span role="status">Профиль…</span>;
 if(!query.data)return <button className="ghost" onClick={()=>query.refetch()}>Повторить загрузку профиля</button>;
 const p=query.data;const roles=[...new Set(project?.sources.map(s=>s.role)??[])].map(r=>roleNames[r]??r);
 const organization=p.organizations.find(o=>o.id===project?.organization_id);
 const system=p.system_role==='administrator'?'ASOC Administrator':'Пользователь системы';
 const org=organization?`${organization.role==='owner'?'Owner':'Участник'} организации`:!project&&p.organizations.some(o=>o.role==='owner')?'Owner организации':'';
 return <details className="user-menu" {...menu}>
 <summary aria-label="Меню пользователя"><Avatar profile={p}/><span className="user-header-identity"><strong title={p.display_name||p.username}>{p.display_name||p.username}</strong><small title={[system,org].filter(Boolean).join(' · ')}>{system}{org&&' · '+org}</small><small title={roles.join(', ')}>Проект: {project?(roles.join(', ')||'Нет назначенных ролей'):'не выбран'}</small></span><Icon name="chevron" size={16}/></summary>
 <div className="user-menu-panel"><strong>{p.display_name||p.username}</strong><small>{p.email||'Контактный email не указан'}</small><Link to="/profile">Мой профиль</Link>{import.meta.env.DEV&&<Link to="/acceptance">Сценарии проверки</Link>}<Link to="/profile#access">Мои роли и доступ</Link>{p.system_role==='administrator'&&<Link to="/admin">Администрирование ASOC</Link>}<p className="muted">{system}{org&&' · '+org}</p>{project&&<><strong>{project.name}</strong><ul>{project.sources.map((s,i)=><li key={i}>{roleNames[s.role]??s.role} <small>{s.kind==='system'?'Системный доступ ко всем проектам':s.kind==='group'?'Унаследовано из группы':'Назначено в проекте'}</small></li>)}</ul></>}<button className="ghost" disabled={logout.isPending} onClick={()=>logout.mutate()}>Выйти</button>{logout.error&&<p role="alert" className="error">{logout.error.message}</p>}</div></details>;
}
