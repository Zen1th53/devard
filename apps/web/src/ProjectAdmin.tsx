import {useState} from 'react';
import {useMutation,useQuery,useQueryClient} from '@tanstack/react-query';
import {Link} from 'react-router-dom';
import {api,type Project} from './api';

type Org={id:string;name:string;can_create_project:boolean;can_create_in_groups:boolean};
type Group={id:string;name:string;parent_id:string|null;can_create_project:boolean};
const roles:Record<string,string>={viewer:'Viewer',developer:'Developer',security_analyst:'Security Analyst',maintainer:'Maintainer',owner:'Owner',security_approver:'Security Approver'};
function ErrorBox({error}:{error:unknown}){return error?<p role="alert" className="error">{error instanceof Error?error.message:'Запрос отклонён'}</p>:null;}
export function ProjectCreator(){
 const cache=useQueryClient();const [open,setOpen]=useState(false);const [selectedOrg,setOrg]=useState('');const [selectedGroup,setGroup]=useState('');const [name,setName]=useState('');const [groupName,setGroupName]=useState('');const [created,setCreated]=useState<Project|null>(null);
 const orgs=useQuery({queryKey:['organizations'],queryFn:()=>api<{results:Org[]}>('/organizations')});
 const eligible=orgs.data?.results.filter(o=>o.can_create_project||o.can_create_in_groups)??[];
 const organization=eligible.find(o=>o.id===selectedOrg)??eligible[0];
 const groups=useQuery({queryKey:['groups',organization?.id],queryFn:()=>api<{results:Group[]}>(`/organizations/${organization!.id}/groups`),enabled:open&&!!organization});
 const eligibleGroups=groups.data?.results.filter(g=>g.can_create_project)??[];
 const group=selectedGroup||(organization?.can_create_project?'':eligibleGroups[0]?.id??'');
 const create=useMutation({mutationFn:()=>api<Project>('/projects',{name,organization_id:organization!.id,group_id:group||null}),onSuccess:p=>{setCreated(p);setName('');setOpen(false);void cache.invalidateQueries({queryKey:['projects']});}});
 const createGroup=useMutation({mutationFn:()=>api<Group>(`/organizations/${organization!.id}/groups`,{name:groupName,parent_id:group||null}),onSuccess:g=>{setGroup(g.id);setGroupName('');void cache.invalidateQueries({queryKey:['groups',organization?.id]});}});
 if(!eligible.length)return <ErrorBox error={orgs.error}/>;
 return <><button onClick={()=>{setOpen(!open);setCreated(null);}}>{open?'Закрыть форму':'Создать проект'}</button>{created&&<p className="ready">Создан проект: <Link to={'/projects/'+created.id}>{created.name} →</Link></p>}{open&&<section className="card"><h2>Новый проект</h2><form onSubmit={e=>{e.preventDefault();create.mutate();}}><div className="admin-grid"><label>Название проекта<input value={name} onChange={e=>setName(e.target.value)} required maxLength={200}/></label><label>Организация<select value={organization?.id??''} onChange={e=>{setOrg(e.target.value);setGroup('');}}>{eligible.map(o=><option key={o.id} value={o.id}>{o.name}</option>)}</select></label><label>Группа<select value={group} onChange={e=>setGroup(e.target.value)}><option value="" disabled={!organization?.can_create_project}>Корень организации</option>{eligibleGroups.map(g=><option key={g.id} value={g.id}>{g.name}</option>)}</select></label></div><ErrorBox error={create.error||groups.error}/><button disabled={create.isPending||!organization||(!organization.can_create_project&&!group)}>{create.isPending?'Создание…':'Создать'}</button></form><details><summary>Создать группу в выбранном namespace</summary><label>Название новой группы<input value={groupName} maxLength={200} onChange={e=>setGroupName(e.target.value)}/></label><button className="ghost" disabled={!groupName.trim()||createGroup.isPending} onClick={()=>createGroup.mutate()}>Создать группу</button><ErrorBox error={createGroup.error}/></details>{group&&<ProjectMembers project={{id:group,permissions:["membership:owner"]}} groupId={group}/>}</section>}</>;
}
export function ProjectMembers({project,groupId}:{project:Pick<Project,'id'|'permissions'>;groupId?:string}){
 const endpoint=groupId?`/groups/${groupId}/members`:`/projects/${project.id}/members`;
 const memberKey=groupId?"group-members":"members";
 const cache=useQueryClient();const [user,setUser]=useState('');const [role,setRole]=useState('viewer');
 type Members={results:{id:number;user_id:number;username:string;role:string}[];candidates:{id:number;username:string}[]};
 const members=useQuery({queryKey:[memberKey,project.id],queryFn:()=>api<Members>(endpoint)});
 const access=useQuery({queryKey:['permissions',project.id],queryFn:()=>api<{permissions:string[];sources:{kind:string;id:string;role:string}[]}>(`/projects/${project.id}/permissions`),enabled:!groupId});
 const refresh=async()=>{await Promise.all([cache.invalidateQueries({queryKey:[memberKey,project.id]}),cache.invalidateQueries({queryKey:['permissions',project.id]}),cache.invalidateQueries({queryKey:['project',project.id]}),cache.invalidateQueries({queryKey:['projects']})]);};
 const grant=useMutation({mutationFn:()=>api(endpoint,{user_id:Number(user||members.data?.candidates[0]?.id),role}),onSuccess:refresh});
 const remove=useMutation({mutationFn:(id:number)=>api(`${endpoint}/${id}`,{},'DELETE'),onSuccess:refresh});
 const available=Object.entries(groupId?{...roles,group_owner:"Group Owner"}:roles).filter(([name])=>project.permissions.includes('membership:owner')||['viewer','developer','security_analyst'].includes(name));
 return <section className="card"><h2>{groupId?"Участники выбранной группы":"Участники и доступ"}</h2><p className="muted">Роли складываются. Унаследованные права меняются в группе, где они назначены.</p>{!groupId&&<details><summary>Мои effective permissions</summary><p>{access.data?.permissions.join(', ')}</p><ul>{access.data?.sources.map((s,i)=><li key={i}>{s.kind==='group'?'Группа':'Проект'} · {roles[s.role]??s.role} · <code>{s.id}</code></li>)}</ul></details>}<ErrorBox error={members.error||access.error||grant.error||remove.error}/><div className="table"><table><thead><tr><th>Пользователь</th><th>Роль</th><th/></tr></thead><tbody>{members.data?.results.map(m=><tr key={m.id}><td>{m.username}</td><td>{roles[m.role]??m.role}</td><td><button className="ghost" disabled={remove.isPending} onClick={()=>remove.mutate(m.id)}>Отозвать роль</button></td></tr>)}</tbody></table></div><form className="admin-grid" onSubmit={e=>{e.preventDefault();grant.mutate();}}><label>Пользователь организации<select value={user||members.data?.candidates[0]?.id||''} onChange={e=>setUser(e.target.value)}>{members.data?.candidates.map(u=><option key={u.id} value={u.id}>{u.username}</option>)}</select></label><label>Назначаемая роль<select value={role} onChange={e=>setRole(e.target.value)}>{available.map(([key,name])=><option key={key} value={key}>{name}</option>)}</select></label><button disabled={grant.isPending||!members.data?.candidates.length}>Назначить роль</button></form></section>;
}
