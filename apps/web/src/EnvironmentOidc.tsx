import {useEffect,useRef,useState} from 'react';
import {useMutation,useQuery} from '@tanstack/react-query';
import {api} from './api';

import type {EnvironmentOIDCSession as OidcSession,EnvironmentOIDCBegin as OidcBegin} from '../../../packages/contracts/client';
const time=(seconds:number)=>new Date(seconds*1000).toLocaleString('ru-RU');

export function EnvironmentOidc({projectId,environmentId,revision}:{projectId:string;environmentId:string;revision:number}){
 const base=`/projects/${projectId}/environments/${environmentId}`;
 const popup=useRef<Window|null>(null);const [waiting,setWaiting]=useState(false);const [copied,setCopied]=useState(false);const [copyError,setCopyError]=useState('');const [priorExpiry,setPriorExpiry]=useState<number|null>(null);
 const session=useQuery({queryKey:['environment-oidc',projectId,environmentId,revision],queryFn:()=>api<OidcSession>(base+'/oidc-session'),refetchInterval:waiting?3000:15000,refetchOnWindowFocus:true,retry:false});
 const begin=useMutation({mutationFn:()=>api<OidcBegin>(base+'/oidc/begin',{revision}),onSuccess:result=>{setWaiting(true);if(popup.current&&!popup.current.closed)popup.current.location.href=result.authorization_url;},onError:()=>{setWaiting(false);popup.current?.close();popup.current=null;}});
 useEffect(()=>{if(waiting&&session.data?.session_valid&&session.data.expires_at!==priorExpiry)setWaiting(false);},[waiting,session.data,priorExpiry]);
 useEffect(()=>{if(waiting&&begin.data&&Date.now()/1000>=begin.data.expires_at)setWaiting(false);},[waiting,begin.data,session.dataUpdatedAt]);
 const signIn=()=>{
  setPriorExpiry(session.data?.expires_at??null);
  // Open synchronously with the user's click so browser popup controls do not swallow the redirect.
  popup.current=window.open('about:blank','_blank');
  if(popup.current){popup.current.opener=null;popup.current.document.title='Вход в окружение';popup.current.document.body.textContent='Подготовка входа в окружение…';}
  begin.mutate();
 };
 return <section className="environment-oidc" aria-label="Вход в окружение через OIDC"><div className="section-title"><h3>Вход в окружение через OIDC</h3>{session.data&&<span className={'environment-state '+(session.data.session_valid?'ready':'draft')}>{session.data.session_valid?'Сессия активна':'Нужен вход'}</span>}</div>
 <p className="muted">Войдите у провайдера тестового приложения в отдельной вкладке. После возвращения ASOC сверит пользователя и сохранит сессию для этого окружения. Токены не отображаются в интерфейсе.</p>
 {session.isPending&&<p role="status">Проверяем состояние OIDC-профиля…</p>}{session.error&&<p role="alert" className="error">{session.error.message} <button className="ghost" onClick={()=>void session.refetch()}>Повторить</button></p>}
 {session.data&&<><div className="environment-metadata"><div><small>Профиль</small><strong>{session.data.auth_ref}</strong></div><div><small>Issuer</small><code>{session.data.issuer??'Не настроен'}</code></div><div><small>Client ID</small><code>{session.data.client_id??'Не настроен'}</code></div></div>
 <div role="status" className={session.data.session_valid?'success':'notice'}>{session.data.session_valid?<>Сессия OIDC сохранена{session.data.expires_at?' до '+time(session.data.expires_at):''}. Проверьте подключение с runner, чтобы подтвердить доступ к приложению.</>:session.data.expires_at?<>Сессия истекла {time(session.data.expires_at)}. Выполните вход повторно перед проверкой или сканированием.</>:<>Для этого окружения ещё нет действующей OIDC-сессии.</>}</div>
 {!session.data.configured&&<p role="alert" className="notice">OIDC-профиль не настроен. Администратору нужно указать issuer, Client ID и ожидаемого пользователя, а у провайдера зарегистрировать callback URI ниже.</p>}
 {session.data.configured&&!session.data.can_login&&<p className="notice">У вашей учётной записи нет прав на вход с этим профилем. Обратитесь к Maintainer проекта.</p>}
 <div className="environment-actions"><button disabled={!session.data.configured||!session.data.can_login||begin.isPending} onClick={signIn}>{begin.isPending?'Подготовка входа…':'Войти в окружение через OIDC'}</button><button className="secondary" disabled={session.isFetching} onClick={()=>void session.refetch()}>Обновить состояние входа</button></div>
 <details><summary>Настройка callback у провайдера</summary><p>Зарегистрируйте этот адрес в разрешённых Redirect URI указанного клиента. Адрес должен совпадать полностью. Клиент должен поддерживать Authorization Code с PKCE (S256).</p><label>Callback URI<input readOnly value={session.data.redirect_uri}/></label><button className="secondary" onClick={()=>{setCopyError('');void navigator.clipboard.writeText(session.data!.redirect_uri).then(()=>setCopied(true),()=>setCopyError('Не удалось скопировать автоматически. Выделите и скопируйте адрес из поля.'));}}>{copied?'Callback URI скопирован':'Скопировать callback URI'}</button>{copyError&&<p role="status">{copyError}</p>}</details></>}
 {begin.error&&<p role="alert" className="error">{begin.error.message}</p>}{waiting&&<p role="status" className="notice">Завершите вход в новой вкладке. Состояние обновляется автоматически; эта вкладка ASOC может оставаться открытой.</p>}
 {begin.data&&(waiting||!session.data?.session_valid)&&Date.now()/1000<begin.data.expires_at&&<p><a href={begin.data.authorization_url} target="_blank" rel="noopener noreferrer">Открыть страницу входа</a> — если браузер не открыл вкладку автоматически. Ссылка действует до {time(begin.data.expires_at)}.</p>}
 </section>;
}
