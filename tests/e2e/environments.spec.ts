import {test,expect} from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import {login} from './auth';

test('editing an existing site keeps identity and invalidates its reviewed revision',async({page})=>{
 const root=path.resolve(process.cwd(),'../..');const account=JSON.parse(fs.readFileSync(path.join(root,'.local/appsec-admin-credentials.json'),'utf8'));await login(page,account.username,account.password);
 const project='729614da-885a-44ee-a83a-fe38af20b76f';const base=`/api/v1/projects/${project}/environments`;
 const catalog=await(await page.request.get(base+'/catalog')).json();const template=catalog.templates.find((t:any)=>t.mode==='existing');test.skip(!template,'Existing policy required');
 const runner=catalog.runners.find((r:any)=>template.scanners.every((s:string)=>r.scanners.includes(s)));
 const session=await(await page.request.get('/api/v1/session')).json();const headers={'X-CSRFToken':session.csrf_token};
 const created=await page.request.post(base,{headers,data:{name:'Existing revision UI '+Date.now(),origin:'https://staging.example.internal',template_id:template.id,runner_id:runner.id,allowed_modes:['baseline','healthcheck']}});expect(created.status()).toBe(201);const env=await created.json();
 await page.goto(`/projects/${project}/environments?environment=${env.id}`);
 await expect(page.getByRole('button',{name:'Проверить подключение',exact:true})).toBeDisabled();
 await page.getByRole('button',{name:'Изменить окружение',exact:true}).click();
 const edit=page.getByRole('region',{name:'Изменение окружения'});await expect(edit.getByLabel('Runner',{exact:true})).toHaveCount(0);await expect(edit.getByLabel('Сетевая политика и профили',{exact:true})).toHaveCount(0);
 await edit.getByLabel('Адрес приложения',{exact:false}).fill('https://other.example.internal');
 for(let i=0;i<3;i++)await edit.getByRole('button',{name:'Продолжить',exact:true}).click();
 await edit.getByLabel('Причина изменения',{exact:true}).fill('Review changed destination');
 const wait=page.waitForResponse(r=>r.url().endsWith(base+'/'+env.id)&&r.request().method()==='PUT');await edit.getByRole('button',{name:'Сохранить новую ревизию'}).click();const changed=await(await wait).json();expect(changed.id).toBe(env.id);expect(changed.revision).toBe(2);expect(changed.scope_approved).toBe(false);
 await expect(page.getByRole('button',{name:'Проверить подключение',exact:true})).toBeDisabled();
});

test('an administrator creates an immutable scanner policy from prepared profiles in the UI',async({page})=>{
 const root=path.resolve(process.cwd(),'../..');const credentials=path.join(root,'.local/appsec-admin-credentials.json');test.skip(!fs.existsSync(credentials),'Local account not provisioned');
 const account=JSON.parse(fs.readFileSync(credentials,'utf8'));await login(page,account.username,account.password);
 const project='729614da-885a-44ee-a83a-fe38af20b76f';const base=`/api/v1/projects/${project}/environments`;
 const catalog=await (await page.request.get(base+'/catalog')).json();
 const source=catalog.templates.find((t:{mode:string})=>t.mode==='existing');test.skip(!source||!catalog.operator_bindings.length,'Prepared template and binding required');
 await page.goto(`/projects/${project}/environments`);const admin=page.getByRole('region',{name:'Каталог окружений'});
 await admin.getByText('Добавить шаблон / новую версию профилей',{exact:true}).click();
 const name='UI immutable profile '+Date.now();await admin.getByLabel('Название шаблона',{exact:true}).fill(name);
 await admin.getByRole('combobox',{name:'Способ подключения',exact:true}).selectOption('existing');
 await admin.getByRole('combobox',{name:'Подготовленная привязка credential / сканеров',exact:true}).selectOption(source.configuration.auth_binding_ref||catalog.operator_bindings[0].ref);
 await admin.getByLabel('Образ среды выполнения · SHA256 digest',{exact:true}).fill(source.configuration.runtime_image);
 await admin.getByLabel('Разрешённые сети CIDR · по одной на строку',{exact:true}).fill(source.configuration.allowed_cidrs.join('\n'));
 await admin.getByLabel('Профили сканеров · JSON',{exact:false}).fill(JSON.stringify(source.configuration.scanners,null,2));
 await admin.getByLabel('Причина создания / обновления профиля',{exact:true}).fill('Verify immutable profile management from project UI');
 const responsePromise=page.waitForResponse(r=>r.url().endsWith(base+'/templates')&&r.request().method()==='POST');
 await admin.getByRole('button',{name:'Добавить шаблон',exact:true}).click();const response=await responsePromise;expect(response.status()).toBe(201);
 const template=await response.json();expect(template.name).toBe(name);expect(template.configuration.scanners).toEqual(source.configuration.scanners);expect(template.allowed_modes.sort()).toEqual(['baseline','healthcheck']);
 await expect(admin.getByRole('status')).toHaveText('Новый шаблон добавлен в каталог.');
});

test('source snapshot and approved build profile survive the environment wizard without inventing deployment SHA',async({page})=>{
 const root=path.resolve(process.cwd(),'../..');const account=JSON.parse(fs.readFileSync(path.join(root,'.local/appsec-admin-credentials.json'),'utf8'));await login(page,account.username,account.password);
 const project='729614da-885a-44ee-a83a-fe38af20b76f';const base=`/api/v1/projects/${project}/environments`;const catalog=await (await page.request.get(base+'/catalog')).json();
 const template=catalog.templates.find((t:any)=>t.mode==='local_docker'&&t.configuration.build_profiles?.length);test.skip(!template||!catalog.snapshots?.length,'A real source build template and snapshot must be provisioned');
 const snapshot=catalog.snapshots.find((s:any)=>s.commit_sha)??catalog.snapshots[0];const runner=catalog.runners.find((r:any)=>r.usable!==false&&template.scanners.every((s:string)=>r.scanners.includes(s)));expect(runner).toBeTruthy();
 await page.goto(`/projects/${project}/environments`);await page.getByRole('button',{name:'Создать шаблон сканирования',exact:false}).click();await page.getByRole('button',{name:'Вместо этого подготовить локальный Docker-стенд'}).click();const wizard=page.getByRole('region',{name:'Добавление окружения'});
 await wizard.getByRole('radio',{name:/Локальный Docker-стенд/}).check();await wizard.getByLabel('Название окружения',{exact:true}).fill('Source build UI '+Date.now());await wizard.getByRole('combobox',{name:'Сетевая политика и профили',exact:true}).selectOption(template.id);await wizard.getByRole('combobox',{name:'Runner',exact:true}).selectOption(runner.id);
 await wizard.getByRole('combobox',{name:'Способ подготовки',exact:true}).selectOption('source');await wizard.getByRole('combobox',{name:'Снимок исходного кода',exact:true}).selectOption(snapshot.id);await wizard.getByRole('combobox',{name:'Утверждённый профиль сборки',exact:true}).selectOption(template.configuration.build_profiles[0].id);
 await expect(wizard.getByLabel('Образ приложения с SHA256 digest',{exact:false})).toHaveCount(0);await wizard.getByRole('button',{name:'Продолжить',exact:true}).click();await wizard.getByRole('button',{name:'Продолжить',exact:true}).click();await expect(wizard.getByLabel('GitLab commit SHA · 40 символов',{exact:true})).toHaveCount(0);
 await wizard.getByRole('button',{name:'Продолжить',exact:true}).click();await expect(wizard.getByText('Снимок / профиль сборки',{exact:true})).toBeVisible();
 const wait=page.waitForResponse(r=>r.url().endsWith(base)&&r.request().method()==='POST');await wizard.getByRole('button',{name:'Сохранить шаблон',exact:true}).click();const response=await wait;expect(response.status()).toBe(201);const env=await response.json();expect(env.application.source_snapshot_id).toBe(snapshot.id);expect(env.application.build_profile).toBe(template.configuration.build_profiles[0].id);expect(env.application.image).toBeUndefined();expect(env.state).toBe('draft');
 await page.getByRole('button',{name:'Изменить окружение',exact:true}).click();const edit=page.getByRole('region',{name:'Изменение окружения'});await expect(edit.getByRole('combobox',{name:'Способ подготовки',exact:true})).toHaveValue('source');await expect(edit.getByRole('combobox',{name:'Снимок исходного кода',exact:true})).toHaveValue(snapshot.id);await edit.screenshot({path:path.join(root,'.local/evidence/environment-source-wizard.png')});
});

test('existing HTTPS deployment probe enables CI with no manual SHA input',async({page})=>{
 const root=path.resolve(process.cwd(),'../..');const account=JSON.parse(fs.readFileSync(path.join(root,'.local/appsec-admin-credentials.json'),'utf8'));await login(page,account.username,account.password);
 const project='729614da-885a-44ee-a83a-fe38af20b76f';const base=`/api/v1/projects/${project}/environments`;const catalog=await (await page.request.get(base+'/catalog')).json();
 const template=catalog.templates.find((t:any)=>t.mode==='existing'&&t.configuration.deployment_probe);test.skip(!template,'A real HTTPS deployment probe template must be provisioned');const runner=catalog.runners.find((r:any)=>r.usable!==false&&template.scanners.every((s:string)=>r.scanners.includes(s)));expect(runner).toBeTruthy();
 const session=await(await page.request.get('/api/v1/session')).json();const headers={'X-CSRFToken':session.csrf_token};const created=await page.request.post(base,{headers,data:{name:'External CI UI '+Date.now(),origin:'https://staging.example.internal',template_id:template.id,runner_id:runner.id,allowed_modes:['baseline','healthcheck']}});expect(created.status()).toBe(201);const original=await created.json();
 await page.goto(`/projects/${project}/environments?environment=${original.id}`);await page.getByRole('button',{name:'Изменить окружение',exact:true}).click();const wizard=page.getByRole('region',{name:'Изменение окружения'});
 await wizard.getByRole('button',{name:'Продолжить',exact:true}).click();await wizard.getByRole('button',{name:'Продолжить',exact:true}).click();const ci=wizard.getByRole('checkbox',{name:'Включить это окружение в обязательные проверки проекта'});await expect(ci).toBeEnabled();await ci.check();await expect(wizard.getByLabel('GitLab commit SHA · 40 символов',{exact:true})).toHaveCount(0);await wizard.getByRole('button',{name:'Продолжить',exact:true}).click();
 await wizard.getByLabel('Причина изменения',{exact:true}).fill('Enable mandatory CI review');const wait=page.waitForResponse(r=>r.url().endsWith(base+'/'+original.id)&&r.request().method()==='PUT');await wizard.getByRole('button',{name:'Сохранить новую ревизию',exact:true}).click();const response=await wait;expect(response.status()).toBe(200);const env=await response.json();expect(env.ci_enabled).toBe(true);expect(env.deployment).toEqual({});expect(env.deployment_attestation).toBeNull();await expect(page.getByRole('button',{name:'Подтвердить развёрнутый коммит',exact:true})).toBeDisabled();await expect(page.getByText('Подтверждение ещё не получено.',{exact:false})).toBeVisible();
 // Keep this draft UI fixture out of later project-wide CI runs.
 const cleanup=await page.request.put(base+'/'+env.id,{headers:{'X-CSRFToken':session.csrf_token},data:{revision:env.revision,reason:'Disable draft browser acceptance CI enrollment',ci_enabled:false}});expect(cleanup.ok()).toBe(true);
});
