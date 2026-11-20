import {test,expect} from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import {login} from './auth';
const root=path.resolve(process.cwd(),'../..');

test('real source waiver requires independent SSO reviewer and supports revocation/mobile',async({page,browser})=>{
 test.setTimeout(60000);
 test.skip(process.env.APPSEC_FINDINGS_E2E!=='1','Requires waiver_runtime.py');
 const config=JSON.parse(fs.readFileSync(path.join(root,'.local/dev-env.json'),'utf8'));
 const evidence=JSON.parse(fs.readFileSync(path.join(root,'.local/evidence/waivers.json'),'utf8'));
 await login(page,'owner',config.APPSEC_DEMO_PASSWORD);
 const members=await (await page.request.get('/api/v1/projects/'+evidence.project_id+'/members')).json();
 const reviewer=members.candidates.find((m:{username:string})=>m.username==='viewer');
 const existing=members.results.find((m:{username:string;role:string})=>m.username==='viewer'&&m.role==='security_approver');
 const session=await (await page.request.get('/api/v1/session')).json();
 const grant=await page.request.post('/api/v1/projects/'+evidence.project_id+'/members',{headers:{'X-CSRFToken':session.csrf_token},data:{user_id:reviewer.id,role:'security_approver'}});
 expect(grant.status()).toBe(201);const membership=await grant.json();
 const rationale='Browser independent review '+Date.now();
 const reviewerContext=await browser.newContext();const reviewPage=await reviewerContext.newPage();
 try{
  await page.goto('/findings/'+evidence.finding_id);
  const ownerPanel=page.locator('.waiver-panel');
  await ownerPanel.locator('summary').filter({hasText:/^Запросить принятие риска$/}).click();
  await ownerPanel.getByRole('combobox',{name:'Источник находки',exact:true}).selectOption(evidence.snapshot_id);
  await ownerPanel.getByLabel('Обоснование принятия риска',{exact:true}).fill(rationale);
  await ownerPanel.getByLabel('Компенсирующие меры',{exact:true}).fill('Isolated acceptance environment with restricted access');
  await ownerPanel.getByRole('button',{name:'Отправить запрос на согласование',exact:true}).click();
  const ownerRow=ownerPanel.locator('li.card').filter({hasText:rationale});
  await expect(ownerRow).toContainText('Ожидает согласования');
  await expect(ownerRow.getByRole('button',{name:'Одобрить исключение',exact:true})).toHaveCount(0);
  await login(reviewPage,'viewer',config.APPSEC_DEMO_PASSWORD);
  await reviewPage.goto('/findings/'+evidence.finding_id);
  const panel=reviewPage.locator('.waiver-panel');const row=panel.locator('li.card').filter({hasText:rationale});
  await row.getByLabel('Причина решения по исключению',{exact:true}).fill('Independent SSO reviewer verified compensating controls');
  await row.getByRole('button',{name:'Одобрить исключение',exact:true}).click();
  await expect(row).toContainText('Одобрено');
  await panel.screenshot({path:path.join(root,'.local/evidence/waiver-desktop.png')});
  await reviewPage.setViewportSize({width:390,height:844});
  expect(await reviewPage.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
  await row.getByLabel('Причина решения по исключению',{exact:true}).fill('Browser acceptance complete; revoke temporary exception');
  await row.getByRole('button',{name:'Отозвать исключение',exact:true}).click();
  await expect(row).toContainText('Отозвано');
  await panel.screenshot({path:path.join(root,'.local/evidence/waiver-mobile.png')});
 }finally{
  const reviewerSession=await (await reviewPage.request.get('/api/v1/session')).json();
  if(reviewerSession.authenticated){
   const waivers=await (await reviewPage.request.get('/api/v1/findings/'+evidence.finding_id+'/waivers')).json();
   const active=waivers.results.find((w:{rationale:string})=>w.rationale===rationale);
   if(active&&['requested','approved'].includes(active.status)){
    const action=active.status==='requested'?'decision':'revoke';
    await reviewPage.request.post('/api/v1/waivers/'+active.id+'/'+action,{headers:{'X-CSRFToken':reviewerSession.csrf_token},data:{...(action==='decision'?{decision:'reject'}:{}),reason:'Browser acceptance cleanup',expected_revision:active.revision}});
   }
  }
  await reviewerContext.close();
  if(!existing)expect((await page.request.delete('/api/v1/projects/'+evidence.project_id+'/members/'+membership.id,{headers:{'X-CSRFToken':session.csrf_token}})).status()).toBe(204);
 }
});

test('reversible manual correlation preserves observations and lifecycle explanation',async({page})=>{
 test.setTimeout(60000);
 test.skip(process.env.APPSEC_FINDINGS_E2E!=='1','Requires waiver_runtime.py');
 const config=JSON.parse(fs.readFileSync(path.join(root,'.local/dev-env.json'),'utf8'));
 const evidence=JSON.parse(fs.readFileSync(path.join(root,'.local/evidence/waivers.json'),'utf8'));
 await login(page,'owner',config.APPSEC_DEMO_PASSWORD);
 const members=await (await page.request.get('/api/v1/projects/'+evidence.project_id+'/members')).json();
 const owner=members.results.find((m:{username:string;role:string})=>m.username==='owner'&&m.role==='owner');
 const existing=members.results.find((m:{username:string;role:string})=>m.username==='owner'&&m.role==='security_analyst');
 const session=await (await page.request.get('/api/v1/session')).json();
 const grant=await page.request.post('/api/v1/projects/'+evidence.project_id+'/members',{headers:{'X-CSRFToken':session.csrf_token},data:{user_id:owner.user_id,role:'security_analyst'}});
 expect(grant.status()).toBe(201);const membership=await grant.json();
 try{
  const before=await (await page.request.get('/api/v1/findings/'+evidence.finding_id)).json();
  await page.goto('/findings/'+evidence.finding_id);
  await expect(page.getByRole('heading',{name:'Проверка исправления',exact:true})).toBeVisible();
  const panel=page.locator('section').filter({has:page.getByRole('heading',{name:'Связанные находки',exact:true})});
  await panel.locator('summary').filter({hasText:/^Добавить связь$/}).click();
  const links=await (await page.request.get('/api/v1/findings/'+evidence.finding_id+'/correlations')).json();
  const used=new Set(links.results.map((l:{other_finding:{id:string}})=>l.other_finding.id));
  const target=links.candidates.find((c:{id:string})=>!used.has(c.id));
  test.skip(!target,'No unlinked real finding candidate remains');
  await panel.getByRole('combobox',{name:'Находка в этом проекте',exact:true}).selectOption(target.id);
  await panel.getByLabel('Обоснование связи',{exact:true}).fill('Browser hypothesis preserving separate scanner observations');
  await panel.getByRole('button',{name:'Добавить связь',exact:true}).click();
  const row=panel.locator(':scope > ul > li').filter({hasText:target.title});
  await expect(row).toContainText('Гипотеза');
  await row.getByText('Изменить связь',{exact:true}).click();
  await row.getByRole('combobox',{name:'Классификация связи',exact:true}).selectOption('confirmed');
  await row.getByLabel('Причина изменения связи',{exact:true}).fill('Reviewed evidence confirms only a relationship');
  await row.getByRole('button',{name:'Сохранить классификацию',exact:true}).click();
  await expect(row).toContainText('Подтверждённая связь');
  await row.getByText('Изменить связь',{exact:true}).click();
  await row.getByLabel('Причина изменения связи',{exact:true}).fill('Browser acceptance complete; reverse relationship');
  await row.getByRole('button',{name:'Отменить связь',exact:true}).click();
  await expect(row).toContainText('Отменена');
  const after=await (await page.request.get('/api/v1/findings/'+evidence.finding_id)).json();
  expect(after.occurrences.length).toBe(before.occurrences.length);
  await panel.screenshot({path:path.join(root,'.local/evidence/correlation-desktop.png')});
 }finally{
  const current=await (await page.request.get('/api/v1/session')).json();
  if(!existing)expect((await page.request.delete('/api/v1/projects/'+evidence.project_id+'/members/'+membership.id,{headers:{'X-CSRFToken':current.csrf_token}})).status()).toBe(204);
 }
});

test('real GitLab issue mapping and empty secret input visible in the UI',async({page})=>{
 test.skip(process.env.APPSEC_FINDINGS_E2E!=='1','Requires gitlab_issue_runtime.py');
 const config=JSON.parse(fs.readFileSync(path.join(root,'.local/dev-env.json'),'utf8'));
 const evidence=JSON.parse(fs.readFileSync(path.join(root,'.local/evidence/gitlab-issues.json'),'utf8'));
 await login(page,'owner',config.APPSEC_DEMO_PASSWORD);
 await page.goto('/findings/'+evidence.finding_id);
 await expect(page.getByRole('link',{name:'GitLab issue #'+evidence.issue_iid,exact:true})).toBeVisible();
 await page.goto('/projects/'+evidence.project_id);
 await page.getByText('Добавить или заменить credential задач',{exact:true}).click();
 await expect(page.getByLabel('Отдельный API token для задач',{exact:true})).toHaveValue('');
 await page.setViewportSize({width:390,height:844});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 await page.locator('section').filter({has:page.getByRole('heading',{name:'Интеграция GitLab issues',exact:true})}).screenshot({path:path.join(root,'.local/evidence/tracker-mobile.png')});
});
