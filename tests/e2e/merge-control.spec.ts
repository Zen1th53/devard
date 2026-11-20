import {test,expect} from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import {login,logout} from './auth';
const root=path.resolve(process.cwd(),'../..');

test('Hold UX requires explicit security role, records reasons, supports mobile',async({page})=>{
 const config=JSON.parse(fs.readFileSync(path.join(root,'.local/dev-env.json'),'utf8'));
 await login(page,'owner',config.APPSEC_DEMO_PASSWORD);
 const session=await (await page.request.get('/api/v1/session')).json();
 const headers={'X-CSRFToken':session.csrf_token};
 const orgs=await (await page.request.get('/api/v1/organizations')).json();
 const org=orgs.results.find((o:{can_create_project:boolean})=>o.can_create_project);
 const created=await page.request.post('/api/v1/projects',{headers,data:{name:'Merge UX acceptance '+Date.now(),organization_id:org.id,group_id:null}});
 expect(created.status()).toBe(201);const project=await created.json();
 await page.goto('/projects/'+project.id);
 const panel=page.locator('.merge-control');
 await expect(panel.getByRole('heading',{name:'Контроль слияний и Security Hold',exact:true})).toBeVisible();
 await expect(panel.getByRole('button',{name:'Установить Hold',exact:true})).toHaveCount(0);
 const members=await (await page.request.get('/api/v1/projects/'+project.id+'/members')).json();
 const owner=members.results.find((m:{username:string;role:string})=>m.username==='owner'&&m.role==='owner');
 const selfGrant=await page.request.post('/api/v1/projects/'+project.id+'/members',{headers,data:{user_id:owner.user_id,role:'security_approver'}});
 expect(selfGrant.status()).toBe(403);
 const reviewer=members.candidates.find((m:{username:string})=>m.username==='viewer');
 const grant=await page.request.post('/api/v1/projects/'+project.id+'/members',{headers,data:{user_id:reviewer.id,role:'security_approver'}});
 expect(grant.status()).toBe(201);const membership=await grant.json();
 try{
  await logout(page);
  await login(page,'viewer',config.APPSEC_DEMO_PASSWORD);
  await page.goto('/projects/'+project.id);
  await panel.getByLabel('Причина блокировки',{exact:true}).fill('Проверка расследования через UI');
  await panel.getByRole('button',{name:'Установить Hold',exact:true}).click();
  await expect(panel.getByText('1 активных Hold',{exact:true})).toBeVisible();
  await expect(panel.getByRole('button',{name:'Снять Hold',exact:true})).toBeDisabled();
  await page.screenshot({path:path.join(root,'.local/evidence/merge-hold-desktop.png'),fullPage:true});
  await page.setViewportSize({width:390,height:844});
  expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
  await panel.getByLabel('Причина снятия Hold',{exact:true}).fill('Расследование завершено');
  await panel.getByRole('button',{name:'Снять Hold',exact:true}).click();
  await expect(panel.getByText('0 активных Hold',{exact:true})).toBeVisible();
  await panel.getByText('История блокировок',{exact:true}).click();
  await expect(panel.getByText(/Снят .*Расследование завершено/)).toBeVisible();
  await page.screenshot({path:path.join(root,'.local/evidence/merge-hold-mobile.png'),fullPage:true});
 }finally{
  await logout(page);
  await login(page,'owner',config.APPSEC_DEMO_PASSWORD);
  const current=await (await page.request.get('/api/v1/session')).json();
  const response=await page.request.delete('/api/v1/projects/'+project.id+'/members/'+membership.id,{headers:{'X-CSRFToken':current.csrf_token}});
  expect(response.status()).toBe(204);
 }
});

test('real broker shows completed merge receipt and separate credential configuration',async({page})=>{
 test.skip(process.env.APPSEC_GITLAB_MERGE_E2E!=='1','Requires real merge broker acceptance');
 const config=JSON.parse(fs.readFileSync(path.join(root,'.local/dev-env.json'),'utf8'));
 const evidence=JSON.parse(fs.readFileSync(path.join(root,'.local/evidence/gitlab-merge.json'),'utf8'));
 await login(page,'owner',config.APPSEC_DEMO_PASSWORD);
 await page.goto('/projects/'+evidence.project_id);
 const panel=page.locator('.merge-control');
 await expect(panel.getByText('Целевая ветка:',{exact:false})).toBeVisible();
 await panel.getByText('История попыток слияния',{exact:true}).click();
 await expect(panel.getByText(evidence.merge.merge_sha,{exact:true})).toBeVisible();
 await panel.getByText('Настройка merge broker',{exact:true}).click();
 await expect(panel.getByLabel('Привязка merge-бота')).toHaveValue('merge-project-'+evidence.project_id.replaceAll('-',''));
 await page.screenshot({path:path.join(root,'.local/evidence/merge-broker-desktop.png'),fullPage:true});
 await page.setViewportSize({width:390,height:844});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 await page.screenshot({path:path.join(root,'.local/evidence/merge-broker-mobile.png'),fullPage:true});
});

test('unsupported MR contexts explain the denial without a merge action', async ({ page }) => {
  test.skip(process.env.APPSEC_GITLAB_MERGE_E2E !== '1', 'Uses the configured local broker UI');
  const config = JSON.parse(fs.readFileSync(path.join(root, '.local/dev-env.json'), 'utf8'));
  const { project_id } = JSON.parse(fs.readFileSync(path.join(root, '.local/evidence/gitlab-merge.json'), 'utf8'));
  const mrs = '/api/v1/projects/' + project_id + '/merge-requests';
  const sha = 'c'.repeat(40);
  await page.route('**' + mrs, route => route.fulfill({ json: { results: [1, 2].map(iid => ({
    iid, title: 'Diagnostic fixture', source_branch: 'feature/demo', target_branch: 'main', sha,
    web_url: 'http://127.0.0.1:8929/example/project/-/merge_requests/' + iid,
  })) } }));
  await page.route('**' + mrs + '/*/decision', route => route.fulfill({ json: {
    allowed: false, code: route.request().url().endsWith('/1/decision') ? 'mr_fork_unsupported' : 'mr_synthetic_unsupported',
    decision: {}, checked_at: new Date().toISOString(),
  } }));
  await login(page, 'owner', config.APPSEC_DEMO_PASSWORD);
  await page.goto('/projects/' + project_id);
  const panel = page.locator('.merge-control');
  const checks = panel.getByRole('button', { name: 'Проверить перед слиянием' });
  await checks.first().click();
  await expect(panel.getByText(/Исходный репозиторий MR — форк/)).toBeVisible();
  await checks.last().click();
  await expect(panel.getByText(/синтетический коммит merged-result или merge train/)).toBeVisible();
  await expect(panel.getByRole('button', { name: /Слить проверенный SHA/ })).toHaveCount(0);
});
