import {test, expect} from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import {login} from './auth';

test('approver sees the request, rejection reason and blocked scanning', async ({page}) => {
  const root=path.resolve(process.cwd(),'../..');
  const account=JSON.parse(fs.readFileSync(path.join(root,'.local/appsec-admin-credentials.json'),'utf8'));
  await login(page, account.username, account.password);
  const project='729614da-885a-44ee-a83a-fe38af20b76f';
  const base=`/api/v1/projects/${project}/environments`;
  const catalog=await (await page.request.get(base+'/catalog')).json();
  const list=await (await page.request.get(base)).json();
  expect(list.results.length).toBeGreaterThan(0);
  let env={...list.results[0], name:'Review UX fixture', mode:'existing', state:'verified', approved_by:null, approved_at:null, approval_reason:'', review_requested:true, operations:[], review_history:[{decision:'requested',actor:'project-maintainer',revision:list.results[0].revision,origin:list.results[0].origin,reason:'',at:new Date().toISOString()}]};
  await page.route('**'+base+'/catalog',r=>r.fulfill({json:{...catalog,can_manage:false,can_approve:true,can_simplify_local:false,can_manage_catalog:false}}));
  await page.route('**'+base,r=>r.fulfill({json:{results:[env]}}));
  await page.route('**'+base+'/'+env.id,r=>r.fulfill({json:env}));
  await page.route('**/api/v1/environment-review-requests',r=>r.fulfill({json:{count:env.review_requested?1:0,results:env.review_requested?[{id:env.id,project_id:project,project:'Review project',name:env.name,origin:env.origin,revision:env.revision,created_by:'project-maintainer',state:env.state}]:[]}}));
  await page.route('**'+base+'/'+env.id+'/reject',async r=>{
    const input=r.request().postDataJSON();
    expect(input.revision).toBe(env.revision);
    expect(input.reason).toBe('Нет разрешения владельца чужого приложения');
    env={...env,state:'rejected',review_requested:false,review_history:[...env.review_history,{...env.review_history[0],decision:'rejected',actor:'security-approver',reason:input.reason}]};
    await r.fulfill({json:env});
  });
  await page.goto(`/projects/${project}/environments`);
  await page.getByText(/^Уведомления \d+/).click();
  await expect(page.getByRole('heading',{name:'Запросы на сканирование окружений · 1'})).toBeVisible();
  await page.getByRole('link',{name:'Review UX fixture',exact:true}).click();
  const detail=page.getByRole('region',{name:'Окружение Review UX fixture'});
  await expect(detail.getByRole('button',{name:'Отклонить окружение'})).toBeDisabled();
  await detail.getByLabel('Основание решения').fill('Нет разрешения владельца чужого приложения');
  await expect(detail.getByRole('button',{name:'Разрешить обращение к цели'})).toBeEnabled();
  await detail.getByRole('button',{name:'Отклонить окружение'}).click();
  await expect(detail.getByRole('alert')).toContainText('DAST заблокирован');
  await expect(detail.getByText('Нет разрешения владельца чужого приложения',{exact:true})).toBeVisible();
  await expect(detail.getByRole('link',{name:/Перейти к сканированию/})).toHaveCount(0);
});
