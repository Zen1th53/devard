import {test,expect} from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import {login,logout} from './auth';
const root=path.resolve(process.cwd(),'../..');
const secrets=JSON.parse(fs.readFileSync(path.join(root,'.local/dev-env.json'),'utf8'));
test('ZIP → run state in UI, viewer access, and optional real Semgrep finding',async({page})=>{
 test.setTimeout(process.env.APPSEC_REAL_E2E==='1'?420000:30000);
 await login(page,'developer',secrets.APPSEC_DEMO_PASSWORD);
 await page.goto('/projects/'+JSON.parse(fs.readFileSync(path.join(root,'.local/acceptance-state.json'),'utf8')).projects.static);
 await page.getByRole('link',{name:/Scanning Оркестрация/}).click();
 await page.getByRole('checkbox',{name:'Предварительный анализ ZIP',exact:true}).check();
 for(const box of await page.locator('.engine-title input[type=checkbox]').all()) { if(await box.isEnabled()) await box.uncheck(); }
 await page.getByRole('checkbox',{name:'Semgrep OSS в утверждённом профиле',exact:true}).check();
 await page.getByLabel('Архив исходников').setInputFiles(path.join(root,'.local/vulnerable.zip'));
 await page.getByRole('button',{name:'Загрузить ZIP',exact:true}).click();
 await expect(page.getByText(/Архив проверен/)).toBeVisible();
 const responsePromise=page.waitForResponse(r=>r.url().endsWith('/scan-runs')&&r.request().method()==='POST');
 await page.getByRole('button',{name:'Запустить анализ'}).click();
 const run=await (await responsePromise).json();
 const runRow=page.getByTestId('run-'+run.id);
 if(process.env.APPSEC_REAL_E2E==='1'){
  await expect(runRow.getByText(/Завершено|Неполное покрытие/)).toBeVisible({timeout:360000});
  const jobs=await (await page.request.get(`/api/v1/scan-runs/${run.id}/jobs`)).json();
  expect(jobs.results.find((j:{scanner:string})=>j.scanner==='semgrep')).toMatchObject({status:'succeeded',coverage:'complete'});
  const matches=await (await page.request.get(`/api/v1/projects/${run.project_id}/findings?run_id=${run.id}`)).json();
  expect(matches.results.length).toBeGreaterThan(0);
  await page.goto('/findings/'+matches.results[0].id);
  const current=page.getByTestId('occurrence-'+run.id);
  await current.getByText('Происхождение результата',{exact:true}).click();
  await expect(current.getByText(run.id,{exact:true})).toBeVisible();
  await expect(current.locator('.source-line.vulnerable')).toContainText('eval(user_input)');
  await expect(current.getByRole('link',{name:'Скачать отчёт Semgrep'})).toBeVisible();
  const findingUrl=page.url();
  fs.mkdirSync(path.join(root,'.local/evidence'),{recursive:true});
  fs.writeFileSync(path.join(root,'.local/evidence/finding-url.txt'),findingUrl);
  fs.writeFileSync(path.join(root,'.local/evidence/run.json'),JSON.stringify(run,null,2));
  await page.screenshot({path:path.join(root,'.local/evidence/finding.png'),fullPage:true});
 }else{
  await expect(runRow).toBeVisible();
  await runRow.getByRole('button',{name:'Отменить',exact:true}).click();
  await expect(runRow.getByText('Отменено',{exact:true})).toBeVisible();
 }
 fs.mkdirSync(path.join(root,'.local/evidence'),{recursive:true});
 await page.screenshot({path:path.join(root,'.local/evidence/ui.png'),fullPage:true});
 await logout(page);
 await login(page,'viewer',secrets.APPSEC_DEMO_PASSWORD);
 await page.goto('/projects/'+JSON.parse(fs.readFileSync(path.join(root,'.local/acceptance-state.json'),'utf8')).projects.static);
 await expect(page.getByLabel('Архив исходников')).toHaveCount(0);
});
