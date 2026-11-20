import {expect,test} from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import {login} from './auth';

test('launch scoped OSV and Checkov jobs for a captured GitLab revision',async({page})=>{
  test.skip(!process.env.APPSEC_SOURCE_CHECK_RUN_ID,'Requires an imported GitLab snapshot and project workers');
  test.setTimeout(120_000);
  const id=process.env.APPSEC_SOURCE_CHECK_RUN_ID!;
  const root=path.resolve(process.cwd(),'../..');
  const config=JSON.parse(fs.readFileSync(path.join(root,'.local/dev-env.json'),'utf8'));
  await login(page,'owner',config.APPSEC_DEMO_PASSWORD);
  await page.goto('/scan-runs/'+id);
  const original=await (await page.request.get('/api/v1/scan-runs/'+id)).json();
  const panel=page.locator('section').filter({has:page.getByRole('heading',{name:'Дополнительный анализ коммита'})});
  await expect(panel.getByRole('checkbox',{name:/OSV-Scanner/})).toBeChecked();
  await expect(panel.getByRole('checkbox',{name:/Checkov/})).toBeChecked();
  const accepted=page.waitForResponse(r=>r.request().method()==='POST'&&r.url().endsWith('/scan-runs'));
  await panel.getByRole('button',{name:'Запустить выбранные проверки'}).click();
  const response=await accepted;
  expect(response.status()).toBe(201);
  const run=await response.json();
  expect(run.snapshot_id).toBe(original.snapshot_id);
  expect(run.source.commit_sha).toBe(original.source.commit_sha);
  expect(run.analysis_scope).toBe('preliminary');
  await panel.getByRole('link',{name:/Открыть дополнительный запуск/}).click();
  await expect(page).toHaveURL(new RegExp('/scan-runs/'+run.id+'$'));
  await expect.poll(async()=>{
    const jobs=await (await page.request.get('/api/v1/scan-runs/'+run.id+'/jobs')).json();
    return jobs.results.filter((j:{status:string})=>j.status==='succeeded').map((j:{scanner:string})=>j.scanner).sort();
  },{timeout:100_000}).toEqual(['checkov','osv']);
});
