import {test, expect} from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import {login} from './auth';

test('SonarQube summary matches the source revision of the displayed run', async ({page}) => {
  test.skip(process.env.APPSEC_SONAR_E2E !== '1', 'Requires a bound SonarQube project with a verified analysis');
  const runId = process.env.APPSEC_SONAR_RUN_ID;
  if (!runId) throw new Error('Set APPSEC_SONAR_RUN_ID to the GitLab-backed acceptance run');
  const root = path.resolve(process.cwd(), '../..');
  const config = JSON.parse(fs.readFileSync(path.join(root, '.local/dev-env.json'), 'utf8'));
  await login(page, 'owner', config.APPSEC_DEMO_PASSWORD);
  await page.goto('/scan-runs/' + runId);
  const run = await (await page.request.get('/api/v1/scan-runs/' + runId)).json();
  const panel = page.locator('section').filter({has: page.getByRole('heading', {name: 'SonarQube · Quality Gate', exact: true})});
  const response = page.waitForResponse(r => r.url().endsWith('/scan-runs/' + runId + '/sonar') && r.request().method() === 'GET');
  await panel.getByRole('button', {name: 'Проверить анализ по SHA'}).click();
  const result = await response;
  expect(result.status()).toBe(200);
  const data = await result.json();
  expect(data.state).toBe('found');
  expect(data.commit_sha).toBe(run.source.commit_sha);
  await expect(panel.getByText(data.commit_sha, {exact: true})).toBeVisible();
  await expect(panel.getByText('Анализ ' + data.analysis_id, {exact: true})).toBeVisible();
  await expect(panel.getByText(data.status, {exact: true})).toBeVisible();
  const proof = {verified_at: new Date().toISOString(), run_id: runId, ...data};
  fs.writeFileSync(path.join(root, '.local/evidence/sonar-summary.json'), JSON.stringify(proof, null, 2) + '\n', {mode: 0o600});
});

test('submit a supplemental Python scan from the GitLab run page', async ({page}) => {
  test.skip(process.env.APPSEC_SONAR_WORKER_E2E !== '1', 'Requires a project-scoped Sonar worker and isolated server');
  test.setTimeout(600_000);
  const id = process.env.APPSEC_SONAR_RUN_ID!;
  const root = path.resolve(process.cwd(), '../..');
  const config = JSON.parse(fs.readFileSync(path.join(root,'.local/dev-env.json'),'utf8'));
  await login(page,'owner',config.APPSEC_DEMO_PASSWORD);
  await page.goto('/scan-runs/'+id);
  const previous = await (await page.request.get('/api/v1/scan-runs/'+id+'/sonar')).json();
  const accepted = page.waitForResponse(r => r.url().endsWith('/'+id+'/sonar/submissions') && r.request().method()==='POST');
  await page.getByRole('button',{name:'Запустить SonarScanner',exact:true}).click();
  const queued=await accepted;
  expect(queued.status()).toBe(201);
  const task=await queued.json();
  let ceTask = '';
  await expect.poll(async () => {
    const response=await page.request.get('/api/v1/scan-runs/'+id+'/sonar/submissions');
    const job=(await response.json()).results.find((row:{id:string})=>row.id===task.id);
    ceTask=job.ce_task_id;
    if (['rejected','interrupted','expired','cancelled'].includes(job.status)) throw new Error('Worker ended '+job.status);
    return job.status;
  },{timeout:540_000,intervals:[2_000]}).toBe('submitted');
  await expect(page.getByText(ceTask,{exact:true})).toBeVisible();
  await expect.poll(async () => {
    const response=await page.request.get('/api/v1/scan-runs/'+id+'/sonar');
    const result = await response.json();
    return result.state === 'found' && result.analysis_id !== previous.analysis_id;
  },{timeout:60_000,intervals:[1_000]}).toBe(true);
  await page.getByRole('button',{name:'Проверить анализ по SHA'}).click();
  const quality=await (await page.request.get('/api/v1/scan-runs/'+id+'/sonar')).json();
  const run=await (await page.request.get('/api/v1/scan-runs/'+id)).json();
  expect(quality.commit_sha).toBe(run.source.commit_sha);
  await expect(page.getByText('Анализ '+quality.analysis_id,{exact:true})).toBeVisible();
  fs.writeFileSync(path.join(root,'.local/evidence/sonar-worker.json'),JSON.stringify({
    verified_at:new Date().toISOString(),run_id:id,submission_id:task.id,ce_task_id:ceTask,...quality,
  },null,2)+'\n',{mode:0o600});
});

test('review local CodeQL SARIF in Scanning', async ({page}) => {
  const input = process.env.APPSEC_CODEQL_E2E_SARIF;
  test.skip(!input, 'Requires a real local CodeQL SARIF');
  const root = path.resolve(process.cwd(),'../..');
  const config = JSON.parse(fs.readFileSync(path.join(root,'.local/dev-env.json'),'utf8'));
  const gate = JSON.parse(fs.readFileSync(path.join(root,'.local/evidence/gate.json'),'utf8'));
  const sarif = JSON.parse(fs.readFileSync(input!,'utf8')).runs[0];
  await login(page,'owner',config.APPSEC_DEMO_PASSWORD);
  await page.goto('/projects/'+gate.clean.project_id+'/scanning');
  await page.getByText('Доступность дополнительных движков',{exact:true}).click();
  const file = page.getByLabel('Локальный отчёт CodeQL (SARIF)');
  await file.setInputFiles(input!);
  await expect(page.getByText('CodeQL '+sarif.tool.driver.semanticVersion+' · Находок в отчёте: '+sarif.results.length+' · Анализ завершён по данным отчёта',{exact:true})).toBeVisible();
  await file.setInputFiles({name:'broken.sarif',mimeType:'application/json',buffer:Buffer.from('{}')});
  await expect(page.getByText('Выберите SARIF 2.1.0 с одним запуском CodeQL.')).toBeVisible();
});
