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
