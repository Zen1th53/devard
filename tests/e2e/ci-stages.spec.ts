import { expect, test } from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import { login } from './auth';

test('GitLab run shows the pipeline verdict and scanner stages', async ({ page }) => {
  const runId = process.env.APPSEC_CI_ACCEPTANCE_RUN;
  test.skip(!runId, 'Requires a completed local GitLab CI acceptance run');
  const configPath = path.resolve(process.cwd(), '../../.local/dev-env.json');
  const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
  await login(page, 'owner', config.APPSEC_DEMO_PASSWORD);
  await page.goto('/scan-runs/' + runId);
  const response = await page.request.get('/api/v1/scan-runs/' + runId);
  expect(response.ok()).toBeTruthy();
  const { ci } = await response.json();
  expect(ci.stages.some((stage: { scanner: string }) => stage.scanner === 'sonar')).toBeTruthy();
  const panel = page.locator('section').filter({ has: page.getByRole('heading', { name: 'GitLab CI · pipeline #' + ci.pipeline_id }) });
  await expect(panel).toContainText(ci.status.toUpperCase());
  for (const stage of ci.stages) {
    await expect(panel).toContainText(stage.scanner);
  }
});
