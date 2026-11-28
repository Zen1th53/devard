import {test,expect} from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import {login} from './auth';
const root=path.resolve(process.cwd(),'../..');
test('finding opens numbered source with vulnerable lines and triage tabs',async({page})=>{
 const config=JSON.parse(fs.readFileSync(path.join(root,'.local/dev-env.json'),'utf8'));
 const proof=JSON.parse(fs.readFileSync(path.join(root,'.local/evidence/semgrep-languages.json'),'utf8'));
 await login(page,'owner',config.APPSEC_DEMO_PASSWORD);
 const run=await (await page.request.get('/api/v1/scan-runs/'+proof.run_id)).json();
 const listing=await (await page.request.get('/api/v1/projects/'+run.project_id+'/findings?run_id='+proof.run_id)).json();
 const finding=listing.results.find((f:{path:string})=>f.path==='config.go');
 expect(finding).toBeTruthy();
 await page.goto('/projects/'+run.project_id+'/findings');
 await page.getByRole('link',{name:finding.title,exact:true}).first().click();
 const drawer=page.getByRole('dialog',{name:'Детали находки'});
 await expect(drawer.locator('.source-file').first()).toBeVisible();
 const bounds=await drawer.boundingBox();
 expect(bounds?.x).toBe(0);
 expect(bounds?.y).toBe(0);
 expect(bounds?.width).toBe(page.viewportSize()!.width);
 expect(bounds?.height).toBe(page.viewportSize()!.height);
 await expect(drawer.locator('.source-line.vulnerable').first()).toBeVisible();
 await expect(drawer.locator('.source-lines').first()).toContainText('package');
 await drawer.getByRole('button',{name:'Свернуть код'}).first().click();
 await expect(drawer.locator('.source-file').first().locator('.source-scroll')).toBeHidden();
 await drawer.getByRole('button',{name:'Развернуть код'}).first().click();
 await drawer.getByRole('tab',{name:'Триаж',exact:true}).click();
 await expect(drawer.getByRole('heading',{name:'Решение по находке'})).toBeVisible();
 await drawer.getByRole('tab',{name:'Код и доказательства'}).click();
 await page.screenshot({path:path.join(root,'.local/evidence/finding-code.png'),fullPage:true});
 await page.keyboard.press('Escape');
 await expect(drawer).not.toBeVisible();
});

test('real Semgrep finding displays eight context lines on both sides',async({page})=>{
 const config=JSON.parse(fs.readFileSync(path.join(root,'.local/dev-env.json'),'utf8'));
 await login(page,'owner',config.APPSEC_DEMO_PASSWORD);
 const proof=JSON.parse(fs.readFileSync(path.join(root,'.local/evidence/browser-fixtures.json'),'utf8'));
 await page.goto('/findings/'+proof.context_finding);
 const file=page.locator('.source-file').first();
 await expect(file.locator('.source-line')).toHaveCount(17);
 await expect(file.locator('.source-line.vulnerable')).toHaveCount(1);
 await expect(file.locator('.source-gutter').first()).toHaveText('15');
 await expect(file.locator('.source-gutter').last()).toHaveText('31');
 await page.screenshot({path:path.join(root,'.local/evidence/finding-context-existing.png'),fullPage:true});
});

test('secret finding retains surrounding source while redacting matched lines',async({page})=>{
 const config=JSON.parse(fs.readFileSync(path.join(root,'.local/dev-env.json'),'utf8'));
 await login(page,'owner',config.APPSEC_DEMO_PASSWORD);
 const proof=JSON.parse(fs.readFileSync(path.join(root,'.local/evidence/browser-fixtures.json'),'utf8'));
 await page.goto('/findings/'+proof.secret_finding);
 const file=page.locator('.source-file').first();
 await expect(file.locator('.source-line')).toHaveCount(17);
 await expect(file.locator('.source-line.vulnerable')).toContainText('[REDACTED]');
 await expect(file.locator('.source-gutter').first()).toHaveText('308');
 await expect(file.locator('.source-gutter').last()).toHaveText('324');
});

test('CodeQL finding at end of a four-line snapshot shows all existing lines',async({page})=>{
 const config=JSON.parse(fs.readFileSync(path.join(root,'.local/dev-env.json'),'utf8'));
 await login(page,'owner',config.APPSEC_DEMO_PASSWORD);
 const proof=JSON.parse(fs.readFileSync(path.join(root,'.local/evidence/browser-fixtures.json'),'utf8'));
 await page.goto('/findings/'+proof.codeql_finding);
 const file=page.locator('.source-file').first();
 await expect(file.locator('.source-line')).toHaveCount(4);
 await expect(file.locator('.source-line').first()).toContainText('from flask import Flask');
 await expect(file.locator('.source-line.vulnerable')).toContainText('app.run(debug=True)');
 await expect(file.locator('.source-boundary')).toContainText('После уязвимого участка строк нет');
});
