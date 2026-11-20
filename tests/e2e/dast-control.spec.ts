import {test,expect} from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import {login} from './auth';
const root=path.resolve(process.cwd(),'../..');
test('real DAST scopes, auth health, target gate and unified finding drawer',async({page})=>{
 test.skip(process.env.APPSEC_DAST_E2E!=='1','Requires real isolated DAST acceptance');
 const config=JSON.parse(fs.readFileSync(path.join(root,'.local/dev-env.json'),'utf8'));
 const evidence=JSON.parse(fs.readFileSync(path.join(root,'.local/evidence/dast-control-plane.json'),'utf8'));
 await login(page,'owner',config.APPSEC_DEMO_PASSWORD);
 await page.goto('/projects/'+evidence.project_id+'/scanning');
 await page.getByRole('tab',{name:/Dynamic Analysis/}).click();
 await expect(page.getByRole('heading',{name:'Утверждённые DAST-цели',exact:true})).toBeVisible();
 await page.getByRole('combobox',{name:'Утверждённая цель',exact:true}).selectOption(evidence.target_id);
 await expect(page.getByText('Identity подтверждена',{exact:true}).first()).toBeVisible();
 await expect(page.getByTestId('dast-gate-status')).toContainText('PASSED');
 await expect(page.getByText(/этот PASS не разрешает слияние кода/)).toBeVisible();
 await page.screenshot({path:path.join(root,'.local/evidence/dast-control-desktop.png'),fullPage:true});
 const operator=JSON.parse(fs.readFileSync(path.join(root,'.local/dast.json'),'utf8'));
 const rendered=await page.content();
 for(const b of Object.values(operator.networks) as {auth?:Record<string,{value:string}>}[]){for(const a of Object.values(b.auth??{})){expect(rendered.includes(a.value)).toBe(false);}}
 await page.setViewportSize({width:390,height:844});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 await page.screenshot({path:path.join(root,'.local/evidence/dast-control-mobile.png'),fullPage:true});
 await page.goto('/projects/'+evidence.project_id+'/findings?source=dast');
 await expect(page.locator('.findings-table tbody a').first()).toBeVisible();
 await page.locator('.findings-table tbody a').first().click();
 const drawer=page.getByRole('dialog',{name:'Детали находки'});
 await expect(drawer).toBeVisible();
 await expect(drawer.getByRole('heading',{name:/nuclei|zap/}).first()).toBeVisible();
 await page.screenshot({path:path.join(root,'.local/evidence/dast-finding-mobile.png')});
});

test('OpenAPI YAML displays eligible GET operations and exclusions before approval',async({page})=>{
 test.skip(process.env.APPSEC_DAST_E2E!=='1','Requires configured local DAST binding');
 const config=JSON.parse(fs.readFileSync(path.join(root,'.local/dev-env.json'),'utf8'));
 const evidence=JSON.parse(fs.readFileSync(path.join(root,'.local/evidence/dast-control-plane.json'),'utf8'));
 await login(page,'owner',config.APPSEC_DEMO_PASSWORD);
 await page.goto('/projects/'+evidence.project_id+'/scanning');
 await page.getByRole('tab',{name:/Dynamic Analysis/}).click();
 await page.getByText('Добавить цель и профиль авторизации',{exact:true}).click();
 const name='OpenAPI review '+Date.now();
 await page.getByLabel('Название окружения').fill(name);
 await page.getByLabel(/OpenAPI 3 JSON \/ YAML/).setInputFiles({
   name:'service.yaml', mimeType:'application/yaml',
   buffer:Buffer.from('openapi: 3.1.0\npaths:\n  /status:\n    get: {}\n    post: {}\n  /users/{id}:\n    get: {}\n'),
 });
 await page.getByRole('button',{name:'Создать цель для утверждения'}).click();
 const row=page.getByRole('row').filter({hasText:name});
 await expect(row).toContainText('Ожидает независимого утверждения');
 await expect(row).toContainText('В профиле GET · 1');
 await expect(row).toContainText('метод вне профиля (1)');
 await expect(row).toContainText('шаблон или неоднозначный путь (1)');
});

test('HTTPS target exposes the Postman scenario and recorded step results', async ({page}) => {
 test.skip(process.env.APPSEC_DAST_TLS_E2E !== '1', 'Requires TLS control-plane acceptance');
 const config = JSON.parse(fs.readFileSync(path.join(root,'.local/dev-env.json'),'utf8'));
 const evidence = JSON.parse(fs.readFileSync(path.join(root,'.local/evidence/dast-tls-control-plane.json'),'utf8'));
 await login(page,'owner',config.APPSEC_DEMO_PASSWORD);
 await page.goto('/projects/'+evidence.project_id+'/scanning');
 await page.getByRole('tab',{name:/Dynamic Analysis/}).click();
 await page.getByRole('combobox',{name:'Утверждённая цель',exact:true}).selectOption(evidence.target_id);
 await expect(page.getByRole('button',{name:'Проверить GET-сценарий (2)'})).toBeEnabled();
 const saved = page.getByText('Шаги сценария (2)',{exact:true}).first();
 await saved.click();
 await expect(page.getByText('200 · GET /private',{exact:true}).first()).toBeVisible();
 await page.setViewportSize({width:390,height:844});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
});
