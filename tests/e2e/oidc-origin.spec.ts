import {test,expect} from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
const config=JSON.parse(fs.readFileSync(path.resolve(process.cwd(),'../../.local/dev-env.json'),'utf8'));
for(const origin of ['http://localhost:5173','http://127.0.0.1:5173']){
 test(`OIDC login from ${origin} keeps callback session`,async({page})=>{
  test.skip(!config.APPSEC_OIDC_ISSUER,'Requires real Keycloak');
  await page.goto(origin);
  await page.getByRole('link',{name:'Войти через единый вход'}).click();
  await page.locator('input[name="username"]').fill('owner');
  await page.locator('input[name="password"]').fill(config.APPSEC_DEMO_PASSWORD);
  await page.locator('#kc-login').click();
  await page.waitForURL('http://127.0.0.1:5173/');
  const session=await (await page.request.get('/api/v1/session')).json();
  expect(session.authenticated).toBe(true);
  await page.getByLabel('Меню пользователя',{exact:true}).click();
  await expect(page.getByRole('button',{name:'Выйти',exact:true})).toBeVisible();
 });
}
