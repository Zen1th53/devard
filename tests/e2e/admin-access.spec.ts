import {test,expect} from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import {login} from './auth';

test('local full-access account can manage, approve and run DAST after SSO',async({page})=>{
 const file=path.resolve(process.cwd(),'../../.local/appsec-admin-credentials.json');
 test.skip(!fs.existsSync(file),'Local full-access account is not provisioned');
 const account=JSON.parse(fs.readFileSync(file,'utf8'));
 await login(page,account.username,account.password);
 const project='729614da-885a-44ee-a83a-fe38af20b76f';
 const response=await page.request.get(`/api/v1/projects/${project}/dast/targets`);
 expect(response.ok()).toBe(true);
 const settings=await response.json();
 for(const permission of ['can_manage','can_approve','can_run','can_use_auth']) expect(settings[permission]).toBe(true);
 await page.goto(`/projects/${project}/scanning`);
 await page.getByRole('tab',{name:/Dynamic Analysis/}).click();
 await expect(page.getByRole('button',{name:'Запустить baseline DAST',exact:true})).toBeEnabled();
 await page.getByLabel('Причина утверждения цели').fill('Проверка доступа администратора');
 await expect(page.getByRole('button',{name:'Утвердить цель',exact:true}).first()).toBeEnabled();
});
