import {test,expect} from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import {login} from './auth';
const root=path.resolve(process.cwd(),'../..');
const state=JSON.parse(fs.readFileSync(path.join(root,'.local/acceptance-state.json'),'utf8'));
const users=JSON.parse(fs.readFileSync(path.join(root,'.local/acceptance-credentials.json'),'utf8'));
for(const name of Object.keys(users))test(`clean acceptance: SSO and project scope for ${name}`,async({page})=>{
 if(['maintainer','analyst','merge-security-approver','other-team'].includes(name)){
  await page.goto('/');await page.getByRole('link',{name:'Войти через единый вход'}).click();await page.locator('input[name="username"]').fill(name);await page.locator('input[name="password"]').fill(users[name].password);await page.locator('#kc-login').click();
  await Promise.race([page.waitForURL('http://127.0.0.1:5173/'),page.getByRole('heading',{name:'Update Account Information'}).waitFor()]);
  if(new URL(page.url()).port==='8180'){await page.getByRole('textbox',{name:'First name',exact:true}).fill(name);await page.getByRole('textbox',{name:'Last name',exact:true}).fill('Acceptance');await page.getByRole('button',{name:'Submit',exact:true}).click();await page.waitForURL('http://127.0.0.1:5173/');}
 }else await login(page,name,users[name].password);
 const me=await page.request.get('/api/v1/me');expect(me.status()).toBe(200);
 const admin=await page.request.get('/api/v1/admin/users');expect(admin.status()).toBe(name==='appsec-admin'?200:403);
 const own=await page.request.get(`/api/v1/projects/${name==='other-team'?state.projects.isolated:state.projects.gitlab}`);expect(own.status()).toBe(200);
 const foreign=await page.request.get(`/api/v1/projects/${name==='other-team'?state.projects.gitlab:state.projects.isolated}`);expect(foreign.status()).toBe(name==='appsec-admin'?200:404);
});
