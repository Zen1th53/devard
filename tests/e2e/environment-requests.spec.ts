import {test,expect} from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import {login} from './auth';

test('existing site request is saved with no runner or policy selection',async({page})=>{
 const root=path.resolve(process.cwd(),'../..');
 const account=JSON.parse(fs.readFileSync(path.join(root,'.local/appsec-admin-credentials.json'),'utf8'));
 await login(page,account.username,account.password);
 const project='d95507ac-f32a-4a31-a632-f02c8829043c';
 await page.goto(`/projects/${project}/environments`);
 await page.getByRole('button',{name:'Создать шаблон сканирования',exact:false}).click();
 const form=page.getByRole('region',{name:'Заявка на существующий стенд'});
 await expect(form.getByLabel('Runner',{exact:true})).toHaveCount(0);
 await expect(form.getByLabel('Сетевая политика и профили',{exact:true})).toHaveCount(0);
 await form.getByLabel('Название шаблона',{exact:true}).fill('Request UX '+Date.now());
 await form.getByLabel('Адрес приложения',{exact:true}).fill('https://qa.example.internal');
 await form.getByLabel('Принадлежность приложения и основание проверки').fill('Local UI acceptance only; do not approve or connect.');
 await page.setViewportSize({width:390,height:844});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
 const responsePromise=page.waitForResponse(r=>r.url().endsWith('/environment-requests')&&r.request().method()==='POST');
 await form.getByRole('button',{name:'Сохранить и отправить на согласование'}).click();
 const response=await responsePromise;expect(response.status()).toBe(201);
 const request=await response.json();expect(request.status).toBe('pending');expect(request.environment_id).toBeNull();
 await expect(page.getByRole('heading',{name:request.configuration.name,exact:true})).toBeVisible();
 // Nothing is provisioned and no request to the supplied destination is made.
});
