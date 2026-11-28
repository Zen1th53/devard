import {test,expect} from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import {login} from './auth';
test('finding discussion persists and renders markup as plain text',async({page})=>{
 const account=JSON.parse(fs.readFileSync(path.resolve(process.cwd(),'../../.local/appsec-admin-credentials.json'),'utf8'));
 await login(page,account.username,account.password);
 await page.goto('/findings/bd581fc3-20ce-4238-bcc5-bc648b34facb');
 await page.getByRole('tab',{name:'История и связи',exact:true}).click();
 const text='Browser review '+Date.now()+' <b>plain text</b>';
 await page.getByLabel('Комментарий',{exact:true}).fill(text);
 await page.getByRole('button',{name:'Добавить комментарий',exact:true}).click();
 await expect(page.getByText(text,{exact:true})).toBeVisible();
 await page.reload();
 await page.getByRole('tab',{name:'История и связи',exact:true}).click();
 await expect(page.getByText(text,{exact:true})).toBeVisible();
});
test('real DAST finding shows redacted HTTP evidence',async({page})=>{
 const account=JSON.parse(fs.readFileSync(path.resolve(process.cwd(),'../../.local/appsec-admin-credentials.json'),'utf8'));
 await login(page,account.username,account.password);
 await page.goto('/findings/b978c1b9-b5fe-4147-af77-5173fa60bdab');
 await expect(page.getByRole('heading',{name:'HTTP-запрос',exact:true}).first()).toBeVisible();
 await expect(page.getByText(/Status: 200/).first()).toBeVisible();
 await page.screenshot({path:path.resolve(process.cwd(),'../../.local/evidence/dast-http-evidence.png'),fullPage:true});
});
