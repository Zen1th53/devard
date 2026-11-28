import {test,expect} from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import {login} from './auth';

test('user edits own profile and avatar, sees project roles and mobile menu',async({page})=>{
 const root=path.resolve(process.cwd(),'../..');
 const account=JSON.parse(fs.readFileSync(path.join(root,'.local/appsec-admin-credentials.json'),'utf8'));
 await login(page,account.username,account.password);
 const original=await (await page.request.get('/api/v1/me')).json();
 const avatar=original.avatar_url?await (await page.request.get(original.avatar_url)).body():null;
 const session=await (await page.request.get('/api/v1/session')).json();
 const headers={'X-CSRFToken':session.csrf_token};
 try{
  await page.getByLabel('Меню пользователя',{exact:true}).click();
  await page.getByRole('link',{name:'Мой профиль',exact:true}).click();
  await expect(page.getByRole('heading',{name:'Мой профиль',exact:true})).toBeVisible();
  await page.getByLabel('Имя для отображения',{exact:true}).fill('AppSec Profile Test');
  await page.getByLabel('Контактный email',{exact:true}).fill('profile-test@example.test');
  await page.getByRole('button',{name:'Сохранить профиль',exact:true}).click();
  await expect(page.locator('.profile-page .success[role="status"]')).toContainText('Профиль сохранён');
  await expect(page.locator('.user-header-identity strong')).toHaveText('AppSec Profile Test');
  await page.reload();
  await expect(page.getByLabel('Контактный email',{exact:true})).toHaveValue('profile-test@example.test');
  await page.getByLabel('Загрузить аватар',{exact:true}).setInputFiles({name:'avatar.png',mimeType:'image/png',buffer:Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/l9sAAAAASUVORK5CYII=','base64')});
  await expect(page.locator('.profile-page .success[role="status"]')).toContainText('Аватар обновлён');
  await expect(page.locator('.user-menu .user-avatar img')).toBeVisible();
  await page.getByRole('button',{name:'Удалить аватар',exact:true}).click();
  await expect(page.locator('.profile-page .success[role="status"]')).toContainText('Аватар удалён');
  await expect(page.locator('.user-menu .user-avatar img')).toHaveCount(0);
  const projects=(await (await page.request.get('/api/v1/projects')).json()).results;
  await page.goto('/projects/'+projects[0].id);
  await expect(page.locator('.user-header-identity')).toContainText('Проект:');
  await expect(page.locator('.user-header-identity')).not.toContainText('Проект: не выбран');
  await page.getByLabel('Меню пользователя',{exact:true}).click();
  await expect(page.getByRole('link',{name:'Мои роли и доступ',exact:true})).toBeVisible();
  await page.getByLabel('Меню пользователя',{exact:true}).press('Escape');
  await expect(page.locator('.user-menu')).not.toHaveAttribute('open','');
  await page.setViewportSize({width:390,height:844});
  await page.goto('/profile');
  await expect(page.getByLabel('Меню пользователя',{exact:true})).toBeVisible();
  await expect(page.locator('.live-jobs')).toBeVisible();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth)).toBeTruthy();
  await page.getByLabel('Меню пользователя',{exact:true}).click();
  await expect(page.getByRole('button',{name:'Выйти',exact:true})).toBeVisible();
  await page.screenshot({path:path.join(root,'.local/evidence/user-profile-mobile.png'),fullPage:false});
 }finally{
  await page.request.patch('/api/v1/me',{headers,data:{display_name:original.display_name,email:original.email}});
  if(avatar)await page.request.post('/api/v1/me/avatar',{headers,multipart:{avatar:{name:'original.png',mimeType:'image/png',buffer:avatar}}});
  else await page.request.delete('/api/v1/me/avatar',{headers});
 }
});
