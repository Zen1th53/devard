import type {Page} from '@playwright/test';
export async function login(page:Page,username:string,password:string,forceSSO=false){
 await page.goto('/');
 const session=await (await page.request.get('/api/v1/session')).json();
 if(forceSSO||session.auth_mode==='oidc'){
  await page.getByRole('link',{name:'Войти через единый вход'}).click();
  await page.locator('input[name="username"]').fill(username);
  await page.locator('input[name="password"]').fill(password);
  await page.locator('#kc-login').click();
  await page.waitForURL('http://127.0.0.1:5173/');
 }else{
  await page.getByLabel('Имя пользователя').fill(username);
  await page.getByLabel('Пароль',{exact:true}).fill(password);
  await page.getByRole('button',{name:'Войти',exact:true}).click();
 }
}

export async function logout(page:Page){
 await page.getByRole('button',{name:'Выйти',exact:true}).click();
 await page.waitForURL(url=>url.pathname==='/'||url.pathname.endsWith('/logout'));
 if(new URL(page.url()).port==='8180'){
  await page.getByRole('button',{name:/log ?out|sign out/i}).click();
  await page.waitForURL('http://127.0.0.1:5173/');
 }
}
