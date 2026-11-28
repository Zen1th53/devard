import {test,expect} from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import {login} from './auth';

test('expired DAST session prompts login instead of claiming targets are missing',async({page})=>{
 const config=JSON.parse(fs.readFileSync(path.resolve(process.cwd(),'../../.local/dev-env.json'),'utf8'));
 await login(page,'owner',config.APPSEC_DEMO_PASSWORD);
 await page.goto('/projects/729614da-885a-44ee-a83a-fe38af20b76f/scanning');
 await page.getByRole('tab',{name:/Dynamic Analysis/}).click();
 await expect(page.getByRole('heading',{name:'Утверждённые DAST-цели'})).toBeVisible();
 await expect(page.getByText('Цели ещё не настроены.',{exact:false})).toHaveCount(0);
 await page.context().clearCookies();
 await expect(page.getByRole('heading',{name:'Войти в рабочее пространство'})).toBeVisible({timeout:15000});
 await expect(page.getByRole('alert')).toContainText('Сессия входа истекла');
 await expect(page.getByText('Цели ещё не настроены.',{exact:false})).toHaveCount(0);
 await expect(page.getByRole('link',{name:'Войти через единый вход'})).toBeVisible();
 // A restored session must restore the project's actual targets and launch rights.
 await login(page,'owner',config.APPSEC_DEMO_PASSWORD);
 await page.goto('/projects/729614da-885a-44ee-a83a-fe38af20b76f/scanning');
 await page.getByRole('tab',{name:/Dynamic Analysis/}).click();
 await expect(page.getByRole('button',{name:'Запустить baseline DAST',exact:true})).toBeEnabled();
 await expect(page.getByLabel('Утверждённая цель',{exact:true})).not.toHaveValue('');
 await expect(page.getByText('Цели ещё не настроены.',{exact:false})).toHaveCount(0);
});
