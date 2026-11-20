import {expect,test} from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import {login} from './auth';

test('owner runs personal CodeQL on a ZIP and downloads its SARIF',async({page})=>{
 test.skip(!process.env.APPSEC_CODEQL_ZIP,'Requires a local CodeQL worker and a Python ZIP');
 test.setTimeout(780000);
 const root=path.resolve(process.cwd(),'../..');
 const config=JSON.parse(fs.readFileSync(path.join(root,'.local/dev-env.json'),'utf8'));
 await login(page,'owner',config.APPSEC_DEMO_PASSWORD);
 await page.goto('/projects/'+config.APPSEC_CODEQL_PERSONAL_PROJECTS.split(',')[0]+'/scanning');
 await page.getByLabel('Архив исходников',{exact:true}).setInputFiles(process.env.APPSEC_CODEQL_ZIP!);
 await page.getByRole('button',{name:'Загрузить ZIP',exact:true}).click();
 await page.getByRole('button',{name:'Запустить CodeQL',exact:true}).click();
 const panel=page.locator('section').filter({has:page.getByRole('heading',{name:'CodeQL · SAST',exact:true})}).last();
 const link=panel.getByRole('link',{name:'Скачать SARIF'}).first();
 await expect(link).toBeVisible({timeout:720000});
 const response=await page.request.get((await link.getAttribute('href'))!);
 expect(response.ok()).toBeTruthy();
 const {runs}=await response.json();
 for(const run of runs){
 expect(run.tool.driver.name).toBe('CodeQL');
 expect(run.invocations.every((i:{executionSuccessful:boolean})=>i.executionSuccessful)).toBeTruthy();
 }
 const results=runs.flatMap((run:{results:{ruleId:string}[]})=>run.results);
 await expect(panel).toContainText(results.length+' находок');
 if (results.some((result:{ruleId:string})=>result.ruleId==='py/flask-debug')) {
   await panel.getByRole('link',{name:'Открыть находки CodeQL проекта'}).click();
   const row=page.getByRole('row').filter({hasText:'py/flask-debug'}).first();
   await row.click();
   await expect(page.getByRole('dialog')).toContainText('py/flask-debug');
 }
});

test('owner manually requests CodeQL on an imported GitLab commit',async({page})=>{
 const id=process.env.APPSEC_CODEQL_GITLAB_RUN;
 test.skip(!id,'Requires a configured GitLab snapshot with Python sources');
 test.setTimeout(780000);
 const root=path.resolve(process.cwd(),'../..');
 const config=JSON.parse(fs.readFileSync(path.join(root,'.local/dev-env.json'),'utf8'));
 await login(page,'owner',config.APPSEC_DEMO_PASSWORD);
 await page.goto('/scan-runs/'+id);
 const run=await (await page.request.get('/api/v1/scan-runs/'+id)).json();
 expect(run.source.kind).toBe('gitlab');
 const endpoint='/api/v1/projects/'+run.project_id+'/codeql';
 const requested=page.waitForResponse(r=>r.url().endsWith(endpoint)&&r.request().method()==='POST');
 await page.getByRole('button',{name:'Запустить CodeQL',exact:true}).click();
 const job=await (await requested).json();
 expect(job.snapshot_id).toBe(run.snapshot_id);
 const link=page.locator('a[href="'+endpoint+'/'+job.id+'/sarif"]');
 await expect(link).toBeVisible({timeout:720000});
 const report=await (await page.request.get((await link.getAttribute('href'))!)).json();
 expect(report.runs[0].tool.driver.name).toBe('CodeQL');
});
