import {test,expect} from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import {login} from './auth';
const root=path.resolve(process.cwd(),'../..');
test('real SSE delivers source-free events, supports replay and closes after session logout',async({page})=>{
 test.skip(process.env.APPSEC_SSE_E2E!=='1','Requires preceding real scanner run');
 const config=JSON.parse(fs.readFileSync(path.join(root,'.local/dev-env.json'),'utf8'));
 const run=JSON.parse(fs.readFileSync(path.join(root,'.local/evidence/run.json'),'utf8'));
 await login(page,'viewer',config.APPSEC_DEMO_PASSWORD);
 await page.evaluate((id)=>{
  const state={frames:[] as {id:string;data:Record<string,unknown>}[],revoked:false};
  (window as any).__sseProbe=state;
  const source=new EventSource('/api/v1/scan-runs/'+id+'/events');
  source.onmessage=e=>state.frames.push({id:e.lastEventId,data:JSON.parse(e.data)});
  source.addEventListener('access_revoked',()=>{state.revoked=true;source.close();});
 },run.id);
 await expect.poll(()=>page.evaluate(()=>(window as any).__sseProbe.frames.length)).toBeGreaterThan(0);
 const frames=await page.evaluate(()=>(window as any).__sseProbe.frames as {id:string;data:Record<string,unknown>}[]);
 expect(frames.every(frame=>frame.data.run_id===run.id&&!('snippet' in frame.data)&&!('token' in frame.data))).toBe(true);
 const replay=await page.evaluate(async({id,cursor})=>{
  const controller=new AbortController();
  const response=await fetch('/api/v1/scan-runs/'+id+'/events',{headers:{'Last-Event-ID':cursor},signal:controller.signal});
  const reader=response.body!.getReader();
  let text='';
  while(!text.includes('\n\n')){const part=await reader.read();if(part.done)break;text+=new TextDecoder().decode(part.value);}
  controller.abort();
  return{status:response.status,type:response.headers.get('content-type'),text};
 },{id:run.id,cursor:frames[0].id});
 expect(replay.status).toBe(200);
 expect(replay.type).toContain('text/event-stream');
 expect(replay.text).not.toContain('id: '+frames[0].id+'\n');
 const session=await (await page.request.get('/api/v1/session')).json();
 const logout=await page.request.post('/api/v1/session/logout',{data:{},headers:{'X-CSRFToken':session.csrf_token}});
 expect(logout.status()).toBe(200);
 await expect.poll(()=>page.evaluate(()=>(window as any).__sseProbe.revoked),{timeout:12000}).toBe(true);
 expect((await page.request.get('/api/v1/projects')).status()).toBe(403);
 fs.writeFileSync(path.join(root,'.local/evidence/sse.json'),JSON.stringify({run_id:run.id,replay:true,source_free:true,logout_revoked:true},null,2));
});
