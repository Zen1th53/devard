import {test,expect} from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
test('dev server denies private runtime files before authentication',async({request})=>{
 const file=path.resolve(process.cwd(),'../../.local/source-probe-'+crypto.randomUUID()+'.json');
 fs.writeFileSync(file,'{"probe":"not-a-secret"}',{mode:0o600});
 try{
  const response=await request.get('/@fs'+file);
  expect(response.status()).toBe(403);
  expect(await response.text()).not.toContain('not-a-secret');
 }finally{fs.rmSync(file,{force:true});}
});
