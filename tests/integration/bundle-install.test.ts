import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startHarness } from '../helpers/harness.js';
import { runCcdist } from '../helpers/ccdist.js';

test('server creates a private one-use bundle that ccdist installs in isolated state',async(t)=>{
  const h=await startHarness({}, {tls:true}); const root=mkdtempSync(join(tmpdir(),'ccdist-bundle-install-'));
  t.after(async()=>{await h.close();rmSync(root,{recursive:true,force:true});});
  h.config.serverCaCertPath=h.tls!.caPath;
  const account=await h.addAccount({name:'bundle-api-pool'});
  const out=join(root,'bob.zip'); const cli=await import('@ccdist/server');
  const result=await cli.runCli(['create-user','--db',h.config.dbPath,'--username','bundlebob','--account','bundle-api-pool','--binding-mode','exclusive','--bundle-out',out,'--server-url',h.base,'--server-ca',h.tls!.caPath]);
  assert.equal(result.code,0,result.stdout); assert.ok(!result.stdout.includes('ccd_boot_')); assert.equal(statSync(out).mode&0o777,0o600);
  const replay=join(root,'replay.zip');writeFileSync(replay,readFileSync(out),{mode:0o600});
  const env={...process.env,CCDIST_HOME:join(root,'state'),CCDIST_ALLOW_INSECURE_HTTP:undefined};
  const installed=await runCcdist(['install',out,'--delete-bundle'],{env}); assert.equal(installed.code,0,installed.stderr); assert.equal(installed.stdout.includes('ccd_boot_'),false);
  assert.equal((await runCcdist(['status','--json'],{env})).code,0); assert.equal((await runCcdist(['install',out],{env})).code,5,'deleted source reports local read failure');
  const reused=await runCcdist(['install',replay],{env:{...env,CCDIST_HOME:join(root,'state-replay')}});assert.equal(reused.code,3,reused.stderr);

  const u=await h.api<any>(h.adminToken,'POST','/api/admin/users',{username:'api-bob'}); assert.equal(u.status,201);
  const binding=await h.api(h.adminToken,'PUT',`/api/admin/users/${u.body.id}/upstream-bindings`,{bindings:[{upstream_account_id:account.id,binding_mode:'exclusive'}]});assert.equal(binding.status,200);
  // Binary endpoint is exercised separately through the HTTP helper since harness.api parses JSON.
  const downloaded=await (await import('../helpers/harness.js')).httpRequest(h.base,`/api/admin/users/${u.body.id}/bundle`,{method:'POST',headers:{authorization:`Bearer ${h.adminToken}`,'content-type':'application/json'},body:JSON.stringify({server_url:h.base})});
  assert.equal(downloaded.status,200); assert.equal(downloaded.headers['content-type'],'application/zip');
  const zip=join(root,'api.zip'); writeFileSync(zip,downloaded.body,{mode:0o600});
  const apiInstall=await runCcdist(['install',zip,'--delete-bundle'],{env:{...env,CCDIST_HOME:join(root,'state-api')}}); assert.equal(apiInstall.code,0,apiInstall.stderr);
  assert.ok(readFileSync(join(root,'state-api','credentials.json'),'utf8').includes('ccd_acc_'));
  const exportPath=join(root,'export.zip'); const exported=await cli.runCli(['export-bundle','--db',h.config.dbPath,'--username','api-bob','--out',exportPath,'--server-url',h.base],{CCDIST_SERVER_CA_CERT:h.tls!.caPath});assert.equal(exported.code,0,exported.stdout);assert.ok(!exported.stdout.includes('ccd_boot_'));
  const exportInstall=await runCcdist(['install',exportPath],{env:{...env,CCDIST_HOME:join(root,'state-export')}});assert.equal(exportInstall.code,0,exportInstall.stderr);
});
