import { readFileSync, statSync, unlinkSync } from 'node:fs';
import { parseClientBundleZip } from '@ccdist/shared';
import { EXIT, storageError, usageError } from '../errors.js';
import { log } from '../log.js';
import type { Paths } from '../state/paths.js';
import { performLogin } from './login.js';
import { type Out } from './common.js';

export async function installCommand(paths:Paths,args:string[],out:Out):Promise<number> {
  const deleteBundle=args.includes('--delete-bundle'); const positional=args.filter(a=>a!=='--delete-bundle');
  if(positional.length!==1) throw usageError('install requires <bundle.zip>');
  let bytes:Buffer; try{const st=statSync(positional[0]!);if(!st.isFile())throw new Error('not a regular file');if(st.size>1024*1024)throw usageError('bundle exceeds 1 MiB');bytes=readFileSync(positional[0]!);}catch(e){if((e as {exitCode?:number}).exitCode===EXIT.usage)throw e;throw storageError('cannot read bundle file',e);}
  if(bytes.length>1024*1024) throw usageError('bundle exceeds 1 MiB');
  let bundle; try{bundle=parseClientBundleZip(bytes);}catch(e){throw usageError(`invalid bundle: ${(e as Error).message}`);}
  const code=await performLogin(paths,bundle.manifest.server_url,{bootstrap_token:bundle.manifest.bootstrap_token},bundle.server_ca_pem,out);
  if(code===EXIT.ok) {
    if(deleteBundle) { try{unlinkSync(positional[0]!);}catch(e){throw storageError('login succeeded but bundle could not be deleted',e);} }
    else out.stdout('This one-time bundle has been used. Delete it securely when convenient.\n');
  }
  log.debug(`installed bundle for ${bundle.manifest.username}`);
  return code;
}
