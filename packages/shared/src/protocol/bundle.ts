import { X509Certificate } from 'node:crypto';
import { createZip, parseZip } from '../zip.js';
import { parseRfc3339 } from '../validation.js';

export interface ClientBundleManifest { schema_version: 1; kind: 'ccdist-client-bundle'; server_url: string; username: string; bootstrap_token: string; expires_at: string; created_at: string; server_ca_file: 'server-ca.cert.pem' | null; }
const TOKEN=/^ccd_boot_[A-Za-z0-9_-]{43}$/;
export function validateBundleCa(pem:string):string {
  if(/PRIVATE KEY/i.test(pem)) throw new Error('server CA must not contain a private key');
  const blocks=pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g)??[];
  if(!blocks.length || blocks.length>32 || pem.replace(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g,'').trim()) throw new Error('server CA must contain only PEM certificates');
  for(const b of blocks) new X509Certificate(b); return blocks.map(b=>b.trim()).join('\n')+'\n';
}
export function createClientBundleZip(manifest:ClientBundleManifest, caPem?:string|null, readme?:string):Buffer {
  const entries=[{name:'bundle.json',data:Buffer.from(JSON.stringify(manifest,null,2)+'\n')}];
  if(caPem) entries.push({name:'server-ca.cert.pem',data:Buffer.from(validateBundleCa(caPem))});
  if(readme) entries.push({name:'README.txt',data:Buffer.from(readme)});
  return createZip(entries);
}
export function parseClientBundleZip(buf:Buffer):{manifest:ClientBundleManifest;server_ca_pem:string|null} {
  const files=parseZip(buf); for(const n of files.keys()) if(!['bundle.json','server-ca.cert.pem','README.txt'].includes(n)) throw new Error('unknown bundle file');
  const raw=files.get('bundle.json'); if(!raw) throw new Error('bundle.json is required');
  let v:unknown; try{v=JSON.parse(raw.toString('utf8')) as unknown;}catch{throw new Error('invalid bundle manifest JSON');}
  if(!v||typeof v!=='object'||Array.isArray(v)) throw new Error('invalid bundle manifest'); const m=v as Record<string,unknown>;
  const keys=['schema_version','kind','server_url','username','bootstrap_token','expires_at','created_at','server_ca_file']; if(Object.keys(m).length!==keys.length||keys.some(k=>!(k in m))) throw new Error('invalid bundle manifest fields');
  if(m.schema_version!==1||m.kind!=='ccdist-client-bundle'||typeof m.username!=='string'||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(m.username)||typeof m.bootstrap_token!=='string'||!TOKEN.test(m.bootstrap_token)||typeof m.server_url!=='string'||typeof m.expires_at!=='string'||parseRfc3339(m.expires_at)===null||typeof m.created_at!=='string'||parseRfc3339(m.created_at)===null||(m.server_ca_file!==null&&m.server_ca_file!=='server-ca.cert.pem')) throw new Error('invalid bundle manifest values');
  const u=new URL(m.server_url); if(u.protocol!=='https:'||u.username||u.password||u.search||u.hash) throw new Error('invalid bundle server URL');
  const ca=files.get('server-ca.cert.pem'); if((m.server_ca_file!==null)!==!!ca) throw new Error('bundle CA reference mismatch');
  return {manifest:m as unknown as ClientBundleManifest,server_ca_pem:ca?validateBundleCa(ca.toString('utf8')):null};
}
