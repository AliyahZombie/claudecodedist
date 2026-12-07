import test from 'node:test';
import assert from 'node:assert/strict';
import { createZip, parseZip, createClientBundleZip, parseClientBundleZip } from '@ccdist/shared';

const manifest={schema_version:1 as const,kind:'ccdist-client-bundle' as const,server_url:'https://ccdist.example',username:'bob',bootstrap_token:`ccd_boot_${'A'.repeat(43)}`,expires_at:'2026-12-08T00:00:00.000Z',created_at:'2026-12-07T00:00:00.000Z',server_ca_file:null};

test('ZIP Store and Deflate round trip; CRC tampering is rejected',()=>{
  for(const method of ['store','deflate'] as const){const zip=createZip([{name:'a.txt',data:Buffer.from('hello hello hello'),method}]);assert.equal(parseZip(zip).get('a.txt')?.toString(),'hello hello hello');const broken=Buffer.from(zip);broken[14]=broken[14]!^1;assert.throws(()=>parseZip(broken),/CRC|size|header/);}
});

test('bundle manifest is strict and only known files are allowed',()=>{
  const zip=createClientBundleZip(manifest);assert.equal(parseClientBundleZip(zip).manifest.username,'bob');
  assert.throws(()=>parseClientBundleZip(createZip([{name:'bundle.json',data:Buffer.from(JSON.stringify({...manifest,bootstrap_token:'oops'}))}])),/manifest/);
  const {bootstrap_token:_,...missing}=manifest;assert.throws(()=>parseClientBundleZip(createZip([{name:'bundle.json',data:Buffer.from(JSON.stringify(missing))}])),/manifest/);
  assert.throws(()=>parseClientBundleZip(createZip([{name:'bundle.json',data:Buffer.from(JSON.stringify(manifest))},{name:'secret.txt',data:Buffer.from('x')}])),/unknown/);
});

test('ZIP parser rejects traversal, absolute paths, backslashes, duplicates and bombs',()=>{
  for(const name of ['../escape','/absolute','C:/absolute','a\\b']) assert.throws(()=>createZip([{name,data:Buffer.from('x')}]));
  const slip=createZip([{name:'x/y',data:Buffer.from('x')}]);Buffer.from('../').copy(slip,30);Buffer.from('../').copy(slip,slip.length-22-49+46);assert.throws(()=>parseZip(slip),/unsafe/);
  const dup=Buffer.concat([createZip([{name:'a',data:Buffer.from('1')}]).subarray(0,-22),createZip([{name:'a',data:Buffer.from('2')}])]); assert.throws(()=>parseZip(dup));
  const bomb=createZip([{name:'bomb',data:Buffer.from('x'),method:'deflate'}]);bomb.writeUInt32LE(1024*1024+1,24);assert.throws(()=>parseZip(bomb),/unsafe|header/);
  assert.throws(()=>parseZip(Buffer.alloc(1024*1024+1)),/size/);
});

test('bundle rejects private key material in CA and invalid server URLs',()=>{
  assert.throws(()=>createClientBundleZip({...manifest,server_ca_file:'server-ca.cert.pem'},'-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----'),/private key/i);
  assert.throws(()=>parseClientBundleZip(createZip([{name:'bundle.json',data:Buffer.from(JSON.stringify({...manifest,server_url:'http://example.com'}))}])),/URL/);
});
