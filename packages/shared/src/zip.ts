import { crc32, deflateRawSync, inflateRawSync } from 'node:zlib';

export const ZIP_MAX_BYTES = 1024 * 1024;
export interface ZipEntry { name: string; data: Buffer; method?: 'store' | 'deflate' }

function validName(name: string): void {
  if (!name || name.startsWith('/') || name.includes('\\') || name.includes('\0') || /[\x00-\x1f\x7f]/.test(name) || /^[A-Za-z]:/.test(name) || name.split('/').includes('..')) throw new Error('unsafe ZIP entry path');
}
function u16(b: Buffer, o: number): number { return b.readUInt16LE(o); }
function u32(b: Buffer, o: number): number { return b.readUInt32LE(o); }

export function createZip(entries: ZipEntry[]): Buffer {
  if (entries.length > 16) throw new Error('too many ZIP entries');
  const locals: Buffer[] = []; const centrals: Buffer[] = []; const names = new Set<string>(); let offset = 0;
  for (const e of entries) {
    validName(e.name); if (names.has(e.name)) throw new Error('duplicate ZIP entry'); names.add(e.name);
    const name = Buffer.from(e.name, 'utf8'); const data = Buffer.from(e.data); if (data.length > ZIP_MAX_BYTES) throw new Error('ZIP entry too large');
    const method = e.method === 'deflate' ? 8 : 0; const packed = method === 8 ? deflateRawSync(data) : data; const sum = crc32(data);
    const local = Buffer.alloc(30 + name.length + packed.length); local.writeUInt32LE(0x04034b50,0); local.writeUInt16LE(20,4); local.writeUInt16LE(0x800,6); local.writeUInt16LE(method,8); local.writeUInt32LE(sum,14); local.writeUInt32LE(packed.length,18); local.writeUInt32LE(data.length,22); local.writeUInt16LE(name.length,26); name.copy(local,30); packed.copy(local,30+name.length); locals.push(local);
    const central = Buffer.alloc(46+name.length); central.writeUInt32LE(0x02014b50,0); central.writeUInt16LE(0x0314,4); central.writeUInt16LE(20,6); central.writeUInt16LE(0x800,8); central.writeUInt16LE(method,10); central.writeUInt32LE(sum,16); central.writeUInt32LE(packed.length,20); central.writeUInt32LE(data.length,24); central.writeUInt16LE(name.length,28); central.writeUInt32LE(0x81a40000,38); central.writeUInt32LE(offset,42); name.copy(central,46); centrals.push(central); offset += local.length;
  }
  const central = Buffer.concat(centrals); const end=Buffer.alloc(22); end.writeUInt32LE(0x06054b50,0); end.writeUInt16LE(entries.length,8); end.writeUInt16LE(entries.length,10); end.writeUInt32LE(central.length,12); end.writeUInt32LE(offset,16);
  const out=Buffer.concat([...locals,central,end]); if(out.length>ZIP_MAX_BYTES) throw new Error('ZIP exceeds 1 MiB'); return out;
}

export function parseZip(input: Buffer): Map<string, Buffer> {
  if(input.length>ZIP_MAX_BYTES || input.length<22) throw new Error('invalid ZIP size');
  const eocd=input.length-22; if(u32(input,eocd)!==0x06054b50 || u16(input,eocd+20)!==0) throw new Error('invalid ZIP signature or comment');
  const count=u16(input,eocd+10), size=u32(input,eocd+12), start=u32(input,eocd+16); if(count>16 || u16(input,eocd+8)!==count || start+size!==eocd) throw new Error('invalid ZIP directory');
  const out=new Map<string,Buffer>(); let p=start; let total=0;
  for(let i=0;i<count;i++) {
    if(u32(input,p)!==0x02014b50 || p+46>eocd) throw new Error('invalid ZIP central directory');
    const made=u16(input,p+4), flags=u16(input,p+8), method=u16(input,p+10), sum=u32(input,p+16), packed=u32(input,p+20), plain=u32(input,p+24), nl=u16(input,p+28), xl=u16(input,p+30), cl=u16(input,p+32), ext=u32(input,p+38), off=u32(input,p+42);
    if(made>>8!==3 || (ext>>>16 & 0o170000)!==0o100000 || (flags&1)!==0 || (flags&~0x800)!==0 || (method!==0&&method!==8) || plain>ZIP_MAX_BYTES || (total+=plain)>ZIP_MAX_BYTES || p+46+nl+xl+cl>eocd) throw new Error('unsupported or unsafe ZIP entry');
    const name=input.subarray(p+46,p+46+nl).toString('utf8'); validName(name); if(out.has(name)) throw new Error('duplicate ZIP entry');
    const lp=off; if(u32(input,lp)!==0x04034b50 || u16(input,lp+6)!==flags || u16(input,lp+8)!==method || u32(input,lp+14)!==sum || u32(input,lp+18)!==packed || u32(input,lp+22)!==plain) throw new Error('invalid ZIP local header'); const lnl=u16(input,lp+26), lxl=u16(input,lp+28); if(input.subarray(lp+30,lp+30+lnl).toString('utf8')!==name) throw new Error('ZIP filename mismatch');
    const from=lp+30+lnl+lxl, to=from+packed; if(to>start) throw new Error('invalid ZIP data bounds'); const raw=input.subarray(from,to); let data:Buffer;
    try { data=method===0?Buffer.from(raw):inflateRawSync(raw,{maxOutputLength:ZIP_MAX_BYTES}); } catch { throw new Error('invalid compressed ZIP entry'); }
    if(data.length!==plain || crc32(data)!==sum) throw new Error('ZIP CRC or size mismatch'); out.set(name,data); p+=46+nl+xl+cl;
  }
  if(p!==eocd) throw new Error('invalid ZIP directory length'); return out;
}
