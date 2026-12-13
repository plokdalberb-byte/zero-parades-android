// Build the authenticated random-access table for the optional Poco AOT pack.
// Rebuild from the PC compiler output, never from binaries on the device.
'use strict';
const fs = require('node:fs'), crypto = require('node:crypto'), assert = require('node:assert/strict');
const path = process.argv[2] || 'out/world-full-v62.bin';
const a = fs.readFileSync(path);
const hash = data => crypto.createHash('sha256').update(data).digest();
let i=0;
const take=n=>{ assert(n>=0 && i+n<=a.length);i+=n;return a.subarray(i-n,i); };
const u=()=>take(4).readUInt32LE(), q=()=>take(8).readBigUInt64LE(), str=()=>take(u()).toString();
assert.equal(take(8).toString(),'ZPAOT005'); assert.equal(u(),5);
assert.equal(str(),'aarch64-linux-android'); assert.equal(u(),2);
const header=Buffer.alloc(64);
header.write('ZPLAZY01'); header.writeBigUInt64LE(BigInt(a.length),8);
const tables=[header];
let total=0;
for(const [id,expected] of ['UnityPlayer.dll','GameAssembly.dll'].entries()){
  const name=str(); assert.equal(name,expected);
  const digest=q(),base=q(),size=u(),count=u();
  const off=16+id*24;
  header.writeBigUInt64LE(digest,off);header.writeBigUInt64LE(base,off+8);
  header.writeUInt32LE(size,off+16);header.writeUInt32LE(count,off+20);
  assert(count>0 && count<=500000);
  let prev=-1;
  const table=Buffer.alloc(48*count);
  for(let j=0;j<count;j++){
    assert.equal(u(),0x52454332);
    const rva=u(),span=u(),len=u(),start=i;
    assert(rva>prev && span>0 && span<=262144 && rva+span<=size);
    assert(len>0 && len%4===0 && len<=4194304);
    prev=rva;
    const digest=hash(take(len));
    [rva,span,start,len].forEach((w,k)=>table.writeUInt32LE(w,48*j+4*k));
    digest.copy(table,48*j+16);
  }
  tables.push(table);
  total+=count;
}
assert.equal(i,a.length);
const index=Buffer.concat(tables);
fs.writeFileSync(path+'.idx',index);
console.log({file:path, total, bytes:a.length, index:index.length, sha256:hash(index).toString('hex')});
