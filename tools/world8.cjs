'use strict';
// UnityFS uncompressed directory in v7. Keep all logical block boundaries
// and every serialized byte, including the existing Turbo edits.
const fs=require('node:fs'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const src='out/world-v7/',dst='out/world-v8/',api=require('./unityfs.cjs')(src);
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const rows=[],stats={blocks:0,scenes:0,expanded:0,extra:0};
const parents=fs.readFileSync(src+'manifest.txt','utf8').trim().split('\n').map(l=>l.split(' '));
fs.mkdirSync(dst,{recursive:true});
for(const f of api.list.sort()){
  const d=api.directory(f),files=d.files.filter(e=>e.type===4);
  if(!files.some(e=>e.name.endsWith('.sharedAssets')))continue;
  const data=fs.readFileSync(src+f),parent=parents.find(r=>r[0]===f)[4];
  assert.equal(sha(data),parent);
  const header=Buffer.from(data.subarray(0,d.blocks[0].off));
  const p=header.indexOf(0,header.indexOf(0,12)+1)+1;
  assert.equal(header.readUInt32BE(p+16),0x240);
  assert.equal(header.readUInt32BE(80),d.blocks.length);
  const logical=crypto.createHash('sha256');
  stats.scenes+=files.filter(e=>e.name.endsWith('.sharedAssets')).length;
  let size=header.length;
  const blocks=d.blocks.map((r,i)=>{
    const b=data.subarray(r.off,r.off+r.c);
    const convert=r.codec&&files.some(e=>r.start<e.start+e.len&&r.start+r.raw>e.start);
    assert([0,3].includes(r.codec));
    const unpacked=r.codec?api.unpack(b,r.raw):b;
    logical.update(unpacked);
    if(convert){
      stats.blocks++;stats.expanded+=r.raw;
      header.writeUInt32BE(r.raw,84+i*10+4);
      header.writeUInt16BE(0,84+i*10+8);
    }
    size+=convert?r.raw:r.c;
    return convert?unpacked:b;
  });
  header.writeBigUInt64BE(BigInt(size),p);stats.extra+=size-d.size;
  const fd=fs.openSync(dst+f,'w');
  try{for(const b of [header,...blocks])assert.equal(fs.writeSync(fd,b),b.length)}finally{fs.closeSync(fd)}
  const out=fs.readFileSync(dst+f),next=require('./unityfs.cjs')(dst).directory(f);
  assert.deepEqual(next.files,d.files);assert.equal(out.length,size);
  const check=crypto.createHash('sha256');
  for(const r of next.blocks){
    const b=out.subarray(r.off,r.off+r.c);
    if(files.some(e=>r.start<e.start+e.len&&r.start+r.raw>e.start))assert.equal(r.codec,0);
    check.update(r.codec?api.unpack(b,r.raw):b);
  }
  assert.equal(check.digest('hex'),logical.digest('hex'));
  const hash=sha(out);
  fs.writeFileSync(dst+f+'.ok',hash);
  rows.push([f,parent,size,hash].join(' '));
  console.log(f,size,hash);
}
assert.equal(rows.length,4);assert.equal(stats.scenes,38);assert.equal(stats.blocks,1075);
const manifest=rows.join('\n')+'\n';
fs.writeFileSync(dst+'manifest.txt',manifest);
fs.writeFileSync('crates/win32_hle/src/world8.txt',manifest);
console.log(stats);
