'use strict';
const fs=require('fs'),assert=require('node:assert/strict'),api=require('./unityfs.cjs');
const gameRoot=process.argv[2]||process.env.ZP_GAME_DIR;
if(!gameRoot) throw new Error('Usage: node tools/verify7.cjs <path-to-ZeroParades> (or set ZP_GAME_DIR)');
const src=gameRoot+'/ZeroParades_Data/StreamingAssets/aa/StandaloneWindows64/';
const dest='out/world-v7/',base='out/turbo/base/';
const sha=b=>require('crypto').createHash('sha256').update(b).digest('hex');
const rows=fs.readFileSync(dest+'manifest.txt','utf8').trim().split('\n');
const {report,stats}=require('../out/clips-v7.json');
const a=api(dest);let count=0;
assert.equal(rows.length,14);
for(const line of rows){
 const [name,n,h,size,digest,bh]=line.split(' '),dir=fs.existsSync(base+name)?base:src;
 assert.equal(fs.statSync(src+name).size,+n);assert.equal(sha(fs.readFileSync(src+name)),h);
 assert.equal(sha(fs.readFileSync(dir+name)),bh);
 assert.equal(sha(fs.readFileSync(dest+name)),digest);
 const b=api(dir),d=a.directory(name),old=b.directory(name);
 assert.equal(d.size,+size);assert.equal(d.files.length,old.files.length);
 for(const e of d.files){
   const orig=old.files.find(f=>f.name===e.name);assert.equal(e.type,orig.type);
   if(e.type!==4){assert(a.readEntry(d,e,e.len).equals(b.readEntry(old,orig,orig.len)));continue}
   const x=a.serialized(d,e,true),y=b.serialized(old,orig,true);
   assert.equal(x.obs.length,y.obs.length);assert.equal(Number(x.b.readBigUInt64BE(24)),e.len);
   const map=new Map(y.obs.map(o=>[o.id,o]));let end=0;
   for(const o of x.obs.sort((a,b)=>a.off-b.off)){
     assert(o.off>=end);end=o.off+o.len;
     const v=x.b.subarray(o.off,end),p=map.get(o.id);assert.equal(o.t,p.t);
     const prev=y.b.subarray(p.off,p.off+p.len);
     if(v.equals(prev))continue;
     assert.equal(x.types[o.t].ty,74);
     const row=report.find(r=>r[0]===name&&r[1]===e.name&&r[2]===String(o.id));assert(row&&sha(v)===row[6]);
     const m=a.anim(v),z=b.anim(prev),U=k=>v.readUInt32LE(m.end+k);
     assert.equal(m.hz,z.hz);assert.equal(m.bytes,16);assert.equal(U(0),0);
     assert.equal(U(4)*U(8),U(20));assert(v.subarray(m.end+24+4*U(20)).equals(prev.subarray(z.end+24)));
     count++;
   }
 }
}
assert.equal(count,stats.converted);console.log('Verified',count,'animations and all preserved resources in',rows.length,'bundles');
