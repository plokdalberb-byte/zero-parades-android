'use strict';
// Build a separate, optional animation layer over the verified Turbo files.
const fs=require('node:fs'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const gameRoot=process.argv[2]||process.env.ZP_GAME_DIR;
if(!gameRoot) throw new Error('Usage: node tools/world7.cjs <path-to-ZeroParades> (or set ZP_GAME_DIR)');
const src=gameRoot+'/ZeroParades_Data/StreamingAssets/aa/StandaloneWindows64/';
const dest='out/world-v7/',base='out/turbo/base/',api=require('./unityfs.cjs');
const names=api(src).list.filter(n=>/^(37338|47ab2|4b011|5bb83|5bcde|60736|71628|723dd|86c6d|9dac3|c4986|c9c62|dd938|eca7d)/.test(n));
assert.equal(names.length,14);
const stats={peakError:0,saved:0,converted:0,protected:0}, manifest=[], report=[];
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const be=(v,n=4)=>{let b=Buffer.alloc(n);b.writeUIntBE(v,Math.max(0,n-6),Math.min(6,n));return b};
fs.mkdirSync(dest,{recursive:true});
const catalog=fs.readFileSync(src+'../catalog.bin');
function safe(clip,u) {
  const d=u.anim(clip);if(!d||d.end+28>clip.length||!d.bytes)return;
  const statsLocal={peakError:0};
  let out;
  try {out=require('./dense.cjs')(u.anim,statsLocal)(clip)} catch{return}
  if(!out)return;
  const a=u.anim(out),name=u.str(clip,0);
  // Preserve root transforms, binding order, constants, time range and events.
  if(!a||a.hz!==d.hz||a.bytes!==16||a.at!==d.at||
     !out.subarray(0,d.base-4).equals(clip.subarray(0,d.base-4))||
     !out.subarray(d.base,d.at-4).equals(clip.subarray(d.base,d.at-4))||
     !out.subarray(a.end+4,a.end+8).equals(clip.subarray(d.end+4,d.end+8))||
     !out.subarray(a.end+12,a.end+20).equals(clip.subarray(d.end+12,d.end+20))||
     !out.subarray(a.end+24+out.readUInt32LE(a.end+20)*4).equals(clip.subarray(d.end+24)))return;
  const sensitive=/hershel|player|story|sync|cutscene|cinematic/i.test(name);
  if(sensitive && statsLocal.peakError>0.001)return;
  stats.peakError=Math.max(stats.peakError,statsLocal.peakError);
  stats.converted++;stats.saved+=clip.length-out.length;if(sensitive)stats.protected++;
  return out;
}
for(const name of names){
  const dir=fs.existsSync(base+name)?base:src,u=api(dir),info=u.directory(name);
  const old=fs.readFileSync(dir+name),original=dir===src?old:fs.readFileSync(src+name);
  if(dir===base)assert.equal(sha(old),fs.readFileSync(base+name+'.ok','utf8').trim());
  const cat=catalog.indexOf(name)+223;assert(cat>=223&&catalog.readUInt32LE(cat-4)===0&&catalog.readUInt32LE(cat)===original.length);
  const edits=[], files=[],blocks=[];let total=0;
  for(const entry of info.files){
    if(entry.type!==4)continue;
    let {types,obs}=u.serialized(info,entry);
    if(!obs.some(o=>types[o.t].ty===74))continue;
    const {b}=u.serialized(info,entry,true);
    let at=Number(b.readBigUInt64BE(32)),parts=[Buffer.from(b.subarray(0,at))],changed=false;
    for(const o of obs.sort((a,b)=>a.off-b.off)){
      let data=b.subarray(o.off,o.off+o.len);
      if(types[o.t].ty===74){
        const smaller=safe(data,u);
        if(smaller){
          report.push([name,entry.name,String(o.id),u.str(data,0),data.length,smaller.length,sha(smaller)]);
          changed=true;data=smaller;
        }
      }
      parts[0].writeBigUInt64LE(BigInt(at-parts[0].length),o.row+8);parts[0].writeUInt32LE(data.length,o.row+16);
      const pad=(-data.length)&7;parts.push(data,Buffer.alloc(pad));at+=data.length+pad;
    }
    if(changed){
      parts[0].writeBigUInt64BE(BigInt(at),24);
      edits.push({entry,body:Buffer.concat(parts)});
    }
  }
  if(!edits.length)continue;
  function raw(data){
    for(let i=0;i<data.length;i+=131072){
      const b=data.subarray(i,i+131072);blocks.push({data:b,raw:b.length,codec:0});
    }total+=data.length;
  }
  function keep(lo,hi){
    for(const r of info.blocks){
      if(r.start+r.raw<=lo||r.start>=hi)continue;
      let data=old.subarray(r.off,r.off+r.c);
      if(r.start>=lo&&r.start+r.raw<=hi){blocks.push({...r,data});total+=r.raw}
      else {if(r.codec)data=u.unpack(data,r.raw);raw(data.subarray(Math.max(lo-r.start,0),hi-r.start))}
    }
  }
  let last=0;
  for(const e of [...info.files].sort((a,b)=>a.start-b.start)){
    assert(e.start>=last);keep(last,e.start);
    const edit=edits.find(x=>x.entry===e);
    files.push({...e,start:total,len:edit?edit.body.length:e.len});
    if(edit)raw(edit.body);else keep(e.start,e.start+e.len);
    last=e.start+e.len;
  }
  const fields=[Buffer.alloc(16),be(blocks.length)];
  for(const b of blocks)fields.push(be(b.raw),be(b.data.length),be(b.codec,2));
  fields.push(be(files.length));
  for(const e of files)fields.push(be(e.start,8),be(e.len,8),be(e.type),Buffer.from(e.name+'\0'));
  const meta=Buffer.concat(fields),head=Buffer.alloc(64+((meta.length+15)&~15));
  old.copy(head,0,0,64);meta.copy(head,64);
  const p=old.indexOf(0,old.indexOf(0,12)+1)+1;assert(p+20<=64);
  const size=head.length+blocks.reduce((n,b)=>n+b.data.length,0);
  head.writeBigUInt64BE(BigInt(size),p);head.writeUInt32BE(meta.length,p+8);
  head.writeUInt32BE(meta.length,p+12);head.writeUInt32BE(0x240,p+16);
  const fd=fs.openSync(dest+name,'w'),hash=crypto.createHash('sha256');
  try{for(const {data} of [{data:head},...blocks]){assert.equal(fs.writeSync(fd,data),data.length);hash.update(data)}}finally{fs.closeSync(fd)}
  const digest=hash.digest('hex');fs.writeFileSync(dest+name+'.ok',digest);
  manifest.push([name,original.length,sha(original),size,digest,sha(old)].join(' '));
  console.log(name,stats.converted,size);
}
assert(stats.converted>0&&stats.converted<=256);
fs.writeFileSync(dest+'manifest.txt',manifest.join('\n')+'\n');
fs.writeFileSync('out/clips-v7.json',JSON.stringify({stats,report},null,2));
fs.copyFileSync(dest+'manifest.txt','crates/win32_hle/src/world7.txt');
console.log(stats);
