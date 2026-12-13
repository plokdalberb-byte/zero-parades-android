'use strict';
const fs=require('fs'),assert=require('node:assert/strict'),crypto=require('crypto');
const root=process.argv[2]||'out/turbo';
const rows=fs.readFileSync(root+'/turbo.txt','utf8').trim().split('\n');
assert.equal(rows.length,11);
let checked=0;
for(const row of rows){
  const [group,file,,,bytes,digest]=row.split(' ');
  const folder=root+'/'+group+'/', full=folder+file;
  assert.equal(fs.statSync(full).size,Number(bytes));
  assert.equal(crypto.createHash('sha256').update(fs.readFileSync(full)).digest('hex'),digest);
  const api=require('./unityfs.cjs')(folder), info=api.directory(file);
  for(const entry of info.files.filter(f=>f.type===4)){
    let {b,U,obs,types}=api.serialized(info,entry,true);
    assert.equal(Number(b.readBigUInt64BE(24)),entry.len);
    for(const o of obs){
      const p=o.off;
      if(types[o.t].ty===114&&o.id===96489n&&group!=='base')
        assert.equal(b[p+12],Number(group==='characters'));
      if(types[o.t].ty===20&&o.id===20418n&&group==='characters')assert.equal(U(p+140),0x201000);
      if(types[o.t].ty!==28||!/^(sd\d+$|si\d+$|Water_SunDirRefl\d+$|T_AdditiveLight_|AdditiveLight_)/.test(api.str(b,p)))continue;
      const q=p+((U(p)+7)&~3);
      if(U(q+20)!==4||U(q+24)!==8)continue;
      let total=0;
      for(let m=0;m<8;m++)total+=4*Math.max(1,U(q+4)>>m)*Math.max(1,U(q+8)>>m);
      assert.equal(U(q+12),total);
      const start=b.indexOf('archive:/',q);
      assert(start<p+o.len&&start>q);
      assert.equal(U(start-8),total);
      const name=b.toString('utf8',start,start+U(start-4)).split('/').pop();
      assert(Number(b.readBigUInt64LE(start-16))+total<=info.files.find(f=>f.name===name).len);
      checked++;
    }
  }
}
assert.equal(checked,838);
console.log('Verified',checked,'textures in',rows.length,'bundles');