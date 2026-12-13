'use strict';
// Only cosmetic, rigidbody-rooted pedestrian prefabs across all audited world-v8 districts.
// Do not select animation targets, barks, dialogue, colliders or gameplay-driven children.
const fs=require('fs'),assert=require('node:assert/strict');
const api=require('./unityfs.cjs')('out/world-v8/');
const rows=[],deny=new Set(),seen=new Set();
for(const bundle of api.list){
 const info=api.directory(bundle);
 for(const e of info.files.filter(f=>f.type===4 && f.name.length===36)){
  const {obs,types,b,U}=api.serialized(info,e,true);
  const byId=new Map(obs.map(o=>[o.id,o]));
  const ref=p=>U(p)===0?byId.get(b.readBigInt64LE(p+4)):undefined;
  const owner=t=>ref(t.off);
  const name=g=>api.str(b,g.off+8+12*U(g.off));
  const tr=g=>ref(g.off+4);
  const children=t=>Array.from({length:U(t.off+52)},(_,i)=>ref(t.off+56+12*i));
  const components=g=>Array.from({length:U(g.off)},(_,i)=>{
    const o=ref(g.off+4+i*12); if(!o)return '?';
    const ty=types[o.t].ty;return ty===114?String(b.readBigInt64LE(o.off+20)):String(ty);
  });
  function visual(t){
    return components(owner(t)).every(c=>['4','205','95','137','33','23'].includes(c))&&children(t).every(visual);
  }
  function visit(t,path){
    const g=owner(t),a=components(g),kids=children(t);
    if(a.includes('7799544550028459150')){
      seen.add(bundle+':'+e.name+':'+g.id);
      const sig=a.join(',');
      const allow=sig==='4,54,208,7799544550028459150,-4873777096720020056,5080740294440135549'
        || sig==='4,54,208,7799544550028459150,-4873777096720020056';
      for(const [i,v] of kids.entries()){
        if(!name(owner(v)).startsWith('SKM_'))continue;
        const entry=[...path,[name(g),kids.length,i],[name(owner(v)),children(v).length,0]];
        if(allow && visual(v) && components(owner(v)).includes('95'))rows.push(entry);
        else deny.add(JSON.stringify(entry));
      }
      return
    }
    if(path.length<5)kids.forEach((v,i)=>visit(v,[...path,[name(g),kids.length,i]]));
  }
  for(const o of obs){
    if(types[o.t].ty!==114||o.len<40||b.readBigInt64LE(o.off+20)!==-5162569331635056715n)continue;
    for(let j=0;j<U(o.off+32);j++){
      const g=ref(o.off+36+12*j);if(g)visit(tr(g),[]);
    }
  }
 }
}
const safe=rows.filter(r=>!deny.has(JSON.stringify(r)));
assert.equal(seen.size,327);
assert.equal(safe.length,303);
const unique=[...new Set(safe.map(r=>'&['+r.map(([s,n,i])=>'('+JSON.stringify(s)+','+n+','+i+')').join(',')+'],'))];
console.log('scanned',seen.size,'approved',safe.length,'unique',unique.length,'excluded',seen.size-safe.length);
fs.writeFileSync('crates/zpruntime/src/crowd_paths.in','&[\n'+unique.join('\n')+'\n]\n');
