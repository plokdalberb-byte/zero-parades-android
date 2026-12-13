// Identify actual stored blocks containing converted clips for I/O timing.
const fs=require('fs'),api=require('./unityfs.cjs')('out/world-v7/');
const result=[], v8=process.argv.includes('--v8')?require('./unityfs.cjs')('out/world-v8/'):null;
for(const name of api.list.sort()){
 const reader=v8?.list.includes(name)?v8:api;
 const info=reader.directory(name),ranges=[];
 for(const file of info.files.filter(f=>f.type===4)){
   const {obs,types}=reader.serialized(info,file);
   for(const o of obs)if(types[o.t].ty===74)ranges.push([file.start+o.off,file.start+o.off+o.len]);
 }
 let last=null;
 for(const r of info.blocks){
   if(!ranges.some(([a,b])=>a<r.start+r.raw&&b>r.start))continue;
   if(last&&last[2]===r.off)last[2]+=r.c;
   else {last=[parseInt(name.slice(0,8),16),r.off,r.off+r.c];result.push(last)}
 }
}
fs.writeFileSync(v8?'crates/zpruntime/src/clip_ranges8.in':'crates/zpruntime/src/clip_ranges.in','&[\n'+result.map(r=>'('+r.join(',')+'),').join('\n')+'\n]\n');
console.log('Clip block ranges',result.length);
