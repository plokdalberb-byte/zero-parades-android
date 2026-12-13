'use strict';
const assert = require('node:assert/strict');
const fs = require('fs');
const stats = {textures:0, before:0, after:0, rays:0, lights:0, particles:0, flicker:0, checkedPixels:0};
const pow2=x=>x>0 && (x&(x-1))===0;

// Mirror decodeAt and the four taps of bcn_decompress.comp (Balanced).
// Keep UNORM bytes even for sRGB. Sampling applies the original color space.
function decode(src, offset, pixel, bc3, sum) {
  let a=255;
  if (bc3) {
    const bit=3*pixel, i=offset+2+(bit>>3);
    const code=(src.readUInt16LE(i)>>(bit&7))&7;
    const x=src[offset], y=src[offset+1];
    a=code<2?src[offset+code]:x>y?x+(y-x)*(code-1)/7:
        code<6?x+(y-x)*(code-1)/5:code===6?0:255;
    offset+=8;
  }
  const u=src.readUInt16LE(offset),v=src.readUInt16LE(offset+2);
  const c=(src[offset+4+(pixel>>2)]>>(2*(pixel&3)))&3;
  const punch=!bc3&&u<=v;
  if(punch&&c===3)return;
  const k=c<2?c:punch?0.5:(c-1)/3;
  sum[0]+=((u>>11)*(1-k)+(v>>11)*k)*255/31;
  sum[1]+=(((u>>5)&63)*(1-k)+((v>>5)&63)*k)*255/63;
  sum[2]+=((u&31)*(1-k)+(v&31)*k)*255/31;
  sum[3]+=a;
}

// Independent scalar reference, using the shader's 32-bit word layout.
function reference(b,p,idx,bc3) {
  let a=1;
  if(bc3){
    const bits=b.readBigUInt64LE(p),i=Number((bits>>BigInt(16+idx*3))&7n);
    const x=b[p]/255,y=b[p+1]/255,d=x>y?7:5;
    a=i===0?x:i===1?y:d===5&&i>=6?i-6:((d+1-i)*x+(i-1)*y)/d;
    p+=8;
  }
  const word=b.readUInt32LE(p),x=word&65535,y=word>>>16;
  const i=(b.readUInt32LE(p+4) >>> (idx*2))&3;
  if(!bc3&&x<=y&&i===3)return [0,0,0,0];
  const rgb=[[11,31],[5,63],[0,31]].map(([sh,m])=>{
    const f=((x>>sh)&m)/m,g=((y>>sh)&m)/m;
    return i===0?f:i===1?g:!bc3&&x<=y?(f+g)/2:i===2?(2*f+g)/3:(f+2*g)/3;
  });
  return [...rgb,a];
}

function shrink(src,w,h,mips,bc3){
  const shift=Math.log2(Math.max(w,h)/128), stride=bc3?16:8;
  const out=Buffer.alloc(128*128*6),sum=new Float64Array(4);
  let p=0,k=0;
  for(let m=0;m<mips;m++){
    const width=Math.max(1,w>>m),height=Math.max(1,h>>m);
    const blocks=Math.ceil(width/4),dw=Math.max(1,width>>shift),dh=Math.max(1,height>>shift);
    if(m<8)for(let y=0;y<dh;y++)for(let x=0;x<dw;x++){
      const test=(x===0&&y===0)||(x===dw-1&&y===dh-1)||(x===(dw>>1)&&y===(dh>>1));
      let ref=test?[0,0,0,0]:null;
      sum.fill(0);
      for(let tap=0;tap<4;tap++){
        const sx=Math.min(width-1,(x<<shift)+((tap&1)<<(shift-1)));
        const sy=Math.min(height-1,(y<<shift)+((tap>>1)<<(shift-1)));
        const off=p+((sy>>2)*blocks+(sx>>2))*stride, i=(sy&3)*4+(sx&3);
        decode(src,off,i,bc3,sum);
        if(test)reference(src,off,i,bc3).forEach((value,j)=>ref[j]+=value);
      }
      for(let j=0;j<4;j++){
        const value=Math.round(sum[j]/4);
        if(test)assert(Math.abs(value-Math.round(255*ref[j]/4))<=1);
        out[k++]=value;
      }
      if(test)stats.checkedPixels++;
    }
    p+=blocks*Math.ceil(height/4)*stride;
  }
  assert.equal(p,src.length);
  assert(k<src.length);
  return out.subarray(0,k);
}

// Read the variable-length ParticleSystem fields using its Unity type tree.
function emissionOffset(b, index) {
  const u=p=>b.readUInt32LE(p);
  let p=b.indexOf(0,48)+6;
  const num=u(p);p+=4;
  for(let i=0;i<num;i++){
    const ty=u(p);p+=23+(ty===114?16:0);
    const n=u(p),size=u(p+4);p+=8;
    const strings=p+32*n;
    if(i===index&&ty===198){
      let nodes=[],stack=[];
      for(let j=0;j<n;j++,p+=32){
        const off=u(p+8),level=b[p+2];
        const node={name:off<size?b.toString('utf8',strings+off,b.indexOf(0,strings+off)):'',
          array:b[p+3]&1, align:u(p+20)&16384, len:b.readInt32LE(p+12),children:[]};
        if(level)stack[level-1].children.push(node);
        stack[level]=node;nodes.push(node);
      }
      function skip(t,pos){
        if(t.array){
          const count=u(pos);assert(count<100000);pos+=4;
          for(let i=0;i<count;i++)pos=skip(t.children[1],pos);
        }else if(t.children.length)for(const child of t.children)pos=skip(child,pos);
        else{assert(t.len>=0);pos+=t.len;}
        return t.align?(pos+3)&~3:pos;
      }
      return pos=>{
        for(const child of nodes[0].children){
          if(child.name==='EmissionModule'){
            assert.equal(child.children[1].name,'rateOverTime');
            assert.equal(child.children[1].children[1].name,'scalar');
            return pos;
          }
          pos=skip(child,pos);
        }
        throw Error('missing emission');
      };
    }
    p=strings+size;p+=4+4*u(p);
  }
  throw Error('particle layout');
}

function patches(info,folder,api) {
  const {serialized,str,unpack}=api;
  const edits=[],contact=[],characters=[];
  let old=fs.readFileSync(folder+info.file);
  const bytes=(at,v,list=edits)=>list.push([at,v]);
  function word(at,x,list=edits) {let v=Buffer.alloc(4);v.writeUInt32LE(x);bytes(at,v,list)}
  for(const file of info.files.filter(f=>f.type===4)){
    const {obs,b,types,U}=serialized(info,file,true);
    const idmap=new Map(obs.map(o=>[o.id,o]));
    let emission;
    for(const o of obs){
      const p=o.off,at=file.start+p,ty=types[o.t].ty;
      if(ty===28 && /^(47ab2a|716289|5bcde2|eca7d9)/.test(info.file)){
        const name=str(b,p);
        if(!/^(sd\d+$|si\d+$|Water_SunDirRefl\d+$|T_AdditiveLight_|AdditiveLight_)/.test(name))continue;
        const q=p+((U(p)+7)&~3);
        const [,w,h,len,strip,fmt,mips,readable,x,y,z,images,dim]=Array.from({length:13},(_,i)=>U(q+4*i));
        if(![10,12].includes(fmt)||w<512||h<512||!pow2(w)||!pow2(h)||Math.max(w,h)>4096||
          images!==1||dim!==2||readable||x||y||z||strip||mips!==Math.log2(Math.max(w,h))+1)continue;
        const v=b.subarray(p,p+o.len),i=v.indexOf('archive:/');
        if(i<16||v.readUInt32LE(i-8)!==len)continue;
        const nameR=v.toString('utf8',i,i+v.readUInt32LE(i-4)).split('/').pop();
        const res=info.files.find(f=>f.name===nameR&&f.type===0);
        const off=Number(v.readBigUInt64LE(i-16));
        assert(res&&off+len<=res.len);
        const start=res.start+off,src=Buffer.alloc(len);
        let copied=0;
        for(const r of info.blocks){
          if(r.start+r.raw<=start)continue;
          if(r.start>=start+len)break;
          let data=old.subarray(r.off,r.off+r.c);
          if(r.codec)data=unpack(data,r.raw);
          copied+=data.copy(src,Math.max(0,r.start-start),Math.max(0,start-r.start));
        }
        assert.equal(copied,len);
        const data=shrink(src,w,h,mips,fmt===12),shift=Math.log2(Math.max(w,h)/128);
        for(const [index,value] of [[1,w>>shift],[2,h>>shift],[3,data.length],[5,4],[6,8]])
          word(file.start+q+4*index,value);
        word(at+i-8,data.length);
        // Patch just the covered prefix. Preserve offsets of all other resources.
        for(const r of info.blocks){
          if(r.start+r.raw<=start)continue;
          if(r.start>=start+data.length)break;
          bytes(Math.max(start,r.start),data.subarray(Math.max(0,r.start-start),r.start+r.raw-start));
        }
        stats.textures++;stats.before+=len;stats.after+=data.length;
        continue;
      }
      if(![114,198,20].includes(ty)||o.len<32||U(p)!==0)continue;
      const go=idmap.get(b.readBigInt64LE(p+4));
      if(!go||types[go.t].ty!==1)continue;
      const name=str(b,go.off+8+12*U(go.off));
      if(ty===198&&/^(PS_SmokeStack|Smoke_(Outer|Inner)$|DustMotes$|Dust$|Smoke$|IncenseSmoke$|Steam$)/i.test(name)
         && b[p+44]===1 && U(p+20)===0){
        emission??=emissionOffset(b,o.t);
        const a=emission(p);
        assert(a+16<=p+o.len&&b[a]<=1&&b.readUInt16LE(a+4)<4);
        if(!b[a])continue;
        for(const j of [8,12]){
          let v=Buffer.alloc(4),rate=b.readFloatLE(a+j);
          assert(Number.isFinite(rate)&&rate>=0&&rate<=100000);
          v.writeFloatLE(rate*0.35);
          bytes(file.start+a+j,v);
        }
        stats.particles++;
      }
      if(ty===20&&name==='Sun Light'&&o.len===184&&U(p+140)===0x20df35)
        word(at+140,0x201000,characters);
      if(ty!==114||U(p+28)!==0||!b[p+12])continue;
      const id=b.readBigInt64LE(p+20);
      if(name==='MCamera'&&id===7927319822079500353n){bytes(at+12,0);stats.rays++}
      if(id===-4018850777798947053n&&!/flashlight|projector|trigger|lightning/i.test(name)){bytes(at+12,0);stats.lights++}
      if(id===-5456034457666781683n&&o.len>=144&&b[p+o.len-24]===1&&!/trigger|flashlight|signal/i.test(name)){
        bytes(at+o.len-24,0);stats.flicker++;
      }
      if(id===3194734820643541028n&&name==='Sun Light')bytes(at+12,0,contact);
    }
  }
  return {edits,contact,characters};
}
module.exports={patches,stats};
