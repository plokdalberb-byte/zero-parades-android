// Node 22+. Build reversible UnityFS overlays from the user's Windows game.
'use strict';
const path = require('node:path'), crypto = require('node:crypto'),
      assert = require('node:assert/strict');
const turboMode=process.argv.includes('--turbo');
const root = process.argv[2] || process.env.ZP_GAME_DIR;
if (!root) throw new Error('Usage: node tools/world.cjs <path-to-ZeroParades> [outDir] (or set ZP_GAME_DIR)');
const dest = process.argv[3] || 'out/world';
const fs = require('fs'),
      folder = path.join(
          root, 'ZeroParades_Data/StreamingAssets/aa/StandaloneWindows64/');
const {list, directory, readEntry, unpack, serialized, str, anim} =
    require('./unityfs.cjs')(folder);
const catalog = fs.readFileSync(folder + '../catalog.bin');
const sha = b => crypto.createHash('sha256').update(b).digest();
const u32 = n => {
  let b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b
};
const be64 = n => {
  let b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n));
  return b
};
const align = (n, d = 8) => Math.ceil(n / d) * d;
const groups = {
  common: [],
  mobile: [],
  performance: []
};
let stats = {
  checked: 0,
  converted: 0,
  saved: 0,
  peakError: 0,
  crowd: 0,
  lights: 0,
  rays: 0,
  plants: 0,
  debris: 0,
  shadows: 0
};
fs.mkdirSync(dest, {recursive: true});

// Convert complete continuous cubic tracks only. Unity stores each segment as
// t, channel, a,b,c,d, evaluated at (sampleTime - t). Preserve bindings and
// events.
const dense=require('./dense.cjs')(anim, stats);
function compact(file, info) {
  const {obs, types, b} = serialized(info, file, true);
  let base = Number(b.readBigUInt64BE(32)), off = base,
      parts = [Buffer.from(b.subarray(0, base))];
  for (let o of obs.sort((a, b) => a.off - b.off)) {
    let v = b.subarray(o.off, o.off + o.len);
    if (types[o.t].ty === 74 && /pedestrian|crowd/i.test(str(v, 0)) &&
        /idle|loop/i.test(str(v, 0))) {
      stats.checked++;
      let smaller = dense(v);
      if (smaller) {
        stats.converted++;
        stats.saved += v.length - smaller.length;
        v = smaller;
      }
    }
    parts[0].writeBigUInt64LE(BigInt(off - base), o.row + 8);
    parts[0].writeUInt32LE(v.length, o.row + 16);
    let step = align(v.length);
    parts.push(v, Buffer.alloc(step - v.length));
    off += step;
  }
  parts[0].writeBigUInt64BE(BigInt(off), 24);
  const result = Buffer.concat(parts);
  assert.equal(result.length, off);
  return result;
}

// Only pure visual leaf nodes. No colliders, controllers, UI, gameplay tags,
// children, disabled renderers, or objects from interaction layers.
function visuals(info) {
  let shared = [], extra = [];
  for (let file of info.files.filter(f => f.type === 4)) {
    const {types, obs, b, U} = serialized(info, file, true);
    const idmap = new Map(obs.map(o => [o.id, o]));
    const ref = i =>
        U(i) === 0 ? idmap.get(b.readBigInt64LE(i + 4)) : undefined;
    const kind = o => o ? types[o.t].ty : -1;
    function write(o, field, value, mode = shared) {
      let at = o.off + field;
      if (field >= o.len || value < 0 || value > 255) throw Error('field');
      if (b[at] != value) mode.push([file.start + at, value]);
    }
    for (let o of obs) {
      const p = o.off;
      if (kind(o) === 114 && o.len >= 36 && U(p + 28) === 0) {
        const script = b.readBigInt64LE(p + 20);
        if (script === 651523249649832600n && o.len >= 44) {
          const a = ref(p + 32);
          if (kind(a) === 95 && a.len === 56 && !U(a.off + 40) &&
              !b[a.off + 48]) {
            write(a, 40, 1);
            stats.crowd++;
          }
        }
        if (script === 5895854067361230814n ||
            script === -4018850777798947053n) {
          let i = script < 0 ? 36 : 32;
          if (i + 4 <= o.len && U(p + i) >= 4 && U(p + i) <= 64) {
            write(o, i, Math.ceil(U(p + i) / 2));
            stats.lights++;
          }
        }
        if (script === 7927319822079500353n && U(p + 32) === 4) {
          write(o, 32, 8);
          stats.rays++;
        }
      }
      if (kind(o) === 20 && o.len === 184 && U(p + 140) === 0x2a2792d7) {
        let go = ref(p);
        if (kind(go) === 1 && str(b, go.off + 8 + 12 * U(go.off)) === 'MCamera')
          write(o, 143, 0xae, extra);
      }
      if (kind(o) !== 23 || b[p + 12] !== 1 || b[p + 13] > 1) continue;
      let go = ref(p);
      if (kind(go) !== 1 || U(go.off) !== 3 || U(go.off + 40) !== 0) continue;
      let comps = [4, 16, 28].map(i => ref(go.off + i));
      if (comps.map(kind).sort((a, b) => a - b).join(',') !== '4,23,33' ||
          !comps.includes(o))
        continue;
      let tr = comps.find(t => kind(t) === 4);
      if (U(tr.off + 52) !== 0) continue;
      let name = str(b, go.off + 44),
          tag = go.off + 48 + align(U(go.off + 44), 4);
      if (tag + 3 > go.off + go.len || b.readUInt16LE(tag) !== 0 || !b[tag + 2])
        continue;
      let plant =
          /^SM_(ShrubGreen|ShrubDry|ShrubFlowers|Flower|HousePlant|BushCedar)([_ 0-9]|$)/i
              .test(name);
      let litter =
          /^((SM_)?SmallLeafPile|Bobbler_(Paper|Paperbox|Can|Bottle))([_ 0-9]|$)/i
              .test(name);
      if (!plant && !litter) continue;
      if (b[p + 13]) {
        write(o, 13, 0);
        stats.shadows++;
      }
      write(go, 40, plant ? 26 : 31, extra);
      if (plant)
        stats.plants++;
      else
        stats.debris++;
    }
  }
  return {
    shared, extra
  }
}
// UnityFS block table with uncompressed metadata. Reuse unchanged LZ4
// blocks verbatim. APK deflate compresses replacement blocks on disk.
function emit(info, group, edits, replace) {
  const {file} = info, old = fs.readFileSync(folder + file), sig = sha(old);
  const cat = catalog.indexOf(file);
  const sizeField = cat + 223;
  assert(
      cat >= 0 && catalog.readUInt32LE(sizeField) === old.length &&
          catalog.readUInt32LE(sizeField - 4) === 0,
      'expected local no-CRC entry ' + file);
  let blocks = [], files = info.files.map(r => ({...r}));
  if (replace) {
    assert(
        info.files.length === 2 && info.files[1].type === 0 &&
        info.files[0].type === 4);
    let total = 0;
    for (let f of files) {
      let body = f.type === 4 ? compact(f, info) : readEntry(info, f, f.len);
      f.start = total;
      f.len = body.length;
      total += body.length;
      for (let i = 0; i < body.length; i += 131072) {
        let data = body.subarray(i, i + 131072);
        blocks.push({data, raw: data.length, codec: 0});
      }
    }
  } else {
    edits.sort((a, b) => a[0] - b[0]);
    let j = 0;
    for (let r of info.blocks) {
      let data = old.subarray(r.off, r.off + r.c);
      if (j < edits.length && edits[j][0] < r.start + r.raw) {
        data = r.codec ? unpack(data, r.raw) : Buffer.from(data);
        while (j < edits.length && edits[j][0] < r.start + r.raw) {
          let [pos, v] = edits[j++];
          assert(pos >= r.start);
          if(Buffer.isBuffer(v))assert.equal(v.copy(data,pos-r.start),v.length);
          else data[pos - r.start] = v;
        }
        blocks.push({data, raw: r.raw, codec: 0});
      } else
        blocks.push({data, raw: r.raw, codec: r.codec, copy: r.off});
    }
    assert.equal(j, edits.length);
  }
  let fields = [Buffer.alloc(16), u32(blocks.length)];
  for (let r of blocks) {
    let codec = Buffer.alloc(2);
    codec.writeUInt16BE(r.codec);
    fields.push(u32(r.raw), u32(r.data.length), codec)
  }
  fields.push(u32(files.length));
  for (let f of files)
    fields.push(
        be64(f.start), be64(f.len), u32(f.type), Buffer.from(f.name + '\0'));
  let meta = Buffer.concat(fields),
      head = Buffer.alloc(64 + align(meta.length, 16));
  old.copy(head, 0, 0, 64);
  meta.copy(head, 64);
  let p = old.indexOf(0, old.indexOf(0, 12) + 1) + 1;
  const bytes = head.length + blocks.reduce((s, r) => s + r.data.length, 0);
  head.writeBigUInt64BE(BigInt(bytes), p);
  head.writeUInt32BE(meta.length, p + 8);
  head.writeUInt32BE(meta.length, p + 12);
  head.writeUInt32BE(0x240, p + 16);
  if(turboMode){
  let hash=crypto.createHash('sha256'),fd=fs.openSync(path.join(dest,group,file),'w');
  for(const {data} of [{data:head},...blocks]){
    hash.update(data);
    assert.equal(fs.writeSync(fd,data),data.length);
  }
  fs.closeSync(fd);
  const digest=hash.digest('hex');
  fs.writeFileSync(path.join(dest,group,file+'.ok'),digest);
  rows.push([group,file,old.length,sig.toString('hex'),bytes,digest].join(' '));
  console.log(group,file,bytes);
  return;
  }
  const name = group + '-' + file + '.delta';
  let hash = crypto.createHash('sha256'),
      fd = fs.openSync(path.join(dest, name), 'w');
  function write(buf) {
    assert.equal(fs.writeSync(fd, buf), buf.length)
  }
  write(Buffer.from('ZPDELTA1'));
  write(sig);
  write(u32(old.length));
  write(u32(bytes));
  for (let r of [{data: head}, ...blocks]) {
    hash.update(r.data);
    write(u32(r.copy || 0));
    write(u32(r.data.length));
    if (!r.copy) write(r.data);
  }
  let digest = hash.digest();
  write(digest);
  fs.closeSync(fd);
  groups[group].push([file, name, bytes, digest.toString('hex')].join(' '));
  console.log(name, bytes, 'delta', fs.statSync(path.join(dest, name)).size);
}
const rows=[];
if(turboMode){
const turbo=require('./turbo.cjs');

for(const group of ['base','contact','characters'])fs.mkdirSync(path.join(dest,group),{recursive:true});
for(const name of list.filter(x=>/^(3fffd|47ab2|5bcde|71628|eca7d|7c1b6|91056|15d81|9ce15|87139)/.test(x))){
  let info=directory(name);
  if(name.startsWith('3fffd')){emit(info,'base',[],true);continue;}
  let {shared,extra}=visuals(info);
  const {edits,contact,characters}=turbo.patches(info,folder,require('./unityfs.cjs')(folder));
  let common=shared.concat(extra,edits);
  if(name.startsWith('7c1b6')){
    assert(contact.length===1&&characters.length===1);
    emit(info,'contact',common.concat(contact));
    emit(info,'characters',common.concat(characters));
  }else emit(info,'base',common);
}
console.log(turbo.stats);
assert(rows.length===11 && turbo.stats.textures===838 && turbo.stats.rays===1 && turbo.stats.particles>0);
fs.writeFileSync(path.join(dest,'turbo.txt'),rows.join('\n')+'\n');
fs.writeFileSync(path.join(dest,'report.json'),JSON.stringify(turbo.stats,null,2));

return;
}
for (const name of list.filter(
         x => /^(3fffd|47ab2|5bcde|71628|eca7d|7c1b6|91056|15d81|9ce15|87139)/
                  .test(x))) {
  let info = directory(name);
  if (/^(3fffd)/.test(name))
    emit(info, 'common', [], true);
  else {
    let {shared, extra} = visuals(info);
    if (extra.length) {
      if (shared.length) emit(info, 'mobile', shared);
      emit(info, 'performance', shared.concat(extra));
    } else if (shared.length)
      emit(info, 'common', shared);
  }
}
console.log(stats);
assert(
    stats.converted > 0 && stats.crowd > 0 && stats.lights > 0 &&
    stats.rays > 0 && stats.plants && stats.debris);
assert(groups.performance.some(s => s.startsWith('7c1b6')));
fs.writeFileSync(
    path.join(dest, 'manifest.txt'),
    Object.values(groups).flat().join('\n') + '\n');
fs.writeFileSync(
    path.join(dest, 'report.json'), JSON.stringify(stats, null, 2));
