'use strict';
const fs = require('node:fs');
module.exports = function(folder) {
  const list = fs.readdirSync(folder, {
                   recursive: true
                 }).filter(x => x.endsWith('.bundle'));
  function readPart(fd, o, n) {
    let b = Buffer.alloc(n);
    if (fs.readSync(fd, b, 0, n, o) != n) throw Error('short');
    return b
  }
  function header(name) {
    let fd = fs.openSync(folder + name, 'r'), b = readPart(fd, 0, 100), p = 8,
        ver = b.readUInt32BE(p);
    p += 4;
    for (let i = 0; i < 2; i++) p = b.indexOf(0, p) + 1;
    let size = Number(b.readBigUInt64BE(p)), n = b.readUInt32BE(p + 8),
        raw = b.readUInt32BE(p + 12), flags = b.readUInt32BE(p + 16);
    p += 20;
    if (ver >= 7) p = (p + 15) & ~15;
    let bix = (flags & 128) ? size - n : p;
    let index = readPart(fd, bix, n);
    fs.closeSync(fd);
    return {
      p, ver, size, n, raw, flags, index
    }
  }
  function unpack(b, n) {
    let out = Buffer.alloc(n), i = 0, k = 0;
    function add(x) {
      if (x === 15) {
        let c;
        do {
          c = b[i++];
          x += c
        } while (c === 255)
      }
      return x
    }
    while (i < b.length) {
      let token = b[i++], len = add(token >> 4);
      b.copy(out, k, i, i + len);
      k += len;
      i += len;
      if (i === b.length) break;
      let o = b.readUInt16LE(i);
      i += 2;
      let cnt = add(token & 15) + 4;
      if (o > k || o == 0 || k + cnt > n) throw Error('bad');
      for (let j = 0; j < cnt; j++, k++) out[k] = out[k - o]
    }
    if (k !== n) throw Error('wrong');
    return out
  }
  function directory(file) {
    let {p, ver, size, n, raw, flags, index} = header(file);
    let b = (flags & 63) ? unpack(index, raw) : index, blocks = [], files = [],
        off = (p + n + 15) & ~15, a = 20, start = 0;
    for (let i = 0; i < b.readUInt32BE(16); i++) {
      let raw = b.readUInt32BE(a), c = b.readUInt32BE(a + 4),
          codec = b.readUInt16BE(a + 8);
      blocks.push({raw, c, codec, off, start});
      a += 10;
      off += c;
      start += raw
    }
    let count = b.readUInt32BE(a);
    a += 4;
    for (let i = 0; i < count; i++) {
      let end = b.indexOf(0, a + 20);
      files.push({
        start: Number(b.readBigUInt64BE(a)),
        len: Number(b.readBigUInt64BE(a + 8)),
        type: b.readUInt32BE(a + 16),
        name: b.toString('utf8', a + 20, end)
      });
      a = end + 1
    }
    if (off != size || a != raw) throw Error('offset');
    return {
      size, blocks, files, file, start
    }
  }

  function readEntry(info, file, lim) {
    let {start, len} = file, fd = fs.openSync(folder + info.file, 'r'), pos = 0,
                out = Buffer.alloc(Math.min(len, lim));
    try {
      for (let block of info.blocks) {
        if (block.start + block.raw <= start) continue;
        if (block.start >= start + out.length) break;
        let raw = readPart(fd, block.off, block.c);
        if (block.codec === 3) raw = unpack(raw, block.raw);
        pos += raw.copy(out, pos, Math.max(0, start - block.start))
      }
    } finally {
      fs.closeSync(fd)
    }
    return out
  }

  function serialized(info, file, full = false) {
    let b = readEntry(info, file, full ? file.len : 64),
        base = Number(b.readBigUInt64BE(32));
    if (b.readUInt32BE(8) != 22 || base > file.len) throw Error('version');
    if (!full) b = readEntry(info, file, base);
    let p = b.indexOf(0, 48) + 5, tree = b[p++], U = i => b.readUInt32LE(i),
        n = U(p);
    p += 4;
    let types = [], obs = [];
    for (let i = 0; i < n; i++) {
      let ty = U(p);
      p += 7 + (ty === 114 ? 16 : 0) + 16;
      let name = '';
      if (tree) {
        let cnt = U(p), sz = U(p + 4);
        p += 8;
        let st = p + 32 * cnt;
        if (sz > 0 && U(p + 4) < sz)
          name = b.toString('utf8', st + U(p + 4), b.indexOf(0, st + U(p + 4)))
                     .slice(0, 45);
        p = st + sz;
        p += 4 + 4 * U(p)
      }
      types.push({ty, name})
    }
    let count = U(p);
    p = (p + 7) & ~3;
    if (count > 1e6 || p + count * 24 > base) throw Error('objects' + count);
    for (let i = 0; i < count; i++) {
      let obj = {
        row: p,
        id: b.readBigInt64LE(p),
        off: base + Number(b.readBigUInt64LE(p + 8)),
        len: U(p + 16),
        t: U(p + 20)
      };
      if (obj.off + obj.len > file.len || obj.t >= n) throw Error('OOB');
      obs.push(obj);
      p += 24
    }
    return {
      types, obs, b, U
    }
  }

  function str(b, k) {
    if (k < 0 || b.length < k + 4) return '';
    let n = b.readUInt32LE(k);
    return n < 245 ? b.toString('utf8', k + 4, k + 4 + n).slice(0, 66) : ''
  }

  function anim(b) {
    let U = i => b.readUInt32LE(i), F = i => b.readFloatLE(i),
        p = (U(0) + 7) & ~3;
    p += 4;
    if (!b.subarray(p, p + 7 * 4).every(v => v == 0)) return;
    p += 28;
    let hz = F(p), muscleSize = U(p + 32);
    p += 36;
    let base = p;
    p += 68;
    function arr(l) {
      if (p + 4 > b.length) throw Error('short');
      p += 4 + U(p) * l
    }
    arr(64);
    p += 40;
    arr(4);
    p += 16 + 40;
    arr(4);
    p += 16;
    arr(4);
    arr(12);
    p += 172;
    if (p + 4 > b.length) return;
    let n = U(p);
    return {
      hz, base, muscleSize, at: p + 4, bytes: n * 4, end: p + 4 + n * 4
    }
  }


  return {list, directory, readEntry, unpack, serialized, str, anim};
};
