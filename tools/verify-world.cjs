const fs = require('fs'), path = require('path'),
      assert = require('node:assert/strict');
for (const group of ['performance', 'mobile', 'common']) {
  let target = path.resolve(process.argv[3], 'world-v5', group) + path.sep;
  const folder = target;
  const {list, directory, serialized, str, anim} =
      require('./unityfs.cjs')(folder);
  for (const name of list) {
    const bundle = directory(name);
    assert.equal(fs.statSync(folder + name).size, bundle.size);
    for (const entry of bundle.files.filter(f => f.type === 4)) {
      const full = name.startsWith('3fff');
      const {b, obs, types} = serialized(bundle, entry, full);
      assert.equal(Number(b.readBigUInt64BE(24)), entry.len);
      if (full) {
        let clips = 0, last = 0;
        for (let o of obs.sort((a, b) => a.off - b.off)) {
          assert(o.off >= last && (o.off % 8) === 0);
          last = o.off + o.len;
          if (types[o.t].ty !== 74) continue;
          let v = b.subarray(o.off, last);
          if (!/pedestrian|crowd/i.test(str(v, 0)) ||
              !/idle|loop/i.test(str(v, 0)))
            continue;
          let d = anim(v);
          if (!d || d.bytes !== 16) continue;
          let end = d.end;
          assert.equal(v.readUInt32LE(end), 0);
          assert.equal(
              v.readUInt32LE(end + 4) * v.readUInt32LE(end + 8),
              v.readUInt32LE(end + 20));
          clips++;
        }
        assert.equal(clips, 45);
      }
    }
  }
  console.log('Validated', target, list.length);
}
