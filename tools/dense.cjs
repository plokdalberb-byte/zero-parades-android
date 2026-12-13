'use strict';
const assert=require('node:assert/strict');
module.exports=(anim, stats)=>function dense(v) {
  const d = anim(v);
  if (!d || d.end + 28 > v.length || !d.bytes) return;
  const {end, at, hz, base} = d, U = i => v.readUInt32LE(i),
                      F = i => v.readFloatLE(i);
  const width = U(end), frames = U(end + 4), size = frames * width * 4;
  if (width < 1 || width > 1024 || frames < 2 || size + 16 >= d.bytes ||
      U(end + 8) || F(end + 12) !== hz || F(end + 16) !== 0 ||
      U(end + 20) !== 0 || ![30, 60].includes(hz))
    return;
  const times = end + 28 + 4 * U(end + 24);
  if (F(times) !== 0 || Math.abs(F(times + 4) * hz - (frames - 2)) > 0.005)
    return;
  let arrays = times + 24;
  for (const stride of [4, 8, 4]) arrays += 4 + stride * U(arrays);
  if (arrays + 12 - base + 388 !== d.muscleSize) return;
  const out = Buffer.alloc(size), keys = new Int32Array(width),
        keyTime = new Float64Array(width);
  let p = at, err = 0;
  function load(time) {
    while (p < end && F(p) <= time + 1e-6) {
      let t = F(p), count = U(p + 4);
      p += 8;
      if (!Number.isFinite(t) || count > width || p + count * 20 > end)
        throw Error('invalid keys');
      for (let k = 0; k < count; k++, p += 20) {
        let id = U(p);
        if (id >= width) throw Error('bad track');
        keys[id] = p + 4;
        keyTime[id] = t;
      }
    }
  }
  function evaluate(j, t) {
    let k = keys[j];
    if (!k) return NaN;
    let dt = keyTime[j] < -1e20 ? 0 : Math.max(0, t - keyTime[j]);
    return ((F(k) * dt + F(k + 4)) * dt + F(k + 8)) * dt + F(k + 12);
  }
  for (let frame = 0; frame < frames; frame++) {
    let t = Math.fround(frame / hz);
    load(t);
    for (let j = 0; j < width; j++) {
      let value = evaluate(j, t);
      if (!Number.isFinite(value)) return;
      out.writeFloatLE(value, 4 * (frame * width + j));
    }
  }
  // Validate between keyframes as well as at sample times.
  p = at;
  keys.fill(0);
  for (let frame = 0; frame < frames - 1; frame++) {
    for (let q = 0; q < 4; q++) {
      let t = (frame + q / 4) / hz;
      load(t);
      for (let j = 0; j < width; j++) {
        const i = 4 * (frame * width + j);
        let a = out.readFloatLE(i), b = out.readFloatLE(i + 4 * width);
        err = Math.max(err, Math.abs(a + (b - a) * q / 4 - evaluate(j, t)));
        if (!(err <= 0.002)) return;
      }
    }
  }
  // Keep both sentinel frames with zero streamed channels. The original
  // constant curves follow the dense curves in unchanged channel order.
  const sentinel = Buffer.alloc(16);
  sentinel.writeFloatLE(-3.4028234663852886e+38);
  sentinel.writeFloatLE(Infinity, 8);
  const buf = Buffer.concat([
    v.subarray(0, at), sentinel, v.subarray(end, end + 24), out,
    v.subarray(end + 24)
  ]);
  buf.writeUInt32LE(4, at - 4);
  buf.writeUInt32LE(0, at + 16);
  buf.writeUInt32LE(width, at + 24);
  buf.writeUInt32LE(frames * width, at + 36);
  buf.writeUInt32LE(d.muscleSize + buf.length - v.length, base - 4);
  assert(buf.subarray(at + 40 + size).equals(v.subarray(end + 24)));
  stats.peakError = Math.max(stats.peakError, err);
  return buf;
};
