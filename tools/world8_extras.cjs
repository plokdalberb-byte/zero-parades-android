'use strict';
// Build optional uncompressed UnityFS overlay for hot synchronous-load bundles
// (currently FELD bark chunks bundle g5ibkj7vdwf2g67g_assets_all_*.bundle).
// Preserves 100% of logical bytes, verified by SHA-256 before writing manifest.
const fs = require('node:fs'), crypto = require('node:crypto'), assert = require('node:assert/strict');
const root = process.argv[2] || process.env.ZP_GAME_DIR;
if (!root) throw new Error('Usage: node tools/world8_extras.cjs <path-to-ZeroParades> (or set ZP_GAME_DIR)');
const src = root + '/ZeroParades_Data/StreamingAssets/aa/StandaloneWindows64/';
const dst = 'out/world-v8/';
const api = require('./unityfs.cjs')(src);
const sha = b => crypto.createHash('sha256').update(b).digest('hex');
const be = (v, n = 4) => {
  const b = Buffer.alloc(n);
  b.writeUIntBE(v, Math.max(0, n - 6), Math.min(6, n));
  return b;
};

const TARGETS = [
  'g5ibkj7vdwf2g67g_assets_all_9eb206f8e0ca7a9202649e6666b53149.bundle',
];

fs.mkdirSync(dst, { recursive: true });
const rows = [];

for (const name of TARGETS) {
  const orig = fs.readFileSync(src + name);
  const origSha = sha(orig);
  const info = api.directory(name);
  const logical = crypto.createHash('sha256');
  const blocks = [];
  for (const r of info.blocks) {
    assert([0, 3].includes(r.codec), `unexpected codec ${r.codec}`);
    const raw = r.codec ? api.unpack(orig.subarray(r.off, r.off + r.c), r.raw) : orig.subarray(r.off, r.off + r.c);
    assert.equal(raw.length, r.raw);
    logical.update(raw);
    blocks.push({ data: raw, raw: raw.length, codec: 0 });
  }
  const logicalDigest = logical.digest('hex');

  const fields = [Buffer.alloc(16), be(blocks.length)];
  for (const b of blocks) fields.push(be(b.raw), be(b.data.length), be(0, 2));
  fields.push(be(info.files.length));
  for (const e of info.files) fields.push(be(e.start, 8), be(e.len, 8), be(e.type), Buffer.from(e.name + '\0'));
  const meta = Buffer.concat(fields);
  const p = orig.indexOf(0, orig.indexOf(0, 12) + 1) + 1;
  assert(p + 20 <= 64);
  const headLen = (p + 20 + 15) & ~15; // UnityFS v7 header alignment (48 or 64)
  // Match world7.cjs exact 64-byte header prefix + uncompressed blocks info at offset 64
  const head = Buffer.alloc(64 + ((meta.length + 15) & ~15));
  orig.copy(head, 0, 0, p + 20);
  meta.copy(head, 64);
  const totalSize = head.length + blocks.reduce((n, b) => n + b.data.length, 0);
  head.writeBigUInt64BE(BigInt(totalSize), p);
  head.writeUInt32BE(meta.length, p + 8);
  head.writeUInt32BE(meta.length, p + 12);
  head.writeUInt32BE(0x240, p + 16);

  const outPath = dst + name;
  const fd = fs.openSync(outPath, 'w');
  const outHash = crypto.createHash('sha256');
  try {
    for (const chunk of [head, ...blocks.map(b => b.data)]) {
      assert.equal(fs.writeSync(fd, chunk), chunk.length);
      outHash.update(chunk);
    }
  } finally {
    fs.closeSync(fd);
  }
  const digest = outHash.digest('hex');

  // Round-trip verify with unityfs.cjs: directory, file entries, uncompressed codecs, and logical SHA-256!
  const checkApi = require('./unityfs.cjs')(dst);
  const next = checkApi.directory(name);
  assert.deepEqual(next.files, info.files);
  assert.equal(next.size, totalSize);
  const outBuf = fs.readFileSync(outPath);
  assert.equal(outBuf.length, totalSize);
  const checkLogical = crypto.createHash('sha256');
  for (const r of next.blocks) {
    assert.equal(r.codec, 0);
    checkLogical.update(outBuf.subarray(r.off, r.off + r.c));
  }
  assert.equal(checkLogical.digest('hex'), logicalDigest);

  fs.writeFileSync(outPath + '.ok', digest);
  rows.push([name, orig.length, origSha, totalSize, digest].join(' '));
  console.log(`Built & verified ${name}: ${(orig.length/1048576).toFixed(1)}M -> ${(totalSize/1048576).toFixed(1)}M sha=${digest.slice(0,16)}...`);
}

const manifest = rows.join('\n') + '\n';
fs.writeFileSync('crates/win32_hle/src/world8_extras.txt', manifest);
console.log('Wrote crates/win32_hle/src/world8_extras.txt');
