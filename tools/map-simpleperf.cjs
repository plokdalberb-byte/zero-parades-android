#!/usr/bin/env node
// Maps Android Simpleperf `vaddr_in_file` samples inside `libzphot.so` back to exact
// x86-64 `Module+0xRVA` guest functions using `out/hot_so/hot_index.bin` + `libzphot.so`.
//
// Usage:
//   1) Record 30s on device while walking:
//      adb shell simpleperf record --app ch.zp.port -f 1000 --duration 30 -e cpu-clock -o /data/local/tmp/zp.data
//      adb shell simpleperf report -i /data/local/tmp/zp.data --sort vaddr_in_file,dso --raw-period -n > out/simpleperf.txt
//   2) Symbolize hot AOT ARM64 functions:
//      node tools/map-simpleperf.cjs out/simpleperf.txt out/hot_so/hot_index.bin android/build/native/libs/libzphot.so
'use strict';

const fs = require('fs');

function findZpHotCodeVaddr(elfBuf) {
  if (elfBuf.length < 64 || elfBuf.readUInt32BE(0) !== 0x7f454c46 || elfBuf[4] !== 2) {
    throw new Error('Not a 64-bit ELF file');
  }
  const shoff = Number(elfBuf.readBigUInt64LE(40));
  const shentsize = elfBuf.readUInt16LE(58);
  const shnum = elfBuf.readUInt16LE(60);
  const sections = [];
  for (let i = 0; i < shnum; i++) {
    const o = shoff + i * shentsize;
    sections.push({
      type: elfBuf.readUInt32LE(o + 4),
      offset: Number(elfBuf.readBigUInt64LE(o + 24)),
      size: Number(elfBuf.readBigUInt64LE(o + 32)),
      link: elfBuf.readUInt32LE(o + 40),
      entsize: Number(elfBuf.readBigUInt64LE(o + 56)),
    });
  }
  for (const s of sections) {
    if ((s.type === 11 || s.type === 2) && s.entsize >= 24 && s.link < sections.length) {
      const str = sections[s.link];
      const count = Math.floor(s.size / s.entsize);
      for (let i = 0; i < count; i++) {
        const o = s.offset + i * s.entsize;
        const nameOff = elfBuf.readUInt32LE(o);
        const end = elfBuf.indexOf(0, str.offset + nameOff);
        if (end > str.offset + nameOff) {
          const name = elfBuf.toString('utf8', str.offset + nameOff, end);
          if (name === 'zp_hot_code') {
            return Number(elfBuf.readBigUInt64LE(o + 8));
          }
        }
      }
    }
  }
  throw new Error('zp_hot_code symbol not found in ELF');
}

function loadHotIndex(idxBuf) {
  if (idxBuf.toString('ascii', 0, 8) !== 'ZPHOT001') {
    throw new Error('Invalid hot_index.bin magic');
  }
  const modCount = idxBuf.readUInt32LE(8);
  const totalRecords = idxBuf.readUInt32LE(12);
  const mods = [];
  for (let i = 0; i < modCount; i++) {
    const o = 16 + i * 96;
    const rawName = idxBuf.subarray(o, o + 64);
    const nul = rawName.indexOf(0);
    const name = rawName.subarray(0, nul >= 0 ? nul : 64).toString('utf8');
    const first = idxBuf.readUInt32LE(o + 84);
    const count = idxBuf.readUInt32LE(o + 88);
    mods.push({ name, first, count });
  }
  const recBase = 16 + modCount * 96;
  const spans = new Array(totalRecords);
  let k = 0;
  for (const m of mods) {
    for (let i = 0; i < m.count; i++) {
      const o = recBase + (m.first + i) * 16;
      const rva = idxBuf.readUInt32LE(o);
      const len = idxBuf.readUInt32LE(o + 4);
      const off = Number(idxBuf.readBigUInt64LE(o + 8));
      spans[k++] = { off, end: off + len, mod: m.name, rva, len };
    }
  }
  spans.sort((a, b) => a.off - b.off);
  return spans;
}

function lookupSpan(spans, codeOff) {
  let lo = 0;
  let hi = spans.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const s = spans[mid];
    if (codeOff < s.off) hi = mid - 1;
    else if (codeOff >= s.end) lo = mid + 1;
    else return s;
  }
  return null;
}

function main() {
  const [reportPath, indexPath, elfPath] = process.argv.slice(2);
  if (!reportPath || !indexPath || !elfPath) {
    console.error('Usage: node tools/map-simpleperf.cjs <simpleperf-report.txt> <hot_index.bin> <libzphot.so>');
    process.exit(1);
  }
  const zpHotCodeVaddr = findZpHotCodeVaddr(fs.readFileSync(elfPath));
  const spans = loadHotIndex(fs.readFileSync(indexPath));
  const lines = fs.readFileSync(reportPath, 'utf8').split(/\r?\n/);

  const totals = new Map();
  let totalAll = 0;
  let totalHotSo = 0;
  let matchedHotSo = 0;

  for (const line of lines) {
    // Expected simpleperf report columns: Overhead  Sample  EventCount  VaddrInFile  SharedObject
    const m = line.match(/^\s*([\d.]+)%\s+(\d+)\s+(\d+)\s+(0x[0-9a-fA-F]+)\s+(\S+)/);
    if (!m) continue;
    const period = Number(m[3]);
    const vaddr = parseInt(m[4], 16);
    const dso = m[5];
    totalAll += period;
    if (!dso.includes('libzphot.so')) continue;
    totalHotSo += period;
    const codeOff = vaddr - zpHotCodeVaddr;
    const span = codeOff >= 0 ? lookupSpan(spans, codeOff) : null;
    const key = span ? `${span.mod}+0x${span.rva.toString(16).toUpperCase()}` : `libzphot.so+0x${vaddr.toString(16)}`;
    if (span) matchedHotSo += period;
    totals.set(key, (totals.get(key) || 0) + period);
  }

  const ranked = [...totals.entries()].sort((a, b) => b[1] - a[1]);
  console.log(`zp_hot_code vaddr = 0x${zpHotCodeVaddr.toString(16)}, indexed funcs = ${spans.length}`);
  console.log(
    `Total period=${totalAll} | libzphot.so=${((100 * totalHotSo) / Math.max(1, totalAll)).toFixed(1)}% | symbolized=${((100 * matchedHotSo) / Math.max(1, totalHotSo)).toFixed(1)}%\n`
  );
  console.log('Rank  %Total   %HotSO  Function');
  for (let i = 0; i < Math.min(40, ranked.length); i++) {
    const [fn, p] = ranked[i];
    const pctAll = ((100 * p) / Math.max(1, totalAll)).toFixed(2).padStart(6);
    const pctHot = ((100 * p) / Math.max(1, totalHotSo)).toFixed(2).padStart(6);
    console.log(`${String(i + 1).padStart(4)}  ${pctAll}%  ${pctHot}%  ${fn}`);
  }
}

if (require.main === module) {
  main();
}
