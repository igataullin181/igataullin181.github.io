/* MEA-MFS: port of the CSE file system analysis (MFS / MFSB / EFS) of "ME Analyzer" by Plato Mavropoulos (TND).
 * Original work: https://github.com/platomav/MEAnalyzer, BSD-2-Clause-Patent. Provided "AS IS", without any guarantee.
 *
 * Ported: MFS page/chunk/FAT parsing (incl. MFS Backup R0/R1), low level file indexes, home directory (file 8) and FTBL based
 * home directory, Intel/OEM configuration records (to find the chipset initialization table "mphytbl"), EFS pages and files.
 * Not ported: file extraction, integrity table / HMAC details, MFS cleaning (MFSTool), verbose logs.
 *
 * API:  MEA_MFS.mfsAnalyze(u8, opt) -> { parsedIdx, hashes, pchInfo, pchFinal, ftblId, ftblPl, cfgRecSize, errors, files }
 *       MEA_MFS.efsAnalyze(u8, opt) -> { init, errors, warns }
 *       MEA_MFS.getState(parsedIdx) -> 'Initialized' | 'Configured' | null
 */
(function (G) {
'use strict';

const FTBL = () => G.MEA_FTBL || {};

/* ---------- CRC helpers (crccheck compatible) ---------- */
const T8 = (() => { const t = []; for (let i = 0; i < 256; i++) { let c = i; for (let k = 0; k < 8; k++) c = (c & 0x80) ? ((c << 1) ^ 0x07) & 0xFF : (c << 1) & 0xFF; t.push(c); } return t; })();
const T32 = (() => { const t = new Uint32Array(256); for (let i = 0; i < 256; i++) { let c = i; for (let k = 0; k < 8; k++) c = (c & 1) ? (c >>> 1) ^ 0xEDB88320 : c >>> 1; t[i] = c >>> 0; } return t; })();
const crc8 = (d, init) => { let c = init; for (let i = 0; i < d.length; i++) c = T8[c ^ d[i]]; return c; };                          // CRC-8, poly 0x07
const crc16 = (d, init) => { let c = init; for (let i = 0; i < d.length; i++) c = ((c << 8) ^ T14[((c >> 8) ^ d[i]) & 0xFF]) & 0xFFFF; return c; };  // crccheck Crc16 = CRC-16/XMODEM family (poly 0x1021, no reflection), initial value given
const crc32reg = (d, init) => { let c = init >>> 0; for (let i = 0; i < d.length; i++) c = (c >>> 8) ^ T32[(c ^ d[i]) & 0xFF]; return c >>> 0; };
const crc32std = d => (crc32reg(d, 0xFFFFFFFF) ^ 0xFFFFFFFF) >>> 0;                                                               // regular CRC-32
const crc32raw0 = d => crc32reg(d, 0);                                                                                             // ~Crc32.calc(d, initvalue=0) of MEA
const T14 = (() => { const t = []; for (let i = 0; i < 256; i++) { let r = i << 8; for (let k = 0; k < 8; k++) r = ((r << 1) ^ (r & 0x8000 ? 0x1021 : 0)); t.push(r & 0xFFFF); } return t; })();
function crc16_14(w, crc) {                                                                                                         // Crc16_14 of MEA
  if (crc === undefined) crc = 0x3FFF;
  for (const x of [w & 0xFF, (w >> 8) & 0xFF]) crc = (T14[x ^ (crc >> 8)] ^ (crc << 8)) & 0x3FFF;
  return crc;
}

/* ---------- helpers ---------- */
const rd16 = (b, o) => { if (o < 0 || o + 2 > b.length) throw new Error('RANGE'); return b[o] | (b[o + 1] << 8); };
const rd32 = (b, o) => { if (o < 0 || o + 4 > b.length) throw new Error('RANGE'); return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; };
const hex = (n, w) => n.toString(16).toUpperCase().padStart(w || 1, '0');
const allFF = (b, s, e) => { for (let i = s; i < e; i++) if (b[i] !== 0xFF) return false; return true; };
const eqBytes = (a, s, arr) => { for (let i = 0; i < arr.length; i++) if (a[s + i] !== arr[i]) return false; return true; };
const cstr = (b, o, n) => { let s = ''; for (let i = 0; i < n && b[o + i]; i++) s += String.fromCharCode(b[o + i]); return s; };
const hexOf = u8 => { let s = ''; for (const x of u8) s += (x < 16 ? '0' : '') + x.toString(16); return s.toUpperCase(); };
const concat = parts => { let n = 0; for (const p of parts) n += p.length; const o = new Uint8Array(n); let k = 0; for (const p of parts) { o.set(p, k); k += p.length; } return o; };
// Manifest pattern of MEA: \x86\x80.{9}\x00\$((MN2)|(MAN))
const manPat = d => { for (let i = 0; i + 16 <= Math.min(d.length, 0x20 + 16); i++) { if (d[i] === 0x86 && d[i + 1] === 0x80 && d[i + 11] === 0 && d[i + 12] === 0x24 && ((d[i + 13] === 0x4D && d[i + 14] === 0x4E && d[i + 15] === 0x32) || (d[i + 13] === 0x4D && d[i + 14] === 0x41 && d[i + 15] === 0x4E))) return true; } return false; };

/* ---------- variant dependent structure sizes ---------- */
const inList = (v, m, list) => list.some(x => x[0] === v && x[1] === m);
function secHdrSize(v, M, m, plat) {
  if (v === 'CSME' && M === 14 && m === 5) return 0x34;
  if ((v === 'CSSPS' && M === 4 && m === 4) || (v === 'CSSPS' && M === 5 && plat === 10)) return 0x28;
  if (inList(v, M, [['CSME', 11], ['CSTXE', 3], ['CSTXE', 4], ['CSSPS', 4], ['CSSPS', 5]])) return 0x34;
  return 0x28;
}
function cfgRecSize(v, M, m, plat) {
  if ((v === 'CSSPS' && M === 4 && m === 4) || (v === 'CSSPS' && M === 5 && plat === 10)) return 0xC;
  if (inList(v, M, [['CSME', 11], ['CSME', 12], ['CSTXE', 3], ['CSTXE', 4], ['CSSPS', 4], ['CSSPS', 5]])) return 0x1C;
  return 0xC;
}
function vfsStartsAt0(v, M, m) {
  if (v === 'CSME' && M === 13 && m === 30) return true;
  if (v === 'CSME' && M >= 15 && M <= 21) return true;
  if (inList(v, M, [['CSME', 11], ['CSME', 12], ['CSME', 13], ['CSME', 14], ['CSTXE', 3], ['CSTXE', 4], ['CSSPS', 4], ['CSSPS', 5], ['CSSPS', 6]])) return false;
  return true;
}

/* ---------- FTBL / EFST platform + dictionary checks (check_ftbl_pl / check_ftbl_id) ---------- */
function ftblCheck(pl, id) {
  const T = FTBL();
  const warns = [];
  let p = pl, d = id;
  if (p === -1) { warns.push('Could not find any File System Platform, assuming 0x01 (ICP)!'); p = 1; }
  else if (!T[hex(p, 2)]) { warns.push('Could not find File System Platform 0x' + hex(p, 2) + ', assuming 0x01 (ICP)!'); p = 1; }
  const P = T[hex(p, 2)];
  if (d === -1) { warns.push('Could not find any File System Dictionary, assuming 0x0A!'); d = 0xA; }
  else if (!P || !P.dicts.includes(hex(d, 2))) { warns.push('Could not find File System Dictionary 0x' + hex(p, 2) + ' > 0x' + hex(d, 2) + ', assuming 0x0A!'); d = 0xA; }
  return { pl: p, id: d, plat: P, warns, ok: !!P && P.dicts.includes(hex(d, 2)) };
}

/* ---------- chipset initialization table (mphytbl) ---------- */
const PCH = { 0x0: 'LBG-H', 0x3: 'ICP-LP', 0x4: 'ICP-N', 0x5: 'ICP-H', 0x6: 'TGP-LP', 0x7: 'TGP/EBG-H', 0x8: 'SPT/KBP-LP', 0x9: 'SPT-H', 0xB: 'KBP/BSF/GCF-H',
  0xC: 'CNP/CMP-LP', 0xD: 'CNP/CMP-H', 0xE: 'LKF-LP', 0xF: 'MCC-LP', 0x10: 'JSP-N', 0x11: 'EBG-H', 0x12: 'ADP-LP' };
const STP = 'ABCDEFGHIJKLMNOP';
function mphytbl(file, d, info, o) {
  let plt, stp, rev;
  if (d[4] === 0xFF && d[5] === 0xFF) { plt = PCH[d[7]] || 'Unknown'; stp = d[8] >> 4; rev = d[6]; }
  else { plt = PCH[d[3] >> 4] || 'Unknown'; stp = d[3] & 0xF; rev = d[2]; }
  const v = o.variant, M = o.major, m = o.minor, bld = o.build;
  const y = o.year, mo = o.month, dy = o.day;                       // BCD values of the FTPR manifest date
  const bits = () => { let s = ''; for (let i = 0; i < 4; i++) s += (stp & (1 << (3 - i))) ? 'DCBA'[i] : ''; return s || 'A'; };
  let tstp = '';
  if (v === 'CSSPS' && M === 4 && m === 4) { tstp = STP[stp]; plt = 'WTL'; }
  else if ((v === 'CSME' && M === 11) || (v === 'CSSPS' && M === 4)) {
    if (y > 0x2015 || (y === 0x2015 && mo > 0x05) || (y === 0x2015 && mo === 0x05 && dy >= 0x19)) tstp = STP[stp];
  } else if ((v === 'CSME' && M === 12) || (v === 'CSSPS' && M === 5)) {
    if (y > 0x2018 || (y === 0x2018 && mo > 0x01) || (y === 0x2018 && mo === 0x01 && dy >= 0x25)) tstp = bits(); else tstp = STP[stp];
  } else if (v === 'CSME' && M === 15 && m === 40) {
    tstp = (bld < 7000 && bld >= 1000) ? STP[Math.floor(bld / 1000) - 1] : STP[stp];
  } else if ((v === 'CSME' && [13, 15, 16].includes(M)) || (v === 'CSSPS' && M === 6)) {
    tstp = (d[4] === 0xFF && d[5] === 0xFF) ? STP[stp] : bits();
  } else if (v === 'CSME' && M === 14 && m === 5) { tstp = STP[stp]; plt = 'CMP-V'; }
  else if (v === 'CSME' && M === 14) tstp = bits();
  info.push([file, plt, tstp, rev]);
  return info;
}
function pchFinal(info) {
  const out = [];
  if (!info.length || info[0][2] === '') return out;
  for (const i of info) if (!out.some(f => f[0] === i[1])) out.push([i[1], '']);
  for (const i of info) for (const f of out) if (i[1] === f[0]) f[1] += i[2];
  let print = '', db = '';
  const uniqRev = s => [...new Set(s.split(''))].sort().reverse().join('');
  out.forEach((f, ix) => { f[1] = uniqRev(f[1]); print += f[0] + ' ' + f[1].split('').join(','); if (ix < out.length - 1) print += '\n'; db += f[1]; });
  out.push([print, uniqRev(db)]);
  return out;
}

/* ---------- MFS configuration records (low level files 6 and 7) ---------- */
function cfgAnalyze(file, buf, recSize, info, ftblPl, ftblId, o) {
  const count = rd32(buf, 0);
  let mph = null;
  if (recSize === 0xC) { const c = ftblCheck(ftblPl, ftblId); mph = c.ok && c.plat ? new Set(c.plat.mph) : new Set(); }
  for (let r = 0; r < count; r++) {
    const base = 4 + r * recSize;
    if (recSize === 0x1C) {
      const name = cstr(buf, base, 12), size = rd16(buf, base + 0x12), offs = rd32(buf, base + 0x18), access = rd16(buf, base + 0x0E);
      const type = (access >> 12) & 1;
      if (type === 0) {
        const data = buf.subarray(offs, offs + size);
        if (file === 6 && name.startsWith('mphytbl') && data.length) info = mphytbl(file, data, info, o);
      }
    } else if (recSize === 0xC) {
      const id = rd32(buf, base), offs = rd32(buf, base + 4), size = rd16(buf, base + 8);
      const data = buf.subarray(offs, offs + size);
      if (file === 6 && mph.has(hex(id, 8)) && data.length) info = mphytbl(file, data, info, o);
    }
  }
  return info;
}

/* ---------- MFS home directory (low level file 8) ---------- */
function homeAnalyze(files, buf, recs, recSize, secSize, parsed, errors) {
  for (let r = 0; r < recs; r++) {
    const base = r * recSize;
    const info = rd32(buf, base), access = rd16(buf, base + 4);
    const nameOff = recSize === 0x18 ? 0x0C : 0x10;
    const name = cstr(buf, base + nameOff, 12);
    const idx = info & 0xFFF, fsId = (info >>> 28) & 0xF;
    const integrity = (access >> 9) & 1, isFolder = (access >> 14) & 1;
    let data = files[idx] && files[idx][1] ? files[idx][1] : new Uint8Array(0);
    if (integrity && data.length) data = data.subarray(0, data.length - secSize);
    if (name !== '.' && name !== '..') parsed.push(idx);
    if (idx >= 8 && fsId !== 1) errors.push('Detected bad File System ID ' + fsId + ' at MFS Home Directory > ' + String(idx).padStart(3, '0') + ' ' + name);
    if (name === '.' || name === '..') continue;
    if (isFolder) homeAnalyze(files, data, Math.floor(data.length / recSize), recSize, secSize, parsed, errors);
  }
}

/* ---------- MFS ---------- */
function mfsAnalyze(input, o) {
  const R = { parsedIdx: [], hashes: null, pchInfo: [], pchFinal: [], ftblId: o.ftblId === undefined ? -1 : o.ftblId, ftblPl: o.ftblPl === undefined ? -1 : o.ftblPl, cfgRecSize: 0, errors: [], files: [], failed: false };
  const v = o.variant, M = o.major, m = o.minor;
  const err = t => R.errors.push(t);
  const sha = (d, size) => hexOf(size === 0x30 ? o.sha384(d) : o.sha256(d));
  R.cfgRecSize = cfgRecSize(v, M, m, R.ftblPl);
  let secSize = secHdrSize(v, M, m, R.ftblPl);
  const startAt0 = vfsStartsAt0(v, M, m);
  const PAGE = 0x2000, CALL = 0x42, CRAW = 0x40, HDR = 0x12, VOLHDR = 0xE;
  let buf = input;
  const sig1 = buf.length >= 4 ? rd32(buf, 0) : 0, sig2 = buf.length >= PAGE + 4 ? rd32(buf, PAGE) : 0;
  const MFSB = 0x4253464D, MFSS = 0xAA557887;

  if (sig1 === MFSB && allFF(buf, 0x8, 0x20)) {                       // MFS Backup R0 -> convert to MFS
    const body = buf.subarray(0x20), crcInt = rd32(buf, 4), crcMea = crc32raw0(body);
    if (crcInt !== crcMea) err('MFS Backup Header CRC-32 0x' + hex(crcInt, 8) + ' is INVALID, expected 0x' + hex(crcMea, 8) + '!');
    let end = -1;
    for (let i = 0; i + 32 <= body.length; i++) { if (body[i] === 0xFF && allFF(body, i, i + 32)) { end = i; break; } }
    if (end === -1) throw new Error('MFSB_END');
    const parts = []; let ds = 0;
    for (let i = 0; i + 4 <= body.length; i++) {
      if (body[i] === 1 && body[i + 1] === 3 && body[i + 2] === 2 && body[i + 3] === 4) {
        const pad = ((body[i + 4] << 24) | (body[i + 5] << 16) | (body[i + 6] << 8) | body[i + 7]) >>> 0;
        parts.push(body.subarray(ds, i)); if (pad > 0x1000000) throw new Error('MFSB_PAD'); parts.push(new Uint8Array(pad).fill(0xFF));
        ds = i + 8; i += 3;
      }
    }
    parts.push(body.subarray(ds, end));
    const tot = parts.reduce((a, p) => a + p.length, 0), al = (0x2000 - tot % 0x2000) % 0x2000;
    parts.push(new Uint8Array(al).fill(0xFF));
    buf = concat(parts);
  } else if (sig1 === MFSB) {                                         // MFS Backup R1 -> only entries 6, 7, 9
    const rev = rd32(buf, 4);
    if (rev !== 1) err('Unknown MFS Backup Header Revision ' + rev + '!');
    const hdrLen = rd32(buf, 0x0C);
    const hd = concat([buf.subarray(0, 8), new Uint8Array(4), buf.subarray(0xC, hdrLen)]);
    const crcInt = rd32(buf, 8), crcMea = crc32std(hd);
    if (crcInt !== crcMea) err('MFS Backup Header CRC-32 0x' + hex(crcInt, 8) + ' is INVALID, expected 0x' + hex(crcMea, 8) + '!');
    const entries = [[6, rd32(buf, 0x0C), rd32(buf, 0x10)], [7, rd32(buf, 0x1C), rd32(buf, 0x20)], [9, rd32(buf, 0x14), rd32(buf, 0x18)]];
    for (const [file, off, size] of entries) {
      const ed = buf.subarray(off, off + size);
      const erev = rd32(ed, 0);
      if (erev !== 1) err('Unknown MFS Backup Entry ' + file + ' Revision ' + erev + '!');
      const hcrc = concat([ed.subarray(0, 4), new Uint8Array(4), ed.subarray(8, 12)]);
      if (rd32(ed, 4) !== crc32std(hcrc)) err('MFS Backup Entry ' + file + ' Header CRC-32 0x' + hex(rd32(ed, 4), 8) + ' is INVALID, expected 0x' + hex(crc32std(hcrc), 8) + '!');
      const fdata = ed.subarray(0x10, 0x10 + rd32(ed, 8));
      if (rd32(ed, 0xC) !== crc32std(fdata)) err('MFS Backup Entry ' + file + ' Data CRC-32 0x' + hex(rd32(ed, 0xC), 8) + ' is INVALID, expected 0x' + hex(crc32std(fdata), 8) + '!');
      if (file === 6 || file === 7) {
        R.parsedIdx.push(file);
        R.pchInfo = cfgAnalyze(file, fdata, R.cfgRecSize, R.pchInfo, R.ftblPl, R.ftblId, o);
        R.pchFinal = pchFinal(R.pchInfo);
        if (file === 6) R.hashes = [sha(fdata, 0x20), sha(fdata, 0x30)];
      } else if (file === 9 && manPat(fdata.subarray(0, 0x20))) R.parsedIdx.push(9);
    }
    return R;
  } else if (sig1 !== MFSS && sig2 !== MFSS) {
    err('Skipped MFS partition, unrecognizable format!');
    throw new Error('BAD_MFS_FORMAT');
  }

  const size = buf.length, pageCount = Math.floor(size / PAGE), sysCount = Math.floor(pageCount / 12), datCount = pageCount - sysCount - 1;
  const chunksMaxDat = datCount * Math.floor((PAGE - HDR) / (1 + CALL));
  let chunksCountSys = 0xFFFF;
  const initPages = [];
  for (let p = 0; p < pageCount; p++) {
    const s = p * PAGE, first = rd16(buf, s + 0xE);
    if (first !== 0) chunksCountSys = Math.min(chunksCountSys, first);
    initPages.push([rd32(buf, s + 4), first, buf.subarray(s, s + PAGE)]);
  }
  const sysPages = initPages.filter(x => x[1] === 0).map(x => [x[0], x[2]]).sort((a, b) => a[0] - b[0]).map(x => x[1]);
  const datPages = initPages.filter(x => x[1] !== 0).map(x => [x[1], x[2]]).sort((a, b) => a[0] - b[0]).map(x => x[1]);
  const chunks = new Map();
  for (const pg of sysPages.concat(datPages)) {
    const tag = rd32(pg, 0), pnum = rd32(pg, 4), first = rd16(pg, 0xE), crcInt = pg[0x10], reserved = pg[0x11];
    const type = first === 0 ? 'System' : 'Data';
    let crcMea;
    if (tag === MFSS) crcMea = crc8(concat([pg.subarray(0, 0x10), new Uint8Array(reserved)]), 1);
    else if (!pnum) crcMea = 0;
    else crcMea = crc8(concat([Uint8Array.of(0x87, 0x78, 0x55, 0xAA), pg.subarray(4, 0x10), new Uint8Array(reserved)]), 1);
    const pt = tag === MFSS ? type : 'Scratch';
    if (crcMea !== crcInt) err('MFS ' + pt + ' Page ' + pnum + ' Header CRC-8 0x' + hex(crcInt, 2) + ' is INVALID, expected 0x' + hex(crcMea, 2) + '!');
    if (tag !== MFSS) continue;
    if (type === 'System') {
      const cnt = Math.floor((PAGE - HDR - 2) / (2 + CALL)), idxSize = cnt * 2 + 2, cstart = HDR + idxSize;
      const idx = []; let ci = 0;
      for (let i = 0; i < cnt + 1; i++) { const w = rd16(pg, HDR + i * 2); if (w & 0xC000) break; ci = crc16_14(ci) ^ w; idx.push(ci); }
      let healthy = 0;
      idx.forEach((chunkIdx, i) => {
        const all = pg.subarray(cstart + CALL * i, cstart + CALL * i + CALL), raw = all.subarray(0, CRAW);
        chunks.set(chunkIdx, raw);
        const ci16 = all[0x40] | (all[0x41] << 8), cm = crc16(concat([raw, Uint8Array.of(chunkIdx & 0xFF, chunkIdx >> 8)]), 0xFFFF);
        if (ci16 !== cm && ci16 !== 0) err('MFS System Page ' + pnum + ' > Chunk ' + chunkIdx + ' CRC-16 0x' + hex(ci16, 4) + ' is INVALID, expected 0x' + hex(cm, 4) + '!'); else healthy++;
      });
    } else {
      const cnt = Math.floor((PAGE - HDR) / (1 + CALL)), cstart = HDR + cnt;
      for (let i = 0; i < cnt; i++) {
        if (pg[HDR + i] !== 0) continue;
        const chunkIdx = first + i, all = pg.subarray(cstart + CALL * i, cstart + CALL * i + CALL), raw = all.subarray(0, CRAW);
        chunks.set(chunkIdx, raw);
        const ci16 = all[0x40] | (all[0x41] << 8), cm = crc16(concat([raw, Uint8Array.of(chunkIdx & 0xFF, chunkIdx >> 8)]), 0xFFFF);
        if (ci16 !== cm && ci16 !== 0) err('MFS Data Page ' + pnum + ' > Chunk ' + chunkIdx + ' CRC-16 0x' + hex(ci16, 4) + ' is INVALID, expected 0x' + hex(cm, 4) + '!');
      }
    }
  }
  const sysBuf = new Uint8Array(chunksCountSys * CRAW);
  for (let i = 0; i < chunksCountSys; i++) if (chunks.has(i)) sysBuf.set(chunks.get(i), i * CRAW);
  if (!chunks.size) { err('MFS final System Area Buffer is empty!'); return R; }
  const vh = chunks.get(0);
  if (rd32(vh, 0) !== 0x724F6201) { err('MFS Volume Signature 0x' + hex(rd32(vh, 0), 8) + ' is invalid!'); return R; }
  R.ftblId = vh[4]; R.ftblPl = vh[5];
  const ftblRs = rd16(vh, 6), volSize = rd32(vh, 8), volFileRec = rd16(vh, 0xC);
  const hasFtbl = !(R.ftblId === 1 && R.ftblPl === 0 && ftblRs === 0);
  if (volSize !== chunksCountSys * CRAW + chunksMaxDat * CRAW) err('Detected MFS System Volume Size mismatch!');
  secSize = secHdrSize(v, M, m, R.ftblPl); R.cfgRecSize = cfgRecSize(v, M, m, R.ftblPl);

  const fatCount = volFileRec + chunksMaxDat, fatTrail = sysBuf.length - fatCount * 2 - VOLHDR;
  const fat = []; for (let i = 0; i < fatCount; i++) fat.push(rd16(sysBuf, VOLHDR + i * 2));
  const files = [];                                                   // [index, Uint8Array | null]
  for (let index = 0; index < volFileRec; index++) {
    if ([0x0000, 0xFFFE, 0xFFFF].includes(fat[index])) { files.push([index, null]); continue; }
    const parts = []; let fv = fat[index];
    for (;;) {
      if (fv < volFileRec) { err('Detected MFS File ' + index + ' > FAT Value ' + fv + ' less than Volume Files Count ' + volFileRec + '!'); break; }
      const ck = chunksCountSys + fv - volFileRec;
      if (!chunks.has(ck)) { err('Detected MFS File ' + index + ' > Chunk ' + ck + ' not in Total Chunk Index/Data Area!'); break; }
      const chunk = chunks.get(ck);
      fv = fat[fv];
      if (fv === undefined) throw new Error('FAT_RANGE');
      if (fv >= 1 && fv <= CRAW) { parts.push(chunk.subarray(0, fv)); break; }
      parts.push(chunk);
    }
    files.push([index, concat(parts)]);
  }
  if (fatTrail > 0) { for (let i = VOLHDR + fatCount * 2; i < sysBuf.length; i++) if (sysBuf[i] !== 0) { err('Detected additional MFS System Buffer contents after FAT ending!'); break; } }
  const hasFiles = files.some(f => f[1] !== null);
  const content = f => f[1] && f[1].length > 0;                       // Python truthiness of bytes

  if (!(startAt0 || !hasFiles)) {
    for (const f of files) {
      const [idx, data] = f;
      if (content(f) && idx === 0) R.parsedIdx.push(0);
      else if (content(f) && ((idx >= 1 && idx <= 5) || (o.isAfs && (idx === 6 || idx === 7)))) R.parsedIdx.push(idx);
      else if (content(f) && (idx === 6 || idx === 7)) {
        if (idx === 6) R.hashes = [sha(data, 0x20), sha(data, 0x30)];
        R.parsedIdx.push(idx);
        R.pchInfo = cfgAnalyze(idx, data, R.cfgRecSize, R.pchInfo, R.ftblPl, R.ftblId, o);
        R.pchFinal = pchFinal(R.pchInfo);
      } else if (content(f) && idx === 8) {
        R.parsedIdx.push(8);
        let first = -1, second = -1;                                  // regex \x2E[\x00\xAA]{10}, non overlapping matches
        for (let i = 0; i + 11 <= data.length; i++) {
          if (data[i] !== 0x2E) continue;
          let ok = true; for (let k = 1; k <= 10; k++) if (data[i + k] !== 0x00 && data[i + k] !== 0xAA) { ok = false; break; }
          if (ok) { if (first === -1) first = i; else { second = i; break; } i += 10; }
        }
        if (second === -1) err('Detected unknown Home Directory Record Structure!');
        let recSize = second - first - 1;
        const d8 = data.subarray(0, data.length - secSize);
        if (!recSize || d8.length % recSize !== 0) { err('Detected unknown Home Directory Record or Integrity Size!'); throw new Error('HOME_REC'); }
        homeAnalyze(files, d8, d8.length / recSize, recSize, secSize, R.parsedIdx, R.errors);
      } else if (content(f) && idx === 9 && manPat(data.subarray(0, 0x20))) R.parsedIdx.push(9);
    }
  }

  if (hasFtbl && hasFiles && (startAt0 || [0, 1, 2, 3, 4, 5].some(i => R.parsedIdx.includes(i)))) {
    const c = ftblCheck(R.ftblPl, R.ftblId);
    const vfs = new Set();
    if (c.ok && c.plat) for (const [a, z] of c.plat.vfs) for (let i = a; i <= z; i++) vfs.add(i);
    for (const f of files) {
      if (content(f) && !R.parsedIdx.includes(f[0]) && vfs.has(f[0])) R.parsedIdx.push(f[0]);
    }
  }
  for (const f of files) {
    if (!hasFiles) break;
    if (!(o.major >= 18) && content(f) && !R.parsedIdx.includes(f[0])) err('Detected MFS Low Level File ' + f[0] + ' which has not been parsed!');
  }
  R.files = files.filter(content).map(f => ({ idx: f[0], size: f[1].length }));
  return R;
}

function getState(idx) {
  if ([0, 1, 2, 3, 4, 5, 8].some(i => idx.includes(i))) return 'Initialized';
  if ([7, 9].some(i => idx.includes(i))) return 'Configured';
  return null;
}

/* ---------- EFS ---------- */
function efsAnalyze(part, o) {
  const R = { init: false, errors: [], warns: [] };
  const err = t => R.errors.push(t);
  const PAGE = 0x1000, HDR = 0x10, FTR = 8, META = 4, IDXPAD = 8;
  const pc = Math.floor(part.length / PAGE);
  const s = part.subarray(1, 0x16);
  let hdrOk = false;                                               // a valid System Page header (CRC-32 matches) proves the format, even when the page index list is scrambled by wear levelling
  for (let i = 0; i < pc && !hdrOk; i++) {
    const pg = part.subarray(i * PAGE, i * PAGE + PAGE), d = rd16(pg, 2);
    if (d !== 0x0000 && d !== 0xFFFF && pg[8] === 2 && rd32(pg, 0xC) === crc32raw0(pg.subarray(0, HDR - 4))) hdrOk = true;
  }
  const okFmt = hdrOk || s.length >= 21 && s[0] === 0 && s[2] === 0 && s[4] === 0 && s[5] === 0 && s[6] === 0 && s[15] === 0 && s[16] === 1 && s[17] === 2 && s[18] === 3 && s[19] === 4 && s[20] === 5;
  if (!okFmt) { err('Skipped EFS partition, unrecognizable format!'); return R; }
  const sysP = [], datP = []; let empty = [];
  for (let i = 0; i < pc; i++) {
    const pg = part.subarray(i * PAGE, i * PAGE + PAGE), dict = rd16(pg, 2), unk0 = rd16(pg, 0);
    if (dict !== 0x0000 && dict !== 0xFFFF) sysP.push(pg);
    else if (unk0 !== 0xFFFF) datP.push(pg);
    else empty.push(pg);
  }
  if (sysP.length !== 1) err('Detected ' + sysP.length + ' EFS System Page(s), expected 1!');
  if (empty.some(p => !allFF(p, 0, p.length))) err('Detected data in EFS Empty/Scratch Page(s)!');
  const sys = sysP[0]; if (!sys) return R;
  const dict = rd16(sys, 2), rev = rd32(sys, 4), unk1 = sys[8], com = sys[9], res = sys[0xA], dictRev = sys[0xB];
  if (o.ftblId !== undefined && dict !== o.ftblId) err('Detected EFS (' + hex(dict, 2) + ') & MFS (' + hex(o.ftblId < 0 ? 0 : o.ftblId, 2) + ') File Table Dictionary mismatch!');
  const newRev = rev > 1;                                           // newer EFS revisions (CSME 18+: 5) are not covered by the revision 1 layout checks
  if ((rev !== 1 && !newRev) || unk1 !== 2) err('EFS System Page Header Revision,Unknown1 = 0x' + hex(rev) + ',0x' + hex(unk1) + ', expected 0x1,0x2!');
  if (rd32(sys, 0xC) !== crc32raw0(sys.subarray(0, HDR - 4))) err('Wrong EFS System Page Header CRC-32 0x' + hex(rd32(sys, 0xC), 8) + '!');
  const sysDat = com + res;
  if (!newRev && datP.length !== sysDat) err('Detected ' + datP.length + ' EFS Data Pages, expected ' + sysDat + '!');
  const idxSize = sysDat + IDXPAD + 4;
  let idxOff = -1;
  outer: for (let i = 0; i + idxSize <= sys.length; i++) { if (sys[i] !== 0xFF) continue; for (let k = 1; k < idxSize; k++) if (sys[i + k] !== 0xFF) continue outer; idxOff = i; break; }
  idxOff = idxOff - idxSize;
  const vals = Array.from(sys.subarray(idxOff, idxOff + sysDat));
  const idxData = sys.subarray(idxOff, idxOff + sysDat + IDXPAD + 4);
  if (rd32(idxData, idxData.length - 4) !== crc32raw0(idxData.subarray(0, idxData.length - 4))) err('Wrong EFS System Page Indexes CRC-32!');
  const final = vals.map(v => { if (!datP[v]) throw new Error('EFS_IDX'); return datP[v]; });
  const parts = [];
  final.forEach((pg, i) => {
    const body = pg.subarray(HDR, pg.length - FTR), crcBody = pg.subarray(HDR, pg.length - 4);
    if (rd32(pg, 0xC) !== crc32raw0(pg.subarray(0, HDR - 4))) err('Wrong EFS Data Page ' + i + ' Header CRC-32!');
    const fInt = rd32(pg, pg.length - 4), skip = allFF(crcBody, 0, crcBody.length) && fInt === 0xFFFFFFFF;
    if (!newRev && !skip && fInt !== crc32raw0(crcBody)) err('Wrong EFS Data Page ' + i + ' Footer CRC-32 0x' + hex(fInt, 8) + '!');
    parts.push(body);
  });
  const all = concat(parts);
  const chk = ftblCheck(o.ftblPl === undefined ? -1 : o.ftblPl, o.ftblId === undefined ? -1 : o.ftblId);
  if (!chk.plat) return R;
  const efstSets = chk.plat.efst.filter(e => e[0].includes(hex(chk.id, 2)));
  if (!efstSets.length) { err('Could not find File System Platform 0x' + hex(chk.pl, 2) + ' > Dictionary 0x' + hex(chk.id, 2) + ' > EFST!'); return R; }
  const table = efstSets[0][1];
  const revKey = hex(dictRev, 2);
  if (!table || !table[revKey]) { err('Could not find File System Platform 0x' + hex(chk.pl, 2) + ' > Dictionary 0x' + hex(chk.id, 2) + ' > EFST > Revision 0x' + revKey + '!'); return R; }
  let last = new Uint8Array(0);
  for (const offId of Object.keys(table[revKey])) {
    const e = table[revKey][offId].split(','), len = parseInt(e[2], 10), off = parseInt(offId, 16);
    const mSize = rd16(all, off);
    if (mSize === 0xFFFF) continue;
    if (mSize > len) { R.warns.push('Detected EFS Table & File Size mismatch at ' + e[5] + ', wrong EFST!'); continue; }
    last = all.subarray(off + META, off + META + mSize);
  }
  R.init = last.length > 0;
  return R;
}

G.MEA_MFS = { mfsAnalyze, efsAnalyze, getState, pchFinal, crc: { crc8, crc16, crc16_14, crc32std, crc32raw0 } };
})(typeof window !== 'undefined' ? window : globalThis);
