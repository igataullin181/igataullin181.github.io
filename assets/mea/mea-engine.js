/* MEA.js: browser port of ME Analyzer (Intel Engine / Graphics / Independent firmware analysis).
 *
 * Port of the detection logic of "ME Analyzer" by Plato Mavropoulos (TND), https://github.com/platomav/MEAnalyzer
 * Original work: BSD-2-Clause-Patent. This port reuses its detection rules, lookup tables and database format (MEA.dat).
 * Provided "AS IS", without any guarantee. Results can differ from the original tool, check important images with it.
 *
 * Public API:  MEA.analyze(Uint8Array, { db: window.MEA_DAT, name: 'file.bin' })  ->  result object (see bottom)
 */
(function (G) {
'use strict';

/* ================= hashing (sync, no WebCrypto dependency) ================= */
const MASK64 = (1n << 64n) - 1n;
function icbrt(n) { let lo = 0n, hi = 1n; while (hi * hi * hi <= n) hi <<= 1n; while (lo < hi - 1n) { const m = (lo + hi) >> 1n; if (m * m * m <= n) lo = m; else hi = m; } return lo; }
function isqrt(n) { if (n < 2n) return n; let x = n, y = (x + 1n) >> 1n; while (y < x) { x = y; y = (x + n / x) >> 1n; } return x; }
const PRIMES = []; for (let n = 2; PRIMES.length < 80; n++) { let p = true; for (const q of PRIMES) { if (q * q > n) break; if (n % q === 0) { p = false; break; } } if (p) PRIMES.push(n); }
const K512 = PRIMES.map(p => icbrt(BigInt(p) << 192n) & MASK64);                 // frac(cbrt(p)) * 2^64
const K256 = K512.slice(0, 64).map(k => Number(k >> 32n));                         // same constants, top 32 bits
const H256 = PRIMES.slice(0, 8).map(p => Number((isqrt(BigInt(p) << 128n) & MASK64) >> 32n));
const H384 = PRIMES.slice(8, 16).map(p => isqrt(BigInt(p) << 128n) & MASK64);

function sha256(data) {
  const l = data.length, n = ((l + 9 + 63) >> 6) << 6, buf = new Uint8Array(n);
  buf.set(data); buf[l] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(n - 4, (l * 8) >>> 0); dv.setUint32(n - 8, Math.floor(l / 0x20000000));
  const h = H256.slice(), w = new Uint32Array(64);
  for (let i = 0; i < n; i += 64) {
    for (let t = 0; t < 16; t++) w[t] = dv.getUint32(i + t * 4);
    for (let t = 16; t < 64; t++) {
      const a = w[t - 15], b = w[t - 2];
      w[t] = (w[t - 16] + (((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3)) + w[t - 7] + (((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10))) | 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let t = 0; t < 64; t++) {
      const t1 = (hh + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) + ((e & f) ^ (~e & g)) + K256[t] + w[t]) | 0;
      const t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + d) | 0;
    h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0; h[6] = (h[6] + g) | 0; h[7] = (h[7] + hh) | 0;
  }
  const out = new Uint8Array(32), o = new DataView(out.buffer);
  h.forEach((v, i) => o.setUint32(i * 4, v >>> 0));
  return out;
}
function sha1(data) {
  const l = data.length, n = ((l + 9 + 63) >> 6) << 6, buf = new Uint8Array(n);
  buf.set(data); buf[l] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(n - 4, (l * 8) >>> 0); dv.setUint32(n - 8, Math.floor(l / 0x20000000));
  let h0 = 0x67452301, h1 = 0xEFCDAB89 | 0, h2 = 0x98BADCFE | 0, h3 = 0x10325476, h4 = 0xC3D2E1F0 | 0;
  const w = new Uint32Array(80);
  for (let i = 0; i < n; i += 64) {
    for (let t = 0; t < 16; t++) w[t] = dv.getUint32(i + t * 4);
    for (let t = 16; t < 80; t++) { const x = w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]; w[t] = (x << 1) | (x >>> 31); }
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let t = 0; t < 80; t++) {
      let f, k;
      if (t < 20) { f = (b & c) | (~b & d); k = 0x5A827999; } else if (t < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
      else if (t < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC | 0; } else { f = b ^ c ^ d; k = 0xCA62C1D6 | 0; }
      const tmp = ((((a << 5) | (a >>> 27)) + f + e + k + w[t]) | 0);
      e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = tmp;
    }
    h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0; h4 = (h4 + e) | 0;
  }
  const out = new Uint8Array(20), o = new DataView(out.buffer);
  [h0, h1, h2, h3, h4].forEach((v, i) => o.setUint32(i * 4, v >>> 0));
  return out;
}
function sha384(data) {
  const l = data.length, n = ((l + 17 + 127) >> 7) << 7, buf = new Uint8Array(n);
  buf.set(data); buf[l] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(n - 4, (l * 8) >>> 0); dv.setUint32(n - 8, Math.floor(l / 0x20000000));
  const h = H384.slice(), w = new Array(80);
  const rotr = (x, k) => ((x >> BigInt(k)) | (x << BigInt(64 - k))) & MASK64;
  for (let i = 0; i < n; i += 128) {
    for (let t = 0; t < 16; t++) w[t] = (BigInt(dv.getUint32(i + t * 8)) << 32n) | BigInt(dv.getUint32(i + t * 8 + 4));
    for (let t = 16; t < 80; t++) {
      const a = w[t - 15], b = w[t - 2];
      w[t] = (w[t - 16] + (rotr(a, 1) ^ rotr(a, 8) ^ (a >> 7n)) + w[t - 7] + (rotr(b, 19) ^ rotr(b, 61) ^ (b >> 6n))) & MASK64;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let t = 0; t < 80; t++) {
      const t1 = (hh + (rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41)) + ((e & f) ^ (~e & MASK64 & g)) + K512[t] + w[t]) & MASK64;
      const t2 = ((rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39)) + ((a & b) ^ (a & c) ^ (b & c))) & MASK64;
      hh = g; g = f; f = e; e = (d + t1) & MASK64; d = c; c = b; b = a; a = (t1 + t2) & MASK64;
    }
    const v = [a, b, c, d, e, f, g, hh];
    for (let j = 0; j < 8; j++) h[j] = (h[j] + v[j]) & MASK64;
  }
  const out = new Uint8Array(48);
  for (let j = 0; j < 6; j++) for (let k = 0; k < 8; k++) out[j * 8 + k] = Number((h[j] >> BigInt(56 - 8 * k)) & 0xFFn);
  return out;
}
const hexOf = u8 => { let s = ''; for (let i = 0; i < u8.length; i++) s += (u8[i] < 16 ? '0' : '') + u8[i].toString(16); return s.toUpperCase(); };
function getHash(data, size) { return hexOf(size === 0x30 ? sha384(data) : size === 0x14 ? sha1(data) : sha256(data)); }

/* ================= RSA (PKCS#1 v1.5 digest compare, SSA-PSS) ================= */
function leBig(u8) { let r = 0n; for (let i = u8.length - 1; i >= 0; i--) r = (r << 8n) | BigInt(u8[i]); return r; }
function modPow(b, e, m) { let r = 1n; b %= m; while (e > 0n) { if (e & 1n) r = (r * b) % m; e >>= 1n; b = (b * b) % m; } return r; }
function mgf(seed, len, hashFn) {
  const hl = hashFn(new Uint8Array(0)).length, out = new Uint8Array(Math.ceil(len / hl) * hl);
  for (let i = 0; i * hl < len; i++) {
    const m = new Uint8Array(seed.length + 4); m.set(seed); new DataView(m.buffer).setUint32(seed.length, i);
    out.set(hashFn(m), i * hl);
  }
  return out.subarray(0, len);
}
function fromHex(s) { const o = new Uint8Array(s.length >> 1); for (let i = 0; i < o.length; i++) o[i] = parseInt(s.substr(i * 2, 2), 16); return o; }
function pssVerify(decHex, message, signLen, hashFn) {
  const sign = fromHex(decHex), ds = hashFn(new Uint8Array(0)).length;
  if (sign[sign.length - 1] !== 0xBC) return null;
  const sigHash = sign.subarray(sign.length - ds - 1, sign.length - 1), masked = sign.subarray(0, sign.length - ds - 1);
  const mask = mgf(sigHash, masked.length, hashFn), db = new Uint8Array(masked.length);
  for (let i = 0; i < db.length; i++) db[i] = masked[i] ^ mask[i];
  const zBits = 8 - (signLen - 1) % 8; let z = db[0]; for (let i = 0; i < zBits; i++) z &= ~(0x80 >> i) & 0xFF;
  const idx = db.indexOf(1);
  if (idx === -1 || z !== 0) return null;
  for (let i = 1; i < idx; i++) if (db[i] !== 0) return null;
  const salt = db.subarray(idx + 1), mh = hashFn(message), m2 = new Uint8Array(8 + mh.length + salt.length);
  m2.set(mh, 8); m2.set(salt, 8 + mh.length);
  return { dec: hexOf(sigHash), calc: hexOf(hashFn(m2)) };
}

/* ================= lookup tables (from MEA.py) ================= */
const P_TYPE = { 0: 'Code', 1: 'Data', 2: 'GLUT', 3: 'Generic', 4: 'EFFS', 5: 'ROM' };
const EXT12_FW_SKU = { 0: ['Corporate', 'COR'], 1: ['Consumer', 'CON'], 2: ['Slim', 'SLM'], 3: ['Server', 'SVR'], 5: ['Chrome', 'CHR'] };
const EXT15_FW_SKU = { 0: ['Undefined', 'NA'], 1: ['Corporate', 'COR'], 2: ['Consumer', 'CON'], 3: ['Slim', 'SLM'], 4: ['Lite', 'LIT'], 5: ['Server', 'SVR'], 6: ['Atom', 'ATM'], 255: ['All', 'ALL'] };
const EXT15_FW_TYPE = { 0: 'Default', 1: 'SPS', 2: 'SPS EPO', 3: 'Client', 4: 'GFX' };
const EXT15_NVM = { 0: 'Undefined', 1: 'UFS', 2: 'SPI' };
const CSSPS_PLATFORM = { GE: 'Greenlow', PU: 'Purley', HA: 'Harrisonville', PE: 'Purley EPO', BA: 'Bakerville', ME: 'Mehlow', WH: 'Whitley', ID: 'Idaville', TA: 'Tatlow' };
const SPS_PLATFORM = { GR: 'Grantley', GP: 'Grantley-EP', GV: 'Grangeville', DE: 'Denlow', BR: 'Bromolow', RO: 'Romley', BK: 'Brickland' };
const SKUC = { 0: 'MNG_FULL', 1: 'MNG_STD', 2: 'AMT', 3: 'MNG_LOCAL', 4: 'INT_TOUCH', 6: 'SOFTCREEK', 7: 'OUI', 8: 'H', 9: 'LP', 10: 'ISH', 12: 'PAVP', 14: 'RCA', 15: 'PRTCM', 16: 'HAP', 17: 'IPV6', 18: 'KVM', 19: 'OCH', 20: 'DAL', 21: 'TLS', 22: 'CILA', 23: 'WLAN', 24: 'WL_DISP', 25: 'LH', 26: 'NAP', 27: 'ALARMCLK', 28: 'SECUREBOOT', 29: 'PTT', 30: 'MDNSPROXY', 31: 'NFC' };
const COMP = [0x80000, 0x100000, 0x200000, 0x400000, 0x800000, 0x1000000, 0x2000000, 0x4000000, 0x8000000, 0x10000000];
const EXT_TAGS = [...Array(0x1C).keys(), 0x1E, 0x1F, 0x22, 0x23, 0x25, 0x32, 0x37, 0x544F4F46];
const REV15 = new Set([0x0, 0x3, 0xA, 0xF, 0x11, 0x13, 0x14, 0x16, 0x17, 0x1B]);   // CSME 15+ revised headers
const REV12 = new Set([0xF, 0x14]);                                                  // CSME 12-14 revised headers
const REVGSC = new Set([0x0, 0x3, 0xA, 0xF, 0x11, 0x13, 0x14, 0x16, 0x18, 0x19, 0x1A]);
const REVSPS5 = new Set([0xF]);

const VARIANT_TEXT = {
  CSME: ['CSE ME', 'Management Engine'], CSTXE: ['CSE TXE', 'Trusted Execution Engine'], CSSPS: ['CSE SPS', 'Server Platform Services'],
  GSC: ['GSC', 'Graphics System Controller'], ME: ['ME', 'Management Engine'], TXE: ['TXE', 'Trusted Execution Engine'], SPS: ['SPS', 'Server Platform Services']
};
function variantText(v) {
  if (VARIANT_TEXT[v]) return VARIANT_TEXT[v];
  if (v.startsWith('PHY')) return ['PHY', 'USB Type C Physical'];
  if (v.startsWith('PMC')) return ['PMC', 'Power Management Controller'];
  if (v.startsWith('PCHC')) return ['PCHC', 'Platform Controller Hub'];
  if (v.startsWith('OROM')) return ['OROM', 'Option ROM'];
  return ['Unknown', 'Unknown'];
}

const hx = (n, l = 0) => Number(n).toString(16).toUpperCase().padStart(l, '0');
const pad = (n, l) => String(n).padStart(l, '0');

/* ================= main ================= */
function analyze(input, opts) {
  opts = opts || {};
  const DB = opts.db || G.MEA_DAT || { fw: [], rsa: {}, rsaPre: [], knownBad: [], rev: '?' };
  const fwSet = new Set(DB.fw);
  const sigIndex = new Map();                                      // last token (sig hash) -> [lines]
  for (const l of DB.fw) { const k = l.slice(l.lastIndexOf('_') + 1); (sigIndex.get(k) || sigIndex.set(k, []).get(k)).push(l); }
  const rsaPre = new Set(DB.rsaPre);
  const knownBad = r => (DB.knownBad || []).some(p => p[0] === r.dec && p[1] === r.calc);

  let b = input;                                                   // working buffer (may be re-based to the Flash Descriptor)
  let fileEnd = b.length;
  const R = {                                                      // result
    ok: false, fileName: opts.name || '', fileSize: input.length, dbRev: DB.rev, messages: [], panels: [], tables: {}, notes: {}
  };
  const err = (t, show = true) => { if (show) R.messages.push({ level: 'err', text: t }); };
  const warn = (t, show = true) => { if (show) R.messages.push({ level: 'warn', text: t }); };
  const note = (t, show = true) => { if (show) R.messages.push({ level: 'note', text: t }); };

  /* ---- readers bound to the current buffer ---- */
  const u8 = o => (o >= 0 && o < b.length ? b[o] : 0);
  const u16 = o => (o >= 0 && o + 2 <= b.length ? b[o] | (b[o + 1] << 8) : 0);
  const u32 = o => (o >= 0 && o + 4 <= b.length ? (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0 : 0);
  const u32be = o => (o >= 0 && o + 4 <= b.length ? ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0 : 0);
  const str = (o, n) => {
    if (n <= 0) return '';
    if (n <= 64) { let s = ''; for (let i = 0; i < n; i++) s += String.fromCharCode(u8(o + i)); return s; }
    const e = Math.min(o + n, b.length); if (o < 0 || o >= e) return '';
    const parts = []; for (let i = o; i < e; i += 8192) parts.push(String.fromCharCode.apply(null, b.subarray(i, Math.min(i + 8192, e))));
    return parts.join('');
  };
  const cstr = (o, n) => str(o, n).replace(/\0+$/, '').replace(/^\0+/, '');
  const sub = (s, e) => b.subarray(Math.max(0, s), Math.max(0, Math.min(e, b.length)));
  const isFF = (s, e) => { for (let i = s; i < e; i++) if (b[i] !== 0xFF) return false; return true; };
  const isTag = (o, t) => { for (let i = 0; i < t.length; i++) if (u8(o + i) !== t.charCodeAt(i)) return false; return true; };
  const find = (pat, s, e) => {                                    // first index of byte-string pat in [s,e)
    s = Math.max(0, s || 0); e = Math.min(e == null ? b.length : e, b.length);
    const p0 = pat.charCodeAt(0), n = pat.length;
    outer: for (let i = b.indexOf(p0, s); i !== -1 && i + n <= e; i = b.indexOf(p0, i + 1)) {
      for (let j = 1; j < n; j++) if (b[i + j] !== pat.charCodeAt(j)) continue outer;
      return i;
    }
    return -1;
  };
  const re = (rx, s, e) => {                                       // regex on a latin1 view of [s,e), returns {start,end} absolute
    s = Math.max(0, s || 0); e = Math.min(e == null ? b.length : e, b.length);
    const txt = str(s, e - s), m = rx.exec(txt);
    return m ? { start: s + m.index, end: s + m.index + m[0].length } : null;
  };

  /* ---- manifest ($MAN/$MN2) ---- */
  const isManAt = p => b[p] === 0x86 && b[p + 1] === 0x80 && b[p + 11] === 0 && b[p + 12] === 0x24 &&
    ((b[p + 13] === 0x4D && b[p + 14] === 0x4E && b[p + 15] === 0x32) || (b[p + 13] === 0x4D && b[p + 14] === 0x41 && b[p + 15] === 0x4E));
  function manMatches(s, e) {                                      // all man_pat matches in [s,e): {start,end}
    const out = []; e = Math.min(e == null ? b.length : e, b.length);
    for (let p = b.indexOf(0x86, s || 0); p !== -1 && p + 16 <= e; p = b.indexOf(0x86, p + 1)) if (isManAt(p)) out.push({ start: p + 0xB, end: p + 16 });
    return out;
  }
  function readMan(o) {
    const ver = u32(o + 8), num = u32(o + 0x20);
    const rev = (ver === 0x10000 && num > 0 && num < 0x50) ? 0 : (ver === 0x10000 ? 1 : 2);
    const m = {
      off: o, rev, tag: str(o + 0x1C, 4), hdrLen: u32(o + 4) * 4, flags: u32(o + 0xC), ven: u32(o + 0x10), day: u8(o + 0x14), month: u8(o + 0x15), year: u16(o + 0x16),
      size: u32(o + 0x18) * 4, major: u16(o + 0x24), minor: u16(o + 0x26), hotfix: u16(o + 0x28), build: u16(o + 0x2A), svn: u32(o + 0x2C),
      keySize: u32(o + 0x78) * 4, expSize: u32(o + 0x7C) * 4
    };
    m.pv = m.flags & 1; m.debug = (m.flags >>> 31) & 1;
    if (rev === 0) { m.numModules = num; m.svn8 = u32(o + 0x30); m.vcn = u32(o + 0x34); }
    else m.meu = { major: u16(o + 0x30), minor: u16(o + 0x32), hotfix: u16(o + 0x34), build: u16(o + 0x36) };
    m.date = hx(m.year, 4) + '-' + hx(m.month, 2) + '-' + hx(m.day, 2);
    return m;
  }
  function rsaBlock(m) {
    const ko = m.off + 0x80, key = sub(ko, ko + m.keySize), sigO = ko + m.keySize + m.expSize;
    return { key, keyHash: getHash(key, 0x20), sig: sub(sigO, sigO + m.keySize), sigHash: getHash(sub(sigO, sigO + m.keySize), 0x20), exp: u32(ko + m.keySize) };
  }
  function rsaValid(m) {                                           // -> {ok, dec, calc, crashed}
    const rb = rsaBlock(m), data = new Uint8Array(0x80 + Math.max(0, m.size - m.hdrLen));
    data.set(sub(m.off, m.off + 0x80)); data.set(sub(m.off + m.hdrLen, m.off + m.size), 0x80);
    const pkey = leBig(rb.key), sign = leBig(rb.sig);
    if (pkey === 0n || m.keySize === 0) return (rb.exp === 0 && sign === 0n) ? { ok: true, dec: 0, calc: 0, crashed: false } : { ok: false, dec: 0, calc: 0, crashed: true };
    try {
      const dec = modPow(sign, BigInt(rb.exp), pkey).toString(16).toUpperCase().padStart(m.keySize * 2, '0');
      if (m.tag === '$MAN' && m.keySize === 0x100) { const c = hexOf(sha1(data)); const d = dec.slice(-40); return { ok: c === d, dec: d, calc: c, crashed: false }; }
      if (m.tag === '$MN2' && m.keySize === 0x100) { const c = hexOf(sha256(data)); const d = dec.slice(-64); return { ok: c === d, dec: d, calc: c, crashed: false }; }
      const r = pssVerify(dec, data, m.keySize === 0x200 ? 0x200 : 0x180, sha384);   // 0x200: RSA-4096 SSA-PSS (CSME 18+)
      if (!r) return { ok: false, dec: 0, calc: 0, crashed: true };
      return { ok: r.dec === r.calc, dec: r.dec, calc: r.calc, crashed: false };
    } catch (e) { return { ok: false, dec: 0, calc: 0, crashed: true }; }
  }

  /* ---- $CPD ---- */
  function cpdHdr(o) {
    const ver = u8(o + 8), hl = ver === 1 ? 0x10 : 0x14;
    let n = u32(o + 4), end = o + hl + n * 0x18, extra = 0;           // cpd_entry_num_fix
    while (extra <= 5) { let z = true; for (let i = 0; i < 0x18; i++) if (u8(end + i) !== 0) { z = false; break; } if (!z) break; end += 0x18; extra++; }
    return { off: o, ver, hdrSize: hl, num: n + (extra > 5 ? 0 : extra), name: cstr(o + 0xC, 4) };
  }
  function cpdEntries(o) {
    const h = cpdHdr(o), out = [];
    for (let i = 0; i < h.num; i++) {
      const eo = o + h.hdrSize + i * 0x18, oa = u32(eo + 0xC), off = oa & 0x1FFFFFF, huff = (oa >>> 25) & 1;
      out.push({ name: cstr(eo, 12), off: o + off, rel: off, huff, size: u32(eo + 0x10) });
    }
    return { hdr: h, entries: out };
  }
  function cpdEnd(o, align) {                                      // cpd_size_calc
    const { entries } = cpdEntries(o); let last = 0, end = 0;
    for (const e of entries) if (e.rel > last) { last = e.rel; end = e.rel + e.size; }
    const a = end % align; return o + end + align - a;
  }
  function cpdSizeRaw(o) {                                         // max $CPD entry end (no alignment)
    const { entries } = cpdEntries(o); let last = 0, end = 0;
    for (const e of entries) if (e.rel > last) { last = e.rel; end = e.rel + e.size; }
    return end;
  }
  function cpdPartSize(o) {                                        // cse_part_inid: PartitionSize via CSE_Ext_03/16
    const h = cpdHdr(o); if (!isTag(o, '$CPD')) return 0;
    const ms = o + h.hdrSize + h.num * 0x18, mn = readMan(ms); if (mn.tag !== '$MN2') return 0;
    let step = 0;
    for (let i = 0; i <= 10; i++) {
      const t = u32(ms + mn.hdrLen + step);
      if (t === 3 || t === 0x16) return u32(ms + mn.hdrLen + step + 0xC);
      const sz = u32(ms + mn.hdrLen + step + 4); if (!sz) return 0; step += sz;
    }
    return 0;
  }
  function cpdChecksumOk(o) {
    const h = cpdHdr(o), len = h.hdrSize + h.num * 0x18, d = sub(o, o + len);
    if (h.ver === 1) { let s = 0; for (let i = 0; i < d.length; i++) s += d[i]; s -= d[0xB]; return d[0xB] === ((0x100 - (s & 0xFF)) & 0xFF); }
    const c = new Uint8Array(d); c.fill(0, 0x10, 0x14);
    let crc = 0xFFFFFFFF; for (let i = 0; i < c.length; i++) { crc ^= c[i]; for (let k = 0; k < 8; k++) crc = (crc >>> 1) ^ (0xEDB88320 & -(crc & 1)); }
    return ((crc ^ 0xFFFFFFFF) >>> 0) === u32(o + 0x10);
  }
  // Stage 1 of ext_anl: module names + fptemp info, for a $MN2 match
  function cpdBefore(startMan) {                                   // scan backwards for $CPD (max $CPD 0x2000)
    for (let off = startMan + 2; off > startMan + 2 - 0x201D; off -= 4) if (off - 1 >= 0 && isTag(off - 1, '$CPD')) return off - 1;
    return -1;
  }
  function stage1(startMan) {
    const co = cpdBefore(startMan), r = { names: [], fptemp: [false, -1, -1], cpd: co };
    if (co < 0) return r;
    for (const e of cpdEntries(co).entries) {
      r.names.push(e.name);
      const empty = e.off >= fileEnd || isFF(e.off, e.off + e.size);
      if (e.name === 'fptemp' && !empty) r.fptemp = [true, e.off, e.off + e.size];
    }
    return r;
  }

  /* ---- CSE extensions: the subset MEA needs for info (0x03/0x0C/0x0F/0x16/0x23/0x32) ---- */
  function extAnalysis(startMan, ctx) {                            // ctx: {variant, major, minor, hotfix, build, year, month, variantP, meuMajor}
    const out = { vcn: -1, pname: '', arb: 0, fwType: '', fwSku: ['', ''], nvm: '', ext12: { skuc: [], sku1: ['', ''], lbg: 0, sku2: 0 }, ext50: ['UNK', 'XX'], oemConfig: false, oemSigned: false, cpd: -1, psize: -1, found: [], errs: [] };
    const co = cpdBefore(startMan); out.cpd = co; if (co < 0) return out;
    const mn = readMan(startMan - 0x1B), isMn2 = mn.tag === '$MN2';
    const key384 = isMn2 && mn.keySize === 0x180;
    const { entries } = cpdEntries(co);
    const { variant, major, minor, hotfix, build, year, month, variantP } = ctx, meuMaj = ctx.meuMajor;
    const alpha12 = variant === 'CSME' && major === 12 && minor === 0 && hotfix === 0 && build >= 7000 && year < 0x2018 && month < 0x8;
    for (const e of entries) {
      const empty = e.off >= fileEnd || isFF(e.off, e.off + e.size);
      if (e.name === 'fitc.cfg' && !empty) out.oemConfig = true;
      if (e.name === 'oem.key' && !empty && !(u8(e.off) === 0xCB && u8(e.off + 1) === 0xBC)) out.oemSigned = true;
    }
    for (const e of entries) {
      const isMan = e.name.includes('.man'), isMet = e.name.includes('.met');
      if (!isMan && !isMet) continue;
      if (!isMan) continue;                                        // info extensions live in the manifest of the partition
      let eo = e.off + (isMn2 ? mn.hdrLen : 0), loops = 0;
      const ee = e.off + e.size;
      while (loops++ < 100) {
        const tag = u32(eo), size = tag === 0x544F4F46 ? u32(eo + 8) : u32(eo + 4);
        if (!EXT_TAGS.includes(tag)) { out.errs.push('Unknown CSE Extension 0x' + hx(tag, 2) + ' at ' + co.toString(16)); }
        if (size === 0) break;
        const gsc = (variant === 'GSC' && (major === 100 || major === 101)) || ((variantP === 'PMC' || variantP === 'OROM') && (meuMaj === 100 || meuMaj === 101));
        let r15 = false, r12 = false, r5 = false;
        if (gsc) r15 = REVGSC.has(tag);
        else if ((variant === 'CSME' && (major === 15 || major === 16)) || (variant === 'CSSPS' && major === 6) || (variantP === 'PMC' && [150, 160].includes(ctx.major)) || (variantP === 'PCHC' && [15, 16].includes(ctx.major)) || key384) r15 = REV15.has(tag);
        else if ((variant === 'CSME' && major === 12 && !alpha12) || (variant === 'CSME' && (major === 13 || major === 14))) r12 = REV12.has(tag);
        else if ((variant === 'CSSPS' && major === 5) || (variant === 'CSSPS' && major === 4 && minor === 4) || (variant === 'CSSPS' && major === 5 && minor === 0 && hotfix === 3)) r5 = REVSPS5.has(tag);
        const hdrR2 = r15 || r12 || r5;
        out.found.push(tag);
        if (tag === 0x3) {
          out.pname = cstr(eo + 8, 4); out.psize = u32(eo + 0xC);
          out.vcn = u32(eo + (r15 ? 0x40 : 0x30));
        } else if (tag === 0xC) {
          const caps = u32(eo + 8), lo = u32(eo + 0x28);          // FWSKUAttrib: SKUType bits 4-6, Workstation bit 7, SKUPlatform bits 10-11
          const skuType = (lo >>> 4) & 7, lbg = (lo >>> 7) & 1, skuPlat = (lo >>> 10) & 3;
          const skuc = []; for (let i = 0; i < 32; i++) if ((caps >>> i) & 1) skuc.push(SKUC[i] || 'Unknown (' + i + ')');
          out.ext12 = { skuc, sku1: EXT12_FW_SKU[skuType] || ['Unknown', 'UNK'], lbg, sku2: skuPlat };
        } else if (tag === 0xF) {
          if (out.pname === '') out.pname = cstr(eo + 8, 4);
          if (out.vcn === -1) out.vcn = u32(eo + 0xC);
          out.arb = u32(eo + 0x20);
          if (hdrR2) {
            const t = u8(eo + 0x24) & 7, s = u8(eo + 0x25) & 7, n = u32(eo + 0x26) & 3;
            out.fwType = EXT15_FW_TYPE[t] || 'Unknown'; out.fwSku = EXT15_FW_SKU[s] || ['Unknown', 'UNK']; out.nvm = EXT15_NVM[n] || 'Unknown';
          }
        } else if (tag === 0x16) {
          out.psize = u32(eo + 0xC); if (out.pname === '') out.pname = cstr(eo + 8, 4);
        } else if (tag === 0x23) {
          out.pname = cstr(eo + 8, 4); out.vcn = u32(eo + 0xC); out.arb = u32(eo + 0x10);
        } else if (tag === 0x32) {
          out.ext50 = [cstr(eo + 8, 2), cstr(eo + 0xA, 2)];
        }
        eo += size;
        if (eo >= ee || eo + 8 > b.length) break;
      }
    }
    return out;
  }

  /* ---- Flash Descriptor ---- */
  const fd = { exist: false, start: 0, end: 0, ich: false, size: 0, cut: false, count: 0, me: null, bios: null, pdr: null, devexp: null };
  function fdScan() {
    const hits = [];
    for (let p = b.indexOf(0x5A); p !== -1 && p + 192 <= b.length; p = b.indexOf(0x5A, p + 1)) {
      if (b[p + 1] === 0xA5 && b[p + 2] === 0xF0 && b[p + 3] === 0x0F && b[p + 4] >= 1 && b[p + 4] <= 0x10) { let ok = true; for (let i = 176; i < 192; i++) if (b[p + i] !== 0xFF) { ok = false; break; } if (ok) hits.push(p); }
    }
    return hits;
  }

  /* ============ detect firmware manifest ============ */
  const isMeFile = !(u8(8) === 0x5F && str(8, 8) === '_AMIPFAT');
  if (!isMeFile) { err('Detected AMI BIOS Guard (PFAT) protected image, prior extraction required.'); return R; }
  if (b.length >= 16 && fromHex('3459EF992278C44983A450C1AFBCBE00').every((v, i) => b[i] === v)) { err('Detected Intel (CS)SPS Capsule multi image, format is not supported.'); return R; }

  let startMan = -1, endMan = -1, isOrom = false;
  const matches = manMatches(0, b.length);
  for (const m of matches) {
    const s = m.start, e = m.end;
    const r4 = (rx) => re(rx, Math.max(0, e - 0x4020), Math.max(0, e - 0x20));
    const p01 = str(e + 0x264, 2), p02 = str(e + 0x266, 2), p03 = str(e + 0x28C, 7), p04 = str(e + 0x2DC, 11), p05 = str(e + 0x270, 7), p06 = str(e + 0x33C, 4);
    const p08 = r4(/FTPR\.man\x00{4}[\s\S]{2}\x00{2}[\s\S]{2}\x00{6}[\s\S]{19}\x00{5}/), p09 = r4(/OROM\.man\x00{4}[\s\S]{2}\x00{2}[\s\S]{2}\x00{6}[\s\S]{19}\x00{5}/);
    const p10 = r4(/grtos\.met\x00{3}[\s\S]{2}\x00{2}[\s\S]{2}\x00{6}[\s\S]{19}\x00{5}/), p11 = r4(/RBEP\.man\x00{4}[\s\S]{2}\x00{2}[\s\S]{2}\x00{6}[\s\S]{19}\x00{5}/);
    let cpdPart = false;
    if (b[0] === 0x24 && str(0, 4) === '$CPD' && [1, 2].includes(u8(8)) && u8(9) === 1 && [0x10, 0x14].includes(u8(10))) {
      const nm = str(0xC, 4); cpdPart = ['PMCP', 'PCOD', 'PCHC', 'SPHY', 'PPHY', 'PHYP', 'NPHY'].includes(nm);
    }
    startMan = s; endMan = e;
    if (p01 + p02 === 'FTPR' || (p01 + p05 + p06 === 'OP$MMEBUP\0\0\0\0') || p03 === 'BRINGUP' || p04 === 'EpsRecovery' || p04.slice(0, 11) === 'EpsFirmware' ||
      (p05 + p06 === '$MMEBUP$MMX') || (p08 && !p10) || (p11 && !p10) || p09 || cpdPart) { if (p09) isOrom = true; break; }
    startMan = -1; endMan = -1;
  }
  if (startMan === -1) { R.notes.noFirmware = true; R.messages.push({ level: 'note', text: 'File does not contain Intel Engine/Graphics/Independent Firmware.' }); return R; }

  /* ---- Flash Descriptor: re-base buffer like MEA does ---- */
  const fdHits = fdScan();
  fd.count = fdHits.length;
  const rgnBase = { v: 0 };
  if (fdHits.length) {
    const fs = fdHits[0], fcba = u8(fs + 4) * 0x10;
    fd.exist = true; fd.ich = fcba === 0x10;
    fd.start = fs - (fd.ich ? 0 : 0x10); const fdEnd = fs + 192; fd.end = fdEnd - 0xBC;
    const nc = ((u32(fd.end) >>> 8) & 3) + 1, isl = u8(fd.end + 7), den = u8(fd.start + fcba);
    const m1 = isl >= 0x13 ? 0xF : 0x7, sh2 = isl >= 0x13 ? 4 : 3;
    fd.size = COMP[den & m1] || 0; if (nc === 2) fd.size += COMP[den >> sh2] || 0;
    const rcip = str(0, 4) === '$CPD' && str(0xC, 4) === 'RCIP';
    if (startMan && fd.start < startMan && startMan < fd.start + fd.size && fileEnd !== fd.size && !rcip) {
      b = b.subarray(fd.start, fd.start + fd.size); fileEnd = b.length; rgnBase.v = fd.start;
      startMan -= fd.start; endMan -= fd.start;
      const s0 = fd.start; fd.start = 0; fd.end = fd.ich ? 4 : 0x14; R.notes.fdRebase = [s0, s0 + fd.size];
      note('Adjusted buffer to Flash Descriptor 0x' + hx(s0) + ' - 0x' + hx(s0 + fd.size) + '.');
    }
    for (let i = 1; i < fdHits.length; i++) if (fdHits[i] > fdHits[0] && fdHits[i] <= fdHits[0] + 0x1000) fd.count--;
    fd.cut = b.length - fd.start < fd.size;
    if (fd.cut) err('Firmware is incomplete/corrupted, expected 0x' + hx(fd.size) + ' not 0x' + hx(b.length - fd.start) + '.', false);
    const rb = fd.end + (fd.ich ? 0x3C : 0x2C), rg = i => { const base = u16(rb + i * 4), lim = u16(rb + i * 4 + 2); return lim ? { start: base * 0x1000 + fd.start, size: (lim + 1 - base) * 0x1000, exist: base * 0x1000 + fd.start < fileEnd } : null; };
    fd.bios = rg(1); fd.me = rg(2); fd.pdr = rg(4); fd.devexp = rg(5);
  }
  const fdMe = !!(fd.me && fd.me.exist);

  /* ============ CSE Layout Table 18+ (CSME 18+/MTL+, PR #70) ============ */
  const crc32 = u8a => { let c = ~0; for (let i = 0; i < u8a.length; i++) { c ^= u8a[i]; for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xEDB88320 & -(c & 1)); } return (~c) >>> 0; };
  const P_MAXV = 0xFFFFFFFF;
  let lt18 = null;
  {
    const lim = Math.min(b.length, 0x1000 + (fd.exist ? fd.start : 0) + 0x1000);
    for (let q = (fd.exist ? fd.start : 0) + 0x10; q < lim && !lt18; q += 4) {
      const sz = u16(q), fl = u8(q + 2), rs = u8(q + 3);
      if (![0x58, 0x60].includes(sz) || fl > 1 || rs !== 0) continue;
      const o = q - 0x10, pt = new Uint8Array(sz - 4 + 4);                  // pointers: Size/Flags/Reserved + 0 checksum + entries
      pt.set(sub(q, q + 4)); pt.set(sub(q + 8, q + sz), 8);
      const chk = u32(q + 4);
      if (crc32(pt) !== chk) continue;
      const nm = ['Data', 'Boot 1', 'Boot 2', 'Boot 3', 'RSVD 1', 'RSVD 2', 'RSVD 3', 'ELog', 'UTOK', 'FLOG', 'FLOG2'], ent = [];
      for (let i = 0; i < (sz - 8) / 8; i++) { const off = u32(o + 0x18 + i * 8), size = u32(o + 0x1C + i * 8), na = off === 0 || off === P_MAXV || size === 0 || size === P_MAXV; ent.push([nm[i], off, size, na]); }
      lt18 = { off: o, size: sz, redundant: fl & 1, crc: chk, entries: ent };
    }
  }

  /* ============ $FPT ============ */
  let rgnExist = false, pBase = 0, fptStart = 0, fptPatBgn = 0, fptPatEnd = 0, fptVersion = -1, fptLength = -1, fptCount = 0, fptHdr = null;
  const fptParts = [], pStore = [];
  let mfsPart = null, mfsbPart = null, efsPart = null;
  let romb = false, oprFound = false, rbep = false, mfsFound = false, mfsbFound = false, efsFound = false, fitcFound = false, cdmdFound = false, utok = false, oemp = false;
  let pOffsetLast = 0, pEndLast = 0, engEnd = 0xFFFFFFFF, pOffsetMin = 0xFFFFFFFF, oldMn2 = null;
  const P_MAX = 0xFFFFFFFF;
  const s1 = stage1(startMan);
  const fptemp = s1.fptemp[0];
  {
    const scanS = fdMe ? fd.me.start : 0, scanE = fdMe ? fd.me.start + fd.me.size : b.length, found = [];
    for (let p = b.indexOf(0x24, scanS); p !== -1 && p + 8 <= scanE; p = b.indexOf(0x24, p + 1)) {
      if (b[p + 1] === 0x46 && b[p + 2] === 0x50 && b[p + 3] === 0x54 && b[p + 4] >= 1 && b[p + 4] <= 0x7F && !b[p + 5] && !b[p + 6] && !b[p + 7]) {
        if (fptemp && p < s1.fptemp[2] && p >= s1.fptemp[1]) continue;     // fptemp false positive
        found.push(p);
      }
    }
    if (found.length) {
      rgnExist = true; fptCount = found.length; fptPatBgn = found[0]; fptPatEnd = fptPatBgn + 4;
      const ver8 = u8(fptPatBgn + 8), crc2 = u16(fptPatBgn + 0x16);
      let is21 = false;
      if (ver8 === 0x21) { is21 = true; fptVersion = 0x21; }
      else if (ver8 === 0x20 && crc2 !== 0 && crc2 !== 0xFFFF) { is21 = true; fptVersion = 0x21; }
      else if (ver8 === 0x10 || ver8 === 0x20) { fptVersion = ver8; } else { is21 = true; fptVersion = ver8; }
      fptHdr = { num: u32(fptPatBgn + 4), hdrVer: ver8, entryVer: u8(fptPatBgn + 9), hdrLen: u8(fptPatBgn + 0xA), is21, fit: { major: u16(fptPatBgn + 0x18), minor: u16(fptPatBgn + 0x1A), hotfix: u16(fptPatBgn + 0x1C), build: u16(fptPatBgn + 0x1E) } };
      fptHdr.chk = is21 ? u32(fptPatBgn + 0x14) : u8(fptPatBgn + 0xB);
      fptLength = fptHdr.hdrLen;
      fptStart = fptPatBgn === 0 ? 0 : fptPatBgn - 0x10;
      if (((fd.exist && fd.devexp && str(fd.devexp.start, 4) === '$FPT') && [0x20, 0x21].includes(fptVersion) && fptLength === 0x20)) fptStart = fptPatBgn;
      else if (isFF(fptPatBgn - 0x1000 + 0x48, fptPatBgn - 0xFA8 + 0x10) && (() => { for (let i = 0; i < 0x48; i++) if (u8(fptPatBgn - 0x1000 + i) !== 0) return false; return true; })()) fptStart = fptPatBgn;
      else if (fptVersion === 0x10 && fptLength === 0x20) fptStart = fptPatBgn;
      pBase = fptStart;                                              // base of FPT partition offsets (may differ from fptStart, see below)
      if (fptStart !== fptPatBgn && fptPatBgn - fptStart === 0x10) {     // verify against $CPD tags, FPT may start at the region start without ROM-Bypass
        let hit0 = 0, hit1 = 0;
        for (let i = 0, st = fptPatBgn + 0x20; i < fptHdr.num && i < 64; i++, st += 0x20) {
          const o = u32(st + 8), z = u32(st + 0xC);
          if (o === 0xFFFFFFFF || o === 0 || z === 0 || z === 0xFFFFFFFF) continue;
          if (isTag(fptStart + o, '$CPD')) hit0++;
          if (isTag(fptStart + 0x10 + o, '$CPD')) hit1++;
        }
        let a0 = 0, a1 = 0;                                            // page-aligned entries only (MFS, EFS, logs...), their offsets are multiples of 0x1000
        for (let i = 0, st = fptPatBgn + 0x20; i < fptHdr.num && i < 64; i++, st += 0x20) {
          const o = u32(st + 8), z = u32(st + 0xC);
          if (o === 0xFFFFFFFF || o === 0 || z < 0x1000 || z === 0xFFFFFFFF || o % 0x1000 || z % 0x1000) continue;
          if ((fptStart + o) % 0x1000 === 0) a0++;
          if ((fptStart + 0x10 + o) % 0x1000 === 0) a1++;
        }
        if ((hit0 === 0 && hit1 > 0) || (a0 === 0 && a1 > 0)) pBase = fptStart + 0x10;
      }
      let step = fptPatBgn + 0x20;
      for (let i = 0; i < fptHdr.num && i < 64; i++, step += 0x20) {
        const nameRaw = str(step, 4), owner = str(step + 4, 4), off = u32(step + 8), size = u32(step + 0xC), flags = u32(step + 0x1C);
        const type = flags & 0x7F, valid = (flags >>> 24) & 0xFF;
        const offSpi = pBase + off; pOffsetMin = Math.min(off, pOffsetMin);
        const isCpd = isTag(offSpi, '$CPD'), cpdN = cstr(offSpi + 0xC, 4);
        let name;
        if (nameRaw === '\xFF\xFF\xFF\xFF' || nameRaw === '\0\0\0\0') name = '';
        else if (nameRaw.charCodeAt(0) === 0xE0 && nameRaw.charCodeAt(1) === 0x15) name = 'E0150020';
        else if (isCpd && nameRaw !== 'FTUP') name = cpdN;
        else name = nameRaw.replace(/\0+$/, '');
        const empty = off === 0xFFFFFFFF || off === 0 || size === 0 || (size !== 0xFFFFFFFF && (offSpi >= b.length || isFF(offSpi, Math.min(offSpi + size, b.length))));
        fptParts.push({ name, owner: owner === '\xFF\xFF\xFF\xFF' || owner === '\0\0\0\0' ? '' : owner.replace(/\0+$/, ''), off, size, start: offSpi, end: offSpi + size, type: P_TYPE[type] || 'Unknown', valid: valid !== 0xFF, empty });
        pStore.push([name, offSpi, size]);
        if (name === 'ROMB' && !empty) romb = true;
        if ((name.startsWith('OPR') || name.startsWith('COD1')) && !empty) oprFound = true;
        if (name === 'RBEP' && !empty) rbep = true;
        if ((name === 'MFS' || name === 'AFSP') && !empty) { mfsFound = true; mfsPart = { name, start: offSpi, size }; }
        if (name === 'MFSB' && !empty) { mfsbFound = true; mfsbPart = { name, start: offSpi, size }; }
        if (name === 'EFS' && !empty) { efsFound = true; efsPart = { name, start: offSpi, size }; }
        if (name === 'FITC' && !empty) fitcFound = true;
        if (name === 'CDMD' && !empty) cdmdFound = true;
        if ((name === 'UTOK' || name === 'STKN') && !empty && offSpi < fileEnd && !isFF(offSpi, offSpi + 0x10)) utok = true;
        if (name === 'OEMP' && !empty && offSpi < fileEnd && !isFF(offSpi, offSpi + 0x10) && !(u8(offSpi) === 0xCB && u8(offSpi + 1) === 0xBC)) oemp = true;
        if (offSpi > 0 && offSpi < P_MAX && size > 0 && size < P_MAX) engEnd = offSpi + size; else engEnd = P_MAX;
        if (pOffsetLast < offSpi && offSpi < P_MAX) { pOffsetLast = offSpi; pEndLast = engEnd; }
      }
      if (fptCount <= 2) {                                          // adjust manifest to Recovery/Operational partition
        for (const pr of pStore) {
          if (['FTPR', 'RCVY', 'OPR1', 'OPR', 'COD1'].includes(pr[0]) || (pr[0] === 'CODE')) {
            if (pr[1] + pr[2] <= fileEnd) {
              const mm = manMatches(pr[1], pr[1] + pr[2])[0];
              if (mm) { oldMn2 = startMan - 0x1B; startMan = mm.start; endMan = mm.end; }
            }
          }
        }
      } else { mfsFound = false; mfsbFound = false; }
    }
  }
  const fptFinal = fptParts;

  /* ============ manifest info ============ */
  const mn = readMan(startMan - 0x1B);
  let { major, minor, hotfix, build } = mn;
  let svn = mn.svn, vcn = mn.rev === 0 && mn.vcn !== undefined ? mn.vcn : -1;
  const year = mn.year, month = mn.month, day = mn.day, date = mn.date;
  const rb = rsaBlock(mn);
  let rsaKeyHash = rb.keyHash, rsaSigHash = rb.sigHash;

  /* ---- variant ---- */
  function getVariant(m, mStart, mEnd, keyHash, dateT, ver) {
    let variant = 'Unknown', varRsaDb = true;
    const yr = dateT[0], maj = ver[0], mi = ver[1];
    if (DB.rsa[keyHash]) variant = DB.rsa[keyHash][0];
    if (keyHash === '86C0E5EF0CFEFF6D810D68D83D8C6ECB68306A644C03C0446B646A3971D37894' && maj >= 6 && maj <= 10) variant = 'ME';
    else if (keyHash === '86C0E5EF0CFEFF6D810D68D83D8C6ECB68306A644C03C0446B646A3971D37894' && maj >= 0 && maj <= 2) variant = 'TXE';
    if (variant.startsWith('Unknown') || variant.startsWith('TBD')) {
      if (variant === 'Unknown') varRsaDb = false;
      const st = stage1(mStart), names = st.names, isMeu = !!m.meu, mm = m.meu ? m.meu.major : -1, mnm = m.meu ? m.meu.minor : -1;
      if (names.length) {
        for (const mod of names) {
          if (mod === 'fwupdate') variant = 'CSME';
          else if (['bup_rcv', 'sku_mgr', 'manuf'].includes(mod)) variant = 'CSSPS';
          else if (mod.startsWith('dkl') && maj === 10 && isMeu && mm === 13) variant = 'PHYSLKF';
          else if (mod.startsWith('dkl') && [11, 0].includes(maj) && isMeu && mm === 100) variant = 'PHYDG1';
          else if (mod.startsWith('PCIE') && [11, 0].includes(maj) && isMeu && mm === 101) variant = 'PHYDG2';
          else if (mod === 'gen4_i' && [13, 14].includes(maj) && isMeu && mm === 16) variant = 'PHYNADP';
          else if (mod === 'SNPMULTI' && maj === 13 && isMeu && mm === 16) variant = 'PHYSADP';
          else if (mod === 'nphy' && [9, 7].includes(maj) && isMeu && mm === 13) variant = 'PHYNICP';
          else if (mod === 'nphy' && [16, 15, 11].includes(maj) && isMeu && mm === 15) variant = 'PHYNTGP';
          else if (mod === 'pphy' && [12, 14, 11].includes(maj) && isMeu && mm === 15) variant = 'PHYPTGP';
          else if (mod === 'pphy' && maj === 12 && isMeu && mm === 0) variant = 'PHYPEBG';
          else if (mod === 'pphy' && [12, 0].includes(maj)) variant = 'PHYPCMP';
          else if (mod === 'IntelRec' && maj === 16) variant = 'PCHCADP';
          else if (mod === 'IntelRec' && maj === 1800) variant = 'PCHCMTL';   // CSME 18+ (x100 versioning)
          else if (mod === 'IntelRec' && maj === 1900) variant = 'PCHCARL';   // PR #70 spells this 'PCHARL' (typo, DB key is PCHCARL)
          else if (mod === 'IntelRec' && maj === 2000) variant = 'PCHCLNL';
          else if (mod === 'IntelRec' && maj === 2100) variant = 'PCHCPTL';
          else if (mod === 'IntelRec' && maj === 15 && isMeu && mnm === 40) variant = 'PCHCMCC';
          else if (mod === 'IntelRec' && maj === 15 && isMeu && mnm === 0) variant = 'PCHCTGP';
          else if (mod === 'IntelRec' && maj === 14 && mi === 5) variant = 'PCHCCMPV';
          else if (mod === 'IntelRec' && maj === 14 && mi === 0) variant = 'PCHCCMP';
          else if (mod === 'IntelRec' && maj === 13 && mi === 30) variant = 'PCHCLKF';
          else if (mod === 'IntelRec' && maj === 13 && mi === 5) variant = 'PCHCJSP';
          else if (mod === 'IntelRec' && maj === 13 && mi === 0) variant = 'PCHCICP';
          else if (mod === 'PMCC000' && ([300, 30, 3232].includes(maj) || (maj < 30 && yr <= 0x2017))) variant = 'PMCCNP';
          else if (mod === 'PMCC000' && maj === 133) variant = 'PMCLKF';
          else if (mod === 'PMCC000' && [135, 130].includes(maj) && isMeu && mnm === 50) variant = 'PMCJSP';
          else if (mod === 'PMCC000' && [400, 130].includes(maj)) variant = 'PMCICP';
          else if (mod === 'PMCC000' && maj === 140 && isMeu && mnm === 5) variant = 'PMCCMPV';
          else if (mod === 'PMCC000' && maj === 140) variant = 'PMCCMP';
          else if (mod === 'PMCC000' && maj === 150) variant = 'PMCTGP';
          else if (mod === 'PMCC000' && maj === 154) variant = 'PMCMCC';
          else if (mod === 'PMCC000' && maj === 160) variant = 'PMCADP';
          else if (mod === 'PMCC000' && maj === 1800) variant = 'PMCMTL';
          else if (mod === 'PMCC000' && maj === 1900) variant = 'PMCARL';
          else if (mod === 'PMCC000' && maj === 2000) variant = 'PMCLNL';
          else if (mod === 'PMCC000' && maj === 2100) variant = 'PMCPTL';
          else if (mod === 'PMCC000' && maj === 1 && !isMeu) variant = 'PMCWTL';
          else if (mod === 'PMCC000' && maj === 14) variant = 'PMCIDV';
          else if (mod === 'PMCC002') variant = 'PMCAPLA';
          else if (mod === 'PMCC003') variant = 'PMCAPLB';
          else if (mod === 'PMCC004') variant = 'PMCGLKA';
          else if (mod === 'PMCC005') variant = 'PMCBXTC';
          else if (mod === 'PMCC006') variant = 'PMCGLKB';
          else if (mod === 'gfx_srv' || mod === 'chassis') variant = 'GSC';
          else if (mod.startsWith('PCOD') && isMeu && mm === 100) variant = 'PMCDG1';
          else if (mod.startsWith('PCOD') && isMeu && [4, 2].includes(maj) && mm < 17) variant = 'PMCDG2';   // legacy DG2, avoid new-gen PMC collisions
          else if (mod.startsWith('PCOD') && isMeu && mm === 101) variant = 'PMCDG2';
          else if (mod === 'VBT' && maj === 19) variant = 'OROMDG1';
          else if (mod === 'VBT' && maj === 20) variant = 'OROMDG2';
          else if (mod === 'VBT') variant = 'OROM';
        }
        const unk = () => variant.startsWith('Unknown') || variant.startsWith('TBD');
        // CSME 18+ has no FTPR 'fwupdate' module: RBEP/NFTP/FTPR .man owner marker carries the engine version
        if (unk() && maj >= 11 && /(RBEP|NFTP|FTPR)\.man/.test(str(Math.max(0, mStart - 0x4200), Math.min(mEnd, b.length) - Math.max(0, mStart - 0x4200)))) variant = 'CSME';
        // New-gen IUP identification via CPD partition name (x100 versions)
        if (unk()) {
          let cb = -1; for (let q = mEnd; q >= Math.max(0, mStart - 0x5000); q--) if (b[q] === 0x24 && b[q + 1] === 0x43 && b[q + 2] === 0x50 && b[q + 3] === 0x44) { cb = q; break; }
          const pn = cb === -1 ? '' : str(cb + 0xC, 4), gi = [1800, 1900, 2000, 2100].indexOf(maj), g2 = [18, 19, 20, 21].indexOf(maj);
          if (['PMCP', 'PCOD'].includes(pn) && gi !== -1) variant = ['PMCMTL', 'PMCARL', 'PMCLNL', 'PMCPTL'][gi];
          else if (['PCHC', 'SOCC'].includes(pn) && gi !== -1) variant = ['PCHCMTL', 'PCHCARL', 'PCHCLNL', 'PCHCPTL'][gi];
          else if (['NPHY', 'SPHY', 'SSPH'].includes(pn) && g2 !== -1) variant = 'PHY' + pn[0] + ['MTL', 'ARL', 'LNL', 'PTL'][g2];
        }
        if ((variant.startsWith('Unknown') || variant.startsWith('TBD')) && ((maj === 4 && mi === 0) || (maj === 3 && mi === 0))) variant = 'CSTXE';
      } else if (str(mEnd + 0x270 + 0x80, 4) === '$MME') variant = 'TXE';
      else if (re(/\$SKU\x03\x00\x00\x00\x2F\xE4\x01\x00/, 0, b.length) || re(/\$SKU\x03\x00\x00\x00\x08\x00\x00\x00/, 0, b.length)) variant = 'SPS';
    }
    return { variant, varRsaDb };
  }
  const vr = getVariant(mn, startMan, endMan, rsaKeyHash, [year, month, mn.day], [major, minor, hotfix, build]);
  let variant = vr.variant; const varRsaDb = vr.varRsaDb;
  let [variantP, variantFw] = variantText(variant);
  if (variant.startsWith('TBD') || variant === 'Unknown') { variantP = variant; variantFw = variant; }

  /* (CS)SPS EXTR: merge FTPR + OPR signatures */
  let spsExtrIgnore = false;
  if (!varRsaDb) err('Unknown ' + variant + ' ' + major + '.' + minor + ' RSA Public Key [' + rsaKeyHash + '].');
  if ([0x41002, 0x91118700, 0x91119700].includes(u32(startMan - 0x1B + 8)))
    note('Post-Quantum Cryptography (' + ({ 0x41002: 'RSA + XMSS', 0x91118700: 'RSA + LMS (H15)', 0x91119700: 'RSA + LMS (H20)' })[u32(startMan - 0x1B + 8)] + ') detected at Manifest!');

  const man = readMan(startMan - 0x1B);                            // final manifest (after FPT recovery fix)
  ({ major, minor, hotfix, build } = man);
  svn = man.svn; vcn = man.rev === 0 && man.vcn !== undefined ? man.vcn : -1;
  const rb2 = rsaBlock(man); rsaKeyHash = rb2.keyHash; rsaSigHash = rb2.sigHash;
  if ((variant === 'SPS' || variant === 'CSSPS') && oprFound && oldMn2 != null) {
    const old = readMan(oldMn2), rbo = rsaBlock(old);
    const merged = rbo.sig.length && rb2.sigHash !== rbo.sigHash ? (() => { const m = new Uint8Array(rbo.sig.length + rb2.sig.length); m.set(rbo.sig); m.set(rb2.sig, rbo.sig.length); return m; })() : rb2.sig;
    const recVer = sub(oldMn2 + 0x24, oldMn2 + 0x2C), oprVer = sub(startMan - 0x1B + 0x24, startMan - 0x1B + 0x2C);
    const same = recVer.every((v, i) => v === oprVer[i]);
    if (!same && (sigIndex.has(rbo.sigHash) && sigIndex.has(rb2.sigHash))) spsExtrIgnore = true;
    rsaSigHash = getHash(merged, 0x20);
    const rvo = rsaValid(old); if (!rvo.ok && !knownBad(rvo)) err('Invalid ' + variant + ' ' + major + '.' + minor + ' RSA Signature (Recovery).');
  }
  const rv = rsaValid(man);
  if (!rv.ok) err('Invalid ' + variant + ' ' + major + '.' + minor + ' RSA Signature.', !knownBad(rv));   // known bad signatures are ignored, like MEA does
  R.rsa = { keyHash: rsaKeyHash, sigHash: rsaSigHash, valid: rv.ok, crashed: rv.crashed, keyBits: man.keySize * 8 };

  /* ---- firmware size ---- */
  let engSizeText = null, fileHasAlign = 0, checkFwAlign = 0, engAlign = 0x1000, uncharted = null, fwuIupExist = false, pEndLastBack = -1, modEndMax = 0;
  if (rgnExist && pEndLast === P_MAX) {                              // ME 2-6 / SPS1: last partition has no size, scan its modules
    const mh = readMan(pOffsetLast); let modStart = pOffsetLast + mh.hdrLen + 0xC;
    if (mh.tag === '$MN2') {                                         // ME 6
      for (let i = 0; i < (mh.numModules || 0); i++) {
        if (str(modStart, 4) !== '$MME') break;
        const size = u32(modStart + 0x40) || u32(modStart + 0x3C);
        modEndMax = Math.max(modEndMax, pOffsetLast + u32(modStart + 0x38) + size);
        modStart += 0x60;
      }
    } else if (mh.tag === '$MAN') {                                  // ME 2-5
      let all = 0;
      for (let i = 0; i < (mh.numModules || 0); i++) { if (str(modStart, 4) !== '$MME') break; all += u32(modStart + 0x40); modStart += 0x50; }
      modEndMax = modStart + 0x50 + 0xC + all;
    }
    engAlign -= (modEndMax - pBase) % 0x1000;
    if (engAlign !== 0x1000) { engEnd = modEndMax + engAlign - pBase; fileHasAlign = Math.min(engAlign, fileEnd - modEndMax); checkFwAlign = modEndMax > fileEnd ? 0 : engAlign - fileHasAlign; }
    else engEnd = modEndMax - pBase;
  } else if (rgnExist && pEndLast !== P_MAX) {
    if (!fd.exist && !isTag(pEndLast, '$CPD')) {
      pEndLastBack = pEndLast;
      const um = re(/\$CPD[\s\S]\x00\x00\x00[\x01\x02]\x01[\x10\x14]/, pEndLast, pEndLast + 0x200B);
      if (um) { uncharted = um.start - pEndLast; pEndLast = um.start; }
    }
    while (str(pEndLast + 0x1C, 4) === '$MN2') {                    // ME8-10 WCOD/LOCL (also ME7, TXE1-2, SPS2-3, end at last $FPT entry)
      const mh = readMan(pEndLast); if (mh.ven !== 0x8086) break;
      const mmeSize = variant === 'TXE' ? 0x80 : 0x60, modStart = pEndLast + mh.hdrLen + 0xC, mcp = modStart + mh.numModules * mmeSize + mmeSize;
      if (str(mcp, 4) !== '$MCP') break;
      const st = pEndLast, partEnd = pEndLast + u32(mcp + 0xC) + u32(mcp + 8);
      fptFinal.push({ name: cstr(pEndLast + mh.hdrLen, 8), owner: '', off: st, size: partEnd - st, start: st, end: partEnd, type: 'Code', valid: true, empty: false, uncharted: true });
      pEndLast = partEnd; fwuIupExist = true;
    }
    while (str(pEndLast + 0x1C, 4) === '$MAN') {                    // SPS1
      const mh = readMan(pEndLast); if (mh.ven !== 0x8086) break;
      let ms = pEndLast + mh.hdrLen + 0xC, all = 0, ok = true;
      for (let i = 0; i < mh.numModules; i++) { if (str(ms, 4) !== '$MME') { ok = false; break; } all += u32(ms + 0x40); pEndLast = ms + 0x50 + 0xC + all; ms += 0x50; }
      if (!ok) break;
    }
    while (str(pEndLast, 4) === '$CPD') {                           // CSE WCOD/LOCL/DNXP uncharted
      const ps = cpdPartSize(pEndLast), raw = cpdSizeRaw(pEndLast), st = pEndLast, nm = cpdHdr(pEndLast).name;
      pEndLast += Math.max(ps, raw);
      fptFinal.push({ name: nm, owner: '', off: st, size: pEndLast - st, start: st, end: pEndLast, type: 'Code', valid: true, empty: false, uncharted: true });
      fwuIupExist = true;
    }
    engAlign -= (pEndLast - pBase) % 0x1000;
    if (engAlign !== 0x1000) {
      fileHasAlign = Math.min(engAlign, fileEnd - pEndLast);
      if (variant === 'CSME' && major >= 16) engEnd = pEndLast - pBase;
      else { engEnd = pEndLast + engAlign - pBase; checkFwAlign = pEndLast > fileEnd ? 0 : engAlign - fileHasAlign; }
    } else engEnd = pEndLast - pBase;
  }
  if (rgnExist) {
    if (fdMe) {
      const mSize = fd.me.size;
      if (engEnd > mSize) engSizeText = ['warn', 'Firmware size exceeds Engine/Graphics region, possible data loss.'];
      else if (engEnd < mSize && fd.cut) engSizeText = ['warn', 'Firmware size exceeds Engine/Graphics region, possible data loss.'];
      else if (engEnd < mSize) {
        const ps = pBase + engEnd; if (!isFF(ps, ps + (mSize - engEnd)) && !(variant === 'CSSPS' && major === 4 && find('$BIS\0', ps, ps + (mSize - engEnd)) !== -1)) engSizeText = ['warn', 'Data in Engine/Graphics region padding, possible data corruption.'];
      }
    } else if (fptStart === 0) {
      const padd = fileEnd - engEnd;
      if (engEnd > fileEnd) engSizeText = engEnd <= fileEnd + checkFwAlign ? ['note', 'File is missing optional Firmware 4K alignment padding.'] : ['warn', 'Firmware size exceeds File, possible data loss.'];
      else if (engEnd < fileEnd) {
        if (isFF(engEnd, engEnd + padd)) engSizeText = ['note', 'File has harmless unneeded Firmware end padding.'];
        else if (!(variant === 'CSSPS' && major === 4 && find('$BIS\0', engEnd, engEnd + padd) !== -1)) engSizeText = ['warn', 'File size exceeds Firmware, data in padding.'];
      }
    }
  }

  /* ---- type ---- */
  let fwType = '', fitc = null, typeFix = false;
  const fovdClean = kind => {
    for (const p of fptParts) if ((kind === 'new' && p.name === 'FOVD') || (kind === 'old' && p.name === 'NVKR')) {
      if (p.empty) return true;
      if (kind === 'new') return false;
      const nsz = u32(p.start + 0x19) & 0xFFFFFF; return isFF(p.start + 0x1C, p.start + 0x1C + nsz);
    }
    return true;
  };
  if (rgnExist) {
    if (variant === 'SPS') fwType = 'Extracted';
    else if (variant === 'ME' && major >= 2 && major <= 7) {
      if ((major >= 3 && !fovdClean('new')) || (major === 2 && !fovdClean('old'))) fwType = 'Extracted';
      else if (find('KRND\0') !== -1) { if (major === 4) typeFix = true; else fwType = 'Extracted'; }
      else if (major === 2 || major === 3) typeFix = true;
      else fwType = 'Stock';
    } else if ((variant === 'ME' && major >= 8) || ['CSME', 'CSTXE', 'CSSPS', 'TXE', 'GSC'].includes(variant)) {
      const upd = fptParts.filter(p => !p.empty && !p.uncharted).map(p => p.name).sort().join(',');
      if (upd === 'FTPR,FTUP,NFTP') fwType = 'Update';
      else if (fptHdr.fit.build === 0 || fptHdr.fit.build === 0xFFFF) {
        fwType = 'Stock';
        if (!fovdClean('new')) fwType = 'Extracted';
        if (isFF(fptStart, fptStart + 0x10) && isFF(fptStart + 0x1C, fptStart + 0x30)) fwType = 'Extracted';
        if (variant === 'CSME' && major >= 13 && isFF(fptStart, fptStart + 0x10)) fwType = 'Extracted';
      } else { fwType = 'Extracted'; fitc = fptHdr.fit; }
    }
  } else fwType = 'Update';

  /* ---- release ---- */
  let release = romb ? 'ROM-Bypass' : (man.debug ? 'Pre-Production' : 'Production'), relDb = romb ? 'BYP' : (man.debug ? 'PRE' : 'PRD');
  if (release === 'Production' && rsaPre.has(rsaKeyHash)) { release = 'Pre-Production'; relDb = 'PRE'; }
  let pvbit = null;
  if ((variant === 'ME' && major >= 8) || variant === 'TXE') {
    const m = re(/\$DAT[\s\S]{20}IFRP/, startMan, b.length); if (m) pvbit = u8(m.start + 0x10);
  } else if (['CSME', 'CSTXE', 'CSSPS', 'GSC'].includes(variant) || /^(PMC|PCHC|PHY|OROM)/.test(variant)) pvbit = man.pv;

  /* ============ per-family SKU / platform ============ */
  let sku = 'NaN', skuDb = 'NaN', platform = 'NaN', skuStp = 'Unknown', skuInit = 'NaN', skuInitDb = 'NaN', skuResult = 'Unknown';
  let unsupported = false, pdmStatus = 'NaN', skuPdm = 'UPDM', isPatsburg = 0, fw0CLbg = 0, ext = null, ext15 = { arb: 0 };
  let mfsState = 'Unconfigured', fwuResult = 'Unknown', me7b1 = 'Empty', me7b2 = 'Empty', meu = '';
  let skuMe = -1, skuSlim = 0, skuType = -1, skuSize = -1;
  const startSku = (variant === 'ME' || variant === 'TXE') ? (() => { const r = re(/\$SKU[\x03-\x04]\x00\x00\x00/, startMan, b.length); return r ? r.start : -1; })() : -1;
  if (startSku !== -1) {
    if (major >= 2 && major <= 6) skuMe = u32be(startSku + 8);
    else if (major >= 7 && major <= 10) { const lo = u32(startSku + 8), hi = u32(startSku + 12); skuSlim = (lo >>> 24) & 1; isPatsburg = hi & 1; skuType = (hi >>> 1) & 7; skuSize = (hi >>> 4) & 0xF; }
    else if (variant === 'TXE') { const hi = u32(startSku + 12); skuSize = (hi >>> 4) & 0xF; }
  }
  const dbLookupCse = () => {                                      // get_cse_db
    const lines = sigIndex.get(rsaSigHash) || [], out = { chk: 'NaN', sku: 'NaN', stp: 'Unknown', pdm: 'UPDM' };
    if (!lines.length) return out;
    const p = lines[0].split('_');
    if (variant === 'CSME') { out.chk = p[2]; out.sku = skuInit + ' ' + p[2]; if (!['X', 'XX'].includes(p[3])) out.stp = p[3]; if (/YPDM|NPDM|UPDM/.test(p[4] || '')) out.pdm = p[4]; }
    else if (variant === 'CSTXE') { if (!['X', 'XX'].includes(p[1])) out.stp = p[1]; }
    // MEA.py compares the LAST token (the signature hash) with 'EXTR', which never matches. Here the token before the hash is used
    // so the DB stepping still works even when the MFS chipset initialization table is missing.
    else if (variant === 'CSSPS') { if (p[p.length - 2] === 'EXTR' && !['X', 'XX'].includes(p[3])) out.stp = p[3]; }
    return out;
  };
  const meuStr = x => x ? x.major + '.' + x.minor + '.' + x.hotfix + '.' + pad(x.build, 4) : '';
  const ctx = () => ({ variant, major, minor, hotfix, build, year, month, variantP, meuMajor: man.meu ? man.meu.major : -1 });

  /* ---- CSE file system (MFS / MFSB / EFS), see mea-mfs.js ---- */
  const MFSM = G.MEA_MFS;
  let pchInit = [], efsInit = false, fsState = 'Unconfigured', fsDone = false, fsInfo = null;
  const runFs = () => {                                            // get_mfs_anl + efs_anl, must run before the extension analysis
    if (fsDone) return; fsDone = true;
    if (!MFSM) return;
    const base = { variant, major, minor, build, year, month, day, sha256, sha384 };
    const fsErr = list => { for (const t of list.slice(0, 12)) err(t); if (list.length > 12) err('... and ' + (list.length - 12) + ' more MFS errors.'); };
    let ftblId = -1, ftblPl = -1, parsed = [], hashes = null;
    if (mfsFound && mfsPart) {
      try {
        let r = MFSM.mfsAnalyze(sub(mfsPart.start, mfsPart.start + mfsPart.size), Object.assign({ isAfs: mfsPart.name === 'AFSP' }, base));
        ftblId = r.ftblId; ftblPl = r.ftblPl; parsed = r.parsedIdx; hashes = r.hashes; pchInit = r.pchFinal; fsErr(r.errors);
        if (mfsbFound && mfsbPart && !parsed.includes(6)) {          // MFS Backup is used when the main MFS lacks the Intel Configuration
          const r2 = MFSM.mfsAnalyze(sub(mfsbPart.start, mfsbPart.start + mfsbPart.size), Object.assign({ isAfs: mfsPart.name === 'AFSP', ftblId, ftblPl }, base));
          parsed = r2.parsedIdx; hashes = r2.hashes; pchInit = r2.pchFinal; fsErr(r2.errors);
        }
        fsState = MFSM.getState(parsed) || fsState;
        fsInfo = { parsed: parsed.slice(), files: r.files, hashes, ftblId, ftblPl };
      } catch (e) { fsState = 'Error'; }
    }
    if (efsFound && efsPart) {
      try {
        const e = MFSM.efsAnalyze(sub(efsPart.start, efsPart.start + efsPart.size), { ftblId, ftblPl });
        efsInit = e.init; for (const t of e.errors.slice(0, 6)) err(t); for (const t of e.warns.slice(0, 6)) warn(t);
      } catch (e) { efsInit = false; efsExc = String(e && e.message || e); }
    }
  };
  let efsExc = '';
  const fsFinal = oem => {                                         // state fix-ups after the extension analysis
    let st = fsState;
    if (st !== 'Initialized' && efsInit) st = 'Initialized';
    else if (st === 'Unconfigured' && (oem || fitcFound || mfsbFound || cdmdFound)) st = 'Configured';
    return st;
  };

  if (variant === 'ME') {
    if (major === 2) {
      if (skuMe === 0) { sku = 'AMT'; skuDb = 'AMT'; } else if (skuMe === 0x02000000) { sku = 'QST'; skuDb = 'QST'; } else { sku = 'Unknown'; err('Unknown ME 2.' + minor + ' SKU.'); }
      if (typeFix) fwType = 'Stock';                               // detailed NVKR heuristics of MEA are not ported, assume Stock
      if (['FF4DAEACF679A7A82269C1C722669D473F7D76AD3DFDE12B082A0860E212CD93', '345F39266670F432FCFF3B6DA899C7B7E0137ED3A8A6ABAD4B44FB403E9BB3BB', '8310BA06D7B9687FC18847991F9B1D747B55EF30E5E0E5C7B48E1A13A5BEE5FA'].includes(rsaSigHash)) { sku = 'AMT B0'; skuDb = 'AMT_B0'; }
      if (rgnExist && release === 'Pre-Production' && find('$VER\x02\0\0\0') !== -1) { release = 'ROM-Bypass'; relDb = 'BYP'; engSizeText = null; }
      platform = minor >= 5 ? 'ICH8M' : 'ICH8';
    } else if (major === 3) {
      if ([0x0E000000, 0].includes(skuMe)) { sku = 'AMT'; skuDb = 'AMT'; } else if (skuMe === 0x06000000) { sku = 'ASF'; skuDb = 'ASF'; } else if (skuMe === 0x02000000) { sku = 'QST'; skuDb = 'QST'; } else { sku = 'Unknown'; err('Unknown ME 3.' + minor + ' SKU.'); }
      if (typeFix) fwType = 'Stock';
      if (fwType === 'Update' && release === 'Pre-Production') { if ((sku === 'AMT' && fileEnd > 0x100000 && fileEnd < 0x185000) || (sku === 'ASF' && fileEnd > 0x40000 && fileEnd < 0xAF000) || (sku === 'QST' && fileEnd < 0x2B000)) { release = 'ROM-Bypass'; relDb = 'BYP'; } }
      if (rgnExist && fptVersion === 16 && release === 'Pre-Production' && find('$VER\x03\0\0\0') !== -1) { release = 'ROM-Bypass'; relDb = 'BYP'; engSizeText = null; }
      platform = 'ICH9';
    } else if (major === 4) {
      if ([0xAC200000, 0xAC000000, 0x04000000].includes(skuMe)) { sku = 'AMT + TPM'; skuDb = 'ALL'; }
      else if ([0x8C200000, 0x8C000000, 0x0C000000].includes(skuMe)) { sku = 'AMT'; skuDb = 'AMT'; }
      else if ([0xA0200000, 0xA0000000].includes(skuMe)) { sku = 'TPM'; skuDb = 'TPM'; }
      else { sku = 'Unknown'; err('Unknown ME 4.' + minor + ' SKU.'); }
      if (fwType === 'Update' && find('ROMB') !== -1) { release = 'ROM-Bypass'; relDb = 'BYP'; }
      if (typeFix) fwType = 'Stock';
      platform = 'ICH9M';
    } else if (major === 5) {
      if (skuMe === 0x3E080000) { sku = 'Digital Office'; skuDb = 'DO'; } else if (skuMe === 0x060D0000) { sku = 'Base Consumer'; skuDb = 'BC'; }
      else if (skuMe === 0x06080000) { sku = 'Digital Home or Base Corporate (?)'; skuDb = 'DHBC'; } else { sku = 'Unknown'; err('Unknown ME 5.' + minor + ' SKU.'); }
      if (fwType === 'Update' && find('ROMB') !== -1) { release = 'ROM-Bypass'; relDb = 'BYP'; }
      platform = 'ICH10';
    } else if (major === 6) {
      platform = 'IBX';
      if (skuMe === 0) { const pch = hotfix === 50 ? 'CCK' : 'IBX'; if (hotfix === 50) platform = 'CCK'; skuDb = 'IGN_' + pch; sku = 'Ignition ' + pch; }
      else if (skuMe === 0x701C0000) { sku = '1.5MB'; skuDb = '1.5MB'; }
      else if ([0x77DCEE00, 0x77FCEE00, 0xF7FEFE00].includes(skuMe)) { sku = '5MB MB'; skuDb = '5MB_MB'; }
      else if ([0x77DC6E00, 0x77FC6E00, 0xF7FE7E00].includes(skuMe)) { sku = '5MB DT'; skuDb = '5MB_DT'; }
      else { sku = 'Unknown'; err('Unknown ME 6.' + minor + ' SKU.'); }
      if (sku.includes('Ignition') && rgnExist) fwType = 'Stock';
      if (release === 'ROM-Bypass') engSizeText = null;
    } else if (major === 7) {
      if (skuSlim === 1) { sku = 'Slim'; skuDb = 'SLM'; } else if (skuSize * 0.5 === 1.5) { sku = '1.5MB'; skuDb = '1.5MB'; }
      else if (skuSize * 0.5 === 5 || (build === 1041 && hotfix === 0 && minor === 0 && skuSize === 1)) { sku = '5MB'; skuDb = '5MB'; }
      const b1b = u16(startMan + 0x6E3), b2b = u16(startMan + 0x6EF);
      if (b1b) me7b1 = '<= 7.' + u16(startMan + 0x6DF) + '.' + u16(startMan + 0x6E1) + '.' + b1b;
      if (b2b) me7b2 = '<= 7.' + u16(startMan + 0x6EB) + '.' + u16(startMan + 0x6ED) + '.' + b2b;
      platform = isPatsburg ? 'CPT/PBG' : 'CPT';
    } else if (major === 8) {
      if (skuSize * 0.5 === 1.5) { sku = '1.5MB'; skuDb = '1.5MB'; } else if (skuSize * 0.5 === 5) { sku = '5MB'; skuDb = '5MB'; }
      svn = man.svn8; platform = 'CPT/PBG/PPT';
    } else if (major === 9 || major === 10) {
      if (skuType === 0) { sku = '5MB'; skuDb = '5MB'; } else if (skuType === 1) { sku = '1.5MB'; skuDb = '1.5MB'; } else if (skuType === 2) { sku = 'Slim'; skuDb = 'SLM'; }
      if (major === 9) platform = minor === 0 ? 'LPT' : minor === 1 ? 'LPT/WPT' : [5, 6].includes(minor) ? 'LPT-LP' : 'NaN';
      else if (minor === 0) platform = 'WPT-LP';
    } else unsupported = true;
  } else if (variant === 'TXE') {
    if (major === 0 || major === 1) {
      const sz = skuSize * 0.5;
      if (sz === 1) { sku = '1MB N/W'; skuDb = '1MB_NW'; platform = 'CGM'; }
      else if (sz === 1.5 || sz === 2) { sku = minor === 0 ? '1.25MB' : '1.375MB'; skuDb = minor === 0 ? '1.25MB' : '1.375MB'; platform = 'BYT'; }
      else if (sz === 2.5 || sz === 3) { sku = '3MB'; skuDb = '3MB'; platform = 'BYT'; } else sku = 'Unknown';
      if (rsaKeyHash === '6B8B10107E20DFD45F6C521100B950B78969B4AC9245D90DE3833E0A082DF374') { sku += ' M/D'; skuDb += '_MD'; }
      else if (rsaKeyHash === '613421A156443F1C038DDE342FF6564513A1818E8CC23B0E1D7D7FB0612E04AC') { sku += ' I/T'; skuDb += '_IT'; }
    } else if (major === 2) { if (skuSize * 0.5 === 1.5) { sku = '1.375MB'; skuDb = '1.375MB'; } else sku = 'Unknown'; platform = 'BSW/CHT'; }
    else unsupported = true;
  } else if (variant === 'CSME') {
    runFs();
    ext = extAnalysis(startMan, ctx()); vcn = ext.vcn; ext15 = ext; meu = man.meu && ![0, 0xFFFF].includes(man.meu.major) ? meuStr(man.meu) : '';
    mfsState = fsFinal(ext.oemConfig);
    fw0CLbg = ext.ext12.lbg;
    if (ext.ext12.sku1[1] !== 'UNK' && ['', 'NA', 'ALL', 'CON', 'COR', 'ATM'].includes(ext.fwSku[1])) { skuInit = ext.ext12.sku1[0]; skuInitDb = ext.ext12.sku1[1]; }
    else if (!['', 'NA', 'ALL'].includes(ext.fwSku[1])) { skuInit = ext.fwSku[0]; skuInitDb = ext.fwSku[1]; }
    else { skuInit = 'Unknown'; skuInitDb = 'UNK'; }
    const dbc = dbLookupCse(); skuStp = dbc.stp; skuPdm = dbc.pdm; sku = dbc.sku;
    const caps = ext.ext12.skuc, sku2 = ext.ext12.sku2;
    const posSkuTbl = (() => {                                       // SKU platform via MFS Intel PCH Initialization Table
      if (!pchInit.length) return 'Unknown';
      const t = pchInit[pchInit.length - 1][0];
      return t.includes('-LP') ? 'LP' : t.includes('-H') ? 'H' : t.includes('-N') ? 'N' : t.includes('-V') ? 'V' : 'Unknown';
    })();
    const getSku12 = () => {
      if (major === 11) return;
      if (sku !== 'NaN') skuResult = dbc.chk;
      else if (posSkuTbl !== 'Unknown') skuResult = posSkuTbl;
      else if (month < 0x8 && major === 12 && minor === 0 && hotfix === 0 && build >= 7000 && year < 0x2018) skuResult = ({ 0: 'H', 1: 'LP' })[sku2] || 'Unknown';
      else {
        skuResult = caps.includes('LP') ? 'LP' : caps.includes('H') ? 'H' : 'Unknown';
        if (major === 14 && minor === 5 && skuResult === 'H') skuResult = 'V';
        else if (major === 13 && skuInit === 'Slim' && skuResult === 'LP') skuResult = 'N';
        else if ([20, 21].includes(major) && skuResult === 'Unknown') skuResult = 'LP';
        else if ([18, 19].includes(major) && skuResult === 'Unknown') skuResult = 'H';
      }
      sku = skuInit + ' ' + skuResult;
      if (skuStp === 'Unknown' && pchInit.length) skuStp = pchInit[pchInit.length - 1][1];     // stepping from MFS when not in DB
    };
    getSku12();
    if (major === 11) {
      let posExt = 'Unknown';
      if (minor > 0 || hotfix > 0 || (hotfix === 0 && build >= 1205 && build !== 7101)) { if (sku2 === 0) posExt = 'H'; else if (sku2 === 1) posExt = 'LP'; } else posExt = 'Invalid';
      if (posExt === 'Unknown' || posExt === 'Invalid') {
        if (sku === 'NaN') { sku = 'Unknown'; err('Unknown CSME 11.' + minor + ' SKU (Huffman kernel scan is not ported).'); }
      } else sku = skuInit + ' ' + posExt;
      if (sku.includes(' LP')) skuResult = 'LP'; else if (sku.includes(' H')) skuResult = 'H';
      if (skuStp === 'Unknown' && pchInit.length) skuStp = pchInit[pchInit.length - 1][1];
      if (!pchInit.length) platform = minor === 0 ? 'SPT' : [5, 6, 7, 8].includes(minor) ? 'SPT/KBP' : [10, 11, 12].includes(minor) ? 'BSF/GCF' : [20, 21, 22].includes(minor) ? 'LBG' : 'NaN';
      pdmStatus = skuPdm === 'YPDM' ? 'Yes' : skuPdm === 'NPDM' ? 'No' : skuPdm === 'UPDM1' ? 'Unknown 1' : skuPdm === 'UPDM2' ? 'Unknown 2' : 'Unknown';
      if (skuResult !== 'LP') pdmStatus = 'NaN';
      skuDb = (skuInitDb + '_' + skuResult + '_' + (skuStp === 'Unknown' ? 'X' : skuStp)) + (skuResult === 'LP' ? '_' + skuPdm : '');
    } else {
      if (major === 12 && minor === 0) platform = 'CNP';
      else if (major === 13) platform = minor === 0 ? 'ICP' : minor === 30 ? 'LKF' : minor === 50 ? 'JSP' : 'NaN';
      else if (major === 14) platform = [0, 1].includes(minor) ? 'CMP-H/LP' : minor === 5 ? 'CMP-V' : 'NaN';
      else if (major === 15) { platform = minor === 0 ? 'TGP' : minor === 40 ? 'MCC' : 'NaN'; if (![0, 40].includes(minor)) unsupported = true; }
      else if (major === 16) platform = minor === 0 ? 'ADP' : minor === 1 ? 'ADP/RPP' : 'NaN';   // supported since the CSME 18-21 update (PR #70)
      else if (major === 17) { /* reserved, no known shipping platform */ }
      else if (major === 18) platform = 'MTL';       // Meteor Point (Core Ultra Series 1)
      else if (major === 19) platform = 'ARL-S';     // Arrow Point S (Core Ultra 200S)
      else if (major === 20) platform = 'LNL-M';     // Lunar Lake M (Core Ultra 200V)
      else if (major === 21) platform = 'PTL/WCL';   // Panther/Wildcat Lake (Core Ultra Series 3)
      else if (major !== 12) unsupported = true;
      skuDb = skuStp === 'Unknown' ? skuInitDb + '_' + skuResult + '_X' : skuInitDb + '_' + skuResult + '_' + skuStp;
    }
  } else if (variant === 'CSTXE') {
    runFs();
    ext = extAnalysis(startMan, ctx()); vcn = ext.vcn; ext15 = ext;
    mfsState = fsFinal(ext.oemConfig);
    const dbc = dbLookupCse(); skuStp = dbc.stp;
    if (major === 3) {
      if ([0, 1].includes(minor)) { if (skuStp === 'Unknown') skuStp = release === 'Production' ? 'B' : 'A'; platform = 'APL'; }
      else if (minor === 2) { if (skuStp === 'Unknown') skuStp = release === 'Production' ? 'C' : 'A'; platform = 'BXT'; }
    } else if (major === 4) { if (minor === 0) { if (skuStp === 'Unknown') skuStp = release === 'Production' ? 'B' : 'A'; platform = 'GLK'; } }
    else unsupported = true;
    skuDb = skuStp === 'Unknown' ? 'X' : skuStp;
  } else if (variant === 'SPS') {
    if (major === 2 || major === 3) {
      const t = str(endMan + 0x264, 2);
      if (t === 'OP') { if (!rgnExist) fwType = 'Operational'; sku = str(endMan + 0x266, 2); skuDb = sku; platform = SPS_PLATFORM[sku] || 'Unknown ' + sku; }
      else if (t === 'FT') {
        if (!rgnExist) fwType = 'Recovery';
        const rs = re(/R2OP[\s\S]{6}OP/, startMan, startMan + 0x2000);
        if (rs) { sku = str(rs.start + 0x8, 2); skuDb = sku; platform = SPS_PLATFORM[sku] || 'Unknown ' + sku; }
      }
    } else if (major === 1) { if (!rgnExist) fwType = re(/EpsRecovery/, startMan, b.length) ? 'Recovery' : 'Operational'; }
    else unsupported = true;
  } else if (variant === 'CSSPS') {
    runFs();
    ext = extAnalysis(startMan, ctx()); vcn = ext.vcn; ext15 = ext;
    mfsState = fsFinal(ext.oemConfig);
    const dbc = dbLookupCse(); skuStp = dbc.stp;
    if (skuStp === 'Unknown' && pchInit.length) skuStp = pchInit[pchInit.length - 1][1];
    if (!rgnExist) { if (ext.pname === 'FTPR') fwType = 'Recovery'; else if (ext.pname === 'OPR') fwType = 'Operational'; }
    else if (!oprFound) fwType = 'Recovery';
    const caps = ext.ext12.skuc;
    if (!caps.length && ext.arb === 0) { sku = 'Unknown'; skuInitDb = 'UNK'; }
    else if (caps.length) { sku = ext.ext12.sku1[0]; skuInitDb = ext.ext12.sku1[1]; }
    else if (ext.arb !== 0 && ext.fwType === '') { sku = 'Ignition'; skuInitDb = 'IGN'; }
    else { sku = ext.fwSku[0]; skuInitDb = ext.fwSku[1]; }
    const plat = ext.ext50[1]; skuDb = plat + '_' + skuInitDb + (skuStp !== 'Unknown' ? '_' + skuStp : '');
    platform = CSSPS_PLATFORM[plat] || (pchInit.length ? pchInit[0][0] : 'Unknown');
    if (major === 4 || major === 1) { if (platform === 'Unknown') platform = 'SPT-H'; if (!['XX', 'BA', 'HA', 'PU'].includes(plat)) unsupported = true; }
    else if (major === 5) { if (platform === 'Unknown') platform = 'CNP-H'; if (!['XX', 'ME'].includes(plat)) unsupported = true; }
    else unsupported = true;
  } else if (/^(PMC|PCHC|PHY|OROM)/.test(variant) || variant === 'GSC') {
    // handled below (Independent firmware) or reported as not fully supported (GSC)
    if (variant === 'GSC') unsupported = true;
  } else unsupported = true;

  /* ---- IUP (PMC / PCHC / PHY) analysis ---- */
  const REV_VAL = 'ABCDEFGHIJKLMNOP', PCH_SKU = { 0: 'SoC', 1: 'LP', 2: 'H', 3: 'N', 4: 'M' }, PCH_SKU_OLD = { 0: 'H', 2: 'LP' };
  function iupAnalyze(info, kind) {                                // info = {man, cpd}
    const m = info.man, rbk = rsaBlock(m), mv = m.meu ? m.meu : { major: 0, minor: 0, hotfix: 0, build: 0 };
    const iv = getVariant(m, m.off + 0x1B, m.off + 0x20, rbk.keyHash, [m.year, m.month, m.day], [m.major, m.minor, m.hotfix, m.build]).variant;
    let v = iv.startsWith(kind) ? iv : 'Unknown', plat = 'Unknown', pchSku = 'Unknown', pchRev = 'Unknown', phySku = 'Unknown', unsup = false;
    if (v !== 'Unknown') plat = v.slice(-3);
    let signed = m.debug ? 'Pre-Production' : 'Production', signedDb = m.debug ? 'PRE' : 'PRD';
    if (signed === 'Production' && rsaPre.has(rbk.keyHash)) { signed = 'Pre-Production'; signedDb = 'PRE'; }
    const meuV = [mv.major, mv.minor, mv.hotfix, pad(mv.build, 4)].join('.');
    let fwVer, nameDb, extra = {};
    if (kind === 'PMC') {
      pchRev = REV_VAL[Math.min(Math.floor(m.hotfix / 10), 15)] + (m.hotfix % 10);
      if (v === 'PMCCNP' && ![300, 30].includes(m.major)) { if (PCH_SKU_OLD[m.hotfix] !== undefined) pchSku = PCH_SKU_OLD[m.hotfix]; pchRev = REV_VAL[Math.min(Math.floor(m.major / 10), 15)] + (m.major % 10); }
      else if (v === 'PMCCMPV') { pchSku = 'V'; plat = 'CMP-V'; }
      else if (v === 'PMCWTL') { pchSku = 'H'; pchRev = 'B'; plat = 'WTL'; }
      else if (/^PMC(APL|BXT|GLK)/.test(v)) { plat = v.slice(3, 6); pchRev = v.slice(-1); }
      else if (v !== 'Unknown' && PCH_SKU[m.minor] !== undefined) pchSku = PCH_SKU[m.minor];
      const rp = pchRev !== 'Unknown' ? pchRev[0] : pchRev;
      if (/^(APL|GLK|BXT)/.test(plat)) { fwVer = [m.major, m.minor, m.hotfix, m.build].join('.'); nameDb = [plat.slice(0, 3), fwVer, rp, m.date, signedDb, rbk.sigHash].join('_'); }
      else if (/^(CNP|WTL|IDV)/.test(plat) && ![300, 30].includes(m.major)) { fwVer = pad(m.major, 2) + '.' + m.minor + '.' + m.hotfix + '.' + m.build; nameDb = [plat.slice(0, 3), fwVer, pchSku, rp, m.date, signedDb, rbk.sigHash].join('_'); }
      else if (plat.startsWith('DG')) { fwVer = [m.major, m.minor, m.hotfix, m.build].join('.'); nameDb = [plat.slice(0, 4), fwVer, m.date, signedDb, rbk.sigHash].join('_'); }
      else { fwVer = m.major + '.' + m.minor + '.' + pad(m.hotfix, 2) + '.' + pad(m.build, 4); nameDb = [plat.slice(0, 3), fwVer, pchSku, rp, signedDb, rbk.sigHash].join('_'); }
      unsup = !/^(MCC|TGP|CMP|JSP|LKF|ICP|CNP|GLK|BXT|APL|DG1)/.test(plat);
      extra = { pchSku, pchRev };
    } else if (kind === 'PCHC') {
      if (v !== 'Unknown') plat = v === 'PCHCCMPV' ? 'CMP-V' : v.slice(-3);
      fwVer = [m.major, m.minor, m.hotfix, pad(m.build, 4)].join('.'); nameDb = [plat.slice(0, 3), fwVer, signedDb, rbk.sigHash].join('_');
      unsup = !/^(MCC|TGP|CMP|JSP|LKF|ICP)/.test(plat);
    } else {
      if (v !== 'Unknown') { plat = v.slice(-3); phySku = v.startsWith('PHYDG') ? 'G' : v[3]; }
      fwVer = [m.major, m.minor, m.hotfix, pad(m.build, 4)].join('.');
      nameDb = v.startsWith('PHYDG') ? [plat.slice(0, 3), phySku, fwVer, m.date, signedDb, rbk.sigHash].join('_') : [plat.slice(0, 3), phySku, fwVer, signedDb, rbk.sigHash].join('_');
      unsup = !/^(TGP|CMP|LKF|ICP|DG1)/.test(plat); extra = { phySku };
    }
    const found = !unsup && DB.fw.some(l => l.includes(nameDb));
    if (!unsup && !found) note('New or unknown ' + kind + ' ' + plat + ' firmware (not in the MEA database), consider reporting it.');
    if (!DB.rsa[rbk.keyHash] && !Object.keys(DB.rsa).some(k => k === rbk.keyHash)) err('Unknown ' + kind + ' ' + m.major + '.' + m.minor + ' RSA Public Key.');
    const ea = extAnalysis(info.startMan, { variant: kind, major: m.major, minor: m.minor, hotfix: m.hotfix, build: m.build, year: m.year, month: m.month, variantP: kind, meuMajor: mv.major });
    return { kind, fwVer, platform: plat, signed, signedDb, nameDb: nameDb.slice(0, nameDb.lastIndexOf('_')), sigHash: rbk.sigHash, date: m.date, svn: m.svn, vcn: ea.vcn, arb: ea.arb, pv: m.pv, meu: meuV, build: m.build, unsupported: unsup, size: info.size, ...extra };
  }
  const iups = [];
  const mkIup = (cpdOff, size) => {
    const h0 = cpdHdr(cpdOff), ms = cpdOff + h0.hdrSize + h0.num * 0x18;
    const m = readMan(ms); if (m.tag !== '$MN2') return null;
    return { man: m, startMan: ms + 0x1B, size };
  };
  for (const p of fptParts) {
    if (p.empty || p.start >= fileEnd) continue;
    let kind = null;
    if (['PMCP', 'PCOD'].includes(p.name)) kind = 'PMC'; else if (p.name === 'PCHC') kind = 'PCHC'; else if (['PPHY', 'NPHY', 'SPHY', 'PHYP'].includes(p.name)) kind = 'PHY';
    if (!kind || !isTag(p.start, '$CPD')) continue;
    const info = mkIup(p.start, p.end - p.start); if (!info) continue;
    iups.push(iupAnalyze(info, kind));
  }
  let standalone = null;                                           // bare IUP file
  if (/^(PMC|PCHC|PHY)/.test(variant)) {
    const kind = variant.startsWith('PMC') ? 'PMC' : variant.startsWith('PCHC') ? 'PCHC' : 'PHY';
    const info = mkIup(0, cpdEnd(0, 0x1000)); if (info) { standalone = iupAnalyze(info, kind); engEnd = cpdEnd(0, 0x1000); fwType = 'Independent'; }
  }
  if (variant.startsWith('OROM')) { fwType = 'Independent'; unsupported = !variant.startsWith('OROMDG1'); platform = variant.length > 4 ? variant.slice(4) : 'Unknown'; }

  /* ---- type db / FWUpdate support ---- */
  if (/^(PMC|PCHC|PHY|OROM)/.test(variant)) fwType = 'Independent';
  const typeDbMap = { Extracted: 'EXTR', Stock: 'RGN', Update: 'UPD', Operational: 'OPR', Recovery: 'REC', Unknown: 'UNK' };
  let typeDb = typeDbMap[fwType] || 'NaN';
  if (fwType === 'Independent') typeDb = variant.startsWith('PMC') ? 'PMC' : variant.startsWith('PHY') ? 'PHY' : variant.startsWith('PCHC') ? 'PCHC' : 'OROM';
  const hasIup = n => iups.some(i => i.kind === n);
  const fwuCheck = variant === 'CSME' && major >= 12 && typeDb === 'EXTR' && skuDb.slice(0, 3) === 'COR';
  if (fwuCheck && (uncharted !== null || !fwuIupExist)) fwuResult = 'Impossible';
  if (variant === 'CSME' && major >= 16 && fileHasAlign > 0 && fptStart === 0) fwuResult = 'Impossible';
  if (fwuResult !== 'Impossible' && variant === 'CSME' && major >= 12) {
    const pm = hasIup('PMC'), pc = hasIup('PCHC'), ph = hasIup('PHY');
    if (major === 12) fwuResult = pm ? 'Yes' : 'No';
    else if ([[13, 0], [13, 50], [14, 0], [14, 5], [15, 40], [16, 0]].some(x => x[0] === major && x[1] === minor) || (major === 15 && minor === 0 && skuResult === 'LP')) fwuResult = pm && pc ? 'Yes' : 'No';
    else fwuResult = pm && pc && ph ? 'Yes' : 'No';
  }
  const nvmDb = ext && ext.nvm && !['', 'Undefined'].includes(ext.nvm) ? '_' + ext.nvm : '';

  /* ---- DB name ---- */
  const fwVer = (() => {
    if (variant === 'SPS' || variant === 'CSSPS') return [pad(major, 2), pad(minor, 2), pad(hotfix, 2), pad(build, 3)].join('.');
    if (/^PMC(APL|BXT|GLK|DG)/.test(variant)) return [major, minor, hotfix, build].join('.');
    if (/^PMC(CNP|WTL|IDV)/.test(variant) && (major < 30 || major === 3232)) return pad(major, 2) + '.' + minor + '.' + hotfix + '.' + build;
    if (variant.startsWith('PMC')) return major + '.' + minor + '.' + pad(hotfix, 2) + '.' + build;
    if (variant.startsWith('PCHC') || variant.startsWith('PHY')) return [major, minor, hotfix, pad(build, 4)].join('.');
    return [major, minor, hotfix, build].join('.');
  })();
  let nameFw;
  if (standalone) nameFw = standalone.nameDb;
  else if (variant.endsWith('SPS') && sku === 'NaN') nameFw = fwVer + '_' + relDb + '_' + typeDb;      // (CS)SPS without SKU
  else nameFw = fwVer + '_' + skuDb + nvmDb + '_' + relDb + '_' + typeDb;
  if (fwuCheck) nameFw += fwuIupExist ? '-Y' : '-N';
  const nameDb = standalone ? standalone.nameDb : nameFw;
  let fwInDb = false, rgnOverExtr = false, canSearch = true;
  if (!unsupported && !/^(PMC|PCHC|PHY)/.test(variant)) {
    const entry = nameFw + '_' + rsaSigHash;
    if (fwSet.has(entry)) fwInDb = true;
    for (const l of (sigIndex.get(rsaSigHash) || [])) {
      if (l.includes('_' + relDb + '_') && typeDb === 'EXTR' && (l.includes('_RGN') || l.includes('_EXTR-Y'))) { rgnOverExtr = true; fwInDb = true; }
      if (typeDb === 'UPD' && ((['ME', 'CSME'].includes(variant) && (major >= 7 || (major === 6 && sku.includes('Ignition')))) || ['TXE', 'CSTXE'].includes(variant)) && (l.includes('_RGN') || l.includes('_EXTR'))) rgnOverExtr = true;
      if (variant === 'CSSPS' && typeDb === 'REC' && skuStp === 'Unknown') fwInDb = true;
    }
  } else canSearch = false;
  if (canSearch && !rgnOverExtr && !fwInDb && !spsExtrIgnore) note('New or unknown ' + variantP + ' firmware (not found in the MEA database). Consider reporting it to the Intel Engine Firmware Repositories thread.');

  /* ---- messages ---- */
  if (unsupported) err('Unsupported Intel Engine, Graphics and/or Independent firmware.');
  if (engSizeText) R.messages.push({ level: engSizeText[0] === 'warn' ? 'warn' : 'note', text: engSizeText[1] });
  if (fptCount > 1) note('Multiple (' + fptCount + ') Intel Flash Partition Tables detected.');
  if (fd.count > 1) note('Multiple (' + fd.count + ') Intel Flash Descriptors detected.');
  if (fwuResult === 'Impossible' && uncharted !== null) warn('Remove 0x' + hx(uncharted) + ' padding from 0x' + hx(pEndLastBack) + ' - 0x' + hx(pEndLastBack + uncharted) + ' for FWUpdate Support.');

  /* ============ result panels ============ */
  const na = 'N/A';
  const rows = [];
  const add = (k, v, cls) => rows.push([k, v, cls || '']);
  const isCs = /^(CS|GSC)/.test(variant) || /^(PMC|PCHC|PHY|OROM)/.test(variant);
  add('Family', variantP);
  add('Version', standalone ? standalone.fwVer : fwVer);
  add('Release', build >= 7000 ? release + ', Engineering' : release);
  add('Type', fwType || 'Unknown');
  if (!((variant === 'CSTXE' && !sku.includes('Unknown')) || (variant === 'SPS' && sku === 'NaN') || /^(PMCAPL|PMCBXT|PMCGLK|PCHC|PMCDG|OROM)/.test(variant))) {
    if (!standalone || standalone.kind === 'PHY') add('SKU', standalone ? standalone.phySku : sku, sku === 'Unknown' ? 'bad' : '');
  }
  if ((/^(CS|PMC|GSC)/.test(variant)) && !variant.startsWith('PMCDG')) {
    if (standalone && standalone.kind === 'PMC') { add('Chipset SKU', standalone.pchSku); add('Chipset Stepping', standalone.pchRev === 'Unknown' ? 'Unknown' : standalone.pchRev[0]); }
    else if (pchInit.length) add('Chipset', pchInit[pchInit.length - 1][0]);
    else add(skuStp === 'Unknown' ? 'Chipset' : 'Chipset Stepping', skuStp === 'Unknown' ? 'Unknown' : skuStp.split('').join(', '));
  }
  if (nvmDb) add('NVM Compatibility', ext.nvm);
  if ((variant === 'ME' && major >= 8) || /^(TXE|CS|GSC|PMC|PCHC|PHY|OROM)/.test(variant)) add('TCB Security Version Number', standalone ? standalone.svn : svn);
  if ((variant === 'CSME' && major >= 12) || /^(CSTXE|CSSPS|GSC|PMC|PCHC|PHY|OROM)/.test(variant)) add('ARB Security Version Number', standalone ? standalone.arb : ext15.arb);
  if ((variant === 'ME' && major >= 8) || /^(TXE|CS|GSC|PMC|PCHC|PHY|OROM)/.test(variant)) add('Version Control Number', standalone ? standalone.vcn : vcn);
  if (pvbit !== null || standalone) add('Production Ready', (standalone ? standalone.pv : pvbit) ? 'Yes' : 'No');
  if (variant === 'CSME' && major === 11) { if (pdmStatus !== 'NaN') add('Power Down Mitigation', pdmStatus); add('Workstation Support', fw0CLbg ? 'Yes' : 'No'); }
  if (variant === 'ME' && major === 7) add('Patsburg Support', isPatsburg ? 'Yes' : 'No');
  if (['CSME', 'CSTXE', 'CSSPS', 'TXE', 'GSC'].includes(variant)) add('OEM Configuration', ((ext && ext.oemSigned) || oemp || utok) ? 'Yes' : 'No');
  if (variant === 'CSME' && major >= 12) add('FWUpdate Support', fwuResult, fwuResult === 'Impossible' ? 'bad' : '');
  add('Date', standalone ? standalone.date : date);
  if (['CSME', 'CSTXE', 'CSSPS', 'GSC'].includes(variant)) add('File System State', mfsState, mfsState === 'Error' ? 'bad' : '');
  if (rgnExist || standalone || variant.startsWith('OROM')) {
    if (variant === 'ME' && major === 6 && release === 'ROM-Bypass') add('Size', 'Unknown');
    else if (!(variant === 'CSTXE' && fd.devexp)) add('Size', '0x' + hx(engEnd === P_MAX ? 0 : engEnd));
  }
  if (fitc) add('Flash Image Tool', [fitc.major, fitc.minor, fitc.hotfix, fitc.build].join('.'));
  if (meu && meu !== '0.0.0.0000') add('Manifest Extension Utility', meu);
  if (variant === 'ME' && major === 7) { add('Downgrade Blacklist 7.0', me7b1); add('Downgrade Blacklist 7.1', me7b2); }
  if (platform !== 'NaN') add('Chipset Support', platform);
  if (standalone) add('Chipset Support', standalone.platform);
  const mainTitle = variantFw || variantP;
  if (fsDone) R.fs = { state: mfsState, mfsState: fsState, mfsPartition: !!mfsPart, mfsbPartition: !!mfsbPart, efsPartition: !!efsPart, fitc: fitcFound, cdmd: cdmdFound, efsInit, efsExc, efsPart: efsPart ? { start: efsPart.start, size: efsPart.size, head: Array.from(sub(efsPart.start, efsPart.start + 0x40)).map(b => (b < 16 ? '0' : '') + b.toString(16)).join(' ') } : null,
    parsedIdx: fsInfo ? fsInfo.parsed : null, files: fsInfo ? fsInfo.files : null, ftbl: fsInfo ? [fsInfo.ftblPl, fsInfo.ftblId] : null, chipset: pchInit.length ? pchInit[pchInit.length - 1][0] : '', hashes: fsInfo ? fsInfo.hashes : null };
  R.panels.push({ title: mainTitle, kind: 'main', rows });
  const sumRows = [['MEA Database Name', nameDb], ['MEA Support Status', unsupported ? 'No' : 'Yes', unsupported ? 'bad' : ''], ['RSA Signature Hash', rsaSigHash]];
  R.panels[0].rows.push(...sumRows.map(r => [r[0], r[1], r[2] || '', 'db']));
  if (lt18) {
    R.lt18 = lt18;
    const r = [['Offset', '0x' + hx(lt18.off)], ['Pointers Table Size', '0x' + hx(lt18.size) + ' (' + (lt18.size - 8) / 8 + ' Pointers)'], ['Redundant CSE Pointers', lt18.redundant ? 'Yes' : 'No'], ['Checksum (CRC-32)', '0x' + hx(lt18.crc, 8) + ' (OK)']];
    for (const e of lt18.entries) r.push([e[0], e[3] ? 'Empty / N/A' : 'Offset 0x' + hx(e[1]) + ', Size 0x' + hx(e[2])]);
    R.panels.push({ title: 'CSE Layout Table 18+', kind: 'lt', rows: r });
  }
  for (const i of iups) {
    const r = [];
    const a = (k, v, c) => r.push([k, v, c || '']);
    const title = i.kind === 'PMC' ? 'Power Management Controller' : i.kind === 'PCHC' ? 'Platform Controller Hub Configuration' : 'USB Type C Physical';
    a('Family', i.kind); a('Version', i.fwVer); a('Release', i.build >= 7000 ? i.signed + ', Engineering' : i.signed); a('Type', 'Independent');
    if (i.kind === 'PHY') a('SKU', i.phySku);
    if (i.kind === 'PMC') { if ((variant === 'CSME' && major >= 12) || (variant === 'CSSPS' && major >= 5) || !/^(APL|BXT|GLK|DG)/.test(i.platform)) a('Chipset SKU', i.pchSku); if (!i.platform.startsWith('DG')) a('Chipset Stepping', i.pchRev[0] === 'U' ? 'Unknown' : i.pchRev[0]); }
    a('TCB Security Version Number', i.svn); a('ARB Security Version Number', i.arb); a('Version Control Number', i.vcn); a('Production Ready', i.pv ? 'Yes' : 'No');
    a('Date', i.date); a('Size', '0x' + hx(i.size)); if (i.meu !== '0.0.0.0000') a('Manifest Extension Utility', i.meu); a('Chipset Support', i.platform);
    r.push(['MEA Database Name', i.nameDb, '', 'db'], ['MEA Support Status', i.unsupported ? 'No' : 'Yes', i.unsupported ? 'bad' : '', 'db'], ['RSA Signature Hash', i.sigHash, '', 'db']);
    R.panels.push({ title, kind: 'iup', rows: r });
  }

  R.ok = true; R.variant = variant; R.family = variantP; R.version = fwVer; R.release = release; R.type = fwType; R.sku = sku; R.platform = platform;
  R.size = engEnd === P_MAX ? null : engEnd; R.nameDb = nameDb; R.supported = !unsupported; R.inDb = fwInDb || rgnOverExtr; R.dbSearched = canSearch;
  R.fd = fd.exist ? { start: rgnBase.v, size: fd.size, me: fd.me, bios: fd.bios, count: fd.count } : null;
  R.fpt = rgnExist ? { start: fptStart, base: pBase, version: fptVersion, count: fptCount, fit: fptHdr.fit, parts: fptFinal } : null;
  R.dbName = nameFw + '_' + rsaSigHash;
  return R;
}

G.MEA = { analyze, _hash: { sha1, sha256, sha384, getHash }, _rsa: { modPow, pssVerify } };
})(typeof window !== 'undefined' ? window : globalThis);
