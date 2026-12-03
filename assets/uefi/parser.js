/* Разбор образа UEFI/PI: дескриптор флешки, тома FV, файлы FFS, секции, вложенные тома, LZMA.
   Чистый JS без DOM. Узлы хранят buf (буфер, в котором лежат данные) и o (смещение в buf),
   поэтому любой узел можно выгрузить: buf.subarray(o, o + size). */
(function () {
'use strict';

const LZMA_GUID = 'EE4E5898-3914-4259-9D6E-DC7BD79403CF';
const FFS_TYPES = {0x01:'RAW',0x02:'FREEFORM',0x03:'SECURITY_CORE',0x04:'PEI_CORE',0x05:'DXE_CORE',0x06:'PEIM',
  0x07:'DRIVER',0x08:'COMBINED_PEIM_DRIVER',0x09:'APPLICATION',0x0A:'MM',0x0B:'FV_IMAGE',0x0C:'COMBINED_MM_DXE',0x0D:'MM_CORE'};
const SEC_TYPES = {0x01:'COMPRESSION',0x02:'GUID_DEFINED',0x10:'PE32',0x11:'PIC',0x12:'TE',0x13:'DXE_DEPEX',
  0x14:'VERSION',0x15:'USER_INTERFACE',0x16:'COMPATIBILITY16',0x17:'FV_IMAGE',0x18:'FREEFORM_SUBTYPE_GUID',
  0x19:'RAW',0x1B:'PEI_DEPEX',0x1C:'MM_DEPEX'};
const REGION_NAMES = ['Дескриптор', 'BIOS', 'ME', 'GbE', 'Platform Data'];

const hx = (n, l = 0) => n.toString(16).toUpperCase().padStart(l, '0');
const u16 = (b, o) => b[o] | (b[o + 1] << 8);
const u24 = (b, o) => b[o] | (b[o + 1] << 8) | (b[o + 2] << 16);
const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;

function guidAt(b, o) {
  let tail = '';
  for (let i = 8; i < 16; i++) tail += hx(b[o + i], 2);
  return `${hx(u32(b, o), 8)}-${hx(u16(b, o + 4), 4)}-${hx(u16(b, o + 6), 4)}-${tail.slice(0, 4)}-${tail.slice(4)}`;
}
function utf16(b, s, e) {
  let out = '';
  for (let i = s; i + 1 < e; i += 2) {
    const c = b[i] | (b[i + 1] << 8);
    if (c === 0) break;
    out += String.fromCharCode(c);
  }
  return out;
}
function findSig(b, from, to) {
  for (let i = from; i + 4 <= to; i++) {
    if (b[i] === 0x5F && b[i + 1] === 0x46 && b[i + 2] === 0x56 && b[i + 3] === 0x48) return i;   // "_FVH"
  }
  return -1;
}

/* ---------- Дескриптор флешки ---------- */
function parseDescriptor(b) {
  if (b.length < 0x1000 || u32(b, 0x10) !== 0x0FF0A55A) return null;
  const regions = [];
  for (let i = 1; i < 5; i++) {
    const v = u32(b, 0x40 + i * 4);
    const base = (v & 0x7FFF) << 12;
    const limit = (((v >>> 16) & 0x7FFF) << 12) | 0xFFF;
    if (v === 0 || v === 0xFFFFFFFF || limit < base) continue;
    regions.push({ name: REGION_NAMES[i], base: base >>> 0, end: (limit + 1) >>> 0 });
  }
  return { regions };
}

/* ---------- Секции ---------- */
function parseSections(ctx, buf, start, end, absBase, depth) {
  const out = [];
  let o = start;
  while (o + 4 <= end) {
    let size = u24(buf, o), hdr = 4;
    if (size === 0xFFFFFF) { size = u32(buf, o + 4); hdr = 8; }
    const type = buf[o + 3];
    if (size < hdr || o + size > end) break;
    const node = {
      kind: 'section', typeId: type, typeName: SEC_TYPES[type] || `0x${hx(type, 2)}`,
      buf, o, size, hdr, abs: absBase === null ? null : absBase + o,
      children: [], name: null, info: null, search: ''
    };
    const body = o + hdr, bend = o + size;
    if (type === 0x15) {
      node.name = utf16(buf, body, bend);
      node.info = node.name;
    } else if (type === 0x14 && bend - body >= 2) {
      node.info = `build ${u16(buf, body)} ${utf16(buf, body + 2, bend)}`;
    } else if (type === 0x01 && bend - body >= 5) {
      const uncomp = u32(buf, body), ct = buf[body + 4];
      node.info = `распакованный размер ${uncomp}, тип ${ct}`;
      if (ct === 0) {
        node.children = parseSections(ctx, buf, body + 5, bend, absBase, depth + 1);
      } else if (ct === 1) {
        try {
          const dec = (ctx.tiano || globalThis.UefiTiano).decompress(buf.subarray(body + 5, bend), 1);
          node.decompressed = dec;
          node.info = `Tiano, распаковано ${dec.length} Б`;
          node.children = parseSections(ctx, dec, 0, dec.length, null, depth + 1);
        } catch (e) {
          node.error = e.message;
        }
      } else {
        node.note = `неизвестный тип сжатия ${ct}`;
      }
    } else if (type === 0x02 && bend - body >= 20) {
      const g = guidAt(buf, body), dataOff = u16(buf, body + 16);
      node.guid = g;
      if (g === LZMA_GUID) {
        try {
          const payload = buf.subarray(o + dataOff, bend);
          const dec = (ctx.lzma || globalThis.UefiLzma).decode(payload);
          node.decompressed = dec;
          node.info = `LZMA, распаковано ${dec.length} Б`;
          node.children = parseSections(ctx, dec, 0, dec.length, null, depth + 1);
        } catch (e) {
          node.error = e.message;
        }
      } else {
        node.note = 'неизвестный GUID секции, содержимое не раскрыто';
      }
    } else if (type === 0x17 && depth < 8) {
      node.children = scanFVs(ctx, buf, body, bend, absBase, depth + 1);
    }
    node.search = `${node.typeName} ${node.name || ''} ${node.guid || ''}`.toLowerCase();
    out.push(node);
    o += size;
    o = (o + 3) & ~3;
  }
  return out;
}

/* ---------- Файлы FFS ---------- */
function parseFiles(ctx, buf, start, end, absBase, depth) {
  const files = [];
  let o = start;
  while (o + 24 <= end) {
    const type = buf[o + 0x12];
    const attr = buf[o + 0x13];
    const large = (attr & 0x01) !== 0;
    const hdr = large ? 32 : 24;
    const size = large ? u32(buf, o + 0x18) : u24(buf, o + 0x14);
    if (type === 0 || type === 0xFF || size < hdr || o + size > end) break;
    if (type !== 0xF0) {
      const sections = parseSections(ctx, buf, o + hdr, o + size, absBase, depth);
      const f = {
        kind: 'file', typeId: type, typeName: FFS_TYPES[type] || `0x${hx(type, 2)}`,
        buf, o, size, hdr, abs: absBase === null ? null : absBase + o,
        guid: guidAt(buf, o), name: null, children: sections, search: ''
      };
      const ui = sections.find(s => s.typeId === 0x15);
      if (ui) f.name = ui.name;
      f.search = `${f.name || ''} ${f.typeName} ${f.guid}`.toLowerCase();
      files.push(f);
    }
    o += size;
    o = (o + 7) & ~7;
  }
  return files;
}

/* ---------- Тома FV ---------- */
function parseFV(ctx, buf, start, limit, absBase, depth) {
  if (start < 0 || start + 0x48 > limit) return null;
  if (u32(buf, start + 0x24) !== 0) return null;
  const len = u32(buf, start + 0x20);
  const hdr = u16(buf, start + 0x30);
  if (hdr < 0x38 || len < hdr || start + len > limit) return null;
  let sum = 0;
  for (let i = 0; i + 1 < hdr; i += 2) sum = (sum + u16(buf, start + i)) & 0xFFFF;
  const attr = u32(buf, start + 0x2C);
  const fvAbs = absBase === null ? null : absBase + start;
  const files = parseFiles(ctx, buf, start + ((hdr + 7) & ~7), start + len, absBase, depth);
  return {
    kind: 'fv', buf, o: start, size: len, hdr, abs: fvAbs,
    guid: guidAt(buf, start + 0x10), attr, csumOk: sum === 0,
    children: files, region: null, search: `fv ${guidAt(buf, start + 0x10)}`.toLowerCase()
  };
}
function scanFVs(ctx, buf, from, to, absBase, depth) {
  const out = [];
  for (let p = from; p + 4 <= to;) {
    const i = findSig(buf, p, to);
    if (i < 0) break;
    const fv = parseFV(ctx, buf, i - 0x28, to, absBase, depth);
    if (fv) { out.push(fv); p = fv.o + fv.size; } else p = i + 4;
  }
  return out;
}


/* ---------- Таблица разделов Intel ME ($FPT) ---------- */
function fptName(b, o) {
  if (b[o] === 0xFF) return null;
  let s = '';
  for (let i = 0; i < 4; i++) {
    const c = b[o + i];
    if (c === 0) break;
    if (c < 0x21 || c > 0x7E) return undefined;
    s += String.fromCharCode(c);
  }
  return s === '' ? null : s;
}
function findFPT(u8, from, to) {
  for (let p = from; p + 0x20 <= to; p++) {
    if (u8[p] !== 0x24 || u8[p + 1] !== 0x46 || u8[p + 2] !== 0x50 || u8[p + 3] !== 0x54) continue; // "$FPT"
    const n = u32(u8, p + 4);
    if (n < 1 || n > 64) continue;
    const cands = [...new Set([u8[p + 0x0A], 0x20, 0x10])].filter(h => h >= 0x10 && h <= 0x40);
    for (const h of cands) {
      const e0 = p + h;
      if (e0 + n * 0x20 > to) continue;
      const ents = [];
      let ok = true;
      for (let k = 0; k < n && ok; k++) {
        const o = e0 + k * 0x20;
        const name = fptName(u8, o);
        const owner = fptName(u8, o + 4);
        if (name === undefined || owner === undefined) { ok = false; break; }
        if (name === null) continue;
        ents.push({ name, owner: owner || '', off: u32(u8, o + 8), size: u32(u8, o + 12) });
      }
      if (ok && ents.length) return { pos: p, headerLen: h, count: n, entries: ents };
    }
  }
  return null;
}


/* ---------- Директории $CPD (модули Intel ME) ---------- */
// Заголовок "$CPD" + число записей (u32 по +4); записи начинаются с +0x14 и занимают 0x18 байт:
// имя (12 байт, ASCII, с нулём в конце), смещение (u32: 24 бита смещения, бит 25 — Huffman), длина (u32).
// Смещение отсчитывается от начала $CPD.
function cpdName(b, o) {
  let s = '';
  for (let i = 0; i < 12; i++) {
    const c = b[o + i];
    if (c === 0) break;
    if (c < 0x21 || c > 0x7E) return null;
    s += String.fromCharCode(c);
  }
  return s;
}
function findCPD(u8, from, to) {
  const out = [];
  for (let p = from; p + 0x20 <= to; p++) {
    if (u8[p] !== 0x24 || u8[p + 1] !== 0x43 || u8[p + 2] !== 0x50 || u8[p + 3] !== 0x44) continue; // "$CPD"
    const n = u32(u8, p + 4);
    if (n < 1 || n > 512 || p + 0x14 + n * 0x18 > to) continue;
    const entries = [];
    let ok = true;
    for (let k = 0; k < n && ok; k++) {
      const o = p + 0x14 + k * 0x18;
      const name = cpdName(u8, o);
      if (!name) { ok = false; break; }
      const raw = u32(u8, o + 12);
      const off = raw & 0xFFFFFF;
      entries.push({ name, off, huff: ((raw >>> 25) & 1) === 1, len: u32(u8, o + 16), abs: p + off });
    }
    if (ok) { out.push({ pos: p, count: n, entries }); p += 0x14 + n * 0x18 - 1; }
  }
  return out;
}


/* ---------- Манифесты $MN2 ---------- */
// Тег "$MN2" стоит на +0x1C от начала заголовка. Подтверждено на образе: тип (u32 +0x00) = 4,
// длина заголовка в словах (+0x04), вендор (+0x10) = 0x8086 (Intel), дата BCD (+0x14), размер (+0x18).
// Поля версии (+0x24..) не подтверждены: здесь они отдаются как сырые слова.
function findMN2(u8, from, to) {
  const out = [];
  for (let p = from; p + 4 <= to; p++) {
    if (u8[p] !== 0x24 || u8[p + 1] !== 0x4D || u8[p + 2] !== 0x4E || u8[p + 3] !== 0x32) continue; // "$MN2"
    const s = p - 0x1C;
    if (s < from) continue;
    const type = u32(u8, s), hdrDw = u32(u8, s + 4), vendor = u32(u8, s + 0x10);
    const dateRaw = u32(u8, s + 0x14), size = u32(u8, s + 0x18);
    if (type !== 4 || vendor !== 0x8086) continue;
    const hx8 = v => v.toString(16).padStart(8, '0');
    const bcd = v => { const h = hx8(v); return `${h.slice(0, 4)}-${h.slice(4, 6)}-${h.slice(6, 8)}`; };
    const raw = [];
    for (let o = 0; o < 0x40; o += 4) raw.push(u32(u8, s + o));
    out.push({ start: s, tagPos: p, type, hdrDwords: hdrDw, vendor, date: bcd(dateRaw), sizeDw: size, raw });
    p += 3;
  }
  return out;
}

/* Признаки вендора BIOS/OEM: строки, которые встречаются в образе (подсказка, не доказательство) */
function findVendorHints(u8) {
  const names = ['Phoenix', 'AMI', 'American Megatrends', 'Insyde', 'Lenovo', 'Dell', 'Hewlett', 'HP ', 'ASUS', 'Gigabyte', 'MSI', 'Acer', 'Intel', 'Premium', 'Standard', 'Corporate'];
  const text = new TextDecoder('windows-1252').decode(u8);   // работает и в браузере, и в Node
  const res = {};
  for (const n of names) {
    let c = 0, i = -1;
    while ((i = text.indexOf(n, i + 1)) !== -1 && c < 9999) c++;
    if (c) res[n.trim()] = c;
  }
  return res;
}

/* ---------- Образ целиком ---------- */
function parseImage(u8, ctx) {
  ctx = ctx || {};
  const desc = parseDescriptor(u8);
  const fvs = scanFVs(ctx, u8, 0, u8.length, 0, 0);
  if (desc) {
    for (const fv of fvs) {
      const r = desc.regions.find(r => fv.abs >= r.base && fv.abs < r.end);
      fv.region = r ? r.name : null;
    }
  }
  return { size: u8.length, descriptor: desc, fvs };
}

/* Список всех файлов с путём (для экспорта) */
function flatten(image) {
  const rows = [];
  image.fvs.forEach((fv, fi) => {
    fv.children.forEach(f => {
      const sections = f.children.length;
      rows.push({ fv: fi + 1, region: fv.region || '', file: f, name: f.name || '', guid: f.guid, type: f.typeName,
        abs: f.abs, size: f.size, sections });
    });
  });
  return rows;
}

globalThis.UefiParser = { parseImage, parseDescriptor, flatten, guidAt, findFPT, findCPD, findMN2, findVendorHints, LZMA_GUID };
})();
