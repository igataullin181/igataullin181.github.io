(() => {
'use strict';
const $ = s => document.querySelector(s);
const LINE = 22, ROW_H = LINE + 4, IT_H = 50;

const st = {
  A: null, B: null, nameA: '', nameB: '',
  W: 16, enc: 'ascii', gap: 0, minLen: 1, onlyDiff: false,
  ranges: [], master: true, ig: [],
  regS: [], regE: [], diff: 0,
  view: [], rowIdx: null, rowCount: 0,
  sel: -1, selOff: -1, mS: -1, mL: 0, mLen: 0, matches: [], mIdx: -1
};

const hex = (n, l = 0) => n.toString(16).toUpperCase().padStart(l, '0');
const hex2 = v => hex(v, 2);
const esc = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const parseHex = str => {
  const s = String(str ?? '').trim().replace(/^0x/i, '');
  if (!s || !/^[0-9a-f]+$/i.test(s)) return null;
  return parseInt(s, 16);
};
const toNum = v => { if (typeof v === 'number') return v; const x = parseHex(v); return x === null ? -1 : x; };
const cssVar = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();

/* ---------- Ядро сравнения (используется в Web Worker и как запасной вариант) ---------- */
function core(a, b, gap, ig) {
  const n = Math.max(a.length, b.length), m = Math.min(a.length, b.length);
  const np = ig.length >> 1;
  let p = 0, cs = -1, ce = -1, diff = 0;
  const S = [], E = [];
  for (let i = 0; i < n; i++) {
    while (p < np && ig[p * 2 + 1] <= i) p++;
    if (p < np && ig[p * 2] <= i) continue;        // игнорируемый байт: не отличие и не разрыв региона
    if (i < m && a[i] === b[i]) continue;
    diff++;
    if (cs >= 0 && i - ce <= gap) ce = i + 1;
    else { if (cs >= 0) { S.push(cs); E.push(ce); } cs = i; ce = i + 1; }
  }
  if (cs >= 0) { S.push(cs); E.push(ce); }
  return { S, E, diff };
}

let worker = null, reqId = 0;
try {
  const src = core.toString() + ';self.onmessage=function(e){var d=e.data;var r=core(d.a,d.b,d.gap,d.ig);r.id=d.id;self.postMessage(r);};';
  worker = new Worker(URL.createObjectURL(new Blob([src], { type: 'text/javascript' })));
  worker.onmessage = e => { if (e.data.id === reqId) applyResult(e.data); };
  worker.onerror = () => { worker = null; compare(); };
} catch (e) { worker = null; }

/* ---------- Игнорируемые диапазоны ---------- */
function buildIgnore() {
  const list = st.master ? st.ranges.filter(r => r.on && r.s >= 0 && r.len > 0).map(r => [r.s, r.s + r.len]) : [];
  list.sort((x, y) => x[0] - y[0]);
  const merged = [];
  for (const [s, e] of list) {
    const last = merged[merged.length - 1];
    if (last && s <= last[1]) last[1] = Math.max(last[1], e);
    else merged.push([s, e]);
  }
  st.ig = merged.flat();
}
function isIgn(i) {
  const g = st.ig; if (!g.length) return false;
  let lo = 0, hi = g.length / 2 - 1, k = -1;
  while (lo <= hi) { const mid = (lo + hi) >> 1; if (g[mid * 2] <= i) { k = mid; lo = mid + 1; } else hi = mid - 1; }
  return k >= 0 && i < g[k * 2 + 1];
}

/* ---------- Сравнение ---------- */
function compare() {
  st.sel = -1;
  if (!st.A || !st.B) { applyResult({ S: [], E: [], diff: 0 }); return; }
  buildIgnore();
  const id = ++reqId;
  if (worker) {
    $('#stat').textContent = 'Сравнение…';
    worker.postMessage({ id, a: st.A, b: st.B, gap: st.gap, ig: st.ig });
  } else {
    applyResult(core(st.A, st.B, st.gap, st.ig));
  }
}
function applyResult(r) { st.regS = r.S; st.regE = r.E; st.diff = r.diff; st.sel = -1; refresh(); }
let cmpTimer = 0;
const scheduleCompare = () => { clearTimeout(cmpTimer); cmpTimer = setTimeout(compare, 150); };

async function loadFile(which, f) {
  if (!f) return;
  const u = new Uint8Array(await f.arrayBuffer());
  if (which === 'A') { st.A = u; st.nameA = f.name; $('#na').textContent = f.name; }
  else { st.B = u; st.nameB = f.name; $('#nb').textContent = f.name; }
  st.matches = []; st.mS = -1; st.selOff = -1;
  compare();
}

/* ---------- Вычисление видимых регионов и строк ---------- */
function refresh() {
  $('#empty').hidden = !!(st.A && st.B);
  renderColHead();
  applyView(); buildRows(); updateStats();
  renderView(); renderList(); renderMap(); renderInterp();
}
function applyView() {
  st.view = [];
  for (let k = 0; k < st.regS.length; k++) if (st.regE[k] - st.regS[k] >= st.minLen) st.view.push(k);
}
function buildRows() {
  const W = st.W;
  if (!st.A || !st.B) { st.rowIdx = null; st.rowCount = 0; return; }
  if (st.onlyDiff) {
    const rows = [];
    for (const k of st.view) {
      const r0 = Math.floor(st.regS[k] / W), r1 = Math.floor((st.regE[k] - 1) / W);
      for (let r = r0; r <= r1; r++) if (!rows.length || rows[rows.length - 1] !== r) rows.push(r);
    }
    st.rowIdx = rows; st.rowCount = rows.length;
  } else {
    st.rowIdx = null;
    st.rowCount = Math.ceil(Math.max(st.A.length, st.B.length) / W);
  }
}
const rowBase = r => (st.rowIdx ? st.rowIdx[r] : r) * st.W;
function rowOf(off) {
  const r = Math.floor(off / st.W);
  if (!st.rowIdx) return r;
  let lo = 0, hi = st.rowIdx.length - 1, ans = st.rowIdx.length;
  while (lo <= hi) { const m = (lo + hi) >> 1; if (st.rowIdx[m] >= r) { ans = m; hi = m - 1; } else lo = m + 1; }
  return Math.min(ans, st.rowIdx.length - 1);
}
function updateStats() {
  const el = $('#stat');
  if (!st.A || !st.B) { el.textContent = 'Загрузите оба файла'; return; }
  const n = Math.max(st.A.length, st.B.length);
  let ign = 0;
  for (let p = 0; p < st.ig.length; p += 2) { const s = st.ig[p], e = Math.min(st.ig[p + 1], n); if (e > s) ign += e - s; }
  const cnt = st.regS.length
    ? `Регионов: ${st.view.length}${st.view.length !== st.regS.length ? ` (из ${st.regS.length})` : ''} · отличий байт: ${st.diff}`
    : 'Файлы идентичны';
  el.textContent = `${cnt} · игнор: ${ign} Б · A: ${st.A.length} Б, B: ${st.B.length} Б`;
}

/* ---------- Символы ---------- */
let CP = null;
function charOf(v) {
  if (st.enc === 'cp1251') {
    if (!CP) {
      try {
        CP = new Array(256);
        const td = new TextDecoder('windows-1251');
        for (let i = 0; i < 256; i++) {
          const s = td.decode(Uint8Array.of(i));
          CP[i] = (i < 32 || i === 127 || !s || s === '\uFFFD' || s.charCodeAt(0) < 32) ? '·' : esc(s);
        }
      } catch (e) { CP = null; }
    }
    if (CP) return CP[v];
  }
  return v >= 32 && v < 127 ? esc(String.fromCharCode(v)) : '·';
}

/* ---------- Дамп: два столбца рядом (A слева, B справа) ---------- */
function side(x, y, base) {
  const W = st.W;
  const ss = st.sel >= 0 ? st.regS[st.sel] : -1, se = st.sel >= 0 ? st.regE[st.sel] : -1;
  const ms = st.mS, me = st.mS >= 0 ? st.mS + st.mL : -1;
  let hx = '', as = '';
  for (let j = 0; j < W; j++) {
    const i = base + j, g = (j && j % 8 === 0) ? ' g' : '';
    if (i >= x.length) { hx += `<i class="b${g}"></i>`; as += '<i></i>'; continue; }
    const v = x[i];
    const ig = isIgn(i);
    const d = !ig && (i >= y.length || v !== y[i]);
    const inS = i >= ss && i < se, inM = i >= ms && i < me, isSel = i === st.selOff;
    let c = '';
    if (ig) c = 'ig';
    else if (inS) c = d ? 's' : 'c';
    else if (d) c = 'd';
    if (inM) c += ' hit';
    if (isSel) c += ' sb';
    hx += `<i class="b ${c}${g}" data-o="${i}">${hex2(v)}</i>`;
    as += `<i class="${d ? (inS ? 's' : 'd') : ''}">${charOf(v)}</i>`;
  }
  return `${hx}<span class="asc">${as}</span>`;
}
function setSideWidth() {
  const W = st.W, sw = W * 3 + Math.floor((W - 1) / 8) + 2 + W;
  document.documentElement.style.setProperty('--sw', sw);
}
function renderColHead() {
  setSideWidth();
  $('#colhead').innerHTML = `<span class="off"></span><span class="pa">A: ${esc(st.nameA || '—')}</span><span class="pb">B: ${esc(st.nameB || '—')}</span>`;
}
function renderView() {
  const vp = $('#vp'), el = $('#rows');
  $('#sp').style.height = st.rowCount * ROW_H + 'px';
  if (!st.A || !st.B) { el.innerHTML = ''; return; }
  const top = vp.scrollTop, H = vp.clientHeight;
  const first = Math.max(0, Math.floor(top / ROW_H) - 2);
  const last = Math.min(st.rowCount, Math.ceil((top + H) / ROW_H) + 2);
  let html = '';
  for (let r = first; r < last; r++) {
    const base = rowBase(r);
    html += `<div class="ln"><span class="off">${hex(base, 8)}</span><span class="pa">${side(st.A, st.B, base)}</span><span class="pb">${side(st.B, st.A, base)}</span></div>`;
  }
  el.innerHTML = html;
  el.style.transform = `translateY(${first * ROW_H}px)`;
}
function scrollToOff(off) {
  const vp = $('#vp'), r = rowOf(off);
  vp.scrollTop = Math.max(0, r * ROW_H - vp.clientHeight / 2 + ROW_H / 2);
  renderView();
}

/* ---------- Список регионов ---------- */
function renderList() {
  const lst = $('#lst'), el = $('#items');
  $('#lsp').style.height = st.view.length * IT_H + 'px';
  if (!st.view.length || !st.A || !st.B) { el.innerHTML = ''; return; }
  const top = lst.scrollTop, H = lst.clientHeight;
  const first = Math.max(0, Math.floor(top / IT_H) - 3);
  const last = Math.min(st.view.length, Math.ceil((top + H) / IT_H) + 3);
  let html = '';
  for (let v = first; v < last; v++) {
    const k = st.view[v], s = st.regS[k], e = st.regE[k], len = e - s, p = Math.min(len, 6);
    let pa = '', pb = '';
    for (let i = s; i < s + p; i++) {
      pa += (i < st.A.length ? hex2(st.A[i]) : '--') + ' ';
      pb += (i < st.B.length ? hex2(st.B[i]) : '--') + ' ';
    }
    const more = len > p ? ' …' : '';
    html += `<div class="it${k === st.sel ? ' on' : ''}" data-k="${k}" style="top:${v * IT_H}px">`
      + `<div class="t">#${v + 1} ${hex(s, 8)}${len > 1 ? '–' + hex(e - 1, 8) : ''} · ${len} Б</div>`
      + `<div class="pv">A ${pa}${more} → B ${pb}${more}</div></div>`;
  }
  el.innerHTML = html;
}
function ensureListVisible(k) {
  const v = st.view.indexOf(k); if (v < 0) return;
  const lst = $('#lst'), y = v * IT_H;
  if (y < lst.scrollTop || y + IT_H > lst.scrollTop + lst.clientHeight)
    lst.scrollTop = Math.max(0, y - lst.clientHeight / 2 + IT_H / 2);
}
function select(k, fromList) {
  st.sel = k; st.selOff = st.regS[k];
  scrollToOff(st.regS[k]);
  if (!fromList) ensureListVisible(k);
  renderList(); renderMap(); renderInterp();
}
function step(d) {
  if (!st.view.length) return;
  const cur = st.view.indexOf(st.sel);
  let nv;
  if (cur < 0) nv = d > 0 ? 0 : st.view.length - 1;
  else nv = (cur + d + st.view.length) % st.view.length;
  select(st.view[nv], false);
}

window.addEventListener('themechange', () => { try { renderMap(); } catch (e) {} });

/* ---------- Карта отличий ---------- */
function renderMap() {
  const cv = $('#map'), H = cv.clientHeight, Wd = cv.clientWidth;
  if (!H || !Wd) return;
  if (cv.width !== Wd) cv.width = Wd;
  if (cv.height !== H) cv.height = H;
  const g = cv.getContext('2d');
  g.clearRect(0, 0, Wd, H);
  if (!st.A || !st.B) return;
  const n = Math.max(st.A.length, st.B.length); if (!n) return;
  g.fillStyle = cssVar('--map') || '#f97316';
  for (const k of st.view) {
    const y = st.regS[k] / n * H, h = Math.max(2, (st.regE[k] - st.regS[k]) / n * H);
    g.fillRect(0, y, Wd, h);
  }
  if (st.sel >= 0) {
    const k = st.sel;
    g.fillStyle = cssVar('--ac') || '#2563eb';
    g.fillRect(0, st.regS[k] / n * H, Wd, Math.max(3, (st.regE[k] - st.regS[k]) / n * H));
  }
  if (!st.onlyDiff && st.rowCount) {
    const vp = $('#vp'), tot = st.rowCount * ROW_H;
    g.strokeStyle = cssVar('--mut') || '#6b7280';
    g.strokeRect(0.5, vp.scrollTop / tot * H + 0.5, Wd - 1, Math.max(4, vp.clientHeight / tot * H));
  }
}

/* ---------- Интерпретация значений ---------- */
function renderInterp() {
  const el = $('#interp');
  if (!st.A || !st.B || st.selOff < 0) {
    el.innerHTML = '<div class="hint">Кликните байт в дампе: здесь появятся значения в разных форматах.</div>';
    return;
  }
  const off = st.selOff;
  const defs = [
    ['u8', 1, (d, o) => d.getUint8(o)],
    ['i8', 1, (d, o) => d.getInt8(o)],
    ['u16 LE', 2, (d, o) => d.getUint16(o, true)],
    ['u16 BE', 2, (d, o) => d.getUint16(o, false)],
    ['i16 LE', 2, (d, o) => d.getInt16(o, true)],
    ['i16 BE', 2, (d, o) => d.getInt16(o, false)],
    ['u32 LE', 4, (d, o) => d.getUint32(o, true)],
    ['u32 BE', 4, (d, o) => d.getUint32(o, false)],
    ['i32 LE', 4, (d, o) => d.getInt32(o, true)],
    ['i32 BE', 4, (d, o) => d.getInt32(o, false)],
  ];
  const get = (arr, size, fn) => off + size <= arr.length
    ? fn(new DataView(arr.buffer, arr.byteOffset, arr.byteLength), off) : '—';
  let rows = '';
  for (const [name, size, fn] of defs) {
    const a = get(st.A, size, fn), b = get(st.B, size, fn);
    rows += `<tr class="${a !== b ? 'dif' : ''}"><td>${name}</td><td>${a}</td><td>${b}</td></tr>`;
  }
  el.innerHTML = `<div>Смещение <b>${hex(off, 8)}</b></div>`
    + `<table><tr><td></td><td>A</td><td>B</td></tr>${rows}</table>`;
}

/* ---------- Поиск ---------- */
function parsePattern() {
  const raw = $('#sq').value.trim();
  if (!raw) return null;
  if ($('#smode').value === 'hex') {
    const h = raw.replace(/0x/gi, '').replace(/[\s,:\-]/g, '');
    if (!h.length || h.length % 2 || /[^0-9a-f]/i.test(h)) return 'bad';
    const out = new Uint8Array(h.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
    return out;
  }
  return new TextEncoder().encode(raw);
}
function findAll(arr, p, limit) {
  const out = [];
  if (!arr || !p || !p.length || p.length > arr.length) return out;
  const f = p[0], last = arr.length - p.length;
  for (let i = 0; i <= last; i++) {
    if (arr[i] !== f) continue;
    let ok = true;
    for (let j = 1; j < p.length; j++) if (arr[i + j] !== p[j]) { ok = false; break; }
    if (ok) { out.push(i); if (out.length >= limit) break; }
  }
  return out;
}
function doSearch() {
  const res = $('#sstat');
  if (!st.A || !st.B) { res.textContent = 'Сначала загрузите файлы'; return; }
  const p = parsePattern();
  if (p === null) { res.textContent = 'Введите шаблон'; return; }
  if (p === 'bad') { res.textContent = 'Некорректный hex'; return; }
  const ma = findAll(st.A, p, 5000), mb = findAll(st.B, p, 5000);
  st.matches = [...new Set([...ma, ...mb])].sort((x, y) => x - y);
  st.mLen = p.length; st.mIdx = -1; st.mS = -1;
  res.textContent = `Найдено: ${st.matches.length} (A: ${ma.length}, B: ${mb.length})`;
  if (st.matches.length) goMatch(1);
  else renderView();
}
function goMatch(d) {
  const n = st.matches.length; if (!n) return;
  st.mIdx = st.mIdx < 0 ? (d > 0 ? 0 : n - 1) : (st.mIdx + d + n) % n;
  const off = st.matches[st.mIdx];
  st.mS = off; st.mL = st.mLen; st.selOff = off;
  scrollToOff(off); renderInterp();
  $('#sstat').textContent = `${st.mIdx + 1} / ${n} · смещение ${hex(off, 8)}`;
}

/* ---------- Игнорируемые диапазоны: интерфейс ---------- */
function renderIgn() {
  $('#master').checked = st.master;
  $('#ignlist').innerHTML = st.ranges.length ? st.ranges.map((r, i) => `
    <div class="irow">
      <input type="checkbox" data-i="${i}" data-f="on" ${r.on ? 'checked' : ''} title="Вкл / выкл">
      <input type="text" class="nm" data-i="${i}" data-f="name" value="${esc(r.name)}">
      <input type="text" class="hx" data-i="${i}" data-f="s" value="${r.s >= 0 ? hex(r.s) : ''}" placeholder="начало hex">
      <input type="text" class="hx" data-i="${i}" data-f="len" value="${r.len > 0 ? hex(r.len) : ''}" placeholder="длина hex">
      <button data-i="${i}" data-act="del" title="Удалить">✕</button>
    </div>`).join('') : '<div class="hint">Диапазонов нет. Нажмите «+ Добавить».</div>';
  const enabled = st.ranges.filter(r => r.on).length;
  $('#ignbtn').textContent = `Игнор-диапазоны (${enabled}/${st.ranges.length})`;
}
function download(blob, name) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob); a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
function bytesHex(arr, s, e) {
  const out = [];
  for (let i = s; i < e; i++) out.push(i < arr.length ? hex2(arr[i]) : '--');
  return out.join(' ');
}
function exportRegions(fmt) {
  if (!st.A || !st.B) return;
  const LIM = 4096, lines = [];
  if (fmt === 'csv') lines.push('n,start_hex,end_hex,length,A_hex,B_hex,truncated');
  st.view.forEach((k, v) => {
    const s = st.regS[k], e = st.regE[k], len = e - s, cut = Math.min(len, LIM);
    const ah = bytesHex(st.A, s, s + cut), bh = bytesHex(st.B, s, s + cut);
    if (fmt === 'csv') lines.push([v + 1, hex(s, 8), hex(e - 1, 8), len, ah, bh, len > LIM ? 1 : 0].join(','));
    else lines.push(`#${v + 1}  ${hex(s, 8)}..${hex(e - 1, 8)}  (${len} Б)\n  A: ${ah}${len > LIM ? ' …' : ''}\n  B: ${bh}${len > LIM ? ' …' : ''}`);
  });
  download(new Blob([lines.join('\n')], { type: fmt === 'csv' ? 'text/csv' : 'text/plain' }), `diff-regions.${fmt}`);
}

/* ---------- События ---------- */
$('#fa').onchange = e => loadFile('A', e.target.files[0]);
$('#fb').onchange = e => loadFile('B', e.target.files[0]);
$('#w').onchange = e => { st.W = +e.target.value; refresh(); };
$('#gap').onchange = e => { st.gap = Math.max(0, +e.target.value || 0); compare(); };
$('#minlen').oninput = e => { st.minLen = Math.max(1, +e.target.value || 1); refresh(); };
$('#enc').onchange = e => { st.enc = e.target.value; renderView(); };
$('#onlydiff').onchange = e => { st.onlyDiff = e.target.checked; st.rowIdx = null; refresh(); $('#vp').scrollTop = 0; };
$('#prev').onclick = () => step(-1);
$('#next').onclick = () => step(1);
$('#go').addEventListener('keydown', e => {
  if (e.key !== 'Enter') return;
  const off = parseHex($('#go').value);
  if (off === null || !st.A || !st.B) return;
  st.selOff = off; scrollToOff(off); renderInterp();
});
$('#exp-csv').onclick = () => exportRegions('csv');
$('#exp-txt').onclick = () => exportRegions('txt');

$('#sbtn').onclick = doSearch;
$('#sq').addEventListener('keydown', e => { if (e.key === 'Enter') doSearch(); });
$('#snext').onclick = () => goMatch(1);
$('#sprev').onclick = () => goMatch(-1);

$('#ignbtn').onclick = () => {
  const p = $('#ignpanel'); p.hidden = !p.hidden;
  if (!p.hidden) renderIgn();
};
$('#master').onchange = e => { st.master = e.target.checked; compare(); };
$('#addr').onclick = () => { st.ranges.push({ name: `Диапазон ${st.ranges.length + 1}`, s: 0, len: 0, on: true }); renderIgn(); };
$('#allon').onclick = () => { st.ranges.forEach(r => r.on = true); renderIgn(); compare(); };
$('#alloff').onclick = () => { st.ranges.forEach(r => r.on = false); renderIgn(); compare(); };
$('#ignlist').addEventListener('input', e => {
  const t = e.target, i = +t.dataset.i, f = t.dataset.f;
  const r = st.ranges[i]; if (!r || !f) return;
  if (f === 'name') r.name = t.value;
  else if (f === 's') { const v = parseHex(t.value); r.s = v === null ? -1 : v; }
  else if (f === 'len') { const v = parseHex(t.value); r.len = v === null ? 0 : v; }
  scheduleCompare();
});
$('#ignlist').addEventListener('change', e => {
  const t = e.target;
  if (t.dataset.f === 'on') { st.ranges[+t.dataset.i].on = t.checked; renderIgn(); compare(); }
});
$('#ignlist').addEventListener('click', e => {
  const b = e.target.closest('[data-act="del"]'); if (!b) return;
  st.ranges.splice(+b.dataset.i, 1); renderIgn(); compare();
});
$('#ijexp').onclick = () => {
  const data = {
    format: 'hex-compare-ignore', version: 1,
    ranges: st.ranges.map(r => ({ name: r.name, start: '0x' + hex(Math.max(0, r.s)), length: '0x' + hex(Math.max(0, r.len)), enabled: r.on }))
  };
  download(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }), 'ignore-ranges.json');
};
$('#ijimp').onchange = async e => {
  const f = e.target.files[0]; if (!f) return;
  try {
    const d = JSON.parse(await f.text());
    const arr = Array.isArray(d) ? d : d.ranges;
    if (!Array.isArray(arr)) throw new Error('no ranges');
    st.ranges = arr.map((r, i) => ({
      name: String(r.name ?? `Диапазон ${i + 1}`),
      s: toNum(r.start), len: Math.max(0, toNum(r.length)), on: r.enabled !== false
    }));
    renderIgn(); compare();
  } catch (err) { alert('Не удалось прочитать файл диапазонов'); }
  e.target.value = '';
};

$('#vp').addEventListener('scroll', () => { $('#colhead').scrollLeft = $('#vp').scrollLeft; renderView(); renderMap(); });
$('#vp').addEventListener('click', e => {
  const t = e.target.closest('[data-o]'); if (!t) return;
  st.selOff = +t.dataset.o; renderView(); renderInterp();
});
$('#lst').addEventListener('scroll', renderList);
$('#items').addEventListener('click', e => {
  const it = e.target.closest('.it'); if (it) select(+it.dataset.k, true);
});
$('#map').addEventListener('click', e => {
  if (!st.view.length || !st.A) return;
  const cv = e.currentTarget, n = Math.max(st.A.length, st.B.length);
  const y = e.offsetY / cv.clientHeight * n;
  let best = -1, bd = Infinity;
  for (const k of st.view) {
    const d = Math.abs((st.regS[k] + st.regE[k]) / 2 - y);
    if (d < bd) { bd = d; best = k; }
  }
  if (best >= 0) select(best, false);
});

document.addEventListener('keydown', e => {
  if (/INPUT|SELECT|TEXTAREA/.test(e.target.tagName)) return;
  if (e.key === 'n') step(1);
  else if (e.key === 'p') step(-1);
});

// Копирование: из выделения берём только байты (без смещений и ASCII), строки разделяем переводом строки
document.addEventListener('copy', e => {
  const sel = window.getSelection();
  if (!sel || sel.isCollapsed) return;
  const out = [];
  document.querySelectorAll('#vp .ln').forEach(ln => {
    if (!sel.containsNode(ln, true)) return;
    const parts = [];
    ['.pa', '.pb'].forEach(side => {
      const bytes = [...ln.querySelectorAll(side + ' .b[data-o]')].filter(el => sel.containsNode(el, true));
      if (bytes.length) parts.push(bytes.map(el => el.textContent).join(' '));
    });
    if (parts.length) out.push(parts.join('   |   '));
  });
  if (!out.length) return;
  e.clipboardData.setData('text/plain', out.join('\n'));
  e.preventDefault();
});
window.addEventListener('dragover', e => e.preventDefault());
window.addEventListener('drop', async e => {
  e.preventDefault();
  const fs = [...(e.dataTransfer?.files || [])];
  if (!fs.length) return;
  if (fs.length >= 2) { await loadFile('A', fs[0]); await loadFile('B', fs[1]); }
  else await loadFile(st.A ? 'B' : 'A', fs[0]);
});

new ResizeObserver(() => { renderView(); renderList(); renderMap(); }).observe($('#vp'));
new ResizeObserver(() => renderList()).observe($('#lst'));

refresh();
renderIgn();
})();
