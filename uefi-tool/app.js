/* UEFI Tool (web). The parser is the UEFITool engine (LongSoft/UEFITool, BSD-2-Clause) compiled to WebAssembly,
   this file is the browser interface. */
(() => {
'use strict';
const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const hex = (n, l = 0) => Number(n).toString(16).toUpperCase().padStart(l, '0');
const ROW = 20;

let M = null, modPromise = null;                 // WASM module
let nodes = [], kids = [], roots = [], depth = [];
let expanded = new Set(), flat = [], sel = -1, FILE = '', LAST_BUF = null;
let rtab = 'info', btab = 'parser', hexPage = 0;
let messages = [], fitRows = [], security = '', searchRes = [];

/* ---------- engine ---------- */
function engine() {
  if (!modPromise) modPromise = (typeof UEFIToolModule === 'function' ? UEFIToolModule() : Promise.reject(new Error('uefitool.js не загружен'))).then(m => (M = m));
  return modPromise;
}
const js = p => M.UTF8ToString(p);
function nodeData(id, kind) {
  const n = M._ut_data(id, kind);
  if (n <= 0) return new Uint8Array(0);
  return M.HEAPU8.slice(M._ut_data_ptr(), M._ut_data_ptr() + n);
}

/* ---------- open / parse ---------- */
async function openFile(file) {
  if (!file) return;
  status('Чтение ' + file.name + '…');
  const buf = new Uint8Array(await file.arrayBuffer());
  LAST_BUF = file; FILE = file.name;
  await engine();
  status('Разбор ' + file.name + ' (' + (buf.length / 1048576).toFixed(2) + ' МБ)…');
  await new Promise(r => setTimeout(r, 30));      // let the browser paint the status first
  const t0 = performance.now();
  const p = M._ut_alloc(buf.length);
  if (!p) { status('Недостаточно памяти для файла такого размера.'); return; }
  M.HEAPU8.set(buf, p);
  const rc = M._ut_parse(p, buf.length);
  M._ut_free(p);
  if (rc !== 0) {
    nodes = []; kids = []; roots = []; flat = []; sel = -1; render();
    $('#rbody').innerHTML = '<div class="hint">Не удалось разобрать образ (код ' + rc + ').<br>Файл не похож на образ UEFI/Intel/AMD, капсулу или том FFS.</div>';
    $('#st1').textContent = 'Ошибка разбора: ' + FILE + ' (код ' + rc + ')'; $('#st2').textContent = '';
    setBottomTabs(false); return;
  }
  nodes = JSON.parse(js(M._ut_tree_json()));
  messages = JSON.parse(js(M._ut_messages_json()));
  fitRows = JSON.parse(js(M._ut_fit_json()));
  security = js(M._ut_security());
  kids = nodes.map(() => []); roots = []; depth = new Array(nodes.length).fill(0);
  for (const n of nodes) { if (n.p < 0) roots.push(n.i); else { kids[n.p].push(n.i); depth[n.i] = depth[n.p] + 1; } }
  expanded = new Set(roots.filter(i => kids[i].length));
  for (const r of roots) if (kids[r].length) for (const c of kids[r]) if (nodes[c].t === 'Region' && kids[c].length < 40) { /* keep regions collapsed */ }
  searchRes = [];
  setBottomTabs(true);
  buildFlat();
  select(roots.length ? roots[0] : -1);
  $('#st1').textContent = 'Открыт: ' + FILE;
  $('#st2').textContent = nodes.length + ' элементов · ' + ((performance.now() - t0) / 1000).toFixed(2) + ' с';
  $('#stat').textContent = '';
  document.querySelector('[data-act=reopen]').disabled = false;
  showBottom(fitRows.length ? 'parser' : 'parser');
}
function setBottomTabs(ok) {
  $('[data-bt=fit]').disabled = !ok || !fitRows.length;
  $('[data-bt=security]').disabled = !ok || !security;
  $('[data-bt=search]').disabled = !ok;
}
function status(t) { $('#st1').textContent = t; }

/* ---------- tree ---------- */
function buildFlat() {
  flat = [];
  const walk = id => { flat.push(id); if (expanded.has(id)) for (const c of kids[id]) walk(c); };
  for (const r of roots) walk(r);
  $('#sz').style.height = (flat.length * ROW) + 'px';
  render();
}
function render() {
  const tree = $('#tree'), top = tree.scrollTop, h = tree.clientHeight;
  const a = Math.max(0, Math.floor(top / ROW) - 5), b = Math.min(flat.length, Math.ceil((top + h) / ROW) + 5);
  const rows = $('#rows'); rows.style.transform = 'translateY(' + (a * ROW) + 'px)';
  let html = '';
  for (let i = a; i < b; i++) {
    const n = nodes[flat[i]], d = depth[n.i], has = kids[n.i].length > 0;
    const tg = has ? (expanded.has(n.i) ? '▾' : '▸') : '';
    html += '<div class="r m' + n.m + (n.i === sel ? ' sel' : '') + '" data-i="' + n.i + '">' +
      '<div class="nm" style="padding-left:' + (d * 14 + 4) + 'px"><span class="tg" data-tg="1">' + tg + '</span><span class="t">' + esc(n.n) + '</span></div>' +
      '<div>' + esc(n.a) + '</div><div>' + esc(n.t) + '</div><div>' + esc(n.s) + '</div><div>' + esc(n.x) + '</div></div>';
  }
  rows.innerHTML = html;
  if (!nodes.length) rows.innerHTML = '';
}
function toggle(id) {
  if (!kids[id].length) return;
  if (expanded.has(id)) expanded.delete(id); else expanded.add(id);
  buildFlat();
}
function reveal(id) {
  let p = nodes[id].p; while (p >= 0) { expanded.add(p); p = nodes[p].p; }
  buildFlat();
  const row = flat.indexOf(id), tree = $('#tree');
  if (row >= 0) {
    if (row * ROW < tree.scrollTop) tree.scrollTop = row * ROW;
    else if ((row + 1) * ROW > tree.scrollTop + tree.clientHeight) tree.scrollTop = (row + 1) * ROW - tree.clientHeight;
  }
  render();
}
function select(id, doReveal) {
  sel = id;
  if (id >= 0 && doReveal) reveal(id); else render();
  showRight();
  const n = nodes[id];
  if (n) $('#st2').textContent = path(id) + ' · base ' + hex(n.base) + 'h · offset ' + hex(n.off) + 'h · size ' + hex(n.fs) + 'h';
  for (const b of document.querySelectorAll('[data-needs]')) b.disabled = id < 0;
}
function path(id) { const p = []; for (let x = id; x >= 0; x = nodes[x].p) p.unshift(nodes[x].n); return p.slice(-4).join(' / '); }

/* ---------- right pane ---------- */
function showRight() {
  for (const b of document.querySelectorAll('#rtabs button')) b.classList.toggle('on', b.dataset.rt === rtab);
  const body = $('#rbody'), bar = $('#rbar');
  if (sel < 0) { bar.style.display = 'none'; return; }
  if (rtab === 'info') {
    bar.style.display = 'none'; body.className = 'body';
    body.textContent = js(M._ut_info(sel));
  } else {
    const data = nodeData(sel, 3), pages = Math.max(1, Math.ceil(data.length / 0x2000));
    hexPage = Math.min(hexPage, pages - 1);
    bar.style.display = 'flex';
    bar.innerHTML = '<button id="hp">◀</button><span>Страница ' + (hexPage + 1) + ' из ' + pages + ' · ' + data.length + ' байт · base ' + hex(nodes[sel].base) + 'h</span><button id="hn">▶</button>';
    $('#hp').onclick = () => { if (hexPage > 0) { hexPage--; showRight(); } };
    $('#hn').onclick = () => { if (hexPage < pages - 1) { hexPage++; showRight(); } };
    const start = hexPage * 0x2000, end = Math.min(data.length, start + 0x2000);
    let out = '';
    for (let o = start; o < end; o += 16) {
      let h = '', c = '';
      for (let k = 0; k < 16; k++) {
        if (o + k < end) { const v = data[o + k]; h += hex(v, 2) + ' '; c += v >= 32 && v < 127 ? String.fromCharCode(v) : '.'; } else h += '   ';
        if (k === 7) h += ' ';
      }
      out += '<span class="ha">' + hex(o, 8) + '</span>  ' + h + ' <span class="hc">' + esc(c) + '</span>\n';
    }
    body.className = 'body hexbody'; body.innerHTML = out || '<span class="hc">(пусто)</span>';
  }
}

/* ---------- bottom pane ---------- */
function showBottom(t) {
  btab = t;
  for (const b of document.querySelectorAll('#btabs button')) b.classList.toggle('on', b.dataset.bt === t);
  const el = $('#bbody');
  if (t === 'parser') {
    el.innerHTML = messages.length ? messages.map((m, i) => '<div class="msg" data-m="' + i + '">' + esc(m.t) + '</div>').join('') : '<div class="hint">Сообщений парсера нет.</div>';
  } else if (t === 'fit') {
    el.innerHTML = '<table class="t"><tr><th>Address</th><th>Size</th><th>Version</th><th>Checksum</th><th>Type</th><th>Information</th></tr>' +
      fitRows.map((r, i) => '<tr class="c" data-f="' + i + '">' + r.r.map(c => '<td>' + esc(c) + '</td>').join('') + '</tr>').join('') + '</table>';
  } else if (t === 'security') {
    el.innerHTML = '<pre style="margin:0;white-space:pre-wrap">' + esc(security) + '</pre>';
  } else if (t === 'search') {
    renderSearch();
  }
}
function renderSearch() {
  const el = $('#bbody');
  if (!el.querySelector('.srch')) {
    el.innerHTML = '<div class="srch"><select id="sm"><option value="hex">Hex-шаблон</option><option value="guid">GUID</option><option value="text">Текст</option></select>' +
      '<input type="text" id="sq" placeholder="Например: DEADBEEF, ..AA или 9B680FCE-AD6B-4F3A-B60B-F59899003443"><select id="ss"><option value="all">Заголовок и тело</option><option value="header">Заголовок</option><option value="body">Тело</option></select>' +
      '<label><input type="checkbox" id="sc"> регистр</label><button id="sg">Найти</button><span id="sinfo" style="color:var(--mut)"></span></div><div id="sres"></div>';
    $('#sg').onclick = doSearch; $('#sq').onkeydown = e => { if (e.key === 'Enter') doSearch(); };
  }
  $('#sres').innerHTML = searchRes.map((m, i) => '<div class="msg" data-s="' + i + '">' + esc(m.t) + '</div>').join('');
}
function toHexStr(u8) { let s = ''; for (let i = 0; i < u8.length; i++) s += (u8[i] < 16 ? '0' : '') + u8[i].toString(16); return s; }
async function doSearch() {
  const mode = $('#sm').value, scope = $('#ss').value, q = $('#sq').value.trim(), cs = $('#sc').checked;
  if (!q) return;
  let pats = [];                                   // regexes on the hex string
  try {
    if (mode === 'hex') {
      if (!/^[0-9a-fA-F.]+$/.test(q) || q.length % 2) throw new Error('Hex-шаблон: чётное число символов 0-9, A-F и «.» (любая цифра)');
      pats.push(new RegExp(q, 'ig'));
    } else if (mode === 'guid') {
      const g = q.replace(/[{}]/g, '').toLowerCase();
      if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(g)) throw new Error('GUID: формат XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX');
      const p = g.split('-'), le = s => s.match(/../g).reverse().join('');
      pats.push(new RegExp(le(p[0]) + le(p[1]) + le(p[2]) + p[3] + p[4], 'ig'));
    } else {
      const ascii = Array.from(new TextEncoder().encode(q)), u16 = [];
      for (const c of q) { const cp = c.codePointAt(0); u16.push(cp & 255, cp >> 8); }
      const mk = a => new RegExp(a.map(v => (v < 16 ? '0' : '') + v.toString(16)).join(''), 'ig');
      pats.push(mk(ascii), mk(u16));
      if (!cs) {                                   // case-insensitive: expand letters to both cases
        const alt = a => new RegExp(a.map(v => { const ch = String.fromCharCode(v), l = ch.toLowerCase().charCodeAt(0), u = ch.toUpperCase().charCodeAt(0); return l !== u && v < 128 ? '(?:' + hex(l, 2) + '|' + hex(u, 2) + ')' : hex(v, 2); }).join(''), 'ig');
        pats = [alt(ascii), alt(u16)];
      }
    }
  } catch (e) { $('#sinfo').textContent = e.message; return; }
  $('#sinfo').textContent = 'Поиск…'; await new Promise(r => setTimeout(r, 20));
  searchRes = [];
  const label = mode === 'guid' ? 'GUID' : mode === 'text' ? 'Text' : 'Hex pattern';
  for (const n of nodes) {
    const has = kids[n.i].length > 0;
    let data;
    if (has) data = scope === 'header' ? nodeData(n.i, 0) : scope === 'all' ? cat(nodeData(n.i, 0), nodeData(n.i, 1)) : null;
    else data = scope === 'header' ? nodeData(n.i, 0) : scope === 'body' ? nodeData(n.i, 1) : cat(nodeData(n.i, 0), nodeData(n.i, 1));
    if (!data || !data.length) continue;
    const hs = toHexStr(data), hdr = n.hs;
    for (const re of pats) {
      re.lastIndex = 0; let m;
      while ((m = re.exec(hs)) !== null) {
        const off = m.index;
        if (off % 2 === 0 && !(has && scope === 'all' && off / 2 >= hdr)) {
          const par = fileParent(n.i), nm = par < 0 ? n.n : (nodes[n.i].p === par ? nodes[par].n + '/' + n.n : nodes[par].n + '/.../' + n.n);
          searchRes.push({ t: label + ' "' + q + '" found as "' + m[0].toUpperCase() + '" in ' + nm + ' at ' + (scope === 'body' ? 'body' : 'header') + '-offset ' + hex(off / 2, 2) + 'h', n: n.i });
        }
        re.lastIndex = m.index + 1;
        if (searchRes.length >= 5000) break;
      }
    }
    if (searchRes.length >= 5000) break;
  }
  $('#sinfo').textContent = searchRes.length ? 'Найдено: ' + searchRes.length + (searchRes.length >= 5000 ? ' (показаны первые 5000)' : '') : 'Ничего не найдено';
  $('#sres').innerHTML = searchRes.map((m, i) => '<div class="msg" data-s="' + i + '">' + esc(m.t) + '</div>').join('');
}
function cat(a, b) { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; }
function fileParent(id) { for (let p = nodes[id].p; p >= 0; p = nodes[p].p) if (nodes[p].t === 'File') return p; return -1; }

/* ---------- actions ---------- */
function download(name, data) {
  const url = URL.createObjectURL(new Blob([data], { type: 'application/octet-stream' }));
  const a = document.createElement('a'); a.href = url; a.download = name; document.body.appendChild(a); a.click();
  setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 2000);
}
function fname(n, kind) {
  const ext = { Image: '.rom', Capsule: '.cap', Region: '.rgn', Volume: '.vol', File: '.ffs', Section: '.sct', Padding: '.pad' }[n.t] || '.bin';
  const base = (n.n || 'item').replace(/[^A-Za-z0-9._ -]/g, '_').slice(0, 80);
  return base + (kind === 'body' ? '.body' : kind === 'unc' ? '.unc' : '') + ext;
}
function extract(kind) {
  if (sel < 0) return;
  const n = nodes[sel];
  let data = kind === 'full' ? nodeData(sel, 3) : kind === 'body' ? nodeData(sel, 1) : nodeData(sel, 4);
  if (kind === 'unc' && !data.length) { status('У выбранного элемента нет распакованного тела.'); return; }
  download(fname(n, kind), data); status('Извлечено: ' + fname(n, kind) + ' (' + data.length + ' байт)');
}
function copy(t) { (navigator.clipboard ? navigator.clipboard.writeText(t) : Promise.reject()).then(() => status('Скопировано'), () => prompt('Копировать:', t)); }
function expandAll(on) {
  expanded = new Set(); if (on) for (const n of nodes) if (kids[n.i].length) expanded.add(n.i); else if (false) 0;
  buildFlat(); if (sel >= 0) reveal(sel);
}
function modal(html) { $('#mbox').innerHTML = html + '<p><button id="mx">Закрыть</button></p>'; $('#modal').classList.add('on'); $('#mx').onclick = () => $('#modal').classList.remove('on'); }
function gotoBase() {
  modal('<h2>Перейти к базе</h2><p>Адрес в шестнадцатеричном виде (относительно начала образа):</p><p><input id="gb" type="text" placeholder="например 1A0000"> <button id="gg">Перейти</button></p><p id="gm" style="color:var(--mut)"></p>');
  const go = () => {
    const v = parseInt($('#gb').value.replace(/h$/i, ''), 16);
    if (!(v >= 0)) { $('#gm').textContent = 'Введите шестнадцатеричное число.'; return; }
    let best = -1;
    for (const n of nodes) if (n.base <= v && v < n.base + n.fs && (best < 0 || depth[n.i] >= depth[best])) best = n.i;
    if (best < 0) { $('#gm').textContent = 'Адрес вне образа.'; return; }
    $('#modal').classList.remove('on'); select(best, true);
  };
  $('#gg').onclick = go; $('#gb').onkeydown = e => { if (e.key === 'Enter') go(); }; $('#gb').focus();
}
function act(a) {
  switch (a) {
    case 'open': $('#file').click(); break;
    case 'reopen': if (LAST_BUF) openFile(LAST_BUF); break;
    case 'ext-full': extract('full'); break;
    case 'ext-body': extract('body'); break;
    case 'ext-unc': extract('unc'); break;
    case 'cp-name': if (sel >= 0) copy(nodes[sel].n); break;
    case 'cp-guid': if (sel >= 0) { const m = nodes[sel].n.match(/[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}/); const i = js(M._ut_info(sel)).match(/(?:File|Volume|Section)? ?GUID: ([0-9A-Fa-f-]{36})/); copy(m ? m[0] : i ? i[1] : nodes[sel].n); } break;
    case 'find': if (nodes.length) { showBottom('search'); setTimeout(() => $('#sq') && $('#sq').focus(), 0); } break;
    case 'goto': if (nodes.length) gotoBase(); break;
    case 'expand': expandAll(true); break;
    case 'collapse': expandAll(false); break;
    case 'marks': $('#tree').classList.toggle('nomark'); break;
    case 'about': modal('<h2>UEFI Tool (web)</h2><p>Разбор выполняет движок <b>UEFITool NE</b> (Nikolaj Schlej, LongSoft, BSD-2-Clause), собранный в WebAssembly. Интерфейс написан на JavaScript. Файл обрабатывается локально в браузере.</p><p>Поддерживаются образы Intel (Descriptor, GbE, ME, BIOS), AMD, капсулы, тома FFS, NVRAM, FIT, Boot Guard, ME/IFWI-разделы. Сборка и замена элементов в образе (Builder) в UEFITool NE пока не реализована.</p><p>Результаты предоставляются «как есть», без гарантий. Оригинал: <a href="https://github.com/LongSoft/UEFITool" target="_blank" rel="noopener">github.com/LongSoft/UEFITool</a>.</p>'); break;
    case 'legend': modal('<h2>Цвета строк</h2><p><span style="background:var(--m2);color:var(--mfg);padding:0 8px">красный</span> элемент целиком входит в диапазон, защищённый Intel Boot Guard.</p><p><span style="background:var(--m3);color:var(--mfg);padding:0 8px">бирюзовый</span> элемент целиком входит в диапазон, защищённый хешем вендора (Phoenix, AMI, Insyde и др.).</p><p><span style="background:var(--m1);color:var(--mfg);padding:0 8px">жёлтый</span> элемент входит в защищённый диапазон частично.</p><p>Изменение такого элемента сломает проверку подписи или хеша при загрузке.</p>'); break;
  }
}

/* ---------- events ---------- */
$('#file').onchange = e => { const f = e.target.files[0]; e.target.value = ''; openFile(f); };
$('#tree').addEventListener('scroll', render);
window.addEventListener('resize', render);
$('#rows').addEventListener('click', e => {
  const r = e.target.closest('.r'); if (!r) return; const id = +r.dataset.i;
  if (e.target.dataset.tg) { toggle(id); select(id); } else select(id);
});
$('#rows').addEventListener('dblclick', e => { const r = e.target.closest('.r'); if (r) toggle(+r.dataset.i); });
$('#tree').addEventListener('keydown', e => {
  if (sel < 0) return; const i = flat.indexOf(sel); let t = null;
  if (e.key === 'ArrowDown') t = flat[Math.min(flat.length - 1, i + 1)];
  else if (e.key === 'ArrowUp') t = flat[Math.max(0, i - 1)];
  else if (e.key === 'PageDown') t = flat[Math.min(flat.length - 1, i + 15)];
  else if (e.key === 'PageUp') t = flat[Math.max(0, i - 15)];
  else if (e.key === 'Home') t = flat[0];
  else if (e.key === 'End') t = flat[flat.length - 1];
  else if (e.key === 'ArrowRight') { if (kids[sel].length && !expanded.has(sel)) toggle(sel); else if (kids[sel].length) t = kids[sel][0]; }
  else if (e.key === 'ArrowLeft') { if (expanded.has(sel)) toggle(sel); else if (nodes[sel].p >= 0) t = nodes[sel].p; }
  else if (e.key === 'Enter') toggle(sel);
  else return;
  e.preventDefault(); if (t !== null && t !== undefined) select(t, true);
});
$('#rtabs').addEventListener('click', e => { const b = e.target.closest('button'); if (b) { rtab = b.dataset.rt; hexPage = 0; showRight(); } });
$('#btabs').addEventListener('click', e => { const b = e.target.closest('button'); if (b && !b.disabled) showBottom(b.dataset.bt); });
$('#bbody').addEventListener('click', e => {
  const m = e.target.closest('[data-m]'), s = e.target.closest('[data-s]'), f = e.target.closest('[data-f]');
  const n = m ? messages[+m.dataset.m].n : s ? searchRes[+s.dataset.s].n : f ? fitRows[+f.dataset.f].n : -1;
  if (n >= 0) select(n, true);
});
for (const m of document.querySelectorAll('.menu')) {
  m.querySelector('span').onclick = e => { const o = m.classList.contains('open'); for (const x of document.querySelectorAll('.menu')) x.classList.remove('open'); if (!o) m.classList.add('open'); e.stopPropagation(); };
}
document.addEventListener('click', () => { for (const x of document.querySelectorAll('.menu')) x.classList.remove('open'); });
$('#menubar').addEventListener('click', e => { const b = e.target.closest('.dd button'); if (b && !b.disabled) { act(b.dataset.act); for (const x of document.querySelectorAll('.menu')) x.classList.remove('open'); } });
document.addEventListener('keydown', e => {
  if (e.ctrlKey && e.key.toLowerCase() === 'o') { e.preventDefault(); act('open'); }
  else if (e.ctrlKey && e.key.toLowerCase() === 'f') { e.preventDefault(); act('find'); }
  else if (e.ctrlKey && e.key.toLowerCase() === 'g') { e.preventDefault(); act('goto'); }
  else if (e.key === 'Escape') $('#modal').classList.remove('on');
});
$('#modal').addEventListener('click', e => { if (e.target.id === 'modal') e.target.classList.remove('on'); });
let dc = 0;
window.addEventListener('dragenter', e => { e.preventDefault(); dc++; $('#drop').classList.add('on'); });
window.addEventListener('dragleave', e => { e.preventDefault(); if (--dc <= 0) { dc = 0; $('#drop').classList.remove('on'); } });
window.addEventListener('dragover', e => e.preventDefault());
window.addEventListener('drop', e => { e.preventDefault(); dc = 0; $('#drop').classList.remove('on'); if (e.dataTransfer.files[0]) openFile(e.dataTransfer.files[0]); });
// column layout and divider
const COLS = '1.8fr 70px 120px 130px 1fr';
document.documentElement.style.setProperty('--cols', COLS);
const div = $('#divider'), main = $('#main');
div.addEventListener('pointerdown', e => {
  div.setPointerCapture(e.pointerId);
  const mv = ev => { const r = main.getBoundingClientRect(); main.style.setProperty('--lw', Math.max(260, Math.min(r.width - 260, ev.clientX - r.left)) + 'px'); render(); };
  const up = () => { div.removeEventListener('pointermove', mv); div.removeEventListener('pointerup', up); };
  div.addEventListener('pointermove', mv); div.addEventListener('pointerup', up);
});
showBottom('parser');
engine().catch(err => status('Не удалось загрузить движок: ' + err.message));
// test hook
window.__uefitool = { open: openFile, state: () => ({ nodes: nodes.length, sel, flat: flat.length, messages: messages.length, fit: fitRows.length }) };
})();
