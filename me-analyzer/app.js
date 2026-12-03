(() => {
'use strict';
const $ = s => document.querySelector(s);
const hx = (n, l = 0) => n.toString(16).toUpperCase().padStart(l, '0');
const esc = s => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const sizeStr = n => n >= 1048576 ? (n / 1048576).toFixed(2) + ' МБ' : n >= 1024 ? (n / 1024).toFixed(1) + ' КБ' : n + ' Б';

/* ---------- База MEA.dat ---------- */
const DAT = window.MEA_DAT || null;
function renderDb() {
  const tbl = $('#dbtbl'); if (!tbl) return;
  if (!DAT) { tbl.innerHTML = '<tr><td class="note">База MEA.dat не подключена.</td></tr>'; return; }
  const q = ($('#dbq').value || '').trim().toLowerCase();
  const hit = LAST && LAST.dbName ? LAST.dbName.toLowerCase() : '';
  const list = DAT.fw.filter(l => !q || l.toLowerCase().includes(q));
  const shown = list.slice(0, 300);
  tbl.innerHTML = '<tr><th>Запись (имя_хэш подписи RSA)</th></tr>'
    + shown.map(l => `<tr><td class="mono ${hit && l.toLowerCase() === hit ? 'ok' : ''}">${esc(l)}</td></tr>`).join('')
    + (list.length > shown.length ? `<tr><td class="note">Показаны первые 300 из ${list.length}. Уточните поиск.</td></tr>` : '');
}

let FILE = '', LEN = 0, LAST = null, CPDS = [], FPT = null, MN2 = [], HINTS = {}, MODS = [], REGION = null;

async function load(f) {
  if (!f) return;
  $('#stat').textContent = 'Разбираю…';
  await new Promise(r => setTimeout(r, 0));                       // let the status paint
  try {
    const u8 = new Uint8Array(await f.arrayBuffer());
    FILE = f.name; LEN = u8.length;
    const t0 = performance.now();
    LAST = window.MEA.analyze(u8, { name: f.name, db: DAT });
    LAST.ms = Math.round(performance.now() - t0);
    // таблицы для исследования (общий разбор страницы)
    const desc = window.UefiParser ? UefiParser.parseDescriptor(u8) : null;
    const me = desc ? desc.regions.find(r => r.name === 'ME') : null;
    REGION = me ? { base: me.base, end: me.end } : { base: 0, end: u8.length };
    FPT = UefiParser.findFPT(u8, REGION.base, REGION.end);
    CPDS = UefiParser.findCPD(u8, REGION.base, REGION.end);
    MN2 = UefiParser.findMN2(u8, REGION.base, REGION.end);
    HINTS = UefiParser.findVendorHints(u8);
    MODS = [];
    CPDS.forEach((c, i) => c.entries.forEach(e => MODS.push({ dir: i + 1, dirPos: c.pos, ...e })));
  } catch (err) {
    $('#stat').textContent = 'Ошибка разбора: ' + err.message;
    console.error(err);
    return;
  }
  render();
}

function panelHtml(p) {
  let html = `<section class="sum-panel"><div class="sum-head">${esc(p.title)}</div>`;
  let dbSeen = false;
  for (const [k, v, cls, tag] of p.rows) {
    const first = tag === 'db' && !dbSeen; if (tag === 'db') dbSeen = true;
    html += `<div class="sum-row ${tag === 'db' ? 'db' : ''} ${first ? 'dbfirst' : ''}"><div class="sum-key">${esc(k)}</div><div class="sum-val ${cls || ''}">${esc(v)}</div></div>`;
  }
  return html + '</section>';
}

function render() {
  $('#res').hidden = false;
  const R = LAST;
  renderNameGuide();
  $('#stat').textContent = `${FILE}: ${sizeStr(LEN)} · MEA.dat ${DAT ? DAT.rev : 'нет'} · ${R.ms} мс`;

  if (!R.ok) {
    $('#msgs').innerHTML = R.messages.map(m => `<div class="msg ${m.level}">${esc(m.text)}</div>`).join('')
      || '<div class="msg note">Прошивка Intel Engine / Graphics не найдена.</div>';
    $('#sum').innerHTML = '';
  } else {
    const label = { err: 'Error', warn: 'Warning', note: 'Note' };
    const seen = new Set();
    $('#msgs').innerHTML = [...R.messages].sort((a, b) => ['err', 'warn', 'note'].indexOf(a.level) - ['err', 'warn', 'note'].indexOf(b.level))
      .filter(m => { const k = m.level + m.text; if (seen.has(k)) return false; seen.add(k); return true; })
      .map(m => `<div class="msg ${m.level}">${label[m.level]}: ${esc(m.text)}</div>`).join('');
    $('#sum').innerHTML = R.panels.map(panelHtml).join('');
  }

  $('#parts').innerHTML = `<tr><th>Раздел</th><th>Владелец</th><th>Смещение</th><th>Размер</th><th>Конец</th><th>Тип</th><th>Статус</th></tr>`
    + (R.fpt ? R.fpt.parts.map(p => {
        const base = R.notes && R.notes.fdRebase ? R.notes.fdRebase[0] : 0;
        const out = p.end > (LEN - base);
        const st = p.empty ? 'пусто' : out ? 'за пределами файла' : 'в пределах файла';
        return `<tr><td class="mono">${esc(p.name)}${p.uncharted ? ' <span class="small">(вне $FPT)</span>' : ''}</td><td class="mono">${esc(p.owner || '—')}</td>`
          + `<td class="mono">0x${hx(p.start + base, 8)}</td><td class="r">${sizeStr(p.size)} <span class="small">0x${hx(p.size, 6)}</span></td>`
          + `<td class="mono">0x${hx(p.end + base, 8)}</td><td>${esc(p.type)}</td><td class="${out ? 'warn' : p.empty ? 'small' : 'ok'}">${st}</td></tr>`;
      }).join('') : `<tr><td colspan="7" class="note">Таблица FPT не найдена.</td></tr>`);

  $('#mn2').innerHTML = `<tr><th>#</th><th>Смещение</th><th>Дата (BCD)</th><th>Вендор</th><th>Размер, dw</th><th>Сырые слова +0x24..+0x30</th></tr>`
    + (MN2.length ? MN2.map((m, i) => `<tr><td>${i + 1}</td><td class="mono">0x${hx(m.start, 8)}</td><td>${m.date}</td>`
      + `<td>Intel (0x${hx(m.vendor, 4)})</td><td class="mono">${m.sizeDw}</td>`
      + `<td class="mono">${[0x24, 0x28, 0x2c, 0x30].map(o => '0x' + hx(m.raw[o / 4], 8)).join(' ')}</td></tr>`).join('')
      : '<tr><td colspan="6" class="note">Манифесты $MN2 не найдены.</td></tr>');
  $('#hints').innerHTML = `<tr><th>Строка</th><th>Упоминаний в образе</th></tr>`
    + (Object.keys(HINTS).length ? Object.entries(HINTS).map(([k, v]) => `<tr><td class="mono">${esc(k)}</td><td>${v}</td></tr>`).join('')
      : '<tr><td colspan="2" class="note">Известных строк не найдено.</td></tr>');
  $('#cpds').innerHTML = CPDS.length ? CPDS.map((c, i) => {
    const huff = c.entries.filter(e => e.huff).length;
    const bad = c.entries.filter(e => c.pos + e.off + e.len > LEN).length;
    return `<details class="cpd"${i === 0 ? ' open' : ''}><summary>Директория #${i + 1} · $CPD 0x${hx(c.pos, 8)} · модулей ${c.count}`
      + ` · Huffman ${huff}${bad ? ` · <span class="warn">вне файла: ${bad}</span>` : ''}</summary>`
      + `<div class="tbox"><table><tr><th>Модуль</th><th>Смещение</th><th>Абсолютный адрес</th><th>Длина</th><th>Сжатие</th></tr>`
      + c.entries.map(e => `<tr><td class="mono">${esc(e.name)}</td><td class="mono">0x${hx(e.off, 6)}</td>`
          + `<td class="mono">0x${hx(c.pos + e.off, 8)}</td><td class="r">${sizeStr(e.len)}</td>`
          + `<td>${e.huff ? 'Huffman' : '—'}</td></tr>`).join('')
      + `</table></div></details>`;
  }).join('') : '<p class="note">Директории $CPD не найдены.</p>';
  $('#dbrev').textContent = DAT ? `(${DAT.rev}, ${DAT.fw.length} записей)` : '';
  renderDb();
}

function download(blob, name) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob); a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

$('#file').onchange = e => load(e.target.files[0]);
$('#dbq').addEventListener('input', renderDb);
$('#csv').onclick = () => {
  const lines = ['cpd_dir,cpd_offset_hex,module,offset_hex,abs_offset_hex,length,huffman'];
  MODS.forEach(m => lines.push([m.dir, '0x' + hx(m.dirPos, 8), m.name, '0x' + hx(m.off, 6),
    '0x' + hx(m.dirPos + m.off, 8), m.len, m.huff ? 1 : 0].join(',')));
  download(new Blob([lines.join('\n')], { type: 'text/csv' }), 'me-modules.csv');
};
$('#json').onclick = () => {
  if (!LAST) return;
  const out = { file: FILE, size: LEN, mea_db: DAT && DAT.rev, ok: LAST.ok, fs: LAST.fs || null, fpt_meta: LAST.fpt ? { start: LAST.fpt.start, base: LAST.fpt.base, version: LAST.fpt.version, count: LAST.fpt.count } : null, fpt: LAST.fpt ? LAST.fpt.parts.map(p => ({ name: p.name, start: p.start, size: p.size, empty: p.empty })) : null, messages: LAST.messages, panels: LAST.panels.map(p => ({ title: p.title, fields: Object.fromEntries(p.rows.map(r => [r[0], r[1]])) })) };
  download(new Blob([JSON.stringify(out, null, 2)], { type: 'application/json' }), (FILE || 'mea') + '.json');
};
$('#cpname').onclick = async () => {
  if (!LAST || !LAST.dbName) return;
  try { await navigator.clipboard.writeText(LAST.dbName); $('#cpname').textContent = 'Скопировано'; setTimeout(() => $('#cpname').textContent = 'Скопировать имя из базы', 1200); } catch (e) { prompt('Имя записи:', LAST.dbName); }
};
const drop = $('#drop');
drop.addEventListener('dragover', e => { e.preventDefault(); drop.classList.add('over'); });
drop.addEventListener('dragleave', () => drop.classList.remove('over'));
drop.addEventListener('drop', e => { e.preventDefault(); drop.classList.remove('over'); load(e.dataTransfer.files[0]); });
window.addEventListener('dragover', e => e.preventDefault());
window.addEventListener('drop', e => { e.preventDefault(); load(e.dataTransfer.files[0]); });
renderDb();
/* Разбор имени записи из базы в таблицу пояснений (блок #nameguide) */
function renderNameGuide() {
  const t = document.getElementById('nameyou'); if (!t) return;
  if (!LAST || !LAST.dbName) { t.innerHTML = '<tr><td class="small">Загрузите файл, и здесь будет разбор его имени.</td></tr>'; return; }
  const parts = LAST.dbName.split('_'), SKU = { COR: 'Corporate', CON: 'Consumer', SLM: 'Slim', LIT: 'Lite', SVR: 'Server', CHR: 'Chrome', ATM: 'Atom' };
  const REL = { PRD: 'Production', PRE: 'Pre-Production', BYP: 'ROM-Bypass' }, TYP = { EXTR: 'Extracted', RGN: 'Region', UPD: 'Update', OPR: 'Operational', REC: 'Recovery' };
  const rows = [['Версия', parts[0], 'Версия прошивки']];
  const rest = parts.slice(1);
  rest.forEach((x, i) => {
    let d = '';
    const base = x.replace(/-[YN]$/, ''), suf = (x.match(/-([YN])$/) || [])[1];
    if (SKU[x]) d = 'SKU: ' + SKU[x];
    else if (REL[x]) d = 'Релиз: ' + REL[x];
    else if (TYP[base]) d = 'Тип: ' + TYP[base] + (suf ? (suf === 'Y' ? ', FWUpdate-раздел есть' : ', FWUpdate-раздела нет') : '');
    else if (['LP', 'H', 'V', 'N'].includes(x)) d = 'Платформа: ' + ({ LP: 'Low Power', H: 'High performance', V: 'CMP-V', N: 'Slim N' })[x];
    else if (x === 'X') d = 'Степпинг неизвестен (нет в базе MEA и в таблице инициализации чипсета MFS)';
    else if (/^[A-D][A-D]?$/.test(x)) d = 'Степпинг чипсета ' + x;
    else if (/^[0-9A-F]{64}$/.test(x)) d = 'SHA-256 RSA-подписи манифеста, по нему запись ищется в базе';
    else d = 'Прочее поле';
    rows.push(['Поле ' + (i + 2), x, d]);
  });
  t.innerHTML = '<tr><th>Поле</th><th>Значение</th><th>Расшифровка</th></tr>' + rows.map(r => `<tr><td>${esc(r[0])}</td><td class="you"><code>${esc(r[1])}</code></td><td>${esc(r[2])}</td></tr>`).join('');
}
renderNameGuide();
})();

