/* Переключатель чёрной и белой темы. Подключается в <head> без defer, чтобы тема применялась до отрисовки. */
(function () {
  var KEY = 'theme', root = document.documentElement, t = 'dark';
  try { var s = localStorage.getItem(KEY); if (s === 'light' || s === 'dark') t = s; } catch (e) {}
  root.setAttribute('data-theme', t);
  function label(b) { b.textContent = root.getAttribute('data-theme') === 'light' ? '☾ Чёрная' : '☀ Белая'; }
  function init() {
    var slot = document.querySelector('[data-theme-slot]'); if (!slot) return;
    var b = document.createElement('button'); b.type = 'button'; b.className = 'tbtn'; b.title = 'Переключить тему';
    label(b);
    b.onclick = function () {
      var n = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      root.setAttribute('data-theme', n); label(b);
      try { localStorage.setItem(KEY, n); } catch (e) {}
      window.dispatchEvent(new Event('themechange'));
    };
    slot.replaceWith(b);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();

/* Чистый адрес на хостинге: убираем «index.html» из строки браузера (на file:// не трогаем) */
(function () {
  try {
    if (location.protocol.indexOf('http') === 0 && /\/index\.html$/.test(location.pathname)) {
      history.replaceState(null, '', location.pathname.replace(/index\.html$/, '') + location.search + location.hash);
    }
  } catch (e) {}
})();
