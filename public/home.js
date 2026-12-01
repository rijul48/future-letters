// Landing page: the stamp on the envelope shows example dates, so the idea is clear at a glance.
(function () {
  'use strict';
  var el = document.getElementById('stampDate');
  if (!el) return;
  function plus(months) { var d = new Date(); d.setMonth(d.getMonth() + months); return d; }
  function fmt(d) { return d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }).toUpperCase(); }
  var picks = [12, 36, 6, 60], i = 0;
  el.textContent = fmt(plus(picks[0]));
  if (window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  setInterval(function () { i = (i + 1) % picks.length; el.textContent = fmt(plus(picks[i])); }, 3200);
})();
