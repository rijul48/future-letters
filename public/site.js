// Shared by every page: shows "My letters" in the header when someone is signed in.
(function () {
  'use strict';
  var link = document.getElementById('navAuth');
  if (!link || !window.fetch) return;
  fetch('/api/me', { credentials: 'same-origin' })
    .then(function (r) { return r.ok ? r.json() : null; })
    .then(function (j) { if (j && j.ok) { link.textContent = 'My letters'; link.setAttribute('href', '/app'); } })
    .catch(function () {});
})();
