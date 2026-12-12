(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var mode = /[?&]mode=register/.test(location.search) ? 'register' : 'login';
  var cooldown = null;

  function api(path, body) {
    return fetch(path, { method: 'POST', credentials: 'same-origin', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
      .then(function (r) { return r.json().then(function (j) { return { ok: r.ok && j.ok, j: j }; }, function () { return { ok: false, j: {} }; }); });
  }
  function show(id, msg) { var e = $(id); e.textContent = msg; e.hidden = false; }
  function clear() { $('error1').hidden = true; $('error2').hidden = true; }

  function setMode(m) {
    mode = m; clear();
    $('tabLogin').setAttribute('aria-selected', String(m === 'login'));
    $('tabRegister').setAttribute('aria-selected', String(m === 'register'));
    $('nameField').hidden = m !== 'register';
    $('agreeField').hidden = m !== 'register';
    $('authHand').textContent = m === 'register' ? 'Nice to meet you' : 'Welcome back';
    $('authTitle').textContent = m === 'register' ? 'Create your account' : 'Sign in';
    $('sendCode').textContent = m === 'register' ? 'Create account and email me a code' : 'Email me a code';
    document.title = (m === 'register' ? 'Create your account' : 'Sign in') + ' | Letters to the Future';
  }
  $('tabLogin').addEventListener('click', function () { setMode('login'); });
  $('tabRegister').addEventListener('click', function () { setMode('register'); });
  setMode(mode);

  var g = (location.search.match(/[?&]google=(\w+)/) || [])[1];
  if (g) show('error1', g === 'off' ? 'Google sign-in is not switched on yet. Please use your email.' : g === 'cancelled' ? 'Google sign-in was cancelled.' : 'We could not sign you in with Google. Please try again or use your email.');

  fetch('/api/me', { credentials: 'same-origin' }).then(function (r) { if (r.ok) location.replace('/app'); }).catch(function () {});

  function startCooldown() {
    var left = 30, b = $('resend'); b.disabled = true;
    clearInterval(cooldown);
    cooldown = setInterval(function () {
      left--; b.textContent = left > 0 ? 'Send a new code (' + left + 's)' : 'Send a new code';
      if (left <= 0) { clearInterval(cooldown); b.disabled = false; }
    }, 1000);
    b.textContent = 'Send a new code (30s)';
  }

  function send(ev) {
    if (ev) ev.preventDefault();
    clear();
    var email = $('email').value.trim();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) return show('error1', 'Please enter a valid email address.');
    if (mode === 'register') {
      if (!$('name').value.trim()) return show('error1', 'Please tell us your name.');
      if (!$('agree').checked) return show('error1', 'Please tick the box to continue.');
    }
    var btn = $('sendCode'), label = btn.textContent; btn.disabled = true; btn.textContent = 'Sending...';
    api('/api/auth/start', { email: email, mode: mode, name: $('name').value, agree: $('agree').checked, website: $('website').value })
      .then(function (res) {
        if (!res.ok) return show($('verifyForm').hidden ? 'error1' : 'error2', res.j.error || 'We could not send the code. Please try again.');
        $('sentTo').textContent = email;
        $('startForm').hidden = true; $('verifyForm').hidden = false; $('code').value = ''; $('code').focus(); startCooldown();
      })
      .catch(function () { show('error1', 'We could not reach the server. Please try again.'); })
      .then(function () { btn.disabled = false; btn.textContent = label; });
  }
  $('startForm').addEventListener('submit', send);
  $('resend').addEventListener('click', function () { send(); });
  $('back').addEventListener('click', function () { clear(); $('verifyForm').hidden = true; $('startForm').hidden = false; $('email').focus(); });

  $('code').addEventListener('input', function () { this.value = this.value.replace(/\D/g, '').slice(0, 6); if (this.value.length === 6) $('verifyForm').requestSubmit(); });
  $('verifyForm').addEventListener('submit', function (ev) {
    ev.preventDefault(); clear();
    var code = $('code').value;
    if (!/^\d{6}$/.test(code)) return show('error2', 'Please enter the 6-digit code from your email.');
    var btn = $('verify'); btn.disabled = true; btn.textContent = 'Checking...';
    api('/api/auth/verify', { email: $('email').value.trim(), code: code })
      .then(function (res) {
        if (res.ok) return location.replace(res.j && res.j.isNew ? '/app?welcome=1' : '/app');
        show('error2', res.j.error || 'That code did not work. Please try again.');
        btn.disabled = false; btn.textContent = 'Continue';
      })
      .catch(function () { show('error2', 'We could not reach the server. Please try again.'); btn.disabled = false; btn.textContent = 'Continue'; });
  });
})();
