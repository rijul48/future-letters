(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var MAX_YEARS = 5, me = null;

  function h(tag, attrs, kids) {
    var e = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) { if (k === 'text') e.textContent = attrs[k]; else if (k === 'class') e.className = attrs[k]; else e.setAttribute(k, attrs[k]); });
    (kids || []).forEach(function (c) { if (c) e.appendChild(c); });
    return e;
  }
  function api(path, method, body) {
    return fetch(path, { method: method || 'GET', credentials: 'same-origin', headers: { 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined })
      .then(function (r) { return r.json().then(function (j) { return { status: r.status, ok: r.ok && j.ok !== false, j: j }; }, function () { return { status: r.status, ok: false, j: {} }; }); });
  }
  function iso(d) { return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0'); }
  function addMonths(n) { var d = new Date(); d.setHours(12, 0, 0, 0); d.setMonth(d.getMonth() + n); return d; }
  function pretty(ms, tz) { return new Date(ms - tz * 60000).toLocaleDateString('en-GB', { timeZone: 'UTC', day: 'numeric', month: 'long', year: 'numeric' }); }

  /* ---------- load the account ---------- */
  api('/api/me').then(function (res) {
    if (res.status === 401) return location.replace('/signin');
    if (!res.ok) { $('loadError').hidden = false; return; }
    me = res.j;
    $('app').hidden = false;
    if (/[?&]welcome=1/.test(location.search)) $('greet').textContent = 'Welcome,';
    $('hello').textContent = me.user.name;
    $('accEmail').textContent = me.user.email;
    updatePlan(me.active);
    loadLetters();
  }).catch(function () { $('loadError').hidden = false; });

  function updatePlan(active) {
    me.active = active;
    $('planNote').textContent = active + ' of ' + me.plan.maxActiveLetters + ' letters waiting. Free plan.';
  }

  /* ---------- letters list ---------- */
  function daysText(ms) {
    var d = Math.ceil((ms - Date.now()) / 86400000);
    if (d <= 0) return { n: 'Today', u: 'arrives' };
    if (d === 1) return { n: '1', u: 'day left' };
    return { n: String(d), u: 'days left' };
  }
  function loadLetters() {
    api('/api/letters').then(function (res) {
      var list = $('list'); list.textContent = '';
      if (!res.ok) { list.appendChild(h('p', { class: 'error', text: 'We could not load your letters. Please refresh the page.' })); return; }
      var letters = res.j.letters;
      if (!letters.length) {
        list.appendChild(h('div', { class: 'empty' }, [h('p', { class: 'hand', text: 'Nothing here yet.' }), h('p', { text: 'Your sealed letters will wait here until their day.' })]));
        return;
      }
      letters.forEach(function (l) { list.appendChild(card(l)); });
    });
  }
  function card(l) {
    var waiting = l.status === 'scheduled' || l.status === 'sending';
    var stamp;
    if (waiting && l.legacy) stamp = h('div', { class: 'days', 'aria-hidden': 'true' }, [h('div', {}, [h('b', { text: 'Legacy' }), h('span', { text: 'if needed' })])]);
    else if (waiting) { var d = daysText(l.deliverAt); stamp = h('div', { class: 'days', 'aria-hidden': 'true' }, [h('div', {}, [h('b', { text: d.n }), h('span', { text: d.u })])]); }
    else stamp = h('div', { class: 'days', 'aria-hidden': 'true' }, [h('div', {}, [h('b', { text: l.status === 'sent' ? 'Sent' : '!' }), h('span', { text: l.status === 'sent' ? 'delivered' : 'problem' })])]);
    var chipText = l.status === 'sent' ? 'Delivered' : l.status === 'failed' ? 'Could not deliver' : 'Sealed';
    var chipCls = 'chip-status' + (l.status === 'sent' ? ' ok' : l.status === 'failed' ? ' bad' : '');
    var title = l.subject || (l.status === 'sent' ? 'Your letter was delivered' : 'Letter');
    var when = l.status === 'sent' ? 'Delivered ' + pretty(l.sentAt || l.deliverAt, l.tzOffset) : (l.legacy ? 'Legacy letter: delivered only if you stop checking in' : 'Arrives ' + pretty(l.deliverAt, l.tzOffset) + ' around 9:00 am' + (l.repeats ? ', then every year' : ''));
    var info = h('div', {}, [h('div', { class: 'subj', text: title }), h('div', { class: 'when' }, [h('span', { class: chipCls, text: chipText }), document.createTextNode(when)])]);
    var actions = h('div', { class: 'lactions' });
    if (waiting || l.status === 'failed') {
      var del = h('button', { class: 'btn ghost small', type: 'button', text: 'Delete' });
      del.addEventListener('click', function () {
        actions.textContent = '';
        actions.appendChild(h('span', { class: 'help', text: 'Delete this letter for good?' }));
        var yes = h('button', { class: 'btn danger small', type: 'button', text: 'Yes, delete' });
        var no = h('button', { class: 'btn ghost small', type: 'button', text: 'Keep it' });
        no.addEventListener('click', loadLetters);
        yes.addEventListener('click', function () {
          yes.disabled = true;
          api('/api/letters/' + l.id, 'DELETE').then(function (res) {
            if (!res.ok) { actions.textContent = ''; actions.appendChild(h('span', { class: 'error', text: res.j.error || 'Could not delete. Please try again.' })); return; }
            api('/api/me').then(function (m) { if (m.ok) updatePlan(m.j.active); });
            loadLetters();
          });
        });
        actions.appendChild(yes); actions.appendChild(no);
      });
      actions.appendChild(del);
    }
    return h('article', { class: 'lcard' }, [stamp, info, actions]);
  }

  /* ---------- write a letter ---------- */
  (function () { var d = addMonths(0); d.setDate(d.getDate() + 1); $('date').min = iso(d); })();
  (function () { var d = addMonths(MAX_YEARS * 12); d.setDate(d.getDate() - 1); $('date').max = iso(d); })();
  try { var z = Intl.DateTimeFormat().resolvedOptions().timeZone; if (z) $('tzNote').textContent = 'It will arrive around 9:00 am, ' + z.replace(/_/g, ' ') + ' time.'; } catch (e) {}

  var chips = document.querySelectorAll('[data-months]');
  function markChips() { Array.prototype.forEach.call(chips, function (c) { c.setAttribute('aria-pressed', String(iso(addMonths(+c.getAttribute('data-months'))) === $('date').value)); }); }
  /* The visible date box is dd/mm/yyyy (day first). The hidden #date keeps the ISO value the server expects. */
  function isoToText(v) { var p = String(v || '').split('-'); return p.length === 3 ? p[2] + '/' + p[1] + '/' + p[0] : ''; }
  function textToIso(t) {
    var m = String(t).match(/^(\d{2})\/(\d{2})\/(\d{4})$/); if (!m) return '';
    var dd = +m[1], mm = +m[2], yy = +m[3], dt = new Date(Date.UTC(yy, mm - 1, dd));
    return dt.getUTCFullYear() === yy && dt.getUTCMonth() === mm - 1 && dt.getUTCDate() === dd ? m[3] + '-' + m[2] + '-' + m[1] : '';
  }
  function setDate(v) { $('date').value = v || ''; $('dateText').value = isoToText(v); markChips(); }
  Array.prototype.forEach.call(chips, function (c) { c.addEventListener('click', function () { setDate(iso(addMonths(+c.getAttribute('data-months')))); save(); }); });
  $('dateText').addEventListener('input', function () {
    var digits = this.value.replace(/\D/g, '').slice(0, 8), out = digits;
    if (digits.length > 4) out = digits.slice(0, 2) + '/' + digits.slice(2, 4) + '/' + digits.slice(4);
    else if (digits.length > 2) out = digits.slice(0, 2) + '/' + digits.slice(2);
    this.value = out; $('date').value = textToIso(out); markChips(); save();
  });

  Array.prototype.forEach.call(document.querySelectorAll('[data-prompt]'), function (c) {
    c.addEventListener('click', function () {
      var t = $('message'), add = c.getAttribute('data-prompt');
      t.value = (t.value ? t.value.replace(/\s*$/, '') + '\n\n' : '') + add + '\n';
      t.focus(); t.setSelectionRange(t.value.length, t.value.length); count(); save();
    });
  });
  function count() { $('count').textContent = $('message').value.length + ' / 8000'; }
  $('message').addEventListener('input', function () { count(); save(); });
  $('subject').addEventListener('input', save);
  function isLegacy() { return $('release').value === 'checkin'; }
  $('release').addEventListener('change', function () {
    var l = isLegacy(); $('dateField').hidden = l; $('releaseHelp').hidden = !l;
    if (l) $('repeat').checked = false;
    $('repeat').disabled = l;
  });
  (function () { var s = $('checkinMonths'); if (me && me.checkin) s.value = String(me.checkin.months || 0); })();
  $('checkinMonths').addEventListener('change', function () {
    var m = +this.value, msg = $('checkinMsg'); msg.textContent = 'Saving...';
    api('/api/checkin/settings', 'POST', { months: m }).then(function (res) {
      if (res.ok) { me.checkin = { months: m }; msg.textContent = m ? 'Saved. We will ask you every ' + m + ' months.' : 'Check-ins are off.'; }
      else { msg.textContent = res.j.error || 'Could not save.'; $('checkinMonths').value = String((me.checkin && me.checkin.months) || 0); }
    });
  });
  $('toEmail').addEventListener('input', function () { var other = this.value.trim() !== ''; $('consentRow').hidden = !other; $('consentRow').style.display = other ? 'flex' : 'none'; });

  var KEY = 'ltf-draft'; // kept on this device only, so a refresh does not lose the letter
  function save() { try { localStorage.setItem(KEY, JSON.stringify({ s: $('subject').value, m: $('message').value, d: $('date').value })); } catch (e) {} }
  (function load() {
    try {
      var d = JSON.parse(localStorage.getItem(KEY) || 'null');
      if (d) { $('subject').value = d.s || ''; $('message').value = d.m || ''; if (d.d && d.d >= $('date').min && d.d <= $('date').max) setDate(d.d); }
    } catch (e) {}
    count(); markChips();
  })();

  function fail(msg) { var e = $('error'); e.textContent = msg; e.hidden = false; }
  $('form').addEventListener('submit', function (ev) {
    ev.preventDefault(); $('error').hidden = true;
    if (!isLegacy() && !$('date').value) return fail('Please enter the delivery date as dd/mm/yyyy, for example 15/01/2027.');
    if (isLegacy() && !$('toEmail').value.trim()) return fail('A legacy letter needs the email address of the person who should receive it.');
    if ($('toEmail').value.trim() && !$('consent').checked) return fail('Please tick the box to confirm this person would welcome your letter.');
    if ($('message').value.trim().length < 20) return fail('Your letter needs at least 20 characters.');
    var btn = $('send'); btn.disabled = true; btn.textContent = 'Sealing...';
    api('/api/letters', 'POST', { subject: $('subject').value, message: $('message').value, date: $('date').value, to: $('toEmail').value.trim(), consent: $('consent').checked, repeat: $('repeat').checked && !$('toEmail').value.trim() ? 'yearly' : '', release: $('release').value, tzOffset: new Date().getTimezoneOffset() })
      .then(function (res) {
        if (res.status === 401) return location.replace('/signin');
        if (!res.ok) return fail(res.j.error || 'We could not save your letter. Please try again.');
        try { localStorage.removeItem(KEY); } catch (e) {}
        $('sealedDate').textContent = isLegacy() ? 'It will be delivered only if you stop checking in.' : 'It will arrive on ' + pretty(res.j.letter.deliverAt, res.j.letter.tzOffset) + ', around 9:00 am.';
        $('form').hidden = true; $('sealed').hidden = false;
        updatePlan(me.active + 1); loadLetters();
      })
      .catch(function () { fail('We could not reach the server. Your letter is still here, so please try again.'); })
      .then(function () { btn.disabled = false; btn.textContent = 'Seal and send to the future'; });
  });
  $('writeAnother').addEventListener('click', function () {
    $('subject').value = ''; $('toEmail').value = ''; $('repeat').checked = false; $('consent').checked = false; $('consentRow').style.display = 'none'; $('message').value = ''; setDate(''); count();
    $('sealed').hidden = true; $('form').hidden = false; $('message').focus();
  });

  /* ---------- account ---------- */
  $('signOut').addEventListener('click', function () { api('/api/auth/logout', 'POST').then(function () { location.replace('/'); }); });
  $('askDelete').addEventListener('click', function () { $('askDelete').hidden = true; $('confirmDelete').hidden = false; });
  $('cancelDelete').addEventListener('click', function () { $('askDelete').hidden = false; $('confirmDelete').hidden = true; });
  $('doDelete').addEventListener('click', function () {
    $('doDelete').disabled = true;
    api('/api/account/delete', 'POST').then(function (res) {
      if (res.ok) { try { localStorage.removeItem(KEY); } catch (e) {} return location.replace('/'); }
      $('doDelete').disabled = false; $('delError').textContent = 'We could not delete your account. Please try again.'; $('delError').hidden = false;
    });
  });
})();
