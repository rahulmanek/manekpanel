(function () {
  'use strict';

  var bootEl = document.getElementById('portal-boot');
  var boot = { hostname: window.location.host || 'mail.example.com', webmailURL: '/mail/' };
  if (bootEl && bootEl.textContent) {
    try {
      var parsed = JSON.parse(bootEl.textContent);
      if (parsed && parsed.hostname) boot.hostname = parsed.hostname;
      if (parsed && parsed.webmailURL) boot.webmailURL = parsed.webmailURL;
    } catch (_) {}
  }

  /* Toast & Clipboard Copy */
  var toastEl = document.getElementById('portal-toast');
  var toastTimer = null;
  function showToast(msg) {
    if (!toastEl) return;
    toastEl.textContent = msg;
    toastEl.classList.add('show');
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {
      toastEl.classList.remove('show');
    }, 1800);
  }

  function copyValue(val) {
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(val).then(function () {
        showToast('Copied: ' + val);
      }).catch(function () {
        fallbackCopy(val);
      });
      return;
    }
    fallbackCopy(val);
  }

  function fallbackCopy(val) {
    var ta = document.createElement('textarea');
    ta.value = val;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
      showToast('Copied: ' + val);
    } catch (_) {
      showToast('Copy unsupported in this browser');
    }
    document.body.removeChild(ta);
  }

  var hostCopyBtn = document.getElementById('copy-host-btn');
  if (hostCopyBtn) {
    hostCopyBtn.addEventListener('click', function () {
      copyValue(hostCopyBtn.getAttribute('data-copy') || boot.hostname);
    });
  }

  /* Mail Access Protocol Tabs */
  var protocols = {
    imap: [
      { k: 'IMAP Incoming Server', v: boot.hostname },
      { k: 'IMAP Port (TLS / SSL)', v: '993 (SSL/TLS) or 143 (STARTTLS)' },
      { k: 'SMTP Outgoing Server', v: boot.hostname },
      { k: 'SMTP Submission Port', v: '465 (SSL/TLS) or 587 (STARTTLS)' }
    ],
    jmap: [
      { k: 'Webmail URL', v: 'https://' + boot.hostname + boot.webmailURL },
      { k: 'JMAP Session URL', v: 'https://' + boot.hostname + '/jmap/' },
      { k: 'JMAP WebSocket', v: 'wss://' + boot.hostname + '/jmap/ws' },
      { k: 'Username Format', v: 'Full email address (you@yourdomain)' }
    ],
    dav: [
      { k: 'CalDAV Calendar URL', v: 'https://' + boot.hostname + '/dav/calendars/' },
      { k: 'CardDAV Contacts URL', v: 'https://' + boot.hostname + '/dav/addressbooks/' },
      { k: 'Well-Known CalDAV', v: 'https://' + boot.hostname + '/.well-known/caldav' },
      { k: 'Well-Known CardDAV', v: 'https://' + boot.hostname + '/.well-known/carddav' }
    ],
    auto: [
      { k: 'JMAP Discovery', v: 'https://' + boot.hostname + '/.well-known/jmap' },
      { k: 'Thunderbird Autoconfig', v: 'https://' + boot.hostname + '/.well-known/autoconfig/mail/config-v1.1.xml' },
      { k: 'MTA-STS Policy', v: 'https://' + boot.hostname + '/.well-known/mta-sts.txt' },
      { k: 'Required Username Format', v: 'Full email address (you@yourdomain)' }
    ]
  };

  var protoGrid = document.getElementById('proto-grid');
  function renderProto(key) {
    if (!protoGrid) return;
    var items = protocols[key] || protocols.imap;
    while (protoGrid.firstChild) protoGrid.removeChild(protoGrid.firstChild);
    items.forEach(function (item) {
      var box = document.createElement('div');
      box.className = 'ep-row';

      var left = document.createElement('div');
      var k = document.createElement('div');
      k.className = 'ep-k';
      k.textContent = item.k;
      var v = document.createElement('div');
      v.className = 'ep-v';
      v.textContent = item.v;
      left.appendChild(k);
      left.appendChild(v);

      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'copy-btn';
      btn.textContent = 'Copy';
      btn.addEventListener('click', function () {
        copyValue(item.v);
      });

      box.appendChild(left);
      box.appendChild(btn);
      protoGrid.appendChild(box);
    });
  }

  document.querySelectorAll('.proto-tab').forEach(function (tab) {
    tab.addEventListener('click', function () {
      var key = tab.getAttribute('data-proto') || 'imap';
      document.querySelectorAll('.proto-tab').forEach(function (t) { t.classList.remove('active'); });
      tab.classList.add('active');
      renderProto(key);
    });
  });
  renderProto('imap');

  /* FAQ Accordion */
  document.querySelectorAll('#faq-grid .faq-q').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var item = btn.closest('.faq-item');
      if (!item) return;
      var wasOpen = item.classList.contains('open');
      document.querySelectorAll('#faq-grid .faq-item').forEach(function (other) {
        other.classList.remove('open');
      });
      if (!wasOpen) item.classList.add('open');
    });
  });
})();
