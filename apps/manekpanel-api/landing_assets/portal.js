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

  /* =========================================================================
   * 1. Toast & Clipboard Copy
   * ========================================================================= */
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

  /* =========================================================================
   * 2. Scroll Reveal Animations
   * ========================================================================= */
  var reveals = Array.prototype.slice.call(document.querySelectorAll('.reveal'));
  if ('IntersectionObserver' in window && reveals.length > 0) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          entry.target.classList.add('in');
          io.unobserve(entry.target);
        }
      });
    }, { threshold: 0.12 });
    reveals.forEach(function (el) { io.observe(el); });
  } else {
    reveals.forEach(function (el) { el.classList.add('in'); });
  }

  /* =========================================================================
   * 3. Interactive Product Showcase Tabs (Hero Stage)
   * ========================================================================= */
  var stages = {
    delivery: {
      index: '01 / 04',
      kicker: 'Mail Delivery & Policies',
      title: 'Complete visibility on every email—zero silent drops.',
      desc: 'Track every accepted, relayed, quarantined, or policy-rejected email in real time with ordered rules and transparent diagnostics.',
      points: [
        'Ordered inbound & outbound policy engine',
        'Custom neutral bounce notices without leaking rules',
        'Instant quarantine review & one-click release'
      ],
      visualTitle: 'Live Delivery Ledger',
      visualPill: 'Real-time stream',
      cards: [
        { t: 'billing@ -> partner.example', s: 'Authenticated · Rule #1 matched', b: 'DELIVERED', tone: 'ok' },
        { t: 'support@ -> customer.org', s: 'Policy hold · Attachment review', b: 'QUARANTINE', tone: 'gold' },
        { t: 'promo@ -> unknown.net', s: 'Blocked by outbound destination rule', b: 'POLICY 550', tone: 'sky' }
      ]
    },
    routing: {
      index: '02 / 04',
      kicker: 'Flexible Per-Mailbox Routing',
      title: 'Assign different delivery routes per inbox—on the same domain.',
      desc: 'Send transactional alerts through a dedicated relay while keeping day-to-day mailboxes on direct server delivery, without conflicts.',
      points: [
        'Per-mailbox Direct or SMTP Relay override',
        'Unified SPF & 2048-bit DKIM DNS guidance',
        'Real-time delivery webhook verification'
      ],
      visualTitle: 'Per-Inbox Route Map',
      visualPill: 'Per-address',
      cards: [
        { t: 'accounts@yourdomain', s: 'Outbound -> Direct Server Delivery', b: 'DIRECT', tone: 'ok' },
        { t: 'alerts@yourdomain', s: 'Outbound -> Transactional SMTP Relay', b: 'RELAY', tone: 'gold' },
        { t: 'catchall@yourdomain', s: 'Automatic fallback delivery', b: 'ROUTED', tone: 'sky' }
      ]
    },
    hosting: {
      index: '03 / 04',
      kicker: 'Unified Sites & DNS',
      title: 'Websites, SSL certificates, databases & DNS—kept in sync.',
      desc: 'Launch sites with clean SSL auto-renewal, isolated SFTP access, and automatic live DNS verification whenever settings change.',
      points: [
        'Static, app proxy, and multi-version PHP hosting',
        'Automated SSL issuance & renewal timers',
        'Smart DNS checks distinguishing core vs optional records'
      ],
      visualTitle: 'Infrastructure Health',
      visualPill: 'DNS & TLS',
      cards: [
        { t: 'Websites & SSL', s: 'HTTPS active · Auto-renew enabled', b: 'ONLINE', tone: 'ok' },
        { t: 'DNS Verification', s: 'MX, SPF, DKIM & DMARC checked live', b: 'ALIGNED', tone: 'gold' },
        { t: 'Databases & SFTP', s: 'Isolated credentials & browser files', b: 'ISOLATED', tone: 'sky' }
      ]
    },
    recovery: {
      index: '04 / 04',
      kicker: 'Instant Snapshot & Export Recovery',
      title: 'Protect entire servers or move single domains cleanly anytime.',
      desc: 'Automated snapshots run quietly in the background, with one-click granular restore and encrypted portable recovery archives.',
      points: [
        'Resource-throttled snapshots safe for busy live sites',
        'Restore full server, mail only, websites, or one domain',
        'Encrypted single-file portable export & upload'
      ],
      visualTitle: 'Disaster Recovery Readiness',
      visualPill: 'AES-256 Archive',
      cards: [
        { t: 'Automated Daily Snapshot', s: 'Websites, Mail & Databases verified', b: 'READY', tone: 'ok' },
        { t: '1-Click Domain Restore', s: 'Selective recovery without wiping peers', b: 'GRANULAR', tone: 'gold' },
        { t: 'Portable Encrypted Archive', s: 'Download or migrate anywhere anytime', b: 'PORTABLE', tone: 'sky' }
      ]
    }
  };

  var stageBody = document.getElementById('stage-body');
  var stageIndex = document.getElementById('stage-index');
  var stageKicker = document.getElementById('stage-kicker');
  var stageTitle = document.getElementById('stage-title');
  var stageDesc = document.getElementById('stage-desc');
  var stagePoints = document.getElementById('stage-points');
  var stageVisual = document.getElementById('stage-visual');

  function renderStage(key) {
    var s = stages[key] || stages.delivery;
    if (stageIndex) stageIndex.textContent = s.index;
    if (stageKicker) stageKicker.textContent = s.kicker;
    if (stageTitle) stageTitle.textContent = s.title;
    if (stageDesc) stageDesc.textContent = s.desc;

    if (stagePoints) {
      while (stagePoints.firstChild) stagePoints.removeChild(stagePoints.firstChild);
      s.points.forEach(function (pt) {
        var li = document.createElement('li');
        li.textContent = pt;
        stagePoints.appendChild(li);
      });
    }

    if (stageVisual) {
      while (stageVisual.firstChild) stageVisual.removeChild(stageVisual.firstChild);
      var head = document.createElement('div');
      head.className = 'sv-head';
      var hl = document.createElement('span');
      hl.textContent = s.visualTitle;
      var hp = document.createElement('span');
      hp.className = 'sv-pill';
      hp.textContent = s.visualPill;
      head.appendChild(hl);
      head.appendChild(hp);
      stageVisual.appendChild(head);

      s.cards.forEach(function (c) {
        var card = document.createElement('div');
        card.className = 'sv-card';
        var left = document.createElement('div');
        var t = document.createElement('div');
        t.className = 'sv-title';
        t.textContent = c.t;
        var sub = document.createElement('div');
        sub.className = 'sv-sub';
        sub.textContent = c.s;
        left.appendChild(t);
        left.appendChild(sub);

        var badge = document.createElement('span');
        badge.className = 'sv-badge ' + c.tone;
        badge.textContent = c.b;

        card.appendChild(left);
        card.appendChild(badge);
        stageVisual.appendChild(card);
      });
    }
  }

  document.querySelectorAll('.stage-tab').forEach(function (tab) {
    tab.addEventListener('click', function () {
      var key = tab.getAttribute('data-stage') || 'delivery';
      document.querySelectorAll('.stage-tab').forEach(function (t) { t.classList.remove('active'); });
      tab.classList.add('active');
      if (stageBody) {
        stageBody.classList.add('is-switching');
        setTimeout(function () {
          renderStage(key);
          stageBody.classList.remove('is-switching');
        }, 120);
      } else {
        renderStage(key);
      }
    });
  });
  renderStage('delivery');

  /* =========================================================================
   * 4. Mail Access Protocol Tabs (#access)
   * ========================================================================= */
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

  /* =========================================================================
   * 5. FAQ Accordion
   * ========================================================================= */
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
