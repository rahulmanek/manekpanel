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
   * 1. Scroll Progress Bar
   * ========================================================================= */
  var scrollBar = document.getElementById('scroll-bar');
  function updateScrollBar() {
    if (!scrollBar) return;
    var doc = document.documentElement;
    var max = (doc.scrollHeight - window.innerHeight) || 1;
    var pct = Math.min(100, Math.max(0, (window.scrollY / max) * 100));
    scrollBar.style.width = pct.toFixed(2) + '%';
  }
  window.addEventListener('scroll', updateScrollBar, { passive: true });
  updateScrollBar();

  /* =========================================================================
   * 2. Toast & Clipboard Copy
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
   * 3. 3D Mouse Tilt Cards ([data-tilt="true"])
   * ========================================================================= */
  var tiltNodes = Array.prototype.slice.call(document.querySelectorAll('[data-tilt="true"]'));
  tiltNodes.forEach(function (card) {
    var target = card.classList.contains('holo-deck') ? card : card.querySelector('.card-surface');
    if (!target) return;

    card.addEventListener('mousemove', function (e) {
      var rect = card.getBoundingClientRect();
      var x = (e.clientX - rect.left) / rect.width;
      var y = (e.clientY - rect.top) / rect.height;
      var rx = (0.5 - y) * 10;
      var ry = (x - 0.5) * 12;
      target.style.setProperty('--rx', rx.toFixed(2) + 'deg');
      target.style.setProperty('--ry', ry.toFixed(2) + 'deg');
      target.style.setProperty('--mx', (x * 100).toFixed(1) + '%');
      target.style.setProperty('--my', (y * 100).toFixed(1) + '%');
    });

    card.addEventListener('mouseleave', function () {
      target.style.setProperty('--rx', card.classList.contains('holo-deck') ? '3deg' : '0deg');
      target.style.setProperty('--ry', card.classList.contains('holo-deck') ? '-5deg' : '0deg');
    });
  });

  /* =========================================================================
   * 4. Hero 3D Mode Switcher & Holographic Deck Updates
   * ========================================================================= */
  var heroModes = {
    orbit: {
      title: 'JMAP CORE TELEMETRY',
      badge: 'LIVE NODE',
      engine: 'Go API + Stalwart JMAP/SMTP',
      ledger: '0 Silent Drops · Every hop logged',
      backup: 'Restic Cgroup + AES-256 .mpbak',
      ramLabel: '~380 MB Idle',
      ramPct: '22%',
      accent: '#FAC921',
      accent2: '#38BDF8',
      spin: 1.0
    },
    relay: {
      title: 'HYBRID MULTI-RELAY MATRIX',
      badge: 'PER-MAILBOX',
      engine: 'Port 25 + Brevo / SES / Custom SMTP',
      ledger: 'Dynamic SPF + 2048-bit DKIM Aligned',
      backup: 'Explicit bounce sender per route',
      ramLabel: '0.4 ms Route Match',
      ramPct: '34%',
      accent: '#38BDF8',
      accent2: '#FAC921',
      spin: 1.5
    },
    shield: {
      title: 'FILTER & FIREWALL GUARD',
      badge: 'RPC ISOLATED',
      engine: 'Privilege-Split Go Agent + nftables',
      ledger: 'Policy 550 vs Built-In Spam Split',
      backup: 'TOTP 2FA + Fail2Ban Active',
      ramLabel: '< 1 ms Rule Eval',
      ramPct: '16%',
      accent: '#22C55E',
      accent2: '#FAC921',
      spin: 0.75
    },
    capsule: {
      title: 'CAPSULE & RESTIC RECOVERY',
      badge: 'AES-256-GCM',
      engine: 'Hardlink Freeze + Cgroup Throttled',
      ledger: 'PG + MariaDB + Mail + Sites Verified',
      backup: '1-Click Snapshot or .mpbak Export',
      ramLabel: '40% CPU Cap Safe',
      ramPct: '42%',
      accent: '#A78BFA',
      accent2: '#38BDF8',
      spin: 1.25
    }
  };

  var currentMode = heroModes.orbit;
  var deckTitle = document.getElementById('deck-title');
  var deckBadge = document.getElementById('deck-badge');
  var deckEngine = document.getElementById('deck-engine');
  var deckLedger = document.getElementById('deck-ledger');
  var deckBackup = document.getElementById('deck-backup');
  var deckRamLabel = document.getElementById('deck-ram-label');
  var deckRamBar = document.getElementById('deck-ram-bar');

  document.querySelectorAll('.mode-btn').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var key = btn.getAttribute('data-mode');
      var cfg = heroModes[key];
      if (!cfg) return;
      currentMode = cfg;
      document.querySelectorAll('.mode-btn').forEach(function (b) { b.classList.remove('active'); });
      btn.classList.add('active');
      if (deckTitle) deckTitle.textContent = cfg.title;
      if (deckBadge) deckBadge.textContent = cfg.badge;
      if (deckEngine) deckEngine.textContent = cfg.engine;
      if (deckLedger) deckLedger.textContent = cfg.ledger;
      if (deckBackup) deckBackup.textContent = cfg.backup;
      if (deckRamLabel) deckRamLabel.textContent = cfg.ramLabel;
      if (deckRamBar) {
        deckRamBar.style.width = cfg.ramPct;
        deckRamBar.style.background = 'linear-gradient(90deg, ' + cfg.accent2 + ', ' + cfg.accent + ')';
      }
    });
  });

  /* =========================================================================
   * 5. 60fps 3D Interactive Hero Canvas (Geodesic Core + Perspective Grid + Packets)
   * ========================================================================= */
  var canvas = document.getElementById('hero-canvas');
  var reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (canvas && canvas.getContext) {
    var ctx = canvas.getContext('2d');
    var cw = 0;
    var ch = 0;
    var pointerX = 0;
    var pointerY = 0;
    var smoothX = 0;
    var smoothY = 0;
    var angleY = 0.4;
    var angleX = 0.28;
    var shockwave = 0;

    // 3D Geodesic / Icosphere-style vertex shell + inner octahedron
    var phi = (1 + Math.sqrt(5)) / 2;
    var rawVerts = [
      [-1, phi, 0], [1, phi, 0], [-1, -phi, 0], [1, -phi, 0],
      [0, -1, phi], [0, 1, phi], [0, -1, -phi], [0, 1, -phi],
      [phi, 0, -1], [phi, 0, 1], [-phi, 0, -1], [-phi, 0, 1]
    ].map(function (v) {
      var len = Math.sqrt(v[0] * v[0] + v[1] * v[1] + v[2] * v[2]);
      return [v[0] / len, v[1] / len, v[2] / len];
    });

    var edges = [];
    for (var i = 0; i < rawVerts.length; i++) {
      for (var j = i + 1; j < rawVerts.length; j++) {
        var dx = rawVerts[i][0] - rawVerts[j][0];
        var dy = rawVerts[i][1] - rawVerts[j][1];
        var dz = rawVerts[i][2] - rawVerts[j][2];
        var dist = Math.sqrt(dx * dx + dy * dy + dz * dz);
        if (dist < 1.15) edges.push([i, j]);
      }
    }

    // Orbiting packets circling the 3D core
    var packets = [];
    for (var p = 0; p < 24; p++) {
      packets.push({
        theta: (p / 24) * Math.PI * 2,
        tilt: (Math.random() - 0.5) * 1.4,
        speed: (0.008 + Math.random() * 0.012) * (p % 2 === 0 ? 1 : -1),
        radius: 1.25 + (p % 4) * 0.22,
        size: 1.8 + (p % 3) * 0.8
      });
    }

    // Background 3D starfield specks
    var stars = [];
    for (var s = 0; s < 55; s++) {
      stars.push({
        x: (Math.random() - 0.5) * 2.2,
        y: (Math.random() - 0.5) * 1.4,
        z: Math.random() * 2 + 0.4,
        a: 0.2 + Math.random() * 0.55
      });
    }

    function resizeCanvas() {
      var dpr = Math.min(window.devicePixelRatio || 1, 2);
      cw = canvas.clientWidth || window.innerWidth;
      ch = canvas.clientHeight || 640;
      canvas.width = Math.floor(cw * dpr);
      canvas.height = Math.floor(ch * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }
    resizeCanvas();
    window.addEventListener('resize', resizeCanvas);

    window.addEventListener('mousemove', function (e) {
      pointerX = (e.clientX / (window.innerWidth || 1) - 0.5) * 2;
      pointerY = (e.clientY / (window.innerHeight || 1) - 0.5) * 2;
    }, { passive: true });

    window.addEventListener('click', function () {
      shockwave = 1.0;
    });

    function projectPoint(x, y, z, cx, cy, scale) {
      var fov = 3.2;
      var denom = fov + z;
      if (denom < 0.3) denom = 0.3;
      var factor = (fov / denom) * scale;
      return [cx + x * factor, cy + y * factor, factor / scale];
    }

    function rot3D(v, ax, ay) {
      var cosY = Math.cos(ay), sinY = Math.sin(ay);
      var x1 = v[0] * cosY - v[2] * sinY;
      var z1 = v[0] * sinY + v[2] * cosY;
      var cosX = Math.cos(ax), sinX = Math.sin(ax);
      var y2 = v[1] * cosX - z1 * sinX;
      var z2 = v[1] * sinX + z1 * cosX;
      return [x1, y2, z2];
    }

    var gridOffset = 0;
    function drawFrame() {
      ctx.clearRect(0, 0, cw, ch);

      smoothX += (pointerX - smoothX) * 0.06;
      smoothY += (pointerY - smoothY) * 0.06;
      angleY += 0.0042 * currentMode.spin;
      angleX += 0.0018 * currentMode.spin;
      gridOffset = (gridOffset + 0.014 * currentMode.spin) % 1;
      if (shockwave > 0.01) shockwave *= 0.93; else shockwave = 0;

      // 1. Ambient 3D star dust
      for (var i = 0; i < stars.length; i++) {
        var st = stars[i];
        var sx = cw * 0.5 + (st.x - smoothX * 0.08) * cw * 0.52;
        var sy = ch * 0.45 + (st.y - smoothY * 0.08) * ch * 0.52;
        ctx.fillStyle = 'rgba(203, 213, 225,' + (st.a * 0.42).toFixed(2) + ')';
        ctx.fillRect(sx, sy, 1.5, 1.5);
      }

      // 2. Perspective 3D Horizon Grid along bottom half
      var horizonY = ch * 0.58 + smoothY * 18;
      ctx.save();
      ctx.strokeStyle = 'rgba(255, 255, 255, 0.045)';
      ctx.lineWidth = 1;
      var numVerts = 18;
      var vanishX = cw * 0.5 + smoothX * 60;
      for (var gx = -numVerts; gx <= numVerts; gx++) {
        ctx.beginPath();
        ctx.moveTo(vanishX + gx * 18, horizonY);
        ctx.lineTo(vanishX + gx * 165, ch + 40);
        ctx.stroke();
      }
      for (var gz = 0; gz < 12; gz++) {
        var t = (gz + gridOffset) / 12;
        var yPos = horizonY + Math.pow(t, 2.15) * (ch - horizonY + 30);
        ctx.beginPath();
        ctx.strokeStyle = gz === 4 ? currentMode.accent + '22' : 'rgba(255,255,255,0.04)';
        ctx.moveTo(0, yPos);
        ctx.lineTo(cw, yPos);
        ctx.stroke();
      }
      ctx.restore();

      // 3. 3D Geodesic Core positioned cleanly behind right/center hero
      var coreX = cw > 980 ? cw * 0.72 : cw * 0.5;
      var coreY = cw > 980 ? ch * 0.47 : ch * 0.34;
      var coreScale = Math.min(cw, ch) * (cw > 980 ? 0.24 : 0.22);
      var ax = angleX + smoothY * 0.45;
      var ay = angleY + smoothX * 0.65;

      var projected = rawVerts.map(function (v) {
        var pulse = 1 + shockwave * 0.16;
        var r = rot3D([v[0] * pulse, v[1] * pulse, v[2] * pulse], ax, ay);
        return projectPoint(r[0], r[1], r[2], coreX, coreY, coreScale);
      });

      // Draw core wireframe edges
      ctx.lineWidth = 1.15;
      for (var e = 0; e < edges.length; e++) {
        var a = projected[edges[e][0]];
        var b = projected[edges[e][1]];
        var depth = (a[2] + b[2]) * 0.5;
        var alpha = Math.min(0.65, Math.max(0.12, (depth - 0.55) * 0.9));
        ctx.beginPath();
        ctx.strokeStyle = currentMode.accent;
        ctx.globalAlpha = alpha * 0.55;
        ctx.moveTo(a[0], a[1]);
        ctx.lineTo(b[0], b[1]);
        ctx.stroke();
      }
      ctx.globalAlpha = 1;

      // Draw core vertices
      for (var vi = 0; vi < projected.length; vi++) {
        var pv = projected[vi];
        ctx.beginPath();
        ctx.arc(pv[0], pv[1], 2.5 * pv[2], 0, Math.PI * 2);
        ctx.fillStyle = pv[2] > 1.0 ? currentMode.accent : currentMode.accent2;
        ctx.globalAlpha = Math.min(0.95, Math.max(0.25, pv[2] * 0.65));
        ctx.fill();
      }
      ctx.globalAlpha = 1;

      // 4. Orbiting Packets & Energy Trails
      for (var pk = 0; pk < packets.length; pk++) {
        var pkt = packets[pk];
        pkt.theta += pkt.speed * currentMode.spin;
        var ox = Math.cos(pkt.theta) * pkt.radius;
        var oz = Math.sin(pkt.theta) * pkt.radius;
        var oy = Math.sin(pkt.theta * 2) * 0.36 * pkt.tilt;
        var rp = rot3D([ox, oy, oz], ax * 0.6 + pkt.tilt, ay * 0.5);
        var pp = projectPoint(rp[0], rp[1], rp[2], coreX, coreY, coreScale);

        ctx.beginPath();
        ctx.arc(pp[0], pp[1], pkt.size * pp[2], 0, Math.PI * 2);
        ctx.fillStyle = pk % 3 === 0 ? currentMode.accent2 : currentMode.accent;
        ctx.globalAlpha = Math.min(0.95, Math.max(0.18, pp[2] * 0.6));
        ctx.fill();
      }
      ctx.globalAlpha = 1;
    }

    if (reduceMotion) {
      drawFrame();
    } else {
      var rafId = 0;
      var tick = function () {
        if (!document.hidden) {
          drawFrame();
        }
        rafId = window.requestAnimationFrame(tick);
      };
      rafId = window.requestAnimationFrame(tick);
      document.addEventListener('visibilitychange', function () {
        if (!document.hidden && !rafId) {
          rafId = window.requestAnimationFrame(tick);
        }
      });
    }
  }

  /* =========================================================================
   * 6. Interactive Command Deck Simulator (#reactor)
   * ========================================================================= */
  var sims = {
    filter: {
      nodes: [
        { k: '01 INBOUND', t: 'SMTP Handshake', d: 'TLS 1.3 connection verified on :25' },
        { k: '02 IDENTITY', t: 'SPF + DKIM Check', d: 'Header domain alignment checked' },
        { k: '03 RULESET', t: 'Ordered Policies', d: 'Top-to-bottom sender/recipient match' },
        { k: '04 SCORE', t: 'Policy vs Spam', d: 'Separated so custom 550 stays clear' },
        { k: '05 LEDGER', t: 'Mailbox & Event', d: 'Zero silent drops, full trail stored' }
      ],
      deliverLogs: [
        { ts: '10:14:02.114', tag: 'info', l: 'SMTP', msg: 'MAIL FROM:<billing@partner-bank.in> RCPT TO:<accounts@' + boot.hostname + '>' },
        { ts: '10:14:02.119', tag: 'ok', l: 'PASS', msg: 'SPF pass · DKIM rsa-2048 signature verified' },
        { ts: '10:14:02.121', tag: 'info', l: 'RULE', msg: 'Matched Allow policy #2 -> Deliver to Inbox' },
        { ts: '10:14:02.124', tag: 'ok', l: 'LEDGER', msg: 'Recorded mail_ledger status=delivered event=jmap.push (10ms total)' }
      ],
      blockLogs: [
        { ts: '10:14:09.401', tag: 'info', l: 'SMTP', msg: 'MAIL FROM:<promo@unknown-bulk.net> RCPT TO:<team@' + boot.hostname + '>' },
        { ts: '10:14:09.405', tag: 'warn', l: 'RULE', msg: 'Matched Outbound/Inbound Policy #1: sender domain not on approved list' },
        { ts: '10:14:09.406', tag: 'err', l: '550', msg: 'Rejected with custom neutral SMTP notice [REF-MP-01]' },
        { ts: '10:14:09.407', tag: 'ok', l: 'LEDGER', msg: 'Counted under Policy Blocks (NOT Stalwart Spam) · Audit trail written' }
      ]
    },
    relay: {
      nodes: [
        { k: '01 SUBMIT', t: 'JMAP / :465', d: 'User submits mail from inbox or app' },
        { k: '02 LOOKUP', t: 'Mailbox Route Map', d: 'Inspect account-level vs domain route' },
        { k: '03 SIGNING', t: 'DKIM + Bounce ID', d: 'Selects matching relay credentials' },
        { k: '04 EGRESS', t: 'Brevo / Port 25', d: 'Streams through assigned relay agent' },
        { k: '05 WEBHOOK', t: 'Delivery Event', d: 'Tracks delivered, deferred, or bounced' }
      ],
      deliverLogs: [
        { ts: '11:02:18.012', tag: 'info', l: 'ROUTE', msg: 'Account info@ matched route=brevo-transactional (sibling accounts unaffected)' },
        { ts: '11:02:18.040', tag: 'info', l: 'SIGN', msg: 'Attached domain DKIM signature + Brevo SPF alignment header' },
        { ts: '11:02:18.210', tag: 'ok', l: 'RELAY', msg: 'Accepted by smtp-relay.brevo.com:587 (250 2.0.0 OK queued)' },
        { ts: '11:02:19.105', tag: 'ok', l: 'HOOK', msg: 'Webhook received Delivered confirmation -> Live Track Delivery updated' }
      ],
      blockLogs: [
        { ts: '11:05:44.009', tag: 'info', l: 'ROUTE', msg: 'Account alerts@ matched outbound policy: recipient must match partner domains' },
        { ts: '11:05:44.011', tag: 'err', l: 'GUARD', msg: 'Blocked before hitting external relay (saved Brevo quota & reputation)' },
        { ts: '11:05:44.012', tag: 'warn', l: 'BOUNCE', msg: 'Returned clean sender notice with reference code' },
        { ts: '11:05:44.014', tag: 'ok', l: 'LEDGER', msg: 'Logged outbound block in Track Delivery with matching rule ID' }
      ]
    },
    cpanel: {
      nodes: [
        { k: '01 SSH', t: 'Inspect Server', d: 'Read domain list & disk sizes live' },
        { k: '02 AUTH', t: 'Keep $6$ Hash', d: 'Preserve Linux SHA-512 password hashes' },
        { k: '03 SYNC', t: 'Maildir Stream', d: 'Verify sent vs synced message counts' },
        { k: '04 PROFILE', t: 'Roundcube Data', d: 'Import address book & HTML signatures' },
        { k: '05 CUTOVER', t: 'DNS + Delta Sync', d: 'Final catch-up sync before MX flip' }
      ],
      deliverLogs: [
        { ts: '14:22:01.100', tag: 'info', l: 'SSH', msg: 'Connected to legacy cPanel host · Discovered 14 domains, 42 mailboxes' },
        { ts: '14:22:03.410', tag: 'ok', l: 'AUTH', msg: 'Imported $6$ SHA-512 password hashes (zero password resets required)' },
        { ts: '14:22:09.820', tag: 'ok', l: 'MAILDIR', msg: '356 / 356 messages verified + 20 contacts & HTML signature migrated' },
        { ts: '14:22:11.004', tag: 'ok', l: 'DELTA', msg: 'Ready for DNS Cutover Kit & 1-click Webmail SSO verification' }
      ],
      blockLogs: [
        { ts: '14:25:10.100', tag: 'warn', l: 'GUARD', msg: 'Detected active running migration while panel update was requested' },
        { ts: '14:25:10.104', tag: 'err', l: 'LOCK', msg: 'Updater paused safely (409 Conflict) to protect open SSH stream' },
        { ts: '14:25:15.220', tag: 'info', l: 'DELTA', msg: 'Completed missing delta mail fetch cleanly with 0 lost messages' },
        { ts: '14:25:15.224', tag: 'ok', l: 'DONE', msg: 'Migration marked COMPLETED · Safe to proceed with upgrades' }
      ]
    },
    backup: {
      nodes: [
        { k: '01 GUARD', t: 'Disk & Dump', d: 'Verify headroom + pg_dump / MariaDB' },
        { k: '02 FREEZE', t: 'Hardlink Stage', d: 'Brief < 5s pause for atomic mail state' },
        { k: '03 CGROUP', t: 'Throttled Restic', d: 'Nice=15 & 40% CPU cap protects sites' },
        { k: '04 CHECK', t: 'Verify & Prune', d: 'Subset read check confirms zero rot' },
        { k: '05 CAPSULE', t: '.mpbak Export', d: 'Stream AES-256 archive anywhere' }
      ],
      deliverLogs: [
        { ts: '02:00:01.002', tag: 'info', l: 'DISK', msg: 'Checked free space (18.4 GB free) · PostgreSQL & MariaDB dumped cleanly' },
        { ts: '02:00:03.410', tag: 'ok', l: 'MAIL', msg: 'Hardlinked Stalwart store in 1.9s · Live SMTP resumed immediately' },
        { ts: '02:00:18.900', tag: 'info', l: 'RESTIC', msg: 'Uploaded deduplicated chunks inside systemd cgroup (CPU capped at 40%)' },
        { ts: '02:00:22.104', tag: 'ok', l: 'VERIFY', msg: 'Snapshot verified · Encrypted AES-256-GCM .mpbak capsule ready for download' }
      ],
      blockLogs: [
        { ts: '02:00:00.200', tag: 'warn', l: 'DISK', msg: 'Preflight detected < 10% free disk headroom before staging snapshot' },
        { ts: '02:00:00.205', tag: 'err', l: 'ABORT', msg: 'Stopped safely before filling root partition (database & mail untouched)' },
        { ts: '02:00:00.209', tag: 'info', l: 'RETENTION', msg: 'Suggested pruning expired snapshots with --keep-within --prune' },
        { ts: '02:00:00.212', tag: 'ok', l: 'ALERT', msg: 'Logged clear warning in Backups view so admin can free storage safely' }
      ]
    }
  };

  var simNodesEl = document.getElementById('sim-nodes');
  var simConsoleEl = document.getElementById('sim-console');
  var simOutcomeBtn = document.getElementById('sim-outcome-btn');
  var simRunBtn = document.getElementById('sim-run-btn');
  var activeSimKey = 'filter';
  var simBlockMode = false;
  var simTimer = null;

  function renderSimStructure() {
    if (!simNodesEl) return;
    var spec = sims[activeSimKey];
    while (simNodesEl.firstChild) simNodesEl.removeChild(simNodesEl.firstChild);
    spec.nodes.forEach(function (n, idx) {
      var card = document.createElement('div');
      card.className = 'pipe-node';
      card.setAttribute('data-idx', String(idx));

      var st = document.createElement('div');
      st.className = 'pipe-step';
      var s1 = document.createElement('span');
      s1.textContent = n.k;
      var s2 = document.createElement('span');
      s2.textContent = 'WAIT';
      s2.className = 'pipe-state';
      st.appendChild(s1);
      st.appendChild(s2);

      var tt = document.createElement('div');
      tt.className = 'pipe-title';
      tt.textContent = n.t;

      var dd = document.createElement('div');
      dd.className = 'pipe-desc';
      dd.textContent = n.d;

      card.appendChild(st);
      card.appendChild(tt);
      card.appendChild(dd);
      simNodesEl.appendChild(card);
    });
  }

  function runSimSequence() {
    if (!simNodesEl || !simConsoleEl) return;
    if (simTimer) {
      simTimer.forEach(clearTimeout);
    }
    simTimer = [];
    renderSimStructure();
    while (simConsoleEl.firstChild) simConsoleEl.removeChild(simConsoleEl.firstChild);

    var spec = sims[activeSimKey];
    var logs = simBlockMode ? spec.blockLogs : spec.deliverLogs;
    var nodeCards = Array.prototype.slice.call(simNodesEl.querySelectorAll('.pipe-node'));

    nodeCards.forEach(function (card, idx) {
      var t = setTimeout(function () {
        nodeCards.forEach(function (prev, pIdx) {
          if (pIdx < idx) {
            prev.classList.remove('is-active');
            prev.classList.add('is-done');
            var stPrev = prev.querySelector('.pipe-state');
            if (stPrev) stPrev.textContent = 'OK';
          }
        });
        card.classList.add('is-active');
        var st = card.querySelector('.pipe-state');
        if (simBlockMode && idx >= 2) {
          card.classList.remove('is-active');
          card.classList.add('is-blocked');
          if (st) st.textContent = idx === 2 ? 'MATCH' : 'SAFE';
        } else if (st) {
          st.textContent = 'RUN';
        }

        if (idx === nodeCards.length - 1) {
          var finish = setTimeout(function () {
            card.classList.remove('is-active');
            if (!simBlockMode) {
              card.classList.add('is-done');
              if (st) st.textContent = 'OK';
            }
          }, 280);
          simTimer.push(finish);
        }
      }, idx * 240);
      simTimer.push(t);
    });

    logs.forEach(function (entry, idx) {
      var lt = setTimeout(function () {
        var row = document.createElement('div');
        row.className = 'log-line';

        var ts = document.createElement('span');
        ts.className = 'log-ts';
        ts.textContent = '[' + entry.ts + ']';

        var tg = document.createElement('span');
        tg.className = 'log-tag ' + entry.tag;
        tg.textContent = entry.l;

        var ms = document.createElement('span');
        ms.className = 'log-msg';
        ms.textContent = entry.msg;

        row.appendChild(ts);
        row.appendChild(tg);
        row.appendChild(ms);
        simConsoleEl.appendChild(row);
      }, idx * 260 + 80);
      simTimer.push(lt);
    });
  }

  document.querySelectorAll('.sim-tab').forEach(function (tab) {
    tab.addEventListener('click', function () {
      activeSimKey = tab.getAttribute('data-sim') || 'filter';
      document.querySelectorAll('.sim-tab').forEach(function (t) { t.classList.remove('active'); });
      tab.classList.add('active');
      runSimSequence();
    });
  });

  if (simOutcomeBtn) {
    simOutcomeBtn.addEventListener('click', function () {
      simBlockMode = !simBlockMode;
      simOutcomeBtn.textContent = simBlockMode ? 'Outcome: Guard / 550' : 'Outcome: Deliver';
      runSimSequence();
    });
  }
  if (simRunBtn) {
    simRunBtn.addEventListener('click', runSimSequence);
  }
  runSimSequence();

  /* =========================================================================
   * 7. Mail Access Protocol Tabs (#access)
   * ========================================================================= */
  var protocols = {
    imap: [
      { k: 'IMAP Incoming Server', v: boot.hostname },
      { k: 'IMAP Port (TLS / SSL)', v: '993 (SSL/TLS) or 143 (STARTTLS)' },
      { k: 'SMTP Outgoing Server', v: boot.hostname },
      { k: 'SMTP Submission Port', v: '465 (SSL/TLS) or 587 (STARTTLS)' }
    ],
    jmap: [
      { k: 'Webmail Portal URL', v: 'https://' + boot.hostname + boot.webmailURL },
      { k: 'JMAP Session Endpoint', v: 'https://' + boot.hostname + '/jmap/' },
      { k: 'JMAP WebSocket Push', v: 'wss://' + boot.hostname + '/jmap/ws' },
      { k: 'Authentication Type', v: 'Full email address + password / SSO' }
    ],
    dav: [
      { k: 'CalDAV Calendar Base', v: 'https://' + boot.hostname + '/dav/calendars/' },
      { k: 'CardDAV Contacts Base', v: 'https://' + boot.hostname + '/dav/addressbooks/' },
      { k: 'Well-Known CalDAV', v: 'https://' + boot.hostname + '/.well-known/caldav' },
      { k: 'Well-Known CardDAV', v: 'https://' + boot.hostname + '/.well-known/carddav' }
    ],
    auto: [
      { k: 'JMAP Well-Known', v: 'https://' + boot.hostname + '/.well-known/jmap' },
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
   * 8. FAQ Accordion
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
