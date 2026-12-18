/* CryptoLab : composants partagés : en-tête, sommaire, thème, pas à pas, diagrammes de séquence, quiz. */
(function () {
  'use strict';

  const PAGES = [
    { href: 'index.html', label: 'Accueil' },
    { href: 'symetrique.html', label: 'Symétrique', num: '01' },
    { href: 'asymetrique.html', label: 'RSA', num: '02' },
    { href: 'hachage.html', label: 'Hachage', num: '03' },
    { href: 'courbes.html', label: 'Courbes elliptiques', short: 'Courbes EC', num: '04' },
    { href: 'applications.html', label: 'Certificats & TLS', num: '05' },
    { href: 'authentification.html', label: 'Authentification', num: '06' }
  ];

  const LOGO = '<svg class="brand-logo" viewBox="0 0 32 32" aria-hidden="true"><defs><linearGradient id="lg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#38bdf8"/><stop offset="1" stop-color="#a78bfa"/></linearGradient></defs><rect x="1" y="1" width="30" height="30" rx="8" fill="url(#lg)"/><path d="M11 14v-3a5 5 0 0 1 10 0v3" fill="none" stroke="#04121c" stroke-width="2.4" stroke-linecap="round"/><rect x="8" y="14" width="16" height="11" rx="2.5" fill="#04121c"/><circle cx="16" cy="19.5" r="1.9" fill="#38bdf8"/></svg>';

  const CL = window.CL = {};

  /* ---------- Utilitaires ---------- */
  CL.$ = (s, r) => (r || document).querySelector(s);
  CL.$$ = (s, r) => Array.from((r || document).querySelectorAll(s));
  CL.esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  CL.toHex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
  CL.fromHex = h => { h = h.replace(/[^0-9a-f]/gi, ''); if (h.length % 2) h = '0' + h; const o = new Uint8Array(h.length / 2); for (let i = 0; i < o.length; i++) o[i] = parseInt(h.substr(2 * i, 2), 16); return o; };
  CL.utf8 = s => new TextEncoder().encode(s);
  CL.fromUtf8 = b => new TextDecoder().decode(b);
  CL.groupHex = (h, n) => (h.match(new RegExp('.{1,' + (n || 8) + '}', 'g')) || []).join(' ');
  CL.bin = (bytes) => Array.from(bytes, b => b.toString(2).padStart(8, '0')).join(' ');
  CL.isHex = s => /^[0-9a-fA-F\s]*$/.test(s);
  /* Compare deux chaînes hexadécimales et souligne les caractères différents */
  CL.diffHex = (a, b) => Array.from(b).map((c, i) => (a[i] === c ? c : '<span class="diffbit">' + c + '</span>')).join('');
  CL.bitDiff = (h1, h2) => { let n = 0; for (let i = 0; i < h1.length; i++) { let x = parseInt(h1[i], 16) ^ parseInt(h2[i], 16); while (x) { n += x & 1; x >>= 1; } } return n; };
  CL.on = (sel, ev, fn) => { const el = typeof sel === 'string' ? CL.$(sel) : sel; if (el) el.addEventListener(ev, fn); return el; };

  /* ---------- Thème ---------- */
  const stored = localStorage.getItem('cl-theme');
  if (stored) document.documentElement.dataset.theme = stored;
  function toggleTheme() {
    const t = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    document.documentElement.dataset.theme = t; localStorage.setItem('cl-theme', t);
  }

  /* ---------- En-tête, pied de page, sommaire ---------- */
  function shell() {
    const here = location.pathname.split('/').pop() || 'index.html';
    const header = document.createElement('header');
    header.className = 'topbar';
    header.innerHTML = `<div class="topbar-inner">
      <a class="brand" href="index.html">${LOGO}<span>CryptoLab<small>Cours interactif de cryptographie</small></span></a>
      <nav class="nav" id="nav">${PAGES.map(p => `<a href="${p.href}" class="${p.href === here ? 'active' : ''}">${p.label}</a>`).join('')}</nav>
      <button class="icon-btn menu-btn" id="menuBtn" aria-label="Menu"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg></button>
      <button class="icon-btn" id="themeBtn" aria-label="Changer de thème" title="Thème clair / sombre"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="8"/><path d="M12 4a8 8 0 0 1 0 16z" fill="currentColor"/></svg></button>
    </div>`;
    document.body.prepend(header);
    CL.on('#themeBtn', 'click', toggleTheme);
    CL.on('#menuBtn', 'click', () => CL.$('#nav').classList.toggle('open'));

    const footer = document.createElement('footer');
    footer.className = 'site';
    footer.innerHTML = 'CryptoLab : support d\'apprentissage de la cryptographie. Tous les calculs sont faits dans votre navigateur : aucune donnée n\'est envoyée.<br>Les petits paramètres servent à comprendre ; en production, utilisez des bibliothèques éprouvées et des tailles de clés recommandées.';
    document.body.append(footer);

    // Pagination entre modules
    const idx = PAGES.findIndex(p => p.href === here);
    const main = CL.$('main');
    if (main && idx > 0) {
      const prev = PAGES[idx - 1], next = PAGES[idx + 1];
      const pager = document.createElement('nav');
      pager.className = 'pager';
      pager.innerHTML = `<a href="${prev.href}"><small>← Précédent</small>${prev.label}</a>` + (next ? `<a class="next" href="${next.href}"><small>Suivant →</small>${next.label}</a>` : '<span></span>');
      main.append(pager);
    }

    // Sommaire automatique
    const toc = CL.$('.toc');
    if (toc && main) {
      const hs = CL.$$('h2[id], h3[id]', main);
      toc.innerHTML = '<h4>Sur cette page</h4>' + hs.map(h => `<a href="#${h.id}" class="${h.tagName === 'H3' ? 'sub' : ''}">${h.textContent}</a>`).join('');
      const links = CL.$$('a', toc);
      const obs = new IntersectionObserver(entries => {
        entries.forEach(e => { if (e.isIntersecting) { links.forEach(l => l.classList.toggle('active', l.getAttribute('href') === '#' + e.target.id)); } });
      }, { rootMargin: '-80px 0px -70% 0px' });
      hs.forEach(h => obs.observe(h));
    }
  }

  /* ---------- Pas à pas ----------
     steps : [{ title, html }] ; html peut être une fonction (appelée à l'affichage) */
  CL.stepper = function (el, steps, opts) {
    opts = opts || {};
    let i = 0;
    el.classList.add('stepper');
    el.innerHTML = `<div class="stepper-head">
        <button class="ghost" data-a="prev">← Précédent</button>
        <button data-a="next">Suivant →</button>
        <div class="dots"></div><span class="count"></span></div>
      <div class="stepper-body"></div>`;
    const body = CL.$('.stepper-body', el), dots = CL.$('.dots', el), count = CL.$('.count', el);
    dots.innerHTML = steps.map((_, k) => `<span title="Étape ${k + 1}" data-k="${k}"></span>`).join('');
    function render() {
      const s = steps[i];
      body.innerHTML = `<h4>${s.title}</h4>` + (typeof s.html === 'function' ? s.html() : s.html);
      CL.$$('span', dots).forEach((d, k) => d.classList.toggle('on', k <= i));
      count.textContent = `${i + 1} / ${steps.length}`;
      CL.$('[data-a=prev]', el).disabled = i === 0;
      CL.$('[data-a=next]', el).disabled = i === steps.length - 1;
      if (opts.onStep) opts.onStep(i, body);
    }
    el.addEventListener('click', e => {
      const a = e.target.dataset.a, k = e.target.dataset.k;
      if (a === 'prev' && i > 0) i--;
      else if (a === 'next' && i < steps.length - 1) i++;
      else if (k !== undefined) i = +k;
      else return;
      render();
    });
    render();
    return { go: k => { i = k; render(); } };
  };

  /* ---------- Diagramme de séquence animé (SVG) ----------
     cfg = { actors: ['Alice', 'Bob'], msgs: [{ from: 0, to: 1, label: 'R', explain: '...', attack: bool }] } */
  CL.sequence = function (el, cfg) {
    const n = cfg.actors.length, colW = n > 3 ? 170 : 230, W = colW * n, rowH = 48, top = 54;
    const H = top + cfg.msgs.length * rowH + 20;
    const x = k => colW * k + colW / 2;
    let cur = -1;
    el.classList.add('seq-wrap');
    el.innerHTML = `<div style="overflow-x:auto"><svg viewBox="0 0 ${W} ${H}" width="100%" style="min-width:${Math.min(W, 560)}px;max-width:${W + 40}px" role="img" aria-label="Diagramme de séquence"></svg></div>
      <div class="explain"></div>
      <div class="controls"><button class="ghost" data-a="reset">Recommencer</button><button class="ghost" data-a="prev">← Précédent</button><button data-a="next">Message suivant →</button><button class="ghost" data-a="all">Tout afficher</button><span class="small muted" data-c></span></div>`;
    const svg = CL.$('svg', el), explain = CL.$('.explain', el), cnt = CL.$('[data-c]', el);
    function draw() {
      let s = '<defs>';
      ['acc', 'warn', 'bad'].forEach(k => { s += `<marker id="ar-${k}-${el.id}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="var(--${k === 'acc' ? 'accent' : k})"/></marker>`; });
      s += '</defs>';
      cfg.actors.forEach((a, k) => {
        const bad = cfg.intruders && cfg.intruders.includes(k);
        s += `<line x1="${x(k)}" y1="${top - 8}" x2="${x(k)}" y2="${H - 6}" stroke="var(--line)" stroke-dasharray="4 4"/>`;
        s += `<rect x="${x(k) - 62}" y="6" width="124" height="34" rx="8" fill="var(--panel-2)" stroke="${bad ? 'var(--bad)' : 'var(--line)'}"/>`;
        s += `<text x="${x(k)}" y="28" text-anchor="middle" font-size="13.5" font-weight="700" fill="${bad ? 'var(--bad)' : 'var(--text)'}">${CL.esc(a)}</text>`;
      });
      cfg.msgs.forEach((m, k) => {
        if (k > cur) return;
        const y = top + k * rowH + 30, x1 = x(m.from), x2 = x(m.to);
        const color = m.attack ? 'bad' : (k === cur ? 'warn' : 'acc');
        const col = `var(--${color === 'acc' ? 'accent' : color})`;
        if (m.from === m.to) {
          s += `<path d="M${x1} ${y - 14} h40 v18 h-38" fill="none" stroke="${col}" stroke-width="2" marker-end="url(#ar-${color}-${el.id})"/>`;
          s += `<text x="${x1 + 48}" y="${y - 2}" font-size="12.5" fill="${col}" font-family="var(--mono)">${CL.esc(m.label)}</text>`;
        } else {
          s += `<line x1="${x1}" y1="${y}" x2="${x2 + (x2 > x1 ? -3 : 3)}" y2="${y}" stroke="${col}" stroke-width="2" ${m.dashed ? 'stroke-dasharray="6 4"' : ''} marker-end="url(#ar-${color}-${el.id})"/>`;
          s += `<text x="${(x1 + x2) / 2}" y="${y - 8}" text-anchor="middle" font-size="12.5" fill="${col}" font-family="var(--mono)">${CL.esc(m.label)}</text>`;
        }
        s += `<text x="6" y="${y + 4}" font-size="11" fill="var(--muted)">${k + 1}</text>`;
      });
      svg.innerHTML = s;
      explain.innerHTML = cur < 0 ? (cfg.intro || 'Cliquez sur « Message suivant » pour dérouler le protocole.') : `<strong>Message ${cur + 1}.</strong> ${cfg.msgs[cur].explain || ''}`;
      cnt.textContent = `${cur + 1} / ${cfg.msgs.length}`;
    }
    el.addEventListener('click', e => {
      const a = e.target.dataset.a; if (!a) return;
      if (a === 'next' && cur < cfg.msgs.length - 1) cur++;
      if (a === 'prev' && cur > -1) cur--;
      if (a === 'reset') cur = -1;
      if (a === 'all') cur = cfg.msgs.length - 1;
      draw();
    });
    draw();
  };

  /* ---------- Quiz ---------- */
  CL.quiz = function (el, qs) {
    el.classList.add('quiz');
    let score = 0, answered = 0;
    el.innerHTML = qs.map((q, k) => `<div class="q" data-q="${k}"><p>${k + 1}. ${q.q}</p><div class="choices">${q.c.map((c, j) => `<button data-j="${j}">${c}</button>`).join('')}</div><div class="why hide"></div></div>`).join('') +
      `<p class="score"></p>`;
    el.addEventListener('click', e => {
      const b = e.target.closest('button[data-j]'); if (!b) return;
      const box = b.closest('.q'), q = qs[+box.dataset.q];
      if (box.dataset.done) return;
      box.dataset.done = 1; answered++;
      const j = +b.dataset.j;
      CL.$$('button', box).forEach((x, t) => { if (t === q.a) x.classList.add('right'); });
      if (j === q.a) score++; else b.classList.add('wrong');
      const why = CL.$('.why', box); why.classList.remove('hide');
      why.innerHTML = (j === q.a ? 'Correct. ' : 'Pas tout à fait. ') + (q.why || '');
      if (answered === qs.length) CL.$('.score', el).textContent = `Score : ${score} / ${qs.length}` + (score === qs.length ? '. Parfait !' : '');
    });
  };

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', shell); else shell();
})();
