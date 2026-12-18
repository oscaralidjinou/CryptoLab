/* Module 04 — courbes elliptiques */
(function () {
  'use strict';
  const { $, esc, on } = CL;
  const N = NUM, S = N.ecStr;

  /* ---------- Addition géométrique sur les réels : y² = x³ − x + 1 ---------- */
  const RA = -1, RB = 1, W = 600, Hh = 380, X0 = -2, X1 = 2.8, Y0 = -4.2, Y1 = 4.2;
  const sx = x => (x - X0) / (X1 - X0) * W, sy = y => Hh - (y - Y0) / (Y1 - Y0) * Hh;
  const fr = x => x ** 3 + RA * x + RB;
  function realPlot() {
    const xp = +$('#re-p').value, dbl = $('#re-dbl').checked, xq = dbl ? xp : +$('#re-q').value;
    $('#re-pv').textContent = xp.toFixed(2); $('#re-qv').textContent = dbl ? '(= P)' : xq.toFixed(2);
    $('#re-q').disabled = dbl;
    let up = '', lo = '';
    for (let x = -1.3247; x <= X1; x += 0.01) { const y = Math.sqrt(Math.max(0, fr(x))); up += (up ? 'L' : 'M') + sx(x).toFixed(1) + ' ' + sy(y).toFixed(1); lo += (lo ? 'L' : 'M') + sx(x).toFixed(1) + ' ' + sy(-y).toFixed(1); }
    const yp = Math.sqrt(fr(xp)), yq = Math.sqrt(fr(xq));
    let s = `<rect width="${W}" height="${Hh}" fill="transparent"/>`;
    s += `<line x1="0" y1="${sy(0)}" x2="${W}" y2="${sy(0)}" stroke="var(--line)"/><line x1="${sx(0)}" y1="0" x2="${sx(0)}" y2="${Hh}" stroke="var(--line)"/>`;
    s += `<path d="${up}" fill="none" stroke="var(--accent)" stroke-width="2.4"/><path d="${lo}" fill="none" stroke="var(--accent)" stroke-width="2.4"/>`;
    let lam, txt;
    if (dbl || Math.abs(xp - xq) < 1e-9) { lam = (3 * xp * xp + RA) / (2 * yp); txt = 'tangente en P'; }
    else { lam = (yq - yp) / (xq - xp); txt = 'droite (PQ)'; }
    const x3 = lam * lam - xp - xq, y3line = yp + lam * (x3 - xp);
    const lx0 = X0, lx1 = X1;
    s += `<line x1="${sx(lx0)}" y1="${sy(yp + lam * (lx0 - xp))}" x2="${sx(lx1)}" y2="${sy(yp + lam * (lx1 - xp))}" stroke="var(--warn)" stroke-width="1.6"/>`;
    s += `<line x1="${sx(x3)}" y1="${sy(y3line)}" x2="${sx(x3)}" y2="${sy(-y3line)}" stroke="var(--muted)" stroke-dasharray="5 4"/>`;
    const dot = (x, y, c, l, dx) => `<circle cx="${sx(x)}" cy="${sy(y)}" r="6" fill="${c}"/><text x="${sx(x) + (dx || 10)}" y="${sy(y) - 8}" fill="${c}" font-size="14" font-weight="700">${l}</text>`;
    s += dot(x3, y3line, 'var(--muted)', '−(P+Q)');
    s += dot(x3, -y3line, 'var(--good)', dbl ? '2P' : 'P+Q');
    s += dot(xp, yp, 'var(--violet)', 'P', -22);
    if (!dbl) s += dot(xq, yq, 'var(--violet)', 'Q');
    s += `<text x="10" y="20" font-size="13" fill="var(--muted)">${txt} : pente λ = ${lam.toFixed(3)} · P + Q = (${x3.toFixed(3)} ; ${(-y3line).toFixed(3)})</text>`;
    $('#re-svg').innerHTML = s;
  }
  ['#re-p', '#re-q', '#re-dbl'].forEach(id => on(id, 'input', realPlot)); realPlot();

  /* ---------- Courbe sur Z_p ---------- */
  let curve = null, pts = [], selP = null, selQ = null;
  function zDraw() {
    const p = parseInt($('#z-p').value, 10), a = parseInt($('#z-a').value, 10), b = parseInt($('#z-b').value, 10);
    const info = $('#z-info');
    if (!(p > 3 && p < 200) || !N.isPrime(p)) { info.innerHTML = '<span class="ko">p doit être un nombre premier entre 5 et 199 (pour l\'affichage).</span>'; return; }
    const disc = N.nmod(4 * a ** 3 + 27 * b ** 2, p);
    curve = { p, a: N.nmod(a, p), b: N.nmod(b, p) }; pts = N.ecPoints(curve); selP = selQ = null;
    info.innerHTML = `<span class="k">E : y² = x³ + ${curve.a}x + ${curve.b} sur Z${p}</span>\n<span class="k">4a³ + 27b² mod p = </span>${disc} ${disc ? '<span class="ok">✔ courbe non singulière</span>' : '<span class="ko">✘ courbe singulière : ce n\'est pas une courbe elliptique</span>'}\n<span class="k">Nombre de points : </span><span class="v">${pts.length} + O = ${pts.length + 1}</span>` +
      (pts.length <= 40 ? `\n${pts.map(S).join(' ')} O` : '');
    const pad = 22, sz = 400 - 2 * pad, c = v => pad + (v + 0.5) * sz / p;
    let s = `<rect x="${pad}" y="${pad}" width="${sz}" height="${sz}" fill="none" stroke="var(--line)"/>`;
    s += `<text x="${pad}" y="14" font-size="11" fill="var(--muted)">y</text><text x="392" y="396" font-size="11" fill="var(--muted)" text-anchor="end">x</text>`;
    pts.forEach(([x, y], i) => { s += `<circle data-i="${i}" cx="${c(x)}" cy="${400 - c(y)}" r="${p > 60 ? 3.5 : 6}" fill="var(--accent)" style="cursor:pointer"><title>(${x}, ${y})</title></circle>`; });
    s += `<line x1="${pad}" y1="200" x2="${400 - pad}" y2="200" stroke="var(--line)" stroke-dasharray="2 4"/>`;
    $('#z-svg').innerHTML = s;
    $('#z-svg').dataset.p = p;
    $('#z-out').textContent = 'Cliquez sur un point pour choisir P.';
  }
  function mark() {
    $('#z-svg').querySelectorAll('circle').forEach(cn => {
      const pt = pts[+cn.dataset.i];
      cn.setAttribute('fill', selP && N.ecEq(pt, selP) ? 'var(--violet)' : (selQ && N.ecEq(pt, selQ) ? 'var(--warn)' : (cn.dataset.r ? 'var(--good)' : 'var(--accent)')));
    });
  }
  on('#z-svg', 'click', e => {
    const i = e.target.dataset && e.target.dataset.i; if (i === undefined) return;
    const pt = pts[+i];
    $('#z-svg').querySelectorAll('circle').forEach(cn => delete cn.dataset.r);
    if (!selP || selQ) { selP = pt; selQ = null; $('#z-out').innerHTML = `P = ${S(pt)}. Cliquez sur Q (ou de nouveau sur P pour calculer 2P).`; mark(); return; }
    selQ = pt;
    const r = N.ecAdd(selP, selQ, curve, true);
    const ok = onC(r.R, curve);
    $('#z-out').innerHTML = `<span class="k">P = ${S(selP)}   Q = ${S(selQ)}</span>\n${r.ex.join('\n')}\n\n<span class="k">${N.ecEq(selP, selQ) ? '2P' : 'P + Q'} = </span><span class="v">${S(r.R)}</span> ${r.R !== N.O && ok ? '<span class="ok">✔ sur la courbe</span>' : ''}`;
    mark();
    if (r.R !== N.O) $('#z-svg').querySelectorAll('circle').forEach(cn => { if (N.ecEq(pts[+cn.dataset.i], r.R)) { cn.dataset.r = 1; cn.setAttribute('fill', 'var(--good)'); } });
  });
  on('#z-go', 'click', zDraw); zDraw();

  /* ---------- kP et logarithme discret ---------- */
  const baseP = () => selP || pts[0];
  function mul() {
    if (!curve || !pts.length) return;
    const P = baseP(), k = Math.max(1, parseInt($('#mu-k').value, 10) || 1);
    const r = N.ecMul(k, P, curve, true);
    const ms = N.ecMultiples(P, curve, 2000);
    const order = ms[ms.length - 1] === N.O ? ms.length : null;
    let o = `<span class="k">P = ${S(P)}, k = ${k} = ${r.bits}₂</span>\n<span class="k">Doublement-addition (bits lus de droite à gauche) :</span>\n`;
    let Q = P, R = N.O; const bits = r.bits;
    for (let i = bits.length - 1; i >= 0; i--) {
      const pw = 2 ** (bits.length - 1 - i);
      if (bits[i] === '1') { R = N.ecAdd(R, Q, curve); o += `  bit ${bits.length - 1 - i} = 1 : R = R + ${pw}P = ${S(R)}\n`; }
      else o += `  bit ${bits.length - 1 - i} = 0 : on ne fait rien\n`;
      if (i > 0) { Q = N.ecAdd(Q, Q, curve); o += `           doublement → ${2 * pw}P = ${S(Q)}\n`; }
    }
    o += `\n<span class="k">${k}P = </span><span class="v">${S(r.R)}</span>  (${bits.length - 1} doublements, ${bits.split('').filter(b => b === '1').length - 1} additions)\n`;
    if (order) o += `<span class="k">Ordre de P : </span>${order} (${order}P = O), donc ${k}P = ${k % order}P.\n<span class="k">Multiples : </span>${ms.slice(0, 30).map((m, i) => `${i + 1}P=${S(m)}`).join('  ')}${ms.length > 30 ? ' …' : ''}`;
    $('#mu-out').innerHTML = o;
  }
  function dlog() {
    if (!curve || !pts.length) return;
    const P = baseP(), k = Math.max(1, parseInt($('#mu-k').value, 10) || 1), Q = N.ecMul(k, P, curve);
    let R = P, i = 1; const t0 = performance.now();
    while (!N.ecEq(R, Q) && i < 100000) { R = N.ecAdd(R, P, curve); i++; }
    $('#mu-out').innerHTML = `<span class="k">On connaît P = ${S(P)} et Q = ${S(Q)}. On essaie P, 2P, 3P… jusqu'à tomber sur Q.</span>\n<span class="k">Trouvé : </span><span class="v">k = ${i}</span> après ${i} additions (${(performance.now() - t0).toFixed(2)} ms).\n\nIci le groupe compte ${pts.length + 1} éléments. Sur P-256, il en compte environ 2²⁵⁶ ≈ 10⁷⁷ : même avec 10¹⁸ additions par seconde, la force brute durerait bien plus que l'âge de l'univers.`;
  }
  on('#mu-go', 'click', mul); on('#mu-log', 'click', dlog); mul();

  /* ---------- Diffie-Hellman classique ---------- */
  function dh() {
    const v = ['#dh-p', '#dh-g', '#dh-a', '#dh-b'].map(id => { const s = $(id).value.trim(); return /^\d+$/.test(s) ? BigInt(s) : null; });
    if (v.some(x => x === null)) { $('#dh-out').textContent = 'Entrez des entiers positifs.'; return; }
    const [p, g, a, b] = v;
    const A = N.modPow(g, a, p), B = N.modPow(g, b, p), Ka = N.modPow(B, a, p), Kb = N.modPow(A, b, p);
    $('#dh-out').innerHTML = `<span class="k">Public       </span>p = ${p}, g = ${g}${N.isPrime(p) ? '' : '  <span class="ko">(p n\'est pas premier)</span>'}\n` +
      `<span class="k">Alice        </span>secret a = ${a} → A = g^a mod p = <span class="v">${A}</span>  ⟶ envoyé\n<span class="k">Bob          </span>secret b = ${b} → B = g^b mod p = <span class="v">${B}</span>  ⟶ envoyé\n\n` +
      `<span class="k">Alice calcule</span> B^a mod p = <span class="hl">${Ka}</span>\n<span class="k">Bob calcule  </span> A^b mod p = <span class="hl">${Kb}</span>  ${Ka === Kb ? '<span class="ok">✔ même secret partagé</span>' : '<span class="ko">✘</span>'}\n\n<span class="k">L'espion voit p, g, A et B. Pour trouver K, il devrait retrouver a à partir de A = g^a mod p : le logarithme discret.</span>`;
  }
  function dhRand() {
    // Groupe MODP de 2048 bits (RFC 3526, groupe 14), générateur 2
    const p = BigInt('0x' + 'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF');
    $('#dh-p').value = p; $('#dh-g').value = 2; $('#dh-a').value = N.randomBelow(p - 2n); $('#dh-b').value = N.randomBelow(p - 2n); dh();
  }
  on('#dh-go', 'click', dh); on('#dh-rand', 'click', dhRand); dh();

  /* ---------- ECDH ---------- */
  const C17 = { p: 17, a: 2, b: 2 }, P17 = [5, 1];
  function ecdh() {
    const ka = parseInt($('#ec-a').value, 10), kb = parseInt($('#ec-b').value, 10);
    if (!(ka >= 1 && ka <= 18 && kb >= 1 && kb <= 18)) { $('#ec-out').textContent = 'Choisissez kA et kB entre 1 et 18.'; return; }
    const A = N.ecMul(ka, P17, C17), B = N.ecMul(kb, P17, C17), Sa = N.ecMul(ka, B, C17), Sb = N.ecMul(kb, A, C17);
    $('#ec-out').innerHTML = `<span class="k">Alice envoie kA·P = </span>${ka}·${S(P17)} = <span class="v">${S(A)}</span>\n<span class="k">Bob envoie   kB·P = </span>${kb}·${S(P17)} = <span class="v">${S(B)}</span>\n\n<span class="k">Alice : kA·(kB·P) = </span>${ka}·${S(B)} = <span class="hl">${S(Sa)}</span>\n<span class="k">Bob   : kB·(kA·P) = </span>${kb}·${S(A)} = <span class="hl">${S(Sb)}</span>\n<span class="k">Vérification (kA·kB mod 19)·P = </span>${(ka * kb) % 19}·P = ${S(N.ecMul((ka * kb) % 19 || 19, P17, C17))} ${N.ecEq(Sa, Sb) ? '<span class="ok">✔ secret commun</span>' : ''}\n<span class="k">En pratique, la clé de session est dérivée de l'abscisse du point commun (par une fonction de hachage).</span>`;
  }
  on('#ec-go', 'click', ecdh); ecdh();

  /* ---------- ElGamal EC (exercice du cours) ---------- */
  const C11 = { p: 11, a: 1, b: 6 }, P11 = [2, 7], n11 = 13;
  const onC = (P, c) => P === N.O || N.nmod(P[1] * P[1] - (P[0] ** 3 + c.a * P[0] + c.b), c.p) === 0;
  function elg() {
    const k = parseInt($('#el-k').value, 10), t = parseInt($('#el-t').value, 10), M = [parseInt($('#el-mx').value, 10), parseInt($('#el-my').value, 10)];
    if (![k, t, M[0], M[1]].every(Number.isFinite)) { $('#el-out').textContent = 'Entrez des entiers.'; return; }
    const ms = N.ecMultiples(P11, C11);
    const Q = N.ecMul(k, P11, C11), C1 = N.ecMul(t, P11, C11), tQ = N.ecMul(t, Q, C11);
    let o = `<span class="k">Multiples de P (ordre ${n11}) : </span>${ms.map((m, i) => `${i + 1}P=${S(m)}`).join(' ')}\n\n` +
      `<span class="k">Clé publique Q = ${k}P = </span>${S(Q)}\n<span class="k">C1 = tP = ${t}P = </span><span class="v">${S(C1)}</span>\n<span class="k">tQ = ${t}·${k}P = ${t * k}P = ${(t * k) % n11}P = </span>${S(tQ)}\n`;
    if (!onC(M, C11)) {
      const rhs = N.nmod(M[0] ** 3 + C11.a * M[0] + C11.b, 11);
      o += `\n<span class="ko">Attention : M = ${S(M)} n'est pas un point de la courbe</span> (y² mod 11 = ${N.nmod(M[1] * M[1], 11)} alors que x³ + x + 6 mod 11 = ${rhs}).\nLes formules d'addition donneraient M + tQ = ${S(N.ecAdd(M, tQ, C11))}, mais ce résultat n'a pas de sens et le déchiffrement n'est pas garanti.\nEssayez un vrai point de la courbe, par exemple (10, 9) ou (3, 5).`;
    } else {
      const C2 = N.ecAdd(M, tQ, C11, true), back = N.ecAdd(C2.R, N.ecNeg(N.ecMul(k, C1, C11), C11), C11);
      o += `<span class="k">C2 = M + tQ = ${S(M)} + ${S(tQ)}</span>\n  ${C2.ex.join('\n  ')}\n<span class="k">C2 = </span><span class="v">${S(C2.R)}</span>\n\n<span class="k">Message chiffré envoyé : </span><span class="v">(${S(C1)}, ${S(C2.R)})</span>\n<span class="k">Déchiffrement : C2 − k·C1 = ${S(C2.R)} − ${S(N.ecMul(k, C1, C11))} = </span>${S(back)} ${N.ecEq(back, M) ? '<span class="ok">✔ M retrouvé</span>' : ''}`;
    }
    $('#el-out').innerHTML = o;
  }
  on('#el-go', 'click', elg); elg();

  /* ---------- ECDSA ---------- */
  const inv13 = v => N.inv(v, n11), m13 = v => N.nmod(v, n11);
  const hmod = msg => Number(BigInt('0x' + HASH.sha256(CL.utf8(msg))) % BigInt(n11));
  function sign(msg, d, k) {
    const z = hmod(msg), R = N.ecMul(k, P11, C11);
    if (R === N.O) return { err: 'kP = O' };
    const r = m13(R[0]);
    if (r === 0) return { err: 'r = 0 : choisir un autre k' };
    const s = m13(inv13(k) * (z + d * r));
    if (s === 0) return { err: `s = 0 avec ce k (h(m) + d·r ≡ 0 mod 13) : choisissez un autre k` };
    return { z, R, r, s };
  }
  let lastSig = null;
  function ecdsa() {
    const d = parseInt($('#sg-d').value, 10), k = parseInt($('#sg-k').value, 10), msg = $('#sg-m').value;
    if (!(d >= 1 && d <= 12 && k >= 1 && k <= 12)) { $('#sg-out').textContent = 'd et k doivent être entre 1 et 12.'; return; }
    const Q = N.ecMul(d, P11, C11), sg = sign(msg, d, k);
    if (sg.err) { $('#sg-out').innerHTML = `<span class="ko">${sg.err}</span>`; lastSig = null; return; }
    lastSig = { r: sg.r, s: sg.s, Q };
    $('#sg-out').innerHTML = `<span class="k">Clé publique Q = dP = ${d}·${S(P11)} = </span>${S(Q)}\n<span class="k">h(m) = SHA-256(m) mod 13 = </span>${sg.z}\n` +
      `<span class="k">1. kP = ${k}·P = </span>${S(sg.R)} → r = ${sg.R[0]} mod 13 = <span class="v">${sg.r}</span>\n<span class="k">2. k⁻¹ mod 13 = </span>${inv13(k)}\n` +
      `<span class="k">3. s = k⁻¹·(h + d·r) = ${inv13(k)}·(${sg.z} + ${d}·${sg.r}) mod 13 = </span><span class="v">${sg.s}</span>\n<span class="k">Signature (r, s) = </span><span class="v">(${sg.r}, ${sg.s})</span>`;
    verify();
  }
  function verify() {
    if (!lastSig) { $('#sg-vout').textContent = 'Signez d\'abord un message.'; return; }
    const { r, s, Q } = lastSig, z = hmod($('#sg-m2').value);
    const w = inv13(s), u1 = m13(z * w), u2 = m13(r * w);
    const X = N.ecAdd(u1 ? N.ecMul(u1, P11, C11) : N.O, u2 ? N.ecMul(u2, Q, C11) : N.O, C11);
    const v = X === N.O ? null : m13(X[0]);
    $('#sg-vout').innerHTML = `<span class="k">h(m') = </span>${z}\n<span class="k">w = s⁻¹ mod 13 = </span>${w}\n<span class="k">u1 = h·w mod 13 = </span>${u1}   <span class="k">u2 = r·w mod 13 = </span>${u2}\n<span class="k">u1·P + u2·Q = </span>${S(X)} → v = ${v === null ? '—' : v}\n` +
      (v === r ? `<span class="ok">✔ v = r = ${r} : signature valide</span>` : `<span class="ko">✘ v ≠ r : signature invalide (message modifié ou mauvaise clé)</span>`) +
      `\n<span class="k">Remarque : avec n = 13, une empreinte n'a que 13 valeurs possibles ; un message modifié a donc 1 chance sur 13 de passer. Sur P-256, n ≈ 2²⁵⁶.</span>`;
  }
  on('#sg-go', 'click', ecdsa); on('#sg-ver', 'click', verify); ecdsa();

  /* ---------- Attaque par réutilisation du nonce ---------- */
  function nonce() {
    const d = 1 + Math.floor(Math.random() * 12);
    let k, s1, s2, m1 = 'Paiement de 10 euros', m2, i = 0;
    for (;;) {
      k = 1 + Math.floor(Math.random() * 12); m2 = 'Paiement de ' + (500 + i++) + ' euros';
      s1 = sign(m1, d, k); s2 = sign(m2, d, k);
      if (!s1.err && !s2.err && s1.z !== s2.z && s1.s !== s2.s) break;
    }
    const kk = m13((s1.z - s2.z) * inv13(m13(s1.s - s2.s)));
    const dd = m13((s1.s * kk - s1.z) * inv13(s1.r));
    $('#nc-out').innerHTML = `<span class="k">Signature 1 : </span>"${esc(m1)}" h=${s1.z} → (r, s) = (${s1.r}, ${s1.s})\n<span class="k">Signature 2 : </span>"${esc(m2)}" h=${s2.z} → (r, s) = (${s2.r}, ${s2.s})\n` +
      `<span class="hl">Les deux r sont identiques : même nonce k !</span>\n\n<span class="k">s1 − s2 = k⁻¹(h1 − h2)  ⇒  k = (h1 − h2) / (s1 − s2) mod 13 = </span><span class="v">${kk}</span>\n` +
      `<span class="k">s1 = k⁻¹(h1 + d·r)      ⇒  d = (s1·k − h1) / r mod 13 = </span><span class="v">${dd}</span>\n\n<span class="k">Clé privée réelle : </span>${d}  ${dd === d ? '<span class="ko">→ clé privée retrouvée par l\'attaquant !</span>' : ''}`;
  }
  on('#nc-go', 'click', nonce);

  CL.quiz($('#quiz-box'), [
    { q: 'Quel est l\'élément neutre pour l\'addition des points ?', c: ['Le point (0, 0)', 'Le point à l\'infini O', 'Le générateur P'], a: 1, why: 'O n\'est pas à l\'origine des axes : c\'est un point « rejeté à l\'infini ».' },
    { q: 'Sur quel problème difficile repose la cryptographie sur courbes ?', c: ['Factoriser n', 'Retrouver k connaissant P et Q = kP', 'Trouver une collision'], a: 1, why: 'C\'est le logarithme discret sur courbe elliptique (ECDLP).' },
    { q: 'Dans une paire de clés EC, la clé publique est…', c: ['d', 'Q = dP (avec la courbe et P)', 'n'], a: 1, why: 'd est la clé privée, un simple entier.' },
    { q: 'Qu\'apporte le « E » de ECDHE ?', c: ['L\'authentification', 'Des clés éphémères : la confidentialité persistante', 'Le chiffrement des données'], a: 1, why: 'Les clés sont jetées après la session ; ECDHE seul n\'authentifie pas.' },
    { q: 'Que se passe-t-il si l\'on réutilise le nonce k dans ECDSA ?', c: ['Rien, la signature reste valide', 'La signature devient plus courte', 'La clé privée peut être calculée'], a: 2, why: 'Deux équations, deux inconnues (k et d) : voir le laboratoire.' },
    { q: 'Quelle taille de clé EC offre une sécurité comparable à RSA-3072 ?', c: ['256 bits', '1024 bits', '3072 bits'], a: 0, why: 'D\'où l\'intérêt des courbes : clés et signatures beaucoup plus courtes.' }
  ]);
})();
