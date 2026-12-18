/* Module 02 — RSA */
(function () {
  'use strict';
  const { $, esc, on } = CL;
  const N = NUM;
  const big = s => { s = String(s).trim(); if (!/^\d+$/.test(s)) return null; return BigInt(s); };

  /* ---------- Exemple du cours (p = 7, q = 13) ---------- */
  CL.stepper($('#ex-steps'), [
    { title: '1. L\'étudiant choisit deux nombres premiers', html: '<div class="out">p = 7    q = 13</div>' },
    { title: '2. Il calcule n et φ(n)', html: '<div class="out">n    = p × q = 7 × 13 = <span class="v">91</span>\nφ(n) = (p − 1)(q − 1) = 6 × 12 = <span class="v">72</span></div>' },
    { title: '3. Il choisit e', html: '<p>e = 5 convient : 1 &lt; 5 &lt; 72 et pgcd(72, 5) = 1 (5 ne divise pas 72).</p>' },
    { title: '4. Il calcule d = e⁻¹ mod 72', html: '<p>Par Euclide étendu : 72 = 14 × 5 + 2, 5 = 2 × 2 + 1. En remontant : 1 = 5 − 2 × 2 = 5 − 2 × (72 − 14 × 5) = 29 × 5 − 2 × 72.</p><div class="out">d = <span class="v">29</span>\nVérification : e × d = 5 × 29 = 145 = 2 × 72 + 1  <span class="ok">✔</span></div>' },
    { title: '5. Il publie sa clé publique', html: '<div class="out">Clé publique (e, n) = <span class="v">(5, 91)</span>  → envoyée au professeur\nClé privée  (d, n) = <span class="hl">(29, 91)</span> → gardée secrète\np, q et φ(n) sont détruits.</div>' },
    { title: '6. Le professeur chiffre la note M = 17', html: '<div class="out">C = M<sup>e</sup> mod n = 17⁵ mod 91\n17² = 289 = 3 × 91 + 16      → 16\n17⁴ = 16² = 256 = 2 × 91 + 74 → 74\n17⁵ = 74 × 17 = 1258 = 13 × 91 + 75 → <span class="v">75</span>\nLe professeur envoie C = 75.</div>' },
    { title: '7. L\'étudiant déchiffre', html: '<div class="out">M = C<sup>d</sup> mod n = 75²⁹ mod 91 = <span class="v">17</span>  <span class="ok">✔ il retrouve sa note</span></div><p class="small muted">Le détail du calcul de 75²⁹ mod 91 est dans le laboratoire « carré-multiplication » plus bas.</p>' }
  ]);

  /* ---------- Générateur RSA ---------- */
  let key = null;
  function gen() {
    const p = big($('#r-p').value), q = big($('#r-q').value), e = big($('#r-e').value);
    const out = $('#r-keys');
    if (p === null || q === null || e === null) { out.innerHTML = '<span class="ko">p, q et e doivent être des entiers positifs.</span>'; key = null; return; }
    const msgs = [];
    if (!N.isPrime(p)) msgs.push(`p = ${p} n'est pas premier`);
    if (!N.isPrime(q)) msgs.push(`q = ${q} n'est pas premier`);
    if (p === q) msgs.push('p et q doivent être différents');
    if (msgs.length) { out.innerHTML = '<span class="ko">' + msgs.join(' ; ') + '.</span>'; key = null; return; }
    const n = p * q, phi = (p - 1n) * (q - 1n), g = N.gcd(e, phi);
    let s = `<span class="k">n = p × q          </span>${n}  (${n.toString(2).length} bits)\n<span class="k">φ(n) = (p−1)(q−1)  </span>${phi}\n<span class="k">pgcd(e, φ(n))      </span>${g} `;
    if (!(e > 1n && e < phi) || g !== 1n) { out.innerHTML = s + '<span class="ko">✘ e doit vérifier 1 &lt; e &lt; φ(n) et pgcd(e, φ(n)) = 1. Essayez 3, 17 ou 65537.</span>'; key = null; return; }
    const d = N.modInv(e, phi);
    s += `<span class="ok">✔</span>\n<span class="k">d = e⁻¹ mod φ(n)   </span>${d}\n<span class="k">Vérification e×d mod φ(n) = </span>${(e * d) % phi}\n\n<span class="k">Clé publique  </span><span class="v">(e = ${e}, n = ${n})</span>\n<span class="k">Clé privée    </span><span class="hl">(d = ${d}, n = ${n})</span>`;
    out.innerHTML = s;
    key = { n, e, d };
    enc();
  }
  function rand() {
    const bits = +$('#r-bits').value;
    let p, q;
    do { p = N.randomPrime(bits); q = N.randomPrime(bits); } while (p === q);
    const phi = (p - 1n) * (q - 1n);
    let e = phi > 65537n ? 65537n : 3n; // 65537 est la valeur standard quand φ(n) est assez grand
    while (N.gcd(e, phi) !== 1n) e += 2n;
    $('#r-p').value = p; $('#r-q').value = q; $('#r-e').value = e;
    gen();
  }
  function enc() {
    const out = $('#r-out');
    if (!key) { out.innerHTML = 'Générez d\'abord une paire de clés valide.'; return; }
    const bytes = Array.from(CL.utf8($('#r-msg').value));
    const tooBig = bytes.some(b => BigInt(b) >= key.n);
    if (tooBig) { out.innerHTML = `<span class="ko">n = ${key.n} est trop petit : chaque octet (jusqu'à 255) doit être inférieur à n. Prenez p et q plus grands.</span>`; return; }
    const C = bytes.map(b => N.modPow(b, key.e, key.n)), M = C.map(c => N.modPow(c, key.d, key.n));
    const txt = CL.fromUtf8(new Uint8Array(M.map(Number)));
    let s = `<span class="k">Codage du texte (octets) </span>${bytes.join(' ')}\n<span class="k">Chiffré  Cᵢ = Mᵢ^${key.e} mod ${key.n}</span>\n<span class="v">${C.join(' ')}</span>\n<span class="k">Déchiffré Mᵢ = Cᵢ^d mod n </span>${M.join(' ')}\n<span class="k">Texte retrouvé </span>${esc(txt)} ${txt === $('#r-msg').value ? '<span class="ok">✔</span>' : ''}`;
    const counts = {}; bytes.forEach((b, i) => { counts[b] = counts[b] || new Set(); counts[b].add(String(C[i])); });
    const rep = bytes.find((b, i) => bytes.indexOf(b) !== i);
    if (rep !== undefined) s += `\n\n<span class="hl">Remarque : le caractère « ${esc(String.fromCharCode(rep))} » apparaît plusieurs fois et donne toujours le même chiffré (${[...counts[rep]][0]}). Chiffrer caractère par caractère revient à une substitution : c'est pourquoi on ajoute un remplissage aléatoire (OAEP) en pratique.</span>`;
    out.innerHTML = s;
  }
  on('#r-gen', 'click', gen); on('#r-rand', 'click', rand); on('#r-enc', 'click', enc); gen();

  /* ---------- Euclide étendu ---------- */
  function euclide() {
    const b = big($('#eu-b').value), n = big($('#eu-n').value);
    if (b === null || n === null || n < 2n) { $('#eu-out').innerHTML = '<div class="out">Entrez deux entiers positifs (n ≥ 2).</div>'; return; }
    const r = N.egcd(n, b % n);
    let t = '<div class="table-wrap"><table class="mono small"><tr><th>i</th><th>r (reste)</th><th>q</th><th>s (coef. de n)</th><th>t (coef. de b)</th><th>Vérification s·n + t·b</th></tr>';
    r.rows.forEach((row, i) => { t += `<tr><td>${i}</td><td>${row.r}</td><td>${row.q === null ? '' : row.q}</td><td>${row.s}</td><td>${row.t}</td><td>${row.s}·${n} + ${row.t}·${b % n} = ${row.s * n + row.t * (b % n)}</td></tr>`; });
    t += '</table></div>';
    let res;
    if (r.g !== 1n) res = `<span class="ko">pgcd(${b}, ${n}) = ${r.g} ≠ 1 : ${b} n'a pas d'inverse modulo ${n}.</span>`;
    else { const inv = N.mod(r.y, n); res = `Le dernier reste non nul vaut 1 = ${r.x}·${n} + ${r.y}·${b % n}\nDonc ${b}⁻¹ mod ${n} = ${r.y}${r.y < 0n ? ` + ${n}` : ''} = <span class="v">${inv}</span>\nVérification : ${b} × ${inv} mod ${n} = ${(b * inv) % n} <span class="ok">✔</span>`; }
    $('#eu-out').innerHTML = t + `<div class="out">${res}</div>`;
  }
  on('#eu-go', 'click', euclide); euclide();

  /* ---------- Carré-multiplication ---------- */
  function expo() {
    const b = big($('#ex-b').value), e = big($('#ex-e').value), n = big($('#ex-n').value);
    if (b === null || e === null || n === null || n < 2n) { $('#ex-out').innerHTML = '<div class="out">Entrez des entiers positifs (modulo ≥ 2).</div>'; return; }
    const r = N.modPow(b, e, n, true);
    let t = `<p class="small">Exposant ${e} en binaire : <code>${r.bits}</code></p><div class="table-wrap"><table class="mono small"><tr><th>Bit</th><th>Carré</th><th>× base ?</th><th>Résultat mod ${n}</th></tr>`;
    let acc = 1n;
    r.steps.forEach(s => { const sq = (s.before * s.before) % n; t += `<tr><td>${s.bit}</td><td>${s.before}² mod ${n} = ${sq}</td><td>${s.bit === '1' ? `${sq} × ${N.mod(b, n)} mod ${n}` : '—'}</td><td>${s.after}</td></tr>`; acc = s.after; });
    t += '</table></div>';
    $('#ex-out').innerHTML = t + `<div class="out">${b}<sup>${e}</sup> mod ${n} = <span class="v">${r.result}</span>  en ${r.steps.length} carrés et ${r.bits.split('').filter(x => x === '1').length} multiplications (au lieu de ${e} multiplications).</div>`;
  }
  on('#ex-go', 'click', expo); expo();

  /* ---------- Attaque par factorisation ---------- */
  function attack() {
    const e = big($('#at-e').value), n = big($('#at-n').value), c = big($('#at-c').value);
    const out = $('#at-out');
    if (e === null || n === null || c === null) { out.innerHTML = 'Entrez des entiers positifs.'; return; }
    const t0 = performance.now(), f = N.factorSmall(n, 3e6), dt = performance.now() - t0;
    if (!f) { out.innerHTML = `<span class="ko">Échec : aucun facteur trouvé en 3 millions d'essais (${dt.toFixed(0)} ms). C'est exactement la protection de RSA : avec n assez grand, la factorisation est hors de portée.</span>`; return; }
    const phi = (f.p - 1n) * (f.q - 1n), d = N.modInv(e, phi);
    if (d === null) { out.innerHTML = `n = ${f.p} × ${f.q} mais e n'est pas inversible modulo φ(n) = ${phi} : clé invalide.`; return; }
    const m = N.modPow(c, d, n);
    out.innerHTML = `<span class="k">1. Factorisation   </span>n = ${n} = <span class="v">${f.p} × ${f.q}</span>  (${f.tries} divisions essayées, ${dt.toFixed(1)} ms)\n` +
      `<span class="k">2. φ(n)            </span>(${f.p} − 1)(${f.q} − 1) = ${phi}\n<span class="k">3. d = e⁻¹ mod φ(n) </span>${e}⁻¹ mod ${phi} = <span class="hl">${d}</span>\n` +
      `<span class="k">4. M = C^d mod n   </span>${c}^${d} mod ${n} = <span class="v">${m}</span>\n<span class="k">Contrôle M^e mod n </span>${N.modPow(m, e, n)} ${N.modPow(m, e, n) === N.mod(c, n) ? '<span class="ok">✔ clé privée retrouvée</span>' : ''}`;
  }
  on('#at-go', 'click', attack); attack();

  CL.quiz($('#quiz-box'), [
    { q: 'Alice veut envoyer un message confidentiel à Bob. Avec quelle clé chiffre-t-elle ?', c: ['Sa clé privée', 'La clé publique de Bob', 'La clé privée de Bob'], a: 1, why: 'Seul Bob possède la clé privée correspondante.' },
    { q: 'Sur quel problème repose la sécurité de RSA ?', c: ['Le logarithme discret', 'La factorisation des grands entiers', 'Les collisions de hachage'], a: 1, why: 'Connaître p et q permet de calculer φ(n) puis d.' },
    { q: 'Avec p = 5 et q = 11, que vaut φ(n) ?', c: ['55', '40', '54'], a: 1, why: '(5 − 1) × (11 − 1) = 40.' },
    { q: 'Quelle condition e doit-il vérifier ?', c: ['e premier', 'pgcd(e, φ(n)) = 1', 'e > n'], a: 1, why: 'C\'est la condition d\'existence de l\'inverse d.' },
    { q: 'Que faut-il faire de p, q et φ(n) une fois les clés générées ?', c: ['Les publier avec la clé publique', 'Les détruire', 'Les envoyer au destinataire'], a: 1, why: 'Ils permettent de recalculer d.' },
    { q: 'Pourquoi chiffre-t-on une clé AES avec RSA plutôt que tout le message ?', c: ['RSA est lent et limité à des messages < n', 'AES est plus sûr que RSA', 'RSA ne sait pas chiffrer du texte'], a: 0, why: 'C\'est le chiffrement hybride, utilisé par TLS, PGP, etc.' }
  ]);
})();
