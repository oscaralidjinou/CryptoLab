/* Module 01 — outils du chiffrement symétrique */
(function () {
  'use strict';
  const { $, esc, toHex, fromHex, utf8, on } = CL;

  /* ---------- RC4 ---------- */
  function rc4Stream(key, n) {
    const S = Array.from({ length: 256 }, (_, i) => i);
    let j = 0;
    for (let i = 0; i < 256; i++) { j = (j + S[i] + key[i % key.length]) & 255; [S[i], S[j]] = [S[j], S[i]]; }
    const out = new Uint8Array(n); let i = 0; j = 0;
    for (let k = 0; k < n; k++) { i = (i + 1) & 255; j = (j + S[i]) & 255; [S[i], S[j]] = [S[j], S[i]]; out[k] = S[(S[i] + S[j]) & 255]; }
    return out;
  }
  const xorBytes = (a, b) => a.map((v, i) => v ^ b[i]);
  function rc4() {
    const m = utf8($('#rc4-msg').value), k = utf8($('#rc4-key').value || 'k');
    const ks = rc4Stream(k, m.length), c = xorBytes(m, ks), back = xorBytes(c, ks);
    $('#rc4-out').innerHTML =
      `<span class="k">Message (hex)   </span>${toHex(m)}\n<span class="k">Flot de clé     </span><span class="hl">${toHex(ks)}</span>\n` +
      `<span class="k">Chiffré = M ⊕ F </span><span class="v">${toHex(c)}</span>\n<span class="k">C ⊕ F           </span>${esc(CL.fromUtf8(back))}  <span class="ok">✔ même opération pour déchiffrer</span>\n\n` +
      `<span class="k">Premier octet en binaire :</span>\n  M  ${m[0].toString(2).padStart(8, '0')}\n⊕ F  ${ks[0].toString(2).padStart(8, '0')}\n= C  ${c[0].toString(2).padStart(8, '0')}`;
  }
  function rc4Reuse() {
    const k = utf8($('#rc4-key').value || 'k');
    const m1 = utf8($('#rc4-msg').value), m2 = utf8($('#rc4-msg2').value), n = Math.min(m1.length, m2.length);
    const ks = rc4Stream(k, n), c1 = xorBytes(m1.slice(0, n), ks), c2 = xorBytes(m2.slice(0, n), ks);
    const x = xorBytes(c1, c2), mx = xorBytes(m1.slice(0, n), m2.slice(0, n));
    $('#rc4-out2').innerHTML = `<span class="k">C1 ⊕ C2 </span>${toHex(x)}\n<span class="k">M1 ⊕ M2 </span>${toHex(mx)}  ${toHex(x) === toHex(mx) ? '<span class="ko">identiques : le flot de clé a disparu !</span>' : ''}\n` +
      `<span class="k">Si l'attaquant devine M1, il obtient M2 = (C1 ⊕ C2) ⊕ M1 = </span>${esc(CL.fromUtf8(xorBytes(x, m1.slice(0, n))))}`;
  }
  on('#rc4-go', 'click', rc4); on('#rc4-reuse', 'click', rc4Reuse); rc4(); rc4Reuse();

  /* ---------- Mini-Feistel 16 bits (4 tours, clé 8 bits) ---------- */
  const rotl8 = (x, s) => ((x << s) | (x >> (8 - s))) & 0xff;
  const toyKeys = k => [0, 1, 2, 3].map(i => (rotl8(k, (2 * i + 1) % 8) ^ (0x1b + 0x35 * i)) & 0xff);
  const toyF = (r, k) => AES.SBOX[r ^ k];
  function toyRun(block, keys, trace) {
    let L = block >> 8, R = block & 0xff;
    const rows = [{ L, R }];
    keys.forEach((k, i) => { const f = toyF(R, k); [L, R] = [R, L ^ f]; rows.push({ i: i + 1, k, f, L, R }); });
    const out = (R << 8) | L; // échange final, comme DES
    return trace ? { out, rows } : out;
  }
  const toyEnc = (b, k) => toyRun(b, toyKeys(k));
  const toyDec = (b, k) => toyRun(b, toyKeys(k).reverse());
  const b8 = v => v.toString(2).padStart(8, '0'), h2 = v => v.toString(16).padStart(2, '0').toUpperCase();
  const h4 = v => v.toString(16).padStart(4, '0').toUpperCase();
  function feistel() {
    const s = ($('#fe-msg').value + '  ').slice(0, 2);
    const k = Math.max(0, Math.min(255, parseInt($('#fe-key').value, 10) || 0));
    const block = (s.charCodeAt(0) & 0xff) << 8 | (s.charCodeAt(1) & 0xff);
    const keys = toyKeys(k), enc = toyRun(block, keys, true), dec = toyRun(enc.out, keys.slice().reverse(), true);
    let o = `<span class="k">Sous-clés K1..K4 : </span>${keys.map(h2).join(' ')}\n\n<span class="k">CHIFFREMENT</span>\nTour  Ki   f(R,Ki)   L          R\n`;
    enc.rows.forEach(r => { o += r.i ? ` ${r.i}    ${h2(r.k)}   ${b8(r.f)}  ${b8(r.L)}   ${b8(r.R)}\n` : ` 0              -         ${b8(r.L)}   ${b8(r.R)}  ← "${esc(s)}"\n`; });
    o += `Échange final → chiffré = <span class="v">${h4(enc.out)}</span>\n\n<span class="k">DÉCHIFFREMENT (même circuit, sous-clés K4..K1)</span>\n`;
    dec.rows.forEach(r => { if (r.i) o += ` ${r.i}    ${h2(r.k)}   ${b8(r.f)}  ${b8(r.L)}   ${b8(r.R)}\n`; });
    const txt = String.fromCharCode(dec.out >> 8, dec.out & 0xff);
    o += `Résultat : ${h4(dec.out)} = "${esc(txt)}" ${dec.out === block ? '<span class="ok">✔ message retrouvé</span>' : '<span class="ko">✘</span>'}`;
    $('#fe-out').innerHTML = o;
  }
  on('#fe-go', 'click', feistel); feistel();

  /* ---------- Explorateur de S-box ---------- */
  const sbSel = $('#sb-n');
  sbSel.innerHTML = DES.S.map((_, i) => `<option value="${i}">S${i + 1}</option>`).join('');
  function sbox() {
    const n = +sbSel.value, v = $('#sb-in').value.replace(/[^01]/g, '');
    const ok = v.length === 6; $('#sb-in').classList.toggle('invalid', !ok);
    const row = ok ? parseInt(v[0] + v[5], 2) : -1, col = ok ? parseInt(v.slice(1, 5), 2) : -1;
    let t = '<table class="mono small"><tr><th></th>' + Array.from({ length: 16 }, (_, c) => `<th style="${c === col ? 'color:var(--accent)' : ''}">${c}</th>`).join('') + '</tr>';
    DES.S[n].forEach((r, ri) => { t += `<tr><th style="${ri === row ? 'color:var(--accent)' : ''}">${ri}</th>` + r.map((x, ci) => `<td style="${ri === row && ci === col ? 'background:var(--accent);color:var(--accent-ink);font-weight:700' : (ri === row || ci === col ? 'background:var(--panel-2)' : '')}">${x}</td>`).join('') + '</tr>'; });
    $('#sb-table').innerHTML = t + '</table>';
    $('#sb-out').innerHTML = ok ? `Entrée ${v[0]}<span class="hl">${v.slice(1, 5)}</span>${v[5]}\n<span class="k">Ligne   </span>b1b6 = ${v[0]}${v[5]} = ${row}\n<span class="k">Colonne </span>b2..b5 = ${v.slice(1, 5)} = ${col}\n<span class="k">Sortie  </span><span class="v">${DES.S[n][row][col]} = ${DES.S[n][row][col].toString(2).padStart(4, '0')}</span>` : 'Saisissez exactement 6 bits (0 ou 1).';
  }
  on(sbSel, 'change', sbox); on('#sb-in', 'input', sbox); sbox();

  /* ---------- DES pas à pas ---------- */
  const bs = (b, g) => DES.bitsToStr(b, g || 8);
  const tableHtml = (tbl, cols) => { let s = '<div class="matrix" style="grid-template-columns:repeat(' + cols + ',auto)">'; tbl.forEach(v => s += `<div>${v}</div>`); return s + '</div>'; };
  function desRun() {
    const mh = $('#des-m').value.trim(), kh = $('#des-k').value.trim();
    const okM = /^[0-9a-f]{16}$/i.test(mh), okK = /^[0-9a-f]{16}$/i.test(kh);
    $('#des-m').classList.toggle('invalid', !okM); $('#des-k').classList.toggle('invalid', !okK);
    if (!okM || !okK) { $('#des-steps').innerHTML = '<div class="out">Message et clé : 16 caractères hexadécimaux chacun.</div>'; return; }
    const dec = $('#des-dir').value === 'd';
    const t = DES.block(mh, kh, dec), r1 = t.rounds[1], ks = t.ks;
    const kIdx = dec ? 16 : 1;
    const steps = [
      { title: '1. Le bloc en binaire', html: `<p>Les 16 chiffres hexadécimaux donnent 64 bits (bit 1 à gauche).</p><div class="out">${mh.toUpperCase()}\n${bs(t.input)}</div>` },
      { title: '2. Permutation initiale IP', html: `<p>Le bit n° IP[i] de l'entrée devient le bit i de la sortie. Lire la table de gauche à droite puis de haut en bas : le bit 58 passe en 1<sup>re</sup> position.</p>${tableHtml(DES.IP, 8)}<div class="out">${bs(t.ip)}</div>` },
      { title: '3. Découpage en G0 et D0', html: `<p>Les 32 premiers bits forment G<sub>0</sub>, les 32 suivants D<sub>0</sub>.</p><div class="out"><span class="k">G0 </span>${bs(t.ip.slice(0, 32))}  = ${DES.bitsToHex(t.ip.slice(0, 32))}\n<span class="k">D0 </span>${bs(t.ip.slice(32))}  = ${DES.bitsToHex(t.ip.slice(32))}</div>` },
      { title: '4. Clé : suppression de la parité et CP-1', html: `<p>CP-1 sélectionne 56 des 64 bits de la clé (les bits 8, 16, …, 64 de parité disparaissent) et les réordonne, puis on coupe en C<sub>0</sub> et D<sub>0</sub> (28 bits chacun).</p><div class="out"><span class="k">Clé     </span>${bs(ks.key)}\n<span class="k">CP-1    </span>${bs(ks.pc1, 7)}\n<span class="k">C0      </span>${bs(ks.C0, 7)}\n<span class="k">D0      </span>${bs(ks.D0, 7)}</div>` },
      { title: '5. Décalage circulaire et CP-2 → sous-clé', html: `<p>Tour 1 : décalage de 1 bit à gauche de C et D, puis CP-2 extrait 48 bits.${dec ? ' En déchiffrement, le premier tour utilise K16 (ordre inverse).' : ''}</p><div class="out"><span class="k">C1      </span>${bs(ks.rounds[0].C, 7)}\n<span class="k">D1      </span>${bs(ks.rounds[0].D, 7)}\n<span class="k">K${kIdx}${kIdx < 10 ? ' ' : ''}     </span><span class="v">${bs(r1.K, 6)}</span>\n<span class="k">        </span>= ${DES.bitsToHex(r1.K)}</div>` },
      { title: '6. Expansion E : 32 → 48 bits', html: `<p>D<sub>0</sub> est étendu à 48 bits : 16 bits sont dupliqués (bits 1, 4, 5, 8, 9, …, 29, 32). Le dernier bit devient le premier.</p>${tableHtml(DES.E, 6)}<div class="out"><span class="k">E(D0)   </span>${bs(r1.f.ER, 6)}</div>` },
      { title: `7. XOR avec la sous-clé K${kIdx}`, html: `<div class="out"><span class="k">E(D0)   </span>${bs(r1.f.ER, 6)}\n<span class="k">K${kIdx}${kIdx < 10 ? ' ' : ''}     </span>${bs(r1.K, 6)}\n<span class="k">⊕       </span><span class="v">${bs(r1.f.x, 6)}</span></div>` },
      { title: '8. Les 8 S-box : 48 → 32 bits', html: `<p>Chaque groupe de 6 bits passe dans sa S-box : bits extrêmes = ligne, 4 bits du milieu = colonne.</p><div class="table-wrap"><table class="mono small"><tr><th>S-box</th><th>Entrée</th><th>Ligne</th><th>Colonne</th><th>Valeur</th><th>Sortie</th></tr>${r1.f.sboxes.map((s, i) => `<tr${i === 3 ? ' style="background:color-mix(in srgb,var(--warn) 14%,transparent)"' : ''}><td>S${i + 1}</td><td>${s.input.join('')}</td><td>${s.row}</td><td>${s.col}</td><td>${s.val}</td><td>${s.output.join('')}</td></tr>`).join('')}</table></div><p class="small muted">Ligne surlignée : S4, réponse de l'exercice du cours avec les valeurs par défaut.</p>` },
      { title: '9. Permutation P → f(D0, K)', html: `${tableHtml(DES.P, 8)}<div class="out"><span class="k">Sortie S </span>${bs(r1.f.sOut, 4)}\n<span class="k">P        </span><span class="v">${bs(r1.f.out, 4)}</span></div>` },
      { title: '10. Fin du tour 1', html: `<p>G<sub>1</sub> = D<sub>0</sub> et D<sub>1</sub> = G<sub>0</sub> ⊕ f(D<sub>0</sub>, K).</p><div class="out"><span class="k">G0         </span>${bs(r1.Lprev)}\n<span class="k">f(D0, K)   </span>${bs(r1.f.out)}\n<span class="k">D1 = G0 ⊕ f </span><span class="v">${bs(r1.R)}</span>\n<span class="k">G1 = D0     </span>${bs(r1.L)}</div>` },
      { title: '11. Les 16 tours', html: `<p>Les étapes 6 à 10 sont répétées 16 fois, chaque fois avec la sous-clé suivante.</p><div class="table-wrap"><table class="mono small"><tr><th>Tour</th><th>Sous-clé</th><th>G</th><th>D</th></tr><tr><td>0</td><td>—</td><td>${DES.bitsToHex(t.rounds[0].L)}</td><td>${DES.bitsToHex(t.rounds[0].R)}</td></tr>${t.rounds.slice(1).map(r => `<tr><td>${r.i}</td><td>${DES.bitsToHex(r.K)}</td><td>${DES.bitsToHex(r.L)}</td><td>${DES.bitsToHex(r.R)}</td></tr>`).join('')}</table></div>` },
      { title: '12. Échange final et IP⁻¹', html: `<p>On recolle D<sub>16</sub> ‖ G<sub>16</sub> (les moitiés sont échangées) et on applique la permutation inverse.</p>${tableHtml(DES.FP, 8)}<div class="out"><span class="k">D16‖G16 </span>${bs(t.preout)}\n<span class="k">IP⁻¹    </span>${bs(t.out)}\n<span class="k">Résultat </span><span class="v">${t.hex}</span>  ${dec ? '(clair)' : '(chiffré)'}</div><p class="small muted">Vérification : déchiffrer ${t.hex} avec la même clé redonne ${DES[dec ? 'encryptBlock' : 'decryptBlock'](t.hex, kh)}.</p>` }
    ];
    CL.stepper($('#des-steps'), steps);
  }
  on('#des-go', 'click', desRun); desRun();

  /* ---------- Démonstration image ECB / CBC (AES-128) ---------- */
  function rnd(n) { const a = new Uint8Array(n); crypto.getRandomValues(a); return Array.from(a); }
  function ecbImage() {
    const src = $('#ecb-src'), W = src.width, Hh = src.height, ctx = src.getContext('2d');
    ctx.fillStyle = '#e2e8f0'; ctx.fillRect(0, 0, W, Hh);
    ctx.fillStyle = '#0f172a'; ctx.font = 'bold 58px Arial, sans-serif'; ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
    ctx.fillText($('#ecb-text').value || ' ', W / 2, Hh / 2 + 1);
    
    const img = ctx.getImageData(0, 0, W, Hh);
    const px = new Array(W * Hh);
    for (let i = 0; i < px.length; i++) px[i] = img.data[4 * i] > 128 ? 0xff : 0x00; // 2 niveaux : fond / texte
    // ré-affiche l'original binarisé
    for (let i = 0; i < px.length; i++) { const v = px[i] ? 226 : 15; img.data[4 * i] = v; img.data[4 * i + 1] = px[i] ? 232 : 23; img.data[4 * i + 2] = px[i] ? 240 : 42; img.data[4 * i + 3] = 255; }
    ctx.putImageData(img, 0, 0);
    const key = rnd(16); let prev = rnd(16);
    const ecb = [], cbc = [];
    for (let o = 0; o < px.length; o += 16) {
      const blk = px.slice(o, o + 16);
      ecb.push(...AES.encryptBlock(blk, key).out);
      prev = AES.encryptBlock(blk.map((b, i) => b ^ prev[i]), key).out; cbc.push(...prev);
    }
    // Chaque bloc de 16 pixels prend une couleur uniforme tirée de son chiffré :
    // deux blocs chiffrés identiques ont donc exactement la même couleur.
    [['#ecb-ecb', ecb], ['#ecb-cbc', cbc]].forEach(([id, data]) => {
      const c = $(id).getContext('2d'), im = c.createImageData(W, Hh);
      for (let i = 0; i < data.length; i++) {
        const b = i - (i % 16);
        im.data[4 * i] = data[b]; im.data[4 * i + 1] = data[b + 1]; im.data[4 * i + 2] = data[b + 2]; im.data[4 * i + 3] = 255;
      }
      c.putImageData(im, 0, 0);
    });
  }
  on('#ecb-go', 'click', ecbImage); ecbImage();

  /* ---------- Comparaison des modes (DES, blocs de 8 octets) ---------- */
  const desE = (bytes, k) => Array.from(fromHex(DES.encryptBlock(toHex(bytes), k)));
  const desD = (bytes, k) => Array.from(fromHex(DES.decryptBlock(toHex(bytes), k)));
  const addCounter = (iv, i) => { let v = BigInt('0x' + toHex(iv)) + BigInt(i); v &= (1n << 64n) - 1n; return Array.from(fromHex(v.toString(16).padStart(16, '0'))); };
  function modes() {
    const k = $('#md-key').value.trim(), ivh = $('#md-iv').value.trim();
    if (!/^[0-9a-f]{16}$/i.test(k) || !/^[0-9a-f]{16}$/i.test(ivh)) { $('#md-out').innerHTML = '<div class="out">Clé et IV : 16 caractères hexadécimaux.</div>'; return; }
    const iv = Array.from(fromHex(ivh));
    let m = Array.from(utf8($('#md-msg').value));
    const pad = 8 - (m.length % 8); const mp = m.concat(Array(pad).fill(pad)); // PKCS#7
    const blocks = []; for (let i = 0; i < mp.length; i += 8) blocks.push(mp.slice(i, i + 8));
    const res = {};
    res.ECB = blocks.map(b => desE(b, k));
    let prev = iv; res.CBC = blocks.map(b => (prev = desE(b.map((x, i) => x ^ prev[i]), k)));
    prev = iv; res.CFB = blocks.map(b => (prev = desE(prev, k).map((x, i) => x ^ b[i])));
    res.CTR = blocks.map((b, i) => desE(addCounter(iv, i), k).map((x, j) => x ^ b[j]));
    // déchiffrement de contrôle
    const decs = {
      ECB: res.ECB.map(c => desD(c, k)),
      CBC: res.CBC.map((c, i) => desD(c, k).map((x, j) => x ^ (i ? res.CBC[i - 1] : iv)[j])),
      CFB: res.CFB.map((c, i) => desE(i ? res.CFB[i - 1] : iv, k).map((x, j) => x ^ c[j])),
      CTR: res.CTR.map((c, i) => desE(addCounter(iv, i), k).map((x, j) => x ^ c[j]))
    };
    const color = h => `hsl(${parseInt(h.slice(0, 6), 16) % 360} 70% 45% / .35)`;
    let html = `<p class="small muted">Blocs clairs (avec remplissage PKCS#7) :</p><div class="blocks">${blocks.map(b => `<span>${esc(String.fromCharCode(...b).replace(/[\x00-\x1f]/g, '·'))}</span>`).join('')}</div>`;
    for (const mode of ['ECB', 'CBC', 'CFB', 'CTR']) {
      const hx = res[mode].map(toHex), counts = {}; hx.forEach(h => counts[h] = (counts[h] || 0) + 1);
      const ok = decs[mode].flat().every((v, i) => v === mp[i]);
      html += `<p style="margin:12px 0 2px"><strong>${mode}</strong> ${Object.values(counts).some(c => c > 1) ? '<span class="pill bad">blocs répétés visibles</span>' : '<span class="pill good">aucune répétition</span>'} <span class="small muted">${ok ? '✔ déchiffrement vérifié' : '✘'}</span></p><div class="blocks">${hx.map(h => `<span style="${counts[h] > 1 ? 'background:' + color(h) + ';border-color:transparent' : ''}">${h.toUpperCase()}</span>`).join('')}</div>`;
    }
    $('#md-out').innerHTML = html;
  }
  on('#md-go', 'click', modes); modes();

  /* ---------- Attaque par le milieu ---------- */
  function mitm() {
    const k1 = (+$('#mi-k1').value) & 255, k2 = (+$('#mi-k2').value) & 255;
    const enc2 = m => toyEnc(toyEnc(m, k1), k2);
    const M1 = 0x4f4b, M2 = 0x474f; // "OK", "GO"
    const C1 = enc2(M1), C2 = enc2(M2);
    // Force brute
    let bf = 0, bfFound = [];
    const t0 = performance.now();
    for (let a = 0; a < 256; a++) for (let b = 0; b < 256; b++) { bf++; if (toyEnc(toyEnc(M1, a), b) === C1 && toyEnc(toyEnc(M2, a), b) === C2) bfFound.push([a, b]); }
    const t1 = performance.now();
    // Rencontre au milieu
    let ops = 0; const table = new Map();
    for (let a = 0; a < 256; a++) { ops++; const x = toyEnc(M1, a); if (!table.has(x)) table.set(x, []); table.get(x).push(a); }
    let cand = 0; const found = [];
    for (let b = 0; b < 256; b++) { ops++; const y = toyDec(C1, b); const list = table.get(y); if (list) for (const a of list) { cand++; if (toyEnc(toyEnc(M2, a), b) === C2) found.push([a, b]); } }
    const t2 = performance.now();
    $('#mi-out').innerHTML =
      `<span class="k">Couples connus  </span>("OK" → ${h4(C1)}), ("GO" → ${h4(C2)})\n\n` +
      `<span class="k">Force brute     </span>${bf.toLocaleString('fr-FR')} essais de (K1, K2) — ${(t1 - t0).toFixed(1)} ms\n` +
      `<span class="k">Par le milieu   </span>${ops} opérations (256 chiffrements + 256 déchiffrements), table de 256 valeurs — ${(t2 - t1).toFixed(1)} ms\n` +
      `<span class="k">Candidats avec le 1er couple </span>${cand}  → filtrés par le 2e couple\n` +
      `<span class="k">Clés trouvées   </span><span class="v">${found.map(([a, b]) => `(K1=${a}, K2=${b})`).join(' ')}</span> ${found.some(([a, b]) => a === k1 && b === k2) ? '<span class="ok">✔ contient la vraie clé</span>' : ''}\n\n` +
      `Gain : ${Math.round(bf / ops)} fois moins d'opérations. Pour le double DES : 2 × 2⁵⁶ au lieu de 2¹¹².`;
  }
  on('#mi-go', 'click', mitm); mitm();

  /* ---------- 3DES ---------- */
  function tdes() {
    const v = ['#t-m', '#t-k1', '#t-k2', '#t-k3'].map(s => $(s).value.trim());
    if (!v.every(x => /^[0-9a-f]{16}$/i.test(x))) { $('#t-out').innerHTML = 'Chaque champ : 16 caractères hexadécimaux.'; return; }
    const [m, k1, k2, k3] = v;
    const a = DES.encryptBlock(m, k1), b = DES.decryptBlock(a, k2), c = DES.encryptBlock(b, k3);
    const back = DES.decryptBlock(DES.encryptBlock(DES.decryptBlock(c, k3), k2), k1);
    $('#t-out').innerHTML = `<span class="k">1. E(K1, M)  </span>${a}\n<span class="k">2. D(K2, ·)  </span>${b}\n<span class="k">3. E(K3, ·)  </span><span class="v">${c}</span>  ← chiffré 3DES\n` +
      `<span class="k">Déchiffrement D(K1, E(K2, D(K3, C))) </span>${back} ${back === m.toUpperCase() ? '<span class="ok">✔</span>' : ''}\n` +
      (k1.toUpperCase() === k2.toUpperCase() && k2.toUpperCase() === k3.toUpperCase() ? `\n<span class="hl">K1 = K2 = K3 : on retrouve DES simple = ${DES.encryptBlock(m, k1)}</span>` : (k1.toUpperCase() === k3.toUpperCase() ? '\n<span class="k">K1 = K3 : variante à 2 clés (des-ede)</span>' : '\n<span class="k">3 clés distinctes (des-ede3)</span>'));
  }
  on('#t-go', 'click', tdes); tdes();

  /* ---------- AES pas à pas ---------- */
  const OPS = {
    'Entrée': 'Le bloc de 16 octets est rangé colonne par colonne dans la matrice 4 × 4 (l\'état).',
    'AddRoundKey': 'XOR de chaque octet de l\'état avec l\'octet correspondant de la clé de tour.',
    'SubBytes': 'Chaque octet est remplacé par sa valeur dans la S-box (substitution non linéaire).',
    'ShiftRows': 'Ligne 0 inchangée, ligne 1 décalée d\'une case à gauche, ligne 2 de deux, ligne 3 de trois.',
    'MixColumns': 'Chaque colonne est multipliée par la matrice [2 3 1 1 / 1 2 3 1 / 1 1 2 3 / 3 1 1 2] dans GF(2⁸).'
  };
  function matrix(state, prev, hl) {
    let s = '<div class="matrix" style="grid-template-columns:repeat(4,auto)">';
    for (let r = 0; r < 4; r++) for (let c = 0; c < 4; c++) { const i = 4 * c + r; s += `<div class="${hl ? 'hl' : (prev && prev[i] !== state[i] ? 'chg' : '')}">${state[i].toString(16).padStart(2, '0')}</div>`; }
    return s + '</div>';
  }
  function aesRun() {
    const mh = $('#aes-m').value.replace(/\s/g, ''), kh = $('#aes-k').value.replace(/\s/g, '');
    const okM = /^[0-9a-f]{32}$/i.test(mh), okK = /^([0-9a-f]{32}|[0-9a-f]{48}|[0-9a-f]{64})$/i.test(kh);
    $('#aes-m').classList.toggle('invalid', !okM); $('#aes-k').classList.toggle('invalid', !okK);
    if (!okM || !okK) { $('#aes-steps').innerHTML = '<div class="out">Bloc : 32 hex. Clé : 32, 48 ou 64 hex.</div>'; return; }
    const r = AES.encryptBlock(Array.from(fromHex(mh)), Array.from(fromHex(kh)));
    const steps = r.trace.map((t, i) => ({
      title: (t.round === 0 ? 'Préparation' : `Tour ${t.round} / ${r.Nr}`) + ' — ' + t.step,
      html: `<p>${OPS[t.step]}${t.step === 'ShiftRows' && t.round === r.Nr ? '' : ''}${t.round === r.Nr && t.step === 'ShiftRows' ? ' <em>Dernier tour : pas de MixColumns.</em>' : ''}</p>
        <div style="display:flex;gap:26px;flex-wrap:wrap;align-items:center">
          ${i > 0 ? `<div><div class="label">Avant</div>${matrix(r.trace[i - 1].state)}</div><div style="font-size:1.4rem;color:var(--muted)">→</div>` : ''}
          ${t.key ? `<div><div class="label">Clé de tour ${t.round}</div>${matrix(t.key, null)}</div>` : ''}
          <div><div class="label">Après</div>${matrix(t.state, i > 0 ? r.trace[i - 1].state : null)}</div>
        </div>${i === r.trace.length - 1 ? `<div class="out"><span class="k">Chiffré : </span><span class="v">${toHex(r.out)}</span>\n<span class="k">Déchiffrement de contrôle : </span>${toHex(AES.decryptBlock(r.out, Array.from(fromHex(kh))))}</div>` : ''}`
    }));
    CL.stepper($('#aes-steps'), steps);
  }
  on('#aes-go', 'click', aesRun); aesRun();

  /* ---------- Quiz ---------- */
  CL.quiz($('#quiz-box'), [
    { q: 'Quel critère de sécurité le chiffrement symétrique garantit-il avant tout ?', c: ['L\'intégrité', 'La confidentialité', 'La non-répudiation'], a: 1, why: 'Il empêche de lire le message. Il ne prouve ni que le message est intact, ni qui l\'a écrit (les deux parties ont la même clé).' },
    { q: 'Dans un schéma de Feistel, comment déchiffre-t-on ?', c: ['Avec l\'inverse de la fonction f', 'Avec le même circuit et les sous-clés dans l\'ordre inverse', 'Avec une clé différente'], a: 1, why: 'f n\'a pas besoin d\'être inversible : la structure L/R suffit.' },
    { q: 'Combien de bits utiles compte une clé DES ?', c: ['64', '56', '48'], a: 1, why: '64 bits dont 8 de parité. Les sous-clés de tour font 48 bits.' },
    { q: 'Quelle étape de DES est non linéaire ?', c: ['L\'expansion E', 'La permutation P', 'Les S-box'], a: 2, why: 'Les permutations et le XOR sont linéaires ; les S-box apportent la confusion.' },
    { q: 'Pourquoi le mode ECB est-il déconseillé ?', c: ['Il est trop lent', 'Deux blocs clairs identiques donnent deux blocs chiffrés identiques', 'Il nécessite un IV secret'], a: 1, why: 'Les motifs du clair restent visibles (voir la démonstration de l\'image).' },
    { q: 'Quel mode est parallélisable et sans propagation d\'erreur ?', c: ['CBC', 'CFB', 'CTR'], a: 2, why: 'Chaque bloc dépend seulement du compteur IV + i.' },
    { q: 'Le double DES offre une sécurité d\'environ…', c: ['2¹¹² opérations', '2⁵⁶ opérations (attaque par le milieu)', '2¹⁶⁸ opérations'], a: 1, why: 'L\'attaque par le milieu coûte environ 2 × 2⁵⁶ opérations et 2⁵⁶ en mémoire.' },
    { q: 'Combien de tours fait AES avec une clé de 256 bits ?', c: ['10', '12', '14'], a: 2, why: '10, 12 et 14 tours pour 128, 192 et 256 bits.' }
  ]);
})();
