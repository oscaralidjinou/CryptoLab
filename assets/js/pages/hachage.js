/* Module 03 : fonctions de hachage */
(function () {
  'use strict';
  const { $, esc, on, utf8, toHex } = CL;
  const H = HASH;

  /* ---------- Calculateur ---------- */
  function calc() {
    const m = utf8($('#h-in').value);
    const rows = [['MD5', H.md5(m), 'bad'], ['SHA-1', H.sha1(m), 'bad'], ['SHA-256', H.sha256(m), 'good'], ['SHA3-256', H.sha3_256(m), 'good'], ['Keccak-256', H.keccak256(m), 'good'], ['SHA3-512', H.sha3_512(m), 'good']];
    $('#h-out').innerHTML = `<span class="k">${m.length} octet(s) en entrée</span>\n` + rows.map(([n, h]) => `<span class="k">${n.padEnd(11)}</span><span class="v">${h}</span> <span class="k">(${h.length * 4} bits)</span>`).join('\n');
  }
  on('#h-in', 'input', calc); calc();

  /* ---------- Avalanche ---------- */
  function hexToBits(h) { return Array.from(h, c => parseInt(c, 16).toString(2).padStart(4, '0')).join(''); }
  function aval() {
    const f = H[$('#a-alg').value];
    const a = $('#a-1').value, b = $('#a-2').value;
    const h1 = f(utf8(a)), h2 = f(utf8(b)), d = CL.bitDiff(h1, h2), tot = h1.length * 4;
    const b1 = hexToBits(h1), b2 = hexToBits(h2);
    let grid = '<div style="display:grid;grid-template-columns:repeat(64,1fr);gap:1px;margin-top:8px;max-width:640px">';
    for (let i = 0; i < tot; i++) grid += `<span title="bit ${i}" style="height:9px;background:${b1[i] !== b2[i] ? 'var(--bad)' : 'var(--line)'}"></span>`;
    grid += '</div>';
    const msgDiff = Array.from(b).filter((c, i) => c !== a[i]).length + Math.abs(a.length - b.length);
    $('#a-out').innerHTML = `<div class="out"><span class="k">H(M1) </span>${h1}\n<span class="k">H(M2) </span>${CL.diffHex(h1, h2)}\n\n<span class="k">Différence entre les messages : </span>${msgDiff} caractère(s)\n<span class="k">Bits différents dans l'empreinte : </span><span class="v">${d} / ${tot} (${(100 * d / tot).toFixed(1)} %)</span> (idéal : environ 50 %)</div>${grid}<p class="small muted">Chaque case est un bit de l'empreinte ; en rouge, les bits qui ont changé.</p>`;
  }
  ['#a-1', '#a-2'].forEach(s => on(s, 'input', aval)); on('#a-alg', 'change', aval); aval();

  /* ---------- Collision sur empreinte tronquée ---------- */
  let running = false;
  function coll() {
    if (running) return;
    const k = +$('#c-bits').value, hexChars = Math.ceil(k / 4), mask = k % 4 ? (0xf << (4 - k % 4)) & 0xf : 0xf;
    const trunc = h => h.slice(0, hexChars - 1) + (parseInt(h[hexChars - 1], 16) & mask).toString(16);
    const seen = new Map(); let i = 0; running = true;
    const t0 = performance.now(); const out = $('#c-out');
    (function chunk() {
      const end = i + 20000;
      for (; i < end; i++) {
        const msg = 'message-' + i, t = trunc(H.sha256(utf8(msg)));
        if (seen.has(t)) {
          const other = seen.get(t); running = false;
          out.innerHTML = `<span class="k">Collision trouvée après </span><span class="v">${(i + 1).toLocaleString('fr-FR')} essais</span> en ${((performance.now() - t0) / 1000).toFixed(2)} s\n` +
            `<span class="k">Prévision 2^(k/2) ≈ </span>${Math.round(2 ** (k / 2)).toLocaleString('fr-FR')}   <span class="k">(force brute d'une pré-image : 2^k ≈ ${(2 ** k).toLocaleString('fr-FR')})</span>\n\n` +
            `"${other}"  → ${H.sha256(utf8(other)).slice(0, 16)}…\n"${msg}"  → ${H.sha256(utf8(msg)).slice(0, 16)}…\n<span class="k">Les ${k} premiers bits sont identiques. Pour SHA-256 complet il faudrait ~2^128 essais.</span>`;
          return;
        }
        seen.set(t, msg);
      }
      out.textContent = `Recherche… ${i.toLocaleString('fr-FR')} empreintes calculées`;
      setTimeout(chunk, 0);
    })();
  }
  on('#c-go', 'click', coll);

  /* ---------- Merkle-Damgård jouet ---------- */
  function mdToy() {
    const s = $('#md-in').value || 'A';
    const bits = Array.from(s, c => (c.charCodeAt(0) & 0xff).toString(2).padStart(8, '0')).join('');
    const L = bits.length; let k = 0; while ((L + 1 + k + 8) % 16) k++;
    const lenBits = (L % 256).toString(2).padStart(8, '0');
    const padded = bits + '1' + '0'.repeat(k) + lenBits;
    const blocks = padded.match(/.{16}/g);
    let h = 0, o = `<span class="k">Message      </span>${bits.match(/.{8}/g).join(' ')}  (${L} bits)\n<span class="k">Remplissage  </span>+ "1" + ${k} zéros + longueur ${L} sur 8 bits (${lenBits})\n<span class="k">              </span>${L} + 1 + ${k} + 8 = ${padded.length} bits = ${blocks.length} blocs de 16 bits\n\n<span class="k">H0 = IV = 0</span>\n`;
    blocks.forEach((b, i) => {
      const v = parseInt(b.slice(8), 2), nh = (h + v) % 256;
      o += `<span class="k">B${i + 1} = </span>${b.slice(0, 8)} <span class="hl">${b.slice(8)}</span>  → valeur des 8 derniers bits = ${v}\n<span class="k">H${i + 1} = </span>(${h} + ${v}) mod 256 = <span class="v">${nh}</span>\n`;
      h = nh;
    });
    o += `\n<span class="k">Empreinte H("${esc(s)}") = </span><span class="v">${h}</span>`;
    $('#md-out').innerHTML = o;
  }
  on('#md-go', 'click', mdToy); on('#md-in', 'input', mdToy); mdToy();

  /* ---------- MD5 détaillé ---------- */
  const h8 = v => (v >>> 0).toString(16).padStart(8, '0');
  function md5Detail() {
    const m = utf8($('#m5-in').value), r = H.md5(m, true);
    const blk = r.padded.slice(0, 64);
    const words = []; for (let i = 0; i < 16; i++) words.push(blk[4 * i] | blk[4 * i + 1] << 8 | blk[4 * i + 2] << 16 | blk[4 * i + 3] << 24);
    const fnames = ['F', 'G', 'H', 'I'];
    let t = '<div class="table-wrap" style="max-height:320px;overflow-y:auto"><table class="mono small"><tr><th>Étape</th><th>Fonction</th><th>X[k]</th><th>s</th><th>T[i]</th><th>A</th><th>B</th><th>C</th><th>D</th></tr>';
    r.trace.forEach(s => { t += `<tr><td>${s.i + 1}</td><td>${fnames[s.i >> 4]}</td><td>X[${s.k}]</td><td>${s.s}</td><td>${h8(H.MD5_T[s.i])}</td><td>${h8(s.A)}</td><td>${h8(s.B)}</td><td>${h8(s.C)}</td><td>${h8(s.D)}</td></tr>`; });
    t += '</table></div>';
    $('#m5-out').innerHTML = `<div class="out"><span class="k">Message (${m.length} octets = ${m.length * 8} bits) → rempli à ${r.padded.length * 8} bits (${r.padded.length / 64} bloc(s) de 512 bits)</span>\n<span class="k">Bloc 1 :</span>\n${CL.groupHex(toHex(blk), 32).split(' ').join('\n')}\n<span class="k">Mots X[0..15] (petit-boutiste) :</span> ${words.map(w => h8(w)).join(' ')}</div>` +
      `<p class="small">Registres après chacune des 64 opérations du premier bloc :</p>${t}<div class="out"><span class="k">MD5 = A‖B‖C‖D (après ajout de l'état initial) = </span><span class="v">${r.hex}</span></div>`;
  }
  on('#m5-go', 'click', md5Detail); md5Detail();

  /* ---------- Éponge jouet ---------- */
  function sponge() {
    let m = $('#sp-in').value.replace(/[^01]/g, '');
    const nOut = Math.max(1, Math.min(16, +$('#sp-n').value || 2)), r = 2;
    let o = '';
    if (!m.length) m = '0';
    if (m.length % r) { o += `<span class="k">Longueur impaire : remplissage 10* → </span>`; m = m + '1'; while (m.length % r) m += '0'; o += m + '\n'; }
    let S = [0, 0, 0, 0];
    const f = st => st.map(b => 1 - b), show = st => '[' + st.join(' ') + ']';
    o += `<span class="k">État initial </span>${show(S)}\n\n<span class="k">ABSORPTION</span>\n`;
    for (let i = 0; i < m.length; i += r) {
      const blk = m.slice(i, i + r).split('').map(Number);
      const x = [S[0] ^ blk[0], S[1] ^ blk[1], S[2], S[3]];
      o += `Bloc ${i / r + 1} "${blk.join('')}" : s0s1 ⊕ bloc = ${S[0]}${S[1]} ⊕ ${blk.join('')} = ${x[0]}${x[1]}, s2s3 inchangés → ${show(x)}\n   f (inversion) → <span class="v">${show(f(x))}</span>\n`;
      S = f(x);
    }
    o += `\n<span class="k">PRESSAGE</span>\n`;
    let out = '';
    while (out.length < nOut) {
      out += S.slice(0, r).join('');
      o += `On lit s0s1 = ${S.slice(0, r).join('')} → sortie = ${out.slice(0, nOut)}\n`;
      if (out.length < nOut) { S = f(S); o += `   f → ${show(S)}\n`; }
    }
    o += `\n<span class="k">Empreinte (${nOut} bits) = </span><span class="v">${out.slice(0, nOut)}</span>`;
    $('#sp-out').innerHTML = o;
  }
  on('#sp-go', 'click', sponge); sponge();

  /* ---------- Keccak : état au tour 0 ---------- */
  function keccak() {
    const m = utf8($('#k-in').value), alg = $('#k-alg').value;
    const r = alg === 'sha3' ? H.sha3_256(m, true) : H.keccak256(m, true);
    const lane = v => v.toString(16).padStart(16, '0');
    const grid = (A, prev, title) => {
      let s = `<div><div class="label">${title}</div><div class="matrix" style="grid-template-columns:repeat(5,auto);font-size:11px">`;
      for (let y = 0; y < 5; y++) for (let x = 0; x < 5; x++) s += `<div class="${prev && prev[x][y] !== A[x][y] ? 'chg' : ''}" title="A[${x}, ${y}]">${lane(A[x][y])}</div>`;
      return s + '</div></div>';
    };
    const steps = r.trace.round0;
    const p = r.trace.padded;
    let html = `<div class="out"><span class="k">Message ${m.length} octet(s), rempli à ${p.length} octets (${r.trace.blocks} bloc(s) de 136 octets). Octet de séparation : ${alg === 'sha3' ? '0x06 (SHA-3)' : '0x01 (Keccak)'}, dernier octet ⊕ 0x80.</span>\n<span class="k">Début du bloc rempli : </span>${toHex(p.slice(0, 16))}… ${toHex(p.slice(-4))}</div>`;
    const descr = { 'θ': 'mélange des colonnes : presque toutes les lanes changent', 'ρ + π': 'rotations dans chaque lane puis déplacement des lanes', 'χ': 'non-linéarité ligne par ligne', 'ι': 'seule la lane A[0, 0] (en haut à gauche) change' };
    $('#k-out').innerHTML = html + '<div id="k-steps"></div>';
    CL.stepper($('#k-steps'), steps.map((s, i) => ({
      title: `Tour 0 : après ${s.name}`,
      html: () => `<p class="small">${descr[s.name]}. Les colonnes sont x = 0..4, les lignes y = 0..4.</p><div style="overflow-x:auto">${grid(s.A, i ? steps[i - 1].A : null, 'État (25 lanes de 64 bits)')}</div>` + (i === steps.length - 1 ? `<div class="out"><span class="k">Après les 24 tours, les 256 premiers bits du taux donnent : </span><span class="v">${r.hex}</span></div>` : '')
    })));
  }
  on('#k-go', 'click', keccak); keccak();

  CL.quiz($('#quiz-box'), [
    { q: 'Quelle propriété est la plus difficile à garantir ?', c: ['Résistance à la pré-image', 'Résistance à la seconde pré-image', 'Résistance aux collisions'], a: 2, why: 'Le paradoxe des anniversaires ramène son coût à 2^(n/2).' },
    { q: 'Quelle est la taille d\'une empreinte MD5 ?', c: ['128 bits', '160 bits', '256 bits'], a: 0, why: '16 octets, soit 32 caractères hexadécimaux.' },
    { q: 'Dans Merkle-Damgård, pourquoi ajoute-t-on la longueur du message au remplissage ?', c: ['Pour accélérer le calcul', 'Pour que des messages différents ne deviennent pas identiques après remplissage', 'Pour chiffrer le message'], a: 1, why: 'Sinon « ABC » et « ABC0 » donneraient le même bloc rempli.' },
    { q: 'Dans une éponge, quelle partie de l\'état n\'est jamais directement exposée ?', c: ['Le taux r', 'La capacité c', 'Le premier bloc'], a: 1, why: 'La capacité garantit la sécurité : c = 512 bits pour SHA3-256.' },
    { q: 'Quelle étape de Keccak-f est non linéaire ?', c: ['θ', 'π', 'χ'], a: 2, why: 'χ utilise un ET entre bits voisins ; les autres sont des XOR, rotations et déplacements.' },
    { q: 'Keccak-256 et SHA3-256 donnent-ils la même empreinte ?', c: ['Oui, ce sont deux noms du même algorithme', 'Non, le remplissage diffère (0x01 / 0x06)', 'Non, la taille de l\'état diffère'], a: 1, why: 'Même permutation, même taux, mais séparation de domaine différente.' }
  ]);
})();
