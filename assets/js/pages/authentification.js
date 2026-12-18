/* Module 06 : protocoles d'authentification */
(function () {
  'use strict';
  const { $, $$, esc, on, utf8, toHex } = CL;
  const H = HASH;

  /* ---------- HMAC-SHA256 ---------- */
  function hmac(keyBytes, msgBytes) {
    let k = keyBytes.length > 64 ? CL.fromHex(H.sha256(keyBytes)) : keyBytes;
    const kp = new Uint8Array(64); kp.set(k);
    const ip = kp.map(b => b ^ 0x36), op = kp.map(b => b ^ 0x5c);
    const inner = CL.fromHex(H.sha256(new Uint8Array([...ip, ...msgBytes])));
    return H.sha256(new Uint8Array([...op, ...inner]));
  }
  const keyFrom = pw => CL.fromHex(H.sha256(utf8(pw)));

  /* ---------- Diagrammes de séquence ---------- */
  CL.sequence($('#seq-cr'), {
    actors: ['Alice', 'Bob'],
    msgs: [
      { from: 0, to: 1, label: 'Je suis Alice', explain: 'Alice annonce son identité, en clair.' },
      { from: 1, to: 0, label: 'R', explain: 'Bob tire un défi aléatoire R, jamais réutilisé.' },
      { from: 0, to: 1, label: 'f(K, R)', explain: 'Alice chiffre (ou hache avec la clé) le défi. Bob refait le calcul avec la clé K qu\'il a en base : si le résultat est identique, c\'est bien Alice.' }
    ]
  });
  CL.sequence($('#seq-mut5'), {
    actors: ['Alice', 'Bob'],
    msgs: [
      { from: 0, to: 1, label: 'Je suis Alice', explain: 'Alice prend l\'initiative.' },
      { from: 1, to: 0, label: 'R1', explain: 'Bob défie Alice.' },
      { from: 0, to: 1, label: 'f(K, R1)', explain: 'Alice prouve qu\'elle connaît K. Bob l\'a authentifiée.' },
      { from: 0, to: 1, label: 'R2', explain: 'Alice défie à son tour Bob.' },
      { from: 1, to: 0, label: 'f(K, R2)', explain: 'Bob prouve qu\'il connaît K. Authentification mutuelle terminée, en 5 messages.' }
    ]
  });
  CL.sequence($('#seq-refl'), {
    actors: ['Trudy (se dit Alice)', 'Bob'], intruders: [0],
    intro: 'Version « optimisée » en 3 messages : 1) Je suis Alice, R2 ; 2) R1, f(K, R2) ; 3) f(K, R1). Trudy ne connaît pas K.',
    msgs: [
      { from: 0, to: 1, label: '[S1] Je suis Alice, R2', attack: true, explain: 'Session 1 : Trudy se fait passer pour Alice et envoie un défi R2 quelconque.' },
      { from: 1, to: 0, label: '[S1] R1, f(K, R2)', explain: 'Bob répond à R2 et défie « Alice » avec R1. Trudy ne sait pas calculer f(K, R1)…' },
      { from: 0, to: 1, label: '[S2] Je suis Alice, R1', attack: true, explain: 'Session 2 : Trudy ouvre une seconde connexion et envoie à Bob <strong>son propre défi R1</strong>.' },
      { from: 1, to: 0, label: '[S2] R3, f(K, R1)', explain: 'Bob calcule obligeamment f(K, R1) : la réponse que Trudy ne pouvait pas fabriquer.' },
      { from: 0, to: 0, label: 'ferme S2', attack: true, explain: 'Trudy abandonne la session 2, devenue inutile.' },
      { from: 0, to: 1, label: '[S1] f(K, R1)', attack: true, explain: 'Trudy renvoie f(K, R1) dans la session 1 : Bob l\'accepte comme Alice. <strong>Authentification réussie sans connaître K.</strong>' }
    ]
  });
  CL.sequence($('#seq-ns'), {
    actors: ['A', 'C (intrus)', 'B'], intruders: [1],
    intro: 'A ouvre une session légitime avec C. C est un utilisateur malveillant qui va réutiliser cette session pour se faire passer pour A auprès de B.',
    msgs: [
      { from: 0, to: 1, label: '{NA, A}C', explain: 'A veut parler à C et lui envoie un nonce NA, chiffré avec la clé publique de C.' },
      { from: 1, to: 2, label: '{NA, A}B', attack: true, explain: 'C déchiffre, puis rechiffre le même contenu pour B. B croit qu\'A veut lui parler.' },
      { from: 2, to: 1, label: '{NA, NB}A', explain: 'B répond à « A » avec NA et son propre nonce NB, chiffrés pour A. C ne peut pas lire ce message…' },
      { from: 1, to: 0, label: '{NA, NB}A', attack: true, explain: '… mais il le transmet tel quel à A, qui y voit la réponse attendue de C (son nonce NA est là).' },
      { from: 0, to: 1, label: '{NB}C', explain: 'A renvoie NB chiffré pour C, son interlocuteur. C apprend donc NB !' },
      { from: 1, to: 2, label: '{NB}B', attack: true, explain: 'C renvoie NB à B. <strong>B est convaincu de parler à A</strong> et partage avec C le « secret » NA, NB. Si B est une banque, C peut agir au nom de A.' }
    ]
  });
  CL.sequence($('#seq-nss'), {
    actors: ['Alice', 'KDC', 'Bob'],
    msgs: [
      { from: 0, to: 1, label: 'N1, Alice, Bob', explain: 'Alice demande une clé pour parler à Bob. Le nonce N1 empêche le rejeu d\'une ancienne réponse du KDC.' },
      { from: 1, to: 0, label: 'KA{N1, Bob, KAB, ticket}', explain: 'Le KDC renvoie, chiffrés avec la clé d\'Alice : N1 (fraîcheur), le nom de Bob, la clé de session KAB et le ticket = KB{KAB, Alice}, illisible pour Alice.' },
      { from: 0, to: 2, label: 'ticket, KAB{N2}', explain: 'Alice transmet le ticket et un défi N2. Bob déchiffre le ticket : il a été fabriqué par le KDC (seul à connaître KB) pour Alice.' },
      { from: 2, to: 0, label: 'KAB{N2 − 1, N3}', explain: 'Bob prouve qu\'il connaît KAB (opération triviale sur N2 contre la réflexion) et défie Alice avec N3.' },
      { from: 0, to: 2, label: 'KAB{N3 − 1}', explain: 'Alice prouve qu\'elle connaît KAB. Problème : rien n\'assure à Bob que le ticket du message 3 est récent.' }
    ]
  });
  CL.sequence($('#seq-krb'), {
    actors: ['Utilisateur', 'AS', 'TGS', 'Service'],
    intro: 'L\'AS et le TGS forment le KDC. Déroulez les 7 étapes.',
    msgs: [
      { from: 0, to: 1, label: 'id, Kuser{timestamp}', explain: 'L\'utilisateur saisit login et mot de passe. Le client Kerberos dérive (par hachage) la clé K<sub>user</sub> du mot de passe et envoie son identité en clair avec un horodatage chiffré par K<sub>user</sub>.' },
      { from: 1, to: 0, label: 'Kuser{TGT, Ksess_TGS}', explain: 'L\'AS connaît le mot de passe, donc K<sub>user</sub> : il déchiffre, vérifie l\'horodatage (anti-rejeu), puis renvoie la clé de session pour le TGS et le <strong>TGT</strong> = K<sub>tgs</sub>{expiration, id, K<sub>session TGS</sub>}.' },
      { from: 0, to: 2, label: 'TGT, Ksess_TGS{ts}, service', explain: 'L\'utilisateur déchiffre la réponse avec K<sub>user</sub>, garde le TGT (pour plusieurs heures) et demande un accès au TGS : TGT + horodatage chiffré avec la clé de session + nom du service voulu.' },
      { from: 2, to: 0, label: 'Ksess_TGS{ts, Ksession, service, Ticket}', explain: 'Le TGS ouvre le TGT avec K<sub>tgs</sub>, y trouve l\'identité et la clé de session, vérifie l\'horodatage et les droits. Il renvoie une clé K<sub>session</sub> pour le service et le <strong>ticket de service</strong> = K<sub>service</sub>{K<sub>session</sub>, id, expiration}.' },
      { from: 0, to: 3, label: 'TicketService', explain: 'L\'utilisateur transmet le ticket au service pour ouvrir la connexion.' },
      { from: 3, to: 0, label: 'Ksession{timestamp}', explain: 'Le service déchiffre le ticket avec sa propre clé, récupère K<sub>session</sub> et renvoie un horodatage chiffré.' },
      { from: 0, to: 3, label: 'Ksession{timestamp}', explain: 'L\'utilisateur déchiffre, vérifie que le délai est court, et renvoie l\'horodatage chiffré. Le service vérifie la valeur : l\'accès est accordé avec le bon niveau de privilège. L\'utilisateur n\'a tapé son mot de passe qu\'une fois.' }
    ]
  });

  /* ---------- Dictionnaire ---------- */
  const DICT = ['123456', 'password', 'azerty', '123456789', 'motdepasse', 'bonjour', 'soleil', 'admin', 'qwerty', 'loulou', 'marseille', 'chocolat', 'doudou', 'football', 'iloveyou', 'nicolas', 'princesse', 'jetaime', 'azertyuiop', 'coucou', 'camille', 'soleil123', 'soleil2023', 'soleil2024', 'soleil2025', 'paris2024', 'alice', 'alice123', 'bob', 'secret', 'Password1', 'abc123', '000000', '111111', 'master', 'dragon', 'welcome', 'letmein', 'sunshine', 'monkey'];
  function dict() {
    const pw = $('#dc-pw').value;
    const R = new Uint8Array(16); crypto.getRandomValues(R);
    const resp = hmac(keyFrom(pw), R);
    const t0 = performance.now(); let found = null, n = 0;
    for (const w of DICT) { n++; if (hmac(keyFrom(w), R) === resp) { found = w; break; } }
    const dt = performance.now() - t0;
    $('#dc-out').innerHTML = `<span class="k">Capturé sur le réseau</span>\n  R        = ${toHex(R)}\n  f(K, R)  = ${resp}\n\n<span class="k">Attaque hors ligne : pour chaque mot w du dictionnaire, comparer HMAC(SHA-256(w), R) à la réponse capturée.</span>\n` +
      (found ? `<span class="ko">Mot de passe trouvé : « ${esc(found)} »</span> après ${n} essais (${dt.toFixed(1)} ms). L'attaquant peut maintenant se connecter.` : `<span class="ok">Aucun des ${DICT.length} mots testés ne correspond (${dt.toFixed(1)} ms).</span> Un vrai dictionnaire contient des milliards d'entrées : seul un mot de passe long et aléatoire résiste. Les protocoles modernes (SRP, OPAQUE, Kerberos avec pré-authentification renforcée) limitent ce risque.`);
  }
  on('#dc-go', 'click', dict); dict();

  /* ---------- Fenêtre d'estampille ---------- */
  const fmt = s => (s < 0 ? '−' : '+') + Math.floor(Math.abs(s) / 60) + ' min ' + String(Math.abs(s) % 60).padStart(2, '0') + ' s';
  function ts() {
    const skew = +$('#ts-skew').value, delay = +$('#ts-delay').value, cache = $('#ts-cache').checked, W = 300;
    $('#ts-skew-v').textContent = fmt(skew); $('#ts-delay-v').textContent = Math.floor(delay / 60) + ' min ' + String(delay % 60).padStart(2, '0') + ' s';
    const legitDiff = -skew, replayDiff = delay - skew;
    const legitOk = Math.abs(legitDiff) <= W;
    let replay;
    if (!legitOk) replay = '<span class="ok">refusé</span> (l\'original était déjà hors fenêtre)';
    else if (Math.abs(replayDiff) > W) replay = `<span class="ok">refusé</span> : estampille trop ancienne (écart ${fmt(replayDiff)})`;
    else if (cache) replay = '<span class="ok">refusé</span> : estampille déjà présente dans le cache de Bob';
    else replay = `<span class="ko">ACCEPTÉ</span> : l'attaquant est authentifié comme Alice (écart ${fmt(replayDiff)} &lt; 5 min et aucun cache)`;
    $('#ts-out').innerHTML = `<span class="k">Message légitime d'Alice   </span>écart avec l'horloge de Bob ${fmt(legitDiff)} → ${legitOk ? '<span class="ok">accepté</span>' : '<span class="ko">refusé : horloges désynchronisées (d\'où NTP)</span>'}\n<span class="k">Rejeu du même message      </span>${replay}`;
  }
  ['#ts-skew', '#ts-delay', '#ts-cache'].forEach(s => on(s, 'input', ts)); ts();

  /* ---------- Mini-blockchain ---------- */
  const blocks = [
    { data: 'Alice paie 5 BTC à Bob', nonce: 0 },
    { data: 'Bob paie 2 BTC à Charlie', nonce: 0 },
    { data: 'Charlie paie 1 BTC à Alice', nonce: 0 }
  ];
  const GEN = '0'.repeat(64);
  const bhash = (i, prev) => H.sha256(utf8(`${i}|${prev}|${blocks[i].data}|${blocks[i].nonce}`));
  function render() {
    const z = '0'.repeat(+$('#bc-diff').value);
    let prev = GEN, chainOk = true;
    const html = blocks.map((b, i) => {
      const h = bhash(i, prev), ok = h.startsWith(z) && chainOk;
      if (!h.startsWith(z)) chainOk = false;
      const card = `<div class="card" style="border-color:${ok ? 'var(--good)' : 'var(--bad)'}">
        <h4 style="margin:0 0 6px">Bloc ${i + 1} ${ok ? '<span class="pill good">valide</span>' : '<span class="pill bad">invalide</span>'}</h4>
        <label>Données</label><textarea data-i="${i}" style="min-height:52px">${esc(b.data)}</textarea>
        <div class="small mono" style="margin-top:6px;word-break:break-all"><span class="muted">Précédent :</span> ${prev.slice(0, 20)}…<br><span class="muted">Nonce :</span> ${b.nonce}<br><span class="muted">Empreinte :</span> <span style="color:${ok ? 'var(--good)' : 'var(--bad)'}">${h.slice(0, 24)}…</span></div>
        <button class="ghost" data-mine="${i}" style="margin-top:8px">Miner</button></div>`;
      prev = h; return card;
    }).join('');
    $('#bc-blocks').innerHTML = html;
  }
  function mine(i, done) {
    const z = '0'.repeat(+$('#bc-diff').value);
    let prev = GEN; for (let j = 0; j < i; j++) prev = bhash(j, prev);
    const btn = $(`[data-mine="${i}"]`); if (btn) { btn.disabled = true; btn.textContent = 'Minage…'; }
    blocks[i].nonce = 0; const t0 = performance.now();
    (function step() {
      for (let k = 0; k < 4000; k++) { if (bhash(i, prev).startsWith(z)) { render(); const b2 = $(`[data-mine="${i}"]`); if (b2) b2.insertAdjacentHTML('afterend', `<span class="small muted"> ${blocks[i].nonce.toLocaleString('fr-FR')} essais, ${((performance.now() - t0) / 1000).toFixed(2)} s</span>`); if (done) done(); return; } blocks[i].nonce++; }
      if (btn) btn.textContent = `Minage… ${blocks[i].nonce.toLocaleString('fr-FR')}`;
      setTimeout(step, 0);
    })();
  }
  on('#bc-blocks', 'input', e => { const i = e.target.dataset.i; if (i === undefined) return; blocks[+i].data = e.target.value; const pos = e.target.selectionStart; render(); const t = $(`textarea[data-i="${i}"]`); t.focus(); t.setSelectionRange(pos, pos); });
  on('#bc-blocks', 'click', e => { const i = e.target.dataset.mine; if (i !== undefined) mine(+i); });
  on('#bc-diff', 'change', render);
  on('#bc-all', 'click', () => { let i = 0; (function next() { if (i < blocks.length) mine(i++, next); })(); });
  render();

  CL.quiz($('#quiz-box'), [
    { q: 'Pourquoi le défi R doit-il changer à chaque authentification ?', c: ['Pour économiser de la bande passante', 'Pour qu\'une réponse enregistrée ne puisse pas être rejouée', 'Pour accélérer le chiffrement'], a: 1, why: 'Avec un R fixe, f(K, R) serait un simple mot de passe réutilisable.' },
    { q: 'De quoi dépend une authentification par estampille ?', c: ['D\'horloges synchronisées', 'D\'une PKI', 'D\'un défi envoyé par le serveur'], a: 0, why: 'D\'où l\'importance de NTP.' },
    { q: 'Dans l\'attaque par réflexion, Trudy obtient f(K, R1)…', c: ['En cassant K par force brute', 'En ouvrant une seconde session où Bob calcule la réponse à sa place', 'En interceptant un message d\'Alice'], a: 1, why: 'Bob sert d\'oracle parce qu\'il répond avant que l\'autre partie se soit authentifiée.' },
    { q: 'Quelle correction Lowe propose-t-il pour Needham-Schroeder à clé publique ?', c: ['Ajouter l\'identité de B dans son message', 'Utiliser une clé symétrique', 'Supprimer le nonce NB'], a: 0, why: '{NA, NB, B}A : A détecte que la réponse ne vient pas de C.' },
    { q: 'Que contient le TGT de Kerberos ?', c: ['Le mot de passe de l\'utilisateur', 'L\'expiration, l\'identité et la clé de session TGS, chiffrées avec la clé du TGS', 'La clé du service'], a: 1, why: 'L\'utilisateur ne peut ni le lire ni le modifier.' },
    { q: 'Pourquoi modifier un ancien bloc d\'une blockchain est-il coûteux ?', c: ['Les blocs sont chiffrés', 'Il faut refaire la preuve de travail de ce bloc et de tous les suivants', 'Les signatures ECDSA l\'interdisent'], a: 1, why: 'Chaque bloc contient l\'empreinte du précédent.' }
  ]);
})();
