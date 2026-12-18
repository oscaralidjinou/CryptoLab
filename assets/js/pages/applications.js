/* Module 05 : signatures, certificats, ASN.1, TLS */
(function () {
  'use strict';
  const { $, $$, esc, on, utf8, toHex } = CL;
  const N = NUM;

  /* ---------- Signature RSA + SHA-256 ---------- */
  let K = null, sig = null;
  function keygen() {
    let p, q, phi, e = 65537n;
    do { p = N.randomPrime(512); q = N.randomPrime(512); phi = (p - 1n) * (q - 1n); } while (p === q || N.gcd(e, phi) !== 1n);
    K = { n: p * q, e, d: N.modInv(e, phi) };
  }
  const short = v => { const s = v.toString(16); return s.length > 48 ? s.slice(0, 24) + '…' + s.slice(-24) : s; };
  function doSign() {
    if (!K) keygen();
    const m = $('#sg-m').value, h = HASH.sha256(utf8(m));
    sig = N.modPow(BigInt('0x' + h), K.d, K.n);
    $('#sg-r').value = m;
    $('#sg-out').innerHTML = `<span class="k">Clé publique d'Alice  </span>e = ${K.e}, n = ${short(K.n)} (${K.n.toString(2).length} bits)\n<span class="k">1. h = SHA-256(M)     </span>${h}\n<span class="k">2. S = h^d mod n      </span><span class="v">${short(sig)}</span>\n<span class="k">3. Alice envoie M et S.</span>`;
    verify();
  }
  function verify() {
    if (!sig) return;
    const m = $('#sg-r').value, h = HASH.sha256(utf8(m));
    const back = N.modPow(sig, K.e, K.n).toString(16).padStart(64, '0');
    const ok = back === h;
    $('#sg-vout').innerHTML = `<span class="k">1. h' = SHA-256(M reçu) </span>${ok ? h : CL.diffHex(back, h)}\n<span class="k">2. S^e mod n            </span>${back}\n` +
      (ok ? '<span class="ok">Les deux valeurs sont identiques : le message est intact et vient bien du détenteur de la clé privée.</span>' : '<span class="ko">Les valeurs diffèrent : le message a été modifié (ou la signature ne vient pas d\'Alice).</span>');
  }
  on('#sg-go', 'click', doSign); on('#sg-r', 'input', verify);
  setTimeout(doSign, 50);

  /* ---------- Enveloppe signée et chiffrée ---------- */
  CL.stepper($('#env-steps'), [
    { title: '1. A calcule l\'empreinte du message', html: '<div class="out">H(M)</div><p class="small">L\'empreinte permettra de vérifier l\'intégrité.</p>' },
    { title: '2. A signe l\'empreinte avec sa clé privée', html: '<div class="out">[H(M)]<sub>KprA</sub></div><p class="small">Authentification et non-répudiation : seul A possède KprA.</p>' },
    { title: '3. A joint sa clé publique', html: '<div class="out">M + [H(M)]<sub>KprA</sub> + KpubA</div><p class="small">Les destinataires en auront besoin pour vérifier la signature. En pratique, A joint son <strong>certificat</strong>, qui prouve que KpubA lui appartient.</p>' },
    { title: '4. A chiffre le tout avec une clé symétrique aléatoire', html: '<div class="out">[ M + [H(M)]<sub>KprA</sub> + KpubA ]<sub>Ksym</sub></div><p class="small">Confidentialité. On utilise un algorithme symétrique (AES) car le message peut être long : c\'est rapide.</p>' },
    { title: '5. A chiffre Ksym pour chaque destinataire', html: '<div class="out">[Ksym]<sub>KpubB</sub>  et  [Ksym]<sub>KpubT</sub></div><p class="small">La petite clé symétrique est chiffrée avec la clé publique de B, puis avec celle de T. Le message lui-même n\'est chiffré qu\'une fois, quel que soit le nombre de destinataires.</p>' },
    { title: '6. Réception par B', html: '<ol class="small"><li>B déchiffre [Ksym]<sub>KpubB</sub> avec sa clé privée KprB et obtient Ksym.</li><li>Il déchiffre le paquet avec Ksym : il obtient M, la signature et KpubA.</li><li>Il vérifie la signature avec KpubA et compare à H(M).</li></ol><p class="small">T fait exactement la même chose avec sa propre clé privée. C\'est le schéma utilisé par S/MIME et PGP.</p>' }
  ]);

  /* ---------- Anatomie d'un certificat ---------- */
  const FIELDS = [
    ['Version', 'v3 (valeur 2)', 'V1', 'Version du format X.509 à laquelle le certificat correspond. Les extensions n\'existent qu\'en v3, la seule utilisée aujourd\'hui.'],
    ['Serial Number', '04:A1:7F:3C:9E:22:51:08', 'V1', 'Numéro de série unique attribué par l\'AC. C\'est lui qui figure dans les listes de révocation (CRL).'],
    ['Signature Algorithm', 'sha256WithRSAEncryption', 'V1', 'Identifiant (OID 1.2.840.113549.1.1.11) de l\'algorithme utilisé par l\'AC émettrice pour signer : ici SHA-256 puis RSA.'],
    ['Issuer', 'CN=Exemple CA Intermédiaire, O=Exemple Trust, C=FR', 'V1', 'Nom distinctif (DN) de l\'autorité de certification émettrice. Doit correspondre au Subject du certificat de l\'AC au-dessus dans la chaîne.'],
    ['Validity', 'Not Before 2026-01-10 · Not After 2026-04-10', 'V1', 'Dates de début et de fin de validité. En dehors, le certificat est refusé (alerte certificate_expired).'],
    ['Subject', 'CN=www.exemple.fr', 'V1', 'Nom du détenteur de la clé : le nom de domaine pour un serveur, une personne pour un certificat utilisateur.'],
    ['Subject Public Key Info', 'RSA 2048 bits · e = 65537 · n = C4:9B:…', 'V1', 'Identifiant de l\'algorithme et clé publique du détenteur : c\'est la donnée que le certificat sert à garantir.'],
    ['Issuer Unique ID', '(absent)', 'V2', 'Identifie de façon unique la clé utilisée par l\'AC pour signer, au cas où elle en a utilisé plusieurs. Remplacé en pratique par l\'extension Authority Key Identifier.'],
    ['Subject Unique ID', '(absent)', 'V2', 'Distingue plusieurs clés publiques d\'un même détenteur émises par la même AC. Remplacé par Subject Key Identifier.'],
    ['Key Usage (critique)', 'digitalSignature, keyEncipherment', 'V3', 'Usages autorisés de la clé publique. Extension critique : un logiciel qui ne la comprend pas doit refuser le certificat.'],
    ['Extended Key Usage', 'serverAuth (TLS Web Server Authentication)', 'V3', 'Usages applicatifs : authentification de serveur TLS, de client, signature de code, e-mail…'],
    ['Subject Alt Name', 'DNS:www.exemple.fr, DNS:exemple.fr', 'V3', 'Noms alternatifs. Les navigateurs vérifient le nom de domaine ici (et non plus dans le CN).'],
    ['Basic Constraints (critique)', 'CA:FALSE', 'V3', 'Indique si le certificat est celui d\'une AC (CA:TRUE) autorisée à signer d\'autres certificats.'],
    ['Signature de l\'AC', '5E:0A:91:…:7B (256 octets)', '-', 'Signature, par la clé privée de l\'émetteur, de toute la partie « tbsCertificate » ci-dessus. Vérifiée avec la clé publique de l\'AC.']
  ];
  $('#cert-view').innerHTML = FIELDS.map((f, i) => `<div data-f="${i}" style="cursor:pointer;border-bottom:1px dashed var(--line)"><span class="pill" style="margin-right:6px">${f[2]}</span><strong>${f[0]}</strong> : <span class="muted">${esc(f[1])}</span></div>`).join('');
  on('#cert-view', 'click', e => {
    const d = e.target.closest('[data-f]'); if (!d) return;
    $$('#cert-view [data-f]').forEach(x => x.style.background = '');
    d.style.background = 'color-mix(in srgb, var(--accent) 12%, transparent)';
    const f = FIELDS[+d.dataset.f];
    $('#cert-explain').innerHTML = `<strong>${f[0]}</strong>${f[3]}`;
  });

  /* ---------- KeyUsage ---------- */
  const KU = [['digitalSignature', 'clé d\'authentification (signature TLS, ECDHE signé)'], ['nonRepudiation', 'clé de signature engageante (contentCommitment)'], ['keyEncipherment', 'clé de confidentialité : chiffrer une clé (RSA)'], ['dataEncipherment', 'chiffrer directement des données'], ['keyAgreement', 'échange de clé (ECDH)'], ['keyCertSign', 'signer des certificats : réservé aux AC'], ['cRLSign', 'signer des listes de révocation (CRL)'], ['encipherOnly', 'avec keyAgreement : chiffrement seulement'], ['decipherOnly', 'avec keyAgreement : déchiffrement seulement']];
  $('#ku-boxes').innerHTML = KU.map((k, i) => `<label class="small"><input type="checkbox" data-b="${i}" ${i === 0 || i === 2 ? 'checked' : ''}> <strong>${k[0]} (${i})</strong> : ${k[1]}</label>`).join('');
  function ku() {
    const on_ = $$('#ku-boxes input').filter(x => x.checked).map(x => +x.dataset.b);
    const bits = Array(9).fill(0); on_.forEach(b => bits[b] = 1);
    let last = bits.lastIndexOf(1);
    const used = last + 1, bytes = Math.max(1, Math.ceil(used / 8)), unused = used ? bytes * 8 - used : 0;
    const val = []; for (let i = 0; i < bytes; i++) { let v = 0; for (let j = 0; j < 8; j++) v = (v << 1) | (bits[8 * i + j] || 0); val.push(v); }
    const der = [0x03, bytes + 1, unused, ...(used ? val : [])];
    let role = on_.includes(5) ? 'Profil d\'<strong>autorité de certification</strong> (keyCertSign) : ce certificat peut signer d\'autres certificats.' : (on_.includes(0) && on_.includes(2) ? 'Profil typique d\'un <strong>serveur TLS RSA</strong>.' : (on_.includes(1) ? 'Profil de <strong>signature engageante</strong> (personne).' : ''));
    $('#ku-out').innerHTML = `<span class="k">Bits 0..8       </span>${bits.join('')}\n<span class="k">Valeurs         </span>${on_.length ? on_.map(b => KU[b][0] + ' (' + b + ')').join(', ') : '(aucune)'}\n<span class="k">DER (BIT STRING) </span><span class="v">${der.map(x => x.toString(16).padStart(2, '0')).join(' ')}</span>  <span class="k">(03 = type, ${bytes + 1} = longueur, ${unused} = bits inutilisés en fin)</span>` + (role ? `\n\n${role}` : '');
  }
  on('#ku-boxes', 'change', ku); ku();

  /* ---------- Chaîne de confiance ---------- */
  function chain() {
    const c = {}; $$('#lab-chain input').forEach(x => c[x.dataset.c] = x.checked);
    const node = (title, sub, bad, why) => `<div class="card" style="border-color:${bad ? 'var(--bad)' : 'var(--good)'};text-align:center;min-width:180px"><strong>${title}</strong><div class="small muted">${sub}</div><div class="small" style="color:${bad ? 'var(--bad)' : 'var(--good)'}">${bad ? '' + why : 'valide'}</div></div>`;
    const arrow = '<div style="align-self:center;color:var(--muted);font-size:1.3rem">→</div>';
    const root = c.rootUnknown ? 'inconnue du magasin' : '';
    const inter = [c.interExpired && 'expiré', c.interNoCA && 'pas de keyCertSign'].filter(Boolean).join(', ');
    const leaf = [c.leafSig && 'signature invalide', c.leafRevoked && 'révoqué', c.leafName && 'mauvais nom'].filter(Boolean).join(', ');
    // Ordre de vérification et alerte TLS correspondante
    const errs = [];
    if (c.leafSig) errs.push(['bad_certificate', 'La signature de l\'AC intermédiaire ne correspond pas au contenu du certificat : il a été modifié.']);
    if (c.interNoCA) errs.push(['bad_certificate', 'L\'intermédiaire n\'a pas le droit de signer des certificats (keyCertSign / CA:TRUE manquants).']);
    if (c.interExpired) errs.push(['certificate_expired', 'Un maillon de la chaîne est périmé : toute la chaîne est refusée (cas Gmail 2015).']);
    if (c.leafRevoked) errs.push(['certificate_revoked', 'Le numéro de série figure dans la CRL ou la réponse OCSP indique « revoked ».']);
    if (c.rootUnknown) errs.push(['unknown_ca', 'La chaîne ne remonte à aucune racine de confiance (ex. AC autosignée de test).']);
    if (c.leafName) errs.push(['certificate_unknown', 'Le certificat est valide, mais pour un autre nom : le navigateur affiche une erreur de nom (ex. NET::ERR_CERT_COMMON_NAME_INVALID).']);
    $('#chain-out').innerHTML = `<div style="display:flex;gap:10px;flex-wrap:wrap;justify-content:center">${node('AC racine', 'autosignée, dans le navigateur', !!root, root)}${arrow}${node('AC intermédiaire', 'signée par la racine', !!inter, inter)}${arrow}${node('www.exemple.fr', 'signé par l\'intermédiaire', !!leaf, leaf)}</div>` +
      `<div class="out">${errs.length ? `<span class="ko">Connexion refusée.</span>\n${errs.map(([a, w]) => `<span class="hl">alerte ${a}</span> : ${w}`).join('\n')}` : '<span class="ok">Chaîne valide : signatures, dates, usages, révocation et nom vérifiés. Le cadenas s\'affiche.</span>'}</div>`;
  }
  on('#lab-chain', 'change', chain); chain();

  /* ---------- Encodeur DER ---------- */
  const hx = b => b.toString(16).padStart(2, '0');
  const bn = b => b.toString(2).padStart(8, '0');
  function derLen(n) { if (n < 128) return [n]; const o = []; while (n) { o.unshift(n & 255); n >>= 8; } return [0x80 | o.length, ...o]; }
  function derInt(v) {
    let x = BigInt(v), bytes = [];
    if (x === 0n) bytes = [0];
    else if (x > 0n) { while (x) { bytes.unshift(Number(x & 255n)); x >>= 8n; } if (bytes[0] & 0x80) bytes.unshift(0); }
    else { let n = 1; while (-(1n << BigInt(8 * n - 1)) > x) n++; let t = (1n << BigInt(8 * n)) + x; for (let i = 0; i < n; i++) { bytes.unshift(Number(t & 255n)); t >>= 8n; } }
    return bytes;
  }
  function derOid(s) {
    const p = s.split('.').map(x => { if (!/^\d+$/.test(x)) throw new Error('OID invalide'); return BigInt(x); });
    if (p.length < 2) throw new Error('Un OID a au moins deux composantes');
    const arcs = [p[0] * 40n + p[1], ...p.slice(2)], out = [];
    arcs.forEach(a => { const t = [Number(a & 127n)]; a >>= 7n; while (a) { t.unshift(Number(a & 127n) | 0x80); a >>= 7n; } out.push(...t); });
    return out;
  }
  const tlv = (tag, val) => [tag, ...derLen(val.length), ...val];
  function der() {
    const t = $('#der-t').value, v = $('#der-v').value.trim(), out = $('#der-out');
    let tag, val, note = '';
    try {
      if (t === 'int') { if (!/^-?\d+$/.test(v)) throw new Error('Entier attendu'); tag = 2; val = derInt(v); if (val[0] === 0 && val.length > 1) note = 'Un octet 00 est ajouté devant car le bit de poids fort à 1 signifierait un nombre négatif (complément à deux).'; }
      else if (t === 'bool') { tag = 1; val = [/^(true|vrai|1|oui)$/i.test(v) ? 0xff : 0x00]; note = 'En DER, VRAI est codé FF et FAUX 00.'; }
      else if (t === 'null') { tag = 5; val = []; note = 'NULL n\'a pas de valeur : longueur 0.'; }
      else if (t === 'oct') { tag = 4; val = Array.from(utf8(v)); }
      else if (t === 'utf8') { tag = 12; val = Array.from(utf8(v)); }
      else if (t === 'oid') { tag = 6; val = derOid(v); note = 'Les deux premiers nombres sont combinés (40 × a + b), puis chaque nombre est codé en base 128, bit de poids fort = « la suite continue ».'; }
      else if (t === 'seq') {
        const parts = v.split(',').map(x => x.trim());
        if (parts.length !== 2 || !parts.every(x => /^-?\d+$/.test(x))) throw new Error('Format attendu : version, numéro de série (ex. 2, 74565)');
        const a = tlv(2, derInt(parts[0])), b = tlv(2, derInt(parts[1]));
        tag = 0x30; val = [...a, ...b];
        note = `Une SEQUENCE contient d'autres TLV : ${a.map(hx).join(' ')} puis ${b.map(hx).join(' ')}. Son octet de type 0x30 = 00 1 10000 : classe universelle, construit, type 16.`;
      }
    } catch (e) { out.innerHTML = `<span class="ko">${esc(e.message)}</span>`; return; }
    const L = derLen(val.length), all = [tag, ...L, ...val];
    out.innerHTML = `<span class="k">DER (hex)   </span><span class="v">${all.map(hx).join(' ')}</span>\n<span class="k">DER (bin)   </span>${all.slice(0, 12).map(bn).join(' ')}${all.length > 12 ? ' …' : ''}\n\n` +
      `<span class="k">T = ${hx(tag)} = ${bn(tag)}  </span>classe ${bn(tag).slice(0, 2)} (universel), ${tag & 0x20 ? 'construit' : 'primitif'}, type n° ${tag & 31}\n` +
      `<span class="k">L = ${L.map(hx).join(' ')}       </span>${val.length} octet(s) de valeur${L.length > 1 ? ' (forme longue : 0x8' + (L.length - 1) + ' = « la longueur tient sur ' + (L.length - 1) + ' octet(s) »)' : ''}\n` +
      `<span class="k">V = </span>${val.length ? val.map(hx).join(' ') : '(vide)'}` + (note ? `\n\n${note}` : '');
  }
  const EX = { int: '49', bool: 'true', null: '', oct: 'xy', utf8: 'www.exemple.fr', oid: '2.5.29.15', seq: '2, 74565' };
  on('#der-t', 'change', () => { $('#der-v').value = EX[$('#der-t').value]; der(); });
  on('#der-go', 'click', der); on('#der-v', 'input', der); der();

  /* ---------- Handshakes TLS ---------- */
  CL.sequence($('#seq-tls12'), {
    actors: ['Client', 'Serveur'],
    intro: 'TLS 1.2 avec échange de clé RSA (le cas présenté en cours). Deux allers-retours avant d\'envoyer des données.',
    msgs: [
      { from: 0, to: 1, label: 'ClientHello', explain: 'Le client propose : version maximale, un nombre aléatoire <code>client_random</code>, un identifiant de session, la liste des <strong>suites de chiffrement</strong> qu\'il accepte (ex. TLS_RSA_WITH_AES_128_GCM_SHA256) et des méthodes de compression.' },
      { from: 1, to: 0, label: 'ServerHello', explain: 'Le serveur choisit : la version, la suite de chiffrement et la compression, et envoie son propre <code>server_random</code> et l\'identifiant de session.' },
      { from: 1, to: 0, label: 'Certificate', explain: 'Le serveur envoie son <strong>certificat</strong> (et la chaîne d\'intermédiaires). Le client vérifie la chaîne jusqu\'à une racine de confiance, les dates et le nom de domaine.' },
      { from: 1, to: 0, label: '(ServerKeyExchange)', dashed: true, explain: 'Optionnel : envoyé quand le certificat ne suffit pas à l\'échange de clé, par exemple pour transmettre les paramètres (EC)DHE signés.' },
      { from: 1, to: 0, label: '(CertificateRequest)', dashed: true, explain: 'Optionnel : le serveur demande un certificat au client (authentification mutuelle).' },
      { from: 1, to: 0, label: 'ServerHelloDone', explain: 'Fin des messages du serveur pour cette phase.' },
      { from: 0, to: 1, label: '(Certificate)', dashed: true, explain: 'Optionnel : certificat du client si le serveur l\'a demandé.' },
      { from: 0, to: 1, label: 'ClientKeyExchange', explain: 'Le client tire un <strong>PreMasterSecret</strong> aléatoire et l\'envoie <strong>chiffré avec la clé publique du serveur</strong> (RSA). Les deux parties en dérivent le <em>master secret</em> avec client_random et server_random, puis les clés de session.' },
      { from: 0, to: 1, label: '(CertificateVerify)', dashed: true, explain: 'Optionnel : le client signe l\'historique du handshake pour prouver qu\'il possède la clé privée de son certificat.' },
      { from: 0, to: 1, label: 'ChangeCipherSpec', explain: 'Le client annonce que la suite négociée s\'applique désormais à ses messages.' },
      { from: 0, to: 1, label: 'Finished', explain: 'Premier message chiffré : un MAC de tout le handshake. Si un attaquant a modifié un message (par exemple retiré les suites fortes), la vérification échoue.' },
      { from: 1, to: 0, label: 'ChangeCipherSpec', explain: 'Le serveur passe à son tour aux paramètres négociés.' },
      { from: 1, to: 0, label: 'Finished', explain: 'Le serveur prouve à son tour qu\'il a les mêmes clés et le même historique.' },
      { from: 0, to: 1, label: 'Application Data (chiffré)', explain: 'Les données (requêtes HTTP…) circulent chiffrées et authentifiées par la couche Record.' }
    ]
  });
  CL.sequence($('#seq-tls13'), {
    actors: ['Client', 'Serveur'],
    intro: 'TLS 1.3 : un seul aller-retour, échange ECDHE obligatoire.',
    msgs: [
      { from: 0, to: 1, label: 'ClientHello + key_share (kA·P)', explain: 'Le client envoie directement sa part ECDHE éphémère (kA·P sur X25519 ou P-256) avec ses suites supportées. Plus besoin de ClientKeyExchange.' },
      { from: 1, to: 0, label: 'ServerHello + key_share (kB·P)', explain: 'Le serveur répond avec sa part ECDHE. Les deux calculent kA·kB·P et en dérivent les clés (HKDF). Tout ce qui suit est chiffré.' },
      { from: 1, to: 0, label: '{EncryptedExtensions}', explain: 'Extensions négociées, déjà chiffrées.' },
      { from: 1, to: 0, label: '{Certificate}', explain: 'Le certificat du serveur, chiffré : un observateur ne voit plus quel certificat est présenté.' },
      { from: 1, to: 0, label: '{CertificateVerify}', explain: 'Le serveur <strong>signe</strong> le handshake (ECDSA, RSA-PSS ou Ed25519) avec la clé de son certificat : c\'est ce qui authentifie l\'échange ECDHE et empêche l\'homme du milieu.' },
      { from: 1, to: 0, label: '{Finished}', explain: 'MAC du handshake côté serveur.' },
      { from: 0, to: 1, label: '{Finished}', explain: 'MAC du handshake côté client. Le client peut envoyer ses données dès ce message.' },
      { from: 0, to: 1, label: 'Application Data (chiffré)', explain: 'Données chiffrées (AES-GCM ou ChaCha20-Poly1305). Les clés éphémères sont effacées en fin de session : confidentialité persistante.' }
    ]
  });

  CL.quiz($('#quiz-box'), [
    { q: 'Avec quelle clé Alice signe-t-elle un document ?', c: ['La clé publique de Bob', 'Sa clé privée', 'Sa clé publique'], a: 1, why: 'Tout le monde peut vérifier avec sa clé publique ; seule elle peut signer.' },
    { q: 'Que signe-t-on en pratique ?', c: ['Le message entier', 'L\'empreinte H(M)', 'La clé publique'], a: 1, why: 'Plus rapide, et la taille ne dépend pas du message.' },
    { q: 'Qui signe un certificat de serveur ?', c: ['Le serveur lui-même', 'Le navigateur', 'Une autorité de certification'], a: 2, why: 'Un certificat autosigné n\'est accepté que pour une racine présente dans le magasin de confiance.' },
    { q: 'Quel bit de KeyUsage caractérise une AC ?', c: ['digitalSignature (0)', 'keyEncipherment (2)', 'keyCertSign (5)'], a: 2, why: 'Il autorise la signature de certificats.' },
    { q: 'Comment est codé l\'entier 49 en DER ?', c: ['02 01 31', '04 01 49', '02 31'], a: 0, why: 'Type INTEGER (02), longueur 1, valeur 0x31 = 49.' },
    { q: 'Quel message disparaît en TLS 1.3 ?', c: ['ClientHello', 'ClientKeyExchange', 'Finished'], a: 1, why: 'La part ECDHE voyage directement dans le ClientHello (key_share).' },
    { q: 'Quel sous-protocole TLS chiffre réellement les données applicatives ?', c: ['Handshake', 'Record', 'Alert'], a: 1, why: 'Handshake négocie, Record protège.' }
  ]);
})();
