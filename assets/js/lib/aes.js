/* AES (128/192/256) pédagogique : l'état 4x4 est conservé après chaque opération. */
(function (g) {
  'use strict';

  // Construction de la S-box à partir de l'inverse dans GF(2^8) + transformation affine
  const SBOX = new Array(256), INV = new Array(256);
  (function build() {
    let p = 1, q = 1;
    do {
      p = p ^ ((p << 1) & 0xff) ^ (p & 0x80 ? 0x1b : 0);
      q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xff; if (q & 0x80) q ^= 0x09;
      const x = q ^ rotl8(q, 1) ^ rotl8(q, 2) ^ rotl8(q, 3) ^ rotl8(q, 4);
      SBOX[p] = (x ^ 0x63) & 0xff;
    } while (p !== 1);
    SBOX[0] = 0x63;
    for (let i = 0; i < 256; i++) INV[SBOX[i]] = i;
  })();
  function rotl8(x, s) { return ((x << s) | (x >> (8 - s))) & 0xff; }

  const xtime = b => ((b << 1) ^ (b & 0x80 ? 0x1b : 0)) & 0xff;
  function gmul(a, b) { let r = 0; while (b) { if (b & 1) r ^= a; a = xtime(a); b >>= 1; } return r; }

  const RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d];

  function expandKey(key) {
    const Nk = key.length / 4, Nr = Nk + 6, w = [];
    for (let i = 0; i < Nk; i++) w.push(key.slice(4 * i, 4 * i + 4));
    for (let i = Nk; i < 4 * (Nr + 1); i++) {
      let t = w[i - 1].slice();
      if (i % Nk === 0) { t = t.slice(1).concat(t[0]).map(b => SBOX[b]); t[0] ^= RCON[i / Nk]; }
      else if (Nk > 6 && i % Nk === 4) t = t.map(b => SBOX[b]);
      w.push(w[i - Nk].map((b, j) => b ^ t[j]));
    }
    const roundKeys = [];
    for (let r = 0; r <= Nr; r++) roundKeys.push([].concat(w[4 * r], w[4 * r + 1], w[4 * r + 2], w[4 * r + 3]));
    return { Nr, roundKeys };
  }

  // L'état est un tableau de 16 octets rangés colonne par colonne (comme la norme FIPS-197)
  const subBytes = s => s.map(b => SBOX[b]);
  const invSubBytes = s => s.map(b => INV[b]);
  function shiftRows(s) { const o = new Array(16); for (let c = 0; c < 4; c++) for (let r = 0; r < 4; r++) o[4 * c + r] = s[4 * ((c + r) % 4) + r]; return o; }
  function invShiftRows(s) { const o = new Array(16); for (let c = 0; c < 4; c++) for (let r = 0; r < 4; r++) o[4 * ((c + r) % 4) + r] = s[4 * c + r]; return o; }
  function mixColumns(s) {
    const o = new Array(16);
    for (let c = 0; c < 4; c++) {
      const [a0, a1, a2, a3] = s.slice(4 * c, 4 * c + 4);
      o[4 * c] = gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3;
      o[4 * c + 1] = a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3;
      o[4 * c + 2] = a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3);
      o[4 * c + 3] = gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2);
    }
    return o;
  }
  function invMixColumns(s) {
    const o = new Array(16);
    for (let c = 0; c < 4; c++) {
      const [a0, a1, a2, a3] = s.slice(4 * c, 4 * c + 4);
      o[4 * c] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
      o[4 * c + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
      o[4 * c + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
      o[4 * c + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
    }
    return o;
  }
  const addRoundKey = (s, k) => s.map((b, i) => b ^ k[i]);

  /* Chiffre un bloc de 16 octets. Renvoie le résultat et la trace complète. */
  function encryptBlock(block, key) {
    const { Nr, roundKeys } = expandKey(key);
    const trace = [];
    let s = block.slice();
    trace.push({ round: 0, step: 'Entrée', state: s });
    s = addRoundKey(s, roundKeys[0]);
    trace.push({ round: 0, step: 'AddRoundKey', state: s, key: roundKeys[0] });
    for (let r = 1; r <= Nr; r++) {
      s = subBytes(s); trace.push({ round: r, step: 'SubBytes', state: s });
      s = shiftRows(s); trace.push({ round: r, step: 'ShiftRows', state: s });
      if (r !== Nr) { s = mixColumns(s); trace.push({ round: r, step: 'MixColumns', state: s }); }
      s = addRoundKey(s, roundKeys[r]); trace.push({ round: r, step: 'AddRoundKey', state: s, key: roundKeys[r] });
    }
    return { out: s, trace, Nr, roundKeys };
  }

  function decryptBlock(block, key) {
    const { Nr, roundKeys } = expandKey(key);
    let s = addRoundKey(block.slice(), roundKeys[Nr]);
    for (let r = Nr - 1; r >= 0; r--) {
      s = invShiftRows(s); s = invSubBytes(s); s = addRoundKey(s, roundKeys[r]);
      if (r > 0) s = invMixColumns(s);
    }
    return s;
  }

  g.AES = { SBOX, INV, RCON, gmul, xtime, expandKey, subBytes, shiftRows, mixColumns, addRoundKey, encryptBlock, decryptBlock };
})(typeof window !== 'undefined' ? window : globalThis);
