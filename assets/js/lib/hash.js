/* Fonctions de hachage écrites à la main (sans dépendance) : MD5, SHA-1, SHA-256, Keccak-256, SHA3-256.
   Entrée : Uint8Array (ou tableau d'octets). Sortie : chaîne hexadécimale. */
(function (g) {
  'use strict';

  const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
  const utf8 = s => new TextEncoder().encode(s);

  /* ---------- MD5 (Merkle-Damgård, petit-boutiste) ---------- */
  const MD5_S = [7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
                 4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21];
  const MD5_T = Array.from({ length: 64 }, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 2 ** 32) >>> 0);

  function md5Pad(msg) {
    const len = msg.length, bitLen = len * 8;
    const total = ((len + 8) >> 6) + 1 << 6;
    const out = new Uint8Array(total);
    out.set(msg); out[len] = 0x80;
    for (let i = 0; i < 8; i++) out[total - 8 + i] = Math.floor(bitLen / 2 ** (8 * i)) & 0xff;
    return out;
  }

  function md5(msg, withTrace) {
    const m = md5Pad(msg);
    let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
    const trace = [];
    for (let off = 0; off < m.length; off += 64) {
      const X = [];
      for (let i = 0; i < 16; i++) X.push(m[off + 4*i] | m[off + 4*i + 1] << 8 | m[off + 4*i + 2] << 16 | m[off + 4*i + 3] << 24);
      let A = a0, B = b0, C = c0, D = d0;
      for (let i = 0; i < 64; i++) {
        let F, k;
        if (i < 16) { F = (B & C) | (~B & D); k = i; }
        else if (i < 32) { F = (D & B) | (~D & C); k = (5 * i + 1) % 16; }
        else if (i < 48) { F = B ^ C ^ D; k = (3 * i + 5) % 16; }
        else { F = C ^ (B | ~D); k = (7 * i) % 16; }
        const tmp = D; D = C; C = B;
        const sum = (A + F + MD5_T[i] + X[k]) | 0;
        B = (B + ((sum << MD5_S[i]) | (sum >>> (32 - MD5_S[i])))) | 0;
        A = tmp;
        if (withTrace && off === 0) trace.push({ i, k, s: MD5_S[i], A: A >>> 0, B: B >>> 0, C: C >>> 0, D: D >>> 0 });
      }
      a0 = (a0 + A) | 0; b0 = (b0 + B) | 0; c0 = (c0 + C) | 0; d0 = (d0 + D) | 0;
    }
    const out = new Uint8Array(16);
    [a0, b0, c0, d0].forEach((v, j) => { for (let i = 0; i < 4; i++) out[4*j + i] = (v >>> (8 * i)) & 0xff; });
    return withTrace ? { hex: hex(out), padded: m, trace } : hex(out);
  }

  /* ---------- SHA-1 et SHA-256 (Merkle-Damgård, gros-boutiste) ---------- */
  function bePad(msg) {
    const len = msg.length, bitLen = len * 8;
    const total = ((len + 8) >> 6) + 1 << 6;
    const out = new Uint8Array(total);
    out.set(msg); out[len] = 0x80;
    for (let i = 0; i < 8; i++) out[total - 1 - i] = Math.floor(bitLen / 2 ** (8 * i)) & 0xff;
    return out;
  }
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));

  function sha1(msg) {
    const m = bePad(msg);
    let h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    const w = new Array(80);
    for (let off = 0; off < m.length; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = m[off+4*i] << 24 | m[off+4*i+1] << 16 | m[off+4*i+2] << 8 | m[off+4*i+3];
      for (let i = 16; i < 80; i++) { const x = w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16]; w[i] = (x << 1) | (x >>> 31); }
      let [a, b, c, d, e] = h;
      for (let i = 0; i < 80; i++) {
        let f, k;
        if (i < 20) { f = (b & c) | (~b & d); k = 0x5a827999; }
        else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
        else { f = b ^ c ^ d; k = 0xca62c1d6; }
        const t = (((a << 5) | (a >>> 27)) + f + e + k + w[i]) | 0;
        e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = t;
      }
      h = [h[0]+a|0, h[1]+b|0, h[2]+c|0, h[3]+d|0, h[4]+e|0];
    }
    return h.map(v => (v >>> 0).toString(16).padStart(8, '0')).join('');
  }

  const K256 = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
    0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,
    0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,
    0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,
    0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];

  function sha256(msg) {
    const m = bePad(msg);
    let h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    const w = new Array(64);
    for (let off = 0; off < m.length; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = m[off+4*i] << 24 | m[off+4*i+1] << 16 | m[off+4*i+2] << 8 | m[off+4*i+3];
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >>> 3);
        const s1 = rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >>> 10);
        w[i] = (w[i-16] + s0 + w[i-7] + s1) | 0;
      }
      let [a, b, c, d, e, f, gg, hh] = h;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & gg);
        const t1 = (hh + S1 + ch + K256[i] + w[i]) | 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const mj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + mj) | 0;
        hh = gg; gg = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h = [h[0]+a|0, h[1]+b|0, h[2]+c|0, h[3]+d|0, h[4]+e|0, h[5]+f|0, h[6]+gg|0, h[7]+hh|0];
    }
    return h.map(v => (v >>> 0).toString(16).padStart(8, '0')).join('');
  }

  /* ---------- Keccak-f[1600] (construction en éponge) ---------- */
  const M64 = (1n << 64n) - 1n;
  const RC = [0x0000000000000001n,0x0000000000008082n,0x800000000000808An,0x8000000080008000n,0x000000000000808Bn,0x0000000080000001n,
    0x8000000080008081n,0x8000000000008009n,0x000000000000008An,0x0000000000000088n,0x0000000080008009n,0x000000008000000An,
    0x000000008000808Bn,0x800000000000008Bn,0x8000000000008089n,0x8000000000008003n,0x8000000000008002n,0x8000000000000080n,
    0x000000000000800An,0x800000008000000An,0x8000000080008081n,0x8000000000008080n,0x0000000080000001n,0x8000000080008008n];
  // Décalages de rotation r[x][y] (ρ)
  const ROT = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]];
  const rot64 = (v, n) => n === 0 ? v : (((v << BigInt(n)) | (v >> BigInt(64 - n))) & M64);

  /* A[x][y] : lanes de 64 bits. On renvoie l'état final (et, si demandé, l'état après chaque étape du tour 0). */
  function keccakF(A, traceRound0) {
    const steps = [];
    for (let round = 0; round < 24; round++) {
      // θ
      const C = [0,1,2,3,4].map(x => A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4]);
      const D = [0,1,2,3,4].map(x => C[(x + 4) % 5] ^ rot64(C[(x + 1) % 5], 1));
      for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) A[x][y] ^= D[x];
      if (traceRound0 && round === 0) steps.push({ name: 'θ', A: A.map(c => c.slice()) });
      // ρ et π
      const B = [[],[],[],[],[]];
      for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) B[y][(2 * x + 3 * y) % 5] = rot64(A[x][y], ROT[x][y]);
      if (traceRound0 && round === 0) steps.push({ name: 'ρ + π', A: B.map(c => c.slice()) });
      // χ
      for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) A[x][y] = B[x][y] ^ ((~B[(x + 1) % 5][y] & M64) & B[(x + 2) % 5][y]);
      if (traceRound0 && round === 0) steps.push({ name: 'χ', A: A.map(c => c.slice()) });
      // ι
      A[0][0] ^= RC[round];
      if (traceRound0 && round === 0) steps.push({ name: 'ι', A: A.map(c => c.slice()) });
    }
    return steps;
  }

  function sponge(msg, rateBytes, dsByte, outBytes, withTrace) {
    const A = Array.from({ length: 5 }, () => [0n, 0n, 0n, 0n, 0n]);
    // Padding pad10*1 (avec l'octet de séparation de domaine : 0x01 Keccak, 0x06 SHA-3)
    const padLen = rateBytes - (msg.length % rateBytes);
    const p = new Uint8Array(msg.length + padLen);
    p.set(msg); p[msg.length] ^= dsByte; p[p.length - 1] ^= 0x80;
    const trace = { blocks: p.length / rateBytes, padded: p, round0: null };
    for (let off = 0; off < p.length; off += rateBytes) {
      for (let i = 0; i < rateBytes / 8; i++) {
        let lane = 0n;
        for (let b = 7; b >= 0; b--) lane = (lane << 8n) | BigInt(p[off + 8 * i + b]);
        A[i % 5][Math.floor(i / 5)] ^= lane;
      }
      const st = keccakF(A, withTrace && off === 0);
      if (withTrace && off === 0) trace.round0 = st;
    }
    const out = [];
    while (out.length < outBytes) {
      for (let i = 0; i < rateBytes / 8 && out.length < outBytes; i++) {
        let lane = A[i % 5][Math.floor(i / 5)];
        for (let b = 0; b < 8 && out.length < outBytes; b++) { out.push(Number(lane & 0xffn)); lane >>= 8n; }
      }
      if (out.length < outBytes) keccakF(A);
    }
    return withTrace ? { hex: hex(out), trace } : hex(out);
  }

  const keccak256 = (m, t) => sponge(m, 136, 0x01, 32, t);
  const sha3_256 = (m, t) => sponge(m, 136, 0x06, 32, t);
  const sha3_512 = m => sponge(m, 72, 0x06, 64);

  g.HASH = { hex, utf8, md5, md5Pad, sha1, sha256, keccak256, sha3_256, sha3_512, keccakF, bePad, MD5_T };
})(typeof window !== 'undefined' ? window : globalThis);
