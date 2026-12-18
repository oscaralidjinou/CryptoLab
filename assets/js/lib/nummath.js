/* Arithmétique modulaire (BigInt) pour RSA, Diffie-Hellman et les courbes elliptiques. */
(function (g) {
  'use strict';

  const B = v => (typeof v === 'bigint' ? v : BigInt(v));
  const mod = (a, n) => { a = B(a); n = B(n); const r = a % n; return r < 0n ? r + n : r; };

  function gcd(a, b) { a = B(a); b = B(b); if (a < 0n) a = -a; if (b < 0n) b = -b; while (b) [a, b] = [b, a % b]; return a; }

  /* Exponentiation rapide (carré-multiplication), avec trace optionnelle */
  function modPow(base, exp, n, trace) {
    base = mod(base, n); exp = B(exp); n = B(n);
    let result = 1n; const steps = [];
    const bits = exp.toString(2);
    for (const bit of bits) {
      const before = result;
      result = (result * result) % n;
      if (bit === '1') result = (result * base) % n;
      if (trace) steps.push({ bit, before, after: result });
    }
    if (exp === 0n) result = 1n % n;
    return trace ? { result, steps, bits } : result;
  }

  /* Euclide étendu : renvoie g, x, y avec a*x + b*y = g, et chaque ligne du tableau */
  function egcd(a, b) {
    a = B(a); b = B(b);
    let [r0, r1, s0, s1, t0, t1] = [a, b, 1n, 0n, 0n, 1n];
    const rows = [{ r: r0, q: null, s: s0, t: t0 }, { r: r1, q: null, s: s1, t: t1 }];
    while (r1 !== 0n) {
      const q = r0 / r1;
      [r0, r1] = [r1, r0 - q * r1];
      [s0, s1] = [s1, s0 - q * s1];
      [t0, t1] = [t1, t0 - q * t1];
      rows[rows.length - 1].q = q;
      rows.push({ r: r1, q: null, s: s1, t: t1 });
    }
    return { g: r0, x: s0, y: t0, rows };
  }

  function modInv(a, n) {
    const e = egcd(mod(a, n), n);
    if (e.g !== 1n) return null;
    return mod(e.x, n);
  }

  /* Test de primalité de Miller-Rabin (déterministe pour < 3,3·10^24 avec ces bases) */
  function isPrime(n) {
    n = B(n);
    if (n < 2n) return false;
    const small = [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n, 41n];
    for (const p of small) { if (n === p) return true; if (n % p === 0n) return false; }
    let d = n - 1n, s = 0;
    while ((d & 1n) === 0n) { d >>= 1n; s++; }
    outer: for (const a of small) {
      let x = modPow(a, d, n);
      if (x === 1n || x === n - 1n) continue;
      for (let i = 1; i < s; i++) { x = (x * x) % n; if (x === n - 1n) continue outer; }
      return false;
    }
    return true;
  }

  function randomBig(bits) {
    const bytes = Math.ceil(bits / 8), arr = new Uint8Array(bytes);
    crypto.getRandomValues(arr);
    let v = 0n; for (const b of arr) v = (v << 8n) | BigInt(b);
    v &= (1n << BigInt(bits)) - 1n;
    v |= 1n << BigInt(bits - 1); // force la taille
    return v;
  }
  function randomPrime(bits) {
    if (bits < 3) bits = 3;
    for (;;) { const p = randomBig(bits) | 1n; if (isPrime(p)) return p; }
  }
  function randomBelow(n) { // 1 <= r < n
    n = B(n); const bits = n.toString(2).length;
    for (;;) { const arr = new Uint8Array(Math.ceil(bits / 8)); crypto.getRandomValues(arr);
      let v = 0n; for (const b of arr) v = (v << 8n) | BigInt(b); v &= (1n << BigInt(bits)) - 1n;
      if (v >= 1n && v < n) return v; }
  }

  /* Factorisation par divisions successives (pour montrer l'attaque sur un petit n) */
  function factorSmall(n, limit) {
    n = B(n); limit = limit || 5000000;
    if (n % 2n === 0n) return { p: 2n, q: n / 2n, tries: 1 };
    let tries = 0;
    for (let i = 3n; i * i <= n; i += 2n) { tries++; if (n % i === 0n) return { p: i, q: n / i, tries }; if (tries > limit) return null; }
    return null;
  }

  /* ---------- Courbe elliptique y² = x³ + ax + b sur Z_p (petits p, nombres JS) ---------- */
  const O = null; // point à l'infini
  function ecOn(P, c) { if (P === O) return true; return mod(P[1] * P[1] - (P[0] ** 3 + c.a * P[0] + c.b), c.p) === 0n; }
  const nmod = (a, p) => ((a % p) + p) % p;
  function inv(a, p) { const r = modInv(BigInt(nmod(a, p)), BigInt(p)); return r === null ? null : Number(r); }

  /* Addition de deux points avec le détail du calcul (pente λ, x3, y3) */
  function ecAdd(P, Q, c, explain) {
    const p = c.p; const ex = [];
    if (P === O) { ex.push('P = O (élément neutre) → P + Q = Q'); return explain ? { R: Q, ex } : Q; }
    if (Q === O) { ex.push('Q = O (élément neutre) → P + Q = P'); return explain ? { R: P, ex } : P; }
    const [x1, y1] = P, [x2, y2] = Q;
    if (x1 === x2 && nmod(y1 + y2, p) === 0) {
      ex.push(`x1 = x2 et y1 = −y2 (mod ${p}) : les points sont sur une même verticale → P + Q = O`);
      return explain ? { R: O, ex } : O;
    }
    let lam;
    if (x1 === x2 && y1 === y2) {
      const num = nmod(3 * x1 * x1 + c.a, p), den = nmod(2 * y1, p), di = inv(den, p);
      lam = nmod(num * di, p);
      ex.push(`Doublement : λ = (3·x1² + a) / (2·y1) = (3·${x1}² + ${c.a}) / (2·${y1}) = ${num} / ${den} (mod ${p})`);
      ex.push(`Inverse de ${den} modulo ${p} = ${di} → λ = ${num} × ${di} mod ${p} = ${lam}`);
    } else {
      const num = nmod(y2 - y1, p), den = nmod(x2 - x1, p), di = inv(den, p);
      lam = nmod(num * di, p);
      ex.push(`Addition : λ = (y2 − y1) / (x2 − x1) = (${y2} − ${y1}) / (${x2} − ${x1}) = ${num} / ${den} (mod ${p})`);
      ex.push(`Inverse de ${den} modulo ${p} = ${di} → λ = ${num} × ${di} mod ${p} = ${lam}`);
    }
    const x3 = nmod(lam * lam - x1 - x2, p);
    const y3 = nmod(lam * (x1 - x3) - y1, p);
    ex.push(`x3 = λ² − x1 − x2 = ${lam}² − ${x1} − ${x2} mod ${p} = ${x3}`);
    ex.push(`y3 = λ·(x1 − x3) − y1 = ${lam}·(${x1} − ${x3}) − ${y1} mod ${p} = ${y3}`);
    return explain ? { R: [x3, y3], ex } : [x3, y3];
  }

  /* Multiplication scalaire par doublement-addition */
  function ecMul(k, P, c, explain) {
    let R = O, Q = P; const steps = [];
    const bits = k.toString(2);
    for (let i = bits.length - 1; i >= 0; i--) {
      if (bits[i] === '1') { R = ecAdd(R, Q, c); if (explain) steps.push({ type: 'add', bit: bits.length - 1 - i, R }); }
      Q = ecAdd(Q, Q, c);
    }
    return explain ? { R, steps, bits } : R;
  }
  /* Multiplication « naïve » (P+P+...+P) qui garde tous les multiples : utile pour les petits exemples */
  function ecMultiples(P, c, max) {
    const out = [P]; let R = P;
    for (let i = 2; i <= (max || 1000); i++) { R = ecAdd(R, P, c); out.push(R); if (R === O) break; }
    return out; // out[i-1] = i·P
  }
  function ecPoints(c) {
    const pts = [];
    for (let x = 0; x < c.p; x++) for (let y = 0; y < c.p; y++) if (nmod(y * y - (x * x * x + c.a * x + c.b), c.p) === 0) pts.push([x, y]);
    return pts;
  }
  const ecNeg = (P, c) => (P === O ? O : [P[0], nmod(-P[1], c.p)]);
  const ecStr = P => (P === O ? 'O' : `(${P[0]}, ${P[1]})`);
  const ecEq = (P, Q) => (P === O || Q === O ? P === Q : P[0] === Q[0] && P[1] === Q[1]);

  g.NUM = { B, mod, gcd, modPow, egcd, modInv, isPrime, randomBig, randomPrime, randomBelow, factorSmall,
            O, ecOn, ecAdd, ecMul, ecMultiples, ecPoints, ecNeg, ecStr, ecEq, nmod, inv };
})(typeof window !== 'undefined' ? window : globalThis);
