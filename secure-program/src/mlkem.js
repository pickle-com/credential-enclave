// ML-KEM-768 (FIPS 203) over byte arrays: the key pair of the seeds d and z, the check of an
// encapsulation key, the encapsulation, and the decapsulation with the implicit rejection. The
// bridge has no primitive for it, so the program computes it.
//
// A coefficient is a 32-bit integer of an Int32Array, and every step on it is an addition, a
// subtraction, a multiplication or a shift of 32-bit integers: no step divides and no step makes
// a number with a fraction (FIPS 203, 3.3). The steps a secret value passes through branch on no
// coefficient and read no table at one. The two that branch on a value read public bytes only:
// the sampling of the matrix (mlkemSampleNtt) and the check of an encapsulation key
// (mlkemKeyChecked). A polynomial handed from one step to the next has coefficients from 0 to
// q - 1 (mlkemCanonical) unless the step says otherwise. The loops that run thousands of times an
// operation write the reduction of montgomeryReduce out, because a call costs an interpreter more
// than the reduction does. An array that held a secret value is set to zero when its work is
// done (wipe).

const MLKEM_Q = 3329;
const MLKEM_EK_BYTES = 1184;
const MLKEM_DK_BYTES = 2400;
const MLKEM_CT_BYTES = 1088;
// 2^16 modulo q (montgomeryReduce divides by 2^16), 2^32 modulo q, and 2^32 / 128 modulo q (3303
// is the inverse of 128: FIPS 203, Algorithm 10).
const MLKEM_R = 65536 % MLKEM_Q;
const MLKEM_R2 = (MLKEM_R * MLKEM_R) % MLKEM_Q;
const MLKEM_INVERSE_SCALE = (MLKEM_R2 * 3303) % MLKEM_Q;

// The powers of the root of unity 17 of FIPS 203 (Appendix A): zetas[i] is 17^BitRev7(i) and
// gammas[i] is 17^(2 BitRev7(i) + 1), each times 2^16 modulo q and from -q/2 to q/2, the form in
// which montgomeryReduce takes a factor.
const MLKEM_ROOTS = (function () {
  const powers = new Int32Array(256);
  let power = MLKEM_R;
  for (let exponent = 0; exponent < 256; exponent += 1) {
    powers[exponent] = power > 1664 ? power - MLKEM_Q : power;
    power = (power * 17) % MLKEM_Q;
  }
  const zetas = new Int32Array(128);
  const gammas = new Int32Array(128);
  for (let i = 0; i < 128; i += 1) {
    let reversed = 0;
    for (let bit = 0; bit < 7; bit += 1) reversed |= ((i >> bit) & 1) << (6 - bit);
    zetas[i] = powers[reversed];
    gammas[i] = powers[2 * reversed + 1];
  }
  return { zetas: zetas, gammas: gammas };
})();

/** a / 2^16 modulo q for an integer a of absolute value below 2^30, as an integer of absolute
 *  value at most |a| / 2^16 + q / 2 (the Montgomery reduction). -3327 is the inverse of q modulo
 *  2^16 written so that its product with 16 bits stays a 32-bit integer. */
function montgomeryReduce(a) {
  return (a - ((((a & 0xffff) * -3327) << 16) >> 16) * 3329) >> 16;
}

/** Brings every coefficient of f, of absolute value below 2^20, to its value from 0 to q - 1. For
 *  n from 0 to 2^22 - 1, ((n >>> 6) * 20158) >>> 20 is the whole part of n / q or one less (20158
 *  is the whole part of 2^26 / q), so what is left of n is below 2 q and q is taken off it once
 *  more when it is not below q. */
function mlkemCanonical(f) {
  for (let i = 0; i < 256; i += 1) {
    const n = f[i] + 512 * 3329;
    const rest = n - (((n >>> 6) * 20158) >>> 20) * 3329;
    f[i] = rest - (3329 & ((3328 - rest) >> 31));
  }
}

/** NTT (FIPS 203, Algorithm 9), in place. The coefficients of f have an absolute value of at most
 *  q; those of the result are below 2^15 and are not brought back. */
function mlkemNtt(f) {
  const zetas = MLKEM_ROOTS.zetas;
  let i = 1;
  for (let length = 128; length >= 2; length >>= 1) {
    for (let start = 0; start < 256; start += 2 * length) {
      const zeta = zetas[i];
      i += 1;
      const end = start + length;
      for (let j = start; j < end; j += 1) {
        const a = zeta * f[j + length];
        const t = (a - ((((a & 0xffff) * -3327) << 16) >> 16) * 3329) >> 16;
        const b = f[j];
        f[j + length] = b - t;
        f[j] = b + t;
      }
    }
  }
}

/** The inverse NTT (FIPS 203, Algorithm 10), in place, of a polynomial whose coefficients carry
 *  the factor 1 / 2^16 that mlkemMultiplyAdd leaves: the last step multiplies by 2^32 / 128 and so
 *  takes that factor away. The coefficients of f are from 0 to q - 1; those of the result have an
 *  absolute value below 2^14. */
function mlkemInverseNtt(f) {
  const zetas = MLKEM_ROOTS.zetas;
  let i = 127;
  for (let length = 2; length <= 128; length <<= 1) {
    for (let start = 0; start < 256; start += 2 * length) {
      const zeta = zetas[i];
      i -= 1;
      const end = start + length;
      for (let j = start; j < end; j += 1) {
        const t = f[j];
        const b = f[j + length];
        const a = zeta * (b - t);
        f[j] = t + b;
        f[j + length] = (a - ((((a & 0xffff) * -3327) << 16) >> 16) * 3329) >> 16;
      }
    }
  }
  for (let j = 0; j < 256; j += 1) f[j] = montgomeryReduce(f[j] * MLKEM_INVERSE_SCALE);
}

/** Adds the product of two NTT representations (MultiplyNTTs, FIPS 203, Algorithm 11) to sum,
 *  with the factor 1 / 2^16 on every coefficient of the product. The coefficients of f are from 0
 *  to q - 1 and those of g have an absolute value below 2^15. */
function mlkemMultiplyAdd(sum, f, g) {
  const gammas = MLKEM_ROOTS.gammas;
  for (let i = 0; i < 128; i += 1) {
    const a0 = f[2 * i];
    const a1 = f[2 * i + 1];
    const b0 = g[2 * i];
    const b1 = g[2 * i + 1];
    // c0 = a0 b0 + a1 b1 gamma and c1 = a0 b1 + a1 b0 (BaseCaseMultiply, Algorithm 12).
    const p = a1 * b1;
    const c0 = a0 * b0 + ((p - ((((p & 0xffff) * -3327) << 16) >> 16) * 3329) >> 16) * gammas[i];
    const c1 = a0 * b1 + a1 * b0;
    sum[2 * i] += (c0 - ((((c0 & 0xffff) * -3327) << 16) >> 16) * 3329) >> 16;
    sum[2 * i + 1] += (c1 - ((((c1 & 0xffff) * -3327) << 16) >> 16) * 3329) >> 16;
  }
}

/** ByteEncode12 of f into the 384 bytes of out from at. */
function mlkemEncode12(f, out, at) {
  for (let i = 0; i < 128; i += 1) {
    const a = f[2 * i];
    const b = f[2 * i + 1];
    out[at + 3 * i] = a & 255;
    out[at + 3 * i + 1] = (a >> 8) | ((b & 15) << 4);
    out[at + 3 * i + 2] = b >> 4;
  }
}

/** ByteDecode12 of the 384 bytes of bytes from at: every 12 bits modulo q. */
function mlkemDecode12(bytes, at) {
  const f = new Int32Array(256);
  for (let i = 0; i < 128; i += 1) {
    const a = bytes[at + 3 * i] | ((bytes[at + 3 * i + 1] & 15) << 8);
    const b = (bytes[at + 3 * i + 1] >> 4) | (bytes[at + 3 * i + 2] << 4);
    f[2 * i] = a - (3329 & ((3328 - a) >> 31));
    f[2 * i + 1] = b - (3329 & ((3328 - b) >> 31));
  }
  return f;
}

/** Compress_d of a coefficient from 0 to q - 1 (FIPS 203, 4.7): 2^d x / q rounded to the nearest
 *  integer, modulo 2^d. That is the whole part of (2^d x + 1664) / q, found as in mlkemCanonical:
 *  the estimate, and one more when what is left is not below q. */
function mlkemCompress(x, d) {
  const n = (x << d) + 1664;
  const estimate = ((n >>> 6) * 20158) >>> 20;
  return (estimate + ((3328 - (n - estimate * 3329)) >>> 31)) & ((1 << d) - 1);
}

/** SampleNTT (FIPS 203, Algorithm 7) of seed, 34 bytes: the first 256 values below q among the
 *  12-bit values of SHAKE128 of the seed. Three blocks of the stream hold enough of them for 99 of
 *  100 seeds; the stream is made anew with one block more until it does. */
function mlkemSampleNtt(seed) {
  const f = new Int32Array(256);
  for (let blocks = 3; ; blocks += 1) {
    const stream = shake128(seed, 168 * blocks);
    let count = 0;
    for (let at = 0; at < stream.length && count < 256; at += 3) {
      const d1 = stream[at] | ((stream[at + 1] & 15) << 8);
      const d2 = (stream[at + 1] >> 4) | (stream[at + 2] << 4);
      if (d1 < MLKEM_Q) {
        f[count] = d1;
        count += 1;
      }
      if (d2 < MLKEM_Q && count < 256) {
        f[count] = d2;
        count += 1;
      }
    }
    if (count === 256) return f;
  }
}

/** The matrix of the seed rho (32 bytes) as nine polynomials: the one of row i and column j, at
 *  3 i + j, is SampleNTT(rho, j, i). */
function mlkemMatrix(rho) {
  const seed = new Uint8Array(34);
  seed.set(rho);
  const matrix = [];
  for (let i = 0; i < 3; i += 1) {
    for (let j = 0; j < 3; j += 1) {
      seed[32] = j;
      seed[33] = i;
      matrix.push(mlkemSampleNtt(seed));
    }
  }
  return matrix;
}

/** SamplePolyCBD_2 of PRF_2 of input (FIPS 203, Algorithm 8): input is the 32 bytes of the seed
 *  and the byte of the counter. A coefficient is from -2 to 2. */
function mlkemSampleNoise(input) {
  const stream = shake256(input, 128);
  const f = new Int32Array(256);
  for (let i = 0; i < 128; i += 1) {
    const bits = stream[i];
    f[2 * i] = (bits & 1) + ((bits >> 1) & 1) - ((bits >> 2) & 1) - ((bits >> 3) & 1);
    f[2 * i + 1] = ((bits >> 4) & 1) + ((bits >> 5) & 1) - ((bits >> 6) & 1) - (bits >> 7);
  }
  wipe(stream);
  return f;
}

/** ML-KEM.KeyGen_internal (FIPS 203, Algorithms 13 and 16) of the seeds d and z, 32 bytes each:
 *  {ek, dk}, the encapsulation key (1184 bytes) and the decapsulation key (2400 bytes). */
function mlkemKeyPair(d, z) {
  // G(d || k) with k = 3, the number of polynomials of a vector of ML-KEM-768.
  const seed = new Uint8Array(33);
  seed.set(d);
  seed[32] = 3;
  const expanded = sha3_512(seed);
  const matrix = mlkemMatrix(expanded.subarray(0, 32));
  const input = new Uint8Array(33);
  input.set(expanded.subarray(32, 64));
  const s = [];
  const e = [];
  for (let n = 0; n < 6; n += 1) {
    input[32] = n;
    const noise = mlkemSampleNoise(input);
    mlkemNtt(noise);
    if (n < 3) {
      mlkemCanonical(noise);
      s.push(noise);
    } else {
      e.push(noise);
    }
  }
  const ek = new Uint8Array(MLKEM_EK_BYTES);
  const dk = new Uint8Array(MLKEM_DK_BYTES);
  const t = new Int32Array(256);
  for (let i = 0; i < 3; i += 1) {
    t.fill(0);
    for (let j = 0; j < 3; j += 1) mlkemMultiplyAdd(t, matrix[3 * i + j], s[j]);
    for (let n = 0; n < 256; n += 1) t[n] = montgomeryReduce(t[n] * MLKEM_R2) + e[i][n];
    mlkemCanonical(t);
    mlkemEncode12(t, ek, 384 * i);
    mlkemEncode12(s[i], dk, 384 * i);
  }
  ek.set(expanded.subarray(0, 32), 1152);
  dk.set(ek, 1152);
  dk.set(sha3_256(ek), 2336);
  dk.set(z, 2368);
  wipe(seed, expanded, input, t, ...s, ...e);
  return { ek: ek, dk: dk };
}

/** Whether ek passes the check of an encapsulation key (FIPS 203, 7.2): 1184 bytes whose 12-bit
 *  values are all below q. */
function mlkemKeyChecked(ek) {
  if (ek.length !== MLKEM_EK_BYTES) return false;
  for (let at = 0; at < 1152; at += 3) {
    const first = ek[at] | ((ek[at + 1] & 15) << 8);
    const second = (ek[at + 1] >> 4) | (ek[at + 2] << 4);
    if (first >= MLKEM_Q || second >= MLKEM_Q) return false;
  }
  return true;
}

/** K-PKE.Encrypt (FIPS 203, Algorithm 14) of the message m with the randomness r under the
 *  encryption key ek: the ciphertext, 1088 bytes. */
function mlkemEncrypt(ek, m, r) {
  const matrix = mlkemMatrix(ek.subarray(1152, 1184));
  const input = new Uint8Array(33);
  input.set(r);
  const noise = [];
  for (let n = 0; n < 7; n += 1) {
    input[32] = n;
    noise.push(mlkemSampleNoise(input));
    if (n < 3) mlkemNtt(noise[n]);
  }
  const c = new Uint8Array(MLKEM_CT_BYTES);
  const u = new Int32Array(256);
  for (let i = 0; i < 3; i += 1) {
    u.fill(0);
    for (let j = 0; j < 3; j += 1) mlkemMultiplyAdd(u, matrix[3 * j + i], noise[j]);
    mlkemCanonical(u);
    mlkemInverseNtt(u);
    for (let n = 0; n < 256; n += 1) u[n] += noise[3 + i][n];
    mlkemCanonical(u);
    for (let n = 0; n < 64; n += 1) {
      const a = mlkemCompress(u[4 * n], 10);
      const b = mlkemCompress(u[4 * n + 1], 10);
      const g = mlkemCompress(u[4 * n + 2], 10);
      const h = mlkemCompress(u[4 * n + 3], 10);
      const at = 320 * i + 5 * n;
      c[at] = a & 255;
      c[at + 1] = (a >> 8) | ((b & 63) << 2);
      c[at + 2] = (b >> 6) | ((g & 15) << 4);
      c[at + 3] = (g >> 4) | ((h & 3) << 6);
      c[at + 4] = h >> 2;
    }
  }
  u.fill(0);
  for (let j = 0; j < 3; j += 1) mlkemMultiplyAdd(u, mlkemDecode12(ek, 384 * j), noise[j]);
  mlkemCanonical(u);
  mlkemInverseNtt(u);
  for (let n = 0; n < 256; n += 1) u[n] += noise[6][n] + 1665 * ((m[n >> 3] >> (n & 7)) & 1);
  mlkemCanonical(u);
  for (let n = 0; n < 128; n += 1) {
    c[960 + n] = mlkemCompress(u[2 * n], 4) | (mlkemCompress(u[2 * n + 1], 4) << 4);
  }
  wipe(input, u, ...noise);
  return c;
}

/** K-PKE.Decrypt (FIPS 203, Algorithm 15) of the ciphertext c with the decryption key at the
 *  front of dk: the message, 32 bytes. */
function mlkemDecrypt(dk, c) {
  const w = new Int32Array(256);
  const u = new Int32Array(256);
  for (let i = 0; i < 3; i += 1) {
    for (let n = 0; n < 64; n += 1) {
      const at = 320 * i + 5 * n;
      u[4 * n] = (3329 * (c[at] | ((c[at + 1] & 3) << 8)) + 512) >> 10;
      u[4 * n + 1] = (3329 * ((c[at + 1] >> 2) | ((c[at + 2] & 15) << 6)) + 512) >> 10;
      u[4 * n + 2] = (3329 * ((c[at + 2] >> 4) | ((c[at + 3] & 63) << 4)) + 512) >> 10;
      u[4 * n + 3] = (3329 * ((c[at + 3] >> 6) | (c[at + 4] << 2)) + 512) >> 10;
    }
    mlkemNtt(u);
    const s = mlkemDecode12(dk, 384 * i);
    mlkemMultiplyAdd(w, s, u);
    wipe(s);
  }
  mlkemCanonical(w);
  mlkemInverseNtt(w);
  for (let n = 0; n < 256; n += 1) {
    const v = (c[960 + (n >> 1)] >> ((n & 1) << 2)) & 15;
    w[n] = ((3329 * v + 8) >> 4) - w[n];
  }
  mlkemCanonical(w);
  const m = new Uint8Array(32);
  for (let n = 0; n < 256; n += 1) m[n >> 3] |= mlkemCompress(w[n], 1) << (n & 7);
  wipe(w, u);
  return m;
}

/** ML-KEM.Encaps_internal (FIPS 203, Algorithm 17) with the randomness m, 32 bytes, for a checked
 *  encapsulation key ek: {secret, ciphertext}, 32 and 1088 bytes. */
function mlkemEncapsulate(ek, m) {
  const hashed = concat(m, sha3_256(ek));
  const derived = sha3_512(hashed);
  const ciphertext = mlkemEncrypt(ek, m, derived.subarray(32, 64));
  const secret = derived.slice(0, 32);
  wipe(hashed, derived);
  return { secret: secret, ciphertext: ciphertext };
}

/** ML-KEM.Decaps_internal (FIPS 203, Algorithm 18) of a ciphertext of 1088 bytes with the
 *  decapsulation key dk: the shared secret, 32 bytes. For a ciphertext that is not the encryption
 *  of what it decrypts to, the secret is the one of the implicit rejection: which of the two it is
 *  decides no branch and is no part of the result. */
function mlkemDecapsulate(dk, ciphertext) {
  const m = mlkemDecrypt(dk, ciphertext);
  const hashed = concat(m, dk.subarray(2336, 2368));
  const derived = sha3_512(hashed);
  const refusal = concat(dk.subarray(2368, 2400), ciphertext);
  const rejected = shake256(refusal, 32);
  const again = mlkemEncrypt(dk.subarray(1152, 2336), m, derived.subarray(32, 64));
  let difference = 0;
  for (let i = 0; i < MLKEM_CT_BYTES; i += 1) difference |= ciphertext[i] ^ again[i];
  const mask = (0 - difference) >> 31;
  const secret = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) secret[i] = derived[i] ^ (mask & (derived[i] ^ rejected[i]));
  wipe(m, hashed, derived, refusal, rejected, again);
  return secret;
}
