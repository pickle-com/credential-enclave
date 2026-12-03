// SHA-3 (FIPS 202) over byte arrays: SHA3-256, SHA3-512, SHAKE128 and SHAKE256. The bridge has
// none of them, so the program computes them. A lane of the state of Keccak-p[1600, 24] is two
// 32-bit words of an Int32Array, the low half first: every value the interpreter handles is a
// 32-bit integer.

// The round constants of the step iota, two words a round, from the linear feedback shift register
// of FIPS 202 (Algorithms 5 and 6): the bit 2^j - 1 of the constant of round r is rc(j + 7r).
const KECCAK_ROUND_WORDS = (function () {
  const words = new Int32Array(48);
  let register = 1;
  for (let round = 0; round < 24; round += 1) {
    for (let j = 0; j < 7; j += 1) {
      const position = (1 << j) - 1;
      if ((register & 1) === 1) words[2 * round + (position >> 5)] |= 1 << (position & 31);
      register <<= 1;
      if ((register & 0x100) !== 0) register ^= 0x171;
    }
  }
  return words;
})();

/** Keccak-p[1600, 24] on a state of 50 words, in place. The lanes stay in local variables through
 *  the rounds, which an interpreter reads several times faster than the elements of an array: the
 *  lane (x, y) is the words 2 (5 y + x) and 2 (5 y + x) + 1 of a and of b. One round, by the steps
 *  of FIPS 202 (3.2): theta adds to every lane of column x the value d of that column, the parity
 *  of column x - 1 and the parity of column x + 1 rotated by one bit; rho rotates the lane (x, y)
 *  by its offset (Table 2), and pi puts it at (y, 2 x + 3 y) of b; chi makes every lane of a from
 *  three lanes of its row of b; iota adds the round constant to lane (0, 0). */
function keccakPermute(s) {
  const constants = KECCAK_ROUND_WORDS;
  let a0 = s[0];
  let a1 = s[1];
  let a2 = s[2];
  let a3 = s[3];
  let a4 = s[4];
  let a5 = s[5];
  let a6 = s[6];
  let a7 = s[7];
  let a8 = s[8];
  let a9 = s[9];
  let a10 = s[10];
  let a11 = s[11];
  let a12 = s[12];
  let a13 = s[13];
  let a14 = s[14];
  let a15 = s[15];
  let a16 = s[16];
  let a17 = s[17];
  let a18 = s[18];
  let a19 = s[19];
  let a20 = s[20];
  let a21 = s[21];
  let a22 = s[22];
  let a23 = s[23];
  let a24 = s[24];
  let a25 = s[25];
  let a26 = s[26];
  let a27 = s[27];
  let a28 = s[28];
  let a29 = s[29];
  let a30 = s[30];
  let a31 = s[31];
  let a32 = s[32];
  let a33 = s[33];
  let a34 = s[34];
  let a35 = s[35];
  let a36 = s[36];
  let a37 = s[37];
  let a38 = s[38];
  let a39 = s[39];
  let a40 = s[40];
  let a41 = s[41];
  let a42 = s[42];
  let a43 = s[43];
  let a44 = s[44];
  let a45 = s[45];
  let a46 = s[46];
  let a47 = s[47];
  let a48 = s[48];
  let a49 = s[49];
  for (let round = 0; round < 48; round += 2) {
    // theta: the parity of every column.
    const c0 = a0 ^ a10 ^ a20 ^ a30 ^ a40;
    const c1 = a1 ^ a11 ^ a21 ^ a31 ^ a41;
    const c2 = a2 ^ a12 ^ a22 ^ a32 ^ a42;
    const c3 = a3 ^ a13 ^ a23 ^ a33 ^ a43;
    const c4 = a4 ^ a14 ^ a24 ^ a34 ^ a44;
    const c5 = a5 ^ a15 ^ a25 ^ a35 ^ a45;
    const c6 = a6 ^ a16 ^ a26 ^ a36 ^ a46;
    const c7 = a7 ^ a17 ^ a27 ^ a37 ^ a47;
    const c8 = a8 ^ a18 ^ a28 ^ a38 ^ a48;
    const c9 = a9 ^ a19 ^ a29 ^ a39 ^ a49;
    // theta, rho and pi for the lanes of column 0.
    const d0 = c8 ^ ((c2 << 1) | (c3 >>> 31));
    const d1 = c9 ^ ((c3 << 1) | (c2 >>> 31));
    a0 ^= d0;
    a1 ^= d1;
    const b0 = a0;
    const b1 = a1;
    a10 ^= d0;
    a11 ^= d1;
    const b32 = (a11 << 4) | (a10 >>> 28);
    const b33 = (a10 << 4) | (a11 >>> 28);
    a20 ^= d0;
    a21 ^= d1;
    const b14 = (a20 << 3) | (a21 >>> 29);
    const b15 = (a21 << 3) | (a20 >>> 29);
    a30 ^= d0;
    a31 ^= d1;
    const b46 = (a31 << 9) | (a30 >>> 23);
    const b47 = (a30 << 9) | (a31 >>> 23);
    a40 ^= d0;
    a41 ^= d1;
    const b28 = (a40 << 18) | (a41 >>> 14);
    const b29 = (a41 << 18) | (a40 >>> 14);
    // theta, rho and pi for the lanes of column 1.
    const d2 = c0 ^ ((c4 << 1) | (c5 >>> 31));
    const d3 = c1 ^ ((c5 << 1) | (c4 >>> 31));
    a2 ^= d2;
    a3 ^= d3;
    const b20 = (a2 << 1) | (a3 >>> 31);
    const b21 = (a3 << 1) | (a2 >>> 31);
    a12 ^= d2;
    a13 ^= d3;
    const b2 = (a13 << 12) | (a12 >>> 20);
    const b3 = (a12 << 12) | (a13 >>> 20);
    a22 ^= d2;
    a23 ^= d3;
    const b34 = (a22 << 10) | (a23 >>> 22);
    const b35 = (a23 << 10) | (a22 >>> 22);
    a32 ^= d2;
    a33 ^= d3;
    const b16 = (a33 << 13) | (a32 >>> 19);
    const b17 = (a32 << 13) | (a33 >>> 19);
    a42 ^= d2;
    a43 ^= d3;
    const b48 = (a42 << 2) | (a43 >>> 30);
    const b49 = (a43 << 2) | (a42 >>> 30);
    // theta, rho and pi for the lanes of column 2.
    const d4 = c2 ^ ((c6 << 1) | (c7 >>> 31));
    const d5 = c3 ^ ((c7 << 1) | (c6 >>> 31));
    a4 ^= d4;
    a5 ^= d5;
    const b40 = (a5 << 30) | (a4 >>> 2);
    const b41 = (a4 << 30) | (a5 >>> 2);
    a14 ^= d4;
    a15 ^= d5;
    const b22 = (a14 << 6) | (a15 >>> 26);
    const b23 = (a15 << 6) | (a14 >>> 26);
    a24 ^= d4;
    a25 ^= d5;
    const b4 = (a25 << 11) | (a24 >>> 21);
    const b5 = (a24 << 11) | (a25 >>> 21);
    a34 ^= d4;
    a35 ^= d5;
    const b36 = (a34 << 15) | (a35 >>> 17);
    const b37 = (a35 << 15) | (a34 >>> 17);
    a44 ^= d4;
    a45 ^= d5;
    const b18 = (a45 << 29) | (a44 >>> 3);
    const b19 = (a44 << 29) | (a45 >>> 3);
    // theta, rho and pi for the lanes of column 3.
    const d6 = c4 ^ ((c8 << 1) | (c9 >>> 31));
    const d7 = c5 ^ ((c9 << 1) | (c8 >>> 31));
    a6 ^= d6;
    a7 ^= d7;
    const b10 = (a6 << 28) | (a7 >>> 4);
    const b11 = (a7 << 28) | (a6 >>> 4);
    a16 ^= d6;
    a17 ^= d7;
    const b42 = (a17 << 23) | (a16 >>> 9);
    const b43 = (a16 << 23) | (a17 >>> 9);
    a26 ^= d6;
    a27 ^= d7;
    const b24 = (a26 << 25) | (a27 >>> 7);
    const b25 = (a27 << 25) | (a26 >>> 7);
    a36 ^= d6;
    a37 ^= d7;
    const b6 = (a36 << 21) | (a37 >>> 11);
    const b7 = (a37 << 21) | (a36 >>> 11);
    a46 ^= d6;
    a47 ^= d7;
    const b38 = (a47 << 24) | (a46 >>> 8);
    const b39 = (a46 << 24) | (a47 >>> 8);
    // theta, rho and pi for the lanes of column 4.
    const d8 = c6 ^ ((c0 << 1) | (c1 >>> 31));
    const d9 = c7 ^ ((c1 << 1) | (c0 >>> 31));
    a8 ^= d8;
    a9 ^= d9;
    const b30 = (a8 << 27) | (a9 >>> 5);
    const b31 = (a9 << 27) | (a8 >>> 5);
    a18 ^= d8;
    a19 ^= d9;
    const b12 = (a18 << 20) | (a19 >>> 12);
    const b13 = (a19 << 20) | (a18 >>> 12);
    a28 ^= d8;
    a29 ^= d9;
    const b44 = (a29 << 7) | (a28 >>> 25);
    const b45 = (a28 << 7) | (a29 >>> 25);
    a38 ^= d8;
    a39 ^= d9;
    const b26 = (a38 << 8) | (a39 >>> 24);
    const b27 = (a39 << 8) | (a38 >>> 24);
    a48 ^= d8;
    a49 ^= d9;
    const b8 = (a48 << 14) | (a49 >>> 18);
    const b9 = (a49 << 14) | (a48 >>> 18);
    // chi, a row at a time.
    a0 = b0 ^ (~b2 & b4);
    a1 = b1 ^ (~b3 & b5);
    a2 = b2 ^ (~b4 & b6);
    a3 = b3 ^ (~b5 & b7);
    a4 = b4 ^ (~b6 & b8);
    a5 = b5 ^ (~b7 & b9);
    a6 = b6 ^ (~b8 & b0);
    a7 = b7 ^ (~b9 & b1);
    a8 = b8 ^ (~b0 & b2);
    a9 = b9 ^ (~b1 & b3);
    a10 = b10 ^ (~b12 & b14);
    a11 = b11 ^ (~b13 & b15);
    a12 = b12 ^ (~b14 & b16);
    a13 = b13 ^ (~b15 & b17);
    a14 = b14 ^ (~b16 & b18);
    a15 = b15 ^ (~b17 & b19);
    a16 = b16 ^ (~b18 & b10);
    a17 = b17 ^ (~b19 & b11);
    a18 = b18 ^ (~b10 & b12);
    a19 = b19 ^ (~b11 & b13);
    a20 = b20 ^ (~b22 & b24);
    a21 = b21 ^ (~b23 & b25);
    a22 = b22 ^ (~b24 & b26);
    a23 = b23 ^ (~b25 & b27);
    a24 = b24 ^ (~b26 & b28);
    a25 = b25 ^ (~b27 & b29);
    a26 = b26 ^ (~b28 & b20);
    a27 = b27 ^ (~b29 & b21);
    a28 = b28 ^ (~b20 & b22);
    a29 = b29 ^ (~b21 & b23);
    a30 = b30 ^ (~b32 & b34);
    a31 = b31 ^ (~b33 & b35);
    a32 = b32 ^ (~b34 & b36);
    a33 = b33 ^ (~b35 & b37);
    a34 = b34 ^ (~b36 & b38);
    a35 = b35 ^ (~b37 & b39);
    a36 = b36 ^ (~b38 & b30);
    a37 = b37 ^ (~b39 & b31);
    a38 = b38 ^ (~b30 & b32);
    a39 = b39 ^ (~b31 & b33);
    a40 = b40 ^ (~b42 & b44);
    a41 = b41 ^ (~b43 & b45);
    a42 = b42 ^ (~b44 & b46);
    a43 = b43 ^ (~b45 & b47);
    a44 = b44 ^ (~b46 & b48);
    a45 = b45 ^ (~b47 & b49);
    a46 = b46 ^ (~b48 & b40);
    a47 = b47 ^ (~b49 & b41);
    a48 = b48 ^ (~b40 & b42);
    a49 = b49 ^ (~b41 & b43);
    // iota.
    a0 ^= constants[round];
    a1 ^= constants[round + 1];
  }
  s[0] = a0;
  s[1] = a1;
  s[2] = a2;
  s[3] = a3;
  s[4] = a4;
  s[5] = a5;
  s[6] = a6;
  s[7] = a7;
  s[8] = a8;
  s[9] = a9;
  s[10] = a10;
  s[11] = a11;
  s[12] = a12;
  s[13] = a13;
  s[14] = a14;
  s[15] = a15;
  s[16] = a16;
  s[17] = a17;
  s[18] = a18;
  s[19] = a19;
  s[20] = a20;
  s[21] = a21;
  s[22] = a22;
  s[23] = a23;
  s[24] = a24;
  s[25] = a25;
  s[26] = a26;
  s[27] = a27;
  s[28] = a28;
  s[29] = a29;
  s[30] = a30;
  s[31] = a31;
  s[32] = a32;
  s[33] = a33;
  s[34] = a34;
  s[35] = a35;
  s[36] = a36;
  s[37] = a37;
  s[38] = a38;
  s[39] = a39;
  s[40] = a40;
  s[41] = a41;
  s[42] = a42;
  s[43] = a43;
  s[44] = a44;
  s[45] = a45;
  s[46] = a46;
  s[47] = a47;
  s[48] = a48;
  s[49] = a49;
}

/** The sponge of Keccak[1600] with pad10*1 over bytes: length bytes of output for input, with the
 *  rate in bytes (a multiple of 8) and the suffix of the function: the bits the function appends
 *  to its input and the first bit of the padding, as the byte they make. */
function keccakSponge(rate, suffix, input, length) {
  const state = new Int32Array(50);
  const words = rate >> 2;
  let at = 0;
  while (input.length - at >= rate) {
    for (let word = 0; word < words; word += 1) {
      state[word] ^= input[at] | (input[at + 1] << 8) | (input[at + 2] << 16) | (input[at + 3] << 24);
      at += 4;
    }
    keccakPermute(state);
  }
  const rest = input.length - at;
  for (let i = 0; i < rest; i += 1) state[i >> 2] ^= input[at + i] << ((i & 3) << 3);
  state[rest >> 2] ^= suffix << ((rest & 3) << 3);
  state[words - 1] ^= 0x80 << 24;
  const out = new Uint8Array(length);
  let made = 0;
  while (made < length) {
    keccakPermute(state);
    for (let i = 0; i < rate && made < length; i += 1) {
      out[made] = (state[i >> 2] >>> ((i & 3) << 3)) & 255;
      made += 1;
    }
  }
  wipe(state);
  return out;
}

/** SHA3-256 of bytes: 32 bytes. */
function sha3_256(bytes) {
  return keccakSponge(136, 0x06, bytes, 32);
}

/** SHA3-512 of bytes: 64 bytes. */
function sha3_512(bytes) {
  return keccakSponge(72, 0x06, bytes, 64);
}

/** The first length bytes of SHAKE128 of bytes. */
function shake128(bytes, length) {
  return keccakSponge(168, 0x1f, bytes, length);
}

/** The first length bytes of SHAKE256 of bytes. */
function shake256(bytes, length) {
  return keccakSponge(136, 0x1f, bytes, length);
}
