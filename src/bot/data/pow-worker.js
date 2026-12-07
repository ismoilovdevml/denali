// Denali proof-of-work worker: finds a decimal nonce n such that SHA-256(token || n) starts with
// `d` zero bits (d <= 32). Served from /.denali/challenge/worker.js; the page starts one worker
// per core, each searching n = s, s + k, s + 2k, ... The server re-checks the result.
//
// Speed: the token's full 64-byte blocks are compressed once (midstate); each candidate then
// costs one or two compressions over a reused buffer whose decimal digits are incremented in
// place. No allocation in the loop, no eval, no imports.
'use strict';
var K = new Int32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);
var W = new Int32Array(64);

// One SHA-256 compression of p[o..o+64) into state h (in place).
function compress(h, p, o) {
  var i, a, b, t1, t2;
  for (i = 0; i < 16; i++) {
    W[i] = (p[o + 4 * i] << 24) | (p[o + 4 * i + 1] << 16) | (p[o + 4 * i + 2] << 8) | p[o + 4 * i + 3];
  }
  for (i = 16; i < 64; i++) {
    a = W[i - 15]; b = W[i - 2];
    W[i] = (((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3)) + W[i - 7] +
      (((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10)) + W[i - 16] | 0;
  }
  var A = h[0], B = h[1], C = h[2], D = h[3], E = h[4], F = h[5], G = h[6], H = h[7];
  for (i = 0; i < 64; i++) {
    t1 = H + (((E >>> 6) | (E << 26)) ^ ((E >>> 11) | (E << 21)) ^ ((E >>> 25) | (E << 7))) +
      ((E & F) ^ (~E & G)) + K[i] + W[i] | 0;
    t2 = (((A >>> 2) | (A << 30)) ^ ((A >>> 13) | (A << 19)) ^ ((A >>> 22) | (A << 10))) +
      ((A & B) ^ (A & C) ^ (B & C)) | 0;
    H = G; G = F; F = E; E = D + t1 | 0; D = C; C = B; B = A; A = t1 + t2 | 0;
  }
  h[0] = h[0] + A | 0; h[1] = h[1] + B | 0; h[2] = h[2] + C | 0; h[3] = h[3] + D | 0;
  h[4] = h[4] + E | 0; h[5] = h[5] + F | 0; h[6] = h[6] + G | 0; h[7] = h[7] + H | 0;
}

self.onmessage = function (e) {
  var c = String(e.data.c), d = e.data.d | 0, n = e.data.s | 0, k = Math.max(e.data.k | 0, 1);
  if (d < 0 || d > 32) { return; }
  var tb = new TextEncoder().encode(c), L = tb.length, full = L >> 6, rem = L - full * 64;
  var mid = new Int32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  for (var b = 0; b < full; b++) { compress(mid, tb, b * 64); }
  var buf = new Uint8Array(192), S = new Int32Array(8);
  buf.set(tb.subarray(full * 64), 0);
  // Decimal digits of n live in buf[rem .. rem+dl); padding follows.
  var ds = String(n), dl = ds.length, blocks = 0, i;
  for (i = 0; i < dl; i++) { buf[rem + i] = ds.charCodeAt(i); }
  function pad() {
    var m = rem + dl, bits = (L + dl) * 8;
    blocks = m + 9 <= 64 ? 1 : (m + 9 <= 128 ? 2 : 3);
    for (var j = m; j < blocks * 64; j++) { buf[j] = 0; }
    buf[m] = 0x80;
    var e2 = blocks * 64;
    buf[e2 - 4] = bits >>> 24; buf[e2 - 3] = (bits >>> 16) & 255;
    buf[e2 - 2] = (bits >>> 8) & 255; buf[e2 - 1] = bits & 255;
  }
  pad();
  var shift = 32 - d, hashes = 0, report = 1 << 16;
  for (;;) {
    S.set(mid);
    for (b = 0; b < blocks; b++) { compress(S, buf, b * 64); }
    if (d === 0 || (d === 32 ? S[0] === 0 : (S[0] >>> shift) === 0)) {
      var out = '';
      for (i = 0; i < dl; i++) { out += String.fromCharCode(buf[rem + i]); }
      self.postMessage({ ok: true, n: out, h: hashes + 1 });
      return;
    }
    hashes++;
    if (hashes === report) { self.postMessage({ h: hashes }); report += 1 << 16; }
    // n += k on the decimal digits in place.
    var carry = k;
    for (i = rem + dl - 1; carry > 0 && i >= rem; i--) {
      var v = buf[i] - 48 + carry;
      buf[i] = 48 + v % 10;
      carry = (v / 10) | 0;
    }
    if (carry > 0) {
      var cs = String(carry);
      for (i = rem + dl - 1; i >= rem; i--) { buf[i + cs.length] = buf[i]; }
      for (i = 0; i < cs.length; i++) { buf[rem + i] = cs.charCodeAt(i); }
      dl += cs.length;
      pad();
    }
  }
};
