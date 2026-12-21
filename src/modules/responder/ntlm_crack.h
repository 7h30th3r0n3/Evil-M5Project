#pragma once
// Crack NTLMv2 - faithful port of V1 crackNTLMv2(): pick a captured hash file +
// a wordlist from SD, then for each "user::domain:challenge:ntproof:blob" line
// try every word: NT = MD4(UTF16LE(pw)), v2key = HMAC-MD5(NT, UTF16LE(UPPER(user)
// +domain)), resp = HMAC-MD5(v2key, challenge||blob); a match writes the password
// to /evil/NTLM/ntlm_found.txt. Pixel-faithful cracking screen (user / tries /
// H-s / progress bar) and result. Device-agnostic: Display/Nav/Storage; MD4,
// MD5 and HMAC-MD5 are custom inline (fast V1 primitives, no mbedtls). NTLMv1
// lines are skipped (PC only).
#include <Arduino.h>
#include <vector>
#include <FS.h>
#include "../../core/module.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"  // responsive lay:: helpers (byte-for-byte on the Cardputer)

// --- shared narrow-panel text clamp (defined once per TU) --------------------------
// On >=240px panels returns the string unchanged (byte-identical on Cardputer/Core2/...);
// only on a narrower panel (AWOK Mini 128) is it truncated to fit [x .. width-margin].
#ifndef EVIL_UI_FIT_HELPERS
#define EVIL_UI_FIT_HELPERS
namespace evil { namespace uifit {
inline String clampX(Display& d, String s, int x, int margin = 2) {
  if (d.width() >= 240) return s;
  int avail = d.width() - x - margin;
  while (s.length() && d.textWidth(s.c_str()) > avail) s.remove(s.length() - 1);
  return s;
}
}}  // namespace evil::uifit
#endif

namespace evil {

// ============================================================================
// Fast crypto primitives for the NTLMv2 crack (faithful V1 port).
// V1 used custom inline MD4 (NT hash), MD5 (RFC1321) and HMAC-MD5; mbedtls'
// mbedtls_md_hmac re-inits a whole context per call, which doubled the per-word
// cost. These streaming implementations are byte-for-byte identical in output
// (same digests) but far cheaper per password. inline => no ODR clash if the
// header is pulled into several translation units.
// ============================================================================
namespace ntlm_detail {

// ---------------------- MD4 (RFC1320), NT hash ----------------------
struct MD4_CTX { uint32_t state[4]; uint32_t count[2]; uint8_t buffer[64]; };

static inline uint32_t md4_rol(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
static inline uint32_t md4_F(uint32_t x, uint32_t y, uint32_t z) { return (x & y) | (~x & z); }
static inline uint32_t md4_G(uint32_t x, uint32_t y, uint32_t z) { return (x & y) | (x & z) | (y & z); }
static inline uint32_t md4_H(uint32_t x, uint32_t y, uint32_t z) { return x ^ y ^ z; }

static inline void md4_encode(uint8_t* output, const uint32_t* input, size_t len) {
  for (size_t i = 0, j = 0; j < len; i++, j += 4) {
    output[j]     = (uint8_t)( input[i]        & 0xff);
    output[j + 1] = (uint8_t)((input[i] >> 8)  & 0xff);
    output[j + 2] = (uint8_t)((input[i] >> 16) & 0xff);
    output[j + 3] = (uint8_t)((input[i] >> 24) & 0xff);
  }
}

static inline void md4_transform(uint32_t state[4], const uint8_t block[64]) {
  uint32_t a = state[0], b = state[1], c = state[2], d = state[3], X[16];
  for (int i = 0, j = 0; j < 64; i++, j += 4)
    X[i] = (uint32_t)block[j] | ((uint32_t)block[j + 1] << 8) |
           ((uint32_t)block[j + 2] << 16) | ((uint32_t)block[j + 3] << 24);

#define NC_R1(a, b, c, d, k, s) a = md4_rol(a + md4_F(b, c, d) + X[k], s)
#define NC_R2(a, b, c, d, k, s) a = md4_rol(a + md4_G(b, c, d) + X[k] + 0x5a827999u, s)
#define NC_R3(a, b, c, d, k, s) a = md4_rol(a + md4_H(b, c, d) + X[k] + 0x6ed9eba1u, s)

  NC_R1(a, b, c, d, 0, 3);  NC_R1(d, a, b, c, 1, 7);  NC_R1(c, d, a, b, 2, 11);  NC_R1(b, c, d, a, 3, 19);
  NC_R1(a, b, c, d, 4, 3);  NC_R1(d, a, b, c, 5, 7);  NC_R1(c, d, a, b, 6, 11);  NC_R1(b, c, d, a, 7, 19);
  NC_R1(a, b, c, d, 8, 3);  NC_R1(d, a, b, c, 9, 7);  NC_R1(c, d, a, b, 10, 11); NC_R1(b, c, d, a, 11, 19);
  NC_R1(a, b, c, d, 12, 3); NC_R1(d, a, b, c, 13, 7); NC_R1(c, d, a, b, 14, 11); NC_R1(b, c, d, a, 15, 19);

  NC_R2(a, b, c, d, 0, 3);  NC_R2(d, a, b, c, 4, 5);  NC_R2(c, d, a, b, 8, 9);   NC_R2(b, c, d, a, 12, 13);
  NC_R2(a, b, c, d, 1, 3);  NC_R2(d, a, b, c, 5, 5);  NC_R2(c, d, a, b, 9, 9);   NC_R2(b, c, d, a, 13, 13);
  NC_R2(a, b, c, d, 2, 3);  NC_R2(d, a, b, c, 6, 5);  NC_R2(c, d, a, b, 10, 9);  NC_R2(b, c, d, a, 14, 13);
  NC_R2(a, b, c, d, 3, 3);  NC_R2(d, a, b, c, 7, 5);  NC_R2(c, d, a, b, 11, 9);  NC_R2(b, c, d, a, 15, 13);

  NC_R3(a, b, c, d, 0, 3);  NC_R3(d, a, b, c, 8, 9);  NC_R3(c, d, a, b, 4, 11);  NC_R3(b, c, d, a, 12, 15);
  NC_R3(a, b, c, d, 2, 3);  NC_R3(d, a, b, c, 10, 9); NC_R3(c, d, a, b, 6, 11);  NC_R3(b, c, d, a, 14, 15);
  NC_R3(a, b, c, d, 1, 3);  NC_R3(d, a, b, c, 9, 9);  NC_R3(c, d, a, b, 5, 11);  NC_R3(b, c, d, a, 13, 15);
  NC_R3(a, b, c, d, 3, 3);  NC_R3(d, a, b, c, 11, 9); NC_R3(c, d, a, b, 7, 11);  NC_R3(b, c, d, a, 15, 15);

#undef NC_R1
#undef NC_R2
#undef NC_R3

  state[0] += a; state[1] += b; state[2] += c; state[3] += d;
}

static inline void md4_init(MD4_CTX* ctx) {
  ctx->count[0] = ctx->count[1] = 0;
  ctx->state[0] = 0x67452301; ctx->state[1] = 0xefcdab89;
  ctx->state[2] = 0x98badcfe; ctx->state[3] = 0x10325476;
}

static inline void md4_update(MD4_CTX* ctx, const uint8_t* input, size_t len) {
  size_t i, idx, partLen;
  idx = (ctx->count[0] >> 3) & 0x3F;
  if ((ctx->count[0] += ((uint32_t)len << 3)) < ((uint32_t)len << 3)) ctx->count[1]++;
  ctx->count[1] += ((uint32_t)len >> 29);
  partLen = 64 - idx;
  if (len >= partLen) {
    memcpy(&ctx->buffer[idx], input, partLen);
    md4_transform(ctx->state, ctx->buffer);
    for (i = partLen; i + 63 < len; i += 64) md4_transform(ctx->state, &input[i]);
    idx = 0;
  } else i = 0;
  memcpy(&ctx->buffer[idx], &input[i], len - i);
}

static inline void md4_final(uint8_t digest[16], MD4_CTX* ctx) {
  uint8_t bits[8];
  md4_encode(bits, ctx->count, 8);
  size_t idx = (ctx->count[0] >> 3) & 0x3f;
  size_t padLen = (idx < 56) ? (56 - idx) : (120 - idx);
  static const uint8_t PADDING[64] = { 0x80 };
  md4_update(ctx, PADDING, padLen);
  md4_update(ctx, bits, 8);
  md4_encode(digest, ctx->state, 16);
}

// ---------------------- MD5 (RFC1321) ----------------------
struct MD5_CTX { uint32_t state[4]; uint32_t count[2]; uint8_t buffer[64]; };

static inline uint32_t md5_rol(uint32_t x, uint8_t n) { return (x << n) | (x >> (32 - n)); }
static inline uint32_t md5_F(uint32_t x, uint32_t y, uint32_t z) { return (x & y) | (~x & z); }
static inline uint32_t md5_G(uint32_t x, uint32_t y, uint32_t z) { return (x & z) | (y & ~z); }
static inline uint32_t md5_H(uint32_t x, uint32_t y, uint32_t z) { return x ^ y ^ z; }
static inline uint32_t md5_I(uint32_t x, uint32_t y, uint32_t z) { return y ^ (x | ~z); }

static inline void md5_encode(uint8_t* out, const uint32_t* in, size_t len) {
  for (size_t i = 0, j = 0; j < len; i++, j += 4) {
    out[j]     = (uint8_t)( in[i]        & 0xFF);
    out[j + 1] = (uint8_t)((in[i] >>  8) & 0xFF);
    out[j + 2] = (uint8_t)((in[i] >> 16) & 0xFF);
    out[j + 3] = (uint8_t)((in[i] >> 24) & 0xFF);
  }
}

static inline void md5_decode(uint32_t* out, const uint8_t* in, size_t len) {
  for (size_t i = 0, j = 0; j < len; i++, j += 4) {
    out[i] = (uint32_t)in[j] | ((uint32_t)in[j + 1] << 8) |
             ((uint32_t)in[j + 2] << 16) | ((uint32_t)in[j + 3] << 24);
  }
}

static inline void md5_transform(uint32_t state[4], const uint8_t block[64]) {
  uint32_t a = state[0], b = state[1], c = state[2], d = state[3], x[16];
  md5_decode(x, block, 64);

#define NC_FF(a, b, c, d, xx, s, ac) { a += md5_F(b, c, d) + (xx) + (uint32_t)(ac); a = md5_rol(a, s); a += b; }
#define NC_GG(a, b, c, d, xx, s, ac) { a += md5_G(b, c, d) + (xx) + (uint32_t)(ac); a = md5_rol(a, s); a += b; }
#define NC_HH(a, b, c, d, xx, s, ac) { a += md5_H(b, c, d) + (xx) + (uint32_t)(ac); a = md5_rol(a, s); a += b; }
#define NC_II(a, b, c, d, xx, s, ac) { a += md5_I(b, c, d) + (xx) + (uint32_t)(ac); a = md5_rol(a, s); a += b; }

  NC_FF(a, b, c, d, x[ 0],  7, 0xd76aa478); NC_FF(d, a, b, c, x[ 1], 12, 0xe8c7b756);
  NC_FF(c, d, a, b, x[ 2], 17, 0x242070db); NC_FF(b, c, d, a, x[ 3], 22, 0xc1bdceee);
  NC_FF(a, b, c, d, x[ 4],  7, 0xf57c0faf); NC_FF(d, a, b, c, x[ 5], 12, 0x4787c62a);
  NC_FF(c, d, a, b, x[ 6], 17, 0xa8304613); NC_FF(b, c, d, a, x[ 7], 22, 0xfd469501);
  NC_FF(a, b, c, d, x[ 8],  7, 0x698098d8); NC_FF(d, a, b, c, x[ 9], 12, 0x8b44f7af);
  NC_FF(c, d, a, b, x[10], 17, 0xffff5bb1); NC_FF(b, c, d, a, x[11], 22, 0x895cd7be);
  NC_FF(a, b, c, d, x[12],  7, 0x6b901122); NC_FF(d, a, b, c, x[13], 12, 0xfd987193);
  NC_FF(c, d, a, b, x[14], 17, 0xa679438e); NC_FF(b, c, d, a, x[15], 22, 0x49b40821);

  NC_GG(a, b, c, d, x[ 1],  5, 0xf61e2562); NC_GG(d, a, b, c, x[ 6],  9, 0xc040b340);
  NC_GG(c, d, a, b, x[11], 14, 0x265e5a51); NC_GG(b, c, d, a, x[ 0], 20, 0xe9b6c7aa);
  NC_GG(a, b, c, d, x[ 5],  5, 0xd62f105d); NC_GG(d, a, b, c, x[10],  9, 0x02441453);
  NC_GG(c, d, a, b, x[15], 14, 0xd8a1e681); NC_GG(b, c, d, a, x[ 4], 20, 0xe7d3fbc8);
  NC_GG(a, b, c, d, x[ 9],  5, 0x21e1cde6); NC_GG(d, a, b, c, x[14],  9, 0xc33707d6);
  NC_GG(c, d, a, b, x[ 3], 14, 0xf4d50d87); NC_GG(b, c, d, a, x[ 8], 20, 0x455a14ed);
  NC_GG(a, b, c, d, x[13],  5, 0xa9e3e905); NC_GG(d, a, b, c, x[ 2],  9, 0xfcefa3f8);
  NC_GG(c, d, a, b, x[ 7], 14, 0x676f02d9); NC_GG(b, c, d, a, x[12], 20, 0x8d2a4c8a);

  NC_HH(a, b, c, d, x[ 5],  4, 0xfffa3942); NC_HH(d, a, b, c, x[ 8], 11, 0x8771f681);
  NC_HH(c, d, a, b, x[11], 16, 0x6d9d6122); NC_HH(b, c, d, a, x[14], 23, 0xfde5380c);
  NC_HH(a, b, c, d, x[ 1],  4, 0xa4beea44); NC_HH(d, a, b, c, x[ 4], 11, 0x4bdecfa9);
  NC_HH(c, d, a, b, x[ 7], 16, 0xf6bb4b60); NC_HH(b, c, d, a, x[10], 23, 0xbebfbc70);
  NC_HH(a, b, c, d, x[13],  4, 0x289b7ec6); NC_HH(d, a, b, c, x[ 0], 11, 0xeaa127fa);
  NC_HH(c, d, a, b, x[ 3], 16, 0xd4ef3085); NC_HH(b, c, d, a, x[ 6], 23, 0x04881d05);
  NC_HH(a, b, c, d, x[ 9],  4, 0xd9d4d039); NC_HH(d, a, b, c, x[12], 11, 0xe6db99e5);
  NC_HH(c, d, a, b, x[15], 16, 0x1fa27cf8); NC_HH(b, c, d, a, x[ 2], 23, 0xc4ac5665);

  NC_II(a, b, c, d, x[ 0],  6, 0xf4292244); NC_II(d, a, b, c, x[ 7], 10, 0x432aff97);
  NC_II(c, d, a, b, x[14], 15, 0xab9423a7); NC_II(b, c, d, a, x[ 5], 21, 0xfc93a039);
  NC_II(a, b, c, d, x[12],  6, 0x655b59c3); NC_II(d, a, b, c, x[ 3], 10, 0x8f0ccc92);
  NC_II(c, d, a, b, x[10], 15, 0xffeff47d); NC_II(b, c, d, a, x[ 1], 21, 0x85845dd1);
  NC_II(a, b, c, d, x[ 8],  6, 0x6fa87e4f); NC_II(d, a, b, c, x[15], 10, 0xfe2ce6e0);
  NC_II(c, d, a, b, x[ 6], 15, 0xa3014314); NC_II(b, c, d, a, x[13], 21, 0x4e0811a1);
  NC_II(a, b, c, d, x[ 4],  6, 0xf7537e82); NC_II(d, a, b, c, x[11], 10, 0xbd3af235);
  NC_II(c, d, a, b, x[ 2], 15, 0x2ad7d2bb); NC_II(b, c, d, a, x[ 9], 21, 0xeb86d391);

#undef NC_FF
#undef NC_GG
#undef NC_HH
#undef NC_II

  state[0] += a; state[1] += b; state[2] += c; state[3] += d;
}

static inline void md5_init(MD5_CTX* ctx) {
  ctx->count[0] = ctx->count[1] = 0;
  ctx->state[0] = 0x67452301; ctx->state[1] = 0xEFCDAB89;
  ctx->state[2] = 0x98BADCFE; ctx->state[3] = 0x10325476;
}

static inline void md5_update(MD5_CTX* ctx, const uint8_t* input, size_t len) {
  uint32_t i = 0, idx = (ctx->count[0] >> 3) & 0x3F;
  ctx->count[0] += (uint32_t)len << 3;
  if (ctx->count[0] < ((uint32_t)len << 3)) ctx->count[1]++;
  ctx->count[1] += (uint32_t)len >> 29;
  uint32_t partLen = 64 - idx;
  if (len >= partLen) {
    memcpy(&ctx->buffer[idx], input, partLen);
    md5_transform(ctx->state, ctx->buffer);
    for (i = partLen; i + 63 < len; i += 64) md5_transform(ctx->state, &input[i]);
    idx = 0;
  } else i = 0;
  memcpy(&ctx->buffer[idx], &input[i], len - i);
}

static inline void md5_final(uint8_t digest[16], MD5_CTX* ctx) {
  static const uint8_t PADDING[64] = { 0x80 };
  uint8_t bits[8];
  md5_encode(bits, ctx->count, 8);
  uint32_t idx = (ctx->count[0] >> 3) & 0x3F;
  uint32_t padLen = (idx < 56) ? (56 - idx) : (120 - idx);
  md5_update(ctx, PADDING, padLen);
  md5_update(ctx, bits, 8);
  md5_encode(digest, ctx->state, 16);
}

// ---------------------- HMAC-MD5 (lean, V1 fastHMAC_MD5) ----------------------
static inline void hmac_md5(const uint8_t* key, size_t keylen,
                            const uint8_t* msg, size_t msglen, uint8_t out[16]) {
  uint8_t k_ipad[64], k_opad[64], khash[16];
  const uint8_t* k = key;
  size_t klen = keylen;
  if (keylen > 64) {
    MD5_CTX ck; md5_init(&ck);
    md5_update(&ck, key, keylen);
    md5_final(khash, &ck);
    k = khash; klen = 16;
  }
  memset(k_ipad, 0x36, 64);
  memset(k_opad, 0x5c, 64);
  for (size_t i = 0; i < klen; ++i) { k_ipad[i] ^= k[i]; k_opad[i] ^= k[i]; }
  uint8_t inner[16];
  MD5_CTX c;
  md5_init(&c);
  md5_update(&c, k_ipad, 64);
  md5_update(&c, msg, msglen);
  md5_final(inner, &c);
  md5_init(&c);
  md5_update(&c, k_opad, 64);
  md5_update(&c, inner, 16);
  md5_final(out, &c);
}

}  // namespace ntlm_detail

class NtlmCrackModule : public Module {
 public:
  const char* name() const override { return "Crack NTLMv2"; }
  uint32_t    caps() const override { return CAP_SD; }
  uint16_t    heapBudgetK() const override { return 16; }

  bool enter(Context& ctx) override {
    hashes_.clear(); words_.clear();
    ensureFilesExist();   // V1: seed /evil + empty hash file + default 10-word wordlist on fresh SD
    addIfHash("/evil/NTLM/ntlm_hashes.txt");
    addIfHash("/evil/lockpicker/ntlm.txt");
    scanDirHashes("/evil/NTLM"); scanDirHashes("/evil/lockpicker");
    scanWordlists();
    sel_ = 0; top_ = 0; dirty_ = true;
    if (hashes_.empty()) { phase_ = NO_HASH; return true; }
    phase_ = PICK_HASH;
    return true;
  }

  Tick loop(Context& ctx) override {
    Display& d = ctx.display;
    switch (phase_) {
      case NO_HASH:
        if (dirty_) { errScreen(d); dirty_ = false; }
        if (ctx.nav == Nav::BACK || ctx.nav == Nav::SELECT) return Tick::DONE;
        break;
      case PICK_HASH:
        if (pickList(ctx, "Hash file to crack:", hashes_)) {
          if (picked_ < 0) return Tick::DONE;
          hashPath_ = hashes_[picked_];
          if (words_.empty()) words_.push_back("/evil/NTLM/ntlm_wordlist.txt");
          phase_ = PICK_WORD; sel_ = 0; top_ = 0; dirty_ = true;
        }
        break;
      case PICK_WORD:
        if (pickList(ctx, "Wordlist:", words_)) {
          if (picked_ < 0) return Tick::DONE;
          wordPath_ = words_[picked_];
          StartResult r = startCrack(d);
          if (r == ST_NOFILE) { phase_ = NO_HASH; dirty_ = true; }
          else if (r == ST_EMPTY) { emptyScreen(d); delay(2000); return Tick::DONE; }
          // ST_OK: startCrack() already set phase_ (CRACK, or RESULT if no users)
        }
        break;
      case CRACK:
        if (ctx.nav == Nav::BACK) { stopCrack(); return Tick::DONE; }
        // #61: paint one clean full-screen crack frame before any crackBatch
        // partial overlay (drawResult only fillRects y>=75, so without this the
        // previous list, scrolled to its last selection, showed through).
        if (dirty_) { crackScreen(d); dirty_ = false; }
        if (ctx.nav == Nav::SELECT) { nextUser(d); }   // skip to next hash line
        crackBatch(d);
        break;
      case RESULT:
        // V1 waitAndReturnToMenu("Back To Main Menu"): shown ~1.5 s then auto-return.
        if (dirty_) { resultScreen(d); dirty_ = false; resultT_ = millis(); }
        if (millis() - resultT_ >= 1500) return Tick::DONE;
        break;
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; stopCrack(); }

 private:
  enum Phase { NO_HASH, PICK_HASH, PICK_WORD, CRACK, RESULT };
  enum StartResult { ST_OK, ST_NOFILE, ST_EMPTY };

  // ---------- V1 ensureFilesExist(): seed defaults on a fresh SD ----------
  // mkdir /evil, create an empty /evil/NTLM/ntlm_hashes.txt, and write the
  // default 10-password /evil/NTLM/ntlm_wordlist.txt (byte-identical to V1).
  void ensureFilesExist() {
    if (!storage().exists("/evil")) storage().mkdirs("/evil");
    if (!storage().exists("/evil/NTLM/ntlm_hashes.txt"))
      storage().writeText("/evil/NTLM/ntlm_hashes.txt", "");
    if (!storage().exists("/evil/NTLM/ntlm_wordlist.txt"))
      storage().writeText("/evil/NTLM/ntlm_wordlist.txt",
        "admin\nroot\n123456\nqwerty\nsecret\npassword\nqwerty123\niloveyou\n654321\na123456\n");
  }

  // ---------- crypto (fast V1 primitives, see ntlm_detail above) ----------
  // HMAC-MD5 via the lean streaming MD5 instead of mbedtls_md_hmac (which
  // re-inits a full context per call). Identical output, roughly half the cost.
  static void hmacMd5(const uint8_t* key, size_t kl, const uint8_t* data, size_t dl, uint8_t out[16]) {
    ntlm_detail::hmac_md5(key, kl, data, dl, out);
  }
  // NT hash = MD4(UTF16-LE(password)), streaming MD4 ported from V1.
  static void ntHash(const char* pw, uint8_t out[16]) {
    size_t l = strlen(pw); uint8_t u[256]; if (l > 127) l = 127;
    for (size_t i = 0; i < l; i++) { u[2 * i] = pw[i]; u[2 * i + 1] = 0; }
    ntlm_detail::MD4_CTX ctx;
    ntlm_detail::md4_init(&ctx);
    ntlm_detail::md4_update(&ctx, u, l * 2);
    ntlm_detail::md4_final(out, &ctx);
  }
  static void hexToBytes(const String& h, uint8_t* out, int n) {
    for (int i = 0; i < n; i++) { auto hx = [](char c) { return (c >= '0' && c <= '9') ? c - '0' : (c | 32) - 'a' + 10; };
      out[i] = (hx(h[2 * i]) << 4) | hx(h[2 * i + 1]); }
  }

  // ---------- file discovery ----------
  void addIfHash(const String& path) {
    for (auto& f : hashes_) if (f == path) return;
    fs::File t = storage().open(path.c_str(), "r", false); if (!t) return;
    bool looks = false; int ln = 0;
    while (t.available() && ln < 10) { String l = t.readStringUntil('\n'); ln++;
      if (l.indexOf("::") >= 0 && l.indexOf(':') != l.lastIndexOf(':')) { looks = true; break; } }
    t.close(); if (looks) hashes_.push_back(path);
  }
  void scanDirHashes(const char* dir) {
    fs::File d = storage().open(dir, "r", false); if (!d) return; fs::File e;
    while ((e = d.openNextFile())) {
      if (!e.isDirectory()) { String n = e.name(); int sl = n.lastIndexOf('/'); if (sl >= 0) n = n.substring(sl + 1);
        String lo = n; lo.toLowerCase(); if (lo.endsWith(".txt") && e.size() > 0) { e.close(); addIfHash(String(dir) + "/" + n); continue; } }
      e.close();
    }
    d.close();
  }
  void scanWordlists() {
    const char* known[] = {"/evil/NTLM/ntlm_wordlist.txt", "/evil/wordlist.txt", "/evil/crawler_wordlist.txt"};
    for (auto p : known) { fs::File f = storage().open(p, "r", false); if (f) { f.close(); bool dup = false; for (auto& w : words_) if (w == p) dup = true; if (!dup) words_.push_back(p); } }
    const char* dirs[] = {"/evil", "/evil/NTLM", "/evil/wordlists"};
    for (auto dir : dirs) { fs::File d = storage().open(dir, "r", false); if (!d) continue; fs::File e;
      while ((e = d.openNextFile())) { if (!e.isDirectory()) { String n = e.name(); int sl = n.lastIndexOf('/'); if (sl >= 0) n = n.substring(sl + 1);
        String lo = n; lo.toLowerCase();
        if (lo.endsWith(".txt") && e.size() > 0 && (lo.indexOf("wordlist") >= 0 || lo.indexOf("rockyou") >= 0 || lo.indexOf("dict") >= 0 || lo.indexOf("pass") >= 0)) {
          String full = String(dir) + "/" + n; bool dup = false; for (auto& w : words_) if (w == full) dup = true; if (!dup) words_.push_back(full); } }
        e.close(); }
      d.close(); }
  }

  // ---------- crack lifecycle ----------
  StartResult startCrack(Display& d) {
    hf_ = storage().open(hashPath_.c_str(), "r", false); if (!hf_) return ST_NOFILE;
    if (hf_.size() == 0) { hf_.close(); return ST_EMPTY; }    // V1: empty-file guard
    found_ = 0; tried_ = 0; usersDone_ = 0; stopped_ = false;
    sel_ = 0; top_ = 0;                 // #61: drop stale list scroll before the crack view
    if (nextUser(d)) phase_ = CRACK;    // else nextUser() set phase_ = RESULT
    dirty_ = true;
    return ST_OK;
  }
  void stopCrack() { if (wf_) wf_.close(); if (hf_) hf_.close(); }

  bool nextUser(Display& d) {
    if (wf_) wf_.close();
    while (hf_ && hf_.available()) {
      String line = hf_.readStringUntil('\n'); line.trim();
      if (line.length() < 10 || line.startsWith("-")) continue;
      int i1 = line.indexOf("::"); int i2 = line.indexOf(":", i1 + 2);
      int i3 = line.indexOf(":", i2 + 1); int i4 = line.indexOf(":", i3 + 1);
      if (i1 < 0 || i2 < 0 || i3 < 0 || i4 < 0) continue;
      user_ = line.substring(0, i1); domain_ = line.substring(i1 + 2, i2);
      String ch = line.substring(i2 + 1, i3), np = line.substring(i3 + 1, i4), bl = line.substring(i4 + 1);
      if (ch.length() != 16 || np.length() != 32) {           // NTLMv1 -> skip (PC only, hashcat -m 5500)
        drawResult(d, "[SKIP] NTLMv1 (PC -m 5500):\n " + user_, false); delay(1200);
        continue;
      }
      hexToBytes(ch, challenge_, 8); hexToBytes(np, ntProof_, 16);
      blobLen_ = bl.length() / 2; if (blobLen_ <= 0 || blobLen_ > (int)sizeof(blob_)) continue;
      hexToBytes(bl, blob_, blobLen_);
      memcpy(msg_, challenge_, 8); memcpy(msg_ + 8, blob_, blobLen_); msgLen_ = 8 + blobLen_;
      // idbuf = UTF16LE(UPPER(user)+domain)
      String up = user_; up.toUpperCase(); idLen_ = 0;
      for (size_t i = 0; i < up.length() && idLen_ < (int)sizeof(id_) - 2; i++) { id_[idLen_++] = up[i]; id_[idLen_++] = 0; }
      for (size_t i = 0; i < domain_.length() && idLen_ < (int)sizeof(id_) - 2; i++) { id_[idLen_++] = domain_[i]; id_[idLen_++] = 0; }
      wf_ = storage().open(wordPath_.c_str(), "r", false);
      if (!wf_) continue;
      wTotal_ = wf_.size(); wbl_ = wbp_ = 0; tried_ = 0; hps_ = 0; lastHpsT_ = millis(); lastHpsTried_ = 0;
      dirty_ = true;
      return true;
    }
    // no more users
    phase_ = RESULT; dirty_ = true;
    return false;
  }

  bool readWord(char* out, int cap) {
    int pl = 0;
    for (;;) {
      if (wbp_ >= wbl_) { wbl_ = wf_.read(wbuf_, sizeof(wbuf_)); wbp_ = 0; if (wbl_ == 0) { out[pl] = 0; return pl > 0; } }
      char c = (char)wbuf_[wbp_++];
      if (c == '\n') break; if (c == '\r') continue;
      if (pl < cap - 1) out[pl++] = c;
    }
    while (pl > 0 && (out[pl - 1] == ' ' || out[pl - 1] == '\t')) pl--;
    out[pl] = 0; return true;
  }

  void crackBatch(Display& d) {
    if (phase_ != CRACK) return;
    if (!wf_) { usersDone_++; nextUser(d); return; }
    char pw[128]; uint8_t nt[16], v2[16], resp[16];
    for (int n = 0; n < 1500; n++) {
      if (!readWord(pw, sizeof(pw))) {   // wordlist exhausted without a hit -> V1 FAIL feedback
        drawResult(d, "[FAIL] \n No match for :\n " + user_, false); delay(1000);
        usersDone_++; nextUser(d); return;
      }
      if (pw[0] == 0 || pw[0] == '#' || pw[0] == ';') continue;
      ntHash(pw, nt);
      hmacMd5(nt, 16, id_, idLen_, v2);
      hmacMd5(v2, 16, msg_, msgLen_, resp);
      tried_++;
      if (memcmp(resp, ntProof_, 16) == 0) {
        found_++; lastFound_ = user_ + ":" + String(pw);
        String rec = user_ + "::" + domain_ + ": " + String(pw);
        storage().appendLine("/evil/NTLM/ntlm_found.txt", rec);
        drawResult(d, "[SUCCESS] \nFOUND password for :\n" + user_ + ":" + String(pw), true);
        delay(2000);
        usersDone_++; nextUser(d); return;
      }
    }
    uint32_t now = millis();
    if (now - lastHpsT_ > 0) { hps_ = (uint32_t)((tried_ - lastHpsTried_) * 1000ULL / (now - lastHpsT_)); lastHpsT_ = now; lastHpsTried_ = tried_; }
    // Decouple the full-screen repaint from the crypto. A crackScreen() ends in d.flush(),
    // which on a big panel (Tab5: a 1280x720 921KB canvas) costs far more than a 1500-word
    // batch: the crypto alone runs ~25 kH/s (serial `ntlmbench`) but flushing after EVERY batch
    // dropped the effective rate to ~6 kH/s. Repaint a few times a second instead; the crack runs
    // full speed between repaints. BACK stays responsive (checked every batch in loop(), ~60ms).
    // On small panels (Cardputer 240x135) the flush is cheap, so this just lowers the refresh
    // cadence a touch with no measurable rate change.
    if (now - lastDrawT_ >= kCrackRedrawMs) { crackScreen(d); lastDrawT_ = now; }
  }
  static constexpr uint32_t kCrackRedrawMs = 250;

  // ---------- UI ----------
  bool pickList(Context& ctx, const char* title, std::vector<String>& items) {
    Display& d = ctx.display;
    if (items.size() == 1) { picked_ = 0; return true; }
    int lh = lay::px(d, 16); int vis = (d.height() - lay::px(d, 15) - lay::px(d, 12)) / lh; if (vis < 1) vis = 1;
    if (ctx.nav == Nav::UP) { sel_ = (sel_ + items.size() - 1) % items.size(); dirty_ = true; }
    else if (ctx.nav == Nav::DOWN) { sel_ = (sel_ + 1) % items.size(); dirty_ = true; }
    else if (ctx.nav == Nav::SELECT) { picked_ = sel_; return true; }
    else if (ctx.nav == Nav::BACK) { picked_ = -1; return true; }
    if (dirty_) {
      if (sel_ < top_) top_ = sel_; if (sel_ >= top_ + vis) top_ = sel_ - vis + 1;
      d.clear(theme().menuBg);
      d.setText(theme().menuTextFocus, theme().menuBg, lay::body(d)); d.text(lay::px(d, 2), lay::px(d, 2), title);
      for (int i = top_; i < (int)items.size() && i < top_ + vis; i++) {
        int y = lay::px(d, 15) + (i - top_) * lh;
        if (i == sel_) { d.fillRect(0, y - lay::px(d, 1), d.width(), lh, theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, 1.3f * lay::scale(d)); }
        else d.setText(theme().menuTextUnfoc, theme().menuBg, 1.3f * lay::scale(d));
        String s = items[i];
        if (d.width() < 240) {
          // narrow: keep the filename tail, prefix "..", trimmed to the real pixel width
          int avail = d.width() - lay::px(d, 4) - lay::px(d, 2);
          if (d.textWidth(s.c_str()) > avail) {
            while (s.length() > 1 && d.textWidth((".." + s).c_str()) > avail) s.remove(0, 1);
            s = ".." + s;
          }
        } else if (s.length() > 24) s = ".." + s.substring(s.length() - 22);
        d.text(lay::px(d, 4), y, s.c_str());
      }
      d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d)); d.text(lay::px(d, 2), d.height() - lay::px(d, 10), ";/.=move ENT=ok `=cancel");
      dirty_ = false;
    }
    return false;
  }

  // Live crack screen, pixel-faithful to V1 (drawNTLMInitUser + drawNTLMTries +
  // drawHashrate + drawProgressBar): no title, no Found line, no hint.
  void crackScreen(Display& d) {
    d.clear(color::Black);
    char l[64];
    // User: cyan 1.5 at (5,20), truncate username to 33 chars + "..." when > 36.
    String su = user_; if (su.length() > 36) su = su.substring(0, 33) + "...";
    d.setText(color::Cyan, color::Black, lay::title(d));
    snprintf(l, sizeof l, "User: %s", su.c_str()); if (d.width() < 240) l[lay::fit((int)strlen(l), d.width() / 6)] = 0; d.text(lay::px(d, 5), lay::px(d, 20), l);
    // Tried: white 1.5 at (5,40).
    d.setText(color::White, color::Black, lay::title(d));
    snprintf(l, sizeof l, "Tried: %lu", (unsigned long)tried_); d.text(lay::px(d, 5), lay::px(d, 40), l);
    // Speed: yellow 1.5 at (5,55).
    d.setText(color::Yellow, color::Black, lay::title(d));
    snprintf(l, sizeof l, "Speed: %lu H/s", (unsigned long)hps_); if (d.width() < 240) l[lay::fit((int)strlen(l), d.width() / 6)] = 0; d.text(lay::px(d, 5), lay::px(d, 55), l);
    // Progress bar on wordlist position: full-width, anchored to the bottom edge.
    uint32_t pos = wf_ ? (uint32_t)wf_.position() : 0; uint32_t tot = wTotal_ ? wTotal_ : 1;
    int filled = (int)((uint64_t)pos * d.width() / tot);
    int barY = d.height() - lay::px(d, 15), barH = lay::px(d, 8);
    d.fillRect(0, barY, d.width(), barH, color::Black);
    d.fillRect(0, barY, filled, barH, color::Green);
    d.drawRect(0, barY, d.width(), barH, color::White);
    d.flush();
  }
  // V1 drawNTLMResult: single result line at y=75, size 1.5, green/red, '\n'-aware.
  void drawResult(Display& d, const String& msg, bool success) {
    int top = d.height() - lay::px(d, 60);
    d.fillRect(0, top, d.width(), lay::px(d, 60), color::Black);
    d.setText(success ? color::Green : color::Red, color::Black, lay::title(d));
    int y = top, start = 0;
    while (true) {
      int nl = msg.indexOf('\n', start);
      String seg = (nl < 0) ? msg.substring(start) : msg.substring(start, nl);
      d.text(lay::px(d, 5), y, seg.c_str()); y += lay::px(d, 18);
      if (nl < 0) break; start = nl + 1;
    }
    d.flush();
  }
  // V1 waitAndReturnToMenu("Back To Main Menu"): centered, menuTextUnfoc, size 1.5.
  void resultScreen(Display& d) {
    d.clear(color::Black);
    const char* msg = "Back To Main Menu";
    int startX = (d.width() - (int)strlen(msg) * lay::px(d, 10)) / 2; if (startX < 0) startX = 0;   // V1 charWidth ~10 px; clamp so narrow panels don't start off-screen
    int startY = (d.height() - lay::px(d, 12)) / 2;
    d.setText(theme().menuTextUnfoc, color::Black, lay::title(d));
    d.text(startX, startY, msg);
    d.flush();
  }
  // V1 empty-hash-file notice: red size-1 "ntlm_hashes.txt is empty!" at (20,50).
  void emptyScreen(Display& d) {
    d.clear(color::Black);
    d.setText(color::Red, color::Black, lay::body(d)); d.text(lay::px(d, 20), lay::px(d, 50), d.width() < 240 ? "ntlm_hashes empty" : "ntlm_hashes.txt is empty!");
    d.flush();
  }
  // V1 no-hash-file error screen: red size-1 line + 3 white instruction lines.
  void errScreen(Display& d) {
    d.clear(color::Black);
    bool narrow = d.width() < 240;
    d.setText(color::Red, color::Black, lay::body(d)); d.text(lay::px(d, 6), lay::px(d, 40), narrow ? "No NTLM hash file." : "No NTLM hash file found.");
    d.setText(color::White, color::Black, lay::body(d));
    d.text(lay::px(d, 6), lay::px(d, 56), narrow ? "Capture (responder)" : "Capture first (lockpicker/");
    d.text(lay::px(d, 6), lay::px(d, 68), narrow ? "-> /evil/NTLM/" : "responder) -> /evil/NTLM or");
    d.text(lay::px(d, 6), lay::px(d, 80), narrow ? "or /evil/lockpicker/" : "/evil/lockpicker/ntlm.txt");
    d.flush();
  }

  Phase phase_ = PICK_HASH;
  std::vector<String> hashes_, words_;
  int sel_ = 0, top_ = 0, picked_ = -1;
  bool dirty_ = true;
  String hashPath_, wordPath_, user_, domain_, lastFound_;
  fs::File hf_, wf_;
  uint8_t challenge_[8], ntProof_[16], blob_[1024], msg_[1040], id_[512];
  int blobLen_ = 0, msgLen_ = 0, idLen_ = 0, found_ = 0, usersDone_ = 0;
  uint32_t tried_ = 0, wTotal_ = 0, hps_ = 0, lastHpsT_ = 0, lastHpsTried_ = 0, resultT_ = 0;
  uint32_t lastDrawT_ = 0;   // throttles the crack-screen repaint (see crackBatch)
  uint8_t wbuf_[4096]; size_t wbl_ = 0, wbp_ = 0;
  bool found_flag_ = false, stopped_ = false;
};

}  // namespace evil
