#pragma once
// ─────────────────────────────────────────────────────────────────────────────
// c5_proto_codec.h — Layer 1 pure C++17 protocol codec for ESP32-C5 companion
// links (ProtoEvil v2 capability negotiation, lossless %XX field escaping,
// WARD| & legacy SCAN table parsing, CRC-16/CCITT-FALSE + Base64 PKT| fragment
// reassembly, libpcap DLT 105/230 framing, and civil UTC -> Unix epoch math).
//
// License: MIT (same as Evil-M5Project)
// Host-testable: zero Arduino / RTOS / heap dependencies.
// ─────────────────────────────────────────────────────────────────────────────

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace evil {
namespace c5proto {

// Wire & buffer size invariants (aligned with ProtoEvil v2 contract)
static constexpr size_t kMaxIdentLineBytes   = 448U;
static constexpr size_t kIdentLineBufCap     = 512U;  // >= 448 B so tail |proto=2|caps=... never truncates
static constexpr size_t kMaxRegularLineBytes = 240U;
static constexpr size_t kMaxPktLineBytes     = 212U;
static constexpr size_t kMaxMpduBytes        = 512U;
static constexpr size_t kMaxPktFragRawBytes  = 120U;
static constexpr size_t kMaxPktFragB64Bytes  = 160U;
static constexpr size_t kMaxPktFrags         = 8U;

// Capability bitmap negotiated via IDENT tail "|proto=2|caps=..."
enum CapBit : uint32_t {
  kCapNone       = 0U,
  kCapWifi5g     = (1U << 0),
  kCapWardUart   = (1U << 1),
  kCapBaud230400 = (1U << 2),
  kCapBaud460800 = (1U << 3),
  kCapCountry    = (1U << 4),
  kCapTx         = (1U << 5),
  kCapSniff      = (1U << 6),
  kCapBle        = (1U << 7),
  kCap154        = (1U << 8),
  kCapPortal5g   = (1U << 9),
  kCapRig        = (1U << 10),
};

static constexpr uint32_t kAllKnownCapsMask =
    kCapWifi5g | kCapWardUart | kCapBaud230400 | kCapBaud460800 |
    kCapCountry | kCapTx | kCapSniff | kCapBle | kCap154 | kCapPortal5g | kCapRig;

struct CompanionIdentity {
  bool     valid        = false;
  uint8_t  protoVersion = 0U;   // 0 = no IDENT, 1 = legacy IDENT without proto>=2, 2+ = ProtoEvil v2
  uint32_t caps         = 0U;
  bool     isScoutCap   = false;
  char     prefix[24]   = {0};
  char     brand[24]    = {0};
  char     device[32]   = {0};
  char     product[32]  = {0};
  char     hw[24]       = {0};
  char     hwRev[16]    = {0};
  char     fw[24]       = {0};
  char     mac[18]      = {0};
  char     gnss[24]     = {0};

  bool hasCap(uint32_t bit) const { return (caps & bit) == bit; }
  bool supportsProtoV2() const { return valid && protoVersion >= 2U; }
};

struct WardApRecord {
  uint8_t scanCh   = 0U;
  uint8_t apCh     = 0U;
  int8_t  rssi     = -100;
  uint8_t bssid[6] = {0};
  uint8_t wigleAuth = 0U;   // 0..6 Evil wdAuthWigle code
  uint8_t netAuth   = 0U;   // 0 = OPEN, 4 = encrypted (netStore convention)
  char    enc[16]   = {0};
  char    ssid[34]  = {0};
};

struct ReassembledPkt {
  uint8_t  seq   = 0U;
  uint16_t dlt   = 0U;      // 105 = IEEE 802.11, 230 = IEEE 802.15.4 NOFCS
  uint8_t  ch    = 0U;
  int8_t   rssi  = 0;
  uint64_t tsUs  = 0ULL;
  uint16_t crc16 = 0U;
  uint16_t len   = 0U;
  uint8_t  data[kMaxMpduBytes] = {0};
};

// ── String & numeric primitives ──────────────────────────────────────────────

inline size_t trimmedLineLen(const char* line, size_t maxInspect = 1024U) {
  if (!line) return 0U;
  size_t n = 0U;
  while (n < maxInspect && line[n] != '\0') ++n;
  while (n > 0U && (line[n - 1U] == '\n' || line[n - 1U] == '\r')) --n;
  return n;
}

inline bool sliceEq(const char* s, size_t len, const char* lit) {
  if (!s || !lit) return false;
  const size_t llen = std::strlen(lit);
  return (len == llen) && (std::memcmp(s, lit, llen) == 0);
}

inline char asciiLower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

inline bool sliceContainsCaseInsensitive(const char* hay, const char* needle) {
  if (!hay || !needle || *needle == '\0') return false;
  const size_t nlen = std::strlen(needle);
  for (const char* p = hay; *p != '\0'; ++p) {
    size_t i = 0U;
    while (i < nlen && p[i] != '\0' && asciiLower(p[i]) == asciiLower(needle[i])) {
      ++i;
    }
    if (i == nlen) return true;
  }
  return false;
}

inline void copySliceToBuf(const char* src, size_t len, char* dst, size_t cap) {
  if (!dst || cap == 0U) return;
  if (!src || len == 0U) {
    dst[0] = '\0';
    return;
  }
  const size_t n = (len < (cap - 1U)) ? len : (cap - 1U);
  std::memcpy(dst, src, n);
  dst[n] = '\0';
}

inline int hexNibble(char c) {
  if (c >= '0' && c <= '9') return static_cast<int>(c - '0');
  if (c >= 'A' && c <= 'F') return static_cast<int>(c - 'A') + 10;
  if (c >= 'a' && c <= 'f') return static_cast<int>(c - 'a') + 10;
  return -1;
}

inline bool parseStrictUint32Slice(const char* s, size_t len, uint32_t* out) {
  if (!s || !out || len == 0U) return false;
  uint32_t val = 0U;
  for (size_t i = 0U; i < len; ++i) {
    if (s[i] < '0' || s[i] > '9') return false;
    const uint32_t d = static_cast<uint32_t>(s[i] - '0');
    if (val > (0xFFFFFFFFU - d) / 10U) return false;
    val = val * 10U + d;
  }
  *out = val;
  return true;
}

inline bool parseStrictUint64Slice(const char* s, size_t len, uint64_t* out) {
  if (!s || !out || len == 0U) return false;
  uint64_t val = 0ULL;
  for (size_t i = 0U; i < len; ++i) {
    if (s[i] < '0' || s[i] > '9') return false;
    const uint64_t d = static_cast<uint64_t>(s[i] - '0');
    if (val > (0xFFFFFFFFFFFFFFFFULL - d) / 10ULL) return false;
    val = val * 10ULL + d;
  }
  *out = val;
  return true;
}

inline bool parseStrictInt32Slice(const char* s, size_t len, int32_t* out) {
  if (!s || !out || len == 0U) return false;
  bool neg = false;
  size_t pos = 0U;
  if (s[0] == '-') {
    neg = true;
    pos = 1U;
  } else if (s[0] == '+') {
    pos = 1U;
  }
  if (pos >= len) return false;
  uint32_t mag = 0U;
  if (!parseStrictUint32Slice(s + pos, len - pos, &mag)) return false;
  if (neg) {
    if (mag > 2147483648U) return false;
    if (mag == 2147483648U) {
      *out = (-2147483647 - 1);
      return true;
    }
    *out = -static_cast<int32_t>(mag);
  } else {
    if (mag > 2147483647U) return false;
    *out = static_cast<int32_t>(mag);
  }
  return true;
}

inline bool parseFixedHexSlice(const char* s, size_t len, size_t expectedChars, uint32_t* out) {
  if (!s || !out || len != expectedChars || expectedChars == 0U || expectedChars > 8U) {
    return false;
  }
  uint32_t v = 0U;
  for (size_t i = 0U; i < len; ++i) {
    const int nib = hexNibble(s[i]);
    if (nib < 0) return false;
    v = (v << 4U) | static_cast<uint32_t>(nib);
  }
  *out = v;
  return true;
}

inline bool parseMacSlice(const char* s, size_t len, uint8_t out[6]) {
  if (!s || !out || len != 17U) return false;
  for (size_t i = 0U; i < 6U; ++i) {
    const size_t base = i * 3U;
    if (i < 5U && s[base + 2U] != ':') return false;
    const int hi = hexNibble(s[base]);
    const int lo = hexNibble(s[base + 1U]);
    if (hi < 0 || lo < 0) return false;
    out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

inline bool isCleanPrintableAscii(const char* s, size_t len, bool allowTab = false) {
  if (!s && len > 0U) return false;
  for (size_t i = 0U; i < len; ++i) {
    const uint8_t c = static_cast<uint8_t>(s[i]);
    if (allowTab && c == static_cast<uint8_t>('\t')) continue;
    if (c < 0x20U || c >= 0x7FU) return false;
  }
  return true;
}

// ── Lossless RFC 3986 subset %XX codec (ProtoEvil v2 §6.5) ───────────────────

inline bool needsPercentEscape(uint8_t c) {
  return (c <= 0x20U) || (c >= 0x7FU) ||
         (c == static_cast<uint8_t>('|')) ||
         (c == static_cast<uint8_t>('=')) ||
         (c == static_cast<uint8_t>('%'));
}

inline bool percentEncode(const uint8_t* src,
                          size_t srcLen,
                          char* out,
                          size_t outCap,
                          size_t* outLen = nullptr) {
  if (outLen) *outLen = 0U;
  if (!out || outCap == 0U) return false;
  if (srcLen > 0U && !src) {
    out[0] = '\0';
    return false;
  }
  static constexpr char kHex[17] = "0123456789ABCDEF";
  size_t pos = 0U;
  for (size_t i = 0U; i < srcLen; ++i) {
    const uint8_t c = src[i];
    if (needsPercentEscape(c)) {
      if (pos + 3U >= outCap) {
        out[0] = '\0';
        return false;
      }
      out[pos++] = '%';
      out[pos++] = kHex[(c >> 4U) & 0x0FU];
      out[pos++] = kHex[c & 0x0FU];
    } else {
      if (pos + 1U >= outCap) {
        out[0] = '\0';
        return false;
      }
      out[pos++] = static_cast<char>(c);
    }
  }
  out[pos] = '\0';
  if (outLen) *outLen = pos;
  return true;
}

inline bool percentEncodeStr(const char* s,
                             char* out,
                             size_t outCap,
                             size_t* outLen = nullptr) {
  if (!s) {
    if (outLen) *outLen = 0U;
    if (out && outCap > 0U) out[0] = '\0';
    return false;
  }
  return percentEncode(reinterpret_cast<const uint8_t*>(s), std::strlen(s), out, outCap, outLen);
}

inline bool percentDecode(const char* src,
                          size_t srcLen,
                          uint8_t* out,
                          size_t outCap,
                          size_t* outLen) {
  if (!outLen) return false;
  *outLen = 0U;
  if ((srcLen > 0U && !src) || (outCap > 0U && !out)) return false;
  size_t pos = 0U;
  size_t i = 0U;
  while (i < srcLen) {
    const uint8_t ch = static_cast<uint8_t>(src[i]);
    // Unescaped control bytes, DEL, high bytes, SPACE, '|', or '=' are rejected.
    if (ch <= 0x20U || ch >= 0x7FU || ch == static_cast<uint8_t>('|') || ch == static_cast<uint8_t>('=')) {
      if (out && outCap > 0U) out[0] = 0U;
      return false;
    }
    uint8_t decoded = ch;
    if (ch == static_cast<uint8_t>('%')) {
      if ((i + 2U) >= srcLen) {
        if (out && outCap > 0U) out[0] = 0U;
        return false;
      }
      const int hi = hexNibble(src[i + 1U]);
      const int lo = hexNibble(src[i + 2U]);
      if (hi < 0 || lo < 0) {
        if (out && outCap > 0U) out[0] = 0U;
        return false;
      }
      decoded = static_cast<uint8_t>((hi << 4) | lo);
      i += 3U;
    } else {
      i += 1U;
    }
    if (pos >= outCap) {
      if (out && outCap > 0U) out[0] = 0U;
      return false;
    }
    out[pos++] = decoded;
  }
  if (out && pos < outCap) {
    out[pos] = 0U;
  }
  *outLen = pos;
  return true;
}

inline bool percentDecodeStr(const char* src,
                             size_t srcLen,
                             char* out,
                             size_t outCap,
                             size_t* outLen = nullptr) {
  if (outLen) *outLen = 0U;
  if (!out || outCap == 0U) return false;
  size_t decodedLen = 0U;
  if (!percentDecode(src, srcLen, reinterpret_cast<uint8_t*>(out), outCap - 1U, &decodedLen)) {
    out[0] = '\0';
    return false;
  }
  for (size_t i = 0U; i < decodedLen; ++i) {
    if (out[i] == '\0') {
      out[0] = '\0';
      return false;
    }
  }
  out[decodedLen] = '\0';
  if (outLen) *outLen = decodedLen;
  return true;
}

// ── IDENT & capability bitmap negotiation ────────────────────────────────────

inline uint32_t parseSingleCapToken(const char* tok, size_t len) {
  if (sliceEq(tok, len, "wifi5g"))     return kCapWifi5g;
  if (sliceEq(tok, len, "ward_uart"))  return kCapWardUart;
  if (sliceEq(tok, len, "baud230400")) return kCapBaud230400;
  if (sliceEq(tok, len, "baud460800")) return kCapBaud460800;
  if (sliceEq(tok, len, "country"))    return kCapCountry;
  if (sliceEq(tok, len, "tx"))         return kCapTx;
  if (sliceEq(tok, len, "sniff"))      return kCapSniff;
  if (sliceEq(tok, len, "ble"))        return kCapBle;
  if (sliceEq(tok, len, "154"))        return kCap154;
  if (sliceEq(tok, len, "portal5g"))   return kCapPortal5g;
  if (sliceEq(tok, len, "rig"))        return kCapRig;
  return kCapNone;
}

inline uint32_t parseCapsCsv(const char* csv, size_t len) {
  if (!csv || len == 0U) return kCapNone;
  uint32_t mask = kCapNone;
  size_t start = 0U;
  while (start <= len) {
    size_t end = start;
    while (end < len && csv[end] != ',') ++end;
    if (end > start) {
      mask |= parseSingleCapToken(csv + start, end - start);
    }
    if (end == len) break;
    start = end + 1U;
  }
  return mask;
}

// Parses both unframed ("PINGEQUA|brand=...|proto=2|caps=...", "C5COMPANION|...",
// "IDENT|...") and framed ("ACK|IDENT|<seq>|brand=...") IDENT responses without
// substring collisions (e.g. "hw" vs "hwRev").
inline bool parseIdentLine(const char* line, CompanionIdentity& out) {
  out = CompanionIdentity{};
  if (!line) return false;
  const size_t totalLen = trimmedLineLen(line, kIdentLineBufCap);
  if (totalLen == 0U || totalLen >= kIdentLineBufCap) return false;
  if (line[0] == '$' || line[0] == '!') return false;
  if (!isCleanPrintableAscii(line, totalLen, false)) return false;

  size_t kvStart = 0U;
  // Unframed prefix ("PINGEQUA|...", "C5COMPANION|...", "IDENT|...") or framed ("ACK|IDENT|<seq>|...")
  const char* firstBar = static_cast<const char*>(std::memchr(line, '|', totalLen));
  if (!firstBar) return false;
  const size_t firstLen = static_cast<size_t>(firstBar - line);

  if (sliceEq(line, firstLen, "ACK")) {
    const size_t rem1Off = firstLen + 1U;
    if (rem1Off >= totalLen) return false;
    const char* bar2 = static_cast<const char*>(std::memchr(line + rem1Off, '|', totalLen - rem1Off));
    if (!bar2 || !sliceEq(line + rem1Off, static_cast<size_t>(bar2 - (line + rem1Off)), "IDENT")) {
      return false;
    }
    const size_t rem2Off = static_cast<size_t>(bar2 - line) + 1U;
    if (rem2Off >= totalLen) return false;
    const char* bar3 = static_cast<const char*>(std::memchr(line + rem2Off, '|', totalLen - rem2Off));
    if (!bar3) return false;
    uint32_t seqDummy = 0U;
    if (!parseStrictUint32Slice(line + rem2Off, static_cast<size_t>(bar3 - (line + rem2Off)), &seqDummy)) {
      return false;
    }
    copySliceToBuf("ACK|IDENT", 9U, out.prefix, sizeof(out.prefix));
    kvStart = static_cast<size_t>(bar3 - line) + 1U;
  } else {
    // Prefix must not contain '=' and must not be an ERR/WARD/PKT frame
    if (firstLen == 0U || std::memchr(line, '=', firstLen) != nullptr) return false;
    if (sliceEq(line, firstLen, "ERR") || sliceEq(line, firstLen, "WARD") ||
        sliceEq(line, firstLen, "PKT")) {
      return false;
    }
    copySliceToBuf(line, firstLen, out.prefix, sizeof(out.prefix));
    kvStart = firstLen + 1U;
  }

  bool sawCoreIdentityKey = false;
  bool sawProtoKey = false;
  size_t pos = kvStart;
  while (pos <= totalLen) {
    size_t next = pos;
    while (next < totalLen && line[next] != '|') ++next;
    const size_t segLen = next - pos;
    if (segLen > 0U) {
      const char* seg = line + pos;
      const char* eq = static_cast<const char*>(std::memchr(seg, '=', segLen));
      if (eq) {
        const size_t kLen = static_cast<size_t>(eq - seg);
        const char* val = eq + 1;
        const size_t vLen = segLen - kLen - 1U;
        if (sliceEq(seg, kLen, "brand")) {
          copySliceToBuf(val, vLen, out.brand, sizeof(out.brand));
          sawCoreIdentityKey = true;
        } else if (sliceEq(seg, kLen, "device")) {
          copySliceToBuf(val, vLen, out.device, sizeof(out.device));
          sawCoreIdentityKey = true;
        } else if (sliceEq(seg, kLen, "product")) {
          copySliceToBuf(val, vLen, out.product, sizeof(out.product));
          sawCoreIdentityKey = true;
        } else if (sliceEq(seg, kLen, "hw")) {
          copySliceToBuf(val, vLen, out.hw, sizeof(out.hw));
          sawCoreIdentityKey = true;
        } else if (sliceEq(seg, kLen, "hwRev")) {
          copySliceToBuf(val, vLen, out.hwRev, sizeof(out.hwRev));
        } else if (sliceEq(seg, kLen, "fw")) {
          copySliceToBuf(val, vLen, out.fw, sizeof(out.fw));
          sawCoreIdentityKey = true;
        } else if (sliceEq(seg, kLen, "mac")) {
          copySliceToBuf(val, vLen, out.mac, sizeof(out.mac));
        } else if (sliceEq(seg, kLen, "gnss")) {
          copySliceToBuf(val, vLen, out.gnss, sizeof(out.gnss));
        } else if (sliceEq(seg, kLen, "proto")) {
          uint32_t pv = 0U;
          if (parseStrictUint32Slice(val, vLen, &pv) && pv <= 255U) {
            out.protoVersion = static_cast<uint8_t>(pv);
            sawProtoKey = true;
          }
        } else if (sliceEq(seg, kLen, "caps")) {
          out.caps = parseCapsCsv(val, vLen);
          sawCoreIdentityKey = true;
        }
      }
    }
    if (next == totalLen) break;
    pos = next + 1U;
  }

  if (!sawCoreIdentityKey) {
    out = CompanionIdentity{};
    return false;
  }
  if (!sawProtoKey) {
    out.protoVersion = 1U;  // Legacy companion firmware prior to ProtoEvil v2
  }
  out.isScoutCap = (std::strcmp(out.device, "scout-cap") == 0) ||
                   sliceContainsCaseInsensitive(out.product, "Scout Cap");
  out.valid = true;
  return true;
}

inline void formatIdentityLabel(const CompanionIdentity& id,
                                uint32_t activeBaud,
                                char* out,
                                size_t cap) {
  if (!out || cap == 0U) return;
  if (!id.valid) {
    std::snprintf(out, cap, "C5 Slave (%lu)", static_cast<unsigned long>(activeBaud));
    return;
  }
  if (id.isScoutCap) {
    if (id.hwRev[0] != '\0') {
      std::snprintf(out, cap, "Scout Cap %s (%s)",
                    id.hwRev, id.supportsProtoV2() ? "v2" : "v1");
    } else {
      std::snprintf(out, cap, "Scout Cap (%s)", id.supportsProtoV2() ? "v2" : "v1");
    }
    return;
  }
  if (id.product[0] != '\0') {
    std::snprintf(out, cap, "%s (%s)", id.product, id.supportsProtoV2() ? "v2" : "v1");
  } else {
    std::snprintf(out, cap, "C5 Companion (%s)", id.supportsProtoV2() ? "v2" : "v1");
  }
}

// ── WARD| & legacy SCAN/LIST table parsing ───────────────────────────────────

inline uint8_t encToWigleAuthCode(const char* e) {
  if (!e || e[0] == '\0') return 0U;
  if (std::strstr(e, "OWE") != nullptr) return 6U;
  if (std::strstr(e, "WPA3") != nullptr || std::strstr(e, "WP3") != nullptr ||
      std::strstr(e, "SAE") != nullptr) {
    return 5U;
  }
  if (std::strstr(e, "EAP") != nullptr || std::strstr(e, "WPA2E") != nullptr ||
      std::strstr(e, "ENT") != nullptr) {
    return 4U;
  }
  if (std::strstr(e, "WPA2") != nullptr || std::strstr(e, "WP2") != nullptr ||
      std::strstr(e, "RSN") != nullptr) {
    return 3U;
  }
  if (std::strstr(e, "WPA") != nullptr) return 2U;
  if (std::strstr(e, "WEP") != nullptr) return 1U;
  return 0U;
}

inline uint8_t encToNetStoreAuth(const char* e) {
  if (!e || e[0] == '\0') return 0U;
  if (sliceContainsCaseInsensitive(e, "OPEN") && std::strlen(e) == 4U) return 0U;
  if (std::strcmp(e, "0") == 0 || (sliceContainsCaseInsensitive(e, "OPN") && std::strlen(e) == 3U)) {
    return 0U;
  }
  return 4U;
}

// Sanitize untrusted over-the-air SSIDs before unquoted WiGLE CSV formatting:
// replaces ',' with '.' (matching Evil WardrivingMaster convention) and replaces
// '"' or control/non-printable bytes with ' ' to prevent CSV column injection.
inline void sanitizeWigleCsvSsid(const char* rawSsid, char* out, size_t outCap) {
  if (!out || outCap == 0U) return;
  if (!rawSsid) {
    out[0] = '\0';
    return;
  }
  size_t pos = 0U;
  for (size_t i = 0U; rawSsid[i] != '\0' && (pos + 1U) < outCap; ++i) {
    const uint8_t c = static_cast<uint8_t>(rawSsid[i]);
    if (c == static_cast<uint8_t>(',')) {
      out[pos++] = '.';
    } else if (c < 0x20U || c >= 0x7FU || c == static_cast<uint8_t>('"')) {
      out[pos++] = ' ';
    } else {
      out[pos++] = static_cast<char>(c);
    }
  }
  out[pos] = '\0';
}

// Parses "WARD|scan_ch=<u8>|ap_ch=<u8>|rssi=<i8>|enc=<STR>|bssid=<MAC>|ssid=<ASCII>"
// Rejects non-AP summary lines ("WARD|tick|..."), malformed MACs, and out-of-range channels.
inline bool parseWardLine(const char* line, WardApRecord& out) {
  out = WardApRecord{};
  if (!line) return false;
  const size_t totalLen = trimmedLineLen(line, kIdentLineBufCap);
  if (totalLen <= 5U || totalLen > kMaxRegularLineBytes) return false;
  if (std::memcmp(line, "WARD|", 5U) != 0) return false;
  if (!isCleanPrintableAscii(line, totalLen, false)) return false;

  bool hasBssid = false;
  bool hasApCh  = false;
  bool hasRssi  = false;

  size_t pos = 5U;
  while (pos <= totalLen) {
    size_t next = pos;
    while (next < totalLen && line[next] != '|') ++next;
    const size_t segLen = next - pos;
    const char* seg = line + pos;
    const char* eq = static_cast<const char*>(std::memchr(seg, '=', segLen));
    if (eq) {
      const size_t kLen = static_cast<size_t>(eq - seg);
      const char* val = eq + 1;
      const size_t vLen = segLen - kLen - 1U;
      if (sliceEq(seg, kLen, "scan_ch")) {
        uint32_t v = 0U;
        if (!parseStrictUint32Slice(val, vLen, &v) || v > 196U) return false;
        out.scanCh = static_cast<uint8_t>(v);
      } else if (sliceEq(seg, kLen, "ap_ch")) {
        uint32_t v = 0U;
        if (!parseStrictUint32Slice(val, vLen, &v) || v < 1U || v > 196U) return false;
        out.apCh = static_cast<uint8_t>(v);
        hasApCh = true;
      } else if (sliceEq(seg, kLen, "rssi")) {
        int32_t r = 0;
        if (!parseStrictInt32Slice(val, vLen, &r) || r < -127 || r > 20) return false;
        out.rssi = static_cast<int8_t>(r);
        hasRssi = true;
      } else if (sliceEq(seg, kLen, "enc")) {
        copySliceToBuf(val, vLen, out.enc, sizeof(out.enc));
      } else if (sliceEq(seg, kLen, "bssid")) {
        if (!parseMacSlice(val, vLen, out.bssid)) return false;
        hasBssid = true;
      } else if (sliceEq(seg, kLen, "ssid")) {
        copySliceToBuf(val, vLen, out.ssid, sizeof(out.ssid));
      }
    }
    if (next == totalLen) break;
    pos = next + 1U;
  }

  if (!hasBssid || !hasApCh || !hasRssi) {
    out = WardApRecord{};
    return false;
  }
  if (out.scanCh == 0U) out.scanCh = out.apCh;
  if (out.enc[0] == '\0') copySliceToBuf("OPEN", 4U, out.enc, sizeof(out.enc));
  out.wigleAuth = encToWigleAuthCode(out.enc);
  out.netAuth   = encToNetStoreAuth(out.enc);
  return true;
}

// Parses legacy companion SCAN/LIST rows ("idx|ch|rssi|auth|bssid|ssid") used
// when a v1 companion without ward_uart capability falls back to 115200 SCAN/LIST.
inline bool parseScanTableLine(const char* line, WardApRecord& out) {
  out = WardApRecord{};
  if (!line) return false;
  const size_t totalLen = trimmedLineLen(line, kMaxRegularLineBytes + 16U);
  if (totalLen == 0U || totalLen > kMaxRegularLineBytes) return false;
  if (!isCleanPrintableAscii(line, totalLen, true)) return false;

  const char* segPtr[6] = {nullptr};
  size_t segLen[6] = {0U};
  size_t count = 0U;
  size_t pos = 0U;
  while (pos <= totalLen && count < 6U) {
    if (count == 5U) {
      // Final column (ssid) takes remainder; reject if another '|' exists
      if (std::memchr(line + pos, '|', totalLen - pos) != nullptr) return false;
      segPtr[5] = line + pos;
      segLen[5] = totalLen - pos;
      count = 6U;
      break;
    }
    const char* bar = static_cast<const char*>(std::memchr(line + pos, '|', totalLen - pos));
    if (!bar) break;
    segPtr[count] = line + pos;
    segLen[count] = static_cast<size_t>(bar - (line + pos));
    ++count;
    pos = static_cast<size_t>(bar - line) + 1U;
  }
  if (count != 6U) return false;

  auto trimSeg = [](const char*& p, size_t& n) {
    while (n > 0U && (*p == ' ' || *p == '\t')) { ++p; --n; }
    while (n > 0U && (p[n - 1U] == ' ' || p[n - 1U] == '\t')) { --n; }
  };
  for (size_t i = 0U; i < 6U; ++i) trimSeg(segPtr[i], segLen[i]);

  uint32_t idxVal = 0U;
  uint32_t chVal  = 0U;
  int32_t rssiVal = 0;
  if (!parseStrictUint32Slice(segPtr[0], segLen[0], &idxVal) || idxVal > 9999U) return false;
  if (!parseStrictUint32Slice(segPtr[1], segLen[1], &chVal) || chVal < 1U || chVal > 196U) return false;
  if (!parseStrictInt32Slice(segPtr[2], segLen[2], &rssiVal) || rssiVal < -127 || rssiVal > 20) return false;
  if (!parseMacSlice(segPtr[4], segLen[4], out.bssid)) return false;

  out.scanCh = static_cast<uint8_t>(chVal);
  out.apCh   = static_cast<uint8_t>(chVal);
  out.rssi   = static_cast<int8_t>(rssiVal);
  copySliceToBuf(segPtr[3], segLen[3], out.enc, sizeof(out.enc));
  if (out.enc[0] == '\0') copySliceToBuf("OPEN", 4U, out.enc, sizeof(out.enc));
  copySliceToBuf(segPtr[5], segLen[5], out.ssid, sizeof(out.ssid));
  for (size_t i = 0U; out.ssid[i] != '\0'; ++i) {
    if (out.ssid[i] == '\t') out.ssid[i] = ' ';
  }
  out.wigleAuth = encToWigleAuthCode(out.enc);
  out.netAuth   = encToNetStoreAuth(out.enc);
  return true;
}

// ── CRC-16/CCITT-FALSE, Base64, PKT| Reassembler & Libpcap Helpers ───────────

// CRC-16/CCITT-FALSE: poly=0x1021, init=0xFFFF, refin=false, refout=false, xorout=0x0000
inline uint16_t crc16CcittFalse(const uint8_t* data, size_t len, uint16_t init = 0xFFFFU) {
  uint16_t crc = init;
  if (!data && len > 0U) return crc;
  for (size_t i = 0U; i < len; ++i) {
    crc ^= static_cast<uint16_t>(static_cast<uint16_t>(data[i]) << 8U);
    for (uint8_t b = 0U; b < 8U; ++b) {
      if ((crc & 0x8000U) != 0U) {
        crc = static_cast<uint16_t>((crc << 1U) ^ 0x1021U);
      } else {
        crc = static_cast<uint16_t>(crc << 1U);
      }
    }
  }
  return crc;
}

inline int base64Val(char c) {
  if (c >= 'A' && c <= 'Z') return static_cast<int>(c - 'A');
  if (c >= 'a' && c <= 'z') return static_cast<int>(c - 'a') + 26;
  if (c >= '0' && c <= '9') return static_cast<int>(c - '0') + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

inline bool base64Encode(const uint8_t* src,
                         size_t srcLen,
                         char* out,
                         size_t outCap,
                         size_t* outLen = nullptr) {
  if (outLen) *outLen = 0U;
  if (!out || outCap == 0U) return false;
  if (srcLen > 0U && !src) {
    out[0] = '\0';
    return false;
  }
  if (srcLen > ((~static_cast<size_t>(0U)) / 4U) * 3U - 2U) {
    out[0] = '\0';
    return false;
  }
  static constexpr char kTbl[65] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const size_t needed = ((srcLen + 2U) / 3U) * 4U;
  if (needed + 1U > outCap) {
    out[0] = '\0';
    return false;
  }
  size_t pos = 0U;
  for (size_t i = 0U; i < srcLen; i += 3U) {
    const uint32_t b0 = src[i];
    const uint32_t b1 = (i + 1U < srcLen) ? src[i + 1U] : 0U;
    const uint32_t b2 = (i + 2U < srcLen) ? src[i + 2U] : 0U;
    const uint32_t triple = (b0 << 16U) | (b1 << 8U) | b2;
    out[pos++] = kTbl[(triple >> 18U) & 0x3FU];
    out[pos++] = kTbl[(triple >> 12U) & 0x3FU];
    out[pos++] = (i + 1U < srcLen) ? kTbl[(triple >> 6U) & 0x3FU] : '=';
    out[pos++] = (i + 2U < srcLen) ? kTbl[triple & 0x3FU] : '=';
  }
  out[pos] = '\0';
  if (outLen) *outLen = pos;
  return true;
}

inline bool base64Decode(const char* src,
                         size_t srcLen,
                         uint8_t* out,
                         size_t outCap,
                         size_t* outLen) {
  if (!outLen) return false;
  *outLen = 0U;
  if (!src || srcLen == 0U || (srcLen % 4U) != 0U) return false;
  if (outCap > 0U && !out) return false;

  size_t pos = 0U;
  for (size_t i = 0U; i < srcLen; i += 4U) {
    const bool lastQuad = (i + 4U == srcLen);
    const char c0 = src[i];
    const char c1 = src[i + 1U];
    const char c2 = src[i + 2U];
    const char c3 = src[i + 3U];

    const int v0 = base64Val(c0);
    const int v1 = base64Val(c1);
    if (v0 < 0 || v1 < 0) return false;

    if (c2 == '=') {
      if (!lastQuad || c3 != '=') return false;
      // Non-canonical trailing bits check (strict RFC 4648)
      if ((v1 & 0x0F) != 0) return false;
      if (pos + 1U > outCap) return false;
      out[pos++] = static_cast<uint8_t>((v0 << 2) | (v1 >> 4));
    } else if (c3 == '=') {
      if (!lastQuad) return false;
      const int v2 = base64Val(c2);
      if (v2 < 0 || (v2 & 0x03) != 0) return false;
      if (pos + 2U > outCap) return false;
      out[pos++] = static_cast<uint8_t>((v0 << 2) | (v1 >> 4));
      out[pos++] = static_cast<uint8_t>(((v1 & 0x0F) << 4) | (v2 >> 2));
    } else {
      const int v2 = base64Val(c2);
      const int v3 = base64Val(c3);
      if (v2 < 0 || v3 < 0) return false;
      if (pos + 3U > outCap) return false;
      out[pos++] = static_cast<uint8_t>((v0 << 2) | (v1 >> 4));
      out[pos++] = static_cast<uint8_t>(((v1 & 0x0F) << 4) | (v2 >> 2));
      out[pos++] = static_cast<uint8_t>(((v2 & 0x03) << 6) | v3);
    }
  }
  *outLen = pos;
  return true;
}

// Zero-heap reassembler for:
// PKT|<seq_hex2>|<frag_idx>/<frag_cnt>|<dlt>|<ch>|<rssi>|<ts_us>|<crc16_hex4>|<b64_chunk_le_160B>\n
class PktReassembler {
 public:
  void reset() {
    resetCurrent();
    completedFrames_ = 0U;
    droppedFrames_   = 0U;
    crcErrors_       = 0U;
  }

  void resetCurrent() {
    inProgress_  = false;
    expectedIdx_ = 0U;
    fragCnt_     = 0U;
    cur_         = ReassembledPkt{};
  }

  bool feedLine(const char* line, ReassembledPkt& completedOut) {
    if (!line) return false;
    // Ignore non-PKT control/telemetry lines (e.g. 213..240B WARD| or 448B IDENT)
    // without disturbing an in-progress multi-fragment packet reassembly.
    if (std::strncmp(line, "PKT|", 4U) != 0) {
      return false;
    }
    size_t rawWireLen = 0U;
    while (rawWireLen <= kMaxPktLineBytes + 1U && line[rawWireLen] != '\0') ++rawWireLen;
    if (rawWireLen > kMaxPktLineBytes) {
      dropInProgressIfAny(true);
      return false;
    }

    const size_t totalLen = trimmedLineLen(line, kMaxPktLineBytes);
    if (totalLen < 20U) {
      dropInProgressIfAny(true);
      return false;
    }
    if (!isCleanPrintableAscii(line, totalLen, false)) {
      dropInProgressIfAny(true);
      return false;
    }

    // Split into exactly 9 pipe-delimited tokens
    const char* tok[9] = {nullptr};
    size_t tlen[9] = {0U};
    size_t ntok = 0U;
    size_t pos = 0U;
    while (pos <= totalLen) {
      if (ntok >= 9U) {
        dropInProgressIfAny(true);
        return false;
      }
      const char* bar = static_cast<const char*>(std::memchr(line + pos, '|', totalLen - pos));
      if (!bar) {
        tok[ntok] = line + pos;
        tlen[ntok] = totalLen - pos;
        ++ntok;
        break;
      }
      tok[ntok] = line + pos;
      tlen[ntok] = static_cast<size_t>(bar - (line + pos));
      ++ntok;
      pos = static_cast<size_t>(bar - line) + 1U;
    }
    if (ntok != 9U || !sliceEq(tok[0], tlen[0], "PKT")) {
      dropInProgressIfAny(true);
      return false;
    }

    uint32_t seqVal = 0U;
    if (!parseFixedHexSlice(tok[1], tlen[1], 2U, &seqVal)) {
      dropInProgressIfAny(true);
      return false;
    }

    const char* slash = static_cast<const char*>(std::memchr(tok[2], '/', tlen[2]));
    if (!slash) {
      dropInProgressIfAny(true);
      return false;
    }
    uint32_t fragIdx = 0U;
    uint32_t fragCnt = 0U;
    const size_t idxChars = static_cast<size_t>(slash - tok[2]);
    if (!parseStrictUint32Slice(tok[2], idxChars, &fragIdx) ||
        !parseStrictUint32Slice(slash + 1, tlen[2] - idxChars - 1U, &fragCnt) ||
        fragIdx < 1U || fragCnt < 1U || fragIdx > fragCnt || fragCnt > kMaxPktFrags) {
      dropInProgressIfAny(true);
      return false;
    }

    uint32_t dltVal = 0U;
    uint32_t chVal  = 0U;
    int32_t rssiVal = 0;
    uint64_t tsVal  = 0ULL;
    uint32_t crcVal = 0U;
    if (!parseStrictUint32Slice(tok[3], tlen[3], &dltVal) || (dltVal != 105U && dltVal != 230U) ||
        !parseStrictUint32Slice(tok[4], tlen[4], &chVal) || chVal < 1U || chVal > 196U ||
        !parseStrictInt32Slice(tok[5], tlen[5], &rssiVal) || rssiVal < -128 || rssiVal > 20 ||
        !parseStrictUint64Slice(tok[6], tlen[6], &tsVal) ||
        !parseFixedHexSlice(tok[7], tlen[7], 4U, &crcVal) ||
        tlen[8] == 0U || tlen[8] > kMaxPktFragB64Bytes) {
      dropInProgressIfAny(true);
      return false;
    }

    uint8_t chunk[kMaxPktFragRawBytes] = {0};
    size_t chunkLen = 0U;
    if (!base64Decode(tok[8], tlen[8], chunk, sizeof(chunk), &chunkLen) ||
        chunkLen == 0U || chunkLen > kMaxPktFragRawBytes) {
      dropInProgressIfAny(true);
      return false;
    }

    if (fragIdx == 1U) {
      if (inProgress_) {
        // Previous incomplete multi-fragment frame is discarded cleanly
        ++droppedFrames_;
      }
      resetCurrent();
      inProgress_  = true;
      expectedIdx_ = 1U;
      fragCnt_     = static_cast<uint8_t>(fragCnt);
      cur_.seq     = static_cast<uint8_t>(seqVal);
      cur_.dlt     = static_cast<uint16_t>(dltVal);
      cur_.ch      = static_cast<uint8_t>(chVal);
      cur_.rssi    = static_cast<int8_t>(rssiVal);
      cur_.tsUs    = tsVal;
      cur_.crc16   = static_cast<uint16_t>(crcVal);
      cur_.len     = 0U;
    } else {
      if (!inProgress_ ||
          fragIdx != expectedIdx_ ||
          fragCnt != fragCnt_ ||
          cur_.seq != static_cast<uint8_t>(seqVal) ||
          cur_.dlt != static_cast<uint16_t>(dltVal) ||
          cur_.ch != static_cast<uint8_t>(chVal) ||
          cur_.rssi != static_cast<int8_t>(rssiVal) ||
          cur_.tsUs != tsVal ||
          cur_.crc16 != static_cast<uint16_t>(crcVal)) {
        resetCurrent();
        ++droppedFrames_;
        return false;
      }
    }

    if (static_cast<size_t>(cur_.len) + chunkLen > kMaxMpduBytes) {
      resetCurrent();
      ++droppedFrames_;
      return false;
    }
    std::memcpy(cur_.data + cur_.len, chunk, chunkLen);
    cur_.len = static_cast<uint16_t>(cur_.len + chunkLen);
    expectedIdx_ = static_cast<uint8_t>(fragIdx + 1U);

    if (fragIdx < fragCnt) {
      return false;
    }

    // Final fragment arrived: verify whole-MPDU CRC-16/CCITT-FALSE before release
    const uint16_t actualCrc = crc16CcittFalse(cur_.data, cur_.len);
    if (cur_.len == 0U || actualCrc != cur_.crc16) {
      resetCurrent();
      ++crcErrors_;
      ++droppedFrames_;
      return false;
    }

    completedOut = cur_;
    resetCurrent();
    ++completedFrames_;
    return true;
  }

  uint32_t completedFrames() const { return completedFrames_; }
  uint32_t droppedFrames() const { return droppedFrames_; }
  uint32_t crcErrors() const { return crcErrors_; }
  bool inProgress() const { return inProgress_; }

 private:
  void dropInProgressIfAny(bool countMalformed) {
    if (inProgress_) {
      resetCurrent();
      ++droppedFrames_;
    } else if (countMalformed) {
      ++droppedFrames_;
    }
  }

  bool           inProgress_      = false;
  uint8_t        expectedIdx_     = 0U;
  uint8_t        fragCnt_         = 0U;
  ReassembledPkt cur_{};
  uint32_t       completedFrames_ = 0U;
  uint32_t       droppedFrames_   = 0U;
  uint32_t       crcErrors_       = 0U;
};

// Standard little-endian libpcap Global Header (24 B) & Packet Record Header (16 B)
inline void writeLe16(uint8_t* dst, uint16_t v) {
  dst[0] = static_cast<uint8_t>(v & 0xFFU);
  dst[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
}

inline void writeLe32(uint8_t* dst, uint32_t v) {
  dst[0] = static_cast<uint8_t>(v & 0xFFU);
  dst[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
  dst[2] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
  dst[3] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
}

inline void encodePcapGlobalHeader(uint32_t dlt, uint8_t out[24], uint32_t snaplen = kMaxMpduBytes) {
  writeLe32(out + 0,  0xA1B2C3D4U);  // microsecond little-endian magic
  writeLe16(out + 4,  2U);           // version_major
  writeLe16(out + 6,  4U);           // version_minor
  writeLe32(out + 8,  0U);           // thiszone (UTC)
  writeLe32(out + 12, 0U);           // sigfigs
  writeLe32(out + 16, snaplen);
  writeLe32(out + 20, dlt);          // 105 (802.11) or 230 (802.15.4 NOFCS)
}

inline void encodePcapRecordHeader(uint64_t tsUs, uint32_t inclLen, uint32_t origLen, uint8_t out[16]) {
  const uint32_t sec  = static_cast<uint32_t>(tsUs / 1000000ULL);
  const uint32_t usec = static_cast<uint32_t>(tsUs % 1000000ULL);
  writeLe32(out + 0,  sec);
  writeLe32(out + 4,  usec);
  writeLe32(out + 8,  inclLen);
  writeLe32(out + 12, origLen);
}

// ── Downlink Command Formatting, ACK Matching & Civil UTC Conversion ─────────

inline bool isSupportedBaud(uint32_t baud) {
  return (baud == 115200U) || (baud == 230400U) || (baud == 460800U);
}

inline bool formatBaudCmd(uint32_t baud, char* out, size_t cap) {
  if (!out || cap < 16U || !isSupportedBaud(baud)) return false;
  const int n = std::snprintf(out, cap, "BAUD %lu\n", static_cast<unsigned long>(baud));
  return (n > 0) && (static_cast<size_t>(n) < cap) && (static_cast<size_t>(n) <= kMaxRegularLineBytes);
}

inline bool formatWardStreamCmd(const char* mode, char* out, size_t cap) {
  if (!mode || !out || cap < 20U) return false;
  if (std::strcmp(mode, "AUTO") != 0 && std::strcmp(mode, "ESPNOW") != 0 &&
      std::strcmp(mode, "UART") != 0 && std::strcmp(mode, "BOTH") != 0) {
    return false;
  }
  const int n = std::snprintf(out, cap, "WARD STREAM %s\n", mode);
  return (n > 0) && (static_cast<size_t>(n) < cap) && (static_cast<size_t>(n) <= kMaxRegularLineBytes);
}

inline bool formatBandCmd(const char* band, char* out, size_t cap) {
  if (!band || !out || cap < 12U) return false;
  if (std::strcmp(band, "2G") != 0 && std::strcmp(band, "5G") != 0 &&
      std::strcmp(band, "ALL") != 0) {
    return false;
  }
  const int n = std::snprintf(out, cap, "BAND %s\n", band);
  return (n > 0) && (static_cast<size_t>(n) < cap) && (static_cast<size_t>(n) <= kMaxRegularLineBytes);
}

inline bool isValidCountryCode(const char* cc) {
  if (!cc || cc[0] == '\0' || cc[1] == '\0' || cc[2] != '\0') return false;
  if (cc[0] == '0' && cc[1] == '1') return true;
  return (cc[0] >= 'A' && cc[0] <= 'Z') && (cc[1] >= 'A' && cc[1] <= 'Z');
}

inline bool formatCountryCmd(const char* cc, char* out, size_t cap) {
  if (!out || cap < 14U || !isValidCountryCode(cc)) return false;
  const int n = std::snprintf(out, cap, "COUNTRY %c%c\n", cc[0], cc[1]);
  return (n > 0) && (static_cast<size_t>(n) < cap) && (static_cast<size_t>(n) <= kMaxRegularLineBytes);
}

inline bool formatTimeCmd(uint64_t epochSec, uint16_t ms, char* out, size_t cap) {
  if (!out || cap < 32U || ms >= 1000U) return false;
  const int n = std::snprintf(out, cap, "TIME %llu %u\n",
                              static_cast<unsigned long long>(epochSec),
                              static_cast<unsigned>(ms));
  return (n > 0) && (static_cast<size_t>(n) < cap) && (static_cast<size_t>(n) <= kMaxRegularLineBytes);
}

inline bool isPongLine(const char* line) {
  if (!line) return false;
  const size_t n = trimmedLineLen(line, kMaxRegularLineBytes);
  if (n < 4U) return false;
  if (n == 4U && std::memcmp(line, "PONG", 4U) == 0) return true;
  return (n > 5U) && (std::memcmp(line, "PONG ", 5U) == 0);
}

inline bool isAckBaudLine(const char* line, uint32_t expectedBaud) {
  if (!line || !isSupportedBaud(expectedBaud)) return false;
  const size_t n = trimmedLineLen(line, kMaxRegularLineBytes);
  if (n < 10U || std::memcmp(line, "ACK|BAUD|", 9U) != 0) return false;
  uint32_t parsed = 0U;
  if (parseStrictUint32Slice(line + 9, n - 9U, &parsed)) {
    return parsed == expectedBaud;
  }
  // Framed form: ACK|BAUD|<seq>|baud=<rate>
  const char* bar = static_cast<const char*>(std::memchr(line + 9, '|', n - 9U));
  if (!bar) return false;
  uint32_t seqDummy = 0U;
  if (!parseStrictUint32Slice(line + 9, static_cast<size_t>(bar - (line + 9)), &seqDummy)) {
    return false;
  }
  const size_t kvOff = static_cast<size_t>(bar - line) + 1U;
  if (kvOff + 5U >= n || std::memcmp(line + kvOff, "baud=", 5U) != 0) return false;
  return parseStrictUint32Slice(line + kvOff + 5U, n - kvOff - 5U, &parsed) &&
         (parsed == expectedBaud);
}

inline bool isAckTopicLine(const char* line, const char* topic) {
  if (!line || !topic) return false;
  const size_t n = trimmedLineLen(line, kMaxRegularLineBytes);
  const size_t tlen = std::strlen(topic);
  if (n < (4U + tlen)) return false;
  if (std::memcmp(line, "ACK|", 4U) != 0) return false;
  if (std::memcmp(line + 4, topic, tlen) != 0) return false;
  return (n == 4U + tlen) || (line[4U + tlen] == '|');
}

// Pure integer civil-UTC to Unix epoch conversion (Howard Hinnant algorithm),
// immune to embedded local TZ state and 32-bit time_t 2038 overflow.
inline bool isLeapYear(int y) {
  return ((y % 4 == 0) && (y % 100 != 0)) || (y % 400 == 0);
}

inline int daysInMonth(int y, int m) {
  static constexpr int kDays[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
  if (m < 1 || m > 12) return 0;
  if (m == 2 && isLeapYear(y)) return 29;
  return kDays[m - 1];
}

inline bool utcToEpochSeconds(int year,
                              int month,
                              int day,
                              int hour,
                              int minute,
                              int second,
                              uint64_t* outEpochSec) {
  if (!outEpochSec) return false;
  if (year < 2025 || year > 2099) return false;
  const int maxDay = daysInMonth(year, month);
  if (maxDay == 0 || day < 1 || day > maxDay) return false;
  if (hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 60) {
    return false;
  }
  const int clampedSec = (second == 60) ? 59 : second;

  int y = year - (month <= 2 ? 1 : 0);
  const int era = (y >= 0 ? y : y - 399) / 400;
  const unsigned yoe = static_cast<unsigned>(y - era * 400);
  const unsigned mp  = static_cast<unsigned>(month + (month > 2 ? -3 : 9));
  const unsigned doy = (153U * mp + 2U) / 5U + static_cast<unsigned>(day) - 1U;
  const unsigned doe = yoe * 365U + yoe / 4U - yoe / 100U + doy;
  const int64_t days = static_cast<int64_t>(era) * 146097LL + static_cast<int64_t>(doe) - 719468LL;
  if (days < 0) return false;

  *outEpochSec = static_cast<uint64_t>(days) * 86400ULL +
                 static_cast<uint64_t>(hour) * 3600ULL +
                 static_cast<uint64_t>(minute) * 60ULL +
                 static_cast<uint64_t>(clampedSec);
  return true;
}

}  // namespace c5proto
}  // namespace evil
