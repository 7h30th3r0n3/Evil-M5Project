#pragma once
// TPMS multi-brand decoders - faithful verbatim port of V1 src/tpms_multi.h
// (35 decoders + line-code/diff-manchester helpers + tpmsx_crc8 + TX encoders),
// wrapped in evil::tpms and given a decodeAll() dispatcher + modelName() table.
// Pure logic: takes raw pulse DURATIONS (us) like V1, no chip access. cap_subghz
// captures the pulses and feeds them here.
#include <vector>
#include <cstdint>
#include <cstring>

namespace evil {
namespace tpms {


// ─────────────────────────────── Helpers ───────────────────────────────────
static inline std::vector<bool> tpms_durations_to_bitmap(
    const std::vector<int>& durations, unsigned int te, unsigned int te_delta) {
    (void)te_delta;
    // Explosion guard: a TPMS frame is < 200 bits. Without a cap, a long pulse
    // (noise/gap, up to 20 ms) with te=52 is ~380 "bits" and, multiplied by
    // thousands of noise durations, blows up the vector -> repeated alloc/free
    // of large vector<bool> -> heap fragmentation -> OOM/abort after a few
    // seconds of scanning in a noisy environment.
    const size_t   BITS_CAP     = 8192;   // >> any real frame
    const unsigned COUNT_CAP    = 64;     // a single edge cannot be hundreds of bits
    std::vector<bool> bits;
    bits.reserve(durations.size() * 2 + 16);
    for (int raw : durations) {
        bool level = raw > 0;
        unsigned int dur = raw > 0 ? (unsigned)raw : (unsigned)(-raw);
        unsigned int count = (dur + te / 2) / te;
        if (count == 0) count = 1;
        if (count > COUNT_CAP) count = COUNT_CAP;
        for (unsigned int i = 0; i < count && bits.size() < BITS_CAP; i++) bits.push_back(level);
        if (bits.size() >= BITS_CAP) break;
    }
    return bits;
}

#define TPMS_SEEK_NOT_FOUND UINT32_MAX

static inline uint32_t tpms_bitmap_seek_bits(
    const std::vector<bool>& bits, uint32_t startpos, uint32_t maxbits, const char* pattern) {
    uint32_t patlen = (uint32_t)strlen(pattern);
    if (patlen == 0 || startpos + patlen > maxbits) return TPMS_SEEK_NOT_FOUND;
    for (uint32_t i = startpos; i + patlen <= maxbits; i++) {
        bool match = true;
        for (uint32_t j = 0; j < patlen; j++)
            if (bits[i + j] != (pattern[j] == '1')) { match = false; break; }
        if (match) return i;
    }
    return TPMS_SEEK_NOT_FOUND;
}

static inline uint32_t tpms_convert_from_line_code(
    uint8_t* buf, uint32_t buflen, const std::vector<bool>& bits,
    uint32_t offset, uint32_t maxbits, const char* zero_pattern, const char* one_pattern) {
    uint32_t zlen = (uint32_t)strlen(zero_pattern);
    uint32_t olen = (uint32_t)strlen(one_pattern);
    if (zlen != olen) return 0;
    uint32_t symlen = zlen, bitpos = 0, byte_pos = 0;
    while (offset + symlen <= maxbits && byte_pos < buflen) {
        bool is_zero = true;
        for (uint32_t j = 0; j < symlen; j++)
            if (bits[offset + j] != (zero_pattern[j] == '1')) { is_zero = false; break; }
        if (is_zero) {
            if (bitpos == 0) buf[byte_pos] = 0;
            buf[byte_pos] = (uint8_t)((buf[byte_pos] << 1) | 0);
            bitpos++; offset += symlen; if (bitpos == 8) { bitpos = 0; byte_pos++; }
            continue;
        }
        bool is_one = true;
        for (uint32_t j = 0; j < symlen; j++)
            if (bits[offset + j] != (one_pattern[j] == '1')) { is_one = false; break; }
        if (is_one) {
            if (bitpos == 0) buf[byte_pos] = 0;
            buf[byte_pos] = (uint8_t)((buf[byte_pos] << 1) | 1);
            bitpos++; offset += symlen; if (bitpos == 8) { bitpos = 0; byte_pos++; }
            continue;
        }
        break;
    }
    return byte_pos * 8 + bitpos;
}

static inline uint32_t tpms_convert_from_diff_manchester(
    uint8_t* buf, uint32_t buflen, const std::vector<bool>& bits,
    uint32_t offset, uint32_t maxbits, bool previous) {
    uint32_t byte_pos = 0; int bitpos = 0;
    while (offset + 2 <= maxbits && byte_pos < buflen) {
        bool start_level = bits[offset];
        bool mid_level = bits[offset + 1];
        bool bit_val = (start_level != previous) ? false : true;
        previous = mid_level;
        if (bitpos == 0) buf[byte_pos] = 0;
        buf[byte_pos] = (uint8_t)((buf[byte_pos] << 1) | (bit_val ? 1 : 0));
        bitpos++; offset += 2; if (bitpos == 8) { bitpos = 0; byte_pos++; }
    }
    return byte_pos * 8 + (uint32_t)bitpos;
}

static inline uint8_t tpmsx_crc8(const uint8_t* data, size_t len, uint8_t init, uint8_t poly) {
    uint8_t crc = init;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int j = 0; j < 8; j++)
            crc = (crc & 0x80) ? (uint8_t)((crc << 1) ^ poly) : (uint8_t)(crc << 1);
    }
    return crc;
}

// Decoded result (subset of RfCodes Bruce + explicit pressure/temp)
struct TpmsCode {
    uint64_t key = 0;
    uint32_t serial = 0;
    uint8_t  btn = 0;
    uint16_t cnt = 0;
    uint32_t fix = 0;      // battery (Citroen)
    int      Bit = 0;
    int      te = 0;
    const char* protocol = "";
    const char* preset = "";
    float kpa = 0.0f;      // pressure in kPa
    int   temp = 0;        // temperature in C
    uint8_t raw[10] = {0}; // decoded raw frame (for spoof/re-emission)
    uint8_t raw_len = 0;
};
typedef TpmsCode RfCodes;

// ────────────────────────────── Decoders ──────────────────────────────────
// Schrader (OOK/AM, 120us, 64 bits)
static bool rf_decode_schrader_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 120, 40);
    if (bits.size() < 64) return false;
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), "1111010101" "01011010");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 10;
    uint8_t raw[8];
    if (tpms_convert_from_line_code(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), "01", "10") < 64) return false;
    raw[0] |= 0xf0;
    if (tpmsx_crc8(raw, sizeof(raw) - 1, 0xf0, 0x07) != raw[7]) return false;
    float kpa = (float)raw[5] * 2.5f; int temp = raw[6] - 50;
    uint8_t id[4] = {(uint8_t)(raw[1] & 0x0F), raw[2], raw[3], raw[4]};  // id 28-bit (rtl_433: &0x0F, pas &7)0x0F, not &7)
    uint32_t id_val = ((uint32_t)id[0] << 24) | ((uint32_t)id[1] << 16) | ((uint32_t)id[2] << 8) | id[3];
    out.serial = id_val; out.kpa = kpa; out.temp = temp; out.Bit = 64; out.te = 120;
    memcpy(out.raw, raw, sizeof(raw)); out.raw_len = sizeof(raw);
    out.protocol = "Schrader"; out.preset = "Ook270Async";
    return true;
}

// Ford (FSK/FM, 52us, 64 bits)
static bool rf_decode_ford_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 52, 18);
    if (bits.size() < 64) return false;
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), "010101010101" "0110");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 16;
    uint8_t raw[8];
    if (tpms_convert_from_line_code(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), "01", "10") < 64) return false;
    uint8_t crc = 0; for (int j = 0; j < 7; j++) crc += raw[j];
    if (crc != raw[7]) return false;
    // Check syndrome flags/state b[6] (rtl_433 tpms_ford) : SUM-8 alone is weak
    // and lets noise through -> we require a valid state (learn/rest/moving) et
    // bits 0x80/0x10 at 0. Otherwise false positive.
    { uint8_t st = raw[6] & 0x4c;
      if (st != 0x08 && st != 0x04 && st != 0x44) return false;
      if (raw[6] & 0x90) return false; }
    float psi = 0.25f * (float)(((raw[6] & 0x20) << 3) | raw[4]);
    int temp = (raw[5] & 0x80) ? 0 : raw[5] - 56;
    int flags = raw[5] & 0x7f;
    uint32_t id_val = ((uint32_t)raw[0] << 24) | ((uint32_t)raw[1] << 16) | ((uint32_t)raw[2] << 8) | raw[3];
    out.serial = id_val; out.btn = (uint8_t)(flags & 0x7F);
    out.kpa = psi * 6.89476f; out.temp = temp; out.Bit = 64; out.te = 52;
    memcpy(out.raw, raw, sizeof(raw)); out.raw_len = sizeof(raw);
    out.protocol = "Ford"; out.preset = "2FSKDev238Async";
    return true;
}

// Renault (FSK/FM, 48us, 72 bits)
static bool rf_decode_renault_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    // Te=52us (aligned with rtl_433 tpms_renault short_width=52, like Citroen/Ford/Toyota;
    // was 48 -> could miss real Renault sensors).
    auto bits = tpms_durations_to_bitmap(durations, 52, 18);
    if (bits.size() < 80) return false;
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), "01010101010101010110");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 20;
    uint8_t raw[9];
    if (tpms_convert_from_line_code(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), "01", "10") < 72) return false;
    if (tpmsx_crc8(raw, 8, 0, 7) != raw[8]) return false;
    uint8_t flags = raw[0] >> 2;
    float kpa = 0.75f * (float)(((uint32_t)(raw[0] & 3) << 8) | raw[1]);
    int temp = raw[2] - 30;
    // id little-endian like rtl_433: b5<<16 | b4<<8 | b3
    uint32_t id_val = ((uint32_t)raw[5] << 16) | ((uint32_t)raw[4] << 8) | raw[3];
    out.serial = id_val; out.btn = flags; out.kpa = kpa; out.temp = temp; out.Bit = 72; out.te = 52;
    memcpy(out.raw, raw, sizeof(raw)); out.raw_len = sizeof(raw);
    out.protocol = "Renault"; out.preset = "2FSKDev238Async";
    return true;
}

// Citroen (FSK/FM, 52us, 80 bits)
static bool rf_decode_citroen_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 52, 18);
    if (bits.size() < 80) return false;
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), "01010101010101010");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 17;
    uint8_t raw[10];
    if (tpms_convert_from_line_code(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), "01", "10") < 80) return false;
    uint8_t crc = 0; for (int j = 1; j < 10; j++) crc ^= raw[j];
    if (crc != 0) return false;
    // Sanity non-zero pressure/temp (rtl_433 tpms_citroen) : XOR-8 is the
    // weakest of our checksums -> rejects frames with zero pressure/temp (noise).
    if (raw[6] == 0 || raw[7] == 0) return false;
    int repeat = raw[5] & 0xf;
    float kpa = (float)raw[6] * 1.364f; int temp = raw[7] - 50; int battery = raw[8];
    uint32_t id_val = ((uint32_t)raw[1] << 24) | ((uint32_t)raw[2] << 16) | ((uint32_t)raw[3] << 8) | raw[4];
    out.serial = id_val; out.cnt = (uint16_t)repeat; out.fix = (uint32_t)battery;
    out.kpa = kpa; out.temp = temp; out.Bit = 80; out.te = 52;
    memcpy(out.raw, raw, sizeof(raw)); out.raw_len = sizeof(raw);
    out.protocol = "Citroen"; out.preset = "2FSKDev238Async";
    return true;
}

// Toyota (FSK/FM, diff-Manchester, 72 bits)
static bool rf_decode_toyota_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 52, 18);
    if (bits.size() < 128) return false;
    static const char* toyota_sync[] = {"00111100","001111100","00111101","001111101", nullptr};
    uint32_t off = 0; bool found = false;
    for (int j = 0; toyota_sync[j]; j++) {
        off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), toyota_sync[j]);
        if (off != TPMS_SEEK_NOT_FOUND) { off += (uint32_t)strlen(toyota_sync[j]) - 2; found = true; break; }
    }
    if (!found) return false;
    uint8_t raw[9];
    if (tpms_convert_from_diff_manchester(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), true) < 72) return false;
    if (tpmsx_crc8(raw, 8, 0x80, 7) != raw[8]) return false;
    // Pressure redundancy check (rtl_433 tpms_toyota): raw[7] = INVERTED pressure.
    // Without this check, a non-Toyota signal passes the CRC by coincidence -> aberrant
    // temp/psi (e.g. 191C). CRC + this check => false positive ~1/65536.
    uint8_t pressure1 = (uint8_t)(((raw[4] & 0x7f) << 1) | (raw[5] >> 7));
    uint8_t pressure2 = (uint8_t)(raw[7] ^ 0xFF);
    if (pressure1 != pressure2) return false;
    float psi = (float)pressure1 * 0.25f - 7.0f;
    int temp = (((raw[5] & 0x7f) << 1) | (raw[6] >> 7)) - 40;
    uint32_t id_val = ((uint32_t)raw[0] << 24) | ((uint32_t)raw[1] << 16) | ((uint32_t)raw[2] << 8) | raw[3];
    out.serial = id_val; out.kpa = psi * 6.89476f; out.temp = temp; out.Bit = 72; out.te = 52;
    memcpy(out.raw, raw, sizeof(raw)); out.raw_len = sizeof(raw);
    out.protocol = "Toyota"; out.preset = "2FSKDev238Async";
    return true;
}

// ===========================================================================
//  Additional TPMS decoders ported from rtl_433 (BMW/Audi, Mercedes,
//  Porsche, Hyundai-VDO, GM, Honda, Kia, Nissan, Jeep, TRW, Renault-0435R,
//  Abarth, Elantra, PMV-107J, AVE, Truck, Jansite x4, Steelmate, TyreGuard,
//  Airpuxem, EezRV, Gear/Hive, SmarTire, Schrader-motorcycle, Sefis). Same pattern:
//  durations -> bitmap -> seek sync -> line-code/diff-Manchester -> CRC -> fields.
// ===========================================================================
// ---- batchA.inc ----
// ============================================================================
//  batchA.inc -- TPMS decoders batch A (German cluster / Continental)
// ----------------------------------------------------------------------------
//  Ported from rtl_433 (src/devices/tpms_*.c). To include in tpms_multi.h: this
//  file uses ONLY the helpers already defined there (tpms_durations_to_bitmap,
//  tpms_bitmap_seek_bits, tpms_convert_from_line_code, tpms_convert_from_diff_manchester,
//  tpmsx_crc8) + struct RfCodes/TpmsCode. No redefinition, no #include.
//
//  Pipeline reminder (identical to the 5 existing decoders):
//    signed durations (us) -> bitmap oversampled at te -> seek preamble/sync
//    -> line-code / diff-Manchester -> CRC -> sanity -> fill out.
//
//  All FSK -> preset "2FSKDev476Async".
//
//  Manchester correspondence (verified against rtl_433 bitbuffer.c):
//    bitbuffer_manchester_decode() emits the 2nd bit of each pair:
//       "01"->1, "10"->0.
//    - BMW: manchester_decode THEN bitbuffer_invert  => net "01"->0, "10"->1
//            => tpms_convert_from_line_code(..., "01","10")
//    - Hyundai: invert buffer THEN manchester_decode (no final invert)
//            => from non-inverted bitmap: "01"->0, "10"->1 => line_code("01","10")
//    - Sefis: manchester_decode THEN XOR 0xff per byte
//            => net "01"->0, "10"->1 => line_code("01","10")
//    - Mercedes: FSK_PULSE_MANCHESTER_ZEROBIT (G.E. Thomas): falling edge=1,
//            rising=0 => bit1="10", bit0="01" => line_code("01","10")
//  => all 4 Manchester protocols in this batch use line_code("01","10"),
//     like Schrader/Ford from the parent file.
//
//  CRC: tpmsx_crc8(data,len,init,poly) == rtl_433 crc8(data,len,poly,init).
//        For these protocols crc8 is in "direct" form: crc8(data||crc)==0
//        <=> tpmsx_crc8(data, n-1, init, poly) == data[n-1] (mult. by x^8 in
//        GF(2^8) = bijection, so the equivalence holds). We compare to the
//        last byte. CRC-16/CCITT (poly 0x1021) absent from tpmsx_crc8: unique
//        local helper tpmsa_crc16_1021() below (MSB-first, non-reflected,
//        exact copy of rtl_433 crc16()).
// ============================================================================

// CRC-16/CCITT MSB-first (poly 0x1021), configurable init. Exact copy of
// rtl_433 src/bit_util.c crc16(): remainder ^= byte<<8; 8 left shifts;
// if bit15 -> <<1 ^ poly else <<1. Used by BMW Gen2/3, Porsche, Sefis M3.
static inline uint16_t tpmsa_crc16_1021(const uint8_t* data, size_t len, uint16_t init) {
    uint16_t rem = init;
    for (size_t i = 0; i < len; i++) {
        rem ^= (uint16_t)data[i] << 8;
        for (int b = 0; b < 8; b++)
            rem = (rem & 0x8000) ? (uint16_t)((rem << 1) ^ 0x1021) : (uint16_t)(rem << 1);
    }
    return rem;
}

// Common plausibility bounds (8-bit CRC8 lets through ~1/256 of noise per seek
// position: we bound pressure/temperature like Ford/Citroen/Toyota).
static inline bool tpmsa_sane(float kpa, int temp) {
    return kpa >= 0.0f && kpa <= 800.0f && temp >= -50 && temp <= 110;
}

// ─────────────────────────────────── BMW ───────────────────────────────────
// rtl_433 tpms_bmw.c : BMW Gen4/Gen5 + Audi Pressure Alert. FSK PCM, s=l=25us,
// Manchester (zerobit coding => manchester_decode then invert). Preamble 0xaa59.
// Payload 11 bytes (BMW) or 8 bytes (Audi, pressure alert).
// Layout (after MC+invert): MM II II II II PP TT F1 F2 F3 CC
//   MM=brand(00 Audi,03 HUF/Beru,23 Schrader,80 Continental,88 Audi)
//   PP*2.45=kPa; TT-52=C; CC=crc8 poly0x2f init0xaa over preceding bytes.
static bool rf_decode_bmw_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 25, 8);
    if (bits.size() < 64) return false;
    // preamble 0xaa 0x59 = 1010101001011001
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), "1010101001011001");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 16;
    uint8_t raw[11];
    uint32_t nbits = tpms_convert_from_line_code(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), "01", "10");
    int len_msg;
    if (nbits >= 88)      len_msg = 11;   // BMW
    else if (nbits >= 64) len_msg = 8;    // Audi Pressure Alert
    else return false;
    if (tpmsx_crc8(raw, len_msg - 1, 0xaa, 0x2f) != raw[len_msg - 1]) return false;
    int brand = raw[0];
    // sanity: known brand (CRC8 is weak) + all-zero reject + bounds
    if (brand != 0x00 && brand != 0x03 && brand != 0x23 && brand != 0x80 && brand != 0x88) return false;
    float kpa = (float)raw[5] * 2.45f;
    int   temp = raw[6] - 52;
    if (!tpmsa_sane(kpa, temp)) return false;
    uint32_t id = ((uint32_t)raw[1] << 24) | ((uint32_t)raw[2] << 16) | ((uint32_t)raw[3] << 8) | raw[4];
    if (id == 0) return false;
    out.serial = id; out.kpa = kpa; out.temp = temp;
    out.btn = (len_msg == 11) ? raw[7] : 0;          // F1 (BMW only)
    out.cnt = (len_msg == 11) ? raw[8] : 0;          // F2 sequence
    out.fix = (uint32_t)brand;                       // vendor brand
    out.Bit = len_msg * 8; out.te = 25;
    uint8_t cp = (uint8_t)(len_msg < 10 ? len_msg : 10);  // raw[] = 10 bytes max
    memcpy(out.raw, raw, cp); out.raw_len = cp;
    out.protocol = (len_msg == 11) ? "BMW" : "Audi";
    out.preset = "2FSKDev476Async";
    return true;
}

// ───────────────────────────────── BMW G3 ──────────────────────────────────
// rtl_433 tpms_bmw_g3.c : BMW Gen2/Gen3. FSK PCM, s=l=52us, Manchester
// DIFFERENTIAL. Preamble 0xcccd. Gen3 = 11 bytes, Gen2 = 10 bytes.
// Layout: II II II II PP TT F1 F2 [F3] CC CC
//   id=b0..b3; PP: kPa=(PP-43)*2.5; TT-40=C; CC=CRC-16 0x1021 init 0x0000.
static bool rf_decode_bmw_g3_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 52, 17);
    if (bits.size() < 160) return false;
    // preamble 0xcc 0xcd = 1100110011001101
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), "1100110011001101");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    uint32_t data_start = off + 16;   // = rtl_433 DM start position (end of preamble)
    if (data_start + 2 >= (uint32_t)bits.size()) return false;
    // Correspondence helper<->rtl_433 bitbuffer_differential_manchester_decode :
    // the helper started at (rtl_start+1) with previous=bits[rtl_start] reproduces
    // EXACTLY rtl_433 (constant half-bit offset, data-independent).
    bool prev = bits[data_start];
    uint8_t raw[11];
    uint32_t nbits = tpms_convert_from_diff_manchester(raw, sizeof(raw), bits, data_start + 1, (uint32_t)bits.size(), prev);
    int msg_len;
    if (nbits >= 88)      msg_len = 11;   // Gen3
    else if (nbits >= 80) msg_len = 10;   // Gen2
    else return false;
    // CRC-16 over msg_len bytes (CRC included) must equal 0
    if (tpmsa_crc16_1021(raw, msg_len, 0x0000) != 0) return false;
    float kpa = (float)(raw[4] - 43) * 2.5f;
    int   temp = raw[5] - 40;
    if (!tpmsa_sane(kpa, temp)) return false;
    uint32_t id = ((uint32_t)raw[0] << 24) | ((uint32_t)raw[1] << 16) | ((uint32_t)raw[2] << 8) | raw[3];
    if (id == 0) return false;
    out.serial = id; out.kpa = kpa; out.temp = temp;
    out.btn = raw[6]; out.cnt = raw[7];
    out.Bit = msg_len * 8; out.te = 52;
    uint8_t cp = (uint8_t)(msg_len < 10 ? msg_len : 10);
    memcpy(out.raw, raw, cp); out.raw_len = cp;
    out.protocol = "BMW"; out.preset = "2FSKDev476Async";
    return true;
}

// ───────────────────────────────── Mercedes ────────────────────────────────
// rtl_433 tpms_mercedes_benz.c : Sprinter 4500. FSK_PULSE_MANCHESTER_ZEROBIT,
// s=l=25us. Decoded preamble 0x002 (12 bits). 10 bytes.
// Layout: ST II II II II PP TT CC FF XX
//   ST=state(0x83 stopped / 0xa3 moving); PP/2.75=PSI; TT-51=C;
//   CC=counter&flags; XX=crc8 poly0x2f init0xaa over the 9 preceding bytes.
// The ZEROBIT slicer already decodes Manchester: we redo it in line_code on the
// raw bitmap (falling edge=1 => "10", rising=0 => "01").
// Decoded preamble "...00000010" -> raw "0101010101011001"; data right after.
static bool rf_decode_mercedes_benz_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 25, 8);
    if (bits.size() < 160) return false;
    // tail of decoded preamble 0x002: "00000010" -> raw "01 01 01 01 01 01 10 01"
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), "0101010101011001");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 16;
    uint8_t raw[10];
    if (tpms_convert_from_line_code(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), "01", "10") < 80) return false;
    if (tpmsx_crc8(raw, 9, 0xaa, 0x2f) != raw[9]) return false;
    // sanity rtl_433: expected state byte 0x83 or 0xa3
    if (raw[0] != 0x83 && raw[0] != 0xa3) return false;
    float psi = (float)raw[5] / 2.75f;
    float kpa = psi * 6.89476f;
    int   temp = raw[6] - 51;
    if (!tpmsa_sane(kpa, temp)) return false;
    uint32_t id = ((uint32_t)raw[1] << 24) | ((uint32_t)raw[2] << 16) | ((uint32_t)raw[3] << 8) | raw[4];
    if (id == 0) return false;
    out.serial = id; out.kpa = kpa; out.temp = temp;
    out.cnt = (uint16_t)(raw[7] & 0x1f); out.btn = raw[8];
    out.Bit = 80; out.te = 25;
    memcpy(out.raw, raw, sizeof(raw)); out.raw_len = sizeof(raw);
    out.protocol = "Mercedes"; out.preset = "2FSKDev476Async";
    return true;
}

// ───────────────────────────────── Porsche ─────────────────────────────────
// rtl_433 tpms_porsche.c : Boxster/Cayman (Typ 987). FSK PCM, s=l=52us,
// Manchester DIFFERENTIAL. Preamble {30}ccccccca (= "0011" repeated side bitmap).
// 10 bytes. Layout : II II II II PP TT SS SS CC CC
//   id=b0..b3 ; kPa = PP*5/2-100 (entier) ; TT-40=°C ; CC=CRC-16 0x1021 init 0xffff.
// rtl_433 loops its preamble search (bitpos+=2); on real captures the
// "terminator" of the preamble coincides with data (no literal 0x..32).
// We anchor on the preamble RUN "0011" then sweep the data start
// validating by CRC-16 (strong: false positive ~1/65536), faithful to the rtl_433 loop.
static bool rf_decode_porsche_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 52, 17);
    if (bits.size() < 160) return false;
    uint32_t bsz = (uint32_t)bits.size();
    // ancre on the run de preamble "0011"x4 (= domaine 0x33, like rtl_433)
    uint32_t anchor = tpms_bitmap_seek_bits(bits, 0, bsz, "0011001100110011");
    if (anchor == TPMS_SEEK_NOT_FOUND) return false;
    // sweep candidate DM start (end of preamble + start of data) and validate by CRC
    uint8_t raw[10];
    bool found = false;
    uint32_t scan_end = anchor + 56; if (scan_end + 2 >= bsz) scan_end = (bsz >= 2) ? bsz - 2 : 0;
    for (uint32_t ds = anchor; ds <= scan_end; ds++) {
        bool prev = bits[ds];         // principle : helper@(rtl_start+1), previous=bits[rtl_start]
        if (tpms_convert_from_diff_manchester(raw, sizeof(raw), bits, ds + 1, bsz, prev) < 80) continue;
        if (tpmsa_crc16_1021(raw, 10, 0xffff) == 0) { found = true; break; }
    }
    if (!found) return false;
    int pressure = raw[4];
    int kpa_i = pressure * 5 / 2 - 100;          // rtl_433 integer formula
    int temp  = raw[5] - 40;
    float kpa = (float)kpa_i;
    if (!tpmsa_sane(kpa, temp)) return false;
    uint32_t id = ((uint32_t)raw[0] << 24) | ((uint32_t)raw[1] << 16) | ((uint32_t)raw[2] << 8) | raw[3];
    if (id == 0) return false;
    out.serial = id; out.kpa = kpa; out.temp = temp;
    out.cnt = (uint16_t)(((uint16_t)raw[6] << 8) | raw[7]);   // flags/status
    out.Bit = 80; out.te = 52;
    memcpy(out.raw, raw, sizeof(raw)); out.raw_len = sizeof(raw);
    out.protocol = "Porsche"; out.preset = "2FSKDev476Async";
    return true;
}

// ─────────────────────────────── Hyundai VDO ───────────────────────────────
// rtl_433 tpms_hyundai_vdo.c : capteurs Continental/VDO (Hyundai i30 etc.).
// FSK PCM, s=l=52us, Manchester. Raw preamble 55 55 55 56 (rtl_433 inverts the
// buffer then cherche aa aa aa a9 ; side bitmap non-inverted on cherche 55..56).
// 10 bytes. Layout : UU IIII IIII FR PP TT BB CC
//   UU=state ; id=b1..b4 ; F=flags R=repeat ; PP*1.375=kPa ; TT-50=°C ; BB=batt ;
//   CC=crc8 poly0x07 init0xaa over the 9 bytes preceding (UU inclus).
static bool rf_decode_hyundai_vdo_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 52, 17);
    if (bits.size() < 160) return false;
    // preamble 55 55 55 56 = 01010101 01010101 01010101 01010110
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(),
        "01010101010101010101010101010110");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 32;
    uint8_t raw[10];
    if (tpms_convert_from_line_code(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), "01", "10") < 80) return false;
    if (tpmsx_crc8(raw, 9, 0xaa, 0x07) != raw[9]) return false;
    // sanity (note de l'auteur rtl_433) : pressure nulle = quasi impossible -> bruit
    if (raw[6] == 0) return false;
    float kpa = (float)raw[6] * 1.375f;
    int   temp = raw[7] - 50;
    if (!tpmsa_sane(kpa, temp)) return false;
    uint32_t id = ((uint32_t)raw[1] << 24) | ((uint32_t)raw[2] << 16) | ((uint32_t)raw[3] << 8) | raw[4];
    if (id == 0) return false;
    out.serial = id; out.kpa = kpa; out.temp = temp;
    out.btn = raw[0];                    // state UU
    out.cnt = (uint16_t)(raw[5] & 0x0f); // repeat
    out.fix = (uint32_t)raw[8];          // batterie ?
    out.Bit = 80; out.te = 52;
    memcpy(out.raw, raw, sizeof(raw)); out.raw_len = sizeof(raw);
    out.protocol = "Hyundai"; out.preset = "2FSKDev476Async";
    return true;
}

// ─────────────────────────────── Sefis M3 ──────────────────────────────────
// rtl_433 tpms_sefis_m3.c : Sefis M3 / Careud / Sykik SRTP300 (Infineon SP400).
// FSK PCM, s=l=52us, Manchester (IEEE 802.3) + XOR 0xff par byte. Preamble 0xaa
// long + mot de synchro brut {0x66,0x99,0x96,0xa6} (32 bits, = 0x5a9d decoded).
// Payload 9 bytes: B0..B6 + CRC16. CRC-16 0x1021 init 0x0000 over B0..B6.
// Pressure : page = {7:0,4:1,5:2,2:3}[B4>>5], code=page<<13|(B4&0x1f)<<8|B5,
//            kPa=(code-0x0e00)/102.4. Temperature : 14 + ((B2+B5)&0x0f).
// Pas d'ID capteur stable identified (cf. rtl_433) : on expose B0..B3 like pseudo-id.
static bool rf_decode_sefis_m3_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 52, 17);
    if (bits.size() < 160) return false;
    // sync brut 0x66 0x99 0x96 0xa6
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(),
        "01100110" "10011001" "10010110" "10100110");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 32;
    uint8_t raw[9];
    if (tpms_convert_from_line_code(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), "01", "10") < 72) return false;
    uint16_t crc = tpmsa_crc16_1021(raw, 7, 0x0000);
    if (crc != (uint16_t)(((uint16_t)raw[7] << 8) | raw[8])) return false;
    // pressure : page non sequential
    int page = -1;
    switch (raw[4] >> 5) { case 7: page = 0; break; case 4: page = 1; break;
                           case 5: page = 2; break; case 2: page = 3; break; }
    float kpa = 0.0f;
    if (page >= 0) {
        int code = (page << 13) | ((raw[4] & 0x1f) << 8) | raw[5];
        kpa = (float)(code - 0x0e00) / 102.4f;
        if (kpa < 0.0f) kpa = 0.0f;
    }
    int temp = 14 + (((raw[2] + raw[5]) & 0xff) & 0x0f);
    if (!tpmsa_sane(kpa, temp)) return false;
    // sanity all-zero (CRC16 already strong, but we reject the null frame)
    bool allzero = true;
    for (int i = 0; i < 7; i++) if (raw[i]) { allzero = false; break; }
    if (allzero) return false;
    uint32_t pseudo_id = ((uint32_t)raw[0] << 24) | ((uint32_t)raw[1] << 16) | ((uint32_t)raw[2] << 8) | raw[3];
    out.serial = pseudo_id; out.kpa = kpa; out.temp = temp;
    out.cnt = (uint16_t)(page >= 0 ? page : 0);
    out.Bit = 72; out.te = 52;
    memcpy(out.raw, raw, sizeof(raw)); out.raw_len = sizeof(raw);
    out.protocol = "Sefis"; out.preset = "2FSKDev476Async";
    return true;
}


// ---- batchB.inc ----
// ============================================================================
//  batchB.inc — Decoders TPMS batch B (OEM US / JDM)
// ----------------------------------------------------------------------------
//  Ported from rtl_433 (src/devices/tpms_*.c). To include in tpms_multi.h: this
//  file uses ONLY the helpers already defined there (tpms_durations_to_bitmap,
//  tpms_bitmap_seek_bits, tpms_convert_from_line_code, tpms_convert_from_diff_manchester,
//  tpmsx_crc8) + struct RfCodes/TpmsCode. No redefinition, no #include,
//  no dispatcher.
//
//  Pipeline (identical to the existing decoders):
//    signed durations (us) -> bitmap oversampled at te -> seek preamble/sync
//    -> line-code Manchester -> CRC/checksum -> sanity -> fill out.
//
//  MANCHESTER CORRESPONDENCE (verified against bitbuffer.c + pulse_slicer.c rtl_433):
//    bitbuffer_manchester_decode() emits the 2nd bit of each raw pair:
//       raw "01" -> 1, raw "10" -> 0.
//    tpms_convert_from_line_code(..., zero="01", one="10"): "01"->0, "10"->1
//    (the exact inverse). Hence, depending on what rtl_433 does around decode:
//      - invert BEFORE then manchester_decode (Citroen/Jeep): net "01"->0,"10"->1
//            => line_code("01","10")          [= default, like Citroen parent]
//      - manchester_decode THEN invert result (Nissan): same net "01"->0,"10"->1
//            => line_code("01","10")
//      - manchester_decode WITHOUT invert (Honda, Kia): raw "01"->1,"10"->0
//            => must INVERT the patterns => line_code(zero="10", one="01")
//      - OOK/FSK _MANCHESTER_ZEROBIT (GM, TRW): pulse_slicer zerobit =>
//            rising edge mid-cell = 0 (raw "01"), falling = 1 (raw "10")
//            => line_code("01","10")          [= default, like Schrader parent]
//
//  CRC: tpmsx_crc8(data,len,init,poly) == rtl_433 crc8(data,len,poly,init).
//    - Honda / TRW: CRC-8/SMBUS poly 0x07 init 0x00  -> tpmsx_crc8(.,.,0x00,0x07)
//    - Kia        : CRC-8       poly 0x07 init 0x76  -> tpmsx_crc8(.,.,0x76,0x07)
//    Weak checksums (sum/XOR/2-bit) -> dedicated helper + strong plausibility
//    bounds (GM sum-8, Jeep XOR-8, Nissan sum-2-bit).
//
//  Presets aligned with parent file: FSK -> "2FSKDev238Async",
//  OOK -> "Ook270Async".
// ============================================================================

// Common plausibility bounds (rejects noise that passes a weak checksum).
static inline bool tpmsb_sane(float kpa, int temp) {
    return kpa >= 0.0f && kpa <= 900.0f && temp >= -50 && temp <= 150;
}

// ─────────────────────────────────── GM ────────────────────────────────────
// rtl_433 tpms_gm.c : "GM-Aftermarket". OOK_PULSE_MANCHESTER_ZEROBIT, s=120us,
// 130 bits. Preamble = 6 bytes 0x00 (48 data bits, NO sync word),
// then flags(2) id(5) pressure(1) temperature(1) checksum(1).
// Checksum = sum(bytes 6..14) mod 256 == byte 15 (WEAK: 8 bits).
//
// Porting specificity: NO distinctive sync behind the null preamble.
// In zerobit coding each data "0" = raw cell "01", so the preamble is raw
// "0101..." (pure alternation). We search for a long alternation: the FIRST
// "0101..." after idle (idle = low level = "000...") necessarily lands on the
// cell boundary of the 1st preamble cell (provable: a window starting on an
// idle 0 would give "00.." which does not match "01"). We decode 130 cells
// FROM that point. Guards against bad alignment: (a) bytes 0..5 == 0 (48 bits),
// (b) checksum, (c) non-zero, (d) bounds. A 1/2-cell offset inverts all bits
// (bytes 0..5 != 0 -> rejected); a 1-cell offset breaks byte alignment
// (checksum -> rejected).
static bool rf_decode_gm_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 120, 40);
    if (bits.size() < 260) return false;
    // 24 bits = 12 preamble cells (out of 48 available) -> locks cell phase
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), "010101010101010101010101");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    uint8_t raw[17] = {0};
    // decode from the START of the preamble (the 48 null bits are part of the frame)
    if (tpms_convert_from_line_code(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), "01", "10") < 128) return false;
    // preamble: 6 null bytes
    for (int i = 0; i < 6; i++) if (raw[i] != 0) return false;
    // checksum sum-8 over bytes 6..14 == byte 15
    uint8_t sum = 0; int all_zero = 1;
    for (int i = 6; i < 15; i++) { sum += raw[i]; all_zero &= (raw[i] == 0); }
    if (sum != raw[15]) return false;
    if (all_zero && raw[15] == 0) return false;   // null frame (trivially passes checksum)
    int flags = (raw[6] << 8) | raw[7];
    float kpa = (float)raw[13] * 2.75f;            // rtl_433: pressure_raw * 2.75 (already kPa)
    int temp = raw[14] - 60;
    if (!tpmsb_sane(kpa, temp)) return false;
    // id 40 bits (b8..b12): serial 32 bits = low bytes, key = full id
    uint64_t id64 = ((uint64_t)raw[8] << 32) | ((uint64_t)raw[9] << 24) | ((uint64_t)raw[10] << 16) | ((uint64_t)raw[11] << 8) | raw[12];
    out.key = id64;
    out.serial = ((uint32_t)raw[9] << 24) | ((uint32_t)raw[10] << 16) | ((uint32_t)raw[11] << 8) | raw[12];
    out.kpa = kpa; out.temp = temp;
    out.fix = (uint32_t)(((flags >> 5) & 1) ? 0 : 1);   // battery_ok (bit5 = low batt)
    out.Bit = 130; out.te = 120;
    // out.raw only holds 10 bytes: we store the payload (bytes 6..15)
    memcpy(out.raw, &raw[6], 10); out.raw_len = 10;
    out.protocol = "GM"; out.preset = "Ook270Async";
    return true;
}

// ────────────────────────────────── Honda ──────────────────────────────────
// rtl_433 tpms_honda.c : "Honda-TRW" (PPA-GF33). FSK_PULSE_PCM, s=l=50us, IEEE
// 802.3 Manchester (bitbuffer_manchester_decode WITHOUT invert). Raw marker
// 0xda 0xe3 0x54 (23 bits, pre-Manchester) then 8 bytes Manchester (128 raw bits).
// Layout: PP TT IIIIIIII FF CC. CRC-8/SMBUS (poly 0x07, init 0x00) over bytes 0..6.
// Manchester WITHOUT invert => line_code(zero="10", one="01").
static bool rf_decode_honda_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 50, 16);
    if (bits.size() < 151) return false;
    // 23 raw marker bits: 0xda 0xe3 + 7 bits of 0x54
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), "11011010" "11100011" "0101010");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 23;
    uint8_t raw[8];
    if (tpms_convert_from_line_code(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), "10", "01") < 64) return false;
    if (tpmsx_crc8(raw, 7, 0x00, 0x07) != raw[7]) return false;   // CRC-8/SMBUS strong
    int pressure_raw = raw[0];
    // overlap TRW GQ4-44T: non-zero pressure < 10 PSI (raw<50) rejected (cf rtl_433)
    if (pressure_raw > 0 && pressure_raw < 50) return false;
    float kpa = (float)pressure_raw * 0.2f * 6.89476f;   // 0.2 PSI/step -> kPa
    int temp = raw[1] - 50;
    if (!tpmsb_sane(kpa, temp)) return false;
    bool allzero = true; for (int i = 0; i < 8; i++) if (raw[i]) { allzero = false; break; }
    if (allzero) return false;
    uint32_t id = ((uint32_t)raw[2] << 24) | ((uint32_t)raw[3] << 16) | ((uint32_t)raw[4] << 8) | raw[5];
    out.serial = id; out.btn = raw[6];   // flags (0xe1 when stopped)
    out.kpa = kpa; out.temp = temp; out.Bit = 64; out.te = 50;
    memcpy(out.raw, raw, sizeof(raw)); out.raw_len = sizeof(raw);
    out.protocol = "Honda"; out.preset = "2FSKDev238Async";
    return true;
}

// ─────────────────────────────────── Kia ───────────────────────────────────
// rtl_433 tpms_kia.c : "Kia" (Rio UB III / Hyundai). FSK_PULSE_PCM, s=l=50us,
// Manchester WITHOUT invert. Preamble 0xed 0x71 (16 bits bruts), then 154-16=138
// raw Manchester bits = 69 data bits (8 bytes + 5 CRC bits).
// Layout (nibbles): a pppppppp tttttttt iiiiiiii(32) dddddddd ccccc.
// CRC: poly 0x07 init 0x76 over bytes 0..7, whose 5 MSBs are compared to
// byte 8 padded with 000 (the sensor only emits 5 CRC bits).
// Manchester WITHOUT invert => line_code(zero="10", one="01").
//
// QUIRK faithful to rtl_433: the comparison is `crc8(b,8) == (b[8] & ~0x7)`, i.e.
// an 8-bit equality where the 3 LSBs are 0 -> in practice only accepts frames
// whose computed CRC ends in 000. This is the literal behavior of rtl_433
// (decoder acknowledged as imperfect by its author), reproduced as-is.
static bool rf_decode_kia_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 50, 16);
    if (bits.size() < 154) return false;
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), "11101101" "01110001");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 16;
    uint8_t raw[9] = {0};
    uint32_t nb = tpms_convert_from_line_code(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), "10", "01");
    if (nb < 69) return false;   // 8 bytes + 5 CRC bits
    // byte 8 contains only (nb-64) bits, right-aligned by the helper;
    // rtl_433 wants them left-aligned (MSB) -> we realign.
    int kbits = (int)nb - 64; if (kbits > 8) kbits = 8;
    uint8_t b8 = (uint8_t)((raw[8] << (8 - kbits)) & 0xF8);
    if (tpmsx_crc8(raw, 8, 0x76, 0x07) != b8) return false;
    // rtl_433 assigns these two values to uint8_t -> truncated to 8 bits: we
    // mask, otherwise raw[1]<<4 (int) overflows beyond 255 and corrupts pressure/temp.
    int pressure = ((raw[0] << 4) | (raw[1] >> 4)) & 0xFF;  // 8 bits straddling
    int temperature = ((raw[1] << 4) | (raw[2] >> 4)) & 0xFF;
    float kpa = (float)pressure / 5.0f * 6.89476f;          // PSI*5 -> PSI -> kPa
    int temp = temperature - 50;
    if (!tpmsb_sane(kpa, temp)) return false;
    bool allzero = true; for (int i = 0; i < 9; i++) if (raw[i]) { allzero = false; break; }
    if (allzero) return false;
    uint32_t id = ((uint32_t)raw[2] << 28) | ((uint32_t)raw[3] << 20) | ((uint32_t)raw[4] << 12) | ((uint32_t)raw[5] << 4) | (raw[6] >> 4);
    out.serial = id; out.kpa = kpa; out.temp = temp; out.Bit = 69; out.te = 50;
    memcpy(out.raw, raw, sizeof(raw)); out.raw_len = 9;
    out.protocol = "Kia"; out.preset = "2FSKDev238Async";
    return true;
}

// ────────────────────────────────── Nissan ─────────────────────────────────
// rtl_433 tpms_nissan.c : "Nissan". FSK_PULSE_PCM, s=l=120us (marked TODO/incertain
// in rtl_433; reproduced literally), Manchester then INVERT result.
// Raw preamble 0xf5 0x55 0x55 0x55 0xe (36 bits), then 37 data bits.
// Layout: MODE:3 ID:24 (PSI+3)*4:8 UNK:2. No temperature.
// manchester_decode THEN invert => net "01"->0,"10"->1 => line_code("01","10").
// Checksum "sum2N" 2 bits (VERY weak): strong plausibility + non-zero id required.
static uint8_t tpms_nissan_chk(const uint8_t* b) {   // exact copy from rtl_433
    uint8_t chk = 0;
    for (int i = 0; i < 4; i++) {
        chk += b[i] >> 7;
        chk += b[i] >> 5;
        chk += b[i] >> 3;
        chk += b[i] >> 1;
        chk += (uint8_t)(b[i] << 1);
    }
    chk += b[4] >> 7;
    chk += b[4] >> 5;
    chk += b[4] >> 3;
    return ~chk & 0x03;   // valide quand == 0
}
static bool rf_decode_nissan_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 120, 40);
    if (bits.size() < 110) return false;
    // preamble 36 bits : 0xf5 0x55 0x55 0x55 0xe
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(),
        "11110101" "01010101" "01010101" "01010101" "1110");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 36;
    uint8_t raw[5] = {0};
    uint32_t nb = tpms_convert_from_line_code(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), "01", "10");
    if (nb < 37) return false;
    // byte 4 = partial (5 useful bits): the helper right-aligns them, but
    // rtl_433 (MSB-first Manchester packing in a byte) has them left-aligned
    // (bits 7..3); all fields (checksum, pressure) read the MSBs
    // -> we realign left before any read.
    int lb = (int)nb - 32; if (lb > 0 && lb < 8) raw[4] = (uint8_t)(raw[4] << (8 - lb));
    if (tpms_nissan_chk(raw) != 0) return false;
    int mode = raw[0] >> 5;
    uint32_t id = ((uint32_t)(raw[0] & 0x1F) << 19) | ((uint32_t)raw[1] << 11) | ((uint32_t)raw[2] << 3) | (raw[3] >> 5);
    int pressure_raw = ((raw[3] & 0x1F) << 3) | (raw[4] >> 5);
    float psi = (float)pressure_raw / 4.0f - 3.0f;
    float kpa = psi * 6.89476f;
    // sum2N = 2 bits -> strict plausibility: non-zero id, non-constant frame, bounded pressure
    if (id == 0) return false;
    if (kpa < 0.0f || kpa > 700.0f) return false;
    bool alleq = true; for (int i = 1; i < 5; i++) if (raw[i] != raw[0]) { alleq = false; break; }
    if (alleq) return false;
    out.serial = id; out.btn = (uint8_t)mode;
    out.kpa = kpa; out.temp = 0; out.Bit = 37; out.te = 120;
    memcpy(out.raw, raw, sizeof(raw)); out.raw_len = sizeof(raw);
    out.protocol = "Nissan"; out.preset = "2FSKDev238Async";
    return true;
}

// ─────────────────────────────────── Jeep ──────────────────────────────────
// rtl_433 tpms_jeep.c: "Jeep" (Continental). FSK_PULSE_PCM, s=l=52us. Format,
// alignment, Manchester and XOR IDENTICAL to Citroen (same preamble 0x5556, same
// byte layout, same XOR checksum); ONLY difference: pressure = Citroen*2
// (i.e. raw * 2.728 kPa instead of 1.364). We copy the Citroen decoder from
// the parent file exactly (invert BEFORE manchester => line_code("01","10")).
// Layout: UU IIIIIIII FR PP TT BB CC. XOR(bytes 1..9) == 0 (WEAK).
static bool rf_decode_jeep_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 52, 18);
    if (bits.size() < 80) return false;
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), "01010101010101010");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 17;
    uint8_t raw[10];
    if (tpms_convert_from_line_code(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), "01", "10") < 80) return false;
    uint8_t crc = 0; for (int j = 1; j < 10; j++) crc ^= raw[j];
    if (crc != 0) return false;
    // sanity non-zero pressure/temperature (like rtl_433 jeep/citroen): XOR weak
    if (raw[6] == 0 || raw[7] == 0) return false;
    int repeat = raw[5] & 0xf;
    float kpa = (float)raw[6] * 2.728f;   // Jeep: double of Citroen
    int temp = raw[7] - 50; int battery = raw[8];
    if (!tpmsb_sane(kpa, temp)) return false;
    uint32_t id = ((uint32_t)raw[1] << 24) | ((uint32_t)raw[2] << 16) | ((uint32_t)raw[3] << 8) | raw[4];
    out.serial = id; out.cnt = (uint16_t)repeat; out.fix = (uint32_t)battery;
    out.btn = (uint8_t)(raw[5] >> 4);   // flags
    out.kpa = kpa; out.temp = temp; out.Bit = 80; out.te = 52;
    memcpy(out.raw, raw, sizeof(raw)); out.raw_len = sizeof(raw);
    out.protocol = "Jeep"; out.preset = "2FSKDev238Async";
    return true;
}

// ─────────────────────────────── TRW (common) ──────────────────────────────
// rtl_433 tpms_trw.c: "TRW" (GQ4-70T, Chrysler 2014-2022). TWO variants
// OOK_PULSE_MANCHESTER_ZEROBIT and FSK_PULSE_MANCHESTER_ZEROBIT, s=l=52us, only the
// preamble changes (decoded: 0x0001 OOK, 0x7fff FSK; 16 bits). 11 useful bytes.
// Layout: MM IIIIIIII FN PP TT SS CC X. CRC-8/SMBUS poly 0x07 init 0x00 over 0..8
// (byte 9 = CRC) => crc8(b,10)==0. Pressure = raw*0.4 PSI (doc "scale 2.5" =
// raw = PSI*2.5, consistent). Temperature offset 50. zerobit => line_code("01","10").
// Both variants decode identically after the preamble -> factored out.
// NB: out.raw (10 B) only stores bytes 0..9 (the 11th, OEM/clone nibble, omitted).
static bool trw_decode_common(const std::vector<int>& durations, RfCodes& out,
                              const char* preamble_raw, const char* preset) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 52, 18);
    if (bits.size() < 190) return false;   // 16 preamb + 88 data = 104 bits decoded -> ~208 bruts
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), preamble_raw);
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 32;   // 16 bits de preamble decoded = 32 bits bruts
    uint8_t raw[11] = {0};
    if (tpms_convert_from_line_code(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), "01", "10") < 80) return false;
    if (tpmsx_crc8(raw, 10, 0x00, 0x07) != 0) return false;   // CRC-8/SMBUS sur bytes 0..9, strong
    float kpa = (float)raw[6] * 0.4f * 6.89476f;   // 0.4 PSI/step -> kPa
    int temp = raw[7] - 50;
    if (!tpmsb_sane(kpa, temp)) return false;
    bool allzero = true; for (int i = 0; i < 10; i++) if (raw[i]) { allzero = false; break; }
    if (allzero) return false;
    uint32_t id = ((uint32_t)raw[1] << 24) | ((uint32_t)raw[2] << 16) | ((uint32_t)raw[3] << 8) | raw[4];
    out.serial = id;
    out.btn = (uint8_t)(raw[5] >> 4);    // flags status (6/9 = alerte pressure)
    out.cnt = (uint16_t)(raw[5] & 0x0f); // seq num
    out.fix = (uint32_t)raw[8];          // motion_flags (0x0e = parked)
    out.kpa = kpa; out.temp = temp; out.Bit = 88; out.te = 52;
    memcpy(out.raw, raw, 10); out.raw_len = 10;
    out.protocol = "TRW"; out.preset = preset;
    return true;
}
// TRW OOK : preamble decoded 0x0001 = 15 "0" + un "1" -> brut 15x"01" + "10".
static bool rf_decode_trw_ook_tpms(const std::vector<int>& durations, RfCodes& out) {
    return trw_decode_common(durations, out,
        "01010101010101010101010101010110", "Ook270Async");
}
// TRW FSK : preamble decoded 0x7fff = un "0" + 15 "1" -> brut "01" + 15x"10".
static bool rf_decode_trw_fsk_tpms(const std::vector<int>& durations, RfCodes& out) {
    return trw_decode_common(durations, out,
        "01101010101010101010101010101010", "2FSKDev238Async");
}


// ---- batchC.inc ----
// ============================================================================
//  batchC.inc — Decoders TPMS ported from rtl_433 (batch C : EU / PSA / misc OEM)
// ----------------------------------------------------------------------------
//  To #include AFTER src/tpms_multi.h (reuses its helpers + struct TpmsCode/
//  RfCodes; no #include, no redefinition, no dispatcher here).
//
//  Sources rtl_433:
//    tpms_renault_0435r.c, tpms_abarth124.c, tpms_elantra2012.c,
//    tpms_pmv107j.c, tpms_ave.c, tpms_truck.c
//
//  Conventions (verified by bit-exact simulation against rtl_433 bitbuffer.c,
//  cf. note below):
//   - durbuf = signed edge durations (positive=high, negative=low); te = Manchester
//     half-bit us (= rtl_433 short_width); delta ~ te/3 (unused by the helper).
//   - The oversampled bitmap (te=short_width) == raw NON-inverted stream from rtl_433.
//   - rtl_433 bitbuffer_manchester_decode emits bit2. Decoders that call
//     bitbuffer_invert BEFORE (Renault0435R, Abarth, Truck): on the raw non-inverted
//     stream this is equivalent to line-code "01"->0 / "10"->1 (identical to the
//     existing decoders in tpms_multi.h). Those WITHOUT invert (Elantra): "10"->0 / "01"->1.
//   - bitbuffer_differential_manchester_decode (PMV-107J, AVE) encodes DATA on the
//     MEDIAN transition; the helper tpms_convert_from_diff_manchester reads it on the
//     BOUNDARY transition. The two alignments are shifted by half a bit: so we start
//     the helper at (preamble_end + 1) with previous = bits[preamble_end].
//     (Proven: helper(offset=p+1, previous=sample[p]) == rtl steady-state(ipos=p).)
//   - CRC/checksum/offsets/scales copied literally from rtl_433; pressure in
//     kPa, temperature in C.
// ============================================================================

// CRC-16/CCITT-FALSE (poly 0x1021, init 0xffff, MSB-first, non reflected) — requis par
// le variant Q85 d'Abarth ; non couvert par tpmsx_crc8. Nom prefixed marque (anti-collision).
static inline uint16_t tpms_abarth_crc16_ccitt(const uint8_t* data, size_t len) {
    uint16_t crc = 0xffff;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint16_t)data[i] << 8;
        for (int j = 0; j < 8; j++)
            crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
    }
    return crc;
}

// ── Renault 0435R / VDO S180052064Z (FSK, 52µs, 9 bytes Manchester, XOR-8) ──
// rtl_433 tpms_renault_0435r.c : invert + preamble aa a9 (brut 55 56), 72 bits data,
// Manchester (emits bit2 sur flux inverted == line-code "01"->0 / "10"->1 sur brut).
// Layout nibbles : II II II fx PP TT AA CC tt (P=4/3 kPa, T offset -50, tt=has_tick+tick).
// XOR-8 weak -> on ajoute la sanity rtl sur l'byte de comptage + id non nul + borne temp.
static bool rf_decode_renault_0435r_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 52, 18);
    if (bits.size() < 160) return false;
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), "0101010101010110");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 16;
    uint8_t raw[9];
    if (tpms_convert_from_line_code(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), "01", "10") < 72) return false;
    uint8_t x = 0; for (int j = 0; j < 9; j++) x ^= raw[j];
    if (x != 0) return false;
    // rtl_433 : sanity sur l'byte mesure raw[8] (has_tick=bit7, tick=bits0-6) — filtre le XOR weak
    uint8_t has_tick = raw[8] >> 7; uint8_t tick = raw[8] & 0x7f;
    if (raw[8] && (!has_tick || tick > 30)) return false;
    if (!raw[0] && !raw[1] && !raw[2]) return false;         // id 24-bit non nul
    int temp = (int)raw[5] - 50;
    if (temp < -50 || temp > 125) return false;
    float kpa = (float)raw[4] / 0.75f;                       // 4/3 kPa per increment
    uint32_t id_val = ((uint32_t)raw[0] << 16) | ((uint32_t)raw[1] << 8) | raw[2];
    out.serial = id_val; out.btn = raw[3]; out.cnt = (uint16_t)tick;
    out.kpa = kpa; out.temp = temp; out.Bit = 72; out.te = 52;
    memcpy(out.raw, raw, sizeof(raw)); out.raw_len = sizeof(raw);
    out.protocol = "Renault-0435R"; out.preset = "2FSKDev238Async";
    return true;
}

// ── VDO TG1C (Abarth 124 Spider / Fiat / Mazda MX-5) + Shenzhen EGQ Q85 (FSK, 52µs) ──
// rtl_433 tpms_abarth124.c : invert + preamble aa aa a9 (brut 55 55 56), Manchester.
//   TG1C : 72 bits, XOR-8 sur 9 bytes == 0, temp -50 (°C), pressure * 1.38 kPa.
//   Q85  : 96 bits, XOR-8 sur 9 bytes == 0 + CRC16/CCITT-FALSE sur 10 bytes (LE),
//          temp -55 (°C), pressure * 3 kPa.
// XOR-8 weak -> plausible temperature bounds (per type, documented ranges) + non-zero id.
static bool rf_decode_abarth124_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 52, 18);
    if (bits.size() < 168) return false;
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), "010101010101010101010110");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 24;
    uint8_t raw[12];
    uint32_t nbits = tpms_convert_from_line_code(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), "01", "10");
    if (nbits < 72) return false;
    uint8_t x = 0; for (int j = 0; j < 9; j++) x ^= raw[j];
    if (x != 0) return false;
    if (!raw[0] && !raw[1] && !raw[2] && !raw[3]) return false;   // id 32-bit non nul
    int press_raw = raw[5]; int temp_raw = raw[6];
    bool is_q85 = false;
    if (nbits >= 96) {
        uint16_t crc_le = (uint16_t)((raw[11] << 8) | raw[10]);
        if (tpms_abarth_crc16_ccitt(raw, 10) == crc_le) is_q85 = true;
    }
    float kpa; int temp;
    if (is_q85) {
        temp = temp_raw - 55; if (temp < -20 || temp > 80) return false;
        kpa = (float)press_raw * 3.0f;
        out.Bit = 96; out.protocol = "Abarth-Q85";
    } else {
        temp = temp_raw - 50; if (temp < -50 || temp > 125) return false;
        kpa = (float)press_raw * 1.38f;
        out.Bit = 72; out.protocol = "Abarth-124";
    }
    out.serial = ((uint32_t)raw[0] << 24) | ((uint32_t)raw[1] << 16) | ((uint32_t)raw[2] << 8) | raw[3];
    out.btn = raw[7];                     // status
    out.kpa = kpa; out.temp = temp; out.te = 52;
    uint8_t n = is_q85 ? 10 : 9;          // out.raw[] = 10 bytes : Q85 truncated (CRC16 omis)
    memcpy(out.raw, raw, n); out.raw_len = n;
    out.preset = "2FSKDev238Async";
    return true;
}

// ── Hyundai Elantra 2012 / Honda Civic (TRW GQ4-44T, FSK ~49µs, Manchester, CRC-8) ──
// rtl_433 tpms_elantra2012.c : PAS d'invert, preamble 0x7155, 64 bits data.
// Manchester emits bit2 sur flux brut (non inverted) == line-code "10"->0 / "01"->1.
// Layout : PP TT IDID IDID FF CC (P offset +60 kPa, T offset -50, CRC-8 poly 0x07 init 0).
static bool rf_decode_elantra2012_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 49, 16);
    if (bits.size() < 144) return false;
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), "0111000101010101");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 16;
    uint8_t raw[8];
    if (tpms_convert_from_line_code(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), "10", "01") < 64) return false;
    if (tpmsx_crc8(raw, 8, 0x00, 0x07) != 0) return false;        // CRC-8 poly 0x07 init 0x00
    if (!raw[2] && !raw[3] && !raw[4] && !raw[5]) return false;   // id 32-bit non nul
    int pressure = (int)raw[0] + 60; int temp = (int)raw[1] - 50;
    if (temp < -50 || temp > 125) return false;
    out.serial = ((uint32_t)raw[2] << 24) | ((uint32_t)raw[3] << 16) | ((uint32_t)raw[4] << 8) | raw[5];
    out.btn = raw[6];                                   // flags
    out.fix = (uint32_t)(((raw[6] & 0x02) >> 1) ? 0 : 1);   // battery_ok (bit battery_low inverted)
    out.cnt = (uint16_t)(raw[6] & 0x01);                // triggered
    out.kpa = (float)pressure; out.temp = temp; out.Bit = 64; out.te = 49;
    memcpy(out.raw, raw, sizeof(raw)); out.raw_len = sizeof(raw);
    out.protocol = "Elantra2012"; out.preset = "2FSKDev238Async";
    return true;
}

// ── Pacific PMV-107J (Toyota, 315 MHz, FSK 100µs, Manchester differential, CRC-8 0x13) ──
// rtl_433 tpms_pmv107j.c : PAS d'invert, preamble 111110 (0xf8/6b), 66+ bits data.
// Tampon realigned en prefixing 6 bits at 0 -> b[0]=2 premiers bits, b[1..8]=64 following.
// Diff-manch : on starts le helper at (fin_preamble+1), previous = bits[fin_preamble].
// Fort : CRC-8 + redondance pressure invertede (p1 == p2^0xff).
// NB : 315 MHz / 100µs — requires un preset RX adapted at ce timing (pas le FSK 52µs).
static bool rf_decode_pmv107j_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 100, 33);
    if (bits.size() < 139) return false;
    uint32_t base = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), "111110");
    if (base == TPMS_SEEK_NOT_FOUND) return false;
    uint32_t off0 = base + 6;                           // start data rtl (fin preamble)
    if (off0 + 1 >= (uint32_t)bits.size()) return false;
    bool previous = bits[off0];
    uint8_t dec[9] = {0};
    uint32_t nb = tpms_convert_from_diff_manchester(dec, sizeof(dec), bits, off0 + 1, (uint32_t)bits.size(), previous);
    if (nb < 66) return false;
    // reconstruit les bytes realigned de rtl (le helper tasse un byte final partiel
    // in les bits de POIDS WEAK) : b[0] = 2 bits de head, b[1..8] = 64 bits following.
    uint8_t d[66]; uint32_t fb = nb & ~7u;
    for (uint32_t i = 0; i < 66; i++) {
        if (i < fb) d[i] = (dec[i >> 3] >> (7 - (i & 7))) & 1;
        else { uint32_t j = i - fb; d[i] = (dec[nb >> 3] >> ((nb & 7) - 1 - j)) & 1; }
    }
    uint8_t b[9];
    b[0] = (uint8_t)((d[0] << 1) | d[1]);
    for (int k = 0; k < 8; k++) { uint8_t v = 0; for (int j = 0; j < 8; j++) v = (uint8_t)((v << 1) | d[2 + k * 8 + j]); b[k + 1] = v; }
    if (tpmsx_crc8(b, 8, 0x00, 0x13) != b[8]) return false;       // CRC-8 poly 0x13 init 0
    uint8_t pressure1 = b[5]; uint8_t pressure2 = (uint8_t)(b[6] ^ 0xff);
    if (pressure1 != pressure2) return false;                     // redondance pressure (strong)
    float kpa = ((float)pressure1 - 40.0f) * 2.48f;
    int temp = (int)b[7] - 40;
    uint32_t id = ((uint32_t)b[0] << 26) | ((uint32_t)b[1] << 18) | ((uint32_t)b[2] << 10) | ((uint32_t)b[3] << 2) | (b[4] >> 6);
    out.serial = id; out.btn = (uint8_t)(b[4] & 0x3f);            // status
    out.cnt = (uint16_t)((b[4] & 0x18) >> 3);                     // repeat counter
    out.fix = (uint32_t)(((b[4] & 0x20) >> 5) ? 0 : 1);          // battery_ok
    out.kpa = kpa; out.temp = temp; out.Bit = 66; out.te = 100;
    memcpy(out.raw, b, sizeof(b)); out.raw_len = sizeof(b);
    out.protocol = "PMV-107J"; out.preset = "2FSKDev238Async";
    return true;
}

// ── AVE TPMS (FSK 100µs, Manchester differential, CRC-8 poly 0x31 init 0xff) ──
// rtl_433 tpms_ave.c : PAS d'invert, preamble cc cc cc cd (brut, pre-diff-manch), 64 bits.
// Diff-manch : helper started at (fin_preamble+1), previous = bits[fin_preamble].
// Layout : IIIIIIII PP TT FF CC (T offset -50 ; 4 tables de pressure selon mode = bits7-6 de FF).
// Fort : CRC-8 (result sur 8 bytes == 0).
// NB : 100µs — requires un preset RX adapted at ce timing.
static bool rf_decode_ave_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 100, 33);
    if (bits.size() < 161) return false;
    uint32_t base = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(),
        "11001100110011001100110011001101");
    if (base == TPMS_SEEK_NOT_FOUND) return false;
    uint32_t off0 = base + 32;
    if (off0 + 1 >= (uint32_t)bits.size()) return false;
    bool previous = bits[off0];
    uint8_t raw[8];
    if (tpms_convert_from_diff_manchester(raw, sizeof(raw), bits, off0 + 1, (uint32_t)bits.size(), previous) < 64) return false;
    if (tpmsx_crc8(raw, 8, 0xff, 0x31) != 0) return false;        // CRC-8 poly 0x31 init 0xff
    if (!raw[0] && !raw[1] && !raw[2] && !raw[3]) return false;   // id 32-bit non nul
    int pressure_raw = raw[4]; int mode = (raw[6] >> 6) & 0x3; int battery_raw = (raw[6] >> 3) & 0x7;
    float ratio, offset;
    switch (mode) {
        case 0:  ratio = 2.352f; offset = 47.0f; break;
        case 2:  ratio = 5.491f; offset = 18.2f; break;
        case 3:  ratio = 5.491f; offset = 0.0f;  break;
        case 1:
        default: ratio = 2.352f; offset = 0.0f;  break;
    }
    float kpa = ((float)pressure_raw - offset) * ratio;
    int temp = (int)raw[5] - 50;
    int battery_pct = 100; if (battery_raw == 6) battery_pct = 75; else if (battery_raw == 7) battery_pct = 25;
    out.serial = ((uint32_t)raw[0] << 24) | ((uint32_t)raw[1] << 16) | ((uint32_t)raw[2] << 8) | raw[3];
    out.btn = (uint8_t)(raw[6] & 0x7);          // flags
    out.cnt = (uint16_t)mode; out.fix = (uint32_t)battery_pct;
    out.kpa = kpa; out.temp = temp; out.Bit = 64; out.te = 100;
    memcpy(out.raw, raw, sizeof(raw)); out.raw_len = sizeof(raw);
    out.protocol = "AVE"; out.preset = "2FSKDev238Async";
    return true;
}

// ── Unbranded SolarTPMS for trucks (set de 6, counter de roue, 433 MHz FSK 52µs, Manchester) ──
// rtl_433 tpms_truck.c : invert + preamble aa aa a9 (brut 55 55 56), then un nibble d'state
// 4 bits (HORS checksum) precedes la charge 72 bits -> on saute 4 bits decoded (= 8 bits bruts)
// for realign sur l'byte. Layout : U IIII IIII WW F PPP TT CC ? (P 12 bits kPa, T signed).
// XOR-8 weak -> rejet id tout-at-zero (rtl) + borne pressure/temperature.
static bool rf_decode_truck_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 52, 18);
    if (bits.size() < 176) return false;
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), "010101010101010101010110");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 24 + 8;                              // preamble 24 bits + nibble d'state (8 bits bruts)
    uint8_t raw[9];
    if (tpms_convert_from_line_code(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), "01", "10") < 72) return false;
    if (!raw[0] && !raw[1] && !raw[2] && !raw[3]) return false;   // rtl : rejet id tout-at-zero
    uint8_t x = 0; for (int j = 0; j < 9; j++) x ^= raw[j];
    if (x != 0) return false;
    int pressure = (int)(((raw[5] & 0x0f) << 8) | raw[6]);        // kPa (plage 0.1..12.0 bar)
    if (pressure > 1300) return false;
    int temp = (int)(int8_t)raw[7];                               // °C signed
    int wheel = raw[4]; int flags = raw[5] >> 4;
    out.serial = ((uint32_t)raw[0] << 24) | ((uint32_t)raw[1] << 16) | ((uint32_t)raw[2] << 8) | raw[3];
    out.btn = (uint8_t)wheel; out.cnt = (uint16_t)flags;
    out.fix = (uint32_t)(((flags & 0x3) == 0x3) ? 1 : 0);        // battery_ok (0x3=ok, 0x0=low)
    out.kpa = (float)pressure; out.temp = temp; out.Bit = 72; out.te = 52;
    memcpy(out.raw, raw, sizeof(raw)); out.raw_len = sizeof(raw);
    out.protocol = "Truck"; out.preset = "2FSKDev238Async";
    return true;
}


// ---- batchD.inc ----
// ============================================================================
//  batchD.inc — Decoders TPMS batch D (famille Jansite + aftermarket)
// ----------------------------------------------------------------------------
//  Ported 1:1 des decoders rtl_433 (src/devices/) vers le model du firmware
//  (tpms_multi.h) : durations -> bitmap oversampled (demi-bits @ te) ->
//  recherche sync -> line-code Manchester -> CRC/checksum -> plausibility.
//
//  Convention de polarity Manchester, deduced en comparant les 5 decoders
//  already ported (Renault/Citroen/Ford/Toyota/Schrader) at leurs sources rtl_433 :
//   - rtl_433 "bitbuffer_invert() THEN bitbuffer_manchester_decode()"        -> line-code zero="01", one="10"
//   - rtl_433 "bitbuffer_manchester_decode() THEN bitbuffer_invert(bytes)"   -> line-code zero="01", one="10"
//   - rtl_433 "bitbuffer_manchester_decode() WITHOUT noe inversion"          -> line-code zero="10", one="01"
//   - rtl_433 FSK/OOK_PULSE_MANCHESTER_ZEROBIT (slicer : front descendant=1,
//     front montant=0, bit de head 0 hardware) -> en demi-bits : "10"=1, "01"=0
//     -> line-code zero="01", one="10".
//  bitbuffer_manchester_decode emits bit2 of each pair (raw "01"->1, "10"->0).
//  The firmware bitmap (high=1/low=0) == raw half-bit stream from rtl_433
//  (= the bitbuffer BEFORE its optional bitbuffer_invert), hence these equivalences.
//
//  Depends on tpms_multi.h helpers (included before this .inc): no #include,
//  pas de redefinition, pas de dispatcher.
// ============================================================================

// ─── Helpers locaux uniques (non fournis par tpms_multi.h) ──────────────────

// CRC-16/BUYPASS (alias CRC-16/UMTS) : poly 0x8005, init 0x0000, non reflected,
// xorout 0x0000. Reproduit EXACTLY rtl_433 crc16(data,len,0x8005,0x0000)
// (MSB-first). Used by Jansite-Solar (non couvert par tpmsx_crc8 qui est
// un CRC-8). Nom prefixed marque for avoid toute collision.
static inline uint16_t jansite_crc16_buypass(const uint8_t* data, size_t len) {
    uint16_t rem = 0x0000;
    for (size_t i = 0; i < len; i++) {
        rem ^= (uint16_t)((uint16_t)data[i] << 8);
        for (int b = 0; b < 8; b++)
            rem = (rem & 0x8000) ? (uint16_t)((rem << 1) ^ 0x8005) : (uint16_t)(rem << 1);
    }
    return rem;
}

// Inversion de l'ordre des bits d'un byte (= rtl_433 reverse8 / reflect_bytes).
// Used by Steelmate (payload en MSB/LSB inverted). Nom prefixed marque.
static inline uint8_t steelmate_reverse8(uint8_t x) {
    x = (uint8_t)(((x & 0xF0) >> 4) | ((x & 0x0F) << 4));
    x = (uint8_t)(((x & 0xCC) >> 2) | ((x & 0x33) << 2));
    x = (uint8_t)(((x & 0xAA) >> 1) | ((x & 0x55) << 1));
    return x;
}

// ─── Decoders ──────────────────────────────────────────────────────────────

// Jansite TPMS Model TY02S (rtl_433 tpms_jansite.c)
//   FSK_PULSE_PCM, short_width 52us. rtl_433 : bitbuffer_invert() then
//   manchester_decode -> line-code zero="01", one="10". Preamble (brut, non
//   inverted) 0x55 0x55 0x56, data likence 24 bits after. 7 bytes Manchester.
//   ATTENTION : rtl_433 livre ce decoder .disabled=1, « Unknown checksum » :
//   b[6] n'est PAS verified (algorithme inconnu). On n'a so NO MIC ->
//   plausibility STRICTE (rejet tout-at-zero, pressure>0, bornes temp/pressure).
//   Reste sujet aux false positives : best-efstrong, le sync 24 bits est le seul
//   vrai garde-fou. Layout : II II II IS PP TT CC (I=28b id, S=flags, P, T, C).
static bool rf_decode_jansite_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 52, 18);
    if (bits.size() < 112) return false;   // 56 bits data = 112 demi-bits
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), "010101010101010101010110");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 24;
    uint8_t raw[7];
    if (tpms_convert_from_line_code(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), "01", "10") < 56) return false;
    // Pas de checksum verifiable -> plausibility stricte.
    uint32_t id = ((uint32_t)raw[0] << 20) | ((uint32_t)raw[1] << 12) | ((uint32_t)raw[2] << 4) | (raw[3] >> 4);
    uint8_t flags = raw[3] & 0x0F;
    float kpa = (float)raw[4] * 1.7f;   // pressure ~ quart de PSI, scale rtl_433
    int temp = (int)raw[5] - 50;
    if (raw[4] == 0) return false;                 // pressure nulle = bruit
    if (kpa <= 0.0f || kpa > 400.0f) return false; // 0..350 kPa +/-7 selon spec
    if (temp < -40 || temp > 125) return false;    // plage de service capteur
    if (id == 0) return false;
    out.serial = id; out.btn = flags;
    out.kpa = kpa; out.temp = temp; out.Bit = 56; out.te = 52;
    memcpy(out.raw, raw, sizeof(raw)); out.raw_len = sizeof(raw);
    out.protocol = "Jansite"; out.preset = "2FSKDev238Async";
    return true;
}

// Jansite TPMS Model Solar / TY02S Solar (rtl_433 tpms_jansite_solar.c)
//   FSK_PULSE_PCM, short_width 51us. rtl_433 : manchester_decode THEN
//   bitbuffer_invert(bytes) -> line-code zero="01", one="10" directly gives the
//   post-inversion bytes. The raw preamble 0xa6 0xa6 0x5a IS the Manchester
//   encoding of sync word 0xdd33: we decode starting FROM the preamble (no skip).
//   11 bytes : SS SS II II II 00 TT PP 00 CC CC. CRC-16/BUYPASS sur b[2..8].
static bool rf_decode_jansite_solar_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 51, 17);
    if (bits.size() < 176) return false;
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), "101001101010011001011010");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    // pas d'avance : la decodes Manchester starts on the preamble (= sync 0xdd33)
    uint8_t raw[11];
    if (tpms_convert_from_line_code(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), "01", "10") < 88) return false;
    if (raw[0] != 0xdd || raw[1] != 0x33) return false;          // mot de sync
    uint16_t crc = jansite_crc16_buypass(&raw[2], 7);            // CRC-16/0x8005 init 0
    if ((uint16_t)(((uint16_t)raw[9] << 8) | raw[10]) != crc) return false;
    uint32_t id = ((uint32_t)raw[2] << 16) | ((uint32_t)raw[3] << 8) | raw[4];
    uint8_t flags = raw[5];
    int temp = (int)raw[6] - 55;              // °C offset -55
    float kpa = (float)raw[7] * 1.6f;         // kPa, scale rtl_433
    if (temp < -50 || temp > 125) return false;
    if (kpa < 0.0f || kpa > 700.0f) return false;   // 0..6.6 bar selon spec
    out.serial = id; out.btn = flags;
    out.kpa = kpa; out.temp = temp; out.Bit = 88; out.te = 51;
    memcpy(out.raw, raw, 10); out.raw_len = 10;   // raw[] = 10 bytes max (frame=11)
    out.protocol = "Jansite-Solar"; out.preset = "2FSKDev238Async";
    return true;
}

// Jansite TPMS TY-468-eu2 / KKMOON (rtl_433 tpms_jansite_ty468.c)
//   OOK_PULSE_PCM, short_width 50us (famille chip SP372, cf tpms_imars_t240).
//   rtl_433 : preamble alternant 0xaaaaaaaa (32 bits), decode at pos+32, then
//   manchester_decode THEN bitbuffer_invert(bytes) -> line-code zero="01",
//   one="10". 8 bytes B0..B7. Pas de CRC : checksum = (B3+B4)&0xff qui
//   identifie l'un des 2 capteurs connus (0xfb / 0x64) with ses offsets calibrated.
//   Un 3e capteur requiresrait ses propres constantes (inconnues) -> rejected.
static bool rf_decode_jansite_ty468_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 50, 16);
    if (bits.size() < 128) return false;   // 64 bits data = 128 demi-bits (hors preamble)
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), "101010101010101010101010");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 32;   // saute les 32 bits de preamble alternant
    uint8_t raw[8];
    if (tpms_convert_from_line_code(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), "01", "10") < 64) return false;
    if (raw[7] != raw[0]) return false;                       // B7 == B0 (tail integrity)
    if ((raw[0] & 0x0F) != (raw[1] & 0x0F)) return false;     // nibbles bas equal
    int checksum = (raw[3] + raw[4]) & 0xFF;
    int temp_off, pres_off;
    if (checksum == 0xfb)      { temp_off = 224; pres_off = 273; }
    else if (checksum == 0x64) { temp_off = 153; pres_off = 201; }
    else return false;                                        // capteur inconnu
    int temp = temp_off - ((raw[2] + raw[5]) & 0xFF);
    float kpa = (float)(pres_off - ((raw[5] + raw[6]) & 0xFF)) * 2.5f;
    if (temp < -50 || temp > 125) return false;
    if (kpa < 0.0f || kpa > 700.0f) return false;
    // No ID decoded by rtl_433: pseudo-serial from raw bytes (dedup table).
    out.serial = ((uint32_t)raw[0] << 24) | ((uint32_t)raw[1] << 16) | ((uint32_t)raw[2] << 8) | raw[3];
    out.kpa = kpa; out.temp = temp; out.Bit = 64; out.te = 50;
    memcpy(out.raw, raw, sizeof(raw)); out.raw_len = sizeof(raw);
    out.protocol = "Jansite-TY468"; out.preset = "Ook270Async";
    return true;
}

// Jansite TPMS TY588-EU2 (rtl_433 tpms_jansite_ty588.c)
//   FSK_PULSE_PCM, short_width 51us. rtl_433 : manchester_decode WITHOUT NOE
//   inversion -> line-code zero="10", one="01". Preamble 44 bits "99aa5a6a9aa"
//   (searched sur ses 24 premiers bits), data at +44. 8 bytes B0..B7, pas de CRC.
//   MIC = B7==B0 ; checks structurels (B3+B4)&0xff==0x30 et nibbles bas equal.
//   temp=(B2+B5)&0xff-139 ; pressure=((B5+B6)&0xff-90)*2.5 kPa. Pas d'ID fixe
//   isolable (B0/B5 = counter/state) -> pseudo-serial from bytes bruts.
static bool rf_decode_jansite_ty588_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 51, 17);
    if (bits.size() < 128) return false;   // 64 bits data = 128 demi-bits (hors preamble)
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), "100110011010101001011010");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 44;   // saute les 44 bits de preamble
    uint8_t raw[8];
    if (tpms_convert_from_line_code(raw, sizeof(raw), bits, off, (uint32_t)bits.size(), "10", "01") < 64) return false;
    if (raw[7] != raw[0]) return false;                          // MIC : B7 == B0
    if (((raw[3] + raw[4]) & 0xFF) != 0x30) return false;        // check structurel
    if ((raw[0] & 0x0F) != (raw[1] & 0x0F)) return false;        // nibbles bas equal
    int raw_temp = (raw[2] + raw[5]) & 0xFF;
    int raw_pres = (raw[5] + raw[6]) & 0xFF;
    int temp = raw_temp - 139;
    int pres_raw = raw_pres - 90;
    if (pres_raw < 0 || temp < -40 || temp > 120) return false;  // bornes rtl_433
    float kpa = (float)pres_raw * 2.5f;
    out.serial = ((uint32_t)raw[0] << 24) | ((uint32_t)raw[1] << 16) | ((uint32_t)raw[2] << 8) | raw[3];
    out.kpa = kpa; out.temp = temp; out.Bit = 64; out.te = 51;
    memcpy(out.raw, raw, sizeof(raw)); out.raw_len = sizeof(raw);
    out.protocol = "Jansite-TY588"; out.preset = "2FSKDev238Async";
    return true;
}

// Steelmate TPMS TP-S15 / R-Lake (rtl_433 steelmate.c)
//   FSK_PULSE_MANCHESTER_ZEROBIT, short_width 50us. rtl_433 : le slicer livre
//   already les bits decoded (front descendant=1/montant=0 => demi-bits "10"=1,
//   "01"=0 => line-code zero="01", one="10"), then bitbuffer_invert + reflect
//   (MSB/LSB inverted). On ancre sur la transition de sync vers l'byte 0x7f
//   (preamble "A"=0x01 side data) : "01"x3 + "10"x7, then on decodes 7 bytes
//   R[2..8] at partir de 0x7f et on applique final = reverse8(~R).
//   Layout final : SS SS AA II II PP TT BB CC. Checksum = sum(b[2..7]) == b[8].
static bool rf_decode_steelmate_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 50, 16);
    if (bits.size() < 112) return false;   // 56 bits data (R[2..8]) = 112 demi-bits
    // sync : 3 bits d'horloge "01" + 7 bits at 1 ("10"x7) = le start de l'byte 0x7f
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(), "01010110101010101010");
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 4;   // avance de 2 bits d'horloge -> decodes starts on the MSB de 0x7f
    uint8_t r[7];   // = R[2..8] de rtl_433 (post-slicer, before invert/reflect)
    if (tpms_convert_from_line_code(r, sizeof(r), bits, off, (uint32_t)bits.size(), "01", "10") < 56) return false;
    uint8_t b[7];   // post invert + reflect : b[0]=AA, b[1..2]=ID, b[3]=P, b[4]=T, b[5]=B, b[6]=CRC
    for (int i = 0; i < 7; i++) b[i] = steelmate_reverse8((uint8_t)~r[i]);
    if (b[0] != 0x01) return false;                 // AA (preamble) attendu = 0x01
    int sum = b[0] + b[1] + b[2] + b[3] + b[4];
    sum += b[5];
    if ((sum & 0xFF) != b[6]) return false;         // checksum sum(b2..b7)==b8
    uint32_t id = ((uint32_t)b[1] << 8) | b[2];
    float kpa = (float)b[3] * 3.125f;               // Bar*32 -> kPa (issue #3200)
    int temp = (int)b[4] - 50;                      // °C offset +50
    if (id == 0 && b[3] == 0) return false;         // rejet tout-at-zero
    if (kpa < 0.0f || kpa > 900.0f) return false;   // 0..7.9 bar selon spec
    if (temp < -50 || temp > 125) return false;
    out.serial = id; out.fix = (uint32_t)b[5];      // fix = byte batterie/alarme brut
    out.kpa = kpa; out.temp = temp; out.Bit = 72; out.te = 50;
    memcpy(out.raw, b, sizeof(b)); out.raw_len = sizeof(b);   // payload traduit (7 bytes)
    out.protocol = "Steelmate"; out.preset = "2FSKDev238Async";
    return true;
}

// TyreGuard 400 — Davies Craig (rtl_433 tpms_tyreguard400.c)
//   OOK_PULSE_MANCHESTER_ZEROBIT, short_width 100us. Slicer => line-code
//   zero="01", one="10" (pas d'invert, pas de reflect). Sync "fd5fd5f" (28 bits)
//   -> en demi-bits 56 symboles ; le sync fait partie des bytes decoded
//   (b[0..2]=fd 5f d5, nibble haut b[3]=f). 11 bytes, 88 bits. CRC-8 poly 0x31
//   init 0xdd (residue 0 over the 11 bytes) == rtl_433 crc8(b,11,0x31,0xdd)==0
//   == tpmsx_crc8(b,11,0xdd,0x31)==0. ID 28b @ b[3].lo..b[6].
static bool rf_decode_tyreguard400_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 100, 33);
    if (bits.size() < 176) return false;
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(),
        "10101010101001100110011010101010101001100110011010101010");  // Manchester de 0xfd5fd5f
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    // pas d'avance : le sync est inclus in les bytes decoded (b[0]=0xfd ...)
    uint8_t b[11];
    if (tpms_convert_from_line_code(b, sizeof(b), bits, off, (uint32_t)bits.size(), "01", "10") < 88) return false;
    if (tpmsx_crc8(b, 11, 0xdd, 0x31) != 0) return false;     // CRC-8/0x31 init 0xdd, residue 0
    uint8_t flags = b[9];
    uint32_t id = (((uint32_t)(b[3] & 0x0F)) << 24) | ((uint32_t)b[4] << 16) | ((uint32_t)b[5] << 8) | b[6];
    // rtl_433 outputs the raw value (b[7] | ((flags&0x70)<<4)) labeled pressure_kPa,
    // WITHOUT scaling (the doc mentions psi but the code applies nothing):
    // we follow the code literally.
    int pressure_kpa = b[7] | ((flags & 0x70) << 4);
    int temp = (int)b[8] - 40;                                // °C offset +40
    if (temp < -50 || temp > 125) return false;
    if (pressure_kpa < 0 || pressure_kpa > 1200) return false;
    if (id == 0) return false;
    out.serial = id; out.btn = flags;
    out.kpa = (float)pressure_kpa; out.temp = temp; out.Bit = 88; out.te = 100;
    memcpy(out.raw, b, 10); out.raw_len = 10;   // raw[] = 10 bytes max (frame=11)
    out.protocol = "TyreGuard400"; out.preset = "Ook270Async";
    return true;
}


// ---- batchE.inc ----
// ============================================================================
//  batchE.inc — Decoders TPMS niche / aftermarket (ported from rtl_433)
// ----------------------------------------------------------------------------
//  To include in tpms_multi.h AFTER les helpers (tpms_durations_to_bitmap,
//  tpms_bitmap_seek_bits, tpms_convert_from_line_code,
//  tpms_convert_from_diff_manchester, tpmsx_crc8) et la struct TpmsCode/RfCodes.
//  Aucune directive #include, no dispatcher, no main ici.
//
//  Calibrage rtl_433 -> template (verified sur Ford/Toyota already ported) :
//   - Le bitmap du template = samples RF « on-air » (1 = niveau haut),
//     oversampled at la resolution te (= rtl_433 short_width).
//   - rtl_433  [invert + bitbuffer_manchester_decode]  ==  line_code("01","10")
//   - rtl_433  [bitbuffer_manchester_decode] (without invert) == line_code("10","01")
//     (bitbuffer_manchester_decode emits le 2e demi-bit : "01"->1, "10"->0 ;
//      le line_code du template fait l'inverse, cf. likentaire schraeder.c.)
//   - Slicer OOK_PULSE_MANCHESTER_ZEROBIT : front descendant = 1, montant = 0
//     => bit decoded 0 <-> "01" on-air, bit decoded 1 <-> "10" on-air
//        == line_code("01","10") (identical au cas « manchester without invert »
//        quand rtl_433 n'inverse pas ; with invert rtl_433 => line_code("10","01")).
//   - Le motif de synchro searched est l'expansion Manchester on-air du preamble
//     rtl_433 : each bit decoded -> 2 samples. Si rtl_433 inverse before de
//     chercher, l'on-air est l'INVERSE du motif rtl_433.
//   - Manchester differential : le helper du template porte la data sur la
//     transition de START de symbole (horloge au milieu), rtl_433 fait l'inverse
//     (horloge au bord, data au milieu) : offset d'un demi-symbole. Donc
//     offset_template = offset_DM_rtl433 + 1, previous = bits[offset_DM_rtl433].
//     Le DM est independent de la polarity for la data (transitions).
// ============================================================================

// ─────────────────────── Helper CRC local (unique) ─────────────────────────
// CRC-7 de rtl_433 (bit_util.c crc7) : NON couvert par tpmsx_crc8 (registre
// 7 bits, poly et init shifteds de 1, result >>1). Signature (data,len,poly,
// init) aligned sur rtl_433. Prefixed « smartire_ » for rester unique.
static inline uint8_t smartire_crc7(const uint8_t* msg, unsigned nbytes,
                                    uint8_t poly, uint8_t init) {
    unsigned remainder = (unsigned)init << 1;   // LSB unused
    unsigned p         = (unsigned)poly << 1;
    for (unsigned byte = 0; byte < nbytes; ++byte) {
        remainder ^= msg[byte];
        for (int bit = 0; bit < 8; ++bit)
            remainder = (remainder & 0x80) ? ((remainder << 1) ^ p) : (remainder << 1);
    }
    return (uint8_t)((remainder >> 1) & 0x7f);  // on jette le LSB
}

// ────────────────────────────── Decoders ──────────────────────────────────

// Airpuxem TYH11_EU6_ZQ (SENASIC SNP739D) — FSK PCM, te=52us, Manchester.
// rtl_433 tpms_airpuxem.c : invert -> preamble {aa aa a9} (24b) -> manchester.
// Decoded layout (after the 24 preamble bits):
//   nibble 0 = 0x5 ("FIVE"), then 64b payload (CRC'd), then CRC8, then CRC8(2).
//   CRC-8 poly 0x2f init 0xaa over the 8 payload bytes (= nibble-aligned at +4).
static bool rf_decode_airpuxem_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 52, 18);
    if (bits.size() < 192) return false;
    // on-air = INVERSE de 0xaaaaa9 (rtl_433 cherche after invert) = 0x555556.
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(),
        "01010101010101010101" "0110");                    // 0x555556 (24 sample.)
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 24;                                             // start des data
    uint8_t buf[11];
    // rtl_433 inverse then manchester_decode => line_code("01","10").
    if (tpms_convert_from_line_code(buf, sizeof(buf), bits, off,
            (uint32_t)bits.size(), "01", "10") < 84) return false;
    if ((buf[0] >> 4) != 0x5) return false;                // header "FIVE"
    // Nibble realignment: payload[i] = decoded bits [4..67], i.e. buf shifted
    // by 4 bits (one nibble). crcbyte = decoded bits [68..75].
    uint8_t payload[8];
    for (int i = 0; i < 8; i++)
        payload[i] = (uint8_t)((buf[i] << 4) | (buf[i + 1] >> 4));
    uint8_t crcbyte = (uint8_t)((buf[8] << 4) | (buf[9] >> 4));
    if (tpmsx_crc8(payload, 8, 0xaa, 0x2f) != crcbyte) return false;
    uint32_t id = ((uint32_t)payload[0] << 24) | ((uint32_t)payload[1] << 16) |
                  ((uint32_t)payload[2] << 8) | payload[3];
    int flags    = (payload[4] >> 4) & 0x07;
    int position = payload[4] & 0x07;
    int pressure = (payload[5] | (((payload[4] >> 7) & 1) << 8) |
                    (((payload[4] >> 3) & 1) << 9)) - 100;  // kPa
    int temp     = (int8_t)payload[6];                      // °C signed
    int battery  = payload[7];                              // * 0.02 V
    (void)battery;
    if (id == 0) return false;
    if (pressure <= 0 || pressure > 1000) return false;     // datasheet 100-900 kPa
    if (temp < -40 || temp > 125) return false;             // plage de fonctionnement
    out.serial = id; out.kpa = (float)pressure; out.temp = temp;
    out.btn = (uint8_t)position; out.cnt = (uint16_t)flags; out.fix = (uint32_t)payload[7];
    out.Bit = 84; out.te = 52;
    memcpy(out.raw, payload, 8); out.raw[8] = crcbyte; out.raw_len = 9;
    out.protocol = "Airpuxem"; out.preset = "2FSKDev238Async";
    return true;
}

// EezTire E618 / Carchet / TST-507 — OOK Manchester ZEROBIT, te=50us.
// rtl_433 tpms_eezrv.c: invert -> preamble 0xffff (16b, MUST be first) ->
//   checksum byte, then 7 data bytes.
// Checksum = sum(b[0..6]); if > 0xff, force bit 0x80; &0xff == cc.
// NB : preamble uniforme (pas de sync distinctif after lui) => ancrage weak ;
// on s'appuie on the checksum + bornes de plausibility stronges (cf. consigne).
static bool rf_decode_eezrv_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 50, 16);
    if (bits.size() < 96) return false;
    // rtl_433 inverse then cherche 0xffff => on-air (pre-invert) = 0x0000, soit
    // "01" x16 ; sous line_code("10","01") ce "0101.." se lit bien 0xffff.
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(),
        "01010101010101010101010101010101");               // 16 bits decoded
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 32;                                             // after le preamble
    uint8_t raw[8];                                        // raw[0]=cc, raw[1..7]=b[0..6]
    // rtl_433 [invert + ZEROBIT] => line_code("10","01").
    if (tpms_convert_from_line_code(raw, sizeof(raw), bits, off,
            (uint32_t)bits.size(), "10", "01") < 64) return false;
    int cs = raw[1] + raw[2] + raw[3] + raw[4] + raw[5] + raw[6] + raw[7];
    if (cs > 0xff) cs |= 0x80;
    if ((cs & 0xff) != raw[0]) return false;
    uint32_t id = ((uint32_t)raw[1] << 16) | ((uint32_t)raw[2] << 8) | raw[3];
    int temp = raw[5] - 50;                                // b[4]-50, °C
    float kpa = (float)((((raw[7] & 0x01) << 8) + raw[4]) * 2.5f);  // (b[6]&1)<<8 | b[3]
    int low_batt = raw[6] >> 7;                            // b[5]>>7
    if (id == 0) return false;
    if (kpa <= 0.0f || kpa > 1000.0f) return false;        // plausibility (checksum weak)
    if (temp < -40 || temp > 125) return false;
    out.serial = id; out.kpa = kpa; out.temp = temp;
    out.fix = (uint32_t)low_batt; out.btn = (uint8_t)(raw[6] & 0x7f);
    out.Bit = 64; out.te = 50;
    memcpy(out.raw, raw, 8); out.raw_len = 8;
    out.protocol = "EezTire"; out.preset = "Ook270Async";
    return true;
}

// Gear Hive / aftermarket CMT2220LY — OOK Manchester ZEROBIT, te=120us.
// rtl_433 tpms_gear_hive.c : sync 0x2594 (16b, without invert) -> 72b (9 bytes),
//   then differential XOR decoding (seed 0x94), then sanity on fixed flags.
//   P/T mappable (kPa / C). No CRC -> sanity + strong plausibility.
static bool rf_decode_gear_hive_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 120, 40);
    if (bits.size() < 176) return false;
    // Sans invert, ZEROBIT => bit decoded 0->"01", 1->"10". Expansion de 0x2594 :
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(),
        "01011001011001101001011001100101");               // 0x2594 (32 sample.)
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 32;                                             // after le sync 16b
    uint8_t raw[9];
    if (tpms_convert_from_line_code(raw, sizeof(raw), bits, off,
            (uint32_t)bits.size(), "01", "10") < 72) return false;
    uint8_t p[9];
    p[0] = raw[0] ^ 0x94;
    for (int i = 1; i < 9; i++) p[i] = raw[i] ^ raw[i - 1];
    if ((p[6] & 0x3c) != 0x20) return false;               // flags fixes
    if ((p[7] & 0x3f) != 0x35) return false;
    int sensor_class = p[1] & 0x0f;
    int counter = ((p[1] >> 4) << 8) | p[0];
    uint32_t id = ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 8) | p[4];
    int base = (80 + sensor_class * 64) & 0xff;
    float kpa = (float)((p[5] - base + 256) & 0xff) * 6.25f;
    int temp_bits = (p[7] >> 6) | ((p[6] & 0x03) << 2);
    int temp = temp_bits + 21;                             // °C (plage narrow 21..36)
    if (id == 0) return false;
    if (kpa <= 0.0f || kpa > 1000.0f) return false;
    if (temp < -40 || temp > 125) return false;
    out.serial = id; out.kpa = kpa; out.temp = temp;
    out.cnt = (uint16_t)counter; out.btn = (uint8_t)sensor_class;
    out.Bit = 72; out.te = 120;
    memcpy(out.raw, p, 9); out.raw_len = 9;
    out.protocol = "GearHive"; out.preset = "Ook270Async";
    return true;
}

// SmarTire (Aston Martin/Vantage DB9) — OOK PCM + Manchester DIFFERENTIAL, te=167us.
// rtl_433 tpms_smartire.c : preamble 0x32b4 (16b PCM, without invert) -> DM 6 bytes
//   at partir de pos+16 -> CRC-7 (poly 0x45 init 0x6f, final 0x00) == 0.
// Un message porte SOIT la pressure (msg_type 0) SOIT la temperature (msg_type 1).
// DM anchor: offset_template = pos+16 + 1, previous = bits[pos+16] (half-symbol
//   offset between template DM and rtl_433 DM; cf. header).
//   The CRC-7 (strong) protects: a wrong phase/polarity fails CRC (no false
//   positive). Preamble PCM polarity follows rtl_433 (OOK: pulse=1).
static bool rf_decode_smartire_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 167, 55);
    if (bits.size() < 112) return false;
    uint32_t sync = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(),
        "0011001010110100");                               // 0x32b4 (16 sample. PCM)
    if (sync == TPMS_SEEK_NOT_FOUND) return false;
    uint32_t dm_start = sync + 16;                         // = pos+16 (start DM rtl_433)
    if (dm_start + 1 >= (uint32_t)bits.size()) return false;
    bool previous = bits[dm_start];                        // dernier sample. before DM
    uint8_t b[6];
    if (tpms_convert_from_diff_manchester(b, sizeof(b), bits, dm_start + 1,
            (uint32_t)bits.size(), previous) < 47) return false;  // dernier bit souvent manquant
    if (smartire_crc7(b, 6, 0x45, 0x6f) != 0) return false;
    int id       = ((b[1] & 0x3f) << 16) | (b[2] << 8) | b[3];
    int msg_type = (b[1] & 0xc0) >> 6;
    int value    = b[0] - 40;
    if (id == 0) return false;
    float kpa = 0.0f; int temp = 0;
    if (msg_type == 0) {                                   // pressure
        kpa = value * 2.5f;
        if (kpa <= 0.0f || kpa > 1000.0f) return false;
    } else if (msg_type == 1) {                            // temperature
        temp = value;
        if (temp < -40 || temp > 125) return false;
    } else {
        return false;                                      // msg_type 2/3 inconnu
    }
    out.serial = (uint32_t)id; out.kpa = kpa; out.temp = temp;
    out.btn = (uint8_t)(b[4] & 0x7f);                      // flags (b[4]&0x80 = inflate)
    out.Bit = 48; out.te = 167;
    memcpy(out.raw, b, 6); out.raw_len = 6;
    out.protocol = "SmarTire"; out.preset = "Ook270Async";
    return true;
}

// Schrader Motorcycle (RDC3) — OOK Manchester ZEROBIT, te=122us.
// rtl_433 tpms_schrader_motorcycle.c : preamble 0x7ff8 (13b, without invert) ->
//   56b (7 bytes) -> CRC-8 poly 0x07 init 0xe0 over the 7 bytes == 0.
static bool rf_decode_schrader_motorcycle_tpms(const std::vector<int>& durations, RfCodes& out) {
    if (durations.size() < 32) return false;
    auto bits = tpms_durations_to_bitmap(durations, 122, 40);
    if (bits.size() < 140) return false;
    // Sans invert, ZEROBIT => bit decoded 0->"01", 1->"10". Preamble 13 bits
    // "0111111111111" -> "01" + "10" x12 :
    uint32_t off = tpms_bitmap_seek_bits(bits, 0, (uint32_t)bits.size(),
        "01" "101010101010101010101010");                  // 0x7ff8 /13 (26 sample.)
    if (off == TPMS_SEEK_NOT_FOUND) return false;
    off += 26;                                             // after le preamble 13b
    uint8_t b[7];
    if (tpms_convert_from_line_code(b, sizeof(b), bits, off,
            (uint32_t)bits.size(), "01", "10") < 56) return false;
    if (tpmsx_crc8(b, 7, 0xe0, 0x07) != 0) return false;   // CRC sur data+CRC == 0
    uint32_t id = ((uint32_t)(b[0] & 0x03) << 22) | ((uint32_t)b[1] << 14) |
                  ((uint32_t)b[2] << 6) | (b[3] >> 2);
    uint16_t pressure_raw = (uint16_t)(((b[3] & 0x03) << 8) | b[4]);
    float kpa = pressure_raw * 0.5f;
    int temp = b[5] - 50;
    if (id == 0) return false;
    if (kpa < 0.0f || kpa > 1000.0f) return false;
    if (temp < -40 || temp > 125) return false;
    out.serial = id; out.kpa = kpa; out.temp = temp;
    out.Bit = 56; out.te = 122;
    memcpy(out.raw, b, 7); out.raw_len = 7;
    out.protocol = "SchraderMoto"; out.preset = "Ook270Async";
    return true;
}

// ── SKIP : tpms_imars_t240.c ────────────────────────────────────────────────
// iMars T240 (OOK PCM + Manchester + invert). NON ported : rtl_433 lui-same NE
// decodes NI la pressure NI la temperature (likentaire source : « The mapping of
// B2/B5/B6 to temperature and pressure has not been determined: no capture ...
// has a corresponding ground truth reading to calibrate scale/offset against »).
// Il n'emits qu'un « code » brut + un checksum (B3+B4) propre at l'unit (0x41/0x3c).
// Porter ici reviendrait at INVENTER une scale kPa/°C (interdit : « likent
// ambiguity rather than guess »). Le gabarit TpmsCode exige out.kpa/out.temp,
// inexploitables -> decoder omis.



// Dispatcher: tries ALL TPMS decoders on a duration buffer.
// Order: strong CRCs first (auto-reject non-matches), then weak checksums
// (sum/XOR/flags, bounded by plausibility checks), and Jansite TY02S last
// (NO checksum -- rtl_433 ships it disabled, high false positive rate;
// kept as last resort, only its 24-bit sync protects it).
static bool tpms_multi_decode(const std::vector<int>& durs, TpmsCode& out) {
    // — CRC strong (existing ones) —
    if (rf_decode_schrader_tpms(durs, out))          return true;
    if (rf_decode_renault_tpms(durs, out))           return true;
    if (rf_decode_toyota_tpms(durs, out))            return true;
    // — CRC strong (nouveaux) —
    if (rf_decode_bmw_tpms(durs, out))               return true;
    if (rf_decode_bmw_g3_tpms(durs, out))            return true;
    if (rf_decode_mercedes_benz_tpms(durs, out))     return true;
    if (rf_decode_porsche_tpms(durs, out))           return true;
    if (rf_decode_hyundai_vdo_tpms(durs, out))       return true;
    if (rf_decode_sefis_m3_tpms(durs, out))          return true;
    if (rf_decode_honda_tpms(durs, out))             return true;
    if (rf_decode_kia_tpms(durs, out))               return true;
    if (rf_decode_trw_ook_tpms(durs, out))           return true;
    if (rf_decode_trw_fsk_tpms(durs, out))           return true;
    if (rf_decode_elantra2012_tpms(durs, out))       return true;
    if (rf_decode_pmv107j_tpms(durs, out))           return true;
    if (rf_decode_ave_tpms(durs, out))               return true;
    if (rf_decode_abarth124_tpms(durs, out))         return true;
    if (rf_decode_jansite_solar_tpms(durs, out))     return true;
    if (rf_decode_tyreguard400_tpms(durs, out))      return true;
    if (rf_decode_smartire_tpms(durs, out))          return true;
    if (rf_decode_schrader_motorcycle_tpms(durs, out)) return true;
    if (rf_decode_airpuxem_tpms(durs, out))          return true;
    // — checksums weaks (sum/XOR/flags, bounded par plausibility) —
    if (rf_decode_citroen_tpms(durs, out))           return true;
    if (rf_decode_ford_tpms(durs, out))              return true;
    if (rf_decode_gm_tpms(durs, out))                return true;
    if (rf_decode_nissan_tpms(durs, out))            return true;
    if (rf_decode_jeep_tpms(durs, out))              return true;
    if (rf_decode_renault_0435r_tpms(durs, out))     return true;
    if (rf_decode_truck_tpms(durs, out))             return true;
    if (rf_decode_eezrv_tpms(durs, out))             return true;
    if (rf_decode_gear_hive_tpms(durs, out))         return true;
    if (rf_decode_jansite_ty468_tpms(durs, out))     return true;
    if (rf_decode_jansite_ty588_tpms(durs, out))     return true;
    if (rf_decode_steelmate_tpms(durs, out))         return true;
    // — without checksum (dernier recours) —
    if (rf_decode_jansite_tpms(durs, out))           return true;
    return false;
}

// List of seen sensors (defined here to avoid the arduino prototype bug).
#define TPMS_MAX 16
struct TpmsSensor {
    uint32_t id; float bar; int temp; int rssi; uint32_t last; const char* proto;
    // detail complet (page detail)
    uint8_t btn; uint16_t cnt; uint32_t fix; int Bit; int te; const char* preset;
    float kpa; float freq; uint32_t first; uint32_t hits;
    uint8_t raw[10]; uint8_t raw_len;   // frame brute (for spoof)
};

static inline void tpms_store(TpmsSensor* sens, int& sens_cnt, const TpmsCode& c,
                              int rssi, uint32_t now, float freq) {
    int idx = -1;
    for (int i = 0; i < sens_cnt; i++) if (sens[i].id == c.serial) { idx = i; break; }
    bool isNew = (idx < 0);
    if (idx < 0 && sens_cnt < TPMS_MAX) idx = sens_cnt++;
    if (idx >= 0) {
        if (isNew) { sens[idx].first = now; sens[idx].hits = 0; }
        sens[idx].id = c.serial;
        sens[idx].kpa = c.kpa;
        sens[idx].bar = c.kpa / 100.0f;   // kPa -> bar
        sens[idx].temp = c.temp;
        sens[idx].rssi = rssi;
        sens[idx].last = now;
        sens[idx].proto = c.protocol;
        sens[idx].preset = c.preset;
        sens[idx].btn = c.btn;
        sens[idx].cnt = c.cnt;
        sens[idx].fix = c.fix;
        sens[idx].Bit = c.Bit;
        sens[idx].te = c.te;
        sens[idx].freq = freq;
        memcpy(sens[idx].raw, c.raw, 10); sens[idx].raw_len = c.raw_len;
        sens[idx].hits++;
    }
}

// ── Spoof / re-emission: re-encodes a frame (pressure/temp modified) ──
// Recomputes the CRC, encodes in Manchester line-code (preamble + sync), outputs
// signed durations (+high/-low) for cc_send_raw (OOK) / cc_send_raw_fsk (FSK).
static inline int tpms_emit_slot(int32_t* out, int n, int cap, int level, int te) {
    int32_t d = level ? te : -te;
    if (n > 0 && ((out[n - 1] > 0) == (level != 0))) { out[n - 1] += d; return n; }
    if (n < cap) out[n++] = d;
    return n;
}
// skip_bits : nb de bits data already fournis par la queue du sync (chevauchement,
// cas Schrader where le decoder starts at sync_start+10 sur un sync de 18 bits).
static int tpms_encode_frame(const uint8_t* raw, int nbytes, const char* sync,
                             int te, int preamble_pairs, int32_t* out, int cap, int skip_bits = 0) {
    int n = 0;
    for (int i = 0; i < preamble_pairs; i++) { n = tpms_emit_slot(out, n, cap, 1, te); n = tpms_emit_slot(out, n, cap, 0, te); }
    for (const char* p = sync; *p; ++p) n = tpms_emit_slot(out, n, cap, (*p == '1') ? 1 : 0, te);
    int total = nbytes * 8;
    for (int i = skip_bits; i < total; i++) {
        int v = (raw[i / 8] >> (7 - (i % 8))) & 1;
        if (v) { n = tpms_emit_slot(out, n, cap, 1, te); n = tpms_emit_slot(out, n, cap, 0, te); }  // bit1 -> "10"
        else   { n = tpms_emit_slot(out, n, cap, 0, te); n = tpms_emit_slot(out, n, cap, 1, te); }  // bit0 -> "01"
    }
    return n;
}
// Encode differential-Manchester (Toyota) : la data est carried par la
// transition en START de symbole. bit0 est fourni par le cadrage du sync
// (le decoder starts 2 slots before la fin du sync), on encode so les bits
// 1..nbits-1. Chaque symbole = start then mid=!start (transition mid mandatory).
static int tpms_encode_diffmanch(const uint8_t* raw, int nbits, const char* sync,
                                 int te, int preamble_pairs, int32_t* out, int cap) {
    int n = 0;
    for (int i = 0; i < preamble_pairs; i++) { n = tpms_emit_slot(out, n, cap, 1, te); n = tpms_emit_slot(out, n, cap, 0, te); }
    for (const char* p = sync; *p; ++p) n = tpms_emit_slot(out, n, cap, (*p == '1') ? 1 : 0, te);
    int prev = 0;  // = mid du symbole de cadrage du sync
    for (int i = 1; i < nbits; i++) {
        int b = (raw[i / 8] >> (7 - (i % 8))) & 1;
        int start = b ? prev : !prev;   // bit1 = pas de transition ; bit0 = transition
        int mid = !start;
        n = tpms_emit_slot(out, n, cap, start, te);
        n = tpms_emit_slot(out, n, cap, mid, te);
        prev = mid;
    }
    return n;
}

// Re-encodes la frame stored with pressure (kPa) + temperature (C) modified.
static int tpms_spoof_encode(const TpmsSensor& s, float kpa, int temp,
                             int32_t* out, int cap, bool* is_fsk) {
    uint8_t r[10]; memcpy(r, s.raw, 10);
    const char* proto = s.proto ? s.proto : "";
    if (!strcmp(proto, "Schrader")) {
        *is_fsk = false;
        r[0] |= 0xf0;
        int pv = (int)(kpa / 2.5f + 0.5f);  pv = pv < 0 ? 0 : (pv > 255 ? 255 : pv); r[5] = (uint8_t)pv;
        int tv = temp + 50;                 tv = tv < 0 ? 0 : (tv > 255 ? 255 : tv); r[6] = (uint8_t)tv;
        r[7] = tpmsx_crc8(r, 7, 0xf0, 0x07);
        return tpms_encode_frame(r, 8, "1111010101" "01011010", 120, 12, out, cap, 4);
    }
    if (!strcmp(proto, "Renault")) {
        *is_fsk = true;
        int pv = (int)(kpa / 0.75f + 0.5f); pv = pv < 0 ? 0 : (pv > 1023 ? 1023 : pv);
        r[0] = (uint8_t)((r[0] & 0xFC) | ((pv >> 8) & 3));
        r[1] = (uint8_t)(pv & 0xFF);
        int tv = temp + 30;                 tv = tv < 0 ? 0 : (tv > 255 ? 255 : tv); r[2] = (uint8_t)tv;
        r[8] = tpmsx_crc8(r, 8, 0, 7);
        return tpms_encode_frame(r, 9, "01010101010101010110", 48, 6, out, cap);
    }
    if (!strcmp(proto, "Citroen")) {
        *is_fsk = true;
        int pv = (int)(kpa / 1.364f + 0.5f); pv = pv < 0 ? 0 : (pv > 255 ? 255 : pv); r[6] = (uint8_t)pv;
        int tv = temp + 50;                  tv = tv < 0 ? 0 : (tv > 255 ? 255 : tv); r[7] = (uint8_t)tv;
        uint8_t x = 0; for (int j = 1; j < 9; j++) x ^= r[j]; r[9] = x;   // XOR(raw[1..9])==0
        return tpms_encode_frame(r, 10, "01010101010101010", 52, 6, out, cap);
    }
    if (!strcmp(proto, "Ford")) {
        *is_fsk = true;
        float psi = kpa / 6.89476f; int pv = (int)(psi / 0.25f + 0.5f); pv = pv < 0 ? 0 : (pv > 511 ? 511 : pv);
        r[4] = (uint8_t)(pv & 0xFF);
        r[6] = (uint8_t)((r[6] & ~0x20) | (((pv >> 8) & 1) ? 0x20 : 0));
        int tv = temp + 56; tv = tv < 0 ? 0 : (tv > 127 ? 127 : tv); r[5] = (uint8_t)(tv & 0x7F);
        uint8_t crc = 0; for (int j = 0; j < 7; j++) crc += r[j]; r[7] = crc;
        return tpms_encode_frame(r, 8, "010101010101" "0110", 52, 6, out, cap);
    }
    if (!strcmp(proto, "Toyota")) {
        *is_fsk = true;
        int pv = (int)((kpa / 6.89476f + 7.0f) / 0.25f + 0.5f); pv = pv < 0 ? 0 : (pv > 255 ? 255 : pv);
        int tv = temp + 40;                                     tv = tv < 0 ? 0 : (tv > 255 ? 255 : tv);
        r[4] = (uint8_t)((r[4] & 0x80) | ((pv >> 1) & 0x7F));
        r[5] = (uint8_t)(((pv & 1) << 7) | ((tv >> 1) & 0x7F));
        r[6] = (uint8_t)((r[6] & 0x7F) | ((tv & 1) << 7));
        r[8] = tpmsx_crc8(r, 8, 0x80, 7);
        return tpms_encode_diffmanch(r, 72, "00111100", 52, 8, out, cap);
    }
    *is_fsk = true;   // protocole inconnu
    return 0;
}

// ───────────────────────── dispatcher + names (V2) ─────────────────────────
using Reading = TpmsCode;
typedef bool (*TpmsDecFn)(const std::vector<int>&, TpmsCode&);
struct TpmsEntry { const char* name; TpmsDecFn fn; };
// Dispatch precedence = V1 tpms_multi.h decode chain (ino 1654-1692): strong-CRC
// first (new strong-CRC block next), then weak checksums (sum/XOR/flags), then the
// no-checksum last resort (Jansite). decodeAll returns the first self-validating
// match, so this order avoids a weak decoder stealing a frame from a strong-CRC one.
static const TpmsEntry kDecoders[] = {
  // --- strong CRC (original) ---
  {"Schrader", rf_decode_schrader_tpms}, {"Renault", rf_decode_renault_tpms},
  {"Toyota", rf_decode_toyota_tpms},
  // --- strong CRC (new) ---
  {"BMW", rf_decode_bmw_tpms}, {"BMW G3", rf_decode_bmw_g3_tpms},
  {"Mercedes", rf_decode_mercedes_benz_tpms}, {"Porsche", rf_decode_porsche_tpms},
  {"Hyundai VDO", rf_decode_hyundai_vdo_tpms}, {"Sefis M3", rf_decode_sefis_m3_tpms},
  {"Honda", rf_decode_honda_tpms}, {"Kia", rf_decode_kia_tpms},
  {"TRW OOK", rf_decode_trw_ook_tpms}, {"TRW FSK", rf_decode_trw_fsk_tpms},
  {"Elantra 2012", rf_decode_elantra2012_tpms}, {"PMV-107J", rf_decode_pmv107j_tpms},
  {"AVE", rf_decode_ave_tpms}, {"Abarth 124", rf_decode_abarth124_tpms},
  {"Jansite Solar", rf_decode_jansite_solar_tpms}, {"TyreGuard 400", rf_decode_tyreguard400_tpms},
  {"SmarTire", rf_decode_smartire_tpms}, {"Schrader Moto", rf_decode_schrader_motorcycle_tpms},
  {"Airpuxem", rf_decode_airpuxem_tpms},
  // --- weak checksum (sum/XOR/flags, plausibility-bounded) ---
  {"Citroen", rf_decode_citroen_tpms}, {"Ford", rf_decode_ford_tpms},
  {"GM", rf_decode_gm_tpms}, {"Nissan", rf_decode_nissan_tpms},
  {"Jeep", rf_decode_jeep_tpms}, {"Renault 0435R", rf_decode_renault_0435r_tpms},
  {"Truck", rf_decode_truck_tpms}, {"EezRV", rf_decode_eezrv_tpms},
  {"Gear Hive", rf_decode_gear_hive_tpms}, {"Jansite TY468", rf_decode_jansite_ty468_tpms},
  {"Jansite TY588", rf_decode_jansite_ty588_tpms}, {"Steelmate", rf_decode_steelmate_tpms},
  // --- no checksum (last resort) ---
  {"Jansite", rf_decode_jansite_tpms},
};
static inline int  decoderCount() { return (int)(sizeof(kDecoders) / sizeof(kDecoders[0])); }
static inline const char* modelName(int i) { return (i >= 0 && i < decoderCount()) ? kDecoders[i].name : "?"; }

// Try every decoder on a raw duration buffer. Returns the decoder index (and the
// brand in out.protocol) on the first match, or -1. Order = kDecoders above.
static inline int decodeAll(const std::vector<int>& durations, TpmsCode& out) {
  for (int i = 0; i < decoderCount(); ++i) {
    TpmsCode t;
    if (kDecoders[i].fn(durations, t)) { out = t; out.protocol = kDecoders[i].name; return i; }
  }
  return -1;
}
// Convenience wrapper for a raw pointer+count (cap_subghz's ISR ring is int32_t).
static inline int decodeAll(const int32_t* dur, int n, TpmsCode& out) {
  if (!dur || n <= 0) return -1;
  std::vector<int> v(dur, dur + n);
  return decodeAll(v, out);
}

}  // namespace tpms
}  // namespace evil
