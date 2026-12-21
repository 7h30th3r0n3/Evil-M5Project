#pragma once
// IR Remote - faithful port of V1 src/ir_remote.h, pixel-exact + feature-complete.
// 38kHz infrared TX on the board IR LED (Cardputer GPIO44) via DIRECT GPIO
// bit-bang (LEDC does NOT drive the Cardputer IR LED - the out1 register bit-bang
// is the proven method, same as TagTinker). Protocol encoders (NEC/NECext/NEC42/
// Samsung32/SIRC 12-15-20/RC5/RC6/RCA/Kaseikyo/raw), Flipper .ir playback from SD
// (/evil/ir), universal power blast (TV-B-Gone), and a continuous dazzler.
// IR uses neither WiFi nor BLE: caps()=CAP_IR|CAP_SD, no radio arbiter.
#include <Arduino.h>
#include <vector>
#include <soc/gpio_struct.h>
#include <soc/gpio_reg.h>
#include "../../core/module.h"
#include "../../core/list_view.h"   // shared themed card list
#include "../../core/board.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"

namespace evil {
namespace irr {

#define IR_CARRIER_HZ 38000
#define IR_DIR "/evil/ir"

static bool     ir_stop_req  = false;
static uint32_t ir_cur_freq  = IR_CARRIER_HZ;
static uint32_t ir_half_us   = 13;
static int      ir_pin       = 44;
static uint32_t ir_gpio_bit  = (1UL << (44 - 32));   // bit in the chosen register bank
// Carrier keying by REGISTER ADDRESS (arch-portable: avoids the out0 plain-u32 vs out1 struct
// mismatch between classic ESP32 and S3). The classic-ESP32 W1TS/W1TC "out" bank only reaches
// GPIO 0-31 and "out1" reaches 32-63; ir_begin() picks the bank from the pin, and bakes active-low
// (StickC-Plus 1.1) into which register is "on" vs "off". ir_reg_on = carrier ON, ir_reg_off = OFF.
static volatile uint32_t* ir_reg_on  = (volatile uint32_t*)GPIO_OUT1_W1TS_REG;
static volatile uint32_t* ir_reg_off = (volatile uint32_t*)GPIO_OUT1_W1TC_REG;
inline void ir_gpio_hi() { *ir_reg_on  = ir_gpio_bit; }
inline void ir_gpio_lo() { *ir_reg_off = ir_gpio_bit; }

inline void ir_set_freq(uint32_t hz) {
    if (hz < 30000 || hz > 56000) hz = IR_CARRIER_HZ;
    ir_cur_freq = hz;
    ir_half_us = 500000UL / hz;
    if (ir_half_us < 1) ir_half_us = 1;
}
inline void ir_begin(uint32_t hz = IR_CARRIER_HZ) {
    int pin = board().pins.ir_tx; if (pin < 0) pin = 44;    // fall back to Cardputer G44 if undeclared
    ir_pin      = pin;
    bool out1   = (pin >= 32);
    ir_gpio_bit = out1 ? (1UL << (pin - 32)) : (1UL << pin);
    bool al     = board().pins.ir_active_low;
    uint32_t ts = out1 ? GPIO_OUT1_W1TS_REG : GPIO_OUT_W1TS_REG;   // set pin HIGH
    uint32_t tc = out1 ? GPIO_OUT1_W1TC_REG : GPIO_OUT_W1TC_REG;   // set pin LOW
    ir_reg_on   = (volatile uint32_t*)(al ? tc : ts);      // active-low: ON = drive LOW
    ir_reg_off  = (volatile uint32_t*)(al ? ts : tc);
    pinMode(pin, OUTPUT);
    ir_gpio_lo();                                           // idle = LED off
    ir_set_freq(hz);
    ir_stop_req = false;
}
inline void ir_end() {
    ir_gpio_lo();                                           // LED off (honors active-low)
    pinMode(ir_pin, OUTPUT);
}
inline void ir_mark(uint32_t us) {
    uint32_t period = ir_half_us * 2;
    uint32_t cycles = (us + period / 2) / period;
    for (uint32_t i = 0; i < cycles; i++) {
        ir_gpio_hi(); delayMicroseconds(ir_half_us);
        ir_gpio_lo(); delayMicroseconds(ir_half_us);
    }
}
inline void ir_space(uint32_t us) {
    ir_gpio_lo();
    while (us > 16000) { delayMicroseconds(16000); us -= 16000; }
    if (us) delayMicroseconds(us);
}

// ---- raw: alternating mark/space in us, starting with a mark ----------------
inline void ir_send_raw(const uint16_t* t, size_t n) {
    for (size_t i = 0; i < n; i++) { if (i & 1) ir_space(t[i]); else ir_mark(t[i]); }
    ir_space(0);
}

// ---- NEC / NEC extended -----------------------------------------------------
inline void ir_send_nec32(uint32_t data) {
    ir_mark(9000); ir_space(4500);
    for (int i = 0; i < 32; i++) { ir_mark(560); ir_space((data & 1) ? 1690 : 560); data >>= 1; }
    ir_mark(560); ir_space(0);
}
inline void ir_send_nec(uint8_t addr, uint8_t cmd) {
    uint32_t d = (uint32_t)addr | ((uint32_t)(uint8_t)(~addr) << 8)
               | ((uint32_t)cmd << 16) | ((uint32_t)(uint8_t)(~cmd) << 24);
    ir_send_nec32(d);
}
inline void ir_send_necext(uint16_t addr, uint16_t cmd) {
    uint32_t d = (uint32_t)(addr & 0xFF) | ((uint32_t)((addr >> 8) & 0xFF) << 8)
               | ((uint32_t)(cmd & 0xFF) << 16) | ((uint32_t)(uint8_t)(~(cmd & 0xFF)) << 24);
    ir_send_nec32(d);
}
// ---- Samsung32 --------------------------------------------------------------
inline void ir_send_samsung32(uint8_t addr, uint8_t cmd) {
    uint32_t data = (uint32_t)addr | ((uint32_t)addr << 8)
                  | ((uint32_t)cmd << 16) | ((uint32_t)(uint8_t)(~cmd) << 24);
    ir_mark(4500); ir_space(4500);
    for (int i = 0; i < 32; i++) { ir_mark(560); ir_space((data & 1) ? 1690 : 560); data >>= 1; }
    ir_mark(560); ir_space(0);
}
// ---- Sony SIRC (12/15/20) ---------------------------------------------------
inline void ir_send_sirc_bits(uint32_t data, int bits) {
    ir_mark(2400); ir_space(600);
    for (int i = 0; i < bits; i++) { ir_mark((data & 1) ? 1200 : 600); ir_space(600); data >>= 1; }
    ir_space(0);
}
inline void ir_send_sirc(uint8_t cmd, uint16_t addr, int bits = 12) {
    uint32_t data;
    if (bits == 20)      data = (uint32_t)(cmd & 0x7F) | ((uint32_t)(addr & 0x1FFF) << 7);
    else if (bits == 15) data = (uint32_t)(cmd & 0x7F) | ((uint32_t)(addr & 0xFF) << 7);
    else { bits = 12;    data = (uint32_t)(cmd & 0x7F) | ((uint32_t)(addr & 0x1F) << 7); }
    ir_send_sirc_bits(data, bits);
}
// ---- RC5 --------------------------------------------------------------------
inline void ir_send_rc5(uint8_t addr, uint8_t cmd, bool toggle = false) {
    uint16_t frame = (1 << 13) | (1 << 12) | ((toggle ? 1 : 0) << 11)
                   | ((addr & 0x1F) << 6) | (cmd & 0x3F);
    for (int i = 13; i >= 0; i--) {
        bool bit = (frame >> i) & 1;
        if (bit) { ir_space(889); ir_mark(889); } else { ir_mark(889); ir_space(889); }
    }
    ir_space(0);
}
// ---- NEC42 ------------------------------------------------------------------
inline void ir_send_nec42(uint16_t addr, uint8_t cmd) {
    uint16_t a = addr & 0x1FFF;
    ir_mark(9000); ir_space(4500);
    auto bits = [&](uint32_t v, int n) { for (int k = 0; k < n; k++) { ir_mark(560); ir_space(((v >> k) & 1) ? 1690 : 560); } };
    bits(a, 13); bits((~a) & 0x1FFF, 13); bits(cmd, 8); bits((uint8_t)(~cmd), 8);
    ir_mark(560); ir_space(0);
}
// ---- RCA --------------------------------------------------------------------
inline void ir_send_rca(uint8_t addr, uint8_t cmd) {
    uint16_t val = ((uint16_t)(addr & 0x0F) << 8) | cmd;
    ir_mark(4000); ir_space(4000);
    for (int i = 11; i >= 0; i--) { ir_mark(500); ir_space(((val >> i) & 1) ? 2000 : 1000); }
    for (int i = 11; i >= 0; i--) { ir_mark(500); ir_space((((~val) >> i) & 1) ? 2000 : 1000); }
    ir_mark(500); ir_space(0);
}
// ---- Kaseikyo / Panasonic ---------------------------------------------------
inline void ir_send_kaseikyo(uint16_t addr, uint8_t cmd) {
    uint8_t d[6] = { 0x02, 0x20, (uint8_t)(addr & 0xFF), (uint8_t)((addr >> 8) & 0xFF), cmd, 0 };
    d[5] = d[0] ^ d[1] ^ d[2] ^ d[3] ^ d[4];
    ir_mark(3456); ir_space(1728);
    for (int i = 0; i < 6; i++) for (int k = 0; k < 8; k++) { ir_mark(432); ir_space(((d[i] >> k) & 1) ? 1296 : 432); }
    ir_mark(432); ir_space(0);
}
// ---- RC6 mode 0 -------------------------------------------------------------
inline void ir_send_rc6(uint8_t addr, uint8_t cmd) {
    const uint32_t u = 444;
    ir_mark(2666); ir_space(889);
    auto mbit = [&](int b, uint32_t unit) { if (b) { ir_mark(unit); ir_space(unit); } else { ir_space(unit); ir_mark(unit); } };
    mbit(1, u);
    for (int i = 0; i < 3; i++) mbit(0, u);
    mbit(0, u * 2);
    for (int i = 7; i >= 0; i--) mbit((addr >> i) & 1, u);
    for (int i = 7; i >= 0; i--) mbit((cmd >> i) & 1, u);
    ir_space(0);
}
// ---- parsed-signal emitter (carrier per protocol) ---------------------------
inline bool ir_emit_parsed(const String& proto, uint16_t addr, uint16_t cmd) {
    uint32_t f = (proto == "SIRC" || proto == "SIRC15" || proto == "SIRC20" || proto == "Pioneer") ? 40000
               : (proto == "RC5" || proto == "RC5X" || proto == "RC6") ? 36000 : 38000;
    ir_begin(f);
    bool ok = true;
    if      (proto == "NEC")       ir_send_nec((uint8_t)addr, (uint8_t)cmd);
    else if (proto == "NECext")    ir_send_necext(addr, cmd);
    else if (proto == "NEC42")     ir_send_nec42(addr, (uint8_t)cmd);
    else if (proto == "Pioneer")   ir_send_nec((uint8_t)addr, (uint8_t)cmd);
    else if (proto == "Samsung32") ir_send_samsung32((uint8_t)addr, (uint8_t)cmd);
    else if (proto == "SIRC")      ir_send_sirc((uint8_t)cmd, addr, 12);
    else if (proto == "SIRC15")    ir_send_sirc((uint8_t)cmd, addr, 15);
    else if (proto == "SIRC20")    ir_send_sirc((uint8_t)cmd, addr, 20);
    else if (proto == "RC5" || proto == "RC5X") ir_send_rc5((uint8_t)addr, (uint8_t)cmd);
    else if (proto == "RC6")       ir_send_rc6((uint8_t)addr, (uint8_t)cmd);
    else if (proto == "Kaseikyo")  ir_send_kaseikyo(addr, (uint8_t)cmd);
    else if (proto == "RCA")       ir_send_rca((uint8_t)addr, (uint8_t)cmd);
    else ok = false;
    ir_end();
    return ok;
}
// ---- universal power blast (TV-B-Gone style) --------------------------------
inline void ir_power_blast() {
    static const uint8_t nec_pwr[][2] = {
        {0x00,0x02},{0x04,0x08},{0x40,0x12},{0x00,0x0C},{0x20,0x10},
        {0x08,0x02},{0x70,0x13},{0x01,0xA8},{0x02,0xFD},{0x00,0x08},
    };
    static const uint8_t sam_pwr[][2] = { {0x07,0x02},{0x07,0x99} };
    ir_begin(38000);
    for (auto& p : nec_pwr) { if (ir_stop_req) break; ir_send_nec(p[0], p[1]); delay(40); }
    for (auto& p : sam_pwr) { if (ir_stop_req) break; ir_send_samsung32(p[0], p[1]); delay(40); }
    ir_set_freq(40000);
    for (int b = 0; b < 1 && !ir_stop_req; b++) {
        ir_send_sirc(21, 1, 12); delay(40);
        ir_send_sirc(21, 1, 15); delay(40);
        ir_send_sirc(21, 26, 20); delay(40);
    }
    ir_end();
}
// ---- dazzler ----------------------------------------------------------------
inline void ir_dazzle(uint32_t ms) {
    ir_begin(38000);
    uint32_t start = millis();
    while (millis() - start < ms && !ir_stop_req) { ir_mark(600); ir_space(600); }
    ir_end();
}

// ---- Flipper .ir hex helpers ------------------------------------------------
inline uint16_t ir_hex_word_le(const String& s) {
    String t = s; t.trim();
    uint8_t b0 = 0, b1 = 0; int sp = t.indexOf(' ');
    b0 = (uint8_t)strtol((sp > 0 ? t.substring(0, sp) : t).c_str(), nullptr, 16);
    if (sp > 0) { String r = t.substring(sp + 1); r.trim(); int s2 = r.indexOf(' ');
        b1 = (uint8_t)strtol((s2 > 0 ? r.substring(0, s2) : r).c_str(), nullptr, 16); }
    return (uint16_t)b0 | ((uint16_t)b1 << 8);
}
inline int ir_list_signals(const char* path, std::vector<String>& names, int limit = 64) {
    names.clear();
    fs::File f = storage().open(path, "r"); if (!f) return 0;
    while (f.available() && (int)names.size() < limit) {
        String line = f.readStringUntil('\n');
        if (line.startsWith("name:")) { String n = line.substring(5); n.trim(); names.push_back(n); }
    }
    f.close();
    return (int)names.size();
}
inline bool ir_send_file_signal(const char* path, int idx) {
    fs::File f = storage().open(path, "r"); if (!f) return false;
    int cur = -1; bool ok = false;
    String proto, type; uint32_t freq = 38000;
    uint16_t addr = 0, cmd = 0;
    uint16_t raw[512]; size_t rawN = 0;
    auto flush_send = [&]() {
        if (cur != idx) return;
        if (type == "raw" && rawN > 0) { ir_begin(freq); ir_send_raw(raw, rawN); ir_end(); ok = true; }
        else if (type == "parsed") { ok = ir_emit_parsed(proto, addr, cmd); }
    };
    while (f.available()) {
        String line = f.readStringUntil('\n'); line.trim();
        if (line.startsWith("name:")) {
            if (cur == idx) { flush_send(); break; }
            cur++; type = ""; proto = ""; freq = 38000; rawN = 0;
        } else if (cur == idx) {
            if      (line.startsWith("type:"))      { type = line.substring(5); type.trim(); }
            else if (line.startsWith("protocol:"))  { proto = line.substring(9); proto.trim(); }
            else if (line.startsWith("frequency:")) { freq = (uint32_t)line.substring(10).toInt(); }
            else if (line.startsWith("address:"))   { addr = ir_hex_word_le(line.substring(8)); }
            else if (line.startsWith("command:"))   { cmd  = ir_hex_word_le(line.substring(8)); }
            else if (line.startsWith("data:")) {
                String d = line.substring(5); d.trim(); int p = 0;
                while (p < (int)d.length() && rawN < (sizeof(raw)/sizeof(raw[0]))) {
                    while (p < (int)d.length() && d[p] == ' ') p++;
                    int q = d.indexOf(' ', p); if (q < 0) q = d.length();
                    if (q > p) raw[rawN++] = (uint16_t)d.substring(p, q).toInt();
                    p = q + 1;
                }
            }
        }
    }
    if (cur == idx && !ok) flush_send();
    f.close();
    return ok;
}

// ---- UI palette (exact V1 RGB565) -------------------------------------------
static const Color C_BAR  = 0x0841;   // taskbar / header
static const Color C_HINT = 0x5AEB;   // grey hint
static const Color C_LGR  = 0xAD55;   // light grey (play-all current signal)

// ---- input: translate board().input to the V1 key actions -------------------
enum IrAct { IA_NONE, IA_UP, IA_DOWN, IA_SELECT, IA_BACK };
inline IrAct ir_poll(char* chOut = nullptr) {
    Input* in = board().input; in->update();
    Nav n = in->next(); char k = in->nextChar();
    if (chOut) *chOut = k;
    if (n == Nav::UP)     return IA_UP;
    if (n == Nav::DOWN)   return IA_DOWN;
    if (n == Nav::SELECT) return IA_SELECT;
    if (n == Nav::BACK || k == '\b') return IA_BACK;   // V1 used BACKSPACE for "back"
    return IA_NONE;
}
inline void ir_settle() {   // drain the key that launched this screen
    Input* in = board().input;
    for (int i = 0; i < 4; i++) { in->update(); in->next(); in->nextChar(); delay(35); }
}

// ---- screens ----------------------------------------------------------------
inline void ir_header(Display& d, const char* title) {
    int W = d.width();
    d.clear(color::Black);
    // V1 ir_header: 0x0841 title band, TFT_GREEN divider, green title on 0x0841.
    d.fillRect(0, 0, W, lay::px(d, 14), C_BAR);
    d.drawFastHLine(0, lay::px(d, 14), W, color::Green);
    d.setText(color::Green, C_BAR, lay::title(d));
    int tw = (int)(strlen(title) * lay::px(d, 9)); int tx = (W - tw) / 2; if (tx < 0) tx = 0;
    d.text(tx, 0, title);
}
inline void ir_msg(Display& d, const char* title, const char* l1, Color c1, const char* l2) {
    ir_header(d, title);
    int cols = (d.width() - lay::px(d, 6)) / 6;   // 1x line budget from x=6; clips only on the 128px Mini
    String s1(l1);
    if (d.width() < 240 && (int)s1.length() > cols) s1 = s1.substring(0, cols);
    d.setText(c1, color::Black, lay::title(d)); d.text(lay::px(d, 6), lay::px(d, 40), s1.c_str());
    if (l2) {
        String s2(l2);
        if (d.width() < 240 && (int)s2.length() > cols) s2 = s2.substring(0, cols);
        d.setText(C_HINT, color::Black, lay::title(d)); d.text(lay::px(d, 6), lay::px(d, 64), s2.c_str());
    }
    d.flush();
}
inline void ir_wait_key(Display& d) {
    (void)d; ir_settle();
    while (true) { IrAct a = ir_poll(); if (a == IA_SELECT || a == IA_BACK) return; delay(12); }
}
inline int ir_pick(Display& d, const char* title, const std::vector<String>& items, const char* empty) {
    if (items.empty()) { ir_msg(d, title, empty ? empty : "nothing here", color::Orange, nullptr); ir_wait_key(d); return -1; }
    int sel = 0, top = 0; const int vis = 6; bool rd = true;
    ir_settle();
    while (true) {
        if (rd) {
            evil::drawCardList(d, title, (int)items.size(), sel, [&](int i){ return items[i]; });
            rd = false;
        }
        IrAct a = ir_poll();
        if (a == IA_BACK)   return -1;
        if (a == IA_SELECT) return sel;
        if (a == IA_UP)   { if (sel > 0) sel--; if (sel < top) top = sel; rd = true; }
        if (a == IA_DOWN) { if (sel < (int)items.size() - 1) sel++; if (sel >= top + vis) top = sel - vis + 1; rd = true; }
        delay(10);
    }
}
inline void ir_send_screen(Display& d, const char* name, const char* path, int sigIdx) {
    ir_stop_req = false;
    int sent = 0;
    while (true) {
        ir_header(d, "IR Send");
        String nm(name);
        int cols = (d.width() - lay::px(d, 6)) / 6;   // clip a long signal name to the Mini's width
        if (d.width() < 240 && (int)nm.length() > cols) nm = nm.substring(0, cols);
        d.setText(color::White, color::Black, lay::title(d)); d.text(lay::px(d, 6), lay::px(d, 24), nm.c_str());
        char l[24]; snprintf(l, sizeof l, "sent: %d", sent);
        d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 6), lay::px(d, 48), l);
        d.setText(C_HINT, color::Black, lay::body(d)); d.text(lay::px(d, 6), d.height() - lay::px(d, 17), d.width() < 240 ? "ENT send  BACK exit" : "ENTER send   BACK exit");
        d.flush();
        ir_settle();
        while (true) {
            IrAct a = ir_poll();
            if (a == IA_BACK)   return;
            if (a == IA_SELECT) { bool ok = ir_send_file_signal(path, sigIdx); if (ok) sent++; break; }
            delay(12);
        }
    }
}
inline void ir_browse_files(Display& d) {
    storage().mkdirs(IR_DIR);
    std::vector<String> files;
    fs::File dir = storage().open(IR_DIR, "r");
    if (dir) { for (fs::File e = dir.openNextFile(); e; e = dir.openNextFile()) {
        String n = e.name(); int sl = n.lastIndexOf('/'); if (sl >= 0) n = n.substring(sl + 1);
        if (n.endsWith(".ir")) files.push_back(n); e.close(); } dir.close(); }
    int fi = ir_pick(d, "IR files", files, "no .ir in /evil/ir");
    if (fi < 0) return;
    char path[96]; snprintf(path, sizeof path, "%s/%s", IR_DIR, files[fi].c_str());
    std::vector<String> sigs; ir_list_signals(path, sigs);
    int si = ir_pick(d, files[fi].c_str(), sigs, "no signals");
    if (si < 0) return;
    ir_send_screen(d, sigs[si].c_str(), path, si);
}
// ---- TV-B-Gone: play every signal in a .ir file back-to-back ----------------
inline int ir_play_all(Display& d, const char* path) {
    fs::File f = storage().open(path, "r");
    if (!f) { ir_msg(d, "TV-B-Gone", "no tvbgone.ir on SD", color::Red, "push it via 'ir add'"); ir_wait_key(d); return 0; }
    int total = 0;
    while (f.available()) { String l = f.readStringUntil('\n'); if (l.startsWith("name:")) total++; }
    f.seek(0);
    const int W = d.width();
    const int barX = lay::px(d, 12), barY = lay::px(d, 70), barW = W - lay::px(d, 24), barH = lay::px(d, 16);
    ir_header(d, "TV-B-Gone");
    d.setText(C_HINT, color::Black, lay::body(d));
    d.text(lay::px(d, 12), lay::px(d, 24), d.width() < 240 ? "Blasting TV power" : "Blasting all TV power codes");
    d.text(lay::px(d, 12), lay::px(d, 36), d.width() < 240 ? "Point edge at TV" : "Point the top edge at the TV");
    d.drawRect(barX, barY, barW, barH, color::Green);
    d.setText(color::White, color::Black, lay::body(d));
    d.text(lay::px(d, 12), d.height() - lay::px(d, 13), "BACK = stop");
    d.flush();
    int sent = 0, done = 0; bool have = false;
    String proto, type, lastname; uint32_t freq = 38000; uint16_t addr = 0, cmd = 0;
    uint16_t raw[512]; size_t rawN = 0;
    auto draw_progress = [&]() {
        int pct = total ? (done * 100 / total) : 0;
        int fill = total ? (done * (barW - lay::px(d, 2)) / total) : 0;
        if (fill < 0) fill = 0; if (fill > barW - lay::px(d, 2)) fill = barW - lay::px(d, 2);
        d.fillRect(barX + lay::px(d, 1), barY + lay::px(d, 1), barW - lay::px(d, 2), barH - lay::px(d, 2), color::Black);
        if (fill > 0) d.fillRect(barX + lay::px(d, 1), barY + lay::px(d, 1), fill, barH - lay::px(d, 2), color::Green);
        d.fillRect(lay::px(d, 12), lay::px(d, 50), W - lay::px(d, 24), lay::px(d, 12), color::Black);
        char c[24]; snprintf(c, sizeof c, "%d/%d  %d%%", done, total, pct);
        d.setText(color::White, color::Black, lay::title(d)); d.text(lay::px(d, 12), lay::px(d, 48), c);
        d.fillRect(lay::px(d, 12), lay::px(d, 94), W - lay::px(d, 24), lay::px(d, 12), color::Black);
        char s[32];
        if (d.width() < 240) snprintf(s, sizeof s, "%.6s %.10s", proto.c_str(), lastname.c_str());   // fit 128px
        else                 snprintf(s, sizeof s, "%.10s %.14s", proto.c_str(), lastname.c_str());
        d.setText(C_LGR, color::Black, lay::body(d)); d.text(lay::px(d, 12), lay::px(d, 96), s);
        d.flush();
    };
    auto emit = [&]() {
        if (!have) return;
        if (type == "raw" && rawN > 0) { ir_begin(freq ? freq : 38000); ir_send_raw(raw, rawN); ir_end(); sent++; }
        else if (type == "parsed") { if (ir_emit_parsed(proto, addr, cmd)) sent++; }
        done++;
    };
    ir_stop_req = false; ir_settle();
    uint32_t lastDraw = 0;
    while (f.available()) {
        if (ir_poll() == IA_BACK) { ir_stop_req = true; break; }
        String line = f.readStringUntil('\n'); line.trim();
        if (line.startsWith("name:")) {
            emit();
            if (millis() - lastDraw > 60) { lastDraw = millis(); draw_progress(); }
            have = true; type = ""; proto = ""; freq = 38000; rawN = 0; addr = 0; cmd = 0;
            lastname = line.substring(5); lastname.trim();
        } else if (have) {
            if      (line.startsWith("type:"))      { type = line.substring(5); type.trim(); }
            else if (line.startsWith("protocol:"))  { proto = line.substring(9); proto.trim(); }
            else if (line.startsWith("frequency:")) { freq = (uint32_t)line.substring(10).toInt(); }
            else if (line.startsWith("address:"))   { addr = ir_hex_word_le(line.substring(8)); }
            else if (line.startsWith("command:"))   { cmd  = ir_hex_word_le(line.substring(8)); }
            else if (line.startsWith("data:")) {
                String ds = line.substring(5); ds.trim(); int p = 0;
                while (p < (int)ds.length() && rawN < (sizeof(raw) / sizeof(raw[0]))) {
                    while (p < (int)ds.length() && ds[p] == ' ') p++;
                    int q = ds.indexOf(' ', p); if (q < 0) q = ds.length();
                    if (q > p) raw[rawN++] = (uint16_t)ds.substring(p, q).toInt();
                    p = q + 1;
                }
            }
        }
    }
    if (!ir_stop_req) emit();
    f.close();
    draw_progress();
    d.fillRect(lay::px(d, 12), lay::px(d, 94), W - lay::px(d, 24), lay::px(d, 14), color::Black);
    char fin[28]; snprintf(fin, sizeof fin, "%s  %d codes", ir_stop_req ? "stopped" : "DONE", sent);
    d.setText(ir_stop_req ? color::Orange : color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 12), lay::px(d, 94), fin);
    d.fillRect(lay::px(d, 12), d.height() - lay::px(d, 15), W - lay::px(d, 24), lay::px(d, 12), color::Black);
    d.setText(color::White, color::Black, lay::body(d)); d.text(lay::px(d, 12), d.height() - lay::px(d, 13), "ENTER/BACK = exit");
    d.flush();
    ir_wait_key(d);
    return sent;
}
// ---- on-device hex entry ----------------------------------------------------
inline bool ir_hex_input(Display& d, const char* title, char* buf, size_t cap) {
    int len = (int)strlen(buf); bool rd = true; ir_settle();
    Input* in = board().input; if (in) in->setTextMode(true);   // del erases hex ('\b') here; suppress del=back-to-menu
    while (true) {
        if (rd) {
            ir_header(d, title);
            char line[20]; snprintf(line, sizeof line, "%s_", buf);
            d.setText(color::White, color::Black, lay::big(d)); d.text(lay::px(d, 8), lay::px(d, 44), line);   // 2x on >=240, 1x on Mini
            d.setText(C_HINT, color::Black, lay::body(d)); d.text(lay::px(d, 6), d.height() - lay::px(d, 15), d.width() < 240 ? "A-F ENT=ok DEL=bk" : "hex 0-9 A-F  ENT=ok DEL=bk");
            d.flush(); rd = false;
        }
        char k = 0; IrAct a = ir_poll(&k);
        if (a == IA_SELECT) { if (in) in->setTextMode(false); return len > 0; }
        if (k == '\b') { if (len > 0) { buf[--len] = 0; rd = true; } else { if (in) in->setTextMode(false); return false; } }
        else if (k) {
            char up = (k >= 'a' && k <= 'z') ? (char)(k - 32) : k;
            if (((up >= '0' && up <= '9') || (up >= 'A' && up <= 'F')) && len < (int)cap - 1) {
                buf[len++] = up; buf[len] = 0; rd = true;
            }
        }
        delay(20);
    }
}
// ---- type a protocol + address + command and send --------------------------
inline void ir_type_send(Display& d) {
    const char* protos[] = { "NEC", "NECext", "Samsung32", "SIRC", "RC5" };
    std::vector<String> pv; for (auto p : protos) pv.push_back(p);
    int p = ir_pick(d, "Protocol", pv, nullptr); if (p < 0) return;
    char addr[9] = "", cmd[9] = "";
    if (!ir_hex_input(d, "Address (hex)", addr, sizeof addr)) return;
    if (!ir_hex_input(d, "Command (hex)", cmd, sizeof cmd)) return;
    uint32_t a = (uint32_t)strtoul(addr, nullptr, 16);
    uint32_t c = (uint32_t)strtoul(cmd, nullptr, 16);
    uint32_t carrier = (p == 3) ? 40000 : (p == 4) ? 36000 : 38000;
    int sent = 0;
    while (true) {
        ir_header(d, "IR Send");
        d.setText(color::White, color::Black, lay::title(d)); d.text(lay::px(d, 6), lay::px(d, 24), protos[p]);
        char ac[24]; snprintf(ac, sizeof ac, "A:%s C:%s", addr, cmd); d.text(lay::px(d, 6), lay::px(d, 44), ac);
        char sl[20]; snprintf(sl, sizeof sl, "sent: %d", sent);
        d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 6), lay::px(d, 68), sl);
        d.setText(C_HINT, color::Black, lay::body(d)); d.text(lay::px(d, 6), d.height() - lay::px(d, 15), d.width() < 240 ? "ENT send  BACK exit" : "ENTER send   BACK exit");
        d.flush();
        ir_settle();
        bool go = false;
        while (true) {
            IrAct ac2 = ir_poll();
            if (ac2 == IA_BACK)   return;
            if (ac2 == IA_SELECT) { go = true; break; }
            delay(12);
        }
        if (go) {
            ir_begin(carrier);
            for (int r = 0; r < 3; r++) {
                if (p == 0) ir_send_nec((uint8_t)a, (uint8_t)c);
                else if (p == 1) ir_send_necext((uint16_t)a, (uint16_t)c);
                else if (p == 2) ir_send_samsung32((uint8_t)a, (uint8_t)c);
                else if (p == 3) ir_send_sirc((uint8_t)c, (uint16_t)a, 12);
                else ir_send_rc5((uint8_t)a, (uint8_t)c);
                delay(40);
            }
            ir_end(); sent++;
        }
    }
}
// ---- main menu --------------------------------------------------------------
inline void ir_menu(Display& d) {
    const char* items[] = { "Browse .ir files", "Type & send", "TV-B-Gone", "Dazzler (10s)", "About" };
    const int N = 5;
    int sel = 0; bool rd = true;
    ir_settle();
    while (true) {
        if (rd) {
            evil::drawCardList(d, "IR Remote", N, sel, [&](int i){ return String(items[i]); });
            rd = false;
        }
        IrAct a = ir_poll();
        if (a == IA_BACK) return;
        if (a == IA_UP)   { sel = (sel + N - 1) % N; rd = true; }
        if (a == IA_DOWN) { sel = (sel + 1) % N; rd = true; }
        if (a == IA_SELECT) {
            if (sel == 0) ir_browse_files(d);
            else if (sel == 1) ir_type_send(d);
            else if (sel == 2) { ir_msg(d, "TV-B-Gone", "blasting all power...", color::Yellow, "point at the TV"); ir_play_all(d, "/evil/ir/tvbgone.ir"); }
            else if (sel == 3) { ir_msg(d, "IR Remote", "Dazzler 10s...", color::Yellow, "BACK after to exit"); ir_stop_req = false; ir_dazzle(10000); ir_msg(d, "IR Remote", "Dazzler done", color::Green, nullptr); ir_wait_key(d); }
            else { ir_msg(d, "IR Remote", "38kHz TX on GPIO44", C_HINT, "TX only (no RX HW)"); ir_wait_key(d); }
            rd = true;
        }
        delay(10);
    }
}

}  // namespace irr

// V1 ir console as a FREE function so the IR TX verbs work headlessly over serial
// (kernel pollSerial calls it for 'ir <verb>' even with no IR module on-screen),
// AND from the running module's onSerial. Member-free (only irr:: primitives).
// 'ir ls' / 'ir add' stay in kernel.cpp (this returns false for them -> kernel).
bool irSerialConsole(const String& line) {   // non-inline: one defn in the registry TU, called from kernel.cpp
  String a(line); a.trim();
  if (a == "ir") a = "";
  else if (a.startsWith("ir ")) { a = a.substring(3); a.trim(); }
  auto tok = [&](int n) -> String {
    String s = a;
    for (int i = 0; i < n; i++) { int sp = s.indexOf(' '); if (sp < 0) return ""; s = s.substring(sp + 1); }
    int sp = s.indexOf(' '); return sp < 0 ? s : s.substring(0, sp);
  };
  String sub = tok(0);
  if (sub == "") return false;
  if (sub == "help") {
    Serial.println(F("ir nec <addrHex> <cmdHex> | ir necext <addr> <cmd> | ir samsung <addr> <cmd>"));
    Serial.println(F("ir sirc <cmd> <addr> [12|15|20] | ir rc5 <addr> <cmd> | ir raw <us> <us> ..."));
    Serial.println(F("ir freq <hz> | ir file <path> [index] | ir power | ir dazzle <ms>"));
    Serial.println(F("ir ls | ir add <name>  (receive a .ir file into /evil/ir, end with line EOF)"));
    return true;
  }
  if (sub == "nec") {
    uint8_t ad = strtol(tok(1).c_str(), 0, 16), cm = strtol(tok(2).c_str(), 0, 16);
    irr::ir_begin(38000); irr::ir_send_nec(ad, cm); irr::ir_end();
    Serial.printf("ir nec %02X %02X sent\n", ad, cm); return true;
  }
  if (sub == "necext") {
    uint16_t ad = strtol(tok(1).c_str(), 0, 16), cm = strtol(tok(2).c_str(), 0, 16);
    irr::ir_begin(38000); irr::ir_send_necext(ad, cm); irr::ir_end();
    Serial.println(F("ir necext sent")); return true;
  }
  if (sub == "samsung") {
    uint8_t ad = strtol(tok(1).c_str(), 0, 16), cm = strtol(tok(2).c_str(), 0, 16);
    irr::ir_begin(38000); irr::ir_send_samsung32(ad, cm); irr::ir_end();
    Serial.println(F("ir samsung sent")); return true;
  }
  if (sub == "sirc") {
    uint8_t cm = strtol(tok(1).c_str(), 0, 16); uint16_t ad = strtol(tok(2).c_str(), 0, 16);
    int b = tok(3).toInt(); if (b != 15 && b != 20) b = 12;
    irr::ir_begin(40000); irr::ir_send_sirc(cm, ad, b); irr::ir_end();
    Serial.printf("ir sirc %d-bit sent\n", b); return true;
  }
  if (sub == "rc5") {
    uint8_t ad = strtol(tok(1).c_str(), 0, 16), cm = strtol(tok(2).c_str(), 0, 16);
    irr::ir_begin(36000); irr::ir_send_rc5(ad, cm); irr::ir_end();
    Serial.println(F("ir rc5 sent")); return true;
  }
  if (sub == "freq") {
    irr::ir_set_freq((uint32_t)tok(1).toInt());
    Serial.printf("ir freq=%lu\n", (unsigned long)irr::ir_cur_freq); return true;
  }
  if (sub == "power") {
    irr::ir_stop_req = false; irr::ir_power_blast();
    Serial.println(F("ir power blast done")); return true;
  }
  if (sub == "dazzle") {
    uint32_t ms = (uint32_t)tok(1).toInt(); if (!ms) ms = 5000;
    irr::ir_stop_req = false; irr::ir_dazzle(ms);
    Serial.println(F("ir dazzle done")); return true;
  }
  if (sub == "raw") {
    uint16_t t[512]; size_t n = 0;
    int fsp = a.indexOf(' '); String rest = fsp < 0 ? String("") : a.substring(fsp + 1);
    int p = 0;
    while (p < (int)rest.length() && n < 512) {
      while (p < (int)rest.length() && rest[p] == ' ') p++;
      int q = rest.indexOf(' ', p); if (q < 0) q = rest.length();
      if (q > p) t[n++] = (uint16_t)rest.substring(p, q).toInt();
      p = q + 1;
    }
    if (n == 0) { Serial.println(F("usage: ir raw <us> <us> ...")); return true; }
    irr::ir_begin(irr::ir_cur_freq ? irr::ir_cur_freq : 38000); irr::ir_send_raw(t, n); irr::ir_end();
    Serial.printf("ir raw %u edges sent\n", (unsigned)n); return true;
  }
  if (sub == "file") {
    String path = tok(1);
    if (path == "") { Serial.println(F("usage: ir file <path> [index]")); return true; }
    String idxs = tok(2);
    if (idxs == "") {
      std::vector<String> sigs; int n = irr::ir_list_signals(path.c_str(), sigs);
      Serial.printf("%d signals:\n", n);
      for (int i = 0; i < n; i++) Serial.printf("  [%d] %s\n", i, sigs[i].c_str());
      return true;
    }
    int idx = idxs.toInt(); bool ok = irr::ir_send_file_signal(path.c_str(), idx);
    Serial.println(ok ? F("ir file signal sent") : F("ir file: not found / unsupported")); return true;
  }
  return false;   // unknown ir sub -> fall through to the kernel
}

class IrRemoteModule : public Module {
 public:
  const char* name() const override { return "IR Remote"; }
  uint32_t    caps() const override { return CAP_IR | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 10; }

  bool enter(Context& ctx) override { (void)ctx; return true; }

  // The whole V1 menu() runs here (self-contained, polls board().input like the
  // other blocking-UI ports) and returns DONE when the top menu is exited.
  Tick loop(Context& ctx) override { irr::ir_menu(ctx.display); return Tick::DONE; }

  void exit(Context& ctx) override { (void)ctx; irr::ir_end(); }

  // ---- V1 IR serial console (irr::console) -----------------------------------
  // While IR Remote runs, the Kernel hands any serial line that is not a global
  // command (global 'ir ls' / 'ir add' live in kernel.cpp - NOT duplicated here)
  // to this hook. Faithful mirror of V1 src/ir_remote.h irr::console(): same
  // subcommands, same carriers (NEC/NECext/Samsung=38k, SIRC=40k, RC5=36k, raw=
  // ir_cur_freq), same Serial acks. Returns true when handled so unknown lines
  // fall through to the kernel's "unknown command".
  bool onSerial(const char* line) override { return irSerialConsole(String(line)); }
};

}  // namespace evil
