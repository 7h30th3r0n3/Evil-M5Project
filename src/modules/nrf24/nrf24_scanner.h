#pragma once
// ─────────────────────────────────────────────────────────────────────────────
// nRF24 Scanner — passive 2.4 GHz channel-energy visualizer (PINGEQUA Hydra RF /
// nRF24L01+). Sweeps nRF channels 0..79 (2400..2479 MHz, covering 2.4 GHz Wi-Fi &
// BLE), reads the Received Power Detector per channel, and draws a live spectrum.
// RX only -- NEVER transmits. [[no-jamming]]. First nRF24 module; MouseJack / sniff
// build on nrf24_core.h next.
// ─────────────────────────────────────────────────────────────────────────────
#include "../../core/module.h"
#include "../../core/display.h"
#include "../../core/layout.h"
#include "nrf24_core.h"

namespace evil {

class Nrf24ScannerModule : public Module {
public:
  const char* name() const override { return "nRF24 Scanner"; }
  uint32_t    caps() const override { return CAP_HAT_BUS; }   // shares the Cap SPI bus
  uint16_t    heapBudgetK() const override { return 6; }

  bool enter(Context& ctx) override {
    (void)ctx;
    present_ = nrf24::begin();
    if (present_) nrf24::scanBegin();
    for (int i = 0; i < NCH; i++) { peak_[i] = 0.0f; }
    total_ = 0; frames_ = 0; redrawAbsent_ = true;
    Serial.printf("[NRF24] scanner %s (CSN=%d CE=%d)\n",
                  present_ ? "present" : "ABSENT", nrf24::N_CSN, nrf24::N_CE);
    return true;
  }

  Tick loop(Context& ctx) override {
    Display& d = ctx.display;
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    if (!present_) { if (redrawAbsent_) { drawAbsent(d); redrawAbsent_ = false; } return Tick::CONTINUE; }

    for (int ch = 0; ch < NCH; ch++) {
      if (nrf24::rpd((uint8_t)ch)) { total_++; peak_[ch] += 0.34f; if (peak_[ch] > 1.0f) peak_[ch] = 1.0f; }
      else                          peak_[ch] *= 0.90f;   // decay idle channels
    }
    frames_++;
    draw(d);
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; if (present_) nrf24::powerDown(); }

private:
  static const int NCH = 80;   // nRF ch 0..79 = 2400..2479 MHz
  float    peak_[NCH];
  uint32_t total_, frames_;
  bool     present_, redrawAbsent_;

  void drawAbsent(Display& d) {
    d.clear(color::Black);
    int y = lay::header(d, d.width() < 240 ? "nRF24" : "nRF24 Scanner", color::Red);
    d.setText(color::White, color::Black, lay::body(d));
    char msg[128];
    const auto hostBoard = rfbus::currentHostRfBoard();
    if (hostBoard == rfbus::HostRfBoard::STICKS3) {
      snprintf(msg, sizeof msg,
               "No nRF24 found (CSN=%d CE=%d). Seat PINGEQUA RF Pack or set /evil/evilpins.conf.",
               nrf24::N_CSN, nrf24::N_CE);
    } else if (hostBoard == rfbus::HostRfBoard::STICKC_PLUS2) {
      snprintf(msg, sizeof msg,
               "No nRF24 found (CSN=%d CE=%d). Seat Stick RF 424 (switch=nRF) or set /evil/evilpins.conf.",
               nrf24::N_CSN, nrf24::N_CE);
    } else if (hostBoard == rfbus::HostRfBoard::CARDPUTER_ADV) {
      snprintf(msg, sizeof msg,
               "No nRF24 found (CSN=%d CE=%d). Seat the Hydra RF cap or set /evil/evilpins.conf.",
               nrf24::N_CSN, nrf24::N_CE);
    } else {
      snprintf(msg, sizeof msg,
               "No nRF24 found (CSN=%d CE=%d). Set /evil/evilpins.conf NRF24_Pins.",
               nrf24::N_CSN, nrf24::N_CE);
    }
    lay::wrapped(d, lay::px(d, 5), y + lay::px(d, 6), d.width() - lay::px(d, 10),
                 msg, d.fontHeight() + lay::px(d, 2));
    lay::footer(d, "BACK exit");
  }

  void draw(Display& d) {
    d.clear(color::Black);
    int top  = lay::header(d, d.width() < 240 ? "nRF24" : "nRF24 Scanner", color::Cyan);
    int W = d.width(), H = d.height();
    int footH = lay::footerH(d);
    int gx = lay::px(d, 2), gw = W - gx * 2;
    int gy = top + lay::px(d, 2);
    int gh = H - gy - footH - lay::px(d, 3);
    if (gh < 8) gh = 8;

    for (int i = 0; i < NCH; i++) {
      int x  = gx + i * gw / NCH;
      int bw = (gx + (i + 1) * gw / NCH) - x; if (bw < 1) bw = 1;
      int bh = (int)(peak_[i] * gh);
      Color c = peak_[i] > 0.66f ? color::Red : peak_[i] > 0.33f ? color::Yellow : color::Green;
      if (bh > 0) d.fillRect(x, gy + gh - bh, bw, bh, c);
    }
    // Wi-Fi channel markers (nRF ch ~ 12/37/62 ~ Wi-Fi 1/6/11) on wide panels only.
    if (W >= 240) {
      d.setText(color::Gray, color::Black, lay::body(d));
      const int wch[3] = { 12, 37, 62 }; const char* wl[3] = { "1", "6", "11" };
      for (int k = 0; k < 3; k++) { int x = gx + wch[k] * gw / NCH; d.drawFastVLine(x, gy, gh, color::Navy); d.text(x + 1, gy + gh + 1, wl[k]); }
    }

    int peakCh = 0; float pk = 0.0f;
    for (int i = 0; i < NCH; i++) if (peak_[i] > pk) { pk = peak_[i]; peakCh = i; }
    char f[56];
    if (W < 240) snprintf(f, sizeof f, "hits:%lu BACK", (unsigned long)total_);
    else         snprintf(f, sizeof f, "hits:%lu  top ch%d (%d MHz)  BACK exit",
                          (unsigned long)total_, peakCh, 2400 + peakCh);
    lay::footer(d, f);
  }
};

}  // namespace evil
