#pragma once

// Per-board gating (additive, same mechanism as src/core/usb_ncm.cpp): this module
// is a native USB-OTG gadget (TinyUSB / USBHID*). Classic-ESP32 boards (Core2, CYD)
// have no USB-OTG peripheral, so <USB.h> and the HID/MSC classes do not exist there.
// On those SoCs the whole module is replaced by an inert stub so the firmware links;
// the kernel already refuses it at launch because the board lacks CAP_USB_HOST.
#include "soc/soc_caps.h"
#if defined(SOC_USB_OTG_SUPPORTED) && SOC_USB_OTG_SUPPORTED
// SD on USB - faithful port of V1 sdToUsb()/initializeUsbCallbacks()/
// handleUsbRead()/handleUsbWrite(). Exposes the SD card to the host as a USB
// Mass Storage device (block read/write straight through SD.readRAW/writeRAW).
// "Mounting SDCard on USB, please wait..." screen like V1.
//
// Teardown: like V1, none. A TinyUSB MSC gadget cannot be un-begun at runtime, and
// V1 leaves the card exposed to the host after returning to the menu (until reboot).
#include <Arduino.h>
#include "../../core/sd_card.h"
#include <SPI.h>
#include <USB.h>
#include <USBMSC.h>
#include "esp32-hal-tinyusb.h"   // tud_mounted() for V1's host-enumeration wait (via tusb.h)
#include "../../core/module.h"
#include "../../core/board.h"
#include "../../core/storage.h"
#include "../../core/theme.h"   // menuTextUnFocusedColor for the "SD mounted on USB" exit screen (V1)
#include "../../core/layout.h"  // responsive lay::px / lay::body / lay::title

namespace evil {

namespace sdusb {
static USBMSC   s_msc;
#if defined(BOARD_PAPERMONO)
static void openBus() {}
static bool mount() { return SD.begin("/sd", false, false, SDMMC_FREQ_DEFAULT, 8); }   // native slot, pins already set by storage.cpp
#else
static SPIClass s_spi;
static void openBus() { const Pins& p = board().pins; s_spi.begin(p.sd_sck, p.sd_miso, p.sd_mosi, p.sd_cs); }
static bool mount() { return SD.begin(board().pins.sd_cs, s_spi, 40000000UL); }
#endif

static int32_t onWrite(uint32_t lba, uint32_t offset, uint8_t* buf, uint32_t bufsize) {
  // No free-space check: the host writes raw sectors (FAT, directories, overwrites), which never
  // need "free" bytes. The old `bufsize > totalBytes-usedBytes` test refused valid writes and walked
  // the FAT on every call; one refused write and the host remounts the drive read-only.
  uint32_t ss = SD.sectorSize(); if (!ss) return -1;
  if (ss > 512) return -1;   // blk[512] below: a card/host reporting >512B sectors would overflow the stack buffer (not reachable with standard 512B media)
  // TinyUSB splits one WRITE10 of several sectors into chunks with a RISING byte offset but the
  // SAME lba from the CDB: the target sector is lba + offset/ss + b, not lba + b. Ignoring offset
  // wrote every chunk onto the first sector -> FAT/dir corruption -> host remounts read-only.
  uint32_t base = lba + offset / ss;
  for (uint32_t b = 0; b < bufsize / ss; ++b) {
    uint8_t blk[512];
    memcpy(blk, buf + ss * b, ss);
    if (!SD.writeRAW(blk, base + b)) return -1;
  }
  return bufsize;
}
static int32_t onRead(uint32_t lba, uint32_t offset, void* buf, uint32_t bufsize) {
  uint32_t ss = SD.sectorSize(); if (!ss) return -1;
  uint32_t base = lba + offset / ss;   // same offset convention as onWrite
  for (uint32_t b = 0; b < bufsize / ss; ++b)
    if (!SD.readRAW(reinterpret_cast<uint8_t*>(buf) + b * ss, base + b)) return -1;
  return bufsize;
}
static bool onStartStop(uint8_t, bool, bool) { return true; }
}  // namespace sdusb

class SdUsbModule : public Module {
 public:
  const char* name() const override { return "SD on USB"; }
  uint32_t    caps() const override { return CAP_SD | CAP_USB_HOST; }
  uint16_t    heapBudgetK() const override { return 8; }

  bool enter(Context& ctx) override {
    Display& d = ctx.display;
    SD.end();
    delay(100);
    sdusb::openBus();
    // V1 sdToUsb() retried every 1000ms FOREVER with no escape: on a board whose
    // SD slot is empty or whose card is unreadable, enter() never returned and the
    // UI was frozen until a hard reboot. Keep the 1s retry cadence but poll input
    // between attempts so BACK/SELECT aborts cleanly (match cctv backPressed(): V1
    // abort = ENTER || BACKSPACE). Happy path (card present) succeeds on the first
    // begin() and never runs this body, so there is no behavioral regression.
    while (!sdusb::mount()) {
      Input* in = board().input;
      for (uint32_t t = 0; t < 1000; t += 20) {
        if (in) {
          in->update();
          Nav n = in->next();
          if (n == Nav::BACK || n == Nav::SELECT) { fail(ctx, "SD mount cancelled"); return false; }
        }
        delay(20);
        evilWdtFeed();
      }
    }
    uint32_t ss = SD.sectorSize(), ns = SD.numSectors();
    if (!ss || !ns) { fail(ctx, "SD not ready"); return false; }
    sdusb::s_msc.vendorID("ESP32");
    sdusb::s_msc.productID("USB_MSC");
    sdusb::s_msc.productRevision("1.0");
    sdusb::s_msc.onRead(sdusb::onRead);
    sdusb::s_msc.onWrite(sdusb::onWrite);
    sdusb::s_msc.onStartStop(sdusb::onStartStop);
    sdusb::s_msc.mediaPresent(true);
    sdusb::s_msc.begin(ns, ss);
    USB.begin();
    // V1 draws this once after USB.begin() (ino:21821-21824): size 1, cursor 5,5.
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::body(d));
    // Full V1 string on >=240; a short one on the 128px Mini (27 chars would run off the edge).
    d.text(lay::px(d, 5), lay::px(d, 5), d.width() < 240 ? "Mounting SD-USB..." : "Mounting SD on USB, wait...");
    d.flush();
    stableTime_ = millis();
    return true;
  }

  Tick loop(Context& ctx) override {
    // V1 (ino:21828-21841): block until tud_mounted() has been continuously
    // true for 45000ms, then auto-return to the menu. No exit key is offered
    // during the wait (the user cannot stop it early), so BACK is NOT mapped
    // here. Driven frame-by-frame instead of V1's inner while/cardUpdate loop.
    if (tud_mounted()) {
      if (millis() - stableTime_ > 45000) {
        waitAndReturn(ctx, "SD mounted on USB");  // V1 waitAndReturnToMenu()
        return Tick::DONE;
      }
    } else {
      stableTime_ = millis();  // reset the stability counter on disconnect
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override {
    // V1 sdToUsb() does NO teardown: after "SD mounted on USB" it returns to the menu and the
    // card stays exposed to the host (same SD session on s_spi) until reboot. The previous
    // mediaPresent(false) + SD.end() + storage().begin() here pulled the medium out from under
    // the mounted PC drive the moment that message appeared (user-reported "le lien meurt").
    // The SD singleton stays mounted on the same pins, so the Storage service keeps working.
    (void)ctx;
  }

 private:
  uint32_t stableTime_ = 0;   // V1 stableTime: start of the current tud_mounted() run

  // V1 waitAndReturnToMenu() (ino:7988-8045): clear, size 1.5,
  // menuTextUnFocusedColor, message centred (charWidth 10, single line here)
  // then held a fixed 1500ms before the menu is redrawn.
  void waitAndReturn(Context& ctx, const char* msg) {
    Display& d = ctx.display;
    d.clear(theme().menuBg);
    d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
    int startX = (d.width() - (int)strlen(msg) * lay::px(d, 10)) / 2;   // V1 screenWidth 240, charWidth 10
    if (d.width() < 240) startX = (d.width() - d.textWidth(msg)) / 2;   // accurate measure on the narrow Mini
    if (startX < 0) startX = 0;
    int startY = (d.height() - lay::px(d, 12)) / 2;                      // V1 screenHeight 135, single 12px line
    d.text(startX, startY, msg);
    d.flush();
    delay(1500);                                        // V1: 1.5s hold then drawMenu()
  }

  void fail(Context& ctx, const char* msg) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(color::Red, color::Black, lay::title(d));
    d.text(lay::px(d, 10), lay::px(d, 50), msg);
    d.flush();
    delay(1200);
    storage().begin();
  }
};

}  // namespace evil

#else  // ---- classic ESP32 (no USB-OTG): inert stub so every board links ----
#include "../../core/module.h"
namespace evil {
class SdUsbModule : public Module {
 public:
  const char* name() const override { return "SD on USB"; }
  uint32_t    caps() const override { return CAP_SD | CAP_USB_HOST; }
  bool enter(Context&) override { return false; }  // no native USB gadget on this SoC
  Tick loop(Context&) override { return Tick::DONE; }
};
}  // namespace evil
#endif
