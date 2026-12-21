#pragma once
// Real ST7796 panel for the generic (family-C) backend.
//
// WHY THIS EXISTS: lgfx_generic.h must use M5GFX's BUNDLED lgfx (not standalone LovyanGFX), or two
// copies of lgfx::v1 collide (see the note at the top of lgfx_generic.h). M5GFX ships only
// Panel_ST7789 and Panel_ILI9342, NOT Panel_ST7796. Several generic (family-C) boards use an
// ST7796 controller (e.g. 480x222 strips with a column offset), which renders wrong under any
// ST7789/ILI934x init. So we subclass M5GFX's lgfx::v1::Panel_LCD here and supply the stock ST7796
// init sequence, exactly like Panel_ILI9341_evil.hpp does for ILI9341. This keeps a single
// lgfx::v1 in the build.
//
// The init command list is the stock ST7796 sequence from LovyanGFX's own Panel_ST7796.hpp
// (FreeBSD licence, (c) lovyan03; contributors ciniml / mongonta0716 / tobozo). Only the register
// values (facts) are reused, transcribed onto M5GFX's Panel_LCD base. This matches the canonical
// ST7796 init also used by Bodmer/TFT_eSPI and LilyGoLib: CSCON unlock (0xF0 0xC3 / 0xF0 0x96),
// inversion/display-function/power/VCOM/gamma, CSCON lock (0xF0 0x3C / 0xF0 0x69), then SLPOUT /
// IDMOFF / DISPON. MADCTL (0x36) and COLMOD (0x3A, 16bpp) are NOT in the list on purpose: Panel_LCD
// drives those from setRotation()/setColorDepth(), same as the ILI9341 template.
#include <lgfx/v1/panel/Panel_LCD.hpp>

namespace lgfx {
 inline namespace v1 {

  struct Panel_ST7796 : public Panel_LCD {
    Panel_ST7796(void) {
      _cfg.memory_width  = _cfg.panel_width  = 320;   // ST7796 is portrait-native 320x480;
      _cfg.memory_height = _cfg.panel_height = 480;    // the caller's panel config overrides this
                                                       // (e.g. 480x222 + offset_x=49) and rotation.
      _cfg.dummy_read_pixel = 8;                       // ST7796 emits 8 dummy bits before RAMRD data.
    }

   protected:
    static constexpr uint8_t CMD_FRMCTR1 = 0xB1;
    static constexpr uint8_t CMD_FRMCTR2 = 0xB2;
    static constexpr uint8_t CMD_FRMCTR3 = 0xB3;
    static constexpr uint8_t CMD_INVCTR  = 0xB4;
    static constexpr uint8_t CMD_DFUNCTR = 0xB6;
    static constexpr uint8_t CMD_ETMOD   = 0xB7;
    static constexpr uint8_t CMD_PWCTR1  = 0xC0;
    static constexpr uint8_t CMD_PWCTR2  = 0xC1;
    static constexpr uint8_t CMD_PWCTR3  = 0xC2;
    static constexpr uint8_t CMD_PWCTR4  = 0xC3;
    static constexpr uint8_t CMD_PWCTR5  = 0xC4;
    static constexpr uint8_t CMD_VMCTR   = 0xC5;
    static constexpr uint8_t CMD_GMCTRP1 = 0xE0;  // Positive Gamma Correction
    static constexpr uint8_t CMD_GMCTRN1 = 0xE1;  // Negative Gamma Correction
    static constexpr uint8_t CMD_DOCA    = 0xE8;  // Display Output Ctrl Adjust
    static constexpr uint8_t CMD_CSCON   = 0xF0;  // Command Set Control

    const uint8_t* getInitCommands(uint8_t listno) const override {
      static constexpr uint8_t list0[] = {
          CMD_CSCON,   1, 0xC3,  // Enable extension command 2 partI
          CMD_CSCON,   1, 0x96,  // Enable extension command 2 partII
          CMD_INVCTR,  1, 0x01,  // 1-dot inversion
          CMD_DFUNCTR, 3, 0x80,  // Display Function Control // Bypass
                          0x22,  // Source scan S1->S960, Gate scan G1->G480, scan cycle=2
                          0x3B,  // LCD Drive Line = 8*(59+1)
          CMD_DOCA,    8, 0x40,
                          0x8A,
                          0x00,
                          0x00,
                          0x29,  // Source equalizing period time = 22.5 us
                          0x19,  // Timing for "Gate start" = 25 (Tclk)
                          0xA5,  // Timing for "Gate End" = 37 (Tclk), Gate driver EQ ON
                          0x33,
          CMD_PWCTR2,  1, 0x06,  // Power control 2 // VAP(GVDD)/VAN(GVCL) = +/-3.85 + vcom
          CMD_PWCTR3,  1, 0xA7,  // Power control 3 // Source low, Gamma high
          CMD_VMCTR,   1 + CMD_INIT_DELAY, 0x18, 120,  // VCOM Control // VCOM = 0.9
          CMD_GMCTRP1,14, 0xF0, 0x09, 0x0B, 0x06, 0x04, 0x15, 0x2F,
                          0x54, 0x42, 0x3C, 0x17, 0x14, 0x18, 0x1B,
          CMD_GMCTRN1,14 + CMD_INIT_DELAY,
                          0xE0, 0x09, 0x0B, 0x06, 0x04, 0x03, 0x2B,
                          0x43, 0x42, 0x3B, 0x16, 0x14, 0x17, 0x1B,
                          120,
          CMD_CSCON,   1, 0x3C,  // Disable extension command 2 partI
          CMD_CSCON,   1, 0x69,  // Disable extension command 2 partII

          CMD_SLPOUT , 0 + CMD_INIT_DELAY, 130,  // Exit sleep mode
          CMD_IDMOFF , 0,
          CMD_DISPON , 0 + CMD_INIT_DELAY, 100,  // Display on
          0xFF,0xFF,  // end
      };
      switch (listno) {
        case 0:  return list0;
        default: return nullptr;
      }
    }

    // ST7796 readback returns pixels in the same byte order they were written (unlike the
    // Panel_LCD default, which forces rgb888_3Byte on read). Matches LovyanGFX's Panel_ST7796.
    void setColorDepth_impl(color_depth_t depth) override {
      _write_depth = ((int)depth & color_depth_t::bit_mask) > 16 ? rgb888_3Byte : rgb565_2Byte;
      _read_depth  = _write_depth;
    }
  };

//----------------------------------------------------------------------------
 }
}
