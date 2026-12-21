#pragma once
// Real ILI9341 panel for the generic (family-C) backend.
//
// WHY THIS EXISTS: lgfx_generic.h must use M5GFX's BUNDLED lgfx (not standalone LovyanGFX), or two
// copies of lgfx::v1 collide (see the note at the top of lgfx_generic.h). But M5GFX ships only
// Panel_ILI9342 (the M5 ILI934x variant), NOT Panel_ILI9341. Some CYD (ESP32-2432S028R) units are
// GENUINE ILI9341 controllers: they render a glitched image under the ILI9342 init (verified on a
// second CYD unit), while the stock ILI9341 init is clean. So we subclass M5GFX's lgfx::v1::Panel_LCD
// here and supply the stock ILI9341 init sequence. This keeps a single lgfx::v1 in the build.
//
// The init command list is the stock ILI9341 sequence from LovyanGFX (FreeBSD licence, (c)
// lovyan03); only the register values (facts) are reused, transcribed onto M5GFX's Panel_LCD base.
#include <lgfx/v1/panel/Panel_LCD.hpp>

namespace lgfx {
 inline namespace v1 {

  struct Panel_ILI9341 : public Panel_LCD {
    Panel_ILI9341(void) {
      _cfg.memory_width  = _cfg.panel_width  = 240;   // ILI9341 is portrait-native 240x320;
      _cfg.memory_height = _cfg.panel_height = 320;    // landscape via setRotation() (SETROT=1/3)
    }

   protected:
    static constexpr uint8_t CMD_FRMCTR1 = 0xB1;
    static constexpr uint8_t CMD_DFUNCTR = 0xB6;
    static constexpr uint8_t CMD_PWCTR1  = 0xC0;
    static constexpr uint8_t CMD_PWCTR2  = 0xC1;
    static constexpr uint8_t CMD_VMCTR1  = 0xC5;
    static constexpr uint8_t CMD_VMCTR2  = 0xC7;
    static constexpr uint8_t CMD_GMCTRP1 = 0xE0;
    static constexpr uint8_t CMD_GMCTRN1 = 0xE1;
    static constexpr uint8_t CMD_GAMMASET= 0x26;

    const uint8_t* getInitCommands(uint8_t listno) const override {
      static constexpr uint8_t list0[] = {
          0xEF       , 3, 0x03,0x80,0x02,
          0xCF       , 3, 0x00,0xC1,0x30,
          0xED       , 4, 0x64,0x03,0x12,0x81,
          0xE8       , 3, 0x85,0x00,0x78,
          0xCB       , 5, 0x39,0x2C,0x00,0x34,0x02,
          0xF7       , 1, 0x20,
          0xEA       , 2, 0x00,0x00,
          CMD_PWCTR1 , 1, 0x23,
          CMD_PWCTR2 , 1, 0x10,
          CMD_VMCTR1 , 2, 0x3e,0x28,
          CMD_VMCTR2 , 1, 0x86,
          CMD_FRMCTR1, 2, 0x00,0x13,
          0xF2       , 1, 0x00,
          CMD_GAMMASET,1, 0x01,   // Gamma curve 1
          CMD_GMCTRP1,15, 0x0F,0x31,0x2B,0x0C,0x0E,0x08,0x4E,0xF1,0x37,0x07,0x10,0x03,0x0E,0x09,0x00,
          CMD_GMCTRN1,15, 0x00,0x0E,0x14,0x03,0x11,0x07,0x31,0xC1,0x48,0x08,0x0F,0x0C,0x31,0x36,0x0F,
          CMD_DFUNCTR, 3, 0x08,0xC2,0x27,
          CMD_SLPOUT , 0 + CMD_INIT_DELAY, 120,   // exit sleep
          CMD_IDMOFF , 0,
          CMD_DISPON , 0 + CMD_INIT_DELAY, 100,
          0xFF,0xFF,  // end
      };
      switch (listno) {
        case 0:  return list0;
        default: return nullptr;
      }
    }
  };

//----------------------------------------------------------------------------
 }
}
