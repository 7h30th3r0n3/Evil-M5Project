/**
 * @file      tca8418_tpager.h
 * @brief     Self-contained, header-only driver for the TI TCA8418 I2C
 *            keyboard-matrix controller as wired on the LilyGo T-LoRa-Pager
 *            (ESP32-S3) BlackBerry-style QWERTY keyboard.
 *
 * Target    LilyGo T-LoRa-Pager, TCA8418 at I2C addr 0x34, main bus SDA=3 SCL=2.
 *           The keyboard INT line is on GPIO6 (optional; this driver polls the
 *           event FIFO and does not require the INT). The TCA8418 reset/enable
 *           lines are driven by the XL9555 I/O expander and are assumed to be
 *           already released by a separate expander-init step -- this header
 *           does NOT touch power/reset.
 *
 * Keymap    Derived verbatim from LilyGoLib (MIT, Lewis He / Shenzhen Xinyuan),
 *           file src/LilyGo_LoRa_Pager.cpp, the `keymap[4][10]`, `symbol_map[4][10]`
 *           and `keyboardConfig` (ModifierKeyConfig) tables, and the event-decode
 *           logic in src/input/LilyGoKeyboard.cpp (getEvent / update()).
 *           https://github.com/Xinyuan-LilyGO/LilyGoLib
 *
 * Only <Wire.h> is required. No external library (Adafruit_TCA8418) is used; the
 * needed register access is re-implemented inline here.
 *
 * SPDX-License-Identifier: MIT (keymap/register logic adapted from LilyGoLib)
 */

#ifndef EVIL_TCA8418_TPAGER_H
#define EVIL_TCA8418_TPAGER_H

#include <Arduino.h>
#include <Wire.h>

namespace evil {

// ---------------------------------------------------------------------------
// Board wiring (LilyGo T-LoRa-Pager)
// ---------------------------------------------------------------------------
#ifndef TPAGER_I2C_SDA
#define TPAGER_I2C_SDA 3
#endif
#ifndef TPAGER_I2C_SCL
#define TPAGER_I2C_SCL 2
#endif
#ifndef TPAGER_KB_INT
#define TPAGER_KB_INT 6   // optional keyboard interrupt line; unused when polling
#endif
#ifndef TPAGER_KB_ADDR
#define TPAGER_KB_ADDR 0x34
#endif

// ---------------------------------------------------------------------------
// TCA8418 register map (standard datasheet register set)
// ---------------------------------------------------------------------------
enum : uint8_t {
    TCA8418_REG_CFG              = 0x01, // configuration
    TCA8418_REG_INT_STAT         = 0x02, // interrupt status
    TCA8418_REG_KEY_LCK_EC       = 0x03, // key lock / event count (low nibble)
    TCA8418_REG_KEY_EVENT_A      = 0x04, // key event FIFO (next event)
    TCA8418_REG_GPIO_INT_STAT_1  = 0x11,
    TCA8418_REG_GPIO_INT_STAT_2  = 0x12,
    TCA8418_REG_GPIO_INT_STAT_3  = 0x13,
    TCA8418_REG_GPIO_INT_EN_1    = 0x1A,
    TCA8418_REG_GPIO_INT_EN_2    = 0x1B,
    TCA8418_REG_GPIO_INT_EN_3    = 0x1C,
    TCA8418_REG_KP_GPIO_1        = 0x1D, // ROW0..7 used for key scan
    TCA8418_REG_KP_GPIO_2        = 0x1E, // COL0..7 used for key scan
    TCA8418_REG_KP_GPIO_3        = 0x1F, // COL8..9 used for key scan
    TCA8418_REG_GPI_EM_1         = 0x20,
    TCA8418_REG_GPI_EM_2         = 0x21,
    TCA8418_REG_GPI_EM_3         = 0x22,
    TCA8418_REG_GPIO_DIR_1       = 0x23,
    TCA8418_REG_GPIO_DIR_2       = 0x24,
    TCA8418_REG_GPIO_DIR_3       = 0x25,
    TCA8418_REG_GPIO_INT_LVL_1   = 0x26,
    TCA8418_REG_GPIO_INT_LVL_2   = 0x27,
    TCA8418_REG_GPIO_INT_LVL_3   = 0x28,
};

// CFG register bits
enum : uint8_t {
    TCA8418_CFG_AI          = 0x80, // auto-increment
    TCA8418_CFG_GPI_E_CFG   = 0x40,
    TCA8418_CFG_OVR_FLOW_M  = 0x20,
    TCA8418_CFG_INT_CFG     = 0x10,
    TCA8418_CFG_OVR_FLOW_IEN= 0x08,
    TCA8418_CFG_K_LCK_IEN   = 0x04,
    TCA8418_CFG_GPI_IEN     = 0x02,
    TCA8418_CFG_KE_IEN      = 0x01, // key-event interrupt enable
};

// ---------------------------------------------------------------------------
// T-Pager matrix layout: 4 rows x 10 cols (from LilyGoLib keyboardConfig)
// ---------------------------------------------------------------------------
static const uint8_t TPAGER_KB_ROWS = 4;
static const uint8_t TPAGER_KB_COLS = 10;

// Raw (0-based) key numbers of the modifier / special keys.
// rawKeyNumber from the FIFO is 1-based; k = (rawKeyNumber & 0x7F) - 1.
// row = k / 10, col = k % 10 (TCA8418 10-column numbering).
// Values below match LilyGoLib ModifierKeyConfig for the T-Pager:
//   symbol_key_value = 0x1E, alt_key_value = 0x14,
//   caps_key_value   = 0x1C, backspace_value = 0x1D
enum : uint8_t {
    TPAGER_K_SYM   = 0x1E, // 30 -> row3,col0  (physical SPACE key, doubles as symbol modifier)
    TPAGER_K_ALT   = 0x14, // 20 -> row2,col0  (ALT key -- no alt layer exists, tracked only)
    TPAGER_K_SHIFT = 0x1C, // 28 -> row2,col8  (CAPS/shift key, momentary: hold to capitalize)
    TPAGER_K_BKSP  = 0x1D, // 29 -> row2,col9  (BACKSPACE)
};

// Sentinel returned for the Enter key (keymap gives '\n'; mapped to carriage
// return here). A caller wanting a dedicated "SELECT" action can treat this
// value as select.
static const int TPAGER_KEY_ENTER = '\r';

// ---------------------------------------------------------------------------
// NAVIGATION NOTE
// ---------------------------------------------------------------------------
// The T-LoRa-Pager QWERTY matrix has NO arrow / cursor / navigation keys.
// There are exactly: letters q..p / a..l, z..m, digits+symbols (held-Space
// layer), Enter, Backspace, Space, and the Alt / Caps modifiers.
// On-device navigation is done with the separate rotary encoder (handled by
// LilyGoRotaryInput in the stock firmware), NOT by this keyboard controller.
// Therefore this driver exposes no arrow sentinels; map navigation to the
// encoder, or (firmware choice) to Alt+letter combos at a higher layer.

// ---------------------------------------------------------------------------
// Internal state (single instance, portable header-only pattern)
// ---------------------------------------------------------------------------
struct TpagerKbState {
    TwoWire *wire;
    uint8_t  addr;
    bool     ready;
    bool     shiftHeld;    // CAPS key currently held
    bool     altHeld;      // ALT key currently held (no layer, informational)
    bool     symHeld;      // SPACE (symbol) key currently held
    bool     spacePending; // SPACE pressed, decision (space vs symbol prefix) pending
    bool     spaceUsed;    // another key was pressed while SPACE was held
};

inline TpagerKbState &tpagerKbState()
{
    static TpagerKbState s = {&Wire, TPAGER_KB_ADDR, false, false, false, false, false, false};
    return s;
}

// ---------------------------------------------------------------------------
// Low-level I2C register access
// ---------------------------------------------------------------------------
inline void tpagerKbWriteReg(uint8_t reg, uint8_t val)
{
    TpagerKbState &s = tpagerKbState();
    s.wire->beginTransmission(s.addr);
    s.wire->write(reg);
    s.wire->write(val);
    s.wire->endTransmission();
}

inline uint8_t tpagerKbReadReg(uint8_t reg)
{
    TpagerKbState &s = tpagerKbState();
    s.wire->beginTransmission(s.addr);
    s.wire->write(reg);
    if (s.wire->endTransmission(false) != 0) {
        return 0;
    }
    if (s.wire->requestFrom((int)s.addr, 1) != 1) {
        return 0;
    }
    return (uint8_t)s.wire->read();
}

// ---------------------------------------------------------------------------
// Keymap translation (LilyGoLib T-Pager tables)
// ---------------------------------------------------------------------------
// Returns the ASCII char for a 0-based raw key number given the modifier
// layer, or '\0' for an unmapped / modifier cell.
inline char tpagerKbMapChar(uint8_t k, bool symLayer, bool shift)
{
    // 4x10 character map (LilyGo_LoRa_Pager.cpp: keymap[4][10])
    static const char keymap[TPAGER_KB_ROWS][TPAGER_KB_COLS] = {
        {'q', 'w', 'e', 'r', 't', 'y', 'u', 'i', 'o', 'p'},
        {'a', 's', 'd', 'f', 'g', 'h', 'j', 'k', 'l', '\n'}, // col9 = Enter
        {'\0', 'z', 'x', 'c', 'v', 'b', 'n', 'm', '\0', '\0'}, // col0=ALT col8=CAPS col9=BKSP
        {' ', '\0', '\0', '\0', '\0', '\0', '\0', '\0', '\0', '\0'} // col0 = Space/sym
    };
    // 4x10 symbol map (LilyGo_LoRa_Pager.cpp: symbol_map[4][10]), active while
    // SPACE is held down (space_as_symbol_key = true, has_symbol_key = false).
    static const char symbol_map[TPAGER_KB_ROWS][TPAGER_KB_COLS] = {
        {'1', '2', '3', '4', '5', '6', '7', '8', '9', '0'},
        {'*', '/', '+', '-', '=', ':', '\'', '"', '@', '\0'},
        {'\0', '_', '$', ';', '?', '!', ',', '.', '\0', '\0'},
        {' ', '\0', '\0', '\0', '\0', '\0', '\0', '\0', '\0', '\0'}
    };

    uint8_t row = k / 10;
    uint8_t col = k % 10;
    if (row >= TPAGER_KB_ROWS || col >= TPAGER_KB_COLS) {
        return '\0';
    }
    char c = symLayer ? symbol_map[row][col] : keymap[row][col];
    if (!symLayer && shift && c >= 'a' && c <= 'z') {
        c = (char)(c - ('a' - 'A'));
    }
    return c;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * @brief Initialize the TCA8418 for the T-Pager 4x10 key-scan matrix.
 *
 * Does NOT drive reset/enable (XL9555 expander step owns those). Assumes the
 * shared I2C bus pins are SDA=3 / SCL=2; it (re)begins the bus on those pins,
 * which is safe/idempotent on ESP32.
 *
 * @param w    TwoWire bus (default Wire).
 * @param addr I2C address (default 0x34).
 * @return true if the controller ACKs on the bus, false otherwise.
 */
inline bool tpagerKbBegin(TwoWire &w = Wire, uint8_t addr = TPAGER_KB_ADDR)
{
    TpagerKbState &s = tpagerKbState();
    s.wire = &w;
    s.addr = addr;
    s.ready = false;
    s.shiftHeld = s.altHeld = s.symHeld = false;
    s.spacePending = s.spaceUsed = false;

    // Shared bus; expander init has usually already begun it. Re-begin on the
    // documented pins is safe on ESP32.
    w.begin((int)TPAGER_I2C_SDA, (int)TPAGER_I2C_SCL);

    // Probe for an ACK.
    w.beginTransmission(addr);
    if (w.endTransmission() != 0) {
        return false;
    }

    // --- Matrix setup: 4 rows (ROW0..3), 10 cols (COL0..9) ---
    // KP_GPIO1 = row mask (ROW0..7): 4 rows -> 0x0F
    tpagerKbWriteReg(TCA8418_REG_KP_GPIO_1, 0x0F);
    // KP_GPIO2 = col mask (COL0..7): 8 cols -> 0xFF
    tpagerKbWriteReg(TCA8418_REG_KP_GPIO_2, 0xFF);
    // KP_GPIO3 = col mask (COL8..9): 2 cols -> 0x03
    tpagerKbWriteReg(TCA8418_REG_KP_GPIO_3, 0x03);

    // --- Enable key-event interrupt + overflow handling in CFG ---
    // KE_IEN powers the key-event path/INT. (INT line optional on GPIO6.)
    tpagerKbWriteReg(TCA8418_REG_CFG, TCA8418_CFG_KE_IEN | TCA8418_CFG_OVR_FLOW_M | TCA8418_CFG_INT_CFG);

    // --- Flush any stale key events and clear interrupt flags ---
    for (uint8_t i = 0; i < 20; i++) {
        if (tpagerKbReadReg(TCA8418_REG_KEY_EVENT_A) == 0) break;
    }
    tpagerKbReadReg(TCA8418_REG_GPIO_INT_STAT_1);
    tpagerKbReadReg(TCA8418_REG_GPIO_INT_STAT_2);
    tpagerKbReadReg(TCA8418_REG_GPIO_INT_STAT_3);
    tpagerKbWriteReg(TCA8418_REG_INT_STAT, 0x03); // clear key + GPIO IRQ flags

    // Optional: configure the INT pin as input (polling works without it).
#ifdef TPAGER_KB_USE_INT
    pinMode(TPAGER_KB_INT, INPUT_PULLUP);
#endif

    s.ready = true;
    return true;
}

/**
 * @brief Poll the TCA8418 event FIFO and return the next freshly-PRESSED key.
 *
 * Drains modifier / release events internally, tracking shift (Caps), alt and
 * sym (Space) state across calls. Returns:
 *   - a printable ASCII char for a letter/digit/symbol press,
 *   - ' '  for a tap of Space (pressed+released with no other key in between),
 *   - '\b' for Backspace,
 *   - TPAGER_KEY_ENTER ('\r') for Enter,
 *   - -1 when there is no new pressed key.
 *
 * Shift (Caps) is momentary: holding it capitalizes letters. Holding Space
 * selects the symbol layer for the next key(s) (and emits no space in that
 * case). Alt is tracked but the T-Pager keymap has no alt layer, so it does
 * not alter output here.
 */
inline int tpagerKbRead()
{
    TpagerKbState &s = tpagerKbState();
    if (!s.ready) {
        return -1;
    }

    for (;;) {
        uint8_t ev = tpagerKbReadReg(TCA8418_REG_KEY_EVENT_A);
        if (ev == 0) {
            return -1; // FIFO empty
        }

        bool pressed = (ev & 0x80) != 0;
        uint8_t k = ev & 0x7F;
        if (k == 0) {
            return -1;
        }
        if (k > 97) {
            // Codes > 96 are GPIO (non key-scan) events on the TCA8418; ignore.
            continue;
        }
        k--; // 0-based key number

        // --- Modifier / special keys ---
        if (k == TPAGER_K_SYM) { // physical Space, doubles as symbol modifier
            if (pressed) {
                s.symHeld = true;
                s.spacePending = true;
                s.spaceUsed = false;
            } else {
                s.symHeld = false;
                bool emitSpace = s.spacePending && !s.spaceUsed;
                s.spacePending = false;
                s.spaceUsed = false;
                if (emitSpace) {
                    return ' ';
                }
            }
            continue;
        }
        if (k == TPAGER_K_SHIFT) { // Caps/shift (momentary)
            s.shiftHeld = pressed;
            continue;
        }
        if (k == TPAGER_K_ALT) {
            s.altHeld = pressed;
            continue;
        }
        if (k == TPAGER_K_BKSP) {
            if (pressed) {
                return '\b';
            }
            continue;
        }

        // --- Normal keys: emit only on press ---
        if (!pressed) {
            continue;
        }
        // A key pressed while Space is held means Space acted as a symbol
        // prefix, not as a space character.
        if (s.spacePending) {
            s.spaceUsed = true;
        }

        char c = tpagerKbMapChar(k, s.symHeld, s.shiftHeld);
        if (c == '\0') {
            continue; // unmapped cell
        }
        if (c == '\n') {
            return TPAGER_KEY_ENTER; // Enter -> '\r' (or treat as SELECT)
        }
        return (int)(unsigned char)c;
    }
}

} // namespace evil

#endif // EVIL_TCA8418_TPAGER_H
