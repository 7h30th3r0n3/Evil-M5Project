#pragma once
// Shared GPS + geo + Wigle-CSV core for the wardriving/wigle/geofence modules.
// Byte-faithful to V1 (geoDistM/geoBearing, GeoFence/GeoCtx, WigleWifi-1.4 header,
// wdAuthWigle, geoLoad/geoCheck/geoLogEvent). Device note: V1 read the GPS on a
// HardwareSerial at board-specific RX pin (GPIO1 on the normal Cardputer). V2 boards
// now declare their Port A GNSS UART in board.h (pins.gps_rx/gps_tx); GpsCore::begin()
// prefers a saved "gps_rx"/"gps_tx" cfg (what GPS Diagnostics auto-detect persists),
// then the board pins, then the gps_pins_mode fallback (GPS_RX_DEFAULT only if none).
#include <Arduino.h>
#include <TinyGPSPlus.h>      // TODO(build): confirm TinyGPSPlus is in the V2 libs (V1 used it)
#include <math.h>
#include "../../core/storage.h"
#include "../../core/board.h"   // boardGpsDefaultMode()

namespace evil {
namespace gpsx {

// V1 gpsRxPin: 15 on Cardputer ADV (GPS/BDS HAT, RX=15/TX=13), 1 on the "normal"
// Cardputer (RX=1/TX=2). V1 toggled via "Switch GPS Pins" (ino:8363). The GNSS/LoRa
// HAT is the ADV-style one, so 15 is the default here; override with config "gps_rx"
// (and "gps_baud", V1 baudrate_gps=115200) for a normal Cardputer. Device-validated:
// GPIO15@115200 streams NMEA with a valid fix.
static constexpr int GPS_RX_DEFAULT = 15;
static constexpr int GPS_PINS_MODE_DEFAULT = 1;   // 1 = Cardputer ADV HAT (HW-validated here)

// Per-board default GPS UART baud. Most GNSS (Cardputer HAT, generic NEO-6/8) stream at 115200;
// a board with a different onboard module overrides via -DEVIL_GPS_BAUD (T-Deck Plus = u-blox
// MIA-M10Q at 38400). The "gps_baud" config key still overrides this at runtime.
#ifndef EVIL_GPS_BAUD
#define EVIL_GPS_BAUD 115200
#endif

// ---- GPS reader: TinyGPSPlus over UART, fed cooperatively from loop() ----
class GpsCore {
 public:
  void begin(int rxPin = -1, uint32_t baud = 0) {
    if (started_) return;
#if defined(BOARD_PAPERMONO)
    return;   // no GPS port here, and a card prepared on a Cardputer may say gps_rx=15: the e-paper clock
#endif
    int txPin = -1;
    if (rxPin < 0) {
      // The two supported wirings (both implemented, selected by Settings "Switch GPS
      // Pins" -> gps_pins_mode, like V1): mode 1 = Cardputer ADV GNSS/LoRa HAT (RX15/TX13),
      // mode 0 = normal Cardputer Grove (RX1, no TX). An explicit "gps_rx"/"gps_tx" config
      // still overrides for a manual wiring.
      int rxCfg = storage().cfgInt("gps_rx", -1);
      if (rxCfg >= 0) { rxPin = rxCfg; txPin = storage().cfgInt("gps_tx", -1); }
      else if (board().pins.gps_rx >= 0) { rxPin = board().pins.gps_rx; txPin = board().pins.gps_tx; }  // board-declared GNSS UART (ADV: 15/13)
      else {
        int mode = storage().cfgInt("gps_pins_mode", boardGpsDefaultMode());   // default = board auto-detect (V1)
        if (mode == 0) { rxPin = 1;  txPin = -1; }   // normal Cardputer
        else           { rxPin = 15; txPin = 13; }   // ADV HAT
      }
    }
    // Key is "baudrate_gps" (V1 canonical, the one Settings + GPS Diagnostics read/write). EVIL_GPS_BAUD
    // is the per-board default (T-Deck Plus = 38400) when nothing is saved. (Was "gps_baud": a stray key
    // Settings never wrote, so changing the baud in Settings had no effect on the actual reader.)
    if (baud == 0)  baud  = (uint32_t)storage().cfgInt("baudrate_gps", EVIL_GPS_BAUD);
    // Force a clean UART re-init: GPS Diagnostics drives the SAME UART1 through its own
    // HardwareSerial instance, and its open/close sweep can leave the driver in a state
    // that a plain begin() does not recover (the live reader then reads nothing until a
    // hardware reset). end() first -> uart_driver_delete, so begin() installs fresh.
    ser_.end();
    ser_.begin(baud, SERIAL_8N1, rxPin, txPin);
    started_ = true;
  }
  void end() { if (started_) { ser_.end(); started_ = false; } }
  void feed() { while (started_ && ser_.available()) gps_.encode(ser_.read()); }
  bool   fix()   { return gps_.location.isValid(); }
  double lat()   { return gps_.location.lat(); }
  double lon()   { return gps_.location.lng(); }
  double alt()   { return gps_.altitude.meters(); }
  int    sats()  { return (int)gps_.satellites.value(); }
  float  hdop()  { return gps_.hdop.isValid() ? gps_.hdop.hdop() : 0; }
  float  kmph()  { return gps_.speed.isValid() ? gps_.speed.kmph() : 0; }
  TinyGPSPlus& raw() { return gps_; }

  // V1 formatTimeFromGPS(): "YYYY-MM-DD HH:MM:SS" from the GPS date/time.
  String timeStr() {
    char b[24];
    if (gps_.date.isValid() && gps_.time.isValid())
      snprintf(b, sizeof b, "%04d-%02d-%02d %02d:%02d:%02d",
               gps_.date.year(), gps_.date.month(), gps_.date.day(),
               gps_.time.hour(), gps_.time.minute(), gps_.time.second());
    else snprintf(b, sizeof b, "0000-00-00 00:00:00");
    return String(b);
  }
 private:
  HardwareSerial ser_{1};
  TinyGPSPlus    gps_;
  bool           started_ = false;
};

// ---- geo math (V1 verbatim) ----
static inline float geoDistM(float lat1, float lon1, float lat2, float lon2) {
  const float R = 6371000.0f;
  float dLat = radians(lat2 - lat1), dLon = radians(lon2 - lon1);
  float a = sinf(dLat / 2) * sinf(dLat / 2) +
            cosf(radians(lat1)) * cosf(radians(lat2)) * sinf(dLon / 2) * sinf(dLon / 2);
  return R * 2.0f * atan2f(sqrtf(a), sqrtf(1.0f - a));
}
static inline float geoBearing(float lat1, float lon1, float lat2, float lon2) {
  float dLon = radians(lon2 - lon1);
  float y = sinf(dLon) * cosf(radians(lat2));
  float x = cosf(radians(lat1)) * sinf(radians(lat2)) -
            sinf(radians(lat1)) * cosf(radians(lat2)) * cosf(dLon);
  float b = degrees(atan2f(y, x));
  if (b < 0) b += 360.0f;
  return b;
}

// ---- geofences (V1 verbatim; Storage instead of raw SD) ----
struct GeoFence { float lat, lon, radius; char name[24]; char action[28]; bool inside; };
struct GeoCtx   { GeoFence* zones; int count; };

static GeoCtx geoLoad(const char* path = "/evil/wardriving/geofences.txt") {
  GeoCtx ctx = { nullptr, 0 };
  fs::File f = storage().open(path, "r", false);
  if (!f) return ctx;
  int n = 0;
  while (f.available()) { String l = f.readStringUntil('\n'); l.trim(); if (l.length() && l[0] != '#') n++; }
  if (n <= 0) { f.close(); return ctx; }
  if (n > 32) n = 32;
  ctx.zones = (GeoFence*)calloc(n, sizeof(GeoFence));
  if (!ctx.zones) { f.close(); return ctx; }
  f.seek(0); int i = 0;
  while (f.available() && i < n) {
    String l = f.readStringUntil('\n'); l.trim();
    if (!l.length() || l[0] == '#') continue;
    int c1 = l.indexOf(','); int c2 = (c1 >= 0) ? l.indexOf(',', c1 + 1) : -1;
    int c3 = (c2 >= 0) ? l.indexOf(',', c2 + 1) : -1;
    int c4 = (c3 >= 0) ? l.indexOf(',', c3 + 1) : -1;
    if (c1 < 0 || c2 < 0) continue;
    ctx.zones[i].lat = l.substring(0, c1).toFloat();
    ctx.zones[i].lon = l.substring(c1 + 1, c2).toFloat();
    ctx.zones[i].radius = (c3 > 0 ? l.substring(c2 + 1, c3) : l.substring(c2 + 1)).toFloat();
    String nm = (c3 > 0) ? (c4 > 0 ? l.substring(c3 + 1, c4) : l.substring(c3 + 1)) : String("zone");
    String ac = (c4 > 0) ? l.substring(c4 + 1) : String("");
    nm.trim(); ac.trim();
    strncpy(ctx.zones[i].name, nm.c_str(), sizeof(ctx.zones[i].name) - 1);
    ctx.zones[i].name[sizeof(ctx.zones[i].name) - 1] = 0;
    strncpy(ctx.zones[i].action, ac.c_str(), sizeof(ctx.zones[i].action) - 1);
    ctx.zones[i].action[sizeof(ctx.zones[i].action) - 1] = 0;
    ctx.zones[i].inside = false; i++;
  }
  f.close(); ctx.count = i; return ctx;
}
static void geoFree(GeoCtx& ctx) { if (ctx.zones) { free(ctx.zones); ctx.zones = nullptr; } ctx.count = 0; }

static int geoCheck(GeoCtx& ctx, float lat, float lon, char* outName, size_t outLen,
                    char* outAction = nullptr, size_t outActionLen = 0) {
  for (int i = 0; i < ctx.count; i++) {
    float d = geoDistM(lat, lon, ctx.zones[i].lat, ctx.zones[i].lon);
    bool now = (d <= ctx.zones[i].radius);
    if (now != ctx.zones[i].inside) {
      ctx.zones[i].inside = now;
      if (outName && outLen) { strncpy(outName, ctx.zones[i].name, outLen - 1); outName[outLen - 1] = 0; }
      if (outAction && outActionLen) { strncpy(outAction, ctx.zones[i].action, outActionLen - 1); outAction[outActionLen - 1] = 0; }
      return now ? 1 : -1;
    }
  }
  return 0;
}
static void geoLogEvent(const char* name, int evt, float lat, float lon, const char* timeStr) {
  fs::File f = storage().open("/evil/wardriving/geofence-events.txt", "a", true);
  if (!f) return;
  f.printf("%s,%s,%s,%.6f,%.6f\n", timeStr ? timeStr : "", evt > 0 ? "ENTER" : "EXIT", name, lat, lon);
  f.close();
}

// ---- Wigle CSV (V1 verbatim) ----
inline String wiglePreHeader() {
  return String("WigleWifi-1.4,appRelease=v2.0.0,model=Evil-Cardputer,release=v2.0.0,"
                "device=Evil-Cardputer,display=7h30th3r0n3,board=M5Cardputer,brand=M5Stack");
}
inline String wigleHeader() {
  return String("MAC,SSID,AuthMode,FirstSeen,Channel,RSSI,CurrentLatitude,"
                "CurrentLongitude,AltitudeMeters,AccuracyMeters,Type");
}
// V1 wdAuthWigle(): WigleWifi AuthMode string for an esp wifi auth code.
inline const char* wdAuthWigle(uint8_t a) {
  // Exact V1 wdAuthWigle (ino:11349-11351): open is the default, and the open
  // check downstream matches "[OPEN][ESS]" (ino:11877). The earlier V2 strings
  // (case 0 "[ESS]", 4/5/6 shifted, default "[ESS]") corrupted both the CSV
  // AuthMode column and open-network detection.
  switch (a) {
    case 1: return "[WEP][ESS]";
    case 2: return "[WPA-PSK][ESS]";
    case 3: return "[WPA2-PSK][ESS]";
    case 4: return "[WPA2-EAP][ESS]";
    case 5: return "[WPA3-SAE][ESS]";
    case 6: return "[OWE][ESS]";
    default: return "[OPEN][ESS]";                // WIFI_AUTH_OPEN (code 0) + unknown
  }
}

}  // namespace gpsx
}  // namespace evil
