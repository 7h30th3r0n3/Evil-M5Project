#pragma once
// Offline satellite/street map + Strava-style position tracking - faithful port
// of V1 src/mapview.h (mapViewUI). Tiles 256x256 at /evil/maps/{z}/{x}/{y}.jpg
// (ESRI World Imagery, JPEG) or .png (OSM street), blitted directly via M5GFX
// drawJpgFile/drawPngFile (no full framebuffer -> OK without PSRAM). Overlays
// the GPS position, geofences and the recorded track (distance + speed),
// exportable as GPX. Shared by Wardriving (satellite page) and Geofences.
//
// DEVICE NOTE: tile JPEG/PNG decode is an M5GFX feature the abstract Display
// facade does not expose, so this view draws through M5Cardputer.Display +
// M5Canvas directly (the same board-coupled escape hatch tagtinker uses). The
// rest of the firmware stays device-agnostic; a facade drawJpg primitive would
// restore full agnosticism here too.
#include <M5Unified.h>   // M5.Display + M5Canvas (portable; was M5Cardputer.h which the P4 toolchain lacks)
#include "../../core/sd_card.h"
#include <math.h>
#include <time.h>
#include "gps_core.h"        // GpsCore + gpsx::GeoCtx/geoLoad/geoCheck/geoLogEvent/geoDistM/geoFree
#include "../../core/board.h"

namespace evil {   // gps_core.h puts GpsCore/geo* in evil::gpsx; stay in evil so gpsx:: resolves
namespace mapview {

static const int TILE   = 256;
static const int ZMIN   = 13, ZMAX = 17;   // levels produced by tools/map_tiles_downloader.py
static const int MAXTRK = 1200;            // max track points (~9.6 KB heap)

// UTC epoch from the GPS date/time (days-from-civil, H. Hinnant). 0 = no fix.
static uint32_t mvGpsEpoch(TinyGPSPlus& g) {
  if (!g.date.isValid() || !g.time.isValid() || g.date.year() < 2020) return 0;
  int y = g.date.year(), m = g.date.month(), d = g.date.day();
  int hh = g.time.hour(), mm = g.time.minute(), ss = g.time.second();
  y -= (m <= 2);
  long era = (y >= 0 ? y : y - 399) / 400;
  unsigned yoe = (unsigned)(y - era * 400);
  unsigned doy = (153u * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
  unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
  long days = era * 146097L + (long)doe - 719468L;
  return (uint32_t)(days * 86400L + hh * 3600L + mm * 60L + ss);
}

static void deg2tilef(double lat, double lon, int z, double& xf, double& yf) {
  double n = (double)(1 << z);
  xf = (lon + 180.0) / 360.0 * n;
  yf = (1.0 - asinh(tan(lat * M_PI / 180.0)) / M_PI) / 2.0 * n;
}
static void tilef2deg(double xf, double yf, int z, double& lat, double& lon) {
  double n = (double)(1 << z);
  lon = xf / n * 360.0 - 180.0;
  lat = atan(sinh(M_PI * (1.0 - 2.0 * yf / n))) * 180.0 / M_PI;
}
static inline const char* tileBase() { return evilFS().exists("/evil/maps") ? "/evil/maps" : "/maps"; }

// Blocking map UI. Reuses the caller's already-begun GpsCore. Returns on BACK.
// startLat/startLon = initial centre (used until the first GPS fix).
static void run(gpsx::GpsCore& gps, double startLat, double startLon) {
  auto& d = M5.Display;
  const uint16_t NAVY = 0x000F, GRN = TFT_GREEN, WHT = TFT_WHITE;
  if (evilFS().exists("/maps") && !evilFS().exists("/evil/maps")) {
    d.fillScreen(TFT_BLACK); d.setTextColor(TFT_CYAN, TFT_BLACK); d.setTextSize(1);
    d.setCursor(6, 40); d.print("Migrating /maps -> /evil/maps ...");
    evilFS().mkdir("/evil"); evilFS().rename("/maps", "/evil/maps");
  }
  const char* mb = tileBase();
  const int W = d.width(), H = d.height();
  int z = 16;
  double cLat = startLat, cLon = startLon;
  bool followGps = true;
  gpsx::GeoCtx geo = gpsx::geoLoad();
  bool need = true; uint32_t lastGps = 0;
  char banner[48] = ""; uint32_t bannerUntil = 0; uint16_t bannerCol = TFT_GREEN;

  float*    tLat  = (float*)malloc(MAXTRK * sizeof(float));
  float*    tLon  = (float*)malloc(MAXTRK * sizeof(float));
  uint32_t* tTime = (uint32_t*)malloc(MAXTRK * sizeof(uint32_t));
  bool trkOk = (tLat && tLon && tTime);
  int tN = 0; bool rec = false; double distM = 0.0; float lastSpd = 0.0f;

  auto pan = [&](int dpx, int dpy) {
    double xf, yf; deg2tilef(cLat, cLon, z, xf, yf);
    xf += (double)dpx / TILE; yf += (double)dpy / TILE;
    tilef2deg(xf, yf, z, cLat, cLon);
    followGps = false; need = true;
  };

  // off-screen double buffer -> zero flicker; fall back to direct draw if RAM is short.
  M5Canvas cv(&d);
  cv.setColorDepth(16); bool spr = cv.createSprite(W, H);        // 64 KB full-colour
  if (!spr) { cv.setColorDepth(8); spr = cv.createSprite(W, H); } // 32 KB palette fallback
  lgfx::LovyanGFX* g = spr ? (lgfx::LovyanGFX*)&cv : (lgfx::LovyanGFX*)&d;

  Input* in = board().input;
  for (;;) {
    gps.feed();
    TinyGPSPlus& tg = gps.raw();
    bool fix = tg.location.isValid();
    double gLat = fix ? tg.location.lat() : 0, gLon = fix ? tg.location.lng() : 0;
    if (fix && tg.speed.isValid()) lastSpd = tg.speed.kmph();

    if (fix) {
      char zn[24] = "", za[28] = "";
      int ev = gpsx::geoCheck(geo, (float)gLat, (float)gLon, zn, sizeof(zn), za, sizeof(za));
      if (ev != 0) {
        char iso[25] = ""; uint32_t ep = mvGpsEpoch(tg);
        if (ep) { time_t tt = (time_t)ep; struct tm tmv; gmtime_r(&tt, &tmv); strftime(iso, sizeof iso, "%Y-%m-%dT%H:%M:%SZ", &tmv); }
        gpsx::geoLogEvent(zn, ev, (float)gLat, (float)gLon, iso[0] ? iso : nullptr);
        bannerCol = (ev > 0) ? TFT_GREEN : TFT_ORANGE;
        snprintf(banner, sizeof(banner), "%s zone: %s", ev > 0 ? "ENTER" : "EXIT", zn);
        bannerUntil = millis() + 2500; need = true;
        // NOTE: the geofence zone ACTION (V1 runByName) fires from the Wardriving module
        // (the drive-and-trigger path). This manual map viewer only logs + banners the
        // zone event; it is a nested blocking UI, so it does not itself launch a module.
      }
    }

    if (rec && trkOk && fix) {
      if (tN == 0) { tLat[tN] = gLat; tLon[tN] = gLon; tTime[tN] = mvGpsEpoch(tg); tN++; need = true; }
      else {
        double seg = gpsx::geoDistM(tLat[tN - 1], tLon[tN - 1], gLat, gLon);
        if (seg >= 5.0 && tN < MAXTRK) { distM += seg; tLat[tN] = gLat; tLon[tN] = gLon; tTime[tN] = mvGpsEpoch(tg); tN++; need = true; }
      }
    }
    if (followGps && fix && millis() - lastGps > 1200) { cLat = gLat; cLon = gLon; lastGps = millis(); need = true; }
    if (banner[0] && millis() >= bannerUntil) { banner[0] = 0; need = true; }

    if (need) {
      need = false;
      if (!spr) d.startWrite();
      if (spr) g->fillScreen(TFT_BLACK);
      double xf, yf; deg2tilef(cLat, cLon, z, xf, yf);
      int tx0 = (int)floor(xf), ty0 = (int)floor(yf);
      int missing = 0;
      // Tiles each side of centre, scaled to the panel: a fixed 3x3 (768px) left black bands on the
      // big Tab5 (1280x720). W/(2*TILE)+1 keeps the Cardputer/Core2 at the original +-1 and expands
      // only for larger screens; off-screen tiles are culled below, so extra range is free.
      const int ntx = W / (2 * TILE) + 1, nty = H / (2 * TILE) + 1;
      for (int tx = tx0 - ntx; tx <= tx0 + ntx; tx++)
        for (int ty = ty0 - nty; ty <= ty0 + nty; ty++) {
          int sx = (int)lround(W / 2.0 - (xf - tx) * TILE);
          int sy = (int)lround(H / 2.0 - (yf - ty) * TILE);
          if (sx <= -TILE || sx >= W || sy <= -TILE || sy >= H) continue;
          char pj[56], pp[56];
          snprintf(pj, sizeof(pj), "%s/%d/%d/%d.jpg", mb, z, tx, ty);
          snprintf(pp, sizeof(pp), "%s/%d/%d/%d.png", mb, z, tx, ty);
          if (evilFS().exists(pj)) g->drawJpgFile(SD, pj, sx, sy);
          else if (evilFS().exists(pp)) g->drawPngFile(SD, pp, sx, sy);
          else { missing++; g->fillRect(sx < 0 ? 0 : sx, sy < 0 ? 0 : sy, TILE, TILE, 0x2104); }
        }
      if (trkOk && tN > 1) {
        int px0 = 0, py0 = 0; bool have = false;
        for (int i = 0; i < tN; i++) {
          double gx, gy; deg2tilef(tLat[i], tLon[i], z, gx, gy);
          int px = (int)lround(W / 2.0 + (gx - xf) * TILE);
          int py = (int)lround(H / 2.0 + (gy - yf) * TILE);
          if (have && !(px0 < -5 && px < -5) && !(px0 > W + 5 && px > W + 5))
            g->drawLine(px0, py0, px, py, TFT_MAGENTA);
          px0 = px; py0 = py; have = true;
        }
      }
      for (int i = 0; i < geo.count; i++) {
        double gx, gy; deg2tilef(geo.zones[i].lat, geo.zones[i].lon, z, gx, gy);
        int px = (int)lround(W / 2.0 + (gx - xf) * TILE);
        int py = (int)lround(H / 2.0 + (gy - yf) * TILE);
        if (px < -30 || px > W + 30 || py < -30 || py > H + 30) continue;
        double mPerTile = 40075016.686 * cos(geo.zones[i].lat * M_PI / 180.0) / (double)(1 << z);
        int rpx = (int)(geo.zones[i].radius / mPerTile * TILE);
        if (rpx > 2 && rpx < 500) g->drawCircle(px, py, rpx, TFT_ORANGE);
        g->fillCircle(px, py, 3, TFT_ORANGE);
      }
      if (fix) { g->fillCircle(W / 2, H / 2, 4, followGps ? TFT_RED : TFT_BLUE); g->drawCircle(W / 2, H / 2, 6, TFT_WHITE); }
      else { g->drawLine(W/2-5, H/2, W/2+5, H/2, TFT_RED); g->drawLine(W/2, H/2-5, W/2, H/2+5, TFT_RED); }
      g->fillRect(0, 0, W, 12, NAVY);
      g->setTextColor(GRN, NAVY); g->setTextSize(1); g->setCursor(2, 2);
      g->printf("z%d %s %s", z, fix ? "GPS" : "no-fix", followGps ? "follow" : "free");
      if (!followGps && fix) { g->setTextColor(TFT_CYAN, NAVY); g->print("  g=GPS"); }
      if (missing) { g->setTextColor(TFT_ORANGE, NAVY); g->setCursor(W - 60, 2); g->printf("%d miss", missing); }
      g->fillRect(0, H - 10, W, 10, NAVY);
      g->setTextColor(rec ? TFT_RED : WHT, NAVY); g->setCursor(2, H - 9);
      if (trkOk) g->printf(W < 240 ? "%s %.1fk %.0f =z r" : "%s %.2fkm %.0fkm/h  =/-zoom r=rec", rec ? "REC" : "---", distM / 1000.0, lastSpd);
      else g->print(W < 240 ? "no trk  =z BACK" : "track n/a (RAM)  =/- zoom  BACK exit");
      if (banner[0] && millis() < bannerUntil) {
        g->fillRoundRect(8, 15, W - 16, 18, 4, bannerCol);
        g->setTextColor(TFT_BLACK, bannerCol); g->setTextSize(1);
        g->setCursor(14, 20); g->printf("%.*s", W < 240 ? (W - 28) / 6 : (int)strlen(banner), banner);   // clamp banner to the box on narrow panels
      }
      if (spr) cv.pushSprite(0, 0);
      else d.endWrite();
    }

    // input: Nav arrows pan, Nav::BACK exits; chars =/-/g/r via nextChar (V1 keys).
    in->update();
    Nav nav = in->next();
    char k = in->nextChar();
    if (nav == Nav::BACK) break;
    else if (nav == Nav::UP)    { pan(0, -48); }
    else if (nav == Nav::DOWN)  { pan(0, +48); }
    else if (nav == Nav::LEFT)  { pan(-48, 0); }
    else if (nav == Nav::RIGHT) { pan(+48, 0); }
    else if (nav == Nav::SELECT) { z = (z < ZMAX) ? z + 1 : ZMIN; need = true; }   // SELECT (free) cycles zoom: arrows pan, so button boards reach zoom
    if (k == '=' || k == '+') { if (z < ZMAX) { z++; need = true; } }
    else if (k == '-' || k == '_') { if (z > ZMIN) { z--; need = true; } }
    else if (k == 'g') { followGps = !followGps; if (followGps && fix) { cLat = gLat; cLon = gLon; lastGps = millis(); } need = true; }
    else if (k == 'r') { rec = !rec; need = true; }
    delay(8);
  }
  if (spr) cv.deleteSprite();

  // GPX export of the track (importable into Strava / Komoot / etc.)
  if (trkOk && tN > 1) {
    evilFS().mkdir("/evil"); evilFS().mkdir("/evil/tracks");
    char fn[48]; int k = 0;
    do { snprintf(fn, sizeof(fn), "/evil/tracks/trk_%03d.gpx", k++); } while (evilFS().exists(fn) && k < 1000);
    File f = evilFS().open(fn, FILE_WRITE);
    if (f) {
      f.print(F("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                "<gpx version=\"1.1\" creator=\"EvilCardputer\" xmlns=\"http://www.topografix.com/GPX/1/1\">\n<trk><name>EvilCardputer</name><trkseg>\n"));
      for (int i = 0; i < tN; i++) {
        f.printf("<trkpt lat=\"%.6f\" lon=\"%.6f\">", (double)tLat[i], (double)tLon[i]);
        if (tTime[i]) {
          time_t tt = (time_t)tTime[i]; struct tm tmv; gmtime_r(&tt, &tmv);
          char ts[25]; strftime(ts, sizeof ts, "%Y-%m-%dT%H:%M:%SZ", &tmv);
          f.printf("<time>%s</time>", ts);
        }
        f.print("</trkpt>\n");
      }
      f.print(F("</trkseg></trk></gpx>\n"));
      f.close();
      d.fillScreen(TFT_BLACK); d.setTextColor(TFT_GREEN, TFT_BLACK); d.setCursor(4, 40);
      d.printf("GPX track saved:\n %s\n %d pts  %.2f km", fn, tN, distM / 1000.0);
      delay(2200);
    }
  }
  if (tLat) free(tLat);
  if (tLon) free(tLon);
  if (tTime) free(tTime);
  gpsx::geoFree(geo);
}

}  // namespace mapview
}  // namespace evil
