#pragma once
// Geofences - faithful port of V1 geofenceMenu() + geoRadarUI/geoProgramUI/
// geoStatsUI/geoAddZoneHereUI (src/wigle_geofence.h). Menu: Program zones /
// Add zone HERE (GPS) / GPS radar (compass) / Stats-triggers / Active toggle.
// "Offline map + track" IS wired: this module launches mapview::run() (ESRI tile
// subsystem, map_view.h). Zones in /evil/wardriving/geofences.txt.
#include <Arduino.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/theme.h"
#include "../../core/layout.h"
#include "../../core/list_view.h"   // shared themed card list (menu)
#include "gps_core.h"
#include "map_view.h"
#include "../portal/text_input.h"   // shared on-device text entry (V1 promptInput)

namespace evil {

class GeofencesModule : public Module {
 public:
  const char* name() const override { return "Geofences"; }
  uint32_t    caps() const override { return CAP_SD; }   // GPS is a UART, not a radio
  uint16_t    heapBudgetK() const override { return 12; }

  bool enter(Context& ctx) override {
    (void)ctx;
    gps_.begin();
    enabled_ = storage().cfgInt("geofences_on", 1) != 0;   // restore the Active toggle
    menuSel_ = 0; state_ = MENU; dirty_ = true;
    return true;
  }

  Tick loop(Context& ctx) override {
    gps_.feed();
    switch (state_) {
      case MENU:   return loopMenu(ctx);
      case RADAR:  return loopRadar(ctx);
      case PROGRAM:return loopProgram(ctx);
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; gpsx::geoFree(ctx_); gps_.end(); }

 private:
  enum State { MENU, RADAR, PROGRAM };

  Tick loopMenu(Context& ctx) {
    // V1 geofenceMenu row order (src/wigle_geofence.h:798-806): Program zones (N) /
    // Add zone HERE (GPS) / GPS view (radar) / Offline map + track / Stats / triggers /
    // Active: ON/OFF / Back. Row 0 interpolates the live zone count; row 5 the toggle.
    static const char* items[] = { nullptr, "Add zone HERE (GPS)", "GPS view (radar)",
                                   "Offline map + track", "Stats / triggers", nullptr, "Back" };
    const int N = 7;
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    // V1 geofenceMenu: the "Active ON/OFF" line (index 5) is a normal, reachable
    // menu row toggled with SELECT; do not skip it during navigation.
    if (ctx.nav == Nav::UP)   { menuSel_ = (menuSel_ + N - 1) % N; dirty_ = true; }
    if (ctx.nav == Nav::DOWN) { menuSel_ = (menuSel_ + 1) % N; dirty_ = true; }
    if (ctx.nav == Nav::SELECT) {
      if (menuSel_ == 0) { ctx_ = gpsx::geoLoad(); progSel_ = 0; state_ = PROGRAM; dirty_ = true; }
      else if (menuSel_ == 1) { addHere(ctx); dirty_ = true; }
      else if (menuSel_ == 2) { ctx_ = gpsx::geoLoad(); focus_ = 0; state_ = RADAR; dirty_ = true; }
      else if (menuSel_ == 3) { mapview::run(gps_, gps_.fix() ? gps_.lat() : 49.1829, gps_.fix() ? gps_.lon() : -0.3707); dirty_ = true; }   // V1: Caen default if no fix
      else if (menuSel_ == 4) { showStats(ctx); dirty_ = true; }
      else if (menuSel_ == 5) { enabled_ = !enabled_; storage().cfgSetInt("geofences_on", enabled_ ? 1 : 0); dirty_ = true; }   // V1: toggle Active (persisted so Wardriving honors it)
      else if (menuSel_ == 6) return Tick::DONE;
    }
    if (dirty_) {
      gpsx::GeoCtx cc = gpsx::geoLoad(); int nz = cc.count; gpsx::geoFree(cc);   // V1: live zone count for the label
      bool narrow = ctx.display.width() < 240;
      evil::drawCardList(ctx.display, "Geofences", N, menuSel_,
        [nz, narrow, this](int i) -> String {
          if (i == 0) { char b[28]; snprintf(b, sizeof b, "Program zones (%d)", nz); return String(b); }
          if (i == 1 && narrow) return String("Add zone HERE");      // "(GPS)" runs off the 128px list
          if (i == 3 && narrow) return String("Offline map");        // "+ track" runs off the 128px list
          if (i == 5) return String("Active: ") + (enabled_ ? "ON" : "OFF");
          return String(items[i]);
        });
      dirty_ = false;
    }
    return Tick::CONTINUE;
  }

  // Compass radar (V1 geoRadarUI): zones as points at their bearing, radius ~ dist.
  Tick loopRadar(Context& ctx) {
    if (ctx_.count == 0) { Display& dd = ctx.display; dd.clear(color::Black); dd.setText(color::Orange, color::Black, lay::body(dd)); dd.text(lay::px(dd, 4), lay::px(dd, 20), "No geofence"); dd.setText(color::White, color::Black, lay::body(dd)); dd.text(lay::px(dd, 4), lay::px(dd, 40), "program zones first"); dd.flush(); if (ctx.nav != Nav::NONE) { gpsx::geoFree(ctx_); state_ = MENU; dirty_ = true; } return Tick::CONTINUE; }
    if (ctx.nav == Nav::BACK) { gpsx::geoFree(ctx_); state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
    if (ctx.nav == Nav::UP)   focus_ = (focus_ + ctx_.count - 1) % ctx_.count;
    if (ctx.nav == Nav::DOWN) focus_ = (focus_ + 1) % ctx_.count;
    uint32_t now = millis(); if (now - lastDraw_ < 250 && ctx.nav == Nav::NONE) return Tick::CONTINUE; lastDraw_ = now;
    Display& d = ctx.display; const int W = d.width(), H = d.height();
    const int cx = W - lay::px(d, 62), cy = lay::px(d, 76), Rr = lay::px(d, 48);
    d.clear(color::Black);
    bool fix = gps_.fix(); int sats = gps_.sats();
    bool narrow = W < 240;
    d.fillRect(0, 0, W, lay::px(d, 16), color::Navy); d.setText(color::Green, color::Navy, lay::body(d));
    char b[40]; snprintf(b, sizeof b, narrow ? "GEO %d" : "GEOFENCES %d", ctx_.count); d.text(lay::px(d, 4), lay::px(d, 4), b);   // narrow: short left label so it clears the fix status
    d.setText(fix ? color::Green : color::Red, color::Navy, lay::body(d)); snprintf(b, sizeof b, narrow ? (fix ? "fix s%d" : "nofix s%d") : (fix ? "GPS fix s%d" : "no fix s%d"), sats); d.text(W - lay::px(d, 88), lay::px(d, 4), b);
    d.drawCircle(cx, cy, Rr, color::DarkGray); d.drawCircle(cx, cy, Rr / 2, 0x4208); d.fillCircle(cx, cy, lay::px(d, 2), color::White);
    int sy = cy + Rr + lay::px(d, 2); { int smax = H - lay::px(d, 9); if (sy > smax) sy = smax; }   // keep the bottom "S" label on-screen (short panels)
    d.setText(color::DarkGray, color::Black, lay::body(d)); d.text(cx - lay::px(d, 3), cy - Rr - lay::px(d, 9), "N"); d.text(cx - lay::px(d, 3), sy, "S"); d.text(cx + Rr + lay::px(d, 3), cy - lay::px(d, 3), "E"); d.text(cx - Rr - lay::px(d, 9), cy - lay::px(d, 3), "O");
    if (!fix) { d.setText(color::White, color::Black, lay::body(d)); d.text(lay::px(d, 6), lay::px(d, 40), W < 240 ? "Attente fix GPS" : "En attente de fix GPS..."); d.text(lay::px(d, 6), H - lay::px(d, 10), ";/.=zone  DEL=back"); d.flush(); return Tick::CONTINUE; }
    float myLat = gps_.lat(), myLon = gps_.lon(), maxD = 1.0f;
    for (int i = 0; i < ctx_.count; i++) { float dd = gpsx::geoDistM(myLat, myLon, ctx_.zones[i].lat, ctx_.zones[i].lon); if (dd > maxD) maxD = dd; }
    for (int i = 0; i < ctx_.count; i++) {
      float dd = gpsx::geoDistM(myLat, myLon, ctx_.zones[i].lat, ctx_.zones[i].lon);
      float bb = gpsx::geoBearing(myLat, myLon, ctx_.zones[i].lat, ctx_.zones[i].lon);
      float rr = (Rr - lay::px(d, 4)) * sqrtf(dd / maxD); if (rr > Rr - lay::px(d, 3)) rr = Rr - lay::px(d, 3);
      float ang = radians(bb - 90.0f); int px = cx + (int)(rr * cosf(ang)), py = cy + (int)(rr * sinf(ang));
      bool inside = (dd <= ctx_.zones[i].radius); uint16_t col = inside ? color::Green : (i == focus_ ? color::Cyan : color::White);
      if (i == focus_) d.drawLine(cx, cy, px, py, color::Cyan);
      d.fillCircle(px, py, (i == focus_) ? lay::px(d, 4) : lay::px(d, 2), col);
    }
    gpsx::GeoFence& z = ctx_.zones[focus_];
    float dd = gpsx::geoDistM(myLat, myLon, z.lat, z.lon), bb = gpsx::geoBearing(myLat, myLon, z.lat, z.lon);
    bool inside = (dd <= z.radius);
    d.setText(color::Cyan, color::Black, lay::body(d)); snprintf(b, sizeof b, "[%d/%d]", focus_ + 1, ctx_.count); d.text(lay::px(d, 6), lay::px(d, 22), b);
    d.setText(color::White, color::Black, lay::body(d)); d.text(lay::px(d, 6), lay::px(d, 34), String(z.name).substring(0, 15).c_str());
    d.setText(inside ? color::Green : color::White, color::Black, lay::body(d));
    if (dd < 1000) snprintf(b, sizeof b, "%d m", (int)dd); else snprintf(b, sizeof b, "%.2f km", dd / 1000.0f); d.text(lay::px(d, 6), lay::px(d, 48), b);
    d.setText(color::White, color::Black, lay::body(d)); snprintf(b, sizeof b, "cap %d deg", (int)bb); d.text(lay::px(d, 6), lay::px(d, 60), b);
    static const char* arr[] = { "N","NE","E","SE","S","SO","O","NO" }; int qi = ((int)((bb + 22.5f) / 45.0f)) & 7;
    d.setText(color::Cyan, color::Black, lay::body(d)); snprintf(b, sizeof b, "-> %s", arr[qi]); d.text(lay::px(d, 6), lay::px(d, 72), b);
    if (inside) { d.setText(color::Green, color::Black, lay::body(d)); d.text(lay::px(d, 6), lay::px(d, 86), "DANS LA ZONE"); }
    else if (z.action[0]) { d.setText(color::DarkGray, color::Black, lay::body(d)); d.text(lay::px(d, 6), lay::px(d, 86), (String("act:") + z.action).c_str()); }   // V1: action launched on entry
    d.setText(color::White, color::Black, lay::body(d)); d.text(lay::px(d, 6), H - lay::px(d, 10), ";/.=zone  DEL=back");
    d.flush();
    return Tick::CONTINUE;
  }

  // V1 geoProgramUI: list zones + "+ Add zone" + "Back". Selecting a zone opens a
  // submenu (Set/change action, Remove action, Delete zone). "+ Add zone" runs the
  // manual lat/lon/radius/name/action entry (geoAddZoneUI).
  Tick loopProgram(Context& ctx) {
    int N = ctx_.count + 2;   // zones + Add + Back
    if (ctx.nav == Nav::BACK) { gpsx::geoFree(ctx_); state_ = MENU; dirty_ = true; return Tick::CONTINUE; }
    if (ctx.nav == Nav::UP)   { progSel_ = (progSel_ + N - 1) % N; dirty_ = true; }
    if (ctx.nav == Nav::DOWN) { progSel_ = (progSel_ + 1) % N; dirty_ = true; }
    if (ctx.nav == Nav::SELECT) {
      if (progSel_ == ctx_.count + 1) { gpsx::geoFree(ctx_); state_ = MENU; dirty_ = true; return Tick::CONTINUE; }  // Back
      if (progSel_ == ctx_.count) {                 // + Add zone (manual entry)
        addZone(ctx);
        gpsx::geoFree(ctx_); ctx_ = gpsx::geoLoad(); dirty_ = true; return Tick::CONTINUE;
      }
      // existing zone -> action submenu
      static const char* const acts[] = { "Set/change action", "Remove action", "Delete zone", "Back" };
      String title = "Zone: " + String(ctx_.zones[progSel_].name);
      int a = blockingSelect(ctx, title.c_str(), acts, 4);
      if (a == 0) {                                 // set/change action module launched on entry
        String ac;
        if (promptStr(ctx, "Action module (empty=none) >", ac)) {
          ac.trim();
          strncpy(ctx_.zones[progSel_].action, ac.c_str(), sizeof(ctx_.zones[progSel_].action) - 1);
          ctx_.zones[progSel_].action[sizeof(ctx_.zones[progSel_].action) - 1] = 0;
          writeAll(ctx_.zones, ctx_.count);
          statusMsg(ctx, "Action definie", ac.length() ? ac.c_str() : "(aucune)", color::Green, 1000);   // V1 wgStatus
        }
      } else if (a == 1) {                          // remove action -> tracking only
        ctx_.zones[progSel_].action[0] = 0;
        writeAll(ctx_.zones, ctx_.count);
        statusMsg(ctx, "Action retiree", "tracking seul", color::Orange, 900);   // V1 wgStatus
      } else if (a == 2) {                          // delete zone
        for (int i = progSel_; i < ctx_.count - 1; i++) ctx_.zones[i] = ctx_.zones[i + 1];
        writeAll(ctx_.zones, ctx_.count - 1);
        statusMsg(ctx, "Zone deleted", nullptr, color::Orange, 900);   // V1 wgStatus
      }
      gpsx::geoFree(ctx_); ctx_ = gpsx::geoLoad(); if (progSel_ >= ctx_.count) progSel_ = ctx_.count; dirty_ = true;
      return Tick::CONTINUE;
    }
    if (dirty_) {
      Display& d = ctx.display; d.clear(theme().menuBg); d.fillRect(0, 0, d.width(), lay::px(d, 14), theme().taskbarBg);
      d.setText(theme().taskbarText, theme().taskbarBg, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 4), "Programmed geofences");
      int rows = (d.height() - lay::px(d, 24) - lay::px(d, 12)) / lay::px(d, 15), first = progSel_ - rows / 2; if (first < 0) first = 0;
      for (int r = 0; r < rows && first + r < N; r++) {
        int i = first + r, y = lay::px(d, 18) + r * lay::px(d, 15);
        if (i == progSel_) { d.fillRect(0, y - lay::px(d, 1), d.width(), lay::px(d, 15), theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, lay::title(d)); } else d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
        if (i == ctx_.count + 1) d.text(lay::px(d, 4), y, "** Back **");
        else if (i == ctx_.count) d.text(lay::px(d, 4), y, "** + Add zone **");
        else {
          char b[48];
          if (ctx_.zones[i].action[0]) snprintf(b, sizeof b, "%s r%dm >%s", ctx_.zones[i].name, (int)ctx_.zones[i].radius, ctx_.zones[i].action);
          else snprintf(b, sizeof b, "%s r%dm", ctx_.zones[i].name, (int)ctx_.zones[i].radius);
          if (d.width() < 240) b[lay::fit((int)strlen(b), d.width() / 6)] = 0;   // clamp row to width on the Mini (title-size rows: leave >=240 untouched)
          d.text(lay::px(d, 4), y, b);
        }
      }
      d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d)); d.text(lay::px(d, 4), d.height() - lay::px(d, 10), ";/.=move ENT=ok `=back");   // V1 wgSelect footer help
      d.flush(); dirty_ = false;
    }
    return Tick::CONTINUE;
  }

  // Blocking text prompt (V1 promptInput): SELECT confirms, BACK cancels, keyboard
  // chars accumulate. GPS kept fed so a fix is not lost during entry.
  bool promptStr(Context& ctx, const char* prompt, String& out) {
    Display& d = ctx.display; Input* in = board().input;
    portal_detail::TextInput ti; ti.reset();
    for (;;) {
      gps_.feed();
      ti.draw(d, prompt, "ENTER ok  ` cancel");
      in->update();
      Nav n = in->next();
      if (n == Nav::SELECT) { out = ti.value(); return true; }
      if (n == Nav::BACK)   return false;
      char c; while ((c = in->nextChar())) ti.feed(c);
      delay(20);
    }
  }

  // Blocking list selector (V1 wgSelect): returns the chosen index, or -1 on BACK.
  int blockingSelect(Context& ctx, const char* title, const char* const* items, int n) {
    Display& d = ctx.display; Input* in = board().input;
    int sel = 0; bool redraw = true;
    for (;;) {
      gps_.feed();
      if (redraw) {
        d.clear(theme().menuBg); d.fillRect(0, 0, d.width(), lay::px(d, 14), theme().taskbarBg);
        d.setText(theme().taskbarText, theme().taskbarBg, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 4), title);
        for (int i = 0; i < n; i++) {
          int y = lay::px(d, 20) + i * lay::px(d, 15);
          if (i == sel) { d.fillRect(0, y - lay::px(d, 1), d.width(), lay::px(d, 14), theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, lay::title(d)); }
          else d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
          d.text(lay::px(d, 6), y, items[i]);
        }
        d.flush(); redraw = false;
      }
      in->update(); Nav nv = in->next();
      if (nv == Nav::BACK) return -1;
      if (nv == Nav::UP)   { sel = (sel + n - 1) % n; redraw = true; }
      if (nv == Nav::DOWN) { sel = (sel + 1) % n; redraw = true; }
      if (nv == Nav::SELECT) return sel;
      delay(20);
    }
  }

  // V1 geoAddZoneUI: manual lat/lon/radius/name + optional action module.
  void addZone(Context& ctx) {
    String la, lo, r, nm, ac;
    if (!promptStr(ctx, "Latitude >", la)) return;
    if (!promptStr(ctx, "Longitude >", lo)) return;
    if (!promptStr(ctx, "Radius (m) >", r)) return;
    if (!promptStr(ctx, "Zone name >", nm)) return;
    nm.trim(); if (!nm.length()) nm = "zone";
    if (!promptStr(ctx, "Action module (empty=none) >", ac)) return;
    ac.trim();
    storage().mkdirs("/evil/wardriving");
    fs::File f = storage().open("/evil/wardriving/geofences.txt", "a", true);
    if (f) {
      if (ac.length()) f.printf("%.6f,%.6f,%.1f,%s,%s\n", la.toFloat(), lo.toFloat(), r.toFloat(), nm.c_str(), ac.c_str());
      else             f.printf("%.6f,%.6f,%.1f,%s\n",    la.toFloat(), lo.toFloat(), r.toFloat(), nm.c_str());
      f.close();
    }
    String l2 = nm + (ac.length() ? (" -> " + ac) : String(" (tracking)"));
    statusMsg(ctx, "Zone added", l2.c_str(), color::Green, 1200);   // V1 wgStatus
  }

  // V1 wgStatus + delay: clear screen, l1 (coloured) at (4,20), l2 (white) at (4,40),
  // pause `ms`. GPS kept fed through the pause so a fix is not dropped.
  void statusMsg(Context& ctx, const char* l1, const char* l2, uint16_t col, uint32_t ms) {
    Display& d = ctx.display; d.clear(color::Black);
    d.setText(col, color::Black, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 20), l1);
    if (l2) { d.setText(color::White, color::Black, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 40), l2); }
    d.flush();
    uint32_t t0 = millis(); while (millis() - t0 < ms) { gps_.feed(); delay(20); }
  }

  // V1 geoStatsUI: read geofence-events.txt, then a scrollable wgSelect list titled
  // "Geofence - stats/triggers" with rows: "Triggers: ENTER x  EXIT y", a
  // "--- recent events ---" separator, the last 8 events, then "** Back **". Any
  // ENTER or BACK exits. No events file -> "No event" status for up to 4s.
  void showStats(Context& ctx) {
    Display& d = ctx.display; Input* in = board().input;
    fs::File f = storage().open("/evil/wardriving/geofence-events.txt", "r", false);
    if (!f) {   // V1: wgStatus("No event","(no trigger yet)",DARKGREY); wgAnyKey(4000)
      d.clear(color::Black); d.setText(color::DarkGray, color::Black, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 20), "No event");
      d.setText(color::White, color::Black, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 40), "(no trigger yet)"); d.flush();
      uint32_t t0 = millis();
      while (millis() - t0 < 4000) { gps_.feed(); in->update(); if (in->next() != Nav::NONE || in->nextChar()) break; delay(10); }
      return;
    }
    long en = 0, ex = 0; std::vector<String> last;
    while (f.available()) {
      String l = f.readStringUntil('\n'); l.trim(); if (!l.length()) continue;
      if (l.indexOf("ENTER") >= 0) en++; else if (l.indexOf("EXIT") >= 0) ex++;
      last.push_back(l); if (last.size() > 8) last.erase(last.begin());
    }
    f.close();
    std::vector<String> rows;
    rows.push_back("Triggers: ENTER " + String(en) + "  EXIT " + String(ex));
    rows.push_back("--- recent events ---");
    for (auto& e : last) rows.push_back(e);
    rows.push_back("** Back **");
    // wgSelect: title size 1 at (4,2), rows size 1.5 (top=15, lh=16) with scroll, footer "`=back".
    int sel = 0; bool redraw = true; const int top = lay::px(d, 15), lh = lay::px(d, 16);
    for (;;) {
      gps_.feed();
      if (redraw) {
        d.clear(theme().menuBg);
        d.setText(theme().menuTextFocus, theme().menuBg, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 2), d.width() < 240 ? "Geofence stats" : "Geofence - stats/triggers");
        int maxRows = (d.height() - top - lay::px(d, 12)) / lh; if (maxRows < 1) maxRows = 1;
        int first = 0;
        if ((int)rows.size() > maxRows) { first = sel - maxRows / 2; if (first < 0) first = 0; if (first > (int)rows.size() - maxRows) first = rows.size() - maxRows; }
        for (int r = 0; r < maxRows && first + r < (int)rows.size(); r++) {
          int i = first + r, y = top + r * lh;
          if (i == sel) { d.fillRect(0, y - lay::px(d, 1), d.width(), lh, theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, lay::title(d)); }
          else d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
          d.text(lay::px(d, 6), y, rows[i].substring(0, lay::fit(25, d.width() / 6)).c_str());
        }
        d.setText(theme().menuTextUnfoc, theme().menuBg, lay::body(d)); d.text(lay::px(d, 4), d.height() - lay::px(d, 10), "`=back");
        d.flush(); redraw = false;
      }
      in->update(); Nav nv = in->next();
      if (nv == Nav::BACK || nv == Nav::SELECT) return;   // V1 wgSelect: back or any enter exits
      if (nv == Nav::UP)   { sel = (sel + (int)rows.size() - 1) % (int)rows.size(); redraw = true; }
      if (nv == Nav::DOWN) { sel = (sel + 1) % (int)rows.size(); redraw = true; }
      delay(20);
    }
  }

  void addHere(Context& ctx) {
    Display& d = ctx.display; uint32_t t0 = millis();
    while (!gps_.fix()) {
      gps_.feed();
      // V1 geoAddZoneHereUI: wgStatus("Position ICI : attente fix GPS", "sats N  DEL=annuler", ORANGE)
      char b[40]; snprintf(b, sizeof b, "sats %d   ` annuler", gps_.sats());
      d.clear(color::Black);
      d.setText(color::Orange, color::Black, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 20), "Position ICI : attente fix");
      d.setText(color::White, color::Black, lay::body(d)); d.text(lay::px(d, 4), lay::px(d, 40), b); d.flush();
      Input* in = board().input; in->update(); if (in->next() == Nav::BACK) return;
      if (millis() - t0 > 120000) { statusMsg(ctx, "No GPS fix", "retry under open sky", color::Red, 1500); return; }   // V1 wgStatus
      delay(80);
    }
    float la = gps_.lat(), lo = gps_.lon();
    { char cb[40]; snprintf(cb, sizeof cb, "%.5f, %.5f", la, lo);   // V1: "Position captee" + coords, 900ms
      statusMsg(ctx, "Position captee", cb, color::Green, 900); }
    // V1 geoAddZoneHereUI: prompt radius (default 50), name (default "here"), action.
    String r, nm, ac;
    if (!promptStr(ctx, "Radius (m, def 50) >", r)) return;
    float rad = r.length() ? r.toFloat() : 50.0f; if (rad < 1) rad = 50.0f;
    if (!promptStr(ctx, "Zone name >", nm)) return;
    nm.trim(); if (!nm.length()) nm = "here";
    if (!promptStr(ctx, "Action module (empty=none) >", ac)) return;
    ac.trim();
    storage().mkdirs("/evil/wardriving");
    fs::File f = storage().open("/evil/wardriving/geofences.txt", "a", true);
    if (f) {
      if (ac.length()) f.printf("%.6f,%.6f,%.1f,%s,%s\n", la, lo, rad, nm.c_str(), ac.c_str());
      else             f.printf("%.6f,%.6f,%.1f,%s\n",    la, lo, rad, nm.c_str());
      f.close();
    }
    String l2 = nm + " r" + String((int)rad) + "m" + (ac.length() ? (" -> " + ac) : String(" (tracking)"));
    statusMsg(ctx, "Zone HERE added", l2.c_str(), color::Green, 1300);   // V1 wgStatus
  }

  void writeAll(gpsx::GeoFence* z, int n) {
    storage().mkdirs("/evil/wardriving");
    fs::File f = storage().open("/evil/wardriving/geofences.txt", "w", true);
    if (!f) return;
    f.println("# lat,lon,radius_m,name[,action]  (action = name of a module launched on ENTRY ; empty = tracking only)");
    f.println("# ex tracking : 48.8584,2.2945,80,Tour Eiffel");
    f.println("# ex action   : 48.8584,2.2945,80,Bureau,Handshake Master");
    for (int i = 0; i < n; i++) {
      if (z[i].action[0]) f.printf("%.6f,%.6f,%.1f,%s,%s\n", z[i].lat, z[i].lon, z[i].radius, z[i].name, z[i].action);
      else                f.printf("%.6f,%.6f,%.1f,%s\n",    z[i].lat, z[i].lon, z[i].radius, z[i].name);
    }
    f.close();
  }

  State state_ = MENU; int menuSel_ = 0, progSel_ = 0, focus_ = 0; bool enabled_ = true, dirty_ = true;
  gpsx::GpsCore gps_; gpsx::GeoCtx ctx_{nullptr, 0}; uint32_t lastDraw_ = 0;
};

}  // namespace evil
