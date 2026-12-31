#pragma once
// ─────────────────────────────────────────────────────────────────────────────
// Shared "pull the wired C5's dual-band (2.4 + 5 GHz) scan into the global
// netStore" helper. Any WiFi-list module calls mergeC5Scan() after its own 2.4 GHz
// host scan so the 5 GHz APs the host radio cannot see appear EVERYWHERE that reads
// netStore (Select Network, Clone & Details, Karma, portal clone, ...). Reuses the
// validated Wardriving C5 UART path (UART2, WARD stream). SCAN ONLY -- no TX, no
// deauth, no jamming. Opt-in via cfg "c5_uart_ward" (the C5 dual-band assist flag).
// ─────────────────────────────────────────────────────────────────────────────
#include <Arduino.h>
#include <string.h>
#include <stdlib.h>
#include "netstore.h"
#include "storage.h"
#include "board.h"
#include "module.h"
#include "c5_companion.h"

namespace evil {
namespace c5scan {

// Extract the token after key (e.g. "|bssid=") up to the next '|' or end, into out.
inline bool field(const char* line, const char* key, char* out, int outSz) {
  const char* p = strstr(line, key);
  if (!p) return false;
  p += strlen(key);
  int i = 0;
  while (*p && *p != '|' && i < outSz - 1) out[i++] = *p++;
  out[i] = 0;
  return i > 0;
}

inline bool parseMac(const char* s, uint8_t mac[6]) {
  int v[6];
  if (sscanf(s, "%x:%x:%x:%x:%x:%x", &v[0],&v[1],&v[2],&v[3],&v[4],&v[5]) != 6) return false;
  for (int i = 0; i < 6; i++) mac[i] = (uint8_t)v[i];
  return true;
}

// Map the slave's enc string ("OPEN"/"WPA2"/digits...) to a wifi_auth_mode_t-ish code
// (0 == OPEN, non-zero == encrypted). netStore only needs OPEN vs not for the lock icon.
inline uint8_t encToAuth(const char* e) {
  if (!e || !e[0]) return 0;
  if (strcasecmp(e, "OPEN") == 0 || strcmp(e, "0") == 0) return 0;
  return 4;   // WPA2-ish; non-zero -> "locked"
}

inline bool enabled() { return storage().cfgInt("c5_uart_ward", 0) != 0; }

// Open UART2 to the wired C5, command a dual-band sweep, and addOrUpdate every AP it
// reports into netStore for up to timeoutMs. Returns the count of NEW APs added
// (5 GHz included). No-op (returns 0) when disabled or no C5 pins are configured.
inline int mergeC5Scan(uint32_t timeoutMs = 2500) {
  if (!enabled()) return 0;

  c5comp::CompanionSession session;
  if (!session.enterDualRadio(/*usePinCache=*/true, /*sendStopOnExit=*/true)) return 0;
  // Host S3 already swept 2.4 GHz; focus the wired C5 companion exclusively on 5 GHz.
  session.startWardStream(/*offload5gOnly=*/true);

  // Legacy v1 companion 25-channel 5 GHz SCAN (16 DFS passive x 120ms + 9 active)
  // takes ~2.7-3.0s before emitting its summary table; widen window automatically
  // and finish early once the post-sweep burst settles.
  const bool isLegacyV1 = session.isLegacyCompanionNoWardUart();
  const uint32_t effectiveTimeoutMs =
      (isLegacyV1 && timeoutMs < 3800U) ? 3800U : timeoutMs;

  int added = 0;
  int postSweepRows = 0;
  uint32_t lastRowMs = 0U;
  const uint32_t t0 = millis();
  while ((millis() - t0) < effectiveTimeoutMs) {
    evilWdtFeed();
    const uint32_t now = millis();
    const size_t n = session.drainWardAps(640U, [&](const c5proto::WardApRecord& ap) {
      NetEntry ne;
      ne.ssid = ap.ssid;
      ne.rssi = ap.rssi;
      ne.channel = ap.apCh;
      memcpy(ne.bssid, ap.bssid, 6);
      ne.enc = ap.netAuth;
      if (netStore().addOrUpdate(ne)) added++;
    }, /*legacyRescanIntervalMs=*/0U);
    if (n > 0U) {
      lastRowMs = now;
      if ((now - t0) >= 2400U) postSweepRows += static_cast<int>(n);
    } else if (isLegacyV1 && postSweepRows > 0 && (now - lastRowMs) >= 220U) {
      break;
    }
    delay(2);
  }

  char peerLabel[40];
  c5proto::formatIdentityLabel(session.identity(), session.baud(), peerLabel, sizeof(peerLabel));
  session.exit();
  Serial.printf("[C5SCAN] merged %d new 5GHz AP(s) via %s\n", added, peerLabel);
  return added;
}

}  // namespace c5scan
}  // namespace evil
