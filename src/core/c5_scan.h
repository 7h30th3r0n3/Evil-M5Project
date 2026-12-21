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
  int rx = storage().cfgInt("c5_rx", board().pins.c5_rx);
  int tx = storage().cfgInt("c5_tx", board().pins.c5_tx);
  if (rx < 0) return 0;

  static HardwareSerial c5(2);   // UART2 (GPS owns UART1); same wiring as Wardriving
  c5.setRxBufferSize(4096);
  c5.begin(115200, SERIAL_8N1, rx, (tx >= 0 ? tx : -1));
  delay(40);
  c5.print("WARD ON\n");  delay(20);
  c5.print("BAND ALL\n"); delay(20);
  c5.print("START\n");

  char line[168]; int pos = 0; int added = 0;
  uint32_t t0 = millis();
  while (millis() - t0 < timeoutMs) {
    while (c5.available()) {
      char c = (char)c5.read();
      if (c == '\r') continue;
      if (c == '\n') {
        line[pos] = 0;
        if (pos > 5 && strncmp(line, "WARD|", 5) == 0) {
          char bs[20], ss[34], en[16], ch[8], rs[8]; uint8_t mac[6];
          if (field(line, "|bssid=", bs, sizeof bs) && parseMac(bs, mac)) {
            if (!field(line, "|ssid=",  ss, sizeof ss)) ss[0] = 0;
            if (!field(line, "|enc=",   en, sizeof en)) en[0] = 0;
            if (!field(line, "|ap_ch=", ch, sizeof ch)) ch[0] = 0;
            if (!field(line, "|rssi=",  rs, sizeof rs)) rs[0] = 0;
            NetEntry ne;
            ne.ssid = ss; ne.rssi = atoi(rs); ne.channel = atoi(ch);
            memcpy(ne.bssid, mac, 6); ne.enc = encToAuth(en);
            if (netStore().addOrUpdate(ne)) added++;
          }
        }
        pos = 0;
      } else if (pos + 1 < (int)sizeof(line)) line[pos++] = c; else pos = 0;
    }
    delay(2);
  }
  c5.print("STOP\n");
  c5.end();
  Serial.printf("[C5SCAN] merged %d new AP(s) from wired C5 (dual-band)\n", added);
  return added;
}

}  // namespace c5scan
}  // namespace evil
