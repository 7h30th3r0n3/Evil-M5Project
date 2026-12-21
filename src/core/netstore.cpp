#include "netstore.h"
#include <WiFi.h>
#include <cstring>

namespace evil {

static NetStore s_net;
NetStore& netStore() { return s_net; }

void NetStore::populateFromScan(int n) {
  entries_.clear();
  if (n <= 0) return;
  if (n > 40) n = 40;                 // cap to bound heap (V1 capped at 30; V2 remembers up to 40)
  entries_.reserve((size_t)n);
  for (int i = 0; i < n; ++i) {
    NetEntry e;
    e.ssid    = WiFi.SSID(i);
    e.rssi    = WiFi.RSSI(i);
    e.channel = WiFi.channel(i);
    e.enc     = (uint8_t)WiFi.encryptionType(i);
    const uint8_t* b = WiFi.BSSID(i);
    if (b) memcpy(e.bssid, b, 6); else memset(e.bssid, 0, 6);
    entries_.push_back(e);
  }
}

bool NetStore::addOrUpdate(const NetEntry& e) {
  for (auto& x : entries_) {
    if (memcmp(x.bssid, e.bssid, 6) == 0) {      // same AP seen on an earlier pass
      if (e.rssi > x.rssi) { x.rssi = e.rssi; x.channel = e.channel; }  // keep the strongest sighting
      if (x.ssid.isEmpty() && e.ssid.length()) x.ssid = e.ssid;         // fill a hidden->revealed SSID
      if (e.enc) x.enc = e.enc;
      return false;                               // updated, not new
    }
  }
  if (entries_.size() >= 128) return false;       // bound heap on a very dense deep scan
  entries_.push_back(e);
  return true;                                    // new network
}

}  // namespace evil
