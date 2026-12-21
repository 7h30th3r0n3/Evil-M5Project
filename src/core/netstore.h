#pragma once
// Shared scanned-network store (V1 parity). V1 keeps a global ssidList filled by
// the first boot scan and reused (without re-scanning) by Select Network, Clone &
// Details and the clone-to-captive-portal flow. V2 modules scanned independently;
// this store lets them share the boot scan's results. A module may still re-scan
// and repopulate it (populateFromScan) when the user asks for a fresh scan.
#include <Arduino.h>
#include <vector>

namespace evil {

struct NetEntry {
  String   ssid;
  int32_t  rssi    = 0;
  int32_t  channel = 0;
  uint8_t  bssid[6] = {0};
  uint8_t  enc     = 0;   // wifi_auth_mode_t; 0 == OPEN
};

class NetStore {
 public:
  void populateFromScan(int n);                 // copy the last WiFi.scanNetworks() results (replaces)
  // Merge one network by BSSID: update an existing entry (keep the strongest RSSI, fill a late SSID/enc)
  // or append a new one. Used by the multi-pass Deep Scan to accumulate across sweeps. Returns true when
  // a NEW network was added (not just updated). Capped at 128 to bound heap.
  bool addOrUpdate(const NetEntry& e);
  int  count() const { return (int)entries_.size(); }
  bool empty() const { return entries_.empty(); }
  const NetEntry& at(int i) const { return entries_[(size_t)i]; }
  const std::vector<NetEntry>& all() const { return entries_; }
  void clear() { entries_.clear(); }
 private:
  std::vector<NetEntry> entries_;
};

NetStore& netStore();

}  // namespace evil
