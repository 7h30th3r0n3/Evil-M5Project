#pragma once
// Storage/Config core service: SD (FatFs) + NVS, device-agnostic (SD pins come
// from the active Board). This is what lets modules be ported COMPLETELY -
// the drafts had to drop SD logs/lists/keys/pcap/config because this did not
// exist yet. Paths are absolute under the SD root, "/evil/..." by convention.
#include <Arduino.h>
#include <FS.h>
#include <functional>

namespace evil {

class Storage {
 public:
  bool begin();                      // mount SD (board SPI pins) + open NVS
  bool sdOk() const { return sd_; }  // SD card mounted?

  // Why the SD is not mounted, so the UI can tell "no card" from "card present but
  // unreadable" (wrong format - exFAT/NTFS - or corrupt). Set in begin(): Mounted if
  // SD.begin succeeded; otherwise a low-level SPI CMD0 probe decides Unreadable (a card
  // answered) vs Absent (nothing answered). Only meaningful on CAP_SD boards.
  enum class SdStatus : uint8_t { Mounted, Absent, Unreadable };
  SdStatus sdStatus() const { return sdStatus_; }

  // --- files (SD) ---
  bool exists(const char* path);
  bool mkdirs(const char* dirPath);              // create a directory tree
  bool ensureParent(const char* filePath);       // mkdirs for the file's parent
  bool readText(const char* path, String& out, size_t maxBytes = 65536);
  bool writeText(const char* path, const String& data);   // overwrite
  bool appendLine(const char* path, const String& line);  // append + '\n'
  // iterate lines; cb returns false to stop early. returns lines seen.
  size_t forEachLine(const char* path, const std::function<bool(const String&)>& cb);
  // raw handle for binary/streaming (pcap, images...). Falsy on failure.
  fs::File open(const char* path, const char* mode, bool makeParent = true);
  bool remove(const char* path);  // delete a file (V1 SD.remove); false if SD down/absent
  bool rename(const char* from, const char* to);  // V1 SD.rename (atomic swap); false if SD down

  // --- config (in-RAM key/value, source of truth = /evil/config/config.txt) ---
  // V1 keeps every setting in config.txt as key=value. The map is loaded from it
  // at boot via cfgLoad(); cfgStr/cfgInt read the map (cfgInt parses the string,
  // so numeric keys work); cfgSet* update the map AND rewrite the key's line in
  // config.txt so changes survive a reboot. (The old NVS path lost numeric values
  // to a putString/getInt type mismatch and was overwritten by the SD mirror.)
  String cfgStr(const char* key, const char* def = "");
  void   cfgSetStr(const char* key, const String& v);   // persists to config.txt
  int    cfgInt(const char* key, int def = 0);
  void   cfgSetInt(const char* key, int v);             // persists to config.txt
  bool   cfgHas(const char* key);
  void   cfgLoad(const char* key, const String& v);     // in-RAM only (boot loader)

  bool lfsOk() const { return lfs_; }    // internal-flash LittleFS mounted (SD-less fallback)?
  bool fsReady() const { return sd_ || lfs_; }   // any usable filesystem?

  // Lazy (re)mount, called before every SD access (the pattern Bruce / bmorcelli's Launcher
  // use): if the SD is the intended filesystem but is not mounted (card absent at boot, or
  // inserted / re-seated since), try once more so it works WITHOUT a reboot. Rate-limited and
  // single-attempt so a genuinely-down SD never stutters the UI. No-op once a filesystem is up.
  void ensureMounted();

 private:
  void ensureSkeleton();                 // create the /evil tree on the active filesystem
  bool sd_ = false;
  bool lfs_ = false;
  SdStatus sdStatus_ = SdStatus::Absent;
  uint32_t lastMountTry_ = 0;            // millis() of the last lazy remount probe (rate-limit)
  uint8_t  lazyIdx_ = 0;                 // cycles the lazy-mount clock so a marginal card mounts
};

Storage& storage();

// The active Evil filesystem for the /evil tree: the SD card when one is mounted (byte-for-byte
// the old behaviour on the Cardputer/Core2/CYD), otherwise the internal-flash LittleFS that
// storage().begin() mounts on SD-less boards (sticks). Modules do their file I/O through this
// instead of SD directly, so the whole /evil tree works with or without an SD card.
fs::FS& evilFS();

}  // namespace evil
