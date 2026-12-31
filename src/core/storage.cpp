#include "storage.h"
#include "sd_card.h"
#ifdef EVIL_HAS_LFS          // only SD-less boards (sticks) link LittleFS; keeps SD boards' size
#include <LittleFS.h>        // unchanged (LittleFS adds ~31KB and the CYD/Cardputer are near full)
#include "evil_seed.h"       // embedded essential-file seeder (portal page, wordlist) for sticks
#endif
#include <SPI.h>
#include <Preferences.h>
#include <driver/gpio.h>
#include <vector>
#include "board.h"
#include "rf_bus.h"

namespace evil {

static Storage    s_storage;
static Preferences s_prefs;
Storage& storage() { return s_storage; }

// Active /evil filesystem: the SD card when mounted (unchanged on Cardputer/Core2/CYD),
// else the internal-flash LittleFS (sticks / SD-less boards; only linked when EVIL_HAS_LFS).
#ifdef EVIL_HAS_LFS
fs::FS& evilFS() { return s_storage.sdOk() ? static_cast<fs::FS&>(SD) : static_cast<fs::FS&>(LittleFS); }
#else
fs::FS& evilFS() { return SD; }   // SD-only boards: byte-identical to the pre-LittleFS behaviour
#endif

// Low-level "is a card physically there?" probe, used only after SD.begin() has failed
// so we can tell an empty slot from a card we just cannot read (wrong format / corrupt).
// SPI SD init: 80 idle clocks with CS high to wake the card, then CMD0 (GO_IDLE_STATE).
// A present card answers R1 with bit7 clear (0x01 = idle); an empty slot leaves MISO high
// (0xFF, no response). Runs at 400 kHz on the board's SD pins; leaves CS deasserted.
static inline void setMisoPullup(int misoPin, bool enable) {
  // Toggle internal weak pull-up via ESP-IDF without disturbing GPIO matrix / SPI routing.
  // Guard with GPIO_IS_VALID_OUTPUT_GPIO because classic ESP32 input-only pins (34-39, e.g. Core2 G38)
  // lack hardware internal pull-ups.
  if (misoPin >= 0 && GPIO_IS_VALID_OUTPUT_GPIO(misoPin)) {
    if (enable) gpio_pullup_en(static_cast<gpio_num_t>(misoPin));
    else        gpio_pullup_dis(static_cast<gpio_num_t>(misoPin));
  }
}

static bool sdCardResponds(const Pins& p, SPIClass& spi) {
  if (p.sd_cs < 0) return false;
  digitalWrite(p.sd_cs, HIGH);
  pinMode(p.sd_cs, OUTPUT);
  digitalWrite(p.sd_cs, HIGH);
  spi.beginTransaction(SPISettings(400000, MSBFIRST, SPI_MODE0));
  for (int i = 0; i < 10; i++) spi.transfer(0xFF);   // >=74 clocks, CS high
  digitalWrite(p.sd_cs, LOW);
  const uint8_t cmd0[] = {0x40, 0, 0, 0, 0, 0x95};   // CMD0 + valid CRC7
  for (uint8_t b : cmd0) spi.transfer(b);
  uint8_t r1 = 0xFF;
  for (int i = 0; i < 16; i++) { r1 = spi.transfer(0xFF); if (!(r1 & 0x80)) break; }
  digitalWrite(p.sd_cs, HIGH);
  spi.transfer(0xFF);                                 // trailing clocks to release the bus
  spi.endTransaction();
  return rfbus::isSdCmd0IdleResponse(r1);
}

// The SPI bus the SD card sits on. P4X: SPI2 (FSPI) corrupts data on LP GPIOs 7/8/10, so use SPI3 (HSPI).
#if defined(BOARD_COREP4X)
static SPIClass spi3(HSPI);
static SPIClass& sdBus() { return spi3; }
#else
static SPIClass& sdBus() { return SPI; }
#endif

#if defined(BOARD_PAPERMONO)
// CLK, CMD, D0..D3 of the 4-bit slot. board_core2.cpp has already switched its power on.
static bool sdMount() { SD_MMC.setPins(13, 12, 11, 10, 9, 8); return SD_MMC.begin("/sd", false, false, SDMMC_FREQ_DEFAULT, 8); }
#endif

bool Storage::begin() {
#if defined(BOARD_PAPERMONO)
  sd_ = sdMount();
  sdStatus_ = sd_ ? SdStatus::Mounted : boardSdInserted() ? SdStatus::Unreadable : SdStatus::Absent;
  Serial.printf("[SD] native 4-bit slot: %s\n", sd_ ? "mounted" : sdStatus_ == SdStatus::Absent ? "no card" : "card present but UNREADABLE (format FAT32?)");
#else
  const Pins& p = board().pins;
  // NOTE (Tab5): this SPI path mounts + READS the microSD, but hardware WRITES do not persist on
  // this unit (SPI write unreliable) and native SDMMC won't init (send_op_cond 0x107 - no CMD/DAT
  // pull-ups). Reads work (config/images/wordlists); SD-logging modules open OK but their files
  // stay empty. Tracked as a separate Tab5 hardware issue.
  Serial.printf("[SD] pins cs=%d sck=%d miso=%d mosi=%d\n", p.sd_cs, p.sd_sck, p.sd_miso, p.sd_mosi);
  SPIClass& sdSpi = sdBus();
  sd_ = false;
  uint32_t sdHz = 0;
  const bool optionalHatSd = (p.sd_cs >= 0) && !(board().caps & CAP_SD);
  if (optionalHatSd) {
    // Non-CAP_SD board with an optional external HAT microSD (e.g. StickS3 + RF Pack on CS=7):
    // isolate shared SPI radio peers first, run a <15ms 400 kHz CMD0 soft-probe (strict r1==0x01),
    // and only invoke the SD.begin ladder when a physical card actually answers. A bare board
    // falls through to LittleFS immediately with zero boot delay and clean released header pins.
    rfbus::ArduinoSpiHal hal{&sdSpi, 400000UL, p.sd_miso};
    const bool stickS3Bus = rfbus::isActiveStickS3Bus(
        rfbus::currentHostRfBoard(), p.sd_sck, p.sd_miso, p.sd_mosi);
    if (stickS3Bus) rfbus::prepareStickS3SdProbePeers(hal, p.sd_cs);
    if (p.sd_sck >= 0) {
      sdSpi.begin(p.sd_sck, p.sd_miso, p.sd_mosi, -1);
      setMisoPullup(p.sd_miso, true);
    }
    bool cardPresent = sdCardResponds(p, sdSpi);
    if (!cardPresent) {
      delay(10);
      cardPresent = sdCardResponds(p, sdSpi);
    }
    if (!cardPresent) {
      sdSpi.end();
      setMisoPullup(p.sd_miso, false);
      if (stickS3Bus) rfbus::releaseStickS3SdProbePeers(hal, p.sd_cs);
      else            pinMode(p.sd_cs, INPUT);
      sdStatus_ = SdStatus::Absent;
      Serial.println("[SD] optional HAT slot empty -> LittleFS");
    } else {
      if (stickS3Bus) rfbus::lockStickS3SdPeers(hal, p.sd_cs);
      const uint32_t hatSeq[] = {25000000UL, 25000000UL, 16000000UL, 4000000UL};
      const int nHatSeq = sizeof(hatSeq) / sizeof(hatSeq[0]);
      for (int attempt = 0; attempt < nHatSeq && !sd_; ++attempt) {
        sd_ = SD.begin((uint8_t)p.sd_cs, sdSpi, hatSeq[attempt]);
        if (sd_) { sdHz = hatSeq[attempt]; break; }
        SD.end();
        sdSpi.end();
        delay(80);
        if (stickS3Bus) rfbus::lockStickS3SdPeers(hal, p.sd_cs);
        if (p.sd_sck >= 0) {
          sdSpi.begin(p.sd_sck, p.sd_miso, p.sd_mosi, -1);
          setMisoPullup(p.sd_miso, true);
        }
      }
      Serial.printf("[SD] HAT %s at %lu MHz\n", sd_ ? "mounted" : "FAILED",
                    (unsigned long)(sdHz / 1000000UL));
      if (sd_) {
        sdStatus_ = SdStatus::Mounted;
      } else {
        SD.end(); sdSpi.end();
        // Physical SD card answered CMD0 (now in SPI mode): keep SD_CS HIGH so later RF SPI
        // traffic on the shared bus never selects the unreadable card.
        digitalWrite(p.sd_cs, HIGH);
        pinMode(p.sd_cs, OUTPUT);
        digitalWrite(p.sd_cs, HIGH);
        sdStatus_ = SdStatus::Unreadable;
        Serial.println("[SD] HAT card answered CMD0 but mount failed (format FAT32?) -> LittleFS");
      }
    }
  } else {
    if (p.sd_sck >= 0) sdSpi.begin(p.sd_sck, p.sd_miso, p.sd_mosi, -1);
    // A single SD.begin at 40MHz mounts intermittently (sd=0 some boots -> config,
    // startup image and sound silently skipped). V1 retries 40MHz until it sticks, so it
    // always runs at full speed. V2 previously fell back to 25/16/4MHz on the FIRST 40MHz
    // miss and then stayed slow for the whole session (user: "les acces SD sont plus lents
    // qu'en V1"). Retry 40MHz a few times BEFORE dropping, so a card that is merely marginal
    // at 40MHz still mounts at full speed; only a card that truly cannot do 40MHz falls back.
    if (p.sd_cs >= 0) {
      const uint32_t seq[] = {40000000UL, 40000000UL, 40000000UL, 25000000UL, 16000000UL, 4000000UL};
      const int nseq = sizeof(seq) / sizeof(seq[0]);
      for (int attempt = 0; attempt < nseq && !sd_; ++attempt) {
        Serial.printf("[SD] try %d @ %luMHz\n", attempt, (unsigned long)(seq[attempt]/1000000UL));
        sd_ = SD.begin((uint8_t)p.sd_cs, sdSpi, seq[attempt]);
        Serial.printf("[SD] try %d result=%d\n", attempt, sd_);
        if (sd_) { sdHz = seq[attempt]; break; }
        SD.end();
        sdSpi.end();
        delay(120);
        if (p.sd_sck >= 0) sdSpi.begin(p.sd_sck, p.sd_miso, p.sd_mosi, -1);
      }
      Serial.printf("[SD] %s at %lu MHz\n", sd_ ? "mounted" : "FAILED", (unsigned long)(sdHz / 1000000UL));
      if (sd_) {
        sdStatus_ = SdStatus::Mounted;
      } else {
        SD.end(); sdSpi.end(); delay(20);
        if (p.sd_sck >= 0) {
          sdSpi.begin(p.sd_sck, p.sd_miso, p.sd_mosi, -1);
          setMisoPullup(p.sd_miso, true);
        }
        sdStatus_ = sdCardResponds(p, sdSpi) ? SdStatus::Unreadable : SdStatus::Absent;
        Serial.printf("[SD] not mounted: %s\n",
                      sdStatus_ == SdStatus::Unreadable ? "card present but UNREADABLE (format FAT32?)"
                                                        : "no card detected");
      }
    }
  }
#endif
  // No SD card (absent, or an SD-less board like the sticks): mount the internal-flash
  // LittleFS and use it for the whole /evil tree, so config/portals/logs still work. Only on
  // boards that opted into LittleFS (EVIL_HAS_LFS) -> SD boards stay byte-identical and small.
#ifdef EVIL_HAS_LFS
  if (!sd_) {
    lfs_ = LittleFS.begin(/*formatOnFail=*/true);
    Serial.printf("[FS] LittleFS %s (SD-less)\n", lfs_ ? "mounted" : "FAILED");
  }
#endif
  // Auto-create the /evil skeleton on whichever filesystem is active (V1 parity: image/sound
  // folders exist on a fresh medium; config/ so cfg writes have a home on LittleFS too).
  ensureSkeleton();
#ifdef EVIL_HAS_LFS
  // SD-less boards: seed the essential INPUT files the /evil tree needs (default captive-portal
  // page, small wordlist) into LittleFS on first boot, priority-ordered and space-gated so the
  // 640 KB StickC-Plus v1.1 still gets the critical ones. Never runs on SD (user manages the card).
  if (lfs_ && !sd_ && fsReady()) evil::seedEssentials(evilFS());
#endif
  s_prefs.begin("evil", /*readOnly=*/false);   // NVS namespace
  return sd_;
}

// Create the /evil tree on whatever filesystem is active. Safe to call repeatedly (each
// mkdir is guarded by exists); run at boot and again after a successful lazy remount so a
// freshly-inserted blank card gets the skeleton too.
void Storage::ensureSkeleton() {
  if (!fsReady()) return;
  fs::FS& fs = evilFS();
  if (!fs.exists("/evil"))        fs.mkdir("/evil");
  if (!fs.exists("/evil/audio"))  fs.mkdir("/evil/audio");
  if (!fs.exists("/evil/img"))    fs.mkdir("/evil/img");
  if (!fs.exists("/evil/config")) fs.mkdir("/evil/config");
}

void Storage::ensureMounted() {
  if (sd_ || lfs_) return;                 // a filesystem is already up -> nothing to do
#if defined(BOARD_PAPERMONO)
  if (millis() - lastMountTry_ < 1500) return;
  lastMountTry_ = millis();
  if (boardSdInserted() && sdMount()) { sd_ = true; sdStatus_ = SdStatus::Mounted; ensureSkeleton(); }
#else
  const Pins& p = board().pins;
  if (p.sd_cs < 0) return;                 // no SD slot on this board
  uint32_t now = millis();
  if (now - lastMountTry_ < 1500) return;  // at most one probe every 1.5 s (keeps the UI smooth)
  lastMountTry_ = now;
  // Single attempt, cycling the clock across calls so a card that is marginal at 40 MHz (long
  // traces, HAT bus, cheap card) still mounts within a few probes. The boot ladder is unchanged.
  static const uint32_t seq[] = {25000000UL, 16000000UL, 4000000UL, 40000000UL};
  uint32_t hz = seq[lazyIdx_ & 3]; lazyIdx_++;
  SD.end();                                // release any half-open state before retrying
  if (p.sd_sck >= 0) sdBus().begin(p.sd_sck, p.sd_miso, p.sd_mosi, -1);
  if (SD.begin((uint8_t)p.sd_cs, sdBus(), hz)) {
    sd_ = true; sdStatus_ = SdStatus::Mounted;
    Serial.printf("[SD] late-mounted at %lu MHz\n", (unsigned long)(hz / 1000000UL));
    ensureSkeleton();                      // a just-inserted blank card still gets the /evil tree
  }
#endif
}

bool Storage::exists(const char* path) { ensureMounted(); return fsReady() && evilFS().exists(path); }

bool Storage::remove(const char* path) { ensureMounted(); return fsReady() && path && evilFS().remove(path); }

bool Storage::rename(const char* from, const char* to) { ensureMounted(); return fsReady() && from && to && evilFS().rename(from, to); }

bool Storage::mkdirs(const char* dirPath) {
  ensureMounted();
  if (!fsReady() || !dirPath || dirPath[0] != '/') return false;
  fs::FS& fs = evilFS();
  char buf[160];
  strncpy(buf, dirPath, sizeof(buf) - 1); buf[sizeof(buf) - 1] = 0;
  for (char* s = buf + 1; *s; ++s) {
    if (*s == '/') { *s = 0; if (!fs.exists(buf)) fs.mkdir(buf); *s = '/'; }
  }
  if (!fs.exists(buf)) fs.mkdir(buf);
  return fs.exists(buf);
}

bool Storage::ensureParent(const char* filePath) {
  if (!filePath) return false;
  const char* slash = strrchr(filePath, '/');
  if (!slash || slash == filePath) return true;   // root
  char dir[160];
  size_t n = (size_t)(slash - filePath);
  if (n >= sizeof(dir)) n = sizeof(dir) - 1;
  memcpy(dir, filePath, n); dir[n] = 0;
  return mkdirs(dir);
}

bool Storage::readText(const char* path, String& out, size_t maxBytes) {
  out = "";
  ensureMounted();
  if (!fsReady()) return false;
  fs::File f = evilFS().open(path, FILE_READ);
  if (!f) return false;
  size_t n = 0;
  while (f.available() && n < maxBytes) { out += (char)f.read(); ++n; }
  f.close();
  return true;
}

bool Storage::writeText(const char* path, const String& data) {
  ensureMounted();
  if (!fsReady()) return false;
  ensureParent(path);
  fs::File f = evilFS().open(path, FILE_WRITE);
  if (!f) return false;
  f.print(data);
  f.close();
  return true;
}

bool Storage::appendLine(const char* path, const String& line) {
  ensureMounted();
  if (!fsReady()) return false;
  ensureParent(path);
  fs::File f = evilFS().open(path, FILE_APPEND);
  if (!f) return false;
  f.println(line);
  f.close();
  return true;
}

size_t Storage::forEachLine(const char* path,
                            const std::function<bool(const String&)>& cb) {
  ensureMounted();
  if (!fsReady()) return 0;
  fs::File f = evilFS().open(path, FILE_READ);
  if (!f) return 0;
  size_t count = 0;
  while (f.available()) {
    String line = f.readStringUntil('\n');
    if (line.endsWith("\r")) line.remove(line.length() - 1);
    ++count;
    if (!cb(line)) break;
  }
  f.close();
  return count;
}

fs::File Storage::open(const char* path, const char* mode, bool makeParent) {
  ensureMounted();
  if (!fsReady()) return fs::File();
  if (makeParent) ensureParent(path);
  return evilFS().open(path, mode);
}

// In-RAM config map (source of truth = /evil/config/config.txt). A small linear
// store: ~40 keys, lookup cost is irrelevant and it avoids std::map overhead.
static const char* kCfgPath = "/evil/config/config.txt";
struct CfgKV { String k, v; };
static std::vector<CfgKV> s_cfg;

static String* cfgFind(const char* key) {
  for (auto& e : s_cfg) if (e.k == key) return &e.v;
  return nullptr;
}

// Rewrite just this key's line in config.txt (preserve other lines + comments).
static void cfgPersistKey(const char* key, const String& v) {
  if (!s_storage.fsReady()) return;
  String file;
  s_storage.readText(kCfgPath, file);   // empty if absent
  String out; bool replaced = false;
  int start = 0, n = (int)file.length();
  while (start < n) {
    int nl = file.indexOf('\n', start);
    if (nl < 0) nl = n;
    String line = file.substring(start, nl); start = nl + 1;
    String trimmed = line; trimmed.trim();
    int eq = trimmed.indexOf('=');
    if (!replaced && eq > 0 && !trimmed.startsWith("#") && trimmed.substring(0, eq) == key) {
      out += String(key) + "=" + v + "\n"; replaced = true;
    } else {
      out += line + "\n";
    }
  }
  if (!replaced) out += String(key) + "=" + v + "\n";
  s_storage.ensureParent(kCfgPath);
  s_storage.writeText(kCfgPath, out);
}

String Storage::cfgStr(const char* key, const char* def) {
  String* p = cfgFind(key); return p ? *p : String(def);
}
void Storage::cfgLoad(const char* key, const String& v) {   // boot loader: RAM only
  String* p = cfgFind(key); if (p) *p = v; else s_cfg.push_back({String(key), v});
}
void Storage::cfgSetStr(const char* key, const String& v) {
  cfgLoad(key, v); cfgPersistKey(key, v);                   // RAM + persist to SD
}
int    Storage::cfgInt(const char* key, int def) {
#if defined(BOARD_PAPERMONO)
  // Pins saved on this card by another device drive the screen, the radio or a button here, and there is no
  // port for a GPS or an ESP32-C5 anyway.
  if (!strncmp(key, "gps_", 4) || !strncmp(key, "c5_", 3)) return def;
#endif
  String* p = cfgFind(key); return p ? (int)p->toInt() : def;
}
void   Storage::cfgSetInt(const char* key, int v) { cfgSetStr(key, String(v)); }
bool   Storage::cfgHas(const char* key) { return cfgFind(key) != nullptr; }

}  // namespace evil
