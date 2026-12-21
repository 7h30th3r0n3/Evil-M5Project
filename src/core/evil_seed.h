#pragma once
// Essential-file seeder for SD-less boards (sticks on internal-flash LittleFS).
//
// SD boards let the user drop the /evil tree onto the card; a stick has no card, so a few
// INPUT files that modules need to be useful would never exist. Outputs (logs, pcaps, creds,
// captures) are still created on demand by their modules and are NOT seeded here.
//
// The one blocking input is the captive-portal page: captive_portal.h serves
// /evil/sites/normal.html to the victim and falls back to a bare "<h1>Portal</h1>" when it is
// missing, so Evil Twin / Captive Portal / Karma are dead on a fresh stick without it. We embed
// it (and a couple of other small, high-value defaults) in PROGMEM and write them to LittleFS on
// first boot when absent.
//
// Space matters: the StickC-Plus v1.1 LittleFS is only 640 KB, while StickS3 / StickC-Plus2 have
// ~3.8 MB. So the table is PRIORITY-ORDERED and each entry is gated on free space: seeding stops
// cleanly when the medium is nearly full, guaranteeing the small/critical files land first and
// the tiny 640 KB stick still gets at least the portal page.
//
// Only compiled/linked on EVIL_HAS_LFS boards and only run when the active FS is LittleFS (never
// on SD) -> SD boards stay byte-identical to the pre-LittleFS behaviour.
#ifdef EVIL_HAS_LFS
#include <Arduino.h>
#include <FS.h>
#include <LittleFS.h>

namespace evil {

// --- Embedded default captive-portal page -----------------------------------
// Generic "Wi-Fi access" login. Posts email + password to "/" (the exact field names
// captive_portal.h captures: arg("email")||arg("username") AND arg("password")). Compact,
// responsive, dark-mode aware, no external assets (works fully offline on the AP).
static const char SEED_PORTAL_HTML[] PROGMEM = R"HTML(<!doctype html><html lang=en><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>Wi-Fi Login</title><style>
:root{--bg:#0b1020;--c:#121a33;--t:#eaf0ff;--m:#9fb0d6;--a:#3b82f6;--l:rgba(255,255,255,.12)}
@media(prefers-color-scheme:light){:root{--bg:#eef2fb;--c:#fff;--t:#0e1730;--m:#55617d;--l:rgba(0,0,0,.1)}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:20px;
font-family:system-ui,-apple-system,Segoe UI,Roboto,Arial;color:var(--t);background:var(--bg)}
.card{width:100%;max-width:360px;background:var(--c);border:1px solid var(--l);border-radius:16px;
padding:24px;box-shadow:0 18px 50px rgba(0,0,0,.35)}h1{font-size:19px;margin:0 0 4px}
p.s{margin:0 0 18px;font-size:13px;color:var(--m)}label{font-size:12px;color:var(--m)}
input{width:100%;margin:6px 0 14px;padding:11px 12px;border:1px solid var(--l);border-radius:10px;
background:transparent;color:var(--t);font-size:15px}input:focus{outline:none;border-color:var(--a)}
button{width:100%;padding:12px;border:0;border-radius:10px;background:var(--a);color:#fff;
font-size:15px;font-weight:600;cursor:pointer}.f{margin-top:14px;font-size:11px;color:var(--m);text-align:center}
</style><body><form class=card method=POST action="/"><h1>Sign in to continue</h1>
<p class=s>Authentication is required to access the Internet on this network.</p>
<label>Email</label><input type=email name=email autocomplete=username required>
<label>Password</label><input type=password name=password autocomplete=current-password required>
<button type=submit>Connect</button><div class=f>Secured connection</div></form></body></html>)HTML";

// --- Embedded small default wordlist -----------------------------------------
// ~40 of the most common passwords; lets the crack/bruteforce modules do something useful on a
// fresh stick. Tiny (~300 B). The user can replace /evil/wpa_wordlist.txt with a bigger list later.
static const char SEED_WORDLIST[] PROGMEM =
  "123456\npassword\n12345678\nqwerty\n123456789\n12345\n1234\n111111\n1234567\ndragon\n"
  "123123\nbaseball\nabc123\nfootball\nmonkey\nletmein\n696969\nshadow\nmaster\n666666\n"
  "qwertyuiop\n123321\nmustang\n1234567890\nmichael\n654321\npussy\nsuperman\n1qaz2wsx\n"
  "7777777\nfuckyou\n121212\n000000\nqazwsx\n123qwe\nkiller\ntrustno1\njordan\njennifer\n";

// --- Seeder ------------------------------------------------------------------
// Each entry: destination path + PROGMEM payload. Priority order = most critical first.
struct SeedFile { const char* path; const char* data; };
static const SeedFile SEED_FILES[] = {
  { "/evil/sites/normal.html", SEED_PORTAL_HTML },   // #1 blocking: captive portal page
  { "/evil/wpa_wordlist.txt",  SEED_WORDLIST   },    // #2 crack modules' default list
  { "/evil/wordlist.txt",      SEED_WORDLIST   },    // #3 generic wordlist alias
};

// Writes any missing essential file to LittleFS, newest-critical first, stopping before the FS
// gets dangerously full. Keeps a safety margin so logs/captures still have room to be created at
// runtime. Returns how many files were seeded. Logs each decision for on-device verification.
inline int seedEssentials(fs::FS& fs) {
  const size_t MARGIN = 24 * 1024;   // keep >=24 KB free for runtime outputs
  size_t total = LittleFS.totalBytes();
  size_t used  = LittleFS.usedBytes();
  size_t freeB = total > used ? total - used : 0;
  Serial.printf("[SEED] LittleFS %uKB total, %uKB free\n",
                (unsigned)(total / 1024), (unsigned)(freeB / 1024));
  int seeded = 0;
  for (const SeedFile& sf : SEED_FILES) {
    if (fs.exists(sf.path)) continue;                         // user/previous boot already has it
    size_t need = strlen_P(sf.data);
    if (freeB < need + MARGIN) {                              // space gate: stop before full
      Serial.printf("[SEED] skip %s (need %uB, free %uB) - low space\n",
                    sf.path, (unsigned)need, (unsigned)freeB);
      continue;
    }
    // ensure parent dir(s)
    String p(sf.path);
    int slash = p.lastIndexOf('/');
    if (slash > 0) { String dir = p.substring(0, slash); if (!fs.exists(dir)) fs.mkdir(dir); }
    fs::File f = fs.open(sf.path, FILE_WRITE);
    if (!f) { Serial.printf("[SEED] FAILED open %s\n", sf.path); continue; }
    f.print(FPSTR(sf.data));
    f.close();
    freeB -= need; ++seeded;
    Serial.printf("[SEED] wrote %s (%uB)\n", sf.path, (unsigned)need);
  }
  Serial.printf("[SEED] %d file(s) seeded\n", seeded);
  return seeded;
}

}  // namespace evil
#endif  // EVIL_HAS_LFS
