#pragma once
// LDAPDump - faithful port of V1 runLDAPDomainDump() + ldapUi* + the BER/ASN.1
// LDAP client (ldapBind / buildLDAPSearchPaged / parseLDAPSearchResponse /
// extractPagingCookie). Connects to a Domain Controller on TCP 389, binds
// (anonymous or simple), queries RootDSE for the base DN, then paged-dumps
// users / groups / computers / policy / trusts / GPOs to HTML under
// /evil/LDAP/<netbios>/. The on-screen [LDAP ENUM / LOG] console is reproduced
// pixel-for-pixel (title y=0, DC y=10, BaseDN y=20, separator y=30, 9 log lines
// from y=40, footer). Device-agnostic: Display/Nav/key + Storage + radio only.
#include <Arduino.h>
#include <WiFi.h>
#include <esp_netif.h>
#include <esp_netif_net_stack.h>
#include <vector>
#include <functional>
#include "../net/arpsweep.h"
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/board.h"   // board().input: text mode so a DC IP / login can contain '.'
#include "../../core/storage.h"
#include "../../core/layout.h"  // responsive lay:: helpers (byte-identical on the Cardputer)

// --- shared narrow-panel text clamp (defined once per TU) --------------------------
// On >=240px panels returns the string unchanged (byte-identical on Cardputer/Core2/...);
// only on a narrower panel (AWOK Mini 128) is it truncated to fit [x .. width-margin].
#ifndef EVIL_UI_FIT_HELPERS
#define EVIL_UI_FIT_HELPERS
namespace evil { namespace uifit {
inline String clampX(Display& d, String s, int x, int margin = 2) {
  if (d.width() >= 240) return s;
  int avail = d.width() - x - margin;
  while (s.length() && d.textWidth(s.c_str()) > avail) s.remove(s.length() - 1);
  return s;
}
}}  // namespace evil::uifit
#endif

namespace evil {
namespace ldp {

// Styled, sortable HTML report chrome (V1 LDAP_HTML_UI): neon CSS theme + a JS
// that makes every <th> click-to-sort and humanizes raw AD timestamps in-browser
// (FILETIME 18-digit -> UTC, and the generalized-time 14-digit .0Z form), tagging
// recent/old entries. Emitted verbatim into each report's <head>.
static const char* const kHtmlStyle =
"<style>:root{--bg:#05070d;--panel:#0b0f1e;--hdr:#140019;--grid:#3a003a;--txt:#e6e6e6;--mut:#8a8a8a;--red:#ff003c;--pink:#ff2a6d;--cyan:#00eaff;--violet:#8f00ff;--hover:#1a0024}body{margin:0;padding:16px;background:radial-gradient(circle at 50% 0,#12001a,#05070d 60%);color:var(--txt);font-family:monospace;font-size:13px}h2{margin:0 0 14px;font-size:20px;color:var(--red);letter-spacing:1px;text-transform:uppercase;text-shadow:0 0 6px rgba(255,0,60,.6),0 0 18px rgba(255,0,60,.4);border-bottom:1px solid var(--grid);padding-bottom:6px}table{width:100%;border-collapse:collapse;background:var(--panel);box-shadow:0 0 0 1px var(--grid),0 0 32px rgba(255,0,90,.25)}th{background:linear-gradient(180deg,#24001f,#140019);color:var(--pink);border:1px solid var(--grid);padding:7px 10px;text-align:left;white-space:nowrap;font-weight:700;text-shadow:0 0 6px rgba(255,42,109,.5);cursor:pointer;user-select:none}th::after{content:\"\";float:right;opacity:.4}th.sorted-asc::after{content:\" \\25B2\";color:var(--cyan);opacity:1}th.sorted-desc::after{content:\" \\25BC\";color:var(--red);opacity:1}td{border:1px solid var(--grid);padding:7px 10px;white-space:nowrap;max-width:520px;overflow:hidden;text-overflow:ellipsis}tr:nth-child(even) td{background:#090c1f}tr:hover td{background:var(--hover);box-shadow:inset 0 0 0 9999px rgba(255,0,90,.08),inset 0 0 12px rgba(255,0,90,.6)}td:empty{color:var(--mut);font-style:italic}td.ts{color:var(--cyan)}td.ts::after{content:\" \\23F1\";opacity:.4}td.ts-old{color:var(--mut)}td.ts-recent{color:#00ff9c;font-weight:600}::-webkit-scrollbar{height:8px}::-webkit-scrollbar-thumb{background:linear-gradient(180deg,var(--red),var(--violet))}</style>"
"<script>document.addEventListener(\"DOMContentLoaded\",()=>{document.querySelectorAll(\"th\").forEach((h,i)=>{h.addEventListener(\"click\",()=>{const t=h.closest(\"table\"),r=[...t.querySelectorAll(\"tr\")].slice(1),asc=!h.classList.contains(\"sorted-asc\");t.querySelectorAll(\"th\").forEach(x=>x.classList.remove(\"sorted-asc\",\"sorted-desc\"));h.classList.add(asc?\"sorted-asc\":\"sorted-desc\");r.sort((x,y)=>{let A=x.children[i].dataset.raw||x.children[i].innerText.trim(),B=y.children[i].dataset.raw||y.children[i].innerText.trim();return!isNaN(A)&&!isNaN(B)?asc?A-B:B-A:asc?A.localeCompare(B,void 0,{numeric:!0}):B.localeCompare(A,void 0,{numeric:!0})});r.forEach(e=>t.appendChild(e))})});const E=11644473600000n,F=t=>new Date(Number(BigInt(t)/10000n-E)),L=s=>new Date(s.slice(0,4)+\"-\"+s.slice(4,6)+\"-\"+s.slice(6,8)+\"T\"+s.slice(8,10)+\":\"+s.slice(10,12)+\":\"+s.slice(12,14)+\"Z\"),M=d=>d.getUTCFullYear()+\"-\"+String(d.getUTCMonth()+1).padStart(2,\"0\")+\"-\"+String(d.getUTCDate()).padStart(2,\"0\")+\" \"+String(d.getUTCHours()).padStart(2,\"0\")+\":\"+String(d.getUTCMinutes()).padStart(2,\"0\")+\":\"+String(d.getUTCSeconds()).padStart(2,\"0\")+\" UTC\";document.querySelectorAll(\"td\").forEach(td=>{const v=td.innerText.trim();let d=null;/^\\d{16,}$/.test(v)?d=F(v):/^\\d{14}\\.0Z$/.test(v)&&(d=L(v));if(d&&!isNaN(d)){td.dataset.raw=v,td.innerText=M(d),td.title=\"RAW: \"+v,td.classList.add(\"ts\");const a=(Date.now()-d.getTime())/864e5;a>1825?td.classList.add(\"ts-old\"):a<90&&td.classList.add(\"ts-recent\")}})});</script>";

// ---------- BER/ASN.1 (byte-exact from V1) ----------
inline bool readTLV(const uint8_t* buf, int len, int& pos, uint8_t& tag, int& valLen, const uint8_t*& val) {
  if (pos >= len) return false;
  tag = buf[pos++];
  if (pos >= len) return false;
  uint8_t L = buf[pos++];
  if (L < 0x80) { valLen = L; }
  else {
    int nb = L & 0x7F;
    if (nb < 1 || nb > 4) return false;
    if (pos + nb > len) return false;
    valLen = 0;
    while (nb--) valLen = (valLen << 8) | buf[pos++];
  }
  // valLen is a signed int; a 4-byte length with the high bit set (e.g.
  // 0x80000000) makes it negative, and "pos + valLen" can also overflow for a
  // large positive length. Both defeat the old "pos + valLen > len" guard and
  // let the caller read past buf. Compare without overflow, rejecting negatives.
  if (valLen < 0 || valLen > len - pos) return false;
  val = &buf[pos];
  pos += valLen;
  return true;
}

inline int encodeSeqLength(uint8_t* pkt, int lenPos, int contentLen) {
  if (contentLen < 128) { pkt[lenPos] = (uint8_t)contentLen; return 1; }
  else if (contentLen < 256) {
    memmove(pkt + lenPos + 2, pkt + lenPos + 1, contentLen);
    pkt[lenPos] = 0x81; pkt[lenPos + 1] = (uint8_t)contentLen; return 2;
  } else {
    memmove(pkt + lenPos + 3, pkt + lenPos + 1, contentLen);
    pkt[lenPos] = 0x82;
    pkt[lenPos + 1] = (uint8_t)((contentLen >> 8) & 0xFF);
    pkt[lenPos + 2] = (uint8_t)(contentLen & 0xFF);
    return 3;
  }
}

inline void encodeLDAPFilter(uint8_t* pkt, int& p, const String& filter) {
  int eq = filter.indexOf('=');
  if (eq <= 0 || eq >= (int)filter.length() - 1) {       // present (attr=*)
    String attr = filter; attr.trim();
    pkt[p++] = 0x87; pkt[p++] = attr.length();
    memcpy(&pkt[p], attr.c_str(), attr.length()); p += attr.length();
    return;
  }
  String attr = filter.substring(0, eq); String val = filter.substring(eq + 1);
  attr.trim(); val.trim();
  pkt[p++] = 0xA3;                                        // equalityMatch [3]
  int lenPos = p++;
  pkt[p++] = 0x04; pkt[p++] = attr.length();
  memcpy(&pkt[p], attr.c_str(), attr.length()); p += attr.length();
  pkt[p++] = 0x04; pkt[p++] = val.length();
  memcpy(&pkt[p], val.c_str(), val.length()); p += val.length();
  pkt[lenPos] = p - lenPos - 1;
}

// SearchRequest + PagedResultsControl, verbatim from V1 buildLDAPSearchPaged().
inline int buildSearchPaged(uint8_t* pkt, int maxLen, const char* baseDN, const char* filter,
                            const char** attrs, int attrCount, int pageSize,
                            const uint8_t* cookie, int cookieLen) {
  int p = 0;
  if (!pkt || maxLen < 64) return 0;
  String baseStr = baseDN ? String(baseDN) : String("");
  String filterStr = filter ? String(filter) : String("");
  pkt[p++] = 0x30; int ldapLenPos = p++; int ldapContentStart = p;
  pkt[p++] = 0x02; pkt[p++] = 0x01; pkt[p++] = 0x05;          // messageID=5
  pkt[p++] = 0x63; int srLenPos = p++; int srContentStart = p; // searchRequest [3]
  uint8_t dnLen = baseStr.length();
  if (p + 2 + dnLen > maxLen) return 0;
  pkt[p++] = 0x04; pkt[p++] = dnLen;
  memcpy(pkt + p, baseStr.c_str(), dnLen); p += dnLen;
  pkt[p++] = 0x0A; pkt[p++] = 0x01; pkt[p++] = 0x02;          // scope wholeSubtree
  pkt[p++] = 0x0A; pkt[p++] = 0x01; pkt[p++] = 0x00;          // deref never
  pkt[p++] = 0x02; pkt[p++] = 0x01; pkt[p++] = 0x00;          // sizeLimit 0
  pkt[p++] = 0x02; pkt[p++] = 0x01; pkt[p++] = 0x00;          // timeLimit 0
  pkt[p++] = 0x01; pkt[p++] = 0x01; pkt[p++] = 0x00;          // typesOnly false
  encodeLDAPFilter(pkt, p, filterStr);
  pkt[p++] = 0x30; int attrSeqLenPos = p++;                   // attributes SEQUENCE
  int usedAttrs = attrCount; if (usedAttrs < 0) usedAttrs = 0; if (usedAttrs > 16) usedAttrs = 16;
  for (int i = 0; i < usedAttrs; ++i) {
    const char* a = attrs[i]; if (!a) continue; int alen = strlen(a);
    pkt[p++] = 0x04; pkt[p++] = alen; memcpy(pkt + p, a, alen); p += alen;
  }
  { int cl = p - (attrSeqLenPos + 1); p += encodeSeqLength(pkt, attrSeqLenPos, cl) - 1; }
  { int cl = p - srContentStart;      p += encodeSeqLength(pkt, srLenPos, cl) - 1; }
  pkt[p++] = 0xA0; int ctrlSeqLenPos = p++; int ctrlStart = p;  // Controls [0]
  pkt[p++] = 0x30; int ctrlInnerLenPos = p++; int ctrlInnerStart = p;
  const char* oid = "1.2.840.113556.1.4.319"; int oidLen = strlen(oid);
  pkt[p++] = 0x04; pkt[p++] = oidLen; memcpy(pkt + p, oid, oidLen); p += oidLen;
  pkt[p++] = 0x01; pkt[p++] = 0x01; pkt[p++] = 0x01;          // criticality TRUE
  pkt[p++] = 0x04; int cvLenPos = p++; int cvStart = p;
  pkt[p++] = 0x30; int cvSeqLenPos = p++; int cvSeqStart = p;
  pkt[p++] = 0x02; pkt[p++] = 0x01; pkt[p++] = (uint8_t)pageSize;
  pkt[p++] = 0x04;
  if (cookieLen < 0x80) pkt[p++] = (uint8_t)cookieLen;
  else if (cookieLen <= 0xFF) { pkt[p++] = 0x81; pkt[p++] = (uint8_t)cookieLen; }
  else { pkt[p++] = 0x82; pkt[p++] = (uint8_t)((cookieLen >> 8) & 0xFF); pkt[p++] = (uint8_t)(cookieLen & 0xFF); }
  if (cookieLen > 0) { memcpy(pkt + p, cookie, cookieLen); p += cookieLen; }
  { int cl = p - cvSeqStart;      p += encodeSeqLength(pkt, cvSeqLenPos, cl) - 1; }
  { int cl = p - cvStart;         p += encodeSeqLength(pkt, cvLenPos, cl) - 1; }
  { int cl = p - ctrlInnerStart;  p += encodeSeqLength(pkt, ctrlInnerLenPos, cl) - 1; }
  { int cl = p - ctrlStart;       p += encodeSeqLength(pkt, ctrlSeqLenPos, cl) - 1; }
  { int cl = p - ldapContentStart; p += encodeSeqLength(pkt, ldapLenPos, cl) - 1; }
  return p;
}

// RootDSE SearchRequest (verbatim from V1 buildRootDSERequest): baseObject="",
// scope=baseObject(0), present filter objectClass, single attr
// defaultNamingContext, NO paging control. This is the correct RootDSE probe;
// a wholeSubtree paged search is NOT an equivalent (different semantics).
inline int buildRootDSE(uint8_t* pkt, int maxLen) {
  int p = 0;
  if (maxLen < 64) return 0;
  pkt[p++] = 0x30; int ldapLenPos = p++; int ldapContentStart = p;
  pkt[p++] = 0x02; pkt[p++] = 0x01; pkt[p++] = 0x01;          // messageID = 1
  pkt[p++] = 0x63; int srLenPos = p++; int srContentStart = p; // searchRequest [3]
  pkt[p++] = 0x04; pkt[p++] = 0x00;                            // baseObject ""
  pkt[p++] = 0x0A; pkt[p++] = 0x01; pkt[p++] = 0x00;          // scope baseObject
  pkt[p++] = 0x0A; pkt[p++] = 0x01; pkt[p++] = 0x00;          // deref never
  pkt[p++] = 0x02; pkt[p++] = 0x01; pkt[p++] = 0x00;          // sizeLimit 0
  pkt[p++] = 0x02; pkt[p++] = 0x01; pkt[p++] = 0x00;          // timeLimit 0
  pkt[p++] = 0x01; pkt[p++] = 0x01; pkt[p++] = 0x00;          // typesOnly false
  { String f = "objectClass"; encodeLDAPFilter(pkt, p, f); }  // present filter
  pkt[p++] = 0x30; int attrSeqLenPos = p++;                   // attributes SEQUENCE
  const char* attr = "defaultNamingContext"; int attrLen = strlen(attr);
  pkt[p++] = 0x04; pkt[p++] = attrLen; memcpy(pkt + p, attr, attrLen); p += attrLen;
  { int cl = p - (attrSeqLenPos + 1); p += encodeSeqLength(pkt, attrSeqLenPos, cl) - 1; }
  { int cl = p - srContentStart;      p += encodeSeqLength(pkt, srLenPos, cl) - 1; }
  { int cl = p - ldapContentStart;    p += encodeSeqLength(pkt, ldapLenPos, cl) - 1; }
  return p;
}

inline bool extractAttrValue(const uint8_t* buf, int len, const char* attrName, String& out) {
  out = ""; int pos = 0;
  while (pos < len) {
    uint8_t tag; int vlen; const uint8_t* val;
    if (!readTLV(buf, len, pos, tag, vlen, val)) break;
    if (tag != 0x30) continue;
    int p2 = 0; uint8_t t2; int l2; const uint8_t* v2;
    if (!readTLV(val, vlen, p2, t2, l2, v2)) continue;
    if (t2 != 0x04) continue;
    String name = ""; for (int i = 0; i < l2; i++) name += (char)v2[i];
    if (!name.equalsIgnoreCase(attrName)) continue;
    if (!readTLV(val, vlen, p2, t2, l2, v2)) return false;
    if (t2 != 0x31) return false;                          // SET OF
    // V1 extractAttributeValue: only the FIRST value of the SET OF, HTML-escaped
    // (sanitizeLDAPString): keep printable 32..126 escaping < > & ; TAB/CR/LF ->
    // space; drop every other (binary / ASN.1) byte.
    int p3 = 0; uint8_t t3; int l3; const uint8_t* v3;
    if (!readTLV(v2, l2, p3, t3, l3, v3)) return false;
    if (t3 != 0x04) return false;                          // OCTET STRING
    for (int i = 0; i < l3; i++) {
      uint8_t c = v3[i];
      if (c >= 32 && c <= 126) {
        if (c == '<')      out += "&lt;";
        else if (c == '>') out += "&gt;";
        else if (c == '&') out += "&amp;";
        else               out += (char)c;
      } else if (c == '\t' || c == '\n' || c == '\r') {
        out += ' ';
      }
      // else: ignore binary / ASN.1
    }
    return true;
  }
  return false;
}

inline bool extractPagingCookie(const uint8_t* buf, int len, uint8_t* cookieOut,
                                int maxCookieLen, int& cookieLenOut) {
  cookieLenOut = 0;
  const char* oidStr = "1.2.840.113556.1.4.319"; int oidLen = strlen(oidStr);
  for (int i = 0; i <= len - oidLen; ++i) {
    if (memcmp(buf + i, oidStr, oidLen) != 0) continue;
    // after the OID: criticality (optional) then OCTET STRING controlValue =
    // SEQUENCE { pageSize INTEGER, cookie OCTET STRING }
    int p = i + oidLen;
    // scan forward for the controlValue OCTET STRING -> inner SEQUENCE
    while (p < len && buf[p] != 0x04) p++;
    if (p >= len) return false;
    int cvPos = p; uint8_t tag; int vlen; const uint8_t* val;
    if (!readTLV(buf, len, cvPos, tag, vlen, val)) return false;   // controlValue OCTET STRING
    int sp = 0; uint8_t t; int l; const uint8_t* v;
    if (!readTLV(val, vlen, sp, t, l, v)) return false;            // inner SEQUENCE
    if (t != 0x30) return false;
    int ip = 0; uint8_t t2; int l2; const uint8_t* v2;
    if (!readTLV(v, l, ip, t2, l2, v2)) return false;             // pageSize INTEGER
    if (!readTLV(v, l, ip, t2, l2, v2)) return false;             // cookie OCTET STRING
    cookieLenOut = l2 < maxCookieLen ? l2 : maxCookieLen;
    memcpy(cookieOut, v2, cookieLenOut);
    return true;
  }
  return false;
}

}  // namespace ldp

class LdapDumpModule : public Module {
 public:
  const char* name() const override { return "LDAPDump"; }
  uint32_t    caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 18; }   // 8KB resp buf

  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI);
    ensureSta();
    buf_ = (uint8_t*)malloc(kBuf);
    logCount_ = 0; logScroll_ = 0; phase_ = "IDLE";
    dcIP_ = IPAddress(0, 0, 0, 0); baseDN_ = ""; netbios_ = "";
    user_ = ""; pass_ = ""; edit_ = "";
    if (!buf_) { st_ = ERR; errMsg_ = "alloc failed"; drawErr(ctx); return true; }
    if (!staOk_) { st_ = ERR; errMsg_ = "No WiFi (set wifi_ssid)"; drawErr(ctx); return true; }
    st_ = IP_IN; drawInput(ctx, "Enter /24 or IP:");
    return true;
  }

  Tick loop(Context& ctx) override {
    // Text mode in the three typed fields (DC IP, login, password) so '.' reaches
    // the buffer; the VIEWER log scroller keeps UP/DOWN nav.
    board().input->setTextMode(st_ == IP_IN || st_ == USER_IN || st_ == PASS_IN);
    switch (st_) {
      case ERR: if (ctx.nav == Nav::BACK || ctx.nav == Nav::SELECT) return Tick::DONE; break;
      case IP_IN:   return editStep(ctx, "Enter /24 or IP:", [&]{
                      logFollow_ = true; logCount_ = 0; logScroll_ = 0; phase_ = "SCAN"; redraw(ctx);
                      if (!discoverDC(ctx)) { st_ = VIEWER; logFollow_ = false; redraw(ctx); return; }
                      st_ = USER_IN; edit_ = ""; drawInput(ctx, "AD Login:"); });
      case USER_IN: return editStep(ctx, "AD Login:", [&]{ user_ = normalizeUser(edit_); st_ = PASS_IN; edit_ = ""; drawInput(ctx, "AD Password:"); });
      case PASS_IN: return editStep(ctx, "AD Password:", [&]{ pass_ = edit_; runDump(ctx); st_ = VIEWER; logFollow_ = false; redraw(ctx); });
      case VIEWER:
        if (ctx.nav == Nav::BACK) return Tick::DONE;
        if (ctx.nav == Nav::UP   && logScroll_ > 0) { logScroll_--; redraw(ctx); }
        if (ctx.nav == Nav::DOWN) { int maxStart = logCount_ - logPage(ctx.display); if (maxStart < 0) maxStart = 0;
          if (logScroll_ < maxStart) { logScroll_++; redraw(ctx); }
          else { logScroll_ = 0; redraw(ctx); } }   // StickS3 (no UP): DOWN past the bottom wraps to top
        break;
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; board().input->setTextMode(false); if (buf_) { free(buf_); buf_ = nullptr; } radio().release(); }

 private:
  enum St { ERR, IP_IN, USER_IN, PASS_IN, VIEWER };
  static constexpr int kBuf = 8192;
  static constexpr int LOG_MAX = 80, LOG_PAGE = 9;
  // 128px fit: the console log area is 9 rows on the 135px Cardputer (y=40 start,
  // 10px pitch). Derive the visible page from the live geometry so the AWOK Mini
  // (128px, ~8 rows) does not run the footer off-screen; fit() keeps 9 on >=135px.
  int logPage(Display& d) const { return lay::fit(LOG_PAGE, (d.height() - lay::px(d, 40)) / lay::px(d, 10)); }

  // ---- STA ----
  void ensureSta() {
    if (WiFi.status() == WL_CONNECTED) { staOk_ = true; return; }
    String s = storage().cfgStr("wifi_ssid", ""), p = storage().cfgStr("wifi_pass", "");
    if (s.length() == 0) { staOk_ = false; return; }
    wifiJoin(s.c_str(), p.c_str());
    uint32_t t0 = millis();
    while (WiFi.status() != WL_CONNECTED && millis() - t0 < 12000) delay(200);
    staOk_ = WiFi.status() == WL_CONNECTED;
  }

  // ---- text entry overlay (V1 getUserInput) ----
  Tick editStep(Context& ctx, const char* prompt, std::function<void()> onDone) {
    if (ctx.nav == Nav::BACK) return Tick::DONE;
    // V1 getUserInput(allowEmpty=false): ENTER on an empty field does nothing, so
    // the DC IP, the AD login and the password can never be submitted empty (the
    // anonymous-bind path is unreachable, exactly as in V1).
    if (ctx.nav == Nav::SELECT) { if (edit_.length() == 0) return Tick::CONTINUE; onDone(); return Tick::CONTINUE; }
    if (ctx.key == '\b') { if (edit_.length()) { edit_.remove(edit_.length() - 1); drawInput(ctx, prompt); } }
    else if (ctx.key >= ' ' && ctx.key < 127) { edit_ += ctx.key; drawInput(ctx, prompt); }
    return Tick::CONTINUE;
  }
  void drawInput(Context& ctx, const char* prompt) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    d.text(lay::px(d, 5), 0, prompt);
    // V1 only shows the local IP ("Current : ...") on the IP-entry screen, and
    // echoes the typed text in white at (5,30); the AD Login / Password screens
    // have no local-IP line.
    if (st_ == IP_IN) d.text(lay::px(d, 5), lay::px(d, 15), uifit::clampX(d, "Current : " + WiFi.localIP().toString(), lay::px(d, 5)).c_str());
    d.text(lay::px(d, 5), lay::px(d, 30), (edit_ + "_").c_str());
    d.setText(color::DarkGray, color::Black, lay::body(d));
    d.text(lay::px(d, 5), d.height() - lay::px(d, 15), "ENTER ok   ` back");
    d.flush();
  }

  // ---- console UI (pixel-exact ldapUi*) ----
  void logLine(Context& ctx, const String& m) {
    if (logCount_ < LOG_MAX) logLines_[logCount_++] = m;
    else { for (int i = 1; i < LOG_MAX; i++) logLines_[i - 1] = logLines_[i]; logLines_[LOG_MAX - 1] = m; }
    if (logFollow_) { logScroll_ = logCount_ - logPage(ctx.display); if (logScroll_ < 0) logScroll_ = 0; }
    redraw(ctx);
  }
  void setPhase(Context& ctx, const String& p) { phase_ = p; redraw(ctx); }
  void redraw(Context& ctx) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.setText(color::White, color::Black, lay::body(d));
    // 128px fit: body width in chars, a separator sized to it (fit keeps the V1
    // 27-dash line on >=240px), and the responsive log page height.
    const int cols = d.width() / 6;
    const int lp = logPage(d);
    int sepN = lay::fit(27, cols); String sep; for (int i = 0; i < sepN; i++) sep += '-';
    d.text(lay::px(d, 5), 0, "[ LDAP ENUM / LOG ]");
    { String hdr = "DC: " + dcIP_.toString() + "  Phase: " + phase_;
      int m = lay::fit(42, cols); if ((int)hdr.length() > m) hdr = hdr.substring(0, m);
      d.text(lay::px(d, 5), lay::px(d, 10), uifit::clampX(d, hdr, lay::px(d, 5)).c_str()); }   // narrow: trim the x-margin bleed
    String dn = "BaseDN: " + baseDN_; { int m = lay::fit(36, cols); if ((int)dn.length() > m) dn = dn.substring(0, m); }
    d.text(lay::px(d, 5), lay::px(d, 20), uifit::clampX(d, dn, lay::px(d, 5)).c_str());
    d.text(lay::px(d, 5), lay::px(d, 30), uifit::clampX(d, sep, lay::px(d, 5)).c_str());
    int first = logScroll_; if (first < 0) first = 0; if (first > logCount_) first = logCount_;
    int last = first + lp; if (last > logCount_) last = logCount_;
    int y = lay::px(d, 40);
    for (int i = first; i < last; ++i) { d.text(lay::px(d, 5), y, uifit::clampX(d, logLines_[i], lay::px(d, 5)).c_str()); y += lay::px(d, 10); }
    y = lay::px(d, 40) + lp * lay::px(d, 10);
    d.text(lay::px(d, 5), y, uifit::clampX(d, sep, lay::px(d, 5)).c_str()); y += lay::px(d, 10);
    char info[48]; int page = first / lp + 1;
    snprintf(info, sizeof(info), "--- %d/%d lines (Pg %d) ---", last, logCount_, page);
    d.text(lay::px(d, 5), y, uifit::clampX(d, info, lay::px(d, 5)).c_str()); y += lay::px(d, 10);
    d.setText(color::DarkGray, color::Black, lay::body(d));
    d.text(lay::px(d, 5), y, ";/. scroll   ` back");
    d.flush();
  }
  void drawErr(Context& ctx) {
    Display& d = ctx.display; d.clear(color::Black);
    d.setText(color::Red, color::Black, lay::title(d)); d.text(lay::px(d, 6), lay::px(d, 50), errMsg_.c_str());
    d.setText(color::DarkGray, color::Black, lay::body(d)); d.text(lay::px(d, 6), d.height() - lay::px(d, 25), "` back");
    d.flush();
  }

  // ---- LDAP ----
  bool bind(WiFiClient& c, const String& u, const String& p) {
    if (u.length() > 120 || p.length() > 120) return false;   // 1-byte BER length + pkt[256] bound
    uint8_t pkt[256]; int q = 0;
    pkt[q++] = 0x30; int lenPos = q++;
    pkt[q++] = 0x02; pkt[q++] = 0x01; pkt[q++] = 0x01;      // messageID 1
    pkt[q++] = 0x60; int bindLenPos = q++;                   // bindRequest
    pkt[q++] = 0x02; pkt[q++] = 0x01; pkt[q++] = 0x03;      // version 3
    pkt[q++] = 0x04; pkt[q++] = u.length(); for (size_t i = 0; i < u.length(); ++i) pkt[q++] = u[i];
    pkt[q++] = 0x80; pkt[q++] = p.length(); for (size_t i = 0; i < p.length(); ++i) pkt[q++] = p[i];
    pkt[bindLenPos] = q - bindLenPos - 1;
    pkt[lenPos] = q - lenPos - 1;
    c.write(pkt, q);
    uint8_t resp[128]; int len = 0; uint32_t t0 = millis();   // wait for the bindResponse (slow DC)
    while (millis() - t0 < 1500 && !c.available()) delay(5);
    if (c.available()) len = c.read(resp, sizeof(resp));
    if (len < 8) { c.stop(); return false; }
    for (int i = 0; i < len - 3; ++i)
      if (resp[i] == 0x61 && resp[i + 2] == 0x00 && resp[i + 3] == 0x00) return true;
    return false;
  }

  // RootDSE -> defaultNamingContext (base DN). Silent probe: connects to ip,
  // binds (u/p, empty=anon), queries RootDSE, sets baseDN_/netbios_. Reused for
  // DC auto-discovery and for the credentialed re-query in runDump().
  bool fetchBaseDN(IPAddress ip, const String& u, const String& p) {
    WiFiClient c;
    if (!c.connect(ip, 389, 4000)) return false;
    if (!bind(c, u, p)) { c.stop(); return false; }
    int n = ldp::buildRootDSE(buf_, kBuf);
    c.write(buf_, n); delay(250);
    int respLen = 0; uint32_t t0 = millis();
    while (millis() - t0 < 2500 && respLen < kBuf) {
      int av = c.available(); if (av <= 0) { delay(20); continue; }
      int r = c.read(buf_ + respLen, kBuf - respLen); if (r > 0) respLen += r; t0 = millis();
    }
    c.stop();
    // find defaultNamingContext value
    int pos = 0; uint8_t tag; int vlen; const uint8_t* val;
    while (pos < respLen && ldp::readTLV(buf_, respLen, pos, tag, vlen, val)) {
      if (tag != 0x30) continue;
      int mp = 0; uint8_t t; int l; const uint8_t* v;
      if (!ldp::readTLV(val, vlen, mp, t, l, v)) continue;    // msgId
      if (!ldp::readTLV(val, vlen, mp, t, l, v)) continue;    // protocolOp
      if (t == 0x64) {
        int ep = 0; uint8_t t3; int l3; const uint8_t* v3;
        if (!ldp::readTLV(v, l, ep, t3, l3, v3)) continue;    // objectName
        if (!ldp::readTLV(v, l, ep, t3, l3, v3)) continue;    // attrs SEQUENCE
        String dn; if (ldp::extractAttrValue(v3, l3, "defaultNamingContext", dn) && dn.length()) {
          baseDN_ = dn;
          int x = baseDN_.indexOf("DC="); if (x >= 0) { int cc = baseDN_.indexOf(',', x); netbios_ = baseDN_.substring(x + 3, cc < 0 ? baseDN_.length() : cc); }
          return true;
        }
      }
    }
    return false;
  }

  // Credentialed RootDSE query for runDump() (logs a generic failure line).
  bool queryBaseDN(Context& ctx) {
    if (!fetchBaseDN(dcIP_, user_, pass_)) { logLine(ctx, "[ERR] RootDSE/bind failed"); return false; }
    return true;
  }

  // V1 ldapNormalizeUsername(): bare "user" becomes user@fqdn built from the DN's
  // DC= components (DC=asg,DC=net -> user@asg.net). user@dom or DOMAIN\user kept.
  String normalizeUser(const String& raw) {
    if (raw.indexOf('@') >= 0 || raw.indexOf('\\') >= 0) return raw;
    if (baseDN_.length() == 0) return raw;
    String fqdn = ""; int pos = 0;
    while (true) {
      int idx = baseDN_.indexOf("DC=", pos); if (idx < 0) break;
      int end = baseDN_.indexOf(',', idx); if (end < 0) end = baseDN_.length();
      String dc = baseDN_.substring(idx + 3, end);
      if (fqdn.length()) fqdn += "."; fqdn += dc; pos = end + 1;
    }
    if (fqdn.length() == 0) return raw;
    return raw + "@" + fqdn;
  }

  // V1 detectAndBindToDC() discovery half: input is a full IP (3 dots) or a
  // /24 network base (2 dots, e.g. 10.0.0). Full IP -> set dcIP_ and pre-fetch
  // the base DN anonymously (so the username can be normalized before the bind).
  // /24 -> sweep the subnet (ARP when it is our own subnet, else TCP 389), then
  // anon-bind + RootDSE each live host and keep the first that answers as the DC.
  bool discoverDC(Context& ctx) {
    edit_.trim();
    if (edit_.length() < 3 || edit_.indexOf('.') < 0) { logLine(ctx, "[ERR] Invalid IP/NET"); return false; }
    int dots = 0; for (unsigned i = 0; i < edit_.length(); i++) if (edit_[i] == '.') dots++;
    bool singleIP = (dots == 3);
    if (singleIP) {
      IPAddress ip; if (!ip.fromString(edit_)) { logLine(ctx, "[ERR] Invalid IP format"); return false; }
      dcIP_ = ip;
      logLine(ctx, "[MODE] Direct IP: " + dcIP_.toString());
      logLine(ctx, "[TEST] Checking LDAP port...");
      if (fetchBaseDN(dcIP_, "", "")) {
        logLine(ctx, "[TEST] Simple bind OK");
        logLine(ctx, "[RootDSE] BaseDN = " + baseDN_);
      } else {
        logLine(ctx, "[WARN] RootDSE query failed");
      }
      return true;
    }
    uint8_t o1, o2, o3;
    if (sscanf(edit_.c_str(), "%hhu.%hhu.%hhu", &o1, &o2, &o3) != 3) { logLine(ctx, "[ERR] Invalid NET format"); return false; }
    logLine(ctx, "[SCAN] Network: " + String(o1) + "." + String(o2) + "." + String(o3) + ".0-254");
    IPAddress local = WiFi.localIP(), mask = WiFi.subnetMask();
    bool same = ((local[0] & mask[0]) == (o1 & mask[0])) &&
                ((local[1] & mask[1]) == (o2 & mask[1])) &&
                ((local[2] & mask[2]) == (o3 & mask[2]));
    logLine(ctx, String("[SCAN] Mode: ") + (same ? "ARP" : "TCP"));
    std::vector<IPAddress> hosts;
    if (same) {
      esp_netif_t* sta = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
      struct netif* nif = sta ? (struct netif*)esp_netif_get_netif_impl(sta) : nullptr;
      if (nif) {
        for (int i = 1; i <= 254; ++i) { arpsweep::request(nif, o1, o2, o3, i); vTaskDelay(pdMS_TO_TICKS(8)); }
        for (int i = 1; i <= 254; ++i) if (arpsweep::resolved(nif, o1, o2, o3, i)) hosts.push_back(IPAddress(o1, o2, o3, i));
      }
    } else {
      for (int i = 1; i <= 254; ++i) {   // foreign subnet: TCP:389 sweep, BACK-abortable (was a ~50s hard block)
        board().input->update(); if (board().input->next() == Nav::BACK) break;
        WiFiClient t; if (t.connect(IPAddress(o1, o2, o3, i), 389, 200)) { hosts.push_back(IPAddress(o1, o2, o3, i)); t.stop(); }
        vTaskDelay(1);
      }
    }
    logLine(ctx, "[SCAN] Live hosts: " + String((int)hosts.size()));
    for (auto ip : hosts) {
      if (fetchBaseDN(ip, "", "")) {
        dcIP_ = ip;
        logLine(ctx, "[SCAN] DC: " + ip.toString());
        logLine(ctx, "[RootDSE] BaseDN = " + baseDN_);
        return true;
      }
    }
    logLine(ctx, "[SCAN] No DC found.");
    return false;
  }

  // paged search + write HTML rows
  void extractAndSave(Context& ctx, const char* filter, const char* file, const char* title,
                      const std::vector<String>& attrs) {
    String path = "/evil/LDAP/" + netbios_ + "/" + file;
    fs::File out = storage().open(path.c_str(), "w", true);
    bool haveFile = (bool)out;
    if (haveFile) {
      out.println("<html><head><meta charset='utf-8'>");
      out.print(ldp::kHtmlStyle);
      out.print("<title>"); out.print(title); out.println("</title></head><body>");
      out.print("<h2>"); out.print(title); out.println("</h2><table>"); out.print("<tr>");   // V1 byte-parity: CRLF after <table>
      for (auto& a : attrs) { out.print("<th>"); out.print(a); out.print("</th>"); }
      out.println("</tr>");
    }
    const char* cattrs[16]; int ac = attrs.size() > 16 ? 16 : attrs.size();
    for (int i = 0; i < ac; i++) cattrs[i] = attrs[i].c_str();
    // V1 used a 1024-byte cookie. AD paging cookies routinely exceed 256 bytes; a 256 cap
    // truncated the resume token (extractPagingCookie clamps to the buffer), corrupting it
    // so pagination ended early and large domains dumped incompletely.
    uint8_t cookie[1024]; int cookieLen = 0; int total = 0; int page = 1;
    logLine(ctx, "[LDAP] Paged search started...");
    // V1 is while(true); the page cap is a V2 infinite-loop guard, scaled so 5x1000
    // keeps V1's effective reach now that pageSize is back to 5.
    while (page <= 1000) {
      // V1 search loop: retry the TCP connect up to 3x (300ms cooldown) and the
      // AUTH bind up to 3x (200ms), with INFO / ERROR / FATAL log lines per page.
      WiFiClient c; bool tcpOk = false, bindOk = false;
      for (int a = 1; a <= 3; ++a) {
        c.stop();
        if (c.connect(dcIP_, 389, 4000)) { tcpOk = true; if (a > 1) logLine(ctx, "[INFO] Page " + String(page) + ": TCP connect OK after " + String(a) + " attempts"); break; }
        logLine(ctx, "[ERROR] Page " + String(page) + ": TCP connect failed (attempt " + String(a) + "/3)");
        delay(300);
      }
      if (!tcpOk) { logLine(ctx, "[FATAL] Page " + String(page) + ": TCP connect failed after retries"); c.stop(); break; }
      for (int a = 1; a <= 3; ++a) {
        if (bind(c, user_, pass_)) { bindOk = true; if (a > 1) logLine(ctx, "[INFO] Page " + String(page) + ": AUTH bind OK after " + String(a) + " attempts"); break; }
        logLine(ctx, "[ERROR] Page " + String(page) + ": AUTH bind failed (attempt " + String(a) + "/3)");
        delay(200);
      }
      if (!bindOk) { logLine(ctx, "[FATAL] Page " + String(page) + ": AUTH bind failed after retries"); c.stop(); break; }
      int n = ldp::buildSearchPaged(buf_, kBuf, baseDN_.c_str(), filter, cattrs, ac, 5, cookie, cookieLen);
      c.write(buf_, n);
      int respLen = 0; uint32_t t0 = millis();
      while (millis() - t0 < 3000 && respLen < kBuf) {
        int av = c.available(); if (av <= 0) { delay(20); continue; }
        int r = c.read(buf_ + respLen, kBuf - respLen); if (r > 0) respLen += r; t0 = millis();
      }
      c.stop();
      if (respLen <= 0) break;
      total += parseResp(buf_, respLen, attrs, out, haveFile);
      logLine(ctx, "[PAGE] " + String(page) + ": " + String(total) + " entries");
      int cl = 0; if (!ldp::extractPagingCookie(buf_, respLen, cookie, sizeof(cookie), cl)) break;
      if (cl == 0) break;
      cookieLen = cl;
      if (board().input) { board().input->update(); if (board().input->next() == Nav::BACK) break; }
      page++;
    }
    logLine(ctx, "[LDAP] Paged search finished.");
    if (haveFile) { out.println("</table></body></html>"); out.close(); }
  }

  int parseResp(const uint8_t* b, int len, const std::vector<String>& attrs, fs::File& out, bool haveFile) {
    int pos = 0, entries = 0;
    while (pos < len) {
      uint8_t tag; int vlen; const uint8_t* val;
      if (!ldp::readTLV(b, len, pos, tag, vlen, val)) break;
      if (tag != 0x30) continue;
      int mp = 0; uint8_t t; int l; const uint8_t* v;
      if (!ldp::readTLV(val, vlen, mp, t, l, v)) continue;    // msgId
      if (!ldp::readTLV(val, vlen, mp, t, l, v)) continue;    // protocolOp
      if (t != 0x64) continue;                                // SearchResultEntry
      int ep = 0; uint8_t t3; int l3; const uint8_t* v3;
      if (!ldp::readTLV(v, l, ep, t3, l3, v3)) continue;      // objectName
      if (!ldp::readTLV(v, l, ep, t3, l3, v3)) continue;      // attrs SEQUENCE
      if (t3 != 0x30) continue;
      bool some = false; String vals[16];
      for (int i = 0; i < (int)attrs.size() && i < 16; i++) {
        if (ldp::extractAttrValue(v3, l3, attrs[i].c_str(), vals[i]) && vals[i].length()) some = true;
      }
      if (some) {
        if (haveFile) {
          out.print("<tr>");
          for (int i = 0; i < (int)attrs.size() && i < 16; i++) { out.print("<td>"); out.print(vals[i]); out.print("</td>"); }
          out.println("</tr>");
        }
        entries++;
      }
    }
    return entries;
  }

  void runDump(Context& ctx) {
    logFollow_ = true; logCount_ = 0; logScroll_ = 0; phase_ = "DUMP"; redraw(ctx);
    logLine(ctx, "[SCAN] DC: " + dcIP_.toString());
    if (!queryBaseDN(ctx)) { logLine(ctx, "[ERR] RootDSE/baseDN failed"); return; }
    logLine(ctx, "[LDAP] BaseDN: " + baseDN_);
    logLine(ctx, user_.length() ? "[AUTH] User: " + user_ : "[AUTH] Anonymous bind");
    logLine(ctx, "[LDAP] Starting full domain dump...");
    storage().mkdirs(("/evil/LDAP/" + netbios_).c_str());
    // Per-table log lines and phase names mirror V1 runLDAPDomainDump() exactly
    // (including V1's inconsistent setPhase-vs-"Dumping" ordering).
    logLine(ctx, "[LDAP] Dumping domain users...");
    setPhase(ctx, "DUMP USERS");
    extractAndSave(ctx, "objectCategory=person", "domain_users.html", "Domain Users",
                   {"cn","name","sAMAccountName","memberOf","primaryGroupID","whenCreated","whenChanged","lastLogon","userAccountControl","pwdLastSet","description","servicePrincipalName"});
    logLine(ctx, "[LDAP] Done: Domain Users");
    setPhase(ctx, "DUMP Groups");
    logLine(ctx, "[LDAP] Dumping domain groups...");
    extractAndSave(ctx, "objectCategory=group", "domain_groups.html", "Domain Groups",
                   {"cn","sAMAccountName","memberOf","member","description","whenCreated","whenChanged"});
    logLine(ctx, "[LDAP] Done: Domain Groups");
    logLine(ctx, "[LDAP] Dumping domain computers...");
    setPhase(ctx, "DUMP Computers");
    extractAndSave(ctx, "objectCategory=computer", "domain_computers.html", "Domain Computer Accounts",
                   {"cn","sAMAccountName","dNSHostName","operatingSystem","operatingSystemServicePack","operatingSystemVersion","lastLogon","userAccountControl","whenCreated","description"});
    logLine(ctx, "[LDAP] Done: Domain Computers");
    logLine(ctx, "[LDAP] Dumping domain policy...");
    setPhase(ctx, "DUMP Policy");
    extractAndSave(ctx, "objectClass=domain", "domain_policy.html", "Domain Policy",
                   {"distinguishedName","lockoutObservationWindow","lockoutDuration","lockoutThreshold","maxPwdAge","minPwdAge","minPwdLength","pwdHistoryLength","pwdProperties","ms-DS-MachineAccountQuota"});
    logLine(ctx, "[LDAP] Done: Domain Policy");
    logLine(ctx, "[LDAP] Dumping domain trusts...");
    setPhase(ctx, "DUMP Trusts");
    extractAndSave(ctx, "objectClass=trustedDomain", "domain_trusts.html", "Domain Trusts",
                   {"trustPartner","trustDirection","trustType"});
    logLine(ctx, "[LDAP] Done: Domain Trusts");
    setPhase(ctx, "DUMP GPO");
    logLine(ctx, "[LDAP] Dumping GPOs...");
    extractAndSave(ctx, "objectClass=groupPolicyContainer", "domain_gpo.html", "Group Policy Objects",
                   {"displayName","name","distinguishedName","gPCFileSysPath","gPCMachineExtensionNames","gPCUserExtensionNames","whenCreated","whenChanged","versionNumber"});
    logLine(ctx, "[LDAP] Done: GPOs");
    setPhase(ctx, "DONE");
    logLine(ctx, "[LDAP] Dump completed.");
    logLine(ctx, "[LDAP] Files in /evil/LDAP/" + netbios_ + "/");
    logLine(ctx, " - domain_users.html");
    logLine(ctx, " - domain_groups.html");
    logLine(ctx, " - domain_computers.html");
    logLine(ctx, " - domain_policy.html");
    logLine(ctx, " - domain_trusts.html");
    logLine(ctx, " - domain_gpo.html");
  }

  St st_ = IP_IN;
  uint8_t* buf_ = nullptr;
  bool staOk_ = false, logFollow_ = true;
  IPAddress dcIP_;
  String baseDN_, netbios_, user_, pass_, edit_, phase_, errMsg_;
  String logLines_[LOG_MAX];
  int logCount_ = 0, logScroll_ = 0;
};

}  // namespace evil
