#pragma once
// V1 -> V2 NFC driver shim. INCLUDED INSIDE `namespace evil { namespace nfc_hat {`.
// The vendored V1 card-tech headers (nfc_st25tb.h, nfc_amiibo.h, nfc_desfire.h, ...)
// were written against V1's driver API (nfc_transceive / nfc_rr / nfc_cmd / ...).
// Rather than touch their byte-exact high-level logic, we expose those exact names
// here as thin inline wrappers over V2's ST25R3916 driver (transceive / rr / cmd /
// ...), plus the few type/name aliases they need. Register constants (NFC_OP_CTRL,
// NFC_CMD_* ...) and Crypto1 state (mf_crypto / mf_auth_active / c1_*) already live
// in this namespace, so the vendored code resolves them directly.

typedef CardInfo NfcCardInfo;           // V1 struct name

// --- low-level driver aliases (V1 names -> V2 driver) ---
inline uint8_t* nfc_transceive(const uint8_t* tx, int tx_len, int* rx_len, int timeout_ms) {
  return transceive(tx, tx_len, rx_len, timeout_ms);
}
inline uint8_t  nfc_rr(uint8_t reg)                 { return rr(reg); }
inline void     nfc_wr(uint8_t reg, uint8_t val)    { wr(reg, val); }
inline void     nfc_cmd(uint8_t c)                  { cmd(c); }
inline void     nfc_fifo_w(const uint8_t* d, int n) { fifo_w(d, n); }
inline int      nfc_fifo_r(uint8_t* buf, int maxl)  { return fifo_r(buf, maxl); }
inline void     nfc_set_tx_len(int nbytes)          { set_tx_len(nbytes); }
inline void     nfc_select()                        { sel(); }
inline void     nfc_deselect()                      { desel(); }
inline NfcCardInfo nfc_activate()                   { return activate(); }
inline bool     nfc_open()                          { return open(); }
inline void     nfc_close()                         { close(); }

// V1 used a bool `nfc_opened` and an `SPI*` named `cc_spi`.
#define nfc_opened (::evil::nfc_hat::s_opened)
#define cc_spi     (&SPI)

// --- Ultralight / NTAG write (V1 nfc_ultralight.h ul_write -> V2 ul_write_page) ---
inline bool ul_write(uint8_t page, const uint8_t* data4) { return ul_write_page(page, data4); }

// --- card-emulation primitives (V1 names -> V2 emul_*) ---
inline void nfc_emul_start(const uint8_t* uid, int uid_len, uint16_t atqa, uint8_t sak) {
  emul_start(uid, uid_len, atqa, sak);
}
inline void nfc_emul_stop()                                       { emul_stop(); }
inline int  nfc_emul_poll(uint8_t* buf, int maxl, int to, uint8_t* tgt) { return emul_poll(buf, maxl, to, tgt); }
inline bool nfc_emul_tx(const uint8_t* buf, int len)              { return emul_tx(buf, len); }

// --- ISO-DEP APDU transport (V1 nfc_transceive_apdu -> V2 apdu_xcv) ---
inline uint8_t* nfc_transceive_apdu(const uint8_t* apdu, int apdu_len, int* rx_len, int timeout_ms) {
  return apdu_xcv(apdu, apdu_len, rx_len, timeout_ms);
}

// --- Type-B analog bring-up (V1 calypso::caly_isob_begin/end). ST25TB reuses it.
//     V2 exposes the same via nfcv_set_mode(ISO14443B)/nfcv_restore_isoa(). This
//     shim stands in until the full Calypso header is vendored. ---
namespace calypso {
  inline void caly_isob_begin() { nfcv_set_mode(NFCV_MODE_ISO14443B, NFCV_RATE_106); }
  inline void caly_isob_end()   { nfcv_restore_isoa(); }
}
