#pragma once
// MIFARE Classic Crypto1 WRITE primitive + multi-format dump loader.
// VENDORED (byte-exact) from the V1 firmwares .ino (EvilCardputer-v-1-5-9.ino):
//   - nfc_mifare_write_block         @ino:50503  (encrypted + plain WRITE 0xA0)
//   - nfc_mifare_auth_crypto1_cmd    @ino:50785  (auth with selectable cmd byte)
//   - nfc_blk0_has_uid / nfc_build_block0 @ino:50967/50974
//   - nfc_load_any_dump              @ino:50996  (.nfc/.txt/.bin/.dump/.mfd/.eml/.mct)
// Low-level driver + Crypto1 state (sel/desel/transceive/c1_*/mf_crypto/
// mf_auth_active/NfcCardInfo) resolve through v1_shim.h / the V2 driver already
// in this namespace. Included INSIDE `namespace evil { namespace nfc_hat {`.
// Named without the V1 `nfc_` prefix (mifare_write_block / auth_crypto1_cmd /
// blk0_has_uid / build_block0 / load_any_dump) to sit beside V2's mifare_auth/
// mifare_read_block; V2's existing magic_* backdoor path is reused as-is.

// ── MIFARE Classic Crypto1 Authentication (selectable auth byte: 0x60/0x61/0x64) ──
inline bool auth_crypto1_cmd(const NfcCardInfo& card, uint8_t block, const uint8_t* key6, uint8_t auth_byte) {
    // Step 1: Send AUTH + block -> get 4-byte Nt
    nfc_cmd(NFC_CMD_STOP_ALL);
    nfc_cmd(NFC_CMD_RESET_GAIN);
    nfc_rr(0x1A); nfc_rr(0x1B); nfc_rr(NFC_IRQ_ERR); nfc_rr(NFC_IRQ_TGT);
    nfc_cmd(NFC_CMD_CLEAR_FIFO);
    nfc_wr(NFC_ISO14443A, 0x00);
    uint8_t aux = nfc_rr(NFC_AUX_DEF);
    nfc_wr(NFC_AUX_DEF, aux | 0x80);
    uint8_t auth_cmd[2] = {auth_byte, block};
    nfc_fifo_w(auth_cmd, 2);
    nfc_set_tx_len(2);
    nfc_cmd(NFC_CMD_TX_CRC);

    unsigned long dl = millis() + 50;
    while (millis() < dl) {
        uint8_t irq = nfc_rr(0x1A);
        if (irq & 0x10) break; // RXE
        if (irq & 0x04) break; // COL
        delayMicroseconds(200);
    }
    int n = nfc_rr(NFC_FIFO_STA1);
    if (n < 4) return false;
    uint8_t nt_bytes[4];
    nfc_fifo_r(nt_bytes, 4);

    uint32_t nt = ((uint32_t)nt_bytes[0] << 24) | ((uint32_t)nt_bytes[1] << 16) |
                  ((uint32_t)nt_bytes[2] << 8) | nt_bytes[3];
    uint32_t cuid = ((uint32_t)card.uid[0] << 24) | ((uint32_t)card.uid[1] << 16) |
                    ((uint32_t)card.uid[2] << 8) | card.uid[3];

    // Step 2: Init Crypto1, encrypt NR+AR
    uint64_t key64 = 0;
    for (int i = 0; i < 6; i++) key64 = (key64 << 8) | key6[i];

    Crypto1State crypto;
    c1_init(crypto, key64);
    c1_word(crypto, nt ^ cuid, false);

    uint8_t nr[4];
    for (int i = 0; i < 4; i++) nr[i] = (uint8_t)(esp_random() >> (i * 8));

    uint8_t enc_nr[4], par_nr[4];
    for (int i = 0; i < 4; i++) {
        enc_nr[i] = c1_byte(crypto, nr[i], false) ^ nr[i];
        par_nr[i] = (c1_filter(crypto.odd) ^ C1_ODD_PARITY[nr[i]]) & 1;
    }

    // AR = suc^2(Nt) byte by byte, each successor advances 8 steps
    uint32_t ar_nt = c1_prng_successor(nt, 32);
    uint8_t enc_ar[4], par_ar[4];
    for (int i = 0; i < 4; i++) {
        ar_nt = c1_prng_successor(ar_nt, 8);
        uint8_t ar_byte = ar_nt & 0xFF;
        enc_ar[i] = c1_byte(crypto, 0, false) ^ ar_byte;
        par_ar[i] = (c1_filter(crypto.odd) ^ C1_ODD_PARITY[ar_byte]) & 1;
    }

    uint8_t data8[8], parity8[8];
    memcpy(data8, enc_nr, 4);
    memcpy(data8 + 4, enc_ar, 4);
    memcpy(parity8, par_nr, 4);
    memcpy(parity8 + 4, par_ar, 4);
    uint8_t packed[12];
    int total_bits = c1_pack_with_parity(data8, parity8, 8, packed);
    int packed_bytes = (total_bits + 7) / 8;

    // Step 3: Send {NR}{AR} with no_tx_par + no_rx_par
    nfc_rr(0x1A); nfc_rr(0x1B); nfc_rr(NFC_IRQ_ERR); nfc_rr(NFC_IRQ_TGT);
    nfc_cmd(NFC_CMD_CLEAR_FIFO);
    uint8_t iso_reg = nfc_rr(NFC_ISO14443A);
    nfc_wr(NFC_ISO14443A, iso_reg | 0xC0);
    nfc_fifo_w(packed, packed_bytes);
    nfc_wr(NFC_TX_BYTES1, (total_bits >> 8) & 0xFF);
    nfc_wr(NFC_TX_BYTES1 + 1, total_bits & 0xFF);
    nfc_cmd(NFC_CMD_TX_NO_CRC);

    dl = millis() + 50;
    bool got_txe = false, got_rxe = false;
    while (millis() < dl) {
        uint8_t irq = nfc_rr(0x1A);
        if (irq & 0x08) got_txe = true;
        if (irq & 0x10) { got_rxe = true; break; }
        if (got_txe && !got_rxe) {
            uint8_t t = nfc_rr(0x1B);
            if (t & 0x40) break; // NRE
        }
        delayMicroseconds(200);
    }
    n = nfc_rr(NFC_FIFO_STA1);
    if (n >= 4) {
        uint8_t at_buf[8];
        int at_read = n < 8 ? n : 8;
        nfc_fifo_r(at_buf, at_read);
        c1_word(crypto, 0, false);
        mf_crypto = crypto;
        mf_auth_active = true;
    } else {
        mf_auth_active = false;
    }
    // Keep ISO14443A with no_tx_par/no_rx_par set — encrypted comms need it.
    return (n >= 4);
}

inline bool auth_crypto1(const NfcCardInfo& card, uint8_t block, const uint8_t* key6) {
    return auth_crypto1_cmd(card, block, key6, 0x60);
}

// ── MIFARE Classic encrypted / plain WRITE one block ──
inline bool mifare_write_block(uint8_t block, const uint8_t* data16) {
    if (!mf_auth_active) {
        // Unencrypted write
        uint8_t cmd[2] = {0xA0, block};
        int rx_len;
        uint8_t* resp = nfc_transceive(cmd, 2, &rx_len, 100);
        if (!resp || rx_len < 1 || (resp[0] & 0x0F) != 0x0A) return false;
        delay(1);
        resp = nfc_transceive(data16, 16, &rx_len, 100);
        return resp && rx_len >= 1 && (resp[0] & 0x0F) == 0x0A;
    }

    // ── Encrypted write (Crypto1 active) — ported from Flipper Zero ST25R3916 HAL ──
    auto encrypt_pack = [&](const uint8_t* plain, int plain_len, uint8_t* packed, int* total_bits_out) {
        uint8_t enc[24], par[24];
        for (int i = 0; i < plain_len; i++) {
            uint8_t ks = c1_byte(mf_crypto, 0, false);
            enc[i] = ks ^ plain[i];
            par[i] = (c1_filter(mf_crypto.odd) ^ C1_ODD_PARITY[plain[i]]) & 1;
        }
        *total_bits_out = c1_pack_with_parity(enc, par, plain_len, packed);
    };

    auto decrypt_ack = [&](uint8_t enc_byte) -> uint8_t {
        uint8_t out = 0;
        for (int i = 0; i < 4; i++)
            out |= ((c1_bit(mf_crypto, 0, false) ^ ((enc_byte >> i) & 1)) & 1) << i;
        return out;
    };

    auto send_and_ack = [&](const uint8_t* packed, int packed_len, int total_bits) -> int {
        nfc_cmd(0xC2); // ST25R3916_CMD_STOP
        nfc_cmd(0xDB); // CMD_CLEAR_FIFO
        nfc_wr(NFC_TIMER_EMV, nfc_rr(NFC_TIMER_EMV) & ~0x02); // clear NRT EMV bit 1
        nfc_wr(NFC_ISO14443A, nfc_rr(NFC_ISO14443A) | 0xC0);  // enforce no_tx_par + no_rx_par
        nfc_select();
        cc_spi->transfer(NFC_OP_READ | 0x1A);
        for (int i = 0; i < 4; i++) cc_spi->transfer(0x00);
        nfc_deselect();
        nfc_wr(NFC_TX_BYTES1 + 1, total_bits & 0xFF);
        nfc_wr(NFC_TX_BYTES1, (total_bits >> 8) & 0xFF);
        nfc_fifo_w(packed, packed_len);
        nfc_cmd(0xC5); // CMD_TRANSMIT_WITHOUT_CRC

        unsigned long dl = millis() + 25;
        bool got_txe = false, got_rxe = false;
        while (millis() < dl) {
            nfc_select();
            cc_spi->transfer(NFC_OP_READ | 0x1A);
            uint8_t r0 = cc_spi->transfer(0x00);
            uint8_t r1 = cc_spi->transfer(0x00);
            uint8_t r2 = cc_spi->transfer(0x00);
            cc_spi->transfer(0x00); // r3 (target IRQs, not needed)
            nfc_deselect();
            if (r0 & 0x08) got_txe = true;        // TXE
            if (r0 & 0x10) { got_rxe = true; break; } // RXE
            if (r1 & 0x40) break;                 // NRE
            if (r2 & 0xF0) break;                 // PAR/CRC/ERR1/ERR2
            delayMicroseconds(50);
        }
        if (!got_rxe) return -1;

        nfc_select();
        cc_spi->transfer(NFC_OP_READ | NFC_FIFO_STA1);
        uint8_t sta0 = cc_spi->transfer(0x00); // FIFO_STATUS1
        uint8_t sta1 = cc_spi->transfer(0x00); // FIFO_STATUS2
        nfc_deselect();
        int bytes = (((sta1 >> 6) & 3) << 8) | sta0;
        int lb = (sta1 >> 1) & 7;
        if (bytes == 0) return -1;
        uint8_t rx_buf[4];
        nfc_select();
        cc_spi->transfer(NFC_OP_FIFO_R);
        for (int i = 0; i < (bytes < 4 ? bytes : 4); i++) rx_buf[i] = cc_spi->transfer(0x00);
        nfc_deselect();
        int rx_bits = lb ? ((bytes - 1) * 8 + lb) : (bytes * 8);
        if (rx_bits < 4) return -1;
        return decrypt_ack(rx_buf[0]);
    };

    uint8_t iso_save = nfc_rr(NFC_ISO14443A);
    nfc_wr(NFC_ISO14443A, iso_save | 0xC0);

    // Phase 1: WRITE command
    uint8_t cmd_plain[4] = {0xA0, block, 0, 0};
    uint16_t crc1 = c1_iso14443a_crc(cmd_plain, 2);
    cmd_plain[2] = crc1 & 0xFF;
    cmd_plain[3] = (crc1 >> 8) & 0xFF;
    uint8_t packed1[8]; int bits1;
    encrypt_pack(cmd_plain, 4, packed1, &bits1);
    int ack1 = send_and_ack(packed1, (bits1 + 7) / 8, bits1);
    if (ack1 != 0x0A) {
        nfc_wr(NFC_ISO14443A, iso_save);
        return false;
    }

    // Phase 2: 16 data + CRC
    uint8_t data_plain[18];
    memcpy(data_plain, data16, 16);
    uint16_t crc2 = c1_iso14443a_crc(data_plain, 16);
    data_plain[16] = crc2 & 0xFF;
    data_plain[17] = (crc2 >> 8) & 0xFF;
    uint8_t packed2[28]; int bits2;
    encrypt_pack(data_plain, 18, packed2, &bits2);
    int ack2 = send_and_ack(packed2, (bits2 + 7) / 8, bits2);
    nfc_wr(NFC_ISO14443A, iso_save);
    if (ack2 != 0x0A) return false;
    return true;
}

// True if a 16-byte block 0 actually carries a UID (first 4 bytes not all-zero).
inline bool blk0_has_uid(const uint8_t* b) {
    return (b[0] | b[1] | b[2] | b[3]) != 0;
}

// Rebuild a plausible MIFARE Classic block 0 from a UID: UID + BCC + SAK + ATQA.
inline void build_block0(const uint8_t* uid, int uid_len, uint8_t* out16) {
    memset(out16, 0, 16);
    if (uid_len == 4) {
        memcpy(out16, uid, 4);
        out16[4] = uid[0] ^ uid[1] ^ uid[2] ^ uid[3];   // BCC
        out16[5] = 0x08;                                // SAK (Classic 1K)
        out16[6] = 0x04; out16[7] = 0x00;               // ATQA
    } else if (uid_len == 7) {
        memcpy(out16, uid, 7);
        out16[7] = 0x08;                                // SAK
        out16[8] = 0x44; out16[9] = 0x00;               // ATQA (double-size UID)
    } else if (uid_len >= 4) {
        memcpy(out16, uid, uid_len > 16 ? 16 : uid_len);
    }
}

// Load a MIFARE Classic dump in ANY common format into blocks[][16].
// Supports: Flipper .nfc / our .txt ("UID:" + "Block N:"), raw binary
// (.bin/.dump/.mfd, 16-byte blocks), Proxmark .eml (one 32-hex block per line),
// MIFARE Classic Tool .mct ("+Sector:" headers + hex/"--" block lines).
inline int load_any_dump(const char* path, uint8_t blocks[][16], int max_blocks, uint8_t* uid_out, int* uid_len_out) {
    if (uid_len_out) *uid_len_out = 0;
    File f = evilFS().open(path, FILE_READ);
    if (!f) return 0;
    long sz = f.size();
    auto ishex = [](char c){ return (c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F'); };
    auto hb = [](const String& s, int p)->uint8_t { return (uint8_t)strtol(s.substring(p, p+2).c_str(), NULL, 16); };

    // binary sniff: non-printable bytes in the first 64 => raw dump
    bool looks_text = true;
    int probe = sz < 64 ? (int)sz : 64;
    for (int i = 0; i < probe; i++) { int c = f.read(); if (c < 0) break;
        if (c!='\r'&&c!='\n'&&c!='\t'&&(c<0x20||c>0x7E)) { looks_text = false; break; } }
    f.seek(0);
    String ext = String(path); ext.toLowerCase();
    bool ext_bin = ext.endsWith(".bin") || ext.endsWith(".dump") || ext.endsWith(".mfd");

    if (!looks_text || (ext_bin && (sz % 16) == 0 && sz >= 64)) {
        memset(blocks, 0, max_blocks * 16);
        int nb = (int)(sz / 16); if (nb > max_blocks) nb = max_blocks;
        for (int b = 0; b < nb; b++) f.read(blocks[b], 16);
        f.close();
        if (uid_out && nb > 0) { memcpy(uid_out, blocks[0], 4); if (uid_len_out) *uid_len_out = 4; }
        return nb;
    }

    memset(blocks, 0, max_blocks * 16);
    int count = 0, eml_idx = 0, mct_blk = -1;
    while (f.available()) {
        String line = f.readStringUntil('\n'); line.trim();
        if (line.length() == 0) continue;
        if (line.startsWith("UID:") && uid_out) {
            String u = line.substring(4); u.trim(); int ul = 0, p = 0;
            while (p + 1 < (int)u.length() && ul < 10) { while (p<(int)u.length()&&u[p]==' ') p++; if (p+1>=(int)u.length()) break; uid_out[ul++]=hb(u,p); p+=2; }
            if (uid_len_out) *uid_len_out = ul;
            continue;
        }
        if (line.startsWith("Block ")) {                 // Flipper .nfc / our .txt
            int colon = line.indexOf(':'); if (colon < 0) continue;
            int bn = line.substring(6, colon).toInt();
            if (bn < 0 || bn >= max_blocks) continue;
            String h = line.substring(colon+1); h.trim(); int bp=0,bi=0;
            while (bp+1 < (int)h.length() && bi < 16) { while(bp<(int)h.length()&&h[bp]==' ')bp++; if(bp+1>=(int)h.length())break; blocks[bn][bi++]=hb(h,bp); bp+=2; }
            if (bn >= count) count = bn + 1;
            continue;
        }
        if (line.startsWith("+Sector")) {                // .mct sector header
            int colon = line.indexOf(':'); int sec = colon>=0 ? line.substring(colon+1).toInt() : 0;
            mct_blk = sec * 4; continue;
        }
        String h = line; h.replace(" ", "");
        if (mct_blk >= 0) {                              // inside a .mct sector: each 32-char line is a block slot
            if (h.length() >= 32) { int bn = mct_blk++;
                bool ah = true; for (int i=0;i<32;i++) if (!ishex(h[i])) { ah=false; break; }
                if (ah && bn>=0 && bn<max_blocks) { for (int i=0;i<16;i++) blocks[bn][i]=hb(h,i*2); if (bn>=count) count=bn+1; } }
        } else if (h.length() >= 32) {                   // .eml: sequential hex blocks
            bool ah = true; for (int i=0;i<32;i++) if (!ishex(h[i])) { ah=false; break; }
            if (ah) { int bn = eml_idx++; if (bn < max_blocks) { for (int i=0;i<16;i++) blocks[bn][i]=hb(h,i*2); if (bn>=count) count=bn+1; } }
        }
    }
    f.close();
    if (uid_out && uid_len_out && *uid_len_out == 0 && count > 0 && blk0_has_uid(blocks[0])) {
        memcpy(uid_out, blocks[0], 4); *uid_len_out = 4;
    }
    return count;
}
