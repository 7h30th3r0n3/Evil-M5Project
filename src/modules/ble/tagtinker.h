#pragma once
// TagTinker ESL IR - faithful port of V1 tagTinkerMenu() (EvilCardputer-v-1-5-9
// .ino line 60318) and its IR engine. SCOPE CORRECTION: the previous draft
// mis-mapped this as a BLE-GATT ESL scanner. V1 TagTinker is an INFRARED ESL
// (Electronic Shelf Label) controller for the Pricer/furrtek PrecIR protocol:
// it bit-bangs a ~1.25MHz carrier on the built-in IR LED (GPIO44) to push pages,
// text, images, LED-blink and broadcast commands to shelf tags. So this module
// is CAP_IR, not CAP_BLE.
//
// This port faithfully reproduces: the IR engine (pp4/pp16 symbol timing, carrier
// burst, and the [00 00 00 40] pp16 preamble prepended to every pp16 frame in
// sendSeqFrame), the frame builders (raw/terminate/CRC16, broadcast-page,
// broadcast-debug, the 24-byte ping, addressed, LED, image param/data/refresh),
// the barcode->PLID/type math, the full 46-entry profile table (segment tags
// rejected), the SD targets/presets store, and the pixel-exact menu.
//
// Ported here: Saved Tags per-tag actions, Tag Info field list, Push Text config
// (preset picker + Size/Offset/overflow/Invert/Compress/Preview), Push Text ALL,
// Push Image (BMP decode mono + color-clear), Push Image ALL, Text Presets,
// LED Test / Broadcast LED / Broadcast Page Flip config menus, WiFi Icon ON/OFF,
// Raw Frame byte-editor, Settings, Online Content, LED Explorer, Protocol Lab (10
// tools). Known deviations (see structured report): V1's 8 selectable FreeFonts
// are simplified to base-font size scaling. Push Image dual-plane B/W/R (0xFD) IS
// supported (encodeImagePayload has the 0xFD path + loadBmpColor red extraction).
#include <Arduino.h>
#include <cstring>
#include <vector>
#include <functional>          // Protocol Lab / LED Explorer config menus
#include <soc/gpio_struct.h>
#include <soc/gpio_reg.h>
#include <M5Unified.h>     // M5Canvas off-screen text rasterization only (portable; was M5Cardputer.h which the P4 toolchain lacks)
#include <WiFi.h>              // Online Content: temporary STA for the HTTP fetch
#include <HTTPClient.h>
#include <WiFiClientSecure.h>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/board.h"
#include "../../core/theme.h"
#include "../../core/layout.h"  // responsive lay:: helpers (scale==1.0 on the 135px Cardputer)

namespace evil {

// Defined in cap_nfc.h (registry TU); one-shot NFC read for the NFC Decoder below.
// -1 = no NFC HAT present, 0 = HAT up but no tag, 1 = tag read (out <- NDEF URL/text or UID hex).
int nfcReadTagCode(char* out, int outLen);

namespace tt {

// ---- constants (V1 verbatim) ----
static constexpr uint8_t  PROTO_DM = 0x85;
static constexpr int      BC_LEN = 17;
static constexpr int      MAX_FRAME = 96;
static constexpr int      MAX_TARGETS = 50;
static constexpr uint32_t CPU_MHZ = 240, FLIPPER_MHZ = 64;
static inline uint32_t SCALE(uint32_t x){ return (uint32_t)((uint64_t)x * CPU_MHZ / FLIPPER_MHZ); }
static const uint32_t PP4_BURST  = SCALE(2581);
static const uint32_t PP16_BURST = SCALE(1344);
static const uint32_t PP4_GAPS[4]  = { SCALE(3871), SCALE(15483), SCALE(7741), SCALE(11612) };
static const uint32_t PP16_GAPS[16]= { SCALE(1728),SCALE(3264),SCALE(2240),SCALE(2752),
  SCALE(9408),SCALE(7872),SCALE(8896),SCALE(8384),SCALE(5312),SCALE(3776),SCALE(4800),
  SCALE(4288),SCALE(5824),SCALE(7360),SCALE(6336),SCALE(6848) };
static constexpr uint32_t HALF_CARRIER = 85;

// ---- IR engine (V1 verbatim; GPIO.out1 register path is valid for pins >=32,
// and the Cardputer IR LED is GPIO44) ----
static int      s_irPin = 44;
static uint32_t s_gpioBit = (1u << (44 - 32));
// Carrier keying by REGISTER ADDRESS (arch-portable; see ir_remote.h). Bank + active-low baked in irInit().
static volatile uint32_t* s_regOn  = (volatile uint32_t*)GPIO_OUT1_W1TS_REG;  // carrier ON (LED emitting)
static volatile uint32_t* s_regOff = (volatile uint32_t*)GPIO_OUT1_W1TC_REG;  // OFF
static volatile bool s_stop = false;

#if defined(__XTENSA__)
static inline uint32_t ccount(){ uint32_t c; __asm__ __volatile__("rsr %0, ccount":"=a"(c)); return c; }
#else   // RISC-V (ESP32-C/P): read the cycle CSR instead of the Xtensa CCOUNT special register
static inline uint32_t ccount(){ uint32_t c; __asm__ __volatile__("csrr %0, cycle":"=r"(c)); return c; }
#endif
static inline void dly(uint32_t cyc){ uint32_t s=ccount(); while((ccount()-s)<cyc){} }
static inline void ghigh(){ *s_regOn  = s_gpioBit; }
static inline void glow(){  *s_regOff = s_gpioBit; }
// Carrier burst. The register pointers + bit are hoisted into locals so the hot toggle loop has NO
// per-edge volatile-global reload -> the sub-carrier overhead matches V1's direct register store
// (GPIO.outN_w1ts.val = BIT), which the ESL tags are tuned to. The pointer form keeps P4/C5 portable.
static void burst(uint32_t dur){
  volatile uint32_t* on  = s_regOn;
  volatile uint32_t* off = s_regOff;
  const uint32_t bit = s_gpioBit;
  uint32_t start=ccount();
  while((ccount()-start)<dur){ *on=bit; uint32_t t=ccount(); while((ccount()-t)<HALF_CARRIER){} *off=bit; t=ccount(); while((ccount()-t)<HALF_CARRIER){} }
}
static void irInit(){ s_irPin = board().pins.ir_tx > 0 ? board().pins.ir_tx : 44;
  bool out1 = (s_irPin >= 32);
  s_gpioBit = out1 ? (1u << (s_irPin - 32)) : (1u << s_irPin);
  bool al = board().pins.ir_active_low;
  uint32_t ts = out1 ? GPIO_OUT1_W1TS_REG : GPIO_OUT_W1TS_REG;
  uint32_t tc = out1 ? GPIO_OUT1_W1TC_REG : GPIO_OUT_W1TC_REG;
  s_regOn  = (volatile uint32_t*)(al ? tc : ts);
  s_regOff = (volatile uint32_t*)(al ? ts : tc);
  pinMode(s_irPin, OUTPUT); glow(); s_stop=false; }
static void sendPp4(const uint8_t* d, size_t len){
  for(size_t i=0;i<len;i++){ uint8_t b=d[i]; for(int s=0;s<4;s++){ uint8_t sym=b&0x03; b>>=2; burst(PP4_BURST); dly(PP4_GAPS[sym]); } }
  burst(PP4_BURST); glow();
}
static void sendPp16(const uint8_t* d, size_t len){
  for(size_t i=0;i<len;i++){ uint8_t b=d[i]; for(int s=0;s<2;s++){ uint8_t sym=b&0x0F; b>>=4; burst(PP16_BURST); dly(PP16_GAPS[sym]); } }
  burst(PP16_BURST); glow();
}

// ---- frame builders (V1 verbatim) ----
static uint16_t crc16(const uint8_t* d, size_t len){
  uint16_t crc=0x8408;
  for(size_t i=0;i<len;i++){ crc^=d[i]; for(int b=0;b<8;b++) crc=(crc&1)?(crc>>1)^0x8408:crc>>1; }
  return crc;
}
static size_t rawFrame(uint8_t* buf, uint8_t proto, const uint8_t plid[4], uint8_t cmd){
  buf[0]=proto; memcpy(&buf[1],plid,4); buf[5]=cmd; return 6;
}
static size_t terminate(uint8_t* buf, size_t len){
  uint16_t c=crc16(buf,len); buf[len]=c&0xFF; buf[len+1]=(c>>8)&0xFF; return len+2;
}
static size_t makeBroadcastPage(uint8_t* buf, uint8_t page, bool forever, uint16_t dur){
  const uint8_t plid[4]={0}; size_t p=rawFrame(buf,PROTO_DM,plid,0x06);
  buf[p++]=(((page+1)&7)<<3)|0x01|(forever?0x80:0x00); buf[p++]=0; buf[p++]=0;
  buf[p++]=(dur>>8)&0xFF; buf[p++]=dur&0xFF; return terminate(buf,p);
}
static size_t makeBroadcastDebug(uint8_t* buf){
  const uint8_t plid[4]={0}; size_t p=rawFrame(buf,PROTO_DM,plid,0x06);
  buf[p++]=0xF1; buf[p++]=0; buf[p++]=0; buf[p++]=0; buf[p++]=0x0A; return terminate(buf,p);
}
// V1 tt_make_ping_frame: cmd 0x97 + {01,00,00,00} + 20x0x01 (one ping for both
// LED wake and image wake). V2 previously used a shorter 3-byte ping here.
static size_t makePing(uint8_t* buf, const uint8_t plid[4]){
  size_t p=rawFrame(buf,PROTO_DM,plid,0x97); buf[p++]=0x01; buf[p++]=0; buf[p++]=0; buf[p++]=0;
  for(int i=0;i<20;i++) buf[p++]=0x01; return terminate(buf,p);
}
static size_t makeAddressed(uint8_t* buf, const uint8_t plid[4], const uint8_t* pl, size_t pl_len){
  if(pl_len==0) return terminate(buf,rawFrame(buf,PROTO_DM,plid,0));   // guard: pl_len-1 would wrap to SIZE_MAX and smash the stack (all present callers pass 6)
  size_t p=rawFrame(buf,PROTO_DM,plid,pl[0]); memcpy(&buf[p],pl+1,pl_len-1); p+=pl_len-1; return terminate(buf,p);
}

// ---- barcode (V1 verbatim) ----
static bool bcValid(const char* bc){
  if(!bc||strlen(bc)!=BC_LEN) return false;
  for(int i=2;i<17;i++) if(bc[i]<'0'||bc[i]>'9') return false; return true;
}
static bool bcToPlid(const char* bc, uint8_t plid[4]){
  if(!bc||strlen(bc)!=BC_LEN) return false;
  uint64_t a=0,b=0; for(int i=2;i<7;i++) a=a*10+(bc[i]-'0'); for(int i=7;i<12;i++) b=b*10+(bc[i]-'0');
  uint64_t id=(a<<16)|b; plid[0]=id&0xFF; plid[1]=(id>>8)&0xFF; plid[2]=(id>>16)&0xFF; plid[3]=(id>>24)&0xFF; return true;
}

struct Target { char barcode[18]; char name[32]; };

// ================= Image / text push engine (V1 verbatim) =================
static constexpr int DATA_BYTES_PER_FRAME = 20;
static constexpr int DATA_BITS_PER_FRAME  = DATA_BYTES_PER_FRAME * 8;
enum { COMP_AUTO = 0, COMP_RAW, COMP_RLE };

static void appendWord(uint8_t* buf, size_t* p, uint16_t v){ buf[(*p)++]=(v>>8)&0xFF; buf[(*p)++]=v&0xFF; }
static size_t mcuFrame(uint8_t* buf, const uint8_t plid[4], uint8_t cmd){
  size_t p=rawFrame(buf,PROTO_DM,plid,0x34); buf[p++]=0; buf[p++]=0; buf[p++]=0; buf[p++]=cmd; return p;
}
static size_t makeImagePing(uint8_t* buf, const uint8_t plid[4]){
  size_t p=rawFrame(buf,PROTO_DM,plid,0x97); buf[p++]=0x01; buf[p++]=0; buf[p++]=0; buf[p++]=0;
  for(int i=0;i<20;i++) buf[p++]=0x01; return terminate(buf,p);
}
static size_t makeRefresh(uint8_t* buf, const uint8_t plid[4]){
  size_t p=mcuFrame(buf,plid,0x01); for(int i=0;i<18;i++) buf[p++]=0x00; return terminate(buf,p);
}
static size_t makeImageParam(uint8_t* buf, const uint8_t plid[4], uint16_t byteCount,
    uint8_t compType, uint8_t page, uint16_t w, uint16_t h, uint16_t px, uint16_t py,
    uint8_t myst=0x88){
  size_t p=mcuFrame(buf,plid,0x05);
  appendWord(buf,&p,byteCount); buf[p++]=0x00; buf[p++]=compType; buf[p++]=page;
  appendWord(buf,&p,w); appendWord(buf,&p,h); appendWord(buf,&p,px); appendWord(buf,&p,py);
  appendWord(buf,&p,0x0000); buf[p++]=myst; appendWord(buf,&p,0x0000);
  for(int i=0;i<4;i++) buf[p++]=0x00; return terminate(buf,p);
}
static size_t makeImageData(uint8_t* buf, const uint8_t plid[4], uint16_t idx, const uint8_t data[20]){
  size_t p=mcuFrame(buf,plid,0x20); appendWord(buf,&p,idx);
  memcpy(&buf[p],data,DATA_BYTES_PER_FRAME); p+=DATA_BYTES_PER_FRAME; return terminate(buf,p);
}

struct ImagePayload { uint8_t* data; size_t byteCount; uint8_t compType; };
struct BitWriter { uint8_t* data; size_t bitPos; };
static inline void bwAppend(BitWriter* w, uint8_t bit){
  size_t bi=w->bitPos/8U, bit_i=7U-(w->bitPos%8U); if(bit) w->data[bi]|=(uint8_t)(1U<<bit_i); w->bitPos++;
}
static inline uint8_t planePixel(const uint8_t* pri, const uint8_t* sec, size_t pc, size_t i){
  if(i<pc) return pri[i]; return sec[i-pc];
}
static size_t rlePlanesBitLen(const uint8_t* pri, const uint8_t* sec, size_t pc){
  if(!pri) return 0; size_t total=sec?(pc*2U):pc; if(!total) return 0;
  size_t len=1U; uint8_t run=planePixel(pri,sec,pc,0); uint32_t rc=1;
  for(size_t i=1;i<total;i++){ uint8_t px=planePixel(pri,sec,pc,i);
    if(px==run) rc++; else { uint32_t v=rc; size_t bc=0; do{bc++;v>>=1;}while(v); len+=(bc*2U)-1U; run=px; rc=1; } }
  if(rc>1U){ uint32_t v=rc; size_t bc=0; do{bc++;v>>=1;}while(v); len+=(bc*2U)-1U; } return len;
}
static void bwAppendRun(BitWriter* w, uint32_t rc){
  uint8_t bits[32]; int n=0; uint32_t v=rc; while(v){ bits[n++]=v&1U; v>>=1; }
  for(int i=0;i<n/2;i++){ uint8_t t=bits[i]; bits[i]=bits[n-1-i]; bits[n-1-i]=t; }
  for(int i=1;i<n;i++) bwAppend(w,0U); for(int i=0;i<n;i++) bwAppend(w,bits[i]);
}
static void packPlanesRaw(const uint8_t* pri, const uint8_t* sec, size_t pc, uint8_t* out){
  size_t total=sec?(pc*2U):pc; BitWriter w={out,0};
  for(size_t i=0;i<total;i++) bwAppend(&w,planePixel(pri,sec,pc,i));
}
static void packPlanesRle(const uint8_t* pri, const uint8_t* sec, size_t pc, uint8_t* out){
  size_t total=sec?(pc*2U):pc; if(!total) return; BitWriter w={out,0};
  uint8_t run=planePixel(pri,sec,pc,0); uint32_t rc=1; bwAppend(&w,run);
  for(size_t i=1;i<total;i++){ uint8_t px=planePixel(pri,sec,pc,i);
    if(px==run) rc++; else { bwAppendRun(&w,rc); run=px; rc=1; } }
  if(rc>1U) bwAppendRun(&w,rc);
}
static bool encodePlanesPayload(const uint8_t* pri, const uint8_t* sec, size_t pc,
    uint8_t compMode, ImagePayload* pl){
  if(!pri||!pl) return false; memset(pl,0,sizeof(*pl));
  size_t totalPx=sec?(pc*2U):pc; size_t compLen=rlePlanesBitLen(pri,sec,pc);
  bool comp=false;
  if(compMode==COMP_RLE) comp=true; else if(compMode==COMP_AUTO) comp=(compLen>0U)&&(compLen<totalPx);
  size_t srcLen=comp?compLen:totalPx;
  size_t pad=(DATA_BITS_PER_FRAME-(srcLen%DATA_BITS_PER_FRAME))%DATA_BITS_PER_FRAME;
  size_t paddedBytes=(srcLen+pad)/8U;
  uint8_t* d=(uint8_t*)calloc(paddedBytes,1); if(!d) return false;
  if(comp) packPlanesRle(pri,sec,pc,d); else packPlanesRaw(pri,sec,pc,d);
  pl->data=d; pl->byteCount=paddedBytes; pl->compType=comp?2U:0U; return true;
}
// === Packed-plane variants (read bits directly, no pc-sized unpack) — V1 rawFallback ===
static inline uint8_t packedPlanePixel(const uint8_t* packed, size_t pc, bool colorClear, size_t i){
  if(i<pc) return (packed[i/8]>>(7-(i%8)))&1; (void)colorClear; return 1;   // secondary = all 1s
}
static size_t rlePackedBitLen(const uint8_t* packed, size_t pc, bool colorClear){
  size_t total=colorClear?(pc*2U):pc; if(!total) return 0;
  size_t len=1U; uint8_t run=packedPlanePixel(packed,pc,colorClear,0); uint32_t rc=1;
  for(size_t i=1;i<total;i++){ uint8_t px=packedPlanePixel(packed,pc,colorClear,i);
    if(px==run) rc++; else { uint32_t v=rc; size_t bc=0; do{bc++;v>>=1;}while(v); len+=(bc*2U)-1U; run=px; rc=1; } }
  if(rc>1U){ uint32_t v=rc; size_t bc=0; do{bc++;v>>=1;}while(v); len+=(bc*2U)-1U; } return len;
}
static void packPackedRle(const uint8_t* packed, size_t pc, bool colorClear, uint8_t* out){
  size_t total=colorClear?(pc*2U):pc; if(!total) return; BitWriter w={out,0};
  uint8_t run=packedPlanePixel(packed,pc,colorClear,0); uint32_t rc=1; bwAppend(&w,run);
  for(size_t i=1;i<total;i++){ uint8_t px=packedPlanePixel(packed,pc,colorClear,i);
    if(px==run) rc++; else { bwAppendRun(&w,rc); run=px; rc=1; } }
  if(rc>1U) bwAppendRun(&w,rc);
}
static void packPackedRaw(const uint8_t* packed, size_t pc, bool colorClear, uint8_t* out){
  size_t total=colorClear?(pc*2U):pc; BitWriter w={out,0};
  for(size_t i=0;i<total;i++) bwAppend(&w,packedPlanePixel(packed,pc,colorClear,i));
}
// === Dual-plane packed variants (0xFD: [primary_packed][secondary_packed]) — V1 ===
static inline uint8_t packedDualPixel(const uint8_t* p1, const uint8_t* p2, size_t pc, size_t i){
  if(i<pc) return (p1[i/8]>>(7-(i%8)))&1; size_t j=i-pc; return (p2[j/8]>>(7-(j%8)))&1;
}
static size_t rleDualPackedBitLen(const uint8_t* p1, const uint8_t* p2, size_t pc){
  size_t total=pc*2U; if(!total) return 0;
  size_t len=1U; uint8_t run=packedDualPixel(p1,p2,pc,0); uint32_t rc=1;
  for(size_t i=1;i<total;i++){ uint8_t px=packedDualPixel(p1,p2,pc,i);
    if(px==run) rc++; else { uint32_t v=rc; size_t bc=0; do{bc++;v>>=1;}while(v); len+=(bc*2U)-1U; run=px; rc=1; } }
  if(rc>1U){ uint32_t v=rc; size_t bc=0; do{bc++;v>>=1;}while(v); len+=(bc*2U)-1U; } return len;
}
static void packDualPackedRle(const uint8_t* p1, const uint8_t* p2, size_t pc, uint8_t* out){
  size_t total=pc*2U; if(!total) return; BitWriter w={out,0};
  uint8_t run=packedDualPixel(p1,p2,pc,0); uint32_t rc=1; bwAppend(&w,run);
  for(size_t i=1;i<total;i++){ uint8_t px=packedDualPixel(p1,p2,pc,i);
    if(px==run) rc++; else { bwAppendRun(&w,rc); run=px; rc=1; } }
  if(rc>1U) bwAppendRun(&w,rc);
}

// Mono/packed(0xFE) path only (color/0xFD handled by caller expanding planes).
static bool encodeImagePayload(const uint8_t* pixels, uint16_t w, uint16_t h,
    bool colorClear, uint8_t compMode, ImagePayload* pl){
  size_t pc=(size_t)w*h;
  if(pixels[0]==0xFE){
    const uint8_t* packed=pixels+1;
    uint8_t* unp=(uint8_t*)calloc(pc,1);
    if(unp){
      for(size_t i=0;i<pc;i++) unp[i]=(packed[i/8]>>(7-(i%8)))&1;
      uint8_t* sec=NULL; bool secFail=false;
      if(colorClear){ sec=(uint8_t*)malloc(pc); if(!sec) secFail=true; else memset(sec,1,pc); }
      if(!secFail){ bool ok=encodePlanesPayload(unp,sec,pc,compMode,pl); free(sec); free(unp); return ok; }
      free(unp);   // color-clear 2nd plane OOM -> fall through to rawFallback
    }
    // Large tag / OOM: encode straight from the packed bits (V1 rawFallback), allocating
    // only the padded output (~pc/8), never a pc-sized unpack buffer.
    size_t totalBits=colorClear?(pc*2U):pc;
    size_t rleBits=0; bool useRle=false;
    if(compMode==COMP_RLE){ rleBits=rlePackedBitLen(packed,pc,colorClear); useRle=true; }
    else if(compMode==COMP_AUTO){ rleBits=rlePackedBitLen(packed,pc,colorClear); useRle=(rleBits>0U)&&(rleBits<totalBits); }
    size_t srcBits=useRle?rleBits:totalBits;
    size_t pad=(DATA_BITS_PER_FRAME-(srcBits%DATA_BITS_PER_FRAME))%DATA_BITS_PER_FRAME;
    size_t paddedBytes=(srcBits+pad)/8U;
    uint8_t* d=(uint8_t*)calloc(paddedBytes,1); if(!d){ memset(pl,0,sizeof(*pl)); return false; }
    if(useRle) packPackedRle(packed,pc,colorClear,d); else packPackedRaw(packed,pc,colorClear,d);
    memset(pl,0,sizeof(*pl)); pl->data=d; pl->byteCount=paddedBytes; pl->compType=useRle?2U:0U; return true;
  }
  // Dual-plane B/W/R packed (flag 0xFD: [primary_packed][secondary_packed]) - V1 colour path.
  if(pixels[0]==0xFD){
    size_t packedBytes=(pc+7)/8;
    const uint8_t* p1=pixels+1; const uint8_t* p2=pixels+1+packedBytes;
    uint8_t* pri=(uint8_t*)calloc(pc,1); uint8_t* sec2=(uint8_t*)calloc(pc,1);
    if(pri&&sec2){
      for(size_t i=0;i<pc;i++){ pri[i]=(p1[i/8]>>(7-(i%8)))&1; sec2[i]=(p2[i/8]>>(7-(i%8)))&1; }
      bool ok=encodePlanesPayload(pri,sec2,pc,compMode,pl); free(sec2); free(pri); return ok;
    }
    free(sec2); free(pri);
    // OOM: encode direct from dual packed (RLE bit-continuous, or RAW = byte-aligned concat per V1).
    size_t totalBits=pc*2U; size_t rleBits=0; bool useRle=false;
    if(compMode==COMP_RLE){ rleBits=rleDualPackedBitLen(p1,p2,pc); useRle=true; }
    else if(compMode==COMP_AUTO){ rleBits=rleDualPackedBitLen(p1,p2,pc); useRle=(rleBits>0U)&&(rleBits<totalBits); }
    size_t srcBits=useRle?rleBits:(packedBytes*2U*8U);   // RAW dual = byte-aligned concat (safe vs V1 overflow)
    size_t pad=(DATA_BITS_PER_FRAME-(srcBits%DATA_BITS_PER_FRAME))%DATA_BITS_PER_FRAME;
    size_t paddedBytes=(srcBits+pad)/8U;
    uint8_t* d=(uint8_t*)calloc(paddedBytes,1); if(!d){ memset(pl,0,sizeof(*pl)); return false; }
    if(useRle) packDualPackedRle(p1,p2,pc,d);
    else { memcpy(d,p1,packedBytes); memcpy(d+packedBytes,p2,packedBytes); }   // V1 RAW dual concat
    memset(pl,0,sizeof(*pl)); pl->data=d; pl->byteCount=paddedBytes; pl->compType=useRle?2U:0U; return true;
  }
  uint8_t* sec=NULL;
  if(colorClear){ sec=(uint8_t*)malloc(pc); if(!sec) return false; memset(sec,1,pc); }
  bool ok=encodePlanesPayload(pixels,sec,pc,compMode,pl); free(sec); return ok;
}
static void freeImagePayload(ImagePayload* pl){ if(!pl) return; free(pl->data); pl->data=NULL; pl->byteCount=0; pl->compType=0; }

// V1 tt_stream_image zero-alloc fallback (couche A): when even the packed-direct encode
// (rawFallback) can't allocate, stream RAW straight from the 0xFE packed buffer with NO
// output buffer at all. byteCount = byte-aligned packed primary (+ 0xFF secondary if
// colorClear), padded to a frame boundary — matches V1's byte-aligned layout exactly.
static size_t zeroAllocByteCount(uint16_t w, uint16_t h, bool colorClear){
  size_t pc=(size_t)w*h; size_t packedBytes=(pc+7)/8;
  size_t totalBytes=colorClear?(packedBytes*2):packedBytes;
  size_t padBits=(DATA_BITS_PER_FRAME-((totalBytes*8U)%DATA_BITS_PER_FRAME))%DATA_BITS_PER_FRAME;
  return (totalBytes*8U+padBits)/8U;
}
static void zeroAllocChunk(const uint8_t* pixels, uint16_t w, uint16_t h, bool colorClear, size_t fi, uint8_t* chunk){
  size_t pc=(size_t)w*h; size_t packedBytes=(pc+7)/8; size_t byteOff=fi*(size_t)DATA_BYTES_PER_FRAME;
  for(int b=0;b<DATA_BYTES_PER_FRAME;b++){ size_t pos=byteOff+b;
    if(pos<packedBytes) chunk[b]=pixels[1+pos];                 // primary from packed buffer
    else if(colorClear && pos<packedBytes*2) chunk[b]=0xFF;     // secondary = all white (color clear)
    else chunk[b]=0x00; }                                       // padding
}

// Render text to a pixel buffer (1 byte/pixel; 0xFE-packed low-mem strip fallback).
// Uses an off-screen M5Canvas for glyph rasterization (base font, scaled by size).
// V1's 8 FreeFonts are simplified to size scaling here (documented deviation);
// the packing and the returned format are byte-identical to V1.
static uint8_t* renderText(const char* text, uint16_t w, uint16_t h, uint8_t sz,
    bool invert, uint16_t offX, uint16_t offY){
  // ALWAYS return a 0xFE-packed 1-bit buffer (w*h/8), rendered 16 rows at a time through a small
  // 8-bit strip canvas (w*16). The old full 1-byte/pixel path (w*h bytes) + full-size canvas OOM'd
  // on real ESL sizes (2.9"=296x128=37K, 4.2"=400x300=120K, with the encode's colour plane on top),
  // AND it returned an UNPACKED buffer that makeRedPlane (which expects 0xFE) reinterpreted as packed
  // bits -> saturated red plane = full-red screen on B/W/R tags. One packed format everywhere =
  // memory-safe at any size + consistent for every consumer (encodeImagePayload / streamImage /
  // previewScaled / makeRedPlane all already handle 0xFE).
  size_t pc=(size_t)w*h, packedSize=(pc+7)/8;
  uint8_t* pixels=(uint8_t*)calloc(packedSize+1,1); if(!pixels) return NULL; pixels[0]=0xFE;
  const uint16_t STRIP_H=16; M5Canvas strip;
  strip.setColorDepth(8);   // MUST precede createSprite: creating first leaves the strip at the
  if(!strip.createSprite(w,STRIP_H)){ free(pixels); return NULL; }   // wrong depth -> readPixel()==0
  strip.setTextColor(1,0); strip.setTextFont(1); strip.setTextSize(sz);   // -> blank (white) text
  strip.setTextWrap(true,false); int yOff=offY+2;
  for(uint16_t sy=0;sy<h;sy+=STRIP_H){
    uint16_t sh=(sy+STRIP_H<=h)?STRIP_H:(uint16_t)(h-sy);
    strip.fillSprite(0); strip.setCursor(offX+2,yOff-(int)sy); strip.print(text);
    for(uint16_t y=0;y<sh;y++) for(uint16_t x=0;x<w;x++){
      bool lit=(strip.readPixel(x,y)!=0); if(invert) lit=!lit;
      if(lit){ size_t idx=(size_t)(sy+y)*w+x; pixels[1+idx/8]|=(1<<(7-(idx%8))); }
    }
  }
  strip.deleteSprite(); return pixels;
}

// Online-content scale: tag height relative to the 128px reference (V1 ts()).
static int ts(uint16_t h, int base){ int s = base * (int)h / 128; return s < 1 ? 1 : s; }

// Rasterize a drawer lambda into a 1-byte-per-pixel buffer via an off-screen
// M5Canvas (1-bit, 8-bit fallback) - the V1 tt_render_canvas, output format
// matched to what encodeImagePayload/streamImage expect (1 byte/pixel, like
// renderText). Returns a calloc'd buffer the caller frees, or nullptr on OOM.
template <typename F>
static uint8_t* renderCanvas(uint16_t w, uint16_t h, F drawer){
  // Output a 0xFE-packed 1-bit buffer (w*h/8) via a 1-bit canvas (also w*h/8). The old path
  // allocated a 1-byte/pixel output (w*h) AND fell back to an 8-bit canvas (w*h) -> ~2*w*h, which
  // OOM'd on real ESL sizes for the Online plugins. Online drawers are mono (white text/shapes on
  // black), so 1-bit is sufficient; peak is now ~w*h/4. Consumers (previewAndSend/streamImage) are
  // 0xFE-aware. (The "Push Image" BMP path is separate and unaffected.)
  size_t pc = (size_t)w * h, packedSize = (pc + 7) / 8;
  uint8_t* pixels = (uint8_t*)calloc(packedSize + 1, 1);
  if(!pixels) return nullptr; pixels[0] = 0xFE;
  M5Canvas canvas;
  canvas.setColorDepth(1);
  if(!canvas.createSprite(w, h)){ free(pixels); return nullptr; }
  canvas.fillSprite(TFT_BLACK);
  canvas.setTextColor(TFT_WHITE, TFT_BLACK);
  drawer(canvas);
  for(uint16_t y = 0; y < h; y++)
    for(uint16_t x = 0; x < w; x++)
      if(canvas.readPixel(x, y) != 0){ size_t idx = (size_t)y * w + x; pixels[1 + idx / 8] |= (uint8_t)(1 << (7 - (idx % 8))); }
  canvas.deleteSprite();
  return pixels;
}

// Minimal JSON field scanners (ArduinoJson is not in the V2 build, same choice
// as the other V2 modules). Flat "key":num / "key":"str" and nested lookups.
static float jNum(const String& j, const char* key){
  String k = String("\"") + key + "\":";
  int i = j.indexOf(k); if(i < 0) return 0; i += k.length();
  while(i < (int)j.length() && (j[i] == ' ' || j[i] == '"')) i++;
  return j.substring(i, i + 24).toFloat();
}
static String jStr(const String& j, const char* key){
  String k = String("\"") + key + "\"";
  int i = j.indexOf(k); if(i < 0) return String(""); i += k.length();
  int c = j.indexOf(':', i); if(c < 0) return String(""); i = c + 1;
  while(i < (int)j.length() && j[i] == ' ') i++;
  if(i >= (int)j.length() || j[i] != '"') return String(""); i++;
  String out; while(i < (int)j.length() && j[i] != '"'){ if(j[i] == '\\' && i + 1 < (int)j.length()) i++; out += j[i++]; }
  return out;
}
static int jAfter(const String& j, const char* parent){
  String k = String("\"") + parent + "\""; int i = j.indexOf(k); return i < 0 ? -1 : i + (int)k.length();
}
static float jNumIn(const String& j, const char* parent, const char* key){
  int p = jAfter(j, parent); if(p < 0) return 0; return jNum(j.substring(p), key);
}
// Parse a CoinGecko market_chart "prices":[[ts,price],...] array, subsampled to n.
static int jPriceSeries(const String& j, float* out, int n){
  int i = j.indexOf("\"prices\""); if(i < 0) return 0;
  i = j.indexOf('[', i); if(i < 0) return 0; i++;
  // Heap only for this call (was a 1.2K static array held for the whole session).
  float* tmp = (float*)malloc(300 * sizeof(float)); if(!tmp) return 0; int cnt = 0;
  while(cnt < 300){
    int lb = j.indexOf('[', i); if(lb < 0) break;
    int rb = j.indexOf(']', lb); if(rb < 0) break;
    int comma = j.indexOf(',', lb);
    if(comma > lb && comma < rb) tmp[cnt++] = j.substring(comma + 1, rb).toFloat();
    i = rb + 1;
    int k = i; while(k < (int)j.length() && (j[k] == ' ' || j[k] == ',' || j[k] == '\n')) k++;
    if(k >= (int)j.length() || j[k] == ']') break;
  }
  if(cnt == 0){ free(tmp); return 0; }
  int step = cnt / n; if(step < 1) step = 1;
  int m = 0; for(int s = 0; s < cnt && m < n; s += step) out[m++] = tmp[s];
  free(tmp);
  return m;
}

// Tag profile lookup from barcode (type code at chars 12..15, 4 digits -> w/h/color).
struct Profile { uint16_t w, h; uint8_t color; const char* name; bool known; };
static void barcodeProfile(const char* bc, Profile* pr){
  memset(pr,0,sizeof(*pr)); pr->name="?";
  if(!bc||strlen(bc)<16){ pr->w=296; pr->h=128; return; }
  // V1 reads 4 digits (chars 12..15); the table codes are 4-digit (1275, 6275...).
  // Reading 5 chars built a 5-digit code that never matched -> every tag mis-ID'd.
  uint16_t code=0; for(int i=12;i<16;i++){ if(bc[i]<'0'||bc[i]>'9'){ pr->w=296; pr->h=128; return; } code=code*10+(bc[i]-'0'); }
  // Full V1 profile table (col: 0=MONO,1=RED,2=YELLOW). Segment tags have w=h=0
  // and KNOWN=true so Push Text/Image reject them as "Segment tag: no gfx"
  // instead of mis-sizing them to the 296x128 default.
  struct E{ uint16_t c,w,h; uint8_t col; const char* n; };
  static const E T[]={
    {1206,0,0,0,"Continuum E2 HCS"},{1207,0,0,0,"Continuum E2 HCN"},
    {1217,0,0,0,"Continuum E5 HCS"},{1219,0,0,0,"Continuum E5 HCN"},
    {1240,0,0,0,"Continuum E4 HCS"},{1241,0,0,0,"Continuum E4 HCN"},
    {1242,0,0,0,"Continuum E4 HCN FZ"},{1243,0,0,0,"Continuum E4 HCW"},
    {1265,0,0,0,"Continuum E5 HCS"},{1275,320,192,0,"DM110"},{1276,320,140,0,"DM90"},
    {1291,0,0,0,"FVL Promoline 3-16"},{1300,172,72,0,"DM3370"},
    {1314,400,300,0,"SmartTag HD110"},{1315,296,128,0,"SmartTag HD L"},
    {1317,152,152,0,"SmartTag HD S"},{1318,208,112,0,"SmartTag HD M"},
    {1319,800,480,0,"SmartTag HD200"},{1322,152,152,0,"SmartTag HD S"},
    {1324,208,112,0,"SmartTag HD M FZ"},{1327,208,112,1,"SmartTag HD M Red"},
    {1328,296,128,1,"SmartTag HD L Red"},{1336,400,300,1,"SmartTag HD110 Red"},
    {1339,152,152,1,"SmartTag HD S Red"},{1340,800,480,1,"SmartTag HD200 Red"},
    {1344,296,128,2,"SmartTag HD L Yellow"},{1346,800,480,2,"SmartTag HD200 Yellow"},
    {1348,264,176,1,"SmartTag HD T Red"},{1349,264,176,2,"SmartTag HD T Yellow"},
    {1351,648,480,0,"SmartTag HD150"},{1353,648,480,1,"SmartTag HD150 Red"},
    {1354,648,480,1,"SmartTag HD150 Red"},{1370,296,128,1,"SmartTag HD L Red"},
    {1371,648,480,1,"SmartTag HD150 Red"},{1510,0,0,0,"SmartTag E5 M"},
    {1627,296,128,1,"SmartTag HD L Red"},{1628,296,128,1,"SmartTag HD L Red"},
    {1639,152,152,1,"SmartTag HD S Red"},{3145,400,300,0,"SmartTag HD110"},
    {3547,648,480,1,"SmartTag HD150 Red"},{6275,296,128,0,"SmartTag HD L"},
    {3220,152,152,0,"SmartTag HD S"},{3227,152,152,0,"SmartTag HD S"},
    {3229,152,152,0,"SmartTag HD S"}};
  for(auto&e:T) if(e.c==code){ pr->w=e.w; pr->h=e.h; pr->color=e.col; pr->name=e.n; pr->known=true; return; }
  pr->w=296; pr->h=128; // unknown code -> default size (V1: known=false, 296x128)
}

}  // namespace tt

class TagTinkerModule : public Module {
 public:
  const char* name() const override { return "TagTinker ESL"; }
  bool        needsNetHeap() const override { return true; }   // blocking HTTPS: free heap for the TLS handshake
  uint32_t    caps() const override { return CAP_IR | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 12; }

  bool enter(Context& ctx) override {
    (void)ctx;
    tt::irInit();
    loadTargets();
    sel_ = 0; scroll_ = 0; dirty_ = true;
    return true;
  }

  Tick loop(Context& ctx) override {
    if (busy_) return Tick::CONTINUE;   // an action owns the screen; handled inline
    switch (ctx.nav) {
      case Nav::BACK:   return Tick::DONE;
      case Nav::UP:     sel_ = (sel_ > 0) ? sel_ - 1 : kCount - 1; fixScroll(); dirty_ = true; break;
      case Nav::DOWN:   sel_ = (sel_ < kCount - 1) ? sel_ + 1 : 0; fixScroll(); dirty_ = true; break;
      case Nav::SELECT: runItem(ctx, sel_); dirty_ = true; break;
      default: break;
    }
    if (dirty_) { drawMenu(ctx); dirty_ = false; }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; if (board().input) board().input->setTextMode(false); tt::glow(); }

 private:
  static constexpr int kCount = 19;
  static constexpr int ROW_H = 14, TOP_Y = 20, VISIBLE = 8;

  const char* label(int i) {
    static const char* L[kCount] = {
      "Saved Tags","Tag Info","NFC Decoder","Push Text","Push Text ALL",
      "Push Image","Push Image ALL","Online Content","Text Presets","LED Test",
      "Broadcast Page Flip","Broadcast Debug","Broadcast LED","WiFi Icon ON (Broadcast)",
      "WiFi Icon OFF (All)","Raw Frame","LED Explorer","Protocol Lab","Settings" };
    return L[i];
  }
  void fixScroll(){ if(sel_<scroll_) scroll_=sel_; if(sel_>=scroll_+VISIBLE) scroll_=sel_-VISIBLE+1; }

  // --- menu render: pixel-exact V1 tt_menu_draw ---
  void drawMenu(Context& ctx) {
    Display& d = ctx.display;
    const int rowH = lay::px(d, ROW_H), topY = lay::px(d, TOP_Y);   // responsive row pitch / list top
    d.clear(theme().menuBg);
    d.fillRect(0, 0, d.width(), lay::px(d, 18), theme().taskbarBg);
    d.setText(theme().taskbarText, theme().taskbarBg, lay::title(d));
    d.text(lay::px(d, 5), lay::px(d, 3), "TagTinker ESL IR");
    int y = topY;
    for (int i = scroll_; i < kCount && i < scroll_ + VISIBLE; i++) {
      bool isSel = (i == sel_);
      if (isSel) { d.fillRect(0, y, d.width() - lay::px(d, 4), rowH, theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, lay::title(d)); }
      else d.setText(theme().menuTextUnfoc, theme().menuBg, lay::title(d));
      d.text(isSel ? lay::px(d, 8) : lay::px(d, 5), y + lay::px(d, 2), label(i));
      y += rowH;
    }
    if (kCount > VISIBLE) {
      int total = kCount - VISIBLE, barArea = VISIBLE * rowH;
      int barH = barArea * VISIBLE / kCount; if (barH < lay::px(d, 8)) barH = lay::px(d, 8);
      int barY = topY + (total > 0 ? (barArea - barH) * scroll_ / total : 0);
      d.fillRect(d.width() - lay::px(d, 3), barY, lay::px(d, 3), barH, color::DarkGray);
    }
    d.flush();
  }

  // --- input polling for inline sub-screens (brief, BACK-abortable) ---
  Nav waitNav() {
    Input* in = board().input;
    for (;;) {
      in->update();
      Nav n = in->next();
      if (n != Nav::NONE) return n;
      char c = in->nextChar();
      if (c) { lastChar_ = c; return Nav::NONE; }   // typed char: caller checks lastChar_
      delay(8);
    }
  }

  void infoScreen(Context& ctx, const char* title, const char* l1, const char* l2) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.fillRect(0, 0, d.width(), lay::px(d, 18), theme().taskbarBg);
    d.setText(theme().taskbarText, theme().taskbarBg, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 3), title);
    d.setText(color::Cyan, color::Black, lay::title(d)); d.text(lay::px(d, 8), lay::px(d, 40), l1);
    if (l2) { d.setText(color::Gray, color::Black, lay::title(d)); d.text(lay::px(d, 8), lay::px(d, 70), l2); }
    d.setText(color::DarkGray, color::Black, lay::body(d)); d.text(lay::px(d, 8), d.height() - lay::px(d, 15), "` back");
    d.flush();
    Input* in = board().input;
    for (;;) { in->update(); if (in->next() == Nav::BACK) break; delay(10); }
  }

  // --- IR transmit of one job (V1 tt_transmit_single_inline, faithful) ---
  void txFrame(Context& ctx, const char* title, const uint8_t* frame, size_t len,
               uint16_t repeats, uint8_t gap_delay) {
    Display& d = ctx.display;
    tt::s_stop = false;
    Input* in = board().input;
    uint32_t t0 = millis(); int spin = 0;
    for (uint32_t rep = 0; rep <= repeats && !tt::s_stop; rep++) {
      portDISABLE_INTERRUPTS();
      tt::sendPp4(frame, len);
      portENABLE_INTERRUPTS();
      if (rep % 5 == 0) {
        spin++;
        d.clear(color::Black);
        d.fillRect(0, 0, d.width(), lay::px(d, 18), theme().taskbarBg);
        d.setText(theme().taskbarText, theme().taskbarBg, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 3), title);
        char ln[40]; const char* sp = "|/-\\";
        snprintf(ln, sizeof(ln), "TX %c  %lus  rep %lu", sp[spin & 3], (unsigned long)((millis()-t0)/1000), (unsigned long)rep);
        d.setText(color::Cyan, color::Black, lay::title(d)); d.text(lay::px(d, 10), lay::px(d, 50), ln);
        d.setText(color::DarkGray, color::Black, lay::body(d)); d.text(lay::px(d, 10), lay::px(d, 90), "` stop");
        d.flush();
        in->update(); if (in->next() == Nav::BACK) { tt::s_stop = true; break; }
      }
      uint32_t us = (uint32_t)gap_delay * 500;
      if (us >= 1000) delay(us / 1000); else delayMicroseconds(us);
    }
    tt::glow();
    resultScreen(ctx, title);
  }

  void resultScreen(Context& ctx, const char* title) {
    Display& d = ctx.display;
    d.clear(color::Black);
    d.fillRect(0, 0, d.width(), lay::px(d, 18), theme().taskbarBg);
    d.setText(theme().taskbarText, theme().taskbarBg, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 3), title);
    d.setText(tt::s_stop ? color::Orange : color::Green, color::Black, lay::big(d));
    d.text(lay::px(d, 30), lay::px(d, 45), tt::s_stop ? "Stopped" : "Complete!");
    d.setText(color::Cyan, color::Black, lay::title(d)); d.text(lay::px(d, 10), lay::px(d, 90), "` back");
    d.flush();
    Input* in = board().input;
    for (;;) { in->update(); if (in->next() == Nav::BACK) break; delay(10); }
  }

  // --- actions ---
  void runItem(Context& ctx, int i) {
    busy_ = true;
    switch (i) {
      case 0:  savedTags(ctx); break;
      case 1:  tagInfo(ctx); break;
      case 9:  ledTestBarcode(ctx); break;            // LED Test (prompt barcode)
      case 10: broadcastPageFlip(ctx); break;
      case 11: broadcastDebug(ctx); break;
      case 12: ledTest(ctx, nullptr); break;          // Broadcast LED = LED on plid 0
      case 13: wifiIconOn(ctx); break;
      case 14: wifiIconOffAll(ctx); break;
      case 15: rawFrame(ctx); break;
      case 18: settings(ctx); break;
      // text-render + image-compression engine (now ported):
      case 3: pushText(ctx); break;              // Push Text
      case 4: pushTextAll(ctx); break;           // Push Text ALL (broadcast)
      case 5: pushImage(ctx); break;             // Push Image (BMP)
      case 6: pushImageAll(ctx); break;          // Push Image ALL (broadcast)
      case 8:  textPresets(ctx); break;          // Text Presets
      case 2:  nfcDecoder(ctx); break;           // pure barcode/EPC decode (no NFC chip)
      case 7:  onlineContent(ctx); dirty_ = true; break;
      case 16: ledExplorer(ctx); break;          // ESL LED test frames over IR
      case 17: protocolLab(ctx); break;          // RE experimentation suite over IR
    }
    busy_ = false;
  }

  // Broadcast Page Flip (V1 tt_broadcast_page_flip): config menu Page/Duration/
  // Forever/Repeats/Spam + TRANSMIT.
  void broadcastPageFlip(Context& ctx) {
    uint8_t page = 0; int duration = 10; bool forever = false; int repeats = 100; bool spam = false;
    std::vector<LabItem> it;
    it.push_back({[&]{ return String("Page: ") + page; }, [&](int d){ page = (uint8_t)((page + d + 8) % 8); }, false, nullptr});
    it.push_back({[&]{ return String("Duration: ") + duration + "s"; }, [&](int d){ duration = (d > 0) ? ((duration >= 60) ? 5 : duration + 5) : ((duration <= 5) ? 60 : duration - 5); }, false, nullptr});
    it.push_back({[&]{ return String("Forever: ") + (forever ? "ON" : "OFF"); }, [&](int){ forever = !forever; }, false, nullptr});
    it.push_back({[&]{ return String("Repeats: ") + repeats; }, [&](int d){ if (d > 0) { if (repeats >= 500) repeats = 50; else repeats += 50; } else { if (repeats <= 50) repeats = 500; else repeats -= 50; } }, false, nullptr});
    it.push_back({[&]{ return String("Spam: ") + (spam ? "ON" : "OFF"); }, [&](int){ spam = !spam; }, false, nullptr});
    it.push_back({[]{ return String(">> TRANSMIT <<"); }, nullptr, true, [&]{
      uint8_t buf[tt::MAX_FRAME]; size_t len = tt::makeBroadcastPage(buf, page, forever, (uint16_t)duration);
      txFrame(ctx, spam ? "BC Page (Spam)" : "BC Page Flip", buf, len, spam ? 0xFFFF : (uint16_t)repeats, 2); }});
    labMenu(ctx, it, "Broadcast Page Flip");
  }
  void broadcastDebug(Context& ctx) {
    uint8_t buf[tt::MAX_FRAME];
    size_t len = tt::makeBroadcastDebug(buf);
    txFrame(ctx, "BC Debug Screen", buf, len, 200, 2);
  }
  // V1 tt_led_send: ping wake (160) then the LED cmd (80), then result screen.
  void ledSend(Context& ctx, const uint8_t plid[4], uint8_t mode, uint16_t dur, const char* title) {
    uint8_t ping[tt::MAX_FRAME]; size_t pl = tt::makePing(ping, plid);
    uint8_t payload[6] = {0x06, mode, 0x00, 0x00, (uint8_t)((dur >> 8) & 0xFF), (uint8_t)(dur & 0xFF)};
    uint8_t led[tt::MAX_FRAME]; size_t ll = tt::makeAddressed(led, plid, payload, 6);
    // #87: the LED command burst used to run with a frozen screen (no "sending"
    // feedback). Route it through txFrame, which transmits identically (sendPp4, 1ms
    // gap) but shows the animated TX spinner + result. The ping wake stays silent (fast).
    irBurst(ping, pl, 160); txFrame(ctx, title, led, ll, 80, 2);
  }
  // LED Test (V1 tt_led_test_with_plid): config submenu Duration/Power/Blink with
  // three actions LED ON / LED FOREVER / LED OFF. plid null = broadcast 0.
  void ledTest(Context& ctx, const uint8_t* plidIn) {
    uint8_t plid[4] = {0,0,0,0};
    if (plidIn) memcpy(plid, plidIn, 4);
    int dur = 5; bool highPower = true, fastBlink = true;
    std::vector<LabItem> it;
    it.push_back({[&]{ return String("Duration: ") + dur + "s"; }, [&](int d){
      if (d > 0) { if (dur >= 300) dur = 5; else if (dur >= 60) dur += 60; else dur += 5; }
      else { if (dur <= 5) dur = 300; else if (dur > 60) dur -= 60; else dur -= 5; } }, false, nullptr});
    it.push_back({[&]{ return String("Power: ") + (highPower ? "HIGH" : "LOW"); }, [&](int){ highPower = !highPower; }, false, nullptr});
    it.push_back({[&]{ return String("Blink: ") + (fastBlink ? "Fast" : "Slow"); }, [&](int){ fastBlink = !fastBlink; }, false, nullptr});
    it.push_back({[]{ return String(">> LED ON <<"); }, nullptr, true, [&]{
      uint8_t mode = (fastBlink ? 0x49 : 0x41) | (highPower ? 0x80 : 0x00); ledSend(ctx, plid, mode, (uint16_t)dur, "LED ON"); }});
    it.push_back({[]{ return String(">> LED FOREVER <<"); }, nullptr, true, [&]{
      uint8_t mode = (fastBlink ? 0xC9 : 0xC1); ledSend(ctx, plid, mode, 0, "LED FOREVER"); }});
    it.push_back({[]{ return String(">> LED OFF <<"); }, nullptr, true, [&]{
      ledSend(ctx, plid, 0x49, 1, "LED OFF (1s)"); }});
    labMenu(ctx, it, "LED Test");
  }
  // LED Test menu item (idx 9): V1 tt_led_test prompts a barcode first.
  void ledTestBarcode(Context& ctx) {
    char bc[18]; if (!enterBarcode(ctx, bc)) return;
    uint8_t plid[4]; if (!tt::bcToPlid(bc, plid)) { infoScreen(ctx, "LED Test", "Invalid barcode", 0); return; }
    ledTest(ctx, plid);
  }
  // WiFi Icon ON (V1 tt_wifi_icon_on): broadcast cmd 0x06 {0x59,0,0,0,0x05} x100.
  void wifiIconOn(Context& ctx) {
    const uint8_t plid[4] = {0,0,0,0};
    uint8_t pay[6] = {0x06, 0x59, 0x00, 0x00, 0x00, 0x05};
    uint8_t buf[tt::MAX_FRAME]; size_t len = tt::makeAddressed(buf, plid, pay, 6);
    txFrame(ctx, "WiFi Icon ON", buf, len, 100, 2);
  }
  // WiFi Icon OFF (All) (V1 tt_wifi_icon_off_all): iterate every saved tag, per-tag
  // targeted ping + 3 waves of clear cmd 0x06 {0x58,0,0,0,0x05}.
  void wifiIconOffAll(Context& ctx) {
    if (targets_.empty()) { infoScreen(ctx, "WiFi Icon OFF", "No saved tags", 0); return; }
    Display& d = ctx.display; Input* in = board().input; tt::s_stop = false; int ok = 0;
    for (int i = 0; i < (int)targets_.size() && !tt::s_stop; i++) {
      uint8_t plid[4]; if (!tt::bcToPlid(targets_[i].barcode, plid)) continue;
      d.clear(color::Black);
      d.fillRect(0, 0, d.width(), 18, theme().taskbarBg);
      d.setText(theme().taskbarText, theme().taskbarBg, 1.5f);
      char l[32]; snprintf(l, sizeof(l), "Clear %d/%d", i + 1, (int)targets_.size()); d.text(5, 3, l);
      d.setText(color::White, color::Black, 1.5f);
      d.text(5, 25, targets_[i].name[0] ? targets_[i].name : targets_[i].barcode);
      d.flush();
      uint8_t pb[tt::MAX_FRAME]; size_t pl = tt::makePing(pb, plid);
      uint8_t pay[6] = {0x06, 0x58, 0x00, 0x00, 0x00, 0x05};
      uint8_t clr[tt::MAX_FRAME]; size_t cl = tt::makeAddressed(clr, plid, pay, 6);
      for (int wave = 0; wave < 3 && !tt::s_stop; wave++) {
        irBurst(pb, pl, 200);
        for (int r = 0; r < 10 && !tt::s_stop; r++) irBurst(clr, cl, 50);
      }
      in->update(); if (in->next() == Nav::BACK) tt::s_stop = true;
      ok++;
    }
    char msg[32]; snprintf(msg, sizeof(msg), "Cleared %d tags", ok);
    infoScreen(ctx, "WiFi Icon OFF", msg, 0);
  }

  // Raw Frame (V1 tt_raw_frame_sender): byte-editor - Length field + 12 adjustable
  // hex bytes, CRC16 appended, 50 reps.
  void rawFrame(Context& ctx) {
    uint8_t raw[tt::MAX_FRAME]; memset(raw, 0, sizeof(raw));
    int rawLen = 0;
    std::vector<LabItem> it;
    it.push_back({[&]{ return String("Length: ") + rawLen + " bytes"; }, [&](int d){ rawLen = (d > 0) ? ((rawLen >= 48) ? 1 : rawLen + 1) : ((rawLen <= 1) ? 48 : rawLen - 1); }, false, nullptr});
    for (int b = 0; b < 12; b++) {
      it.push_back({[&, b]{ if (b >= rawLen) { char t[16]; snprintf(t, sizeof(t), "byte %d: --", b); return String(t); } char hx[16]; snprintf(hx, sizeof(hx), "byte %d: 0x%02X", b, raw[b]); return String(hx); },
        [&, b](int d){ if (b < rawLen) raw[b] = (uint8_t)((raw[b] + d + 256) % 256); }, false, nullptr});
    }
    it.push_back({[]{ return String(">> SEND RAW <<"); }, nullptr, true, [&]{
      if (rawLen < 1) { infoScreen(ctx, "Raw Frame", "Empty frame", 0); return; }
      uint8_t frame[tt::MAX_FRAME]; memcpy(frame, raw, rawLen);
      size_t len = tt::terminate(frame, rawLen);
      txFrame(ctx, "Raw Frame TX", frame, len, 50, 2); }});
    labMenu(ctx, it, "Raw Frame Sender");
  }

  // ---- shared helpers for LED Explorer + Protocol Lab (V1 lab tooling) ----
  // Raw IR burst with no result screen (V1 tt_lab_send_raw), BACK-abortable.
  void irBurst(const uint8_t* f, size_t len, uint16_t reps) {
    tt::s_stop = false; Input* in = board().input;
    for (uint32_t r = 0; r <= reps && !tt::s_stop; r++) {
      portDISABLE_INTERRUPTS(); tt::sendPp4(f, len); portENABLE_INTERRUPTS();
      if ((r & 15) == 0) { in->update(); if (in->next() == Nav::BACK) { tt::s_stop = true; break; } }
      delayMicroseconds(1000);
    }
    tt::glow();
  }
  // V1 tt_lab_ping_then_send: wake ping, then the frame, then the result screen.
  void labSend(Context& ctx, const uint8_t plid[4], const uint8_t* f, size_t len, uint16_t reps, const char* title) {
    uint8_t pb[tt::MAX_FRAME]; size_t pl = tt::makePing(pb, plid);
    irBurst(pb, pl, 80); txFrame(ctx, title, f, len, reps, 2);   // #87: animated TX feedback (was frozen screen)
  }

  // Generic config menu (V1 tt_menu + ttItem): value rows adjust on LEFT/RIGHT,
  // action rows run on SELECT. BACK exits.
  struct LabItem { std::function<String()> label; std::function<void(int)> adjust; bool action; std::function<void()> run; };
  void labMenu(Context& ctx, std::vector<LabItem>& it, const char* title) {
    Display& d = ctx.display; int sel = 0, scr = 0; Input* in = board().input;
    bool dirty = true;   // redraw only on input: the full clear+redraw every 12ms flickered
    for (;;) {
      if (dirty) { dirty = false;
      d.clear(theme().menuBg); d.fillRect(0, 0, d.width(), 18, theme().taskbarBg);
      d.setText(theme().taskbarText, theme().taskbarBg, 1.5f); d.text(5, 3, title);
      int y = TOP_Y;
      for (int i = scr; i < (int)it.size() && i < scr + VISIBLE; i++) {
        bool is = (i == sel);
        Color fg = it[i].action ? color::Orange : (is ? theme().menuTextFocus : theme().menuTextUnfoc);
        if (is) { d.fillRect(0, y, 236, ROW_H, theme().menuSelBg); d.setText(fg, theme().menuSelBg, 1.5f); }
        else d.setText(fg, theme().menuBg, 1.5f);
        String s = it[i].label(); d.text(is ? 8 : 5, y + 2, s.c_str()); y += ROW_H;
      }
      d.flush(); }
      in->update(); Nav n = in->next();
      if (n != Nav::NONE) dirty = true;
      if (n == Nav::BACK) return;
      if (n == Nav::UP && sel > 0) sel--;
      if (n == Nav::DOWN && sel < (int)it.size() - 1) sel++;
      if (sel < scr) scr = sel; if (sel >= scr + VISIBLE) scr = sel - VISIBLE + 1;
      if ((n == Nav::LEFT || n == Nav::RIGHT) && !it[sel].action && it[sel].adjust) it[sel].adjust(n == Nav::RIGHT ? 1 : -1);
      if (n == Nav::SELECT && it[sel].action && it[sel].run) it[sel].run();
      delay(12);
    }
  }
  // Inline tag picker (returns index into targets_, or -1 on BACK).
  int selectTag(Context& ctx) {
    if (targets_.empty()) { infoScreen(ctx, "Select Tag", "No saved tags", nullptr); return -1; }
    Display& d = ctx.display; int sel = 0; Input* in = board().input;
    bool dirty = true;
    for (;;) {
      if (dirty) { dirty = false;
      d.clear(theme().menuBg); d.fillRect(0, 0, d.width(), 18, theme().taskbarBg);
      d.setText(theme().taskbarText, theme().taskbarBg, 1.5f); d.text(5, 3, "Select Tag");
      int y = TOP_Y;
      for (int i = 0; i < (int)targets_.size() && i < VISIBLE; i++) {
        bool is = (i == sel);
        if (is) { d.fillRect(0, y, 236, ROW_H, theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, 1.5f); }
        else d.setText(theme().menuTextUnfoc, theme().menuBg, 1.5f);
        d.text(is ? 8 : 5, y + 2, targets_[i].name[0] ? targets_[i].name : targets_[i].barcode); y += ROW_H;
      }
      d.flush(); }
      in->update(); Nav n = in->next();
      if (n != Nav::NONE) dirty = true;
      if (n == Nav::BACK) return -1;
      if (n == Nav::UP && sel > 0) sel--;
      if (n == Nav::DOWN && sel < (int)targets_.size() - 1) sel++;
      if (n == Nav::SELECT) return sel;
      delay(12);
    }
  }

  // ---- NFC Decoder (V1 tt_nfc_decoder_menu): pure data decode, no NFC chip. ----
  void nfcDecoder(Context& ctx) {
    static const int8_t LUT[128] = {
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,35,-1,-1,
      28,24,30,38,58, 5,23, 6, 3,40,-1,-1,-1,-1,-1,-1,
      -1,20,15,54,16,44,46,63, 4,48,34,19,37, 0,26, 1,
       8,41,31, 2,45,55,60,12,11,57,33,-1,-1,-1,-1,50,
      -1,13,39, 9,43,18,29,52,59, 7,61,62,14,25,32,56,
      42,47,53,22,36,49,10,21,17,27,51,-1,-1,-1,-1,-1 };
    Display& d = ctx.display; Input* in = board().input; String s = "";
    // NFC-read path (user goal: register a label number by NFC read). If the Cap NFC HAT is
    // present, scan an ESL/NDEF tag and use its code; the decode + save-to-Saved-Tags below is
    // unchanged. No HAT (nfcReadTagCode()==-1) -> manual 10-char entry, exactly as before.
    { char nb[160];
      if (nfcReadTagCode(nb, sizeof nb) >= 0) {       // HAT present -> live scan loop
        bool dd = true;
        for (;;) {
          if (dd) { dd = false;
            d.clear(theme().menuBg); d.fillRect(0, 0, d.width(), 18, theme().taskbarBg);
            d.setText(theme().taskbarText, theme().taskbarBg, 1.5f); d.text(5, 3, "NFC Decoder");
            d.setText(color::Yellow, color::Black, d.width() < 240 ? lay::body(d) : 1.5f); d.text(8, 40, "Place tag on reader...");
            d.setText(color::Gray, color::Black, 1.0f);  d.text(8, 72, "Reads the label code by NFC");
            d.setText(color::DarkGray, color::Black, 1.0f); d.text(8, 118, "` = back"); d.flush(); }
          in->update(); if (in->next() == Nav::BACK) return;
          int st = nfcReadTagCode(nb, sizeof nb);
          if (st == 1) { s = nb; break; }              // tag read -> decode it
          if (st == -1) break;                         // HAT vanished mid-loop -> manual
          delay(120);
        }
      }
    }
    if (s.length() == 0) {   // no HAT, or scan yielded nothing -> manual entry (V1 behaviour)
    if (in) in->setTextMode(true);   // del erases the typed code ('\b'); suppress del=back-to-menu
    bool dirty = true;
    for (;;) {
      if (dirty) { dirty = false;
      d.clear(theme().menuBg); d.fillRect(0, 0, d.width(), 18, theme().taskbarBg);
      d.setText(theme().taskbarText, theme().taskbarBg, 1.5f); d.text(5, 3, "NFC Decoder");
      d.setText(color::Gray, color::Black, d.width() < 240 ? lay::body(d) : 1.5f); d.text(8, 26, "Enter 10-char NFC code:");
      d.setText(color::White, color::Black, 1.5f); d.text(8, 50, s.length() ? s.c_str() : "_");
      d.setText(color::DarkGray, color::Black, 1.0f); d.text(8, 118, "enter=decode  `=back");
      d.flush(); }
      in->update(); Nav n = in->next();
      if (n == Nav::BACK) { if (in) in->setTextMode(false); return; }
      if (n == Nav::SELECT) break;
      char c = in->nextChar();
      if (c) dirty = true;
      if (c == '\b') { if (s.length()) s.remove(s.length() - 1); }
      else if (c > ' ' && c < 127 && s.length() < 40) s += c;
      delay(10);
    }
    if (in) in->setTextMode(false);
    }   // end manual-entry path (s.length()==0)
    if (s.startsWith("http")) { int l = s.lastIndexOf('/'); if (l >= 0) s = s.substring(l + 1); }
    auto aidx = [&](char c) -> int { uint8_t u = (uint8_t)c; return u < 128 ? LUT[u] : -1; };
    auto deco = [&](const char* ss, int len) -> uint32_t {
      uint32_t r = 0; for (int i = 0; i < len; i++) { int x = aidx(ss[len - 1 - i]); if (x < 0) return 0; r = r * 64 + (uint32_t)x; } return r; };
    char bc[18] = {0}; bool ok = false;
    if (s.length() == 10) {
      bool good = true; for (int i = 0; i < 10; i++) if (aidx(s[i]) < 0) good = false;
      if (good) {
        uint32_t v1 = deco(s.c_str() + 5, 5), v2 = deco(s.c_str(), 5);
        char raw[20]; snprintf(raw, sizeof(raw), "%09lu%09lu", (unsigned long)v1, (unsigned long)v2);
        int lc = (raw[0] - '0') * 10 + (raw[1] - '0');
        if (lc <= 25) { bc[0] = (char)(lc + 65); memcpy(bc + 1, raw + 2, 16); bc[17] = 0;
          if (bc[1] == '4') { int cs = 0; for (int i = 0; i < 16; i++) { char ch = bc[i]; cs += (ch >= 'a' && ch <= 'z') ? (ch - 32) : ch; }
            if ((cs % 10) == (bc[16] - '0')) ok = true; } }
      }
    }
    if (!ok) { infoScreen(ctx, "NFC Decoder", "Invalid NFC code", nullptr); return; }
    uint8_t plid[4]; bool okp = tt::bcToPlid(bc, plid);
    bool dirty2 = true;
    for (;;) {
      if (dirty2) { dirty2 = false;
      d.clear(theme().menuBg); d.fillRect(0, 0, d.width(), 18, theme().taskbarBg);
      d.setText(theme().taskbarText, theme().taskbarBg, 1.5f); d.text(5, 3, "NFC Decoded");
      char l[48]; int y = 24, lh = 15;
      d.setText(color::White, color::Black, 1.5f);
      snprintf(l, sizeof(l), "NFC %s", s.c_str()); d.text(6, y, l); y += lh;
      snprintf(l, sizeof(l), "Barcode %s", bc); d.text(6, y, l); y += lh;
      if (okp) { snprintf(l, sizeof(l), "PLID %02X %02X %02X %02X", plid[0], plid[1], plid[2], plid[3]); d.text(6, y, l); y += lh; }
      d.setText(color::DarkGray, color::Black, 1.0f); d.text(6, 120, "s=save  ` back");
      d.flush(); }
      in->update(); Nav nn = in->next(); char c = in->nextChar();
      if (nn != Nav::NONE || c) dirty2 = true;
      if (nn == Nav::BACK) return;
      if (c == 's') {
        // V1 tt_target_add: dedup by barcode (update the name instead of appending a duplicate).
        bool dup = false;
        for (auto& e : targets_) if (strncmp(e.barcode, bc, 17) == 0) { strncpy(e.name, "NFC scan", 31); e.name[31] = 0; dup = true; break; }
        if (!dup) { tt::Target t{}; strncpy(t.barcode, bc, 17); strncpy(t.name, "NFC scan", 31); targets_.push_back(t); }
        saveTargets(); infoScreen(ctx, "NFC Decoder", dup ? "Updated (dup)" : "Saved!", nullptr); return;
      }
      delay(12);
    }
  }

  // ---- LED Explorer (V1 tt_led_explorer): send ESL LED test frames. ----
  void ledExplorer(Context& ctx) {
    struct LedT { uint8_t mode, b2, b3, durH, durL; const char* desc; };
    static const LedT T[] = {
      {0x49,0,0,0,0x05,"Fast blink 5s"},{0x41,0,0,0,0x05,"Slow blink 5s"},{0xC9,0,0,0,0x05,"Fast HIGH 5s"},
      {0xC1,0,0,0,0x05,"Slow HIGH 5s"},{0xC9,0,0,0,0,"Fast FOREVER"},{0xC1,0,0,0,0,"Slow FOREVER"},
      {0x49,0,0,0,0x01,"LED OFF (1s)"},{0x4B,0,0,0,0x05,"Bit1 set"},{0x4D,0,0,0,0x05,"Bit2 set"},
      {0x4F,0,0,0,0x05,"Bit1+2 set"},{0x51,0,0,0,0x05,"Bit3 (pg2?)"},{0x59,0,0,0,0x05,"Bit3+4 (pg3?)"},
      {0x09,0,0,0,0x05,"No bit6 pg1"},{0x01,0,0,0,0x05,"No bit6 pg0"},{0xCB,0,0,0,0x05,"HIGH+Bit1"},
      {0xCD,0,0,0,0x05,"HIGH+Bit2"},{0x42,0,0,0,0x05,"No enable bit"},{0x40,0,0,0,0x05,"Only bit6"},
      {0x10,0,0,0,0x05,"Only bit4"},{0x20,0,0,0,0x05,"Only bit5"},{0xFF,0,0,0,0x05,"All bits"},
      {0x49,0x01,0,0,0x05,"B2=0x01"},{0x49,0x02,0,0,0x05,"B2=0x02"},{0x49,0x0A,0,0,0x05,"B2=0x0A"},
      {0x49,0xFF,0,0,0x05,"B2=0xFF"},{0x49,0,0x01,0,0x05,"B3=0x01"},{0x49,0,0x02,0,0x05,"B3=0x02"},
      {0x49,0,0xFF,0,0x05,"B3=0xFF"},{0x49,0,0,0x01,0,"Dur=256s"},{0x49,0,0,0xFF,0xFF,"Dur=MAX"},
      {0xF1,0,0,0,0x0A,"Debug 0xF1"} };
    const int N = (int)(sizeof(T) / sizeof(T[0]));
    int ti = selectTag(ctx); if (ti < 0) return;
    uint8_t plid[4]; if (!tt::bcToPlid(targets_[ti].barcode, plid)) { infoScreen(ctx, "LED Explorer", "Bad barcode", nullptr); return; }
    int idx = 0; bool bc = false;
    std::vector<LabItem> it;
    it.push_back({[&]{ char b[24]; snprintf(b, sizeof(b), "Test %d/%d", idx + 1, N); return String(b); }, [&](int dr){ idx = (idx + dr + N) % N; }, false, nullptr});
    it.push_back({[&]{ return String(T[idx].desc); }, nullptr, false, nullptr});
    it.push_back({[&]{ char b[40]; snprintf(b, sizeof(b), "M:%02X B2:%02X B3:%02X D:%02X%02X", T[idx].mode, T[idx].b2, T[idx].b3, T[idx].durH, T[idx].durL); return String(b); }, nullptr, false, nullptr});
    it.push_back({[&]{ return String("Target: ") + (bc ? "BROADCAST" : "Tag"); }, [&](int){ bc = !bc; }, false, nullptr});
    it.push_back({[]{ return String(">> SEND THIS <<"); }, nullptr, true, [&]{
      const uint8_t zero[4] = {0}; const uint8_t* pid = bc ? zero : plid;
      uint8_t pay[6] = {0x06, T[idx].mode, T[idx].b2, T[idx].b3, T[idx].durH, T[idx].durL};
      uint8_t buf[tt::MAX_FRAME]; size_t len = tt::makeAddressed(buf, pid, pay, 6);
      labSend(ctx, pid, buf, len, 50, T[idx].desc); }});
    it.push_back({[]{ return String(">> AUTO ALL <<"); }, nullptr, true, [&]{
      const uint8_t zero[4] = {0}; const uint8_t* pid = bc ? zero : plid; tt::s_stop = false;
      for (int i = 0; i < N && !tt::s_stop; i++) {
        uint8_t pay[6] = {0x06, T[i].mode, T[i].b2, T[i].b3, T[i].durH, T[i].durL};
        uint8_t buf[tt::MAX_FRAME]; size_t len = tt::makeAddressed(buf, pid, pay, 6);
        uint8_t pb[tt::MAX_FRAME]; size_t pl = tt::makePing(pb, pid);
        irBurst(pb, pl, 40); irBurst(buf, len, 30);
        Input* in = board().input; uint32_t w = millis();
        while (millis() - w < 2000) { in->update(); if (in->next() == Nav::BACK) { tt::s_stop = true; break; } delay(20); }
      }
      resultScreen(ctx, "AUTO ALL"); }});
    labMenu(ctx, it, "LED Explorer");
  }

  // ---- Protocol Lab (V1 tt_protocol_lab): RE experimentation suite. ----
  void protocolLab(Context& ctx) {
    int ti = selectTag(ctx); if (ti < 0) return;
    uint8_t plid[4]; if (!tt::bcToPlid(targets_[ti].barcode, plid)) { infoScreen(ctx, "Protocol Lab", "Bad barcode", nullptr); return; }
    const char* bc = targets_[ti].barcode;
    std::vector<LabItem> menu;
    menu.push_back({[]{ return String("CMD06 Byte Scan"); }, nullptr, true, [&]{ labCmd06(ctx, plid); }});
    menu.push_back({[]{ return String("MCU Sub-Cmd Scan"); }, nullptr, true, [&]{ labMcu(ctx, plid); }});
    menu.push_back({[]{ return String("CMD Byte Scan"); }, nullptr, true, [&]{ labCmd(ctx, plid); }});
    menu.push_back({[]{ return String("Proto Byte Scan"); }, nullptr, true, [&]{ labProto(ctx, plid); }});
    menu.push_back({[]{ return String("Param 0x88 Test"); }, nullptr, true, [&]{ labParam88(ctx, plid, bc); }});
    menu.push_back({[]{ return String("Partial Update"); }, nullptr, true, [&]{ labPartial(ctx, plid); }});
    menu.push_back({[]{ return String("Compression Type"); }, nullptr, true, [&]{ labComp(ctx, plid, bc); }});
    menu.push_back({[]{ return String("Ping Variations"); }, nullptr, true, [&]{ labPingVar(ctx, plid); }});
    menu.push_back({[]{ return String("Broadcast vs Target"); }, nullptr, true, [&]{ labBcTgt(ctx, plid); }});
    menu.push_back({[]{ return String("Raw Frame Builder"); }, nullptr, true, [&]{ labRawBuilder(ctx, plid); }});
    labMenu(ctx, menu, "Protocol Lab");
  }
  // Ping/Debug Variations (V1 tt_lab_ping_var).
  void labPingVar(Context& ctx, const uint8_t plid[4]) {
    uint8_t first = 0x01, fill = 0x01, cmd = 0x97;
    std::vector<LabItem> it;
    it.push_back({[&]{ char b[24]; snprintf(b, sizeof(b), "CMD: 0x%02X (%s)", cmd, cmd == 0x97 ? "PING" : "other"); return String(b); }, [&](int d){ cmd = (uint8_t)(cmd + d); }, false, nullptr});
    it.push_back({[&]{ char b[16]; snprintf(b, sizeof(b), "Byte1: 0x%02X", first); return String(b); }, [&](int d){ first = (uint8_t)(first + d); }, false, nullptr});
    it.push_back({[&]{ char b[16]; snprintf(b, sizeof(b), "Fill: 0x%02X", fill); return String(b); }, [&](int d){ fill = (uint8_t)(fill + d); }, false, nullptr});
    it.push_back({[]{ return String(">> SEND <<"); }, nullptr, true, [&]{
      uint8_t buf[tt::MAX_FRAME]; size_t p = tt::rawFrame(buf, tt::PROTO_DM, plid, cmd);
      buf[p++] = first; buf[p++] = 0; buf[p++] = 0; buf[p++] = 0; for (int i = 0; i < 20; i++) buf[p++] = fill;
      size_t len = tt::terminate(buf, p);
      char t[24]; snprintf(t, sizeof(t), "Ping 0x%02X/0x%02X", first, fill);
      txFrame(ctx, t, buf, len, 100, 2); }});   // #87: animated TX feedback
    labMenu(ctx, it, "Ping/Debug Variations");
  }
  // Param 0x88 Test (V1 tt_lab_param88): checkerboard with the mystery byte.
  void labParam88(Context& ctx, const uint8_t plid[4], const char* barcode) {
    tt::Profile pr; tt::barcodeProfile(barcode, &pr);
    uint16_t w = pr.known && pr.w ? pr.w : 208, h = pr.known && pr.h ? pr.h : 112;
    int myst = 0x88, page = 1;
    std::vector<LabItem> it;
    it.push_back({[&]{ char b[24]; snprintf(b, sizeof(b), "Byte: 0x%02X (%d)", myst, myst); return String(b); }, [&](int d){ myst = (myst + d) & 0xFF; }, false, nullptr});
    it.push_back({[&]{ return String("Page: ") + page; }, [&](int d){ page = (page + d + 8) % 8; }, false, nullptr});
    it.push_back({[]{ return String(">> SEND (checkerboard) <<"); }, nullptr, true, [&]{
      size_t pc = (size_t)w * h; uint8_t* px = (uint8_t*)calloc(pc, 1); if (!px) { infoScreen(ctx, "Param88", "OOM", 0); return; }
      for (size_t i = 0; i < pc; i++) px[i] = ((i/8 + i/((size_t)w*8)) & 1) ? 1 : 0;
      tt::s_stop = false;
      bool ok = streamImageQuiet(plid, px, w, h, (uint8_t)page, 80, false, tt::COMP_RAW, 0, 0, (uint8_t)myst);
      free(px);
      char t[24]; snprintf(t, sizeof(t), "0x88=0x%02X", myst);
      resultScreen(ctx, ok ? t : "Encode err"); }});
    labMenu(ctx, it, "Param 0x88 Test");
  }
  // Partial Update Test (V1 tt_lab_partial): pattern at pos_x/pos_y.
  void labPartial(Context& ctx, const uint8_t plid[4]) {
    int px = 0, py = 0, pw = 50, ph = 50, page = 1, pattern = 0;
    const char* patterns[] = {"Black", "White", "Checker", "Stripes-H", "Stripes-V"};
    std::vector<LabItem> it;
    it.push_back({[&]{ return String("X: ") + px; }, [&](int d){ px = (px + d*10 + 300) % 300; }, false, nullptr});
    it.push_back({[&]{ return String("Y: ") + py; }, [&](int d){ py = (py + d*10 + 200) % 200; }, false, nullptr});
    it.push_back({[&]{ return String("W: ") + pw; }, [&](int d){ pw = max(8, min(208, pw + d*8)); }, false, nullptr});
    it.push_back({[&]{ return String("H: ") + ph; }, [&](int d){ ph = max(8, min(112, ph + d*8)); }, false, nullptr});
    it.push_back({[&]{ return String("Page: ") + page; }, [&](int d){ page = (page + d + 8) % 8; }, false, nullptr});
    it.push_back({[&]{ return String("Pattern: ") + patterns[pattern]; }, [&](int d){ pattern = (pattern + d + 5) % 5; }, false, nullptr});
    it.push_back({[]{ return String(">> SEND <<"); }, nullptr, true, [&]{
      size_t pc = (size_t)pw * ph; uint8_t* pix = (uint8_t*)calloc(pc, 1); if (!pix) { infoScreen(ctx, "Partial", "OOM", 0); return; }
      for (size_t i = 0; i < pc; i++) { int x = i % pw, y = i / pw; switch (pattern) { case 0: pix[i] = 1; break; case 1: pix[i] = 0; break; case 2: pix[i] = ((x/4 + y/4) & 1); break; case 3: pix[i] = (y/4) & 1; break; case 4: pix[i] = (x/4) & 1; break; } }
      tt::s_stop = false;
      bool ok = streamImageQuiet(plid, pix, (uint16_t)pw, (uint16_t)ph, (uint8_t)page, 80, false, compMode_, (uint16_t)px, (uint16_t)py);
      free(pix);
      char t[32]; snprintf(t, sizeof(t), "Partial %dx%d@%d,%d", pw, ph, px, py);
      resultScreen(ctx, ok ? t : "Encode err"); }});
    labMenu(ctx, it, "Partial Update Test");
  }
  // ping -> param(comp) -> data[] -> refresh from a prebuilt raw payload + comp byte.
  void streamRawPayload(Context& ctx, const uint8_t* plid, const uint8_t* data, size_t byteCount,
      uint8_t compType, uint16_t w, uint16_t h, uint8_t page, const char* title) {
    size_t frameCount = byteCount / tt::DATA_BYTES_PER_FRAME; uint8_t fbuf[tt::MAX_FRAME];
    tt::s_stop = false;
    size_t flen = tt::makeImagePing(fbuf, plid); sendSeqFrame(fbuf, flen, 80, 2);
    flen = tt::makeImageParam(fbuf, plid, (uint16_t)byteCount, compType, page, w, h, 0, 0); sendSeqFrame(fbuf, flen, 1, 1); delay(50);
    for (size_t fi = 0; fi < frameCount && !tt::s_stop; fi++) {
      flen = tt::makeImageData(fbuf, plid, (uint16_t)fi, &data[fi * tt::DATA_BYTES_PER_FRAME]); sendSeqFrame(fbuf, flen, dataReps_, 1);
    }
    if (!tt::s_stop) { flen = tt::makeRefresh(fbuf, plid); sendSeqFrame(fbuf, flen, 20, 2); }
    tt::glow(); resultScreen(ctx, title);
  }
  // Compression Type Test (V1 tt_lab_comp): gradient with an arbitrary comp byte.
  void labComp(Context& ctx, const uint8_t plid[4], const char* barcode) {
    tt::Profile pr; tt::barcodeProfile(barcode, &pr);
    uint16_t w = pr.known && pr.w ? pr.w : 208, h = pr.known && pr.h ? pr.h : 112;
    int comp = 0, page = 1;
    std::vector<LabItem> it;
    it.push_back({[&]{ char b[28]; snprintf(b, sizeof(b), "Comp type: %d (%s)", comp, comp == 0 ? "RAW" : comp == 2 ? "RLE" : "???"); return String(b); }, [&](int d){ comp = (comp + d + 8) % 8; }, false, nullptr});
    it.push_back({[&]{ return String("Page: ") + page; }, [&](int d){ page = (page + d + 8) % 8; }, false, nullptr});
    it.push_back({[]{ return String(">> SEND (gradient) <<"); }, nullptr, true, [&]{
      size_t pc = (size_t)w * h;
      size_t pad = (tt::DATA_BITS_PER_FRAME - (pc % tt::DATA_BITS_PER_FRAME)) % tt::DATA_BITS_PER_FRAME;
      size_t rawBytes = (pc + pad) / 8;
      uint8_t* data = (uint8_t*)calloc(rawBytes, 1); if (!data) { infoScreen(ctx, "Comp", "OOM", 0); return; }
      tt::BitWriter bw = {data, 0};
      for (size_t i = 0; i < pc; i++) tt::bwAppend(&bw, ((i % w) * 255 / w > 128) ? 1 : 0);
      char t[24]; snprintf(t, sizeof(t), "Comp=%d", comp);
      streamRawPayload(ctx, plid, data, rawBytes, (uint8_t)comp, w, h, (uint8_t)page, t);
      free(data); }});
    labMenu(ctx, it, "Compression Type Test");
  }
  void labRawBuilder(Context& ctx, const uint8_t plid[4]) {
    uint8_t proto = 0x85, cmd = 0x06, payload[20]; memset(payload, 0, 20); payload[0] = 0x49;
    int plen = 5, eidx = 0; bool usePlid = true, ping = true; int reps = 50;
    std::vector<LabItem> it;
    it.push_back({[&]{ char b[20]; snprintf(b, sizeof(b), "Proto: 0x%02X", proto); return String(b); }, [&](int d){ proto += d; }, false, nullptr});
    it.push_back({[&]{ char b[20]; snprintf(b, sizeof(b), "CMD: 0x%02X", cmd); return String(b); }, [&](int d){ cmd += d; }, false, nullptr});
    it.push_back({[&]{ return String("PLID: ") + (usePlid ? "targeted" : "broadcast"); }, [&](int){ usePlid = !usePlid; }, false, nullptr});
    it.push_back({[&]{ return String("Ping first: ") + (ping ? "YES" : "NO"); }, [&](int){ ping = !ping; }, false, nullptr});
    it.push_back({[&]{ return "Payload len: " + String(plen); }, [&](int d){ plen = max(1, min(20, plen + d)); }, false, nullptr});
    it.push_back({[&]{ return "Edit byte: " + String(eidx); }, [&](int d){ eidx = (eidx + d + 20) % 20; }, false, nullptr});
    it.push_back({[&]{ char b[20]; snprintf(b, sizeof(b), "[%d]=0x%02X", eidx, payload[eidx]); return String(b); }, [&](int d){ payload[eidx] += d; }, false, nullptr});
    it.push_back({[&]{ return "Repeats: " + String(reps); }, [&](int d){ reps = max(1, min(500, reps + d * 10)); }, false, nullptr});
    it.push_back({[]{ return String(">> SEND <<"); }, nullptr, true, [&]{
      const uint8_t zero[4] = {0}; const uint8_t* pid = usePlid ? plid : zero;
      uint8_t buf[tt::MAX_FRAME]; size_t p = 0; buf[p++] = proto; memcpy(&buf[p], pid, 4); p += 4; buf[p++] = cmd;
      memcpy(&buf[p], payload, plen); p += plen; size_t len = tt::terminate(buf, p);
      if (ping) { uint8_t pb[tt::MAX_FRAME]; size_t pl = tt::makePing(pb, pid); irBurst(pb, pl, 80); }
      txFrame(ctx, "Custom frame", buf, len, reps, 2); }});   // #87: animated TX feedback
    labMenu(ctx, it, "Raw Frame Builder");
  }
  void labCmd06(Context& ctx, const uint8_t plid[4]) {
    uint8_t val = 0x49, b2 = 0, b3 = 0; int dur = 5, step = 1;
    std::vector<LabItem> it;
    it.push_back({[&]{ char b[24]; snprintf(b, sizeof(b), "Value: 0x%02X (%d)", val, val); return String(b); }, [&](int d){ val += d * step; }, false, nullptr});
    it.push_back({[&]{ return "Step: " + String(step); }, [&](int){ step = step == 1 ? 16 : step == 16 ? 32 : 1; }, false, nullptr});
    it.push_back({[&]{ char b[16]; snprintf(b, sizeof(b), "Byte2: 0x%02X", b2); return String(b); }, [&](int d){ b2 += d; }, false, nullptr});
    it.push_back({[&]{ char b[16]; snprintf(b, sizeof(b), "Byte3: 0x%02X", b3); return String(b); }, [&](int d){ b3 += d; }, false, nullptr});
    it.push_back({[&]{ return "Duration: " + String(dur) + "s"; }, [&](int d){ dur = max(0, min(60, dur + d)); }, false, nullptr});
    it.push_back({[]{ return String(">> SEND <<"); }, nullptr, true, [&]{
      uint8_t pay[6] = {0x06, val, b2, b3, (uint8_t)(dur >> 8), (uint8_t)(dur & 0xFF)};
      uint8_t buf[tt::MAX_FRAME]; size_t len = tt::makeAddressed(buf, plid, pay, 6);
      labSend(ctx, plid, buf, len, 50, "CMD06"); }});
    labMenu(ctx, it, "CMD06 Byte Scan");
  }
  void labMcu(Context& ctx, const uint8_t plid[4]) {
    int sub = 0;
    std::vector<LabItem> it;
    it.push_back({[&]{ char b[24]; snprintf(b, sizeof(b), "Sub-cmd: 0x%02X (%d)", sub, sub); return String(b); }, [&](int d){ sub = (sub + d + 256) & 0xFF; }, false, nullptr});
    it.push_back({[]{ return String(">> SEND <<"); }, nullptr, true, [&]{
      uint8_t buf[tt::MAX_FRAME]; size_t p = tt::mcuFrame(buf, plid, (uint8_t)sub); size_t len = tt::terminate(buf, p);
      labSend(ctx, plid, buf, len, 50, "MCU"); }});
    it.push_back({[]{ return String(">> AUTO 0x00-0x3F <<"); }, nullptr, true, [&]{
      tt::s_stop = false; Input* in = board().input;
      for (int s = 0; s <= 0x3F && !tt::s_stop; s++) {
        uint8_t buf[tt::MAX_FRAME]; size_t p = tt::mcuFrame(buf, plid, (uint8_t)s); size_t len = tt::terminate(buf, p);
        uint8_t pb[tt::MAX_FRAME]; size_t pl = tt::makePing(pb, plid); irBurst(pb, pl, 40); irBurst(buf, len, 20);
        in->update(); if (in->next() == Nav::BACK) tt::s_stop = true;
      }
      resultScreen(ctx, "MCU AUTO"); }});
    labMenu(ctx, it, "MCU Sub-Cmd Scan");
  }
  void labCmd(Context& ctx, const uint8_t plid[4]) {
    uint8_t cmd = 0; int step = 1;
    std::vector<LabItem> it;
    it.push_back({[&]{ char b[24]; snprintf(b, sizeof(b), "CMD: 0x%02X (%d)", cmd, cmd); return String(b); }, [&](int d){ cmd += d * step; }, false, nullptr});
    it.push_back({[&]{ return "Step: " + String(step); }, [&](int){ step = step == 1 ? 16 : 1; }, false, nullptr});
    it.push_back({[]{ return String(">> SEND <<"); }, nullptr, true, [&]{
      uint8_t buf[tt::MAX_FRAME]; size_t p = tt::rawFrame(buf, tt::PROTO_DM, plid, cmd);
      for (int i = 0; i < 20; i++) buf[p++] = 0; size_t len = tt::terminate(buf, p);
      labSend(ctx, plid, buf, len, 50, "CMD"); }});
    labMenu(ctx, it, "CMD Byte Scan");
  }
  void labProto(Context& ctx, const uint8_t plid[4]) {
    uint8_t proto = 0x85;
    std::vector<LabItem> it;
    it.push_back({[&]{ char b[24]; snprintf(b, sizeof(b), "Proto: 0x%02X (%d)", proto, proto); return String(b); }, [&](int d){ proto += d; }, false, nullptr});
    it.push_back({[&]{ return (proto == 0x85) ? String("Known: DM protocol") : String("Unknown"); }, nullptr, false, nullptr});
    it.push_back({[]{ return String(">> SEND ping <<"); }, nullptr, true, [&]{
      uint8_t buf[tt::MAX_FRAME]; size_t p = 0; buf[p++] = proto; memcpy(&buf[p], plid, 4); p += 4;
      buf[p++] = 0x97; buf[p++] = 0x01; buf[p++] = 0; buf[p++] = 0; buf[p++] = 0; size_t len = tt::terminate(buf, p);
      txFrame(ctx, "Proto ping", buf, len, 80, 2); }});   // #87: animated TX feedback
    labMenu(ctx, it, "Proto Byte Scan");
  }
  void labBcTgt(Context& ctx, const uint8_t plid[4]) {
    uint8_t cmd = 0x06, pay0 = 0x49;
    std::vector<LabItem> it;
    it.push_back({[&]{ char b[20]; snprintf(b, sizeof(b), "CMD: 0x%02X", cmd); return String(b); }, [&](int d){ cmd += d; }, false, nullptr});
    it.push_back({[&]{ char b[20]; snprintf(b, sizeof(b), "Payload0: 0x%02X", pay0); return String(b); }, [&](int d){ pay0 += d; }, false, nullptr});
    it.push_back({[]{ return String(">> BROADCAST <<"); }, nullptr, true, [&]{
      const uint8_t zero[4] = {0}; uint8_t buf[tt::MAX_FRAME]; size_t p = tt::rawFrame(buf, tt::PROTO_DM, zero, cmd);
      buf[p++] = pay0; for (int i = 0; i < 4; i++) buf[p++] = 0; size_t len = tt::terminate(buf, p);
      uint8_t pb[tt::MAX_FRAME]; size_t pl = tt::makePing(pb, zero); irBurst(pb, pl, 80); txFrame(ctx, "Broadcast", buf, len, 50, 2); }});   // #87: animated TX feedback
    it.push_back({[]{ return String(">> TARGETED <<"); }, nullptr, true, [&]{
      uint8_t buf[tt::MAX_FRAME]; size_t p = tt::rawFrame(buf, tt::PROTO_DM, plid, cmd);
      buf[p++] = pay0; for (int i = 0; i < 4; i++) buf[p++] = 0; size_t len = tt::terminate(buf, p);
      labSend(ctx, plid, buf, len, 50, "Targeted"); }});
    labMenu(ctx, it, "Broadcast vs Target");
  }

  // Tag Info (V1 tt_show_tag_info): scrolling list of decoded fields + Save Tag.
  void tagInfo(Context& ctx) {
    char bc[18];
    if (!enterBarcode(ctx, bc)) return;
    tagInfoBc(ctx, bc);
  }
  void tagInfoBc(Context& ctx, const char* bc) {
    uint8_t plid[4]; tt::bcToPlid(bc, plid);
    tt::Profile pr; tt::barcodeProfile(bc, &pr);
    bool validCS = tt::bcValid(bc);
    uint16_t type = 0; for (int i = 12; i < 16; i++) type = type * 10 + (bc[i] - '0');
    char plidStr[18]; snprintf(plidStr, sizeof(plidStr), "%02X:%02X:%02X:%02X", plid[0], plid[1], plid[2], plid[3]);
    int prodLine = (bc[2]-'0')*10 + (bc[3]-'0');
    int prodDate = (bc[4]-'0')*100 + (bc[5]-'0')*10 + (bc[6]-'0');
    int yr = 2000 + prodDate/100, wk = prodDate%100;
    char serial[8]; strncpy(serial, bc + 7, 5); serial[5] = 0;
    const char* col = pr.color == 1 ? "Red" : pr.color == 2 ? "Yellow" : "Mono";
    size_t pixels = (size_t)pr.w * pr.h, rawB = (pixels + 7) / 8, frames = (rawB + 19) / 20;
    std::vector<LabItem> it;
    it.push_back({[&]{ return String("BC: ") + bc; }, nullptr, false, nullptr});
    it.push_back({[&]{ return String("PLID: ") + plidStr; }, nullptr, false, nullptr});
    it.push_back({[&]{ return String("Type: ") + type; }, nullptr, false, nullptr});
    it.push_back({[&]{ return String("Checksum: ") + (validCS ? "Valid" : "INVALID"); }, nullptr, false, nullptr});
    it.push_back({[&]{ char m[48]; snprintf(m, sizeof(m), "Prod: F%02d %dw%02d Serial:%s", prodLine, yr, wk, serial); return String(m); }, nullptr, false, nullptr});
    if (pr.known) {
      it.push_back({[&]{ return String("Model: ") + (pr.name ? pr.name : "?"); }, nullptr, false, nullptr});
      it.push_back({[&]{ return String("Display: ") + pr.w + "x" + pr.h; }, nullptr, false, nullptr});
      it.push_back({[&]{ return String("Color: ") + col; }, nullptr, false, nullptr});
      it.push_back({[]{ return String("Pages: 0-7"); }, nullptr, false, nullptr});
      it.push_back({[&]{ return String("Pixels: ") + (uint32_t)pixels; }, nullptr, false, nullptr});
      it.push_back({[&]{ return String("Raw size: ") + (uint32_t)rawB + " B"; }, nullptr, false, nullptr});
      it.push_back({[&]{ return String("Frames: ") + (uint32_t)frames + " (+ping/param/refresh)"; }, nullptr, false, nullptr});
      it.push_back({[&]{ return String("Compress: ") + (pixels > 5000 ? "RLE recommended" : "Raw OK"); }, nullptr, false, nullptr});
      it.push_back({[]{ return String(">> Save Tag <<"); }, nullptr, true, [&]{
        String nm = enterText(ctx, "Tag name");
        if (nm.length() == 0) nm = pr.name ? String(pr.name) : String(bc);
        tt::Target t{}; strncpy(t.barcode, bc, 17); t.barcode[17] = 0; strncpy(t.name, nm.c_str(), 31); t.name[31] = 0;
        targets_.push_back(t); saveTargets(); infoScreen(ctx, "Tag Info", "Tag saved!", 0); }});
    } else {
      it.push_back({[]{ return String("Unknown tag type"); }, nullptr, false, nullptr});
    }
    labMenu(ctx, it, "Tag Info");
  }

  // Addressed Change Page config (V1 tt_target_actions "Change Page").
  void changePage(Context& ctx, const uint8_t plid[4]) {
    int page = 1, duration = 10; bool forever = false; int repeats = 100; bool spam = false;
    std::vector<LabItem> it;
    it.push_back({[&]{ return String("Page: ") + page; }, [&](int d){ page = (page + d + 8) % 8; }, false, nullptr});
    it.push_back({[&]{ return String("Duration: ") + duration + "s"; }, [&](int d){ duration = (d > 0) ? ((duration >= 60) ? 5 : duration + 5) : ((duration <= 5) ? 60 : duration - 5); }, false, nullptr});
    it.push_back({[&]{ return String("Forever: ") + (forever ? "ON" : "OFF"); }, [&](int){ forever = !forever; }, false, nullptr});
    it.push_back({[&]{ return String("Repeats: ") + repeats; }, [&](int d){ if (d > 0) { if (repeats >= 500) repeats = 50; else repeats += 50; } else { if (repeats <= 50) repeats = 500; else repeats -= 50; } }, false, nullptr});
    it.push_back({[&]{ return String("Spam: ") + (spam ? "ON" : "OFF"); }, [&](int){ spam = !spam; }, false, nullptr});
    it.push_back({[]{ return String(">> FLIP <<"); }, nullptr, true, [&]{
      uint8_t payload[6] = {0x06, (uint8_t)((((page+1)&7)<<3)|0x01|(forever?0x80:0x00)), 0, 0, (uint8_t)((duration>>8)&0xFF), (uint8_t)(duration&0xFF)};
      uint8_t buf[tt::MAX_FRAME]; size_t len = tt::makeAddressed(buf, plid, payload, 6);
      txFrame(ctx, spam ? "Flip (Spam)" : "Page Flip", buf, len, spam ? 0xFFFF : (uint16_t)repeats, 2); }});
    labMenu(ctx, it, "Change Page");
  }
  // Per-tag action menu (V1 tt_target_actions): 8 actions.
  void tagActions(Context& ctx, int idx) {
    String bc = targets_[idx].barcode;
    uint8_t plid[4]; tt::bcToPlid(bc.c_str(), plid);
    std::vector<LabItem> acts;
    acts.push_back({[]{ return String("Change Page"); }, nullptr, true, [&]{ changePage(ctx, plid); }});
    acts.push_back({[]{ return String("LED Test"); }, nullptr, true, [&]{ ledTest(ctx, plid); }});
    acts.push_back({[]{ return String("Push Text"); }, nullptr, true, [&]{ String t = chooseText(ctx); if (t.length()) configAndSendText(ctx, bc.c_str(), t); }});
    acts.push_back({[]{ return String("Push Image"); }, nullptr, true, [&]{ pushImageBc(ctx, bc.c_str()); }});
    acts.push_back({[]{ return String("Online Content"); }, nullptr, true, [&]{ onlineContentBc(ctx, bc.c_str()); dirty_ = true; }});
    acts.push_back({[]{ return String("Info"); }, nullptr, true, [&]{ tagInfoBc(ctx, bc.c_str()); }});
    acts.push_back({[]{ return String("Rename"); }, nullptr, true, [&]{ String nm = enterText(ctx, "New name"); if (nm.length() && idx < (int)targets_.size()) { strncpy(targets_[idx].name, nm.c_str(), 31); targets_[idx].name[31] = 0; saveTargets(); } }});
    acts.push_back({[]{ return String("Delete"); }, nullptr, true, [&]{ if (idx < (int)targets_.size()) { targets_.erase(targets_.begin() + idx); saveTargets(); infoScreen(ctx, "Saved Tags", "Deleted", 0); } }});
    labMenu(ctx, acts, bc.c_str());
  }
  // Saved Tags (V1 tt_saved_targets_menu): list + "+ Add New Tag".
  void savedTags(Context& ctx) {
    for (;;) {
      std::vector<String> labels;
      for (auto& t : targets_) labels.push_back(t.name[0] ? (String(t.name) + " " + t.barcode) : String(t.barcode));
      labels.push_back("+ Add New Tag");
      std::vector<const char*> lp; for (auto& l : labels) lp.push_back(l.c_str());
      int sel = listPick(ctx, lp.data(), (int)lp.size(), "Saved Tags");
      if (sel < 0) return;
      if (sel < (int)targets_.size()) tagActions(ctx, sel);
      else {
        char bc[18]; if (!enterBarcode(ctx, bc)) continue;
        tt::Profile pr; tt::barcodeProfile(bc, &pr);
        String nm = enterText(ctx, "Tag name");
        if (nm.length() == 0) nm = pr.name ? String(pr.name) : String(bc);
        tt::Target t{}; strncpy(t.barcode, bc, 17); t.barcode[17] = 0; strncpy(t.name, nm.c_str(), 31); t.name[31] = 0;
        targets_.push_back(t); saveTargets();
      }
    }
  }

  // Settings (V1 tt_settings_menu): Compress / Data Repeats / Wake Repeats /
  // Store Key / Protocol PP16-PP4.
  void settings(Context& ctx) {
    std::vector<LabItem> it;
    it.push_back({[&]{ return String("Compress: ") + (compMode_ == tt::COMP_AUTO ? "Auto" : compMode_ == tt::COMP_RAW ? "Raw" : "RLE"); }, [&](int d){ compMode_ = (uint8_t)((compMode_ + d + 3) % 3); }, false, nullptr});
    it.push_back({[&]{ return String("Data Repeats: ") + dataReps_; }, [&](int d){ dataReps_ = (d > 0) ? ((dataReps_ >= 15) ? 1 : dataReps_ + 1) : ((dataReps_ <= 1) ? 15 : dataReps_ - 1); }, false, nullptr});
    it.push_back({[&]{ return String("Wake Repeats: ") + wakeReps_; }, [&](int d){ if (d > 0) { if (wakeReps_ >= 995) wakeReps_ = 10; else wakeReps_ += 5; } else { if (wakeReps_ <= 10) wakeReps_ = 995; else wakeReps_ -= 5; } }, false, nullptr});
    it.push_back({[&]{ char b[24]; snprintf(b, sizeof(b), "Store Key: 0x%04X", storeKey_); return String(b); }, [&](int d){ storeKey_ = (uint16_t)(storeKey_ + d * 0x0100); }, false, nullptr});
    it.push_back({[&]{ return String("Protocol: ") + (usePp16_ ? "PP16 (4x fast)" : "PP4 (standard)"); }, [&](int){ usePp16_ = !usePp16_; }, false, nullptr});
    labMenu(ctx, it, "TagTinker Settings");
  }
  // Barcode entry (V1 tt_get_barcode): 1st char A-Z, 2nd A-Z or digit, rest digits; ENTER on an
  // empty field reuses the remembered last barcode; 's' saves the tag inline.
  bool enterBarcode(Context& ctx, char out[18]) {
    Display& d = ctx.display;
    String s = "";
    Input* in = board().input;
    if (in) in->setTextMode(true);
    bool dirty = true;
    for (;;) {
      if (dirty) { dirty = false;
      d.clear(color::Black);
      d.fillRect(0, 0, d.width(), 18, theme().taskbarBg);
      d.setText(theme().taskbarText, theme().taskbarBg, d.width() < 240 ? lay::body(d) : 1.5f); d.text(5, 3, "Enter Barcode (17)");
      d.setText(color::White, color::Black, d.width() < 240 ? lay::body(d) : 1.5f); d.text(8, 45, s.length()?s.c_str():"_");
      char cnt[16]; snprintf(cnt, sizeof(cnt), "%d/17", (int)s.length());
      d.setText(color::Cyan, color::Black, 1.5f); d.text(8, 75, cnt);
      d.setText(color::DarkGray, color::Black, 1.0f); d.text(8, 100, "A or AA letter(s), rest digits");
      d.text(8, 118, "enter=ok  s=save  `=back");
      d.flush(); }
      in->update();
      Nav n = in->next();
      if (n != Nav::NONE) dirty = true;
      if (n == Nav::BACK) { if (s.length()) { s.remove(s.length()-1); continue; } if (in) in->setTextMode(false); return false; }
      if (n == Nav::SELECT) {
        if (s.length() == 0 && lastBarcode_.length() == tt::BC_LEN) { if (in) in->setTextMode(false); strncpy(out, lastBarcode_.c_str(), 17); out[17]=0; return true; }
        if (s.length() == tt::BC_LEN) { lastBarcode_ = s; if (in) in->setTextMode(false); strncpy(out, s.c_str(), 17); out[17]=0; return true; }
        continue;
      }
      char c = in->nextChar();
      if (c) dirty = true;
      if (c == '\b') { if (s.length()) s.remove(s.length()-1); continue; }
      if ((c == 's' || c == 'S') && s.length() >= 2) {
        String bc = (s.length() == tt::BC_LEN) ? s : (lastBarcode_.length() == tt::BC_LEN ? lastBarcode_ : String(""));
        if (bc.length() == tt::BC_LEN) {
          tt::Profile pr; tt::barcodeProfile(bc.c_str(), &pr);
          String nm = enterText(ctx, "Tag name");
          if (nm.length() == 0) nm = pr.name ? String(pr.name) : bc;
          tt::Target t{}; strncpy(t.barcode, bc.c_str(), 17); t.barcode[17]=0; strncpy(t.name, nm.c_str(), 31); t.name[31]=0;
          targets_.push_back(t); saveTargets(); infoScreen(ctx, "Barcode", "Tag saved!", 0);
        }
        continue;
      }
      // 1st char: letter. 2nd char: letter OR digit (most tags print ONE letter + 16 digits; the
      // decoder only reads chars 3..17, so the 2nd char never matters). Rest: digits.
      if (c >= 'a' && c <= 'z') c -= 32;
      if (s.length() == 0) { if (c >= 'A' && c <= 'Z') s += c; }
      else if (s.length() == 1) { if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) s += c; }
      else if (s.length() < tt::BC_LEN) { if (c >= '0' && c <= '9') s += c; }
      delay(10);
    }
  }

  // --- SD targets (V1 /evil/esl/targets.txt, "barcode|name") ---
  void loadTargets() {
    targets_.clear();
    storage().forEachLine("/evil/esl/targets.txt", [&](const String& line){
      int sep = line.indexOf('|');
      if (sep < tt::BC_LEN) return true;
      tt::Target t{}; strncpy(t.barcode, line.substring(0, tt::BC_LEN).c_str(), 17); t.barcode[17]=0;
      String nm = line.substring(sep+1); nm.trim(); strncpy(t.name, nm.c_str(), 31); t.name[31]=0;
      if (targets_.size() < tt::MAX_TARGETS) targets_.push_back(t);
      return true;
    });
  }
  void saveTargets() {
    String out;
    for (auto& t : targets_) { out += t.barcode; out += '|'; out += t.name; out += '\n'; }
    storage().writeText("/evil/esl/targets.txt", out);
  }

  // generic text entry via ctx.key (device-agnostic)
  String enterText(Context& ctx, const char* prompt) {
    Display& d = ctx.display; String s = ""; Input* in = board().input;
    if (in) in->setTextMode(true);   // let '.' ',' '/' reach the buffer during entry
    bool dirty = true;
    for (;;) {
      if (dirty) { dirty = false;
      d.clear(color::Black);
      d.fillRect(0, 0, d.width(), 18, theme().taskbarBg);
      d.setText(theme().taskbarText, theme().taskbarBg, 1.5f); d.text(5, 3, prompt);
      d.setText(color::White, color::Black, 1.5f); d.text(8, 45, s.length() ? s.c_str() : "_");
      d.setText(color::DarkGray, color::Black, 1.0f); d.text(8, 118, "enter=ok  `=cancel");
      d.flush(); }
      in->update();
      Nav n = in->next();
      if (n == Nav::BACK) { if (in) in->setTextMode(false); return String(""); }
      if (n == Nav::SELECT) { if (in) in->setTextMode(false); return s; }
      char c = in->nextChar();
      if (c) dirty = true;
      if (c == '\b') { if (s.length()) s.remove(s.length() - 1); }
      else if (c >= ' ' && c < 127 && s.length() < 48) s += c;
      delay(10);
    }
  }

  // one image frame over pp16 with repeats (V1 tt_ir_transmit_ex, gap_delay*500us)
  void sendSeqFrame(const uint8_t* f, size_t len, uint16_t reps, uint8_t gap) {
    // V1 tt_ir_transmit_ex(pp16=true) prepends the [00 00 00 40] PP16 preamble
    // before EVERY frame; without it a real ESL never decodes the frames.
    uint8_t pp16buf[tt::MAX_FRAME + 4];
    if (len > tt::MAX_FRAME) len = tt::MAX_FRAME;
    pp16buf[0] = 0x00; pp16buf[1] = 0x00; pp16buf[2] = 0x00; pp16buf[3] = 0x40;
    memcpy(pp16buf + 4, f, len);
    size_t txLen = len + 4;
    for (uint32_t r = 0; r <= reps && !tt::s_stop; r++) {
      portDISABLE_INTERRUPTS(); tt::sendPp16(pp16buf, txLen); portENABLE_INTERRUPTS();
      uint32_t us = (uint32_t)gap * 500; if (us >= 1000) delay(us / 1000); else delayMicroseconds(us);
    }
  }
  void txProgress(Context& ctx, const char* title, int prog, int total, uint32_t t0, int spin) {
    Display& d = ctx.display; const char* sp = "|/-\\";
    d.clear(color::Black);
    d.fillRect(0, 0, d.width(), 18, theme().taskbarBg);
    d.setText(theme().taskbarText, theme().taskbarBg, 1.5f); d.text(5, 3, title);
    char ln[40];
    snprintf(ln, sizeof(ln), "%c  IR LED active", sp[spin & 3]);
    d.setText(color::Green, color::Black, 1.5f); d.text(10, 30, ln);
    snprintf(ln, sizeof(ln), "Time: %lus", (unsigned long)((millis() - t0) / 1000));
    d.setText(color::White, color::Black, 1.5f); d.text(10, 65, ln);
    int pct = total > 0 ? ((prog + 1) * 100) / total : 0;
    snprintf(ln, sizeof(ln), "Frame %d/%d  %d%%", prog + 1, total, pct);
    d.text(10, 80, ln);
    int barX = 10, barY = 98, barW = 180, barH = 10;
    int filled = total > 0 ? ((prog + 1) * barW) / total : 0;
    d.drawRect(barX, barY, barW, barH, color::White);
    if (filled > 2) d.fillRect(barX + 1, barY + 1, filled - 2, barH - 2, color::Green);
    d.setText(color::Orange, color::Black, 1.0f); d.text(10, 122, "` stop");
    d.flush();
  }
  // No-PSRAM streaming push (V1 tt_stream_image): ping -> param -> data[] -> refresh,
  // reusing one 96-byte frame buffer; the full TtFrameSeq is never allocated.
  bool streamImage(Context& ctx, const uint8_t* plid, const uint8_t* pixels,
      uint16_t w, uint16_t h, uint8_t page, uint16_t wakeReps, bool colorClear,
      uint8_t comp, const char* title) {
    tt::ImagePayload pl; bool zeroAlloc = false;
    if (!tt::encodeImagePayload(pixels, w, h, colorClear, comp, &pl)) {
      if (pixels[0] != 0xFE) return false;      // zero-alloc stream only from a packed 0xFE buffer (V1)
      pl.data = nullptr; pl.byteCount = tt::zeroAllocByteCount(w, h, colorClear); pl.compType = 0; zeroAlloc = true;
    }
    size_t frameCount = pl.byteCount / tt::DATA_BYTES_PER_FRAME;
    size_t total = 2 + frameCount + 1;
    tt::s_stop = false; uint32_t t0 = millis(); uint8_t fbuf[tt::MAX_FRAME]; int spin = 0;
    Input* in = board().input;
    txProgress(ctx, title, 0, (int)total, t0, spin);   // V1 tt_draw_tx_screen(title,0,0): paint the TX screen BEFORE the ~2-3s wake burst, else the UI looks frozen until the wake finishes (V1 regression fix)
    size_t flen = tt::makeImagePing(fbuf, plid);
    // V1 tt_stream_image (ino:56682) sends the whole wake burst (250 reps) in ONE blocking
    // call, so the TX screen sits visibly frozen ~2-3s. Improvement (no IR change): split the
    // wake into chunks, ticking the spinner + polling BACK between them, so the screen animates
    // and the user can abort. Same frames/gap/carrier per rep; only adds brief inter-chunk draws.
    const int WAKE_CHUNK = 20;
    for (int done = 0; done < (int)wakeReps && !tt::s_stop; done += WAKE_CHUNK) {
      int rem = (int)wakeReps - done; int nrep = rem < WAKE_CHUNK ? rem : WAKE_CHUNK;
      sendSeqFrame(fbuf, flen, (uint16_t)nrep, 2);
      txProgress(ctx, title, 0, (int)total, t0, ++spin);
      in->update(); if (in->next() == Nav::BACK) tt::s_stop = true;
    }
    if (tt::s_stop) { tt::glow(); if (!zeroAlloc) tt::freeImagePayload(&pl); resultScreen(ctx, title); return true; }
    flen = tt::makeImageParam(fbuf, plid, (uint16_t)pl.byteCount, pl.compType, page, w, h, 0, 0);
    sendSeqFrame(fbuf, flen, 15, 1); delay(50);
    txProgress(ctx, title, 1, (int)total, t0, ++spin);
    for (size_t fi = 0; fi < frameCount && !tt::s_stop; fi++) {
      uint8_t chunk[tt::DATA_BYTES_PER_FRAME]; const uint8_t* src;
      if (zeroAlloc) { tt::zeroAllocChunk(pixels, w, h, colorClear, fi, chunk); src = chunk; }
      else src = &pl.data[fi * tt::DATA_BYTES_PER_FRAME];
      flen = tt::makeImageData(fbuf, plid, (uint16_t)fi, src);
      sendSeqFrame(fbuf, flen, dataReps_, 1);   // V1 tt_data_repeats (Settings)
      in->update(); if (in->next() == Nav::BACK) { tt::s_stop = true; break; }
      txProgress(ctx, title, 2 + (int)fi, (int)total, t0, ++spin);
    }
    if (!tt::s_stop) {
      flen = tt::makeRefresh(fbuf, plid); sendSeqFrame(fbuf, flen, 20, 2);
      txProgress(ctx, title, (int)total - 1, (int)total, t0, ++spin);
    }
    tt::glow();
    if (!zeroAlloc) tt::freeImagePayload(&pl);
    resultScreen(ctx, title);
    return true;
  }

  // Same push but no per-frame progress UI (for the ALL loops that draw their own
  // per-tag status) - mirrors V1 tt_fast_transmit inside tt_push_*_all.
  bool streamImageQuiet(const uint8_t* plid, const uint8_t* pixels, uint16_t w, uint16_t h,
      uint8_t page, uint16_t wakeReps, bool colorClear, uint8_t comp,
      uint16_t px = 0, uint16_t py = 0, uint8_t myst = 0x88) {
    tt::ImagePayload pl; bool zeroAlloc = false;
    if (!tt::encodeImagePayload(pixels, w, h, colorClear, comp, &pl)) {
      if (pixels[0] != 0xFE) return false;
      pl.data = nullptr; pl.byteCount = tt::zeroAllocByteCount(w, h, colorClear); pl.compType = 0; zeroAlloc = true;
    }
    size_t frameCount = pl.byteCount / tt::DATA_BYTES_PER_FRAME;
    uint8_t fbuf[tt::MAX_FRAME];
    size_t flen = tt::makeImagePing(fbuf, plid); sendSeqFrame(fbuf, flen, wakeReps, 2);
    flen = tt::makeImageParam(fbuf, plid, (uint16_t)pl.byteCount, pl.compType, page, w, h, px, py, myst);
    sendSeqFrame(fbuf, flen, 15, 1); delay(50);
    for (size_t fi = 0; fi < frameCount && !tt::s_stop; fi++) {
      uint8_t chunk[tt::DATA_BYTES_PER_FRAME]; const uint8_t* src;
      if (zeroAlloc) { tt::zeroAllocChunk(pixels, w, h, colorClear, fi, chunk); src = chunk; }
      else src = &pl.data[fi * tt::DATA_BYTES_PER_FRAME];
      flen = tt::makeImageData(fbuf, plid, (uint16_t)fi, src);
      sendSeqFrame(fbuf, flen, dataReps_, 1);
    }
    if (!tt::s_stop) { flen = tt::makeRefresh(fbuf, plid); sendSeqFrame(fbuf, flen, 20, 2); }
    tt::glow();
    if (!zeroAlloc) tt::freeImagePayload(&pl);
    return true;
  }

  // Scaled 1bpp preview that waits for ENTER/BACK (V1 tt_preview_pixels).
  void previewScaled(Context& ctx, const uint8_t* pixels, uint16_t w, uint16_t h, const char* title) {
    Display& d = ctx.display; Input* in = board().input;
    d.clear(color::Black); d.fillRect(0, 0, d.width(), 18, theme().taskbarBg);
    d.setText(theme().taskbarText, theme().taskbarBg, 1.5f);
    char t[28]; snprintf(t, sizeof t, "%s %ux%u", title, w, h); d.text(5, 3, t);
    float sxv = (float)w / 220.0f, syv = (float)h / 92.0f; float s = sxv > syv ? sxv : syv; if (s < 1) s = 1;
    int dw = (int)(w / s), dh = (int)(h / s), ox = (d.width() - dw) / 2, oy = 24;
    d.drawRect(ox - 1, oy - 1, dw + 2, dh + 2, color::DarkGray);
    bool packed = (pixels[0] == 0xFE);
    bool dual   = (pixels[0] == 0xFD);               // 0xFD = [black plane][red plane], 0 = ink
    size_t pbyts = ((size_t)w * h + 7) / 8;
    for (int yy = 0; yy < dh; yy++) for (int xx = 0; xx < dw; xx++) {
      int srcx = (int)(xx * s), srcy = (int)(yy * s); if (srcx >= w || srcy >= h) continue;
      size_t idx = (size_t)srcy * w + srcx;
      if (dual) {
        const uint8_t* p1 = pixels + 1; const uint8_t* p2 = pixels + 1 + pbyts;
        bool red = !((p2[idx / 8] >> (7 - (idx % 8))) & 1);   // 0 = red ink
        bool blk = !((p1[idx / 8] >> (7 - (idx % 8))) & 1);   // 0 = black ink
        if (red)      d.drawPixel(ox + xx, oy + yy, color::Red);
        else if (blk) d.drawPixel(ox + xx, oy + yy, color::White);  // black ink shown white on the black preview bg
      } else {
        bool lit = packed ? ((pixels[1 + idx / 8] >> (7 - (idx % 8))) & 1) : (pixels[idx] != 0);
        if (lit) d.drawPixel(ox + xx, oy + yy, color::White);
      }
    }
    d.setText(color::White, color::Black, 1.0f); d.text(8, 122, "enter/` return"); d.flush();
    for (;;) { in->update(); Nav n = in->next(); if (n == Nav::BACK || n == Nav::SELECT) return; delay(15); }
  }

  // Config + send for a given text (V1 tt_push_text config menu).
  // Convert a mono 0xFE render into a 0xFD dual-plane with the glyph bits on the RED
  // plane (black plane empty) for red-text push on a B/W/R tag. Caller frees the result.
  uint8_t* makeRedPlane(const uint8_t* mono, uint16_t w, uint16_t h) {
    size_t pc = (size_t)w * h, packed = (pc + 7) / 8;
    uint8_t* cp = (uint8_t*)calloc(packed * 2 + 1, 1); if (!cp) return nullptr;
    cp[0] = 0xFD;   // 0xFD dual-plane: [black packed = 0][red packed = text]. Black plane stays 0.
    // Put the glyph bits on the RED plane. Robust to both renderText formats: 0xFE already-packed
    // (copy the bits), or legacy 1-byte/pixel (pack on the fly). The old code assumed 0xFE and, fed a
    // 1-byte/pixel buffer, copied raw bytes as packed bits -> saturated red plane = full-red screen.
    uint8_t* red = cp + 1 + packed;
    if (mono[0] == 0xFE) { memcpy(red, mono + 1, packed); }
    else { for (size_t i = 0; i < pc; i++) if (mono[i]) red[i / 8] |= (uint8_t)(1 << (7 - (i % 8))); }
    return cp;
  }
  void configAndSendText(Context& ctx, const char* bc, const String& text) {
    uint8_t plid[4];
    if (!tt::bcToPlid(bc, plid)) { infoScreen(ctx, "Push Text", "Invalid barcode", 0); return; }
    tt::Profile pr; tt::barcodeProfile(bc, &pr);
    uint16_t w = pr.w, h = pr.h;
    if (!w || !h) { infoScreen(ctx, "Push Text", "Segment tag: no gfx", 0); return; }
    bool hasColor = pr.known && pr.color != 0;
    int sz = w >= 600 ? 4 : w >= 296 ? 3 : w >= 200 ? 2 : 1;
    int page = page_; int textLen = text.length(); bool txtRed = false;
    std::vector<LabItem> it;
    it.push_back({[&]{ return String(pr.name ? pr.name : "?") + " " + w + "x" + h; }, nullptr, false, nullptr});
    it.push_back({[&]{
      int cw = 6 * sz, ch = 8 * sz; int maxCh = ((w - 4) / cw) * ((h - 4) / ch);
      if (textLen > maxCh) return String("Size: ") + sz + " OVERFLOW! max " + maxCh;
      return String("Size: ") + sz + " (" + textLen + "/" + maxCh + ")";
    }, [&](int d){ sz = (d > 0) ? ((sz >= 10) ? 1 : sz + 1) : ((sz <= 1) ? 10 : sz - 1); }, false, nullptr});
    it.push_back({[&]{ return String("Page: ") + page; }, [&](int d){ page = (page + d + 8) % 8; }, false, nullptr});
    it.push_back({[&]{ return String("Offset X: ") + posX_; }, [&](int d){ posX_ = (d > 0) ? ((posX_ + 5 > w) ? 0 : posX_ + 5) : ((posX_ < 5) ? 0 : posX_ - 5); }, false, nullptr});
    it.push_back({[&]{ return String("Offset Y: ") + posY_; }, [&](int d){ posY_ = (d > 0) ? ((posY_ + 5 > h) ? 0 : posY_ + 5) : ((posY_ < 5) ? 0 : posY_ - 5); }, false, nullptr});
    it.push_back({[&]{ return String("Invert: ") + (invert_ ? "ON" : "OFF"); }, [&](int){ invert_ = !invert_; }, false, nullptr});
    if (hasColor) it.push_back({[&]{ return String("Text: ") + (txtRed ? "Red" : "Black"); }, [&](int){ txtRed = !txtRed; }, false, nullptr});  // V1 text colour (B/W/R)
    it.push_back({[&]{ return String("Compress: ") + (compMode_ == tt::COMP_AUTO ? "Auto" : compMode_ == tt::COMP_RAW ? "Raw" : "RLE"); }, [&](int d){ compMode_ = (uint8_t)((compMode_ + d + 3) % 3); }, false, nullptr});
    it.push_back({[]{ return String("Preview"); }, nullptr, true, [&]{
      uint8_t* px = tt::renderText(text.c_str(), w, h, (uint8_t)sz, invert_, posX_, posY_);
      if (!px) { infoScreen(ctx, "Push Text", "Out of memory", 0); return; }
      previewScaled(ctx, px, w, h, "Preview"); free(px); }});
    it.push_back({[]{ return String(">> SEND <<"); }, nullptr, true, [&]{
      uint8_t* px = tt::renderText(text.c_str(), w, h, (uint8_t)sz, invert_, posX_, posY_);
      if (!px) { infoScreen(ctx, "Push Text", "Out of memory", 0); return; }
      bool ok;
      if (txtRed) {   // red text: move the rendered glyph bits to the RED plane (0xFD), black plane empty
        uint8_t* cp = makeRedPlane(px, w, h); free(px);
        if (!cp) { infoScreen(ctx, "Push Text", "Out of memory", 0); return; }
        ok = streamImage(ctx, plid, cp, w, h, (uint8_t)page, wakeReps_, false, compMode_, "Push Text");
        free(cp);
      } else {
        ok = streamImage(ctx, plid, px, w, h, (uint8_t)page, wakeReps_, hasColor, compMode_, "Push Text");
        free(px);
      }
      if (!ok) infoScreen(ctx, "Push Text", "Encode error", 0); }});
    labMenu(ctx, it, "Push Text Config");
  }

  // ================= Online Content (V1 tt_online_*) =================
  // IR is GPIO, not the radio arbiter, so the flow is sequenceable: acquire
  // WIFI -> connect STA -> HTTP GET -> build pixels -> preview -> IR push ->
  // release WIFI. Each plugin mirrors its V1 drawer lambda byte-for-byte.
  void drawFetching(Context& ctx, const char* msg){
    Display& d = ctx.display; d.clear(color::Black);
    d.fillRect(0, 0, d.width(), 18, theme().taskbarBg);
    d.setText(theme().taskbarText, theme().taskbarBg, 1.5f); d.text(5, 3, "Online Content");
    d.setText(color::Green, color::Black, 1.5f); d.text(10, 55, msg); d.flush();
  }
  int listPick(Context& ctx, const char* const* names, int count, const char* title){
    Display& d = ctx.display; Input* in = board().input; int sel = 0, scroll = 0;
    const int RH = 14, TY = 20, VIS = 7;
    bool dirty = true;
    for(;;){
      if(sel < scroll) scroll = sel; if(sel >= scroll + VIS) scroll = sel - VIS + 1;
      if (dirty) { dirty = false;
      d.clear(theme().menuBg); d.fillRect(0, 0, d.width(), 18, theme().taskbarBg);
      d.setText(theme().taskbarText, theme().taskbarBg, 1.5f); d.text(5, 3, title);
      int y = TY;
      for(int i = scroll; i < count && i < scroll + VIS; i++){
        bool s = (i == sel);
        if(s){ d.fillRect(0, y, 236, RH, theme().menuSelBg); d.setText(theme().menuTextFocus, theme().menuSelBg, 1.5f); }
        else d.setText(theme().menuTextUnfoc, theme().menuBg, 1.5f);
        d.text(6, y + 1, names[i]); y += RH;
      }
      d.flush(); }
      in->update(); Nav n = in->next();
      if (n != Nav::NONE) dirty = true;
      if(n == Nav::BACK) return -1;
      if(n == Nav::UP){ if(sel > 0) sel--; }
      else if(n == Nav::DOWN){ if(sel < count - 1) sel++; }
      else if(n == Nav::SELECT) return sel;
      delay(10);
    }
  }
  // acquire WIFI + connect from stored creds (prompt+save once if absent).
  bool onlineWifi(Context& ctx){
    radio().acquire(Radio::WIFI);
    String ssid = storage().cfgStr("wifi_ssid"), pass = storage().cfgStr("wifi_pass");
    if(ssid.length() == 0){
      ssid = enterText(ctx, "WiFi SSID"); if(ssid.length() == 0) return false;
      pass = enterText(ctx, "WiFi password");
      storage().cfgSetStr("wifi_ssid", ssid); storage().cfgSetStr("wifi_pass", pass);
    }
    wifiJoin(ssid.c_str(), pass.c_str());
    uint32_t t0 = millis(); Input* in = board().input;
    while(WiFi.status() != WL_CONNECTED && millis() - t0 < 15000){
      drawFetching(ctx, "Connecting WiFi...");
      in->update(); if(in->next() == Nav::BACK) return false;
      delay(200);
    }
    return WiFi.status() == WL_CONNECTED;
  }
  String onlineGet(const char* url){
    WiFiClientSecure sc; sc.setInsecure();
    HTTPClient http; http.setTimeout(8000);
    if(!http.begin(sc, url)) return String("");
    int code = http.GET(); String r;
    if(code == 200) r = http.getString();
    http.end(); return r;
  }
  // scaled preview + ENTER=push / `=cancel (V1 tt_online_send), then streamImage.
  void previewAndSend(Context& ctx, uint8_t* pixels, uint16_t w, uint16_t h,
                      const uint8_t* plid, bool hasColor){
    Display& d = ctx.display; Input* in = board().input;
    d.clear(color::Black); d.fillRect(0, 0, d.width(), 18, theme().taskbarBg);
    d.setText(theme().taskbarText, theme().taskbarBg, 1.5f);
    char t[28]; snprintf(t, sizeof t, "Preview %ux%u", w, h); d.text(5, 3, t);
    float sxv = (float)w / 220.0f, syv = (float)h / 92.0f; float s = sxv > syv ? sxv : syv; if(s < 1) s = 1;
    int dw = (int)(w / s), dh = (int)(h / s), ox = (d.width() - dw) / 2, oy = 24;
    d.drawRect(ox - 1, oy - 1, dw + 2, dh + 2, color::DarkGray);
    bool packed = (pixels[0] == 0xFE);   // renderCanvas now returns 0xFE-packed (handle both formats)
    for(int yy = 0; yy < dh; yy++) for(int xx = 0; xx < dw; xx++){
      int srcx = (int)(xx * s), srcy = (int)(yy * s);
      if(srcx >= w || srcy >= h) continue;
      size_t idx = (size_t)srcy * w + srcx;
      bool lit = packed ? ((pixels[1 + idx / 8] >> (7 - (idx % 8))) & 1) : (pixels[idx] != 0);
      if(lit) d.drawPixel(ox + xx, oy + yy, color::White);
    }
    d.setText(color::White, color::Black, 1.0f); d.text(8, 122, "enter=send  `=cancel"); d.flush();
    for(;;){
      in->update(); Nav n = in->next();
      if(n == Nav::BACK) return;
      if(n == Nav::SELECT){ streamImage(ctx, plid, pixels, w, h, page_, wakeReps_, hasColor, compMode_, "Online"); return; }
      delay(15);
    }
  }
  static void weatherIcon(M5Canvas& c, int x, int y, int sz, int code){
    if(code <= 1){
      c.fillCircle(x + sz / 2, y + sz / 2, sz / 3, TFT_WHITE);
      for(int a = 0; a < 8; a++){ float r = a * 0.785f; int cx = x + sz / 2, cy = y + sz / 2;
        c.drawLine(cx + (int)(cos(r) * sz * 0.4), cy + (int)(sin(r) * sz * 0.4),
                   cx + (int)(cos(r) * sz * 0.55), cy + (int)(sin(r) * sz * 0.55), TFT_WHITE); }
    } else if(code <= 3){
      c.fillRoundRect(x + sz / 6, y + sz / 3, sz * 2 / 3, sz / 3, sz / 6, TFT_WHITE);
      c.fillCircle(x + sz / 3, y + sz / 3, sz / 5, TFT_WHITE);
      c.fillCircle(x + sz * 2 / 3, y + sz / 4, sz / 5, TFT_WHITE);
    } else if(code >= 51 && code <= 67){
      c.fillRoundRect(x + sz / 6, y + sz / 6, sz * 2 / 3, sz / 4, sz / 8, TFT_WHITE);
      for(int i = 0; i < 3; i++) c.drawLine(x + sz / 4 + i * sz / 5, y + sz / 2, x + sz / 5 + i * sz / 5, y + sz * 3 / 4, TFT_WHITE);
    } else if(code >= 71 && code <= 77){
      c.fillRoundRect(x + sz / 6, y + sz / 6, sz * 2 / 3, sz / 4, sz / 8, TFT_WHITE);
      for(int i = 0; i < 3; i++) c.drawCircle(x + sz / 4 + i * sz / 5, y + sz * 2 / 3, 2, TFT_WHITE);
    } else {
      c.fillRoundRect(x + sz / 6, y + sz / 6, sz * 2 / 3, sz / 4, sz / 8, TFT_WHITE);
      c.drawLine(x + sz / 3, y + sz / 2, x + sz / 2, y + sz * 3 / 4, TFT_WHITE);
      c.drawLine(x + sz / 2, y + sz * 3 / 4, x + sz / 3 + 2, y + sz * 3 / 4, TFT_WHITE);
    }
  }

  void olCrypto(Context& ctx, uint16_t w, uint16_t h, const uint8_t* plid, bool hasColor){
    drawFetching(ctx, "Fetching crypto...");
    float btcUsd=0, btcEur=0, ethUsd=0, ethEur=0; float prices[24]; int priceCount=0;
    String j = onlineGet("https://api.coingecko.com/api/v3/simple/price?ids=bitcoin,ethereum&vs_currencies=usd,eur");
    if(j.length()==0){ infoScreen(ctx,"Online","HTTP failed",0); return; }
    btcUsd=tt::jNumIn(j,"bitcoin","usd"); btcEur=tt::jNumIn(j,"bitcoin","eur");
    ethUsd=tt::jNumIn(j,"ethereum","usd"); ethEur=tt::jNumIn(j,"ethereum","eur");
    drawFetching(ctx, "Fetching graph...");
    String hist = onlineGet("https://api.coingecko.com/api/v3/coins/bitcoin/market_chart?vs_currency=usd&days=1");
    if(hist.length()>0) priceCount = tt::jPriceSeries(hist, prices, 24);
    uint8_t* px = tt::renderCanvas(w, h, [&](M5Canvas& c){
      c.drawRect(0,0,w,h,TFT_WHITE);
      c.setTextSize(tt::ts(h,2)); c.setCursor(4,3); c.print("BTC");
      char b[20]; snprintf(b,sizeof b,"$%.0f",btcUsd); c.setCursor(56,3); c.print(b);
      c.setTextSize(tt::ts(h,1)); snprintf(b,sizeof b,"EUR %.0f",btcEur); c.setCursor(56,20); c.print(b);
      if(priceCount>2){
        int gx=4,gy=34,gw=w-8,gh=h/2-38; c.drawRect(gx-1,gy-1,gw+2,gh+2,TFT_WHITE);
        float mn=prices[0],mx=prices[0];
        for(int i=1;i<priceCount;i++){ if(prices[i]<mn)mn=prices[i]; if(prices[i]>mx)mx=prices[i]; }
        float range=mx-mn; if(range<1)range=1;
        for(int i=1;i<priceCount;i++){
          int x0=gx+(i-1)*gw/priceCount, y0=gy+gh-1-(int)((prices[i-1]-mn)/range*(gh-2));
          int x1=gx+i*gw/priceCount, y1=gy+gh-1-(int)((prices[i]-mn)/range*(gh-2));
          c.drawLine(x0,y0,x1,y1,TFT_WHITE);
        }
        c.setTextSize(tt::ts(h,1));
        snprintf(b,sizeof b,"%.0f",mx); c.setCursor(gx+2,gy+1); c.print(b);
        snprintf(b,sizeof b,"%.0f",mn); c.setCursor(gx+2,gy+gh-9); c.print(b);
      }
      int midY=h/2+(priceCount>2?4:0); c.drawLine(2,midY,w-3,midY,TFT_WHITE);
      c.setTextSize(tt::ts(h,2)); c.setCursor(4,midY+3); c.print("ETH");
      snprintf(b,sizeof b,"$%.0f",ethUsd); c.setCursor(56,midY+3); c.print(b);
      c.setTextSize(tt::ts(h,1)); snprintf(b,sizeof b,"EUR %.0f",ethEur); c.setCursor(56,midY+20); c.print(b);
      c.fillTriangle(w-14,8,w-9,3,w-4,8,TFT_WHITE);
      c.fillTriangle(w-14,midY+8,w-9,midY+13,w-4,midY+8,TFT_WHITE);
    });
    if(!px){ infoScreen(ctx,"Online","Out of memory",0); return; }
    previewAndSend(ctx, px, w, h, plid, hasColor); free(px);
  }
  void olWeather(Context& ctx, uint16_t w, uint16_t h, const uint8_t* plid, bool hasColor){
    static const char* CN[15]={"Paris","London","New York","Tokyo","Berlin","Madrid","Rome",
      "Amsterdam","Brussels","Geneva","Dubai","Sydney","Montreal","Seoul","Singapore"};
    static const float LA[15]={48.85,51.51,40.71,35.68,52.52,40.42,41.90,52.37,50.85,46.20,25.20,-33.87,45.50,37.57,1.35};
    static const float LO[15]={2.35,-0.13,-74.01,139.69,13.41,-3.70,12.50,4.90,4.35,6.15,55.27,151.21,-73.57,126.98,103.82};
    int ci = listPick(ctx, CN, 15, "Select City"); if(ci < 0) return;
    drawFetching(ctx, "Weather...");
    char url[128]; snprintf(url,sizeof url,"https://api.open-meteo.com/v1/forecast?latitude=%.2f&longitude=%.2f&current_weather=true",LA[ci],LO[ci]);
    String j = onlineGet(url); if(j.length()==0){ infoScreen(ctx,"Online","HTTP failed",0); return; }
    float temp=tt::jNumIn(j,"current_weather","temperature"), wind=tt::jNumIn(j,"current_weather","windspeed");
    int wcode=(int)tt::jNumIn(j,"current_weather","weathercode"), isDay=(int)tt::jNumIn(j,"current_weather","is_day");
    const char* cityName=CN[ci];
    uint8_t* px = tt::renderCanvas(w, h, [&](M5Canvas& c){
      c.drawRect(0,0,w,h,TFT_WHITE); int iconSz=h/3; weatherIcon(c,4,4,iconSz,wcode);
      c.setTextSize(tt::ts(h,2)); c.setCursor(iconSz+8,6); c.print(cityName);
      c.setTextSize(tt::ts(h,4)); char b[16]; snprintf(b,sizeof b,"%.1f",temp);
      int tx=(w-(int)strlen(b)*24)/2; c.setCursor(tx>4?tx:4,h/2-20); c.print(b);
      c.setTextSize(tt::ts(h,1)); c.setCursor(tx+(int)strlen(b)*24+2,h/2-18); c.print("C");
      c.setTextSize(tt::ts(h,1)); snprintf(b,sizeof b,"Wind: %.0f km/h",wind);
      c.setCursor(4,h-24); c.print(b); c.setCursor(w/2,h-24); c.print(isDay?"Day":"Night");
    });
    if(!px){ infoScreen(ctx,"Online","Out of memory",0); return; }
    previewAndSend(ctx, px, w, h, plid, hasColor); free(px);
  }
  void olClock(Context& ctx, uint16_t w, uint16_t h, const uint8_t* plid, bool hasColor){
    drawFetching(ctx, "Fetching time...");
    String j = onlineGet("https://timeapi.io/api/time/current/zone?timeZone=Europe/Paris");
    if(j.length()==0){ infoScreen(ctx,"Online","HTTP failed",0); return; }
    int hour=(int)tt::jNum(j,"hour"), minute=(int)tt::jNum(j,"minute");
    int day=(int)tt::jNum(j,"day"), month=(int)tt::jNum(j,"month"), year=(int)tt::jNum(j,"year");
    String dow=tt::jStr(j,"dayOfWeek");
    uint8_t* px = tt::renderCanvas(w, h, [&](M5Canvas& c){
      c.fillSprite(TFT_WHITE); c.setTextColor(TFT_BLACK,TFT_WHITE); c.drawRect(0,0,w,h,TFT_BLACK);
      c.setTextSize(tt::ts(h,5)); char tb[8]; snprintf(tb,sizeof tb,"%02d:%02d",hour,minute);
      int tw=(int)strlen(tb)*30; c.setCursor((w-tw)/2,h/2-30); c.print(tb);
      c.setTextSize(tt::ts(h,2)); int dw=dow.length()*12; c.setCursor((w-dw)/2,h/2+8); c.print(dow);
      char db[12]; snprintf(db,sizeof db,"%02d/%02d/%04d",day,month,year);
      c.setTextSize(tt::ts(h,1)); c.setCursor((w-(int)strlen(db)*6)/2,h-16); c.print(db);
    });
    if(!px){ infoScreen(ctx,"Online","Out of memory",0); return; }
    // Invert only the 0xFE-packed 1-bit payload, preserving the px[0] tag byte.
    // renderCanvas returns packedSize+1 bytes, not w*h bytes (packed since V2).
    size_t packedSize=((size_t)w*h+7)/8; for(size_t i=0;i<packedSize;i++) px[1+i]=~px[1+i];   // invert for e-ink
    previewAndSend(ctx, px, w, h, plid, hasColor); free(px);
  }
  void olQuote(Context& ctx, uint16_t w, uint16_t h, const uint8_t* plid, bool hasColor){
    drawFetching(ctx, "Fetching quote...");
    String j = onlineGet("https://zenquotes.io/api/random");
    if(j.length()==0){ infoScreen(ctx,"Online","HTTP failed",0); return; }
    String quote=tt::jStr(j,"q"), author=tt::jStr(j,"a");
    uint8_t qSize = (w>=296)?2:1;
    uint8_t* px = tt::renderCanvas(w, h, [&](M5Canvas& c){
      c.drawRect(0,0,w,h,TFT_WHITE); c.setTextSize(qSize); c.setTextWrap(true,true);
      c.setCursor(6,6); c.print("\""); c.print(quote); c.print("\"");
      c.setTextSize(1); c.setCursor(w/2,h-12); c.print("- "); c.print(author);
    });
    if(!px){ infoScreen(ctx,"Online","Out of memory",0); return; }
    previewAndSend(ctx, px, w, h, plid, hasColor); free(px);
  }
  void olFact(Context& ctx, uint16_t w, uint16_t h, const uint8_t* plid, bool hasColor){
    drawFetching(ctx, "Fetching fact...");
    String j = onlineGet("https://uselessfacts.jsph.pl/api/v2/facts/random");
    if(j.length()==0){ infoScreen(ctx,"Online","HTTP failed",0); return; }
    String fact=tt::jStr(j,"text");
    uint8_t* px = tt::renderCanvas(w, h, [&](M5Canvas& c){
      c.drawRect(0,0,w,h,TFT_WHITE); c.setTextSize(2);
      c.fillCircle(14,14,9,TFT_WHITE); c.setTextColor(TFT_BLACK); c.setCursor(9,5); c.print("!");
      c.setTextColor(TFT_WHITE,TFT_BLACK); c.setCursor(28,4); c.print("Did you know?");
      c.drawLine(2,28,w-3,28,TFT_WHITE); c.setTextSize(1); c.setTextWrap(true,true);
      c.setCursor(6,34); c.print(fact);
    });
    if(!px){ infoScreen(ctx,"Online","Out of memory",0); return; }
    previewAndSend(ctx, px, w, h, plid, hasColor); free(px);
  }
  void olIss(Context& ctx, uint16_t w, uint16_t h, const uint8_t* plid, bool hasColor){
    drawFetching(ctx, "Fetching ISS...");
    String j = onlineGet("https://api.wheretheiss.at/v1/satellites/25544");
    if(j.length()==0){ infoScreen(ctx,"Online","HTTP failed",0); return; }
    float lat=tt::jNum(j,"latitude"), lon=tt::jNum(j,"longitude"), alt=tt::jNum(j,"altitude"), vel=tt::jNum(j,"velocity");
    String vis=tt::jStr(j,"visibility");
    int mapH=h-28, mapW=w-4;
    uint8_t* mapPixels=nullptr; int mW=0,mH=0;
    fs::File mf = storage().open("/evil/esl/worldmap.bmp", "r", false);
    if(mf){
      uint8_t hdr[54];
      if(mf.read(hdr,54)==54 && hdr[0]=='B' && hdr[1]=='M'){
        mW=*(int32_t*)&hdr[18]; mH=abs(*(int32_t*)&hdr[22]); bool bu=(*(int32_t*)&hdr[22])>0;
        uint16_t bpp=*(uint16_t*)&hdr[28]; uint32_t doff=*(uint32_t*)&hdr[10];
        if(mW>0 && mH>0 && (size_t)mW*mH < 200000){
          mapPixels=(uint8_t*)calloc((size_t)mW*mH,1);
          if(mapPixels){
            int rb=((mW*bpp/8)+3)&~3; uint8_t* row=(uint8_t*)malloc(rb);
            if(row){ for(int r=0;r<mH;r++){ int sr=bu?(mH-1-r):r; mf.seek(doff+(uint32_t)sr*rb); mf.read(row,rb);
              for(int cc=0;cc<mW;cc++){ uint8_t lum=0;
                if(bpp==1) lum=(row[cc/8]&(0x80>>(cc%8)))?255:0;
                else if(bpp==8) lum=row[cc];
                else if(bpp==24) lum=(row[cc*3+2]*77+row[cc*3+1]*150+row[cc*3]*29)>>8;
                if(lum>128) mapPixels[r*mW+cc]=1; } } free(row); }
          }
        }
      }
      mf.close();
    }
    uint8_t* px = tt::renderCanvas(w, h, [&](M5Canvas& c){
      c.drawRect(0,0,w,h,TFT_WHITE); c.drawRect(1,1,w-2,mapH+2,TFT_WHITE);
      if(mapPixels && mW>0 && mH>0){
        for(int py=0;py<mapH;py++) for(int pxx=0;pxx<mapW;pxx++){
          int sx=pxx*mW/mapW, sy=py*mH/mapH;
          if(sx<mW && sy<mH && mapPixels[sy*mW+sx]) c.drawPixel(2+pxx,2+py,TFT_WHITE); }
      }
      int issX=2+(int)((lon+180.0)/360.0*mapW), issY=2+(int)((90.0-lat)/180.0*mapH);
      c.fillCircle(issX,issY,3,TFT_WHITE); c.drawCircle(issX,issY,5,TFT_WHITE);
      c.drawLine(issX-7,issY,issX+7,issY,TFT_WHITE);
      c.setTextSize(1); int iy=mapH+4; char b[42];
      snprintf(b,sizeof b,"Alt:%.0fkm Spd:%.0fkm/h",alt,vel); c.setCursor(3,iy); c.print(b);
      snprintf(b,sizeof b,"%.1f,%.1f %s",lat,lon,vis.c_str()); c.setCursor(3,iy+10); c.print(b);
    });
    free(mapPixels);
    if(!px){ infoScreen(ctx,"Online","Out of memory",0); return; }
    previewAndSend(ctx, px, w, h, plid, hasColor); free(px);
  }
  void olGithub(Context& ctx, uint16_t w, uint16_t h, const uint8_t* plid, bool hasColor){
    String user = enterText(ctx, "GitHub username"); if(user.length()==0) return;
    drawFetching(ctx, "Fetching profile...");
    String j = onlineGet((String("https://api.github.com/users/")+user).c_str());
    if(j.length()==0){ infoScreen(ctx,"Online","HTTP failed",0); return; }
    String name=tt::jStr(j,"name"); if(name.length()==0||name=="null") name=user;
    String bio=tt::jStr(j,"bio"); if(bio=="null") bio="";
    String login=tt::jStr(j,"login"); if(login.length()==0) login=user;
    int followers=(int)tt::jNum(j,"followers"), repos=(int)tt::jNum(j,"public_repos"), contribs=0;
    String cj = onlineGet((String("https://github-contributions-api.jogruber.de/v4/")+user+"?y=last").c_str());
    if(cj.length()>0) contribs=(int)tt::jNumIn(cj,"total","lastYear");
    uint8_t* px = tt::renderCanvas(w, h, [&](M5Canvas& c){
      c.drawRect(0,0,w,h,TFT_WHITE);
      uint32_t hash=0; for(int i=0;i<(int)login.length();i++) hash=hash*31+login[i];
      int gridSz=5, cellW=h/2/gridSz, iconX=4, iconY=4;
      for(int gy=0;gy<gridSz;gy++) for(int gx=0;gx<(gridSz+1)/2;gx++)
        if((hash>>((gy*3+gx)%24))&1){
          c.fillRect(iconX+gx*cellW,iconY+gy*cellW,cellW-1,cellW-1,TFT_WHITE);
          c.fillRect(iconX+(gridSz-1-gx)*cellW,iconY+gy*cellW,cellW-1,cellW-1,TFT_WHITE); }
      int tx=iconX+gridSz*cellW+6; c.setTextSize(2); c.setCursor(tx,4); c.print(name);
      c.setTextSize(1); c.setCursor(tx,22); c.print("@"); c.print(login);
      if(bio.length()>0){ c.setTextSize(1); c.setTextWrap(true,true); c.setCursor(tx,36); c.print(bio.substring(0,60)); }
      int infoY=h/2+4; c.drawLine(2,infoY-2,w-3,infoY-2,TFT_WHITE); c.setTextSize(1);
      char b[64]; snprintf(b,sizeof b,"Followers: %d  Repos: %d",followers,repos); c.setCursor(4,infoY); c.print(b);
      snprintf(b,sizeof b,"Contributions: %d (last year)",contribs); c.setCursor(4,infoY+12); c.print(b);
      int hx=4,hy=infoY+28,hw=w-8,hh=6; c.drawRect(hx,hy,hw,hh,TFT_WHITE);
      if(contribs>0){ int filled=contribs*hw/2000; if(filled>hw-2)filled=hw-2; if(filled<2)filled=2; c.fillRect(hx+1,hy+1,filled,hh-2,TFT_WHITE); }
    });
    if(!px){ infoScreen(ctx,"Online","Out of memory",0); return; }
    previewAndSend(ctx, px, w, h, plid, hasColor); free(px);
  }
  void olIdenticon(Context& ctx, uint16_t w, uint16_t h, const uint8_t* plid, bool hasColor){
    String seed = enterText(ctx, "Seed (name/word)"); if(seed.length()==0) return;
    uint32_t hash=5381; for(int i=0;i<(int)seed.length();i++) hash=hash*33+seed[i];
    uint8_t* px = tt::renderCanvas(w, h, [&](M5Canvas& c){
      c.drawRect(0,0,w,h,TFT_WHITE);
      int gridSz=8, cellW=(h-20)/gridSz, totalW=cellW*gridSz, offX=(w-totalW)/2, offY=4;
      for(int gy=0;gy<gridSz;gy++) for(int gx=0;gx<(gridSz+1)/2;gx++){
        uint32_t bit=(hash>>((gy*5+gx*3+7)%32))&1; bit^=((hash>>((gy*3+gx*7+13)%32))&1);
        if(bit){ c.fillRect(offX+gx*cellW,offY+gy*cellW,cellW-1,cellW-1,TFT_WHITE);
          c.fillRect(offX+(gridSz-1-gx)*cellW,offY+gy*cellW,cellW-1,cellW-1,TFT_WHITE); } }
      c.setTextSize(1); c.setCursor((w-(int)seed.length()*6)/2,h-14); c.print(seed);
    });
    if(!px){ infoScreen(ctx,"Online","Out of memory",0); return; }
    previewAndSend(ctx, px, w, h, plid, hasColor); free(px);
  }
  // V1 tt_online_content: barcode -> profile -> plugin menu -> run (WIFI around it).
  void onlineContent(Context& ctx){
    char bc[18]; if(!enterBarcode(ctx, bc)) return;
    onlineContentBc(ctx, bc);
  }
  void onlineContentBc(Context& ctx, const char* bc){
    uint8_t plid[4]; if(!tt::bcToPlid(bc, plid)){ infoScreen(ctx,"Online Content","Invalid barcode",0); return; }
    tt::Profile pr; tt::barcodeProfile(bc, &pr);
    uint16_t w = pr.w, h = pr.h;
    if(!w || !h){ infoScreen(ctx,"Online Content","Segment tag: no gfx",0); return; }
    bool hasColor = pr.known && pr.color != 0;
    static const char* NAMES[8]={"Crypto Ticker","Weather","Clock","ISS Tracker",
      "Random Quote","Fun Fact","GitHub Profile","Identicon"};
    int sel = listPick(ctx, NAMES, 8, "Online Content"); if(sel < 0) return;
    bool needWifi = (sel != 7);   // identicon is hash-only, no network
    if(needWifi && !onlineWifi(ctx)){ WiFi.disconnect(true); radio().release(); return; }
    switch(sel){
      case 0: olCrypto(ctx,w,h,plid,hasColor); break;
      case 1: olWeather(ctx,w,h,plid,hasColor); break;
      case 2: olClock(ctx,w,h,plid,hasColor); break;
      case 3: olIss(ctx,w,h,plid,hasColor); break;
      case 4: olQuote(ctx,w,h,plid,hasColor); break;
      case 5: olFact(ctx,w,h,plid,hasColor); break;
      case 6: olGithub(ctx,w,h,plid,hasColor); break;
      case 7: olIdenticon(ctx,w,h,plid,hasColor); break;
    }
    WiFi.disconnect(true); radio().release();   // always free WIFI after
  }

  // V1 tt_choose_text: pick an existing preset OR type new text.
  String chooseText(Context& ctx) {
    std::vector<String> names, texts;
    storage().forEachLine("/evil/esl/presets.txt", [&](const String& line){
      int sep = line.indexOf('|'); if (sep < 1) return true;
      names.push_back(line.substring(0, sep)); texts.push_back(line.substring(sep + 1)); return true; });
    if (names.empty()) return enterText(ctx, "Text for ESL");
    std::vector<const char*> opts; opts.push_back("New text...");
    for (auto& n : names) opts.push_back(n.c_str());
    int sel = listPick(ctx, opts.data(), (int)opts.size(), "Choose Text");
    if (sel < 0) return String("");
    if (sel == 0) return enterText(ctx, "Text for ESL");
    return texts[sel - 1];
  }

  void pushText(Context& ctx) {
    char bc[18];
    if (!enterBarcode(ctx, bc)) return;
    String text = chooseText(ctx);
    if (text.length() == 0) return;
    configAndSendText(ctx, bc, text);
  }

  // Push Text ALL (V1 tt_push_text_all): broadcast-wake then iterate ALL saved
  // tags with one config (Page/Size/Invert) and fast-TX per tag.
  void pushTextAll(Context& ctx) {
    if (targets_.empty()) { infoScreen(ctx, "Push Text ALL", "No saved tags", 0); return; }
    String text = enterText(ctx, "Text for ALL");
    if (text.length() == 0) return;
    int sz = 2; int page = page_;
    std::vector<LabItem> it;
    it.push_back({[&]{ return String("Page: ") + page; }, [&](int d){ page = (page + d + 8) % 8; }, false, nullptr});
    it.push_back({[&]{ return String("Size: ") + sz; }, [&](int d){ sz = (d > 0) ? (sz >= 5 ? 5 : sz + 1) : (sz <= 1 ? 1 : sz - 1); }, false, nullptr});
    it.push_back({[&]{ return String("Invert: ") + (invert_ ? "ON" : "OFF"); }, [&](int){ invert_ = !invert_; }, false, nullptr});
    it.push_back({[]{ return String(">> SEND TO ALL <<"); }, nullptr, true, [&]{
      // broadcast wake (V1 tt_broadcast_wake: ping on plid 0)
      const uint8_t zero[4] = {0}; uint8_t pb[tt::MAX_FRAME]; size_t pl = tt::makePing(pb, zero);
      irBurst(pb, pl, 200); tt::s_stop = false;   // V1 tt_broadcast_wake
      int ok = 0, fail = 0; Display& d = ctx.display; Input* in = board().input;
      for (int i = 0; i < (int)targets_.size() && !tt::s_stop; i++) {
        uint8_t plid[4]; if (!tt::bcToPlid(targets_[i].barcode, plid)) { fail++; continue; }
        tt::Profile pr; tt::barcodeProfile(targets_[i].barcode, &pr);
        uint16_t tw = pr.w, th = pr.h; if (!tw || !th) { fail++; continue; }
        bool hc = pr.known && pr.color != 0;
        d.clear(color::Black); d.fillRect(0, 0, d.width(), 18, theme().taskbarBg);
        d.setText(theme().taskbarText, theme().taskbarBg, 1.5f);
        char l[32]; snprintf(l, sizeof(l), "ALL %d/%d", i + 1, (int)targets_.size()); d.text(5, 3, l);
        d.setText(color::White, color::Black, 1.5f);
        d.text(5, 25, targets_[i].name[0] ? targets_[i].name : targets_[i].barcode); d.flush();
        uint8_t* px = tt::renderText(text.c_str(), tw, th, (uint8_t)sz, invert_, 0, 0);
        if (!px) { fail++; continue; }
        if (streamImageQuiet(plid, px, tw, th, (uint8_t)page, 15, hc, compMode_)) ok++; else fail++;
        free(px);
        in->update(); if (in->next() == Nav::BACK) tt::s_stop = true;
      }
      char msg[32]; snprintf(msg, sizeof(msg), "%d OK, %d fail", ok, fail);
      infoScreen(ctx, "Push Text ALL", msg, 0); }});
    char ttl[40]; snprintf(ttl, sizeof(ttl), "Text ALL (%d tags)", (int)targets_.size());
    labMenu(ctx, it, ttl);
  }

  // Scan /evil/esl for *.bmp and let the user pick one (V1 tt_push_image scan).
  String pickBmp(Context& ctx) {
    std::vector<String> files;
    fs::File dir = storage().open("/evil/esl", "r");
    if (dir) {
      fs::File f;
      while ((f = dir.openNextFile())) {
        String n = f.name();
        if (!f.isDirectory() && (n.endsWith(".bmp") || n.endsWith(".BMP")))
          files.push_back(n.startsWith("/") ? n : (String("/evil/esl/") + n));
        f.close();
        if (files.size() >= 100) break;
      }
      dir.close();
    }
    if (files.empty()) { infoScreen(ctx, "Push Image", "No BMP on SD", "put .bmp in /evil/esl"); return String(""); }
    std::vector<String> shown; std::vector<const char*> labels;
    for (auto& p : files) { String s = p; if (s.startsWith("/evil/esl/")) s = s.substring(10); shown.push_back(s); }
    for (auto& s : shown) labels.push_back(s.c_str());
    int sel = listPick(ctx, labels.data(), (int)labels.size(), "Select BMP");
    if (sel < 0) return String("");
    return files[sel];
  }
  // Decode a BMP (1/8/24bpp) scaled+centered to w*h into a packed 1bpp 0xFE buffer
  // (V1 tt_push_image loader). Caller frees. Dual-plane B/W/R (0xFD) is not
  // produced here - mono + color-clear only.
  uint8_t* loadBmpScaled(const String& path, uint16_t w, uint16_t h) {
    fs::File f = storage().open(path.c_str(), "r", false);
    if (!f) return nullptr;
    uint8_t hdr[54];
    if (f.read(hdr, 54) != 54 || hdr[0] != 'B' || hdr[1] != 'M') { f.close(); return nullptr; }
    int32_t bmpW = *(int32_t*)&hdr[18]; int32_t bmpH = *(int32_t*)&hdr[22];
    uint16_t bpp = *(uint16_t*)&hdr[28]; uint32_t doff = *(uint32_t*)&hdr[10];
    bool bottomUp = (bmpH > 0); if (bmpH < 0) bmpH = -bmpH;
    if (bmpW <= 0 || bmpH <= 0 || bmpW > 8192 || bmpH > 8192) { f.close(); return nullptr; }   // bound dims: bmpW*bpp must not overflow int32 -> tiny rowBytes -> OOB row reads
    size_t pc = (size_t)w * h, packed = (pc + 7) / 8;
    uint8_t* pixels = (uint8_t*)calloc(packed + 1, 1); if (!pixels) { f.close(); return nullptr; }
    pixels[0] = 0xFE;
    int rowBytes = ((bmpW * bpp / 8) + 3) & ~3;
    uint8_t* row = (uint8_t*)malloc(rowBytes); if (!row) { free(pixels); f.close(); return nullptr; }
    float scaleW = (float)w / bmpW, scaleH = (float)h / bmpH; float scale = (scaleW < scaleH) ? scaleW : scaleH;
    int dstW = (int)(bmpW * scale), dstH = (int)(bmpH * scale);
    int offX = (w - dstW) / 2, offY = (h - dstH) / 2;
    for (int dy = 0; dy < dstH; dy++) {
      int srcY = (int)(dy / scale); if (srcY >= bmpH) srcY = bmpH - 1;
      int fileRow = bottomUp ? (bmpH - 1 - srcY) : srcY;
      f.seek(doff + (uint32_t)fileRow * rowBytes); f.read(row, rowBytes);
      for (int dx = 0; dx < dstW; dx++) {
        int srcX = (int)(dx / scale); if (srcX >= bmpW) srcX = bmpW - 1;
        int ppx = offX + dx, ppy = offY + dy;
        if (ppx < 0 || ppx >= w || ppy < 0 || ppy >= h) continue;
        size_t idx = (size_t)ppy * w + ppx; uint8_t lum = 0;
        if (bpp == 24) lum = (row[srcX*3+2]*77 + row[srcX*3+1]*150 + row[srcX*3]*29) >> 8;
        else if (bpp == 1) lum = (row[srcX/8] & (0x80 >> (srcX%8))) ? 255 : 0;
        else if (bpp == 8) lum = row[srcX];
        if (lum < 128) pixels[1 + idx/8] |= (1 << (7 - (idx%8)));
      }
    }
    free(row); f.close(); return pixels;
  }
  // V1 tt_push_image_all scaling: cover/crop, top-left anchored (fills the tag, crops
  // overflow) - distinct from loadBmpScaled's centered contain. Used by Push Image ALL
  // for byte-faithful V1 batch rendering. Mono 0xFE (V1 ALL was mono-only).
  uint8_t* loadBmpCrop(const String& path, uint16_t w, uint16_t h) {
    fs::File f = storage().open(path.c_str(), "r", false);
    if (!f) return nullptr;
    uint8_t hdr[54];
    if (f.read(hdr, 54) != 54 || hdr[0] != 'B' || hdr[1] != 'M') { f.close(); return nullptr; }
    int32_t bmpW = *(int32_t*)&hdr[18]; int32_t bmpH = *(int32_t*)&hdr[22];
    uint16_t bpp = *(uint16_t*)&hdr[28]; uint32_t doff = *(uint32_t*)&hdr[10];
    bool bottomUp = (bmpH > 0); if (bmpH < 0) bmpH = -bmpH;
    if (bmpW <= 0 || bmpH <= 0 || bmpW > 8192 || bmpH > 8192) { f.close(); return nullptr; }   // bound dims: bmpW*bpp must not overflow int32 -> tiny rowBytes -> OOB row reads
    size_t pc = (size_t)w * h, packed = (pc + 7) / 8;
    uint8_t* pixels = (uint8_t*)calloc(packed + 1, 1); if (!pixels) { f.close(); return nullptr; }
    pixels[0] = 0xFE;
    int rowBytes = ((bmpW * bpp / 8) + 3) & ~3;
    uint8_t* row = (uint8_t*)malloc(rowBytes); if (!row) { free(pixels); f.close(); return nullptr; }
    float scaleW = (float)bmpW / w, scaleH = (float)bmpH / h; float scale = (scaleW < scaleH) ? scaleW : scaleH;  // V1 cover: min(bmpW/tw, bmpH/th)
    for (int dy = 0; dy < h; dy++) {
      int srcY = (int)(dy * scale); if (srcY >= bmpH) srcY = bmpH - 1;
      int fileRow = bottomUp ? (bmpH - 1 - srcY) : srcY;
      f.seek(doff + (uint32_t)fileRow * rowBytes); f.read(row, rowBytes);
      for (int dx = 0; dx < w; dx++) {
        int srcX = (int)(dx * scale); if (srcX >= bmpW) srcX = bmpW - 1;   // top-left anchored (no centering)
        size_t idx = (size_t)dy * w + dx; uint8_t lum = 0;
        if (bpp == 24) lum = (row[srcX*3+2]*77 + row[srcX*3+1]*150 + row[srcX*3]*29) >> 8;
        else if (bpp == 1) lum = (row[srcX/8] & (0x80 >> (srcX%8))) ? 255 : 0;
        else if (bpp == 8) lum = row[srcX];
        if (lum < 128) pixels[1 + idx/8] |= (1 << (7 - (idx%8)));
      }
    }
    free(row); f.close(); return pixels;
  }
  // Dual-plane B/W/R loader (V1 tt_push_image colour): 0xFD [black_packed][red_packed],
  // red extracted from 24bpp via isRed=(r>150 && g<100 && b<100); black = dark & !red.
  uint8_t* loadBmpColor(const String& path, uint16_t w, uint16_t h, bool invert) {
    fs::File f = storage().open(path.c_str(), "r", false);
    if (!f) return nullptr;
    uint8_t hdr[54];
    if (f.read(hdr, 54) != 54 || hdr[0] != 'B' || hdr[1] != 'M') { f.close(); return nullptr; }
    int32_t bmpW = *(int32_t*)&hdr[18]; int32_t bmpH = *(int32_t*)&hdr[22];
    uint16_t bpp = *(uint16_t*)&hdr[28]; uint32_t doff = *(uint32_t*)&hdr[10];
    bool bottomUp = (bmpH > 0); if (bmpH < 0) bmpH = -bmpH;
    if (bmpW <= 0 || bmpH <= 0 || bmpW > 8192 || bmpH > 8192) { f.close(); return nullptr; }   // bound dims: bmpW*bpp must not overflow int32 -> tiny rowBytes -> OOB row reads
    size_t pc = (size_t)w * h, packed = (pc + 7) / 8;
    uint8_t* px = (uint8_t*)calloc(packed * 2 + 1, 1); if (!px) { f.close(); return nullptr; }
    px[0] = 0xFD; uint8_t* p1 = px + 1; uint8_t* p2 = px + 1 + packed;
    memset(p1, 0xFF, packed); memset(p2, 0xFF, packed);   // 1 = white background in BOTH planes; clear bits for ink
    int rowBytes = ((bmpW * bpp / 8) + 3) & ~3;
    uint8_t* row = (uint8_t*)malloc(rowBytes); if (!row) { free(px); f.close(); return nullptr; }
    float scaleW = (float)w / bmpW, scaleH = (float)h / bmpH; float scale = (scaleW < scaleH) ? scaleW : scaleH;
    int dstW = (int)(bmpW * scale), dstH = (int)(bmpH * scale);
    int offX = (w - dstW) / 2, offY = (h - dstH) / 2;
    for (int dy = 0; dy < dstH; dy++) {
      int srcY = (int)(dy / scale); if (srcY >= bmpH) srcY = bmpH - 1;
      int fileRow = bottomUp ? (bmpH - 1 - srcY) : srcY;
      f.seek(doff + (uint32_t)fileRow * rowBytes); f.read(row, rowBytes);
      for (int dx = 0; dx < dstW; dx++) {
        int srcX = (int)(dx / scale); if (srcX >= bmpW) srcX = bmpW - 1;
        int ppx = offX + dx, ppy = offY + dy; if (ppx < 0 || ppx >= w || ppy < 0 || ppy >= h) continue;
        size_t idx = (size_t)ppy * w + ppx; uint8_t r = 0, g = 0, b = 0, lum = 0;
        if (bpp == 24) { b = row[srcX*3]; g = row[srcX*3+1]; r = row[srcX*3+2]; lum = (r*77 + g*150 + b*29) >> 8; }
        else if (bpp == 1) lum = (row[srcX/8] & (0x80 >> (srcX%8))) ? 255 : 0;
        else if (bpp == 8) lum = row[srcX];
        bool isRed = (r > 150 && g < 100 && b < 100);
        // imgInvert=true is the NORMAL state (menu shows "Invert: OFF") and must render un-inverted,
        // matching the mono path; only the "ON" state (invert=false here) flips black<->white. Red
        // is unaffected by invert.
        bool dark  = (lum < 128); if (!invert) dark = !dark;
        if (isRed)     p2[idx/8] &= ~(1 << (7 - (idx%8)));     // 0 = red ink
        else if (dark) p1[idx/8] &= ~(1 << (7 - (idx%8)));     // 0 = black ink
      }
    }
    free(row); f.close(); return px;
  }
  // Push Image (V1 tt_push_image): BMP decode + config (Page, Invert, Compress) + Preview.
  void pushImage(Context& ctx) {
    char bc[18];
    if (!enterBarcode(ctx, bc)) return;
    pushImageBc(ctx, bc);
  }
  void pushImageBc(Context& ctx, const char* bc) {
    uint8_t plid[4];
    if (!tt::bcToPlid(bc, plid)) { infoScreen(ctx, "Push Image", "Invalid barcode", 0); return; }
    tt::Profile pr; tt::barcodeProfile(bc, &pr);
    uint16_t w = pr.w, h = pr.h;
    if (!w || !h) { infoScreen(ctx, "Push Image", "Segment tag: no gfx", 0); return; }
    bool hasColor = pr.known && pr.color != 0;
    String path = pickBmp(ctx); if (path.length() == 0) return;
    uint8_t* pixels = loadBmpScaled(path, w, h);
    if (!pixels) { infoScreen(ctx, "Push Image", "BMP load failed", 0); return; }
    size_t pc = (size_t)w * h, pbytes = (pc + 7) / 8;
    bool imgInvert = true; bool useColor = hasColor; int page = page_;
    std::vector<LabItem> it;
    it.push_back({[&]{ return String("Page: ") + page; }, [&](int d){ page = (page + d + 8) % 8; }, false, nullptr});
    it.push_back({[&]{ return String("Invert: ") + (imgInvert ? "OFF" : "ON"); }, [&](int){ imgInvert = !imgInvert; }, false, nullptr});
    if (hasColor) it.push_back({[&]{ return String("Color: ") + (useColor ? "B/W/R" : "B/W"); }, [&](int){ useColor = !useColor; }, false, nullptr});  // V1 colour toggle
    it.push_back({[&]{ return String("Compress: ") + (compMode_ == tt::COMP_AUTO ? "Auto" : compMode_ == tt::COMP_RAW ? "Raw" : "RLE"); }, [&](int d){ compMode_ = (uint8_t)((compMode_ + d + 3) % 3); }, false, nullptr});
    it.push_back({[]{ return String("Preview"); }, nullptr, true, [&]{
      if (useColor) {   // B/W/R: preview the dual-plane buffer so red+black actually show
        uint8_t* cp = loadBmpColor(path, w, h, imgInvert);
        if (cp) { previewScaled(ctx, cp, w, h, "Preview"); free(cp); }
        return;
      }
      uint8_t* pv = (uint8_t*)malloc(pbytes + 1); if (!pv) return; pv[0] = 0xFE;
      if (imgInvert) { for (size_t i = 0; i < pbytes; i++) pv[1+i] = ~pixels[1+i]; } else memcpy(pv+1, pixels+1, pbytes);
      previewScaled(ctx, pv, w, h, "Preview"); free(pv); }});
    it.push_back({[]{ return String(">> SEND <<"); }, nullptr, true, [&]{
      if (useColor) {   // B/W/R: load the 0xFD dual-plane (invert applies to the black/white decision)
        uint8_t* cp = loadBmpColor(path, w, h, imgInvert);
        if (!cp) { infoScreen(ctx, "Push Image", "Color load err", 0); return; }
        bool ok = streamImage(ctx, plid, cp, w, h, (uint8_t)page, wakeReps_, false, compMode_, "Push Image");
        free(cp); if (!ok) infoScreen(ctx, "Push Image", "Encode err", 0); return;
      }
      if (imgInvert) { for (size_t i = 0; i < pbytes; i++) pixels[1+i] = ~pixels[1+i]; }
      bool ok = streamImage(ctx, plid, pixels, w, h, (uint8_t)page, wakeReps_, hasColor, compMode_, "Push Image");
      if (imgInvert) { for (size_t i = 0; i < pbytes; i++) pixels[1+i] = ~pixels[1+i]; }
      if (!ok) infoScreen(ctx, "Push Image", "Encode err", 0); }});
    labMenu(ctx, it, "Push Image Config");
    free(pixels);
  }
  // Push Image ALL (V1 tt_push_image_all): one BMP to every saved tag.
  void pushImageAll(Context& ctx) {
    if (targets_.empty()) { infoScreen(ctx, "Push Image ALL", "No saved tags", 0); return; }
    String path = pickBmp(ctx); if (path.length() == 0) return;
    bool imgInvert = true; int page = page_;
    std::vector<LabItem> it;
    it.push_back({[&]{ return String("Page: ") + page; }, [&](int d){ page = (page + d + 8) % 8; }, false, nullptr});
    it.push_back({[&]{ return String("Invert: ") + (imgInvert ? "OFF" : "ON"); }, [&](int){ imgInvert = !imgInvert; }, false, nullptr});
    it.push_back({[]{ return String(">> SEND TO ALL <<"); }, nullptr, true, [&]{
      const uint8_t zero[4] = {0}; uint8_t pb[tt::MAX_FRAME]; size_t pl = tt::makePing(pb, zero);
      irBurst(pb, pl, 200); tt::s_stop = false;   // V1 tt_broadcast_wake
      int ok = 0, fail = 0; Display& d = ctx.display; Input* in = board().input;
      for (int i = 0; i < (int)targets_.size() && !tt::s_stop; i++) {
        uint8_t plid[4]; if (!tt::bcToPlid(targets_[i].barcode, plid)) { fail++; continue; }
        tt::Profile pr; tt::barcodeProfile(targets_[i].barcode, &pr);
        uint16_t tw = pr.known ? pr.w : 208, th = pr.known ? pr.h : 112; if (!tw || !th) { fail++; continue; }
        bool hc = pr.known && pr.color != 0;
        d.clear(color::Black); d.fillRect(0, 0, d.width(), 18, theme().taskbarBg);
        d.setText(theme().taskbarText, theme().taskbarBg, 1.5f);
        char l[32]; snprintf(l, sizeof(l), "ALL %d/%d", i + 1, (int)targets_.size()); d.text(5, 3, l);
        d.setText(color::White, color::Black, 1.5f);
        d.text(5, 25, targets_[i].name[0] ? targets_[i].name : targets_[i].barcode); d.flush();
        uint8_t* px = loadBmpCrop(path, tw, th); if (!px) { fail++; continue; }   // V1 ALL = cover/crop, top-left
        size_t pbytes = ((size_t)tw * th + 7) / 8;
        if (imgInvert) for (size_t j = 0; j < pbytes; j++) px[1+j] = ~px[1+j];
        if (streamImageQuiet(plid, px, tw, th, (uint8_t)page, 15, hc, compMode_)) ok++; else fail++;
        free(px);
        in->update(); if (in->next() == Nav::BACK) tt::s_stop = true;
      }
      char msg[32]; snprintf(msg, sizeof(msg), "%d OK, %d fail", ok, fail);
      infoScreen(ctx, "Push Image ALL", msg, 0); }});
    labMenu(ctx, it, "Image ALL");
  }

  // Text Presets (V1 tt_presets_menu): list + "+ New Preset"; selecting a preset
  // shows its text + Delete (no push-to-tag here - pushing is via Push Text's
  // preset picker). Caps name 23 / text 512 chars (V1 TtPreset).
  void textPresets(Context& ctx) {
    for (;;) {
      std::vector<String> names, texts;
      storage().forEachLine("/evil/esl/presets.txt", [&](const String& line) {
        int sep = line.indexOf('|'); if (sep < 1) return true;
        names.push_back(line.substring(0, sep)); texts.push_back(line.substring(sep + 1));
        return true;
      });
      std::vector<String> labels; for (auto& n : names) labels.push_back(n);
      labels.push_back("+ New Preset");
      std::vector<const char*> lp; for (auto& l : labels) lp.push_back(l.c_str());
      char title[28]; snprintf(title, sizeof(title), "Presets (%d)", (int)names.size());
      int sel = listPick(ctx, lp.data(), (int)lp.size(), title);
      if (sel < 0) return;
      if (sel < (int)names.size()) {
        String pname = names[sel], ptext = texts[sel]; int idx = sel;
        std::vector<LabItem> acts;
        acts.push_back({[ptext]{ return String("Text: ") + ptext; }, nullptr, false, nullptr});
        acts.push_back({[]{ return String("Delete"); }, nullptr, true, [&, idx]{
          if (idx < (int)names.size()) { names.erase(names.begin() + idx); texts.erase(texts.begin() + idx); savePresets(names, texts); infoScreen(ctx, "Presets", "Deleted", 0); } }});
        labMenu(ctx, acts, pname.c_str());
      } else {
        String nm = enterText(ctx, "Preset name"); if (nm.length() == 0) continue;
        String tx = enterText(ctx, "Preset text"); if (tx.length() == 0) continue;
        nm.replace("|", " "); if (nm.length() > 23) nm = nm.substring(0, 23); if (tx.length() > 512) tx = tx.substring(0, 512);
        names.push_back(nm); texts.push_back(tx); savePresets(names, texts);
        infoScreen(ctx, "Presets", "Preset saved!", 0);
      }
    }
  }
  void savePresets(std::vector<String>& names, std::vector<String>& texts) {
    String out; for (size_t i = 0; i < names.size(); i++) { out += names[i]; out += '|'; out += texts[i]; out += '\n'; }
    storage().writeText("/evil/esl/presets.txt", out);
  }

  int  sel_ = 0, scroll_ = 0;
  bool dirty_ = true, busy_ = false;
  uint8_t page_ = 0;
  char lastChar_ = 0;
  std::vector<tt::Target> targets_;
  // V1 persistent globals (tt_comp_mode / tt_data_repeats / tt_wake_repeats_val /
  // tt_store_key / tt_use_pp16 / tt_invert / tt_font_idx / tt_pos_x / tt_pos_y),
  // adjusted from the Settings menu and the Push Text config.
  uint8_t  compMode_ = tt::COMP_AUTO;
  uint8_t  dataReps_ = 3;
  uint16_t wakeReps_ = 250;
  uint16_t storeKey_ = 0x0000;
  bool     usePp16_ = true;
  bool     invert_ = true;
  uint8_t  fontIdx_ = 0;
  uint16_t posX_ = 0, posY_ = 0;
  String   lastBarcode_;
};

// ============================================================================
// Web API backend (faithful port of V1's standalone /tt helpers used by the
// captive-portal route cluster). V1's web handlers called display-free globals
// (tt_handle_serial / ttWebSendBmp / ttWebImage / ttAddTag / tt_get_*_json /
// tt_wifi_icon_* / tt_nfc_to_barcode). TagTinkerModule above moved all of that
// into Context-bound instance methods, which the portal handlers (no display,
// no instance) cannot call. So this block re-exposes the exact V1 behavior as
// free functions over the tt:: primitives already defined above (frame builders,
// IR engine, encodeImagePayload, renderText, barcodeProfile, bcToPlid) plus the
// SD stores. IR here is plain GPIO bit-bang, exactly as V1 ran it straight from
// the web task without the on-device menu being open.
//
// NOTE (deviation): V1's tt_comp_mode / tt_data_repeats / tt_wake_repeats_val /
// tt_page / tt_store_key / tt_use_pp16 were process-wide globals shared by the
// menu AND the web/serial API. In V2 the menu keeps its own TagTinkerModule
// members (compMode_/dataReps_/...). These web_* statics are the web API's own
// copy of those settings, seeded to the same V1 defaults; /tt/api/settings reads
// and writes these. (The on-device Settings menu and the web settings are thus
// independent instances in V2.)
// ============================================================================
namespace tt {

static uint8_t  web_comp     = COMP_AUTO;   // V1 tt_comp_mode   (default Auto)
static uint8_t  web_dataRep  = 3;           // V1 tt_data_repeats (default 3)
static uint16_t web_wakeRep  = 250;         // V1 tt_wake_repeats_val (default 250)
static uint8_t  web_page     = 1;           // V1 tt_page        (default 1)
static uint16_t web_storeKey = 0x0000;      // V1 tt_store_key
static bool     web_pp16     = true;        // V1 tt_use_pp16

static const char* TT_TARGETS_PATH = "/evil/esl/targets.txt";
static const char* TT_PRESETS_PATH = "/evil/esl/presets.txt";
static const char* TT_WEB_BMP_PATH = "/evil/esl/web_image.bmp";
static const int   TT_WEB_MAX_PRESETS = 16;  // V1 TT_MAX_PRESETS

// ---- display-free IR transmit (V1 tt_ir_transmit: pp4, no preamble) ----
static void webTx(const uint8_t* f, size_t len, uint16_t reps, uint8_t gap) {
  s_stop = false;
  for (uint32_t r = 0; r <= reps && !s_stop; r++) {
    portDISABLE_INTERRUPTS(); sendPp4(f, len); portENABLE_INTERRUPTS();
    uint32_t us = (uint32_t)gap * 500; if (us >= 1000) delay(us / 1000); else delayMicroseconds(us);
  }
  glow();
}
// pp16 sequence frame with the [00 00 00 40] preamble (mirrors
// TagTinkerModule::sendSeqFrame, which V2 always runs over pp16).
static void webSeqFrame(const uint8_t* f, size_t len, uint16_t reps, uint8_t gap) {
  uint8_t b[MAX_FRAME + 4];
  if (len > MAX_FRAME) len = MAX_FRAME;
  b[0] = 0x00; b[1] = 0x00; b[2] = 0x00; b[3] = 0x40; memcpy(b + 4, f, len);
  size_t tx = len + 4;
  for (uint32_t r = 0; r <= reps && !s_stop; r++) {
    portDISABLE_INTERRUPTS(); sendPp16(b, tx); portENABLE_INTERRUPTS();
    uint32_t us = (uint32_t)gap * 500; if (us >= 1000) delay(us / 1000); else delayMicroseconds(us);
  }
}
// ping -> param -> data[] -> refresh (mirrors streamImageQuiet / V1 tt_stream_image).
static bool webStreamImage(const uint8_t* plid, const uint8_t* pixels, uint16_t w, uint16_t h,
    uint8_t page, uint16_t wakeReps, bool colorClear, uint8_t comp) {
  ImagePayload pl;
  if (!encodeImagePayload(pixels, w, h, colorClear, comp, &pl)) return false;
  size_t frameCount = pl.byteCount / DATA_BYTES_PER_FRAME;
  uint8_t fbuf[MAX_FRAME]; s_stop = false;
  size_t flen = makeImagePing(fbuf, plid); webSeqFrame(fbuf, flen, wakeReps, 2);
  flen = makeImageParam(fbuf, plid, (uint16_t)pl.byteCount, pl.compType, page, w, h, 0, 0);
  webSeqFrame(fbuf, flen, 15, 1); delay(50);
  for (size_t fi = 0; fi < frameCount && !s_stop; fi++) {
    flen = makeImageData(fbuf, plid, (uint16_t)fi, &pl.data[fi * DATA_BYTES_PER_FRAME]);
    webSeqFrame(fbuf, flen, web_dataRep, 1);
  }
  if (!s_stop) { flen = makeRefresh(fbuf, plid); webSeqFrame(fbuf, flen, 20, 2); }
  glow();
  freeImagePayload(&pl);
  return true;
}
// LED wake+cmd (V1 tt_led_send): ping x160 then addressed LED x80, both pp4.
static void webLedSend(const uint8_t plid[4], uint8_t mode, uint16_t duration) {
  uint8_t pb[MAX_FRAME]; size_t pl = makePing(pb, plid);
  uint8_t pay[6] = {0x06, mode, 0x00, 0x00, (uint8_t)((duration >> 8) & 0xFF), (uint8_t)(duration & 0xFF)};
  uint8_t lb[MAX_FRAME]; size_t ll = makeAddressed(lb, plid, pay, 6);
  webTx(pb, pl, 160, 2); webTx(lb, ll, 80, 2);
}

// ---- SD tag store (V1 /evil/esl/targets.txt "barcode|name"; same file the
// TagTinkerModule loads on enter() and rewrites on every edit) ----
struct WebTag { String barcode; String name; };
static void webLoadTargets(std::vector<WebTag>& out) {
  out.clear();
  storage().forEachLine(TT_TARGETS_PATH, [&](const String& line) {
    int sep = line.indexOf('|'); if (sep < BC_LEN) return true;
    WebTag t; t.barcode = line.substring(0, BC_LEN);
    String nm = line.substring(sep + 1); nm.trim(); t.name = nm;
    if ((int)out.size() < MAX_TARGETS) out.push_back(t);
    return true;
  });
}
static void webSaveTargets(const std::vector<WebTag>& v) {
  String out; for (auto& t : v) { out += t.barcode; out += '|'; out += t.name; out += '\n'; }
  storage().writeText(TT_TARGETS_PATH, out);
}
static String webGetTagsJson() {                // V1 tt_get_tags_json
  std::vector<WebTag> v; webLoadTargets(v);
  String j = "[";
  for (size_t i = 0; i < v.size(); i++) {
    if (i) j += ",";
    Profile pr; barcodeProfile(v[i].barcode.c_str(), &pr);
    j += "{\"name\":\"" + v[i].name + "\",\"barcode\":\"" + v[i].barcode + "\"";
    if (pr.known) {
      j += ",\"model\":\"" + String(pr.name ? pr.name : "") + "\"";
      j += ",\"w\":" + String(pr.w) + ",\"h\":" + String(pr.h);
      j += ",\"color\":\"" + String(pr.color == 1 ? "red" : pr.color == 2 ? "yellow" : "mono") + "\"";
    }
    j += "}";
  }
  return j + "]";
}
static void webAddTag(const String& bc, const String& name) {   // V1 ttAddTag
  String n = name;
  if (n.length() == 0) { Profile pr; barcodeProfile(bc.c_str(), &pr); n = pr.known ? String(pr.name) : bc; }
  std::vector<WebTag> v; webLoadTargets(v);
  if ((int)v.size() >= MAX_TARGETS) return;
  WebTag t; t.barcode = bc; t.name = n; v.push_back(t); webSaveTargets(v);
}
static void webDeleteTag(const String& bc) {                    // V1 ttDeleteTag
  std::vector<WebTag> v; webLoadTargets(v);
  for (size_t i = 0; i < v.size(); i++) if (v[i].barcode == bc) { v.erase(v.begin() + i); webSaveTargets(v); return; }
}
static void webRenameTag(const String& bc, const String& name) {// V1 ttRenameTag
  std::vector<WebTag> v; webLoadTargets(v);
  for (auto& t : v) if (t.barcode == bc) { t.name = name; if (t.name.length() > 31) t.name = t.name.substring(0, 31); webSaveTargets(v); return; }
}

// ---- SD preset store (V1 /evil/esl/presets.txt "name|text") ----
struct WebPreset { String name, text; };
static void webLoadPresets(std::vector<WebPreset>& out) {
  out.clear();
  storage().forEachLine(TT_PRESETS_PATH, [&](const String& line) {
    int sep = line.indexOf('|'); if (sep < 1) return true;
    WebPreset p; p.name = line.substring(0, sep); p.text = line.substring(sep + 1); out.push_back(p);
    return true;
  });
}
static void webSavePresets(const std::vector<WebPreset>& v) {
  String out; for (auto& p : v) { out += p.name; out += '|'; out += p.text; out += '\n'; }
  storage().writeText(TT_PRESETS_PATH, out);
}
static String webGetPresetsJson() {             // V1 tt_get_presets_json
  std::vector<WebPreset> v; webLoadPresets(v);
  String j = "[";
  for (size_t i = 0; i < v.size(); i++) { if (i) j += ","; j += "{\"name\":\"" + v[i].name + "\",\"text\":\"" + v[i].text + "\"}"; }
  return j + "]";
}
static void webAddPreset(const String& nm, const String& tx) {  // V1 ttAddPreset/tt_preset_add
  std::vector<WebPreset> v; webLoadPresets(v);
  if ((int)v.size() >= TT_WEB_MAX_PRESETS) return;
  WebPreset p; p.name = nm.length() > 23 ? nm.substring(0, 23) : nm; p.text = tx.length() > 512 ? tx.substring(0, 512) : tx;
  v.push_back(p); webSavePresets(v);
}
static void webDeletePreset(int idx) {          // V1 ttDeletePreset/tt_preset_delete
  std::vector<WebPreset> v; webLoadPresets(v);
  if (idx >= 0 && idx < (int)v.size()) { v.erase(v.begin() + idx); webSavePresets(v); }
}

static String webGetSettingsJson() {            // V1 tt_get_settings_json
  char key[8]; snprintf(key, sizeof(key), "0x%04X", web_storeKey);
  return "{\"comp\":" + String(web_comp) + ",\"data_rep\":" + String(web_dataRep) +
         ",\"wake_rep\":" + String(web_wakeRep) + ",\"page\":" + String(web_page) +
         ",\"store_key\":\"" + String(key) + "\",\"pp16\":" + String(web_pp16 ? "true" : "false") + "}";
}

// NFC EPC -> 17-char barcode (V1 tt_nfc_to_barcode; same LUT/math as the module's
// nfcDecoder). Returns true + fills out17 on a valid, checksum-passing code.
static bool webNfcToBarcode(const char* nfc10, char* out17) {
  static const int8_t LUT[128] = {
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,35,-1,-1,
    28,24,30,38,58, 5,23, 6, 3,40,-1,-1,-1,-1,-1,-1,
    -1,20,15,54,16,44,46,63, 4,48,34,19,37, 0,26, 1,
     8,41,31, 2,45,55,60,12,11,57,33,-1,-1,-1,-1,50,
    -1,13,39, 9,43,18,29,52,59, 7,61,62,14,25,32,56,
    42,47,53,22,36,49,10,21,17,27,51,-1,-1,-1,-1,-1 };
  if (strlen(nfc10) != 10) return false;
  auto aidx = [&](char c) -> int { uint8_t u = (uint8_t)c; return u < 128 ? LUT[u] : -1; };
  for (int i = 0; i < 10; i++) if (aidx(nfc10[i]) < 0) return false;
  auto deco = [&](const char* ss, int len) -> uint32_t {
    uint32_t r = 0; for (int i = 0; i < len; i++) { int x = aidx(ss[len - 1 - i]); if (x < 0) return 0; r = r * 64 + (uint32_t)x; } return r; };
  uint32_t v1 = deco(nfc10 + 5, 5), v2 = deco(nfc10, 5);
  char raw[20]; snprintf(raw, sizeof(raw), "%09lu%09lu", (unsigned long)v1, (unsigned long)v2);
  int lc = (raw[0] - '0') * 10 + (raw[1] - '0'); if (lc > 25) return false;
  out17[0] = (char)(lc + 65); memcpy(out17 + 1, raw + 2, 16); out17[17] = '\0';
  if (out17[1] != '4') return false;
  int cs = 0; for (int i = 0; i < 16; i++) { char c = out17[i]; cs += (c >= 'a' && c <= 'z') ? (c - 32) : c; }
  return (cs % 10) == (out17[16] - '0');
}

// WiFi icon ON (V1 tt_wifi_icon_on): broadcast 0x06 {0x59,0,0,0,0x05} x100.
static void webWifiIconOn() {
  irInit();
  const uint8_t plid[4] = {0, 0, 0, 0};
  uint8_t pay[6] = {0x06, 0x59, 0x00, 0x00, 0x00, 0x05};
  uint8_t buf[MAX_FRAME]; size_t len = makeAddressed(buf, plid, pay, 6);
  webTx(buf, len, 100, 2);
}
// WiFi icon OFF all (V1 tt_wifi_icon_off_all): per saved tag, 3 waves of targeted
// ping x200 + 10x clear 0x06 {0x58,0,0,0,0x05} x50.
static void webWifiIconOffAll() {
  irInit();
  std::vector<WebTag> v; webLoadTargets(v);
  s_stop = false;
  for (size_t i = 0; i < v.size() && !s_stop; i++) {
    uint8_t plid[4]; if (!bcToPlid(v[i].barcode.c_str(), plid)) continue;
    uint8_t pb[MAX_FRAME]; size_t pl = makePing(pb, plid);
    uint8_t pay[6] = {0x06, 0x58, 0x00, 0x00, 0x00, 0x05};
    uint8_t clr[MAX_FRAME]; size_t cl = makeAddressed(clr, plid, pay, 6);
    for (int wave = 0; wave < 3; wave++) {
      webTx(pb, pl, 200, 2);
      for (int r = 0; r < 10; r++) webTx(clr, cl, 50, 2);
    }
  }
  glow();
}

// hex-image push (V1 ttWebImage): takes a caller-built pixel buffer (1-bit 0xFE
// packed or 1-byte/px) and streams it; frees the buffer like V1.
static void webImage(const String& bc, int imgW, int imgH, uint8_t* pixels, size_t pc, int page) {
  (void)pc;
  uint8_t plid[4];
  if (!bcToPlid(bc.c_str(), plid)) { free(pixels); return; }
  Profile pr; barcodeProfile(bc.c_str(), &pr);
  bool hc = pr.known && pr.color != 0;
  irInit();
  webStreamImage(plid, pixels, (uint16_t)imgW, (uint16_t)imgH, (uint8_t)page, 80, hc, web_comp);
  free(pixels);
}
// BMP-from-SD push (V1 ttWebSendBmp): decode + scale + center a 1/8/24bpp BMP into
// a packed 0xFE buffer sized to the tag profile, then stream it.
static void webSendBmp(const String& bc, const String& file, int pg) {
  uint8_t plid[4];
  if (!bcToPlid(bc.c_str(), plid)) return;
  Profile pr; barcodeProfile(bc.c_str(), &pr);
  uint16_t w = pr.known ? pr.w : 296, h = pr.known ? pr.h : 128;
  if (w == 0 || h == 0) return;                       // segment tag: no gfx
  bool hc = pr.known && pr.color != 0;
  fs::File f = storage().open(file.c_str(), "r", false);
  if (!f) return;
  uint8_t hdr[54];
  if (f.read(hdr, 54) != 54 || hdr[0] != 'B' || hdr[1] != 'M') { f.close(); return; }
  int32_t bmpW = *(int32_t*)&hdr[18]; int32_t bmpH = *(int32_t*)&hdr[22];
  uint16_t bpp = *(uint16_t*)&hdr[28]; uint32_t doff = *(uint32_t*)&hdr[10];
  bool bottomUp = (bmpH > 0); if (bmpH < 0) bmpH = -bmpH;
  if (bmpW <= 0 || bmpH <= 0 || bmpW > 8192 || bmpH > 8192) { f.close(); return; }   // bound dims (int32 overflow -> OOB row reads)
  size_t pc = (size_t)w * h, packed = (pc + 7) / 8;
  uint8_t* pixels = (uint8_t*)calloc(packed + 1, 1); if (!pixels) { f.close(); return; }
  pixels[0] = 0xFE;
  int rowBytes = ((bmpW * bpp / 8) + 3) & ~3;
  uint8_t* row = (uint8_t*)malloc(rowBytes); if (!row) { free(pixels); f.close(); return; }
  float scaleW = (float)w / bmpW, scaleH = (float)h / bmpH; float scale = (scaleW < scaleH) ? scaleW : scaleH;
  int dstW = (int)(bmpW * scale), dstH = (int)(bmpH * scale);
  int offX = (w - dstW) / 2, offY = (h - dstH) / 2;
  for (int dy = 0; dy < dstH; dy++) {
    int srcY = (int)(dy / scale); if (srcY >= bmpH) srcY = bmpH - 1;
    int fileRow = bottomUp ? (bmpH - 1 - srcY) : srcY;
    f.seek(doff + (uint32_t)fileRow * rowBytes); f.read(row, rowBytes);
    for (int dx = 0; dx < dstW; dx++) {
      int srcX = (int)(dx / scale); if (srcX >= bmpW) srcX = bmpW - 1;
      uint8_t lum = 0;
      if (bpp == 24) lum = (row[srcX*3+2]*77 + row[srcX*3+1]*150 + row[srcX*3]*29) >> 8;
      else if (bpp == 1) lum = (row[srcX/8] & (0x80 >> (srcX%8))) ? 255 : 0;
      else if (bpp == 8) lum = row[srcX];
      int px2 = offX + dx, py2 = offY + dy;
      if (px2 >= 0 && px2 < w && py2 >= 0 && py2 < h && lum < 128) {
        size_t idx = (size_t)py2 * w + px2; pixels[1 + idx/8] |= (1 << (7 - (idx%8)));
      }
    }
  }
  free(row); f.close();
  irInit();
  webStreamImage(plid, pixels, w, h, (uint8_t)pg, 80, hc, web_comp);
  free(pixels);
}

// "tag ..." command dispatcher (V1 tt_handle_serial). Only the verbs the /tt/api
// routes actually feed it are implemented (blink / blink_alert / debug / page /
// led / rawsend / text); the serial-only verbs (textall/list/add/delete/rename/
// bc_text/help) are driven by the dedicated web* helpers above, exactly as V1's
// web handlers called ttAddTag/etc directly rather than through the dispatcher.
static bool webHandleSerial(const String& command) {
  String t = command.substring(4); t.trim();     // strip "tag "
  irInit();
  if (t == "blink") {
    uint8_t f[MAX_FRAME]; const uint8_t plid[4] = {0}; size_t p = rawFrame(f, PROTO_DM, plid, 0x06);
    f[p++] = 0x49; f[p++] = 0x00; f[p++] = 0x00; f[p++] = 0x00; f[p++] = 0x01;
    size_t len = terminate(f, p); webTx(f, len, 50, 2);
  } else if (t == "blink_alert") {
    uint8_t f[MAX_FRAME]; const uint8_t plid[4] = {0}; size_t p = rawFrame(f, PROTO_DM, plid, 0x06);
    f[p++] = 0x41; f[p++] = 0x00; f[p++] = 0x00; f[p++] = 0x00; f[p++] = 0x05;
    size_t len = terminate(f, p); webTx(f, len, 50, 2);
  } else if (t == "debug") {
    uint8_t f[MAX_FRAME]; size_t len = makeBroadcastDebug(f); webTx(f, len, 200, 2);
  } else if (t.startsWith("page ")) {
    int pg = t.substring(5).toInt();
    uint8_t f[MAX_FRAME]; size_t len = makeBroadcastPage(f, (uint8_t)pg, false, 10); webTx(f, len, 100, 2);
  } else if (t.startsWith("led ")) {
    String a = t.substring(4); a.trim(); int sp = a.indexOf(' ');
    String bc = (sp > 0) ? a.substring(0, sp) : a;
    int dur = (sp > 0) ? a.substring(sp + 1).toInt() : 5;
    uint8_t plid[4]; if (bcToPlid(bc.c_str(), plid)) webLedSend(plid, 0xC9, (uint16_t)dur);
  } else if (t.startsWith("rawsend ")) {
    String a = t.substring(8); a.trim(); int sp = a.indexOf(' ');
    if (sp > 0) {
      int fLen = a.substring(0, sp).toInt(); String hex = a.substring(sp + 1); hex.trim();
      uint8_t frame[MAX_FRAME]; int pos = 0;
      for (int i = 0; i < (int)hex.length() && pos < fLen && pos < MAX_FRAME - 2; i++) {
        if (hex[i] == ' ') continue;
        if (i + 1 < (int)hex.length()) { char hx[3] = {hex[i], hex[i+1], 0}; frame[pos++] = (uint8_t)strtol(hx, NULL, 16); i++; }
      }
      if (pos > 0) { uint16_t c = crc16(frame, pos); frame[pos] = c & 0xFF; frame[pos+1] = (c >> 8) & 0xFF; webTx(frame, pos + 2, 50, 2); }
    }
  } else if (t.startsWith("text ")) {
    String a = t.substring(5); a.trim(); int sp = a.indexOf(' ');
    if (sp > 0) {
      String bc = a.substring(0, sp); String text = a.substring(sp + 1);
      uint8_t plid[4];
      if (bcToPlid(bc.c_str(), plid)) {
        Profile pr; barcodeProfile(bc.c_str(), &pr);
        uint16_t tw = pr.known ? pr.w : 296, th = pr.known ? pr.h : 128;
        if (tw && th) {
          uint8_t* px = renderText(text.c_str(), tw, th, 2, false, 0, 0);
          if (px) { webStreamImage(plid, px, tw, th, web_page, 80, false, web_comp); free(px); }
        }
      }
    }
  }
  glow();
  return true;
}

}  // namespace tt

}  // namespace evil
