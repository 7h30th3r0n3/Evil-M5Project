#include "registry.h"

// Tab5: route every module's esp_wifi_* raw-TX / promiscuous / set-channel to the custom C6
// (ESP-Hosted). <esp_wifi.h> FIRST brings the real declarations in (its guard then blocks the
// modules' own re-includes), then the shim macro-redirects the CALLS that follow. No-op off Tab5.
#include <esp_wifi.h>
#include "core/c6_wifi_shim.h"
#include "core/c6_ble.h"   // Tab5: C6BLE / C6ESPNOW host API (BLE+ESP-NOW run on the C6)
// Tab5: route every module's esp_now_* to the C6 (same single-include technique as the WiFi shim).
#include <esp_now.h>
#include "core/c6_espnow_shim.h"

// WiFi modules
#include "modules/wifi/wifi_scan.h"
#include "modules/wifi/wifi_scan_deep.h"
#include "modules/wifi/select_network.h"
#include "modules/wifi/channel_vis.h"
#include "modules/wifi/open_wifi.h"
#include "modules/wifi/wps_audit.h"
#include "modules/wifi/raw_sniff.h"
#include "modules/wifi/probe_sniff.h"
#include "modules/wifi/sniff_clients.h"
#include "modules/wifi/wifi_radar.h"
#include "modules/wifi/csi_radar.h"
#include "modules/wifi/drone_detect.h"
#include "modules/wifi/hs_deauth_sniff.h"
#include "modules/wifi/deauther.h"
#include "modules/wifi/auto_deauther.h"
#include "modules/wifi/client_deauth.h"
#include "modules/wifi/beacon_spam.h"
#include "modules/wifi/pwngrid_spam.h"
#include "modules/wifi/csa_attack.h"
#include "modules/wifi/karma.h"
#include "modules/wifi/evil_twin.h"
#include "modules/wifi/handshake.h"
#ifndef EVIL_LITE
#include "modules/wifi/wep_crack.h"
#endif
#include "modules/wifi/honeypot.h"

// BLE modules
#include "modules/ble/ble_scan.h"
#include "modules/ble/beacon_scan.h"
#include "modules/ble/apple_sniff.h"
#include "modules/ble/wall_of_airtag.h"
#include "modules/ble/wall_of_flipper.h"
#include "modules/ble/skimmer.h"
#include "modules/ble/whisperpair.h"
#include "modules/ble/gatt_explorer.h"
#include "modules/ble/tagtinker.h"
#include "modules/ble/ble_name_flood.h"
#include "modules/ble/findmy_evil.h"
#include "modules/ble/ledbgone.h"
#include "modules/ble/bitchat_poison.h"

// Portal / config
#include "modules/portal/wifi_settings.h"
#include "modules/portal/captive_portal.h"
#include "modules/portal/credentials.h"
#include "modules/portal/settings.h"

// Network (scan / connect)
#include "modules/net/connect.h"
#include "modules/net/port_scan.h"
#include "modules/net/net_scan.h"
#ifndef EVIL_LITE
#include "modules/net/ssh_shell.h"   // LibSSH + mbedTLS (~400KB): excluded on 4MB boards (StickC-Plus v1.1)
#endif

// Network attacks
#include "modules/netattack/rogue_dhcp.h"
#include "modules/netattack/dhcp_starve.h"
#include "modules/netattack/switch_dns.h"
#include "modules/netattack/net_hijack.h"
#include "modules/netattack/mitm_proxy.h"

// Responder / NTLM
#include "modules/responder/responder.h"
#include "modules/responder/wpad.h"
#include "modules/responder/ntlm_crack.h"
#include "modules/responder/ntlm_clean.h"
#include "modules/responder/lockpicker.h"

// SIP / VoIP
#include "modules/sip/sip.h"

// Services (printer / etc.)
#include "modules/svc/printer.h"

// ESP-NOW mesh
#include "modules/mesh/evilchatmesh.h"

// USB HID
#include "modules/usb/jiggler.h"
#include "modules/usb/badusb.h"
#include "modules/usb/bt_keyboard.h"
#include "modules/usb/sd_usb.h"

// Network (advanced)
#include "modules/net/web_crawler.h"
#include "modules/net/net_scan_full.h"
#include "modules/net/net_scan_list.h"
#ifndef EVIL_LITE
#include "modules/net/smb_explorer.h"
#endif

// Services (advanced)
#include "modules/svc/ssdp.h"
#include "modules/svc/upnp.h"

// GPS / wardriving
#include "modules/gps/wardriving.h"
#include "modules/gps/wigle.h"
#include "modules/gps/geofences.h"

// Tools
#include "modules/tools/filemanager.h"
#include "modules/tools/reverse_tcp.h"
#ifndef EVIL_LITE
#include "modules/tools/llm_chat.h"
#endif
#include "modules/tools/uart_shell.h"
#ifndef EVIL_LITE
#include "modules/tools/cctv.h"
#include "modules/tools/casting.h"
#endif
#include "modules/tools/c5_serial.h"
#include "modules/tools/sdcard_dl.h"   // #116 WiFi /evil content downloader

// WiFi (wave B: probe mgmt + misc)
#include "modules/wifi/probe_attack.h"
#include "modules/wifi/probe_mgmt.h"
#include "modules/wifi/skyjack.h"
#include "modules/wifi/dead_drop.h"
#include "modules/wifi/imsi_catcher.h"
#include "modules/wifi/check_handshakes.h"
#ifndef EVIL_LITE
#include "modules/wifi/aircrack.h"
#endif
#include "modules/wifi/wpa3_sae.h"

// BLE (wave B)
#ifndef EVIL_LITE
#include "modules/ble/chameleon.h"
#endif

// Wave C (deferred sub-features)
#ifndef EVIL_LITE
#include "modules/svc/ldap.h"
#endif
#include "modules/svc/autodiscover.h"
#include "modules/gps/wardriving_master.h"
#include "modules/wifi/ciw.h"

// HAT subsystems (CC1101 / SX1262 / ST25R3916 on the HAT SPI bus)
#ifndef EVIL_LITE   // HAT-dependent + heavy: excluded on 4MB boards (StickC-Plus v1.1)
#include "modules/subghz/cap_subghz.h"
#include "modules/nrf24/nrf24_scanner.h"
#include "modules/lora/cap_lorawan.h"
#endif
#include "modules/lora/poison_mesh.h"
#include "modules/lora/poison_core.h"
#include "modules/wifi/totem_compass.h"
#ifndef EVIL_LITE
#include "modules/nfc/cap_nfc.h"
#endif

// IR
#include "modules/ir/ir_remote.h"

// System
#include "modules/demo/sysinfo_module.h"

namespace evil {

// WiFi

// BLE

// Portal / config

// Network

// Network attacks

// Responder / NTLM

// SIP

// Services

// ESP-NOW mesh

// USB HID

// Network (advanced)

// Services (advanced)

// GPS / wardriving

// Tools

// WiFi (wave B)

// BLE (wave B)

// Wave C

// HAT subsystems

// IR

// System

// Ordered to match V1 menuItems[] exactly (pixel-faithful menu). Consolidated V1
// entries (Karma Auto/Spear, Stop Portal, Monitor Status, Rogue DHCP AP) and the
// not-yet-ported V1 items (SSH Shell, Totem Compass, PoisonMesh/Core, Settings)
// are TODO: split/port them back as separate menu rows. V2-only (ble_scan) + the
// SysInfo dev screen trail at the end.
typedef Module* (*ModuleFactory)();
#define MKF(Cls, ...) []()->Module*{ return new Cls(__VA_ARGS__); }
static ModuleFactory s_modules[] = {
    MKF(WifiScanModule),        // 1  Scan WiFi
    MKF(WifiScanDeepModule),    // 2  Scan WiFi Deep (multi-pass, configurable)
    MKF(SelectNetworkModule),       // 2  Select Network
    MKF(CloneDetailsModule),    // 3  Clone & Details
    MKF(SetWifiSsidModule),         // 4  Set Wifi SSID
    MKF(SetWifiPasswordModule),         // 5  Set Wifi Password
    MKF(SetMacAddressModule),          // 6  Set Mac Address
    MKF(CaptivePortalModule),         // 7  Start Captive Portal
    MKF(CaptivePortalModule, 1, "Stop Captive Portal"),    // 8  Stop Captive Portal  (+ Stop/Monitor consolidated)
    MKF(ChangePortalModule),    // 9  Change Portal
    MKF(CheckCredentialsModule),      // 10 Check Credentials
    MKF(DeleteAllCredsModule),        // 11 Delete All Creds
    MKF(CaptivePortalModule, 2, "Monitor Status"),     // 12 Monitor Status
    MKF(ProbeAttackModule),     // 13 Probe Attack
    MKF(ProbeSniffModule),      // 14 Probe Sniffing
    MKF(KarmaModule, 0, "Karma Attack"),    // 15 Karma Attack
    MKF(KarmaModule, 1, "Karma Auto"),      // 16 Karma Auto
    MKF(KarmaModule, 2, "Karma Spear"),     // 17 Karma Spear  (+ Auto/Spear consolidated)
    MKF(SelectProbeModule),     // 18 Select Probe
    MKF(DeleteProbeModule),     // 19 Delete Probe
    MKF(DeleteAllProbesModule),    // 20 Delete All Probes
    MKF(WardrivingModule),      // 21 Wardriving
    MKF(WardrivingMasterModule),// 22 Wardriving Master
    MKF(BeaconSpamModule),      // 23 Beacon Spam
    MKF(DeautherModule),        // 24 Deauther
    MKF(AutoDeautherModule),    // 25 Auto Deauther
    MKF(EvilTwinModule),        // 26 Evil Twin
    MKF(HandshakeModule),       // 27 Handshake Master
    MKF(RawSniffModule),        // 28 WiFi Raw Sniffing
    MKF(SniffClientsModule),    // 29 Sniff Raw Clients
    MKF(ChannelVisModule),      // 30 Wifi Channel Visualizer
    MKF(ClientDeauthModule),    // 31 Client Sniffing and Deauth
    MKF(HsDeauthSniffModule),        // 32 Handshake/Deauth Sniffing
    MKF(CheckHandshakesModule),         // 33 Check Handshakes
    MKF(WallOfFlipperModule),         // 34 Wall Of Flipper
    MKF(ConnectModule),         // 35 Connect to network
#ifndef EVIL_LITE
    MKF(SshShellModule),        // 36 SSH Shell   (LibSSH heavy; excluded on 4MB StickC-Plus v1.1)
#endif
    MKF(PortScanModule),        // 37 Scan IP Ports
    MKF(NetScanModule),         // 38 Scan Network Hosts
    MKF(NetScanFullModule),     // 39 Scan Network Full
    MKF(NetScanListModule),     // 40 Scan Network List
    MKF(WebCrawlerModule),      // 41 Web Crawler
    MKF(PwnGridSpamModule),         // 42 PwnGrid Spam
    MKF(SkimmerModule),         // 43 Skimmer Detector
    MKF(JigglerModule),         // 44 Mouse Jiggler
    MKF(BadUsbModule),          // 45 BadUSB
    MKF(BtKeyboardModule),      // 46 Bluetooth Keyboard
    MKF(ReverseTcpModule),      // 47 Reverse TCP Tunnel
    MKF(DhcpStarveModule),      // 48 DHCP Starvation
    MKF(RogueDhcpModule),       // 49 Rogue DHCP STA
    MKF(RogueDhcpModule, 1, "Rogue DHCP AP"),    // 50 Rogue DHCP AP  (+ AP consolidated)
    MKF(SwitchDnsModule),       // 51 Switch DNS
    MKF(NetHijackModule),       // 52 Network Hijacking
    MKF(PrinterDetectModule),   // 53 Detect Printer
    MKF(PrinterPrintModule),    // 54 File Print
    MKF(PrinterStatusModule),   // 55 Check printer status
    MKF(HoneypotModule),        // 56 HoneyPot
#ifndef EVIL_LITE
    MKF(LlmChatModule),         // 57 LLM Chat Stream   (excluded on 4MB StickC-Plus v1.1)
#endif
    MKF(EvilChatMeshModule),    // 58 EvilChatMesh
    MKF(SdUsbModule),           // 59 SD on USB
    MKF(ResponderModule),       // 60 Responder
    MKF(WpadAbuseModule),            // 61 WPAD Abuse
    MKF(NtlmCrackModule),       // 62 Crack NTLMv2
    MKF(NtlmCleanModule),       // 63 Clean NTLMv2 duplicate
    MKF(FileManagerModule),     // 64 FileManager
    MKF(UartShellModule),       // 65 UART Shell
    MKF(SipToolkitModule),      // 66 SIP Toolkit (submenu: Scanner/Enum/Spoof/Flood/RingAll) - feedback #65-69
#ifndef EVIL_LITE
    MKF(CctvToolkitModule),            // 71 CCTV Toolkit   (excluded on 4MB StickC-Plus v1.1)
#endif
    MKF(SsdpPoisonModule),            // 72 SSDP Poisoner
    MKF(SkyJackModule),         // 73 SkyJack
    MKF(DeadDropModule),        // 74 WiFi Dead Drop
    MKF(BleNameFloodModule),    // 75 BLENameFlood
    MKF(WallOfAirtagModule),          // 76 Wall Of Airtag
    MKF(FindMyEvilModule),      // 77 FindMyEvil
    MKF(UpnpListModule),        // 78 List UPnP Mapping
    MKF(UpnpNatModule),         // 79 UPnP NAT
#ifndef EVIL_LITE
    MKF(LdapDumpModule),            // 80 LDAPDump   (excluded on 4MB StickC-Plus v1.1)
#endif
    MKF(ImsiCatcherModule),            // 81 IMSI Catcher
    MKF(OpenWifiModule),        // 82 Open Wifi Checker
    MKF(C5SerialModule),        // 83 ESP32C5 Serial
#ifndef EVIL_LITE
    MKF(AircrackModule),        // 84 Aircrack   (excluded on 4MB StickC-Plus v1.1)
#endif
    MKF(AutodiscoverModule),    // 85 Autodiscover Abuse
    MKF(CiwZeroclickModule),             // 86 CIW Zeroclick
    MKF(TagTinkerModule),       // 87 TagTinker ESL
    MKF(CsiRadarModule),        // 88 CSI Radar
    MKF(TotemCompassModule),           // 89 Totem Compass
#ifndef EVIL_LITE
    MKF(CapSubGhzModule),       // 90 Cap Sub-GHz   (needs CC1101 HAT; heavy — excluded on 4MB)
    MKF(CapNfcModule),          // 91 Cap NFC       (needs NFC HAT)
    MKF(ChameleonModule),       // 92 Chameleon     (BLE)
#endif
    MKF(WhisperPairModule),     // 93 WhisperPair
    MKF(AppleSniffModule),      // 94 Apple BLE Sniff
    MKF(WpsAuditModule),        // 95 WPS Auditor
    MKF(BeaconScanModule),      // 96 Beacon Scan
    MKF(GattExplorerModule),            // 97 BLE GATT Explorer
#ifndef EVIL_LITE
    MKF(CapLoRaWANModule),         // 98 Cap LoRaWAN   (needs LoRa HAT; excluded on 4MB)
#endif
    MKF(WifiRadarModule),       // 99 WiFi Radar
#ifndef EVIL_LITE
    MKF(SmbExplorerModule),     // 100 SMB Explorer   (excluded on 4MB StickC-Plus v1.1)
#endif
    MKF(PoisonMeshModule),      // 101 PoisonMesh
    MKF(PoisonCoreModule),      // 102 PoisonCore
    MKF(IrRemoteModule),              // 103 IR Remote
    MKF(DroneDetectModule),           // 104 Drone Detector
    MKF(CsaAttackModule),             // 105 CSA Attack
    MKF(Wpa3SaeModule),            // 106 WPA3 SAE
    MKF(MitmProxyModule),       // 107 MITM Proxy
#ifndef EVIL_LITE
    MKF(CastingModule),         // 108 Casting Chrome   (excluded on 4MB StickC-Plus v1.1)
#endif
    MKF(WigleModule),           // 109 Wigle
    MKF(GeofencesModule),       // 110 Geofences
    MKF(BitchatPoisonModule),         // 111 BitchatPoison
    MKF(LockpickerModule),      // 112 Lockpicker
    MKF(LedBGoneModule),        // 113 LED-B-Gone
#ifndef EVIL_LITE
    MKF(WepCrackModule),        // 114 WEP Cracker   (excluded on 4MB StickC-Plus v1.1)
#endif
    MKF(SettingsModule),        // 115 Settings
    MKF(SdCardDlModule),        // 116 Download /evil Files (WiFi, updater)
#ifndef EVIL_LITE
    MKF(Nrf24ScannerModule),    // 117 nRF24 Scanner (2.4GHz RPD visualizer; needs Hydra RF / nRF24 cap)
#endif
    // V1 parity: menu is exactly V1's 115 items. BLE Scan and System Info (former V2-only
    // extras) are removed from the menu per the user; System Info stays on the `sysinfo` serial
    // command, and BLE scanning lives in Beacon Scan / BLE GATT Explorer / etc.
};

ModuleFactory* registryFactories(int& count) {
  count = sizeof(s_modules) / sizeof(s_modules[0]);
  return s_modules;
}

// Category per factory (aligned 1:1 with s_modules[], SAME EVIL_LITE guards). By FUNCTION.
static uint8_t s_cats[] = {
  CAT_WIFI, CAT_WIFI, CAT_WIFI, CAT_WIFI,                        // 1-4  scan/scan-deep/select/clone
  CAT_PORTAL, CAT_PORTAL, CAT_WIFI,                              // 4-6  set ssid/pass/mac
  CAT_PORTAL, CAT_PORTAL, CAT_PORTAL, CAT_PORTAL, CAT_PORTAL, CAT_SYS, // 7-12 portal/creds (#12 Monitor Status -> System)
  CAT_WIFI, CAT_WIFI,                                            // 13-14 probe atk/sniff
  CAT_WIFI, CAT_WIFI, CAT_WIFI,                                  // 15-17 karma
  CAT_WIFI, CAT_WIFI, CAT_WIFI,                                  // 18-20 probe mgmt
  CAT_GPS, CAT_GPS,                                              // 21-22 wardriving
  CAT_WIFI, CAT_WIFI, CAT_WIFI, CAT_WIFI, CAT_WIFI,              // 23-27 beaconspam/deauth/eviltwin/hs
  CAT_WIFI, CAT_WIFI, CAT_WIFI, CAT_WIFI, CAT_WIFI, CAT_WIFI,    // 28-33 sniff/chanvis/clientdeauth/hs
  CAT_BLE,                                                       // 34 wall of flipper
  CAT_NET,                                                      // 35 connect
#ifndef EVIL_LITE
  CAT_NET,                                                      // 36 ssh (excluded on EVIL_LITE)
#endif
  CAT_NET, CAT_NET, CAT_NET, CAT_NET, CAT_NET,                  // 37-41 portscan/netscan x3/crawler
  CAT_WIFI,                                                      // 42 pwngrid spam
  CAT_BLE,                                                       // 43 skimmer detector
  CAT_HID, CAT_HID, CAT_HID,                                     // 44-46 jiggler/badusb/btkbd
  CAT_NET, CAT_NET, CAT_NET, CAT_NET, CAT_NET, CAT_NET,          // 47-52 revtcp/dhcp/dns/hijack
  CAT_NET, CAT_NET, CAT_NET, CAT_NET,                            // 53-56 printer x3/honeypot
#ifndef EVIL_LITE
  CAT_NET,                                                       // 57 LLM chat (network)
#endif
  CAT_MESH,                                                      // 58 evilchatmesh
  CAT_HID,                                                       // 59 SD on USB
  CAT_NET, CAT_NET, CAT_NET, CAT_NET,                            // 60-63 responder/wpad/ntlm
  CAT_SYS, CAT_UART,                                             // 64-65 filemanager / UART shell
  CAT_NET,                                                       // 66 SIP toolkit
#ifndef EVIL_LITE
  CAT_NET,                                                       // 71 cctv (excluded on EVIL_LITE)
#endif
  CAT_NET,                                                       // 72 ssdp
  CAT_WIFI,                                                      // 73 skyjack
  CAT_NET,                                                       // 74 dead drop (rogue-AP file server)
  CAT_BLE, CAT_BLE, CAT_BLE,                                     // 75-77 blenameflood/airtag/findmy
  CAT_NET, CAT_NET,                                              // 78-79 upnp x2
#ifndef EVIL_LITE
  CAT_NET,                                                       // 80 ldap (excluded on EVIL_LITE)
#endif
  CAT_WIFI, CAT_WIFI,                                            // 81-82 imsi(EAP)/openwifi
  CAT_UART,                                                      // 83 ESP32C5 serial
#ifndef EVIL_LITE
  CAT_WIFI,                                                      // 84 aircrack (excluded on EVIL_LITE)
#endif
  CAT_NET,                                                       // 85 autodiscover
  CAT_WIFI,                                                      // 86 CIW zeroclick (ssid inject)
  CAT_IR,                                                        // 87 TagTinker (INFRARED ESL)
  CAT_WIFI,                                                      // 88 CSI radar
  CAT_MESH,                                                      // 89 totem compass (ESP-NOW mesh)
#ifndef EVIL_LITE
  CAT_SUBGHZ, CAT_NFC, CAT_NFC,                                  // 90-92 subghz/nfc/chameleon(NFC)
#endif
  CAT_BLE, CAT_BLE,                                              // 93-94 whisperpair/applesniff
  CAT_WIFI,                                                      // 95 wps auditor
  CAT_BLE, CAT_BLE,                                              // 96-97 beaconscan/gatt
#ifndef EVIL_LITE
  CAT_SUBGHZ,                                                    // 98 LoRaWAN
#endif
  CAT_WIFI,                                                      // 99 wifi radar
#ifndef EVIL_LITE
  CAT_NET,                                                       // 100 smb explorer (excluded on EVIL_LITE)
#endif
  CAT_MESH, CAT_MESH,                                            // 101-102 poisonmesh/core
  CAT_IR,                                                        // 103 IR remote
  CAT_WIFI, CAT_WIFI, CAT_WIFI,                                  // 104-106 drone/csa/wpa3
  CAT_NET,                                                       // 107 mitm
#ifndef EVIL_LITE
  CAT_NET,                                                       // 108 casting (excluded on EVIL_LITE)
#endif
  CAT_GPS, CAT_GPS,                                              // 109-110 wigle/geofences
  CAT_MESH,                                                      // 111 bitchat (BLE mesh)
  CAT_HID,                                                       // 112 lockpicker (USB NTLM)
  CAT_BLE,                                                       // 113 LED-B-Gone
#ifndef EVIL_LITE
  CAT_WIFI,                                                      // 114 WEP cracker (excluded on EVIL_LITE)
#endif
  CAT_SYS,                                                       // 115 settings
  CAT_NET,                                                       // 116 download /evil (WiFi)
#ifndef EVIL_LITE
  CAT_SUBGHZ,                                                    // 117 nRF24 scanner (2.4GHz RF cap)
#endif
};

static_assert(sizeof(s_cats) / sizeof(s_cats[0]) == sizeof(s_modules) / sizeof(s_modules[0]),
              "s_cats[] must be aligned 1:1 with s_modules[] (same count/order/EVIL_LITE guards)");

uint8_t* registryCategories(int& count) {
  count = sizeof(s_cats) / sizeof(s_cats[0]);
  return s_cats;
}

const char* categoryName(uint8_t c) {
  switch (c) {
    case CAT_WIFI:   return "WiFi";
    case CAT_PORTAL: return "Portal";
    case CAT_BLE:    return "BLE";
    case CAT_NFC:    return "NFC / RFID";
    case CAT_SUBGHZ: return "Sub-GHz";
    case CAT_NET:    return "Network";
    case CAT_HID:    return "USB / HID";
    case CAT_GPS:    return "GPS";
    case CAT_IR:     return "Infrared";
    case CAT_MESH:   return "Mesh / Comms";
    case CAT_UART:   return "UART / Shell";
    case CAT_SYS:    return "System";
    default:         return "?";
  }
}

}  // namespace evil
