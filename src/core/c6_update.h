#pragma once
// First-boot auto-flash of the embedded ESP32-C6 "evil" slave firmware over ESP-Hosted.
//
// Tab5 and CoreP4X run their WiFi/BLE radio on a companion ESP32-C6 reached over SDIO
// (ESP-Hosted). The sniffing / injection / native-BLE features need our custom C6 slave
// (slave/main/evil_*.c); a factory unit ships with stock firmware that only does plain
// WiFi. V1 (Evil-M5Tab) flashed the C6 from the host on first boot so the user never had
// to touch the co-processor. This brings that to V2.
//
// Unlike V1 (which trusted the OTA "OK" and stored a rev), this verifies the flash took by
// a behavioural probe (the beacon engine answers only on our slave) and bounds retries with
// an NVS counter, so a flash that never takes degrades to basic WiFi instead of looping.
#if defined(BOARD_TAB5)
class Display;
namespace evil {
void c6MaybeUpdate(Display& d);
}
#endif
