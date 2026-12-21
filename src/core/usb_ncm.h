#pragma once
// ============================================================================
//  USB NCM network-gadget core  (enabler for MITM Proxy + Lockpicker)
// ----------------------------------------------------------------------------
//  THE "WALL" IS GONE on this toolchain. The old gate (memory usb-mitm-gadget /
//  lockpicker-ntlm-usb: "TinyUSB net class not vendored / not compiled in the
//  core") was true for the OLD m5stack core 2.1.4, where V1 had to vendor
//  ecm_rndis_device.c + rndis_reports.c and register the class driver through
//  the weak usbd_app_driver_get_cb(). It is OBSOLETE for the core V2 builds
//  against (m5stack:esp32 3.3.10). Verified by reading the installed toolchain:
//    - tools/esp32s3-libs/3.3.10/sdkconfig:  CONFIG_TINYUSB_NCM_ENABLED=y
//    - lib/libarduino_tinyusb.a: ncm_device.c.obj present; tud_network_xmit /
//      tud_network_can_xmit / tud_network_recv_renew / tud_network_link_state
//      DEFINED (T). usbd.c.obj references netd_init/open/reset/xfer_cb as U,
//      i.e. the NCM class driver is already in the BUILT-IN _usbd_driver table.
//    - cores/esp32/esp32-hal-tinyusb.c declares WEAK tud_network_recv_cb /
//      tud_network_xmit_cb / tud_network_init_cb under #if CFG_TUD_NCM for the
//      sketch to override.
//  Consequence: we do NOT vendor the class driver and we do NOT define
//  usbd_app_driver_get_cb (doing so would register the net driver a SECOND time
//  on top of the built-in one). We only (1) inject the CDC-NCM interface
//  descriptor through the Arduino USB_INTERFACE_CUSTOM slot, (2) override the
//  three weak tud_network_* callbacks, and (3) bridge them to an lwIP netif.
//  RNDIS is NOT compiled (CFG_TUD_ECM_RNDIS is off); NCM is bound natively by
//  Windows 10/11 (usbncm.sys), macOS and Linux.
//
//  ACTIVATION MODEL: runtime, exactly like the working "SD on USB" module
//  (src/modules/usb/sd_usb.h) which already brings a TinyUSB MSC gadget up with
//  USB.begin() from enter() in the normal build. The default build keeps
//  ARDUINO_USB_CDC_ON_BOOT=0 (see tools/build.sh), so at boot the USB-C port is
//  owned by the USB-Serial-JTAG controller (console + flashing) and TinyUSB OTG
//  is idle. Nothing here runs until a module calls begin(); only then does OTG
//  take the PHY. So the default boot keeps its serial console, the device stays
//  flashable (download mode forces the ROM JTAG regardless), and entering the
//  module is what switches the port to the NCM gadget until the next reboot.
//  ORDERING: begin() must register the interface BEFORE the first USB.begin()
//  of the session. If BadUSB/Jiggler/SD-on-USB already called USB.begin() this
//  boot, the NCM interface can no longer be added -> enter the NCM module from a
//  fresh boot. begin() reports this instead of half-starting.
//
//  HW-UNVERIFIED: descriptor length, endpoint numbering and the netif bridge are
//  written to the TinyUSB/Arduino contract and the V1 glue that shipped, but
//  have not been compiled or run on device in this change.
// ============================================================================
#include <cstdint>

struct netif;  // lwIP, forward-declared (full type only needed in the .cpp)

namespace evil {
namespace usbncm {

// Bring the NCM gadget up: add the CDC-NCM interface (USB_INTERFACE_CUSTOM),
// USB.begin(), then an lwIP netif at gadgetIp/mask. When makeDefault is true the
// gadget becomes the lwIP default route (pure-USB attacks that own no WiFi, e.g.
// Lockpicker); when false the caller keeps another netif (WiFi STA uplink) as
// default and the gadget is reached only by its on-link subnet route (MITM).
// Returns false and changes nothing if USB-OTG is unsupported on the board, or
// if USB was already begun this session (too late to add the interface).
bool begin(uint32_t gadgetIp, uint32_t mask, bool makeDefault);

// Already up this session?
bool active();

// The gadget netif (nullptr before a successful begin()).
struct netif* gadgetNetif();

// Switch the lwIP default route to / away from the gadget at runtime. MITM flips
// this to WiFi once the uplink associates so relayed sockets egress over WiFi.
void setDefault(bool gadgetIsDefault);

// Point the default route back at the WiFi STA netif (if any is up). Returns the
// netif chosen as default, or nullptr if no STA netif was found.
struct netif* defaultToWifi();

// --- shared DHCP server (raw lwIP, replies ALWAYS leave on the gadget netif via
// udp_sendto_if, so it works whether or not the gadget is the default route).
// Hands the single victim yiaddr, with router=dns=serverIp and, when wpadUrl is
// non-null, DHCP option 252 (WPAD) = wpadUrl. Safe to call once after begin();
// runs in the tcpip thread. Idempotent.
void dhcpStart(uint32_t yiaddr, uint32_t serverIp, const char* wpadUrl /*nullable*/);
void dhcpStop();
uint32_t dhcpLeases();   // number of DHCP ACKs handed out

}  // namespace usbncm
}  // namespace evil
