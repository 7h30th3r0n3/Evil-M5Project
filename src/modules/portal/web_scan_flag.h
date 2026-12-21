#pragma once
// V1 global `scanInProgress`: the captive portal's /scan-network serves a "please wait"
// page that polls /scan-status until it reads "done", then returns to /evil-menu. V1 set
// the flag true in the web handler and false at the end of FullNetworkAnalysis(). V2 runs
// that work as the "Scan Network Full" module (launched via kernelRequestModule from the
// portal), so this one shared flag lets the portal handler and that module agree on state
// without either including the other. Single-writer-at-a-time; a plain bool is enough.
namespace evil {
inline bool& webScanRunning() { static bool running = false; return running; }
}  // namespace evil
