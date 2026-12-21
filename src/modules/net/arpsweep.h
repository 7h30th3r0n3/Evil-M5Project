#pragma once
// Shared ARP-sweep helpers. On IDF5, calling etharp_request()/etharp_find_addr()
// straight from a module task aborts with "Required to lock TCPIP core
// functionality!" (lwIP core-locking is enforced), which reboots the device the
// moment a host-discovery module is used while connected. These wrappers take the
// TCPIP core lock around each lwIP call and keep the pacing delay OUTSIDE the lock,
// so the stack is never held for the whole sweep.
#include <lwip/etharp.h>
#include <lwip/tcpip.h>
#include <lwip/netif.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

namespace evil {
namespace arpsweep {

// Fire one ARP request for a.b.c.i, under the core lock.
inline void request(struct netif* nif, uint8_t a, uint8_t b, uint8_t c, int i) {
  if (!nif) return;
  ip4_addr_t t; IP4_ADDR(&t, a, b, c, i);
  LOCK_TCPIP_CORE();
  etharp_request(nif, &t);
  UNLOCK_TCPIP_CORE();
}

// True if a.b.c.i resolved in the ARP cache, under the core lock.
inline bool resolved(struct netif* nif, uint8_t a, uint8_t b, uint8_t c, int i) {
  if (!nif) return false;
  ip4_addr_t t; IP4_ADDR(&t, a, b, c, i);
  struct eth_addr* eth = nullptr; const ip4_addr_t* ipr = nullptr;
  LOCK_TCPIP_CORE();
  int r = etharp_find_addr(nif, &t, &eth, &ipr);
  UNLOCK_TCPIP_CORE();
  return r >= 0;
}

}  // namespace arpsweep
}  // namespace evil
