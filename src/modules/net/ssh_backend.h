#pragma once
// Clean SSH backend interface. libssh pulls in POSIX/socket headers whose macros
// clash with M5GFX's DataWrapperT (fs::SDFS) when they share a translation unit,
// so all libssh use is confined to ssh_backend.cpp and this header exposes only
// plain types. ssh_shell.h (a module header compiled next to M5GFX) includes only
// this, never <libssh/libssh.h>.
#include <stdint.h>

namespace evil {
namespace sshbe {

enum Phase { IDLE = 0, CONNECTING, READY, FAILED, CLOSED };

// Start an interactive SSH shell to host:port as user/pass on a dedicated task
// (large stack for the crypto handshake). Non-blocking; poll phase().
void        start(const char* host, const char* user, const char* pass, int port);
void        stop();              // signal the task to close and wait briefly
int         phase();             // one of Phase
const char* err();               // failure reason when phase()==FAILED
void        pushKey(char c);     // queue one byte to the remote shell
int         popOut();            // next output byte, or -1 if none pending

}  // namespace sshbe
}  // namespace evil
