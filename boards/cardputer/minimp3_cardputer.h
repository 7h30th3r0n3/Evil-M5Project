#pragma once
// MP3 playback for the Cardputer boot sound, using the header-only minimp3
// decoder (public domain, lieff/minimp3) to turn an MP3 into PCM that is pushed
// to M5.Speaker.playRaw. Unlike ESP8266Audio this pulls in NO I2S driver, so it
// does not clash with the M5 core's I2S (which aborts at startup in
// check_i2s_driver_conflict). Include this from the board TU (M5 + SD in scope).
#define MINIMP3_NO_STDIO
#define MINIMP3_IMPLEMENTATION
#include "minimp3.h"

namespace evil {

static constexpr size_t   STREAM_BUF = 16384;   // sliding file window for streaming decode (heap)
static constexpr uint32_t MP3_MAX_MS = 15000;   // cap one playback (preview length; boot sample is shorter)

// Synchronous decode body. CRITICAL: mp3dec_decode_frame() declares a ~13 KB
// mp3dec_scratch_t (grbuf 4.6 KB + syn 8.4 KB) on the stack, and pcm below adds
// another 4.6 KB. That total overflows the 8 KB loopTask stack and trips the
// stack-canary panic -> boot loop whenever the SD config enables the startup
// sound (soundOn=1 + a startup .mp3 present). So this body NEVER runs on
// loopTask: mp3PlayFile() spawns it on a dedicated 24 KB task (below).
inline void mp3DecodeBody(const char* path) {
  File f = SD.open(path);
  if (!f) { Serial.println("[MP3] open fail"); return; }
  size_t fsz = f.size();
  if (fsz == 0) { f.close(); Serial.println("[MP3] empty file"); return; }

  // STREAMING decode: the old path malloc'd the WHOLE file (and capped it at 400 KB),
  // so it worked for the small boot sample but silently refused real music tracks
  // (>400 KB) -> the "no sound on preview" bug. We now slide a small window through
  // the file like V1's streaming decoder, so any size plays with ~16 KB of heap.
  // Degrade the window size until the alloc succeeds: in the Settings context the
  // heap can be fragmented and a 16 KB contiguous block isn't always free (seen as
  // intermittent "no sound"). A couple of KB still streams fine (one MP3 frame is
  // ~1.4 KB max), so fall back 16->8->4->2 KB rather than giving up silently.
  size_t bufsz = STREAM_BUF;
  uint8_t* buf = nullptr;
  while (bufsz >= 2048 && !(buf = (uint8_t*)malloc(bufsz))) bufsz /= 2;
  if (!buf) { f.close(); Serial.println("[MP3] no heap for stream buf"); return; }

  // Skip an ID3v2 tag up front: music files often carry one, and embedded album art
  // can be hundreds of KB -> it would fill the whole window before the first frame.
  uint8_t hdr[10];
  if (f.read(hdr, 10) == 10 && hdr[0] == 'I' && hdr[1] == 'D' && hdr[2] == '3') {
    uint32_t tag = ((uint32_t)(hdr[6] & 0x7f) << 21) | ((uint32_t)(hdr[7] & 0x7f) << 14) |
                   ((uint32_t)(hdr[8] & 0x7f) << 7)  |  (uint32_t)(hdr[9] & 0x7f);
    f.seek((size_t)10 + tag);
  } else {
    f.seek(0);
  }

  static mp3dec_t dec;
  mp3dec_init(&dec);
  mp3dec_frame_info_t info; info.hz = 0; info.channels = 0;
  short pcm[MINIMP3_MAX_SAMPLES_PER_FRAME];
  M5.Speaker.setVolume(160);

  size_t filled = f.read(buf, bufsz);
  int frames = 0; long totSamples = 0;
  uint32_t t0 = millis();
  while (filled > 0 && (millis() - t0) < MP3_MAX_MS) {   // bounded preview (also protects boot)
    int samples = mp3dec_decode_frame(&dec, buf, (int)filled, pcm, &info);
    if (info.frame_bytes > 0) {
      memmove(buf, buf + info.frame_bytes, filled - info.frame_bytes);   // consume frame
      filled -= info.frame_bytes;
      if (f.available() && filled < bufsz) filled += f.read(buf + filled, bufsz - filled);
      if (samples > 0) {
        frames++; totSamples += samples;
        M5.Speaker.playRaw(pcm, (size_t)samples * info.channels, info.hz,
                           info.channels > 1, 1, 0);
        while (M5.Speaker.isPlaying(0)) delay(1);         // pace: let the chunk play out
      }
    } else {                                              // need more data
      size_t before = filled;
      if (f.available() && filled < bufsz) filled += f.read(buf + filled, bufsz - filled);
      if (filled == before) break;                        // EOF or undecodable -> stop
    }
  }
  free(buf);
  f.close();
  Serial.printf("[MP3] streamed frames=%d samples=%ld hz=%d ch=%d vol=%d\n",
                frames, totSamples, info.hz, info.channels, M5.Speaker.getVolume());
}

// Task trampoline: runs the decode on its own big stack, signals done, self-deletes.
struct Mp3Job { const char* path; volatile bool done; };
inline void mp3DecodeTask(void* arg) {
  Mp3Job* j = (Mp3Job*)arg;
  mp3DecodeBody(j->path);
  j->done = true;
  vTaskDelete(nullptr);
}

// Decode and play an MP3 from SD synchronously (blocks until done or 15 s).
// No-op if the speaker is off or the file is missing/too big. The actual decode
// runs on a dedicated 24 KB task so the ~18 KB of decoder working memory can never
// overflow the 8 KB loopTask stack (the boot-loop-with-SD bug). If the task cannot
// be created we skip the sound rather than ever decode on loopTask.
inline void mp3PlayFile(const char* path) {
  if (!path || !SD.exists(path)) { Serial.printf("[MP3] skip: missing file %s\n", path ? path : "(null)"); return; }
  // A user-triggered preview (and the boot sound when soundOn=1) must be audible even
  // if the speaker was left disabled: begin() it rather than silently returning. The
  // boot *policy* (play only when soundOn) is enforced by the caller, not here.
  if (!M5.Speaker.isEnabled()) { Serial.println("[MP3] speaker disabled -> begin()"); M5.Speaker.begin(); }
  Serial.printf("[MP3] play %s enabled=%d\n", path, (int)M5.Speaker.isEnabled());
  static Mp3Job job;            // static: the task references it while we block below
  job.path = path; job.done = false;
  TaskHandle_t h = nullptr;
  // ESP32 Arduino: xTaskCreate stack depth is in BYTES. 24 KB >> the ~18 KB needed.
  if (xTaskCreatePinnedToCore(mp3DecodeTask, "mp3boot", 24576, &job, 1, &h, 0) != pdPASS) return;
  uint32_t t0 = millis();
  while (!job.done && (millis() - t0) < MP3_MAX_MS + 2000) delay(5);  // outlast the body's own cap
}

}  // namespace evil
