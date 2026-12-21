#pragma once
// MP3 playback for the Core2 boot sound, using the header-only minimp3 decoder
// (public domain, lieff/minimp3) to turn an MP3 into PCM that is pushed to
// M5.Speaker.playRaw. Identical to the Cardputer helper: it uses only M5.Speaker,
// SD and File, all of which M5Unified provides on the Core2 too. Pulls in NO I2S
// driver, so it does not clash with the M5 core's I2S (which aborts at startup in
// check_i2s_driver_conflict). Include this from the board TU (M5 + SD in scope).
#define MINIMP3_NO_STDIO
#define MINIMP3_IMPLEMENTATION
#include "minimp3.h"

namespace evil {

// Synchronous decode body. CRITICAL: mp3dec_decode_frame() declares a ~13 KB
// mp3dec_scratch_t on the stack and pcm below adds ~4.6 KB; that overflows the
// 8 KB loopTask stack (stack-canary panic -> boot loop with SD + soundOn=1). So
// this body ALWAYS runs on the dedicated 24 KB task spawned by mp3PlayFile(),
// never on loopTask. (Same fix as the Cardputer helper.)
inline void mp3DecodeBody(const char* path) {
  File f = SD.open(path);
  if (!f) return;
  size_t sz = f.size();
  if (sz == 0 || sz > 400000) { f.close(); return; }
  uint8_t* data = (uint8_t*)malloc(sz);
  if (!data) { f.close(); return; }
  size_t got = f.read(data, sz);
  f.close();
  if (got != sz) { free(data); return; }

  static mp3dec_t dec;
  mp3dec_init(&dec);
  mp3dec_frame_info_t info;
  short pcm[MINIMP3_MAX_SAMPLES_PER_FRAME];
  M5.Speaker.setVolume(160);

  size_t offset = 0;
  uint32_t t0 = millis();
  while (offset < sz && (millis() - t0) < 12000) {
    int samples = mp3dec_decode_frame(&dec, data + offset, (int)(sz - offset), pcm, &info);
    if (info.frame_bytes == 0) break;          // no more frames
    offset += info.frame_bytes;
    if (samples > 0) {
      M5.Speaker.playRaw(pcm, (size_t)samples * info.channels, info.hz,
                         info.channels > 1, 1, 0);
      while (M5.Speaker.isPlaying(0)) delay(1);  // pace: let the chunk play out
    }
  }
  free(data);
}

struct Mp3Job { const char* path; volatile bool done; };
inline void mp3DecodeTask(void* arg) {
  Mp3Job* j = (Mp3Job*)arg;
  mp3DecodeBody(j->path);
  j->done = true;
  vTaskDelete(nullptr);
}

// Decode and play an MP3 from SD synchronously (blocks until done or 15 s). The
// decode runs on a dedicated 24 KB task so decoder working memory can never
// overflow the 8 KB loopTask stack. Skips the sound if the task can't be created.
inline void mp3PlayFile(const char* path) {
  if (!M5.Speaker.isEnabled() || !path || !SD.exists(path)) return;
  static Mp3Job job;            // static: the task references it while we block below
  job.path = path; job.done = false;
  TaskHandle_t h = nullptr;
  if (xTaskCreatePinnedToCore(mp3DecodeTask, "mp3boot", 24576, &job, 1, &h, 0) != pdPASS) return;
  uint32_t t0 = millis();
  while (!job.done && (millis() - t0) < 15000) delay(5);
}

}  // namespace evil
