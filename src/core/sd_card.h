#pragma once
// The microSD card, as `SD`, whatever bus it sits on. The PaperMono wires it to the ESP32-S3's native 4-bit
// SD slot (its SPI bus belongs to the LoRa radio). SD_MMC has the same file API, so nothing else changes.
#if defined(BOARD_PAPERMONO)
#include <SD_MMC.h>
inline fs::SDMMCFS& SD = SD_MMC;
#else
#include <SD.h>
#endif
