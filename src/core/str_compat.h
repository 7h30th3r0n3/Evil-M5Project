#pragma once
// IDF5 / arduino-esp32 3.x compatibility: the Arduino BLE library now returns
// Arduino `String` from getName()/getManufacturerData()/getServiceData()/
// getAddress().toString(). Convert to std::string PRESERVING LENGTH, because
// manufacturer/service data is binary and may contain embedded null bytes
// (e.g. Apple 0x4C 0x00) that a bare .c_str() would truncate.
#include <Arduino.h>
#include <string>

namespace evil {
inline std::string toStd(const String& s) {
  return std::string(s.c_str(), s.length());
}
// Identity overload: the Tab5 C6BLE work-alikes (C6BLE::AdvDevice) already return
// std::string (binary-safe), so modules shared between the NimBLE and C6 paths can
// call toStd() uniformly without a per-path branch.
inline std::string toStd(const std::string& s) { return s; }
}  // namespace evil
