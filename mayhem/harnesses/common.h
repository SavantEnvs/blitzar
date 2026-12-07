// Shared helpers for the blitzar libFuzzer harnesses. Every harness drives the public C API
// (cbindings/blitzar_api.h) on the CPU backend, the backend a GPU-less fuzzing host can run.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "cbindings/blitzar_api.h"

namespace fz {

// Consumes the fuzz input front to back; reads past the end yield zeros.
struct reader {
  const uint8_t* data;
  size_t size;

  void bytes(void* out, size_t n) noexcept {
    size_t k = n < size ? n : size;
    if (k > 0) {
      std::memcpy(out, data, k);
    }
    if (n > k) {
      std::memset(static_cast<uint8_t*>(out) + k, 0, n - k);
    }
    data += k;
    size -= k;
  }
  uint8_t u8() noexcept {
    uint8_t x;
    bytes(&x, 1);
    return x;
  }
  uint16_t u16() noexcept {
    uint16_t x;
    bytes(&x, 2);
    return x;
  }
  uint32_t u32() noexcept {
    uint32_t x;
    bytes(&x, 4);
    return x;
  }
};

// sxt_init may be called only once per process (a second call asserts), so it runs once here.
// The backend is read-only afterwards: no input changes it.
inline void init_once() noexcept {
  static const bool done = [] {
    const sxt_config config = {SXT_CPU_BACKEND, 64};
    if (sxt_init(&config) != 0) {
      std::abort();
    }
    return true;
  }();
  (void)done;
}

inline unsigned ceil_log2(uint64_t n) noexcept {
  unsigned r = 0;
  while ((uint64_t{1} << r) < n) {
    ++r;
  }
  return r;
}

// Parses up to 8 sequence descriptors in the shape the API documents
// (blitzar_api.h: element_nbytes a power of 2 in [1, 32]; signed only when element_nbytes <= 16).
// Zero-length sequences are allowed. Returns the longest sequence length.
inline uint64_t parse_descriptors(reader& r, std::vector<sxt_sequence_descriptor>& descriptors,
                                  std::vector<std::vector<uint8_t>>& storage) noexcept {
  unsigned num_sequences = 1 + r.u8() % 8;
  descriptors.resize(num_sequences);
  storage.resize(num_sequences);
  uint64_t max_n = 0;
  for (unsigned i = 0; i < num_sequences; ++i) {
    uint8_t shape = r.u8();
    uint8_t nbytes = static_cast<uint8_t>(1u << (shape % 6));
    int is_signed = (shape & 0x80) != 0 && nbytes <= 16;
    uint64_t n = r.u8() % 65;
    storage[i].resize(n * nbytes + 1);
    r.bytes(storage[i].data(), n * nbytes);
    descriptors[i] = sxt_sequence_descriptor{nbytes, n, storage[i].data(), is_signed};
    if (n > max_n) {
      max_n = n;
    }
  }
  return max_n;
}

} // namespace fz
