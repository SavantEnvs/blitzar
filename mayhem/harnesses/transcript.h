// Builds the sxt_transcript an inner-product harness passes to the API. The opaque C struct holds a
// serialized prft::transcript (a strobe128 state); only the library can produce a valid one, so the
// harness constructs it the way upstream's own test does (cbindings/inner_product_proof.t.cc:
// `prft::transcript transcript{"abc"}` + reinterpret_cast<sxt_transcript*>). Variety comes from a
// fuzzer-chosen label and up to 3 fuzzer-chosen messages appended through the public methods.
#pragma once

#include <cstring>
#include <new>
#include <string_view>

#include "mayhem/harnesses/common.h"
#include "sxt/base/container/span.h"
#include "sxt/proof/transcript/transcript.h"

namespace fz {

static_assert(sizeof(sxt::prft::transcript) <= sizeof(sxt_transcript));

inline void make_transcript(reader& r, sxt_transcript& out) noexcept {
  char label[32];
  size_t label_len = r.u8() % (sizeof(label) + 1);
  r.bytes(label, label_len);
  std::memset(&out, 0, sizeof(out));
  auto* t = new (&out) sxt::prft::transcript{std::string_view{label, label_len}};
  unsigned num_messages = r.u8() % 4;
  for (unsigned i = 0; i < num_messages; ++i) {
    char msg_label[16];
    size_t msg_label_len = r.u8() % (sizeof(msg_label) + 1);
    r.bytes(msg_label, msg_label_len);
    uint8_t msg[64];
    size_t msg_len = r.u8() % (sizeof(msg) + 1);
    r.bytes(msg, msg_len);
    t->append_message(std::string_view{msg_label, msg_label_len},
                      sxt::basct::cspan<uint8_t>{msg, msg_len});
  }
}

} // namespace fz
