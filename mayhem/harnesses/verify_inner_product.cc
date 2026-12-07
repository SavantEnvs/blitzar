// Fuzz the inner-product proof VERIFIER with attacker-supplied proof data: compressed ristretto
// points (l/r vectors), scalars, and a library-built transcript (fuzzer-chosen label and
// messages), through sxt_curve25519_verify_inner_product.
#include "mayhem/harnesses/common.h"
#include "mayhem/harnesses/transcript.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  fz::init_once();
  fz::reader r{data, size};
  uint64_t n = 1 + r.u8() % 64;
  uint64_t generators_offset = r.u16() % 256;
  sxt_transcript transcript;
  fz::make_transcript(r, transcript);
  std::vector<sxt_curve25519_scalar> b_vector(n);
  r.bytes(b_vector.data(), n * sizeof(sxt_curve25519_scalar));
  sxt_curve25519_scalar product, ap_value;
  r.bytes(&product, sizeof(product));
  // a_commit must be a valid point: take one of the library's own generators. (The
  // implementation and docs order the arguments (generators, num_generators, offset).)
  sxt_ristretto255 a_commit;
  if (sxt_ristretto255_get_generators(&a_commit, 1, r.u8()) != 0) {
    return 0;
  }
  // The API requires l/r vectors of length ceil(log2(n)) (non-null when n > 1).
  size_t num_rounds = fz::ceil_log2(n);
  std::vector<sxt_ristretto255_compressed> l_vector(num_rounds + 1), r_vector(num_rounds + 1);
  r.bytes(l_vector.data(), num_rounds * sizeof(sxt_ristretto255_compressed));
  r.bytes(r_vector.data(), num_rounds * sizeof(sxt_ristretto255_compressed));
  r.bytes(&ap_value, sizeof(ap_value));
  (void)sxt_curve25519_verify_inner_product(&transcript, n, generators_offset, b_vector.data(),
                                            &product, &a_commit, l_vector.data(), r_vector.data(),
                                            &ap_value);
  return 0;
}
