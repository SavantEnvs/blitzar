// Fuzz the inner-product PROVER (sxt_curve25519_prove_inner_product): vector folding, generator
// folding and multiexponentiation over attacker-chosen scalars, lengths and generator offsets.
#include "mayhem/harnesses/common.h"
#include "mayhem/harnesses/transcript.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  fz::init_once();
  fz::reader r{data, size};
  uint64_t n = 1 + r.u8() % 64;
  uint64_t generators_offset = r.u16() % 256;
  sxt_transcript transcript;
  fz::make_transcript(r, transcript);
  std::vector<sxt_curve25519_scalar> a_vector(n), b_vector(n);
  r.bytes(a_vector.data(), n * sizeof(sxt_curve25519_scalar));
  r.bytes(b_vector.data(), n * sizeof(sxt_curve25519_scalar));
  size_t num_rounds = fz::ceil_log2(n);
  std::vector<sxt_ristretto255_compressed> l_vector(num_rounds + 1), r_vector(num_rounds + 1);
  sxt_curve25519_scalar ap_value;
  sxt_curve25519_prove_inner_product(l_vector.data(), r_vector.data(), &ap_value, &transcript, n,
                                     generators_offset, a_vector.data(), b_vector.data());
  return 0;
}
