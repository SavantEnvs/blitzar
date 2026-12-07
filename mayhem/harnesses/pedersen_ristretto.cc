// Fuzz ristretto255 Pedersen commitments over attacker-shaped sequence descriptors (element width,
// signedness, zero-length sequences), with library generators at an offset or caller generators.
#include "mayhem/harnesses/common.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  fz::init_once();
  fz::reader r{data, size};
  uint8_t mode = r.u8();
  uint64_t offset = r.u16() % 512;
  std::vector<sxt_sequence_descriptor> descriptors;
  std::vector<std::vector<uint8_t>> storage;
  uint64_t max_n = fz::parse_descriptors(r, descriptors, storage);
  std::vector<sxt_ristretto255_compressed> commitments(descriptors.size());
  if ((mode & 1) == 0) {
    sxt_curve25519_compute_pedersen_commitments(commitments.data(), descriptors.size(),
                                                descriptors.data(), offset);
  } else {
    std::vector<sxt_ristretto255> generators(max_n + 1);
    if (sxt_ristretto255_get_generators(generators.data(), max_n + 1, offset) != 0) {
      return 0;
    }
    sxt_curve25519_compute_pedersen_commitments_with_generators(
        commitments.data(), descriptors.size(), descriptors.data(), generators.data());
  }
  return 0;
}
