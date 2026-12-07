// Fuzz Pedersen commitments on bls12-381 G1, bn254 G1 and grumpkin (first byte picks the curve),
// reaching the curve/field arithmetic and point compression the ristretto targets never touch.
// Generators are each curve's standard generator or (bn254/grumpkin) the point at infinity.
#include "mayhem/harnesses/common.h"

#include "sxt/curve_bng1/constant/generator.h"
#include "sxt/curve_g1/constant/generator.h"
#include "sxt/curve_gk/constant/generator.h"

using namespace sxt;

template <class C, class E> static C to_c(const E& e, bool infinity) noexcept {
  C c{};
  std::memcpy(c.X, e.X.data(), sizeof(c.X));
  std::memcpy(c.Y, e.Y.data(), sizeof(c.Y));
  if constexpr (requires { c.infinity; }) {
    c.infinity = infinity;
  }
  return c;
}

template <class C, class G, class F>
static void run(fz::reader& r, const G& gen, size_t out_size, F f) noexcept {
  std::vector<sxt_sequence_descriptor> descriptors;
  std::vector<std::vector<uint8_t>> storage;
  uint64_t max_n = fz::parse_descriptors(r, descriptors, storage);
  std::vector<C> generators(max_n + 1);
  for (auto& g : generators) {
    g = to_c<C>(gen, (r.u8() & 0x7) == 0);
  }
  std::vector<uint8_t> commitments(out_size * descriptors.size());
  f(commitments.data(), descriptors.size(), descriptors.data(), generators.data());
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  fz::init_once();
  fz::reader r{data, size};
  switch (r.u8() % 3) {
  case 0:
    run<sxt_bls12_381_g1>(r, cg1cn::generator_affine_v, sizeof(sxt_bls12_381_g1_compressed),
                          [](void* out, uint32_t num, const sxt_sequence_descriptor* d,
                             const sxt_bls12_381_g1* g) {
                            sxt_bls12_381_g1_compute_pedersen_commitments_with_generators(
                                static_cast<sxt_bls12_381_g1_compressed*>(out), num, d, g);
                          });
    break;
  case 1:
    run<sxt_bn254_g1>(r, cn1cn::generator_affine_v, sizeof(sxt_bn254_g1),
                      [](void* out, uint32_t num, const sxt_sequence_descriptor* d,
                         const sxt_bn254_g1* g) {
                        sxt_bn254_g1_uncompressed_compute_pedersen_commitments_with_generators(
                            static_cast<sxt_bn254_g1*>(out), num, d, g);
                      });
    break;
  default:
    run<sxt_grumpkin>(r, cgkcn::generator_affine_v, sizeof(sxt_grumpkin),
                      [](void* out, uint32_t num, const sxt_sequence_descriptor* d,
                         const sxt_grumpkin* g) {
                        sxt_grumpkin_uncompressed_compute_pedersen_commitments_with_generators(
                            static_cast<sxt_grumpkin*>(out), num, d, g);
                      });
    break;
  }
  return 0;
}
