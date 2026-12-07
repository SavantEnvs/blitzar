// Fuzz fixed-generator multiexponentiation through a sxt_multiexp_handle: the fixed-width,
// packed (per-output bit widths) and variable-length (per-output lengths) entry points, on all
// four curves. The variable-length path is where upstream fixed an overflow in the scalar-buffer
// size computation (8e35da994e, make_scalars_span / count_products).
#include "mayhem/harnesses/common.h"

#include "sxt/curve_bng1/constant/generator.h"
#include "sxt/curve_g1/constant/generator.h"
#include "sxt/curve_gk/constant/generator.h"

using namespace sxt;

static constexpr unsigned num_generators = 32;
static constexpr size_t max_scalar_bytes = 1u << 20;
static constexpr size_t max_result_size = sizeof(sxt_ristretto255); // largest result element

// For bls12-381, bn254 and grumpkin the handle takes projective generators (the backend's element
// type is element_p2, cbindings/base/curve_id_utility.h), i.e. the sxt_*_p2 structs.
template <class C, class E> static std::vector<C> repeat_generator(const E& e) noexcept {
  static_assert(sizeof(C) == sizeof(E));
  C c;
  std::memcpy(&c, &e, sizeof(c));
  return std::vector<C>(num_generators, c);
}

// One handle per curve, built once and only read afterwards.
static sxt_multiexp_handle* handle_for(unsigned curve_id) noexcept {
  static sxt_multiexp_handle* handles[4] = {
      [] {
        std::vector<sxt_ristretto255> g(num_generators);
        if (sxt_ristretto255_get_generators(g.data(), num_generators, 0) != 0) {
          std::abort();
        }
        return sxt_multiexp_handle_new(SXT_CURVE_RISTRETTO255, g.data(), num_generators);
      }(),
      [] {
        auto g = repeat_generator<sxt_bls12_381_g1_p2>(cg1cn::generator_p2_v);
        return sxt_multiexp_handle_new(SXT_CURVE_BLS_381, g.data(), num_generators);
      }(),
      [] {
        auto g = repeat_generator<sxt_bn254_g1_p2>(cn1cn::generator_p2_v);
        return sxt_multiexp_handle_new(SXT_CURVE_BN_254, g.data(), num_generators);
      }(),
      [] {
        auto g = repeat_generator<sxt_grumpkin_p2>(cgkcn::generator_p2_v);
        return sxt_multiexp_handle_new(SXT_CURVE_GRUMPKIN, g.data(), num_generators);
      }(),
  };
  return handles[curve_id];
}

// Partition tables use upstream's default window width of 16 (2^16 precomputed sums per 16
// generators), which takes seconds per curve under ASan. Upstream reads the width from
// BLITZAR_PARTITION_WINDOW_WIDTH once per process; set it to 8 before anything reads it, then
// build the four handles up front. Both stay fixed for the whole run.
extern "C" int LLVMFuzzerInitialize(int*, char***) {
  setenv("BLITZAR_PARTITION_WINDOW_WIDTH", "8", 1);
  fz::init_once();
  for (unsigned curve_id = 0; curve_id < 4; ++curve_id) {
    (void)handle_for(curve_id);
  }
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  fz::init_once();
  fz::reader r{data, size};
  uint8_t sel = r.u8();
  unsigned curve_id = sel % 4;
  unsigned mode = (sel >> 2) % 3;
  auto handle = handle_for(curve_id);
  unsigned num_outputs = 1 + r.u8() % 8;
  std::vector<uint64_t> res((max_result_size * num_outputs) / sizeof(uint64_t));
  std::vector<uint8_t> scalars;
  if (mode == 0) {
    // scalars: element_num_bytes * num_outputs * n bytes (cpu_backend::fixed_multiexponentiation)
    unsigned element_num_bytes = 1 + r.u8() % 32;
    unsigned n = r.u8() % (num_generators + 1);
    scalars.resize(size_t{element_num_bytes} * num_outputs * n + 1);
    r.bytes(scalars.data(), scalars.size() - 1);
    sxt_fixed_multiexponentiation(res.data(), handle, element_num_bytes, num_outputs, n,
                                  scalars.data());
    return 0;
  }
  // Per-output bit widths; the API requires each width to be positive (make_scalars_span).
  std::vector<unsigned> output_bit_table(num_outputs);
  uint64_t bit_sum = 0;
  for (auto& w : output_bit_table) {
    w = 1 + r.u16() % 512;
    bit_sum += w;
  }
  size_t output_num_bytes = (bit_sum + 7) / 8;
  if (mode == 1) {
    unsigned n = r.u8() % (num_generators + 1);
    if (output_num_bytes * n > max_scalar_bytes) {
      return -1;
    }
    scalars.resize(output_num_bytes * n + 1);
    r.bytes(scalars.data(), scalars.size() - 1);
    sxt_fixed_packed_multiexponentiation(res.data(), handle, output_bit_table.data(),
                                         num_outputs, n, scalars.data());
    return 0;
  }
  // Variable-length: lengths must be sorted ascending (make_scalars_span) and fit the handle.
  std::vector<unsigned> output_lengths(num_outputs);
  unsigned len = 0;
  for (auto& l : output_lengths) {
    len += r.u8() % 9;
    if (len > num_generators) {
      len = num_generators;
    }
    l = len;
  }
  if (output_num_bytes * len > max_scalar_bytes) {
    return -1;
  }
  scalars.resize(output_num_bytes * len + 1);
  r.bytes(scalars.data(), scalars.size() - 1);
  sxt_fixed_vlen_multiexponentiation(res.data(), handle, output_bit_table.data(),
                                     output_lengths.data(), num_outputs, scalars.data());
  return 0;
}
