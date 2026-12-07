// Fuzz sumcheck proof generation (sxt_prove_sumcheck) over the curve25519 scalar field and the
// grumpkin base field: attacker-chosen MLEs, product table, product terms and round challenges.
#include <utility>

#include "mayhem/harnesses/common.h"

#include "sxt/fieldgk/type/element.h"
#include "sxt/scalar25/type/element.h"

using namespace sxt;

template <class T> static void reduce(T& x) noexcept {
  // Keep elements below 2^252 so they are canonical in both fields.
  reinterpret_cast<uint8_t*>(&x)[31] &= 0x0f;
}

template <class T> static void run(fz::reader& r, unsigned field_id) noexcept {
  unsigned n = 1 + r.u8() % 32;
  unsigned num_mles = 1 + r.u8() % 4;
  unsigned num_products = 1 + r.u8() % 4;
  std::vector<std::pair<T, unsigned>> product_table(num_products);
  std::vector<unsigned> product_terms;
  unsigned round_degree = 0;
  for (auto& [multiplier, len] : product_table) {
    r.bytes(&multiplier, sizeof(T));
    reduce(multiplier);
    len = 1 + r.u8() % 4;
    round_degree = std::max(round_degree, len);
    for (unsigned j = 0; j < len; ++j) {
      product_terms.push_back(r.u8() % num_mles);
    }
  }
  std::vector<T> mles(size_t{n} * num_mles);
  for (auto& x : mles) {
    r.bytes(&x, sizeof(T));
    reduce(x);
  }
  sumcheck_descriptor descriptor{
      .mles = mles.data(),
      .product_table = product_table.data(),
      .product_terms = product_terms.data(),
      .n = n,
      .num_mles = num_mles,
      .num_products = num_products,
      .num_product_terms = static_cast<unsigned>(product_terms.size()),
      .round_degree = round_degree,
  };
  unsigned num_variables = std::max(fz::ceil_log2(n), 1u);
  std::vector<T> polynomials((round_degree + 1) * num_variables);
  std::vector<T> evaluation_point(num_variables);
  // Round challenges come from the rest of the input.
  auto f = [](T* challenge, void* context, const T* /*polynomial*/, unsigned /*len*/) noexcept {
    auto& rd = *static_cast<fz::reader*>(context);
    rd.bytes(challenge, sizeof(T));
    reduce(*challenge);
  };
  sxt_prove_sumcheck(polynomials.data(), evaluation_point.data(), field_id, &descriptor,
                     reinterpret_cast<void*>(+f), &r);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  fz::init_once();
  fz::reader r{data, size};
  if (r.u8() & 1) {
    run<fgkt::element>(r, SXT_FIELD_GRUMPKIN);
  } else {
    run<s25t::element>(r, SXT_FIELD_SCALAR255);
  }
  return 0;
}
