// Known-answer functional test for the blitzar C API on the CPU backend.
// Prints one "<name> <value>" line per check; mayhem/test.sh diffs them against
// mayhem/selftest.expected (golden values) and also checks the self-consistency lines
// (prove -> verify round trip, tampered proof rejected, both Pedersen entry points agree).
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <vector>

#include "cbindings/blitzar_api.h"
#include "sxt/curve_bng1/constant/generator.h"
#include "sxt/curve_g1/constant/generator.h"
#include "sxt/curve_g1/type/element_affine.h"
#include "sxt/curve_gk/constant/generator.h"
#include "sxt/scalar25/type/element.h"

using namespace sxt;

static void hex(const char* name, const void* p, size_t n) {
  std::printf("%s ", name);
  for (size_t i = 0; i < n; ++i) {
    std::printf("%02x", static_cast<const uint8_t*>(p)[i]);
  }
  std::printf("\n");
}

template <class C, class E> static C to_c(const E& e) {
  C c{};
  std::memcpy(c.X, e.X.data(), sizeof(c.X));
  std::memcpy(c.Y, e.Y.data(), sizeof(c.Y));
  return c;
}

static sxt_curve25519_scalar scalar(uint64_t v) {
  sxt_curve25519_scalar s{};
  std::memcpy(s.bytes, &v, sizeof(v));
  return s;
}

int main() {
  const sxt_config config = {SXT_CPU_BACKEND, 16};
  if (sxt_init(&config) != 0) {
    return 1;
  }

  // Pedersen commitments, ristretto255.
  const uint8_t d8[] = {1, 2, 3, 250};
  const uint16_t d16[] = {0x1234, 0xffff, 7};
  const int8_t ds[] = {-1, 5, -128};
  std::vector<sxt_sequence_descriptor> desc = {
      {1, 4, d8, 0},
      {2, 3, reinterpret_cast<const uint8_t*>(d16), 0},
      {1, 3, reinterpret_cast<const uint8_t*>(ds), 1},
      {4, 0, nullptr, 0},
  };
  std::vector<sxt_ristretto255_compressed> commits(desc.size()), commits2(desc.size());
  sxt_curve25519_compute_pedersen_commitments(commits.data(), desc.size(), desc.data(), 3);
  hex("pedersen_u8", &commits[0], 32);
  hex("pedersen_u16", &commits[1], 32);
  hex("pedersen_signed", &commits[2], 32);
  hex("pedersen_empty", &commits[3], 32);
  std::vector<sxt_ristretto255> gens(4);
  sxt_ristretto255_get_generators(gens.data(), 4, 3);
  hex("generator3", &gens[0], sizeof(sxt_ristretto255));
  sxt_curve25519_compute_pedersen_commitments_with_generators(commits2.data(), desc.size(),
                                                              desc.data(), gens.data());
  std::printf("pedersen_entry_points_agree %d\n",
              std::memcmp(commits.data(), commits2.data(), 32 * commits.size()) == 0);

  // Other curves: commit to {3, 4} with the standard generator twice -> 7 * G.
  const uint8_t d34[] = {3, 4};
  sxt_sequence_descriptor d{1, 2, d34, 0};
  {
    // The implementation reads generators as cg1t::element_affine (X, Y, infinity: 104 bytes),
    // not the 96-byte sxt_bls12_381_g1 the header declares; pass the type it actually reads.
    cg1t::element_affine gs[2] = {cg1cn::generator_affine_v, cg1cn::generator_affine_v};
    sxt_bls12_381_g1_compressed out;
    sxt_bls12_381_g1_compute_pedersen_commitments_with_generators(
        &out, 1, &d, reinterpret_cast<const sxt_bls12_381_g1*>(gs));
    hex("bls12_381_7g", &out, sizeof(out));
  }
  {
    auto g = to_c<sxt_bn254_g1>(cn1cn::generator_affine_v);
    sxt_bn254_g1 gs[2] = {g, g};
    sxt_bn254_g1 out{};
    sxt_bn254_g1_uncompressed_compute_pedersen_commitments_with_generators(&out, 1, &d, gs);
    // X, Y, infinity only: the struct tail is padding the library leaves uninitialized.
    hex("bn254_7g", &out, offsetof(sxt_bn254_g1, infinity) + 1);
  }
  {
    auto g = to_c<sxt_grumpkin>(cgkcn::generator_affine_v);
    sxt_grumpkin gs[2] = {g, g};
    sxt_grumpkin out{};
    sxt_grumpkin_uncompressed_compute_pedersen_commitments_with_generators(&out, 1, &d, gs);
    // X, Y, infinity only: the struct tail is padding the library leaves uninitialized.
    hex("grumpkin_7g", &out, offsetof(sxt_grumpkin, infinity) + 1);
  }

  // Fixed / packed / variable-length multiexponentiation over generators 0..7.
  std::vector<sxt_ristretto255> g8(8);
  sxt_ristretto255_get_generators(g8.data(), 8, 0);
  auto handle = sxt_multiexp_handle_new(SXT_CURVE_RISTRETTO255, g8.data(), 8);
  {
    uint8_t scalars[16];
    for (int i = 0; i < 16; ++i) {
      scalars[i] = static_cast<uint8_t>(i * 17 + 1);
    }
    sxt_ristretto255 res[2];
    sxt_fixed_multiexponentiation(res, handle, 1, 2, 8, scalars);
    hex("fixed_multiexp", res, sizeof(res));
    unsigned bits[2] = {3, 9};
    unsigned lengths[2] = {2, 5};
    sxt_fixed_packed_multiexponentiation(res, handle, bits, 2, 5, scalars);
    hex("packed_multiexp", res, sizeof(res));
    sxt_fixed_vlen_multiexponentiation(res, handle, bits, lengths, 2, scalars);
    hex("vlen_multiexp", res, sizeof(res));
  }

  // Inner product proof: prove, then verify against a_commit = sum a_i * g_(offset+i).
  {
    const uint64_t n = 5, offset = 0;
    std::vector<sxt_curve25519_scalar> a, b;
    for (uint64_t i = 0; i < n; ++i) {
      a.push_back(scalar(i * 3 + 2));
      b.push_back(scalar(i * 5 + 1));
    }
    uint64_t product = 0;
    for (uint64_t i = 0; i < n; ++i) {
      product += (i * 3 + 2) * (i * 5 + 1);
    }
    sxt_curve25519_scalar prod = scalar(product);
    sxt_transcript t1{}, t2{};
    std::memcpy(t1.bytes, "selftest", 8);
    t2 = t1;
    sxt_ristretto255_compressed l[3], r[3];
    sxt_curve25519_scalar ap;
    sxt_curve25519_prove_inner_product(l, r, &ap, &t1, n, offset, a.data(), b.data());
    hex("ip_l", l, sizeof(l));
    hex("ip_r", r, sizeof(r));
    hex("ip_ap", &ap, sizeof(ap));
    std::vector<uint8_t> ascalars(n);
    for (uint64_t i = 0; i < n; ++i) {
      ascalars[i] = a[i].bytes[0];
    }
    sxt_ristretto255 a_commit;
    sxt_fixed_multiexponentiation(&a_commit, handle, 1, 1, n, ascalars.data());
    sxt_transcript t3 = t2;
    std::printf("ip_verify_valid %d\n", sxt_curve25519_verify_inner_product(
                                            &t2, n, offset, b.data(), &prod, &a_commit, l, r, &ap));
    ap.bytes[0] ^= 1;
    std::printf("ip_verify_tampered %d\n",
                sxt_curve25519_verify_inner_product(&t3, n, offset, b.data(), &prod, &a_commit, l,
                                                    r, &ap));
  }
  sxt_multiexp_handle_free(handle);

  // Sumcheck (upstream's cbindings example): mles {8, 3}, one product of length 1.
  {
    s25t::element mles[2] = {}, polys[2] = {}, point[1] = {};
    mles[0].data()[0] = 8;
    mles[1].data()[0] = 3;
    std::pair<s25t::element, unsigned> table[1] = {{s25t::element{}, 1}};
    table[0].first.data()[0] = 1;
    unsigned terms[1] = {0};
    sumcheck_descriptor sd{mles, table, terms, 2, 1, 1, 1, 1};
    auto f = [](s25t::element* r, void*, const s25t::element* p, unsigned) noexcept {
      *r = p[0];
    };
    sxt_prove_sumcheck(polys, point, SXT_FIELD_SCALAR255, &sd, reinterpret_cast<void*>(+f),
                       nullptr);
    hex("sumcheck_polys", polys, sizeof(polys));
    hex("sumcheck_point", point, sizeof(point));
  }
  std::printf("selftest_done 1\n");
  return 0;
}
