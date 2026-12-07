// Fuzz the precomputed partition-table FILE format read by sxt_multiexp_handle_new_from_file
// (in_memory_partition_table_accessor: a 4-byte window width followed by raw table elements),
// then run a fixed multiexponentiation over the loaded table.
// Input: 1 byte curve selector, 1 byte n, then the table file contents.
#include <unistd.h>

#include <string>

#include "mayhem/harnesses/common.h"

#include "sxt/curve21/type/compact_element.h"
#include "sxt/curve21/type/element_p3.h"
#include "sxt/curve_bng1/type/compact_element.h"
#include "sxt/curve_g1/type/compact_element.h"
#include "sxt/curve_gk/type/compact_element.h"

using namespace sxt;

static const size_t table_element_size[4] = {
    sizeof(c21t::compact_element),
    sizeof(cg1t::compact_element),
    sizeof(cn1t::compact_element),
    sizeof(cgkt::compact_element),
};

static std::string scratch_path() noexcept {
  const char* dir = std::getenv("TMPDIR");
  std::string path = std::string{dir != nullptr && *dir ? dir : "/tmp"} + "/blitzar-table-XXXXXX";
  int fd = mkstemp(path.data());
  if (fd < 0) {
    std::abort();
  }
  close(fd);
  return path;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  fz::init_once();
  static const std::string path = scratch_path();
  if (size < 2 + sizeof(unsigned)) {
    return -1;
  }
  unsigned curve_id = data[0] % 4;
  unsigned n = 1 + data[1] % 32;
  data += 2;
  size -= 2;
  // The reader asserts that the table body is a whole number of elements
  // (SXT_RELEASE_ASSERT(size % sizeof(T) == 0) in in_memory_partition_table_accessor).
  size_t elt = table_element_size[curve_id];
  size_t body = (size - sizeof(unsigned)) / elt * elt;
  if (body == 0) {
    return -1;
  }
  unsigned window_width;
  std::memcpy(&window_width, data, sizeof(window_width));
  // copy_generators/host_view assert the table holds ceil(n / width) partitions of 2^width
  // entries: size n to what this table holds when the header is in range.
  if (window_width > 0 && window_width < 32) {
    size_t num_partitions = (body / elt) >> window_width;
    if (num_partitions == 0) {
      return -1;
    }
    size_t cap = num_partitions * window_width;
    if (n > cap) {
      n = static_cast<unsigned>(cap);
    }
  }
  FILE* f = std::fopen(path.c_str(), "wb");
  if (f == nullptr) {
    std::abort();
  }
  std::fwrite(data, 1, sizeof(unsigned) + body, f);
  std::fclose(f);

  auto handle = sxt_multiexp_handle_new_from_file(curve_id, path.c_str());
  std::vector<uint8_t> scalars(n);
  for (unsigned i = 0; i < n; ++i) {
    scalars[i] = static_cast<uint8_t>(i * 37 + 11);
  }
  std::vector<uint64_t> res(sizeof(c21t::element_p3) / sizeof(uint64_t) + 1);
  sxt_fixed_multiexponentiation(res.data(), handle, 1, 1, n, scalars.data());
  sxt_multiexp_handle_free(handle);
  return 0;
}
