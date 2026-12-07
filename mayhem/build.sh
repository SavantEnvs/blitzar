#!/usr/bin/env bash
#
# mayhem/build.sh — build blitzar's CPU code paths, the libFuzzer harnesses and the selftest.
#
# Upstream builds with Bazel + rules_cuda + a nix LLVM toolchain, compiling every component as CUDA
# (even CPU-only code includes <cuda_runtime.h> and contains kernels). The fuzz targets only use the
# CPU backend, so this script compiles the same sources directly with the base image's clang in
# CUDA *host-only* mode (-x cuda --cuda-host-only): device code is skipped, host code (the whole
# CPU backend) is compiled and instrumented. CUDA headers + static cudart come from the pinned
# toolkit subset at $CUDA_PATH (mayhem/Dockerfile); nothing is fetched here, so the build runs offline.
# Upstream targets libc++; with libstdc++ some upstream headers miss transitive includes, so
# <cstring>, <vector> and <memory_resource> are force-included, and gnu++2b lets libstdc++ treat
# __int128 as an integral type (upstream's -std=c++2b on libc++ does the same).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
: "${CUDA_PATH:=/opt/toolchains/deps/cuda-12.8}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS SRC CUDA_PATH

cd "$SRC"
OUT="$SRC/mayhem/build"
mkdir -p "$OUT/include"
# boost::stacktrace (sxt/base/error/stacktrace.cc) uses libbacktrace; gcc ships its header + archive.
GCC_LIB="$(dirname "$("$CXX" -print-libgcc-file-name --rtlib=libgcc 2>/dev/null || true)")"
for d in "$GCC_LIB" /usr/lib/gcc/x86_64-linux-gnu/*; do
  if [ -f "$d/include/backtrace.h" ] && [ -f "$d/libbacktrace.a" ]; then GCC_LIB="$d"; break; fi
done
cp -f "$GCC_LIB/include/backtrace.h" "$OUT/include/backtrace.h"

read -r -a SPDLOG_CFLAGS <<<"$(pkg-config --cflags spdlog)"
read -r -a SPDLOG_LIBS <<<"$(pkg-config --libs spdlog)"
CUDA_HOST=(-x cuda --cuda-host-only "--cuda-path=$CUDA_PATH" -nocudalib -Wno-unknown-cuda-version)
COMMON=(-std=gnu++2b -I"$SRC" -I"$OUT/include" "${SPDLOG_CFLAGS[@]}"
        -include cstring -include vector -include memory_resource -w)
LINK_LIBS=("$CUDA_PATH/lib/libcudart_static.a" "$GCC_LIB/libbacktrace.a" "${SPDLOG_LIBS[@]}"
           -ldl -lpthread -lrt -lm)

# Library sources: every non-test translation unit under sxt/ and cbindings/.
mapfile -t SOURCES < <(find sxt cbindings -name '*.cc' ! -name '*.t.cc' ! -path '*/test/*' \
                         ! -name '*_test.cc' | LC_ALL=C sort)

# compile_lib <objdir> <archive> <flags...>
compile_lib() {
  local objdir="$1" archive="$2"; shift 2
  rm -rf "$objdir" && mkdir -p "$objdir"
  printf '%s\n' "${SOURCES[@]}" | xargs -P "$MAYHEM_JOBS" -I{} bash -c '
    src="$1"; shift; objdir="$1"; shift
    exec "$CXX" "$@" -c "$src" -o "$objdir/$(echo "$src" | tr / _).o"' _ {} "$objdir" "$@"
  rm -f "$archive"
  ar rcs "$archive" "$objdir"/*.o
}

# 1) Sanitized + coverage-instrumented library for the fuzzers.
FUZZ_FLAGS=(${SANITIZER_FLAGS} ${DEBUG_FLAGS} -O1 -fsanitize=fuzzer-no-link)
compile_lib "$OUT/obj-fuzz" "$OUT/libblitzar-fuzz.a" "${CUDA_HOST[@]}" "${COMMON[@]}" "${FUZZ_FLAGS[@]}"

# 2) The harnesses: libFuzzer binary + standalone reproducer each.
"$CXX" ${SANITIZER_FLAGS} ${DEBUG_FLAGS} -c mayhem/lsan_off.cc -o "$OUT/lsan_off.o"
"$CC" ${SANITIZER_FLAGS} ${DEBUG_FLAGS} -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"
HARNESSES=(verify_inner_product prove_inner_product pedersen_ristretto pedersen_curves
           fixed_multiexp partition_table_file sumcheck)
for h in "${HARNESSES[@]}"; do
  "$CXX" "${CUDA_HOST[@]}" "${COMMON[@]}" "${FUZZ_FLAGS[@]}" -c "mayhem/harnesses/$h.cc" -o "$OUT/$h.o"
  "$CXX" ${SANITIZER_FLAGS} ${DEBUG_FLAGS} $LIB_FUZZING_ENGINE "$OUT/$h.o" "$OUT/lsan_off.o" \
    "$OUT/libblitzar-fuzz.a" "${LINK_LIBS[@]}" -o "$SRC/$h"
  "$CXX" ${SANITIZER_FLAGS} ${DEBUG_FLAGS} "$OUT/$h.o" "$OUT/standalone_main.o" "$OUT/lsan_off.o" \
    "$OUT/libblitzar-fuzz.a" "${LINK_LIBS[@]}" -o "$SRC/$h-standalone"
done

# 3) Functional selftest with the project's normal flags (no sanitizers), run by mayhem/test.sh.
TEST_FLAGS=(-O2 ${COVERAGE_FLAGS})
compile_lib "$OUT/obj-test" "$OUT/libblitzar-test.a" "${CUDA_HOST[@]}" "${COMMON[@]}" "${TEST_FLAGS[@]}"
"$CXX" "${CUDA_HOST[@]}" "${COMMON[@]}" "${TEST_FLAGS[@]}" -c mayhem/selftest.cc -o "$OUT/selftest.o"
"$CXX" ${COVERAGE_FLAGS} "$OUT/selftest.o" "$OUT/libblitzar-test.a" "${LINK_LIBS[@]}" \
  -o "$OUT/blitzar_selftest"

# 4) Upstream's own Catch2 unit tests (upstream CI: `bazel test //...`), one binary per *.t.cc as
#    Bazel does, same normal flags, linked against the test library above plus the test helpers
#    (sxt/**/test/*.cc, *driver_test.cc). mayhem/unit_tests.exceptions lists the ones not built
#    (nobuild, empty) and the GPU-only ones mayhem/test.sh does not run.
mapfile -t SOURCES < <(find sxt cbindings -name '*.cc' ! -name '*.t.cc' \( -path '*/test/*' -o \
                         -name '*_test.cc' \) | LC_ALL=C sort)
compile_lib "$OUT/obj-testsupport" "$OUT/libblitzar-testsupport.a" "${CUDA_HOST[@]}" "${COMMON[@]}" \
  "${TEST_FLAGS[@]}"
rm -rf "$OUT/unit" && mkdir -p "$OUT/unit"
mapfile -t UNIT_TESTS < <(find sxt cbindings -name '*.t.cc' | LC_ALL=C sort |
  grep -vxF -f <(awk '$2 == "nobuild" || $2 == "empty" { print $1 }' mayhem/unit_tests.exceptions))
UNIT_LINK=("$OUT/libblitzar-testsupport.a" "$OUT/libblitzar-test.a" /usr/lib/libCatch2Main.a
           /usr/lib/libCatch2.a "${LINK_LIBS[@]}")
export OUT
printf '%s\n' "${UNIT_TESTS[@]}" | xargs -P "$MAYHEM_JOBS" -I{} bash -c '
  src="$1"; shift; bin="$OUT/unit/$(echo "${src%.t.cc}" | tr / _)"
  n="$1"; shift; cflags=("${@:1:$n}"); shift "$n"
  "$CXX" "${cflags[@]}" -c "$src" -o "$bin.o" && "$CXX" ${COVERAGE_FLAGS} "$bin.o" "$@" -o "$bin" &&
    rm -f "$bin.o"' _ {} \
  $(( ${#CUDA_HOST[@]} + ${#COMMON[@]} + ${#TEST_FLAGS[@]} )) "${CUDA_HOST[@]}" "${COMMON[@]}" \
  "${TEST_FLAGS[@]}" "${UNIT_LINK[@]}"
echo "build.sh: done"
