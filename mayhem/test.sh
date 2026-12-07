#!/usr/bin/env bash
#
# mayhem/test.sh — run what mayhem/build.sh built with normal flags:
#  1) upstream's own Catch2 unit tests (mayhem/build/unit/*, one binary per sxt/ and cbindings/
#     *.t.cc), except the GPU-only TEST_CASEs and SECTIONs listed in mayhem/unit_tests.exceptions;
#     each Catch2 TEST_CASE (or listed TEST_CASE/SECTION run) counts as one CTRF test;
#  2) blitzar's known-answer selftest, comparing every "<check> <value>" line with
#     mayhem/selftest.expected. The checks cover Pedersen commitments on all four curves,
#     fixed/packed/variable-length multiexponentiation, the inner product prove -> verify round trip
#     (and rejection of a tampered proof) and sumcheck proving.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

runner="$SRC/mayhem/build/blitzar_selftest"
expected="$SRC/mayhem/selftest.expected"
if [ ! -x "$runner" ]; then
  echo "test.sh: $runner missing — run mayhem/build.sh first" >&2
  emit_ctrf "catch2+blitzar-selftest" 0 1
  exit 1
fi
passed=0 failed=0 skipped=0

# 1) Upstream unit tests.
units="$SRC/mayhem/build/unit"
exceptions="$SRC/mayhem/unit_tests.exceptions"
logs="$(mktemp -d)"
trap 'rm -rf "$logs"' EXIT
plan="$logs/plan"
# One plan line per binary run: "<log key> <binary> [catch2 args, xargs-quoted]". A "partial" file
# runs once per "run" line (log key <binary>.<n>); every other run file is run whole.
while read -r src; do
  bin="$(echo "${src%.t.cc}" | tr / _)"
  action="$(awk -v s="$src" '$1 == s { print $2; exit }' "$exceptions")"
  case "$action" in
    nobuild|empty) continue ;;
    skip) skipped=$((skipped + 1)); continue ;;
    partial)
      n=0
      while read -r args; do
        n=$((n + 1)); echo "$bin.$n $bin $args" >> "$plan"
      done < <(awk -v s="$src" '$1 == s && $2 == "run" { sub(/^[^ ]+ run /, ""); print }' "$exceptions")
      [ "$n" -gt 0 ] || { echo "FAIL $src: partial without run lines"; failed=$((failed + 1)); }
      continue ;;
    cpu-only) filter='~*gpu*' ;;
    *) filter='' ;;
  esac
  echo "$bin $bin${filter:+ $filter}" >> "$plan"   # no trailing blank (xargs -L)
done < <(find sxt cbindings -name '*.t.cc' | LC_ALL=C sort)
if [ ! -s "$plan" ] || [ ! -d "$units" ]; then
  echo "test.sh: no upstream unit tests under $units — run mayhem/build.sh first" >&2
  failed=$((failed + 1))
else
  export units logs
  xargs -P "$(nproc)" -L1 bash -c '
    key="$1" bin="$2"; shift 2
    if [ ! -x "$units/$bin" ]; then echo missing > "$logs/$key.rc"; exit 0; fi
    (cd "$logs" && "$units/$bin" "$@" -r xml -o "$logs/$key.xml" > "$logs/$key.out" 2>&1)
    echo $? > "$logs/$key.rc"' _ < "$plan"
  while read -r key bin _; do
    rc="$(cat "$logs/$key.rc" 2>/dev/null || echo missing)"
    cases="$(grep -o '<OverallResultsCases successes="[0-9]*" failures="[0-9]*"' \
               "$logs/$key.xml" 2>/dev/null | tail -1 | grep -o '[0-9]*' | tr '\n' ' ')"
    read -r ok bad <<<"${cases:-0 0}"
    if [ "$rc" != 0 ] && [ "${bad:-0}" -eq 0 ]; then bad=1; fi
    if [ "${ok:-0}" -eq 0 ] && [ "${bad:-0}" -eq 0 ]; then bad=1; fi
    if [ "$key" != "$bin" ]; then
      # A "run" line: exactly one passing test case with at least one passing assertion, so a
      # misspelt TEST_CASE or SECTION name cannot pass vacuously.
      asserts="$(grep -o '<OverallResults successes="[0-9]*"' "$logs/$key.xml" 2>/dev/null \
                 | tail -1 | grep -o '[0-9]*')"
      if [ "$bad" -eq 0 ] && { [ "$ok" -ne 1 ] || [ "${asserts:-0}" -eq 0 ]; }; then
        ok=0 bad=1
      fi
    fi
    passed=$((passed + ok)); failed=$((failed + bad))
    if [ "$bad" -ne 0 ]; then
      echo "FAIL unit test $key (exit $rc, $bad failed test case(s)):"
      tail -n 20 "$logs/$key.out" 2>/dev/null
    fi
  done < "$plan"
  echo "test.sh: upstream unit tests: $(wc -l < "$plan") binary runs, $skipped GPU-only files skipped"
fi

# 2) Known-answer selftest.
actual="$("$runner" 2>/dev/null)"
rc=$?
while read -r name value; do
  [ -n "$name" ] || continue
  got="$(printf '%s\n' "$actual" | awk -v n="$name" '$1 == n { print $2; exit }')"
  if [ "$got" = "$value" ]; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
    echo "FAIL $name: expected $value, got ${got:-<missing>}"
  fi
done < "$expected"
if [ "$rc" -ne 0 ]; then
  echo "FAIL selftest exited with status $rc"
  failed=$((failed + 1))
fi
emit_ctrf "catch2+blitzar-selftest" "$passed" "$failed" "$skipped"
