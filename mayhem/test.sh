#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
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

# All 7 suites upstream registers with ctest (built by mayhem/build.sh with upstream's normal flags):
# libcheck suites galerautils (C + C++), gcache, galera (write sets, key sets, certification, saved
# state, IST), gcs (state messages, CC actions, group, core, fc) and gcomm (EVS, PC, GMCast, types).
# Each libcheck suite prints "NN%: Checks: N, Failures: F, Errors: E" per Suite; a check is a
# known-answer unit test. wsrep_test is plain C (loads/unloads the provider) and prints
# "Total tests failed: N": counted as one check.
T="$SRC/mayhem/build-test"
SUITES="$T/galerautils/tests/gu_tests $T/galerautils/tests/gu_tests++ $T/gcache/tests/gcache_tests \
$T/galera/tests/galera_check $T/gcs/src/unit_tests/gcs_tests $T/gcomm/test/check_gcomm"
WSREP_TEST="$T/wsrep/tests/wsrep_test"
work="$(mktemp -d)"; logs="$(mktemp -d)"; trap 'rm -rf "$work" "$logs"' EXIT
passed=0; failed=0
for t in $SUITES; do
  [ -x "$t" ] || { echo "missing test runner $t (build.sh should have built it)" >&2; exit 1; }
  log="$logs/$(basename "$t").log"
  ( cd "$work" && CK_FORK=yes "$t" ) > "$log" 2>&1; rc=$?
  read -r c f e < <(grep -E '^[0-9]+%: Checks: ' "$log" | awk -F'[:,]' '{c+=$3; f+=$5; e+=$7} END {print c+0, f+0, e+0}')
  bad=$(( f + e ))
  if [ "$c" -eq 0 ] || { [ "$rc" -ne 0 ] && [ "$bad" -eq 0 ]; }; then
    echo "$(basename "$t"): no results or rc=$rc" >&2; tail -20 "$log" >&2; bad=$(( bad + 1 )); c=$(( c + 1 ))
  fi
  echo "$(basename "$t"): checks=$c bad=$bad rc=$rc"
  passed=$(( passed + c - bad )); failed=$(( failed + bad ))
done
[ -x "$WSREP_TEST" ] || { echo "missing test runner $WSREP_TEST (build.sh should have built it)" >&2; exit 1; }
log="$logs/wsrep_test.log"
( cd "$work" && "$WSREP_TEST" ) > "$log" 2>&1; rc=$?
if [ "$rc" -eq 0 ] && grep -qx 'Total tests failed: 0' "$log"; then
  echo "wsrep_test: pass"; passed=$(( passed + 1 ))
else
  echo "wsrep_test: FAIL rc=$rc" >&2; tail -20 "$log" >&2; failed=$(( failed + 1 ))
fi
emit_ctrf "libcheck" "$passed" "$failed" 0
