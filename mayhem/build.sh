#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# 1) Upstream's own CMake build of the static libraries, instrumented. Upstream's default build
#    type (Release: -O2) is kept, as shipped in production packages, but with asserts on. fuzzer-no-link adds
#    SanCov to the library objects so the fuzzer sees edges inside galera, not just the harness.
# UBSan's `enum` check is relaxed (only it; ASan and the rest of UBSan stay on and halting): the
# wire parsers cast the type/state byte to an enum and range-check it on the next line
# (pc_message.hpp:288, gcs_state_msg.cpp:84), so the check fires on nearly every input and the
# fuzzer never gets past the first byte. Out-of-range values that are later USED as an index are
# still caught by ASan (e.g. gcs_node_state_to_str).
UBSAN_RELAX="-fno-sanitize=enum"
# Asserts stay ON: upstream's cmake/compiler.cmake adds -DNDEBUG for every non-Debug build type;
# CMake emits CXX_DEFINES before CXX_FLAGS, so -UNDEBUG here wins (Debug would also bring
# GU_DBUG_ON sync points and -O0, which we don't want).
FUZZ_FLAGS="$SANITIZER_FLAGS $UBSAN_RELAX -fsanitize=fuzzer-no-link $DEBUG_FLAGS -UNDEBUG"
B="$SRC/mayhem/build-fuzz"
# CMAKE_<LANG>_FLAGS_RELEASE is appended after CMAKE_<LANG>_FLAGS, and CMake's default for it is
# "-O3 -DNDEBUG": keep the -O3, drop that second -DNDEBUG.
cmake -S "$SRC" -B "$B" -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_C_FLAGS="$FUZZ_FLAGS" -DCMAKE_CXX_FLAGS="$FUZZ_FLAGS" \
      -DCMAKE_C_FLAGS_RELEASE=-O3 -DCMAKE_CXX_FLAGS_RELEASE=-O3
cmake --build "$B" -j"$MAYHEM_JOBS" --target galera gcs gcomm gcache galerautils galerautilsxx

# UBSan `alignment` is relaxed on ONE file, galerautils/src/gu_mmh3.c (ASan and every other check stay
# on there; alignment stays on everywhere else, e.g. key_set.hpp). gu_mmh128_append() casts the
# caller's byte pointer to `const uint64_t*` and memcpy()s each 16-byte block out of it
# (gu_mmh3.c:341/166/346): upstream's deliberate unaligned-read hashing. It runs on every record
# set's checksum, so every valid write set the production WriteSetOut emits stopped there before a
# single record was parsed. The object is recompiled with upstream's own defines/flags plus the
# relaxation and replaces the same member of libgalerautils.a.
GUF="$B/galerautils/src/CMakeFiles/galerautils.dir/flags.make"
MM="$B/mmh3-relaxed"; mkdir -p "$MM"
# shellcheck disable=SC2046
$CC $(sed -n 's/^C_DEFINES = //p' "$GUF") -UNDEBUG $(sed -n 's/^C_INCLUDES = //p' "$GUF") \
    $(sed -n 's/^C_FLAGS = //p' "$GUF") -fno-sanitize=alignment \
    -c "$SRC/galerautils/src/gu_mmh3.c" -o "$MM/gu_mmh3.c.o"
ar r "$B/galerautils/src/libgalerautils.a" "$MM/gu_mmh3.c.o"

# Reuse the exact preprocessor definitions upstream compiles libgalera with: headers change
# layout with them.
DEFS="$(sed -n 's/^CXX_DEFINES = //p' "$B/galera/src/CMakeFiles/galera.dir/flags.make")"
INC="-I$SRC -I$SRC/common -I$SRC/galera/src -I$SRC/galerautils/src -I$SRC/gcache/src \
-I$SRC/gcomm/src -I$SRC/gcs/src -I$SRC/wsrep/src -isystem $SRC/asio"
GU="$B/galerautils/src/libgalerautilsxx.a $B/galerautils/src/libgalerautils.a \
$B/galerautils/src/libgalerautils_hw_crc32c.a $B/galerautils/src/libgalerautils_log.a"
LIBS="$B/galera/src/libgalera.a $B/gcs/src/libgcs.a $B/gcomm/src/libgcomm.a \
$B/gcache/src/libgcache.a $GU $GU -lssl -lcrypto -lpthread -lrt"

# 2) Harnesses: one libFuzzer binary + one -standalone reproducer each; LSan off in both.
O="$SRC/mayhem/build-fuzz/harness"
mkdir -p "$O"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$O/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$O/standalone_main.o"
HARNESSES="fuzz_period fuzz_uri fuzz_config fuzz_writeset_ng fuzz_writeset_v2 fuzz_gcs_state_msg \
fuzz_gmcast_message fuzz_viewstate fuzz_evs_message fuzz_pc_message fuzz_saved_state \
fuzz_gcache_recover fuzz_gcs_group"
for h in $HARNESSES; do
  # -UNDEBUG after $DEFS (which carries upstream's -DNDEBUG): the harness must see the same
  # #ifndef NDEBUG class layouts (key_entry_ng.hpp) as the libraries.
  $CXX -std=c++11 $FUZZ_FLAGS -O1 $DEFS -UNDEBUG $INC -c "$SRC/mayhem/harnesses/$h.cpp" -o "$O/$h.o"

  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$O/$h.o" "$O/lsan_off.o" $LIBS -o "$SRC/$h"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$O/standalone_main.o" "$O/$h.o" "$O/lsan_off.o" $LIBS -o "$SRC/$h-standalone"
done

# 3) Upstream unit tests (libcheck), separate build with upstream's normal flags.
T="$SRC/mayhem/build-test"
env -u CFLAGS -u CXXFLAGS -u LDFLAGS cmake -S "$SRC" -B "$T" -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
# All 7 suites upstream registers with ctest; wsrep_test dlopen()s the galera_smm provider module.
# (check_gcomm_nondet and ssl_test are upstream's manual-only, nondeterministic tests: not built.)
cmake --build "$T" -j"$MAYHEM_JOBS" --target gu_tests gu_tests++ gcache_tests galera_check gcs_tests \
      check_gcomm wsrep_test galera_smm
