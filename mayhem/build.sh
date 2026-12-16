#!/usr/bin/env bash
#
# mayhem/build.sh — build hiredis-py's fuzz harnesses and its test interpreter.
#
# hiredis-py is a CPython extension (src/*.c) over the vendored hiredis RESP parser
# (vendor/hiredis, a git submodule). Each harness embeds the system CPython (libpython3 from apt)
# and links the extension's C sources in as a built-in module, so the fuzzed code is the
# extension + parser, compiled here with $SANITIZER_FLAGS, SanCov and DWARF 3. The same sources
# are compiled again with normal flags into `mayhem/out/hiredis-python`, the interpreter that
# mayhem/test.sh runs upstream's pytest suite with.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
[ -f vendor/hiredis/read.c ] || { echo "vendor/hiredis submodule is missing (checkout without submodules?)" >&2; exit 1; }

PY_INCLUDES=$(python3-config --includes)
PY_LIBS=$(python3-config --embed --ldflags)
# The extension's sources, exactly as setup.py lists them.
EXT_SRCS=(src/hiredis.c src/pack.c src/reader.c
          vendor/hiredis/alloc.c vendor/hiredis/async.c vendor/hiredis/hiredis.c vendor/hiredis/net.c
          vendor/hiredis/read.c vendor/hiredis/sds.c vendor/hiredis/sockcompat.c)
OUT="$SRC/mayhem/out"
mkdir -p "$OUT/fuzz" "$OUT/test"

# compile <objdir> <flags...> : every EXT_SRCS file to <objdir>/<name>.o, in parallel.
compile() {
  local dir="$1"; shift
  printf '%s\n' "${EXT_SRCS[@]}" | xargs -P "$MAYHEM_JOBS" -I{} sh -c \
    'f="$1"; shift; o="'"$dir"'/$(echo "$f" | tr / _).o"; exec "$@" -c "$f" -o "$o"' _ {} \
    "$CC" -std=c99 -Ivendor $PY_INCLUDES "$@"
}

# 1) The extension, sanitized + SanCov-instrumented, for the fuzzers.
# shellcheck disable=SC2086
compile "$OUT/fuzz" $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link -O1
# shellcheck disable=SC2086
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$OUT/lsan_off.o"
# shellcheck disable=SC2086
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"

# 2) Each harness twice: libFuzzer binary + standalone reproducer.
for h in fuzz_reader reader_bytes reader_decode pack_command; do
  # shellcheck disable=SC2086
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link -O1 $PY_INCLUDES \
      -c "mayhem/harnesses/$h.c" -o "$OUT/$h.o"
  # shellcheck disable=SC2086
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/$h.o" "$OUT"/fuzz/*.o \
      "$OUT/lsan_off.o" $PY_LIBS -o "$SRC/$h"
  # shellcheck disable=SC2086
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/standalone_main.o" "$OUT/$h.o" "$OUT"/fuzz/*.o \
      "$OUT/lsan_off.o" $PY_LIBS -o "$SRC/$h-standalone"
done

# 3) The test interpreter, with the project's normal flags (setup.py: -std=c99, -O2 by default).
# shellcheck disable=SC2086
compile "$OUT/test" -O2 -fPIC $COVERAGE_FLAGS
# shellcheck disable=SC2086
$CC -O2 $COVERAGE_FLAGS $PY_INCLUDES mayhem/harnesses/hiredis_python.c "$OUT"/test/*.o $PY_LIBS \
    -o "$OUT/hiredis-python"
echo "build.sh: built fuzz_reader reader_bytes reader_decode pack_command (+ -standalone) and mayhem/out/hiredis-python"
