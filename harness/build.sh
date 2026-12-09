#!/usr/bin/env bash
# Build the NMEA2000 library sources (src/) with ASan/UBSan and libFuzzer coverage
# straight from clang++, no CMake, and link the three harnesses.
#
#   harness/build.sh /path/to/NMEA2000 /path/to/output-dir
#
# Needs clang++ (tested with 18) and objcopy.
set -euo pipefail
SRC="${1:?NMEA2000 source dir}"
OUT="${2:?output dir}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OBJ="$OUT/obj"
mkdir -p "$OUT" "$OBJ"

FLAGS="-std=gnu++17 -O1 -g -fno-omit-frame-pointer -fsanitize=fuzzer-no-link,address,undefined ${EXTRA_FLAGS:-} -I$SRC/src -I$HERE -Wno-deprecated-declarations"
LIBSRCS="N2kMsg.cpp N2kStream.cpp N2kMessages.cpp N2kTimer.cpp Seasmart.cpp N2kDeviceList.cpp N2kGroupFunction.cpp N2kGroupFunctionDefaultHandlers.cpp N2kMaretron.cpp N2kCZone.cpp NMEA2000.cpp ActisenseReader.cpp"

objs=""
for s in $LIBSRCS; do
  o="$OBJ/${s%.cpp}.o"
  clang++ $FLAGS -c "$SRC/src/$s" -o "$o"
  objs="$objs $o"
done
clang++ $FLAGS -c "$HERE/millis_stub.cpp" -o "$OBJ/millis_stub.o"
# On Linux N2kTimer.cpp defines the wall clock; weaken it so the deterministic stub wins.
objcopy --weaken-symbol=_Z11N2kMillis64v --weaken-symbol=_Z9N2kMillisv "$OBJ/N2kTimer.o"

for h in fuzz_actisense fuzz_seasmart fuzz_can; do
  clang++ $FLAGS -fsanitize=fuzzer "$HERE/$h.cpp" $objs "$OBJ/millis_stub.o" -o "$OUT/$h"
done
echo "built: $OUT/fuzz_actisense $OUT/fuzz_seasmart $OUT/fuzz_can"
