#!/usr/bin/env bash
# Build the harnesses against the last vulnerable version of the NMEA2000 library
# (4.24.1, commit 5b7b9fc) and the first fixed one (4.25.1, commit 8d101b3), then
# run each proof-of-concept input once against both builds.
#
#   ./reproduce.sh [work-dir]          (default: ./work)
#
# Needs git, clang++ (tested with 18), objcopy and python3. Takes a few minutes.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${1:-$HERE/work}"
VULNERABLE=5b7b9fc
FIXED=8d101b3
mkdir -p "$WORK"

if [ ! -d "$WORK/NMEA2000/.git" ]; then
  git clone --quiet https://github.com/ttlappalainen/NMEA2000 "$WORK/NMEA2000" || exit 1
fi
for v in "$VULNERABLE" "$FIXED"; do
  if [ ! -d "$WORK/src-$v" ]; then
    git -C "$WORK/NMEA2000" worktree add --quiet --detach "$WORK/src-$v" "$v" || exit 1
  fi
  echo "== building against $v ($(grep '^version=' "$WORK/src-$v/library.properties"))"
  "$HERE/harness/build.sh" "$WORK/src-$v" "$WORK/build-$v" > "$WORK/build-$v.log" 2>&1 \
    || { echo "build failed, see $WORK/build-$v.log"; exit 1; }
done

python3 "$HERE/poc/make_pocs.py" > /dev/null

# tNMEA2000 never frees its buffers (embedded lifetime), so leak reports are noise here.
export ASAN_OPTIONS="detect_leaks=0${ASAN_OPTIONS:+:$ASAN_OPTIONS}"

run() {  # run <build dir> <harness> <input>; prints the AddressSanitizer report and its first library frame
  local log="$WORK/run-$2-$(basename "$1").log"
  "$1/$2" -runs=1 "$3" > "$log" 2>&1
  local rc=$?
  if [ $rc -eq 0 ]; then echo "clean"; return; fi
  local what where
  what=$(grep -m1 -oE 'AddressSanitizer: [a-z-]+' "$log")
  [ -n "$what" ] || what=$(grep -m1 -oE 'runtime error: .{0,60}' "$log")
  where=$(sed -n '/ERROR: AddressSanitizer/,$p' "$log" | grep -m1 -oE 'src/[A-Za-z0-9_]+\.(cpp|h):[0-9]+')
  [ -n "$where" ] || where=$(grep -m1 -oE 'src/[A-Za-z0-9_]+\.(cpp|h):[0-9]+' "$log")
  echo "${what:-exit $rc, no sanitizer line} at ${where:-?}"
}

echo
printf '%-24s %-58s %s\n' "input" "4.24.1 ($VULNERABLE)" "4.25.1 ($FIXED)"
for pair in "actisense_overflow.bin fuzz_actisense" "seasmart_overread.txt fuzz_seasmart" "devicelist_uaf.bin fuzz_can"; do
  set -- $pair
  a=$(run "$WORK/build-$VULNERABLE" "$2" "$HERE/poc/$1")
  b=$(run "$WORK/build-$FIXED" "$2" "$HERE/poc/$1")
  printf '%-24s %-58s %s\n' "$1" "$a" "$b"
done
echo "full sanitizer output: $WORK/run-*.log"
