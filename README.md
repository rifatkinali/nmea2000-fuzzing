# Three memory-safety bugs in the NMEA2000 library, fixed in 4.25.1

[NMEA2000](https://github.com/ttlappalainen/NMEA2000) is the C++ library by Timo
Lappalainen that most open-source and many small-vendor NMEA 2000 devices are built
on: ESP32 and Teensy gateways, sensor nodes, displays, loggers. Fuzzing its input
parsers in October 2026 found three memory-safety bugs. The maintainer reviewed and
merged the fixes on 19 October 2026 and released them the same day as version 4.25.1.

This repository holds the write-up, the fuzzing harnesses, the three inputs that
trigger the bugs, and a script that shows each input crashing 4.24.1 under
AddressSanitizer and passing on 4.25.1.

| | Bug | Where (4.24.1) | Input that reaches it | Weakness |
|---|---|---|---|---|
| 1 | Out-of-bounds write of up to 25 bytes | `tActisenseReader::CheckMessage`, `src/ActisenseReader.cpp` | one Actisense frame on the serial/USB stream of an NGT-1, or a copy of that stream | CWE-787 |
| 2 | Out-of-bounds read | `SeasmartToN2k` and `nmea_compute_checksum`, `src/Seasmart.cpp` | one truncated `$PCDIN` sentence, usually received over TCP/UDP from a Wi-Fi gateway | CWE-125 |
| 3 | Use after free | `tN2kDeviceList::HandleIsoAddressClaim`, `src/N2kDeviceList.cpp` | two CAN frames from one node on the NMEA 2000 bus | CWE-416 |

CVE IDs were requested from MITRE on 8 October 2026; none has been assigned yet.

## Who should update

Any firmware or program built with NMEA2000 4.24.1 or earlier that uses
`tActisenseReader` (bug 1), `SeasmartToN2k` (bug 2) or `tN2kDeviceList` (bug 3).
The fixes are in 4.25.1 and later.

- The PlatformIO registry (`ttlappalainen/NMEA2000-library`) has served 4.25.1 since
  19 October 2026.
- The library is not in the Arduino Library Manager; Arduino users download it from
  GitHub, so a download made after 19 October 2026 has the fixes.
- Copies of the library kept inside other projects have to be updated by hand.

Firmware already running on a device stays vulnerable until it is rebuilt with 4.25.1
and flashed.

## 1. Actisense reader: out-of-bounds write (CWE-787)

An Actisense BST frame carries two length fields: the frame length byte and the
NMEA 2000 data length. `CheckMessage` checks the data length against
`tN2kMsg::MaxDataLen` (223) but copies until the end of the frame:

```cpp
// src/ActisenseReader.cpp, 4.24.1 (commit 5b7b9fc), lines 87-94
   N2kMsg.DataLen=MsgBuf[i++];

   if ( N2kMsg.DataLen>tN2kMsg::MaxDataLen ) {
     N2kMsg.Clear();
     return false; // Too long data
   }

   for (int j=0; i<MsgWritePos-1; i++, j++) N2kMsg.Data[j]=MsgBuf[i];
```

A frame whose length byte is 255 and whose declared data length is 200 copies 244
bytes into the 223-byte `Data` array: 21 bytes past its end with a data frame
header, 25 with a request frame header. `tN2kMsg` usually lives on the stack of
the caller, so the write lands in the caller's stack frame. The one-byte checksum
is no obstacle.

The frame arrives on the serial or USB link of an Actisense NGT-1, or anywhere that
stream is forwarded, for example by a serial-to-TCP bridge. Only programs that use
`tActisenseReader` are affected; the CAN receive path is not.

Fix: [85cfaa5](https://github.com/ttlappalainen/NMEA2000/commit/85cfaa51dc)
accepts a frame only when the bytes left equal the declared data length, and
bounds the copy by that length.

## 2. Seasmart parser: out-of-bounds read (CWE-125)

`SeasmartToN2k` reads a `$PCDIN` sentence field by field. After each field it steps
over the separator without checking that the separator is there (`s += 7`, `s += 9`,
`s += 3`, and `s += 1` past a `'*'` that may be missing). On a sentence that ends
early the pointer moves past the string terminator, and the next `strlen` and the
data scan read memory beyond the buffer. `nmea_compute_checksum` looks for `'*'`
with no end-of-string check, so a sentence without `'*'` is scanned until a
`0x2A` byte turns up somewhere in memory.

A sentence with its `*HH` checksum dropped is enough. Seasmart is how several Wi-Fi
gateways carry NMEA 2000 over TCP and UDP, so wherever `SeasmartToN2k` is fed from a
socket the input can come from the network. The bug only reads; on a host with
memory protection it can crash the program, on a microcontroller it parses
whatever lies beyond the buffer.

Fix: [fdcf3ae](https://github.com/ttlappalainen/NMEA2000/commit/fdcf3aeb15)
compares the whole `$PCDIN,` prefix, checks each separator before stepping over it,
requires `'*'` before the checksum and stops the checksum loop at the end of the
string.

## 3. Device list: use after free (CWE-416)

`tN2kDeviceList` keeps an entry for every source address it hears. The first message
from a new source creates an entry without a NAME (NAME 0). An ISO address claim
(PGN 60928) from the same source whose NAME is 0 then searches the list for that
NAME and finds the source's own entry:

```cpp
// src/N2kDeviceList.cpp, 4.24.1 (commit 5b7b9fc), lines 263-269
    if ( pDevice->GetName()==0 ) {  // Device reservation made by HandleMsg, Name has not set yet
      tInternalDevice *pDevice2=LocalFindDeviceByName(CallerName); // Find does this actually exist with other source
      if ( pDevice2!=0 ) { // We have already seen that message on other address, so move it here
        delete pDevice;
        Sources[pDevice2->GetSource()]=0;
        SaveDevice(pDevice2,N2kMsg.Source);
        pDevice=pDevice2;
```

With NAME 0, `pDevice2` is `pDevice` itself. The entry is deleted, read on the next
line, and stored back in `Sources[]`, so every later message from that source uses
the freed entry. Two frames are enough: any message from a new source, then the
address claim. Any node on the NMEA 2000 bus, or a gateway that forwards bus
traffic, can send them. Every device that keeps a device list (displays, gateways,
loggers) is affected.

Fix: [fdcf3ae](https://github.com/ttlappalainen/NMEA2000/commit/fdcf3aeb15)
never matches the entry being updated and does not treat NAME 0 as an identity.
After the maintainer's review,
[a97a1c9](https://github.com/ttlappalainen/NMEA2000/commit/a97a1c9ec4) ignores
address claims with NAME 0 altogether, so they no longer mark the list as changed or
move another source's entry.

## Reproduce

On Linux or WSL with git, clang++ (tested with 18), objcopy and python3:

```bash
./reproduce.sh
```

The script clones the library, builds the harnesses with AddressSanitizer and
UndefinedBehaviorSanitizer against 4.24.1 (commit 5b7b9fc) and 4.25.1 (commit
8d101b3), and runs each input once against both. Output on 9 December 2026:

```
input                    4.24.1 (5b7b9fc)                                           4.25.1 (8d101b3)
actisense_overflow.bin   AddressSanitizer: stack-buffer-overflow at src/ActisenseReader.cpp:94 clean
seasmart_overread.txt    AddressSanitizer: heap-buffer-overflow at src/Seasmart.cpp:104 clean
devicelist_uaf.bin       AddressSanitizer: heap-use-after-free at src/NMEA2000.h:505 clean
```

The Seasmart read is caught in `strlen`, called from `readNHexByte`
(`Seasmart.cpp:104`) on behalf of `SeasmartToN2k` (`Seasmart.cpp:179`). The
use after free is caught in `tDevice::GetSource` (`NMEA2000.h:505`), called from
`HandleIsoAddressClaim` (`N2kDeviceList.cpp:267`). The full reports are written to
`work/run-*.log`. `poc/make_pocs.py` writes the three inputs and explains each byte.

## Harnesses

| Harness | Entry point | Reached from |
|---|---|---|
| `fuzz_actisense` | `tActisenseReader::GetMessageFromStream` | NGT-1 serial/USB stream, serial-over-TCP bridges |
| `fuzz_seasmart` | `SeasmartToN2k`, then `N2kToSeasmart` | `$PCDIN` sentences from Wi-Fi gateways (TCP/UDP) |
| `fuzz_can` | `tNMEA2000::ParseMessages` with frames taken from the input; device list, default group-function handlers, PGN parsers with string fields | any node on the NMEA 2000 bus |

`harness/millis_stub.cpp` replaces the clock with one that advances 300 ms on every
read, so `Open()` reaches its open state and reassembly time-outs expire within one
input. A `fuzz_can` input is one mode byte followed by 13-byte frames (4-byte CAN ID,
length, 8 data bytes). `harness/make_corpus.py` writes the seed inputs.

To fuzz:

```bash
harness/build.sh /path/to/NMEA2000 out
python3 harness/make_corpus.py
out/fuzz_seasmart -max_total_time=600 harness/corpus/seasmart
ASAN_OPTIONS=detect_leaks=0 out/fuzz_can -max_total_time=600 harness/corpus/can
```

`tNMEA2000` never frees its buffers (it is written for a device that runs until it
is switched off), so leak detection is turned off for `fuzz_can`.

In the first runs on 8 October 2026 (4.24.1, ten minutes each, two processes),
`fuzz_seasmart` reported bug 2 in three places and `fuzz_can` reported bug 3. Bug 1
was found by reading the code, and `fuzz_actisense` was run only on the fixed code.
Runs on the fixed code as submitted in the pull request (before the follow-up a97a1c9) reported no
memory errors: `fuzz_actisense` 8.2 million inputs, `fuzz_seasmart` 1.1 million,
`fuzz_can` 7.4 million. Those `fuzz_can` runs were cut short by load on the host, so
they are short. `fuzz_can` also reports loads of out-of-range enum values (undefined
behaviour, for example in `NMEA2000.cpp` and `N2kDeviceList.cpp`); the `switch`
statements that follow fall to their default case, and no misbehaviour was seen.
These reports do not stop the fuzzer.

## Timeline

| Date | |
|---|---|
| 8 Oct 2026 | Fix pull request [#490](https://github.com/ttlappalainen/NMEA2000/pull/490) with a regression test per bug; notice [#491](https://github.com/ttlappalainen/NMEA2000/issues/491) naming the bug classes only; e-mail to the maintainer; CVE ID requests to MITRE |
| 18 Oct 2026 | Maintainer review on the pull request; follow-up commit a97a1c9 |
| 19 Oct 2026 | Pull request merged; version 4.25.1 (commit 8d101b3, change log entry 19.10.2026) |
| 9 Dec 2026 | Asked the maintainer to create GitHub security advisories, through which GitHub can assign the CVE IDs |
| 9 Dec 2026 | Details, harnesses and inputs published in this repository |

The notice ([#491](https://github.com/ttlappalainen/NMEA2000/issues/491)) said the details would be held until 6 January 2027. The release
of 4.25.1 on 19 October 2026 ended that period early, as the pull request had said
it would.

## Notes

Thanks to Timo Lappalainen for the review, which turned up a second problem with
NAME 0 claims, and for releasing the fixes the same day.

The harnesses, the triage and the fixes were done with AI assistance (Claude). Every
result above was re-run on clean builds and checked against the code.

The files in this repository are under the MIT licence (`LICENSE`). The NMEA2000
library is under its own licence and is not included here.
