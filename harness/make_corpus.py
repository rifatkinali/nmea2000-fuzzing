#!/usr/bin/env python3
"""Seeds for the NMEA2000 library harnesses: corpus/{actisense,seasmart,can}."""
from __future__ import annotations

import pathlib
import shutil
import struct

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE / "corpus"


# ---------------------------------------------------------------- Actisense framing
def actisense_frame(pgn: int, data: bytes, src: int = 65, dst: int = 255, prio: int = 6,
                    msg_type: int = 0x93, time_ms: int = 1234) -> bytes:
    body = bytes([prio]) + pgn.to_bytes(3, "little") + bytes([dst])
    if msg_type == 0x93:
        body += bytes([src]) + struct.pack("<I", time_ms)
    body += bytes([len(data)]) + data
    payload = bytes([msg_type, len(body)]) + body
    checksum = (256 - (sum(payload) % 256)) % 256
    payload += bytes([checksum])
    escaped = payload.replace(b"\x10", b"\x10\x10")
    return b"\x10\x02" + escaped + b"\x10\x03"


# ---------------------------------------------------------------- Seasmart
def seasmart(pgn: int, data: bytes, ts: int = 0x0000AC05, src: int = 0x23) -> bytes:
    body = f"PCDIN,{pgn:06X},{ts:08X},{src:02X},{data.hex().upper()}"
    cs = 0
    for b in body.encode():
        cs ^= b
    return f"${body}*{cs:02X}".encode()


# ---------------------------------------------------------------- CAN frames (harness format)
def can_id(prio: int, pgn: int, src: int, dst: int = 255) -> int:
    pf = (pgn >> 8) & 0xFF
    ps = (pgn & 0xFF) if pf >= 240 else dst
    dp = (pgn >> 16) & 1
    return (prio << 26) | (dp << 24) | (pf << 16) | (ps << 8) | src


def frame(cid: int, data: bytes) -> bytes:
    data = data[:8]
    return struct.pack("<I", cid) + bytes([len(data)]) + data.ljust(8, b"\xff")


def fast_packet(prio: int, pgn: int, src: int, payload: bytes, seq: int = 0, dst: int = 255) -> bytes:
    out = b""
    first = bytes([(seq << 5) | 0, len(payload)]) + payload[:6]
    out += frame(can_id(prio, pgn, src, dst), first)
    rest = payload[6:]
    n = 1
    while rest:
        out += frame(can_id(prio, pgn, src, dst), bytes([(seq << 5) | n]) + rest[:7])
        rest = rest[7:]
        n += 1
    return out


HEADING = bytes([0x01, 0x10, 0x27, 0xFF, 0x7F, 0xFF, 0x7F, 0xFD])            # 127250
ADDRESS_CLAIM = bytes([0x01, 0x00, 0x00, 0x00, 0x00, 0x82, 0x96, 0xC0])      # 60928
ISO_REQUEST = (126996).to_bytes(3, "little")                                  # 59904
STATIC_A = (bytes([5, 0x12, 0x34, 0x56, 0x78]) + struct.pack("<I", 9123456) +
            b"CALLSGN" + b"FUZZ VESSEL NAME    " + bytes([70]) +
            struct.pack("<HHHH", 1200, 200, 50, 100) + struct.pack("<HI", 20000, 36000) +
            struct.pack("<H", 80) + b"ISTANBUL            " + bytes([0x12, 0x00]))  # 129794-ish
PRODUCT_INFO = (struct.pack("<HH", 2100, 1234) + b"Fuzz Model".ljust(32, b"\x00") +
                b"1.0.0".ljust(32, b"\x00") + b"v1".ljust(32, b"\x00") + b"SN0001".ljust(32, b"\x00") +
                bytes([2, 1]))                                                 # 126996
CONFIG_INFO = (bytes([len("Fuzz Corp") + 2, 1]) + b"Fuzz Corp" +
               bytes([len("Install 1") + 2, 1]) + b"Install 1" +
               bytes([len("Install 2") + 2, 1]) + b"Install 2")               # 126998
GROUP_REQ = bytes([0, 0x9A, 0xF8, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00])  # 126208 request PGN 129026
TP_BAM = bytes([0x20]) + struct.pack("<H", 40) + bytes([6, 0xFF]) + (126998).to_bytes(3, "little")


def main() -> None:
    shutil.rmtree(OUT, ignore_errors=True)
    for k in ("actisense", "seasmart", "can"):
        (OUT / k).mkdir(parents=True)
    n = 0

    def put(kind: str, body: bytes) -> None:
        nonlocal n
        (OUT / kind / f"{kind}_{n:03d}").write_bytes(body)
        n += 1

    put("actisense", actisense_frame(127250, HEADING))
    put("actisense", actisense_frame(129794, STATIC_A))
    put("actisense", actisense_frame(126996, PRODUCT_INFO))
    put("actisense", actisense_frame(126998, CONFIG_INFO))
    put("actisense", actisense_frame(59904, ISO_REQUEST, msg_type=0x94))
    put("actisense", actisense_frame(127250, HEADING) + actisense_frame(129794, STATIC_A) + b"\x10\x02\x93")
    put("actisense", actisense_frame(60928, b"\x10\x10\x10\x02\x10\x03\x10\x10"))

    put("seasmart", seasmart(127250, HEADING))
    put("seasmart", seasmart(129794, STATIC_A))
    put("seasmart", seasmart(126998, CONFIG_INFO))
    put("seasmart", seasmart(129029, bytes(43)))
    put("seasmart", b"$PCDIN,01F010,0000AC05,23,0110277FFF7FFFFD*5X")

    for mode in (0, 1):
        m = bytes([mode])
        put("can", m + frame(can_id(2, 127250, 0x23), HEADING))
        put("can", m + frame(can_id(6, 60928, 0x23), ADDRESS_CLAIM))
        put("can", m + frame(can_id(6, 60928, 22), ADDRESS_CLAIM))          # our own source address
        put("can", m + frame(can_id(6, 59904, 0x23, 22), ISO_REQUEST))      # ISO request addressed to us
        put("can", m + fast_packet(6, 129794, 0x23, STATIC_A))
        put("can", m + fast_packet(6, 126996, 0x23, PRODUCT_INFO))
        put("can", m + fast_packet(6, 126998, 0x23, CONFIG_INFO))
        put("can", m + fast_packet(3, 126208, 0x23, GROUP_REQ, dst=22))
        put("can", m + frame(can_id(7, 60416, 0x23), TP_BAM) +
            b"".join(frame(can_id(7, 60160, 0x23), bytes([i + 1]) + CONFIG_INFO[i * 7:(i + 1) * 7].ljust(7, b"\xff"))
                     for i in range(6)))
        put("can", m + frame(can_id(6, 65240, 0x23, 22), ADDRESS_CLAIM[:8]))  # commanded address (single frame part)
        put("can", m + fast_packet(6, 129794, 0x23, STATIC_A)[:13 * 2] + fast_packet(6, 129794, 0x24, STATIC_A))

    print(f"{n} seeds -> {OUT}")


if __name__ == "__main__":
    main()
