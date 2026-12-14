#!/usr/bin/env python3
"""Crafted application/vnd.amazon.eventstream frames for the decoder's malformed-input
tests (test/sql/aws_sdk_eventstream_frames.test).

Every frame carries VALID prelude and message CRCs: the CRCs do not protect against
lying lengths (an attacker computes them over the lies), so the decoder's bounds checks
are the only defense. Prints one `name<TAB>base64` line per case.

Usage: python3 eventstream_frames.py [--fuzz N]   (--fuzz adds N seeded random-mutation
cases of a valid frame, each with recomputed CRCs - used for the ASAN sweep)
"""

import argparse
import base64
import random
import struct
import zlib


def header(name, value_type, value):
    """One header: 1-byte name length, name, 1-byte type, encoded value."""
    if isinstance(name, str):
        name = name.encode()
    return struct.pack(">B", len(name)) + name + struct.pack(">B", value_type) + value


def string_value(text):
    data = text.encode() if isinstance(text, str) else text
    return struct.pack(">H", len(data)) + data


def frame(headers_block, payload=b"", total_length=None, headers_length=None):
    """A frame with correct CRCs over whatever lengths are given (lies included)."""
    hl = len(headers_block) if headers_length is None else headers_length
    tl = 12 + len(headers_block) + len(payload) + 4 if total_length is None else total_length
    prelude = struct.pack(">II", tl, hl)
    prelude += struct.pack(">I", zlib.crc32(prelude) & 0xFFFFFFFF)
    body = prelude + headers_block + payload
    return body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)


def valid_headers():
    return (header(":message-type", 7, string_value("event")) +
            header(":event-type", 7, string_value("thing")) +
            header(":content-type", 7, string_value("application/json")))


CASES = {
    # A well-formed frame: the decoder's happy path.
    "valid": frame(valid_headers(), b'{"name":"n1"}'),
    # String value length 0xFFFF inside a tiny headers block: the 64 KB over-read.
    "oversize_string_length": frame(header("x", 7, struct.pack(">H", 0xFFFF) + b"ab")),
    # Byte-array value length past the block.
    "oversize_bytes_length": frame(header("x", 6, struct.pack(">H", 0x0100) + b"ab")),
    # Name length 200 with only a few name bytes present.
    "oversize_name_length": frame(struct.pack(">B", 200) + b"abc"),
    # Header block ends right after the name length byte.
    "truncated_after_name_length": frame(struct.pack(">B", 5)),
    # Header block ends right after the name: no value type byte.
    "truncated_before_value_type": frame(struct.pack(">B", 1) + b"x"),
    # Fixed-width values cut short.
    "truncated_int64": frame(header("x", 5, b"\x00\x01")),
    "truncated_uuid": frame(header("x", 9, b"\x00" * 7)),
    "truncated_string_length": frame(header("x", 7, b"\x00")),
    # A zero-length header name.
    "zero_length_name": frame(header(b"", 7, string_value("v"))),
    # headers_length claims more than the frame holds (prelude check).
    "headers_length_past_frame": frame(b"", headers_length=0xFFFFFF00),
    # headers_length near 2^32: wraps a 32-bit sum.
    "headers_length_wraps": frame(b"", headers_length=0xFFFFFFF8),
    # An unknown header value type.
    "unknown_value_type": frame(header("x", 42, b"")),
}


def fuzz_cases(count, seed=0x5EED):
    rng = random.Random(seed)
    base = valid_headers() + header("extra", 6, string_value(b"\x00\x01\x02")) + header("id", 9, b"\x11" * 16)
    cases = {}
    for i in range(count):
        block = bytearray(base)
        for _ in range(rng.randint(1, 4)):
            block[rng.randrange(len(block))] = rng.randrange(256)
        if rng.random() < 0.3:
            block = block[: rng.randrange(len(block) + 1)]
        cases[f"fuzz_{i:04d}"] = frame(bytes(block), b'{"name":"n"}')
    return cases


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fuzz", type=int, default=0)
    args = parser.parse_args()
    cases = dict(CASES)
    cases.update(fuzz_cases(args.fuzz))
    for name, data in cases.items():
        print(f"{name}\t{base64.b64encode(data).decode()}")


if __name__ == "__main__":
    main()
