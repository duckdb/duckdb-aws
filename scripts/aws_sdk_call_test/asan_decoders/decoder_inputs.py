#!/usr/bin/env python3
"""Inputs for the decoder ASAN harness: crafted hostile documents per decoder plus seeded
random mutations of valid seeds (the eventstream_frames.py recipe). One line per input:
"decoder<TAB>name<TAB>base64". --fuzz N adds N mutations per decoder (default 3000)."""
import base64
import random
import struct
import sys


def emit(decoder, name, data):
    print(f"{decoder}\t{name}\t{base64.b64encode(data).decode()}")


def crafted_cbor():
    yield "len-overflow-bytes", bytes([0x5B]) + b"\xff" * 8
    yield "len-overflow-text", bytes([0x7B]) + b"\xff" * 8
    yield "len-overflow-array", bytes([0x9B]) + b"\xff" * 8
    yield "len-overflow-map", bytes([0xBB]) + b"\xff" * 8
    yield "len-one-over", bytes([0x45]) + b"xxxx"  # bytes(5) with 4 present
    yield "deep-arrays", b"\x81" * 200000 + b"\x00"
    yield "deep-maps", (b"\xa1\x61k" * 100000) + b"\x00"
    yield "trailing", b"\xa0\xa0"
    yield "break-alone", b"\xff"
    yield "indefinite-unclosed", b"\x9f\x01\x02"
    yield "indefinite-text-mixed", b"\x7f\x41\x61\xff"  # byte chunk inside indefinite text
    yield "map-nontext-key", b"\xa1\x01\x02"
    yield "tag-chain", b"\xc1" * 65536 + b"\x00"
    yield "half-float", b"\xf9\x7c\x00"
    yield "simple-reserved", b"\xf8\x18"
    yield "empty", b""
    yield "just-head", b"\x5b"


def crafted_xml():
    yield "mismatched", b"<a><b></a>"
    yield "unclosed", b"<a><b>"
    yield "deep", b"<a>" * 5000 + b"</a>" * 5000
    yield "doctype", b"<!DOCTYPE foo [<!ENTITY x 'y'>]><a>&x;</a>"
    yield "charref-nul", b"<a>&#0;</a>"
    yield "charref-surrogate", b"<a>&#xD800;</a>"
    yield "charref-huge", b"<a>&#x7FFFFFFF;</a>"
    yield "bad-entity", b"<a>&unknown;</a>"
    yield "attr-unterminated", b'<a b="c><d/></a>'
    yield "cdata-unterminated", b"<a><![CDATA[x</a>"
    yield "comment-unterminated", b"<a><!-- x</a>"
    yield "pi-unterminated", b"<a><?pi x</a>"
    yield "empty", b""
    yield "only-text", b"loose text"
    yield "null-bytes", b"<a>\x00\x01</a>"
    yield "long-name", b"<" + b"n" * 100000 + b"/>"


def crafted_json():
    yield "deep-arrays", b"[" * 100000 + b"]" * 100000
    yield "deep-objects", b'{"k":' * 50000 + b"1" + b"}" * 50000
    yield "trailing", b"{} {}"
    yield "unterminated-string", b'{"k": "v'
    yield "bad-escape", b'{"k": "\\q"}'
    yield "bad-unicode-escape", b'{"k": "\\u12"}'
    yield "lone-surrogate", b'{"k": "\\ud800"}'
    yield "huge-number", b'{"k": 1' + b"0" * 5000 + b"}"
    yield "number-garbage", b'{"k": 1e99999999999999}'
    yield "nan", b'{"k": NaN}'
    yield "empty", b""
    yield "null-bytes", b'{"k": "a\x00b"}'
    yield "duplicate-keys", b'{"k": 1, "k": 2}'


SEEDS = {
    "cbor": bytes.fromhex("a26474686973a1626f6b0163617272840102036568656c6c6f"),
    "xml": b'<Outer attr="v"><Inner>text</Inner><List><member>1</member><member>2</member></List></Outer>',
    "json": b'{"a": {"b": [1, 2.5, "x", null, true]}, "c": "hello", "d": -12345678901234567890}',
}


def main():
    fuzz = 3000
    args = sys.argv[1:]
    while args:
        arg = args.pop(0)
        if arg == "--fuzz":
            fuzz = int(args.pop(0))
    for decoder, generator in (("cbor", crafted_cbor), ("xml", crafted_xml), ("json", crafted_json)):
        for name, data in generator():
            emit(decoder, name, data)
    rng = random.Random(14)
    for decoder, seed in SEEDS.items():
        for i in range(fuzz):
            data = bytearray(seed)
            for _ in range(rng.randint(1, 8)):
                choice = rng.random()
                if choice < 0.5 and data:
                    data[rng.randrange(len(data))] = rng.randrange(256)
                elif choice < 0.7 and data:
                    del data[rng.randrange(len(data))]
                elif choice < 0.9:
                    data.insert(rng.randrange(len(data) + 1), rng.randrange(256))
                else:
                    data = bytearray(data[: rng.randrange(len(data) + 1)])
            emit(decoder, f"fuzz-{i}", bytes(data))


if __name__ == "__main__":
    main()
