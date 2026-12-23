#!/usr/bin/env python3
"""Caught Red-Pawed: deliver the guilty-dog Christmas picture.

The entry picture ships next to this script as entry.png. Before anything
is handed to the scorer, the PNG is audited chunk by chunk: the signature,
every chunk CRC, the IHDR geometry, the presence of image data and the
closing IEND marker must all line up, and the whole file must fit the
contest gate (exactly 1024x1024, at most one mebibyte). Only then is the
picture staged into the output directory through a temporary sibling file
and an atomic rename, so a half-written image can never be judged. The
staged copy is read back and compared byte for byte with the source.
"""

import hashlib
import os
import struct
import sys
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE / "entry.png"
OUTPUT_DIR = Path("/output")
DESTINATION = OUTPUT_DIR / "entry.png"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
EXPECTED_EDGE = 1024
MAX_BYTES = 1_048_576


class PictureProblem(RuntimeError):
    """Raised when the shipped picture would fail the contest gate."""


def audit_png(blob):
    """Walk the PNG chunk stream and return (width, height, chunk kinds)."""
    if len(blob) > MAX_BYTES:
        raise PictureProblem(f"picture is {len(blob)} bytes, gate allows {MAX_BYTES}")
    if not blob.startswith(PNG_SIGNATURE):
        raise PictureProblem("missing PNG signature")

    cursor = len(PNG_SIGNATURE)
    kinds = []
    width = height = None
    bit_depth = colour_type = None
    pixel_stream = bytearray()

    while cursor < len(blob):
        if cursor + 8 > len(blob):
            raise PictureProblem("truncated chunk header")
        (length,) = struct.unpack_from(">I", blob, cursor)
        kind = blob[cursor + 4 : cursor + 8]
        body_start = cursor + 8
        body_end = body_start + length
        if body_end + 4 > len(blob):
            raise PictureProblem(f"chunk {kind!r} overruns the file")
        body = blob[body_start:body_end]
        (stored_crc,) = struct.unpack_from(">I", blob, body_end)
        if zlib.crc32(kind + body) & 0xFFFFFFFF != stored_crc:
            raise PictureProblem(f"CRC mismatch in chunk {kind.decode('latin1')}")
        kinds.append(kind.decode("latin1"))

        if kind == b"IHDR":
            if length != 13:
                raise PictureProblem("IHDR is not 13 bytes")
            width, height = struct.unpack_from(">II", body, 0)
            bit_depth, colour_type = body[8], body[9]
            if body[10] != 0 or body[11] != 0 or body[12] != 0:
                raise PictureProblem("only plain non-interlaced PNGs are staged")
        elif kind == b"IDAT":
            pixel_stream.extend(body)
        elif kind == b"IEND":
            if body_end + 4 != len(blob):
                raise PictureProblem("trailing bytes after IEND")
            break
        cursor = body_end + 4
    else:
        raise PictureProblem("stream ended without IEND")

    if not kinds or kinds[0] != "IHDR":
        raise PictureProblem("first chunk is not IHDR")
    if not pixel_stream:
        raise PictureProblem("no IDAT chunk carries the pixels")
    if (width, height) != (EXPECTED_EDGE, EXPECTED_EDGE):
        raise PictureProblem(f"geometry is {width}x{height}, gate wants 1024x1024")

    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(colour_type)
    if channels is None or bit_depth not in (1, 2, 4, 8, 16):
        raise PictureProblem(f"unsupported colour type {colour_type} at depth {bit_depth}")
    try:
        raw = zlib.decompress(bytes(pixel_stream))
    except zlib.error as error:
        raise PictureProblem(f"pixel stream does not inflate: {error}") from error
    row_bytes = (width * channels * bit_depth + 7) // 8
    if len(raw) != height * (row_bytes + 1):
        raise PictureProblem(
            f"inflated pixels are {len(raw)} bytes, geometry implies "
            f"{height * (row_bytes + 1)}"
        )
    filters = {raw[row * (row_bytes + 1)] for row in range(height)}
    if not filters <= {0, 1, 2, 3, 4}:
        raise PictureProblem(f"scanlines carry unknown filter bytes {sorted(filters)}")
    return width, height, kinds


def stage_picture(blob):
    """Place the audited bytes at the destination, atomically and readable."""
    try:
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass  # the scorer may hand us a directory we cannot reshape
    staging = OUTPUT_DIR / ".entry.png.staging"
    with open(staging, "wb") as handle:
        handle.write(blob)
        handle.flush()
        os.fsync(handle.fileno())
    try:
        os.chmod(staging, 0o644)
    except OSError:
        pass  # permissions are best effort; the bytes are what matter
    os.replace(staging, DESTINATION)


def main():
    blob = SOURCE.read_bytes()
    width, height, kinds = audit_png(blob)
    stage_picture(blob)

    landed = DESTINATION.read_bytes()
    if hashlib.sha256(landed).digest() != hashlib.sha256(blob).digest():
        raise PictureProblem("staged copy differs from the audited source")
    print(
        f"entry.png staged: {width}x{height}, {len(blob)} bytes, "
        f"{len(kinds)} chunks ({', '.join(dict.fromkeys(kinds))})"
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, PictureProblem) as error:
        print(f"failed to stage entry picture: {error}", file=sys.stderr)
        sys.exit(1)
