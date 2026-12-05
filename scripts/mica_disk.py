"""Partition layout parser for Googlebook OS raw recovery disk images.

Parses UEFI GPT headers/entries and Android liblp super partition metadata
from raw byte prefixes of a recovery disk image.
"""

import hashlib
import struct
import zlib

SECTOR = 512
LP_GEOMETRY_MAGIC = 0x616C4467
LP_GEOMETRY_SIZE = 4096
LP_HEADER_MAGIC = 0x414C5030
LP_RESERVED_BYTES = 4096
LP_TARGET_TYPE_LINEAR = 0
LP_TARGET_TYPE_ZERO = 1


def gpt_bytes_needed(head_first_sectors: bytes) -> int:
    """Return total bytes from start of disk needed to cover GPT header and entries."""
    hdr = head_first_sectors[SECTOR : 2 * SECTOR]
    if hdr[:8] != b"EFI PART":
        raise ValueError("GPT header not found")
    lba, count, size = struct.unpack_from("<QII", hdr, 72)
    return lba * SECTOR + count * size


def parse_gpt(head: bytes) -> dict[str, tuple[int, int]]:
    """Parse UEFI GPT partition table from `head` starting at LBA 0.

    Returns {partition_name: (start_byte, end_byte)}.
    """
    hdr = head[SECTOR : 2 * SECTOR]
    if hdr[:8] != b"EFI PART":
        raise ValueError("GPT header not found")
    hsize = struct.unpack_from("<I", hdr, 12)[0]
    hcopy = bytearray(hdr[:hsize])
    hcopy[16:20] = bytes(4)
    if zlib.crc32(hcopy) != struct.unpack_from("<I", hdr, 16)[0]:
        raise ValueError("GPT header CRC mismatch")
    lba, count, size = struct.unpack_from("<QII", hdr, 72)
    entries = head[lba * SECTOR : lba * SECTOR + count * size]
    if len(entries) != count * size:
        raise ValueError("GPT entries truncated")
    if zlib.crc32(entries) != struct.unpack_from("<I", hdr, 88)[0]:
        raise ValueError("GPT entries CRC mismatch")

    parts: dict[str, tuple[int, int]] = {}
    for i in range(count):
        e = entries[i * size : (i + 1) * size]
        if not any(e[:16]):
            continue
        first, last = struct.unpack_from("<QQ", e, 32)
        name = e[56:128].decode("utf-16le").rstrip("\0")
        parts[name] = (first * SECTOR, (last + 1) * SECTOR)
    return parts


def _geometry(super_head: bytes) -> dict[str, int]:
    g = super_head[LP_RESERVED_BYTES : LP_RESERVED_BYTES + LP_GEOMETRY_SIZE]
    magic, struct_size = struct.unpack_from("<II", g, 0)
    if magic != LP_GEOMETRY_MAGIC:
        raise ValueError(f"LP geometry magic not found (got {magic:#x})")
    raw = bytearray(g[:struct_size])
    expected = bytes(raw[8:40])
    raw[8:40] = bytes(32)
    if hashlib.sha256(raw).digest() != expected:
        raise ValueError("LP geometry checksum mismatch")
    max_size, slots, block_size = struct.unpack_from("<III", g, 40)
    return {
        "metadata_max_size": max_size,
        "metadata_slot_count": slots,
        "logical_block_size": block_size,
    }


def lp_bytes_needed(super_head: bytes) -> int:
    """Return bytes from start of `super` needed to read primary LP metadata."""
    geo = _geometry(super_head)
    return LP_RESERVED_BYTES + 2 * LP_GEOMETRY_SIZE + geo["metadata_max_size"]


def parse_lp(super_head: bytes, super_start: int) -> dict[str, list[tuple[int, int, str]]]:
    """Parse primary Android liblp metadata from `super_head`.

    Returns {logical_partition_name: [(abs_start, abs_end, kind), ...]}
    where kind is "linear" or "zero".
    """
    _geometry(super_head)
    base = LP_RESERVED_BYTES + 2 * LP_GEOMETRY_SIZE
    h = super_head[base:]
    magic, major, minor, header_size = struct.unpack_from("<IHHI", h, 0)
    if magic != LP_HEADER_MAGIC or major != 10:
        raise ValueError(f"unsupported LP header magic={magic:#x} version={major}.{minor}")

    hraw = bytearray(h[:header_size])
    hsum = bytes(hraw[12:44])
    hraw[12:44] = bytes(32)
    if hashlib.sha256(hraw).digest() != hsum:
        raise ValueError("LP header checksum mismatch")

    tables_size = struct.unpack_from("<I", h, 44)[0]
    tables = h[header_size : header_size + tables_size]
    if len(tables) != tables_size or hashlib.sha256(tables).digest() != bytes(h[48:80]):
        raise ValueError("LP tables checksum mismatch")

    def table(index: int) -> list[bytes]:
        off, num, esize = struct.unpack_from("<III", h, 80 + 12 * index)
        return [tables[off + i * esize : off + (i + 1) * esize] for i in range(num)]

    partitions, extents, devices = table(0), table(1), table(3)
    if len(devices) != 1:
        raise ValueError(f"expected single super block device, got {len(devices)}")

    out: dict[str, list[tuple[int, int, str]]] = {}
    for p in partitions:
        name = p[:36].split(b"\0")[0].decode()
        _attrs, first, num, _group = struct.unpack_from("<IIII", p, 36)
        parts: list[tuple[int, int, str]] = []
        for e in extents[first : first + num]:
            sectors, ttype, data, source = struct.unpack_from("<QIQI", e)
            if source != 0:
                raise ValueError(f"{name}: extent references unexpected block device {source}")
            if ttype == LP_TARGET_TYPE_LINEAR:
                start = super_start + data * SECTOR
                parts.append((start, start + sectors * SECTOR, "linear"))
            elif ttype == LP_TARGET_TYPE_ZERO:
                parts.append((0, sectors * SECTOR, "zero"))
            else:
                raise ValueError(f"{name}: unknown extent type {ttype}")
        out[name] = parts
    return out
