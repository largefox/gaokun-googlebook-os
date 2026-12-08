#!/usr/bin/env python3
"""Fetch logical EROFS partitions from Googlebook OS recovery images.

Queries Google's production_recovery.json, reads the ZIP64 directory via HTTP
Range requests, streams & inflates only up to the end of the requested logical
partitions inside `super`, verifies them with `fsck.erofs`, and records metadata
under `$GBOS_WORK/mica/<buildidentifier>/`.
"""

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
import urllib.request
import zlib

sys.dont_write_bytecode = True
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)
import mica_disk  # noqa: E402

LISTING_URL = "https://dl.google.com/dl/edgedl/device/recovery/production_recovery.json"
DEFAULT_WORK = os.environ.get("GBOS_WORK", "/home/gray/gbos-gaokun3-work")
DEFAULT_PARTITIONS = ["system_a", "system_ext_a", "product_a", "vendor_a"]
# apply_patches.py 的补丁锚点是按该构建写的；Google 的 STABLE 通道会继续前推，
# 所以这里默认锁定到 README 记录的那一版（旧构建的 recovery.zip 仍可下载）。
PINNED_BUILD = os.environ.get("GBOS_MICA_BUILD", "16833189_CL3B.260622.286.R2")
CHUNK_BYTES = 8 << 20
PREFETCH = 4


def log(msg: str) -> None:
    print(msg, flush=True)


def find_fsck_erofs() -> str:
    """Locate fsck.erofs in EROFS_BIN, /home/gray/gbos-tools/bin, or PATH."""
    candidates = []
    if os.environ.get("EROFS_BIN"):
        candidates.append(os.path.join(os.environ["EROFS_BIN"], "fsck.erofs"))
    candidates.append("/home/gray/gbos-tools/bin/fsck.erofs")
    which = shutil.which("fsck.erofs")
    if which:
        candidates.append(which)
    for c in candidates:
        if os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    raise FileNotFoundError("fsck.erofs not found (checked EROFS_BIN, /home/gray/gbos-tools/bin, PATH)")


def http_range(url: str, start: int, end: int) -> bytes:
    """Fetch inclusive byte range [start, end] with exponential backoff retries."""
    last: Exception | None = None
    expected = end - start + 1
    for attempt in range(10):
        try:
            req = urllib.request.Request(url, headers={"Range": f"bytes={start}-{end}"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = resp.read()
            if len(data) == expected:
                return data
            last = IOError(f"short read: got {len(data)}, expected {expected}")
        except Exception as exc:
            last = exc
        time.sleep(min(2**attempt, 30))
    raise RuntimeError(f"HTTP range {start}-{end} failed after retries: {last}")


def http_size(url: str) -> int:
    req = urllib.request.Request(url, method="HEAD")
    with urllib.request.urlopen(req, timeout=60) as resp:
        return int(resp.headers["Content-Length"])


def latest_release(device: str, channel: str) -> dict:
    with urllib.request.urlopen(LISTING_URL, timeout=60) as resp:
        items = json.load(resp)
    matches = [x for x in items if x.get("device") == device and x.get("channel") == channel]
    if not matches:
        raise RuntimeError(f"No {device} {channel} release found in {LISTING_URL}")
    return max(matches, key=lambda x: x["buildidentifier"])


def resolve_release(device: str, channel: str) -> dict:
    """Pick the build the patch set was authored against.

    fetch_mica 原实现取 max(buildidentifier)，线上 mica STABLE 已从
    16833189_CL3B.260622.286.R2 推进到 17068098_CL3B.260622.301.R2，而补丁锚点
    仍按 286 写。GBOS_MICA_BUILD 可显式指定；若列表里已无该条目，则按历史 URL
    约定重建（dl.google.com 保留旧构建）。
    """
    with urllib.request.urlopen(LISTING_URL, timeout=60) as resp:
        items = json.load(resp)
    matches = [x for x in items if x.get("device") == device and x.get("channel") == channel]
    if not matches:
        raise RuntimeError(f"No {device} {channel} release found in {LISTING_URL}")
    newest = max(matches, key=lambda x: x["buildidentifier"])
    if not PINNED_BUILD:
        return newest
    for x in matches:
        if x.get("buildidentifier") == PINNED_BUILD:
            return x
    num = PINNED_BUILD.split("_")[0]
    url = re.sub(rf"/{device}-user/\d+/", f"/{device}-user/{num}/", newest["url"])
    log(f"  pinned build {PINNED_BUILD} not in listing; rebuilt url -> {url}")
    return {**newest, "buildidentifier": PINNED_BUILD, "url": url, "dateupdated": "pinned"}


def zip_entry(url: str) -> tuple[int, int, int]:
    """Locate the single deflated entry in a remote ZIP/ZIP64 recovery archive.

    Returns (data_offset, compressed_size, uncompressed_size).
    """
    size = http_size(url)
    tail_len = min(size, 65536 + 22)
    tail = http_range(url, size - tail_len, size - 1)
    eocd = tail.rfind(b"PK\x05\x06")
    if eocd < 0:
        raise ValueError("ZIP end of central directory not found")

    entries, cd_size, cd_off = struct.unpack_from("<HII", tail, eocd + 10)
    if cd_off == 0xFFFFFFFF or entries == 0xFFFF:
        loc = tail.rfind(b"PK\x06\x07", 0, eocd)
        if loc < 0:
            raise ValueError("ZIP64 EOCD locator not found")
        eocd64_off = struct.unpack_from("<Q", tail, loc + 8)[0]
        rec = http_range(url, eocd64_off, eocd64_off + 55)
        if rec[:4] != b"PK\x06\x06":
            raise ValueError("ZIP64 EOCD record not found")
        entries, cd_size, cd_off = struct.unpack_from("<QQQ", rec, 32)

    if entries != 1:
        raise ValueError(f"Expected 1 entry in recovery zip, found {entries}")

    cd = http_range(url, cd_off, cd_off + cd_size - 1)
    if cd[:4] != b"PK\x01\x02":
        raise ValueError("ZIP central directory entry not found")
    method = struct.unpack_from("<H", cd, 10)[0]
    if method != 8:
        raise ValueError(f"Expected deflate method (8), got {method}")

    comp, uncomp = struct.unpack_from("<II", cd, 20)
    name_len, extra_len = struct.unpack_from("<HH", cd, 28)
    local_off = struct.unpack_from("<I", cd, 42)[0]
    extra = cd[46 + name_len : 46 + name_len + extra_len]
    i = 0
    while i + 4 <= len(extra):
        tag, ln = struct.unpack_from("<HH", extra, i)
        if tag == 0x0001:
            vals = list(struct.unpack_from(f"<{ln // 8}Q", extra, i + 4))
            if uncomp == 0xFFFFFFFF:
                uncomp = vals.pop(0)
            if comp == 0xFFFFFFFF:
                comp = vals.pop(0)
            if local_off == 0xFFFFFFFF:
                local_off = vals.pop(0)
            break
        i += 4 + ln

    lfh = http_range(url, local_off, local_off + 29)
    if lfh[:4] != b"PK\x03\x04":
        raise ValueError("ZIP local file header not found")
    lnlen, lelen = struct.unpack_from("<HH", lfh, 26)
    data_off = local_off + 30 + lnlen + lelen
    return data_off, comp, uncomp


class StreamExtractor:
    """Consumes inflated disk image bytes, parses GPT + LP, and writes wanted partitions."""

    def __init__(self, out_dir: str, wanted: list[str], layout_only: bool) -> None:
        self.out_dir = out_dir
        self.wanted = wanted
        self.layout_only = layout_only
        self.pos = 0
        self.buf = bytearray()
        self.gpt_need: int | None = None
        self.gpt: dict[str, tuple[int, int]] | None = None
        self.super_start: int | None = None
        self.lp_need: int | None = None
        self.lp: dict[str, list[tuple[int, int, str]]] | None = None
        self.targets: list[tuple[int, int, str, int]] = []
        self.files: dict[str, object] = {}
        self.end: int | None = None
        self._stop = False

    def done(self) -> bool:
        if self.layout_only:
            return self.lp is not None
        return self._stop or (self.end is not None and self.pos >= self.end)

    def feed(self, data: bytes) -> None:
        if self.done():
            return
        start = self.pos
        end = start + len(data)
        self.pos = end

        # Stage 1: Parse GPT
        if self.gpt is None:
            self.buf.extend(data)
            if self.gpt_need is None and len(self.buf) >= 2 * mica_disk.SECTOR:
                self.gpt_need = mica_disk.gpt_bytes_needed(bytes(self.buf))
            if self.gpt_need is not None and len(self.buf) >= self.gpt_need:
                self.gpt = mica_disk.parse_gpt(bytes(self.buf[: self.gpt_need]))
                if "super" not in self.gpt:
                    raise ValueError("GPT has no 'super' partition")
                self.super_start = self.gpt["super"][0]
                if end > self.super_start:
                    keep = self.buf[self.super_start :]
                    self.buf = bytearray(keep)
                else:
                    self.buf.clear()

        # Stage 2: Parse LP metadata from super
        if self.gpt is not None and self.lp is None and end > self.super_start:
            if start > self.super_start and len(self.buf) == 0:
                pass
            if start >= self.super_start:
                self.buf.extend(data)
            elif end > self.super_start and not self.buf:
                self.buf.extend(data[self.super_start - start :])

            min_geo = mica_disk.LP_RESERVED_BYTES + mica_disk.LP_GEOMETRY_SIZE
            if self.lp_need is None and len(self.buf) >= min_geo:
                self.lp_need = mica_disk.lp_bytes_needed(bytes(self.buf))
            if self.lp_need is not None and len(self.buf) >= self.lp_need:
                self.lp = mica_disk.parse_lp(bytes(self.buf[: self.lp_need]), self.super_start)
                self.buf.clear()
                if self.layout_only:
                    return
                self._open_targets()

        # Stage 3: Write intersecting linear extents
        if self.targets:
            view = memoryview(data)
            for a, b, name, file_off in self.targets:
                if end <= a or start >= b:
                    continue
                ov_a = max(start, a)
                ov_b = min(end, b)
                f = self.files[name]
                f.seek(file_off + (ov_a - a))
                f.write(view[ov_a - start : ov_b - start])

    def _open_targets(self) -> None:
        os.makedirs(self.out_dir, exist_ok=True)
        for name in self.wanted:
            if name not in self.lp:
                raise ValueError(f"Logical partition '{name}' missing from super (available: {sorted(self.lp)})")
            path = os.path.join(self.out_dir, f"{name}.erofs.part")
            f = open(path, "wb")
            self.files[name] = f
            off = 0
            for a, b, kind in self.lp[name]:
                if kind == "zero":
                    f.truncate(off + (b - a))
                else:
                    if a < self.super_start:
                        raise ValueError(f"{name}: linear extent starts before super")
                    self.targets.append((a, b, name, off))
                off += b - a
            f.truncate(off)
        if self.targets:
            self.end = max(b for _, b, _, _ in self.targets)
        else:
            self._stop = True

    def close(self) -> None:
        for f in self.files.values():
            f.close()
        self.files.clear()


def stream_extract(url: str, data_off: int, comp_size: int, extractor: StreamExtractor) -> None:
    inflater = zlib.decompressobj(-15)
    ranges = [
        (p, min(p + CHUNK_BYTES, data_off + comp_size) - 1)
        for p in range(data_off, data_off + comp_size, CHUNK_BYTES)
    ]
    started = time.time()
    last_log = started
    with concurrent.futures.ThreadPoolExecutor(max_workers=PREFETCH) as pool:
        pending: dict[int, concurrent.futures.Future] = {}
        nxt = 0
        for idx in range(len(ranges)):
            while nxt < len(ranges) and nxt < idx + PREFETCH:
                pending[nxt] = pool.submit(http_range, url, *ranges[nxt])
                nxt += 1
            chunk = pending.pop(idx).result()
            view = memoryview(chunk)
            for i in range(0, len(view), 1 << 18):
                out = inflater.decompress(view[i : i + (1 << 18)])
                if out:
                    extractor.feed(out)
                if extractor.done():
                    for fut in pending.values():
                        fut.cancel()
                    return
            now = time.time()
            if now - last_log >= 20:
                dl_mib = (ranges[idx][1] - data_off + 1) / (1 << 20)
                pos_mib = extractor.pos / (1 << 20)
                end_mib = (extractor.end or 0) / (1 << 20)
                rate = dl_mib / max(now - started, 0.1)
                log(f"  downloaded {dl_mib:.0f} MiB, inflated {pos_mib:.0f} / {end_mib:.0f} MiB ({rate:.1f} MiB/s)")
                last_log = now
    if not extractor.done():
        raise RuntimeError("Compressed stream ended before all requested partitions were extracted")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--work", default=DEFAULT_WORK, help=f"Work directory (default: {DEFAULT_WORK})")
    ap.add_argument("--device", default="mica", help="Recovery listing device codename (default: mica)")
    ap.add_argument("--channel", default="STABLE", help="Release channel (default: STABLE)")
    ap.add_argument("--layout-only", action="store_true", help="Only fetch GPT/LP metadata and print layout")
    ap.add_argument("--force", action="store_true", help="Re-download even if source.json already exists")
    ap.add_argument("--partition", action="append", help=f"Partition to extract (default: {DEFAULT_PARTITIONS})")
    args = ap.parse_args()

    fsck_erofs = find_fsck_erofs()
    rel = resolve_release(args.device, args.channel)
    build = rel["buildidentifier"]
    mica_root = os.path.join(args.work, args.device)
    out_dir = os.path.join(mica_root, build)
    current_link = os.path.join(mica_root, "current")
    wanted = args.partition or DEFAULT_PARTITIONS

    log(f"Latest {args.device} ({args.channel}): {build} ({rel['dateupdated']}) -> {rel['url']}")

    source_json = os.path.join(out_dir, "source.json")
    if os.path.isfile(source_json) and not args.force and not args.layout_only:
        with open(source_json) as f:
            meta = json.load(f)
        if all(os.path.isfile(os.path.join(out_dir, f"{p}.erofs")) for p in wanted if p in meta.get("images", {})):
            log(f"Already present and verified at {out_dir}; skipping download.")
            tmp = current_link + ".tmp"
            if os.path.lexists(tmp):
                os.unlink(tmp)
            os.symlink(build, tmp)
            os.replace(tmp, current_link)
            return 0

    data_off, comp, uncomp = zip_entry(rel["url"])
    log(f"ZIP entry: data_off={data_off}, compressed={comp / (1 << 30):.2f} GiB, uncompressed={uncomp / (1 << 30):.2f} GiB")

    ex = StreamExtractor(out_dir, wanted, args.layout_only)
    try:
        stream_extract(rel["url"], data_off, comp, ex)
    finally:
        ex.close()

    layout = {"gpt": ex.gpt, "super": ex.lp}
    if args.layout_only:
        print(json.dumps(layout, indent=2))
        return 0

    manifest = {
        "release": rel,
        "zip": {"data_offset": data_off, "compressed": comp, "uncompressed": uncomp},
        "images": {},
    }
    for name in wanted:
        part = os.path.join(out_dir, f"{name}.erofs.part")
        res = subprocess.run([fsck_erofs, part], capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"fsck.erofs failed for {name}: {res.stderr.strip() or res.stdout.strip()}")
        final = os.path.join(out_dir, f"{name}.erofs")
        os.replace(part, final)
        h = hashlib.sha256()
        with open(final, "rb") as f:
            for blk in iter(lambda: f.read(1 << 20), b""):
                h.update(blk)
        sz = os.path.getsize(final)
        manifest["images"][name] = {"bytes": sz, "sha256": h.hexdigest(), "extents": ex.lp[name]}
        log(f"  verified {name}.erofs ({sz / (1 << 20):.1f} MiB, sha256={h.hexdigest()[:16]}...)")

    with open(os.path.join(out_dir, "layout.json"), "w") as f:
        json.dump(layout, f, indent=2)
    with open(source_json, "w") as f:
        json.dump(manifest, f, indent=2)

    tmp = current_link + ".tmp"
    if os.path.lexists(tmp):
        os.unlink(tmp)
    os.symlink(build, tmp)
    os.replace(tmp, current_link)
    log(f"Done: {out_dir} ({current_link} -> {build})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
