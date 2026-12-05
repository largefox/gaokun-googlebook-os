#!/usr/bin/env python3
"""Fetch, verify, and unpack gaokun-android v1.0.0 release artifacts.

Downloads boot.img, super.img.zst, and install-artifacts.sha256 from GitHub
(with automatic fallback to the R2 mirror), verifies SHA-256 digests, unpacks
super.img.zst -> super.raw.img -> logical partitions via lpunpack, and unpacks
boot.img via unpack_bootimg.
"""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import time
import urllib.request

sys.dont_write_bytecode = True
DEFAULT_WORK = os.environ.get("GBOS_WORK", "/home/gray/gbos-gaokun3-work")
DEFAULT_TAG = "v1.0.0"
GITHUB_BASE = "https://github.com/gaokun3-dev/gaokun-android/releases/download/v1.0.0"
R2_BASE = "https://ota.072172.xyz/install/crDroidAndroid-17.0-20261129-gaokun3-v13.0"


def log(msg: str) -> None:
    print(msg, flush=True)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    return h.hexdigest()


def parse_sha256_manifest(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            digest = parts[0].lower()
            name = parts[-1].lstrip("*")
            out[name] = digest
    return out


def download_file(urls: list[str], dest: str, expected_sha256: str | None = None) -> None:
    if os.path.isfile(dest):
        if expected_sha256 is None or sha256_file(dest) == expected_sha256:
            log(f"  already verified: {os.path.basename(dest)}")
            return
        log(f"  checksum mismatch for existing {dest}, re-downloading")
        os.remove(dest)

    part = dest + ".part"
    last_err: Exception | None = None
    for url in urls:
        for attempt in range(3):
            try:
                log(f"  downloading {url} -> {os.path.basename(dest)} (attempt {attempt + 1})")
                req = urllib.request.Request(url, headers={"User-Agent": "gaokun-gbos-fetcher/1.0"})
                started = time.time()
                last_log = started
                written = 0
                with urllib.request.urlopen(req, timeout=120) as resp, open(part, "wb") as f:
                    total = int(resp.headers.get("Content-Length", "0") or 0)
                    while True:
                        buf = resp.read(1 << 20)
                        if not buf:
                            break
                        f.write(buf)
                        written += len(buf)
                        now = time.time()
                        if now - last_log >= 15:
                            pct = f" ({written * 100 / total:.1f}%)" if total else ""
                            rate = (written / (1 << 20)) / max(now - started, 0.1)
                            log(f"    {written / (1 << 20):.1f} MiB{pct} @ {rate:.1f} MiB/s")
                            last_log = now
                if expected_sha256 is not None:
                    got = sha256_file(part)
                    if got != expected_sha256:
                        raise RuntimeError(f"SHA-256 mismatch: expected {expected_sha256}, got {got}")
                os.replace(part, dest)
                log(f"  verified {os.path.basename(dest)} ({os.path.getsize(dest) / (1 << 20):.1f} MiB)")
                return
            except Exception as exc:
                last_err = exc
                log(f"  warning: download failed ({exc})")
                if os.path.exists(part):
                    os.remove(part)
                time.sleep(2)
    raise RuntimeError(f"All download sources failed for {os.path.basename(dest)}: {last_err}")


def run(cmd: list[str], stdout_path: str | None = None) -> None:
    if stdout_path:
        with open(stdout_path, "w") as f:
            subprocess.run(cmd, check=True, stdout=f)
    else:
        subprocess.run(cmd, check=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--work", default=DEFAULT_WORK, help=f"Work directory (default: {DEFAULT_WORK})")
    ap.add_argument("--tag", default=DEFAULT_TAG, help=f"Release tag (default: {DEFAULT_TAG})")
    ap.add_argument("--mirror", choices=["auto", "github", "r2"], default="auto", help="Download mirror preference")
    args = ap.parse_args()

    for tool in ("zstd", "simg2img", "lpdump", "lpunpack", "unpack_bootimg"):
        if not shutil.which(tool):
            raise FileNotFoundError(f"Required tool not found in PATH: {tool}")

    out_dir = os.path.join(args.work, "gaokun3", args.tag)
    os.makedirs(out_dir, exist_ok=True)

    def urls_for(name: str) -> list[str]:
        gh = f"{GITHUB_BASE}/{name}"
        r2 = f"{R2_BASE}/{name}"
        if args.mirror == "github":
            return [gh]
        if args.mirror == "r2":
            return [r2]
        return [gh, r2]

    sha_path = os.path.join(out_dir, "install-artifacts.sha256")
    download_file(urls_for("install-artifacts.sha256"), sha_path)
    with open(sha_path) as f:
        digests = parse_sha256_manifest(f.read())

    for fname in ("boot.img", "super.img.zst"):
        if fname not in digests:
            raise RuntimeError(f"{fname} missing from install-artifacts.sha256")
        download_file(urls_for(fname), os.path.join(out_dir, fname), digests[fname])

    boot_img = os.path.join(out_dir, "boot.img")
    super_zst = os.path.join(out_dir, "super.img.zst")
    super_sparse = os.path.join(out_dir, "super.img")
    super_raw = os.path.join(out_dir, "super.raw.img")
    lpdump_txt = os.path.join(out_dir, "lpdump.txt")
    parts_dir = os.path.join(out_dir, "partitions")
    boot_dir = os.path.join(out_dir, "boot_unpacked")

    has_lpdump = os.path.isfile(lpdump_txt) and os.path.getsize(lpdump_txt) > 0
    has_vendor = os.path.isfile(os.path.join(parts_dir, "vendor_a.img"))

    if not (has_lpdump and has_vendor):
        if not os.path.isfile(super_raw):
            if not os.path.isfile(super_sparse):
                log("Decompressing super.img.zst -> super.img ...")
                run(["zstd", "-d", "-f", super_zst, "-o", super_sparse])
            log("Converting sparse super.img -> super.raw.img ...")
            run(["simg2img", super_sparse, super_raw])
            os.remove(super_sparse)
        else:
            log("super.raw.img already present.")

        if not has_lpdump:
            log("Running lpdump -> lpdump.txt ...")
            run(["lpdump", super_raw], stdout_path=lpdump_txt)

        if not has_vendor:
            os.makedirs(parts_dir, exist_ok=True)
            log("Unpacking super.raw.img -> partitions/ ...")
            run(["lpunpack", super_raw, parts_dir])

        if not os.path.isfile(os.path.join(parts_dir, "vendor_a.img")) or os.path.getsize(lpdump_txt) == 0:
            raise RuntimeError("Unpack verification failed: vendor_a.img or lpdump.txt missing")

        if os.path.exists(super_raw):
            os.remove(super_raw)
            log("Removed temporary super.raw.img to conserve disk space.")
    else:
        log("lpdump.txt and partitions/vendor_a.img already present; skipping super unpack.")
        if os.path.exists(super_raw):
            os.remove(super_raw)

    if not os.path.isfile(os.path.join(boot_dir, "ramdisk")):
        os.makedirs(boot_dir, exist_ok=True)
        log("Unpacking boot.img -> boot_unpacked/ ...")
        run(["unpack_bootimg", "--boot_img", boot_img, "--out", boot_dir], stdout_path=os.path.join(out_dir, "boot_info.txt"))
    else:
        log("boot_unpacked/ already present.")

    ramdisk_dir = os.path.join(boot_dir, "ramdisk_root")
    ramdisk_file = os.path.join(boot_dir, "ramdisk")
    fstab_marker = os.path.join(ramdisk_dir, "first_stage_ramdisk", "fstab.gaokun3")
    if not os.path.isfile(fstab_marker):
        os.makedirs(ramdisk_dir, exist_ok=True)
        with open(ramdisk_file, "rb") as f:
            magic = f.read(4)
        if magic[:2] == b"\x1f\x8b":
            decomp = f"gzip -dc '{ramdisk_file}'"
        elif magic == b"\x04\x22\x4d\x18":
            decomp = f"lz4 -dc '{ramdisk_file}'"
        elif magic == b"\x28\xb5\x2f\xfd":
            decomp = f"zstd -dc '{ramdisk_file}'"
        else:
            decomp = f"cat '{ramdisk_file}'"
        log("Extracting boot ramdisk (excluding dev/* device nodes) -> boot_unpacked/ramdisk_root/ ...")
        subprocess.run(
            ["bash", "-c", f"{decomp} | (cd '{ramdisk_dir}' && cpio -idm --quiet -f 'dev/*')"],
            check=True,
        )

    log(f"Done: {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
