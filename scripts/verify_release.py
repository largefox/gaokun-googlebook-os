#!/usr/bin/env python3
"""Verify release artifacts (boot.img, super.img.zst, install-artifacts.sha256)
against gaokun3-dev/installer requirements and offline secilc policy gate.
"""

import argparse
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
DEFAULT_WORK = os.environ.get("GBOS_WORK", "/home/gray/gbos-gaokun3-work")
TOOLS_BIN = "/home/gray/gbos-tools/bin"

SUPER_SIZE = 12884901888
GROUP_SIZE = 12683575296
MAX_BOOT_SIZE = 67108864


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    return h.hexdigest()


def verify_sha256_manifest(release_dir: str) -> None:
    manifest = os.path.join(release_dir, "install-artifacts.sha256")
    if not os.path.isfile(manifest):
        raise AssertionError(f"Missing {manifest}")
    entries: dict[str, str] = {}
    for line in open(manifest):
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        assert len(parts) == 2, f"Bad sha256 line: {line!r}"
        entries[parts[1]] = parts[0].lower()
    for fname in ("boot.img", "super.img.zst"):
        assert fname in entries, f"{fname} missing from install-artifacts.sha256"
        got = sha256_file(os.path.join(release_dir, fname))
        assert got == entries[fname], f"{fname} SHA-256 mismatch: {got} != {entries[fname]}"
    print("[PASS] install-artifacts.sha256 verified")


def verify_boot_img(release_dir: str, profile: str) -> None:
    boot_path = os.path.join(release_dir, "boot.img")
    sz = os.path.getsize(boot_path)
    assert sz <= MAX_BOOT_SIZE, f"boot.img exceeds 64 MiB ({sz})"

    with tempfile.TemporaryDirectory(prefix="gbos-vboot-") as tmp:
        res = subprocess.run(
            ["unpack_bootimg", "--boot_img", boot_path, "--out", tmp],
            capture_output=True,
            text=True,
            check=True,
        )
        info = res.stdout
        assert "boot magic: ANDROID!" in info
        assert "boot image header version: 2" in info
        assert "os version: 17.0.0" in info
        assert "os patch level: 2026-10" in info

        cmd = ""
        extra = ""
        for line in info.splitlines():
            if line.startswith("command line args: "):
                cmd = line[len("command line args: ") :]
            elif line.startswith("additional command line args: "):
                extra = line[len("additional command line args: ") :]
        full_cmd = cmd + extra
        assert full_cmd, "Empty boot cmdline"
        assert all(0x20 <= ord(c) <= 0x7E for c in full_cmd), "Non-printable ASCII in cmdline"
        assert "androidboot.hardware=gaokun3" in full_cmd
        expected_sel = "androidboot.selinux=enforcing"
        assert expected_sel in full_cmd, f"Expected {expected_sel} in cmdline: {full_cmd}"

        kernel = open(os.path.join(tmp, "kernel"), "rb").read(4)
        dtb = open(os.path.join(tmp, "dtb"), "rb").read(4)
        assert kernel[:2] == b"MZ", f"Kernel does not start with PE magic MZ: {kernel[:2]!r}"
        assert dtb[:4] == b"\xd0\x0d\xfe\xed", f"DTB does not start with FDT magic: {dtb[:4]!r}"

        rd_list = subprocess.run(
            ["bash", "-c", f"gzip -dc '{os.path.join(tmp, 'ramdisk')}' | cpio -t 2>/dev/null"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
        assert "fstab.gaokun3" in rd_list, "fstab.gaokun3 missing from ramdisk"
        assert "init" in rd_list, "init missing from ramdisk"
    print(f"[PASS] boot.img verified ({sz / (1 << 20):.2f} MiB, profile={profile})")


def verify_super_zst(release_dir: str) -> None:
    super_zst = os.path.join(release_dir, "super.img.zst")
    subprocess.run(["zstd", "-t", super_zst], check=True)

    # Stream first ~2 MiB from zstd and decode sparse header + first raw chunks to validate LP metadata
    proc = subprocess.Popen(["zstd", "-dc", super_zst], stdout=subprocess.PIPE)
    assert proc.stdout is not None
    try:
        hdr = proc.stdout.read(28)
        magic, major, minor, hdr_sz, chunk_hdr_sz, blk_sz, total_blks, total_chunks, _ = struct.unpack(
            "<IHHHHIIII", hdr
        )
        assert magic == 0xED26FF3A, f"Bad sparse magic: {magic:#x}"
        assert (major, minor) == (1, 0), f"Bad sparse version: {major}.{minor}"
        assert blk_sz == 4096, f"Unexpected sparse block size: {blk_sz}"
        assert total_blks * blk_sz == SUPER_SIZE, f"Super size mismatch: {total_blks * blk_sz} != {SUPER_SIZE}"
        if hdr_sz > 28:
            proc.stdout.read(hdr_sz - 28)

        # Read enough sparse chunks to reconstruct first 128 KiB of raw super for lpdump
        raw_prefix = bytearray()
        want = 128 * 1024
        for _ in range(total_chunks):
            if len(raw_prefix) >= want:
                break
            ch = proc.stdout.read(chunk_hdr_sz)
            if len(ch) < 12:
                break
            ctype, _res, c_blks, c_bytes = struct.unpack_from("<HHII", ch, 0)
            payload_len = c_bytes - chunk_hdr_sz
            if ctype == 0xCAC1:  # RAW
                raw_prefix.extend(proc.stdout.read(payload_len))
            elif ctype == 0xCAC2:  # FILL
                pat = proc.stdout.read(4)
                raw_prefix.extend(pat * ((c_blks * blk_sz) // 4))
            elif ctype == 0xCAC3:  # DONT_CARE
                raw_prefix.extend(b"\x00" * (c_blks * blk_sz))
            elif ctype == 0xCAC4:  # CRC32
                proc.stdout.read(payload_len)
            else:
                raise AssertionError(f"Unknown sparse chunk type {ctype:#x}")
    finally:
        proc.stdout.close()
        proc.terminate()
        proc.wait()

    with tempfile.NamedTemporaryFile(suffix=".raw") as tmp:
        tmp.write(raw_prefix)
        tmp.flush()
        lp_out = subprocess.run(["lpdump", tmp.name], capture_output=True, text=True, check=True).stdout
        assert "virtual_ab_device" in lp_out, "Missing virtual_ab_device flag in LP header"
        assert f"Maximum size: {GROUP_SIZE} bytes" in lp_out, "Missing gaokun3_dynamic_partitions_a group size"
        for p in ("system_a", "system_ext_a", "product_a", "vendor_a"):
            assert f"Name: {p}" in lp_out, f"Missing partition {p} in LP metadata"
            assert re.search(rf"Name: {p}[\s\S]*?Extents:\s*\n\s*0 \.\.", lp_out), f"Partition {p} has no extents!"

    print(f"[PASS] super.img.zst verified ({os.path.getsize(super_zst) / (1 << 20):.1f} MiB, sparse + LP metadata OK)")


def verify_secilc(work: str) -> None:
    secilc = os.path.join(TOOLS_BIN, "secilc")
    if not os.path.isfile(secilc):
        secilc = shutil.which("secilc") or ""
    assert secilc, "secilc not found"
    trees = os.path.join(work, "trees")
    gref = os.path.join(work, "gaokun3_ref")
    genfs_cil = os.path.join(trees, "system/system/etc/selinux/plat_sepolicy_genfs_202604.cil")
    cil_files = [
        os.path.join(trees, "system/system/etc/selinux/plat_sepolicy.cil"),
        os.path.join(trees, "system/system/etc/selinux/mapping/202604.cil"),
    ]
    if os.path.isfile(genfs_cil):
        cil_files.append(genfs_cil)
    cil_files += [
        os.path.join(trees, "system_ext/etc/selinux/system_ext_sepolicy.cil"),
        os.path.join(trees, "system_ext/etc/selinux/mapping/202604.cil"),
        os.path.join(trees, "product/etc/selinux/product_sepolicy.cil"),
        os.path.join(trees, "product/etc/selinux/mapping/202604.cil"),
        os.path.join(gref, "plat_pub_versioned.cil"),
        os.path.join(gref, "vendor_sepolicy.cil"),
    ]
    with tempfile.NamedTemporaryFile() as out_pol:
        res = subprocess.run(
            [secilc, "-m", "-M", "true", "-G", "-N", "-c", "30", "-o", out_pol.name, "-f", "/dev/null", *cil_files],
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0, f"secilc failed: {res.stderr}"
    print("[PASS] secilc offline SELinux policy verified (rc=0)")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dir", required=True, help="Release directory containing boot.img, super.img.zst, install-artifacts.sha256")
    ap.add_argument("--work", default=DEFAULT_WORK)
    ap.add_argument("--profile", choices=["dev", "release"], default="dev")
    args = ap.parse_args()

    verify_sha256_manifest(args.dir)
    verify_boot_img(args.dir, args.profile)
    verify_super_zst(args.dir)
    verify_secilc(args.work)
    print("ALL_RELEASE_CHECKS_PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
