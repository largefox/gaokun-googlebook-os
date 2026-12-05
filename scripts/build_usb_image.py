#!/usr/bin/env python3
"""Build a bootable 12 GiB portable USB disk image for GoogleBook OS on gaokun3.

Boots directly from UEFI via systemd-boot -> Linux EFI stub without modifying
the tablet's internal NVMe or Windows installation. Restricts androidboot.boot_devices
to the two USB-C dwc3/xhci controllers so internal NVMe is ignored during early init.
"""

import argparse
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import urllib.request
import uuid
import zipfile
import zlib

sys.dont_write_bytecode = True
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)
import mica_disk  # noqa: E402

DEFAULT_WORK = os.environ.get("GBOS_WORK", "/home/gray/gbos-gaokun3-work")
DEFAULT_OUT = "/mnt/d/gbos-gaokun3-usb"
WIN_INSTALLER_URL = (
    "https://github.com/gaokun3-dev/gaokun-android/releases/download/"
    "windows-installer-v0.2.1/gaokun-android-windows-installer-0.2.1-arm64.zip"
)

SECTOR = 512
ESP_TYPE_GUID = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
LINUX_FS_GUID = "0FC63DAF-8483-4772-8E79-3D69D8477DE4"

USB_SUPER_SIZE = 7 * (1 << 30)       # 7.0 GiB (7,516,192,768 bytes)
USB_GROUP_SIZE = 7000 * (1 << 20)    # 7000 MiB (7,340,032,000 bytes)


def read_gpt_part_uuid(img_path: str, target_name: str) -> str:
    """Return the lowercase GPT UniquePartitionGUID string for target_name."""
    with open(img_path, "rb") as f:
        head = f.read(2 * SECTOR)
        if len(head) < 2 * SECTOR or head[512:520] != b"EFI PART":
            raise RuntimeError(f"Primary GPT header missing in {img_path}")
        entry_lba = struct.unpack_from("<Q", head, 512 + 72)[0]
        entry_count = struct.unpack_from("<I", head, 512 + 80)[0]
        entry_size = struct.unpack_from("<I", head, 512 + 84)[0]
        f.seek(entry_lba * SECTOR)
        raw_entries = f.read(entry_count * entry_size)

    for idx in range(entry_count):
        off = idx * entry_size
        entry = raw_entries[off : off + entry_size]
        if len(entry) < 128 or entry[:16] == b"\x00" * 16:
            continue
        name = entry[56:128].decode("utf-16le", errors="ignore").split("\x00", 1)[0]
        if name == target_name:
            return str(uuid.UUID(bytes_le=entry[16:32]))
    raise RuntimeError(f"Partition '{target_name}' not found in GPT of {img_path}")


def log(msg: str) -> None:
    print(msg, flush=True)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(4 << 20), b""):
            h.update(blk)
    return h.hexdigest()


def ensure_systemd_boot(work: str, tmp_dir: str) -> str:
    cache_dir = os.path.join(work, "gaokun3", "tools")
    os.makedirs(cache_dir, exist_ok=True)
    cached = os.path.join(cache_dir, "systemd-bootaa64.efi")
    if os.path.isfile(cached):
        with open(cached, "rb") as f:
            if f.read(2) == b"MZ":
                log(f"Using cached {cached}")
                return cached

    zip_path = os.path.join(tmp_dir, "win-installer.zip")
    log(f"Downloading systemd-bootaa64.efi from {WIN_INSTALLER_URL} ...")
    req = urllib.request.Request(WIN_INSTALLER_URL, headers={"User-Agent": "gaokun-gbos-usb/1.0"})
    with urllib.request.urlopen(req, timeout=120) as resp, open(zip_path, "wb") as f:
        shutil.copyfileobj(resp, f, length=1 << 20)

    try:
        with zipfile.ZipFile(zip_path) as zf:
            matches = [n for n in zf.namelist() if os.path.basename(n).lower() == "systemd-bootaa64.efi"]
            if not matches:
                raise RuntimeError("systemd-bootaa64.efi not found inside Windows installer zip")
            data = zf.read(matches[0])
            if data[:2] != b"MZ":
                raise RuntimeError("Extracted systemd-bootaa64.efi does not have PE/MZ header")
            with open(cached, "wb") as out:
                out.write(data)
    finally:
        if os.path.exists(zip_path):
            os.remove(zip_path)

    log(f"Cached systemd-bootaa64.efi ({len(data)} bytes) -> {cached}")
    return cached


def parse_boot_cmdline(boot_info_path: str) -> str:
    txt = open(boot_info_path).read()
    cmd = ""
    extra = ""
    for line in txt.splitlines():
        if line.startswith("command line args: "):
            cmd = line[len("command line args: ") :]
        elif line.startswith("additional command line args: "):
            extra = line[len("additional command line args: ") :]
    full = cmd + extra
    if "androidboot.boot_devices=soc@0/1c20000.pcie" not in full:
        raise RuntimeError(f"Expected NVMe boot_devices in cmdline: {full}")
    return full


def derive_usb_cmdline(base_cmd: str, selinux_mode: str, esp_part_uuid: str) -> str:
    cmd = base_cmd.replace(
        "androidboot.boot_devices=soc@0/1c20000.pcie",
        f"androidboot.boot_part_uuid={esp_part_uuid}",
        1,
    )
    cmd = cmd.replace("deferred_probe_timeout=10", "deferred_probe_timeout=15", 1)
    if selinux_mode == "permissive":
        cmd = cmd.replace("androidboot.selinux=enforcing", "androidboot.selinux=permissive", 1)
    else:
        cmd = cmd.replace("androidboot.selinux=permissive", "androidboot.selinux=enforcing", 1)
    cmd = f"{cmd} androidboot.slot_suffix=_a rootwait"
    if len(cmd) >= 1536:
        raise RuntimeError(f"USB cmdline too long ({len(cmd)} bytes)")
    if not all(0x20 <= ord(c) <= 0x7E for c in cmd):
        raise RuntimeError("Non-printable ASCII in USB cmdline")
    return cmd


def build_esp_image(work: str, gaokun_tag: str, sdboot_path: str, out_path: str, profile: str, esp_part_uuid: str) -> None:
    gaokun_dir = os.path.join(work, "gaokun3", gaokun_tag)
    boot_unpacked = os.path.join(gaokun_dir, "boot_unpacked")
    base_cmd = parse_boot_cmdline(os.path.join(gaokun_dir, "boot_info.txt"))
    cmd_dev = derive_usb_cmdline(base_cmd, "permissive", esp_part_uuid)
    cmd_enf = derive_usb_cmdline(base_cmd, "enforcing", esp_part_uuid)

    if os.path.exists(out_path):
        os.remove(out_path)
    # 128 MiB FAT32 (262144 sectors = 131072 KiB)
    subprocess.run(["mkfs.vfat", "-F", "32", "-n", "GBOSESP", "-C", out_path, "131072"], check=True)
    for d in ("::/EFI", "::/EFI/BOOT", "::/EFI/gbos", "::/loader", "::/loader/entries"):
        subprocess.run(["mmd", "-i", out_path, d], check=True)

    copies = [
        (sdboot_path, "::/EFI/BOOT/BOOTAA64.EFI"),
        (os.path.join(boot_unpacked, "kernel"), "::/EFI/gbos/vmlinuz.efi"),
        (os.path.join(boot_unpacked, "ramdisk"), "::/EFI/gbos/ramdisk.img"),
        (os.path.join(boot_unpacked, "dtb"), "::/EFI/gbos/gaokun3.dtb"),
    ]
    for src, dst in copies:
        subprocess.run(["mcopy", "-i", out_path, src, dst], check=True)

    tmp_dir = os.path.dirname(out_path)
    loader_conf = os.path.join(tmp_dir, "loader.conf.tmp")
    entry_primary = os.path.join(tmp_dir, "entry-primary.conf.tmp")
    entry_secondary = os.path.join(tmp_dir, "entry-secondary.conf.tmp")

    def render_bls(title: str, version: str, sort_key: str, cmdline: str) -> str:
        return (
            f"title      {title}\n"
            f"version    {version}\n"
            f"sort-key   {sort_key}\n"
            "linux      /EFI/gbos/vmlinuz.efi\n"
            "devicetree /EFI/gbos/gaokun3.dtb\n"
            "initrd     /EFI/gbos/ramdisk.img\n"
            f"options    {cmdline}\n"
        )

    dev_bls = render_bls("GoogleBook OS USB (Dev Permissive)", "usb-dev", "01-gbos-dev", cmd_dev)
    enf_bls = render_bls("GoogleBook OS USB (Enforcing)", "usb-rel", "02-gbos-enforcing", cmd_enf)
    if profile == "dev":
        primary_name, primary_body = "01-gbos-android-a.conf", dev_bls
        secondary_name, secondary_body = "02-gbos-enforcing.conf", enf_bls
    else:
        primary_name, primary_body = "01-gbos-android-a.conf", enf_bls
        secondary_name, secondary_body = "02-gbos-dev.conf", dev_bls

    try:
        with open(loader_conf, "w", newline="\n") as f:
            f.write("default *-android-a.conf\ntimeout 5\nconsole-mode keep\neditor no\n")
        with open(entry_primary, "w", newline="\n") as f:
            f.write(primary_body)
        with open(entry_secondary, "w", newline="\n") as f:
            f.write(secondary_body)
        subprocess.run(["mcopy", "-i", out_path, loader_conf, "::/loader/loader.conf"], check=True)
        subprocess.run(["mcopy", "-i", out_path, entry_primary, f"::/loader/entries/{primary_name}"], check=True)
        subprocess.run(["mcopy", "-i", out_path, entry_secondary, f"::/loader/entries/{secondary_name}"], check=True)
    finally:
        for p in (loader_conf, entry_primary, entry_secondary):
            if os.path.exists(p):
                os.remove(p)
    log("[+] Built FAT32 ESP image (128 MiB)")


def build_misc_image(out_path: str) -> None:
    buf = bytearray(4 << 20)
    bc = bytearray(32)
    bc[0:4] = b"_a\x00\x00"
    struct.pack_into("<I", bc, 4, 0x42414342)  # BOOT_CTRL_MAGIC ('BCAB')
    bc[8] = 1                                   # version
    struct.pack_into("<H", bc, 9, 2)            # nb_slot=2, recovery_tries=0, merge_status=0
    struct.pack_into("<H", bc, 12, 0x00FF)      # slot 0: priority=15, tries=7, successful=1
    struct.pack_into("<H", bc, 14, 0x0000)      # slot 1: inactive
    crc = zlib.crc32(bc[:28]) & 0xFFFFFFFF
    struct.pack_into("<I", bc, 28, crc)
    buf[2048 : 2048 + 32] = bc
    with open(out_path, "wb") as f:
        f.write(buf)
    log(f"[+] Built misc.img (4 MiB, BCAB crc={crc:#010x})")


def build_ext4_blank(out_path: str, size_bytes: int, label: str) -> None:
    if os.path.exists(out_path):
        os.remove(out_path)
    blocks = size_bytes // 4096
    subprocess.run(
        ["mke2fs", "-F", "-t", "ext4", "-b", "4096", "-L", label, "-m", "0", out_path, str(blocks)],
        check=True,
    )
    log(f"[+] Built {os.path.basename(out_path)} ({size_bytes / (1 << 20):.0f} MiB)")


def build_usb_super(work: str, gaokun_tag: str, out_path: str) -> None:
    img_dir = os.path.join(work, "img")
    vendor_img = os.path.join(work, "gaokun3", gaokun_tag, "partitions/vendor_a.img")
    parts = {
        "system_a": os.path.join(img_dir, "system_a.img"),
        "system_ext_a": os.path.join(img_dir, "system_ext_a.img"),
        "product_a": os.path.join(img_dir, "product_a.img"),
        "vendor_a": vendor_img,
    }
    for name, p in parts.items():
        if not os.path.isfile(p):
            raise FileNotFoundError(f"Missing partition image for {name}: {p}")
    sizes = {name: os.path.getsize(p) for name, p in parts.items()}
    total = sum(sizes.values())
    if total > USB_GROUP_SIZE:
        raise RuntimeError(f"Partitions ({total}) exceed USB_GROUP_SIZE ({USB_GROUP_SIZE})")

    if os.path.exists(out_path):
        os.remove(out_path)
    cmd = [
        "lpmake",
        "--metadata-size", "65536",
        "--super-name", "super",
        "--metadata-slots", "3",
        "--virtual-ab",
        "--device", f"super:{USB_SUPER_SIZE}",
        "--group", f"gaokun3_dynamic_partitions_a:{USB_GROUP_SIZE}",
        "--group", f"gaokun3_dynamic_partitions_b:{USB_GROUP_SIZE}",
        "--partition", f"system_a:readonly:{sizes['system_a']}:gaokun3_dynamic_partitions_a",
        "--image", f"system_a={parts['system_a']}",
        "--partition", "system_b:readonly:0:gaokun3_dynamic_partitions_b",
        "--partition", f"system_ext_a:readonly:{sizes['system_ext_a']}:gaokun3_dynamic_partitions_a",
        "--image", f"system_ext_a={parts['system_ext_a']}",
        "--partition", "system_ext_b:readonly:0:gaokun3_dynamic_partitions_b",
        "--partition", f"product_a:readonly:{sizes['product_a']}:gaokun3_dynamic_partitions_a",
        "--image", f"product_a={parts['product_a']}",
        "--partition", "product_b:readonly:0:gaokun3_dynamic_partitions_b",
        "--partition", f"vendor_a:readonly:{sizes['vendor_a']}:gaokun3_dynamic_partitions_a",
        "--image", f"vendor_a={parts['vendor_a']}",
        "--partition", "vendor_b:readonly:0:gaokun3_dynamic_partitions_b",
        "--output", out_path,
    ]
    log(f"Running raw lpmake ({total / (1 << 30):.2f} GiB payload -> 7.00 GiB super) ...")
    subprocess.run(cmd, check=True)
    log(f"[+] Built raw super-usb.img ({os.path.getsize(out_path) / (1 << 30):.2f} GiB)")


def write_into_disk(disk_f, offset_bytes: int, src_path: str) -> None:
    disk_f.seek(offset_bytes)
    with open(src_path, "rb") as src:
        while True:
            buf = src.read(8 << 20)
            if not buf:
                break
            disk_f.write(buf)


def verify_usb_disk(img_path: str, sha_path: str) -> None:
    log(f"Verifying USB disk image {img_path} ...")
    with open(sha_path) as f:
        line = f.read().strip().split()
    expected_sha = line[0].lower()
    got_sha = sha256_file(img_path)
    assert got_sha == expected_sha, f"SHA-256 mismatch: {got_sha} != {expected_sha}"
    print("[PASS] USB image SHA-256 verified")

    with open(img_path, "rb") as f:
        head0 = f.read(2 * SECTOR)
        gpt_need = mica_disk.gpt_bytes_needed(head0)
        f.seek(0)
        gpt = mica_disk.parse_gpt(f.read(gpt_need))

        for name in ("esp", "misc", "metadata", "super", "userdata"):
            assert name in gpt, f"Missing GPT partition {name}"
        print(f"[PASS] GPT verified: {list(gpt.keys())}")

        # Verify misc BCAB
        misc_start, _ = gpt["misc"]
        f.seek(misc_start + 2048)
        bc = f.read(32)
        assert bc[0:4] == b"_a\x00\x00", f"Bad misc slot_suffix: {bc[0:4]!r}"
        assert struct.unpack_from("<I", bc, 4)[0] == 0x42414342, "Bad BCAB magic"
        assert struct.unpack_from("<I", bc, 28)[0] == (zlib.crc32(bc[:28]) & 0xFFFFFFFF), "Bad BCAB CRC"
        print("[PASS] misc BCAB metadata verified")

        # Verify super LP metadata
        super_start, _ = gpt["super"]
        f.seek(super_start)
        s_head0 = f.read(mica_disk.LP_RESERVED_BYTES + mica_disk.LP_GEOMETRY_SIZE)
        lp_need = mica_disk.lp_bytes_needed(s_head0)
        f.seek(super_start)
        lp = mica_disk.parse_lp(f.read(lp_need), super_start)
        for p in ("system_a", "system_ext_a", "product_a", "vendor_a"):
            assert p in lp and len(lp[p]) > 0, f"Invalid super partition {p}"
        print("[PASS] super LP geometry/header/tables verified")

        # Verify ext4 superblocks at +1080 (magic 0xEF53)
        for p in ("metadata", "userdata"):
            st, _ = gpt[p]
            f.seek(st + 1080)
            magic = struct.unpack("<H", f.read(2))[0]
            assert magic == 0xEF53, f"{p} ext4 superblock magic mismatch: {magic:#x}"
        print("[PASS] metadata & userdata ext4 superblocks verified")

    # Verify FAT32 ESP contents using mdir -/ (recursive)
    esp_start, _ = gpt["esp"]
    for sub in ("EFI/BOOT", "EFI/gbos", "loader", "loader/entries"):
        res = subprocess.run(["mdir", "-i", f"{img_path}@@{esp_start}", f"::/{sub}"], capture_output=True, text=True)
        assert res.returncode == 0, f"mdir failed for ::/{sub}: {res.stderr}"
    esp_entries = subprocess.run(["mdir", "-/", "-i", f"{img_path}@@{esp_start}", "::/"], capture_output=True, text=True, check=True).stdout
    # Normalize mtools 8.3 display ("BOOTAA64 EFI" -> "bootaa64.efi") alongside VFAT long names
    norm_entries = esp_entries.lower().replace("bootaa64 efi", "bootaa64.efi").replace("vmlinuz  efi", "vmlinuz.efi").replace("ramdisk  img", "ramdisk.img").replace("gaokun3  dtb", "gaokun3.dtb")
    for req_file in ("bootaa64.efi", "vmlinuz.efi", "ramdisk.img", "gaokun3.dtb", "loader.conf", "01-gbos-android-a.conf"):
        assert req_file in norm_entries, f"Missing {req_file} in ESP"
    loader_cfg = subprocess.run(
        ["mtype", "-i", f"{img_path}@@{esp_start}", "::/loader/loader.conf"],
        capture_output=True, text=True, check=True,
    ).stdout
    assert "default *-android-a.conf" in loader_cfg, f"Unexpected loader.conf content: {loader_cfg!r}"
    entries_listing = subprocess.run(
        ["mdir", "-b", "-i", f"{img_path}@@{esp_start}", "::/loader/entries"],
        capture_output=True, text=True, check=True,
    ).stdout
    bls_names = sorted(
        line.strip().rsplit("/", 1)[-1]
        for line in entries_listing.splitlines()
        if line.strip().lower().endswith(".conf")
    )
    assert len(bls_names) >= 2 and "01-gbos-android-a.conf" in bls_names, f"Unexpected BLS entries: {bls_names}"
    esp_uuid = read_gpt_part_uuid(img_path, "esp")
    for entry_name in bls_names:
        cfg = subprocess.run(
            ["mtype", "-i", f"{img_path}@@{esp_start}", f"::/loader/entries/{entry_name}"],
            capture_output=True, text=True, check=True,
        ).stdout
        assert "androidboot.force_normal_boot" not in cfg, f"Unexpected androidboot.force_normal_boot in {entry_name}"
        assert "androidboot.boot_devices=" not in cfg, f"Unexpected androidboot.boot_devices= in {entry_name}"
        assert f"androidboot.boot_part_uuid={esp_uuid}" in cfg, f"Missing androidboot.boot_part_uuid={esp_uuid} in {entry_name}"
        assert "androidboot.slot_suffix=_a" in cfg, f"Missing androidboot.slot_suffix=_a in {entry_name}"
    print(f"[PASS] FAT32 ESP files & BLS entries verified ({bls_names}, boot_part_uuid={esp_uuid})")
    print("ALL_USB_IMAGE_CHECKS_PASSED")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--work", default=DEFAULT_WORK)
    ap.add_argument("--out-dir", default=DEFAULT_OUT)
    ap.add_argument("--gaokun-tag", default="v1.0.0")
    ap.add_argument("--profile", choices=["dev", "release"], default="dev")
    ap.add_argument("--size-gib", type=int, default=12)
    ap.add_argument("--verify-only", action="store_true")
    ap.add_argument("--patch-esp-only", action="store_true", help="Rebuild and overwrite only the 128 MiB ESP in an existing image")
    ap.add_argument(
        "--patch-system-only",
        action="store_true",
        help="Rebuild and overwrite only ESP (128 MiB) + super (7.0 GiB) in an existing image, preserving GPT/misc/metadata/userdata",
    )
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    img_name = f"gbos-gaokun3-usb-{args.profile}.img"
    img_path = os.path.join(args.out_dir, img_name)
    sha_path = img_path + ".sha256"

    if args.verify_only:
        verify_usb_disk(img_path, sha_path)
        return 0

    if args.patch_system_only:
        if not os.path.isfile(img_path):
            raise FileNotFoundError(f"Existing USB image not found for --patch-system-only: {img_path}")
        for tool in ("mkfs.vfat", "mmd", "mcopy", "mdir", "mtype", "lpmake"):
            if not shutil.which(tool):
                raise FileNotFoundError(f"Required tool not found: {tool}")
        with open(img_path, "rb") as f:
            head0 = f.read(2 * SECTOR)
            gpt_need = mica_disk.gpt_bytes_needed(head0)
            f.seek(0)
            gpt = mica_disk.parse_gpt(f.read(gpt_need))
        esp_start_b, esp_end_b = gpt["esp"]
        super_start_b, super_end_b = gpt["super"]
        assert esp_start_b == 2048 * SECTOR and (esp_end_b - esp_start_b) == 262144 * SECTOR, (
            f"Unexpected esp geometry: {(esp_start_b, esp_end_b)}"
        )
        assert super_start_b == 337920 * SECTOR and (super_end_b - super_start_b) == USB_SUPER_SIZE, (
            f"Unexpected super geometry: {(super_start_b, super_end_b)}"
        )
        sdboot = ensure_systemd_boot(args.work, args.out_dir)
        esp_uuid = read_gpt_part_uuid(img_path, "esp")
        log(f"Preserving existing esp PARTUUID: {esp_uuid}")
        esp_img = os.path.join(args.out_dir, ".tmp-esp.img")
        super_img = os.path.join(args.out_dir, ".tmp-super.img")
        try:
            build_esp_image(args.work, args.gaokun_tag, sdboot, esp_img, args.profile, esp_uuid)
            build_usb_super(args.work, args.gaokun_tag, super_img)
            with open(img_path, "r+b") as disk_f:
                log(f"Patching ESP @ offset {esp_start_b} & super @ offset {super_start_b} in {img_path} ...")
                write_into_disk(disk_f, esp_start_b, esp_img)
                write_into_disk(disk_f, super_start_b, super_img)
                disk_f.flush()
                os.fsync(disk_f.fileno())
        finally:
            for tmp in (esp_img, super_img):
                if os.path.exists(tmp):
                    os.remove(tmp)
        digest = sha256_file(img_path)
        with open(sha_path, "w", newline="\n") as f:
            f.write(f"{digest}  {img_name}\n")
        log(f"[+] Updated {sha_path} ({digest})")
        verify_usb_disk(img_path, sha_path)
        return 0

    if args.patch_esp_only:
        if not os.path.isfile(img_path):
            raise FileNotFoundError(f"Existing USB image not found for --patch-esp-only: {img_path}")
        for tool in ("mkfs.vfat", "mmd", "mcopy", "mdir", "mtype"):
            if not shutil.which(tool):
                raise FileNotFoundError(f"Required tool not found: {tool}")
        sdboot = ensure_systemd_boot(args.work, args.out_dir)
        esp_uuid = read_gpt_part_uuid(img_path, "esp")
        log(f"Using existing esp PARTUUID: {esp_uuid}")
        esp_img = os.path.join(args.out_dir, ".tmp-esp.img")
        try:
            build_esp_image(args.work, args.gaokun_tag, sdboot, esp_img, args.profile, esp_uuid)
            with open(img_path, "r+b") as disk_f:
                log(f"Patching ESP @ sector 2048 in {img_path} ...")
                write_into_disk(disk_f, 2048 * SECTOR, esp_img)
                disk_f.flush()
                os.fsync(disk_f.fileno())
        finally:
            if os.path.exists(esp_img):
                os.remove(esp_img)
        digest = sha256_file(img_path)
        with open(sha_path, "w", newline="\n") as f:
            f.write(f"{digest}  {img_name}\n")
        log(f"[+] Updated {sha_path} ({digest})")
        verify_usb_disk(img_path, sha_path)
        return 0

    if args.patch_system_only:
        if not os.path.isfile(img_path):
            raise FileNotFoundError(f"Existing USB image not found for --patch-system-only: {img_path}")
        for tool in ("mkfs.vfat", "mmd", "mcopy", "mdir", "mtype", "lpmake"):
            if not shutil.which(tool):
                raise FileNotFoundError(f"Required tool not found: {tool}")
        with open(img_path, "rb") as f:
            head0 = f.read(2 * SECTOR)
            gpt_need = mica_disk.gpt_bytes_needed(head0)
            f.seek(0)
            gpt = mica_disk.parse_gpt(f.read(gpt_need))
        esp_start_b, esp_end_b = gpt["esp"]
        super_start_b, super_end_b = gpt["super"]
        assert esp_start_b == 2048 * SECTOR and (esp_end_b - esp_start_b) == 262144 * SECTOR, (
            f"Unexpected esp geometry: {(esp_start_b, esp_end_b)}"
        )
        assert super_start_b == 337920 * SECTOR and (super_end_b - super_start_b) == USB_SUPER_SIZE, (
            f"Unexpected super geometry: {(super_start_b, super_end_b)}"
        )
        sdboot = ensure_systemd_boot(args.work, args.out_dir)
        esp_uuid = read_gpt_part_uuid(img_path, "esp")
        log(f"Preserving existing esp PARTUUID: {esp_uuid}")
        esp_img = os.path.join(args.out_dir, ".tmp-esp.img")
        super_img = os.path.join(args.out_dir, ".tmp-super.img")
        try:
            build_esp_image(args.work, args.gaokun_tag, sdboot, esp_img, args.profile, esp_uuid)
            build_usb_super(args.work, args.gaokun_tag, super_img)
            with open(img_path, "r+b") as disk_f:
                log(f"Patching ESP @ offset {esp_start_b} & super @ offset {super_start_b} in {img_path} ...")
                write_into_disk(disk_f, esp_start_b, esp_img)
                write_into_disk(disk_f, super_start_b, super_img)
                disk_f.flush()
                os.fsync(disk_f.fileno())
        finally:
            for tmp in (esp_img, super_img):
                if os.path.exists(tmp):
                    os.remove(tmp)
        digest = sha256_file(img_path)
        with open(sha_path, "w", newline="\n") as f:
            f.write(f"{digest}  {img_name}\n")
        log(f"[+] Updated {sha_path} ({digest})")
        verify_usb_disk(img_path, sha_path)
        return 0

    for tool in ("mkfs.vfat", "mmd", "mcopy", "mdir", "sfdisk", "mke2fs", "lpmake"):
        if not shutil.which(tool):
            raise FileNotFoundError(f"Required tool not found: {tool}")

    total_bytes = args.size_gib * (1 << 30)
    total_sectors = total_bytes // SECTOR
    esp_start, esp_sectors = 2048, 262144
    misc_start, misc_sectors = esp_start + esp_sectors, 8192
    meta_start, meta_sectors = misc_start + misc_sectors, 65536
    super_start, super_sectors = meta_start + meta_sectors, USB_SUPER_SIZE // SECTOR
    ud_start = super_start + super_sectors
    # Align userdata size down to 1 MiB (2048 sectors) and leave 1 MiB for backup GPT
    ud_sectors = ((total_sectors - ud_start - 2048) // 2048) * 2048
    if ud_sectors < (1 << 30) // SECTOR:
        raise RuntimeError(f"userdata too small ({ud_sectors} sectors); increase --size-gib")

    sdboot = ensure_systemd_boot(args.work, args.out_dir)
    esp_uuid = str(uuid.uuid4())
    log(f"Generated esp PARTUUID: {esp_uuid}")

    esp_img = os.path.join(args.out_dir, ".tmp-esp.img")
    misc_img = os.path.join(args.out_dir, ".tmp-misc.img")
    meta_img = os.path.join(args.out_dir, ".tmp-metadata.img")
    super_img = os.path.join(args.out_dir, ".tmp-super.img")
    ud_img = os.path.join(args.out_dir, ".tmp-userdata.img")

    try:
        build_esp_image(args.work, args.gaokun_tag, sdboot, esp_img, args.profile, esp_uuid)
        build_misc_image(misc_img)
        build_ext4_blank(meta_img, meta_sectors * SECTOR, "metadata")
        build_usb_super(args.work, args.gaokun_tag, super_img)
        build_ext4_blank(ud_img, ud_sectors * SECTOR, "userdata")

        if os.path.exists(img_path):
            os.remove(img_path)
        log(f"Creating {args.size_gib} GiB GPT disk image -> {img_path} ...")
        with open(img_path, "wb") as f:
            f.truncate(total_bytes)

        sfdisk_script = (
            "label: gpt\n"
            "unit: sectors\n"
            "sector-size: 512\n\n"
            f'start={esp_start}, size={esp_sectors}, type={ESP_TYPE_GUID}, uuid={esp_uuid}, name="esp"\n'
            f'start={misc_start}, size={misc_sectors}, type={LINUX_FS_GUID}, name="misc"\n'
            f'start={meta_start}, size={meta_sectors}, type={LINUX_FS_GUID}, name="metadata"\n'
            f'start={super_start}, size={super_sectors}, type={LINUX_FS_GUID}, name="super"\n'
            f'start={ud_start}, size={ud_sectors}, type={LINUX_FS_GUID}, name="userdata"\n'
        )
        subprocess.run(["sfdisk", img_path], input=sfdisk_script, text=True, check=True)

        log("Writing partition images into GPT disk image ...")
        with open(img_path, "r+b") as disk_f:
            for start_sec, src in (
                (esp_start, esp_img),
                (misc_start, misc_img),
                (meta_start, meta_img),
                (super_start, super_img),
                (ud_start, ud_img),
            ):
                log(f"  writing {os.path.basename(src)} @ sector {start_sec} ...")
                write_into_disk(disk_f, start_sec * SECTOR, src)
            disk_f.flush()
            os.fsync(disk_f.fileno())
    finally:
        for tmp in (esp_img, misc_img, meta_img, super_img, ud_img):
            if os.path.exists(tmp):
                os.remove(tmp)

    digest = sha256_file(img_path)
    with open(sha_path, "w", newline="\n") as f:
        f.write(f"{digest}  {img_name}\n")
    log(f"[+] Wrote {sha_path} ({digest})")

    verify_usb_disk(img_path, sha_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
