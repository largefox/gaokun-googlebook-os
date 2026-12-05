#!/usr/bin/env python3
"""Build ext4 partition images, sparse super.img -> super.img.zst, boot.img,
and install-artifacts.sha256 for Huawei MateBook E Go (gaokun3).
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
import uuid

sys.dont_write_bytecode = True
DEFAULT_WORK = os.environ.get("GBOS_WORK", "/home/gray/gbos-gaokun3-work")
DEFAULT_OUT = "/mnt/e/gbos-gaokun3-release"

SUPER_SIZE = 12884901888
GROUP_SIZE = 12683575296
FALLBACK_LABELS = {"u:object_r:unlabeled:s0", "u:object_r:rootfs:s0"}

BOOT_PARAMS = {
    "header_version": "2",
    "pagesize": "2048",
    "base": "0x00000000",
    "kernel_offset": "0x10008000",
    "ramdisk_offset": "0x11000000",
    "second_offset": "0x00000000",
    "tags_offset": "0x10000100",
    "dtb_offset": "0x11f00000",
    "os_version": "17.0.0",
    "os_patch_level": "2026-10",
}


def log(msg: str) -> None:
    print(msg, flush=True)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    return h.hexdigest()


def verify_new_labels(img_path: str, mount_point: str, new_paths: list[str]) -> None:
    if not new_paths:
        return
    # Batch debugfs queries via stdin script
    script_lines = []
    for vp in new_paths:
        inner = vp if mount_point == "/" else (vp[len(mount_point) :] or "/")
        script_lines.append(f"ea_get {inner} security.selinux")
    res = subprocess.run(
        ["debugfs", img_path],
        input="\n".join(script_lines) + "\n",
        capture_output=True,
        text=True,
    )
    bad = []
    out_lines = res.stdout.splitlines()
    # Match ea_get lines; fallback to per-file if output format varies
    for vp in new_paths:
        inner = vp if mount_point == "/" else (vp[len(mount_point) :] or "/")
        r = subprocess.run(["debugfs", "-R", f"ea_get {inner} security.selinux", img_path], capture_output=True, text=True)
        m = re.search(r"security\.selinux\s*\(\d+\)\s*=\s*(.+)", r.stdout)
        if not m:
            bad.append((vp, "MISSING"))
            continue
        label = m.group(1).strip().strip('"').rstrip("\x00").replace("\\000", "")
        if label in FALLBACK_LABELS or not label.startswith("u:object_r:"):
            bad.append((vp, label))
    if bad:
        raise RuntimeError(f"{os.path.basename(img_path)}: invalid SELinux labels on new files: {bad[:10]}")
    log(f"  verified SELinux labels on {len(new_paths)} added path(s)")


def build_ext4_partition(
    work: str,
    name: str,
    tree_dir: str,
    meta_path: str,
    mount_point: str,
    label: str,
    timestamp: int,
    device_fc_paths: list[str],
) -> tuple[str, int]:
    with open(meta_path) as f:
        meta: dict[str, dict] = json.load(f)

    img_dir = os.path.join(work, "img")
    os.makedirs(img_dir, exist_ok=True)
    img_path = os.path.join(img_dir, f"{name}_a.img")
    fsc_path = os.path.join(img_dir, f"{name}_fs_config")
    fc_path = os.path.join(img_dir, f"{name}_file_contexts")

    fsc_lines: list[str] = ["/ 0 0 0755"]
    fc_header_lines: list[str] = (
        ["/.* u:object_r:rootfs:s0"]
        if mount_point == "/"
        else [f"{mount_point}(/.*)? u:object_r:system_file:s0"]
    )
    fc_literal_lines: list[str] = []
    new_paths: list[str] = []
    inode_count = 0
    data_bytes = 0

    def handle_entry(full_host: str, rel: str) -> None:
        nonlocal inode_count, data_bytes
        inode_count += 1
        st = os.lstat(full_host)
        if stat.S_ISREG(st.st_mode):
            data_bytes += ((st.st_size + 4095) // 4096) * 4096
        else:
            data_bytes += 4096

        vpath = rel if mount_point == "/" else (mount_point if rel == "/" else mount_point + rel)
        m_info = meta.get(rel)
        if m_info is not None:
            u, g, m = m_info["uid"], m_info["gid"], m_info["mode"]
            cap_mask = m_info.get("caps", 0)
            sc = m_info.get("selinux")
        else:
            new_paths.append(vpath)
            u = 0
            if "/bin/" in vpath or vpath.endswith("/bin") or vpath.endswith("/bin/hw"):
                g = 2000
            else:
                g = 0
            if stat.S_ISLNK(st.st_mode):
                m = 0o777
            elif stat.S_ISDIR(st.st_mode):
                m = 0o755
            elif "/bin/" in vpath:
                m = 0o755
            else:
                m = 0o644
            cap_mask = 0
            sc = None

        cap_str = f" capabilities=0x{cap_mask:x}" if cap_mask else ""
        if not (mount_point == "/" and vpath == "/"):
            fsc_lines.append(f"{vpath} {u} {g} {m:04o}{cap_str}")
        if sc:
            fc_literal_lines.append(f"{re.escape(vpath)} {sc}")

    handle_entry(tree_dir, "/")
    for root, dirs, files in os.walk(tree_dir, followlinks=False):
        dirs.sort()
        files.sort()
        for entry in dirs + files:
            fp = os.path.join(root, entry)
            rel = "/" + os.path.relpath(fp, tree_dir).replace(os.sep, "/")
            handle_entry(fp, rel)

    with open(fsc_path, "w") as f:
        f.write("\n".join(fsc_lines) + "\n")

    # Fallback header, then device file_contexts (for newly added files), then exact pristine per-path overrides
    fc_parts: list[str] = list(fc_header_lines)
    for dfc in device_fc_paths:
        if os.path.isfile(dfc):
            with open(dfc) as f:
                fc_parts.append(f.read().rstrip("\n"))
    fc_parts.extend(fc_literal_lines)
    with open(fc_path, "w") as f:
        f.write("\n".join(fc_parts) + "\n")

    # Size with 18% + 64 MiB headroom, rounded to 4 MiB boundary
    target_bytes = int(data_bytes * 1.18) + (64 << 20)
    align = 4 << 20
    target_bytes = ((target_bytes + align - 1) // align) * align
    total_blocks = target_bytes // 4096
    inodes = ((inode_count + 2048 + 1023) // 1024) * 1024

    if os.path.exists(img_path):
        os.remove(img_path)

    fs_u = str(uuid.uuid5(uuid.NAMESPACE_URL, f"gaokun-gbos/{name}/{timestamp}"))
    hash_seed = str(uuid.uuid5(uuid.NAMESPACE_URL, f"gaokun-gbos/{name}/hash/{timestamp}"))
    e2_env = dict(os.environ, E2FSPROGS_FAKE_TIME=str(timestamp), E2FSCK_TIME=str(timestamp))

    log(f"Building {name}_a.img: blocks={total_blocks} ({target_bytes / (1 << 20):.0f} MiB), inodes={inodes}, new_paths={len(new_paths)}")
    subprocess.run(
        [
            "mke2fs",
            "-F",
            "-U",
            fs_u,
            "-E",
            f"hash_seed={hash_seed}",
            "-L",
            label,
            "-I",
            "256",
            "-N",
            str(inodes),
            "-M",
            mount_point,
            "-m",
            "0",
            "-t",
            "ext4",
            "-b",
            "4096",
            "-O",
            "^has_journal,^metadata_csum,^64bit",
            img_path,
            str(total_blocks),
        ],
        check=True,
        env=e2_env,
    )

    subprocess.run(
        [
            "e2fsdroid",
            "-e",
            "-T",
            str(timestamp),
            "-f",
            tree_dir,
            "-C",
            fsc_path,
            "-S",
            fc_path,
            "-a",
            mount_point,
            img_path,
        ],
        check=True,
        env=e2_env,
    )

    ck = subprocess.run(["e2fsck", "-fy", img_path], env=e2_env)
    if ck.returncode not in (0, 1):
        raise RuntimeError(f"e2fsck failed on {img_path} with rc={ck.returncode}")

    verify_new_labels(img_path, mount_point, new_paths)
    sz = os.path.getsize(img_path)
    log(f"[+] Built {img_path}: {sz / (1 << 20):.1f} MiB")
    return img_path, sz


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
    if not full or "androidboot.hardware=gaokun3" not in full:
        raise RuntimeError(f"Unexpected cmdline in {boot_info_path}: {full!r}")
    return full


def build_boot_image(work: str, gaokun_tag: str, out_dir: str, profile: str) -> str:
    gaokun_dir = os.path.join(work, "gaokun3", gaokun_tag)
    dst_boot = os.path.join(out_dir, "boot.img")
    if profile == "release":
        shutil.copy2(os.path.join(gaokun_dir, "boot.img"), dst_boot)
        log(f"[+] Copied stock release boot.img -> {dst_boot}")
        return dst_boot

    boot_unpacked = os.path.join(gaokun_dir, "boot_unpacked")
    cmdline = parse_boot_cmdline(os.path.join(gaokun_dir, "boot_info.txt"))
    if "androidboot.selinux=enforcing" not in cmdline:
        raise RuntimeError(f"Expected androidboot.selinux=enforcing in stock cmdline: {cmdline}")
    cmdline_dev = cmdline.replace("androidboot.selinux=enforcing", "androidboot.selinux=permissive", 1)

    cmd = [
        "mkbootimg",
        "--kernel", os.path.join(boot_unpacked, "kernel"),
        "--ramdisk", os.path.join(boot_unpacked, "ramdisk"),
        "--dtb", os.path.join(boot_unpacked, "dtb"),
        "--header_version", BOOT_PARAMS["header_version"],
        "--pagesize", BOOT_PARAMS["pagesize"],
        "--base", BOOT_PARAMS["base"],
        "--kernel_offset", BOOT_PARAMS["kernel_offset"],
        "--ramdisk_offset", BOOT_PARAMS["ramdisk_offset"],
        "--second_offset", BOOT_PARAMS["second_offset"],
        "--tags_offset", BOOT_PARAMS["tags_offset"],
        "--dtb_offset", BOOT_PARAMS["dtb_offset"],
        "--os_version", BOOT_PARAMS["os_version"],
        "--os_patch_level", BOOT_PARAMS["os_patch_level"],
        "--cmdline", cmdline_dev,
        "--output", dst_boot,
    ]
    subprocess.run(cmd, check=True)
    log(f"[+] Built dev boot.img (selinux=permissive) -> {dst_boot}")
    return dst_boot


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--work", default=DEFAULT_WORK)
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--gaokun-tag", default="v1.0.0")
    ap.add_argument("--profile", choices=["dev", "release"], default="dev")
    args = ap.parse_args()

    for tool in ("mke2fs", "e2fsdroid", "e2fsck", "debugfs", "lpmake", "lpdump", "zstd", "mkbootimg"):
        if not shutil.which(tool):
            raise FileNotFoundError(f"Required tool not found: {tool}")

    timestamp = int(os.environ.get("SOURCE_DATE_EPOCH", time.time()))
    trees_dir = os.path.join(args.work, "trees")
    device_fc_paths = [
        os.path.join(trees_dir, "system/system/etc/selinux/plat_file_contexts"),
        os.path.join(trees_dir, "system_ext/etc/selinux/system_ext_file_contexts"),
        os.path.join(trees_dir, "product/etc/selinux/product_file_contexts"),
    ]

    built: dict[str, tuple[str, int]] = {}
    for name, mnt, lbl in (
        ("system", "/", "/"),
        ("system_ext", "/system_ext", "system_ext"),
        ("product", "/product", "product"),
    ):
        built[name] = build_ext4_partition(
            args.work,
            name,
            os.path.join(trees_dir, name),
            os.path.join(trees_dir, f"{name}.meta.json"),
            mnt,
            lbl,
            timestamp,
            device_fc_paths,
        )

    vendor_img = os.path.join(args.work, "gaokun3", args.gaokun_tag, "partitions/vendor_a.img")
    vendor_sz = os.path.getsize(vendor_img)
    total_dyn = sum(sz for _, sz in built.values()) + vendor_sz
    log(f"Total dynamic partitions size: {total_dyn / (1 << 30):.2f} GiB / {GROUP_SIZE / (1 << 30):.2f} GiB limit")
    if total_dyn > GROUP_SIZE:
        raise RuntimeError(f"Dynamic partitions exceed group max ({total_dyn} > {GROUP_SIZE})")

    out_dir = os.path.join(args.out, args.profile)
    os.makedirs(out_dir, exist_ok=True)
    super_sparse = os.path.join(out_dir, "super.img")
    super_zst = os.path.join(out_dir, "super.img.zst")

    lpmake_cmd = [
        "lpmake",
        "--metadata-size", "65536",
        "--super-name", "super",
        "--metadata-slots", "3",
        "--virtual-ab",
        "--device", f"super:{SUPER_SIZE}",
        "--group", f"gaokun3_dynamic_partitions_a:{GROUP_SIZE}",
        "--group", f"gaokun3_dynamic_partitions_b:{GROUP_SIZE}",
        "--partition", f"system_a:readonly:{built['system'][1]}:gaokun3_dynamic_partitions_a",
        "--image", f"system_a={built['system'][0]}",
        "--partition", "system_b:readonly:0:gaokun3_dynamic_partitions_b",
        "--partition", f"system_ext_a:readonly:{built['system_ext'][1]}:gaokun3_dynamic_partitions_a",
        "--image", f"system_ext_a={built['system_ext'][0]}",
        "--partition", "system_ext_b:readonly:0:gaokun3_dynamic_partitions_b",
        "--partition", f"product_a:readonly:{built['product'][1]}:gaokun3_dynamic_partitions_a",
        "--image", f"product_a={built['product'][0]}",
        "--partition", "product_b:readonly:0:gaokun3_dynamic_partitions_b",
        "--partition", f"vendor_a:readonly:{vendor_sz}:gaokun3_dynamic_partitions_a",
        "--image", f"vendor_a={vendor_img}",
        "--partition", "vendor_b:readonly:0:gaokun3_dynamic_partitions_b",
        "--sparse",
        "--output", super_sparse,
    ]
    log("Running lpmake -> super.img ...")
    subprocess.run(lpmake_cmd, check=True)

    log("Compressing super.img -> super.img.zst ...")
    subprocess.run(["zstd", "-T0", "-6", "-f", super_sparse, "-o", super_zst], check=True)
    os.remove(super_sparse)
    log(f"[+] Built {super_zst}: {os.path.getsize(super_zst) / (1 << 20):.1f} MiB")

    boot_img = build_boot_image(args.work, args.gaokun_tag, out_dir, args.profile)

    sha_file = os.path.join(out_dir, "install-artifacts.sha256")
    boot_sha = sha256_file(boot_img)
    super_sha = sha256_file(super_zst)
    with open(sha_file, "w", newline="\n") as f:
        f.write(f"{boot_sha}  boot.img\n")
        f.write(f"{super_sha}  super.img.zst\n")
    log(f"[+] Wrote {sha_file}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
