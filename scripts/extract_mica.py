#!/usr/bin/env python3
"""Extract mica EROFS trees with xattrs and capture pristine metadata.

Must run as root inside WSL Arch so fsck.erofs --extract --xattrs --preserve
retains exact uid/gid/mode/SELinux/capability xattrs. Also extracts reference
VINTF/SELinux files from gaokun3 v1.0.0 and serviceability APK from mica vendor.
"""

import argparse
import json
import os
import shutil
import stat
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
DEFAULT_WORK = os.environ.get("GBOS_WORK", "/home/gray/gbos-gaokun3-work")
TOOLS_BIN = "/home/gray/gbos-tools/bin"


def log(msg: str) -> None:
    print(msg, flush=True)


def find_bin(name: str) -> str:
    p = os.path.join(TOOLS_BIN, name)
    if os.path.isfile(p) and os.access(p, os.X_OK):
        return p
    w = shutil.which(name)
    if w:
        return w
    raise FileNotFoundError(f"Tool not found: {name}")


def parse_cap_mask(raw: bytes) -> int:
    """Parse Linux vfs_cap_data / vfs_ns_cap_data into 64-bit permitted cap mask."""
    if len(raw) < 20:
        return 0
    magic_etc, perm_lo, _inh_lo, perm_hi, _inh_hi = struct.unpack_from("<IIIII", raw, 0)
    ver = (magic_etc >> 24) & 0xFF
    if ver not in (2, 3):
        return 0
    return perm_lo | (perm_hi << 32)


def capture_erofs_caps(erofs_path: str) -> dict[str, int]:
    """Mount EROFS read-only to capture security.capability xattrs (lost by fsck.erofs)."""
    caps: dict[str, int] = {}
    mnt = "/tmp/gbos_erofs_cap_mnt"
    os.makedirs(mnt, exist_ok=True)
    res = subprocess.run(["mount", "-t", "erofs", "-o", "loop,ro", erofs_path, mnt], capture_output=True)
    if res.returncode != 0:
        log(f"  warning: could not loop-mount {erofs_path} to scan capabilities: {res.stderr.decode(errors='replace').strip()}")
        return caps
    try:
        for root, dirs, files in os.walk(mnt, followlinks=False):
            for name in dirs + files:
                fp = os.path.join(root, name)
                try:
                    raw = os.getxattr(fp, "security.capability", follow_symlinks=False)
                except OSError:
                    continue
                mask = parse_cap_mask(raw)
                if mask:
                    rel = "/" + os.path.relpath(fp, mnt).replace(os.sep, "/")
                    caps[rel] = mask
    finally:
        subprocess.run(["umount", mnt], check=False)
    return caps


def capture_tree_metadata(tree_dir: str, meta_path: str, erofs_caps: dict[str, int] | None = None) -> dict:
    """Walk extracted tree and record uid, gid, mode, selinux, and capability mask."""
    entries: dict[str, dict] = {}
    selinux_count = 0
    caps_count = 0
    erofs_caps = erofs_caps or {}

    def record(full_path: str, rel_path: str) -> None:
        nonlocal selinux_count, caps_count
        st = os.lstat(full_path)
        item: dict = {
            "uid": st.st_uid,
            "gid": st.st_gid,
            "mode": stat.S_IMODE(st.st_mode),
        }
        try:
            sc = os.getxattr(full_path, "security.selinux", follow_symlinks=False)
            item["selinux"] = sc.decode("utf-8", errors="replace").rstrip("\x00")
            selinux_count += 1
        except OSError:
            pass
        mask = erofs_caps.get(rel_path, 0)
        if not mask:
            try:
                cap_raw = os.getxattr(full_path, "security.capability", follow_symlinks=False)
                mask = parse_cap_mask(cap_raw)
            except OSError:
                mask = 0
        if mask:
            item["caps"] = mask
            caps_count += 1
        entries[rel_path] = item

    record(tree_dir, "/")
    for root, dirs, files in os.walk(tree_dir, followlinks=False):
        dirs.sort()
        files.sort()
        for name in dirs + files:
            fp = os.path.join(root, name)
            rel = "/" + os.path.relpath(fp, tree_dir).replace(os.sep, "/")
            record(fp, rel)

    if selinux_count == 0:
        raise RuntimeError(
            f"No security.selinux xattrs found in {tree_dir}! "
            "Ensure extract_mica.py runs as root on an ext4 filesystem."
        )

    with open(meta_path, "w") as f:
        json.dump(entries, f, separators=(",", ":"))
    return {"entries": len(entries), "selinux": selinux_count, "caps": caps_count}


def extract_gaokun3_refs(work: str, gaokun_tag: str) -> None:
    parts_dir = os.path.join(work, "gaokun3", gaokun_tag, "partitions")
    ref_dir = os.path.join(work, "gaokun3_ref")
    os.makedirs(ref_dir, exist_ok=True)

    specs = [
        ("system_ext_a.img", "/etc/vintf/manifest.xml", "system_ext_vintf_manifest.xml"),
        ("product_a.img", "/etc/vintf/compatibility_matrix.lineage.xml", "compatibility_matrix.lineage.xml"),
        ("vendor_a.img", "/etc/selinux/vendor_sepolicy.cil", "vendor_sepolicy.cil"),
        ("vendor_a.img", "/etc/selinux/plat_pub_versioned.cil", "plat_pub_versioned.cil"),
        ("vendor_a.img", "/etc/selinux/plat_sepolicy_vers.txt", "plat_sepolicy_vers.txt"),
    ]
    for img_name, inner_path, out_name in specs:
        img_path = os.path.join(parts_dir, img_name)
        res = subprocess.run(["debugfs", "-R", f"cat {inner_path}", img_path], capture_output=True)
        if res.returncode != 0 or not res.stdout:
            raise RuntimeError(f"Failed to extract {inner_path} from {img_path}: {res.stderr.decode(errors='replace')}")
        with open(os.path.join(ref_dir, out_name), "wb") as f:
            f.write(res.stdout)
    log(f"Extracted gaokun3 reference files -> {ref_dir}")


def extract_mica_refs(mica_dir: str, work: str, dump_erofs: str) -> None:
    ref_dir = os.path.join(work, "mica_ref")
    os.makedirs(ref_dir, exist_ok=True)
    vendor_erofs = os.path.join(mica_dir, "vendor_a.erofs")
    apk_inner = "/priv-app/vendor.google.desktop.serviceability/vendor.google.desktop.serviceability.apk"
    res = subprocess.run([dump_erofs, "--cat", f"--path={apk_inner}", vendor_erofs], capture_output=True)
    if res.returncode != 0 or not res.stdout:
        raise RuntimeError(f"Failed to extract {apk_inner} from {vendor_erofs}")
    with open(os.path.join(ref_dir, "vendor.google.desktop.serviceability.apk"), "wb") as f:
        f.write(res.stdout)

    # Also check if mica vendor has privapp-permissions for serviceability
    ls_res = subprocess.run([dump_erofs, "--ls", "--path=/etc/permissions", vendor_erofs], capture_output=True, text=True)
    for line in ls_res.stdout.splitlines():
        if "serviceability" in line.lower():
            fname = line.split()[-1]
            perm_res = subprocess.run(
                [dump_erofs, "--cat", f"--path=/etc/permissions/{fname}", vendor_erofs],
                capture_output=True,
            )
            if perm_res.returncode == 0 and perm_res.stdout:
                with open(os.path.join(ref_dir, fname), "wb") as f:
                    f.write(perm_res.stdout)
                log(f"Captured mica vendor permission XML: {fname}")
    log(f"Extracted mica vendor reference files -> {ref_dir}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--work", default=DEFAULT_WORK)
    ap.add_argument("--gaokun-tag", default="v1.0.0")
    ap.add_argument("--force", action="store_true", help="Re-extract even if trees already exist")
    args = ap.parse_args()

    if os.geteuid() != 0:
        raise SystemExit("ERROR: extract_mica.py must be run as root (for xattrs & ownership preservation)")

    fsck_erofs = find_bin("fsck.erofs")
    dump_erofs = find_bin("dump.erofs")

    mica_dir = os.path.realpath(os.path.join(args.work, "mica", "current"))
    trees_dir = os.path.join(args.work, "trees")
    os.makedirs(trees_dir, exist_ok=True)

    for part, erofs_name in (
        ("system", "system_a.erofs"),
        ("system_ext", "system_ext_a.erofs"),
        ("product", "product_a.erofs"),
    ):
        erofs_path = os.path.join(mica_dir, erofs_name)
        dest_dir = os.path.join(trees_dir, part)
        meta_path = os.path.join(trees_dir, f"{part}.meta.json")
        if os.path.isfile(meta_path) and os.path.isdir(dest_dir) and not args.force:
            log(f"Skipping {part}: {meta_path} already exists")
            continue
        if os.path.exists(dest_dir):
            log(f"Removing existing {dest_dir} before extraction...")
            shutil.rmtree(dest_dir)
        os.makedirs(dest_dir, exist_ok=True)
        log(f"Extracting {erofs_name} -> {dest_dir} ...")
        subprocess.run(
            [fsck_erofs, f"--extract={dest_dir}", "--xattrs", "--preserve", "--overwrite", erofs_path],
            check=True,
        )
        erofs_caps = capture_erofs_caps(erofs_path)
        stats = capture_tree_metadata(dest_dir, meta_path, erofs_caps)
        log(f"  captured {part}.meta.json: {stats}")

    extract_gaokun3_refs(args.work, args.gaokun_tag)
    extract_mica_refs(mica_dir, args.work, dump_erofs)
    log("Extraction complete.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
