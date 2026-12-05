#!/usr/bin/env python3
"""Read-only empirical compatibility audit: mica (Googlebook OS) vs gaokun3 v1.0.0.

Inspects mica EROFS images (via dump.erofs) and gaokun3 ext4/boot images (via
debugfs/lpdump) without root or loop mounts, runs an offline secilc dry-run,
and writes:
  - $GBOS_WORK/audit_report.json
  - $GBOS_WORK/audit_summary.md
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

sys.dont_write_bytecode = True
DEFAULT_WORK = os.environ.get("GBOS_WORK", "/home/gray/gbos-gaokun3-work")

HW_RC_KEYWORDS = (
    "gsc",
    "trusty",
    "tpm",
    "vpd",
    "ec_",
    "ec-",
    "repair",
    "super",
    "qti",
    "dell",
    "rpmb",
    "desktop",
    "timberslide",
    "cros",
    "hamoa",
    "virtualization",
    "microdroid",
)

KEY_PROPS = (
    "ro.build.type",
    "ro.build.tags",
    "ro.build.version.release",
    "ro.build.version.sdk",
    "ro.build.version.sdk_full",
    "ro.system.build.id",
    "ro.system.build.version.incremental",
    "ro.product.build.id",
    "ro.product.build.version.incremental",
    "ro.debuggable",
    "ro.secure",
    "ro.adb.secure",
    "ro.sf.lcd_density",
    "media.c2.hal.selection",
    "ro.hwui.use_vulkan",
    "debug.renderengine.backend",
    "ro.hardware.vulkan",
    "ro.hardware.egl",
    "ro.hardware.gralloc",
    "ro.hardware.hwcomposer",
    "ro.zygote",
    "ro.product.cpu.abilist",
    "ro.product.cpu.abilist64",
    "ro.product.cpu.abilist32",
    "ro.product.system.brand",
    "ro.product.system.device",
    "ro.product.system.model",
    "ro.product.product.brand",
    "ro.product.product.device",
    "ro.product.product.model",
    "ro.product.vendor.brand",
    "ro.product.vendor.device",
    "ro.product.vendor.model",
    "ro.product.board",
    "ro.board.platform",
    "trusty.security_vm.enabled",
    "ro.boot.hypervisor.vm.supported",
    "remote_provisioning.strongbox.rkp_only",
    "remote_provisioning.tee.rkp_only",
    "ro.setupwizard.require_network",
    "traced.relay_producer_port",
    "hwservicemanager.always_sets_disabled",
    "apexd.config.erofs_file_backed_mount.use_dio",
)


def find_bin(name: str, extra_dirs: tuple[str, ...] = ("/home/gray/gbos-tools/bin",)) -> str:
    for d in extra_dirs:
        p = os.path.join(d, name)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    w = shutil.which(name)
    if w:
        return w
    raise FileNotFoundError(f"Tool not found: {name}")


class ErofsReader:
    def __init__(self, image_path: str, dump_erofs: str) -> None:
        self.image = image_path
        self.dump_erofs = dump_erofs

    def _run(self, args: list[str], binary: bool = False) -> bytes | str:
        res = subprocess.run([self.dump_erofs, *args, self.image], capture_output=True)
        if res.returncode != 0:
            err = res.stderr.decode(errors="replace").strip()
            raise RuntimeError(f"dump.erofs {' '.join(args)} {os.path.basename(self.image)} failed: {err}")
        return res.stdout if binary else res.stdout.decode(errors="replace")

    def exists(self, path: str) -> bool:
        res = subprocess.run([self.dump_erofs, f"--path={path}", self.image], capture_output=True)
        return res.returncode == 0

    def cat(self, path: str) -> bytes:
        return self._run(["--cat", f"--path={path}"], binary=True)  # type: ignore[return-value]

    def ls(self, path: str) -> list[dict]:
        res = subprocess.run([self.dump_erofs, "--ls", f"--path={path}", self.image], capture_output=True)
        if res.returncode != 0:
            return []
        entries = []
        for line in res.stdout.decode(errors="replace").splitlines():
            # Format: <nid> <type> <name>
            m = re.match(r"^\s*(\d+)\s+(\d+)\s+(.+)$", line)
            if not m:
                continue
            nid, ftype, name = int(m.group(1)), int(m.group(2)), m.group(3)
            if name in (".", ".."):
                continue
            entries.append({"nid": nid, "type": ftype, "name": name})
        return entries

    def stats(self) -> dict:
        out = self._run(["-S"])
        sb = self._run(["-s"])
        info: dict = {"raw_stats": out, "raw_super": sb}
        for line in out.splitlines():
            if "Original file size:" in line or "total original" in line.lower():
                info["original_size_line"] = line.strip()
            if "Compressed size:" in line or "on-disk" in line.lower():
                info["compressed_size_line"] = line.strip()
            m = re.search(r"Total\s+original\s+file\s+size:\s+(\d+)", line, re.I)
            if m:
                info["original_bytes"] = int(m.group(1))
            m = re.search(r"On-disk\s+size:\s+(\d+)", line, re.I)
            if m:
                info["ondisk_bytes"] = int(m.group(1))
        for line in sb.splitlines():
            if "Compression" in line or "Filesystem" in line or "Block size" in line or "Feature" in line:
                info.setdefault("super_lines", []).append(line.strip())
        return info


class Ext4Reader:
    def __init__(self, image_path: str, debugfs: str) -> None:
        self.image = image_path
        self.debugfs = debugfs

    def _run(self, request: str, binary: bool = False) -> bytes | str:
        res = subprocess.run([self.debugfs, "-R", request, self.image], capture_output=True)
        if res.returncode != 0:
            err = res.stderr.decode(errors="replace").strip()
            raise RuntimeError(f"debugfs -R '{request}' failed: {err}")
        return res.stdout if binary else res.stdout.decode(errors="replace")

    def ls(self, path: str) -> list[dict]:
        res = subprocess.run([self.debugfs, "-R", f"ls -l {path}", self.image], capture_output=True)
        if res.returncode != 0:
            return []
        entries = []
        for line in res.stdout.decode(errors="replace").splitlines():
            # e.g. "   1234  100644 (1)      0      0    1234  5-Dec-2026 00:00 filename"
            m = re.match(r"^\s*(\d+)\s+(\d+)\s+\(\d+\)\s+\d+\s+\d+\s+(\d+)\s+\S+\s+\S+\s+(.+?)\s*$", line)
            if not m:
                continue
            ino, mode_oct, size, name = int(m.group(1)), m.group(2), int(m.group(3)), m.group(4)
            if name in (".", ".."):
                continue
            is_dir = mode_oct.startswith("4")
            is_link = mode_oct.startswith("12")
            entries.append({"ino": ino, "mode": mode_oct, "size": size, "name": name, "is_dir": is_dir, "is_link": is_link})
        return entries

    def cat(self, path: str) -> bytes | None:
        res = subprocess.run([self.debugfs, "-R", f"cat {path}", self.image], capture_output=True)
        if res.returncode != 0:
            return None
        # debugfs prints "cat: File not found by ext2_lookup" on stderr and returns 0 sometimes
        if b"File not found" in res.stderr or b"not found" in res.stderr.lower():
            return None
        return res.stdout

    def exists(self, path: str) -> bool:
        res = subprocess.run([self.debugfs, "-R", f"stat {path}", self.image], capture_output=True)
        return res.returncode == 0 and b"File not found" not in res.stderr


def parse_lpdump(path: str) -> dict:
    txt = open(path).read()
    info: dict = {"raw": txt, "partitions": {}, "groups": {}, "super_size": None}
    m = re.search(r"Size:\s*(\d+)\s+bytes", txt)
    if m:
        info["super_size"] = int(m.group(1))
    cur_part = None
    cur_group = None
    section = None
    for line in txt.splitlines():
        if line.startswith("Partition table:"):
            section = "partitions"
        elif line.startswith("Group table:"):
            section = "groups"
        elif line.startswith("Super partition layout:"):
            section = "layout"
        elif section == "partitions":
            pm = re.match(r"^\s*Name:\s+(\S+)", line)
            if pm:
                cur_part = pm.group(1)
                info["partitions"][cur_part] = {"sectors": 0}
            em = re.match(r"^\s*Extents:\s*$", line)
            if not em and cur_part:
                sm = re.search(r"\b(\d+)\s+sectors\b", line)
                if sm:
                    info["partitions"][cur_part]["sectors"] += int(sm.group(1))
        elif section == "groups":
            gm = re.match(r"^\s*Name:\s+(\S+)", line)
            if gm:
                cur_group = gm.group(1)
                info["groups"][cur_group] = {}
            xm = re.match(r"^\s*Maximum size:\s+(\d+)\s+bytes", line)
            if xm and cur_group:
                info["groups"][cur_group]["max_bytes"] = int(xm.group(1))
    return info


def parse_props(text: str) -> dict[str, str]:
    props: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        props[k.strip()] = v.strip()
    return props


def parse_prop_contexts(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            out[parts[0]] = " ".join(parts[1:])
    return out


def parse_vintf_xml(xml_bytes: bytes, source: str) -> dict:
    res: dict = {"source": source, "type": None, "target_level": None, "hals": [], "error": None}
    try:
        root = ET.fromstring(xml_bytes)
    except Exception as exc:
        res["error"] = str(exc)
        return res
    res["type"] = root.attrib.get("type")
    res["target_level"] = root.attrib.get("target-level") or root.attrib.get("level")
    for hal in root.findall("hal"):
        name_el = hal.find("name")
        if name_el is None or not name_el.text:
            continue
        versions = [v.text.strip() for v in hal.findall("version") if v.text]
        fqnames = [f.text.strip() for f in hal.findall("fqname") if f.text]
        ifaces = []
        for iface in hal.findall("interface"):
            iname = iface.findtext("name", "").strip()
            insts = [i.text.strip() for i in iface.findall("instance") if i.text]
            ifaces.append({"name": iname, "instances": insts})
        res["hals"].append({
            "name": name_el.text.strip(),
            "format": hal.attrib.get("format"),
            "optional": hal.attrib.get("optional", "false") == "true",
            "versions": versions,
            "fqnames": fqnames,
            "interfaces": ifaces,
        })
    return res


def parse_features_xml(xml_bytes: bytes) -> tuple[set[str], set[str]]:
    avail: set[str] = set()
    unavail: set[str] = set()
    try:
        root = ET.fromstring(xml_bytes)
    except Exception:
        return avail, unavail
    for el in root.findall("feature"):
        n = el.attrib.get("name")
        if n:
            avail.add(n)
    for el in root.findall("unavailable-feature"):
        n = el.attrib.get("name")
        if n:
            unavail.add(n)
    return avail, unavail


def audit_partitions_and_boot(work: str, mica_dir: str, gaokun_dir: str, dump_erofs: str) -> dict:
    lpdump = parse_lpdump(os.path.join(gaokun_dir, "lpdump.txt"))
    parts_dir = os.path.join(gaokun_dir, "partitions")
    gaokun_parts = {}
    for p in ("vendor_a.img", "system_a.img", "system_ext_a.img", "product_a.img"):
        fp = os.path.join(parts_dir, p)
        if os.path.isfile(fp):
            gaokun_parts[p] = os.path.getsize(fp)

    mica_parts = {}
    for p in ("system_a.erofs", "system_ext_a.erofs", "product_a.erofs", "vendor_a.erofs"):
        fp = os.path.join(mica_dir, p)
        if os.path.isfile(fp):
            er = ErofsReader(fp, dump_erofs)
            st = er.stats()
            mica_parts[p] = {
                "erofs_bytes": os.path.getsize(fp),
                "stats": {k: v for k, v in st.items() if k not in ("raw_stats", "raw_super")},
                "raw_stats": st["raw_stats"],
                "raw_super": st["raw_super"],
            }

    boot_info_path = os.path.join(gaokun_dir, "boot_info.txt")
    boot_info = open(boot_info_path).read() if os.path.isfile(boot_info_path) else ""
    fstab_path = os.path.join(gaokun_dir, "boot_unpacked/ramdisk_root/first_stage_ramdisk/fstab.gaokun3")
    fstab = open(fstab_path).read() if os.path.isfile(fstab_path) else ""
    init_rec_path = os.path.join(gaokun_dir, "boot_unpacked/ramdisk_root/init.recovery.gaokun3.rc")
    init_rec = open(init_rec_path).read() if os.path.isfile(init_rec_path) else ""

    return {
        "lpdump": {k: v for k, v in lpdump.items() if k != "raw"},
        "gaokun3_partition_bytes": gaokun_parts,
        "mica_erofs": mica_parts,
        "boot_info": boot_info,
        "fstab_gaokun3": fstab,
        "init_recovery_gaokun3": init_rec,
    }


def audit_vendor_abi(vendor: Ext4Reader) -> dict:
    lib32 = [e["name"] for e in vendor.ls("/lib")]
    lib32_hw = [e["name"] for e in vendor.ls("/lib/hw")]
    bin_entries = vendor.ls("/bin")
    bin_hw = vendor.ls("/bin/hw")
    # Spot check ELF class of vendor /bin and /bin/hw
    elf32 = []
    elf64 = []
    non_elf = []
    for prefix, entries in (("/bin", bin_entries), ("/bin/hw", bin_hw)):
        for e in entries:
            if e["is_dir"] or e["is_link"]:
                continue
            data = vendor.cat(f"{prefix}/{e['name']}")
            if data and data[:4] == b"\x7fELF":
                ei_class = data[4]
                if ei_class == 1:
                    elf32.append(f"{prefix}/{e['name']}")
                elif ei_class == 2:
                    elf64.append(f"{prefix}/{e['name']}")
            else:
                non_elf.append(f"{prefix}/{e['name']}")
    return {
        "vendor_lib32_entries": lib32,
        "vendor_lib32_hw_entries": lib32_hw,
        "vendor_bin_elf32": elf32,
        "vendor_bin_elf64_count": len(elf64),
        "vendor_bin_non_elf": non_elf,
    }


def audit_selinux(
    mica_sys: ErofsReader,
    mica_sysext: ErofsReader,
    mica_prod: ErofsReader,
    g_vendor: Ext4Reader,
    g_sysext: Ext4Reader,
    g_prod: Ext4Reader,
    secilc: str,
) -> dict:
    mapping_files = [e["name"] for e in mica_sys.ls("/system/etc/selinux/mapping")]
    g_vers_bytes = g_vendor.cat("/etc/selinux/plat_sepolicy_vers.txt")
    g_vers = g_vers_bytes.decode(errors="replace").strip() if g_vers_bytes else ""

    with tempfile.TemporaryDirectory(prefix="gbos-secilc-") as tmp:
        cil_specs = [
            ("mica_plat", mica_sys, "/system/etc/selinux/plat_sepolicy.cil", True),
            ("mica_mapping", mica_sys, f"/system/etc/selinux/mapping/{g_vers}.cil", True),
            ("mica_sysext", mica_sysext, "/etc/selinux/system_ext_sepolicy.cil", True),
            ("mica_prod", mica_prod, "/etc/selinux/product_sepolicy.cil", True),
            ("gaokun_plat_pub_ver", g_vendor, "/etc/selinux/plat_pub_versioned.cil", False),
            ("gaokun_vendor", g_vendor, "/etc/selinux/vendor_sepolicy.cil", False),
        ]
        # Check optional mapping files in system_ext / product
        sysext_maps = [e["name"] for e in mica_sysext.ls("/etc/selinux/mapping")]
        prod_maps = [e["name"] for e in mica_prod.ls("/etc/selinux/mapping")]
        if f"{g_vers}.cil" in sysext_maps:
            cil_specs.insert(3, ("mica_sysext_map", mica_sysext, f"/etc/selinux/mapping/{g_vers}.cil", True))
        if f"{g_vers}.cil" in prod_maps:
            cil_specs.insert(-2, ("mica_prod_map", mica_prod, f"/etc/selinux/mapping/{g_vers}.cil", True))

        cil_paths = []
        missing_cils = []
        for label, reader, path, is_erofs in cil_specs:
            data = reader.cat(path) if is_erofs else reader.cat(path)
            if not data:
                missing_cils.append(f"{label}:{path}")
                continue
            outp = os.path.join(tmp, f"{len(cil_paths):02d}_{label}.cil")
            with open(outp, "wb") as f:
                f.write(data)
            cil_paths.append(outp)

        # Also check if vendor has nonplat / odm cil
        vendor_ls = [e["name"] for e in g_vendor.ls("/etc/selinux")]

        out_bin = os.path.join(tmp, "sepolicy")
        cmd = [secilc, "-m", "-M", "true", "-G", "-N", "-c", "30", "-o", out_bin, "-f", "/dev/null", *cil_paths]
        res = subprocess.run(cmd, capture_output=True, text=True)

        # Also test without -N (check neverallow) if -N succeeded
        neverallow_res = None
        if res.returncode == 0:
            cmd_na = [secilc, "-m", "-M", "true", "-G", "-c", "30", "-o", out_bin + ".na", "-f", "/dev/null", *cil_paths]
            na = subprocess.run(cmd_na, capture_output=True, text=True)
            neverallow_res = {
                "returncode": na.returncode,
                "stderr": na.stderr.strip(),
                "stdout": na.stdout.strip(),
            }

    # Inspect gaokun3 system_ext sepolicy_private & property_contexts diffs
    g_sysext_cil = (g_sysext.cat("/etc/selinux/system_ext_sepolicy.cil") or b"").decode(errors="replace")
    gaokun_cil_lines = [l for l in g_sysext_cil.splitlines() if "gaokun" in l.lower()]

    m_sysext_pc = parse_prop_contexts(mica_sysext.cat("/etc/selinux/system_ext_property_contexts").decode(errors="replace"))
    g_sysext_pc = parse_prop_contexts((g_sysext.cat("/etc/selinux/system_ext_property_contexts") or b"").decode(errors="replace"))
    m_prod_pc = parse_prop_contexts(mica_prod.cat("/etc/selinux/product_property_contexts").decode(errors="replace"))
    g_prod_pc = parse_prop_contexts((g_prod.cat("/etc/selinux/product_property_contexts") or b"").decode(errors="replace"))

    sysext_pc_only_gaokun = {k: v for k, v in g_sysext_pc.items() if k not in m_sysext_pc}
    prod_pc_only_gaokun = {k: v for k, v in g_prod_pc.items() if k not in m_prod_pc}

    return {
        "gaokun3_plat_sepolicy_vers": g_vers,
        "mica_plat_mappings": mapping_files,
        "mica_sysext_mappings": sysext_maps,
        "mica_prod_mappings": prod_maps,
        "gaokun3_vendor_selinux_files": vendor_ls,
        "missing_cils": missing_cils,
        "secilc_no_neverallow": {
            "returncode": res.returncode,
            "stdout": res.stdout.strip(),
            "stderr": res.stderr.strip(),
        },
        "secilc_with_neverallow": neverallow_res,
        "gaokun3_sysext_cil_mentions": gaokun_cil_lines,
        "sysext_property_contexts_only_in_gaokun3": sysext_pc_only_gaokun,
        "product_property_contexts_only_in_gaokun3": prod_pc_only_gaokun,
    }


def collect_vintf_from_erofs(reader: ErofsReader, prefix: str) -> list[dict]:
    items = []
    for e in reader.ls(prefix):
        name = e["name"]
        if name.endswith(".xml"):
            items.append(parse_vintf_xml(reader.cat(f"{prefix}/{name}"), f"{prefix}/{name}"))
    mdir = f"{prefix}/manifest"
    for e in reader.ls(mdir):
        name = e["name"]
        if name.endswith(".xml"):
            items.append(parse_vintf_xml(reader.cat(f"{mdir}/{name}"), f"{mdir}/{name}"))
    return items


def collect_vintf_from_ext4(reader: Ext4Reader, prefix: str) -> list[dict]:
    items = []
    for e in reader.ls(prefix):
        name = e["name"]
        if name.endswith(".xml") and not e["is_dir"]:
            data = reader.cat(f"{prefix}/{name}")
            if data:
                items.append(parse_vintf_xml(data, f"{prefix}/{name}"))
    mdir = f"{prefix}/manifest"
    for e in reader.ls(mdir):
        name = e["name"]
        if name.endswith(".xml") and not e["is_dir"]:
            data = reader.cat(f"{mdir}/{name}")
            if data:
                items.append(parse_vintf_xml(data, f"{mdir}/{name}"))
    return items


def audit_vintf(
    mica_sys: ErofsReader,
    mica_sysext: ErofsReader,
    mica_prod: ErofsReader,
    g_vendor: Ext4Reader,
    g_sysext: Ext4Reader,
    g_prod: Ext4Reader,
) -> dict:
    mica_sys_vintf = collect_vintf_from_erofs(mica_sys, "/system/etc/vintf")
    mica_sysext_vintf = collect_vintf_from_erofs(mica_sysext, "/etc/vintf")
    mica_prod_vintf = collect_vintf_from_erofs(mica_prod, "/etc/vintf")

    gaokun_vendor_vintf = collect_vintf_from_ext4(g_vendor, "/etc/vintf")
    gaokun_sysext_vintf = collect_vintf_from_ext4(g_sysext, "/etc/vintf")
    gaokun_prod_vintf = collect_vintf_from_ext4(g_prod, "/etc/vintf")

    # Gather framework matrices in mica
    fw_matrices = [x for x in (mica_sys_vintf + mica_sysext_vintf + mica_prod_vintf) if x["type"] == "framework"]
    fw_hal_names = {h["name"] for m in fw_matrices for h in m["hals"]}
    fw_required_hals = {h["name"] for m in fw_matrices for h in m["hals"] if not h["optional"]}

    # Gather gaokun vendor declared HALs
    vendor_manifests = [x for x in gaokun_vendor_vintf if x["type"] == "device"]
    vendor_hal_names = {h["name"] for m in vendor_manifests for h in m["hals"]}

    # Gather mica framework manifest HALs (including system_ext/product)
    mica_fw_manifest_hals = {
        h["name"]
        for m in (mica_sys_vintf + mica_sysext_vintf + mica_prod_vintf)
        if m["type"] == "framework" or "manifest" in m["source"]
        for h in m["hals"]
    }

    vendor_not_in_mica_fw_matrix = sorted(vendor_hal_names - fw_hal_names)
    fw_required_not_in_vendor = sorted(fw_required_hals - vendor_hal_names - mica_fw_manifest_hals)

    return {
        "mica_sys_vintf": mica_sys_vintf,
        "mica_sysext_vintf": mica_sysext_vintf,
        "mica_prod_vintf": mica_prod_vintf,
        "gaokun_vendor_vintf": gaokun_vendor_vintf,
        "gaokun_sysext_vintf": gaokun_sysext_vintf,
        "gaokun_prod_vintf": gaokun_prod_vintf,
        "vendor_hals_not_in_mica_fw_matrix": vendor_not_in_mica_fw_matrix,
        "mica_required_hals_missing_from_vendor_or_fw": fw_required_not_in_vendor,
    }


def audit_mica_services_and_apps(
    mica_sys: ErofsReader,
    mica_sysext: ErofsReader,
    mica_prod: ErofsReader,
    mica_vendor: ErofsReader,
    g_sysext: Ext4Reader,
    g_prod: Ext4Reader,
) -> dict:
    def scan_init(reader: ErofsReader, path: str) -> dict:
        all_rc = sorted(e["name"] for e in reader.ls(path) if e["name"].endswith(".rc"))
        hw_rc = {}
        for rc in all_rc:
            low = rc.lower()
            if any(k in low for k in HW_RC_KEYWORDS):
                hw_rc[rc] = reader.cat(f"{path}/{rc}").decode(errors="replace")
        return {"all_rc_count": len(all_rc), "all_rc": all_rc, "hw_matching_rc": hw_rc}

    def list_dirs(reader: ErofsReader, path: str) -> list[str]:
        return sorted(e["name"] for e in reader.ls(path))

    return {
        "mica_sys_init": scan_init(mica_sys, "/system/etc/init"),
        "mica_sysext_init": scan_init(mica_sysext, "/etc/init"),
        "mica_prod_init": scan_init(mica_prod, "/etc/init"),
        "mica_sysext_priv_app": list_dirs(mica_sysext, "/priv-app"),
        "mica_sysext_app": list_dirs(mica_sysext, "/app"),
        "mica_sysext_overlay": list_dirs(mica_sysext, "/overlay"),
        "mica_prod_priv_app": list_dirs(mica_prod, "/priv-app"),
        "mica_prod_app": list_dirs(mica_prod, "/app"),
        "mica_prod_overlay": list_dirs(mica_prod, "/overlay"),
        "mica_vendor_priv_app": list_dirs(mica_vendor, "/priv-app"),
        "mica_vendor_app": list_dirs(mica_vendor, "/app"),
        "gaokun_sysext_priv_app": sorted(e["name"] for e in g_sysext.ls("/priv-app")),
        "gaokun_sysext_app": sorted(e["name"] for e in g_sysext.ls("/app")),
        "gaokun_sysext_overlay": sorted(e["name"] for e in g_sysext.ls("/overlay")),
        "gaokun_prod_overlay": sorted(e["name"] for e in g_prod.ls("/overlay")),
    }


def audit_features_and_props(
    mica_sys: ErofsReader,
    mica_sysext: ErofsReader,
    mica_prod: ErofsReader,
    g_vendor: Ext4Reader,
    g_sys: Ext4Reader,
    g_sysext: Ext4Reader,
    g_prod: Ext4Reader,
) -> dict:
    mica_unavail: dict[str, list[str]] = {}
    mica_avail: dict[str, list[str]] = {}
    for label, reader, perm_dir in (
        ("mica_sys", mica_sys, "/system/etc/permissions"),
        ("mica_sysext", mica_sysext, "/etc/permissions"),
        ("mica_prod", mica_prod, "/etc/permissions"),
    ):
        for e in reader.ls(perm_dir):
            if not e["name"].endswith(".xml"):
                continue
            a, u = parse_features_xml(reader.cat(f"{perm_dir}/{e['name']}"))
            for feat in sorted(u):
                mica_unavail.setdefault(feat, []).append(f"{label}:{e['name']}")
            for feat in sorted(a):
                mica_avail.setdefault(feat, []).append(f"{label}:{e['name']}")

    gaokun_vendor_feats: dict[str, list[str]] = {}
    for e in g_vendor.ls("/etc/permissions"):
        if not e["name"].endswith(".xml"):
            continue
        data = g_vendor.cat(f"/etc/permissions/{e['name']}")
        if data:
            a, _ = parse_features_xml(data)
            for feat in sorted(a):
                gaokun_vendor_feats.setdefault(feat, []).append(e["name"])

    unavail_in_mica_but_declared_in_gaokun = {
        f: {"mica_hides_in": mica_unavail[f], "gaokun_declares_in": gaokun_vendor_feats[f]}
        for f in sorted(set(mica_unavail) & set(gaokun_vendor_feats))
    }

    mica_props = {
        "mica_system": parse_props(mica_sys.cat("/system/build.prop").decode(errors="replace")),
        "mica_system_ext": parse_props(mica_sysext.cat("/etc/build.prop").decode(errors="replace")),
        "mica_product": parse_props(mica_prod.cat("/etc/build.prop").decode(errors="replace")),
    }
    gaokun_props = {
        "gaokun_system": parse_props((g_sys.cat("/system/build.prop") or b"").decode(errors="replace")),
        "gaokun_system_ext": parse_props((g_sysext.cat("/etc/build.prop") or b"").decode(errors="replace")),
        "gaokun_product": parse_props((g_prod.cat("/etc/build.prop") or b"").decode(errors="replace")),
        "gaokun_vendor": parse_props((g_vendor.cat("/build.prop") or b"").decode(errors="replace")),
    }

    key_prop_table = {}
    for k in KEY_PROPS:
        row = {}
        for src, d in {**mica_props, **gaokun_props}.items():
            if k in d:
                row[src] = d[k]
        if row:
            key_prop_table[k] = row

    gaokun_specific_props = {
        src: {k: v for k, v in d.items() if "gaokun" in k.lower() or "gaokun" in v.lower()}
        for src, d in gaokun_props.items()
    }

    return {
        "mica_unavailable_features": mica_unavail,
        "gaokun_vendor_features": gaokun_vendor_feats,
        "conflicts_unavailable_in_mica_but_in_gaokun_vendor": unavail_in_mica_but_declared_in_gaokun,
        "key_properties": key_prop_table,
        "gaokun_specific_properties": gaokun_specific_props,
    }


def audit_isa_spot_check(mica_sys: ErofsReader) -> dict:
    """Inspect ELF machine/notes of core mica binaries to verify ARMv8-A baseline."""
    notes = {}
    readelf = shutil.which("readelf")
    with tempfile.TemporaryDirectory(prefix="gbos-elf-") as tmp:
        for rel in ("/system/bin/init", "/system/bin/bootstrap/linker64", "/system/bin/servicemanager"):
            data = mica_sys.cat(rel)
            p = os.path.join(tmp, os.path.basename(rel))
            with open(p, "wb") as f:
                f.write(data)
            entry = {"size": len(data), "elf_magic": data[:4].hex(), "ei_class": data[4], "e_machine": int.from_bytes(data[18:20], "little")}
            if readelf:
                r = subprocess.run([readelf, "-n", p], capture_output=True, text=True)
                entry["notes"] = r.stdout.strip()
            notes[rel] = entry
    return notes


def render_markdown(report: dict) -> str:
    lines: list[str] = []
    a = lines.append

    a("# Empirical Compatibility Audit: Googlebook OS (`mica`) vs `gaokun3` v1.0.0\n")

    # 1. Sizes & Super budget
    p = report["partitions_and_boot"]
    lp = p["lpdump"]
    super_sz = lp.get("super_size") or 0
    dyn_max = lp.get("groups", {}).get("gaokun3_dynamic_partitions", {}).get("max_bytes", 0)
    g_vendor_sz = p["gaokun3_partition_bytes"].get("vendor_a.img", 0)
    avail_for_sys = dyn_max - g_vendor_sz

    a("## 1. Partition Sizes & `super` Budget")
    a(f"- `gaokun3` `super` total: `{super_sz:,}` bytes ({super_sz / (1 << 30):.2f} GiB)")
    a(f"- `gaokun3_dynamic_partitions` max: `{dyn_max:,}` bytes ({dyn_max / (1 << 30):.2f} GiB)")
    a(f"- `gaokun3` `vendor_a.img`: `{g_vendor_sz:,}` bytes ({g_vendor_sz / (1 << 20):.1f} MiB)")
    a(f"- Remaining budget in `super` for `system_a + system_ext_a + product_a`: **{avail_for_sys:,} bytes ({avail_for_sys / (1 << 30):.2f} GiB / {avail_for_sys / (1 << 20):.1f} MiB)**\n")

    a("| Partition | `gaokun3` ext4 (MiB) | `mica` EROFS (MiB) | `mica` uncompressed est (MiB) |")
    a("|---|---:|---:|---:|")
    total_erofs = 0
    total_orig = 0
    for name in ("system_a", "system_ext_a", "product_a"):
        g_sz = p["gaokun3_partition_bytes"].get(f"{name}.img", 0)
        m_info = p["mica_erofs"].get(f"{name}.erofs", {})
        m_erofs = m_info.get("erofs_bytes", 0)
        m_orig = m_info.get("stats", {}).get("original_bytes", 0)
        total_erofs += m_erofs
        total_orig += m_orig
        orig_str = f"{m_orig / (1 << 20):.1f}" if m_orig else "see stats"
        a(f"| `{name}` | {g_sz / (1 << 20):.1f} | {m_erofs / (1 << 20):.1f} | {orig_str} |")
    a(f"| **Total (3 partitions)** | — | **{total_erofs / (1 << 20):.1f} ({total_erofs / (1 << 30):.2f} GiB)** | **{total_orig / (1 << 20):.1f} ({total_orig / (1 << 30):.2f} GiB)** |\n")

    a("`mica` EROFS superblock / stats snippets:")
    for name in ("system_a.erofs", "system_ext_a.erofs", "product_a.erofs"):
        st = p["mica_erofs"].get(name, {})
        a(f"\n### `{name}` stats")
        a("```")
        a(st.get("raw_stats", "").strip())
        a("---")
        a(st.get("raw_super", "").strip())
        a("```")

    # 2. Boot & fstab
    a("\n## 2. Boot Image & `fstab.gaokun3`")
    a("```")
    a(p["boot_info"].strip())
    a("```")
    a("`first_stage_ramdisk/fstab.gaokun3`:")
    a("```")
    a(p["fstab_gaokun3"].strip())
    a("```")

    # 3. Vendor ABI
    vabi = report["vendor_abi"]
    a("\n## 3. `gaokun3` Vendor ABI")
    a(f"- `/vendor/lib` (32-bit) entries: {len(vabi['vendor_lib32_entries'])} ({vabi['vendor_lib32_entries'][:10]})")
    a(f"- `/vendor/lib/hw` entries: {vabi['vendor_lib32_hw_entries']}")
    a(f"- `/vendor/bin` 32-bit ELFs: {vabi['vendor_bin_elf32']}")
    a(f"- `/vendor/bin` 64-bit ELFs: {vabi['vendor_bin_elf64_count']}")
    a(f"- `/vendor/bin` scripts/non-ELF: {vabi['vendor_bin_non_elf']}")

    # 4. ISA check
    a("\n## 4. `mica` Core Binary ISA Spot Check")
    for k, v in report["isa_spot_check"].items():
        a(f"- `{k}`: e_machine={v['e_machine']} (183=AArch64), notes:\n```\n{v.get('notes', '')}\n```")

    # 5. SELinux
    sel = report["selinux"]
    a("\n## 5. SELinux Offline Dry-Run (`secilc`)")
    a(f"- `gaokun3` `vendor/etc/selinux/plat_sepolicy_vers.txt`: `{sel['gaokun3_plat_sepolicy_vers']}`")
    a(f"- `mica` `system/etc/selinux/mapping/`: `{sel['mica_plat_mappings']}`")
    a(f"- `mica` `system_ext/etc/selinux/mapping/`: `{sel['mica_sysext_mappings']}`")
    a(f"- `mica` `product/etc/selinux/mapping/`: `{sel['mica_prod_mappings']}`")
    a(f"- Missing CIL files: `{sel['missing_cils']}`")
    a(f"- `secilc -m -M true -G -N -c 30` exit code: **{sel['secilc_no_neverallow']['returncode']}**")
    if sel["secilc_no_neverallow"]["stderr"]:
        a("```\n" + sel["secilc_no_neverallow"]["stderr"] + "\n```")
    if sel["secilc_with_neverallow"] is not None:
        na = sel["secilc_with_neverallow"]
        a(f"- `secilc` WITH neverallow check exit code: **{na['returncode']}**")
        if na["stderr"]:
            a("```\n" + na["stderr"] + "\n```")
    a(f"- `gaokun3` `system_ext_sepolicy.cil` lines mentioning `gaokun`: `{sel['gaokun3_sysext_cil_mentions']}`")
    a(f"- `system_ext_property_contexts` only in `gaokun3`: `{sel['sysext_property_contexts_only_in_gaokun3']}`")
    a(f"- `product_property_contexts` only in `gaokun3`: `{sel['product_property_contexts_only_in_gaokun3']}`")

    # 6. VINTF
    vi = report["vintf"]
    a("\n## 6. VINTF Compatibility")
    a(f"- `gaokun3` vendor HALs NOT in `mica` framework compatibility matrices ({len(vi['vendor_hals_not_in_mica_fw_matrix'])}): `{vi['vendor_hals_not_in_mica_fw_matrix']}`")
    a(f"- `mica` required framework HALs missing from `gaokun3` vendor & `mica` fw manifests ({len(vi['mica_required_hals_missing_from_vendor_or_fw'])}): `{vi['mica_required_hals_missing_from_vendor_or_fw']}`")
    a("- `mica` system VINTF files:")
    for item in vi["mica_sys_vintf"]:
        a(f"  - `{item['source']}` (type={item['type']}, level={item['target_level']}, hals={len(item['hals'])})")
    a("- `gaokun3` vendor VINTF files:")
    for item in vi["gaokun_vendor_vintf"]:
        hnames = [f"{h['name']}({','.join(h['versions']) or h['format']})" for h in item["hals"]]
        a(f"  - `{item['source']}` (type={item['type']}, level={item['target_level']}): {hnames}")
    a("- `gaokun3` system_ext & product VINTF files:")
    for item in vi["gaokun_sysext_vintf"] + vi["gaokun_prod_vintf"]:
        a(f"  - `{item['source']}` (type={item['type']}, hals={len(item['hals'])})")

    # 7. Mica Hardware Services & Overlays
    ms = report["mica_services_and_apps"]
    a("\n## 7. `mica` Hardware Services, Apps & Overlays")
    for part in ("mica_sys_init", "mica_sysext_init", "mica_prod_init"):
        a(f"- `{part}` matching HW `.rc` files ({len(ms[part]['hw_matching_rc'])} / {ms[part]['all_rc_count']}): `{sorted(ms[part]['hw_matching_rc'].keys())}`")
    a(f"- `mica` `system_ext/overlay`: `{ms['mica_sysext_overlay']}`")
    a(f"- `mica` `product/overlay`: `{ms['mica_prod_overlay']}`")
    a(f"- `mica` `system_ext/priv-app`: `{ms['mica_sysext_priv_app']}`")
    a(f"- `mica` `product/priv-app`: `{ms['mica_prod_priv_app']}`")
    a(f"- `mica` `vendor/priv-app`: `{ms['mica_vendor_priv_app']}`")
    a(f"- `gaokun3` `system_ext/priv-app`: `{ms['gaokun_sysext_priv_app']}`")
    a(f"- `gaokun3` `system_ext/overlay`: `{ms['gaokun_sysext_overlay']}`")
    a(f"- `gaokun3` `product/overlay`: `{ms['gaokun_prod_overlay']}`")

    # 8. Features & Props
    fp = report["features_and_props"]
    a("\n## 8. Feature XML & Key Properties")
    a(f"- Features hidden by `mica` (`unavailable-feature`) but declared by `gaokun3` vendor ({len(fp['conflicts_unavailable_in_mica_but_in_gaokun_vendor'])}):")
    for feat, info in fp["conflicts_unavailable_in_mica_but_in_gaokun_vendor"].items():
        a(f"  - `{feat}`: mica hides in `{info['mica_hides_in']}`, gaokun3 declares in `{info['gaokun_declares_in']}`")
    a("\n### Key Properties Comparison")
    a("| Property | Values |")
    a("|---|---|")
    for k, row in fp["key_properties"].items():
        vals = "; ".join(f"`{src}`=`{val}`" for src, val in row.items())
        a(f"| `{k}` | {vals} |")
    a("\n### `gaokun3`-Specific Properties")
    a("```json")
    a(json.dumps(fp["gaokun_specific_properties"], indent=2))
    a("```")

    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--work", default=DEFAULT_WORK)
    ap.add_argument("--gaokun-tag", default="v1.0.0")
    ap.add_argument("--mica-dir", default=None)
    args = ap.parse_args()

    dump_erofs = find_bin("dump.erofs")
    debugfs = find_bin("debugfs")
    secilc = find_bin("secilc")

    mica_dir = args.mica_dir or os.path.realpath(os.path.join(args.work, "mica/current"))
    gaokun_dir = os.path.join(args.work, "gaokun3", args.gaokun_tag)
    if not os.path.isdir(mica_dir):
        raise FileNotFoundError(f"mica directory not found: {mica_dir}")
    if not os.path.isdir(gaokun_dir):
        raise FileNotFoundError(f"gaokun3 directory not found: {gaokun_dir}")

    mica_sys = ErofsReader(os.path.join(mica_dir, "system_a.erofs"), dump_erofs)
    mica_sysext = ErofsReader(os.path.join(mica_dir, "system_ext_a.erofs"), dump_erofs)
    mica_prod = ErofsReader(os.path.join(mica_dir, "product_a.erofs"), dump_erofs)
    mica_vendor = ErofsReader(os.path.join(mica_dir, "vendor_a.erofs"), dump_erofs)

    parts_dir = os.path.join(gaokun_dir, "partitions")
    g_vendor = Ext4Reader(os.path.join(parts_dir, "vendor_a.img"), debugfs)
    g_sys = Ext4Reader(os.path.join(parts_dir, "system_a.img"), debugfs)
    g_sysext = Ext4Reader(os.path.join(parts_dir, "system_ext_a.img"), debugfs)
    g_prod = Ext4Reader(os.path.join(parts_dir, "product_a.img"), debugfs)

    print("[1/6] Auditing partition sizes & boot...", flush=True)
    part_boot = audit_partitions_and_boot(args.work, mica_dir, gaokun_dir, dump_erofs)

    print("[2/6] Auditing gaokun3 vendor ABI...", flush=True)
    vabi = audit_vendor_abi(g_vendor)

    print("[3/6] Spot-checking mica binary ISA...", flush=True)
    isa = audit_isa_spot_check(mica_sys)

    print("[4/6] Running secilc SELinux dry-run...", flush=True)
    sel = audit_selinux(mica_sys, mica_sysext, mica_prod, g_vendor, g_sysext, g_prod, secilc)

    print("[5/6] Auditing VINTF compatibility...", flush=True)
    vintf = audit_vintf(mica_sys, mica_sysext, mica_prod, g_vendor, g_sysext, g_prod)

    print("[6/6] Auditing mica services, overlays, features & props...", flush=True)
    ms = audit_mica_services_and_apps(mica_sys, mica_sysext, mica_prod, mica_vendor, g_sysext, g_prod)
    fp = audit_features_and_props(mica_sys, mica_sysext, mica_prod, g_vendor, g_sys, g_sysext, g_prod)

    report = {
        "mica_dir": mica_dir,
        "gaokun_dir": gaokun_dir,
        "partitions_and_boot": part_boot,
        "vendor_abi": vabi,
        "isa_spot_check": isa,
        "selinux": sel,
        "vintf": vintf,
        "mica_services_and_apps": ms,
        "features_and_props": fp,
    }

    report_json = os.path.join(args.work, "audit_report.json")
    summary_md = os.path.join(args.work, "audit_summary.md")
    with open(report_json, "w") as f:
        json.dump(report, f, indent=2)
    with open(summary_md, "w") as f:
        f.write(render_markdown(report))

    print(f"Audit complete:\n  {report_json}\n  {summary_md}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
