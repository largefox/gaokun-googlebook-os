#!/usr/bin/env python3
"""Apply gaokun3 compatibility patches to extracted mica partition trees.

Always reads pristine originals from $GBOS_WORK/mica/current/*.erofs for every
modified text/config file so repeated runs (e.g. toggling --profile dev/release)
are deterministic and idempotent. Ends with an offline secilc SELinux gate.
"""

import argparse
import glob
import os
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
DEFAULT_WORK = os.environ.get("GBOS_WORK", "/home/gray/gbos-gaokun3-work")
TOOLS_BIN = "/home/gray/gbos-tools/bin"

MARKER = "# --- GAOKUN3_GBOS_PATCH ---"
CIL_MARKER = "; --- GAOKUN3_GBOS_PATCH ---"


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


def pristine_cat(dump_erofs: str, erofs_path: str, inner_path: str) -> bytes:
    res = subprocess.run([dump_erofs, "--cat", f"--path={inner_path}", erofs_path], capture_output=True)
    if res.returncode != 0:
        raise RuntimeError(f"dump.erofs --cat {inner_path} from {erofs_path} failed: {res.stderr.decode(errors='replace')}")
    return res.stdout


def comment_out_prop(text: str, exact_line: str) -> str:
    return re.sub(rf"^#*{re.escape(exact_line)}$", f"#{exact_line}", text, flags=re.M)


def remove_path(path: str) -> None:
    if os.path.islink(path) or os.path.isfile(path):
        os.unlink(path)
    elif os.path.isdir(path):
        shutil.rmtree(path)


def patch_system(work: str, mica_dir: str, dump_erofs: str, profile: str) -> None:
    sys_dir = os.path.join(work, "trees", "system")
    erofs = os.path.join(mica_dir, "system_a.erofs")

    # Remove Dell / ChromeOS-EC / GSC / TPM init & VINTF files
    for rel in (
        "system/etc/init/gscd.rc",
        "system/etc/init/gscutil.rc",
        "system/etc/init/gscutil-executor.rc",
        "system/etc/init/check_tpm_clear.rc",
        "system/etc/init/timberslide.rc",
        "system/etc/init/ec_crash_collector.rc",
        "system/etc/vintf/manifest/manifest_gscd.xml",
    ):
        remove_path(os.path.join(sys_dir, rel))

    # Ensure /metadata mountpoint exists
    os.makedirs(os.path.join(sys_dir, "metadata"), mode=0o755, exist_ok=True)

    # Patch /system/build.prop from pristine
    bp = pristine_cat(dump_erofs, erofs, "/system/build.prop").decode("utf-8")
    bp = bp.replace("trusty.security_vm.enabled=1", "trusty.security_vm.enabled=0")
    bp = bp.replace("ro.boot.hypervisor.vm.supported=1", "ro.boot.hypervisor.vm.supported=0")
    bp = bp.replace(
        "apexd.config.erofs_file_backed_mount.use_dio=true",
        "apexd.config.erofs_file_backed_mount.use_dio=false",
    )
    bp = comment_out_prop(bp, "service.adb.listen_addrs=tcp:localhost:5555")
    if profile == "dev":
        bp = bp.replace("ro.debuggable=0", "ro.debuggable=1")
        bp = bp.replace("ro.adb.secure=1", "ro.adb.secure=0")
        bp = bp.rstrip("\n") + (
            f"\n{MARKER}\n"
            "ro.debuggable=1\n"
            "ro.adb.secure=0\n"
            "persist.sys.usb.config=adb\n"
            "persist.adb.tcp.port=5555\n"
            "ro.logd.kernel=true\n"
        )
    with open(os.path.join(sys_dir, "system/build.prop"), "w", newline="\n") as f:
        f.write(bp)

    # Clean up any legacy bring-up bootlog init rc (mica user init always enforces SELinux,
    # so init cannot exec /system/bin/logcat directly)
    remove_path(os.path.join(sys_dir, "system/etc/init/gbos-bootlog.rc"))
    plat_fc_path = os.path.join(sys_dir, "system/etc/selinux/plat_file_contexts")
    plat_fc = pristine_cat(dump_erofs, erofs, "/system/etc/selinux/plat_file_contexts").decode("utf-8")

    with open(plat_fc_path, "w", newline="\n") as f:
        f.write(plat_fc)

    log(f"[+] Patched /system (profile={profile})")


def patch_system_ext(work: str, mica_dir: str, dump_erofs: str, profile: str) -> None:
    sysext_dir = os.path.join(work, "trees", "system_ext")
    erofs = os.path.join(mica_dir, "system_ext_a.erofs")
    gaokun_ref = os.path.join(work, "gaokun3_ref")

    # Remove Trusty VM KeyMint, RPMB, and RepairMode (keep super-partition-utils.rc!)
    for rel in (
        "etc/init/android.hardware.security.keymint-service.desktop_trusty_system_vm.rc",
        "etc/init/desktop-trusty_security_vm_launcher.rc",
        "etc/init/rpmb_dev.desktop.system.rc",
        "etc/init/init.repairmode.rc",
        "priv-app/RepairMode-Desktop",
        "app/DesktopRepairModeResources",
    ):
        remove_path(os.path.join(sysext_dir, rel))

    # Replace system_ext VINTF manifest with gaokun3's (removes trusty VM HAL declarations)
    shutil.copy2(
        os.path.join(gaokun_ref, "system_ext_vintf_manifest.xml"),
        os.path.join(sysext_dir, "etc/vintf/manifest.xml"),
    )
    os.chmod(os.path.join(sysext_dir, "etc/vintf/manifest.xml"), 0o644)

    # Patch /system_ext/etc/build.prop from pristine
    bp = pristine_cat(dump_erofs, erofs, "/etc/build.prop").decode("utf-8")
    bp = bp.replace("ro.product.system_ext.brand=Dell", "ro.product.system_ext.brand=Huawei")
    bp = bp.replace("ro.product.system_ext.manufacturer=Dell", "ro.product.system_ext.manufacturer=Huawei")
    bp = bp.replace("ro.product.system_ext.model=XPS Googlebook", "ro.product.system_ext.model=Huawei Matebook E Go")
    bp = bp.replace(
        "ro.audio.ihaladaptervendorextension_enabled=true",
        "ro.audio.ihaladaptervendorextension_enabled=false",
    )
    bp = bp.replace("ro.telephony.sim_slots.count=2", "ro.telephony.sim_slots.count=0")
    bp = bp.replace("telephony.active_modems.max_count=2", "telephony.active_modems.max_count=0")

    extra = [
        MARKER,
        "media.c2.hal.selection=aidl",
        "persist.sys.gaokun3.touch_mode=game",
        "persist.sys.gaokun3.touch_mode_auto=1",
        "persist.sys.gaokun3.perf_mode=balanced",
        "persist.sys.gaokun3.perf_mode_auto=1",
        "persist.sys.gaokun3.app_kernel_custom=1",
        "persist.sys.gaokun3.app_kernel_release=6.6.30-android15-8-g0a4d3c12b3",
        "persist.sys.timezone=Asia/Shanghai",
    ]
    if profile == "dev":
        extra += [
            "ro.debuggable=1",
            "ro.adb.secure=0",
            "persist.adb.tcp.port=5555",
            "persist.sys.usb.config=adb",
        ]
    bp = bp.rstrip("\n") + "\n" + "\n".join(extra) + "\n"
    with open(os.path.join(sysext_dir, "etc/build.prop"), "w", newline="\n") as f:
        f.write(bp)

    # Patch system_ext_sepolicy.cil from pristine: add gaokun3_app_kernel_prop and Enforcing fixes
    cil_path = os.path.join(sysext_dir, "etc/selinux/system_ext_sepolicy.cil")
    cil = pristine_cat(dump_erofs, erofs, "/etc/selinux/system_ext_sepolicy.cil").decode("utf-8")
    cil_add = (
        f"\n{CIL_MARKER}\n"
        "(type gaokun3_app_kernel_prop)\n"
        "(roletype object_r gaokun3_app_kernel_prop)\n"
        "(typeattributeset property_type (gaokun3_app_kernel_prop))\n"
        "(typeattributeset system_property_type (gaokun3_app_kernel_prop))\n"
        "(typeattributeset system_restricted_property_type (gaokun3_app_kernel_prop))\n"
        "(allow system_app gaokun3_app_kernel_prop (property_service (set)))\n"
        "(allow system_app gaokun3_app_kernel_prop (file (read getattr map open)))\n"
        "(allow vendor_init gaokun3_app_kernel_prop (file (read getattr map open)))\n"
        "; Allow gpuservice to use Mesa Turnip / minigbm AIDL graphics allocator under Enforcing\n"
        "(typeattributeset halclientdomain (gpuservice))\n"
        "(typeattributeset hal_graphics_allocator_client (gpuservice))\n"
        "(dontaudit gpuservice vendor_default_prop (file (read getattr map open)))\n"
        "(dontaudit gpuservice vendor_minigbm_debug_prop (file (read getattr map open)))\n"
        "; Allow vendor.google.desktop.serviceability (Task Manager / Diagnostics) under Enforcing\n"
        "(allow system_app proc_stat (file (ioctl read getattr lock map open watch watch_reads)))\n"
        "(allow system_app proc_vmstat (file (ioctl read getattr lock map open watch watch_reads)))\n"
        "(allow system_app proc_asound (dir (ioctl read getattr lock open watch watch_reads search)))\n"
        "(allow system_app proc_asound (file (ioctl read getattr lock map open watch watch_reads)))\n"
        "(allow system_app proc_asound (lnk_file (ioctl read getattr lock map open watch watch_reads)))\n"
        "(allow system_app sysfs_type (dir (ioctl read getattr lock open watch watch_reads search)))\n"
        "(allow system_app sysfs_type (file (ioctl read getattr lock map open watch watch_reads)))\n"
        "(allow system_app sysfs_type (lnk_file (ioctl read getattr lock map open watch watch_reads)))\n"
        "; Desktop serviceability AIDL service in system_server (originally in mica vendor_service_contexts)\n"
        "(type desktop_serviceability_service)\n"
        "(roletype object_r desktop_serviceability_service)\n"
        "(typeattributeset service_manager_type (desktop_serviceability_service))\n"
        "(typeattributeset system_server_service (desktop_serviceability_service))\n"
        "(allow system_server desktop_serviceability_service (service_manager (add find)))\n"
        "(allow system_app desktop_serviceability_service (service_manager (find)))\n"
        "(allow priv_app desktop_serviceability_service (service_manager (find)))\n"
        "(allow untrusted_app desktop_serviceability_service (service_manager (find)))\n"
    )
    if profile == "dev":
        cil_add += (
            "; Allow Settings Developer Options (ro.debuggable=1) logpersist toggle under Enforcing\n"
            "(allow system_app logpersistd_logging_prop (property_service (set)))\n"
            "(allow system_app logpersistd_logging_prop (file (read getattr map open)))\n"
        )
    with open(cil_path, "w", newline="\n") as f:
        f.write(cil.rstrip("\n") + cil_add)

    # Patch system_ext_property_contexts from pristine
    pc_path = os.path.join(sysext_dir, "etc/selinux/system_ext_property_contexts")
    pc = pristine_cat(dump_erofs, erofs, "/etc/selinux/system_ext_property_contexts").decode("utf-8")
    pc_add = (
        f"\n{MARKER}\n"
        "persist.sys.gaokun3.app_kernel_ u:object_r:gaokun3_app_kernel_prop:s0\n"
        "bluetooth.hci.disabled_commands u:object_r:bluetooth_config_prop:s0\n"
        "ro.config.force_multi_window u:object_r:exported_config_prop:s0 exact bool\n"
        "ro.usb.uvc.disable_video_encode_flag u:object_r:usb_uvc_config_prop:s0\n"
        "vendor.usb.uvc.payload_transfer_size u:object_r:usb_uvc_config_prop:s0\n"
    )
    with open(pc_path, "w", newline="\n") as f:
        f.write(pc.rstrip("\n") + pc_add)

    # Patch system_ext_service_contexts from pristine
    sc_path = os.path.join(sysext_dir, "etc/selinux/system_ext_service_contexts")
    sc = pristine_cat(dump_erofs, erofs, "/etc/selinux/system_ext_service_contexts").decode("utf-8")
    sc_add = (
        f"\n{MARKER}\n"
        "com.android.server.desktop.serviceability.IDesktopServiceabilityService/default u:object_r:desktop_serviceability_service:s0\n"
    )
    with open(sc_path, "w", newline="\n") as f:
        f.write(sc.rstrip("\n") + sc_add)

    log(f"[+] Patched /system_ext (profile={profile})")


def find_adb_pubkey() -> str | None:
    candidates: list[str] = []
    if os.environ.get("ADB_PUBKEY"):
        candidates.append(os.environ["ADB_PUBKEY"])
    candidates.append(os.path.expanduser("~/.android/adbkey.pub"))
    for candidate in candidates:
        if os.path.isfile(candidate) and os.path.getsize(candidate) > 0:
            return candidate
    return None


def patch_product(work: str, mica_dir: str, dump_erofs: str, profile: str) -> None:
    prod_dir = os.path.join(work, "trees", "product")
    erofs = os.path.join(mica_dir, "product_a.erofs")
    gaokun_ref = os.path.join(work, "gaokun3_ref")
    mica_ref = os.path.join(work, "mica_ref")

    # Remove hamoa QTI display helper and Dell/Repair/AVF-Terminal-only items
    # (keep DesktopServicesOverlay.apk!)
    for rel in (
        "bin/init.qti.display.sh",
        "etc/init/init.qti.display.rc",
        "priv-app/DellRepairStub",
        "priv-app/DellSupportAssistStub",
        "priv-app/RepairLauncherPrebuilt",
        "priv-app/RepairPrebuilt",
        "priv-app/PostManufacturingPrebuilt",
        "overlay/RepairModeDesktopOverlay-Common.apk",
        "overlay/TerminalAppDesktopOverlay",
    ):
        remove_path(os.path.join(prod_dir, rel))

    for pat in (
        "etc/permissions/*dell*",
        "etc/sysconfig/*dell*",
        "etc/permissions/*luxsharerma*",
        "etc/sysconfig/*luxsharerma*",
    ):
        for match in glob.glob(os.path.join(prod_dir, pat)):
            remove_path(match)

    # Install vendor.google.desktop.serviceability.apk from mica vendor into product/priv-app
    svc_dir = os.path.join(prod_dir, "priv-app/vendor.google.desktop.serviceability")
    os.makedirs(svc_dir, mode=0o755, exist_ok=True)
    svc_apk = os.path.join(svc_dir, "vendor.google.desktop.serviceability.apk")
    shutil.copy2(os.path.join(mica_ref, "vendor.google.desktop.serviceability.apk"), svc_apk)
    os.chmod(svc_apk, 0o644)

    # Copy any serviceability permission XML captured from mica vendor
    for pxml in glob.glob(os.path.join(mica_ref, "*serviceability*.xml")):
        dst = os.path.join(prod_dir, "etc/permissions", os.path.basename(pxml))
        shutil.copy2(pxml, dst)
        os.chmod(dst, 0o644)

    # Copy Lineage compatibility matrix (for vendor.lineage.health & vendor.lineage.livedisplay)
    os.makedirs(os.path.join(prod_dir, "etc/vintf"), mode=0o755, exist_ok=True)
    cm_dst = os.path.join(prod_dir, "etc/vintf/compatibility_matrix.lineage.xml")
    shutil.copy2(os.path.join(gaokun_ref, "compatibility_matrix.lineage.xml"), cm_dst)
    os.chmod(cm_dst, 0o644)

    # Patch /product/etc/build.prop from pristine
    bp = pristine_cat(dump_erofs, erofs, "/etc/build.prop").decode("utf-8")
    bp = bp.replace("ro.product.product.brand=Dell", "ro.product.product.brand=Huawei")
    bp = bp.replace("ro.product.product.manufacturer=Dell", "ro.product.product.manufacturer=Huawei")
    bp = bp.replace("ro.product.product.model=XPS Googlebook", "ro.product.product.model=Huawei Matebook E Go")
    bp = bp.replace("remote_provisioning.strongbox.rkp_only=1", "remote_provisioning.strongbox.rkp_only=0")
    bp = bp.replace("remote_provisioning.tee.rkp_only=1", "remote_provisioning.tee.rkp_only=0")
    bp = comment_out_prop(bp, "ro.setupwizard.require_network=any")
    bp = comment_out_prop(bp, "traced.relay_producer_port=vsock://-1:2010")

    extra = [
        MARKER,
        "# Override gaokun3 vendor ro.zygote=zygote64_32 (mica is 64-bit only)",
        "ro.zygote=zygote64",
        "ro.product.cpu.abilist=arm64-v8a",
        "ro.product.cpu.abilist64=arm64-v8a",
        "ro.product.cpu.abilist32=",
        "ro.vendor.product.cpu.abilist=arm64-v8a",
        "ro.vendor.product.cpu.abilist64=arm64-v8a",
        "ro.vendor.product.cpu.abilist32=",
        "dalvik.vm.dex2oat64.enabled=true",
    ]
    if profile == "dev":
        extra += [
            "ro.adb.secure=0",
            "persist.sys.usb.config=adb",
            "persist.adb.tcp.port=5555",
            "ro.logd.kernel=true",
        ]
    bp = bp.rstrip("\n") + "\n" + "\n".join(extra) + "\n"
    with open(os.path.join(prod_dir, "etc/build.prop"), "w", newline="\n") as f:
        f.write(bp)

    # ADB keys in dev profile
    adb_keys_dst = os.path.join(prod_dir, "etc/security/adb_keys")
    if profile == "dev":
        pubkey = find_adb_pubkey()
        if pubkey:
            os.makedirs(os.path.dirname(adb_keys_dst), mode=0o755, exist_ok=True)
            shutil.copy2(pubkey, adb_keys_dst)
            os.chmod(adb_keys_dst, 0o644)
            log(f"  installed adb_keys from {pubkey}")
        else:
            log("  note: no adbkey.pub found; relying on ro.adb.secure=0")
    else:
        remove_path(adb_keys_dst)

    log(f"[+] Patched /product (profile={profile})")


def run_secilc_gate(work: str, secilc: str) -> None:
    sys_dir = os.path.join(work, "trees", "system")
    sysext_dir = os.path.join(work, "trees", "system_ext")
    prod_dir = os.path.join(work, "trees", "product")
    gaokun_ref = os.path.join(work, "gaokun3_ref")

    genfs_cil = os.path.join(sys_dir, "system/etc/selinux/plat_sepolicy_genfs_202604.cil")
    cil_files = [
        os.path.join(sys_dir, "system/etc/selinux/plat_sepolicy.cil"),
        os.path.join(sys_dir, "system/etc/selinux/mapping/202604.cil"),
    ]
    if os.path.isfile(genfs_cil):
        cil_files.append(genfs_cil)
    cil_files += [
        os.path.join(sysext_dir, "etc/selinux/system_ext_sepolicy.cil"),
        os.path.join(sysext_dir, "etc/selinux/mapping/202604.cil"),
        os.path.join(prod_dir, "etc/selinux/product_sepolicy.cil"),
        os.path.join(prod_dir, "etc/selinux/mapping/202604.cil"),
        os.path.join(gaokun_ref, "plat_pub_versioned.cil"),
        os.path.join(gaokun_ref, "vendor_sepolicy.cil"),
    ]
    out_pol = "/tmp/gbos_sepolicy_check"
    cmd = [secilc, "-m", "-M", "true", "-G", "-N", "-c", "30", "-o", out_pol, "-f", "/dev/null", *cil_files]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if os.path.exists(out_pol):
        os.remove(out_pol)
    if res.returncode != 0:
        raise RuntimeError(f"secilc gate FAILED (rc={res.returncode}):\n{res.stderr}")
    log("[+] SELinux secilc offline compile gate PASSED (rc=0)")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--work", default=DEFAULT_WORK)
    ap.add_argument("--profile", choices=["dev", "release"], default="dev")
    args = ap.parse_args()

    dump_erofs = find_bin("dump.erofs")
    secilc = find_bin("secilc")
    mica_dir = os.path.realpath(os.path.join(args.work, "mica", "current"))

    patch_system(args.work, mica_dir, dump_erofs, args.profile)
    patch_system_ext(args.work, mica_dir, dump_erofs, args.profile)
    patch_product(args.work, mica_dir, dump_erofs, args.profile)
    run_secilc_gate(args.work, secilc)
    log(f"ALL_PATCHES_APPLIED_OK (profile={args.profile})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
