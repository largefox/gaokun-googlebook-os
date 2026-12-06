# Huawei MateBook E Go 2022 (`gaokun3`) GoogleBook OS 移植工具链

将官方 **GoogleBook OS ARM64**（Dell XPS Googlebook `mica`，Android 17 Desktop，`16833189_CL3B.260622.286.R2`）的系统分区移植到 **Huawei MateBook E Go 2022 / 2023**（Snapdragon 8cx Gen 3 / `SC8280XP`，代号 `gaokun3`，机身型号 `GK-W7X`），底层完整复用 [gaokun3-dev/gaokun-android](https://github.com/gaokun3-dev/gaokun-android) `v1.0.0` 的主线 Linux 内核、`gk3boot.efi` 引导链与全套开源 HAL/Vendor 分区。

> 本仓库遵循 **BYO-Image（本地自行合成镜像）** 模式，不包含任何 Google 专有固件或系统镜像二进制。

---

## 架构与硬件状态

| 组件 | 来源 | 说明 |
|---|---|---|
| 内核 & UEFI 引导 (`boot.img`, `gk3boot.efi`) | `gaokun-android v1.0.0` | 主线 Linux + `gaokun3` 补丁栈（`mica` 为 `user` 版，`init` 始终启用 **SELinux Enforcing**，`dev` 与 `release` 均使用 `androidboot.selinux=enforcing`） |
| 硬件底层 (`vendor_a.img`) | `gaokun-android v1.0.0` | **原样逐字节保留**：120Hz 横屏显示、Mesa Turnip Vulkan 1.3 + ANGLE、M-Pencil 压感/防误触、磁吸键盘与触控板、Wi-Fi/蓝牙、扬声器 Histen/麦克风阵列、前后摄、指纹、65W PD 充电、0.5W s2idle 待机、软件 KeyMint/Gatekeeper |
| 桌面系统 (`system_a`, `system_ext_a`, `product_a`) | GoogleBook OS `mica` (`16833189_CL3B.260622.286.R2`) | 移除 Dell/ChromeOS EC/Trusty VM/RepairMode 硬件强绑定组件，保留完整桌面窗口化 UI、`SystemUITitan`、`NexusLauncherRelease` 与服务桩适配 |
| 输出格式 | `boot.img` + `super.img.zst` + `install-artifacts.sha256` | 与 `gaokun-android` 官方 Windows 安装器（`v0.2.1`）及 Live USB 安装器（`v0.2.0`）完全兼容，支持与 Windows 11 安全双系统 |

### `dev` 与 `release` 档位说明
- `mica` 为 Google 官方 `user` 构建，其 `/system/bin/init` 会始终强制启用 **SELinux Enforcing**，本工具链已在 `system_ext_sepolicy.cil` 中补齐 `Enforcing` 下 `gpuservice` 与开发者选项所需的 SELinux 策略。
- `dev` 调试档默认启用 `ro.debuggable=1`、免密 USB ADB（`ro.adb.secure=0`）、TCP ADB（`5555` 端口）及开发者选项 `logpersist` 开关所需的 SELinux 规则；`release` 正式档关闭 `ro.debuggable=1` 并保留严格 ADB 鉴权。

---

## 从零构建步骤（WSL2 Arch Linux）

> 注意磁盘空间：镜像解包与重构需要约 `20 GiB` 临时空间，请确保 `GBOS_WORK` 指向具备充足空闲空间的 Linux ext4 挂载点（本机配置为 `E:\gbos-gaokun3-work\work.ext4` 挂载至 `/home/gray/gbos-gaokun3-work`）。

```bash
# 0. 确保工作盘以 rw 挂载（root）
bash '/mnt/x/gaokun-GoogleBook OS/scripts/ensure_work_mount.sh'

# 1. 拉取并校验 gaokun-android v1.0.0 与 mica 官方恢复镜像（支持断点续传与幂等跳过）
export GBOS_WORK=/home/gray/gbos-gaokun3-work
python3 '/mnt/x/gaokun-GoogleBook OS/scripts/fetch_gaokun.py'
python3 '/mnt/x/gaokun-GoogleBook OS/scripts/fetch_mica.py'

# 2. 运行兼容性离线审计（可选，用于核查分区大小、secilc、VINTF 与属性）
python3 '/mnt/x/gaokun-GoogleBook OS/scripts/audit_compat.py'

# 3. 以 root 解包 mica EROFS 并抓取完整 uid/gid/mode/SELinux/caps 元数据
python3 '/mnt/x/gaokun-GoogleBook OS/scripts/extract_mica.py'

# 4. 应用 gaokun3 适配补丁并通过 secilc SELinux 编译门禁
python3 '/mnt/x/gaokun-GoogleBook OS/scripts/apply_patches.py' --profile dev

# 5. 生成 ext4 分区、lpmake super.img.zst、boot.img 与 SHA256 清单
python3 '/mnt/x/gaokun-GoogleBook OS/scripts/build_images.py' --profile dev --out /mnt/e/gbos-gaokun3-release

# 6. 校验构建产物（boot 头/DTB/ramdisk、sparse super 头、LP 元数据与 secilc）
python3 '/mnt/x/gaokun-GoogleBook OS/scripts/verify_release.py' --dir /mnt/e/gbos-gaokun3-release/dev --profile dev
```

最终产物位于 `E:\gbos-gaokun3-release\dev\`：
- `boot.img`
- `super.img.zst`
- `install-artifacts.sha256`

### 构建 U 盘直接运行版（Portable 12 GiB `.img`，免改内置硬盘）

```bash
# 复用上面生成好的 system_a / system_ext_a / product_a 与 vendor_a 镜像，生成 12 GiB 整盘 GPT 镜像
python3 '/mnt/x/gaokun-GoogleBook OS/scripts/build_usb_image.py' --profile dev --out-dir /mnt/d/gbos-gaokun3-usb
```

---

## U 盘直接运行（免改内置硬盘 / Windows）

1. **写入 USB 盘 / 移动硬盘盒**：
   - 准备一个 **16 GB 及以上**的高速 U 盘或外接 USB 硬盘（镜像总大小 `12.0 GiB`，兼容实际容量 ~14.3 GiB 的 16 GB U 盘；会清空目标盘全部数据）。
   - **Windows 推荐工具**：在管理员 PowerShell 运行 [scripts/Flash-UsbDisk.ps1](scripts/Flash-UsbDisk.ps1)（内建 `BusType=USB` / 非系统盘 / 序列号三重防误刷校验、自动锁定卸载 ESP 卷、按目标盘真实扇区数重定位备份 GPT，并校验 `esp`/`misc`/`super` 结构；支持 `-RepairOnly` 仅刷新 ESP 与修复 GPT、`-UpdateSystem` 仅更新 `esp` 与 `super` 并完整保留已有 `userdata`，以及 `-VerifyOnly` 只读诊断）：
     ```powershell
     & '.\scripts\Flash-UsbDisk.ps1' -DiskNumber <N> -ExpectedSerial '<SERIAL>'
     ```
   - 也可使用 **Rufus**（「DD 镜像模式」）、**balenaEtcher** 或 Linux `dd if=gbos-gaokun3-usb-dev.img of=/dev/sdX bs=4M conv=fsync status=progress` 写入 `gbos-gaokun3-usb-dev.img`（若用 Rufus 等写入后未扩容/重定位备份 GPT，可再跑一次 `-RepairOnly`）。
   - （可选）若使用的是 32 GB 及以上容量盘，可在 Linux/DiskGenius 中直接将末尾第 5 分区 `userdata`（ext4）向后扩容并执行 `resize2fs`。
2. **插口与 UEFI 启动**：
   - 先在平板 UEFI 中 **关闭 Secure Boot**。
   - 建议将启动盘插在平板 **右侧 USB-C 口**（固定 Host 模式），把靠近电源键一侧的左侧 USB-C 口留给有线 ADB 调试；若外接 2.5 寸机械硬盘盒直插供电不足，请改接带外接供电的 USB-C Hub。
   - 开机按 **F12** / 音量键启动选择菜单从该 USB 盘启动，在 `systemd-boot` 菜单选择 `GoogleBook OS USB (Enforcing / Dev ADB)`（对应 `01-gbos-android-a.conf`，默认 5 秒自动进入）；命令行使用 `androidboot.boot_part_uuid` 精确绑定 USB 盘上的 ESP 分区 UUID，不会挂载或改动内置 NVMe 中的 Windows 分区。

---

## GitHub Actions CI

本仓库内置两套工作流：
- [`.github/workflows/ci.yml`](.github/workflows/ci.yml)：每次 `push` 到 `main`、PR 或手动触发时自动执行，覆盖 Python (`py_compile`)、Bash (`bash -n`)、PowerShell (`Flash-UsbDisk.ps1` AST 语法校验) 以及 GPT 解析与 USB cmdline 单元测试。
- [`.github/workflows/build.yml`](.github/workflows/build.yml)：手动触发（`workflow_dispatch`）端到端 Arch Linux 容器全量构建：
  - 支持选择构建档位（`dev` / `release`）、是否生成便携 USB 镜像（`build_usb`，输出为 `.img.zst`）、上游 `gaokun-android` Tag，以及是否发布为 GitHub Release（`publish_release`）。
  - 上传产物包含双系统刷机包 `boot.img`、`super.img.zst`、`install-artifacts.sha256` 及可选的 `gbos-gaokun3-usb-<profile>.img.zst`；发布 Release 时若单文件超过 `1900 MiB`，会自动按 `split -b 1900M` 分片为 `.partaa` / `.partab` 等以适配 GitHub Release 单文件 2 GiB 上限（下载后用 `cat <file>.part* > <file>` 或 Windows `copy /b` 合并即可）。

---

## 在 MateBook E Go 2022 上安装（与 Windows 双系统）

1. **前置条件（务必在 Windows 内完成）**：
   - 在 UEFI 设置中 **关闭 Secure Boot**（本机运行非微软签名内核必需）。
   - 若开启了 BitLocker / 设备加密，先备份 48 位恢复密钥，并在安装器环境检查中暂停保护。
   - 在 Windows「磁盘管理」压缩分区，腾出至少 **20.2 GiB** 连续未分配空间（若从本机磁盘启动 Live 安装器需至少 **22.2 GiB**）。
   - 关闭 Windows「快速启动」，重启/关机时避免休眠状态。
2. **使用官方安装器刷入本地产物**：
   - 从 [gaokun-android Releases](https://github.com/gaokun3-dev/gaokun-android/releases) 下载 `gaokun-android-windows-installer-0.2.1-arm64.zip`（在平板的 Windows 下直接运行）或 `gaokun3-live-0.2.0-for-v1.0.0.iso`（写入 U 盘启动）。
   - 将本工具链生成的 `boot.img`、`super.img.zst`（以及校验用的 `install-artifacts.sha256`）拷入平板本机目录或 U 盘。
   - 在安装器中选择「使用本地系统文件」并指向上述 `boot.img` 与 `super.img.zst`，选择安装到未分配空间（双系统）即可。
   - 机身连接电脑调试时，须使用 **靠近电源键一侧的 USB-C 口**（另一侧仅支持 Host 模式）。

---

## 调试日志收集

系统启动后（或进入桌面时），通过靠近电源键的 USB-C 口或 Wi-Fi `adb connect <平板IP>:5555` 采集：

```bash
adb logcat -b all -d > gbos_logcat.txt
adb shell dmesg > gbos_dmesg.txt
adb shell "dmesg | grep avc" > gbos_avc.txt
```
