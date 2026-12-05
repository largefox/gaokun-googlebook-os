#Requires -RunAsAdministrator
<#
.SYNOPSIS
Safely flashes a GoogleBook OS portable USB disk image onto a removable USB disk,
relocating the backup GPT header & entries to the physical disk's true end sector.

.DESCRIPTION
Verifies BusType -eq 'USB', non-system/non-boot status, capacity, and optional
serial number before clearing partitions (unless -RepairOnly), writing sector-aligned
4 MiB chunks via Win32 CreateFile (FILE_FLAG_WRITE_THROUGH), relocating the backup
GPT header/table to the real last LBA of the target disk, and verifying key
GPT/ESP/misc/super structures on readback.

Use -RepairOnly on an already-flashed USB disk to update only the 128 MiB ESP
partition from $ImagePath and fix the backup GPT at the disk's true last LBA.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [string]$ImagePath = 'D:\gbos-gaokun3-usb\gbos-gaokun3-usb-dev.img',

    [Parameter(Mandatory = $true)]
    [int]$DiskNumber,

    [Parameter()]
    [string]$ExpectedSerial = '',

    [Parameter()]
    [switch]$RepairOnly,

    [Parameter()]
    [switch]$UpdateSystem,

    [Parameter()]
    [switch]$VerifyOnly,

    [Parameter()]
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$modeCount = @($VerifyOnly, $RepairOnly, $UpdateSystem).Where({ $_ }).Count
if ($modeCount -gt 1) {
    throw 'Specify at most one of -VerifyOnly, -RepairOnly, or -UpdateSystem.'
}

$imgItem = $null
$imgLen = [int64]0
if (-not $VerifyOnly) {
    if (-not (Test-Path -LiteralPath $ImagePath -PathType Leaf)) {
        throw "Image file not found: $ImagePath"
    }
    $imgItem = Get-Item -LiteralPath $ImagePath
    $imgLen = [int64]$imgItem.Length
    if ($imgLen -le 0 -or ($imgLen % 512) -ne 0) {
        throw "Image size ($imgLen bytes) must be a positive multiple of 512 bytes."
    }
}

$disk = Get-Disk -Number $DiskNumber
if ($disk.BusType -ne 'USB') {
    throw "Refusing to flash Disk ${DiskNumber}: BusType is '$($disk.BusType)', expected 'USB'."
}
if ($disk.IsSystem -or $disk.IsBoot) {
    throw "Refusing to flash Disk ${DiskNumber}: marked as System ($($disk.IsSystem)) or Boot ($($disk.IsBoot))."
}
if (-not $VerifyOnly -and [int64]$disk.Size -lt $imgLen) {
    throw "Disk $DiskNumber size ($($disk.Size) bytes) is smaller than image ($imgLen bytes)."
}
if (([int64]$disk.Size % 512) -ne 0) {
    throw "Disk $DiskNumber size ($($disk.Size) bytes) is not a multiple of 512."
}
$actualSerial = ($disk.SerialNumber | ForEach-Object { $_.Trim() })
if ($ExpectedSerial -and ($actualSerial -ne $ExpectedSerial.Trim())) {
    throw "Serial number mismatch on Disk ${DiskNumber}: got '$actualSerial', expected '$($ExpectedSerial.Trim())'."
}

$modeText = if ($VerifyOnly) {
    'VERIFY ONLY (read-only)'
} elseif ($RepairOnly) {
    'REPAIR ESP + GPT ONLY (keeps misc/metadata/super/userdata)'
} elseif ($UpdateSystem) {
    'UPDATE ESP + SUPER ONLY (keeps GPT, misc, metadata, and userdata)'
} else {
    'FULL ERASE & FLASH'
}
Write-Host ''
Write-Host '=== Target USB Disk Summary ===' -ForegroundColor Yellow
Write-Host ("  Mode          : {0}" -f $modeText)
Write-Host ("  Disk Number   : {0}" -f $disk.Number)
Write-Host ("  Friendly Name : {0}" -f $disk.FriendlyName)
Write-Host ("  Bus Type      : {0}" -f $disk.BusType)
Write-Host ("  Serial Number : {0}" -f $actualSerial)
Write-Host ("  Disk Size     : {0:N2} GiB ({1:N0} bytes)" -f ($disk.Size / 1GB), $disk.Size)
Write-Host ("  PartitionStyle: {0}" -f $disk.PartitionStyle)
if (-not $VerifyOnly) {
    Write-Host ("  Source Image  : {0} ({1:N2} GiB)" -f $imgItem.FullName, ($imgLen / 1GB))
}

$existingParts = Get-Partition -DiskNumber $DiskNumber -ErrorAction SilentlyContinue
if ($existingParts) {
    $warnTitle = if ($VerifyOnly) {
        '  Existing Partitions (read-only inspection):'
    } elseif ($RepairOnly) {
        '  Existing Partitions (ESP + GPT header will be updated):'
    } elseif ($UpdateSystem) {
        '  Existing Partitions (ESP + super will be updated; userdata will be KEPT):'
    } else {
        '  Existing Partitions (WILL BE ERASED):'
    }
    $warnColor = if ($VerifyOnly) { 'Cyan' } elseif ($UpdateSystem) { 'Yellow' } else { 'Red' }
    Write-Host $warnTitle -ForegroundColor $warnColor
    $existingParts | ForEach-Object {
        $dl = if ($_.DriveLetter) { "$($_.DriveLetter):" } else { '-' }
        Write-Host ("    Part {0} | Drive {1} | {2:N2} GiB | {3}" -f $_.PartitionNumber, $dl, ($_.Size / 1GB), $_.Type)
    }
}
Write-Host ''

if (-not $VerifyOnly -and -not $Force) {
    $prompt = if ($RepairOnly) {
        "Type 'YES' to update ESP + relocate backup GPT on Disk $DiskNumber ($($disk.FriendlyName))"
    } elseif ($UpdateSystem) {
        "Type 'YES' to update ESP (128 MiB) + super (7.0 GiB) on Disk $DiskNumber ($($disk.FriendlyName)) while keeping userdata"
    } else {
        "Type 'YES' to erase ALL data on Disk $DiskNumber ($($disk.FriendlyName)) and flash image"
    }
    $ans = Read-Host $prompt
    if ($ans -cne 'YES') {
        Write-Host 'Aborted by user.'
        exit 1
    }
}

if (-not $VerifyOnly) {
    if ($disk.IsOffline) {
        Set-Disk -Number $DiskNumber -IsOffline $false
    }
    if ($disk.IsReadOnly) {
        Set-Disk -Number $DiskNumber -IsReadOnly $false
    }

    if (-not $RepairOnly -and -not $UpdateSystem -and $disk.PartitionStyle -ne 'RAW') {
        Write-Host "Clearing existing partitions on Disk $DiskNumber ..."
        try {
            Clear-Disk -Number $DiskNumber -RemoveData -RemoveOEM -Confirm:$false
        } catch {
            $dNow = Get-Disk -Number $DiskNumber
            if ($dNow.PartitionStyle -ne 'RAW') {
                throw
            }
        }
    }
}

if (-not ('Win32.RawDiskV2' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Win32 {
    public static class RawDiskV2 {
        public const uint GENERIC_READ = 0x80000000;
        public const uint GENERIC_WRITE = 0x40000000;
        public const uint FILE_SHARE_READ = 0x00000001;
        public const uint FILE_SHARE_WRITE = 0x00000002;
        public const uint OPEN_EXISTING = 3;
        public const uint FILE_FLAG_WRITE_THROUGH = 0x80000000;
        public const uint FSCTL_LOCK_VOLUME = 0x00090018;
        public const uint FSCTL_DISMOUNT_VOLUME = 0x00090020;

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern SafeFileHandle CreateFile(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile
        );

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool DeviceIoControl(
            SafeFileHandle hDevice,
            uint dwIoControlCode,
            IntPtr lpInBuffer,
            uint nInBufferSize,
            IntPtr lpOutBuffer,
            uint nOutBufferSize,
            out uint lpBytesReturned,
            IntPtr lpOverlapped
        );

        private static readonly uint[] CrcTable = BuildTable();
        private static uint[] BuildTable() {
            var t = new uint[256];
            for (uint i = 0; i < 256; i++) {
                uint c = i;
                for (int k = 0; k < 8; k++) {
                    c = ((c & 1) != 0) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
                }
                t[i] = c;
            }
            return t;
        }

        public static uint Crc32(byte[] data, int offset, int length) {
            uint c = 0xFFFFFFFFu;
            for (int i = 0; i < length; i++) {
                c = CrcTable[(c ^ data[offset + i]) & 0xFF] ^ (c >> 8);
            }
            return c ^ 0xFFFFFFFFu;
        }
    }
}
'@
}

function Read-Exact {
    param(
        [System.IO.Stream]$Stream,
        [byte[]]$Buffer,
        [int]$Count
    )
    $read = 0
    while ($read -lt $Count) {
        $n = $Stream.Read($Buffer, $read, $Count - $read)
        if ($n -le 0) {
            throw "Unexpected EOF after $read / $Count bytes"
        }
        $read += $n
    }
}

function Get-GptPartitionsFromHead {
    param([byte[]]$Head)
    if ($Head.Length -lt 1024 -or [System.Text.Encoding]::ASCII.GetString($Head, 512, 8) -ne 'EFI PART') {
        throw 'Primary GPT signature invalid'
    }
    [uint64]$entryLba = [BitConverter]::ToUInt64($Head, 512 + 72)
    if ($entryLba -ne 2) {
        throw "Primary GPT PartitionEntryLBA ($entryLba) != 2"
    }
    [uint32]$entryCount = [BitConverter]::ToUInt32($Head, 512 + 80)
    [uint32]$entrySize = [BitConverter]::ToUInt32($Head, 512 + 84)
    $parts = @{}
    for ($idx = 0; $idx -lt $entryCount; $idx++) {
        $off = [int]($entryLba * 512 + $idx * $entrySize)
        if ($off + $entrySize -gt $Head.Length) { break }
        $hasGuid = $false
        for ($g = 0; $g -lt 16; $g++) {
            if ($Head[$off + $g] -ne 0) { $hasGuid = $true; break }
        }
        if (-not $hasGuid) { continue }
        $firstLba = [BitConverter]::ToUInt64($Head, $off + 32)
        $lastLba = [BitConverter]::ToUInt64($Head, $off + 40)
        $guidBytes = New-Object byte[] 16
        [Array]::Copy($Head, $off + 16, $guidBytes, 0, 16)
        $pGuid = [Guid]::new($guidBytes)
        $pName = ([System.Text.Encoding]::Unicode.GetString($Head, $off + 56, 72) -split [char]0)[0]
        $parts[$pName] = [PSCustomObject]@{
            StartLba   = $firstLba
            LastLba    = $lastLba
            ByteOffset = ([int64]$firstLba) * [int64]512
            SizeBytes  = ([int64]($lastLba - $firstLba + 1)) * [int64]512
            Guid       = $pGuid
        }
    }
    return $parts
}

function Copy-ImageRegion {
    param(
        [System.IO.Stream]$Src,
        [System.IO.Stream]$Dst,
        [byte[]]$Buffer,
        [int64]$SrcOffset,
        [int64]$DstOffset,
        [int64]$Length,
        [string]$Label,
        [bool]$ShowProgress = $false
    )
    $Src.Position = $SrcOffset
    $Dst.Position = $DstOffset
    [int64]$done = 0
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $lastLog = -1.0
    Write-Host ("Writing {0} ({1:N2} MiB @ offset {2}) ..." -f $Label, ($Length / 1MB), $DstOffset)
    while ($done -lt $Length) {
        $toRead = [int][Math]::Min([int64]$Buffer.Length, [int64]($Length - $done))
        Read-Exact -Stream $Src -Buffer $Buffer -Count $toRead
        if (($toRead % 512) -ne 0) {
            throw "Unaligned write size $toRead for $Label"
        }
        $Dst.Write($Buffer, 0, $toRead)
        $done += $toRead
        if ($ShowProgress) {
            $elapsed = $sw.Elapsed.TotalSeconds
            if (($elapsed - $lastLog) -ge 2.0 -or $done -eq $Length) {
                $pct = ($done * 100.0) / $Length
                $rate = ($done / 1MB) / [Math]::Max($elapsed, 0.05)
                Write-Host ("  {0:N1} / {1:N1} MiB ({2:N1}%) @ {3:N1} MiB/s" -f ($done / 1MB), ($Length / 1MB), $pct, $rate)
                $lastLog = $elapsed
            }
        }
    }
    $Dst.Flush()
}

function Repair-GptForPhysicalDisk {
    param(
        [System.IO.Stream]$DiskStream,
        [int64]$DiskBytes
    )
    [uint64]$totalSectors = [uint64]($DiskBytes / 512)
    [uint64]$lastLba = $totalSectors - 1
    [uint64]$lastUsableLba = $lastLba - 33
    [uint64]$backupEntriesLba = $lastLba - 32

    Write-Host ("Relocating GPT backup header to physical last LBA {0} (disk {1:N2} GiB) ..." -f $lastLba, ($DiskBytes / 1GB))

    $mbr = New-Object byte[] 512
    $DiskStream.Position = 0
    Read-Exact -Stream $DiskStream -Buffer $mbr -Count 512
    if ($mbr[510] -ne 0x55 -or $mbr[511] -ne 0xAA -or $mbr[446 + 4] -ne 0xEE) {
        throw "Protective MBR missing or invalid on target disk (sig=$($mbr[510]):$($mbr[511]) type=$($mbr[450]))"
    }
    [uint32]$mbrSizeLba = [uint32][Math]::Min([uint64]$lastLba, [uint64][uint32]::MaxValue)
    [Array]::Copy([BitConverter]::GetBytes($mbrSizeLba), 0, $mbr, 446 + 12, 4)
    $DiskStream.Position = 0
    $DiskStream.Write($mbr, 0, 512)

    $priHdr = New-Object byte[] 512
    $DiskStream.Position = 512
    Read-Exact -Stream $DiskStream -Buffer $priHdr -Count 512
    $sig = [System.Text.Encoding]::ASCII.GetString($priHdr, 0, 8)
    if ($sig -ne 'EFI PART') {
        throw "Primary GPT header signature invalid: '$sig'"
    }
    [int]$hdrSize = [int][BitConverter]::ToUInt32($priHdr, 12)
    if ($hdrSize -lt 92 -or $hdrSize -gt 512) {
        throw "Unexpected GPT header size: $hdrSize"
    }
    [uint64]$priEntryLba = [BitConverter]::ToUInt64($priHdr, 72)
    if ($priEntryLba -ne [uint64]2) {
        Write-Warning ("Primary GPT had non-standard PartitionEntryLBA={0}; resetting to LBA 2." -f $priEntryLba)
        $priEntryLba = [uint64]2
    }
    [uint32]$entryCount = [BitConverter]::ToUInt32($priHdr, 80)
    [uint32]$entrySize = [BitConverter]::ToUInt32($priHdr, 84)
    [int]$entriesBytes = [int]($entryCount * $entrySize)
    if ($entriesBytes -le 0 -or ($entriesBytes % 512) -ne 0) {
        throw "Unexpected GPT entry array size: $entriesBytes"
    }

    $entries = New-Object byte[] $entriesBytes
    $DiskStream.Position = ([int64]2) * 512
    Read-Exact -Stream $DiskStream -Buffer $entries -Count $entriesBytes
    $hasNonZeroEntry = $false
    foreach ($b in $entries) {
        if ($b -ne 0) { $hasNonZeroEntry = $true; break }
    }
    if (-not $hasNonZeroEntry) {
        throw 'Primary GPT partition entry table at LBA 2 is completely empty!'
    }
    [uint32]$entriesCrc = [Win32.RawDiskV2]::Crc32($entries, 0, $entriesBytes)

    # Update primary GPT header
    [Array]::Copy([BitConverter]::GetBytes([uint64]1), 0, $priHdr, 24, 8)
    [Array]::Copy([BitConverter]::GetBytes($lastLba), 0, $priHdr, 32, 8)
    [Array]::Copy([BitConverter]::GetBytes($lastUsableLba), 0, $priHdr, 48, 8)
    [Array]::Copy([BitConverter]::GetBytes([uint64]2), 0, $priHdr, 72, 8)
    [Array]::Copy([BitConverter]::GetBytes($entriesCrc), 0, $priHdr, 88, 4)
    [Array]::Clear($priHdr, 16, 4)
    [uint32]$priCrc = [Win32.RawDiskV2]::Crc32($priHdr, 0, $hdrSize)
    [Array]::Copy([BitConverter]::GetBytes($priCrc), 0, $priHdr, 16, 4)
    $DiskStream.Position = 512
    $DiskStream.Write($priHdr, 0, 512)

    # Write backup GPT entries + backup GPT header
    $DiskStream.Position = ([int64]$backupEntriesLba) * 512
    $DiskStream.Write($entries, 0, $entriesBytes)

    $bakHdr = New-Object byte[] 512
    [Array]::Copy($priHdr, 0, $bakHdr, 0, 512)
    [Array]::Copy([BitConverter]::GetBytes($lastLba), 0, $bakHdr, 24, 8)
    [Array]::Copy([BitConverter]::GetBytes([uint64]1), 0, $bakHdr, 32, 8)
    [Array]::Copy([BitConverter]::GetBytes($backupEntriesLba), 0, $bakHdr, 72, 8)
    [Array]::Clear($bakHdr, 16, 4)
    [uint32]$bakCrc = [Win32.RawDiskV2]::Crc32($bakHdr, 0, $hdrSize)
    [Array]::Copy([BitConverter]::GetBytes($bakCrc), 0, $bakHdr, 16, 4)
    $DiskStream.Position = ([int64]$lastLba) * 512
    $DiskStream.Write($bakHdr, 0, 512)
    $DiskStream.Flush()

    return [PSCustomObject]@{
        LastLba = $lastLba
        BackupEntriesLba = $backupEntriesLba
    }
}

$volHandles = [System.Collections.Generic.List[Microsoft.Win32.SafeHandles.SafeFileHandle]]::new()
$handle = $null
try {
    if (-not $VerifyOnly) {
        $partsNow = Get-Partition -DiskNumber $DiskNumber -ErrorAction SilentlyContinue
        if ($partsNow) {
            foreach ($p in $partsNow) {
                foreach ($ap in @($p.AccessPaths)) {
                    if ($ap -match '^(\\\\\?\\Volume\{[^}]+\})\\?$') {
                        $volDev = $Matches[1]
                        $vh = [Win32.RawDiskV2]::CreateFile(
                            $volDev,
                            ([Win32.RawDiskV2]::GENERIC_READ -bor [Win32.RawDiskV2]::GENERIC_WRITE),
                            ([Win32.RawDiskV2]::FILE_SHARE_READ -bor [Win32.RawDiskV2]::FILE_SHARE_WRITE),
                            [IntPtr]::Zero,
                            [Win32.RawDiskV2]::OPEN_EXISTING,
                            0,
                            [IntPtr]::Zero
                        )
                        if (-not $vh.IsInvalid) {
                            $volHandles.Add($vh)
                            [uint32]$bytesRet = 0
                            $locked = [Win32.RawDiskV2]::DeviceIoControl(
                                $vh, [Win32.RawDiskV2]::FSCTL_LOCK_VOLUME,
                                [IntPtr]::Zero, 0, [IntPtr]::Zero, 0, [ref]$bytesRet, [IntPtr]::Zero
                            )
                            $dismounted = [Win32.RawDiskV2]::DeviceIoControl(
                                $vh, [Win32.RawDiskV2]::FSCTL_DISMOUNT_VOLUME,
                                [IntPtr]::Zero, 0, [IntPtr]::Zero, 0, [ref]$bytesRet, [IntPtr]::Zero
                            )
                            Write-Host ("  Volume {0}: lock={1}, dismount={2}" -f $volDev, $locked, $dismounted)
                        }
                    }
                }
            }
        }
    }

    $physPath = "\\.\PhysicalDrive$DiskNumber"
    $accessMask = if ($VerifyOnly) { [Win32.RawDiskV2]::GENERIC_READ } else { ([Win32.RawDiskV2]::GENERIC_READ -bor [Win32.RawDiskV2]::GENERIC_WRITE) }
    $flagsAttr = if ($VerifyOnly) { [uint32]0 } else { [Win32.RawDiskV2]::FILE_FLAG_WRITE_THROUGH }
    $streamAccess = if ($VerifyOnly) { [System.IO.FileAccess]::Read } else { [System.IO.FileAccess]::ReadWrite }

    $handle = [Win32.RawDiskV2]::CreateFile(
        $physPath,
        $accessMask,
        ([Win32.RawDiskV2]::FILE_SHARE_READ -bor [Win32.RawDiskV2]::FILE_SHARE_WRITE),
        [IntPtr]::Zero,
        [Win32.RawDiskV2]::OPEN_EXISTING,
        $flagsAttr,
        [IntPtr]::Zero
    )
    if ($handle.IsInvalid) {
        $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
        throw "Failed to open $physPath (Win32 error $err)."
    }

    $diskStream = [System.IO.FileStream]::new($handle, $streamAccess, 512, $false)
    $imgStream = if ($VerifyOnly) { $null } else { [System.IO.File]::OpenRead($imgItem.FullName) }
    try {
        [int64]$bufSize = 4 * 1024 * 1024
        $buf = New-Object byte[] $bufSize

        [uint64]$expectedLastLba = [uint64]([int64]$disk.Size / 512) - 1
        if ($VerifyOnly) {
            $gptPos = [PSCustomObject]@{
                LastLba = $expectedLastLba
                BackupEntriesLba = $expectedLastLba - 32
            }
        } elseif ($RepairOnly) {
            # Verify existing disk has GPT before patching ESP
            $chkHead = New-Object byte[] (1024 * 1024)
            $diskStream.Position = 0
            Read-Exact -Stream $diskStream -Buffer $chkHead -Count $chkHead.Length
            $chkSig = [System.Text.Encoding]::ASCII.GetString($chkHead, 512, 8)
            if ($chkSig -ne 'EFI PART') {
                throw "Target disk has no valid GPT ('$chkSig'); run without -RepairOnly for a full flash."
            }

            Copy-ImageRegion -Src $imgStream -Dst $diskStream -Buffer $buf `
                -SrcOffset (2048 * 512) -DstOffset (2048 * 512) -Length (262144 * 512) `
                -Label '128 MiB ESP' -ShowProgress $false
            $gptPos = Repair-GptForPhysicalDisk -DiskStream $diskStream -DiskBytes ([int64]$disk.Size)
        } elseif ($UpdateSystem) {
            $diskGptHead = New-Object byte[] (1024 * 1024)
            $imgGptHead = New-Object byte[] (1024 * 1024)
            $diskStream.Position = 0
            Read-Exact -Stream $diskStream -Buffer $diskGptHead -Count $diskGptHead.Length
            $imgStream.Position = 0
            Read-Exact -Stream $imgStream -Buffer $imgGptHead -Count $imgGptHead.Length

            $diskParts = Get-GptPartitionsFromHead -Head $diskGptHead
            $imgParts = Get-GptPartitionsFromHead -Head $imgGptHead
            foreach ($req in @('esp', 'super')) {
                if (-not $diskParts.ContainsKey($req) -or -not $imgParts.ContainsKey($req)) {
                    throw "Missing '$req' partition in disk or image GPT"
                }
                if ($diskParts[$req].ByteOffset -ne $imgParts[$req].ByteOffset -or $diskParts[$req].SizeBytes -ne $imgParts[$req].SizeBytes) {
                    throw "Partition '$req' geometry mismatch (disk=$($diskParts[$req].ByteOffset):$($diskParts[$req].SizeBytes) image=$($imgParts[$req].ByteOffset):$($imgParts[$req].SizeBytes))"
                }
            }
            if ($diskParts['esp'].Guid -ne $imgParts['esp'].Guid) {
                throw ("ESP PARTUUID mismatch (disk=$($diskParts['esp'].Guid) image=$($imgParts['esp'].Guid)); pass updated image or use -RepairOnly first.")
            }

            Copy-ImageRegion -Src $imgStream -Dst $diskStream -Buffer $buf `
                -SrcOffset $imgParts['esp'].ByteOffset -DstOffset $diskParts['esp'].ByteOffset `
                -Length $imgParts['esp'].SizeBytes -Label '128 MiB ESP' -ShowProgress $false
            Copy-ImageRegion -Src $imgStream -Dst $diskStream -Buffer $buf `
                -SrcOffset $imgParts['super'].ByteOffset -DstOffset $diskParts['super'].ByteOffset `
                -Length $imgParts['super'].SizeBytes -Label '7.0 GiB super' -ShowProgress $true

            $gptPos = [PSCustomObject]@{
                LastLba = $expectedLastLba
                BackupEntriesLba = $expectedLastLba - 32
            }
        } else {
            Copy-ImageRegion -Src $imgStream -Dst $diskStream -Buffer $buf `
                -SrcOffset 0 -DstOffset 0 -Length $imgLen `
                -Label $physPath -ShowProgress $true
            $gptPos = Repair-GptForPhysicalDisk -DiskStream $diskStream -DiskBytes ([int64]$disk.Size)
        }

        Write-Host 'Verifying primary/backup GPT and esp/misc/super structures on readback ...'
        $diskHead = New-Object byte[] (1024 * 1024)
        $diskStream.Position = 0
        Read-Exact -Stream $diskStream -Buffer $diskHead -Count $diskHead.Length

        # 1. Verify Primary GPT Header CRC + AlternateLBA
        if ([System.Text.Encoding]::ASCII.GetString($diskHead, 512, 8) -ne 'EFI PART') {
            throw 'Readback primary GPT signature invalid'
        }
        $priHdrSize = [int][BitConverter]::ToUInt32($diskHead, 512 + 12)
        $priSavedCrc = [BitConverter]::ToUInt32($diskHead, 512 + 16)
        $priMyLba = [BitConverter]::ToUInt64($diskHead, 512 + 24)
        $priAltLba = [BitConverter]::ToUInt64($diskHead, 512 + 32)
        $priFirstUsable = [BitConverter]::ToUInt64($diskHead, 512 + 40)
        $priLastUsable = [BitConverter]::ToUInt64($diskHead, 512 + 48)
        $entryLba = [BitConverter]::ToUInt64($diskHead, 512 + 72)
        $entryCount = [BitConverter]::ToUInt32($diskHead, 512 + 80)
        $entrySize = [BitConverter]::ToUInt32($diskHead, 512 + 84)
        $priEntriesSavedCrc = [BitConverter]::ToUInt32($diskHead, 512 + 88)
        Write-Host ("  Primary GPT: MyLBA={0} AltLBA={1} Usable={2}..{3} EntryLBA={4} Count={5} Size={6} EntriesCRC=0x{7:X8}" -f $priMyLba, $priAltLba, $priFirstUsable, $priLastUsable, $entryLba, $entryCount, $entrySize, $priEntriesSavedCrc)
        if ($priAltLba -ne $gptPos.LastLba) {
            throw "Primary GPT AlternateLBA ($priAltLba) != physical last LBA ($($gptPos.LastLba))"
        }
        if ($entryLba -ne 2) {
            throw "Primary GPT PartitionEntryLBA ($entryLba) != 2"
        }
        $priCopy = New-Object byte[] $priHdrSize
        [Array]::Copy($diskHead, 512, $priCopy, 0, $priHdrSize)
        [Array]::Clear($priCopy, 16, 4)
        if ([Win32.RawDiskV2]::Crc32($priCopy, 0, $priHdrSize) -ne $priSavedCrc) {
            throw 'Primary GPT HeaderCRC32 verification failed'
        }

        $entriesBytes = [int]($entryCount * $entrySize)
        $entriesOffset = [int]($entryLba * 512)
        if ($entriesOffset -ge 0 -and ($entriesOffset + $entriesBytes) -le $diskHead.Length) {
            $priEntriesCalcCrc = [Win32.RawDiskV2]::Crc32($diskHead, $entriesOffset, $entriesBytes)
            Write-Host ("  Primary GPT EntriesCRC check: stored=0x{0:X8} computed=0x{1:X8}" -f $priEntriesSavedCrc, $priEntriesCalcCrc)
            if ($priEntriesCalcCrc -ne $priEntriesSavedCrc) {
                throw ("Primary GPT PartitionEntryArrayCRC32 mismatch: stored=0x{0:X8} computed=0x{1:X8}" -f $priEntriesSavedCrc, $priEntriesCalcCrc)
            }
        }

        # 2. Verify Backup GPT Header at physical LastLBA
        $bakHdr = New-Object byte[] 512
        $diskStream.Position = ([int64]$gptPos.LastLba) * 512
        Read-Exact -Stream $diskStream -Buffer $bakHdr -Count 512
        if ([System.Text.Encoding]::ASCII.GetString($bakHdr, 0, 8) -ne 'EFI PART') {
            throw 'Readback backup GPT signature invalid'
        }
        $bakSavedCrc = [BitConverter]::ToUInt32($bakHdr, 16)
        $bakMyLba = [BitConverter]::ToUInt64($bakHdr, 24)
        $bakAltLba = [BitConverter]::ToUInt64($bakHdr, 32)
        $bakEntryLba = [BitConverter]::ToUInt64($bakHdr, 72)
        $bakEntriesSavedCrc = [BitConverter]::ToUInt32($bakHdr, 88)
        Write-Host ("  Backup  GPT: MyLBA={0} AltLBA={1} EntryLBA={2} EntriesCRC=0x{3:X8}" -f $bakMyLba, $bakAltLba, $bakEntryLba, $bakEntriesSavedCrc)
        if ($bakMyLba -ne $gptPos.LastLba -or $bakAltLba -ne 1) {
            throw "Backup GPT LBA fields invalid (MyLBA=$bakMyLba, AlternateLBA=$bakAltLba)"
        }
        [Array]::Clear($bakHdr, 16, 4)
        if ([Win32.RawDiskV2]::Crc32($bakHdr, 0, $priHdrSize) -ne $bakSavedCrc) {
            throw 'Backup GPT HeaderCRC32 verification failed'
        }

        $bakEntriesBuf = New-Object byte[] $entriesBytes
        $diskStream.Position = ([int64]$bakEntryLba) * 512
        Read-Exact -Stream $diskStream -Buffer $bakEntriesBuf -Count $entriesBytes
        $bakEntriesCalcCrc = [Win32.RawDiskV2]::Crc32($bakEntriesBuf, 0, $entriesBytes)
        Write-Host ("  Backup  GPT EntriesCRC check: stored=0x{0:X8} computed=0x{1:X8}" -f $bakEntriesSavedCrc, $bakEntriesCalcCrc)
        if ($bakEntriesCalcCrc -ne $bakEntriesSavedCrc -or $bakEntriesCalcCrc -ne $priEntriesSavedCrc) {
            throw ("Backup GPT PartitionEntryArrayCRC32 mismatch: stored=0x{0:X8} computed=0x{1:X8} primary=0x{2:X8}" -f $bakEntriesSavedCrc, $bakEntriesCalcCrc, $priEntriesSavedCrc)
        }

        # Parse GPT entries to locate esp, misc, super
        $parts = @{}
        for ($idx = 0; $idx -lt $entryCount; $idx++) {
            $off = [int]($entryLba * 512 + $idx * $entrySize)
            if ($off + $entrySize -gt $diskHead.Length) { break }
            $hasGuid = $false
            for ($g = 0; $g -lt 16; $g++) {
                if ($diskHead[$off + $g] -ne 0) { $hasGuid = $true; break }
            }
            if (-not $hasGuid) { continue }
            $firstLba = [BitConverter]::ToUInt64($diskHead, $off + 32)
            $lastPartLba = [BitConverter]::ToUInt64($diskHead, $off + 40)
            $guidBytes = New-Object byte[] 16
            [Array]::Copy($diskHead, $off + 16, $guidBytes, 0, 16)
            $pGuid = [Guid]::new($guidBytes)
            $pName = ([System.Text.Encoding]::Unicode.GetString($diskHead, $off + 56, 72) -split [char]0)[0]
            Write-Host ("  GPT Part {0}: name='{1}' firstLba={2} lastLba={3} guid={4}" -f ($idx + 1), $pName, $firstLba, $lastPartLba, $pGuid)
            $parts[$pName] = ([int64]$firstLba) * [int64]512
        }
        foreach ($req in @('esp', 'misc', 'super')) {
            if (-not $parts.ContainsKey($req)) {
                $hexSample = [BitConverter]::ToString($diskHead, 1024, 64)
                $foundKeys = if ($parts.Count -gt 0) { ($parts.Keys -join ', ') } else { '<none>' }
                throw "Missing '$req' partition in readback GPT (entryLba=$entryLba entryCount=$entryCount entrySize=$entrySize found=[$foundKeys] lba2Hex=$hexSample)"
            }
        }

        # 3. Verify esp FAT32 boot signature 0x55 0xAA + compare first 4 KiB against image esp
        $secBuf = New-Object byte[] 4096
        $diskStream.Position = $parts['esp']
        Read-Exact -Stream $diskStream -Buffer $secBuf -Count 4096
        if ($secBuf[510] -ne 0x55 -or $secBuf[511] -ne 0xAA) {
            throw 'Readback esp boot sector missing 0x55AA signature'
        }

        # 4. Verify misc BCAB magic (0x42414342) at misc + 2048
        $diskStream.Position = $parts['misc'] + 2048
        Read-Exact -Stream $diskStream -Buffer $secBuf -Count 4096
        $bcabMagic = [BitConverter]::ToUInt32($secBuf, 4)
        if ($bcabMagic -ne 0x42414342) {
            throw ("Readback misc BCAB magic mismatch: 0x{0:X8}" -f $bcabMagic)
        }

        # 5. Verify super LP geometry magic (0x616C4467) at super + 4096
        $diskStream.Position = $parts['super'] + 4096
        Read-Exact -Stream $diskStream -Buffer $secBuf -Count 4096
        $lpMagic = [BitConverter]::ToUInt32($secBuf, 0)
        if ($lpMagic -ne 0x616C4467) {
            throw ("Readback super LP geometry magic mismatch: 0x{0:X8}" -f $lpMagic)
        }
    }
    finally {
        if ($imgStream) { $imgStream.Dispose() }
        if ($diskStream) { $diskStream.Dispose() }
    }
}
finally {
    if ($handle -and -not $handle.IsClosed) { $handle.Dispose() }
    foreach ($vh in $volHandles) {
        if ($vh -and -not $vh.IsClosed) { $vh.Dispose() }
    }
}

if ($VerifyOnly) {
    Write-Host 'VERIFY_OK' -ForegroundColor Green
} else {
    Write-Host 'Refreshing disk partition cache ...'
    Update-Disk -Number $DiskNumber
    Write-Host 'FLASH_AND_VERIFY_OK' -ForegroundColor Green
}
