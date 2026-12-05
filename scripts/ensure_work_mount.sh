#!/usr/bin/env bash
set -euo pipefail

WORK="${1:-/home/gray/gbos-gaokun3-work}"
IMG="/mnt/e/gbos-gaokun3-work/work.ext4"

mkdir -p "$WORK"

if mountpoint -q "$WORK"; then
    # Remount rw if WSL left it read-only
    mount -o remount,rw "$WORK"
else
    if [ ! -f "$IMG" ]; then
        echo "ERROR: Backing ext4 image not found: $IMG" >&2
        exit 1
    fi
    mount -o loop,rw "$IMG" "$WORK"
fi

df -h "$WORK"
