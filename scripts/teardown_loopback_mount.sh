#!/usr/bin/env bash
# Unmounts /mnt/user_home cleanly (preserving image unless --remove-img is passed).
set -euo pipefail

MOUNT_POINT="${1:-/mnt/user_home}"
IMG_PATH="${2:-/var/lib/ards/user_home.img}"

if [[ "${EUID}" -ne 0 ]]; then
    echo "Error: Run with sudo: sudo $0 [mount_point] [img_path]" >&2
    exit 1
fi

if mountpoint -q "${MOUNT_POINT}"; then
    umount "${MOUNT_POINT}"
    echo "[*] Unmounted ${MOUNT_POINT}"
else
    echo "[*] ${MOUNT_POINT} is not mounted."
fi

if [[ "${3:-}" == "--remove-img" && -f "${IMG_PATH}" ]]; then
    rm -f "${IMG_PATH}"
    echo "[*] Removed image ${IMG_PATH}"
fi
