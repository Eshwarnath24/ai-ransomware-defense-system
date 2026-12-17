#!/usr/bin/env bash
# Creates and mounts an isolated 2 GB ext4 loopback volume at /mnt/user_home
# populated with realistic user-corpus directories for Option B fanotify
# evaluation (avoids marking the VM root filesystem /dev/sda2 directly).
set -euo pipefail

IMG_PATH="${1:-/var/lib/ards/user_home.img}"
MOUNT_POINT="${2:-/mnt/user_home}"
SIZE_MB="${3:-2048}"
OWNER_USER="${SUDO_USER:-vboxuser}"

if [[ "${EUID}" -ne 0 ]]; then
    echo "Error: Run with sudo: sudo $0 [img_path] [mount_point] [size_mb]" >&2
    exit 1
fi

mkdir -p "$(dirname "${IMG_PATH}")" "${MOUNT_POINT}"

if mountpoint -q "${MOUNT_POINT}"; then
    echo "[*] ${MOUNT_POINT} is already mounted."
else
    if [[ ! -f "${IMG_PATH}" ]]; then
        echo "[*] Creating ${SIZE_MB} MB sparse ext4 image at ${IMG_PATH}..."
        truncate -s "${SIZE_MB}M" "${IMG_PATH}"
        mkfs.ext4 -F -L ards_user_home "${IMG_PATH}"
    fi
    echo "[*] Mounting ${IMG_PATH} -> ${MOUNT_POINT}..."
    mount -o loop "${IMG_PATH}" "${MOUNT_POINT}"
fi

chown -R "${OWNER_USER}:${OWNER_USER}" "${MOUNT_POINT}"

# Populate realistic user corpus directories using SandboxManager
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "${SCRIPT_DIR}")"
PY_BIN="${PROJECT_ROOT}/.venv/bin/python"
if [[ ! -x "${PY_BIN}" ]]; then
    PY_BIN="python3"
fi

sudo -u "${OWNER_USER}" "${PY_BIN}" - <<PYEOF
from pathlib import Path
from src.stage_8_harness.sandbox_manager import SandboxManager

sm = SandboxManager(sandbox_dir=Path("${MOUNT_POINT}"))
files = sm.setup(num_files=25)
print(f"[*] Seeded {len(files)} realistic corpus files in ${MOUNT_POINT}")
PYEOF

# Grant CAP_SYS_ADMIN + CAP_DAC_READ_SEARCH to fanotify_sensor if compiled
SENSOR_BIN="${PROJECT_ROOT}/collector/fanotify_sensor"
if [[ -x "${SENSOR_BIN}" ]]; then
    setcap cap_sys_admin,cap_dac_read_search+ep "${SENSOR_BIN}"
    echo "[*] Applied CAP_SYS_ADMIN + CAP_DAC_READ_SEARCH to ${SENSOR_BIN}"
fi

echo "[*] Done. Mount status:"
df -h "${MOUNT_POINT}"
