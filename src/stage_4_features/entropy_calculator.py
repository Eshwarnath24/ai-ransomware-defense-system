"""
src/stage_4_features/entropy_calculator.py
============================================
Stage 4 — 4KB Buffer Sampling & Content Entropy Engine

Implements the core content-level signal extraction from the BIRF blueprint:

    Shannon Entropy:  H = -SUM P(x_i) * log2(P(x_i))   for i in 0..255

    Normalized Score: S_entropy = H / 8.0                 (maps to [0, 1])

Also computes 256-bin byte-frequency histogram moments (variance and kurtosis)
to distinguish encrypted random noise from structured text or compressed data.

Reference values:
    - All-zero / single-byte file  : H ~ 0.0,  S_entropy ~ 0.0
    - Structured English text      : H ~ 3.5-4.5, S_entropy ~ 0.45-0.55
    - Compressed data (ZIP/GZIP)   : H ~ 7.0-7.8, S_entropy ~ 0.88-0.98
    - Encrypted / random noise     : H ~ 7.99+,   S_entropy ~ 0.999+

This module is dependency-free (pure Python stdlib + math).
"""

import logging
import math
import os
import sys
import time
from collections import Counter
from typing import Optional, Tuple

logger = logging.getLogger(__name__)

# Buffer size for 4KB post-write sampling (per blueprint)
BUFFER_SIZE: int = 4096

# Hoist Win32 shared-read bindings once at import so every 4KB sample avoids
# ctypes import/lookup overhead while still sharing READ|WRITE|DELETE locks.
if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _WIN_KERNEL32 = ctypes.windll.kernel32
    _WIN_KERNEL32.CreateFileW.restype = wintypes.HANDLE
    _WIN_GENERIC_READ = 0x80000000
    _WIN_SHARE_ALL = 0x01 | 0x02 | 0x04  # READ | WRITE | DELETE
    _WIN_OPEN_EXISTING = 3
    _WIN_FILE_ATTRIBUTE_NORMAL = 0x80
    _WIN_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
else:
    _WIN_KERNEL32 = None


def _read_shared_bytes(path_str: str, max_bytes: int) -> bytes:
    if _WIN_KERNEL32 is None:
        with open(path_str, "rb") as fh:
            return fh.read(max_bytes)

    handle = _WIN_KERNEL32.CreateFileW(
        path_str,
        _WIN_GENERIC_READ,
        _WIN_SHARE_ALL,
        None,
        _WIN_OPEN_EXISTING,
        _WIN_FILE_ATTRIBUTE_NORMAL,
        None,
    )
    if not handle or handle == _WIN_INVALID_HANDLE_VALUE:
        raise OSError("CreateFileW shared read failed")
    try:
        buf = ctypes.create_string_buffer(max_bytes)
        read_bytes = wintypes.DWORD(0)
        ok = _WIN_KERNEL32.ReadFile(handle, buf, max_bytes, ctypes.byref(read_bytes), None)
        if not ok:
            raise OSError("ReadFile failed")
        return buf.raw[: read_bytes.value]
    finally:
        _WIN_KERNEL32.CloseHandle(handle)


def read_file_head(file_path: str, size: int = BUFFER_SIZE) -> Optional[bytes]:
    """
    Non-blocking read of the first `size` bytes from a file.

    Parameters
    ----------
    file_path : str
        Absolute path to the target file.
    size : int
        Number of bytes to read (default 4096 per blueprint).

    Returns
    -------
    bytes or None
        The first `size` bytes of the file, or None if the file cannot be read.
    """
    if not file_path or file_path in ("UNKNOWN", "SYSTEM_PROCESS"):
        return None

    # Strip "file:" prefix if present (eCAR objectID format)
    clean_path = file_path
    if clean_path.startswith("file:"):
        clean_path = clean_path[5:]

    max_retries = 3
    delays = [0.01, 0.03, 0.06]

    for attempt in range(max_retries):
        try:
            if not os.path.isfile(clean_path):
                return None
            data = _read_shared_bytes(clean_path, size)
            if data and len(data) > 0:
                return data
            # File exists but empty — writer hasn't flushed yet
            if attempt < max_retries - 1:
                time.sleep(delays[attempt])
        except (PermissionError, OSError, IOError) as exc:
            # File locked by the writing process — wait and retry
            if attempt < max_retries - 1:
                time.sleep(delays[attempt])
            else:
                logger.debug("[EntropyCalc] Cannot read %s: %s", clean_path, exc)

    return None


def shannon_entropy(data: bytes) -> float:
    """
    Compute Shannon entropy H over a byte buffer.

    Formula:  H = -SUM_{i=0}^{255} P(x_i) * log2(P(x_i))

    Parameters
    ----------
    data : bytes
        Raw byte buffer (typically 4KB from a file write).

    Returns
    -------
    float
        Entropy value in [0.0, 8.0] bits per byte.
        Returns 0.0 for empty input.
    """
    if not data:
        return 0.0

    length = len(data)

    # Build 256-bin byte frequency counts
    freq = [0] * 256
    for byte_val in data:
        freq[byte_val] += 1

    entropy = 0.0
    for count in freq:
        if count > 0:
            p = count / length
            entropy -= p * math.log2(p)

    return entropy


def byte_histogram_stats(data: bytes) -> Tuple[float, float]:
    """
    Compute 256-bin byte-frequency histogram variance and kurtosis.

    These moments distinguish:
        - Plaintext:   Low variance, negative kurtosis (some bytes dominate)
        - Compressed:  High variance, near-zero kurtosis (fairly uniform)
        - Encrypted:   Very low variance, near-zero kurtosis (maximally uniform)

    Parameters
    ----------
    data : bytes
        Raw byte buffer.

    Returns
    -------
    (variance, kurtosis) : Tuple[float, float]
        variance  — Variance of the 256-bin normalized frequency distribution.
        kurtosis  — Excess kurtosis of the distribution (Fisher definition).
        Returns (0.0, 0.0) for empty input.
    """
    if not data:
        return 0.0, 0.0

    length = len(data)

    # Build 256-bin normalized frequency histogram
    freq = [0] * 256
    for byte_val in data:
        freq[byte_val] += 1

    probs = [count / length for count in freq]

    # Mean of the probability distribution
    mean = sum(probs) / 256.0  # = 1/256 for perfectly uniform

    # Variance = E[(p - mean)^2]
    variance = sum((p - mean) ** 2 for p in probs) / 256.0

    # Excess Kurtosis = E[(p - mean)^4] / variance^2 - 3
    if variance < 1e-15:
        # Near-zero variance = perfectly uniform or single-byte
        return variance, 0.0

    m4 = sum((p - mean) ** 4 for p in probs) / 256.0
    kurtosis = (m4 / (variance ** 2)) - 3.0

    return variance, kurtosis


def entropy_and_histogram_stats(data: bytes) -> Tuple[float, float, float]:
    """
    Compute Shannon entropy, 256-bin histogram variance, and excess kurtosis
    in a single pass using stdlib ``Counter`` (no duplicate byte scan).

    Returns ``(entropy_raw, variance, kurtosis)``.
    """
    if not data:
        return 0.0, 0.0, 0.0

    length = len(data)
    counts = Counter(data)
    inv_len = 1.0 / length
    inv_256 = 1.0 / 256.0
    mean = inv_len * inv_256 * length  # exact 1/256 for normalized distribution
    entropy = 0.0
    sum_sq = 0.0
    sum_4 = 0.0
    for c in counts.values():
        p = c * inv_len
        entropy -= p * math.log2(p)
        diff = p - mean
        d2 = diff * diff
        sum_sq += d2
        sum_4 += d2 * d2

    zeros = 256 - len(counts)
    if zeros > 0:
        zm = mean * mean
        sum_sq += zeros * zm
        sum_4 += zeros * zm * zm

    variance = sum_sq * inv_256
    if variance < 1e-15:
        return entropy, variance, 0.0

    m4 = sum_4 * inv_256
    kurtosis = (m4 / (variance * variance)) - 3.0
    return entropy, variance, kurtosis


def normalize_entropy(H: float) -> float:
    """
    Normalize raw Shannon entropy to S_entropy in [0.0, 1.0].

    Formula: S_entropy = H / 8.0

    Parameters
    ----------
    H : float
        Raw Shannon entropy in [0.0, 8.0].

    Returns
    -------
    float
        Normalized entropy score in [0.0, 1.0].
    """
    return max(0.0, min(1.0, H / 8.0))
