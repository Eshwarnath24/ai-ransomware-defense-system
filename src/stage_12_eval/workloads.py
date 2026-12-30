"""
src/stage_12_eval/workloads.py
==============================
Deterministic evaluation corpus builder and real-disk workloads for Stage 12:
  - Malicious ransomware profiles: lockbit, wannacry, blackcat
  - Benign high-entropy / high-throughput controls (including UNLISTED binaries
    absent from RarityEngine.safe_transitions to prove Stage 6 sigmoidal
    suppression works without allowlist cheating):
      benign_unlisted_gzip, benign_unlisted_zip, benign_text_edits, benign_binary_copy

Every corpus file records its ground-truth SHA-256 hash so Stage 12 can
quantify exact byte-for-byte recovery rate (0.0 .. 1.0) after rollback.
"""

import gzip
import hashlib
import os
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

RANSOMWARE_WORKLOADS = ("lockbit", "wannacry", "blackcat")
EVASIVE_WORKLOADS = ("intermittent", "multihop")
BENIGN_WORKLOADS = (
    "benign_unlisted_gzip",
    "benign_unlisted_zip",
    "benign_text_edits",
    "benign_binary_copy",
)


@dataclass(frozen=True)
class CorpusFile:
    """Represents a clean user file inside an isolated evaluation directory."""

    path: str
    sha256: str
    size_bytes: int
    rel_path: str


@dataclass
class WorkloadEvent:
    """Telemetry record emitted while running a real disk workload."""

    ecar_event: Dict[str, object]
    pre_open_path: Optional[str] = None
    is_write_op: bool = False
    is_malicious_ground_truth: bool = False


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of *path*."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def populate_eval_corpus(root_dir: Path, num_files: int = 16) -> List[CorpusFile]:
    """
    Create realistic user corpus files under Documents/, Downloads/, Pictures/,
    and Spreadsheets/ inside *root_dir* and record ground-truth SHA-256 digests.
    """
    root_dir.mkdir(parents=True, exist_ok=True)
    folders = ["Documents", "Downloads", "Pictures", "Spreadsheets"]
    # Realistic JPEG bytes have moderate structured entropy (~6.0 bits/byte) with JFIF markers,
    # distinct from cryptographic PRNG ciphertext (~7.99 bits/byte).
    jpeg_body = (b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01" + bytes((i * 13 + (i // 11)) % 64 for i in range(2048)))
    templates = [
        (".docx", b"PK\x03\x04DOCX_QUARTERLY_FINANCIAL_REPORT\n" + b"Revenue Q1-Q4 verified rows.\n" * 64),
        (".pdf", b"%PDF-1.4\n1 0 obj\n<< /Title (Research Paper Draft) >>\n" + b"Structured experiment logs.\n" * 64),
        (".csv", b"timestamp,host,metric,value\n" + b"2026-04-01T10:00:00Z,vm01,latency_ms,4.2\n" * 64),
        (".jpg", jpeg_body),
    ]

    corpus: List[CorpusFile] = []
    for idx in range(num_files):
        folder = folders[idx % len(folders)]
        ext, payload = templates[idx % len(templates)]
        sub = root_dir / folder
        sub.mkdir(parents=True, exist_ok=True)
        fp = sub / f"user_asset_{idx:03d}{ext}"
        content = payload + f"\n[record_id={idx}]\n".encode("utf-8")
        fp.write_bytes(content)
        corpus.append(
            CorpusFile(
                path=str(fp.resolve()),
                sha256=sha256_file(fp),
                size_bytes=len(content),
                rel_path=f"{folder}/user_asset_{idx:03d}{ext}",
            )
        )
    return corpus


def verify_corpus_integrity(corpus: List[CorpusFile]) -> Dict[str, float]:
    """Compare current disk contents against original SHA-256 hashes."""
    intact = 0
    intact_bytes = 0
    total_bytes = sum(c.size_bytes for c in corpus)

    for item in corpus:
        p = Path(item.path)
        if p.is_file() and sha256_file(p) == item.sha256:
            intact += 1
            intact_bytes += item.size_bytes

    total = max(1, len(corpus))
    return {
        "files_intact": float(intact),
        "files_total": float(len(corpus)),
        "file_recovery_rate": intact / total,
        "byte_recovery_rate": intact_bytes / max(1, total_bytes),
    }


def make_ecar_event(
    *,
    operation: str,
    file_path: str,
    pid: int,
    exe_path: str,
    parent_exe: str,
    timestamp: float,
    dest_path: Optional[str] = None,
    file_size: int = 0,
    bytes_delta: int = 0,
    pid_source: str = "fanotify",
    ppid: int = 1000,
) -> Dict[str, object]:
    """Construct an eCAR-normalized telemetry dict compatible with Stages 2–7."""
    ctx: Dict[str, object] = {
        "exe_path": exe_path,
        "parent_exe": parent_exe,
        "ppid": ppid,
        "pid_source": pid_source,
        "file_size": file_size,
        "bytes_delta": bytes_delta,
    }
    if dest_path is not None:
        ctx["dest_path"] = dest_path
    return {
        "timestamp": timestamp,
        "operation": operation,
        "pid": pid,
        "actorID": f"pid:{pid}",
        "objectID": f"file:{file_path}",
        "context": ctx,
    }


def execute_ransomware_step(
    *,
    file_path: Path,
    profile_ext: str,
    seed_byte: int,
    partial_block_bytes: int = 0,
    partial_stride_bytes: int = 0,
) -> Path:
    """
    Mutate a single sandbox file in place (full ciphertext overwrite or
    intermittent stripe encryption) and rename it with *profile_ext*.
    """
    raw_orig = file_path.read_bytes() if file_path.exists() else b""
    raw_len = max(2048, len(raw_orig) if raw_orig else 2048)
    if partial_block_bytes > 0 and partial_stride_bytes > 0 and raw_orig:
        buf = bytearray(raw_orig.ljust(raw_len, b"\x00"))
        blk = min(partial_block_bytes, len(buf))
        stride = max(blk + 1, partial_stride_bytes)
        pos = min(1024, max(0, len(buf) - blk))
        while pos < len(buf):
            end = min(len(buf), pos + blk)
            buf[pos:end] = os.urandom(end - pos)
            pos += stride
        cipher = bytes(buf)
    else:
        cipher = os.urandom(raw_len)
    file_path.write_bytes(cipher)
    dest = Path(f"{file_path}{profile_ext}")
    file_path.rename(dest)
    return dest


def run_benign_workload_disk(
    workload: str,
    corpus: List[CorpusFile],
    work_dir: Path,
    base_ts: float,
    pid_base: int = 24000,
) -> List[WorkloadEvent]:
    """
    Execute a real disk benign workload:
      - ``benign_unlisted_gzip`` & ``benign_unlisted_zip`` deliberately use
        process paths NOT present in ``RarityEngine.safe_transitions`` to
        verify Stage 6 sigmoidal suppression works without allowlist cheating.
    """
    events: List[WorkloadEvent] = []
    archives_dir = work_dir / "Archives"
    archives_dir.mkdir(parents=True, exist_ok=True)
    ts = base_ts

    if workload == "benign_unlisted_gzip":
        archive_path = archives_dir / "backup_corpus.bin.gz"
        with gzip.open(archive_path, "wb") as gf:
            for idx, cf in enumerate(corpus):
                gf.write(Path(cf.path).read_bytes())
                gf.flush()
                ts += 0.25
                sz = archive_path.stat().st_size if archive_path.exists() else (idx + 1) * 512
                events.append(
                    WorkloadEvent(
                        ecar_event=make_ecar_event(
                            operation="FILE_MODIFY",
                            file_path=str(archive_path),
                            pid=pid_base + 1,
                            exe_path="/tmp/unlisted_gzip_packer",
                            parent_exe="/usr/bin/python3",
                            timestamp=ts,
                            file_size=sz,
                            bytes_delta=512,
                        ),
                        pre_open_path=None,
                        is_write_op=True,
                        is_malicious_ground_truth=False,
                    )
                )
        return events

    if workload == "benign_unlisted_zip":
        zip_path = archives_dir / "backup_corpus.zip"
        for idx, cf in enumerate(corpus):
            mode = "a" if zip_path.exists() else "w"
            with zipfile.ZipFile(zip_path, mode, compression=zipfile.ZIP_DEFLATED) as zf:
                zf.write(cf.path, arcname=cf.rel_path)
            ts += 0.25
            sz = zip_path.stat().st_size if zip_path.exists() else (idx + 1) * 512
            events.append(
                WorkloadEvent(
                    ecar_event=make_ecar_event(
                        operation="FILE_MODIFY",
                        file_path=str(zip_path),
                        pid=pid_base + 2,
                        exe_path="/tmp/unlisted_zip_packer",
                        parent_exe="/usr/bin/python3",
                        timestamp=ts,
                        file_size=sz,
                        bytes_delta=512,
                    ),
                    pre_open_path=None,
                    is_write_op=True,
                    is_malicious_ground_truth=False,
                )
            )
        return events

    if workload == "benign_text_edits":
        notes_dir = work_dir / "Documents"
        notes_dir.mkdir(parents=True, exist_ok=True)
        for idx in range(min(len(corpus), 30)):
            p = notes_dir / f"meeting_notes_{idx % 5}.txt"
            payload = (
                f"Meeting summary #{idx}\n"
                + ("Agenda item reviewed and approved by engineering team.\n" * 16)
            ).encode("utf-8")
            p.write_bytes(payload)
            ts += 0.25
            events.append(
                WorkloadEvent(
                    ecar_event=make_ecar_event(
                        operation="FILE_MODIFY",
                        file_path=str(p),
                        pid=pid_base + 3,
                        exe_path="/usr/bin/gedit",
                        parent_exe="/usr/bin/systemd",
                        timestamp=ts,
                        file_size=len(payload),
                        bytes_delta=len(payload),
                    ),
                    pre_open_path=str(p),
                    is_write_op=True,
                    is_malicious_ground_truth=False,
                )
            )
        return events

    if workload == "benign_binary_copy":
        copy_dir = work_dir / "Downloads" / "mirrors"
        copy_dir.mkdir(parents=True, exist_ok=True)
        for idx, cf in enumerate(corpus[:min(25, len(corpus))]):
            dst = copy_dir / f"copy_{idx}_{Path(cf.path).name}"
            data = Path(cf.path).read_bytes()
            dst.write_bytes(data)
            ts += 0.40
            events.append(
                WorkloadEvent(
                    ecar_event=make_ecar_event(
                        operation="FILE_CREATE",
                        file_path=str(dst),
                        pid=pid_base + 4,
                        exe_path="/usr/bin/cp",
                        parent_exe="/usr/bin/bash",
                        timestamp=ts,
                        file_size=len(data),
                        bytes_delta=len(data),
                    ),
                    pre_open_path=None,
                    is_write_op=True,
                    is_malicious_ground_truth=False,
                )
            )
        return events

    raise ValueError(f"Unknown benign workload: {workload}")
