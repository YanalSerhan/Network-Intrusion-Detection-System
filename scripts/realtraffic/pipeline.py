"""
Fetch the real capture, verify it, and carve the manifest's slices from it.

Every external tool used here -- the Hugging Face download, tcpdump, editcap --
is optional at import time and checked before use, so a machine without them
gets a clear skip rather than an ImportError. Slicing shells out to tcpdump
(BPF host filter, streaming, low memory) and editcap (time trim) rather than
loading 8 GB into Python.
"""

import hashlib
import os
import shutil
import subprocess
from pathlib import Path

from realtraffic.manifest import SOURCE, RealSlice


def tools_available() -> list[str]:
    """
    Return the names of required command-line tools that are missing.

    Returns:
        An empty list when tcpdump and editcap are both present.
    """
    return [tool for tool in ("tcpdump", "editcap") if shutil.which(tool) is None]


def verify_checksum(path: Path, expected_sha256: str) -> bool:
    """
    Check a file against its expected SHA-256.

    Args:
        path:            The file to hash.
        expected_sha256: The hex digest the manifest records.

    Returns:
        True when the file's digest matches.
    """
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest() == expected_sha256


def ensure_source(cache_dir: Path) -> Path:
    """
    Return a path to the verified source capture, downloading if needed.

    Args:
        cache_dir: Where to place the download.

    Returns:
        Path to the capture, checksum-verified.

    Raises:
        RuntimeError: If huggingface_hub is absent, or the file's checksum does
            not match -- a wrong file is a louder failure than a wrong result.
    """
    target = cache_dir / Path(SOURCE.filename).name
    if target.is_file() and verify_checksum(target, SOURCE.sha256):
        return target

    try:
        from huggingface_hub import hf_hub_download
    except ImportError as error:
        raise RuntimeError("huggingface_hub is not installed; cannot fetch the capture.") from error

    cache_dir.mkdir(parents=True, exist_ok=True)
    fetched = hf_hub_download(
        repo_id=SOURCE.repo_id,
        repo_type=SOURCE.repo_type,
        filename=SOURCE.filename,
        local_dir=str(cache_dir / "_hf"),
    )
    shutil.copyfile(fetched, target)
    if not verify_checksum(target, SOURCE.sha256):
        raise RuntimeError(f"{target} failed checksum; the mirror may have changed the bytes.")
    return target


def build_slice(source: Path, spec: RealSlice, out_dir: Path) -> Path:
    """
    Carve one slice from the source capture per its spec.

    Applies the BPF host filter first (if any), then trims to the time window
    (if any). editcap runs with TZ=UTC so the window matches the capture's own
    timestamps regardless of the host's zone.

    Args:
        source:  The full capture.
        spec:    The slice to build.
        out_dir: Where to write ``<name>.pcap``.

    Returns:
        Path to the finished slice.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    output = out_dir / f"{spec.name}.pcap"
    stage = source

    if spec.bpf:
        filtered = out_dir / f"{spec.name}.filtered.pcap"
        subprocess.run(
            ["tcpdump", "-r", str(stage), "-w", str(filtered), spec.bpf],
            check=True,
            capture_output=True,
        )
        stage = filtered

    if spec.start_utc and spec.end_utc:
        subprocess.run(
            ["editcap", "-A", spec.start_utc, "-B", spec.end_utc, str(stage), str(output)],
            check=True,
            capture_output=True,
            env={**os.environ, "TZ": "UTC"},
        )
    else:
        shutil.copyfile(stage, output)

    if stage not in (source, output):
        stage.unlink(missing_ok=True)
    return output
