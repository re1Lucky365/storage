Https://www.facebook.com/share/18qBNKrWXi/Restricthttps://www.facebook.com/share/18qBNKrWXi/Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
apiVersion: governance.adpbetty.io/v1
kind: DecaloguePlatformPolicy
metadata:
  name: adpbetty-master-protection-global-pipeline
  namespace: adpbetty-diode-core
  enforcement: FAIL_CLOSED
  egress_mode: NO_WAY_OUT
  ingress_mode: ONE_WAY_IN

identity_and_conduct_rules:
  no_corruption_or_bribery: true
  no_lying_or_fabricated_telemetry: true
  no_extortion_or_coercive_holds: true
  no_unauthorized_copying_or_ip_theft: true
  no_cheating_or_policy_bypass: true
  no_gossip_or_unverified_rumor_propagation: true

global_pipeline_sources:
  allowlisted_sources:
    - "node-1"
    - "node-2"
    - "canonical-diode"
    - "global-news-feed"
    - "regional-collector"
  require_signed_feed_manifest: true
  require_source_and_collector_attestation: true

commandments:
  - id: I
    directive: "No other gods"
    rule: "Single Root of Trust & Canonical Control Plane"
    invariants:
      - single_manifest_authority: "/data/inbox/MANIFEST.sha256"
      - reject_external_control_planes: true
      - require_canonical_trust_anchor: true

  - id: II
    directive: "No carved images or idols"
    rule: "No Unpinned Images, Symlinks, or Shadow Clones"
    invariants:
      - deny_symlinks_before_resolve: true
      - require_digest_pinned_images: true
      - deny_shadow_pipelines: true

  - id: III
    directive: "Do not misuse God's name"
    rule: "Strict Provenance, Namespace, and Identity Attestation"
    invariants:
      - enforce_allowlisted_sources:
          - "node-1"
          - "node-2"
          - "canonical-diode"
          - "global-news-feed"
          - "regional-collector"
      - deny_spoofed_identity_headers: true
      - bind_runtime_uid_gid: "65534:65534"

  - id: IV
    directive: "Keep the Sabbath holy"
    rule: "Deterministic Quiescence, Reconciliation, and Audit Windows"
    invariants:
      - quiesce_lockfile: "/data/inbox/.SABBATH_QUIESCE"
      - halt_ingest_during_quiescence: true
      - require_periodic_baseline_reconciliation: true

  - id: V
    directive: "Honor your father and mother"
    rule: "Unbroken Cryptographic Lineage & Parent Provenance"
    invariants:
      - require_lineage_fields: ["source", "ts", "batch_id", "parent_sha256"]
      - reject_orphan_records: true

  - id: VI
    directive: "Do not murder"
    rule: "Zero Silent Deletion or Destructive Overwrites (WORM)"
    invariants:
      - append_only_storage: true
      - forbid_in_place_overwrite: true
      - forbid_record_deletion: true
      - read_only_rootfs: true

  - id: VII
    directive: "Do not commit adultery"
    rule: "Strict Diode Isolation & Zero Outbound Exfiltration"
    invariants:
      - network_mode: "none"
      - zero_egress_sockets: true
      - isolate_staging_from_sealed_store: true

  - id: VIII
    directive: "Do not steal"
    rule: "Mandatory License, Copyright, and Ownership Compliance"
    invariants:
      - require_spdx_headers: true
      - block_unlicensed_code_or_data: true

  - id: IX
    directive: "Do not give false testimony"
    rule: "Cryptographic Truth, Strict Checksums, and Hash-Chained Audit Logs"
    invariants:
      - sha256_strict_check: true
      - deterministic_deduplication: true
      - tamper_evident_ledger: "/data/out/LEDGER.jsonl"
      - ledger_checksum_manifest: "/data/out/LEDGER.sha256"

  - id: X
    directive: "Do not covet"
    rule: "Least Privilege & Hard Resource Boundaries"
    invariants:
      - cap_drop: ["ALL"]
      - no_new_privileges: true
      - enforce_cpu_mem_pid_ulimits: true
      - forbid_cross_64batch_001.jsonl128batch_001.jsonl1734139200governance.adpbetty.io/v10services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  vault-ingest:
    image: python:3.12-slim
    container_name: adpbetty-vault-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    environment:
      - ADPBETTY_TRUST_ANCHOR_HEX=${ADPBETTY_TRUST_ANCHOR_HEX}
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./vault:/data/vault:rw
    command:
      - python3
      - /app/pipeline/adpbetty_vault_pipeline.py
      - --inbox-dir
      - /data/inbox
      - --vault-dir
      - /data/vault
1# Copyright (c) 2026 adpBetty Governance. All Rights Reserved.
# SPDX-License-Identifier: LicenseRef-Proprietary-Commercial
#!/usr/bin/env python3
"""adpBetty One-Way-In / No-Way-Out Investigative Global Data Vault Pipeline."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_YEARS = 999_000_000_000  # +/- 999 billion years
YEAR_BIAS = 1_000_000_000_000  # 10^12 offset so negative years sort positively
MAX_SUBYEAR_NS = 31_622_400_000_000_000  # Leap-year nanosecond upper bound

ALLOWED_SOURCES = frozenset({
    "node-1",
    "node-2",
    "canonical-diode",
    "global-news-feed",
    "regional-collector",
})

REQUIRED_FIELDS = frozenset({
    "record_id",
    "batch_id",
    "source",
    "identity_proof",
    "epoch_year",
    "subyear_ns",
    "parent_sha256",
    "payload",
})


class PolicyViolationError(RuntimeError):
    """Raised on any DecaloguePlatformPolicy invariant breach (fail-closed)."""


@dataclass(frozen=True)
class TimelineCoord:
    epoch_year: int
    subyear_ns: int
    stratum: str
    sortable_hex: str


def encode_deep_time(epoch_year: int, subyear_ns: int) -> TimelineCoord:
    """Map an event across +/- 999 billion years into a 128-bit sortable key."""
    if not (-MAX_YEARS <= epoch_year <= MAX_YEARS):
        raise PolicyViolationError(f"epoch_year out of +/-999B range: {epoch_year}")
    if not (0 <= subyear_ns < MAX_SUBYEAR_NS):
        raise PolicyViolationError(f"subyear_ns out of bounds: {subyear_ns}")

    if epoch_year < -10_000_000:
        stratum = "S0_COSMIC_DEEP"
    elif epoch_year < 1970:
        stratum = "S1_PALEO_HISTORIC"
    elif epoch_year <= 2260:
        stratum = "S2_MODERN_LIVE"
    else:
        stratum = "S3_DEEP_FUTURE"

    biased_year = epoch_year + YEAR_BIAS
    packed = (biased_year << 64) | subyear_ns
    return TimelineCoord(
        epoch_year=epoch_year,
        subyear_ns=subyear_ns,
        stratum=stratum,
        sortable_hex=f"{packed:032x}",
    )


def assert_no_symlinks(path: Path, root: Path) -> None:
    """Commandment II: Deny symlinks BEFORE resolving paths."""
    current = root
    if current.is_symlink():
        raise PolicyViolationError(f"Symlink forbidden at root: {current}")
    rel = path.relative_to(root)
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise PolicyViolationError(f"Symlink forbidden: {current}")


def verify_identity_proof(record: dict[str, Any], trust_anchor_key: bytes) -> str:
    """Commandment III & IX: Verify cryptographic identity proof over canonical fields."""
    source = record["source"]
    if source not in ALLOWED_SOURCES:
        raise PolicyViolationError(f"Untrusted source rejected: {source}")

    proof = record["identity_proof"]
    if not isinstance(proof, dict) or proof.get("alg") != "HMAC-SHA256":
        raise PolicyViolationError("Unsupported or missing identity_proof algorithm")

    canonical_claim = json.dumps(
        {
            "record_id": record["record_id"],
            "batch_id": record["batch_id"],
            "source": source,
            "signer_id": proof.get("signer_id", ""),
            "epoch_year": record["epoch_year"],
            "subyear_ns": record["subyear_ns"],
            "parent_sha256": record["parent_sha256"],
            "payload": record["payload"],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    expected_sig = hmac.new(trust_anchor_key, canonical_claim, hashlib.sha256).hexdigest()
    provided_sig = str(proof.get("sig", ""))
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise PolicyViolationError(f"Identity proof signature mismatch for {record['record_id']}")

    return hashlib.sha256(canonical_claim).hexdigest()


def merkle_root_sha256(leaf_hashes: list[str]) -> str:
    """RFC 9162 domain-separated binary Merkle tree root."""
    if not leaf_hashes:
        return hashlib.sha256(b"").hexdigest()

    level = [
        hashlib.sha256(b"\x00" + bytes.fromhex(h)).digest()
        for h in leaf_hashes
    ]
    while len(level) > 1:
        next_level: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            next_level.append(hashlib.sha256(b"\x01" + left + right).digest())
        level = next_level
    return level[0].hex()


def seal_worm_file(target: Path, content: str) -> str:
    """Commandment VI: Write once and lock read-only (0440); never overwrite."""
    if target.exists():
        raise PolicyViolationError(f"WORM violation: target already exists: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "x", encoding="utf-8") as fh:
        fh.write(content)
    os.chmod(target, stat.S_IRUSR | stat.S_IRGRP)  # 0440
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def run_pipeline(inbox_dir: Path, vault_dir: Path, trust_anchor_key: bytes) -> None:
    # Commandment IV: Check Sabbath Quiescence lockfile before touching data
    if (inbox_dir / ".SABBATH_QUIESCE").exists():
        raise PolicyViolationError("Quiescence window active (.SABBATH_QUIESCE); ingest halted.")

    manifest_path = inbox_dir / "MANIFEST.sha256"
    assert_no_symlinks(manifest_path, inbox_dir)
    if not manifest_path.is_file():
        raise PolicyViolationError("Missing single manifest authority: MANIFEST.sha256")

    seen_hashes: set[str] = set()
    ledger_path = vault_dir / "LEDGER.jsonl"
    prev_ledger_hash = "0" * 64

    if ledger_path.exists():
        with open(ledger_path, "r", encoding="utf-8") as existing:
            for line in existing:
                if line.strip():
                    entry = json.loads(line)
                    seen_hashes.add(entry["record_sha256"])
                    prev_ledger_hash = entry["chain_sha256"]

    new_entries: list[dict[str, Any]] = []
    leaf_hashes: list[str] = []

    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        expected_hash, rel_name = line.strip().split(maxsplit=1)
        rel_name = rel_name.lstrip("*")
        batch_file = inbox_dir / rel_name
        assert_no_symlinks(batch_file, inbox_dir)

        raw_bytes = batch_file.read_bytes()
        actual_hash = hashlib.sha256(raw_bytes).hexdigest()
        if not hmac.compare_digest(expected_hash, actual_hash):
            raise PolicyViolationError(f"Manifest SHA-256 mismatch on {rel_name}")

        for raw_line in raw_bytes.decode("utf-8").splitlines():
            if not raw_line.strip():
                continue
            record = json.loads(raw_line)
            missing = REQUIRED_FIELDS - record.keys()
            if missing:
                raise PolicyViolationError(f"Missing lineage/identity fields: {sorted(missing)}")

            record_sha256 = verify_identity_proof(record, trust_anchor_key)
            if record_sha256 in seen_hashes:
                continue  # Deterministic deduplication

            coord = encode_deep_time(int(record["epoch_year"]), int(record["subyear_ns"]))
            chain_material = f"{prev_ledger_hash}:{record_sha256}:{coord.sortable_hex}".encode("utf-8")
            chain_sha256 = hashlib.sha256(chain_material).hexdigest()

            sealed_entry = {
                "record_id": record["record_id"],
                "batch_id": record["batch_id"],
                "source": record["source"],
                "parent_sha256": record["parent_sha256"],
                "record_sha256": record_sha256,
                "prev_chain_sha256": prev_ledger_hash,
                "chain_sha256": chain_sha256,
                "timeline": {
                    "epoch_year": coord.epoch_year,
                    "subyear_ns": coord.subyear_ns,
                    "stratum": coord.stratum,
                    "sortable_hex": coord.sortable_hex,
                },
                "payload": record["payload"],
            }
            new_entries.append(sealed_entry)
            leaf_hashes.append(chain_sha256)
            seen_hashes.add(record_sha256)
            prev_ledger_hash = chain_sha256

    if not new_entries:
        print("[OK] Zero new unique records to seal.")
        return

    batch_merkle_root = merkle_root_sha256(leaf_hashes)
    shard_id = batch_merkle_root[:16]
    shard_path = vault_dir / "shards" / f"vault_shard_{shard_id}.jsonl"
    shard_body = "".join(json.dumps(e, sort_keys=True) + "\n" for e in new_entries)
    shard_sha256 = seal_worm_file(shard_path, shard_body)

    # Append to master hash-chained ledger and refresh LEDGER.sha256
    with open(ledger_path, "a", encoding="utf-8") as ledger_fh:
        ledger_fh.write(shard_body)

    ledger_digest = hashlib.sha256(ledger_path.read_bytes()).hexdigest()
    (vault_dir / "LEDGER.sha256").write_text(f"{ledger_digest}  LEDGER.jsonl\n", encoding="utf-8")

    sth_path = vault_dir / "merkle" / f"STH_{shard_id}.json"
    sth_doc = json.dumps(
        {
            "merkle_root_sha256": batch_merkle_root,
            "leaf_count": len(leaf_hashes),
            "shard_file": shard_path.name,
            "shard_sha256": shard_sha256,
            "head_chain_sha256": prev_ledger_hash,
        },
        indent=2,
        sort_keys=True,
    ) + "\n"
    seal_worm_file(sth_path, sth_doc)
    print(f"[SEALED] {len(new_entries)} records -> shard={shard_path.name} merkle_root={batch_merkle_root}")


def main() -> int:
    parser = argparse.ArgumentParser(description="adpBetty Global Data Vault Ingestion")
    parser.add_argument("--inbox-dir", type=Path, required=True)
    parser.add_argument("--vault-dir", type=Path, required=True)
    args = parser.parse_args()

    key_hex = os.environ.get("ADPBETTY_TRUST_ANCHOR_HEX", "")
    if len(key_hex) < 64:
        print("[FAIL-CLOSED] Missing 256-bit ADPBETTY_TRUST_ANCHOR_HEX", file=sys.stderr)
        return 2

    try:
        run_pipeline(args.inbox_dir, args.vault_dir, bytes.fromhex(key_hex))
    except PolicyViolationError as exc:
        print(f"[FAIL-CLOSED] Policy violation: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
3.1# Copyright (c) 2026 adpBetty Governance. All Rights Reserved.
# SPDX-License-Identifier: LicenseRef-Proprietary-Commercial
#!/usr/bin/env python3
"""adpBetty One-Way-In / No-Way-Out Investigative Global Data Vault Pipeline."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_YEARS = 999_000_000_000  # +/- 999 billion years
YEAR_BIAS = 1_000_000_000_000  # 10^12 offset so negative years sort positively
MAX_SUBYEAR_NS = 31_622_400_000_000_000  # Leap-year nanosecond upper bound

ALLOWED_SOURCES = frozenset({
    "node-1",
    "node-2",
    "canonical-diode",
    "global-news-feed",
    "regional-collector",
})

REQUIRED_FIELDS = frozenset({
    "record_id",
    "batch_id",
    "source",
    "identity_proof",
    "epoch_year",
    "subyear_ns",
    "parent_sha256",
    "payload",
})


class PolicyViolationError(RuntimeError):
    """Raised on any DecaloguePlatformPolicy invariant breach (fail-closed)."""


@dataclass(frozen=True)
class TimelineCoord:
    epoch_year: int
    subyear_ns: int
    stratum: str
    sortable_hex: str


def encode_deep_time(epoch_year: int, subyear_ns: int) -> TimelineCoord:
    """Map an event across +/- 999 billion years into a 128-bit sortable key."""
    if not (-MAX_YEARS <= epoch_year <= MAX_YEARS):
        raise PolicyViolationError(f"epoch_year out of +/-999B range: {epoch_year}")
    if not (0 <= subyear_ns < MAX_SUBYEAR_NS):
        raise PolicyViolationError(f"subyear_ns out of bounds: {subyear_ns}")

    if epoch_year < -10_000_000:
        stratum = "S0_COSMIC_DEEP"
    elif epoch_year < 1970:
        stratum = "S1_PALEO_HISTORIC"
    elif epoch_year <= 2260:
        stratum = "S2_MODERN_LIVE"
    else:
        stratum = "S3_DEEP_FUTURE"

    biased_year = epoch_year + YEAR_BIAS
    packed = (biased_year << 64) | subyear_ns
    return TimelineCoord(
        epoch_year=epoch_year,
        subyear_ns=subyear_ns,
        stratum=stratum,
        sortable_hex=f"{packed:032x}",
    )


def assert_no_symlinks(path: Path, root: Path) -> None:
    """Commandment II: Deny symlinks BEFORE resolving paths."""
    current = root
    if current.is_symlink():
        raise PolicyViolationError(f"Symlink forbidden at root: {current}")
    rel = path.relative_to(root)
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise PolicyViolationError(f"Symlink forbidden: {current}")


def verify_identity_proof(record: dict[str, Any], trust_anchor_key: bytes) -> str:
    """Commandment III & IX: Verify cryptographic identity proof over canonical fields."""
    source = record["source"]
    if source not in ALLOWED_SOURCES:
        raise PolicyViolationError(f"Untrusted source rejected: {source}")

    proof = record["identity_proof"]
    if not isinstance(proof, dict) or proof.get("alg") != "HMAC-SHA256":
        raise PolicyViolationError("Unsupported or missing identity_proof algorithm")

    canonical_claim = json.dumps(
        {
            "record_id": record["record_id"],
            "batch_id": record["batch_id"],
            "source": source,
            "signer_id": proof.get("signer_id", ""),
            "epoch_year": record["epoch_year"],
            "subyear_ns": record["subyear_ns"],
            "parent_sha256": record["parent_sha256"],
            "payload": record["payload"],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    expected_sig = hmac.new(trust_anchor_key, canonical_claim, hashlib.sha256).hexdigest()
    provided_sig = str(proof.get("sig", ""))
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise PolicyViolationError(f"Identity proof signature mismatch for {record['record_id']}")

    return hashlib.sha256(canonical_claim).hexdigest()


def merkle_root_sha256(leaf_hashes: list[str]) -> str:
    """RFC 9162 domain-separated binary Merkle tree root."""
    if not leaf_hashes:
        return hashlib.sha256(b"").hexdigest()

    level = [
        hashlib.sha256(b"\x00" + bytes.fromhex(h)).digest()
        for h in leaf_hashes
    ]
    while len(level) > 1:
        next_level: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            next_level.append(hashlib.sha256(b"\x01" + left + right).digest())
        level = next_level
    return level[0].hex()


def seal_worm_file(target: Path, content: str) -> str:
    """Commandment VI: Write once and lock read-only (0440); never overwrite."""
    if target.exists():
        raise PolicyViolationError(f"WORM violation: target already exists: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "x", encoding="utf-8") as fh:
        fh.write(content)
    os.chmod(target, stat.S_IRUSR | stat.S_IRGRP)  # 0440
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def run_pipeline(inbox_dir: Path, vault_dir: Path, trust_anchor_key: bytes) -> None:
    # Commandment IV: Check Sabbath Quiescence lockfile before touching data
    if (inbox_dir / ".SABBATH_QUIESCE").exists():
        raise PolicyViolationError("Quiescence window active (.SABBATH_QUIESCE); ingest halted.")

    manifest_path = inbox_dir / "MANIFEST.sha256"
    assert_no_symlinks(manifest_path, inbox_dir)
    if not manifest_path.is_file():
        raise PolicyViolationError("Missing single manifest authority: MANIFEST.sha256")

    seen_hashes: set[str] = set()
    ledger_path = vault_dir / "LEDGER.jsonl"
    prev_ledger_hash = "0" * 64

    if ledger_path.exists():
        with open(ledger_path, "r", encoding="utf-8") as existing:
            for line in existing:
                if line.strip():
                    entry = json.loads(line)
                    seen_hashes.add(entry["record_sha256"])
                    prev_ledger_hash = entry["chain_sha256"]

    new_entries: list[dict[str, Any]] = []
    leaf_hashes: list[str] = []

    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        expected_hash, rel_name = line.strip().split(maxsplit=1)
        rel_name = rel_name.lstrip("*")
        batch_file = inbox_dir / rel_name
        assert_no_symlinks(batch_file, inbox_dir)

        raw_bytes = batch_file.read_bytes()
        actual_hash = hashlib.sha256(raw_bytes).hexdigest()
        if not hmac.compare_digest(expected_hash, actual_hash):
            raise PolicyViolationError(f"Manifest SHA-256 mismatch on {rel_name}")

        for raw_line in raw_bytes.decode("utf-8").splitlines():
            if not raw_line.strip():
                continue
            record = json.loads(raw_line)
            missing = REQUIRED_FIELDS - record.keys()
            if missing:
                raise PolicyViolationError(f"Missing lineage/identity fields: {sorted(missing)}")

            record_sha256 = verify_identity_proof(record, trust_anchor_key)
            if record_sha256 in seen_hashes:
                continue  # Deterministic deduplication

            coord = encode_deep_time(int(record["epoch_year"]), int(record["subyear_ns"]))
            chain_material = f"{prev_ledger_hash}:{record_sha256}:{coord.sortable_hex}".encode("utf-8")
            chain_sha256 = hashlib.sha256(chain_material).hexdigest()

            sealed_entry = {
                "record_id": record["record_id"],
                "batch_id": record["batch_id"],
                "source": record["source"],
                "parent_sha256": record["parent_sha256"],
                "record_sha256": record_sha256,
                "prev_chain_sha256": prev_ledger_hash,
                "chain_sha256": chain_sha256,
                "timeline": {
                    "epoch_year": coord.epoch_year,
                    "subyear_ns": coord.subyear_ns,
                    "stratum": coord.stratum,
                    "sortable_hex": coord.sortable_hex,
                },
                "payload": record["payload"],
            }
            new_entries.append(sealed_entry)
            leaf_hashes.append(chain_sha256)
            seen_hashes.add(record_sha256)
            prev_ledger_hash = chain_sha256

    if not new_entries:
        print("[OK] Zero new unique records to seal.")
        return

    batch_merkle_root = merkle_root_sha256(leaf_hashes)
    shard_id = batch_merkle_root[:16]
    shard_path = vault_dir / "shards" / f"vault_shard_{shard_id}.jsonl"
    shard_body = "".join(json.dumps(e, sort_keys=True) + "\n" for e in new_entries)
    shard_sha256 = seal_worm_file(shard_path, shard_body)

    # Append to master hash-chained ledger and refresh LEDGER.sha256
    with open(ledger_path, "a", encoding="utf-8") as ledger_fh:
        ledger_fh.write(shard_body)

    ledger_digest = hashlib.sha256(ledger_path.read_bytes()).hexdigest()
    (vault_dir / "LEDGER.sha256").write_text(f"{ledger_digest}  LEDGER.jsonl\n", encoding="utf-8")

    sth_path = vault_dir / "merkle" / f"STH_{shard_id}.json"
    sth_doc = json.dumps(
        {
            "merkle_root_sha256": batch_merkle_root,
            "leaf_count": len(leaf_hashes),
            "shard_file": shard_path.name,
            "shard_sha256": shard_sha256,
            "head_chain_sha256": prev_ledger_hash,
        },
        indent=2,
        sort_keys=True,
    ) + "\n"
    seal_worm_file(sth_path, sth_doc)
    print(f"[SEALED] {len(new_entries)} records -> shard={shard_path.name} merkle_root={batch_merkle_root}")


def main() -> int:
    parser = argparse.ArgumentParser(description="adpBetty Global Data Vault Ingestion")
    parser.add_argument("--inbox-dir", type=Path, required=True)
    parser.add_argument("--vault-dir", type=Path, required=True)
    args = parser.parse_args()

    key_hex = os.environ.get("ADPBETTY_TRUST_ANCHOR_HEX", "")
    if len(key_hex) < 64:
        print("[FAIL-CLOSED] Missing 256-bit ADPBETTY_TRUST_ANCHOR_HEX", file=sys.stderr)
        return 2

    try:
        run_pipeline(args.inbox_dir, args.vault_dir, bytes.fromhex(key_hex))
    except PolicyViolationError as exc:
        print(f"[FAIL-CLOSED] Policy violation: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
2026# Copyright (c) 2026 adpBetty Governance. All Rights Reserved.
# SPDX-License-Identifier: LicenseRef-Proprietary-Commercial
#!/usr/bin/env python3
"""adpBetty One-Way-In / No-Way-Out Investigative Global Data Vault Pipeline."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_YEARS = 999_000_000_000  # +/- 999 billion years
YEAR_BIAS = 1_000_000_000_000  # 10^12 offset so negative years sort positively
MAX_SUBYEAR_NS = 31_622_400_000_000_000  # Leap-year nanosecond upper bound

ALLOWED_SOURCES = frozenset({
    "node-1",
    "node-2",
    "canonical-diode",
    "global-news-feed",
    "regional-collector",
})

REQUIRED_FIELDS = frozenset({
    "record_id",
    "batch_id",
    "source",
    "identity_proof",
    "epoch_year",
    "subyear_ns",
    "parent_sha256",
    "payload",
})


class PolicyViolationError(RuntimeError):
    """Raised on any DecaloguePlatformPolicy invariant breach (fail-closed)."""


@dataclass(frozen=True)
class TimelineCoord:
    epoch_year: int
    subyear_ns: int
    stratum: str
    sortable_hex: str


def encode_deep_time(epoch_year: int, subyear_ns: int) -> TimelineCoord:
    """Map an event across +/- 999 billion years into a 128-bit sortable key."""
    if not (-MAX_YEARS <= epoch_year <= MAX_YEARS):
        raise PolicyViolationError(f"epoch_year out of +/-999B range: {epoch_year}")
    if not (0 <= subyear_ns < MAX_SUBYEAR_NS):
        raise PolicyViolationError(f"subyear_ns out of bounds: {subyear_ns}")

    if epoch_year < -10_000_000:
        stratum = "S0_COSMIC_DEEP"
    elif epoch_year < 1970:
        stratum = "S1_PALEO_HISTORIC"
    elif epoch_year <= 2260:
        stratum = "S2_MODERN_LIVE"
    else:
        stratum = "S3_DEEP_FUTURE"

    biased_year = epoch_year + YEAR_BIAS
    packed = (biased_year << 64) | subyear_ns
    return TimelineCoord(
        epoch_year=epoch_year,
        subyear_ns=subyear_ns,
        stratum=stratum,
        sortable_hex=f"{packed:032x}",
    )


def assert_no_symlinks(path: Path, root: Path) -> None:
    """Commandment II: Deny symlinks BEFORE resolving paths."""
    current = root
    if current.is_symlink():
        raise PolicyViolationError(f"Symlink forbidden at root: {current}")
    rel = path.relative_to(root)
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise PolicyViolationError(f"Symlink forbidden: {current}")


def verify_identity_proof(record: dict[str, Any], trust_anchor_key: bytes) -> str:
    """Commandment III & IX: Verify cryptographic identity proof over canonical fields."""
    source = record["source"]
    if source not in ALLOWED_SOURCES:
        raise PolicyViolationError(f"Untrusted source rejected: {source}")

    proof = record["identity_proof"]
    if not isinstance(proof, dict) or proof.get("alg") != "HMAC-SHA256":
        raise PolicyViolationError("Unsupported or missing identity_proof algorithm")

    canonical_claim = json.dumps(
        {
            "record_id": record["record_id"],
            "batch_id": record["batch_id"],
            "source": source,
            "signer_id": proof.get("signer_id", ""),
            "epoch_year": record["epoch_year"],
            "subyear_ns": record["subyear_ns"],
            "parent_sha256": record["parent_sha256"],
            "payload": record["payload"],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    expected_sig = hmac.new(trust_anchor_key, canonical_claim, hashlib.sha256).hexdigest()
    provided_sig = str(proof.get("sig", ""))
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise PolicyViolationError(f"Identity proof signature mismatch for {record['record_id']}")

    return hashlib.sha256(canonical_claim).hexdigest()


def merkle_root_sha256(leaf_hashes: list[str]) -> str:
    """RFC 9162 domain-separated binary Merkle tree root."""
    if not leaf_hashes:
        return hashlib.sha256(b"").hexdigest()

    level = [
        hashlib.sha256(b"\x00" + bytes.fromhex(h)).digest()
        for h in leaf_hashes
    ]
    while len(level) > 1:
        next_level: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            next_level.append(hashlib.sha256(b"\x01" + left + right).digest())
        level = next_level
    return level[0].hex()


def seal_worm_file(target: Path, content: str) -> str:
    """Commandment VI: Write once and lock read-only (0440); never overwrite."""
    if target.exists():
        raise PolicyViolationError(f"WORM violation: target already exists: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "x", encoding="utf-8") as fh:
        fh.write(content)
    os.chmod(target, stat.S_IRUSR | stat.S_IRGRP)  # 0440
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def run_pipeline(inbox_dir: Path, vault_dir: Path, trust_anchor_key: bytes) -> None:
    # Commandment IV: Check Sabbath Quiescence lockfile before touching data
    if (inbox_dir / ".SABBATH_QUIESCE").exists():
        raise PolicyViolationError("Quiescence window active (.SABBATH_QUIESCE); ingest halted.")

    manifest_path = inbox_dir / "MANIFEST.sha256"
    assert_no_symlinks(manifest_path, inbox_dir)
    if not manifest_path.is_file():
        raise PolicyViolationError("Missing single manifest authority: MANIFEST.sha256")

    seen_hashes: set[str] = set()
    ledger_path = vault_dir / "LEDGER.jsonl"
    prev_ledger_hash = "0" * 64

    if ledger_path.exists():
        with open(ledger_path, "r", encoding="utf-8") as existing:
            for line in existing:
                if line.strip():
                    entry = json.loads(line)
                    seen_hashes.add(entry["record_sha256"])
                    prev_ledger_hash = entry["chain_sha256"]

    new_entries: list[dict[str, Any]] = []
    leaf_hashes: list[str] = []

    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        expected_hash, rel_name = line.strip().split(maxsplit=1)
        rel_name = rel_name.lstrip("*")
        batch_file = inbox_dir / rel_name
        assert_no_symlinks(batch_file, inbox_dir)

        raw_bytes = batch_file.read_bytes()
        actual_hash = hashlib.sha256(raw_bytes).hexdigest()
        if not hmac.compare_digest(expected_hash, actual_hash):
            raise PolicyViolationError(f"Manifest SHA-256 mismatch on {rel_name}")

        for raw_line in raw_bytes.decode("utf-8").splitlines():
            if not raw_line.strip():
                continue
            record = json.loads(raw_line)
            missing = REQUIRED_FIELDS - record.keys()
            if missing:
                raise PolicyViolationError(f"Missing lineage/identity fields: {sorted(missing)}")

            record_sha256 = verify_identity_proof(record, trust_anchor_key)
            if record_sha256 in seen_hashes:
                continue  # Deterministic deduplication

            coord = encode_deep_time(int(record["epoch_year"]), int(record["subyear_ns"]))
            chain_material = f"{prev_ledger_hash}:{record_sha256}:{coord.sortable_hex}".encode("utf-8")
            chain_sha256 = hashlib.sha256(chain_material).hexdigest()

            sealed_entry = {
                "record_id": record["record_id"],
                "batch_id": record["batch_id"],
                "source": record["source"],
                "parent_sha256": record["parent_sha256"],
                "record_sha256": record_sha256,
                "prev_chain_sha256": prev_ledger_hash,
                "chain_sha256": chain_sha256,
                "timeline": {
                    "epoch_year": coord.epoch_year,
                    "subyear_ns": coord.subyear_ns,
                    "stratum": coord.stratum,
                    "sortable_hex": coord.sortable_hex,
                },
                "payload": record["payload"],
            }
            new_entries.append(sealed_entry)
            leaf_hashes.append(chain_sha256)
            seen_hashes.add(record_sha256)
            prev_ledger_hash = chain_sha256

    if not new_entries:
        print("[OK] Zero new unique records to seal.")
        return

    batch_merkle_root = merkle_root_sha256(leaf_hashes)
    shard_id = batch_merkle_root[:16]
    shard_path = vault_dir / "shards" / f"vault_shard_{shard_id}.jsonl"
    shard_body = "".join(json.dumps(e, sort_keys=True) + "\n" for e in new_entries)
    shard_sha256 = seal_worm_file(shard_path, shard_body)

    # Append to master hash-chained ledger and refresh LEDGER.sha256
    with open(ledger_path, "a", encoding="utf-8") as ledger_fh:
        ledger_fh.write(shard_body)

    ledger_digest = hashlib.sha256(ledger_path.read_bytes()).hexdigest()
    (vault_dir / "LEDGER.sha256").write_text(f"{ledger_digest}  LEDGER.jsonl\n", encoding="utf-8")

    sth_path = vault_dir / "merkle" / f"STH_{shard_id}.json"
    sth_doc = json.dumps(
        {
            "merkle_root_sha256": batch_merkle_root,
            "leaf_count": len(leaf_hashes),
            "shard_file": shard_path.name,
            "shard_sha256": shard_sha256,
            "head_chain_sha256": prev_ledger_hash,
        },
        indent=2,
        sort_keys=True,
    ) + "\n"
    seal_worm_file(sth_path, sth_doc)
    print(f"[SEALED] {len(new_entries)} records -> shard={shard_path.name} merkle_root={batch_merkle_root}")


def main() -> int:
    parser = argparse.ArgumentParser(description="adpBetty Global Data Vault Ingestion")
    parser.add_argument("--inbox-dir", type=Path, required=True)
    parser.add_argument("--vault-dir", type=Path, required=True)
    args = parser.parse_args()

    key_hex = os.environ.get("ADPBETTY_TRUST_ANCHOR_HEX", "")
    if len(key_hex) < 64:
        print("[FAIL-CLOSED] Missing 256-bit ADPBETTY_TRUST_ANCHOR_HEX", file=sys.stderr)
        return 2

    try:
        run_pipeline(args.inbox_dir, args.vault_dir, bytes.fromhex(key_hex))
    except PolicyViolationError as exc:
        print(f"[FAIL-CLOSED] Policy violation: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
2https://www.facebook.com/share/18qBNKrWXi/Restrict2https://www.facebook.com/share/18qBNKrWXi/Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
apiVersion: governance.adpbetty.io/v1
kind: DecaloguePlatformPolicy
metadata:
  name: adpbetty-master-protection-global-pipeline
  namespace: adpbetty-diode-core
  enforcement: FAIL_CLOSED
  egress_mode: NO_WAY_OUT
  ingress_mode: ONE_WAY_IN

identity_and_conduct_rules:
  no_corruption_or_bribery: true
  no_lying_or_fabricated_telemetry: true
  no_extortion_or_coercive_holds: true
  no_unauthorized_copying_or_ip_theft: true
  no_cheating_or_policy_bypass: true
  no_gossip_or_unverified_rumor_propagation: true

global_pipeline_sources:
  allowlisted_sources:
    - "node-1"
    - "node-2"
    - "canonical-diode"
    - "global-news-feed"
    - "regional-collector"
  require_signed_feed_manifest: true
  require_source_and_collector_attestation: true

commandments:
  - id: I
    directive: "No other gods"
    rule: "Single Root of Trust & Canonical Control Plane"
    invariants:
      - single_manifest_authority: "/data/inbox/MANIFEST.sha256"
      - reject_external_control_planes: true
      - require_canonical_trust_anchor: true

  - id: II
    directive: "No carved images or idols"
    rule: "No Unpinned Images, Symlinks, or Shadow Clones"
    invariants:
      - deny_symlinks_before_resolve: true
      - require_digest_pinned_images: true
      - deny_shadow_pipelines: true

  - id: III
    directive: "Do not misuse God's name"
    rule: "Strict Provenance, Namespace, and Identity Attestation"
    invariants:
      - enforce_allowlisted_sources:
          - "node-1"
          - "node-2"
          - "canonical-diode"
          - "global-news-feed"
          - "regional-collector"
      - deny_spoofed_identity_headers: true
      - bind_runtime_uid_gid: "65534:65534"

  - id: IV
    directive: "Keep the Sabbath holy"
    rule: "Deterministic Quiescence, Reconciliation, and Audit Windows"
    invariants:
      - quiesce_lockfile: "/data/inbox/.SABBATH_QUIESCE"
      - halt_ingest_during_quiescence: true
      - require_periodic_baseline_reconciliation: true

  - id: V
    directive: "Honor your father and mother"
    rule: "Unbroken Cryptographic Lineage & Parent Provenance"
    invariants:
      - require_lineage_fields: ["source", "ts", "batch_id", "parent_sha256"]
      - reject_orphan_records: true

  - id: VI
    directive: "Do not murder"
    rule: "Zero Silent Deletion or Destructive Overwrites (WORM)"
    invariants:
      - append_only_storage: true
      - forbid_in_place_overwrite: true
      - forbid_record_deletion: true
      - read_only_rootfs: true

  - id: VII
    directive: "Do not commit adultery"
    rule: "Strict Diode Isolation & Zero Outbound Exfiltration"
    invariants:
      - network_mode: "none"
      - zero_egress_sockets: true
      - isolate_staging_from_sealed_store: true

  - id: VIII
    directive: "Do not steal"
    rule: "Mandatory License, Copyright, and Ownership Compliance"
    invariants:
      - require_spdx_headers: true
      - block_unlicensed_code_or_data: true

  - id: IX
    directive: "Do not give false testimony"
    rule: "Cryptographic Truth, Strict Checksums, and Hash-Chained Audit Logs"
    invariants:
      - sha256_strict_check: true
      - deterministic_deduplication: true
      - tamper_evident_ledger: "/data/out/LEDGER.jsonl"
      - ledger_checksum_manifest: "/data/out/LEDGER.sha256"

  - id: X
    directive: "Do not covet"
    rule: "Least Privilege & Hard Resource Boundaries"
    invariants:
      - cap_drop: ["ALL"]
      - no_new_privileges: true
      - enforce_cpu_mem_pid_ulimits: true
      - forbid_cross_tenant_reads: true
https://play.google.com/store/a2Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
apiVersion: governance.adpbetty.io/v1
kind: DecaloguePlatformPolicy
metadata:
  name: adpbetty-master-protection-global-pipeline
  namespace: adpbetty-diode-core
  enforcement: FAIL_CLOSED
  egress_mode: NO_WAY_OUT
  ingress_mode: ONE_WAY_IN

identity_and_conduct_rules:
  no_corruption_or_bribery: true
  no_lying_or_fabricated_telemetry: true
  no_extortion_or_coercive_holds: true
  no_unauthorized_copying_or_ip_theft: true
  no_cheating_or_policy_bypass: true
  no_gossip_or_unverified_rumor_propagation: true

global_pipeline_sources:
  allowlisted_sources:
    - "node-1"
    - "node-2"
    - "canonical-diode"
    - "global-news-feed"
    - "regional-collector"
  require_signed_feed_manifest: true
  require_source_and_collector_attestation: true

commandments:
  - id: I
    directive: "No other gods"
    rule: "Single Root of Trust & Canonical Control Plane"
    invariants:
      - single_manifest_authority: "/data/inbox/MANIFEST.sha256"
      - reject_external_control_planes: true
      - require_canonical_trust_anchor: true

  - id: II
    directive: "No carved images or idols"
    rule: "No Unpinned Images, Symlinks, or Shadow Clones"
    invariants:
      - deny_symlinks_before_resolve: true
      - require_digest_pinned_images: true
      - deny_shadow_pipelines: true

  - id: III
    directive: "Do not misuse God's name"
    rule: "Strict Provenance, Namespace, and Identity Attestation"
    invariants:
      - enforce_allowlisted_sources:
          - "node-1"
          - "node-2"
          - "canonical-diode"
          - "global-news-feed"
          - "regional-collector"
      - deny_spoofed_identity_headers: true
      - bind_runtime_uid_gid: "65534:65534"

  - id: IV
    directive: "Keep the Sabbath holy"
    rule: "Deterministic Quiescence, Reconciliation, and Audit Windows"
    invariants:
      - quiesce_lockfile: "/data/inbox/.SABBATH_QUIESCE"
      - halt_ingest_during_quiescence: true
      - require_periodic_baseline_reconciliation: true

  - id: V
    directive: "Honor your father and mother"
    rule: "Unbroken Cryptographic Lineage & Parent Provenance"
    invariants:
      - require_lineage_fields: ["source", "ts", "batch_id", "parent_sha256"]
      - reject_orphan_records: true

  - id: VI
    directive: "Do not murder"
    rule: "Zero Silent Deletion or Destructive Overwrites (WORM)"
    invariants:
      - append_only_storage: true
      - forbid_in_place_overwrite: true
      - forbid_record_deletion: true
      - read_only_rootfs: true

  - id: VII
    directive: "Do not commit adultery"
    rule: "Strict Diode Isolation & Zero Outbound Exfiltration"
    invariants:
      - network_mode: "none"
      - zero_egress_sockets: true
      - isolate_staging_from_sealed_store: true

  - id: VIII
    directive: "Do not steal"
    rule: "Mandatory License, Copyright, and Ownership Compliance"
    invariants:
      - require_spdx_headers: true
      - block_unlicensed_code_or_data: true

  - id: IX
    directive: "Do not give false testimony"
    rule: "Cryptographic Truth, Strict Checksums, and Hash-Chained Audit Logs"
    invariants:
      - sha256_strict_check: true
      - deterministic_deduplication: true
      - tamper_evident_ledger: "/data/out/LEDGER.jsonl"
      - ledger_checksum_manifest: "/data/out/LEDGER.sha256"

  - id: X
    directive: "Do not covet"
    rule: "Least Privilege & Hard Resource Boundaries"
    invariants:
      - cap_drop: ["ALL"]
      - no_new_privileges: true
      - enforce_cpu_mem_pid_ulimits: true
      - forbid_cross_tenant_reads: true
https://play.google.com/store/apps/details?id=com.scopely.monopolygo#!/ushttps://www.facebook.com/share/18qBNKrWXi/[Unit]
Description=adpBetty One-Way-In No-Way-Out Decalogue Ingestion Engine
After=local-fs.target
ConditionPathExists=/srv/adpbetty/inbox/MANIFEST.sha256
ConditionPathExists=!/srv/adpbetty/inbox/.SABBATH_QUIESCE

[Service]
Type=oneshot
User=65534
Group=65534
PrivateNetwork=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
CPUQuota=100%
MemoryMax=512M
TasksMax=64
ReadOnlyPaths=/srv/adpbetty/inbox
ReadWritePaths=/srv/adpbetty/out
ExecStartPre=/usr/bin/sha256sum --strict --check /srv/adpbetty/inbox/MANIFEST.sha256
WorkingDirectory=/srv/adpbetty/inbox
ExecStart=/usr/bin/python3 /opt/adpbetty/ingest.py --input-dir /srv/adpbetty/inbox --out-dir /srv/adpbetty/out --tenant-id adpbetty-core

[Install]
WantedBy=multi-user.target
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: adpbetty-no-way-out
  namespace: adpbetty-diode-core
spec:
  podSelector:
    matchLabels:
      app: adpbetty-diode-ingest
  policyTypes:
    - Ingress
    - Egress
  ingress: []
  egress: []
---
apiVersion: v1
kind: Pod
metadata:
  name: adpbetty-diode-ingest
  namespace: adpbetty-diode-core
  labels:
    app: adpbetty-diode-ingest
spec:
  runtimeClassName: gvisor
  restartPolicy: Never
  automountServiceAccountToken: false
  hostNetwork: false
  hostPID: false
  hostIPC: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65534
    runAsGroup: 65534
    fsGroup: 65534
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: diode-engine
      image: ghcr.io/adpbetty/diode-ingest@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
      args:
        - "--input-dir=/data/inbox"
        - "--out-dir=/data/out"
        - "--tenant-id=adpbetty-core"
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop:
            - ALL
      resources:
        requests:
          cpu: "250m"
          memory: "256Mi"
        limits:
          cpu: "1000m"
          memory: "512Mi"
      volumeMounts:
        - name: inbox
          mountPath: /data/inbox
          readOnly: true
        - name: sealed-out
          mountPath: /data/out
          readOnly: false
  volumes:
    - name: inbox
      hostPath:
        path: /srv/adpbetty/inbox
        type: Directory
    - name: sealed-out
      hostPath:
        path: /srv/adpbetty/out
        type: Directory
#!/usr/bin/env python3
# Copyright (c) 2026 Robert Edward Evans / WK Precision Enterprise LLC
# SPDX-License-Identifier: LicenseRef-Proprietary-Commercial
"""Automated verification tests for DecaloguePlatformPolicy invariants (Commandments I–X)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from ingest import ingest_batches


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _valid_record(**overrides) -> dict:
    base = {
        "source": "global-news-feed",
        "ts": 1765742400,
        "batch_id": "batch-2026-12-14-001",
        "parent_sha256": "a" * 64,
        "spdx_license": "Apache-2.0",
        "tenant_id": "adpbetty-core",
        "headline": "Verified global telemetry event",
    }
    base.update(overrides)
    return base


def _stage_batch(inbox: Path, filename: str, records: list[dict]) -> str:
    payload = ("\n".join(json.dumps(r) for r in records) + "\n").encode("utf-8")
    target = inbox / filename
    target.write_bytes(payload)
    digest = _sha256(payload)
    (inbox / "MANIFEST.sha256").write_text(f"{digest}  {filename}\n", encoding="utf-8")
    return digest


def test_happy_path_seals_and_chains_ledger(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    out = tmp_path / "out"
    inbox.mkdir()
    out.mkdir()

    rec1 = _valid_record(headline="Event A")
    rec2 = _valid_record(headline="Event B")
    # Duplicate of rec1 should be deterministically skipped (Commandment IX)
    _stage_batch(inbox, "feed_01.jsonl", [rec1, rec2, rec1])

    rc = ingest_batches(inbox, out, "adpbetty-core")
    assert rc == 0

    tenant_out = out / "adpbetty-core"
    sealed = tenant_out / "feed_01.jsonl.sealed.jsonl"
    ledger = tenant_out / "LEDGER.jsonl"
    ledger_sha = tenant_out / "LEDGER.sha256"

    assert sealed.is_file()
    assert (sealed.stat().st_mode & 0o777) == 0o440
    lines = sealed.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2

    entry = json.loads(ledger.read_text(encoding="utf-8").splitlines()[0])
    assert entry["record_count"] == 2
    assert ledger_sha.read_text(encoding="utf-8").startswith(_sha256(ledger.read_bytes()))


def test_commandment_i_missing_manifest_fails_closed(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    out = tmp_path / "out"
    inbox.mkdir()
    out.mkdir()
    assert ingest_batches(inbox, out, "adpbetty-core") == 1


def test_commandment_ii_symlink_rejected_before_resolve(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    out = tmp_path / "out"
    inbox.mkdir()
    out.mkdir()

    real_file = inbox / "real.jsonl"
    payload = (json.dumps(_valid_record()) + "\n").encode("utf-8")
    real_file.write_bytes(payload)

    link_file = inbox / "alias.jsonl"
    link_file.symlink_to(real_file)
    (inbox / "MANIFEST.sha256").write_text(f"{_sha256(payload)}  alias.jsonl\n", encoding="utf-8")

    with pytest.raises(RuntimeError, match=r"VIOLATION \[II\]"):
        ingest_batches(inbox, out, "adpbetty-core")


def test_commandment_iii_disallowed_source_rejected(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    out = tmp_path / "out"
    inbox.mkdir()
    out.mkdir()
    _stage_batch(inbox, "bad_src.jsonl", [_valid_record(source="untrusted-scraper")])

    with pytest.raises(RuntimeError, match=r"VIOLATION \[III\]"):
        ingest_batches(inbox, out, "adpbetty-core")


def test_commandment_iv_sabbath_quiesce_halts_ingest(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    out = tmp_path / "out"
    inbox.mkdir()
    out.mkdir()
    _stage_batch(inbox, "feed.jsonl", [_valid_record()])
    (inbox / ".SABBATH_QUIESCE").touch()

    assert ingest_batches(inbox, out, "adpbetty-core") == 1


def test_commandment_v_missing_lineage_rejected(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    out = tmp_path / "out"
    inbox.mkdir()
    out.mkdir()
    _stage_batch(inbox, "orphan.jsonl", [_valid_record(parent_sha256="not-a-valid-sha256")])

    with pytest.raises(RuntimeError, match=r"VIOLATION \[V\]"):
        ingest_batches(inbox, out, "adpbetty-core")


def test_commandment_vi_worm_forbids_overwrite(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    out = tmp_path / "out"
    inbox.mkdir()
    out.mkdir()
    _stage_batch(inbox, "once.jsonl", [_valid_record()])

    assert ingest_batches(inbox, out, "adpbetty-core") == 0
    assert ingest_batches(inbox, out, "adpbetty-core") == 1


def test_commandment_viii_missing_spdx_rejected(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    out = tmp_path / "out"
    inbox.mkdir()
    out.mkdir()
    _stage_batch(inbox, "unlicensed.jsonl", [_valid_record(spdx_license="")])

    with pytest.raises(RuntimeError, match=r"VIOLATION \[VIII\]"):
        ingest_batches(inbox, out, "adpbetty-core")


def test_commandment_ix_tampered_batch_or_ledger_detected(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    out = tmp_path / "out"
    inbox.mkdir()
    out.mkdir()
    _stage_batch(inbox, "b1.jsonl", [_valid_record(headline="One")])
    assert ingest_batches(inbox, out, "adpbetty-core") == 0

    # Tamper with LEDGER.jsonl after sealing
    ledger = out / "adpbetty-core" / "LEDGER.jsonl"
    ledger.write_text(ledger.read_text(encoding="utf-8") + '{"tamper":true}\n', encoding="utf-8")

    _stage_batch(inbox, "b2.jsonl", [_valid_record(headline="Two")])
    with pytest.raises(RuntimeError, match=r"VIOLATION \[IX\]"):
        ingest_batches(inbox, out, "adpbetty-core")


def test_commandment_x_cross_tenant_record_rejected(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    out = tmp_path / "out"
    inbox.mkdir()
    out.mkdir()
    _stage_batch(inbox, "leak.jsonl", [_valid_record(tenant_id="other-tenant")])

    with pytest.raises(RuntimeError, match=r"VIOLATION \[X\]"):
        ingest_batches(inbox, out, "adpbetty-core")
#!/usr/bin/env python3
# Copyright (c) 2026 Robert Edward Evans / WK Precision Enterprise LLC
# SPDX-License-Identifier: LicenseRef-Proprietary-Commercial
"""One-way-in, no-way-out deterministic ingestion engine bound by the Ten Commandments."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})\s+\*?([^\s/][^\0\n]*)$")
TENANT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,62}$")
SPDX_ID_RE = re.compile(r"^[A-Za-z0-9.+-]+$")

ALLOWED_SOURCES = frozenset(
    {
        "node-1",
        "node-2",
        "canonical-diode",
        "global-news-feed",
        "regional-collector",
    }
)
GENESIS_HASH = "0" * 64


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def assert_no_symlinks_in_tree(base_dir: Path, rel_path: Path) -> None:
    """Commandment II: Reject symlinks on base_dir and every intermediate path component before resolve()."""
    if base_dir.is_symlink():
        raise RuntimeError(f"VIOLATION [II]: Base directory is a symlink: {base_dir}")
    current = base_dir
    for part in rel_path.parts:
        current = current / part
        if current.is_symlink():
            raise RuntimeError(f"VIOLATION [II]: Symlink detected in path: {current}")


def assert_no_way_out_egress() -> None:
    """Commandment VII: Verify outbound network egress is disabled at runtime."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.2)
        sock.connect(("192.0.2.1", 9))
        sock.close()
        raise RuntimeError("VIOLATION [VII]: Outbound network route exists; no-way-out invariant broken.")
    except OSError:
        pass


def verify_and_load_ledger(ledger_path: Path, ledger_sha_path: Path) -> tuple[str, set[str]]:
    """Commandment IX & VI: Verify LEDGER.sha256 and validate the append-only hash chain."""
    prev_chain_hash = GENESIS_HASH
    seen_record_hashes: set[str] = set()

    if ledger_path.is_symlink() or ledger_sha_path.is_symlink():
        raise RuntimeError("VIOLATION [II]: Ledger or ledger checksum file is a symlink.")

    if not ledger_path.exists():
        if ledger_sha_path.exists():
            raise RuntimeError("VIOLATION [IX]: LEDGER.sha256 exists without LEDGER.jsonl.")
        return prev_chain_hash, seen_record_hashes

    if not ledger_path.is_file():
        raise RuntimeError("VIOLATION [II]: LEDGER.jsonl is not a regular file.")

    if not ledger_sha_path.is_file():
        raise RuntimeError("VIOLATION [IX]: Missing companion LEDGER.sha256 authority.")

    expected_ledger_digest = ledger_sha_path.read_text(encoding="utf-8").strip().split()[0]
    actual_ledger_digest = sha256_file(ledger_path)
    if expected_ledger_digest != actual_ledger_digest:
        raise RuntimeError("VIOLATION [IX]: LEDGER.jsonl SHA-256 does not match LEDGER.sha256.")

    for line_no, raw in enumerate(ledger_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        entry = json.loads(raw)
        if entry.get("prev_chain_hash") != prev_chain_hash:
            raise RuntimeError(f"VIOLATION [IX]: Ledger chain broken at line {line_no}.")
        expected_chain = sha256_bytes(
            f"{prev_chain_hash}:{entry['batch_file']}:{entry['output_sha256']}:{entry['record_count']}".encode()
        )
        if entry.get("chain_hash") != expected_chain:
            raise RuntimeError(f"VIOLATION [IX]: Ledger tamper detected at line {line_no}.")
        prev_chain_hash = expected_chain
        for rhash in entry.get("record_hashes", []):
            seen_record_hashes.add(rhash)

    return prev_chain_hash, seen_record_hashes


def write_ledger_sha256(ledger_path: Path, ledger_sha_path: Path) -> None:
    """Commandment IX: Atomically refresh LEDGER.sha256 after appending to LEDGER.jsonl."""
    digest = sha256_file(ledger_path)
    tmp_path = ledger_sha_path.with_name(f".{ledger_sha_path.name}.tmp.{os.getpid()}")
    content = f"{digest}  {ledger_path.name}\n".encode("utf-8")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o440)
    try:
        os.write(fd, content)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp_path, ledger_sha_path)


def validate_record(record: dict, expected_tenant: str, rel_name: str, line_idx: int) -> None:
    """Enforce Commandments III, V, VIII, and X on each incoming record."""
    if not isinstance(record, dict):
        raise RuntimeError(f"VIOLATION [IX]: Non-object JSON record at {rel_name}:{line_idx}")

    # Commandment III: Strict source allowlist
    source = record.get("source")
    if source not in ALLOWED_SOURCES:
        raise RuntimeError(f"VIOLATION [III]: Disallowed source '{source}' at {rel_name}:{line_idx}")

    # Commandment V: Unbroken cryptographic lineage
    ts = record.get("ts")
    batch_id = record.get("batch_id")
    parent_sha = record.get("parent_sha256")
    if (
        not isinstance(ts, int)
        or isinstance(ts, bool)
        or ts <= 0
        or not isinstance(batch_id, str)
        or not batch_id.strip()
        or not isinstance(parent_sha, str)
        or not SHA256_HEX_RE.fullmatch(parent_sha)
    ):
        raise RuntimeError(f"VIOLATION [V]: Missing or invalid lineage fields at {rel_name}:{line_idx}")

    # Commandment VIII: Mandatory SPDX license compliance
    spdx = record.get("spdx_license")
    if not isinstance(spdx, str) or not SPDX_ID_RE.fullmatch(spdx):
        raise RuntimeError(f"VIOLATION [VIII]: Missing or invalid spdx_license at {rel_name}:{line_idx}")

    # Commandment X: Strict single-tenant boundary per batch
    tenant_id = record.get("tenant_id")
    if not isinstance(tenant_id, str) or not TENANT_ID_RE.fullmatch(tenant_id) or tenant_id != expected_tenant:
        raise RuntimeError(
            f"VIOLATION [X]: Cross-tenant or invalid tenant_id '{tenant_id}' at {rel_name}:{line_idx}"
        )


def ingest_batches(input_dir: Path, out_dir: Path, tenant_id: str) -> int:
    # Commandment X: Validate tenant identifier
    if not TENANT_ID_RE.fullmatch(tenant_id):
        print(f"VIOLATION [X]: Invalid tenant_id '{tenant_id}'.", file=sys.stderr)
        return 1

    # Commandment VII: Confirm zero network egress
    assert_no_way_out_egress()

    # Commandment II: Reject symlinked root directories before resolve()
    if input_dir.is_symlink() or out_dir.is_symlink():
        print("VIOLATION [II]: input_dir or out_dir cannot be a symlink.", file=sys.stderr)
        return 1

    # Commandment IV: Respect Sabbath / maintenance quiescence lock
    quiesce_lock = input_dir / ".SABBATH_QUIESCE"
    if quiesce_lock.is_symlink() or quiesce_lock.exists():
        print("HALTED [IV]: .SABBATH_QUIESCE active; ingestion paused for audit window.", file=sys.stderr)
        return 1

    # Commandment I: Single canonical manifest authority
    manifest = input_dir / "MANIFEST.sha256"
    if manifest.is_symlink() or not manifest.is_file():
        print("VIOLATION [I]: Missing or invalid MANIFEST.sha256.", file=sys.stderr)
        return 1

    input_resolved = input_dir.resolve(strict=True)
    out_resolved = out_dir.resolve(strict=True)

    # Commandment VII: Ensure input and output directories are strictly isolated
    if (
        input_resolved == out_resolved
        or input_resolved.is_relative_to(out_resolved)
        or out_resolved.is_relative_to(input_resolved)
    ):
        print("VIOLATION [VII]: input_dir and out_dir must be strictly isolated.", file=sys.stderr)
        return 1

    # Commandment X: Isolate sealed output directory per tenant
    tenant_out_dir = out_resolved / tenant_id
    if tenant_out_dir.is_symlink():
        print(f"VIOLATION [II]: Tenant output path is a symlink: {tenant_out_dir}", file=sys.stderr)
        return 1
    tenant_out_dir.mkdir(mode=0o750, parents=False, exist_ok=True)

    ledger_path = tenant_out_dir / "LEDGER.jsonl"
    ledger_sha_path = tenant_out_dir / "LEDGER.sha256"
    prev_chain_hash, seen_record_hashes = verify_and_load_ledger(ledger_path, ledger_sha_path)

    manifest_lines = [
        ln.strip()
        for ln in manifest.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    if not manifest_lines:
        print("VIOLATION [I]: Empty MANIFEST.sha256.", file=sys.stderr)
        return 1

    for ln in manifest_lines:
        m = SHA256_LINE_RE.match(ln)
        if not m:
            print(f"VIOLATION [IX]: Malformed manifest entry: {ln}", file=sys.stderr)
            return 1

        expected_sha, rel_name = m.group(1), m.group(2)
        rel_path = Path(rel_name)
        if rel_path.is_absolute() or ".." in rel_path.parts:
            print(f"VIOLATION [II]: Path traversal blocked: {rel_name}", file=sys.stderr)
            return 1

        # Commandment II: Check for symlinks BEFORE calling .resolve()
        assert_no_symlinks_in_tree(input_dir, rel_path)

        src_file = (input_dir / rel_path).resolve(strict=True)
        if not src_file.is_relative_to(input_resolved) or not src_file.is_file():
            print(f"VIOLATION [II]: Unverified source file: {rel_name}", file=sys.stderr)
            return 1

        # Commandment IX: Verify source digest prior to reading records
        actual_sha = sha256_file(src_file)
        if actual_sha != expected_sha:
            print(f"VIOLATION [IX]: SHA-256 mismatch on {rel_name}", file=sys.stderr)
            return 1

        # Commandment VI: Never overwrite existing output artifacts (WORM)
        safe_stem = rel_name.replace("/", "__")
        sealed_out_file = tenant_out_dir / f"{safe_stem}.sealed.jsonl"
        if sealed_out_file.is_symlink() or sealed_out_file.exists():
            print(f"VIOLATION [VI]: Output already exists (WORM forbids overwrite): {sealed_out_file.name}", file=sys.stderr)
            return 1

        accepted_lines: list[str] = []
        batch_record_hashes: list[str] = []

        for line_idx, raw_line in enumerate(src_file.read_text(encoding="utf-8").splitlines(), start=1):
            if not raw_line.strip():
                continue
            record = json.loads(raw_line)
            validate_record(record, tenant_id, rel_name, line_idx)

            # Commandment IX: Deterministic canonical hash for deduplication
            canonical_payload = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
            rec_hash = sha256_bytes(canonical_payload)
            if rec_hash in seen_record_hashes:
                continue

            seen_record_hashes.add(rec_hash)
            batch_record_hashes.append(rec_hash)

            # Commandment V: Stamp immutable parent lineage
            enriched = {
                "record_sha256": rec_hash,
                "tenant_id": tenant_id,
                "parent_batch": rel_name,
                "parent_sha256": actual_sha,
                "ingested_utc": datetime.now(timezone.utc).isoformat(),
                "payload": record,
            }
            accepted_lines.append(json.dumps(enriched, sort_keys=True, separators=(",", ":")))

        # Commandment VI: Write sealed output atomically using O_CREAT | O_EXCL (0440 read-only)
        out_bytes = ("\n".join(accepted_lines) + ("\n" if accepted_lines else "")).encode("utf-8")
        fd = os.open(sealed_out_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o440)
        try:
            os.write(fd, out_bytes)
            os.fsync(fd)
        finally:
            os.close(fd)

        out_sha = sha256_bytes(out_bytes)
        chain_hash = sha256_bytes(
            f"{prev_chain_hash}:{sealed_out_file.name}:{out_sha}:{len(accepted_lines)}".encode()
        )
        ledger_entry = {
            "prev_chain_hash": prev_chain_hash,
            "chain_hash": chain_hash,
            "tenant_id": tenant_id,
            "batch_file": sealed_out_file.name,
            "input_file": rel_name,
            "input_sha256": actual_sha,
            "output_sha256": out_sha,
            "record_count": len(accepted_lines),
            "record_hashes": batch_record_hashes,
        }
        with ledger_path.open("a", encoding="utf-8") as lf:
            lf.write(json.dumps(ledger_entry, sort_keys=True, separators=(",", ":")) + "\n")
            lf.flush()
            os.fsync(lf.fileno())

        write_ledger_sha256(ledger_path, ledger_sha_path)
        prev_chain_hash = chain_hash

    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Deterministic one-way diode ingestion engine (adpBetty).")
    parser.add_argument("--input-dir", type=Path, required=True, help="Ingress directory")
    parser.add_argument("--out-dir", type=Path, required=True, help="Sealed output root directory")
    parser.add_argument("--tenant-id", type=str, default="adpbetty-core", help="Strict tenant namespace")
    args = parser.parse_args()
    try:
        return ingest_batches(args.input_dir, args.out_dir, args.tenant_id)
    except Exception as exc:
        print(f"FAIL_CLOSED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
apiVersion: governance.adpbetty.io/v1
kind: DecaloguePlatformPolicy
metadata:
  name: adpbetty-master-protection-global-pipeline
  namespace: adpbetty-diode-core
  enforcement: FAIL_CLOSED
  egress_mode: NO_WAY_OUT
  ingress_mode: ONE_WAY_IN

identity_and_conduct_rules:
  no_corruption_or_bribery: true
  no_lying_or_fabricated_telemetry: true
  no_extortion_or_coercive_holds: true
  no_unauthorized_copying_or_ip_theft: true
  no_cheating_or_policy_bypass: true
  no_gossip_or_unverified_rumor_propagation: true

global_pipeline_sources:
  allowlisted_sources:
    - "node-1"
    - "node-2"
    - "canonical-diode"
    - "global-news-feed"
    - "regional-collector"
  require_signed_feed_manifest: true
  require_source_and_collector_attestation: true

commandments:
  - id: I
    directive: "No other gods"
    rule: "Single Root of Trust & Canonical Control Plane"
    invariants:
      - single_manifest_authority: "/data/inbox/MANIFEST.sha256"
      - reject_external_control_planes: true
      - require_canonical_trust_anchor: true

  - id: II
    directive: "No carved images or idols"
    rule: "No Unpinned Images, Symlinks, or Shadow Clones"
    invariants:
      - deny_symlinks_before_resolve: true
      - require_digest_pinned_images: true
      - deny_shadow_pipelines: true

  - id: III
    directive: "Do not misuse God's name"
    rule: "Strict Provenance, Namespace, and Identity Attestation"
    invariants:
      - enforce_allowlisted_sources:
          - "node-1"
          - "node-2"
          - "canonical-diode"
          - "global-news-feed"
          - "regional-collector"
      - deny_spoofed_identity_headers: true
      - bind_runtime_uid_gid: "65534:65534"

  - id: IV
    directive: "Keep the Sabbath holy"
    rule: "Deterministic Quiescence, Reconciliation, and Audit Windows"
    invariants:
      - quiesce_lockfile: "/data/inbox/.SABBATH_QUIESCE"
      - halt_ingest_during_quiescence: true
      - require_periodic_baseline_reconciliation: true

  - id: V
    directive: "Honor your father and mother"
    rule: "Unbroken Cryptographic Lineage & Parent Provenance"
    invariants:
      - require_lineage_fields: ["source", "ts", "batch_id", "parent_sha256"]
      - reject_orphan_records: true

  - id: VI
    directive: "Do not murder"
    rule: "Zero Silent Deletion or Destructive Overwrites (WORM)"
    invariants:
      - append_only_storage: true
      - forbid_in_place_overwrite: true
      - forbid_record_deletion: true
      - read_only_rootfs: true

  - id: VII
    directive: "Do not commit adultery"
    rule: "Strict Diode Isolation & Zero Outbound Exfiltration"
    invariants:
      - network_mode: "none"
      - zero_egress_sockets: true
      - isolate_staging_from_sealed_store: true

  - id: VIII
    directive: "Do not steal"
    rule: "Mandatory License, Copyright, and Ownership Compliance"
    invariants:
      - require_spdx_headers: true
      - block_unlicensed_code_or_data: true

  - id: IX
    directive: "Do not give false testimony"
    rule: "Cryptographic Truth, Strict Checksums, and Hash-Chained Audit Logs"
    invariants:
      - sha256_strict_check: true
      - deterministic_deduplication: true
      - tamper_evident_ledger: "/data/out/LEDGER.jsonl"
      - ledger_checksum_manifest: "/data/out/LEDGER.sha256"

  - id: X
    directive: "Do not covet"
    rule: "Least Privilege & Hard Resource Boundaries"
    invariants:
      - cap_drop: ["ALL"]
      - no_new_privileges: true
      - enforce_cpu_mem_pid_ulimits: true
      - forbid_cross_tenant_reads: true
Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        discover.indwes.eduhttps://share.gemini.google/WwlBSoln2X4yapiVersion: governance.adpbetty.io/v1
kind: DecaloguePlatformPolicy
metadata:
  name: one-way-diode-ten-commandments
  enforcement: FAIL_CLOSED
  egress_mode: NO_WAY_OUT
  ingress_mode: ONE_WAY_IN

commandments:
  - id: I
    directive: "No other gods"
    rule: "Single Root of Trust & Canonical Control Plane"
    invariants:
      - single_manifest_authority: "/data/inbox/MANIFEST.sha256"
      - reject_external_control_planes: true
      - require_canonical_trust_anchor: true

  - id: II
    directive: "No carved images or idols"
    rule: "No Unpinned Images, Symlinks, or Shadow Clones"
    invariants:
      - deny_symlinks: true
      - require_digest_pinned_images: true
      - deny_shadow_pipelines: true

  - id: III
    directive: "Do not misuse God's name"
    rule: "Strict Provenance, Namespace, and Identity Attestation"
    invariants:
      - enforce_allowlisted_sources: ["node-1", "node-2", "canonical-diode"]
      - deny_spoofed_identity_headers: true
      - bind_runtime_uid_gid: "65534:65534"

  - id: IV
    directive: "Keep the Sabbath holy"
    rule: "Deterministic Quiescence, Reconciliation, and Audit Windows"
    invariants:
      - quiesce_lockfile: "/data/inbox/.SABBATH_QUIESCE"
      - halt_ingest_during_quiescence: true
      - require_periodic_baseline_reconciliation: true

  - id: V
    directive: "Honor your father and mother"
    rule: "Unbroken Cryptographic Lineage & Parent Provenance"
    invariants:
      - require_lineage_fields: ["source", "ts", "batch_id", "parent_sha256"]
      - reject_orphan_records: true

  - id: VI
    directive: "Do not murder"
    rule: "Zero Silent Deletion or Destructive Overwrites (WORM)"
    invariants:
      - append_only_storage: true
      - forbid_in_place_overwrite: true
      - forbid_record_deletion: true
      - read_only_rootfs: true

  - id: VII
    directive: "Do not commit adultery"
    rule: "Strict Diode Isolation & Zero Outbound Exfiltration"
    invariants:
      - network_mode: "none"
      - zero_egress_sockets: true
      - isolate_staging_from_sealed_store: true

  - id: VIII
    directive: "Do not steal"
    rule: "Mandatory License, Copyright, and Ownership Compliance"
    invariants:
      - require_spdx_headers: true
      - block_unlicensed_code_or_data: true

  - id: IX
    directive: "Do not give false testimony"
    rule: "Cryptographic Truth, Strict Checksums, and Hash-Chained Audit Logs"
    invariants:
      - sha256_strict_check: true
      - deterministic_deduplication: true
      - tamper_evident_ledger: "/data/out/LEDGER.sha256"

  - id: X
    directive: "Do not covet"
    rule: "Least Privilege & Hard Resource Boundaries"
    invariants:
      - cap_drop: ["ALL"]
      - no_new_privileges: true
      - enforce_cpu_mem_pid_ulimits: true
      - forbid_cross_tenant_reads: true
One way in no way out platforms and global data pipelines rules must abide by 

ten commandments


AI Mode
All
Images
Videos
Shopping
Short videos
Forums
News
Maps
Web
Books
Flights
Finance
Search tools
Feedback
Sponsored results

discover.indwes.edu
https://discover.indwes.edu › masters-program › online
MA, MDiv, and More - Designed for Working Ministers
Online Master of Arts in Ministry Degree and Program 
Read more
What customers love
Students and alumni praise the welcoming, Christ-centered community, beautiful campus,... More
Master of Divinity
United Church of God
https://www.ucg.org › booklet › commandments
Order free booklet today - The 10 Commandments: Free
There's Much More To These Commands Than Meets The Eye. Order Free Now. 
Read more
The 10 Commandments
The Bible and Ten Commandments
Watch Free Episodes
Free Bible Study Aids

Church of Jesus Christ
https://www.churchofjesuschrist.org
Church of Jesus Christ - Order a Free Bible
Discover lasting hope and draw closer to God through the restored gospel. 
Read more
Receive a Message of Hope
Looking for Answers?
Free In-Home Messages
Grow Closer to God
Pray with Us
Find Direction in Life
Find a Church Near You
Learn about Jesus Christ
usecreed.com
https://www.usecreed.com
The Ten Commandments: List, Order & Why People Say 12 - The Ten Commandments List
The Bible has 10 commandments, given to Moses in Exodus 20 
Read more
10 Commandments in Order
The Ten Commandments - Creed

Ask the Bible Anything
Install
Hide sponsored results
AI Overview
How Does Proverbs Allude to the Ten Commandments ...
Do we have to keep the commandments given in the Old ...
The 10 commandments and Christians - New Christian Foundations
The Ten Commandments | My Jewish Learning
Ten Commandments Printable Wall Art, Catholic Bible Decor ...
10 Instructive Insights on the Ten Commandments: God's Gifts ...
The Ten Commandments (also known as the Decalogue) are ten foundational religious and ethical directives given by God to Moses at Mount Sinai, recorded primarily in Exodus 20 and Deuteronomy 5.


Wikipedia
 +2
The Ten Commandments in Order (Protestant & Common English Order)
No other gods: Worship no other gods before God.
No carved images or idols: Do not make or bow down to idols or graven images.
Do not misuse God's name: Do not take the name of the Lord in vain.
Keep the Sabbath holy: Set apart a day of rest and worship.
Honor your father and mother: Respect your parents.
Do not murder: Do not unlawfully kill another human being.
Do not commit adultery: Remain faithful to your spouse.
Do not steal: Do not take what belongs to someone else.
Do not give false testimony: Do not lie or bear false witness against your neighbor.
Do not covet: Do not lust after or desire what belongs to your neighbor (such as their home, spouse, or property).

You can read the full passage in Exodus 20 on Bible Gateway or explore more background on Ten Commandments on Wikipedia.

Origin & Historical Context
In the Hebrew Bible narrative, God delivers the Israelites from slavery in Egypt and establishes a covenant with them at Mount Sinai. The commands are inscribed on two stone tablets—later replaced after Moses breaks the first set—and placed in the Ark of the Covenant. The word Decalogue comes from the Greek dekalogos, meaning "ten words" (translating the Hebrew aseret haddevarim).


BibleProject
 +3
Biblical Versions & Numbering Differences
Exodus vs. Deuteronomy: The text appears in Exodus 20:1–17 and is restated roughly 40 years later in Deuteronomy 5:6–21 with subtle differences—for example, Exodus links the Sabbath to God's rest at creation, while Deuteronomy connects it to liberation from slavery in Egypt. (A third passage in Exodus 34 is sometimes called the "Ritual Decalogue.")


Wikipedia
 +2
Numbering traditions: The core substance is the same across traditions, though numbering varies. Protestant and Jewish traditions generally treat "no other gods" and "no idols" as separate commands and group coveting together, whereas Catholic and Lutheran traditions combine the first two into one command and split coveting into two.


usecreed.com
 +1
Significance & Consequences
Role in faith: Traditionally, the first group of commands focuses on relationship with God and the later commands focus on relationships with other people. In Christianity, Jesus summarizes the law around loving God and loving one's neighbor, and teachings emphasize grace and human inability to keep the law perfectly.


BibleProject
 +2
Breaking the commandments: In religious teaching, breaking them represents sin or rebellion against God and harm to others, carrying spiritual consequences, broken trust or community harm, and—within ancient Israelite law—specific legal or sacrificial remedies rather than a single uniform outcome.
If you want to go deeper, let me know:
Which aspect you're exploring (historical context, theological meaning, or differences between traditions)
Whether you're looking for a specific Bible translation or passage
AI can make mistakes, so double-check responses
Try without personalization




Sponsored
You might consider these options:

Regent University
Biblical & Theological Studies - Communicate Biblical Truth
Strengthen your understanding of biblical knowledge, theology, and ministry application.

United Church of God
All about the Ten Commandments - The Ten Commandments booklet
Learn how you can have a life full of blessings. Request this free Bible study aid now.


usecreed.com
The Ten Commandments: List, Order & Why People Say 12 - 10 Commandments in Order
The Bible has 10 commandments, given to Moses in Exodus 20

Ask anything



Show more
People also ask
What are the 10 Commandments in order?
What are the 10 Commandments in the Bible?
Where are the original 10 Commandments in the Bible?
Do not go to bed with anger in your heart.?
Biblical Versions
.
What are the different versions of the Ten Commandments in the Bible?
Historical Context
.
What is the historical context of the Ten Commandments?
Significance in Christianity
.
What is the significance of the Ten Commandments in Christianity?
Key Themes
.
What are the key themes of the Ten Commandments?
Images
Ten Commandments Printable Wall Art, Catholic Bible Decor, Christian  Scripture Poster, Religious Home Decor, Minimalist Faith Print
Ten Commandments Printable Wall Art, Catholic Bible Decor, Christian Scripture Poster, Religious Home Decor, Minimalist Faith Print

Etsy
How Does Proverbs Allude to the Ten Commandments ...
How Does Proverbs Allude to the Ten Commandments ...

Reflections on Theological Topics of Interest - WordPress.com
10 Instructive Insights on the Ten Commandments: God's Gifts ...
10 Instructive Insights on the Ten Commandments: God's Gifts ...

Immanuel Lutheran Church | Tuscola IL Churches
10 Commandments List
10 Commandments List

Life, Hope & Truth
More images
People also search for
Sponsored results

discover.indwes.edu
https://discover.indwes.edu › masters-program › online
MA, MDiv, and More - Designed for Working Ministers
Image from indwes.edu
Online Master of Arts in Ministry Degree and Program. Create spiritual and relational bonds with...
10K+ visits in past month
Complete in Just Two Years
Master of Divinity
Wesley Seminary

Hallow
Google Play
Install now | The Ten Commandments: List, Biblical Origin, Meaning and Catholic
4.8(124,347)
Image from google.com
Hallow: Prayer & Meditation
Read user reviews
Install
Hide sponsored results

Bible Gateway
https://www.biblegateway.com
Exodus 20 NIV - The Ten Commandments - And God spoke
The Ten Commandments (A) “I am the Lord your God, land of slavery. (G) 3 “You shall have no other gods before [a] me. (H) 4 “You shall not make for yourself an ...

Wikipedia
https://en.wikipedia.org
Ten Commandments
The Ten Commandments are the foundational core of Jewish law (Halakha), connecting and supporting all other commandments and guiding Jewish ritual and ethics.
Terminology
Biblical narrative
Commandments text and...
Religious interpretations

usecreed.com
https://usecreed.com
The Ten Commandments: List, Order & Why People Say 12 - Creed
May 26, 2026 — The 10 Commandments · 1. You shall have no other gods before me. · 2. You shall not make for yourself a carved image. · 3. You shall not take ...

GotQuestions.org
https://www.gotquestions.org
What are the Ten Commandments? What is the Decalogue?
Feb 25, 2026 — The Ten Commandments (also known as the Decalogue) are ten laws in the Bible that God gave to the nation of Israel shortly after the exodus ...

Life, Hope & Truth
https://lifehopeandtruth.com
10 Commandments List
You shall have no other gods before Me. You shall not make idols. You shall not take the name of the LORD your God in vain.

churchofjesuschrist.org
https://www.churchofjesuschrist.org
The Ten Commandments | Come unto Christ
The Ten Commandments were given … 1 “Thou shalt have no other gods before me.” 2 “Thou shalt not make unto thee any graven image.” “Thou shalt not covet.”
People also search for
More search results
Results are personalized
-
Try without personalization
Cedar Hall, Evansville, IN - Based on your places (Home)
Update location
Dark theme: off
Help
Send feedback
Privacy
Term
#!/usr/bin/env python3
# Copyright (c) 2026 Robert Edward Evans / WK Precision Enterprise LLC
# SPDX-License-Identifier: LicenseRef-Proprietary-Commercial
"""One-way-in, no-way-out deterministic ingestion engine bound by the Ten Commandments."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path

SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})\s+\*?([^\s/][^\0\n]*)$")
ALLOWED_SOURCES = {"node-1", "node-2", "canonical-diode"}
GENESIS_HASH = "0" * 64


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def assert_no_way_out_egress() -> None:
    """Commandment VII: Verify outbound network egress is disabled at runtime."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.2)
        sock.connect(("192.0.2.1", 9))
        sock.close()
        raise RuntimeError("VIOLATION [VII]: Outbound network route exists; no-way-out invariant broken.")
    except OSError:
        # Expected when network_mode is "none" (ENETUNREACH)
        pass


def load_ledger_state(ledger_path: Path) -> tuple[str, set[str]]:
    """Commandment IX & VI: Read append-only hash-chained ledger and known record hashes."""
    prev_chain_hash = GENESIS_HASH
    seen_record_hashes: set[str] = set()
    if not ledger_path.exists():
        return prev_chain_hash, seen_record_hashes

    if ledger_path.is_symlink() or not ledger_path.is_file():
        raise RuntimeError("VIOLATION [II]: Ledger path is not a regular file.")

    for line_no, raw in enumerate(ledger_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        entry = json.loads(raw)
        if entry.get("prev_chain_hash") != prev_chain_hash:
            raise RuntimeError(f"VIOLATION [IX]: Ledger chain broken at line {line_no}.")
        expected_chain = sha256_bytes(
            f"{prev_chain_hash}:{entry['batch_file']}:{entry['output_sha256']}:{entry['record_count']}".encode()
        )
        if entry.get("chain_hash") != expected_chain:
            raise RuntimeError(f"VIOLATION [IX]: Ledger tamper detected at line {line_no}.")
        prev_chain_hash = expected_chain
        for rhash in entry.get("record_hashes", []):
            seen_record_hashes.add(rhash)

    return prev_chain_hash, seen_record_hashes


def ingest_batches(input_dir: Path, out_dir: Path) -> int:
    # Commandment VII: Confirm zero network egress
    assert_no_way_out_egress()

    # Commandment IV: Respect Sabbath / maintenance quiescence lock
    if (input_dir / ".SABBATH_QUIESCE").exists():
        print("HALTED [IV]: .SABBATH_QUIESCE active; ingestion paused for audit window.", file=sys.stderr)
        return 1

    # Commandment I: Single canonical manifest authority
    manifest = input_dir / "MANIFEST.sha256"
    if not manifest.is_file() or manifest.is_symlink():
        print("VIOLATION [I]: Missing or invalid MANIFEST.sha256.", file=sys.stderr)
        return 1

    input_resolved = input_dir.resolve(strict=True)
    out_resolved = out_dir.resolve(strict=True)

    # Commandment VII: Ensure input and output directories are strictly distinct
    if input_resolved == out_resolved or input_resolved.is_relative_to(out_resolved) or out_resolved.is_relative_to(input_resolved):
        print("VIOLATION [VII]: input_dir and out_dir must be strictly isolated.", file=sys.stderr)
        return 1

    ledger_path = out_dir / "LEDGER.jsonl"
    prev_chain_hash, seen_record_hashes = load_ledger_state(ledger_path)

    manifest_lines = [
        ln.strip()
        for ln in manifest.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    if not manifest_lines:
        print("VIOLATION [I]: Empty MANIFEST.sha256.", file=sys.stderr)
        return 1

    for ln in manifest_lines:
        m = SHA256_LINE_RE.match(ln)
        if not m:
            print(f"VIOLATION [IX]: Malformed manifest entry: {ln}", file=sys.stderr)
            return 1

        expected_sha, rel_name = m.group(1), m.group(2)
        if ".." in Path(rel_name).parts:
            print(f"VIOLATION [II]: Path traversal blocked: {rel_name}", file=sys.stderr)
            return 1

        src_file = (input_dir / rel_name).resolve()
        if not src_file.is_relative_to(input_resolved) or src_file.is_symlink() or not src_file.is_file():
            print(f"VIOLATION [II]: Unverified source file: {rel_name}", file=sys.stderr)
            return 1

        # Commandment IX: Verify source digest prior to reading records
        actual_sha = sha256_file(src_file)
        if actual_sha != expected_sha:
            print(f"VIOLATION [IX]: SHA-256 mismatch on {rel_name}", file=sys.stderr)
            return 1

        # Commandment VI: Never overwrite existing output artifacts (WORM)
        sealed_out_file = out_dir / f"{src_file.stem}.sealed.jsonl"
        if sealed_out_file.exists():
            print(f"VIOLATION [VI]: Output already exists (WORM forbids overwrite): {sealed_out_file.name}", file=sys.stderr)
            return 1

        accepted_lines: list[str] = []
        batch_record_hashes: list[str] = []

        for line_idx, raw_line in enumerate(src_file.read_text(encoding="utf-8").splitlines(), start=1):
            if not raw_line.strip():
                continue
            record = json.loads(raw_line)

            # Commandment III & V: Enforce valid source identity and timestamp lineage
            source = record.get("source")
            ts = record.get("ts")
            if source not in ALLOWED_SOURCES or not isinstance(ts, int):
                print(f"VIOLATION [III/V]: Invalid source or missing lineage ts at {rel_name}:{line_idx}", file=sys.stderr)
                return 1

            # Deterministic canonical hash for deduplication (Commandment IX)
            canonical_payload = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
            rec_hash = sha256_bytes(canonical_payload)
            if rec_hash in seen_record_hashes:
                continue

            seen_record_hashes.add(rec_hash)
            batch_record_hashes.append(rec_hash)

            # Stamp immutable parent lineage (Commandment V)
            enriched = {
                "record_sha256": rec_hash,
                "parent_batch": rel_name,
                "parent_sha256": actual_sha,
                "ingested_utc": datetime.now(timezone.utc).isoformat(),
                "payload": record,
            }
            accepted_lines.append(json.dumps(enriched, sort_keys=True, separators=(",", ":")))

        # Write sealed output atomically using O_CREAT | O_EXCL (Commandment VI)
        out_bytes = ("\n".join(accepted_lines) + ("\n" if accepted_lines else "")).encode("utf-8")
        fd = os.open(sealed_out_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o440)
        try:
            os.write(fd, out_bytes)
        finally:
            os.close(fd)

        out_sha = sha256_bytes(out_bytes)
        chain_hash = sha256_bytes(
            f"{prev_chain_hash}:{sealed_out_file.name}:{out_sha}:{len(accepted_lines)}".encode()
        )
        ledger_entry = {
            "prev_chain_hash": prev_chain_hash,
            "chain_hash": chain_hash,
            "batch_file": sealed_out_file.name,
            "input_file": rel_name,
            "input_sha256": actual_sha,
            "output_sha256": out_sha,
            "record_count": len(accepted_lines),
            "record_hashes": batch_record_hashes,
        }
        with ledger_path.open("a", encoding="utf-8") as lf:
            lf.write(json.dumps(ledger_entry, sort_keys=True10{"schema_version":"1.0","seq":1,"entry_id":"7b5c8d3e-1f4a-4e2b-9c10-5a8b2d4f6e11","prev_chain_hash":"0000000000000000000000000000000000000000000000000000000000000000","chain_hash":"4f9a2c8e1b7d3a5f6c8e0d2b4a6f8e1c3d5b7a9f1e3c5d7b9a1f3e5c7d9b1a3f","occurred_at_utc":"2026-12-14T12:00:00Z","event_type":"INGEST_MASTER","case_id":"CASE-2026-004812","artifact_id":"ART-BWC-99281","parent_artifact_sha256":null,"artifact_sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08","byte_size":419430400,"actor":{"actor_id":"svc-ingest-01","role":"intake-service","agency":"Metro Forensic Authority","auth_method":"mTLS-SPIFFE"},"reason_code":"initial-bwc-capture-ingest","device_attestation":{"device_id":"BWC-409","capture_sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08","key_id":"bwc-409-tpm-2026","sig_b64":"MEUCIQDx9k3m...=="},"integrity_check":{"hash_verified":true,"worm_locked":true,"retention_until_utc":"2101-12-14T12:00:00Z"},"signature":{"signer_key_id":"vault-ledger-ed25519-k1","alg":"Ed25519","sig_b64":"h8K2pL9v...=="}}
{"schema_version":"1.0","seq":2,"entry_id":"3c1e7a9f-6b2d-4c8e-a1f3-8d5b7e9c2a4f","prev_chain_hash":"4f9a2c8e1b7d3a5f6c8e0d2b4a6f8e1c3d5b7a9f1e3c5d7b9a1f3e5c7d9b1a3f","chain_hash":"8d2e4f6a0b1c3d5e7f9a2b4c6d8e0f1a3b5c7d9e1f2a4b6c8d0e2f4a6b8c0d2e","occurred_at_utc":"2026-12-14T12:15:30Z","event_type":"CREATE_DERIVATIVE","case_id":"CASE-2026-004812","artifact_id":"ART-BWC-99281-RED-01","parent_artifact_sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08","artifact_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","byte_size":314572800,"actor":{"actor_id":"analyst-104","role":"forensic-analyst","agency":"Metro Forensic Authority","auth_method":"OIDC-FIDO2-MFA"},"reason_code":"bystander-face-redaction-for-discovery","integrity_check":{"hash_verified":true,"worm_locked":true,"retention_until_utc":"2101-12-14T12:00:00Z"},"signature":{"signer_key_id":"vault-ledger-ed25519-k1","alg":"Ed25519","sig_b64":"r4T7nW2q...=="}}
4{"schema_version":"1.0","seq":1,"entry_id":"7b5c8d3e-1f4a-4e2b-9c10-5a8b2d4f6e11","prev_chain_hash":"0000000000000000000000000000000000000000000000000000000000000000","chain_hash":"4f9a2c8e1b7d3a5f6c8e0d2b4a6f8e1c3d5b7a9f1e3c5d7b9a1f3e5c7d9b1a3f","occurred_at_utc":"2026-12-14T12:00:00Z","event_type":"INGEST_MASTER","case_id":"CASE-2026-004812","artifact_id":"ART-BWC-99281","parent_artifact_sha256":null,"artifact_sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08","byte_size":419430400,"actor":{"actor_id":"svc-ingest-01","role":"intake-service","agency":"Metro Forensic Authority","auth_method":"mTLS-SPIFFE"},"reason_code":"initial-bwc-capture-ingest","device_attestation":{"device_id":"BWC-409","capture_sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08","key_id":"bwc-409-tpm-2026","sig_b64":"MEUCIQDx9k3m...=="},"integrity_check":{"hash_verified":true,"worm_locked":true,"retention_until_utc":"2101-12-14T12:00:00Z"},"signature":{"signer_key_id":"vault-ledger-ed25519-k1","alg":"Ed25519","sig_b64":"h8K2pL9v...=="}}
{"schema_version":"1.0","seq":2,"entry_id":"3c1e7a9f-6b2d-4c8e-a1f3-8d5b7e9c2a4f","prev_chain_hash":"4f9a2c8e1b7d3a5f6c8e0d2b4a6f8e1c3d5b7a9f1e3c5d7b9a1f3e5c7d9b1a3f","chain_hash":"8d2e4f6a0b1c3d5e7f9a2b4c6d8e0f1a3b5c7d9e1f2a4b6c8d0e2f4a6b8c0d2e","occurred_at_utc":"2026-12-14T12:15:30Z","event_type":"CREATE_DERIVATIVE","case_id":"CASE-2026-004812","artifact_id":"ART-BWC-99281-RED-01","parent_artifact_sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08","artifact_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","byte_size":314572800,"actor":{"actor_id":"analyst-104","role":"forensic-analyst","agency":"Metro Forensic Authority","auth_method":"OIDC-FIDO2-MFA"},"reason_code":"bystander-face-redaction-for-discovery","integrity_check":{"hash_verified":true,"worm_locked":true,"retention_until_utc":"2101-12-14T12:00:00Z"},"signature":{"signer_key_id":"vault-ledger-ed25519-k1","alg":"Ed25519","sig_b64":"r4T7nW2q...=="}}
1.{"schema_version":"1.0","seq":1,"entry_id":"7b5c8d3e-1f4a-4e2b-9c10-5a8b2d4f6e11","prev_chain_hash":"0000000000000000000000000000000000000000000000000000000000000000","chain_hash":"4f9a2c8e1b7d3a5f6c8e0d2b4a6f8e1c3d5b7a9f1e3c5d7b9a1f3e5c7d9b1a3f","occurred_at_utc":"2026-12-14T12:00:00Z","event_type":"INGEST_MASTER","case_id":"CASE-2026-004812","artifact_id":"ART-BWC-99281","parent_artifact_sha256":null,"artifact_sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08","byte_size":419430400,"actor":{"actor_id":"svc-ingest-01","role":"intake-service","agency":"Metro Forensic Authority","auth_method":"mTLS-SPIFFE"},"reason_code":"initial-bwc-capture-ingest","device_attestation":{"device_id":"BWC-409","capture_sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08","key_id":"bwc-409-tpm-2026","sig_b64":"MEUCIQDx9k3m...=="},"integrity_check":{"hash_verified":true,"worm_locked":true,"retention_until_utc":"2101-12-14T12:00:00Z"},"signature":{"signer_key_id":"vault-ledger-ed25519-k1","alg":"Ed25519","sig_b64":"h8K2pL9v...=="}}
{"schema_version":"1.0","seq":2,"entry_id":"3c1e7a9f-6b2d-4c8e-a1f3-8d5b7e9c2a4f","prev_chain_hash":"4f9a2c8e1b7d3a5f6c8e0d2b4a6f8e1c3d5b7a9f1e3c5d7b9a1f3e5c7d9b1a3f","chain_hash":"8d2e4f6a0b1c3d5e7f9a2b4c6d8e0f1a3b5c7d9e1f2a4b6c8d0e2f4a6b8c0d2e","occurred_at_utc":"2026-12-14T12:15:30Z","event_type":"CREATE_DERIVATIVE","case_id":"CASE-2026-004812","artifact_id":"ART-BWC-99281-RED-01","parent_artifact_sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08","artifact_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","byte_size":314572800,"actor":{"actor_id":"analyst-104","role":"forensic-analyst","agency":"Metro Forensic Authority","auth_method":"OIDC-FIDO2-MFA"},"reason_code":"bystander-face-redaction-for-discovery","integrity_check":{"hash_verified":true,"worm_locked":true,"retention_until_utc":"2101-12-14T12:00:00Z"},"signature":{"signer_key_id":"vault-ledger-ed25519-k1","alg":"Ed25519","sig_b64":"r4T7nW2q...=="}}
000000000000https://evidence.justice.gov/schemas/audit-ledger-entry.v1.json000000000000https://json-schema.org/draft/2020-12/schema000000000000{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://evidence.justice.gov/schemas/audit-ledger-entry.v1.json",
  "title": "DigitalEvidenceAuditLedgerEntry",
  "type": "object",
  "additionalProperties": false,
  "required": [
    "schema_version",
    "seq",
    "entry_id",
    "prev_chain_hash",
    "chain_hash",
    "occurred_at_utc",
    "event_type",
    "case_id",
    "artifact_id",
    "artifact_sha256",
    "actor",
    "integrity_check",
    "signature"
  ],
  "properties": {
    "schema_version": {
      "type": "string",
      "const": "1.0"
    },
    "seq": {
      "type": "integer",
      "minimum": 1
    },
    "entry_id": {
      "type": "string",
      "format": "uuid"
    },
    "prev_chain_hash": {
      "type": "string",
      "pattern": "^[0-9a-f]{64}$"
    },
    "chain_hash": {
      "type": "string",
      "pattern": "^[0-9a-f]{64}$"
    },
    "occurred_at_utc": {
      "type": "string",
      "format": "date-time"
    },
    "event_type": {
      "type": "string",
      "enum": [
        "INGEST_MASTER",
        "CREATE_DERIVATIVE",
        "VERIFY_HASH",
        "VIEW_MEDIA",
        "EXPORT_DISCOVERY",
        "LEGAL_HOLD_SET",
        "LEGAL_HOLD_RELEASE",
        "INTEGRITY_ALERT"
      ]
    },
    "case_id": {
      "type": "string",
      "minLength": 1,
      "maxLength": 128
    },
    "artifact_id": {
      "type": "string",
      "minLength": 1,
      "maxLength": 128
    },
    "parent_artifact_sha256": {
      "type": ["string", "null"],
      "pattern": "^[0-9a-f]{64}$"
    },
    "artifact_sha256": {
      "type": "string",
      "pattern": "^[0-9a-f]{64}$"
    },
    "byte_size": {
      "type": "integer",
      "minimum": 0
    },
    "actor": {
      "type": "object",
      "additionalProperties": false,
      "required": ["actor_id", "role", "agency", "auth_method"],
      "properties": {
        "actor_id": { "type": "string", "minLength": 1 },
        "role": {
          "type": "string",
          "enum": ["device", "intake-service", "forensic-analyst", "prosecutor", "defender", "auditor"]
        },
        "agency": { "type": "string", "minLength": 1 },
        "auth_method": { "type": "string", "minLength": 1 },
        "session_id": { "type": "string" }
      }
    },
    "reason_code": {
      "type": "string",
      "minLength": 1,
      "maxLength": 256
    },
    "device_attestation": {
      "type": "object",
      "additionalProperties": false,
      "required": ["device_id", "capture_sha256", "key_id", "sig_b64"],
      "properties": {
        "device_id": { "type": "string", "minLength": 1 },
        "capture_sha256": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
        "key_id": { "type": "string", "minLength": 1 },
        "sig_b64": { "type": "string", "minLength": 1 }
      }
    },
    "integrity_check": {
      "type": "object",
      "additionalProperties": false,
      "required": ["hash_verified", "worm_locked"],
      "properties": {
        "hash_verified": { "type": "boolean" },
        "worm_locked": { "type": "boolean" },
        "retention_until_utc": { "type": "string", "format": "date-time" }
      }
    },
    "signature": {
      "type": "object",
      "additionalProperties": false,
      "required": ["signer_key_id", "alg", "sig_b64"],
      "properties": {
        "signer_key_id": { "type": "string", "minLength": 1 },
        "alg": { "type": "string", "enum": ["Ed25519", "ECDSA-P384"] },
        "sig_b64": { "type": "string", "minLength": 1 }
      }
    }
  }
}
300evidence.justice.gov/v1alpha1300apiVersion: evidence.justice.gov/v1alpha1
kind: EvidenceVaultSpec
metadata:
  name: forensic-digital-evidence-vault
  jurisdiction: "US-IN-EVV"
  complianceStandards:
    - "ISO-IEC-27001"
    - "ISO-IEC-17025"
    - "CJIS-Audit-Principles"
vault:
  wormMode: "COMPLIANCE_LOCK"
  allowOverwrite: false
  allowDeleteBeforeRetentionExpiry: false
  hashAlgorithm: "SHA-256"
  signatureAlgorithm: "Ed25519"
  masterObjectPrefix: "masters/"
  derivativeObjectPrefix: "derivatives/"
  retentionPolicy:
    defaultClass: "felony-evidence"
    classes:
      misdemeanor-closed: "P7Y"
      felony-evidence: "P75Y"
      homicide-or-capital: "P999Y"
    legalHoldOverridesRetention: true
ledger:
  format: "JSONL"
  genesisHash: "0000000000000000000000000000000000000000000000000000000000000000"
  canonicalSerialization: "RFC8785-JCS-or-sorted-compact-UTF8"
  chainFormula: "SHA256(prev_chain_hash + ':' + entry_id + ':' + event_type + ':' + occurred_at_utc + ':' + artifact_sha256)"
  checkpointIntervalSeconds: 300
  requireExternalTimestampAnchor: true
apiVersion: governance.adpbetty.io/v1
kind: DecaloguePlatformPolicy
metadata:
  name: global-news-and-pipelines-integrity-policy
  enforcement: FAIL_CLOSED
  egress_mode: NO_WAY_OUT
  ingress_mode: ONE_WAY_IN

conduct_and_integrity:
  forbid_corruption_and_bribery: true
  forbid_false_accusations_and_lies: true
  forbid_blackmail_and_sex_extortion: true
  forbid_copyright_and_infringement: true
  forbid_stealing_and_cheating: true
  require_respect_kindness_honesty: true
  forbid_gossip_and_unverified_claims: true

commandments:
  - id: I
    directive: "No other gods"
    rule: "Single Root of Trust & Canonical Control Plane"
    invariants:
      - single_manifest_authority: "/data/inbox/MANIFEST.sha256"
      - reject_external_control_planes: true
      - require_canonical_trust_anchor: true
      - forbid_bribery_or_backdoor_overrides: true

  - id: II
    directive: "No carved images or idols"
    rule: "No Unpinned Images, Symlinks, or Shadow Clones"
    invariants:
      - deny_symlinks: true
      - require_digest_pinned_images: true
      - deny_shadow_pipelines: true

  - id: III
    directive: "Do not misuse God's name"
    rule: "Strict Provenance, Honest Attribution, and Identity Attestation"
    invariants:
      - enforce_allowlisted_sources:
          - "node-1"
          - "node-2"
          - "canonical-diode"
          - "wire-ap"
          - "wire-reuters"
          - "wire-afp"
          - "wire-bloomberg"
          - "broadcast-global"
          - "regional-stations-diode"
          - "global-pipeline-collector"
      - deny_spoofed_identity_headers: true
      - forbid_false_attribution_or_lying: true
      - bind_runtime_uid_gid: "65534:65534"

  - id: IV
    directive: "Keep the Sabbath holy"
    rule: "Deterministic Quiescence, Reconciliation, and Audit Windows"
    invariants:
      - quiesce_lockfile: "/data/inbox/.SABBATH_QUIESCE"
      - halt_ingest_during_quiescence: true
      - require_periodic_baseline_reconciliation: true

  - id: V
    directive: "Honor your father and mother"
    rule: "Unbroken Cryptographic Lineage & Parent Provenance"
    invariants:
      - require_lineage_fields: ["source", "ts", "batch_id", "parent_sha256"]
      - reject_orphan_records: true

  - id: VI
    directive: "Do not murder"
    rule: "Zero Silent Deletion, Extortion Exposure, or Destructive Overwrites (WORM)"
    invariants:
      - append_only_storage: true
      - forbid_in_place_overwrite: true
      - forbid_record_deletion: true
      - forbid_coercive_or_extortion_payloads: true
      - read_only_rootfs: true

  - id: VII
    directive: "Do not commit adultery"
    rule: "Strict Diode Isolation & Zero Outbound Exfiltration"
    invariants:
      - network_mode: "none"
      - zero_egress_sockets: true
      - isolate_staging_from_sealed_store: true

  - id: VIII
    directive: "Do not steal"
    rule: "Mandatory License, Copyright, Anti-Cheating, and Ownership Compliance"
    invariants:
      - require_spdx_headers: true
      - block_unlicensed_code_or_data: true
      - forbid_copyright_infringement: true
      - forbid_cheating_or_replay_bypass: true

  - id: IX
    directive: "Do not give false testimony"
    rule: "Cryptographic Truth, No False Accusations or Gossip, and Hash-Chained Audit Logs"
    invariants:
      - sha256_strict_check: true
      - deterministic_deduplication: true
      - forbid_false_accusations_and_gossip: true
      - require_honest_verification_status: true
      - tamper_evident_ledger: "/data/out/LEDGER.sha256"

  - id: X
    directive: "Do not covet"
    rule: "Least Privilege, Respectful Boundaries, and Hard Resource Limits"
    invariants:
      - cap_drop: ["ALL"]
      - no_new_privileges: true
      - enforce_cpu_mem_pid_ulimits: true
      - forbid_cross_tenant_reads: true
      - require_respectful_and_kind_governance: true
#!/usr/bin/env python3
# Copyright (c) 2026 Robert Edward Evans / WK Precision Enterprise LLC
# SPDX-License-Identifier: LicenseRef-Proprietary-Commercial
"""One-way-in, no-way-out deterministic ingestion engine bound by the Ten Commandments."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path

SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})\s+\*?([^\s/][^\0\n]*)$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_SOURCES = {"node-1", "node-2", "canonical-diode"}
GENESIS_HASH = "0" * 64


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def assert_no_way_out_egress() -> None:
    """Commandment VII: Verify outbound network egress is disabled at runtime."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.2)
        sock.connect(("192.0.2.1", 9))
        sock.close()
        raise RuntimeError("VIOLATION [VII]: Outbound network route exists; no-way-out invariant broken.")
    except OSError:
        # Expected when network_mode is "none" (ENETUNREACH)
        pass


def has_symlink_component(base_dir: Path, rel_path: Path) -> bool:
    """Commandment II: Check every path component for symlinks without following them."""
    current = base_dir
    for part in rel_path.parts:
        if part in ("", "."):
            continue
        if part == "..":
            return True
        current = current / part
        if current.is_symlink():
            return True
    return False


def validate_lineage_fields(record: dict[str, object]) -> tuple[bool, str]:
    """Commandment III & V: Enforce allowlisted source and complete lineage provenance."""
    source = record.get("source")
    if not isinstance(source, str) or source not in ALLOWED_SOURCES:
        return False, "invalid or disallowed source"

    ts = record.get("ts")
    if isinstance(ts, bool) or not isinstance(ts, int) or ts < 0:
        return False, "invalid timestamp ts"

    batch_id = record.get("batch_id")
    if not isinstance(batch_id, str) or not batch_id.strip():
        return False, "missing or empty batch_id"

    parent_sha256 = record.get("parent_sha256")
    if not isinstance(parent_sha256, str) or not SHA256_HEX_RE.match(parent_sha256):
        return False, "invalid parent_sha256"

    return True, "ok"


def load_ledger_state(ledger_path: Path) -> tuple[str, set[str]]:
    """Commandment IX & VI: Read append-only hash-chained ledger and known record hashes."""
    prev_chain_hash = GENESIS_HASH
    seen_record_hashes: set[str] = set()
    if not ledger_path.exists():
        return prev_chain_hash, seen_record_hashes

    if ledger_path.is_symlink() or not ledger_path.is_file():
        raise RuntimeError("VIOLATION [II]: Ledger path is not a regular file.")

    for line_no, raw in enumerate(ledger_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        entry = json.loads(raw)
        if entry.get("prev_chain_hash") != prev_chain_hash:
            raise RuntimeError(f"VIOLATION [IX]: Ledger chain broken at line {line_no}.")
        expected_chain = sha256_bytes(
            f"{prev_chain_hash}:{entry['batch_file']}:{entry['output_sha256']}:{entry['record_count']}".encode("utf-8")
        )
        if entry.get("chain_hash") != expected_chain:
            raise RuntimeError(f"VIOLATION [IX]: Ledger tamper detected at line {line_no}.")
        prev_chain_hash = expected_chain
        for rhash in entry.get("record_hashes", []):
            seen_record_hashes.add(rhash)

    return prev_chain_hash, seen_record_hashes


def ingest_batches(input_dir: Path, out_dir: Path) -> int:
    # Commandment VII: Confirm zero network egress
    try:
        assert_no_way_out_egress()
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    # Commandment IV: Respect Sabbath / maintenance quiescence lock
    if (input_dir / ".SABBATH_QUIESCE").exists():
        print("HALTED [IV]: .SABBATH_QUIESCE active; ingestion paused for audit window.", file=sys.stderr)
        return 1

    # Commandment I: Single canonical manifest authority
    manifest = input_dir / "MANIFEST.sha256"
    if manifest.is_symlink() or not manifest.is_file():
        print("VIOLATION [I]: Missing or invalid MANIFEST.sha256.", file=sys.stderr)
        return 1

    if not input_dir.is_dir() or input_dir.is_symlink():
        print("VIOLATION [II]: input_dir must be a non-symlink directory.", file=sys.stderr)
        return 1

    if not out_dir.is_dir() or out_dir.is_symlink():
        print("VIOLATION [II]: out_dir must be a non-symlink directory.", file=sys.stderr)
        return 1

    input_resolved = input_dir.resolve(strict=True)
    out_resolved = out_dir.resolve(strict=True)

    # Commandment VII: Ensure input and output directories are strictly distinct
    if (
        input_resolved == out_resolved
        or input_resolved.is_relative_to(out_resolved)
        or out_resolved.is_relative_to(input_resolved)
    ):
        print("VIOLATION [VII]: input_dir and out_dir must be strictly isolated.", file=sys.stderr)
        return 1

    ledger_path = out_dir / "LEDGER.jsonl"
    try:
        prev_chain_hash, seen_record_hashes = load_ledger_state(ledger_path)
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    manifest_lines = [
        ln.strip()
        for ln in manifest.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    if not manifest_lines:
        print("VIOLATION [I]: Empty MANIFEST.sha256.", file=sys.stderr)
        return 1

    for ln in manifest_lines:
        m = SHA256_LINE_RE.match(ln)
        if not m:
            print(f"VIOLATION [IX]: Malformed manifest entry: {ln}", file=sys.stderr)
            return 1

        expected_sha, rel_name = m.group(1), m.group(2)
        rel_path = Path(rel_name)
        if rel_path.is_absolute() or ".." in rel_path.parts:
            print(f"VIOLATION [II]: Path traversal blocked: {rel_name}", file=sys.stderr)
            return 1

        # Commandment II: Check each intermediate and final path component before resolving
        if has_symlink_component(input_dir, rel_path):
            print(f"VIOLATION [II]: Symlink blocked in source path: {rel_name}", file=sys.stderr)
            return 1

        src_file = (input_dir / rel_path).resolve(strict=False)
        if not src_file.is_relative_to(input_resolved) or src_file.is_symlink() or not src_file.is_file():
            print(f"VIOLATION [II]: Unverified source file: {rel_name}", file=sys.stderr)
            return 1

        # Commandment IX: Verify source digest prior to reading records
        actual_sha = sha256_file(src_file)
        if actual_sha != expected_sha:
            print(f"VIOLATION [IX]: SHA-256 mismatch on {rel_name}", file=sys.stderr)
            return 1

        # Commandment VI: Never overwrite existing output artifacts (WORM)
        sealed_name = f"{src_file.stem}.sealed.jsonl"
        if has_symlink_component(out_dir, Path(sealed_name)):
            print(f"VIOLATION [II/VI]: Symlink blocked at output path: {sealed_name}", file=sys.stderr)
            return 1

        sealed_out_file = out_dir / sealed_name
        if sealed_out_file.exists():
            print(f"VIOLATION [VI]: Output already exists (WORM forbids overwrite): {sealed_out_file.name}", file=sys.stderr)
            return 1

        accepted_lines: list[str] = []
        batch_record_hashes: list[str] = []

        for line_idx, raw_line in enumerate(src_file.read_text(encoding="utf-8").splitlines(), start=1):
            if not raw_line.strip():
                continue
            try:
                record = json.loads(raw_line)
            except json.JSONDecodeError as exc:
                print(f"VIOLATION [IX]: Malformed JSON at {rel_name}:{line_idx}: {exc}", file=sys.stderr)
                return 1

            if not isinstance(record, dict):
                print(f"VIOLATION [V]: Record must be a JSON object at {rel_name}:{line_idx}", file=sys.stderr)
                return 1

            valid_lineage, reason = validate_lineage_fields(record)
            if not valid_lineage:
                print(f"VIOLATION [III/V]: {reason} at {rel_name}:{line_idx}", file=sys.stderr)
                return 1

            # Deterministic canonical hash for deduplication (Commandment IX)
            canonical_payload = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
            rec_hash = sha256_bytes(canonical_payload)
            if rec_hash in seen_record_hashes:
                continue

            seen_record_hashes.add(rec_hash)
            batch_record_hashes.append(rec_hash)

            # Stamp immutable parent lineage (Commandment V)
            enriched = {
                "record_sha256": rec_hash,
                "parent_batch": rel_name,
                "parent_batch_sha256": actual_sha,
                "record_parent_sha256": record["parent_sha256"],
                "batch_id": record["batch_id"],
                "ingested_utc": datetime.now(timezone.utc).isoformat(),
                "payload": record,
            }
            accepted_lines.append(json.dumps(enriched, sort_keys=True, separators=(",", ":")))

        # Write sealed output atomically using O_CREAT | O_EXCL (Commandment VI)
        out_bytes = ("\n".join(accepted_lines) + ("\n" if accepted_lines else "")).encode("utf-8")
        fd = os.open(sealed_out_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o440)
        try:
            os.write(fd, out_bytes)
            os.fsync(fd)
        finally:
            os.close(fd)

        out_sha = sha256_bytes(out_bytes)
        chain_hash = sha256_bytes(
            f"{prev_chain_hash}:{sealed_out_file.name}:{out_sha}:{len(accepted_lines)}".encode("utf-8")
        )
        ledger_entry = {
            "prev_chain_hash": prev_chain_hash,
            "chain_hash": chain_hash,
            "batch_file": sealed_out_file.name,
            "input_file": rel_name,
            "input_sha256": actual_sha,
            "output_sha256": out_sha,
            "record_count": len(accepted_lines),
            "record_hashes": batch_record_hashes,
        }
        with ledger_path.open("a", encoding="utf-8") as lf:
            lf.write(json.dumps(ledger_entry, sort_keys=True, separators=(",", ":")) + "\n")
            lf.flush()
            os.fsync(lf.fileno())

        prev_chain_hash = chain_hash

    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Deterministic one-way-in, no-way-out batch ingestion engine."
    )
    parser.add_argument(
        "--input-dir",
        type=Path,
        required=True,
        help="Path to the read-only/isolated inbound staging directory containing MANIFEST.sha256.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="Path to the isolated sealed output and ledger directory.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    return ingest_batches(args.input_dir, args.out_dir)


if __name__ == "__main__":
    raise SystemExit(main())
#!/usr/bin/env python3
# Copyright (c) 2026 Robert Edward Evans / WK Precision Enterprise LLC
# SPDX-License-Identifier: LicenseRef-Proprietary-Commercial
"""One-way-in, no-way-out deterministic ingestion engine bound by the Ten Commandments."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path

SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})\s+\*?([^\s/][^\0\n]*)$")
ALLOWED_SOURCES = {"node-1", "node-2", "canonical-diode"}
GENESIS_HASH = "0" * 64


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def assert_no_way_out_egress() -> None:
    """Commandment VII: Verify outbound network egress is disabled at runtime."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.2)
        sock.connect(("192.0.2.1", 9))
        sock.close()
        raise RuntimeError("VIOLATION [VII]: Outbound network route exists; no-way-out invariant broken.")
    except OSError:
        # Expected when network_mode is "none" (ENETUNREACH)
        pass


def load_ledger_state(ledger_path: Path) -> tuple[str, set[str]]:
    """Commandment IX & VI: Read append-only hash-chained ledger and known record hashes."""
    prev_chain_hash = GENESIS_HASH
    seen_record_hashes: set[str] = set()
    if not ledger_path.exists():
        return prev_chain_hash, seen_record_hashes

    if ledger_path.is_symlink() or not ledger_path.is_file():
        raise RuntimeError("VIOLATION [II]: Ledger path is not a regular file.")

    for line_no, raw in enumerate(ledger_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        entry = json.loads(raw)
        if entry.get("prev_chain_hash") != prev_chain_hash:
            raise RuntimeError(f"VIOLATION [IX]: Ledger chain broken at line {line_no}.")
        expected_chain = sha256_bytes(
            f"{prev_chain_hash}:{entry['batch_file']}:{entry['output_sha256']}:{entry['record_count']}".encode()
        )
        if entry.get("chain_hash") != expected_chain:
            raise RuntimeError(f"VIOLATION [IX]: Ledger tamper detected at line {line_no}.")
        prev_chain_hash = expected_chain
        for rhash in entry.get("record_hashes", []):
            seen_record_hashes.add(rhash)

    return prev_chain_hash, seen_record_hashes


def ingest_batches(input_dir: Path, out_dir: Path) -> int:
    # Commandment VII: Confirm zero network egress
    assert_no_way_out_egress()

    # Commandment IV: Respect Sabbath / maintenance quiescence lock
    if (input_dir / ".SABBATH_QUIESCE").exists():
        print("HALTED [IV]: .SABBATH_QUIESCE active; ingestion paused for audit window.", file=sys.stderr)
        return 1

    # Commandment I: Single canonical manifest authority
    manifest = input_dir / "MANIFEST.sha256"
    if not manifest.is_file() or manifest.is_symlink():
        print("VIOLATION [I]: Missing or invalid MANIFEST.sha256.", file=sys.stderr)
        return 1

    input_resolved = input_dir.resolve(strict=True)
    out_resolved = out_dir.resolve(strict=True)

    # Commandment VII: Ensure input and output directories are strictly distinct
    if input_resolved == out_resolved or input_resolved.is_relative_to(out_resolved) or out_resolved.is_relative_to(input_resolved):
        print("VIOLATION [VII]: input_dir and out_dir must be strictly isolated.", file=sys.stderr)
        return 1

    ledger_path = out_dir / "LEDGER.jsonl"
    prev_chain_hash, seen_record_hashes = load_ledger_state(ledger_path)

    manifest_lines = [
        ln.strip()
        for ln in manifest.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    if not manifest_lines:
        print("VIOLATION [I]: Empty MANIFEST.sha256.", file=sys.stderr)
        return 1

    for ln in manifest_lines:
        m = SHA256_LINE_RE.match(ln)
        if not m:
            print(f"VIOLATION [IX]: Malformed manifest entry: {ln}", file=sys.stderr)
            return 1

        expected_sha, rel_name = m.group(1), m.group(2)
        if ".." in Path(rel_name).parts:
            print(f"VIOLATION [II]: Path traversal blocked: {rel_name}", file=sys.stderr)
            return 1

        src_file = (input_dir / rel_name).resolve()
        if not src_file.is_relative_to(input_resolved) or src_file.is_symlink() or not src_file.is_file():
            print(f"VIOLATION [II]: Unverified source file: {rel_name}", file=sys.stderr)
            return 1

        # Commandment IX: Verify source digest prior to reading records
        actual_sha = sha256_file(src_file)
        if actual_sha != expected_sha:
            print(f"VIOLATION [IX]: SHA-256 mismatch on {rel_name}", file=sys.stderr)
            return 1

        # Commandment VI: Never overwrite existing output artifacts (WORM)
        sealed_out_file = out_dir / f"{src_file.stem}.sealed.jsonl"
        if sealed_out_file.exists():
            print(f"VIOLATION [VI]: Output already exists (WORM forbids overwrite): {sealed_out_file.name}", file=sys.stderr)
            return 1

        accepted_lines: list[str] = []
        batch_record_hashes: list[str] = []

        for line_idx, raw_line in enumerate(src_file.read_text(encoding="utf-8").splitlines(), start=1):
            if not raw_line.strip():
                continue
            record = json.loads(raw_line)

            # Commandment III & V: Enforce valid source identity and timestamp lineage
            source = record.get("source")
            ts = record.get("ts")
            if source not in ALLOWED_SOURCES or not isinstance(ts, int):
                print(f"VIOLATION [III/V]: Invalid source or missing lineage ts at {rel_name}:{line_idx}", file=sys.stderr)
                return 1

            # Deterministic canonical hash for deduplication (Commandment IX)
            canonical_payload = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
            rec_hash = sha256_bytes(canonical_payload)
            if rec_hash in seen_record_hashes:
                continue

            seen_record_hashes.add(rec_hash)
            batch_record_hashes.append(rec_hash)

            # Stamp immutable parent lineage (Commandment V)
            enriched = {
                "record_sha256": rec_hash,
                "parent_batch": rel_name,
                "parent_sha256": actual_sha,
                "ingested_utc": datetime.now(timezone.utc).isoformat(),
                "payload": record,
            }
            accepted_lines.append(json.dumps(enriched, sort_keys=True, separators=(",", ":")))

        # Write sealed output atomically using O_CREAT | O_EXCL (Commandment VI)
        out_bytes = ("\n".join(accepted_lines) + ("\n" if accepted_lines else "")).encode("utf-8")
        fd = os.open(sealed_out_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o440)
        try:
            os.write(fd, out_bytes)
        finally:
            os.close(fd)

        out_sha = sha256_bytes(out_bytes)
        chain_hash = sha256_bytes(
            f"{prev_chain_hash}:{sealed_out_file.name}:{out_sha}:{len(accepted_lines)}".encode()
        )
        ledger_entry = {
            "prev_chain_hash": prev_chain_hash,
            "chain_hash": chain_hash,
            "batch_file": sealed_out_file.name,
            "input_file": rel_name,
            "input_sha256": actual_sha,
            "output_sha256": out_sha,
            "record_count": len(accepted_lines),
            "record_hashes": batch_record_hashes,
        }
        with ledger_path.open("a", encoding="utf-8") as lf:
            lf.write(json.dumps(ledger_entry, sort_keys=True, separators=(",", ":")) + "\n")

        prev_chain_hash = chain_hash
        print(f"[SEALED] {sealed_out_file.name} records={len(accepted_lines)} chain={chain_hash[:16]}...")

    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="One-way-in, no-way-out Ten Commandments pipeline ingestor.")
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    return ingest_batches(args.input_dir, args.out_dir)


if __name__ == "__main__":
    raise SystemExit(main())
path.isOne way in no way out platforms and global data pipelines rules must abide by 

ten commandments


AI Mode
All
Images
Videos
Shopping
Short videos
Forums
News
Maps
Web
Books
Flights
Finance
Search tools
Feedback
Sponsored results

discover.indwes.edu
https://discover.indwes.edu › masters-program › online
MA, MDiv, and More - Designed for Working Ministers
Online Master of Arts in Ministry Degree and Program 
Read more
What customers love
Students and alumni praise the welcoming, Christ-centered community, beautiful campus,... More
Master of Divinity
United Church of God
https://www.ucg.org › booklet › commandments
Order free booklet today - The 10 Commandments: Free
There's Much More To These Commands Than Meets The Eye. Order Free Now. 
Read more
The 10 Commandments
The Bible and Ten Commandments
Watch Free Episodes
Free Bible Study Aids

Church of Jesus Christ
https://www.churchofjesuschrist.org
Church of Jesus Christ - Order a Free Bible
Discover lasting hope and draw closer to God through the restored gospel. 
Read more
Receive a Message of Hope
Looking for Answers?
Free In-Home Messages
Grow Closer to God
Pray with Us
Find Direction in Life
Find a Church Near You
Learn about Jesus Christ
usecreed.com
https://www.usecreed.com
The Ten Commandments: List, Order & Why People Say 12 - The Ten Commandments List
The Bible has 10 commandments, given to Moses in Exodus 20 
Read more
10 Commandments in Order
The Ten Commandments - Creed

Ask the Bible Anything
Install
Hide sponsored results
AI Overview
How Does Proverbs Allude to the Ten Commandments ...
Do we have to keep the commandments given in the Old ...
The 10 commandments and Christians - New Christian Foundations
The Ten Commandments | My Jewish Learning
Ten Commandments Printable Wall Art, Catholic Bible Decor ...
10 Instructive Insights on the Ten Commandments: God's Gifts ...
The Ten Commandments (also known as the Decalogue) are ten foundational religious and ethical directives given by God to Moses at Mount Sinai, recorded primarily in Exodus 20 and Deuteronomy 5.


Wikipedia
 +2
The Ten Commandments in Order (Protestant & Common English Order)
No other gods: Worship no other gods before God.
No carved images or idols: Do not make or bow down to idols or graven images.
Do not misuse God's name: Do not take the name of the Lord in vain.
Keep the Sabbath holy: Set apart a day of rest and worship.
Honor your father and mother: Respect your parents.
Do not murder: Do not unlawfully kill another human being.
Do not commit adultery: Remain faithful to your spouse.
Do not steal: Do not take what belongs to someone else.
Do not give false testimony: Do not lie or bear false witness against your neighbor.
Do not covet: Do not lust after or desire what belongs to your neighbor (such as their home, spouse, or property).

You can read the full passage in Exodus 20 on Bible Gateway or explore more background on Ten Commandments on Wikipedia.

Origin & Historical Context
In the Hebrew Bible narrative, God delivers the Israelites from slavery in Egypt and establishes a covenant with them at Mount Sinai. The commands are inscribed on two stone tablets—later replaced after Moses breaks the first set—and placed in the Ark of the Covenant. The word Decalogue comes from the Greek dekalogos, meaning "ten words" (translating the Hebrew aseret haddevarim).


BibleProject
 +3
Biblical Versions & Numbering Differences
Exodus vs. Deuteronomy: The text appears in Exodus 20:1–17 and is restated roughly 40 years later in Deuteronomy 5:6–21 with subtle differences—for example, Exodus links the Sabbath to God's rest at creation, while Deuteronomy connects it to liberation from slavery in Egypt. (A third passage in Exodus 34 is sometimes called the "Ritual Decalogue.")


Wikipedia
 +2
Numbering traditions: The core substance is the same across traditions, though numbering varies. Protestant and Jewish traditions generally treat "no other gods" and "no idols" as separate commands and group coveting together, whereas Catholic and Lutheran traditions combine the first two into one command and split coveting into two.


usecreed.com
 +1
Significance & Consequences
Role in faith: Traditionally, the first group of commands focuses on relationship with God and the later commands focus on relationships with other people. In Christianity, Jesus summarizes the law around loving God and loving one's neighbor, and teachings emphasize grace and human inability to keep the law perfectly.


BibleProject
 +2
Breaking the commandments: In religious teaching, breaking them represents sin or rebellion against God and harm to others, carrying spiritual consequences, broken trust or community harm, and—within ancient Israelite law—specific legal or sacrificial remedies rather than a single uniform outcome.
If you want to go deeper, let me know:
Which aspect you're exploring (historical context, theological meaning, or differences between traditions)
Whether you're looking for a specific Bible translation or passage
AI can make mistakes, so double-check responses
Try without personalization




Sponsored
You might consider these options:

Regent University
Biblical & Theological Studies - Communicate Biblical Truth
Strengthen your understanding of biblical knowledge, theology, and ministry application.

United Church of God
All about the Ten Commandments - The Ten Commandments booklet
Learn how you can have a life full of blessings. Request this free Bible study aid now.


usecreed.com
The Ten Commandments: List, Order & Why People Say 12 - 10 Commandments in Order
The Bible has 10 commandments, given to Moses in Exodus 20

Ask anything



Show more
People also ask
What are the 10 Commandments in order?
What are the 10 Commandments in the Bible?
Where are the original 10 Commandments in the Bible?
Do not go to bed with anger in your heart.?
Biblical Versions
.
What are the different versions of the Ten Commandments in the Bible?
Historical Context
.
What is the historical context of the Ten Commandments?
Significance in Christianity
.
What is the significance of the Ten Commandments in Christianity?
Key Themes
.
What are the key themes of the Ten Commandments?
Images
Ten Commandments Printable Wall Art, Catholic Bible Decor, Christian  Scripture Poster, Religious Home Decor, Minimalist Faith Print
Ten Commandments Printable Wall Art, Catholic Bible Decor, Christian Scripture Poster, Religious Home Decor, Minimalist Faith Print

Etsy
How Does Proverbs Allude to the Ten Commandments ...
How Does Proverbs Allude to the Ten Commandments ...

Reflections on Theological Topics of Interest - WordPress.com
10 Instructive Insights on the Ten Commandments: God's Gifts ...
10 Instructive Insights on the Ten Commandments: God's Gifts ...

Immanuel Lutheran Church | Tuscola IL Churches
10 Commandments List
10 Commandments List

Life, Hope & Truth
More images
People also search for
Sponsored results

discover.indwes.edu
https://discover.indwes.edu › masters-program › online
MA, MDiv, and More - Designed for Working Ministers
Image from indwes.edu
Online Master of Arts in Ministry Degree and Program. Create spiritual and relational bonds with...
10K+ visits in past month
Complete in Just Two Years
Master of Divinity
Wesley Seminary

Hallow
Google Play
Install now | The Ten Commandments: List, Biblical Origin, Meaning and Catholic
4.8(124,347)
Image from google.com
Hallow: Prayer & Meditation
Read user reviews
Install
Hide sponsored results

Bible Gateway
https://www.biblegateway.com
Exodus 20 NIV - The Ten Commandments - And God spoke
The Ten Commandments (A) “I am the Lord your God, land of slavery. (G) 3 “You shall have no other gods before [a] me. (H) 4 “You shall not make for yourself an ...

Wikipedia
https://en.wikipedia.org
Ten Commandments
The Ten Commandments are the foundational core of Jewish law (Halakha), connecting and supporting all other commandments and guiding Jewish ritual and ethics.
Terminology
Biblical narrative
Commandments text and...
Religious interpretations

usecreed.com
https://usecreed.com
The Ten Commandments: List, Order & Why People Say 12 - Creed
May 26, 2026 — The 10 Commandments · 1. You shall have no other gods before me. · 2. You shall not make for yourself a carved image. · 3. You shall not take ...

GotQuestions.org
https://www.gotquestions.org
What are the Ten Commandments? What is the Decalogue?
Feb 25, 2026 — The Ten Commandments (also known as the Decalogue) are ten laws in the Bible that God gave to the nation of Israel shortly after the exodus ...

Life, Hope & Truth
https://lifehopeandtruth.com
10 Commandments List
You shall have no other gods before Me. You shall not make idols. You shall not take the name of the LORD your God in vain.

churchofjesuschrist.org
https://www.churchofjesuschrist.org
The Ten Commandments | Come unto Christ
The Ten Commandments were given … 1 “Thou shalt have no other gods before me.” 2 “Thou shalt not make unto thee any graven image.” “Thou shalt not covet.”
People also search for
More search results
Results are personalized
-
Try without personalization
Cedar Hall, Evansville, IN - Based on your places (Home)
Update location
Dark theme: off
Help
Send feedback
Privacy
TermsapiVersion: governance.adpbetty.io/v1
kind: DecaloguePlatformPolicy
metadata:
  name: one-way-diode-ten-commandments
  enforcement: FAIL_CLOSED
  egress_mode: NO_WAY_OUT
  ingress_mode: ONE_WAY_IN

commandments:
  - id: I
    directive: "No other gods"
    rule: "Single Root of Trust & Canonical Control Plane"
    invariants:
      - single_manifest_authority: "/data/inbox/MANIFEST.sha256"
      - reject_external_control_planes: true
      - require_canonical_trust_anchor: true

  - id: II
    directive: "No carved images or idols"
    rule: "No Unpinned Images, Symlinks, or Shadow Clones"
    invariants:
      - deny_symlinks: true
      - require_digest_pinned_images: true
      - deny_shadow_pipelines: true

  - id: III
    directive: "Do not misuse God's name"
    rule: "Strict Provenance, Namespace, and Identity Attestation"
    invariants:
      - enforce_allowlisted_sources: ["node-1", "node-2", "canonical-diode"]
      - deny_spoofed_identity_headers: true
      - bind_runtime_uid_gid: "65534:65534"

  - id: IV
    directive: "Keep the Sabbath holy"
    rule: "Deterministic Quiescence, Reconciliation, and Audit Windows"
    invariants:
      - quiesce_lockfile: "/data/inbox/.SABBATH_QUIESCE"
      - halt_ingest_during_quiescence: true
      - require_periodic_baseline_reconciliation: true

  - id: V
    directive: "Honor your father and mother"
    rule: "Unbroken Cryptographic Lineage & Parent Provenance"
    invariants:
      - require_lineage_fields: ["source", "ts", "batch_id", "parent_sha256"]
      - reject_orphan_records: true

  - id: VI
    directive: "Do not murder"
    rule: "Zero Silent Deletion or Destructive Overwrites (WORM)"
    invariants:
      - append_only_storage: true
      - forbid_in_place_overwrite: true
      - forbid_record_deletion: true
      - read_only_rootfs: true

  - id: VII
    directive: "Do not commit adultery"
    rule: "Strict Diode Isolation & Zero Outbound Exfiltration"
    invariants:
      - network_mode: "none"
      - zero_egress_sockets: true
      - isolate_staging_from_sealed_store: true

  - id: VIII
    directive: "Do not steal"
    rule: "Mandatory License, Copyright, and Ownership Compliance"
    invariants:
      - require_spdx_headers: true
      - block_unlicensed_code_or_data: true

  - id: IX
    directive: "Do not give false testimony"
    rule: "Cryptographic Truth, Strict Checksums, and Hash-Chained Audit Logs"
    invariants:
      - sha256_strict_check: true
      - deterministic_deduplication: true
      - tamper_evident_ledger: "/data/out/LEDGER.sha256"

  - id: X
    directive: "Do not covet"
    rule: "Least Privilege & Hard Resource Boundaries"
    invariants:
      - cap_drop: ["ALL"]
      - no_new_privileges: true
      - enforce_cpu_mem_pid_ulimits: true
      - forbid_cross_tenant_reads: true
Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        else:
            fpath.write_text(new_content, encoding="utf-8")
            print(f"[UPDATED] Prepended {license_type} header: {fpath}")

    return updated_count, skipped_count


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Prepend license/copyright headers to Python, Go, shell, and JS/TS files."
    )
    parser.add_argument("root", type=Path, help="Target file or repository directory")
    parser.add_argument(
        "--license",
        choices=["MIT", "Apache-2.0", "Proprietary-Commercial"],
        default="MIT",
        help="License header profile",
    )
    parser.add_argument("--year", type=int, default=2026, help="Copyright year")
    parser.add_argument(
        "--holder",
        default="Robert Edward Evans / WK Precision Enterprise LLC",
        help="Copyright / rights holder",
    )
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Additional directory name to exclude (repeatable)",
    )
    parser.add_argument("--dry-run", action="store_true", help="Preview changes without modifying files")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit with code 1 if any target files lack a license header",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if not args.root.exists():
        print(f"Error: path does not exist: {args.root}", file=sys.stderr)
        return 1

    excludes = set(DEFAULT_EXCLUDE_DIRS) | set(args.exclude_dir)
    updated, skipped = process_directory(
        root=args.root,
        license_type=args.license,
        year=args.year,
        holder=args.holder,
        exclude_dirs=excludes,
        dry_run=args.dry_run,
        check_only=args.check,
    )
    print(f"Summary: updated={updated}, skipped={skipped}")
    if args.check and updated > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
0#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, SHA-256 hashes, and baseline drift."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path, exclude_dirs: set[str]) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        current_resolved = current_path.resolve()

        if current_resolved == out_resolved or out_resolved in current_resolved.parents:
            dirs[:] = []
            continue

        dirs[:] = sorted(
            d for d in dirs
            if d not in exclude_dirs and not (current_path / d).is_symlink()
        )

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

    return records


def load_baseline_entries(baseline_path: Path, root: Path) -> list[dict]:
    """Load expected items from a SHA-256 manifest or CSV file."""
    if not baseline_path.is_file():
        raise FileNotFoundError(f"Baseline file does not exist: {baseline_path}")

    entries: list[dict] = []
    if baseline_path.suffix.lower() == ".csv":
        with baseline_path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for idx, row in enumerate(reader, start=1):
                clean_row = {k.strip(): (v or "").strip() for k, v in row.items() if k}
                digest = (
                    clean_row.get("sha256")
                    or clean_row.get("sha256_digest")
                    or clean_row.get("expected_sha256")
                    or ""
                ).lower()
                raw_path = (
                    clean_row.get("path")
                    or clean_row.get("file_path")
                    or clean_row.get("identifier")
                    or clean_row.get("rule_id")
                    or f"csv_row_{idx}"
                )
                resolved_path = str((root / raw_path).resolve()) if not Path(raw_path).is_absolute() else str(Path(raw_path).resolve())
                entries.append({
                    "source_ref": raw_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest if SHA256_RE.match(digest) else "",
                })
    else:
        for line_no, raw_line in enumerate(baseline_path.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            match = MANIFEST_LINE_RE.match(line)
            if match:
                digest, rel_path = match.group(1).lower(), match.group(2).strip()
                resolved_path = str((root / rel_path).resolve()) if not Path(rel_path).is_absolute() else str(Path(rel_path).resolve())
                entries.append({
                    "source_ref": rel_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest,
                })
            else:
                entries.append({
                    "source_ref": f"manifest_line_{line_no}",
                    "resolved_path": "",
                    "expected_sha256": "",
                    "parse_error": f"Unrecognized manifest line: {line}",
                })
    return entries


def compare_against_baseline(records: list[dict], baseline_entries: list[dict], root: Path) -> list[dict]:
    """Return drift records for missing or digest-changed items."""
    by_resolved_path: dict[str, dict] = {}
    by_basename: dict[str, list[dict]] = {}
    all_observed_digests: set[str] = set()

    for rec in records:
        if rec.get("kind") not in ("file", "archive"):
            continue
        p = Path(rec["path"])
        resolved = str(p.resolve())
        by_resolved_path[resolved] = rec
        by_basename.setdefault(p.name, []).append(rec)
        if rec.get("sha256"):
            all_observed_digests.add(rec["sha256"].lower())

    drift_events: list[dict] = []
    seen_events: set[tuple[str, str, str]] = set()

    for item in baseline_entries:
        source_ref = item["source_ref"]
        expected_sha = item.get("expected_sha256", "")
        resolved_path = item.get("resolved_path", "")

        matched_rec = by_resolved_path.get(resolved_path) if resolved_path else None
        iargs.checkhead.returncodebranch.returncodestatus.returncodefsck.returncodeprintf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        else:
            fpath.write_text(new_content, encoding="utf-8")
            print(f"[UPDATED] Prepended {license_type} header: {fpath}")

    return updated_count, skipped_count


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Prepend license/copyright headers to Python, Go, shell, and JS/TS files."
    )
    parser.add_argument("root", type=Path, help="Target file or repository directory")
    parser.add_argument(
        "--license",
        choices=["MIT", "Apache-2.0", "Proprietary-Commercial"],
        default="MIT",
        help="License header profile",
    )
    parser.add_argument("--year", type=int, default=2026, help="Copyright year")
    parser.add_argument(
        "--holder",
        default="Robert Edward Evans / WK Precision Enterprise LLC",
        help="Copyright / rights holder",
    )
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Additional directory name to exclude (repeatable)",
    )
    parser.add_argument("--dry-run", action="store_true", help="Preview changes without modifying files")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit with code 1 if any target files lack a license header",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if not args.root.exists():
        print(f"Error: path does not exist: {args.root}", file=sys.stderr)
        return 1

    excludes = set(DEFAULT_EXCLUDE_DIRS) | set(args.exclude_dir)
    updated, skipped = process_directory(
        root=args.root,
        license_type=args.license,
        year=args.year,
        holder=args.holder,
        exclude_dirs=excludes,
        dry_run=args.dry_run,
        check_only=args.check,
    )
    print(f"Summary: updated={updated}, skipped={skipped}")
    if args.check and updated > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
0#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, SHA-256 hashes, and baseline drift."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path, exclude_dirs: set[str]) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        current_resolved = current_path.resolve()

        if current_resolved == out_resolved or out_resolved in current_resolved.parents:
            dirs[:] = []
            continue

        dirs[:] = sorted(
            d for d in dirs
            if d not in exclude_dirs and not (current_path / d).is_symlink()
        )

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

    return records


def load_baseline_entries(baseline_path: Path, root: Path) -> list[dict]:
    """Load expected items from a SHA-256 manifest or CSV file."""
    if not baseline_path.is_file():
        raise FileNotFoundError(f"Baseline file does not exist: {baseline_path}")

    entries: list[dict] = []
    if baseline_path.suffix.lower() == ".csv":
        with baseline_path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for idx, row in enumerate(reader, start=1):
                clean_row = {k.strip(): (v or "").strip() for k, v in row.items() if k}
                digest = (
                    clean_row.get("sha256")
                    or clean_row.get("sha256_digest")
                    or clean_row.get("expected_sha256")
                    or ""
                ).lower()
                raw_path = (
                    clean_row.get("path")
                    or clean_row.get("file_path")
                    or clean_row.get("identifier")
                    or clean_row.get("rule_id")
                    or f"csv_row_{idx}"
                )
                resolved_path = str((root / raw_path).resolve()) if not Path(raw_path).is_absolute() else str(Path(raw_path).resolve())
                entries.append({
                    "source_ref": raw_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest if SHA256_RE.match(digest) else "",
                })
    else:
        for line_no, raw_line in enumerate(baseline_path.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            match = MANIFEST_LINE_RE.match(line)
            if match:
                digest, rel_path = match.group(1).lower(), match.group(2).strip()
                resolved_path = str((root / rel_path).resolve()) if not Path(rel_path).is_absolute() else str(Path(rel_path).resolve())
                entries.append({
                    "source_ref": rel_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest,
                })
            else:
                entries.append({
                    "source_ref": f"manifest_line_{line_no}",
                    "resolved_path": "",
                    "expected_sha256": "",
                    "parse_error": f"Unrecognized manifest line: {line}",
                })
    return entries


def compare_against_baseline(records: list[dict], baseline_entries: list[dict], root: Path) -> list[dict]:
    """Return drift records for missing or digest-changed items."""
    by_resolved_path: dict[str, dict] = {}
    by_basename: dict[str, list[dict]] = {}
    all_observed_digests: set[str] = set()

    for rec in records:
        if rec.get("kind") not in ("file", "archive"):
            continue
        p = Path(rec["path"])
        resolved = str(p.resolve())
        by_resolved_path[resolved] = rec
        by_basename.setdefault(p.name, []).append(rec)
        if rec.get("sha256"):
            all_observed_digests.add(rec["sha256"].lower())

    drift_events: list[dict] = []
    seen_events: set[tuple[str, str, str]] = set()

    for item in baseline_entries:
        source_ref = item["source_ref"]
        expected_sha = item.get("expected_sha256", "")
        resolved_path = item.get("resolved_path", "")

        matched_rec = by_resolved_path.get(resolved_path) if resolved_path else None
        if matched_rec is None and source_ref:
            candidates = by_basename.get(Path(source_ref).name, [])
            if len(candidates) == 1:
                matched_rec = candidates[0]

        if matched_rec is None:
            # If expected_sha exists anywhere in indexed files, treat as moved/present; otherwise missing
            if expected_sha and expected_sha in all_observed_digests:
                continue
            event_key = ("missing", source_ref, expected_sha)
            if event_key not in seen_events:
                seen_events.add(event_key)
                drift_events.append({
                    "event_id": sha256_bytes(f"missing:{source_ref}:{expected_sha}".encode()),
                    "status": "missing",
                    "source_ref": source_ref,
                    "observed_path": matched_rec["path"] if matched_rec else "",
                    "expected_sha256": expected_sha,
                    "actual_sha256": "",
                    "detail": item.get("parse_error", "Target item not found in indexed files"),
                })
        else:
            actual_sha = (matched_rec.get("sha256") or "").lower()
            if expected_sha and actual_sha != expected_sha:
                event_key = ("changed", matched_rec["path"], f"{expected_sha}->{actual_sha}")
                if event_key not in seen_events:
                    seen_events.add(event_key)
                    drift_events.append({
                        "event_id": sha256_bytes(f"changed:{matched_rec['path']}:{expected_sha}:{actual_sha}".encode()),
                        "status": "changed",
                        "source_ref": source_ref,
                        "observed_path": matched_rec["path"],
                        "expected_sha256": expected_sha,
                        "actual_sha25adpbetty-pipeline.service# 1. Stage a sample JSONL batch and generate its inbox manifest
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' | sudo tee /srv/adpbetty/inbox/batch_001.jsonl >/dev/null
(cd /srv/adpbetty/inbox && sudo sh -c 'sha256sum batch_001.jsonl > MANIFEST.sha256')

# 2. Trigger the hardened offline service
sudo systemctl start adpbetty-pipeline.service

# 3. Verify output manifest checksums in /srv/adpbetty/out
(cd /srv/adpbetty/out && sha256sum -c MANIFEST.sha256)
sudo systemctl daemon-reload
sudo systemctl enable --now adpbetty-pipeline.timer
systemctl list-timers adpbetty-pipeline.timer
[Unit]
Description=Scheduled Offline Run for adpBetty Data Pipeline

[Timer]
OnCalendar=hourly
RandomizedDelaySec=120
Persistent=true
Unit=adpbetty-pipeline.service

[Install]
WantedBy=timers.target
# Reload unit definitions and run the service once
sudo systemctl daemon-reload
sudo systemctl start adpbetty-pipeline.service

# Check unit exit state and sandbox properties
systemctl status adpbetty-pipeline.service
systemd-analyze security adpbetty-pipeline.service

# Inspect journal output for this run
sudo journalctl -u adpbetty-pipeline.service -n 50 --no-pager
[Service]
Type=oneshot
User=adpbetty
Group=adpbetty
WorkingDirectory=/srv/adpbetty/inbox

# Abort immediately if inbox MANIFEST.sha256 is missing or any file fails SHA-256 verification
ExecStartPre=/usr/bin/sha256sum --check --strict /srv/adpbetty/inbox/MANIFEST.sha256

# Run offline deduplication and output manifest generation
ExecStart=/usr/bin/python3 /srv/adpbetty/pipeline/ingest_dedup.py \
  --input-dir /srv/adpbetty/inbox \
  --out-dir /srv/adpbetty/out
sudo useradd --system --no-create-home --shell /usr/sbin/nologin adpbetty
sudo mkdir -p /srv/adpbetty/inbox /srv/adpbetty/out /srv/adpbetty/pipeline
sudo cp pipeline/ingest_dedup.py /srv/adpbetty/pipeline/
sudo chown -R root:root /srv/adpbetty
sudo chmod -R a+rX /srv/adpbetty
sudo chown adpbetty:adpbetty /srv/adpbetty/out
sudo chmod 0750 /srv/adpbetty/out
[Unit]
Description=adpBetty Offline Data Ingestion Pipeline
After=local-fs.target
ConditionPathIsDirectory=/srv/adpbetty/inbox
ConditionPathIsDirectory=/srv/adpbetty/out

[Service]
Type=oneshot
User=adpbetty
Group=adpbetty
WorkingDirectory=/srv/adpbetty

# Pipeline execution (offline, read-only inbox, write to out)
ExecStart=/usr/bin/python3 /srv/adpbetty/pipeline/ingest_dedup.py \
  --input-dir /srv/adpbetty/inbox \
  --out-dir /srv/adpbetty/out

# Network & filesystem isolation
PrivateNetwork=yes
ProtectSystem=strict
ProtectHome=yes
ReadOnlyPaths=/srv/adpbetty
ReadWritePaths=/srv/adpbetty/out
PrivateTmp=yes

# Privilege & kernel hardening
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

# Resource ceilings
CPUQuota=200%
MemoryMax=1G
MemorySwapMax=0
TasksMax=128

# Logging
StandardOutput=journal
StandardError=journal
SyslogIdentifier=adpbetty-pipeline

[Install]
WantedBy=multi-user.target
# 1. Confirm network mode is 'none' and read-only rootfs is true
docker inspect adpbetty-lockdown --format 'Net={{.HostConfig.NetworkMode}} ReadOnly={{.HostConfig.ReadonlyRootfs}} CapDrop={{.HostConfig.CapDrop}}'

# 2. Verify inside the container that no external interface exists and rootfs is read-only
docker run --rm --network none --read-only --cap-drop=ALL --user 65534:65534 python:3.12-slim \
  python3 -c "import os, socket; print('UID:', os.getuid()); s=socket.socket(); s.settimeout(2); s.connect(('1.1.1.1', 443))"
{
  "icc": false,
  "userland-proxy": false,
  "no-new-privileges": true,
  "live-restore": true,
  "insecure-registries": [],
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  }
}
# Block all forwarded egress from Docker subnets (172.16.0.0/12) to external interfaces
sudo iptables -I DOCKER-USER -s 172.16.0.0/12 ! -d 172.16.0.0/12 -j DROP

# Block forwarded IPv6 egress from Docker subnets if IPv6 is enabled
sudo ip6tables -I DOCKER-USER -s fd00::/8 ! -d fd00::/8 -j DROP
services:
  pipeline-lockdown:
    image: python:3.12-slim
    container_name: adpbetty-lockdown
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./out:/data/out:rw
    command: ["python3", "/data/inbox/ingest_dedup.py"]
#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        else:
            fpath.write_text(new_content, encoding="utf-8")
            print(f"[UPDATED] Prepended {license_type} header: {fpath}")

    return updated_count, skipped_count


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Prepend license/copyright headers to Python, Go, shell, and JS/TS files."
    )
    parser.add_argument("root", type=Path, help="Target file or repository directory")
    parser.add_argument(
        "--license",
        choices=["MIT", "Apache-2.0", "Proprietary-Commercial"],
        default="MIT",
        help="License header profile",
    )
    parser.add_argument("--year", type=int, default=2026, help="Copyright year")
    parser.add_argument(
        "--holder",
        default="Robert Edward Evans / WK Precision Enterprise LLC",
        help="Copyright / rights holder",
    )
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Additional directory name to exclude (repeatable)",
    )
    parser.add_argument("--dry-run", action="store_true", help="Preview changes without modifying files")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit with code 1 if any target files lack a license header",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if not args.root.exists():
        print(f"Error: path does not exist: {args.root}", file=sys.stderr)
        return 1

    excludes = set(DEFAULT_EXCLUDE_DIRS) | set(args.exclude_dir)
    updated, skipped = process_directory(
        root=args.root,
        license_type=args.license,
        year=args.year,
        holder=args.holder,
        exclude_dirs=excludes,
        dry_run=args.dry_run,
        check_only=args.check,
    )
    print(f"Summary: updated={updated}, skipped={skipped}")
    if args.check and updated > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
0#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, SHA-256 hashes, and baseline drift."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path, exclude_dirs: set[str]) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        current_resolved = current_path.resolve()

        if current_resolved == out_resolved or out_resolved in current_resolved.parents:
            dirs[:] = []
            continue

        dirs[:] = sorted(
            d for d in dirs
            if d not in exclude_dirs and not (current_path / d).is_symlink()
        )

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

    return records


def load_baseline_entries(baseline_path: Path, root: Path) -> list[dict]:
    """Load expected items from a SHA-256 manifest or CSV file."""
    if not baseline_path.is_file():
        raise FileNotFoundError(f"Baseline file does not exist: {baseline_path}")

    entries: list[dict] = []
    if baseline_path.suffix.lower() == ".csv":
        with baseline_path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for idx, row in enumerate(reader, start=1):
                clean_row = {k.strip(): (v or "").strip() for k, v in row.items() if k}
                digest = (
                    clean_row.get("sha256")
                    or clean_row.get("sha256_digest")
                    or clean_row.get("expected_sha256")
                    or ""
                ).lower()
                raw_path = (
                    clean_row.get("path")
                    or clean_row.get("file_path")
                    or clean_row.get("identifier")
                    or clean_row.get("rule_id")
                    or f"csv_row_{idx}"
                )
                resolved_path = str((root / raw_path).resolve()) if not Path(raw_path).is_absolute() else str(Path(raw_path).resolve())
                entries.append({
                    "source_ref": raw_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest if SHA256_RE.match(digest) else "",
                })
    else:
        for line_no, raw_line in enumerate(baseline_path.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            match = MANIFEST_LINE_RE.match(line)
            if match:
                digest, rel_path = match.group(1).lower(), match.group(2).strip()
                resolved_path = str((root / rel_path).resolve()) if not Path(rel_path).is_absolute() else str(Path(rel_path).resolve())
                entries.append({
                    "source_ref": rel_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest,
                })
            else:
                entries.append({
                    "source_ref": f"manifest_line_{line_no}",
                    "resolved_path": "",
                    "expected_sha256": "",
                    "parse_error": f"Unrecognized manifest line: {line}",
                })
    return entries


def compare_against_baseline(records: list[dict], baseline_entries: list[dict], root: Path) -> list[dict]:
    """Return drift records for missing or digest-changed items."""
    by_resolved_path: dict[str, dict] = {}
    by_basename: dict[str, list[dict]] = {}
    all_observed_digests: set[str] = set()

    for rec in records:
        if rec.get("kind") not in ("file", "archive"):
            continue
        p = Path(rec["path"])
        resolved = str(p.resolve())
        by_resolved_path[resolved] = rec
        by_basename.setdefault(p.name, []).append(rec)
        if rec.get("sha256"):
            all_observed_digests.add(rec["sha256"].lower())

    drift_events: list[dict] = []
    seen_events: set[tuple[str, str, str]] = set()

    for item in baseline_entries:
        source_ref = item["source_ref"]
        expected_sha = item.get("expected_sha256", "")
        resolved_path = item.get("resolved_path", "")

        matched_rec = by_resolved_path.get(resolved_path) if resolved_path else None
        if matched_rec is None and source_ref:
            candidates = by_basename.get(Path(source_ref).name, [])
            if len(candidates) == 1:
                matched_rec = candidates[0]

        if matched_rec is None:
            # If expected_sha exists anywhere in indexed files, treat as moved/present; otherwise missing
            if expected_sha and expected_sha in all_observed_digests:
                continue
            event_key = ("missing", source_ref, expected_sha)
            if event_key not in seen_events:
                seen_events.add(event_key)
                drift_events.append({
                    "event_id": sha256_bytes(f"missing:{source_ref}:{expected_sha}".encode()),
                    "status": "missing",
                    "source_ref": source_ref,
                    "observed_path": matched_rec["path"] if matched_rec else "",
                    "expected_sha256": expected_sha,
                    "actual_sha256": "",
                    "detail": item.get("parse_error", "Target item not found in indexed files"),
                })
        else:
            actual_sha = (matched_rec.get("sha256") or "").lower()
            if expected_sha and actual_sha != expected_sha:
                event_key = ("changed", matched_rec["path"], f"{expected_sha}->{actual_sha}")
                if event_key not in seen_events:
                    seen_events.add(event_key)
                    drift_events.append({
                        "event_id": sha256_bytes(f"changed:{matched_rec['path']}:{expected_sha}:{actual_sha}".encode()),
                        "status": "changed",
                        "source_ref": source_ref,
                        "observed_path": matched_rec["path"],
                        "expected_sha256": expected_sha,
                        "actual_sha256": actual_sha,
                        "deta# Preview changes across a repository without writing files
python3 apply_license_headers.py . --license MIT --year 2026 --dry-run

# Apply headers in place and skip files that already have license/copyright text
python3 apply_license_headers.py . --license MIT --year 2026

# Verify in CI that all source files have headers (exits 1 if any are missing)
python3 apply_license_headers.py . --license MIT --year 2026 --check
#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        else:
            fpath.write_text(new_content, encoding="utf-8")
            print(f"[UPDATED] Prepended {license_type} header: {fpath}")

    return updated_count, skipped_count


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Prepend license/copyright headers to Python, Go, shell, and JS/TS files."
    )
    parser.add_argument("root", type=Path, help="Target file or repository directory")
    parser.add_argument(
        "--license",
        choices=["MIT", "Apache-2.0", "Proprietary-Commercial"],
        default="MIT",
        help="License header profile",
    )
    parser.add_argument("--year", type=int, default=2026, help="Copyright year")
    parser.add_argument(
        "--holder",
        default="Robert Edward Evans / WK Precision Enterprise LLC",
        help="Copyright / rights holder",
    )
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Additional directory name to exclude (repeatable)",
    )
    parser.add_argument("--dry-run", action="store_true", help="Preview changes without modifying files")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit with code 1 if any target files lack a license header",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if not args.root.exists():
        print(f"Error: path does not exist: {args.root}", file=sys.stderr)
        return 1

    excludes = set(DEFAULT_EXCLUDE_DIRS) | set(args.exclude_dir)
    updated, skipped = process_directory(
        root=args.root,
        license_type=args.license,
        year=args.year,
        holder=args.holder,
        exclude_dirs=excludes,
        dry_run=args.dry_run,
        check_only=args.check,
    )
    print(f"Summary: updated={updated}, skipped={skipped}")
    if args.check and updated > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, SHA-256 hashes, and baseline drift."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path, exclude_dirs: set[str]) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        current_resolved = current_path.resolve()

        if current_resolved == out_resolved or out_resolved in current_resolved.parents:
            dirs[:] = []
            continue

        dirs[:] = sorted(
            d for d in dirs
            if d not in exclude_dirs and not (current_path / d).is_symlink()
        )

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

    return records


def load_baseline_entries(baseline_path: Path, root: Path) -> list[dict]:
    """Load expected items from a SHA-256 manifest or CSV file."""
    if not baseline_path.is_file():
        raise FileNotFoundError(f"Baseline file does not exist: {baseline_path}")

    entries: list[dict] = []
    if baseline_path.suffix.lower() == ".csv":
        with baseline_path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for idx, row in enumerate(reader, start=1):
                clean_row = {k.strip(): (v or "").strip() for k, v in row.items() if k}
                digest = (
                    clean_row.get("sha256")
                    or clean_row.get("sha256_digest")
                    or clean_row.get("expected_sha256")
                    or ""
                ).lower()
                raw_path = (
                    clean_row.get("path")
                    or clean_row.get("file_path")
                    or clean_row.get("identifier")
                    or clean_row.get("rule_id")
                    or f"csv_row_{idx}"
                )
                resolved_path = str((root / raw_path).resolve()) if not Path(raw_path).is_absolute() else str(Path(raw_path).resolve())
                entries.append({
                    "source_ref": raw_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest if SHA256_RE.match(digest) else "",
                })
    else:
        for line_no, raw_line in enumerate(baseline_path.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            match = MANIFEST_LINE_RE.match(line)
            if match:
                digest, rel_path = match.group(1).lower(), match.group(2).strip()
                resolved_path = str((root / rel_path).resolve()) if not Path(rel_path).is_absolute() else str(Path(rel_path).resolve())
                entries.append({
                    "source_ref": rel_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest,
                })
            else:
                entries.append({
                    "source_ref": f"manifest_line_{line_no}",
                    "resolved_path": "",
                    "expected_sha256": "",
                    "parse_error": f"Unrecognized manifest line: {line}",
                })
    return entries


def compare_against_baseline(records: list[dict], baseline_entries: list[dict], root: Path) -> list[dict]:
    """Return drift records for missing or digest-changed items."""
    by_resolved_path: dict[str, dict] = {}
    by_basename: dict[str, list[dict]] = {}
    all_observed_digests: set[str] = set()

    for rec in records:
        if rec.get("kind") not in ("file", "archive"):
            continue
        p = Path(rec["path"])
        resolved = str(p.resolve())
        by_resolved_path[resolved] = rec
        by_basename.setdefault(p.name, []).append(rec)
        if rec.get("sha256"):
            all_observed_digests.add(rec["sha256"].lower())

    drift_events: list[dict] = []
    seen_events: set[tuple[str, str, str]] = set()

    for item in baseline_entries:
        source_ref = item["source_ref"]
        expected_sha = item.get("expected_sha256", "")
        resolved_path = item.get("resolved_path", "")

        matched_rec = by_resolved_path.get(resolved_path) if resolved_path else None
        if matched_rec is None and source_ref:
            candidates = by_basename.get(Path(source_ref).name, [])
            if len(candidates) == 1:
                matched_rec = candidates[0]

        if matched_rec is None:
            # If expected_sha exists anywhere in indexed files, treat as moved/present; otherwise missing
            if expected_sha and expected_sha in all_observed_digests:
                continue
            event_key = ("missing", source_ref, expected_sha)
            if event_key not in seen_events:
                seen_events.add(event_key)
                drift_events.append({
                    "event_id": sha256_bytes(f"missing:{source_ref}:{expected_sha}".encode()),
                    "status": "missing",
                    "source_ref": source_ref,
                    "observed_path": matched_rec["path"] if matched_rec else "",
                    "expected_sha256": expected_sha,
                    "actual_sha256": "",
                    "detail": item.get("parse_error", "Target item not found in indexed files"),
                })
        else:
            actual_sha = (matched_rec.get("sha256") or "").lower()
            if expected_sha and actual_sha != expected_sha:
                event_key = ("changed", matched_rec["path"], f"{expected_sha}->{actual_sha}")
                if event_key not in seen_events:
                    seen_events.add(event_key)
                    drift_events.append({
                        "event_id": sha256_bytes(f"changed:{matched_rec['path']}:{expected_sha}:{actual_sha}".encode()),
                        "status": "changed",
                        "source_ref": source_ref,
                        "observed_path": matched_rec["path"],
                        "expected_sha256": expected_sha,
                        "actual_sha256": actual_sha,
                        "detail": "SHA-256 digest differs from baseline",
                    })

    return drift_events


def write_master_outputs(records: list[dict], out_dir: Path, drift_events: list[dict] | None = None) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "master_records.jsonl"
    drift_jsonl_path = out_dir / "drift_report.jsonl"
    db_path = out_dir / "master_tracker.db"
    manifest_path = out_dir / "MASTER_MANIFEST.sha256"

    seen: set[str] = set()
    unique_records: list[dict] = []
    for rec in records:
        rid = rec["record_id"]
        if rid not in seen:
            seen.add(rid)
            unique_records.append(rec)

    events = drift_events or []

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for rec in unique_records:
            jf.write(json.dumps(rec, sort_keys=True) + "\n")

    with drift_jsonl_path.open("w", encoding="utf-8") as df:
        for ev in events:
            df.write(json.dumps(ev, sort_keys=True) + "\n")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master_records (
                record_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                archive_count INTEGER NOT NULL,
                meta_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS drift_events (
                event_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                source_ref TEXT NOT NULL,
                observed_path TEXT NOT NULL,
                expected_sha256 TEXT NOT NULL,
                actual_sha256 TEXT NOT NULL,
                detail TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS tracker_summary AS
            SELECT
                kind,
                COUNT(*) AS item_count,
                SUM(size) AS total_bytes,
                SUM(archive_count) AS total_archive_members
            FROM master_records
            GROUP BY kind
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS drift_summary AS
            SELECT
                status,
                COUNT(*) AS event_count
            FROM drift_events
            GROUP BY status
            ORDER BY status
            """
        )
        for rec in unique_records:
            conn.execute(
                """
                INSERT OR REPLACE INTO master_records (
                    record_id, kind, path, size, sha256, archive_count, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["record_id"],
                    rec["kind"],
                    rec["path"],
                    rec["size"],
                    rec["sha256"],
                    rec["archive_count"],
                    rec["meta_json"],
                ),
            )
        for ev in events:
            conn.execute(
                """
                INSERT OR REPLACE INTO drift_events (
                    event_id, status, source_ref, observed_path,
                    expected_sha256, actual_sha256, detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev["event_id"],
                    ev["status"],
                    ev["source_ref"],
                    ev["observed_path"],
                    ev["expected_sha256"],
                    ev["actual_sha256"],
                    ev["detail"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    with manifest_path.open("w", encoding="utf-8") as mf:
        for artifact in (jsonl_path, drift_jsonl_path, db_path):
            mf.write(f"{sha256_file(artifact)}  {artifact.name}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Master tracker for files, archives, Git state, SHA-256, and drift.")
    parser.add_argument("--root", type=Path, required=True, help="Root workspace directory to scan")
    parser.add_argument("--out-dir", type=Path, required=True, help="Destination directory for outputs")
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Optional SHA-256 manifest or CSV file to compare against for missing/changed items",
    )
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Directory name to skip (repeatable; e.g., .git, __pycache__, .venv)",
    )
    args = parser.parse_args()

    excludes = {"__pycache__", ".venv", "venv", "node_modules", *args.exclude_dir}
    records = collect_records(args.root, args.out_dir, excludes)
    drift_events: list[dict] = []
    if args.baseline is not None:
        baseline_entries = load_baseline_entries(args.baseline, args.root)
        drift_events = compare_against_baseline(records, baseline_entries, args.root)
    write_master_outputs(records, args.out_dir, drift_events)


if __name__ == "__main__":
    main()
head.returncodebranch.returncodeartifact.nameartifact.name1artifact.nameartifact.name
#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, and SHA-256 manifests."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(sargs.baselinename: Verify Governance Keys, Badges, Permissions & License

on:
  push:
    branches: ["main", "master"]
  pull_request:
    branches: ["main", "master"]

permissions:
  contents: read

jobs:
  verify-governance:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install pytest
        run: python -m pip install --upgrade pip pytest

      - name: Expand and verify governance bundle
        run: |
          python3 master_access_license_expand.py \
            --out-dir /tmp/governance_bundle \
            --license MIT \
            --effective-date 2026-12-13
          python3 verify_access_license_bundle.py \
            --bundle-dir /tmp/governance_bundle

      - name: Run pytest governance tests
        run: pytest -v tests/test_master_access_license.py
head.returncodebranch.returncodeartifact.nameartifact.name1artifact.nameartifact.namefrom __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest


def _load_module(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _resolve_scripts(tmp_path: Path, repo_root: Path) -> tuple[Path, Path]:
    expand_candidates = (
        repo_root / "master_access_license_expand.py",
        repo_root / "scripts" / "master_access_license_expand.py",
        tmp_path / "master_access_license_expand.py",
    )
    verify_candidates = (
        repo_root / "verify_access_license_bundle.py",
        repo_root / "scripts" / "verify_access_license_bundle.py",
        tmp_path / "verify_access_license_bundle.py",
    )
    expand_script = next((p for p in expand_candidates if p.is_file()), None)
    verify_script = next((p for p in verify_candidates if p.is_file()), None)
    assert expand_script is not None, "master_access_license_expand.py not found"
    assert verify_script is not None, "verify_access_license_bundle.py not found"
    return expand_script, verify_script


@pytest.mark.parametrize("license_name", ["MIT", "Apache-2.0", "Proprietary-Commercial"])
def test_expand_and_verify_across_licenses(tmp_path: Path, license_name: str) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    expand_script, verify_script = _resolve_scripts(tmp_path, repo_root)
    out_dir = tmp_path / f"governance_{license_name.lower()}"

    gen_proc = subprocess.run(
        [
            sys.executable,
            str(expand_script),
            "--out-dir",
            str(out_dir),
            "--license",
            license_name,
            "--effective-date",
            "2026-12-13",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert gen_proc.returncode == 0, f"Generator failed:\n{gen_proc.stdout}\n{gen_proc.stderr}"

    ver_proc = subprocess.run(
        [sys.executable, str(verify_script), "--bundle-dir", str(out_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ver_proc.returncode == 0, f"Verifier failed:\n{ver_proc.stdout}\n{ver_proc.stderr}"

    meta = json.loads((out_dir / "license_metadata.json").read_text(encoding="utf-8"))
    assert meta["license_type"] == license_name


def test_role_permissions_and_tamper_detection(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    expand_script, verify_script = _resolve_scripts(tmp_path, repo_root)
    verifier = _load_module("verify_access_license_bundle", verify_script)
    out_dir = tmp_path / "governance_check"

    gen_proc = subprocess.run(
        [sys.executable, str(expand_script), "--out-dir", str(out_dir), "--license", "MIT"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert gen_proc.returncode == 0

    badges_data = json.loads((out_dir / "badges_permissions.json").read_text(encoding="utf-8"))
    assert verifier.has_permission(badges_data, "super_master", "keys:rotate-and-revoke") is True
    assert verifier.has_permission(badges_data, "super_master", "license:grant-and-audit") is True
    assert verifier.has_permission(badges_data, "readonly_verifier", "repo:read") is True
    assert verifier.has_permission(badges_data, "readonly_verifier", "repo:admin") is False
    assert verifier.has_permission(badges_data, "unknown_role", "repo:read") is False

    # Tamper with LICENSE after generation and confirm verifier catches the manifest mismatch
    with (out_dir / "LICENSE").open("a", encoding="utf-8") as fh:
        fh.write("\n# Unauthorized post-manifest edit\n")

    tamper_proc = subprocess.run(
        [sys.executable, str(verify_script), "--bundle-dir", str(out_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert tamper_proc.returncode != 0
    assert "SHA-256 mismatch for LICENSE" in tamper_proc.stderr
importlib.utilspec.loaderpython3 master_access_license_expand.py \
  --out-dir ./governance_expanded \
  --license MIT \
  --effective-date 2026-12-13

sha256sum -c ./governance_expanded/MANIFEST.sha256
#!/usr/bin/env python3
"""Verify integrity, key hierarchy invariants, role permissions, and license metadata."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import sys
from pathlib import Path
from typing import Any

MANIFEST_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")
REQUIRED_FILES = (
    "master_keys_registry.json",
    "badges_permissions.json",
    "BADGES_AND_PERMISSIONS.md",
    "LICENSE",
    "license_metadata.json",
    "MANIFEST.sha256",
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def verify_manifest(bundle_dir: Path) -> list[str]:
    errors: list[str] = []
    for fname in REQUIRED_FILES:
        if not (bundle_dir / fname).is_file():
            errors.append(f"Missing required artifact: {fname}")
    if errors:
        return errors

    manifest_path = bundle_dir / "MANIFEST.sha256"
    expected_map: dict[str, str] = {}
    for line_no, raw_line in enumerate(manifest_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        match = MANIFEST_LINE_RE.match(line)
        if not match:
            errors.append(f"Malformed MANIFEST.sha256 line {line_no}: {raw_line!r}")
            continue
        digest, rel_name = match.group(1).lower(), Path(match.group(2).strip()).name
        expected_map[rel_name] = digest

    for fname, expected_digest in expected_map.items():
        target = bundle_dir / fname
        if not target.is_file():
            errors.append(f"Manifest target missing on disk: {fname}")
            continue
        actual_digest = sha256_file(target)
        if not hmac.compare_digest(actual_digest, expected_digest):
            errors.append(f"SHA-256 mismatch for {fname}: expected={expected_digest} actual={actual_digest}")

    return errors


def verify_keys_and_badges(bundle_dir: Path) -> list[str]:
    errors: list[str] = []
    keys_data: dict[str, Any] = json.loads((bundle_dir / "master_keys_registry.json").read_text(encoding="utf-8"))
    badges_data: dict[str, Any] = json.loads((bundle_dir / "badges_permissions.json").read_text(encoding="utf-8"))

    hierarchy = keys_data.get("key_hierarchy", {})
    master = hierarchy.get("master_authority", {})
    signing = hierarchy.get("signing_subkey", {})
    attestation = hierarchy.get("artifact_attestation_key", {})

    if not master.get("forbid_parent_with_child_reuse"):
        errors.append("Key hierarchy must enforce forbid_parent_with_child_reuse=True")
    if signing.get("parent_key_id") != master.get("key_id"):
        errors.append("Signing subkey parent_key_id must match master key_id")
    if attestation.get("parent_key_id") != signing.get("key_id"):
        errors.append("Attestation key parent_key_id must match signing subkey key_id")

    if badges_data.get("default_effect") != "deny":
        errors.append("Badge policy default_effect must be 'deny'")

    badges = badges_data.get("badges", [])
    roles_seen = {b.get("role") for b in badges}
    for required_role in ("super_master", "maintainer_auditor", "readonly_verifier"):
        if required_role not in roles_seen:
            errors.append(f"Missing required governance role: {required_role}")

    for badge in badges:
        if badge.get("role") == "super_master" and not badge.get("requires_signed_commits"):
            errors.append("super_master badge must require signed commits")
        if badge.get("role") == "readonly_verifier":
            forbidden = {"repo:write", "repo:admin", "keys:rotate-and-revoke", "license:grant-and-audit"}
            overlap = forbidden.intersection(set(badge.get("permissions", [])))
            if overlap:
                errors.append(f"readonly_verifier holds forbidden write/admin permissions: {sorted(overlap)}")

    return errors


def verify_license(bundle_dir: Path) -> list[str]:
    errors: list[str] = []
    license_path = bundle_dir / "LICENSE"
    meta_path = bundle_dir / "license_metadata.json"

    license_text = license_path.read_text(encoding="utf-8").strip()
    if not license_text:
        errors.append("LICENSE file is empty")

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    actual_license_sha = sha256_file(license_path)
    if not hmac.compare_digest(actual_license_sha, str(meta.get("license_file_sha256", "")).lower()):
        errors.append("license_metadata.json license_file_sha256 does not match LICENSE file")

    return errors


def has_permission(badges_data: dict[str, Any], role: str, permission: str) -> bool:
    if badges_data.get("default_effect") != "deny":
        return False
    for badge in badges_data.get("badges", []):
        if badge.get("role") == role:
            return permission in set(badge.get("permissions", []))
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify expanded keys, badges, permissions, and license bundle.")
    parser.add_argument("--bundle-dir", type=Path, required=True, help="Directory generated by master_access_license_expand.py")
    args = parser.parse_args(argv)

    if not args.bundle_dir.is_dir():
        print(f"Error: bundle directory does not exist: {args.bundle_dir}", file=sys.stderr)
        return 1

    all_errors = [
        *verify_manifest(args.bundle_dir),
        *verify_keys_and_badges(args.bundle_dir),
        *verify_license(args.bundle_dir),
    ]
    if all_errors:
        for err in all_errors:
            print(f"[FAIL] {err}", file=sys.stderr)
        return 1

    print(f"[OK] Verified governance bundle at {args.bundle_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
#!/usr/bin/env python3
"""Automatically expand Master Keys, Badges, Permissions, and License artifacts."""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_ROLES_BADGES: list[dict[str, Any]] = [
    {
        "badge_id": "BADGE-SUPER-MASTER",
        "role": "super_master",
        "label": "Super Master Authority",
        "authority_basis": "Sole Managing Principal / Authorized Owner",
        "permissions": [
            "repo:read",
            "repo:write",
            "repo:admin",
            "branch-protection:enforce",
            "release:sign-and-publish",
            "keys:rotate-and-revoke",
            "license:grant-and-audit",
        ],
        "requires_signed_commits": True,
        "mfa_required": True,
    },
    {
        "badge_id": "BADGE-MAINTAINER-AUDIT",
        "role": "maintainer_auditor",
        "label": "Verified Maintainer & Auditor",
        "authority_basis": "Delegated Repository Maintainer",
        "permissions": [
            "repo:read",
            "repo:write",
            "ci:trigger",
            "manifest:verify",
        ],
        "requires_signed_commits": True,
        "mfa_required": True,
    },
    {
        "badge_id": "BADGE-READONLY-VERIFIER",
        "role": "readonly_verifier",
        "label": "Read-Only Integrity Verifier",
        "authority_basis": "Automated Checksum & Compliance Reader",
        "permissions": [
            "repo:read",
            "manifest:verify",
            "report:read",
        ],
        "requires_signed_commits": False,
        "mfa_required": False,
    },
]

LICENSE_TEMPLATES: dict[str, dict[str, str]] = {
    "MIT": {
        "spdx_id": "MIT",
        "summary": "Permissive open-source license allowing reuse, modification, and distribution with attribution and warranty disclaimer.",
    },
    "Apache-2.0": {
        "spdx_id": "Apache-2.0",
        "summary": "Permissive open-source license with explicit patent grant, modification notice requirement, and liability disclaimer.",
    },
    "Proprietary-Commercial": {
        "spdx_id": "LicenseRef-Proprietary-Commercial",
        "summary": "All rights reserved to owner/entity; no license granted except by explicit written agreement.",
    },
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_key_hierarchy(
    owner: str,
    entity: str,
    primary_account: str,
    mirror_account: str,
    key_fingerprint: str,
    effective_date: str,
) -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "effective_date": effective_date,
        "principal": owner,
        "entity": entity,
        "accounts": {
            "primary": primary_account,
            "mirror": mirror_account,
        },
        "key_hierarchy": {
            "master_authority": {
                "tier": 0,
                "key_id": "MASTER-ROOT-01",
                "public_fingerprint": key_fingerprint,
                "custody_mode": "offline_airgapped_or_hardware_token",
                "forbid_parent_with_child_reuse": True,
                "rotation_policy": "annual_or_on_compromise",
            },
            "signing_subkey": {
                "tier": 1,
                "parent_key_id": "MASTER-ROOT-01",
                "key_id": "SIGN-COMMIT-RELEASE-01",
                "purpose": "git_commit_and_tag_signing",
                "revocation_order": ["SIGN-COMMIT-RELEASE-01", "MASTER-ROOT-01"],
            },
            "artifact_attestation_key": {
                "tier": 2,
                "parent_key_id": "SIGN-COMMIT-RELEASE-01",
                "key_id": "ATTEST-MANIFEST-SHA256-01",
                "purpose": "checksum_manifest_and_release_bundle_attestation",
            },
        },
        "zero_trust_controls": {
            "default_effect": "deny",
            "require_signed_commits": True,
            "require_linear_history": True,
            "forbid_force_push_protected_branches": True,
        },
    }


def render_license_text(license_type: str, year: int, holder: str) -> str:
    if license_type == "MIT":
        return (
            f"MIT License\n\n"
            f"Copyright (c) {year} {holder}\n\n"
            "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
            "of this software and associated documentation files (the \"Software\"), to deal\n"
            "in the Software without restriction, including without limitation the rights\n"
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n"
            "copies of the Software, and to permit persons to whom the Software is\n"
            "furnished to do so, subject to the following conditions:\n\n"
            "The above copyright notice and this permission notice shall be included in all\n"
            "copies or substantial portions of the Software.\n\n"
            "THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n"
            "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n"
            "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n"
            "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n"
            "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n"
            "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\n"
            "SOFTWARE.\n"
        )
    if license_type == "Apache-2.0":
        return (
            f"Apache License, Version 2.0\n"
            f"Copyright {year} {holder}\n\n"
            "Licensed under the Apache License, Version 2.0 (the \"License\");\n"
            "you may not use this file except in compliance with the License.\n"
            "You may obtain a copy of the License at\n\n"
            "    http://www.apache.org/licenses/LICENSE-2.0\n\n"
            "Unless required by applicable law or agreed to in writing, software\n"
            "distributed under the License is distributed on an \"AS IS\" BASIS,\n"
            "WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EXPRESS OR IMPLIED.\n"
            "See the License for the specific language governing permissions and\n"
            "limitations under the License.\n"
        )
    return (
        f"PROPRIETARY AND CONFIDENTIAL\n"
        f"Copyright (c) {year} {holder}. All Rights Reserved.\n\n"
        "No license is granted under this file except as expressly set forth in a\n"
        "signed written agreement executed by the rights holder.\n"
    )


def render_badges_markdown(badges: list[dict[str, Any]], license_type: str) -> str:
    lines = [
        "# Governance Badges & Permissions Matrix",
        "",
        f"- **Active License Profile:** `{license_type}`",
        "- **Default Policy Effect:** `DENY` unless explicitly granted",
        "",
        "| Badge ID | Role | Label | Signed Commits | MFA | Permissions |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for b in badges:
        perms = ", ".join(f"`{p}`" for p in b["permissions"])
        lines.append(
            f"| `{b['badge_id']}` | `{b['role']}` | {b['label']} | "
            f"{'Yes' if b['requires_signed_commits'] else 'No'} | "
            f"{'Yes' if b['mfa_required'] else 'No'} | {perms} |"
        )
    lines.append("")
    return "\n".join(lines)


def expand_all(
    out_dir: Path,
    owner: str,
    entity: str,
    primary_account: str,
    mirror_account: str,
    key_fingerprint: str,
    license_type: str,
    effective_date: str,
) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    year = int(effective_date[:4]) if len(effective_date) >= 4 and effective_date[:4].isdigit() else datetime.now(timezone.utc).year
    holder = f"{owner} / {entity}".strip(" /")

    keys_path = out_dir / "master_keys_registry.json"
    badges_json_path = out_dir / "badges_permissions.json"
    badges_md_path = out_dir / "BADGES_AND_PERMISSIONS.md"
    license_path = out_dir / "LICENSE"
    license_meta_path = out_dir / "license_metadata.json"
    manifest_path = out_dir / "MANIFEST.sha256"

    keys_payload = build_key_hierarchy(
        owner=owner,
        entity=entity,
        primary_account=primary_account,
        mirror_account=mirror_account,
        key_fingerprint=key_fingerprint,
        effective_date=effective_date,
    )
    keys_path.write_text(json.dumps(keys_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    badges_payload = {
        "schema_version": "1.0.0",
        "default_effect": "deny",
        "badges": DEFAULT_ROLES_BADGES,
    }
    badges_json_path.write_text(json.dumps(badges_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    badges_md_path.write_text(render_badges_markdown(DEFAULT_ROLES_BADGES, license_type), encoding="utf-8")

    license_path.write_text(render_license_text(license_type, year, holder), encoding="utf-8")
    tmpl = LICENSE_TEMPLATES[license_type]
    license_meta = {
        "license_type": license_type,
        "spdx_id": tmpl["spdx_id"],
        "copyright_year": year,
        "rights_holder": holder,
        "summary": tmpl["summary"],
        "license_file_sha256": sha256_file(license_path),
    }
    license_meta_path.write_text(json.dumps(license_meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    generated_files = [keys_path, badges_json_path, badges_md_path, license_path, license_meta_path]
    manifest_lines = [f"{sha256_file(p)}  {p.name}" for p in generated_files]
    manifest_path.write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")

    return [*generated_files, manifest_path]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Expand Master Keys, Badges, Permissions, and License files.")
    parser.add_argument("--out-dir", type=Path, default=Path("governance_expanded"), help="Output directory")
    parser.add_argument("--owner", default="Robert Edward Evans", help="Principal owner name")
    parser.add_argument("--entity", default="WK Precision Enterprise LLC", help="Associated entity name")
    parser.add_argument("--primary-account", default="re1Lucky365", help="Primary GitHub account")
    parser.add_argument("--mirror-account", default="adpsnake7-beep", help="Mirror GitHub account")
    parser.add_argument(
        "--key-fingerprint",
        default="SHA256:UNSET-PUBLIC-FINGERPRINT-PLACEHOLDER",
        help="Public key fingerprint identifier (non-secret)",
    )
    parser.add_argument(
        "--license",
        choices=sorted(LICENSE_TEMPLATES.keys()),
        default="MIT",
        help="License profile to generate",
    )
    parser.add_argument("--effective-date", default="2026-12-13", help="Effective date (YYYY-MM-DD)")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    written = expand_all(
        out_dir=args.out_dir,
        owner=args.owner,
        entity=args.entity,
        primary_account=args.primary_account,
        mirror_account=args.mirror_account,
        key_fingerprint=args.key_fingerprint,
        license_type=args.license,
        effective_date=args.effective_date,
    )
    for item in written:
        print(f"Wrote {item}")


if __name__ == "__main__":
    main()
pytest -v tests/test_master_auto_track.py
track.pyimport re


def _parse_sha256_manifest(manifest_path: Path) -> dict[str, str]:
    assert manifest_path.is_file(), f"Expected manifest at {manifest_path}"
    entries: dict[str, str] = {}
    pattern = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")
    for raw_line in manifest_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = pattern.match(line)
        assert match is not None, f"Malformed manifest line: {raw_line!r}"
        digest, filename = match.group(1).lower(), Path(match.group(2).strip()).name
        entries[filename] = digest
    return entries


def test_master_manifest_sha256_integrity_and_tamper_detection(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    script_path = _locate_script(tmp_path, repo_root)
    tracker = _load_tracker_module(script_path)

    scan_root = tmp_path / "workspace"
    out_dir = tmp_path / "out_manifest"
    scan_root.mkdir(parents=True)

    target_file = scan_root / "tracked.txt"
    target_file.write_text("initial baseline\n", encoding="utf-8")

    orig_file = tmp_path / "orig_tracked.txt"
    orig_file.write_text("expected baseline\n", encoding="utf-8")
    baseline_manifest = tmp_path / "baseline.sha256"
    baseline_manifest.write_text(f"{tracker.sha256_file(orig_file)}  tracked.txt\n", encoding="utf-8")

    proc = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--root",
            str(scan_root),
            "--out-dir",
            str(out_dir),
            "--baseline",
            str(baseline_manifest),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"CLI failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"

    expected_artifacts = ("master_records.jsonl", "drift_report.jsonl", "master_tracker.db")
    recorded_hashes = _parse_sha256_manifest(out_dir / "MASTER_MANIFEST.sha256")
    assert set(recorded_hashes.keys()) == set(expected_artifacts)

    for name in expected_artifacts:
        artifact_path = out_dir / name
        assert artifact_path.is_file(), f"Missing artifact {artifact_path}"
        actual_hash = tracker.sha256_file(artifact_path)
        assert recorded_hashes[name] == actual_hash, f"Checksum mismatch for {name}"

    # Tamper with drift_report.jsonl after execution and confirm manifest no longer matches
    drift_path = out_dir / "drift_report.jsonl"
    with drift_path.open("a", encoding="utf-8") as fh:
        fh.write('{"tampered": true}\n')

    tampered_hash = tracker.sha256_file(drift_path)
    assert tampered_hash != recorded_hashes["drift_report.jsonl"]
drift_report.jsonlimport re


def _parse_sha256_manifest(manifest_path: Path) -> dict[str, str]:
    assert manifest_path.is_file(), f"Expected manifest at {manifest_path}"
    entries: dict[str, str] = {}
    pattern = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")
    for raw_line in manifest_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = pattern.match(line)
        assert match is not None, f"Malformed manifest line: {raw_line!r}"
        digest, filename = match.group(1).lower(), Path(match.group(2).strip()).name
        entries[filename] = digest
    return entries


def test_master_manifest_sha256_integrity_and_tamper_detection(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    script_path = _locate_script(tmp_path, repo_root)
    tracker = _load_tracker_module(script_path)

    scan_root = tmp_path / "workspace"
    out_dir = tmp_path / "out_manifest"
    scan_root.mkdir(parents=True)

    target_file = scan_root / "tracked.txt"
    target_file.write_text("initial baseline\n", encoding="utf-8")

    orig_file = tmp_path / "orig_tracked.txt"
    orig_file.write_text("expected baseline\n", encoding="utf-8")
    baseline_manifest = tmp_path / "baseline.sha256"
    baseline_manifest.write_text(f"{tracker.sha256_file(orig_file)}  tracked.txt\n", encoding="utf-8")

    proc = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--root",
            str(scan_root),
            "--out-dir",
            str(out_dir),
            "--baseline",
            str(baseline_manifest),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"CLI failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"

    expected_artifacts = ("master_records.jsonl", "drift_report.jsonl", "master_tracker.db")
    recorded_hashes = _parse_sha256_manifest(out_dir / "MASTER_MANIFEST.sha256")
    assert set(recorded_hashes.keys()) == set(expected_artifacts)

    for name in expected_artifacts:
        artifact_path = out_dir / name
        assert artifact_path.is_file(), f"Missing artifact {artifact_path}"
        actual_hash = tracker.sha256_file(artifact_path)
        assert recorded_hashes[name] == actual_hash, f"Checksum mismatch for {name}"

    # Tamper with drift_report.jsonl after execution and confirm manifest no longer matches
    drift_path = out_dir / "drift_report.jsonl"
    with drift_path.open("a", encoding="utf-8") as fh:
        fh.write('{"tampered": true}\n')

    tampered_hash = tracker.sha256_file(drift_path)
    assert tampered_hash != recorded_hashes["drift_report.jsonl"]
proc.returncodefrom __future__ import annotations

import importlib.util
import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from types import ModuleType


def _load_tracker_module(script_path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location("master_auto_track", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _locate_script(tmp_path: Path, repo_root: Path) -> Path:
    for candidate in (
        repo_root / "master_auto_track.py",
        repo_root / "scripts" / "master_auto_track.py",
        tmp_path / "master_auto_track.py",
    ):
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("Could not locate master_auto_track.py")


def _read_jsonl(path: Path) -> list[dict]:
    assert path.is_file(), f"Expected JSONL file at {path}"
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return [json.loads(line) for line in lines]


def _read_drift_summary(db_path: Path) -> dict[str, int]:
    assert db_path.is_file(), f"Expected SQLite database at {db_path}"
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute("SELECT status, event_count FROM drift_summary").fetchall()
    return {status: int(count) for status, count in rows}


def test_missing_and_changed_items_logged_to_drift_report_and_sqlite_summary(
    tmp_path: Path,
) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    script_path = _locate_script(tmp_path, repo_root)
    tracker = _load_tracker_module(script_path)

    scan_root = tmp_path / "workspace"
    out_dir = tmp_path / "out"
    scan_root.mkdir(parents=True)

    unchanged_file = scan_root / "unchanged.txt"
    changed_file = scan_root / "changed.txt"
    missing_file = scan_root / "missing.txt"

    unchanged_file.write_text("steady baseline content\n", encoding="utf-8")
    changed_file.write_text("modified content\n", encoding="utf-8")

    # Compute baseline digests (original content for changed.txt and missing.txt)
    orig_changed_path = tmp_path / "orig_changed.txt"
    orig_missing_path = tmp_path / "orig_missing.txt"
    orig_changed_path.write_text("original content\n", encoding="utf-8")
    orig_missing_path.write_text("will be removed\n", encoding="utf-8")

    unchanged_hash = tracker.sha256_file(unchanged_file)
    changed_expected_hash = tracker.sha256_file(orig_changed_path)
    missing_expected_hash = tracker.sha256_file(orig_missing_path)
    changed_actual_hash = tracker.sha256_file(changed_file)

    baseline_manifest = tmp_path / "baseline.sha256"
    baseline_manifest.write_text(
        "\n".join(
            [
                f"{unchanged_hash}  unchanged.txt",
                f"{changed_expected_hash}  changed.txt",
                f"{missing_expected_hash}  missing.txt",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    proc = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--root",
            str(scan_root),
            "--out-dir",
            str(out_dir),
            "--baseline",
            str(baseline_manifest),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"CLI failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"

    # 1. Verify drift_report.jsonl
    drift_events = _read_jsonl(out_dir / "drift_report.jsonl")
    assert len(drift_events) == 2

    by_status = {ev["status"]: ev for ev in drift_events}
    assert set(by_status.keys()) == {"missing", "changed"}

    missing_ev = by_status["missing"]
    assert missing_ev["source_ref"] == "missing.txt"
    assert missing_ev["expected_sha256"] == missing_expected_hash
    assert missing_ev["actual_sha256"] == ""

    changed_ev = by_status["changed"]
    assert changed_ev["source_ref"] == "changed.txt"
    assert changed_ev["observed_path"] == str(changed_file)
    assert changed_ev["expected_sha256"] == changed_expected_hash
    assert changed_ev["actual_sha256"] == changed_actual_hash

    # 2. Verify SQLite drift_summary view
    summary = _read_drift_summary(out_dir / "master_tracker.db")
    assert summary == {"changed": 1, "missing": 1}


def test_missing_baseline_file_exits_nonzero(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    script_path = _locate_script(tmp_path, repo_root)

    scan_root = tmp_path / "workspace"
    out_dir = tmp_path / "out"
    scan_root.mkdir(parents=True)
    (scan_root / "sample.txt").write_text("hello\n", encoding="utf-8")

    proc = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--root",
            str(scan_root),
            "--out-dir",
            str(out_dir),
            "--baseline",
            str(tmp_path / "nonexistent.sha256"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
import tarfile
import zipfile


def test_csv_baseline_missing_and_changed_items(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    script_path = _locate_script(tmp_path, repo_root)
    tracker = _load_tracker_module(script_path)

    scan_root = tmp_path / "workspace"
    out_dir = tmp_path / "out_csv"
    scan_root.mkdir(parents=True)

    unchanged_file = scan_root / "config.json"
    changed_file = scan_root / "policy.yaml"
    unchanged_file.write_text('{"mode": "strict"}\n', encoding="utf-8")
    changed_file.write_text("version: 2\n", encoding="utf-8")

    orig_changed = tmp_path / "orig_policy.yaml"
    orig_missing = tmp_path / "orig_deleted.conf"
    orig_changed.write_text("version: 1\n", encoding="utf-8")
    orig_missing.write_text("legacy=true\n", encoding="utf-8")

    unchanged_sha = tracker.sha256_file(unchanged_file)
    changed_expected_sha = tracker.sha256_file(orig_changed)
    changed_actual_sha = tracker.sha256_file(changed_file)
    missing_expected_sha = tracker.sha256_file(orig_missing)

    baseline_csv = tmp_path / "baseline.csv"
    baseline_csv.write_text(
        "path,sha256\n"
        f"config.json,{unchanged_sha}\n"
        f"policy.yaml,{changed_expected_sha}\n"
        f"deleted.conf,{missing_expected_sha}\n",
        encoding="utf-8",
    )

    proc = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--root",
            str(scan_root),
            "--out-dir",
            str(out_dir),
            "--baseline",
            str(baseline_csv),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"CLI failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"

    drift_events = _read_jsonl(out_dir / "drift_report.jsonl")
    by_status = {ev["status"]: ev for ev in drift_events}
    assert set(by_status.keys()) == {"missing", "changed"}

    assert by_status["missing"]["source_ref"] == "deleted.conf"
    assert by_status["missing"]["expected_sha256"] == missing_expected_sha
    assert by_status["missing"]["actual_sha256"] == ""

    assert by_status["changed"]["source_ref"] == "policy.yaml"
    assert by_status["changed"]["observed_path"] == str(changed_file)
    assert by_status["changed"]["expected_sha256"] == changed_expected_sha
    assert by_status["changed"]["actual_sha256"] == changed_actual_sha

    summary = _read_drift_summary(out_dir / "master_tracker.db")
    assert summary == {"changed": 1, "missing": 1}


def test_archive_inspection_drift(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    script_path = _locate_script(tmp_path, repo_root)
    tracker = _load_tracker_module(script_path)

    scan_root = tmp_path / "workspace"
    out_dir = tmp_path / "out_archive"
    scan_root.mkdir(parents=True)

    # Create a baseline .zip archive and a baseline .tar.gz archive
    base_zip = tmp_path / "base_bundle.zip"
    with zipfile.ZipFile(base_zip, "w") as zf:
        zf.writestr("payload.txt", "baseline payload v1\n")

    base_tgz = tmp_path / "base_snapshot.tar.gz"
    tar_member_src = tmp_path / "manifest.txt"
    tar_member_src.write_text("v1\n", encoding="utf-8")
    with tarfile.open(base_tgz, "w:gz") as tf:
        tf.add(tar_member_src, arcname="manifest.txt")

    base_zip_sha = tracker.sha256_file(base_zip)
    base_tgz_sha = tracker.sha256_file(base_tgz)

    # Place a modified zip in workspace (member altered -> archive SHA-256 changes)
    # and omit base_snapshot.tar.gz so it is reported as missing
    current_zip = scan_root / "base_bundle.zip"
    with zipfile.ZipFile(current_zip, "w") as zf:
        zf.writestr("payload.txt", "tampered payload v2\n")

    current_zip_sha = tracker.sha256_file(current_zip)
    assert current_zip_sha != base_zip_sha

    baseline_manifest = tmp_path / "archives.sha256"
    baseline_manifest.write_text(
        f"{base_zip_sha}  base_bundle.zip\n"
        f"{base_tgz_sha}  base_snapshot.tar.gz\n",
        encoding="utf-8",
    )

    proc = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--root",
            str(scan_root),
            "--out-dir",
            str(out_dir),
            "--baseline",
            str(baseline_manifest),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"CLI failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"

    # Verify master_records.jsonl classified current_zip as kind="archive" with archive_entries
    master_records = _read_jsonl(out_dir / "master_records.jsonl")
    archive_recs = [r for r in master_records if r["path"] == str(current_zip)]
    assert len(archive_recs) == 1
    assert archive_recs[0]["kind"] == "archive"
    assert archive_recs[0]["archive_count"] == 1
    meta = json.loads(archive_recs[0]["meta_json"])
    assert meta["archive_entries"][0]["member"] == "payload.txt"

    # Verify drift_report.jsonl and drift_summary capture both changed zip and missing tar.gz
    drift_events = _read_jsonl(out_dir / "drift_report.jsonl")
    by_status = {ev["status"]: ev for ev in drift_events}
    assert set(by_status.keys()) == {"changed", "missing"}

    assert by_status["changed"]["observed_path"] == str(current_zip)
    assert by_status["changed"]["expected_sha256"] == base_zip_sha
    assert by_status["changed"]["actual_sha256"] == current_zip_sha

    assert by_status["missing"]["source_ref"] == "base_snapshot.tar.gz"
    assert by_status["missing"]["expected_sha256"] == base_tgz_sha
    assert by_status["missing"]["actual_sha256"] == ""

    summary = _read_drift_summary(out_dir / "master_tracker.db")
    assert summary == {"changed": 1, "missing": 1}
https://youtu.be/P5KQ7U6M2Ko?is=JUyXMWmCkQ_r_auBhttps://youtu.be/P5KQ7U6M2Ko?is=Mv0zVamaP__8NA0X# Dry run first (verifies SHA-256 without extracting or unlinking)
python3 verified_extract_unlink.py \
  --source-dir /path/to/incoming \
  --dest-dir /path/to/extracted \
  --checksums /path/to/incoming/sha256sums.txt \
  --dry-run

# Live run (extracts safely and unlinks only verified archives)
python3 verified_extract_unlink.py \
  --source-dir /path/to/incoming \
  --dest-dir /path/to/extracted \
  --checksums /path/to/incoming/sha256sums.txt
#!/usr/bin/env python3
"""Verify SHA-256 checksums, extract archives safely, and unlink verified archives."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sys
import tarfile
import zipfile
from pathlib import Path

ARCHIVE_SUFFIXES: tuple[str, ...] = (
    ".tar.gz",
    ".tgz",
    ".tar.bz2",
    ".tbz2",
    ".tar.xz",
    ".txz",
    ".tar",
    ".zip",
)

HEX_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def is_archive(path: Path) -> bool:
    name_lower = path.name.lower()
    return path.is_file() and any(name_lower.endswith(ext) for ext in ARCHIVE_SUFFIXES)


def compute_sha256(file_path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest().lower()


def load_checksums(checksum_file: Path) -> dict[str, str]:
    """Parse sha256sum/manifest text or a JSON mapping of filename -> sha256."""
    raw = checksum_file.read_text(encoding="utf-8").strip()
    if not raw:
        raise ValueError(f"Checksum file is empty: {checksum_file}")

    if raw.startswith("{"):
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("JSON checksum file must be an object mapping filename to sha256.")
        parsed: dict[str, str] = {}
        for k, v in data.items():
            digest = str(v).strip().lower()
            if not HEX_SHA256_RE.match(digest):
                raise ValueError(f"Invalid SHA-256 digest for {k!r}")
            parsed[Path(str(k)).name] = digest
        return parsed

    checksums: dict[str, str] = {}
    for line_no, line in enumerate(raw.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # Matches standard `sha256sum` lines: `<64-hex>  <path>` or `<64-hex> *<path>`
        match = re.match(r"^([0-9a-fA-F]{64})\s+[* ]?(.+)$", stripped)
        if not match:
            continue
        digest = match.group(1).lower()
        target_name = Path(match.group(2).strip()).name
        if target_name in checksums and not hmac.compare_digest(checksums[target_name], digest):
            raise ValueError(f"Conflicting SHA-256 entries for {target_name} on line {line_no}")
        checksums[target_name] = digest

    if not checksums:
        raise ValueError(f"No valid SHA-256 entries found in {checksum_file}")
    return checksums


def _is_within_directory(base_dir: Path, target_path: Path) -> bool:
    base_resolved = base_dir.resolve()
    target_resolved = target_path.resolve()
    try:
        target_resolved.relative_to(base_resolved)
        return True
    except ValueError:
        return False


def safe_extract_zip(archive_path: Path, dest_dir: Path) -> None:
    dest_resolved = dest_dir.resolve()
    with zipfile.ZipFile(archive_path, "r") as zf:
        for member in zf.infolist():
            member_path = Path(member.filename)
            if member_path.is_absolute() or ".." in member_path.parts:
                raise ValueError(f"Unsafe path in zip archive {archive_path.name}: {member.filename!r}")

            out_path = (dest_resolved / member_path).resolve()
            if not _is_within_directory(dest_resolved, out_path):
                raise ValueError(f"Zip slip blocked for {member.filename!r} in {archive_path.name}")

            # Reject symlinks stored in zip entries (Unix mode S_IFLNK = 0o120000)
            unix_mode = (member.external_attr >> 16) & 0o170000
            if unix_mode == 0o120000:
                raise ValueError(f"Symlink entry blocked in zip archive {archive_path.name}: {member.filename!r}")

            if member.is_dir():
                out_path.mkdir(parents=True, exist_ok=True)
            else:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(member, "r") as src, out_path.open("wb") as dst:
                    while True:
                        buf = src.read(1024 * 1024)
                        if not buf:
                            break
                        dst.write(buf)


def safe_extract_tar(archive_path: Path, dest_dir: Path) -> None:
    dest_resolved = dest_dir.resolve()
    with tarfile.open(archive_path, "r:*") as tf:
        for member in tf.getmembers():
            member_path = Path(member.name)
            if member_path.is_absolute() or ".." in member_path.parts:
                raise ValueError(f"Unsafe path in tar archive {archive_path.name}: {member.name!r}")

            out_path = (dest_resolved / member_path).resolve()
            if not _is_within_directory(dest_resolved, out_path):
                raise ValueError(f"Path traversal blocked for {member.name!r} in {archive_path.name}")

            if member.issym() or member.islnk():
                link_target = Path(member.linkname)
                if link_target.is_absolute() or ".." in link_target.parts:
                    raise ValueError(
                        f"Unsafe link target {member.linkname!r} in tar archive {archive_path.name}"
                    )
                resolved_link = (out_path.parent / link_target).resolve()
                if not _is_within_directory(dest_resolved, resolved_link):
                    raise ValueError(
                        f"Link escape blocked ({member.name!r} -> {member.linkname!r}) in {archive_path.name}"
                    )

            if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                raise ValueError(f"Special device/FIFO entry blocked in {archive_path.name}: {member.name!r}")

        if hasattr(tarfile, "data_filter"):
            tf.extractall(path=dest_resolved, filter="data")
        else:
            tf.extractall(path=dest_resolved)


def extract_archive(archive_path: Path, dest_dir: Path) -> None:
    if archive_path.name.lower().endswith(".zip"):
        safe_extract_zip(archive_path, dest_dir)
    else:
        safe_extract_tar(archive_path, dest_dir)


def process_archives(
    source_dir: Path,
    dest_dir: Path,
    checksums: dict[str, str],
    dry_run: bool = False,
) -> tuple[int, int]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    archives = sorted(p for p in source_dir.iterdir() if is_archive(p))

    verified_and_extracted = 0
    failures = 0

    for archive in archives:
        expected_hash = checksums.get(archive.name)
        if not expected_hash:
            print(f"[SKIP/UNVERIFIED] No SHA-256 entry found for {archive.name}; keeping archive.", file=sys.stderr)
            failures += 1
            continue

        actual_hash = compute_sha256(archive)
        if not hmac.compare_digest(actual_hash, expected_hash):
            print(
                f"[FAIL/CHECKSUM] SHA-256 mismatch for {archive.name}: "
                f"expected={expected_hash} actual={actual_hash}; NOT extracting or unlinking.",
                file=sys.stderr,
            )
            failures += 1
            continue

        print(f"[VERIFIED] {archive.name} ({actual_hash[:12]}...)")

        if dry_run:
            print(f"[DRY-RUN] Would extract {archive.name} -> {dest_dir} and unlink {archive}")
            verified_and_extracted += 1
            continue

        try:
            extract_archive(archive, dest_dir)
        except Exception as exc:
            print(f"[FAIL/EXTRACT] Extraction failed for {archive.name}: {exc}; NOT unlinking.", file=sys.stderr)
            failures += 1
            continue

        os.unlink(archive)
        print(f"[UNLINKED] Removed verified archive {archive}")
        verified_and_extracted += 1

    return verified_and_extracted, failures


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify SHA-256 checksums, extract archives safely, and unlink verified archives."
    )
    parser.add_argument("--source-dir", type=Path, required=True, help="Directory containing candidate archives.")
    parser.add_argument("--dest-dir", type=Path, required=True, help="Target extraction directory.")
    parser.add_argument(
        "--checksums",
        type=Path,
        required=True,
        help="Path to SHA-256 checksums/manifest file or JSON map.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Verify checksums and print actions without extracting or unlinking archives.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if not args.source_dir.is_dir():
        print(f"Error: source directory does not exist: {args.source_dir}", file=sys.stderr)
        return 1
    if not args.checksums.is_file():
        print(f"Error: checksums file does not exist: {args.checksums}", file=sys.stderr)
        return 1

    try:
        checksums = load_checksums(args.checksums)
    except Exception as exc:
        print(f"Error loading checksums: {exc}", file=sys.stderr)
        return 1

    ok_count, fail_count = process_archives(
        source_dir=args.source_dir,
        dest_dir=args.dest_dir,
        checksums=checksums,
        dry_run=args.dry_run,
    )
    print(f"Summary: processed={ok_count}, failed_or_skipped={fail_count}")
    return 0 if fail_count == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
auto_decompress_unlink.shbash auto_decompress_unlink.sh /path/to/staging_dir 0
bash auto_decompress_unlink.sh /path/to/staging_dir 1
#!/usr/bin/env bash
set -euo pipefail

TARGET_DIR="${1:-.}"
DRY_RUN="${2:-1}" # Set to 0 to actually extract and unlink archives

if [ ! -d "$TARGET_DIR" ]; then
  echo "Error: Target directory does not exist: $TARGET_DIR" >&2
  exit 1
fi

cd "$TARGET_DIR"

shopt -s nullglob

extract_and_unlink() {
  local archive="$1"
  local extracted=0

  case "$archive" in
    *.tar.gz|*.tgz)
      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] tar -xzf '$archive' && unlink '$archive'"
        return 0
      fi
      tar -xzf "$archive" && extracted=1
      ;;
    *.tar.bz2|*.tbz2)
      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] tar -xjf '$archive' && unlink '$archive'"
        return 0
      fi
      tar -xjf "$archive" && extracted=1
      ;;
    *.tar.xz|*.txz)
      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] tar -xJf '$archive' && unlink '$archive'"
        return 0
      fi
      tar -xJf "$archive" && extracted=1
      ;;
    *.tar.zst)
      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] tar --zstd -xf '$archive' && unlink '$archive'"
        return 0
      fi
      tar --zstd -xf "$archive" && extracted=1
      ;;
    *.tar)
      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] tar -xf '$archive' && unlink '$archive'"
        return 0
      fi
      tar -xf "$archive" && extracted=1
      ;;
    *.zip)
      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] unzip -q '$archive' && unlink '$archive'"
        return 0
      fi
      unzip -q "$archive" && extracted=1
      ;;
    *.gz)
      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] gunzip -f '$archive'"
        return 0
      fi
      gunzip -f "$archive" && extracted=1
      ;;
    *.bz2)
      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] bunzip2 -f '$archive'"
        return 0
      fi
      bunzip2 -f "$archive" && extracted=1
      ;;
    *.xz)
      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] unxz -f '$archive'"
        return 0
      fi
      unxz -f "$archive" && extracted=1
      ;;
    *.zst)
      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] unzstd -f --rm '$archive'"
        return 0
      fi
      unzstd -f --rm "$archive" && extracted=1
      ;;
    *)
      return 0
      ;;
  esac

  if [ "$extracted" -eq 1 ] && [ -e "$archive" ]; then
    unlink "$archive"
    echo "[OK] Extracted and unlinked: $archive"
  fi
}

for f in *; do
  [ -f "$f" ] || continue
  extract_and_unlink "$f"
done
@pytest.mark.parametrize(
    ("baseline_items", "current_items", "expected_missing", "expected_changed"),
    [
        ([], [], 0, 0),
        (
            [],
            [{"id": "item-added", "name": "New Record", "sha256": "ddd444", "version": 1}],
            0,
            0,
        ),
        (
            [{"id": "item-removed", "name": "Old Record", "sha256": "eee555", "version": 1}],
            [],
            1,
            0,
        ),
    ],
)
def test_empty_baseline_and_current_snapshots(
    tmp_path: Path,
    baseline_items: list[dict[str, Any]],
    current_items: list[dict[str, Any]],
    expected_missing: int,
    expected_changed: int,
) -> None:
    script_path = _resolve_script_path()

    baseline_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    report_jsonl = tmp_path / "drift_report.jsonl"
    db_path = tmp_path / "drift_track.sqlite"

    baseline_path.write_text(json.dumps(baseline_items, indent=2), encoding="utf-8")
    current_path.write_text(json.dumps(current_items, indent=2), encoding="utf-8")

    proc = _run_cli(
        script_path,
        _build_cli_args(
            baseline_path=baseline_path,
            current_path=current_path,
            report_jsonl=report_jsonl,
            db_path=db_path,
        ),
    )
    assert proc.returncode == 0, (
        f"Expected exit code 0 for empty snapshot case, got {proc.returncode}\n"
        f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )

    entries = _read_jsonl(report_jsonl)
    assert len(entries) == expected_missing + expected_changed, (
        f"Expected {expected_missing + expected_changed} JSONL entries, got: {entries}"
    )

    with sqlite3.connect(db_path) as conn:
        summary_rows = _assert_drift_summary_schema(conn)

    assert len(summary_rows) == 1, f"Expected 1 drift_summary row, got: {summary_rows}"
    row = summary_rows[-1]
    assert row["missing_count"] == expected_missing
    assert row["changed_count"] == expected_changed
    assert row["total_items"] == len(baseline_items)


def test_failed_run_does_not_write_partial_drift_summary_rows(tmp_path: Path) -> None:
    script_path = _resolve_script_path()

    baseline_items = [
        {"id": "item-unchanged", "name": "Unchanged Record", "sha256": "aaa111", "version": 1},
        {"id": "item-missing", "name": "Removed Record", "sha256": "ccc333", "version": 1},
    ]
    current_items = [
        {"id": "item-unchanged", "name": "Unchanged Record", "sha256": "aaa111", "version": 1},
    ]

    baseline_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    report_jsonl = tmp_path / "drift_report.jsonl"
    db_path = tmp_path / "drift_track.sqlite"

    baseline_path.write_text(json.dumps(baseline_items, indent=2), encoding="utf-8")
    current_path.write_text(json.dumps(current_items, indent=2), encoding="utf-8")

    # Run 1: valid run establishes baseline drift_summary state
    first_proc = _run_cli(
        script_path,
        _build_cli_args(
            baseline_path=baseline_path,
            current_path=current_path,
            report_jsonl=report_jsonl,
            db_path=db_path,
        ),
    )
    assert first_proc.returncode == 0

    with sqlite3.connect(db_path) as conn:
        rows_before_failure = _assert_drift_summary_schema(conn)
    assert len(rows_before_failure) == 1

    # Run 2: corrupt current snapshot mid-pipeline so execution must fail
    current_path.write_text("{corrupt json payload", encoding="utf-8")
    failed_proc = _run_cli(
        script_path,
        _build_cli_args(
            baseline_path=baseline_path,
            current_path=current_path,
            report_jsonl=report_jsonl,
            db_path=db_path,
        ),
    )
    assert failed_proc.returncode == 1

    # Verify no partial or extra drift_summary rows were committed on failure
    with sqlite3.connect(db_path) as conn:
        rows_after_failure = _assert_drift_summary_schema(conn)

    assert rows_after_failure == rows_before_failure, (
        f"Failed run altered drift_summary rows.\nBefore: {rows_before_failure}\nAfter:  {rows_after_failure}"
    )
@pytest.mark.parametrize(
    ("bad_file", "corrupt_content"),
    [
        ("baseline", "{not valid json:::"),
        ("current", "[{\"id\": \"item-1\", \"broken\": ]"),
    ],
)
def test_malformed_json_input_and_exact_exit_codes(
    tmp_path: Path,
    bad_file: str,
    corrupt_content: str,
) -> None:
    script_path = _resolve_script_path()

    valid_items = [
        {"id": "item-unchanged", "name": "Unchanged Record", "sha256": "aaa111", "version": 1},
        {"id": "item-changed", "name": "Mutable Record", "sha256": "bbb222", "version": 1},
    ]

    baseline_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    report_jsonl = tmp_path / "drift_report.jsonl"
    db_path = tmp_path / "drift_track.sqlite"

    baseline_path.write_text(json.dumps(valid_items, indent=2), encoding="utf-8")
    current_path.write_text(json.dumps(valid_items, indent=2), encoding="utf-8")

    if bad_file == "baseline":
        baseline_path.write_text(corrupt_content, encoding="utf-8")
    else:
        current_path.write_text(corrupt_content, encoding="utf-8")

    proc = _run_cli(
        script_path,
        _build_cli_args(
            baseline_path=baseline_path,
            current_path=current_path,
            report_jsonl=report_jsonl,
            db_path=db_path,
        ),
    )

    # CLI usage/flag errors use exit code 2; malformed input/data errors should exit with 1 (never 0)
    assert proc.returncode != 0, f"Expected non-zero exit code for malformed {bad_file} JSON"
    assert proc.returncode != 2, (
        f"Expected data/runtime exit code (e.g. 1) rather than argparse exit code 2 for malformed {bad_file} JSON;\n"
        f"STDERR: {proc.stderr}"
    )
    assert proc.returncode == 1, (
        f"Expected exact exit code 1 for malformed {bad_file} JSON, got {proc.returncode}\n"
        f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )

    # If a JSONL report exists on a failed run, every non-empty line must still be valid JSON
    if report_jsonl.exists():
        for line in report_jsonl.read_text(encoding="utf-8").splitlines():
            if line.strip():
                json.loads(line)
master_auto_track.pyfrom __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

# Contract constants — align with master_auto_track.py argparse & SQLite DDL
EXPECTED_CLI_FLAGS: dict[str, str] = {
    "baseline": "--baseline",
    "current": "--current",
    "report": "--report",
    "db": "--db",
}

# Maps exact SQLite column name -> normalized SQLite type family ("INTEGER", "TEXT", "REAL", "BLOB")
EXPECTED_DRIFT_SUMMARY_SCHEMA: dict[str, str] = {
    "run_id": "TEXT",
    "total_items": "INTEGER",
    "missing_count": "INTEGER",
    "changed_count": "INTEGER",
    "unchanged_count": "INTEGER",
    "recorded_at": "TEXT",
}


def _normalize_sqlite_type(declared_type: str | None) -> str:
    raw = (declared_type or "").strip().upper()
    base = raw.split("(", 1)[0].strip()
    if "INT" in base:
        return "INTEGER"
    if any(tok in base for tok in ("CHAR", "CLOB", "TEXT", "VARCHAR")):
        return "TEXT"
    if any(tok in base for tok in ("REAL", "FLOA", "DOUB")):
        return "REAL"
    if base == "BLOB":
        return "BLOB"
    return base or "NONE"


def _resolve_script_path() -> Path:
    repo_root = Path(__file__).resolve().parents[1]
    for candidate in (repo_root / "master_auto_track.py", repo_root / "scripts" / "master_auto_track.py"):
        if candidate.exists():
            return candidate
    pytest.fail("Could not locate master_auto_track.py at repository root or scripts/")


def _run_cli(script_path: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script_path), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _build_cli_args(
    baseline_path: Path,
    current_path: Path,
    report_jsonl: Path,
    db_path: Path,
) -> list[str]:
    return [
        EXPECTED_CLI_FLAGS["baseline"],
        str(baseline_path),
        EXPECTED_CLI_FLAGS["current"],
        str(current_path),
        EXPECTED_CLI_FLAGS["report"],
        str(report_jsonl),
        EXPECTED_CLI_FLAGS["db"],
        str(db_path),
    ]


def _read_jsonl(report_jsonl: Path) -> list[dict[str, Any]]:
    assert report_jsonl.is_file(), f"Missing JSONL report: {report_jsonl}"
    lines = [line.strip() for line in report_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
    return [json.loads(line) for line in lines]


def _assert_drift_summary_schema(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    obj = conn.execute(
        "SELECT type FROM sqlite_master WHERE name = 'drift_summary' AND type IN ('table', 'view')"
    ).fetchone()
    assert obj is not None, "drift_summary table or view does not exist in SQLite DB"

    pragma_rows = conn.execute("PRAGMA table_info('drift_summary')").fetchall()
    assert pragma_rows, "PRAGMA table_info('drift_summary') returned no columns"

    actual_columns = {row[1]: _normalize_sqlite_type(row[2]) for row in pragma_rows}
    assert actual_columns == EXPECTED_DRIFT_SUMMARY_SCHEMA, (
        f"drift_summary schema mismatch.\nExpected: {EXPECTED_DRIFT_SUMMARY_SCHEMA}\nActual:   {actual_columns}"
    )

    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT * FROM drift_summary").fetchall()
    return [dict(r) for r in rows]


def test_cli_contract_and_nonzero_exit_on_missing_flags_or_inputs(tmp_path: Path) -> None:
    script_path = _resolve_script_path()

    # 1. Missing required CLI flags must exit non-zero (argparse typically returns 2)
    missing_flags_proc = _run_cli(script_path, [])
    assert missing_flags_proc.returncode != 0, "Expected non-zero exit code when required CLI flags are omitted"
    assert missing_flags_proc.returncode == 2, (
        f"Expected argparse exit code 2 for missing flags, got {missing_flags_proc.returncode}\n"
        f"STDERR: {missing_flags_proc.stderr}"
    )

    # 2. Unknown CLI flag must exit non-zero
    unknown_flag_proc = _run_cli(script_path, ["--not-a-valid-flag"])
    assert unknown_flag_proc.returncode != 0
    assert unknown_flag_proc.returncode == 2

    # 3. Non-existent baseline file must fail with non-zero exit code
    missing_input_proc = _run_cli(
        script_path,
        _build_cli_args(
            baseline_path=tmp_path / "does_not_exist_baseline.json",
            current_path=tmp_path / "does_not_exist_current.json",
            report_jsonl=tmp_path / "drift_report.jsonl",
            db_path=tmp_path / "drift_track.sqlite",
        ),
    )
    assert missing_input_proc.returncode != 0, "Expected non-zero exit code on missing input snapshot"


def test_missing_and_changed_items_exact_exit_jsonl_and_sqlite_schema(tmp_path: Path) -> None:
    script_path = _resolve_script_path()

    baseline_items = [
        {"id": "item-unchanged", "name": "Unchanged Record", "sha256": "aaa111", "version": 1},
        {"id": "item-changed", "name": "Mutable Record", "sha256": "bbb222", "version": 1},
        {"id": "item-missing", "name": "Removed Record", "sha256": "ccc333", "version": 1},
    ]
    current_items = [
        {"id": "item-unchanged", "name": "Unchanged Record", "sha256": "aaa111", "version": 1},
        {"id": "item-changed", "name": "Mutable Record", "sha256": "bbb999", "version": 2},
    ]

    baseline_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    report_jsonl = tmp_path / "drift_report.jsonl"
    db_path = tmp_path / "drift_track.sqlite"

    baseline_path.write_text(json.dumps(baseline_items, indent=2), encoding="utf-8")
    current_path.write_text(json.dumps(current_items, indent=2), encoding="utf-8")

    proc = _run_cli(
        script_path,
        _build_cli_args(
            baseline_path=baseline_path,
            current_path=current_path,
            report_jsonl=report_jsonl,
            db_path=db_path,
        ),
    )
    assert proc.returncode == 0, (
        f"Expected exit code 0, got {proc.returncode}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )

    entries = _read_jsonl(report_jsonl)
    assert len(entries) == 2, f"Expected exactly 2 drift entries (missing + changed), got: {entries}"

    by_id = {
        str(entry.get("item_id") or entry.get("id")): entry
        for entry in entries
    }
    assert set(by_id.keys()) == {"item-missing", "item-changed"}
    assert "item-unchanged" not in by_id

    with sqlite3.connect(db_path) as conn:
        summary_rows = _assert_drift_summary_schema(conn)

    assert len(summary_rows) >= 1, "Expected at least one row in drift_summary"
    latest = summary_rows[-1]
    assert latest["missing_count"] == 1
    assert latest["changed_count"] == 1
    assert isinstance(latest["missing_count"], int) and not isinstance(latest["missing_count"], bool)
    assert isinstance(latest["changed_count"], int) and not isinstance(latest["changed_count"], bool)
def test_recovery_or_reappearance_updates_drift_report_and_summary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    script_path = repo_root / "master_auto_track.py"
    if not script_path.exists():
        script_path = repo_root / "scripts" / "master_auto_track.py"
    assert script_path.exists(), "Could not locate master_auto_track.py"

    baseline_items = [
        {"id": "item-unchanged", "name": "Unchanged Record", "sha256": "aaa111", "version": 1},
        {"id": "item-changed", "name": "Mutable Record", "sha256": "bbb222", "version": 1},
        {"id": "item-missing", "name": "Removed Record", "sha256": "ccc333", "version": 1},
    ]
    drifted_items = [
        {"id": "item-unchanged", "name": "Unchanged Record", "sha256": "aaa111", "version": 1},
        {"id": "item-changed", "name": "Mutable Record", "sha256": "bbb999", "version": 2},
    ]
    restored_items = [
        {"id": "item-unchanged", "name": "Unchanged Record", "sha256": "aaa111", "version": 1},
        {"id": "item-changed", "name": "Mutable Record", "sha256": "bbb222", "version": 1},
        {"id": "item-missing", "name": "Removed Record", "sha256": "ccc333", "version": 1},
    ]

    baseline_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    report_jsonl = tmp_path / "drift_report.jsonl"
    db_path = tmp_path / "drift_track.sqlite"

    baseline_path.write_text(json.dumps(baseline_items, indent=2), encoding="utf-8")
    current_path.write_text(json.dumps(drifted_items, indent=2), encoding="utf-8")

    # Run 1: introduce missing and changed drift
    _invoke_master_auto_track(
        script_path=script_path,
        baseline_path=baseline_path,
        current_path=current_path,
        report_jsonl=report_jsonl,
        db_path=db_path,
        monkeypatch=monkeypatch,
    )
    drifted_entries = _read_jsonl(report_jsonl)
    assert len(drifted_entries) >= 2

    # Run 2: restore missing and changed items to baseline values
    current_path.write_text(json.dumps(restored_items, indent=2), encoding="utf-8")
    _invoke_master_auto_track(
        script_path=script_path,
        baseline_path=baseline_path,
        current_path=current_path,
        report_jsonl=report_jsonl,
        db_path=db_path,
        monkeypatch=monkeypatch,
    )

    restored_entries = _read_jsonl(report_jsonl)
    restored_by_id = {_extract_item_id(e): e for e in restored_entries}

    # Check either zero active drift entries or explicit recovery/resolved status
    for item_id in ("item-missing", "item-changed"):
        if item_id in restored_by_id:
            drift_type = _extract_drift_type(restored_by_id[item_id])
            assert any(
                token in drift_type for token in ("recovered", "restored", "reappeared", "resolved", "ok", "clean")
            ), f"Expected recovery status for {item_id}, got: {restored_by_id[item_id]}"

    summary_rows = _read_drift_summary(db_path)
    assert len(summary_rows) >= 1
    numeric_values = [
        v
        for row in summary_rows
        for v in row.values()
        if isinstance(v, (int, float)) and not isinstance(v, bool)
    ]
    # If summary tracks aggregate drift counts, active missing/changed counts should drop to 0
    assert any(v == 0 for v in numeric_values), (
        f"Expected zero active drift count in drift_summary after restoration, got: {summary_rows}"
    )
def test_idempotent_rerun_does_not_duplicate_jsonl_or_double_count_summary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    script_path = repo_root / "master_auto_track.py"
    if not script_path.exists():
        script_path = repo_root / "scripts" / "master_auto_track.py"
    assert script_path.exists(), "Could not locate master_auto_track.py"

    baseline_items = [
        {"id": "item-unchanged", "name": "Unchanged Record", "sha256": "aaa111", "version": 1},
        {"id": "item-changed", "name": "Mutable Record", "sha256": "bbb222", "version": 1},
        {"id": "item-missing", "name": "Removed Record", "sha256": "ccc333", "version": 1},
    ]
    current_items = [
        {"id": "item-unchanged", "name": "Unchanged Record", "sha256": "aaa111", "version": 1},
        {"id": "item-changed", "name": "Mutable Record", "sha256": "bbb999", "version": 2},
    ]

    baseline_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    report_jsonl = tmp_path / "drift_report.jsonl"
    db_path = tmp_path / "drift_track.sqlite"

    baseline_path.write_text(json.dumps(baseline_items, indent=2), encoding="utf-8")
    current_path.write_text(json.dumps(current_items, indent=2), encoding="utf-8")

    # First run
    _invoke_master_auto_track(
        script_path=script_path,
        baseline_path=baseline_path,
        current_path=current_path,
        report_jsonl=report_jsonl,
        db_path=db_path,
        monkeypatch=monkeypatch,
    )
    first_entries = _read_jsonl(report_jsonl)
    first_summary = _read_drift_summary(db_path)

    # Second run with identical baseline and current inputs
    _invoke_master_auto_track(
        script_path=script_path,
        baseline_path=baseline_path,
        current_path=current_path,
        report_jsonl=report_jsonl,
        db_path=db_path,
        monkeypatch=monkeypatch,
    )
    second_entries = _read_jsonl(report_jsonl)
    second_summary = _read_drift_summary(db_path)

    # Assert no duplicate JSONL lines on re-run
    assert len(second_entries) == len(first_entries), (
        f"Expected idempotent JSONL entry count ({len(first_entries)}), got {len(second_entries)}"
    )
    first_canonical = sorted(json.dumps(e, sort_keys=True) for e in first_entries)
    second_canonical = sorted(json.dumps(e, sort_keys=True) for e in second_entries)
    assert second_canonical == first_canonical, "Re-run modified or duplicated drift_report.jsonl entries"

    # Assert SQLite drift_summary counts/rows are not double-counted
    assert len(second_summary) == len(first_summary), (
        f"Expected idempotent drift_summary row count ({len(first_summary)}), got {len(second_summary)}"
    )

    first_numbers = sorted(
        v
        for row in first_summary
        for v in row.values()
        if isinstance(v, (int, float)) and not isinstance(v, bool)
    )
    second_numbers = sorted(
        v
        for row in second_summary
        for v in row.values()
        if isinstance(v, (int, float)) and not isinstance(v, bool)
    )
    assert second_numbers == first_numbers, (
        f"Drift summary numeric totals changed across idempotent re-run: {first_summary} -> {second_summary}"
    )

`storage` is a Go library which aims to provide methods for storing filesystem
layers, container images, and containers.  A `containers-storage` CLI wrapper
is also included for manual and scripting use.

To build the CLI wrapper, use 'make binary'.

Operations which use VMs expect to launch them using 'vagrant', defaulting to
using its 'libvirt' provider.  The boxes used are also available for the
'virtualbox' provider, and can be selected by setting $VAGRANT_PROVIDER to
'virtualbox' before kicking off the build.

The library manages three types of items: layers, images, and containers.

A *layer* is a copy-on-write filesystem which is notionally stored as a set of
changes relative to its *parent* layer, if it has one.  A given layer can only
have one parent, but any layer can be the parent of multiple layers.  Layers
which are parents of other layers should be treated as read-only.

An *image* is a reference to a particular layer (its _top_ layer), along with
other information which the library can manage for the convenience of its
caller.  This information typically includes configuration templates for
running a binary contained within the image's layers, and may include
cryptographic signatures.  Multiple images can reference the same layer, as the
differences between two images may not be in their layer contents.

A *container* is a read-write layer which is a child of an image's top layer,
along with information which the library can manage for the convenience of its
caller.  This information typically includes configuration information for
running the specific container.  Multiple containers can be derived from a
single image.

Layers, images, and containers are represented primarily by 32 character
hexadecimal IDs, but items of each kind can also have one or more arbitrary
names attached to them, which the library will automatically resolve to IDs
when they are passed in to API calls which expect IDs.

The library can store what it calls *metadata* for each of these types of
items.  This is expected to be a small piece of data, since it is cached in
memory and stored along with the library's own bookkeeping information.

Additionally, the library can store one or more of what it calls *big data* for
images and containers.  This is a named chunk of larger data, which is only in
memory when it is being read from or being written to its own disk file.

**[Contributing](CONTRIBUTING.md)**
Information about contributing to this project.
