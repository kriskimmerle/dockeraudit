#!/usr/bin/env python3
"""dockeraudit — Dockerfile Security & Best Practices Auditor.

Parses Dockerfiles and checks for security issues, anti-patterns,
and best practice violations. A Python zero-dep alternative to hadolint.

Zero dependencies. Python 3.9+.

Usage:
    dockeraudit [DOCKERFILE]       Audit Dockerfile (default: ./Dockerfile)
    dockeraudit --json             JSON output
    dockeraudit --check [GRADE]    CI mode (exit 1 if below grade)
    dockeraudit --verbose          Show fix suggestions
    dockeraudit --list-rules       List all rules
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


__version__ = "0.1.0"


# ── Severity ──────────────────────────────────────────────────────────────────

class Severity:
    ERROR = "ERROR"
    WARNING = "WARNING"
    INFO = "INFO"

    _order = {"ERROR": 2, "WARNING": 1, "INFO": 0}

    @classmethod
    def weight(cls, s: str) -> int:
        return cls._order.get(s, 0)


# ── Finding ───────────────────────────────────────────────────────────────────

@dataclass
class Finding:
    rule_id: str
    severity: str
    message: str
    file: str
    line: int
    context: Optional[str] = None
    fix: Optional[str] = None

    def to_dict(self) -> dict:
        d = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "file": self.file,
            "line": self.line,
        }
        if self.context:
            d["context"] = self.context
        if self.fix:
            d["fix"] = self.fix
        return d


# ── Rules ─────────────────────────────────────────────────────────────────────

RULES: dict[str, dict] = {
    "DF001": {
        "name": "no-latest-tag",
        "severity": Severity.ERROR,
        "description": "Base image uses :latest tag (non-reproducible builds)",
    },
    "DF002": {
        "name": "no-tag",
        "severity": Severity.ERROR,
        "description": "Base image has no tag (defaults to :latest)",
    },
    "DF003": {
        "name": "run-as-root",
        "severity": Severity.WARNING,
        "description": "No USER instruction — container runs as root",
    },
    "DF004": {
        "name": "use-copy",
        "severity": Severity.WARNING,
        "description": "ADD used instead of COPY for local files",
    },
    "DF005": {
        "name": "curl-bash",
        "severity": Severity.ERROR,
        "description": "Piping curl/wget to shell in RUN (supply chain risk)",
    },
    "DF006": {
        "name": "secret-in-env",
        "severity": Severity.ERROR,
        "description": "Potential secret or credential in ENV instruction",
    },
    "DF007": {
        "name": "apt-no-cleanup",
        "severity": Severity.WARNING,
        "description": "apt-get install without cleanup (increases image size)",
    },
    "DF008": {
        "name": "apt-no-recommends",
        "severity": Severity.INFO,
        "description": "apt-get install without --no-install-recommends",
    },
    "DF009": {
        "name": "missing-healthcheck",
        "severity": Severity.INFO,
        "description": "No HEALTHCHECK instruction defined",
    },
    "DF010": {
        "name": "excessive-layers",
        "severity": Severity.WARNING,
        "description": "Too many RUN instructions — consider combining with &&",
    },
    "DF011": {
        "name": "pip-no-cache",
        "severity": Severity.INFO,
        "description": "pip install without --no-cache-dir (increases image size)",
    },
    "DF012": {
        "name": "unpinned-pip",
        "severity": Severity.WARNING,
        "description": "pip install without pinned versions",
    },
    "DF013": {
        "name": "privileged-port",
        "severity": Severity.INFO,
        "description": "EXPOSE uses a privileged port (<1024)",
    },
    "DF014": {
        "name": "multiple-entrypoint",
        "severity": Severity.ERROR,
        "description": "Multiple ENTRYPOINT instructions (only last one takes effect)",
    },
    "DF015": {
        "name": "multiple-cmd",
        "severity": Severity.WARNING,
        "description": "Multiple CMD instructions (only last one takes effect)",
    },
    "DF016": {
        "name": "workdir-relative",
        "severity": Severity.WARNING,
        "description": "WORKDIR uses relative path (unpredictable location)",
    },
    "DF017": {
        "name": "copy-all",
        "severity": Severity.WARNING,
        "description": "COPY . or ADD . copies everything (use .dockerignore)",
    },
    "DF018": {
        "name": "shell-injection",
        "severity": Severity.ERROR,
        "description": "Dangerous shell pattern in RUN instruction",
    },
    "DF019": {
        "name": "sudo-usage",
        "severity": Severity.WARNING,
        "description": "sudo used in RUN (already root or use USER instead)",
    },
    "DF020": {
        "name": "large-base-image",
        "severity": Severity.INFO,
        "description": "Base image is a large full OS (consider slim/alpine variant)",
    },
    "DF021": {
        "name": "missing-from",
        "severity": Severity.ERROR,
        "description": "Dockerfile has no FROM instruction",
    },
    "DF022": {
        "name": "maintainer-deprecated",
        "severity": Severity.INFO,
        "description": "MAINTAINER is deprecated — use LABEL maintainer instead",
    },
    "DF023": {
        "name": "npm-cache",
        "severity": Severity.INFO,
        "description": "npm install without cache clean (increases image size)",
    },
    "DF024": {
        "name": "apt-get-update-separate",
        "severity": Severity.WARNING,
        "description": "apt-get update in separate RUN from install (cache invalidation issue)",
    },
    "DF025": {
        "name": "chmod-run",
        "severity": Severity.INFO,
        "description": "chmod in separate RUN layer (doubles file size in layers)",
    },
    "DF026": {
        "name": "yum-no-clean",
        "severity": Severity.WARNING,
        "description": "yum/dnf install without cleanup (increases image size)",
    },
    "DF027": {
        "name": "apk-no-cache",
        "severity": Severity.INFO,
        "description": "apk add without --no-cache (increases image size)",
    },
    "DF028": {
        "name": "unpin-base-image",
        "severity": Severity.WARNING,
        "description": "Base image uses version tag instead of digest (mutable)",
    },
    "DF029": {
        "name": "arg-before-from",
        "severity": Severity.INFO,
        "description": "ARG before FROM — only available during build, not in subsequent stages",
    },
    "DF030": {
        "name": "env-path-override",
        "severity": Severity.WARNING,
        "description": "ENV PATH completely overrides PATH instead of prepending",
    },
}


# ── Dockerfile Parser ─────────────────────────────────────────────────────────

@dataclass
class Instruction:
    """A parsed Dockerfile instruction."""
    command: str
    arguments: str
    line: int
    raw: str
    stage: int = 0  # which FROM stage (0-indexed)


def parse_dockerfile(text: str) -> list[Instruction]:
    """Parse a Dockerfile into instructions, handling line continuations."""
    instructions = []
    lines = text.split("\n")
    stage = -1

    i = 0
    while i < len(lines):
        line = lines[i]
        start_line = i + 1  # 1-indexed

        # Skip comments and empty lines
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue

        # Handle line continuations
        full_line = line
        while full_line.rstrip().endswith("\\") and i + 1 < len(lines):
            i += 1
            full_line = full_line.rstrip()[:-1] + " " + lines[i]

        stripped = full_line.strip()

        # Parse instruction
        # Dockerfile instructions are case-insensitive but conventionally UPPER
        match = re.match(r"^(\w+)\s*(.*)", stripped, re.DOTALL)
        if match:
            command = match.group(1).upper()
            arguments = match.group(2).strip()

            if command == "FROM":
                stage += 1

            instructions.append(Instruction(
                command=command,
                arguments=arguments,
                line=start_line,
                raw=stripped,
                stage=max(0, stage),
            ))

        i += 1

    return instructions


# ── Patterns ──────────────────────────────────────────────────────────────────

# Secret-like ENV values
SECRET_ENV_PATTERNS = [
    re.compile(r"\b(password|passwd|pwd)\s*=\s*\S+", re.IGNORECASE),
    re.compile(r"\b(secret|token|key|api_key|apikey)\s*=\s*\S+", re.IGNORECASE),
    re.compile(r"\b(access_key|secret_key|private_key)\s*=\s*\S+", re.IGNORECASE),
    re.compile(r"\b(aws_secret|aws_access)\s*=\s*\S+", re.IGNORECASE),
    re.compile(r"\b(database_url|db_password|db_pass)\s*=\s*\S+", re.IGNORECASE),
    re.compile(r"\b(auth|credential|cred)\s*=\s*\S+", re.IGNORECASE),
]

# Variable reference patterns (not a real secret)
VAR_REF_RE = re.compile(r"=\s*\$[\{\(]?\w+")

# Large base images
LARGE_IMAGES = {
    "ubuntu", "debian", "centos", "fedora", "amazonlinux",
    "oraclelinux", "rockylinux", "almalinux",
}

# Slim/minimal alternatives exist
SLIM_ALTERNATIVES = {
    "python": "python:X.Y-slim",
    "node": "node:X-slim or node:X-alpine",
    "ruby": "ruby:X.Y-slim",
    "golang": "golang:X.Y-alpine (for build) + scratch/distroless (for runtime)",
    "java": "eclipse-temurin:X-jre-alpine",
    "php": "php:X.Y-fpm-alpine",
}

# Shell injection patterns
SHELL_INJECTION_PATTERNS = [
    (r"curl\s+.*\|\s*(ba)?sh", "curl piped to shell"),
    (r"wget\s+.*\|\s*(ba)?sh", "wget piped to shell"),
    (r"curl\s+.*\|\s*python", "curl piped to python"),
    (r"\beval\s+\$", "eval with variable"),
]

# Dangerous shell patterns in RUN
DANGEROUS_RUN_PATTERNS = [
    (r"rm\s+-rf\s+/\s", "rm -rf / (deletes everything)"),
    (r"chmod\s+777\s+", "chmod 777 (world-writable)"),
    (r">\s*/dev/sda", "writing to disk device"),
]


# ── Analyzer ──────────────────────────────────────────────────────────────────

def analyze_dockerfile(
    instructions: list[Instruction],
    file_path: str,
    ignored: set[str],
) -> list[Finding]:
    """Analyze parsed Dockerfile instructions for issues."""
    findings: list[Finding] = []
    has_from = False
    has_user = False
    has_healthcheck = False
    run_count = 0
    entrypoint_count = 0
    cmd_count = 0
    stages: dict[int, dict] = {}  # stage -> info
    has_apt_update_separate = False
    apt_update_lines: list[int] = []

    for inst in instructions:
        cmd = inst.command
        args = inst.arguments
        line = inst.line

        # Track stages
        if inst.stage not in stages:
            stages[inst.stage] = {"has_user": False, "has_healthcheck": False}

        # ── FROM ──────────────────────────────────────────────────────────
        if cmd == "FROM":
            has_from = True
            image = args.split()[0] if args.split() else ""
            # Strip --platform=... prefix
            if image.startswith("--"):
                parts = args.split()
                image = parts[1] if len(parts) > 1 else ""

            # Remove AS alias
            image_parts = image.split()
            image_name = image_parts[0] if image_parts else image

            # Skip scratch
            if image_name.lower() == "scratch":
                continue

            # Check for variable reference ($VAR)
            if image_name.startswith("$"):
                continue  # Can't analyze variable references

            # Split image:tag
            if "@" in image_name:
                # Using digest — good
                pass
            elif ":" in image_name:
                name, tag = image_name.rsplit(":", 1)
                base_name = name.split("/")[-1]

                # DF001: latest tag
                if "DF001" not in ignored and tag == "latest":
                    findings.append(Finding(
                        rule_id="DF001",
                        severity=Severity.ERROR,
                        message=f"Base image uses :latest tag: {image_name}",
                        file=file_path,
                        line=line,
                        context=inst.raw[:120],
                        fix=f"Pin to a specific version: {name}:<version>",
                    ))

                # DF020: Large base image
                if "DF020" not in ignored and base_name.lower() in LARGE_IMAGES:
                    findings.append(Finding(
                        rule_id="DF020",
                        severity=Severity.INFO,
                        message=f"Large base image: {image_name}",
                        file=file_path,
                        line=line,
                        fix=f"Consider a minimal image like alpine, distroless, or {base_name}-slim",
                    ))

                # DF020: Full Python/Node/etc image (not slim/alpine)
                if "DF020" not in ignored and base_name.lower() in SLIM_ALTERNATIVES:
                    if not any(v in tag.lower() for v in ["slim", "alpine", "distroless", "minimal", "scratch"]):
                        alt = SLIM_ALTERNATIVES[base_name.lower()]
                        findings.append(Finding(
                            rule_id="DF020",
                            severity=Severity.INFO,
                            message=f"Full {base_name} image (not slim/alpine): {image_name}",
                            file=file_path,
                            line=line,
                            fix=f"Consider: {alt}",
                        ))

                # DF028: Mutable version tag (not digest)
                if "DF028" not in ignored and tag != "latest" and not tag.startswith("sha256"):
                    # Only warn for non-specific tags like "3", "3.12" (no patch)
                    if re.match(r"^\d+(\.\d+)?$", tag):
                        findings.append(Finding(
                            rule_id="DF028",
                            severity=Severity.WARNING,
                            message=f"Base image tag is mutable: {image_name}",
                            file=file_path,
                            line=line,
                            fix="Pin to full version (e.g., 3.12.1) or use @sha256: digest",
                        ))
            else:
                # DF002: No tag at all
                if "DF002" not in ignored and image_name:
                    findings.append(Finding(
                        rule_id="DF002",
                        severity=Severity.ERROR,
                        message=f"Base image has no tag (defaults to :latest): {image_name}",
                        file=file_path,
                        line=line,
                        context=inst.raw[:120],
                        fix=f"Add a specific tag: {image_name}:<version>",
                    ))

        # ── RUN ───────────────────────────────────────────────────────────
        elif cmd == "RUN":
            run_count += 1

            # DF005: curl|bash
            if "DF005" not in ignored:
                for pattern, desc in SHELL_INJECTION_PATTERNS:
                    if re.search(pattern, args, re.IGNORECASE):
                        findings.append(Finding(
                            rule_id="DF005",
                            severity=Severity.ERROR,
                            message=f"Supply chain risk: {desc}",
                            file=file_path,
                            line=line,
                            context=args[:120],
                            fix="Download the script first, verify checksum, then execute",
                        ))
                        break

            # DF018: Dangerous shell patterns
            if "DF018" not in ignored:
                for pattern, desc in DANGEROUS_RUN_PATTERNS:
                    if re.search(pattern, args, re.IGNORECASE):
                        findings.append(Finding(
                            rule_id="DF018",
                            severity=Severity.ERROR,
                            message=f"Dangerous command: {desc}",
                            file=file_path,
                            line=line,
                            context=args[:120],
                        ))

            # DF019: sudo
            if "DF019" not in ignored and re.search(r"\bsudo\s+", args):
                findings.append(Finding(
                    rule_id="DF019",
                    severity=Severity.WARNING,
                    message="sudo in RUN — Docker runs as root by default",
                    file=file_path,
                    line=line,
                    fix="Remove sudo (already root) or use USER instruction for non-root",
                ))

            # Package manager checks
            if "apt-get" in args or "apt " in args:
                # DF007: apt-get install without cleanup
                if "DF007" not in ignored and ("install" in args):
                    if "rm -rf /var/lib/apt/lists" not in args and "apt-get clean" not in args:
                        findings.append(Finding(
                            rule_id="DF007",
                            severity=Severity.WARNING,
                            message="apt-get install without cache cleanup",
                            file=file_path,
                            line=line,
                            fix="Add `&& rm -rf /var/lib/apt/lists/*` at end of RUN",
                        ))

                # DF008: no --no-install-recommends
                if "DF008" not in ignored and "install" in args:
                    if "--no-install-recommends" not in args:
                        findings.append(Finding(
                            rule_id="DF008",
                            severity=Severity.INFO,
                            message="apt-get install without --no-install-recommends",
                            file=file_path,
                            line=line,
                            fix="Add --no-install-recommends to reduce image size",
                        ))

                # DF024: apt-get update in separate RUN
                if "DF024" not in ignored:
                    if "update" in args and "install" not in args:
                        apt_update_lines.append(line)
                        has_apt_update_separate = True

            # DF026: yum/dnf without clean
            if "DF026" not in ignored and re.search(r"\b(yum|dnf)\s+install", args):
                if "yum clean" not in args and "dnf clean" not in args and "rm -rf /var/cache" not in args:
                    findings.append(Finding(
                        rule_id="DF026",
                        severity=Severity.WARNING,
                        message="yum/dnf install without cache cleanup",
                        file=file_path,
                        line=line,
                        fix="Add `&& yum clean all` or `&& dnf clean all`",
                    ))

            # DF027: apk without --no-cache
            if "DF027" not in ignored and re.search(r"\bapk\s+add\b", args):
                if "--no-cache" not in args:
                    findings.append(Finding(
                        rule_id="DF027",
                        severity=Severity.INFO,
                        message="apk add without --no-cache",
                        file=file_path,
                        line=line,
                        fix="Use `apk add --no-cache` to avoid caching package index",
                    ))

            # DF011: pip without --no-cache-dir
            if "DF011" not in ignored and "pip install" in args or "pip3 install" in args:
                if "--no-cache-dir" not in args:
                    findings.append(Finding(
                        rule_id="DF011",
                        severity=Severity.INFO,
                        message="pip install without --no-cache-dir",
                        file=file_path,
                        line=line,
                        fix="Add --no-cache-dir to reduce image size",
                    ))

            # DF012: Unpinned pip install (not using -r requirements.txt)
            if "DF012" not in ignored and re.search(r"pip3?\s+install\b", args):
                if "-r " not in args and "requirements" not in args:
                    # Check for unpinned packages (no ==, >=, ~= after package name)
                    pip_args = re.sub(r"pip3?\s+install\s+", "", args)
                    pip_args = re.sub(r"--\S+\s*", "", pip_args)  # Remove flags
                    packages = pip_args.strip().split()
                    unpinned = [p for p in packages if p and not re.search(r"[=<>~!]", p) and not p.startswith("-") and not p.startswith(".")]
                    if unpinned:
                        findings.append(Finding(
                            rule_id="DF012",
                            severity=Severity.WARNING,
                            message=f"Unpinned pip packages: {', '.join(unpinned[:3])}",
                            file=file_path,
                            line=line,
                            fix="Pin versions: package==1.2.3 or use -r requirements.txt",
                        ))

            # DF023: npm without cache clean
            if "DF023" not in ignored and "npm install" in args or "npm ci" in args:
                if "npm cache clean" not in args and "npm cache verify" not in args and "rm -rf" not in args:
                    findings.append(Finding(
                        rule_id="DF023",
                        severity=Severity.INFO,
                        message="npm install without cache cleanup",
                        file=file_path,
                        line=line,
                        fix="Add `&& npm cache clean --force` or use multi-stage build",
                    ))

            # DF025: chmod in separate layer
            if "DF025" not in ignored:
                args_stripped = args.strip()
                if args_stripped.startswith("chmod ") and "&&" not in args:
                    findings.append(Finding(
                        rule_id="DF025",
                        severity=Severity.INFO,
                        message="chmod in separate RUN layer (file stored twice in layers)",
                        file=file_path,
                        line=line,
                        fix="Combine chmod with the command that creates/copies the file",
                    ))

        # ── ENV ───────────────────────────────────────────────────────────
        elif cmd == "ENV":
            # DF006: Secret in ENV
            if "DF006" not in ignored:
                for pattern in SECRET_ENV_PATTERNS:
                    match = pattern.search(args)
                    if match:
                        # Check if it's a variable reference
                        matched_text = match.group(0)
                        if VAR_REF_RE.search(matched_text):
                            continue  # Variable reference, not a literal
                        # Check if value is empty or placeholder
                        if re.search(r"=\s*$|=\s*['\"]?\s*['\"]?$|=\s*changeme|=\s*xxx", matched_text, re.IGNORECASE):
                            continue  # Empty or placeholder
                        findings.append(Finding(
                            rule_id="DF006",
                            severity=Severity.ERROR,
                            message=f"Potential secret in ENV: {match.group(0)[:60]}",
                            file=file_path,
                            line=line,
                            context=inst.raw[:120],
                            fix="Use build secrets (--mount=type=secret) or runtime environment variables instead",
                        ))
                        break

            # DF030: PATH override
            if "DF030" not in ignored:
                if re.match(r"PATH\s*=\s*/", args) or re.match(r'PATH\s*["\s]/\S', args):
                    if "$PATH" not in args and "${PATH}" not in args:
                        findings.append(Finding(
                            rule_id="DF030",
                            severity=Severity.WARNING,
                            message="ENV PATH completely overrides PATH",
                            file=file_path,
                            line=line,
                            fix="Prepend instead: ENV PATH=/new/path:$PATH",
                        ))

        # ── ADD ───────────────────────────────────────────────────────────
        elif cmd == "ADD":
            # DF004: ADD instead of COPY for local files
            if "DF004" not in ignored:
                # ADD is OK for URLs and tar extraction
                if not re.search(r"https?://", args) and not args.strip().endswith(".tar.gz") and not args.strip().endswith(".tar"):
                    findings.append(Finding(
                        rule_id="DF004",
                        severity=Severity.WARNING,
                        message="ADD used for local file — use COPY instead",
                        file=file_path,
                        line=line,
                        context=inst.raw[:120],
                        fix="Replace ADD with COPY (ADD auto-extracts and fetches URLs, which is rarely intended)",
                    ))

        # ── COPY ──────────────────────────────────────────────────────────
        elif cmd == "COPY":
            # DF017: COPY . .
            if "DF017" not in ignored:
                copy_args = args.strip()
                # Remove --from=... or --chown=...
                copy_args = re.sub(r"--\w+=\S+\s*", "", copy_args).strip()
                parts = copy_args.split()
                if parts and parts[0] in (".", "./"):
                    findings.append(Finding(
                        rule_id="DF017",
                        severity=Severity.WARNING,
                        message="COPY . copies entire build context",
                        file=file_path,
                        line=line,
                        fix="Use .dockerignore to exclude unnecessary files, or COPY specific paths",
                    ))

        # ── USER ──────────────────────────────────────────────────────────
        elif cmd == "USER":
            has_user = True
            stages[inst.stage]["has_user"] = True

        # ── HEALTHCHECK ───────────────────────────────────────────────────
        elif cmd == "HEALTHCHECK":
            has_healthcheck = True
            stages[inst.stage]["has_healthcheck"] = True

        # ── ENTRYPOINT ────────────────────────────────────────────────────
        elif cmd == "ENTRYPOINT":
            entrypoint_count += 1

        # ── CMD ───────────────────────────────────────────────────────────
        elif cmd == "CMD":
            cmd_count += 1

        # ── EXPOSE ────────────────────────────────────────────────────────
        elif cmd == "EXPOSE":
            if "DF013" not in ignored:
                ports = re.findall(r"\b(\d+)", args)
                for port_str in ports:
                    port = int(port_str)
                    if port < 1024:
                        findings.append(Finding(
                            rule_id="DF013",
                            severity=Severity.INFO,
                            message=f"Exposing privileged port: {port}",
                            file=file_path,
                            line=line,
                            fix=f"Use a non-privileged port (>=1024) if possible",
                        ))

        # ── WORKDIR ───────────────────────────────────────────────────────
        elif cmd == "WORKDIR":
            # DF016: Relative WORKDIR
            if "DF016" not in ignored:
                wd = args.strip().strip('"').strip("'")
                if wd and not wd.startswith("/") and not wd.startswith("$"):
                    findings.append(Finding(
                        rule_id="DF016",
                        severity=Severity.WARNING,
                        message=f"WORKDIR uses relative path: {wd}",
                        file=file_path,
                        line=line,
                        fix="Use absolute path: WORKDIR /app",
                    ))

        # ── MAINTAINER ────────────────────────────────────────────────────
        elif cmd == "MAINTAINER":
            if "DF022" not in ignored:
                findings.append(Finding(
                    rule_id="DF022",
                    severity=Severity.INFO,
                    message="MAINTAINER is deprecated",
                    file=file_path,
                    line=line,
                    fix='Use LABEL maintainer="name <email>"',
                ))

        # ── ARG ───────────────────────────────────────────────────────────
        elif cmd == "ARG":
            if "DF029" not in ignored and inst.stage == 0 and not has_from:
                # ARG before any FROM (actually this is valid for parameterized FROM)
                pass  # Don't flag — ARG before FROM is a valid pattern

            # Check for secrets in ARG defaults
            if "DF006" not in ignored:
                for pattern in SECRET_ENV_PATTERNS:
                    match = pattern.search(args)
                    if match:
                        matched_text = match.group(0)
                        if VAR_REF_RE.search(matched_text):
                            continue
                        findings.append(Finding(
                            rule_id="DF006",
                            severity=Severity.ERROR,
                            message=f"Potential secret in ARG default: {match.group(0)[:60]}",
                            file=file_path,
                            line=line,
                            fix="Use --build-arg at build time or Docker secrets instead",
                        ))
                        break

    # ── Global checks ─────────────────────────────────────────────────────

    # DF021: No FROM
    if "DF021" not in ignored and not has_from:
        findings.append(Finding(
            rule_id="DF021",
            severity=Severity.ERROR,
            message="Dockerfile has no FROM instruction",
            file=file_path,
            line=1,
            fix="Add a FROM instruction as the first command",
        ))

    # DF003: No USER (only check final stage)
    if "DF003" not in ignored and has_from and not has_user:
        findings.append(Finding(
            rule_id="DF003",
            severity=Severity.WARNING,
            message="No USER instruction — container runs as root",
            file=file_path,
            line=1,
            fix="Add USER to run as non-root: RUN adduser -D appuser && USER appuser",
        ))

    # DF009: No HEALTHCHECK
    if "DF009" not in ignored and has_from and not has_healthcheck:
        findings.append(Finding(
            rule_id="DF009",
            severity=Severity.INFO,
            message="No HEALTHCHECK instruction",
            file=file_path,
            line=1,
            fix="Add: HEALTHCHECK CMD curl -f http://localhost/ || exit 1",
        ))

    # DF010: Excessive RUN layers
    if "DF010" not in ignored and run_count > 10:
        findings.append(Finding(
            rule_id="DF010",
            severity=Severity.WARNING,
            message=f"Too many RUN instructions ({run_count}) — consider combining",
            file=file_path,
            line=1,
            fix="Combine related RUN commands with && to reduce layers",
        ))

    # DF014: Multiple ENTRYPOINT
    if "DF014" not in ignored and entrypoint_count > 1:
        findings.append(Finding(
            rule_id="DF014",
            severity=Severity.ERROR,
            message=f"Multiple ENTRYPOINT instructions ({entrypoint_count}) — only last takes effect",
            file=file_path,
            line=1,
            fix="Use only one ENTRYPOINT instruction",
        ))

    # DF015: Multiple CMD
    if "DF015" not in ignored and cmd_count > 1:
        findings.append(Finding(
            rule_id="DF015",
            severity=Severity.WARNING,
            message=f"Multiple CMD instructions ({cmd_count}) — only last takes effect",
            file=file_path,
            line=1,
            fix="Use only one CMD instruction",
        ))

    # DF024: apt-get update in separate RUN
    if "DF024" not in ignored and has_apt_update_separate:
        for update_line in apt_update_lines:
            findings.append(Finding(
                rule_id="DF024",
                severity=Severity.WARNING,
                message="apt-get update in separate RUN from install",
                file=file_path,
                line=update_line,
                fix="Combine: RUN apt-get update && apt-get install -y ... && rm -rf /var/lib/apt/lists/*",
            ))

    return findings


# ── Grading ───────────────────────────────────────────────────────────────────

def calculate_grade(findings: list[Finding]) -> tuple[str, int]:
    """Calculate A-F grade from findings."""
    score = 100

    for f in findings:
        if f.severity == Severity.ERROR:
            score -= 15
        elif f.severity == Severity.WARNING:
            score -= 7
        elif f.severity == Severity.INFO:
            score -= 2

    score = max(0, score)

    if score >= 97:
        grade = "A+"
    elif score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"

    return grade, score


# ── Output ────────────────────────────────────────────────────────────────────

BOLD = "\033[1m"
RESET = "\033[0m"
RED = "\033[91m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
CYAN = "\033[36m"
GRAY = "\033[90m"
DIM = "\033[2m"

SEVERITY_SYMBOLS = {"ERROR": "✖", "WARNING": "▲", "INFO": "ℹ"}
SEVERITY_COLORS = {"ERROR": RED, "WARNING": YELLOW, "INFO": GRAY}


def format_text(
    findings: list[Finding],
    grade: str,
    score: int,
    verbose: bool = False,
    use_color: bool = True,
) -> str:
    lines = []
    b = BOLD if use_color else ""
    r = RESET if use_color else ""
    dim = DIM if use_color else ""

    lines.append(f"\n{b}dockeraudit{r} — Dockerfile Security Auditor\n")

    # Grade
    if use_color:
        gc = GREEN if score >= 90 else YELLOW if score >= 70 else RED
        lines.append(f"  Grade: {gc}{b}{grade}{r} ({score}/100)")
    else:
        lines.append(f"  Grade: {grade} ({score}/100)")

    # Summary
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    parts = []
    for sev in [Severity.ERROR, Severity.WARNING, Severity.INFO]:
        if sev in counts:
            if use_color:
                parts.append(f"{SEVERITY_COLORS[sev]}{counts[sev]} {sev.lower()}{r}")
            else:
                parts.append(f"{counts[sev]} {sev.lower()}")

    lines.append(f"  Findings: {', '.join(parts)}" if parts else "  Findings: none")
    lines.append("")

    if not findings:
        lines.append(f"  {GREEN if use_color else ''}✓ No issues found in Dockerfile{r}\n")
        return "\n".join(lines)

    # Group by file
    by_file: dict[str, list[Finding]] = {}
    for f in findings:
        by_file.setdefault(f.file, []).append(f)

    for fp, file_findings in by_file.items():
        lines.append(f"  {b}{fp}{r}")

        for f in sorted(file_findings, key=lambda x: x.line):
            sym = SEVERITY_SYMBOLS.get(f.severity, "●")
            if use_color:
                color = SEVERITY_COLORS.get(f.severity, "")
                lines.append(f"    {color}{sym}{r} [{f.rule_id}] {f.message} :{f.line}")
            else:
                lines.append(f"    {sym} [{f.rule_id}] {f.message} :{f.line}")

            if f.context:
                ctx = f.context[:80] + "..." if len(f.context) > 80 else f.context
                lines.append(f"      {dim}→ {ctx}{r}")

            if verbose and f.fix:
                lines.append(f"      {CYAN if use_color else ''}{b}Fix:{r} {f.fix}")

        lines.append("")

    return "\n".join(lines)


def format_json(findings: list[Finding], grade: str, score: int) -> str:
    return json.dumps({
        "tool": "dockeraudit",
        "version": __version__,
        "grade": grade,
        "score": score,
        "total_findings": len(findings),
        "by_severity": {s: sum(1 for f in findings if f.severity == s)
                        for s in [Severity.ERROR, Severity.WARNING, Severity.INFO]
                        if any(f.severity == s for f in findings)},
        "findings": [f.to_dict() for f in findings],
    }, indent=2)


# ── Main ──────────────────────────────────────────────────────────────────────

def list_rules() -> str:
    lines = ["\ndockeraudit — Rule Reference\n"]
    for rule_id in sorted(RULES):
        rule = RULES[rule_id]
        lines.append(f"  {rule_id}  [{rule['severity']:7s}]  {rule['name']}: {rule['description']}")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dockeraudit",
        description="Dockerfile Security & Best Practices Auditor",
    )
    parser.add_argument(
        "path",
        nargs="?",
        default="Dockerfile",
        help="Dockerfile to audit (default: ./Dockerfile)",
    )
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("--check", nargs="?", const="B", metavar="GRADE",
                       help="CI mode: exit 1 if below grade (default: B)")
    parser.add_argument("--verbose", "-v", action="store_true", help="Show fix suggestions")
    parser.add_argument("--list-rules", action="store_true", help="List all rules")
    parser.add_argument("--severity", choices=["ERROR", "WARNING", "INFO"],
                       help="Minimum severity")
    parser.add_argument("--ignore", help="Comma-separated rule IDs to skip")
    parser.add_argument("--no-color", action="store_true", help="Disable color")
    parser.add_argument("--version", action="version", version=f"dockeraudit {__version__}")

    args = parser.parse_args(argv)

    if args.list_rules:
        print(list_rules())
        return 0

    path = Path(args.path)

    # Handle directory — look for Dockerfile
    if path.is_dir():
        dockerfile = path / "Dockerfile"
        if not dockerfile.is_file():
            print(f"Error: No Dockerfile found in {args.path}", file=sys.stderr)
            return 2
        path = dockerfile

    if not path.is_file():
        print(f"Error: {args.path} not found", file=sys.stderr)
        return 2

    ignored = set()
    if args.ignore:
        ignored = {r.strip().upper() for r in args.ignore.split(",")}

    # Read and parse
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        print(f"Error reading {args.path}: {e}", file=sys.stderr)
        return 2

    instructions = parse_dockerfile(text)
    findings = analyze_dockerfile(instructions, str(path), ignored)

    # Filter
    if args.severity:
        min_weight = Severity.weight(args.severity)
        findings = [f for f in findings if Severity.weight(f.severity) >= min_weight]

    findings.sort(key=lambda f: (f.line, -Severity.weight(f.severity)))

    grade, score = calculate_grade(findings)

    # Output
    use_color = not args.no_color and sys.stdout.isatty() and not args.json

    if args.json:
        print(format_json(findings, grade, score))
    else:
        print(format_text(findings, grade, score, verbose=args.verbose, use_color=use_color))

    if args.check:
        threshold = args.check.upper()
        grade_order = {"A+": 6, "A": 5, "B": 4, "C": 3, "D": 2, "F": 1}
        if grade_order.get(grade, 0) < grade_order.get(threshold, 0):
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
