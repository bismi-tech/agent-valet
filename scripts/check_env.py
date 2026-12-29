#!/usr/bin/env python3
"""Check that this machine can build Agent Valet chats.

Required everywhere: Python >= 3.11 and git.
Optional (warn only): aws and terraform for Cloud chats; an NVIDIA GPU with a
CUDA build of PyTorch for the Windows training stages (the behaviour transformer,
the baselines/threshold eval, and the payment-session model).

Usage:
    python scripts/check_env.py              # auto-detect role from the OS
    python scripts/check_env.py --role mac
    python scripts/check_env.py --role windows

Exit status is 0 when every required check passes, 1 otherwise.
Standard library only, so it runs before any dependency is installed.
"""
from __future__ import annotations

import argparse
import platform
import subprocess
import sys

MIN_PYTHON = (3, 11)


def _first_line(cmd: list[str]) -> str | None:
    """Return the first line of a command's output, or None if it fails."""
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=15, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    text = (proc.stdout or proc.stderr).strip()
    return text.splitlines()[0] if text else ""


def _report(status: str, name: str, detail: str) -> None:
    mark = {"PASS": "[ ok ]", "WARN": "[warn]", "FAIL": "[FAIL]"}[status]
    print(f"{mark} {name:<16} {detail}")


def check_python(missing: list[str]) -> None:
    ver = platform.python_version()
    if sys.version_info[:2] >= MIN_PYTHON:
        _report("PASS", "python", ver)
    else:
        need = ".".join(str(p) for p in MIN_PYTHON)
        _report("FAIL", "python", f"{ver} (need >= {need})")
        missing.append("python")


def check_git(missing: list[str]) -> None:
    line = _first_line(["git", "--version"])
    if line:
        _report("PASS", "git", line)
    else:
        _report("FAIL", "git", "not found")
        missing.append("git")


def check_optional(tool: str, args: list[str]) -> None:
    line = _first_line([tool, *args])
    if line:
        _report("PASS", tool, line)
    else:
        _report("WARN", tool, "not found (needed only for some chats)")


def check_gpu() -> None:
    gpu = _first_line(
        ["nvidia-smi", "--query-gpu=name", "--format=csv,noheader"]
    )
    if gpu:
        _report("PASS", "nvidia-smi", gpu)
    else:
        _report("WARN", "nvidia-smi", "no NVIDIA GPU detected")
    probe = (
        "import torch;"
        "print(torch.cuda.is_available(),"
        "torch.cuda.get_device_name(0) if torch.cuda.is_available() else '')"
    )
    cuda = _first_line([sys.executable, "-c", probe])
    if cuda is None:
        _report("WARN", "torch", "not installed (install the CUDA wheel)")
    elif cuda.startswith("True"):
        _report("PASS", "torch.cuda", cuda)
    else:
        _report("WARN", "torch.cuda", "PyTorch present but CUDA not available")


def main() -> int:
    parser = argparse.ArgumentParser(description="Agent Valet environment check")
    parser.add_argument(
        "--role",
        choices=["auto", "mac", "windows"],
        default="auto",
        help="which machine profile to check (default: auto-detect)",
    )
    role = parser.parse_args().role
    if role == "auto":
        role = "windows" if platform.system() == "Windows" else "mac"

    print(f"Agent Valet environment check (role: {role})\n")
    missing: list[str] = []
    check_python(missing)
    check_git(missing)
    check_optional("aws", ["--version"])
    check_optional("terraform", ["version"])
    if role == "windows":
        check_gpu()

    print()
    if missing:
        print(f"MISSING required tools: {', '.join(missing)}")
        return 1
    print("All required checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
