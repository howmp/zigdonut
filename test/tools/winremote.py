#!/usr/bin/env python3
"""Small client for the optional Windows remote test service.

Credentials and URL come from the environment, never from this file:

    WINREMOTE_URL   e.g. https://192.0.2.10:8443
    WINREMOTE_USER  optional
    WINREMOTE_PASS  optional

Commands:
    winremote.py health
    winremote.py exec '<command>' [cmd|powershell] [timeout_seconds] [K=V ...]
    winremote.py upload <local> <remote-dir>
    winremote.py download <remote-path> <local-path>
    winremote.py ls [remote-path]
"""

import json
import os
import sys
from typing import Optional

try:
    import requests
    import urllib3

    urllib3.disable_warnings()
except ImportError:  # pragma: no cover - optional tool
    requests = None


def base_url() -> str:
    url = os.environ.get("WINREMOTE_URL", "").rstrip("/")
    if not url:
        raise SystemExit("SKIP: WINREMOTE_URL is not set")
    return url


def auth():
    user = os.environ.get("WINREMOTE_USER")
    password = os.environ.get("WINREMOTE_PASS")
    if user is None and password is None:
        return None
    return (user or "", password or "")


def request():
    if requests is None:
        raise SystemExit("SKIP: python requests is not installed")
    return requests


def health() -> dict:
    r = request().get(base_url() + "/api/health", auth=auth(), verify=False, timeout=20)
    r.raise_for_status()
    return r.json()


def exec_cmd(
    command: str,
    shell: str = "cmd",
    timeout: int = 60,
    cwd: Optional[str] = None,
    env: Optional[list] = None,
) -> dict:
    payload = {"command": command, "shell": shell, "timeout": timeout}
    if cwd:
        payload["cwd"] = cwd
    if env:
        payload["env"] = env
    r = request().post(
        base_url() + "/api/exec",
        json=payload,
        auth=auth(),
        verify=False,
        timeout=timeout + 30,
    )
    r.raise_for_status()
    return r.json()


def upload(path: str, remote_dir: str = ".", overwrite: bool = True) -> dict:
    with open(path, "rb") as f:
        files = {"file": (os.path.basename(path), f)}
        r = request().post(
            base_url() + "/api/upload",
            params={"dir": remote_dir, "overwrite": "1" if overwrite else "0"},
            files=files,
            auth=auth(),
            verify=False,
            timeout=180,
        )
    r.raise_for_status()
    return r.json()


def download(remote_path: str, local_path: str) -> int:
    r = request().get(
        base_url() + "/api/download",
        params={"path": remote_path},
        auth=auth(),
        verify=False,
        timeout=180,
    )
    r.raise_for_status()
    with open(local_path, "wb") as f:
        f.write(r.content)
    return len(r.content)


def ls(path: str = ".") -> dict:
    r = request().get(
        base_url() + "/api/ls",
        params={"path": path, "limit": 500},
        auth=auth(),
        verify=False,
        timeout=60,
    )
    r.raise_for_status()
    return r.json()


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    action = sys.argv[1]

    if action == "health":
        print(json.dumps(health(), ensure_ascii=False))
        return 0

    if action == "exec":
        if len(sys.argv) < 3:
            return 2
        shell = sys.argv[3] if len(sys.argv) > 3 else "cmd"
        timeout = int(sys.argv[4]) if len(sys.argv) > 4 else 60
        env = sys.argv[5:] or None
        result = exec_cmd(sys.argv[2], shell=shell, timeout=timeout, env=env)
        sys.stdout.write(result.get("stdout", ""))
        if result.get("stderr"):
            sys.stderr.write(result["stderr"])
        print(f"[exit={result.get('exit_code')} time={result.get('duration_ms')}ms]")
        return int(result.get("exit_code") or 0)

    if action == "upload":
        if len(sys.argv) < 3:
            return 2
        remote_dir = sys.argv[3] if len(sys.argv) > 3 else "."
        print(json.dumps(upload(sys.argv[2], remote_dir), ensure_ascii=False))
        return 0

    if action == "download":
        if len(sys.argv) < 4:
            return 2
        print(download(sys.argv[2], sys.argv[3]))
        return 0

    if action == "ls":
        print(json.dumps(ls(sys.argv[2] if len(sys.argv) > 2 else "."), ensure_ascii=False, indent=1))
        return 0

    print(f"unknown action: {action}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
