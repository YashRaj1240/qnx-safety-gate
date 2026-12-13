"""Ensure QNX 8.0 QEMU is booted, sshd (OPENSSL_ia32cap=0) is active, and /dev/safety_gate is supervised."""

from __future__ import annotations

import os
import pathlib
import re
import socket
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
KEY_PATH = ROOT / "qnx_vm" / "id_qnx"


def _tcp_open(port: int, timeout: float = 0.6) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


def _serial_exec(cmd: str, wait_s: float = 18.0) -> str:
    with socket.create_connection(("127.0.0.1", 2323), timeout=5.0) as sock:
        sock.settimeout(0.5)
        sock.sendall(b"\n")
        time.sleep(0.3)
        while True:
            try:
                if not sock.recv(4096):
                    break
            except TimeoutError:
                break
        sock.sendall(f"{cmd}\nprintf '\\n__BOOT_DONE__=%d\\n' $?\n".encode("utf-8"))
        buf = bytearray()
        pat = re.compile(rb"^__BOOT_DONE__=\d+", re.MULTILINE)
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            try:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
                if pat.search(buf):
                    break
            except TimeoutError:
                pass
        return buf.decode("utf-8", errors="replace")


def _ssh_healthy() -> bool:
    if not KEY_PATH.is_file():
        print(f"[bootstrap] Missing SSH key: {KEY_PATH}", file=sys.stderr)
        return False
    try:
        res = subprocess.run(
            [
                "ssh",
                "-i", str(KEY_PATH),
                "-p", "2222",
                "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=no",
                "-o", f"UserKnownHostsFile={os.devnull}",
                "-o", "ConnectTimeout=60",
                "root@127.0.0.1",
                "PATH=/proc/boot:/system/bin; export PATH; ls /dev/safety_gate",
            ],
            capture_output=True,
            text=True,
            timeout=70,
        )
        if res.returncode != 0:
            print(f"[bootstrap] SSH probe rc={res.returncode}: {res.stderr.strip()}", file=sys.stderr)
        return res.returncode == 0
    except Exception as exc:
        print(f"[bootstrap] SSH probe exception: {exc}", file=sys.stderr)
        return False


def main() -> int:
    if not _tcp_open(2323):
        print("[bootstrap] QEMU serial port 2323 not listening; launching QNX 8.0 in WSL2...")
        subprocess.Popen(
            [
                "wsl", "-d", "Ubuntu", "-u", "root", "-e", "bash", "-lc",
                "sed -i 's/\\r$//' /mnt/c/Yashs_Project/qnx-safety-gate/scripts/boot_qnx_qemu.sh && "
                "exec /mnt/c/Yashs_Project/qnx-safety-gate/scripts/boot_qnx_qemu.sh",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline and not _tcp_open(2323):
            time.sleep(1.0)
        time.sleep(12.0)

    print("[bootstrap] Checking QNX sshd and /dev/safety_gate via serial 2323...")
    probe = _serial_exec(
        "pidin arg | grep -q '/tmp/sshd.conf' && ls /dev/safety_gate >/dev/null 2>&1 && printf '\\nQNX_PROCS_OK\\n' || printf '\\nQNX_PROCS_NEED_INIT\\n'",
        wait_s=15.0,
    )
    if not re.search(r"^QNX_PROCS_OK\r?$", probe, re.MULTILINE):
        print("[bootstrap] Configuring QNX sshd + launching safety_supervisor via serial 2323...")
        script = (
            "slay sshd safety_supervisor safety_gate_resmgr 2>/dev/null || true\n"
            "cat << 'EOF' > /tmp/sshd.conf\n"
            "Port 22\nListenAddress 0.0.0.0\n"
            "HostKey /data/var/ssh/ssh_host_ed25519_key\n"
            "AuthorizedKeysFile .ssh/authorized_keys\n"
            "UsePAM no\nUseDNS no\nPasswordAuthentication no\n"
            "PermitRootLogin yes\nPermitUserEnvironment yes\n"
            "SetEnv PATH=/proc/boot:/system/bin\nPidFile /tmp/sshd.pid\n"
            "SshdSessionPath /system/bin/sshd-session\n"
            "SshdAuthPath /system/bin/sshd-auth\nEOF\n"
            "OPENSSL_ia32cap=0 /system/bin/sshd -f /tmp/sshd.conf\n"
            "/data/home/root/bin/safety_supervisor /data/home/root/bin/safety_gate_resmgr > /tmp/supervisor.log 2>&1 </dev/null &\n"
            "waitfor /dev/safety_gate 5"
        )
        _serial_exec(script, wait_s=20.0)

    print("[bootstrap] Verifying SSH tunnel on 127.0.0.1:2222 (takes ~15-45s under QEMU TCG)...")
    if not _ssh_healthy():
        print("[bootstrap] ERROR: QNX SSH / /dev/safety_gate check failed.", file=sys.stderr)
        return 1

    print("[bootstrap] QNX 8.0 QEMU + sshd + /dev/safety_gate READY on 127.0.0.1:2222")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
