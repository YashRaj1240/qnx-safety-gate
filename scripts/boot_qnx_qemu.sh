#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/qnx_vm/output"
LOG_FILE="${ROOT_DIR}/qnx_vm/qemu_serial.log"
PID_FILE="${ROOT_DIR}/qnx_vm/qemu.pid"

cd "${OUT_DIR}"
rm -f "${LOG_FILE}" "${PID_FILE}"

exec qemu-system-x86_64 \
  -smp 2 \
  -cpu Haswell \
  -m 1G \
  -drive file=disk-qemu.vmdk,if=ide,id=drv0 \
  -netdev user,id=net0,hostfwd=tcp:0.0.0.0:2222-:22 \
  -device virtio-net-pci,netdev=net0 \
  -pidfile "${PID_FILE}" \
  -display none \
  -kernel ifs.bin \
  -chardev "socket,id=char0,host=0.0.0.0,port=2323,server=on,wait=off,logfile=${LOG_FILE}" \
  -serial chardev:char0 \
  -monitor none \
  -object rng-random,filename=/dev/urandom,id=rng0 \
  -device virtio-rng-pci,rng=rng0
