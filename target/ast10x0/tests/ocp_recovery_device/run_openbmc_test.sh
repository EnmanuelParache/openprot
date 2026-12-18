#!/usr/bin/env bash
# Licensed under the Apache-2.0 license
# SPDX-License-Identifier: Apache-2.0
#
# Runs the OCP recovery Device image on QEMU with an I3C target mode, and
# drives it with the OpenBMC `ocp-recovery-tool` over the I3C socket of QEMU.
#
# usage: run_openbmc_test.sh <qemu> <tool> <runner> <image files...>
# The paths are relative to the runfiles of the test.
set -euo pipefail

QEMU="$1"
TOOL="$2"
RUNNER="$3"
shift 3

RUNFILES="${RUNFILES_DIR:-${TEST_SRCDIR}}/_main"
QEMU="$RUNFILES/$QEMU"
TOOL="$RUNFILES/$TOOL"
RUNNER="$RUNFILES/$RUNNER"

ELF=""
for image in "$@"; do
    case "$image" in
        *.elf) ELF="$RUNFILES/$image" ;;
    esac
done
if [ -z "$ELF" ]; then
    echo "no .elf among the image files: $*"
    exit 1
fi

# The dynamic address QEMU assigns to the Device, which the tool addresses.
ADDRESS=0x20
IMAGE_BYTES=4096
WORK="${TEST_TMPDIR:-$(mktemp -d)}"
LOG="$WORK/device.log"

PORT="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"

export AST10X0_QEMU="$QEMU"
export AST10X0_QEMU_ARGS="-chardev socket,id=i3c,host=127.0.0.1,port=$PORT,server=on,wait=off -device i3c-socket,chardev=i3c,target=/machine/soc/i3c/device[2],read-retry-ms=500,assign-address=$ADDRESS"

setsid "$RUNNER" --cpu cortex-m4 --machine ast1030-evb --timeout 300 --image "$ELF" >"$LOG" 2>&1 &
RUNNER_PID=$!
cleanup() {
    kill -- "-$RUNNER_PID" 2>/dev/null || true
}
trap cleanup EXIT

echo "Waiting for the Device to get its dynamic address (port $PORT)..."
for _ in $(seq 1 240); do
    if grep -q "Dynamic address" "$LOG"; then
        break
    fi
    sleep 0.5
done
if ! grep -q "Dynamic address" "$LOG"; then
    echo "FAIL: the Device never got a dynamic address"
    cat "$LOG"
    exit 1
fi

tool() {
    timeout 180 "$TOOL" --emulator-port "$PORT" -s "$ADDRESS" "$@"
}

expect() {
    # expect <description> <text> <pattern>
    if ! grep -q -- "$3" <<<"$2"; then
        echo "FAIL: $1: no '$3' in:"
        echo "$2"
        echo "--- Device log ---"
        cat "$LOG"
        exit 1
    fi
}

status="$(tool GetDeviceStatus)"
echo "$status"
expect "DEVICE_STATUS before the push" "$status" "recovery mode"
expect "DEVICE_STATUS before the push" "$status" "no protocol error"

recovery="$(tool GetRecoveryStatus)"
echo "$recovery"
expect "RECOVERY_STATUS before the push" "$recovery" "awaiting recovery image"

tool GetDeviceID

head -c "$IMAGE_BYTES" /dev/zero | tr '\0' 'x' >"$WORK/image.bin"
tool PerformOCPRecovery -i "$WORK/image.bin"

status="$(tool GetDeviceStatus)"
echo "$status"
expect "DEVICE_STATUS after the recovery" "$status" "recovery image running"

# The tool pads the image to whole FIFOs, so the Device stages at least the
# image.
staged="$(sed -n 's/.*Activation: \([0-9]*\) bytes staged.*/\1/p' "$LOG" | tail -n 1)"
if [ -z "$staged" ] || [ "$staged" -lt "$IMAGE_BYTES" ]; then
    echo "FAIL: the Device staged '${staged:-nothing}' bytes of $IMAGE_BYTES"
    cat "$LOG"
    exit 1
fi
echo "PASS: the Device staged $staged bytes and reported the recovery"
