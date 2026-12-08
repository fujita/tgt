#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Run the iSER tests and the SCSI pass-through tests in a QEMU VM.
#
#   test/iser/run.sh [unittest args]
#
# The VM runs an Ubuntu cloud image. tgtd and the Linux iSCSI initiator
# (ib_iser) both run in the VM and talk over Soft-RoCE (rdma_rxe), so no
# RDMA hardware is needed. The source tree is shared read-only with 9p,
# copied and built in the VM. Neither root nor sudo is needed on the host.
#
# The VM also has a virtio-scsi CD-ROM and disk. The pass-through tests
# (test_pt.py) export them from tgtd with the sg backing store.
#
# Needs: qemu-system-x86_64, qemu-img, python3, ssh, ssh-keygen, curl.
# KVM is used if /dev/kvm can be opened (directly or through the kvm
# group with sg), otherwise QEMU emulates the CPU, which is much slower.
#
# Environment:
#   TGT_ISER_WORKDIR  cache for the image and the run directories
#                     (default: ~/.cache/tgt-iser)
#   TGT_ISER_KEEP=1   leave the VM running after the tests and print
#                     how to log in to it
#   TGT_ISER_ACCEL    kvm or tcg, to override the detection

set -eu

TOP=$(cd "$(dirname "$0")/../.." && pwd)
WORK=${TGT_ISER_WORKDIR:-${XDG_CACHE_HOME:-$HOME/.cache}/tgt-iser}
IMAGE_URL=https://cloud-images.ubuntu.com/releases/resolute/release
IMAGE=ubuntu-26.04-server-cloudimg-amd64.img

log() {
	echo "iser: $*" >&2
}

die() {
	log "$*"
	exit 1
}

can_use_kvm() {
	[ -r /dev/kvm ] && [ -w /dev/kvm ]
}

# Pick the accelerator. When the user is in the kvm group but this
# process is not (the group was added after login), run again under
# "sg kvm". The arguments are passed in TGT_ISER_ARGS because sg only
# takes a command string.
if [ -n "${TGT_ISER_ARGS+x}" ]; then
	# shellcheck disable=SC2086
	set -- $TGT_ISER_ARGS
	unset TGT_ISER_ARGS
fi
ACCEL=${TGT_ISER_ACCEL:-}
if [ -z "$ACCEL" ]; then
	if can_use_kvm; then
		ACCEL=kvm
	elif [ -z "${TGT_ISER_SG:-}" ] && [ -e /dev/kvm ] &&
	     sg kvm -c 'test -r /dev/kvm -a -w /dev/kvm' </dev/null \
		>/dev/null 2>&1; then
		export TGT_ISER_SG=1 TGT_ISER_ARGS="$*"
		exec sg kvm -c "exec '$0'"
	else
		ACCEL=tcg
		log "warning: /dev/kvm is not usable, CPU emulation is slow"
	fi
fi

for cmd in qemu-system-x86_64 qemu-img python3 ssh ssh-keygen curl; do
	command -v "$cmd" >/dev/null || die "$cmd is not installed"
done

mkdir -p "$WORK"

# Get the cloud image and check it against SHA256SUMS. If the list
# cannot be fetched, an image that is already there is used as it is.
fetch_image() {
	sums=$WORK/SHA256SUMS
	if curl -fsSL -o "$sums.new" "$IMAGE_URL/SHA256SUMS"; then
		mv "$sums.new" "$sums"
	elif [ -f "$WORK/$IMAGE" ]; then
		log "warning: cannot fetch SHA256SUMS, using the cached image"
		return
	else
		die "cannot fetch $IMAGE_URL/SHA256SUMS"
	fi
	want=$(grep " \*$IMAGE\$" "$sums" | cut -d' ' -f1)
	[ -n "$want" ] || die "$IMAGE is not in SHA256SUMS"
	if [ -f "$WORK/$IMAGE" ] &&
	   [ "$(sha256sum "$WORK/$IMAGE" | cut -d' ' -f1)" = "$want" ]; then
		return
	fi
	log "downloading $IMAGE"
	curl -fsSL -o "$WORK/$IMAGE.part" "$IMAGE_URL/$IMAGE"
	got=$(sha256sum "$WORK/$IMAGE.part" | cut -d' ' -f1)
	[ "$got" = "$want" ] || die "$IMAGE: checksum mismatch"
	mv "$WORK/$IMAGE.part" "$WORK/$IMAGE"
}

free_port() {
	python3 -c 'import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])'
}

fetch_image

RUN=$(mktemp -d "$WORK/run.XXXXXX")
QEMU_PID=
HTTP_PID=

cleanup() {
	status=$?
	set +e
	[ -n "$HTTP_PID" ] && kill "$HTTP_PID" 2>/dev/null
	if [ "${TGT_ISER_KEEP:-}" = 1 ] && [ -n "$QEMU_PID" ]; then
		log "the VM is still running (pid $QEMU_PID):"
		log "  ssh -i $RUN/key -p $SSH_PORT -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null ubuntu@127.0.0.1"
		log "stop it with: kill $QEMU_PID; rm -rf $RUN"
		exit $status
	fi
	[ -n "$QEMU_PID" ] && kill "$QEMU_PID" 2>/dev/null && wait "$QEMU_PID"
	rm -rf "$RUN"
	exit $status
}
trap cleanup EXIT
trap 'exit 130' INT TERM

ssh-keygen -q -t ed25519 -N '' -C tgt-iser -f "$RUN/key"
mkdir "$RUN/seed"
cat > "$RUN/seed/meta-data" <<EOF
instance-id: tgt-iser-$(basename "$RUN")
local-hostname: tgt-iser
EOF
cat > "$RUN/seed/user-data" <<EOF
#cloud-config
ssh_authorized_keys:
  - $(cat "$RUN/key.pub")
package_update: true
packages:
  - build-essential
  - libibverbs-dev
  - librdmacm-dev
  - rdma-core
  - open-iscsi
  - sg3-utils
  - python3
EOF
: > "$RUN/seed/vendor-data"

# cloud-init reads the seed over HTTP (NoCloud), so no ISO tool is needed.
HTTP_PORT=$(free_port)
python3 -m http.server --bind 127.0.0.1 --directory "$RUN/seed" \
	"$HTTP_PORT" >"$RUN/http.log" 2>&1 &
HTTP_PID=$!

qemu-img create -q -f qcow2 -F qcow2 -b "$WORK/$IMAGE" "$RUN/disk.qcow2" 20G

# The media of the SCSI devices for the pass-through tests. Each block
# starts with its LBA (lba_pattern() in test/e2e/harness.py), so the
# tests can check where the data came from. Keep the sizes in step with
# test_pt.py. The third disk does one I/O a second (QEMU throttling), so
# a test can have a command that is still in progress.
python3 - "$TOP/test/e2e" "$RUN" <<'PY'
import os, sys
sys.path.insert(0, sys.argv[1])
from harness import make_image, lba_pattern
make_image(os.path.join(sys.argv[2], "pt-cd.img"), 512 * 2048,
           lambda n: lba_pattern(n, 2048))
make_image(os.path.join(sys.argv[2], "pt-disk.img"), 8192 * 512,
           lba_pattern)
make_image(os.path.join(sys.argv[2], "pt-slow.img"), 64 * 512,
           lba_pattern)
PY

SSH_PORT=$(free_port)
if [ "$ACCEL" = kvm ]; then
	CPU=host
	BOOT_TIMEOUT=300
else
	CPU=max
	BOOT_TIMEOUT=1800
fi
NCPU=$(nproc)
[ "$NCPU" -gt 4 ] && NCPU=4

log "starting the VM ($ACCEL)"
# The root disk has bootindex 0. Without it, the BIOS does not boot when
# the SCSI disk of the pass-through tests is there.
qemu-system-x86_64 \
	-accel "$ACCEL" -cpu "$CPU" -smp "$NCPU" -m 4096 \
	-display none -monitor none -serial "file:$RUN/serial.log" \
	-drive "file=$RUN/disk.qcow2,if=none,id=root" \
	-device virtio-blk-pci,drive=root,bootindex=0 \
	-netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22" \
	-device virtio-net-pci,netdev=n0 \
	-smbios "type=1,serial=ds=nocloud;s=http://10.0.2.2:$HTTP_PORT/" \
	-virtfs "local,path=$TOP,mount_tag=tgt,security_model=none,readonly=on" \
	-device virtio-scsi-pci,id=scsi0 \
	-drive "file=$RUN/pt-cd.img,if=none,id=ptcd,format=raw,readonly=on" \
	-device "scsi-cd,bus=scsi0.0,drive=ptcd,vendor=TGTTEST,product=PT-CDROM,serial=ptcd" \
	-drive "file=$RUN/pt-disk.img,if=none,id=ptdisk,format=raw" \
	-device "scsi-hd,bus=scsi0.0,drive=ptdisk,vendor=TGTTEST,product=PT-DISK,serial=ptdisk" \
	-drive "file=$RUN/pt-slow.img,if=none,id=ptslow,format=raw,throttling.iops-total=1" \
	-device "scsi-hd,bus=scsi0.0,drive=ptslow,vendor=TGTTEST,product=PT-SLOW,serial=ptslow" \
	&
QEMU_PID=$!

vm() {
	ssh -q -i "$RUN/key" -p "$SSH_PORT" -o IdentitiesOnly=yes \
		-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
		-o LogLevel=ERROR -o ConnectTimeout=5 -o BatchMode=yes \
		ubuntu@127.0.0.1 "$@"
}

show_serial() {
	log "last lines of the serial console:"
	tail -n 30 "$RUN/serial.log" >&2 || true
}

deadline=$(( $(date +%s) + BOOT_TIMEOUT ))
until vm true 2>/dev/null; do
	kill -0 "$QEMU_PID" 2>/dev/null || { show_serial; die "QEMU exited"; }
	if [ "$(date +%s)" -ge "$deadline" ]; then
		show_serial
		die "the VM did not come up in ${BOOT_TIMEOUT}s"
	fi
	sleep 2
done

log "waiting for cloud-init (package installation)"
# "cloud-init status --wait" exits with 2 when it finished with
# recoverable errors, so check the packages instead of the exit code.
vm cloud-init status --wait >/dev/null || true
vm command -v iscsiadm >/dev/null || {
	vm sudo tail -n 30 /var/log/cloud-init-output.log >&2 || true
	die "cloud-init did not install the packages"
}

log "building tgtd in the VM"
vm sudo mkdir -p /mnt/tgt
vm sudo mount -t 9p -o trans=virtio,version=9p2000.L,ro tgt /mnt/tgt
vm sudo sh /mnt/tgt/test/iser/guest.sh setup

log "running the tests"
status=0
vm sudo sh /root/tgt/test/iser/guest.sh test "$@" || status=$?
if [ "$status" -ne 0 ]; then
	log "last kernel messages in the VM:"
	vm sudo dmesg | tail -n 30 >&2 || true
fi
exit $status
