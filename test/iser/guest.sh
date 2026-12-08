#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Runs as root inside the test VM, called by run.sh.
#
#   guest.sh setup        copy the tree from the 9p mount, build tgtd with
#                         iSER, and create the Soft-RoCE device
#   guest.sh test [ARGS]  run the iSER and the pass-through tests; ARGS
#                         go to unittest
#
# The rdma_rxe in Linux 7.0 has its UDP socket only in the initial net
# namespace, so the target and the initiator cannot be put in two
# namespaces. One rxe device is used, and the initiator connects to the
# address of that device; rxe loops the packets back.

set -eu

SRC=/mnt/tgt
TOP=/root/tgt
NETDEV=tgt-veth0
PEER=tgt-veth1
RXE=tgt-rxe0
ADDR=192.168.77.1

setup() {
	rm -rf "$TOP"
	cp -a "$SRC" "$TOP"
	make -C "$TOP" -s clean
	make -C "$TOP" -s -j"$(nproc)" ISCSI_RDMA=1 programs

	# The pass-through tests use the sg device of the virtio-scsi disks.
	modprobe sg
	modprobe rdma_rxe
	modprobe ib_iser
	if ! ip link show "$NETDEV" >/dev/null 2>&1; then
		ip link add "$NETDEV" type veth peer name "$PEER"
		ip addr add "$ADDR/24" dev "$NETDEV"
		ip link set "$PEER" up
		ip link set "$NETDEV" up
	fi
	if ! rdma link show "$RXE/1" >/dev/null 2>&1; then
		rdma link add "$RXE" type rxe netdev "$NETDEV"
	fi
	rdma link show "$RXE/1"

	# The tests use SG_FLAG_DIRECT_IO, so the target writes into the
	# test buffer with RDMA and bytes it did not write stay as they are.
	echo 1 > /proc/scsi/sg/allow_dio

	systemctl start iscsid
}

run_tests() {
	cd "$TOP/test/iser"
	if [ $# -eq 0 ]; then
		set -- test_iser test_pt
	fi
	TGT_ISER_ADDR=$ADDR python3 -m unittest -v "$@"
}

case "${1:-}" in
setup)
	setup
	;;
test)
	shift
	run_tests "$@"
	;;
*)
	echo "usage: $0 setup | test [unittest args]" >&2
	exit 2
	;;
esac
