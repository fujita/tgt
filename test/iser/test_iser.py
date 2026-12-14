# SPDX-License-Identifier: GPL-2.0-only
#
# Tests for a disk LU over iSER.
#
# These run as root inside the test VM (see run.sh and guest.sh). The
# Linux iSCSI initiator with ib_iser logs in over Soft-RoCE, and the tests
# send SCSI commands to the LU with SG_IO. The test chooses the CDB and
# the buffer length, which the initiator sends as the Expected Data
# Transfer Length.
#
# The read buffer is filled with FILL and sent with SG_FLAG_DIRECT_IO, so
# the target writes into it with RDMA. A byte that is not FILL was
# written by the target, also past the length that the initiator
# reports.
#
# The Linux initiator cannot send bidirectional commands and only sends
# well formed PDUs, so these tests cover the data paths, not malformed
# PDUs.

import os
import re
import struct
import subprocess
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "e2e"))

from harness import Tgtd, TGTADM, CONTROL_PORT, make_image, lba_pattern
from scsi import *
from sgio import SgDevice
from iser_initiator import IserSession, ConnectionDown, iser_header
from initiator import (OP_SCSI_CMD, OP_SCSI_RSP, OP_TMF_REQ, OP_TMF_RSP,
                       OP_LOGIN_REQ, OP_LOGIN_RSP, OP_TEXT_REQ, OP_TEXT_RSP,
                       OP_NOP_OUT, FLAG_F, FLAG_R, FLAG_W, ATTR_SIMPLE,
                       IMMEDIATE, RESERVED_TAG, TMF_ABORT_TASK, TMF_LUN_RESET,
                       INITIATOR_NAME, encode_keys, decode_keys, encode_lun,
                       ext_cdb_ahs, bidi_ahs)
from test_pt import find_sg, SLOW_PRODUCT

ADDR = os.environ.get("TGT_ISER_ADDR", "192.168.77.1")
ISER_PORT = 3260

DISK = "iqn.2026-12.org.tgt.test:iser-disk"
DISK_UNSUPPORTED = "iqn.2026-12.org.tgt.test:iser-disk-unsupported"
DISK_NOIMM = "iqn.2026-12.org.tgt.test:iser-disk-noimm"

BLOCK = 512
BLOCKS = 8192                   # 4 MiB
# Blocks below WRITE_AREA are only read, so they keep the LBA pattern.
WRITE_AREA = 4096
# The largest command of the Linux iSER initiator: ib_iser max_sectors
# is 1024 by default.
MAX_BLOCKS = 1024

FILL = 0xa5

# Values of features that tgtd does not implement over iSER, and the
# values that tgtd uses instead.
UNSUPPORTED = [("InitialR2T", "No"), ("ImmediateData", "Yes"),
               ("MaxConnections", "2"), ("DataPDUInOrder", "No"),
               ("ErrorRecoveryLevel", "2"), ("IFMarker", "Yes"),
               ("OFMarker", "Yes")]
SUPPORTED = {"InitialR2T": "Yes", "ImmediateData": "No",
             "MaxConnections": "1", "DataPDUInOrder": "Yes",
             "ErrorRecoveryLevel": "0", "IFMarker": "No",
             "OFMarker": "No"}


def block_of(lba):
    return lba_pattern((lba + 1) * BLOCK)[lba * BLOCK:]


def blocks_of(lba, count):
    return lba_pattern((lba + count) * BLOCK)[lba * BLOCK:]


def payload(count, seed):
    """Data for a write that differs from the LBA pattern."""
    unit = b"%02d-tgt-iser-write-" % seed
    return (unit * (count * BLOCK // len(unit) + 1))[:count * BLOCK]


def iscsiadm(*args, check=True):
    cmd = ["iscsiadm"] + [str(a) for a in args]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed: {r.stdout}{r.stderr}")
    return r


def session_sysfs(target):
    """The sysfs directory of the iSCSI session of the initiator."""
    for s in os.listdir("/sys/class/iscsi_session"):
        base = os.path.join("/sys/class/iscsi_session", s)
        with open(os.path.join(base, "targetname")) as f:
            if f.read().strip() == target:
                return base
    raise RuntimeError(f"no session for {target}")


class IserTgtd(Tgtd):
    """tgtd with the iser LLD.

    The iscsi (TCP) portal stays on the loopback address, so that only
    iSER is used on ADDR.
    """

    def tgtadm(self, *args):
        cmd = [TGTADM, "-C", str(CONTROL_PORT), "--lld", "iser"]
        cmd += [str(a) for a in args]
        r = subprocess.run(cmd, env=self.env, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"{' '.join(cmd)} failed: {r.stderr}")
        return r.stdout

    def debug_on(self):
        subprocess.run([TGTADM, "-C", str(CONTROL_PORT), "--op", "update",
                        "--mode", "sys", "--name", "debug", "--value", "on"],
                       env=self.env, capture_output=True, check=True)


class Initiator:
    """The Linux iSCSI initiator, logged in over iSER."""

    def __init__(self):
        self.targets = []

    def login(self, target):
        portal = f"{ADDR}:{ISER_PORT}"
        iscsiadm("-m", "node", "-o", "new", "-T", target, "-p", portal)
        self.targets.append(target)
        iscsiadm("-m", "node", "-T", target, "-p", portal, "-o", "update",
                 "-n", "iface.transport_name", "-v", "iser")
        iscsiadm("-m", "node", "-T", target, "-p", portal, "--login")
        # "iser: [1] 192.168.77.1:3260,1 iqn... (non-flash)"
        out = iscsiadm("-m", "session").stdout
        if not any(l.startswith("iser:") and f" {target} " in l + " "
                   for l in out.splitlines()):
            raise RuntimeError(f"{target}: not logged in over iSER:\n{out}")
        return self._sg_of(target, lun=1)

    def _sg_of(self, target, lun):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            for s in os.listdir("/sys/class/iscsi_session"):
                base = os.path.join("/sys/class/iscsi_session", s)
                with open(os.path.join(base, "targetname")) as f:
                    if f.read().strip() != target:
                        continue
                dev = os.path.join(base, "device")
                for t in os.listdir(dev):
                    if not t.startswith("target"):
                        continue
                    for lu in os.listdir(os.path.join(dev, t)):
                        if not lu.endswith(f":{lun}"):
                            continue
                        sgdir = os.path.join(dev, t, lu, "scsi_generic")
                        if not os.path.isdir(sgdir):
                            continue
                        for name in os.listdir(sgdir):
                            path = "/dev/" + name
                            if os.path.exists(path):
                                return path
            time.sleep(0.1)
        raise RuntimeError(f"no sg device for {target} LUN {lun}")

    def logout_all(self):
        portal = f"{ADDR}:{ISER_PORT}"
        for target in self.targets:
            iscsiadm("-m", "node", "-T", target, "-p", portal, "--logout",
                     check=False)
            iscsiadm("-m", "node", "-T", target, "-p", portal, "-o",
                     "delete", check=False)
        self.targets = []


class IserTestCase(unittest.TestCase):
    """One tgtd per test class, logged in over iSER."""

    @classmethod
    def setUpClass(cls):
        if os.geteuid() != 0:
            raise unittest.SkipTest("the iSER tests need root (run.sh)")
        cls.tgtd = IserTgtd()
        cls.initiator = Initiator()
        try:
            cls.tgtd.start()
            cls.setup_targets(cls.tgtd)
        except BaseException:
            cls.initiator.logout_all()
            cls.tgtd.stop()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.initiator.logout_all()
        log = cls.tgtd.read_log()
        alive = cls.tgtd.proc.poll() is None
        error = cls.tgtd.stop()
        if not alive:
            raise AssertionError("tgtd died during the tests:\n" + log)
        # tgtd must also exit cleanly when it is stopped.
        if error:
            raise AssertionError(error)

    @classmethod
    def setup_targets(cls, tgtd):
        raise NotImplementedError

    @classmethod
    def open_lu(cls, target):
        """Log in to target and open its LUN 1, with the power on Unit
        Attention cleared."""
        dev = SgDevice(cls.initiator.login(target))
        for _ in range(3):
            if dev.command(tur()).status == 0:
                break
        return dev

    def assertGood(self, res):
        self.assertEqual(res.status, 0, res)
        self.assertEqual(res.host_status, 0, res)

    def assertCheck(self, res, key, asc, ascq=None):
        self.assertEqual(res.status, 2, res)
        self.assertIsNotNone(res.sense, res)
        self.assertEqual(res.sense.key, key, res.sense)
        self.assertEqual(res.sense.asc, asc, res.sense)
        if ascq is not None:
            self.assertEqual(res.sense.ascq, ascq, res.sense)

    def assertDirect(self, res):
        # Without direct I/O the kernel copies the whole buffer, and
        # the bytes past the data come from the kernel, not the target.
        self.assertTrue(res.direct, "SG_IO did not use direct I/O")

    def assertUntouched(self, data):
        self.assertEqual(data, bytes([FILL]) * len(data))


class DiskTest(IserTestCase):

    @classmethod
    def setup_targets(cls, tgtd):
        for tid, name in ((1, DISK), (2, DISK_UNSUPPORTED), (3, DISK_NOIMM)):
            img = tgtd.path(f"disk{tid}.img")
            make_image(img, BLOCKS * BLOCK, lba_pattern)
            tgtd.new_target(tid, name)
            tgtd.new_lun(tid, 1, img)
        # tgtd takes these values but keeps the defaults.
        for key, value in UNSUPPORTED:
            tgtd.tgtadm("--op", "update", "--mode", "target", "--tid", 2,
                        "--name", key, "--value", value)
        tgtd.tgtadm("--op", "update", "--mode", "target", "--tid", 3,
                    "--name", "ImmediateData", "--value", "No")
        cls.disk = cls.open_lu(DISK)
        cls.disk_unsupported = cls.open_lu(DISK_UNSUPPORTED)
        cls.disk_noimm = cls.open_lu(DISK_NOIMM)

    @classmethod
    def tearDownClass(cls):
        for name in ("disk", "disk_unsupported", "disk_noimm"):
            dev = getattr(cls, name, None)
            if dev:
                dev.close()
        super().tearDownClass()

    # SPC commands

    def test_inquiry(self):
        res = self.disk.command(inquiry(96), read_len=96)
        self.assertGood(res)
        self.assertEqual(res.data[0] & 0x1f, TYPE_DISK)
        self.assertEqual(res.data[8:16], b"IET     ")

    def test_inquiry_large_edtl(self):
        # INQUIRY returns less than both the allocation length and the
        # EDTL. The target must write only the INQUIRY data.
        res = self.disk.command(inquiry(255), read_len=4096, direct=True)
        self.assertGood(res)
        self.assertDirect(res)
        length = res.data[4] + 5
        self.assertEqual(len(res.data), length)
        self.assertEqual(res.resid, 4096 - length)
        self.assertUntouched(res.buf[length:])

    def test_inquiry_short_allocation_length(self):
        res = self.disk.command(inquiry(8), read_len=4096, direct=True)
        self.assertGood(res)
        self.assertDirect(res)
        self.assertEqual(len(res.data), 8)
        self.assertUntouched(res.buf[8:])

    def test_test_unit_ready(self):
        self.assertGood(self.disk.command(tur()))

    def test_no_stale_data_in_reply(self):
        # A command that returns no data, sent with a read buffer, must
        # not return data that an earlier command left in a buffer of
        # the iSER pool, here data read from another target.
        for _ in range(8):
            res = self.disk.command(read10(0, MAX_BLOCKS),
                                    read_len=MAX_BLOCKS * BLOCK)
            self.assertGood(res)
            res = self.disk_unsupported.command(
                tur(), read_len=MAX_BLOCKS * BLOCK, direct=True)
            self.assertGood(res)
            self.assertDirect(res)
            # Today tgtd returns EDTL zero bytes for a command without
            # data. Either way no byte of the read data may show up.
            self.assertEqual(res.data, bytes(len(res.data)))
            self.assertUntouched(res.buf[len(res.data):])

    # SBC commands

    def test_read_capacity(self):
        res = self.disk.command(read_capacity10(), read_len=8)
        self.assertGood(res)
        self.assertEqual(res.data, struct.pack(">II", BLOCKS - 1, BLOCK))

    def test_read(self):
        res = self.disk.command(read10(0, 8), read_len=8 * BLOCK)
        self.assertGood(res)
        self.assertEqual(res.data, blocks_of(0, 8))

    def test_read_max_size(self):
        res = self.disk.command(read10(100, MAX_BLOCKS),
                                read_len=MAX_BLOCKS * BLOCK, direct=True)
        self.assertGood(res)
        self.assertEqual(res.data, blocks_of(100, MAX_BLOCKS))

    def test_read_underflow(self):
        # EDTL larger than the CDB transfer length.
        res = self.disk.command(read10(10, 2), read_len=8 * BLOCK,
                                direct=True)
        self.assertGood(res)
        self.assertDirect(res)
        self.assertEqual(res.data, blocks_of(10, 2))
        self.assertEqual(res.resid, 6 * BLOCK)
        self.assertUntouched(res.buf[2 * BLOCK:])

    def test_read_overflow(self):
        # EDTL smaller than the CDB transfer length. The target sends
        # EDTL bytes and an overflow residual. Linux passes the
        # residual on as resid, so SG_IO reports no data, but the buffer
        # holds what the target sent.
        res = self.disk.command(read10(10, 2), read_len=BLOCK, direct=True)
        self.assertGood(res)
        self.assertDirect(res)
        self.assertEqual(res.resid, BLOCK)
        self.assertEqual(res.buf, block_of(10))

    def test_read_out_of_range(self):
        for cdb in (read10(BLOCKS, 1), read10(BLOCKS - 1, 2)):
            with self.subTest(cdb=cdb.hex()):
                res = self.disk.command(cdb, read_len=2 * BLOCK, direct=True)
                self.assertCheck(res, ILLEGAL_REQUEST, ASC_LBA_OUT_OF_RANGE)
                self.assertDirect(res)
                self.assertUntouched(res.buf)

    def test_write_and_read_back(self):
        lba = WRITE_AREA
        for seed, (w, r) in enumerate(((write6, read6), (write10, read10),
                                       (write12, read12),
                                       (write16, read16))):
            with self.subTest(opcode=w(0, 1)[0]):
                data = payload(4, seed)
                self.assertGood(self.disk.command(w(lba, 4), data=data))
                res = self.disk.command(r(lba, 4), read_len=len(data))
                self.assertGood(res)
                self.assertEqual(res.data, data)
                lba += 4

    def _large_write(self, dev, seed):
        lba = WRITE_AREA + 64
        data = payload(MAX_BLOCKS, seed)        # 512 KiB
        self.assertGood(dev.command(write10(lba, MAX_BLOCKS), data=data))
        res = dev.command(read10(lba, MAX_BLOCKS), read_len=len(data))
        self.assertGood(res)
        self.assertEqual(res.data, data)

    def test_large_write_r2t(self):
        # InitialR2T=Yes: the target fetches the data with RDMA READ.
        self._large_write(self.disk, 10)

    def test_large_write_unsupported(self):
        # The Linux initiator offers InitialR2T=No and ImmediateData=Yes,
        # but the target uses RDMA READ only.
        self._large_write(self.disk_unsupported, 11)

    def test_large_write_no_immediate_data(self):
        self._large_write(self.disk_noimm, 12)

    # Settings for features that tgtd does not implement over iSER

    def test_unsupported_params(self):
        out = self.tgtd.tgtadm("--op", "show", "--mode", "target",
                               "--tid", 2)
        params = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
        for key, value in SUPPORTED.items():
            with self.subTest(key=key):
                self.assertEqual(params[key], value)
        # The Linux initiator offers InitialR2T=No and ImmediateData=Yes.
        # It shows the values it negotiated in sysfs.
        sysfs = session_sysfs(DISK_UNSUPPORTED)
        for attr, value in (("initial_r2t", "1"), ("immediate_data", "0")):
            with self.subTest(attr=attr):
                with open(os.path.join(sysfs, attr)) as f:
                    self.assertEqual(f.read().strip(), value)

    def test_write_out_of_range(self):
        res = self.disk.command(write10(BLOCKS - 1, 2),
                                data=payload(2, 13))
        self.assertCheck(res, ILLEGAL_REQUEST, ASC_LBA_OUT_OF_RANGE)

    def test_parallel_commands(self):
        # Several threads with their own file descriptor keep many
        # commands in flight, so the iSER pool buffers are in use at the
        # same time.
        errors = []

        def worker(n):
            try:
                dev = SgDevice(self.disk.path)
                try:
                    lba = WRITE_AREA + 2048 + n * 256
                    for i in range(16):
                        data = payload(256, 20 + n)[i:] + \
                            payload(256, 20 + n)[:i]
                        res = dev.command(write10(lba, 256), data=data)
                        if res.status != 0:
                            errors.append((n, i, "write", res))
                            return
                        res = dev.command(read10(lba, 256),
                                          read_len=len(data))
                        if res.status != 0 or res.data != data:
                            errors.append((n, i, "read", res.status))
                            return
                        res = dev.command(read10(0, 64), read_len=64 * BLOCK)
                        if res.data != blocks_of(0, 64):
                            errors.append((n, i, "pattern", res.status))
                            return
                finally:
                    dev.close()
            except Exception as e:      # pragma: no cover
                errors.append((n, repr(e)))

        threads = [threading.Thread(target=worker, args=(n,))
                   for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])


class SlowDiskTestCase(IserTestCase):
    """Tests that use the iSER initiator of the tests and a slow LU.

    The LU passes the commands to the slow disk of the VM, which does one
    I/O a second, so a test can act while the disk has a command.
    """

    SLOW = "iqn.2026-12.org.tgt.test:iser-slow"

    @classmethod
    def setup_targets(cls, tgtd):
        tgtd.new_target(1, cls.SLOW)
        tgtd.new_lun(1, 1, find_sg(SLOW_PRODUCT), "--device-type", "pt",
                     "--bstype", "sg")
        # assertConnectionsFreed() reads the debug messages.
        tgtd.debug_on()

    def session(self):
        s = IserSession(ADDR, ISER_PORT)
        self.addCleanup(s.close)
        s.login(self.SLOW)
        for _ in range(3):
            if s.command(tur()).status == 0:
                break
        return s

    def connections(self):
        return self.tgtd.tgtadm("--op", "show", "--mode", "conn",
                                "--tid", 1)

    def connections_alive(self):
        """The number of connections that tgtd accepted and did not free.

        A closed connection is off its session at once, so it is not in
        "show conn". It is freed later, when its last reference is
        dropped.
        """
        log = self.tgtd.read_log()
        accepted = len(re.findall(r"iser_cm_connect_request\(\d+\) "
                                  r"conn:\S+ cm_id:\S+ .* accepted$", log,
                                  re.M))
        freed = len(re.findall(r"iser_conn_free\(\d+\) conn:\S+ freed$",
                               log, re.M))
        return accepted - freed

    def assertConnectionsFreed(self):
        # After a disconnect tgtd frees the connection when the RDMA CM
        # reports TIMEWAIT_EXIT, a few seconds later.
        deadline = time.monotonic() + 30
        while self.connections_alive() and time.monotonic() < deadline:
            time.sleep(0.5)
        self.assertEqual(self.connections(), "")
        self.assertEqual(self.connections_alive(), 0)


class TmfTest(SlowDiskTestCase):
    """Task management functions, sent by the iSER initiator of the tests."""

    # The receive buffers that tgtd posts for a connection after login:
    # 3 * MaxQueueCmd (128) + 10. See iser_login_complete().
    NR_RX = 3 * 128 + 10

    def abort_third_read(self, s, wait=True):
        """Send three READs and ABORT TASK for the third one.

        The disk still has the third READ, so the TMF waits for it
        (MGMT_REQ_QUEUED). If wait is set, return the ITTs of the
        responses in the order they arrive.
        """
        itts = [s.send_command(read10(lba, 1), read_len=512)
                for lba in range(3)]
        tmf_itt = s._next_itt()
        bhs = s._bhs(OP_TMF_REQ, 0x80 | TMF_ABORT_TASK, tmf_itt,
                     immediate=True)
        bhs[8:16] = encode_lun(1)
        struct.pack_into(">I", bhs, 20, itts[2])
        s.send_pdu(bhs)
        if not wait:
            return None
        order = []
        while len(order) < 4:
            pdu = s.recv_pdu()
            self.assertIn(pdu.opcode, (OP_SCSI_RSP, OP_TMF_RSP))
            s._update_statsn(pdu)
            order.append(pdu.u32(16))
        self.assertLess(order.index(itts[2]), order.index(tmf_itt), order)
        return order

    def test_abort_task_then_disconnect(self):
        # The TMF kept a reference to the connection, so the connection
        # and its session were never freed.
        s = self.session()
        self.abort_third_read(s)
        s.close()
        self.assertConnectionsFreed()

    def test_disconnect_before_aborted_command_completes(self):
        # The response to the TMF is not sent: the connection is closed.
        s = self.session()
        self.abort_third_read(s, wait=False)
        time.sleep(0.5)
        s.close()
        self.assertConnectionsFreed()

    def test_receive_buffer_of_abort_task_reused(self):
        # The receive buffer of the TMF kept the "in SCSI" flag. When it
        # was used again for a WRITE whose RDMA READ failed, tgtd
        # completed a command that it never queued and crashed.
        s = self.session()
        self.abort_third_read(s)
        # The buffer of the TMF was posted again last. After NR_RX - 1
        # more PDUs, the next one goes to it.
        for _ in range(self.NR_RX - 1):
            s.nop()
        itt = s._next_itt()
        bhs = s._bhs(OP_SCSI_CMD, FLAG_F | FLAG_W | ATTR_SIMPLE, itt)
        bhs[8:16] = encode_lun(1)
        struct.pack_into(">I", bhs, 20, 512)
        cdb = write10(10, 1)
        bhs[32:32 + len(cdb)] = cdb
        # A wrong rkey: the RDMA READ of the data fails.
        try:
            s.send_pdu(bhs, iser_hdr=iser_header(s.buf_rkey ^ 0x5a5a,
                                                 s.buf_addr))
        except ConnectionDown:
            pass
        s.close()
        time.sleep(1)
        self.assertIsNone(self.tgtd.proc.poll(), "tgtd died")
        self.assertConnectionsFreed()


class ConnectionDeleteTest(SlowDiskTestCase):
    """tgtadm deletes a connection."""

    def test_delete_connection_during_command(self):
        # tgtd dropped a reference to the connection that it never took,
        # so it freed the connection while the disk still had the READ.
        s = self.session()
        # The disk completes the first READs at once, but not the third.
        for lba in range(3):
            s.send_command(read10(lba, 1), read_len=512)
        time.sleep(0.5)
        words = self.connections().split()
        sid = words[words.index("Session:") + 1]
        cid = words[words.index("Connection:") + 1]
        self.tgtd.tgtadm("--op", "delete", "--mode", "conn", "--tid", 1,
                         "--sid", sid, "--cid", cid)
        # The RDMA CM reports TIMEWAIT_EXIT only after the initiator
        # closes its side. Close it now, so that TIMEWAIT_EXIT comes
        # before the disk completes the third READ.
        s.close()
        # Wait for the disk to complete the third READ.
        time.sleep(3)
        self.assertIsNone(self.tgtd.proc.poll(), "tgtd died")
        self.assertConnectionsFreed()
        self.assertEqual(self.session().command(tur()).status, 0)


class SessionCloseTest(SlowDiskTestCase):
    """A closed connection is taken off its session at once, like TCP.

    The initiator of the tests does not answer the RDMA CM, so the RDMA CM
    reports TIMEWAIT_EXIT and tgtd frees the connection only after about
    a minute. The session must not wait for that.
    """

    @classmethod
    def setup_targets(cls, tgtd):
        super().setup_targets(tgtd)
        img = tgtd.path("disk.img")
        make_image(img, 64 * BLOCK, lba_pattern)
        tgtd.new_lun(1, 2, img)

    def sessions(self):
        """The (sid, cid) of each connection, in the order of the sids."""
        words = self.connections().split()
        conns = [(int(words[i + 1]), int(words[i + 3]))
                 for i, w in enumerate(words)
                 if w == "Session:" and words[i + 2] == "Connection:"]
        return sorted(conns)

    def nexuses(self):
        out = self.tgtd.tgtadm("--op", "show", "--mode", "target")
        return out.count("I_T nexus:")

    def wait_nexuses(self, n, timeout):
        deadline = time.monotonic() + timeout
        while self.nexuses() != n and time.monotonic() < deadline:
            time.sleep(0.2)
        return self.nexuses()

    def delete_connection(self, sid, cid):
        self.tgtd.tgtadm("--op", "delete", "--mode", "conn", "--tid", 1,
                         "--sid", sid, "--cid", cid)

    def send_reads(self, s):
        # The disk completes the first READs at once, but not the third.
        itts = [s.send_command(read10(lba, 1), read_len=512)
                for lba in range(3)]
        time.sleep(0.5)
        return itts

    def login_same_isid(self, old):
        s = IserSession(ADDR, ISER_PORT)
        self.addCleanup(s.close)
        s.isid = old.isid
        s.login(self.SLOW)
        return s

    def test_delete_idle_connection(self):
        self.session()
        self.delete_connection(*self.sessions()[0])
        self.assertEqual(self.wait_nexuses(0, 5), 0)

    def test_delete_connection_during_command(self):
        s = self.session()
        for _ in range(3):
            if s.command(tur(), lun=2).status == 0:
                break
        self.assertEqual(s.command(reserve6(), lun=2).status, 0)
        self.send_reads(s)
        self.delete_connection(*self.sessions()[0])
        # The disk still has the third READ, which uses the I_T nexus.
        self.assertEqual(self.nexuses(), 1)
        self.assertEqual(self.wait_nexuses(0, 10), 0)
        # The I_T nexus is gone, so its reservation is gone too.
        s2 = self.session()
        status = [s2.command(tur(), lun=2).status for _ in range(3)]
        self.assertEqual(status[-1], 0, status)

    def test_delete_connection_of_waiting_tmf(self):
        a = self.session()
        self.send_reads(a)
        b = self.session()
        bhs = b._bhs(OP_TMF_REQ, 0x80 | TMF_LUN_RESET, b._next_itt(),
                     immediate=True)
        bhs[8:16] = encode_lun(1)
        struct.pack_into(">I", bhs, 20, 0xffffffff)
        b.send_pdu(bhs)
        time.sleep(0.3)
        # The LU RESET waits for the third READ of the other session.
        self.delete_connection(*self.sessions()[1])
        self.assertEqual(self.nexuses(), 2)
        # The session goes when the LU RESET is done.
        self.assertEqual(self.wait_nexuses(1, 10), 1)

    def test_reinstatement(self):
        old = self.session()
        new = self.login_same_isid(old)
        self.assertEqual(self.wait_nexuses(1, 5), 1)
        status = [new.command(tur()).status for _ in range(3)]
        self.assertEqual(status[-1], 0, status)

    def test_reinstatement_during_command(self):
        old = self.session()
        self.send_reads(old)
        new = self.login_same_isid(old)
        # The disk still has the third READ of the old session.
        self.assertEqual(self.nexuses(), 2)
        self.assertEqual(self.wait_nexuses(1, 10), 1)
        status = [new.command(tur()).status for _ in range(3)]
        self.assertEqual(status[-1], 0, status)


class TargetDeleteTest(SlowDiskTestCase):
    """tgtadm deletes a target that has an iSER session."""

    def test_delete_target_with_session(self):
        self.session()
        self.tgtd.tgtadm("--op", "delete", "--mode", "target", "--tid", 1,
                         "--force")
        self.tgtd.tids.remove(1)
        self.assertIsNone(self.tgtd.proc.poll(), "tgtd died")
        self.assertEqual(self.tgtd.tgtadm("--op", "show", "--mode",
                                          "target"), "")


class RawPduTestCase(IserTestCase):
    """Tests that send PDUs that tgtd must not take, with the iSER
    initiator of the tests."""

    TARGET = "iqn.2026-12.org.tgt.test:iser-raw"

    @classmethod
    def setup_targets(cls, tgtd):
        tgtd.new_target(1, cls.TARGET)

    def connect(self, early=False):
        s = IserSession(ADDR, ISER_PORT, early=early)
        self.addCleanup(s.close)
        return s

    def session(self):
        s = self.connect()
        s.login(self.TARGET)
        return s

    def login_stay(self, s, dlength=None, ahs=b"", extra_keys=()):
        """Send a login PDU that stays in the security stage."""
        bhs = bytearray(48)
        bhs[0] = OP_LOGIN_REQ | IMMEDIATE
        bhs[8:14] = s.isid
        struct.pack_into(">I", bhs, 16, s._next_itt())
        keys = encode_keys([("InitiatorName", INITIATOR_NAME),
                            ("SessionType", "Normal"),
                            ("TargetName", self.TARGET),
                            ("AuthMethod", "None")] + list(extra_keys))
        s.send_pdu(bhs, keys, ahs=ahs, dlength=dlength)

    def nop_bhs(self, s):
        bhs = s._bhs(OP_NOP_OUT, FLAG_F, s._next_itt(), immediate=True)
        bhs[8:16] = encode_lun(0)
        struct.pack_into(">I", bhs, 20, RESERVED_TAG)
        return bhs

    def assertClosed(self, s):
        # recv_pdu() skips the NOP-In that tgtd sends every 5 seconds.
        # Wait less than that, so the test ends if the connection stays.
        saved, s.timeout_ms = s.timeout_ms, 3000
        try:
            with self.assertRaises(ConnectionDown):
                s.recv_pdu()
        finally:
            s.timeout_ms = saved
        self.assertIsNone(self.tgtd.proc.poll(), "tgtd died")
        self.assertEqual(self.session().nop(b"ping"), b"ping")


class PduLengthTest(RawPduTestCase):
    """PDUs that are longer than the Send message that carries them.

    The HCA writes only the bytes of the message into the receive buffer.
    The rest of the buffer holds older data, or the buffer is too small.
    """

    def test_login_data_not_received(self):
        # tgtd parsed the keys past the end of the receive buffers.
        s = self.connect()
        self.login_stay(s, dlength=0xffffff)
        self.assertClosed(s)

    def test_login_message_shorter_than_headers(self):
        # The login phase has one receive buffer. tgtd processed the
        # login PDU that was still in it again and answered it.
        s = self.connect()
        self.login_stay(s)
        self.assertEqual(s.recv_pdu().opcode, OP_LOGIN_RSP)
        s.send_message(iser_header())
        self.assertClosed(s)

    def test_text_data_not_received(self):
        # tgtd parsed the keys past the end of the receive buffers.
        s = self.session()
        bhs = s._bhs(OP_TEXT_REQ, FLAG_F, s._next_itt(), immediate=True)
        struct.pack_into(">I", bhs, 20, RESERVED_TAG)
        s.send_pdu(bhs, encode_keys([("SendTargets", "All")]),
                   dlength=0xffffff)
        self.assertClosed(s)

    def test_nop_out_data_not_received(self):
        # tgtd sent back the 4000 bytes of the receive buffer as the
        # ping data.
        s = self.session()
        s.send_pdu(self.nop_bhs(s), dlength=4000)
        self.assertClosed(s)


class EarlyMessageTest(RawPduTestCase):
    """A message that comes before the target side of the connection is
    established.

    The initiator does not send the RTU until establish(), so the IB CM
    of the target is not established when the message comes.
    """

    def send_early(self, s, **kw):
        self.login_stay(s, **kw)
        # Give tgtd time to receive the message before the RTU.
        time.sleep(0.5)
        s.establish()

    def test_login(self):
        s = self.connect(early=True)
        self.send_early(s)
        self.assertEqual(s.recv_pdu().opcode, OP_LOGIN_RSP)

    def test_error(self):
        # tgtd closed the connection before the IB CM was established,
        # so rdma_disconnect() did not tell the initiator.
        s = self.connect(early=True)
        self.send_early(s, dlength=0xffffff)
        self.assertClosed(s)


class RawLuTestCase(RawPduTestCase):
    """RawPduTestCase with a disk LU."""

    @classmethod
    def setup_targets(cls, tgtd):
        super().setup_targets(tgtd)
        img = tgtd.path("disk.img")
        make_image(img, 64 * BLOCK, lba_pattern)
        tgtd.new_lun(1, 1, img)

    def ready_session(self):
        s = self.session()
        for _ in range(3):
            if s.command(tur()).status == 0:
                break
        return s

    def send_command(self, s, cdb, flags, edtl, ahs=b""):
        bhs = s._bhs(OP_SCSI_CMD, FLAG_F | ATTR_SIMPLE | flags,
                     s._next_itt())
        bhs[8:16] = encode_lun(1)
        struct.pack_into(">I", bhs, 20, edtl)
        bhs[32:32 + min(len(cdb), 16)] = cdb[:16]
        # The data to write is at offset 4096, the read data at 0.
        stags = (s.buf_rkey if flags & FLAG_W else 0,
                 s.buf_addr + 4096 if flags & FLAG_W else 0,
                 s.buf_rkey if flags & FLAG_R else 0,
                 s.buf_addr if flags & FLAG_R else 0)
        s.send_pdu(bhs, ahs=ahs, iser_hdr=iser_header(*stags))
        return struct.unpack_from(">I", bhs, 16)[0]


class AhsTest(RawLuTestCase):
    """The iSER code does not support an AHS, so tgtd closes the
    connection.

    tgtd moved the data segment of a receive buffer by the length of
    each AHS received in it, and never moved it back.
    """

    def test_login_with_ahs(self):
        # The keys were read 4 bytes too late from the next login PDU in
        # this buffer.
        s = self.connect()
        self.login_stay(s, ahs=bytes(4))
        self.assertClosed(s)

    def test_nop_out_with_ahs(self):
        # tgtd sent back the AHS as the ping data.
        s = self.session()
        s.send_pdu(self.nop_bhs(s), b"ping", ahs=bytes(8))
        self.assertClosed(s)

    def test_extended_cdb(self):
        # tgtd freed a pointer that malloc() did not return and crashed.
        s = self.ready_session()
        # A 32-byte variable length CDB.
        cdb = bytes([0x7f]) + bytes(31)
        self.send_command(s, cdb, 0, 0, ahs=ext_cdb_ahs(cdb))
        self.assertClosed(s)

    def test_bidi(self):
        # The read length of a bidirectional command is in an AHS.
        s = self.ready_session()
        self.send_command(s, inquiry(96), FLAG_R | FLAG_W, 512,
                          ahs=bidi_ahs(96))
        self.assertClosed(s)

    def test_bidi_without_ahs(self):
        s = self.ready_session()
        self.send_command(s, inquiry(96), FLAG_R | FLAG_W, 512)
        self.assertClosed(s)


class DataOutTest(RawLuTestCase):
    """An iSER session has InitialR2T=Yes and ImmediateData=No, and the
    target reads solicited data with RDMA READ. So a Data-Out PDU is
    never valid, and tgtd closes the connection.

    tgtd added the data of a Data-Out PDU to the command without any
    check. The command could wait forever and keep its RDMA buffer, and
    the data written to the LU could come from other PDUs.
    """

    def pending_write(self, s):
        # Skip a CmdSN, so the WRITE waits for it.
        s.cmdsn += 1
        return self.send_command(s, write10(0, 1), FLAG_W, BLOCK)

    def test_data_out(self):
        s = self.ready_session()
        itt = self.pending_write(s)
        s.send_data_out(itt, bytes(BLOCK), 0)
        self.assertClosed(s)

    def test_data_out_without_data(self):
        s = self.ready_session()
        itt = self.pending_write(s)
        s.send_data_out(itt, b"", 0)
        self.assertClosed(s)

    def test_data_out_unknown_itt(self):
        s = self.ready_session()
        s.send_data_out(0x1234, bytes(BLOCK), 0)
        self.assertClosed(s)


def unknown_keys(rsp_size):
    """Keys that tgtd does not know. Each one is answered with
    "<key>=NotUnderstood" and a NUL. The answers take rsp_size bytes."""
    answer = len("=NotUnderstood") + 1
    keys = []
    while rsp_size:
        n = min(rsp_size, 100)
        if rsp_size - n and rsp_size - n <= answer:
            n = 50
        assert n > answer
        name = f"Unknown{len(keys):04d}"
        keys.append((name.ljust(n - answer, "a"), "x"))
        rsp_size -= n
    return keys


def short_unknown_keys(count):
    """Short unknown keys. Their answers are about three times as long
    as the keys."""
    return [(f"U{i}", "x") for i in range(count)]


class TextResponseSizeTest(RawPduTestCase):
    """Login and Text Responses that do not fit in one PDU.

    Each unknown key in a request adds "<key>=NotUnderstood" to the
    response. The initiator can receive 8192 bytes: the default
    MaxRecvDataSegmentLength during login and the default
    InitiatorRecvDataSegmentLength. tgtd wrote up to 76 bytes past the
    end of the send buffer.
    """

    MAX_DATA = 8192
    # "TargetPortalGroupTag=1" and "AuthMethod=None" with NULs.
    LOGIN_KEYS_SIZE = 23 + 16

    def login_rsp(self, keys):
        s = self.connect()
        self.login_stay(s, extra_keys=keys)
        pdu = s.recv_pdu()
        self.assertEqual(pdu.opcode, OP_LOGIN_RSP)
        return s, pdu

    def text_rsp(self, s, keys):
        bhs = s._bhs(OP_TEXT_REQ, FLAG_F, s._next_itt(), immediate=True)
        struct.pack_into(">I", bhs, 20, RESERVED_TAG)
        s.send_pdu(bhs, encode_keys(keys))
        pdu = s.recv_pdu()
        self.assertEqual(pdu.opcode, OP_TEXT_RSP)
        return pdu

    def assertLoginFailed(self, s, pdu):
        # Initiator error, RFC 7143 11.13.5.
        self.assertEqual((pdu.bhs[36], pdu.bhs[37]), (2, 0))
        self.assertEqual(pdu.data, b"")
        self.assertIsNone(self.tgtd.proc.poll(), "tgtd died")
        self.assertEqual(self.session().nop(b"ping"), b"ping")

    def test_login_response_fits(self):
        s, pdu = self.login_rsp(
            unknown_keys(self.MAX_DATA - self.LOGIN_KEYS_SIZE))
        self.assertEqual(pdu.bhs[36], 0)
        self.assertEqual(len(pdu.data), self.MAX_DATA)
        keys = decode_keys(pdu.data)
        self.assertEqual(keys["AuthMethod"], "None")
        self.assertEqual(keys["Unknown0000".ljust(85, "a")],
                         "NotUnderstood")

    def test_login_response_too_big(self):
        s, pdu = self.login_rsp(
            unknown_keys(self.MAX_DATA - self.LOGIN_KEYS_SIZE + 1))
        self.assertLoginFailed(s, pdu)

    def test_login_many_unknown_keys(self):
        s, pdu = self.login_rsp(short_unknown_keys(900))
        self.assertLoginFailed(s, pdu)

    def test_text_response_fits(self):
        s = self.session()
        pdu = self.text_rsp(s, unknown_keys(self.MAX_DATA))
        self.assertEqual(len(pdu.data), self.MAX_DATA)
        self.assertEqual(s.nop(b"ping"), b"ping")

    def test_text_many_unknown_keys(self):
        # The response does not fit, so tgtd sends no keys.
        s = self.session()
        pdu = self.text_rsp(s, short_unknown_keys(900))
        self.assertEqual(pdu.data, b"")
        self.assertEqual(s.nop(b"ping"), b"ping")

    def test_second_text_response(self):
        # tgtd added the keys of the second response after the keys of
        # the first one.
        s = self.session()
        pdu = self.text_rsp(s, [("UnknownA", "x")])
        self.assertEqual(decode_keys(pdu.data),
                         {"UnknownA": "NotUnderstood"})
        pdu = self.text_rsp(s, [("UnknownB", "x")])
        self.assertEqual(decode_keys(pdu.data),
                         {"UnknownB": "NotUnderstood"})


if __name__ == "__main__":
    unittest.main()
