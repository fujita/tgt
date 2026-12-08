# SPDX-License-Identifier: GPL-2.0-only
#
# Tests for SCSI pass-through LUs (device type pt, bstype sg).
#
# These run as root inside the test VM (see run.sh and guest.sh). The VM
# has a virtio-scsi CD-ROM and disk from QEMU. tgtd exports their sg
# devices, and the iSCSI initiator of the end-to-end tests
# (test/e2e/initiator.py) sends commands to them over TCP on the
# loopback address.
#
# The QEMU devices have their own vendor and product names, so INQUIRY
# shows that a command went to the device and was not emulated by tgtd.
# Their media have the LBA pattern of test/e2e/harness.py; run.sh
# creates them with the sizes below.

import os
import struct
import sys
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "e2e"))

from harness import TgtTestCase, make_image, lba_pattern
from scsi import *

CD = "iqn.2026-12.org.tgt.test:pt-cd"
DISK = "iqn.2026-12.org.tgt.test:pt-disk"
# Used by the tests that create and delete LUs.
OTHER = "iqn.2026-12.org.tgt.test:pt-other"

VENDOR = b"TGTTEST "
CD_PRODUCT = b"PT-CDROM        "
DISK_PRODUCT = b"PT-DISK         "

CD_BLOCK = 2048
CD_BLOCKS = 512
DISK_BLOCK = 512
DISK_BLOCKS = 8192
# Disk blocks below WRITE_AREA are only read, so they keep the LBA
# pattern.
WRITE_AREA = 4096


def cd_blocks(lba, count):
    return lba_pattern((lba + count) * CD_BLOCK, CD_BLOCK)[lba * CD_BLOCK:]


def disk_blocks(lba, count):
    return lba_pattern((lba + count) * DISK_BLOCK)[lba * DISK_BLOCK:]


def payload(count, seed):
    """Data for a write that differs from the LBA pattern."""
    unit = b"%02d-tgt-pt-write-" % seed
    return (unit * (count * DISK_BLOCK // len(unit) + 1))[:count * DISK_BLOCK]


def find_sg(product):
    """The sg device of the QEMU device with this product name."""
    base = "/sys/class/scsi_generic"
    for name in sorted(os.listdir(base)):
        dev = os.path.join(base, name, "device")
        try:
            with open(os.path.join(dev, "vendor")) as f:
                vendor = f.read().strip()
            with open(os.path.join(dev, "model")) as f:
                model = f.read().strip()
        except OSError:
            continue
        if vendor == VENDOR.decode().strip() and \
           model == product.decode().strip():
            return "/dev/" + name
    raise RuntimeError(f"no sg device for {product.decode().strip()}")


class PtTest(TgtTestCase):

    @classmethod
    def setUpClass(cls):
        if os.geteuid() != 0:
            raise unittest.SkipTest("the pass-through tests need root "
                                    "(run.sh)")
        cls.cd_sg = find_sg(CD_PRODUCT)
        cls.disk_sg = find_sg(DISK_PRODUCT)
        super().setUpClass()

    @classmethod
    def setup_targets(cls, tgtd):
        tgtd.new_target(1, CD)
        tgtd.new_lun(1, 1, cls.cd_sg, "--device-type", "pt",
                     "--bstype", "sg")
        tgtd.new_target(2, DISK)
        tgtd.new_lun(2, 1, cls.disk_sg, "--device-type", "pt",
                     "--bstype", "sg")
        tgtd.new_target(3, OTHER)

    def open(self, target):
        """A session to LUN 1 of target, with any Unit Attention of the
        device cleared."""
        s = self.session(target)
        for _ in range(3):
            if s.command(tur()).status == 0:
                break
        return s

    # The commands go to the device

    def test_inquiry_cd(self):
        s = self.open(CD)
        res = s.command(inquiry(36), read_len=36)
        self.assertGood(res)
        self.assertEqual(res.data[0] & 0x1f, TYPE_MMC)
        self.assertEqual(res.data[8:16], VENDOR)
        self.assertEqual(res.data[16:32], CD_PRODUCT)

    def test_inquiry_disk(self):
        s = self.open(DISK)
        res = s.command(inquiry(36), read_len=36)
        self.assertGood(res)
        self.assertEqual(res.data[0] & 0x1f, TYPE_DISK)
        self.assertEqual(res.data[8:16], VENDOR)
        self.assertEqual(res.data[16:32], DISK_PRODUCT)

    def test_read_capacity_cd(self):
        s = self.open(CD)
        res = s.command(read_capacity10(), read_len=8)
        self.assertGood(res)
        self.assertEqual(res.data,
                         struct.pack(">II", CD_BLOCKS - 1, CD_BLOCK))

    def test_read_capacity_disk(self):
        s = self.open(DISK)
        res = s.command(read_capacity10(), read_len=8)
        self.assertGood(res)
        self.assertEqual(res.data,
                         struct.pack(">II", DISK_BLOCKS - 1, DISK_BLOCK))

    # Data

    def test_read_cd(self):
        s = self.open(CD)
        res = s.command(read10(3, 2), read_len=2 * CD_BLOCK)
        self.assertGood(res)
        self.assertNoResidual(res)
        self.assertEqual(res.data, cd_blocks(3, 2))

    def test_read_disk(self):
        s = self.open(DISK)
        res = s.command(read10(100, 64), read_len=64 * DISK_BLOCK)
        self.assertGood(res)
        self.assertNoResidual(res)
        self.assertEqual(res.data, disk_blocks(100, 64))

    def test_write_and_read_back(self):
        s = self.open(DISK)
        data = payload(16, 1)
        res = s.command(write10(WRITE_AREA, 16), data=data)
        self.assertGood(res)
        self.assertNoResidual(res)
        res = s.command(read10(WRITE_AREA, 16), read_len=len(data))
        self.assertGood(res)
        self.assertEqual(res.data, data)

    # There is no test of a read with an Expected Data Transfer Length
    # larger than the command transfers. QEMU sets the residual of such a
    # read to the transfer length minus the length of the buffer, which
    # is negative, so sg reports that nothing was transferred.

    # Errors from the device

    def test_read_out_of_range_cd(self):
        s = self.open(CD)
        res = s.command(read10(CD_BLOCKS, 1), read_len=CD_BLOCK)
        self.assertCheck(res, ILLEGAL_REQUEST, ASC_LBA_OUT_OF_RANGE)

    def test_write_out_of_range_disk(self):
        s = self.open(DISK)
        res = s.command(write10(DISK_BLOCKS - 1, 2), data=payload(2, 2))
        self.assertCheck(res, ILLEGAL_REQUEST, ASC_LBA_OUT_OF_RANGE)

    # Many commands at the same time

    def test_parallel_commands(self):
        # Each thread has its own session, so several commands are in
        # the sg queue at the same time.
        errors = []

        def worker(n):
            try:
                s = self.open(DISK)
                lba = WRITE_AREA + 1024 + n * 128
                for i in range(16):
                    data = payload(128, 10 + n)[i:] + \
                        payload(128, 10 + n)[:i]
                    res = s.command(write10(lba, 128), data=data)
                    if res.status != 0:
                        errors.append((n, i, "write", res))
                        return
                    res = s.command(read10(lba, 128), read_len=len(data))
                    if res.status != 0 or res.data != data:
                        errors.append((n, i, "read", res))
                        return
                    res = s.command(read10(0, 64),
                                    read_len=64 * DISK_BLOCK)
                    if res.data != disk_blocks(0, 64):
                        errors.append((n, i, "pattern", res))
                        return
            except Exception as e:      # pragma: no cover
                errors.append((n, repr(e)))

        threads = [threading.Thread(target=worker, args=(n,))
                   for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])

    # Creating and deleting LUs

    def assertNewLunFails(self, lun, backing, *extra):
        with self.assertRaises(RuntimeError):
            self.tgtd.new_lun(3, lun, backing, *extra)
        out = self.tgtd.tgtadm("--op", "show", "--mode", "target")
        target = out.split("Target 3: ", 1)[1]
        self.assertNotIn(f"LUN: {lun}\n", target)

    def test_show(self):
        out = self.tgtd.tgtadm("--op", "show", "--mode", "target")
        target = out.split("Target 2: ", 1)[1].split("Target 3: ", 1)[0]
        lun1 = target.split("LUN: 1\n", 1)[1]
        self.assertIn("Type: passthrough\n", lun1)
        self.assertIn(f"Backing store path: {self.disk_sg}\n", lun1)
        self.assertIn("Backing store type: sg\n", lun1)

    def test_pt_needs_sg_bstype(self):
        img = self.tgtd.path("pt.img")
        make_image(img, 1 << 20)
        self.assertNewLunFails(11, img, "--device-type", "pt")
        self.assertNewLunFails(12, img, "--device-type", "pt",
                               "--bstype", "rdwr")

    def test_sg_bstype_needs_pt(self):
        self.assertNewLunFails(13, self.disk_sg, "--bstype", "sg")
        self.assertNewLunFails(14, self.disk_sg, "--device-type", "disk",
                               "--bstype", "sg")

    def test_sg_needs_sg_device(self):
        img = self.tgtd.path("not-sg.img")
        make_image(img, 1 << 20)
        self.assertNewLunFails(15, img, "--device-type", "pt",
                               "--bstype", "sg")
        # A block device is not an sg device either.
        self.assertNewLunFails(16, "/dev/vda", "--device-type", "pt",
                               "--bstype", "sg")

    def test_bsg_bstype_is_gone(self):
        bsg = os.path.join("/dev/bsg", os.listdir("/dev/bsg")[0])
        self.assertNewLunFails(17, bsg, "--device-type", "pt",
                               "--bstype", "bsg")

    def test_create_and_delete(self):
        # A second LU on the same sg device, then delete it.
        self.tgtd.new_lun(3, 2, self.cd_sg, "--device-type", "pt",
                          "--bstype", "sg")
        s = self.session(OTHER)
        res = s.command(inquiry(36), lun=2, read_len=36)
        self.assertGood(res)
        self.assertEqual(res.data[16:32], CD_PRODUCT)
        s.close()
        self.tgtd.tgtadm("--op", "delete", "--mode", "logicalunit",
                         "--tid", 3, "--lun", 2)
        out = self.tgtd.tgtadm("--op", "show", "--mode", "target")
        target = out.split("Target 3: ", 1)[1]
        self.assertNotIn("LUN: 2\n", target)


if __name__ == "__main__":
    unittest.main()
