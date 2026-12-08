# SPDX-License-Identifier: GPL-2.0-only
#
# End-to-end tests for what tgtd takes from the backing file when it
# opens it: the read-only state (a file that the OS lets tgtd open only
# for reading) and the physical block size.

import os
import struct
import unittest

from harness import TgtTestCase, make_image
from scsi import *

IQN = "iqn.2026-12.org.tgt.test:readonly-"


class ReadonlyTest(TgtTestCase):
    BSTYPE = "rdwr"

    @classmethod
    def setup_targets(cls, tgtd):
        make_image(tgtd.path("rw.img"), 1 << 20)
        make_image(tgtd.path("ro.img"), 1 << 20)
        os.chmod(tgtd.path("ro.img"), 0o444)
        # Neither readable nor writable: both opens fail.
        make_image(tgtd.path("none.img"), 1 << 20)
        os.chmod(tgtd.path("none.img"), 0o000)
        cls.tid = 0

    def new_lu(self, img, *extra):
        """Make a target with LUN 1 on img; return its tid."""
        type(self).tid += 1
        tid = self.tid
        self.tgtd.new_target(tid, IQN + str(tid))
        self.tgtd.new_lun(tid, 1, self.tgtd.path(img),
                          "--bstype", self.BSTYPE, *extra)
        # path= changes the medium, so the LU must be removable.
        self.update(tid, "removable=1")
        return tid

    def update(self, tid, params):
        self.tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                         "--tid", tid, "--lun", 1, "--params", params)

    def change_path(self, tid, img):
        self.update(tid, "online=0")
        self.update(tid, "path=" + self.tgtd.path(img))
        self.update(tid, "online=1")

    def shown_readonly(self, tid):
        out = self.tgtd.tgtadm("--op", "show", "--mode", "target")
        target = out.split(f"Target {tid}: ", 1)[1].split("\nTarget ", 1)[0]
        lun1 = target.split("LUN: 1\n", 1)[1]
        return lun1.split("Readonly: ", 1)[1].split("\n", 1)[0]

    def command(self, s, cdb, **kw):
        res = s.command(cdb, **kw)
        if res.status and res.sense and res.sense.key == UNIT_ATTENTION:
            res = s.command(cdb, **kw)
        return res

    def assertWritable(self, tid, writable):
        s = self.session(IQN + str(tid))
        res = self.command(s, mode_sense6(0x3f, 255), read_len=255)
        self.assertGood(res)
        wp = bool(res.data[2] & 0x80)
        self.assertEqual(wp, not writable)
        res = self.command(s, write10(0, 1), data=b"W" * 512)
        if writable:
            self.assertGood(res)
        else:
            self.assertCheck(res, DATA_PROTECT, ASC_WRITE_PROTECT)
        self.assertEqual(self.shown_readonly(tid),
                         "No" if writable else "Yes")
        s.close()

    def test_readonly_file(self):
        tid = self.new_lu("ro.img")
        self.assertWritable(tid, False)

    def test_writable_file(self):
        tid = self.new_lu("rw.img")
        self.assertWritable(tid, True)

    def test_change_path_to_writable_file(self):
        # The read-only state of the old file is not kept.
        tid = self.new_lu("ro.img")
        self.change_path(tid, "rw.img")
        self.assertWritable(tid, True)

    def test_change_path_to_readonly_file(self):
        tid = self.new_lu("rw.img")
        self.change_path(tid, "ro.img")
        self.assertWritable(tid, False)

    def test_admin_readonly(self):
        tid = self.new_lu("rw.img")
        self.update(tid, "readonly=1")
        self.assertWritable(tid, False)
        self.update(tid, "readonly=0")
        self.assertWritable(tid, True)

    def test_admin_cannot_make_readonly_file_writable(self):
        tid = self.new_lu("ro.img")
        with self.assertRaises(RuntimeError):
            self.update(tid, "readonly=0")
        self.assertWritable(tid, False)
        # readonly=1 is accepted.
        self.update(tid, "readonly=1")
        self.assertWritable(tid, False)

    def test_change_path_resets_admin_readonly(self):
        tid = self.new_lu("rw.img")
        self.update(tid, "readonly=1")
        self.change_path(tid, "rw.img")
        self.assertWritable(tid, True)

    def test_readonly_after_path_in_one_update(self):
        tid = self.new_lu("rw.img")
        self.update(tid, "online=0")
        self.update(tid, "path=" + self.tgtd.path("rw.img") + ",readonly=1")
        self.update(tid, "online=1")
        self.assertWritable(tid, False)

    def test_error_is_not_hidden_by_later_params(self):
        tid = self.new_lu("ro.img")
        with self.assertRaises(RuntimeError):
            self.update(tid, "readonly=0,online=1")
        tid = self.new_lu("rw.img")
        with self.assertRaises(RuntimeError):
            self.update(tid, "bogus=1,online=1")

    def test_params_after_error_are_not_applied(self):
        tid = self.new_lu("rw.img")
        with self.assertRaises(RuntimeError):
            self.update(tid, "bogus=1,readonly=1")
        self.assertWritable(tid, True)

    def lbppbe(self, tid, block_length=512):
        s = self.session(IQN + str(tid))
        res = self.command(s, read_capacity16(32), read_len=32)
        self.assertGood(res)
        s.close()
        # LOGICAL BLOCK LENGTH IN BYTES
        self.assertEqual(struct.unpack_from(">I", res.data, 8)[0],
                         block_length)
        return res.data[13] & 0x0f

    def test_lbppbe_from_file(self):
        # A regular file reports st_blksize as its physical block size.
        blksize = os.stat(self.tgtd.path("rw.img")).st_blksize
        expected = max(blksize // 512, 1).bit_length() - 1
        tid = self.new_lu("rw.img")
        self.assertEqual(self.lbppbe(tid), expected)
        self.change_path(tid, "ro.img")
        self.assertEqual(self.lbppbe(tid), expected)

    def test_lbppbe_with_blocksize(self):
        # The physical block size is compared with the logical block
        # size that --blocksize gives.
        blksize = os.stat(self.tgtd.path("rw.img")).st_blksize
        expected = max(blksize // 4096, 1).bit_length() - 1
        tid = self.new_lu("rw.img", "--blocksize", "4096")
        self.assertEqual(self.lbppbe(tid, 4096), expected)
        self.change_path(tid, "ro.img")
        self.assertEqual(self.lbppbe(tid, 4096), expected)

    def test_admin_lbppbe_is_kept(self):
        tid = self.new_lu("rw.img")
        self.update(tid, "lbppbe=1")
        self.assertEqual(self.lbppbe(tid), 1)
        self.change_path(tid, "ro.img")
        self.assertEqual(self.lbppbe(tid), 1)

    def test_failed_open_does_not_change_state(self):
        # The read-only open fails too, so the LU stays writable.
        tid = self.new_lu("rw.img")
        self.update(tid, "online=0")
        with self.assertRaises(RuntimeError):
            self.update(tid, "path=" + self.tgtd.path("none.img"))
        self.update(tid, "path=" + self.tgtd.path("rw.img"))
        self.update(tid, "online=1")
        self.assertWritable(tid, True)


class AioReadonlyTest(ReadonlyTest):
    BSTYPE = "aio"

    @classmethod
    def setup_targets(cls, tgtd):
        out = tgtd.tgtadm("--op", "show", "--mode", "sys")
        bsts = out.split("Backing stores:\n", 1)[-1].split("\n")
        if "aio" not in [line.split(" (")[0].strip() for line in bsts]:
            raise unittest.SkipTest("tgtd is built without aio")
        super().setup_targets(tgtd)


if __name__ == "__main__":
    unittest.main()
