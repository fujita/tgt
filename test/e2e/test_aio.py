# SPDX-License-Identifier: GPL-2.0-only
#
# End-to-end tests for the aio backing store.

import os
import time
import unittest

from harness import TgtTestCase, make_image
from scsi import *

DISK_AIO = "iqn.2026-12.org.tgt.test:disk-aio"


class AioTest(TgtTestCase):

    @classmethod
    def setup_targets(cls, tgtd):
        out = tgtd.tgtadm("--op", "show", "--mode", "sys")
        bsts = out.split("Backing stores:\n", 1)[-1].split("\n")
        if "aio" not in [line.split(" (")[0].strip() for line in bsts]:
            raise unittest.SkipTest("tgtd is built without aio")
        make_image(tgtd.path("a.img"), 1 << 20, lambda n: b"A" * n)
        make_image(tgtd.path("b.img"), 1 << 20, lambda n: b"B" * n)
        tgtd.new_target(1, DISK_AIO)
        tgtd.new_lun(1, 1, tgtd.path("a.img"), "--bstype", "aio")
        # path= changes the medium, so the LU must be removable.
        tgtd.tgtadm("--op", "update", "--mode", "logicalunit", "--tid", 1,
                    "--lun", 1, "--params", "removable=1")

    def nr_fds(self):
        return len(os.listdir(f"/proc/{self.tgtd.proc.pid}/fd"))

    def assertFds(self, expected):
        # tgtd closes the connection of a closed session a little later.
        deadline = time.monotonic() + 5
        while self.nr_fds() != expected and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(self.nr_fds(), expected)

    def update(self, params):
        self.tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                         "--tid", 1, "--lun", 1, "--params", params)

    def read_first_block(self):
        s = self.session(DISK_AIO)
        res = s.command(read10(0, 1), read_len=512)
        if res.status:
            # A Unit Attention for the power on or the new media.
            res = s.command(read10(0, 1), read_len=512)
        self.assertGood(res)
        s.close()
        return res.data

    def test_change_path(self):
        before = self.nr_fds()
        for img, fill in (("b.img", b"B"), ("a.img", b"A"), ("b.img", b"B")):
            self.update("online=0")
            self.update("path=" + self.tgtd.path(img))
            self.update("online=1")
            self.assertEqual(self.read_first_block(), fill * 512)
        # Changing the path does not leave anything open.
        self.assertFds(before)

    def test_open_missing_file(self):
        before = self.nr_fds()
        with self.assertRaises(RuntimeError):
            self.tgtd.new_lun(1, 2, self.tgtd.path("missing.img"),
                              "--bstype", "aio")
        self.assertFds(before)


if __name__ == "__main__":
    unittest.main()
