# SPDX-License-Identifier: GPL-2.0-only
#
# End-to-end tests for a CD/DVD (MMC) LU over iSCSI.

import struct
import unittest

from harness import TgtTestCase, make_image, lba_pattern
from scsi import *

CD = "iqn.2026-12.org.tgt.test:cd"
# A CD created with a bstype that MMC does not use.
CD_NULL = "iqn.2026-12.org.tgt.test:cd-null"
BLOCK = 2048
BLOCKS = 512


def blocks_of(lba, count):
    return lba_pattern((lba + count) * BLOCK, BLOCK)[lba * BLOCK:]


class MmcTest(TgtTestCase):

    @classmethod
    def setup_targets(cls, tgtd):
        img = tgtd.path("cd.iso")
        make_image(img, BLOCKS * BLOCK, lambda n: lba_pattern(n, BLOCK))
        tgtd.new_target(1, CD)
        tgtd.new_lun(1, 1, img, "--device-type", "cd")
        tgtd.new_target(2, CD_NULL)
        tgtd.new_lun(2, 1, img, "--device-type", "cd", "--bstype", "null")

    def cd(self, target=CD):
        s = self.session(target)
        res = s.command(tur())
        self.assertCheck(res, UNIT_ATTENTION, ASC_POWER_ON_RESET)
        return s

    def test_bstype_is_fixed(self):
        # MMC always uses the mmc backing store, so --bstype null is
        # replaced and the LU reads the image.
        out = self.tgtd.tgtadm("--op", "show", "--mode", "target")
        target = out.split("Target 2: ", 1)[1]
        lun1 = target.split("LUN: 1\n", 1)[1]
        self.assertIn("Backing store type: mmc\n", lun1)
        s = self.cd(CD_NULL)
        res = s.command(read10(3, 2), read_len=2 * BLOCK)
        self.assertGood(res)
        self.assertEqual(res.data, blocks_of(3, 2))

    def test_inquiry(self):
        s = self.cd()
        res = s.command(inquiry(96), read_len=96)
        self.assertGood(res)
        self.assertEqual(res.data[0] & 0x1f, TYPE_MMC)
        self.assertEqual(res.data[16:32], b"VIRTUAL-CDROM   ")

    def test_read_capacity(self):
        s = self.cd()
        res = s.command(read_capacity10(), read_len=8)
        self.assertGood(res)
        self.assertEqual(struct.unpack(">II", res.data), (BLOCKS - 1, BLOCK))

    def test_read(self):
        s = self.cd()
        for cdb in (read10(3, 2), read12(3, 2)):
            with self.subTest(opcode=cdb[0]):
                res = s.command(cdb, read_len=2 * BLOCK)
                self.assertGood(res)
                self.assertEqual(res.data, blocks_of(3, 2))
                self.assertNoResidual(res)

    def test_read_toc(self):
        s = self.cd()
        res = s.command(read_toc(1024), read_len=1024)
        self.assertGood(res)
        # The TOC Data Length field does not count its own 2 bytes.
        self.assertEqual(struct.unpack_from(">H", res.data)[0] + 2,
                         len(res.data))
        # Header, the track 1 descriptor and the lead-out descriptor.
        self.assertEqual(len(res.data), 20)
        # First and last track: a single track disk.
        self.assertEqual(res.data[2:4], b"\x01\x01")
        self.assertEqual(res.data[6], 1)
        # The lead-out starts after the last block.
        self.assertEqual(res.data[14], 0xaa)
        self.assertEqual(struct.unpack_from(">I", res.data, 16)[0], BLOCKS)
        self.assertUnderflow(res, 1024 - 20)

    def test_read_toc_session_info(self):
        s = self.cd()
        res = s.command(read_toc(1024, fmt=1), read_len=1024)
        self.assertGood(res)
        self.assertEqual(struct.unpack_from(">H", res.data)[0] + 2,
                         len(res.data))
        # Header and the descriptor of the first track in the last
        # session.
        self.assertEqual(len(res.data), 12)
        self.assertEqual(res.data[2:4], b"\x01\x01")
        self.assertEqual(res.data[6], 1)
        self.assertUnderflow(res, 1024 - 12)

    def test_get_configuration(self):
        s = self.cd()
        res = s.command(get_configuration(512), read_len=512)
        self.assertGood(res)
        length = struct.unpack_from(">I", res.data)[0]
        self.assertLessEqual(length + 4, len(res.data))
        profile = struct.unpack_from(">H", res.data, 6)[0]
        self.assertEqual(profile, 0x0010)          # DVD-ROM

        res = s.command(get_configuration(8), read_len=8)
        self.assertGood(res)
        self.assertEqual(len(res.data), 8)
        self.assertEqual(struct.unpack_from(">I", res.data)[0], length)

    def test_mode_sense(self):
        s = self.cd()
        res = s.command(mode_sense10(0x3f, 4096), read_len=4096)
        self.assertGood(res)
        self.assertEqual(struct.unpack_from(">H", res.data)[0] + 2,
                         len(res.data))


if __name__ == "__main__":
    unittest.main()
