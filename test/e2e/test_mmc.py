# SPDX-License-Identifier: GPL-2.0-only
#
# End-to-end tests for a CD/DVD (MMC) LU over iSCSI.

import os
import struct
import unittest

from harness import TgtTestCase, make_image, lba_pattern
from scsi import *

CD = "iqn.2026-12.org.tgt.test:cd"
# A CD created with a bstype that MMC does not use.
CD_NULL = "iqn.2026-12.org.tgt.test:cd-null"
# A CD drive created without a backing store: no disc.
CD_NO_DISC = "iqn.2026-12.org.tgt.test:cd-no-disc"
# A CD whose disc the tests take out and put back.
CD_CHANGE = "iqn.2026-12.org.tgt.test:cd-change"
# A CD drive in a media changer.
CD_CHANGER = "iqn.2026-12.org.tgt.test:cd-changer"
CHANGER_LUN = 2
TRANSPORT = 16
DRIVE = 1
SLOT_EMPTY_IMAGE = 1024

PROFILE_NONE = 0x0000
PROFILE_DVD_ROM = 0x0010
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
        tgtd.new_target(4, CD_NO_DISC)
        tgtd.tgtadm("--op", "new", "--mode", "logicalunit", "--tid", 4,
                    "--lun", 1, "--device-type", "cd")
        change = tgtd.path("change.iso")
        make_image(change, BLOCKS * BLOCK, lambda n: lba_pattern(n, BLOCK))
        tgtd.new_target(5, CD_CHANGE)
        tgtd.new_lun(5, 1, change, "--device-type", "cd")
        # The changer has a slot with an empty image.
        home = tgtd.path("vtl")
        os.mkdir(home)
        make_image(os.path.join(home, "EMPTY1"), 0)
        tgtd.new_target(7, CD_CHANGER)
        tgtd.tgtadm("--op", "new", "--mode", "logicalunit", "--tid", 7,
                    "--lun", 1, "--device-type", "cd")
        changer = tgtd.path("changer")
        make_image(changer, 0)
        tgtd.new_lun(7, CHANGER_LUN, changer, "--device-type", "changer")
        for params in (
                "media_home=" + home,
                f"element_type=4,start_address={DRIVE},quantity=1",
                f"element_type=4,address={DRIVE},tid=7,lun=1",
                f"element_type=1,start_address={TRANSPORT},quantity=1",
                f"element_type=2,start_address={SLOT_EMPTY_IMAGE},"
                "quantity=1",
                f"element_type=2,address={SLOT_EMPTY_IMAGE},barcode=EMPTY1,"
                "sides=1"):
            tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                        "--tid", 7, "--lun", CHANGER_LUN, "--params", params)

    def cd(self, target=CD):
        s = self.session(target)
        res = s.command(tur())
        self.assertCheck(res, UNIT_ATTENTION, ASC_POWER_ON_RESET)
        return s

    def update(self, tid, params):
        self.tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                         "--tid", tid, "--lun", 1, "--params", params)

    def shown_online(self, tid):
        out = self.tgtd.tgtadm("--op", "show", "--mode", "target")
        target = out.split(f"Target {tid}: ", 1)[1]
        lun1 = target.split("LUN: 1\n", 1)[1]
        return lun1.split("Online: ", 1)[1].split("\n", 1)[0]

    def profile(self, s):
        res = s.command(get_configuration(8), read_len=8)
        self.assertGood(res)
        return struct.unpack_from(">H", res.data, 6)[0]

    def assertReadable(self, s):
        self.assertGood(s.command(tur()))
        res = s.command(read10(3, 2), read_len=2 * BLOCK)
        self.assertGood(res)
        self.assertEqual(res.data, blocks_of(3, 2))

    def assertNoDisc(self, s):
        self.assertCheck(s.command(tur()), NOT_READY, ASC_MEDIUM_NOT_PRESENT)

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

    def test_read_out_of_range(self):
        # MMC-5 6.15.2.4: an LBA beyond the recorded data is LOGICAL
        # BLOCK ADDRESS OUT OF RANGE.
        s = self.cd()
        for lba, count in ((BLOCKS - 1, 2), (BLOCKS, 1), (BLOCKS, 0),
                           (0xffffffff, 1)):
            with self.subTest(lba=lba, count=count):
                res = s.command(read10(lba, count), read_len=count * BLOCK)
                self.assertCheck(res, ILLEGAL_REQUEST, ASC_LBA_OUT_OF_RANGE)
        # The last block and a zero length read in range are fine.
        res = s.command(read10(BLOCKS - 1, 1), read_len=BLOCK)
        self.assertGood(res)
        self.assertEqual(res.data, blocks_of(BLOCKS - 1, 1))
        self.assertGood(s.command(read10(0, 0)))
        # A read does not change the capacity.
        res = s.command(read_capacity10(), read_len=8)
        self.assertEqual(struct.unpack(">II", res.data), (BLOCKS - 1, BLOCK))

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

    # The disc

    def test_empty_image_create(self):
        # An empty image is not a DVD-ROM disc.
        tid = 3
        self.tgtd.new_target(tid, "iqn.2026-12.org.tgt.test:cd-empty")
        self.addCleanup(self.delete_target, tid)
        empty = self.tgtd.path("empty.iso")
        make_image(empty, 0)
        with self.assertRaises(RuntimeError):
            self.tgtd.new_lun(tid, 1, empty, "--device-type", "cd")

    def test_empty_image_path(self):
        # path= with an empty image fails, and the disc stays.
        tid = 6
        self.tgtd.new_target(tid, "iqn.2026-12.org.tgt.test:cd-empty-path")
        self.addCleanup(self.delete_target, tid)
        img = self.tgtd.path("cd6.iso")
        make_image(img, BLOCKS * BLOCK, lambda n: lba_pattern(n, BLOCK))
        self.tgtd.new_lun(tid, 1, img, "--device-type", "cd")
        empty = self.tgtd.path("empty6.iso")
        make_image(empty, 0)
        self.update(tid, "online=0")
        with self.assertRaises(RuntimeError):
            self.update(tid, "path=" + empty)
        self.update(tid, "online=1")
        out = self.tgtd.tgtadm("--op", "show", "--mode", "target")
        self.assertIn("Backing store path: " + img, out)
        s = self.cd("iqn.2026-12.org.tgt.test:cd-empty-path")
        self.assertReadable(s)

    def test_empty_image_move_medium(self):
        # A media changer cannot load an empty image into the drive.
        s = self.session(CD_CHANGER)
        for lun in (1, CHANGER_LUN):
            self.assertCheck(s.command(tur(), lun=lun), UNIT_ATTENTION,
                             ASC_POWER_ON_RESET)
        res = s.command(move_medium(TRANSPORT, SLOT_EMPTY_IMAGE, DRIVE),
                        lun=CHANGER_LUN)
        self.assertCheck(res, HARDWARE_ERROR,
                         ASC_MECHANICAL_POSITIONING_ERROR)
        self.assertNoDisc(s)

    def test_no_disc(self):
        s = self.cd(CD_NO_DISC)
        self.assertNoDisc(s)
        self.assertEqual(self.profile(s), PROFILE_NONE)
        self.assertEqual(self.shown_online(4), "No")

    def test_online_without_disc(self):
        # online=1 is accepted, but a drive without a disc stays
        # offline.
        s = self.cd(CD_NO_DISC)
        self.update(4, "online=1")
        self.assertNoDisc(s)
        self.assertEqual(self.profile(s), PROFILE_NONE)
        self.assertEqual(self.shown_online(4), "No")

    def test_load_without_disc(self):
        # MMC-5 6.39: loading is "not an error If no media is present",
        # but the drive does not become ready.
        s = self.cd(CD_NO_DISC)
        self.assertGood(s.command(start_stop_unit(loej=True, start=True)))
        self.assertNoDisc(s)
        self.assertEqual(self.profile(s), PROFILE_NONE)
        self.assertEqual(self.shown_online(4), "No")

    def test_offline_and_online(self):
        s = self.cd(CD_CHANGE)
        self.update(5, "online=0")
        try:
            self.assertNoDisc(s)
            # MMC-5 5.1: "If a device is not ready ... no Profile shall
            # be current."
            self.assertEqual(self.profile(s), PROFILE_NONE)
            self.assertEqual(self.shown_online(5), "No")
        finally:
            self.update(5, "online=1")
        self.assertReadable(s)
        self.assertEqual(self.profile(s), PROFILE_DVD_ROM)
        self.assertEqual(self.shown_online(5), "Yes")

    def test_eject_and_load(self):
        s = self.cd(CD_CHANGE)
        try:
            self.assertGood(s.command(start_stop_unit(loej=True,
                                                      start=False)))
            self.assertNoDisc(s)
        finally:
            self.assertGood(s.command(start_stop_unit(loej=True,
                                                      start=True)))
        self.assertReadable(s)
        self.assertEqual(self.profile(s), PROFILE_DVD_ROM)

    def delete_target(self, tid):
        self.tgtd.tgtadm("--op", "delete", "--mode", "target", "--tid", tid,
                         "--force")
        self.tgtd.tids.remove(tid)

    def test_mode_sense(self):
        s = self.cd()
        res = s.command(mode_sense10(0x3f, 4096), read_len=4096)
        self.assertGood(res)
        self.assertEqual(struct.unpack_from(">H", res.data)[0] + 2,
                         len(res.data))


if __name__ == "__main__":
    unittest.main()
