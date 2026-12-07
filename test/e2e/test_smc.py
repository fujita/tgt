# SPDX-License-Identifier: GPL-2.0-only
#
# End-to-end tests for a media changer (SMC) LU with a tape drive.

import os
import struct
import subprocess
import unittest

from harness import TgtTestCase, TGTIMG
from scsi import *

CHANGER = "iqn.2026-12.org.tgt.test:changer"

DRIVE_LUN = 1
CHANGER_LUN = 2

ELEMENT_STORAGE = 2
ELEMENT_DATA_TRANSFER = 4

TRANSPORT = 16
DRIVE = 1
SLOT_GOOD = 1024
SLOT_BROKEN = 1025
SLOT_MISSING = 1026
# A slot that the tests leave empty.
SLOT_EMPTY = 1027


class ChangerTest(TgtTestCase):

    @classmethod
    def setup_targets(cls, tgtd):
        home = tgtd.path("vtl")
        os.mkdir(home)
        good = os.path.join(home, "GOOD01")
        subprocess.run([TGTIMG, "--op", "new", "--device-type", "tape",
                        "--barcode", "GOOD01", "--size", "1",
                        "--type", "data", "--file", good],
                       check=True, capture_output=True)
        # Too small to be a tape.
        with open(os.path.join(home, "BROKEN"), "wb") as f:
            f.write(b"\0" * 16)
        # There is no file for the barcode MISSING.

        tgtd.new_target(1, CHANGER)
        tgtd.new_lun(1, DRIVE_LUN, good, "--device-type", "tape")
        cls.update(tgtd, DRIVE_LUN, "online=0")

        smc = tgtd.path("smc")
        open(smc, "wb").close()
        tgtd.new_lun(1, CHANGER_LUN, smc, "--device-type", "changer")
        for params in (
                "media_home=" + home,
                f"element_type=4,start_address={DRIVE},quantity=1",
                f"element_type=4,address={DRIVE},tid=1,lun={DRIVE_LUN}",
                f"element_type=1,start_address={TRANSPORT},quantity=1",
                f"element_type=2,start_address={SLOT_GOOD},quantity=4",
                f"element_type=2,address={SLOT_GOOD},barcode=GOOD01,sides=1",
                f"element_type=2,address={SLOT_BROKEN},barcode=BROKEN,"
                "sides=1",
                f"element_type=2,address={SLOT_MISSING},barcode=MISSING,"
                "sides=1"):
            cls.update(tgtd, CHANGER_LUN, params)

    @staticmethod
    def update(tgtd, lun, params):
        tgtd.tgtadm("--op", "update", "--mode", "logicalunit", "--tid", 1,
                    "--lun", lun, "--params", params)

    def changer(self):
        """A session with the power on Unit Attention cleared on both LUs."""
        s = self.session(CHANGER)
        for lun in (DRIVE_LUN, CHANGER_LUN):
            res = s.command(tur(), lun=lun)
            self.assertCheck(res, UNIT_ATTENTION, ASC_POWER_ON_RESET)
        return s

    def move(self, s, source, dest):
        return s.command(move_medium(TRANSPORT, source, dest),
                         lun=CHANGER_LUN)

    def assertNoMedium(self, s):
        res = s.command(tur(), lun=DRIVE_LUN)
        self.assertCheck(res, NOT_READY, ASC_MEDIUM_NOT_PRESENT)

    def element(self, s, element_type, address):
        """Return (full, volume tag) of one element."""
        # Ask for the element as the first one. smc builds a header that
        # is short of the page header, so the end of the data is cut.
        res = s.command(read_element_status(element_type, address, 1024),
                        lun=CHANGER_LUN, read_len=1024)
        self.assertGood(res)
        data = res.data
        # Element status data header (8 bytes), element status page
        # header (8 bytes), then the first element descriptor.
        self.assertEqual(data[8], element_type)
        desc = data[16:]
        self.assertEqual(struct.unpack_from(">H", desc, 0)[0], address)
        return bool(desc[2] & 0x01), desc[12:44].decode().rstrip()

    def test_load_bad_media(self):
        s = self.changer()
        for slot, barcode in ((SLOT_BROKEN, "BROKEN"),
                              (SLOT_MISSING, "MISSING")):
            # The drive cannot open the media, so the move fails and
            # the drive stays empty.
            res = self.move(s, slot, DRIVE)
            self.assertCheck(res, HARDWARE_ERROR,
                             ASC_MECHANICAL_POSITIONING_ERROR)
            self.assertNoMedium(s)
            # The media stays in its slot.
            self.assertEqual(self.element(s, ELEMENT_STORAGE, slot),
                             (True, barcode))
            self.assertFalse(self.element(s, ELEMENT_DATA_TRANSFER,
                                          DRIVE)[0])

        # The drive can still load good media.
        self.assertGood(self.move(s, SLOT_GOOD, DRIVE))
        self.assertGood(s.command(tur(), lun=DRIVE_LUN))
        self.assertGood(self.move(s, DRIVE, SLOT_GOOD))

    def test_load_unload(self):
        s = self.changer()
        self.assertGood(self.move(s, SLOT_GOOD, DRIVE))
        self.assertGood(s.command(tur(), lun=DRIVE_LUN))
        self.assertEqual(self.element(s, ELEMENT_DATA_TRANSFER, DRIVE),
                         (True, "GOOD01"))
        self.assertFalse(self.element(s, ELEMENT_STORAGE, SLOT_GOOD)[0])

        self.assertGood(self.move(s, DRIVE, SLOT_GOOD))
        self.assertNoMedium(s)
        self.assertEqual(self.element(s, ELEMENT_STORAGE, SLOT_GOOD),
                         (True, "GOOD01"))
        self.assertFalse(self.element(s, ELEMENT_DATA_TRANSFER, DRIVE)[0])

    def test_unload_prevented(self):
        s = self.changer()
        self.assertGood(self.move(s, SLOT_GOOD, DRIVE))
        self.addCleanup(self.move, s, DRIVE, SLOT_GOOD)
        self.assertGood(s.command(prevent_allow_medium_removal(True),
                                  lun=DRIVE_LUN))
        self.addCleanup(s.command, prevent_allow_medium_removal(False),
                        lun=DRIVE_LUN)

        # The drive prevents the removal, so the media stays in it.
        res = self.move(s, DRIVE, SLOT_GOOD)
        self.assertCheck(res, ILLEGAL_REQUEST, ASC_MEDIUM_REMOVAL_PREVENTED)
        self.assertGood(s.command(tur(), lun=DRIVE_LUN))
        self.assertEqual(self.element(s, ELEMENT_DATA_TRANSFER, DRIVE),
                         (True, "GOOD01"))
        self.assertFalse(self.element(s, ELEMENT_STORAGE, SLOT_GOOD)[0])


    def test_config_error_stops_slot_update(self):
        # The unknown parameter fails, so the slot is not changed.
        with self.assertRaises(RuntimeError):
            self.update(self.tgtd, CHANGER_LUN,
                        f"bogus=1,element_type=2,address={SLOT_EMPTY},"
                        "barcode=NEW,sides=1")
        s = self.changer()
        self.assertEqual(self.element(s, ELEMENT_STORAGE, SLOT_EMPTY),
                         (False, ""))

if __name__ == "__main__":
    unittest.main()
