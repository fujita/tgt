# SPDX-License-Identifier: GPL-2.0-only
#
# Run every command of a CD/DVD (MMC) LU in each state of the LU.
# See cmdtable.py for how the table is kept.

import os
import struct
import unittest

import cmdtable
from cmdtable import GOOD, cdb10
from harness import make_image
from scsi import *

BLOCK = 2048
ONE_BLOCK = bytes(BLOCK)

CHANGER_LUN = 2
TRANSPORT = 16
DRIVE = 1
SLOT = 1024
BARCODE = "DISC01"

COMMANDS = (
    ("TEST UNIT READY", tur(), 0, b""),
    ("REQUEST SENSE", request_sense(18), 18, b""),
    ("INQUIRY", inquiry(96), 96, b""),
    ("START STOP UNIT start", start_stop_unit(), 0, b""),
    ("START STOP UNIT eject", start_stop_unit(loej=True, start=False), 0,
     b""),
    ("START STOP UNIT load", start_stop_unit(loej=True, start=True), 0,
     b""),
    ("PREVENT ALLOW MEDIUM REMOVAL", prevent_allow_medium_removal(True), 0,
     b""),
    ("READ CAPACITY", read_capacity10(), 8, b""),
    ("READ(10)", read10(0, 1), BLOCK, b""),
    ("WRITE(10)", write10(0, 1), 0, ONE_BLOCK),
    ("VERIFY(10)", verify10(0, 1), 0, b""),
    ("SYNCHRONIZE CACHE", synchronize_cache10(), 0, b""),
    ("READ TOC/PMA/ATIP", read_toc(1024), 1024, b""),
    ("GET CONFIGURATION", get_configuration(512), 512, b""),
    ("READ DISC INFORMATION", cdb10(0x51, 0, 34), 34, b""),
    ("READ TRACK INFORMATION", cdb10(0x52, 1, 48, byte1=1), 48, b""),
    ("RESERVE TRACK", struct.pack(">B4xIB", 0x53, 16, 0), 0, b""),
    ("MODE SELECT(10)", cdb10(0x55, 0, 8, byte1=0x10), 0, bytes(8)),
    ("MODE SENSE(10)", mode_sense10(0x3f, 255), 255, b""),
    ("CLOSE TRACK/SESSION", close_track(), 0, b""),
    ("READ BUFFER CAPACITY", cdb10(0x5c, 0, 12), 12, b""),
    ("REPORT LUNS", report_luns(16), 16, b""),
    ("READ(12)", read12(0, 1), BLOCK, b""),
    ("WRITE(12)", write12(0, 1), 0, ONE_BLOCK),
    # Data Type 10h: Tolerance 10b, the only value that is not reserved.
    ("GET PERFORMANCE", struct.pack(">BBI2xHBB", 0xac, 0x10, 0, 1, 0, 0),
     24, b""),
    ("GET PERFORMANCE reserved tolerance",
     struct.pack(">BBI2xHBB", 0xac, 0, 0, 1, 0, 0), 24, b""),
    ("GET PERFORMANCE write speed",
     struct.pack(">BBI2xHBB", 0xac, 0, 0, 1, 3, 0), 24, b""),
    ("READ DISC STRUCTURE", struct.pack(">BBIBBHBB", 0xad, 0, 0, 0, 0, 64,
                                        0, 0), 64, b""),
    ("SET STREAMING", struct.pack(">B7xBHB", 0xb6, 0, 28, 0), 0, bytes(28)),
    ("SET CD SPEED", struct.pack(">BBHH5xB", 0xbb, 0, 0xffff, 0xffff, 0), 0,
     b""),
)

NM = cmdtable.NO_MEDIUM

# The columns are the states in MmcCommandsTest.STATES.
#
# BUG: in "offline", "ejected", "no disc" and "unloaded" no disc is
# mounted, but some commands still work. MMC-5 4.1.8: "A not ready
# condition shall occur only for one or more of the following reasons:
# a) There is no medium mounted." Table 5 lists the commands that
# should report the not ready condition. READ and WRITE also go to the
# backing store in these states; in "unloaded" it has no file open and
# READ fails with MEDIUM ERROR. GET CONFIGURATION also reports the
# profile of the disc, though MMC-5 5.1 says "If a device is not ready
# (i.e., NOT READY response to a TEST UNIT READY command), no Profile
# shall be current." The table does not show it.
#
# BUG: READ BUFFER CAPACITY reports NOT READY without a disc, but MMC-5
# Table 6 lists it in "Commands that should not report the Not Ready
# Condition".
#
# BUG: RESERVE TRACK fails with INVALID COMMAND OPERATION CODE in every
# state. mmc.c implements it, but the mmc backing store does not list it
# in its opcodes.
#
# BUG: GET PERFORMANCE with a reserved Tolerance reports NOT READY.
# SPC-4 4.5.8 says that ILLEGAL REQUEST "Indicates that: ... d) there was
# an illegal parameter in the CDB".
EXPECTED = {
    "TEST UNIT READY":
        (GOOD, GOOD, NM, NM, NM, NM),
    "REQUEST SENSE":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "INQUIRY":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "START STOP UNIT start":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "START STOP UNIT eject":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "START STOP UNIT load":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "PREVENT ALLOW MEDIUM REMOVAL":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    # BUG: "offline", "ejected", "unloaded"
    "READ CAPACITY":
        (GOOD, GOOD, GOOD, GOOD, NM, GOOD),
    # BUG: "offline", "ejected", "unloaded"
    "READ(10)":
        (GOOD, "5/21/00", GOOD, GOOD, NM, "3/11/00"),
    # BUG: "offline", "ejected", "unloaded"
    "WRITE(10)":
        ("5/30/05", GOOD, "5/30/05", "5/30/05", NM, "5/30/05"),
    "VERIFY(10)":
        (GOOD, GOOD, NM, NM, NM, NM),
    # BUG: "offline", "ejected", "unloaded"
    "SYNCHRONIZE CACHE":
        (GOOD, GOOD, GOOD, GOOD, NM, GOOD),
    "READ TOC/PMA/ATIP":
        (GOOD, GOOD, NM, NM, NM, NM),
    "GET CONFIGURATION":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    # BUG: "offline", "ejected", "unloaded"
    "READ DISC INFORMATION":
        (GOOD, GOOD, GOOD, GOOD, NM, GOOD),
    # BUG: "offline", "ejected", "unloaded"
    "READ TRACK INFORMATION":
        (GOOD, GOOD, GOOD, GOOD, NM, GOOD),
    # BUG: not in the opcode list of the backing store
    "RESERVE TRACK":
        ("5/20/00", "5/20/00", "5/20/00", "5/20/00", "5/20/00", "5/20/00"),
    "MODE SELECT(10)":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "MODE SENSE(10)":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    # BUG: "offline", "ejected", "no disc", "unloaded"
    "CLOSE TRACK/SESSION":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    # BUG: "no disc" (Table 6)
    "READ BUFFER CAPACITY":
        ("5/30/02", GOOD, "5/30/02", "5/30/02", NM, "5/30/02"),
    "REPORT LUNS":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    # BUG: "offline", "ejected", "unloaded"
    "READ(12)":
        (GOOD, "5/21/00", GOOD, GOOD, NM, "3/11/00"),
    # BUG: "offline", "ejected", "unloaded"
    "WRITE(12)":
        ("5/30/05", GOOD, "5/30/05", "5/30/05", NM, "5/30/05"),
    "GET PERFORMANCE":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    # BUG: NOT READY for a field in the CDB
    "GET PERFORMANCE reserved tolerance":
        ("2/24/00", "2/24/00", "2/24/00", "2/24/00", "2/24/00", "2/24/00"),
    "GET PERFORMANCE write speed":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    # BUG: "offline", "ejected", "unloaded"
    "READ DISC STRUCTURE":
        (GOOD, GOOD, GOOD, GOOD, NM, GOOD),
    # BUG: "offline", "ejected", "no disc", "unloaded"
    "SET STREAMING":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "SET CD SPEED":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
}


class MmcCommandsTest(cmdtable.CommandTableTest):

    TARGET = "iqn.2026-12.org.tgt.test:mmc-cmds"
    STATES = (
        # A CD created with an image that has data: a DVD-ROM.
        "disc",
        # A CD created with an empty image: a blank DVD+R.
        "blank",
        # The disc, made offline with online=0: the tray is open.
        "offline",
        # The disc after START STOP UNIT ejected it: the tray is open.
        "ejected",
        # A CD created without a backing store: no disc.
        "no disc",
        # The disc after a media changer moved it to a slot.
        "unloaded",
    )
    COMMANDS = COMMANDS
    EXPECTED = EXPECTED

    @classmethod
    def setup_targets(cls, tgtd):
        super().setup_targets(tgtd)
        home = tgtd.path("vtl")
        os.mkdir(home)
        make_image(os.path.join(home, BARCODE), 16 * BLOCK)
        changer = tgtd.path("changer")
        make_image(changer, 0)
        tgtd.new_lun(cls.TID, CHANGER_LUN, changer,
                     "--device-type", "changer")
        for params in (
                "media_home=" + home,
                f"element_type=4,start_address={DRIVE},quantity=1",
                f"element_type=4,address={DRIVE},tid={cls.TID},"
                f"lun={cls.LUN}",
                f"element_type=1,start_address={TRANSPORT},quantity=1",
                f"element_type=2,start_address={SLOT},quantity=1",
                f"element_type=2,address={SLOT},barcode={BARCODE},"
                "sides=1"):
            tgtd.tgtadm("--op", "update", "--mode", "logicalunit",
                        "--tid", cls.TID, "--lun", CHANGER_LUN,
                        "--params", params)

    def create_lu(self, state):
        lu = ("--op", "new", "--mode", "logicalunit", "--tid", self.TID,
              "--lun", self.LUN, "--device-type", "cd")
        if state == "no disc":
            self.tgtd.tgtadm(*lu)
            return
        size = 0 if state == "blank" else 16 * BLOCK
        self.tgtd.tgtadm(*lu, "-b", self.new_image(size))
        if state in ("offline", "unloaded"):
            self.update("online=0")

    def prepare(self, s, state):
        if state == "ejected":
            res = s.command(start_stop_unit(loej=True, start=False),
                            lun=self.LUN)
            self.assertGood(res)
        elif state == "unloaded":
            # Clear the Unit Attentions of the changer.
            for _ in range(4):
                res = s.command(tur(), lun=CHANGER_LUN)
                if res.status == 0:
                    break
            for source, dest in ((SLOT, DRIVE), (DRIVE, SLOT)):
                res = s.command(move_medium(TRANSPORT, source, dest),
                                lun=CHANGER_LUN)
                self.assertGood(res)


if __name__ == "__main__":
    unittest.main()
