# SPDX-License-Identifier: GPL-2.0-only
#
# Run every command of a tape (SSC) LU in each state of the LU.
# See cmdtable.py for how the table is kept.

import os
import struct
import subprocess
import unittest

import cmdtable
from cmdtable import GOOD
from harness import TGTIMG, make_image
from scsi import *

BLOCK = 512

CHANGER_LUN = 2
TRANSPORT = 16
DRIVE = 1
SLOT = 1024
BARCODE = "TAPE01"

COMMANDS = (
    ("TEST UNIT READY", tur(), 0, b""),
    ("REWIND", rewind(), 0, b""),
    ("REQUEST SENSE", request_sense(18), 18, b""),
    ("READ BLOCK LIMITS", read_block_limits(), 6, b""),
    ("READ(6)", tape_read6(BLOCK), BLOCK, b""),
    ("WRITE(6)", tape_write6(BLOCK), 0, bytes(BLOCK)),
    ("SET CAPACITY", bytes([0x0b, 0, 0, 0, 0, 0]), 0, b""),
    ("WRITE FILEMARKS(6)", write_filemarks6(1), 0, b""),
    ("SPACE(6)", space6(SPACE_BLOCKS, 1), 0, b""),
    ("INQUIRY", inquiry(96), 96, b""),
    ("MODE SELECT(6)", mode_select6(4), 0, bytes(4)),
    ("MODE SENSE(6)", mode_sense6(0x3f, 255), 255, b""),
    ("LOAD UNLOAD load", load_unload(True), 0, b""),
    ("LOAD UNLOAD unload", load_unload(False), 0, b""),
    ("SEND DIAGNOSTIC", bytes([0x1d, 0x04, 0, 0, 0, 0]), 0, b""),
    ("PREVENT ALLOW MEDIUM REMOVAL", prevent_allow_medium_removal(True), 0,
     b""),
    ("LOCATE(10)", struct.pack(">BBxIxBB", 0x2b, 0, 0, 0, 0), 0, b""),
    ("READ POSITION", read_position(), 20, b""),
    ("MODE SENSE(10)", mode_sense10(0x3f, 255), 255, b""),
    ("REPORT LUNS", report_luns(16), 16, b""),
    ("REPORT SUPPORTED OPERATION CODES", report_opcodes(512), 512, b""),
)

NM = cmdtable.NO_MEDIUM

# The columns are the states in TapeCommandsTest.STATES.
#
# BUG: LOAD UNLOAD goes to spc_start_stop(), which reads byte 4 as the
# LOEJ and START bits of START STOP UNIT. SSC-3 7.2 defines LOAD as bit
# 0 and RETEN as bit 1. So LOAD UNLOAD with LOAD set to zero does
# nothing, and the tape in "unloaded" is still in use. SSC-3 7.2:
# "Following successful completion of an unload operation, the device
# server shall return CHECK CONDITION status with the sense key set to
# NOT READY for all subsequent medium-access commands until a new volume
# is mounted or a load operation is successfully completed." A load
# does not make "offline" ready either; the table does not show it.
EXPECTED = {
    # BUG: "unloaded"
    "TEST UNIT READY":
        (GOOD, NM, GOOD, NM, NM),
    # BUG: "unloaded"
    "REWIND":
        (GOOD, NM, GOOD, NM, NM),
    "REQUEST SENSE":
        (GOOD, GOOD, GOOD, GOOD, GOOD),
    "READ BLOCK LIMITS":
        (GOOD, GOOD, GOOD, GOOD, GOOD),
    # BUG: "unloaded"
    "READ(6)":
        ("8/00/00", NM, "8/00/00", NM, NM),
    # BUG: "unloaded"
    "WRITE(6)":
        (GOOD, NM, GOOD, NM, NM),
    # BUG: "unloaded"
    "SET CAPACITY":
        ("5/20/00", NM, "5/20/00", NM, NM),
    # BUG: "unloaded"
    "WRITE FILEMARKS(6)":
        (GOOD, NM, GOOD, NM, NM),
    # BUG: "unloaded"
    "SPACE(6)":
        ("0/00/05", NM, "0/00/05", NM, NM),
    "INQUIRY":
        (GOOD, GOOD, GOOD, GOOD, GOOD),
    "MODE SELECT(6)":
        (GOOD, GOOD, GOOD, GOOD, GOOD),
    "MODE SENSE(6)":
        (GOOD, GOOD, GOOD, GOOD, GOOD),
    # BUG: read as START STOP UNIT
    "LOAD UNLOAD load":
        (GOOD, GOOD, GOOD, GOOD, GOOD),
    # BUG: read as START STOP UNIT
    "LOAD UNLOAD unload":
        (GOOD, GOOD, GOOD, GOOD, GOOD),
    "SEND DIAGNOSTIC":
        (GOOD, GOOD, GOOD, GOOD, GOOD),
    "PREVENT ALLOW MEDIUM REMOVAL":
        (GOOD, GOOD, GOOD, GOOD, GOOD),
    # BUG: "unloaded"
    "LOCATE(10)":
        (GOOD, NM, GOOD, NM, NM),
    # BUG: "unloaded"
    "READ POSITION":
        (GOOD, NM, GOOD, NM, NM),
    "MODE SENSE(10)":
        (GOOD, GOOD, GOOD, GOOD, GOOD),
    "REPORT LUNS":
        (GOOD, GOOD, GOOD, GOOD, GOOD),
    "REPORT SUPPORTED OPERATION CODES":
        (GOOD, GOOD, GOOD, GOOD, GOOD),
}


def make_tape(path, barcode):
    subprocess.run([TGTIMG, "--op", "new", "--device-type", "tape",
                    "--barcode", barcode, "--size", "1", "--type", "data",
                    "--file", path], check=True, capture_output=True)


class TapeCommandsTest(cmdtable.CommandTableTest):

    TARGET = "iqn.2026-12.org.tgt.test:tape-cmds"
    STATES = (
        # A tape drive created with a tape.
        "tape",
        # The same, made offline with online=0.
        "offline",
        # The tape after LOAD UNLOAD unloaded it.
        "unloaded",
        # A tape drive created without a backing store: no tape.
        "no tape",
        # The tape after a media changer moved it to a slot.
        "changer unloaded",
    )
    COMMANDS = COMMANDS
    EXPECTED = EXPECTED

    @classmethod
    def setup_targets(cls, tgtd):
        super().setup_targets(tgtd)
        home = tgtd.path("vtl")
        os.mkdir(home)
        make_tape(os.path.join(home, BARCODE), BARCODE)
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
              "--lun", self.LUN, "--device-type", "tape")
        if state == "no tape":
            self.tgtd.tgtadm(*lu)
            return
        path = self.tgtd.path("tape")
        if os.path.exists(path):
            os.unlink(path)
        make_tape(path, "TAPE02")
        self.tgtd.tgtadm(*lu, "-b", path)
        if state in ("offline", "changer unloaded"):
            self.update("online=0")

    def prepare(self, s, state):
        if state == "unloaded":
            self.assertGood(s.command(load_unload(False), lun=self.LUN))
        elif state == "changer unloaded":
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
