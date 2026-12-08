# SPDX-License-Identifier: GPL-2.0-only
#
# Run every command of a disk (SBC) LU in each state of the LU.
# See cmdtable.py for how the table is kept.

import unittest

import cmdtable
from cmdtable import BLOCK, GOOD, CONFLICT, cdb10, cdb12, cdb16
from scsi import *

ONE_BLOCK = bytes(BLOCK)
PR_PARAMS = pr_out_params(0, 1)

COMMANDS = (
    ("TEST UNIT READY", tur(), 0, b""),
    ("REQUEST SENSE", request_sense(18), 18, b""),
    ("FORMAT UNIT", bytes([0x04]) + bytes(5), 0, b""),
    ("READ(6)", read6(0, 1), BLOCK, b""),
    ("WRITE(6)", write6(0, 1), 0, ONE_BLOCK),
    ("INQUIRY", inquiry(96), 96, b""),
    ("MODE SELECT(6)", mode_select6(4), 0, bytes(4)),
    ("RESERVE(6)", reserve6(), 0, b""),
    ("RELEASE(6)", release6(), 0, b""),
    ("MODE SENSE(6)", mode_sense6(0x3f, 255), 255, b""),
    ("START STOP UNIT start", start_stop_unit(), 0, b""),
    ("START STOP UNIT eject", start_stop_unit(loej=True, start=False), 0,
     b""),
    ("START STOP UNIT load", start_stop_unit(loej=True, start=True), 0,
     b""),
    ("SEND DIAGNOSTIC", bytes([0x1d, 0x04, 0, 0, 0, 0]), 0, b""),
    ("PREVENT ALLOW MEDIUM REMOVAL", prevent_allow_medium_removal(True), 0,
     b""),
    ("READ CAPACITY(10)", read_capacity10(), 8, b""),
    ("READ(10)", read10(0, 1), BLOCK, b""),
    ("WRITE(10)", write10(0, 1), 0, ONE_BLOCK),
    ("WRITE AND VERIFY(10)", cdb10(0x2e, 0, 1), 0, ONE_BLOCK),
    ("VERIFY(10)", verify10(0, 1), 0, b""),
    ("PRE-FETCH(10)", cdb10(0x34, 0, 1), 0, b""),
    ("SYNCHRONIZE CACHE(10)", synchronize_cache10(), 0, b""),
    ("WRITE SAME(10)", cdb10(0x41, 0, 1), 0, ONE_BLOCK),
    ("UNMAP", unmap(24), 0, unmap_params((0, 1))),
    ("MODE SELECT(10)", cdb10(0x55, 0, 8, byte1=0x10), 0, bytes(8)),
    ("MODE SENSE(10)", mode_sense10(0x3f, 255), 255, b""),
    ("PERSISTENT RESERVE IN READ KEYS", persistent_reserve_in(0, 64), 64,
     b""),
    ("PERSISTENT RESERVE IN READ RESERVATION",
     persistent_reserve_in(1, 64), 64, b""),
    ("PERSISTENT RESERVE IN REPORT CAPABILITIES",
     persistent_reserve_in(2, 64), 64, b""),
    ("PERSISTENT RESERVE OUT REGISTER", persistent_reserve_out(0, 24), 0,
     PR_PARAMS),
    ("PERSISTENT RESERVE OUT RESERVE",
     persistent_reserve_out(1, 24, prtype=1), 0, PR_PARAMS),
    ("PERSISTENT RESERVE OUT RELEASE",
     persistent_reserve_out(2, 24, prtype=1), 0, PR_PARAMS),
    ("PERSISTENT RESERVE OUT CLEAR", persistent_reserve_out(3, 24), 0,
     PR_PARAMS),
    ("PERSISTENT RESERVE OUT PREEMPT",
     persistent_reserve_out(4, 24, prtype=1), 0, PR_PARAMS),
    ("PERSISTENT RESERVE OUT REGISTER AND IGNORE",
     persistent_reserve_out(6, 24), 0, PR_PARAMS),
    ("PERSISTENT RESERVE OUT REGISTER AND MOVE",
     persistent_reserve_out(7, 24, prtype=1), 0, bytes(24)),
    ("READ(16)", read16(0, 1), BLOCK, b""),
    ("WRITE(16)", write16(0, 1), 0, ONE_BLOCK),
    ("ORWRITE(16)", cdb16(0x8b, 0, 1), 0, ONE_BLOCK),
    ("WRITE AND VERIFY(16)", cdb16(0x8e, 0, 1), 0, ONE_BLOCK),
    ("VERIFY(16)", cdb16(0x8f, 0, 1), 0, b""),
    ("PRE-FETCH(16)", cdb16(0x90, 0, 1), 0, b""),
    ("SYNCHRONIZE CACHE(16)", cdb16(0x91), 0, b""),
    ("WRITE SAME(16)", cdb16(0x93, 0, 1), 0, ONE_BLOCK),
    ("READ CAPACITY(16)", read_capacity16(32), 32, b""),
    ("GET LBA STATUS", get_lba_status(0, 24), 24, b""),
    ("REPORT LUNS", report_luns(16), 16, b""),
    ("REPORT SUPPORTED OPERATION CODES", report_opcodes(512), 512, b""),
    ("READ(12)", read12(0, 1), BLOCK, b""),
    ("WRITE(12)", write12(0, 1), 0, ONE_BLOCK),
    ("WRITE AND VERIFY(12)", cdb12(0xae, 0, 1), 0, ONE_BLOCK),
    ("VERIFY(12)", cdb12(0xaf, 0, 1), 0, b""),
)

NM = cmdtable.NO_MEDIUM

# The columns are the states in DiskCommandsTest.STATES.
#
# BUG: "offline": TEST UNIT READY and FORMAT UNIT report NOT READY, but
# the other commands that access the medium work. tgtadm.8 says that an
# offline device that is not MMC fails all I/O with NOT READY.
#
# BUG: "no medium, removable=0": the disk becomes ready without a
# medium. SPC-4 6.6.2: "A removable medium (RMB) bit set to zero
# indicates that the medium is not removable." SYNCHRONIZE CACHE goes to
# the backing store, which has no file open, and fails with MEDIUM
# ERROR.
EXPECTED = {
    # BUG: "no medium, removable=0"
    "TEST UNIT READY":
        (GOOD, "2/04/01", GOOD, NM, NM, GOOD),
    "REQUEST SENSE":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    # BUG: "no medium, removable=0"
    "FORMAT UNIT":
        (GOOD, NM, GOOD, NM, NM, GOOD),
    # BUG: "offline", "no medium, removable=0"
    "READ(6)":
        (GOOD, GOOD, GOOD, NM, NM, "5/21/00"),
    # BUG: "offline", "no medium, removable=0"
    "WRITE(6)":
        (GOOD, GOOD, GOOD, NM, NM, "5/21/00"),
    "INQUIRY":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "MODE SELECT(6)":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "RESERVE(6)":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "RELEASE(6)":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "MODE SENSE(6)":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "START STOP UNIT start":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "START STOP UNIT eject":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "START STOP UNIT load":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "SEND DIAGNOSTIC":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "PREVENT ALLOW MEDIUM REMOVAL":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    # BUG: "offline", "no medium, removable=0"
    "READ CAPACITY(10)":
        (GOOD, GOOD, GOOD, NM, NM, GOOD),
    # BUG: "offline", "no medium, removable=0"
    "READ(10)":
        (GOOD, GOOD, GOOD, NM, NM, "5/21/00"),
    # BUG: "offline", "no medium, removable=0"
    "WRITE(10)":
        (GOOD, GOOD, GOOD, NM, NM, "5/21/00"),
    # BUG: "offline", "no medium, removable=0"
    "WRITE AND VERIFY(10)":
        (GOOD, GOOD, GOOD, NM, NM, "5/21/00"),
    # BUG: "offline", "no medium, removable=0"
    "VERIFY(10)":
        (GOOD, GOOD, GOOD, NM, NM, GOOD),
    # BUG: "offline", "no medium, removable=0"
    "PRE-FETCH(10)":
        (GOOD, GOOD, GOOD, NM, NM, "5/21/00"),
    # BUG: "offline", "no medium, removable=0"
    "SYNCHRONIZE CACHE(10)":
        (GOOD, GOOD, GOOD, NM, NM, "3/11/00"),
    # BUG: "offline", "no medium, removable=0"
    "WRITE SAME(10)":
        (GOOD, GOOD, GOOD, NM, NM, "5/21/00"),
    # BUG: "offline", "no medium, removable=0"
    "UNMAP":
        (GOOD, GOOD, GOOD, NM, NM, "5/21/00"),
    "MODE SELECT(10)":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "MODE SENSE(10)":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "PERSISTENT RESERVE IN READ KEYS":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "PERSISTENT RESERVE IN READ RESERVATION":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "PERSISTENT RESERVE IN REPORT CAPABILITIES":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "PERSISTENT RESERVE OUT REGISTER":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "PERSISTENT RESERVE OUT RESERVE":
        (CONFLICT, CONFLICT, CONFLICT, CONFLICT, CONFLICT, CONFLICT),
    "PERSISTENT RESERVE OUT RELEASE":
        (CONFLICT, CONFLICT, CONFLICT, CONFLICT, CONFLICT, CONFLICT),
    "PERSISTENT RESERVE OUT CLEAR":
        (CONFLICT, CONFLICT, CONFLICT, CONFLICT, CONFLICT, CONFLICT),
    "PERSISTENT RESERVE OUT PREEMPT":
        (CONFLICT, CONFLICT, CONFLICT, CONFLICT, CONFLICT, CONFLICT),
    "PERSISTENT RESERVE OUT REGISTER AND IGNORE":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "PERSISTENT RESERVE OUT REGISTER AND MOVE":
        ("5/24/00", "5/24/00", "5/24/00", "5/24/00", "5/24/00", "5/24/00"),
    # BUG: "offline", "no medium, removable=0"
    "READ(16)":
        (GOOD, GOOD, GOOD, NM, NM, "5/21/00"),
    # BUG: "offline", "no medium, removable=0"
    "WRITE(16)":
        (GOOD, GOOD, GOOD, NM, NM, "5/21/00"),
    # BUG: "offline", "no medium, removable=0"
    "ORWRITE(16)":
        (GOOD, GOOD, GOOD, NM, NM, "5/21/00"),
    # BUG: "offline", "no medium, removable=0"
    "WRITE AND VERIFY(16)":
        (GOOD, GOOD, GOOD, NM, NM, "5/21/00"),
    # BUG: "offline", "no medium, removable=0"
    "VERIFY(16)":
        (GOOD, GOOD, GOOD, NM, NM, GOOD),
    # BUG: "offline", "no medium, removable=0"
    "PRE-FETCH(16)":
        (GOOD, GOOD, GOOD, NM, NM, "5/21/00"),
    # BUG: "offline", "no medium, removable=0"
    "SYNCHRONIZE CACHE(16)":
        (GOOD, GOOD, GOOD, NM, NM, "3/11/00"),
    # BUG: "offline", "no medium, removable=0"
    "WRITE SAME(16)":
        (GOOD, GOOD, GOOD, NM, NM, "5/21/00"),
    # BUG: "offline", "no medium, removable=0"
    "READ CAPACITY(16)":
        (GOOD, GOOD, GOOD, NM, NM, GOOD),
    # BUG: "offline", "no medium, removable=0"
    "GET LBA STATUS":
        (GOOD, GOOD, GOOD, NM, NM, "5/21/00"),
    "REPORT LUNS":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    "REPORT SUPPORTED OPERATION CODES":
        (GOOD, GOOD, GOOD, GOOD, GOOD, GOOD),
    # BUG: "offline", "no medium, removable=0"
    "READ(12)":
        (GOOD, GOOD, GOOD, NM, NM, "5/21/00"),
    # BUG: "offline", "no medium, removable=0"
    "WRITE(12)":
        (GOOD, GOOD, GOOD, NM, NM, "5/21/00"),
    # BUG: "offline", "no medium, removable=0"
    "WRITE AND VERIFY(12)":
        (GOOD, GOOD, GOOD, NM, NM, "5/21/00"),
    # BUG: "offline", "no medium, removable=0"
    "VERIFY(12)":
        (GOOD, GOOD, GOOD, NM, NM, GOOD),
}


class DiskCommandsTest(cmdtable.CommandTableTest):

    TARGET = "iqn.2026-12.org.tgt.test:disk-cmds"
    STATES = (
        # A disk created with a backing store.
        "ready",
        # The same, made offline with online=0.
        "offline",
        # A disk made removable with removable=1.
        "removable",
        # The removable disk after START STOP UNIT ejected the medium.
        "ejected",
        # A disk created without a backing store: no medium.
        "no medium",
        # The disk without a medium after removable=0 and online=1.
        "no medium, removable=0",
    )
    COMMANDS = COMMANDS
    EXPECTED = EXPECTED

    def create_lu(self, state):
        lu = ("--op", "new", "--mode", "logicalunit", "--tid", self.TID,
              "--lun", self.LUN, "--device-type", "disk")
        if state.startswith("no medium"):
            self.tgtd.tgtadm(*lu)
        else:
            self.tgtd.tgtadm(*lu, "-b", self.new_image())
        # Let UNMAP reach the backing store too.
        self.update("thin_provisioning=1")
        if state == "offline":
            self.update("online=0")
        elif state in ("removable", "ejected"):
            self.update("removable=1")
        elif state == "no medium, removable=0":
            self.update("removable=0")
            self.update("online=1")

    def prepare(self, s, state):
        if state == "ejected":
            res = s.command(start_stop_unit(loej=True, start=False),
                            lun=self.LUN)
            self.assertGood(res)


if __name__ == "__main__":
    unittest.main()
