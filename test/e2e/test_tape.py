# SPDX-License-Identifier: GPL-2.0-only
#
# End-to-end tests for a tape (SSC) LU over iSCSI.

import os
import struct
import subprocess
import unittest

from harness import TgtTestCase, TGTIMG
from scsi import *

TAPE = "iqn.2026-12.org.tgt.test:tape"
TAPE_CRC = "iqn.2026-12.org.tgt.test:tape-crc"


def block(size, fill):
    return (fill * (size // len(fill) + 1))[:size]


class TapeTest(TgtTestCase):

    @classmethod
    def setup_targets(cls, tgtd):
        img = tgtd.path("tape.img")
        subprocess.run([TGTIMG, "--op", "new", "--device-type", "tape",
                        "--barcode", "TAPE01", "--size", "10",
                        "--type", "data", "--file", img],
                       check=True, capture_output=True)
        tgtd.new_target(1, TAPE)
        tgtd.new_lun(1, 1, img, "--device-type", "tape", "--bstype", "ssc")

        img = tgtd.path("crc.img")
        subprocess.run([TGTIMG, "--op", "new", "--device-type", "tape",
                        "--barcode", "TAPE03", "--size", "10",
                        "--type", "data", "--file", img],
                       check=True, capture_output=True)
        tgtd.new_target(2, TAPE_CRC)
        tgtd.new_lun(2, 1, img, "--device-type", "tape", "--bstype", "ssc")

    def tape(self, target=TAPE):
        """A session on a rewound tape in variable block mode."""
        s = self.session(target)
        res = s.command(tur())
        self.assertCheck(res, UNIT_ATTENTION, ASC_POWER_ON_RESET)
        self.set_block_length(s, 0)
        self.assertGood(s.command(rewind()))
        return s

    def set_block_length(self, s, length):
        sel = bytes([0, 0, 0, 8]) + mode_block_descriptor(length)
        self.assertGood(s.command(mode_select6(len(sel)), data=sel))

    def write(self, s, data):
        res = s.command(tape_write6(len(data)), data=data)
        self.assertGood(res)

    def read_position(self, s):
        res = s.command(read_position(), read_len=20)
        self.assertGood(res)
        self.assertEqual(len(res.data), 20)
        first, last = struct.unpack_from(">II", res.data, 4)
        return res.data[0], first, last

    def test_read_block_limits_short_buffer(self):
        s = self.tape()
        res = s.command(read_block_limits(), read_len=4)
        self.assertGood(res)
        self.assertEqual(len(res.data), 4)
        self.assertOverflow(res, 2)

        # no read buffer at all
        self.assertGood(s.command(read_block_limits()))

    def test_inquiry(self):
        s = self.tape()
        res = s.command(inquiry(96), read_len=96)
        self.assertGood(res)
        self.assertEqual(res.data[0] & 0x1f, TYPE_TAPE)
        self.assertTrue(res.data[1] & 0x80)       # removable
        self.assertEqual(res.data[8:16], b"IET     ")
        self.assertEqual(res.data[16:32], b"VIRTUAL-TAPE    ")

    def test_read_block_limits_variable(self):
        s = self.tape()
        res = s.command(read_block_limits(), read_len=6)
        self.assertGood(res)
        self.assertEqual(len(res.data), 6)
        self.assertNoResidual(res)
        max_len = int.from_bytes(res.data[1:4], "big")
        min_len = struct.unpack_from(">H", res.data, 4)[0]
        self.assertGreater(max_len, 0)
        self.assertGreater(min_len, 0)
        self.assertLessEqual(min_len, max_len)

    def test_mode_sense(self):
        s = self.tape()
        res = s.command(mode_sense6(0x3f, 255), read_len=255)
        self.assertGood(res)
        self.assertEqual(res.data[0] + 1, len(res.data))
        self.assertEqual(res.data[2], 0x10)       # BUFFERED MODE
        self.assertUnderflow(res, 255 - len(res.data))
        # The allocation length is larger than the EDTL.
        full = res.data
        res = s.command(mode_sense6(0x3f, 255), read_len=4)
        self.assertGood(res)
        self.assertEqual(res.data, full[:4])
        self.assertOverflow(res, len(full) - 4)

    def test_variable_write_read(self):
        s = self.tape()
        blocks = [block(1000, b"A"), block(1200, b"B"), block(4096, b"C")]
        for b in blocks:
            self.write(s, b)
        self.assertEqual(self.read_position(s)[1], 3)
        self.assertGood(s.command(rewind()))
        self.assertEqual(self.read_position(s)[1], 0)
        for b in blocks:
            res = s.command(tape_read6(len(b)), read_len=len(b))
            self.assertGood(res)
            self.assertEqual(res.data, b)
            self.assertNoResidual(res)

    def test_read_longer_than_block(self):
        # The block is shorter than the request: ILI, and the block is
        # returned with a residual.
        s = self.tape()
        self.write(s, block(1200, b"B"))
        self.assertGood(s.command(rewind()))
        res = s.command(tape_read6(2000), read_len=2000)
        self.assertEqual(res.status, 2)
        self.assertTrue(res.sense.ili)
        self.assertEqual(res.sense.key, NO_SENSE)
        self.assertEqual(res.sense.information, 800)
        self.assertEqual(res.data, block(1200, b"B"))
        self.assertUnderflow(res, 800)

    def test_filemark(self):
        s = self.tape()
        self.write(s, block(1000, b"A"))
        self.assertGood(s.command(write_filemarks6(1)))
        self.write(s, block(800, b"C"))
        self.assertGood(s.command(rewind()))

        res = s.command(tape_read6(1000), read_len=1000)
        self.assertGood(res)
        res = s.command(tape_read6(1000), read_len=1000)
        self.assertEqual(res.status, 2)
        self.assertTrue(res.sense.filemark)
        self.assertEqual((res.sense.asc, res.sense.ascq), (0x00, 0x01))
        self.assertEqual(res.data, b"")
        res = s.command(tape_read6(800), read_len=800)
        self.assertGood(res)
        self.assertEqual(res.data, block(800, b"C"))

    def test_end_of_data(self):
        s = self.tape()
        self.write(s, block(800, b"C"))
        self.assertGood(s.command(rewind()))
        self.assertGood(s.command(tape_read6(800), read_len=800))
        res = s.command(tape_read6(800), read_len=800)
        self.assertCheck(res, BLANK_CHECK, 0x00, 0x00)
        self.assertEqual(res.data, b"")

    def test_space(self):
        s = self.tape()
        self.write(s, block(1000, b"A"))
        self.write(s, block(1200, b"B"))
        self.assertGood(s.command(write_filemarks6(1)))
        self.write(s, block(800, b"C"))

        self.assertGood(s.command(rewind()))
        self.assertGood(s.command(space6(SPACE_BLOCKS, 1)))
        res = s.command(tape_read6(1200), read_len=1200)
        self.assertGood(res)
        self.assertEqual(res.data, block(1200, b"B"))

        self.assertGood(s.command(rewind()))
        self.assertGood(s.command(space6(SPACE_FILEMARKS, 1)))
        res = s.command(tape_read6(800), read_len=800)
        self.assertGood(res)
        self.assertEqual(res.data, block(800, b"C"))

    def test_fixed_write_read(self):
        s = self.tape()
        self.addCleanup(self.set_block_length, s, 0)
        self.set_block_length(s, 512)
        data = bytes(range(256)) * 8               # 4 blocks
        res = s.command(tape_write6(4, fixed=True), data=data)
        self.assertGood(res)
        self.assertEqual(self.read_position(s)[1], 4)
        self.assertGood(s.command(rewind()))
        res = s.command(tape_read6(4, fixed=True), read_len=len(data))
        self.assertGood(res)
        self.assertEqual(res.data, data)
        self.assertNoResidual(res)

    def test_fixed_read_short_buffer(self):
        s = self.tape()
        self.addCleanup(self.set_block_length, s, 0)
        self.set_block_length(s, 512)
        data = bytes(range(256)) * 4               # 2 blocks
        self.assertGood(s.command(tape_write6(2, fixed=True), data=data))
        self.assertGood(s.command(rewind()))

        # Two blocks do not fit in a buffer for one.
        res = s.command(tape_read6(2, fixed=True), read_len=512)
        self.assertCheck(res, ILLEGAL_REQUEST, ASC_INVALID_FIELD_IN_CDB)
        res = s.command(tape_read6(2, fixed=True))
        self.assertCheck(res, ILLEGAL_REQUEST, ASC_INVALID_FIELD_IN_CDB)

        # Nothing was read, so the position did not move.
        self.assertEqual(self.read_position(s)[1], 0)
        res = s.command(tape_read6(2, fixed=True), read_len=len(data))
        self.assertGood(res)
        self.assertEqual(res.data, data)

    def test_fixed_write_short_buffer(self):
        s = self.tape()
        self.addCleanup(self.set_block_length, s, 0)
        self.set_block_length(s, 512)

        # Two blocks cannot come from a buffer for one.
        res = s.command(tape_write6(2, fixed=True), data=block(512, b"W"))
        self.assertCheck(res, ILLEGAL_REQUEST, ASC_INVALID_FIELD_IN_CDB)

        # Nothing was written.
        self.assertEqual(self.read_position(s)[1], 0)

    def test_open_bad_media(self):
        def nr_fds():
            return len(os.listdir(f"/proc/{self.tgtd.proc.pid}/fd"))

        small = self.tgtd.path("small.img")
        with open(small, "wb") as f:
            f.write(b"\0" * 16)
        # The first block header and the MAM are there, but the next
        # block header is missing.
        cut = self.tgtd.path("cut.img")
        subprocess.run([TGTIMG, "--op", "new", "--device-type", "tape",
                        "--barcode", "TAPE02", "--size", "1",
                        "--type", "data", "--file", cut],
                       check=True, capture_output=True)
        # A block header is 48 bytes and the MAM is 1104 bytes.
        os.truncate(cut, 48 + 1104)
        # Large enough, but the first block header has a bad checksum.
        zero = self.tgtd.path("zero.img")
        with open(zero, "wb") as f:
            f.write(b"\0" * (1 << 20))

        before = nr_fds()
        for img in (small, cut, zero):
            with self.assertRaises(RuntimeError):
                self.tgtd.new_lun(1, 2, img, "--device-type", "tape",
                                  "--bstype", "ssc")
        # A failed open does not leave the file open.
        self.assertEqual(nr_fds(), before)

    def test_corrupt_block_header(self):
        s = self.tape(TAPE_CRC)
        self.write(s, block(512, b"A"))
        self.write(s, block(512, b"B"))

        # The first data block header follows the BOT header and the
        # MAM (48 + 1104 bytes). Break the header of the second block.
        img = self.tgtd.path("crc.img")
        with open(img, "r+b") as f:
            f.seek(48 + 1104 + 48 + 512 + 8)
            b = f.read(1)
            f.seek(-1, os.SEEK_CUR)
            f.write(bytes([b[0] ^ 0xff]))

        # Reading the first block moves to the broken header.
        self.assertGood(s.command(rewind()))
        res = s.command(tape_read6(512), read_len=512)
        self.assertCheck(res, MEDIUM_ERROR, ASC_MEDIUM_FORMAT_CORRUPTED)


if __name__ == "__main__":
    unittest.main()
