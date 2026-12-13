# SPDX-License-Identifier: GPL-2.0-only
#
# End-to-end tests for the iSCSI layer: digests, padding, AHS, and PDUs
# that tgtd must reject.

import struct
import unittest

from harness import HOST, TgtTestCase, make_image, lba_pattern
from initiator import *
from scsi import *

TARGET = "iqn.2026-12.org.tgt.test:iscsi"
UNSUPPORTED_TARGET = "iqn.2026-12.org.tgt.test:unsupported"

BLOCK = 512
BLOCKS = 2048                   # 1 MiB

DIGESTS = [("HeaderDigest", "CRC32C"), ("DataDigest", "CRC32C")]

# Values of features that tgtd does not implement, and the values that
# tgtd answers with when the initiator offers them.
UNSUPPORTED = [("DataPDUInOrder", "No"), ("ErrorRecoveryLevel", "2"),
               ("IFMarker", "Yes"), ("OFMarker", "Yes")]
SUPPORTED = {"DataPDUInOrder": "Yes", "ErrorRecoveryLevel": "0",
             "IFMarker": "No", "OFMarker": "No"}


class Crc32cTest(unittest.TestCase):
    """The CRC32C of the test initiator, checked with RFC 7143 A.4."""

    def test_rfc_examples(self):
        examples = [
            (bytes(32), "aa36918a"),
            (b"\xff" * 32, "43aba862"),
            (bytes(range(32)), "4e79dd46"),
            (bytes(range(31, -1, -1)), "5cdb3f11"),
        ]
        for data, wire in examples:
            self.assertEqual(digest_bytes(crc32c(data)).hex(), wire)


class IscsiTest(TgtTestCase):

    @classmethod
    def setup_targets(cls, tgtd):
        img = tgtd.path("disk.img")
        make_image(img, BLOCKS * BLOCK, lba_pattern)
        tgtd.new_target(1, TARGET)
        tgtd.new_lun(1, 1, img)
        # tgtd does not implement these, so it takes the values but
        # keeps the defaults.
        tgtd.new_target(2, UNSUPPORTED_TARGET)
        for key, value in UNSUPPORTED:
            tgtd.tgtadm("--op", "update", "--mode", "target", "--tid", 2,
                        "--name", key, "--value", value)
        for key, _ in DIGESTS:
            tgtd.tgtadm("--op", "update", "--mode", "target", "--tid", 1,
                        "--name", key, "--value", "None,CRC32C")

    def disk(self, params=None):
        """A logged in session, with the power on Unit Attention cleared."""
        s = self.session(TARGET, params=params)
        res = s.command(tur())
        self.assertCheck(res, UNIT_ATTENTION, ASC_POWER_ON_RESET)
        return s

    def send_cmd(self, s, cdb, flags, edtl, ahs=b"", data=b"", final=True):
        """Send a SCSI Command PDU as given; return its ITT."""
        itt = s._next_itt()
        if final:
            flags |= FLAG_F
        bhs = s._bhs(OP_SCSI_CMD, flags | ATTR_SIMPLE, itt)
        bhs[8:16] = encode_lun(1)
        struct.pack_into(">I", bhs, 20, edtl)
        bhs[32:32 + min(len(cdb), 16)] = cdb[:16]
        s.send_pdu(bhs, data, ahs=ahs)
        return itt

    def assertClosed(self, s):
        """tgtd closed the connection instead of replying."""
        with self.assertRaises((EOFError, ConnectionError)):
            s.recv_pdu()

    def digest_session(self):
        # A MaxRecvDataSegmentLength of 8192 splits a large read into
        # several Data-In PDUs.
        s = self.session(TARGET, params=DIGESTS + [
            ("MaxRecvDataSegmentLength", "8192")])
        self.assertTrue(s.header_digest)
        self.assertTrue(s.data_digest)
        # Sense data in the SCSI Response: 2 + 18 bytes.
        res = s.command(tur())
        self.assertCheck(res, UNIT_ATTENTION, ASC_POWER_ON_RESET)
        return s

    # Digests, with data segments that need no padding

    def test_nop(self):
        s = self.digest_session()
        self.assertEqual(s.nop(), b"")
        for n in (4, 8, 512):
            data = bytes(i & 0xff for i in range(n))
            self.assertEqual(s.nop(data), data)

    def test_read_capacity(self):
        s = self.digest_session()
        res = s.command(read_capacity10(), read_len=8)
        self.assertGood(res)
        self.assertEqual(res.data, struct.pack(">II", BLOCKS - 1, BLOCK))

    def test_write_read(self):
        s = self.digest_session()
        # Larger than FirstBurstLength, so Data-Out PDUs follow an R2T.
        blocks = 256
        data = bytes((i * 7) & 0xff for i in range(blocks * BLOCK))
        res = s.command(write10(1024, blocks), data=data)
        self.assertGood(res)
        self.assertGreater(res.r2ts, 0)
        res = s.command(read10(1024, blocks), read_len=len(data))
        self.assertGood(res)
        self.assertEqual(res.data, data)
        self.assertGreater(res.datain_pdus, 1)

    def test_read(self):
        s = self.digest_session()
        res = s.command(read10(0, 128), read_len=128 * BLOCK)
        self.assertGood(res)
        self.assertEqual(res.data, lba_pattern(128 * BLOCK))

    # Padding after a received data segment

    def write_segments(self, s, lba, data, segments, pad=b"\xff" * 3,
                       data_digest=None):
        """WRITE data with Data-Out PDUs for the given segments.

        segments is a list of (offset, length), sent in that order after
        the R2T for the whole write. The padding bytes of each Data-Out
        PDU are taken from pad. data_digest, if given, is called with
        the data segment and its padding, and returns the data digest.
        """
        blocks = len(data) // BLOCK
        itt = s._next_itt()
        bhs = s._bhs(OP_SCSI_CMD, FLAG_F | FLAG_W | ATTR_SIMPLE, itt)
        bhs[8:16] = encode_lun(1)
        struct.pack_into(">I", bhs, 20, len(data))
        cdb = write10(lba, blocks)
        bhs[32:32 + len(cdb)] = cdb
        s.send_pdu(bhs)

        r2t = s.recv_pdu()
        self.assertEqual(r2t.opcode, OP_R2T)
        self.assertEqual((r2t.u32(40), r2t.u32(44)), (0, len(data)))
        for datasn, (offset, length) in enumerate(segments):
            bhs = bytearray(48)
            bhs[0] = OP_DATA_OUT
            if datasn == len(segments) - 1:
                bhs[1] = FLAG_F
            bhs[8:16] = encode_lun(1)
            struct.pack_into(">I", bhs, 16, itt)
            struct.pack_into(">I", bhs, 20, r2t.u32(20))
            struct.pack_into(">I", bhs, 28, s.expstatsn)
            struct.pack_into(">I", bhs, 36, datasn)
            struct.pack_into(">I", bhs, 40, offset)
            seg = data[offset:offset + length]
            p = pad[:-length % 4]
            s.send_pdu(bhs, seg, pad=p,
                       data_digest=data_digest(seg, p) if data_digest
                       else None)
        return s._wait(itt, 1, data)

    def check_written(self, s, lba, data):
        res = s.command(read10(lba, len(data) // BLOCK), read_len=len(data))
        self.assertGood(res)
        self.assertEqual(res.data, data)

    def test_pad_at_end_of_buffer(self):
        # The padding of the last Data-Out PDU is after the end of the
        # buffer for the write.
        s = self.disk()
        data = bytes((i * 3) & 0x7f for i in range(BLOCK))
        res = self.write_segments(s, 1500, data, [(0, 511), (511, 1)])
        self.assertGood(res)
        self.check_written(s, 1500, data)

    # Settings for features that tgtd does not implement

    def test_unsupported_params(self):
        # Out of order Data-Out PDUs, SNACK and markers are not
        # implemented. RFC 7143 7.1.5: "When a defined value of
        # ErrorRecoveryLevel is returned by a responder in a text
        # negotiation, the responder MUST support the functionality
        # corresponding to the ErrorRecoveryLevel it is accepting."
        # RFC 7143 13.25: "When an IFMarker or OFMarker key is
        # received, a compliant iSCSI implementation SHOULD respond
        # with the constant "Reject" value.  The implementation MAY
        # alternatively respond with a "No" value."
        s = self.session(UNSUPPORTED_TARGET, params=UNSUPPORTED)
        for key, value in SUPPORTED.items():
            with self.subTest(key=key):
                self.assertEqual(s.params.get(key), value)

    def test_unsupported_params_not_offered(self):
        # The initiator does not offer the marker keys. tgtd keeps the
        # defaults, so it does not offer them either.
        s = self.session(UNSUPPORTED_TARGET)
        for key, value in SUPPORTED.items():
            with self.subTest(key=key):
                self.assertEqual(s.params.get(key, value), value)

    def test_pad_in_data_digest(self):
        # RFC 7143 13.1: "Padding bytes, when present in a segment
        # covered by a CRC, SHOULD be set to 0 and are included in the
        # CRC." The padding here is not 0.
        s = self.digest_session()
        data = bytes((i * 7) & 0x7f for i in range(BLOCK))
        res = self.write_segments(
            s, 1502, data, [(0, 511), (511, 1)],
            data_digest=lambda seg, pad: crc32c(seg + pad))
        self.assertGood(res)
        self.check_written(s, 1502, data)

    def test_pad_left_out_of_data_digest(self):
        # A data digest that does not cover the padding is wrong, so
        # tgtd closes the connection.
        s = self.digest_session()
        data = bytes(BLOCK)
        with self.assertRaises(EOFError):
            self.write_segments(
                s, 1503, data, [(0, 511), (511, 1)],
                data_digest=lambda seg, pad: crc32c(seg + bytes(len(pad))))

    # Padding after a sent data segment

    def test_nop_padding(self):
        # The data segment of the NOP-In has the size of the ping data,
        # so its padding does not fit in the buffer of the data.
        for params in (None, DIGESTS):
            s = self.session(TARGET, params=params)
            for n in (1, 2, 3, 5):
                data = bytes(0x80 | i for i in range(n))
                self.assertEqual(s.nop(data), data)

    def test_read_padding(self):
        # With a MaxRecvDataSegmentLength that is not a multiple of 4,
        # each Data-In PDU but the last one has padding, and the next
        # byte of the read data follows it in the buffer.
        for params in (None, DIGESTS):
            s = self.disk(params=(params or []) + [
                ("MaxRecvDataSegmentLength", "8191")])
            res = s.command(read10(0, 128), read_len=128 * BLOCK)
            self.assertGood(res)
            self.assertGreater(res.datain_pdus, 1)
            self.assertEqual(res.data, lba_pattern(128 * BLOCK))

    # AHS in a SCSI Command

    # A 32-byte CDB. tgtd has no command for it, but it is parsed and
    # rejected at the SCSI level.
    VARLEN_CDB = bytes([0x7f]) + bytes(31)

    def test_extended_cdb(self):
        s = self.disk()
        cdb = self.VARLEN_CDB
        itt = self.send_cmd(s, cdb, 0, 0, ahs=ext_cdb_ahs(cdb))
        res = s._wait(itt, 1, b"")
        self.assertCheck(res, ILLEGAL_REQUEST, ASC_INVALID_OP_CODE)
        self.assertGood(s.command(tur()))

    def test_bidi(self):
        # INQUIRY reads 66 bytes of the 96 in the AHS. The 512 bytes
        # to write are sent as immediate data.
        s = self.disk()
        itt = self.send_cmd(s, inquiry(96), FLAG_R | FLAG_W, 512,
                            ahs=bidi_ahs(96), data=bytes(512))
        res = s._wait(itt, 1, b"")
        self.assertGood(res)
        self.assertEqual(len(res.data), 66)
        self.assertTrue(res.flags & RSP_BIDI_U)
        self.assertEqual(res.bidi_residual, 30)

    def test_extended_cdb_and_bidi(self):
        # The Bidirectional Read Expected Data Transfer Length AHS
        # follows the Extended CDB AHS. The command fails, but the data
        # sent plus the bidirectional residual is the read length in
        # the second AHS only if tgtd found it.
        s = self.disk()
        cdb = self.VARLEN_CDB
        itt = self.send_cmd(s, cdb, FLAG_R | FLAG_W, 512,
                            ahs=ext_cdb_ahs(cdb) + bidi_ahs(96),
                            data=bytes(512))
        res = s._wait(itt, 1, b"")
        self.assertCheck(res, ILLEGAL_REQUEST, ASC_INVALID_OP_CODE)
        self.assertEqual(len(res.data) + res.bidi_residual, 96)

    def test_extended_cdb_padding_and_bidi(self):
        # An 18-byte CDB gives an Extended CDB AHS of 6 bytes. It is
        # padded to 8, so the next AHS starts at byte 8. RFC 7143
        # 11.2.2.2: "The AHS is padded to the smallest integer number
        # of 4-byte words (i.e., from 0 up to 3 padding bytes)."
        s = self.disk()
        cdb = bytes([0x7f]) + bytes(17)
        itt = self.send_cmd(s, cdb, FLAG_R | FLAG_W, 512,
                            ahs=ext_cdb_ahs(cdb) + bidi_ahs(96),
                            data=bytes(512))
        res = s._wait(itt, 1, b"")
        self.assertCheck(res, ILLEGAL_REQUEST, ASC_INVALID_OP_CODE)
        self.assertEqual(len(res.data) + res.bidi_residual, 96)

    # For an opcode in group 6 or 7 (0xc0 to 0xff), tgtd takes the
    # last byte of the CDB as the CONTROL byte, and fails the command
    # with INVALID FIELD IN CDB if NACA (bit 2) is set. Without it,
    # the command fails with INVALID OP CODE. This shows that the CDB
    # has the right length and ends with the last byte of the
    # Extended CDB AHS.

    def control_cdb(self, length, control):
        return bytes([0xc0]) + bytes(length - 2) + bytes([control])

    def test_extended_cdb_control(self):
        s = self.disk()
        for control, asc in ((0, ASC_INVALID_OP_CODE),
                             (0x04, ASC_INVALID_FIELD_IN_CDB)):
            cdb = self.control_cdb(32, control)
            itt = self.send_cmd(s, cdb, 0, 0, ahs=ext_cdb_ahs(cdb))
            res = s._wait(itt, 1, b"")
            self.assertCheck(res, ILLEGAL_REQUEST, asc)

    def test_extended_cdb_padding_control(self):
        # An 18-byte CDB: the Extended CDB AHS has 1 byte of padding.
        s = self.disk()
        for control, asc in ((0, ASC_INVALID_OP_CODE),
                             (0x04, ASC_INVALID_FIELD_IN_CDB)):
            cdb = self.control_cdb(18, control)
            itt = self.send_cmd(s, cdb, 0, 0, ahs=ext_cdb_ahs(cdb))
            res = s._wait(itt, 1, b"")
            self.assertCheck(res, ILLEGAL_REQUEST, asc)

    def test_bidi_and_extended_cdb(self):
        # The Bidirectional Read Expected Data Transfer Length AHS comes
        # first. The CDB is built over it, but tgtd still uses its read
        # length.
        s = self.disk()
        cdb = self.control_cdb(32, 0x04)
        itt = self.send_cmd(s, cdb, FLAG_R | FLAG_W, 512,
                            ahs=bidi_ahs(96) + ext_cdb_ahs(cdb),
                            data=bytes(512))
        res = s._wait(itt, 1, b"")
        self.assertCheck(res, ILLEGAL_REQUEST, ASC_INVALID_FIELD_IN_CDB)
        self.assertEqual(len(res.data) + res.bidi_residual, 96)

    def test_extended_cdb_longer_than_ahs(self):
        # The AHSLength says 100 bytes, but the AHS has 20.
        s = self.disk()
        cdb = self.VARLEN_CDB
        self.send_cmd(s, cdb, 0, 0, ahs=ext_cdb_ahs(cdb, length=100))
        self.assertClosed(s)

    def test_extended_cdb_too_long(self):
        # tgtd takes a CDB of up to 260 bytes.
        s = self.disk()
        cdb = bytes([0x7f]) + bytes(263)
        self.send_cmd(s, cdb, 0, 0, ahs=ext_cdb_ahs(cdb))
        self.assertClosed(s)

    def test_extended_cdb_ahslength_0(self):
        # AHSLength 0 does not even cover the reserved byte.
        s = self.disk()
        cdb = self.VARLEN_CDB
        self.send_cmd(s, cdb, 0, 0, ahs=ext_cdb_ahs(cdb[:16], length=0))
        self.assertClosed(s)

    def test_extended_cdb_max_length(self):
        # A 260-byte CDB is the longest that tgtd takes.
        s = self.disk()
        cdb = bytes([0x7f]) + bytes(259)
        itt = self.send_cmd(s, cdb, 0, 0, ahs=ext_cdb_ahs(cdb))
        res = s._wait(itt, 1, b"")
        self.assertCheck(res, ILLEGAL_REQUEST, ASC_INVALID_OP_CODE)

    def test_extended_cdb_ahslength_1(self):
        # RFC 7143 11.2.2.3: "This type of AHS MUST NOT be used if the
        # CDBLength is less than 17." AHSLength 1 is a CDBLength of 16.
        s = self.disk()
        cdb = self.VARLEN_CDB
        self.send_cmd(s, cdb, 0, 0, ahs=ext_cdb_ahs(cdb[:16], length=1))
        self.assertClosed(s)

    def test_ahstype_reserved_bits(self):
        # RFC 7143 11.2.2.1: bits 0-1 of AHSType are reserved. tgtd
        # ignores them.
        s = self.disk()
        cdb = self.VARLEN_CDB
        ahs = bytearray(ext_cdb_ahs(cdb))
        ahs[2] |= 0xc0
        itt = self.send_cmd(s, cdb, 0, 0, ahs=bytes(ahs))
        res = s._wait(itt, 1, b"")
        self.assertCheck(res, ILLEGAL_REQUEST, ASC_INVALID_OP_CODE)

    def test_ahstype_reserved(self):
        # RFC 7143 11.2.2.1: AHS code 3 is reserved, and 11.1:
        # "Receipt of reserved code values in defined fields MUST be
        # reported as a protocol error."
        s = self.disk()
        self.send_cmd(s, tur(), 0, 0, ahs=struct.pack(">HBB", 1, 0x03, 0))
        self.assertClosed(s)

    def test_extended_cdb_twice(self):
        s = self.disk()
        cdb = self.VARLEN_CDB
        self.send_cmd(s, cdb, 0, 0, ahs=ext_cdb_ahs(cdb) * 2)
        self.assertClosed(s)

    def test_bidi_twice(self):
        s = self.disk()
        self.send_cmd(s, inquiry(96), FLAG_R | FLAG_W, 512,
                      ahs=bidi_ahs(96) * 2, data=bytes(512))
        self.assertClosed(s)

    def test_bidi_ahslength_4(self):
        # RFC 7143 11.2.2.4 shows "AHSLength (0x0005)".
        s = self.disk()
        self.send_cmd(s, inquiry(96), FLAG_R | FLAG_W, 512,
                      ahs=struct.pack(">HBBI", 4, 0x02, 0, 96),
                      data=bytes(512))
        self.assertClosed(s)

    def test_bidi_longer_than_ahs(self):
        # Only the first 4 of the 8 bytes of the Bidirectional Read
        # Expected Data Transfer Length AHS are in the AHS.
        s = self.disk()
        cdb = self.VARLEN_CDB
        self.send_cmd(s, cdb, FLAG_R | FLAG_W, 512,
                      ahs=ext_cdb_ahs(cdb) + bidi_ahs(96)[:4],
                      data=bytes(512))
        self.assertClosed(s)

    # PDUs that tgtd rejects. RFC 7143 7.7 says that a target that
    # receives a PDU with a format error "MUST immediately terminate
    # all transport connections in the session". tgtd closes the
    # connection.

    def test_logout_with_data(self):
        # RFC 7143 11.14.2: "For this PDU, TotalAHSLength and
        # DataSegmentLength MUST be 0."
        s = self.disk()
        bhs = s._bhs(OP_LOGOUT_REQ, 0x80, s._next_itt(), immediate=True)
        s.send_pdu(bhs, bytes(4))
        self.assertClosed(s)

    def test_tmf_with_data(self):
        # RFC 7143 11.5.2: "For this PDU, TotalAHSLength and
        # DataSegmentLength MUST be 0."
        s = self.disk()
        bhs = s._bhs(OP_TMF_REQ, 0x80 | TMF_LUN_RESET, s._next_itt(),
                     immediate=True)
        bhs[8:16] = encode_lun(1)
        struct.pack_into(">I", bhs, 20, RESERVED_TAG)
        s.send_pdu(bhs, bytes(4))
        self.assertClosed(s)

    def test_ahs_in_nop_out(self):
        # RFC 7143 11.2.1.5: "The TotalAHSLength is only used in PDUs
        # that have an AHS and MUST be 0 in all other PDUs." tgtd reads
        # this as: only a SCSI Command PDU has an AHS.
        s = self.disk()
        bhs = s._bhs(OP_NOP_OUT, FLAG_F, s._next_itt(), immediate=True)
        struct.pack_into(">I", bhs, 20, RESERVED_TAG)
        s.send_pdu(bhs, ahs=bidi_ahs(0))
        self.assertClosed(s)

    def test_data_segment_over_mrdsl(self):
        # RFC 7143 13.12: "The transmitter (initiator or target) is
        # required to send PDUs with a data segment that does not
        # exceed MaxRecvDataSegmentLength of the receiver."
        s = self.disk()
        bhs = s._bhs(OP_NOP_OUT, FLAG_F, s._next_itt(), immediate=True)
        struct.pack_into(">I", bhs, 20, RESERVED_TAG)
        s.send_pdu(bhs, bytes(s.target_mrdsl + 4))
        self.assertClosed(s)

    def test_immediate_data_without_edtl(self):
        # The immediate data of a command with an Expected Data
        # Transfer Length of 0 was received through a stale pointer,
        # here into the freed buffer of the READ. Immediate data longer
        # than the Expected Data Transfer Length is now rejected.
        s = self.disk()
        self.assertGood(s.command(read10(0, 16), read_len=16 * BLOCK))
        self.send_cmd(s, tur(), 0, 0, data=b"\xa5" * 8192)
        self.assertClosed(s)

    def test_immediate_data_over_edtl(self):
        # tgtd sent an R2T for a negative length.
        s = self.disk()
        self.send_cmd(s, write10(1600, 1), FLAG_W, BLOCK,
                      data=bytes(2 * BLOCK))
        self.assertClosed(s)

    def test_immediate_data_over_first_burst(self):
        # RFC 7143 4.2.5.2: "It is also an error for an initiator to
        # send more unsolicited data, whether immediate or as separate
        # PDUs, than FirstBurstLength."
        s = self.disk(params=[("FirstBurstLength", "512")])
        self.send_cmd(s, write10(1600, 2), FLAG_W, 2 * BLOCK,
                      data=bytes(2 * BLOCK))
        self.assertClosed(s)

    def test_neither_w_nor_f(self):
        # RFC 7143 11.3.1: "At least one of the W and F bits MUST be
        # set to 1."
        s = self.disk()
        self.send_cmd(s, tur(), 0, 0, final=False)
        self.assertClosed(s)

    def test_edtl_without_r_or_w(self):
        # RFC 7143 11.3.1: R and W "MUST NOT both be 0 when the
        # Expected Data Transfer Length and/or Bidirectional Read
        # Expected Data Transfer Length are not 0".
        s = self.disk()
        self.send_cmd(s, tur(), 0, BLOCK)
        self.assertClosed(s)

    def test_bidi_read_length_without_r_or_w(self):
        s = self.disk()
        self.send_cmd(s, tur(), 0, 0, ahs=bidi_ahs(96))
        self.assertClosed(s)

    def test_all_immediate_data_without_f(self):
        # RFC 7143 11.3.4: "If the Expected Data Transfer Length for a
        # write and the length of the immediate data part that follows
        # the command (if any) are the same, then no more data PDUs are
        # expected to follow.  In this case, the F bit MUST be set to
        # 1."
        s = self.disk()
        self.send_cmd(s, write10(1600, 1), FLAG_W, BLOCK,
                      data=bytes(BLOCK), final=False)
        self.assertClosed(s)

    def test_bidi_without_ahs(self):
        # RFC 7143 11.3.4: "For bidirectional operations, an additional
        # header segment MUST be present in the header sequence that
        # indicates the Bidirectional Read Expected Data Transfer
        # Length."
        s = self.disk()
        self.send_cmd(s, inquiry(96), FLAG_R | FLAG_W, BLOCK,
                      data=bytes(BLOCK))
        self.assertClosed(s)

    def test_edtl_over_int(self):
        # The Expected Data Transfer Length did not fit in an int, so
        # no buffer was allocated, and INQUIRY wrote to NULL.
        s = self.disk()
        self.send_cmd(s, inquiry(96), FLAG_R, 0x80000060)
        self.assertClosed(s)

    def test_bidi_read_length_over_int(self):
        # roundup() of a Bidirectional Read Expected Data Transfer
        # Length near 0xffffffff wrapped to a small value.
        s = self.disk()
        self.send_cmd(s, inquiry(96), FLAG_R | FLAG_W, 0,
                      ahs=bidi_ahs(0xfffffffd))
        self.assertClosed(s)

    # InitiatorName and InitiatorAlias. tgtadm shows them one item per
    # line, so tgtd rejects a login when they hold a control character.

    def assertLoginRejected(self, **kw):
        s = Session(HOST, self.tgtd.port)
        self.addCleanup(s.close)
        # Initiator error (0x0200).
        with self.assertRaisesRegex(ProtocolError, r"class 2, detail 0$"):
            s.login(TARGET, **kw)

    def test_alias_shown(self):
        # An example from RFC 7143 13.7, and a non-ASCII alias.
        for alias in ("Web Server 4", "caf\u00e9"):
            with self.subTest(alias=alias):
                self.session(TARGET, alias=alias)
                out = self.tgtd.tgtadm("--op", "show", "--mode", "target")
                self.assertIn(f" alias: {alias}\n", out)

    def test_control_character_in_alias(self):
        for c in ("\x01", "\t", "\n", "\r", "\x1f", "\x7f"):
            with self.subTest(c=c):
                self.assertLoginRejected(alias=f"x{c}Target 2: y")

    def test_control_character_in_name(self):
        for c in ("\x01", "\t", "\n", "\r", "\x1f", "\x7f"):
            with self.subTest(c=c):
                self.assertLoginRejected(name=INITIATOR_NAME + c)


if __name__ == "__main__":
    unittest.main()
