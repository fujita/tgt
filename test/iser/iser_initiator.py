# SPDX-License-Identifier: GPL-2.0-only
#
# A small iSER initiator for the tests.
#
# iser_raw (iser_raw.c) holds the RDMA connection. This side builds the
# iSER header and the iSCSI PDU by hand, so a test can send PDUs that the
# Linux initiator never sends: a DataSegmentLength that does not match
# the message, a Data-Out at any offset, a write with immediate data and
# so on.
#
# Over iSER the data of a SCSI command does not go in Data-In and
# Data-Out PDUs. The target RDMA READs the data of a write from the
# initiator's buffer and RDMA WRITEs the data of a read into it
# (RFC 7145 7.3.5, 7.3.6). The buffer is the one of iser_raw; its
# address and rkey go into the iSER header.

import os
import struct
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "e2e"))

from initiator import *
from initiator import Session, Pdu, Result, Sense, encode_lun

HERE = os.path.dirname(os.path.abspath(__file__))
ISER_RAW = os.environ.get("ISER_RAW", os.path.join(HERE, "iser_raw"))

ISER_HDR_LEN = 28
ISCSI_CTRL = 0x10
ISER_WSV = 0x08
ISER_RSV = 0x04

ST_OK = 0
ST_TIMEOUT = 1
ST_DOWN = 2
ST_WC_ERROR = 3


class ConnectionDown(Exception):
    pass


class RecvTimeout(Exception):
    pass


def build():
    """Build iser_raw next to this file, if it is not there."""
    src = os.path.join(HERE, "iser_raw.c")
    if os.path.exists(ISER_RAW) and \
       os.path.getmtime(ISER_RAW) >= os.path.getmtime(src):
        return
    subprocess.run(["gcc", "-Wall", "-O2", "-o", ISER_RAW, src,
                    "-lrdmacm", "-libverbs"], check=True)


def iser_header(wstag=0, wva=0, rstag=0, rva=0, flags=None):
    if flags is None:
        flags = ISCSI_CTRL
        if wstag:
            flags |= ISER_WSV
        if rstag:
            flags |= ISER_RSV
    return struct.pack(">B3xIQIQ", flags, wstag, wva, rstag, rva)


class IserSession(Session):
    """One iSER connection, one session."""

    def __init__(self, host, port, timeout=10, early=False):
        """early: do not complete the connection; see establish()."""
        build()
        args = [ISER_RAW, host, str(port)] + (["early"] if early else [])
        self.proc = subprocess.Popen(args,
                                     stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE)
        st, _ = self._reply()
        if st != ST_OK:
            raise ConnectionDown("connect failed")
        self.timeout_ms = int(timeout * 1000)
        self.itt = 1
        self.cmdsn = 1
        self.expstatsn = 0
        self.tsih = 0
        self.isid = b"\x80\x12\x34\x57" + \
            struct.pack(">H", Session._next_isid)
        Session._next_isid += 1
        self.params = {}
        self.target_mrdsl = 8192
        self.first_burst = 65536
        self.max_burst = 262144
        self.immediate_data = False
        self.initial_r2t = True
        self.header_digest = False
        self.data_digest = False
        # The iSER header of the next PDU, set by the command helpers.
        self.next_iser_hdr = None
        info = self._request(b"I", b"")
        self.buf_addr, self.buf_rkey = struct.unpack("<QI", info)

    # Talking to iser_raw

    def _reply(self):
        hdr = self.proc.stdout.read(8)
        if len(hdr) != 8:
            raise ConnectionDown("iser_raw exited")
        st, n = struct.unpack("<II", hdr)
        data = self.proc.stdout.read(n) if st == ST_OK and n else b""
        if st == ST_WC_ERROR:
            data = n
        return st, data

    def _request(self, op, payload):
        self.proc.stdin.write(op + struct.pack("<I", len(payload)) + payload)
        self.proc.stdin.flush()
        st, data = self._reply()
        if st == ST_DOWN:
            raise ConnectionDown("connection is down")
        if st == ST_TIMEOUT:
            raise RecvTimeout("timeout")
        if st == ST_WC_ERROR:
            raise ConnectionDown(f"work completion error {data}")
        return data

    def close(self):
        if self.proc:
            try:
                self.proc.stdin.close()
            except OSError:
                pass
            self.proc.kill()
            self.proc.wait()
            self.proc = None

    def establish(self):
        """Send the RTU of a connection made with early=True.

        Until then the target side of the connection is not
        established, but messages can be sent to it.
        """
        self._request(b"E", b"")

    def send_message(self, msg):
        """Send one Send message as it is."""
        self._request(b"S", msg)

    def recv_message(self, timeout_ms=None):
        if timeout_ms is None:
            timeout_ms = self.timeout_ms
        return self._request(b"R", struct.pack("<I", timeout_ms))

    def write_buf(self, offset, data):
        step = 512 * 1024
        for i in range(0, len(data), step):
            self._request(b"W", struct.pack("<Q", offset + i) +
                          data[i:i + step])

    def read_buf(self, offset, length):
        return self._request(b"G", struct.pack("<QI", offset, length))

    def alive(self, timeout_ms=200):
        """False if the target closed the connection."""
        saved, self.timeout_ms = self.timeout_ms, timeout_ms
        try:
            self.recv_pdu()
        except RecvTimeout:
            return True
        except ConnectionDown:
            return False
        finally:
            self.timeout_ms = saved
        raise AssertionError("unexpected PDU from the target")

    # The PDU layer of Session, without padding and digests

    def send_pdu(self, bhs, data=b"", ahs=b"", pad=None, data_digest=None,
                 dlength=None, iser_hdr=None):
        """Send one PDU in one Send message.

        dlength puts another value than len(data) in DataSegmentLength.
        """
        bhs = bytearray(bhs)
        assert len(bhs) == 48 and len(ahs) % 4 == 0
        bhs[4] = len(ahs) // 4
        if dlength is None:
            dlength = len(data)
        bhs[5:8] = dlength.to_bytes(3, "big")
        if iser_hdr is None:
            iser_hdr = self.next_iser_hdr or iser_header()
        self.next_iser_hdr = None
        self.send_message(iser_hdr + bytes(bhs) + ahs + data)

    def recv_pdu(self):
        while True:
            pdu = self._recv_one_pdu()
            # tgtd sends a NOP-In every 5 seconds on an iSER connection
            # (iser_nop_work_handler). RFC 7143 11.19.1: "If the target
            # is initiating a NOP-In without wanting to receive a
            # corresponding NOP-Out, this field MUST hold the reserved
            # value 0xffffffff." Skip it.
            if pdu.opcode == OP_NOP_IN and pdu.u32(16) == RESERVED_TAG \
               and pdu.u32(20) == RESERVED_TAG:
                continue
            return pdu

    def _recv_one_pdu(self):
        msg = self.recv_message()
        if len(msg) < ISER_HDR_LEN + 48:
            raise ProtocolError(f"short message, {len(msg)} bytes")
        bhs = msg[ISER_HDR_LEN:ISER_HDR_LEN + 48]
        ahslen = bhs[4] * 4
        dlen = int.from_bytes(bhs[5:8], "big")
        rest = msg[ISER_HDR_LEN + 48:]
        if len(rest) < ahslen + dlen:
            raise ProtocolError("message shorter than the PDU")
        pdu = Pdu(bhs, rest[:ahslen], rest[ahslen:ahslen + dlen])
        if pdu.opcode == OP_REJECT:
            raise ProtocolError(f"reject, reason {bhs[2]:#x}")
        return pdu

    def login(self, target=None, discovery=False, params=None, **kw):
        offered = [("RDMAExtensions", "Yes"),
                   ("TargetRecvDataSegmentLength", "8192"),
                   ("InitiatorRecvDataSegmentLength", "262144"),
                   ("MaxOutstandingUnexpectedPDUs", "0")]
        offered += list(params or [])
        theirs = super().login(target, discovery, offered, **kw)
        self.target_mrdsl = int(theirs.get("TargetRecvDataSegmentLength",
                                           "8192"))
        return theirs

    # SCSI commands

    def send_command(self, cdb, lun=1, read_len=0, data=b"", edtl=None,
                     imm=b"", final=True, buf_offset=0):
        """Send a SCSI command PDU and return its ITT.

        The data of a write is put in the RDMA buffer at buf_offset,
        and imm is sent as immediate data. Nothing is checked, so a
        test can send any combination.
        """
        itt = self._next_itt()
        flags = ATTR_SIMPLE
        wstag = rstag = 0
        if read_len:
            flags |= FLAG_R
            rstag = self.buf_rkey
        if data or (edtl and not read_len):
            flags |= FLAG_W
            wstag = self.buf_rkey
        if final:
            flags |= FLAG_F
        if edtl is None:
            edtl = read_len or len(data)
        if data:
            self.write_buf(buf_offset, data)
        bhs = self._bhs(OP_SCSI_CMD, flags, itt)
        bhs[8:16] = encode_lun(lun)
        struct.pack_into(">I", bhs, 20, edtl)
        bhs[32:32 + len(cdb)] = cdb
        va = self.buf_addr + buf_offset
        self.send_pdu(bhs, imm,
                      iser_hdr=iser_header(wstag, va if wstag else 0,
                                           rstag, va if rstag else 0))
        return itt

    def send_data_out(self, itt, data, offset, lun=1, final=True,
                      ttt=RESERVED_TAG, datasn=0, dlength=None):
        bhs = bytearray(48)
        bhs[0] = OP_DATA_OUT
        bhs[1] = FLAG_F if final else 0
        bhs[8:16] = encode_lun(lun)
        struct.pack_into(">I", bhs, 16, itt)
        struct.pack_into(">I", bhs, 20, ttt)
        struct.pack_into(">I", bhs, 28, self.expstatsn)
        struct.pack_into(">I", bhs, 36, datasn)
        struct.pack_into(">I", bhs, 40, offset)
        self.send_pdu(bhs, data, dlength=dlength)

    def wait_response(self, itt):
        pdu = self.recv_pdu()
        if pdu.opcode != OP_SCSI_RSP:
            raise ProtocolError(f"unexpected opcode {pdu.opcode:#x}")
        if pdu.u32(16) != itt:
            raise ProtocolError("response for another ITT")
        res = Result()
        res.response = pdu.bhs[2]
        res.status = pdu.bhs[3]
        res.flags = pdu.flags & 0x1e
        res.residual = pdu.u32(44)
        if len(pdu.data) >= 2:
            slen = struct.unpack_from(">H", pdu.data)[0]
            if slen:
                res.sense = Sense(pdu.data[2:2 + slen])
        self._update_statsn(pdu)
        return res

    def command(self, cdb, lun=1, read_len=0, data=b"", edtl=None):
        """A well formed command: all the data goes with RDMA."""
        if read_len:
            self.write_buf(0, bytes(read_len))
        itt = self.send_command(cdb, lun, read_len, data, edtl)
        res = self.wait_response(itt)
        if read_len:
            n = read_len - res.residual if res.flags & RSP_U else read_len
            res.data = self.read_buf(0, n)
        return res
