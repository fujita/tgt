# SPDX-License-Identifier: GPL-2.0-only
#
# A small iSCSI initiator for the end-to-end tests.
#
# It builds the PDUs by hand (RFC 7143) so that a test can check every
# field of a reply: status, sense data, residual flags and counts, and
# the Data-In PDUs.

import socket
import struct

OP_NOP_OUT = 0x00
OP_SCSI_CMD = 0x01
OP_TMF_REQ = 0x02
OP_LOGIN_REQ = 0x03
OP_TEXT_REQ = 0x04
OP_DATA_OUT = 0x05
OP_LOGOUT_REQ = 0x06

OP_NOP_IN = 0x20
OP_SCSI_RSP = 0x21
OP_TMF_RSP = 0x22
OP_LOGIN_RSP = 0x23
OP_TEXT_RSP = 0x24
OP_DATA_IN = 0x25
OP_LOGOUT_RSP = 0x26
OP_R2T = 0x31
OP_REJECT = 0x3f

IMMEDIATE = 0x40

FLAG_F = 0x80
FLAG_R = 0x40
FLAG_W = 0x20
ATTR_SIMPLE = 0x01

# Flags in a SCSI Response and in the final Data-In PDU.
RSP_BIDI_O = 0x10
RSP_BIDI_U = 0x08
RSP_O = 0x04
RSP_U = 0x02
DATAIN_S = 0x01

STATUS_GOOD = 0x00
STATUS_CHECK_CONDITION = 0x02
STATUS_RESERVATION_CONFLICT = 0x18

TMF_ABORT_TASK = 1
TMF_LUN_RESET = 5
TMF_TARGET_WARM_RESET = 6

RESERVED_TAG = 0xffffffff

INITIATOR_NAME = "iqn.2026-12.org.tgt.test:initiator"


class ProtocolError(Exception):
    pass


def _crc32c_table():
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82f63b78 if crc & 1 else 0)
        table.append(crc)
    return table


_CRC32C_TABLE = _crc32c_table()


def crc32c(data):
    """CRC32C (RFC 7143 13.1), the value of a header or data digest."""
    crc = 0xffffffff
    for b in data:
        crc = _CRC32C_TABLE[(crc ^ b) & 0xff] ^ (crc >> 8)
    return crc ^ 0xffffffff


def digest_bytes(value):
    # The examples in RFC 7143 A.4 show the CRC of 32 bytes of zeroes,
    # 0x8a9136aa, sent as aa 36 91 8a.
    return struct.pack("<I", value)


def ext_cdb_ahs(cdb, length=None):
    """An Extended CDB AHS (11.2.2.3) for the bytes of cdb after 16.

    length overrides the AHSLength field, which is CDBLength - 15.
    """
    if length is None:
        length = len(cdb) - 15
    ahs = struct.pack(">HBB", length, 0x01, 0) + cdb[16:]
    return ahs + bytes(-len(ahs) % 4)


def bidi_ahs(read_length):
    """A Bidirectional Read Expected Data Transfer Length AHS (11.2.2.4)."""
    return struct.pack(">HBBI", 5, 0x02, 0, read_length)


def encode_keys(keys):
    return b"".join(f"{k}={v}".encode() + b"\0" for k, v in keys)


def decode_keys(data):
    keys = {}
    for item in data.split(b"\0"):
        if not item:
            continue
        k, _, v = item.decode().partition("=")
        keys[k] = v
    return keys


def encode_lun(lun):
    # Single level LUN, peripheral device addressing (SAM-5 4.7).
    assert 0 <= lun < 256
    return bytes([0, lun]) + bytes(6)


class Pdu:
    def __init__(self, bhs, ahs, data):
        self.bhs = bhs
        self.ahs = ahs
        self.data = data

    @property
    def opcode(self):
        return self.bhs[0] & 0x3f

    @property
    def flags(self):
        return self.bhs[1]

    def u32(self, offset):
        return struct.unpack_from(">I", self.bhs, offset)[0]


class Sense:
    """Fixed or descriptor format sense data."""

    def __init__(self, raw):
        self.raw = raw
        code = raw[0] & 0x7f
        if code in (0x70, 0x71):
            self.key = raw[2] & 0x0f
            self.asc = raw[12] if len(raw) > 12 else 0
            self.ascq = raw[13] if len(raw) > 13 else 0
            self.filemark = bool(raw[2] & 0x80)
            self.eom = bool(raw[2] & 0x40)
            self.ili = bool(raw[2] & 0x20)
            self.valid = bool(raw[0] & 0x80)
            self.information = struct.unpack_from(">I", raw, 3)[0]
        elif code in (0x72, 0x73):
            self.key = raw[1] & 0x0f
            self.asc = raw[2]
            self.ascq = raw[3]
            self.filemark = self.eom = self.ili = self.valid = False
            self.information = 0
        else:
            raise ProtocolError(f"unknown sense response code {code:#x}")

    def __repr__(self):
        return (f"Sense(key={self.key:#x}, asc={self.asc:#x}, "
                f"ascq={self.ascq:#x})")


class Result:
    """The outcome of one SCSI command."""

    def __init__(self):
        self.response = None
        self.status = None
        self.flags = 0
        self.residual = 0
        self.bidi_residual = 0
        self.data = b""
        self.sense = None
        self.datain_pdus = 0
        self.r2ts = 0

    @property
    def underflow(self):
        return bool(self.flags & RSP_U)

    @property
    def overflow(self):
        return bool(self.flags & RSP_O)

    def __repr__(self):
        return (f"Result(status={self.status}, flags={self.flags:#x}, "
                f"residual={self.residual}, len={len(self.data)}, "
                f"sense={self.sense})")


class Session:
    """One connection, one session."""

    _next_isid = 1

    def __init__(self, host, port, timeout=10):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.itt = 1
        self.cmdsn = 1
        self.expstatsn = 0
        self.tsih = 0
        # A different ISID for each session, so that a new login does
        # not reinstate an existing session.
        self.isid = b"\x80\x12\x34\x56" + \
            struct.pack(">H", Session._next_isid)
        Session._next_isid += 1
        self.params = {}
        # The values below are updated by login().
        self.target_mrdsl = 8192
        self.first_burst = 65536
        self.max_burst = 262144
        self.immediate_data = True
        self.initial_r2t = True
        # Digests are used after the login, if they were negotiated.
        self.header_digest = False
        self.data_digest = False

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # Low level

    def _recvn(self, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise EOFError("connection closed by the target")
            buf += chunk
        return bytes(buf)

    def send_pdu(self, bhs, data=b"", ahs=b"", pad=None, data_digest=None):
        """Send one PDU.

        pad gives the padding bytes after the data segment; they are
        zero by default. data_digest gives the value of the data
        digest instead of the CRC of the data segment and its padding.
        """
        bhs = bytearray(bhs)
        assert len(bhs) == 48 and len(ahs) % 4 == 0
        bhs[4] = len(ahs) // 4
        bhs[5:8] = len(data).to_bytes(3, "big")
        hdr = bytes(bhs) + ahs
        out = hdr
        if self.header_digest:
            out += digest_bytes(crc32c(hdr))
        if data:
            if pad is None:
                pad = bytes(-len(data) % 4)
            assert len(pad) == -len(data) % 4
            seg = data + pad
            out += seg
            if self.data_digest:
                if data_digest is None:
                    data_digest = crc32c(seg)
                out += digest_bytes(data_digest)
        self.sock.sendall(out)

    def _recv_digest(self, covered, what):
        got = self._recvn(4)
        want = digest_bytes(crc32c(covered))
        if got != want:
            raise ProtocolError(f"{what} digest {got.hex()}, "
                                f"expected {want.hex()}")

    def recv_pdu(self):
        bhs = self._recvn(48)
        ahs = self._recvn(bhs[4] * 4)
        if self.header_digest:
            self._recv_digest(bhs + ahs, "header")
        dlen = int.from_bytes(bhs[5:8], "big")
        seg = self._recvn(dlen + (-dlen % 4))
        if dlen and self.data_digest:
            self._recv_digest(seg, "data")
        # RFC 7143 11.1: "The padding bytes SHOULD be sent as 0." tgtd
        # sends 0, so check it.
        if any(seg[dlen:]):
            raise ProtocolError(f"padding {seg[dlen:].hex()} is not 0")
        pdu = Pdu(bhs, ahs, seg[:dlen])
        if pdu.opcode == OP_REJECT:
            raise ProtocolError(f"reject, reason {bhs[2]:#x}")
        return pdu

    def _next_itt(self):
        itt = self.itt
        self.itt += 1
        return itt

    def _bhs(self, opcode, flags, itt, immediate=False):
        bhs = bytearray(48)
        bhs[0] = opcode | (IMMEDIATE if immediate else 0)
        bhs[1] = flags
        struct.pack_into(">I", bhs, 16, itt)
        struct.pack_into(">I", bhs, 24, self.cmdsn)
        struct.pack_into(">I", bhs, 28, self.expstatsn)
        if not immediate:
            self.cmdsn += 1
        return bhs

    def _update_statsn(self, pdu):
        self.expstatsn = pdu.u32(24) + 1

    # Login, logout, text

    def login(self, target=None, discovery=False, params=None,
              name=INITIATOR_NAME, alias=None):
        """Log in with the given operational parameters.

        params is a list of (key, value) pairs offered by the initiator.
        """
        keys = [("InitiatorName", name)]
        if alias is not None:
            keys.append(("InitiatorAlias", alias))
        if discovery:
            keys.append(("SessionType", "Discovery"))
        else:
            keys.append(("SessionType", "Normal"))
            keys.append(("TargetName", target))
        keys.append(("AuthMethod", "None"))
        rsp = self._login_pdu(0, 1, keys)
        if (rsp.flags & 0x03) != 1:
            raise ProtocolError("target did not move to the operational stage")

        offered = [
            ("HeaderDigest", "None"),
            ("DataDigest", "None"),
            ("MaxRecvDataSegmentLength", "262144"),
        ]
        if not discovery:
            offered += [
                ("InitialR2T", "No"),
                ("ImmediateData", "Yes"),
                ("FirstBurstLength", "65536"),
                ("MaxBurstLength", "262144"),
                ("MaxOutstandingR2T", "1"),
                ("DataPDUInOrder", "Yes"),
                ("DataSequenceInOrder", "Yes"),
                ("ErrorRecoveryLevel", "0"),
            ]
        # Let the caller override an offered value.
        override = dict(params or [])
        offered = [(k, override.pop(k, v)) for k, v in offered]
        offered += list(override.items())
        mine = dict(offered)

        rsp = self._login_pdu(1, 3, offered)
        theirs = decode_keys(rsp.data)
        self.params = theirs
        self.tsih = struct.unpack_from(">H", rsp.bhs, 14)[0]

        self.target_mrdsl = int(theirs.get("MaxRecvDataSegmentLength", "8192"))
        self.header_digest = theirs.get("HeaderDigest") == "CRC32C"
        self.data_digest = theirs.get("DataDigest") == "CRC32C"
        if discovery:
            return theirs
        self.first_burst = int(theirs.get("FirstBurstLength",
                                          mine["FirstBurstLength"]))
        self.max_burst = int(theirs.get("MaxBurstLength",
                                        mine["MaxBurstLength"]))
        self.immediate_data = theirs.get("ImmediateData",
                                         mine["ImmediateData"]) == "Yes"
        self.initial_r2t = theirs.get("InitialR2T",
                                      mine["InitialR2T"]) == "Yes"
        return theirs

    def _login_pdu(self, csg, nsg, keys):
        itt = self._next_itt()
        bhs = bytearray(48)
        bhs[0] = OP_LOGIN_REQ | IMMEDIATE
        bhs[1] = 0x80 | (csg << 2) | nsg
        bhs[8:14] = self.isid
        struct.pack_into(">H", bhs, 14, self.tsih)
        struct.pack_into(">I", bhs, 16, itt)
        struct.pack_into(">I", bhs, 24, self.cmdsn)
        struct.pack_into(">I", bhs, 28, self.expstatsn)
        self.send_pdu(bhs, encode_keys(keys))
        rsp = self.recv_pdu()
        if rsp.opcode != OP_LOGIN_RSP:
            raise ProtocolError(f"unexpected opcode {rsp.opcode:#x}")
        if rsp.bhs[36] != 0:
            raise ProtocolError(
                f"login failed: class {rsp.bhs[36]}, detail {rsp.bhs[37]}")
        self._update_statsn(rsp)
        return rsp

    def logout(self, reason=0):
        itt = self._next_itt()
        bhs = self._bhs(OP_LOGOUT_REQ, 0x80 | reason, itt, immediate=True)
        self.send_pdu(bhs)
        rsp = self.recv_pdu()
        if rsp.opcode != OP_LOGOUT_RSP:
            raise ProtocolError(f"unexpected opcode {rsp.opcode:#x}")
        self._update_statsn(rsp)
        return rsp.bhs[2]

    def text(self, keys):
        itt = self._next_itt()
        bhs = self._bhs(OP_TEXT_REQ, FLAG_F, itt, immediate=True)
        struct.pack_into(">I", bhs, 20, RESERVED_TAG)
        self.send_pdu(bhs, encode_keys(keys))
        rsp = self.recv_pdu()
        if rsp.opcode != OP_TEXT_RSP:
            raise ProtocolError(f"unexpected opcode {rsp.opcode:#x}")
        self._update_statsn(rsp)
        return rsp.data

    def nop(self, data=b""):
        itt = self._next_itt()
        bhs = self._bhs(OP_NOP_OUT, FLAG_F, itt, immediate=True)
        bhs[8:16] = encode_lun(0)
        struct.pack_into(">I", bhs, 20, RESERVED_TAG)
        self.send_pdu(bhs, data)
        rsp = self.recv_pdu()
        if rsp.opcode != OP_NOP_IN:
            raise ProtocolError(f"unexpected opcode {rsp.opcode:#x}")
        if rsp.u32(16) != itt:
            raise ProtocolError("NOP-In with a wrong ITT")
        self._update_statsn(rsp)
        return rsp.data

    def tmf(self, function, lun=0, rtt=RESERVED_TAG):
        itt = self._next_itt()
        bhs = self._bhs(OP_TMF_REQ, 0x80 | function, itt, immediate=True)
        bhs[8:16] = encode_lun(lun)
        struct.pack_into(">I", bhs, 20, rtt)
        self.send_pdu(bhs)
        rsp = self.recv_pdu()
        if rsp.opcode != OP_TMF_RSP:
            raise ProtocolError(f"unexpected opcode {rsp.opcode:#x}")
        self._update_statsn(rsp)
        return rsp.bhs[2]

    # SCSI commands

    def command(self, cdb, lun=1, read_len=0, data=b"", edtl=None):
        """Send one SCSI command and wait for it to complete.

        read_len is the Expected Data Transfer Length of a read.
        data is the data of a write. edtl overrides the Expected Data
        Transfer Length of a write, so that it can differ from len(data).
        """
        assert len(cdb) <= 16
        assert not (read_len and data)
        itt = self._next_itt()

        flags = ATTR_SIMPLE
        if read_len:
            flags |= FLAG_R
            length = read_len
        elif data:
            flags |= FLAG_W
            length = len(data) if edtl is None else edtl
        else:
            length = 0

        imm = b""
        unsol = b""
        if data:
            limit = min(len(data), length, self.first_burst)
            if self.immediate_data:
                imm = data[:min(limit, self.target_mrdsl)]
            if not self.initial_r2t:
                unsol = data[len(imm):limit]
        if not unsol:
            flags |= FLAG_F

        bhs = self._bhs(OP_SCSI_CMD, flags, itt)
        bhs[8:16] = encode_lun(lun)
        struct.pack_into(">I", bhs, 20, length)
        bhs[32:32 + len(cdb)] = cdb
        self.send_pdu(bhs, imm)

        if unsol:
            self._send_data_out(itt, lun, RESERVED_TAG, data, len(imm),
                                len(unsol))
        return self._wait(itt, lun, data)

    def _send_data_out(self, itt, lun, ttt, data, offset, length):
        datasn = 0
        end = offset + length
        while offset < end:
            n = min(end - offset, self.target_mrdsl)
            bhs = bytearray(48)
            bhs[0] = OP_DATA_OUT
            bhs[1] = FLAG_F if offset + n == end else 0
            bhs[8:16] = encode_lun(lun)
            struct.pack_into(">I", bhs, 16, itt)
            struct.pack_into(">I", bhs, 20, ttt)
            struct.pack_into(">I", bhs, 28, self.expstatsn)
            struct.pack_into(">I", bhs, 36, datasn)
            struct.pack_into(">I", bhs, 40, offset)
            self.send_pdu(bhs, data[offset:offset + n])
            offset += n
            datasn += 1

    def _wait(self, itt, lun, data):
        res = Result()
        buf = bytearray()
        datasn = 0
        while True:
            pdu = self.recv_pdu()
            if pdu.u32(16) != itt:
                raise ProtocolError(
                    f"reply for ITT {pdu.u32(16):#x}, expected {itt:#x}")
            if pdu.opcode == OP_DATA_IN:
                if pdu.u32(36) != datasn:
                    raise ProtocolError(f"DataSN {pdu.u32(36)}, "
                                        f"expected {datasn}")
                if pdu.u32(40) != len(buf):
                    raise ProtocolError(f"Data-In offset {pdu.u32(40)}, "
                                        f"expected {len(buf)}")
                datasn += 1
                buf += pdu.data
                res.datain_pdus += 1
                if pdu.flags & DATAIN_S:
                    res.response = 0
                    res.status = pdu.bhs[3]
                    res.flags = pdu.flags & 0x06
                    res.residual = pdu.u32(44)
                    self._update_statsn(pdu)
                    break
            elif pdu.opcode == OP_R2T:
                res.r2ts += 1
                self._send_data_out(itt, lun, pdu.u32(20), data, pdu.u32(40),
                                    pdu.u32(44))
            elif pdu.opcode == OP_SCSI_RSP:
                res.response = pdu.bhs[2]
                res.status = pdu.bhs[3]
                res.flags = pdu.flags & 0x1e
                res.bidi_residual = pdu.u32(40)
                res.residual = pdu.u32(44)
                if len(pdu.data) >= 2:
                    slen = struct.unpack_from(">H", pdu.data)[0]
                    if slen:
                        res.sense = Sense(pdu.data[2:2 + slen])
                self._update_statsn(pdu)
                break
            else:
                raise ProtocolError(f"unexpected opcode {pdu.opcode:#x}")
        res.data = bytes(buf)
        return res
