"""
This file contains enums and dataclasses for the DVM RTP network protocol

Everything here is pulled from:
https://github.com/DVMProject/dvmhost/blob/r06a02_dev/src/common/network/RTPFNEHeader.h
"""

from dataclasses import dataclass
from enum import IntEnum

import struct
import zlib

#
#   Constants
#

class FneConstants:
    """
    Class containing constants for the FNE network protocol

    Pulled from https://github.com/DVMProject/fnecore/blob/master/Constants.cs
    """
    DVM_PROTO_VERSION = 0x02            # Current DVM proto version

    RTP_HEADER_LEN_BYTES = 12
    RTP_EXT_HEADER_LEN_BYTES = 4
    RTP_FNE_HEADER_LEN_BYTES = 16
    RTP_FNE_HEADER_EXT_LENGTH_WORDS = 4  # RtpFNEHeaderExtLength, in 32-bit units
    RTP_GENERIC_CLOCK_RATE = 8000

    FNE_FRAME_PREFIX_LEN = RTP_HEADER_LEN_BYTES + RTP_EXT_HEADER_LEN_BYTES + RTP_FNE_HEADER_LEN_BYTES

    RTP_CALL_END_SEQ = 65535

    DVM_RTP_PAYLOAD_TYPE = 0x56
    DVM_FRAME_START = 0xFE

    DMR_PACKET_LENGTH = 55
    P25_LDU1_PACKET_LENGTH = 193
    P25_LDU2_PACKET_LENGTH = 181
    P25_TSDU_PACKET_LENGTH = 69
    P25_TDULC_PACKET_LENGTH = 78
    NXDN_PACKET_LENGTH = 70
    ANALOG_PACKET_LENGTH = 344

    HA_PARAMS_ENTRY_LENGTH = 20

    MAX_RETRY_BEFORE_RECONNECT = 4
    MAX_RETRY_HA_RECONNECT = 2
    
    KEY_UPDATE_STATUS_BUSY = 0x01

class FneNetFunction(IntEnum):
    """
    Valid FNE RTP Frame Functions
    """
    ILLEGAL = 0xFF              # Illegal Function

    PROTOCOL = 0x00             # Digital Protocol Function

    MASTER = 0x01               # Network Master Function

    RPTL = 0x60                 # Repeater Login
    RPTK = 0x61                 # Repeater Authorisation
    RPTC = 0x62                 # Repeater Configuration

    RPT_DISC = 0x70             # Repeater Disconnect
    MST_DISC = 0x71             # Master Disconnect

    PING = 0x74                 # Ping
    PONG = 0x75                 # Pong

    GRANT_REL = 0x79            # Grant Release
    GRANT_REQ = 0x7A            # Grant Request
    INCALL_CTRL = 0x7B          # In-Call Control
    KEY_REQ = 0x7C              # Encryption Key TEK Request
    KEY_RSP = 0x7D              # Encryption Key TEK Response

    ACK = 0x7E                  # Packet Acknowledge
    NAK = 0x7F                  # Packet Negative Acknowledge

    KEY_KEK_REQ = 0x80          # Encryption Key LLA/UKEK Request
    KEY_KEK_RSP = 0x81          # Encryption Key LLA/UKEK Response

    SUBSCRIBER_OP = 0x84        # Subscriber Operation Query Function
    RADIO_ALIAS_SYNC = 0x85     # Radio Alias List Sync

    KEYS_INVENTORY = 0x8E       # Encryption Key Container Inventory
    KEYS_UPDATE = 0x8F          # Encryption Key Container Update

    TRANSFER = 0x90             # Network Transfer Function

    ANNOUNCE = 0x91             # Network Announce Function
    
    REPL = 0x92                 # FNE Replication Function
    NET_TREE = 0x93             # FNE Network Tree Function

class FneNetSubFunction(IntEnum):
    """
    Valid FNE RTP Frame Subfunctions
    """
    NOP = 0xFF                              # No Operation Sub-Function

    PROTOCOL_SUBFUNC_DMR = 0x00             # DMR
    PROTOCOL_SUBFUNC_P25 = 0x01             # P25
    PROTOCOL_SUBFUNC_NXDN = 0x02            # NXDN
    PROTOCOL_SUBFUNC_P25_P2 = 0x03          # P25 Phase 2
    PROTOCOL_SUBFUNC_ANALOG = 0x0F          # Analog

    MASTER_SUBFUNC_WL_RID = 0x00            # Whitelist RIDs
    MASTER_SUBFUNC_BL_RID = 0x01            # Blacklist RIDs
    MASTER_SUBFUNC_ACTIVE_TGS = 0x02        # Active TGIDs
    MASTER_SUBFUNC_DEACTIVE_TGS = 0x03      # Deactive TGIDs
    MASTER_SUBFUNC_TG_ADMIT = 0x04          # Talkgroup RID Admission Lists
    MASTER_HA_PARAMS = 0xA3                 # HA Parameters

    KEYS_UPDATE_STATUS = 0x04               # Key Update Status Response

    TRANSFER_SUBFUNC_ACTIVITY = 0x01        # Activity Log Transfer
    TRANSFER_SUBFUNC_DIAG = 0x02            # Diagnostic Log Transfer
    TRANSFER_SUBFUNC_STATUS = 0x03          # Status Transfer
    TRANSFER_SUBFUNC_PATCH_STATUS = 0x04    # Console Patch Status Transfer

    SUBSCRIBER_OP_OPERATION = 0x00          # Subscriber Operation Result Query
    SUBSCRIBER_OP_P25_STATUS = 0x01         # P25 Subscriber Status Query
    SUBSCRIBER_OP_START = 0x02              # Start Subscriber Operation
    SUBSCRIBER_OP_PROXY_REQUEST = 0x03      # Proxied Subscriber Operation Result Query
    SUBSCRIBER_OP_PROXY_RESPONSE = 0x04     # Proxied Subscriber Operation Result Response

    ANNC_SUBFUNC_GRP_AFFIL = 0x00           # Announce Group Affiliation
    ANNC_SUBFUNC_UNIT_REG = 0x01            # Announce Unit Registration
    ANNC_SUBFUNC_UNIT_DEREG = 0x02          # Announce Unit Deregistration
    ANNC_SUBFUNC_GRP_UNAFFIL = 0x03         # Announce Group Affiliation Removal
    ANNC_SUBFUNC_AFFILS = 0x90              # Update All Affiliations
    ANNC_SUBFUNC_UNIT_REGS = 0x91           # Update All Unit Registrations
    ANNC_SUBFUNC_SITE_VC = 0x9A             # Announce Site VCs

    REPL_TALKGROUP_LIST = 0x00              # FNE Replication Talkgroup Transfer
    REPL_RID_LIST = 0x01                    # FNE Replication Radio ID Transfer
    REPL_PEER_LIST = 0x02                   # FNE Replication Peer List Transfer
    REPL_RID_ALIAS_LIST = 0x03              # FNE Replication Radio Alias Transfer

    REPL_ACT_PEER_LIST = 0xA2               # FNE Replication Active Peer List Transfer
    REPL_HA_PARAMS = 0xA3                   # FNE Replication HA Parameters
    REPL_PATCH_STATUS = 0xA4                # FNE Replication Patch Status Transfer

    NET_TREE_LIST = 0x00                    # FNE Network Tree List
    NET_TREE_DISC = 0x01                    # FNE Network Tree Disconnect

class FneNetInCallControl(IntEnum):
    """
    Network In-Call Control Data Types
    """
    NOP = 0xFF                              # No Operation Sub-Function

    BUSY_DENY = 0x00                        # Busy Deny
    REJECT_TRAFFIC = 0x01                   # Reject Active Traffic

    DMR_RC_CEASE_TRANSMIT = 0xD2            # DMR Reverse Channel: Cease Transmission
    DMR_RC_REQUEST_CEASE_TRANSMIT = 0xD3    # DMR Reverse Channel: Request Cease Transmission
    DMR_RC_MAXIMUM_POWER = 0xD4             # DMR Reverse Channel: Maximum Power
    DMR_RC_MINIMUM_POWER = 0xD5             # DMR Reverse Channel: Minimum Power
    DMR_RC_POWER_INCREASE_ONE_STEP = 0xD6   # DMR Reverse Channel: Increase Power One Step
    DMR_RC_POWER_DECREASE_ONE_STEP = 0xD7   # DMR Reverse Channel: Decrease Power One Step


#
#   Error Classes
#

class FneError(Exception):
    """Base class for FNE peer-link client errors."""

class FneNoResponseError(FneError):
    """No response received before timeout/retries exhausted.

    This is ambiguous by protocol design: it can mean a wrong peer ID, wrong
    peer password, wrong remote access password, a peer not authorized for
    key requests, remote access disabled on the FNE, or simple packet loss/
    unreachable host. The FNE gives no NAK for any of these cases.
    """

class FneProtocolError(FneError):
    """A response was received but could not be parsed/reassembled."""

class FneUpdateBusyError(FneError):
    """The FNE already has an active KeyUpdate for this peer."""


#
#   Data Structures
#

@dataclass
class FneNetFrame:
    """Class representing an FNE RTP frame"""
    function: FneNetFunction
    sub_function: FneNetSubFunction
    stream_id: int
    peer_id: int
    message: bytes

    def message_length(self) -> int:
        """
        Length of the message bytes
        """
        return len(self.message)


#
#   Interface Classes
#

class FnePacketBuffer:
    """
    Class for encoding and decoding FNE packet buffer fragments
    """

    # Constants
    FRAG_HEADER_SIZE = 10
    FRAG_BLOCK_SIZE = 534
    FRAG_SIZE = FRAG_HEADER_SIZE + FRAG_BLOCK_SIZE
    EXTENDED_FRAG_HEADER_SIZE = 12
    EXTENDED_FRAG_BLOCK_SIZE = FRAG_SIZE - EXTENDED_FRAG_HEADER_SIZE
    MAX_PACKET_SIZE = 8192 * 1024
    MAX_BLOCK_COUNT = 256
    MAX_EXTENDED_BLOCK_COUNT = 65535
    MAX_256_COMPRESSED_SIZE = MAX_BLOCK_COUNT * FRAG_BLOCK_SIZE

    def __init__(self) -> None:
        """
        Instantiate a new FnePacketBuffer
        """
        self._fragments: dict[int, bytes] = {}
        self._size: int | None = None
        self._compressed_size: int | None = None
        self._block_count: int | None = None
        self._extended: bool | None = None

    def reset_decoder(self):
        """
        Reset the decoder state and drop all loaded fragments
        """
        self._fragments = {}
        self._size = None
        self._compressed_size = None
        self._block_count = None
        self._extended = None
    
    def decode_fragment(self, fragment: bytes) -> bytes | None:
        """
        Add a fragment to the received buffer, and return a complete message if all fragments have been received

        Args:
            data (bytes): the next packet fragment bytes

        Returns:
            bytes | None: a full bytes object of the decoded message, or None if the message is not complete yet
        """

        if len(fragment) != self.FRAG_SIZE:
            raise FneProtocolError("invalid PacketBuffer fragment size")

        size, compressed_size = struct.unpack_from(">II", fragment, 0)
        extended = compressed_size > self.MAX_256_COMPRESSED_SIZE
        if extended:
            block_id, last_block = struct.unpack_from(">HH", fragment, 8)
            header_size = self.EXTENDED_FRAG_HEADER_SIZE
            block_size = self.EXTENDED_FRAG_BLOCK_SIZE
            max_block_count = self.MAX_EXTENDED_BLOCK_COUNT
        else:
            block_id, last_block = fragment[8], fragment[9]
            header_size = self.FRAG_HEADER_SIZE
            block_size = self.FRAG_BLOCK_SIZE
            max_block_count = self.MAX_BLOCK_COUNT

        block_count = last_block + 1
        if block_id >= block_count or block_count > max_block_count:
            raise FneProtocolError("invalid PacketBuffer block number")

        if extended:
            expected_blocks = (compressed_size + block_size - 1) // block_size
            if (size == 0 or size > self.MAX_PACKET_SIZE or
                    compressed_size > self.MAX_PACKET_SIZE or expected_blocks != block_count):
                raise FneProtocolError("invalid extended PacketBuffer metadata")
        elif block_id != 0 and (size != 0 or compressed_size != 0):
            raise FneProtocolError("invalid legacy PacketBuffer metadata")

        if self._extended is not None:
            if self._extended != extended or self._block_count != block_count:
                raise FneProtocolError("inconsistent PacketBuffer fragment metadata")
            if extended and (self._size != size or self._compressed_size != compressed_size):
                raise FneProtocolError("inconsistent extended PacketBuffer size metadata")

        if block_id == 0:
            expected_blocks = (compressed_size + block_size - 1) // block_size
            if (size == 0 or compressed_size == 0 or size > self.MAX_PACKET_SIZE or
                    compressed_size > self.MAX_PACKET_SIZE or expected_blocks != block_count):
                raise FneProtocolError("invalid PacketBuffer size metadata")

        self._extended = extended
        self._block_count = block_count
        if block_id == 0 or extended:
            self._size = size
            self._compressed_size = compressed_size

        # Match native behavior by ignoring duplicate blocks.
        if block_id in self._fragments:
            return None
        self._fragments[block_id] = fragment[header_size:header_size + block_size]

        if self._block_count is None or len(self._fragments) != self._block_count:
            return None
        if self._size is None or self._compressed_size is None:
            return None

        compressed = bytearray()
        for i in range(self._block_count):
            block = self._fragments.get(i)
            if block is None:
                return None
            remaining = self._compressed_size - len(compressed)
            compressed += block[:max(0, min(block_size, remaining))]

        if len(compressed) != self._compressed_size:
            raise FneProtocolError("compressed key container length mismatch")

        try:
            decompressed = zlib.decompress(bytes(compressed))
        except zlib.error as exc:
            raise FneProtocolError(f"failed to decompress key container payload: {exc}") from exc

        if len(decompressed) != self._size:
            raise FneProtocolError("decompressed key container length mismatch")

        return decompressed

    def encode(self, data: bytes) -> list[bytes]:
        """
        Zlib-compress and fragment data into PacketBuffer wire fragments

        Args:
            data (bytes): the full message to encode into fragments

        Returns:
            list[bytes]: a list of packet fragments
        """

        if not data:
            raise ValueError("PacketBuffer data cannot be empty")
        if len(data) > self.MAX_PACKET_SIZE:
            raise ValueError("PacketBuffer data exceeds the maximum supported size")

        compressed = zlib.compress(data, level=9)
        compressed_len = len(compressed)
        if compressed_len == 0 or compressed_len > self.MAX_PACKET_SIZE:
            raise ValueError("compressed PacketBuffer data exceeds the maximum supported size")

        extended = compressed_len > self.MAX_256_COMPRESSED_SIZE
        header_size = self.EXTENDED_FRAG_HEADER_SIZE if extended else self.FRAG_HEADER_SIZE
        block_size = self.EXTENDED_FRAG_BLOCK_SIZE if extended else self.FRAG_BLOCK_SIZE
        max_block_count = self.MAX_EXTENDED_BLOCK_COUNT if extended else self.MAX_BLOCK_COUNT
        block_count = (compressed_len + block_size - 1) // block_size
        if block_count == 0 or block_count > max_block_count:
            raise ValueError("PacketBuffer data requires too many fragments")

        fragments = []
        offset = 0
        for i in range(block_count):
            frag = bytearray(self.FRAG_SIZE)
            if i == 0 or extended:
                struct.pack_into(">I", frag, 0, len(data))
                struct.pack_into(">I", frag, 4, compressed_len)
            if extended:
                struct.pack_into(">H", frag, 8, i)
                struct.pack_into(">H", frag, 10, block_count - 1)
            else:
                frag[8] = i
                frag[9] = block_count - 1

            block = compressed[offset:offset + block_size]
            frag[header_size:header_size + len(block)] = block

            fragments.append(bytes(frag))
            offset += block_size

        return fragments