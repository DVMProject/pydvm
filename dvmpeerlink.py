from __future__ import annotations

import hashlib
import logging
import os
import secrets
import socket
import struct
import time

from .fnenetproto import *

_KEY_UPDATE_STATUS_BUSY = 0x01

_AUTH_PAYLOAD_LEN = 80

_DEFAULT_TIMEOUT = 1.0
_DEFAULT_RETRIES = 3
_DEFAULT_PACE_MS = 60

def _crc16_ccitt_false(data: bytes) -> int:
    """Port of EDAC/CRC.cs CreateCRC16 (poly 0x1021, init 0xFFFF, MSB-first, no reflect/xorout)."""
    crc = 0xFFFF
    for byte in data:
        for bit_index in range(8):
            bit1 = (byte >> (7 - bit_index)) & 1
            bit2 = (crc >> 15) & 1
            crc = (crc << 1) & 0xFFFF
            if bit1 ^ bit2:
                crc ^= 0x1021
    return crc & 0xFFFF

def _encode_frame(frame: FneNetFrame, ssrc: int, pkt_seq: int,) -> bytes:
    """
    Encode a full RTP + RTP-extension + FNE-header + payload frame into a bytes object

    Args:
        frame (FneNetFrame): the net frame data to encode
        ssrc (int): synchronization source identifier, unique source identifier for the current stream
        pkt_seq (int): the sequence number for the current frame

    Returns:
        bytes: the raw bytes for the assembled RTP frame
    """

    buf = bytearray(FneConstants.FNE_FRAME_PREFIX_LEN + frame.message_length())

    # RTP header (12 bytes): version=2, no padding, extension present, cc=0
    buf[0] = (2 << 6) | 0x10
    buf[1] = FneConstants.DVM_RTP_PAYLOAD_TYPE & 0x7F
    struct.pack_into(">H", buf, 2, pkt_seq & 0xFFFF)
    struct.pack_into(">I", buf, 4, int(time.monotonic_ns() // 1000) & 0xFFFFFFFF)  # timestamp, not validated by FNE
    struct.pack_into(">I", buf, 8, ssrc & 0xFFFFFFFF)

    # RTP extension header (4 bytes)
    struct.pack_into(">H", buf, 12, FneConstants.DVM_FRAME_START)
    struct.pack_into(">H", buf, 14, FneConstants.RTP_FNE_HEADER_EXT_LENGTH_WORDS)

    # FNE header (16 bytes)
    crc = _crc16_ccitt_false(frame.message)
    struct.pack_into(">H", buf, 16, crc)
    buf[18] = frame.function & 0xFF
    buf[19] = frame.sub_function & 0xFF
    struct.pack_into(">I", buf, 20, frame.stream_id & 0xFFFFFFFF)
    struct.pack_into(">I", buf, 24, frame.peer_id & 0xFFFFFFFF)
    struct.pack_into(">I", buf, 28, frame.message_length() & 0xFFFFFFFF)

    buf[FneConstants.FNE_FRAME_PREFIX_LEN:] = frame.message
    return bytes(buf)

def _parse_frame(data: bytes) -> FneNetFrame:
    """
    Parse received bytes into a Network Frame

    Args:
        data (bytes): the raw bytes to parse

    Returns:
        FneNetFrame the decoded network frame
    """

    # Validate length
    if len(data) < FneConstants.FNE_FRAME_PREFIX_LEN:
        raise FneProtocolError("Frame smaller than PREFIX_LEN, invalid data")

    # Validate protocol version
    proto_version = (data[0] >> 6) & 0x03
    if proto_version != FneConstants.DVM_PROTO_VERSION:
        raise FneProtocolError(f"Invalid protocol version detected: 0x{proto_version:02X}")

    # Validate extension
    extension = bool(data[0] & 0x10)
    if not extension:
        raise FneProtocolError("Frame did not have extension flag set")

    # Validate this is an RTP payload
    payload_type = data[1] & 0x7F
    if payload_type not in (FneConstants.DVM_RTP_PAYLOAD_TYPE, FneConstants.DVM_RTP_PAYLOAD_TYPE + 1):
        raise FneProtocolError(f"Unsupported payload type 0x{payload_type:02X}")

    # Validate extended payload type
    ext_payload_type = struct.unpack_from(">H", data, 12)[0]
    if ext_payload_type != FneConstants.DVM_FRAME_START:
        raise FneProtocolError(f"Unsupported extension payload type 0x{ext_payload_type:02X}")

    # Validate extended payload length
    ext_payload_length = struct.unpack_from(">H", data, 14)[0]
    if ext_payload_length != FneConstants.RTP_FNE_HEADER_EXT_LENGTH_WORDS:
        raise FneProtocolError(f"Invalid extension payload length f{ext_payload_length}")

    # Try to parse the function byte into an enum
    function = None
    try:
        function = FneNetFunction(data[18])
    except (ValueError, TypeError):
        raise FneProtocolError(f"Invalid net function 0x{data[18]:02X}")
    
    # Same for sub-function
    sub_function = None
    try:
        sub_function = FneNetSubFunction(data[19])
    except (ValueError, TypeError):
        raise FneProtocolError(f"Invalid net sub-function 0x{data[19]:02X}")

    # Parse stream ID, peer ID, and message length
    stream_id = struct.unpack_from(">I", data, 20)[0]
    peer_id = struct.unpack_from(">I", data, 24)[0]
    message_length = struct.unpack_from(">I", data, 28)[0]

    # Get the message data
    message = data[FneConstants.FNE_FRAME_PREFIX_LEN:FneConstants.FNE_FRAME_PREFIX_LEN + message_length]

    # Validate we got what we expected
    if len(message) != message_length:
        raise FneProtocolError(f"Did not get expected message byte count ({len(message)} != {message_length})")

    # Perform CRC16 & CCIT validation on the message
    if _crc16_ccitt_false(message) != struct.unpack_from(">H", data, 16)[0]:
        raise FneProtocolError("Received message did not pass CRC16/CCIT validation")

    return FneNetFrame(
        function = FneNetFunction(function),
        sub_function = FneNetSubFunction(sub_function),
        stream_id = stream_id,
        peer_id = peer_id,
        message = message
    )

def _sha256_salted(salt: bytes, password: str) -> bytes:
    return hashlib.sha256(salt + password.encode("ascii")).digest()

def _build_auth_payload(peer_password: str, remote_access_password: str) -> bytes:
    """Build the 80-byte dual-SHA256 auth payload shared by KEYS_INVENTORY and KEYS_UPDATE phase 1."""
    buf = bytearray(_AUTH_PAYLOAD_LEN)

    peer_salt = os.urandom(4)
    remote_salt = os.urandom(4)

    peer_hash = _sha256_salted(peer_salt, peer_password)
    remote_hash = _sha256_salted(remote_salt, remote_access_password)

    buf[8:40] = peer_hash
    buf[40:44] = peer_salt
    buf[44:76] = remote_hash
    buf[76:80] = remote_salt

    return bytes(buf)

class FnePeerClient:
    """Short-lived UDP client for FNE KEYS_INVENTORY / KEYS_UPDATE requests.

    No RPTL/RPTK/RPTC login is performed - these opcodes are handled by the
    FNE without an established peer connection.
    """

    def __init__(
            self,
            host: str,
            master_port: int, 
            peer_id: int,
            peer_password: str,
            timeout: float = _DEFAULT_TIMEOUT,
            retries: int = _DEFAULT_RETRIES) -> None:
        """
        Instantiate a new FnePeerClient

        Args:
            host (str): the address of the FNE master
            master_port (int): the FNE master's port
            peer_id (int): peer ID to use to login to the FNE
            peer_password (str): peer password for FNE login
            timeout (float, optional): timeout for FNE communication in seconds. Defaults to 1.0.
            retries (int, optional): number of retries . Defaults to 3.

        Raises:
            FneNoResponseError: _description_
            ValueError: _description_
            FneUpdateBusyError: _description_
            TimeoutError: _description_

        Returns:
            _type_: _description_
        """
        # Store
        self.host = host
        self.master_port = master_port
        self.metadata_port = master_port + 1
        self.peer_id = peer_id
        self.peer_password = peer_password
        self.timeout = timeout
        self.retries = max(1, retries)

        self.logger = logging.getLogger(__name__)

    def _send_and_wait(self, sock: socket.socket, frame: bytes, expect_function: FneNetFunction,
                        expect_stream_id: int) -> list[bytes]:
        """Send one frame, then collect all response frames matching function+stream_id until
        a gap of `timeout` seconds passes with no more data (server has no explicit "end" marker
        beyond the PacketBuffer's own block-count bookkeeping, so idle-timeout is used to notice
        state changes; primarily the caller drives reassembly and stops once complete)."""
        sock.sendto(frame, (self.host, self.metadata_port))

        messages: list[bytes] = []
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            remaining = deadline - time.monotonic()
            sock.settimeout(max(0.0, remaining))
            try:
                data, _addr = sock.recvfrom(65535)
            except TimeoutError:
                break

            parsed_frame = _parse_frame(data)
            if frame is None:
                continue
            if parsed_frame.function != expect_function or parsed_frame.stream_id != expect_stream_id or parsed_frame.peer_id != self.peer_id:
                continue

            messages.append(parsed_frame.message)
            deadline = time.monotonic() + self.timeout  # reset idle window on new data

        return messages

    @property
    def keys(self) -> Keys:
        """Accesses the keys subsystem of the FNE Peer Client class"""
        return self.Keys(self)

    class Keys:
        """
        Keys subsytem, capable of interfacing with key containers loaded on the FNE
        """

        def __init__(self, parent: FnePeerClient):
            self._parent = parent


        def getEkcBytes(self, remote_access_password: str) -> bytes:
            """Request the FNE's raw EKC key container bytes (NET_FUNC_KEYS_INVENTORY).

            Raises FneNoResponseError if nothing comes back (ambiguous: wrong
            credentials, ACL denial, remote access disabled, or unreachable FNE).
            """
            auth_payload = _build_auth_payload(self._parent.peer_password, remote_access_password)

            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                for _attempt in range(self._parent.retries):
                    # Generate a random stream ID
                    stream_id = secrets.randbits(32)

                    # Build the frame
                    frame = FneNetFrame(
                        function = FneNetFunction.KEYS_INVENTORY,
                        sub_function = FneNetSubFunction.NOP,
                        stream_id = stream_id,
                        peer_id = self._parent.peer_id,
                        message = auth_payload
                    )

                    # Encode
                    encoded = _encode_frame(frame, self._parent.peer_id, FneConstants.RTP_CALL_END_SEQ)

                    # Send and get any message fragments back
                    fragments = self._parent._send_and_wait(sock, encoded, FneNetFunction.KEYS_INVENTORY, stream_id)
                    if not fragments:
                        continue

                    packet_buffer = FnePacketBuffer()
                    for fragment in fragments:
                        result = packet_buffer.decode_fragment(fragment)
                        if result is not None:
                            return result

            raise FneNoResponseError(
                "no response from FNE for key inventory request - check peer ID/peer password/"
                "remote access password, peer ACL (canRequestKeys), or that remote key access is enabled"
            )

        def pushEkcBytes(self, peer_password: str, remote_access_password: str, key_container: bytes,
                        pace_ms: int = _DEFAULT_PACE_MS) -> None:
            """Push raw EKC key container bytes to the FNE (NET_FUNC_KEYS_UPDATE).

            The FNE sends no confirmation on success (it silently writes the file
            and reloads its crypto lookup) - callers should follow up with
            key_inventory() to verify the update actually took effect.

            Raises FneNoResponseError if the phase-1 auth frame gets no response
            at all within timeout/retries (same ambiguity as key_inventory - the
            FNE gives no NAK for bad credentials/ACL denial either).
            """
            if not key_container:
                raise ValueError("key_container cannot be empty")

            auth_payload = _build_auth_payload(peer_password, remote_access_password)

            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                stream_id = None
                for _attempt in range(self._parent.retries):
                    stream_id = secrets.randbits(32)

                    frame = FneNetFrame(
                        function = FneNetFunction.KEYS_UPDATE,
                        sub_function = FneNetSubFunction.NOP,
                        stream_id = stream_id,
                        peer_id = self._parent.peer_id,
                        message = auth_payload
                    )

                    encoded = _encode_frame(frame, self._parent.peer_id, FneConstants.RTP_CALL_END_SEQ)

                    sock.sendto(encoded, (self._parent.host, self._parent.metadata_port))

                    # Current FNEs may return a short status for a rejected overlap;
                    # older FNEs remain silent, so timeout here is intentionally non-fatal.
                    deadline = time.monotonic() + min(self._parent.timeout, 0.25)
                    while time.monotonic() < deadline:
                        sock.settimeout(max(0.0, deadline - time.monotonic()))
                        try:
                            data, _addr = sock.recvfrom(65535)
                        except TimeoutError:
                            break
                        parsed_frame = _parse_frame(data)
                        if parsed_frame is None:
                            continue

                        if (parsed_frame.function == FneNetFunction.KEYS_UPDATE and
                                parsed_frame.sub_function == FneNetSubFunction.KEYS_UPDATE_STATUS and
                                parsed_frame.stream_id == stream_id and parsed_frame.peer_id == self._parent.peer_id and
                                parsed_frame.message and parsed_frame.message[0] == _KEY_UPDATE_STATUS_BUSY):
                            raise FneUpdateBusyError("FNE already has an active key update for this peer")

                    break

                # If we didn't get a stream ID, fail out here
                if not stream_id:
                    raise TimeoutError(f"Failed to receive response from FNE after {self._parent.retries} retries")

                packet_buffer = FnePacketBuffer()
                fragments = packet_buffer.encode(key_container)
                for fragment in fragments:
                    frame = FneNetFrame(
                        function = FneNetFunction.KEYS_UPDATE,
                        sub_function = FneNetSubFunction.NOP,
                        stream_id = stream_id,
                        peer_id = self._parent.peer_id,
                        message = fragment
                    )

                    encoded = _encode_frame(
                        frame,
                        self._parent.peer_id,
                        0
                    )
                    sock.sendto(encoded, (self._parent.host, self._parent.metadata_port))
                    if pace_ms > 0:
                        time.sleep(pace_ms / 1000.0)
