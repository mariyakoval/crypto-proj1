#python3
"""
SiFT v0.7 MTP — implementation of Team 02's specification.

Changes from v0.6:
- Version 00 07
- Init message types (04 00, 04 10) sent as plaintext (no mac, no encryption)
- Single AES key for both directions (set after Init completes)
- Nonce is sqn+rnd (8 bytes)
- rsv field is verified
- Sequence numbers: init uses sqn=1, then login starts at sqn=2
"""

import socket
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


class SiFT_MTP_Error(Exception):
    def __init__(self, err_msg):
        self.err_msg = err_msg


class SiFT_MTP:
    def __init__(self, peer_socket):

        self.DEBUG = True
        # --------- CONSTANTS ------------
        self.msg_hdr_ver = b'\x00\x07'

        # MTP header: ver(2) | typ(2) | len(2) | sqn(2) | rnd(6) | rsv(2) = 16 bytes
        self.size_msg_hdr = 16
        self.size_msg_hdr_ver = 2
        self.size_msg_hdr_typ = 2
        self.size_msg_hdr_len = 2
        self.size_msg_hdr_sqn = 2
        self.size_msg_hdr_rnd = 6
        self.size_msg_hdr_rsv = 2
        self.msg_hdr_rsv = b'\x00\x00'

        self.size_msg_mac = 12

        self.max_msg_size = 0xFFFF
        self.max_sqn = 0xFFFF

        # Regular message types (used after init)
        self.type_login_req =    b'\x00\x00'
        self.type_login_res =    b'\x00\x10'
        self.type_command_req =  b'\x01\x00'
        self.type_command_res =  b'\x01\x10'
        self.type_upload_req_0 = b'\x02\x00'
        self.type_upload_req_1 = b'\x02\x01'
        self.type_upload_res =   b'\x02\x10'
        self.type_dnload_req =   b'\x03\x00'
        self.type_dnload_res_0 = b'\x03\x10'
        self.type_dnload_res_1 = b'\x03\x11'

        # Init message types
        self.type_init_req = b'\x04\x00'
        self.type_init_res = b'\x04\x10'

        self.regular_msg_types = (
            self.type_login_req, self.type_login_res,
            self.type_command_req, self.type_command_res,
            self.type_upload_req_0, self.type_upload_req_1, self.type_upload_res,
            self.type_dnload_req, self.type_dnload_res_0, self.type_dnload_res_1
        )
        self.init_msg_types = (self.type_init_req, self.type_init_res)

        # --------- STATE ------------
        self.peer_socket = peer_socket
        self.key = None          # unset until Init completes
        self.sqn_send = 0        # last sent sequence number
        self.sqn_recv = 0        # last received sequence number

    # ------------------------------------------------------------------
    # Key management (called by Init Protocol when it completes)
    # ------------------------------------------------------------------
    def set_key(self, key):
        """Install the AES key derived by the Init Protocol."""
        if len(key) != 32:
            raise SiFT_MTP_Error('AES key must be 32 bytes')
        self.key = key

    # ------------------------------------------------------------------
    # Low-level I/O
    # ------------------------------------------------------------------
    def receive_bytes(self, n):
        bytes_received = b''
        bytes_count = 0
        while bytes_count < n:
            try:
                chunk = self.peer_socket.recv(n - bytes_count)
            except:
                raise SiFT_MTP_Error('Unable to receive via peer socket')
            if not chunk:
                raise SiFT_MTP_Error('Connection with peer is broken')
            bytes_received += chunk
            bytes_count += len(chunk)
        return bytes_received

    def send_bytes(self, bytes_to_send):
        try:
            self.peer_socket.sendall(bytes_to_send)
        except:
            raise SiFT_MTP_Error('Unable to send via peer socket')

    def reject_msg(self, err_msg):
        self.close()
        raise SiFT_MTP_Error(err_msg)

    def close(self):
        self.key = None
        try:
            self.peer_socket.close()
        except OSError:
            pass

    # ------------------------------------------------------------------
    # Header parsing
    # ------------------------------------------------------------------
    def parse_msg_header(self, msg_hdr):
        parsed, i = {}, 0
        parsed['ver'], i = msg_hdr[i:i+self.size_msg_hdr_ver], i+self.size_msg_hdr_ver
        parsed['typ'], i = msg_hdr[i:i+self.size_msg_hdr_typ], i+self.size_msg_hdr_typ
        parsed['len'], i = msg_hdr[i:i+self.size_msg_hdr_len], i+self.size_msg_hdr_len
        parsed['sqn'], i = msg_hdr[i:i+self.size_msg_hdr_sqn], i+self.size_msg_hdr_sqn
        parsed['rnd'], i = msg_hdr[i:i+self.size_msg_hdr_rnd], i+self.size_msg_hdr_rnd
        parsed['rsv'] = msg_hdr[i:i+self.size_msg_hdr_rsv]
        return parsed

    # ------------------------------------------------------------------
    # Init messages (plaintext, no mac)
    # Used by the Init Protocol before the key is established
    # ------------------------------------------------------------------
    def send_init_msg(self, msg_type, payload):
        """Send an init message (plaintext, no encryption, no mac)."""
        if self.key is not None:
            raise SiFT_MTP_Error('Init messages cannot be sent after key is installed')
        if msg_type not in self.init_msg_types:
            raise SiFT_MTP_Error('Not an init message type')

        if self.sqn_send >= self.max_sqn:
            raise SiFT_MTP_Error('Sequence number space exhausted')
        sqn = self.sqn_send + 1

        # Build header
        msg_size = self.size_msg_hdr + len(payload)  # no mac for init messages
        msg_hdr_len = msg_size.to_bytes(self.size_msg_hdr_len, byteorder='big')
        msg_hdr_sqn = sqn.to_bytes(self.size_msg_hdr_sqn, byteorder='big')
        msg_hdr_rnd = get_random_bytes(self.size_msg_hdr_rnd)
        msg_hdr = self.msg_hdr_ver + msg_type + msg_hdr_len + msg_hdr_sqn + msg_hdr_rnd + self.msg_hdr_rsv

        if self.DEBUG:
            print('MTP init message to send (' + str(msg_size) + '):')
            print('HDR (' + str(len(msg_hdr)) + '): ' + msg_hdr.hex())
            print('PLD (' + str(len(payload)) + '): ' + payload.hex())
            print('------------------------------------------')

        try:
            self.send_bytes(msg_hdr + payload)
        except SiFT_MTP_Error as e:
            raise SiFT_MTP_Error('Unable to send init message --> ' + e.err_msg)

        self.sqn_send = sqn

    def receive_init_msg(self):
        """Receive an init message (plaintext, no encryption, no mac)."""
        if self.key is not None:
            raise SiFT_MTP_Error('Init messages cannot be received after key is installed')

        try:
            msg_hdr = self.receive_bytes(self.size_msg_hdr)
        except SiFT_MTP_Error as e:
            raise SiFT_MTP_Error('Unable to receive init message header --> ' + e.err_msg)

        parsed = self.parse_msg_header(msg_hdr)

        if parsed['ver'] != self.msg_hdr_ver:
            self.reject_msg('Unsupported version in init message header')
        if parsed['typ'] not in self.init_msg_types:
            self.reject_msg('Expected init message type but got: ' + parsed['typ'].hex())
        if parsed['rsv'] != self.msg_hdr_rsv:
            self.reject_msg('Invalid reserved field in init message header')

        # Verify sequence number: must be 00 01 for init messages
        sqn = int.from_bytes(parsed['sqn'], byteorder='big')
        if sqn != self.sqn_recv + 1:
            self.reject_msg('Invalid sequence number in init message')

        msg_len = int.from_bytes(parsed['len'], byteorder='big')
        payload_len = msg_len - self.size_msg_hdr

        if payload_len <= 0:
            self.reject_msg('Init message has no payload')

        try:
            payload = self.receive_bytes(payload_len)
        except SiFT_MTP_Error as e:
            raise SiFT_MTP_Error('Unable to receive init message body --> ' + e.err_msg)

        if self.DEBUG:
            print('MTP init message received (' + str(msg_len) + '):')
            print('HDR (' + str(len(msg_hdr)) + '): ' + msg_hdr.hex())
            print('PLD (' + str(len(payload)) + '): ' + payload.hex())
            print('------------------------------------------')

        self.sqn_recv = sqn

        return parsed['typ'], payload

    # ------------------------------------------------------------------
    # Regular messages (encrypted with AES-GCM)
    # Used after Init completes and the key is installed
    # ------------------------------------------------------------------
    def receive_msg(self):
        """Receive and decrypt a regular MTP message."""
        if self.key is None:
            raise SiFT_MTP_Error('No key installed (Init not completed)')

        try:
            msg_hdr = self.receive_bytes(self.size_msg_hdr)
        except SiFT_MTP_Error as e:
            self.reject_msg('Unable to receive message header --> ' + e.err_msg)

        if len(msg_hdr) != self.size_msg_hdr:
            raise SiFT_MTP_Error('Incomplete message header received')

        parsed = self.parse_msg_header(msg_hdr)

        if parsed['ver'] != self.msg_hdr_ver:
            self.reject_msg('Unsupported version found in message header')
        if parsed['typ'] in self.init_msg_types:
            self.reject_msg('Init message received after key is installed')
        if parsed['typ'] not in self.regular_msg_types:
            self.reject_msg('Unknown message type found in message header')
        if parsed['rsv'] != self.msg_hdr_rsv:
            self.reject_msg('Invalid reserved field found in message header')

        msg_len = int.from_bytes(parsed['len'], byteorder='big')

        if msg_len < self.size_msg_hdr + self.size_msg_mac:
            self.reject_msg('Invalid message length found in message header')

        try:
            msg_body = self.receive_bytes(msg_len - self.size_msg_hdr)
        except SiFT_MTP_Error as e:
            self.reject_msg('Unable to receive message body --> ' + e.err_msg)

        if len(msg_body) != msg_len - self.size_msg_hdr:
            raise SiFT_MTP_Error('Incomplete message body received')

        msg_epd = msg_body[:-self.size_msg_mac]
        msg_mac = msg_body[-self.size_msg_mac:]

        if self.DEBUG:
            print('MTP message received (' + str(msg_len) + '):')
            print('HDR (' + str(len(msg_hdr)) + '): ' + msg_hdr.hex())
            print('EPD (' + str(len(msg_epd)) + '): ' + msg_epd.hex())
            print('MAC (' + str(len(msg_mac)) + '): ' + msg_mac.hex())
            print('------------------------------------------')

        # Verify sequence number: must be larger than last received
        sqn = int.from_bytes(parsed['sqn'], byteorder='big')
        if sqn <= self.sqn_recv:
            self.reject_msg('Message sequence number is not larger than the last one received')

        # Decrypt and verify: nonce = sqn(2) + rnd(6) = 8 bytes
        nonce = parsed['sqn'] + parsed['rnd']
        cipher = AES.new(self.key, AES.MODE_GCM, nonce=nonce, mac_len=self.size_msg_mac)
        cipher.update(msg_hdr)
        try:
            msg_payload = cipher.decrypt_and_verify(msg_epd, msg_mac)
        except ValueError:
            self.reject_msg('MAC verification failed')

        self.sqn_recv = sqn
        return parsed['typ'], msg_payload

    def send_msg(self, msg_type, msg_payload):
        """Encrypt and send a regular MTP message."""
        if self.key is None:
            raise SiFT_MTP_Error('No key installed (Init not completed)')

        if self.sqn_send >= self.max_sqn:
            raise SiFT_MTP_Error('Message sequence number space exhausted')
        sqn = self.sqn_send + 1

        msg_size = self.size_msg_hdr + len(msg_payload) + self.size_msg_mac
        if msg_size > self.max_msg_size:
            raise SiFT_MTP_Error('Message size exceeds maximum allowed size')

        msg_hdr_sqn = sqn.to_bytes(self.size_msg_hdr_sqn, byteorder='big')
        msg_hdr_rnd = get_random_bytes(self.size_msg_hdr_rnd)
        msg_hdr_len = msg_size.to_bytes(self.size_msg_hdr_len, byteorder='big')
        msg_hdr = self.msg_hdr_ver + msg_type + msg_hdr_len + msg_hdr_sqn + msg_hdr_rnd + self.msg_hdr_rsv

        # Encrypt: nonce = sqn(2) + rnd(6) = 8 bytes
        cipher = AES.new(self.key, AES.MODE_GCM, nonce=msg_hdr_sqn + msg_hdr_rnd, mac_len=self.size_msg_mac)
        cipher.update(msg_hdr)
        msg_epd, msg_mac = cipher.encrypt_and_digest(msg_payload)

        if self.DEBUG:
            print('MTP message to send (' + str(msg_size) + '):')
            print('HDR (' + str(len(msg_hdr)) + '): ' + msg_hdr.hex())
            print('EPD (' + str(len(msg_epd)) + '): ' + msg_epd.hex())
            print('MAC (' + str(len(msg_mac)) + '): ' + msg_mac.hex())
            print('------------------------------------------')

        try:
            self.send_bytes(msg_hdr + msg_epd + msg_mac)
        except SiFT_MTP_Error as e:
            raise SiFT_MTP_Error('Unable to send message to peer --> ' + e.err_msg)

        self.sqn_send = sqn
