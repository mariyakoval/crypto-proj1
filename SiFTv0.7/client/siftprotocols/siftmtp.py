#python3

import socket
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

class SiFT_MTP_Error(Exception):

    def __init__(self, err_msg):
        self.err_msg = err_msg

class SiFT_MTP:
	# key_send and key_recv are the 32-byte AES keys established by the Init Protocol
	def __init__(self, peer_socket, key_send, key_recv):

		self.DEBUG = False
		# --------- CONSTANTS ------------
		self.version_major = 0
		self.version_minor = 7
		self.msg_hdr_ver = b'\x00\x07'

		# MTP header layout with ver | typ | len | sqn | rnd | rsv
		self.size_msg_hdr = 16
		self.size_msg_hdr_ver = 2
		self.size_msg_hdr_typ = 2
		self.size_msg_hdr_len = 2
		self.size_msg_hdr_sqn = 2 # sequence number
		self.size_msg_hdr_rnd = 6 # random bytes, used as part of GCM nonce
		self.size_msg_hdr_rsv = 2 # reserved bytes for future use
		self.msg_hdr_rsv = b'\x00\x00' # reserved bytes for future use value field
		
		self.size_msg_mac = 12 # size of the MAC tag
		self.nonce_prefix = bytes(4) # the GCM nonce is 00 00 00 00 | sqn | rnd (12 bytes)

		self.max_msg_size = 0xFFFF # len field is 2 bytes
		self.max_sqn = 0xFFFF # sqn field is 2 bytes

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
		self.msg_types = (self.type_login_req, self.type_login_res, 
						  self.type_command_req, self.type_command_res,
						  self.type_upload_req_0, self.type_upload_req_1, self.type_upload_res,
						  self.type_dnload_req, self.type_dnload_res_0, self.type_dnload_res_1)
		# --------- STATE ------------
		if len(key_send) != 32 or len(key_recv) != 32:
			raise SiFT_MTP_Error('AES keys must be 32 bytes (256 bits)') # check key length
		self.peer_socket = peer_socket
		self.key_send = key_send
		self.key_recv = key_recv
		self.sqn_send = 0 # sequence number for last message sent
		self.sqn_recv = 0   # sqn of the last message received and accepted


	# parses a message header and returns a dictionary containing the header fields
	def parse_msg_header(self, msg_hdr):

		parsed_msg_hdr, i = {}, 0
		parsed_msg_hdr['ver'], i = msg_hdr[i:i+self.size_msg_hdr_ver], i+self.size_msg_hdr_ver 
		parsed_msg_hdr['typ'], i = msg_hdr[i:i+self.size_msg_hdr_typ], i+self.size_msg_hdr_typ
		parsed_msg_hdr['len'], i = msg_hdr[i:i+self.size_msg_hdr_len], i+self.size_msg_hdr_len
		parsed_msg_hdr['sqn'], i = msg_hdr[i:i+self.size_msg_hdr_sqn], i+self.size_msg_hdr_sqn # add sequence number field to parsed header
		parsed_msg_hdr['rnd'], i = msg_hdr[i:i+self.size_msg_hdr_rnd], i+self.size_msg_hdr_rnd # add random bytes field to parsed header
		parsed_msg_hdr['rsv'] = msg_hdr[i:i+self.size_msg_hdr_rsv] # add reserved bytes field to parsed header
		return parsed_msg_hdr


	# receives n bytes from the peer socket
	def receive_bytes(self, n):

		bytes_received = b''
		bytes_count = 0
		while bytes_count < n:
			try:
				chunk = self.peer_socket.recv(n-bytes_count)
			except:
				raise SiFT_MTP_Error('Unable to receive via peer socket')
			if not chunk: 
				raise SiFT_MTP_Error('Connection with peer is broken')
			bytes_received += chunk
			bytes_count += len(chunk)
		return bytes_received

	# if the message is invalid, reject it and close the connection with the peer without sending a response. 
	# This is used to prevent attacks that rely on the peer receiving a response to an invalid message.
	def reject_msg(self, err_msg):
		self.close()
		raise SiFT_MTP_Error(err_msg)


	# closes the connection with the peer and drops the keys
	def close(self):
		self.key_send = None
		self.key_recv = None
		try:
			self.peer_socket.close()
		except OSError:
			pass


	# receives and parses message, returns msg_type and msg_payload
	def receive_msg(self):

		if self.key_recv is None:
			raise SiFT_MTP_Error('Connection is closed')

		try:
			msg_hdr = self.receive_bytes(self.size_msg_hdr)
		except SiFT_MTP_Error as e:
			self.reject_msg('Unable to receive message header --> ' + e.err_msg)

		if len(msg_hdr) != self.size_msg_hdr: 
			raise SiFT_MTP_Error('Incomplete message header received')
		
		parsed_msg_hdr = self.parse_msg_header(msg_hdr)

		if parsed_msg_hdr['ver'] != self.msg_hdr_ver:
			self.reject_msg('Unsupported version found in message header')

		if parsed_msg_hdr['typ'] not in self.msg_types:
			self.reject_msg('Unknown message type found in message header')

		if parsed_msg_hdr['rsv'] != self.msg_hdr_rsv:
			self.reject_msg('Invalid reserved field found in message header')

		msg_len = int.from_bytes(parsed_msg_hdr['len'], byteorder='big')

		# a valid message has at least a header and a mac
		if msg_len < self.size_msg_hdr + self.size_msg_mac:
			self.reject_msg('Invalid message length found in message header')

		try:
			msg_body = self.receive_bytes(msg_len - self.size_msg_hdr)
		except SiFT_MTP_Error as e:
			self.reject_msg('Unable to receive message body --> ' + e.err_msg)

		if len(msg_body) != msg_len - self.size_msg_hdr: 
			raise SiFT_MTP_Error('Incomplete message body reveived')

		msg_epd = msg_body[:-self.size_msg_mac] # encrypted payload data
		msg_mac = msg_body[-self.size_msg_mac:] # mac tag

		# DEBUG 
		if self.DEBUG:
			print('MTP message received (' + str(msg_len) + '):')
			print('HDR (' + str(len(msg_hdr)) + '): ' + msg_hdr.hex())
			print('EPD (' + str(len(msg_epd)) + '): ')
			print(msg_epd.hex())
			print('MAC (' + str(len(msg_mac)) + '): ' + msg_mac.hex())
			print('------------------------------------------')
		# DEBUG 

		# the sequence number must be exactly the next one
		sqn = int.from_bytes(parsed_msg_hdr['sqn'], byteorder='big')
		if sqn != self.sqn_recv + 1:
			self.reject_msg('Message sequence number is not the next expected one')
		
		nonce = self.nonce_prefix + parsed_msg_hdr['sqn'] + parsed_msg_hdr['rnd'] # sequence number and random bytes are taken from the message header
		cipher = AES.new(self.key_recv, AES.MODE_GCM, nonce=nonce, mac_len=self.size_msg_mac) # create AES-GCM cipher object with the key and nonce
		cipher.update(msg_hdr) # add the message header to the cipher for authentication
		try:
			msg_payload = cipher.decrypt_and_verify(msg_epd, msg_mac)
		except ValueError:
			self.reject_msg('MAC verification failed')

		# all checks passed: accept the sequence number
		self.sqn_recv = sqn

		return parsed_msg_hdr['typ'], msg_payload	


	# sends all bytes provided via the peer socket
	def send_bytes(self, bytes_to_send):
		try:
			self.peer_socket.sendall(bytes_to_send)
		except:
			raise SiFT_MTP_Error('Unable to send via peer socket')


	# builds and sends message of a given type using the provided payload
	def send_msg(self, msg_type, msg_payload):

		if self.key_send is None:
			raise SiFT_MTP_Error('Connection is closed')

		# the sqn field has 2 bytes, so a connection can carry at most 65535 messages per direction
		if self.sqn_send >= self.max_sqn:
			self.reject_msg('Message sequence number space exhausted')
		sqn = self.sqn_send + 1
		
		# build message
		msg_size = self.size_msg_hdr + len(msg_payload) + self.size_msg_mac # total message size = header + payload + mac
		if msg_size > self.max_msg_size:
			raise SiFT_MTP_Error('Message size exceeds maximum allowed size')
		msg_hdr_sqn = sqn.to_bytes(self.size_msg_hdr_sqn, byteorder='big') # sequence number field in the message header
		msg_hdr_rnd = get_random_bytes(self.size_msg_hdr_rnd) # random bytes for the nonce
		msg_hdr_len = msg_size.to_bytes(self.size_msg_hdr_len, byteorder='big')
		msg_hdr = self.msg_hdr_ver + msg_type + msg_hdr_len + msg_hdr_sqn + msg_hdr_rnd + self.msg_hdr_rsv

		# encrypt payload and compute mac over header + encrypted payload
		cipher = AES.new(self.key_send, AES.MODE_GCM, nonce=self.nonce_prefix + msg_hdr_sqn + msg_hdr_rnd, mac_len=self.size_msg_mac)
		cipher.update(msg_hdr)
		msg_epd, msg_mac = cipher.encrypt_and_digest(msg_payload)

		# DEBUG 
		if self.DEBUG:
			print('MTP message to send (' + str(msg_size) + '):')
			print('HDR (' + str(len(msg_hdr)) + '): ' + msg_hdr.hex())
			print('EPD (' + str(len(msg_epd)) + '): ')
			print(msg_epd.hex())
			print('MAC (' + str(len(msg_mac)) + '): ' + msg_mac.hex())
			print('------------------------------------------')
		# DEBUG 

		# try to send
		try:
			self.send_bytes(msg_hdr + msg_epd + msg_mac)
		except SiFT_MTP_Error as e:
			raise SiFT_MTP_Error('Unable to send message to peer --> ' + e.err_msg)

		self.sqn_send = sqn # accept the sequence number of the message just sent
