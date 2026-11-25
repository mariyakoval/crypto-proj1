#python3

import hmac, time
from Crypto.Hash import SHA256, HMAC
from Crypto.Protocol import DH
from Crypto.Protocol.KDF import HKDF
from Crypto.PublicKey import ECC
from Crypto.Random import get_random_bytes
from Crypto.Signature import eddsa


class SiFT_INIT_Error(Exception):

    def __init__(self, err_msg):
        self.err_msg = err_msg


# computes the fingerprint of the server's public key (raw 32 bytes), as 64 hex characters
def fingerprint(pk_srv):
    return SHA256.new(pk_srv).hexdigest()


# returns the raw 32-byte encoding of the public key that belongs to the given key
def raw_public_key(key):
    return key.public_key().export_key(format='raw')


# loads the server's Ed25519 private key from a passphrase protected PEM file
def load_server_key(keyfile, passphrase):

    try:
        with open(keyfile, 'r') as f:
            pem = f.read()
    except (OSError, UnicodeDecodeError):
        raise SiFT_INIT_Error('Unable to read server key file ' + keyfile)

    if not pem.startswith('-----BEGIN ENCRYPTED PRIVATE KEY-----'):
        raise SiFT_INIT_Error('Server key file is not a passphrase protected private key')

    try:
        key = ECC.import_key(pem, passphrase=passphrase)
    except (ValueError, IndexError, TypeError):
        raise SiFT_INIT_Error('Unable to decrypt server key file (wrong passphrase or corrupted file)')

    if key.curve != 'Ed25519' or not key.has_private():
        raise SiFT_INIT_Error('Server key file does not contain an Ed25519 private key')
    return key


class SiFT_INIT:
    def __init__(self, peer_socket):

        self.DEBUG = False
        # --------- CONSTANTS ------------
        self.msg_hdr_ver = b'\x00\x07'

        # Init header layout with ver | typ | len
        self.size_msg_hdr = 8
        self.size_msg_hdr_ver = 2
        self.size_msg_hdr_typ = 2
        self.size_msg_hdr_len = 4

        self.size_pk = 32        # X25519 and Ed25519 public keys
        self.size_nonce = 32
        self.size_signature = 64
        self.size_finished = 32
        self.size_key = 32

        self.type_client_hello =    b'\x00\x01'
        self.type_server_hello =    b'\x00\x02'
        self.type_client_finished = b'\x00\x03'
        self.type_server_finished = b'\x00\x04'
        # each message type has a fixed length (including the header)
        self.msg_lens = {
            self.type_client_hello:    self.size_msg_hdr + self.size_pk + self.size_nonce,
            self.type_server_hello:    self.size_msg_hdr + self.size_pk + self.size_nonce + self.size_pk + self.size_signature,
            self.type_client_finished: self.size_msg_hdr + self.size_finished,
            self.type_server_finished: self.size_msg_hdr + self.size_finished
        }

        self.label_signature =    b'SiFT v0.7'
        self.label_transcript =   b'SiFT v0.7 transcript'
        self.label_cli_to_srv =   b'SiFT v0.7 K_cli_to_srv'
        self.label_srv_to_cli =   b'SiFT v0.7 K_srv_to_cli'
        self.label_cli_finished = b'SiFT v0.7 K_cli_finished'
        self.label_srv_finished = b'SiFT v0.7 K_srv_finished'

        self.timeout = 10       # seconds to wait for a complete message
        self.timeout_user = 180 # same, when the user on the other side has to check the fingerprint
        # --------- STATE ------------
        self.peer_socket = peer_socket


    # aborts Init: closes the connection without sending any error message
    def abort(self, err_msg):
        try:
            self.peer_socket.close()
        except OSError:
            pass
        raise SiFT_INIT_Error(err_msg)


    # receives n bytes from the peer socket until the deadline
    def receive_bytes(self, n, deadline):

        bytes_received = b''
        while len(bytes_received) < n:
            time_left = deadline - time.monotonic()
            if time_left <= 0:
                self.abort('Timeout while waiting for peer')
            try:
                self.peer_socket.settimeout(time_left)
                chunk = self.peer_socket.recv(n - len(bytes_received))
            except TimeoutError:
                self.abort('Timeout while waiting for peer')
            except OSError:
                self.abort('Unable to receive via peer socket')
            if not chunk:
                self.abort('Connection with peer is broken')
            bytes_received += chunk
        return bytes_received


    # receives a message, which must be of the expected type, and returns the complete message (with header)
    def receive_msg(self, expected_type, timeout):

        deadline = time.monotonic() + timeout
        msg_hdr = self.receive_bytes(self.size_msg_hdr, deadline)

        i = 0
        ver, i = msg_hdr[i:i+self.size_msg_hdr_ver], i+self.size_msg_hdr_ver
        typ, i = msg_hdr[i:i+self.size_msg_hdr_typ], i+self.size_msg_hdr_typ
        msg_len = int.from_bytes(msg_hdr[i:i+self.size_msg_hdr_len], byteorder='big')

        # the body is read only if the header is correct
        if ver != self.msg_hdr_ver:
            self.abort('Unsupported version found in init message header')
        if typ != expected_type:
            self.abort('Unexpected message type found in init message header')
        if msg_len != self.msg_lens[expected_type]:
            self.abort('Invalid message length found in init message header')

        msg = msg_hdr + self.receive_bytes(msg_len - self.size_msg_hdr, deadline)

        # DEBUG 
        if self.DEBUG:
            print('Init message received (' + str(len(msg)) + '):')
            print(msg.hex())
            print('------------------------------------------')
        # DEBUG 

        return msg


    # builds the header of a message of the given type
    def build_msg_header(self, msg_type):
        return self.msg_hdr_ver + msg_type + self.msg_lens[msg_type].to_bytes(self.size_msg_hdr_len, byteorder='big')


    # sends a complete message
    def send_msg(self, msg):

        # DEBUG 
        if self.DEBUG:
            print('Init message to send (' + str(len(msg)) + '):')
            print(msg.hex())
            print('------------------------------------------')
        # DEBUG 

        try:
            self.peer_socket.settimeout(self.timeout)
            self.peer_socket.sendall(msg)
        except OSError:
            self.abort('Unable to send via peer socket')


    # generates an ephemeral X25519 key pair
    def generate_ephemeral_key(self):
        return ECC.generate(curve='Curve25519')


    # computes the X25519 shared secret
    def compute_shared_secret(self, sk, peer_pk):

        try:
            ss = DH.key_agreement(eph_priv=sk, eph_pub=DH.import_x25519_public_key(peer_pk), kdf=lambda x: x)
        except ValueError:
            self.abort('Invalid X25519 public key received')
        if hmac.compare_digest(ss, bytes(len(ss))):
            self.abort('All-zero shared secret')
        return ss


    # computes the transcript hash from the complete hello messages
    def compute_transcript_hash(self, client_hello, server_hello):
        return SHA256.new(self.label_transcript + client_hello + server_hello).digest()


    # derives K_cli_to_srv, K_srv_to_cli, K_cli_finished, K_srv_finished from the shared secret
    def derive_keys(self, ss, transcript_hash):

        # HKDF performs both Extract and Expand, where Extract has the same input (hence, the same PRK) in each call
        return tuple(HKDF(ss, self.size_key, transcript_hash, SHA256, context=label) for label in
                     (self.label_cli_to_srv, self.label_srv_to_cli, self.label_cli_finished, self.label_srv_finished))


    # computes a key confirmation value
    def compute_finished(self, key, transcript_hash):
        return HMAC.new(key, transcript_hash, digestmod=SHA256).digest()


    # Init is complete: MTP works without timeouts on the same socket
    def complete(self):
        try:
            self.peer_socket.settimeout(None)
        except OSError:
            self.abort('Connection with peer is broken')


    # handles Init (to be used by the server)
    # server_key is the long-term Ed25519 private key
    # returns the 32-byte MTP keys (K_cli_to_srv, K_srv_to_cli)
    def handle_init_server(self, server_key):

        # client hello
        client_hello = self.receive_msg(self.type_client_hello, self.timeout)
        client_pk = client_hello[self.size_msg_hdr:self.size_msg_hdr+self.size_pk]

        # server hello
        sk_srv = self.generate_ephemeral_key()
        unsigned = self.build_msg_header(self.type_server_hello)
        unsigned += raw_public_key(sk_srv)
        unsigned += get_random_bytes(self.size_nonce)
        unsigned += raw_public_key(server_key)
        signature = eddsa.new(server_key, 'rfc8032').sign(self.label_signature + client_hello + unsigned)
        server_hello = unsigned + signature

        # the shared secret is computed first, such that nothing is sent in reply to an invalid client_pk
        ss = self.compute_shared_secret(sk_srv, client_pk)
        self.send_msg(server_hello)

        # key derivation
        transcript_hash = self.compute_transcript_hash(client_hello, server_hello)
        k_cli_to_srv, k_srv_to_cli, k_cli_finished, k_srv_finished = self.derive_keys(ss, transcript_hash)
        del sk_srv, ss # not needed anymore (in Python, this only drops the references)

        # client finished
        msg = self.receive_msg(self.type_client_finished, self.timeout_user)
        if not hmac.compare_digest(msg[self.size_msg_hdr:], self.compute_finished(k_cli_finished, transcript_hash)):
            self.abort('Verification of client finished value failed')

        # server finished
        self.send_msg(self.build_msg_header(self.type_server_finished) + self.compute_finished(k_srv_finished, transcript_hash))

        self.complete()
        return k_cli_to_srv, k_srv_to_cli


    # handles Init (to be used by the client)
    # accept_key(fingerprint) must return True only if the user explicitly accepts the server's key
    # returns the 32-byte MTP keys (K_cli_to_srv, K_srv_to_cli)
    def handle_init_client(self, accept_key):

        # client hello
        sk_cli = self.generate_ephemeral_key()
        client_hello = self.build_msg_header(self.type_client_hello)
        client_hello += raw_public_key(sk_cli)
        client_hello += get_random_bytes(self.size_nonce)
        self.send_msg(client_hello)

        # server hello
        server_hello = self.receive_msg(self.type_server_hello, self.timeout)
        i = self.size_msg_hdr
        server_pk, i = server_hello[i:i+self.size_pk], i+self.size_pk
        i += self.size_nonce
        pk_srv, i = server_hello[i:i+self.size_pk], i+self.size_pk
        unsigned, signature = server_hello[:i], server_hello[i:]

        # verifying the signature, and only then asking the user
        try:
            verifier = eddsa.new(eddsa.import_public_key(pk_srv), 'rfc8032')
            verifier.verify(self.label_signature + client_hello + unsigned, signature)
        except ValueError:
            self.abort('Verification of server signature failed')

        if accept_key(fingerprint(pk_srv)) is not True:
            self.abort('Server key was rejected by the user')

        # shared secret and key derivation
        ss = self.compute_shared_secret(sk_cli, server_pk)
        transcript_hash = self.compute_transcript_hash(client_hello, server_hello)
        k_cli_to_srv, k_srv_to_cli, k_cli_finished, k_srv_finished = self.derive_keys(ss, transcript_hash)
        del sk_cli, ss # not needed anymore (in Python, this only drops the references)

        # client finished
        self.send_msg(self.build_msg_header(self.type_client_finished) + self.compute_finished(k_cli_finished, transcript_hash))

        # server finished
        msg = self.receive_msg(self.type_server_finished, self.timeout)
        if not hmac.compare_digest(msg[self.size_msg_hdr:], self.compute_finished(k_srv_finished, transcript_hash)):
            self.abort('Verification of server finished value failed')

        self.complete()
        return k_cli_to_srv, k_srv_to_cli
