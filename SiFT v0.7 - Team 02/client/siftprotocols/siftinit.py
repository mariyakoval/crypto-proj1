#python3
"""
SiFT v0.7 Init Protocol — implementation of Team 02's specification.

2-message handshake (init_req, init_res) carried inside MTP as plaintext.
Establishes a single 32-byte AES key for MTP using X25519 + Ed25519 + HKDF.
"""

import hashlib
import re
from Crypto.PublicKey import ECC
from Crypto.Protocol import DH
from Crypto.Protocol.KDF import HKDF
from Crypto.Hash import SHA256
from Crypto.Signature import eddsa
from Crypto.Random import get_random_bytes


# Fields must contain lowercase hexadecimal digits only (bytes.fromhex alone would accept spaces)
HEX_FIELD = re.compile(r'[0-9a-f]+')


class SiFT_INIT_Error(Exception):
    def __init__(self, err_msg):
        self.err_msg = err_msg


# --- Utility functions ---

def load_server_key(keyfile, passphrase):
    """Load the server's Ed25519 private key from a passphrase-protected PEM file."""
    try:
        with open(keyfile, 'r') as f:
            pem = f.read()
    except (OSError, UnicodeDecodeError):
        raise SiFT_INIT_Error('Unable to read server key file: ' + keyfile)

    if not pem.startswith('-----BEGIN ENCRYPTED PRIVATE KEY-----'):
        raise SiFT_INIT_Error('Server key file is not a passphrase-protected private key')

    try:
        key = ECC.import_key(pem, passphrase=passphrase)
    except (ValueError, IndexError, TypeError):
        raise SiFT_INIT_Error('Unable to decrypt server key (wrong passphrase or corrupted file)')

    if key.curve != 'Ed25519' or not key.has_private():
        raise SiFT_INIT_Error('Server key file does not contain an Ed25519 private key')
    return key


def server_pubkey_der(key):
    """Export the server's Ed25519 public key as DER SubjectPublicKeyInfo (44 bytes)."""
    return key.public_key().export_key(format='DER')


def server_pubkey_fingerprint(pk_der_bytes):
    """SHA-256 hash of the DER-encoded public key, returned as 64 hex chars."""
    return hashlib.sha256(pk_der_bytes).hexdigest()


class SiFT_INIT:
    def __init__(self, mtp):
        self.DEBUG = True
        self.mtp = mtp  # the MTP instance (used to send/receive init messages)

    # ------------------------------------------------------------------
    # CLIENT side
    # ------------------------------------------------------------------
    def handle_init_client(self, accept_key_callback):
        """
        Run the Init Protocol on the client side.
        accept_key_callback(fingerprint_hex) -> True to accept, False to reject.
        Returns the 32-byte mtp_key.
        """

        # --- Build and send init_req ---
        # Generate fresh 32-byte client_random
        client_random = get_random_bytes(32)
        client_random_hex = client_random.hex()

        # Generate ephemeral X25519 key pair
        sk_cli = ECC.generate(curve='Curve25519')
        client_ecdh_pk = sk_cli.public_key().export_key(format='raw')
        client_ecdh_pk_hex = client_ecdh_pk.hex()

        # init_req payload: <client_random>\n<client_ecdh_public_key>
        init_req_payload = (client_random_hex + '\n' + client_ecdh_pk_hex).encode('utf-8')

        if self.DEBUG:
            print('Init: sending init_req (' + str(len(init_req_payload)) + ' bytes)')

        # Send via MTP as init_req (type 04 00)
        self.mtp.send_init_msg(self.mtp.type_init_req, init_req_payload)

        # --- Receive init_res ---
        msg_type, init_res_payload = self.mtp.receive_init_msg()
        if msg_type != self.mtp.type_init_res:
            raise SiFT_INIT_Error('Expected init_res but received different message type')

        if self.DEBUG:
            print('Init: received init_res (' + str(len(init_res_payload)) + ' bytes)')

        # --- Parse init_res ---
        # Format: <server_random>\n<server_ecdh_pk>\n<server_public_key>\n<signature>
        try:
            init_res_str = init_res_payload.decode('utf-8')
        except UnicodeDecodeError:
            raise SiFT_INIT_Error('init_res payload is not valid UTF-8')

        parts = init_res_str.split('\n')
        if len(parts) != 4:
            raise SiFT_INIT_Error('init_res has wrong number of fields (expected 4)')

        server_random_hex = parts[0]
        server_ecdh_pk_hex = parts[1]
        server_pk_hex = parts[2]
        signature_hex = parts[3]

        # Validate field lengths
        if len(server_random_hex) != 64:
            raise SiFT_INIT_Error('server_random has wrong length')
        if len(server_ecdh_pk_hex) != 64:
            raise SiFT_INIT_Error('server_ecdh_public_key has wrong length')
        if len(server_pk_hex) != 88:
            raise SiFT_INIT_Error('server_public_key has wrong length')
        if len(signature_hex) != 128:
            raise SiFT_INIT_Error('signature has wrong length')

        # Validate hex characters
        for name, val in [('server_random', server_random_hex),
                          ('server_ecdh_pk', server_ecdh_pk_hex),
                          ('server_pk', server_pk_hex),
                          ('signature', signature_hex)]:
            if not HEX_FIELD.fullmatch(val):
                raise SiFT_INIT_Error(name + ' contains invalid hex characters')

        # Decode binary values
        server_random = bytes.fromhex(server_random_hex)
        server_ecdh_pk = bytes.fromhex(server_ecdh_pk_hex)
        pk_srv_der = bytes.fromhex(server_pk_hex)
        signature = bytes.fromhex(signature_hex)

        # --- Verify the signature ---
        # signed_data = "SiFT v0.7 init_res" + init_req_payload + init_res_tbs
        # init_res_tbs = everything before the \n that precedes <signature>
        # That is: <server_random>\n<server_ecdh_pk>\n<server_public_key>  (218 bytes)
        init_res_tbs = (server_random_hex + '\n' + server_ecdh_pk_hex + '\n' + server_pk_hex).encode('utf-8')
        signed_data = b'SiFT v0.7 init_res' + init_req_payload + init_res_tbs

        try:
            pk_srv_key = ECC.import_key(pk_srv_der)
            verifier = eddsa.new(pk_srv_key, 'rfc8032')
            verifier.verify(signed_data, signature)
        except (ValueError, TypeError):
            raise SiFT_INIT_Error('Server signature verification failed')

        if self.DEBUG:
            print('Init: server signature verified')

        # --- Show fingerprint and ask user ---
        fingerprint = server_pubkey_fingerprint(pk_srv_der)
        if accept_key_callback(fingerprint) is not True:
            raise SiFT_INIT_Error('Server key rejected by user')

        # --- Compute shared secret Z ---
        try:
            Z = DH.key_agreement(
                eph_priv=sk_cli,
                eph_pub=DH.import_x25519_public_key(server_ecdh_pk),
                kdf=lambda x: x
            )
        except ValueError:
            raise SiFT_INIT_Error('Invalid server X25519 public key')

        if Z == bytes(32):
            raise SiFT_INIT_Error('All-zero shared secret (low-order point)')

        # --- Derive mtp_key ---
        mtp_key = self._derive_key(Z, client_random, server_random,
                                    init_req_payload, init_res_payload)

        # Clean up secrets
        del sk_cli, Z

        if self.DEBUG:
            print('Init: key derivation complete')

        return mtp_key

    # ------------------------------------------------------------------
    # SERVER side
    # ------------------------------------------------------------------
    def handle_init_server(self, server_key):
        """
        Run the Init Protocol on the server side.
        server_key: the Ed25519 private key object.
        Returns the 32-byte mtp_key.
        """

        # --- Receive init_req ---
        msg_type, init_req_payload = self.mtp.receive_init_msg()
        if msg_type != self.mtp.type_init_req:
            raise SiFT_INIT_Error('Expected init_req but received different message type')

        if self.DEBUG:
            print('Init: received init_req (' + str(len(init_req_payload)) + ' bytes)')

        # --- Parse init_req ---
        try:
            init_req_str = init_req_payload.decode('utf-8')
        except UnicodeDecodeError:
            raise SiFT_INIT_Error('init_req payload is not valid UTF-8')

        parts = init_req_str.split('\n')
        if len(parts) != 2:
            raise SiFT_INIT_Error('init_req has wrong number of fields (expected 2)')

        client_random_hex = parts[0]
        client_ecdh_pk_hex = parts[1]

        # Validate field lengths
        if len(client_random_hex) != 64:
            raise SiFT_INIT_Error('client_random has wrong length')
        if len(client_ecdh_pk_hex) != 64:
            raise SiFT_INIT_Error('client_ecdh_public_key has wrong length')

        # Validate hex characters
        for name, val in [('client_random', client_random_hex),
                          ('client_ecdh_pk', client_ecdh_pk_hex)]:
            if not HEX_FIELD.fullmatch(val):
                raise SiFT_INIT_Error(name + ' contains invalid hex characters')

        client_random = bytes.fromhex(client_random_hex)
        client_ecdh_pk = bytes.fromhex(client_ecdh_pk_hex)

        # --- Generate server values ---
        server_random = get_random_bytes(32)
        server_random_hex = server_random.hex()

        sk_srv = ECC.generate(curve='Curve25519')
        server_ecdh_pk = sk_srv.public_key().export_key(format='raw')
        server_ecdh_pk_hex = server_ecdh_pk.hex()

        pk_srv_der = server_pubkey_der(server_key)
        server_pk_hex = pk_srv_der.hex()

        # --- Compute signature ---
        # init_res_tbs = <server_random>\n<server_ecdh_pk>\n<server_public_key>
        init_res_tbs = (server_random_hex + '\n' + server_ecdh_pk_hex + '\n' + server_pk_hex).encode('utf-8')
        signed_data = b'SiFT v0.7 init_res' + init_req_payload + init_res_tbs

        signer = eddsa.new(server_key, 'rfc8032')
        signature = signer.sign(signed_data)
        signature_hex = signature.hex()

        # --- Build and send init_res ---
        init_res_payload = (server_random_hex + '\n' + server_ecdh_pk_hex + '\n' +
                            server_pk_hex + '\n' + signature_hex).encode('utf-8')

        if self.DEBUG:
            print('Init: sending init_res (' + str(len(init_res_payload)) + ' bytes)')

        self.mtp.send_init_msg(self.mtp.type_init_res, init_res_payload)

        # --- Compute shared secret Z ---
        try:
            Z = DH.key_agreement(
                eph_priv=sk_srv,
                eph_pub=DH.import_x25519_public_key(client_ecdh_pk),
                kdf=lambda x: x
            )
        except ValueError:
            raise SiFT_INIT_Error('Invalid client X25519 public key')

        if Z == bytes(32):
            raise SiFT_INIT_Error('All-zero shared secret (low-order point)')

        # --- Derive mtp_key ---
        mtp_key = self._derive_key(Z, client_random, server_random,
                                    init_req_payload, init_res_payload)

        # Clean up secrets
        del sk_srv, Z

        if self.DEBUG:
            print('Init: key derivation complete')

        return mtp_key

    # ------------------------------------------------------------------
    # Key derivation (shared by client and server)
    # ------------------------------------------------------------------
    def _derive_key(self, Z, client_random, server_random,
                    init_req_payload, init_res_payload):
        """
        Derive the 32-byte MTP key from the shared secret.

        transcript_hash = SHA-256(init_req_payload + init_res_payload)
        salt            = client_random + server_random   (64 bytes)
        info            = "SiFT v0.7 MTP key" + transcript_hash
        mtp_key         = HKDF-SHA256(IKM=Z, salt=salt, info=info, L=32)
        """
        transcript_hash = hashlib.sha256(init_req_payload + init_res_payload).digest()
        salt = client_random + server_random
        info = b'SiFT v0.7 MTP key' + transcript_hash
        mtp_key = HKDF(Z, 32, salt, SHA256, context=info)
        return mtp_key
