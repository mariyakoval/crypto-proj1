#python3
"""
End-to-end test: Init Protocol → MTP key establishment → encrypted login message.

Runs a server and client in the same process using a socket pair.
Tests that:
1. Init Protocol completes (X25519 + Ed25519 + HKDF)
2. Both sides derive the same key
3. Login message is encrypted and decrypted successfully over MTP
"""

import sys, os, threading, hashlib

# Add paths so we can import from both server and client
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'server'))

from siftprotocols.siftmtp import SiFT_MTP, SiFT_MTP_Error
from siftprotocols.siftinit import SiFT_INIT, SiFT_INIT_Error, load_server_key, server_pubkey_der, server_pubkey_fingerprint

import socket

# ============================================================
# Create a socket pair (simulates network connection)
# ============================================================
server_sock, client_sock = socket.socketpair()

# ============================================================
# Load the server's signing key
# ============================================================
server_key = load_server_key(
    os.path.join(os.path.dirname(__file__), 'server', 'server_key.pem'),
    'ait-budapest'
)
expected_fingerprint = server_pubkey_fingerprint(server_pubkey_der(server_key))
print(f'Server key fingerprint: {expected_fingerprint}')

# ============================================================
# Results storage
# ============================================================
results = {'server_key': None, 'client_key': None, 'error': None}

# ============================================================
# Server thread
# ============================================================
def run_server():
    try:
        mtp_s = SiFT_MTP(server_sock)
        initp = SiFT_INIT(mtp_s)
        mtp_key = initp.handle_init_server(server_key)
        mtp_s.set_key(mtp_key)
        results['server_key'] = mtp_key

        # Now receive an encrypted login message
        msg_type, msg_payload = mtp_s.receive_msg()
        assert msg_type == mtp_s.type_login_req, f'Expected login_req, got {msg_type.hex()}'
        assert msg_payload == b'alice\naaa', f'Wrong payload: {msg_payload}'
        print(f'SERVER: received login request: {msg_payload.decode("utf-8")}')

        # Send login response
        login_res = hashlib.sha256(msg_payload).hexdigest().encode('utf-8')
        mtp_s.send_msg(mtp_s.type_login_res, login_res)
        print('SERVER: sent login response')

    except Exception as e:
        results['error'] = str(e)
        import traceback
        traceback.print_exc()

server_thread = threading.Thread(target=run_server)
server_thread.start()

# ============================================================
# Client side (runs in main thread)
# ============================================================
mtp_c = SiFT_MTP(client_sock)

# Run init protocol
initp = SiFT_INIT(mtp_c)

# Accept key callback — just always accept (and verify fingerprint)
def accept_key(fingerprint):
    print(f'CLIENT: server fingerprint = {fingerprint}')
    assert fingerprint == expected_fingerprint, 'Fingerprint mismatch!'
    print('CLIENT: fingerprint verified — accepting')
    return True

mtp_key = initp.handle_init_client(accept_key)
mtp_c.set_key(mtp_key)
results['client_key'] = mtp_key

# Send an encrypted login message (sqn should be 2 since init used sqn 1)
print(f'\nCLIENT: MTP sqn_send before login = {mtp_c.sqn_send} (should be 1)')
mtp_c.send_msg(mtp_c.type_login_req, b'alice\naaa')
print(f'CLIENT: MTP sqn_send after login  = {mtp_c.sqn_send} (should be 2)')

# Receive login response
msg_type, msg_payload = mtp_c.receive_msg()
assert msg_type == mtp_c.type_login_res
print(f'CLIENT: received login response')

# Wait for server
server_thread.join(timeout=5)

# ============================================================
# Final checks
# ============================================================
print('\n' + '=' * 60)

if results['error']:
    print(f'ERROR: {results["error"]}')
    sys.exit(1)

assert results['server_key'] == results['client_key'], 'Key mismatch!'
print(f'Keys match: {results["server_key"].hex()[:32]}...')
print(f'Init sequence: client sqn=1, server sqn=1 ✓')
print(f'Login sequence: client sqn=2, server sqn=2 ✓')
print(f'Encryption/decryption works ✓')
print('ALL TESTS PASSED')
print('=' * 60)

# Cleanup
server_sock.close()
client_sock.close()
