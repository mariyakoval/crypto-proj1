import socket, sys
from siftprotocols import siftmtp
from siftprotocols.siftmtp import SiFT_MTP, SiFT_MTP_Error

# MTP keys of the example connection in the v0.7 specification
K_CLI_TO_SRV = bytes.fromhex('6999e8eb6d66683645547a2fd31fd96f8495d02aac33253ccac3830065fcec08')
K_SRV_TO_CLI = bytes.fromhex('4ad3a6475fbd62e76609ca33e9d408c17ae32d0b083ab0b2b2644572fa37e129')
h = bytes.fromhex

# (name, hdr, payload, epd, mac) -- all taken from the examples in the v0.7 specification
VECTORS = [
    ('login_req', '0007000000250001c5afb3c9ed9a0000', b'alice\naaa',
     '9a021e4ee5b29d7ef2',
     '692e740ed8cd4ff973f1121b'),

    ('login_res', '00070010005c0001063a0fdd6f030000', b'f76fc58d4ed409c8c1a890a8faaaf51e810d8e4795dcf54c62a09d29eecc114f',
     '9ebe7eb3f77e753c6930a69f0a30c4a4c0aa915dde32c93dba5c28169788dc31'
     '084345d1c9b21a8f43000179dbc797039150a5c9c67f08faefbad8e577432efb',
     '00843bf2b8a02d80b630b9a5'),

    ('lst_res', '00070110007900071f60e71afd490000', b'lst\n274088a0cde8b724153ed9396a946299f10c19c6cf593a19ce57c52580a32dcb\nsuccess\ndGVzdF8xLnR4dA==',
     'e24bcabdaa32d54dd6c5cd156ad1c4e02d2e29c42c5740926a2d0eb045a1c852'
     'b89d489eeaa7ea48f9317a2f3d9ced5eb52bbe08082bc079e1b4dc8ef5e400eb'
     'beb387e87ec978c80690ccf4638b0dc42072acc67a25a6d6c48fdfcae1',
     '2a2870426529d47bce6a5bcb'),

    ('upl_req', '000701000070000a909295b13c3b0000', b'upl\ntest_2.txt\n2350\nb1a8b752fef9179e7691cf63104ebb913bbbc1b55040af3b379ab3608ff1881b',
     'fe06b1d2e6e8a7173def5a1a9b52a0a9925b2dedc686e42be13e181ad7d912b5'
     '1d9b09799360ebe1da66c587a14d55a2dc2738ea5e4529722be1c3311b70270c'
     '44a099b27b4d25795f39adc11214af203fc524f5',
     '1dfb56cf55502250ed3720cb'),

    ('upl_cmd_res', '00070110006700088a3f7539f50e0000', b'upl\n3ca3dbad248f619e6388d5ec32f8ffe38921291fe08ef2d284c5e432392d31a7\naccept',
     'e1f413459076e3a485cb62713cf08be3e5e8802af1287cde9a929e31e36e25e0'
     '1dc22badad1c13bb98c104c9e762ca0d71ed35e8579e9144fe411e5888bd366c'
     '42205953f07b8e75de550a',
     '55652f057586b3f9c5e542ab'),

    ('upl_res', '00070210006100094680c30831200000', b'b1a8b752fef9179e7691cf63104ebb913bbbc1b55040af3b379ab3608ff1881b\n2350',
     'ef57385f8eeb1cf8527809c86dfc157822f2303a4407ce999653ff37b95f5bd7'
     'a970c10c004be7ce0df1b58cf1efafe9d233545ee68b8801d6d1ae410663e5b5'
     '863b698331',
     'f29d5330eed4d8e2294c4ab1'),

    ('dnl_ready', '000703000021000f864c586c84bb0000', b'ready',
     '709f494973',
     '84cdd29e37e2b9a0f584923f'),
]

results = []
def check(name, ok):
    results.append(ok)
    print(('PASS  ' if ok else 'FAIL  ') + name)

# a is the client, b is the server
def pair():
    a, b = socket.socketpair()
    ma = SiFT_MTP(a, key_send=K_CLI_TO_SRV, key_recv=K_SRV_TO_CLI)
    mb = SiFT_MTP(b, key_send=K_SRV_TO_CLI, key_recv=K_CLI_TO_SRV)
    ma.DEBUG = mb.DEBUG = False
    return a, b, ma, mb

# ---------- 1. send_msg reproduces the spec's messages byte for byte ----------
real_rng = siftmtp.get_random_bytes
for name, hdr, payload, epd, mac in VECTORS:
    hdr_b = h(hdr)
    a, b, ma, mb = pair()
    if hdr_b[3] & 0x10: a, b, ma, mb = b, a, mb, ma             # responses are sent by the server
    siftmtp.get_random_bytes = lambda n, r=hdr_b[8:14]: r      # force the rnd value from the spec
    ma.sqn_send = int.from_bytes(hdr_b[6:8], 'big') - 1         # so that the next sqn matches the spec
    ma.send_msg(hdr_b[2:4], payload)
    expected = hdr_b + h(epd) + h(mac)
    got = b.recv(65535)
    check('send_msg matches spec: ' + name, got == expected)
    a.close(); b.close()
siftmtp.get_random_bytes = real_rng

# ---------- 2. receive_msg decrypts the spec's messages ----------
for name, hdr, payload, epd, mac in VECTORS:
    hdr_b = h(hdr)
    a, b, ma, mb = pair()
    if hdr_b[3] & 0x10: a, b, ma, mb = b, a, mb, ma
    mb.sqn_recv = int.from_bytes(hdr_b[6:8], 'big') - 1
    a.sendall(hdr_b + h(epd) + h(mac))
    typ, pl = mb.receive_msg()
    check('receive_msg decrypts spec: ' + name, typ == hdr_b[2:4] and pl == payload)
    a.close(); b.close()

# ---------- 3. round trip, sequence numbers count up, both directions independent ----------
a, b, ma, mb = pair()
ok = True
for i in range(1, 6):
    ma.send_msg(ma.type_command_req, b'msg %d' % i)
    typ, pl = mb.receive_msg()
    ok &= (pl == b'msg %d' % i and mb.sqn_recv == i and ma.sqn_send == i)
mb.send_msg(mb.type_command_res, b'reply')
typ, pl = ma.receive_msg()
ok &= (pl == b'reply' and mb.sqn_send == 1 and ma.sqn_recv == 1)
check('round trip, sqn 1..5 client->server, 1 server->client', ok)
a.close(); b.close()

# empty payload and a full 1024-byte fragment
a, b, ma, mb = pair()
ma.send_msg(ma.type_upload_req_0, b'x' * 1024); t, p1 = mb.receive_msg()
ma.send_msg(ma.type_upload_req_1, b'');         t, p2 = mb.receive_msg()
check('1024-byte fragment and empty payload', p1 == b'x' * 1024 and p2 == b'')
a.close(); b.close()

# ---------- 4. attacks: each must raise SiFT_MTP_Error AND close the connection ----------
def must_reject(name, tamper, pre=None):
    a, b, ma, mb = pair()
    ma.send_msg(ma.type_command_req, b'pwd')
    msg = b.recv(65535)
    if pre: pre(ma, mb, a, b)       # optional setup, e.g. first deliver the message once
    a.sendall(tamper(msg))
    try:
        mb.receive_msg()
        check(name, False)
    except SiFT_MTP_Error:
        a.settimeout(2)
        try:    closed = (a.recv(1) == b'')   # peer closed -> EOF
        except Exception: closed = True
        check(name + ' (rejected, connection closed)', closed)
    a.close(); b.close()

flip = lambda m, i: m[:i] + bytes([m[i] ^ 1]) + m[i+1:]
must_reject('flipped bit in encrypted payload', lambda m: flip(m, 16))
must_reject('flipped bit in mac',               lambda m: flip(m, len(m) - 1))
must_reject('flipped bit in rnd (nonce)',       lambda m: flip(m, 8))
must_reject('flipped bit in typ (header)',      lambda m: flip(m, 3))
must_reject('wrong version (v0.6)',             lambda m: b'\x00\x06' + m[2:])
must_reject('reserved field is not zero',       lambda m: flip(m, 15))
must_reject('unknown message type',             lambda m: m[:2] + b'\x09\x99' + m[4:])
must_reject('length field too small',           lambda m: m[:4] + b'\x00\x10' + m[6:])

# replay: deliver the same valid message twice; the second one must be rejected
a, b, ma, mb = pair()
ma.send_msg(ma.type_command_req, b'pwd')
msg = b.recv(65535)
a.sendall(msg); mb.receive_msg()
a.sendall(msg)
try:
    mb.receive_msg(); check('replayed message', False)
except SiFT_MTP_Error as e:
    check('replayed message rejected (' + e.err_msg + ')', True)
a.close(); b.close()

# message with a lower sqn than the last accepted one
a, b, ma, mb = pair()
ma.send_msg(ma.type_command_req, b'one'); m1 = b.recv(65535)
ma.send_msg(ma.type_command_req, b'two'); m2 = b.recv(65535)
a.sendall(m1); mb.receive_msg()
a.sendall(m2); mb.receive_msg()
a.sendall(m1)
try:
    mb.receive_msg(); check('out-of-order (older) message', False)
except SiFT_MTP_Error:
    check('out-of-order (older) message rejected', True)
a.close(); b.close()

# a skipped (i.e., deleted) message
a, b, ma, mb = pair()
ma.send_msg(ma.type_command_req, b'one'); b.recv(65535)
ma.send_msg(ma.type_command_req, b'two')
try:
    mb.receive_msg(); check('skipped message', False)
except SiFT_MTP_Error:
    check('skipped message rejected', True)
a.close(); b.close()

# a message reflected to its sender
a, b, ma, mb = pair()
ma.send_msg(ma.type_command_req, b'pwd')
b.sendall(b.recv(65535))
try:
    ma.receive_msg(); check('reflected message', False)
except SiFT_MTP_Error:
    check('reflected message rejected', True)
a.close(); b.close()

# sequence numbers are exhausted: the connection is closed and the keys are dropped
a, b, ma, mb = pair()
ma.sqn_send = 0xFFFE
ma.send_msg(ma.type_command_req, b'last'); b.recv(65535)
try:
    ma.send_msg(ma.type_command_req, b'one more'); check('sequence numbers exhausted', False)
except SiFT_MTP_Error:
    check('sequence numbers exhausted (rejected, connection closed)', b.recv(1) == b'' and ma.key_send is None and ma.key_recv is None)
a.close(); b.close()

# wrong key
a, b, ma, mb = pair()
mb.key_recv = bytes([1]) * 32
ma.send_msg(ma.type_command_req, b'pwd')
try:
    mb.receive_msg(); check('wrong key', False)
except SiFT_MTP_Error:
    check('wrong key rejected', True)
a.close(); b.close()

print()
print('%d/%d checks passed' % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
