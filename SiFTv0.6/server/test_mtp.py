import socket
from siftprotocols import siftmtp
from siftprotocols.siftmtp import SiFT_MTP, SiFT_MTP_Error
 
KEY = bytes(32)
h = bytes.fromhex
j = lambda *parts: h(''.join(parts))
 
# (name, hdr, payload, epd, mac) -- all taken from the examples in the v0.6 specification
VECTORS = [
    ('login_req', '000600000025000175d5e3d168820000', b'alice\naaa',
     '6950b60dcfb68a02cb', '122fcbde0bd1e7379a455629'),
 
    ('login_res', '00060010005c00015b9acfabc2750000',
     b'f76fc58d4ed409c8c1a890a8faaaf51e810d8e4795dcf54c62a09d29eecc114f',
     '575a98837ba2d9e3f4b74e41dc8446a0' '362f3663da53def6c021d7d593b4119a'
     '6730f09acb8ff7e8f156689bf37dd572' '5cbe5015f758c2b4b89353be87543c57',
     'f69a652676c007e671a3fccf'),
 
    ('lst_res', '0006011000790007d1a9a5820f420000',
     b'lst\n274088a0cde8b724153ed9396a946299f10c19c6cf593a19ce57c52580a32dcb\nsuccess\ndGVzdF8xLnR4dA==',
     '13d824170a5bdf0f59f0d56e76db83c7' '06a7334184b952d13ff7334de26ac0e6'
     '7fe497e9bcec955737307db77ef6d5ad' 'e269603ceb51837172f710cf3c5494e2'
     'b1e3f029ab0fba5d73250c516b83cfb6' 'c3dfcaeca04fd33db0d3fe4c2f',
     '03aae49f2d9d6564858ec6a4'),
 
    ('upl_req', '000601000070000a1578804f0cae0000',
     b'upl\ntest_2.txt\n2350\nb1a8b752fef9179e7691cf63104ebb913bbbc1b55040af3b379ab3608ff1881b',
     '5eedc2b5d0f01c9979f6ae6513088988' '4d8772e3d1bf45efd8dcbea6c4982c7b'
     '2fe1e9ae1dd7dd01ef3b0368893b0f83' 'b46b481851ca25fb42c7a41ebef5979b'
     '741ff17c7188df7f0788c35ef12c88ae' 'e6c5ba2c',
     '4bd55864c3437ca3e1b996a6'),
 
    ('upl_cmd_res', '00060110006700087959a8c6b38e0000',
     b'upl\n3ca3dbad248f619e6388d5ec32f8ffe38921291fe08ef2d284c5e432392d31a7\naccept',
     '2129303978818cab3cd3a67e40bd988d' '5766d1bcb671a96c6f0c2da0c794060b'
     'f70d8fa36924d35836ba58be9904242d' 'cf66e0b8384b233a25258745fae93263'
     '12086d3bb250e4d3f08fdd',
     'a592f2a3a4be3a1281899dd2'),
 
    ('upl_res', '0006021000610009272bca1806070000',
     b'b1a8b752fef9179e7691cf63104ebb913bbbc1b55040af3b379ab3608ff1881b\n2350',
     '9f5d1438f6dbb8f571dc1f35f5dec178' '7f77a60a698f258ff36b10e8375fde56'
     '5ecb3f8caf6680737fd3dd6a8212fe04' '835d2c092ed6af8c5927c0b0e29b98ca'
     '56a1477b8a',
     '6c6e9c8e85a2fd7766427ee7'),
 
    ('dnl_ready', '000603000021000f3be07fa0c1db0000', b'ready',
     '6481c166cb', '06f212d63a967aa3d8098834'),
]
 
results = []
def check(name, ok):
    results.append(ok)
    print(('PASS  ' if ok else 'FAIL  ') + name)
 
def pair():
    a, b = socket.socketpair()
    ma, mb = SiFT_MTP(a, KEY), SiFT_MTP(b, KEY)
    ma.DEBUG = mb.DEBUG = False
    return a, b, ma, mb
 
# ---------- 1. send_msg reproduces the spec's messages byte for byte ----------
real_rng = siftmtp.get_random_bytes
for name, hdr, payload, epd, mac in VECTORS:
    hdr_b = h(hdr)
    a, b, ma, mb = pair()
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
must_reject('wrong version (v0.5)',             lambda m: b'\x00\x05' + m[2:])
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
a.sendall(m2); mb.receive_msg()
a.sendall(m1)
try:
    mb.receive_msg(); check('out-of-order (older) message', False)
except SiFT_MTP_Error:
    check('out-of-order (older) message rejected', True)
a.close(); b.close()
 
# wrong key
a, b, ma, mb = pair()
mb.key = bytes([1]) * 32
ma.send_msg(ma.type_command_req, b'pwd')
try:
    mb.receive_msg(); check('wrong key', False)
except SiFT_MTP_Error:
    check('wrong key rejected', True)
a.close(); b.close()
 
print()
print('%d/%d checks passed' % (sum(results), len(results)))