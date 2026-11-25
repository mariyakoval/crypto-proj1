#python3

# tests of the Init Protocol (to be executed in the server folder)

import socket, sys, threading, hashlib, os, tempfile, time
from Crypto.PublicKey import ECC
from Crypto.Protocol import DH
from Crypto.Signature import eddsa
from siftprotocols import siftinit
from siftprotocols.siftinit import SiFT_INIT, SiFT_INIT_Error, load_server_key, raw_public_key, fingerprint

h = bytes.fromhex

# values of the example connection in the v0.7 specification
EXPECTED = {
    'ClientHello': '0007000100000048d42dadf1e666b7009ba5759868f1ee774172353455eb0077'
                   'a6a05063eaec231b72269ce7e0666ecf80e18b6cd7ba1e24acde13bd155aa5a6'
                   'eafe6538adfb31b5',
    'ServerHello': '00070002000000a845f66b65448e242513ed61d0251b49ac3161e2b044176575'
                   'a622109dab0370723b28a9547ebca4ca0f72ead557f24e01835318219da02783'
                   '17a186ec858d691d5bf7d842ad28c17d47d9d421c31b676acd846ad602bd29f0'
                   'ac55bca31c778de8d4cb937ce08f730cdc85318f01ab10f22b99823be80d75c5'
                   'bf6483d5955da1085f6abbd7704b2329144651d80704714084f93dd94e5b09d9'
                   '6250c9d253a6c700',
    'CF': '0007000300000028a9fb3955d44d9ba19e286d7563efefeaf0b5c4a964932752'
          'e4cb950056578e3a',
    'SF': '0007000400000028261dbf8fbab745ac4c183d2c4af771de07b25f0476ba00f4'
          '0e4f67bb0b618f66',
    'K_cli_to_srv': '6999e8eb6d66683645547a2fd31fd96f8495d02aac33253ccac3830065fcec08',
    'K_srv_to_cli': '4ad3a6475fbd62e76609ca33e9d408c17ae32d0b083ab0b2b2644572fa37e129',
    'fingerprint': '7a4ebcc7025e105315ee27e42ff0e0b6401d1838344fce95f236a72e475c490a',
}

ex = lambda name: hashlib.sha256(b'SiFT v0.7 example ' + name.encode()).digest()

results = []
def check(name, ok):
    results.append(ok)
    print(('PASS  ' if ok else 'FAIL  ') + name)

SERVER_KEY = eddsa.import_private_key(ex('SK_srv'))
yes = lambda fp: True

def make_pair():
    a, b = socket.socketpair()
    ia, ib = SiFT_INIT(a), SiFT_INIT(b)
    ia.DEBUG = ib.DEBUG = False
    return a, b, ia, ib

# runs f in a thread; the result is stored in out[name]
def start(out, name, f, *args):
    def run():
        try: out[name] = f(*args)
        except SiFT_INIT_Error as e: out[name] = e
        except Exception as e: out[name] = ('unexpected', e)
    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t

def recv_n(s, n):
    data = b''
    while len(data) < n:
        c = s.recv(n - len(data))
        if not c: return data
        data += c
    return data

# executes Init via a man-in-the-middle, who can modify the 4 messages
def run(accept=yes, key=SERVER_KEY, tamper=None, setup=None):
    (c, m1), (m2, s) = socket.socketpair(), socket.socketpair()
    ic, isrv = SiFT_INIT(c), SiFT_INIT(s)
    for i in (ic, isrv): i.DEBUG = False; i.timeout = 2; i.timeout_user = 2
    if setup: setup(ic, isrv)
    out, msgs = {}, []
    ts = [start(out, 'c', ic.handle_init_client, accept), start(out, 's', isrv.handle_init_server, key)]
    for k, (src, dst, n) in enumerate(((m1, m2, 72), (m2, m1, 168), (m1, m2, 40), (m2, m1, 40))):
        msg = recv_n(src, n)
        if len(msg) < n: break
        msgs.append(msg)
        if tamper: msg = tamper(k, msg)
        try: dst.sendall(msg)
        except OSError: break
    # on failure, the closing of one side is seen by the other side
    for x in (m1, m2):
        try: x.shutdown(socket.SHUT_WR)
        except OSError: pass
    for t in ts: t.join(10)
    for x in (c, m1, m2, s): x.close()
    return out.get('c'), out.get('s'), msgs

failed = lambda r: isinstance(r, SiFT_INIT_Error)

# ---------- 1. the example of the specification is reproduced byte for byte ----------
def setup_example(ic, isrv):
    ic.generate_ephemeral_key =   lambda: DH.import_x25519_private_key(ex('sk_cli'))
    isrv.generate_ephemeral_key = lambda: DH.import_x25519_private_key(ex('sk_srv'))
nonces = iter((ex('nonce_cli'), ex('nonce_srv')))
real_rng = siftinit.get_random_bytes
siftinit.get_random_bytes = lambda n: next(nonces)
shown = []
def show(fp): shown.append(fp); return True
kc, ks, msgs = run(accept=show, setup=setup_example)
siftinit.get_random_bytes = real_rng
for k, name in enumerate(('ClientHello', 'ServerHello', 'CF', 'SF')):
    check('message matches spec: ' + name, len(msgs) > k and msgs[k] == h(EXPECTED[name]))
check('keys match spec (client)', kc == (h(EXPECTED['K_cli_to_srv']), h(EXPECTED['K_srv_to_cli'])))
check('keys match spec (server)', ks == kc)
check('fingerprint matches spec and shown once', shown == [EXPECTED['fingerprint']])

# ---------- 2. successful executions ----------
kc1, ks1, m1 = run()
kc2, ks2, m2 = run()
check('both parties have the same keys', kc1 == ks1 and kc2 == ks2 and not failed(kc1))
check('four different keys in two connections', len(set(kc1 + kc2)) == 4 and all(len(k) == 32 for k in kc1 + kc2))
check('ephemeral keys and nonces are fresh', all(m1[k][8:72] != m2[k][8:72] for k in (0, 1)))

# ---------- 3. the user's decision ----------
for val in (False, None, 'n', 'yes', 1):
    c, s, m = run(accept=lambda fp: val)
    check('not accepted key (%r): both fail, nothing is sent after the hello messages' % (val,), failed(c) and failed(s) and len(m) == 2)

# ---------- 4. man-in-the-middle ----------
# every single modified byte must be detected by both parties
flip = lambda m, i: m[:i] + bytes([m[i] ^ 1]) + m[i+1:]
for k, n, name in ((0, 72, 'client hello'), (1, 168, 'server hello'), (2, 40, 'client finished')):
    ok = True
    for i in range(n):
        asked = []
        def acc(fp): asked.append(fp); return True
        c, s, m = run(accept=acc, tamper=lambda kk, msg: flip(msg, i) if kk == k else msg)
        if not (failed(c) and failed(s)): ok = False; print('   byte', i, c, s)
        if k == 1 and asked: ok = False; print('   user asked despite of invalid server hello, byte', i)
    check('each flipped byte is detected: ' + name, ok)
ok = True
for i in range(40):
    c, s, m = run(tamper=lambda kk, msg: flip(msg, i) if kk == 3 else msg)
    ok &= failed(c) # the server is ready at this point, it is the client who stops
check('each flipped byte is detected: server finished', ok)

# the attacker replaces the server's key with its own one and signs the modified hello
evil = ECC.generate(curve='Ed25519')
sent = {}
def replace_key(k, msg):
    if k == 0: sent['ch'] = msg
    if k == 1:
        u = msg[:72] + raw_public_key(evil)
        return u + eddsa.new(evil, 'rfc8032').sign(b'SiFT v0.7' + sent['ch'] + u)
    return msg
seen = []
def compare(fp): seen.append(fp); return fp == fingerprint(raw_public_key(SERVER_KEY))
c, s, m = run(accept=compare, tamper=replace_key)
check('replaced server key is shown with a different fingerprint and can be rejected', failed(c) and failed(s) and seen == [fingerprint(raw_public_key(evil))])
c, s, m = run(accept=yes, tamper=replace_key)
check('replaced server key, accepted by careless user: the transcripts differ, both fail', failed(c) and failed(s))

# the attacker replaces the server's ephemeral key, but cannot sign
x = ECC.generate(curve='Curve25519')
c, s, m = run(tamper=lambda k, msg: msg[:8] + raw_public_key(x) + msg[40:] if k == 1 else msg)
check('replaced server ephemeral key', failed(c) and failed(s))

# replayed messages of an earlier connection
c, s, m = run(tamper=lambda k, msg: m1[1] if k == 1 else msg)
check('replayed server hello', failed(c) and failed(s))
c, s, m = run(tamper=lambda k, msg: m1[k] if k in (0, 2) else msg)
check('replayed client messages', failed(s))
def reflect(k, msg):
    if k == 2: sent['cf'] = msg
    return msg[:8] + sent['cf'][8:] if k == 3 else msg
c, s, m = run(tamper=reflect)
check('client finished value reflected as server finished', failed(c))

# low order X25519 public keys
LOW = [bytes(32), bytes([1]) + bytes(31),
       h('e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800'),
       h('5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157'),
       h('ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'),
       h('edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'),
       h('eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f')]
ok = True
for p in LOW:
    c, s, m = run(tamper=lambda k, msg: msg[:8] + p + msg[40:] if k == 0 else msg)
    ok &= failed(s) and len(m) == 1
check('low order client_pk: server closes the connection without sending anything', ok)
ok = True
for p in LOW:
    def low(k, msg):
        if k == 0: sent['ch'] = msg
        if k == 1:
            u = msg[:8] + p + msg[40:104] # signed with the real key, i.e., by a malicious server
            return u + eddsa.new(SERVER_KEY, 'rfc8032').sign(b'SiFT v0.7' + sent['ch'] + u)
        return msg
    c, s, m = run(tamper=low)
    ok &= failed(c) and len(m) == 2
check('low order server_pk: client closes the connection', ok)

# ---------- 5. malformed messages sent directly to the server ----------
def to_server(data, timeout=1, shut=False):
    a, b, ia, ib = make_pair()
    ib.timeout = ib.timeout_user = timeout
    out = {}
    t = start(out, 's', ib.handle_init_server, SERVER_KEY)
    a.sendall(data)
    if shut: a.shutdown(socket.SHUT_WR)
    t.join(5)
    a.settimeout(2)
    try: reply = a.recv(1000)
    except OSError: reply = b''
    a.close()
    return failed(out.get('s')) and reply == b''
ch = m1[0]
check('huge length: rejected without reading the body', to_server(ch[:4] + b'\xff\xff\xff\xff'))
check('wrong length', to_server(ch[:4] + b'\0\0\0\x49' + ch[8:] + b'x'))
check('wrong version', to_server(b'\0\x06' + ch[2:]))
check('MTP login request instead of client hello', to_server(h('0007000000250001c5afb3c9ed9a0000') + bytes(21)))
check('wrong message type (client finished first)', to_server(m1[2]))
check('incomplete message, then connection closed', to_server(ch[:40], shut=True))
check('incomplete message, then silence (timeout)', to_server(ch[:40]))
check('nothing is sent (timeout)', to_server(b''))

# a slow peer cannot extend the timeout by sending the message byte by byte
a, b, ia, ib = make_pair(); ib.timeout = 1
out = {}; t0 = time.monotonic()
t = start(out, 's', ib.handle_init_server, SERVER_KEY)
for i in range(30):
    try: a.sendall(ch[i:i+1])
    except OSError: break
    time.sleep(0.1)
t.join(5)
check('byte by byte sending does not extend the timeout', failed(out.get('s')) and time.monotonic() - t0 < 2)
a.close()

# ---------- 6. the server's key file ----------
def key_error(*args):
    try: load_server_key(*args)
    except SiFT_INIT_Error: return True
    return False
key = load_server_key('server_key.pem', 'ait-budapest')
check('server_key.pem can be loaded with the passphrase', key.curve == 'Ed25519' and key.has_private())
check('wrong passphrase', key_error('server_key.pem', 'ait-vienna'))
check('empty passphrase', key_error('server_key.pem', ''))
check('missing key file', key_error('no_such_file.pem', 'ait-budapest'))
with tempfile.TemporaryDirectory() as d:
    def write(text):
        p = os.path.join(d, 'k.pem')
        with open(p, 'w') as f: f.write(text)
        return p
    pem = open('server_key.pem').read()
    prot = dict(passphrase='p', use_pkcs8=True, protection='PBKDF2WithHMAC-SHA512AndAES256-CBC')
    check('corrupted key file', key_error(write(pem[:100] + ('A' if pem[100] != 'A' else 'B') + pem[101:]), 'ait-budapest'))
    check('truncated key file', key_error(write(pem[:120]), 'ait-budapest'))
    check('private key without passphrase protection', key_error(write(SERVER_KEY.export_key(format='PEM')), ''))
    check('key of another type', key_error(write(ECC.generate(curve='P-256').export_key(format='PEM', **prot)), 'p'))

print()
print('%d/%d checks passed' % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
