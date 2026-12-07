"""
Test vectors from Team 02's SiFT v0.7 specification.
Reproduces the example values to verify we understand the crypto correctly.
"""
import hashlib, hmac
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import HKDF
from Crypto.Hash import SHA256

# ============================================================
# Values from the spec's example
# ============================================================

# Client random (32 bytes)
client_random_hex = "d739078fbbe6e66c4048bb497048d484e613b5204abf32ea7f2e65a6c1d499dc"

# Client ephemeral X25519 public key (32 bytes)
client_ecdh_pk_hex = "f176b3bc65965f3ffe5daf62e6f4b9d621a53c82c088c00bb36229902ef85f4c"

# Server random (32 bytes)
server_random_hex = "ca57aec1fb3f5431978e5a144c3ed146f840cdc20f0bc1e311481a253cde713b"

# Server ephemeral X25519 public key (32 bytes)
server_ecdh_pk_hex = "3ff28b90109f1d900f060d9f13f4ce50a9b7bce8b0459fa85247e200e11e7906"

# Server long-term Ed25519 public key (DER SubjectPublicKeyInfo, 44 bytes)
pk_srv_hex = "302a300506032b65700321005b794528eaf3014b511b1b0333b98c39f5a5f771ad65d60c0b43753fae36191d"

# Signature (64 bytes)
signature_hex = "d9b5c384cbeb462efff3a8070a3863b6e2186f915ac0cd29e64f1d0ea5f4446c862882bde6bee4e339a69e13f60f2ec37f0155e34a54d2010ab2d9476f02770a"
# Note: signature is 128 hex chars = 64 bytes, but the spec shows it split across lines
# Let me check - the spec shows it on one line actually. Let me recount.

# Expected values
expected_Z = "6cb8b0f0581510984d89f09f8932f8db02bc774144b0ac418bb8adfa5532cc02"
expected_transcript_hash = "302090dae8ce1e21d9df56c56ab6cd79d5bc2f7ac571baaa5cf976f99cdf5cc7"
expected_mtp_key = "b5add174dc8810e08d452bbecb1470d1f3f500e51e6642c9f8cd8b0bf7e1c5ae"
expected_fingerprint = "f9c8f95ba6c20e3795af173ad931dd8f3208f238e09f6bf1bce9ad10cd5388c2"

# ============================================================
# Step 1: Reconstruct the payloads exactly as the spec defines
# ============================================================

# init_req payload (129 bytes): <client_random>\n<client_ecdh_public_key>
init_req_payload = (client_random_hex + "\n" + client_ecdh_pk_hex).encode('utf-8')
print(f"init_req_payload length: {len(init_req_payload)} (expected 129)")
assert len(init_req_payload) == 129, f"Wrong length: {len(init_req_payload)}"

# init_res payload (347 bytes): <server_random>\n<server_ecdh_pk>\n<pk_srv>\n<signature>
init_res_payload = (server_random_hex + "\n" + server_ecdh_pk_hex + "\n" + pk_srv_hex + "\n" + signature_hex).encode('utf-8')
print(f"init_res_payload length: {len(init_res_payload)} (expected 347)")
assert len(init_res_payload) == 347, f"Wrong length: {len(init_res_payload)}"

# ============================================================
# Step 2: Verify the fingerprint
# ============================================================

# Fingerprint = SHA-256 of the DER SubjectPublicKeyInfo bytes (44 bytes)
pk_srv_bytes = bytes.fromhex(pk_srv_hex)
fingerprint = hashlib.sha256(pk_srv_bytes).hexdigest()
print(f"\nFingerprint:  {fingerprint}")
print(f"Expected:     {expected_fingerprint}")
assert fingerprint == expected_fingerprint, "FINGERPRINT MISMATCH"
print("✓ Fingerprint matches!")

# ============================================================
# Step 3: Verify Z (the X25519 shared secret)
# We can't compute this without private keys, but we can verify
# the key derivation FROM Z
# ============================================================

Z = bytes.fromhex(expected_Z)

# ============================================================
# Step 4: Transcript hash
# transcript_hash = SHA-256(init_req_payload + init_res_payload)
# ============================================================

transcript_hash = hashlib.sha256(init_req_payload + init_res_payload).hexdigest()
print(f"\nTranscript hash:  {transcript_hash}")
print(f"Expected:         {expected_transcript_hash}")
assert transcript_hash == expected_transcript_hash, "TRANSCRIPT HASH MISMATCH"
print("✓ Transcript hash matches!")

# ============================================================
# Step 5: Key derivation
# salt = client_random + server_random (as byte strings, 64 bytes)
# info = "SiFT v0.7 MTP key" + transcript_hash (as bytes)
# mtp_key = HKDF-SHA256(IKM=Z, salt=salt, info=info, L=32)
# ============================================================

client_random_bytes = bytes.fromhex(client_random_hex)
server_random_bytes = bytes.fromhex(server_random_hex)
salt = client_random_bytes + server_random_bytes
transcript_hash_bytes = bytes.fromhex(transcript_hash)
info = b"SiFT v0.7 MTP key" + transcript_hash_bytes

# PyCryptodome's HKDF function
mtp_key = HKDF(Z, 32, salt, SHA256, context=info)
mtp_key_hex = mtp_key.hex()

print(f"\nmtp_key:  {mtp_key_hex}")
print(f"Expected: {expected_mtp_key}")
assert mtp_key_hex == expected_mtp_key, "MTP KEY MISMATCH"
print("✓ MTP key matches!")

# ============================================================
# Step 6: Verify login request MTP message
# Payload: "alice\naaa" (9 bytes)
# sqn = 0x0002, key = mtp_key
# ============================================================

# From the spec example:
expected_hdr = bytes.fromhex("00070000002500024726538a19160000")
expected_epd = bytes.fromhex("c1db2ba97ad28e57b0")
expected_mac = bytes.fromhex("a2bcb169802591101e84d67f")

login_payload = b"alice\naaa"
print(f"\nLogin payload length: {len(login_payload)} (expected 9)")

# Reconstruct nonce from header fields
# From the header: sqn = 0002, rnd = 4726538a1916
sqn_bytes = expected_hdr[6:8]   # 00 02
rnd_bytes = expected_hdr[8:14]  # 4726538a1916

# Try nonce = sqn + rnd (8 bytes) as Team 02's spec says
nonce = sqn_bytes + rnd_bytes
print(f"Nonce (8-byte): {nonce.hex()}")

cipher = AES.new(mtp_key, AES.MODE_GCM, nonce=nonce, mac_len=12)
cipher.update(expected_hdr)
epd, mac = cipher.encrypt_and_digest(login_payload)

print(f"\nEPD:      {epd.hex()}")
print(f"Expected: {expected_epd.hex()}")
print(f"MAC:      {mac.hex()}")
print(f"Expected: {expected_mac.hex()}")
assert epd == expected_epd, "EPD MISMATCH"
assert mac == expected_mac, "MAC MISMATCH"
print("✓ Login MTP message matches!")

print("\n" + "=" * 50)
print("ALL TEST VECTORS PASSED")
print("=" * 50)
