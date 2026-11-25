# Simple File Transfer v0.7

This document specifies version 0.7 of the Simple File Transfer (SiFT) protocol. SiFT can be used by a client to send file commands to a server, which executes those commands. SiFT supports the following 7 commands (same as for SiFT v0.6):

- __pwd__ --> Print current working directory: Returns to the client the name of the current working directory on the server.
- __lst__ --> List content of the current working directory: Returns to the client the list of files and directories in the current working directory on the server. 
- __chd__ --> Change directory: Changes the current working directory on the server. The name of the target directory is provided as an argument to the chd command.
- __mkd__ --> Make directory: Creates a new directory on the server. The name of the directory to be created is provided as an argument to the mkd command.
- __del__ --> Delete file or directory: Deletes a file or a directory on the server. The name of the file or directory to be deleted is provided as an argument to the del command.
- __upl__ --> Upload file: Uploads a file from the client to the server. The name of the file to be uploaded is provided as an argument to the upl command and the file is put in the current working directory on the server.
- __dnl__ --> Download file: Downloads a file from the current working directory of the server to the client. The name of the file to be downloaded is provided as an argument to the dnl command.

SiFT allows the client and the server to communicate via a network and execute the above commands remotely. It assumes that the client and the server uses the TCP/IP protocol to establish a connection and to send data reliably to each other. By reliability, we mean that the bytes sent by a party arrive to the other party, and they arrive in the order that they were sent. The SiFT v0.7 server must listen and accept client connection requests on TCP port 5150.

SiFT v0.6 protected messages with a cryptographically secured Message Transfer Protocol (MTP), but it used a static (hard coded) key. SiFT v0.7 fixes this weakness by adding a new sub-protocol, the Init Protocol, which establishes a fresh shared secret between the client and the server on each new TCP connection. The keys used by MTP are derived from this shared secret and replace the static key. The server authenticates itself in the Init Protocol with a long-term signing key, the public part of which is accepted or rejected by the user based on its SHA-256 hash.

The server's long-term public signing key is denoted by PK_srv, and its corresponding private signing key is denoted by SK_srv.

Throughout this document, || denotes the concatenation of byte strings, ASCII("...") denotes the ASCII encoding of a string (without any terminating byte), and all integers are encoded in big endian byte order unless stated otherwise.

## Overview of sub-protocols

SiFT v0.7 has the following sub-protocols: Init Protocol, Message Transfer Protocol (MTP), Login Protocol, Commands Protocol, Upload Protocol, and Download Protocol. The following figure shows how these sub-protocols are related to each other: 

```
                   +--------------+  +-----------------+  +---------------+  +-----------------+
                   |Login Protocol|  |Commands Protocol|  |Upload Protocol|  |Download Protocol|
                   +--------------+  +-----------------+  +---------------+  +-----------------+
+---------------+  +---------------------------------------------------------------------------+
| Init Protocol |=>|                     Message Transfer Protocol (MTP)                       |
+---------------+  +---------------------------------------------------------------------------+
+----------------------------------------------------------------------------------------------+
|                                           TCP/IP                                             |
+----------------------------------------------------------------------------------------------+
                          (=> : keys passed once, when Init is completed)
```

The Init Protocol is executed immediately after a connection is established. It runs directly on top of TCP, because MTP cannot be used before its keys exist. The Init Protocol transfers the server's public signing key to the client, establishes a fresh shared secret, derives the keys used by MTP, and confirms that both parties have the same keys. The client displays the SHA-256 hash of the server's public key and asks the user to accept or reject the key.

After the successful execution of Init, all messages are carried by the Message Transfer Protocol (MTP), which provides cryptographic protection to them. Messages are encrypted, their integrity and authenticity are protected, and sequence numbers are used to detect replayed, re-ordered, and deleted messages. 

The Init Protocol authenticates the server to the client. The Login Protocol is then used to authenticate the client to the server via a username / password mechanism, right after the successful completion of the Init Protocol. After the Login Protocol, the Commands Protocol is used to send file commands of the client to the server and responses to those commands. Moreover, the upload command is followed by the execution of the Upload Protocol, which is responsible for the actual upload of the selected file to the server, and the download command is followed by the execution of the Download Protocol, which is responsible for the actual download of the selected file from the server. All messages of the Login, Commands, Upload, and Download Protocols are cryptographically protected by MTP.

### Changes with respect to SiFT v0.6

- The Init Protocol is added, and the static all-zero key of MTP is replaced with keys derived by the Init Protocol.
- MTP uses a separate AES key in each direction, instead of a single key.
- The version number in messages is `00 07`.
- The AES-GCM nonce is extended from 8 to 12 bytes by prefixing it with four `00` bytes. This is the nonce length recommended for GCM, with which the initial counter block is formed directly from the nonce and no hashing of the nonce is needed.
- A received sequence number must be exactly the next one, not just larger than the last one. As TCP is reliable and preserves the order of the bytes sent, a gap can only be caused by an attack.
- The reserved field of the MTP header is verified by the receiver.
- The Login, Commands, Upload, and Download Protocols are unchanged.

## SiFT v0.7 Init Protocol 

The SiFT v0.7 Init Protocol establishes a fresh shared secret between the client and the server when a new connection is established. It uses ephemeral elliptic curve Diffie-Hellman key agreement based on X25519. The server authenticates the key exchange by signing the handshake transcript with its long-term Ed25519 private signing key. Both parties use HKDF-SHA256 to derive the MTP keys from the shared secret. Finally, they confirm that they have derived the same key material by exchanging confirmation messages.

### Security objectives and assumptions

The attacker is assumed to have full control over the network: it can read, modify, delete, inject, replay, and re-order the bytes sent between the client and the server, and it can open connections to the server and accept connections from clients.

Against such an attacker, the Init Protocol aims at providing the following security guarantees:

- __Server authentication__: If the client completes Init, then it did so with the party that possesses SK_srv. _Why_: the client is going to send a password and files; it must know who will receive them. _How_: the server signs its own and the client's contributions, including the fresh client nonce and client public key. The client accepts PK_srv only after the user has checked its SHA-256 hash.
- __Secrecy of the shared secret__: Only the client and the authenticated server can compute the shared secret and the derived keys, even if the attacker is active. _Why_: the security of all later messages depends on these keys. _How_: the shared secret is the result of an X25519 key agreement, and a man-in-the-middle attacker cannot replace the server's X25519 public key, because it is signed, nor the client's, because the signature received by the client would then not match the client's own message.
- __Freshness and key independence__: Each connection has new keys, and the compromise of the keys of one connection does not help in attacking another one. _Why_: otherwise MTP messages recorded in one connection could be replayed in another one. _How_: both parties contribute a new X25519 key pair and a new 32-byte random nonce in every connection, and all of these are bound to the derived keys through the transcript hash.
- __Forward secrecy__: An attacker that obtains SK_srv cannot decrypt connections recorded earlier. _Why_: SK_srv is used for a long time and it protects many connections. _How_: SK_srv is used only for signing. The shared secret depends only on ephemeral private keys, which are discarded as described below.
- __Integrity of the handshake__: The parties can complete Init only if they have seen exactly the same init messages. _Why_: otherwise the attacker could influence the outcome, e.g., by changing the version number. _How_: the server signature covers the client hello and the server hello, and the key derivation and the confirmation values depend on the hash of the complete transcript. There is only one version and one set of algorithms, so there is nothing to negotiate and, hence, to downgrade.
- __Key confirmation__: When Init is completed, each party knows that the other party has computed the same keys. _Why_: an unsuccessful key establishment must be detected before any password is sent. _How_: both parties send a MAC on the transcript hash with a key that is derived from the shared secret and used only for this purpose.

The Init Protocol does __not__ authenticate the client: anybody can complete Init with the server. Client authentication is the responsibility of the Login Protocol. Protecting the username and the password by MTP binds them to the keys established with the authenticated server, so they cannot be learned or re-used in another connection by the attacker.

The above guarantees hold under the following assumptions:

- The user compares the displayed hash with a trusted one, obtained from the server's administrator via an independent and authentic channel (e.g., in person). If the user accepts a hash without checking it, then a man-in-the-middle attacker can impersonate the server, and no protocol can prevent this.
- SK_srv is known only to the server. An attacker that obtains SK_srv can impersonate the server until PK_srv is revoked by the administrator, i.e., until users are told not to accept its hash anymore.
- The client and the server computers are not compromised during the connection, and both have a cryptographically secure random number generator.
- X25519, Ed25519, SHA-256, HKDF, HMAC, and AES-GCM are secure.

The following are not among the objectives: protection against denial of service attacks (e.g., an attacker can always break a connection), hiding the length and timing of messages, hiding the identity of the server (PK_srv is sent in clear), and protection against quantum computers.

### Cryptographic algorithms and values

The SiFT v0.7 Init Protocol uses the following cryptographic algorithms:

- __X25519__ (RFC 7748) for key agreement. Public keys and the shared secret are 32 bytes long. Public keys are encoded as specified in RFC 7748 (u-coordinate in little endian byte order).
- __Ed25519__ (pure Ed25519 as specified in RFC 8032, i.e., without pre-hashing and context) for the server's digital signature. Public keys are 32 bytes, signatures are 64 bytes long, encoded as specified in RFC 8032.
- __SHA-256__ for calculating the hash of PK_srv (called fingerprint) and the transcript hash.
- __HKDF__ with SHA-256 (RFC 5869) for key derivation.
- __HMAC__ with SHA-256 (RFC 2104) for key confirmation. Values are 32 bytes long and they are not truncated.

SK_srv is used only for signing in the SiFT v0.7 Init Protocol. It must not be used for any other purpose.

### Server key management

The Ed25519 key pair of the server is generated once, before the server is started for the first time. The private key SK_srv must be stored in a file in encrypted form, under the protection of a passphrase (PKCS#8 EncryptedPrivateKeyInfo in PEM encoding, using a password-based key derivation function with a random salt and AES-256). The passphrase must not be stored together with the file; it should be asked from the operator when the server is started. For the purposes of this assignment, the passphrase is `ait-budapest`.

The server loads SK_srv when it is started, and computes PK_srv from it. If the file does not exist, cannot be decrypted, or does not contain an Ed25519 private key, then the server must not accept connections. The server should display the fingerprint of PK_srv when it is started, such that the administrator can communicate it to the users.

### Message exchange

The Init Protocol consists of four messages:

```
Client                                                Server
  |                                                      |
  |--- init_client_hello ------------------------------->|
  |    client_pk, nonce_cli                              |
  |                                                      |
  |<-- init_server_hello --------------------------------|
  |    server_pk, nonce_srv, PK_srv, signature           |
  |                                                      |
  |  Client verifies the server's signature              |
  |  Display SHA-256(PK_srv); user accepts or rejects    |
  |                                                      |
  |  Both derive the shared secret and the keys          |
  |                                                      |
  |--- init_client_finished ---------------------------->|
  |    client_finished                                   |
  |                                                      |
  |<-- init_server_finished -----------------------------|
  |    server_finished                                   |
  |                                                      |
  |  Init complete, keys are passed to MTP               |
  |                                                      |
  |=== MTP login_req ===================================>|
  |<== MTP login_res ====================================|
  |                                                      |
```

### Message formats

SiFT v0.7 Init messages have an 8-byte header, which is followed by the message body:

```
	+---+---+---+---+---+---+---+---+
	|  ver  |  typ  |      len      |
	+---+---+---+---+---+---+---+---+
	|                               |
	.             body              .
	|                               |
	+---+---+---+---+---+---+---+---+
```

The header consists of the following fields:

- __ver__: A 2-byte _version number_ field, which has the same meaning as in MTP. It must be `00 07`.
- __typ__: A 2-byte _message type_ field. The types of Init messages are listed below. They are interpreted only within the Init Protocol and they are different from all MTP message types.
- __len__: A 4-byte _message length_ field that contains the length of the entire message (including the header) in bytes (using big endian byte order).

Each message type has a fixed length:

| typ     | message                | len (decimal) | len (bytes)   | body |
|---------|------------------------|---------------|---------------|------|
| `00 01` | _init_client_hello_    | 72            | `00 00 00 48` | client_pk (32) \|\| nonce_cli (32) |
| `00 02` | _init_server_hello_    | 168           | `00 00 00 a8` | server_pk (32) \|\| nonce_srv (32) \|\| PK_srv (32) \|\| signature (64) |
| `00 03` | _init_client_finished_ | 40            | `00 00 00 28` | client_finished (32) |
| `00 04` | _init_server_finished_ | 40            | `00 00 00 28` | server_finished (32) |

The body fields are the following:

- __client_pk__, __server_pk__: The ephemeral X25519 public keys of the client and the server, respectively.
- __nonce_cli__, __nonce_srv__: The fresh random nonces of the client and the server, respectively.
- __PK_srv__: The long-term Ed25519 public key of the server (raw 32-byte encoding).
- __signature__: The Ed25519 signature of the server, specified below.
- __client_finished__, __server_finished__: The key confirmation values of the client and the server, respectively, specified below.

In the rest of this section, ClientHello denotes the complete 72-byte init_client_hello message, and ServerHello denotes the complete 168-byte init_server_hello message, both with their headers.

### Processing

Each Init message is sent exactly once and in the order shown in the message exchange above. A receiving party first reads the 8-byte header, and verifies that ver is `00 07`, typ is the type of the single message expected at that point, and len is the fixed length of that message type. It reads the body only if these verifications are successful. Any failed verification is handled as described under Error handling.

1. __Client hello__: After establishing the TCP connection, the client generates an ephemeral X25519 key pair (sk_cli, client_pk) and a fresh 32-byte random nonce_cli, and sends the init_client_hello message.

2. __Server hello__: When the server receives the init_client_hello message, it generates an ephemeral X25519 key pair (sk_srv, server_pk) and a fresh 32-byte random nonce_srv, computes the signature as specified below, and sends the init_server_hello message.

3. __Server verification__: When the client receives the init_server_hello message, it verifies the signature with the received PK_srv. Only if the signature is correct, the client computes the fingerprint SHA-256(PK_srv), where the input is the raw 32-byte public key, displays it to the user as 64 hexadecimal characters, and asks the user to accept or reject the key. The client continues only if the user explicitly accepts the key. The question must be answered in every connection, and there must be no default answer that accepts the key.

4. __Shared secret__: Both parties compute the shared secret SS from their own ephemeral private key and the ephemeral public key of the other party:

	```
	SS = X25519(sk_cli, server_pk)    (client)
	SS = X25519(sk_srv, client_pk)    (server)
	```
	
	Both computations result in the same 32-byte value. If a public key is rejected by the X25519 implementation or the result is the all-zero value (i.e., a low order point was received), then the verification fails. 

5. __Key derivation__: Both parties compute the transcript hash and derive the keys as specified below.

6. __Client finished__: The client computes client_finished and sends the init_client_finished message. 

7. __Server finished__: When the server receives the init_client_finished message, it computes the expected value of client_finished and compares it to the received value in constant time. If they are equal, then the server computes server_finished and sends the init_server_finished message. With this, the Init Protocol is completed at the server.

8. __Completion__: When the client receives the init_server_finished message, it computes the expected value of server_finished and compares it to the received value in constant time. If they are equal, then the Init Protocol is completed at the client.

The client must not send any MTP message (in particular, the login request, which contains the password) before Init is completed at the client. The server must not send or process any MTP message before Init is completed at the server.

#### Server signature

ServerHelloUnsigned denotes the first 104 bytes of ServerHello, i.e., ServerHello without the signature field. Its header is identical to the header of ServerHello, so its len field is `00 00 00 a8` (168), and not 104. The signed data (185 bytes) and the signature are the following:

```
SigData   = ASCII("SiFT v0.7") || ClientHello || ServerHelloUnsigned
signature = Ed25519-Sign(SK_srv, SigData)
```

The client reconstructs SigData from the ClientHello it sent (and not from any received data) and the first 104 bytes of the ServerHello it received, and verifies the signature with Ed25519-Verify and PK_srv.

#### Key derivation

The transcript hash H is computed as follows:

```
H = SHA-256(ASCII("SiFT v0.7 transcript") || ClientHello || ServerHello)
```

The shared secret is never used directly as a key. A pseudorandom key PRK is computed from it with HKDF-Extract, using H as the salt. Then four independent 32-byte keys are derived from PRK with HKDF-Expand, using different info strings:

```
PRK            = HKDF-Extract(salt = H, IKM = SS)
K_cli_to_srv   = HKDF-Expand(PRK, info = ASCII("SiFT v0.7 K_cli_to_srv"),   L = 32)
K_srv_to_cli   = HKDF-Expand(PRK, info = ASCII("SiFT v0.7 K_srv_to_cli"),   L = 32)
K_cli_finished = HKDF-Expand(PRK, info = ASCII("SiFT v0.7 K_cli_finished"), L = 32)
K_srv_finished = HKDF-Expand(PRK, info = ASCII("SiFT v0.7 K_srv_finished"), L = 32)
```

K_cli_to_srv and K_srv_to_cli are the 32-byte AES keys of MTP. A separate key is used in each direction, because the sequence numbers of the two directions overlap: with a single key, the uniqueness of the AES-GCM nonces would depend only on the 6-byte random values, and messages reflected to their sender would have a valid mac. K_cli_finished and K_srv_finished are used only for key confirmation.

#### Key confirmation

```
client_finished = HMAC-SHA256(key = K_cli_finished, message = H)
server_finished = HMAC-SHA256(key = K_srv_finished, message = H)
```

#### Passing the keys to MTP and discarding secrets

When Init is completed, K_cli_to_srv and K_srv_to_cli are passed to MTP. The client uses K_cli_to_srv for sending and K_srv_to_cli for receiving; the server uses K_srv_to_cli for sending and K_cli_to_srv for receiving. MTP starts with both its sending and receiving sequence numbers set to 0.

The ephemeral private keys, SS, PRK, K_cli_finished, and K_srv_finished must be discarded when Init is completed or aborted, and the MTP keys must be discarded when the connection is closed. Discarding means that the party keeps no reference to the value and never uses it again; in addition, the memory should be overwritten if the programming language makes this possible (e.g., in Python, it is not possible for immutable byte strings, so there the memory is only released). None of these values may be written into files or logs.

#### Error handling

Init is aborted if a message with an unexpected version, type, or length is received, the signature is invalid, the user rejects the key, the shared secret is invalid, a finished value is incorrect, the connection is broken, or a timeout expires. The party that detects the problem must close the connection without sending any error message, and it must not derive or use any keys of the aborted execution. The server must remain able to serve its other clients. A new attempt requires a new connection and a new execution of Init with new ephemeral keys and nonces.

In order to not wait forever, a party should limit the time it waits for each Init message (e.g., 10 seconds). When waiting for init_client_finished, the server should use a longer limit (at least 2 minutes), because the user needs time for checking the fingerprint. 

## SiFT v0.7 Message Transfer Protocol 

The SiFT v0.7 Message Transfer Protocol (MTP) uses cryptography to encrypt SiFT messages (i.e., commands and their arguments sent by the client to the server and the server's responses to them, as well as the files that are uploaded to or downloaded from the server), to protect their integrity, and to ensure their authenticity. MTP also uses sequence numbering of messages to protect against replay attacks. 

More specifically, SiFT v0.7 MTP uses AES in GCM mode, which provides encryption, integrity protection, and origin authentication of MTP messages. The AES-GCM authentication tag covers all MTP message header fields and the encrypted payload. The header contains a message sequence number explicitly. SiFT v0.7 uses fresh session keys established by the Init Protocol for each TCP connection. Separate keys are used for messages sent in each direction.

### Message formats

SiFT v0.7 MTP messages have the following format:

```
	+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
	|  ver  |  typ  |  len  |  sqn  |          rnd          |  rsv  |
	+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
	|                                                               |
	+                                                               +
	|                                                               |
	.                                                               .
	.                    encrypted payload (epd)                    .
	.                                                               .
	|                                                               |
	+                                                               +
	|                                                               |
	+               +---+---+---+---+---+---+---+---+---+---+---+---+
	|               |                      mac                      |
	+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
```

SiFT v0.7 MTP messages have a 16-byte header that consists of the following fields:

- __ver__: A 2-byte _version number_ field, where the first byte is the major version (i.e., 0 in case of v0.7) and the second byte is the minor version (i.e., 7 in case of v0.7). This means that messages conforming to this specification must start with the byte sequence `00 07`.
- __typ__: A 2-byte _message type_ field that specifies the type of the payload in the message. The following message types are supported by SiFT v0.7:
	- `00 00` : _login_req_ (login request)
	- `00 10` : _login_res_ (login response)
	- `01 00` : _command_req_ (command request)
	- `01 10` : _command_res_ (command response)
	- `02 00` : _upload_req_0_ (upload request containing a file fragment)
	- `02 01` : _upload_req_1_ (upload request containing the last file fragment)
	- `02 10` : _upload_res_ (upload response)
	- `03 00` : _dnload_req_ (download request)
	- `03 10` : _dnload_res_0_ (download response containing a file fragment)
	- `03 11` : _dnload_res_1_ (download response containing the last file fragment)
- __len__: A 2-byte _message length_ field that contains the length of the entire message (including the header) in bytes (using big endian byte order). As the header is 16 and the mac is 12 bytes long, it is at least 28 and at most 65535.
- __sqn__: A 2-byte _message sequence number_ field that contains the sequence number of this message (using big endian byte order).
- __rnd__: A 6-byte _random_ field that contains freshly generated random bytes.
- __rsv__: A 2-byte _reserved_ field which is not used in this version of the protocol (reserved for future versions). The value of this field in messages conforming to this specification must be `00 00`.

The values for the message types are defined according to the following concept:
- The first byte encodes the type of the interaction between the client and the server (i.e., `00` for login, `01` for commands, `02` for upload, and `03` for download).
- The first nibble of the second byte specifies whether the message is a request (i.e., a message sent from the client to the server) or a response (i.e., a message sent from the server to the client). Requests always have `0`, whereas responses always have `1` in this nibble.
- The second nibble of the second byte differentiates sub-types of a given message type. This is relevant only for upload request and  download response messages. Files are uploaded to and downloaded from the server in fragments and sub-types are used to indicate if a message contains a fragment that will be followed by other fragments (value `0`) or the last fragment of the file (value `1`), which will not be followed by further fragments. 

The header is followed by the AES-GCM encrypted payload (__epd__) and the AES-GCM authentication tag (__mac__). The mac field in this version of the protocol must be 12 bytes long. The length of the entire MTP message is therefore 16 + len(epd) + 12 bytes.

### Processing

When a TCP connection is established by the client to the server (serving clients on TCP port 5150), the client and server must first execute the Init Protocol, as specified in the SiFT v0.7 Init Protocol section. The Init Protocol establishes fresh session keys and confirms that both parties possess the derived keys. No MTP messages may be sent or processed before the Init Protocol has completed successfully.

After the Init Protocol, the first MTP message the client must send is a login request (type `00 00`) message and, in case of successful authentication, the server must respond with a login response (type `00 10`) message. After the login exchange, the client sends command requests (type `01 00`) and the server responds with command responses (type `01 10`).

The Init Protocol derives separate 32-byte AES keys for the two directions:
- K_cli_to_srv: used by the client to encrypt messages sent to the server and by the server to decrypt them;
- K_srv_to_cli: used by the server to encrypt messages sent to the client and by the client to decrypt them.

The sequence numbers are maintained independently for each direction. For each direction, the sending sequence number is initially zero and the first MTP message must use sqn = `00 01`. Each subsequent message sent in that direction must use the next sequence number, which is incremented by one. If the maximum value has been used, the connection must be closed and a new connection and Init Protocol exchange must be executed before sending further MTP messages. Hence, at most 65535 messages are protected with the same key, and as sequence numbers never repeat under the same key, the AES-GCM nonces never repeat either.

For building the MTP message that carries the login request, the client generates a fresh 6-byte random value r using a cryptographic random number generator and it fills in the message header fields as follows:
- ver = `00 07`
- typ = `00 00`
- len is calculated as the sum of the length of the header (16), the length of the encrypted payload (same as the length of the payload), and the length of the mac field (12)
- sqn = `00 01` (i.e., message sequence numbering is started from 1) 
- rnd = r (i.e., the 6-byte fresh random value generated before)
- rsv = `00 00`

The client then encrypts the login request payload and produces an authentication tag on the message header and the encrypted payload using AES in GCM mode with K_cli_to_srv. The AES-GCM nonce is the 12-byte string `00 00 00 00` || sqn || rnd. The complete 16-byte MTP header is supplied to AES-GCM as associated data (AAD), so that all header fields are authenticated. The MTP message carrying the login request is formed by concatenating the 16-byte message header, the encrypted payload (epd), and the 12-byte authentication tag (mac).

When the server receives the login request message, it checks the version, message type, message length, reserved field, and sequence number in the header. It then verifies the mac and decrypts the epd field using AES in GCM mode with K_cli_to_srv, the nonce `00 00 00 00` || sqn || rnd obtained from the message header, and the complete header as AAD. The sequence number is accepted only if it is the next expected sequence number. The decrypted payload of the login request contains data (username and password) that allows the authentication of the client to the server.

For building the MTP message that carries the login response, the server generates a fresh 6-byte random value r' using a cryptographic random number generator. It fills in the message header fields as follows:
- ver = `00 07`
- typ = `00 10`
- len is calculated as the sum of the length of the header (16), the length of the encrypted payload (same as the length of the payload), and the length of the mac field (12)
- sqn = `00 01` (i.e., this is the first message from the server to the client) 
- rnd = r' (i.e., the 6-byte fresh random value generated before)
- rsv = `00 00`

The server then encrypts the payload of the login response and produces an authentication tag on the message header and the encrypted payload using AES in GCM mode with K_srv_to_cli and the nonce `00 00 00 00` || sqn || rnd. The complete 16-byte header is supplied as AAD. The MTP message carrying the login response is formed by concatenating the 16-byte message header, the encrypted payload (epd), and the authentication tag (mac).

All subsequent MTP messages are produced in the same way as described above: 
- the message header is produced with the appropriate message type (depending on the payload to be sent), the appropriate length, the next sending sequence number, a fresh 6-byte random value, and rsv = `00 00`;
- the encrypted payload and the mac fields are produced by processing the header and the payload with AES in GCM mode, using the appropriate directional key, the nonce `00 00 00 00` || sqn || rnd, and the complete header as AAD;
- the message is sent and the sending sequence number is updated to the sequence number of the message just sent.

When such an MTP message is received, the receiving party 
- verifies that ver is `00 07`, typ is one of the types listed above, len is at least 28, and rsv is `00 00`;
- verifies that the sequence number sqn is exactly the next expected sequence number for the direction in which the message was sent;
- verifies the mac and decrypts the encrypted payload using AES in GCM mode with the appropriate directional key, the nonce `00 00 00 00` || sqn || rnd, and the complete header as AAD;
- only if all verifications are successful, updates the stored receiving sequence number to the sequence number received in the message header and passes the decrypted payload to the relevant application protocol.

No part of the decrypted payload may be used before the mac has been verified. A message that does not pass all verifications must be silently discarded (no error message is sent in the MTP protocol) and the connection between the client and the server must be closed. Closing the connection is initiated by the receiving party that encountered the offending message. 

## SiFT v0.7 Login, Commands, Upload and Download Protocols

All other protocols (Login, Commands, Upload and Download) are the same as in SiFT v0.6 (which, in turn, are the same as in SiFT v0.5, where their detailed specification can be found). In particular, the client still authenticates itself to the server with a username and a password in the Login Protocol. If the authentication is not successful, then the server closes the connection without sending a login response.

## Examples
The following examples illustrate a sequence of messages sent and received by the client and the server when using the protocols specified in this document. These examples complement the specification above and hopefully help understanding and implementing the protocols of SiFT v0.7. 

All examples belong to the same connection, so they can be reproduced and used as test vectors. For this purpose, the private keys and the random values in the examples are not random, but computed as SHA-256(ASCII("SiFT v0.7 example " + name)), where name is `sk_cli`, `nonce_cli`, `sk_srv`, `nonce_srv`, and `SK_srv` (32-byte Ed25519 seed). The rnd fields of the MTP messages are the first 6 bytes of the same function, where name is `rnd cli <sqn>` or `rnd srv <sqn>`, with the sequence number in decimal (e.g., `rnd cli 1`). These values must never be used in a real execution of the protocol.

### Init Protocol
The private values and the nonces are the following (byte strings printed in hex format):

```
sk_cli     (32): 161883e3f8a2db46a3bdcb39e1f8e6aeb71d0753f1348d108ec0f1853a808148
nonce_cli  (32): 72269ce7e0666ecf80e18b6cd7ba1e24acde13bd155aa5a6eafe6538adfb31b5
sk_srv     (32): e89fb7c0c7096150aea0c6cfe8f4a8835e2774bd6703d26e2001732600c6d49e
nonce_srv  (32): 3b28a9547ebca4ca0f72ead557f24e01835318219da0278317a186ec858d691d
SK_srv     (32): 47ec44fd39388d544648e0ab7554925157f1aafc9c1941a5cb14f4ffc9115489
```

The init_client_hello message (byte string printed in hex format, arranged in lines, and tagged with the field names (and field sizes), but in implementations this should be a continuous sequence of bytes):

```
HDR         (8): 0007000100000048
client_pk  (32): d42dadf1e666b7009ba5759868f1ee774172353455eb0077a6a05063eaec231b
nonce_cli  (32): 72269ce7e0666ecf80e18b6cd7ba1e24acde13bd155aa5a6eafe6538adfb31b5
```

The init_server_hello message:

```
HDR         (8): 00070002000000a8
server_pk  (32): 45f66b65448e242513ed61d0251b49ac3161e2b044176575a622109dab037072
nonce_srv  (32): 3b28a9547ebca4ca0f72ead557f24e01835318219da0278317a186ec858d691d
PK_srv     (32): 5bf7d842ad28c17d47d9d421c31b676acd846ad602bd29f0ac55bca31c778de8
signature  (64): d4cb937ce08f730cdc85318f01ab10f22b99823be80d75c5bf6483d5955da108
                 5f6abbd7704b2329144651d80704714084f93dd94e5b09d96250c9d253a6c700
```

The fingerprint displayed to the user:

```
7a4ebcc7025e105315ee27e42ff0e0b6401d1838344fce95f236a72e475c490a
```

The shared secret, the transcript hash, and the derived keys:

```
SS             (32): a22140817f12905a76e77221c9960a4b3822b1bab699a7634fc68ba930fdc223
H              (32): b8e1cc7172728d247535070afc02e94c3b2fea0acb87b93158882c0a2592cdb1
PRK            (32): 13e86a10ce4989a63f2ff70961f560b3fff01fc352408b2a19c0177392df1849
K_cli_to_srv   (32): 6999e8eb6d66683645547a2fd31fd96f8495d02aac33253ccac3830065fcec08
K_srv_to_cli   (32): 4ad3a6475fbd62e76609ca33e9d408c17ae32d0b083ab0b2b2644572fa37e129
K_cli_finished (32): e74c50bc0aac3a8b2a01decbcf0508b2290d10957cbdf5c7a1bf160af5997df7
K_srv_finished (32): 71b2dc7562066a287c554a797b9778b6a767ba3362e0d39fa8f6c6809c30dad4
```

The init_client_finished message:

```
HDR               (8): 0007000300000028
client_finished  (32): a9fb3955d44d9ba19e286d7563efefeaf0b5c4a964932752e4cb950056578e3a
```

The init_server_finished message:

```
HDR               (8): 0007000400000028
server_finished  (32): 261dbf8fbab745ac4c183d2c4af771de07b25f0476ba00f40e4f67bb0b618f66
```

### Login Protocol
The following is an example for a login request message, when a user with username 'alice' and password 'aaa' is logging in: 

```
alice\n
aaa
```

With K_cli_to_srv, this login request payload is carried by the following MTP message (byte string printed in hex format, arranged in lines, and tagged with the field names (and field sizes), but in implementations this should be a continuous sequence of bytes):

```
HDR (16): 0007000000250001c5afb3c9ed9a0000
EPD  (9): 9a021e4ee5b29d7ef2
MAC (12): 692e740ed8cd4ff973f1121b
```

The following is an example for the corresponding login response message:

```
f76fc58d4ed409c8c1a890a8faaaf51e810d8e4795dcf54c62a09d29eecc114f
```

This hexadecimal number is the SHA-256 hash of the login request (converted to a byte string) in hex format represented as a string.

With K_srv_to_cli, this login response payload is carried by the following MTP message (byte string printed in hex format, arranged in lines, and tagged with the field names (and field sizes), but in implementations this should be a continuous sequence of bytes):

```
HDR (16): 00070010005c0001063a0fdd6f030000
EPD (64): 9ebe7eb3f77e753c6930a69f0a30c4a4
          c0aa915dde32c93dba5c28169788dc31
          084345d1c9b21a8f43000179dbc79703
          9150a5c9c67f08faefbad8e577432efb
MAC (12): 00843bf2b8a02d80b630b9a5
```

### Commands Protocol
Example for a command request, when the user changes to directory `testdir`:

```
chd\n
testdir
```

and its corresponding command response:

```
chd\n
919963f263c2d6889fb91f9fea17abc5f11aa112b9a46a71c3e179ae43c617d3\n
success
```

The command response contains the command (chd) and the SHA-256 hash of the command request above. The operation was successful.

The following is an example for a command request:

```
chd\n
test2
```

that failed:

```
chd\n
59124f965c19a8de84e96bc4dc7445efe085cc98097e9887641ba5691289a499\n
failure\n
Directory does not exist
```

The following is an example for a command request, when the user wants to know the current working directory:

```
pwd
```

and its corresponding command response:

```
pwd\n
a1159e9df3670d549d04524532629f5477ceb7deec9b45e47e8c009506ecb2c8\n
success\n
testdir/
```

So the user is in the directory `testdir`, where they can list the directory content by sending the following command request:

```
lst
```

and they receive the following command response:

```
lst\n
274088a0cde8b724153ed9396a946299f10c19c6cf593a19ce57c52580a32dcb\n
success\n
dGVzdF8xLnR4dA==
```

In the response, the directory listing is encoded in Base64. After decoding, we would get `test_1.txt` (i.e., the directory `testdir` contains a single file called `test_1.txt`).

All these command request and command response messages are carried in MTP messages. E.g., the last command response above is carried by the following MTP message (byte string printed in hex format, arranged in lines, and tagged with the field names (and field sizes)):

```
HDR (16): 00070110007900071f60e71afd490000
EPD (93): e24bcabdaa32d54dd6c5cd156ad1c4e0
          2d2e29c42c5740926a2d0eb045a1c852
          b89d489eeaa7ea48f9317a2f3d9ced5e
          b52bbe08082bc079e1b4dc8ef5e400eb
          beb387e87ec978c80690ccf4638b0dc4
          2072acc67a25a6d6c48fdfcae1
MAC (12): 2a2870426529d47bce6a5bcb
```

### Example for an upload 
The following is an example for an __upl__ command request, when the user wants to upload a file named `test_2.txt` with size 2350 bytes and hash value `b1a8b752...`:

```
upl\n
test_2.txt\n
2350\n
b1a8b752fef9179e7691cf63104ebb913bbbc1b55040af3b379ab3608ff1881b
```

This is carried in the following MTP message:

```
HDR (16): 000701000070000a909295b13c3b0000
EPD (84): fe06b1d2e6e8a7173def5a1a9b52a0a9
          925b2dedc686e42be13e181ad7d912b5
          1d9b09799360ebe1da66c587a14d55a2
          dc2738ea5e4529722be1c3311b70270c
          44a099b27b4d25795f39adc11214af20
          3fc524f5
MAC (12): 1dfb56cf55502250ed3720cb
```

The corresponding __upl__ command response is:

```
upl\n
3ca3dbad248f619e6388d5ec32f8ffe38921291fe08ef2d284c5e432392d31a7\n
accept
```

and its MTP message is:

```
HDR (16): 00070110006700088a3f7539f50e0000
EPD (75): e1f413459076e3a485cb62713cf08be3
          e5e8802af1287cde9a929e31e36e25e0
          1dc22badad1c13bb98c104c9e762ca0d
          71ed35e8579e9144fe411e5888bd366c
          42205953f07b8e75de550a
MAC (12): 55652f057586b3f9c5e542ab
```

Then the file is uploaded in 1024-byte fragments by the Upload Protocol. The last fragment (302 bytes) is the following:

```
eam, believes the group only cooperates with the creators of Flame and Stuxnet from a position of superiority: "Equation Group are definitely the masters, and they are giving the others, maybe, bread crumbs. From time to time they are giving them some goodies to integrate into Stuxnet and Flame."[11]\n
```

and it is carried in the following MTP message:

```
HDR  (16): 00070201014a000d4ed5c0b090160000
EPD (302): a3ef0de1ef3b2617dc0df38b59655b80
           fd7b4e03acc5d473661a6aeaa2abdadd
           8f3f8ed7c8a5f1fca65fc9b3706337b0
           137af26f92bda5f795d66603d20a17cc
           57529e7c669456351f2249bec8da9d46
           26e559286a5b93570ef45d2743d9ba66
           7326e965e8c5775712f53d6fa88e4fb5
           f23eb1cdcb32b7a941c26c11ac83c270
           ...
MAC  (12): e35c81b53bc5b4f89726e48d
```

With this, the upload is complete, and the server sends an upload response message:

```
b1a8b752fef9179e7691cf63104ebb913bbbc1b55040af3b379ab3608ff1881b\n
2350
```

and it is carried in the following MTP message:

```
HDR (16): 00070210006100094680c30831200000
EPD (69): ef57385f8eeb1cf8527809c86dfc1578
          22f2303a4407ce999653ff37b95f5bd7
          a970c10c004be7ce0df1b58cf1efafe9
          d233545ee68b8801d6d1ae410663e5b5
          863b698331
MAC (12): f29d5330eed4d8e2294c4ab1
```

### Example for a download 
The following is an example for a __dnl__ command request, when the user wants to download a file named `test_2.txt`:

```
dnl\n
test_2.txt
```

and its corresponding __dnl__ command response:

```
dnl\n
e0c810c0b393712e6438eec29b7fbf88f960fdd229da193e9d139099b6c58f58\n
accept\n
2350\n
b1a8b752fef9179e7691cf63104ebb913bbbc1b55040af3b379ab3608ff1881b
```

If the user wants to proceed, then the following download request is sent:

```
ready
```

the MTP message of which is:

```
HDR (16): 000703000021000f864c586c84bb0000
EPD  (5): 709f494973
MAC (12): 84cdd29e37e2b9a0f584923f
```

The file is then downloaded by the Download Protocol. The MTP message of the last fragment (of size 302 bytes) is the following:

```
HDR  (16): 00070311014a000d9758fbc063340000
EPD (302): f1e8652b63389191b8405dc5430a9f3b
           61e71c30ae5a2fa6a699f3b27079f10e
           9b7e81517539a562a1ec730da3f44bbf
           43c1482ce219704225995efe62b1e951
           2695293f79b0562a41645678821fc5bc
           5f758568680dab90e9e0d3cd0dfde06a
           84393b4dad2e5a999b85b7254c818f14
           8b7943d955b4b01c4aa29b44aec58358
           ...
MAC  (12): 2773b53de76b0492fd07247c
```
