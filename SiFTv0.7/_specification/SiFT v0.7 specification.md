# Simple File Transfer v0.7

This document specifies version 0.7 of the Simple File Transfer (SiFT) protocol. SiFT can be used by a client to send file commands to a server, which executes those commands. SiFT supports the following 7 commands (same as for SiFT v0.6):

- __pwd__ --> Print current working directory: Returns to the client the name of the current working directory on the server.
- __lst__ --> List content of the current working directory: Returns to the client the list of files and directories in the current working directory on the server. 
- __chd__ --> Change directory: Changes the current working directory on the server. The name of the target directory is provided as an argument to the chd command.
- __mkd__ --> Make directory: Creates a new directory on the server. The name of the directory to be created is provided as an argument to the mkd command.
- __del__ --> Delete file or directory: Deletes a file or a directory on the server. The name of the file or directory to be deleted is provided as an argument to the del command.
- __upl__ --> Upload file: Uploads a file from the client to the server. The name of the file to be uploaded is provided as an argument to the upl command and the file is put in the current working directory on the server.
- __dnl__ --> Download file: Downloads a file from the current working directory of the server to the client. The name of the file to be downloaded is provided as an argument to the dnl command.

SiFT allows the client and the server to communicate via a network and execute the above commands remotely. It assumes that the client and the server uses the TCP/IP protocol to establish a connection and to send data reliably to each other. The SiFT v0.7 server must listen and accept client connection requests on TCP port 5150.

SiFT v0.7 provides protection against man-in-the-middle attacks by using a cryptographically secured Message Transfer Protocol (MTP) and a new Init Protocol. The Init protocol established a fresh shared secret between the client and the server on each new IP conection. The shared secret is used to derive the symmetric keys used by the MTP. The server authentificates itself and participates in the key exchange using a long-term signing key. The client verifies the hash of the server's public signing key with the help of the user. Therefore, SiFT 0.7 gets rid of hard coded static key used in version 0.6. 

The server's long-term public signing key is denoted by PK_srv, and its correcponding private signing key is denoted by SK_srv. The private key must be stored by the server in a file protected by the passphrase, which in our case is ait-budapest (for the purposes of this assignment). 

## Overview of sub-protocols

SiFT v0.7 has the following sub-protocols: Init Protocol, Message Transfer Protocol (MTP), Login Protocol, Commands Protocol, Upload Protocol, and Download Protocol. The following figure shows how these sub-protocols are related to each other: 

```
                                +-----------------+
                                |  Init Protocol  |
                                +-----------------+
                                        |
  +--------------+  +-----------------+  +---------------+  +-----------------+
  |Login Protocol|  |Commands Protocol|  |Upload Protocol|  |Download Protocol|
  +--------------+  +-----------------+  +---------------+  +-----------------+
  +---------------------------------------------------------------------------+
  |                     Message Transfer Protocol (MTP)                       |
  +---------------------------------------------------------------------------+
```

The Init Protocol is executed immediately after a connection is established and before the MTP messages are exchanged, to establish a fresh shared secret, derive the keys used by MTP, and confirm that both parties have the same key material. The Init Protocol transfers the server's public signing key to the client. The client displays the SHA-256 fingerprint of this key and asks the user to accept or reject it.

After Init is executed successfully, all messages are carried by the Message Transfer Protocol (MTP) with all messages being encrypted, their integrity and authenticity protected, and sequence numbers used to detect replay attacks. Unlike SiFT v0.6, SiFT v0.7 uses session keys derived by the Init Protocol instead of a static key.

The Init Protocol authenticates the server, while the Login Protocol is used to authenticate the client to the server via a username / password mechanism right after the successful completion of the Init Protocol. After the Login Protocol, the Commands Protocol is used to send file commands of the client to the server and responses to those commands. The upload command is executed using the Upload Protocol, and the download command is executed using the Download Protocol. All messages of the Login, Commands, Upload, and Download Protocols are cryptographically protected by MTP.

## SiFT v0.7 Init Protocol 

### SiFT v0.7 Init Protocol overview
The SiFT v0.7 Init Protocol establishes a fresh shared secret between the client and the server when a new connection is established. It uses elliptic-curve Diffie-Hellman key agreement based on X25519. The server authenticates the key exchange by signing the handshake transcript with its long-term Ed25519 private signing key. The client verifies the server's public key hash and then verifies the server's signature. Both parties use HKDF-SHA256 to derive MTP session keys from the shared secret. Finally, they confirm that they have derived the same key material by exchanging confirmation messages.

The Init Protocol consists of four messages:
- `init_client_hello`: client sends X25519 public key and a fresh nonce to the server.
- `init_server_hello`: server sends X25519 public key, a fresh nonce, Ed25519 public signing key, and the server's signature to the client.
- `init_client_finished`: client confirms to the server that they derived the session key material.
- `init_server_finished`: server confirms to the client that they derived the session key material.

### Security objectives and assumptions

The Init Protocol provides the following security properties:
- COnfidentiality: the shared secret is calculated independently by the client and the server using their own private key and the other party's public key. An attacker cannot calculate the shared secret by observing the exchange of public values.
- Server authentication: the server signs the handshake using its long-term Ed25519 private key, and the client verifies it using the public key received from the server. The client accepts this public key only after the user has checked its SHA-256 fingerprint against a trusted fingerprint obtained independently of the connection.
- Freshness: client and server generate a new X25519 key pair and a new 32-byte random nonce for every connection, preventing a previous handshake from being replayed as a new session.
- Forward secrecy: compromise of the server's long-term signing key does not, by itself, reveal session keys from recorded earlier connections, because short term private keys and derived session keys are not retained after the conenction ends.
- Integrity: an attacker cannot modify the client's or server's contributions without causing signature verification to fail.

### Cryptographic algorithms and values

SiFT v0.7 Init uses the following cryptographic algorithms:
- X25519 for Diffie–Hellman key agreement. 32 bytes long.
- Ed25519 for the server's digital signature. 32-byte public signing key, 64-byte signature.
- SHA-256 for calculating the server's public-key fingerprint and the handshake transcript hash.
- HKDF-SHA256 for deriving session keys from the X25519 shared secret.
- HMAC-SHA256 for key confirmation. 32-byte value.
- A cryptographically secure random number generator for private keys and nonces.
- The client and server each generate a fresh 32-byte nonce. The nonces are called nonce_cli and nonce_srv, respectively. 

### Init message formats

Init messages are exchanged directly before MTP starts. Each message consists of an 8-byte header followed by its body.

+----------------+----------------+----------------+
|      ver       |      typ       |      len       |
+----------------+----------------+----------------+
|    2 bytes     |    2 bytes     |    4 bytes     |
+----------------+----------------+----------------+

The header fields are:
- ver: A 2-byte version number. Must be 00 07.
- typ: A 2-byte message type.
- len: A 4-byte message length, including the 8-byte header and body.

The message types and bodies are:
- 00 01: init_client_hello - client_pk (32) + nonce_cli (32)
- 00 02: init_server_hello - server_pk (32) + nonce_srv (32) + PK_srv (32) + signature (64)
- 00 03: init_client_finished - client_finished (32 bytes)
- 00 04: init_server_finished - server_finished (32 bytes)

### Processing

When a connection is established, the client sends init_client_hello before any MTP message:
1. Client hello: The client generates a X25519 key pair and a fresh 32-byte nonce. It sends its public key and nonce in an init_client_hello message (72 bytes total).
2. Server hello: The server validates the client message, generates its own  X25519 key pair and 32-byte nonce, and loads its long-term Ed25519 key pair. It sends its X25519 public key, nonce, Ed25519 public key, and a 64-byte signature (168 bytes total). The signature covers the protocol identifier, the complete client hello, and the unsigned server hello, as defined in the Server signature section below.
3. Server verification: The client checks the server message and displays the SHA-256 fingerprint of the server's Ed25519 public key. The user compares it with a trusted fingerprint. If the fingerprint is rejected or cannot be verified, the connection is closed. The client also verifies the server's signature and closes the connection if verification fails.
4. Shared secret: Both parties independently calculate the X25519 shared secret using their own private key and the other party's public key. Both calculations must produce the same 32-byte secret:
SS = X25519(sk_cli, server_pk) (client)
SS = X25519(sk_srv, client_pk) (server)
If the operation fails or produces an all-zero secret, the connection is closed.

### Server signature

The protocol identifier is the ASCII string ASCII("SiFT v0.7").

The unsigned server hello, denoted ServerHelloUnsigned, is the first 104 bytes of ServerHello: the 8-byte header followed by server_pk (32), nonce_srv (32) and PK_srv (32), i.e., ServerHello without the 64-byte signature field. Its header is identical to the header of the final ServerHello, so its len field is 00 00 00 A8 (168), not 104, and ver = 00 07, typ = 00 02.

The signed data is: SigData = ASCII("SiFT v0.7") || ClientHello || ServerHelloUnsigned

The server calculates signature = Ed25519-Sign(SK_srv, SigData), where SigData is signed directly as the message (it is not hashed first). The client reconstructs SigData from the ClientHello it sent and the first 104 bytes of the ServerHello it received, and verifies the signature with PK_srv using Ed25519-Verify.

### Key derivation and confirmation

1. Both parties calculate the transcript hash H = SHA-256(ASCII("SiFT v0.7 transcript") || ClientHello || ServerHello) where ClientHello and ServerHello are the complete messages, including headers and the server signature. The prefix is part of the hash input. H is 32 bytes long.
2. Using the shared secret and the transcript hash, they derive a pseudorandom key (PRK) with HKDF-Extract-SHA256, where the transcript hash is used as the salt and the shared secret is used as the input keying material: PRK = HKDF-Extract(salt = H, IKM = SS). They then derive four independent 32-byte keys using four separate HKDF-Expand-SHA256 calls with PRK, each with its own info string and output length L = 32:

   ```
   K_cli_to_srv  = HKDF-Expand(PRK, info = ASCII("SiFT v0.7 K_cli_to_srv"),  L = 32)
   K_srv_to_cli  = HKDF-Expand(PRK, info = ASCII("SiFT v0.7 K_srv_to_cli"),  L = 32)
   K_cli_finished = HKDF-Expand(PRK, info = ASCII("SiFT v0.7 K_cli_finished"), L = 32)
   K_srv_finished = HKDF-Expand(PRK, info = ASCII("SiFT v0.7 K_srv_finished"), L = 32)
   ```
   - K_cli_to_srv and K_srv_to_cli for MTP encryption in each direction.
   - K_cli_finished and K_srv_finished for key confirmation.
3. The client calculates an HMAC-SHA256 value using K_cli_finished and the transcript hash, then sends it in init_client_finished (40 bytes total): client_finished = HMAC-SHA256(key = K_cli_finished, message = H) The server calculates the expected value and compares it with the received one (the comparison should be done in constant time). If they are different, the connection is closed.
4. After successful verification, the server calculates its own HMAC-SHA256 value using K_srv_finished and sends it in init_server_finished (40 bytes total): server_finished = HMAC-SHA256(key = K_srv_finished, message = H). The client verifies the value and closes the connection if verification fails.
5. The Init Protocol is complete only after both Finished messages have been successfully verified. The two directional MTP keys can then be used for secure communication.

### Errors

A message with an incorrect version, type, or length, a rejected fingerprint, an invalid signature, an invalid shared secret, or an incorrect Finished value causes the receiving party to close the the connection with no MTP error message.

## Examples
### Init Protocol message exchange

Client                                                Server
  |                                                      |
  |--- init_client_hello ------------------------------->|
  |    client_pk, nonce_cli                              |
  |                                                      |
  |<-- init_server_hello --------------------------------|
  |    server_pk, nonce_srv, PK_srv, signature           |
  |                                                      |
  |  Display SHA256(PK_srv); user verifies fingerprint   |
  |  Client verifies server signature                    |
  |                                                      |
  |  Both derive shared secret and session keys          |
  |                                                      |
  |--- init_client_finished ---------------------------->|
  |<-- init_server_finished -----------------------------|
  |                                                      |
  |  Init complete                                       |
  |                                                      |
  |--- MTP login_req ----------------------------------->|
  |<-- MTP login_res ------------------------------------|
  |                                                      |

### Fingerprint verification

The client displays SHA256(PK_srv) as 64 hexadecimal characters. The user compares it with the fingerprint obtained independently from the server administrator. If it does not match, or cannot be verified, the user rejects the key and the client closes the connection.

### Login exchange

After Init completes, the client sends the existing Login request payload in an MTP message using K_cli_to_srv. The server sends its Login response using K_srv_to_cli. The plaintext Login payload format is unchanged from v0.6. 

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

- __ver__: A 2-byte _version number_ field, where the first byte is the major version (i.e., 0 in case of v0.7) and the second byte is the minor version (i.e., 7 in case of v0.7). This means that messages conforming this specification must start with the byte sequence `00 07`.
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
- __len__: A 2-byte _message length_ field that contains the length of the entire message (including the header) in bytes (using big endian byte order).
- __sqn__: A 2-byte _message sequence number_ field that contains the sequence number of this message (using big endian byte order).
- __rnd__: A 6-byte _random_ field that contains freshly generated random bytes.
- __rsv__: A 2-byte _reserved_ field which is not used in this version of the protocol (reserved for future versions). The value of this field in messages conforming this specification should be `00 00`.

The values for the message types are defined according to the following concept:
- The first byte encodes the type of the interaction between the client and the server (i.e., `00` for login, `01` for commands, `02` for upload, and `03` for download).
- The first nibble of the second byte specifies whether the message is a request (i.e., a message sent from the client to the server) or a response (i.e., a message sent from the server to the client). Requests always have `0`, whereas responses always have `1` in this nibble.
- The second nibble of the second byte differentiates sub-types of a given message type. This is relevant only for upload request and  download response messages. Files are uploaded to and downloaded from the server in fragments and sub-types are used to indicate if a message contains a fragment that will be followed by other fragments (value `0`) or the last fragment of the file (value `1`), which will not be followed by further fragments. 

The header is followed by the AES-GCM enrcrypted payload (__epd__) and the AES-GCM authentication tag (__mac__). The mac field in this version of the protocol must be 12 bytes long. The length of the entire MTP message is therefore 16 + len(epd) + 12 bytes.

### Processing

When a TCP connection is established by the client to the server (serving clients on TCP port 5150), the client and server must first execute the Init Protocol, as specified in the SiFT v0.7 Init Protocol section. The Init Protocol establishes fresh session keys and confirms that both parties possess the derived keys. No MTP messages may be sent or processed before the Init Protocol has completed successfully.

The Init Protocol derives separate 32-byte AES keys for the two directions:
- K_cli_to_srv: used by the client to encrypt messages sent to the server and by the server to decrypt them;
- K_srv_to_cli: used by the server to encrypt messages sent to the client and by the client to decrypt them.
The sequence numbers are maintained independently for each direction. For each direction, the sending sequence number is initially zero and the first MTP message must use sqn = 00 01. Each subsequent message sent in that direction must use the next sequence number, which is incremented by one. If the maximum value has been used, the connection must be closed and a new connection and Init Protocol exchange must be established before sending further MTP messages.

For building the MTP message that carries the login request, the client generates a fresh 6-byte random value r and it fills in the message header fields as follows:
- ver = `00 06`
- typ = `00 00`
- len is calculated as the sum of the length of the header (16), the length of the encrypted payload (same as the length of the payload), and the length of the mac field (12)
- sqn = `00 01` (i.e., message sequence numbering is started from 1) 
- rnd = r (i.e., the 6-byte fresh random value generated before)
- rsv = `00 00`

The client then encrypts the login request payload and produces an authentication tag on the message header and the encrypted payload using AES in GCM mode with K_cli_to_srv. The AES-GCM nonce is the 12-byte concatenation 00 00 00 00 || sqn || rnd, where || denotes concatenation of byte strings. The complete 16-byte MTP header is supplied to AES-GCM as associated data (AAD), so that all header fields are authenticated. The MTP message carrying the login request is formed by concatenating the 16-byte message header, the encrypted payload (epd), and the 12-byte authentication tag (mac).

When the server receives the login request message, it checks the version, message type, message length, reserved field, and sequence number in the header. It then verifies the mac and decrypts the epd field using AES in GCM mode with K_cli_to_srv, the nonce 00 00 00 00 || sqn || rnd obtained from the message header, and the complete header as AAD. The sequence number is accepted only if it is the next expected sequence number. The decrypted payload of the login request contains data (username and password) that allows the authentication of the client to the server.

For building the MTP message that carries the login response, the server generates a fresh 6-byte random value r' using a cryptographic random number generator. It fills in the message header fields as follows:
- ver = `00 07`
- typ = `00 10`
- len is calculated as the sum of the length of the header (16), the length of the encrypted payload (same as the length of the payload), and the length of the mac field (12)
- sqn = `00 01` (i.e., this is the first message from the server to the client) 
- rnd = r' (i.e., the 6-byte fresh random value generated before)
- rsv = `00 00`

The server then encrypts the payload of the login response and produces an authentication tag on the message header and the encrypted payload using AES in GCM mode with K_srv_to_cli and the nonce 00 00 00 00 || sqn || rnd. The complete 16-byte header is supplied as AAD. The MTP message carrying the login response is formed by concatenating the 16-byte message header, the encrypted payload (epd), and the authentication tag (mac).

All subsequent MTP messages are produced in the same way as described above: 
- the message header is produced with the appropriate message type (depending on the payload to be sent), the appropriate length, the next sending sequence number, a fresh 6-byte random value, and rsv = 00 00;
- the encrypted payload and the mac fields are produced by processing the header and the payload with AES in GCM mode, using the appropriate directional key, the nonce 00 00 00 00 || sqn || rnd, and the complete header as AAD;
- the message is sent and the sending sequence number is updated to the sequence number of the message just sent.

When such an MTP message is received, the receiving party 
- verifies the version, message type, message length, and reserved field;
- verifies that the sequence number sqn is exactly the next expected sequence number for the direction in which the message was sent;
- verifies the mac and decrypts the encrypted payload using AES in GCM mode with the appropriate directional key, the nonce 00 00 00 00 || sqn || rnd, and the complete header as AAD;
- only if all verifications are successful, updates the stored receiving sequence number to the sequence number received in the message header and passes the decrypted payload to the relevant application protocol.

A message that does not pass all verifications must be silently discarded (no error message is sent in the MTP protocol) and the connection between the client and the server must be closed. Closing the connection is initiated by the receiving party that encountered the offending message. 

## SiFT v0.7 Login, Commands, Upload and Download Protocols

All other protocols (Login, Commands, Upload and Download) are the same as in SiFT v0.6. The encrypted MTP hexadecimal examples from v0.6 are not reproduced, because their ciphertext and authentication tags were generated using the static all-zero key. In v0.7, the ciphertext and authentication tag depend on the fresh directional session keys established by the Init Protocol, as well as the message header.

## Examples
The following examples illustrate a sequence of messages sent and received by the client and the server when using the protocols specified in this document. These examples complement the specification above and hopefully help understanding and implementing the protocols of SiFT v0.7.

### Login Protocol
The following is an example for a login request message, when a user with username 'alice' and password 'aaa' is logging in: 

```
alice\n
aaa
```

The login request payload is carried by an MTP message of type 00 00, protected with K_cli_to_srv. The corresponding login response payload is:

```
f76fc58d4ed409c8c1a890a8faaaf51e810d8e4795dcf54c62a09d29eecc114f
```
This hexadecimal number is the SHA-256 hash of the login request (converted to a byte string) in hex format represented as a string. The login response payload is carried by an MTP message of type 00 10, protected with K_srv_to_cli. 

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

So the user is in the directory `testdir`, where he/she can list the directory content by sending the following command request:

```
lst
```

and he/she receives the following command response:

```
lst\n
274088a0cde8b724153ed9396a946299f10c19c6cf593a19ce57c52580a32dcb\n
success\n
dGVzdF8xLnR4dA==
```

In the response, the directory listing is encoded in Base64. After decoding, we would get test_1.txt (i.e., the directory testdir contains a single file called test_1.txt). All these command request and command response payloads are carried in MTP messages and protected using the appropriate directional session key.

### Example for an upload 
The following is an example for an __upl__ command request, when the user wants to upload a file named `test_2.txt` with size 2350 bytes and hash value `b1a8b752...`:

```
upl\n
test_2.txt\n
2350\n
b1a8b752fef9179e7691cf63104ebb913bbbc1b55040af3b379ab3608ff1881b
```

This may be carried in the following MTP message:

The corresponding __upl__ command response is:

```
upl\n
3ca3dbad248f619e6388d5ec32f8ffe38921291fe08ef2d284c5e432392d31a7\n
accept
```

Then the file is uploaded in 1024-byte fragments by the Upload Protocol. The last fragment (302 bytes) is an example file fragment; its contents are carried as the encrypted payload of an MTP message of type 02 01 (the final upload-fragment request). After the upload is complete, the server sends an upload response message:

```
b1a8b752fef9179e7691cf63104ebb913bbbc1b55040af3b379ab3608ff1881b\n
2350
```
The upload response is carried in an MTP message of type 02 10 and protected with K_srv_to_cli.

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
The ready payload is carried in an MTP message of type 03 00. The file is then downloaded by the Download Protocol. The final file fragment is carried in an MTP message of type 03 11 and protected with K_srv_to_cli.