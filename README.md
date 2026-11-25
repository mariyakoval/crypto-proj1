## Structure

```
SiFTv0.5/        original code, kept untouched as a baseline
SiFTv0.6/        our implementation of v0.6 (PRJ01)
  client/        client.py, siftprotocols/, test_1.txt, test_2.txt
  server/        server.py, siftprotocols/, users.txt, users/, test_mtp.py
SiFTv0.7/        our specification and implementation of v0.7 (PRJ02)
  _specification/
  client/        client.py, siftprotocols/ (with siftinit.py), test_1.txt, test_2.txt
  server/        server.py, siftprotocols/ (with siftinit.py), server_key.pem, genkey.py,
                 users.txt, users/, test_init.py, test_mtp.py
requirements.txt pycryptodome (v0.7 needs at least 3.21.0, for X25519)
```

## Setup

```
python3 -m venv .venv
source .venv/bin/activate    
pip install -r requirements.txt
```

## Run

Start each program from inside its own folder.

```
# terminal 1
cd SiFTv0.7/server
python3 server.py          # passphrase of the server key: ait-budapest

# terminal 2
cd SiFTv0.7/client
python3 client.py
```

The client displays the SHA-256 fingerprint of the server's key. Compare it with the one
displayed by the server at its start, and accept it only if they are the same.
To create a new server key, delete `server_key.pem` and run `python3 genkey.py` in the server folder.

Test users: `alice / aaa`, `bob / bbb`, `charlie / ccc`.
Shell commands: `pwd`, `ls`, `cd`, `mkd`, `del`, `upl <file>`, `dnl <file>`, `bye`.

## Test

```
cd SiFTv0.7/server
python3 test_init.py
python3 test_mtp.py
```
