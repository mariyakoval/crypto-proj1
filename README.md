## Structure

```
SiFTv0.5/        original code, kept untouched as a baseline
SiFTv0.6/        our implementation
  client/        client.py, siftprotocols/, test_1.txt, test_2.txt
  server/        server.py, siftprotocols/, users.txt, users/, test_mtp.py
requirements.txt pycryptodome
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
cd SiFTv0.6/server
python3 -u server.py 2>&1 | tee server.log

# terminal 2
cd SiFTv0.6/client
python3 client.py
```

Test users: `alice / aaa`, `bob / bbb`, `charlie / ccc`.
Shell commands: `pwd`, `ls`, `cd`, `mkd`, `del`, `upl <file>`, `dnl <file>`, `bye`.

## Test

```
cd SiFTv0.6/server
python3 test_mtp.py
```
