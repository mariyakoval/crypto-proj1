#python3

# Generates the long-term Ed25519 key pair of the server (to be executed once, in the server folder).
# The private key is saved in a file under the protection of a passphrase.

import sys, os, getpass
from Crypto.PublicKey import ECC
from siftprotocols.siftinit import raw_public_key, fingerprint

keyfile = 'server_key.pem'

if __name__ == '__main__':

    if os.path.exists(keyfile):
        print('Error: ' + keyfile + ' already exists')
        sys.exit(1)

    passphrase = getpass.getpass('Passphrase: ')
    if not passphrase or passphrase != getpass.getpass('Passphrase again: '):
        print('Error: The passphrase is empty or the two passphrases are different')
        sys.exit(1)

    key = ECC.generate(curve='Ed25519')
    pem = key.export_key(format='PEM', passphrase=passphrase, use_pkcs8=True,
                         protection='PBKDF2WithHMAC-SHA512AndAES256-CBC',
                         prot_params={'iteration_count': 210000, 'salt_size': 16})

    # the file is readable only by its owner
    with os.fdopen(os.open(keyfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as f:
        f.write(pem + '\n')

    print('Private key is saved in ' + keyfile)
    print('Fingerprint of the server key (SHA-256):')
    print(fingerprint(raw_public_key(key)))
