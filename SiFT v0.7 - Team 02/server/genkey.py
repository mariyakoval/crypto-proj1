import sys, os, getpass
from siftprotocols.siftinit import server_pubkey_der, server_pubkey_fingerprint
from Crypto.PublicKey import ECC

keyfile = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'server_key.pem')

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

    with os.fdopen(os.open(keyfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as f:
        f.write(pem + '\n')

    print('Private key is saved in ' + keyfile)
    pk_der = server_pubkey_der(key)
    print('Fingerprint of the server key (SHA-256):')
    print(server_pubkey_fingerprint(pk_der))
