#python3

import sys, threading, socket, getpass
from siftprotocols.siftmtp import SiFT_MTP, SiFT_MTP_Error
from siftprotocols.siftinit import SiFT_INIT, SiFT_INIT_Error, load_server_key, server_pubkey_der, server_pubkey_fingerprint
from siftprotocols.siftlogin import SiFT_LOGIN, SiFT_LOGIN_Error
from siftprotocols.siftcmd import SiFT_CMD, SiFT_CMD_Error

class Server:
    def __init__(self):
        # ------------------------ CONFIG -----------------------------
        self.server_usersfile = 'users.txt'
        self.server_usersfile_coding = 'utf-8'
        self.server_usersfile_rec_delimiter = '\n'
        self.server_usersfile_fld_delimiter = ':'
        self.server_rootdir = './users/'
        self.server_ip = socket.gethostbyname('localhost')
        self.server_port = 5150
        self.server_keyfile = 'server_key.pem'
        self.init_timeout = 10  # seconds to wait for the init request
        # -------------------------------------------------------------

        # Load the server's Ed25519 signing key at startup.
        # The passphrase is typed in by the operator and never stored (spec: Key storage).
        try:
            passphrase = getpass.getpass('Server key passphrase: ')
        except (EOFError, KeyboardInterrupt):
            print()
            sys.exit(1)
        try:
            self.server_key = load_server_key(self.server_keyfile, passphrase)
        except SiFT_INIT_Error as e:
            print('Server key error: ' + e.err_msg)
            sys.exit(1)
        del passphrase
        print('Server signing key loaded.')
        # Print the fingerprint so that the operator can give it to the users
        print('Server key fingerprint (SHA-256): ' +
              server_pubkey_fingerprint(server_pubkey_der(self.server_key)))

        self.server_socket = socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.server_ip, self.server_port))
        self.server_socket.listen(5)
        print('Listening on ' + self.server_ip + ':' + str(self.server_port))
        self.accept_connections()


    def load_users(self, usersfile):
        users = {}
        with open(usersfile, 'rb') as f:
            allrecords = f.read().decode(self.server_usersfile_coding)
        records = allrecords.split(self.server_usersfile_rec_delimiter)
        for r in records:
            fields = r.split(self.server_usersfile_fld_delimiter)
            username = fields[0]
            usr_struct = {}
            usr_struct['pwdhash'] = bytes.fromhex(fields[1])
            usr_struct['icount'] = int(fields[2])
            usr_struct['salt'] = bytes.fromhex(fields[3])
            usr_struct['rootdir'] = fields[4]
            users[username] = usr_struct
        return users


    def accept_connections(self):
        while True:
            client_socket, addr = self.server_socket.accept()
            threading.Thread(target=self.handle_client, args=(client_socket, addr, )).start()


    def handle_client(self, client_socket, addr):
        print('New client on ' + addr[0] + ':' + str(addr[1]))

        # Create MTP with no key (key comes from Init Protocol)
        mtp = SiFT_MTP(client_socket)

        # --- Run Init Protocol (key establishment) ---
        # Do not let a client that sends nothing hold this thread forever
        client_socket.settimeout(self.init_timeout)
        initp = SiFT_INIT(mtp)
        try:
            mtp_key = initp.handle_init_server(self.server_key)
        except (SiFT_INIT_Error, SiFT_MTP_Error) as e:
            print('Init error: ' + e.err_msg)
            print('Closing connection with client on ' + addr[0] + ':' + str(addr[1]))
            client_socket.close()
            return

        # Install the derived key into MTP; no timeout for the rest of the session
        mtp.set_key(mtp_key)
        client_socket.settimeout(None)
        print('Init Protocol complete — key installed for ' + addr[0] + ':' + str(addr[1]))

        # --- Login ---
        loginp = SiFT_LOGIN(mtp)
        users = self.load_users(self.server_usersfile)
        loginp.set_server_users(users)

        try:
            user = loginp.handle_login_server()
        except SiFT_LOGIN_Error as e:
            print('SiFT_LOGIN_Error: ' + e.err_msg)
            print('Closing connection with client on ' + addr[0] + ':' + str(addr[1]))
            client_socket.close()
            return

        # --- Command loop ---
        cmdp = SiFT_CMD(mtp)
        cmdp.set_server_rootdir(self.server_rootdir)
        cmdp.set_user_rootdir(users[user]['rootdir'])

        while True:
            try:
                cmdp.receive_command()
            except SiFT_CMD_Error as e:
                print('SiFT_CMD_Error: ' + e.err_msg)
                print('Closing connection with client on ' + addr[0] + ':' + str(addr[1]))
                client_socket.close()
                return


# main
if __name__ == '__main__':
    server = Server()
