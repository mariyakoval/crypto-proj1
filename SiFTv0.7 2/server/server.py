#python3

import sys, threading, socket, getpass
from siftprotocols.siftinit import SiFT_INIT, SiFT_INIT_Error, load_server_key, raw_public_key, hash_public_key
from siftprotocols.siftmtp import SiFT_MTP, SiFT_MTP_Error
from siftprotocols.siftlogin import SiFT_LOGIN, SiFT_LOGIN_Error
from siftprotocols.siftcmd import SiFT_CMD, SiFT_CMD_Error
from siftprotocols.siftupl import SiFT_UPL_Error
from siftprotocols.siftdnl import SiFT_DNL_Error

class Server:
    def __init__(self):
        # ------------------------ CONFIG -----------------------------
        self.server_usersfile = 'users.txt' 
        self.server_usersfile_coding = 'utf-8'
        self.server_usersfile_rec_delimiter = '\n'
        self.server_usersfile_fld_delimiter = ':'
        self.server_rootdir = './users/'
        self.server_ip = '127.0.0.1' # localhost
        self.server_port = 5150
        self.server_keyfile = 'server_key.pem' # passphrase protected long-term private key (check genkey.py)
        # -------------------------------------------------------------
        # no connection is accepted without the server's long-term key
        try:
            self.server_key = load_server_key(self.server_keyfile, getpass.getpass('Passphrase of the server key: '))
        except SiFT_INIT_Error as e:
            print('SiFT_INIT_Error: ' + e.err_msg)
            sys.exit(1)
        print('Fingerprint of the server key (SHA-256):')
        print(hash_public_key(raw_public_key(self.server_key)))
        self.server_socket = socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1) # allow reuse of the address to avoid "Address already in use" error when restarting the server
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
        addr_str = addr[0] + ':' + str(addr[1])
        print('New client on ' + addr_str)

        # whatever happens, the connection is closed, and the other clients are not affected
        try:
            self.serve_client(client_socket)
        except SiFT_INIT_Error as e:
            print('SiFT_INIT_Error: ' + e.err_msg)
        except SiFT_LOGIN_Error as e:
            print('SiFT_LOGIN_Error: ' + e.err_msg)
        except SiFT_CMD_Error as e:
            print('SiFT_CMD_Error: ' + e.err_msg)
        except SiFT_UPL_Error as e:
            print('SiFT_UPL_Error: ' + e.err_msg)
        except SiFT_DNL_Error as e:
            print('SiFT_DNL_Error: ' + e.err_msg)
        except Exception as e:
            print('Error: ' + type(e).__name__ + ': ' + str(e))
        finally:
            print('Closing connection with client on ' + addr_str)
            client_socket.close()


    def serve_client(self, client_socket):
        # Init Protocol: server authentication and establishment of the MTP keys
        initp = SiFT_INIT(client_socket)
        k_cli_to_srv, k_srv_to_cli = initp.handle_init_server(self.server_key)

        mtp = SiFT_MTP(client_socket, key_send=k_srv_to_cli, key_recv=k_cli_to_srv)
        del k_cli_to_srv, k_srv_to_cli

        try:
            loginp = SiFT_LOGIN(mtp)
            users = self.load_users(self.server_usersfile)
            loginp.set_server_users(users)
            user = loginp.handle_login_server()

            cmdp = SiFT_CMD(mtp)
            cmdp.set_server_rootdir(self.server_rootdir)
            cmdp.set_user_rootdir(users[user]['rootdir'])

            while True:
                cmdp.receive_command()
        finally:
            mtp.close()


# main
if __name__ == '__main__':
    server = Server()
