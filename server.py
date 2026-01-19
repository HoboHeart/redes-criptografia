import socket
import pickle
import struct
from crypto_manager import CryptoManager
# Adicione esta linha no topo do server.py
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

def recv_all(sock, n):
    """ Função auxiliar para garantir que 'n' bytes sejam recebidos """
    data = bytearray()
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet:
            return None
        data.extend(packet)
    return data

def start_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(('localhost', 5000))
    server.listen(1)
    print("Servidor aguardando conexão robusta...")

    conn, addr = server.accept()
    crypto = CryptoManager()
    crypto.setup_rsa()
    
    pub_key_bytes = crypto.public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    conn.send(pub_key_bytes)

    while True:
        try:
            # 1. Lê os primeiros 4 bytes que contêm o tamanho da mensagem
            raw_msglen = recv_all(conn, 4)
            if not raw_msglen: break
            msglen = struct.unpack('>I', raw_msglen)[0]

            # 2. Lê exatamente a quantidade de bytes da mensagem
            data = recv_all(conn, msglen)
            if not data: break
            
            msg_obj = pickle.loads(data)
            mode = msg_obj['mode']
            content = msg_obj['content']

            if mode == 'AES':
                decrypted = crypto.decrypt_aes(content, key=msg_obj['key'])
            elif mode == 'RSA':
                decrypted = crypto.decrypt_rsa(content)
            elif mode == 'HYBRID':
                decrypted = crypto.decrypt_hybrid(msg_obj['key'], content)
            
            print(f"[{mode}] Mensagem de {len(decrypted)} caracteres recebida.")
            conn.send(b"OK")
        except Exception as e:
            print(f"Erro no processamento: {e}")
            break
    conn.close()

if __name__ == "__main__":
    start_server()