import socket
import pickle
from crypto_manager import CryptoManager
# Adicione esta linha no topo do server.py
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

def start_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(('localhost', 5000))
    server.listen(1)
    print("Servidor aguardando conexão...")

    conn, addr = server.accept()
    crypto = CryptoManager()
    crypto.setup_rsa() # Para métodos assimétricos e híbridos
    
    # Envia chave pública para o cliente
    pub_key_bytes = crypto.public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    conn.send(pub_key_bytes)

    while True:
        try:
            data = conn.recv(4096)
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
            
            print(f"[{mode}] Mensagem recebida: {decrypted}")
            conn.send(f"Recebido ({mode})".encode())
        except Exception as e:
            print(f"Erro: {e}")
            break
    conn.close()

if __name__ == "__main__":
    start_server()