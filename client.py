import socket
import time
import sys
import pickle
from crypto_manager import CryptoManager
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

def run_test():
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect(('localhost', 5000))
    
    # Recebe chave pública do servidor
    pub_key_data = client.recv(4096)
    server_pub_key = serialization.load_pem_public_key(pub_key_data)
    
    crypto = CryptoManager()
    msg = "Mensagem de teste para avaliação de performance em redes de computadores."
    results = []

    methods = ['AES', 'RSA', 'HYBRID']

    for mode in methods:
        start_time = time.perf_counter()
        
        if mode == 'AES':
            key = crypto.setup_aes()
            encrypted = crypto.encrypt_aes(msg)
            payload = {'mode': 'AES', 'content': encrypted, 'key': key}
        elif mode == 'RSA':
            encrypted = crypto.encrypt_rsa(msg, server_pub_key)
            payload = {'mode': 'RSA', 'content': encrypted}
        elif mode == 'HYBRID':
            enc_key, enc_data = crypto.encrypt_hybrid(msg, server_pub_key)
            payload = {'mode': 'HYBRID', 'content': enc_data, 'key': enc_key}

        exec_time = (time.perf_counter() - start_time) * 1000 # em ms
        payload_size = sys.getsizeof(pickle.dumps(payload))
        
        client.send(pickle.dumps(payload))
        response = client.recv(1024)

        results.append({
            'Método': mode,
            'Latência Cripto (ms)': f"{exec_time:.4f}",
            'Tamanho Payload (Bytes)': payload_size,
            'Overhead': f"{(payload_size/len(msg))*100:.1f}%"
        })

    # Exibir resultados
    print("\n--- RESULTADOS DA AVALIAÇÃO ---")
    print(f"{'Método':<10} | {'Latência (ms)':<15} | {'Tamanho (B)':<12} | {'Overhead'}")
    for r in results:
        print(f"{r['Método']:<10} | {r['Latência Cripto (ms)']:<15} | {r['Tamanho Payload (Bytes)']:<12} | {r['Overhead']}")

    client.close()

if __name__ == "__main__":
    run_test()