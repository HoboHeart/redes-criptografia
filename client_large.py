import socket
import time
import sys
import pickle
import struct
from crypto_manager import CryptoManager
from cryptography.hazmat.primitives import serialization

def run_test():
    texto_base = "Este é um teste de performance para grandes volumes de dados. "
    msg = texto_base * 100 
    msg_size_bytes = len(msg.encode())
    
    print(f"--- INICIANDO TESTE COM PAYLOAD DE {msg_size_bytes} BYTES ---")

    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect(('localhost', 5000))
    
    pub_key_data = client.recv(4096)
    server_pub_key = serialization.load_pem_public_key(pub_key_data)
    
    crypto = CryptoManager()
    results = []
    methods = ['AES', 'RSA', 'HYBRID']

    for mode in methods:
        start_time = time.perf_counter()
        try:
            if mode == 'AES':
                key = crypto.setup_aes()
                encrypted = crypto.encrypt_aes(msg)
                payload = {'mode': 'AES', 'content': encrypted, 'key': key}
            elif mode == 'RSA':
                if msg_size_bytes > 190:
                    print(f"Modo RSA: Ignorado (Mensagem muito grande)")
                    continue
                encrypted = crypto.encrypt_rsa(msg, server_pub_key)
                payload = {'mode': 'RSA', 'content': encrypted}
            elif mode == 'HYBRID':
                enc_key, enc_data = crypto.encrypt_hybrid(msg, server_pub_key)
                payload = {'mode': 'HYBRID', 'content': enc_data, 'key': enc_key}

            exec_time = (time.perf_counter() - start_time) * 1000
            serialized_payload = pickle.dumps(payload)
            payload_size = sys.getsizeof(serialized_payload)

            # --- ENVIANDO COM CABEÇALHO DE TAMANHO ---
            # O '>I' significa: Big-endian (rede), Inteiro não assinado de 4 bytes
            header = struct.pack('>I', len(serialized_payload))
            client.sendall(header + serialized_payload)
            
            client.recv(1024) # Aguarda o "OK" do servidor

            results.append({
                'Método': mode,
                'Latência (ms)': f"{exec_time:.4f}",
                'Tamanho (B)': payload_size,
                'Overhead': f"{(payload_size/msg_size_bytes)*100:.1f}%"
            })
        except Exception as e:
            print(f"Erro no modo {mode}: {e}")

    # (Código de exibição da tabela igual ao anterior...)
    print("\n" + "="*75)
    print(f"{'MÉTODO':<12} | {'LATÊNCIA (ms)':<15} | {'TAMANHO (B)':<12} | {'OVERHEAD'}")
    print("-" * 75)
    for r in results:
        print(f"{r['Método']:<12} | {r['Latência (ms)']:<15} | {r['Tamanho (B)']:<12} | {r['Overhead']}")
    print("="*75)
    client.close()

if __name__ == "__main__":
    run_test()