import time
import sys
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization

class CryptoManager:
    def __init__(self):
        # Métricas de inicialização
        self.metrics = {}

    # --- SIMÉTRICA (AES/Fernet) ---
    def setup_aes(self):
        start = time.perf_counter()
        self.aes_key = Fernet.generate_key()
        self.cipher_aes = Fernet(self.aes_key)
        self.metrics['aes_keygen_time'] = time.perf_counter() - start
        return self.aes_key

    def encrypt_aes(self, data):
        return self.cipher_aes.encrypt(data.encode())

    def decrypt_aes(self, token, key=None):
        cipher = Fernet(key) if key else self.cipher_aes
        return cipher.decrypt(token).decode()

    # --- ASSIMÉTRICA (RSA) ---
    def setup_rsa(self):
        start = time.perf_counter()
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_key = self.private_key.public_key()
        self.metrics['rsa_keygen_time'] = time.perf_counter() - start
        return self.public_key

    def encrypt_rsa(self, data, pub_key):
        return pub_key.encrypt(
            data.encode(),
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )

    def decrypt_rsa(self, ciphertext):
        return self.private_key.decrypt(
            ciphertext,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        ).decode()

    # --- HÍBRIDA (RSA cifra a chave AES) ---
    def encrypt_hybrid(self, data, pub_key_rsa):
        # 1. Gera uma chave AES efêmera (temporária)
        temp_aes_key = Fernet.generate_key()
        cipher_aes = Fernet(temp_aes_key)
        
        # 2. Cifra os dados com AES
        encrypted_data = cipher_aes.encrypt(data.encode())
        
        # 3. Cifra a chave AES com a RSA Pública
        encrypted_key = pub_key_rsa.encrypt(
            temp_aes_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
        return encrypted_key, encrypted_data

    def decrypt_hybrid(self, encrypted_key, encrypted_data):
        # 1. Decifra a chave AES com RSA Privada
        aes_key = self.private_key.decrypt(
            encrypted_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
        # 2. Decifra os dados com a chave AES recuperada
        cipher_aes = Fernet(aes_key)
        return cipher_aes.decrypt(encrypted_data).decode()