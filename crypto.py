import oqs
from Crypto.Cipher import AES
import hashlib

# --- PART 1: QUANTUM-SAFE KEY SESSION MANAGEMENT ---

def create_kyber_session():
    """Create a Kyber session and return the session object and public key"""
    kemalg = "Kyber768"
    session = oqs.KeyEncapsulation(kemalg)
    public_key = session.generate_keypair()
    return session, public_key

def encapsulate_secret(public_key):
    """Sender encapsulates a shared secret using recipient's public key"""
    kemalg = "Kyber768"
    with oqs.KeyEncapsulation(kemalg) as client:
        ciphertext, shared_secret = client.encap_secret(public_key)
        return ciphertext, shared_secret

def decapsulate_secret(session, ciphertext):
    """Receiver decapsulates the shared secret using their private key (in session)"""
    shared_secret = session.decap_secret(ciphertext)
    return shared_secret

# --- PART 2: AES-256 ENCRYPTION (Grover-Resistant) ---

def encrypt_file(filename, kyber_session, kyber_public_key):
    """Encrypt a file using quantum-safe Kyber + AES-256-GCM"""
    # 1. PQC se Shared Secret generate karein
    kyber_ciphertext, shared_secret = encapsulate_secret(kyber_public_key)
    
    # 2. Shared Secret ko AES Key mein convert karein (SHA-256 hashing)
    aes_key = hashlib.sha256(shared_secret).digest()  # 256-bit key
    
    # 3. File read karein
    with open(filename, 'rb') as f:
        plaintext = f.read()
    
    # 4. AES-GCM (Modern standard) se encrypt karein
    cipher = AES.new(aes_key, AES.MODE_GCM)
    ciphertext_aes, tag = cipher.encrypt_and_digest(plaintext)
    
    # 5. Sab kuch ek nayi file mein save karein
    # Structure: [Kyber Ciphertext] + [AES Nonce] + [AES Tag] + [Encrypted File]
    enc_filename = filename + ".pqc"
    with open(enc_filename, 'wb') as f:
        f.write(kyber_ciphertext)  # PQC Key (To decrypt AES key)
        f.write(cipher.nonce)      # AES Randomness
        f.write(tag)               # Integrity Check
        f.write(ciphertext_aes)    # Actual Data
        
    print(f"File encrypted: {enc_filename}")
    return enc_filename

def decrypt_file(enc_filename, kyber_session):
    """Decrypt a file using quantum-safe Kyber + AES-256-GCM"""
    with open(enc_filename, 'rb') as f:
        # File se parts alag karein
        # Kyber768 ka ciphertext size fixed hota hai (1088 bytes)
        kyber_ciphertext = f.read(1088) 
        nonce = f.read(16)
        tag = f.read(16)
        ciphertext_aes = f.read()
        
    # 1. PQC se wapas Shared Secret nikalein
    shared_secret = decapsulate_secret(kyber_session, kyber_ciphertext)
    aes_key = hashlib.sha256(shared_secret).digest()
    
    # 2. AES se decrypt karein
    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    try:
        plaintext = cipher.decrypt_and_verify(ciphertext_aes, tag)
        
        original_filename = enc_filename.replace(".pqc", "")
        with open("decrypted_" + original_filename, 'wb') as f:
            f.write(plaintext)
        print(f"Success! File decrypted: decrypted_{original_filename}")
        
        # Verify content
        with open("decrypted_" + original_filename, 'r') as f:
            content = f.read()
            print(f"Decrypted message: {content[:100]}...")
        
    except ValueError as e:
        print(f"Error: Decryption failed - {str(e)}")

# --- MAIN EXECUTION ---
if __name__ == "__main__":
    # 1. Setup: Create a Kyber session for Alice
    print("Generating Quantum-Safe Keys...")
    kyber_session, pub_key = create_kyber_session()
    
    # Create a dummy file for testing
    with open("secret.txt", "w") as f:
        f.write("Ye ek Top Secret message hai jo Quantum Computer nahi padh sakta!")
        
    # 2. Encryption (File encryption using public key)
    print("\nEncrypting file...")
    encrypt_file("secret.txt", kyber_session, pub_key)
    
    # 3. Decryption (Using the same session with private key)
    print("\nDecrypting the file...")
    decrypt_file("secret.txt.pqc", kyber_session)
    
    print("\nEncryption/Decryption completed successfully!")