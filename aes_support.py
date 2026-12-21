"""Streaming AES-256-GCM with read-only support for legacy OpenSSL CBC files."""

import hashlib
import os
import tempfile

MAGIC = b"CVGCM\x00\x01\n"
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
HEADER_SIZE = len(MAGIC) + SALT_SIZE + NONCE_SIZE
PBKDF2_ITERATIONS = 600_000
MAX_GCM_BYTES = (1 << 36) - 32
CHUNK_SIZE = 65536


class CryptoError(Exception):
    pass


def check_aes_available():
    """Check that the bundled AES implementation can be imported."""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher  # noqa: F401
    except ImportError as error:
        raise CryptoError("Install the cryptography package to use AES.") from error
    return True


def is_legacy_aes_file(path):
    with open(path, "rb") as source:
        return source.read(8) == b"Salted__"


def _check_paths(input_path, output_path):
    if os.path.normcase(os.path.abspath(input_path)) == os.path.normcase(os.path.abspath(output_path)):
        raise CryptoError("Input and output must be different files.")
    if not os.path.isfile(input_path):
        raise CryptoError(f"Input file does not exist: {input_path}")
    if os.path.exists(output_path) and os.path.samefile(input_path, output_path):
        raise CryptoError("Input and output must be different files.")
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)


def _derive_key(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS, 32)


def aes_encrypt_file(input_path, output_path, password):
    check_aes_available()
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    if not password:
        raise CryptoError("Choose a nonempty password.")
    _check_paths(input_path, output_path)
    salt, nonce = os.urandom(SALT_SIZE), os.urandom(NONCE_SIZE)
    header = MAGIC + salt + nonce
    encryptor = Cipher(algorithms.AES(_derive_key(password, salt)), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(header)
    temporary_path = None
    try:
        with open(input_path, "rb") as source:
            if os.fstat(source.fileno()).st_size > MAX_GCM_BYTES:
                raise CryptoError("File exceeds the AES-GCM size limit.")
            with tempfile.NamedTemporaryFile(dir=os.path.dirname(os.path.abspath(output_path)), delete=False) as target:
                temporary_path = target.name
                target.write(header)
                size = 0
                while chunk := source.read(CHUNK_SIZE):
                    size += len(chunk)
                    if size > MAX_GCM_BYTES:
                        raise CryptoError("File exceeds the AES-GCM size limit.")
                    target.write(encryptor.update(chunk))
                target.write(encryptor.finalize())
                target.write(encryptor.tag)
        os.replace(temporary_path, output_path)
        temporary_path = None
    finally:
        if temporary_path is not None:
            os.unlink(temporary_path)
    return True


def _decrypt_gcm(source, target, password):
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    header = source.read(HEADER_SIZE)
    total = os.fstat(source.fileno()).st_size
    ciphertext_size = total - HEADER_SIZE - TAG_SIZE
    if len(header) != HEADER_SIZE or ciphertext_size < 0 or ciphertext_size > MAX_GCM_BYTES:
        raise CryptoError("Invalid AES-GCM file size.")
    salt = header[len(MAGIC):len(MAGIC) + SALT_SIZE]
    nonce = header[-NONCE_SIZE:]
    source.seek(total - TAG_SIZE)
    tag = source.read(TAG_SIZE)
    source.seek(HEADER_SIZE)
    decryptor = Cipher(algorithms.AES(_derive_key(password, salt)), modes.GCM(nonce, tag)).decryptor()
    decryptor.authenticate_additional_data(header)
    try:
        remaining = ciphertext_size
        while remaining:
            chunk = source.read(min(CHUNK_SIZE, remaining))
            if not chunk:
                raise CryptoError("Encrypted file ended unexpectedly.")
            remaining -= len(chunk)
            target.write(decryptor.update(chunk))
        target.write(decryptor.finalize())
    except InvalidTag as error:
        raise CryptoError("Authentication failed. The password is wrong or the file was modified.") from error


def _decrypt_legacy_cbc(source, target, password):
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    header = source.read(16)
    if len(header) != 16 or header[:8] != b"Salted__":
        raise CryptoError("Invalid legacy encrypted file header.")
    material = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), header[8:], 10000, 48)
    decryptor = Cipher(algorithms.AES(material[:32]), modes.CBC(material[32:])).decryptor()
    unpadder = padding.PKCS7(128).unpadder()
    try:
        while chunk := source.read(CHUNK_SIZE):
            target.write(unpadder.update(decryptor.update(chunk)))
        target.write(unpadder.update(decryptor.finalize()))
        target.write(unpadder.finalize())
    except ValueError as error:
        raise CryptoError("Legacy CBC decryption failed. Check the password and file.") from error


def aes_decrypt_file(input_path, output_path, password):
    check_aes_available()
    _check_paths(input_path, output_path)
    temporary_path = None
    try:
        with open(input_path, "rb") as source:
            magic = source.read(len(MAGIC))
            source.seek(0)
            if magic not in (MAGIC, b"Salted__"):
                raise CryptoError("Unrecognized encrypted file format.")
            # Publish plaintext only after authentication or legacy padding checks succeed.
            with tempfile.NamedTemporaryFile(dir=os.path.dirname(os.path.abspath(output_path)), delete=False) as target:
                temporary_path = target.name
                if magic == MAGIC:
                    _decrypt_gcm(source, target, password)
                else:
                    _decrypt_legacy_cbc(source, target, password)
        os.replace(temporary_path, output_path)
        temporary_path = None
    finally:
        if temporary_path is not None:
            os.unlink(temporary_path)
    return True
