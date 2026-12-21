"""Streaming AES-256-CBC files compatible with OpenSSL enc -pbkdf2."""

import hashlib
import os
import tempfile


class CryptoError(Exception):
    pass


def check_aes_available():
    """Check that the bundled AES implementation can be imported."""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher  # noqa: F401
    except ImportError as error:
        raise CryptoError("Install the cryptography package to use AES.") from error
    return True


def _transform_file(input_path, output_path, password, decrypt):
    check_aes_available()
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    if os.path.normcase(os.path.abspath(input_path)) == os.path.normcase(os.path.abspath(output_path)):
        raise CryptoError("Input and output must be different files.")
    if not os.path.isfile(input_path):
        raise CryptoError(f"Input file does not exist: {input_path}")

    folder = os.path.dirname(os.path.abspath(output_path))
    os.makedirs(folder, exist_ok=True)
    temporary_path = None
    try:
        with open(input_path, "rb") as source:
            if decrypt:
                header = source.read(16)
                if len(header) != 16 or header[:8] != b"Salted__":
                    raise CryptoError("Invalid OpenSSL encrypted file header.")
                salt = header[8:]
            else:
                salt = os.urandom(8)

            # OpenSSL enc -pbkdf2 defaults to SHA-256 and 10,000 iterations.
            material = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 10000, 48)
            cipher = Cipher(algorithms.AES(material[:32]), modes.CBC(material[32:]))
            transform = cipher.decryptor() if decrypt else cipher.encryptor()
            block_padding = padding.PKCS7(128).unpadder() if decrypt else padding.PKCS7(128).padder()

            with tempfile.NamedTemporaryFile(dir=folder, delete=False) as target:
                temporary_path = target.name
                if not decrypt:
                    target.write(b"Salted__" + salt)
                while chunk := source.read(65536):
                    if decrypt:
                        target.write(block_padding.update(transform.update(chunk)))
                    else:
                        target.write(transform.update(block_padding.update(chunk)))
                if decrypt:
                    target.write(block_padding.update(transform.finalize()))
                    target.write(block_padding.finalize())
                else:
                    target.write(transform.update(block_padding.finalize()) + transform.finalize())

        os.replace(temporary_path, output_path)
        temporary_path = None
    except ValueError as error:
        raise CryptoError("AES processing failed. Check the password and encrypted file.") from error
    finally:
        if temporary_path is not None:
            os.unlink(temporary_path)
    return True


def aes_encrypt_file(input_path, output_path, password):
    return _transform_file(input_path, output_path, password, False)


def aes_decrypt_file(input_path, output_path, password):
    return _transform_file(input_path, output_path, password, True)
