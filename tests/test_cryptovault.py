import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import cryptofunctions as crypto
from aes_support import MAGIC, HEADER_SIZE
from dsa_module import BatchQueue, LinkedList, UndoStack, binary_search_by_id, merge_sort


class CryptoTests(unittest.TestCase):
    def test_classical_ciphers(self):
        for message in ("", "Hello, World!", "abcdefg", "12345"):
            for shift in (-29, 0, 3, 55):
                self.assertEqual(crypto.caesar_decrypt(crypto.caesar_encrypt(message, shift), shift), message)
            for key in (2, 3, 10):
                self.assertEqual(
                    crypto.transposition_decrypt(crypto.transposition_encrypt(message, key), key), message
                )

    def test_aes_and_hashes(self):
        with tempfile.TemporaryDirectory() as folder:
            source, encrypted, decrypted, fingerprint = (
                Path(folder) / name for name in ("source", "encrypted", "decrypted", "fingerprint")
            )
            data = os.urandom(150003)
            source.write_bytes(data)
            crypto.aes_encrypt_file(source, encrypted, "test password")
            self.assertEqual(encrypted.read_bytes()[:len(MAGIC)], MAGIC)
            crypto.aes_decrypt_file(encrypted, decrypted, "test password")
            self.assertEqual(decrypted.read_bytes(), data)
            crypto.save_hash_to_file(source, fingerprint)
            self.assertEqual(crypto.generate_sha256(source), hashlib.sha256(data).hexdigest())
            self.assertTrue(crypto.verify_file_integrity_from_hash_file(source, fingerprint)["is_valid"])
            source.write_bytes(data + b"changed")
            self.assertFalse(crypto.verify_file_integrity_from_hash_file(source, fingerprint)["is_valid"])

    def test_invalid_ciphertext_does_not_replace_output(self):
        with tempfile.TemporaryDirectory() as folder:
            encrypted = Path(folder) / "bad"
            output = Path(folder) / "output"
            encrypted.write_bytes(b"Salted__12345678" + b"short")
            output.write_bytes(b"original")
            with self.assertRaises(crypto.CryptoError):
                crypto.aes_decrypt_file(encrypted, output, "password")
            self.assertEqual(output.read_bytes(), b"original")

    def test_gcm_rejects_wrong_password_and_tampering(self):
        with tempfile.TemporaryDirectory() as folder:
            source, encrypted, output = (Path(folder) / n for n in ("source", "enc", "out"))
            source.write_bytes(os.urandom(100003))
            crypto.aes_encrypt_file(source, encrypted, "correct password")
            original = encrypted.read_bytes()
            output.write_bytes(b"keep this")
            with self.assertRaises(crypto.CryptoError):
                crypto.aes_decrypt_file(encrypted, output, "wrong password")
            self.assertEqual(output.read_bytes(), b"keep this")
            for index in (0, len(MAGIC), HEADER_SIZE - 1, HEADER_SIZE, len(original) - 1):
                modified = bytearray(original)
                modified[index] ^= 1
                encrypted.write_bytes(modified)
                with self.assertRaises(crypto.CryptoError):
                    crypto.aes_decrypt_file(encrypted, output, "correct password")
                self.assertEqual(output.read_bytes(), b"keep this")
            encrypted.write_bytes(original[:-1])
            with self.assertRaises(crypto.CryptoError):
                crypto.aes_decrypt_file(encrypted, output, "correct password")
            self.assertEqual(output.read_bytes(), b"keep this")

    def test_empty_file_and_random_salts(self):
        with tempfile.TemporaryDirectory() as folder:
            source, encrypted, output = (Path(folder) / n for n in ("source", "enc", "out"))
            source.write_bytes(b"")
            crypto.aes_encrypt_file(source, encrypted, "password")
            first = encrypted.read_bytes()
            crypto.aes_encrypt_file(source, encrypted, "password")
            self.assertNotEqual(first, encrypted.read_bytes())
            crypto.aes_decrypt_file(encrypted, output, "password")
            self.assertEqual(output.read_bytes(), b"")
            with self.assertRaises(crypto.CryptoError):
                crypto.aes_encrypt_file(source, encrypted, "")

    def test_legacy_cbc_decryption(self):
        from cryptography.hazmat.primitives import padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        salt = b"12345678"
        material = hashlib.pbkdf2_hmac("sha256", b"password", salt, 10000, 48)
        padder = padding.PKCS7(128).padder()
        padded = padder.update(b"legacy file") + padder.finalize()
        encryptor = Cipher(algorithms.AES(material[:32]), modes.CBC(material[32:])).encryptor()
        legacy = b"Salted__" + salt + encryptor.update(padded) + encryptor.finalize()
        with tempfile.TemporaryDirectory() as folder:
            encrypted, output = (Path(folder) / n for n in ("enc", "out"))
            encrypted.write_bytes(legacy)
            crypto.aes_decrypt_file(encrypted, output, "password")
            self.assertEqual(output.read_bytes(), b"legacy file")

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL CLI is optional")
    def test_openssl_interoperability(self):
        with tempfile.TemporaryDirectory() as folder:
            source, encrypted, decrypted = (Path(folder) / n for n in ("source", "enc", "dec"))
            source.write_bytes(b"OpenSSL compatibility test")
            subprocess.run(
                ["openssl", "enc", "-aes-256-cbc", "-salt", "-pbkdf2", "-in", str(source),
                 "-out", str(encrypted), "-pass", "pass:password"], check=True, capture_output=True
            )
            crypto.aes_decrypt_file(encrypted, decrypted, "password")
            self.assertEqual(decrypted.read_bytes(), source.read_bytes())


class DataStructureTests(unittest.TestCase):
    def test_history_sort_search_and_containers(self):
        history = LinkedList()
        history.append("HASH", "z.txt")
        history.append("HASH", "a.txt")
        self.assertEqual([r.file_name for r in merge_sort(history.to_list())], ["a.txt", "z.txt"])
        self.assertEqual(binary_search_by_id(history.to_list(), 2).file_name, "a.txt")
        stack, queue = UndoStack(), BatchQueue()
        stack.push("CREATE", "a.txt")
        self.assertEqual(stack.pop()["file_name"], "a.txt")
        queue.enqueue("a.txt", "SHA256")
        self.assertEqual(queue.dequeue()["file_name"], "a.txt")


if __name__ == "__main__":
    unittest.main()
