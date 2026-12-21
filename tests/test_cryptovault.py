import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import cryptofunctions as crypto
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
            self.assertEqual(encrypted.read_bytes()[:8], b"Salted__")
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

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL CLI is optional")
    def test_openssl_interoperability(self):
        with tempfile.TemporaryDirectory() as folder:
            source, encrypted, decrypted = (Path(folder) / n for n in ("source", "enc", "dec"))
            source.write_bytes(b"OpenSSL compatibility test")
            crypto.aes_encrypt_file(source, encrypted, "password")
            subprocess.run(
                ["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-in", str(encrypted),
                 "-out", str(decrypted), "-pass", "pass:password"], check=True, capture_output=True
            )
            self.assertEqual(decrypted.read_bytes(), source.read_bytes())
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
