# CryptoVault

## Run the Windows executable

Open `dist\CryptoVault.exe` to launch the console menu. The executable includes Python and AES support. It creates a `CryptoVault` workspace beside the executable, so place it in a writable folder.

## Run from source

Install Python 3.12 and run the following commands from this folder.

```powershell
python -m pip install -r requirements.txt
python cryptovault_final.py
```

## Build the executable

On 64-bit Windows with Python 3.12 installed, run the following command.

```powershell
.\build.ps1
```

If Python is installed under a different command, pass its executable path with `-Python`. The build creates `dist\CryptoVault.exe`. Building requires internet access to install dependencies.

The notebook is retained as the original project record. The runnable entry point is `cryptovault_final.py`.

## Security notes

New AES files use AES-256-GCM. Decryption checks the authentication tag before publishing the output. A wrong password or a modified file causes decryption to fail.

The versioned format contains a header, a random 16-byte salt, a random 12-byte nonce, ciphertext and a 16-byte tag. The header is authenticated. Passwords are processed with PBKDF2-HMAC-SHA256 using 600,000 iterations.

Existing OpenSSL AES-256-CBC files can still be decrypted. Legacy CBC files have no authentication, so verify their contents against a trusted copy before re-encrypting them. Older versions of CryptoVault cannot read the new GCM format.

Caesar, transposition and the Diffie-Hellman-to-Caesar demonstration are educational examples.
