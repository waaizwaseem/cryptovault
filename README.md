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

AES files use the OpenSSL-compatible salted AES-256-CBC format with PBKDF2. CBC does not authenticate file contents, and an incorrect password or modified file can occasionally pass padding checks. Use an authenticated encryption tool for sensitive data. Caesar, transposition and the Diffie-Hellman-to-Caesar demonstration are educational examples.
