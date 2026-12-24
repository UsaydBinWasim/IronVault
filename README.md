# 🔐 IronVault

**An offline encrypted virtual drive for Windows.**

IronVault mounts an encrypted SQLite vault as a Windows drive using WinFsp. Manage vaults through the PySide6 desktop application or the Python CLI.

## Features

| Area | Implemented features |
| --- | --- |
| Encryption | AES-256-GCM, random 256-bit data key, HKDF-SHA256 key separation |
| Passwords | Scrypt protection, minimum 12 characters, password changes and recovery resets |
| Recovery | ML-KEM-768 key generation, encrypted private-key export, multiple recipients, fingerprint verification |
| Key management | Add, remove and export recovery public keys, with confirmation for removal |
| Storage | SQLite WAL, full synchronous transactions, encrypted metadata and 64 KiB blocks |
| Integrity | Header authentication, node catalog authentication, block hashes and authentication, orphan checks |
| Filesystem | Create, read, write, rename, move, delete, truncate, timestamps and basic Windows attributes |
| Windows | Drive-letter mounting, WinFsp callbacks, case-insensitive paths, reserved-name validation |
| Desktop | Create, mount, unmount, recover, verify, manage recipients, migrate and view activity |
| CLI | Interactive password prompts, vault management, migration, benchmarks and self-tests |
| Migration | Legacy SQLite and IVLT2 imports, legacy RSA access, verified new ML-KEM recovery |
| Diagnostics | Local event history, capacity reporting, integrity reports and disposable benchmarks |
| Distribution | Single-file Windows desktop executable and PyInstaller build configuration |

## Architecture

~~~mermaid
flowchart TD
    UI["PySide6 desktop"] --> Services["Application services / CLI"]
    CLI["Python CLI"] --> Services
    Services --> Crypto["Cryptography and key slots"]
    Services --> Vault["Vault filesystem engine"]
    Vault --> Crypto
    Vault --> SQLite["SQLite encrypted container"]
    Services --> Mount["WinFsp adapter"]
    Mount --> Vault
    Explorer["Windows File Explorer"] <--> Mount
~~~

## Key hierarchy

~~~mermaid
flowchart TD
    Password["User password"] --> Scrypt["Scrypt"]
    Scrypt --> PW["Password wrapping key"]
    Recovery["ML-KEM-768 recovery key"] --> KEM["Encapsulation / decapsulation"]
    KEM --> HKDF["HKDF-SHA256"]
    HKDF --> RK["Recovery wrapping key"]
    PW --> DEK["Random 32-byte data key"]
    RK --> DEK
    DEK --> Keys["Purpose-separated HKDF keys"]
    Keys --> Meta["Encrypted metadata"]
    Keys --> Blocks["Encrypted file blocks"]
    Keys --> MAC["Header HMAC"]
~~~

## Project structure

~~~text
IronVault/
├── ironvault_core.py     # Cryptography, storage, filesystem and migration
├── ivdrive.py            # Desktop, CLI, WinFsp and mount control
├── ironvault_ui.py       # Native dark desktop screens and creation wizard
├── test_ironvault.py     # Automated tests
├── requirements.txt     # Pinned Python dependencies
├── README.md            # Documentation
├── .gitignore           # Local and sensitive file exclusions
├── IronVault.exe        # Local desktop build, excluded from Git
└── vault.ivd            # Existing local vault, excluded from Git
~~~

## Installation

### Desktop

1. Open IronVault.exe on 64-bit Windows.
2. If WinFsp is missing, approve the first-run download and installation prompt. IronVault downloads the pinned official WinFsp MSI and checks its Windows Authenticode publisher signature before launching the installer. Windows may request administrator permission.
3. Generate a recovery key and store the encrypted private key separately from the vault.

The executable includes the Python runtime and Python dependencies. Internet access is needed only for the optional WinFsp download. If the download or signature check fails, install WinFsp manually from [the official download page](https://winfsp.dev/rel/). You can decline the prompt and install it later. A restart may be required by Windows.

### Python development

Install 64-bit Python 3.11 and run PowerShell in the project folder.

~~~powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m ivdrive
~~~

WinFsp is installed separately and is not included in the executable.

## Getting started

The desktop opens to the workspace overview. Its sidebar provides My Vaults,
Recovery Keys, Activity and Help. Create vault opens the five-step wizard
for location, capacity and drive preference, password, recovery and review.
Open existing adds a vault to the local list. Unlock opens the password or
recovery-key dialog and mounts the selected drive. Vault Details shows the
live mount status and capacity, with credential and integrity actions when
the vault is unlocked for maintenance. Recent vault paths and preferred
drive letters are saved in the current user's Qt settings.

1. **Generate a recovery key.** Save the private key and its passphrase securely.
2. **Create a vault.** Choose a storage location, password and recovery public key.
3. **Mount.** Select the vault and an unused drive letter such as V:.
4. **Use the drive.** Open it in File Explorer.
5. **Unmount.** Close files on the drive first, then select Unmount.
6. **Verify.** Authenticate the vault contents using Verify or Verify with key.

## CLI commands

Set the Python executable once per PowerShell session.

~~~powershell
$py = ".\.venv\Scripts\python"
~~~

### Create and mount

~~~powershell
& $py -m ivdrive keygen C:\Keys\personal
& $py -m ivdrive create C:\Vaults\personal.ivd --recipient C:\Keys\personal.public.ivpk
& $py -m ivdrive mount C:\Vaults\personal.ivd V:
~~~

Unmount from another terminal after closing open files.

~~~powershell
& $py -m ivdrive unmount C:\Vaults\personal.ivd
~~~

### Recovery and passwords

~~~powershell
& $py -m ivdrive recover C:\Vaults\personal.ivd --key C:\Keys\personal.private.ivsk
& $py -m ivdrive change-password C:\Vaults\personal.ivd
& $py -m ivdrive mount C:\Vaults\personal.ivd V: --key C:\Keys\personal.private.ivsk
~~~

Passwords are entered interactively. Never put passwords in command arguments.

### Recipients

~~~powershell
& $py -m ivdrive list C:\Vaults\personal.ivd
& $py -m ivdrive add-recipient C:\Vaults\personal.ivd C:\Keys\second.public.ivpk
& $py -m ivdrive remove-recipient C:\Vaults\personal.ivd FINGERPRINT
& $py -m ivdrive export-recipient C:\Vaults\personal.ivd FINGERPRINT C:\Keys\export.ivpk
~~~

Replace FINGERPRINT with the value shown by the list command.

### Verification and activity

~~~powershell
& $py -m ivdrive verify C:\Vaults\personal.ivd
& $py -m ivdrive verify C:\Vaults\personal.ivd --key C:\Keys\personal.private.ivsk
& $py -m ivdrive activity
~~~

## Legacy migration

Migration creates a new vault and preserves the original. Both the new password and a matching ML-KEM recovery key are verified before publication.

~~~powershell
& $py -m ivdrive migrate old.ivd new.ivd `
    --recipient C:\Keys\personal.public.ivpk `
    --recovery-key C:\Keys\personal.private.ivsk
~~~

For a legacy RSA-protected vault or IVLT2 archive, also supply --key with the legacy encrypted private PEM path.

Legacy SQLite has no authenticated global catalog and permits missing blocks as sparse data. Back up and inspect the original independently.

## Cryptography and storage

| Component | Configuration |
| --- | --- |
| Data key | 32 random bytes |
| Password KDF | Scrypt N=131072, r=8, p=1, 16-byte salt, 32-byte output |
| Encryption | AES-256-GCM, 12-byte nonce, 16-byte tag |
| Key separation | HKDF-SHA256 with purpose and object context |
| Recovery | ML-KEM-768 with HKDF-SHA256 and AES-GCM wrapping |
| Header | HMAC-SHA256 over canonical header JSON |
| Fingerprints | SHA-256 over DER SubjectPublicKeyInfo |
| Key export | PEM public key and encrypted PKCS#8 private key |
| Storage | SQLite format version 3, 64 KiB blocks, WAL and FULL synchronization |

Each encrypted metadata or block record uses a fresh random 32-byte salt to derive a record key and a random nonce. Associated data binds the vault, version, purpose, object and block index. The header authenticates the node catalog, and encrypted file metadata authenticates expected block hashes.

## Security and limitations

- Keep backups and test recovery before relying on a vault for important data.
- Never store a recovery private key inside the vault it unlocks.
- Unmount before copying the vault. Do not manually remove active WAL or SHM files.
- The persistent .lock sidecar coordinates cooperating processes.
- Password changes do not revoke older copies of a vault.
- Full snapshot rollback cannot be detected without a trusted external anchor.
- Container size, object counts and access patterns may reveal information.
- Malware, a compromised Windows account and access to a mounted drive are outside the protection boundary.
- Python cannot guarantee secure memory erasure.
- Per-file ACL editing, alternate streams, hard links and reparse points are unsupported.
- Catalog scans and per-file block hashes can limit performance for large vaults.
- Activity logs are local and are not tamper-proof.
- Independent security review and broader Windows conformance testing remain outstanding. No FIPS validation is claimed.

## Testing

~~~powershell
& $py -m pytest test_ironvault.py -q

# Opt in to a real WinFsp test using an unused drive letter
$env:IRONVAULT_TEST_DRIVE = "Z:"
& $py -m pytest test_ironvault.py -q
Remove-Item Env:\IRONVAULT_TEST_DRIVE

& $py -m ivdrive self-test --drive Z:
& $py -m ivdrive benchmark --size-mib 4 --drive Z:
~~~

The final Windows validation passed **26 tests**, including real drive I/O. The packaged executable passed its WinFsp self-test. One third-party pytest deprecation warning was observed.

## Build

~~~powershell
& $py -m ivdrive build .
~~~

PyInstaller produces IronVault.exe. WinFsp binaries are excluded. Local builds, vaults, recovery keys and caches are excluded from Git.

## References

- [WinFsp](https://winfsp.dev/)
- [Cryptography ML-KEM API](https://cryptography.io/en/50.0.2/hazmat/primitives/asymmetric/mlkem/)
- [NIST FIPS 203 and potential errata](https://csrc.nist.gov/pubs/fips/203/final)
