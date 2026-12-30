# CypherVault

Reconstruction from the original Electron/Flask project and the final feature evaluation in the Software Engineering Report, pages 15–16. The original upload is preserved at ed2be29. Unused pages and experiments in legacy/ are archival only. Do not run them as a server.

## Start on Windows

The prepared workspace includes the dependencies. Double-click **Start CypherVault.cmd** or run `npm.cmd start` in this folder. Keep the app running for Quick Access. Closing the main window exits the app and local server.

For a fresh checkout, use Node.js 24 and Python 3.13 in PowerShell.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
npm.cmd ci
npm.cmd start
```

Create an account with a unique master passphrase. Losing it means losing access, even with a backup. The dashboard saves one credential per profile name. Use Profiles to search, reveal, copy, edit or remove entries. Copies clear after 30 seconds if unchanged. System clipboard history and external clipboard managers may retain copies.

Password tools run locally. Both random and syllable modes use cryptographic randomness and a 4–64 character length slider. The memorable mode uses consonant-vowel-consonant groups and optional trailing digits and punctuation. Prefer long random outputs. The zxcvbn colour meter estimates offline guessing time at 10 billion guesses per second. It is an estimate, not a guarantee. The abandoned character-substitution feature is intentionally omitted.

## Quick Access

On Windows 11 with Windows Hello configured, sign in, focus a trusted password field in another program and press **Control+Shift+P**. Stay in that field while verification starts. Complete Windows Hello and click a profile to insert its password. Escape cancels the picker, which expires after 30 seconds. Change the shortcut in Settings.

The native helper uses Windows UserConsentVerifier and Unicode SendInput in place of the original WebAuthn and RobotJS dependencies. Verification failure blocks insertion. The helper compares foreground window, process and focused control. These checks cannot distinguish every browser field or verify a website. Test with dummy credentials first. Never invoke it in a chat or terminal. Some elevated apps and protected fields reject input. The picker test simulates native calls. Live verification and typing still need a Windows device test.

## Storage and recovery

Local mode starts a private Waitress/Flask server on a random loopback port. The default database is `%APPDATA%\cyphervault\vault.sqlite3`. Set CV_DB_PATH to an absolute path before launch to select another local file. The schema is new. There is no automatic import of databases from earlier prototypes.

The service derives an encryption key with scrypt and a per-account salt. AES-GCM protects profile names, saved usernames and passwords. A keyed index allows lookups. Account login names remain visible. The service handles plaintext while unlocked. Sessions last 30 minutes and end on sign-out or server restart. The app also signs out on a Windows screen lock. This rebuild has not had an independent security audit.

Back up to a new file on a separate drive. The following example uses an existing E drive. For restore, close the app first. Both commands refuse to overwrite an existing destination.

```powershell
$vault = "$env:APPDATA\cyphervault\vault.sqlite3"
.\.venv\Scripts\python.exe backup.py $vault E:\vault-backup.sqlite3
.\.venv\Scripts\python.exe backup.py E:\vault-backup.sqlite3 "$env:APPDATA\cyphervault\restored.sqlite3"
$env:CV_DB_PATH = "$env:APPDATA\cyphervault\restored.sqlite3"
npm.cmd start
```

Environment variables in these examples apply to the current terminal. Keep older copies until you have verified the restored profiles. Account and profile deletion does not remove historical backups.

## Optional shared service

Use a trusted host. No remote server is supplied or deployed. To share a database between desktops, run one Waitress process on the host behind an HTTPS reverse proxy. Use a persistent database path and restrict access to trusted clients. Sessions and rate limits are process-local. The proxy must preserve Set-Cookie, avoid logging request bodies and enforce per-client limits. By default the backend limits combined registration and login attempts to five per minute per source IP. A proxy may cause multiple users to share that limit.

```powershell
$env:CV_DB_PATH = "C:\CypherVaultData\vault.sqlite3"
.\.venv\Scripts\waitress-serve.exe --listen=127.0.0.1:5000 flaskserver2:app
```

On each client, substitute the actual HTTPS origin below. A remote server receives master passwords and decrypted records over TLS. Use only a server you control and trust. Remote mode accesses a separate vault and does not upload local data. Back up the database on the host.

```powershell
$env:CV_SERVER = "https://vault.example.org"
npm.cmd start
```

## Verification

```powershell
.\.venv\Scripts\python.exe -m unittest -v
npm.cmd test
npm.cmd start -- --smoke-test
```

The last command opens hidden Electron windows with temporary user data, synthetic credentials and a real local server. It exercises registration, generation, strength feedback, storage, the picker, reveal, editing, reauthentication, retrieval and deletion. It ignores remote and database overrides.
