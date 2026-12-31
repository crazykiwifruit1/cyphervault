# CypherVault

CypherVault is a Windows desktop password manager built with Electron, Flask and SQLite. Generate a password, see how easy it might be to guess, and store it under a profile name. Quick Access lets you type a saved password into another app after Windows Hello verification.

[Watch the original CypherVault demo (MOV, 2:38, 15 MB)](demo/CypherVault.mov)

This rebuild follows the original video demo. It keeps the cyan interface, syllable count and profile picker. Passwords start hidden, and Windows Hello opens directly from the shortcut. The original prototype is preserved at `ed2be29`. Files in `legacy/` are archival only.

## Run on Windows

Use Node.js 24 and Python 3.13. From the repository directory in PowerShell, run

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
npm.cmd ci
npm.cmd start
```

After setup, double-click **Start CypherVault.cmd** to launch again. On Windows, **X** hides the window in the system tray and keeps Quick Access running. Your vault stays signed in until you lock it, sign out, lock Windows or reach the 30-minute session limit. Click the cyan padlock to reopen. Right-click it for **Lock** or **Quit**. Quit stops the shortcut and local server. If you started with npm, keep that terminal open.

## Try the demo

Use dummy credentials for your first walkthrough.

1. **Register** with a username and a unique master passphrase. Keep it safe. A backup cannot recover a forgotten passphrase.
2. In **Password Strength Checker**, enter a profile name such as `Fortnite` and a username. Type a sample password to see its score from 0 to 4 and estimated crack time.
3. Choose 4–32 syllables and click **Generate Password**. The generator defaults to six syllables, uses mixed case and adds a digit and symbol. Click **Show** to inspect the result.
4. Click **Store Account**. Each profile name holds one login. The app asks before replacing an existing one.
5. Open **View Profiles** to reveal, hide or delete a password. **Home** returns to the checker.

The colour and time estimate come from zxcvbn's offline model at 10 billion guesses per second. Treat the estimate as feedback, not a prediction.

## Quick Access

On Windows 11, configure Windows Hello and keep CypherVault signed in. Focus a trusted password field in another app, press **Ctrl+Shift+P** and complete verification. The **Choose Profile** window only lists profiles from the current CypherVault login. Signing out, locking or changing accounts cancels the picker. Choose a profile from the dropdown and click **Type Password**. Press **Esc** to cancel. The picker closes after 30 seconds. Change the shortcut in **Settings**. When locked, the shortcut opens the login window. When signed in, use it from another app.

The native helper uses Windows UserConsentVerifier and Unicode SendInput in place of the original WebAuthn and RobotJS dependencies. Verification failure blocks insertion. The helper compares foreground window, process and focused control. These checks cannot distinguish every browser field or verify a website. Test with dummy credentials first. Never invoke it in a chat or terminal. Some elevated apps and protected fields reject input. The picker test simulates native calls. The project owner manually verified Windows Hello and password insertion on Windows.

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

The last command opens hidden Electron windows with temporary user data, synthetic credentials and a real local server. It exercises registration, generation, strength feedback, storage, the picker, reveal, reauthentication, retrieval and deletion. It ignores remote and database overrides.
