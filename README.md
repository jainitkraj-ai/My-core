# MyCore v12

MyCore transfers files and memory commands over a reachable TCP connection. Use the Android and Python components from this release together. A v11 client cannot complete v12 identity checks. Existing Android installs should be updated in place with the same signing key.

## Local Play for browsers

[Host or find a room](playroom/README.md) by six-digit match ID on a shared local server. Choose a limit from 4 to 20 in groups of four, approve players, chat and ready up on trusted Wi-Fi. This optional Termux or laptop module runs separately from file sync. It uses local HTTP and requires no APK update.

## Windows receiver

Use Python 3.10 or newer. From the project root, run the following in PowerShell under the same Windows user that owns the inbox.

```powershell
python -m pip install -r requirements.txt
python receiver.py --bind 0.0.0.0 --port 5050 --out C:/MyCore_Core/inbox --reveal-secrets
```

Use your existing inbox path if different. Display credentials only for initial pairing in a private console. Omit --reveal-secrets for subsequent starts. Windows protects newly generated storage keys and Python identities with DPAPI. Keep the inbox, its hidden key files, the Windows account and their backups together. For a fresh installation never copy keys from a distributed source archive. Existing keys from a previously shared archive need rotation after migration.

The receiver needs the cryptography package for the Android ECDSA challenge. The Python CLI and core tests also support a standard-library backend. The acoustic tests use NumPy and SciPy.

## Android

Use the manual GitHub Actions workflow after configuring the four MyCore secrets and fingerprint variable described below. Keep the existing signer. The package is org.mycore.inspector, V12 baseline version code 6, version 0.1.5. This workflow produces a signed debug APK for testing and a separate probe artifact. No key is shipped here.

Use a trusted private network, USB networking or a configured VPN. Enter the receiver pairing key in the app. Start the foreground service for automatic queue draining. Test a disposable file first. A queued status means delivery is pending. Verification confirms the receiver checked the full SHA-256 and saved the encrypted copy. On a rejected checksum, reselect the source. Reviewing failed commands shows a summary. Retry uses the original encrypted command, so enter a new command for a corrected PIN.

## Test coverage

```sh
python -m pip install -r requirements.txt numpy scipy
python -m unittest discover -s tests -v
bash tests/live/check.sh
```

The last test uses Bash and JDK 17 or newer. It compiles the transfer methods from the app with a temporary queue adapter and software EC key, then runs separate local TCP processes. It checks exact bytes, lost final receipt recovery, interrupted resume and offline queue draining. No device, APK build or external service is used.

## Deployment limits

Validate Windows DPAPI, Android Keystore, SQLite migration, installation with the permanent certificate, background behavior and actual links on the target devices before private deployment. Keep only one receiver process per inbox. Key rotation recovery covers interrupted process writes. It does not protect against disk loss. The vault holds encrypted final files, but transient .part files are plaintext while receiving. Protect the inbox with OS permissions and disk encryption. Memory topics and content are encrypted. Metadata including IDs and domains remain visible.

Device identity is bound per connection. Admission is based on possession of the pairing key. There is no administrator-managed device allowlist. The application still uses its existing custom encrypted frame format and has not had an independent security audit.

## In-place Android updates

Build from main using the manual workflow. Each later commit on the same history increases the CI version code. Rebuilding a commit keeps its code. Preserve main history and the V12 import commit. A local debug APK can use a different certificate, so use the verified workflow APK for device updates.

Keep the original keystore securely backed up outside GitHub. The Actions secret MYCORE_KEYSTORE_BASE64 holds the signing keystore. The Actions variable MYCORE_CERT_SHA256 holds its certificate fingerprint. Leave both unchanged. The workflow checks the keystore, the built APK signature, the final package and the version code before publishing the APK. An update also needs compatible migrations for any changes to stored data.

## One-time signing setup

Under Settings → Secrets and variables → Actions, keep MYCORE_KEYSTORE_BASE64 as a repository secret and MYCORE_CERT_SHA256 as a repository variable. Add these repository secrets using the credentials that already open that same keystore.

- MYCORE_SIGNING_STORE_PASSWORD unlocks the keystore.
- MYCORE_SIGNING_KEY_ALIAS selects the signing entry.
- MYCORE_SIGNING_KEY_PASSWORD unlocks its private key.

Changing the secret text alone cannot change the keystore password. Keep a separate secure backup of the keystore and its credentials. Never commit them. Use only the manual workflow on trusted main commits. If certificate verification fails, recover the original signing configuration before distributing an APK.
