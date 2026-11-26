# MyCore 0.1

This standalone prototype tests the transfer path ahead of the Android APK. The laptop runs the receiver and the phone opens it in a browser. MyCore streams the file to disk, calculates its SHA-256, and returns the server-side transfer time and average rate.

## First hotspot test

1. Enable your phone's Wi-Fi hotspot and connect the laptop. The laptop can use Wi-Fi without a SIM.
2. Open a terminal in this folder on the laptop. With Python 3.9 or newer, run `python3 receiver.py --bind LAPTOP_HOTSPOT_IP` (on Windows, use `py -3` in place of `python3`), replacing the placeholder with the laptop's IPv4 address on that Wi-Fi connection. If prompted, permit inbound connections on the private network.
3. On the phone, open `http://LAPTOP_HOTSPOT_IP:8765/`. Enter the session code printed in the laptop terminal and select a small test file.
4. Repeat with a synthetic 500 MB file. Compare the displayed SHA-256 with the source hash. The laptop saves each successful upload as a distinct binary under `received/`.

Use synthetic test files on your private hotspot. This prototype uses HTTP, so the file and session code travel in plaintext. The receiver requires a destination filesystem with hard-link support, such as NTFS, ext4, or APFS. An interrupted upload is retried from the beginning. The session code changes whenever you restart the receiver.

This path measures local Wi-Fi transfer. A separate remote test is required to measure a path that uses BSNL mobile data. Trusted-device enrollment, encrypted transport, automatic replication, and the native Android interface are future milestones.
