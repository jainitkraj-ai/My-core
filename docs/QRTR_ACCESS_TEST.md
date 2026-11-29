# QRTR access acceptance test

Run the manual MyCore Signal Engine workflow. Extract MyCore-QRTR-Shell-Probe.zip on the Windows laptop. Enable USB debugging on your own phone and approve the laptop's ADB authorization. No root or SELinux changes are needed for this test.

From the directory containing the extracted executable, with Android platform-tools on PATH:

```sh
adb devices
adb shell id
adb shell getenforce
adb push mycore_qrtr_probe /data/local/tmp/mycore_qrtr_probe
adb shell chmod 700 /data/local/tmp/mycore_qrtr_probe
adb shell /data/local/tmp/mycore_qrtr_probe
adb shell rm /data/local/tmp/mycore_qrtr_probe
```

Compare with the app's Inspect QRTR hardware access result. UID 2000 normally indicates ADB shell. A successful socket is not proof of modem access. A validated QMI DMS response with result=0 establishes read-only modem service communication, not RF transmission. Permission denied remains a blocker; do not disable SELinux. A timeout is inconclusive. Report output without device identifiers. No RF payload is transmitted by this test.

Release gate: actual device output is required; build success alone is insufficient.
