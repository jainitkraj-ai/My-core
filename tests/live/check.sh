set -e
j=radio-inspector/app/src/main/java/org/mycore/inspector
mkdir -p build/live
python tests/live/java.py
java -m jdk.compiler/com.sun.tools.javac.Main -d build/live "$j"/{SignalCore,AstraCrypto,DeviceHandshake}.java build/live/MyCoreSyncService.java
PYTHONPATH="$PWD" python -u tests/live/run.py
