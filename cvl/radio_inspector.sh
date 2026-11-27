#!/system/bin/sh
# MyCore CVL: read-only Android radio capability inventory.
# Run from Termux or adb shell. No network requests or modem commands.
section() { printf '\n[%s]\n' "$1"; }
section device
for key in ro.product.model ro.soc.manufacturer ro.soc.model ro.board.platform ro.build.version.release ro.build.version.sdk gsm.version.baseband; do
  printf '%s=' "$key"; getprop "$key"
done
section network_interfaces
for path in /sys/class/net/*; do
  [ -e "$path" ] && printf '%s\n' "${path##*/}"
done
section android_features
pm list features 2>/dev/null | grep -Ei 'telephony|wifi|bluetooth|uwb' || echo 'Unavailable or no matching features'
section radio_services
service list 2>/dev/null | grep -Ei 'radio|telephony|wifi|bluetooth|prose|sidelink' || echo 'Unavailable or no matching services'
section candidate_device_nodes
for path in /dev/qrtr* /dev/smd* /dev/diag /dev/wwan* /dev/cdc-wdm*; do
  [ -e "$path" ] || continue
  printf '%s readable=' "$path"
  if [ -r "$path" ]; then echo yes; else echo no; fi
done
section conclusion
echo 'PC5 support: UNKNOWN (requires vendor confirmation and physical test)'
echo 'Custom RF transmission: UNKNOWN'
echo 'Remote tower routing: UNKNOWN'
echo 'Inventory only; presence of a service does not imply usable access.'
