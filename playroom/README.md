# MyCore Local Play

Run a four-player browser lobby from one phone or laptop on a trusted private Wi-Fi network. The other three devices need a browser and camera, or the invite link. After setup, the room needs no internet service. It is independent of the MyCore APK and file receiver.

## Host setup

In Termux, install Python, pip and Git once. From the My-core repository root run these commands with Python 3.10 or later.

```sh
python -m pip install -r playroom/requirements.txt
python playroom/host.py --lan
```

1. Check the printed invite address against the host's Wi-Fi IPv4 address. If detection fails or chooses the wrong network, stop with Ctrl+C and use the actual address, for example `python playroom/host.py --lan 192.168.1.25`. On a hotspot, the host phone can use the gateway address shown on a connected phone. Some networks isolate clients. If necessary use a different trusted network.
2. On the host phone, open http://127.0.0.1:8765 and create a room. Keep Termux active. The host is player one.
3. Other players scan the QR in Invite players using their camera or open the supplied link. Each chooses a unique name. Approve requests individually. Replace invite invalidates outstanding invitations and pending requests.
4. Chat works with two or more players. Four connected, ready players unlock Start session. This locks the lobby and signals the future game. Back to lobby resets readiness.
5. Close room ends the session. Stop the process with Ctrl+C and restart for a new room. Without --lan only the host device can connect. Use separate browser profiles to simulate guests on one machine.

## Boundaries

- The host serves only this room on loopback and the chosen private IPv4 address. Plain HTTP is visible to network observers. Use a trusted network, never forward the port and never send passwords, private notes or file pairing keys. Nicknames are unverified. Local processes on the host device are trusted.
- The invite is a temporary random link. Browser sessions use sessionStorage per tab. Polling resumes on network recovery. Guests show as away after 8 seconds and lose the seat after 90 seconds without a request. Host migration, durable accounts, Bluetooth discovery and encryption are outside this version.
- Up to 80 messages stay in RAM. Delivery is limited to eligible players at send time, including briefly disconnected members. New players do not receive earlier messages. Failed outgoing sends need manual retry.
- This is the lobby and chat module only. No game simulation or movement transport is included. In a future game served from this same origin, listen for the window event `mycore:start` with `event.detail.me` and `event.detail.players`. It can fire again on reconnect. Keep role assignment on the server.
- By default everyone admitted can chat. To enable proximity chat after start, the trusted game process calls `server.room.set_world({player_id: (x,y), ...}, radius=10, spectators={...})` using public roster IDs. Update these positions as the game changes. Range uses game metres and never GPS. Spectators chat only among themselves. Missing positions prevent proximity delivery. The server polls for lobby updates roughly once per second, unsuitable for real-time movement.
- Run `python -m unittest discover -s playroom -v` from the repo root. The optional browser smoke test in smoke.py needs Python Playwright and Chromium on a development machine.
