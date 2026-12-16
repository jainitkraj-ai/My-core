# MyCore Local Play

One local server supports multiple independent matches. Anyone on the same trusted network can host a room or search by its six-digit match ID. The first visit requires the server's address. Bookmark it while the IP stays the same. IDs work only within that server.

## Setup

Run Python 3.10+ on one phone with Termux or on a laptop. From the My-core repository root run the following command. No extra Python packages are needed.

```sh
python playroom/host.py --lan
```

1. Verify the printed address matches the server's Wi-Fi IPv4 address. For manual selection stop with Ctrl+C and use the correct address, for example `python playroom/host.py --lan 192.168.1.25`. On a hotspot check the gateway address on a connected phone. Some networks isolate clients.
2. The server phone can open http://127.0.0.1:8765 locally. Other players open the printed LAN address. Keep the process active. Without --lan only the same device can connect.
3. Enter a nickname, choose a player limit (4, 8, 12, 16 or 20) and select Create room. Share the six-digit match ID. Each player enters the ID and selects Search, checks the host and availability, then requests to join. The host approves each guest.
4. Chat works immediately after admission. Start with any multiple of four ready, connected players up to the limit. Starting locks the session and clears outstanding requests. Back to lobby resets readiness. No game roles are assigned here.
5. Close room ends only your match. Host inactivity expires the room after five minutes. Stop the process with Ctrl+C to close all rooms. Use separate browser profiles to simulate multiple players.

## Boundaries

- The server serves the lobby on loopback and the chosen private IPv4 address. Plain HTTP is visible to network observers. Use a trusted network, never forward the port and never send passwords, private notes or file pairing keys. Nicknames are unverified. Local processes on the host device are trusted.
- IDs are discoverable. Host approval controls admission. Browser sessions use sessionStorage per tab. Polling resumes on network recovery. Guests show as away after 8 seconds and lose the seat after 90 seconds without a request. Host migration, durable accounts, Bluetooth discovery and encryption are outside this version.
- Up to 80 messages stay in RAM. Delivery is limited to eligible players at send time, including briefly disconnected members. New players do not receive earlier messages. Failed outgoing sends need manual retry.
- This is the lobby and chat module only. No game simulation or movement transport is included. In a future game served from this same origin, listen for the window event `mycore:start` with `event.detail.match`, `event.detail.me` and `event.detail.players`. It can fire again on reconnect. Keep role assignment on the server.
- By default everyone admitted can chat. To enable proximity chat after start, the trusted game process calls `server.directory.rooms[match_id].set_world({player_id: (x,y), ...}, radius=10, spectators={...})` using public roster IDs. Update these positions as the game changes. Range uses game metres and never GPS. Spectators chat only among themselves. Missing positions prevent proximity delivery. The browser polls for lobby updates roughly once per second, unsuitable for real-time movement.
- Run `python -m unittest discover -s playroom -v` from the repo root. The optional browser smoke test in smoke.py needs Python Playwright and Chromium on a development machine.
