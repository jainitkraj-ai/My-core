"""MyCore local lobby. Run separately from receiver.py on a trusted LAN."""
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
import argparse
import json
import math
import secrets
import socket
import threading
import time

HOME = Path(__file__).parent
LOCAL = '127.0.0.1'
NETWORKS = [IPv4Network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')]


def token():
    return secrets.token_urlsafe(20)


def clean(s, limit):
    if not isinstance(s, str):
        raise ValueError('Enter text')
    s = ' '.join(''.join(c for c in s if c.isprintable()).split())
    if not s or len(s) > limit:
        raise ValueError(f'Use 1–{limit} characters')
    return s


SIZES = (4,8,12,16,20)


class Room:
    def __init__(self, clock=time.monotonic):
        self.now = clock
        self.lock = threading.RLock()
        self.owner = token()
        self.capacity = 8
        self.players = {}
        self.history = deque(maxlen=80)
        self.sequence = 0
        self.started = False
        self.closed = False
        self.positions = {}
        self.radius = None

    def player(self, name, admitted):
        return dict(id=token(), name=name, admitted=admitted, ready=False,
                    seen=self.now(), last_chat=-100, spectator=False)

    def set_world(self, positions, radius, spectators=()):
        """Trusted game process supplies {public_id: (x,y)} in game metres."""
        with self.lock:
            if not self.started or not math.isfinite(radius) or radius <= 0:
                raise ValueError('Start match and use a positive radius')
            self.positions = dict(positions)
            self.radius = radius
            for p in self.players.values():
                p['spectator'] = p['id'] in spectators

    def hears(self, sender, peer):
        if sender is peer:
            return True
        if sender['spectator'] != peer['spectator']:
            return False
        if sender['spectator'] or self.radius is None:
            return True
        a, b = (self.positions.get(p['id']) for p in (sender, peer))
        return a is not None and b is not None and math.dist(a, b) <= self.radius

    def active(self, p):
        return self.now() - p['seen'] < 8

    def call(self, data):
        with self.lock:
            return self._call(data)

    def _call(self, d):
        if self.closed:
            raise PermissionError('Room closed')
        for k,p in list(self.players.items()):
            if k != self.owner and self.now()-p['seen'] >= 90:
                del self.players[k]
        action = d.get('action')
        key = d.get('key') or ''
        if not isinstance(key,str):
            raise ValueError('Bad session')
        if action == 'join':
            if self.started or sum(p['admitted'] for p in self.players.values())>=self.capacity:
                raise ValueError('Room full or locked')
            if len(self.players)>=self.capacity+12:
                raise ValueError('Waiting list full')
            name = clean(d.get('name'),18)
            if any(name.casefold()==p['name'].casefold() for p in self.players.values()):
                raise ValueError('Choose another name')
            key = token()
            self.players[key] = self.player(name,False)
        if action == 'create' and key == self.owner and not self.players:
            cap=d.get('capacity',8)
            if type(cap) is not int or cap not in SIZES:
                raise ValueError('Choose a supported player limit')
            self.capacity=cap
            self.players[key] = self.player(clean(d.get('name'),18),True)
        if key not in self.players:
            raise PermissionError('Session ended. Join again.')
        me = self.players[key]
        me['seen'] = self.now()
        owner = key == self.owner
        if action == 'leave':
            del self.players[key]
            if owner:
                self.closed = True
                self.players.clear()
                self.history.clear()
            return {'left':True}
        if not me['admitted']:
            return dict(key=key, waiting=True)
        members = [p for p in self.players.values() if p['admitted']]
        if action in ('approve','remove','start','reset'):
            if not owner:
                raise ValueError('Host only')
            if action == 'start':
                if self.started or len(members) not in SIZES or not all(p['ready'] and self.active(p) for p in members):
                    raise ValueError('All players must be ready in groups of four')
                for k,p in list(self.players.items()):
                    if not p['admitted']:
                        del self.players[k]
                self.started = True
            elif action == 'reset':
                self.started = False
                self.positions.clear()
                self.radius = None
                for p in members:
                    p.update(ready=False,spectator=False)
            else:
                target = next((k for k,p in self.players.items() if p['id']==d.get('id')),None)
                if not target or target == self.owner:
                    raise ValueError('Player unavailable')
                if action == 'remove':
                    del self.players[target]
                elif self.started or len(members)>=self.capacity:
                    raise ValueError('Room full or locked')
                else:
                    self.players[target]['admitted']=True
        elif action == 'ready' and not self.started:
            me['ready'] = d.get('ready') is True
        elif action == 'chat':
            msg = clean(d.get('text'),240)
            if self.now()-me['last_chat'] < .45:
                raise ValueError('Please wait a moment')
            me['last_chat']=self.now()
            self.sequence += 1
            audience = {p['id'] for p in members if self.hears(me,p)}
            self.history.append((audience,dict(seq=self.sequence, sender=me['id'], name=me['name'], text=msg)))
        elif action not in ('state','create'):
            raise ValueError('Unknown or unavailable action')
        roster = [dict(id=p['id'],name=p['name'],ready=p['ready'],online=self.active(p),
                       host=k==self.owner,waiting=not p['admitted'])
                  for k,p in self.players.items() if owner or p['admitted']]
        return dict(key=key, me=me['id'], host=owner, started=self.started, players=roster,
                    capacity=self.capacity, radius=self.radius,
                    messages=[m for audience,m in self.history if me['id'] in audience])


class Directory:
    """One LAN service, many isolated rooms. Only the creator gets the owner key."""
    def __init__(self, clock=time.monotonic):
        self.now=clock
        self.rooms={}
        self.lock=threading.Lock()

    def call(self, data):
        with self.lock:
            for mid,room in list(self.rooms.items()):
                if room.closed or self.now()-room.players[room.owner]['seen']>=300:
                    del self.rooms[mid]
            action=data.get('action')
            if action=='create':
                if len(self.rooms)>=32:
                    raise ValueError('Room limit reached')
                mid=str(100000+secrets.randbelow(900000))
                while mid in self.rooms:
                    mid=str(100000+secrets.randbelow(900000))
                room=Room(self.now)
                result=room.call(dict(data,key=room.owner))
                self.rooms[mid]=room
                return dict(result,match=mid)
            mid=data.get('match')
            if not isinstance(mid,str) or mid not in self.rooms:
                if action in ('search','join'):
                    raise ValueError('Match not found. Check the ID and room server.')
                raise PermissionError('Room closed or expired')
            room=self.rooms[mid]
            if action=='search':
                with room.lock:
                    host=room.players[room.owner]
                    count=sum(p['admitted'] and (k==room.owner or self.now()-p['seen']<90)
                              for k,p in room.players.items())
                    return dict(match=mid,name=host['name'],count=count,capacity=room.capacity,
                                locked=room.started or count>=room.capacity)
            if action=='join' and data.get('key'):
                raise ValueError('Leave the current room first')
            result=room.call(data)
            if room.closed:
                del self.rooms[mid]
            return dict(result,match=mid)


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def reply(self, code, data, mime='application/json'):
        if not isinstance(data,bytes):
            data=json.dumps(data).encode()
        self.send_response(code)
        self.send_header('Content-Type',mime)
        self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Content-Security-Policy',"default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        self.end_headers()
        self.wfile.write(data)

    def local(self):
        return self.client_address[0]==LOCAL and self.headers.get('Host')==self.server.admin

    def allowed(self):
        return self.local() or (self.headers.get('Host')==self.server.lan
                                and self.connection.getsockname()[0]==self.server.lan.split(':')[0])

    def do_GET(self):
        if not self.allowed():
            return self.reply(403,{})
        if self.path in ('/','/app.js','/style.css'):
            name, mime = {'/':('index.html','text/html; charset=utf-8'),
                          '/app.js':('app.js','text/javascript'),'/style.css':('style.css','text/css')}[self.path]
            return self.reply(200,(HOME/name).read_bytes(),mime)
        self.reply(404,{})

    def do_POST(self):
        if (not self.allowed() or self.path!='/api' or self.headers.get('Origin')!='http://'+self.headers['Host']
                or self.headers.get_content_type()!='application/json'):
            return self.reply(403,{})
        try:
            length=int(self.headers.get('Content-Length',0))
            if not 0<length<=4096:
                raise ValueError('Invalid request size')
            data=json.loads(self.rfile.read(length))
            if not isinstance(data,dict):
                raise ValueError('Invalid request')
            self.reply(200,self.server.directory.call(data))
        except PermissionError as e:
            self.reply(403,dict(error=str(e)))
        except (ValueError,RecursionError) as e:
            self.reply(400,dict(error=str(e)[:100]))


class Server(ThreadingHTTPServer):
    request_queue_size=16

    def __init__(self, ip=LOCAL, port=8765):
        addr=IPv4Address(ip)
        if ip!=LOCAL and not any(addr in net for net in NETWORKS):
            raise ValueError('Use a private Wi-Fi IPv4 address')
        super().__init__((ip,port),Handler)
        self.admin=f'{LOCAL}:{self.server_port}'
        self.lan=f'{ip}:{self.server_port}'
        self.directory=Directory()


def guess():
    for ip in ('192.168.1.1','10.0.0.1'):
        try:
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
                s.connect((ip,9))
                candidate=s.getsockname()[0]
                if any(IPv4Address(candidate) in net for net in NETWORKS):
                    return candidate
        except OSError:
            pass
    return LOCAL


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--lan',nargs='?',const='auto',default=LOCAL,help='enable LAN with optional host IPv4')
    parser.add_argument('--port',type=int,default=8765)
    args=parser.parse_args()
    ip=guess() if args.lan=='auto' else args.lan
    with Server(LOCAL,args.port) as server:
        guest=None
        if ip!=LOCAL:
            guest=Server(ip,server.server_port)
            guest.directory=server.directory
            server.lan=guest.lan
            threading.Thread(target=guest.serve_forever,daemon=True).start()
        print('Host opens http://'+server.admin,flush=True)
        print('Players open http://'+server.lan,'(check this matches your Wi-Fi IP)',flush=True)
        if server.admin==server.lan:
            print('Same-device only. For LAN use --lan HOST_WIFI_IP',flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            if guest:
                guest.shutdown()
                guest.server_close()
