import os,sys,tempfile,subprocess as sp,socket,time,secrets,hashlib
from pathlib import Path
from client_cli import build_router,compute_streaming_file_identity
from mycore.brain import ProjectDNA
root=Path.cwd(); host='127.0.0.1';py=sys.executable
os.environ['MYCORE_PAIRING_KEY']=key=secrets.token_urlsafe(24)
with socket.socket() as probe:
 probe.bind((host,0));port=probe.getsockname()[1]
def start():
 global srv
 srv=sp.Popen([py,root/'receiver.py','--bind',host,'--port',str(port),'--out','inbox'],stdout=sp.DEVNULL)
 for _ in range(100):
  try:
   socket.create_connection((host,port),.2).close();return
  except OSError: time.sleep(.03)
 raise Exception('startup failed')
def stop():
 if srv.poll() is None:srv.terminate();srv.wait()
def make(name,n):
 p=Path(name);p.write_bytes(os.urandom(n));return p
def send(p):
 q=sp.run([py,root/'client_cli.py','--host',host,'--port',str(port),'--dtn-db','q.db','send-file',p],capture_output=True,text=True,timeout=60)
 print(q.stderr[-300:],q.stdout.splitlines()[-1:], [x for x in q.stdout.splitlines() if 'Resume' in x]);q.check_returncode()
def check(p,mid=None):
 mid=mid if mid!=None else compute_streaming_file_identity(p)[0]
 got=ProjectDNA('inbox/dna_vault').read_decrypted_file(mid.hex()+'.bin')
 assert got==p.read_bytes()
 print('MATCH',p,len(got),hashlib.sha256(got).hexdigest()[:16])
def router():return build_router(key,host,port,'q.db')
with tempfile.TemporaryDirectory() as tmp:
 os.chdir(tmp)
 try:
  start()
  for n in [0,65508,65509,1048576]:
   p=make(str(n)+'.bin',n);send(p);check(p)
  p=make('java.bin',262144)
  print(sp.check_output(['java','-cp',root/'build/live','org.mycore.inspector.MyCoreSyncService',str(port)],text=True,timeout=20));check(p,bytes(16))
  p=make('resume.bin',350000);mid,sha,n=compute_streaming_file_identity(p);r=router()
  for off in [0,65508]:print('partial',r.dispatch_or_queue(mid,off,n,p.read_bytes()[off:off+65508]))
  r.store.close();stop();start();send(p);check(p)
  stop();p=make('queued.bin',600000);send(p);r=router()
  print('queued rows',r.store.conn.execute('select count(*) from dtn_bundles').fetchone());start()
  print('flushed',r.flush_dtn(r.routes[0]),'remaining',len(r.store.pending()));check(p);r.store.close()
 finally:stop()
