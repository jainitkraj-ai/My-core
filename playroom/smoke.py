"""Optional standalone developer test. Requires Playwright and Chromium."""
import os
import threading
from host import Server
from playwright.sync_api import sync_playwright
with Server(port=0) as server, sync_playwright() as p:
 threading.Thread(target=server.serve_forever,daemon=True).start()
 b=p.chromium.launch(executable_path=os.environ.get('CHROMIUM'))
 pages=[b.new_page(viewport={'width':360,'height':760}) for i in range(8)]
 h=pages[0]
 errors=[]
 def wait(page,sel):
  page.locator(sel).wait_for(timeout=5000)
 for i,t in enumerate(pages):
  t.on('pageerror',lambda e:errors.append(str(e)))
  t.goto('http://'+server.admin)
  t.fill('#name',['Raj','Violet','Phoenix','Sky','Tam','Jay','Ram','Lee'][i])
  if not i:
   t.select_option('#limit','8')
   t.click('#create')
  else:
   t.fill('#code',h.locator('#roomID').inner_text()[-6:])
   t.click('#find')
   t.click('#join')
  if i: h.get_by_text('Accept',exact=True).click(timeout=5000)
  wait(t,'#ready')
  t.click('#ready')
  print(i,'OK',flush=True)
 assert h.locator('#count').inner_text()=='8 / 8 players'
 h.click('#start',timeout=6000)
 t.fill('#text','hi <world>')
 t.click('#send button')
 h.get_by_text('hi <world>').wait_for(timeout=6000)
 t.reload()
 wait(t,'#send')
 for x in pages:
  assert x.evaluate('document.body.scrollWidth<=innerWidth')
 print('8 players started, chat + reload passed',errors)
 assert not errors
 server.shutdown()
 b.close()
