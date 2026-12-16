'use strict';
const $ = id => document.getElementById(id);
const invite = location.hash.slice(1);
const storage = 'mycore-play-' + invite;
let key = sessionStorage.getItem(storage), admin, room, busy=false, poll;
function page(id) {
  for (const name of ['entry','waiting','lobby']) $(name).hidden = id!==name;
}
function action(label, fn) {
  const el=document.createElement('button');
  el.textContent=label; el.onclick=fn;
  return el;
}
function draw(r) {
  if (r.waiting) { page('waiting'); return; }
  page('lobby');
  const members=r.players.filter(p=>!p.waiting);
  const ready=members.length===4 && members.every(p=>p.online && p.ready);
  const me=members.find(p=>p.id===r.me);
  $('phase').textContent=r.started?'SESSION ACTIVE':'LOCAL LOBBY';
  $('count').textContent=members.length+' / 4 players';
  if (JSON.stringify(room?.players)!==JSON.stringify(r.players)) {
    $('players').replaceChildren();
    for (const p of r.players) {
      const row=document.createElement('div'), name=document.createElement('span'), status=document.createElement('em');
      row.className='player';
      name.textContent=p.name+(p.host?' · Host':'')+(p.id===r.me?' (you)':'');
      status.textContent=!p.online?'Away':p.waiting?'Wants to join':p.ready?'Ready':'In lobby';
      row.append(name,status);
      if(r.host && !p.host) {
        if(p.waiting) row.append(action('Accept',()=>call('approve',{id:p.id})));
        const remove=action(p.waiting?'Decline':'Remove',()=>{
          if(p.waiting || confirm('Remove '+p.name+'?')) call('remove',{id:p.id});
        });
        remove.className='secondary'; row.append(remove);
      }
      $('players').append(row);
    }
  }
  $('ready').hidden=r.started;
  $('ready').textContent=me.ready?'Cancel ready':'Ready up';
  $('start').hidden=!r.host;
  $('start').disabled=!r.started && !ready;
  $('start').textContent=r.started?'Back to lobby':'Start session';
  $('hint').textContent=r.started?'Room locked. Local chat is active.':ready?'All ready. The host can start.':'Four connected players must be ready to start.';
  $('invites').hidden=!r.host || r.started;
  if (r.host && room?.invite!==r.invite) {
    $('link').value='http://'+admin.lan+'/#'+r.invite;
    $('qr').src='/qr?'+Date.now();
    $('invites').open=members.length===1;
    $('exit').textContent='Close room';
  }
  $('channel').textContent=r.radius===null?'ROOM CHAT':'NEARBY CHAT';
  if (JSON.stringify(r.messages)!==JSON.stringify(room?.messages)) {
    const box=$('chat');
    box.replaceChildren();
    if(!r.messages.length) box.textContent='Say hello to your room.';
    for (const m of r.messages) {
      const line=document.createElement('p'), who=document.createElement('b');
      who.textContent=m.name+'  ';
      line.append(who,document.createTextNode(m.text));
      box.append(line);
    }
    box.scrollTop=box.scrollHeight;
  }
  if(r.started && !room?.started) window.dispatchEvent(new CustomEvent('mycore:start',{detail:{me:r.me,players:members}}));
}
async function call(action, args={}) {
  if (busy) {
    if(action!=='state') setTimeout(()=>call(action,args),150);
    return;
  }
  clearTimeout(poll); busy=true;
  try {
    const response=await fetch('/api',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({key,action,...args}),signal:AbortSignal.timeout(5000)});
    const r=await response.json();
    if(response.status===403 || r.left) {
      sessionStorage.removeItem(storage); key=null; room=null;
      page('entry'); $('login').hidden=true;
      $('title').textContent=r.error || 'You left the room';
      $('intro').textContent='Ask the host for a fresh invite.';
      $('net').textContent='Disconnected';
      $('alert').textContent='';
      return;
    }
    if (!response.ok) { $('alert').textContent=r.error; return; }
    if(action!=='state' || $('net').textContent==='Reconnecting') $('alert').textContent='';
    key=r.key; sessionStorage.setItem(storage,key);
    $('net').textContent='Connected';
    if(action==='chat' && $('text').value===args.text) $('text').value='';
    draw(r); room=r;
  } catch(e) {
    $('net').textContent='Reconnecting';
    $('alert').textContent='Check the host and Wi-Fi. Messages may need to be resent.';
  } finally {
    busy=false;
    if(key) poll=setTimeout(()=>call('state'),1100);
  }
}
$('login').onsubmit=e=>{
  e.preventDefault();
  call(admin?'create':'join',{name:$('name').value,invite,key:admin?.key});
};
$('send').onsubmit=e=>{e.preventDefault();call('chat',{text:$('text').value});};
$('ready').onclick=()=>call('ready',{ready:!room.players.find(p=>p.id===room.me).ready});
$('start').onclick=()=>call(room.started?'reset':'start');
$('rotate').onclick=()=>call('rotate');
$('link').onclick=()=>$('link').select();
for(const el of document.querySelectorAll('.leave')) el.onclick=()=>{
  if(!room?.host || confirm('End the room for everyone?')) call('leave');
};
(async()=>{
  page('entry');
  if(!invite && location.hostname==='127.0.0.1'){
    admin=await (await fetch('/host')).json();
    $('title').textContent='Host a room';
    $('join').textContent='Create room';
    $('intro').textContent='Invite three friends to this local session.';
    if(key && key!==admin.key)key=null;
  }
  $('login').hidden=!(invite || admin);
  if(key)call('state');
})();
