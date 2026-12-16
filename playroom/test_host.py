import unittest
from host import Room


class LobbyTests(unittest.TestCase):
    def setUp(self):
        self.clock = 100
        self.r = Room(lambda:self.clock)
        self.h = self.r.owner
        self.host('create',name='Raj')

    def host(self,action,**data):
        return self.r.call(dict(key=self.h,action=action,**data),True)

    def join(self,name):
        return self.r.call(dict(action='join',name=name,invite=self.r.invite))['key']

    def add(self,name):
        key=self.join(name)
        self.host('approve',id=self.r.players[key]['id'])
        return key

    def test_waiting_and_approval(self):
        self.host('chat',text='private')
        k=self.join('Sky')
        self.assertEqual(self.r.call(dict(key=k,action='state')),dict(key=k,waiting=True))
        with self.assertRaises(PermissionError):
            self.r.call(dict(key=self.h,action='state'))
        self.host('approve',id=self.r.players[k]['id'])
        self.assertEqual([],self.r.call(dict(key=k,action='state'))['messages'])
        with self.assertRaises(ValueError):
            self.r.call(dict(key=k,action='start'))
        self.host('remove',id=self.r.players[k]['id'])
        with self.assertRaises(PermissionError):
            self.r.call(dict(key=k,action='state'))

    def test_invites_and_reconnect(self):
        old=self.r.invite
        k=self.add('Sky')
        self.host('rotate')
        with self.assertRaises(PermissionError):
            self.r.call(dict(action='join',name='Bob',invite=old))
        self.clock+=10
        self.assertFalse(self.host('state')['players'][1]['online'])
        self.assertTrue(self.r.call(dict(key=k,action='state'))['players'][1]['online'])
        self.clock+=91
        with self.assertRaises(PermissionError):
            self.r.call(dict(key=k,action='state'))

    def test_four_and_range(self):
        keys=[self.h]+[self.add(n) for n in ('One','Two','Three')]
        with self.assertRaises(ValueError):
            self.host('start')
        for k in keys:
            self.r.call(dict(key=k,action='ready',ready=True),True)
        self.host('start')
        with self.assertRaises(ValueError):
            self.join('Five')
        ids=[self.r.players[k]['id'] for k in keys]
        self.r.set_world(dict(zip(ids,[(0,0),(6,8),(10,1),(0,0)])),10,[ids[3]])
        self.host('chat',text='inside')
        self.r.call(dict(key=keys[3],action='chat',text='spectator'))
        self.r.set_world(dict.fromkeys(ids,(0,0)),10,[ids[3]])
        for k,expect in zip(keys,[['inside'],['inside'],[],['spectator']]):
            self.assertEqual([m['text'] for m in self.r.call(dict(action='state',key=k),True)['messages']],expect)
        self.assertFalse(self.host('reset')['started'])


if __name__=='__main__':
    unittest.main()
