import unittest
from host import Room, Directory, SIZES


class LobbyTests(unittest.TestCase):
    def setUp(self):
        self.clock = 100
        self.r = Room(lambda:self.clock)
        self.h = self.r.owner
        self.host('create',name='Raj')

    def host(self,action,**data):
        return self.r.call(dict(key=self.h,action=action,**data))

    def join(self,name):
        return self.r.call(dict(action='join',name=name))['key']

    def add(self,name):
        key=self.join(name)
        self.host('approve',id=self.r.players[key]['id'])
        return key

    def test_waiting_and_approval(self):
        self.host('chat',text='private')
        k=self.join('Sky')
        self.assertEqual(self.r.call(dict(key=k,action='state')),dict(key=k,waiting=True))
        self.host('approve',id=self.r.players[k]['id'])
        self.assertEqual([],self.r.call(dict(key=k,action='state'))['messages'])
        with self.assertRaises(ValueError):
            self.r.call(dict(key=k,action='start'))
        self.host('remove',id=self.r.players[k]['id'])
        with self.assertRaises(PermissionError):
            self.r.call(dict(key=k,action='state'))

    def test_reconnect(self):
        k=self.add('Sky')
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
            self.r.call(dict(key=k,action='ready',ready=True))
        self.host('start')
        with self.assertRaises(ValueError):
            self.join('Five')
        ids=[self.r.players[k]['id'] for k in keys]
        self.r.set_world(dict(zip(ids,[(0,0),(6,8),(10,1),(0,0)])),10,[ids[3]])
        self.host('chat',text='inside')
        self.r.call(dict(key=keys[3],action='chat',text='spectator'))
        self.r.set_world(dict.fromkeys(ids,(0,0)),10,[ids[3]])
        for k,expect in zip(keys,[['inside'],['inside'],[],['spectator']]):
            self.assertEqual([m['text'] for m in self.r.call(dict(action='state',key=k))['messages']],expect)
        self.assertFalse(self.host('reset')['started'])


class DirectoryTests(unittest.TestCase):
    def test_search_and_isolation(self):
        d=Directory()
        a,b=[d.call(dict(action='create',name=n)) for n in ('Alpha','Bravo')]
        self.assertNotEqual(a['match'],b['match'])
        self.assertRegex(a['match'],r'^[1-9][0-9]{5}$')
        public=d.call(dict(action='search',match=b['match']))
        self.assertEqual(public,dict(match=b['match'],name='Bravo',count=1,capacity=8,locked=False))
        with self.assertRaises(PermissionError):
            d.call(dict(action='state',key=a['key'],match=b['match']))
        d.call(dict(action='leave',match=a['match'],key=a['key']))
        with self.assertRaises(ValueError):
            d.call(dict(action='search',match=a['match']))
        with self.assertRaises(ValueError):
            d.call(dict(action='create',capacity=100,name='X'))

    def test_limits(self):
        for size in SIZES:
            with self.subTest(limit=size):
                d=Directory()
                host=d.call(dict(action='create',capacity=size,name='Raj'))
                mid=host['match']
                def request(action,key=host['key'],**args):
                    return d.call(dict(action=action,match=mid,key=key,**args))
                request('ready',ready=True)
                for i in range(1,size):
                    new=request('join',None,name=str(i))
                    player=request('state')['players'][-1]
                    request('approve',id=player['id'])
                    request('ready',new['key'],ready=True)
                    if i==4:
                        with self.assertRaises(ValueError):
                            request('start')
                self.assertTrue(request('search')['locked'])
                with self.assertRaises(ValueError):
                    request('join',None,name='extra')
                self.assertTrue(request('start')['started'])

if __name__=='__main__':
    unittest.main()
