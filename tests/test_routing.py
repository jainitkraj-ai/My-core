import tempfile
import unittest
from pathlib import Path
from mycore.routing import Route, Queue, select_route

class RoutingTests(unittest.TestCase):
    def test_no_silent_fallback(self):
        routes = [Route("internet", True, True, public_internet=True),
                  Route("sms", True, True, sms=True),
                  Route("local", True, True, local_only=True),
                  Route("bsnl", False, True)]
        self.assertIsNone(select_route(routes))
        self.assertEqual(select_route(routes, remote=False).name, "local")

    def test_authorized_remote(self):
        route = Route("private cellular", True, True)
        self.assertEqual(select_route([route]), route)

    def test_unreachable(self):
        self.assertIsNone(select_route([Route("private cellular", True, False)]))

    def test_queue_persists(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "queue.db"
            q = Queue(path)
            ident = q.enqueue("recipient", "object")
            q.close()
            q = Queue(path)
            self.assertEqual(q.pending(), [(ident, "recipient", "object")])
            q.close()

if __name__ == "__main__":
    unittest.main()
