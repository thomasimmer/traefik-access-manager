import unittest
from iam.sessions import Sessions


class SessionTests(unittest.TestCase):
    def test_expiry_revocation_capacity(self):
        now = [100]
        sessions = Sessions(clock=lambda:now[0], capacity=1)
        user = {"ip":"8.8.8.8","expires":102}
        sid = sessions.issue(user)
        self.assertEqual(sessions.get(sid,"8.8.8.8"),user)
        with self.assertRaises(ValueError):
            sessions.issue(user)
        sessions.revoke(sid)
        self.assertIsNone(sessions.get(sid,"8.8.8.8"))
        sid = sessions.issue(user)
        now[0] = 102
        self.assertIsNone(sessions.get(sid,"8.8.8.8"))
