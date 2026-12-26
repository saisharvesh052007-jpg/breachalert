import unittest
from starter.core import load_fixture
class FixtureTests(unittest.TestCase):
    def test_fixture_is_available(self):
        self.assertTrue(load_fixture('fixtures/watched_emails.json'))
    def test_path_escape_rejected(self):
        with self.assertRaises(ValueError):
            load_fixture("../outside.txt")
