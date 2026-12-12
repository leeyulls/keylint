import unittest
from keylint import audit_password

class TestKeyLint(unittest.TestCase):
    def test_entropy(self):
        r = audit_password("Abcdef1234!@#$%^")
        self.assertGreater(r["entropy_bits"], 90)

if __name__ == "__main__":
    unittest.main()
