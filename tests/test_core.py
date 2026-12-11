import sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from main import inspect
class PolicyShieldTests(unittest.TestCase):
 def test_redacts_email_and_secret(self):
  r=inspect("mail a@example.com password=hunter2"); self.assertEqual(r["decision"],"redact"); self.assertNotIn("hunter2",r["text"])
 def test_blocks_card_like_sequence(self): self.assertEqual(inspect("card 4111 1111 1111 1111")["decision"],"block")
 def test_clean_text_allowed(self): self.assertEqual(inspect("hello")["decision"],"allow")
