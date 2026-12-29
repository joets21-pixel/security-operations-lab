import json
import unittest
from pathlib import Path
from triage import process, triage, report, write_html
import tempfile

def t(kind="software_issue",message="Example",id="X-1"):
    return {"id":id,"kind":kind,"message":message}

class Tests(unittest.TestCase):
    def test_phishing_high(self):
        self.assertEqual(triage(t("suspected_phishing"))["priority"],"HIGH")
    def test_mfa_high(self):
        self.assertEqual(triage(t("unexpected_mfa"))["queue"],"Security")
    def test_lost_device_high(self):
        self.assertEqual(triage(t("lost_device"))["priority"],"HIGH")
    def test_wrong_category_escalation(self):
        self.assertEqual(triage(t(message="I got a phishing message"))["priority"],"HIGH")
    def test_unknown_category(self):
        self.assertEqual(triage(t("unknown"))["priority"],"REVIEW")
    def test_routine(self):
        self.assertEqual(triage(t("password_reset"))["priority"],"NORMAL")
    def test_no_automatic_action(self):
        self.assertFalse(triage(t())["automated_action"])
    def test_bad_input(self):
        with self.assertRaises(ValueError): triage({"id":"X"})
    def test_duplicate_id(self):
        with self.assertRaises(ValueError): process([t(),t()])
    def test_non_list(self):
        with self.assertRaises(ValueError): process({})
    def test_priority_order(self):
        rows=process([t(id="1"),t("suspected_phishing",id="2")])
        self.assertEqual(rows[0]["id"],"2")
    def test_fixture_summary(self):
        path=Path(__file__).resolve().parent/"tickets.json"
        r=report(process(json.loads(path.read_text())))
        self.assertEqual(r["total"],10)
        self.assertEqual(r["by_priority"],{"HIGH":6,"REVIEW":1,"NORMAL":3})
        self.assertEqual(r["automated_actions"],0)
    def test_html_escapes_id(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/"dashboard.html"
            write_html([triage(t(id="<script>"))],out)
            self.assertIn("&lt;script&gt;",out.read_text())
            self.assertNotIn("<script>",out.read_text())
if __name__=="__main__": unittest.main()
