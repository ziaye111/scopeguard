from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scopeguard.cli import main
from scopeguard.policy import compare, lint, read_object

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"

class OfflinePolicyTests(unittest.TestCase):
    def setUp(self):
        self.base = read_object(EXAMPLES / "policy-baseline.json")
        self.regressed = read_object(EXAMPLES / "policy-regression.json")

    def test_comparison_uses_stable_ids_and_reports_regressions(self):
        result = compare(lint(self.base),lint(self.regressed))
        checks = {x["check"]:x["change"] for x in result["changes"]}
        self.assertEqual(checks,{"hsts":"regression","framing":"regression"})

    def test_report_does_not_include_header_values(self):
        fixture = dict(self.base,headers=dict(self.base["headers"],server="should-not-appear"))
        self.assertNotIn("should-not-appear",str(lint(fixture)))

    def test_report_only_is_not_enforcement(self):
        r = lint(dict(self.base,headers={"Content-Security-Policy-Report-Only":"default-src 'self'"}))
        self.assertEqual(r["checks"]["content_security_policy"]["outcome"],"missing")
        api = lint(dict(self.base,response="api",headers={}))
        self.assertEqual(api["checks"]["framing"]["outcome"],"not_applicable")

    def test_comparison_rejects_mismatched_route(self):
        with self.assertRaises(ValueError):
            compare(lint(self.base),lint(dict(self.base,route="checkout")))

    def test_cookie_and_duplicate_headers_are_rejected(self):
        with self.assertRaises(ValueError):
            lint(dict(self.base,headers={"Set-Cookie":"redact me"}))
        with self.assertRaises(ValueError):
            lint(dict(self.base,headers={"Referrer-Policy":"no-referrer","referrer-policy":"same-origin"}))

    def test_cli_is_offline_and_can_gate_on_regressions(self):
        with tempfile.TemporaryDirectory() as temp, patch("scopeguard.cli.scan") as scan:
            files=[]
            for name in ("policy-baseline.json","policy-regression.json"):
                with redirect_stdout(StringIO()) as output:
                    self.assertEqual(main(["policy",str(EXAMPLES / name),"--json"]),0)
                path=Path(temp) / name
                path.write_text(output.getvalue(),encoding="utf-8")
                files.append(str(path))
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()):
                code=main(["compare",*files,"--fail-on-regression"])
            self.assertEqual(code,1)
            self.assertIn("[regression] hsts",out.getvalue())
            scan.assert_not_called()
