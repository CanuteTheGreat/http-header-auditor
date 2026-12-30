"""Shared CLI contract (docs/CLI-CONTRACT.md): exit codes, --json schema, --quiet, stderr for errors.

Reuses the local HTTPS fixture servers of test_http_header_auditor.py (a throwaway CA, a server on an
unprivileged port and ports 80/443, which the CI container may bind); the tool runs as a subprocess.
"""
import io
import json
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import contract_support as cs
import test_http_header_auditor as T

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import http_header_auditor as tool  # noqa: E402

SCHEMA = cs.load_schema(ROOT, "http-header-auditor")


def setUpModule():
    T.setUpModule()


def tearDownModule():
    T.tearDownModule()


def cli(*args):
    return cs.run_cli(T.TOOL, args, env={"SSL_CERT_FILE": T.CA})


def good():
    return "https://localhost:%d/good" % T.ALT_PORT


def bare():
    return "https://localhost:%d/bare" % T.ALT_PORT


UNREACHABLE = "https://127.0.0.1:1/"  # nothing listens there: connection refused, no real network


class TestExitCodes(unittest.TestCase):
    def test_clean_is_0(self):
        self.assertEqual(cli(good())[0], 0)

    def test_findings_is_1(self):
        self.assertEqual(cli(bare())[0], 1)

    def test_bad_args_is_2_with_message_on_stderr(self):
        for a in ((), ("--no-such-flag", good()), (good(), "--fail-on", "bogus"), (good(), "--fail-on-grade", "Z")):
            rc, out, err = cli(*a)
            self.assertEqual(rc, 2, a)
            self.assertEqual(out, "", a)
            self.assertIn("http-header-auditor: error:" if a else "usage:", err)

    def test_unreachable_target_keeps_documented_legacy_code_2(self):
        rc, out, err = cli(UNREACHABLE)
        self.assertEqual(rc, 2)
        self.assertIn("Could not fetch", out)
        self.assertEqual(err, "exit 2 (legacy: unreachable target)\n")

    def test_unexpected_error_is_3_on_stderr_not_a_traceback_exit_1(self):
        buf = io.StringIO()
        with mock.patch.object(tool, "_main", side_effect=RuntimeError("boom")), redirect_stderr(buf):
            self.assertEqual(tool.main([good()]), 3)
        self.assertIn("RuntimeError: boom", buf.getvalue())

    def test_unexpected_error_message_is_exact_and_argv_passes_through(self):
        err, out = io.StringIO(), io.StringIO()
        argv = [good(), "--json"]
        with mock.patch.object(tool, "_main", side_effect=RuntimeError("boom")) as m, \
                redirect_stderr(err), redirect_stdout(out):
            self.assertEqual(tool.main(argv), 3)
        m.assert_called_once_with(argv)
        self.assertEqual(err.getvalue().splitlines()[0].split(" (")[0],
                         "http-header-auditor: error: unexpected RuntimeError: boom")
        self.assertEqual(out.getvalue(), "")

    def test_selftest_crash_is_exit_3_with_one_error_line_and_no_traceback(self):
        rc, out, err = cs.run_cli(T.TOOL, [good()], env={"SSL_CERT_FILE": T.CA, "ERRANT_SELFTEST_CRASH": "1"})
        self.assertEqual((rc, out), (3, ""))
        self.assertEqual(len(err.splitlines()), 1, err)
        self.assertTrue(err.startswith("http-header-auditor: error: unexpected RuntimeError"), err)
        self.assertNotIn("Traceback", err)
        # the exact wording: the crash reason and the one-line "what to do"
        self.assertEqual(err.rstrip("\n"),
                         "http-header-auditor: error: unexpected RuntimeError: forced by ERRANT_SELFTEST_CRASH "
                         "(this is a bug in http-header-auditor, please report it at "
                         "https://errant.solutions/contact.html)")


class TestParserErrorWording(unittest.TestCase):
    """The shared ErrantParser.error() / ErrantFormatter wording, pinned exactly (mutation survivors)."""

    def error_line(self, message):
        parser = tool.ErrantParser(prog="http-header-auditor")
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as cm:
            parser.error(message)
        self.assertEqual(cm.exception.code, 2)
        return err.getvalue().rstrip("\n")

    def test_unrecognized_argument_names_the_first_one_and_the_help_hint(self):
        self.assertEqual(self.error_line("unrecognized arguments: --foo bar"),
                         "http-header-auditor: error: unexpected argument --foo (run `http-header-auditor --help`)")

    def test_option_without_a_value_gets_an_example_and_the_help_hint(self):
        self.assertEqual(self.error_line("argument --timeout/-t: expected one argument"),
                         "http-header-auditor: error: --timeout needs a value (for example "
                         "`http-header-auditor --timeout VALUE`; run `http-header-auditor --help`)")

    def test_invalid_number_names_the_value_and_the_option(self):
        self.assertEqual(self.error_line("argument --count/-c: invalid int value: 'abc'"),
                         "http-header-auditor: error: invalid value 'abc' for --count (expected a whole number)")

    def test_help_text_is_wrapped_at_the_given_width(self):
        fmt = tool.ErrantFormatter("http-header-auditor", width=40)
        text = "word " * 40
        lines = fmt._fill_text(text, 40, "  ").splitlines()
        self.assertGreater(len(lines), 3)
        self.assertTrue(all(len(ln) <= 40 for ln in lines), lines)


class TestJson(unittest.TestCase):
    def check(self, args, code):
        rc, out, err = cli(*args, "--json")
        self.assertEqual(rc, code, err)
        doc = json.loads(out)  # exactly one JSON document, nothing else on stdout
        self.assertEqual(cs.validate(doc, SCHEMA), [])
        self.assertEqual(doc["exit_code"], rc)
        self.assertEqual(doc["schema_version"], 1)
        self.assertEqual(doc["tool"], "http-header-auditor")
        self.assertEqual(doc["version"], tool.__version__)
        return doc

    def test_json_is_pretty_printed_with_two_space_indent(self):
        """--json output is indent=2 (kills mutant x__main__mutmut_249, indent=3)."""
        res = {"url": "u", "final_url": "u", "status_code": 200, "grade": "A", "score": 100, "checks": []}
        buf = io.StringIO()
        with mock.patch.object(tool, "audit_url", return_value=res), redirect_stdout(buf):
            self.assertEqual(tool.main(["--json", "u"]), 0)
        out = buf.getvalue()
        self.assertTrue(out.startswith('{\n  "schema_version": 1,\n  "tool": "http-header-auditor",\n'), out)
        self.assertIn('\n  "results": [\n    {\n      "url": "u",\n', out)

    def test_clean(self):
        doc = self.check((good(),), 0)
        self.assertEqual(doc["results"][0]["grade"], "A+")

    def test_findings(self):
        doc = self.check((bare(),), 1)
        self.assertTrue(any(c["status"] == "MISSING" for c in doc["results"][0]["checks"]))

    def test_unreachable_target_has_an_error_entry(self):
        doc = self.check((UNREACHABLE,), 2)
        self.assertIn("error", doc["results"][0])

    def test_several_urls_are_several_results(self):
        self.assertEqual(len(self.check((good(), bare()), 1)["results"]), 2)

    def test_usage_error_leaves_stdout_empty(self):
        rc, out, err = cli("--json")
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("usage:", err)
        self.assertIn("missing required argument", err)

    def test_schema_rejects_a_document_without_the_contract_keys(self):
        self.assertNotEqual(cs.validate({"results": []}, SCHEMA), [])
        good_doc = {"schema_version": 1, "tool": "http-header-auditor", "version": "1", "exit_code": 0, "results": []}
        self.assertEqual(cs.validate(good_doc, SCHEMA), [])
        self.assertNotEqual(cs.validate(dict(good_doc, exit_code=9), SCHEMA), [])


class TestQuiet(unittest.TestCase):
    def test_quiet_prints_nothing_but_keeps_exit_code(self):
        for url, code in ((good(), 0), (bare(), 1), (UNREACHABLE, 2)):
            for extra in ((), ("--json",)):
                for flag in ("--quiet", "-q"):
                    rc, out, err = cli(flag, url, *extra)
                    self.assertEqual((rc, out), (code, ""), (flag, extra, url))

    def test_without_quiet_the_report_is_printed(self):
        self.assertIn("A+", cli(good())[1])

    def test_report_marks_unknown_check_status(self):
        check = {"status": "UNKNOWN", "header": "X-Test", "detail": "unclassified"}
        buf = io.StringIO()
        with redirect_stdout(buf):
            tool.print_report([{"url": "u", "grade": "B", "score": 80, "checks": [check]}])
        self.assertIn("  [??] X-Test: unclassified", buf.getvalue().splitlines())

    def test_report_shows_signed_check_scores_only_when_nonzero(self):
        """print_report appends ' (+N)' / ' (-N)' for a check with a non-zero score and nothing for 0
        (kills mutant x_print_report__mutmut_59, which made the suffix never print)."""
        res = [{"url": "u", "final_url": "u", "status_code": 200, "grade": "B", "score": 80, "checks": [
            {"status": "OK", "header": "A", "detail": "d", "score": 10},
            {"status": "WEAK", "header": "B", "detail": "d", "score": -5},
            {"status": "INFO", "header": "C", "detail": "d", "score": 0}]}]
        buf = io.StringIO()
        with redirect_stdout(buf):
            tool.print_report(res)
        lines = buf.getvalue().splitlines()
        self.assertIn("  [OK]   A: d (+10)", lines)
        self.assertIn("  [WEAK] B: d (-5)", lines)
        self.assertIn("  [INFO] C: d", lines)


def weak_only():
    return "https://localhost:%d/referrer-unsafe" % T.ALT_PORT  # a WEAK check, nothing MISSING or FAIL


class TestFailOn(unittest.TestCase):
    """--fail-on high|medium|low|never; the old values missing|weak are aliases with the old exit codes
    (the expected codes were taken from the 2.0.0 tool run on the same servers)."""

    def codes(self, url, *extra):
        return cli(url, *extra)[0]

    def test_default_is_high(self):
        for url, code in ((good(), 0), (weak_only(), 0), (bare(), 1)):
            self.assertEqual(self.codes(url), code, url)
            self.assertEqual(self.codes(url, "--fail-on", "high"), code, url)

    def test_every_value_and_alias(self):
        table = {  # value: (good, weak-only, bare)
            "high": (0, 0, 1), "missing": (0, 0, 1),
            "medium": (0, 1, 1), "weak": (0, 1, 1), "low": (0, 1, 1),
            "never": (0, 0, 0),
        }
        for value, codes in table.items():
            got = (self.codes(good(), "--fail-on", value), self.codes(weak_only(), "--fail-on", value),
                   self.codes(bare(), "--fail-on", value))
            self.assertEqual(got, codes, value)

    def test_aliases_equal_their_canonical_value(self):
        for old, new in (("missing", "high"), ("weak", "medium")):
            for url in (good(), weak_only(), bare()):
                self.assertEqual(self.codes(url, "--fail-on", old), self.codes(url, "--fail-on", new), (old, url))

    def test_legacy_flags_keep_their_exit_code(self):
        self.assertEqual(self.codes(good(), "--fail-on-any-missing"), 0)
        self.assertEqual(self.codes(bare(), "--fail-on-any-missing"), 1)
        self.assertEqual(self.codes(bare(), "--fail-on", "never", "--fail-on-any-missing"), 1)
        self.assertEqual(self.codes(bare(), "--fail-on", "never", "--fail-on-missing-hsts"), 1)
        self.assertEqual(self.codes(weak_only(), "--fail-on", "never", "--fail-on-missing-hsts"), 0)
        self.assertEqual(self.codes(weak_only(), "--fail-on-grade", "A+"), 0)

    def test_unknown_value_suggests_and_exits_2(self):
        rc, out, err = cli(good(), "--fail-on", "mediu")
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("did you mean 'medium'", err)

    def test_abbreviation_is_an_error(self):
        rc, out, err = cli(good(), "--fail", "never")
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("unknown option --fail", err)
        self.assertIn("--fail-on", err)


class TestHelpAndTimeout(unittest.TestCase):
    def test_help_is_at_most_80_columns_even_on_a_wide_terminal(self):
        rc, out, err = cs.run_cli(T.TOOL, ["--help"], env={"COLUMNS": "200", "NO_COLOR": "1"})
        self.assertEqual(rc, 0)
        self.assertLessEqual(max(len(line) for line in out.splitlines()), 80)

    def test_help_hides_legacy_flags_but_documents_them(self):
        out = cs.run_cli(T.TOOL, ["--help"])[1]
        options, epilog = out.split("Examples:")[0], out.split("Examples:")[1]
        for flag in ("--fail-on-any-missing", "--fail-on-missing-hsts"):
            self.assertNotIn(flag, options)
            self.assertIn(flag, epilog)
        self.assertIn("--fail-on-grade GRADE", options)
        self.assertIn("--timeout SECONDS", options)

    def test_help_summary_and_exit_table(self):
        out = cs.run_cli(T.TOOL, ["--help"])[1]
        self.assertIn("\nAudit the security headers of live web sites", out)
        self.assertIn("Exit codes:\n  0  ", out)

    def test_no_arguments_prints_help_on_stderr_and_exits_2(self):
        rc, out, err = cli()
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("usage: http-header-auditor", err)

    def test_timeout_limits_a_slow_server_and_is_validated(self):
        import time
        t = time.time()
        rc, out, err = cli("https://localhost:%d/slow" % T.ALT_PORT, "--timeout", "0.5")
        self.assertEqual(rc, 2)
        self.assertIn("Could not fetch", out)
        self.assertLess(time.time() - t, 3.5)
        for bad in ("0", "-1", "abc", "nan", "inf"):
            rc, out, err = cli(good(), "--timeout", bad)
            self.assertEqual((rc, out), (2, ""), bad)
            self.assertIn("--timeout", err)
            # the message names the rule (pins the ArgumentTypeError text)
            self.assertIn("must be a number of seconds above 0, e.g. 10", err, bad)


if __name__ == "__main__":
    unittest.main()
