import io
import json
import os
import subprocess
import sys
import unittest

from uuid_check import cli

NOTE = "note: UUIDs MUST NOT be used as security capabilities (RFC 9562 Section 8).\n"


def run(argv, opener=open):
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(argv, out, err, opener)
    return code, out.getvalue(), err.getvalue()


class FakeFile(io.BytesIO):
    pass


def opener_for(data=None, error=None):
    def opener(path, mode):
        if error is not None:
            raise error
        return FakeFile(data)
    return opener


class CliTests(unittest.TestCase):
    def test_parse_transcript(self):
        code, out, err = run(["parse", "C232AB00-9414-11EC-B3C8-9F6BDECED846", "{zz}"])
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out, (
            "uuid: c232ab00-9414-11ec-b3c8-9f6bdeced846\n"
            "variant: RFC 9562\n"
            "version: 1\n"
            "time: 2022-02-22T19:22:22.0000000Z\n"
            "clock_seq: 13256\n"
            "node: 9f6bdeced846\n"
            "as_v6: 1ec9414c-232a-6b00-b3c8-9f6bdeced846\n"
            "\n"
            "uuid: invalid\n"
            "error BAD_CHARACTER: expected a hex digit at offset 1\n"
            "\n" + NOTE +
            "summary: 1 errors, 0 warnings, 0 infos\n"
        ))
        code, out, err = run(["parse", "5df41881-3aed-3515-88a7-2f4a814cf09e"])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, "uuid: 5df41881-3aed-3515-88a7-2f4a814cf09e\nvariant: RFC 9562\nversion: 3\n\nsummary: 0 errors, 0 warnings, 0 infos\n")

    def test_sample_transcripts(self):
        expected = {
            "samples/v7-clean.txt": (0, "count: 4\n" + NOTE + "summary: 0 errors, 0 warnings, 0 infos\n"),
            "samples/v7-backstep.txt": (1, (
                "count: 4\n"
                "error DUPLICATE: line 6 repeats line 2\n"
                "warning OUT_OF_ORDER: line 5 sorts before line 3; the clock steps back 1 ms\n"
                "warning OUT_OF_ORDER: line 6 sorts before line 5; the clock steps back 0 ms\n"
                + NOTE + "summary: 1 errors, 2 warnings, 0 infos\n")),
            "samples/v1-mixed-order.txt": (0, (
                "count: 3\n"
                "warning MAC_NODE: line 4: the node multicast bit is 0, so it may be a real MAC address (RFC 9562 Sections 6.10 and 8)\n"
                "info V1_TEXT_ORDER: sorting these UUIDv1 values as text does not sort them by time (RFC 9562 Section 6.11)\n"
                + NOTE + "summary: 0 errors, 1 warnings, 1 infos\n")),
            "samples/rfc-vectors.txt": (0, (
                "count: 7\n"
                "info CUSTOM_V8: line 13: version 8 fields are implementation-specific\n"
                "info CUSTOM_V8: line 15: version 8 fields are implementation-specific\n"
                "warning MIXED_VERSIONS: the list mixes v1, v3, v5, v6, v7, v8\n"
                + NOTE + "summary: 0 errors, 1 warnings, 2 infos\n")),
        }
        for path, (code, text) in expected.items():
            self.assertEqual(run(["list", path]), (code, text, ""), path)
        self.assertEqual(run(["list", "--strict", "samples/v1-mixed-order.txt"])[0], 1)
        self.assertEqual(run(["list", "--strict", "samples/v7-clean.txt"])[0], 0)

    def test_name_and_limits(self):
        code, out, err = run(["name", "--namespace", "dns", "--name", "www.example.com", "--version", "8", "--json"])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out), {
            "items": [{"uuid": "5c146b14-3c52-8afd-938a-375d0df1fbf6", "variant": "RFC 9562", "version": 8,
                       "findings": [{"severity": "info", "code": "CUSTOM_V8", "message": "version 8 fields are implementation-specific"}]}],
            "note": None, "summary": {"errors": 0, "warnings": 0, "infos": 1},
        })
        for version, uuid in (("3", "5df41881-3aed-3515-88a7-2f4a814cf09e"), ("5", "2ed6657d-e927-568b-95e1-2665a8aea6a2")):
            code, out, err = run(["name", "--namespace", "6BA7B810-9DAD-11D1-80B4-00C04FD430C8", "--name", "www.example.com", "--version", version])
            self.assertEqual((code, out.splitlines()[0], err), (0, "uuid: " + uuid, ""))
        self.assertEqual(run(["name", "--namespace", "dns", "--name", "www.example.com"])[1].splitlines()[0], "uuid: 2ed6657d-e927-568b-95e1-2665a8aea6a2")
        self.assertEqual(run(["limits"]), (0, (
            "v1_v6_end: 5236-03-31T21:21:00.6846975Z (RFC 9562 Section 6.1 prints 5623; Erratum 8288 corrects it to 5236)\n"
            "v7_end: 10889-08-02T05:31:50.655Z\n"), ""))
        code, out, err = run(["limits", "--json"])
        self.assertEqual(json.loads(out), {"v1_v6_end": "5236-03-31T21:21:00.6846975Z", "v7_end": "10889-08-02T05:31:50.655Z"})

    def test_json_reports(self):
        code, out, err = run(["parse", "--json", "--now", "1645557441", "017F22E2-79B0-7CC3-98C4-DC0C0C07398F"])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out), {
            "items": [{"uuid": "017f22e2-79b0-7cc3-98c4-dc0c0c07398f", "variant": "RFC 9562", "version": 7,
                       "time": "2022-02-22T19:22:22.000Z", "timestamp": 1645557742000,
                       "findings": [{"severity": "warning", "code": "FUTURE_TIMESTAMP", "message": "the time is more than 300 seconds after --now"}]}],
            "note": "UUIDs MUST NOT be used as security capabilities (RFC 9562 Section 8).",
            "summary": {"errors": 0, "warnings": 1, "infos": 0},
        })
        self.assertEqual(run(["parse", "--strict", "--now", "1645557441", "017F22E2-79B0-7CC3-98C4-DC0C0C07398F"])[0], 1)
        self.assertEqual(run(["parse", "--strict", "urn:uuid:017F22E2-79B0-7CC3-98C4-DC0C0C07398F"])[0], 0)
        self.assertEqual(run(["parse", "--max-skew-seconds", "0", "017F22E2-79B0-7CC3-98C4-DC0C0C07398F"])[1].count("FUTURE_TIMESTAMP"), 0)
        for argv in (["parse", "--json", "C232AB00-9414-11EC-B3C8-9F6BDECED846"], ["limits", "--json"], ["list", "--json", "samples/v1-mixed-order.txt"]):
            out = run(argv)[1]
            self.assertEqual(out, json.dumps(json.loads(out), sort_keys=True) + "\n", argv)
        self.assertEqual(run(["parse", "--now", "1645557741", "--max-skew-seconds", "0", "017F22E2-79B0-7CC3-98C4-DC0C0C07398F"])[1].count("FUTURE_TIMESTAMP"), 1)
        code, out, err = run(["parse", "--json", "abcd"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["items"], [{"uuid": None, "findings": [{"severity": "error", "code": "BAD_LENGTH", "message": "expected 36 characters, got 4"}]}])
        self.assertIsNone(json.loads(out)["note"])
        code, out, err = run(["list", "--json", "samples/v7-backstep.txt"])
        report = json.loads(out)
        self.assertEqual((code, report["count"], report["summary"]), (1, 4, {"errors": 1, "warnings": 2, "infos": 0}))
        self.assertEqual(report["findings"][0], {"severity": "error", "code": "DUPLICATE", "message": "line 6 repeats line 2"})
        self.assertEqual(report["note"], "UUIDs MUST NOT be used as security capabilities (RFC 9562 Section 8).")
        self.assertEqual(sorted(report), ["count", "findings", "note", "summary"])

    def test_usage_errors(self):
        cases = [
            [],
            ["bogus"],
            ["parse"],
            ["parse", "--now", "", "C232AB00-9414-11EC-B3C8-9F6BDECED846"],
            ["parse", "--now", "-1", "C232AB00-9414-11EC-B3C8-9F6BDECED846"],
            ["parse", "--now", "1234567890123", "C232AB00-9414-11EC-B3C8-9F6BDECED846"],
            ["parse", "--now", "1e9", "C232AB00-9414-11EC-B3C8-9F6BDECED846"],
            ["parse", "--now", "\u0661\u0662", "C232AB00-9414-11EC-B3C8-9F6BDECED846"],
            ["parse", "--max-skew-seconds", "31536001", "C232AB00-9414-11EC-B3C8-9F6BDECED846"],
            ["parse", "--max-skew-seconds", "123456789", "C232AB00-9414-11EC-B3C8-9F6BDECED846"],
            ["name", "--name", "x"],
            ["name", "--namespace", "dns"],
            ["name", "--namespace", "DNS", "--name", "x"],
            ["name", "--namespace", "not-a-uuid", "--name", "x"],
            ["name", "--namespace", "dns", "--name", "x", "--version", "4"],
            ["name", "--namespace", "dns", "--name", "\udcff"],
            ["name", "--namespace", "dns", "--name", "x" * 4097],
            ["list"],
            ["limits", "extra"],
            ["limits", "a\nb"],
            ["parse", "--json", "--bogus\nx", "C232AB00-9414-11EC-B3C8-9F6BDECED846"],
        ]
        for argv in cases:
            code, out, err = run(argv)
            self.assertEqual((code, out), (2, ""), argv)
            self.assertTrue(err.startswith("uuid-check: error: "), argv)
            self.assertEqual(err.count("\n"), 1, argv)
        self.assertEqual(run(["name", "--namespace", "dns", "--name", "x" * 4096])[0], 0)
        self.assertEqual(run(["parse", "--max-skew-seconds", "31536000", "--now", "999999999999", "C232AB00-9414-11EC-B3C8-9F6BDECED846"])[0], 0)
        self.assertEqual(run(["limits", "a\nb"])[2], "uuid-check: error: unrecognized arguments: a\\nb\n")

    def test_input_errors_table(self):
        cases = [
            (opener_for(error=FileNotFoundError(2, "missing")), "uuid-check: error: cannot read the input file\n"),
            (opener_for(error=IsADirectoryError(21, "dir")), "uuid-check: error: cannot read the input file\n"),
            (opener_for(error=PermissionError(13, "denied")), "uuid-check: error: cannot read the input file\n"),
            (opener_for(b"\xff\xfe\n"), "uuid-check: error: the input file is not UTF-8\n"),
            (opener_for(b"0" * 1048577), "uuid-check: error: the input file is larger than 1048576 bytes\n"),
        ]
        for opener, message in cases:
            self.assertEqual(run(["list", "x.txt"], opener), (2, "", message))
        ok = opener_for(b"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\r\n" * 2)
        code, out, err = run(["list", "x.txt"], ok)
        self.assertEqual((code, out.splitlines()[1], err), (1, "error DUPLICATE: line 2 repeats line 1", ""))
        self.assertEqual(run(["list", "x.txt"], opener_for(b""))[1].splitlines()[1], "error EMPTY_LIST: the file has no UUID lines")
        code, out, err = run(["list", "x.txt"], opener_for(b" " * 1048575 + b"\n"))
        self.assertEqual((code, out.splitlines()[1], err), (1, "error EMPTY_LIST: the file has no UUID lines", ""))
        code, out, err = run(["list", "--now", "1645557441", "x.txt"], opener_for(b"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\n"))
        self.assertEqual((code, out.splitlines()[1], err), (0, "warning FUTURE_TIMESTAMP: line 1: the time is more than 300 seconds after --now", ""))
        self.assertEqual(run(["list", "--strict", "--now", "1645557441", "x.txt"], opener_for(b"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\n"))[0], 1)

    def test_subprocess_module_entry(self):
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "uuid_check", "list", "samples/v7-backstep.txt"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, env=env, check=False,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("error DUPLICATE: line 6 repeats line 2\n", proc.stdout)
        self.assertEqual(proc.stderr, "")
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "uuid_check", "limits"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, env=env, check=False,
        )
        self.assertEqual((proc.returncode, proc.stdout.splitlines()[1]), (0, "v7_end: 10889-08-02T05:31:50.655Z"))
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "uuid_check.cli", "limits"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, env=env, check=False,
        )
        self.assertEqual((proc.returncode, proc.stdout.splitlines()[1], proc.stderr), (0, "v7_end: 10889-08-02T05:31:50.655Z", ""))
