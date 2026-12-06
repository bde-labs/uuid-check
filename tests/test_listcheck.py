import unittest

from uuid_check import core, listcheck

A1 = "c232ab00-9414-11ec-b3c8-9f6bdeced846"
A5 = "1ec9414c-232a-6b00-b3c8-9f6bdeced846"
A6 = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f"


def F(severity, code, message):
    return core.Finding(severity, code, message)


def run(lines, **kw):
    return listcheck.check_text("\n".join(lines) + "\n", **kw)


class ListTests(unittest.TestCase):
    def test_clean_v7_list(self):
        lines = ["# made-up UUIDv7 values", A6, "017f22e2-79b0-7cc4-98c4-dc0c0c07398f", "", "  017f22e2-79b1-7000-8000-000000000001\t"]
        values, findings = run(lines)
        self.assertEqual(len(values), 3)
        self.assertEqual(findings, [])
        values, findings = listcheck.check_text(A6 + "\r\n017f22e2-79b0-7cc4-98c4-dc0c0c07398f\r\n")
        self.assertEqual((len(values), findings), (2, []))

    def test_duplicates_are_errors(self):
        values, findings = run([A6, A6.upper(), "urn:uuid:" + A6])
        self.assertEqual(len(values), 3)
        self.assertEqual(findings, [
            F("info", "URN_FORM", "line 3: urn:uuid: prefix accepted"),
            F("error", "DUPLICATE", "line 2 repeats line 1"),
            F("error", "DUPLICATE", "line 3 repeats line 1"),
        ])

    def test_v7_step_back(self):
        values, findings = run([A6, "017f22e2-79b1-7000-8000-000000000001", "017f22e2-79b0-7cc4-98c4-dc0c0c07398f", "017f22e2-79b0-7cc3-98c4-dc0c0c07398e"])
        self.assertEqual(findings, [
            F("warning", "OUT_OF_ORDER", "line 3 sorts before line 2; the clock steps back 1 ms"),
            F("warning", "OUT_OF_ORDER", "line 4 sorts before line 3; the clock steps back 0 ms"),
        ])

    def test_v6_step_back(self):
        earlier = "1ec9414c-232a-6aff-b3c8-9f6bdeced846"
        much_earlier = "1ec9414b-232a-6b00-b3c8-9f6bdeced846"
        values, findings = run([A5, earlier, much_earlier])
        self.assertEqual(findings, [
            F("warning", "OUT_OF_ORDER", "line 2 sorts before line 1; the clock steps back 0.0001 ms"),
            F("warning", "OUT_OF_ORDER", "line 3 sorts before line 2; the clock steps back 26843.5455 ms"),
        ])
        self.assertEqual(run([earlier, A5])[1], [])

    def test_v1_text_order_info(self):
        later = "0232ab00-9415-11ec-b3c8-9f6bdeced846"
        info = F("info", "V1_TEXT_ORDER", "sorting these UUIDv1 values as text does not sort them by time (RFC 9562 Section 6.11)")
        self.assertEqual(run([A1, later])[1], [info])
        self.assertEqual(run([later, A1])[1], [info])
        self.assertEqual(run([A1, "c232ab01-9414-11ec-b3c8-9f6bdeced846"])[1], [])

    def test_mixed_and_bad_lines(self):
        values, findings = run([A1, A6, "not-a-uuid", "00000000-0000-0000-0000-000000000000", "c232ab00-9414-11ec-b3c8-9e6bdeced846"])
        self.assertEqual(len(values), 4)
        self.assertEqual(findings, [
            F("error", "BAD_CHARACTER", "line 3: expected a hex digit at offset 0"),
            F("info", "NIL", "line 4: the Nil UUID (all bits zero)"),
            F("warning", "MAC_NODE", "line 5: the node multicast bit is 0, so it may be a real MAC address (RFC 9562 Sections 6.10 and 8)"),
            F("warning", "MIXED_VERSIONS", "the list mixes NCS, v1, v7"),
        ])
        self.assertEqual(listcheck.check_text("# only a comment\n\n"), ([], [F("error", "EMPTY_LIST", "the file has no UUID lines")]))
        self.assertEqual(listcheck.check_text(""), ([], [F("error", "EMPTY_LIST", "the file has no UUID lines")]))
        values, findings = listcheck.check_text("abc\n")
        self.assertEqual((values, findings), ([], [F("error", "BAD_LENGTH", "line 1: expected 36 characters, got 3")]))

    def test_future_skew_in_list(self):
        values, findings = run([A6], now=1645557441)
        self.assertEqual(findings, [F("warning", "FUTURE_TIMESTAMP", "line 1: the time is more than 300 seconds after --now")])
        self.assertEqual(run([A6], now=1645557442)[1], [])
