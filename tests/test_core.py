import unittest

from uuid_check import core

A1 = "C232AB00-9414-11EC-B3C8-9F6BDECED846"
A5 = "1EC9414C-232A-6B00-B3C8-9F6BDECED846"
A6 = "017F22E2-79B0-7CC3-98C4-DC0C0C07398F"
B1 = "2489E9AD-2EE2-8E00-8EC9-32D5F69181C0"
NIL = "00000000-0000-0000-0000-000000000000"
MAX = "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"


def value(text):
    v, findings = core.parse_text(text)
    assert v is not None, findings
    return v


def codes(findings):
    return [(f.severity, f.code) for f in findings]


class CoreTests(unittest.TestCase):
    def test_accepted_forms(self):
        lower = A1.lower()
        mixed = "c232AB00-9414-11ec-B3C8-9f6bdeced846"
        for text, expect in [
            (A1, []),
            (lower, []),
            (mixed, []),
            ("urn:uuid:" + lower, [("info", "URN_FORM")]),
            ("URN:UUID:" + A1, [("info", "URN_FORM")]),
            ("{" + A1 + "}", [("info", "BRACE_FORM")]),
        ]:
            v, findings = core.parse_text(text)
            self.assertEqual(v, 0xC232AB00941411ECB3C89F6BDECED846, text)
            self.assertEqual(codes(findings), expect, text)
        self.assertEqual(core.canonical(value(A1)), lower)

    def test_rejected_forms(self):
        cases = [
            ("", "BAD_LENGTH", "expected 36 characters, got 0"),
            ("C232AB00941411ECB3C89F6BDECED846", "BAD_CHARACTER", "expected a dash at offset 8"),
            ("C232AB00-9414-11EC-B3C8-9F6BDECED84", "BAD_LENGTH", "expected 36 characters, got 35"),
            ("C232AB00-9414-11EC-B3C8-9F6BDECED8466", "BAD_LENGTH", "expected 36 characters, got 37"),
            ("G232AB00-9414-11EC-B3C8-9F6BDECED846", "BAD_CHARACTER", "expected a hex digit at offset 0"),
            ("C232AB00-9414-11EC-B3C8-9F6BDECED84\u0661", "BAD_CHARACTER", "expected a hex digit at offset 35"),
            ("urn:uuid:C232AB00-9414-11EC-B3C8-9F6BDECED84Z", "BAD_CHARACTER", "expected a hex digit at offset 44"),
            ("{C232AB00-9414-11EC-B3C8-9F6BDECED846", "BAD_BRACES", "an opening brace needs a closing brace at the end"),
            ("{", "BAD_BRACES", "an opening brace needs a closing brace at the end"),
            ("{C232AB00-9414-11EC-B3C8-9F6BDECED846 }", "BAD_LENGTH", "expected 36 characters, got 37"),
            (" " + A1, "BAD_CHARACTER", "expected a hex digit at offset 0"),
            ("urn:uuid:{" + A1 + "}", "BAD_CHARACTER", "expected a hex digit at offset 9"),
            ("C232AB00-9414-11EC-B3C8-9F6BDECED846" + "0" * 29, "TOO_LONG", "the text is longer than 64 characters"),
        ]
        for text, code, message in cases:
            v, findings = core.parse_text(text)
            self.assertIsNone(v, text)
            self.assertEqual(findings, [core.Finding("error", code, message)], text)
        v, findings = core.parse_text("0" * 28 + A1)
        self.assertIsNone(v)
        self.assertEqual(findings[0].code, "BAD_CHARACTER")

    def test_variants_and_versions(self):
        self.assertEqual(core.variant_name(value(NIL)), "NCS")
        self.assertEqual(core.variant_name(value(MAX)), "future")
        self.assertEqual(core.variant_name(value("00000000-0000-0000-7fff-000000000000")), "NCS")
        self.assertEqual(core.variant_name(value("00000000-0000-0000-8000-000000000000")), "RFC 9562")
        self.assertEqual(core.variant_name(value("00000000-0000-0000-bfff-000000000000")), "RFC 9562")
        self.assertEqual(core.variant_name(value("00000000-0000-0000-c000-000000000000")), "Microsoft")
        self.assertEqual(core.variant_name(value("00000000-0000-0000-dfff-000000000000")), "Microsoft")
        self.assertEqual(core.variant_name(value("00000000-0000-0000-e000-000000000000")), "future")
        for text, version in [(A1, 1), (A5, 6), (A6, 7), (B1, 8)]:
            self.assertEqual(core.version_of(value(text)), version)
        info, findings = core.describe(value(NIL))
        self.assertEqual(info, {"uuid": NIL, "variant": "NCS"})
        self.assertEqual(codes(findings), [("info", "NIL")])
        info, findings = core.describe(value(MAX))
        self.assertEqual(info, {"uuid": MAX.lower(), "variant": "future"})
        self.assertEqual(codes(findings), [("info", "MAX")])
        info, findings = core.describe(value("00000000-0000-4000-c000-000000000000"))
        self.assertEqual(info, {"uuid": "00000000-0000-4000-c000-000000000000", "variant": "Microsoft"})
        self.assertEqual(findings, [core.Finding("info", "OTHER_VARIANT", "the Microsoft variant is not decoded")])
        for text, name in (("00000000-0000-0000-7fff-000000000001", "NCS"), ("ffffffff-ffff-ffff-efff-ffffffffffff", "future")):
            self.assertEqual(core.describe(value(text)), ({"uuid": text, "variant": name}, [core.Finding("info", "OTHER_VARIANT", "the %s variant is not decoded" % name)]))
        for nibble in "09abcdef":
            text = "00000000-0000-%s000-8000-000000000000" % nibble
            info, findings = core.describe(value(text))
            self.assertEqual(info["version"], int(nibble, 16))
            self.assertEqual(findings, [core.Finding("warning", "UNKNOWN_VERSION", "version %d is not defined by RFC 9562" % int(nibble, 16))])
        info, findings = core.describe(value("00000000-0000-2000-8000-000000000000"))
        self.assertEqual(codes(findings), [("info", "DCE_NOT_DECODED")])
        self.assertNotIn("time", info)
        info, findings = core.describe(value(B1))
        self.assertEqual(findings, [core.Finding("info", "CUSTOM_V8", "version 8 fields are implementation-specific")])
        self.assertNotIn("time", info)
        info, findings = core.describe(value("2ed6657d-e927-568b-95e1-2665a8aea6a2"))
        self.assertEqual((info["version"], findings), (5, []))
        self.assertNotIn("time", info)

    def test_appendix_a_time_vectors(self):
        info, findings = core.describe(value(A1))
        self.assertEqual(findings, [])
        self.assertEqual(info, {
            "uuid": A1.lower(), "variant": "RFC 9562", "version": 1,
            "time": "2022-02-22T19:22:22.0000000Z", "timestamp": 138648505420000000,
            "clock_seq": 0x33C8, "node": "9f6bdeced846", "as_v6": A5.lower(),
        })
        info, findings = core.describe(value(A5))
        self.assertEqual(findings, [])
        self.assertEqual(info, {
            "uuid": A5.lower(), "variant": "RFC 9562", "version": 6,
            "time": "2022-02-22T19:22:22.0000000Z", "timestamp": 0x1EC9414C232AB00,
            "clock_seq": 0x33C8, "node": "9f6bdeced846", "as_v1": A1.lower(),
        })
        info, findings = core.describe(value(A6))
        self.assertEqual(findings, [])
        self.assertEqual(info, {
            "uuid": A6.lower(), "variant": "RFC 9562", "version": 7,
            "time": "2022-02-22T19:22:22.000Z", "timestamp": 1645557742000,
        })
        self.assertEqual(core.gregorian_ticks(value(A1)), 138648505420000000)
        self.assertEqual(core.gregorian_ticks(value(A6)), None)
        self.assertEqual(core.unix_ms(value(A6)), 1645557742000)
        self.assertEqual(core.unix_ms(value(A1)), None)
        self.assertEqual(1645557742000000000 // 100 + core.GREGORIAN_OFFSET, 138648505420000000)

    def test_v1_v6_conversion(self):
        self.assertEqual(core.v1_to_v6(value(A1)), value(A5))
        self.assertEqual(core.v6_to_v1(value(A5)), value(A1))
        made_up = "0232ab00-9415-11ec-b3c8-9e6bdeced846"
        self.assertEqual(core.v6_to_v1(core.v1_to_v6(value(made_up))), value(made_up))
        with self.assertRaises(ValueError):
            core.v1_to_v6(value(A5))
        with self.assertRaises(ValueError):
            core.v6_to_v1(value(A1))
        with self.assertRaises(ValueError):
            core.v1_to_v6(value(A6))

    def test_erratum_8288_limits(self):
        self.assertEqual(core.LIMIT_60, 2**60 - 1)
        self.assertEqual(core.LIMIT_48, 2**48 - 1)
        end60 = core.format_ticks(core.LIMIT_60)
        self.assertEqual(end60, "5236-03-31T21:21:00.6846975Z")
        self.assertTrue(end60.startswith("5236-03-31T21:21:00.684697"))
        self.assertEqual(core.format_unix_ms(core.LIMIT_48), "10889-08-02T05:31:50.655Z")
        self.assertEqual(core.format_ticks(0), "1582-10-15T00:00:00.0000000Z")
        self.assertEqual(core.format_ticks(core.GREGORIAN_OFFSET), "1970-01-01T00:00:00.0000000Z")
        self.assertEqual(core.format_unix_ms(0), "1970-01-01T00:00:00.000Z")
        self.assertEqual(core.format_unix_ms(951782400000), "2000-02-29T00:00:00.000Z")
        self.assertEqual(core.format_unix_ms(253402300799999), "9999-12-31T23:59:59.999Z")
        self.assertEqual(core.format_unix_ms(253402300800000), "10000-01-01T00:00:00.000Z")

    def test_mac_node_and_future_time(self):
        info, findings = core.describe(value("c232ab00-9414-11ec-b3c8-9e6bdeced846"))
        self.assertEqual(findings, [core.Finding("warning", "MAC_NODE", "the node multicast bit is 0, so it may be a real MAC address (RFC 9562 Sections 6.10 and 8)")])
        info, findings = core.describe(value("1ec9414c-232a-6b00-b3c8-001122334455"))
        self.assertEqual(codes(findings), [("warning", "MAC_NODE")])
        self.assertEqual(core.describe(value(A1))[1], [])
        future = core.Finding("warning", "FUTURE_TIMESTAMP", "the time is more than 300 seconds after --now")
        for text in (A1, A5, A6):
            self.assertEqual(core.describe(value(text), now=1645557442)[1], [], text)
            self.assertEqual(core.describe(value(text), now=1645557441)[1], [future], text)
            self.assertEqual(core.describe(value(text), now=1645557741, max_skew=0)[1], [core.Finding("warning", "FUTURE_TIMESTAMP", "the time is more than 0 seconds after --now")], text)
            self.assertEqual(core.describe(value(text), now=1645557742, max_skew=0)[1], [], text)
        self.assertEqual(core.describe(value(B1), now=0)[1], [core.Finding("info", "CUSTOM_V8", "version 8 fields are implementation-specific")])
        self.assertTrue(core.is_time_based(value(A1)))
        self.assertTrue(core.is_time_based(value(A6)))
        self.assertFalse(core.is_time_based(value(B1)))
        self.assertFalse(core.is_time_based(value(NIL)))
