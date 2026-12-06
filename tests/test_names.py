import hashlib
import unittest

from uuid_check import core, names

DNS = 0x6BA7B8109DAD11D180B400C04FD430C8


class NamesTests(unittest.TestCase):
    def test_namespaces(self):
        self.assertEqual(names.NAMESPACES, {
            "dns": DNS,
            "url": 0x6BA7B8119DAD11D180B400C04FD430C8,
            "oid": 0x6BA7B8129DAD11D180B400C04FD430C8,
            "x500": 0x6BA7B8149DAD11D180B400C04FD430C8,
        })

    def test_appendix_name_vectors(self):
        name = b"www.example.com"
        self.assertEqual(core.canonical(names.name_based(3, DNS, name)), "5df41881-3aed-3515-88a7-2f4a814cf09e")
        self.assertEqual(core.canonical(names.name_based(5, DNS, name)), "2ed6657d-e927-568b-95e1-2665a8aea6a2")
        self.assertEqual(core.canonical(names.name_based(8, DNS, name)), "5c146b14-3c52-8afd-938a-375d0df1fbf6")
        digest = hashlib.sha256(DNS.to_bytes(16, "big") + name).hexdigest()
        self.assertEqual(digest, "5c146b143c524afd938a375d0df1fbf6fe12a66b645f72f6158759387e51f3c8")
        self.assertEqual(core.canonical(names.name_based(5, DNS, "caf\u00e9".encode("utf-8"))), "5e2e2331-a683-5e18-b56d-666e31574b41")
        for bad_ns in (-1, 2**128):
            with self.assertRaises(ValueError):
                names.name_based(5, bad_ns, name)
        for bad in (0, 1, 2, 4, 6, 7, 9):
            with self.assertRaises(ValueError):
                names.name_based(bad, DNS, name)

    def test_erratum_7929_printed_fields(self):
        right = names.v8_from_fields(0x5C146B143C52, 0xAFD, 0x138A375D0DF1FBF6)
        self.assertEqual(core.canonical(right), "5c146b14-3c52-8afd-938a-375d0df1fbf6")
        printed = names.v8_from_fields(0x5C146B143C52, 0xAFD, 0x038A375D0DF1FBF6)
        self.assertEqual(core.canonical(printed), "5c146b14-3c52-8afd-838a-375d0df1fbf6")
        self.assertNotEqual(printed, right)
        b1 = names.v8_from_fields(0x2489E9AD2EE2, 0xE00, 0x0EC932D5F69181C0)
        self.assertEqual(core.canonical(b1), "2489e9ad-2ee2-8e00-8ec9-32d5f69181c0")
        for args in ((2**48, 0, 0), (0, 2**12, 0), (0, 0, 2**62), (-1, 0, 0)):
            with self.assertRaises(ValueError):
                names.v8_from_fields(*args)
