import unittest
from ipaddress import ip_network

from reference_mapping import destination_port, firewall_verdict, source_fields


class ReferenceMappingTests(unittest.TestCase):
    def test_destination_port_preserves_one_whole_value(self):
        for raw, expected in [(0, 0), (502, 502), ("00502", 502), (502.0, 502), ("65535", 65535)]:
            with self.subTest(raw=raw):
                self.assertEqual(destination_port(raw), expected)
                self.assertIs(type(destination_port(raw)), int)
        for raw in (None, False, True, "", -1, 65536, "65536", "9" * 5000, "５０２",
                    502.9, "502.9", float("nan"), float("inf"), [], [502], [501, 503], [502, 503], {}):
            with self.subTest(raw=raw):
                self.assertIsNone(destination_port(raw))

    def test_well_known_nat64_uses_embedded_scope_and_retains_ipv6(self):
        ranges = [
            (ip_network("64:ff9b::/96"), True),
            (ip_network("192.0.0.9/32"), True),
            (ip_network("192.0.0.0/24"), False),
            (ip_network("192.0.2.0/24"), False),
            (ip_network("10.0.0.0/8"), False),
        ]
        for embedded, expected in [
            ("10.0.0.1", "nonpublic"), ("192.0.2.1", "nonpublic"),
            ("224.0.0.1", "nonpublic"), ("192.0.0.9", "public"), ("8.8.8.8", "public"),
        ]:
            with self.subTest(embedded=embedded):
                address, scope = source_fields("64:ff9b::" + embedded, ranges)
                self.assertTrue(address.startswith("64:ff9b::"))
                self.assertEqual(scope, expected)
        self.assertEqual(source_fields("::ffff:10.0.0.1", ranges), ("10.0.0.1", "nonpublic"))

    def test_verdict_is_resolved_before_indexing(self):
        for action, flag, expected in [
            ("accept", None, "allow"), ("ACCEPT", None, "allow"), ("accept", "invalid", "unknown"),
            ("allow", "", "unknown"), ("allow", True, "deny"), ("deny", False, "deny"),
            (None, None, "unknown"), (None, False, "allow"), (None, "0", "allow"),
            ("unrecognized", False, "unknown"), (2, "false", "allow"),
        ]:
            with self.subTest(action=action, flag=flag):
                self.assertEqual(firewall_verdict(action, flag), expected)


if __name__ == "__main__":
    unittest.main()
