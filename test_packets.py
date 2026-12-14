import struct
import unittest

from packetcheck import classify


class PacketTest(unittest.TestCase):
    def frame(self, proto, port, extra=b"", ihl=5):
        h = bytearray(ihl * 4)
        h[0] = 0x40 + ihl
        h[9] = proto
        return h + struct.pack("!HHI", 2001, port, 0) + extra

    def test_wireguard(self):
        for kind, name in [(1, "init"), (2, "response"), (3, "cookie"), (4, "data")]:
            p = self.frame(17, 51820, struct.pack("<I", kind), ihl=6)
            self.assertEqual(classify(p), name)
        self.assertIsNone(classify(self.frame(17, 51820, b"\0\0\0\4")))

    def test_fragments_and_short_reads(self):
        p = self.frame(17, 53)
        self.assertEqual(classify(p), "dns")
        for size in range(len(p)):
            self.assertIsNone(classify(p[:size]))
        p[7] = 1
        self.assertIsNone(classify(p))

    def test_flags(self):
        p = self.frame(6, 8080, bytes(12))
        for flag, name in [(2, "syn"), (18, "synack"), (4, "rst"), (16, "tcp")]:
            p[33] = flag
            self.assertEqual(classify(p), name)
