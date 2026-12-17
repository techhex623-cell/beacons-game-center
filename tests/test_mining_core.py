import unittest

from scripts.mining_core import MiningJob, build_block_header, target_from_bits


class MiningCoreTests(unittest.TestCase):
    def test_genesis_bits_target(self):
        target = target_from_bits("1d00ffff")
        self.assertEqual(target, 0x00000000FFFF0000000000000000000000000000000000000000000000000000)

    def test_block_header_shape_and_endianness(self):
        job = MiningJob(
            job_id="job",
            prev_hash="00" * 32,
            coinbase1="01000000",
            coinbase2="00000000",
            merkle_branches=(),
            version="20000000",
            bits="1d00ffff",
            ntime="12345678",
        )
        header = build_block_header(job, "01020304", "05060708", 0x12345678)
        self.assertEqual(len(header), 80)
        self.assertEqual(header[4:36], bytes(32))
        self.assertEqual(header[68:72], bytes.fromhex("78563412"))
        self.assertEqual(header[76:80], bytes.fromhex("78563412"))


if __name__ == "__main__":
    unittest.main()
