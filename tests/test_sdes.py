import unittest
from sdes import sdes_encrypt_block, sdes_decrypt_block, generate_subkeys


class TestSDES(unittest.TestCase):
	def test_key_schedule(self):
		k1, k2 = generate_subkeys("1010000010")
		self.assertEqual(len(k1), 8)
		self.assertEqual(len(k2), 8)

	def test_encrypt_decrypt_block(self):
		key = "1010000010"
		pt = "10111101"
		ct = sdes_encrypt_block(pt, key)
		self.assertEqual(len(ct), 8)
		pt2 = sdes_decrypt_block(ct, key)
		self.assertEqual(pt2, pt)

	def test_cross_validation(self):
		# A端加密 -> B端解密
		key = "1110001110"
		pt = "00001111"
		ct = sdes_encrypt_block(pt, key)
		self.assertEqual(sdes_decrypt_block(ct, key), pt)


if __name__ == "__main__":
	unittest.main()
