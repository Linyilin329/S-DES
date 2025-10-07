from __future__ import annotations

from typing import List, Tuple, Iterable, Dict

# 教学版 S-DES 参数
P10: Tuple[int, ...] = (3, 5, 2, 7, 4, 10, 1, 9, 8, 6)
P8: Tuple[int, ...] = (6, 3, 7, 4, 8, 5, 10, 9)
LS1: Tuple[int, ...] = (2, 3, 4, 5, 1)
LS2: Tuple[int, ...] = (3, 4, 5, 1, 2)
IP: Tuple[int, ...] = (2, 6, 3, 1, 4, 8, 5, 7)
IP_INV: Tuple[int, ...] = (4, 1, 3, 5, 7, 2, 8, 6)
EP: Tuple[int, ...] = (4, 1, 2, 3, 2, 3, 4, 1)
P4: Tuple[int, ...] = (2, 4, 3, 1)
S1: List[List[int]] = [
	[1, 0, 3, 2],
	[3, 2, 1, 0],
	[0, 2, 1, 3],
	[3, 1, 0, 2],
]
S2: List[List[int]] = [
	[0, 1, 2, 3],
	[2, 3, 1, 0],
	[3, 0, 1, 2],
	[2, 1, 0, 3],
]


def _validate_bits(bits: str, size: int) -> None:
	if len(bits) != size or any(c not in "01" for c in bits):
		raise ValueError(f"需要 {size} 位二进制串，如 0/1 组成的字符串")


def permute_bits(bits: str, table: Tuple[int, ...]) -> str:
	"""按照置换表(1-based)重排位串。"""
	return "".join(bits[i - 1] for i in table)


def left_shift(bits: str, count: int) -> str:
	count %= len(bits)
	return bits[count:] + bits[:count]


def _split_in_half(bits: str) -> Tuple[str, str]:
	mid = len(bits) // 2
	return bits[:mid], bits[mid:]


def _xor(a: str, b: str) -> str:
	return "".join("1" if x != y else "0" for x, y in zip(a, b))


def _sbox_sub(bits: str, box: List[List[int]]) -> str:
	row = int(bits[0] + bits[3], 2)
	col = int(bits[1:3], 2)
	val = box[row][col]
	return format(val, "02b")


def generate_subkeys(key10: str) -> Tuple[str, str]:
	"""从 10 位主密钥生成 K1、K2。"""
	_validate_bits(key10, 10)
	p10 = permute_bits(key10, P10)
	l, r = _split_in_half(p10)
	l1, r1 = left_shift(l, 1), left_shift(r, 1)
	k1 = permute_bits(l1 + r1, P8)
	l2, r2 = left_shift(l1, 2), left_shift(r1, 2)
	k2 = permute_bits(l2 + r2, P8)
	return k1, k2


def _f(right4: str, subkey: str) -> str:
	expanded = permute_bits(right4, EP)
	x = _xor(expanded, subkey)
	l, r = x[:4], x[4:]
	s1 = _sbox_sub(l, S1)
	s2 = _sbox_sub(r, S2)
	p4 = permute_bits(s1 + s2, P4)
	return p4


def _fk(bits8: str, subkey: str) -> str:
	l, r = _split_in_half(bits8)
	fout = _f(r, subkey)
	l2 = _xor(l, fout)
	return l2 + r


def _swap_lr(bits8: str) -> str:
	l, r = _split_in_half(bits8)
	return r + l


def sdes_encrypt_block(plaintext8: str, key10: str) -> str:
	_validate_bits(plaintext8, 8)
	k1, k2 = generate_subkeys(key10)
	state = permute_bits(plaintext8, IP)
	state = _fk(state, k1)
	state = _swap_lr(state)
	state = _fk(state, k2)
	cipher = permute_bits(state, IP_INV)
	return cipher


def sdes_decrypt_block(ciphertext8: str, key10: str) -> str:
	_validate_bits(ciphertext8, 8)
	k1, k2 = generate_subkeys(key10)
	state = permute_bits(ciphertext8, IP)
	state = _fk(state, k2)
	state = _swap_lr(state)
	state = _fk(state, k1)
	plain = permute_bits(state, IP_INV)
	return plain


def _byte_to_bits(b: int) -> str:
	return format(b, "08b")


def _bits_to_byte(bits: str) -> int:
	_validate_bits(bits, 8)
	return int(bits, 2)


def text_encrypt(text: str, key10: str) -> Tuple[str, List[str]]:
	"""按字节对 ASCII 文本加密，返回密文文本与每字节位串。"""
	bits_list: List[str] = []
	for ch in text.encode("utf-8", errors="strict"):
		bits = _byte_to_bits(ch)
		c = sdes_encrypt_block(bits, key10)
		bits_list.append(c)
	cipher_bytes = bytes(_bits_to_byte(b) for b in bits_list)
	return cipher_bytes.decode("latin1"), bits_list


def text_decrypt(cipher_text: str, key10: str) -> Tuple[str, List[str]]:
	bits_list: List[str] = []
	for ch in cipher_text.encode("latin1"):
		bits = _byte_to_bits(ch)
		p = sdes_decrypt_block(bits, key10)
		bits_list.append(p)
	plain_bytes = bytes(_bits_to_byte(b) for b in bits_list)
	return plain_bytes.decode("utf-8", errors="strict"), bits_list

# ---------- 扩展：暴力破解与封闭测试 ----------

def _all_keys() -> Iterable[str]:
	for k in range(1024):
		yield format(k, "010b")


def brute_force_keys(plaintext8: str, ciphertext8: str) -> List[str]:
	"""返回所有使得 E_k(plaintext8)==ciphertext8 的10位密钥。"""
	_validate_bits(plaintext8, 8)
	_validate_bits(ciphertext8, 8)
	matches: List[str] = []
	for key in _all_keys():
		if sdes_encrypt_block(plaintext8, key) == ciphertext8:
			matches.append(key)
	return matches


def closure_test_collisions(plaintext8: str) -> Dict[str, List[str]]:
	"""对给定明文，统计密文->密钥列表的映射，用于碰撞分析。"""
	_validate_bits(plaintext8, 8)
	cipher_to_keys: Dict[str, List[str]] = {}
	for key in _all_keys():
		c = sdes_encrypt_block(plaintext8, key)
		cipher_to_keys.setdefault(c, []).append(key)
	return cipher_to_keys
