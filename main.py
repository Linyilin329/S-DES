import argparse
from sdes import (
	sdes_encrypt_block,
	sdes_decrypt_block,
	text_encrypt,
	text_decrypt,
	brute_force_keys,
	closure_test_collisions,
)


def _bits(value: str, size: int) -> str:
	value = value.strip()
	if len(value) != size or any(c not in "01" for c in value):
		raise argparse.ArgumentTypeError(f"需要 {size} 位二进制串，例如: {'0'*size} 或 {'1'*size}")
	return value


def cmd_enc(args: argparse.Namespace) -> None:
	ct = sdes_encrypt_block(args.pt, args.key)
	print(ct)


def cmd_dec(args: argparse.Namespace) -> None:
	pt = sdes_decrypt_block(args.ct, args.key)
	print(pt)


def cmd_enc_text(args: argparse.Namespace) -> None:
	cipher_text, bits_list = text_encrypt(args.text, args.key)
	# 使用十六进制展示以避免控制台编码问题
	hex_out = "".join(f"{ord(ch):02x}" for ch in cipher_text)
	print(hex_out)
	print(" ".join(bits_list))


def cmd_dec_text(args: argparse.Namespace) -> None:
	# 支持从十六进制密文还原
	hex_str = args.hex if args.hex else None
	if hex_str:
		try:
			cipher_text = bytes.fromhex(hex_str).decode("latin1")
		except ValueError as e:  # noqa: PERF203
			raise SystemExit(f"无效十六进制: {e}")
	else:
		cipher_text = args.text_bits
	text, bits_list = text_decrypt(cipher_text, args.key)
	print(text)
	print(" ".join(bits_list))


def cmd_bf(args: argparse.Namespace) -> None:
	keys = brute_force_keys(args.pt, args.ct)
	print(len(keys))
	print(" ".join(keys))


def cmd_closure(args: argparse.Namespace) -> None:
	mapping = closure_test_collisions(args.pt)
	# 仅输出发生碰撞(>=2密钥)的密文条目数及示例
	collisions = {c: ks for c, ks in mapping.items() if len(ks) >= 2}
	print(len(collisions))
	for i, (c, ks) in enumerate(collisions.items()):
		if i >= args.limit:
			break
		print(c, " ".join(ks))


def build_parser() -> argparse.ArgumentParser:
	p = argparse.ArgumentParser(description="S-DES 教学实现")
	sub = p.add_subparsers(dest="cmd", required=True)

	p_enc = sub.add_parser("enc", help="加密 8 位明文")
	p_enc.add_argument("--pt", type=lambda s: _bits(s, 8), required=True)
	p_enc.add_argument("--key", type=lambda s: _bits(s, 10), required=True)
	p_enc.set_defaults(func=cmd_enc)

	p_dec = sub.add_parser("dec", help="解密 8 位密文")
	p_dec.add_argument("--ct", type=lambda s: _bits(s, 8), required=True)
	p_dec.add_argument("--key", type=lambda s: _bits(s, 10), required=True)
	p_dec.set_defaults(func=cmd_dec)

	p_et = sub.add_parser("enc-text", help="按字节加密 ASCII 文本")
	p_et.add_argument("--text", type=str, required=True)
	p_et.add_argument("--key", type=lambda s: _bits(s, 10), required=True)
	p_et.set_defaults(func=cmd_enc_text)

	p_dt = sub.add_parser("dec-text", help="按字节解密，输入十六进制或 latin1 文本")
	grp = p_dt.add_mutually_exclusive_group(required=True)
	grp.add_argument("--hex", type=str, help="十六进制密文")
	grp.add_argument("--text-bits", dest="text_bits", type=str, help="latin1 文本（密文）")
	p_dt.add_argument("--key", type=lambda s: _bits(s, 10), required=True)
	p_dt.set_defaults(func=cmd_dec_text)

	p_bf = sub.add_parser("bf", help="暴力破解：给定明文和密文，遍历找全部密钥")
	p_bf.add_argument("--pt", type=lambda s: _bits(s, 8), required=True)
	p_bf.add_argument("--ct", type=lambda s: _bits(s, 8), required=True)
	p_bf.set_defaults(func=cmd_bf)

	p_cl = sub.add_parser("closure", help="封闭测试：统计给定明文的密文碰撞")
	p_cl.add_argument("--pt", type=lambda s: _bits(s, 8), required=True)
	p_cl.add_argument("--limit", type=int, default=5, help="最多打印多少条碰撞示例")
	p_cl.set_defaults(func=cmd_closure)
	return p


def main() -> None:
	parser = build_parser()
	args = parser.parse_args()
	args.func(args)


if __name__ == "__main__":
	main()
