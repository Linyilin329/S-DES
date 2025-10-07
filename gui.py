import tkinter as tk
from tkinter import ttk, messagebox
from sdes import text_encrypt, text_decrypt


class App(tk.Tk):
	def __init__(self) -> None:
		super().__init__()
		self.title("S-DES 教学 GUI")
		self.geometry("760x500")

		frm = ttk.Frame(self, padding=12)
		frm.pack(fill=tk.BOTH, expand=True)

		self.var_key = tk.StringVar(value="1010000010")
		self.var_plain = tk.StringVar(value="Hello")
		self.var_cipher = tk.StringVar(value="")
		self.var_bits = tk.StringVar(value="")

		row = 0
		ttk.Label(frm, text="10-bit 密钥").grid(row=row, column=0, sticky=tk.W)
		ttk.Entry(frm, textvariable=self.var_key, width=24).grid(row=row, column=1, sticky=tk.W)

		row += 1
		ttk.Label(frm, text="明文 (UTF-8)").grid(row=row, column=0, sticky=tk.W)
		ttk.Entry(frm, textvariable=self.var_plain, width=60).grid(row=row, column=1, sticky=tk.W)
		ttk.Button(frm, text="加密", command=self.on_encrypt).grid(row=row, column=2, padx=6)

		row += 1
		ttk.Label(frm, text="密文 (latin1)").grid(row=row, column=0, sticky=tk.W)
		ttk.Entry(frm, textvariable=self.var_cipher, width=60).grid(row=row, column=1, sticky=tk.W)
		ttk.Button(frm, text="解密", command=self.on_decrypt).grid(row=row, column=2, padx=6)

		row += 1
		ttk.Label(frm, text="逐字节位串").grid(row=row, column=0, sticky=tk.W)
		txt = tk.Text(frm, height=12)
		txt.grid(row=row, column=1, columnspan=2, sticky=tk.NSEW)
		self.txt_bits = txt

		frm.rowconfigure(row, weight=1)
		frm.columnconfigure(1, weight=1)

	def _get_key(self) -> str:
		key = self.var_key.get().strip()
		if len(key) != 10 or any(c not in "01" for c in key):
			raise ValueError("密钥需为10位二进制串")
		return key

	def on_encrypt(self) -> None:
		try:
			cipher, bits = text_encrypt(self.var_plain.get(), self._get_key())
			self.var_cipher.set(cipher)
			self.txt_bits.delete("1.0", tk.END)
			self.txt_bits.insert("1.0", "\n".join(bits))
		except Exception as e:  # noqa: BLE001
			messagebox.showerror("错误", str(e))

	def on_decrypt(self) -> None:
		try:
			plain, bits = text_decrypt(self.var_cipher.get(), self._get_key())
			self.var_plain.set(plain)
			self.txt_bits.delete("1.0", tk.END)
			self.txt_bits.insert("1.0", "\n".join(bits))
		except Exception as e:  # noqa: BLE001
			messagebox.showerror("错误", str(e))


if __name__ == "__main__":
	App().mainloop()
