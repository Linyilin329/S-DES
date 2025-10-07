# S-DES 教学实现（Python）

本项目按照作业要求实现了教学版 S-DES（Simplified DES）算法，包含：
- 核心加/解密库（密钥扩展、两轮 F 函数、IP 与逆置换等）
- 命令行工具（8 bit 明文/密文，10 bit 密钥）
- Tkinter GUI（支持 ASCII 文本分组，每字节 8 bit 加/解密）
- 基本与交叉测试示例
- 暴力破解与封闭测试（密钥遍历、碰撞统计）

## 一、算法参数
- 分组长度：8 bit
- 密钥长度：10 bit
- 置换/盒：
  - P10 = (3,5,2,7,4,10,1,9,8,6)
  - P8 = (6,3,7,4,8,5,10,9)
  - LeftShift1 = (2,3,4,5,1)，LeftShift2 = (3,4,5,1,2)
  - IP = (2,6,3,1,4,8,5,7)
  - IP^-1 = (4,1,3,5,7,2,8,6)
  - EP = (4,1,2,3,2,3,4,1)
  - SBox1 = [[1,0,3,2],[3,2,1,0],[0,2,1,3],[3,1,0,2]]
  - SBox2 = [[0,1,2,3],[2,3,1,0],[3,0,1,2],[2,1,0,3]]
  - P4 = (2,4,3,1)

## 二、运行
无需第三方依赖，Python >= 3.8。

### 1) 命令行
```bash
# 加密 8bit 明文 10111101，10bit 密钥 1010000010
python main.py enc --pt 10111101 --key 1010000010

# 解密
python main.py dec --ct 10000111 --key 1010000010

# ASCII 文本加密/解密（逐字节）
python main.py enc-text --text "Hello" --key 1010000010  # 输出16进制与位串
python main.py dec-text --hex c4f80d0d2f --key 1010000010

# 暴力破解：给定明文/密文，遍历1024个密钥
python main.py bf --pt 10111101 --ct 10000111  # 输出: 匹配数 与 所有匹配密钥

# 封闭测试：统计给定明文的密文->密钥列表（输出含碰撞示例）
python main.py closure --pt 10111101 --limit 5
```

### 2) GUI
```bash
python gui.py
```

## 三、测试
```bash
python -m unittest -v
```

## 四、代码结构
```
sdes/            # 核心库
  __init__.py
  sdes.py        # S-DES 实现 + 暴力破解/封闭测试
main.py          # 命令行
gui.py           # Tkinter GUI
README.md
```

## 五、注意
- 所有位串均为字符串形式，例如 "10110010"；
- 输入校验会确保位宽正确，否则抛出 ValueError；
- 中文 Windows 终端下文本加密输出为16进制，避免乱码。
