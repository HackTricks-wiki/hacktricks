# <span class="translation-source-anchor" id="hashes-macs--kdfs"></span>哈希、MAC 与 KDF

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="common-ctf-patterns"></span>常见 CTF 模式

- “签名”实际上是 `hash(secret || message)` → 长度扩展。
- 未加盐的密码哈希 → 更快地重复破解，并容易遭受预计算查表攻击。
- 将哈希与 MAC 混淆（哈希 != 身份验证）。

## <span class="translation-source-anchor" id="chosen-input-md5-hash-searches"></span>搜索符合条件的 MD5 哈希输入

以下 Python 示例搜索两种不同的输出模式：指定后缀的 MD5 哈希，以及以 `0e` 开头且后面仅由数字组成的 MD5 值。后一种模式与应用程序对数字字符串进行宽松比较时有关；PHP 特有的行为及版本注意事项请参见 [PHP 宽松比较](../../network-services-pentesting/pentesting-web/php-tricks-esp/README.md#loose-comparisons-and-type-juggling)。

### <span class="translation-source-anchor" id="md5-hash-suffix-brute-force"></span>暴力破解 MD5 哈希后缀

```python
import hashlib

target = '2f2e2e' #/..
candidate = 0
while True:
    plaintext = str(candidate)
    hash = hashlib.md5(plaintext.encode('ascii')).hexdigest()
    if hash[-1*(len(target)):] == target: #End in target
        print('plaintext:"' + plaintext + '", md5:' + hash)
        break
    candidate = candidate + 1
```

### <span class="translation-source-anchor" id="md5-0e-hash-generation-for-loose-comparisons"></span>生成用于宽松比较的 MD5 0e 哈希

```python
#From isHaacK
import hashlib
from multiprocessing import Process, Queue, cpu_count


def loose_comparison(queue, num):
	target = '0e'
	plaintext = f"a_prefix{str(num)}a_suffix"
	hash = hashlib.md5(plaintext.encode('ascii')).hexdigest()

	if hash[:len(target)] == target and not any(x in "abcdef" for x in hash[2:]):
		print('plaintext: ' + plaintext + ', md5: ' + hash)
		queue.put("done") # triggers program exit

def worker(queue, thread_i, threads):
	for num in range(thread_i, 100**50, threads):
		loose_comparison(queue, num)

def main():
	procs = []
	queue = Queue()
	threads = cpu_count() # 2

	for thread_i in range(threads):
		proc = Process(target=worker, args=(queue, thread_i, threads ))
		proc.daemon = True # kill all subprocess when main process exits.
		procs.append(proc)
		proc.start()

	while queue.empty(): # exits when a subprocess is done
		pass
	return 0

main()
```

## <span class="translation-source-anchor" id="hash-length-extension-attack"></span>哈希长度扩展攻击

### <span class="translation-source-anchor" id="technique"></span>技巧

当服务器计算类似以下内容的“签名”时，可能存在长度扩展攻击：

`sig = HASH(secret || message)`

并且使用 MD5、SHA-1 或 SHA-256 等 Merkle–Damgård 哈希算法。

如果你知道：

- `message`
- `sig`
- 哈希函数
- （或者可以暴力破解）`len(secret)`

那么你就可以为以下内容计算出有效签名：

`message || padding || appended_data`

而无需知道密钥。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="important-limitation-hmac-is-not-affected"></span>重要限制：HMAC 不受影响

长度扩展攻击适用于易受攻击的前缀构造，例如 `HASH(secret || message)`。它们不会暴露 HMAC 构造（例如 HMAC-SHA256），因为 HMAC 会将密钥与分别进行的内层和外层哈希运算结合起来。<sup>[[1]](#references)[[2]](#references)</sup>

有关如何在 Web API 中查找和测试这些签名，请参阅 [请求与参数签名](../../pentesting-web/web-api-pentesting.md#request-and-parameter-signatures)。

### <span class="translation-source-anchor" id="tools"></span>工具

- [`hash_extender`](https://github.com/iagox86/hash_extender)<sup>[[3]](#references)</sup>
- [`hashpumpy`](https://pypi.org/project/hashpumpy/)，HashPump 长度扩展工具的 Python 绑定<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="good-explanation"></span>解释得很好

[关于哈希长度扩展攻击，你需要了解的一切](https://www.skullsecurity.org/2012/everything-you-need-to-know-about-hash-length-extension-attacks)<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="ambiguous-tuple-hashing-and-macs"></span>元组哈希与 MAC 的歧义

### <span class="translation-source-anchor" id="boundary-confusion-attack"></span>边界混淆攻击

增量式哈希 API 不会验证调用边界。`update(A); update(B)` 与 `update(A + B)` 哈希的是同一个字节串。因此，对原始拼接内容进行哈希或 MAC 运算，并不能验证元组。如果相邻字段的长度可变，攻击者无需在底层哈希中找到碰撞，就能将字节重新划分为不同的元组：<sup>[[8]](#references)[[9]](#references)</sup>

```python
import hashlib

def raw_hash(parts):
    h = hashlib.sha256()
    for part in parts:
        h.update(part)
    return h.digest()

assert raw_hash([b"alice", b"admin"]) == raw_hash([b"aliceadmin", b""])
```

当验证方认为摘要绑定了字段含义，但攻击者控制的输入却能进入另一个解析器或协议步骤，并被赋予不同边界时，这种攻击就可能得逞。承诺可能出现其他可行的开启方式，Fiat–Shamir 转录也可能被解释为不同的命题。HMAC 可防止[哈希长度扩展](#hash-length-extension-attack)，但 `HMAC(K, A || B)` 仍存在这种元组编码歧义，因为这两种元组产生的消息字节完全相同。<sup>[[8]](#references)[[9]](#references)</sup>

使用以下审计流程，检查有歧义的元组编码是否跨越了安全边界。<sup>[[8]](#references)[[9]](#references)</sup>

1. 查找 `HASH(A || B)`、`HMAC(K, A || B)`，以及针对两个或更多字段的连续 `update()`/`Write()` 调用。
2. 标记所有由攻击者控制或长度可变的字段。尝试在各边界之间移动字节，同时保持完整拼接内容不变。也要包括空字段。
3. 检查分隔符方案是否存在以下问题：输入中可能包含分隔符字节、转义方式不一致，以及只对部分字段进行长度编码。
4. 追踪每个使用方如何解析经过认证的字节。只有当另一种划分会改变安全决策、证明命题、记录、交易或承诺开启方式时，这才是有意义的攻击候选。定长字段或规范且单射的序列化可以防止这种特定攻击。
5. 检查同一个编码摘要是否也会在其他协议版本、消息类型、轮次或应用中被接受。应显式绑定这些上下文，而不要依赖调用方将它们彼此区分。

### <span class="translation-source-anchor" id="sequencehash-and-sequencemac"></span>SequenceHash 与 SequenceMAC

SequenceHash 是一种与哈希算法无关、适用于字节串序列的构造。每次 `add()` 操作都是原子的：它会将该值以及一个固定的 16 字节小端长度后缀追加到内部哈希中。空值仍被视为不同的对象。外层哈希可防止暴露可进行长度扩展的内部状态，而可选的定制字符串则用于提供域分离。不要用底层哈希 API 的常规写入操作替代 `add()`。<sup>[[8]](#references)[[9]](#references)</sup>

```python
import sequencehash

h = sequencehash.SequenceHash.new("sha256")
h.add(b"alice")
h.add(b"admin")
digest = h.result_with_customizer(b"example:v1:user-record")
```

应将定制器作为协议定义的一部分进行选择，并包含足够的信息来区分应用、协议版本、消息类型和轮次。SequenceHash 仍要求所有参与方就字段顺序、字节编码和规范序列化达成一致，而且无法保护被遗漏的字段。应使用 C2SP 中间测试向量和最终测试向量检查各语言移植实现。<sup>[[8]](#references)[[11]](#references)</sup>

在身份验证方面，SequenceMAC 提供相同的原子编码和定制接口。它要求密钥至少为 32 字节。与 HMAC 的密钥预处理不同，SequenceMAC 的头部会绑定密钥的确切长度：较长的原始密钥不等同于其预哈希值，追加零字节也会改变密钥。当不同组件接受不同的密钥表示形式或长度元数据时，这一区别就很重要。<sup>[[8]](#references)[[9]](#references)</sup>

```python
key = b"\x00" * 32
mac = sequencehash.SequenceMAC.new(key, digestmod="sha256")
mac.add(header_bytes)
mac.add(body_bytes)
tag = mac.result_with_customizer(b"example:v1:request-mac")
```

Python API 以及对应的 Go 和 Rust 实现可供参考，但协议实现应遵循现行 C2SP 规范，而不是根据本摘要重新实现编码。<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="password-hashing-and-cracking"></span>密码哈希与破解

### <span class="translation-source-anchor" id="first-questions4"></span>首先要问的问题<sup>[[4]](#references)</sup>

- 它是否经过**加盐**？（查找 `salt$hash` 格式）
- 它是**快速哈希**（MD5/SHA1/SHA256），还是**慢速 KDF**（bcrypt/scrypt/argon2/PBKDF2）？
- 你是否有**格式提示**（hashcat 模式 / John 格式）？

### <span class="translation-source-anchor" id="practical-workflow56"></span>实用工作流程<sup>[[5]](#references)[[6]](#references)</sup>

1. 识别哈希：
   - `hashid <hash>`
   - `hashcat --example-hashes | rg -n "<pattern>"`
2. 如果未加盐且很常见：尝试在线数据库和加密工作流程部分介绍的识别工具。
3. 否则，尝试破解：
   - `hashcat -m <mode> -a 0 hashes.txt wordlist.txt`
   - `john --wordlist=wordlist.txt --format=<fmt> hashes.txt`

### <span class="translation-source-anchor" id="common-mistakes-you-can-exploit"></span>可加以利用的常见错误

- 多个用户重复使用同一密码 → 破解一个用户的密码，再以此为突破口。
- 哈希被截断或经过自定义转换 → 规范化后重试。
- KDF 参数较弱（例如 PBKDF2 迭代次数过少）→ 仍有可能破解。

### <span class="translation-source-anchor" id="chosen-input-bcrypt-oracle-with-an-appended-secret"></span>附加秘密的 bcrypt 选择输入预言机

一个可调用的辅助函数会返回 `bcrypt(user_input || secret)`。如果其 bcrypt 实现会在 72 **字节**后静默截断输入，就可能泄露附加秘密的信息。在 UTF-8 编码前限制字符数，并不能保证字节数也不超限：多字节字符可能占满 bcrypt 输入，只给秘密留下很短的前缀空间。这样一来，选择的输入及其返回的哈希可能足以离线检验候选后缀字节。这需要能够控制辅助函数的输入、了解其确切转换和编码方式，并且其实现确实会截断；仅有可调用的辅助函数或 bcrypt 哈希，并不能证明这条攻击链成立。[pyca/bcrypt 文档说明](https://github.com/pyca/bcrypt#maximum-password-length)，当前的 `hashpw` 会对超过 72 字节的输入报错，而早期版本的行为是静默截断。其他封装可能会先进行预哈希，或拒绝过长的输入，因此应核实已安装的实现，而不要假定它会截断。

使用恢复出的秘密攻击另一个账户，还需要证据证明其暴露的哈希是使用**相同**的秘密和变换生成的，并且还需要单独的凭据或登录途径。只有在低权限用户根据有效策略能够调用以 root 身份运行的哈希辅助程序时，才应将其视为预言机进行审查；被动枚举主机无需调用它，也无需提交自选密码。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [SkullSecurity - 关于哈希长度扩展攻击，你需要了解的一切](https://www.skullsecurity.org/2012/everything-you-need-to-know-about-hash-length-extension-attacks)
- [2] [NIST FIPS 198-1 - 密钥哈希消息认证码](https://csrc.nist.gov/pubs/fips/198-1/final)
- [3] [hash_extender](https://github.com/iagox86/hash_extender)
- [4] [OWASP 密码存储备忘单](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [5] [Hashcat 示例哈希](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [6] [John the Ripper 命令行选项](https://www.openwall.com/john/doc/OPTIONS.shtml)
- [7] [PyPI：`hashpumpy`——HashPump 的 Python 绑定](https://pypi.org/project/hashpumpy/)
- [8] [C2SP - SequenceHash 和 SequenceMAC 规范](https://c2sp.org/sequencehash)
- [9] [Trail of Bits - SequenceHash：适合所有人的多重哈希](https://blog.trailofbits.com/2026/10/02/sequencehash-multihashing-for-the-rest-of-us/)
- [10] [Trail of Bits - SequenceHash Python 实现](https://github.com/trailofbits/sequencehash-py)
- [11] [C2SP CCTV - SequenceHash 测试向量](https://github.com/C2SP/CCTV/tree/main/sequencehash)
