# <span class="translation-source-anchor" id="synology-patspk-encrypted-archive-decryption"></span>Synology PAT/SPK 加密归档解密

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>概述

一些 Synology 设备（DSM/BSM NAS、BeeStation 等）会以**加密的 PAT / SPK 归档**形式分发固件和应用程序包。由于官方解压库中嵌入了硬编码密钥，只需公开下载文件即可*离线*解密这些归档。

本页面将逐步说明加密格式的工作原理，以及如何完整还原每个软件包中的明文 **TAR** 文件。此流程基于 Synacktiv 在 2024 年爱尔兰 Pwn2Own 大赛期间开展的研究，并已在开源工具 [`synodecrypt`](https://github.com/synacktiv/synodecrypt) 中实现。<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

> ⚠️  `*.pat`（系统更新）和 `*.spk`（应用程序）归档使用的格式完全相同——它们的区别仅在于所选用的硬编码密钥对不同。

---

## <span class="translation-source-anchor" id="1-grab-the-archive"></span>1. 获取归档文件

通常可以从 Synology 的公共门户网站下载固件/应用程序更新：

```bash
$ wget https://archive.synology.com/download/Os/BSM/BSM_BST150-4T_65374.pat
```

## <span class="translation-source-anchor" id="2-dump-the-pat-structure-optional"></span>2. 转储 PAT 结构（可选）

`*.pat` 镜像本身是一个**cpio 包**，其中包含多个文件（引导加载程序、内核、rootfs、软件包等）。可使用免费工具 [`patology`](https://github.com/sud0woodo/patology) 检查这个封装结构：<sup>[[3]](#references)</sup>

```bash
$ python3 patology.py --dump -i BSM_BST150-4T_65374.pat
[…]
$ ls
DiskCompatibilityDB.tar  hda1.tgz  rd.bin  packages/  …
```

对于 `*.spk`，可以直接跳到第 3 步。

## <span class="translation-source-anchor" id="3-extract-the-synology-extraction-libraries"></span>3. 提取 Synology 解压库

实际的解密逻辑位于：

* `/usr/syno/sbin/synoarchive`               → 主命令行包装程序
* `/usr/lib/libsynopkg.so.1`                 → 从 DSM 界面调用该包装程序
* `libsynocodesign.so`                       → **包含密码学实现**

这两个二进制文件位于系统 rootfs（`hda1.tgz`）**以及**压缩的 init-rd（`rd.bin`）中。如果你只有 PAT 文件，可以按以下方式获取它们：

```bash
# rd.bin is LZMA-compressed CPIO
$ lzcat rd.bin | cpio -id 2>/dev/null
$ file usr/lib/libsynocodesign.so
usr/lib/libsynocodesign.so: ELF 64-bit LSB shared object, ARM aarch64, …
```

## <span class="translation-source-anchor" id="4-recover-the-hard-coded-keys-get_keys"></span>4. 获取硬编码密钥（`get_keys`）

在 `libsynocodesign.so` 中，函数 `get_keys(int keytype)` 会根据指定的归档类型，直接返回两个 128 位全局变量：<sup>[[1]](#references)</sup>

```c
case 0:            // PAT (system)
case 10:
case 11:
  signature_key = qword_23A40;
  master_key    = qword_23A68;
  break;

case 3:            // SPK (applications)
  signature_key = qword_23AE0;
  master_key    = qword_23B08;
  break;
```

* **signature_key** → 用于验证归档头的 Ed25519 公钥。
* **master_key**    → 用于派生每个归档加密密钥的根密钥。

每个 DSM 主版本只需转储这两个常量一次。

## <span class="translation-source-anchor" id="5-header-structure--signature-verification"></span>5. 头部结构与签名验证

`synoarchive_open()` → `support_format_synoarchive()` → `archive_read_support_format_synoarchive()` 会执行以下操作：<sup>[[1]](#references)</sup>

1. 读取魔数（3 字节）`0xBFBAAD` **或** `0xADBEEF`。
2. 读取小端序 32 位 `header_len`。
3. 读取 `header_len` 个字节，以及后续的 **0x40 字节 Ed25519 签名**。
4. 遍历所有嵌入的公钥，直到 `crypto_sign_verify_detached()` 验证成功。
5. 使用 **MessagePack** 解码标头，得到：

```python
[
  data: bytes,
  entries: [ [size: int, sha256: bytes], … ],
  archive_description: bytes,
  serial_number: [bytes],
  not_valid_before: int
]
```

`entries` 之后可让 libarchive 在解密每个文件时检查其完整性。

## <span class="translation-source-anchor" id="6-derive-the-per-archive-sub-key"></span>6. 派生每个归档文件的子密钥

从 MessagePack 标头中包含的 `data` 数据块获取：

* `subkey_id`  = 偏移 0x10 处的小端序 `uint64`
* `ctx`        = 偏移 0x18 处的 7 个字节

32 字节的**流密钥**通过 libsodium 获取：

```c
crypto_kdf_derive_from_key(kdf_subkey, 32, subkey_id, ctx, master_key);
```

## <span class="translation-source-anchor" id="7-synologys-custom-libarchive-backend"></span>7. Synology 的自定义 **libarchive** 后端

Synology 随附了一个经过修补的 libarchive；当魔数为 `0xADBEEF` 时，它会注册一个伪造的“tar”格式：<sup>[[1]](#references)</sup>

```c
register_format(
   "tar", spk_bid, spk_options,
   spk_read_header, spk_read_data, spk_read_data_skip,
   NULL, spk_cleanup, NULL, NULL);
```

### spk_read_header()

```
- Read 0x200 bytes
- nonce  = buf[0:0x18]
- cipher = buf[0x18:0x18+0x193]
- crypto_secretstream_xchacha20poly1305_init_pull(state, nonce, kdf_subkey)
- crypto_secretstream_xchacha20poly1305_pull(state, tar_hdr, …, cipher, 0x193)
```

解密后的 `tar_hdr` 是一个**经典的 POSIX TAR 标头**。

### spk_read_data()

```
while (remaining > 0):
    chunk_len = min(0x400000, remaining) + 0x11   # +tag
    buf   = archive_read_ahead(chunk_len)
    crypto_secretstream_xchacha20poly1305_pull(state, out, …, buf, chunk_len)
    remaining -= chunk_len - 0x11
```

每个**0x18 字节的 nonce** 都会添加在加密数据块前面。

处理完所有条目后，libarchive 会生成一个完全有效的 **`.tar`** 文件，可使用任何标准工具解包。

## <span class="translation-source-anchor" id="8-decrypt-everything-with-synodecrypt"></span>8. 使用 synodecrypt 解密所有内容

```bash
$ python3 synodecrypt.py SynologyPhotos-rtd1619b-1.7.0-0794.spk
[+] found matching keys (SPK)
[+] header signature verified
[+] 104 entries
[+] archive successfully decrypted → SynologyPhotos-rtd1619b-1.7.0-0794.tar

$ tar xf SynologyPhotos-rtd1619b-1.7.0-0794.tar
```

`synodecrypt` 会自动检测 PAT/SPK、加载相应密钥，并应用上述完整流程。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="9-common-pitfalls"></span>9. 常见陷阱

* **不要**交换 `signature_key` 和 `master_key`——它们用途不同。
* 对于每个数据块（标头和数据），**nonce** 都位于密文*之前*。
* 加密数据块的最大大小为 **0x400000 + 0x11**（libsodium 标签）。
* 为某一代 DSM 创建的归档文件，在下一个版本中可能会改用不同的硬编码密钥。

## <span class="translation-source-anchor" id="10-additional-tooling"></span>10. 其他工具

* [`patology`](https://github.com/sud0woodo/patology) – 解析/转储 PAT 归档文件。<sup>[[3]](#references)</sup>
* [`synodecrypt`](https://github.com/synacktiv/synodecrypt) – 解密 PAT/SPK 等文件。<sup>[[2]](#references)</sup>
* [`libsodium`](https://github.com/jedisct1/libsodium) – XChaCha20-Poly1305 secretstream 的参考实现。
* [`msgpack`](https://msgpack.org/) – 标头序列化。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Synology 加密归档文件提取 – Synacktiv（Pwn2Own IE 2024）](https://www.synacktiv.com/publications/extraction-des-archives-chiffrees-synology-pwn2own-irlande-2024.html)
- [2] [GitHub 上的 synodecrypt](https://github.com/synacktiv/synodecrypt)
- [3] [GitHub 上的 patology](https://github.com/sud0woodo/patology)

{{#include ../../banners/hacktricks-training.md}}