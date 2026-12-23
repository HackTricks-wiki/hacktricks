# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>DNSCat PCAP 分析

{{#include ../../../banners/hacktricks-training.md}}

如果你有一个包含**通过 DNSCat 外传**的数据的 PCAP 文件（未使用加密），或许可以恢复外传的内容。

有关设置 DNSCat2 命令与控制隧道的独立任务，请参阅[使用 DNSCat2 进行 DNS 隧道传输](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2)。下面的解码适用于捕获的未加密流量。

## <span class="translation-source-anchor" id="decode-unencrypted-client-queries"></span>解码未加密的客户端查询

[BSidesSF 2017 分析文章](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)通过解码查询标签、跳过协议元数据并移除重传数据，恢复出了一张 PNG 图片。其相邻负载比较方法是针对特定抓包的捷径，并非通用的流重组方法。<sup>[[2]](#references)</sup>

对于**未加密的 `MSG` 数据包（`message_type = 0x01`）**，解码后的前 9 个字节依次为 `packet_id`（2 字节）、`message_type`（1 字节）、`session_id`（2 字节）、`seq`（2 字节）和 `ack`（2 字节）；所有多字节字段均采用网络字节序。只有此标头之后的字节才是流数据。不要将此布局用于 `SYN`、`FIN` 或加密后的主体。<sup>[[1]](#references)[[4]](#references)</sup>

首先使用[Wireshark 筛选工作流程](wireshark-tricks.md#filters)隔离一个客户端的流量，然后在下方设置抓包路径和隧道域名。此 Python 3 示例会输出以制表符分隔的**数据块清单**，以十六进制形式保留二进制负载，并通过 `DNS.qr == 0` 选择查询，而不是根据缺少应答记录来推断方向。<sup>[[1]](#references)[[5]](#references)</sup>

<details>
<summary>Python 3：检查未加密的 MSG 数据块，不丢弃重传数据</summary>

```python
from scapy.all import DNS, DNSQR, PcapReader
import struct

suffix = b".jz-n-bs.local"  # Lowercase domain, leading dot, no trailing dot
print("frame\tsession\tseq\tack\tpayload_hex")
with PcapReader("ch21.pcap") as packets:
    for frame, p in enumerate(packets, 1):
        if DNS not in p or p[DNS].qr != 0 or DNSQR not in p:
            continue
        name = p[DNSQR].qname.rstrip(b".").lower()
        if not name.endswith(suffix):
            continue
        encoded = name[:-len(suffix)].replace(b".", b"")
        try:
            data = bytes.fromhex(encoded.decode("ascii"))
        except (UnicodeError, ValueError):
            continue
        if len(data) < 9 or data[2] != 0x01:
            continue
        packet_id, kind, session, seq, ack = struct.unpack(">HBHHH", data[:9])
        print(f"{frame}\t{session:04x}\t{seq}\t{ack}\t{data[9:].hex()}")
```

</details>

此示例假定 DNS 消息完整，并采用 `<encoded-data>.<domain>` 查询形式。直接模式查询则可以使用 `dnscat.<encoded-data>`。仅提取查询无法从 DNS 应答中恢复服务器到客户端的数据，因为其封装方式取决于记录类型。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="reassemble-before-carving"></span>先重组，再提取文件

相同的负载可能出现在不同的流偏移处，因此仅按内容去重可能会破坏恢复出的文件。<sup>[[6]](#references)</sup>应使用协议的会话字段和序列字段：<sup>[[1]](#references)[[8]](#references)</sup>

- 分别处理每个端点/域名、会话生命周期和方向。使用 `SYN` 握手来确定初始序列号和会话选项。
- 将负载字节放置在其序列偏移处。按负载长度递增预期序列号，并对 65536 取模。处理回绕情况，不要将所有 16 位值按数值排序；遇到缺失范围时应标记出来，而不要跨越间隙拼接。
- 比较重叠的字节范围以识别重传。保留位于不同偏移处的相同内容。随机化的 `packet_id` 用于避免 DNS 缓存，并非用于流排序或去重。
- 使用反方向的 `ack` 检查哪些字节已获确认。将抓包缺口与已确认传送的字节区分开来。

当客户端的 `SYN` 带有 `OPT_COMMAND`（`0x20`）时，重组后的流数据包含命令数据包：一个 4 字节的大端长度（不包括长度字段）、一个 2 字节的 `packed_id`、一个 2 字节的 `command_id`，然后是命令专属字段。一条命令可能跨越多个 `MSG` 数据包。`COMMAND_DOWNLOAD`（`0x0003`）响应会在此命令标头之后携带文件字节，因此应在流重组后解析命令长度，而不是从每个 DNS 数据包中再剥除另一个固定标头。<sup>[[7]](#references)</sup>

对于原始控制台流或其他嵌入式内容，应仅在重建流后应用[文件提取](../partitions-file-systems-carving/file-data-carving-recovery-tools.md)。BSidesSF 示例中的 PNG 签名位于额外的应用层元数据之后，并非紧跟在每个 DNSCat 标头之后。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="text-oriented-decoder"></span>面向文本的解码器

[DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)代码库提供了一个 Python 3 辅助工具，可从指定域名的 DNS 查询名称中提取可读文本。它会跳过无法通过 UTF-8 解码的区块，过滤不可打印字符，并按文本内容去重，因此**它不是无损的二进制文件解码器，也不是支持序列的流解码器**。<sup>[[3]](#references)</sup>

```bash
python3 dnscat_decoder.py sample.pcap bad_domain
```



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [dnscat2 协议文档](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [DNSCat2 PCAP 取证分析 – BSidesSF 2017 CTF](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)
- [4] [dnscat2 数据包解析器与序列化器](https://github.com/iagox86/dnscat2/blob/master/server/controller/packet.rb)
- [5] [Scapy DNS 层参考](https://scapy.readthedocs.io/en/latest/api/scapy.layers.dns.html)
- [6] [BSidesSF CTF – DNSCap 演练指南](https://blog.xpnsec.com/bsidessf-dnscap/)
- [7] [dnscat2 命令协议](https://github.com/iagox86/dnscat2/blob/master/doc/command_protocol.md)
- [8] [dnscat2 会话处理与序列号回绕](https://github.com/iagox86/dnscat2/blob/master/server/controller/session.rb)
{{#include ../../../banners/hacktricks-training.md}}
