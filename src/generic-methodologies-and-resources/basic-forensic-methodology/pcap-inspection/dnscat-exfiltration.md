# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>DNSCat PCAP 分析

{{#include ../../../banners/hacktricks-training.md}}

如果你有一个包含**通过 DNSCat 外传**的数据的 PCAP 文件（未使用加密），或许可以恢复外传的内容。

有关设置 DNSCat2 命令与控制隧道的独立任务，请参阅[使用 DNSCat2 进行 DNS 隧道传输](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2)。下面的解码适用于捕获的未加密流量。

对于下文引用的 BSidesSF 2017 捕获文件，相关分析推断每个解码后的查询在传输内容前都以 9 字节的 dnscat 专用数据开头。由于 dnscat2 定义了不同的分组类型和标头布局，在将该偏移量应用于其他流量前，请先确认相关的帧格式。<sup>[[1]](#references)[[2]](#references)</sup>

```python
from scapy.all import rdpcap, DNSQR, DNSRR
import struct

f = ""
last = ""
for p in rdpcap('ch21.pcap'):
	if p.haslayer(DNSQR) and not p.haslayer(DNSRR):

		qry = p[DNSQR].qname.replace(".jz-n-bs.local.","").strip().split(".")
		qry = ''.join(_.decode('hex') for _ in qry)[9:]
		if last != qry:
			print(qry)
			f += qry
		last = qry

#print(f)
```

更多信息请参阅[BSidesSF 2017 分析文章](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)和[dnscat2 协议文档](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)。

[DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)代码库提供了一个 Python 3 解码器，可通过筛选指定域名的 DNS 查询，从 PCAP 中提取数据流。<sup>[[3]](#references)</sup>

```
python3 dnscat_decoder.py sample.pcap bad_domain
```

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [dnscat2 协议文档](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [DNSCat2 PCAP 取证分析 – BSidesSF 2017 CTF](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)

{{#include ../../../banners/hacktricks-training.md}}
