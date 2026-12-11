# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>DNSCatのpcap解析

{{#include ../../../banners/hacktricks-training.md}}

DNSCatによって**DNS経由で持ち出された**データを含むPCAPがあり、暗号化が使われていない場合、持ち出された内容を復元できる可能性があります。

DNSCat2のコマンド＆コントロールトンネルを別途設定する方法については、[DNSCat2によるDNSトンネリング](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2)を参照してください。以下のデコード方法は、キャプチャされた暗号化されていないトラフィックに適用されます。

以下で参照しているBSidesSF 2017のキャプチャについて、解説記事では、デコードした各クエリの先頭に、転送されたコンテンツの前にdnscat固有のデータが9バイトあると推定しています。dnscat2では異なるパケットタイプとヘッダーレイアウトが定義されているため、このオフセットを他のトラフィックに適用する前に、該当するフレーミングを確認してください。<sup>[[1]](#references)[[2]](#references)</sup>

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

詳しくは、[BSidesSF 2017の解説記事](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)および[dnscat2プロトコルのドキュメント](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)を参照してください。

[DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)リポジトリには、指定したドメインのDNSクエリをフィルタリングして、PCAPからストリームを抽出するPython 3デコーダーが用意されています。<sup>[[3]](#references)</sup>

```
python3 dnscat_decoder.py sample.pcap bad_domain
```

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [dnscat2プロトコルのドキュメント](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [DNSCat2のpcapフォレンジック解説 – BSidesSF 2017 CTF](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)

{{#include ../../../banners/hacktricks-training.md}}
