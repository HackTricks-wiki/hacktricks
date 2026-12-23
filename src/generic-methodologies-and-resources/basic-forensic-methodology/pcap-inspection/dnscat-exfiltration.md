# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>DNSCatのpcap解析

{{#include ../../../banners/hacktricks-training.md}}

DNSCatによって**DNS経由で持ち出された**データを含むPCAPがあり、暗号化が使われていない場合、持ち出された内容を復元できる可能性があります。

DNSCat2のコマンド＆コントロールトンネルを別途設定する方法については、[DNSCat2によるDNSトンネリング](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2)を参照してください。以下のデコード方法は、キャプチャされた暗号化されていないトラフィックに適用されます。

## <span class="translation-source-anchor" id="decode-unencrypted-client-queries"></span>暗号化されていないクライアントクエリをデコードする

[BSidesSF 2017の解説記事](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)では、クエリラベルをデコードし、プロトコルのメタデータをスキップして再送を除外することで、PNGを復元しました。隣接するペイロードを比較する方法は、このキャプチャに特化した近道であり、一般的なストリーム再構築ではありません。<sup>[[2]](#references)</sup>

**暗号化されていない `MSG` パケット（`message_type = 0x01`）** の場合、デコード後の先頭9バイトは、`packet_id`（2）、`message_type`（1）、`session_id`（2）、`seq`（2）、`ack`（2）で、複数バイトのフィールドはすべてネットワークバイトオーダーです。このヘッダーより後のバイトだけがストリームデータです。このレイアウトを`SYN`、`FIN`、または暗号化された本体に適用しないでください。<sup>[[1]](#references)[[4]](#references)</sup>

まず[Wiresharkのフィルタリング手順](wireshark-tricks.md#filters)を使ってクライアント1台分のトラフィックを切り分け、次に以下でキャプチャファイルのパスとトンネルのドメインを設定します。Python 3の例では、バイナリペイロードを16進数のまま保持したタブ区切りの**チャンク一覧**を出力し、応答レコードがないことから方向を推測するのではなく、`DNS.qr == 0`でクエリを選択します。<sup>[[1]](#references)[[5]](#references)</sup>

<details>
<summary>Python 3：暗号化されていないMSGチャンクを再送を破棄せずに調べる</summary>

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

この例は、完全なDNSメッセージと`<encoded-data>.<domain>`クエリ形式を前提としています。代わりに、ダイレクトモードのクエリでは`dnscat.<encoded-data>`を使用する場合があります。クエリのみを抽出してもDNS応答からサーバーからクライアントへのデータは復元できません。応答のフレーミングはレコードタイプによって異なります。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="reassemble-before-carving"></span>データを切り出す前に再構築する

同一のペイロードがストリーム内の異なるオフセットで有効な場合があるため、内容だけに基づく重複排除は復元したファイルを破損させるおそれがあります。<sup>[[6]](#references)</sup>代わりに、プロトコルのセッションフィールドとシーケンスフィールドを使います。<sup>[[1]](#references)[[8]](#references)</sup>

- 各エンドポイント／ドメイン、セッションの存続期間、方向を個別に扱います。`SYN`交換を使って初期シーケンス番号とセッションオプションを特定してください。
- ペイロードのバイトをシーケンス番号のオフセットに配置します。期待される次のシーケンス番号は、ペイロード長を加算して65536を法として進めます。すべての16ビット値を数値順に並べるのではなく、ラップアラウンドを考慮し、欠落範囲を記録してギャップをまたいで結合しないようにします。
- 重複するバイト範囲を比較して再送を特定します。異なるオフセットにある同一内容は保持してください。ランダム化された`packet_id`はDNSキャッシュを回避するためのものであり、ストリームの順序付けや重複排除には使いません。
- 反対方向の`ack`を使って、どのバイトが確認応答されたかを調べます。キャプチャの欠落と、配信が確認されたバイトとを区別してください。

クライアントの`SYN`に`OPT_COMMAND`（`0x20`）がある場合、再構築されたストリームデータにはコマンドパケットが含まれます。コマンドパケットは、4バイトのビッグエンディアン長（長さフィールドを除く）、2バイトの`packed_id`、2バイトの`command_id`、続いてコマンド固有のフィールドで構成されます。1つのコマンドが複数の`MSG`パケットにまたがることがあります。`COMMAND_DOWNLOAD`（`0x0003`）の応答では、このコマンドヘッダーの後にファイルのバイト列が続くため、各DNSパケットから別の固定ヘッダーを取り除くのではなく、ストリームを再構築してからコマンド長を解析してください。<sup>[[7]](#references)</sup>

コンソールの生ストリームやその他の埋め込みアーティファクトには、ストリームを再構築してから[ファイルカービング](../partitions-file-systems-carving/file-data-carving-recovery-tools.md)を適用してください。BSidesSFのサンプルでは、PNGシグネチャは追加のアプリケーションメタデータの後にあり、すべてのDNSCatヘッダーの直後にあったわけではありません。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="text-oriented-decoder"></span>テキスト向けデコーダー

[DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)リポジトリには、指定したドメインのDNSクエリ名から読み取り可能なテキストを抽出するPython 3ヘルパーが用意されています。UTF-8のデコードに失敗するチャンクをスキップし、印字不能な文字を除去して、テキストの内容で重複を排除するため、**バイナリファイルやシーケンスを考慮したストリームをロスレスでデコードするものではありません**。<sup>[[3]](#references)</sup>

```bash
python3 dnscat_decoder.py sample.pcap bad_domain
```



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [dnscat2プロトコルのドキュメント](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [DNSCat2のpcapフォレンジック解説 – BSidesSF 2017 CTF](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)
- [4] [dnscat2パケットパーサーとシリアライザー](https://github.com/iagox86/dnscat2/blob/master/server/controller/packet.rb)
- [5] [Scapy DNSレイヤーのリファレンス](https://scapy.readthedocs.io/en/latest/api/scapy.layers.dns.html)
- [6] [BSidesSF CTF – DNSCap攻略ガイド](https://blog.xpnsec.com/bsidessf-dnscap/)
- [7] [dnscat2コマンドプロトコル](https://github.com/iagox86/dnscat2/blob/master/doc/command_protocol.md)
- [8] [dnscat2のセッション処理とシーケンス番号のラップアラウンド](https://github.com/iagox86/dnscat2/blob/master/server/controller/session.rb)
{{#include ../../../banners/hacktricks-training.md}}
