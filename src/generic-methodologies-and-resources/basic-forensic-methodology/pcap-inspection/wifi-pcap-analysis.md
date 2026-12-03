# <span class="translation-source-anchor" id="wifi-pcap-analysis"></span>Wi-Fiパケットキャプチャの解析

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="check-bssids"></span>BSSIDを確認する

WiresharkでWi-Fiキャプチャを開き、_Wireless → WLAN Traffic_ を選択すると、キャプチャ内で確認された無線ネットワークの概要が表示されます。各行は1つの無線ネットワークを表します。<sup>[[1]](#references)</sup>

![Wi-Fiパケットキャプチャの解析 - BSSIDを確認する：主なトラフィックがWi-FiのキャプチャをWireSharkで受け取ったら、Wireless --...を使ってキャプチャ内のすべてのSSIDの調査を開始できます。](<../../../images/image (106).png>)

![Wi-Fiパケットキャプチャの解析 - BSSIDを確認する：主なトラフィックがWi-FiのキャプチャをWireSharkで受け取ったら、Wireless --...を使ってキャプチャ内のすべてのSSIDの調査を開始できます。](<../../../images/image (492).png>)

### <span class="translation-source-anchor" id="brute-force"></span>総当たり攻撃

WPA/WPA2-PSKのキャプチャの場合、`aircrack-ng`では使用可能な4ウェイEAPOLハンドシェイクが必要で、辞書を使って候補のパスフレーズを試します。単語リストの指定には`-w`を、アクセスポイントのBSSIDの指定には`-b`を使用します。<sup>[[2]](#references)</sup>

```bash
aircrack-ng -w pwds-file.txt -b <BSSID> file.pcap
```

候補が一致すると、Aircrack-ngは事前共有鍵を復元します。キャプチャとセキュリティモードが対応していれば、一致したパスワードとSSIDをWiresharkの802.11復号設定に指定できます。<sup>[[2]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="data-in-beacons--side-channel"></span>ビーコン内のデータ／サイドチャネル

**ビーコンのサイドチャネル通信でデータが漏えいしている**疑いがある場合は、`wlan contains "NAMEofNETWORK"`や`wlan.ssid == "NAMEofNETWORK"`などの表示フィルターを使い、一致するフレームに不審な文字列がないか調べます。前者は広範なバイト検索で、後者はSSIDフィールドに一致します。<sup>[[3]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="find-unknown-mac-addresses-in-a-wi-fi-network"></span>Wi-Fiネットワーク内の不明なMACアドレスを見つける

Wiresharkでは、送信元アドレスとして`wlan.ta`、ハードウェア／MACアドレスとして`wlan.addr`を使用できます。表示フィルターでは、これらのフィールドを論理演算子と組み合わせられます。<sup>[[3]](#references)[[4]](#references)</sup>

- `((wlan.ta == e8:de:27:16:70:c9) && !(wlan.fc == 0x8000)) && !(wlan.fc.type_subtype == 0x0005) && !(wlan.fc.type_subtype ==0x0004) && !(wlan.addr==ff:ff:ff:ff:ff:ff) && wlan.fc.type==2`

既知の**MACアドレスを出力から除外する**には、`&& !(wlan.addr == 5c:51:88:31:a0:3b)`のような条件を追加します。

ネットワーク内で通信している**不明なMAC**アドレスを検出したら、`wlan.addr == <MAC address> && (ftp || http || ssh || telnet)`のようなフィルターを使って、そのトラフィックを絞り込みます。FTP、HTTP、SSH、Telnetのフィルターが役立つのは、Wiresharkで対応する復号済みペイロードを解析できる場合に限られます。<sup>[[3]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="decrypt-traffic"></span>トラフィックを復号する

Wiresharkに802.11復号キーを追加するには、_Edit → Preferences → Protocols → IEEE 802.11_ を開き、_Decryption Keys_ の横にある _Edit_ をクリックします。<sup>[[5]](#references)</sup>

![Wi-Fiネットワーク内の不明なMACアドレスを見つける - トラフィックを復号する：ネットワーク内で通信している不明なMACアドレスを検出したら、次のようなフィルターを使用できます。](<../../../images/image (499).png>)

WPA/WPA2では通常、WiresharkでEAPOLの4ウェイハンドシェイクと一致するパスワード／SSIDが必要です。一時キーを指定すれば、ハンドシェイクは不要です。WPA3で接続ごとに復号するには、その接続のPMKが必要です。<sup>[[5]](#references)</sup>

Wi-Fiトラフィックを復元した後のアプリケーション層TLS復号については、[Wiresharkのヒント](wireshark-tricks.md#decrypting-tls)をご覧ください。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Wiresharkユーザーズガイド：WLANトラフィック](https://www.wireshark.org/docs/wsug_html_chunked/ChWirelessWLANTraffic.html)
- [2] [Aircrack-ng](https://www.aircrack-ng.org/doku.php?id=aircrack-ng)
- [3] [Wiresharkユーザーズガイド：表示フィルター式の作成](https://www.wireshark.org/docs/wsug_html_chunked/ChWorkBuildDisplayFilterSection.html)
- [4] [Wireshark 表示フィルターリファレンス: IEEE 802.11 無線 LAN](https://www.wireshark.org/docs/dfref/w/wlan.html)
- [5] [Wireshark ユーザーガイド: IEEE 802.11 WLAN 復号キー](https://www.wireshark.org/docs/wsug_html_chunked/Ch80211Keys.html)

{{#include ../../../banners/hacktricks-training.md}}
