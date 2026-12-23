# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>DNSCat pcap analizi

{{#include ../../../banners/hacktricks-training.md}}

DNSCat tarafından **şifrelenmeden dışarı aktarılan** verileri içeren bir PCAP dosyanız varsa, dışarı aktarılan içeriği kurtarabilirsiniz.

DNSCat2 komuta-kontrol tüneli kurmaya yönelik ayrı görev için [DNSCat2 ile DNS tünelleme](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2) bölümüne bakın. Aşağıdaki kod çözme işlemi, yakalanmış şifrelenmemiş trafik için geçerlidir.

## <span class="translation-source-anchor" id="decode-unencrypted-client-queries"></span>Şifrelenmemiş istemci sorgularının kodunu çözme

[BSidesSF 2017 yazısı](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap), sorgu etiketlerinin kodunu çözerek, protokol meta verilerini atlayarak ve yeniden iletimleri kaldırarak bir PNG dosyasını kurtardı. Bitişik yükleri karşılaştırma yöntemi, yalnızca bu yakalamaya özgü bir kestirme çözümdü; genel bir akış yeniden birleştirme yöntemi değildi.<sup>[[2]](#references)</sup>

**Şifrelenmemiş bir `MSG` paketi (`message_type = 0x01`)** için, çözümlenen ilk 9 bayt sırasıyla `packet_id` (2), `message_type` (1), `session_id` (2), `seq` (2) ve `ack` (2) alanlarıdır; çok baytlı tüm alanlar ağ bayt sırasındadır. Yalnızca bu başlıktan sonraki baytlar akış verisidir. Bu düzeni `SYN`, `FIN` veya şifrelenmiş gövdelere uygulamayın.<sup>[[1]](#references)[[4]](#references)</sup>

Önce [Wireshark filtreleme iş akışını](wireshark-tricks.md#filters) kullanarak bir istemcinin trafiğini yalıtın, ardından yakalama dosyasının yolunu ve tünel etki alanını aşağıda belirtin. Python 3 örneği, ikili yükleri onaltılık biçimde tutarak ve yanıt kayıtlarının yokluğundan yön çıkarsamak yerine sorguları `DNS.qr == 0` koşuluyla seçerek sekmeyle ayrılmış bir **parça envanteri** oluşturur.<sup>[[1]](#references)[[5]](#references)</sup>

<details>
<summary>Python 3: yeniden iletimleri atmadan şifrelenmemiş MSG parçalarını inceleme</summary>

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

Bu örnek, tam DNS mesajlarının ve `<encoded-data>.<domain>` sorgu biçiminin kullanıldığını varsayar. Doğrudan mod sorguları bunun yerine `dnscat.<encoded-data>` kullanabilir. Yalnızca sorguları çıkarma işlemi, çerçevelemesi kayıt türüne bağlı olan DNS yanıtlarındaki sunucudan istemciye verileri kurtarmaz.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="reassemble-before-carving"></span>Dosya parçalarını çıkarmadan önce yeniden birleştirin

Aynı yük, akışta farklı uzaklıklarda geçerli olabilir; bu nedenle yalnızca içeriğe göre yinelenenleri kaldırmak kurtarılan dosyayı bozabilir.<sup>[[6]](#references)</sup> Bunun yerine protokolün oturum ve sıra numarası alanlarını kullanın:<sup>[[1]](#references)[[8]](#references)</sup>

- Her uç nokta/etki alanı, oturum ömrü ve yönü ayrı tutun. Başlangıç sıra numaralarını ve oturum seçeneklerini belirlemek için `SYN` alışverişini kullanın.
- Yük baytlarını sıra numarası uzaklıklarına yerleştirin. Beklenen sıra numarasını, yük uzunluğu kadar artırıp 65536'ya göre mod alın. Tüm 16 bitlik değerleri sayısal olarak sıralamak yerine taşmayı hesaba katın ve aralardaki eksik verileri birleştirmek yerine işaretleyin.
- Yeniden iletimleri belirlemek için çakışan bayt aralıklarını karşılaştırın. Farklı uzaklıklardaki aynı içeriği koruyun. Rastgeleleştirilmiş `packet_id`, DNS önbelleğe almasını önlemek içindir; akış sıralaması veya yinelenenleri kaldırma amacı taşımaz.
- Hangi baytların onaylandığını kontrol etmek için karşıt yöndeki `ack` değerini kullanın. Yakalamadaki boşlukları, teslim edildiği doğrulanan baytlardan ayrı tutun.

İstemcinin `SYN` paketi `OPT_COMMAND` (`0x20`) içeriyorsa, yeniden birleştirilen akış verileri komut paketlerini içerir: 4 baytlık büyük endian uzunluk (uzunluk alanı hariç), 2 baytlık `packed_id`, 2 baytlık `command_id` ve ardından komuta özgü alanlar. Tek bir komut birkaç `MSG` paketine yayılabilir. `COMMAND_DOWNLOAD` (`0x0003`) yanıtı, bu komut başlığından sonra dosya baytlarını taşır; bu nedenle her DNS paketinden ek bir sabit başlığı çıkarmak yerine, akış yeniden birleştirildikten sonra komut uzunluğunu ayrıştırın.<sup>[[7]](#references)</sup>

Ham konsol akışları veya gömülü diğer yapılar için [dosya parçalarını çıkarma](../partitions-file-systems-carving/file-data-carving-recovery-tools.md) işlemini yalnızca akışı yeniden oluşturduktan sonra uygulayın. BSidesSF örneğindeki PNG imzası, ek uygulama meta verilerinden sonra yer alıyordu; her DNSCat başlığının hemen ardından gelmiyordu.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="text-oriented-decoder"></span>Metin odaklı kod çözücü

[DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) deposunda, belirtilen etki alanının DNS sorgu adlarından okunabilir metin çıkaran bir Python 3 yardımcı aracı bulunur. UTF-8 kod çözümlemesi başarısız olan parçaları atlar, yazdırılamayan karakterleri filtreler ve metin içeriğine göre yinelenenleri kaldırır; bu nedenle **kayıpsız bir ikili dosya veya dizi farkındalığına sahip akış kod çözücüsü değildir**.<sup>[[3]](#references)</sup>

```bash
python3 dnscat_decoder.py sample.pcap bad_domain
```



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [dnscat2 protokol belgeleri](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [DNSCat2 pcap adli inceleme yazısı – BSidesSF 2017 CTF](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)
- [4] [dnscat2 paket ayrıştırıcısı ve serileştiricisi](https://github.com/iagox86/dnscat2/blob/master/server/controller/packet.rb)
- [5] [Scapy DNS katmanı başvurusu](https://scapy.readthedocs.io/en/latest/api/scapy.layers.dns.html)
- [6] [BSidesSF CTF – DNSCap incelemesi](https://blog.xpnsec.com/bsidessf-dnscap/)
- [7] [dnscat2 komut protokolü](https://github.com/iagox86/dnscat2/blob/master/doc/command_protocol.md)
- [8] [dnscat2 oturum yönetimi ve sıra numarasının döngüsel olarak yeniden başlaması](https://github.com/iagox86/dnscat2/blob/master/server/controller/session.rb)
{{#include ../../../banners/hacktricks-training.md}}
