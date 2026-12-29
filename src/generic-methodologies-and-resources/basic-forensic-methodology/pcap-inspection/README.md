# <span class="translation-source-anchor" id="pcap-inspection"></span>Pcap İncelemesi

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** ve **PCAPNG** farklı yakalama biçimleridir; **PCAPNG, PCAP’in esnek ve genişletilebilir bir ardılıdır**, ancak araçların desteği değişiklik gösterir. Bir araç PCAPNG dosyasını okuyamıyorsa Wireshark veya başka bir uyumlu araçla PCAP'e dönüştürün.<sup>[[1]](#references)[[15]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>PCAP’ler için çevrimiçi araçlar

- PCAP dosyanızın başlığı **bozuk** ise şu aracı kullanarak **düzeltmeyi** deneyin: [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php).<sup>[[2]](#references)</sup>
- [**PacketTotal**](https://packettotal.com) içinde bir pcap dosyasından **bilgi** çıkarın ve **kötü amaçlı yazılım** arayın.<sup>[[16]](#references)</sup>
- **kötü amaçlı etkinlikleri** [**www.virustotal.com**](https://www.virustotal.com) kullanarak arayın ve [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com).<sup>[[3]](#references)[[4]](#references)</sup>
- **Tarayıcı üzerinden eksiksiz PCAP analizi için** [**https://apackets.com/**](https://apackets.com/).<sup>[[5]](#references)</sup>
- **Tarayıcıda yerel ayrıştırmayla tam pcap/PCAPNG analizi** [**https://pcapdecoder.com/**](https://pcapdecoder.com/online-pcap-analyzer/).

## <span class="translation-source-anchor" id="extract-information"></span>Bilgi Çıkarma

Aşağıdaki araçlar istatistikleri, dosyaları vb. çıkarmak için kullanışlıdır.

### Wireshark

> [!TIP]
> **Bir PCAP dosyasını analiz edecekseniz, Wireshark’ı nasıl kullanacağınızı mutlaka bilmelisiniz**

Wireshark ipuçlarını şurada bulabilirsiniz:


{{#ref}}
wireshark-tricks.md
{{#endref}}

### [**https://apackets.com/**](https://apackets.com/)

Tarayıcı üzerinden PCAP analizi.<sup>[[5]](#references)</sup>

### Xplico Framework

[**Xplico**](https://github.com/xplico/xplico), PCAP dosyalarının kodunu çözen ve POP/IMAP/SMTP üzerinden e-postaları, HTTP içeriklerini, SIP VoIP aramalarını, FTP verilerini ve TFTP verilerini çıkarabilen Unix benzeri bir ağ adli bilişim aracıdır.<sup>[[6]](#references)</sup>

**Yükle**

```bash
sudo bash -c 'echo "deb http://repo.xplico.org/ $(lsb_release -s -c) main" /etc/apt/sources.list'
sudo apt-key adv --keyserver keyserver.ubuntu.com --recv-keys 791C25CE
sudo apt-get update
sudo apt-get install xplico
```

**Çalıştır**

```
/etc/init.d/apache2 restart
/etc/init.d/xplico start
```

_**127.0.0.1:9876**_ adresine _**xplico:xplico**_ kimlik bilgileriyle erişin

Ardından **yeni bir olay** oluşturun, olayın içinde **yeni bir oturum** açın ve **PCAP dosyasını yükleyin** .

### NetworkMiner

Xplico gibi [**NetworkMiner**](https://www.netresec.com/?page=NetworkMiner) da dosyalar, görseller, e-postalar ve parolalar gibi yapıtları çıkarmak için PCAP trafiğini ayrıştırır ve ana bilgisayar bilgilerini toplar; ücretsiz sürümü öncelikle Windows içindir.<sup>[[7]](#references)</sup>

### NetWitness Investigator

[**NetWitness Investigator’ı buradan indirebilirsiniz**](https://www.rsa.com/en-us/contact-us/netwitness-investigator-freeware) **(Windows’ta çalışır)**.\
Üretici, ücretsiz yazılımı kötü amaçlı etkinlikleri önceliklendirmek için kullanılan etkileşimli bir ağ oturumu analiz aracı olarak tanımlıyor ve şu anda erişim için bir iletişim formu sunuyor.<sup>[[8]](#references)</sup>

### [BruteShark](https://github.com/odedshimon/BruteShark)

BruteShark'ın belgelenmiş modülleri HTTP, FTP, Telnet, IMAP ve SMTP'den kimlik bilgilerini ayrıştırabilir; Kerberos, NTLM, CRAM-MD5 ve HTTP-Digest kimlik doğrulama karmalarını Hashcat için dışa aktarabilir; ağ düğümlerini ve kullanıcıları eşleyebilir; DNS sorgularını çıkarabilir; TCP/UDP oturumlarını yeniden oluşturabilir ve dosyaları kurtarabilir.<sup>[[9]](#references)</sup>

### Capinfos

Wireshark'ın `capinfos` aracı, varsayılan olarak bir yakalama dosyası hakkında uzun bir rapor yazdırır.<sup>[[10]](#references)</sup>

```
capinfos capture.pcap
```

### Ngrep

`ngrep`, paket yüklerini düzenli ifadelerle arar ve BPF filtrelerini kabul eder; `-I` ise pcap uyumlu bir yakalama dosyasını okur.<sup>[[11]](#references)</sup> Örnekte, seçilen trafikte bir HTTP isteğini aramak için bu özellikler bir arada kullanılıyor.

```bash
ngrep -I packets.pcap "^GET" "port 80 and tcp and host 192.168 and dst host 192.168 and src host 192.168"
```

### <span class="translation-source-anchor" id="carving"></span>Dosya kurtarma

pcap dosyasından dosya ve bilgi çıkarmak için yaygın kurtarma tekniklerini kullanmak yararlı olabilir:


{{#ref}}
../partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="capturing-credentials"></span>Kimlik bilgilerini yakalama

Saklanmış bir PCAP dosyasından veya canlı bir arayüzden kimlik bilgilerini ayrıştırmak için [PCredz](https://github.com/lgandx/PCredz) kullanabilirsiniz.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="check-exploitsmalware"></span>İstismarları/Kötü Amaçlı Yazılımları Denetleme

### Suricata

**Kurulum ve yapılandırma**

```
apt-get install suricata
apt-get install oinkmaster
echo "url = http://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz" >> /etc/oinkmaster.conf
oinkmaster -C /etc/oinkmaster.conf -o /etc/suricata/rules
```

**pcap dosyasını denetleme**

Suricata'nın `-r` seçeneği, bir PCAP dosyasını çevrimdışı modda yeniden oynatır; bu örnekte `-k none` sağlama toplamı denetimlerini devre dışı bırakır, `-v` günlükleme ayrıntı düzeyini artırır ve `-l` günlük dizinini seçer.<sup>[[13]](#references)</sup>

```
suricata -r packets.pcap -c /etc/suricata/suricata.yaml -k none -v -l log
```

Canlı arayüz kurulumu, satır içi IPS yapılandırması ve imza söz dizimi için [Suricata kurulumu ve kuralları](../../../linux-hardening/network-information/iptables-and-suricata.md#suricata) sayfasına bakın. Çevrimdışı PCAP iş akışı yukarıda kalır.

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap), PCAP dosyalarındaki HTTP akışlarını işler, isteğe bağlı olarak gzip akışlarının sıkıştırmasını açar, çıkarılan dosyaları YARA ile tarar, `report.txt` dosyasını yazar ve eşleşen dosyaları bir dizine kaydedebilir.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>Kötü Amaçlı Yazılım Analizi

Bilinen bir kötü amaçlı yazılımın parmak izini bulup bulamayacağınızı kontrol edin:


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

PCAP yerine yapılandırılmış günlükler için [Zeek ve RITA bağlantı analizi](../network-log-analysis.md#connection-durations-counts-and-beacons) ile [DNS günlük analizi](../network-log-analysis.md#dns-queries-record-types-and-domains) kullanın.

## <span class="translation-source-anchor" id="other-pcap-analysis-tricks"></span>Diğer pcap analiz ipuçları

**Şifrelenmemiş DNSCat veri sızdırma** içeren bir yakalama dosyası için [DNSCat sorgularının kodunu çözme ve akışı kurtarma](dnscat-exfiltration.md) başlığına bakın. DNSCat tünelinin kurulumu ayrı bir görevdir.

{{#ref}}
wifi-pcap-analysis.md
{{#endref}}


{{#ref}}
usb-keystrokes.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Wireshark Kullanıcı Kılavuzu: Yakalama Dosyalarını Açma](https://www.wireshark.org/docs/wsug_html_chunked/ChIOOpenSection.html)
- [2] [pcapfix - çevrimiçi pcap / pcapng onarım hizmeti](https://f00l.de/hacking/pcapfix.php)
- [3] [VirusTotal API v3 Genel Bakış](https://docs.virustotal.com/reference/overview)
- [4] [Hibrit Analiz](https://www.hybrid-analysis.com/)
- [5] [A-Packets PCAP Analiz Aracı](https://apackets.com/)
- [6] [Xplico - Hakkında](https://www.xplico.org/about)
- [7] [Ağ Madencisi](https://www.netresec.com/?page=NetworkMiner)
- [8] [NetWitness Investigator Ücretsiz Yazılımı](https://www.netwitness.com/contact-us/netwitness-investigator-freeware/)
- [9] [BruteShark deposu](https://github.com/odedshimon/BruteShark)
- [10] [Wireshark `capinfos` kılavuzu](https://www.wireshark.org/docs/man-pages/capinfos.html)
- [11] [ngrep belgeleri](https://ngrep.sourceforge.net/usage.html)
- [12] [PCredz deposu](https://github.com/lgandx/PCredz)
- [13] [Suricata komut satırı seçenekleri](https://docs.suricata.io/en/latest/command-line-options.html)
- [14] [YaraPcap deposu](https://github.com/kevthehermit/YaraPcap)
- [15] [Wireshark `editcap` belgeleri](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [16] [PacketTotal Yükleme API'si duyurusu](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
