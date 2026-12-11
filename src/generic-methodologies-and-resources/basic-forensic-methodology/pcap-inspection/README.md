# <span class="translation-source-anchor" id="pcap-inspection"></span>Analiza pliku PCAP

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** i **PCAPNG** to odrębne formaty przechwytywania; **PCAPNG to elastyczny, rozszerzalny następca PCAP**, ale obsługa różni się w zależności od narzędzia. Jeśli narzędzie nie może odczytać pliku PCAPNG, przekonwertuj go do formatu PCAP za pomocą Wiresharka lub innego zgodnego narzędzia.<sup>[[1]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>Narzędzia online do plików pcap

- Jeśli nagłówek pliku pcap jest **uszkodzony**, spróbuj go **naprawić** za pomocą: [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php).<sup>[[2]](#references)</sup>
- Wyodrębnij **informacje** i wyszukaj **złośliwe oprogramowanie** w pliku pcap za pomocą [**PacketTotal**](https://packettotal.com).<sup>[[19]](#references)</sup>
- Wyszukaj **złośliwą aktywność** za pomocą [**www.virustotal.com**](https://www.virustotal.com) i [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com).<sup>[[3]](#references)[[4]](#references)</sup>
- **Pełna analiza pliku pcap w przeglądarce za pomocą** [**https://apackets.com/**](https://apackets.com/).<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="extract-information"></span>Wyodrębnianie informacji

Poniższe narzędzia są przydatne do wyodrębniania statystyk, plików itp.

### Wireshark

> [!TIP]
> **Jeśli zamierzasz analizować plik PCAP, musisz przede wszystkim wiedzieć, jak korzystać z Wiresharka**

Przydatne wskazówki dotyczące Wiresharka znajdziesz w:


{{#ref}}
wireshark-tricks.md
{{#endref}}

### [**https://apackets.com/**](https://apackets.com/)

Analiza plików pcap w przeglądarce.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="xplico-framework"></span>Framework Xplico

[**Xplico**](https://github.com/xplico/xplico) to narzędzie do analizy kryminalistycznej sieci dla systemów uniksopodobnych, które dekoduje pliki PCAP i może wyodrębniać wiadomości e-mail przesyłane przez POP/IMAP/SMTP, zawartość HTTP, połączenia SIP VoIP, dane FTP oraz dane TFTP.<sup>[[6]](#references)</sup>

**Instalacja**

```bash
sudo bash -c 'echo "deb http://repo.xplico.org/ $(lsb_release -s -c) main" /etc/apt/sources.list'
sudo apt-key adv --keyserver keyserver.ubuntu.com --recv-keys 791C25CE
sudo apt-get update
sudo apt-get install xplico
```

**Uruchamianie**

```
/etc/init.d/apache2 restart
/etc/init.d/xplico start
```

Uzyskaj dostęp do _**127.0.0.1:9876**_ , używając danych logowania _**xplico:xplico**_

Następnie utwórz **nową sprawę**, utwórz **nową sesję** w ramach sprawy i **prześlij** plik pcap.

### NetworkMiner

Podobnie jak Xplico, [**NetworkMiner**](https://www.netresec.com/?page=NetworkMiner) analizuje ruch PCAP, aby wyodrębniać takie artefakty jak pliki, obrazy, wiadomości e-mail i hasła, a także gromadzi informacje o hostach; jego bezpłatna edycja jest przeznaczona głównie dla systemu Windows.<sup>[[7]](#references)</sup>

### NetWitness Investigator

Możesz pobrać [**NetWitness Investigator stąd**](https://www.rsa.com/en-us/contact-us/netwitness-investigator-freeware) **(działa w systemie Windows)**.\
Producent opisuje to darmowe oprogramowanie jako interaktywne narzędzie do analizy sesji sieciowych, służące do wstępnego badania złośliwej aktywności. Obecnie dostęp do niego można uzyskać za pośrednictwem formularza kontaktowego.<sup>[[8]](#references)</sup>

### [BruteShark](https://github.com/odedshimon/BruteShark)

Udokumentowane moduły BruteShark mogą wyodrębniać dane uwierzytelniające z HTTP, FTP, Telnetu, IMAP i SMTP, eksportować skróty uwierzytelniające Kerberos, NTLM, CRAM-MD5 i HTTP-Digest do Hashcata, mapować węzły sieci i użytkowników, wyodrębniać zapytania DNS, odtwarzać sesje TCP/UDP oraz odzyskiwać pliki.<sup>[[9]](#references)</sup>

### Capinfos

Narzędzie `capinfos` programu Wireshark domyślnie wyświetla szczegółowy raport dotyczący pliku przechwycenia.<sup>[[10]](#references)</sup>

```
capinfos capture.pcap
```

### Ngrep

`ngrep` wyszukuje w ładunkach pakietów za pomocą wyrażeń regularnych i przyjmuje filtry BPF; `-I` odczytuje plik przechwycenia zgodny z formatem pcap.<sup>[[11]](#references)</sup> Przykład łączy te funkcje, aby wyszukać żądanie HTTP w wybranym ruchu.

```bash
ngrep -I packets.pcap "^GET" "port 80 and tcp and host 192.168 and dst host 192.168 and src host 192.168"
```

### <span class="translation-source-anchor" id="carving"></span>Odzyskiwanie plików

Typowe techniki odzyskiwania plików mogą być przydatne do wyodrębniania plików i informacji z pliku pcap:


{{#ref}}
../partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="capturing-credentials"></span>Przechwytywanie danych uwierzytelniających

Możesz użyć [PCredz](https://github.com/lgandx/PCredz), aby wyodrębnić dane uwierzytelniające z zapisanego pliku PCAP lub interfejsu działającego na żywo.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="check-exploitsmalware"></span>Wyszukiwanie exploitów i złośliwego oprogramowania

### Suricata

**Instalacja i konfiguracja**

```
apt-get install suricata
apt-get install oinkmaster
echo "url = http://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz" >> /etc/oinkmaster.conf
oinkmaster -C /etc/oinkmaster.conf -o /etc/suricata/rules
```

**Sprawdzanie pliku pcap**

Opcja `-r` programu Suricata odtwarza plik PCAP w trybie offline; w tym przykładzie `-k none` wyłącza sprawdzanie sum kontrolnych, `-v` zwiększa poziom szczegółowości dziennika, a `-l` wskazuje katalog dzienników.<sup>[[13]](#references)</sup>

```
suricata -r packets.pcap -c /etc/suricata/suricata.yaml -k none -v -l log
```

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap) przetwarza strumienie HTTP z plików PCAP, opcjonalnie dekompresuje strumienie gzip, skanuje wyodrębnione pliki za pomocą YARA, zapisuje `report.txt` i może zapisywać dopasowane pliki w katalogu.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>Analiza złośliwego oprogramowania

Sprawdź, czy uda Ci się znaleźć jakikolwiek ślad znanego złośliwego oprogramowania:


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

> [Zeek](https://docs.zeek.org/en/master/about.html) to pasywny analizator ruchu sieciowego o otwartym kodzie źródłowym, używany jako Network Security Monitor (NSM) oraz do szerszej analizy ruchu, w tym pomiaru wydajności i rozwiązywania problemów.<sup>[[15]](#references)</sup>

Zeek generuje uporządkowane dzienniki zamiast plików PCAP, dlatego do ich analizy używaj narzędzi takich jak `zeek-cut`.<sup>[[15]](#references)[[16]](#references)</sup>

### <span class="translation-source-anchor" id="connections-info"></span>Informacje o połączeniach

Poniższe przykłady używają `zeek-cut` do wybierania nazwanych pól z dzienników TSV, a następnie standardowych narzędzi Uniksa do sortowania i zliczania połączeń; RITA może również przetwarzać dzienniki Zeek w celu analizowania długotrwałych połączeń, sygnalizowania i tunelowania DNS.<sup>[[16]](#references)[[17]](#references)</sup>

```bash
#Get info about longest connections (add "grep udp" to see only udp traffic)
#The longest connection might be of malware (constant reverse shell?)
cat conn.log | zeek-cut id.orig_h id.orig_p id.resp_h id.resp_p proto service duration | sort -nrk 7 | head -n 10

10.55.100.100   49778   65.52.108.225   443     tcp     -       86222.365445
10.55.100.107   56099   111.221.29.113  443     tcp     -       86220.126151
10.55.100.110   60168   40.77.229.82    443     tcp     -       86160.119664


#Improve the metrics by summing up the total duration time for connections that have the same destination IP and Port.
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto duration | awk 'BEGIN{ FS="\t" } { arr[$1 FS $2 FS $3 FS $4] += $5 } END{ for (key in arr) printf "%s%s%s\n", key, FS, arr[key] }' | sort -nrk 5 | head -n 10

10.55.100.100   65.52.108.225   443     tcp     86222.4
10.55.100.107   111.221.29.113  443     tcp     86220.1
10.55.100.110   40.77.229.82    443     tcp     86160.1

#Get the number of connections summed up per each line
cat conn.log | zeek-cut id.orig_h id.resp_h duration | awk 'BEGIN{ FS="\t" } { arr[$1 FS $2] += $3; count[$1 FS $2] += 1 } END{ for (key in arr) printf "%s%s%s%s%s\n", key, FS, count[key], FS, arr[key] }' | sort -nrk 4 | head -n 10

10.55.100.100   65.52.108.225   1       86222.4
10.55.100.107   111.221.29.113  1       86220.1
10.55.100.110   40.77.229.82    134       86160.1

#Check if any IP is connecting to 1.1.1.1
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto service | grep '1.1.1.1' | sort | uniq -c

#Get number of connections per source IP, dest IP and dest Port
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto | awk 'BEGIN{ FS="\t" } { arr[$1 FS $2 FS $3 FS $4] += 1 } END{ for (key in arr) printf "%s%s%s\n", key, FS, arr[key] }' | sort -nrk 5 | head -n 10


# RITA
#Something similar can be done with the tool rita
rita show-long-connections -H --limit 10 zeek_logs

+---------------+----------------+--------------------------+----------------+
|   SOURCE IP   | DESTINATION IP | DSTPORT:PROTOCOL:SERVICE |    DURATION    |
+---------------+----------------+--------------------------+----------------+
| 10.55.100.100 | 65.52.108.225  | 443:tcp:-                | 23h57m2.3655s  |
| 10.55.100.107 | 111.221.29.113 | 443:tcp:-                | 23h57m0.1262s  |
| 10.55.100.110 | 40.77.229.82   | 443:tcp:-                | 23h56m0.1197s  |

#Get connections info from rita
rita show-beacons zeek_logs | head -n 10
Score,Source IP,Destination IP,Connections,Avg Bytes,Intvl Range,Size Range,Top Intvl,Top Size,Top Intvl Count,Top Size Count,Intvl Skew,Size Skew,Intvl Dispersion,Size Dispersion
1,192.168.88.2,165.227.88.15,108858,197,860,182,1,89,53341,108319,0,0,0,0
1,10.55.100.111,165.227.216.194,20054,92,29,52,1,52,7774,20053,0,0,0,0
0.838,10.55.200.10,205.251.194.64,210,69,29398,4,300,70,109,205,0,0,0,0
```

### <span class="translation-source-anchor" id="dns-info"></span>Informacje o DNS

```bash
#Get info about each DNS request performed
cat dns.log | zeek-cut -c id.orig_h query qtype_name answers

#Get the number of times each domain was requested and get the top 10
cat dns.log | zeek-cut query | sort | uniq | rev | cut -d '.' -f 1-2 | rev | sort | uniq -c | sort -nr | head -n 10

#Get all the IPs
cat dns.log | zeek-cut id.orig_h query | grep 'example\.com' | cut -f 1 | sort | uniq -c

#Sort the most common DNS record request (should be A)
cat dns.log | zeek-cut qtype_name | sort | uniq -c | sort -nr

#See top DNS domain requested with rita
rita show-exploded-dns -H --limit 10 zeek_logs
```

## <span class="translation-source-anchor" id="other-pcap-analysis-tricks"></span>Inne sztuczki analizy plików pcap

Informacje o przechwyceniu zawierającym **niezaszyfrowaną eksfiltrację DNSCat** znajdziesz w artykule [dekodowanie zapytań DNSCat i odzyskiwanie strumienia](dnscat-exfiltration.md). Konfiguracja tunelu DNSCat to osobne zadanie.

{{#ref}}
wifi-pcap-analysis.md
{{#endref}}


{{#ref}}
usb-keystrokes.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Podręcznik użytkownika Wireshark: otwieranie plików przechwycenia](https://www.wireshark.org/docs/wsug_html_chunked/ChIOOpenSection.html)
- [2] [pcapfix — internetowa usługa naprawy plików pcap / pcapng](https://f00l.de/hacking/pcapfix.php)
- [3] [Przegląd VirusTotal API v3](https://docs.virustotal.com/reference/overview)
- [4] [Hybrid Analysis](https://www.hybrid-analysis.com/)
- [5] [Analizator PCAP A-Packets](https://apackets.com/)
- [6] [Xplico — informacje](https://www.xplico.org/about)
- [7] [NetworkMiner](https://www.netresec.com/?page=NetworkMiner)
- [8] [Darmowe oprogramowanie NetWitness Investigator](https://www.netwitness.com/contact-us/netwitness-investigator-freeware/)
- [9] [Repozytorium BruteShark](https://github.com/odedshimon/BruteShark)
- [10] [Podręcznik Wireshark `capinfos`](https://www.wireshark.org/docs/man-pages/capinfos.html)
- [11] [Dokumentacja ngrep](https://ngrep.sourceforge.net/usage.html)
- [12] [Repozytorium PCredz](https://github.com/lgandx/PCredz)
- [13] [Opcje wiersza poleceń Suricata](https://docs.suricata.io/en/latest/command-line-options.html)
- [14] [Repozytorium YaraPcap](https://github.com/kevthehermit/YaraPcap)
- [15] [Czym jest Zeek?](https://docs.zeek.org/en/master/about/what.html)
- [16] [Samouczek dotyczący dzienników Zeek](https://docs.zeek.org/en/master/tutorial/logs.html)
- [17] [Repozytorium RITA](https://github.com/activecm/rita)
- [18] [Dokumentacja Wireshark `editcap`](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [19] [Ogłoszenie o interfejsie API przesyłania PacketTotal](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
