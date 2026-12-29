# <span class="translation-source-anchor" id="pcap-inspection"></span>Analiza pliku PCAP

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** i **PCAPNG** to odrębne formaty przechwytywania; **PCAPNG to elastyczny, rozszerzalny następca PCAP**, ale obsługa różni się w zależności od narzędzia. Jeśli narzędzie nie potrafi odczytać pliku PCAPNG, przekonwertuj go do formatu PCAP za pomocą Wiresharka lub innego kompatybilnego narzędzia.<sup>[[1]](#references)[[15]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>Narzędzia online do plików pcap

- Jeśli nagłówek pliku pcap jest **uszkodzony**, spróbuj go **naprawić** za pomocą: [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php).<sup>[[2]](#references)</sup>
- Wyodrębnij **informacje** i wyszukaj **złośliwe oprogramowanie** w pliku pcap w [**PacketTotal**](https://packettotal.com).<sup>[[16]](#references)</sup>
- Wyszukaj **złośliwą aktywność** za pomocą [**www.virustotal.com**](https://www.virustotal.com) i [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com).<sup>[[3]](#references)[[4]](#references)</sup>
- **Pełna analiza pliku pcap w przeglądarce za pomocą** [**https://apackets.com/**](https://apackets.com/).<sup>[[5]](#references)</sup>
- **Pełna analiza pcap/PCAPNG w przeglądarce z lokalnym przetwarzaniem** w [**https://pcapdecoder.com/**](https://pcapdecoder.com/online-pcap-analyzer/).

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

Informacje o konfiguracji interfejsu na żywo, konfiguracji IPS w trybie inline oraz składni sygnatur znajdziesz w sekcji [Instalacja Suricaty i reguły](../../../linux-hardening/network-information/iptables-and-suricata.md#suricata). Opisany powyżej przepływ pracy z offline’owymi plikami PCAP pozostaje tutaj.

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap) przetwarza strumienie HTTP z plików PCAP, opcjonalnie dekompresuje strumienie gzip, skanuje wyodrębnione pliki za pomocą YARA, zapisuje `report.txt` i może zapisywać dopasowane pliki w katalogu.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>Analiza złośliwego oprogramowania

Sprawdź, czy uda Ci się znaleźć jakikolwiek ślad znanego złośliwego oprogramowania:


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

W przypadku ustrukturyzowanych logów zamiast pliku PCAP użyj [analizy połączeń w Zeek i RITA](../network-log-analysis.md#connection-durations-counts-and-beacons) oraz [analizy logów DNS](../network-log-analysis.md#dns-queries-record-types-and-domains).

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
- [15] [Dokumentacja Wireshark `editcap`](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [16] [Ogłoszenie o interfejsie API przesyłania plików PacketTotal](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
