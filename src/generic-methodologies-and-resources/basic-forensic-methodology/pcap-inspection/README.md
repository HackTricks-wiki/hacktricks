# <span class="translation-source-anchor" id="pcap-inspection"></span>Дослідження Pcap

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** і **PCAPNG** — це різні формати захоплення трафіку; **PCAPNG — гнучкий і розширюваний наступник PCAP**, але підтримка залежить від інструментів. Якщо інструмент не може прочитати PCAPNG, конвертуйте його у PCAP за допомогою Wireshark або іншого сумісного інструмента.<sup>[[1]](#references)[[15]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>Онлайн-інструменти для pcap-файлів

- Якщо заголовок вашого pcap-файлу **пошкоджений**, спробуйте **виправити** його за допомогою: [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php).<sup>[[2]](#references)</sup>
- Витягніть **інформацію** та шукайте **шкідливе програмне забезпечення** у файлі pcap за допомогою [**PacketTotal**](https://packettotal.com).<sup>[[16]](#references)</sup>
- Шукайте **шкідливу активність** за допомогою [**www.virustotal.com**](https://www.virustotal.com) і [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com).<sup>[[3]](#references)[[4]](#references)</sup>
- **Повний аналіз pcap-файлу у браузері за допомогою** [**https://apackets.com/**](https://apackets.com/).<sup>[[5]](#references)</sup>
- **Повний аналіз pcap/PCAPNG у браузері з локальним розбором** у [**https://pcapdecoder.com/**](https://pcapdecoder.com/online-pcap-analyzer/).

## <span class="translation-source-anchor" id="extract-information"></span>Витягування інформації

Наведені нижче інструменти стануть у пригоді для отримання статистики, файлів тощо.

### Wireshark

> [!TIP]
> **Для аналізу PCAP-файлів вам неодмінно потрібно вміти користуватися Wireshark**

Деякі корисні прийоми роботи з Wireshark можна знайти тут:


{{#ref}}
wireshark-tricks.md
{{#endref}}

### [**https://apackets.com/**](https://apackets.com/)

Аналіз pcap-файлів у браузері.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="xplico-framework"></span>Фреймворк Xplico

[**Xplico**](https://github.com/xplico/xplico) — інструмент для мережевої криміналістики в Unix-подібних системах, який декодує файли PCAP і може витягувати електронну пошту через POP/IMAP/SMTP, вміст HTTP, SIP-виклики VoIP, дані FTP і TFTP.<sup>[[6]](#references)</sup>

**Встановлення**

```bash
sudo bash -c 'echo "deb http://repo.xplico.org/ $(lsb_release -s -c) main" /etc/apt/sources.list'
sudo apt-key adv --keyserver keyserver.ubuntu.com --recv-keys 791C25CE
sudo apt-get update
sudo apt-get install xplico
```

**Запуск**

```
/etc/init.d/apache2 restart
/etc/init.d/xplico start
```

Перейдіть за адресою _**127.0.0.1:9876**_ , використовуючи облікові дані _**xplico:xplico**_

Потім створіть **новий кейс**, у ньому створіть **новий сеанс** і **завантажте файл pcap** .

### NetworkMiner

Як і Xplico, [**NetworkMiner**](https://www.netresec.com/?page=NetworkMiner) аналізує трафік PCAP, щоб витягувати такі артефакти, як файли, зображення, електронні листи й паролі, а також збирає інформацію про хости; безкоштовна версія призначена переважно для Windows.<sup>[[7]](#references)</sup>

### NetWitness Investigator

Завантажити [**NetWitness Investigator можна тут**](https://www.rsa.com/en-us/contact-us/netwitness-investigator-freeware) **(працює у Windows)**.\
Постачальник описує безкоштовну програму як інтерактивний інструмент для аналізу мережевих сеансів і первинного сортування інцидентів зі зловмисною активністю; наразі доступ до неї пропонується через контактну форму.<sup>[[8]](#references)</sup>

### [BruteShark](https://github.com/odedshimon/BruteShark)

Задокументовані модулі BruteShark можуть витягувати облікові дані з HTTP, FTP, Telnet, IMAP і SMTP, експортувати хеші автентифікації Kerberos, NTLM, CRAM-MD5 і HTTP-Digest для Hashcat, зіставляти мережеві вузли та користувачів, витягувати DNS-запити, відновлювати сеанси TCP/UDP і вирізати файли.<sup>[[9]](#references)</sup>

### Capinfos

За замовчуванням `capinfos` з Wireshark виводить докладний звіт про файл захоплення трафіку.<sup>[[10]](#references)</sup>

```
capinfos capture.pcap
```

### Ngrep

`ngrep` шукає в корисному навантаженні пакетів за допомогою регулярних виразів і приймає фільтри BPF; `-I` читає файл захоплення трафіку у форматі, сумісному з pcap.<sup>[[11]](#references)</sup> У прикладі ці можливості поєднано для пошуку HTTP-запиту у вибраному трафіку.

```bash
ngrep -I packets.pcap "^GET" "port 80 and tcp and host 192.168 and dst host 192.168 and src host 192.168"
```

### <span class="translation-source-anchor" id="carving"></span>Вилучення файлів

Поширені методи вирізання можуть бути корисними для вилучення файлів та інформації з pcap:


{{#ref}}
../partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="capturing-credentials"></span>Перехоплення облікових даних

За допомогою [PCredz](https://github.com/lgandx/PCredz) можна витягувати облікові дані зі збереженого файлу PCAP або мережевого інтерфейсу в реальному часі.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="check-exploitsmalware"></span>Перевірка на експлойти та шкідливе ПЗ

### Suricata

**Встановлення та налаштування**

```
apt-get install suricata
apt-get install oinkmaster
echo "url = http://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz" >> /etc/oinkmaster.conf
oinkmaster -C /etc/oinkmaster.conf -o /etc/suricata/rules
```

**Перевірка pcap**

Параметр `-r` у Suricata відтворює PCAP в автономному режимі; у цьому прикладі `-k none` вимикає перевірку контрольних сум, `-v` збільшує обсяг журналювання, а `-l` задає каталог для журналів.<sup>[[13]](#references)</sup>

```
suricata -r packets.pcap -c /etc/suricata/suricata.yaml -k none -v -l log
```

Щоб налаштувати інтерфейс у режимі реального часу, налаштувати IPS вбудованим способом і ознайомитися із синтаксисом сигнатур, див. [Встановлення Suricata та правила](../../../linux-hardening/network-information/iptables-and-suricata.md#suricata). Описаний вище процес роботи з PCAP-файлами в автономному режимі залишається тут.

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap) обробляє потоки HTTP із файлів PCAP, за потреби розпаковує потоки gzip, сканує витягнуті файли за допомогою YARA, записує результат у `report.txt` і може зберігати файли, що відповідають критеріям, у каталог.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>Аналіз шкідливого програмного забезпечення

Перевірте, чи зможете знайти ознаки відомого шкідливого ПЗ:


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

Для структурованих журналів, а не PCAP, скористайтеся [аналізом з’єднань Zeek і RITA](../network-log-analysis.md#connection-durations-counts-and-beacons) та [аналізом журналів DNS](../network-log-analysis.md#dns-queries-record-types-and-domains).

## <span class="translation-source-anchor" id="other-pcap-analysis-tricks"></span>Інші прийоми аналізу pcap

Приклад захоплення трафіку з **незашифрованим витоком даних через DNSCat** див. у матеріалі [Декодування DNSCat-запитів і відновлення потоку](dnscat-exfiltration.md). Налаштування тунелю DNSCat — це окреме завдання.

{{#ref}}
wifi-pcap-analysis.md
{{#endref}}


{{#ref}}
usb-keystrokes.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Посібник користувача Wireshark: відкриття файлів захоплення трафіку](https://www.wireshark.org/docs/wsug_html_chunked/ChIOOpenSection.html)
- [2] [pcapfix — онлайн-сервіс відновлення pcap / pcapng](https://f00l.de/hacking/pcapfix.php)
- [3] [Огляд VirusTotal API v3](https://docs.virustotal.com/reference/overview)
- [4] [Гібридний аналіз](https://www.hybrid-analysis.com/)
- [5] [Аналізатор PCAP A-Packets](https://apackets.com/)
- [6] [Xplico — про програму](https://www.xplico.org/about)
- [7] [NetworkMiner](https://www.netresec.com/?page=NetworkMiner)
- [8] [Безкоштовна версія NetWitness Investigator](https://www.netwitness.com/contact-us/netwitness-investigator-freeware/)
- [9] [Репозиторій BruteShark](https://github.com/odedshimon/BruteShark)
- [10] [Довідник Wireshark `capinfos`](https://www.wireshark.org/docs/man-pages/capinfos.html)
- [11] [Документація ngrep](https://ngrep.sourceforge.net/usage.html)
- [12] [Репозиторій PCredz](https://github.com/lgandx/PCredz)
- [13] [Параметри командного рядка Suricata](https://docs.suricata.io/en/latest/command-line-options.html)
- [14] [Репозиторій YaraPcap](https://github.com/kevthehermit/YaraPcap)
- [15] [Документація Wireshark `editcap`](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [16] [Оголошення про API завантаження PacketTotal](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
