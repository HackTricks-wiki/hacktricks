# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>Аналіз pcap-файлів DNSCat

{{#include ../../../banners/hacktricks-training.md}}

Якщо у вас є PCAP із даними, **викраденими за допомогою DNSCat** (без шифрування), можливо, вам вдасться відновити викрадений вміст.

Окреме завдання з налаштування тунелю керування DNSCat2 описано в матеріалі [DNS-тунелювання за допомогою DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). Наведене нижче декодування стосується перехопленого незашифрованого трафіку.

## <span class="translation-source-anchor" id="decode-unencrypted-client-queries"></span>Декодування незашифрованих запитів клієнта

У [звіті BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) відновили PNG, декодуючи мітки запитів, пропускаючи метадані протоколу та видаляючи повторні передавання. Порівняння сусідніх корисних навантажень було специфічним для цього захоплення трафіку спрощеним методом, а не універсальною збіркою потоку.<sup>[[2]](#references)</sup>

Для **незашифрованого пакета `MSG` (`message_type = 0x01`)** перші 9 декодованих байтів — це `packet_id` (2), `message_type` (1), `session_id` (2), `seq` (2) і `ack` (2); усі багатобайтові поля мають мережевий порядок байтів. Лише байти після цього заголовка є даними потоку. Не застосовуйте цей формат до `SYN`, `FIN` або зашифрованих тіл.<sup>[[1]](#references)[[4]](#references)</sup>

Спочатку відфільтруйте трафік одного клієнта за допомогою [процедури фільтрування у Wireshark](wireshark-tricks.md#filters), а потім укажіть нижче шлях до файлу захоплення та домен тунелю. Приклад для Python 3 виводить табуляцією розділений **перелік фрагментів**, зберігаючи двійкові корисні навантаження у шістнадцятковому форматі та вибираючи запити за умовою `DNS.qr == 0`, а не визначаючи напрямок за відсутністю записів відповідей.<sup>[[1]](#references)[[5]](#references)</sup>

<details>
<summary>Python 3: аналіз незашифрованих фрагментів MSG без відкидання повторних передавань</summary>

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

Цей приклад передбачає повні повідомлення DNS і форму запиту `<encoded-data>.<domain>`. Запити у прямому режимі натомість можуть використовувати `dnscat.<encoded-data>`. Витягування лише запитів не відновлює дані від сервера до клієнта з відповідей DNS, оскільки їхнє обрамлення залежить від типу запису.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="reassemble-before-carving"></span>Спочатку зберіть потік, потім видобувайте дані

Однакові корисні навантаження можуть бути дійсними за різних зсувів у потоці, тому дедуплікація лише за вмістом може пошкодити відновлений файл.<sup>[[6]](#references)</sup> Натомість використовуйте поля сеансу та послідовності протоколу:<sup>[[1]](#references)[[8]](#references)</sup>

- Розділяйте дані за кожною парою кінцевих точок і доменом, часом існування сеансу та напрямком. Використовуйте обмін `SYN`, щоб визначити початкові номери послідовності й параметри сеансу.
- Розміщуйте байти корисного навантаження за їхніми зсувами послідовності. Збільшуйте очікуваний номер послідовності на довжину корисного навантаження за модулем 65536. Ураховуйте циклічне переповнення, а не сортуйте всі 16-бітні значення чисельно; позначайте відсутні діапазони, а не з'єднуйте дані через розриви.
- Порівнюйте діапазони байтів, що перекриваються, щоб виявити повторні передавання. Зберігайте однаковий вміст за різних зсувів. Рандомізований `packet_id` потрібен для уникнення кешування DNS, а не для впорядкування потоку чи дедуплікації.
- Використовуйте `ack` зворотного напрямку, щоб перевірити, які байти було підтверджено. Не змішуйте пропуски в захопленні трафіку з байтами, доставку яких підтверджено.

Якщо `SYN` клієнта містить `OPT_COMMAND` (`0x20`), зібрані дані потоку містять командні пакети: 4-байтову довжину у порядку від старшого байта до молодшого (без поля довжини), 2-байтовий `packed_id`, 2-байтовий `command_id`, а потім поля, специфічні для команди. Одна команда може охоплювати кілька пакетів `MSG`. Відповідь `COMMAND_DOWNLOAD` (`0x0003`) містить байти файлу після цього заголовка команди, тому довжину команди слід розбирати після збирання потоку, а не видаляти ще один фіксований заголовок із кожного DNS-пакета.<sup>[[7]](#references)</sup>

Для необроблених потоків консолі чи інших вбудованих артефактів застосовуйте [витягування файлів](../partitions-file-systems-carving/file-data-carving-recovery-tools.md) лише після відновлення потоку. Зразок BSidesSF містив сигнатуру PNG після додаткових метаданих програми, а не відразу після кожного заголовка DNSCat.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="text-oriented-decoder"></span>Текстовий декодер

У репозиторії [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) є допоміжний інструмент для Python 3, який витягує читабельний текст з імен DNS-запитів для вказаного домену. Він пропускає фрагменти, які не вдається декодувати як UTF-8, відфільтровує недруковані символи й усуває дублікати за текстовим вмістом, тож **це не потоковий декодер бінарних файлів або потоків із відстеженням послідовності без втрат**.<sup>[[3]](#references)</sup>

```bash
python3 dnscat_decoder.py sample.pcap bad_domain
```



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [документація протоколу dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [аналіз PCAP-файлу DNSCat — змагання BSidesSF 2017 CTF](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [Декодер DNScat](https://github.com/josemlwdf/DNScat-Decoder)
- [4] [Парсер і серіалізатор пакетів dnscat2](https://github.com/iagox86/dnscat2/blob/master/server/controller/packet.rb)
- [5] [Довідник DNS-рівня Scapy](https://scapy.readthedocs.io/en/latest/api/scapy.layers.dns.html)
- [6] [BSidesSF CTF — розбір DNSCap](https://blog.xpnsec.com/bsidessf-dnscap/)
- [7] [Протокол команд dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/command_protocol.md)
- [8] [Обробка сеансів dnscat2 і переповнення лічильника послідовності](https://github.com/iagox86/dnscat2/blob/master/server/controller/session.rb)
{{#include ../../../banners/hacktricks-training.md}}
