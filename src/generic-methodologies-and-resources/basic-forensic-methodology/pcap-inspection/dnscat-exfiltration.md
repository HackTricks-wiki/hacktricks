# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>Analiza PCAP DNSCat

{{#include ../../../banners/hacktricks-training.md}}

Jeśli masz plik PCAP z danymi **wykradanymi za pomocą DNSCat** (bez użycia szyfrowania), możesz być w stanie odzyskać wykradzioną zawartość.

Informacje o odrębnym zadaniu konfiguracji tunelu dowodzenia i kontroli DNSCat2 znajdziesz w artykule [Tunelowanie DNS za pomocą DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). Poniższy sposób dekodowania dotyczy przechwyconego, nieszyfrowanego ruchu.

## <span class="translation-source-anchor" id="decode-unencrypted-client-queries"></span>Dekodowanie niezaszyfrowanych zapytań klienta

W [opisie BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) odzyskano plik PNG przez dekodowanie etykiet zapytań, pomijanie metadanych protokołu i usuwanie retransmisji. Porównywanie sąsiednich ładunków było skrótem właściwym dla tego przechwycenia, a nie ogólną metodą składania strumienia.<sup>[[2]](#references)</sup>

W przypadku **niezaszyfrowanego pakietu `MSG` (`message_type = 0x01`)** pierwsze 9 zdekodowanych bajtów to `packet_id` (2), `message_type` (1), `session_id` (2), `seq` (2) i `ack` (2); wszystkie pola wielobajtowe są zapisane w sieciowej kolejności bajtów. Danymi strumienia są wyłącznie bajty znajdujące się za tym nagłówkiem. Nie stosuj tego układu do `SYN`, `FIN` ani zaszyfrowanych treści.<sup>[[1]](#references)[[4]](#references)</sup>

Najpierw wyodrębnij ruch jednego klienta, korzystając z [procedury filtrowania w Wiresharku](wireshark-tricks.md#filters), a następnie poniżej ustaw ścieżkę do przechwyconego pliku i domenę tunelu. Przykład w Pythonie 3 generuje rozdzielony tabulatorami **spis fragmentów**, zachowując dane binarne w postaci szesnastkowej i wybierając zapytania za pomocą `DNS.qr == 0`, zamiast wnioskować o kierunku na podstawie braku rekordów odpowiedzi.<sup>[[1]](#references)[[5]](#references)</sup>

<details>
<summary>Python 3: inspekcja niezaszyfrowanych fragmentów MSG bez odrzucania retransmisji</summary>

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

Ten przykład zakłada kompletne komunikaty DNS i formę zapytania `<encoded-data>.<domain>`. Zamiast tego zapytania w trybie bezpośrednim mogą używać `dnscat.<encoded-data>`. Samo wyodrębnianie zapytań nie odzyskuje danych przesyłanych z serwera do klienta w odpowiedziach DNS, których ramkowanie zależy od typu rekordu.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="reassemble-before-carving"></span>Najpierw złóż strumień, potem odzyskuj pliki

Identyczne ładunki mogą występować w różnych przesunięciach strumienia, więc deduplikacja oparta wyłącznie na zawartości może uszkodzić odzyskany plik.<sup>[[6]](#references)</sup> Zamiast tego użyj pól sesji i sekwencji protokołu:<sup>[[1]](#references)[[8]](#references)</sup>

- Rozdzielaj dane według pary punktów końcowych/domeny, czasu trwania sesji i kierunku. Użyj wymiany `SYN`, aby ustalić początkowe numery sekwencji i opcje sesji.
- Umieszczaj bajty ładunku pod odpowiadającymi im przesunięciami sekwencji. Zwiększaj oczekiwaną sekwencję o długość ładunku modulo 65536. Uwzględniaj zawijanie wartości zamiast sortowania wszystkich wartości 16-bitowych liczbowo, a brakujące zakresy oznaczaj, zamiast łączyć dane przez luki.
- Porównuj nakładające się zakresy bajtów, aby wykrywać retransmisje. Zachowuj identyczną zawartość pod różnymi przesunięciami. Losowy `packet_id` służy unikaniu buforowania DNS, a nie porządkowaniu strumienia ani deduplikacji.
- Użyj pola `ack` z przeciwnego kierunku, aby sprawdzić, które bajty zostały potwierdzone. Odróżniaj luki w przechwyceniu od bajtów, których dostarczenie zostało potwierdzone.

Gdy pole `OPT_COMMAND` (`0x20`) znajduje się w pakiecie `SYN` klienta, złożone dane strumienia zawierają pakiety poleceń: 4-bajtową długość w porządku big-endian (bez pola długości), 2-bajtowe `packed_id`, 2-bajtowe `command_id`, a następnie pola właściwe dla danego polecenia. Jedno polecenie może obejmować kilka pakietów `MSG`. Odpowiedź `COMMAND_DOWNLOAD` (`0x0003`) zawiera bajty pliku po tym nagłówku polecenia, dlatego długość polecenia należy odczytać po złożeniu strumienia, zamiast usuwać kolejny stały nagłówek z każdego pakietu DNS.<sup>[[7]](#references)</sup>

W przypadku surowych strumieni konsoli lub innych osadzonych artefaktów stosuj [odzyskiwanie plików](../partitions-file-systems-carving/file-data-carving-recovery-tools.md) dopiero po odtworzeniu strumienia. Próbka BSidesSF zawierała sygnaturę PNG po dodatkowych metadanych aplikacji, a nie bezpośrednio za każdym nagłówkiem DNSCat.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="text-oriented-decoder"></span>Dekoder zorientowany na tekst

Repozytorium [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) zawiera pomocniczy skrypt w Pythonie 3, który wyodrębnia czytelny tekst z nazw zapytań DNS dla wskazanej domeny. Pomija fragmenty, których nie można zdekodować jako UTF-8, filtruje znaki niedrukowalne i usuwa duplikaty na podstawie treści tekstu, więc **nie jest bezstratnym dekoderem strumieni plików binarnych ani dekoderem uwzględniającym kolejność**.<sup>[[3]](#references)</sup>

```bash
python3 dnscat_decoder.py sample.pcap bad_domain
```



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [dokumentacja protokołu dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [Analiza kryminalistyczna PCAP DNSCat2 – relacja z CTF BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)
- [4] [Parser i serializator pakietów dnscat2](https://github.com/iagox86/dnscat2/blob/master/server/controller/packet.rb)
- [5] [Dokumentacja warstwy DNS w Scapy](https://scapy.readthedocs.io/en/latest/api/scapy.layers.dns.html)
- [6] [BSidesSF CTF – omówienie DNSCap](https://blog.xpnsec.com/bsidessf-dnscap/)
- [7] [Protokół poleceń dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/command_protocol.md)
- [8] [Obsługa sesji dnscat2 i zawijanie numerów sekwencyjnych](https://github.com/iagox86/dnscat2/blob/master/server/controller/session.rb)
{{#include ../../../banners/hacktricks-training.md}}
