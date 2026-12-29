# <span class="translation-source-anchor" id="traffic-capture-firewall-and-egress-triage"></span>Analiza ruchu, zapory i połączeń wychodzących

{{#include ../../banners/hacktricks-training.md}}

Po zlokalizowaniu [lokalnych nasłuchujących usług i gniazd Unix](local-network-and-socket-triage.md) sprawdź, przez które interfejsy przepływa ich ruch oraz które reguły zapory lub serwera proxy wpływają na dostępność. Usługa dostępna wyłącznie przez pętlę zwrotną może przesyłać poufne nagłówki HTTP, nawet jeśli nie można się z nią połączyć z innego hosta.

## <span class="translation-source-anchor" id="check-capture-permissions-and-choose-an-interface"></span>Sprawdź uprawnienia do przechwytywania i wybierz interfejs

```bash
ip -br addr
ip route
getcap "$(command -v dumpcap)" 2>/dev/null
tcpdump -D 2>/dev/null
```

Program `dumpcap` może mieć uprawnienia do przechwytywania pakietów, nawet jeśli bieżący użytkownik nie ma dostępu do sudo. Sprawdź rzeczywiste uprawnienia programu i uprawnienia grup. Przechwytuj ruch z jak najmniejszej liczby interfejsów, przez jak najkrótszy czas i z użyciem filtra; zapis przechwyconych pakietów może zawierać dane logowania lub dane osobowe.

```bash
sudo tcpdump -i lo -s 0 -w /tmp/loopback.pcap 'tcp port 8080'
tshark -r /tmp/loopback.pcap -Y 'http.request' -T fields -e ip.src -e http.host -e http.request.uri
tcpflow -r /tmp/loopback.pcap 2>/dev/null
```

`tcpflow` odtwarza strumienie TCP w postaci jawnej; `tshark` może filtrować przechwycony ruch i wyodrębniać z niego pola. W przypadku ruchu TLS odszyfrowanie wymaga kluczy punktu końcowego albo obsługiwanego klienta skonfigurowanego do używania `SSLKEYLOGFILE` przed nawiązaniem połączenia. Ten proces opisano na [stronie analizy lokalnej sieci](local-network-and-socket-triage.md#tls-key-logging). Nie zakładaj, że zaszyfrowany zapis przechwyconych pakietów da się odczytać jako tekst jawny.

Zapisane artefakty incydentu mogą zmienić tę ocenę. [Zrzut pamięci procesu w systemie Linux jest obrazem jego pamięci](https://man7.org/linux/man-pages/man5/core.5.html), w której może pozostać klucz sesji; jeśli czytelny zrzut i zapis przechwyconych pakietów pochodzą z tego samego procesu i sesji, analityk może być w stanie odszyfrować ten ruch. Najpierw zinwentaryzuj ścieżki do artefaktów i uprawnienia, a następnie osobno zweryfikuj tożsamość procesu, czas przechwycenia, protokół i format klucza. Odszyfrowany ruch lub odzyskane archiwum to wskazówka dotycząca ujawnienia danych, a nie dowód dostępu do konta innej osoby: wszelkie fragmenty klucza SSH trzeba jeszcze odtworzyć, dopasować do odpowiedniego klucza publicznego i sprawdzić, czy zaakceptuje je polityka SSH danego konta. Nie umieszczaj zawartości zrzutów pamięci ani przechwyconych pakietów w wynikach szeroko zakrojonej enumeracji.

## <span class="translation-source-anchor" id="identify-firewall-layers"></span>Ustal warstwy zapory

```bash
sudo nft list ruleset 2>/dev/null
sudo iptables-save 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null
```

`nftables` i `iptables` mogą być udostępniane za pośrednictwem nakładek dystrybucji, takich jak UFW lub firewalld. Odczytaj aktywne reguły oraz trwale zapisaną konfigurację nakładki; reguła widoczna w jednej reprezentacji mogła zostać wygenerowana przez inne narzędzie. Zanim przypiszesz blokadę usługi konkretnej regule, sprawdź interfejs, kierunek, źródło, cel, protokół, port i stan połączenia. Ukierunkowany przykład znajdziesz w [przeglądzie reguł nftables](local-network-and-socket-triage.md#nftables-review-and-authorized-rule-changes).

Opis reguł znajdziesz w [łańcuchach, filtrowaniu i trwałym zapisywaniu konfiguracji iptables](iptables-and-suricata.md#iptables). Informacje o instalacji IDS/IPS, konfiguracji trybu inline i sygnaturach znajdziesz w [konfiguracji i regułach Suricaty](iptables-and-suricata.md#suricata).

## <span class="translation-source-anchor" id="test-egress-and-proxy-behavior"></span>Testuj ruch wychodzący i działanie serwera proxy

```bash
ip route get 1.1.1.1
getent hosts example.com
curl -I --connect-timeout 3 https://example.com/
printenv http_proxy https_proxy all_proxy no_proxy 2>/dev/null
```

Rozróżnij błąd DNS od błędu TCP, TLS lub serwera proxy. Testuj konkretny cel i protokół istotne dla oceny; osiągalność przez ICMP nie oznacza, że dozwolony jest ruch TCP lub UDP. Jeśli skonfigurowano serwer proxy, porównaj zamierzone żądanie kierowane przez proxy z żądaniem do tego samego celu z uwzględnieniem właściwych reguł `no_proxy`. Lokalne przekierowanie portu może też udostępnić usługę dostępną przez pętlę zwrotną w innym miejscu. Jeśli widok zapory nie zgadza się z zaobserwowaną ekspozycją, sprawdź aktywne nasłuchujące usługi i tunele SSH.
{{#include ../../banners/hacktricks-training.md}}
