# <span class="translation-source-anchor" id="local-network-and-socket-triage"></span>Rozpoznanie sieci lokalnej i gniazd

{{#include ../../banners/hacktricks-training.md}}

Po uzyskaniu powłoki na hoście z systemem Linux najbardziej przydatne cele sieciowe często nie są dostępne z zewnątrz. Usługi dostępne tylko przez loopback, sieci veth, gniazda Unix, tymczasowe nasłuchujące usługi, przechwycone pakiety i lokalne reguły zapory mogą ujawnić dane uwierzytelniające lub powierzchnie ataku dostępne wyłącznie lokalnie.

Ta strona skupia się na praktycznych technikach lokalnych działań po uzyskaniu dostępu, a nie na ogólnym testowaniu penetracyjnym sieci zdalnych. Powiązane procedury opisano w sekcji [Informacje o sieci](./).

## <span class="translation-source-anchor" id="loopback-and-local-service-enumeration"></span>Rozpoznawanie usług lokalnych i dostępnych przez loopback

Zacznij od ustalenia, które usługi nasłuchują, na jakich adresach są powiązane oraz — jeśli pozwalają na to uprawnienia — jaki proces je obsługuje.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
ss -lntup
ss -lnx
ip addr
ip route
```

Ważne wzorce:

- `127.0.0.1:<port>` lub `[::1]:<port>`: domyślnie dostępne tylko z hosta.<sup>[[3]](#references)[[4]](#references)</sup>
- `0.0.0.0:<port>`: dostępne na wszystkich interfejsach IPv4, o ile ruch nie jest filtrowany.<sup>[[3]](#references)</sup>
- `10.0.0.0/8`, `172.16.0.0/12` lub `192.168.0.0/16` na interfejsach `veth*`, `docker*`, `br-*`, `cni*`: prawdopodobnie sieci kontenerów lub lokalnego laboratorium.<sup>[[23]](#references)[[24]](#references)</sup>
- Gniazda Unix w katalogach `/run`, `/var/run`, `/tmp` lub katalogach aplikacji: lokalne powierzchnie komunikacji międzyprocesowej.<sup>[[5]](#references)</sup>

W przypadku historycznego [problemu z analizą gniazda snapd, CVE-2019-7304](https://ubuntu.com/security/vulnerabilities/snap-socket-parsing) sprawdź działający demon, jego lokalne gniazdo API oraz zainstalowaną wersję pakietu lub snapa, porównując ją z poprawką dla danej dystrybucji. Błąd dotyczył walidacji przez snapd adresu gniazda klienta, a nie `snap-confine`; sam plik `snap-confine` z ustawionym bit set-user-ID ani sam numer wersji z upstreamu nie potwierdzają podatności. Ubuntu dostarczało poprawki w wersjach pakietów zależnych od wydania, a snapd mógł zostać zaktualizowany niezależnie od pakietu dystrybucyjnego. Przed oceną granicy uprzywilejowanego API sprawdź faktyczną wersję uruchomionego programu i dostępność lokalnego gniazda. Pasywne rozpoznanie nie powinno wysyłać spreparowanego żądania do gniazda ani instalować snapa.

Usługa nasłuchująca na loopback, uruchomiona za pomocą [`socat` z opcją `EXEC`](https://man7.org/linux/man-pages/man1/socat.1.html), może przekazywać dane wejściowe lokalnego klienta do osobnego programu. Zanim uznasz niestandardową usługę należącą do roota za potencjalną ścieżkę eskalacji uprawnień, powiąż nasłuchujący proces z jego poleceniem, ścieżką pliku wykonywalnego, efektywną tożsamością procesu potomnego, lokalną dostępnością i mechanizmem uwierzytelniania. Potwierdzenie błędu bezpieczeństwa pamięci lub niebezpiecznej ścieżki od danych wejściowych do polecenia wymaga dowodów dotyczących konkretnego pliku binarnego i kompilacji; sam numer portu, proces `socat` ani właściciel będący rootem tego nie potwierdzają. Pasywne rozpoznanie powinno ograniczyć się do metadanych procesów, gniazd i plików, bez wysyłania danych do usługi.

Lokalny Salt master może nasłuchiwać na portach TCP 4505 i 4506, także na loopback lub porcie hosta udostępnionym przez kontener. [Informacje o wydaniu Salt 3000.2](https://docs.saltproject.io/en/latest/topics/releases/3000.2.html) opisują lukę umożliwiającą dostęp do metod bez uwierzytelnienia, CVE-2020-11651, naprawioną w upstreamowych wersjach 2019.2.4 i 3000.2. Zanim uznasz to za potencjalną ścieżkę eskalacji, powiąż usługę nasłuchującą z faktycznym procesem `salt-master`, dostępnym interfejsem, zainstalowanym pakietem i poprawkami dostawcy oraz efektywną tożsamością w kontenerze lub na hoście; sam port ani numer wersji upstreamu nie są dowodem. Jeśli master działa w kontenerze, wpływ na uprawnienia roota hosta stanowi odrębną granicę: sprawdź, czy w kontenerze zamontowano użyteczne gniazdo API środowiska uruchomieniowego hosta i czy jest ono z niego dostępne. Aby ocenić podatność, pasywne rozpoznanie nie powinno odpytywać serwera żądań Salt ani tworzyć kontenera. Zobacz [dokumentację portów Salt](https://docs.saltproject.io/salt/install-guide/en/latest/topics/before-you-start/check-network-ports.html) i [triage interfejsu API środowiska uruchomieniowego](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md).

Mapuj lokalne porty za pomocą lekkich sond.<sup>[[6]](#references)[[7]](#references)</sup>

```bash
for p in 80 443 8000 8080 8081 9000 5000; do
  timeout 1 bash -c "echo >/dev/tcp/127.0.0.1/$p" 2>/dev/null && echo "open: $p"
done
```

Jeśli to możliwe, użyj lokalnie `nmap`.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn -p- 127.0.0.1
nmap -sT -Pn --open 127.0.0.1
```

## <span class="translation-source-anchor" id="socket-activated-services-and-inherited-network-access"></span>Usługi aktywowane przez gniazda i dziedziczony dostęp do sieci

Nasłuchujące gniazdo należące do systemd może uruchomić nieaktywną usługę przy pierwszym połączeniu. Nie odrzucaj punktu końcowego tylko dlatego, że jego demona nie ma na liście `ps`.<sup>[[29]](#references)</sup>

Mapuj adresy gniazd na aktywowane przez nie jednostki. `--all` uwzględnia nieaktywne jednostki gniazd, dlatego zestaw listę z wartościami `ActiveState` i aktywnymi nasłuchującymi gniazdami. Polecenie menedżera użytkownika obejmuje menedżera bieżącego użytkownika, a nie gniazda wszystkich użytkowników.<sup>[[30]](#references)[[1]](#references)</sup>

```bash
ss -lntup
ss -lnxp
systemctl list-sockets --all --no-pager
systemctl --user list-sockets --all --no-pager
systemctl show app.socket -p ActiveState -p Listen -p Accept -p Triggers
systemctl cat app.socket
```

Zastąp `app.socket` znalezioną jednostką i sprawdź jej cel `ACTIVATES`/`Triggers`. Przy `Accept=yes` sprawdź pasujący szablon `app@.service` i każdą aktywną instancję, zamiast zakładać, że chodzi o `app.service`.<sup>[[29]](#references)</sup> Odczytaj oba pliki jednostek i pliki uzupełniające za pomocą `cat`, a następnie porównaj załadowane właściwości z wynikiem `show`: pliki zmodyfikowane bez ponownego wczytania konfiguracji przez menedżera mogą różnić się od załadowanej konfiguracji.<sup>[[30]](#references)</sup>

```bash
systemctl cat app.service
systemctl show app.service -p User -p Group -p ExecStart -p MainPID
systemctl show app.service -p PrivateNetwork -p NetworkNamespacePath -p RestrictAddressFamilies
systemctl show app.service app.socket -p Id -p IPAddressAllow -p IPAddressDeny -p Slice
```

Sprawdź, czy zabezpieczenia nie zostały zastosowane na niewłaściwej granicy:

- **`PrivateNetwork=yes` w usłudze:** gniazda aktywacyjne zwykle pochodzą z przestrzeni nazw sieci hosta i pozostają dostępne dla odizolowanej usługi. Testuj z przestrzeni nazw gniazda, a nie z prywatnego interfejsu loopback usługi; sprawdź, czy sama jednostka gniazda nie wybiera innej przestrzeni nazw.<sup>[[29]](#references)[[31]](#references)</sup>
- **`RestrictAddressFamilies=AF_UNIX` w usłudze:** to ustawienie nie blokuje odziedziczonego gniazda TCP. Ogranicza tworzenie gniazd, a nie używanie deskryptorów przekazanych przez aktywację gniazda.<sup>[[31]](#references)[[34]](#references)</sup>
- **`IPAddressDeny=any` tylko w usłudze:** lista dozwolonych adresów IP nie filtruje deskryptorów otrzymanych przez aktywację gniazda. Zanim uznasz punkt końcowy za zablokowany, sprawdź własne listy dozwolonych i blokowanych adresów jednostki gniazda oraz jej nadrzędne slice'y. Te filtry IP nie obejmują gniazd Unix.<sup>[[32]](#references)</sup>

Po znalezieniu nasłuchującego punktu końcowego HTTP sprawdź jego osiągalność jako konto wykorzystane do uzyskania przyczółka, nie zmieniając jednostek ani reguł zapory. Żądanie może aktywować usługę.<sup>[[29]](#references)</sup> Na potrzeby tego bezpośredniego testu wyłącz korzystanie z proxy i ogranicz czas jego trwania.<sup>[[14]](#references)</sup>

```bash
curl --noproxy '*' --max-time 3 -i http://127.0.0.1:8080/
```

Odpowiedź potwierdza osiągalność, ale nie uprawnienia do wykonywania uprzywilejowanych operacji API. W zależności od sytuacji przejdź do [komunikacji przez gniazdo Unix](#unix-socket-interaction-and-command-injection) lub [wstrzykiwania poleceń przez gniazdo](socket-command-injection.md). [Jednostki usług lub gniazd z prawem zapisu](../interesting-files-permissions/write-to-root.md#service--socket-files) stanowią odrębną ścieżkę eskalacji uprawnień.

Ubuntu 24.04 LTS to praktyczny przykład generowanej konfiguracji nasłuchującego gniazda: generator gniazda SSH ustala ustawienia portu i adresu na podstawie konfiguracji demona SSH. Sprawdź pliki uzupełniające gniazda i załadowane gniazda nasłuchujące, zamiast polegać wyłącznie na pliku konfiguracyjnym demona.<sup>[[33]](#references)</sup>

## <span class="translation-source-anchor" id="hidden-veth-and-container-subnets"></span>Ukryte podsieci veth i kontenerów

Środowiska kontenerowe lub laboratoryjne często udostępniają usługi wyłącznie w podsieci mostu lub veth. Zanim uznasz usługę za nieosiągalną, wylistuj interfejsy i trasy.<sup>[[2]](#references)</sup>

```bash
ip -br addr
ip route
ip neigh
```

Znajdź prawdopodobne lokalne podsieci.<sup>[[2]](#references)</sup>

```bash
ip -o -4 addr show | awk '{print $2, $4}'
```

Ostrożnie sprawdź znalezioną podsieć.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn --open 172.17.0.0/24
nmap -sT -Pn -p 80,443,8000,8080,9000 172.17.0.0/24
```

Ta technika przydaje się, gdy panel WWW, punkt końcowy debugowania lub usługa pomocnicza są ukryte przed skanami zewnętrznymi, ale dostępne z przejętego hosta lub sieci kontenerowej.

## <span class="translation-source-anchor" id="notebook-service-tokens-across-user-boundaries"></span>Tokeny usługi notebooka przekraczające granice użytkowników

Usługa notebooka nasłuchująca na interfejsie loopback może uwierzytelniać się za pomocą tokenu startowego wypisywanego w wyjściu procesu. Jeśli to wyjście zostanie przekierowane do dziennika dostępnego do odczytu dla innego konta lokalnego, token może przekroczyć granicę użytkowników i umożliwić wykonanie kodu na koncie serwera notebooka. Zanim uznasz ścieżkę dziennika za trop prowadzący do eskalacji uprawnień, zestaw ze sobą właściciela procesu nasłuchującego, miejsce docelowe dziennika i jego uprawnienia, bieżącą konfigurację tokenu oraz mechanizmy kontroli dostępu do notebooka. Podczas pasywnego rozpoznania sprawdź metadane dzienników; nie wyświetlaj tokenów ani nie łącz się z usługą tylko po to, by sklasyfikować hosta.

Usługa Jupyter Lab może też ujawniać swój token w czytelnym pliku systemd `ExecStart` lub w wierszu poleceń działającego procesu (`ps auxww`), a nie tylko w dziennikach startowych. W opisywanym przykładzie `User=analyst` i `--ServerApp.token` wskazywały zarówno poświadczenie, jak i konto, za którym działał proces nasłuchujący na `127.0.0.1:8888`. Dostęp do hosta, token oraz `ssh -L 8888:127.0.0.1:8888 user@host` umożliwiały dostęp do terminala Jupyter Lab z uprawnieniami tego użytkownika usługi. Sprawdź łącznie efektywnego użytkownika jednostki, argumenty procesu, nasłuchiwany port i ważność tokenu; samo nasłuchiwanie na interfejsie loopback nie stanowi granicy autoryzacji.<sup>[[28]](#references)</sup>

## <span class="translation-source-anchor" id="local-pivot-with-socat-or-ssh"></span>Lokalne przekierowanie za pomocą socat lub SSH

Jeśli usługa nasłuchuje na interfejsie loopback, udostępnij ją przez dozwolony kanał zamiast zmieniać samą usługę.

Przekieruj lokalną usługę HTTP za pomocą SSH.<sup>[[11]](#references)</sup>

```bash
ssh -L 8080:127.0.0.1:8080 user@target
```

Połącz port lokalny za pomocą `socat`, jeśli masz już dostęp do powłoki.<sup>[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18080,fork,reuseaddr TCP:127.0.0.1:8080
```

Przekieruj gniazdo Uniksa na TCP na potrzeby lokalnych testów.<sup>[[5]](#references)[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18081,fork,reuseaddr UNIX-CONNECT:/run/app/app.sock
```

Samo w sobie nie wykorzystuje to żadnej podatności. Udostępnia powierzchnię dostępną tylko lokalnie Twoim narzędziom, dzięki czemu możesz komunikować się z nią jak ze zwykłą usługą.

## <span class="translation-source-anchor" id="banner-grabbing-and-simple-protocols"></span>Pozyskiwanie banerów i proste protokoły

Nie każda usługa używa HTTP. Wiele lokalnych usług ujawnia wystarczająco dużo informacji w banerze lub za pomocą jednoliniowego protokołu.

Podstawowe sondy.<sup>[[13]](#references)</sup>

```bash
nc -nv 127.0.0.1 9000
printf 'help\n' | nc -nv 127.0.0.1 9000
printf 'version\n' | nc -nv 127.0.0.1 9000
```

Test HTTP bez przeglądarki.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' | nc -nv 127.0.0.1 8080
curl -i http://127.0.0.1:8080/
```

W przypadku TLS.<sup>[[14]](#references)[[15]](#references)</sup>

```bash
openssl s_client -connect 127.0.0.1:8443 -servername localhost
curl -k -i https://127.0.0.1:8443/
```

Celem jest ustalenie protokołu, schematu uwierzytelniania i wersji, a także tego, czy usługa ufa lokalnym klientom.

W przypadku procesu nasłuchującego aiohttp sprawdź konfigurację tras statycznych, a także wersję. CVE-2024-23334 dotyczy wersji aiohttp starszych niż 3.9.2, gdy trasa statyczna ma włączone `follow_symlinks=True`: żądania kierowane do tej trasy mogą odczytywać pliki spoza katalogu głównego zasobów statycznych. Jeśli usługa działa jako root, może udostępniać pliki czytelne dla roota, o ile trasa jest osiągalna. Sam baner wersji lub powiązanie z interfejsem loopback nie potwierdzają podatnej konfiguracji ani dostępu do plików.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="capturing-loopback-traffic"></span>Przechwytywanie ruchu loopback

Ruch lokalny może ujawniać nagłówki, tokeny typu bearer, dane uwierzytelniające Basic Auth lub sekrety specyficzne dla aplikacji.<sup>[[17]](#references)[[25]](#references)</sup> Przechwytuj ruch wyłącznie w autoryzowanych środowiskach.

Przechwyć ruch HTTP loopback.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -A -s0 'tcp port 80 or tcp port 8080'
```

Przechwyć ruch konkretnej usługi lokalnej.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/loopback.pcap 'tcp port 8080'
```

Odczytaj dane Basic Auth z przechwyconego lub zapisnego w logu nagłówka.<sup>[[17]](#references)[[18]](#references)</sup>

```bash
printf '%s' 'dXNlcjpwYXNz' | base64 -d
```

Przydatne ciągi do wyszukania w zrzutach tekstowych:

```bash
grep -Ei 'Authorization:|Cookie:|Bearer|Basic|token|api[_-]?key|password' /tmp/capture.txt
```

## <span class="translation-source-anchor" id="tls-key-logging"></span>Rejestrowanie kluczy TLS

Jeśli w laboratorium możesz kontrolować środowisko procesu klienta, `SSLKEYLOGFILE` może umożliwić odszyfrowanie sesji TLS w Wiresharku lub zgodnych narzędziach.<sup>[[19]](#references)[[20]](#references)</sup> Przydaje się to do analizy lokalnego ruchu HTTPS bez atakowania samego TLS.

Uruchom klienta z włączonym rejestrowaniem kluczy.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
export SSLKEYLOGFILE=/tmp/sslkeys.log
curl -k https://127.0.0.1:8443/
ls -l /tmp/sslkeys.log
```

W tym samym czasie przechwyć ruch.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/tls.pcap 'tcp port 8443'
```

Następnie wczytaj `/tmp/tls.pcap` i `/tmp/sslkeys.log` do Wiresharka. Działa to tylko wtedy, gdy biblioteka klienta obsługuje rejestrowanie kluczy w stylu NSS i możesz ustawić zmienne środowiskowe przed nawiązaniem połączenia.<sup>[[20]](#references)[[21]](#references)</sup>

## <span class="translation-source-anchor" id="unix-socket-interaction-and-command-injection"></span>Interakcja z gniazdami Unix i wstrzykiwanie poleceń

Gniazda Unix to lokalne punkty końcowe IPC.<sup>[[5]](#references)</sup> Mogą udostępniać interfejsy API HTTP, własne protokoły lub niebezpieczne procedury obsługi poleceń.<sup>[[12]](#references)[[14]](#references)</sup>

Gniazdo należące do roota z uprawnieniem zapisu dla grupy wyznacza granicę autoryzacji, ale samo w sobie nie jest podatnością. Porównaj jego grupę i tryb uprawnień z bieżącym kontem, ustal, który proces nasłuchuje, i sprawdź, jakie dane proces ten akceptuje od klientów, zanim ocenisz ryzyko. W szczególności uprzywilejowana usługa wykonująca przesłany kod PHP może przekroczyć kolejną granicę, jeśli ufa również ścieżce `php.ini` wskazanej przez wywołującego lub pozwala mu zmieniać `disable_functions` albo `open_basedir`; sprawdź efektywną konfigurację i ścieżkę walidacji usługi. [Przewodnik po konfiguracji PHP](../../network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/README.md) wyjaśnia te dyrektywy. Same metadane gniazda nie potwierdzają możliwości wykonania kodu.

Znajdź gniazda.<sup>[[1]](#references)[[5]](#references)</sup>

```bash
ss -lnx
find /run /var/run /tmp -type s -ls 2>/dev/null
```

Nawiąż interakcję z HTTP przez gniazdo Unix.<sup>[[14]](#references)</sup>

```bash
curl --unix-socket /run/app/app.sock http://localhost/
curl --unix-socket /run/app/app.sock -i http://localhost/admin
```

Nawiąż interakcję z surowym gniazdem.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
printf 'status\n' | socat - UNIX-CONNECT:/run/app/app.sock
printf 'help\n' | nc -U /run/app/app.sock
```

Jeśli dane wejściowe gniazda kontrolowane przez użytkownika są przekazywane do powłoki lub uprzywilejowanego pomocnika, może dojść do wstrzyknięcia poleceń.<sup>[[26]](#references)</sup> Zobacz [Wstrzykiwanie poleceń przez gniazdo](socket-command-injection.md), aby zapoznać się z konkretnym przykładem.

## <span class="translation-source-anchor" id="nftables-review-and-authorized-rule-changes"></span>Przegląd nftables i autoryzowane zmiany reguł

Lokalne reguły zapory mogą wyjaśniać, dlaczego usługa jest widoczna lokalnie, ale zablokowana zdalnie, albo dlaczego wysoki numer portu wydaje się nieosiągalny z jednego interfejsu.<sup>[[22]](#references)</sup>

Przejrzyj reguły.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset
sudo nft list tables
sudo nft list chains
```

Poszukaj reguł odrzucających ruch do portu docelowego.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset | grep -Ei 'drop|reject|dport|tcp|udp'
```

W autoryzowanym środowisku laboratoryjnym usuń konkretną regułę blokującą, podając jej uchwyt.<sup>[[22]](#references)</sup>

```bash
sudo nft -a list chain inet filter input
sudo nft delete rule inet filter input handle <handle>
```

Zamiast opróżniać całe tabele, usuwaj dokładną regułę wskazaną uchwytem. Technika polega na zidentyfikowaniu konkretnego filtra powodującego dane zachowanie i zmianie tylko tej reguły.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="quick-workflow"></span>Szybki przebieg pracy

```bash
ss -lntup
ss -lnx
ip -br addr
ip route
nmap -sT -Pn --open 127.0.0.1
find /run /var/run /tmp -type s -ls 2>/dev/null
sudo nft list ruleset 2>/dev/null | head -n 80
```

Priorytetowo traktuj usługi dostępne tylko lokalnie, działające z większymi uprawnieniami, udostępniające funkcje administracyjne/debugowania lub ufające klientom z pętli zwrotnej/sieci kontenerowej.



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [ss(8) — strona podręcznika systemu Linux](https://man7.org/linux/man-pages/man8/ss.8.html)
- [2] [ip(8) — strona podręcznika systemu Linux](https://man7.org/linux/man-pages/man8/ip.8.html)
- [3] [ip(7) — strona podręcznika systemu Linux](https://man7.org/linux/man-pages/man7/ip.7.html)
- [4] [RFC 4291: architektura adresowania IP w wersji 6](https://www.rfc-editor.org/info/rfc4291/)
- [5] [unix(7) — strona podręcznika systemu Linux](https://man7.org/linux/man-pages/man7/unix.7.html)
- [6] [Przekierowania (podręcznik referencyjny Bash)](https://www.gnu.org/s/bash/manual/html_node/Redirections.html)
- [7] [wywołanie timeout (GNU Coreutils)](https://www.gnu.org/s/coreutils/timeout)
- [8] [Techniki skanowania portów (przewodnik referencyjny Nmap)](https://nmap.org/book/man-port-scanning-techniques.html)
- [9] [Wykrywanie hostów (przewodnik referencyjny Nmap)](https://nmap.org/book/man-host-discovery.html)
- [10] [Określanie portów i kolejność skanowania (przewodnik referencyjny Nmap)](https://nmap.org/book/man-port-specification.html)
- [11] [ssh(1) — strona podręcznika systemu Linux](https://man7.org/linux/man-pages/man1/ssh.1.html)
- [12] [socat(1) — strona podręcznika systemu Linux](https://www.man7.org/linux/man-pages/man1/socat.1.html)
- [13] [nc(1) — strona podręcznika OpenBSD](https://man.openbsd.org/nc.1)
- [14] [curl command line tool manual](https://curl.se/docs/manpage.html?category=23)
- [15] [openssl-s_client — dokumentacja OpenSSL](https://docs.openssl.org/3.0/man1/openssl-s_client/)
- [16] [tcpdump(8) — strona podręcznika systemu Linux](https://man7.org/linux/man-pages/man8/tcpdump.8.html)
- [17] [RFC 7617: schemat uwierzytelniania HTTP „Basic”](https://www.rfc-editor.org/rfc/rfc7617.html)
- [18] [wywołanie base64 (GNU Coreutils)](https://www.gnu.org/software/coreutils/manual/html_node/base64-invocation.html)
- [19] [openssl-env — dokumentacja OpenSSL](https://docs.openssl.org/master/man7/openssl-env/)
- [20] [TLS — wiki Wireshark](https://wiki.wireshark.org/tls)
- [21] [Podręcznik użytkownika Wireshark](https://www.wireshark.org/docs/wsug_html/)
- [22] [Podręcznik nftables](https://netfilter.org/projects/nftables/manpage.html)
- [23] [Przydzielanie adresów dla sieci prywatnych (RFC 1918)](https://www.rfc-editor.org/rfc/rfc1918.html)
- [24] [ip-link(8) — strona podręcznika systemu Linux](https://man7.org/linux/man-pages/man8/ip-link.8.html)
- [25] [Struktura autoryzacji OAuth 2.0: użycie tokenu okaziciela (RFC 6750)](https://www.rfc-editor.org/rfc/rfc6750.html)
- [26] [CWE-78: Nieprawidłowa neutralizacja znaków specjalnych używanych w poleceniu systemu operacyjnego](https://cwe.mitre.org/data/definitions/78.html)
- [27] [Komunikat opiekuna aiohttp: przechodzenie poza katalog przy obsłudze tras statycznych z follow_symlinks](https://github.com/aio-libs/aiohttp/security/advisories/GHSA-5h86-8mv2-jq9f)
- [28] [HTB: DevHub — ujawnienie tokenu Jupyter przez systemd i argumenty procesów](https://0xdf.gitlab.io/2026/10/10/htb-devhub.html)
- [29] [systemd.socket — konfiguracja jednostek gniazd](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
- [30] [systemctl — analiza jednostek, gniazd i załadowanych właściwości](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)
- [31] [systemd.exec — przestrzenie nazw sieci i ograniczenia rodzin adresów](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [32] [systemd.resource-control — listy dostępu IP dla gniazd i usług](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
- [33] [Ubuntu: sshd korzysta teraz z aktywacji opartej na gniazdach](https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189)
- [34] [Linux Audit: ustawienie RestrictAddressFamilies](https://linux-audit.com/systemd/settings/units/restrictaddressfamilies/)
{{#include ../../banners/hacktricks-training.md}}
