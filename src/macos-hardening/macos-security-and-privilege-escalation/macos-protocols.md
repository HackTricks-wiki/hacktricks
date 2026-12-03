# <span class="translation-source-anchor" id="macos-network-services--protocols"></span>Usługi sieciowe i protokoły macOS

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="remote-access-services"></span>Usługi dostępu zdalnego

Oto popularne usługi umożliwiające zdalny dostęp do systemów macOS.<sup>[[11]](#references)</sup>\
Możesz włączać i wyłączać te usługi w `System Settings` --> `Sharing`<sup>[[1]](#references)</sup>

- **VNC**, znane jako „Udostępnianie ekranu” (tcp:5900)
- **SSH**, określane jako „Zdalne logowanie” (tcp:22)
- **Apple Remote Desktop** (ARD), czyli „Zdalne zarządzanie” (tcp:3283, tcp:5900)
- **AppleEvent**, znany jako „Zdalne zdarzenie Apple” (tcp:3031)

Sprawdź, czy któraś z nich jest włączona, uruchamiając:

```bash
rmMgmt=$(netstat -na | grep LISTEN | grep tcp46 | grep "*.3283" | wc -l);
scrShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.5900" | wc -l);
flShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | egrep "\\*.88|\\*.445|\\*.548" | wc -l);
rLgn=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.22" | wc -l);
rAE=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.3031" | wc -l);
bmM=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.4488" | wc -l);
printf "\nThe following services are OFF if '0', or ON otherwise:\nScreen Sharing: %s\nFile Sharing: %s\nRemote Login: %s\nRemote Mgmt: %s\nRemote Apple Events: %s\nBack to My Mac: %s\n\n" "$scrShrng" "$flShrng" "$rLgn" "$rmMgmt" "$rAE" "$bmM";
```

### <span class="translation-source-anchor" id="enumerating-sharing-configuration-locally"></span>Wyliczanie lokalnej konfiguracji udostępniania

Jeśli masz już lokalną możliwość wykonywania kodu na Macu, **sprawdź skonfigurowany stan**, a nie tylko nasłuchujące gniazda. Polecenia `systemsetup` i `launchctl` zwykle informują, czy usługa jest włączona administracyjnie, a `kickstart` i `system_profiler` pomagają potwierdzić faktyczną konfigurację ARD/udostępniania:

```bash
system_profiler SPSharingDataType
sudo /usr/sbin/systemsetup -getremotelogin
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -status
sudo launchctl print-disabled system | egrep 'com.apple.screensharing|com.apple.AEServer|ssh'
```

### <span class="translation-source-anchor" id="pentesting-ard"></span>Testy penetracyjne ARD

Apple Remote Desktop (ARD) to rozszerzona wersja [Virtual Network Computing (VNC)](https://en.wikipedia.org/wiki/Virtual_Network_Computing) dostosowana do systemu macOS, oferująca dodatkowe funkcje. Istotną luką w ARD jest metoda uwierzytelniania hasła do ekranu sterowania, która uwzględnia tylko pierwsze 8 znaków hasła, co naraża je na [ataki siłowe](https://thudinh.blogspot.com/2017/09/brute-forcing-passwords-with-thc-hydra.html) z użyciem narzędzi takich jak Hydra lub [GoRedShell](https://github.com/ahhh/GoRedShell/), ponieważ domyślnie nie ma ograniczeń liczby prób.<sup>[[2]](#references)</sup>

Podatne instancje można wykryć za pomocą skryptu `vnc-info` narzędzia **nmap**. Usługi obsługujące `VNC Authentication (2)` są szczególnie podatne na ataki siłowe z powodu obcinania haseł do 8 znaków.

Aby włączyć ARD na potrzeby różnych zadań administracyjnych, takich jak eskalacja uprawnień, dostęp do interfejsu graficznego czy monitorowanie użytkowników, użyj następującego polecenia:

```bash
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -activate -configure -allowAccessFor -allUsers -privs -all -clientopts -setmenuextra -menuextra yes
```

ARD oferuje różne poziomy kontroli, w tym obserwację, współdzielone sterowanie i pełną kontrolę, a sesje pozostają aktywne nawet po zmianie hasła użytkownika. Umożliwia bezpośrednie wysyłanie poleceń Uniksa i wykonywanie ich z uprawnieniami administratora jako użytkownik administracyjny. Do istotnych funkcji należą planowanie zadań i zdalne wyszukiwanie Spotlight, umożliwiające zdalne wyszukiwanie poufnych plików na wielu komputerach przy niewielkim obciążeniu.

Z perspektywy operatora **Monterey 12.1+ zmienił sposób zdalnego włączania funkcji** w zarządzanych flotach urządzeń. Jeśli masz już kontrolę nad systemem MDM ofiary, polecenie Apple `EnableRemoteDesktop` jest często najprostszym sposobem włączenia funkcji zdalnego pulpitu w nowszych systemach. Jeśli masz już przyczółek na hoście, `kickstart` nadal przydaje się do sprawdzania lub ponownego konfigurowania uprawnień ARD z wiersza poleceń.

#### <span class="translation-source-anchor" id="apple-screen-sharing-rfb-003889--security-type-36-pre-auth-file-copy-abuse"></span>Nadużycie funkcji kopiowania plików przed uwierzytelnieniem w Apple Screen Sharing (RFB 003.889 / typ zabezpieczeń 36)

Niedawne badania nad `screensharingd` wykazały, że Apple Screen Sharing nie zawsze korzysta wyłącznie z klasycznego uwierzytelniania VNC: nowsze kompilacje obsługują **RFB `003.889`** i udostępniają **typ zabezpieczeń `36`**, w którym najpierw odbywa się uwierzytelnianie **SRP** , a **ChaCha20-Poly1305** jest instalowane dopiero po pomyślnym wykonaniu `ccsrp_server_verify_session`. Publiczny opis informuje, że błąd naprawiono w **macOS Tahoe 26.6** (**27 lipca 2026 r.**).<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

Warto zapamiętać następujący wzorzec: **obejście parsera przez nieaktualny status**: po pomyślnym odczycie 4-bajtowej długości każda gałąź obsługująca nadmiarowe dane lub błąd musi zwracać nowy błąd. W podatnych kompilacjach długość ramki SRP w porządku big-endian **`>= 32768`** sprawia, że ścieżka odrzucenia ponownie używa poprzedniego powodzenia `NetBufferRead` (`0`), przez co wywołujący ustawia sesję jako uwierzytelnioną, mimo że nie przeprowadzono weryfikacji hasła ani nie zainstalowano szyfrowania transportu. Ponieważ nieodczytane bajty pozostają we współdzielonym buforze gniazda, atakujący może **wysłać potokowo nieprawidłowe dane SRP oraz komunikaty RFB z okresu po uwierzytelnieniu w tym samym pakiecie TCP** , a zostaną one przetworzone jako **uwierzytelniony ruch jawnym tekstem**.<sup>[[8]](#references)</sup>

Po obejściu zastrzeżony dla Apple komunikat **kopiowania plików** **`0x22`** staje się **prymitywem umożliwiającym odczyt i zapis plików z uprawnieniami roota** , ponieważ `screensharingd` działa jako root:<sup>[[8]](#references)</sup>

```text
[u8 0x22][u8 sub][be32 L]
[be16 ver][be16 kind][be32 sid][be32 arg]
[L-12 bytes payload]
```

- `kind=1` / `StartFileSend`: odczyt dowolnego pliku
- `kind=2` / `StartFileReceive`: zapis dowolnego pliku
- Różne wartości `sid` pozwalają wysłać potokowo kilka transakcji w ramach jednego połączenia
- W `kind=101` (`NewItem`) ustaw bajt `14` / `arg[0]` na `0x01`, aby wskazać zwykły plik, przesunięcie danych `+42` na **niezerowy** rozmiar pliku w porządku big-endian, a przesunięcie danych `+0x5a` na żądany tryb Unix (`0600` w przypadku crontaba)

Ciekawe możliwości dalszego działania po zapisie w zapisywalnych ścieżkach obejmują **`/etc/sudoers.d/`**, **`/etc/zshenv`**, **`/Library/LaunchDaemons/`** oraz **`/var/root/.ssh/authorized_keys`**. **SIP nie zapobiega obejściu uwierzytelniania ani odczytowi plików z uprawnieniami roota**, ale blokuje niektóre miejsca docelowe zapisu, takie jak **`/var/at`**, więc wykonywanie poleceń za pomocą crona działa tylko przy wyłączonym SIP. Na hostach z domyślnie włączonym SIP należy myśleć raczej o **„zapisie pliku z uprawnieniami roota do uprzywilejowanego pliku automatycznie przetwarzanego przez system”** niż o natychmiastowym wykonaniu kodu.<sup>[[8]](#references)</sup>

Inna pułapka SRP opisana w tych samych badaniach: serwery muszą sprawdzać warunek **`A mod N != 0`** (zgodnie z RFC 5054), a nie tylko `A > 0`. Akceptacja **`A = N`** może spowodować, że wspólny sekret będzie równy zeru, podważając weryfikację hasła.<sup>[[8]](#references)</sup><sup>[[10]](#references)</sup>

**Pomysły na wykrywanie**

- Sesje typu zabezpieczeń `36`, w których długość pierwszej ramki SRP wynosi **`>= 32768`**
- Sesje, w których przetwarzanie jawnym tekstem ruchu kopiowania plików **`0x22`** rozpoczyna się przed pomyślną weryfikacją SRP lub instalacją szyfru
- Powtarzające się krótkotrwałe próby połączenia z **TCP/5900** oraz wiele wartości `sid` kopiowania plików w jednym pakiecie
- Nieoczekiwane utworzenie **`/etc/zshenv`**, **`/etc/sudoers.d/*`**, **`/Library/LaunchDaemons/*.plist`**, lub **`/var/root/.ssh/authorized_keys`** po udostępnieniu funkcji Udostępnianie ekranu

### <span class="translation-source-anchor" id="pentesting-remote-apple-events-rae--eppc"></span>Testy penetracyjne zdalnych zdarzeń Apple (RAE / EPPC)

Apple nazywa tę funkcję **zdalnym skryptowaniem aplikacji** w nowoczesnych Ustawieniach systemowych. Pod maską udostępnia ona zdalnie **Menedżer zdarzeń Apple** za pośrednictwem **EPPC** na porcie **TCP/3031** , przez usługę `com.apple.AEServer`. Palo Alto Unit 42 ponownie zwróciło na to uwagę jako na praktyczny prymityw **przemieszczania się w bok w systemie macOS** , ponieważ prawidłowe dane uwierzytelniające oraz włączona usługa RAE pozwalają operatorowi sterować skryptowalnymi aplikacjami na zdalnym Macu.<sup>[[6]](#references)</sup>

Przydatne kontrole:

```bash
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo launchctl print-disabled system | grep AEServer
lsof -nP -iTCP:3031 -sTCP:LISTEN
```

Jeśli masz już uprawnienia administratora/root na urządzeniu docelowym i chcesz je włączyć:

```bash
sudo /usr/sbin/systemsetup -setremoteappleevents on
```

Podstawowy test łączności z innego Maca:

```bash
osascript -e 'tell application "Finder" of machine "eppc://user:pass@192.0.2.10" to get name of startup disk'
```

W praktyce przypadek nadużycia nie ogranicza się do Findera. Każda **aplikacja obsługująca skrypty** , która akceptuje wymagane zdarzenia Apple, staje się zdalną powierzchnią ataku, co sprawia, że RAE jest szczególnie interesujące po kradzieży danych logowania w wewnętrznych sieciach macOS.

#### <span class="translation-source-anchor" id="recent-screen-sharing--ard-vulnerabilities-2023-2025"></span>Najnowsze luki w udostępnianiu ekranu / ARD (2023–2025)

| Rok | CVE | Komponent | Wpływ | Poprawiono w |
|------|-----|-----------|--------|----------|
|2023|CVE-2023-42940|Udostępnianie ekranu|Nieprawidłowe renderowanie sesji mogło spowodować przesłanie *niewłaściwego* pulpitu lub okna, prowadząc do wycieku poufnych informacji|macOS Sonoma 14.2.1 (grudzień 2023) <sup>[[3]](#references)</sup>|
|2024|CVE-2024-44248|Serwer udostępniania ekranu|Z powodu problemu z zarządzaniem stanem użytkownik mający dostęp do udostępniania ekranu może zobaczyć **ekran innego użytkownika**|macOS Ventura 13.7.2 / Sonoma 14.7.2 / Sequoia 15.1 (październik–grudzień 2024) <sup>[[7]](#references)</sup>|

**Wskazówki dotyczące zabezpieczeń**

* Wyłącz *Udostępnianie ekranu*/*Zarządzanie zdalne* , gdy nie jest to bezwzględnie konieczne.
* Zawsze instaluj najnowsze uaktualnienia macOS (Apple zazwyczaj udostępnia poprawki zabezpieczeń dla trzech ostatnich głównych wersji).
* Używaj **silnego hasła** *i* wymuś, aby opcja *„Przeglądarki VNC mogą sterować ekranem za pomocą hasła”* była **wyłączona** , gdy to możliwe.
* Umieść usługę za VPN-em zamiast udostępniać porty TCP 5900/3283 w Internecie.
* Dodaj regułę zapory aplikacji, aby ograniczyć `ARDAgent` do podsieci lokalnej:

  ```bash
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setblockapp /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent on
  ```

---

## <span class="translation-source-anchor" id="bonjour-protocol"></span>Protokół Bonjour

Bonjour, technologia opracowana przez Apple, umożliwia **urządzeniom w tej samej sieci wykrywanie usług oferowanych przez siebie nawzajem**. Znana również jako Rendezvous, **Zero Configuration** lub Zeroconf, technologia ta umożliwia urządzeniu dołączenie do sieci TCP/IP, **automatyczny wybór adresu IP** i rozgłaszanie swoich usług innym urządzeniom sieciowym.

Bonjour zapewnia sieciowanie bez konfiguracji, dzięki któremu urządzenia mogą:

- **Automatycznie uzyskać adres IP** , nawet jeśli w sieci nie ma serwera DHCP.
- Wykonywać **tłumaczenie nazw na adresy** bez konieczności korzystania z serwera DNS.
- **Wykrywać usługi** dostępne w sieci.

Urządzenia korzystające z Bonjour przypisują sobie **adres IP z zakresu 169.254/16** i sprawdzają, czy jest on unikatowy w sieci. Komputery Mac utrzymują wpis w tablicy routingu dla tej podsieci, co można sprawdzić za pomocą polecenia `netstat -rn | grep 169`.

W przypadku DNS Bonjour korzysta z **protokołu Multicast DNS (mDNS)**. mDNS działa przez **port 5353/UDP** i wykorzystuje **standardowe zapytania DNS** , kierując je jednak na **adres multiemisji 224.0.0.251**. Dzięki temu wszystkie nasłuchujące urządzenia w sieci mogą odbierać zapytania i odpowiadać na nie, co ułatwia aktualizowanie ich rekordów.

Po dołączeniu do sieci każde urządzenie samodzielnie wybiera nazwę, zazwyczaj zakończoną na **.local**, która może pochodzić od nazwy hosta lub być wygenerowana losowo.

Wykrywanie usług w sieci odbywa się za pomocą **DNS Service Discovery (DNS-SD)**. Wykorzystując format rekordów DNS SRV, DNS-SD używa **rekordów DNS PTR** , aby umożliwić wyświetlanie wielu usług. Klient poszukujący określonej usługi wysyła zapytanie o rekord PTR dla `<Service>.<Domain>`, otrzymując w odpowiedzi listę rekordów PTR w formacie `<Instance>.<Service>.<Domain>`, jeśli usługa jest dostępna na wielu hostach.

Narzędzie `dns-sd` można wykorzystać do **wykrywania i rozgłaszania usług sieciowych**. Oto kilka przykładów jego użycia:

### <span class="translation-source-anchor" id="searching-for-ssh-services"></span>Wyszukiwanie usług SSH

Aby wyszukać usługi SSH w sieci, użyj następującego polecenia:

```bash
dns-sd -B _ssh._tcp
```

To polecenie rozpoczyna wyszukiwanie usług \_ssh.\_tcp i wyświetla szczegółowe informacje, takie jak znacznik czasu, flagi, interfejs, domena, typ usługi i nazwa instancji.

### <span class="translation-source-anchor" id="advertising-an-http-service"></span>Rozgłaszanie usługi HTTP

Aby rozgłosić usługę HTTP, można użyć polecenia:

```bash
dns-sd -R "Index" _http._tcp . 80 path=/index.html
```

To polecenie rejestruje usługę HTTP o nazwie „Index” na porcie 80 ze ścieżką `/index.html`.

Aby następnie wyszukać usługi HTTP w sieci:

```bash
dns-sd -B _http._tcp
```

Po uruchomieniu usługa rozgłasza swoją dostępność wszystkim urządzeniom w podsieci, wysyłając komunikat o swojej obecności za pomocą multiemisji. Urządzenia zainteresowane tymi usługami nie muszą wysyłać zapytań — wystarczy, że nasłuchują tych komunikatów.

Aplikacja **Discovery - DNS-SD Browser** , dostępna w Apple App Store, oferuje bardziej przyjazny interfejs i pozwala wizualizować usługi udostępniane w sieci lokalnej.

Alternatywnie można napisać własne skrypty do przeglądania i wykrywania usług za pomocą biblioteki `python-zeroconf`. Skrypt [**python-zeroconf**](https://github.com/jstasiak/python-zeroconf) pokazuje, jak utworzyć przeglądarkę usług dla usług `_http._tcp.local.` i wyświetlać informacje o dodanych lub usuniętych usługach:

```python
from zeroconf import ServiceBrowser, Zeroconf

class MyListener:

    def remove_service(self, zeroconf, type, name):
        print("Service %s removed" % (name,))

    def add_service(self, zeroconf, type, name):
        info = zeroconf.get_service_info(type, name)
        print("Service %s added, service info: %s" % (name, info))

zeroconf = Zeroconf()
listener = MyListener()
browser = ServiceBrowser(zeroconf, "_http._tcp.local.", listener)
try:
    input("Press enter to exit...\n\n")
finally:
    zeroconf.close()
```

### <span class="translation-source-anchor" id="macos-specific-bonjour-hunting"></span>Wykrywanie usług Bonjour specyficzne dla macOS

W sieciach macOS Bonjour jest często najłatwiejszym sposobem na znalezienie **interfejsów zdalnego zarządzania** bez bezpośredniego kontaktu z celem. Usługa Apple Remote Desktop potrafi wykrywać klientów za pomocą Bonjour, więc te same dane o wykrytych urządzeniach są przydatne dla atakującego.

```bash
# Enumerate every advertised service type first
dns-sd -B _services._dns-sd._udp local

# Then look for common macOS admin surfaces
dns-sd -B _rfb._tcp local      # Screen Sharing / VNC
dns-sd -B _ssh._tcp local      # Remote Login
dns-sd -B _eppc._tcp local     # Remote Apple Events / EPPC

# Resolve a specific instance to hostname, port and TXT data
dns-sd -L "<Instance>" _rfb._tcp local
dns-sd -L "<Instance>" _eppc._tcp local
```

Więcej informacji o technikach **podszywania się pod mDNS, impersonacji i wykrywania urządzeń między podsieciami** znajdziesz na poświęconej im stronie:

{{#ref}}
../../network-services-pentesting/5353-udp-multicast-dns-mdns.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-bonjour-over-the-network"></span>Wyliczanie usług Bonjour w sieci

* **Nmap NSE** – wykrywanie usług ogłaszanych przez pojedynczy host:

  ```bash
  nmap -sU -p 5353 --script=dns-service-discovery <target>
  ```

  Skrypt `dns-service-discovery` wysyła zapytanie `_services._dns-sd._udp.local`, a następnie wylicza wszystkie ogłoszone typy usług. 

* **mdns_recon** – narzędzie w Pythonie, które skanuje całe zakresy adresów w poszukiwaniu *błędnie skonfigurowanych* responderów mDNS odpowiadających na zapytania unicastowe (przydatne do wykrywania urządzeń osiągalnych z innych podsieci lub przez WAN):

  ```bash
  git clone https://github.com/chadillac/mdns_recon && cd mdns_recon
  python3 mdns_recon.py -r 192.0.2.0/24 -s _ssh._tcp.local
  ```

  To polecenie zwróci hosty udostępniające SSH przez Bonjour poza łączem lokalnym. 

### <span class="translation-source-anchor" id="security-considerations--recent-vulnerabilities-2024-2025"></span>Kwestie bezpieczeństwa i ostatnie luki (2024–2025)

| Rok | CVE | Poziom ważności | Problem | Poprawiono w |
|------|-----|----------|-------|------------|
|2024|CVE-2024-44183|Średni|Błąd logiczny w *mDNSResponder* umożliwiał wywołanie **odmowy usługi** za pomocą spreparowanego pakietu|macOS Ventura 13.7 / Sonoma 14.7 / Sequoia 15.0 (wrzesień 2024) <sup>[[4]](#references)</sup>|
|2025|CVE-2025-31222|Wysoki|Błąd poprawności w *mDNSResponder* można było wykorzystać do **lokalnej eskalacji uprawnień**|macOS Ventura 13.7.6 / Sonoma 14.7.6 / Sequoia 15.5 (maj 2025) <sup>[[5]](#references)</sup>|

**Wskazówki dotyczące ograniczania ryzyka**

1. Ogranicz UDP 5353 do zakresu *link-local* — blokuj go lub ograniczaj jego przepustowość na kontrolerach sieci bezprzewodowych, routerach i zaporach hosta.
2. Całkowicie wyłącz Bonjour w systemach, które nie wymagają wykrywania usług:

   ```bash
   sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
   ```
3. W środowiskach, w których Bonjour jest wymagany wewnętrznie, ale nie może przekraczać granic sieci, użyj ograniczeń profilu *Odbiornik AirPlay* (MDM) lub serwera proxy mDNS.
4. Włącz **Ochronę integralności systemu (SIP)** i aktualizuj macOS — obie wymienione wyżej luki zostały szybko załatane, ale pełna ochrona wymagała włączonej funkcji SIP.

### <span class="translation-source-anchor" id="disabling-bonjour"></span>Wyłączanie Bonjour

Jeśli istnieją obawy dotyczące bezpieczeństwa lub inne powody, by wyłączyć Bonjour, można to zrobić za pomocą następującego polecenia:

```bash
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
```

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Podręcznik hakera Maca](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/ref=mt_other?_encoding=UTF8&me=&qid=)
- [2] [LockBoxx — macOS Red Teaming 206: ARD (protokół Apple Remote Desktop)](https://lockboxx.blogspot.com/2019/07/macos-red-teaming-206-ard-apple-remote.html)
- [3] [NVD — CVE-2023-42940](https://nvd.nist.gov/vuln/detail/CVE-2023-42940)
- [4] [NVD — CVE-2024-44183](https://nvd.nist.gov/vuln/detail/CVE-2024-44183)
- [5] [NVD — CVE-2025-31222](https://nvd.nist.gov/vuln/detail/CVE-2025-31222)
- [6] [Palo Alto Unit 42 — Ruch boczny w macOS: unikatowe i popularne techniki oraz przykłady z rzeczywistych ataków](https://unit42.paloaltonetworks.com/unique-popular-techniques-lateral-movement-macos/)
- [7] [Wsparcie Apple — informacje o zawartości zabezpieczeń systemu macOS Sonoma 14.7.2](https://support.apple.com/en-us/121840)
- [8] [Zdalne wykonanie kodu przed uwierzytelnieniem w udostępnianiu ekranu Apple](https://warez.sl0p.foo/apple-screensharing-rce/)
- [9] [Wsparcie Apple — informacje o zawartości zabezpieczeń systemu macOS Tahoe 26.6](https://support.apple.com/en-us/128067)
- [10] [RFC 5054 — używanie protokołu Secure Remote Password (SRP) do uwierzytelniania TLS](https://www.rfc-editor.org/rfc/rfc5054)
- [11] [Sztuka złośliwego oprogramowania na Maca, tom I: analiza — Patrick Wardle](https://taomm.org/)

{{#include ../../banners/hacktricks-training.md}}
