# <span class="translation-source-anchor" id="local-ntlm-reflection-via-smb-arbitrary-port"></span>Lokalne odbicie NTLM przez SMB na dowolnym porcie

{{#include ../../banners/hacktricks-training.md}}

Nowsze kompilacje systemu Windows wprowadziły **obsługę alternatywnych portów TCP przez klienta SMB**. Funkcję tę można wykorzystać do przekształcenia **lokalnego uwierzytelniania NTLM** w **eskalację lokalnych uprawnień do poziomu SYSTEM** , jeśli atakujący może:<sup>[[1]](#references)</sup>

1. Otworzyć połączenie SMB z kontrolowanym przez atakującego nasłuchującym serwerem na **porcie innym niż 445**
2. Utrzymać to połączenie TCP
3. Skłonić **uprzywilejowanego lokalnego klienta** do uzyskania dostępu do **tej samej ścieżki udziału SMB**
4. Przekazać uzyskane **lokalne uwierzytelnianie NTLM** z powrotem do rzeczywistej usługi SMB komputera

To właśnie ten mechanizm leży u podstaw **CVE-2026-24294**, załatanej w **marcu 2026 r.**.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="why-it-works"></span>Dlaczego to działa

Starszy trik odbicia CMTI / serializowanego SPN został opisany tutaj:

{{#ref}}
../ntlm/README.md
{{#endref}}

Ten nowszy wariant **nie** wymaga marshallowanej nazwy hosta. Zamiast tego wykorzystuje dwa zachowania klienta SMB:<sup>[[1]](#references)</sup>

- **Obsługa alternatywnych portów** w systemach **Windows 11 24H2** i **Windows Server 2025**, udostępniona użytkownikom za pomocą `net use \\host\share /tcpport:<port>`
- **Ponowne używanie / multipleksowanie połączeń SMB**, dzięki któremu wiele uwierzytelnionych sesji może korzystać z tego samego połączenia TCP

Oznacza to, że użytkownik z niskimi uprawnieniami może najpierw utworzyć połączenie TCP z klienta SMB do serwera SMB atakującego na wysokim porcie, a następnie skłonić uprzywilejowaną usługę do uzyskania dostępu do **dokładnie tej samej ścieżki UNC**. Jeśli system Windows zdecyduje się ponownie użyć istniejącego połączenia TCP, uprzywilejowana wymiana NTLM zostanie wysłana przez transport kontrolowany przez atakującego i będzie można przekazać ją do lokalnego serwera SMB.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="preconditions"></span>Warunki wstępne

- System docelowy obsługuje alternatywne porty SMB:<sup>[[2]](#references)</sup>
  - **Windows 11 24H2** lub nowszy
  - **Windows Server 2025** lub nowszy
- Atakujący może uruchomić lokalny lub zdalny serwer SMB na wybranym wysokim porcie
- Atakujący może skłonić uprzywilejowaną usługę do uzyskania dostępu do ścieżki UNC
- Uprzywilejowane uwierzytelnianie musi być **lokalnym uwierzytelnianiem NTLM**
- System docelowy musi umożliwiać przekazanie uwierzytelnienia:<sup>[[1]](#references)</sup>
  - Według zgłoszenia Synacktiv domyślnie działało to w systemie **Windows Server 2025**
  - Ich łańcuch ataku **nie** działał w systemie **Windows 11 24H2** , ponieważ domyślnie wymusza się w nim podpisywanie wychodzącego ruchu SMB

## <span class="translation-source-anchor" id="userland-and-internals"></span>Tryb użytkownika i wnętrze systemu

Z poziomu wiersza poleceń funkcja wydaje się prosta:

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

Programowo klient używa `WNetAddConnection4W` z nieudokumentowanymi danymi `lpUseOptions`. Odpowiednią opcją jest `TraP` (parametry transportu), która ostatecznie trafia przez FSCTL do klienta SMB w jądrze i jest analizowana przez `mrxsmb`.<sup>[[1]](#references)[[3]](#references)</sup>

Ważne uwagi praktyczne:<sup>[[1]](#references)</sup>

- **Składnia UNC nadal nie ma pola portu**
- **`net use` działa w ramach sesji logowania**
- Obejście nadal działa, ponieważ **połączenie TCP i sesja SMB to odrębne obiekty**
- Ponowne użycie **tej samej ścieżki udziału** jest konieczne, jeśli wykorzystanie luki zależy od ponownego użycia przez klienta SMB wcześniej utworzonego połączenia TCP

## <span class="translation-source-anchor" id="exploitation-flow"></span>Przebieg ataku

### <span class="translation-source-anchor" id="1-create-the-attacker-controlled-smb-transport"></span>1. Utwórz kontrolowany przez atakującego transport SMB

Uruchom serwer SMB na wysokim porcie i spraw, by Windows się z nim połączył:

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

Serwer może zaakceptować dowolną parę danych uwierzytelniających, którą kontrolujesz, na przykład `user:user`. Celem tego kroku nie jest jeszcze eskalacja uprawnień, lecz skłonienie klienta SMB systemu Windows do otwarcia i utrzymania możliwego do ponownego użycia połączenia TCP z twoim nasłuchującym serwerem.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2-coerce-a-privileged-service-to-the-same-unc-path"></span>2. Wymuś połączenie uprzywilejowanej usługi z tą samą ścieżką UNC

Użyj mechanizmu wymuszającego uwierzytelnienie, takiego jak **PetitPotam** , wobec **tej samej** ścieżki `\\192.168.56.3\share`. Jeśli wymuszony klient ma uprawnienia, a nazwa docelowa jest lokalna (`localhost` lub lokalny adres IP/nazwa hosta), Windows przeprowadza **lokalne uwierzytelnianie NTLM**.

Ponieważ połączenie TCP jest ponownie używane, ta uprzywilejowana wymiana NTLM trafia do usługi SMB atakującego, zamiast bezpośrednio do rzeczywistego lokalnego serwera SMB.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="3-relay-the-privileged-authentication-back-to-local-smb"></span>3. Przekaż uprzywilejowane uwierzytelnianie z powrotem do lokalnego SMB

Kontrolowana przez atakującego usługa SMB przekazuje uprzywilejowaną wymianę NTLM do `ntlmrelayx.py`, który przekazuje ją do rzeczywistego nasłuchującego serwera SMB komputera i uzyskuje sesję jako `NT AUTHORITY\SYSTEM`.<sup>[[1]](#references)</sup>

Typowe narzędzia wymienione w publicznym opisie:<sup>[[1]](#references)</sup>

- `smbserver.py` na niestandardowym porcie, aby odebrać uprzywilejowane uwierzytelnienie przez ponownie używane połączenie TCP
- `ntlmrelayx.py` do przekazania przechwyconego uwierzytelnienia NTLM do lokalnego SMB
- `PetitPotam.exe` lub inny mechanizm wymuszający uwierzytelnienie, aby wymusić uprzywilejowane uwierzytelnienie

## <span class="translation-source-anchor" id="operator-notes"></span>Uwagi dla operatora

- To technika **lokalnej eskalacji uprawnień** , a nie ogólny trik zdalnego przekazywania uwierzytelnienia<sup>[[1]](#references)</sup>
- Kontrolowana przez atakującego usługa SMB musi obsłużyć uprzywilejowane uwierzytelnienie w ramach **tego samego połączenia TCP** , które pierwotnie wykorzystano do podłączenia udziału<sup>[[1]](#references)</sup>
- Jeśli wymuszone połączenie trafi na **inną ścieżkę udziału**, system Windows może ustanowić inne połączenie, przez co łańcuch zostanie przerwany<sup>[[1]](#references)</sup>
- Wymagania dotyczące podpisywania SMB mogą uniemożliwić przekazanie, nawet jeśli etap z dowolnym portem działa<sup>[[1]](#references)</sup>
- Jeśli masz tylko dane uwierzytelniające Kerberos lub nie możesz wymusić lokalnego NTLM, ten konkretny wariant nie wystarczy<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="detection-and-hardening"></span>Wykrywanie i wzmacnianie zabezpieczeń

- Zainstaluj poprawkę **CVE-2026-24294** z **wtorku aktualizacji z marca 2026 r.**<sup>[[4]](#references)</sup>
- Monitoruj użycie `net use` lub `New-SmbMapping` z **niestandardowymi portami SMB**<sup>[[1]](#references)</sup>
- Alarmuj o nietypowym ruchu wychodzącym SMB ze stacji roboczych lub serwerów do **wysokich portów TCP**<sup>[[1]](#references)</sup>
- Sprawdź możliwości wymuszenia uwierzytelnienia, takie jak wyzwalacze **EFSRPC / w stylu PetitPotam** <sup>[[1]](#references)</sup>
- W miarę możliwości wymuszaj podpisywanie SMB; Synacktiv wyraźnie zaznacza, że zablokowało ono ich przekazanie w systemie Windows 11 24H2<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Synacktiv — omijanie zabezpieczeń Windows przed odbiciem uwierzytelniania w celu uzyskania powłoki SYSTEM — część 1](https://www.synacktiv.com/en/publications/bypassing-windows-authentication-reflection-mitigations-for-system-shells-part-1.html)
- [2] [Microsoft Learn — konfigurowanie alternatywnych portów SMB w systemie Windows Server 2025](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ports)
- [3] [Microsoft Learn — WNetAddConnection4W](https://learn.microsoft.com/en-us/windows/win32/api/winnetwk/nf-winnetwk-wnetaddconnection4w)
- [4] [MSRC — CVE-2026-24294](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-24294)

{{#include ../../banners/hacktricks-training.md}}
