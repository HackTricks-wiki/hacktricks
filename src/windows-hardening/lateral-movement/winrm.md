# WinRM

{{#include ../../banners/hacktricks-training.md}}

WinRM jest jednym z najwygodniejszych protokołów **ruchu bocznego** w środowiskach Windows, ponieważ zapewnia zdalną powłokę przez **WS-Man/HTTP(S)** bez konieczności stosowania sztuczek związanych z tworzeniem usług SMB. Jeśli cel udostępnia **5985/5986** , a Twoje konto może korzystać ze zdalnego zarządzania, często możesz bardzo szybko przejść od „prawidłowych danych logowania” do „interaktywnej powłoki”.

Informacje o **enumeracji protokołu/usługi**, nasłuchujących adresach, włączaniu WinRM, `Invoke-Command` i ogólnym korzystaniu z klienta znajdziesz tutaj:

{{#ref}}
../../network-services-pentesting/5985-5986-pentesting-winrm.md
{{#endref}}

## <span class="translation-source-anchor" id="why-operators-like-winrm"></span>Dlaczego operatorzy lubią WinRM

- Korzysta z **HTTP/HTTPS** zamiast SMB/RPC, więc często działa tam, gdzie blokowane jest uruchamianie poleceń w stylu PsExec.
- Przy użyciu **Kerberos** nie trzeba wysyłać do celu danych uwierzytelniających, których można ponownie użyć.
- Działa bezproblemowo z narzędziami dla **Windows**, **Linux** i **Pythona** (`winrs`, `evil-winrm`, `pypsrp`, `netexec`).
- Interaktywna ścieżka zdalnego zarządzania PowerShellem uruchamia na celu proces **`wsmprovhost.exe`** w kontekście uwierzytelnionego użytkownika, co z operacyjnego punktu widzenia różni się od uruchamiania opartego na usługach.

## <span class="translation-source-anchor" id="access-model-and-prerequisites"></span>Model dostępu i wymagania wstępne

W praktyce skuteczny ruch boczny przez WinRM zależy od **trzech** rzeczy:

1. Cel ma **nasłuchujący adres WinRM** (`5985`/`5986`) oraz reguły zapory zezwalające na dostęp.
2. Konto może się **uwierzytelnić** w punkcie końcowym.
3. Konto ma uprawnienia do **otwarcia sesji zdalnego zarządzania**.

Typowe sposoby uzyskania takiego dostępu:

- **Lokalny administrator** na celu.
- Członkostwo w grupie **Użytkownicy zdalnego zarządzania** w nowszych systemach lub **WinRMRemoteWMIUsers__** w systemach/składnikach, które nadal uwzględniają tę grupę.
- Jawnie delegowane uprawnienia do zdalnego zarządzania za pośrednictwem lokalnych deskryptorów zabezpieczeń / zmian list ACL zdalnego zarządzania PowerShellem.

Jeśli masz już uprawnienia administratora na jakimś komputerze, pamiętaj, że możesz również **delegować dostęp WinRM bez pełnego członkostwa w grupie administratorów** , korzystając z opisanych tutaj technik:

{{#ref}}
../active-directory-methodology/security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="authentication-gotchas-that-matter-during-lateral-movement"></span>Pułapki związane z uwierzytelnianiem, które mają znaczenie podczas ruchu bocznego

- **Kerberos wymaga nazwy hosta/FQDN**. Jeśli łączysz się za pomocą adresu IP, klient zwykle przełącza się na **NTLM/Negotiate**.
- W **grupie roboczej** lub w nietypowych przypadkach związanych z relacjami zaufania NTLM zwykle wymaga **HTTPS** albo dodania celu do **TrustedHosts** na kliencie.
- W przypadku **kont lokalnych** używających Negotiate w grupie roboczej zdalne ograniczenia UAC mogą uniemożliwić dostęp, chyba że używane jest wbudowane konto Administrator lub ustawiono `LocalAccountTokenFilterPolicy=1`.
- Zdalne zarządzanie PowerShellem domyślnie używa identyfikatora **`HTTP/<host>` SPN**. W środowiskach, w których `HTTP/<host>` jest już zarejestrowany dla innego konta usługi, uwierzytelnianie Kerberos w WinRM może zakończyć się błędem `0x80090322`; użyj identyfikatora SPN z określonym portem albo przełącz się na **`WSMAN/<host>`** , jeśli ten identyfikator SPN istnieje.<sup>[[3]](#references)</sup>

Jeśli podczas password sprayingu zdobędziesz prawidłowe dane uwierzytelniające, sprawdzenie ich przez WinRM to często najszybszy sposób, by ustalić, czy pozwolą uzyskać powłokę:

{{#ref}}
../active-directory-methodology/password-spraying.md
{{#endref}}

## <span class="translation-source-anchor" id="linux-to-windows-lateral-movement"></span>Ruch boczny z Linuksa do Windowsa

### <span class="translation-source-anchor" id="netexec--crackmapexec-for-validation-and-one-shot-execution"></span>NetExec / CrackMapExec do weryfikacji i jednorazowego wykonania polecenia

```bash
# Validate creds and execute a simple command
netexec winrm <HOST_FQDN> -u <USER> -p '<PASSWORD>' -x "whoami /all"

# Pass-the-Hash
netexec winrm <HOST_FQDN> -u <USER> -H <NTHASH> -x "hostname"

# PowerShell command instead of cmd.exe
netexec winrm <HOST_FQDN> -u <USER> -H <NTHASH> -X '$PSVersionTable'
```

### <span class="translation-source-anchor" id="evil-winrm-for-interactive-shells"></span>Evil-WinRM do interaktywnych powłok

`evil-winrm` pozostaje najwygodniejszym interaktywnym narzędziem w systemie Linux, ponieważ obsługuje **hasła**, **skróty NT**, **bilety Kerberos**, **certyfikaty klienta**, przesyłanie plików oraz ładowanie PowerShell/.NET do pamięci.

```bash
# Password
evil-winrm -i <HOST_FQDN> -u <USER> -p '<PASSWORD>'

# Pass-the-Hash
evil-winrm -i <HOST_FQDN> -u <USER> -H <NTHASH>

# Kerberos using an existing ccache/kirbi
export KRB5CCNAME=./user.ccache
evil-winrm -i <HOST_FQDN> -r <REALM.LOCAL>
```

### <span class="translation-source-anchor" id="kerberos-spn-edge-case-http-vs-wsman"></span>Nietypowy przypadek SPN Kerberos: `HTTP` a `WSMAN`

Gdy domyślny SPN **`HTTP/<host>`** powoduje błędy Kerberos, spróbuj zamiast tego zażądać/użyć biletu **`WSMAN/<host>`** . Zdarza się to w zabezpieczonych lub nietypowych środowiskach korporacyjnych, w których `HTTP/<host>` jest już przypisany do innego konta usługi.<sup>[[3]](#references)</sup>

```bash
# Example: use a WSMAN ticket instead of the default HTTP SPN
export KRB5CCNAME=administrator@WSMAN_srv01.domain.local@DOMAIN.LOCAL.ccache
evil-winrm -i srv01.domain.local -r DOMAIN.LOCAL --spn WSMAN
```

Przydaje się to również po nadużyciu **RBCD / S4U** , gdy specjalnie spreparowano lub zażądano biletu usługi **WSMAN** , a nie ogólnego biletu `HTTP`.

### <span class="translation-source-anchor" id="certificate-based-authentication"></span>Uwierzytelnianie oparte na certyfikacie

WinRM obsługuje również **uwierzytelnianie za pomocą certyfikatu klienta**, ale certyfikat musi być zmapowany na hoście docelowym na **konto lokalne**. Z perspektywy ofensywnej ma to znaczenie, gdy:

- skradziono lub wyeksportowano prawidłowy certyfikat klienta i klucz prywatny, które są już zmapowane na potrzeby WinRM;
- nadużyto **AD CS / Pass-the-Certificate** , aby uzyskać certyfikat dla podmiotu, a następnie przejść do innej ścieżki uwierzytelniania;
- działasz w środowisku, w którym celowo unika się zdalnego dostępu opartego na hasłach.

```bash
evil-winrm -i <HOST_FQDN> -S -c user.crt -k user.key
```

Uwierzytelnianie WinRM certyfikatem klienta jest znacznie rzadsze niż uwierzytelnianie hasłem, skrótem lub Kerberosem, ale gdy jest dostępne, może zapewnić ścieżkę **ruchu bocznego bez hasła** , która działa nawet po zmianie hasła.

### <span class="translation-source-anchor" id="python--automation-with-pypsrp"></span>Python i automatyzacja za pomocą `pypsrp`

Jeśli potrzebujesz automatyzacji zamiast powłoki operatora, `pypsrp` umożliwia korzystanie z WinRM/PSRP w Pythonie i obsługuje **NTLM**, **uwierzytelnianie certyfikatem**, **Kerberos** oraz **CredSSP** .<sup>[[2]](#references)</sup>

```python
from pypsrp.client import Client

client = Client(
    "srv01.domain.local",
    username="DOMAIN\\user",
    password="Password123!",
    ssl=False,
)
stdout, stderr, rc = client.execute_cmd("whoami /all")
print(stdout, stderr, rc)
```


Jeśli potrzebujesz większej kontroli niż zapewnia wysokopoziomowy interfejs `Client`, przydatne mogą być niskopoziomowe interfejsy API `WSMan` i `RunspacePool` w dwóch częstych sytuacjach:

- wymuszenie użycia **`WSMAN`** jako usługi/SPN Kerberos zamiast domyślnego `HTTP`, którego oczekuje wielu klientów PowerShell;
- łączenie się z **niestandardowym punktem końcowym PSRP** , takim jak **JEA** lub niestandardowa konfiguracja sesji, zamiast z `Microsoft.PowerShell`.

```python
from pypsrp.wsman import WSMan
from pypsrp.powershell import PowerShell, RunspacePool

wsman = WSMan(
    "srv01.domain.local",
    auth="kerberos",
    ssl=False,
    negotiate_service="WSMAN",
)

with wsman, RunspacePool(wsman, configuration_name="MyJEAEndpoint") as pool, PowerShell(pool) as ps:
    ps.add_script("whoami; Get-Command")
    output = ps.invoke()
    print(output)
```

### <span class="translation-source-anchor" id="custom-psrp-endpoints-and-jea-matter-during-lateral-movement"></span>Niestandardowe punkty końcowe PSRP i JEA mają znaczenie podczas ruchu bocznego

Pomyślne uwierzytelnienie WinRM **nie** zawsze oznacza dostęp do domyślnego, nieograniczonego punktu końcowego `Microsoft.PowerShell`. Dojrzałe środowiska mogą udostępniać **niestandardowe konfiguracje sesji** lub punkty końcowe **JEA** z własnymi listami ACL i zasadami uruchamiania.<sup>[[1]](#references)</sup>

Jeśli masz już możliwość wykonywania kodu na hoście Windows i chcesz sprawdzić dostępne interfejsy zdalnego zarządzania, wylicz zarejestrowane punkty końcowe:

```powershell
Get-PSSessionConfiguration | Select-Object Name, Permission
```

Jeśli istnieje przydatny punkt końcowy, wskaż go jawnie zamiast korzystać z domyślnej powłoki:

```powershell
Enter-PSSession -ComputerName srv01.domain.local -ConfigurationName MyJEAEndpoint
```

Praktyczne konsekwencje ofensywne:

- **Ograniczony** punkt końcowy może nadal wystarczyć do przemieszczania się poprzecznego, jeśli udostępnia odpowiednie polecenia cmdlet/funkcje do zarządzania usługami, dostępu do plików, tworzenia procesów lub wykonywania dowolnego kodu .NET / poleceń zewnętrznych.
- Rola **JEA z błędną konfiguracją** jest szczególnie cenna, gdy udostępnia niebezpieczne polecenia, takie jak `Start-Process`, szerokie symbole wieloznaczne, zapisywalne dostawcy lub niestandardowe funkcje proxy pozwalające ominąć zamierzone ograniczenia.
- Punkty końcowe korzystające z **wirtualnych kont RunAs** lub **gMSA** zmieniają efektywny kontekst zabezpieczeń poleceń, które uruchamiasz. W szczególności punkt końcowy oparty na gMSA może zapewnić **tożsamość sieciową przy drugim przeskoku** , nawet gdy zwykła sesja WinRM napotka klasyczny problem delegowania.

W przypadku niestandardowego, ograniczonego punktu końcowego sprawdź osobno jego efektywne uprawnienia do poleceń i skryptów: krótka lista `Get-Command` sama w sobie nie dowodzi, że istniejący plik `.ps1` nie może zostać uruchomiony. [Możliwości ról JEA](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/role-capabilities) jawnie określają, które ścieżki skryptów można wywoływać; inne niestandardowe punkty końcowe mogą stosować odmienne reguły sesji. Jeśli dozwolony skrypt używa zapisanej wartości `SecureString` do utworzenia poświadczeń dla innego hosta, obiekt blob utworzony bez jawnie podanego klucza korzysta z [Windows DPAPI](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring) i do odszyfrowania zazwyczaj wymaga kontekstu użytkownika i komputera, które go chronią. Zanim uznasz zapisywalne źródło lub skopiowany obiekt blob za drogę do eskalacji uprawnień między hostami, sprawdź ACL skryptu, dozwolony sposób jego wywołania, tożsamość używaną do uruchomienia oraz uprawnienia poświadczeń w systemach docelowych. Nie wyświetlaj chronionej wartości podczas pasywnego wyliczania.

W przypadku niestandardowej funkcji JEA przyjmującej ścieżkę pliku sprawdź łącznie ACL zarejestrowanego punktu końcowego, przypisaną możliwość roli i efektywną tożsamość używaną do uruchomienia. Wywołujący może działać w trybie `NoLanguage`, podczas gdy treść funkcji jest uruchamiana w domyślnym trybie języka systemu; konto wirtualne może również mieć lokalne uprawnienia administratora. Jeśli funkcja sprawdza dozwolony katalog, używając surowego prefiksu tekstowego, a następnie odczytuje podaną ścieżkę, elementy `..` mogą wskazywać lokalizację poza tym katalogiem. Granice wyznacza rozstrzygnięta ścieżka w kontekście tożsamości funkcji, a nie tryb języka wywołującego ani pozorny prefiks. Zanim uznasz plik `.psrc` lub `.pssc` możliwy do odczytu za ustalenie dotyczące uprzywilejowanego odczytu plików, potwierdź, że dana funkcja jest dostępna i że sprawdza ostateczną ścieżkę. Zapoznaj się z wytycznymi firmy Microsoft dotyczącymi [możliwości ról JEA](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/role-capabilities) i [zagadnień bezpieczeństwa](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/security-considerations).

## <span class="translation-source-anchor" id="windows-native-winrm-lateral-movement"></span>Przemieszczanie się poprzeczne za pomocą natywnego dla Windows WinRM

### `winrs.exe`

`winrs.exe` jest wbudowanym narzędziem przydatnym, gdy chcesz wykonywać **polecenia natywnie przez WinRM** bez otwierania interaktywnej sesji zdalnej programu PowerShell:

```cmd
winrs -r:srv01.domain.local cmd /c whoami
winrs -r:https://srv01.domain.local:5986 -u:DOMAIN\\user -p:Password123! hostname
```

W praktyce łatwo zapomnieć o dwóch istotnych przełącznikach:

- `/noprofile` jest często wymagany, gdy zdalny podmiot **nie** jest lokalnym administratorem.
- `/allowdelegate` umożliwia zdalnej powłoce używanie Twoich poświadczeń w odniesieniu do **trzeciego hosta** (na przykład gdy polecenie wymaga dostępu do `\\fileserver\share`).

```cmd
winrs -r:srv01.domain.local /noprofile cmd /c set
winrs -r:srv01.domain.local /allowdelegate cmd /c dir \\fileserver.domain.local\share
```

W praktyce `winrs.exe` często powoduje utworzenie zdalnego łańcucha procesów podobnego do:

```text
svchost.exe (DcomLaunch) -> winrshost.exe -> cmd.exe /c <command>
```

Warto o tym pamiętać, ponieważ różni się to od wykonywania poleceń za pośrednictwem usług oraz interaktywnych sesji PSRP.

### <span class="translation-source-anchor" id="winrmcmd--ws-man-com-instead-of-powershell-remoting"></span>`winrm.cmd` / COM WS-Man zamiast zdalnego programu PowerShell

Możesz również wykonywać polecenia przez **transport WinRM** bez używania `Enter-PSSession`, wywołując klasy WMI za pośrednictwem WS-Man. Transport pozostaje wtedy oparty na WinRM, a mechanizmem zdalnego wykonywania staje się **WMI `Win32_Process.Create`**:

```cmd
winrm invoke Create wmicimv2/Win32_Process @{CommandLine="cmd.exe /c whoami > C:\\Windows\\Temp\\who.txt"} -r:srv01.domain.local
```

To podejście jest przydatne, gdy:

- Rejestrowanie w PowerShellu jest intensywnie monitorowane.
- Chcesz używać **transportu WinRM** , ale nie klasycznego przepływu pracy zdalnego PowerShella.
- Tworzysz lub używasz niestandardowych narzędzi opartych na obiekcie COM **`WSMan.Automation`** .

## <span class="translation-source-anchor" id="ntlm-relay-to-winrm-ws-man"></span>Przekaźnik NTLM do WinRM (WS-Man)

Gdy przekaźnik SMB jest blokowany przez podpisywanie, a możliwości przekaźnika LDAP są ograniczone, **WS-Man/WinRM** może nadal być atrakcyjnym celem przekaźnika. Nowoczesny `ntlmrelayx.py` zawiera **serwery przekaźnikowe WinRM** i może przekazywać uwierzytelnianie do celów **`wsman://`** lub **`winrms://`** .

```bash
# Relay to HTTP WinRM
ntlmrelayx.py -t wsman://srv01.domain.local --no-smb-server -smb2support

# Relay to HTTPS WinRM
ntlmrelayx.py -t winrms://srv01.domain.local --no-smb-server -smb2support
```

Dwie praktyczne uwagi:

- Przekaźnik jest najbardziej przydatny, gdy cel akceptuje **NTLM** , a przekazywana tożsamość ma uprawnienia do korzystania z WinRM.
- Najnowszy kod Impacket obsługuje konkretnie żądania **`WSMANIDENTIFY: unauthenticated`** , dzięki czemu sondy w stylu `Test-WSMan` nie przerywają działania przekaźnika.

Informacje o ograniczeniach dotyczących wielu przeskoków po uzyskaniu pierwszej sesji WinRM znajdziesz tutaj:

{{#ref}}
../active-directory-methodology/kerberos-double-hop-problem.md
{{#endref}}

## <span class="translation-source-anchor" id="opsec-and-detection-notes"></span>Uwagi dotyczące OPSEC i wykrywania

- **Interaktywne zdalne zarządzanie PowerShellem** zwykle powoduje utworzenie na celu procesu **`wsmprovhost.exe`** .
- **`winrs.exe`** często powoduje utworzenie procesu **`winrshost.exe`** , a następnie żądanego procesu potomnego.
- Niestandardowe punkty końcowe **JEA** mogą wykonywać działania jako konta wirtualne **`WinRM_VA_*`** lub skonfigurowane konto **gMSA**, co zmienia zarówno telemetrię, jak i zachowanie przy drugim przeskoku w porównaniu z powłoką działającą w kontekście zwykłego użytkownika.<sup>[[1]](#references)</sup>
- Jeśli używasz PSRP zamiast surowego `cmd.exe`, spodziewaj się telemetrii **logowania sieciowego** , zdarzeń usługi WinRM oraz rejestrowania operacyjnego i bloków skryptu PowerShell.
- Jeśli potrzebujesz tylko jednego polecenia, `winrs.exe` lub jednorazowe wykonanie przez WinRM może być mniej widoczne niż długotrwała interaktywna sesja zdalna.
- Jeśli dostępny jest Kerberos, wybierz **FQDN + Kerberos** zamiast adresu IP + NTLM, aby ograniczyć zarówno problemy z zaufaniem, jak i kłopotliwe zmiany po stronie klienta w `TrustedHosts`.

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Microsoft: zagadnienia bezpieczeństwa JEA](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/security-considerations?view=powershell-7.6)
- [2] [Plik README pypsrp](https://github.com/jborean93/pypsrp)
- [3] [Microsoft: błąd `0x80090322` podczas łączenia programu PowerShell z serwerem zdalnym przez WinRM](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/error-0x80090322-when-connecting-powershell-to-remote-server-via-winrm)


{{#include ../../banners/hacktricks-training.md}}
