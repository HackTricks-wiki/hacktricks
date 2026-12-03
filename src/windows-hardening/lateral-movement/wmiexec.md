# WmiExec

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="how-it-works-explained"></span>Jak to działa — wyjaśnienie

Procesy można uruchamiać na hostach, dla których znana jest nazwa użytkownika oraz hasło lub skrót, za pomocą WMI. Wmiexec wykonuje polecenia przy użyciu WMI, zapewniając środowisko powłoki częściowo interaktywnej.

**dcomexec.py:** Ten skrypt korzysta z różnych punktów końcowych DCOM i zapewnia powłokę częściowo interaktywną, podobną do `wmiexec.py`. Wybrana wartość `-object` określa punkt końcowy; obsługiwane obiekty to `MMC20.Application`, `ShellWindows` i `ShellBrowserWindow`, przy czym ostatni z nich zapewnia technikę Shell Browser Window wyróżnioną w oryginalnym przewodniku.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="impacket-wmi-output-retrieval"></span>Pobieranie danych wyjściowych WMI w Impacket

`wmiexec.py` wywołuje `Win32_Process.Create` przez DCOM/WMI, używając podanego konta administratora. Domyślnie przekierowuje standardowe wyjście i standardowy strumień błędów do pliku tymczasowego, którego nazwa zaczyna się od `__`, po którym następuje znacznik czasu, w udziale `ADMIN$` na komputerze docelowym; następnie odczytuje plik przez SMB i go usuwa. Pobieranie danych wyjściowych wymaga więc dostępu DCOM oraz udziału, do którego zdalny proces może zapisywać, a dane można odczytać przez SMB. Opcja `-share` pozwala wybrać inny udział na dane wyjściowe; `-nooutput` wykonuje polecenie bez nawiązywania połączenia SMB ani pobierania danych wyjściowych.<sup>[[4]](#references)</sup>

Zaobserwowany plik `__` w `ADMIN$` może zatem być tymczasowym plikiem z wynikiem polecenia, a nie przygotowanym plikiem wykonywalnym.<sup>[[4]](#references)[[5]](#references)</sup> Opisany przypadek wykorzystywał osobno [wartości rejestru systemu Windows do przechowywania i pobierania danych](../../generic-hacking/exfiltration.md#windows-registry-values-for-staging-and-return) dla poleceń uruchamianych przez DCOM/CIM; nie jest to domyślna ścieżka zapisu danych wyjściowych SMB programu `wmiexec.py`.<sup>[[5]](#references)</sup>

```bash
wmiexec.py 'DOMAIN/USER:PASSWORD@target' 'whoami'
wmiexec.py -nooutput 'DOMAIN/USER:PASSWORD@target' 'whoami'
```

## <span class="translation-source-anchor" id="wmi-fundamentals"></span>Podstawy WMI

### <span class="translation-source-anchor" id="namespace"></span>Przestrzeń nazw

Hierarchia WMI ma strukturę przypominającą katalogi. Kontenerem najwyższego poziomu jest \root, a pod nim znajdują się kolejne katalogi, nazywane przestrzeniami nazw.<sup>[[1]](#references)</sup>
Polecenia wyświetlające przestrzenie nazw:

```bash
# Retrieval of Root namespaces
gwmi -namespace "root" -Class "__Namespace" | Select Name

# Enumeration of all namespaces (administrator privileges may be required)
Get-WmiObject -Class "__Namespace" -Namespace "Root" -List -Recurse 2> $null | select __Namespace | sort __Namespace

# Listing of namespaces within "root\cimv2"
Get-WmiObject -Class "__Namespace" -Namespace "root\cimv2" -List -Recurse 2> $null | select __Namespace | sort __Namespace
```

Przestrzenie nazw można wyświetlić za pomocą:

```bash
gwmwi -List -Recurse # Defaults to "root\cimv2" if no namespace specified
gwmi -Namespace "root/microsoft" -List -Recurse
```

### <span class="translation-source-anchor" id="classes"></span>**Klasy**

Znajomość nazwy klasy WMI, na przykład win32_process, oraz przestrzeni nazw, w której się ona znajduje, ma kluczowe znaczenie przy każdej operacji WMI.
Polecenia wyświetlające klasy, których nazwy zaczynają się od `win32`:

```bash
Get-WmiObject -Recurse -List -class win32* | more # Defaults to "root\cimv2"
gwmi -Namespace "root/microsoft" -List -Recurse -Class "MSFT_MpComput*"
```

Wywołanie klasy:

```bash
# Defaults to "root/cimv2" when namespace isn't specified
Get-WmiObject -Class win32_share
Get-WmiObject -Namespace "root/microsoft/windows/defender" -Class MSFT_MpComputerStatus
```

### <span class="translation-source-anchor" id="methods"></span>Metody

Można wykonywać metody, czyli jedną lub więcej funkcji wykonywalnych klas WMI.

```bash
# Class loading, method listing, and execution
$c = [wmiclass]"win32_share"
$c.methods
# To create a share: $c.Create("c:\share\path","name",0,$null,"My Description")
```

```bash
# Method listing and invocation
Invoke-WmiMethod -Class win32_share -Name Create -ArgumentList @($null, "Description", $null, "Name", $null, "c:\share\path",0)
```

## <span class="translation-source-anchor" id="wmi-enumeration"></span>Wyliczanie WMI

### <span class="translation-source-anchor" id="wmi-service-status"></span>Stan usługi WMI

Polecenia służące do sprawdzenia, czy usługa WMI działa:

```bash
# WMI service status check
Get-Service Winmgmt

# Via CMD
net start | findstr "Instrumentation"
```

### <span class="translation-source-anchor" id="system-and-process-information"></span>Informacje o systemie i procesach

Zbieranie informacji o systemie i procesach za pomocą WMI:

```bash
Get-WmiObject -ClassName win32_operatingsystem | select * | more
Get-WmiObject win32_process | Select Name, Processid
```

Dla atakujących WMI to potężne narzędzie do wyszukiwania poufnych danych o systemach lub domenach.<sup>[[1]](#references)</sup>

```bash
wmic computerystem list full /format:list
wmic process list /format:list
wmic ntdomain list /format:list
wmic useraccount list /format:list
wmic group list /format:list
wmic sysaccount list /format:list
```

Przy starannym skonstruowaniu poleceń można zdalnie odpytować WMI o konkretne informacje, takie jak konta lokalnych administratorów lub zalogowani użytkownicy.

### <span class="translation-source-anchor" id="manual-remote-wmi-querying"></span>**Ręczne zdalne odpytywanie WMI**

Za pomocą konkretnych zapytań WMI można dyskretnie ustalić, którzy użytkownicy są lokalnymi administratorami na zdalnym komputerze i którzy są zalogowani. `wmic` obsługuje również odczyt z pliku tekstowego, co pozwala wykonywać polecenia jednocześnie na wielu węzłach.<sup>[[1]](#references)</sup>

Aby zdalnie uruchomić proces za pomocą WMI, na przykład wdrożyć agenta Empire, stosuje się następującą strukturę polecenia. Pomyślne wykonanie sygnalizuje wartość zwrotna „0”:<sup>[[1]](#references)</sup>

```bash
wmic /node:hostname /user:user path win32_process call create "empire launcher string here"
```

Ten proces pokazuje możliwości WMI w zakresie zdalnego wykonywania poleceń i enumeracji systemu, podkreślając jego przydatność zarówno w administracji systemami, jak i testach penetracyjnych.

## <span class="translation-source-anchor" id="automatic-tools"></span>Narzędzia automatyczne

- [**SharpLateral**](https://github.com/mertdas/SharpLateral):

```bash
SharpLateral redwmi HOSTNAME C:\\Users\\Administrator\\Desktop\\malware.exe
```

- [**SharpWMI**](https://github.com/GhostPack/SharpWMI)

```bash
SharpWMI.exe action=exec [computername=HOST[,HOST2,...]] command=""C:\\temp\\process.exe [args]"" [amsi=disable] [result=true]
# Stealthier execution with VBS
SharpWMI.exe action=executevbs [computername=HOST[,HOST2,...]] [script-specification] [eventname=blah] [amsi=disable] [time-specs]
```

- [**https://github.com/0xthirteen/SharpMove**](https://github.com/0xthirteen/SharpMove):

```bash
SharpMove.exe action=query computername=remote.host.local query="select * from win32_process" username=domain\user password=password
SharpMove.exe action=create computername=remote.host.local command="C:\windows\temp\payload.exe" amsi=true username=domain\user password=password
SharpMove.exe action=executevbs computername=remote.host.local eventname=Debug amsi=true username=domain\\user password=password
```

- Można też użyć **`wmiexec` z pakietu Impacket**.


## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Używanie poświadczeń do przejmowania komputerów z systemem Windows — część 3 (WMI i WinRM)](https://blog.ropnop.com/using-credentials-to-own-windows-boxes-part-3-wmi-and-winrm/)
- [2] [Fortra Impacket – dcomexec.py](https://github.com/fortra/impacket/blob/master/examples/dcomexec.py)
- [3] [Przewodnik dla początkujących po zestawie narzędzi Impacket, część 1 – Hacking Articles (Archiwum internetowe)](https://web.archive.org/web/20190822180831/https://www.hackingarticles.in/beginners-guide-to-impacket-tool-kit-part-1/)
- [4] [Fortra Impacket – wmiexec.py](https://github.com/fortra/impacket/blob/master/examples/wmiexec.py)
- [5] [Bitdefender – 3AM atakuje europejskie szkoły](https://www.bitdefender.com/en-us/blog/businessinsights/3am-ransomware-hybrid-ai-attack)


{{#include ../../banners/hacktricks-training.md}}
