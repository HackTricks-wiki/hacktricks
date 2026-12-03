# <span class="translation-source-anchor" id="telephony-tapsrv-arbitrary-dword-write-to-rce-tapi-server-mode"></span>Telephony tapsrv: beliebiges DWORD-Schreiben bis hin zu RCE (TAPI-Servermodus)

{{#include ../../banners/hacktricks-training.md}}

Wenn der Windows-Telefoniedienst (TapiSrv, `tapisrv.dll`) als **TAPI-Server** konfiguriert ist, stellt er authentifizierten SMB-Clients die **MSRPC-Schnittstelle `tapsrv` über die benannte Pipe `\pipe\tapsrv`** bereit. CVE-2026-20931 ermöglicht bei der asynchronen Ereignisübermittlung, dass ein Angreifer aus einem vermeintlichen Mailslot-Handle einen **kontrollierten 4-Byte-Schreibzugriff auf eine vorhandene Datei macht, in die `NETWORK SERVICE` schreiben kann**. Bei der veröffentlichten Angriffskette wird die Administratorliste der Telefonie überschrieben; anschließend wird ein nur Administratoren zugänglicher DLL-Ladevorgang erreicht und Code als `NETWORK SERVICE` ausgeführt.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="attack-surface"></span>Angriffsfläche

- **Remote-Zugriff nur bei aktivierter Freigabe**: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Telephony\Server\DisableSharing` muss die Freigabe zulassen (oder über `TapiMgmt.msc` / `tcmsetup /c <server>` konfiguriert sein). Standardmäßig ist `tapsrv` nur lokal verfügbar.
- Schnittstelle: MS-TRP (`tapsrv`) über **benannte SMB-Pipe**; der Angreifer benötigt daher gültige SMB-Anmeldedaten.
- Dienstkonto: `NETWORK SERVICE` (manueller Start, bei Bedarf).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-mailslot-path-confusion--arbitrary-dword-write"></span>Primitive: Verwechslung des Mailslot-Pfads → beliebiger DWORD-Schreibzugriff
- `ClientAttach(pszDomainUser, pszMachine, ...)` initialisiert die asynchrone Ereignisübermittlung. Im Pull-Modus führt der Dienst Folgendes aus:
  ```c
  CreateFileW(pszDomainUser, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  ```
  ohne zu prüfen, ob `pszDomainUser` ein Mailslot-Pfad ist (`\\*\MAILSLOT\...`). Jeder **vorhandene Dateisystempfad** , in den `NETWORK SERVICE` schreiben kann, wird akzeptiert.
- Jeder asynchrone Ereignisschreibvorgang schreibt einen einzelnen **`DWORD` = `InitContext`** (vom Angreifer in der nachfolgenden Anfrage `Initialize` kontrolliert) in das geöffnete Handle. Dadurch entsteht ein **Write-what/Write-where (4 Byte)**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="forcing-deterministic-writes"></span>Deterministische Schreibvorgänge erzwingen
1. **Zieldatei öffnen**: `ClientAttach` mit `pszDomainUser = <existing writable path>` (z. B. `C:\Windows\TAPI\tsec.ini`).
2. Führe für jeden zu schreibenden `DWORD` die folgende RPC-Sequenz gegen `ClientRequest` aus:
   - `Initialize` (`Req_Func 47`): setze `InitContext = <4-byte value>` und `pszModuleName = DIALER.EXE` (oder einen anderen obersten Eintrag in der Prioritätenliste des Benutzers).
   - `LRegisterRequestRecipient` (`Req_Func 61`): `dwRequestMode = LINEREQUESTMODE_MAKECALL`, `bEnable = 1` (registriert die Leitungsanwendung und berechnet den Empfänger mit der höchsten Priorität neu).
   - `TRequestMakeCall` (`Req_Func 121`): erzwingt `NotifyHighestPriorityRequestRecipient` und erzeugt so das asynchrone Ereignis.
   - `GetAsyncEvents` (`Req_Func 0`): Ereignis aus der Warteschlange abrufen/Schreibvorgang abschließen.
   - Erneut `LRegisterRequestRecipient` mit `bEnable = 0` (Registrierung aufheben).
   - `Shutdown` (`Req_Func 86`), um die Leitungsanwendung zu beenden.
- Prioritätssteuerung: Der Empfänger mit der „höchsten Priorität“ wird durch Vergleich von `pszModuleName` mit `HKCU\Software\Microsoft\Windows\CurrentVersion\Telephony\HandoffPriorities\RequestMakeCall` ausgewählt (wird beim Identitätswechsel zum Client gelesen). Füge bei Bedarf deinen Modulnamen über `LSetAppPriority` (`Req_Func 69`) ein.
- Die Datei **muss bereits vorhanden sein** , da `OPEN_EXISTING` verwendet wird. Übliche Dateien, in die `NETWORK SERVICE` schreiben kann: `C:\Windows\System32\catroot2\dberr.txt`, `C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Temp\MpCmdRun.log`, `...\MpSigStub.log`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="from-dword-write-to-rce-inside-tapisrv"></span>Vom DWORD-Schreibzugriff zur RCE innerhalb von TapiSrv
1. **Erteilen Sie sich selbst Telephony-„Administrator“-Rechte**: Verwenden Sie `C:\Windows\TAPI\tsec.ini` als Ziel und hängen Sie mit den oben beschriebenen 4-Byte-Schreibvorgängen `[TapiAdministrators]\r\n<DOMAIN\\user>=1` an. Starten Sie eine **neue** Sitzung (`ClientAttach`), damit der Dienst die INI-Datei erneut einliest und `ptClient->dwFlags |= 9` für Ihr Konto festlegt.
2. **DLL-Laden nur für Administratoren**: Senden Sie `GetUIDllName` mit `dwObjectType = TUISPIDLL_OBJECT_PROVIDERID` und geben Sie über `dwProviderFilenameOffset` einen Pfad an. Für Administratoren führt der Dienst `LoadLibrary(path)` aus und ruft anschließend den Export `TSPI_providerUIIdentify` auf:
   - Funktioniert mit UNC-Pfaden zu einer echten Windows-SMB-Freigabe; bei einigen SMB-Servern von Angreifern tritt jedoch `ERROR_SMB_GUEST_LOGON_BLOCKED` auf.
   - Alternative: Eine lokale DLL mithilfe desselben 4-Byte-Schreibprimitivs langsam ablegen und anschließend laden.
3. **Nutzlast**: Der Export wird unter `NETWORK SERVICE` ausgeführt. Eine minimale DLL kann `cmd.exe /c whoami /all > C:\Windows\Temp\poc.txt` ausführen und einen Wert ungleich null zurückgeben (z. B. `0x1337`), sodass der Dienst die DLL entlädt und damit die Ausführung bestätigt.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hardening--detection-notes"></span>Hinweise zur Härtung und Erkennung
- Installieren Sie das Microsoft-Sicherheitsupdate für CVE-2026-20931. Deaktivieren Sie unabhängig davon den TAPI-Servermodus, sofern er nicht benötigt wird, und blockieren Sie den Fernzugriff auf `\pipe\tapsrv`.
- Erzwingen Sie vor dem Öffnen von vom Client bereitgestellten Pfaden eine Validierung des Mailslot-Namespace (`\\*\MAILSLOT\`).
- Beschränken Sie die ACLs von `C:\Windows\TAPI\tsec.ini` und überwachen Sie Änderungen; alarmieren Sie bei `GetUIDllName`-Aufrufen, die Nicht-Standardpfade laden.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Wer ist in der Leitung? RCE-Ausnutzung im Windows-Telefoniedienst (CVE-2026-20931)](https://swarm.ptsecurity.com/whos-on-the-line-exploiting-rce-in-windows-telephony-service/)
- [2] [Microsoft Security Response Center – CVE-2026-20931](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-20931)

{{#include ../../banners/hacktricks-training.md}}
