# WinRM

{{#include ../../banners/hacktricks-training.md}}

WinRM ist eine der praktischsten **Transports für laterale Bewegung** in Windows-Umgebungen, da es eine Remote-Shell über **WS-Man/HTTP(S)** ermöglicht, ohne Tricks zum Erstellen von SMB-Diensten zu benötigen. Wenn das Ziel **5985/5986** bereitstellt und Ihr Prinzipal zur Remotenutzung berechtigt ist, können Sie oft sehr schnell von „gültigen Anmeldedaten“ zu einer „interaktiven Shell“ gelangen.

Informationen zur **Protokoll-/Dienstaufzählung**, zu Listenern, zum Aktivieren von WinRM, zu `Invoke-Command` und zur allgemeinen Clientnutzung finden Sie hier:

{{#ref}}
../../network-services-pentesting/5985-5986-pentesting-winrm.md
{{#endref}}

## <span class="translation-source-anchor" id="why-operators-like-winrm"></span>Warum Operatoren WinRM bevorzugen

- Verwendet **HTTP/HTTPS** statt SMB/RPC und funktioniert daher oft dort, wo eine Ausführung im PsExec-Stil blockiert wird.
- Mit **Kerberos** werden keine wiederverwendbaren Anmeldedaten an das Ziel gesendet.
- Funktioniert problemlos mit Tools für **Windows**, **Linux** und **Python** (`winrs`, `evil-winrm`, `pypsrp`, `netexec`).
- Der interaktive PowerShell-Remoting-Pfad startet **`wsmprovhost.exe`** auf dem Ziel im Kontext des authentifizierten Benutzers. Das unterscheidet ihn operativ von einer dienstbasierten Ausführung.

## <span class="translation-source-anchor" id="access-model-and-prerequisites"></span>Zugriffsmodell und Voraussetzungen

In der Praxis hängt eine erfolgreiche laterale Bewegung über WinRM von **drei** Dingen ab:

1. Das Ziel verfügt über einen **WinRM-Listener** (`5985`/`5986`) und Firewallregeln, die den Zugriff zulassen.
2. Das Konto kann sich am Endpunkt **authentifizieren** .
3. Das Konto ist berechtigt, eine **Remotesitzung zu öffnen**.

Gängige Möglichkeiten, diesen Zugriff zu erhalten:

- **Lokaler Administrator** auf dem Ziel.
- Mitgliedschaft in **Remote Management Users** auf neueren Systemen oder in **WinRMRemoteWMIUsers__** auf Systemen/Komponenten, die diese Gruppe noch berücksichtigen.
- Explizit delegierte Remoteberechtigungen über lokale Sicherheitsdeskriptoren/Änderungen an PowerShell-Remoting-ACLs.

Wenn Sie bereits einen Rechner mit Administratorrechten kontrollieren, denken Sie daran, dass Sie den WinRM-Zugriff auch **ohne vollständige Mitgliedschaft in der Administratorengruppe delegieren** können, indem Sie die hier beschriebenen Methoden verwenden:

{{#ref}}
../active-directory-methodology/security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="authentication-gotchas-that-matter-during-lateral-movement"></span>Wichtige Authentifizierungsfallen bei lateraler Bewegung

- **Kerberos erfordert einen Hostnamen/FQDN**. Bei einer Verbindung über die IP-Adresse wechselt der Client üblicherweise zu **NTLM/Negotiate**.
- In Sonderfällen mit **Arbeitsgruppen** oder Vertrauensstellungen erfordert NTLM häufig entweder **HTTPS** oder, dass das Ziel auf dem Client zu **TrustedHosts** hinzugefügt wird.
- Bei Verwendung von **lokalen Konten** über Negotiate in einer Arbeitsgruppe können UAC-Remotebeschränkungen den Zugriff verhindern, sofern nicht das integrierte Administratorkonto verwendet oder `LocalAccountTokenFilterPolicy=1` gesetzt wird.
- PowerShell-Remoting verwendet standardmäßig den **`HTTP/<host>`-SPN**. In Umgebungen, in denen `HTTP/<host>` bereits für ein anderes Dienstkonto registriert ist, kann WinRM-Kerberos mit `0x80090322` fehlschlagen; verwenden Sie einen SPN mit angegebenem Port oder wechseln Sie zu **`WSMAN/<host>`** , sofern dieser SPN vorhanden ist.<sup>[[3]](#references)</sup>

Wenn du beim Password Spraying gültige Zugangsdaten erhältst, ist die Validierung über WinRM oft der schnellste Weg, um zu prüfen, ob sie dir eine Shell verschaffen:

{{#ref}}
../active-directory-methodology/password-spraying.md
{{#endref}}

## <span class="translation-source-anchor" id="linux-to-windows-lateral-movement"></span>Laterale Bewegung von Linux zu Windows

### <span class="translation-source-anchor" id="netexec--crackmapexec-for-validation-and-one-shot-execution"></span>NetExec / CrackMapExec zur Validierung und einmaligen Ausführung

```bash
# Validate creds and execute a simple command
netexec winrm <HOST_FQDN> -u <USER> -p '<PASSWORD>' -x "whoami /all"

# Pass-the-Hash
netexec winrm <HOST_FQDN> -u <USER> -H <NTHASH> -x "hostname"

# PowerShell command instead of cmd.exe
netexec winrm <HOST_FQDN> -u <USER> -H <NTHASH> -X '$PSVersionTable'
```

### <span class="translation-source-anchor" id="evil-winrm-for-interactive-shells"></span>Evil-WinRM für interaktive Shells

`evil-winrm` ist von Linux aus nach wie vor die praktischste Option für interaktive Sitzungen, da es **Passwörter**, **NT-Hashes**, **Kerberos-Tickets**, **Clientzertifikate**, Dateiübertragungen und das Laden von PowerShell/.NET im Arbeitsspeicher unterstützt.

```bash
# Password
evil-winrm -i <HOST_FQDN> -u <USER> -p '<PASSWORD>'

# Pass-the-Hash
evil-winrm -i <HOST_FQDN> -u <USER> -H <NTHASH>

# Kerberos using an existing ccache/kirbi
export KRB5CCNAME=./user.ccache
evil-winrm -i <HOST_FQDN> -r <REALM.LOCAL>
```

### <span class="translation-source-anchor" id="kerberos-spn-edge-case-http-vs-wsman"></span>Kerberos-Sonderfall bei SPNs: `HTTP` vs. `WSMAN`

Wenn der standardmäßige **`HTTP/<host>`** -SPN Kerberos-Fehler verursacht, versuche stattdessen, ein **`WSMAN/<host>`** -Ticket anzufordern bzw. zu verwenden. Das kommt in gehärteten oder ungewöhnlichen Unternehmensumgebungen vor, in denen `HTTP/<host>` bereits einem anderen Dienstkonto zugeordnet ist.<sup>[[3]](#references)</sup>

```bash
# Example: use a WSMAN ticket instead of the default HTTP SPN
export KRB5CCNAME=administrator@WSMAN_srv01.domain.local@DOMAIN.LOCAL.ccache
evil-winrm -i srv01.domain.local -r DOMAIN.LOCAL --spn WSMAN
```

Das ist auch nach dem Missbrauch von **RBCD / S4U** nützlich, wenn du gezielt ein **WSMAN** -Service-Ticket statt eines allgemeinen `HTTP`-Tickets gefälscht oder angefordert hast.

### <span class="translation-source-anchor" id="certificate-based-authentication"></span>Zertifikatbasierte Authentifizierung

WinRM unterstützt auch die **Authentifizierung mit Clientzertifikaten**, doch das Zertifikat muss auf dem Ziel einem **lokalen Konto** zugeordnet sein. Aus offensiver Sicht ist dies in folgenden Fällen relevant:

- du hast ein gültiges Clientzertifikat und den zugehörigen privaten Schlüssel gestohlen oder exportiert, die bereits für WinRM zugeordnet sind;
- du hast **AD CS / Pass-the-Certificate** missbraucht, um ein Zertifikat für einen Prinzipal zu erhalten, und bist dann zu einem anderen Authentifizierungspfad gewechselt;
- du arbeitest in Umgebungen, die bewusst auf passwortbasierte Remotezugriffe verzichten.

```bash
evil-winrm -i <HOST_FQDN> -S -c user.crt -k user.key
```

WinRM mit Clientzertifikat ist deutlich weniger verbreitet als die Authentifizierung per Passwort/Hash/Kerberos. Wo sie jedoch zum Einsatz kommt, ermöglicht sie einen **passwortlosen Pfad für laterale Bewegung** , der auch nach einer Passwortrotation bestehen bleibt.

### <span class="translation-source-anchor" id="python--automation-with-pypsrp"></span>Python / Automatisierung mit `pypsrp`

Wenn du Automatisierung statt einer Operator-Shell benötigst, ermöglicht dir `pypsrp` die Verwendung von WinRM/PSRP aus Python mit Unterstützung für **NTLM**, **Zertifikatsauthentifizierung**, **Kerberos** und **CredSSP** .<sup>[[2]](#references)</sup>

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


Wenn du eine genauere Kontrolle als mit dem High-Level-Wrapper `Client` benötigst, sind die Low-Level-APIs `WSMan` + `RunspacePool` bei zwei häufigen Problemen im Einsatz nützlich:

- **`WSMAN`** als Kerberos-Dienst/SPN erzwingen, statt die standardmäßige `HTTP`-Annahme zu verwenden, auf die sich viele PowerShell-Clients stützen;
- eine Verbindung zu einem **nicht standardmäßigen PSRP-Endpunkt** herstellen, etwa einer **JEA** - oder benutzerdefinierten Sitzungskonfiguration, statt zu `Microsoft.PowerShell`.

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

### <span class="translation-source-anchor" id="custom-psrp-endpoints-and-jea-matter-during-lateral-movement"></span>Benutzerdefinierte PSRP-Endpunkte und JEA sind bei lateraler Bewegung relevant

Eine erfolgreiche WinRM-Authentifizierung bedeutet **nicht** immer, dass du beim standardmäßigen, uneingeschränkten `Microsoft.PowerShell`-Endpunkt landest. In ausgereiften Umgebungen können **benutzerdefinierte Sitzungskonfigurationen** oder **JEA** -Endpunkte mit eigenen ACLs und eigenem Ausführungsverhalten bereitgestellt werden.<sup>[[1]](#references)</sup>

Wenn du bereits Code auf einem Windows-Host ausführen kannst und wissen möchtest, welche Remoting-Schnittstellen verfügbar sind, zähle die registrierten Endpunkte auf:

```powershell
Get-PSSessionConfiguration | Select-Object Name, Permission
```

Wenn ein geeigneter Endpunkt vorhanden ist, gib ihn explizit an, statt die Standard-Shell zu verwenden:

```powershell
Enter-PSSession -ComputerName srv01.domain.local -ConfigurationName MyJEAEndpoint
```

Praktische offensive Auswirkungen:

- Ein **beschränkter** Endpunkt kann für laterale Bewegung dennoch ausreichen, wenn er genau die richtigen Cmdlets/Funktionen für die Dienststeuerung, den Dateizugriff, die Prozesserstellung oder die Ausführung beliebiger .NET-/externer Befehle bereitstellt.
- Eine **fehlerhaft konfigurierte JEA** -Rolle ist besonders wertvoll, wenn sie gefährliche Befehle wie `Start-Process`, weit gefasste Platzhalter, beschreibbare Provider oder benutzerdefinierte Proxyfunktionen bereitstellt, mit denen sich die vorgesehenen Beschränkungen umgehen lassen.
- Endpunkte, die auf **RunAs-virtuellen Konten** oder **gMSAs** basieren, ändern den effektiven Sicherheitskontext der ausgeführten Befehle. Insbesondere kann ein Endpunkt mit gMSA-Unterstützung eine **Netzwerkidentität beim zweiten Hop** bereitstellen, selbst wenn eine normale WinRM-Sitzung am klassischen Delegierungsproblem scheitern würde.

Untersuchen Sie bei einem benutzerdefinierten, beschränkten Endpunkt die effektiven Befehls- und Skriptberechtigungen getrennt: Eine kurze `Get-Command`-Liste allein beweist nicht, dass ein vorhandenes `.ps1` nicht ausgeführt werden kann. [JEA-Rollenfunktionen](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/role-capabilities) legen ausdrücklich fest, welche Skriptpfade aufgerufen werden können; für andere benutzerdefinierte Endpunkte können abweichende Sitzungsregeln gelten. Wenn ein zulässiges Skript eine gespeicherte `SecureString` verwendet, um Anmeldeinformationen für einen anderen Host zu erstellen, verwendet ein ohne expliziten Schlüssel erstelltes Blob [Windows DPAPI](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring) und benötigt zum Entschlüsseln in der Regel den Kontext des schützenden Benutzers und Computers. Prüfen Sie die ACL des Skripts, die zulässige Aufrufart, die RunAs-Identität und die Rechte der nachgelagerten Anmeldeinformationen, bevor Sie beschreibbaren Quellcode oder ein kopiertes Blob als Eskalationspfad zwischen Hosts einstufen. Geben Sie den geschützten Wert bei der passiven Aufzählung nicht aus.

Prüfen Sie bei einer benutzerdefinierten JEA-Funktion, die einen Dateipfad akzeptiert, gemeinsam die ACL des registrierten Endpunkts, die zugeordnete Rollenfunktion und die effektive RunAs-Identität. Ein Aufrufer kann `NoLanguage` unterliegen, während der Funktionscode im standardmäßigen Sprachmodus des Systems ausgeführt wird; ein virtuelles Konto kann außerdem lokale Administratorrechte besitzen. Prüft die Funktion ein zulässiges Verzeichnis mit einem rohen Zeichenfolgenpräfix und liest später den angegebenen Pfad, können `..`-Komponenten dazu führen, dass der Pfad außerhalb dieses Verzeichnisses aufgelöst wird. Maßgeblich ist der aufgelöste Pfad unter der Identität der Funktion, nicht der Sprachmodus des Aufrufers oder das scheinbare Präfix. Bestätigen Sie die erreichbare Funktion und ihre Prüfung des endgültigen Pfads, bevor Sie eine lesbare `.psrc`- oder `.pssc`-Datei als Fund eines privilegierten Dateizugriffs einstufen. Siehe die Hinweise von Microsoft zu [JEA-Rollenfunktionen](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/role-capabilities) und [Sicherheitsaspekten](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/security-considerations).

## <span class="translation-source-anchor" id="windows-native-winrm-lateral-movement"></span>Laterale Bewegung mit nativen Windows-WinRM-Funktionen

### `winrs.exe`

`winrs.exe` ist integriert und nützlich, wenn Sie **native WinRM-Befehlsausführung** wünschen, ohne eine interaktive PowerShell-Remoting-Sitzung zu öffnen:

```cmd
winrs -r:srv01.domain.local cmd /c whoami
winrs -r:https://srv01.domain.local:5986 -u:DOMAIN\\user -p:Password123! hostname
```

Zwei Flags werden leicht übersehen und sind in der Praxis wichtig:

- `/noprofile` ist oft erforderlich, wenn der Remoteprinzipal **kein** lokaler Administrator ist.
- `/allowdelegate` ermöglicht der Remote-Shell, Ihre Anmeldeinformationen für den Zugriff auf einen **dritten Host** zu verwenden (zum Beispiel, wenn der Befehl `\\fileserver\share` benötigt).

```cmd
winrs -r:srv01.domain.local /noprofile cmd /c set
winrs -r:srv01.domain.local /allowdelegate cmd /c dir \\fileserver.domain.local\share
```

In der Praxis führt `winrs.exe` häufig zu einer Remote-Prozesskette ähnlich der folgenden:

```text
svchost.exe (DcomLaunch) -> winrshost.exe -> cmd.exe /c <command>
```

Das sollte man im Hinterkopf behalten, denn es unterscheidet sich von der Ausführung über Dienste und von interaktiven PSRP-Sitzungen.

### <span class="translation-source-anchor" id="winrmcmd--ws-man-com-instead-of-powershell-remoting"></span>`winrm.cmd` / WS-Man-COM statt PowerShell-Remoting

Sie können Befehle auch über den **WinRM-Transport** ausführen, ohne `Enter-PSSession` zu verwenden, indem Sie WMI-Klassen über WS-Man aufrufen. Dabei bleibt WinRM der Transport, während die Remote-Ausführungsprimitive zu **WMI `Win32_Process.Create`** wird:

```cmd
winrm invoke Create wmicimv2/Win32_Process @{CommandLine="cmd.exe /c whoami > C:\\Windows\\Temp\\who.txt"} -r:srv01.domain.local
```

Dieser Ansatz ist hilfreich, wenn:

- Die PowerShell-Protokollierung stark überwacht wird.
- Sie den **WinRM-Transport** nutzen möchten, aber keinen klassischen PS-Remoting-Workflow.
- Sie benutzerdefinierte Tools rund um das COM-Objekt **`WSMan.Automation`** entwickeln oder verwenden.

## <span class="translation-source-anchor" id="ntlm-relay-to-winrm-ws-man"></span>NTLM-Relay zu WinRM (WS-Man)

Wenn SMB-Relay durch Signierung blockiert und LDAP-Relay eingeschränkt ist, kann **WS-Man/WinRM** dennoch ein attraktives Relay-Ziel sein. Moderne Versionen von `ntlmrelayx.py` enthalten **WinRM-Relay-Server** und können zu **`wsman://`** - oder **`winrms://`** -Zielen weiterleiten.

```bash
# Relay to HTTP WinRM
ntlmrelayx.py -t wsman://srv01.domain.local --no-smb-server -smb2support

# Relay to HTTPS WinRM
ntlmrelayx.py -t winrms://srv01.domain.local --no-smb-server -smb2support
```

Zwei praktische Hinweise:

- Relay ist am nützlichsten, wenn das Ziel **NTLM** akzeptiert und der weitergeleitete Prinzipal WinRM verwenden darf.
- Aktueller Impacket-Code verarbeitet ausdrücklich **`WSMANIDENTIFY: unauthenticated`** -Anfragen, damit Probes im Stil von `Test-WSMan` den Relay-Ablauf nicht unterbrechen.

Beachten Sie bei Einschränkungen über mehrere Hops nach dem Aufbau der ersten WinRM-Sitzung:

{{#ref}}
../active-directory-methodology/kerberos-double-hop-problem.md
{{#endref}}

## <span class="translation-source-anchor" id="opsec-and-detection-notes"></span>OPSEC- und Erkennungshinweise

- Bei **interaktivem PowerShell-Remoting** wird auf dem Ziel in der Regel **`wsmprovhost.exe`** gestartet.
- **`winrs.exe`** startet üblicherweise **`winrshost.exe`** und anschließend den angeforderten untergeordneten Prozess.
- Benutzerdefinierte **JEA** -Endpunkte führen Aktionen möglicherweise als virtuelle Konten vom Typ **`WinRM_VA_*`** oder als konfigurierte **gMSA** aus. Dadurch unterscheiden sich sowohl die Telemetriedaten als auch das Verhalten beim zweiten Hop von einer Shell im Kontext eines normalen Benutzers.<sup>[[1]](#references)</sup>
- Rechnen Sie mit Telemetriedaten zu **Netzwerkanmeldungen** , WinRM-Dienstereignissen und der PowerShell-Betriebs- und Skriptblockprotokollierung, wenn Sie PSRP statt einfachem `cmd.exe` verwenden.
- Wenn Sie nur einen einzelnen Befehl benötigen, ist `winrs.exe` oder eine einmalige WinRM-Ausführung möglicherweise unauffälliger als eine lange interaktive Remoting-Sitzung.
- Wenn Kerberos verfügbar ist, verwenden Sie vorzugsweise **FQDN + Kerberos** statt IP + NTLM, um sowohl Vertrauensprobleme als auch umständliche Änderungen an `TrustedHosts` auf der Clientseite zu vermeiden.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Microsoft: JEA-Sicherheitsüberlegungen](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/security-considerations?view=powershell-7.6)
- [2] [pypsrp-README](https://github.com/jborean93/pypsrp)
- [3] [Microsoft: Fehler `0x80090322` beim Verbinden von PowerShell mit einem Remoteserver über WinRM](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/error-0x80090322-when-connecting-powershell-to-remote-server-via-winrm)


{{#include ../../banners/hacktricks-training.md}}
