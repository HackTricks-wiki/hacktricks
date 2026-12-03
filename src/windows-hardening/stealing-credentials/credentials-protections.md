# <span class="translation-source-anchor" id="windows-credentials-protections"></span>Windows-Anmeldeinformationsschutz

{{#include ../../banners/hacktricks-training.md}}

## WDigest

Das [WDigest](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>)-Protokoll, das mit Windows XP eingeführt wurde, wurde für die Authentifizierung über das HTTP-Protokoll entwickelt und ist **standardmäßig unter Windows XP bis Windows 8.0 sowie unter Windows Server 2003 bis Windows Server 2012 aktiviert**. Diese Standardeinstellung führt zur **Speicherung von Passwörtern im Klartext in LSASS** (Local Security Authority Subsystem Service). Ein Angreifer kann Mimikatz verwenden, um **diese Anmeldedaten auszulesen** , indem er Folgendes ausführt:<sup>[[8]](#references)</sup>

```bash
sekurlsa::wdigest
```

Um diese Funktion **ein- oder auszuschalten**, müssen die Registrierungsschlüssel _**UseLogonCredential**_ und _**Negotiate**_ unter _**HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\WDigest**_ auf „1“ gesetzt werden. Wenn diese Schlüssel **fehlen oder auf „0“ gesetzt sind**, ist WDigest **deaktiviert**:

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential
```

## <span class="translation-source-anchor" id="lsa-protection-pp--ppl-protected-processes"></span>LSA-Schutz (durch PP und PPL geschützte Prozesse)

**Protected Process (PP)** und **Protected Process Light (PPL)** sind **Schutzmechanismen auf Kernel-Ebene von Windows** , die den unbefugten Zugriff auf sensible Prozesse wie **LSASS** verhindern sollen. Das **PP-Modell** wurde mit **Windows Vista** eingeführt und ursprünglich zur Durchsetzung von **DRM** entwickelt. Geschützt werden konnten damit nur Binärdateien, die mit einem **speziellen Medienzertifikat** signiert waren. Auf einen als **PP** gekennzeichneten Prozess können nur andere Prozesse zugreifen, die **ebenfalls PP** sind und über eine **gleich hohe oder höhere Schutzstufe** verfügen. Doch selbst dann ist der Zugriff **nur mit eingeschränkten Zugriffsrechten** möglich, sofern er nicht ausdrücklich erlaubt wurde.

**PPL**, eingeführt mit **Windows 8.1**, ist eine flexiblere Variante von PP. Damit werden **vielfältigere Einsatzmöglichkeiten** (z. B. für LSASS und Defender) ermöglicht, indem **„Schutzstufen“** eingeführt werden, die auf dem Feld **EKU (Enhanced Key Usage) der digitalen Signatur** basieren. Die Schutzstufe wird im Feld `EPROCESS.Protection` gespeichert. Dieses ist eine `PS_PROTECTION`-Struktur mit folgenden Feldern:
- **Typ** (`Protected` oder `ProtectedLight`)
- **Signierer** (z. B. `WinTcb`, `Lsa`, `Antimalware` usw.)

Diese Struktur ist in einem einzelnen Byte gepackt und legt fest, **wer auf wen zugreifen kann**:
- **Prozesse mit höheren Signiererwerten können auf solche mit niedrigeren Werten zugreifen**
- **PPLs können nicht auf PPs zugreifen**
- **Nicht geschützte Prozesse können auf keine PPLs oder PPs zugreifen**
  
### <span class="translation-source-anchor" id="what-you-need-to-know-from-an-offensive-perspective"></span>Was aus offensiver Sicht wichtig ist

- Wenn **LSASS als PPL ausgeführt wird**, schlagen Versuche, den Prozess aus einem normalen Administratorkontext mit `OpenProcess(PROCESS_VM_READ | QUERY_INFORMATION)` zu öffnen, **mit `0x5 (Access Denied)`** fehl – selbst wenn `SeDebugPrivilege` aktiviert ist.
- Sie können den **LSASS-Schutzstatus überprüfen** , indem Sie Tools wie Process Hacker verwenden oder programmgesteuert den Wert `EPROCESS.Protection` auslesen.
- LSASS hat typischerweise den Wert `PsProtectedSignerLsa-Light` (`0x41`). Darauf können **nur Prozesse zugreifen, die mit einem höherstufigen Signierer signiert sind**, beispielsweise `WinTcb` (`0x61` oder `0x62`).
- PPL ist eine **Beschränkung, die nur im Userland gilt**; **Code auf Kernel-Ebene kann sie vollständig umgehen**.
- Dass LSASS durch PPL geschützt ist, **verhindert das Auslesen von Anmeldedaten nicht, wenn Sie Kernel-Shellcode ausführen können** oder **einen privilegierten Prozess mit den entsprechenden Zugriffsrechten nutzen**.
- Zum **Aktivieren oder Entfernen von PPL** ist ein Neustart oder eine Änderung der **Secure-Boot-/UEFI-Einstellungen** erforderlich. Dadurch kann die PPL-Einstellung auch nach dem Rückgängigmachen von Registrierungsänderungen bestehen bleiben.
  
### <span class="translation-source-anchor" id="create-a-ppl-process-at-launch-documented-api"></span>PPL-Prozess beim Start erstellen (dokumentierte API)

Windows bietet eine dokumentierte Möglichkeit, beim Erstellen eines untergeordneten Prozesses über die Liste der erweiterten Startattribute eine Protected-Process-Light-Stufe anzufordern. Dadurch werden die Signaturanforderungen nicht umgangen – das Zielabbild muss für die angeforderte Signiererkategorie signiert sein.

Minimaler Ablauf in C/C++:

```c
// Request a PPL protection level for the child process at creation time
// Requires Windows 8.1+ and a properly signed image for the selected level
#include <windows.h>

int wmain(int argc, wchar_t **argv) {
    STARTUPINFOEXW si = {0};
    PROCESS_INFORMATION pi = {0};
    si.StartupInfo.cb = sizeof(si);

    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attrSize);
    si.lpAttributeList = (PPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, attrSize);
    if (!si.lpAttributeList) return 1;

    if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attrSize)) return 1;

    DWORD level = PROTECTION_LEVEL_ANTIMALWARE_LIGHT; // or WINDOWS_LIGHT/LSA_LIGHT/WINTCB_LIGHT
    if (!UpdateProcThreadAttribute(
            si.lpAttributeList, 0,
            PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL,
            &level, sizeof(level), NULL, NULL)) {
        return 1;
    }

    DWORD flags = EXTENDED_STARTUPINFO_PRESENT;
    if (!CreateProcessW(L"C\\Windows\\System32\\notepad.exe", NULL, NULL, NULL, FALSE,
                        flags, NULL, NULL, &si.StartupInfo, &pi)) {
        // If the image isn't signed appropriately for the requested level,
        // CreateProcess will fail with ERROR_INVALID_IMAGE_HASH (577).
        return 1;
    }

    // cleanup
    DeleteProcThreadAttributeList(si.lpAttributeList);
    HeapFree(GetProcessHeap(), 0, si.lpAttributeList);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
```

Hinweise und Einschränkungen:
- Verwenden Sie `STARTUPINFOEX` mit `InitializeProcThreadAttributeList` und `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL, ...)`. Übergeben Sie anschließend `EXTENDED_STARTUPINFO_PRESENT` an `CreateProcess*`.<sup>[[2]](#references)[[3]](#references)[[4]](#references)</sup>
- Der Schutz-`DWORD` kann auf Konstanten wie `PROTECTION_LEVEL_WINTCB_LIGHT`, `PROTECTION_LEVEL_WINDOWS`, `PROTECTION_LEVEL_WINDOWS_LIGHT`, `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` oder `PROTECTION_LEVEL_LSA_LIGHT` gesetzt werden.
- Der untergeordnete Prozess wird nur dann als PPL gestartet, wenn sein Abbild für die jeweilige Signiererkategorie signiert ist. Andernfalls schlägt die Prozesserstellung fehl, häufig mit `ERROR_INVALID_IMAGE_HASH (577)` / `STATUS_INVALID_IMAGE_HASH (0xC0000428)`.
- Dies ist keine Umgehung, sondern eine unterstützte API für ordnungsgemäß signierte Abbilder. Sie eignet sich zur Härtung von Tools oder zur Überprüfung PPL-geschützter Konfigurationen.

Beispiel für eine CLI mit einem minimalen Loader:<sup>[[1]](#references)</sup>
- Antimalware-Signierer: `CreateProcessAsPPL.exe 3 C:\Tools\agent.exe --svc`
- LSA-Light-Signierer: `CreateProcessAsPPL.exe 4 C:\Windows\System32\notepad.exe`

**Optionen zum Umgehen des PPL-Schutzes:**

Wenn Sie LSASS trotz PPL auslesen möchten, haben Sie drei Möglichkeiten:
1. Verwenden Sie einen **signierten Kernel-Treiber (z. B. Mimikatz + mimidrv.sys)** , um das **LSASS-Schutzflag zu entfernen**:

![Ausgabe des Mimikatz-mimidrv-Treibers mit einer Interaktion zum Anmeldedatenschutz](../../images/mimidrv.png)

2. Verwenden Sie einen **eigenen anfälligen Treiber (Bring Your Own Vulnerable Driver, BYOVD)** , um eigenen Kernel-Code auszuführen und den Schutz zu deaktivieren. Tools wie **PPLKiller**, **gdrv-loader** oder **kdmapper** machen dies praktikabel.
3. **Stehlen Sie einen vorhandenen LSASS-Handle** aus einem anderen Prozess, der ihn geöffnet hat (z. B. einem AV-Prozess), und **duplizieren Sie ihn** anschließend in Ihren Prozess. Darauf basiert die Technik `pypykatz live lsa --method handledup`.
4. **Nutzen Sie einen privilegierten Prozess aus** , der beliebigen Code in seinen Adressraum oder in einen anderen privilegierten Prozess laden kann, um die PPL-Beschränkungen effektiv zu umgehen. Ein Beispiel dafür finden Sie unter [bypassing-lsa-protection-in-userland](https://blog.scrt.ch/2021/04/22/bypassing-lsa-protection-in-userland/) oder [https://github.com/itm4n/PPLdump](https://github.com/itm4n/PPLdump).

**Aktuellen Status des LSA-Schutzes (PPL/PP) für LSASS überprüfen**:

```bash
reg query HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA /v RunAsPPL
```

Bei der Ausführung von **`mimikatz privilege::debug sekurlsa::logonpasswords`** schlägt der Vorgang aufgrund dieses Schutzes wahrscheinlich mit dem Fehlercode `0x00000005` fehl.

- Weitere Informationen zu dieser Prüfung finden Sie unter [https://itm4n.github.io/lsass-runasppl/](https://itm4n.github.io/lsass-runasppl/)<sup>[[5]](#references)</sup>


## Credential Guard

**Credential Guard**, eine Funktion, die ausschließlich in **Windows 10 (Enterprise- und Education-Editionen)** verfügbar ist, erhöht mithilfe von **Virtual Secure Mode (VSM)** und **virtualisierungsbasierter Sicherheit (VBS)** die Sicherheit der Computeranmeldeinformationen. Dabei werden CPU-Virtualisierungserweiterungen genutzt, um wichtige Prozesse in einem geschützten Speicherbereich zu isolieren, auf den das Hauptbetriebssystem keinen Zugriff hat. Diese Isolierung stellt sicher, dass selbst der Kernel nicht auf den Speicher im VSM zugreifen kann, und schützt so Anmeldeinformationen wirksam vor Angriffen wie **Pass-the-Hash**. Die **Local Security Authority (LSA)** läuft in dieser sicheren Umgebung als Trustlet, während der **LSASS** -Prozess im Hauptbetriebssystem lediglich als Kommunikationsschnittstelle zur LSA des VSM dient.

Standardmäßig ist **Credential Guard** nicht aktiv und muss in einer Organisation manuell aktiviert werden. Die Funktion ist entscheidend für einen verbesserten Schutz vor Tools wie **Mimikatz**, deren Fähigkeit zum Auslesen von Anmeldeinformationen dadurch eingeschränkt wird. Dennoch können Sicherheitslücken weiterhin ausgenutzt werden, indem benutzerdefinierte **Security Support Providers (SSP)** hinzugefügt werden, um bei Anmeldeversuchen Anmeldeinformationen im Klartext abzufangen.

Um zu überprüfen, ob **Credential Guard** aktiviert ist, kann der Registrierungsschlüssel _**LsaCfgFlags**_ unter _**HKLM\System\CurrentControlSet\Control\LSA**_ überprüft werden. Der Wert „**1**“ weist auf eine Aktivierung mit **UEFI-Sperre** hin, „**2**“ auf eine Aktivierung ohne Sperre und „**0**“ bedeutet, dass die Funktion nicht aktiviert ist. Diese Überprüfung des Registrierungsschlüssels ist zwar ein starkes Indiz, aber nicht der einzige Schritt zum Aktivieren von Credential Guard. Ausführliche Anleitungen und ein PowerShell-Skript zum Aktivieren dieser Funktion sind online verfügbar.

```bash
reg query HKLM\System\CurrentControlSet\Control\LSA /v LsaCfgFlags
```

Eine umfassende Erklärung sowie Anweisungen zum Aktivieren von **Credential Guard** in Windows 10 und zur automatischen Aktivierung auf kompatiblen Systemen mit **Windows 11 Enterprise und Education (Version 22H2)** finden Sie in der [Dokumentation von Microsoft](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage).<sup>[[9]](#references)</sup>

Weitere Informationen zur Implementierung benutzerdefinierter SSPs zum Abfangen von Anmeldeinformationen finden Sie in [dieser Anleitung](../active-directory-methodology/custom-ssp.md).

## <span class="translation-source-anchor" id="rdp-restrictedadmin-mode"></span>RDP-Modus „Eingeschränkte Administration“

Mit **Windows 8.1 und Windows Server 2012 R2** wurden mehrere neue Sicherheitsfunktionen eingeführt, darunter der _**Modus „Eingeschränkte Administration“ für RDP**_. Dieser Modus wurde entwickelt, um die Sicherheit zu erhöhen, indem die Risiken von Angriffen mit [**Pass-the-Hash**](https://blog.ahasayen.com/pass-the-hash/) verringert werden.

Bei einer RDP-Verbindung mit einem Remotecomputer werden Ihre Anmeldeinformationen herkömmlicherweise auf dem Zielcomputer gespeichert. Dies stellt ein erhebliches Sicherheitsrisiko dar, insbesondere bei der Verwendung von Konten mit erweiterten Berechtigungen. Mit der Einführung des _**Modus „Eingeschränkte Administration“**_ wird dieses Risiko jedoch deutlich verringert.

Wird eine RDP-Verbindung mit dem Befehl **mstsc.exe /RestrictedAdmin** hergestellt, erfolgt die Authentifizierung am Remotecomputer, ohne dass Ihre Anmeldeinformationen dort gespeichert werden. Dieser Ansatz stellt sicher, dass Ihre Anmeldedaten im Falle einer Malware-Infektion oder wenn ein böswilliger Benutzer Zugriff auf den Remoteserver erhält, nicht kompromittiert werden, da sie nicht auf dem Server gespeichert sind.

Beachten Sie, dass bei **Restricted Admin mode** Zugriffsversuche auf Netzwerkressourcen über die RDP-Sitzung nicht Ihre persönlichen Anmeldedaten verwenden. Stattdessen wird die **Identität des Computers** verwendet.

Diese Funktion ist ein bedeutender Fortschritt bei der Absicherung von Remotedesktopverbindungen und dem Schutz vertraulicher Informationen vor Offenlegung im Falle einer Sicherheitsverletzung.

![Windows-RAM-Speicherdiagramm im Kontext der Extraktion von Anmeldedaten](../../images/RAM.png)

Ausführlichere Informationen finden Sie unter [dieser Ressource](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/).<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="cached-credentials"></span>Zwischengespeicherte Anmeldedaten

Windows schützt **Domänenanmeldedaten** mithilfe der **Local Security Authority (LSA)**, die Anmeldevorgänge mit Sicherheitsprotokollen wie **Kerberos** und **NTLM** unterstützt. Eine wichtige Funktion von Windows ist die Möglichkeit, die **letzten zehn Domänenanmeldungen** zwischenzuspeichern, damit Benutzer auch dann auf ihre Computer zugreifen können, wenn der **Domänencontroller offline ist** – ein großer Vorteil für Laptopbenutzer, die sich häufig außerhalb des Netzwerks ihres Unternehmens befinden.

Die Anzahl der zwischengespeicherten Anmeldungen lässt sich über einen bestimmten **Registrierungsschlüssel oder eine Gruppenrichtlinie** anpassen. Um diese Einstellung anzuzeigen oder zu ändern, wird der folgende Befehl verwendet:

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

Der Zugriff auf diese zwischengespeicherten Anmeldedaten ist streng geregelt. Nur das **SYSTEM** -Konto verfügt über die erforderlichen Berechtigungen, um sie anzuzeigen. Administratoren, die auf diese Informationen zugreifen müssen, benötigen dazu SYSTEM-Benutzerrechte. Die Anmeldedaten werden hier gespeichert: `HKEY_LOCAL_MACHINE\SECURITY\Cache`

Mit **Mimikatz** lassen sich diese zwischengespeicherten Anmeldedaten mithilfe des Befehls `lsadump::cache` extrahieren.

Weitere Informationen finden Sie in der ausführlichen [Quelle](http://juggernaut.wikidot.com/cached-credentials).<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="protected-users"></span>Geschützte Benutzer

Die Mitgliedschaft in der **Gruppe „Geschützte Benutzer“** bietet mehrere Sicherheitsverbesserungen und schützt Benutzer besser vor dem Diebstahl und Missbrauch von Anmeldedaten:

- **Anmeldedatendelegierung (CredSSP)**: Selbst wenn die Gruppenrichtlinieneinstellung **Delegierung von Standardanmeldedaten zulassen** aktiviert ist, werden Klartextanmeldedaten geschützter Benutzer nicht zwischengespeichert.
- **Windows Digest**: Ab **Windows 8.1 und Windows Server 2012 R2** speichert das System die Klartextanmeldedaten geschützter Benutzer unabhängig vom Status von Windows Digest nicht zwischen.
- **NTLM**: Das System speichert weder die Klartextanmeldedaten noch die NT-Einwegfunktionen (NTOWF) geschützter Benutzer zwischen.
- **Kerberos**: Bei geschützten Benutzern erzeugt die Kerberos-Authentifizierung weder **DES-** noch **RC4-Schlüssel**. Außerdem werden weder Klartextanmeldedaten noch Langzeitschlüssel über den anfänglichen Abruf des Ticket-Granting-Tickets (TGT) hinaus zwischengespeichert.
- **Offlineanmeldung**: Bei der Anmeldung oder beim Entsperren wird für geschützte Benutzer kein zwischengespeicherter Verifikator erstellt. Daher wird die Offlineanmeldung für diese Konten nicht unterstützt.

Diese Schutzmaßnahmen werden aktiviert, sobald sich ein Benutzer, der Mitglied der **Gruppe „Geschützte Benutzer“** ist, am Gerät anmeldet. So wird sichergestellt, dass wichtige Sicherheitsmaßnahmen zum Schutz vor verschiedenen Methoden der Kompromittierung von Anmeldedaten greifen.

Ausführlichere Informationen finden Sie in der offiziellen [Dokumentation](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group).<sup>[[10]](#references)</sup>

**Tabelle aus** [**der Dokumentation**](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory).<sup>[[11]](#references)</sup>

| Windows Server 2003, Produktionsfreigabe | Windows Server 2003 SP1 oder höher | `Windows Server 2012`<br>`Windows Server 2008 R2`<br>`Windows Server 2008` | Windows Server 2016          |
| ----------------------- | ------------------------ | ----------------------------------------------------------------------------- | ---------------------------- |
| Kontenoperatoren       | Kontenoperatoren        | Kontenoperatoren                                                             | Kontenoperatoren            |
| Administrator           | Administrator            | Administrator                                                                 | Administrator                |
| Administratoren          | Administratoren           | Administratoren                                                                | Administratoren               |
| Sicherungsoperatoren        | Sicherungsoperatoren         | Sicherungsoperatoren                                                              | Sicherungsoperatoren             |
| Zertifikatsherausgeber         |                          |                                                                               |                              |
| Domänenadministratoren           | Domänenadministratoren            | Domänenadministratoren                                                                 | Domänenadministratoren                |
| Domänencontroller      | Domänencontroller       | Domänencontroller                                                            | Domänencontroller           |
| Organisations-Admins       | Organisations-Admins        | Organisations-Admins                                                             | Organisations-Admins            |
|                         |                          |                                                                               | Organisationsschlüssel-Admins        |
|                         |                          |                                                                               | Schlüssel-Admins                   |
| Krbtgt                  | Krbtgt                   | Krbtgt                                                                        | Krbtgt                       |
| Druck-Operatoren         | Druck-Operatoren          | Druck-Operatoren                                                               | Druck-Operatoren              |
|                         |                          | Schreibgeschützte Domänencontroller                                                  | Schreibgeschützte Domänencontroller |
| Replikator              | Replikator               | Replikator                                                                    | Replikator                   |
| Schema-Admins           | Schema-Admins            | Schema-Admins                                                                 | Schema-Admins                |
| Serveroperatoren        | Serveroperatoren         | Serveroperatoren                                                              | Serveroperatoren             |

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [CreateProcessAsPPL – minimaler PPL-Prozessstarter](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [2] [STARTUPINFOEX-Struktur (Win32-API)](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-startupinfoexw)
- [3] [InitializeProcThreadAttributeList (Win32-API)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-initializeprocthreadattributelist)
- [4] [UpdateProcThreadAttribute (Win32-API)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [5] [LSASS RunAsPPL – Hintergrund und Interna](https://itm4n.github.io/lsass-runasppl/)
- [6] [Modus „Eingeschränkter Administrator“ für RDP](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/)
- [7] [Zwischengespeicherte Anmeldeinformationen – Juggernaut AppSec Wiki](http://juggernaut.wikidot.com/cached-credentials)
- [8] [WDigest-Authentifizierung (Microsoft TechNet)](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>)
- [9] [Windows Defender Credential Guard verwalten (Microsoft Learn)](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage)
- [10] [Sicherheitsgruppe „Geschützte Benutzer“ (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- [11] [Anhang C: Geschützte Konten und Gruppen in Active Directory (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

{{#include ../../banners/hacktricks-training.md}}
