# <span class="translation-source-anchor" id="bloodhound--other-active-directory-enumeration-tools"></span>BloodHound und andere Tools zur Aufzählung von Active Directory

{{#include ../../banners/hacktricks-training.md}}

{{#ref}}
adws-enumeration.md
{{#endref}}

> HINWEIS: Diese Seite fasst einige der nützlichsten Dienstprogramme zusammen, um Active-Directory-Beziehungen **aufzuzählen** und **zu visualisieren** . Informationen zur Datenerfassung über den verdeckten Kanal **Active Directory Web Services (ADWS)** finden Sie in der Referenz oben.

---

## AD Explorer

[AD Explorer](https://docs.microsoft.com/en-us/sysinternals/downloads/adexplorer) (Sysinternals) ist ein erweiterter **AD-Viewer und -Editor** , der Folgendes ermöglicht:

* Grafisches Durchsuchen der Verzeichnisstruktur
* Bearbeiten von Objektattributen und Sicherheitsbeschreibungen
* Erstellen und Vergleichen von Momentaufnahmen zur Offline-Analyse

### <span class="translation-source-anchor" id="quick-usage"></span>Schnelleinstieg

1. Starten Sie das Tool und stellen Sie mit beliebigen Domänenanmeldedaten eine Verbindung zu `dc01.corp.local` her.
2. Erstellen Sie über `File ➜ Create Snapshot` eine Offline-Momentaufnahme.
3. Vergleichen Sie zwei Momentaufnahmen über `File ➜ Compare`, um Abweichungen bei Berechtigungen zu erkennen.

---

## ADRecon

[ADRecon](https://github.com/adrecon/ADRecon) extrahiert zahlreiche Artefakte aus einer Domäne (ACLs, GPOs, Vertrauensstellungen, CA-Vorlagen …) und erstellt einen **Excel-Bericht**.

```powershell
# On a Windows host in the domain
PS C:\> .\ADRecon.ps1 -OutputDir C:\Temp\ADRecon
```

---

## <span class="translation-source-anchor" id="bloodhound-graph-visualisation"></span>BloodHound (Graphvisualisierung)

[BloodHound](https://github.com/SpecterOps/BloodHound) nutzt die Graphentheorie, um verborgene Berechtigungsbeziehungen in lokal betriebenem AD, Entra ID und zusätzlichen Angriffsflächendaten aufzudecken, die Sie über OpenGraph einlesen.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="deployment-docker-ce"></span>Bereitstellung (Docker CE)

```bash
curl -L https://ghst.ly/getbhce | docker compose -f - up
# Web UI ➜ http://localhost:8080  (user: admin / password from logs)
```

### <span class="translation-source-anchor" id="collectors"></span>Sammler

* `SharpHound.exe` / `Invoke-BloodHound` – native Variante oder PowerShell-Variante
* `RustHound-CE` – plattformübergreifender CE-Sammler für Linux, macOS und Windows
* `NetExec --bloodhound` – schnelle LDAP-gestützte Datenerfassung unter Linux
* `AzureHound` – Aufzählung von Entra ID
* **SoaPy + BOFHound** – ADWS-Datenerfassung (siehe Link oben)

> BloodHound CE `v8+` änderte mit der Einführung von OpenGraph das Ausgabeformat der Sammler. Führen Sie nach einem Upgrade von Legacy-BloodHound oder älteren CE-Installationen die Erkennung mit aktuellen Sammlern erneut aus, bevor Sie die Daten importieren.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="common-sharphound-modes"></span>Gängige SharpHound-Modi

```powershell
SharpHound.exe --CollectionMethods All               # Full sweep (noisy)
SharpHound.exe --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
SharpHound.exe --Stealth --LDAP                      # Low noise LDAP only
SharpHound.exe --CollectionMethods Session --Loop --Loopduration 03:09:41
```

Die Collectors erzeugen JSON, das über die BloodHound-GUI eingelesen wird.

#### <span class="translation-source-anchor" id="sharphound-from-a-non-domain-joined-windows-host"></span>SharpHound von einem nicht in die Domäne eingebundenen Windows-Host aus

Wenn deine Operator-VM nicht in die Zieldomäne eingebunden ist, richte DNS auf einen DC aus, starte eine **network-only** -Shell, überprüfe, ob du `SYSVOL`/`NETLOGON` auf einem DC sehen kannst, und führe dann die Erfassung für die Remotedomäne aus:

```cmd
runas /netonly /user:CORP\svc_bh cmd.exe
net view \\dc01.corp.local
SharpHound.exe -d corp.local --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
```

Das ist nützlich für kurzlebige Jump-Hosts oder Operator-Workstations, die nicht in die Domäne eingebunden sein sollen.

#### <span class="translation-source-anchor" id="cross-platform-collection-from-linuxmacos"></span>Plattformübergreifende Erfassung unter Linux/macOS

```bash
# CE-compatible ZIP from Linux/macOS/Windows
rusthound-ce -d corp.local -u svc.collector@corp.local -p 'Passw0rd!' -z

# Quick LDAP-driven BloodHound dump from Linux
nxc ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --bloodhound --collection All
```

`RustHound-CE` ist eine gute Standardwahl, wenn du CE-kompatible Ausgaben von einem Nicht-Windows-Host erhalten möchtest.<sup>[[2]](#references)</sup> `NetExec` ist praktisch, wenn du es bereits zur LDAP-Validierung oder für Password-Spraying verwendest und schnell einen Graphen importieren möchtest. Für Nicht-AD-Datensätze lässt sich BloodHound OpenGraph mit Collectors wie [ShareHound](../../network-services-pentesting/pentesting-smb/README.md) erweitern.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="adpathfinder-opengraph-path-prioritisation"></span>ADPathFinder (Priorisierung von Pfaden in OpenGraph)

[ADPathFinder](https://github.com/NetSPI/AD-PathFinder) ergänzt BloodHound CE/OpenGraph, wenn der Graph zu groß ist, um ihn manuell zu durchsuchen. Statt nur zu fragen, ob ein Prinzipal ein bestimmtes Ziel erreichen kann, berechnet es kürzeste Pfade von vielen Benutzern und Computern mit geringen Berechtigungen zu hochwertigen Objekten und gruppiert Pfade, die dieselben Kanten verwenden, und zeigt den gemeinsam genutzten Engpass auf, der zuerst behoben werden sollte.<sup>[[4]](#references)</sup>

```bash
adpathfinder --setup-bloodhound-api
adpathfinder -i SharpHound.zip --ad
adpathfinder -i SharpHound.zip MSSQLHound.zip ConfigManBearPig.zip --ad --pwd Contoso,ContosoIT --ntds ntds.txt -p hashcat.potfile
```

Mit importierten Daten aus `MSSQLHound` und `ConfigManBearPig` kann ein einzelner Befund [AD CS](ad-certificates.md), [AD-Missbrauch über MSSQL](abusing-ad-mssql.md), und [SCCM-Angriffspfade](sccm-management-point-relay-sql-policy-secrets.md) verbinden, statt sie als separate Hinweise zu belassen.<sup>[[4]](#references)</sup> Beispiel für einen gemeinsamen Pfad:

```text
J.REPORTER > MSSQL_HasLogin > j.reporter > MSSQL_ExecuteAs > ReportSvc >
MSSQL_Connect > lab-sql01.training.local > MSSQL_LinkedAsAdmin > sccmdb.training.local >
MSSQL_ExecuteOnHost (as DA@TRAINING.LOCAL) > SCCMDB.TRAINING.LOCAL >
SCCM_AssignAllPermissions > SCCM_Site(TRN)
```

- Verfolge den **effektiven Sicherheitskontext** an jeder Kante. Ein Pfad wird für die Domäne kritisch, sobald ein Übergang mit einer privilegierten Domänenidentität ausgeführt wird – selbst wenn er bei einem normalen Benutzer beginnt.
- Gruppierte Befunde eignen sich ideal für die **Behebung von Engpässen**: Das Entfernen einer SQL-Impersonierungsberechtigung, eines Vertrauensverhältnisses zu einem verknüpften Server, eines Zertifikatvorlagen-Missbrauchspfads oder einer SCCM-Zuweisung kann viele kürzeste Pfade auf einmal unterbrechen.
- Priorisiere „mittlere“ Befunde mit **Graphkontext** neu. Deaktiviertes SMB-Signing, die Offenlegung von WebClient, Delegationsfehler oder für NTLM-Relay anfällige SQL-Server verdienen eine höhere Priorität, wenn der kompromittierte Knoten nachgelagerte Pfade zu Domänenadmins, Domänencontrollern, Zertifizierungsstellen oder SCCM-Standortservern hat.
- Wenn du außerdem eine `NTDS.dit`-Ausgabe und eine Hashcat-Potfile hast, verknüpft `--pwd` geknackte Passwörter mit BloodHound-Eigenschaften, sodass du schnell zwischen gewöhnlicher Passwortwiederverwendung und geknackten Anmeldedaten privilegierter, Kerberoast- oder AS-REP-Roast-anfälliger beziehungsweise pfadrelevanter Konten unterscheiden kannst.

### <span class="translation-source-anchor" id="privilege--logon-right-collection"></span>Erfassung von Berechtigungen und Anmelderechten

Windows-**Tokenberechtigungen** (z. B. `SeBackupPrivilege`, `SeDebugPrivilege`, `SeImpersonatePrivilege`, `SeAssignPrimaryTokenPrivilege`) können DACL-Prüfungen umgehen. Werden sie domänenweit erfasst, werden dadurch lokale LPE-Kanten sichtbar, die ACL-basierte Graphen übersehen. **Anmelderechte** (`SeInteractiveLogonRight`, `SeRemoteInteractiveLogonRight`, `SeNetworkLogonRight`, `SeServiceLogonRight`, `SeBatchLogonRight` und ihre `SeDeny*`-Gegenstücke) werden von LSA durchgesetzt, bevor überhaupt ein Token existiert, und Verweigerungen haben Vorrang. Dadurch schränken sie die laterale Bewegung (RDP/SMB/Anmeldung über geplante Tasks oder Dienste) maßgeblich ein.<sup>[[3]](#references)</sup>

**Führe Collectors nach Möglichkeit mit erhöhten Rechten aus** : UAC erstellt für interaktive Administratoren ein gefiltertes Token (über `NtFilterToken`), entfernt sensible Berechtigungen und markiert Admin-SIDs als „deny-only“. Wenn du Berechtigungen aus einer nicht erhöhten Shell aufzählst, bleiben wichtige Berechtigungen unsichtbar und BloodHound übernimmt die Kanten nicht.<sup>[[3]](#references)</sup>

Es gibt nun zwei sich ergänzende SharpHound-Erfassungsstrategien:<sup>[[3]](#references)</sup>

- **GPO-/SYSVOL-Analyse (unauffällig, geringe Berechtigungen):**
  1. GPOs über LDAP aufzählen (`(objectCategory=groupPolicyContainer)`) und jeweils `gPCFileSysPath` auslesen.
  2. `MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf` aus SYSVOL abrufen und den Abschnitt `[Privilege Rights]` auswerten, der Berechtigungs-/Anmelderechtsnamen SIDs zuordnet.
  3. GPO-Verknüpfungen über `gPLink` auf OUs, Standorten und Domänen auflösen, Computer in den verknüpften Containern auflisten und die Rechte diesen Rechnern zuordnen.
  4. Vorteil: funktioniert mit einem normalen Benutzerkonto und ist unauffällig; Nachteil: erfasst nur über GPO verteilte Rechte (lokale Anpassungen bleiben unberücksichtigt).

- **LSA-RPC-Aufzählung (auffällig, genau):**
  - Aus einem Kontext mit lokalen Administratorrechten auf dem Ziel die lokale Sicherheitsrichtlinie öffnen und für jedes Berechtigungs-/Anmelderecht `LsaEnumerateAccountsWithUserRight` aufrufen, um die zugewiesenen Prinzipale über RPC aufzulisten.
  - Vorteil: erfasst lokal oder außerhalb von GPO festgelegte Rechte; Nachteil: auffälliger Netzwerkverkehr und Administratorrechte auf jedem Host erforderlich.

**Beispiel für einen über diese Kanten erkennbaren Angriffspfad:** `CanRDP` ➜ Host, auf dem dein Benutzer auch über `SeBackupPrivilege` verfügt ➜ eine erhöhte Shell starten, um gefilterte Tokens zu vermeiden ➜ mithilfe der Backup-Semantik die Hives `SAM` und `SYSTEM` auslesen trotz restriktiver DACLs ➜ exfiltrieren und `secretsdump.py` offline ausführen, um den NT-Hash des lokalen Administrators für laterale Bewegung bzw. Rechteausweitung zu ermitteln.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="prioritising-kerberoasting-with-bloodhound"></span>Kerberoasting mit BloodHound priorisieren

Graphkontext nutzen, um das Roasting gezielt auszurichten:

1. Einmalig mit einem ADWS-kompatiblen Collector Daten erfassen und offline weiterarbeiten:
   ```bash
   rusthound-ce -d corp.local -u svc.collector -p 'Passw0rd!' -c All -z
   ```
2. Die ZIP-Datei importieren, den kompromittierten Prinzipal als kompromittiert markieren und integrierte Abfragen ausführen (*Kerberoastable Benutzer*, *Kürzeste Pfade zu Domänenadministratoren*), um SPN-Konten mit Administrator- oder Infrastrukturrechten zu finden.
3. SPNs nach ihrem Schadensradius priorisieren; vor dem Knacken `pwdLastSet`, `lastLogon` und die zulässigen Verschlüsselungstypen prüfen.
4. Nur ausgewählte Tickets anfordern, offline knacken und BloodHound anschließend mit den neu gewonnenen Zugriffsmöglichkeiten erneut abfragen:
   ```bash
   netexec ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --kerberoasting kerberoast.txt --spn svc-sql
   ```

## Group3r

[Group3r](https://github.com/Group3r/Group3r) zählt **Gruppenrichtlinienobjekte** auf und hebt Fehlkonfigurationen hervor.

```bash
# Execute inside the domain
Group3r.exe -f gpo.log   # -s to stdout
```

---

## PingCastle

[PingCastle](https://www.pingcastle.com/documentation/) führt eine **Integritätsprüfung** von Active Directory durch und erstellt einen HTML-Bericht mit Risikobewertung.

```powershell
PingCastle.exe --healthcheck --server corp.local --user bob --password "P@ssw0rd!"
```

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [BloodHound Community Edition v8 startet mit OpenGraph: Identitätsangriffspfade jenseits von Active Directory und Entra ID](https://specterops.io/blog/2025/07/29/bloodhound-community-edition-v8-launches-with-opengraph-identity-attack-paths-beyond-active-directory-entra-id/)
- [2] [RustHound-CE](https://github.com/g0h4n/RustHound-CE)
- [3] [Jenseits von ACLs: Windows-Pfade zur Rechteausweitung mit BloodHound abbilden](https://www.synacktiv.com/en/publications/beyond-acls-mapping-windows-privilege-escalation-paths-with-bloodhound.html)
- [4] [ADPathFinder: OpenGraph-Angriffspfade in BloodHound CE abbilden](https://www.netspi.com/blog/technical-blog/network-pentesting/adpathfinder-opengraph-attack-path-mapping-in-bloodhound-ce/)

{{#include ../../banners/hacktricks-training.md}}
