# Diamond-Ticket

{{#include ../../banners/hacktricks-training.md}}

## Diamond-Ticket

**Wie ein goldenes Ticket** ist ein Diamond Ticket ein TGT, mit dem sich **auf jeden Dienst als beliebiger Benutzer zugreifen** lässt. Ein Golden Ticket wird vollständig offline gefälscht, mit dem krbtgt-Hash der jeweiligen Domäne verschlüsselt und anschließend zur Verwendung in eine Anmeldesitzung eingefügt. Da Domänencontroller nicht nachverfolgen, welche TGTs sie (oder andere) rechtmäßig ausgestellt haben, akzeptieren sie bereitwillig TGTs, die mit ihrem eigenen krbtgt-Hash verschlüsselt sind.<sup>[[1]](#references)</sup>

Es gibt zwei gängige Methoden, die Verwendung von Golden Tickets zu erkennen:

- Achten Sie auf TGS-REQs ohne zugehörige AS-REQs.
- Achten Sie auf TGTs mit unsinnigen Werten, etwa der standardmäßigen Laufzeit von 10 Jahren in Mimikatz.

Ein **Diamond Ticket** entsteht durch **Ändern der Felder eines legitimen, von einem DC ausgestellten TGTs**. Dazu wird ein **TGT** **angefordert**, mit dem krbtgt-Hash der Domäne **entschlüsselt** , werden die gewünschten Ticketfelder **geändert** und das Ticket anschließend **erneut verschlüsselt**. Damit werden die **beiden zuvor genannten Schwachstellen** eines Golden Tickets umgangen, denn:<sup>[[1]](#references)</sup>

- TGS-REQs geht eine AS-REQ voraus.
- Das TGT wurde von einem DC ausgestellt und enthält daher alle korrekten Details der Kerberos-Richtlinie der Domäne. Auch wenn sich diese bei einem Golden Ticket präzise fälschen lassen, ist das komplexer und fehleranfälliger.

### <span class="translation-source-anchor" id="requirements--workflow"></span>Voraussetzungen und Arbeitsablauf

- **Kryptografisches Material**: der AES256-Schlüssel von krbtgt (bevorzugt) oder der NTLM-Hash, um das TGT zu entschlüsseln und neu zu signieren.
- **Legitimer TGT-Blob**: abgerufen mit `/tgtdeleg`, `asktgt`, `s4u` oder durch Exportieren von Tickets aus dem Arbeitsspeicher.
- **Kontextdaten**: die RID des Zielbenutzers, Gruppen-RIDs/SIDs und (optional) aus LDAP abgeleitete PAC-Attribute.
- **Dienstschlüssel** (nur wenn Sie Diensttickets neu erstellen möchten): AES-Schlüssel des Dienst-SPN, der imitiert werden soll.

1. Rufen Sie per AS-REQ ein TGT für einen beliebigen kontrollierten Benutzer ab (Rubeus `/tgtdeleg` ist praktisch, da es den Client dazu zwingt, den Kerberos-GSS-API-Ablauf ohne Anmeldedaten durchzuführen).
2. Entschlüsseln Sie das zurückgegebene TGT mit dem krbtgt-Schlüssel und passen Sie die PAC-Attribute an (Benutzer, Gruppen, Anmeldeinformationen, SIDs, Geräteansprüche usw.).
3. Verschlüsseln/signieren Sie das Ticket mit demselben krbtgt-Schlüssel erneut und fügen Sie es in die aktuelle Anmeldesitzung ein (`kerberos::ptt`, `Rubeus.exe ptt`...).
4. Optional können Sie den Vorgang mit einem Dienstticket wiederholen, indem Sie einen gültigen TGT-Blob und den Schlüssel des Zieldienstes angeben, um auf dem Netzwerk unauffällig zu bleiben.

### <span class="translation-source-anchor" id="updated-rubeus-tradecraft-2024"></span>Aktualisierte Rubeus-Techniken (2024 und später)

Neuere Arbeiten von Huntress haben die Aktion `diamond` in Rubeus modernisiert, indem sie die Verbesserungen `/ldap` und `/opsec` übernommen haben, die zuvor nur für Golden und Silver Tickets verfügbar waren. `/ldap` ruft nun echte PAC-Kontextdaten ab, indem LDAP abgefragt **und** SYSVOL eingebunden wird, um Konto-/Gruppenattribute sowie Kerberos-/Kennwortrichtlinien zu extrahieren (z. B. `GptTmpl.inf`), während `/opsec` den AS-REQ/AS-REP-Ablauf an Windows anpasst, indem ein zweistufiger Preauthentifizierungs-Austausch durchgeführt und AES-only sowie realistische KDCOptions erzwungen werden. Dadurch werden offensichtliche Indikatoren wie fehlende PAC-Felder oder Richtlinien widersprechende Gültigkeitszeiträume deutlich reduziert.<sup>[[3]](#references)</sup>

```powershell
# Query RID/context data (PowerView/SharpView/AD modules all work)
Get-DomainUser -Identity <username> -Properties objectsid | Select-Object samaccountname,objectsid

# Craft a high-fidelity diamond TGT and inject it
./Rubeus.exe diamond /tgtdeleg \
  /ticketuser:svc_sql /ticketuserid:1109 \
  /groups:512,519 \
  /krbkey:<KRBTGT_AES256_KEY> \
  /ldap /ldapuser:MARVEL\loki /ldappassword:Mischief$ \
  /opsec /nowrap
```

- `/ldap` (optional mit `/ldapuser` und `/ldappassword`) fragt AD und SYSVOL ab, um die PAC-Richtliniendaten des Zielbenutzers nachzubilden.
- `/opsec` erzwingt einen Windows-ähnlichen AS-REQ-Wiederholungsversuch, setzt auffällige Flags auf null und beschränkt sich auf AES256.
- `/tgtdeleg` ermöglicht es, das Klartextpasswort oder den NTLM-/AES-Schlüssel des Opfers nicht anzufassen und trotzdem ein entschlüsselbares TGT zurückzugeben.

### <span class="translation-source-anchor" id="service-ticket-recutting"></span>Erneutes Erstellen von Service-Tickets

Dieselbe Rubeus-Aktualisierung führte die Möglichkeit ein, die Diamond-Technik auf TGS-Blobs anzuwenden. Wenn Sie `diamond` ein **Base64-kodiertes TGT** (aus `asktgt`, `/tgtdeleg` oder einem zuvor gefälschten TGT), den **Service-SPN** und den **AES-Schlüssel des Dienstes** übergeben, können Sie realistische Service-Tickets erstellen, ohne den KDC zu kontaktieren – praktisch ein unauffälligeres Silver Ticket.<sup>[[3]](#references)</sup>

```powershell
./Rubeus.exe diamond \
  /ticket:<BASE64_TGT_OR_KRB-CRED> \
  /service:cifs/dc01.lab.local \
  /servicekey:<AES256_SERVICE_KEY> \
  /ticketuser:svc_sql /ticketuserid:1109 \
  /ldap /opsec /nowrap
```

Dieser Ablauf ist ideal, wenn Sie bereits über den Schlüssel eines Dienstkontos verfügen (z. B. ausgelesen mit `lsadump::lsa /inject` oder `secretsdump.py`) und ein einzelnes TGS erstellen möchten, das exakt zu den AD-Richtlinien, Zeiträumen und PAC-Daten passt, ohne neuen AS-/TGS-Datenverkehr zu erzeugen.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="sapphire-style-pac-swaps-2025"></span>PAC-Austausch nach Sapphire-Art (2025)

Eine neuere Variante, die manchmal als **Sapphire-Ticket** bezeichnet wird, kombiniert die „echte TGT“-Basis von Diamond mit **S4U2self+U2U** , um einen privilegierten PAC zu stehlen und in das eigene TGT einzufügen. Anstatt zusätzliche SIDs zu erfinden, fordern Sie ein U2U-S4U2self-Ticket für einen Benutzer mit hohen Berechtigungen an, wobei `sname` auf den anfordernden Benutzer mit niedrigen Berechtigungen verweist; die KRB_TGS_REQ enthält das TGT des Anforderers in `additional-tickets` und setzt `ENC-TKT-IN-SKEY`, sodass sich das Service-Ticket mit dem Schlüssel dieses Benutzers entschlüsseln lässt. Anschließend extrahieren Sie den privilegierten PAC und fügen ihn vor der erneuten Signierung mit dem krbtgt-Schlüssel in Ihr legitimes TGT ein.<sup>[[2]](#references)[[5]](#references)</sup>

Impackets `ticketer.py` unterstützt Sapphire jetzt über `-impersonate` + `-request` (Live-KDC-Austausch):<sup>[[2]](#references)[[5]](#references)</sup>

```bash
python3 ticketer.py -request -impersonate 'DAuser' \
  -domain 'lab.local' -user 'lowpriv' -password 'Passw0rd!' \
  -aesKey '<krbtgt_aes256>' -domain-sid 'S-1-5-21-111-222-333'
# inject resulting .ccache
export KRB5CCNAME=lowpriv.ccache
python3 psexec.py lab.local/DAuser@dc.lab.local -k -no-pass
```

- `-impersonate` akzeptiert einen Benutzernamen oder eine SID; `-request` erfordert gültige Anmeldedaten eines Benutzers sowie krbtgt-Schlüsselmaterial (AES/NTLM), um Tickets zu entschlüsseln und zu patchen.

Wichtige OPSEC-Indikatoren bei Verwendung dieser Variante:<sup>[[5]](#references)</sup>

- Die TGS-REQ enthält `ENC-TKT-IN-SKEY` und `additional-tickets` (das TGT des Opfers) – ungewöhnlich im normalen Datenverkehr.
- `sname` entspricht häufig dem anfordernden Benutzer (Self-Service-Zugriff), und Ereignis-ID 4769 zeigt denselben SPN/Benutzer als Aufrufer und Ziel.
- Rechnen Sie mit zusammengehörigen 4768-/4769-Einträgen mit demselben Clientcomputer, aber unterschiedlichen CNAMES (Anforderer mit niedrigen Berechtigungen gegenüber Besitzer des privilegierten PAC).

### <span class="translation-source-anchor" id="opsec--detection-notes"></span>OPSEC- und Erkennungshinweise

- Die herkömmlichen Heuristiken für die Jagd nach verdächtigen Aktivitäten (TGS ohne AS, Gültigkeitszeiträume von Jahrzehnten) gelten weiterhin für Golden Tickets; Diamond Tickets fallen jedoch vor allem auf, wenn der **PAC-Inhalt oder die Gruppenzuordnung unplausibel wirkt**. Füllen Sie alle PAC-Felder aus (Anmeldezeiten, Benutzerprofilpfade, Geräte-IDs), damit automatisierte Vergleiche die Fälschung nicht sofort erkennen.<sup>[[3]](#references)</sup>
- **Weisen Sie nicht übermäßig viele Gruppen/RIDs zu**. Wenn Sie nur `512` (Domänen-Admins) und `519` (Organisations-Admins) benötigen, belassen Sie es dabei und stellen Sie sicher, dass das Zielkonto plausiblerweise auch an anderer Stelle in AD zu diesen Gruppen gehört. Zu viele `ExtraSids` sind ein verräterisches Zeichen.
- Sapphire-ähnliche Swaps hinterlassen U2U-Fingerabdrücke: `ENC-TKT-IN-SKEY` + `additional-tickets` sowie ein `sname`, das in 4769 auf einen Benutzer (oft den Anfragenden) verweist, und ein nachfolgendes 4624-Logon, dessen Quelle das gefälschte Ticket ist. Korrelieren Sie diese Felder, statt nur nach Lücken bei no-AS-REQ zu suchen.<sup>[[5]](#references)</sup>
- Microsoft hat damit begonnen, die **Ausstellung von RC4-Diensttickets** wegen CVE-2026-20833 schrittweise einzustellen. Die Durchsetzung von ausschließlich AES-basierten Etypes auf dem KDC härtet sowohl die Domäne als auch ihre Ausrichtung auf Diamond-/Sapphire-Tools (Opsec erzwingt bereits AES). Die Verwendung von RC4 in gefälschten PACs wird zunehmend auffallen.<sup>[[6]](#references)</sup>
- Das Security-Content-Projekt von Splunk stellt Telemetriedaten aus Attack-Range-Tests für Diamond-Tickets sowie Erkennungsregeln wie *Indikator für die Identitätsvortäuschung eines Windows-Domänenadministrators* bereit, die ungewöhnliche Abfolgen der Ereignis-IDs 4768/4769/4624 und Änderungen an PAC-Gruppen korrelieren. Die Wiedergabe dieses Datensatzes (oder die Generierung eines eigenen Datensatzes mit den obigen Befehlen) hilft dabei, die SOC-Abdeckung für T1558.001 zu validieren und liefert zugleich konkrete Alarmierungslogik, die es zu umgehen gilt.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Palo Alto Unit 42 – Kostbare Edelsteine: Die neue Generation von Kerberos-Angriffen (2022)](https://unit42.paloaltonetworks.com/next-gen-kerberos-attacks/)
- [2] [Core Security – Impacket: Wir lieben es, Tickets zu spielen (2023)](https://www.coresecurity.com/core-labs/articles/impacket-we-love-playing-tickets)
- [3] [Huntress – Den Kerberos-Diamond-Ticket neu zuschneiden (2025)](https://www.huntress.com/blog/recutting-the-kerberos-diamond-ticket)
- [4] [Splunk Security Content – Angriffsdaten und Erkennungen für Diamond-Tickets (2023)](https://research.splunk.com/attack_data/be469518-9d2d-4ebb-b839-12683cd18a7c/)
- [5] [Habr – Die dunkle Seite des Schmucks: Diamant- & Saphir-Ticket (2025)](https://habr.com/ru/articles/891620/)
- [6] [Microsoft – Durchsetzung der RC4-Dienstticket-Einstellungen für CVE-2026-20833](https://support.microsoft.com/en-us/topic/how-to-manage-kerberos-kdc-usage-of-rc4-for-service-account-ticket-issuance-changes-related-to-cve-2026-20833-1ebcda33-720a-4da8-93c1-b0496e1910dc)

{{#include ../../banners/hacktricks-training.md}}
