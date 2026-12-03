# <span class="translation-source-anchor" id="ad-dynamic-objects-dynamicobject-anti-forensics"></span>AD-Dynamic-Objekte (dynamicObject): Anti-Forensik

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mechanics--detection-basics"></span>Grundlagen zu Funktionsweise und Erkennung

- Jedes Objekt, das mit der Hilfsklasse **`dynamicObject`** erstellt wird, erhält **`entryTTL`** (Sekunden-Countdown) und **`msDS-Entry-Time-To-Die`** (absolutes Ablaufdatum). Wenn `entryTTL` den Wert 0 erreicht **und das Objekt keine Nachkommen hat**, löscht der Garbage Collector es ohne Tombstone oder Papierkorb und entfernt dabei Ersteller und Zeitstempel, sodass eine Wiederherstellung verhindert wird.<sup>[[4]](#references)</sup>
- **`entryTTL` ist ein operatives/konstruiertes Attribut**: Fordern Sie es in LDAP-Abfragen ausdrücklich an. Die TTL kann entweder durch Aktualisieren von `entryTTL` vor dem Ablauf oder über die LDAP-TTL-Aktualisierungs-OID **`1.3.6.1.4.1.1466.101.119.1`** erneuert werden.
- Das TTL-Minimum und der Standardwert sind forestweite AVAs in **`CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,...` → `msDS-Other-Settings`**: `DynamicObjectMinTTLSeconds=<seconds>` und `DynamicObjectDefaultTTLSeconds=<seconds>`. Microsoft dokumentiert **86400s** als Standard-TTL und **900s** als standardmäßige minimale gültige TTL; der Schema-Bereich von `entryTTL` reicht von **1–31557600s** (eine Sekunde bis ein Jahr).<sup>[[3]](#references)</sup> Dynamische Objekte werden in **Konfigurations-/Schema-Partitionen nicht unterstützt**.
- Es gibt **keine statische→dynamische Konvertierung** und nach Ablauf keine Tombstone-Phase. IR-Teams können sich nicht auf Steuerelemente für gelöschte Objekte oder den Papierkorb verlassen; sie müssen das aktive Objekt und seine Metadaten erfassen, bevor der GC es entfernt.
- Die Erneuerung ist **replikatabhängig**: Wird die TTL zu kurz vor dem Ablauf erneuert, kann ein anderes beschreibbares Replikat oder der GC das Objekt lokal noch löschen, bevor die Erneuerung repliziert wird. Sehr kurze TTLs funktionieren daher am besten, wenn der Angreifer weiß, welcher DC den Missbrauch bedienen wird; Verteidiger sollten bei der Untersuchung **alle Namenskontexte/Replikate** abfragen.
- Auf DCs mit kurzer Betriebszeit (<24h) kann sich die Löschung um einige Minuten verzögern, wodurch ein knappes Zeitfenster zum Abfragen/Sichern von Attributen entsteht. Erkennen lässt sich dies durch **Warnmeldungen zu neuen Objekten mit `entryTTL`/`msDS-Entry-Time-To-Die`** und deren Korrelation mit verwaisten SIDs/beschädigten Verknüpfungen.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="expiry-graph-and-reference-cleanup-edge-cases"></span>Sonderfälle bei Ablaufdiagrammen und der Bereinigung von Verweisen

- Jeder Nachkomme unterhalb eines dynamischen Objekts muss selbst dynamisch sein. Ein abgelaufenes dynamisches übergeordnetes Objekt wird erst dann vom Garbage Collector bereinigt, wenn es ein Blatt ist; hat ein Nachkomme ein späteres `msDS-Entry-Time-To-Die`, setzt der DC den Ablaufzeitpunkt des übergeordneten Objekts auf einen Zeitpunkt nach dem spätesten Ablauf des Nachkommen. Folglich kann ein beschreibbarer dynamischer Teilbaum **ein übergeordnetes Objekt, das kurz vor dem Verschwinden zu stehen scheint, festhalten/seine Lebensdauer verlängern**: Zählen Sie seinen gesamten Teilbaum auf und verwenden Sie den beobachteten Wert von `entryTTL` des übergeordneten Objekts nicht als Frist für die Bereinigung.<sup>[[4]](#references)</sup>
- Die Ablaufbereinigung **berücksichtigt Schemaverknüpfungen**. Replikate entfernen verknüpfte Attributwerte, die auf das gelöschte dynamische Objekt verweisen, behalten jedoch nicht verknüpfte Werte bei. Rechnen Sie damit, dass gewöhnliche Vorwärts-/Rückwärtsverknüpfungen der Mitgliedschaft bereinigt werden, während ganzzahlige/SID-/Zeichenfolgenverweise wie `primaryGroupID`, in `nTSecurityDescriptor` eingebettete SIDs oder `gPLink`-Text als forensische Überreste bestehen bleiben können.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="fast-enumeration--live-triage"></span>Schnelle Aufzählung / Live-Triage

- Fragen Sie **alle `namingContexts` aus RootDSE** ab, nicht nur den Domänen-NC. Dynamischer Missbrauch kann sich in **`DomainDnsZones`/`ForestDnsZones`** (`dnsNode`) oder in Anwendungspartitionen befinden.
- Solange das Objekt noch existiert, sichern Sie sofort **Replikationsmetadaten** sowie alle verknüpften Attribute und ACLs. Nach dem Ablauf bleiben Ihnen möglicherweise nur **beschädigte `gPLink`-Werte, verwaiste SIDs oder zwischengespeicherte DNS-Antworten**.<sup>[[1]](#references)</sup>

```powershell
(Get-ADForest).Domains | ForEach-Object {
  Get-ADDomainController -Filter * -Server $_ | ForEach-Object {
    $dc = $_.HostName
    (Get-ADRootDSE -Server $dc).namingContexts | ForEach-Object {
      Get-ADObject -Server $dc -LDAPFilter '(objectClass=dynamicObject)' -SearchBase $_ `
        -Properties entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID |
        Select-Object @{n='DC';e={$dc}},DistinguishedName,entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID
    }
  }
}
repadmin /showobjmeta <DC> <distinguishedName>
```

## <span class="translation-source-anchor" id="maq-evasion-with-self-deleting-computers"></span>Umgehung der MAQ mit sich selbst löschenden Computerkonten

- Der Standardwert **`ms-DS-MachineAccountQuota` = 10** ermöglicht jedem authentifizierten Benutzer, Computerkonten zu erstellen. Fügen Sie bei der Erstellung `dynamicObject` hinzu, damit sich das Computerkonto selbst löscht, den **Kontingentplatz freigibt** und zugleich Beweise beseitigt.
- Powermad-Anpassung innerhalb von `New-MachineAccount` (objectClass-Liste):
  ```powershell
  $request.Attributes.Add((New-Object "System.DirectoryServices.Protocols.DirectoryAttribute" -ArgumentList "objectClass", "dynamicObject", "Computer")) > $null
  ```
- Liegt die angeforderte TTL **unter `DynamicObjectMinTTL`**, ist je nach Erstellungspfad mit einer serverseitigen Anpassung oder Ablehnung zu rechnen; in vielen Domänen liegt der wirksame Mindestwert bei **900s** , während der Ersatz-/Standardwert weiterhin **86400s** beträgt. ADUC blendet `entryTTL` möglicherweise aus, LDAP-Abfragen über LDP zeigen es jedoch an.
- Solange das Objekt existiert, können Verteidiger den nicht privilegierten Ersteller weiterhin über **`msDS-CreatorSID`** auf dem Computerobjekt ermitteln. Sobald das dynamische Computerobjekt abläuft, verschwindet diese Zuordnung zusammen mit dem Objekt.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="stealth-primary-group-membership"></span>Verdeckte Mitgliedschaft in der primären Gruppe

- Erstellen Sie eine **dynamische Sicherheitsgruppe** und setzen Sie anschließend die **`primaryGroupID`** eines Benutzers auf die RID dieser Gruppe, um eine effektive Mitgliedschaft zu erlangen, die **nicht in `memberOf` angezeigt** , aber in Kerberos-/Zugriffstoken berücksichtigt wird.<sup>[[1]](#references)</sup>
- Nach Ablauf der TTL **wird die Gruppe trotz des Löschschutzes für primäre Gruppen gelöscht**. Der Benutzer hat dann eine beschädigte `primaryGroupID`, die auf eine nicht vorhandene RID verweist, und es gibt kein Tombstone, anhand dessen untersucht werden könnte, wie die Berechtigung erteilt wurde.
- Die Anzeige hängt vom verwendeten Tool ab: **`Get-ADGroupMember` / `net group`** lösen eine aus der primären Gruppe abgeleitete Mitgliedschaft normalerweise auf, während **`memberOf`** und **`Get-ADGroup -Properties member`** dies nicht tun. Weitere Informationen zu Angriffstechniken mit `primaryGroupID` finden Sie auf [dieser anderen Seite über DCShadow und den Missbrauch von PGID](dcshadow.md).
- Bei Zielen, die **nicht durch AdminSDHolder geschützt** sind, können Angreifer den Trick mit der dynamischen Gruppe mit einer **DACL-Verweigerung für das Lesen von `primaryGroupID`** (oder des Gruppenattributs `member`) kombinieren. So lässt sich die Verknüpfung in vielen LDAP-/PowerShell-Workflows verbergen, noch bevor die Gruppe abläuft.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="adminsdholder-orphan-sid-pollution"></span>Verschmutzung der AdminSDHolder-ACL mit verwaisten SIDs

- Fügen Sie ACEs für einen **kurzlebigen dynamischen Benutzer/eine kurzlebige dynamische Gruppe** zu **`CN=AdminSDHolder,CN=System,...`** hinzu. Nach Ablauf der TTL ist die SID in der ACL der Vorlage **nicht mehr auflösbar („Unbekannte SID“)** , und **SDProp (ca. 60 Min.)** überträgt diese verwaiste SID auf alle geschützten Tier-0-Objekte.
- Bei der Forensik geht die Zuordnung verloren, weil das Sicherheitsprinzipal nicht mehr vorhanden ist (kein DN eines gelöschten Objekts). Achten Sie auf **neue dynamische Sicherheitsprinzipale und plötzlich auftretende verwaiste SIDs in AdminSDHolder-/privilegierten ACLs**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-gpo-execution-with-self-destructing-evidence"></span>Ausführung dynamischer GPOs mit selbstlöschenden Spuren

- Erstellen Sie ein **dynamisches `groupPolicyContainer`** -Objekt mit einem schädlichen **`gPCFileSysPath`** (z. B. einer SMB-Freigabe nach Art von GPODDITY) und **verknüpfen Sie es über `gPLink`** mit einer Ziel-OU.
- Clients verarbeiten die Richtlinie und rufen Inhalte von der SMB-Freigabe des Angreifers ab. Nach Ablauf der TTL verschwindet das GPO-Objekt (und `gPCFileSysPath`); zurück bleibt nur eine **defekte GUID in `gPLink`** , wodurch die LDAP-Spuren der ausgeführten Nutzlast entfernt werden.
- Das ist im Betrieb sauberer als die klassische Bereinigung im **GPODDITY-Stil** : Statt den ursprünglichen Wert von `gPCFileSysPath` selbst wiederherzustellen, entfernt AD das schädliche GPC automatisch, sobald der Timer abläuft.<sup>[[1]](#references)</sup> Weitere Informationen zu Protokoll und Werkzeugen finden Sie unter [Missbrauch von ACL-Persistenz](acl-persistence-abuse/README.md#gpcfilesyspath-poisoning-with-gpoddity), statt sie hier zu wiederholen.

## <span class="translation-source-anchor" id="ephemeral-ad-integrated-dns-redirection"></span>Kurzlebige Umleitung über AD-integriertes DNS

- AD-DNS-Einträge sind **`dnsNode`** -Objekte in **DomainDnsZones/ForestDnsZones**. Werden sie als **dynamische Objekte** erstellt, ermöglichen sie eine vorübergehende Umleitung von Hosts (Abgreifen von Anmeldedaten/MITM). Clients speichern die schädliche A-/AAAA-Antwort im Cache. Der Eintrag löscht sich später selbst, sodass die Zone sauber aussieht (möglicherweise muss die DNS-Verwaltungskonsole die Zonenansicht neu laden).
- Erkennung: Lösen Sie einen Alarm aus, wenn **ein DNS-Eintrag `dynamicObject`/`entryTTL` enthält** ; prüfen Sie dazu Replikations- und Ereignisprotokolle. Flüchtige Einträge erscheinen nur selten in standardmäßigen DNS-Protokollen.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hybrid-entra-id-delta-sync-gap-note"></span>Lücke bei der Delta-Synchronisierung mit Hybrid Entra ID (Hinweis)

- Entra Connect nutzt bei der Delta-Synchronisierung **Tombstones** , um Löschungen zu erkennen. Ein **dynamischer lokaler Benutzer** kann mit Entra ID synchronisiert werden, ablaufen und ohne Tombstone gelöscht werden. Die Delta-Synchronisierung entfernt dann das Cloudkonto nicht, sodass ein **verwaister aktiver Entra-Benutzer** zurückbleibt, bis eine **initiale/vollständige Synchronisierung** ausgeführt oder eine manuelle Bereinigung in der Cloud erzwungen wird.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Dynamische Objekte in Active Directory: Die heimliche Bedrohung](https://www.tenable.com/blog/active-directory-dynamic-objects-stealthy-threat)
- [2] [Abenteuer mit dem Verhalten der primären Gruppe, Berichterstellung und Ausnutzung](https://trustedsec.com/blog/adventures-in-primary-group-behavior-reporting-and-exploitation)
- [3] [Konfiguration von TTL-Grenzwerten](https://learn.microsoft.com/en-us/windows/win32/ad/configuration-of-ttl-limits)
- [4] [[MS-ADTS]: Anforderungen an DynamicObject](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/a0ea4e75-4b34-4f97-ae06-a8b19a5aaa5b)
{{#include ../../banners/hacktricks-training.md}}
