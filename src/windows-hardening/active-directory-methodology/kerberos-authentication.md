# <span class="translation-source-anchor" id="kerberos-authentication"></span>Kerberos-Authentifizierung

{{#include ../../banners/hacktricks-training.md}}

Eine Erläuterung der unten zusammengefassten Abläufe auf Protokollebene findest du in Tarlogics Kerberos-Artikel.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="tldr-for-attackers"></span>Kurzfassung für Angreifer
- Kerberos ist das standardmäßige Authentifizierungsprotokoll in AD; die meisten Ketten für laterale Bewegungen nutzen es.
- Denke in **drei Phasen für Operatoren**:<sup>[[3]](#references)</sup>
  - **AS-REQ / AS-REP** → Passwort/Hash/Zertifikat verwenden, um ein **TGT** zu erhalten. Hier kommen **AS-REP-Roasting**, **Overpass-the-Hash / Pass-the-Key** und **PKINIT** ins Spiel.
  - **TGS-REQ / TGS-REP** → Mit einem TGT **Service-Tickets** anfordern. Hier werden **Kerberoasting**, **S4U-Missbrauch**, **Delegationsmissbrauch** und der Großteil der **Techniken zum Fälschen von Tickets** relevant.
  - **AP-REQ / AP-REP** → Das Ticket dem Dienst vorlegen. Hier finden **Pass-the-Ticket** und dienstspezifische laterale Bewegungen statt.
- Praktische Spickzettel (AS-REP/Kerberoasting, Ticketfälschung, Delegationsmissbrauch usw.) findest du hier:
{{#ref}}
../../network-services-pentesting/pentesting-kerberos-88/README.md
{{#endref}}
- Nutze diese Seite als **Übersicht / Index „Was hat sich kürzlich geändert?“** und wechsle dann zu den entsprechenden Seiten zu [Kerberoast](kerberoast.md), [ressourcenbasierter eingeschränkter Delegierung](resource-based-constrained-delegation.md), [AD-Zertifikaten / PKINIT-Missbrauch](ad-certificates.md) oder [BadSuccessor- / dMSA-Missbrauch](acl-persistence-abuse/BadSuccessor.md).

## <span class="translation-source-anchor" id="fresh-attack-notes-2024-2026"></span>Aktuelle Angriffshinweise (2024–2026)
- **Die RC4-Härtung hat die Standardeinstellungen geändert, nicht Kerberos selbst** – die moderne Härtung von DCs konzentriert sich auf die **standardmäßig angenommenen Verschlüsselungstypen** für Konten, die **nicht** ausdrücklich `msDS-SupportedEncryptionTypes` festlegen. Nach der Einführung im Jahr 2026 verwenden diese Konten auf gepatchten DCs zunehmend standardmäßig **nur AES** . Daher schlagen unkritisch übernommene Annahmen zu Kerberoasting mit `/rc4` häufiger fehl. **Ausdrücklich für RC4 aktivierte Dienstkonten bleiben jedoch hervorragende Ziele für Offline-Cracking**.<sup>[[1]](#references)</sup>
- **Die Durchsetzung der PAC-Validierung ist bei gefälschten Tickets wichtig** – die Härtung der PAC-Signatur von 2024 bedeutet, dass **Missbrauchsmethoden vom Typ Golden/Diamond/Sapphire/ExtraSID** realistischere PAC-Daten und den korrekten Signaturkontext erfordern. Ungepatchte Domänen oder Domänen, die im Kompatibilitäts- bzw. Überwachungsmodus betrieben werden, bleiben leichtere Ziele.<sup>[[2]](#references)</sup>
- **Zertifikatbasiertes Kerberos wurde zweimal geändert**:
  - **Die starke Zertifikatsbindung** (Zeitplan für KB5014754) macht nachlässige Zuordnungen von Zertifikaten zu Konten in vollständig durchgesetzten Umgebungen weniger zuverlässig.
  - **CVE-2025-26647** ergänzte eine weitere Härtungsebene für `altSecurityIdentities`-Zuordnungen, die den Subject Key Identifier eines Zertifikats verwenden. Patchstand, Durchsetzungs- oder Überwachungsstatus und explizite Zuordnungskonfiguration sind daher wichtig, wenn Pass-the-Certificate und verwandte zertifikatbasierte Angriffswege bewertet werden.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup> Für PKINIT validiert der KDC außerdem den Zertifizierungspfad und prüft, ob der Aussteller über den NTAuth-Speicher als vertrauenswürdig eingestuft ist.<sup>[[8]](#references)</sup>
- **Der Missbrauch von Delegierungen domänenübergreifend und über Gesamtstrukturgrenzen hinweg ist nach wie vor sehr verbreitet** – Windows unterstützt moderne **S4U2Self/S4U2Proxy** -Abläufe über Realm-Grenzen hinweg, daher sind beschreibbare Delegierungsattribute in einer anderen Domäne weiterhin wertvoll. Das Hindernis sind meist die Genauigkeit der Tools sowie Vertrauens- und Richtliniendetails, nicht die Protokollunterstützung.
- **Rekursives RBCD über mehrere Domänen hinweg ist in der Praxis relevant** – in Gesamtstrukturen mit mindestens drei Domänen kann **S4U2Self/S4U2Proxy** über Vertrauensverweisungen rekursiv ausgeführt werden, und ein Missbrauch ohne **SPN** erfordert möglicherweise einen abschließenden **`S4U2Self+U2U`** -Schritt sowie eine RC4-abhängige Ticketverarbeitung. Siehe [ressourcenbasierte eingeschränkte Delegierung](resource-based-constrained-delegation.md).<sup>[[4]](#references)</sup>
- **Windows Server 2025 führte delegierte verwaltete Dienstkonten (dMSAs)** und deren Migrationslogik ein. Wenn Sie in einer Domäne mit Windows Server 2025 delegierte Rechte für OUs oder Dienstkontenobjekte sehen, lesen Sie die spezielle [Seite zu BadSuccessor](acl-persistence-abuse/BadSuccessor.md), statt es als „nur ein weiteres gMSA“ zu behandeln.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="fast-operator-checks-in-modern-domains"></span>Schnelle Prüfungen für Operatoren in modernen Domänen

Bevor Sie einen Kerberos-Angriffspfad auswählen, beantworten Sie kurz vier Fragen:

1. **Welche Konten sind noch RC4-kompatibel?**
2. **Für welche Benutzer ist keine Vorabauthentifizierung erforderlich?**
3. **Welche Objekte ermöglichen den Missbrauch von Delegierungen?**
4. **Welche Bereiche der Domäne sind neu genug, um aktuelle Härtungsmaßnahmen durchzusetzen?**

```powershell
# 1) Service accounts explicitly pinned to RC4 / legacy etypes
Get-ADObject -LDAPFilter '(|(msDS-SupportedEncryptionTypes=4)(msDS-SupportedEncryptionTypes=12))' \
  -Properties samAccountName,servicePrincipalName,msDS-SupportedEncryptionTypes

# 2) Service accounts with no explicit etype config
#    (these increasingly inherit AES-only defaults on patched 2026 DCs)
Get-ADObject -LDAPFilter '(&(servicePrincipalName=*)(!(msDS-SupportedEncryptionTypes=*)))' \
  -Properties samAccountName,servicePrincipalName

# 3) AS-REP roastable users
Get-ADUser -LDAPFilter '(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=4194304))' \
  -Properties userAccountControl

# 4) Delegation hot spots
Get-ADComputer -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' \
  -Properties msDS-AllowedToActOnBehalfOfOtherIdentity
Get-ADObject -LDAPFilter '(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(userAccountControl:1.2.840.113556.1.4.803:=16777216))' \
  -Properties samAccountName,servicePrincipalName,userAccountControl

# 5) DC-side RC4 hardening / compatibility clues
Get-WinEvent -LogName System | Where-Object {
  $_.ProviderName -eq 'Microsoft-Windows-Kerberos-Key-Distribution-Center' -and $_.Id -in 201..209
}
```

Praktische Einordnung:
- Wenn **interessante Konten mit SPNs ausdrücklich RC4 unterstützen**, bleibt Kerberoasting schnell und kostengünstig.
- Wenn für die meisten Dienstkonten **kein Verschlüsselungstyp explizit konfiguriert** ist, sollten Sie auf aktualisierten Domänencontrollern von 2026 mit einem **reinen AES** -Verhalten rechnen und langsamere Offline-Cracks oder einen anderen Pfad einplanen.
- Wenn **RBCD / KCD / uneingeschränkte Delegierung** vorhanden ist, ist S4U oft erfolgversprechender als Brute-Force.
- Wenn **zertifikatbasierte Authentifizierung** zum Einsatz kommt, denken Sie daran, dass ein fehlgeschlagener PKINIT-Pfad **nicht** immer bedeutet, dass das Zertifikat nutzlos ist; in vielen Umgebungen funktioniert dasselbe Zertifikat weiterhin für den Missbrauch von **Schannel/LDAPS** (siehe [AD-Zertifikate / PKINIT-Missbrauch](ad-certificates.md)).

## <span class="translation-source-anchor" id="common-kerberos-errors-that-change-the-attack-plan"></span>Häufige Kerberos-Fehler, die den Angriffsplan beeinflussen
- **`KDC_ERR_ETYPE_NOTSUPP`** → Das Zielkonto bzw. der Domänencontroller verwendet den angeforderten Verschlüsselungstyp nicht. Versuchen Sie es nicht weiter ausschließlich mit RC4; geben Sie **AES-Schlüssel** an oder fordern Sie stattdessen **AES** -Roast-Material an.
- **`KRB_AP_ERR_MODIFIED`** → Wahrscheinlich haben Sie den **falschen Dienstschlüssel**, den **falschen SPN** oder ein gefälschtes Ticket, das nicht zu dem Dienstkonto passt, mit dem es tatsächlich entschlüsselt wird.
- **`KRB_AP_ERR_SKEW`** → Ihre Uhrzeit weicht ab. Synchronisieren Sie sich mit dem Domänencontroller, bevor Sie etwas anderes untersuchen.
- **`KDC_ERR_BADOPTION`** bei S4U- bzw. Delegierungsabläufen → bedeutet häufig, dass **sensible Benutzer bzw. nicht delegierbare Benutzer** beteiligt sind, das falsche Delegierungsmodell verwendet wird oder Sie versuchen, **klassisches KCD** einzusetzen, obwohl nur **RBCD** ein nicht weiterleitbares S4U2Self-Ticket akzeptieren würde.

## <span class="translation-source-anchor" id="references"></span>Quellen
- [1] [Microsoft Learn – Erkennen und Beheben der RC4-Nutzung in Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [2] [Microsoft-Support – Aktuelle Windows-Härtungsleitlinien und wichtige Termine](https://support.microsoft.com/en-us/topic/latest-windows-hardening-guidance-and-key-dates-eb1bd411-f68c-4d74-a4e1-456721a6551b)
- [3] [Kerberos (I): Wie funktioniert Kerberos? – Theorie](https://www.tarlogic.com/en/blog/how-kerberos-works/)
- [4] [Synacktiv – RBCD in domänen- und forestübergreifenden Umgebungen ausnutzen: Teil 2](https://www.synacktiv.com/publications/exploiter-la-rbcd-en-environnements-cross-domain-cross-forest-partie-2)
- [5] [Microsoft Support – KB5014754: Änderungen bei der zertifikatbasierten Authentifizierung](https://support.microsoft.com/help/5014754)
- [6] [Microsoft – CVE-2025-26647: Sicherheitslücke bei der Kerberos-Zertifikatzuordnung](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-26647)
- [7] [Microsoft Learn – Übersicht über delegierte verwaltete Dienstkonten](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview)
- [8] [Microsoft Learn – Anforderungen an Smartcardzertifikate und KDC-Validierung](https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-certificate-requirements-and-enumeration)

{{#include ../../banners/hacktricks-training.md}}
