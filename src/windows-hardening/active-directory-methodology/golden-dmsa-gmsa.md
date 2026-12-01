# <span class="translation-source-anchor" id="golden-gmsadmsa-attack-offline-derivation-of-managed-service-account-passwords"></span>Golden gMSA/dMSA-Angriff (Offline-Ableitung von Passwörtern verwalteter Dienstkonten)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Überblick

Windows Managed Service Accounts sind Domänenprinzipale, die für die Ausführung von Diensten vorgesehen sind, ohne dass ein Administrator ein langlebiges Passwort verwalten muss:

1. **gMSA** (group Managed Service Account) kann von den Computern verwendet werden, die über `msDS-GroupMSAMembership` / `PrincipalsAllowedToRetrieveManagedPassword` autorisiert sind.
2. **dMSA** (delegated Managed Service Account) wurde mit **Windows Server 2025** eingeführt. Es bindet die normale Authentifizierung an autorisierte Computeridentitäten und kann im Rahmen eines Migrationsablaufs ein Legacy-Dienstkonto ersetzen.

Verwechsle **Golden dMSA** nicht mit **BadSuccessor**. Golden dMSA erfordert die Kompromittierung von KDS-Root-Key-Material und leitet Schlüssel verwalteter Konten ab; [BadSuccessor](badsuccessor-dmsa-migration-abuse.md) missbraucht stattdessen die Kontrolle über ein dMSA-Objekt und dessen Migrationsattribute.

Ein DC speichert nicht für jedes gMSA ein unabhängig generiertes Klartextpasswort. Er leitet das Kontopasswort aus einem **KDS-Root-Key**, einem zeitindizierten Schlüssel des Group Key Distribution Protocol (GKDI) und der Konto-SID ab. Die Root-Key-Objekte sind `msKds-ProvRootKey`-Objekte unterhalb von `CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,...`; der sensible Wert ist `msKds-RootKeyData`. `msDS-ManagedPasswordId` ist **keine GUID**: Es handelt sich um eine binäre Schlüsselkennung, die die GUID des KDS-Root-Keys, die GKDI-Indizes `L0`/`L1`/`L2` sowie Domänen-/Forest-Metadaten enthält. Der DC wendet die KDF mit dem Label `GMSA PASSWORD` und der binären SID als Kontext an und stellt dann ein `MSDS-MANAGEDPASSWORD_BLOB` nur Prinzipalen zur Verfügung, die zum Abrufen eines gMSA-Passworts autorisiert sind.<sup>[[2]](#references)</sup>

Ein dMSA unterscheidet sich normalerweise in der Betriebsweise: Sein Geheimnis soll auf dem DC verbleiben, und der KDC stellt Anmeldedaten für einen autorisierten Computer aus. dMSAs verwenden jedoch dieselbe zugrunde liegende KDS/GKDI-Passwortableitung. Golden dMSA rekonstruiert dieses Geheimnis direkt und umgeht damit den vorgesehenen computergebundenen Ablauf sowie Credential Guard auf dem Diensthost.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="golden-gmsa--golden-dmsa-attack"></span>Golden gMSA / Golden dMSA-Angriff

Nach dem Extrahieren eines KDS-Root-Keys kann ein Angreifer Passwörter für Konten ableiten, die an diesen Schlüssel gebunden sind, ohne `msDS-ManagedPassword` auszulesen. Dadurch wird die ACL zum Abrufen kontospezifischer Passwörter umgangen; der Zugriff bleibt auch nach gewöhnlichen Rotationen verwalteter Passwörter bestehen, solange der kompromittierte Root-Key weiterhin verwendet wird. Bei gMSAs liefert die lesbare `msDS-ManagedPasswordId` normalerweise die genaue Schlüsselkennung. Bei ACL-beschränkten dMSAs reduziert Golden dMSA die fehlende Kennung auf nur **1.024 Kandidaten**.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="prerequisites"></span>Voraussetzungen

* Das relevante KDS-Root-Key-Objekt, das üblicherweise mit Enterprise-Admin- / Domänen-Admin-Rechten der Forest-Root-Domäne, als `SYSTEM` auf einem beschreibbaren DC oder aus einer offengelegten Datenbank oder Sicherung eines beschreibbaren DCs bezogen wird.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>
* Die SID des Zielkontos, die DNS-Domäne, der Forest-Name und der `sAMAccountName`.<sup>[[1]](#references)[[2]](#references)</sup>
* Für die direkte Berechnung eines gMSA dessen base64-codierte `msDS-ManagedPasswordId`; bei Golden dMSA kann diese stattdessen erraten werden.<sup>[[1]](#references)[[2]](#references)</sup>
* Ein x64-Windows-Host mit .NET Framework 4.7.2 für [`GoldenDMSA`](https://github.com/Semperis/GoldenDMSA).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="phase-1---extract-the-kds-root-key"></span>Phase 1 - KDS-Root-Key extrahieren

`GoldenDMSA` und [`GoldenGMSA`](https://github.com/Semperis/GoldenGMSA) exportieren die Felder des Root-Key-Objekts als base64-Blob. Ohne Domänenargument fragen die Tools die Forest-Root-Domäne ab und erfordern einen geeigneten privilegierten Verzeichniszugriff.<sup>[[1]](#references)[[2]](#references)</sup> Mit dem Domänen-/Forest-Argument kann `SYSTEM` auf einem beschreibbaren DC die lokale Replik des Configuration-Namenskontexts dieses DCs abfragen.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>

```cmd
:: GoldenDMSA: Enterprise Admin, or SYSTEM on a writable DC with --domain
GoldendMSA.exe kds
GoldendMSA.exe kds -g KDS_ROOT_KEY_GUID
GoldendMSA.exe kds --domain child.example.local

:: GoldenGMSA equivalents
GoldenGMSA.exe kdsinfo
GoldenGMSA.exe kdsinfo --guid KDS_ROOT_KEY_GUID
```

Notieren Sie sowohl die GUID des Root Keys als auch den Root-Key-Blob in Base64. Ein Export der Registry-Hives `SECURITY`/`SYSTEM` ist für sich genommen nicht der KDS Root Key: Das maßgebliche Material befindet sich in der AD-Configuration-Partition.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="phase-2---enumerate-gmsa--dmsa-objects"></span>Phase 2 - gMSA- / dMSA-Objekte aufzählen

Ermitteln Sie für gMSAs `sAMAccountName`, `objectSid` und den binären Wert `msDS-ManagedPasswordId`. Letzterer ist normalerweise auch dann lesbar, wenn der aufrufende Benutzer nicht berechtigt ist, `msDS-ManagedPassword` abzurufen.<sup>[[2]](#references)</sup>

```powershell
Get-ADServiceAccount -Filter * -Properties objectSid,msDS-ManagedPasswordId |
    Select-Object sAMAccountName,objectSid,msDS-ManagedPasswordId

GoldenGMSA.exe gmsainfo --domain example.local
```

Die Standard-ACL eines dMSA kann eine LDAP-Aufzählung mit geringen Berechtigungen verhindern. `GoldenDMSA info` kann entweder LDAP abfragen oder mögliche RIDs aufzählen und SIDs über `LsaLookupSids` über `\PIPE\lsarpc` auflösen. Anschließend kann es dMSAs von Computerkonten und gMSAs unterscheiden.<sup>[[1]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe info -d example.local -m ldap
GoldendMSA.exe info -d example.local -m brute -u alice -p PASSWORD -o EXAMPLE -r 5000
```

### <span class="translation-source-anchor" id="phase-3---reconstruct-or-guess-msds-managedpasswordid"></span>Phase 3 - `msDS-ManagedPasswordId` rekonstruieren oder erraten

Der Schlüsselbezeichner enthält `L0Index`, `L1Index` und `L2Index`, nicht einen Zeitstempel der Kontoerstellung gefolgt von zufälligen Bits. Semperis stellte fest, dass der Pfad zur Passwortgenerierung den Kandidaten-`L0Index` nicht verwendet, während `L1Index` und `L2Index` jeweils auf Werte von `0..31` beschränkt sind. Folglich kann ein Angreifer, der die Root-Key-GUID, die Domäne, die Gesamtstruktur und die SID kennt, alle `32 * 32 = 1,024` möglichen Bezeichner konstruieren.<sup>[[1]](#references)</sup>

```cmd
:: Write 1,024 base64 ManagedPasswordId candidates to KDS_ROOT_KEY_GUID.txt
GoldendMSA.exe wordlist -s DMSA_SID -d example.local -f example.local -k KDS_ROOT_KEY_GUID

:: Derive and validate candidates; -t caches the successful TGT
GoldendMSA.exe bruteforce -s DMSA_SID -i KDS_ROOT_KEY_GUID -k KDS_ROOT_KEY_BASE64 -d example.local -u svc_dmsa$ -t
```

Die Schlüsselableitungen erfolgen offline, aber um den gültigen Kandidaten zu identifizieren, sind in der Regel Authentifizierungsversuche erforderlich. Dabei kann es zu einer Häufung fehlgeschlagener Kerberos-Präauthentifizierungen oder NTLM-Validierungen kommen, bevor der gültige Schlüssel gefunden wird. Für AES-Kerberos-Schlüssel lautet der von diesem Tool verwendete Salt für verwaltete Konten `UPPERCASE.DNS.DOMAIN` + `host` + der kleingeschriebene UPN des Kontos ohne das abschließende `$` (zum Beispiel `EXAMPLE.LOCALhostsvc_dmsa.example.local`).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="phase-4---compute-and-use-the-password"></span>Phase 4 - Passwort berechnen und verwenden

Wenn der genaue Bezeichner bekannt ist, berechnen Sie den 256-Byte-Puffer des Passworts und wandeln Sie ihn in NTLM-/AES-Material um. Der von diesen Tools ausgegebene Base64-Wert ist der kodierte Passwortpuffer, **nicht** das LDAP-`MSDS-MANAGEDPASSWORD_BLOB` selbst.<sup>[[2]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe compute -s ACCOUNT_SID -k KDS_ROOT_KEY_BASE64 -d example.local -m MANAGED_PASSWORD_ID_BASE64
GoldendMSA.exe convert -d example.local -u svc_account$ -p BASE64_PASSWORD

GoldenGMSA.exe compute --sid ACCOUNT_SID --kdskey KDS_ROOT_KEY_BASE64 --pwdid MANAGED_PASSWORD_ID_BASE64
```

Das NTLM-Ergebnis kann dort verwendet werden, wo NTLM akzeptiert wird; der AES-Schlüssel kann für Overpass-the-Hash- / TGT-Anfragen verwendet werden, wenn das verwaltete Konto ausschließlich AES verwendet. Dadurch erhält man die Berechtigungen, SPNs, Delegierungskonfiguration und den Ressourcenzugriff des kompromittierten verwalteten Dienstkontos, ohne den Rechner des Angreifers zu `PrincipalsAllowedToRetrieveManagedPassword` hinzuzufügen.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="offline-derivation-from-a-dc-database-backup"></span>Offline-Ableitung aus einer Sicherung der DC-Datenbank

Informationen zur Beschaffung der Datenbank finden Sie unter [Windows-Anmeldedaten stehlen](../stealing-credentials/).

Wenn Sie bereits über eine Kopie von `ntds.dit` von einem **beschreibbaren** DC verfügen, liest DSInternals `Get-ADDBServiceAccount` die gMSA-/dMSA-Objekte und KDS-Root-Keys aus dieser Kopie aus und leitet die NT-Hashes und Kerberos-Schlüssel der verwalteten Konten ab, ohne LDAP-Abfragen oder die Online-Schleife zur Validierung von dMSA-Kandidaten.<sup>[[6]](#references)[[7]](#references)</sup> Ein `SYSTEM`-Hive oder BootKey wird dafür nicht benötigt, da diese Eingaben in der Datenbank nicht verschlüsselt sind.<sup>[[7]](#references)</sup>

```powershell
Import-Module DSInternals
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit'
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit' -EffectiveTime (Get-Date).AddMonths(1)
```

`-EffectiveTime` wählt den abzuleitenden Schlüsselzyklus aus, sodass selbst ein älteres Backup einen aktuellen oder zukünftigen Schlüssel liefern kann, **wenn** es das Konto und den weiterhin verwendeten KDS-Stammschlüssel enthält.<sup>[[6]](#references)[[7]](#references)</sup> Dies ist kein Weg über ein RODC-Backup: `msKds-RootKeyData` gehört zum gefilterten Attributsatz eines RODC, und das Cmdlet unterstützt keine RODC-Datenbanken.<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="cross-domain-configuration-partition-abuse"></span>Missbrauch der domänenübergreifenden Configuration-Partition

KDS-Stammschlüsselobjekte befinden sich im Configuration-Namenskontext der Gesamtstruktur.<sup>[[5]](#references)</sup> Ihr Schlüsselmaterial wird an beschreibbare DCs in untergeordneten Domänen repliziert, aber `msKds-RootKeyData` wird bei RODCs herausgefiltert.<sup>[[5]](#references)[[6]](#references)</sup> Folglich kann `SYSTEM` auf einem beschreibbaren DC einer untergeordneten Domäne das KDS-Material der Gesamtstruktur-Stammdomäne aus dem lokalen Replikat lesen, obwohl Domänenadministratoren untergeordneter Domänen das Objekt nicht direkt von einem DC der Gesamtstruktur-Stammdomäne aus lesen können.<sup>[[5]](#references)</sup> Wenn der Angreifer außerdem `msDS-ManagedPasswordId` eines gMSA der übergeordneten Domäne lesen kann, kann GoldenGMSA das Passwort dieses übergeordneten Kontos berechnen; die SID-Filterung verhindert diesen kryptografischen Angriff nicht.<sup>[[5]](#references)</sup>

```cmd
:: Run as SYSTEM on a writable child.example.local DC
GoldenGMSA.exe kdsinfo --forest child.example.local

:: Query target metadata in the parent, then combine both inputs
GoldenGMSA.exe gmsainfo --domain example.local
GoldenGMSA.exe compute --sid PARENT_GMSA_SID --domain example.local --forest child.example.local
```

## <span class="translation-source-anchor" id="detection-containment-and-recovery"></span>Erkennung, Eindämmung und Wiederherstellung

* Konfigurieren Sie eine SACL für den Container **Master Root Keys**, die von `msKds-ProvRootKey`-Objekten geerbt wird, um erfolgreiche Lesezugriffe auf `msKds-RootKeyData` zu überwachen. Wenn die Überwachung des Directory Service-Zugriffs aktiviert ist, erzeugt eine Online-Extraktion das Security-Ereignis **4662**; untersuchen Sie Subjekte, bei denen es sich nicht um erwartete DCs oder Tier-0-Operatoren handelt. Überwachen Sie außerdem Änderungen an diesen SACLs und den ACLs der Root-Key-Objekte.<sup>[[1]](#references)[[2]](#references)[[4]](#references)</sup>
* Bei einem Angriff von einer untergeordneten auf eine übergeordnete Domäne wird das KDS-Objekt aus der lokalen Replik des kompromittierten untergeordneten DCs gelesen, sodass die Gesamtstruktur-Stammdomäne diesen Lesezugriff möglicherweise nicht beobachtet. Überwachen Sie in der übergeordneten Domäne erfolgreiche Lesezugriffe auf `msDS-ManagedPasswordId` (Schema-GUID `0e78295a-c6d3-0a40-b491-d62251ffa0a6`) für `msDS-GroupManagedServiceAccount`-Objekte und untersuchen Sie Lesezugriffe durch Prinzipale aus einer anderen Domäne.<sup>[[5]](#references)</sup>
* Korrelieren Sie Zugriffe auf KDS-Objekte mit ungewöhnlichen Anmeldungen durch verwaltete Konten und Häufungen von Kerberos-/NTLM-Fehlern bei Dienstkonten mit dem Suffix `$`. Eine Offline-Berechnung nach einem vorherigen Diebstahl der Datenbank oder eines Backups ist für einen aktiven DC nicht sichtbar.<sup>[[1]](#references)[[3]](#references)</sup>
* Eine gewöhnliche Kennwortrotation reicht nach Offenlegung des Root-Keys nicht aus. Das aktuelle Wiederherstellungsverfahren von Microsoft erstellt einen neuen KDS-Root-Key, startet KDS auf allen relevanten DCs neu und verschiebt betroffene Konten auf diesen Key. Wenn Umfang oder Zeitpunkt der Offenlegung unbekannt sind und das Warten auf einen sicheren Wechsel nicht akzeptabel ist, ersetzen Sie jedes gMSA, das den kompromittierten Key verwendet hat; ist der Umfang bekannt, dokumentiert Microsoft einen Workflow für eine autoritative Wiederherstellung, um einen sicheren Wechsel zu erzwingen. Überprüfen Sie die neue Key-GUID in `msDS-ManagedPasswordId`, bevor Sie den alten Key löschen.<sup>[[4]](#references)</sup>
* Behandeln Sie den Zugriff auf DC-Datenbanken und Backups, die Replikation der Configuration-Partition sowie die Verwaltung von KDS-Root-Keys als Tier-0. Eine Verringerung von `ManagedPasswordIntervalInDays` begrenzt einige Wiederherstellungszeiträume, widerruft jedoch keinen bereits kompromittierten Root-Key.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tooling"></span>Werkzeuge

* [`DSInternals`](https://github.com/MichaelGrafnetter/DSInternals) – Offline-Ableitung von Schlüsseln verwalteter Konten aus einem Datenbankbackup eines beschreibbaren DCs.<sup>[[7]](#references)</sup>
* [`Semperis/GoldenDMSA`](https://github.com/Semperis/GoldenDMSA) – Enumeration von dMSA/gMSA, Generierung von Bezeichnern, Validierung von 1.024 Kandidaten, Kennwortberechnung und NTLM-/AES-Konvertierung.<sup>[[3]](#references)</sup>
* [`Semperis/GoldenGMSA`](https://github.com/Semperis/GoldenGMSA/) – Enumeration von gMSA/KDS und Online-, Offline- sowie domänenübergreifende Kennwortberechnung.<sup>[[2]](#references)</sup>
* [`Rubeus`](https://github.com/GhostPack/Rubeus) und [`Impacket`](https://github.com/fortra/impacket) – die abgeleiteten NTLM-/AES-Schlüssel bei autorisierten Tests verwenden oder validieren.



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Golden dMSA – Authentifizierungsumgehung für delegierte verwaltete Dienstkonten](https://www.semperis.com/blog/golden-dmsa-what-is-dmsa-authentication-bypass/)
- [2] [Angriffe auf gMSA in Active Directory](https://www.semperis.com/blog/golden-gmsa-attack/)
- [3] [GitHub-Repository Semperis/GoldenDMSA](https://github.com/Semperis/GoldenDMSA)
- [4] [Microsoft – Wiederherstellung nach einem Golden-gMSA-Angriff](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/recover-from-golden-gmsa-attack)
- [5] [SID-Filter als Sicherheitsgrenze zwischen Domänen? Teil 5 – Golden-gMSA-Trust-Angriff](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [6] [SpecterOps – ntds.dit-Dateien bis zum letzten Tropfen auspressen](https://specterops.io/blog/2025/08/14/juicing-ntds-dit-files-last-drop-dsinternals-powershell-active-directory-offline-attacks/)
- [7] [DSInternals – Dokumentation zu Get-ADDBServiceAccount](https://github.com/MichaelGrafnetter/DSInternals/blob/master/Documentation/PowerShell/Get-ADDBServiceAccount.md)
{{#include ../../banners/hacktricks-training.md}}
