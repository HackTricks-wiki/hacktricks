# <span class="translation-source-anchor" id="golden-gmsadmsa-attack-offline-derivation-of-managed-service-account-passwords"></span>Golden gMSA/dMSA-aanval (Vanlyn-afleiding van wagwoorde vir bestuurde diensrekeninge)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Oorsig

Windows-bestuurde diensrekeninge is domeinhoofde wat bedoel is om dienste te laat loop sonder dat ’n administrateur ’n langdurige wagwoord hoef te hanteer:

1. **gMSA** (groepbestuurde diensrekening) kan gebruik word deur die rekenaars wat via `msDS-GroupMSAMembership` / `PrincipalsAllowedToRetrieveManagedPassword` gemagtig is.
2. **dMSA** (gedelegeerde bestuurde diensrekening) is in **Windows Server 2025** bekendgestel. Dit bind normale verifikasie aan gemagtigde masjienidentiteite en kan ’n verouderde diensrekening deur middel van ’n migrasiewerkvloei vervang.

Moenie **Golden dMSA** met **BadSuccessor** verwar nie. Golden dMSA vereis dat KDS-wortelsleutelmateriaal gekompromitteer word en lei sleutels vir bestuurde rekeninge af; [BadSuccessor](badsuccessor-dmsa-migration-abuse.md) misbruik eerder beheer oor ’n dMSA-objek en sy migrasie-attribuutwaardes.

’n DC stoor nie ’n onafhanklik gegenereerde skoontekswagwoord vir elke gMSA nie. Dit lei die rekeningwagwoord af van ’n **KDS-wortelsleutel**, ’n tydgeïndekseerde Group Key Distribution Protocol (GKDI)-sleutel en die rekening se SID. Die wortelsleutelobjekte is `msKds-ProvRootKey`-objekte onder `CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,...`; die sensitiewe waarde is `msKds-RootKeyData`. `msDS-ManagedPasswordId` is **nie ’n GUID nie**: dit is ’n binêre sleutelidentifiseerder wat die KDS-wortelsleutel se GUID, die GKDI se `L0`/`L1`/`L2`-indekse en domein-/bosmetadata bevat. Die DC pas die KDF toe met die etiket `GMSA PASSWORD` en die binêre SID as konteks en stel dan ’n `MSDS-MANAGEDPASSWORD_BLOB` bloot aan slegs die hoofde wat gemagtig is om ’n gMSA-wagwoord te herwin.<sup>[[2]](#references)</sup>

’n dMSA verskil gewoonlik operasioneel: die geheim is bedoel om op die DC te bly en die KDC reik geloofsbriewe aan ’n gemagtigde masjien uit. dMSA’s hergebruik egter die onderliggende KDS/GKDI-wagwoordafleiding. Golden dMSA rekonstrueer daardie geheim direk en omseil dus die bedoelde masjiengebonde vloei en Credential Guard op die diensgasheer.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="golden-gmsa--golden-dmsa-attack"></span>Golden gMSA / Golden dMSA-aanval

Nadat ’n KDS-wortelsleutel onttrek is, kan ’n aanvaller wagwoorde aflei vir rekeninge wat aan daardie sleutel gekoppel is, sonder om `msDS-ManagedPassword` te lees. Dit omseil die ACL vir die herwinning van wagwoorde per rekening en bly werk deur gewone rotasies van bestuurde wagwoorde heen, solank die gekompromitteerde wortelsleutel steeds gebruik word. Vir gMSA’s verskaf die leesbare `msDS-ManagedPasswordId` gewoonlik die presiese sleutelidentifiseerder. Vir ACL-beperkte dMSA’s verminder Golden dMSA die ontbrekende identifiseerder tot slegs **1 024 kandidate**.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="prerequisites"></span>Voorvereistes

* Die relevante KDS-wortelsleutelobjek, gewoonlik verkry met Enterprise Admin-/boswortel-Domain Admin-regte, `SYSTEM` op ’n skryfbare DC, of uit ’n blootgestelde skryfbare-DC-databasis of -rugsteun.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>
* Die teikenrekening se SID, DNS-domein, bosnaam en `sAMAccountName`.<sup>[[1]](#references)[[2]](#references)</sup>
* Vir direkte gMSA-berekening, sy base64-geënkodeerde `msDS-ManagedPasswordId`; vir Golden dMSA kan dit eerder geraai word.<sup>[[1]](#references)[[2]](#references)</sup>
* ’n x64-Windows-gasheer met .NET Framework 4.7.2 vir [`GoldenDMSA`](https://github.com/Semperis/GoldenDMSA).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="phase-1---extract-the-kds-root-key"></span>Fase 1 - Onttrek die KDS-wortelsleutel

`GoldenDMSA` en [`GoldenGMSA`](https://github.com/Semperis/GoldenGMSA) voer die wortelsleutelobjek se veldwaardes as ’n base64-blob uit. Sonder ’n domeinargument raadpleeg die nutsgoed die boswortel en vereis hulle geskikte bevoorregte gidstoegang.<sup>[[1]](#references)[[2]](#references)</sup> Met die domein-/bosargument kan `SYSTEM` op ’n skryfbare DC daardie DC se plaaslike replika van die Configuration-naamkonteks raadpleeg.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>

```cmd
:: GoldenDMSA: Enterprise Admin, or SYSTEM on a writable DC with --domain
GoldendMSA.exe kds
GoldendMSA.exe kds -g KDS_ROOT_KEY_GUID
GoldendMSA.exe kds --domain child.example.local

:: GoldenGMSA equivalents
GoldenGMSA.exe kdsinfo
GoldenGMSA.exe kdsinfo --guid KDS_ROOT_KEY_GUID
```

Teken beide die GUID van die wortelsleutel en die base64-wortelsleutelblob aan. ’n Register-`SECURITY`/`SYSTEM`-hive-uitvoer is nie op sigself die KDS-wortelsleutel nie: die gesaghebbende materiaal is in die AD Configuration-partisie.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="phase-2---enumerate-gmsa--dmsa-objects"></span>Fase 2 - Enumereer gMSA- / dMSA-objekte

Vir gMSA’s, verkry `sAMAccountName`, `objectSid` en die binêre `msDS-ManagedPasswordId`. Laasgenoemde is gewoonlik leesbaar, selfs wanneer die oproeper nie toegelaat word om `msDS-ManagedPassword` op te haal nie.<sup>[[2]](#references)</sup>

```powershell
Get-ADServiceAccount -Filter * -Properties objectSid,msDS-ManagedPasswordId |
    Select-Object sAMAccountName,objectSid,msDS-ManagedPasswordId

GoldenGMSA.exe gmsainfo --domain example.local
```

'n dMSA se verstek-ACL kan LDAP-enumerasie deur gebruikers met lae voorregte voorkom. `GoldenDMSA info` kan óf LDAP navraag doen óf kandidaat-RID's enumereer en SID's oplos deur `LsaLookupSids` oor `\PIPE\lsarpc`, en dan dMSA's van rekenaarrekeninge en gMSA's onderskei.<sup>[[1]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe info -d example.local -m ldap
GoldendMSA.exe info -d example.local -m brute -u alice -p PASSWORD -o EXAMPLE -r 5000
```

### <span class="translation-source-anchor" id="phase-3---reconstruct-or-guess-msds-managedpasswordid"></span>Fase 3 - Herbou of raai `msDS-ManagedPasswordId`

Die sleutelidentifiseerder sluit `L0Index`, `L1Index` en `L2Index` in, nie ’n rekeningskeppingstydstempel gevolg deur ewekansige bisse nie. Semperis het bevind dat die wagwoordgenereringspad nie die kandidaat-`L0Index` gebruik nie, terwyl `L1Index` en `L2Index` elk beperk is tot waardes `0..31`. Gevolglik kan ’n aanvaller wat die wortelsleutel-GUID, domein, woud en SID ken, al `32 * 32 = 1,024` kandidaatidentifiseerders saamstel.<sup>[[1]](#references)</sup>

```cmd
:: Write 1,024 base64 ManagedPasswordId candidates to KDS_ROOT_KEY_GUID.txt
GoldendMSA.exe wordlist -s DMSA_SID -d example.local -f example.local -k KDS_ROOT_KEY_GUID

:: Derive and validate candidates; -t caches the successful TGT
GoldendMSA.exe bruteforce -s DMSA_SID -i KDS_ROOT_KEY_GUID -k KDS_ROOT_KEY_BASE64 -d example.local -u svc_dmsa$ -t
```

Die afleidings word vanlyn gedoen, maar om die lewendige kandidaat te identifiseer, is gewoonlik aanmeldpogings nodig. Dit kan ’n vlaag mislukte Kerberos-pre-verifikasie- of NTLM-valideringspogings veroorsaak voordat die geldige sleutel gevind word. Vir AES Kerberos-sleutels is die soutwaarde vir die bestuurde rekening wat deur die nutsmiddel gebruik word `UPPERCASE.DNS.DOMAIN` + `host` + die kleinletter-UPN van die rekening sonder die agterste `$` (byvoorbeeld, `EXAMPLE.LOCALhostsvc_dmsa.example.local`).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="phase-4---compute-and-use-the-password"></span>Fase 4 - Bereken en gebruik die wagwoord

As die presiese identifiseerder bekend is, bereken die wagwoordbuffer van 256 grepe en skakel dit om na NTLM/AES-materiaal. Die base64-waarde wat deur hierdie nutsmiddels afgedruk word, is die geënkodeerde wagwoordbuffer, **nie** die LDAP `MSDS-MANAGEDPASSWORD_BLOB` self nie.<sup>[[2]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe compute -s ACCOUNT_SID -k KDS_ROOT_KEY_BASE64 -d example.local -m MANAGED_PASSWORD_ID_BASE64
GoldendMSA.exe convert -d example.local -u svc_account$ -p BASE64_PASSWORD

GoldenGMSA.exe compute --sid ACCOUNT_SID --kdskey KDS_ROOT_KEY_BASE64 --pwdid MANAGED_PASSWORD_ID_BASE64
```

Die NTLM-resultaat kan gebruik word waar NTLM aanvaar word; die AES-sleutel kan gebruik word vir overpass-the-hash- / TGT-versoeke waar die bestuurde rekening slegs AES gebruik. Dit bied die voorregte, SPNs, delegeringsopstelling en hulpbrontoegang van die gekompromitteerde bestuurde diensrekening sonder om die aanvaller se masjien by `PrincipalsAllowedToRetrieveManagedPassword` te voeg.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="offline-derivation-from-a-dc-database-backup"></span>Vanlyn afleiding uit ’n rugsteun van ’n DC-databasis

Vir die verkryging van die databasis, sien [Windows-geloofsbriewe steel](../stealing-credentials/).

As jy reeds ’n kopie van `ntds.dit` van ’n **skryfbare** DC het, lees DSInternals `Get-ADDBServiceAccount` die gMSA-/dMSA-objekte en KDS-wortelsleutels uit daardie kopie en lei dit die NT-hash en Kerberos-sleutels van die bestuurde rekeninge af sonder LDAP-navrae of die aanlyn dMSA-kandidaatvalideringslus.<sup>[[6]](#references)[[7]](#references)</sup> Dit benodig nie ’n `SYSTEM`-korf of BootKey nie, omdat hierdie insette nie in die databasis geënkripteer is nie.<sup>[[7]](#references)</sup>

```powershell
Import-Module DSInternals
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit'
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit' -EffectiveTime (Get-Date).AddMonths(1)
```

`-EffectiveTime` kies die sleutelsiklus wat afgelei moet word, dus kan selfs ’n ouer rugsteun ’n huidige of toekomstige sleutel oplewer **as** dit die rekening en die KDS-wortelsleutel bevat wat steeds gebruik word.<sup>[[6]](#references)[[7]](#references)</sup> Dit is nie ’n roete deur ’n RODC-rugsteun nie: `msKds-RootKeyData` is in die RODC-gefiltreerde kenmerkstel, en die cmdlet ondersteun nie RODC-databasisse nie.<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="cross-domain-configuration-partition-abuse"></span>Misbruik van die konfigurasiepartisie oor domeingrense heen

KDS-wortelsleutelobjekte is in die Configuration-naamkonteks van die woud.<sup>[[5]](#references)</sup> Hul sleutelmateriaal bereik skryfbare DC’s in kinderdomeine, maar `msKds-RootKeyData` word van RODC’s gefiltreer.<sup>[[5]](#references)[[6]](#references)</sup> Gevolglik kan `SYSTEM` op ’n skryfbare DC in ’n kinderdomein die KDS-materiaal van die woudwortel vanaf die plaaslike replika lees, al kan domeinadministrateurs van die kinderdomein nie die objek direk vanaf ’n DC van die woudwortel lees nie.<sup>[[5]](#references)</sup> As die aanvaller ook ’n ouerdomein se gMSA se `msDS-ManagedPasswordId` kan lees, kan GoldenGMSA daardie ouerrekening se wagwoord bereken; SID-filtrering verhoed nie hierdie kriptografiese aanval nie.<sup>[[5]](#references)</sup>

```cmd
:: Run as SYSTEM on a writable child.example.local DC
GoldenGMSA.exe kdsinfo --forest child.example.local

:: Query target metadata in the parent, then combine both inputs
GoldenGMSA.exe gmsainfo --domain example.local
GoldenGMSA.exe compute --sid PARENT_GMSA_SID --domain example.local --forest child.example.local
```

## <span class="translation-source-anchor" id="detection-containment-and-recovery"></span>Opsporing, Inperking en Herstel

* Stel ’n SACL op die **Master Root Keys**-houer op, wat deur `msKds-ProvRootKey`-objekte geërf word, vir suksesvolle leesbewerkings van `msKds-RootKeyData`. Wanneer Directory Service Access-ouditering geaktiveer is, lewer ’n aanlynonttrekking Security-gebeurtenis **4662** op; ondersoek subjekte wat nie verwagte DC’s of Tier-0-operateurs is nie. Oudit ook veranderinge aan hierdie SACL’s en die ACL’s van wortelsleutelobjekte.<sup>[[1]](#references)[[2]](#references)[[4]](#references)</sup>
* ’n Kind-na-ouer-aanval lees die KDS-objek vanaf die plaaslike replika van die gekompromitteerde kind-DC, dus sal die bosworteldomein moontlik nie daardie leesbewerking waarneem nie. Oudit in die ouerdomein suksesvolle leesbewerkings van `msDS-ManagedPasswordId` (skema-GUID `0e78295a-c6d3-0a40-b491-d62251ffa0a6`) op `msDS-GroupManagedServiceAccount`-objekte en ondersoek leesbewerkings deur sekuriteitsbeginsels uit ’n ander domein.<sup>[[5]](#references)</sup>
* Korrelleer toegang tot KDS-objekte met ongewone aanmeldings deur bestuurde rekeninge en vlae van Kerberos-/NTLM-mislukkings vir diensrekeninge wat op `$` eindig. Vanlyn berekening ná vorige diefstal van die databasis/rugsteun is nie sigbaar vir ’n regstreekse DC nie.<sup>[[1]](#references)[[3]](#references)</sup>
* Gewone wagwoordrotasie is nie voldoende ná blootstelling van ’n wortelsleutel nie. Microsoft se huidige herstelprosedure skep ’n nuwe KDS-wortelsleutel, herbegin KDS op alle relevante DC’s en skuif die geaffekteerde rekeninge na daardie sleutel. As die omvang/tyd van die blootstelling onbekend is en dit onaanvaarbaar is om vir ’n veilige rotasie te wag, vervang elke gMSA wat die gekompromitteerde sleutel gebruik het; indien die omvang bekend is, dokumenteer Microsoft ’n gesaghebbende-herstelwerkvloei om veilige rotasie af te dwing. Bevestig die nuwe sleutel-GUID in `msDS-ManagedPasswordId` voordat die ou sleutel uitgevee word.<sup>[[4]](#references)</sup>
* Behandel toegang tot DC-databasisse en rugsteune, replisering van die Configuration-partisie en KDS-wortelsleuteladministrasie as Tier-0. Deur `ManagedPasswordIntervalInDays` te verminder, word sommige hersteltydperke beperk, maar ’n wortelsleutel wat reeds gekompromitteer is, word nie herroep nie.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tooling"></span>Gereedskap

* [`DSInternals`](https://github.com/MichaelGrafnetter/DSInternals) - vanlyn afleiding van bestuurde-rekening-sleutels uit ’n rugsteun van ’n skryfbare DC-databasis.<sup>[[7]](#references)</sup>
* [`Semperis/GoldenDMSA`](https://github.com/Semperis/GoldenDMSA) - enumerasie van dMSA/gMSA, generering van identifiseerders, validering van 1 024 kandidate, wagwoordberekening en NTLM/AES-omskakeling.<sup>[[3]](#references)</sup>
* [`Semperis/GoldenGMSA`](https://github.com/Semperis/GoldenGMSA/) - gMSA/KDS-enumerasie en aanlyn-, vanlyn- en kruisdomein-wagwoordberekening.<sup>[[2]](#references)</sup>
* [`Rubeus`](https://github.com/GhostPack/Rubeus) en [`Impacket`](https://github.com/fortra/impacket) - gebruik of valideer die afgeleide NTLM/AES-sleutels in gemagtigde toetsing.



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Golden dMSA - verifikasiën-omseiling vir gedelegeerde Managed Service Accounts](https://www.semperis.com/blog/golden-dmsa-what-is-dmsa-authentication-bypass/)
- [2] [gMSA-aanvalle op Active Directory](https://www.semperis.com/blog/golden-gmsa-attack/)
- [3] [Semperis/GoldenDMSA GitHub-bewaarplek](https://github.com/Semperis/GoldenDMSA)
- [4] [Microsoft - Hoe om van ’n Golden gMSA-aanval te herstel](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/recover-from-golden-gmsa-attack)
- [5] [SID-filter as sekuriteitsgrens tussen domeine? Deel 5 - Golden gMSA-vertrouensaanval](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [6] [SpecterOps - Om ntds.dit-lêers tot op die laaste druppel uit te pers](https://specterops.io/blog/2025/08/14/juicing-ntds-dit-files-last-drop-dsinternals-powershell-active-directory-offline-attacks/)
- [7] [DSInternals - Get-ADDBServiceAccount-dokumentasie](https://github.com/MichaelGrafnetter/DSInternals/blob/master/Documentation/PowerShell/Get-ADDBServiceAccount.md)
{{#include ../../banners/hacktricks-training.md}}
