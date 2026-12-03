# <span class="translation-source-anchor" id="ad-dynamic-objects-dynamicobject-anti-forensics"></span>AD-dinamiese voorwerpe (dynamicObject) teen forensiese ondersoek

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mechanics--detection-basics"></span>Meganika en basiese opsporing

- Enige voorwerp wat met die hulpk klas **`dynamicObject`** geskep word, kry **`entryTTL`** (aftelling in sekondes) en **`msDS-Entry-Time-To-Die`** (absolute vervaldatum). Wanneer `entryTTL` 0 bereik **en die voorwerp geen afstammelinge het nie**, verwyder die vullisversamelaar dit sonder ’n tombstone/herwinningshouer, wis die skepper en tydstempels uit en verhinder herstel.<sup>[[4]](#references)</sup>
- **`entryTTL` is ’n operasionele/gekonstrueerde kenmerk**: versoek dit uitdruklik in LDAP-navrae. TTL kan vernuwe word deur óf `entryTTL` voor verstryking by te werk, óf die LDAP TTL-vernuwing-OID **`1.3.6.1.4.1.1466.101.119.1`** te gebruik.
- Die minimum en verstek-TTL is boswye AVA’s in **`CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,...` → `msDS-Other-Settings`**: `DynamicObjectMinTTLSeconds=<seconds>` en `DynamicObjectDefaultTTLSeconds=<seconds>`. Microsoft dokumenteer **86400s** as die verstek-TTL en **900s** as die verstekminimum vir ’n geldige TTL; die `entryTTL`-skemareeks is **1–31557600s** (een sekonde tot een jaar).<sup>[[3]](#references)</sup> Dinamiese voorwerpe word **nie in Konfigurasie-/Skema-partisies ondersteun nie**.
- Daar is **geen omskakeling van staties na dinamies nie** , en ná verstryking is daar geen tombstone-fase nie. IR-spanne kan nie staatmaak op kontroles vir geskrapte voorwerpe of die Herwinningshouer nie; hulle moet die lewendige voorwerp/metavelde vaslê voordat die vullisversamelaar dit verwyder.
- Vernuwing is **replika-afhanklik**: as TTL te na aan verstryking hernu word, kan ’n ander skryfbare replika of vullisversamelaar die voorwerp steeds plaaslik uitvee voordat die vernuwing gerepliseer is. Baie kort TTL’s werk dus die beste wanneer die aanvaller weet watter DC die misbruik sal hanteer, terwyl verdedigers tydens triage **alle benoemingskontekste / replikas** moet navraag doen.
- Op DC’s met ’n kort looptyd (<24h) kan uitvee ’n paar minute sloer, wat ’n noue reaksievenster laat om kenmerke te bevraagteken/rugsteun. Bespeur dit deur **waarskuwings te aktiveer vir nuwe voorwerpe met `entryTTL`/`msDS-Entry-Time-To-Die`** en dit met wees-SID’s/stukkende skakels te korreleer.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="expiry-graph-and-reference-cleanup-edge-cases"></span>Gevalle rondom die vervalstruktuur en randgevalle met verwysingsopruiming

- Elke afstammeling onder ’n dinamiese voorwerp moet self dinamies wees. ’n Vervalde dinamiese ouervoorwerp word eers deur die vullisversamelaar verwyder wanneer dit ’n blaar word; as ’n afstammeling ’n latere `msDS-Entry-Time-To-Die` het, skuif die DC die ouervoorwerp se vervaltyd verby die maksimum vervaltyd van die afstammelinge. Gevolglik kan ’n skryfbare dinamiese subboom **’n ouervoorwerp vasspyker/verleng wat op die punt staan om te verdwyn**: tel die hele subboom op en moenie die ouervoorwerp se waargenome `entryTTL` as die sperdatum vir opruiming gebruik nie.<sup>[[4]](#references)</sup>
- Vervalopruiming is **skema-skakelbewus**. Replikas verwyder gekoppelde kenmerkwaardes wat na die geskrapte dinamiese voorwerp verwys, maar behou ongekoppelde waardes. Verwag dat gewone lidmaatskap in vorentoe-/terugskakels opgeruim word, terwyl heelgetal-/SID-/stringverwysings soos `primaryGroupID`, SID’s wat in `nTSecurityDescriptor` ingebed is, of `gPLink`-teks as forensiese oorblyfsels kan voortbestaan.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="fast-enumeration--live-triage"></span>Vinnige opsomming / regstreekse triage

- Doen navraag oor **alle `namingContexts` vanaf RootDSE**, nie net die domein-NC nie. Dinamiese misbruik kan in **`DomainDnsZones`/`ForestDnsZones`** (`dnsNode`) of in toepassingspartisies voorkom.
- Terwyl die voorwerp nog bestaan, stort onmiddellik **replikasiemetadata** en enige gekoppelde kenmerke/ACL’s uit. Ná verstryking kan al wat oorbly **stukkende `gPLink`-waardes, wees-SID’s of DNS-antwoorde uit die kas** wees.<sup>[[1]](#references)</sup>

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

## <span class="translation-source-anchor" id="maq-evasion-with-self-deleting-computers"></span>Omseiling van MAQ met selfuitwissende rekenaars

- Die verstekwaarde **`ms-DS-MachineAccountQuota` = 10** laat enige geverifieerde gebruiker toe om rekenaars te skep. Voeg `dynamicObject` tydens die skepping by sodat die rekenaar homself uitvee en **die kwotaplek vrystel** terwyl bewyse uitgewis word.
- Powermad-aanpassing binne `New-MachineAccount` (objectClass-lys):
  ```powershell
  $request.Attributes.Add((New-Object "System.DirectoryServices.Protocols.DirectoryAttribute" -ArgumentList "objectClass", "dynamicObject", "Computer")) > $null
  ```
- As die versoekte TTL **laer as `DynamicObjectMinTTL`** is, verwag ’n aanpassing aan die bedienerkant of verwerping, afhangend van die skeppingsroete; in baie domeine is die effektiewe minimum **900s** en die terugval-/verstekwaarde bly **86400s**. ADUC versteek dalk `entryTTL`, maar LDP-/LDAP-navrae wys dit.
- Solank die objek bestaan, kan verdedigers steeds die onbevoorregte skepper uit **`msDS-CreatorSID`** op die rekenaarobjek identifiseer. Sodra die dinamiese rekenaar verval, verdwyn dié toeskrywing saam met die objek.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="stealth-primary-group-membership"></span>Stealth-primêregroeplidmaatskap

- Skep ’n **dinamiese sekuriteitsgroep**, en stel dan ’n gebruiker se **`primaryGroupID`** op daardie groep se RID om effektiewe lidmaatskap te verkry wat **nie in `memberOf` verskyn nie** , maar wel in Kerberos-/toegangstekens erken word.<sup>[[1]](#references)</sup>
- Wanneer die TTL verval, **word die groep uitgevee ondanks die beskerming teen die uitvee van primêregroepe**, wat die gebruiker laat met ’n korrupte `primaryGroupID` wat na ’n niebestaande RID verwys, en sonder ’n tombstone om te ondersoek hoe die voorreg toegeken is.
- Verslagdoening hang van die nutsprogram af: **`Get-ADGroupMember` / `net group`** los gewoonlik lidmaatskap af wat uit die primêre groep voortspruit, terwyl **`memberOf`** en **`Get-ADGroup -Properties member`** dit nie doen nie. Vir ’n breër `primaryGroupID`-handelingskennis, sien [hierdie ander bladsy oor DCShadow- en PGID-misbruik](dcshadow.md).
- Vir teikens wat **nie deur AdminSDHolder beskerm word nie** , kan aanvallers die dinamiese-groeptruuk kombineer met ’n **DACL-weiering om `primaryGroupID` te lees** (of die groep se `member`-kenmerk) om die skakel vir baie LDAP-/PowerShell-werkvloeie te verberg, selfs voordat die groep verval.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="adminsdholder-orphan-sid-pollution"></span>AdminSDHolder-besoedeling met wees-SID’s

- Voeg ACE’s vir ’n **kortstondige dinamiese gebruiker/groep** by **`CN=AdminSDHolder,CN=System,...`**. Ná die TTL-verstryking word die SID **onoplosbaar (“Onbekende SID”)** in die sjabloon se ACL, en **SDProp (~60 min)** versprei daardie wees-SID oor alle beskermde Tier-0-objekte.
- Forensiese ondersoeke verloor die toeskrywing omdat die sekuriteitsentiteit weg is (geen DN van ’n geskrapte objek nie). Monitor vir **nuwe dinamiese sekuriteitsentiteite + skielike wees-SID’s op AdminSDHolder-/bevoorregte ACL’s**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-gpo-execution-with-self-destructing-evidence"></span>Dinamiese GPO-uitvoering met selfvernietigende bewyse

- Skep ’n **dinamiese `groupPolicyContainer`** -objek met ’n kwaadwillige **`gPCFileSysPath`** (bv. ’n SMB-deel soos by GPODDITY) en **koppel dit via `gPLink`** aan ’n teiken-OU.
- Kliënte verwerk die beleid en haal inhoud van die aanvaller se SMB af. Wanneer die TTL verval, verdwyn die GPO-objek (en `gPCFileSysPath`); slegs ’n **stukkende `gPLink`** -GUID bly oor, wat LDAP-bewyse van die uitgevoerde loonvrag verwyder.
- Dit is operasioneel skoner as klassieke opruiming in **GPODDITY-styl** : in plaas daarvan om self die oorspronklike `gPCFileSysPath` te herstel, verwyder AD die kwaadwillige GPC outomaties sodra die tydhouer verval.<sup>[[1]](#references)</sup> Sien [ACL-volhardingsmisbruik](acl-persistence-abuse/README.md#gpcfilesyspath-poisoning-with-gpoddity) vir die protokol- en nutsmiddelbesonderhede, eerder as om dit hier te herhaal.

## <span class="translation-source-anchor" id="ephemeral-ad-integrated-dns-redirection"></span>Tydelike AD-geïntegreerde DNS-herleiding

- AD-DNS-rekords is **`dnsNode`** -objekte in **DomainDnsZones/ForestDnsZones**. Deur hulle as **dinamiese objekte** te skep, kan tydelike gasheerherleiding plaasvind (insameling van aanmeldbewyse/MITM). Kliënte kas die kwaadwillige A-/AAAA-antwoord; die rekord vee homself later uit sodat die sone skoon lyk (DNS Manager moet moontlik die sone herlaai om die aansig by te werk).
- Opsporing: waarsku oor **enige DNS-rekord met `dynamicObject`/`entryTTL`** via replikasie-/gebeurtenislogboeke; tydelike rekords verskyn selde in standaard-DNS-logboeke.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hybrid-entra-id-delta-sync-gap-note"></span>Hibriede Entra ID-deltasinkroniseringsgaping (nota)

- Entra Connect-deltasinkronisering maak staat op **tombstones** om skrappings op te spoor. ’n **Dinamiese gebruiker op die perseel** kan met Entra ID sinkroniseer, verval en sonder ’n tombstone geskrap word—deltasinkronisering sal nie die wolkrekening verwyder nie, wat ’n **weesaktiewe Entra-gebruiker** laat bestaan totdat ’n **aanvanklike/volledige sinkronisering** of handmatige wolkopruiming afgedwing word.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Dinamiese voorwerpe in Active Directory: Die sluipende bedreiging](https://www.tenable.com/blog/active-directory-dynamic-objects-stealthy-threat)
- [2] [Avonture met primêregroepgedrag, verslagdoening en uitbuiting](https://trustedsec.com/blog/adventures-in-primary-group-behavior-reporting-and-exploitation)
- [3] [Opstelling van TTL-limiete](https://learn.microsoft.com/en-us/windows/win32/ad/configuration-of-ttl-limits)
- [4] [[MS-ADTS]: Vereistes vir DynamicObject](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/a0ea4e75-4b34-4f97-ae06-a8b19a5aaa5b)
{{#include ../../banners/hacktricks-training.md}}
