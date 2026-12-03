# <span class="translation-source-anchor" id="ad-dynamic-objects-dynamicobject-anti-forensics"></span>Антифорензика динамичких објеката у AD-у (dynamicObject)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mechanics--detection-basics"></span>Основе механизама и откривања

- Сваки објекат креиран помоћу помоћне класе **`dynamicObject`** добија **`entryTTL`** (одбројавање у секундама) и **`msDS-Entry-Time-To-Die`** (апсолутно време истека). Када `entryTTL` достигне 0 **и објекат нема потомке**, сакупљач смећа га брише без tombstone-а/корпе за отпатке, уклањајући податке о творцу и временске ознаке и онемогућавајући опоравак.<sup>[[4]](#references)</sup>
- **`entryTTL` је оперативни/конструисани атрибут**: наведите га експлицитно у LDAP упитима. TTL се може обновити ажурирањем `entryTTL` пре истека или путем LDAP OID-а за освежавање TTL-а **`1.3.6.1.4.1.1466.101.119.1`**.
- Минимална и подразумевана вредност TTL-а су вредности AVA за целу шуму у **`CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,...` → `msDS-Other-Settings`**: `DynamicObjectMinTTLSeconds=<seconds>` и `DynamicObjectDefaultTTLSeconds=<seconds>`. Microsoft наводи **86400s** као подразумевани TTL и **900s** као подразумевани минимални важећи TTL; опсег вредности у шеми за `entryTTL` је **1–31557600s** (од једне секунде до једне године).<sup>[[3]](#references)</sup> Динамички објекти **нису подржани у партицијама Configuration/Schema**.
- **Не постоји конверзија статичког објекта у динамички** нити фаза tombstone-а након истека. Тимови за реаговање на инциденте не могу да се ослоне на контроле за избрисане објекте или корпу за отпатке; морају да забележе активни објекат и метаподатке пре него што га GC уклони.
- Освежавање зависи од **реплике**: ако се TTL обнови сувише близу истека, друга реплика за упис или GC и даље могу локално да избришу објекат пре него што се освежавање реплицира. Зато врло кратки TTL-ови најбоље функционишу када нападач зна који ће DC обрадити злоупотребу, док браниоци током тријаже треба да упитају **све контексте именовања и реплике** .
- На DC-овима са кратким временом непрекидног рада (<24h), брисање може каснити неколико минута, остављајући кратак временски прозор за упит и прављење резервне копије атрибута. Откријте ово тако што ћете **подесити упозорења за нове објекте са атрибутима `entryTTL`/`msDS-Entry-Time-To-Die`** и повезати их са осиротелим SID-овима/неисправним везама.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="expiry-graph-and-reference-cleanup-edge-cases"></span>Граф истека и гранични случајеви чишћења референци

- Сваки потомак динамичког објекта мора и сам бити динамички. Динамички родитељ коме је истекао рок сакупљач смећа уклања тек када постане лист; ако потомак има каснији `msDS-Entry-Time-To-Die`, DC помера истек родитеља на време након најкаснијег истека потомака. Због тога динамичко подстабло на које може да се уписује може **да задржи/продужи живот родитеља који изгледа као да ће ускоро нестати**: набројте цело подстабло и немојте користити уочени `entryTTL` родитеља као рок за чишћење.<sup>[[4]](#references)</sup>
- Чишћење по истеку је **свесно веза дефинисаних шемом**. Реплике уклањају вредности повезаних атрибута које упућују на избрисани динамички објекат, али задржавају неповезане вредности. Очекујте да се уобичајено чланство преко forward/back-link веза очисти, док целобројне, SID и текстуалне референце као што су `primaryGroupID`, SID-ови уграђени у `nTSecurityDescriptor` или текст `gPLink` могу остати као форензички трагови.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="fast-enumeration--live-triage"></span>Брзо набрајање / тријажа уживо

- Упитајте **све `namingContexts` из RootDSE-а**, а не само доменски NC. Злоупотреба динамичких објеката може се одвијати у **`DomainDnsZones`/`ForestDnsZones`** (`dnsNode`) или у апликационим партицијама.
- Док је објекат још активан, одмах извезите **метаподатке репликације** и све повезане атрибуте/ACL-ове. Након истека могу вам остати само **неисправне вредности `gPLink`, осиротели SID-ови или кеширани DNS одговори**.<sup>[[1]](#references)</sup>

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

## <span class="translation-source-anchor" id="maq-evasion-with-self-deleting-computers"></span>Избегавање MAQ-а помоћу рачунара који се сами бришу

- Подразумевана вредност **`ms-DS-MachineAccountQuota` = 10** омогућава сваком аутентификованом кориснику да креира рачунаре. Додајте `dynamicObject` приликом креирања да би се рачунар сам избрисао и **ослободио место у квоти** , уз брисање доказа.
- Измена Powermad-а унутар функције `New-MachineAccount` (листа objectClass):
  ```powershell
  $request.Attributes.Add((New-Object "System.DirectoryServices.Protocols.DirectoryAttribute" -ArgumentList "objectClass", "dynamicObject", "Computer")) > $null
  ```
- Ако је тражени TTL **нижи од `DynamicObjectMinTTL`**, очекујте да сервер прилагоди вредност или одбије захтев, у зависности од путање креирања; у многим доменима ефективни минимум је **900s** , а резервна/подразумевана вредност остаје **86400s**. ADUC може да сакрије `entryTTL`, али га LDP/LDAP упити откривају.
- Док објекат постоји, браниоци и даље могу да утврде ко је непривилеговани креатор на основу атрибута **`msDS-CreatorSID`** на објекту рачунара. Када динамички рачунар истекне, та веза са креатором нестаје заједно са објектом.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="stealth-primary-group-membership"></span>Скривено чланство у примарној групи

- Направите **динамичку безбедносну групу**, а затим подесите **`primaryGroupID`** корисника на RID те групе да бисте стекли ефективно чланство које се **не приказује у атрибуту `memberOf`** , али се узима у обзир у Kerberos-у и приступним токенима.<sup>[[1]](#references)</sup>
- Истек TTL-а **брише групу упркос заштити од брисања примарне групе**, па кориснику остаје оштећен `primaryGroupID` који показује на непостојећи RID, без икаквог трага који би открио како је привилегија додељена.
- Приказ зависи од алатке: **`Get-ADGroupMember` / `net group`** обично разрешавају чланство засновано на примарној групи, док то не чине **`memberOf`** и **`Get-ADGroup -Properties member`** . За шири преглед техника злоупотребе атрибута `primaryGroupID` погледајте [ову страницу о злоупотреби DCShadow-а и PGID-а](dcshadow.md).
- За циљеве који **нису заштићени механизмом AdminSDHolder** , нападачи могу да споје трик са динамичком групом и **DACL правилом „deny“ за читање атрибута `primaryGroupID`** (или атрибута `member` групе) како би сакрили везу од многих LDAP/PowerShell радних токова чак и пре истека групе.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="adminsdholder-orphan-sid-pollution"></span>Загађивање AdminSDHolder-а осиротелим SID-овима

- Додајте ACE-ове за **краткотрајног динамичког корисника/групу** у **`CN=AdminSDHolder,CN=System,...`**. Након истека TTL-а, SID више није могуће разрешити **(„непознати SID“)** у ACL-у шаблона, а **SDProp (око 60 минута)** пропагира тај осиротели SID на све заштићене објекте Tier-0 нивоа.
- Форензичарима се губи могућност утврђивања порекла јер је принципал нестао (нема DN-а обрисаног објекта). Пратите **појаву нових динамичких принципала и изненадних осиротелих SID-ова у AdminSDHolder-у/ACL-овима привилегованих објеката**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-gpo-execution-with-self-destructing-evidence"></span>Извршавање динамичког GPO-а са самоуништавајућим доказима

- Направите **динамички објекат `groupPolicyContainer`** са злонамерном вредношћу **`gPCFileSysPath`** (нпр. SMB дељењем, по узору на GPODDITY) и **повежите га помоћу `gPLink`** са циљним OU-ом.
- Клијенти примењују смернице и преузимају садржај са SMB дељења нападача. Када TTL истекне, GPO објекат (и `gPCFileSysPath`) нестаје; остаје само **неисправан GUID атрибута `gPLink`** , чиме се уклањају LDAP докази о извршеном корисном садржају.
- Ово је са оперативне стране чистије од уобичајеног чишћења након напада **у стилу GPODDITY-ја** : уместо да сами вратите првобитну вредност атрибута `gPCFileSysPath`, AD аутоматски уклања злонамерни GPC када тајмер истекне.<sup>[[1]](#references)</sup> Погледајте [злоупотребу постојаности ACL-ова](acl-persistence-abuse/README.md#gpcfilesyspath-poisoning-with-gpoddity) за детаље о протоколу и алатима, уместо да их овде понављамо.

## <span class="translation-source-anchor" id="ephemeral-ad-integrated-dns-redirection"></span>Привремено преусмеравање DNS-а интегрисаног у AD

- DNS записи у AD-у су објекти **`dnsNode`** у оквиру **DomainDnsZones/ForestDnsZones**. Ако их направите као **динамичке објекте** , можете привремено преусмеравати хостове (ради прикупљања акредитива или MITM напада). Клијенти кеширају злонамерни A/AAAA одговор; запис се касније сам брише, па зона изгледа чисто (можда ће бити потребно поново учитати зону у DNS Manager-у да би се приказ освежио).
- Откривање: подесите упозорење за **сваки DNS запис који садржи атрибуте `dynamicObject`/`entryTTL`** на основу евиденција репликације/догађаја; привремени записи се ретко појављују у стандардним DNS евиденцијама.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hybrid-entra-id-delta-sync-gap-note"></span>Празнина у делта синхронизацији хибридног Entra ID-а (напомена)

- Entra Connect се у делта синхронизацији ослања на **гробне маркере** да би открио брисања. **Динамички локални корисник** може да се синхронизује са Entra ID-ом, истекне и буде обрисан без гробног маркера — делта синхронизација неће уклонити налог у облаку, па ће **осиротели активни корисник Entra ID-а** остати док се не покрене **почетна/потпуна синхронизација** или ручно чишћење у облаку.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Динамички објекти у Active Directory-ју: прикривена претња](https://www.tenable.com/blog/active-directory-dynamic-objects-stealthy-threat)
- [2] [Авантуре са понашањем примарне групе, извештавањем и експлоатацијом](https://trustedsec.com/blog/adventures-in-primary-group-behavior-reporting-and-exploitation)
- [3] [Конфигурисање ограничења TTL-а](https://learn.microsoft.com/en-us/windows/win32/ad/configuration-of-ttl-limits)
- [4] [[MS-ADTS]: Захтеви за DynamicObject](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/a0ea4e75-4b34-4f97-ae06-a8b19a5aaa5b)
{{#include ../../banners/hacktricks-training.md}}
