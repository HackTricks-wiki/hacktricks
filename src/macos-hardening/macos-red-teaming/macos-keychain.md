# <span class="translation-source-anchor" id="macos-keychain"></span>macOS-sleutelhouer

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-keychains"></span>Belangrikste sleutelhouers

- Die **gebruikersleutelhouer** (`~/Library/Keychains/login.keychain-db`), wat gebruik word om **gebruikerspesifieke geloofsbriewe** soos toepassingwagwoorde, internetwagwoorde, gebruiker-gegenereerde sertifikate, netwerkwagwoorde en gebruiker-gegenereerde publieke/private sleutels te stoor.
- Die **stelselsleutelhouer** (`/Library/Keychains/System.keychain`), wat **stelselwye geloofsbriewe** soos WiFi-wagwoorde, stelselwortelsertifikate, private stelselsleutels en stelseltoepassingwagwoorde stoor.<sup>[[1]](#references)</sup>
  - Ander komponente, soos sertifikate, kan gevind word in `/System/Library/Keychains/*`
- Die per-gebruiker-**databeskermingsleutelhouer** verskyn as **Local Items** of **iCloud** in Sleutelhouertoegang. Dit is apart van `login.keychain-db` en bevat items wat slegs plaaslik is sowel as items wat gesinkroniseer kan word; `security` is hoofsaaklik ’n hulpmiddel vir lêergebaseerde sleutelhouers, dus sluit ’n kort `dump-keychain`-resultaat nie die moontlikheid uit dat hier geloofsbriewe is nie.<sup>[[5]](#references)</sup>
- In **iOS** is daar net een **sleutelhouer** , geleë in `/private/var/Keychains/`. Hierdie vouer bevat ook databasisse vir die `TrustStore`, sertifikaatowerhede (`caissuercache`) en OSCP-inskrywings (`ocspache`).
  - Toepassings word in die sleutelhouer beperk tot hul private area, gebaseer op hul toepassingidentifiseerder.

### <span class="translation-source-anchor" id="password-keychain-access"></span>Wagwoordtoegang tot sleutelhouer

’n Gekopieerde **lêergebaseerde** sleutelhouer is nie gewone teks nie. Om die beskermde items vanlyn te dekripteer, is die sleutelhouerwagwoord of ekwivalente sleutelmateriaal nodig; [**Chainbreaker**](https://github.com/n0fate/chainbreaker) is op hierdie formaat gerig.<sup>[[1]](#references)</sup> Dit verskil van ’n lewendige leesbewerking in ’n ontsluite gebruikersessie, waar itemtoegangsbeheer die leesbewerking kan toelaat of ’n versoek kan aktiveer, sonder dat die aanmeldwagwoord weer vereis word. Die databeskermingsleutelhouer gebruik ’n ander beskermings- en toegangs groepmodel.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="keychain-entries-protections"></span>Beskerming van sleutelhouerinskrywings

### <span class="translation-source-anchor" id="file-based-keychain-acls"></span>ACL’s van lêergebaseerde sleutelhouers

Die ACL- en partisielysreëls hieronder vir `SecAccess` beskryf **lêergebaseerde** sleutelhouers. Items in die databeskermingsleutelhouer gebruik eerder kodeondertekenings-toegangsgroepe en opsionele `SecAccessControl`-voorwaardes; moenie hul toeganklikheid aflei uit ’n ACL-stortlêer van ’n lêergebaseerde sleutelhouer nie.<sup>[[5]](#references)</sup>

Elke inskrywing in ’n lêergebaseerde sleutelhouer word beheer deur **toegangsbeheerlyste (ACL’s)** , wat bepaal wie verskeie handelinge op die sleutelhouerinskrywing mag uitvoer, insluitend:<sup>[[1]](#references)[[2]](#references)</sup>

- **`kSecACLAuthorizationExportClear`**: Laat die houer toe om die geheim in gewone teks te verkry.
- **`kSecACLAuthorizationExportWrapped`**: Laat die houer toe om die gewone teks te verkry, geënkripteer met ’n ander verskafde wagwoord.
- **`kSecACLAuthorizationAny`**: Laat die houer toe om enige handeling uit te voer.

Die ACL’s word verder vergesel deur ’n **lys van vertroude toepassings** wat hierdie handelinge kan uitvoer sonder om ’n versoek te wys. Dit kan wees:<sup>[[1]](#references)</sup>

- **N`il`** (geen magtiging word vereis nie, **almal word vertrou**)
- ’n **leë** lys (**niemand** word vertrou)
- **Lys** van spesifieke **toepassings**.

Die inskrywing kan ook die sleutel **`kSecACLAuthorizationPartitionID`,** bevat, wat gebruik word om die **teamid, apple,** en **cdhash.**<sup>[[1]](#references)[[2]](#references)</sup> te identifiseer

- As die **teamid** gespesifiseer word, moet die toepassing dieselfde **teamid** hê om toegang tot die **inskrywingswaarde** te verkry **sonder** ’n **aanporboodskap**.
- As **apple** gespesifiseer word, moet die toepassing deur **Apple** **onderteken** wees.
- As die **cdhash** aangedui word, moet die **toepassing** die spesifieke **cdhash** hê.

### <span class="translation-source-anchor" id="creating-a-file-based-keychain-entry"></span>Skep van ’n lêergebaseerde sleutelhangerinskrywing

Wanneer ’n **nuwe** **inskrywing** met **`Keychain Access.app`** geskep word, geld die volgende reëls:<sup>[[1]](#references)</sup>

- Alle toepassings kan enkripteer.
- **Geen toepassings** kan uitvoer/dekripteer nie (sonder om die gebruiker te vra).
- Alle toepassings kan die integriteitskontrole sien.
- Geen toepassings kan ACL’s verander nie.
- Die **partitionID** word op **`apple`** gestel.

Wanneer ’n **toepassing ’n inskrywing in die sleutelhanger skep**, verskil die reëls effens:<sup>[[1]](#references)</sup>

- Alle toepassings kan enkripteer.
- Slegs die **toepassing wat dit geskep het** (of enige ander toepassings wat uitdruklik bygevoeg is) kan uitvoer/dekripteer (sonder om die gebruiker te vra).
- Alle toepassings kan die integriteitskontrole sien.
- Geen toepassings kan die ACL’s verander nie.
- Die **partitionID** word op **`teamid:[teamID here]`** gestel.

## <span class="translation-source-anchor" id="accessing-the-keychain"></span>Toegang tot die sleutelhouer

### `security`

```bash
# List keychains
security list-keychains

# Dump all metadata and decrypted secrets (a lot of pop-ups)
security dump-keychain -a -d

# Find generic password for the "Slack" account and print the secrets
security find-generic-password -a "Slack" -g

# Change the specified entry's PartitionID value
security set-generic-password-partition-list \
  -s "test service" -a "test account" \
  -S 'apple-tool:,apple:,teamid:TEAMID' \
  -k 'KEYCHAIN_PASSWORD' ~/Library/Keychains/login.keychain-db

# Dump specifically the user keychain
security dump-keychain ~/Library/Keychains/login.keychain-db
```

`-S` stel die item se partisie-lys in, terwyl `-k` die huidige sleutelhangerwagwoord verskaf wat nodig is om dié verandering aan te bring; die vlag wat ’n wagwoord aanvaar, is afgekeur.<sup>[[4]](#references)</sup> ’n Suksesvolle opdatering bewys nie dat ’n latere leesaksie sonder ’n aanporboodskap sal plaasvind nie: een waargenome, gedeaktiveerde prototipe het steeds ’n bevestigingsaanporboodskap veroorsaak toe dit die item deur `Security.framework` bevraagteken het. ’n Passende partisie-ID is slegs een deel van die ACL- en vertroude-toepassingkontroles wat hierbo beskryf word; verifieer dus die werklike leespad.<sup>[[3]](#references)</sup>

### API’s

> [!TIP]
> Die **opsomming en aflaai van geheime uit die sleutelhanger** wat **nie ’n aanporboodskap veroorsaak nie** , kan met die nutsprogram [**LockSmith**](https://github.com/its-a-feature/LockSmith) gedoen word
>
> Ander API-eindpunte kan in die [**SecKeyChain.h**](https://opensource.apple.com/source/libsecurity_keychain/libsecurity_keychain-55017/lib/SecKeychain.h.auto.html)-bronkode gevind word.

Lys en kryg **inligting** oor elke sleutelhouerinskrywing deur die **Sekuriteitsraamwerk** te gebruik, of kyk ook na Apple se oopbron-CLI-nutsding [**security**](https://opensource.apple.com/source/Security/Security-59306.61.1/SecurityTool/macOS/security.c.auto.html). Enkele API-voorbeelde:<sup>[[1]](#references)</sup>

- Die API **`SecItemCopyMatching`** verskaf inligting oor elke inskrywing, en daar is ’n paar eienskappe wat jy kan instel wanneer jy dit gebruik:
  - **`kSecReturnData`**: Indien dit waar is, sal dit probeer om die data te dekripteer (stel dit op vals om moontlike opspringvensters te vermy)
  - **`kSecReturnRef`**: Kry ’n objekverwysing na ’n sleutel, sertifikaat of identiteit; wagwoordinskrywings het nie hierdie objekvoorstelling nie. Gebruik `kSecReturnPersistentRef` om ’n wagwoord vir ’n latere, doelgerigte navraag te identifiseer.<sup>[[6]](#references)</sup>
  - **`kSecReturnAttributes`**: Kry metadata oor inskrywings
  - **`kSecMatchLimit`**: Hoeveel resultate om terug te gee
  - **`kSecClass`**: Watter soort sleutelkettinginskrywing

Kry die **ACL’s** van elke inskrywing:<sup>[[1]](#references)</sup>

- Met die API **`SecAccessCopyACLList`** kan jy die **ACL vir die sleutelkettingitem** kry. Dit gee ’n lys ACL’s terug (soos `kSecACLAuthorizationExportClear` en die ander wat vroeër genoem is), waar elke inskrywing die volgende bevat:<sup>[[1]](#references)[[2]](#references)</sup>
  - Beskrywing
  - **Lys van vertroude toepassings**. Dit kan wees:
    - ’n Toepassing: /Applications/Slack.app
    - ’n Binêre lêer: /usr/libexec/airportd
    - ’n Groep: group://AirPort

Voer die data uit:<sup>[[1]](#references)</sup>

- Die API **`SecKeychainItemCopyContent`** haal die gewone teks op
- Die API **`SecItemExport`** voer die sleutels en sertifikate uit, maar jy moet dalk wagwoorde instel om die inhoud geënkripteer uit te voer

En dit is die **vereistes** om ’n geheim te kan **uitvoer sonder ’n versoek**:<sup>[[1]](#references)</sup>

- Indien **1 of meer vertroude** toepassings gelys is:
  - Die toepaslike **magtigings** is nodig (**`Nil`**, of jy moet **deel wees** van die lys toegelate toepassings in die magtiging om toegang tot die geheime inligting te verkry)
  - Die kodehandtekening moet met **PartitionID** ooreenstem
  - Die kodehandtekening moet ooreenstem met dié van een **vertroude toepassing** (of lid wees van die korrekte KeychainAccessGroup)
- As **alle toepassings vertrou word**:
  - Die toepaslike **magtigings** word vereis
  - Die kodehandtekening moet met **PartitionID** ooreenstem
    - As daar **geen PartitionID** is nie, is dit nie nodig nie

> [!CAUTION]
> Dus, as daar **1 toepassing gelys is**, moet jy **kode in daardie toepassing inspuit**.
>
> As **apple** in die **partitionID** aangedui word, kan jy dit met **`osascript`** verkry, net soos enigiets wat alle toepassings met apple in die partitionID vertrou. **`Python`** kan ook hiervoor gebruik word.

### <span class="translation-source-anchor" id="two-additional-attributes"></span>Twee bykomende eienskappe

- **Onsigbaar**: Dit is 'n Boole-vlag om die inskrywing in die **UI** -sleutelhangerprogram te **verberg** <sup>[[1]](#references)</sup>
- **Algemeen**: Dit stoor **metadata** (dit is dus NIE GEKRIPTEER NIE)<sup>[[1]](#references)</sup>
  - Microsoft het alle vernuwingstekens in gewone teks gestoor om toegang tot sensitiewe eindpunte te verkry.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="data-protection-keychain-enumerate-then-query-one-item"></span>Databeskermingsleutelhanger: enumereer en doen dan navraag oor een item

Voer `SecItemCopyMatching` uit vanaf 'n **ondertekende toepassing in die teikengebruiker se aanmeldingskonteks** met `kSecUseDataProtectionKeychain: true`; moenie aanvaar dat `security dump-keychain` of 'n verstek-SecItem-navraag hierdie stoorplek deursoek het nie. Die aanroeper sien slegs sy gemagtigde toegangsgroepe.<sup>[[5]](#references)</sup>

As toetskode binne 'n ander proses loop, word die toegang tot die databeskermingsleutelhanger bepaal deur daardie gasheeruitvoerbare lêer se toestemmings. Gaan die werklik ondertekende toestemmings na met `codesign -d --entitlements - /path/to/Target.app` en raadpleeg [macOS-kodeondertekeningstoestemmings](../macos-security-and-privilege-escalation/macos-security-protections/macos-dangerous-entitlements.md) vir verwante kontroles.<sup>[[7]](#references)</sup>

Versoek eers **slegs eienskappe** vir een itemklas. `kSecAttrSynchronizableAny` sluit beide plaaslike en iCloud-sinchroniseerbare ooreenkomste in; as jy dit weglaat, word sinchroniseerbare items uitgesluit.<sup>[[8]](#references)</sup> `kSecUseAuthenticationUISkip` vermy verifikasie-UI tydens breë enumerasie, maar slaan beskermde ooreenkomste oor.<sup>[[9]](#references)</sup> Herhaal indien nodig met `kSecClassInternetPassword`.

```swift
import Security
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecUseDataProtectionKeychain as String: true,
    kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
    kSecMatchLimit as String: kSecMatchLimitAll,
    kSecReturnAttributes as String: true,
    kSecUseAuthenticationUI as String: kSecUseAuthenticationUISkip
]
var result: CFTypeRef?
let status = SecItemCopyMatching(query as CFDictionary, &result)
print(status)
if status == errSecSuccess, let items = result as? [[String: Any]] {
    for item in items { print(item) }
}
```

Vir 'n toegelate lees van 'n geheim, bou 'n **nuwe**, noukeurige navraag vir die gekose item (byvoorbeeld klas, diens en rekening), stel `kSecReturnData: true` en `kSecMatchLimit: kSecMatchLimitOne` in, en verwag itemspesifieke verifikasie of 'n fout. **Moenie** `kSecReturnData` met `kSecMatchLimitAll` vir wagwoorditems kombineer nie.<sup>[[10]](#references)</sup> 'n `errSecItemNotFound`-resultaat kan ook op die verkeerde stoorplek, sinkroniseringsfilter, of ontbrekende toegangsgroeptoestemming dui, eerder as dat 'n geloofsbrief nie bestaan nie.<sup>[[5]](#references)[[7]](#references)[[8]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [#OBTS v5.0: “Slotpluk van die macOS-sleutelhouer” – Cody Thomas](https://www.youtube.com/watch?v=jKE1ZW33JpY)
- [2] [Apple-ontwikkelaar — kSecACLAuthorizationExportClear](https://developer.apple.com/documentation/security/ksecaclauthorizationexportclear)
- [3] [Kaspersky Securelist - 'n Nuwe weergawe van die MacSync-macOS-datadief teiken kripto-entoesiaste en ontwikkelaars](https://securelist.com/macsync-new-version/121383/)
- [4] [Spieël van die Apple security(1)-manbladsy](https://keith.github.io/xcode-man-pages/security.1.html)
- [5] [Apple TN3137 — Oor Mac-sleutelhouer-API’s en -implementerings](https://developer.apple.com/documentation/Technotes/tn3137-on-mac-keychains)
- [6] [Apple-ontwikkelaarforums — SecItem: Grondbeginsels](https://developer.apple.com/forums/thread/724023)
- [7] [Apple-ontwikkelaarforums — SecItem: Slaggate en beste praktyke](https://developer.apple.com/forums/thread/724013)
- [8] [Apple-ontwikkelaar — kSecAttrSynchronizable](https://developer.apple.com/documentation/security/ksecattrsynchronizable)
- [9] [Apple-ontwikkelaar — Toegang tot sleutelhoueritems met Face ID of Touch ID](https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id)
- [10] [Apple-ontwikkelaar — SecItemCopyMatching](https://developer.apple.com/documentation/security/secitemcopymatching%28_%3A_%3A%29)
{{#include ../../banners/hacktricks-training.md}}
