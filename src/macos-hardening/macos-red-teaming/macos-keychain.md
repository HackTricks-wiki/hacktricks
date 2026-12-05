# MacOS Keychain

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-keychains"></span>Keychain kuu

- **Keychain ya Mtumiaji** (`~/Library/Keychains/login.keychain-db`), inayotumika kuhifadhi **vitambulisho mahususi vya mtumiaji** kama vile nywila za programu, nywila za intaneti, vyeti vilivyoundwa na mtumiaji, nywila za mtandao na funguo za umma/faragha zilizoundwa na mtumiaji.
- **Keychain ya Mfumo** (`/Library/Keychains/System.keychain`), ambayo huhifadhi **vitambulisho vya mfumo mzima** kama vile nywila za Wi-Fi, vyeti vikuu vya mfumo, funguo za faragha za mfumo na nywila za programu za mfumo.<sup>[[1]](#references)</sup>
  - Inawezekana kupata vipengele vingine kama vile vyeti katika `/System/Library/Keychains/*`
- **Keychain ya ulinzi wa data** ya kila mtumiaji huonekana kama **Vipengee vya Ndani** au **iCloud** katika Keychain Access. Ni tofauti na `login.keychain-db` na inajumuisha vipengee vya ndani pekee na vile vinavyoweza kusawazishwa; `security` ni zana inayotumia hasa keychain za faili, kwa hivyo matokeo mafupi ya `dump-keychain` hayamaanishi kwamba hakuna vitambulisho hapa.<sup>[[5]](#references)</sup>
- Katika **iOS** kuna **Keychain** moja tu, iliyoko kwenye `/private/var/Keychains/`. Folda hii pia ina hifadhidata za `TrustStore`, mamlaka za vyeti (`caissuercache`) na maingizo ya OSCP (`ocspache`).
  - Programu zitaruhusiwa kufikia eneo lao la faragha pekee katika keychain, kulingana na kitambulisho cha programu.

### <span class="translation-source-anchor" id="password-keychain-access"></span>Ufikiaji wa Keychain ya Nywila

Keychain ya **faili** iliyonakiliwa si maandishi wazi. Usimbuaji wa nje ya mtandao wa vipengee vyake vilivyolindwa unahitaji nywila ya keychain au nyenzo sawia ya ufunguo; [**Chainbreaker**](https://github.com/n0fate/chainbreaker) inalenga fomati hii.<sup>[[1]](#references)</sup> Hii ni tofauti na usomaji wa moja kwa moja katika kipindi cha mtumiaji kilichofunguliwa, ambapo vidhibiti vya ufikiaji wa vipengee vinaweza kuruhusu usomaji au kuonyesha ombi bila kuhitaji tena nywila ya kuingia. Keychain ya ulinzi wa data ina modeli tofauti ya ulinzi na vikundi vya ufikiaji.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="keychain-entries-protections"></span>Ulinzi wa Maingizo ya Keychain

### <span class="translation-source-anchor" id="file-based-keychain-acls"></span>ACL za keychain za faili

Kanuni za ACL za `SecAccess` na orodha ya sehemu hapa chini zinafafanua keychain za **faili** . Vipengee vya keychain ya ulinzi wa data hutumia vikundi vya ufikiaji vya kutia saini msimbo na masharti ya hiari ya `SecAccessControl`; usikisie ufikikaji wake kutokana na utupaji wa ACL ya faili.<sup>[[5]](#references)</sup>

Kila ingizo katika keychain ya faili husimamiwa na **Orodha za Udhibiti wa Ufikiaji (ACL)** , zinazoamua nani anaweza kutekeleza vitendo mbalimbali kwenye ingizo la keychain, vikiwemo:<sup>[[1]](#references)[[2]](#references)</sup>

- **`kSecACLAuthorizationExportClear`**: Humruhusu mwenye ruhusa kupata siri katika maandishi wazi.
- **`kSecACLAuthorizationExportWrapped`**: Humruhusu mwenye ruhusa kupata maandishi wazi yaliyosimbwa kwa kutumia nywila nyingine iliyotolewa.
- **`kSecACLAuthorizationAny`**: Humruhusu mwenye ruhusa kutekeleza kitendo chochote.

ACL huambatana pia na **orodha ya programu zinazoaminika** zinazoweza kutekeleza vitendo hivi bila kuonyesha ombi. Hii inaweza kuwa:<sup>[[1]](#references)</sup>

- **N`il`** (hakuna idhini inayohitajika, **kila mtu anaaminika**)
- Orodha **tupu** (**hakuna anayeaminika** )
- **Orodha** ya **programu** mahususi.

Pia, ingizo linaweza kuwa na ufunguo **`kSecACLAuthorizationPartitionID`,** unaotumika kutambua **teamid, apple,** na **cdhash.**<sup>[[1]](#references)[[2]](#references)</sup>

- Ikiwa **teamid** imebainishwa, programu lazima iwe na **teamid ileile** ili **ifikie thamani ya ingizo** **bila** **kuonyesha kidokezo**.
- Ikiwa **apple** imebainishwa, basi programu inahitaji kuwa **imesainiwa** na **Apple**.
- Ikiwa **cdhash** imebainishwa, basi **programu** lazima iwe na **cdhash** mahususi.

### <span class="translation-source-anchor" id="creating-a-file-based-keychain-entry"></span>Kuunda ingizo la keychain linalotegemea faili

Wakati **ingizo** **jipya** linapoundwa kwa kutumia **`Keychain Access.app`**, sheria zifuatazo hutumika:<sup>[[1]](#references)</sup>

- Programu zote zinaweza kusimba kwa njia fiche.
- **Hakuna programu** inayoweza kuhamisha/kusimbua (bila kumwomba mtumiaji ruhusa).
- Programu zote zinaweza kuona ukaguzi wa uadilifu.
- Hakuna programu inayoweza kubadilisha ACL.
- **partitionID** huwekwa kuwa **`apple`**.

Wakati **programu inapounda ingizo katika keychain**, sheria ni tofauti kidogo:<sup>[[1]](#references)</sup>

- Programu zote zinaweza kusimba kwa njia fiche.
- Ni **programu iliyounda** pekee (au programu nyingine zozote zilizoongezwa waziwazi) inayoweza kuhamisha/kusimbua (bila kumwomba mtumiaji ruhusa).
- Programu zote zinaweza kuona ukaguzi wa uadilifu.
- Hakuna programu inayoweza kubadilisha ACL.
- **partitionID** huwekwa kuwa **`teamid:[teamID here]`**.

## <span class="translation-source-anchor" id="accessing-the-keychain"></span>Kufikia Mnyororo wa Vitufe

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

`-S` huweka orodha ya partition za kipengee, ilhali `-k` hutoa nenosiri la sasa la Keychain linalohitajika kufanya mabadiliko hayo; alama inayopokea nenosiri imepitwa na wakati.<sup>[[4]](#references)</sup> Usasishaji uliofanikiwa hauthibitishi kwamba usomaji wa baadaye hautaonyesha kidokezo: mfano mmoja wa awali uliozimwa bado uliibua kidokezo cha uthibitisho ulipoulizia kipengee kupitia `Security.framework`. Kitambulisho cha partition kinacholingana ni sehemu moja tu ya ACL na ukaguzi wa programu zinazoaminika ulioelezwa hapo juu, kwa hiyo thibitisha njia halisi ya usomaji.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="apis"></span>API

> [!TIP]
> Uhesabuji na uchotaji wa siri kutoka kwenye **keychain** ambao **hautaleta kidokezo** unaweza kufanywa kwa kutumia zana [**LockSmith**](https://github.com/its-a-feature/LockSmith)
>
> Miisho mingine ya API inaweza kupatikana katika msimbo chanzo wa [**SecKeyChain.h**](https://opensource.apple.com/source/libsecurity_keychain/libsecurity_keychain-55017/lib/SecKeychain.h.auto.html).

Orodhesha na upate **maelezo** kuhusu kila ingizo la keychain ukitumia **Security Framework** , au unaweza pia kuangalia zana ya CLI ya chanzo huria ya Apple [**security**](https://opensource.apple.com/source/Security/Security-59306.61.1/SecurityTool/macOS/security.c.auto.html). Baadhi ya mifano ya API:<sup>[[1]](#references)</sup>

- API ya **`SecItemCopyMatching`** hutoa maelezo kuhusu kila ingizo na kuna baadhi ya sifa unazoweza kuweka unapoitumia:
  - **`kSecReturnData`**: Ikiwa ni kweli, itajaribu kusimbua data (weka kuwa si kweli ili kuepuka madirisha ibukizi yanayoweza kutokea)
  - **`kSecReturnRef`**: Pata rejeleo la kitu cha ufunguo, cheti au utambulisho; vipengee vya nenosiri havina uwakilishi huu wa kitu. Tumia `kSecReturnPersistentRef` kutambua nenosiri kwa ajili ya hoja mahususi ya baadaye.<sup>[[6]](#references)</sup>
  - **`kSecReturnAttributes`**: Pata metadata kuhusu maingizo
  - **`kSecMatchLimit`**: Idadi ya matokeo yatakayotolewa
  - **`kSecClass`**: Aina ya ingizo la keychain

Pata **ACL** za kila ingizo:<sup>[[1]](#references)</sup>

- Kwa kutumia API ya **`SecAccessCopyACLList`** unaweza kupata **ACL ya kipengee cha keychain**. Hurejesha orodha ya ACL (kama vile `kSecACLAuthorizationExportClear` na nyingine zilizotajwa awali), ambapo kila ingizo lina:<sup>[[1]](#references)[[2]](#references)</sup>
  - Maelezo
  - **Orodha ya Programu Zinazoaminika**. Hii inaweza kuwa:
    - Programu: /Applications/Slack.app
    - Faili ya mfumo inayotekelezeka: /usr/libexec/airportd
    - Kikundi: group://AirPort

Hamisha data:<sup>[[1]](#references)</sup>

- API ya **`SecKeychainItemCopyContent`** hupata maandishi wazi
- API ya **`SecItemExport`** huhamisha funguo na vyeti, lakini huenda ukahitaji kuweka manenosiri ili kuhamisha maudhui yakiwa yamesimbwa

Na haya ndiyo **masharti** ya kuweza **kuhamisha siri bila kidokezo**:<sup>[[1]](#references)</sup>

- Ikiwa kuna programu **1 au zaidi zinazoaminika** kwenye orodha:
  - Unahitaji **idhini** zinazofaa (**`Nil`**, au uwe **sehemu** ya orodha ya programu zinazoruhusiwa katika idhini ya kufikia maelezo ya siri)
  - Sahihi ya msimbo lazima ilingane na **PartitionID**
  - Sahihi ya msimbo lazima ilingane na ya **programu moja inayoaminika** (au uwe mwanachama wa KeychainAccessGroup inayofaa)
- Ikiwa **programu zote zinaaminika**:
  - Unahitaji **ruhusa** zinazofaa
  - Sahihi ya msimbo inahitaji kuendana na **PartitionID**
    - Ikiwa hakuna **PartitionID**, basi hili halihitajiki

> [!CAUTION]
> Kwa hivyo, ikiwa kuna **programu 1 iliyoorodheshwa**, unahitaji **kuingiza msimbo katika programu hiyo**.
>
> Ikiwa **apple** imeonyeshwa kwenye **partitionID**, unaweza kuifikia kwa kutumia **`osascript`** , kwa hivyo chochote kinachoamini programu zote zenye apple kwenye partitionID. **`Python`** pia inaweza kutumika kwa hili.

### <span class="translation-source-anchor" id="two-additional-attributes"></span>Sifa mbili za ziada

- **Isiyoonekana**: Ni alama ya boolean ya **kuficha** ingizo kwenye programu ya Keychain ya **UI** <sup>[[1]](#references)</sup>
- **Jumla**: Hutumika kuhifadhi **metadata** (kwa hiyo HAIJASIMBIWA FICHA)<sup>[[1]](#references)</sup>
  - Microsoft ilikuwa ikihifadhi tokeni zote za kuonyesha upya katika maandishi yasiyosimbwa fiche ili kufikia mwisho nyeti.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="data-protection-keychain-enumerate-then-query-one-item"></span>Keychain ya ulinzi wa data: orodhesha, kisha ulizie kipengee kimoja

Tekeleza `SecItemCopyMatching` kutoka kwenye **programu iliyosainiwa katika muktadha wa kuingia wa mtumiaji lengwa** ukitumia `kSecUseDataProtectionKeychain: true`; usidhani kwamba `security dump-keychain` au ulizaji chaguomsingi wa SecItem ulitafuta kwenye hifadhi hii. Mpigaji huita huona tu vikundi vya ufikiaji alivyoidhinishwa kutumia.<sup>[[5]](#references)</sup>

Ikiwa msimbo wa majaribio unaendeshwa ndani ya mchakato mwingine, ufikiaji wake wa keychain ya ulinzi wa data hufuata ruhusa za programu mwenyeji inayotekelezeka. Kagua ruhusa halisi zilizosainiwa ukitumia `codesign -d --entitlements - /path/to/Target.app` na uangalie [Ruhusa za kusaini msimbo za macOS](../macos-security-and-privilege-escalation/macos-security-protections/macos-dangerous-entitlements.md) kwa ukaguzi unaohusiana.<sup>[[7]](#references)</sup>

Kwanza omba **sifa pekee** za aina moja ya kipengee. `kSecAttrSynchronizableAny` hujumuisha matokeo yanayolingana ya ndani na yanayosawazishwa kupitia iCloud; kuiacha hakujumuishi vipengee vinavyosawazishwa.<sup>[[8]](#references)</sup> `kSecUseAuthenticationUISkip` huepusha kiolesura cha uthibitishaji wakati wa kuorodhesha kwa upana, kwa gharama ya kuruka matokeo yanayolindwa.<sup>[[9]](#references)</sup> Rudia kwa kutumia `kSecClassInternetPassword` ikihitajika.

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

Kwa usomaji unaoruhusiwa wa siri, tengeneza ulizaji **mpya** na finyu kwa kipengee kilichochaguliwa (kwa mfano, aina, huduma na akaunti), weka `kSecReturnData: true` na `kSecMatchLimit: kSecMatchLimitOne`, na tarajia uthibitishaji mahususi wa kipengee au hitilafu. **Usi** unganishe `kSecReturnData` na `kSecMatchLimitAll` kwa vipengee vya nenosiri.<sup>[[10]](#references)</sup> Matokeo ya `errSecItemNotFound` yanaweza pia kutokana na hifadhi isiyo sahihi, kichujio cha usawazishaji, au kukosekana kwa ruhusa ya kikundi cha ufikiaji badala ya kutokuwepo kwa kitambulisho.<sup>[[5]](#references)[[7]](#references)[[8]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [#OBTS v5.0: "Kuvunja Kufuli kwa Kuchokonoa Keychain ya macOS" - Cody Thomas](https://www.youtube.com/watch?v=jKE1ZW33JpY)
- [2] [Apple Developer — kSecACLAuthorizationExportClear](https://developer.apple.com/documentation/security/ksecaclauthorizationexportclear)
- [3] [Kaspersky Securelist - Toleo jipya la programu ya wizi ya MacSync ya macOS linalenga wapenda sarafu-fiche na wasanidi programu](https://securelist.com/macsync-new-version/121383/)
- [4] [Nakala ya ukurasa wa mwongozo wa Apple security(1)](https://keith.github.io/xcode-man-pages/security.1.html)
- [5] [Apple TN3137 — Kuhusu API na utekelezaji wa keychain kwenye Mac](https://developer.apple.com/documentation/Technotes/tn3137-on-mac-keychains)
- [6] [Mijadala ya Wasanidi Programu wa Apple — SecItem: Misingi](https://developer.apple.com/forums/thread/724023)
- [7] [Mijadala ya Wasanidi Programu wa Apple — SecItem: Mitego na Mbinu Bora](https://developer.apple.com/forums/thread/724013)
- [8] [Apple Developer — kSecAttrSynchronizable](https://developer.apple.com/documentation/security/ksecattrsynchronizable)
- [9] [Apple Developer — Kufikia Vipengee vya Keychain kwa Face ID au Touch ID](https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id)
- [10] [Apple Developer — SecItemCopyMatching](https://developer.apple.com/documentation/security/secitemcopymatching%28_%3A_%3A%29)
{{#include ../../banners/hacktricks-training.md}}
