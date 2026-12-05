# <span class="translation-source-anchor" id="macos-keychain"></span>macOS привезак за кључеве

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-keychains"></span>Главни привесци за кључеве

- **Кориснички привезак за кључеве** (`~/Library/Keychains/login.keychain-db`), који се користи за чување **акредитива специфичних за корисника** , као што су лозинке апликација, интернет лозинке, сертификати које је генерисао корисник, мрежне лозинке и јавни/приватни кључеви које је генерисао корисник.
- **Системски привезак за кључеве** (`/Library/Keychains/System.keychain`), у којем се чувају **акредитиви на нивоу система** , као што су Wi-Fi лозинке, системски коренски сертификати, системски приватни кључеви и лозинке системских апликација.<sup>[[1]](#references)</sup>
  - У `/System/Library/Keychains/*` могу се пронаћи и друге компоненте, као што су сертификати.
- Привезак за кључеве **заштите података по кориснику** у Keychain Access-у се приказује као **Локалне ставке** или **iCloud** . Одвојен је од `login.keychain-db` и садржи и ставке доступне само локално и ставке које се могу синхронизовати; `security` је првенствено алат за привеске за кључеве засноване на датотекама, па кратак резултат команде `dump-keychain` не искључује постојање акредитива овде.<sup>[[5]](#references)</sup>
- У систему **iOS** постоји само један **привезак за кључеве** , који се налази у `/private/var/Keychains/`. Ова фасцикла садржи и базе података за `TrustStore`, ауторитете сертификата (`caissuercache`) и OSCP уносе (`ocspache`).
  - Апликације имају приступ само својој приватној области у привеску за кључеве, на основу идентификатора апликације.

### <span class="translation-source-anchor" id="password-keychain-access"></span>Приступ привеску лозинки

Копирани привезак за кључеве **заснован на датотеци** није у отвореном тексту. За офлајн дешифровање његових заштићених ставки потребна је лозинка привеска за кључеве или одговарајући кључни материјал; [**Chainbreaker**](https://github.com/n0fate/chainbreaker) подржава овај формат.<sup>[[1]](#references)</sup> Ово се разликује од читања уживо у откључаној корисничкој сесији, где контроле приступа ставкама могу да дозволе читање или да прикажу захтев за потврду, а да притом не траже поново лозинку за пријаву. Привезак за кључеве заштите података користи другачији модел заштите и група приступа.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="keychain-entries-protections"></span>Заштита уноса привеска за кључеве

### <span class="translation-source-anchor" id="file-based-keychain-acls"></span>ACL-ови привеска за кључеве заснованог на датотеци

Правила ACL-а `SecAccess` и листе партиција наведена у наставку описују привеске за кључеве **засноване на датотекама** . Ставке привеска за кључеве заштите података уместо тога користе групе приступа засноване на потписивању кода и опционе услове `SecAccessControl`; немојте на основу исписа ACL-а за привезак заснован на датотеци закључивати о њиховој доступности.<sup>[[5]](#references)</sup>

Сваком ставком у привеску за кључеве заснованом на датотеци управљају **листе контроле приступа (ACL-ови)** , које одређују ко може да обавља различите радње над ставком, укључујући:<sup>[[1]](#references)[[2]](#references)</sup>

- **`kSecACLAuthorizationExportClear`**: Омогућава носиоцу да добије тајну у отвореном тексту.
- **`kSecACLAuthorizationExportWrapped`**: Омогућава носиоцу да добије тајну шифровану другом датом лозинком.
- **`kSecACLAuthorizationAny`**: Омогућава носиоцу да обави било коју радњу.

ACL-ови су додатно праћени **листом поузданих апликација** које могу да обављају ове радње без приказивања захтева за потврду. То може бити:<sup>[[1]](#references)</sup>

- **N`il`** (није потребно одобрење, **сви су поуздани**)
- **Празна** листа (**нико** није поуздан)
- **Lista** konkretnih **aplikacija**.

Takođe, unos može da sadrži ključ **`kSecACLAuthorizationPartitionID`,** koji se koristi za identifikaciju vrednosti **teamid, apple** i **cdhash.**<sup>[[1]](#references)[[2]](#references)</sup>

- Ako je naveden **teamid** , aplikacija mora da ima **isti teamid** da bi **pristupila vrednosti unosa** **bez** **upita**.
- Ako je navedeno **apple** , aplikaciju mora da **potpiše** **Apple**.
- Ako je naveden **cdhash** , **aplikacija** mora da ima konkretan **cdhash**.

### <span class="translation-source-anchor" id="creating-a-file-based-keychain-entry"></span>Kreiranje unosa u privesku zasnovanog na datoteci

Kada se pomoću aplikacije **`Keychain Access.app`** kreira **novi** **unos** , primenjuju se sledeća pravila:<sup>[[1]](#references)</sup>

- Sve aplikacije mogu da šifruju.
- **Nijedna aplikacija** ne može da izveze/dešifruje (bez upita korisniku).
- Sve aplikacije mogu da vide proveru integriteta.
- Nijedna aplikacija ne može da menja ACL-ove.
- Vrednost **partitionID** postavljena je na **`apple`**.

Kada **aplikacija kreira unos u privesku**, pravila su malo drugačija:<sup>[[1]](#references)</sup>

- Sve aplikacije mogu da šifruju.
- Samo **aplikacija koja je kreirala unos** (ili bilo koja druga izričito dodata aplikacija) može da izveze/dešifruje (bez upita korisniku).
- Sve aplikacije mogu da vide proveru integriteta.
- Nijedna aplikacija ne može da menja ACL-ove.
- Vrednost **partitionID** postavljena je na **`teamid:[teamID here]`**.

## <span class="translation-source-anchor" id="accessing-the-keychain"></span>Pristup privesku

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

Komanda `-S` postavlja listu particija stavke, dok `-k` prosleđuje trenutnu lozinku priveska potrebnu za tu izmenu; zastavica za prosleđivanje lozinke je zastarela.<sup>[[4]](#references)</sup> Uspešno ažuriranje ne garantuje da će kasnije čitanje proći bez upita: jedan uočeni, onemogućeni prototip ipak je prikazao upit za potvrdu kada je stavku upitao preko `Security.framework`. Podudaran ID particije samo je jedan deo ACL provera i provera pouzdanih aplikacija opisanih iznad, zato proverite stvarni put čitanja.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="apis"></span>API-ји

> [!TIP]
> Alatkom [**LockSmith**](https://github.com/its-a-feature/LockSmith) moguće je **izlistati i izvući tajne iz priveska** tako da se **ne pokrene upit**
>
> Ostale API krajnje tačke mogu se pronaći u izvornom kodu [**SecKeyChain.h**](https://opensource.apple.com/source/libsecurity_keychain/libsecurity_keychain-55017/lib/SecKeychain.h.auto.html).

Наведите и преузмите **информације** о сваком уносу у привеску кључева помоћу **Security Framework-а** или можете погледати и Apple-ов алат командне линије отвореног кода [**security**](https://opensource.apple.com/source/Security/Security-59306.61.1/SecurityTool/macOS/security.c.auto.html). Неки примери API-ја:<sup>[[1]](#references)</sup>

- API **`SecItemCopyMatching`** pruža informacije o svakom unosu, a postoje i atributi koje možete podesiti pri njegovom korišćenju:
  - **`kSecReturnData`**: Ako je vrednost true, pokušaće da dešifruje podatke (postavite na false da biste izbegli moguće iskačuće prozore).
  - **`kSecReturnRef`**: Dobijanje reference na objekat za ključ, sertifikat ili identitet; stavke sa lozinkom nemaju ovaj prikaz objekta. Upotrebite `kSecReturnPersistentRef` da biste identifikovali lozinku za kasniji, ciljano usmeren upit.<sup>[[6]](#references)</sup>
  - **`kSecReturnAttributes`**: Dobijanje metapodataka o unosima
  - **`kSecMatchLimit`**: Broj rezultata koje treba vratiti
  - **`kSecClass`**: Vrsta unosa u privezak ključeva

Preuzmite **ACL-ove** za svaki unos:<sup>[[1]](#references)</sup>

- Pomoću API-ja **`SecAccessCopyACLList`** možete dobiti **ACL za stavku priveska ključeva**. Vraća listu ACL-ova (kao što su `kSecACLAuthorizationExportClear` i ostali prethodno pomenuti), gde svaki unos sadrži:<sup>[[1]](#references)[[2]](#references)</sup>
  - Opis
  - **Lista pouzdanih aplikacija**. To može biti:
    - Aplikacija: /Applications/Slack.app
    - Binarna datoteka: /usr/libexec/airportd
    - Grupa: group://AirPort

Izvezite podatke:<sup>[[1]](#references)</sup>

- API **`SecKeychainItemCopyContent`** preuzima tekst u otvorenom obliku
- API **`SecItemExport`** izvozi ključeve i sertifikate, ali će možda biti potrebno da postavite lozinke kako bi se sadržaj izvezao šifrovan

A ovo su **zahtevi** za **izvoz tajne bez upita**:<sup>[[1]](#references)</sup>

- Ako je navedena najmanje **1 pouzdana aplikacija** :
  - Potrebna su odgovarajuća **ovlašćenja** (**`Nil`**, ili morate biti **deo** liste dozvoljenih aplikacija u ovlašćenju za pristup poverljivim informacijama)
  - Potpis koda mora da odgovara vrednosti **PartitionID**
  - Potpis koda mora odgovarati potpisu jedne **pouzdane aplikacije** (ili morate biti član odgovarajuće grupe KeychainAccessGroup)
- Ako su **sve aplikacije pouzdane**:
  - Potrebna su odgovarajuća **ovlašćenja**
  - Potpis koda mora da odgovara vrednosti **PartitionID**
    - Ako nema **PartitionID**, onda ovo nije potrebno

> [!CAUTION]
> Dakle, ako je **navedena 1 aplikacija**, potrebno je da **ubacite kod u tu aplikaciju**.
>
> Ako je u **partitionID** navedeno **apple** , možete mu pristupiti pomoću **`osascript`** , pa tako svemu što veruje svim aplikacijama čiji partitionID sadrži apple. Za to se može koristiti i **`Python`** .

### <span class="translation-source-anchor" id="two-additional-attributes"></span>Dva dodatna atributa

- **Nevidljivo**: Ovo je logička zastavica za **skrivanje** unosa iz aplikacije za **UI** Keychain<sup>[[1]](#references)</sup>
- **Opšte**: Služi za čuvanje **metapodataka** (dakle, NIJE ŠIFROVANO)<sup>[[1]](#references)</sup>
  - Microsoft je čuvao sve tokene za osvežavanje u običnom tekstu, za pristup osetljivoj krajnjoj tački.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="data-protection-keychain-enumerate-then-query-one-item"></span>Privezak ključeva za zaštitu podataka: nabrojati, pa postaviti upit za jednu stavku

Pokrenite `SecItemCopyMatching` iz **potpisane aplikacije u kontekstu prijave ciljnog korisnika** pomoću `kSecUseDataProtectionKeychain: true`; nemojte pretpostaviti da su `security dump-keychain` ili podrazumevani SecItem upit pretražili ovo skladište. Pozivalac vidi samo grupe pristupa za koje ima ovlašćenje.<sup>[[5]](#references)</sup>

Ako se testni kod izvršava unutar drugog procesa, njegov pristup privešku ključeva za zaštitu podataka zavisi od prava izvršne datoteke tog procesa. Pregledajte stvarna potpisana prava pomoću `codesign -d --entitlements - /path/to/Target.app` i pogledajte [prava za potpisivanje koda u macOS-u](../macos-security-and-privilege-escalation/macos-security-protections/macos-dangerous-entitlements.md) za povezane provere.<sup>[[7]](#references)</sup>

Najpre zatražite **samo atribute** za jednu klasu stavki. `kSecAttrSynchronizableAny` obuhvata podudaranja iz lokalnog skladišta i ona koja se sinhronizuju putem iCloud-a; ako ga izostavite, sinhronizovane stavke neće biti obuhvaćene.<sup>[[8]](#references)</sup> `kSecUseAuthenticationUISkip` sprečava prikaz korisničkog interfejsa za autentifikaciju tokom širokog nabrajanja, ali se time preskaču zaštićena podudaranja.<sup>[[9]](#references)</sup> Po potrebi ponovite postupak sa `kSecClassInternetPassword`.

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

Za dozvoljeno čitanje tajne napravite **nov**, usko definisan upit za izabranu stavku (na primer, klasa, usluga i nalog), postavite `kSecReturnData: true` i `kSecMatchLimit: kSecMatchLimitOne`, i očekujte autentifikaciju specifičnu za stavku ili grešku. **Nemojte** kombinovati `kSecReturnData` sa `kSecMatchLimitAll` za stavke sa lozinkama.<sup>[[10]](#references)</sup> Rezultat `errSecItemNotFound` može takođe ukazivati na pogrešno skladište, filter sinhronizacije, ili nedostajuće pravo za grupu pristupa, a ne na nepostojeći akreditiv.<sup>[[5]](#references)[[7]](#references)[[8]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [#OBTS v5.0: „Obijanje macOS priveska ključeva“ — Cody Thomas](https://www.youtube.com/watch?v=jKE1ZW33JpY)
- [2] [Apple Developer — kSecACLAuthorizationExportClear](https://developer.apple.com/documentation/security/ksecaclauthorizationexportclear)
- [3] [Kaspersky Securelist — Nova verzija kradljivca podataka MacSync za macOS cilja ljubitelje kriptovaluta i programere](https://securelist.com/macsync-new-version/121383/)
- [4] [Ogledalo Apple security(1) stranice priručnika](https://keith.github.io/xcode-man-pages/security.1.html)
- [5] [Apple TN3137 — O API-jima i implementacijama Mac ključeva](https://developer.apple.com/documentation/Technotes/tn3137-on-mac-keychains)
- [6] [Apple Developer Forums — Osnove za SecItem](https://developer.apple.com/forums/thread/724023)
- [7] [Apple Developer Forums — SecItem: zamke i najbolje prakse](https://developer.apple.com/forums/thread/724013)
- [8] [Apple Developer — kSecAttrSynchronizable](https://developer.apple.com/documentation/security/ksecattrsynchronizable)
- [9] [Apple Developer — Pristup stavkama u ključanici pomoću Face ID-a ili Touch ID-a](https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id)
- [10] [Apple Developer — SecItemCopyMatching](https://developer.apple.com/documentation/security/secitemcopymatching%28_%3A_%3A%29)
{{#include ../../banners/hacktricks-training.md}}
