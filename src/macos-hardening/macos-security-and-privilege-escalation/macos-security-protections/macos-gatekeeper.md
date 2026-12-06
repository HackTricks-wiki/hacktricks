# <span class="translation-source-anchor" id="macos-gatekeeper--quarantine--xprotect"></span>macOS Gatekeeper / karantin / XProtect

{{#include ../../../banners/hacktricks-training.md}}


## Gatekeeper

**Gatekeeper** je bezbednosna funkcija razvijena za operativne sisteme Mac, čija je svrha da obezbedi da korisnici **pokreću samo pouzdan softver** na svojim sistemima. Ona funkcioniše tako što **proverava softver** koji korisnik preuzima i pokušava da otvori iz **izvora van App Store-a**, kao što su aplikacija, dodatak ili instalacioni paket.

Ključni mehanizam Gatekeeper-a je postupak **provere** . Proverava da li je preuzeti softver **potpisao priznati programer**, čime se potvrđuje njegova autentičnost. Pored toga, utvrđuje da li je softver **notarizovao Apple**, čime se potvrđuje da ne sadrži poznat zlonamerni sadržaj i da nije menjan nakon notarizacije.

Gatekeeper dodatno jača kontrolu korisnika i bezbednost tako što **traži od korisnika da odobre otvaranje** preuzetog softvera pri prvom pokretanju. Ova zaštita sprečava korisnike da slučajno pokrenu potencijalno štetan izvršni kod koji su možda zamenili za bezopasnu datoteku sa podacima.

### <span class="translation-source-anchor" id="application-signatures"></span>Potpisi aplikacija

Potpisi aplikacija, poznati i kao potpisi koda, ključni su deo Apple-ove bezbednosne infrastrukture. Koriste se za **proveru identiteta autora softvera** (programera) i za potvrdu da kod nije menjan od poslednjeg potpisivanja.

Evo kako to funkcioniše:

1. **Potpisivanje aplikacije:** Kada je programer spreman da distribuira svoju aplikaciju, **potpisuje aplikaciju privatnim ključem**. Ovaj privatni ključ povezan je sa **sertifikatom koji Apple izdaje programeru** kada se on učlani u Apple Developer Program. Postupak potpisivanja obuhvata kreiranje kriptografskog sažetka svih delova aplikacije i šifrovanje tog sažetka privatnim ključem programera.
2. **Distribucija aplikacije:** Potpisana aplikacija se zatim distribuira korisnicima zajedno sa sertifikatom programera, koji sadrži odgovarajući javni ključ.
3. **Provera aplikacije:** Kada korisnik preuzme aplikaciju i pokuša da je pokrene, operativni sistem Mac koristi javni ključ iz sertifikata programera da dešifruje sažetak. Zatim ponovo izračunava sažetak na osnovu trenutnog stanja aplikacije i upoređuje ga sa dešifrovanim sažetkom. Ako se podudaraju, to znači da **aplikacija nije izmenjena** otkad ju je programer potpisao, pa sistem dozvoljava njeno pokretanje.

Potpisi aplikacija su neizostavan deo Apple-ove tehnologije Gatekeeper. Kada korisnik pokuša da **otvori aplikaciju preuzetu sa interneta**, Gatekeeper proverava potpis aplikacije. Ako je potpisana sertifikatom koji je Apple izdao poznatom programeru i kod nije menjan, Gatekeeper dozvoljava pokretanje aplikacije. U suprotnom, blokira aplikaciju i obaveštava korisnika.

Od macOS Catalina, **Gatekeeper proverava i da li je Apple notarizovao aplikaciju** , čime se dodaje još jedan sloj bezbednosti. Tokom postupka notarizacije proverava se da li aplikacija ima poznate bezbednosne propuste ili zlonamerni kod; ako prođe te provere, Apple dodaje aplikaciji kartu koju Gatekeeper može da proveri.

#### <span class="translation-source-anchor" id="check-signatures"></span>Provera potpisa

Kada proveravate neki **uzorak malvera** , uvek treba da **proverite potpis** binarne datoteke, jer **programer** koji ju je potpisao možda već **ima veze** sa **malverom.**

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo
```

### <span class="translation-source-anchor" id="notarization"></span>Notarizacija

Appleov postupak notarizacije predstavlja dodatnu zaštitu koja štiti korisnike od potencijalno štetnog softvera. Obuhvata **slanje aplikacije na proveru od strane programera** službi **Apple Notary Service**, koju ne treba mešati sa App Review-om. Ova usluga je **automatizovani sistem** koji proverava poslati softver kako bi pronašao **zlonameran sadržaj** i moguće probleme sa potpisivanjem koda.

Ako softver **prođe** ovu proveru bez ikakvih nedoumica, Notary Service izdaje tiket za notarizaciju. Programer zatim mora da **priloži ovaj tiket svom softveru**, što je postupak poznat kao „heftanje“. Osim toga, tiket za notarizaciju objavljuje se i na internetu, gde mu Gatekeeper, Appleova bezbednosna tehnologija, može pristupiti.

Prilikom prvog instaliranja ili pokretanja softvera, postojanje tiketa za notarizaciju — bilo da je priložen izvršnoj datoteci ili se nalazi na internetu — **obaveštava Gatekeeper da je Apple notarizovao softver**. Zbog toga Gatekeeper u početnom dijalogu pri pokretanju prikazuje opisnu poruku koja navodi da je Apple proverio softver u potrazi za zlonamernim sadržajem. Ovaj postupak tako povećava poverenje korisnika u bezbednost softvera koji instaliraju ili pokreću na svojim sistemima.

### <span class="translation-source-anchor" id="spctl--syspolicyd"></span>spctl i syspolicyd

> [!CAUTION]
> Imajte na umu da od verzije Sequoia alat **`spctl`** više ne dozvoljava menjanje konfiguracije Gatekeepera.

**`spctl`** je CLI alat za prikazivanje i interakciju sa Gatekeeperom (putem XPC poruka sa demonom `syspolicyd`). Na primer, status **status** funkcije Gatekeeper može se proveriti pomoću:

```bash
# Check the status
spctl --status
```

> [!CAUTION]
> Imajte na umu da se provere potpisa pomoću GateKeepera obavljaju samo nad **datotekama koje imaju atribut Quarantine**, a ne nad svakom datotekom.

GateKeeper proverava da li se binarna datoteka može izvršiti u skladu sa **podešavanjima i potpisom** :

<figure><img src="../../../images/image (1150).png" alt=""><figcaption></figcaption></figure>

**`syspolicyd`** je glavni demon zadužen za sprovođenje pravila Gatekeepera. Održava bazu podataka koja se nalazi u `/var/db/SystemPolicy`, a kod koji podržava [bazu podataka možete pronaći ovde](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/policydb.cpp) i [SQL šablon ovde](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/syspolicy.sql). Imajte na umu da SIP ne ograničava pristup bazi podataka i da je ona upisiva za root korisnika; baza `/var/db/.SystemPolicy-default` koristi se kao rezervna kopija izvornika u slučaju da se druga baza ošteti.

Pored toga, paketi **`/var/db/gke.bundle`** i **`/var/db/gkopaque.bundle`** sadrže datoteke sa pravilima koja se unose u bazu podataka. Ovu bazu možete proveriti kao root korisnik pomoću:

```bash
# Open database
sqlite3 /var/db/SystemPolicy

# Get allowed rules
SELECT requirement,allow,disabled,label from authority where label != 'GKE' and disabled=0;
requirement|allow|disabled|label
anchor apple generic and certificate 1[subject.CN] = "Apple Software Update Certification Authority"|1|0|Apple Installer
anchor apple|1|0|Apple System
anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists|1|0|Mac App Store
anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and (certificate leaf[field.1.2.840.113635.100.6.1.14] or certificate leaf[field.1.2.840.113635.100.6.1.13]) and notarized|1|0|Notarized Developer ID
[...]
```

**`syspolicyd`** izlaže i XPC server sa različitim operacijama, kao što su `assess`, `update`, `record` i `cancel`, kojima se takođe može pristupiti pomoću API-ja **`Security.framework`'s `SecAssessment*`** , a **`spctl`** zapravo komunicira sa **`syspolicyd`** putem XPC-a.

Обратите пажњу да се прво правило завршава са „**App Store**“, а друго са „**Developer ID**“, као и да је на претходној слици била **омогућена опција за извршавање апликација из App Store-а и од идентификованих програмера**.\
Ако **измените** то подешавање на App Store, правила „**Notarized Developer ID“ ће нестати**.

Постоје и хиљаде правила **типа GKE** :

```bash
SELECT requirement,allow,disabled,label from authority where label = 'GKE' limit 5;
cdhash H"b40281d347dc574ae0850682f0fd1173aa2d0a39"|1|0|GKE
cdhash H"5fd63f5342ac0c7c0774ebcbecaf8787367c480f"|1|0|GKE
cdhash H"4317047eefac8125ce4d44cab0eb7b1dff29d19a"|1|0|GKE
cdhash H"0a71962e7a32f0c2b41ddb1fb8403f3420e1d861"|1|0|GKE
cdhash H"8d0d90ff23c3071211646c4c9c607cdb601cb18f"|1|0|GKE
```

Ово су хешеви који потичу од:

- `/var/db/SystemPolicyConfiguration/gke.bundle/Contents/Resources/gke.auth`
- `/var/db/gke.bundle/Contents/Resources/gk.db`
- `/var/db/gkopaque.bundle/Contents/Resources/gkopaque.db`

Или можете да излистајте претходне информације помоћу:

```bash
sudo spctl --list
```

Опције **`--master-disable`** и **`--global-disable`** команде **`spctl`** потпуно ће **онемогућити** ове провере потписа:

```bash
# Disable GateKeeper
spctl --global-disable
spctl --master-disable

# Enable it
spctl --global-enable
spctl --master-enable
```

Када је потпуно омогућена, појавиће се нова опција:

<figure><img src="../../../images/image (1151).png" alt=""><figcaption></figcaption></figure>

Могуће је **проверити да ли ће GateKeeper дозволити покретање апликације** помоћу:

```bash
spctl --assess -v /Applications/App.app
```

На macOS-у 14 и новијим верзијама, **`syspolicy_check`** је корисна провера вишег нивоа за пакет апликације пре дистрибуције. Она пружа корисније дијагностичке информације о поузданом извршавању него голи резултат команде `spctl`, мада Apple и даље препоручује тестирање стварног поступка преузимања, распакивања и првог покретања, јер се тако проверава и пренос атрибута карантина.<sup>[[14]](#references)</sup>

```bash
# Check the complete app bundle before distribution
syspolicy_check distribution /path/to/App.app

# Keep the lower-level assessment when comparing policy outcomes
spctl --assess --type execute -vv /path/to/App.app
```

Могуће је додати нова правила у GateKeeper која дозвољавају покретање одређених апликација помоћу:

```bash
# Check if allowed - nop
spctl --assess -v /Applications/App.app
/Applications/App.app: rejected
source=no usable signature

# Add a label and allow this label in GateKeeper
sudo spctl --add --label "whitelist" /Applications/App.app
sudo spctl --enable --label "whitelist"

# Check again - yep
spctl --assess -v /Applications/App.app
/Applications/App.app: accepted
```

Када је реч о **екстензијама језгра**, фасцикла `/var/db/SystemPolicyConfiguration` садржи датотеке са списковима kext-ова којима је дозвољено учитавање. Поред тога, `spctl` има право приступа `com.apple.private.iokit.nvram-csr`, јер може да додаје нове унапред одобрене екстензије језгра, које такође морају да се сачувају у NVRAM-у под кључем `kext-allowed-teams`.

#### <span class="translation-source-anchor" id="managing-gatekeeper-on-macos-15-sequoia-and-later"></span>Управљање Gatekeeper-ом у macOS-у 15 (Sequoia) и новијим верзијама

- Дугогодишња могућност заобилажења преко Finder-а помоћу команде **Ctrl+Open / десни клик → Open** је уклоњена; корисници морају изричито да дозволе покретање блокиране апликације у одељку **System Settings → Privacy & Security → Open Anyway** након првог дијалога о блокирању.<sup>[[4]](#references)</sup>
- Команде `spctl --master-disable/--global-disable` више се не прихватају као ненадгледане промене смерница. Операције које мењају базу правила или глобално стање процене су застареле, па користите `spctl` за процену, а спровођење подесите преко корисничког интерфејса или MDM-а.

Од macOS-а 15 Sequoia, крајњи корисници више не могу да мењају смернице Gatekeeper-а помоћу команде `spctl`. Управљање се врши преко System Settings-а или применом MDM профила за конфигурацију са корисним садржајем `com.apple.systempolicy.control`. Пример исечка профила који дозвољава App Store и идентификоване програмере (али не и „Anywhere“):

<details>
<summary>MDM профил за дозволу App Store-а и идентификованих програмера</summary>

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key>
      <string>com.apple.systempolicy.control</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
      <key>PayloadIdentifier</key>
      <string>com.example.gatekeeper</string>
      <key>EnableAssessment</key>
      <true/>
      <key>AllowIdentifiedDevelopers</key>
      <true/>
    </dict>
  </array>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadIdentifier</key>
  <string>com.example.profile.gatekeeper</string>
  <key>PayloadUUID</key>
  <string>00000000-0000-0000-0000-000000000000</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
  <key>PayloadDisplayName</key>
  <string>Gatekeeper</string>
</dict>
</plist>
```

</details>

### <span class="translation-source-anchor" id="quarantine-files"></span>Датотеке у карантину

Приликом **преузимања** апликације или датотеке, одређене macOS **апликације** , попут веб-прегледача или клијената е-поште, **додају проширени атрибут датотеке**, познат и као „**ознака карантина**“, преузетој датотеци. Овај атрибут служи као безбедносна мера којом се **означава датотека** као датотека из непоузданог извора (интернета), која може да представља ризик. Међутим, не додају све апликације овај атрибут; на пример, уобичајени BitTorrent клијенти обично заобилазе овај поступак.

**Присуство заставице карантина обавештава безбедносну функцију Gatekeeper у систему macOS када корисник покуша да покрене датотеку**.

Ако **заставица карантина није присутна** (као код датотека преузетих помоћу неких BitTorrent клијената), Gatekeeper **можда неће извршити провере**. Зато корисници треба да буду опрезни када отварају датотеке преузете из мање безбедних или непознатих извора.

> [!NOTE] > **Провера** **валидности** потписа кода је **процес који захтева много ресурса** и обухвата генерисање криптографских **хешева** кода и свих ресурса у пакету. Осим тога, провера валидности сертификата подразумева **проверу на мрежи** код Apple-ових сервера да би се утврдило да ли је сертификат опозван након издавања. Из тих разлога, **није практично обављати потпуну проверу потписа кода и овере код Apple-а сваки пут када се апликација покрене**.
>
> Зато се ове провере **обављају само при покретању апликација са атрибутом карантина.**

> [!WARNING]
> Овај атрибут мора да **постави апликација која креира или преузима** датотеку.
>
> Међутим, датотекама које креирају апликације у изолованом окружењу биће постављен овај атрибут. А апликације које не раде у изолованом окружењу могу саме да га поставе или да наведу кључ [**LSFileQuarantineEnabled**](https://developer.apple.com/documentation/bundleresources/information_property_list/lsfilequarantineenabled?language=objc) у датотеци **Info.plist** , чиме ће систем поставити проширени атрибут `com.apple.quarantine` на креиране датотеке,

Поред тога, све датотеке које креира процес који позива **`qtn_proc_apply_to_self`** стављају се у карантин. Или API **`qtn_file_apply_to_path`** додаје атрибут карантина наведеној путањи до датотеке.

Његов статус можете да **проверите и да га укључите или искључите** (потребна су права root корисника) помоћу:

```bash
spctl --status
assessments enabled

spctl --enable
spctl --disable
#You can also allow nee identifies to execute code using the binary "spctl"
```

Такође можете да **проверите да ли датотека има проширени атрибут карантина** помоћу:

```bash
xattr file.png
com.apple.macl
com.apple.quarantine
```

Проверите **вредност** **проширених** **атрибута** и сазнајте која је апликација уписала атрибут карантина помоћу:

```bash
xattr -l portada.png
com.apple.macl:
00000000  03 00 53 DA 55 1B AE 4C 4E 88 9D CA B7 5C 50 F3  |..S.U..LN.....P.|
00000010  16 94 03 00 27 63 64 97 98 FB 4F 02 84 F3 D0 DB  |....'cd...O.....|
00000020  89 53 C3 FC 03 00 27 63 64 97 98 FB 4F 02 84 F3  |.S....'cd...O...|
00000030  D0 DB 89 53 C3 FC 00 00 00 00 00 00 00 00 00 00  |...S............|
00000040  00 00 00 00 00 00 00 00                          |........|
00000048
com.apple.quarantine: 00C1;607842eb;Brave;F643CD5F-6071-46AB-83AB-390BA944DEC5
# 00c1 -- The user has been allowed to execute this file (QTN_FLAG_USER_APPROVED = 0x0040)
# 607842eb -- Timestamp
# Brave -- App
# F643CD5F-6071-46AB-83AB-390BA944DEC5 -- UID assigned to the file downloaded
```

Заправо, процес „може да постави заставице карантина на датотеке које креира“ (покушао сам да поставим заставицу USER_APPROVED на креирану датотеку, али није успело):

<details>

<summary>Изворни код за постављање заставица карантина</summary>

```c
#include <stdio.h>
#include <stdlib.h>

enum qtn_flags {
    QTN_FLAG_DOWNLOAD = 0x0001,
    QTN_FLAG_SANDBOX = 0x0002,
    QTN_FLAG_HARD = 0x0004,
    QTN_FLAG_USER_APPROVED = 0x0040,
};

#define qtn_proc_alloc _qtn_proc_alloc
#define qtn_proc_apply_to_self _qtn_proc_apply_to_self
#define qtn_proc_free _qtn_proc_free
#define qtn_proc_init _qtn_proc_init
#define qtn_proc_init_with_self _qtn_proc_init_with_self
#define qtn_proc_set_flags _qtn_proc_set_flags
#define qtn_file_alloc _qtn_file_alloc
#define qtn_file_init_with_path _qtn_file_init_with_path
#define qtn_file_free _qtn_file_free
#define qtn_file_apply_to_path _qtn_file_apply_to_path
#define qtn_file_set_flags _qtn_file_set_flags
#define qtn_file_get_flags _qtn_file_get_flags
#define qtn_proc_set_identifier _qtn_proc_set_identifier

typedef struct _qtn_proc *qtn_proc_t;
typedef struct _qtn_file *qtn_file_t;

int qtn_proc_apply_to_self(qtn_proc_t);
void qtn_proc_init(qtn_proc_t);
int qtn_proc_init_with_self(qtn_proc_t);
int qtn_proc_set_flags(qtn_proc_t, uint32_t flags);
qtn_proc_t qtn_proc_alloc();
void qtn_proc_free(qtn_proc_t);
qtn_file_t qtn_file_alloc(void);
void qtn_file_free(qtn_file_t qf);
int qtn_file_set_flags(qtn_file_t qf, uint32_t flags);
uint32_t qtn_file_get_flags(qtn_file_t qf);
int qtn_file_apply_to_path(qtn_file_t qf, const char *path);
int qtn_file_init_with_path(qtn_file_t qf, const char *path);
int qtn_proc_set_identifier(qtn_proc_t qp, const char* bundleid);

int main() {

  qtn_proc_t qp = qtn_proc_alloc();
  qtn_proc_set_identifier(qp, "xyz.hacktricks.qa");
  qtn_proc_set_flags(qp, QTN_FLAG_DOWNLOAD | QTN_FLAG_USER_APPROVED);
  qtn_proc_apply_to_self(qp);
  qtn_proc_free(qp);

  FILE *fp;
  fp = fopen("thisisquarantined.txt", "w+");
  fprintf(fp, "Hello Quarantine\n");
  fclose(fp);

  return 0;

}
```

</details>

А тај атрибут можете да **уклоните** помоћу:

```bash
xattr -d com.apple.quarantine portada.png
#You can also remove this attribute from every file with
find . -iname '*' -print0 | xargs -0 xattr -d com.apple.quarantine
```

А све датотеке у карантину пронађете помоћу:

```bash
find / -exec ls -ld {} \; 2>/dev/null | grep -E "[x\-]@ " | awk '{printf $9; printf "\n"}' | xargs -I {} xattr -lv {} | grep "com.apple.quarantine"
```

Информације о карантину чувају се и у централној бази података којом управља LaunchServices у **`~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2`** , што графичком интерфејсу омогућава да добије податке о пореклу датотеке. Поред тога, апликације које желе да сакрију порекло датотеке могу да препишу ове информације. Осим тога, ово се може урадити помоћу API-ја LaunchServices.

#### **libquarantine.dylib**

Ова библиотека извози неколико функција које омогућавају измену поља проширених атрибута.

API-ji `qtn_file_*` bave se pravilima karantina datoteka, a API-ji `qtn_proc_*` primenjuju se na procese (na datoteke koje proces kreira). Neizvezene funkcije `__qtn_syscall_quarantine*` primenjuju pravila i pozivaju `mac_syscall` sa argumentom „Quarantine“ na prvom mestu, čime se zahtevi prosleđuju ekstenziji `Quarantine.kext`.

#### **Quarantine.kext**

Ova ekstenzija kernela dostupna je samo kroz **keš kernela na sistemu**; međutim, _možete_ da preuzmete **Kernel Debug Kit sa** [**https://developer.apple.com/**](https://developer.apple.com/), koji sadrži verziju ekstenzije sa simbolima.

Ovaj Kext pomoću MACF-a presreće više poziva kako bi uhvatio sve događaje u životnom ciklusu datoteka: kreiranje, otvaranje, preimenovanje, pravljenje tvrdih veza... čak i `setxattr`, da bi sprečio postavljanje proširenog atributa `com.apple.quarantine`.

Koristi i nekoliko MIB-ova:

- `security.mac.qtn.sandbox_enforce`: Sprovodi karantin kroz Sandbox
- `security.mac.qtn.user_approved_exec`: Procesi u karantinu mogu da izvršavaju samo odobrene datoteke

#### <span class="translation-source-anchor" id="provenance-xattr-ventura-and-later"></span>Provenance xattr (Ventura i novije verzije)

macOS 13 Ventura uveo je poseban mehanizam za praćenje porekla koji se popunjava kada je prvi put dozvoljeno pokretanje aplikacije u karantinu.<sup>[[2]](#references)</sup> Kreiraju se dva artefakta:

- xattr `com.apple.provenance` u direktorijumu paketa `.app` (binarna vrednost fiksne veličine koja sadrži primarni ključ i zastavice).
- Red u tabeli `provenance_tracking` unutar baze podataka ExecPolicy, na putanji `/var/db/SystemPolicyConfiguration/ExecPolicy/`, koji čuva cdhash aplikacije i metapodatke.

Praktična primena:

```bash
# Inspect provenance xattr (if present)
xattr -p com.apple.provenance /Applications/Some.app | hexdump -C

# Observe Gatekeeper/provenance events in real time
log stream --style syslog --predicate 'process == "syspolicyd"'

# Retrieve historical Gatekeeper decisions for a specific bundle
log show --last 2d --style syslog --predicate 'process == "syspolicyd" && eventMessage CONTAINS[cd] "GK scan"'
```

### XProtect

XProtect je ugrađena **funkcija za zaštitu od zlonamernog softvera** u macOS-u. XProtect **proverava svaku aplikaciju prilikom prvog pokretanja ili izmene i upoređuje je sa svojom bazom** poznatog zlonamernog softvera i nebezbednih tipova datoteka. Kada preuzmete datoteku pomoću određenih aplikacija, kao što su Safari, Mail ili Messages, XProtect je automatski skenira. Ako se podudara sa nekim poznatim zlonamernim softverom iz baze, XProtect će **sprečiti pokretanje datoteke** i upozoriti vas na pretnju.

Apple **redovno ažurira** bazu podataka XProtect novim definicijama zlonamernog softvera, a ova ažuriranja se automatski preuzimaju i instaliraju na vaš Mac. Tako XProtect uvek raspolaže najnovijim informacijama o poznatim pretnjama.

Ipak, treba imati na umu da **XProtect nije potpuno opremljeno antivirusno rešenje**. Proverava samo određenu listu poznatih pretnji i ne obavlja skeniranje pri pristupu kao većina antivirusnih programa.

Informacije o najnovijem ažuriranju XProtect-a možete da dobijete pokretanjem:

```bash
system_profiler SPInstallHistoryDataType 2>/dev/null | grep -A 4 "XProtectPlistConfigData" | tail -n 5
```

XProtect se nalazi na lokaciji zaštićenoj SIP-om, **/Library/Apple/System/Library/CoreServices/XProtect.bundle** , a u paketu možete pronaći informacije koje XProtect koristi:

- **`XProtect.bundle/Contents/Resources/LegacyEntitlementAllowlist.plist`**: Omogućava kodu sa tim cdhash vrednostima da koristi zastarele privilegije.
- **`XProtect.bundle/Contents/Resources/XProtect.meta.plist`**: Spisak dodataka i ekstenzija kojima je zabranjeno učitavanje na osnovu BundleID-a i TeamID-a, ili kojima je određena minimalna verzija.
- **`XProtect.bundle/Contents/Resources/XProtect.yara`**: Yara pravila za otkrivanje zlonamernog softvera.
- **`XProtect.bundle/Contents/Resources/gk.db`**: SQLite3 база података са хешевима блокираних апликација и TeamID-овима.

Имајте у виду да постоји још једна апликација у **`/Library/Apple/System/Library/CoreServices/XProtect.app`** повезана са XProtect-ом, која није укључена у Gatekeeper процес.

> XProtect Remediator: У савременом macOS-у, Apple испоручује скенере на захтев (XProtect Remediator) који се периодично покрећу преко launchd-а да би открили и уклонили породице злонамерног софтвера. Ова скенирања можете да видите у обједињеним евиденцијама:
>
> ```bash
> log show --last 2h --predicate 'subsystem == "com.apple.XProtectFramework" || category CONTAINS "XProtect"' --style syslog
> ```

### <span class="translation-source-anchor" id="not-gatekeeper"></span>Није Gatekeeper

> [!CAUTION]
> Имајте у виду да се Gatekeeper **не извршава сваки пут** када покренете апликацију; само ће _**AppleMobileFileIntegrity**_ (AMFI) **проверити потписе извршног кода** када покренете апликацију коју је Gatekeeper већ покренуо и проверио.

Стога је раније било могуће покренути апликацију како би је Gatekeeper кеширао, а затим **изменити датотеке апликације које нису извршне** (као што су Electron asar или NIB датотеке); ако нису постојале друге заштите, апликација би се **покренула** са **злонамерним** додацима.

Међутим, то сада није могуће јер macOS **спречава измену датотека** унутар пакета апликација. Дакле, ако испробате напад [Dirty NIB](../macos-proces-abuse/macos-dirty-nib.md), видећете да више није могуће злоупотребити га јер након покретања апликације да би је Gatekeeper кеширао, нећете моћи да измените пакет. А ако, на пример, промените назив директоријума Contents у NotCon (као што је наведено у експлоиту), а затим покренете главни бинарни фајл апликације да би га Gatekeeper кеширао, то ће изазвати грешку и неће се покренути.

Za test otmice dylib biblioteke u preuzetoj aplikaciji koji zavisi od očuvanja relativnih putanja ka spoljnim resursima, pogledajte [simb olički link ka izvršnoj datoteci i App Translocation](../macos-proces-abuse/macos-library-injection/#symlinked-executable-and-app-translocation).

## <span class="translation-source-anchor" id="gatekeeper-bypasses"></span>Заобилажења Gatekeeper-а

Свако заобилажење Gatekeeper-а (успети да се корисник наведе да преузме нешто и покрене то иако би Gatekeeper то требало да спречи) сматра се рањивошћу у macOS-у. Ово су неки CVE-ови додељени техникама којима је у прошлости било могуће заобићи Gatekeeper:

### [CVE-2021-1810](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)

Утврђено је да датотеке са **путањама дужим од 886 знакова** не добијају проширени атрибут com.apple.quarantine ако се за распакивање користи **Archive Utility** . Ова ситуација ненамерно омогућава тим датотекама да **заобиђу безбедносне провере** Gatekeeper-а.<sup>[[5]](#references)</sup>

Погледајте [**изворни извештај**](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810) за више информација.<sup>[[5]](#references)</sup>

### [CVE-2021-30990](https://ronmasas.com/posts/bypass-macos-gatekeeper)

Када се апликација направи помоћу алатке **Automator**, информације о томе шта треба да покрене налазе се у датотеци `application.app/Contents/document.wflow`, а не у извршној датотеци. Извршна датотека је само генерички Automator бинарни фајл под називом **Automator Application Stub**.

Стога можете да учините да `application.app/Contents/MacOS/Automator\ Application\ Stub` **показује путем симболичке везе на други Automator Application Stub унутар система** , па ће извршити оно што се налази у датотеци `document.wflow` (вашу скрипту) **без покретања Gatekeeper-а** јер стварна извршна датотека нема quarantine xattr атрибут.<sup>[[6]](#references)</sup>

Пример очекиване локације: `/System/Library/CoreServices/Automator\ Application\ Stub.app/Contents/MacOS/Automator\ Application\ Stub`

Погледајте [**изворни извештај**](https://ronmasas.com/posts/bypass-macos-gatekeeper) за више информација.<sup>[[6]](#references)</sup>

### [CVE-2022-22616](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)

У овом заобилажењу, zip датотека је направљена тако да се апликација компримује почевши од `application.app/Contents` уместо од `application.app`. Стога је **quarantine атрибут** примењен на све **датотеке из `application.app/Contents`** , али **не и на `application.app`**, коју је Gatekeeper проверавао, па је Gatekeeper заобиђен јер `application.app`, када је покренут, **није имао quarantine атрибут.**<sup>[[7]](#references)</sup>

```bash
zip -r test.app/Contents test.zip
```

Погледајте [**оригинални извештај**](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/) за више информација.<sup>[[7]](#references)</sup>

### [CVE-2022-32910](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-32910)

Иако се компоненте разликују, искоришћавање ове рањивости је веома слично претходном. У овом случају ћемо направити Apple архиву од **`application.app/Contents`** , тако да **`application.app` неће добити атрибут карантина** када је распакује **Archive Utility**.<sup>[[8]](#references)</sup>

```bash
aa archive -d test.app/Contents -o test.app.aar
```

Погледајте [**оригинални извештај**](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/) за више информација.<sup>[[8]](#references)</sup>

### [CVE-2022-42821](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)

ACL **`writeextattr`** може да се користи да би се спречило уписивање атрибута у датотеку:

```bash
touch /tmp/no-attr
chmod +a "everyone deny writeextattr" /tmp/no-attr
xattr -w attrname vale /tmp/no-attr
xattr: [Errno 13] Permission denied: '/tmp/no-attr'
```

За механизам `com.apple.acl.text`/AppleDouble и потпуно репродуковање помоћне датотеке погледајте [Репродуковање заобилажења карантина помоћу AppleDouble ACL-а](macos-fs-tricks/macos-appledouble-acl-quarantine-bypass.md). Варијанта за ZIP датотеке апликација која заобилази Gatekeeper користи следећи низ радњи:

```bash
chmod +a "everyone deny write,writeattr,writeextattr" /tmp/test
ditto -c -k test test.zip
python3 -m http.server
# Download the zip from the browser and decompress it, the file should be without a quarantine xattr
```

Погледајте [**оригинални извештај**](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/) за више информација.<sup>[[9]](#references)</sup>

Имајте у виду да се ово могло искористити и помоћу AppleArchives:

```bash
mkdir app
touch app/test
chmod +a "everyone deny write,writeattr,writeextattr" app/test
aa archive -d app -o test.aar
```

### [CVE-2023-27943](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)

Откривено је да **Google Chrome није постављао атрибут карантина** преузетим датотекама због неких унутрашњих проблема у macOS-у.<sup>[[10]](#references)</sup>

### [CVE-2023-27951](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)

AppleDouble чува атрибуте датотеке у засебној датотеци чије име почиње са `._`; то олакшава копирање атрибута датотека **између рачунара са macOS-ом**. Међутим, после распакивања AppleDouble датотеке, датотеци чије име почиње са `._` **није додељен атрибут карантина**.<sup>[[11]](#references)</sup>

```bash
mkdir test
echo a > test/a
echo b > test/b
echo ._a > test/._a
aa archive -d test/ -o test.aar

# If you download and decompress the resulting test.aar, test/._a won't have a quarantine attribute
```

Могућност да се направи датотека којој неће бити постављен атрибут карантина, било је **могуће заобићи Gatekeeper.** Трик је био у томе да се **направи DMG датотека апликације** помоћу AppleDouble конвенције за именовање (да почиње са `._`) и да се направи **видљива датотека као симболичка веза до ове скривене** датотеке без атрибута карантина.\
Када се **DMG датотека покрене**, пошто нема атрибут карантина, она ће **заобићи Gatekeeper**.

```bash
# Create an app bundle with the backdoor an call it app.app

echo "[+] creating disk image with app"
hdiutil create -srcfolder app.app app.dmg

echo "[+] creating directory and files"
mkdir
mkdir -p s/app
cp app.dmg s/app/._app.dmg
ln -s ._app.dmg s/app/app.dmg

echo "[+] compressing files"
aa archive -d s/ -o app.aar
```

### [CVE-2023-41067]

Apple је у macOS Sonoma 14.0 исправио логичку грешку у LaunchServices-у побољшавши провере. У јавном безбедносном обавештењу се само наводи да је апликација могла да заобиђе Gatekeeper, па из самог CVE записа немојте закључивати о одређеном формату носиоца или ланцу експлоатације.<sup>[[13]](#references)</sup>

### [CVE-2024-27853]

Заобилажење Gatekeeper-а у macOS-у 14.4 (објављеном у марту 2024), настало услед начина на који `libarchive` обрађује злонамерне ZIP датотеке, омогућило је апликацијама да избегну проверу. Ажурирајте систем на верзију 14.4 или новију, у којој је Apple отклонио проблем.<sup>[[1]](#references)</sup>

### [CVE-2024-44128](https://support.apple.com/en-us/121234)

Уграђени **ток рада брзе радње Automator-а** у преузетој апликацији могао је да се покрене без Gatekeeper-ове провере, јер су токови рада третирани као подаци, а Automator помоћни процес их је извршавао ван уобичајеног тока приказивања упита за нотаризацију. Зато је прилагођена датотека `.app` која садржи брзу радњу за покретање скрипте љуске (нпр. унутар `Contents/PlugIns/*.workflow/Contents/document.wflow`) могла да се изврши одмах при покретању. Apple je dodao dodatni dijalog za saglasnost i ispravio putanju procene u Ventura **13.7**, Sonoma **14.7** i Sequoia **15**.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quarantine-propagation-failures-at-extraction-and-copy-boundaries"></span>Neuspešno prenošenje karantinskog atributa pri raspakivanju i kopiranju

Studija iz 2024. godine utvrdila je propuste u prenošenju atributa u testiranim verzijama programa iZip (ZIP/TAR/7Z), Archiver (ARCHIVER/ZIP/TAR/7Z), BetterZip (ZIP/TAR/7Z), WinRAR (ZIP/TAR/7Z) i 7z Utility (DMG/ZIP/7Z); takođe je primećeno da se atribut gubio pri kopiranju sa host sistema na virtuelnu mašinu pomoću VMware Tools. Nekoliko proizvođača je nakon toga najavilo ispravke, pa ove nazive posmatrajte kao smernice za **ponovno testiranje za određene verzije**, a ne kao trajni spisak ranjivog softvera. Isti problem granice poverenja važi i za izvorne Unix tokove rada: `curl`/`scp` ne dodaju karantinski atribut, a komandni alati `tar`/`unzip` ga ne nasleđuju automatski iz arhive-nosača.<sup>[[15]](#references)</sup>

Pri ofanzivnom testiranju uporedite arhivu-nosač i konačnu aplikaciju nakon **svakog** prelaza kroz pregledač, klijent za e-poštu, arhivu, sliku diska, sinhronizaciju sa oblakom, deljenu fasciklu ili kopiranje u virtuelnu mašinu. Izričito odbijanje pomoću komande `spctl` ne popravlja nedostajući prošireni atribut: bez karantinskog atributa uobičajena Gatekeeper provera pri prvom otvaranju možda uopšte neće biti zatražena.<sup>[[15]](#references)</sup>

```bash
# 1. Confirm the browser-downloaded carrier is quarantined
xattr -p com.apple.quarantine ./payload.zip

# 2. Extract/copy it through the application under test, then inspect the result
xattr -p com.apple.quarantine ./out/Payload.app || echo "QUARANTINE LOST"
spctl --assess --type execute -vv ./out/Payload.app

# 3. Enumerate every app bundle whose top-level directory lost the marker
find ./out -type d -name '*.app' -prune -exec sh -c \
  'for app do xattr -p com.apple.quarantine "$app" >/dev/null 2>&1 || echo "$app"; done' sh {} +
```

### <span class="translation-source-anchor" id="uchg-from-this-talk"></span>uchg (iz ovog [predavanja](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf))

- Napravite direktorijum koji sadrži aplikaciju.
- Dodajte atribut uchg aplikaciji.
- Komprimujte aplikaciju u datoteku tar.gz.
- Pošaljite datoteku tar.gz žrtvi.
- Žrtva otvara datoteku tar.gz i pokreće aplikaciju.
- Gatekeeper ne proverava aplikaciju.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="prevent-quarantine-xattr"></span>Sprečavanje dodavanja karantinskog proširenog atributa

Ako se karantinski prošireni atribut ne doda u paket „.app“, prilikom njegovog pokretanja **Gatekeeper se neće aktivirati**.

Pogledajte [Trikovi sa macOS sistemom datoteka](macos-fs-tricks/README.md#avoid-quarantine-xattrs-tricks) za primitive zasnovane na sistemu datoteka, zastavicama, ACL-ovima i AppleDouble-u, koje mogu sprečiti ili ukloniti proširene atribute.





## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Bezbednost Apple platformi: O bezbednosnom sadržaju sistema macOS Sonoma 14.4 (uključuje CVE-2024-27853)](https://support.apple.com/en-us/HT214084)
- [2] [Eclectic Light: Kako macOS sada prati poreklo aplikacija](https://eclecticlight.co/2023/05/10/how-macos-now-tracks-the-provenance-of-apps/)
- [3] [Apple: O bezbednosnom sadržaju sistema macOS Sonoma 14.7 / Ventura 13.7 (CVE-2024-44128)](https://support.apple.com/en-us/121234)
- [4] [MacRumors: macOS 15 Sequoia uklanja zaobilaženje Gatekeeper-a pomoću opcije „Otvori“ u meniju Control-klik](https://www.macrumors.com/2024/08/06/macos-sequoia-gatekeeper-security-change/)
- [5] [WithSecure Labs: Otkriće ranjivosti CVE-2021-1810](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)
- [6] [CVE-2021-30990: Zaobilaženje macOS Gatekeeper-a](https://ronmasas.com/posts/bypass-macos-gatekeeper)
- [7] [Jamf Threat Labs otkriva ranjivost u Safariju koja omogućava zaobilaženje Gatekeeper-a](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)
- [8] [Jamf Threat Labs otkriva ranjivost macOS uslužnog programa Archive Utility koja omogućava zaobilaženje Gatekeeper-a (CVE-2022-32910)](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/)
- [9] [Ahilova peta Gatekeeper-a: otkrivanje ranjivosti u macOS-u](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)
- [10] [F-Secure: otkrivanje zaobilaženja Gatekeeper-a (CVE-2023-27943)](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)
- [11] [Pronalaženje i prijavljivanje eksploita za zaobilaženje Gatekeeper-a uz pomoć aplikacije Mac Monitor](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)
- [12] [CODE BLUE 2023: Zaobilaženje bezbednosnih mehanizama i mehanizama privatnosti macOS-a — od Gatekeeper-a do System Integrity Protection-a (Koh Nakagawa)](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf)
- [13] [Apple: O bezbednosnom sadržaju macOS Sonoma 14 (CVE-2023-41067)](https://support.apple.com/en-us/HT213940)
- [14] [Apple Developer Forums: Testiranje proizvoda sa overenom beleškom](https://developer.apple.com/forums/thread/130560)
- [15] [Unit 42: Zaobilaženje Gatekeeper-a — otkrivanje slabosti u bezbednosnom mehanizmu macOS-a](https://unit42.paloaltonetworks.com/gatekeeper-bypass-macos/)
{{#include ../../../banners/hacktricks-training.md}}
