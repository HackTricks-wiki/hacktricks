# <span class="translation-source-anchor" id="macos---amfi---applemobilefileintegrity"></span>macOS - AMFI - Integritet datoteka kompanije Apple

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="applemobilefileintegritykext-and-amfid"></span>AppleMobileFileIntegrity.kext и amfid

Фокусира се на спровођење интегритета кода који се извршава на систему и обезбеђује логику за проверу потписа кода у XNU-у. Такође може да проверава права приступа и обавља друге осетљиве задатке, као што су омогућавање отклањања грешака или прибављање портова задатака.

Поред тога, за неке операције, kext преферира да контактира демон у корисничком простору `/usr/libexec/amfid`. Овај однос поверења је злоупотребљен у неколико jailbreak-ова.

У новијим верзијама macOS-а, AMFI више није згодно доступан као самостални kext на диску, па реверзно инжењерство обично подразумева рад са **kernelcache-ом** или **KDK-ом** , уместо прегледања директоријума `/System/Library/Extensions`.

AMFI користи смернице **MACF-а** и региструје своје пресретаче чим се покрене. Спречавање његовог учитавања или његово уклањање такође може да изазове панику језгра. Међутим, постоје аргументи за покретање који омогућавају ослабљивање AMFI-ја:

- `amfi_unrestricted_task_for_pid`: Омогућава позивање функције task_for_pid без потребних права приступа
- `amfi_allow_any_signature`: Омогућава било који потпис кода
- `cs_enforcement_disable`: Аргумент за цео систем који се користи за онемогућавање примене потписивања кода
- `amfi_prevent_old_entitled_platform_binaries`: Поништава важење права приступа платформских бинарних датотека
- `amfi_get_out_of_my_way`: Потпуно онемогућава amfi

Ево неких MACF смерница које региструје:<sup>[[1]](#references)</sup>

- **`cred_check_label_update_execve:`** Ажурирање ознаке ће бити извршено, а функција ће вратити 1
- **`cred_label_associate`**: Ажурира AMFI-јев слот за mac ознаку датом ознаком
- **`cred_label_destroy`**: Уклања AMFI-јев слот за mac ознаку
- **`cred_label_init`**: Поставља 0 у AMFI-јев слот за mac ознаку
- **`cred_label_update_execve`:** Проверава права приступа процеса да би утврдила да ли му треба дозволити да мења ознаке.
- **`file_check_mmap`:** Проверава да ли mmap прибавља меморију и поставља је као извршиву. У том случају проверава да ли је потребна провера библиотеке и, ако јесте, позива функцију за проверу библиотеке.
- **`file_check_library_validation`**: Позива функцију за проверу библиотеке, која, између осталог, проверава да ли платформска бинарна датотека учитава другу платформску бинарну датотеку или да ли процес и новоучитана датотека имају исти TeamID. Одређена права приступа такође омогућавају учитавање било које библиотеке.
- **`policy_initbsd`**: Поставља поуздане NVRAM кључеве
- **`policy_syscall`**: Проверава DYLD смернице, на пример да ли бинарна датотека има неограничене сегменте и да ли треба дозволити променљиве окружења... Позива се и при покретању процеса преко функције `amfi_check_dyld_policy_self()`.
- **`proc_check_inherit_ipc_ports`**: Проверава да ли други процеси треба да задрже SEND права над портом задатка процеса када тај процес изврши нову бинарну датотеку. Дозвољене су платформске бинарне датотеке, као и оне са правом приступа `get-task-allow`, са правом приступа `task_for_pid-allow` и бинарне датотеке са истим TeamID-ом.
- **`proc_check_expose_task`**: Спроводи примену права приступа
- **`amfi_exc_action_check_exception_send`**: Poruka o izuzetku se šalje programu za otklanjanje grešaka
- **`amfi_exc_action_label_associate & amfi_exc_action_label_copy/populate & amfi_exc_action_label_destroy & amfi_exc_action_label_init & amfi_exc_action_label_update`**: Životni ciklus oznake tokom obrade izuzetka (otklanjanje grešaka)
- **`proc_check_get_task`**: Proverava ovlašćenja kao što je `get-task-allow`, koje omogućava drugim procesima da dobiju port zadatka, i `task_for_pid-allow`, koje procesu omogućava da dobije portove zadataka drugih procesa. Ako nema nijednog od njih, poziva `amfid permitunrestricteddebugging` da proveri da li je to dozvoljeno.
- **`proc_check_mprotect`**: Odbija zahtev ako se `mprotect` pozove sa zastavicom `VM_PROT_TRUSTED`, koja označava da se oblast mora tretirati kao da ima važeći potpis koda.
- **`vnode_check_exec`**: Poziva se kada se izvršne datoteke učitavaju u memoriju i postavlja `cs_hard | cs_kill`, čime se proces gasi ako bilo koja stranica postane nevažeća<sup>[[2]](#references)</sup>
- **`vnode_check_getextattr`**: macOS: Proverava `com.apple.root.installed` i `isVnodeQuarantined()`
- **`vnode_check_setextattr`**: Isto kao get + ovlašćenja com.apple.private.allow-bless i internal-installer-equivalent
- **`vnode_check_signature`**: Kod koji poziva XNU da proveri potpis koda pomoću ovlašćenja, keša poverenja i `amfid`<sup>[[3]](#references)</sup>
- **`proc_check_run_cs_invalid`**: Presreće pozive `ptrace()` (`PT_ATTACH` i `PT_TRACE_ME`). Proverava da li postoji neko od ovlašćenja `get-task-allow`, `run-invalid-allow` i `run-unsigned-code`; ako ne postoji nijedno, proverava da li je otklanjanje grešaka dozvoljeno.
- **`proc_check_map_anon`**: Ako se mmap pozove sa zastavicom **`MAP_JIT`** , AMFI će proveriti ovlašćenje `dynamic-codesigning`.

`AMFI.kext` takođe izlaže API drugim proširenjima jezgra, a njegove zavisnosti mogu se pronaći pomoću:

```bash
kextstat | grep " 19 " | cut -c2-5,50- | cut -d '(' -f1
Executing: /usr/bin/kmutil showloaded
No variant specified, falling back to release
   8   com.apple.kec.corecrypto
  19   com.apple.driver.AppleMobileFileIntegrity
  22   com.apple.security.sandbox
  24   com.apple.AppleSystemPolicy
  67   com.apple.iokit.IOUSBHostFamily
  70   com.apple.driver.AppleUSBTDM
  71   com.apple.driver.AppleSEPKeyStore
  74   com.apple.iokit.EndpointSecurity
  81   com.apple.iokit.IOUserEthernet
 101   com.apple.iokit.IO80211Family
 102   com.apple.driver.AppleBCMWLANCore
 118   com.apple.driver.AppleEmbeddedUSBHost
 134   com.apple.iokit.IOGPUFamily
 135   com.apple.AGXG13X
 137   com.apple.iokit.IOMobileGraphicsFamily
 138   com.apple.iokit.IOMobileGraphicsFamily-DCP
 162   com.apple.iokit.IONVMeFamily
```

## amfid

Ovaj demon u korisničkom režimu koristi `AMFI.kext` za proveru potpisa koda u korisničkom režimu.\
Da bi `AMFI.kext` komunicirao sa demonom, koristi Mach poruke preko porta `HOST_AMFID_PORT`, koji je specijalni port `18`.

Imajte na umu da u macOS-u više nije moguće da root procesi preuzmu kontrolu nad specijalnim portovima, jer ih štiti `SIP` i samo launchd može da im pristupi. U iOS-u se proverava da li proces koji šalje odgovor ima hardkodirani CDHash za `amfid`.

Moguće je videti kada se od `amfid` zatraži da proveri binarnu datoteku i kakav je njegov odgovor tako što ćete ga otklanjati i postaviti tačku prekida u `mach_msg`.

Kada se poruka primi preko specijalnog porta, **MIG** se koristi za prosleđivanje svake funkcije funkciji koju poziva. Glavne funkcije su obrnuto inženjerisane i objašnjene u knjizi.

### <span class="translation-source-anchor" id="dyld-policy-and-library-validation"></span>DYLD smernice i validacija biblioteka

Novije verzije `dyld`-a pozivaju `amfi_check_dyld_policy_self()` veoma rano iz funkcije `configureProcessRestrictions()` da bi pitale AMFI da li proces sme da koristi promenljive putanja `DYLD_*`, umetanje koda, rezervne putanje, ugrađene promenljive ili da toleriše neuspešno umetanje biblioteka. Zato pri analizi površine za ubacivanje koda nije dovoljno pregledati samo komande za učitavanje Mach-O datoteke: potrebno je pregledati i ovlašćenja i oznake tokom izvršavanja koje AMFI prevodi u smernice za `dyld`.

Praktičan postupak analize je:

```bash
BIN=/path/to/app/Contents/MacOS/binary

# Interesting AMFI-related entitlements
codesign -d --entitlements :- "$BIN" 2>&1 | \
  egrep "disable-library-validation|clear-library-validation|allow-dyld-environment-variables|allow-jit|allow-unsigned-executable-memory|disable-executable-page-protection|get-task-allow"

# Runtime flags / TeamID / hardened-runtime metadata
codesign -dvvv "$BIN" 2>&1 | egrep "TeamIdentifier=|Runtime Version|flags="
```

U novijim verzijama macOS-a mnoge Apple-ove binarne datoteke više ne sadrže direktno `com.apple.security.cs.disable-library-validation`, već se isporučuju sa `com.apple.private.security.clear-library-validation`. U tom slučaju validacija biblioteka nije onemogućena u trenutku poziva `execve`: proces mora da pozove `csops(..., CS_OPS_CLEAR_LV, ...)` nad samim sobom, a XNU dozvoljava tu operaciju samo nad procesom koji je poziva, i to kada postoji dato ovlašćenje. Iz perspektive napadača, ovo je važno zato što cilj može postati podložan ubacivanju koda tek **nakon** što stigne do putanje koda koja izričito uklanja LV (na primer, neposredno pre učitavanja opcionalnih dodataka).<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="provisioning-profiles"></span>Профили за обезбеђивање

Профил за обезбеђивање може да се користи за потписивање кода. Постоје профили **Developer** који могу да се користе за потписивање и тестирање кода, као и профили **Enterprise** који могу да се користе на свим уређајима.

Када се апликација пошаље у Apple Store, ако буде одобрена, потписује је Apple и профил за обезбеђивање више није потребан.

Профил обично користи екстензију `.mobileprovision` или `.provisionprofile` и може да се испише помоћу:

```bash
openssl asn1parse -inform der -in /path/to/profile

# Or

security cms -D -i /path/to/profile
```

Иако се понекад називају сертификатима, ови профили за обезбеђивање садрже више од самог сертификата:

- **AppIDName:** Идентификатор апликације
- **AppleInternalProfile**: Означава да је ово интерни Apple профил
- **ApplicationIdentifierPrefix**: Додаје се испред AppIDName (исто што и TeamIdentifier)
- **CreationDate**: Датум у формату `YYYY-MM-DDTHH:mm:ssZ`
- **DeveloperCertificates**: Низ сертификата (обично једног), кодираних као Base64 подаци
- **Entitlements**: Овлашћења која су дозвољена овом профилу
- **ExpirationDate**: Датум истека у формату `YYYY-MM-DDTHH:mm:ssZ`
- **Name**: Назив апликације, исти као AppIDName
- **ProvisionedDevices**: Низ UDID-ова (за сертификате програмера) за које овај профил важи
- **ProvisionsAllDevices**: Логичка вредност (true за Enterprise сертификате)
- **TeamIdentifier**: Низ алфанумеричких стрингова (обично једног) који се користе за идентификацију програмера у сврху интеракције између апликација
- **TeamName**: Назив који људи могу да прочитају и који се користи за идентификацију програмера
- **TimeToLive**: Период важења сертификата (у данима)
- **UUID**: Јединствени идентификатор овог профила
- **Version**: Тренутно је постављен на 1

Имајте у виду да ставка entitlements садржи ограничен скуп овлашћења и да профил за обезбеђивање може да додели само та конкретна овлашћења, како би се спречило додељивање Apple-ових приватних овлашћења.

Имајте у виду да се профили обично налазе у `/var/MobileDeviceProvisioningProfiles` и да их је могуће проверити помоћу **`security cms -D -i /path/to/profile`**

## **libmis.dylib**

Ово је спољна библиотека коју позива `amfid` да би питала да ли треба нешто да дозволи. Историјски је злоупотребљавана за jailbreak тако што је покретана њена верзија са задњим вратима која је дозвољавала све.

У macOS се налази унутар `MobileDevice.framework`.

## <span class="translation-source-anchor" id="amfi-trust-caches"></span>AMFI кешеви поверења

Кешеви поверења нису концепт својствен само iOS-у. У савременом macOS-у, нарочито на **Apple silicon** рачунарима, статички кеш поверења и кешеви поверења који се могу учитати део су ланца безбедног покретања. Када је **хеш CodeDirectory-а** Mach-O датотеке присутан у кешу, AMFI јој може доделити **привилегије платформе** без додатних провера аутентичности приликом покретања. То такође значи да Apple може да веже бинарне датотеке платформе за одређену верзију оперативног система и спречи поновну употребу старијих бинарних датотека које је потписао Apple на новијим системима.<sup>[[6]](#references)</sup>

У новијим издањима macOS-а, метаподаци кеша поверења повезани су и са **ограничењима покретања**, па AMFI може да одбије копиране системске апликације и бинарне датотеке покренуте из неодговарајућег надређеног процеса или са неодговарајуће локације, чак и ако их је и даље потписао Apple. Детаљан поступак издвајања и обрнутог инжењеринга описан је у:

{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

У истраживању iOS-а и jailbreak-а и даље ћете наићи на традиционални модел **кешева поверења који се могу учитати** , који се користе за стављање бинарних датотека са ad hoc потписом на белу листу.

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [XNU — `security/mac_policy.h` (операције MACF смерница које региструје AMFI, укључујући `mpo_policy_syscall`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `osfmk/kern/cs_blobs.h` (ознаке за потписивање кода `CS_*` које поставља AMFI)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [3] [XNU — `bsd/kern/ubc_subr.c` (обрада и валидација блобова потписа кода)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/ubc_subr.c)
- [4] [XNU — `bsd/sys/codesign.h` (операције `CS_OPS_*` и `CLEAR_LV_ENTITLEMENT`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [5] [XNU — `bsd/kern/kern_proc.c` (обрађивач `csops` / `CS_OPS_CLEAR_LV`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [6] [Apple-ов водич за безбедност платформе — кешеви поверења](https://support.apple.com/guide/security/trust-caches-sec7d38fbf97/web)

{{#include ../../../banners/hacktricks-training.md}}
