# macOS SIP

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>**Osnovne informacije**

**System Integrity Protection (SIP)** у macOS-у је механизам осмишљен да спречи чак и кориснике са највишим привилегијама да неовлашћено мењају кључне системске фасцикле. Ова функција има кључну улогу у очувању интегритета система тако што ограничава радње попут додавања, измене или брисања датотека у заштићеним областима. Главне фасцикле које SIP штити су:

- **/System**
- **/bin**
- **/sbin**
- **/usr**

Правила која одређују понашање SIP-а дефинисана су у конфигурационој датотеци на локацији **`/System/Library/Sandbox/rootless.conf`**. У овој датотеци, путање са префиксом звездице (\*) означавају изузетке од иначе строгих SIP ограничења.

Размотрите пример у наставку:

```javascript
/usr
* /usr/libexec/cups
* /usr/local
* /usr/share/man
```

Овај исечак показује да, иако SIP генерално штити директоријум **`/usr`** , постоје одређени поддиректоријуми (`/usr/libexec/cups`, `/usr/local` и `/usr/share/man`) у којима су измене дозвољене, што је означено звездицом (\*) испред њихових путања.

Да бисте проверили да ли SIP штити директоријум или датотеку, можете користити команду **`ls -lOd`** и проверити да ли постоји ознака **`restricted`** или **`sunlnk`** . На пример:

```bash
ls -lOd /usr/libexec/cups
drwxr-xr-x  11 root  wheel  sunlnk 352 May 13 00:29 /usr/libexec/cups
```

У овом случају, ознака **`sunlnk`** означава да **није могуће избрисати** сам директоријум `/usr/libexec/cups`, иако је датотеке у њему могуће креирати, мењати или брисати.

С друге стране:

```bash
ls -lOd /usr/libexec
drwxr-xr-x  338 root  wheel  restricted 10816 May 13 00:29 /usr/libexec
```

Овде ознака **`restricted`** указује да SIP штити директоријум `/usr/libexec`. У директоријуму који штити SIP није могуће креирати, мењати или брисати датотеке.

Поред тога, ако датотека садржи проширени **атрибут** **`com.apple.rootless`** , и та датотека ће бити **заштићена SIP-ом**.

> [!TIP]
> Имајте на уму да **Sandbox** hook **`hook_vnode_check_setextattr`** спречава сваки покушај измене проширеног атрибута **`com.apple.rootless`.**

**SIP такође ограничава и друге радње root корисника** , као што су:

- Учитавање непоузданих проширења језгра
- Добијање портова задатака за процесе које је потписао Apple
- Мењање NVRAM променљивих
- Омогућавање отклањања грешака у језгру

Опције се чувају у NVRAM променљивој као битска заставица (`csr-active-config` на Intel процесорима, а `lp-sip0` се чита из Device Tree-а покренутог система за ARM). Заставице можете пронаћи у изворном коду XNU-а у датотеци `csr.sh`:

<figure><img src="../../../images/image (1192).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="sip-status"></span>Статус SIP-а

Možete proveriti da li je SIP omogućen na vašem sistemu pomoću sledeće komande:

```bash
csrutil status
```

Ako treba da onemogućite SIP, morate ponovo pokrenuti računar u režimu oporavka (pritiskom na Command+R tokom pokretanja), a zatim izvršiti sledeću komandu:

```bash
csrutil disable
```

Ako želite da SIP ostane omogućen, ali da uklonite zaštitu od otklanjanja grešaka, to možete učiniti pomoću:

```bash
csrutil enable --without debug
```

### <span class="translation-source-anchor" id="other-restrictions"></span>Ostala ograničenja

- **Onemogućava učitavanje nepotpisanih ekstenzija jezgra** (kexts), čime se obezbeđuje da samo proverene ekstenzije stupaju u interakciju sa jezgrom sistema.
- **Sprečava otklanjanje grešaka** u sistemskim procesima macOS-a, štiteći ključne komponente sistema od neovlašćenog pristupa i izmena.
- **Ometa alate** kao što je dtrace u nadgledanju sistemskih procesa, dodatno štiteći integritet rada sistema.

[**Saznajte više o SIP-u u ovom predavanju**](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="sip-related-entitlements"></span>**Prava povezana sa SIP-om**

- `com.apple.rootless.xpc.bootstrap`: Upravljanje launchd-om
- `com.apple.rootless.install[.heritable]`: Pristup sistemu datoteka
- `com.apple.rootless.kext-management`: `kext_request`
- `com.apple.rootless.datavault.controller`: Upravljanje UF_DATAVAULT-om
- `com.apple.rootless.xpc.bootstrap`: Mogućnosti podešavanja XPC-a
- `com.apple.rootless.xpc.effective-root`: Root pristup preko launchd XPC-a
- `com.apple.rootless.restricted-block-devices`: Pristup sirovim blok uređajima
- `com.apple.rootless.internal.installer-equivalent`: Neograničen pristup sistemu datoteka
- `com.apple.rootless.restricted-nvram-variables[.heritable]`: Potpun pristup NVRAM-u
- `com.apple.rootless.storage.label`: Izmena datoteka ograničenih atributom com.apple.rootless xattr sa odgovarajućom oznakom
- `com.apple.rootless.volume.VM.label`: Održavanje VM swap prostora na volumenu

## <span class="translation-source-anchor" id="sip-bypasses"></span>Zaobilaženje SIP-a

Zaobilaženje SIP-a omogućava napadaču da:

- **Pristupi korisničkim podacima**: Čita osetljive korisničke podatke, kao što su pošta, poruke i istorija Safarija, sa svih korisničkih naloga.
- **Zaobiđe TCC**: Direktno menja TCC bazu podataka (Transparency, Consent, and Control) kako bi omogućio neovlašćen pristup veb-kameri, mikrofonu i drugim resursima.
- **Obezbedi trajno prisustvo**: Postavi zlonamerni softver na lokacije zaštićene SIP-om, čime se otežava njegovo uklanjanje čak i uz root privilegije. To uključuje i mogućnost neovlašćene izmene alata za uklanjanje zlonamernog softvera (MRT).
- **Учитавање екстензија језгра**: Иако постоје додатне мере заштите, заобилажење SIP-а поједностављује учитавање непотписаних екстензија језгра.

### <span class="translation-source-anchor" id="installer-packages"></span>Инсталациони пакети

**Инсталациони пакети потписани Apple-овим сертификатом** могу да заобиђу његове заштите. То значи да ће чак и пакети које су потписали стандардни програмери бити блокирани ако покушају да измене директоријуме заштићене SIP-ом.

### <span class="translation-source-anchor" id="inexistent-sip-file"></span>Непостојећа SIP датотека

Једна могућа рупа у заштити је то што, ако је датотека наведена у **`rootless.conf`, али тренутно не постоји**, може да се креира. Злонамерни софтвер би то могао да искористи да **обезбеди трајно присуство** у систему. На пример, злонамерни програм би могао да направи .plist датотеку у `/System/Library/LaunchDaemons` ако је наведена у `rootless.conf`, али не постоји.

### com.apple.rootless.install.heritable

> [!CAUTION]
> Овлашћење **`com.apple.rootless.install.heritable`** омогућава заобилажење SIP-а

#### [CVE-2019-8561](https://objective-see.org/blog/blog_0x42.html) <a href="#cve" id="cve"></a>

Откривено је да је било могуће **заменити инсталациони пакет након што је систем проверио његов потпис кода** , након чега би систем инсталирао злонамерни пакет уместо оригиналног. Пошто је ове радње обављао **`system_installd`**, то је омогућавало заобилажење SIP-а.<sup>[[2]](#references)</sup>

#### [CVE-2020–9854](https://objective-see.org/blog/blog_0x4D.html) <a href="#cve-unauthd-chain" id="cve-unauthd-chain"></a>

Ако је пакет инсталиран са монтиране слике или спољног диска, **инсталациони програм** би **извршио** бинарну датотеку са **тог система датотека** (уместо са локације заштићене SIP-ом), чиме би **`system_installd`** извршио произвољну бинарну датотеку.<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="cve-2021-30892---shrootless"></span>CVE-2021-30892 – Shrootless

[**Истраживачи из ове објаве на блогу**](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/) открили су рањивост у механизму заштите интегритета система (SIP) у macOS-у, названу рањивост „Shrootless“. Ова рањивост се односи на демон **`system_installd`** , који има овлашћење **`com.apple.rootless.install.heritable`**, што омогућава свим његовим подређеним процесима да заобиђу ограничења SIP-а у систему датотека.<sup>[[4]](#references)</sup>

Демон **`system_installd`** инсталира пакете које је потписао **Apple**.

Истраживачи су открили да током инсталације пакета који је потписао Apple (датотека .pkg), **`system_installd`** **покреће** све скрипте **након инсталације** које су укључене у пакет. Ове скрипте извршава подразумевана љуска, **`zsh`**, која аутоматски **покреће** команде из датотеке **`/etc/zshenv`** , ако она постоји, чак и у неинтерактивном режиму. Нападачи би могли да искористе ово понашање: направили би злонамерну датотеку `/etc/zshenv` и сачекали да **`system_installd` позове `zsh`**, па би могли да обављају произвољне операције на уређају.<sup>[[4]](#references)</sup>

Поред тога, откривено је да **`/etc/zshenv` може да се користи као општа техника напада**, а не само за заобилажење SIP-а. Сваки кориснички профил има датотеку `~/.zshenv`, која се понаша на исти начин као `/etc/zshenv`, али не захтева роот дозволе. Ова датотека може да се користи као механизам за трајно присуство, покрећући се сваки пут када се покрене `zsh`, или као механизам за ескалацију привилегија. Ако администраторски корисник ескалира привилегије до роот нивоа помоћу `sudo -s` или `sudo <command>`, покренуће се датотека `~/.zshenv`, чиме ће се ефикасно стећи роот привилегије.<sup>[[4]](#references)</sup>

#### [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)

У [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/) откривено је да исти процес **`system_installd`** и даље може бити злоупотребљен јер је смештао **скрипту након инсталације у насумично именовану фасциклу заштићену SIP-ом унутар `/tmp`**. Проблем је у томе што **сам `/tmp` није заштићен SIP-ом**, па је било могуће **монтирати** **виртуелну слику на њега**; затим би **инсталатер** тамо сместио **скрипту након инсталације**, **демонтирао** виртуелну слику, **поново креирао** све **фасцикле** и **додао** скрипту **након инсталације** са **садржајем** који треба извршити.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="fsck_cs-utility"></span>[услужни програм fsck_cs](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)

Откривена је рањивост због које је **`fsck_cs`** наведен да оштети критичну датотеку, јер може да прати **симболичке везе**. Конкретно, нападачи су направили везу од _`/dev/diskX`_ до датотеке `/System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist`. Покретање **`fsck_cs`** над _`/dev/diskX`_ довело је до оштећења датотеке `Info.plist`. Интегритет ове датотеке је од кључне важности за SIP (заштиту интегритета система) оперативног система, која контролише учитавање проширења језгра. Када се датотека оштети, угрожена је способност SIP-а да управља изузецима за језгро.<sup>[[6]](#references)</sup>

Команде за искоришћавање ове рањивости су:

```bash
ln -s /System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist /dev/diskX
fsck_cs /dev/diskX 1>&-
touch /Library/Extensions/
reboot
```

Искоришћавање ове рањивости има озбиљне последице. Датотека `Info.plist`, која обично управља дозволама за проширења језгра, постаје неефикасна. То подразумева и немогућност стављања на црну листу одређених проширења, као што је `AppleHWAccess.kext`. Због тога, када SIP-ов контролни механизам престане да функционише, ово проширење може да се учита и добије неовлашћени приступ за читање и писање у системску RAM меморију.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="mount-over-sip-protected-folders"></span>[Монтирање преко фасцикли заштићених SIP-ом](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)

Било је могуће монтирати нови систем датотека преко **фасцикли заштићених SIP-ом и заобићи заштиту**.<sup>[[1]](#references)</sup>

```bash
mkdir evil
# Add contento to the folder
hdiutil create -srcfolder evil evil.dmg
hdiutil attach -mountpoint /System/Library/Snadbox/ evil.dmg
```

#### <span class="translation-source-anchor" id="upgrader-bypass-2016"></span>[Заобилажење надоградње (2016)](https://objective-see.org/blog/blog_0x14.html)

Систем је подешен да се покреће са уграђене слике диска инсталатера унутар апликације `Install macOS Sierra.app` ради надоградње оперативног система, помоћу услужног програма `bless`. Команда је следећа:<sup>[[7]](#references)</sup>

```bash
/usr/sbin/bless -setBoot -folder /Volumes/Macintosh HD/macOS Install Data -bootefi /Volumes/Macintosh HD/macOS Install Data/boot.efi -options config="\macOS Install Data\com.apple.Boot" -label macOS Installer
```

Безбедност овог поступка може бити угрожена ако нападач измени слику за надоградњу (`InstallESD.dmg`) пре покретања. Стратегија подразумева замену динамичког учитавача (dyld) злонамерном верзијом (`libBaseIA.dylib`). Ова замена доводи до извршавања кода нападача када се покрене инсталатер.<sup>[[7]](#references)</sup>

Код нападача преузима контролу током процеса надоградње, искоришћавајући поверење система у програм за инсталацију. Напад се изводи изменом слике `InstallESD.dmg` помоћу замене метода, посебно циљајући метод `extractBootBits`. То омогућава уметање злонамерног кода пре него што се слика диска употреби.<sup>[[7]](#references)</sup>

Штавише, унутар датотеке `InstallESD.dmg` налази се `BaseSystem.dmg`, који служи као коренски систем датотека кода за надоградњу. Уметање динамичке библиотеке у њега омогућава злонамерном коду да ради у процесу који може да мења датотеке на нивоу оперативног система, чиме се знатно повећава могућност компромитовања система.<sup>[[7]](#references)</sup>

#### [systemmigrationd (2023)](https://www.youtube.com/watch?v=zxZesAN-TEk)

У овом излагању са [**DEF CON 31**](https://www.youtube.com/watch?v=zxZesAN-TEk) показано је како **`systemmigrationd`** (који може да заобиђе SIP) покреће скрипту **bash** и скрипту **perl** , које се могу злоупотребити помоћу променљивих окружења **`BASH_ENV`** и **`PERL5OPT`**.<sup>[[8]](#references)</sup>

#### CVE-2023-42860 <a href="#cve-a-detailed-look" id="cve-a-detailed-look"></a>

Као што је [**детаљно описано у овом блог-посту**](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts), извршавала се скрипта `postinstall` из пакета `InstallAssistant.pkg`:<sup>[[9]](#references)</sup>

```bash
/usr/bin/chflags -h norestricted "${SHARED_SUPPORT_PATH}/SharedSupport.dmg"
```

и било је могуће направити симболичку везу у `${SHARED_SUPPORT_PATH}/SharedSupport.dmg` која би кориснику омогућила да **укине ограничења за било коју датотеку и заобиђе SIP заштиту**.<sup>[[9]](#references)</sup>

### **com.apple.rootless.install**

> [!CAUTION]
> Овлашћење **`com.apple.rootless.install`** омогућава заобилажење SIP-а

Познато је да овлашћење `com.apple.rootless.install` заобилази заштиту интегритета система (SIP) у macOS-у. Ово је посебно поменуто у вези са рањивошћу [**CVE-2022-26712**](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/).<sup>[[10]](#references)</sup>

У овом конкретном случају, системска XPC услуга смештена на `/System/Library/PrivateFrameworks/ShoveService.framework/Versions/A/XPCServices/SystemShoveService.xpc` има ово овлашћење. То повезаном процесу омогућава да заобиђе ограничења SIP-а. Штавише, ова услуга има метод који омогућава премештање датотека без примене икаквих безбедносних мера.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="sealed-system-snapshots"></span>Запечаћени снимци система

Запечаћени снимци система су функција коју је Apple увео у **macOS Big Sur (macOS 11)** као део механизма **заштите интегритета система (SIP)** , ради пружања додатног нивоа безбедности и стабилности система. У суштини, то су верзије системског волумена које се могу само читати.

Ево детаљнијег прегледа:

1. **Непроменљив систем**: Запечаћени снимци система чине системски волумен macOS-а „непроменљивим“, што значи да се не може мењати. Тиме се спречавају неовлашћене или случајне измене система које би могле да угрозе безбедност или стабилност система.
2. **Ажурирања системског софтвера**: Када инсталирате ажурирања или надоградње macOS-а, macOS прави нови снимак система. Затим се системски волумен за покретање macOS-а помоћу система **APFS (Apple File System)** пребацује на овај нови снимак. Читав процес примене ажурирања постаје безбеднији и поузданији, јер систем увек може да се врати на претходни снимак ако нешто пође наопако током ажурирања.
3. **Razdvajanje podataka**: U skladu sa konceptom razdvajanja volumena za podatke i sistem, uvedenim u macOS Catalina, funkcija Sealed System Snapshot osigurava da se svi vaši podaci i podešavanja čuvaju na zasebnom volumenu „**Podaci**“. Ovo razdvajanje čini vaše podatke nezavisnim od sistema, što pojednostavljuje proces ažuriranja sistema i povećava njegovu bezbednost.

Imajte na umu da macOS automatski upravlja ovim snimcima i da oni ne zauzimaju dodatni prostor na disku, zahvaljujući mogućnosti deljenja prostora u APFS-u. Takođe je važno napomenuti da se ovi snimci razlikuju od **snimaka Time Machine-a**, koji su rezervne kopije celog sistema dostupne korisnicima.

### <span class="translation-source-anchor" id="check-snapshots"></span>Provera snimaka

Komanda **`diskutil apfs list`** prikazuje **detalje APFS volumena** i njihov raspored:

<pre><code>+-- Container disk3 966B902E-EDBA-4775-B743-CF97A0556A13
|   ====================================================
|   APFS Container Reference:     disk3
|   Size (Capacity Ceiling):      494384795648 B (494.4 GB)
|   Capacity In Use By Volumes:   219214536704 B (219.2 GB) (44.3% used)
|   Capacity Not Allocated:       275170258944 B (275.2 GB) (55.7% free)
|   |
|   +-< Physical Store disk0s2 86D4B7EC-6FA5-4042-93A7-D3766A222EBE
|   |   -----------------------------------------------------------
|   |   APFS Physical Store Disk:   disk0s2
|   |   Size:                       494384795648 B (494.4 GB)
|   |
|   +-> Volume disk3s1 7A27E734-880F-4D91-A703-FB55861D49B7
|   |   ---------------------------------------------------
<strong>|   |   APFS Volume Disk (Role):   disk3s1 (System)
</strong>|   |   Name:                      Macintosh HD (Case-insensitive)
<strong>|   |   Mount Point:               /System/Volumes/Update/mnt1
</strong>|   |   Capacity Consumed:         12819210240 B (12.8 GB)
|   |   Sealed:                    Broken
|   |   FileVault:                 Yes (Unlocked)
|   |   Encrypted:                 No
|   |   |
|   |   Snapshot:                  FAA23E0C-791C-43FF-B0E7-0E1C0810AC61
|   |   Snapshot Disk:             disk3s1s1
<strong>|   |   Snapshot Mount Point:      /
</strong><strong>|   |   Snapshot Sealed:           Yes
</strong>[...]
+-> Volume disk3s5 281959B7-07A1-4940-BDDF-6419360F3327
    |   ---------------------------------------------------
    |   APFS Volume Disk (Role):   disk3s5 (Data)
    |   Name:                      Macintosh HD - Data (Case-insensitive)
<strong>    |   Mount Point:               /System/Volumes/Data
</strong><strong>    |   Capacity Consumed:         412071784448 B (412.1 GB)
</strong>    |   Sealed:                    No
    |   FileVault:                 Yes (Unlocked)
</code></pre>

U prethodnom izlazu moguće je videti da su **lokacije dostupne korisnicima** montirane pod `/System/Volumes/Data`.

Pored toga, **snimak sistemskog volumena macOS-a** montiran je na `/` i **zapečaćen** (kriptografski potpisan od strane OS-a). Dakle, ako se SIP zaobiđe i izvrše se izmene na njemu, **OS se više neće pokrenuti**.

Takođe je moguće **proveriti da li je zapečaćivanje omogućeno** pokretanjem:

```bash
csrutil authenticated-root status
Authenticated Root status: enabled
```

Pored toga, disk sa snimkom je montiran i kao **samo za čitanje**:

```bash
mount
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
```

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [SyScan360 - Stefan Esser - OS X El Capitan potapanje S\H/IP](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)
- [2] [CVE-2019-8561 - Objective-See Блог](https://objective-see.org/blog/blog_0x42.html)
- [3] [CVE-2020–9854: „Unauthd“ (три) логичке грешке су закон! — блог Objective-See](https://objective-see.org/blog/blog_0x4D.html)
- [4] [Microsoft otkriva novu ranjivost u macOS-u, Shrootless, koja može da zaobiđe zaštitu System Integrity Protection](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [5] [Tehnička analiza: CVE-2022-22583 - Perception Point](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)
- [6] [Apple-ova uzaludna rootless zaštita probijena kodom koji staje u jedan tvit - The Register](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)
- [7] [\[0day\] Zaobilaženje Apple-ove zaštite System Integrity Protection - Objective-See Blog](https://objective-see.org/blog/blog_0x14.html)
- [8] [DEF CON 31 - Kako dobiti migrenu - Jedinstveno zaobilaženje SIP-a na MacOS-u - Or, Pearse, Bohra](https://www.youtube.com/watch?v=zxZesAN-TEk)
- [9] [Apple ublažava ranjivosti u instalacionim skriptama - Kandji Blog](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts)
- [10] [CVE-2022-26712: POC za zaobilaženje SIP-a može da stane i u tvit](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/)

{{#include ../../../banners/hacktricks-training.md}}
