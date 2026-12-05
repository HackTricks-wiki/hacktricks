# <span class="translation-source-anchor" id="macos-kernel-extensions--kernelcaches"></span>macOS kernel proširenja i kernel kešovi

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Osnovne informacije

Kernel proširenja (kextovi) su **paketi** sa ekstenzijom **`.kext`** koji se **učitavaju direktno u prostor macOS kernela**, pružajući dodatne funkcionalnosti glavnom operativnom sistemu.

### <span class="translation-source-anchor" id="deprecation-status--driverkit--system-extensions"></span>Zastarevanje i DriverKit / sistemska proširenja  
Počevši od **macOS Catalina (10.15)** , Apple je većinu zastarelih KPI-ja označio kao *zastarele* i predstavio okvire **System Extensions i DriverKit** koji rade u **korisničkom prostoru**. Od **macOS Big Sur (11)** , operativni sistem će *odbiti da učita* kextove nezavisnih proizvođača koji se oslanjaju na zastarele KPI-je, osim ako je računar pokrenut u režimu **smanjene bezbednosti** . Na Apple Silicon računarima, za omogućavanje kextova korisnik dodatno mora da:

1. Ponovo pokrene računar u **režimu oporavka** → *Startup Security Utility*.
2. Izaberite **Smanjena bezbednost** i označite **„Dozvoli korisniku da upravlja ekstenzijama kernela od identifikovanih programera”**.
3. Ponovo pokrene računar i odobri kext u **Podešavanja sistema → Privatnost i bezbednost**.

Drajveri u korisničkom prostoru napisani pomoću DriverKit/System Extensions značajno **smanjuju površinu za napad** , jer su padovi sistema ili oštećenje memorije ograničeni na izolovan proces, a ne na prostor kernela.<sup>[[1]](#references)</sup>  

> 📝 Od macOS Sequoia (15), Apple je u potpunosti uklonio nekoliko zastarelih KPI-ja za umrežavanje i USB – jedino rešenje koje će biti kompatibilno i ubuduće jeste da dobavljači pređu na System Extensions.

### <span class="translation-source-anchor" id="requirements"></span>Preduslovi

Očigledno je da je ovo toliko moćno da je **učitavanje kernel proširenja komplikovano**. Ovo su **zahtevi** koje kernel proširenje mora da ispuni da bi se učitalo:

- Pri **ulasku u režim oporavka**, mora se **dozvoliti učitavanje kernel proširenja** :

<figure><img src="../../../images/image (327).png" alt=""><figcaption></figcaption></figure>

- Kernel proširenje mora biti **potpisano sertifikatom za potpisivanje koda kernela**, koji može da **dodeli samo Apple**. Apple će detaljno proveriti kompaniju i razloge zbog kojih je to potrebno.
- Kernel proširenje mora biti i **overeno**, kako bi Apple mogao da proveri da li sadrži malver.
- Zatim, korisnik **root** može da **učita kernel proširenje** , a datoteke unutar paketa moraju **pripadati root-u**.
- Tokom postupka otpremanja, paket mora biti pripremljen na **zaštićenoj lokaciji koja nije root**: `/Library/StagedExtensions` (zahteva ovlašćenje `com.apple.rootless.storage.KernelExtensionManagement`).
- Konačno, prilikom pokušaja učitavanja, korisnik će [**dobiti zahtev za potvrdu**](https://developer.apple.com/library/archive/technotes/tn2459/_index.html) i, ako ga prihvati, računar se mora **ponovo pokrenuti** da bi se proširenje učitalo.

### <span class="translation-source-anchor" id="loading-process"></span>Postupak učitavanja

U Catalini je to izgledalo ovako: Zanimljivo je da se postupak **provere** odvija u **korisničkom prostoru**. Međutim, samo aplikacije sa ovlašćenjem **`com.apple.private.security.kext-management`** mogu da **zatraže od kernela da učita proširenje**: `kextcache`, `kextload`, `kextutil`, `kextd`, `syspolicyd`

1. CLI alat **`kextutil`** **pokreće** postupak **provere** radi učitavanja proširenja
   - Razgovaraće sa **`kextd`** slanjem poruke preko **Mach servisa**.
2. **`kextd`** će proveriti nekoliko stvari, kao što je **potpis**
   - Komuniciraće sa **`syspolicyd`** da bi **proverio** da li se ekstenzija može **učitati**.
3. **`syspolicyd`** će **zatražiti potvrdu** od **korisnika** ako ekstenzija ranije nije bila učitana.
   - **`syspolicyd`** će proslediti rezultat procesu **`kextd`**
4. **`kextd`** će konačno moći da **naloži jezgru da učita** ekstenziju

Ako **`kextd`** nije dostupan, **`kextutil`** može da obavi iste provere.

### <span class="translation-source-anchor" id="enumeration--management-loaded-kexts"></span>Nabrajanje i upravljanje (učitane kext ekstenzije)

`kextstat` je bio tradicionalni alat, ali je **zastareo** u novijim izdanjima macOS-a. Savremeni interfejs je **`kmutil`**:

```bash
# List every extension currently linked in the kernel, sorted by load address
sudo kmutil showloaded --sort

# Show only third-party / auxiliary collections
sudo kmutil showloaded --collection aux

# Unload a specific bundle
sudo kmutil unload -b com.example.mykext
```

Starija sintaksa je i dalje dostupna kao referenca:

```bash
# (Deprecated) Get loaded kernel extensions
kextstat

# (Deprecated) Get dependencies of the kext number 22
kextstat | grep " 22 " | cut -c2-5,50- | cut -d '(' -f1
```

`kmutil inspect` se takođe može koristiti za **izbacivanje sadržaja kolekcije jezgra (KC)** ili proveru da li kext razrešava sve zavisnosti simbola:

```bash
# List fileset entries contained in the boot KC
kmutil inspect -B /System/Library/KernelCollections/BootKernelExtensions.kc --show-fileset-entries

# Check undefined symbols of a 3rd party kext before loading
kmutil libraries -p /Library/Extensions/FancyUSB.kext --undef-symbols
```

## <span class="translation-source-anchor" id="kernelcache"></span>Keš jezgra

> [!CAUTION]
> Iako se očekuje da se ekstenzije jezgra nalaze u fascikli `/System/Library/Extensions/`, ako otvorite tu fasciklu **nećete pronaći nijednu binarnu datoteku**. Razlog za to je **keš jezgra** ; da biste analizirali `.kext`, potrebno je da pronađete način da ga pribavite.

**Keš jezgra** je **unapred kompajlirana i povezana verzija jezgra XNU**, zajedno sa ključnim **upravljačkim programima** i **ekstenzijama jezgra**. Čuva se u **komprimovanom** formatu i dekomprimuje u memoriju tokom pokretanja sistema. Keš jezgra omogućava **brže pokretanje sistema** tako što je unapred spremna verzija jezgra i ključnih upravljačkih programa, čime se smanjuju vreme i resursi koji bi se inače utrošili na dinamičko učitavanje i povezivanje ovih komponenti pri pokretanju.

Glavne prednosti keša jezgra su **brzina učitavanja** i to što su svi moduli unapred povezani (nema zastoja pri učitavanju). Pošto su svi moduli unapred povezani, KXLD može da se ukloni iz memorije, pa **XNU ne može da učitava nove KEXT-ove.**

> [!TIP]
> Alat [https://github.com/dhinakg/aeota](https://github.com/dhinakg/aeota) dešifruje Apple-ove AEA (Apple Encrypted Archive / AEA asset) kontejnere — format šifrovanih kontejnera koji Apple koristi za OTA resurse i neke delove IPSW-a — i može da napravi odgovarajuću .dmg datoteku ili arhivu resursa, koju zatim možete da raspakujete pomoću priloženih aastuff alata.


### <span class="translation-source-anchor" id="local-kerlnelcache"></span>Lokalni keš jezgra
  
U iOS-u se nalazi na putanji **`/System/Library/Caches/com.apple.kernelcaches/kernelcache`** , a u macOS-u ga možete pronaći pomoću: **`find / -name "kernelcache" 2>/dev/null`** \
U mom slučaju, u macOS-u sam ga pronašao ovde:

- `/System/Volumes/Preboot/1BAEB4B5-180B-4C46-BD53-51152B7D92DA/boot/DAD35E7BC0CDA79634C20BD1BD80678DFB510B2AAD3D25C1228BB34BCD0A711529D3D571C93E29E1D0C1264750FA043F/System/Library/Caches/com.apple.kernelcaches/kernelcache`

Ovde možete pronaći i [**keš jezgra verzije 14 sa simbolima**](https://x.com/tihmstar/status/1295814618242318337?lang=en).

#### <span class="translation-source-anchor" id="img4--bvx2-lzfse-compressed"></span>Komprimovan format IMG4 / BVX2 (LZFSE)

Format datoteke IMG4 je format kontejnera koji Apple koristi na svojim iOS i macOS uređajima za bezbedno **čuvanje i proveru firmverskih** komponenti (kao što je **keš jezgra**). Format IMG4 sadrži zaglavlje i nekoliko oznaka koje obuhvataju različite delove podataka, uključujući sam sadržaj (kao što su kernel ili pokretački program), potpis i skup svojstava manifesta. Format podržava kriptografsku proveru, što uređaju omogućava da potvrdi autentičnost i integritet komponente firmvera pre nego što je pokrene.

Obično se sastoji od sledećih komponenti:

- **Sadržaj (IM4P)**:
  - Često komprimovan (LZFSE4, LZSS, …)
  - Opcionalno šifrovan
- **Manifest (IM4M)**:
  - Sadrži potpis
  - Dodatni rečnik ključ/vrednost
- **Informacije o vraćanju (IM4R)**:
  - Poznato i kao APNonce
  - Sprečava ponovno puštanje nekih ažuriranja
  - OPCIONO: Obično se ovo ne nalazi

Dekompresujte kernelcache:

```bash
# img4tool (https://github.com/tihmstar/img4tool)
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# pyimg4 (https://github.com/m1stadev/PyIMG4)
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# imjtool (https://newandroidbook.com/tools/imjtool.html)
imjtool _img_name_ [extract]

# disarm (you can use it directly on the IMG4 file) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -L kernelcache.release.v57 # From unzip ipsw

# disamer (extract specific parts, e.g. filesets) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -e filesets kernelcache.release.d23 
```

#### <span class="translation-source-anchor" id="disarm-symbols-for-the-kernel"></span>Disarm simboli za kernel

**`Disarm`** omogućava simbolikaciju funkcija iz kernelcache-a pomoću uparivača. Ti uparivači su jednostavna pravila za obrasce (tekstualni redovi) koja govore alatu disarm kako da prepozna i automatski simbolikuje funkcije, argumente i nizove za panic/log unutar binarne datoteke.

Dakle, u suštini naznačite niz koji funkcija koristi, a disarm će ga pronaći i **simbolikovati**.

Neke `xnu.matchers` možete pronaći u [https://newosxbook.com/tools/disarm.html](https://newosxbook.com/tools/disarm.html) u odeljku **`Matchers`** . Možete i da napravite sopstvene uparivače.

```bash
# Go to /tmp/extracted where disarm extracted the filesets
disarm -e filesets kernelcache.release.d23 # Always extract to /tmp/extracted
cd /tmp/extracted
JMATCHERS=xnu.matchers disarm --analyze kernel.rebuilt  # Note that xnu.matchers is actually a file with the matchers
```

### <span class="translation-source-anchor" id="download"></span>Preuzimanje

**IPSW (iPhone/iPad Software)** je Apple-ov format paketa firmvera koji se koristi za vraćanje uređaja, ažuriranja i kompletne pakete firmvera. Između ostalog, sadrži **kernelcache**.

- [**KernelDebugKit na GitHub-u**](https://github.com/dortania/KdkSupportPkg/releases)

U [https://github.com/dortania/KdkSupportPkg/releases](https://github.com/dortania/KdkSupportPkg/releases) možete pronaći sve pakete za otklanjanje grešaka u kernelu. Možete da ga preuzmete, montirate, otvorite pomoću alata [Suspicious Package](https://www.mothersruin.com/software/SuspiciousPackage/get.html), pristupite fascikli **`.kext`** i **raspakujete** je.

Proverite da li sadrži simbole pomoću:

```bash
nm -a ~/Downloads/Sandbox.kext/Contents/MacOS/Sandbox | wc -l
```

- [**theapplewiki.com**](https://theapplewiki.com/wiki/Firmware/Mac/14.x), [**ipsw.me**](https://ipsw.me/), [**theiphonewiki.com**](https://www.theiphonewiki.com/)

Понекад Apple објављује **kernelcache** са **симболима**. Неки фирмвери са симболима могу се преузети преко веза на тим страницама. Фирмвери ће садржати **kernelcache** , између осталих датотека.

Да бисте **издвојили** кеш језгра, можете да урадите следеће:

```bash
# Install ipsw tool
brew install blacktop/tap/ipsw

# Extract only the kernelcache from the IPSW
ipsw extract --kernel /path/to/YourFirmware.ipsw -o out/

# You should get something like:
#   out/Firmware/kernelcache.release.iPhoneXX
#   or an IMG4 payload: out/Firmware/kernelcache.release.iPhoneXX.im4p

# If you get an IMG4 payload:
ipsw img4 im4p extract out/Firmware/kernelcache*.im4p -o kcache.raw
```

Још један начин да **издвојите** датотеке јесте да промените наставак из `.ipsw` у `.zip` и **распакујете** архиву.

Након издвајања фирмвера добићете датотеку попут: **`kernelcache.release.iphone14`**. Она је у формату **IMG4** ; занимљиве информације можете издвојити помоћу:

[**pyimg4**](https://github.com/m1stadev/PyIMG4):

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool):

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool):

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

### <span class="translation-source-anchor" id="inspecting-kernelcache"></span>Прегледање кеша језгра

Проверите да ли кеш језгра садржи симболе помоћу

```bash
nm -a kernelcache.release.iphone14.e | wc -l
```

Овим сада можемо да **издвојимо сва проширења** или **оно које вас занима:**

```bash
# List all extensions
kextex -l kernelcache.release.iphone14.e
## Extract com.apple.security.sandbox
kextex -e com.apple.security.sandbox kernelcache.release.iphone14.e

# Extract all
kextex_all kernelcache.release.iphone14.e

# Check the extension for symbols
nm -a binaries/com.apple.security.sandbox | wc -l
```


## <span class="translation-source-anchor" id="recent-vulnerabilities--exploitation-techniques"></span>Недавне рањивости и технике експлоатације

| Godina | CVE | Сажетак |
|------|-----|---------|
| 2024 | **CVE-2024-44243** | Логичка грешка у **`storagekitd`** омогућила је нападачу са привилегијама *root* да региструје злонамерни пакет система датотека који је на крају учитао **непотписани kext**, **заобилазећи заштиту System Integrity Protection (SIP)** и омогућавајући трајно присуство руткита. Исправљено у macOS 14.2 / 15.2. <sup>[[2]](#references)</sup>  |
| 2021 | **CVE-2021-30892** (*Shrootless*) | Инсталациони демон са овлашћењем `com.apple.rootless.install` могао је бити злоупотребљен за извршавање произвољних скрипти након инсталације, онемогућавање SIP-а и учитавање произвољних kext-ова. <sup>[[3]](#references)</sup> |

**Закључци за црвени тим**

1. **Потражите демоне са овлашћењима (`codesign -dvv /path/bin | grep entitlements`) који ступају у интеракцију са Disk Arbitration, Installer или Kext Management.**  
2. **Злоупотреба заобилажења SIP-а готово увек омогућава учитавање kext-а → извршавање кода у језгру**.

**Савети за одбрану**

*Оставите SIP омогућен*, надгледајте позиве `kmutil load`/`kmutil create -n aux` који потичу од бинарних датотека које није направио Apple и упозорите на свако уписивање у `/Library/Extensions`. Догађаји Endpoint Security-ја `ES_EVENT_TYPE_NOTIFY_KEXTLOAD` пружају увид готово у реалном времену.

## <span class="translation-source-anchor" id="debugging-macos-kernel--kexts"></span>Отклањање грешака у језгру macOS-а и kext-овима

Apple препоручује да направите **Kernel Debug Kit (KDK)** који одговара тренутно покренутој верзији система, а затим да повежете **LLDB** преко мрежне сесије **KDP (Kernel Debugging Protocol)** .

### <span class="translation-source-anchor" id="one-shot-local-debug-of-a-panic"></span>Једнократно локално отклањање грешака након панике система

```bash
# Create a symbolication bundle for the latest panic
sudo kdpwrit dump latest.kcdata
kmutil analyze-panic latest.kcdata -o ~/panic_report.txt
```

### <span class="translation-source-anchor" id="live-remote-debugging-from-another-mac"></span>Отклањање грешака уживо на даљину са другог Mac рачунара

1. Преузмите и инсталирајте тачну верзију **KDK** -а за циљни рачунар.
2. Повежите циљни Mac и Mac домаћинским **USB-C или Thunderbolt каблом**.
3. На **циљном рачунару**:

```bash
sudo nvram boot-args="debug=0x100 kdp_match_name=macbook-target"
reboot
```

4. На **рачунару домаћину**:

```bash
lldb
(lldb) kdp-remote "udp://macbook-target"
(lldb) bt  # get backtrace in kernel context
```

### <span class="translation-source-anchor" id="attaching-lldb-to-a-specific-loaded-kext"></span>Повезивање LLDB-а са одређеним учитаним kext-ом

```bash
# Identify load address of the kext
ADDR=$(kmutil showloaded --bundle-identifier com.example.driver | awk '{print $4}')

# Attach
sudo lldb -n kernel_task -o "target modules load --file /Library/Extensions/Example.kext/Contents/MacOS/Example --slide $ADDR"
```

> ℹ️  KDP излаже само интерфејс **само за читање** . За динамичку инструментацију мораћете да закрпите бинарну датотеку на диску, искористите **пресликавање функција језгра** (нпр. `mach_override`) или пребаците управљачки програм у **хипервизор** да бисте добили потпун приступ за читање и писање.

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Безбедност DriverKit-а за macOS — Apple-ов водич за безбедност платформе](https://support.apple.com/guide/security/driverkit-security-seca48c92d43/web)
- [2] [Анализа рањивости CVE-2024-44243, заобилажења заштите System Integrity Protection у macOS-у путем екстензија језгра — блог о безбедности компаније Microsoft](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [3] [Microsoft открива нову рањивост у macOS-у, Shrootless, која би могла да заобиђе заштиту System Integrity Protection — блог о безбедности компаније Microsoft](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)

{{#include ../../../banners/hacktricks-training.md}}
