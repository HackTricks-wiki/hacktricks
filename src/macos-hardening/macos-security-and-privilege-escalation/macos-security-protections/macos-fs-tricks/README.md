# <span class="translation-source-anchor" id="macos-fs-tricks"></span>macOS FS-truuks

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="posix-permissions-combinations"></span>POSIX-toestemmingskombinasies

Vir ’n **gids** beteken die drie toestemmingsbisse iets anders as op ’n gewone lêer. `chmod(1)` noem die uitvoerbis “**soek**” wanneer dit op ’n gids toegepas word:<sup>[[2]](#references)</sup>

> `0100` Vir lêers laat dit die eienaar toe om uit te voer. Vir gidse laat dit die eienaar toe om in die gids te **soek** .

- **lees** – jy kan die gidsinskrywings **opnoem** (die name lys).
- **skryf** – jy kan **inskrywings in die gids skep, hernoem en uitvee** . Let daarop dat dit ’n eienskap van die *bevatte* gids is, nie van die lêer nie: jy kan ’n lêer uitvee wat jy nie kan lees of skryf nie, solank jy na die ouergids kan skryf.
  - Om ’n **subgids** uit te vee, moet dit leeg wees; dit vereis op sy beurt voldoende regte om alles daarin te verwyder.
  - As die gids die **sticky bit** (`S_ISVTX`, soos `/tmp`) het, is dit beperk — POSIX bepaal dat ’n proses dan lêers daarin slegs mag verwyder of hernoem as dit die lêer of die gids besit, of toepaslike voorregte het.<sup>[[1]](#references)</sup>
- **uitvoer / soek** – jy word toegelaat om deur die gids **te navigeer** . Padnaamoplossing vind elke komponent “in die gids wat deur sy voorganger gespesifiseer word”, dus **maak die verlies van soekregte op enige enkele komponent van die padvoorvoegsel alles daaronder onbereikbaar via ’n pad**, selfs al is die eindlêer self wêreldleesbaar.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="dangerous-combinations"></span>Gevaarlike kombinasies

**Hoe om ’n lêer/vouer wat deur root besit word, te oorskryf**, maar:

- Die **eienaar van ’n gids** iewers in die ouerpad is die gebruiker
- Die **eienaar van ’n gids** iewers in die ouerpad is ’n **gebruikersgroep** met **skryftoegang**
- ’n **Gebruikersgroep** het **skryf** toegang tot die **lêer**

Met enige van die vorige kombinasies kan ’n aanvaller ’n **invoeg** **simboliese/harde skakel** by die verwagte pad om ’n bevoorregte arbitrêre skryfbewerking te verkry.

### <span class="translation-source-anchor" id="folder-root-rx-special-case"></span>Spesiale geval: gidswortel R+X

Dit volg direk uit die bogenoemde reël vir padnaamoplossing. As ’n **gids slegs R+X aan root verleen**, is die lêers daarin *via ’n pad* vir almal anders onbereikbaar — maar die **lêers se eie toestemmingsbisse kan steeds ruim wees**. Die gids is die enigste hindernis.

Enige metode waarmee jy die lêer **uit daardie gids kan kry** — ’n bevoorregte proses wat ’n pad wat deur ’n aanvaller gekies is **skuif/hernoem/kopieer** na ’n ligging waardeur jy *kan* navigeer — maak dus arbitrêre lees moontlik, sonder dat jy ooit die lêer se eie modus hoef te omseil:

```bash
# Reproduce the primitive locally
sudo mkdir -p /tmp/locked && sudo chmod 700 /tmp/locked
sudo sh -c 'echo secret > /tmp/locked/data.txt; chmod 644 /tmp/locked/data.txt'

ls -l /tmp/locked/data.txt   # Permission denied: cannot even stat through the directory
cat /tmp/locked/data.txt     # Permission denied

# The file itself is mode 644 - only the parent directory's search bit blocks you.
sudo ls -l /tmp/locked/
```

Soek na bevoorregte lêerverskuiwers (installeerders, logrotasieprogramme, ongeluk-/diagnostiekversamelaars, rugsteun- en “uitvoer”-funksies) wat ’n bronpad van ’n gebruiker met laer voorregte aanvaar.

## <span class="translation-source-anchor" id="symbolic-link--hard-link"></span>Simboliese skakel / harde skakel

### <span class="translation-source-anchor" id="permissive-filefolder"></span>Ruim toegelate lêer/vouer

As ’n bevoorregte proses data skryf na ’n **lêer** wat deur ’n **gebruiker met laer voorregte** **beheer** kan word, of wat voorheen deur ’n gebruiker met laer voorregte **geskep** kon gewees het. Die gebruiker kan dit eenvoudig via ’n simboliese of harde skakel **na ’n ander lêer laat wys** , en die bevoorregte proses sal na daardie lêer skryf.

Kyk in die ander afdelings waar ’n aanvaller **’n arbitrêre skryfbewerking kan misbruik om voorregte te verhoog**.

### <span class="translation-source-anchor" id="open-o_nofollow"></span>Maak `O_NOFOLLOW` oop

Volgens [`open(2)`](https://keith.github.io/xcode-man-pages/open.2.html): *"As `O_NOFOLLOW` in die masker gebruik word en die teikenlêer wat aan `open()` deurgegee word ’n simboliese skakel is, sal `open()` misluk."* Slegs die **laaste** komponent word nagegaan — elke **tussenliggende** komponent word steeds opgelos en gevolg. ’n Ontwikkelaar wat dus ’n skryfbewerking met `O_NOFOLLOW` “beskerm” het, kan steeds aangeval word deur ’n simboliese skakel in enige **ouergids** van die teikenpad te plaas.<sup>[[3]](#references)</sup>

Dieselfde manbladsy dokumenteer die vlae wat daardie gaping werklik sluit:<sup>[[3]](#references)</sup>

- **`O_NOFOLLOW_ANY`** — *"as ... enige komponent van die pad wat aan `open()` deurgegee word ’n simboliese skakel is, sal `open()` misluk."*
- **`O_RESOLVE_BENEATH`** — *"as ... die gespesifiseerde padresolusie buite die gids wat met die fd geassosieer word, uitkom, sal `openat()` misluk."*

Andersins is `openat()` relatief tot ’n gids-FD wat jy reeds gevalideer het, of `realpath()` + hergelding, die oorblywende maniere om middelpad-simboliese-skakel-omruilings te voorkom.

## .fileloc

Lêers met die **`.fileloc`** -uitbreiding kan na ander toepassings of binaries wys, sodat die toepassing/binêre lêer uitgevoer word wanneer hulle oopgemaak word.\
Voorbeeld:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>URL</key>
    <string>file:///System/Applications/Calculator.app</string>
    <key>URLPrefix</key>
    <integer>0</integer>
</dict>
</plist>
```

## <span class="translation-source-anchor" id="file-descriptors"></span>Lêerbeskrywers

### <span class="translation-source-anchor" id="leak-fd-no-o_cloexec"></span>FD-lek (geen `O_CLOEXEC` nie)

As ’n oproep na `open` nie die vlag `O_CLOEXEC` het nie, sal die lêerbeskrywer deur die kinderproses geërf word. Dus, as ’n bevoorregte proses ’n bevoorregte lêer oopmaak en ’n proses uitvoer wat deur die aanvaller beheer word, sal die aanvaller **die FD na die bevoorregte lêer erf**.

Die kanonieke voorbeeld is die **`DYLD_PRINT_TO_FILE`-LPE in OS X 10.10** ([SektionEins](https://www.sektioneins.de/en/blog/15-07-07-dyld_print_to_file_lpe.html)):<sup>[[4]](#references)</sup>

- `dyld` het `DYLD_PRINT_TO_FILE=/path` gehoorsaam, selfs in **beperkte (suid root-)binaries**, omdat daardie spesifieke veranderlike buite `processDyldEnvironmentVariable()` ontleed is.
- Dit het `open(loggingPath, O_WRONLY | O_CREAT | O_APPEND, 0644)` uitgevoer en dus **’n lêer in wortelbesit op ’n arbitrêre pad geskep**.
- Die FD is **nooit gesluit nie en het geen close-on-exec-vlag gehad nie**, dus het elke kinderproses van die suid-binêre lêer ’n **skryfbare FD na ’n lêer in wortelbesit geërf**.
- Deur byvoorbeeld `DYLD_PRINT_TO_FILE=/etc/target suid_binary` uit te voer en dan die geërfde FD-nommer in die kinderproses te lees, kon arbitrêre skryfbewerkings in wortelbesit gedoen word; `fcntl(fd, F_SETFL, 0)` het selfs `O_APPEND` uitgevee sodat die inhoud oorskryf kon word eerder as aangevul.

Dieselfde patroon kom voor wanneer ’n bevoorregte proses ’n lêer oopmaak **voordat** dit iets wat jy beheer `exec` (uitvoer) (hulpgereedskap, `crontab`-agtige redigeerders wat via `$EDITOR` aangeroep word, log-/ontfoutingslêers wat vanaf ’n omgewingsveranderlikepad oopgemaak word...). Lys die FD’s wat jy geërf het met:

```bash
# From inside the child process
ls -l /dev/fd/
# or
lsof -p $$
```

Enigiets bo `2` wat na ’n lêer wys wat jy nie self kan oopmaak nie, is ’n primitief vir arbitrêre skryf- (of lees-)toegang.

## <span class="translation-source-anchor" id="avoid-quarantine-xattrs-tricks"></span>Vermy truuks met kwarantyn-xattrs

### <span class="translation-source-anchor" id="remove-it"></span>Verwyder dit

```bash
xattr -d com.apple.quarantine /path/to/file_or_app
```

### <span class="translation-source-anchor" id="uchg--uchange--uimmutable-flag"></span>uchg / uchange / uimmutable-vlag

As ’n lêer/vouer hierdie onveranderlike kenmerk het, sal dit nie moontlik wees om ’n xattr daarop te plaas nie

```bash
echo asd > /tmp/asd
chflags uchg /tmp/asd # "chflags uchange /tmp/asd" or "chflags uimmutable /tmp/asd"
xattr -w com.apple.quarantine "" /tmp/asd
xattr: [Errno 1] Operation not permitted: '/tmp/asd'

ls -lO /tmp/asd
# check the "uchg" in the output
```

### <span class="translation-source-anchor" id="file-systems-without-xattr-support"></span>Lêerstelsels sonder xattr-ondersteuning

Nie elke lêerstelsel wat macOS kan aankoppel, stoor **uitgebreide kenmerke** inheems nie. HFS+ en APFS doen dit; **FAT32, exFAT en (die meeste) NFS-aankoppelings doen dit nie** — macOS boots dit na deur ’n **AppleDouble** -bylêer met die naam `._<filename>` te skryf ([The Eclectic Light Company](https://eclecticlight.co/2018/01/12/which-file-systems-and-cloud-services-preserve-extended-attributes/)).<sup>[[5]](#references)</sup>

Dit is belangrik vir kwarantyn, want die xattr bly slegs behoue as dit werklik op dieselfde volume geskryf **en teruggelees** kan word:

```bash
# Check whether a mount point round-trips xattrs at all
xattr -w com.apple.quarantine "0081;00000000;test;" /Volumes/SOMEUSB/file
xattr -p com.apple.quarantine /Volumes/SOMEUSB/file
ls -a /Volumes/SOMEUSB/          # look for the ._file AppleDouble companion
```

As die volume later gelees word via ’n pad wat die `._`-metgesel ignoreer (of as die metgesel verwyder of geskrap word), kom die lêer aan **sonder ’n kwarantynvlag** — en ’n ongekwarantyneerde `.app` is genoeg om uit die App Sandbox te ontsnap, soos bespreek in [macOS-sandboksontfouting en -omseiling](../macos-sandbox/macos-sandbox-debug-and-bypass/README.md#bypassing-quarantine-attribute).

### <span class="translation-source-anchor" id="writeextattr-acl-and-appledouble-quarantine-behavior"></span>writeextattr-ACL en AppleDouble-kwarantyngedrag

Vir die `writeextattr`-ACL-voorbeeld, die `com.apple.acl.text`-AppleDouble-meganisme, en die stappe om die bylêer te skep en te valideer, sien [Reproduksie van AppleDouble-/ACL-kwarantynomseiling](macos-appledouble-acl-quarantine-bypass.md).

## <span class="translation-source-anchor" id="bypass-signature-checks"></span>Omseil handtekeningkontroles

### <span class="translation-source-anchor" id="bypass-platform-binaries-checks"></span>Omseil platformbinêre kontroles

Sommige sekuriteitskontroles kyk of die binêre lêer ’n **platformbinêre lêer** is, byvoorbeeld om ’n verbinding met ’n XPC-diens toe te laat. Soos egter uit die omseiling in https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/ blyk, is dit moontlik om hierdie kontrole te omseil deur ’n platformbinêre lêer (soos /bin/ls) te bekom en die ontginning via dyld in te spuit met behulp van ’n omgewingsveranderlike omgewingsveranderlike `DYLD_INSERT_LIBRARIES`.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="bypass-flags-cs_require_lv-and-cs_forced_lv"></span>Omseil die vlae `CS_REQUIRE_LV` en `CS_FORCED_LV`

Dit is moontlik vir ’n binêre lêer wat tans loop om sy eie vlae te wysig en kontroles te omseil met kode soos:<sup>[[7]](#references)</sup>

```c
// Code from https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/
int pid = getpid();
NSString *exePath = NSProcessInfo.processInfo.arguments[0];

uint32_t status = SecTaskGetCodeSignStatus(SecTaskCreateFromSelf(0));
status |= 0x2000; // CS_REQUIRE_LV
csops(pid, 9, &status, 4); // CS_OPS_SET_STATUS

status = SecTaskGetCodeSignStatus(SecTaskCreateFromSelf(0));
NSLog(@"=====Inject successfully into %d(%@), csflags=0x%x", pid, exePath, status);
```



## <span class="translation-source-anchor" id="bypass-code-signatures"></span>Omseil kodesignature

Bundels bevat die lêer **`_CodeSignature/CodeResources`** wat die **hash** van elke enkele **lêer** in die **bundel** bevat. Let daarop dat die hash van CodeResources ook **in die uitvoerbare lêer ingebed** is, so ons kan ook nie daarmee peuter nie.

Daar is egter sekere lêers waarvan die handtekening nie nagegaan word nie; hulle het die sleutel omit in die plist, soos:

```xml
<dict>
...
	<key>rules</key>
	<dict>
...
		<key>^Resources/.*\.lproj/locversion.plist$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>1100</real>
		</dict>
...
	</dict>
	<key>rules2</key>
...
		<key>^(.*/index.html)?\.DS_Store$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>2000</real>
		</dict>
...
		<key>^PkgInfo$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>20</real>
		</dict>
...
		<key>^Resources/.*\.lproj/locversion.plist$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>1100</real>
		</dict>
...
</dict>
```

Dit is moontlik om die handtekening van ’n hulpbron vanaf die opdragreël te bereken met:

```bash
openssl dgst -binary -sha1 /System/Cryptexes/App/System/Applications/Safari.app/Contents/Resources/AppIcon.icns | openssl base64
```

## <span class="translation-source-anchor" id="mount-dmgs"></span>Koppel DMG’s aan

’n Gebruiker kan ’n pasgemaakte DMG aankoppel, selfs bo-op sekere bestaande vouers. Só kan jy ’n pasgemaakte DMG-pakket met pasgemaakte inhoud skep:

```bash
# Create the volume
hdiutil create /private/tmp/tmp.dmg -size 2m -ov -volname CustomVolName -fs APFS 1>/dev/null
mkdir /private/tmp/mnt

# Mount it
hdiutil attach -mountpoint /private/tmp/mnt /private/tmp/tmp.dmg 1>/dev/null

# Add custom content to the volume
mkdir /private/tmp/mnt/custom_folder
echo "hello" > /private/tmp/mnt/custom_folder/custom_file

# Detach it
hdiutil detach /private/tmp/mnt 1>/dev/null

# Next time you mount it, it will have the custom content you wrote

# You can also create a dmg from an app using:
hdiutil create -srcfolder justsome.app justsome.dmg
```

Gewoonlik monteer macOS skywe deur met die Mach-diens `com.apple.DiskArbitrarion.diskarbitrariond` te kommunikeer (verskaf deur `/usr/libexec/diskarbitrationd`). As jy die parameter `-d` by die LaunchDaemons-plistlêer voeg en dit herbegin, sal dit logs in `/var/log/diskarbitrationd.log` stoor.\
Dit is egter moontlik om nutsmiddels soos `hdik` en `hdiutil` te gebruik om direk met die `com.apple.driver.DiskImages`-kext te kommunikeer.

## <span class="translation-source-anchor" id="arbitrary-writes"></span>Willekeurige skryfbewerkings

### <span class="translation-source-anchor" id="periodic-sh-scripts"></span>Periodieke sh-skripte

As jou skrip as ’n **shell-skrip** geïnterpreteer kan word, kan jy die **`/etc/periodic/daily/999.local`** -shell-skrip oorskryf, wat elke dag uitgevoer sal word.

Jy kan die uitvoering van hierdie skrip **namaak** met: **`sudo periodic daily`**

### <span class="translation-source-anchor" id="daemons"></span>Daemone

Skryf ’n willekeurige **LaunchDaemon** , soos **`/Library/LaunchDaemons/xyz.hacktricks.privesc.plist`** , met ’n plist wat ’n willekeurige skrip uitvoer, soos:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
    <dict>
        <key>Label</key>
        <string>com.sample.Load</string>
        <key>ProgramArguments</key>
        <array>
            <string>/Applications/Scripts/privesc.sh</string>
        </array>
        <key>RunAtLoad</key>
        <true/>
    </dict>
</plist>
```

Genereer bloot die skrip `/Applications/Scripts/privesc.sh` met die **opdragte** wat jy as root wil uitvoer.

### <span class="translation-source-anchor" id="sudoers-file"></span>Sudoers-lêer

As jy **willekeurig kan skryf**, kan jy ’n lêer in die vouer **`/etc/sudoers.d/`** skep wat jou **sudo** -regte verleen.

### <span class="translation-source-anchor" id="path-files"></span>PATH-lêers

Die lêer **`/etc/paths`** is een van die belangrikste plekke wat die PATH-omgewingsveranderlike invul. Jy moet root wees om dit te oorskryf, maar as ’n skrip van ’n **bevoorregte proses** ’n **opdrag sonder die volledige pad** uitvoer, kan jy dit moontlik **kaap** deur hierdie lêer te wysig.

Jy kan ook lêers in **`/etc/paths.d`** skryf om nuwe vouers by die `PATH`-omgewingsveranderlike te voeg.

### cups-files.conf

Hierdie tegniek is in [hierdie uiteensetting](https://www.kandji.io/blog/macos-audit-story-part1) gebruik.<sup>[[8]](#references)</sup>

Skep die lêer `/etc/cups/cups-files.conf` met die volgende inhoud:

```
ErrorLog /etc/sudoers.d/lpe
LogFilePerm 777
<some junk>
```

Dit sal die lêer `/etc/sudoers.d/lpe` met toestemmings 777 skep. Die ekstra gemors aan die einde veroorsaak dat die foutlog geskep word.

Skryf dan die nodige konfigurasie in `/etc/sudoers.d/lpe` om regte te eskaleer, soos `%staff ALL=(ALL) NOPASSWD:ALL`.

Wysig dan weer die lêer `/etc/cups/cups-files.conf` en stel `LogFilePerm 700` in, sodat die nuwe sudoers-lêer geldig word wanneer jy `cupsctl` uitvoer.

### <span class="translation-source-anchor" id="sandbox-escape"></span>Sandbox-ontsnapping

Dit is moontlik om met ’n willekeurige FS-skryfbewerking uit die macOS-sandbox te ontsnap. Vir ’n paar voorbeelde, kyk na die bladsy [macOS Auto Start](../../../../macos-auto-start-locations.md), maar ’n algemene metode is om ’n Terminal-voorkeurlêer in `~/Library/Preferences/com.apple.Terminal.plist` te skryf wat ’n opdrag tydens opstart uitvoer, en dit met `open` aan te roep.

## <span class="translation-source-anchor" id="generate-writable-files-as-other-users"></span>Skep skryfbare lêers as ander gebruikers

’n Baie algemene privesc-primitief is om ’n **bevoorregte proses ’n lêer vir jou te laat skep** in ’n gids wat jy beheer, en dan **skryftoegang** tot daardie lêer te behou. Twee bestanddele is nodig:

1. ’n Gids wat jy besit (of waar jy ’n **oorerfbare ACL** kan instel), sodat enigiets wat daarin geskep word jou toestemmings erf.
2. ’n Bevoorregte/`suid`-proses wat jy kan vertel **waar** om ’n lêer te skep — tipies deur ’n ontfoutings-/log-omgewingsveranderlike, ’n konfigurasielêer of ’n helper se XPC-API.

Die **oorerfbare ACL** -deel maak die geskepte lêer deur jou skryfbaar, selfs al word dit deur ’n ander gebruiker besit. Die `file_inherit`-/`directory_inherit`-oorerwingsvlae word in [`chmod(1)`](https://keith.github.io/xcode-man-pages/chmod.1.html) gedokumenteer:<sup>[[2]](#references)</sup>

```bash
DIRNAME=/tmp/inherit_test
mkdir -p "$DIRNAME"

# file_inherit + directory_inherit => everything created inside is writable by me
chmod +a "$(whoami) allow read,write,append,execute,readattr,writeattr,readextattr,writeextattr,chown,delete,writesecurity,readsecurity,list,search,add_file,add_subdirectory,delete_child,file_inherit,directory_inherit" "$DIRNAME"

ls -lde "$DIRNAME"   # confirm the ACE is present
```

Nou is enige lêer wat ’n bevoorregte proses binne `$DIRNAME` skep, **deur jou skryfbaar**. As daardie gids ook ’n plek is waaruit later **as root uitgevoer word** (`/etc/periodic/*`, `/etc/cron.d`, `/etc/sudoers.d`, ’n LaunchDaemon-gids...), is dit ’n direkte root-escalasie. Sien die afdelings [Sudoers-lêer](#sudoers-file) en [cups-files.conf](#cups-filesconf) hierbo vir wat om te skryf sodra jy die lêer het.

Vir ’n volledige uitgewerkte voorbeeld van die ketting “omgewingsveranderlike laat ’n root-proses ’n lêer skep, en die FD lek na jou”, sien [FD-lek (geen `O_CLOEXEC`)](#leak-fd-no-o_cloexec) hierbo.

## <span class="translation-source-anchor" id="posix-shared-memory"></span>POSIX-gedeelde geheue

**POSIX-gedeelde geheue** stel prosesse in POSIX-voldoenende bedryfstelsels in staat om toegang tot ’n gemeenskaplike geheuegebied te verkry, wat vinniger kommunikasie moontlik maak as ander metodes vir interproseskommunikasie. Dit behels dat ’n gedeelde geheue-objek met `shm_open()` geskep of oopgemaak word, die grootte daarvan met `ftruncate()` ingestel word, en dit met `mmap()` in die proses se adresruimte gekarteer word. Prosesse kan dan direk uit hierdie geheuegebied lees en daarin skryf. Om gelyktydige toegang te bestuur en datakorrupsie te voorkom, word sinchronisasiemeganismes soos mutexes of semafore dikwels gebruik. Laastens ontkoppel en sluit prosesse die gedeelde geheue met `munmap()` en `close()`, en verwyder hulle die geheue-objek opsioneel met `shm_unlink()`. Hierdie stelsel is besonder doeltreffend vir vinnige IPC in omgewings waar verskeie prosesse vinnig toegang tot gedeelde data moet verkry.

<details>

<summary>Kodevoorbeeld van produsent</summary>

```c
// gcc producer.c -o producer -lrt
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

int main() {
    const char *name = "/my_shared_memory";
    const int SIZE = 4096; // Size of the shared memory object

    // Create the shared memory object
    int shm_fd = shm_open(name, O_CREAT | O_RDWR, 0666);
    if (shm_fd == -1) {
        perror("shm_open");
        return EXIT_FAILURE;
    }

    // Configure the size of the shared memory object
    if (ftruncate(shm_fd, SIZE) == -1) {
        perror("ftruncate");
        return EXIT_FAILURE;
    }

    // Memory map the shared memory
    void *ptr = mmap(0, SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (ptr == MAP_FAILED) {
        perror("mmap");
        return EXIT_FAILURE;
    }

    // Write to the shared memory
    sprintf(ptr, "Hello from Producer!");

    // Unmap and close, but do not unlink
    munmap(ptr, SIZE);
    close(shm_fd);

    return 0;
}
```

</details>

<details>

<summary>Kodevoorbeeld van verbruiker</summary>

```c
// gcc consumer.c -o consumer -lrt
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

int main() {
    const char *name = "/my_shared_memory";
    const int SIZE = 4096; // Size of the shared memory object

    // Open the shared memory object
    int shm_fd = shm_open(name, O_RDONLY, 0666);
    if (shm_fd == -1) {
        perror("shm_open");
        return EXIT_FAILURE;
    }

    // Memory map the shared memory
    void *ptr = mmap(0, SIZE, PROT_READ, MAP_SHARED, shm_fd, 0);
    if (ptr == MAP_FAILED) {
        perror("mmap");
        return EXIT_FAILURE;
    }

    // Read from the shared memory
    printf("Consumer received: %s\n", (char *)ptr);

    // Cleanup
    munmap(ptr, SIZE);
    close(shm_fd);
    shm_unlink(name); // Optionally unlink

    return 0;
}

```

</details>

## <span class="translation-source-anchor" id="macos-guarded-descriptors"></span>macOS-bewaakte beskrywings

**macOS-bewaakte beskrywings** is ’n sekuriteitsfunksie wat in macOS bekendgestel is om die veiligheid en betroubaarheid van **lêerbeskrywerbewerkings** in gebruikerstoepassings te verbeter. Hierdie bewaakte beskrywings bied ’n manier om spesifieke beperkings of “bewakings” met lêerbeskrywers te assosieer, wat deur die kern afgedwing word.

Hierdie funksie is veral nuttig om sekere klasse sekuriteitskwesbaarhede te voorkom, soos **ongemagtigde lêertoegang** of **wedlooptoestande**. Hierdie kwesbaarhede kom byvoorbeeld voor wanneer ’n draad toegang tot ’n lêerbeskrywing verkry en sodoende **’n ander kwesbare draad toegang daartoe gee** , of wanneer ’n lêerbeskrywer deur ’n kwesbare kindproses **geërf** word. Sommige funksies wat met hierdie funksionaliteit verband hou, is:

- `guarded_open_np`: Maak ’n lêerbeskrywer met ’n bewaking oop
- `guarded_close_np`: Maak dit toe
- `change_fdguard_np`: Verander wagvlae op ’n lêerbeskrywer (selfs om die wagbeskerming te verwyder)

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [POSIX.1-2024 — Basisdefinisies, hfst. 4 (Lêertoegangstoestemmings, Gidsbeskerming, Padnaamresolusie)](https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap04.html)
- [2] [`chmod(1)`-manblad](https://keith.github.io/xcode-man-pages/chmod.1.html) (gids se soek-/uitvoerbis, ACL-erflikheidsvlae)
- [3] [`open(2)`-manblad](https://keith.github.io/xcode-man-pages/open.2.html) (`O_NOFOLLOW`, `O_NOFOLLOW_ANY`, `O_RESOLVE_BENEATH`)
- [4] [SektionEins - DYLD_PRINT_TO_FILE plaaslike voorregverhoging in OS X 10.10](https://www.sektioneins.de/en/blog/15-07-07-dyld_print_to_file_lpe.html) (uitgelekte FD sonder close-on-exec)
- [5] [The Eclectic Light Company - Watter lêerstelsels en wolkdienste behou uitgebreide eienskappe?](https://eclecticlight.co/2018/01/12/which-file-systems-and-cloud-services-preserve-extended-attributes/)
- [7] [Mickey (Jhftss) - ’n Nuwe era van macOS-sandboksontsnappings](https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/)
- [8] [Kandji - Onthulling van Apple-kwesbaarhede: Die ouditverhaal van diskarbitrationd en storagekitd, deel 1](https://www.kandji.io/blog/macos-audit-story-part1)

{{#include ../../../../banners/hacktricks-training.md}}
