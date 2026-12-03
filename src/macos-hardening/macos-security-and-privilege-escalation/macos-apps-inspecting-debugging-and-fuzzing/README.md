# <span class="translation-source-anchor" id="macos-aplikacije--inspekcija-debagovanje-i-fuzzing"></span><span class="translation-source-anchor" id="macos-apps---inspecting-debugging-and-fuzzing"></span>macOS aplikacije - inspekcija, otklanjanje grešaka i fuzzing

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="static-analysis"></span>Statička analiza

### otool & objdump & nm

```bash
otool -L /bin/ls #List dynamically linked libraries
otool -tv /bin/ps #Decompile application
```

```bash
objdump -m --dylibs-used /bin/ls #List dynamically linked libraries
objdump -m -h /bin/ls # Get headers information
objdump -m --syms /bin/ls # Check if the symbol table exists to get function names
objdump -m --full-contents /bin/ls # Dump every section
objdump -d /bin/ls # Dissasemble the binary
objdump --disassemble-symbols=_hello --x86-asm-syntax=intel toolsdemo #Disassemble a function using intel flavour
```

```bash
nm -m ./tccd # List of symbols
```

### <span class="translation-source-anchor" id="disarm-old-jtool2"></span>Disarm (stari jtool2)

Možete [**preuzeti disarm odavde**](https://newosxbook.com/tools/disarm.html).

> [!TIP]
> Imajte na umu da **`disarm`** može da radi i sa komprimovanim IM4P datotekama (kao što je `kernelcache`) i da izdvoji samo potrebne delove ili čak analizira potrebni deo bez njegovog izdvajanja.

```bash
export JCOLOR=1
ARCH=arm64e disarm -c -i -I --signature /path/bin # Get bin info and signature
ARCH=arm64e disarm -c -l /path/bin # Get binary sections
ARCH=arm64e disarm -c -L /path/bin # Get binary commands (dependencies included)
ARCH=arm64e disarm -c -S /path/bin # Get symbols (func names, strings...)
ARCH=arm64e disarm -c -d /path/bin # Get disasembled

disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache
JDEBUG=1 disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache with debug info
disarm -r "code signature" /bin/ps # Check code signature of a binary
disarm -e "code signature" /bin/ps # Extract code signature of a binary
```


### Codesign / ldid

> [!TIP]
> **`Codesign`** se može pronaći u **macOS-u**, dok se **`ldid`** može pronaći u **iOS-u**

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

# Get signature info
ldid -h <binary>

# Get entitlements
ldid -e <binary>

# Change entilements
## /tmp/entl.xml is a XML file with the new entitlements to add
ldid -S/tmp/entl.xml <binary>
```

### SuspiciousPackage

[**SuspiciousPackage**](https://mothersruin.com/software/SuspiciousPackage/get.html) је алат користан за преглед **.pkg** датотека (инсталатера) и увид у њихов садржај пре инсталирања.\
Ови инсталатери садрже bash скрипте `preinstall` и `postinstall` које аутори малвера обично злоупотребљавају да би **одржали** **малвер** **на** **систему**.

### hdiutil

Овај алат **монтира** датотеке Apple слика дискова (`.dmg`) како би могле да се прегледају пре покретања било чега:

```bash
hdiutil attach ~/Downloads/Firefox\ 58.0.2.dmg
```

Montiraće se u `/Volumes`

### <span class="translation-source-anchor" id="packed-binaries"></span>Pakovani binarni fajlovi

- Proverite da li imaju visoku entropiju
- Proverite stringove (ako gotovo da nema razumljivih stringova, binarni fajl je pakovan)
- UPX paker za macOS generiše odeljak pod nazivom `__XHDR`.

## <span class="translation-source-anchor" id="statička-objective-c-analiza"></span><span class="translation-source-anchor" id="static-objective-c-analysis"></span>Statička analiza Objective-C-a

### <span class="translation-source-anchor" id="metadata"></span>Metapodaci

> [!CAUTION]
> Imajte na umu da programi napisani u Objective-C-u **zadržavaju** deklaracije svojih klasa **kada se** **kompajliraju** u [Mach-O binarne fajlove](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md). Takve deklaracije klasa **obuhvataju** nazive i tipove:

- Definisanih interfejsa
- Metoda interfejsa
- Promenljivih instanci interfejsa
- Definisanih protokola

Imajte na umu da ova imena mogu biti zamagljena kako bi se otežala reverzna analiza binarnog fajla.

### <span class="translation-source-anchor" id="function-calling"></span>Pozivanje funkcija

Kada se pozove funkcija u binarnom fajlu koji koristi Objective-C, kompajlirani kod će umesto pozivanja te funkcije pozvati **`objc_msgSend`**. Ona će zatim pozvati konačnu funkciju:

![Metapodaci - Pozivanje funkcija: Kada se pozove funkcija u binarnom fajlu koji koristi Objective-C, kompajlirani kod će umesto pozivanja te funkcije pozvati objc msgSend . Ona će zatim...](<../../../images/image (305).png>)

Parametri koje ova funkcija očekuje su:

- Prvi parametar (**self**) je „pokazivač koji pokazuje na **instancu klase koja treba da primi poruku**“. Jednostavnije rečeno, to je objekat nad kojim se poziva metoda. Ako je metoda klasna metoda, ovo će biti instanca objekta klase (kao celine), dok će za metodu instance self pokazivati na instancu klase kreiranu kao objekat.
- Drugi parametar, (**op**), jeste „selektor metode koja obrađuje poruku“. Jednostavnije rečeno, to je samo **naziv metode.**
- Preostali parametri su sve **vrednosti koje metoda zahteva** (op).

Pogledajte kako da lako **dobijete ove informacije pomoću `lldb`-a u ARM64** na ovoj stranici:


{{#ref}}
arm64-basic-assembly.md
{{#endref}}

x64:

| **Argument**      | **Registar**                                                    | **(za) objc_msgSend**                                  |
| ----------------- | --------------------------------------------------------------- | ------------------------------------------------------ |
| **1. argument**   | **rdi**                                                         | **self: objekat nad kojim se poziva metoda**           |
| **2. argument**   | **rsi**                                                         | **op: naziv metode**                                   |
| **3. argument**   | **rdx**                                                         | **1. argument metode**                                 |
| **4. argument**   | **rcx**                                                         | **2. argument metode**                                 |
| **5. argument**   | **r8**                                                          | **3. argument metode**                                 |
| **6. argument**   | **r9**                                                          | **4. argument metode**                                 |
| **7. i naredni argumenti** | <p><strong>rsp+</strong><br><strong>(na steku)</strong></p> | **5. i naredni argumenti metode**                      |

### <span class="translation-source-anchor" id="izdvajanje-objectivec-metapodataka"></span><span class="translation-source-anchor" id="dump-objectivec-metadata"></span>Izbacivanje ObjectiveC metapodataka

### Dynadump

[**Dynadump**](https://github.com/DerekSelander/dynadump) je alat za class-dump Objective-C binarnih fajlova. Na GitHub-u se navodi da radi sa dylib-ovima, ali radi i sa izvršnim fajlovima.

```bash
./dynadump dump /path/to/bin
```

U vreme pisanja, ovo je **trenutno ono što najbolje funkcioniše**.

#### <span class="translation-source-anchor" id="uobičajeni-alati"></span><span class="translation-source-anchor" id="regular-tools"></span>Standardni alati

```bash
nm --dyldinfo-only /path/to/bin
otool -ov /path/to/bin
objdump --macho --objc-meta-data /path/to/bin
```

#### class-dump

[**class-dump**](https://github.com/nygard/class-dump/) je originalni alat za generisanje deklaracija klasa, kategorija i protokola u formatiranom Objective-C kodu.

Star je i više se ne održava, pa verovatno neće ispravno raditi.

#### ICDump

[**iCDump**](https://github.com/romainthomas/iCDump) je savremen i višeplatformski alat za dump klasa u Objective-C-u. U poređenju sa postojećim alatima, iCDump može da radi nezavisno od Apple ekosistema i pruža Python povezivanja.

```python
import icdump
metadata = icdump.objc.parse("/path/to/bin")

print(metadata.to_decl())
```

## <span class="translation-source-anchor" id="static-swift-analysis"></span>Statička analiza Swift-a

Kod Swift binarnih datoteka, zbog kompatibilnosti sa Objective-C-jem, ponekad možete izdvojiti deklaracije pomoću alata [class-dump](https://github.com/nygard/class-dump/), ali ne uvek.

Pomoću komandnih linija **`jtool -l`** ili **`otool -l`** moguće je pronaći nekoliko odeljaka koji počinju prefiksom **`__swift5`**:

```bash
jtool2 -l /Applications/Stocks.app/Contents/MacOS/Stocks
LC 00: LC_SEGMENT_64              Mem: 0x000000000-0x100000000    __PAGEZERO
LC 01: LC_SEGMENT_64              Mem: 0x100000000-0x100028000    __TEXT
    [...]
    Mem: 0x100026630-0x100026d54        __TEXT.__swift5_typeref
    Mem: 0x100026d60-0x100027061        __TEXT.__swift5_reflstr
    Mem: 0x100027064-0x1000274cc        __TEXT.__swift5_fieldmd
    Mem: 0x1000274cc-0x100027608        __TEXT.__swift5_capture
    [...]
```

Dodatne informacije o [**informacijama sačuvanim u ovim odeljcima možete pronaći u ovom blog-postu**](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html).<sup>[[5]](#references)</sup>

Pored toga, **Swift binarni fajlovi mogu imati simbole** (na primer, biblioteke moraju da čuvaju simbole kako bi njihove funkcije mogle da budu pozvane). **Simboli obično sadrže informacije o nazivu funkcije** i atributima u ružnom obliku, pa su veoma korisni, a postoje i „**demangler-i“** koji mogu da dobiju originalni naziv:

```bash
# Ghidra plugin
https://github.com/ghidraninja/ghidra_scripts/blob/master/swift_demangler.py

# Swift cli
swift demangle
```

## <span class="translation-source-anchor" id="dynamic-analysis"></span>Dinamička analiza

> [!WARNING]
> **Nemojte podrazumevano isključivati SIP kao korak za otklanjanje grešaka.** Razvojne verzije sa `com.apple.security.get-task-allow` mogu da se otklanjaju uz uključen SIP. Proverite cilj pomoću `codesign -d --entitlements :- /path/to/binary` pre nego što pokušate da koristite LLDB. Samo pravo za debugger ne omogućava pristup ciljevima zaštićenim SIP-om.<sup>[[15]](#references)</sup>
>
> Distribuirana aplikacija sa pojačanim režimom izvršavanja obično izostavlja `get-task-allow` i blokira povezivanje. Ako je moguće, koristite verziju za otklanjanje grešaka koju je obezbedio razvojni tim; ponovno potpisivanje privremene kopije može da promeni ponašanje koje se testira. Ako je zaštićeni cilj potrebno testirati uz isključen SIP, koristite namenski testni računar ili VM, a ne računar na koji se oslanjate.<sup>[[16]](#references)</sup>
>
> Ranije smernice za zaštićeni cilj u izolovanom testnom okruženju navodile su sledeće alternative:
>
> Imajte u vidu da SIP mora biti isključen da bi se otklanjale greške u binarnim datotekama (`csrutil disable` ili `csrutil enable --without debug`), ili treba kopirati binarne datoteke u privremenu fasciklu i ukloniti potpis pomoću `codesign --remove-signature <binary-path>`, ili dozvoliti otklanjanje grešaka u binarnoj datoteci (možete koristiti [ovu skriptu](https://gist.github.com/carlospolop/a66b8d72bb8f43913c4b5ae45672578b))
>
> Ovo nije opšti zahtev za SIP: prednost dajte razvojnoj verziji za otklanjanje grešaka i imajte u vidu da kopiranje ili menjanje potpisa može da izmeni ponašanje koje se testira.

> [!WARNING]
> Imajte u vidu da za **instrumentiranje sistemskih binarnih datoteka** (kao što je `cloudconfigurationd`) u macOS-u **SIP mora biti isključen** (samo uklanjanje potpisa neće biti dovoljno).

### <span class="translation-source-anchor" id="apis"></span>API-ji

macOS izlaže neke zanimljive API-je koji pružaju informacije o procesima:

- `proc_info`: Ovo je glavni API koji pruža mnogo informacija o svakom procesu. Potreban vam je root pristup da biste dobili informacije o drugim procesima, ali vam nisu potrebna posebna prava ili mach portovi.
- `libsysmon.dylib`: Izlaže informacije o procesima putem XPC funkcija, ali pozivaocima je potrebno pravo `com.apple.sysmond.client`.

### <span class="translation-source-anchor" id="stackshot--microstackshots"></span>Stackshot i microstackshots

**Stackshotting** je tehnika koja se koristi za hvatanje stanja procesa, uključujući stekove poziva svih pokrenutih niti. Ovo je naročito korisno za otklanjanje grešaka, analizu performansi i razumevanje ponašanja sistema u određenom trenutku. Na iOS-u i macOS-u stackshotting se može obavljati pomoću nekoliko alata i metoda, kao što su alati **`sample`** i **`spindump`**.

### Sysdiagnose

Ovaj alat (`/usr/bini/ysdiagnose`) u suštini prikuplja mnogo informacija sa vašeg računara izvršavanjem desetina različitih komandi kao što su `ps`, `zprint`...

Mora se pokrenuti kao **root**, a demon `/usr/libexec/sysdiagnosed` ima veoma zanimljiva prava, kao što su `com.apple.system-task-ports` i `get-task-allow`.

Njegov plist se nalazi na putanji `/System/Library/LaunchDaemons/com.apple.sysdiagnose.plist` i definiše 3 MachServices:

- `com.apple.sysdiagnose.CacheDelete`: Briše stare arhive u /var/rmp
- `com.apple.sysdiagnose.kernel.ipc`: Specijalni port 23 (kernel)
- `com.apple.sysdiagnose.service.xpc`: Korisnički interfejs kroz Obj-C klasu `Libsysdiagnose`. Mogu se proslediti tri argumenta u rečniku (`compress`, `display`, `run`)

### Unified Logs

macOS generiše opsežne dnevnike koji su korisni prilikom analize ponašanja aplikacije.

Neka polja dnevnika sadrže oznaku `<private>` kako bi se sakrile informacije koje mogu da identifikuju korisnika ili uređaj. Starija uputstva ponekad opisuju instaliranje sertifikata radi prikaza ovih polja; aktuelne smernice za otklanjanje grešaka umesto toga koriste izričito ograničen konfiguracioni profil sa `Enable-Private-Data` ili `OSLogPreferences` za pojedinačnu aplikaciju, a ponašanje može da se razlikuje u zavisnosti od podsistema i izdanja macOS-a. Starija rasprava o sertifikatu/profilu zadržana je u referencama. <sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

### Hopper

#### <span class="translation-source-anchor" id="left-panel"></span>Levi panel

U levom panelu programa Hopper moguće je videti simbole (**Labels**) binarne datoteke, listu procedura i funkcija (**Proc**) i nizove (**Str**). To nisu svi nizovi, već samo oni definisani u nekoliko delova Mac-O datoteke (kao što su _cstring ili_ `objc_methname`).

#### <span class="translation-source-anchor" id="middle-panel"></span>Srednji panel

U srednjem panelu možete videti **disasemblirani kod**. Možete ga prikazati kao **sirovi** disasemblirani kod, **graf**, **dekompilirani** kod ili **binarni** kod tako što ćete kliknuti na odgovarajuću ikonu:

<figure><img src="../../../images/image (343).png" alt=""><figcaption></figcaption></figure>

Klikom desnim tasterom miša na objekat koda možete videti **reference ka tom objektu i od njega** ili čak promeniti njegov naziv (ovo ne funkcioniše u dekompiliranom pseudokodu):

<figure><img src="../../../images/image (1117).png" alt=""><figcaption></figcaption></figure>

Pored toga, **u donjem delu srednjeg panela možete pisati Python komande**.

#### <span class="translation-source-anchor" id="right-panel"></span>Desni panel

U desnom panelu možete videti zanimljive informacije kao što su **istorija navigacije** (da biste znali kako ste dospeli u trenutno stanje), **graf poziva**, u kom možete videti sve **funkcije koje pozivaju ovu funkciju** i sve funkcije **koje ova funkcija poziva**, kao i informacije o **lokalnim promenljivama**.

### dtrace

Omogućava korisnicima pristup aplikacijama na izuzetno **niskom nivou** i pruža način da korisnici **prate** **programe** i čak menjaju tok njihovog izvršavanja. Dtrace koristi **probe** koje su **postavljene širom kernela** i nalaze se na mestima kao što su početak i kraj sistemskih poziva.

DTrace koristi funkciju **`dtrace_probe_create`** da bi kreirao probu za svaki sistemski poziv. Ove probe mogu da se aktiviraju na **ulaznoj i izlaznoj tački svakog sistemskog poziva**. Interakcija sa DTrace-om odvija se preko /dev/dtrace, koji je dostupan samo root korisniku.<sup>[[1]](#references)</sup>

> [!TIP]
> Da biste omogućili Dtrace bez potpunog isključivanja SIP zaštite, možete u režimu oporavka izvršiti: `csrutil enable --without dtrace`
>
> Takođe možete koristiti **`dtrace`** ili **`dtruss`** za binarne datoteke koje ste **sami kompajlirali**.

Dostupne probe za dtrace mogu se dobiti pomoću:

```bash
dtrace -l | head
   ID   PROVIDER            MODULE                          FUNCTION NAME
    1     dtrace                                                     BEGIN
    2     dtrace                                                     END
    3     dtrace                                                     ERROR
   43    profile                                                     profile-97
   44    profile                                                     profile-199
```

Naziv probe sastoji se od četiri dela: provajdera, modula, funkcije i naziva (`fbt:mach_kernel:ptrace:entry`). Ako ne navedete neki deo naziva, Dtrace će taj deo tretirati kao džoker.

Da bismo podesili DTrace da aktivira probe i odredili koje radnje treba da izvrši kada se one aktiviraju, moraćemo da koristimo jezik D.

Detaljnije objašnjenje i više primera možete pronaći na [https://illumos.org/books/dtrace/chp-intro.html](https://illumos.org/books/dtrace/chp-intro.html)

#### <span class="translation-source-anchor" id="examples"></span>Primeri

Pokrenite `man -k dtrace` da biste izlistali **dostupne DTrace skripte**. Primer: `sudo dtruss -n binary`

- U liniji

```bash
#Count the number of syscalls of each running process
sudo dtrace -n 'syscall:::entry {@[execname] = count()}'
```

- skripta

```bash
syscall:::entry
/pid == $1/
{
}

#Log every syscall of a PID
sudo dtrace -s script.d 1234
```

```bash
syscall::open:entry
{
    printf("%s(%s)", probefunc, copyinstr(arg0));
}
syscall::close:entry
{
        printf("%s(%d)\n", probefunc, arg0);
}

#Log files opened and closed by a process
sudo dtrace -s b.d -c "cat /etc/hosts"
```

```bash
syscall:::entry
{
        ;
}
syscall:::return
{
        printf("=%d\n", arg1);
}

#Log sys calls with values
sudo dtrace -s syscalls_info.d -c "cat /etc/hosts"
```

### dtruss

```bash
dtruss -c ls #Get syscalls of ls
dtruss -c -p 1000 #get syscalls of PID 1000
```

### kdebug

To je mogućnost praćenja u kernelu. Dokumentovane kodove možete pronaći u **`/usr/share/misc/trace.codes`**.

Alati kao što su `latency`, `sc_usage`, `fs_usage` i `trace` koriste je interno.

Za interakciju sa `kdebug`-om koristi se `sysctl` preko prostora imena `kern.kdebug`, a MIB-ove koje treba koristiti možete pronaći u `sys/sysctl.h`, dok su funkcije implementirane u `bsd/kern/kdebug.c`.

Za interakciju sa kdebug-om pomoću prilagođenog klijenta obično se koriste sledeći koraci:

- Uklonite postojeća podešavanja pomoću KERN_KDSETREMOVE
- Podesite praćenje pomoću KERN_KDSETBUF i KERN_KDSETUP
- Koristite KERN_KDGETBUF da biste dobili broj unosa u baferu
- Preuzmite sopstvenog klijenta iz praćenja pomoću KERN_KDPINDEX
- Omogućite praćenje pomoću KERN_KDENABLE
- Pročitajte bafer pozivom KERN_KDREADTR
- Da biste povezali svaku nit sa njenim procesom, pozovite KERN_KDTHRMAP.

Da biste dobili ove informacije, možete koristiti Apple-ov alat **`trace`** ili prilagođeni alat [kDebugView (kdv)](https://newosxbook.com/tools/kdv.html)**.**

**Imajte na umu da je Kdebug dostupan samo jednom korisniku istovremeno.** Zato se istovremeno može pokrenuti samo jedan alat koji koristi k-debug.

### ktrace

API-ji `ktrace_*` dolaze iz biblioteke `libktrace.dylib`, koja obuhvata API-je iz `Kdebug`-a. Zatim klijent može jednostavno da pozove `ktrace_session_create` i `ktrace_events_[single/class]` da bi postavio povratne pozive za određene kodove, a potom da pokrene praćenje pomoću `ktrace_start`.

Ovaj alat možete koristiti čak i kada je **SIP aktiviran**

Kao klijent možete koristiti uslužni program `ktrace`:

```bash
ktrace trace -s -S -t c -c ls | grep "ls("
```

Ili `tailspin`.

### kperf

Ovo se koristi za profilisanje na nivou kernela i izgrađeno je pomoću `Kdebug` povratnih poziva.

U osnovi, proverava se globalna promenljiva `kernel_debug_active`, a ako je postavljena, poziva se `kperf_kdebug_handler` sa kodom `Kdebug` i adresom steka kernela koji poziva. Ako se kod `Kdebug` poklapa sa jednim od izabranih kodova, dobijaju se konfigurisane „akcije“ u obliku bitmape (pogledajte `osfmk/kperf/action.h` za opcije).

Kperf ima i sysctl MIB tabelu: (kao root) `sysctl kperf`. Ovaj kod se može pronaći u `osfmk/kperf/kperfbsd.c`.

Pored toga, deo funkcionalnosti Kperf-a nalazi se u `kpc`, koji pruža informacije o brojačima performansi mašine.

### ProcessMonitor

[**ProcessMonitor**](https://objective-see.com/products/utilities.html#ProcessMonitor) je veoma koristan alat za proveru radnji povezanih sa procesima koje neki proces obavlja (na primer, za praćenje novih procesa koje proces stvara).

### SpriteTree

[**SpriteTree**](https://themittenmac.com/tools/) je alat koji prikazuje odnose između procesa.\
Potrebno je da nadgledate svoj Mac komandom kao što je **`sudo eslogger fork exec rename create > cap.json`** (terminal koji je pokreće zahteva FDA). Zatim možete da učitate JSON u ovaj alat kako biste prikazali sve odnose:

<figure><img src="../../../images/image (1182).png" alt="" width="375"><figcaption></figcaption></figure>

### FileMonitor

[**FileMonitor**](https://objective-see.com/products/utilities.html#FileMonitor) nadgleda događaje nad datotekama, kao što su kreiranje, izmena i brisanje.

### Crescendo

[**Crescendo**](https://github.com/SuprHackerSteve/Crescendo) je GUI alat čiji izgled i način rada mogu biti poznati korisnicima Windows-a iz Microsoftovog _Procmon_-a u paketu Sysinternals. Ovaj alat omogućava pokretanje i zaustavljanje snimanja različitih tipova događaja, filtriranje tih događaja po kategorijama kao što su datoteke, procesi, mreža itd., kao i čuvanje snimljenih događaja u JSON formatu.

### Apple Instruments

[**Apple Instruments**](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CellularBestPractices/Appendix/Appendix.html) su deo Xcode-ovih razvojnih alata – koriste se za nadgledanje performansi aplikacija, prepoznavanje curenja memorije i praćenje aktivnosti sistema datoteka.

![Crescendo - Apple Instruments: Apple Instruments su deo Xcode-ovih razvojnih alata – koriste se za nadgledanje performansi aplikacija, prepoznavanje curenja memorije i praćenje aktivnosti sistema datoteka](<../../../images/image (1138).png>)

### fs_usage

Omogućava praćenje radnji koje obavljaju procesi:

```bash
fs_usage -w -f filesys ls #This tracks filesystem actions of proccess names containing ls
fs_usage -w -f network curl #This tracks network actions
```

### TaskExplorer

[**Taskexplorer**](https://objective-see.com/products/taskexplorer.html) je koristan za pregled **biblioteka** koje koristi binarna datoteka, **datoteka** koje koristi i **mrežnih** veza.\
Takođe proverava procese binarnih datoteka pomoću **virustotal** i prikazuje informacije o binarnoj datoteci.

## PT_DENY_ATTACH <a href="#page-title" id="page-title"></a>

U [**ovom blog postu**](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html) možete pronaći primer kako da **otklanjate greške u pokrenutom daemon procesu** koji koristi **`PT_DENY_ATTACH`** da bi sprečio otklanjanje grešaka čak i kada je SIP bio onemogućen.<sup>[[6]](#references)</sup>

`PT_DENY_ATTACH` je Darwin-specifičan zahtev za `ptrace(2)` sa vrednošću **31** (`0x1f`); ostali argumenti se zanemaruju. Proces ga može pozvati direktno, bez fork-a, kako bi odbio kasnije praćenje od strane roditeljskog procesa.<sup>[[10]](#references)[[12]](#references)</sup>

```c
#include <sys/ptrace.h>

if (ptrace(PT_DENY_ATTACH, 0, 0, 0) == -1) {
    /* A debugger may already be present. */
}
```

### <span class="translation-source-anchor" id="xnu-state-and-call-ordering"></span>XNU stanje i redosled poziva

Rezultat zavisi od toga koji `ptrace` zahtev prvi stigne do XNU:<sup>[[11]](#references)[[12]](#references)</sup>

- **LLDB se prvi prikači:** `debugserver` koristi `PT_ATTACHEXC`; XNU ga pretvara u `PT_ATTACH`, obavlja autorizaciju `KAUTH_PROCESS_CANTRACE` i postavlja `P_LTRACED` na ciljnom procesu. Naknadni `PT_DENY_ATTACH` nailazi na tu zastavicu i prekida ciljni proces sa `W_EXITCODE(ENOTSUP, 0)`, što LLDB obično prikazuje kao status **45** (`0x2d`).
- **Ciljni proces prvi zabrani priključenje:** XNU postavlja `P_LNOATTACH`. Kasnije priključenje biva odbijeno tokom autorizacije praćenja procesa; putanja greške pri priključenju nailazi na `P_LNOATTACH` i šalje `SIGSEGV` procesu koji pokušava da se prikači, što se u LLDB-u može prikazati kao gubitak veze sa `debugserver`-om.

Da biste razlikovali ove putanje, omogućite evidentiranje događaja u `debugserver`-u pre pokretanja ili priključenja, pa pregledajte njegove `ptrace` zahteve:<sup>[[12]](#references)</sup>

```bash
export LLDB_DEBUGSERVER_LOG_FILE=./debugserver.log
lldb ./target                 # or: lldb -p <pid>
grep ptrace ./debugserver.log
```

### <span class="translation-source-anchor" id="statička-identifikacija-i-zaobilaženje-arm64"></span><span class="translation-source-anchor" id="arm64-static-identification-and-bypass"></span>Statička identifikacija i zaobilaženje na ARM64

Kod neobfuskiranog ARM64 Mach-O fajla, pronađite uvezeni `_ptrace` stub i pregledajte mesta poziva. Prvi celobrojni argument prosleđuje se u `w0`, pa ovaj niz direktno otkriva zahtev za sprečavanje debagovanja. Odsustvo uvoza nije konačan dokaz, jer kod može dinamički da razreši `ptrace`. Uvezeni `_sysctl` takođe može da ukazuje na provere za sprečavanje debagovanja, mada i on može biti dinamički razrešen.<sup>[[7]](#references)[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x1f            ; PT_DENY_ATTACH
bl      imp___stubs__ptrace
```

U prikazanom primeru, promena neposrednog operanda sa `0x1f` na `0x0` menja zahtev u `PT_TRACE_ME` i omogućava programu da nastavi izvršavanje pod LLDB-om. Ovo je **zaobilaženje specifično za ovaj primer**, a ne opšti no-op: pregledajte provere povratne vrednosti pozivaoca i tok kontrole pre nego što odlučite da li da promenite zahtev, preskočite poziv ili nametnete uspešan povratni rezultat.<sup>[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x0             ; PT_TRACE_ME
bl      imp___stubs__ptrace
```

### lldb

**lldb** je **de facto alat** za **debugovanje** **macOS** binarnih fajlova.

```bash
lldb ./malware.bin
lldb -p 1122
lldb -n malware.bin
lldb -n malware.bin --waitfor
```

Možete podesiti Intel stil sintakse kada koristite lldb tako što ćete u svojoj početnoj fascikli napraviti datoteku **`.lldbinit`** sa sledećim redom:

```bash
settings set target.x86-disassembly-flavor intel
```

> [!WARNING]
> Unutar lldb, izvezite proces pomoću `process save-core`

<table data-header-hidden>
<thead><tr><th width="225"></th><th></th></tr></thead>
<tbody>
<tr><td><strong>(lldb) Komanda</strong></td><td><strong>Opis</strong></td></tr>
<tr><td><strong>run (r)</strong></td><td>Pokreće izvršavanje, koje će se nastaviti dok se ne aktivira tačka prekida ili proces ne završi.</td></tr>
<tr><td><strong>process launch --stop-at-entry</strong></td><td>Pokreće izvršavanje i zaustavlja ga na ulaznoj tački.</td></tr>
<tr><td><strong>continue (c)</strong></td><td>Nastavlja izvršavanje procesa koji se debaguje.</td></tr>
<tr><td><strong>nexti (n / ni)</strong></td><td>Izvršava sledeću instrukciju. Ova komanda preskače pozive funkcija.</td></tr>
<tr><td><strong>stepi (s / si)</strong></td><td>Izvršava sledeću instrukciju. Za razliku od komande <code>nexti</code>, ova komanda ulazi u pozive funkcija.</td></tr>
<tr><td><strong>finish (f)</strong></td><td>Izvršava preostale instrukcije u trenutnoj funkciji (frejmu), vraća se i zaustavlja.</td></tr>
<tr><td><strong>control + c</strong></td><td>Pauzira izvršavanje. Ako je proces pokrenut (<code>r</code>) ili je njegovo izvršavanje nastavljeno (<code>c</code>), ovo ga zaustavlja na mestu na kom se trenutno izvršava.</td></tr>
<tr><td><strong>breakpoint (b)</strong></td><td>
<p><code>b main</code> # Bilo koja funkcija pod nazivom main</p>
<p><code>b &lt;binname&gt;`main</code> # Glavna funkcija binarne datoteke</p>
<p><code>b set -n main --shlib &lt;lib_name&gt;</code> # Glavna funkcija navedene binarne datoteke</p>
<p><code>breakpoint set -r '\[NSFileManager .*\]$'</code> # Bilo koja metoda NSFileManager</p>
<p><code>breakpoint set -r '\[NSFileManager contentsOfDirectoryAtPath:.*\]$'</code></p>
<p><code>break set -r . -s libobjc.A.dylib</code> # Postavlja tačku prekida u svim funkcijama te biblioteke</p>
<p><code>b -a 0x0000000100004bd9</code></p>
<p><code>br l</code> # Spisak tačaka prekida</p>
<p><code>br e/dis &lt;num&gt;</code> # Omogućava/onemogućava tačku prekida</p>
<p><code>breakpoint delete &lt;num&gt;</code></p>
</td></tr>
<tr><td><strong>help</strong></td><td>
<p><code>help breakpoint</code> # Prikazuje pomoć za komandu breakpoint</p>
<p><code>help memory write</code> # Prikazuje pomoć za upis u memoriju</p>
</td></tr>
<tr><td><strong>reg</strong></td><td>
<p><code>reg read</code></p>
<p><code>reg read $rax</code></p>
<p><code>reg read $rax --format &lt;<a href="https://lldb.llvm.org/use/variable.html#type-format">format</a>&gt;</code></p>
<p><code>reg write $rip 0x100035cc0</code></p>
</td></tr>
<tr><td><strong>x/s &lt;register/memory address&gt;</strong></td><td>Prikazuje memoriju kao string završen nul-terminatorom.</td></tr>
<tr><td><strong>x/i &lt;register/memory address&gt;</strong></td><td>Prikazuje memoriju kao asemblersku instrukciju.</td></tr>
<tr><td><strong>x/b &lt;register/memory address&gt;</strong></td><td>Prikazuje memoriju kao bajt.</td></tr>
<tr><td><strong>print object (po)</strong></td><td>
<p>Ovo ispisuje objekat na koji parametar upućuje.</p>
<p><code>po $raw</code></p>
<p><code>{</code></p>
<p><code>dnsChanger = {</code></p>
<p><code>"affiliate" = "";</code></p>
<p><code>"blacklist_dns" = ();</code></p>
<p>Većina Apple Objective-C API-ja ili metoda vraća objekte, pa ih zato treba prikazati komandom „print object” (<code>po</code>). Ako <code>po</code> ne daje smislen izlaz, upotrebite <code>x/b</code>.</p>
</td></tr>
<tr><td><strong>memory</strong></td><td>
<code>memory read 0x000....</code><br>
<code>memory read $x0+0xf2a</code><br>
<code>memory write 0x100600000 -s 4 0x41414141</code> # Upisuje AAAA na tu adresu<br>
<code>memory write -f s $rip+0x11f+7 "AAAA"</code> # Upisuje AAAA na tu adresu
</td></tr>
<tr><td><strong>disassembly</strong></td><td>
<p><code>dis</code> # Rastavlja trenutnu funkciju</p>
<p><code>dis -n &lt;funcname&gt;</code> # Rastavlja funkciju</p>
<p><code>dis -n &lt;funcname&gt; -b &lt;basename&gt;</code> # Rastavlja funkciju<br>
<code>dis -c 6</code> # Rastavlja šest redova<br>
<code>dis -c 0x100003764 -e 0x100003768</code> # Rastavlja kod od jedne adrese do druge<br>
<code>dis -p -c 4</code> # Počinje rastavljanje od trenutne adrese</p>
</td></tr>
<tr><td><strong>parray</strong></td><td><code>parray 3 (char **)$x1</code> # Pregleda niz od tri komponente u registru <code>x1</code></td></tr>
<tr><td><strong>image dump sections</strong></td><td>Ispisuje mapu memorije trenutnog procesa.</td></tr>
<tr><td><strong>image dump symtab &lt;library&gt;</strong></td><td><code>image dump symtab CoreNLP</code> # Pronalazi adresu svakog simbola iz CoreNLP</td></tr>
</tbody>
</table>

> [!TIP]
> Prilikom poziva funkcije **`objc_sendMsg`**, registar **rsi** sadrži **naziv metode** kao string završen nul-terminatorom („C” string). Da biste ispisali naziv pomoću lldb-a, uradite sledeće:
>
> `(lldb) x/s $rsi: 0x1000f1576: "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) print (char*)$rsi:`\
> `(char *) $1 = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) reg read $rsi: rsi = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`

### <span class="translation-source-anchor" id="anti-dinamička-analiza"></span><span class="translation-source-anchor" id="anti-dynamic-analysis"></span>Analiza protiv dinamičke analize

#### <span class="translation-source-anchor" id="detekcija-vm-a"></span><span class="translation-source-anchor" id="vm-detection"></span>Otkrivanje VM-a

- Komanda **`sysctl hw.model`** obično vraća identifikator modela Mac računara na fizičkom hardveru, a u VM-u može vratiti drugu vrednost.<sup>[[3]](#references)</sup>
- Menjanjem vrednosti **`hw.logicalcpu`** i **`hw.physicalcpu`** neki malveri pokušavaju da otkriju da li se izvršavaju u VM-u.<sup>[[4]](#references)</sup>
- Učitavač može da upita i `kern.hv_vmm_present` i `machdep.cpu.brand_string` pomoću `sysctl` prilikom provere da li se izvršava u VM-u, pre raspakivanja sledeće faze. Ove provere dopunjuju, a ne zamenjuju, proveru povezivanja debagera opisanu u nastavku.<sup>[[20]](#references)</sup>
- Neki malveri mogu da **otkriju** i da li je mašina zasnovana na **VMware-u**, na osnovu MAC adrese (00:50:56).
- Takođe je moguće jednostavnim kodom utvrditi **da li se proces debaguje**, na primer:
  - `if(P_TRACED == (info.kp_proc.p_flag & P_TRACED)){ //process being debugged }`
- Može da pozove i sistemski poziv `ptrace` sa zastavicom `PT_DENY_ATTACH`. Time se sprečava povezivanje debagera i praćenje procesa. Pogledajte [odeljak PT_DENY_ATTACH](#page-title) za ponašanje XNU-a koje zavisi od redosleda, evidentiranje u `debugserver`-u i tok rada zakrpe za ARM64.<sup>[[7]](#references)[[12]](#references)</sup>
- Može da pozove i sistemski poziv **`ptrace`** sa zastavicom **`PT_DENY_ATTACH`**. Pogledajte [odeljak PT_DENY_ATTACH](#page-title) za ponašanje XNU-a koje zavisi od redosleda, evidentiranje u `debugserver`-u i tok rada zakrpe za ARM64.<sup>[[7]](#references)[[12]](#references)</sup>
  - Možete proveriti da li se funkcija **`sysctl`** ili **`ptrace`** **uvozi** (ali malver može da je uveze dinamički)
  - Kao što je navedeno u ovom tekstu, „[Poraz tehnika protiv debagovanja: macOS varijante ptrace-a](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants/)” :<sup>[[7]](#references)</sup>\
    „_Poruka Process # exited with **status = 45 (0x0000002d)** obično je jasan pokazatelj da cilj debagovanja koristi **PT_DENY_ATTACH**_”
#### <span class="translation-source-anchor" id="predaja-procesa-pomoću-fork"></span><span class="translation-source-anchor" id="fork-process-handoff"></span>Predaja procesa putem `fork()`

Proces može da izbegne debager koji je i dalje povezan sa originalnim PID-om tako što će pozvati `fork()` ubrzo nakon pokretanja, prekinuti roditeljski proces (`fork()` vraća pozitivan PID deteta) i nastaviti zaštićenu logiku samo u detetu (`fork()` vraća `0`). Razrešavanje `fork`-a pomoću `dlsym(RTLD_DEFAULT, "fork")` uklanja i direktno mesto poziva `_fork`, ali ovo je samo prepreka analizi: string sa nazivom simbola i tok podataka za dinamičko razrešavanje i dalje su vidljivi u Mach-O binarnoj datoteci.<sup>[[13]](#references)[[14]](#references)</sup>

Na arm64 arhitekturi, ovaj obrazac otkrijte praćenjem toka podataka, a ne fiksnih adresa: prva dva argumenta za `dlsym` prosleđuju se u `x0` i `x1`, `RTLD_DEFAULT` se može pojaviti kao `-2` (na primer, `movn x0, #1`), a par `adrp`/`add` obično konstruiše adresu stringa `"fork"`. Nakon instrukcije `bl` koja poziva stub za `dlsym`, pratite vraćeni pokazivač iz `x0` kroz proveru da li je nula i njegovo skladištenje do kasnijeg indirektnog poziva `blr`. Zatim pratite rezultat `fork()` u `w0`: nula vodi ka nastavku u detetu, dok pozitivne vrednosti i `-1` vode ka putanji roditeljskog procesa ili greške.<sup>[[13]](#references)[[14]](#references)</sup>

Statistički zaobilazni postupak je da se potisne indirektni poziv i postojeća provera rezultata primora da izabere putanju deteta. Na primer, ako je kompajler generisao niz prikazan u nastavku, zakrpite `blr` i upis rezultata instrukcijom `nop`, zadajte sintetički rezultat nula i zadržite logiku poređenja i grananja. Aplikacija će se zatim nastaviti pod originalnim PID-om bez stvaranja deteta; registre instrukcija i odredišta grananja treba prilagoditi analiziranoj verziji.<sup>[[13]](#references)[[14]](#references)</sup>

```armasm
ldr  x8, [sp, #0x10]
nop                              ; patched blr x8
nop                              ; patched str w0, [sp, #0xc]
mov  w8, #0                      ; patched ldr w8, [sp, #0xc]
subs w8, w8, #0
cset w8, eq
tbnz w8, #0, child_continuation
```

## <span class="translation-source-anchor" id="core-dumps"></span>Core dumpovi

Core dumpovi se kreiraju ako:

- je sysctl `kern.coredump` postavljen na 1 (podrazumevano)
- proces nije bio suid/sgid ili je `kern.sugid_coredump` postavljen na 1 (podrazumevana vrednost je 0)
- ograničenje `AS_CORE` dozvoljava ovu operaciju. Kreiranje core dumpova moguće je onemogućiti pozivom `ulimit -c 0`, a ponovo omogućiti pomoću `ulimit -c unlimited`.

U tim slučajevima, core dumpovi se generišu u skladu sa sysctl-om `kern.corefile` i obično se čuvaju u `/cores/core/.%P`.

## Fuzzing

### [ReportCrash](https://ss64.com/osx/reportcrash.html)

ReportCrash **analizira procese koji se ruše i čuva izveštaj o padu na disk**. Izveštaj o padu sadrži informacije koje mogu **pomoći programeru da dijagnostikuje** uzrok pada.\
Za aplikacije i druge procese **koji se izvršavaju u launchd kontekstu po korisniku**, ReportCrash se izvršava kao LaunchAgent i čuva izveštaje o padu u korisnikovom direktorijumu `~/Library/Logs/DiagnosticReports/`\
Za demone, druge procese **koji se izvršavaju u sistemskom launchd kontekstu** i druge privilegovane procese, ReportCrash se izvršava kao LaunchDaemon i čuva izveštaje o padu u sistemskom direktorijumu `/Library/Logs/DiagnosticReports`

Ako ste zabrinuti da se izveštaji o padu **šalju kompaniji Apple**, možete da ih onemogućite. U suprotnom, izveštaji o padu mogu biti korisni za **utvrđivanje zbog čega se server srušio**.

```bash
#To disable crash reporting:
launchctl unload -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist

#To re-enable crash reporting:
launchctl load -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist
```

### <span class="translation-source-anchor" id="sleep"></span>Sprečavanje uspavljivanja

Tokom fuzzing-a na macOS-u sprečite Mac da pređe u stanje mirovanja:

- systemsetup -setsleep Never
- pmset, Sistemske postavke
- [KeepingYouAwake](https://github.com/newmarcel/KeepingYouAwake)

#### <span class="translation-source-anchor" id="ssh-disconnect"></span>Prekid SSH veze

Ako obavljate fuzzing preko SSH veze, važno je da se uverite da se sesija neće prekinuti. Zato promenite datoteku sshd_config na sledeće vrednosti:

- TCPKeepAlive Yes
- ClientAliveInterval 0
- ClientAliveCountMax 0

```bash
sudo launchctl unload /System/Library/LaunchDaemons/ssh.plist
sudo launchctl load -w /System/Library/LaunchDaemons/ssh.plist
```

### <span class="translation-source-anchor" id="interni-rukovaoci"></span><span class="translation-source-anchor" id="internal-handlers"></span>Interni obrađivači

**Pogledajte sledeću stranicu** da biste saznali kako da utvrdite koja je aplikacija odgovorna za **obradu navedene šeme ili protokola:**


{{#ref}}
../macos-file-extension-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-network-processes"></span>Nabrajanje mrežnih procesa

Ovo je zanimljivo za pronalaženje procesa koji upravljaju mrežnim podacima:

```bash
dtrace -n 'syscall::recv*:entry { printf("-> %s (pid=%d)", execname, pid); }' >> recv.log
#wait some time
sort -u recv.log > procs.txt
cat procs.txt
```

Ili koristite `netstat` ili `lsof`

### Libgmalloc

<figure><img src="../../../images/Pasted Graphic 14.png" alt=""><figcaption></figcaption></figure>

```bash
lldb -o "target create `which some-binary`" -o "settings set target.env-vars DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib" -o "run arg1 arg2" -o "bt" -o "reg read" -o "dis -s \$pc-32 -c 24 -m -F intel" -o "quit"
```

### <span class="translation-source-anchor" id="stateful-mach-ipc-fuzzing"></span>Stateful fuzzing Mach IPC-a

Mach servisi koje izlažu privilegovani demoni korisne su mete za fuzzing kada neprivilegovani ili sandboxovani klijent može da dobije pravo slanja. Počnite od unosa `MachServices` u launchd konfiguraciji demona i upotrebite [MIG tok rada za analizu](../macos-proces-abuse/macos-ipc-inter-process-communication/macos-mig-mach-interface-generator.md) da biste povezali ID-jeve poruka sa obrađivačima. Pre menjanja bajtova, postavite breakpoint na MIG serversku rutinu dok običan klijent koristi servis i sačuvajte ispravne poruke zahteva kao početne ulaze. Očuvajte obavezna polja zaglavlja, veličine poruka i raspored deskriptora kako bi mutacije stigle do obrađivača umesto da odmah padnu pri dispečovanju.<sup>[[17]](#references)</sup>

Mnogi obrađivači zavise od prethodnih poziva. Neka harness inicijalizuje stanje servisa, a zatim obrađujte svaki ulaz za fuzzing kao niz **operacija i argumenata**: šaljite zahteve za podešavanje (kao što su otvaranje ili kreiranje), zadržite vraćene identifikatore i upotrebite ih u kasnijim zahtevima. Tako povratne informacije o pokrivenosti mogu da istražuju promene stanja umesto da iznova nailaze na proveru neinicijalizovanog objekta.<sup>[[17]](#references)</sup>

Za cilj zatvorenog koda, harness koji se izvršava unutar procesa i poziva MIG rutinu za dispečovanje može se instrumentirati pomoću Jackalope/TinyInst. [CoreAudioFuzz harness](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz) predstavlja konkretnu implementaciju, a ne gotov harness za druge servise.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

**Proverite svaki crash kroz stvarnu IPC putanju.** Harness za direktno dispečovanje preskače validaciju Mach poruka u kernelu i može da proizvede lažno pozitivne rezultate, naročito kada obezbedi neispravnu out-of-line (OOL) memoriju ili deskriptore portova. U harnessu alocirajte ispravnu OOL prateću memoriju, a zatim ponovo pokrenite redukovani testni primer kroz `mach_msg` iz klijenta sa originalnim pristupom servisu i proverite da li se demon i dalje ruši.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="fuzzers"></span>Fuzz alati

#### [AFL++](https://github.com/AFLplusplus/AFLplusplus)

Radi za CLI alate

#### [Litefuzz](https://github.com/sec-tools/litefuzz)

Sa mnogim macOS GUI alatima „**jednostavno radi**“. Neke aplikacije imaju dodatne zahteve, kao što su jedinstvena imena datoteka, određena ekstenzija ili čitanje datoteka iz svog sandbox kontejnera (`~/Library/Containers/com.apple.Safari/Data`).

Neki primeri:

```bash
# iBooks
litefuzz -l -c "/System/Applications/Books.app/Contents/MacOS/Books FUZZ" -i files/epub -o crashes/ibooks -t /Users/test/Library/Containers/com.apple.iBooksX/Data/tmp -x 10 -n 100000 -ez

# -l : Local
# -c : cmdline with FUZZ word (if not stdin is used)
# -i : input directory or file
# -o : Dir to output crashes
# -t : Dir to output runtime fuzzing artifacts
# -x : Tmeout for the run (default is 1)
# -n : Num of fuzzing iterations (default is 1)
# -e : enable second round fuzzing where any crashes found are reused as inputs
# -z : enable malloc debug helpers

# Font Book
litefuzz -l -c "/System/Applications/Font Book.app/Contents/MacOS/Font Book FUZZ" -i input/fonts -o crashes/font-book -x 2 -n 500000 -ez

# smbutil (using pcap capture)
litefuzz -lk -c "smbutil view smb://localhost:4455" -a tcp://localhost:4455 -i input/mac-smb-resp -p -n 100000 -z

# screensharingd (using pcap capture)
litefuzz -s -a tcp://localhost:5900 -i input/screenshared-session --reportcrash screensharingd -p -n 100000
```

### <span class="translation-source-anchor" id="više-informacija-o-macos-fuzzingu"></span><span class="translation-source-anchor" id="more-macos-fuzzing-information"></span>Više informacija o fuzzingu za macOS

- [https://www.youtube.com/watch?v=T5xfL9tEg44](https://www.youtube.com/watch?v=T5xfL9tEg44) <sup>[[2]](#references)</sup>
- [https://github.com/bnagy/slides/blob/master/OSXScale.pdf](https://github.com/bnagy/slides/blob/master/OSXScale.pdf)
- [https://github.com/bnagy/francis/tree/master/exploitaben](https://github.com/bnagy/francis/tree/master/exploitaben)
- [https://github.com/ant4g0nist/crashwrangler](https://github.com/ant4g0nist/crashwrangler)

## <span class="translation-source-anchor" id="литература"></span><span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Odgovor na incidente u OS X-u: skriptovanje i analiza](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Jeremy Brown - Leto fuzzinga: MacOS - DEF CON 29 AppSec Village](https://www.youtube.com/watch?v=T5xfL9tEg44)
- [3] [Umetnost Mac malvera, tom I: analiza](https://taomm.org/)
- [4] [No Starch Press - Umetnost Mac malvera: vodič za analizu zlonamernog softvera](https://nostarch.com/art-mac-malware)
- [5] [knight.sc - informacije pohranjene u ovim odeljcima u ovom blog postu](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html)
- [6] [knight.sc - Otklanjanje grešaka u Apple binarnim datotekama koje koriste Pt Deny Attach](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html)
- [7] [alexomara.com - Nadmudrivanje anti-debug tehnika: varijante macOS ptrace](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants)
- [8] [Apple Developer Forums - Strukturisani Xcode dnevnici i `Enable-Private-Data`](https://developer.apple.com/forums/thread/738648)
- [9] [Super User - Prikazivanje privatnih podataka u objedinjenom macOS dnevniku](https://superuser.com/questions/1532031/how-to-show-private-data-in-macos-unified-log)
- [10] [Definicije zahteva u Apple XNU `ptrace.h`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/ptrace.h)
- [11] [Implementacija Apple XNU `ptrace` u `mach_process.c`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/mach_process.c)
- [12] [Reverse Society - Interni detalji ptrace-a: kako sprečava povezivanje programa za otklanjanje grešaka](https://blog.reversesociety.co/blog/2024/anti-debugging-using-ptrace)
- [13] [tony-go/antidebug-examples - primeri za fork](https://github.com/tony-go/antidebug-examples/tree/main/fork)
- [14] [Reverse Society - Anti-debugging tehnika koja koristi dlsym i fork](https://blog.reversesociety.co/blog/2024/anti-debugging-detection-with-fork)
- [15] [Apple - Ovlašćenje alata za otklanjanje grešaka](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.debugger)
- [16] [Apple Developer Forums - Otklanjanje grešaka u ojačanoj aplikaciji treće strane](https://developer.apple.com/forums/thread/776503)
- [17] [Project Zero - Probijanje zvučne barijere, prvi deo: fuzzing CoreAudio-a pomoću Mach poruka](https://projectzero.google/2025/05/breaking-sound-barrier-part-i-fuzzing.html)
- [18] [Project Zero - CoreAudioFuzz harness](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz)
- [19] [Project Zero - Jackalope fuzzer](https://github.com/googleprojectzero/Jackalope)
- [20] [Kaspersky Securelist - Nova verzija MacSync kradljivca za macOS cilja ljubitelje kriptovaluta i programere](https://securelist.com/macsync-new-version/121383/)

{{#include ../../../banners/hacktricks-training.md}}
