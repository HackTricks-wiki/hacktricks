# <span class="translation-source-anchor" id="macos-universal-binaries--mach-o-format"></span>macOS-Universal-Binärdateien und Mach-O-Format

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Grundlegende Informationen

macOS verwendet das ausführbare Format **Mach-O** . Eine **Universal**- oder Fat-Binärdatei enthält mehrere architekturspezifische Mach-O-Slices in einer Datei. Apples Open-Source-Header `fat.h` und `loader.h` definieren die auf dieser Seite beschriebenen Strukturen und Konstanten. <sup>[[5]](#references)</sup>

Ein Mach-O-Image besteht aus:

- Kopfzeile
- Ladebefehle
- Daten

![https://alexdremov.me/content/images/2022/10/6XLCD.gif](<../../../images/image (470).png>)

## Fat-Header

Suchen Sie die Datei mit: `mdfind fat.h | grep -i mach-o | grep -E "fat.h$"`

<pre class="language-c"><code class="lang-c"><strong>#define FAT_MAGIC	0xcafebabe
</strong><strong>#define FAT_CIGAM	0xbebafeca	/* NXSwapLong(FAT_MAGIC) */
</strong>
struct fat_header {
<strong>	uint32_t	magic;		/* FAT_MAGIC or FAT_MAGIC_64 */
</strong><strong>	uint32_t	nfat_arch;	/* number of structs that follow */
</strong>};

struct fat_arch {
	cpu_type_t	cputype;	/* cpu specifier (int) */
	cpu_subtype_t	cpusubtype;	/* machine specifier (int) */
	uint32_t	offset;		/* file offset to this object file */
	uint32_t	size;		/* size of this object file */
	uint32_t	align;		/* alignment as a power of 2 */
};
</code></pre>

Der Header enthält die **Magic** -Bytes, gefolgt von der **Anzahl** der **Architekturen** , die die Datei **enthält** (`nfat_arch`); für jede Architektur gibt es eine `fat_arch`-Struktur.

Überprüfen Sie es mit:

<pre class="language-shell-session"><code class="lang-shell-session">% file /bin/ls
/bin/ls: Mach-O universal binary with 2 architectures: [x86_64:Mach-O 64-bit executable x86_64] [arm64e:Mach-O 64-bit executable arm64e]
/bin/ls (for architecture x86_64):	Mach-O 64-bit executable x86_64
/bin/ls (for architecture arm64e):	Mach-O 64-bit executable arm64e

% otool -f -v /bin/ls
Fat headers
fat_magic FAT_MAGIC
<strong>nfat_arch 2
</strong><strong>architecture x86_64
</strong>    cputype CPU_TYPE_X86_64
    cpusubtype CPU_SUBTYPE_X86_64_ALL
    capabilities 0x0
<strong>    offset 16384
</strong><strong>    size 72896
</strong>    align 2^14 (16384)
<strong>architecture arm64e
</strong>    cputype CPU_TYPE_ARM64
    cpusubtype CPU_SUBTYPE_ARM64E
    capabilities PTR_AUTH_VERSION USERSPACE 0
<strong>    offset 98304
</strong><strong>    size 88816
</strong>    align 2^14 (16384)
</code></pre>

oder mit dem Tool [Mach-O View](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1094).png" alt=""><figcaption></figcaption></figure>

Wie Sie sich vielleicht schon denken: Eine Universal-Binärdatei, die für zwei Architekturen kompiliert wurde, ist normalerweise **doppelt so groß** wie eine, die nur für eine Architektur kompiliert wurde.

> [!TIP]
> Wenn Sie Malware oder verdächtige Apps untersuchen, sollten Sie sich nicht mit der von `file` gemeldeten „besten“ Architektur zufriedengeben. Eine Universal-Binärdatei kann in jedem Slice unterschiedliche Importe, Load Commands oder Compiler-Metadaten verbergen. Ermitteln Sie daher zuerst **alle** Slices und untersuchen Sie sie anschließend einzeln:

```bash
BIN=/path/to/bin
lipo -archs "$BIN"
for A in $(lipo -archs "$BIN"); do
  lipo -thin "$A" "$BIN" -output "/tmp/$(basename "$BIN").$A"
  otool -hv "/tmp/$(basename "$BIN").$A"
  otool -l "/tmp/$(basename "$BIN").$A" | egrep 'LC_BUILD_VERSION|LC_LOAD_DYLIB|LC_RPATH|LC_DYLD_CHAINED_FIXUPS|LC_CODE_SIGNATURE'
done
```

Neuere macOS-SDKs stellen außerdem `macho_for_each_slice()` und `macho_best_slice()` in `<mach-o/utils.h>` bereit. Auf Apple Silicon konnte `macho_best_slice()` vor macOS 15 für eine ausführbare `arm64`-Binärdatei eines Drittanbieters fälschlicherweise `EBADARCH` zurückgeben; in macOS 15 wurde die API korrigiert. Verwenden Sie `macho_for_each_slice()` oder `lipo -archs`, um alle Slices zu erfassen, statt aus einer fehlgeschlagenen Suche nach dem besten Slice zu schließen, dass kein Slice ausgeführt werden kann.<sup>[[1]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="compare-code-signatures-across-slices"></span>Codesignaturen zwischen Slices vergleichen

Jede Architektur in einer Universal-Binärdatei hat ein eigenes CodeDirectory und einen eigenen CDHash. Prüfen Sie beim Audit einer signierten ausführbaren Datei oder eines privilegierten Hilfsprogramms die **Signatur jedes Slices**. Ein unterschiedlicher CDHash ist normal; vergleichen Sie stattdessen die Signieridentität, die CodeDirectory-Flags und die Berechtigungen.<sup>[[8]](#references)</sup>

Bei Richtlinien, die einem CDHash entsprechen, identifiziert ein Hash nur einen architekturspezifischen Ausführungspfad. Apple empfiehlt, alle Slices zu ermitteln und jedes einzelne mit `codesign --arch` zu prüfen.<sup>[[9]](#references)</sup>

```bash
BIN=/path/to/executable
for A in $(lipo -archs "$BIN"); do
  printf "\n== %s ==\n" "$A"
  codesign -dvvv --arch "$A" "$BIN" 2>&1
  codesign -d --entitlements - --arch "$A" "$BIN"
done
```

Einzelheiten zur Signaturstruktur und Validierung finden Sie unter [macOS-Code-Signierung](../macos-security-protections/macos-code-signing.md).

## **Mach-O-Header**

Der Header enthält grundlegende Informationen zur Datei, etwa Magic-Bytes, anhand derer sie als Mach-O-Datei erkannt wird, sowie Informationen zur Zielarchitektur. Sie finden ihn unter: `mdfind loader.h | grep -i mach-o | grep -E "loader.h$"`

```c
#define	MH_MAGIC	0xfeedface	/* the mach magic number */
#define MH_CIGAM	0xcefaedfe	/* NXSwapInt(MH_MAGIC) */
struct mach_header {
	uint32_t	magic;		/* mach magic number identifier */
	cpu_type_t	cputype;	/* cpu specifier (e.g. I386) */
	cpu_subtype_t	cpusubtype;	/* machine specifier */
	uint32_t	filetype;	/* type of file (usage and alignment for the file) */
	uint32_t	ncmds;		/* number of load commands */
	uint32_t	sizeofcmds;	/* the size of all the load commands */
	uint32_t	flags;		/* flags */
};

#define MH_MAGIC_64 0xfeedfacf /* the 64-bit mach magic number */
#define MH_CIGAM_64 0xcffaedfe /* NXSwapInt(MH_MAGIC_64) */
struct mach_header_64 {
	uint32_t	magic;		/* mach magic number identifier */
	int32_t		cputype;	/* cpu specifier */
	int32_t		cpusubtype;	/* machine specifier */
	uint32_t	filetype;	/* type of file */
	uint32_t	ncmds;		/* number of load commands */
	uint32_t	sizeofcmds;	/* the size of all the load commands */
	uint32_t	flags;		/* flags */
	uint32_t	reserved;	/* reserved */
};
```

### <span class="translation-source-anchor" id="mach-o-file-types"></span>Mach-O-Dateitypen

Es gibt verschiedene Dateitypen, die beispielsweise im [**Quellcode hier**](https://opensource.apple.com/source/xnu/xnu-2050.18.24/EXTERNAL_HEADERS/mach-o/loader.h) definiert sind. Die wichtigsten sind:

- `MH_OBJECT`: Verschiebbares Objektdatei (Zwischenergebnisse der Kompilierung, noch keine ausführbaren Dateien).
- `MH_EXECUTE`: Ausführbare Dateien.
- `MH_FVMLIB`: Datei einer Bibliothek mit festem virtuellem Speicher.
- `MH_CORE`: Speicherabbilder
- `MH_PRELOAD`: Vorab geladenes ausführbares Dateiformat (in XNU nicht mehr unterstützt)
- `MH_DYLIB`: Dynamische Bibliotheken
- `MH_DYLINKER`: Dynamischer Linker
- `MH_BUNDLE`: „Plugin-Dateien“. Mit -bundle in gcc erstellt und explizit von `NSBundle` oder `dlopen` geladen.
- `MH_DSYM`: Zugehörige `.dSYM`-Datei (Datei mit Symbolen für das Debugging).
- `MH_KEXT_BUNDLE`: Kernel-Erweiterungen.

```bash
# Checking the mac header of a binary
otool -arch arm64e -hv /bin/ls
Mach header
      magic  cputype cpusubtype  caps    filetype ncmds sizeofcmds      flags
MH_MAGIC_64    ARM64          E USR00     EXECUTE    19       1728   NOUNDEFS DYLDLINK TWOLEVEL PIE
```

Oder mit [Mach-O View](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1133).png" alt=""><figcaption></figcaption></figure>

## **Mach-O-Flags**

Der Quellcode definiert außerdem mehrere Flags, die beim Laden von Bibliotheken nützlich sind:

- `MH_NOUNDEFS`: Keine undefinierten Verweise (vollständig gelinkt)
- `MH_DYLDLINK`: Dyld-Linking
- `MH_PREBOUND`: Dynamische Verweise sind vorgebunden.
- `MH_SPLIT_SEGS`: Die Datei teilt Segmente in schreibgeschützte und schreibbare auf.
- `MH_WEAK_DEFINES`: Die Binärdatei enthält schwach definierte Symbole.
- `MH_BINDS_TO_WEAK`: Die Binärdatei verwendet schwache Symbole.
- `MH_ALLOW_STACK_EXECUTION`: Den Stack ausführbar machen
- `MH_NO_REEXPORTED_DYLIBS`: Bibliothek ohne LC_REEXPORT-Befehle
- `MH_PIE`: Positionsunabhängige ausführbare Datei
- `MH_HAS_TLV_DESCRIPTORS`: Es gibt einen Abschnitt mit Thread-lokalen Variablen
- `MH_NO_HEAP_EXECUTION`: Keine Ausführung von Heap-/Datenseiten
- `MH_HAS_OBJC`: Die Binärdatei enthält Objective-C-Abschnitte
- `MH_SIM_SUPPORT`: Unterstützung für den Simulator
- `MH_DYLIB_IN_CACHE`: Wird für dylibs/Frameworks im Cache der gemeinsamen Bibliotheken verwendet.

## <span class="translation-source-anchor" id="mach-o-load-commands"></span>**Mach-O-Ladebefehle**

Das **Speicherlayout der Datei** wird hier festgelegt. Dabei werden die **Position der Symboltabelle**, der Kontext des Hauptthreads beim Start der Ausführung und die erforderlichen **gemeinsam genutzten Bibliotheken** beschrieben. Dem dynamischen Loader **(dyld)** wird mitgeteilt, wie die Binärdatei in den Speicher geladen werden soll.

Es verwendet die Struktur **load_command** , die im genannten **`loader.h`** definiert ist:

```objectivec
struct load_command {
        uint32_t cmd;           /* type of load command */
        uint32_t cmdsize;       /* total size of command in bytes */
};
```

Es gibt etwa **50 verschiedene Arten von Ladebefehlen** , die das System jeweils unterschiedlich behandelt. Die häufigsten sind: `LC_SEGMENT_64`, `LC_LOAD_DYLINKER`, `LC_MAIN`, `LC_LOAD_DYLIB` und `LC_CODE_SIGNATURE`.

### **LC_SEGMENT/LC_SEGMENT_64**

> [!TIP]
> Im Wesentlichen legt dieser Typ von Ladebefehl fest, **wie \_\_TEXT** (ausführbarer Code) **und \_\_DATA** (Daten für den Prozess) **Segmente** entsprechend den **im Datenabschnitt angegebenen Offsets** geladen werden, wenn die Binärdatei ausgeführt wird.

Diese Befehle **definieren Segmente** , die bei der Ausführung eines Prozesses in dessen **virtuellen Speicherbereich** **abgebildet** werden.

Es gibt **verschiedene Arten** von Segmenten, etwa das Segment **\_\_TEXT** , das den ausführbaren Code eines Programms enthält, und das Segment **\_\_DATA** , das vom Prozess verwendete Daten enthält. Diese **Segmente befinden sich im Datenabschnitt** der Mach-O-Datei.

**Jedes Segment** kann weiter in mehrere **Abschnitte** **unterteilt** werden. Die **Struktur des Ladebefehls** enthält **Informationen** zu **diesen Abschnitten** innerhalb des jeweiligen Segments.

Im Header befindet sich zuerst der **Segment-Header**:

<pre class="language-c"><code class="lang-c">struct segment_command_64 { /* for 64-bit architectures */
	uint32_t	cmd;		/* LC_SEGMENT_64 */
	uint32_t	cmdsize;	/* includes sizeof section_64 structs */
	char		segname[16];	/* segment name */
	uint64_t	vmaddr;		/* memory address of this segment */
	uint64_t	vmsize;		/* memory size of this segment */
	uint64_t	fileoff;	/* file offset of this segment */
	uint64_t	filesize;	/* amount to map from the file */
	int32_t		maxprot;	/* maximum VM protection */
	int32_t		initprot;	/* initial VM protection */
<strong>	uint32_t	nsects;		/* number of sections in segment */
</strong>	uint32_t	flags;		/* flags */
};
</code></pre>

Beispiel für einen Segment-Header:

<figure><img src="../../../images/image (1126).png" alt=""><figcaption></figcaption></figure>

Dieser Header definiert die **Anzahl der Abschnitts-Header, die danach folgen** :

```c
struct section_64 { /* for 64-bit architectures */
	char		sectname[16];	/* name of this section */
	char		segname[16];	/* segment this section goes in */
	uint64_t	addr;		/* memory address of this section */
	uint64_t	size;		/* size in bytes of this section */
	uint32_t	offset;		/* file offset of this section */
	uint32_t	align;		/* section alignment (power of 2) */
	uint32_t	reloff;		/* file offset of relocation entries */
	uint32_t	nreloc;		/* number of relocation entries */
	uint32_t	flags;		/* flags (section type and attributes)*/
	uint32_t	reserved1;	/* reserved (for offset or index) */
	uint32_t	reserved2;	/* reserved (for count or sizeof) */
	uint32_t	reserved3;	/* reserved */
};
```

Beispiel für einen **Abschnitts-Header**:

<figure><img src="../../../images/image (1108).png" alt=""><figcaption></figcaption></figure>

Wenn Sie den **Abschnitts-Offset** **(0x37DC)** zum **Offset** addieren, an dem die **Architektur beginnt**, in diesem Fall `0x18000` --> `0x37DC + 0x18000 = 0x1B7DC`

<figure><img src="../../../images/image (701).png" alt=""><figcaption></figcaption></figure>

Außerdem lassen sich **Header-Informationen** über die **Befehlszeile** abrufen mit:

```bash
otool -lv /bin/ls
```

Häufige Segmente, die mit diesem Befehl geladen werden:

- **`__PAGEZERO`:** Weist den Kernel an, die **Adresse null** so **abzubilden** , dass sie **weder gelesen noch beschrieben oder ausgeführt werden kann**. Die Variablen maxprot und minprot in der Struktur werden auf null gesetzt, um anzuzeigen, dass es auf dieser Seite **keine Lese-, Schreib- oder Ausführungsrechte** gibt.
  - Diese Speicherzuweisung ist wichtig, um **Schwachstellen durch Dereferenzierung von NULL-Zeigern zu entschärfen**. Der Grund dafür ist, dass XNU eine strikt geschützte Nullseite erzwingt, sodass die erste Speicherseite (und nur die erste) unzugänglich ist (außer bei i386). Eine Binärdatei kann diese Anforderungen erfüllen, indem sie eine kleine \_\_PAGEZERO erstellt (mit `-pagezero_size`), die die ersten 4k abdeckt, und den restlichen 32-Bit-Speicher sowohl im Benutzer- als auch im Kernelmodus zugänglich macht.
- **`__TEXT`**: Enthält **ausführbaren** **Code** mit **Lese-** und **Ausführungsberechtigungen** (nicht beschreibbar). Häufige Abschnitte dieses Segments:
  - `__text`: Kompilierter Binärcode
  - `__const`: Konstantendaten (schreibgeschützt)
  - `__[c/u/os_log]string`: Zeichenfolgenkonstanten für C, Unicode oder os-Logs
  - `__stubs` und `__stubs_helper`: Werden beim Laden dynamischer Bibliotheken verwendet
  - `__unwind_info`: Daten zum Stack-Unwinding.
  - Beachten Sie, dass all diese Inhalte signiert, aber auch als ausführbar markiert sind (was zusätzliche Möglichkeiten zur Ausnutzung von Abschnitten eröffnet, die dieses Privileg nicht unbedingt benötigen, etwa dedizierte Zeichenfolgenabschnitte).
- **`__DATA`**: Enthält Daten, die **lesbar** und **beschreibbar** sind (nicht ausführbar).
  - `__got:` Globale Offset-Tabelle
  - `__nl_symbol_ptr`: Zeiger auf nicht verzögert gebundene Symbole (Bindung beim Laden)
  - `__la_symbol_ptr`: Zeiger auf verzögert gebundene Symbole (Bindung bei Verwendung)
  - `__const`: Sollte schreibgeschützte Daten enthalten (tut es aber nicht wirklich)
  - `__cfstring`: CoreFoundation-Zeichenfolgen
  - `__data`: Globale Variablen (die initialisiert wurden)
  - `__bss`: Statische Variablen (die nicht initialisiert wurden)
  - `__objc_*` (\_\_objc_classlist, \_\_objc_protolist usw.): Informationen, die von der Objective-C-Laufzeitumgebung verwendet werden
- **`__DATA_CONST`**: \_\_DATA.\_\_const ist nicht garantiert konstant (Schreibrechte); das gilt auch für andere Zeiger und die GOT. Dieser Abschnitt macht `__const`, einige Initialisierer und die GOT-Tabelle (nach der Auflösung) mithilfe von `mprotect` **schreibgeschützt** .
- **`__AUTH` / `__AUTH_CONST`**: Häufig in neueren Apple-Silicon-Binärdateien. Diese Segmente enthalten Zeiger, die beim Laden oder zur Laufzeit authentifiziert werden müssen (zum Beispiel `__auth_got`). Wenn ein Rebinding-, Hook- oder Import-Patching-Trick nur die älteren Abschnitte `__got` / `__la_symbol_ptr` prüft, übersieht er möglicherweise die tatsächlichen Aufrufstellen in modernen `arm64e`-Binärdateien. Weitere Informationen zu diesen Abschnitten finden Sie auf [dieser Seite](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).
- **`__LINKEDIT`**: Enthält Informationen für den Linker (dyld), z. B. Symbol-, String- und Relokationstabelleneinträge. Es ist ein generischer Container für Inhalte, die sich weder in `__TEXT` noch in `__DATA` befinden; sein Inhalt wird in anderen Ladebefehlen beschrieben.
  - dyld-Informationen: Rebase-, Non-lazy-/Lazy-/Weak-Binding-Op-Codes und Exportinformationen
  - Funktionsanfänge: Tabelle der Startadressen von Funktionen
  - Daten im Code: Dateninseln in \_\_text
  - Symboltabelle: Symbole in der Binärdatei
  - Indirekte Symboltabelle: Zeiger-/Stub-Symbole
  - Stringtabelle
  - Codesignatur
- **`__OBJC`**: Enthält Informationen, die von der Objective-C-Laufzeit verwendet werden. Diese Informationen finden sich jedoch möglicherweise auch im Segment \_\_DATA, innerhalb verschiedener \_\_objc\_\*-Abschnitte.
- **`__RESTRICT`**: Ein Segment ohne Inhalt mit einem einzelnen Abschnitt namens **`__restrict`** (ebenfalls leer), das sicherstellt, dass beim Ausführen der Binärdatei DYLD-Umgebungsvariablen ignoriert werden.

Wie im Code zu sehen war, **unterstützen Segmente auch Flags** (obwohl sie nicht sehr häufig verwendet werden):

- `SG_HIGHVM`: Nur Core (nicht verwendet)
- `SG_FVMLIB`: Nicht verwendet
- `SG_NORELOC`: Segment enthält keine Relokationen
- `SG_PROTECTED_VERSION_1`: Verschlüsselung. Wird beispielsweise von Finder verwendet, um das Textsegment `__TEXT` zu verschlüsseln.

### **`LC_UNIXTHREAD/LC_MAIN`**

**`LC_MAIN`** enthält den Einstiegspunkt im **Attribut entryoff.** Beim Laden **dyld** **addiert** diesen Wert einfach zur (im Speicher befindlichen) **Basisadresse der Binärdatei**, und **springt** dann zu dieser Anweisung, um die Ausführung des Binärcodes zu starten.

**`LC_UNIXTHREAD`** enthält die Werte, die die Register beim Start des Hauptthreads haben müssen. Dieser Befehl ist bereits veraltet, wird von **`dyld`** jedoch weiterhin verwendet. Die damit gesetzten Registerwerte lassen sich folgendermaßen anzeigen:

```bash
otool -l /usr/lib/dyld
[...]
Load command 13
        cmd LC_UNIXTHREAD
    cmdsize 288
     flavor ARM_THREAD_STATE64
      count ARM_THREAD_STATE64_COUNT
	    x0  0x0000000000000000 x1  0x0000000000000000 x2  0x0000000000000000
	    x3  0x0000000000000000 x4  0x0000000000000000 x5  0x0000000000000000
	    x6  0x0000000000000000 x7  0x0000000000000000 x8  0x0000000000000000
	    x9  0x0000000000000000 x10 0x0000000000000000 x11 0x0000000000000000
	    x12 0x0000000000000000 x13 0x0000000000000000 x14 0x0000000000000000
	    x15 0x0000000000000000 x16 0x0000000000000000 x17 0x0000000000000000
	    x18 0x0000000000000000 x19 0x0000000000000000 x20 0x0000000000000000
	    x21 0x0000000000000000 x22 0x0000000000000000 x23 0x0000000000000000
	    x24 0x0000000000000000 x25 0x0000000000000000 x26 0x0000000000000000
	    x27 0x0000000000000000 x28 0x0000000000000000  fp 0x0000000000000000
	     lr 0x0000000000000000 sp  0x0000000000000000  pc 0x0000000000004b70
	   cpsr 0x00000000

[...]
```

### **`LC_CODE_SIGNATURE`**

{{#ref}}
../../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/mach-o-entitlements-and-ipsw-indexing.md
{{#endref}}


Enthält Informationen zur **Codesignatur der Macho-O-Datei**. Sie enthält lediglich einen **Offset** , der auf den **Signatur-Blob** **verweist** . Dies befindet sich normalerweise ganz am Ende der Datei.\
Weitere Informationen zu diesem Abschnitt finden Sie in [**diesem Blogbeitrag**](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/) und [**diesem Gist**](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4).<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

### **`LC_ENCRYPTION_INFO[_64]`**

Unterstützung für binäre Verschlüsselung. Wenn es einem Angreifer jedoch gelingt, den Prozess zu kompromittieren, kann er den Speicher unverschlüsselt auslesen.

### **`LC_LOAD_DYLINKER`**

Enthält den **Pfad zur ausführbaren Datei des dynamischen Linkers** , der gemeinsam genutzte Bibliotheken in den Adressraum des Prozesses einbindet. Der **Wert ist immer auf `/usr/lib/dyld` gesetzt**. Wichtig ist, dass die Zuordnung von Dylibs unter macOS im **Benutzermodus** und nicht im Kernelmodus erfolgt.

### **`LC_IDENT`**

Veraltet, aber wenn die Erstellung von Dumps bei einem Panic konfiguriert ist, wird ein Mach-O-Core-Dump erstellt und die Kernelversion im Befehl `LC_IDENT` gesetzt.

### **`LC_UUID`**

Zufällige UUID. Sie ist für sich genommen nützlich, aber XNU speichert sie zusammen mit den übrigen Prozessinformationen zwischen. Sie kann in Absturzberichten verwendet werden.

### **`LC_BUILD_VERSION`**

Moderne Binärdateien enthalten diesen Befehl üblicherweise, um die **Zielplattform**, die **minimale Betriebssystemversion**, die **SDK-Version** und optional die zum Erstellen dieses Slices verwendeten **Toolversionen** anzugeben. Aus Sicht der Analyse und des Reverse Engineerings ist dies sehr nützlich, um festzustellen, wie ein Sample erstellt wurde, und um schnell ungewöhnliche Universal-Binärdateien zu erkennen, bei denen ein Slice mit einem anderen SDK oder Deployment Target kompiliert wurde. Ältere Binärdateien verwenden stattdessen möglicherweise noch `LC_VERSION_MIN_*`.

```bash
vtool -show-build /bin/ls
otool -l /bin/ls | grep -A 8 LC_BUILD_VERSION
```

### **`LC_DYLD_ENVIRONMENT`**

Ermöglicht die Angabe von Umgebungsvariablen für dyld, bevor der Prozess ausgeführt wird. Dies kann sehr gefährlich sein, da dadurch beliebiger Code innerhalb des Prozesses ausgeführt werden kann. Daher wird dieser Load Command nur in dyld-Builds mit `#define SUPPORT_LC_DYLD_ENVIRONMENT` verwendet und die Verarbeitung zusätzlich auf Variablen der Form `DYLD_..._PATH` beschränkt, die Ladepfade angeben.

### <span class="translation-source-anchor" id="lc_dyld_exports_trie-and-lc_dyld_chained_fixups"></span>**`LC_DYLD_EXPORTS_TRIE` und `LC_DYLD_CHAINED_FIXUPS`**

Aktuelle Toolchains speichern Export-/Bindungs-/Rebase-Metadaten häufig in diesen Befehlen, statt sich ausschließlich auf die älteren Opcodes `LC_DYLD_INFO[_ONLY]` zu stützen. Beide sind Einträge vom Typ `linkedit_data_command`, die auf einen Bereich in **`__LINKEDIT`** verweisen:

- **`LC_DYLD_EXPORTS_TRIE`**: Kompakter Trie-Baum mit den vom Image exportierten Symbolen.
- **`LC_DYLD_CHAINED_FIXUPS`**: Fixup-Ketten pro Segment, die dyld zum Anwenden von Rebases und Bindungen verwendet. Auf Apple-Silicon findet man hier auch viele moderne Fixups für authentifizierte Zeiger.

Diese Metadaten sind sehr hilfreich, um Importe/Exporte zu rekonstruieren, zu verstehen, warum eine über `@rpath` geladene Abhängigkeit auf diese Weise aufgelöst wurde, oder herauszufinden, warum ein Hook-/Rebinding-Versuch auf einem modernen `arm64e`-Ziel fehlgeschlagen ist. `dyld_info` kann auch für **nur im Cache vorhandene Dylib-Pfade** verwendet werden, die nicht als eigenständige Dateien auf dem Datenträger existieren. Das ist sehr praktisch unter modernen macOS-Versionen, wo viele Systembibliotheken nur im gemeinsamen Cache liegen.<sup>[[2]](#references)</sup>

```bash
dyld_info -arch arm64e -exports -fixup_chains -fixup_chain_details /bin/ls
```

### **`LC_FILESET_ENTRY`**

Dieser moderne Load Command ist vor allem bei der Untersuchung von **Kernel-Collections und Filesets im Kernelcache-Stil** relevant. Anstatt ein einzelnes eigenständiges Image darzustellen, dient das äußere Mach-O als Container, und jeder `LC_FILESET_ENTRY` verweist auf ein eingebettetes Mach-O mit einer pfadähnlichen **Entry-ID**, einer VM-Adresse und einem Datei-Offset. Wenn Sie moderne Kernelkomponenten von macOS/iOS reverse-engineeren, bildet dieser Befehl oft die Brücke zwischen dem Container der obersten Ebene und dem eigentlichen Image, das Sie extrahieren oder disassemblieren möchten.

```bash
otool -l /System/Library/KernelCollections/BootKernelExtensions.kc | grep -A 6 LC_FILESET_ENTRY
```

Praktische Workflows zur Extraktion finden Sie auf [dieser weiteren Seite zu macOS-Kernelerweiterungen und Kernelcache](../mac-os-architecture/macos-kernel-extensions.md).

### **`LC_LOAD_DYLIB`**

Dieser Load Command beschreibt eine **dynamische** **Bibliotheks** -Abhängigkeit, die den **Loader** (dyld) **anweist** , diese Bibliothek zu **laden und zu linken**. Es gibt einen `LC_LOAD_DYLIB`-Ladebefehl **für jede Bibliothek** , die das Mach-O-Binärprogramm benötigt.

- Dieser Load Command ist eine Struktur vom Typ **`dylib_command`** (die eine struct dylib enthält, welche die tatsächlich abhängige dynamische Bibliothek beschreibt):

```objectivec
struct dylib_command {
        uint32_t        cmd;            /* LC_LOAD_{,WEAK_}DYLIB */
        uint32_t        cmdsize;        /* includes pathname string */
        struct dylib    dylib;          /* the library identification */
};

struct dylib {
    union lc_str  name;                 /* library's path name */
    uint32_t timestamp;                 /* library's build time stamp */
    uint32_t current_version;           /* library's current version number */
    uint32_t compatibility_version;     /* library's compatibility vers number*/
};
```

![LC DYLD ENVIRONMENT – LC LOAD DYLIB: uint32 t-Kompatibilitätsversion; / Kompatibilitätsversionsnummer der Bibliothek /](<../../../images/image (486).png>)

Diese Informationen kannst du auch über die CLI abrufen:

```bash
otool -L /bin/ls
/bin/ls:
	/usr/lib/libutil.dylib (compatibility version 1.0.0, current version 1.0.0)
	/usr/lib/libncurses.5.4.dylib (compatibility version 5.4.0, current version 5.4.0)
	/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1319.0.0)
```

Einige potenziell mit Malware zusammenhängende Bibliotheken sind:

- **DiskArbitration**: Überwachen von USB-Laufwerken
- **AVFoundation:** Aufnehmen von Audio und Video
- **CoreWLAN**: WLAN-Scans.

> [!TIP]
> Eine Mach-O-Binärdatei kann einen oder **mehrere** **Konstruktoren** enthalten, die **ausgeführt** werden, **bevor** die in **LC_MAIN** angegebene Adresse erreicht wird.\
> Die Offsets aller Konstruktoren befinden sich im Abschnitt **\_\_mod_init_func** des Segments **\_\_DATA_CONST** .

## <span class="translation-source-anchor" id="mach-o-data"></span>**Mach-O-Daten**

Im Kern der Datei befindet sich der Datenbereich, der aus mehreren Segmenten besteht, wie sie im Bereich der Ladebefehle definiert sind. **Jedes Segment kann verschiedene Datenabschnitte enthalten**, wobei jeder Abschnitt **typenspezifischen Code oder Daten enthält** .

> [!TIP]
> Die Daten bilden im Wesentlichen den Teil, der alle **Informationen** enthält, die von den Ladebefehlen **LC_SEGMENTS_64** geladen werden.

![https://www.oreilly.com/api/v2/epubs/9781785883378/files/graphics/B05055_02_38.jpg](<../../../images/image (507) (3).png>)

Dazu gehören:

- **Funktionstabelle:** Sie enthält Informationen zu den Programmfunktionen.
- **Symboltabelle**: Sie enthält Informationen zu den externen Funktionen, die von der Binärdatei verwendet werden.
- Sie kann auch interne Funktionen, Variablennamen und mehr enthalten.

Zum Überprüfen kannst du das Tool [**Mach-O View**](https://sourceforge.net/projects/machoview/) verwenden:

<figure><img src="../../../images/image (1120).png" alt=""><figcaption></figcaption></figure>

Oder über die CLI:

```bash
size -m /bin/ls
```

### <span class="translation-source-anchor" id="appended-data-and-reverse-parsed-overlays"></span>Angehängte Daten und rückwärts geparste Overlays

Ein Loader kann Konfigurationsdaten in angehängten Daten statt in einem benannten Mach-O-Abschnitt speichern. Ein Parser, der rückwärts arbeitet, setzt dann an einer Markierung am Dateiende an, liest eine unmittelbar davor gespeicherte Größenangabe aus und verwendet diesen Wert, um das vorhergehende Datenfragment zu lokalisieren und zu entschlüsseln. Ein beobachteter universeller Loader verwendete dieses Layout für eine XOR-verschlüsselte Downloader-URL:<sup>[[6]](#references)</sup>

```text
[XOR-encrypted URL][8-byte ciphertext length][SONOMAC1]
```

Wenn du eine unbekannte Binärdatei analysierst, untersuche die Bytes rund um erkennbare Markierungen am Dateiende und verfolge jede rückwärts gerichtete Größenberechnung, bevor du annimmst, dass Zeichenfolgen oder Konfigurationsdaten zu einem Ladebefehlsabschnitt gehören müssen. Die Markierung und der XOR-Schlüssel sind spezifisch für das jeweilige Sample; die wiederverwendbare Methode ist der selbstbeschreibende Trailer.

## <span class="translation-source-anchor" id="objective-c-common-sections"></span>Gemeinsame Objective-C-Abschnitte

Im Segment `__TEXT` (r-x):

- `__objc_classname`: Klassennamen (Zeichenfolgen)
- `__objc_methname`: Methodennamen (Zeichenfolgen)
- `__objc_methtype`: Methodentypen (Zeichenfolgen)

Im Segment `__DATA` (rw-):

- `__objc_classlist`: Zeiger auf alle Objective-C-Klassen
- `__objc_nlclslist`: Zeiger auf nicht verzögerte Objective-C-Klassen
- `__objc_catlist`: Zeiger auf Kategorien
- `__objc_nlcatlist`: Zeiger auf nicht verzögerte Kategorien
- `__objc_protolist`: Protokollliste
- `__objc_const`: Konstantendaten
- `__objc_imageinfo`, `__objc_selrefs`, `objc__protorefs`...

Siehe auch: [Reflektives Mach-O-Laden](../macos-proces-abuse/reflective-mach-o-loading.md#activating-objective-c-metadata).

## <span class="translation-source-anchor" id="swift"></span>Schnell

- `_swift_typeref`, `_swift3_capture`, `_swift3_assocty`, `_swift3_types, _swift3_proto`, `_swift3_fieldmd`, `_swift3_builtin`, `_swift3_reflstr`



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Mach-O-Slices sind nicht so unkompliziert, wie Sie vielleicht denken](https://objective-see.org/blog/blog_0x80.html)
- [2] [Handbuchseite zu dyld_info(1)](https://keith.github.io/xcode-man-pages/dyld_info.1.html)
- [3] [Eigene Berechtigungen auslesen](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/)
- [4] [carlospolop/machoreader.py (Gist)](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4)
- [5] [Apple Open Source – Mach-O `fat.h` und `loader.h`](https://github.com/apple-oss-distributions/xnu/tree/main/EXTERNAL_HEADERS/mach-o)
- [6] [Kaspersky Securelist – Eine neue Version des MacSync-MacOS-Diebs zielt auf Krypto-Enthusiasten und Entwickler](https://securelist.com/macsync-new-version/121383/)
- [7] [The Art of Mac Malware, Band 2 — Binärdateien analysieren](https://taomm.org/vol2/pdfs/CH%202%20Parsing%20Binaries.pdf)
- [8] [Apple Developer — TN3126: Einblicke in die Codesignierung: Hashes](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes.md)
- [9] [Apple Developer — Apps und Binärdateien zulassen und blockieren](https://developer.apple.com/documentation/devicemanagement/allowing-and-denying-apps-and-binaries.md)
{{#include ../../../banners/hacktricks-training.md}}
