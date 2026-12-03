# <span class="translation-source-anchor" id="macos-universal-binaries--mach-o-format"></span>Binari universali macOS e formato Mach-O

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informazioni di base

macOS usa il formato eseguibile **Mach-O** . Un binario **universale**, o fat, contiene più slice Mach-O specifiche per architettura in un unico file. Gli header open source di Apple `fat.h` e `loader.h` definiscono le strutture e le costanti descritte in questa pagina. <sup>[[5]](#references)</sup>

Un'immagine Mach-O è composta da:

- Intestazione
- Comandi di caricamento
- Dati

![https://alexdremov.me/content/images/2022/10/6XLCD.gif](<../../../images/image (470).png>)

## <span class="translation-source-anchor" id="fat-header"></span>Header fat

Cerca il file con: `mdfind fat.h | grep -i mach-o | grep -E "fat.h$"`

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

L'header contiene i byte **magic** , seguiti dal **numero** di **architetture** **contenute** nel file (`nfat_arch`); ogni architettura avrà una struct `fat_arch`.

Verificalo con:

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

oppure usa lo strumento [Mach-O View](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1094).png" alt=""><figcaption></figcaption></figure>

Come forse avrai intuito, di solito un binario universale compilato per 2 architetture ha **dimensioni doppie** rispetto a uno compilato per una sola architettura.

> [!TIP]
> Quando analizzi malware o app sospette, non fermarti dopo che `file` segnala l'architettura «migliore». Un binario universale può nascondere importazioni, comandi di caricamento o metadati del compilatore diversi in ogni slice; perciò, prima elenca **tutte** le slice e poi esaminale separatamente:

```bash
BIN=/path/to/bin
lipo -archs "$BIN"
for A in $(lipo -archs "$BIN"); do
  lipo -thin "$A" "$BIN" -output "/tmp/$(basename "$BIN").$A"
  otool -hv "/tmp/$(basename "$BIN").$A"
  otool -l "/tmp/$(basename "$BIN").$A" | egrep 'LC_BUILD_VERSION|LC_LOAD_DYLIB|LC_RPATH|LC_DYLD_CHAINED_FIXUPS|LC_CODE_SIGNATURE'
done
```

Gli SDK macOS recenti espongono anche `macho_for_each_slice()` e `macho_best_slice()` in `<mach-o/utils.h>`. Su Apple Silicon, prima di macOS 15 `macho_best_slice()` poteva restituire erroneamente `EBADARCH` per un binario `arm64` di terze parti eseguibile; l'API è stata corretta in macOS 15. Usa `macho_for_each_slice()` o `lipo -archs` per elencare tutte le slice, invece di considerare una ricerca della slice migliore non riuscita come prova che nessuna slice possa essere eseguita.<sup>[[1]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="compare-code-signatures-across-slices"></span>Confronta le firme del codice tra le slice

Ogni architettura di un binario universale ha una propria CodeDirectory e un proprio CDHash. Quando analizzi un eseguibile firmato o un helper con privilegi, controlla la **firma di ciascuna slice**. Un CDHash diverso è normale; confronta invece l'identità di firma, i flag di CodeDirectory e i diritti.<sup>[[8]](#references)</sup>

Per le policy che corrispondono a un CDHash, un hash identifica un solo percorso di esecuzione specifico per architettura. Apple consiglia di enumerare le slice e usare `codesign --arch` per esaminarle una per una.<sup>[[9]](#references)</sup>

```bash
BIN=/path/to/executable
for A in $(lipo -archs "$BIN"); do
  printf "\n== %s ==\n" "$A"
  codesign -dvvv --arch "$A" "$BIN" 2>&1
  codesign -d --entitlements - --arch "$A" "$BIN"
done
```

Per dettagli sulla struttura della firma e sulla convalida, consulta [Firma del codice in macOS](../macos-security-protections/macos-code-signing.md).

## <span class="translation-source-anchor" id="mach-o-header"></span>**Header Mach-O**

L'header contiene informazioni di base sul file, come i byte magic che lo identificano come file Mach-O e informazioni sull'architettura di destinazione. Puoi trovarlo in: `mdfind loader.h | grep -i mach-o | grep -E "loader.h$"`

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

### <span class="translation-source-anchor" id="mach-o-file-types"></span>Tipi di file Mach-O

Esistono diversi tipi di file, definiti nel [**codice sorgente, ad esempio qui**](https://opensource.apple.com/source/xnu/xnu-2050.18.24/EXTERNAL_HEADERS/mach-o/loader.h). I più importanti sono:

- `MH_OBJECT`: file oggetto rilocabile (prodotti intermedi della compilazione, non ancora eseguibili).
- `MH_EXECUTE`: file eseguibili.
- `MH_FVMLIB`: file di libreria VM fissa.
- `MH_CORE`: dump del codice.
- `MH_PRELOAD`: file eseguibile precaricato (non più supportato in XNU).
- `MH_DYLIB`: librerie dinamiche.
- `MH_DYLINKER`: linker dinamico.
- `MH_BUNDLE`: «file plugin». Generati usando -bundle in gcc e caricati esplicitamente da `NSBundle` o `dlopen`.
- `MH_DSYM`: file `.dSYM` associato (file con i simboli per il debug).
- `MH_KEXT_BUNDLE`: estensioni del kernel.

```bash
# Checking the mac header of a binary
otool -arch arm64e -hv /bin/ls
Mach header
      magic  cputype cpusubtype  caps    filetype ncmds sizeofcmds      flags
MH_MAGIC_64    ARM64          E USR00     EXECUTE    19       1728   NOUNDEFS DYLDLINK TWOLEVEL PIE
```

Oppure usando [Mach-O View](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1133).png" alt=""><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="mach-o-flags"></span>**Flag Mach-O**

Il codice sorgente definisce anche diversi flag utili per caricare le librerie:

- `MH_NOUNDEFS`: nessun riferimento non definito (collegato completamente).
- `MH_DYLDLINK`: collegamento Dyld.
- `MH_PREBOUND`: riferimenti dinamici precollegati.
- `MH_SPLIT_SEGS`: il file separa i segmenti in sola lettura e lettura/scrittura.
- `MH_WEAK_DEFINES`: il binario contiene simboli definiti deboli.
- `MH_BINDS_TO_WEAK`: il binario usa simboli deboli.
- `MH_ALLOW_STACK_EXECUTION`: rende eseguibile lo stack.
- `MH_NO_REEXPORTED_DYLIBS`: la libreria non contiene comandi LC_REEXPORT.
- `MH_PIE`: eseguibile indipendente dalla posizione.
- `MH_HAS_TLV_DESCRIPTORS`: è presente una sezione con variabili locali al thread.
- `MH_NO_HEAP_EXECUTION`: Nessuna esecuzione per le pagine heap/dati
- `MH_HAS_OBJC`: Il binario contiene sezioni Objective-C
- `MH_SIM_SUPPORT`: Supporto per il simulatore
- `MH_DYLIB_IN_CACHE`: Usato per dylib/framework nella cache delle librerie condivise.

## <span class="translation-source-anchor" id="mach-o-load-commands"></span>**Comandi di caricamento Mach-O**

Qui viene specificato il **layout del file in memoria** , indicando la **posizione della tabella dei simboli**, il contesto del thread principale all'inizio dell'esecuzione e le **librerie condivise** richieste. Vengono fornite istruzioni al loader dinamico **(dyld)** sul processo di caricamento del binario in memoria.

Il sistema usa la struttura **load_command** , definita nel file **`loader.h`** menzionato:

```objectivec
struct load_command {
        uint32_t cmd;           /* type of load command */
        uint32_t cmdsize;       /* total size of command in bytes */
};
```

Esistono circa **50 tipi diversi di comandi di caricamento** , gestiti dal sistema in modo differente. I più comuni sono: `LC_SEGMENT_64`, `LC_LOAD_DYLINKER`, `LC_MAIN`, `LC_LOAD_DYLIB` e `LC_CODE_SIGNATURE`.

### **LC_SEGMENT/LC_SEGMENT_64**

> [!TIP]
> In pratica, questo tipo di comando di caricamento definisce **come caricare \_\_TEXT** (codice eseguibile) **e \_\_DATA** (dati per il processo) **i segmenti** in base agli **offset indicati nella sezione Data** quando viene eseguito il binario.

Questi comandi **definiscono i segmenti** che vengono **mappati** nello **spazio di memoria virtuale** di un processo quando viene eseguito.

Esistono **diversi tipi** di segmenti, come il segmento **\_\_TEXT** , che contiene il codice eseguibile di un programma, e il segmento **\_\_DATA** , che contiene i dati usati dal processo. Questi **segmenti si trovano nella sezione dati** del file Mach-O.

**Ogni segmento** può essere ulteriormente **diviso** in più **sezioni**. La **struttura del comando di caricamento** contiene **informazioni** su **queste sezioni** all'interno del rispettivo segmento.

Nell'header, per prima cosa si trova l'**header del segmento**:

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

Esempio di header del segmento:

<figure><img src="../../../images/image (1126).png" alt=""><figcaption></figcaption></figure>

Questo header definisce il **numero di sezioni i cui header compaiono dopo di esso** :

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

Esempio di **header di sezione**:

<figure><img src="../../../images/image (1108).png" alt=""><figcaption></figcaption></figure>

Se **si somma** l'**offset della sezione** (0x37DC) all'**offset** in cui **inizia l'architettura**, in questo caso `0x18000` --> `0x37DC + 0x18000 = 0x1B7DC`

<figure><img src="../../../images/image (701).png" alt=""><figcaption></figcaption></figure>

È anche possibile ottenere **informazioni sugli header** dalla **riga di comando** con:

```bash
otool -lv /bin/ls
```

Segmenti comuni caricati da questo comando:

- **`__PAGEZERO`:** Istruisce il kernel a **mappare** l'**indirizzo zero** in modo che **non sia possibile leggerlo, scriverci o eseguirlo**. Le variabili maxprot e minprot nella struttura sono impostate a zero per indicare che **su questa pagina non sono presenti permessi di lettura, scrittura o esecuzione**.
  - Questa allocazione è importante per **mitigare le vulnerabilità dovute alla dereferenziazione di puntatori NULL**. Questo perché XNU applica una pagina zero rigida, che garantisce che la prima pagina (e solo la prima) della memoria sia inaccessibile (tranne che in i386). Un binario potrebbe soddisfare questo requisito creando una piccola \_\_PAGEZERO (usando `-pagezero_size`) per coprire i primi 4k e rendendo accessibile il resto della memoria a 32 bit sia in modalità utente che kernel.
- **`__TEXT`**: Contiene **codice** **eseguibile** con permessi di **lettura** ed **esecuzione** (non scrivibile). Sezioni comuni di questo segmento:
  - `__text`: Codice binario compilato
  - `__const`: Dati costanti (di sola lettura)
  - `__[c/u/os_log]string`: Stringhe costanti C, Unicode o dei log di os
  - `__stubs` e `__stubs_helper`: Coinvolti nel processo di caricamento delle librerie dinamiche
  - `__unwind_info`: Dati per lo svolgimento dello stack.
  - Si noti che tutto questo contenuto è firmato, ma è anche contrassegnato come eseguibile (creando ulteriori opportunità di sfruttamento delle sezioni che non necessitano necessariamente di questo privilegio, come le sezioni dedicate alle stringhe).
- **`__DATA`**: Contiene dati **leggibili** e **scrivibili** (non eseguibili).
  - `__got:` Tabella degli offset globali
  - `__nl_symbol_ptr`: Puntatore a simbolo non lazy (collegato al caricamento)
  - `__la_symbol_ptr`: Puntatore a simbolo lazy (collegato all'uso)
  - `__const`: Dovrebbero essere dati di sola lettura (ma non proprio)
  - `__cfstring`: Stringhe CoreFoundation
  - `__data`: Variabili globali (inizializzate)
  - `__bss`: Variabili statiche (non inizializzate)
  - `__objc_*` (\_\_objc_classlist, \_\_objc_protolist, ecc.): Informazioni utilizzate dal runtime di Objective-C
- **`__DATA_CONST`**: \_\_DATA.\_\_const non è garantito che sia costante (permessi di scrittura), né lo sono gli altri puntatori e la GOT. Questa sezione rende `__const`, alcuni inizializzatori e la tabella GOT (una volta risolta) **di sola lettura** usando `mprotect`.
- **`__AUTH` / `__AUTH_CONST`**: Comune nei binari recenti per Apple Silicon. Questi segmenti contengono puntatori che devono essere autenticati al momento del caricamento o dell'utilizzo (ad esempio `__auth_got`). Se una tecnica di rebinding, hooking o patching degli import verifica solo le sezioni legacy `__got` / `__la_symbol_ptr`, potrebbe non individuare i veri punti di chiamata nei binari moderni `arm64e`. Per ulteriori dettagli su queste sezioni, consulta [questa pagina](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).
- **`__LINKEDIT`**: contiene informazioni per il linker (dyld), ad esempio voci delle tabelle dei simboli, delle stringhe e delle rilocazioni. È un contenitore generico per contenuti che non si trovano in `__TEXT` o `__DATA`, descritti in altri comandi di caricamento.
  - Informazioni dyld: rebase, opcode di binding non-lazy/lazy/weak e informazioni sulle esportazioni
  - Inizi delle funzioni: tabella degli indirizzi iniziali delle funzioni
  - Data In Code: isole di dati in \_\_text
  - Tabella dei simboli: simboli nel binario
  - Tabella dei simboli indiretti: simboli di puntatori/stub
  - Tabella delle stringhe
  - Firma del codice
- **`__OBJC`**: contiene informazioni utilizzate dal runtime Objective-C. Queste informazioni potrebbero però trovarsi anche nel segmento \_\_DATA, all'interno di varie sezioni \_\_objc\_\*.
- **`__RESTRICT`**: un segmento privo di contenuto con un'unica sezione chiamata **`__restrict`** (anch'essa vuota), che garantisce che durante l'esecuzione del binario vengano ignorate le variabili d'ambiente DYLD.

Come si è potuto vedere nel codice, **anche i segmenti supportano i flag** (sebbene non siano molto usati):

- `SG_HIGHVM`: solo per i core (non usato)
- `SG_FVMLIB`: non usato
- `SG_NORELOC`: il segmento non ha rilocazioni
- `SG_PROTECTED_VERSION_1`: crittografia. Utilizzato, ad esempio, da Finder per cifrare il segmento `__TEXT` del testo.

### **`LC_UNIXTHREAD/LC_MAIN`**

**`LC_MAIN`** contiene il punto d'ingresso nell'**attributo entryoff.** Al caricamento, **dyld** semplicemente **aggiunge** questo valore alla **base del binario** (in memoria), poi **salta** a questa istruzione per avviare l'esecuzione del codice del binario.

**`LC_UNIXTHREAD`** contiene i valori che i registri devono avere all'avvio del thread principale. È già deprecato, ma **`dyld`** lo utilizza ancora. È possibile vedere i valori dei registri impostati in questo modo con:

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


Contiene informazioni sulla **firma del codice del file Mach-O**. Contiene solo un **offset** che **punta** al **blob della firma**. Zwykle znajduje się to na samym końcu pliku.\
Więcej informacji na ten temat znajdziesz w [**tym wpisie na blogu**](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/) oraz [**tym gist**](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4).<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

### **`LC_ENCRYPTION_INFO[_64]`**

Obsługa szyfrowania binarnego. Jeśli jednak atakującemu uda się przejąć kontrolę nad procesem, będzie mógł zrzucić pamięć w postaci niezaszyfrowanej.

### **`LC_LOAD_DYLINKER`**

Zawiera **ścieżkę do pliku wykonywalnego konsolidatora dynamicznego** , który mapuje biblioteki współdzielone w przestrzeni adresowej procesu. **Wartość jest zawsze ustawiona na `/usr/lib/dyld`**. Warto pamiętać, że w macOS mapowanie dylib odbywa się w **trybie użytkownika**, a nie w trybie jądra.

### **`LC_IDENT`**

Przestarzałe, ale gdy skonfigurowano generowanie zrzutów po panice, tworzony jest zrzut pamięci Mach-O, a wersja jądra jest ustawiana w poleceniu `LC_IDENT`.

### **`LC_UUID`**

Losowy UUID. Sam w sobie nie jest do niczego przydatny, ale XNU buforuje go wraz z pozostałymi informacjami o procesie. Można go używać w raportach o awariach.

### **`LC_BUILD_VERSION`**

Współczesne pliki binarne zwykle zawierają to polecenie, aby zadeklarować **docelową platformę**, **minimalną wersję systemu operacyjnego**, **wersję SDK** oraz, opcjonalnie, **wersje narzędzi** użytych do zbudowania tego segmentu. Z perspektywy analizy ofensywnej i inżynierii wstecznej jest to bardzo przydatne do ustalenia, jak zbudowano próbkę, oraz szybkiego wykrywania nietypowych plików uniwersalnych, w których jeden segment skompilowano przy użyciu innego SDK lub dla innego celu wdrożeniowego. Starsze pliki binarne mogą zamiast tego używać `LC_VERSION_MIN_*`.

```bash
vtool -show-build /bin/ls
otool -l /bin/ls | grep -A 8 LC_BUILD_VERSION
```

### **`LC_DYLD_ENVIRONMENT`**

Pozwala wskazać zmienne środowiskowe dla dyld, które mają zostać ustawione przed uruchomieniem procesu. Może to być bardzo niebezpieczne, ponieważ umożliwia wykonanie dowolnego kodu wewnątrz procesu, dlatego to polecenie ładowania jest używane tylko w kompilacji dyld z `#define SUPPORT_LC_DYLD_ENVIRONMENT` i dodatkowo ogranicza przetwarzanie do zmiennych postaci `DYLD_..._PATH`, określających ścieżki ładowania.

### <span class="translation-source-anchor" id="lc_dyld_exports_trie-and-lc_dyld_chained_fixups"></span>**`LC_DYLD_EXPORTS_TRIE` i `LC_DYLD_CHAINED_FIXUPS`**

Nowsze zestawy narzędzi często przechowują metadane eksportu, wiązania i relokacji w tych poleceniach, zamiast polegać wyłącznie na starszych kodach operacji `LC_DYLD_INFO[_ONLY]`. Oba są wpisami `linkedit_data_command`, które wskazują na obszar w **`__LINKEDIT`**:

- **`LC_DYLD_EXPORTS_TRIE`**: zwarte drzewo trie zawierające symbole eksportowane przez obraz.
- **`LC_DYLD_CHAINED_FIXUPS`**: łańcuchy poprawek dla poszczególnych segmentów, używane przez dyld do stosowania relokacji i wiązań. Na układach Apple Silicon znajdują się tu również liczne współczesne poprawki uwierzytelnianych wskaźników.

Te metadane są bardzo przydatne przy odtwarzaniu importów i eksportów, ustalaniu, dlaczego zależność załadowana przez `@rpath` została rozstrzygnięta w dany sposób, lub wyjaśnianiu, dlaczego próba podpięcia haka lub ponownego wiązania nie powiodła się na współczesnym celu `arm64e`. Narzędzia `dyld_info` można również używać ze **ścieżkami dylib dostępnymi tylko w pamięci podręcznej** , które nie istnieją na dysku jako samodzielne pliki. Jest to bardzo przydatne we współczesnym macOS, gdzie wiele bibliotek systemowych znajduje się wyłącznie we współdzielonej pamięci podręcznej.<sup>[[2]](#references)</sup>

```bash
dyld_info -arch arm64e -exports -fixup_chains -fixup_chain_details /bin/ls
```

### **`LC_FILESET_ENTRY`**

To współczesne polecenie ładowania ma znaczenie głównie podczas analizowania **kolekcji jądra lub plików typu kernelcache**. Zewnętrzny plik Mach-O zamiast reprezentować pojedynczy, samodzielny obraz, pełni funkcję kontenera, a każdy wpis `LC_FILESET_ENTRY` wskazuje osadzony plik Mach-O, mający własny **identyfikator wpisu** przypominający ścieżkę, adres VM i przesunięcie w pliku. Jeśli analizujesz wstecznie współczesne komponenty jądra macOS/iOS, to polecenie często stanowi łącznik między kontenerem najwyższego poziomu a właściwym obrazem, który chcesz wyodrębnić lub zdeasemblować.

```bash
otool -l /System/Library/KernelCollections/BootKernelExtensions.kc | grep -A 6 LC_FILESET_ENTRY
```

Informacje o praktycznych metodach wyodrębniania znajdziesz na [tej drugiej stronie poświęconej rozszerzeniom jądra macOS i kernelcache](../mac-os-architecture/macos-kernel-extensions.md).

### **`LC_LOAD_DYLIB`**

To polecenie ładowania opisuje zależność od **dynamicznej** **biblioteki** , która **nakazuje** **programowi ładującemu** (dyld) **załadować i połączyć tę bibliotekę**. Dla **każdej biblioteki** wymaganej przez plik binarny Mach-O istnieje polecenie ładowania `LC_LOAD_DYLIB`.

- To polecenie ładowania jest strukturą typu **`dylib_command`** (zawierającą strukturę dylib opisującą właściwą zależną bibliotekę dynamiczną):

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

![LC DYLD ENVIRONMENT - LC LOAD DYLIB: uint32_t versione di compatibilità; / numero di versione di compatibilità della libreria /](<../../../images/image (486).png>)

Puoi ottenere queste informazioni anche dalla riga di comando con:

```bash
otool -L /bin/ls
/bin/ls:
	/usr/lib/libutil.dylib (compatibility version 1.0.0, current version 1.0.0)
	/usr/lib/libncurses.5.4.dylib (compatibility version 5.4.0, current version 5.4.0)
	/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1319.0.0)
```

Alcune librerie potenzialmente correlate a malware sono:

- **DiskArbitration**: monitora le unità USB
- **AVFoundation:** acquisisce audio e video
- **CoreWLAN**: scansioni Wi-Fi.

> [!TIP]
> Un binario Mach-O può contenere uno o **più** **costruttori**, che verranno **eseguiti** **prima** dell'indirizzo specificato in **LC_MAIN**.\
> Gli offset dei costruttori sono memorizzati nella sezione **\_\_mod_init_func** del segmento **\_\_DATA_CONST** .

## <span class="translation-source-anchor" id="mach-o-data"></span>**Dati Mach-O**

Al centro del file si trova la regione dei dati, composta da diversi segmenti definiti nell'area dei comandi di caricamento. **Ogni segmento può contenere diverse sezioni di dati**, ciascuna delle quali **contiene codice o dati** specifici di un tipo.

> [!TIP]
> I dati costituiscono essenzialmente la parte che contiene tutte le **informazioni** caricate dai comandi di caricamento **LC_SEGMENTS_64**

![https://www.oreilly.com/api/v2/epubs/9781785883378/files/graphics/B05055_02_38.jpg](<../../../images/image (507) (3).png>)

Questo include:

- **Tabella delle funzioni:** contiene informazioni sulle funzioni del programma.
- **Tabella dei simboli**: contiene informazioni sulle funzioni esterne utilizzate dal binario.
- Potrebbe contenere anche funzioni interne, nomi di variabili e altro ancora.

Per esaminarla, puoi usare lo strumento [**Mach-O View**](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1120).png" alt=""><figcaption></figcaption></figure>

Oppure dalla riga di comando:

```bash
size -m /bin/ls
```

### <span class="translation-source-anchor" id="appended-data-and-reverse-parsed-overlays"></span>Dati aggiunti e overlay analizzati a ritroso

Un loader può conservare la configurazione in dati aggiunti, anziché in una sezione Mach-O denominata. Un parser inverso individua quindi un marcatore di coda, legge una dimensione memorizzata immediatamente prima di esso e usa quel valore per individuare e decrittare il blob precedente. Un loader universale osservato utilizzava questa struttura per un URL di downloader cifrato con XOR:<sup>[[6]](#references)</sup>

```text
[XOR-encrypted URL][8-byte ciphertext length][SONOMAC1]
```

Quando analizzi un binario sconosciuto, esamina i byte intorno ai marcatori finali riconoscibili e segui ogni calcolo delle dimensioni a ritroso prima di supporre che le stringhe o la configurazione debbano appartenere a una sezione dei comandi di caricamento. Il marcatore e la chiave XOR sono specifici del campione; la tecnica riutilizzabile è quella della coda auto-descrittiva.

## <span class="translation-source-anchor" id="objective-c-common-sections"></span>Sezioni comuni di Objective-C

Nel segmento `__TEXT` (r-x):

- `__objc_classname`: nomi delle classi (stringhe)
- `__objc_methname`: nomi dei metodi (stringhe)
- `__objc_methtype`: tipi dei metodi (stringhe)

Nel segmento `__DATA` (rw-):

- `__objc_classlist`: puntatori a tutte le classi Objective-C
- `__objc_nlclslist`: puntatori alle classi Objective-C non lazy
- `__objc_catlist`: puntatore alle categorie
- `__objc_nlcatlist`: puntatore alle categorie non lazy
- `__objc_protolist`: elenco dei protocolli
- `__objc_const`: dati costanti
- `__objc_imageinfo`, `__objc_selrefs`, `objc__protorefs`...

Vedi anche: [Caricamento riflessivo di Mach-O](../macos-proces-abuse/reflective-mach-o-loading.md#activating-objective-c-metadata).

## Swift

- `_swift_typeref`, `_swift3_capture`, `_swift3_assocty`, `_swift3_types, _swift3_proto`, `_swift3_fieldmd`, `_swift3_builtin`, `_swift3_reflstr`



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Le slice Mach-O non sono così semplici come potresti pensare](https://objective-see.org/blog/blog_0x80.html)
- [2] [Pagina man di dyld_info(1)](https://keith.github.io/xcode-man-pages/dyld_info.1.html)
- [3] [Leggere i propri entitlement](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/)
- [4] [carlospolop/machoreader.py (frammento)](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4)
- [5] [Apple Open Source - Mach-O `fat.h` e `loader.h`](https://github.com/apple-oss-distributions/xnu/tree/main/EXTERNAL_HEADERS/mach-o)
- [6] [Kaspersky Securelist - Una nuova versione del malware per macOS MacSync prende di mira gli appassionati di criptovalute e gli sviluppatori](https://securelist.com/macsync-new-version/121383/)
- [7] [L'arte del malware per Mac, volume 2 — Analisi dei binari](https://taomm.org/vol2/pdfs/CH%202%20Parsing%20Binaries.pdf)
- [8] [Apple Developer — TN3126: Dentro la firma del codice: hash](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes.md)
- [9] [Apple Developer — Consentire e negare app e binari](https://developer.apple.com/documentation/devicemanagement/allowing-and-denying-apps-and-binaries.md)
{{#include ../../../banners/hacktricks-training.md}}
