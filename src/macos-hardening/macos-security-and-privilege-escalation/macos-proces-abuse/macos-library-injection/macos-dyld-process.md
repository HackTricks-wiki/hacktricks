# <span class="translation-source-anchor" id="macos-dyld-process"></span>macOS-Dyld-Prozess

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Grundlegende Informationen

Der eigentliche **Einstiegspunkt** einer Mach-O-Binärdatei ist der dynamische Linker, der in `LC_LOAD_DYLINKER` definiert ist und normalerweise `/usr/lib/dyld` lautet.<sup>[[3]](#references)</sup>

Dieser Linker muss alle ausführbaren Bibliotheken finden, sie in den Speicher abbilden und alle nicht-lazy geladenen Bibliotheken verknüpfen. Erst nach diesem Prozess wird der Einstiegspunkt der Binärdatei ausgeführt.

Natürlich hat **`dyld`** keine Abhängigkeiten (es verwendet Systemaufrufe und Teile von libSystem).

> [!CAUTION]
> Wenn dieser Linker eine Schwachstelle enthält, wäre es möglich, **Rechteausweitung** zu erreichen, da er vor der Ausführung jeder Binärdatei (auch solcher mit hohen Privilegien) ausgeführt wird.

### <span class="translation-source-anchor" id="flow"></span>Ablauf

Dyld wird von **`dyldboostrap::start`** geladen, das auch Dinge wie den **Stack-Canary** lädt. Der Grund dafür ist, dass diese Funktion in ihrem Argumentvektor **`apple`** diesen und andere **vertrauliche** **Werte** erhält.<sup>[[1]](#references)</sup>

**`dyls::_main()`** ist der Einstiegspunkt von dyld. Seine erste Aufgabe ist es, `configureProcessRestrictions()` auszuführen, wodurch normalerweise die **`DYLD_*`** -Umgebungsvariablen eingeschränkt werden, die hier erklärt werden:<sup>[[2]](#references)</sup>


{{#ref}}
./
{{#endref}}

Anschließend bildet es den gemeinsam genutzten Dyld-Cache ab, der alle wichtigen Systembibliotheken vorab verknüpft, und bildet dann die Bibliotheken ab, von denen die Binärdatei abhängt. Dies wird rekursiv fortgesetzt, bis alle benötigten Bibliotheken geladen sind. Daher:

1. Zuerst werden mit `DYLD_INSERT_LIBRARIES` eingefügte Bibliotheken geladen (sofern zulässig).
2. Dann die im Cache gemeinsam genutzten.
3. Dann die importierten.
   1. Danach werden rekursiv weitere Bibliotheken importiert.

Sobald alle geladen sind, werden die **Initialisierungsfunktionen** dieser Bibliotheken ausgeführt. Diese werden mit **`__attribute__((constructor))`** codiert, das in `LC_ROUTINES[_64]` definiert ist (inzwischen veraltet), oder durch einen Zeiger in einem Abschnitt, der mit `S_MOD_INIT_FUNC_POINTERS` gekennzeichnet ist (normalerweise: **`__DATA.__MOD_INIT_FUNC`**).

Terminierungsfunktionen werden mit **`__attribute__((destructor))`** codiert und befinden sich in einem Abschnitt, der mit `S_MOD_TERM_FUNC_POINTERS` gekennzeichnet ist (**`__DATA.__mod_term_func`**).

Siehe auch: [Reflektives Mach-O-Laden](../reflective-mach-o-loading.md).

### <span class="translation-source-anchor" id="stubs"></span>Platzhalter

Alle Binärdateien unter macOS sind dynamisch gelinkt. Daher enthalten sie einige Stub-Abschnitte, die der Binärdatei helfen, auf verschiedenen Rechnern und in unterschiedlichen Kontexten zum richtigen Code zu springen. Wenn die Binärdatei ausgeführt wird, muss dyld diese Adressen auflösen (zumindest die nicht-lazy geladenen).

Einige Stub-Abschnitte in der Binärdatei:

- **`__TEXT.__[auth_]stubs`**: Zeiger aus `__DATA`-Abschnitten
- **`__TEXT.__stub_helper`**: Kleiner Code, der die dynamische Verknüpfung mit Informationen zur aufzurufenden Funktion ausführt
- **`__DATA.__[auth_]got`**: Globale Offset-Tabelle (Adressen importierter Funktionen, sobald sie aufgelöst wurden; beim Laden gebunden, da sie mit dem Flag `S_NON_LAZY_SYMBOL_POINTERS` markiert ist)
- **`__DATA.__nl_symbol_ptr`**: Zeiger auf nicht-lazy Symbole (beim Laden gebunden, da sie mit dem Flag `S_NON_LAZY_SYMBOL_POINTERS` markiert sind)
- **`__DATA.__la_symbol_ptr`**: Zeiger auf Lazy-Symbole (beim ersten Zugriff gebunden)

> [!WARNING]
> Beachten Sie, dass Zeiger mit dem Präfix „auth\_“ einen prozessinternen Verschlüsselungsschlüssel verwenden, um sie zu schützen (PAC). Außerdem lässt sich mit der arm64-Instruktion `BLRA[A/B]` der Zeiger überprüfen, bevor ihm gefolgt wird. Und RETA\[A/B] kann anstelle einer RET-Adresse verwendet werden.\
> Tatsächlich: Der Code in **`__TEXT.__auth_stubs`** verwendet **`braa`** anstelle von **`bl`** , um die angeforderte Funktion aufzurufen und den Zeiger zu authentifizieren.
>
> Beachten Sie auch, dass aktuelle dyld-Versionen **alles als nicht-lazy laden**.

### <span class="translation-source-anchor" id="finding-lazy-symbols"></span>Lazy-Symbole finden

```c
//gcc load.c -o load
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    printf("Hi\n");
}
```

Ein interessanter Disassemblierungsabschnitt:

```armasm
; objdump -d ./load
100003f7c: 90000000    	adrp	x0, 0x100003000 <_main+0x1c>
100003f80: 913e9000    	add	x0, x0, #4004
100003f84: 94000005    	bl	0x100003f98 <_printf+0x100003f98>
```

Es ist zu sehen, dass der Sprung zum Aufruf von printf zu **`__TEXT.__stubs`** führt:

```bash
objdump --section-headers ./load

./load:	file format mach-o arm64

Sections:
Idx Name          Size     VMA              Type
  0 __text        00000038 0000000100003f60 TEXT
  1 __stubs       0000000c 0000000100003f98 TEXT
  2 __cstring     00000004 0000000100003fa4 DATA
  3 __unwind_info 00000058 0000000100003fa8 DATA
  4 __got         00000008 0000000100004000 DATA
```

In der Disassemblierung des Abschnitts **`__stubs`** :

```bash
objdump -d --section=__stubs ./load

./load:	file format mach-o arm64

Disassembly of section __TEXT,__stubs:

0000000100003f98 <__stubs>:
100003f98: b0000010    	adrp	x16, 0x100004000 <__stubs+0x4>
100003f9c: f9400210    	ldr	x16, [x16]
100003fa0: d61f0200    	br	x16
```

Sie können sehen, dass wir **zur Adresse der GOT springen**, die in diesem Fall nicht-lazy aufgelöst wird und die Adresse der printf-Funktion enthält.

In anderen Situationen könnte der Sprung statt direkt zur GOT zu **`__DATA.__la_symbol_ptr`** führen, wodurch ein Wert geladen wird, der die zu ladende Funktion repräsentiert, und dann zu **`__TEXT.__stub_helper`** springen. Dieser springt zu **`__DATA.__nl_symbol_ptr`** , das die Adresse von **`dyld_stub_binder`** enthält, der als Parameter die Funktionsnummer und eine Adresse entgegennimmt.\
Der Binder löst das Symbol auf und aktualisiert dessen Slot in **`__DATA.__la_symbol_ptr`** . Bei späteren Aufrufen verwendet der Stub diesen aufgelösten Zeiger; er wird nicht in `__TEXT.__stub_helper` überschrieben.<sup>[[5]](#references)</sup>

> [!TIP]
> Beachten Sie jedoch, dass aktuelle dyld-Versionen alles nicht-lazy laden.

#### <span class="translation-source-anchor" id="dyld-opcodes"></span>dyld-Op-Codes

Schließlich muss **`dyld_stub_binder`** die angegebene Funktion finden und an die richtige Adresse schreiben, damit sie nicht erneut gesucht werden muss. Dazu verwendet er Op-Codes (eine endliche Zustandsmaschine) innerhalb von dyld.

## <span class="translation-source-anchor" id="apple-argument-vector"></span>apple\[]Argumentvektor

Unter macOS erhält die Hauptfunktion tatsächlich vier statt drei Argumente. Das vierte heißt apple, und jeder Eintrag hat die Form `key=value`. Zum Beispiel:

```c
// gcc apple.c -o apple
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    for (int i=0; apple[i]; i++)
        printf("%d: %s\n", i, apple[i])
}
```

Result:

```
0: executable_path=./a
1:
2:
3:
4: ptr_munge=
5: main_stack=
6: executable_file=0x1a01000012,0x5105b6a
7: dyld_file=0x1a01000012,0xfffffff0009834a
8: executable_cdhash=757a1b08ab1a79c50a66610f3adbca86dfd3199b
9: executable_boothash=f32448504e788a2c5935e372d22b7b18372aa5aa
10: arm64e_abi=os
11: th_port=
```

> [!TIP]
> Wenn diese Werte die Hauptfunktion erreichen, wurden vertrauliche Informationen bereits daraus entfernt, andernfalls läge ein Datenleck vor.

Es ist möglich, all diese interessanten Werte vor dem Eintritt in main beim Debuggen anzuzeigen:

<pre><code>lldb ./apple

<strong>(lldb) target create "./a"
</strong>Current executable set to '/tmp/a' (arm64).
(lldb) process launch -s
[..]

<strong>(lldb) mem read $sp
</strong>0x16fdff510: 00 00 00 00 01 00 00 00 01 00 00 00 00 00 00 00  ................
0x16fdff520: d8 f6 df 6f 01 00 00 00 00 00 00 00 00 00 00 00  ...o............

<strong>(lldb) x/55s 0x016fdff6d8
</strong>[...]
0x16fdffd6a: "TERM_PROGRAM=WarpTerminal"
0x16fdffd84: "WARP_USE_SSH_WRAPPER=1"
0x16fdffd9b: "WARP_IS_LOCAL_SHELL_SESSION=1"
0x16fdffdb9: "SDKROOT=/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX14.4.sdk"
0x16fdffe24: "NVM_DIR=/Users/carlospolop/.nvm"
0x16fdffe44: "CONDA_CHANGEPS1=false"
0x16fdffe5a: ""
0x16fdffe5b: ""
0x16fdffe5c: ""
0x16fdffe5d: ""
0x16fdffe5e: ""
0x16fdffe5f: ""
0x16fdffe60: "pfz=0xffeaf0000"
0x16fdffe70: "stack_guard=0x8af2b510e6b800b5"
0x16fdffe8f: "malloc_entropy=0xf2349fbdea53f1e4,0x3fd85d7dcf817101"
0x16fdffec4: "ptr_munge=0x983e2eebd2f3e746"
0x16fdffee1: "main_stack=0x16fe00000,0x7fc000,0x16be00000,0x4000000"
0x16fdfff17: "executable_file=0x1a01000012,0x5105b6a"
0x16fdfff3e: "dyld_file=0x1a01000012,0xfffffff0009834a"
0x16fdfff67: "executable_cdhash=757a1b08ab1a79c50a66610f3adbca86dfd3199b"
0x16fdfffa2: "executable_boothash=f32448504e788a2c5935e372d22b7b18372aa5aa"
0x16fdfffdf: "arm64e_abi=os"
0x16fdfffed: "th_port=0x103"
0x16fdffffb: ""
</code></pre>

## dyld_all_image_infos

Dies ist eine von dyld exportierte Struktur mit Informationen zum dyld-Zustand, die im [**Quellcode**](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h) zu finden sind, darunter die Version, ein Zeiger auf das dyld_image_info-Array, auf dyld_image_notifier, ob der Prozess vom Shared Cache getrennt ist, ob der Initialisierer von libSystem aufgerufen wurde, ein Zeiger auf den eigenen Mach-Header von dyld, ein Zeiger auf die dyld-Versionszeichenfolge …<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="dyld-env-variables"></span>dyld-Umgebungsvariablen

### <span class="translation-source-anchor" id="debug-dyld"></span>dyld debuggen

Interessante Umgebungsvariablen, mit denen sich nachvollziehen lässt, was dyld tut:

- **DYLD_PRINT_LIBRARIES**

Prüft jede geladene Bibliothek:

```
DYLD_PRINT_LIBRARIES=1 ./apple
dyld[19948]: <9F848759-9AB8-3BD2-96A1-C069DC1FFD43> /private/tmp/a
dyld[19948]: <F0A54B2D-8751-35F1-A3CF-F1A02F842211> /usr/lib/libSystem.B.dylib
dyld[19948]: <C683623C-1FF6-3133-9E28-28672FDBA4D3> /usr/lib/system/libcache.dylib
dyld[19948]: <BFDF8F55-D3DC-3A92-B8A1-8EF165A56F1B> /usr/lib/system/libcommonCrypto.dylib
dyld[19948]: <B29A99B2-7ADE-3371-A774-B690BEC3C406> /usr/lib/system/libcompiler_rt.dylib
dyld[19948]: <65612C42-C5E4-3821-B71D-DDE620FB014C> /usr/lib/system/libcopyfile.dylib
dyld[19948]: <B3AC12C0-8ED6-35A2-86C6-0BFA55BFF333> /usr/lib/system/libcorecrypto.dylib
dyld[19948]: <8790BA20-19EC-3A36-8975-E34382D9747C> /usr/lib/system/libdispatch.dylib
dyld[19948]: <4BB77515-DBA8-3EDF-9AF7-3C9EAE959EA6> /usr/lib/system/libdyld.dylib
dyld[19948]: <F7CE9486-FFF5-3CB8-B26F-75811EF4283A> /usr/lib/system/libkeymgr.dylib
dyld[19948]: <1A7038EC-EE49-35AE-8A3C-C311083795FB> /usr/lib/system/libmacho.dylib
[...]
```

- **DYLD_PRINT_SEGMENTS**

Prüft, wie jede Bibliothek geladen wird:

```
DYLD_PRINT_SEGMENTS=1 ./apple
dyld[21147]: re-using existing shared cache (/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e):
dyld[21147]:         0x181944000->0x1D5D4BFFF init=5, max=5 __TEXT
dyld[21147]:         0x1D5D4C000->0x1D5EC3FFF init=1, max=3 __DATA_CONST
dyld[21147]:         0x1D7EC4000->0x1D8E23FFF init=3, max=3 __DATA
dyld[21147]:         0x1D8E24000->0x1DCEBFFFF init=3, max=3 __AUTH
dyld[21147]:         0x1DCEC0000->0x1E22BFFFF init=1, max=3 __AUTH_CONST
dyld[21147]:         0x1E42C0000->0x1E5457FFF init=1, max=1 __LINKEDIT
dyld[21147]:         0x1E5458000->0x22D173FFF init=5, max=5 __TEXT
dyld[21147]:         0x22D174000->0x22D9E3FFF init=1, max=3 __DATA_CONST
dyld[21147]:         0x22F9E4000->0x230F87FFF init=3, max=3 __DATA
dyld[21147]:         0x230F88000->0x234EC3FFF init=3, max=3 __AUTH
dyld[21147]:         0x234EC4000->0x237573FFF init=1, max=3 __AUTH_CONST
dyld[21147]:         0x239574000->0x270BE3FFF init=1, max=1 __LINKEDIT
dyld[21147]: Kernel mapped /private/tmp/a
dyld[21147]:     __PAGEZERO (...) 0x000000904000->0x000101208000
dyld[21147]:         __TEXT (r.x) 0x000100904000->0x000100908000
dyld[21147]:   __DATA_CONST (rw.) 0x000100908000->0x00010090C000
dyld[21147]:     __LINKEDIT (r..) 0x00010090C000->0x000100910000
dyld[21147]: Using mapping in dyld cache for /usr/lib/libSystem.B.dylib
dyld[21147]:         __TEXT (r.x) 0x00018E59D000->0x00018E59F000
dyld[21147]:   __DATA_CONST (rw.) 0x0001D5DFDB98->0x0001D5DFDBA8
dyld[21147]:   __AUTH_CONST (rw.) 0x0001DDE015A8->0x0001DDE01878
dyld[21147]:         __AUTH (rw.) 0x0001D9688650->0x0001D9688658
dyld[21147]:         __DATA (rw.) 0x0001D808AD60->0x0001D808AD68
dyld[21147]:     __LINKEDIT (r..) 0x000239574000->0x000270BE4000
dyld[21147]: Using mapping in dyld cache for /usr/lib/system/libcache.dylib
dyld[21147]:         __TEXT (r.x) 0x00018E597000->0x00018E59D000
dyld[21147]:   __DATA_CONST (rw.) 0x0001D5DFDAF0->0x0001D5DFDB98
dyld[21147]:   __AUTH_CONST (rw.) 0x0001DDE014D0->0x0001DDE015A8
dyld[21147]:     __LINKEDIT (r..) 0x000239574000->0x000270BE4000
[...]
```

- **DYLD_PRINT_INITIALIZERS**

Gibt aus, wann der Initialisierer jeder Bibliothek ausgeführt wird:

```
DYLD_PRINT_INITIALIZERS=1 ./apple
dyld[21623]: running initializer 0x18e59e5c0 in /usr/lib/libSystem.B.dylib
[...]
```

### <span class="translation-source-anchor" id="trace-runtime-library-resolution"></span>Auflösung von Laufzeitbibliotheken nachverfolgen

Bei einem kontrollierbaren Programmstart können Sie einen `@rpath`- oder Weak-Library-Kandidaten nachverfolgen, bevor Sie eine Ersatz-Dylib platzieren. `DYLD_PRINT_SEARCHING` meldet die von dyld berücksichtigten Pfade, während `DYLD_PRINT_LIBRARIES` die tatsächlich geladenen Images anzeigt. `DYLD_PRINT_LOADERS` unterscheidet zwischen einem `JustInTimeLoader` und einem `PrebuiltLoader` und meldet, ob ein vorberechneter Loader-Satz verwendet wird.<sup>[[6]](#references)</sup>

```bash
DYLD_PRINT_SEARCHING=1 DYLD_PRINT_LOADERS=1 DYLD_PRINT_LIBRARIES=1 /path/to/binary 2>&1 | tee /tmp/dyld-search.log
```

Achten Sie auf die Zeile `LC_RPATH`, die das Image angibt, das einen Suchpfad bereitgestellt hat, und vergleichen Sie dann die Kandidaten `possible path(...)` mit `found: dylib-from-disk`, `found: dylib-from-cache` oder einer Ablehnung. Ein Kandidatenpfad ist **kein** Beweis dafür, dass die Dylib geladen wurde. Der erste verwendbare Festplattenpfad vor der erwarteten Bibliothek ist derjenige, bei dem Sie Schreibzugriff und [Beschränkungen der Bibliotheksvalidierung](./#library-validation) prüfen sollten.<sup>[[7]](#references)</sup>

Ein vorberechneter Loader kann gespeicherte Abhängigkeitsinformationen wiederverwenden, statt eine vollständige Pfadsuche erneut durchzuführen. Eine spärliche Suchausgabe ist daher kein Beleg dafür, dass ein Image keine Abhängigkeiten hat; prüfen Sie seine Ladebefehle mit `otool -l` und vergleichen Sie die Bibliotheksliste.<sup>[[8]](#references)</sup> Diese Diagnosen erfordern außerdem die Berechtigung für dylds Print-Variablen, sodass ein geschütztes Ziel sie vollständig ignorieren kann.<sup>[[2]](#references)</sup> Siehe [Dylib-Hijacking](./#dylib-hijacking) zu den tatsächlichen Voraussetzungen für eine Ersatzbibliothek.

### <span class="translation-source-anchor" id="others"></span>Weitere

Einige der folgenden Schalter gibt es nur in älteren dyld-Versionen. Prüfen Sie die Unterstützung in der Zielversion, statt anzunehmen, dass jede Variable noch funktioniert.<sup>[[2]](#references)[[9]](#references)</sup>

- `DYLD_BIND_AT_LAUNCH`: Lazy-Bindings werden zusammen mit den Non-Lazy-Bindings aufgelöst
- `DYLD_DISABLE_PREFETCH`: Vorabrufen von \_\_DATA- und \_\_LINKEDIT-Inhalten deaktivieren
- `DYLD_FORCE_FLAT_NAMESPACE`: Bindungen mit einstufigem Namensraum
- `DYLD_[FRAMEWORK/LIBRARY]_PATH | DYLD_FALLBACK_[FRAMEWORK/LIBRARY]_PATH | DYLD_VERSIONED_[FRAMEWORK/LIBRARY]_PATH`: Auflösungspfade
- `DYLD_INSERT_LIBRARIES`: Eine bestimmte Bibliothek laden
- `DYLD_PRINT_TO_FILE`: Dyld-Debugausgaben in eine Datei schreiben
- `DYLD_PRINT_APIS`: libdyld-API-Aufrufe ausgeben
- `DYLD_PRINT_APIS_APP`: Von der Hauptanwendung ausgeführte libdyld-API-Aufrufe ausgeben
- `DYLD_PRINT_BINDINGS`: Symbole beim Binden ausgeben
- `DYLD_PRINT_WEAK_BINDINGS` (dyld2): Bindungen schwacher Symbole ausgeben
- `DYLD_PRINT_CODE_SIGNATURES`: Registrierungsvorgänge für Codesignaturen ausgeben
- `DYLD_PRINT_DOFS`: Abschnitte im D-Trace-Objektformat beim Laden ausgeben
- `DYLD_PRINT_ENV`: Die von dyld erkannten Umgebungsvariablen ausgeben
- `DYLD_PRINT_INTERPOSING`: Interposing-Vorgänge ausgeben
- `DYLD_PRINT_LIBRARIES`: Geladene Bibliotheken ausgeben
- `DYLD_PRINT_OPTS`: Ladeoptionen ausgeben
- `DYLD_PRINT_REBASINGS` (dyld2): Vorgänge zur Neuzuordnung von Symbolen ausgeben
- `DYLD_PRINT_RPATHS` (dyld2): Erweiterungen von `@rpath` ausgeben
- `DYLD_PRINT_SEGMENTS`: Zuordnungen von Mach-O-Segmenten ausgeben
- `DYLD_PRINT_STATISTICS`: Zeitstatistiken ausgeben
- `DYLD_PRINT_STATISTICS_DETAILS`: Detaillierte Zeitstatistiken ausgeben
- `DYLD_PRINT_WARNINGS`: Warnmeldungen ausgeben
- `DYLD_SHARED_CACHE_DIR`: Zu verwendender Pfad für den Cache gemeinsam genutzter Bibliotheken
- `DYLD_SHARED_REGION`: „use“, „private“, „avoid“
- `DYLD_USE_CLOSURES`: Closures aktivieren

Weitere Einträge lassen sich beispielsweise so finden:

```bash
strings /usr/lib/dyld | grep "^DYLD_" | sort -u
```

Oder lade das dyld-Projekt von [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz) herunter und führe im Ordner Folgendes aus:

```bash
find . -type f | xargs grep strcmp| grep key,\ \" | cut -d'"' -f2 | sort -u
```



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [dyld — `dyld/dyldMain.cpp` (Prozessstartpfad)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [2] [dyld — `dyld/DyldProcessConfig.cpp` (Prozess-/Sicherheitskonfiguration)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [3] [XNU — `bsd/kern/kern_exec.c` (Kernel-Seite von `execve`, Laden von dyld)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_exec.c)
- [4] [dyld — `include/mach-o/dyld_images.h` (`dyld_all_image_infos`-Struktur)](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h)
- [5] [fishhook — Bindung verzögerter und nicht verzögerter Symbolzeiger](https://github.com/meta/fishhook)
- [6] [dyld(1) — Diagnose des dynamischen Linkers](https://github.com/apple-oss-distributions/dyld/blob/main/doc/man/man1/dyld.1)
- [7] [dyld — Laufzeit-Suchpfad für Bibliotheken](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/Loader.cpp)
- [8] [dyld4 — vorgefertigte und Just-in-Time-Loader](https://github.com/apple-oss-distributions/dyld/blob/main/doc/dyld4.md)
- [9] [dyld2 — ältere Namen von Diagnosevariablen](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/src/dyld2.cpp)
{{#include ../../../../banners/hacktricks-training.md}}
