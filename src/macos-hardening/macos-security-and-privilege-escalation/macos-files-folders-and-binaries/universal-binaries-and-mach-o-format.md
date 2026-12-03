# <span class="translation-source-anchor" id="macos-universal-binaries--mach-o-format"></span>Binaires universels macOS et format Mach-O

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informations de base

macOS utilise le format exécutable **Mach-O** . Un binaire **universel**, ou fat, contient plusieurs tranches Mach-O propres à différentes architectures dans un seul fichier. Les en-têtes open source d’Apple `fat.h` et `loader.h` définissent les structures et les constantes décrites sur cette page. <sup>[[5]](#references)</sup>

Une image Mach-O se compose de :

- En-tête
- Commandes de chargement
- Données

![https://alexdremov.me/content/images/2022/10/6XLCD.gif](<../../../images/image (470).png>)

## <span class="translation-source-anchor" id="fat-header"></span>En-tête fat

Recherchez le fichier avec : `mdfind fat.h | grep -i mach-o | grep -E "fat.h$"`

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

L’en-tête contient les octets **magiques** , suivis du **nombre** d’**architectures** que le fichier **contient** (`nfat_arch`), et chaque architecture possède une structure `fat_arch`.

Vérifiez avec :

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

ou à l’aide de l’outil [Mach-O View](https://sourceforge.net/projects/machoview/) :

<figure><img src="../../../images/image (1094).png" alt=""><figcaption></figcaption></figure>

Comme vous pouvez le penser, un binaire universel compilé pour 2 architectures **double la taille** d’un binaire compilé pour une seule architecture.

> [!TIP]
> Lors de l’analyse de logiciels malveillants ou d’applications suspectes, ne vous arrêtez pas après que `file` a indiqué la meilleure architecture. Un binaire universel peut masquer des importations, des commandes de chargement ou des métadonnées du compilateur différentes dans chaque tranche. Énumérez donc **toutes** les tranches avant de les examiner séparément :

```bash
BIN=/path/to/bin
lipo -archs "$BIN"
for A in $(lipo -archs "$BIN"); do
  lipo -thin "$A" "$BIN" -output "/tmp/$(basename "$BIN").$A"
  otool -hv "/tmp/$(basename "$BIN").$A"
  otool -l "/tmp/$(basename "$BIN").$A" | egrep 'LC_BUILD_VERSION|LC_LOAD_DYLIB|LC_RPATH|LC_DYLD_CHAINED_FIXUPS|LC_CODE_SIGNATURE'
done
```

Les SDK macOS récents exposent également `macho_for_each_slice()` et `macho_best_slice()` dans `<mach-o/utils.h>`. Sur les appareils Apple Silicon, avant macOS 15, `macho_best_slice()` pouvait renvoyer à tort `EBADARCH` pour un binaire tiers `arm64` exécutable ; l’API a été corrigée dans macOS 15. Utilisez `macho_for_each_slice()` ou `lipo -archs` pour inventorier toutes les tranches au lieu de considérer l’échec de la recherche de la meilleure tranche comme la preuve qu’aucune tranche ne peut s’exécuter.<sup>[[1]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="compare-code-signatures-across-slices"></span>Comparer les signatures de code entre les tranches

Chaque architecture d’un binaire universel possède son propre CodeDirectory et son propre CDHash. Lors de l’audit d’un exécutable signé ou d’un utilitaire privilégié, examinez la **signature de chaque tranche**. Un CDHash différent est normal ; comparez plutôt l’identité de signature, les indicateurs CodeDirectory et les droits.<sup>[[8]](#references)</sup>

Pour les règles qui correspondent à un CDHash, un hachage n’identifie qu’un seul chemin d’exécution propre à une architecture. Apple recommande d’énumérer les tranches et d’utiliser `codesign --arch` pour examiner chacune d’elles.<sup>[[9]](#references)</sup>

```bash
BIN=/path/to/executable
for A in $(lipo -archs "$BIN"); do
  printf "\n== %s ==\n" "$A"
  codesign -dvvv --arch "$A" "$BIN" 2>&1
  codesign -d --entitlements - --arch "$A" "$BIN"
done
```

Pour en savoir plus sur la structure des signatures et les détails de validation, consultez [Signature de code macOS](../macos-security-protections/macos-code-signing.md).

## <span class="translation-source-anchor" id="mach-o-header"></span>**En-tête Mach-O**

L’en-tête contient des informations de base sur le fichier, comme les octets magiques qui permettent de l’identifier comme fichier Mach-O et des informations sur l’architecture cible. Vous le trouverez dans : `mdfind loader.h | grep -i mach-o | grep -E "loader.h$"`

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

### <span class="translation-source-anchor" id="mach-o-file-types"></span>Types de fichiers Mach-O

Il existe différents types de fichiers, que vous trouverez définis dans le [**code source, par exemple ici**](https://opensource.apple.com/source/xnu/xnu-2050.18.24/EXTERNAL_HEADERS/mach-o/loader.h). Les plus importants sont :

- `MH_OBJECT` : fichier objet relogeable (produit intermédiaire de la compilation, pas encore un exécutable).
- `MH_EXECUTE` : fichiers exécutables.
- `MH_FVMLIB` : fichier de bibliothèque VM fixe.
- `MH_CORE` : vidages mémoire du code.
- `MH_PRELOAD` : fichier exécutable préchargé (n’est plus pris en charge dans XNU).
- `MH_DYLIB` : bibliothèques dynamiques.
- `MH_DYLINKER` : éditeur de liens dynamique.
- `MH_BUNDLE` : « fichiers de plug-in ». Générés avec l’option -bundle de gcc et chargés explicitement par `NSBundle` ou `dlopen`.
- `MH_DSYM` : fichier `.dSYM` associé (fichier contenant les symboles de débogage).
- `MH_KEXT_BUNDLE` : extensions du noyau.

```bash
# Checking the mac header of a binary
otool -arch arm64e -hv /bin/ls
Mach header
      magic  cputype cpusubtype  caps    filetype ncmds sizeofcmds      flags
MH_MAGIC_64    ARM64          E USR00     EXECUTE    19       1728   NOUNDEFS DYLDLINK TWOLEVEL PIE
```

Ou avec [Mach-O View](https://sourceforge.net/projects/machoview/) :

<figure><img src="../../../images/image (1133).png" alt=""><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="mach-o-flags"></span>**Indicateurs Mach-O**

Le code source définit également plusieurs indicateurs utiles au chargement des bibliothèques :

- `MH_NOUNDEFS` : aucune référence non définie (liaison complète).
- `MH_DYLDLINK` : liaison Dyld.
- `MH_PREBOUND` : références dynamiques préliées.
- `MH_SPLIT_SEGS` : le fichier sépare les segments en lecture seule et en lecture-écriture.
- `MH_WEAK_DEFINES` : le binaire contient des symboles définis faibles.
- `MH_BINDS_TO_WEAK` : le binaire utilise des symboles faibles.
- `MH_ALLOW_STACK_EXECUTION` : rend la pile exécutable.
- `MH_NO_REEXPORTED_DYLIBS` : la bibliothèque ne contient pas de commandes LC_REEXPORT.
- `MH_PIE` : exécutable indépendant de la position.
- `MH_HAS_TLV_DESCRIPTORS` : il existe une section contenant des variables locales au thread.
- `MH_NO_HEAP_EXECUTION` : Aucune exécution pour les pages de tas/données
- `MH_HAS_OBJC` : Le binaire contient des sections Objective-C
- `MH_SIM_SUPPORT` : Prise en charge du simulateur
- `MH_DYLIB_IN_CACHE` : Utilisé pour les bibliothèques dynamiques et les frameworks dans le cache de bibliothèques partagées.

## <span class="translation-source-anchor" id="mach-o-load-commands"></span>**Commandes de chargement Mach-O**

La **disposition du fichier en mémoire** est définie ici, avec notamment **l’emplacement de la table des symboles**, le contexte du thread principal au début de l’exécution et les **bibliothèques partagées** requises. Des instructions sont fournies au chargeur dynamique **(dyld)** sur le processus de chargement du binaire en mémoire.

Le système utilise la structure **load_command** , définie dans le fichier **`loader.h`** mentionné :

```objectivec
struct load_command {
        uint32_t cmd;           /* type of load command */
        uint32_t cmdsize;       /* total size of command in bytes */
};
```

Il existe environ **50 types différents de commandes de chargement** , que le système traite différemment. Les plus courantes sont : `LC_SEGMENT_64`, `LC_LOAD_DYLINKER`, `LC_MAIN`, `LC_LOAD_DYLIB` et `LC_CODE_SIGNATURE`.

### **LC_SEGMENT/LC_SEGMENT_64**

> [!TIP]
> En gros, ce type de commande de chargement définit **comment charger \_\_TEXT** (le code exécutable) **et \_\_DATA** (les données du processus), c’est-à-dire les **segments** , selon les **décalages indiqués dans la section Data** lors de l’exécution du binaire.

Ces commandes **définissent des segments** qui sont **mappés** dans **l’espace mémoire virtuel** d’un processus lors de son exécution.

Il existe **différents types** de segments, comme le segment **\_\_TEXT** , qui contient le code exécutable d’un programme, et le segment **\_\_DATA** , qui contient les données utilisées par le processus. Ces **segments se trouvent dans la section de données** du fichier Mach-O.

**Chaque segment** peut être **divisé** en plusieurs **sections**. La **structure de la commande de chargement** contient des **informations** sur **ces sections** dans le segment correspondant.

Dans l’en-tête, on trouve d’abord **l’en-tête de segment** :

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

Exemple d’en-tête de segment :

<figure><img src="../../../images/image (1126).png" alt=""><figcaption></figcaption></figure>

Cet en-tête définit le **nombre de sections dont les en-têtes apparaissent à sa suite** :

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

Exemple d’**en-tête de section** :

<figure><img src="../../../images/image (1108).png" alt=""><figcaption></figcaption></figure>

Si vous **additionnez** le **décalage de section** (0x37DC) et le **décalage** où commence l’**architecture**, ici `0x18000`, vous obtenez `0x37DC + 0x18000 = 0x1B7DC`

<figure><img src="../../../images/image (701).png" alt=""><figcaption></figcaption></figure>

Il est également possible d’obtenir des **informations sur les en-têtes** depuis la **ligne de commande** avec :

```bash
otool -lv /bin/ls
```

Segments couramment chargés par cette commande :

- **`__PAGEZERO` :** indique au noyau de **mapper** **l’adresse zéro** afin qu’elle **ne puisse être ni lue, ni écrite, ni exécutée**. Les variables maxprot et minprot de la structure sont définies sur zéro pour indiquer qu’il n’y a **aucun droit de lecture, d’écriture ou d’exécution sur cette page**.
  - Cette allocation est importante pour **atténuer les vulnérabilités de déréférencement de pointeur NULL**. En effet, XNU applique une page zéro stricte, qui garantit que la première page (et elle seule) de la mémoire est inaccessible (sauf sur i386). Un binaire pourrait satisfaire à cette exigence en créant une petite \_\_PAGEZERO (à l’aide de `-pagezero_size`) couvrant les premiers 4 ko, tout en rendant le reste de la mémoire 32 bits accessible en modes utilisateur et noyau.
- **`__TEXT`** : contient du **code** **exécutable** avec les permissions de **lecture** et d’**exécution** (sans écriture). Sections courantes de ce segment :
  - `__text` : code binaire compilé
  - `__const` : données constantes (en lecture seule)
  - `__[c/u/os_log]string` : chaînes constantes C, Unicode ou de journaux os_log
  - `__stubs` et `__stubs_helper` : interviennent lors du chargement des bibliothèques dynamiques
  - `__unwind_info` : données de déroulement de la pile.
  - Notez que tout ce contenu est signé, mais également marqué comme exécutable (ce qui offre davantage de possibilités d’exploitation des sections qui n’ont pas nécessairement besoin de ce privilège, comme les sections dédiées aux chaînes).
- **`__DATA`** : contient des données **lisibles** et **inscriptibles** (non exécutables).
  - `__got:` table des décalages globaux
  - `__nl_symbol_ptr` : pointeur vers un symbole non paresseux (lié au chargement)
  - `__la_symbol_ptr` : pointeur vers un symbole paresseux (lié à l’utilisation)
  - `__const` : devrait contenir des données en lecture seule (mais ce n’est pas vraiment le cas)
  - `__cfstring` : chaînes CoreFoundation
  - `__data` : variables globales (initialisées)
  - `__bss` : variables statiques (non initialisées)
  - `__objc_*` (\_\_objc_classlist, \_\_objc_protolist, etc.) : informations utilisées par l’environnement d’exécution Objective-C
- **`__DATA_CONST`** : \_\_DATA.\_\_const n’est pas garanti constant (permissions d’écriture), pas plus que les autres pointeurs et la GOT. Cette section rend `__const`, certains initialiseurs et la table GOT (une fois résolue) **en lecture seule** à l’aide de `mprotect`.
- **`__AUTH` / `__AUTH_CONST`** : courant dans les binaires récents pour Apple Silicon. Ces segments contiennent des pointeurs qui doivent être authentifiés au chargement ou à l’utilisation (par exemple `__auth_got`). Si une technique de rebinding, de hook ou de modification des imports ne vérifie que les sections héritées `__got` / `__la_symbol_ptr`, elle risque de manquer les véritables sites d’appel dans les binaires `arm64e` modernes. Pour plus de détails sur ces sections, consultez [cette page](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).
- **`__LINKEDIT`** : contient des informations destinées à l’éditeur de liens (dyld), telles que les entrées des tables de symboles, de chaînes et de relocalisations. Il s’agit d’un conteneur générique pour les éléments qui ne se trouvent ni dans `__TEXT` ni dans `__DATA` ; son contenu est décrit dans d’autres commandes de chargement.
  - Informations dyld : rebase, opcodes de liaison non paresseuse/paresseuse/faible et informations d’exportation
  - Débuts des fonctions : table des adresses de début des fonctions
  - Données dans le code : îlots de données dans \_\_text
  - Table des symboles : symboles du binaire
  - Table des symboles indirects : symboles de pointeur/stub
  - Table des chaînes
  - Signature du code
- **`__OBJC`** : contient des informations utilisées par l’environnement d’exécution Objective-C. Ces informations peuvent également se trouver dans le segment \_\_DATA, dans diverses sections \_\_objc\_\*.
- **`__RESTRICT`** : segment sans contenu, avec une seule section appelée **`__restrict`** (également vide), qui garantit qu’à l’exécution du binaire, les variables d’environnement DYLD seront ignorées.

Comme on a pu le voir dans le code, **les segments prennent également en charge des indicateurs** (même s’ils sont peu utilisés) :

- `SG_HIGHVM` : réservé au noyau (inutilisé)
- `SG_FVMLIB` : inutilisé
- `SG_NORELOC` : le segment ne comporte aucune relocalisation
- `SG_PROTECTED_VERSION_1` : chiffrement. Utilisé, par exemple, par Finder pour chiffrer le segment texte `__TEXT`.

### **`LC_UNIXTHREAD/LC_MAIN`**

**`LC_MAIN`** contient le point d’entrée dans l’attribut **entryoff** . Au chargement, **dyld** **ajoute** simplement cette valeur à la **base du binaire** (en mémoire), puis **saute** à cette instruction pour commencer l’exécution du code du binaire.

**`LC_UNIXTHREAD`** contient les valeurs que doivent avoir les registres au démarrage du thread principal. Cette commande est obsolète, mais **`dyld`** l’utilise encore. On peut afficher les valeurs attribuées aux registres avec :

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


Contient des informations sur la **signature du code du fichier Mach-O**. Il contient uniquement un **décalage** qui **pointe** vers le **bloc de signature**. Ceci se trouve généralement tout à la fin du fichier.\
Vous trouverez davantage d’informations sur cette section dans [**cet article de blog**](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/) et [**ce gist**](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4).<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

### **`LC_ENCRYPTION_INFO[_64]`**

Prise en charge du chiffrement binaire. Toutefois, bien sûr, si un attaquant parvient à compromettre le processus, il pourra extraire la mémoire en clair.

### **`LC_LOAD_DYLINKER`**

Contient le **chemin vers l’exécutable de l’éditeur de liens dynamique** , qui mappe les bibliothèques partagées dans l’espace d’adressage du processus. **La valeur est toujours définie sur `/usr/lib/dyld`**. Il est important de noter que sous macOS, le mappage des dylibs s’effectue en **mode utilisateur**, et non en mode noyau.

### **`LC_IDENT`**

Obsolète, mais lorsqu’il est configuré pour générer des dumps en cas de panique, un dump mémoire Mach-O est créé et la version du noyau est définie dans la commande `LC_IDENT`.

### **`LC_UUID`**

UUID aléatoire. Il n’est pas directement utile, mais XNU le met en cache avec le reste des informations du processus. Il peut être utilisé dans les rapports de plantage.

### **`LC_BUILD_VERSION`**

Les binaires modernes contiennent généralement cette commande pour déclarer la **plateforme cible**, la **version minimale du système d’exploitation**, la **version du SDK** et, éventuellement, les **versions des outils** utilisés pour compiler cette tranche. Du point de vue de l’analyse offensive et de la rétro-ingénierie, c’est très utile pour identifier la façon dont un échantillon a été compilé et repérer rapidement les binaires universels atypiques dont une tranche a été compilée avec un SDK ou une cible de déploiement différent. Les binaires plus anciens peuvent utiliser `LC_VERSION_MIN_*` à la place.

```bash
vtool -show-build /bin/ls
otool -l /bin/ls | grep -A 8 LC_BUILD_VERSION
```

### **`LC_DYLD_ENVIRONMENT`**

Permet d’indiquer des variables d’environnement à dyld avant l’exécution du processus. Cela peut être très dangereux, car cela peut permettre d’exécuter du code arbitraire dans le processus. Cette commande de chargement n’est donc utilisée que dans les versions de dyld compilées avec `#define SUPPORT_LC_DYLD_ENVIRONMENT` et son traitement est en outre limité aux variables de la forme `DYLD_..._PATH`, qui spécifient des chemins de chargement.

### <span class="translation-source-anchor" id="lc_dyld_exports_trie-and-lc_dyld_chained_fixups"></span>**`LC_DYLD_EXPORTS_TRIE` et `LC_DYLD_CHAINED_FIXUPS`**

Les chaînes d’outils récentes stockent souvent les métadonnées d’exportation, de liaison et de rebase dans ces commandes, plutôt que de s’appuyer uniquement sur les anciens opcodes `LC_DYLD_INFO[_ONLY]`. Les deux sont des entrées `linkedit_data_command` qui pointent dans **`__LINKEDIT`** :

- **`LC_DYLD_EXPORTS_TRIE`** : trie compact contenant les symboles exportés par l’image.
- **`LC_DYLD_CHAINED_FIXUPS`** : chaînes de correctifs par segment utilisées par dyld pour appliquer les rebases et les liaisons. Sur les puces Apple Silicon, c’est également là que l’on trouve de nombreux correctifs modernes de pointeurs authentifiés.

Ces métadonnées sont très utiles pour reconstituer les imports/exports, comprendre pourquoi une dépendance chargée via `@rpath` a été résolue de cette façon, ou déterminer pourquoi une tentative de hook ou de rebinding a échoué sur une cible moderne `arm64e`. `dyld_info` peut également être utilisé avec des **chemins de dylibs présents uniquement dans le cache** , qui n’existent pas sous forme de fichiers autonomes sur disque ; c’est très pratique sur les versions modernes de macOS, où de nombreuses bibliothèques système se trouvent uniquement dans le cache partagé.<sup>[[2]](#references)</sup>

```bash
dyld_info -arch arm64e -exports -fixup_chains -fixup_chain_details /bin/ls
```

### **`LC_FILESET_ENTRY`**

Cette commande de chargement moderne est surtout utile lors de l’inspection de **collections du noyau / fichiers de type kernelcache**. Au lieu de représenter une image autonome unique, le Mach-O externe sert de conteneur, et chaque `LC_FILESET_ENTRY` pointe vers un Mach-O intégré avec son propre **identifiant d’entrée** de type chemin, son adresse VM et son décalage dans le fichier. Si vous faites de la rétro-ingénierie sur des composants du noyau macOS/iOS modernes, cette commande fait souvent le lien entre le conteneur de premier niveau et l’image à extraire ou à désassembler.

```bash
otool -l /System/Library/KernelCollections/BootKernelExtensions.kc | grep -A 6 LC_FILESET_ENTRY
```

Pour des méthodes pratiques d’extraction, consultez [cette autre page sur les extensions du noyau macOS et le kernelcache](../mac-os-architecture/macos-kernel-extensions.md).

### **`LC_LOAD_DYLIB`**

Cette commande de chargement décrit une dépendance de **bibliothèque** **dynamique** qui **indique** au **chargeur** (dyld) de **charger et lier ladite bibliothèque**. Il existe une commande de chargement `LC_LOAD_DYLIB` **pour chaque bibliothèque** requise par le binaire Mach-O.

- Cette commande de chargement est une structure de type **`dylib_command`** (qui contient une structure dylib décrivant la bibliothèque dynamique dont dépend le binaire) :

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

![LC DYLD ENVIRONMENT - LC LOAD DYLIB : uint32 t version de compatibilité ; / numéro de version de compatibilité de la bibliothèque /](<../../../images/image (486).png>)

Vous pouvez également obtenir ces informations depuis la ligne de commande avec :

```bash
otool -L /bin/ls
/bin/ls:
	/usr/lib/libutil.dylib (compatibility version 1.0.0, current version 1.0.0)
	/usr/lib/libncurses.5.4.dylib (compatibility version 5.4.0, current version 5.4.0)
	/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1319.0.0)
```

Voici quelques bibliothèques susceptibles d’être liées à des logiciels malveillants :

- **DiskArbitration** : surveillance des lecteurs USB
- **AVFoundation :** capture audio et vidéo
- **CoreWLAN** : analyses Wi-Fi.

> [!TIP]
> Un binaire Mach-O peut contenir un ou **plusieurs** **constructeurs**, qui seront **exécutés** **avant** l’adresse spécifiée dans **LC_MAIN**.\
> Les offsets de tous les constructeurs sont stockés dans la section **\_\_mod_init_func** du segment **\_\_DATA_CONST** .

## <span class="translation-source-anchor" id="mach-o-data"></span>**Données Mach-O**

Au cœur du fichier se trouve la région de données, composée de plusieurs segments définis dans la région des commandes de chargement. **Chaque segment peut contenir diverses sections de données**, chacune **contenant du code ou des données** propres à un type donné.

> [!TIP]
> Les données correspondent essentiellement à la partie qui contient toutes les **informations** chargées par les commandes de chargement **LC_SEGMENTS_64**

![https://www.oreilly.com/api/v2/epubs/9781785883378/files/graphics/B05055_02_38.jpg](<../../../images/image (507) (3).png>)

Cela comprend :

- **Table des fonctions :** contient des informations sur les fonctions du programme.
- **Table des symboles** : contient des informations sur les fonctions externes utilisées par le binaire.
- Elle peut également contenir des noms de fonctions internes, de variables, et bien plus encore.

Pour l’examiner, vous pouvez utiliser l’outil [**Mach-O View**](https://sourceforge.net/projects/machoview/) :

<figure><img src="../../../images/image (1120).png" alt=""><figcaption></figcaption></figure>

Ou depuis la ligne de commande :

```bash
size -m /bin/ls
```

### <span class="translation-source-anchor" id="appended-data-and-reverse-parsed-overlays"></span>Données ajoutées et overlays analysés à rebours

Un chargeur peut stocker sa configuration dans des données ajoutées, plutôt que dans une section Mach-O nommée. Un analyseur à rebours s’appuie alors sur un marqueur de fin, lit une taille stockée juste avant celui-ci, puis utilise cette valeur pour localiser et déchiffrer le bloc qui le précède. Un chargeur universel observé utilisait cette disposition pour une URL de téléchargeur chiffrée par XOR :<sup>[[6]](#references)</sup>

```text
[XOR-encrypted URL][8-byte ciphertext length][SONOMAC1]
```

Lors de l’analyse d’un binaire inconnu, examinez les octets autour des marqueurs de fin reconnaissables et suivez chaque calcul de taille à rebours avant de supposer que les chaînes ou la configuration doivent appartenir à une section de commandes de chargement. Le marqueur et la clé XOR sont propres à cet échantillon ; la technique réutilisable est celle du trailer auto-descriptif.

## <span class="translation-source-anchor" id="objective-c-common-sections"></span>Sections communes Objective-C

Dans le segment `__TEXT` (r-x) :

- `__objc_classname` : noms de classes (chaînes)
- `__objc_methname` : noms de méthodes (chaînes)
- `__objc_methtype` : types de méthodes (chaînes)

Dans le segment `__DATA` (rw-) :

- `__objc_classlist` : pointeurs vers toutes les classes Objective-C
- `__objc_nlclslist` : pointeurs vers les classes Objective-C non paresseuses
- `__objc_catlist` : pointeur vers les catégories
- `__objc_nlcatlist` : pointeur vers les catégories non paresseuses
- `__objc_protolist` : liste des protocoles
- `__objc_const` : données constantes
- `__objc_imageinfo`, `__objc_selrefs`, `objc__protorefs`...

Voir aussi : [Chargement Mach-O réflexif](../macos-proces-abuse/reflective-mach-o-loading.md#activating-objective-c-metadata).

## <span class="translation-source-anchor" id="swift"></span>Rapide

- `_swift_typeref`, `_swift3_capture`, `_swift3_assocty`, `_swift3_types, _swift3_proto`, `_swift3_fieldmd`, `_swift3_builtin`, `_swift3_reflstr`



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Les tranches Mach-O ne sont pas aussi simples qu’on pourrait le croire](https://objective-see.org/blog/blog_0x80.html)
- [2] [Page de manuel de dyld_info(1)](https://keith.github.io/xcode-man-pages/dyld_info.1.html)
- [3] [Lire vos propres droits](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/)
- [4] [carlospolop/machoreader.py (extrait de code)](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4)
- [5] [Code source ouvert d’Apple — Mach-O `fat.h` et `loader.h`](https://github.com/apple-oss-distributions/xnu/tree/main/EXTERNAL_HEADERS/mach-o)
- [6] [Kaspersky Securelist — Une nouvelle version du voleur de données MacSync pour macOS cible les passionnés de cryptomonnaies et les développeurs](https://securelist.com/macsync-new-version/121383/)
- [7] [L’art des logiciels malveillants sur Mac, volume 2 — Analyse des binaires](https://taomm.org/vol2/pdfs/CH%202%20Parsing%20Binaries.pdf)
- [8] [Apple Developer — TN3126 : Au cœur de la signature de code : les hachages](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes.md)
- [9] [Apple Developer — Autoriser et refuser des apps et des binaires](https://developer.apple.com/documentation/devicemanagement/allowing-and-denying-apps-and-binaries.md)
{{#include ../../../banners/hacktricks-training.md}}
