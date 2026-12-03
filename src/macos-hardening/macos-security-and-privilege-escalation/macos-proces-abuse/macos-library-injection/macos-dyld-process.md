# <span class="translation-source-anchor" id="macos-dyld-process"></span>Processus Dyld de macOS

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informations de base

Le véritable **point d’entrée** d’un binaire Mach-o est le lieur dynamique défini dans `LC_LOAD_DYLINKER`, généralement `/usr/lib/dyld`.<sup>[[3]](#references)</sup>

Ce lieur doit localiser toutes les bibliothèques exécutables, les mapper en mémoire et lier toutes les bibliothèques non différées. Ce n’est qu’après ce processus que le point d’entrée du binaire sera exécuté.

Bien sûr, **`dyld`** n’a aucune dépendance (il utilise les appels système et des extraits de libSystem).

> [!CAUTION]
> Si ce lieur présente une vulnérabilité, comme il est exécuté avant tout binaire (même ceux disposant de privilèges élevés), il serait possible d’**élever les privilèges**.

### <span class="translation-source-anchor" id="flow"></span>Flux d’exécution

Dyld est chargé par **`dyldboostrap::start`**, qui charge également des éléments comme le **canari de pile**. En effet, cette fonction reçoit dans son vecteur d’arguments **`apple`** cette valeur ainsi que d’autres **valeurs** **sensibles**.<sup>[[1]](#references)</sup>

**`dyls::_main()`** est le point d’entrée de dyld et sa première tâche consiste à exécuter `configureProcessRestrictions()`, qui restreint généralement les variables d’environnement **`DYLD_*`** décrites dans :<sup>[[2]](#references)</sup>


{{#ref}}
./
{{#endref}}

Ensuite, il mappe le cache partagé de dyld, qui pré-lie toutes les bibliothèques système importantes, puis mappe les bibliothèques dont dépend le binaire et continue récursivement jusqu’à ce que toutes les bibliothèques nécessaires soient chargées. Par conséquent :

1. il commence par charger les bibliothèques insérées avec `DYLD_INSERT_LIBRARIES` (si cela est autorisé)
2. Puis celles du cache partagé
3. Puis celles qui sont importées
   1. Puis il continue à importer des bibliothèques de manière récursive

Une fois qu’elles sont toutes chargées, les **initialiseurs** de ces bibliothèques sont exécutés. Ils sont codés à l’aide de **`__attribute__((constructor))`** , défini dans `LC_ROUTINES[_64]` (désormais obsolète), ou au moyen d’un pointeur dans une section marquée par `S_MOD_INIT_FUNC_POINTERS` (généralement : **`__DATA.__MOD_INIT_FUNC`**).

Les terminateurs sont codés avec **`__attribute__((destructor))`** et se trouvent dans une section marquée par `S_MOD_TERM_FUNC_POINTERS` (**`__DATA.__mod_term_func`**).

Voir aussi : [Chargement Mach-O réflexif](../reflective-mach-o-loading.md).

### <span class="translation-source-anchor" id="stubs"></span>Bouchons

Tous les binaires sous macOS sont liés dynamiquement. Ils contiennent donc des sections de stubs qui aident le binaire à accéder au code approprié selon la machine et le contexte. Lorsque le binaire est exécuté, c’est dyld qui doit résoudre ces adresses (au moins celles qui ne sont pas différées).

Quelques sections de stubs dans le binaire :

- **`__TEXT.__[auth_]stubs`** : pointeurs depuis les sections `__DATA`
- **`__TEXT.__stub_helper`** : petit code qui invoque l’édition de liens dynamique avec des informations sur la fonction à appeler
- **`__DATA.__[auth_]got`** : table des décalages globaux (adresses des fonctions importées, résolues lors du chargement car elles sont marquées avec l’indicateur `S_NON_LAZY_SYMBOL_POINTERS`)
- **`__DATA.__nl_symbol_ptr`** : pointeurs vers les symboles non différés (liés lors du chargement car ils sont marqués avec l’indicateur `S_NON_LAZY_SYMBOL_POINTERS`)
- **`__DATA.__la_symbol_ptr`** : pointeurs vers les symboles différés (liés au premier accès)

> [!WARNING]
> Notez que les pointeurs portant le préfixe « auth\_ » utilisent une clé de chiffrement unique au processus pour les protéger (PAC). De plus, il est possible d’utiliser l’instruction arm64 `BLRA[A/B]` pour vérifier le pointeur avant de le suivre. Et RETA\[A/B] peut être utilisé à la place d’une adresse RET.\
> En fait, le code de **`__TEXT.__auth_stubs`** utilisera **`braa`** au lieu de **`bl`** pour appeler la fonction demandée et authentifier le pointeur.
>
> Notez également que les versions actuelles de dyld chargent **tout en mode non différé**.

### <span class="translation-source-anchor" id="finding-lazy-symbols"></span>Repérer les symboles différés

```c
//gcc load.c -o load
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    printf("Hi\n");
}
```

Partie intéressante du désassemblage :

```armasm
; objdump -d ./load
100003f7c: 90000000    	adrp	x0, 0x100003000 <_main+0x1c>
100003f80: 913e9000    	add	x0, x0, #4004
100003f84: 94000005    	bl	0x100003f98 <_printf+0x100003f98>
```

On peut voir que le saut pour appeler printf va vers **`__TEXT.__stubs`** :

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

Dans le désassemblage de la section **`__stubs`** :

```bash
objdump -d --section=__stubs ./load

./load:	file format mach-o arm64

Disassembly of section __TEXT,__stubs:

0000000100003f98 <__stubs>:
100003f98: b0000010    	adrp	x16, 0x100004000 <__stubs+0x4>
100003f9c: f9400210    	ldr	x16, [x16]
100003fa0: d61f0200    	br	x16
```

on voit que nous **sautons à l’adresse de la GOT**, qui, dans ce cas, est résolue de manière non différée et contiendra l’adresse de la fonction printf.

Dans d’autres situations, au lieu de sauter directement vers la GOT, le code pourrait sauter vers **`__DATA.__la_symbol_ptr`** , qui chargera une valeur représentant la fonction qu’il tente de charger, puis sauter vers **`__TEXT.__stub_helper`** , qui saute vers **`__DATA.__nl_symbol_ptr`** , laquelle contient l’adresse de **`dyld_stub_binder`** , qui reçoit en paramètres le numéro de la fonction et une adresse.\
Le binder résout le symbole et met à jour son emplacement **`__DATA.__la_symbol_ptr`** . Le stub utilise ensuite ce pointeur résolu lors des appels ultérieurs ; il n’est pas réécrit dans `__TEXT.__stub_helper`.<sup>[[5]](#references)</sup>

> [!TIP]
> Cependant, notez que les versions actuelles de dyld chargent tout en mode non différé.

#### <span class="translation-source-anchor" id="dyld-opcodes"></span>Opcodes de dyld

Enfin, **`dyld_stub_binder`** doit trouver la fonction indiquée et l’écrire à l’adresse appropriée afin de ne pas avoir à la rechercher de nouveau. Pour ce faire, il utilise des opcodes (une machine à états finis) dans dyld.

## <span class="translation-source-anchor" id="apple-argument-vector"></span>apple\[] vecteur d’arguments

Sous macOS, la fonction principale reçoit en réalité 4 arguments au lieu de 3. Le quatrième s’appelle apple et chaque entrée est de la forme `key=value`. Par exemple :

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
> Lorsque ces valeurs parviennent à la fonction principale, les informations sensibles en ont déjà été supprimées, sans quoi il y aurait eu une fuite de données.

il est possible d’examiner toutes ces valeurs intéressantes en déboguant avant d’entrer dans main avec :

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

Il s’agit d’une structure exportée par dyld contenant des informations sur l’état de dyld, que l’on peut trouver dans le [**code source**](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h), avec des informations telles que la version, un pointeur vers le tableau dyld_image_info, vers dyld_image_notifier, si le processus est détaché du cache partagé, si l’initialiseur de libSystem a été appelé, un pointeur vers le propre en-tête Mach de dyld, un pointeur vers la chaîne de version de dyld…<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="dyld-env-variables"></span>variables d’environnement de dyld

### <span class="translation-source-anchor" id="debug-dyld"></span>déboguer dyld

Variables d’environnement intéressantes pour comprendre ce que fait dyld :

- **DYLD_PRINT_LIBRARIES**

Vérifier chaque bibliothèque chargée :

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

Vérifier le chargement de chaque bibliothèque :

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

Afficher le démarrage de l’initialiseur de chaque bibliothèque :

```
DYLD_PRINT_INITIALIZERS=1 ./apple
dyld[21623]: running initializer 0x18e59e5c0 in /usr/lib/libSystem.B.dylib
[...]
```

### <span class="translation-source-anchor" id="trace-runtime-library-resolution"></span>Tracer la résolution des bibliothèques à l’exécution

Pour un lancement que vous pouvez contrôler, tracez un candidat `@rpath` ou une bibliothèque faible avant de placer une dylib de remplacement. `DYLD_PRINT_SEARCHING` indique les chemins examinés par dyld, tandis que `DYLD_PRINT_LIBRARIES` affiche les images effectivement chargées. `DYLD_PRINT_LOADERS` distingue un `JustInTimeLoader` d’un `PrebuiltLoader` et indique l’utilisation d’un ensemble de chargeurs précompilés.<sup>[[6]](#references)</sup>

```bash
DYLD_PRINT_SEARCHING=1 DYLD_PRINT_LOADERS=1 DYLD_PRINT_LIBRARIES=1 /path/to/binary 2>&1 | tee /tmp/dyld-search.log
```

Recherchez la ligne `LC_RPATH` qui identifie l’image ayant fourni un chemin d’exécution, puis comparez les candidats `possible path(...)` avec `found: dylib-from-disk`, `found: dylib-from-cache` ou un rejet. Un chemin candidat ne constitue **pas** une preuve que la dylib a été chargée. Le premier chemin disque utilisable précédant la bibliothèque attendue est celui dont il faut vérifier les droits d’écriture et les [restrictions de validation des bibliothèques](./#library-validation).<sup>[[7]](#references)</sup>

Un chargeur précompilé peut réutiliser les informations de dépendances enregistrées au lieu de répéter une recherche complète des chemins. Une sortie de recherche peu fournie ne prouve donc pas qu’une image n’a aucune dépendance ; inspectez ses commandes de chargement avec `otool -l` et comparez la liste des bibliothèques.<sup>[[8]](#references)</sup> Ces diagnostics nécessitent également l’autorisation d’affichage des variables de dyld, si bien qu’une cible protégée peut les ignorer complètement.<sup>[[2]](#references)</sup> Voir [Détournement de dylib](./#dylib-hijacking) pour connaître les conditions réelles requises pour remplacer une bibliothèque.

### <span class="translation-source-anchor" id="others"></span>Autres

Certaines options ci-dessous sont propres aux anciennes versions de dyld. Vérifiez leur prise en charge sur la version cible au lieu de supposer que toutes ces variables fonctionnent encore.<sup>[[2]](#references)[[9]](#references)</sup>

- `DYLD_BIND_AT_LAUNCH` : les liaisons différées sont résolues avec les liaisons immédiates
- `DYLD_DISABLE_PREFETCH` : désactive le préchargement du contenu \_\_DATA et \_\_LINKEDIT
- `DYLD_FORCE_FLAT_NAMESPACE` : liaisons à espace de noms plat
- `DYLD_[FRAMEWORK/LIBRARY]_PATH | DYLD_FALLBACK_[FRAMEWORK/LIBRARY]_PATH | DYLD_VERSIONED_[FRAMEWORK/LIBRARY]_PATH` : chemins de résolution
- `DYLD_INSERT_LIBRARIES` : charger une bibliothèque spécifique
- `DYLD_PRINT_TO_FILE` : écrire les informations de débogage de dyld dans un fichier
- `DYLD_PRINT_APIS` : afficher les appels d’API de libdyld
- `DYLD_PRINT_APIS_APP` : afficher les appels d’API de libdyld effectués par le programme principal
- `DYLD_PRINT_BINDINGS` : afficher les symboles lors de leur liaison
- `DYLD_PRINT_WEAK_BINDINGS` (dyld2) : afficher les liaisons des symboles faibles
- `DYLD_PRINT_CODE_SIGNATURES` : afficher les opérations d’enregistrement des signatures de code
- `DYLD_PRINT_DOFS` : afficher les sections au format d’objet D-Trace lors de leur chargement
- `DYLD_PRINT_ENV` : afficher les variables d’environnement vues par dyld
- `DYLD_PRINT_INTERPOSING` : afficher les opérations d’interposition
- `DYLD_PRINT_LIBRARIES` : afficher les bibliothèques chargées
- `DYLD_PRINT_OPTS` : afficher les options de chargement
- `DYLD_PRINT_REBASINGS` (dyld2) : afficher les opérations de rebasage des symboles
- `DYLD_PRINT_RPATHS` (dyld2) : afficher les expansions de `@rpath`
- `DYLD_PRINT_SEGMENTS` : afficher les mappages des segments Mach-O
- `DYLD_PRINT_STATISTICS` : afficher les statistiques de durée
- `DYLD_PRINT_STATISTICS_DETAILS` : afficher les statistiques détaillées de durée
- `DYLD_PRINT_WARNINGS` : afficher les avertissements
- `DYLD_SHARED_CACHE_DIR` : chemin à utiliser pour le cache des bibliothèques partagées
- `DYLD_SHARED_REGION` : « use », « private », « avoid »
- `DYLD_USE_CLOSURES` : activer les closures

Il est possible d’en trouver davantage avec une commande du type :

```bash
strings /usr/lib/dyld | grep "^DYLD_" | sort -u
```

Ou en téléchargeant le projet dyld depuis [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz) et en exécutant la commande dans le dossier :

```bash
find . -type f | xargs grep strcmp| grep key,\ \" | cut -d'"' -f2 | sort -u
```



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [dyld — `dyld/dyldMain.cpp` (chemin de démarrage du processus)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [2] [dyld — `dyld/DyldProcessConfig.cpp` (configuration du processus et de la sécurité)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [3] [XNU — `bsd/kern/kern_exec.c` (côté noyau de `execve`, chargement de dyld)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_exec.c)
- [4] [dyld — `include/mach-o/dyld_images.h` (structure `dyld_all_image_infos`)](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h)
- [5] [fishhook — liaison des pointeurs de symboles paresseuse et non paresseuse](https://github.com/meta/fishhook)
- [6] [dyld(1) — diagnostics de l’éditeur de liens dynamique](https://github.com/apple-oss-distributions/dyld/blob/main/doc/man/man1/dyld.1)
- [7] [dyld — recherche des chemins des bibliothèques à l’exécution](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/Loader.cpp)
- [8] [dyld4 — chargeurs précompilés et à la volée](https://github.com/apple-oss-distributions/dyld/blob/main/doc/dyld4.md)
- [9] [dyld2 — anciens noms de variables de diagnostic](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/src/dyld2.cpp)
{{#include ../../../../banners/hacktricks-training.md}}
