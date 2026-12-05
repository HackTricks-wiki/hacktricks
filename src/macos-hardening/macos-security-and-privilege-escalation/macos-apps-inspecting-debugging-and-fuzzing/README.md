# <span class="translation-source-anchor" id="macos-apps---inspecting-debugging-and-fuzzing"></span>Applications macOS - Inspection, débogage et fuzzing

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="static-analysis"></span>Analyse statique

### <span class="translation-source-anchor" id="otool--objdump--nm"></span>otool, objdump et nm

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

### <span class="translation-source-anchor" id="disarm-old-jtool2"></span>Disarm (anciennement jtool2)

Vous pouvez [**télécharger disarm ici**](https://newosxbook.com/tools/disarm.html).

> [!TIP]
> Notez que **`disarm`** fonctionne également avec les fichiers IM4P compressés (comme `kernelcache`) et peut extraire uniquement les parties requises, voire analyser la partie requise sans l’extraire.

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


### <span class="translation-source-anchor" id="codesign--ldid"></span>Signature de code / ldid

> [!TIP]
> **`Codesign`** est disponible dans **macOS** , tandis que **`ldid`** est disponible dans **iOS**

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

### <span class="translation-source-anchor" id="suspiciouspackage"></span>Paquet suspect

[**SuspiciousPackage**](https://mothersruin.com/software/SuspiciousPackage/get.html) est un outil utile pour inspecter les fichiers **.pkg** (programmes d’installation) et voir leur contenu avant de les installer.\
Ces programmes d’installation contiennent des scripts bash `preinstall` et `postinstall` que les auteurs de logiciels malveillants détournent généralement pour **assurer la persistance** **du** **logiciel malveillant**.

### hdiutil

Cet outil **monte** les fichiers d’image disque Apple (`.dmg`) afin qu’ils puissent être inspectés avant l’exécution de quoi que ce soit :

```bash
hdiutil attach ~/Downloads/Firefox\ 58.0.2.dmg
```

Il sera monté dans `/Volumes`

### <span class="translation-source-anchor" id="packed-binaries"></span>Binaires compactés

- Vérifier l’entropie élevée
- Vérifier les chaînes (s’il n’y a presque aucune chaîne compréhensible, le binaire est compacté)
- Le compresseur UPX pour macOS génère une section appelée `__XHDR`.

## <span class="translation-source-anchor" id="static-objective-c-analysis"></span>Analyse statique d’Objective-C

### <span class="translation-source-anchor" id="metadata"></span>Métadonnées

> [!CAUTION]
> Notez que les programmes écrits en Objective-C **conservent** leurs déclarations de classe **lorsqu’ils sont** **compilés** en [binaires Mach-O](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md). Ces déclarations de classe **incluent** le nom et le type de :

- Les interfaces définies
- Les méthodes des interfaces
- Les variables d’instance de l’interface
- Les protocoles définis

Notez que ces noms peuvent être obfusqués afin de rendre le désassemblage du binaire plus difficile.

### <span class="translation-source-anchor" id="function-calling"></span>Appel de fonction

Lorsqu’une fonction est appelée dans un binaire utilisant Objective-C, le code compilé, au lieu d’appeler cette fonction, appelle **`objc_msgSend`**. Celui-ci appelle la fonction finale :

![Métadonnées - Appel de fonction : Lorsqu’une fonction est appelée dans un binaire utilisant Objective-C, le code compilé, au lieu d’appeler cette fonction, appelle objc msgSend. Celui-ci appelle…](<../../../images/image (305).png>)

Les paramètres attendus par cette fonction sont :

- Le premier paramètre (**self**) est « un pointeur qui pointe vers **l’instance de la classe qui doit recevoir le message** ». Ou, plus simplement, il s’agit de l’objet sur lequel la méthode est appelée. Si la méthode est une méthode de classe, il s’agira d’une instance de l’objet classe (dans son ensemble), tandis que pour une méthode d’instance, self pointera vers une instance de la classe instanciée en tant qu’objet.
- Le deuxième paramètre (**op**) est « le sélecteur de la méthode qui traite le message ». En termes plus simples, il s’agit simplement du **nom de la méthode.**
- Les paramètres restants sont toutes les **valeurs requises par la méthode** (op).

Découvrez comment **obtenir facilement ces informations avec `lldb` sur ARM64** sur cette page :


{{#ref}}
arm64-basic-assembly.md
{{#endref}}

x64:

| **Argument**      | **Registre**                                                    | **(pour) objc_msgSend**                                 |
| ----------------- | --------------------------------------------------------------- | ------------------------------------------------------ |
| **1er argument**  | **rdi**                                                         | **self : objet sur lequel la méthode est appelée** |
| **2e argument**  | **rsi**                                                         | **op : nom de la méthode**                             |
| **3e argument**  | **rdx**                                                         | **1er argument de la méthode**                         |
| **4e argument**  | **rcx**                                                         | **2e argument de la méthode**                         |
| **5e argument**  | **r8**                                                          | **3e argument de la méthode**                         |
| **6e argument**  | **r9**                                                          | **4e argument de la méthode**                         |
| **7e argument et suivants** | <p><strong>rsp+</strong><br><strong>(sur la pile)</strong></p> | **5e argument et suivants de la méthode**                        |

### <span class="translation-source-anchor" id="dump-objectivec-metadata"></span>Vider les métadonnées Objective-C

### Dynadump

[**Dynadump**](https://github.com/DerekSelander/dynadump) est un outil permettant d’extraire les déclarations de classes des binaires Objective-C. Le dépôt GitHub mentionne les bibliothèques dynamiques, mais l’outil fonctionne également avec les exécutables.

```bash
./dynadump dump /path/to/bin
```

Au moment de la rédaction, c’est **actuellement celui qui fonctionne le mieux**.

#### <span class="translation-source-anchor" id="regular-tools"></span>Outils classiques

```bash
nm --dyldinfo-only /path/to/bin
otool -ov /path/to/bin
objdump --macho --objc-meta-data /path/to/bin
```

#### class-dump

[**class-dump**](https://github.com/nygard/class-dump/) est l’outil d’origine permettant de générer des déclarations pour les classes, catégories et protocoles dans du code Objective-C formaté.

Il est ancien et n’est plus maintenu ; il ne fonctionnera donc probablement pas correctement.

#### ICDump

[**iCDump**](https://github.com/romainthomas/iCDump) est un outil moderne et multiplateforme d’extraction des déclarations de classes Objective-C. Contrairement aux outils existants, iCDump peut fonctionner indépendamment de l’écosystème Apple et propose des liaisons Python.

```python
import icdump
metadata = icdump.objc.parse("/path/to/bin")

print(metadata.to_decl())
```

## <span class="translation-source-anchor" id="static-swift-analysis"></span>Analyse statique de Swift

Avec les binaires Swift, grâce à la compatibilité avec Objective-C, il est parfois possible d’extraire les déclarations à l’aide de [class-dump](https://github.com/nygard/class-dump/), mais pas toujours.

Avec les lignes de commande **`jtool -l`** ou **`otool -l`** , il est possible de trouver plusieurs sections commençant par le préfixe **`__swift5`** :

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

Vous trouverez plus d’informations sur les [**informations stockées dans ces sections dans cet article de blog**](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html).<sup>[[5]](#references)</sup>

De plus, **les binaires Swift peuvent contenir des symboles** (par exemple, les bibliothèques doivent stocker des symboles pour que leurs fonctions puissent être appelées). Les **symboles contiennent généralement le nom de la fonction** et ses attributs sous une forme peu lisible ; ils sont donc très utiles, et il existe des « **démangleurs »** capables de retrouver le nom d’origine :

```bash
# Ghidra plugin
https://github.com/ghidraninja/ghidra_scripts/blob/master/swift_demangler.py

# Swift cli
swift demangle
```

## <span class="translation-source-anchor" id="dynamic-analysis"></span>Analyse dynamique

> [!WARNING]
> **Ne désactivez pas SIP par défaut pour déboguer.** Les versions de développement avec `com.apple.security.get-task-allow` peuvent être déboguées avec SIP activé. Vérifiez la cible avec `codesign -d --entitlements :- /path/to/binary` avant d’essayer LLDB. Le seul fait de disposer d’un droit de débogage ne donne pas accès aux cibles protégées par SIP.<sup>[[15]](#references)</sup>
>
> Une application distribuée avec l’environnement d’exécution renforcé omet généralement `get-task-allow` et empêche l’attachement du débogueur. Si possible, utilisez une version de débogage fournie par le développeur ; re-signer une copie temporaire peut modifier le comportement testé. Si une cible protégée nécessite la désactivation de SIP, utilisez une machine de test dédiée ou une machine virtuelle plutôt qu’une machine dont vous dépendez.<sup>[[16]](#references)</sup>
>
> Les recommandations précédentes pour une cible protégée dans un environnement de test isolé proposaient les solutions suivantes :
>
> Notez que pour déboguer des binaires, SIP doit être désactivé (`csrutil disable` ou `csrutil enable --without debug`) ou bien copiez les binaires dans un dossier temporaire et supprimez leur signature avec `codesign --remove-signature <binary-path>` ou autorisez le débogage du binaire (vous pouvez utiliser [ce script](https://gist.github.com/carlospolop/a66b8d72bb8f43913c4b5ae45672578b))
>
> Il ne s’agit pas d’une exigence générale de SIP : privilégiez une version de débogage et gardez à l’esprit que copier un binaire ou modifier sa signature peut altérer le comportement testé.

> [!WARNING]
> Notez que pour **instrumenter des binaires système**, tels que `cloudconfigurationd`, sous macOS, **SIP doit être désactivé** (la simple suppression de la signature ne suffit pas).

### <span class="translation-source-anchor" id="apis"></span>API

macOS expose plusieurs API intéressantes qui fournissent des informations sur les processus :

- `proc_info` : c’est la principale API qui fournit de nombreuses informations sur chaque processus. Vous devez disposer des privilèges root pour obtenir des informations sur les autres processus, mais vous n’avez besoin ni de droits spéciaux ni de ports Mach.
- `libsysmon.dylib` : expose des informations sur les processus via des fonctions XPC, mais les appelants doivent disposer du droit `com.apple.sysmond.client`.

### <span class="translation-source-anchor" id="stackshot--microstackshots"></span>Stackshot et microstackshots

La **capture de stackshots** est une technique utilisée pour capturer l’état des processus, notamment les piles d’appels de tous les threads en cours d’exécution. Elle est particulièrement utile pour le débogage, l’analyse des performances et la compréhension du comportement du système à un instant précis. Sous iOS et macOS, il est possible de capturer des stackshots à l’aide de plusieurs outils et méthodes, notamment les outils **`sample`** et **`spindump`**.

### Sysdiagnose

Cet outil (`/usr/bini/ysdiagnose`) collecte essentiellement de nombreuses informations de votre ordinateur en exécutant des dizaines de commandes différentes, telles que `ps`, `zprint`…

Il doit être exécuté en tant que **root** , et le démon `/usr/libexec/sysdiagnosed` possède des droits très intéressants, tels que `com.apple.system-task-ports` et `get-task-allow`.

Son fichier plist se trouve dans `/System/Library/LaunchDaemons/com.apple.sysdiagnose.plist`, qui déclare 3 MachServices :

- `com.apple.sysdiagnose.CacheDelete` : supprime les anciennes archives dans /var/rmp
- `com.apple.sysdiagnose.kernel.ipc` : port spécial 23 (kernel)
- `com.apple.sysdiagnose.service.xpc` : interface en mode utilisateur via la classe Objective-C `Libsysdiagnose`. Trois arguments peuvent être transmis dans un dictionnaire (`compress`, `display`, `run`)

### <span class="translation-source-anchor" id="unified-logs"></span>Journaux unifiés

macOS génère de nombreux journaux utiles pour analyser le comportement d’une application.

Certains champs des journaux contiennent la balise `<private>` afin de masquer les informations permettant d’identifier un utilisateur ou un appareil. Les anciennes instructions décrivent parfois l’installation d’un certificat pour révéler ces champs ; les recommandations de débogage actuelles utilisent plutôt un profil de configuration explicitement limité, avec `Enable-Private-Data`, ou `OSLogPreferences` pour chaque application, et le comportement peut varier selon le sous-système et la version de macOS. Les informations plus anciennes sur les certificats et les profils sont conservées dans les références. <sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

### Hopper

#### <span class="translation-source-anchor" id="left-panel"></span>Volet gauche

Dans le volet gauche de Hopper, il est possible de voir les symboles (**étiquettes**) du binaire, la liste des procédures et des fonctions (**Proc**), ainsi que les chaînes (**Str**). Il ne s’agit pas de toutes les chaînes, mais de celles définies dans plusieurs parties du fichier Mach-O (comme _cstring ou_ `objc_methname`).

#### <span class="translation-source-anchor" id="middle-panel"></span>Volet central

Dans le volet central, vous pouvez voir le **code désassemblé**. Vous pouvez l’afficher en désassemblage **brut** , sous forme de **graphe**, de code **décompilé** ou de **binaire** , en cliquant sur l’icône correspondante :

<figure><img src="../../../images/image (343).png" alt=""><figcaption></figcaption></figure>

En faisant un clic droit sur un objet de code, vous pouvez afficher les **références vers cet objet et depuis celui-ci** , ou même modifier son nom (cela ne fonctionne pas dans le pseudo-code décompilé) :

<figure><img src="../../../images/image (1117).png" alt=""><figcaption></figcaption></figure>

De plus, **vous pouvez écrire des commandes Python dans la partie inférieure du volet central**.

#### <span class="translation-source-anchor" id="right-panel"></span>Volet droit

Dans le volet droit, vous pouvez voir des informations utiles, telles que l’**historique de navigation** (qui vous indique comment vous êtes arrivé à la situation actuelle), le **graphe d’appels**, qui montre toutes les **fonctions qui appellent cette fonction** et toutes les fonctions appelées par **cette fonction**, ainsi que des informations sur les **variables locales** .

### dtrace

Il permet aux utilisateurs d’accéder aux applications à un **niveau très bas** et leur offre un moyen de **tracer** des **programmes** et même de modifier leur flux d’exécution. DTrace utilise des **sondes** **placées dans tout le noyau** , notamment au début et à la fin des appels système.

DTrace utilise la fonction **`dtrace_probe_create`** pour créer une sonde pour chaque appel système. Ces sondes peuvent être déclenchées au **point d’entrée et de sortie de chaque appel système**. L’interaction avec DTrace se fait par l’intermédiaire de /dev/dtrace, qui n’est accessible qu’à l’utilisateur root.<sup>[[1]](#references)</sup>

> [!TIP]
> Pour activer DTrace sans désactiver complètement la protection SIP, vous pouvez exécuter en mode de récupération : `csrutil enable --without dtrace`
>
> Vous pouvez également **`dtrace`** ou **`dtruss`** les binaires que **vous avez compilés**.

Les sondes dtrace disponibles peuvent être obtenues avec :

```bash
dtrace -l | head
   ID   PROVIDER            MODULE                          FUNCTION NAME
    1     dtrace                                                     BEGIN
    2     dtrace                                                     END
    3     dtrace                                                     ERROR
   43    profile                                                     profile-97
   44    profile                                                     profile-199
```

Le nom de la sonde se compose de quatre parties : le fournisseur, le module, la fonction et le nom (`fbt:mach_kernel:ptrace:entry`). Si vous ne spécifiez pas une partie du nom, DTrace utilisera un caractère générique pour cette partie.

Pour configurer DTrace afin d’activer les sondes et de spécifier les actions à effectuer lorsqu’elles se déclenchent, nous devons utiliser le langage D.

Une explication plus détaillée et d’autres exemples sont disponibles dans [https://illumos.org/books/dtrace/chp-intro.html](https://illumos.org/books/dtrace/chp-intro.html)

#### <span class="translation-source-anchor" id="examples"></span>Exemples

Exécutez `man -k dtrace` pour afficher la liste des **scripts DTrace disponibles**. Exemple : `sudo dtruss -n binary`

- En ligne

```bash
#Count the number of syscalls of each running process
sudo dtrace -n 'syscall:::entry {@[execname] = count()}'
```

- script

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

Il s’agit d’un outil de traçage du noyau. Les codes documentés se trouvent dans **`/usr/share/misc/trace.codes`**.

Des outils comme `latency`, `sc_usage`, `fs_usage` et `trace` l’utilisent en interne.

Pour interagir avec `kdebug`, `sysctl` est utilisé dans l’espace de noms `kern.kdebug` ; les MIB à utiliser se trouvent dans `sys/sysctl.h`, et les fonctions sont implémentées dans `bsd/kern/kdebug.c`.

Pour interagir avec kdebug à l’aide d’un client personnalisé, voici généralement les étapes à suivre :

- Supprimer les paramètres existants avec KERN_KDSETREMOVE
- Définir le traçage avec KERN_KDSETBUF et KERN_KDSETUP
- Utiliser KERN_KDGETBUF pour obtenir le nombre d’entrées de tampon
- Retirer son propre client du traçage avec KERN_KDPINDEX
- Activer le traçage avec KERN_KDENABLE
- Lire le tampon en appelant KERN_KDREADTR
- Pour associer chaque thread à son processus, appeler KERN_KDTHRMAP.

Pour obtenir ces informations, vous pouvez utiliser l’outil Apple **`trace`** ou l’outil personnalisé [kDebugView (kdv)](https://newosxbook.com/tools/kdv.html).

**Notez que Kdebug n’est disponible que pour un seul utilisateur à la fois.** Ainsi, un seul outil utilisant k-debug peut être exécuté à la fois.

### ktrace

Les API `ktrace_*` proviennent de `libktrace.dylib`, qui encapsulent celles de `Kdebug`. Un client peut donc simplement appeler `ktrace_session_create` et `ktrace_events_[single/class]` pour définir des rappels sur des codes spécifiques, puis démarrer la session avec `ktrace_start`.

Vous pouvez utiliser cet outil même lorsque **SIP est activé**

Vous pouvez utiliser l’utilitaire `ktrace` comme client :

```bash
ktrace trace -s -S -t c -c ls | grep "ls("
```

Ou `tailspin`.

### kperf

Cet outil sert à effectuer un profilage au niveau du noyau et est basé sur les points d’appel de `Kdebug`.

En gros, la variable globale `kernel_debug_active` est vérifiée et, si elle est définie, elle appelle `kperf_kdebug_handler` avec le code `Kdebug` et l’adresse du frame du noyau appelant. Si le code `Kdebug` correspond à l’un des codes sélectionnés, l’outil récupère les « actions » configurées sous forme de bitmap (consultez `osfmk/kperf/action.h` pour connaître les options).

Kperf dispose également d’une table MIB sysctl : (en tant que root) `sysctl kperf`. Ce code se trouve dans `osfmk/kperf/kperfbsd.c`.

En outre, un sous-ensemble des fonctionnalités de Kperf se trouve dans `kpc`, qui fournit des informations sur les compteurs de performance de la machine.

### ProcessMonitor

[**ProcessMonitor**](https://objective-see.com/products/utilities.html#ProcessMonitor) est un outil très utile pour vérifier les actions liées aux processus qu’un processus effectue (par exemple, surveiller les nouveaux processus qu’il crée).

### SpriteTree

[**SpriteTree**](https://themittenmac.com/tools/) est un outil qui affiche les relations entre les processus.\
Vous devez surveiller votre Mac à l’aide d’une commande comme **`sudo eslogger fork exec rename create > cap.json`** (le terminal qui la lance doit disposer de l’accès complet au disque, ou FDA). Vous pouvez ensuite charger le fichier JSON dans cet outil pour afficher toutes les relations :

<figure><img src="../../../images/image (1182).png" alt="" width="375"><figcaption></figcaption></figure>

### FileMonitor

[**FileMonitor**](https://objective-see.com/products/utilities.html#FileMonitor) surveille les événements liés aux fichiers, tels que la création, la modification et la suppression.

### Crescendo

[**Crescendo**](https://github.com/SuprHackerSteve/Crescendo) est un outil d’interface graphique dont l’apparence et le fonctionnement rappellent aux utilisateurs de Windows ceux de _Procmon_ de Microsoft Sysinternals. Cet outil permet de démarrer et d’arrêter l’enregistrement de différents types d’événements, de les filtrer par catégorie (fichiers, processus, réseau, etc.) et de les enregistrer au format JSON.

### <span class="translation-source-anchor" id="apple-instruments"></span>Instruments d’Apple

[**Apple Instruments**](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CellularBestPractices/Appendix/Appendix.html) fait partie des outils de développement de Xcode. Il sert à surveiller les performances des applications, à détecter les fuites de mémoire et à suivre l’activité du système de fichiers.

![Crescendo - Apple Instruments : Apple Instruments fait partie des outils de développement de Xcode. Il sert à surveiller les performances des applications, à détecter les fuites de mémoire et à suivre l’activité du système de fichiers](<../../../images/image (1138).png>)

### fs_usage

Permet de suivre les actions effectuées par les processus :

```bash
fs_usage -w -f filesys ls #This tracks filesystem actions of proccess names containing ls
fs_usage -w -f network curl #This tracks network actions
```

### TaskExplorer

[**Taskexplorer**](https://objective-see.com/products/taskexplorer.html) est utile pour voir les **bibliothèques** utilisées par un binaire, les **fichiers** qu’il utilise et ses connexions **réseau** .\
Il vérifie également les processus binaires avec **virustotal** et affiche des informations sur le binaire.

## PT_DENY_ATTACH <a href="#page-title" id="page-title"></a>

Dans [**cet article de blog**](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html), vous trouverez un exemple montrant comment **déboguer un démon en cours d’exécution** qui utilisait **`PT_DENY_ATTACH`** pour empêcher le débogage, même lorsque SIP était désactivé.<sup>[[6]](#references)</sup>

`PT_DENY_ATTACH` est une requête `ptrace(2)` propre à Darwin, de valeur **31** (`0x1f`) ; les autres arguments sont ignorés. Un processus peut l’invoquer directement, sans fork, pour refuser tout traçage ultérieur par son processus parent.<sup>[[10]](#references)[[12]](#references)</sup>

```c
#include <sys/ptrace.h>

if (ptrace(PT_DENY_ATTACH, 0, 0, 0) == -1) {
    /* A debugger may already be present. */
}
```

### <span class="translation-source-anchor" id="xnu-state-and-call-ordering"></span>État de XNU et ordre des appels

Le résultat dépend de la requête `ptrace` qui atteint XNU en premier :<sup>[[11]](#references)[[12]](#references)</sup>

- **LLDB s’attache en premier :** `debugserver` utilise `PT_ATTACHEXC` ; XNU le convertit en `PT_ATTACH`, effectue l’autorisation `KAUTH_PROCESS_CANTRACE` et définit `P_LTRACED` sur la cible. Une requête `PT_DENY_ATTACH` ultérieure détecte ce drapeau et termine la cible avec `W_EXITCODE(ENOTSUP, 0)`, généralement affiché par LLDB avec le statut **45** (`0x2d`).
- **La cible refuse en premier :** XNU définit `P_LNOATTACH`. Une tentative d’attachement ultérieure est rejetée par l’autorisation de traçage des processus ; le chemin d’erreur de l’attachement détecte `P_LNOATTACH` et envoie `SIGSEGV` au processus qui tente de s’attacher, ce qui peut apparaître dans LLDB comme une perte de connexion avec `debugserver`.

Pour distinguer ces cas, activez la journalisation de `debugserver` avant le lancement ou l’attachement, puis examinez ses requêtes `ptrace` :<sup>[[12]](#references)</sup>

```bash
export LLDB_DEBUGSERVER_LOG_FILE=./debugserver.log
lldb ./target                 # or: lldb -p <pid>
grep ptrace ./debugserver.log
```

### <span class="translation-source-anchor" id="arm64-static-identification-and-bypass"></span>Identification statique et contournement sur ARM64

Dans un Mach-O ARM64 non obfusqué, repérez le stub importé `_ptrace` et examinez les sites d’appel. Le premier argument entier est transmis dans `w0` ; cette séquence révèle donc directement la requête anti-débogage. L’absence de l’import ne permet pas de conclure, car le code peut résoudre `ptrace` dynamiquement. Un `_sysctl` importé peut également indiquer des contrôles anti-débogage, bien qu’il puisse lui aussi être résolu dynamiquement.<sup>[[7]](#references)[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x1f            ; PT_DENY_ATTACH
bl      imp___stubs__ptrace
```

Dans l’échantillon présenté, remplacer l’immédiat `0x1f` par `0x0` modifie la requête en `PT_TRACE_ME` et permet au programme de continuer sous LLDB. Il s’agit d’un **contournement spécifique à cet échantillon**, et non d’une opération neutre générale : examinez les vérifications de la valeur de retour et le flux de contrôle de l’appelant avant de décider s’il faut modifier la requête, ignorer l’appel ou forcer un retour réussi.<sup>[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x0             ; PT_TRACE_ME
bl      imp___stubs__ptrace
```

### lldb

**lldb** est **l’outil de facto** pour le **débogage** de binaires **macOS** .

```bash
lldb ./malware.bin
lldb -p 1122
lldb -n malware.bin
lldb -n malware.bin --waitfor
```

Vous pouvez définir la variante Intel dans lldb en créant dans votre dossier personnel un fichier nommé **`.lldbinit`** contenant la ligne suivante :

```bash
settings set target.x86-disassembly-flavor intel
```

> [!WARNING]
> Dans lldb, enregistrez un vidage de processus avec `process save-core`

<table data-header-hidden>
<thead><tr><th width="225"></th><th></th></tr></thead>
<tbody>
<tr><td><strong>Commande</strong> (lldb)</td><td><strong>Description</strong></td></tr>
<tr><td><strong><code>run (r)</code></strong></td><td>Démarrer l’exécution, qui se poursuivra jusqu’à ce qu’un point d’arrêt soit atteint ou que le processus se termine.</td></tr>
<tr><td><strong><code>process launch --stop-at-entry</code></strong></td><td>Démarrer l’exécution et s’arrêter au point d’entrée.</td></tr>
<tr><td><strong><code>continue (c)</code></strong></td><td>Poursuivre l’exécution du processus débogué.</td></tr>
<tr><td><strong><code>nexti (n / ni)</code></strong></td><td>Exécuter l’instruction suivante. Cette commande passe par-dessus les appels de fonction.</td></tr>
<tr><td><strong><code>stepi (s / si)</code></strong></td><td>Exécuter l’instruction suivante. Contrairement à la commande <code>nexti</code>, cette commande entre dans les appels de fonction.</td></tr>
<tr><td><strong><code>finish (f)</code></strong></td><td>Exécuter les instructions restantes dans la fonction actuelle (cadre), revenir, puis s’arrêter.</td></tr>
<tr><td><strong><code>control + c</code></strong></td><td>Mettre l’exécution en pause. Si le processus a été lancé (<code>r</code>) ou poursuivi (<code>c</code>), cela l’arrête à l’endroit où il s’exécute.</td></tr>
<tr><td><strong><code>breakpoint (b)</code></strong></td><td>
<p><code>b main</code> # Toute fonction appelée main</p>
<p><code>b &lt;binname&gt;`main</code> # Fonction principale du binaire</p>
<p><code>b set -n main --shlib &lt;lib_name&gt;</code> # Fonction principale du binaire indiqué binaire</p>
<p><code>breakpoint set -r '\[NSFileManager .*\]$'</code> # Toute méthode NSFileManager</p>
<p><code>breakpoint set -r '\[NSFileManager contentsOfDirectoryAtPath:.*\]$'</code></p>
<p><code>break set -r . -s libobjc.A.dylib</code> # S’arrêter dans toutes les fonctions de cette bibliothèque</p>
<p><code>b -a 0x0000000100004bd9</code></p>
<p><code>br l</code> # Liste des points d’arrêt</p>
<p><code>br e/dis &lt;num&gt;</code> # Activer/désactiver le point d’arrêt point d’arrêt</p>
<p><code>breakpoint delete &lt;num&gt;</code></p>
</td></tr>
<tr><td><strong><code>help</code></strong></td><td>
<p><code>help breakpoint</code> # Obtenir de l’aide sur la commande des points d’arrêt</p>
<p><code>help memory write</code> # Obtenir de l’aide pour écrire en mémoire</p>
</td></tr>
<tr><td><strong><code>reg</code></strong></td><td>
<p><code>reg read</code></p>
<p><code>reg read $rax</code></p>
<p><code>reg read $rax --format &lt;<a href="https://lldb.llvm.org/use/variable.html#type-format">format</a>&gt;</code></p>
<p><code>reg write $rip 0x100035cc0</code></p>
</td></tr>
<tr><td><strong><code>x/s &lt;register/memory address&gt;</code></strong></td><td>Afficher la mémoire sous forme de chaîne terminée par un caractère nul.</td></tr>
<tr><td><strong><code>x/i &lt;register/memory address&gt;</code></strong></td><td>Afficher la mémoire sous forme d’instruction assembleur.</td></tr>
<tr><td><strong><code>x/b &lt;register/memory address&gt;</code></strong></td><td>Afficher la mémoire sous forme d’octet.</td></tr>
<tr><td><strong><code>print object (po)</code></strong></td><td>
<p>Cela affiche l’objet référencé par le paramètre.</p>
<p><code>po $raw</code></p>
<p><code>{</code></p>
<p><code>dnsChanger = {</code></p>
<p><code>"affiliate" = "";</code></p>
<p><code>"blacklist_dns" = ();</code></p>
<p>La plupart des API ou méthodes Objective-C d’Apple renvoient des objets et doivent donc être affichées avec la commande « print object » (<code>po</code>). Si <code>po</code> ne produit pas de résultat pertinent, utilisez <code>x/b</code>.</p>
</td></tr>
<tr><td><strong><code>memory</code></strong></td><td>
<code>memory read 0x000....</code><br>
<code>memory read $x0+0xf2a</code><br>
<code>memory write 0x100600000 -s 4 0x41414141</code> # Écrire AAAA à cette adresse<br>
<code>memory write -f s $rip+0x11f+7 "AAAA"</code> # Écrire AAAA à l’adresse
</td></tr>
<tr><td><strong><code>disassembly</code></strong></td><td>
<p><code>dis</code> # Désassembler la fonction courante</p>
<p><code>dis -n &lt;funcname&gt;</code> # Désassembler une fonction</p>
<p><code>dis -n &lt;funcname&gt; -b &lt;basename&gt;</code> # Désassembler une fonction<br>
<code>dis -c 6</code> # Désassembler six lignes<br>
<code>dis -c 0x100003764 -e 0x100003768</code> # Désassembler d’une adresse à l’autre<br>
<code>dis -p -c 4</code> # Commencer le désassemblage à l’adresse courante</p>
</td></tr>
<tr><td><strong><code>parray</code></strong></td><td><code>parray 3 (char **)$x1</code> # Examiner un tableau de trois composants dans le registre <code>x1</code></td></tr>
<tr><td><strong><code>image dump sections</code></strong></td><td>Afficher une carte de la mémoire du processus en cours.</td></tr>
<tr><td><strong><code>image dump symtab &lt;library&gt;</code></strong></td><td><code>image dump symtab CoreNLP</code> # Obtenir l’adresse de chaque symbole de CoreNLP</td></tr>
</tbody>
</table>

> [!TIP]
> Lors de l’appel de la fonction **`objc_sendMsg`** , le registre **rsi** contient le **nom de la méthode** sous forme de chaîne terminée par un caractère nul (« C »). Pour afficher ce nom avec lldb, utilisez :
>
> `(lldb) x/s $rsi: 0x1000f1576: "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) print (char*)$rsi:`\
> `(char *) $1 = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) reg read $rsi: rsi = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`

### <span class="translation-source-anchor" id="anti-dynamic-analysis"></span>Analyse anti-dynamique

#### <span class="translation-source-anchor" id="vm-detection"></span>Détection des machines virtuelles

- La commande **`sysctl hw.model`** renvoie normalement un identifiant de modèle Mac sur du matériel physique et peut renvoyer une valeur différente dans une machine virtuelle.<sup>[[3]](#references)</sup>
- En jouant avec les valeurs de **`hw.logicalcpu`** et de **`hw.physicalcpu`** , certains logiciels malveillants tentent de détecter si le système est une machine virtuelle.<sup>[[4]](#references)</sup>
- Avant de décompresser l’étape suivante, un chargeur peut également interroger `kern.hv_vmm_present` et `machdep.cpu.brand_string` via `sysctl` pour détecter une machine virtuelle. Ces vérifications complètent, sans la remplacer, la vérification de l’attachement d’un débogueur décrite ci-dessous.<sup>[[20]](#references)</sup>
- Certains logiciels malveillants peuvent également **détecter** si la machine est basée sur **VMware** à partir de son adresse MAC (00:50:56).
- Il est également possible de **détecter si un processus est en cours de débogage** à l’aide d’un code simple comme :
  - `if(P_TRACED == (info.kp_proc.p_flag & P_TRACED)){ //process being debugged }`
- Il peut également appeler l’appel système `ptrace` avec l’indicateur `PT_DENY_ATTACH`. Cela empêche un débogueur de s’attacher au processus et de le tracer. Consultez la [section PT_DENY_ATTACH](#page-title) pour en savoir plus sur son comportement XNU dépendant de l’ordre, les journaux de `debugserver` et le processus de correctif ARM64.<sup>[[7]](#references)[[12]](#references)</sup>
- Il peut également appeler l’appel système **`ptrace`** avec l’indicateur **`PT_DENY_ATTACH`** . Consultez la [section PT_DENY_ATTACH](#page-title) pour en savoir plus sur son comportement XNU dépendant de l’ordre, les journaux de `debugserver` et le processus de correctif ARM64.<sup>[[7]](#references)[[12]](#references)</sup>
  - Vous pouvez vérifier si la fonction **`sysctl`** ou **`ptrace`** est **importée** (mais le logiciel malveillant peut l’importer dynamiquement).
  - Comme indiqué dans cet article, « [Vaincre les techniques anti-débogage : variantes de ptrace sous macOS](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants/) » :<sup>[[7]](#references)</sup>\
    « _Le message Process # exited with **status = 45 (0x0000002d)** est généralement un indice révélateur que la cible du débogage utilise **PT_DENY_ATTACH**_ »
#### <span class="translation-source-anchor" id="fork-process-handoff"></span>Transfert du processus avec `fork()`

Un processus peut échapper à un débogueur qui reste attaché au PID d’origine en appelant `fork()` au démarrage, en mettant fin au processus parent (`fork()` renvoie un PID enfant positif) et en poursuivant la logique protégée uniquement dans le processus enfant (`fork()` renvoie `0`). La résolution de `fork` avec `dlsym(RTLD_DEFAULT, "fork")` supprime également le site d’appel direct à `_fork`, mais il ne s’agit que d’un obstacle à l’analyse : la chaîne contenant le nom du symbole et le flux de données de résolution dynamique restent visibles dans le binaire Mach-O.<sup>[[13]](#references)[[14]](#references)</sup>

Sur arm64, détectez ce motif en suivant le flux de données plutôt que des adresses fixes : les deux premiers arguments de `dlsym` sont transmis dans `x0` et `x1`, `RTLD_DEFAULT` peut apparaître sous la forme `-2` (par exemple, `movn x0, #1`), et une paire `adrp`/`add` construit généralement l’adresse de la chaîne `"fork"`. Après le `bl` vers le stub `dlsym`, suivez le pointeur renvoyé depuis `x0`, à travers sa vérification de nullité et son stockage, jusqu’à un `blr` indirect ultérieur. Suivez ensuite le résultat de `fork()` dans `w0` : zéro sélectionne la suite d’exécution du processus enfant, tandis que les valeurs positives et `-1` sélectionnent la branche du parent ou de l’erreur.<sup>[[13]](#references)[[14]](#references)</sup>

Un contournement statique consiste à supprimer l’appel indirect et à forcer la vérification du résultat existante à emprunter la branche enfant. Par exemple, si le compilateur a généré la séquence ci-dessous, remplacez le `blr` et le stockage du résultat par `nop`, fournissez un résultat zéro synthétique et conservez la logique de comparaison et de branchement. L’application poursuit alors son exécution sous le PID d’origine, sans créer de processus enfant ; les registres d’instruction et les cibles de branchement doivent être adaptés à la version analysée.<sup>[[13]](#references)[[14]](#references)</sup>

```armasm
ldr  x8, [sp, #0x10]
nop                              ; patched blr x8
nop                              ; patched str w0, [sp, #0xc]
mov  w8, #0                      ; patched ldr w8, [sp, #0xc]
subs w8, w8, #0
cset w8, eq
tbnz w8, #0, child_continuation
```

## <span class="translation-source-anchor" id="core-dumps"></span>Fichiers core

Les fichiers core sont créés si :

- le sysctl `kern.coredump` est défini sur 1 (valeur par défaut).
- le processus n’est pas suid/sgid ou si `kern.sugid_coredump` vaut 1 (la valeur par défaut est 0).
- La limite `AS_CORE` autorise l’opération. Il est possible d’empêcher la création de fichiers core en exécutant `ulimit -c 0` et de la réactiver avec `ulimit -c unlimited`.

Dans ces cas, les fichiers core sont générés selon le sysctl `kern.corefile` et stockés généralement dans `/cores/core/.%P`.

## <span class="translation-source-anchor" id="fuzzing"></span>Test par fuzzing

### [ReportCrash](https://ss64.com/osx/reportcrash.html)

ReportCrash **analyse les processus qui plantent et enregistre un rapport de plantage sur le disque**. Un rapport de plantage contient des informations qui peuvent **aider un développeur à diagnostiquer** la cause du plantage.\
Pour les applications et autres processus **exécutés dans le contexte launchd propre à l’utilisateur**, ReportCrash s’exécute en tant qu’agent de lancement et enregistre les rapports de plantage dans `~/Library/Logs/DiagnosticReports/` de l’utilisateur.\
Pour les démons, les autres processus **exécutés dans le contexte launchd du système** et les autres processus privilégiés, ReportCrash s’exécute en tant que démon de lancement et enregistre les rapports de plantage dans `/Library/Logs/DiagnosticReports` du système.

Si vous craignez que les rapports de plantage **soient envoyés à Apple** , vous pouvez les désactiver. Sinon, ils peuvent être utiles pour **comprendre comment un serveur a planté**.

```bash
#To disable crash reporting:
launchctl unload -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist

#To re-enable crash reporting:
launchctl load -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist
```

### <span class="translation-source-anchor" id="sleep"></span>Veille

Lors du fuzzing sous macOS, empêchez le Mac de se mettre en veille :

- systemsetup -setsleep Jamais
- pmset, Préférences Système
- [KeepingYouAwake](https://github.com/newmarcel/KeepingYouAwake)

#### <span class="translation-source-anchor" id="ssh-disconnect"></span>Déconnexion SSH

Si vous effectuez du fuzzing via une connexion SSH, il est important de veiller à ce que la session ne se termine pas. Modifiez donc le fichier sshd_config comme suit :

- TCPKeepAlive Oui
- ClientAliveInterval 0
- ClientAliveCountMax 0

```bash
sudo launchctl unload /System/Library/LaunchDaemons/ssh.plist
sudo launchctl load -w /System/Library/LaunchDaemons/ssh.plist
```

### <span class="translation-source-anchor" id="internal-handlers"></span>Gestionnaires internes

**Consultez la page suivante** pour découvrir comment déterminer quelle application est chargée de **gérer le schéma ou le protocole spécifié :**


{{#ref}}
../macos-file-extension-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-network-processes"></span>Énumération des processus réseau

Cette méthode est utile pour trouver les processus qui gèrent les données réseau :

```bash
dtrace -n 'syscall::recv*:entry { printf("-> %s (pid=%d)", execname, pid); }' >> recv.log
#wait some time
sort -u recv.log > procs.txt
cat procs.txt
```

Ou utilisez `netstat` ou `lsof`

### Libgmalloc

<figure><img src="../../../images/Pasted Graphic 14.png" alt=""><figcaption></figcaption></figure>

```bash
lldb -o "target create `which some-binary`" -o "settings set target.env-vars DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib" -o "run arg1 arg2" -o "bt" -o "reg read" -o "dis -s \$pc-32 -c 24 -m -F intel" -o "quit"
```

### <span class="translation-source-anchor" id="stateful-mach-ipc-fuzzing"></span>Fuzzing avec état de Mach IPC

Les services Mach exposés par des démons privilégiés constituent des cibles de fuzzing intéressantes lorsqu’un client non privilégié ou placé en bac à sable peut obtenir un droit d’envoi. Commencez par l’entrée `MachServices` du démon dans launchd, puis utilisez le [flux de travail d’analyse MIG](../macos-proces-abuse/macos-ipc-inter-process-communication/macos-mig-mach-interface-generator.md) pour associer les identifiants de message aux gestionnaires. Avant de modifier les octets, placez un point d’arrêt sur la routine serveur MIG pendant qu’un client normal utilise le service, puis enregistrez les messages de requête valides comme entrées de départ. Conservez les champs d’en-tête requis, les tailles de message et la disposition des descripteurs afin que les mutations atteignent le gestionnaire au lieu d’échouer immédiatement lors de la distribution.<sup>[[17]](#references)</sup>

De nombreux gestionnaires dépendent des appels précédents. Faites initialiser l’état du service par le harnais, puis traitez chaque entrée de fuzzing comme une séquence d’**opérations et d’arguments** : envoyez des requêtes de configuration (telles que open ou create), conservez les identifiants renvoyés et réutilisez-les dans les requêtes suivantes. Cela permet au retour d’information sur la couverture d’explorer les transitions d’état au lieu de tomber sans cesse sur une vérification d’objet non initialisé.<sup>[[17]](#references)</sup>

Pour une cible à code source fermé, un harnais en processus qui appelle la routine de distribution MIG peut être instrumenté avec Jackalope/TinyInst. Le [harnais CoreAudioFuzz](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz) est une implémentation concrète, et non un harnais prêt à l’emploi pour d’autres services.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

**Validez chaque plantage via le véritable chemin IPC.** Un harnais qui appelle directement la distribution ignore la validation des messages Mach par le noyau et peut produire des faux positifs, notamment s’il fournit des descripteurs de mémoire hors bande (OOL) ou de port invalides. Allouez une mémoire de support OOL valide dans le harnais, puis rejouez le cas de test réduit via `mach_msg`, depuis un client disposant des mêmes droits d’accès au service, et vérifiez que le démon plante toujours.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="fuzzers"></span>Outils de fuzzing

#### [AFL++](https://github.com/AFLplusplus/AFLplusplus)

Fonctionne avec les outils en ligne de commande

#### [Litefuzz](https://github.com/sec-tools/litefuzz)

Cela « **fonctionne tout simplement** » avec de nombreux outils d’interface graphique macOS. Certaines applications ont des exigences supplémentaires, comme des noms de fichiers uniques, une extension particulière ou la lecture de fichiers depuis leur conteneur de bac à sable (`~/Library/Containers/com.apple.Safari/Data`).

Quelques exemples :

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

### <span class="translation-source-anchor" id="more-macos-fuzzing-information"></span>Plus d’informations sur le fuzzing sous macOS

- [https://www.youtube.com/watch?v=T5xfL9tEg44](https://www.youtube.com/watch?v=T5xfL9tEg44) <sup>[[2]](#references)</sup>
- [https://github.com/bnagy/slides/blob/master/OSXScale.pdf](https://github.com/bnagy/slides/blob/master/OSXScale.pdf)
- [https://github.com/bnagy/francis/tree/master/exploitaben](https://github.com/bnagy/francis/tree/master/exploitaben)
- [https://github.com/ant4g0nist/crashwrangler](https://github.com/ant4g0nist/crashwrangler)

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Réponse aux incidents sous OS X : scripts et analyse](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Jeremy Brown - L’été du fuzzing : MacOS - DEF CON 29 AppSec Village](https://www.youtube.com/watch?v=T5xfL9tEg44)
- [3] [L’art des logiciels malveillants sur Mac, volume I : analyse](https://taomm.org/)
- [4] [No Starch Press - L’art des logiciels malveillants sur Mac : le guide d’analyse des logiciels malveillants](https://nostarch.com/art-mac-malware)
- [5] [knight.sc - informations stockées dans cette section de cet article de blog](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html)
- [6] [knight.sc - Déboguer les binaires Apple qui utilisent Pt Deny Attach](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html)
- [7] [alexomara.com - Contourner les techniques anti-débogage : variantes de ptrace sous macOS](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants)
- [8] [Forums Apple Developer - Journaux structurés Xcode et `Enable-Private-Data`](https://developer.apple.com/forums/thread/738648)
- [9] [Super User - Afficher les données privées dans le journal unifié de macOS](https://superuser.com/questions/1532031/how-to-show-private-data-in-macos-unified-log)
- [10] [Définitions des requêtes `ptrace.h` d’Apple XNU](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/ptrace.h)
- [11] [Implémentation de `ptrace` d’Apple XNU dans `mach_process.c`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/mach_process.c)
- [12] [Reverse Society - Les mécanismes internes de ptrace : comment empêcher l’attachement d’un débogueur](https://blog.reversesociety.co/blog/2024/anti-debugging-using-ptrace)
- [13] [tony-go/antidebug-examples - exemples avec fork](https://github.com/tony-go/antidebug-examples/tree/main/fork)
- [14] [Reverse Society - Technique anti-débogage utilisant dlsym et fork](https://blog.reversesociety.co/blog/2024/anti-debugging-detection-with-fork)
- [15] [Apple - Autorisation de l’outil de débogage](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.debugger)
- [16] [Forums Apple Developer - Déboguer une application tierce renforcée](https://developer.apple.com/forums/thread/776503)
- [17] [Project Zero - Franchir le mur du son, partie I : fuzzing de CoreAudio avec les messages Mach](https://projectzero.google/2025/05/breaking-sound-barrier-part-i-fuzzing.html)
- [18] [Project Zero - Harness CoreAudioFuzz](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz)
- [19] [Project Zero - Fuzzing Jackalope](https://github.com/googleprojectzero/Jackalope)
- [20] [Kaspersky Securelist - Une nouvelle version du voleur macOS MacSync cible les passionnés de cryptomonnaies et les développeurs](https://securelist.com/macsync-new-version/121383/)

{{#include ../../../banners/hacktricks-training.md}}
