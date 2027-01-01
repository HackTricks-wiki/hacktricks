# <span class="translation-source-anchor" id="macos-memory-dumping"></span>Vidage de la mémoire sous macOS

{{#include ../../../banners/hacktricks-training.md}}

Pour les images de mémoire système acquises ou les petits vidages sur incident, utilisez l’[index d’analyse mémoire multiplateforme](../../../generic-methodologies-and-resources/basic-forensic-methodology/memory-dump-analysis/README.md#choose-by-evidence-or-task). Cette page regroupe l’acquisition macOS et l’inspection des processus et du tas.

## <span class="translation-source-anchor" id="memory-artifacts"></span>Artefacts mémoire

### <span class="translation-source-anchor" id="swap-files"></span>Fichiers d’échange

Les fichiers d’échange, comme `/private/var/vm/swapfile0`, servent de **caches lorsque la mémoire physique est pleine**. Lorsqu’il n’y a plus de place dans la mémoire physique, ses données sont transférées dans un fichier d’échange, puis réintégrées dans la mémoire physique au besoin. Plusieurs fichiers d’échange peuvent être présents, avec des noms comme swapfile0, swapfile1, etc.

### <span class="translation-source-anchor" id="hibernate-image"></span>Image d’hibernation

Le fichier situé à l’emplacement `/private/var/vm/sleepimage` est essentiel en **mode hibernation**. **Les données de la mémoire sont stockées dans ce fichier lorsque OS X entre en hibernation**. Au réveil de l’ordinateur, le système récupère les données mémoire de ce fichier, permettant à l’utilisateur de reprendre là où il s’était arrêté.

Sur les systèmes macOS récents, ce fichier est généralement chiffré, ce qui rend sa récupération difficile.

- Pour vérifier si le chiffrement de sleepimage est activé, vous pouvez exécuter la commande `sysctl vm.swapusage`. Elle indiquera si le fichier est chiffré.

### <span class="translation-source-anchor" id="memory-pressure-logs"></span>Journaux de pression mémoire

Un autre artefact lié à la mémoire sous macOS est le **journal de pression mémoire**. Ces journaux contiennent des informations sur l’utilisation de la mémoire et les événements de pression mémoire, et peuvent aider à comprendre comment le système a géré la mémoire au fil du temps. Les anciennes versions peuvent stocker les fichiers pertinents dans `/var/log` ; les versions actuelles exposent également les informations sur la pression mémoire dans le journal unifié et les rapports de diagnostic.

## <span class="translation-source-anchor" id="dumping-memory-with-osxpmem"></span>Vidage de la mémoire avec osxpmem

Pour vider la mémoire physique sur les anciennes versions prises en charge de macOS, vous pouvez utiliser [**osxpmem**](https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip).

**Remarque** : il s’agit désormais surtout d’une **méthode héritée** . `osxpmem` nécessite le chargement d’une extension du noyau, le projet [Rekall](https://github.com/google/rekall) est archivé, la dernière version date de **2017** et le binaire publié cible les **Mac Intel**. Sur les versions actuelles de macOS, en particulier sur **Apple Silicon**, l’acquisition complète de la RAM reposant sur une extension du noyau est généralement bloquée par les restrictions modernes sur les extensions du noyau, SIP et les exigences de signature de la plateforme. En pratique, sur les systèmes modernes, vous finirez plus souvent par effectuer un **vidage limité à un processus** plutôt que de créer une image de toute la RAM.

```bash
#Dump raw format
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem

#Dump aff4 format
sudo osxpmem.app/osxpmem -o /tmp/dump_mem.aff4
```

Si vous obtenez cette erreur : `osxpmem.app/MacPmem.kext failed to load - (libkern/kext) authentication failure (file ownership/permissions); check the system/kernel logs for errors or try kextutil(8)` Vous pouvez la corriger en procédant ainsi :

```bash
sudo cp -r osxpmem.app/MacPmem.kext "/tmp/"
sudo kextutil "/tmp/MacPmem.kext"
#Allow the kext in "Security & Privacy --> General"
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

D’autres **erreurs** peuvent être corrigées en **autorisant le chargement de l’extension du noyau** dans « Sécurité et confidentialité --> Général », il suffit de l’**autoriser** .

Vous pouvez également utiliser cette **commande en une ligne** pour télécharger l’application, charger l’extension du noyau et vider la mémoire :

```bash
sudo su
cd /tmp; wget https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip; unzip osxpmem-2.1.post4.zip; chown -R root:wheel osxpmem.app/MacPmem.kext; kextload osxpmem.app/MacPmem.kext; osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

## <span class="translation-source-anchor" id="live-process-dumping-with-lldb"></span>Vidage à chaud des processus avec LLDB

Pour les **versions récentes de macOS**, l’approche la plus pratique consiste généralement à vider la mémoire d’un **processus spécifique** , plutôt que d’essayer de créer une image de toute la mémoire physique.

LLDB peut enregistrer un fichier core Mach-O à partir d’une cible en cours d’exécution :

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target.core
```

Par défaut, cela crée généralement un **core partiel**. Pour forcer LLDB à inclure toute la mémoire mappée du processus :

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target-full.core --style full
```

Commandes utiles à exécuter avant le vidage :

```bash
# Show loaded images and main binary
(lldb) image list

# Inspect mapped regions and permissions
(lldb) memory region --all

# Dump only one interesting range
(lldb) memory read --force --outfile /tmp/region.bin --binary <start> <end>
```

Cela suffit généralement pour récupérer :

- Des blobs de configuration déchiffrés
- Des jetons, cookies ou identifiants en mémoire
- Des secrets en clair qui ne sont protégés qu’au repos
- Des pages Mach-O déchiffrées après décompression, JIT ou modification à l’exécution

Si la cible est protégée par le **runtime renforcé**, ou si `taskgated` refuse l’attachement, il vous faut généralement remplir l’une des conditions suivantes :

- La cible possède **`get-task-allow`**
- Votre débogueur est signé avec le **privilège de débogueur** approprié
- Vous êtes **root** et la cible est un processus tiers non renforcé

Pour en savoir plus sur l’obtention d’un port de tâche et ce qu’il permet de faire :

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="fast-pre-attach-checks"></span>Vérifications rapides avant l’attachement

Avant de consacrer du temps à LLDB ou Frida, vérifiez rapidement si la cible peut réellement faire l’objet d’un **vidage mémoire** :

```bash
# Check entitlements that commonly decide whether an attach will work
codesign -d --entitlements - /Applications/Target.app 2>/dev/null | \
  egrep -A1 'get-task-allow|com.apple.security.cs.debugger'

# Quick view of hardened runtime / code-signing flags
codesign -dvvv /Applications/Target.app 2>&1 | egrep 'Runtime Version|flags='

# Inspect memory layout before deciding between a full core and a selective dump
vmmap <pid>
```

En pratique, cela signifie généralement :

- Une application tierce distribuée avec **`get-task-allow`** peut souvent faire directement l’objet d’un vidage avec LLDB, et le vidage obtenu peut révéler des données protégées par TCC auxquelles l’application a déjà accédé.<sup>[[1]](#references)</sup>
- Une cible **renforcée** sans `get-task-allow` refusera souvent les tentatives d’attachement, même en tant que `root`, à moins que vous ne contrôliez les privilèges du débogueur concernés ou le mécanisme de contrôle des règles.
- Les processus tiers non renforcés restent les cibles les plus faciles pour utiliser `lldb`, `vmmap`, Frida ou des outils personnalisés de lecture de `task_for_pid`/`vm_read`.

### <span class="translation-source-anchor" id="hunt-dumpable-nested-helpers"></span>Rechercher les assistants imbriqués pouvant faire l’objet d’un vidage

Les recherches récentes sur les applications macOS notariées trouvent régulièrement **`get-task-allow`** plutôt que dans le binaire de l’interface graphique principale. Lorsqu’une application de premier niveau semble renforcée, énumérez ses **services XPC**, ses **éléments d’ouverture de session**, ses **outils auxiliaires** et les interfaces en ligne de commande incluses avant d’abandonner :

```bash
find /Applications/Target.app -type f -perm -111 -print0 | while IFS= read -r -d '' bin; do
  codesign -d --entitlements - "$bin" 2>/dev/null | grep -q 'get-task-allow' && echo "$bin"
done
```

Un exécutable imbriqué doté de `get-task-allow` est souvent la cible la plus facile pour s’y attacher avec `lldb`, vider son core ou extraire sa mémoire à l’aide d’un client personnalisé `task_for_pid`, même si l’application principale est mieux renforcée.

## <span class="translation-source-anchor" id="selective-dumps-with-frida-or-userland-readers"></span>Dumps sélectifs avec Frida ou des outils de lecture en espace utilisateur

Quand un vidage complet est trop bruyant, ne vider que les **plages lisibles intéressantes** est souvent plus rapide. Frida est particulièrement utile, car il permet une **extraction ciblée** dès que vous pouvez vous attacher au processus.

Méthode possible :

1. Énumérer les plages lisibles/inscriptibles
2. Filtrer par module, tas, pile ou mémoire anonyme
3. Ne vider que les régions contenant des chaînes candidates, des clés, des protobufs, des blobs plist/XML ou du code/des données déchiffrés

Exemple Frida minimal pour vider toutes les plages anonymes lisibles :

```javascript
Process.enumerateRanges({ protection: 'rw-', coalesce: true }).forEach(function (range) {
  try {
    if (range.file) return;
    var dump = range.base.readByteArray(range.size);
    var f = new File('/tmp/' + range.base + '.bin', 'wb');
    f.write(dump);
    f.close();
  } catch (e) {}
});
```

Cette méthode est utile si vous voulez éviter les fichiers core gigantesques et ne collecter que :

- Des segments du tas de l’application contenant des secrets
- Des régions anonymes créées par des packers ou des chargeurs personnalisés
- Des pages de code JIT/dépaquetées après une modification des protections

Lorsque la cible **alloue/libère de la mémoire** pendant le vidage, privilégiez la primitive Frida **`readVolatile()`** plutôt que `readByteArray()` pour les plages instables. C’est plus lent, mais cela évite de tuer la cible si une page devient illisible au milieu de la lecture. Pour les acquisitions plus volumineuses, il peut aussi être plus simple d’envoyer les blocs en flux avec `send(..., data)` et de les compresser côté contrôleur, plutôt que de créer des milliers de petits fichiers dans la cible.

Il existe également des outils plus anciens en espace utilisateur, comme [`readmem`](https://github.com/gdbinit/readmem), mais ils servent surtout de **références de code source** pour les vidages directs de type `task_for_pid`/`vm_read` et ne sont pas bien maintenus pour les flux de travail modernes sur Apple Silicon.

## <span class="translation-source-anchor" id="heap--vm-snapshots-with-memgraph"></span>Instantanés du tas/de la VM avec `.memgraph`

Si vous vous intéressez principalement aux **objets du tas**, à la **provenance des allocations** ou à un instantané transférable sur une autre machine, un fichier `.memgraph` est souvent plus pratique qu’un énorme core Mach-O. L’outil `leaks` peut en générer un à partir d’un processus actif :<sup>[[2]](#references)</sup>

```bash
# Capture a memory graph from a live process
leaks <pid> -outputGraph /tmp/target.memgraph

# Include richer object content when you expect to inspect strings / heap data offline
leaks <pid> -outputGraph /tmp/target-full.memgraph -fullContent
```

Vous pouvez ensuite l’analyser hors ligne avec les outils Apple standard :

```bash
vmmap /tmp/target.memgraph
heap /tmp/target.memgraph
stringdups /tmp/target-full.memgraph
malloc_history /tmp/target.memgraph 0xADDR
```

`stringdups` est la principale raison de conserver une capture `-fullContent`, car les étiquettes décrivant le contenu de la mémoire sont omises d’un fichier `.memgraph` minimal.

Cette méthode est particulièrement utile lorsque :

- Vous voulez un **instantané plus léger et partageable** plutôt qu’un core complet
- `MallocStackLogging` était activé et vous voulez des **traces de pile des allocations**
- Vous connaissez déjà une **adresse intéressante du tas** et voulez explorer à partir de celle-ci avec `malloc_history`
- Vous avez besoin d’une **vue rapide de la VM/du tas** avant de décider si un vidage complet vaut le bruit généré

### <span class="translation-source-anchor" id="differential-memgraph-triage"></span>Triage différentielle des memgraphs

Si vous contrôlez la façon dont la cible démarre, activez la **journalisation historique des allocations** avant le lancement afin que les instantanés ultérieurs conservent des piles d’appels utiles pour les allocations et les libérations :

```bash
env MallocStackLoggingNoCompact=1 /path/to/TargetBinary
```

Capturez ensuite des instantanés autour de l’action qui vous intéresse et comparez-les hors ligne :

```bash
# Baseline before login / decrypt / unpack
leaks <pid> -outputGraph /tmp/pre.memgraph -fullContent -fullStackHistory

# Snapshot after the sensitive action
leaks <pid> -outputGraph /tmp/post.memgraph -fullContent -fullStackHistory

# Show only new leaks introduced after the baseline
leaks /tmp/post.memgraph -diffFrom=/tmp/pre.memgraph

# Walk from roots to one candidate allocation, or filter the whole tree by class / VM type
leaks /tmp/post.memgraph -traceTree 0xADDR
leaks /tmp/post.memgraph -referenceTree='CFData[50k+]'

# Pivot into the preserved stack history at the interesting high-water mark
malloc_history /tmp/post.memgraph -callTree -highWaterMark
```

C’est un moyen pratique d’isoler les **objets post-authentification**, les **grands tampons `CFData`** ou les **régions VM anonymes** qui n’apparaissent qu’après une étape de déchiffrement, de dépaquetage ou de récupération de secrets.

## <span class="translation-source-anchor" id="swift-heavy-targets-swift-inspect"></span>Cibles fortement basées sur Swift : `swift-inspect`

Pour les applications qui conservent des données sensibles dans des **objets du runtime Swift**, `swift-inspect` peut compléter utilement LLDB ou Frida. Au lieu de tout vider d’abord, vous pouvez interroger des structures spécifiques du runtime Swift dans un processus en cours d’exécution :

```bash
# Usually available from the Xcode / Swift toolchain
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
swift-inspect dump-concurrency <pid-or-name> # Darwin-only
```

Cet outil est pratique pour repérer :

- Les grands tableaux Swift qui mettent en tampon des données intéressantes
- Les allocations de métadonnées qui révèlent les types chargés à l’exécution
- L’état de la concurrence Swift (`Task`, relations entre acteurs et threads) avant d’effectuer un vidage plus ciblé

Pour un triage plus approfondi des objets à l’exécution, une fois que vous pouvez déjà examiner le processus, consultez [la page dédiée aux objets en mémoire](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).

## <span class="translation-source-anchor" id="quick-triage-notes"></span>Notes de triage rapide

- `sysctl vm.swapusage` reste un moyen rapide de vérifier l’**utilisation du swap** et de savoir si le swap est **chiffré**.
- `sleepimage` reste surtout pertinent dans les scénarios de **mise en veille prolongée / veille sécurisée** , mais les systèmes modernes le protègent couramment ; il faut donc le considérer comme une **source d’artefacts à vérifier**, et non comme une méthode d’acquisition fiable.
- Sur les versions récentes de macOS, la **capture mémoire au niveau du processus** est généralement plus réaliste que l’**imagerie complète de la mémoire physique** , sauf si vous contrôlez la politique de démarrage, l’état de SIP et le chargement des kexts.

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Autoriser ou non get-task-allow : analyse de la sécurité de macOS](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [2] [Page de manuel leaks(1)](https://keith.github.io/xcode-man-pages/leaks.1.html)

{{#include ../../../banners/hacktricks-training.md}}
