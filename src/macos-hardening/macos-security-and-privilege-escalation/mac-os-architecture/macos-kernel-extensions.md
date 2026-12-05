# <span class="translation-source-anchor" id="macos-kernel-extensions--kernelcaches"></span>Extensions de noyau et caches du noyau macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informations de base

Les extensions de noyau (kexts) sont des **paquets** dotés d’une extension **`.kext`** , qui sont **chargés directement dans l’espace du noyau macOS** et apportent des fonctionnalités supplémentaires au système d’exploitation principal.

### <span class="translation-source-anchor" id="deprecation-status--driverkit--system-extensions"></span>Statut d’obsolescence et DriverKit / extensions système  
À partir de **macOS Catalina (10.15)** , Apple a déclaré la plupart des anciens KPI *obsolètes* et a introduit les frameworks **System Extensions et DriverKit** , qui s’exécutent dans l’**espace utilisateur**. À partir de **macOS Big Sur (11)** , le système d’exploitation *refusera de charger* les kexts tiers qui dépendent de KPI obsolètes, sauf si l’ordinateur démarre en mode **Sécurité réduite** . Sur les appareils Apple Silicon, l’activation des kexts nécessite également que l’utilisateur :

1. Redémarre en mode **Récupération** → *Utilitaire Sécurité au démarrage*.
2. Sélectionne **Sécurité réduite** et coche **« Autoriser la gestion par l’utilisateur des extensions du noyau de développeurs identifiés »**.
3. Redémarre et approuve le kext dans **Réglages système → Confidentialité et sécurité**.

Les pilotes en espace utilisateur écrits avec DriverKit/System Extensions **réduisent considérablement la surface d’attaque** , car les plantages ou la corruption mémoire sont confinés à un processus en bac à sable plutôt qu’à l’espace du noyau.<sup>[[1]](#references)</sup>  

> 📝 À partir de macOS Sequoia (15), Apple a entièrement supprimé plusieurs anciens KPI de réseau et USB ; pour les fournisseurs, la seule solution compatible avec les versions futures consiste à migrer vers les extensions système.

### <span class="translation-source-anchor" id="requirements"></span>Prérequis

Il est évident que tout cela est si puissant qu’il est **compliqué de charger une extension de noyau**. Voici les **conditions** qu’une extension de noyau doit remplir pour être chargée :

- Lors du **démarrage en mode Récupération**, le chargement des **extensions de noyau doit être autorisé** :

<figure><img src="../../../images/image (327).png" alt=""><figcaption></figcaption></figure>

- L’extension de noyau doit être **signée à l’aide d’un certificat de signature de code pour le noyau**, qui ne peut être **délivré que par Apple**. Apple examinera en détail l’entreprise et les raisons pour lesquelles le certificat est nécessaire.
- L’extension de noyau doit également être **notarisée**, afin qu’Apple puisse vérifier qu’elle ne contient pas de logiciel malveillant.
- Ensuite, seul l’utilisateur **root** peut **charger l’extension de noyau** , et les fichiers du paquet doivent **appartenir à root**.
- Lors du processus de téléversement, le paquet doit être préparé dans un **emplacement protégé hors du répertoire root** : `/Library/StagedExtensions` (nécessite l’autorisation `com.apple.rootless.storage.KernelExtensionManagement`).
- Enfin, lorsque l’utilisateur tente de la charger, il [**reçoit une demande de confirmation**](https://developer.apple.com/library/archive/technotes/tn2459/_index.html) et, s’il l’accepte, l’ordinateur doit être **redémarré** pour la charger.

### <span class="translation-source-anchor" id="loading-process"></span>Processus de chargement

Dans Catalina, le processus était le suivant : il est intéressant de noter que la procédure de **vérification** s’effectue dans l’**espace utilisateur**. Cependant, seules les applications disposant de l’autorisation **`com.apple.private.security.kext-management`** peuvent **demander au noyau de charger une extension** : `kextcache`, `kextload`, `kextutil`, `kextd`, `syspolicyd`

1. L’interface en ligne de commande **`kextutil`** **lance** le processus de **vérification** avant le chargement d’une extension
   - Il communiquera avec **`kextd`** en envoyant une requête via un **service Mach**.
2. **`kextd`** vérifiera plusieurs éléments, comme la **signature**
   - Il communiquera avec **`syspolicyd`** pour **vérifier** si l’extension peut être **chargée**.
3. **`syspolicyd`** **invitera** l’**utilisateur** à intervenir si l’extension n’a pas été chargée auparavant.
   - **`syspolicyd`** transmettra le résultat à **`kextd`**
4. **`kextd`** pourra enfin **demander au noyau de charger** l’extension

Si **`kextd`** n’est pas disponible, **`kextutil`** peut effectuer les mêmes vérifications.

### <span class="translation-source-anchor" id="enumeration--management-loaded-kexts"></span>Énumération et gestion (extensions du noyau chargées)

`kextstat` était l’outil historique, mais il est **obsolète** dans les versions récentes de macOS. L’interface moderne est **`kmutil`** :

```bash
# List every extension currently linked in the kernel, sorted by load address
sudo kmutil showloaded --sort

# Show only third-party / auxiliary collections
sudo kmutil showloaded --collection aux

# Unload a specific bundle
sudo kmutil unload -b com.example.mykext
```

L’ancienne syntaxe reste disponible à titre de référence :

```bash
# (Deprecated) Get loaded kernel extensions
kextstat

# (Deprecated) Get dependencies of the kext number 22
kextstat | grep " 22 " | cut -c2-5,50- | cut -d '(' -f1
```

`kmutil inspect` peut également être utilisé pour **vider le contenu d’une collection de noyau (KC)** ou vérifier qu’une extension du noyau résout toutes les dépendances de symboles :

```bash
# List fileset entries contained in the boot KC
kmutil inspect -B /System/Library/KernelCollections/BootKernelExtensions.kc --show-fileset-entries

# Check undefined symbols of a 3rd party kext before loading
kmutil libraries -p /Library/Extensions/FancyUSB.kext --undef-symbols
```

## <span class="translation-source-anchor" id="kernelcache"></span>Cache du noyau

> [!CAUTION]
> Bien que les extensions du noyau soient censées se trouver dans `/System/Library/Extensions/`, si vous ouvrez ce dossier, vous **n’y trouverez aucun binaire**. Cela s’explique par le **cache du noyau** ; pour rétroconcevoir un `.kext`, vous devez trouver un moyen de l’obtenir.

Le **cache du noyau** est une **version précompilée et préliée du noyau XNU**, accompagnée des **pilotes** essentiels et des **extensions du noyau**. Il est stocké dans un format **compressé** et décompressé en mémoire pendant le démarrage. Le cache du noyau permet un **démarrage plus rapide** en mettant à disposition une version du noyau et des pilotes essentiels prêts à l’emploi, ce qui réduit le temps et les ressources qui seraient autrement consacrés au chargement et à la liaison dynamiques de ces composants au démarrage.

Les principaux avantages du cache du noyau sont la **rapidité de chargement** et le préliage de tous les modules (aucun ralentissement au chargement). De plus, une fois tous les modules préliés, KXLD peut être retiré de la mémoire, de sorte que **XNU ne peut pas charger de nouvelles extensions du noyau.**

> [!TIP]
> L’outil [https://github.com/dhinakg/aeota](https://github.com/dhinakg/aeota) déchiffre les conteneurs AEA d’Apple (Apple Encrypted Archive / AEA asset) — le format de conteneur chiffré qu’Apple utilise pour les ressources OTA et certains éléments IPSW — et peut produire l’archive .dmg/asset sous-jacente, que vous pouvez ensuite extraire à l’aide des outils aastuff fournis.


### <span class="translation-source-anchor" id="local-kerlnelcache"></span>Cache du noyau local
  
Sous iOS, il se trouve dans **`/System/Library/Caches/com.apple.kernelcaches/kernelcache`** . Sous macOS, vous pouvez le trouver avec : **`find / -name "kernelcache" 2>/dev/null`** \
Dans mon cas, sous macOS, je l’ai trouvé ici :

- `/System/Volumes/Preboot/1BAEB4B5-180B-4C46-BD53-51152B7D92DA/boot/DAD35E7BC0CDA79634C20BD1BD80678DFB510B2AAD3D25C1228BB34BCD0A711529D3D571C93E29E1D0C1264750FA043F/System/Library/Caches/com.apple.kernelcaches/kernelcache`

Vous trouverez également ici le [**cache du noyau de la version 14 avec symboles**](https://x.com/tihmstar/status/1295814618242318337?lang=en).

#### <span class="translation-source-anchor" id="img4--bvx2-lzfse-compressed"></span>IMG4 / BVX2 (LZFSE) compressé

Le format de fichier IMG4 est un format de conteneur utilisé par Apple sur ses appareils iOS et macOS pour **stocker et vérifier les composants du micrologiciel** (comme le **cache du noyau**). Le format IMG4 comprend un en-tête et plusieurs balises qui encapsulent différents éléments de données, notamment la charge utile proprement dite (comme un noyau ou un chargeur d’amorçage), une signature et un ensemble de propriétés de manifeste. Le format prend en charge la vérification cryptographique, ce qui permet à l’appareil de confirmer l’authenticité et l’intégrité du composant du micrologiciel avant son exécution.

Il se compose généralement des éléments suivants :

- **Charge utile (IM4P)** :
  - Souvent compressée (LZFSE4, LZSS, …)
  - Chiffrée en option
- **Manifeste (IM4M)** :
  - Contient une signature
  - Dictionnaire clé-valeur supplémentaire
- **Informations de restauration (IM4R)** :
  - Également appelé APNonce
  - Empêche la répétition de certaines mises à jour
  - FACULTATIF : généralement absent

Décompresser le cache du noyau :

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

#### <span class="translation-source-anchor" id="disarm-symbols-for-the-kernel"></span>Désassembler les symboles du noyau

**`Disarm`** permet de symboliquer les fonctions du cache du noyau à l’aide de comparateurs. Ces comparateurs sont de simples règles de motifs (lignes de texte) qui indiquent à disarm comment reconnaître et symboliquer automatiquement les fonctions, les arguments et les chaînes de panique/journalisation dans un binaire.

En gros, vous indiquez la chaîne utilisée par une fonction, et disarm la trouvera et la **symboliquera**.

Vous trouverez quelques fichiers `xnu.matchers` dans [https://newosxbook.com/tools/disarm.html](https://newosxbook.com/tools/disarm.html), dans la section **`Matchers`** . Vous pouvez également créer vos propres comparateurs.

```bash
# Go to /tmp/extracted where disarm extracted the filesets
disarm -e filesets kernelcache.release.d23 # Always extract to /tmp/extracted
cd /tmp/extracted
JMATCHERS=xnu.matchers disarm --analyze kernel.rebuilt  # Note that xnu.matchers is actually a file with the matchers
```

### <span class="translation-source-anchor" id="download"></span>Télécharger

Un **IPSW (logiciel pour iPhone/iPad)** est le format de paquet de micrologiciel d’Apple utilisé pour la restauration des appareils, les mises à jour et les ensembles complets de micrologiciels. Il contient notamment le **cache du noyau**.

- [**GitHub de KernelDebugKit**](https://github.com/dortania/KdkSupportPkg/releases)

Dans [https://github.com/dortania/KdkSupportPkg/releases](https://github.com/dortania/KdkSupportPkg/releases), il est possible de trouver tous les kits de débogage du noyau. Vous pouvez le télécharger, le monter, l’ouvrir avec l’outil [Suspicious Package](https://www.mothersruin.com/software/SuspiciousPackage/get.html), accéder au dossier **`.kext`** et l’**extraire**.

Vérifiez la présence de symboles avec :

```bash
nm -a ~/Downloads/Sandbox.kext/Contents/MacOS/Sandbox | wc -l
```

- [**theapplewiki.com**](https://theapplewiki.com/wiki/Firmware/Mac/14.x), [**ipsw.me**](https://ipsw.me/), [**theiphonewiki.com**](https://www.theiphonewiki.com/)

Parfois, Apple publie un **kernelcache** avec des **symboles**. Vous pouvez télécharger certains firmwares contenant des symboles en suivant les liens sur ces pages. Les firmwares contiendront le **kernelcache** , entre autres fichiers.

Pour **extraire** le cache du noyau, vous pouvez procéder ainsi :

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

Une autre option pour **extraire** les fichiers consiste à commencer par remplacer l’extension `.ipsw` par `.zip`, puis à le **décompresser** .

Après avoir extrait le firmware, vous obtiendrez un fichier comme : **`kernelcache.release.iphone14`**. Il est au format **IMG4** ; vous pouvez en extraire les informations utiles avec :

[**pyimg4**](https://github.com/m1stadev/PyIMG4) :

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool) :

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool) :

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

### <span class="translation-source-anchor" id="inspecting-kernelcache"></span>Examiner le kernelcache

Vérifiez si le kernelcache contient des symboles avec

```bash
nm -a kernelcache.release.iphone14.e | wc -l
```

Nous pouvons maintenant **extraire toutes les extensions** ou **celle qui vous intéresse :**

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


## <span class="translation-source-anchor" id="recent-vulnerabilities--exploitation-techniques"></span>Vulnérabilités récentes et techniques d’exploitation

| Année | CVE | Résumé |
|------|-----|---------|
| 2024 | **CVE-2024-44243** | Une faille logique dans **`storagekitd`** permettait à un attaquant *root* d’enregistrer un bundle de système de fichiers malveillant, qui chargeait finalement une **kext non signée**, **contournant la protection de l’intégrité du système (SIP)** et permettant la persistance de rootkits. Corrigée dans macOS 14.2 / 15.2. <sup>[[2]](#references)</sup>  |
| 2021 | **CVE-2021-30892** (*Shrootless*) | Le démon d’installation disposant du droit `com.apple.rootless.install` pouvait être exploité pour exécuter des scripts post-installation arbitraires, désactiver le SIP et charger des kexts arbitraires. <sup>[[3]](#references)</sup> |

**À retenir pour les équipes red team**

1. **Recherchez les démons disposant de droits (`codesign -dvv /path/bin | grep entitlements`) qui interagissent avec Disk Arbitration, Installer ou la gestion des kexts.**  
2. **L’exploitation des contournements du SIP permet presque toujours de charger une kext → exécution de code dans le noyau**.

**Conseils de protection**

*Gardez SIP activé*, surveillez les appels à `kmutil load`/`kmutil create -n aux` provenant de binaires autres qu’Apple et déclenchez une alerte en cas d’écriture dans `/Library/Extensions`. Les événements Endpoint Security `ES_EVENT_TYPE_NOTIFY_KEXTLOAD` offrent une visibilité quasi en temps réel.

## <span class="translation-source-anchor" id="debugging-macos-kernel--kexts"></span>Débogage du noyau et des extensions du noyau sous macOS

Le flux de travail recommandé par Apple consiste à créer un **Kernel Debug Kit (KDK)** correspondant à la version en cours d’exécution, puis à connecter **LLDB** via une session réseau **KDP (Kernel Debugging Protocol)** .

### <span class="translation-source-anchor" id="one-shot-local-debug-of-a-panic"></span>Débogage local ponctuel d’un kernel panic

```bash
# Create a symbolication bundle for the latest panic
sudo kdpwrit dump latest.kcdata
kmutil analyze-panic latest.kcdata -o ~/panic_report.txt
```

### <span class="translation-source-anchor" id="live-remote-debugging-from-another-mac"></span>Débogage distant en direct depuis un autre Mac

1. Téléchargez et installez la version exacte du **KDK** pour la machine cible.
2. Reliez le Mac cible et le Mac hôte à l’aide d’un **câble USB-C ou Thunderbolt**.
3. Sur le **Mac cible** :

```bash
sudo nvram boot-args="debug=0x100 kdp_match_name=macbook-target"
reboot
```

4. Sur le **Mac hôte** :

```bash
lldb
(lldb) kdp-remote "udp://macbook-target"
(lldb) bt  # get backtrace in kernel context
```

### <span class="translation-source-anchor" id="attaching-lldb-to-a-specific-loaded-kext"></span>Connexion de LLDB à une extension du noyau chargée spécifique

```bash
# Identify load address of the kext
ADDR=$(kmutil showloaded --bundle-identifier com.example.driver | awk '{print $4}')

# Attach
sudo lldb -n kernel_task -o "target modules load --file /Library/Extensions/Example.kext/Contents/MacOS/Example --slide $ADDR"
```

> ℹ️  KDP n’expose qu’une interface **en lecture seule** . Pour l’instrumentation dynamique, vous devrez modifier le binaire sur disque, recourir au **hooking de fonctions du noyau** (par exemple `mach_override`) ou migrer le pilote vers un **hyperviseur** afin d’obtenir un accès complet en lecture et en écriture.

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Sécurité de DriverKit pour macOS - Guide de sécurité des plateformes Apple](https://support.apple.com/guide/security/driverkit-security-seca48c92d43/web)
- [2] [Analyse de CVE-2024-44243, un contournement de la protection de l’intégrité du système de macOS via des extensions du noyau - Blog sur la sécurité de Microsoft](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [3] [Microsoft découvre une nouvelle vulnérabilité macOS, Shrootless, qui pourrait contourner la protection de l’intégrité du système - Blog sur la sécurité de Microsoft](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)

{{#include ../../../banners/hacktricks-training.md}}
