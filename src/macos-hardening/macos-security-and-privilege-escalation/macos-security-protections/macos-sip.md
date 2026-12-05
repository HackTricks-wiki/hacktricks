# <span class="translation-source-anchor" id="macos-sip"></span>SIP de macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>**Informations de base**

**La protection de l’intégrité du système (SIP)** dans macOS est un mécanisme conçu pour empêcher même les utilisateurs disposant des privilèges les plus élevés d’apporter des modifications non autorisées aux dossiers système essentiels. Cette fonctionnalité joue un rôle crucial dans le maintien de l’intégrité du système en limitant les actions telles que l’ajout, la modification ou la suppression de fichiers dans les zones protégées. Les principaux dossiers protégés par SIP sont les suivants :

- **/System**
- **/bin**
- **/sbin**
- **/usr**

Les règles qui régissent le comportement de SIP sont définies dans le fichier de configuration situé à l’emplacement **`/System/Library/Sandbox/rootless.conf`**. Dans ce fichier, les chemins préfixés par un astérisque (\*) sont considérés comme des exceptions aux restrictions SIP normalement strictes.

Considérez l’exemple ci-dessous :

```javascript
/usr
* /usr/libexec/cups
* /usr/local
* /usr/share/man
```

Cet extrait indique que, si SIP protège généralement le répertoire **`/usr`** , certaines sous-répertoires (`/usr/libexec/cups`, `/usr/local` et `/usr/share/man`) peuvent être modifiés, comme l’indique l’astérisque (\*) qui précède leurs chemins.

Pour vérifier si un répertoire ou un fichier est protégé par SIP, vous pouvez utiliser la commande **`ls -lOd`** afin de vérifier la présence de l’indicateur **`restricted`** ou **`sunlnk`** . Par exemple :

```bash
ls -lOd /usr/libexec/cups
drwxr-xr-x  11 root  wheel  sunlnk 352 May 13 00:29 /usr/libexec/cups
```

Dans ce cas, l’indicateur **`sunlnk`** signifie que le répertoire `/usr/libexec/cups` lui-même **ne peut pas être supprimé**, bien que les fichiers qu’il contient puissent être créés, modifiés ou supprimés.

En revanche :

```bash
ls -lOd /usr/libexec
drwxr-xr-x  338 root  wheel  restricted 10816 May 13 00:29 /usr/libexec
```

Ici, l’indicateur **`restricted`** indique que le répertoire `/usr/libexec` est protégé par SIP. Dans un répertoire protégé par SIP, les fichiers ne peuvent être ni créés, ni modifiés, ni supprimés.

De plus, si un fichier possède l’**`com.apple.rootless`** attribut étendu **attribut**, ce fichier sera également **protégé par SIP**.

> [!TIP]
> Notez que le hook **Sandbox** **`hook_vnode_check_setextattr`** empêche toute tentative de modification de l’attribut étendu **`com.apple.rootless`.**

**SIP limite également d’autres actions de l’utilisateur root** , telles que :

- Charger des extensions de noyau non fiables
- Obtenir les ports de tâche des processus signés par Apple
- Modifier les variables NVRAM
- Autoriser le débogage du noyau

Les options sont conservées dans la variable nvram sous forme d’indicateur de bits (`csr-active-config` sur Intel ; `lp-sip0` est lu dans l’arbre des périphériques au démarrage sur ARM). Vous trouverez les indicateurs dans le code source XNU, dans `csr.sh` :

<figure><img src="../../../images/image (1192).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="sip-status"></span>État de SIP

Vous pouvez vérifier si SIP est activé sur votre système à l’aide de la commande suivante :

```bash
csrutil status
```

Si vous devez désactiver SIP, vous devez redémarrer votre ordinateur en mode de récupération (en appuyant sur Commande+R au démarrage), puis exécuter la commande suivante :

```bash
csrutil disable
```

Si vous souhaitez conserver SIP activé tout en supprimant les protections contre le débogage, vous pouvez le faire avec :

```bash
csrutil enable --without debug
```

### <span class="translation-source-anchor" id="other-restrictions"></span>Autres restrictions

- **Empêche le chargement des extensions de noyau non signées** (kexts), afin que seules les extensions vérifiées puissent interagir avec le noyau du système.
- **Empêche le débogage** des processus système de macOS, protégeant ainsi les composants essentiels du système contre tout accès et toute modification non autorisés.
- **Empêche les outils** comme dtrace d’inspecter les processus système, protégeant davantage l’intégrité du fonctionnement du système.

[**En savoir plus sur SIP dans cette présentation**](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="sip-related-entitlements"></span>**Autorisations liées à SIP**

- `com.apple.rootless.xpc.bootstrap` : contrôle de launchd
- `com.apple.rootless.install[.heritable]` : accès au système de fichiers
- `com.apple.rootless.kext-management`: `kext_request`
- `com.apple.rootless.datavault.controller` : gestion de UF_DATAVAULT
- `com.apple.rootless.xpc.bootstrap` : capacités de configuration XPC
- `com.apple.rootless.xpc.effective-root` : accès root via XPC de launchd
- `com.apple.rootless.restricted-block-devices` : accès aux périphériques bloc bruts
- `com.apple.rootless.internal.installer-equivalent` : accès sans restriction au système de fichiers
- `com.apple.rootless.restricted-nvram-variables[.heritable]` : accès complet à la NVRAM
- `com.apple.rootless.storage.label` : modification des fichiers restreints par l’attribut étendu com.apple.rootless portant l’étiquette correspondante
- `com.apple.rootless.volume.VM.label` : maintien du swap de la VM sur le volume

## <span class="translation-source-anchor" id="sip-bypasses"></span>Contournements de SIP

Le contournement de SIP permet à un attaquant de :

- **Accéder aux données utilisateur** : lire des données sensibles des utilisateurs, comme les courriels, les messages et l’historique Safari, depuis tous les comptes utilisateur.
- **Contourner TCC** : manipuler directement la base de données TCC (Transparence, consentement et contrôle) pour obtenir un accès non autorisé à la webcam, au microphone et à d’autres ressources.
- **Assurer la persistance** : placer des logiciels malveillants dans des emplacements protégés par SIP, les rendant difficiles à supprimer, même avec des privilèges root. Cela inclut également la possibilité de falsifier l’outil de suppression des logiciels malveillants (MRT).
- **Charger les extensions du noyau** : bien qu’il existe des protections supplémentaires, le contournement de SIP simplifie le chargement des extensions du noyau non signées.

### <span class="translation-source-anchor" id="installer-packages"></span>Paquets d’installation

**Les paquets d’installation signés avec le certificat d’Apple** peuvent contourner ses protections. Cela signifie que même les paquets signés par des développeurs ordinaires seront bloqués s’ils tentent de modifier des répertoires protégés par SIP.

### <span class="translation-source-anchor" id="inexistent-sip-file"></span>Fichier SIP inexistant

Une faille potentielle est qu’un fichier spécifié dans **`rootless.conf` mais qui n’existe pas actuellement** peut être créé. Un logiciel malveillant pourrait exploiter cette possibilité pour **assurer sa persistance** sur le système. Par exemple, un programme malveillant pourrait créer un fichier .plist dans `/System/Library/LaunchDaemons` s’il est répertorié dans `rootless.conf` mais n’existe pas.

### com.apple.rootless.install.heritable

> [!CAUTION]
> Le droit **`com.apple.rootless.install.heritable`** permet de contourner SIP

#### [CVE-2019-8561](https://objective-see.org/blog/blog_0x42.html) <a href="#cve" id="cve"></a>

On a découvert qu’il était possible de **remplacer le paquet d’installation après la vérification de sa signature de code par le système** , puis que le système installe le paquet malveillant à la place de l’original. Comme ces actions étaient effectuées par **`system_installd`**, cela permettait de contourner SIP.<sup>[[2]](#references)</sup>

#### [CVE-2020–9854](https://objective-see.org/blog/blog_0x4D.html) <a href="#cve-unauthd-chain" id="cve-unauthd-chain"></a>

Lorsqu’un paquet était installé depuis une image montée ou un disque externe, l’**installateur** **exécutait** le binaire depuis **ce système de fichiers** (plutôt que depuis un emplacement protégé par SIP), ce qui amenait **`system_installd`** à exécuter un binaire arbitraire.<sup>[[3]](#references)</sup>

#### CVE-2021-30892 - Shrootless

[**Les chercheurs de cet article de blog**](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/) ont découvert une vulnérabilité dans le mécanisme de protection de l’intégrité du système (SIP) de macOS, baptisée « Shrootless ». Cette vulnérabilité concerne le daemon **`system_installd`** , qui dispose d’un droit, **`com.apple.rootless.install.heritable`**, permettant à tous ses processus enfants de contourner les restrictions du système de fichiers imposées par SIP.<sup>[[4]](#references)</sup>

Le daemon **`system_installd`** installe les paquets signés par **Apple**.

Les chercheurs ont découvert que, lors de l’installation d’un paquet signé par Apple (fichier .pkg), **`system_installd`** **exécute** tous les scripts **post-installation** inclus dans le paquet. Ces scripts sont exécutés par le shell par défaut, **`zsh`**, qui **exécute** automatiquement les commandes du fichier **`/etc/zshenv`** , s’il existe, même en mode non interactif. Les attaquants pourraient exploiter ce comportement : en créant un fichier `/etc/zshenv` malveillant et en attendant que **`system_installd` invoque `zsh`**, ils pourraient effectuer des opérations arbitraires sur l’appareil.<sup>[[4]](#references)</sup>

En outre, on a découvert que **`/etc/zshenv` pouvait servir de technique d’attaque générale**, et pas seulement au contournement de SIP. Chaque profil utilisateur possède un fichier `~/.zshenv`, qui fonctionne de la même manière que `/etc/zshenv`, mais ne nécessite pas de droits root. Ce fichier pourrait servir de mécanisme de persistance, déclenché chaque fois que `zsh` démarre, ou de mécanisme d’élévation de privilèges. Si un utilisateur administrateur élève ses privilèges au niveau root avec `sudo -s` ou `sudo <command>`, le fichier `~/.zshenv` serait déclenché, ce qui permettrait effectivement d’obtenir les privilèges root.<sup>[[4]](#references)</sup>

#### [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)

Dans [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/), on a découvert que le même processus **`system_installd`** pouvait toujours être exploité, car il plaçait le **script post-installation dans un dossier au nom aléatoire protégé par SIP, à l'intérieur de `/tmp`**. Le problème, c'est que **`/tmp` lui-même n'est pas protégé par SIP** ; il était donc possible d'y **monter** une **image virtuelle**. L'**installateur** y plaçait alors le **script post-installation**, puis **démontait** l'image virtuelle, **recréait** tous les **dossiers** et **ajoutait** le script de **post-installation** contenant la **charge utile** à exécuter.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="fsck_cs-utility"></span>[utilitaire fsck_cs](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)

Une vulnérabilité a été identifiée : **`fsck_cs`** pouvait être amené à corrompre un fichier essentiel, car il pouvait suivre des **liens symboliques**. Plus précisément, les attaquants ont créé un lien de _`/dev/diskX`_ vers le fichier `/System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist`. L'exécution de **`fsck_cs`** sur _`/dev/diskX`_ a entraîné la corruption de `Info.plist`. L'intégrité de ce fichier est essentielle pour SIP (System Integrity Protection) du système d'exploitation, qui contrôle le chargement des extensions du noyau. Une fois le fichier corrompu, SIP ne peut plus gérer correctement les exclusions du noyau.<sup>[[6]](#references)</sup>

Les commandes permettant d'exploiter cette vulnérabilité sont les suivantes :

```bash
ln -s /System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist /dev/diskX
fsck_cs /dev/diskX 1>&-
touch /Library/Extensions/
reboot
```

L'exploitation de cette vulnérabilité a de graves conséquences. Le fichier `Info.plist`, qui sert normalement à gérer les autorisations des extensions du noyau, devient inopérant. Il devient notamment impossible de mettre sur liste noire certaines extensions, comme `AppleHWAccess.kext`. Par conséquent, le mécanisme de contrôle de SIP étant hors service, cette extension peut être chargée et accorder un accès non autorisé en lecture et en écriture à la mémoire vive du système.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="mount-over-sip-protected-folders"></span>[Monter sur des dossiers protégés par SIP](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)

Il était possible de monter un nouveau système de fichiers sur des **dossiers protégés par SIP afin de contourner la protection**.<sup>[[1]](#references)</sup>

```bash
mkdir evil
# Add contento to the folder
hdiutil create -srcfolder evil evil.dmg
hdiutil attach -mountpoint /System/Library/Snadbox/ evil.dmg
```

#### <span class="translation-source-anchor" id="upgrader-bypass-2016"></span>[Contournement de la mise à niveau (2016)](https://objective-see.org/blog/blog_0x14.html)

Le système est configuré pour démarrer depuis une image disque d'installation intégrée à `Install macOS Sierra.app` afin de mettre à niveau le système d'exploitation, à l'aide de l'utilitaire `bless`. La commande utilisée est la suivante :<sup>[[7]](#references)</sup>

```bash
/usr/sbin/bless -setBoot -folder /Volumes/Macintosh HD/macOS Install Data -bootefi /Volumes/Macintosh HD/macOS Install Data/boot.efi -options config="\macOS Install Data\com.apple.Boot" -label macOS Installer
```

La sécurité de ce processus peut être compromise si un attaquant modifie l'image de mise à niveau (`InstallESD.dmg`) avant le démarrage. La méthode consiste à remplacer un chargeur dynamique (dyld) par une version malveillante (`libBaseIA.dylib`). Ce remplacement entraîne l'exécution du code de l'attaquant au lancement du programme d'installation.<sup>[[7]](#references)</sup>

Le code de l’attaquant prend le contrôle pendant le processus de mise à niveau, en exploitant la confiance du système envers le programme d’installation. L’attaque consiste à modifier l’image `InstallESD.dmg` par swizzling de méthodes, en ciblant particulièrement la méthode `extractBootBits`. Cela permet d’injecter du code malveillant avant l’utilisation de l’image disque.<sup>[[7]](#references)</sup>

De plus, dans `InstallESD.dmg` se trouve un fichier `BaseSystem.dmg`, qui sert de système de fichiers racine au code de mise à niveau. L’injection d’une bibliothèque dynamique dans ce fichier permet au code malveillant de s’exécuter au sein d’un processus capable de modifier des fichiers au niveau du système d’exploitation, ce qui augmente considérablement le risque de compromission du système.<sup>[[7]](#references)</sup>

#### [systemmigrationd (2023)](https://www.youtube.com/watch?v=zxZesAN-TEk)

Dans cette présentation de [**DEF CON 31**](https://www.youtube.com/watch?v=zxZesAN-TEk), on montre comment **`systemmigrationd`** (qui peut contourner SIP) exécute un script **bash** et un script **perl** , qui peuvent être exploités au moyen des variables d’environnement **`BASH_ENV`** et **`PERL5OPT`**.<sup>[[8]](#references)</sup>

#### CVE-2023-42860 <a href="#cve-a-detailed-look" id="cve-a-detailed-look"></a>

Comme [**expliqué dans cet article de blog**](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts), un script `postinstall` des paquets `InstallAssistant.pkg` autorisés exécutait :<sup>[[9]](#references)</sup>

```bash
/usr/bin/chflags -h norestricted "${SHARED_SUPPORT_PATH}/SharedSupport.dmg"
```

et il était possible de créer un lien symbolique dans `${SHARED_SUPPORT_PATH}/SharedSupport.dmg`, permettant à un utilisateur de **débrider n’importe quel fichier en contournant la protection SIP**.<sup>[[9]](#references)</sup>

### **com.apple.rootless.install**

> [!CAUTION]
> Le droit **`com.apple.rootless.install`** permet de contourner SIP

Le droit `com.apple.rootless.install` est connu pour permettre de contourner la protection de l’intégrité du système (SIP) sous macOS. Il a notamment été mentionné en lien avec [**CVE-2022-26712**](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/).<sup>[[10]](#references)</sup>

Dans ce cas précis, le service XPC du système situé à `/System/Library/PrivateFrameworks/ShoveService.framework/Versions/A/XPCServices/SystemShoveService.xpc` possède ce droit. Cela permet au processus associé de contourner les restrictions de SIP. De plus, ce service expose notamment une méthode qui permet de déplacer des fichiers sans appliquer aucune mesure de sécurité.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="sealed-system-snapshots"></span>Instantanés système scellés

Les instantanés système scellés sont une fonctionnalité introduite par Apple dans **macOS Big Sur (macOS 11)** , dans le cadre de son mécanisme de **protection de l’intégrité du système (SIP)** , afin d’ajouter une couche de sécurité et de stabilité au système. Il s’agit essentiellement de versions en lecture seule du volume système.

Voici un aperçu plus détaillé :

1. **Système immuable** : les instantanés système scellés rendent le volume système de macOS « immuable », c’est-à-dire qu’il ne peut pas être modifié. Cela empêche toute modification non autorisée ou accidentelle du système susceptible de compromettre sa sécurité ou sa stabilité.
2. **Mises à jour logicielles du système** : lorsque vous installez des mises à jour ou des mises à niveau de macOS, celui-ci crée un nouvel instantané système. Le volume de démarrage de macOS utilise ensuite **APFS (Apple File System)** pour basculer vers ce nouvel instantané. Le processus complet d’application des mises à jour est ainsi plus sûr et plus fiable, car le système peut toujours revenir à l’instantané précédent en cas de problème pendant la mise à jour.
3. **Séparation des données** : parallèlement au concept de séparation des volumes de données et du système introduit dans macOS Catalina, la fonctionnalité d’instantané scellé du système garantit que toutes vos données et tous vos réglages sont stockés sur un volume « **Data** » distinct. Cette séparation rend vos données indépendantes du système, ce qui simplifie le processus de mise à jour du système et renforce sa sécurité.

N’oubliez pas que macOS gère automatiquement ces instantanés et qu’ils n’occupent pas d’espace supplémentaire sur votre disque, grâce aux capacités de partage de l’espace d’APFS. Il est également important de noter que ces instantanés sont différents des **instantanés Time Machine**, qui sont des sauvegardes du système entier accessibles à l’utilisateur.

### <span class="translation-source-anchor" id="check-snapshots"></span>Vérifier les instantanés

La commande **`diskutil apfs list`** répertorie les **détails des volumes APFS** et leur disposition :

<pre><code>+-- Container disk3 966B902E-EDBA-4775-B743-CF97A0556A13
|   ====================================================
|   APFS Container Reference:     disk3
|   Size (Capacity Ceiling):      494384795648 B (494.4 GB)
|   Capacity In Use By Volumes:   219214536704 B (219.2 GB) (44.3% used)
|   Capacity Not Allocated:       275170258944 B (275.2 GB) (55.7% free)
|   |
|   +-< Physical Store disk0s2 86D4B7EC-6FA5-4042-93A7-D3766A222EBE
|   |   -----------------------------------------------------------
|   |   APFS Physical Store Disk:   disk0s2
|   |   Size:                       494384795648 B (494.4 GB)
|   |
|   +-> Volume disk3s1 7A27E734-880F-4D91-A703-FB55861D49B7
|   |   ---------------------------------------------------
<strong>|   |   APFS Volume Disk (Role):   disk3s1 (System)
</strong>|   |   Name:                      Macintosh HD (Case-insensitive)
<strong>|   |   Mount Point:               /System/Volumes/Update/mnt1
</strong>|   |   Capacity Consumed:         12819210240 B (12.8 GB)
|   |   Sealed:                    Broken
|   |   FileVault:                 Yes (Unlocked)
|   |   Encrypted:                 No
|   |   |
|   |   Snapshot:                  FAA23E0C-791C-43FF-B0E7-0E1C0810AC61
|   |   Snapshot Disk:             disk3s1s1
<strong>|   |   Snapshot Mount Point:      /
</strong><strong>|   |   Snapshot Sealed:           Yes
</strong>[...]
+-> Volume disk3s5 281959B7-07A1-4940-BDDF-6419360F3327
    |   ---------------------------------------------------
    |   APFS Volume Disk (Role):   disk3s5 (Data)
    |   Name:                      Macintosh HD - Data (Case-insensitive)
<strong>    |   Mount Point:               /System/Volumes/Data
</strong><strong>    |   Capacity Consumed:         412071784448 B (412.1 GB)
</strong>    |   Sealed:                    No
    |   FileVault:                 Yes (Unlocked)
</code></pre>

Dans le résultat précédent, on peut voir que les **emplacements accessibles à l’utilisateur** sont montés sous `/System/Volumes/Data`.

De plus, l’**instantané du volume système de macOS** est monté dans `/` et il est **scellé** (signé cryptographiquement par le système d’exploitation). Ainsi, si SIP est contourné et que cet instantané est modifié, le **système d’exploitation ne démarrera plus**.

Il est également possible de **vérifier que le scellement est activé** en exécutant :

```bash
csrutil authenticated-root status
Authenticated Root status: enabled
```

De plus, le disque de l’instantané est également monté en **lecture seule** :

```bash
mount
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
```

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [SyScan360 - Stefan Esser - OS X El Capitan s’attaque à l’S\HIP](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)
- [2] [CVE-2019-8561 - Blog Objective-See](https://objective-see.org/blog/blog_0x42.html)
- [3] [CVE-2020–9854 : « Unauthd » (trois) bogues logiques ftw! - Blog Objective-See](https://objective-see.org/blog/blog_0x4D.html)
- [4] [Microsoft découvre une nouvelle vulnérabilité de macOS, Shrootless, qui pourrait contourner la protection de l’intégrité du système](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [5] [Analyse technique : CVE-2022-22583 - Perception Point](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)
- [6] [La sécurité « rootless » d’Apple, censée être infranchissable, mise à mal par un code tenant dans un tweet - The Register](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)
- [7] [\[0day\] Contourner la protection de l’intégrité du système d’Apple - Blog Objective-See](https://objective-see.org/blog/blog_0x14.html)
- [8] [DEF CON 31 - Avoir la migraine - Contournement unique de SIP sur macOS - Or, Pearse, Bohra](https://www.youtube.com/watch?v=zxZesAN-TEk)
- [9] [Apple corrige des vulnérabilités dans les scripts d’installation - Blog Kandji](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts)
- [10] [CVE-2022-26712 : la preuve de concept du contournement de SIP tient même dans un tweet](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/)

{{#include ../../../banners/hacktricks-training.md}}
