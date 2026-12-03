# <span class="translation-source-anchor" id="archive-extraction-path-traversal-zip-slip"></span>Traversée de chemin lors de l’extraction d’archives (« Zip-Slip »)

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Présentation

De nombreux formats d’archives (ZIP, RAR, TAR, 7-ZIP, etc.) permettent à chaque entrée de contenir son propre **chemin interne**. Lorsqu’un utilitaire d’extraction fait aveuglément confiance à ce chemin, un nom de fichier spécialement conçu contenant `..` ou un **chemin absolu** (par exemple `C:\Windows\System32\`) est écrit en dehors du répertoire choisi par l’utilisateur.  
Cette catégorie de vulnérabilité est largement connue sous le nom de *Zip-Slip* ou de **traversée de chemin lors de l’extraction d’archives**.<sup>[[6]](#references)</sup>

Les conséquences vont de l’écrasement de fichiers arbitraires à l’exécution directe de **code à distance (RCE)** , en déposant une charge utile dans un emplacement à **exécution automatique** , comme le dossier *Démarrage* de Windows.

## <span class="translation-source-anchor" id="root-cause"></span>Cause première

1. L’attaquant crée une archive dont un ou plusieurs en-têtes de fichiers contiennent :
   * Des séquences de traversée relative (`..\..\..\Users\\victim\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\payload.exe`)
   * Des chemins absolus (`C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\\payload.exe`)
   * Ou des **liens symboliques** spécialement conçus qui pointent en dehors du répertoire cible (cas fréquent avec ZIP/TAR sous *nix*). 
2. La victime extrait l’archive avec un outil vulnérable qui fait confiance au chemin intégré (ou suit les liens symboliques) au lieu de l’assainir ou de forcer l’extraction dans le répertoire choisi.
3. Le fichier est écrit à l’emplacement contrôlé par l’attaquant, puis exécuté ou chargé la prochaine fois que le système ou l’utilisateur accède à cet emplacement.

### <span class="translation-source-anchor" id="net-pathcombine--ziparchive-traversal"></span>Traversée avec .NET `Path.Combine` et `ZipArchive`

Une erreur courante en .NET consiste à combiner la destination prévue avec `ZipArchiveEntry.FullName`, contrôlé par l’**utilisateur** , puis à extraire sans normaliser le chemin :<sup>[[4]](#references)[[8]](#references)</sup>

```csharp
using (var zip = ZipFile.OpenRead(zipPath))
{
    foreach (var entry in zip.Entries)
    {
        var dest = Path.Combine(@"C:\samples\queue\", entry.FullName); // drops base if FullName is absolute
        entry.ExtractToFile(dest);
    }
}
```

- Si `entry.FullName` commence par `..\\`, il permet une traversée ; s’il s’agit d’un **chemin absolu** , le composant de gauche est entièrement ignoré, ce qui permet une **écriture de fichier arbitraire** avec l’identité du processus d’extraction.
- Archive de démonstration permettant d’écrire dans un répertoire voisin `app` surveillé par un scanner planifié :

```python
import zipfile
with zipfile.ZipFile("slip.zip", "w") as z:
    z.writestr("../app/0xdf.txt", "ABCD")
```

Déposer ce ZIP dans la boîte de réception surveillée crée le fichier `C:\samples\app\0xdf.txt`, démontrant une traversée hors de `C:\samples\queue\` et permettant des attaques ultérieures (par exemple, le détournement de DLL).

### <span class="translation-source-anchor" id="user-controlled-extraction-root"></span>Racine d’extraction contrôlée par l’utilisateur

Vérifiez également le **répertoire transmis à l’extracteur**, et pas seulement les noms des membres de l’archive. Une application peut déterminer ce répertoire à partir d’un titre, d’un nom de projet ou d’un autre champ de requête. Une valeur telle que `../../../../app/module` peut déplacer la racine d’extraction hors de la zone de téléversement avant même que l’extracteur ne traite le moindre membre. Dans ce cas, même une archive ne contenant que le nom de base sûr `api.py` peut écraser du code de l’application.<sup>[[14]](#references)[[15]](#references)</sup>

```python
# Vulnerable pattern: the ZIP entries themselves need no ../ components.
extract_root = os.path.join(site_root, "public", "files", user_title)
archive.extractall(extract_root)
```

Il s’agit d’une limite de confinement distincte du Zip-Slip classique. Validez à la fois la racine d’extraction résolue et le chemin résolu de chaque membre. Pour vérifier la racine, vous pouvez utiliser les composants du chemin plutôt qu’un préfixe de chaîne :<sup>[[14]](#references)</sup>

```python
base = Path(site_root, "public", "files").resolve()
dest = (base / user_title).resolve()
if not dest.is_relative_to(base):
    raise ValueError("extraction root escapes its base")
```

Pour effectuer un test sans risque, téléversez une archive valide contenant un fichier canari et placez des séquences de traversée dans chaque champ susceptible de définir son répertoire d’extraction. Surveillez à la fois le répertoire prévu et un chemin externe jetable. Si la destination peut atteindre un module importé, son écrasement peut entraîner l’exécution de code lors du rechargement des workers ; une erreur HTTP 500 ou une réinitialisation de la connexion pendant ce rechargement ne prouve pas que l’écriture a échoué.<sup>[[14]](#references)[[15]](#references)</sup> Consultez également la [méthodologie générale de test du téléversement de fichiers](../pentesting-web/file-upload/).

## <span class="translation-source-anchor" id="advanced-archive-breakout-primitives"></span>Techniques avancées pour sortir du répertoire d’extraction

Considérez l’extraction comme une séquence de modifications du système de fichiers, et non comme une série de vérifications indépendantes des noms de fichiers. Une entrée sûre au moment de l’analyse peut devenir dangereuse après la création ou le remplacement d’un lien par un membre précédent ; le même problème se pose lorsqu’un extracteur met en cache un répertoire comme étant sûr, puis en modifie le type.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="link-pivots-and-entry-collisions"></span>Détournements par liens et collisions d’entrées

* **Écriture à travers un lien symbolique** : créez `pivot -> /tmp`, puis extrayez un membre ordinaire sous le nom `pivot/PWNED.txt`. Si l’extracteur suit le premier membre lors de l’écriture du second, l’écriture sort du répertoire sans que le second nom contienne `..`.
* **Collision entre cache de répertoire et TOCTOU** : ajoutez le répertoire `d/sub/`, remplacez `d/sub` par un lien symbolique vers `/tmp`, puis ajoutez `d/sub/PWNED.txt`. Cette technique vise les extracteurs qui ne valident ou ne mettent en cache le répertoire qu’une fois et ne le revérifient pas avant l’écriture finale.
* **Lecture ou écrasement par lien physique** : TAR et RAR peuvent représenter des liens physiques. Un lien physique vers un fichier hôte existant peut en révéler le contenu si un composant ultérieur sert le nom extrait ; une entrée ordinaire en collision peut, au contraire, écraser l’inode lié. Cette technique est limitée par les règles relatives au même système de fichiers et aux autorisations du système d’exploitation pour les liens physiques.
* **Détournement par lien préexistant ou entre archives** : recommencez avec une destination non vide. Une archive peut créer un lien et une extraction ultérieure peut écrire à travers celui-ci, même si chaque archive passe une vérification sans état du nom dans l’en-tête.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="filesystem-equivalence-collisions"></span>Collisions liées aux équivalences du système de fichiers

Comparez les noms selon la sémantique du système de fichiers qui les recevra. Parmi les cas différentiels utiles à tester : `LINK` et `link` sur les systèmes de fichiers insensibles à la casse, les graphies Unicode NFC et NFD, les noms équivalents en matière de compatibilité, comme `ﬁle` et `file`, les membres en double qui transforment un chemin de répertoire en lien symbolique, et les barres obliques inverses interprétées comme séparateurs uniquement sous Windows. Testez également les noms contenant des flux de données alternatifs (ADS) sur NTFS. Ces cas peuvent amener le validateur à distinguer deux chemins alors que le système de fichiers n’en résout qu’un.<sup>[[5]](#references)[[11]](#references)</sup>

Un corpus compact devrait donc tester des combinaisons ordonnées de **répertoire → lien symbolique → élément enfant**, **lien symbolique → fichier ordinaire en collision**, **lien physique → fichier ordinaire en collision**, des mélanges de `/` et `\`, des noms absolus ou ancrés à la racine, ainsi que des enveloppes compressées telles que `.tar.gz`. Exécutez ces tests uniquement dans une machine virtuelle ou un conteneur jetable, et surveillez à la fois la destination et le chemin canari externe prévu.<sup>[[11]](#references)</sup>

Les ambiguïtés structurelles propres au format ZIP peuvent amener une analyse préliminaire et l’extracteur réel à observer des noms d’entrées ou des arborescences différents. Consultez [Confusion entre l’en-tête local et l’annuaire central](../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/zips-tricks.md#local-header-vs-central-directory-parser-confusion) plutôt que de vous fier à la sortie d’une seule bibliothèque ZIP.

## <span class="translation-source-anchor" id="real-world-example--winrar--712-cve-2025-8088"></span>Exemple concret – WinRAR ≤ 7.12 (CVE-2025-8088)

WinRAR pour Windows et ses composants RAR/UnRAR pour Windows ne validaient pas les noms de fichiers lors de l’extraction. La faille exploitait les flux de données alternatifs (ADS) NTFS pour contourner le chemin d’extraction sélectionné et écrire des fichiers à des emplacements non prévus.<sup>[[5]](#references)</sup>
Une archive RAR malveillante contenant une entrée telle que :

```text
..\..\..\Users\victim\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\payload.lnk
```

se retrouverait **à l’extérieur** du répertoire de sortie sélectionné et dans le dossier *Démarrage* de l’utilisateur. ESET a observé des fichiers LNK malveillants y être décompressés, puis exécutés à l’ouverture de session, assurant ainsi la persistance et une voie vers l’exécution de code à distance (RCE).<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="crafting-a-poc-archive-linuxmac"></span>Créer une archive de preuve de concept (Linux/Mac)

Comme CVE-2025-8088 utilise un chemin de traversée dans un nom ADS, servez-vous d’un générateur spécialement conçu pour créer le RAR, puis testez l’extraction uniquement dans un laboratoire isolé avec une version vulnérable de WinRAR.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="observed-exploitation-in-the-wild"></span>Exploitation observée dans la nature

ESET a signalé des campagnes d’hameçonnage ciblé de RomCom (Storm-0978/UNC2596) qui joignaient des archives RAR exploitant CVE-2025-8088 pour déployer des portes dérobées personnalisées et faciliter des opérations de rançongiciel.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="newer-cases-20242026"></span>Cas récents (2024–2026)

### <span class="translation-source-anchor" id="7-zip-zip-symlink-traversal--rce-cve-2025-11001--zdi-25-949"></span>Traversée de lien symbolique dans un ZIP 7-Zip → RCE (CVE-2025-11001 / ZDI-25-949)
* **Bogue** : les entrées ZIP qui sont des **liens symboliques** étaient suivies lors de l’extraction, ce qui permettait aux attaquants de sortir du répertoire de destination et d’écraser des chemins arbitraires. La seule interaction de l’utilisateur consiste à *ouvrir ou extraire* l’archive.<sup>[[1]](#references)</sup>
* **Versions concernées** : versions de 7-Zip antérieures à **25.00**. Le défaut de traitement des liens symboliques a été corrigé dans la version **25.00** (juillet 2025) et les versions ultérieures.<sup>[[1]](#references)[[10]](#references)</sup>
* **Scénario d’impact** : écraser `Start Menu/Programs/Startup` ou des emplacements de lancement de services → le code s’exécute à la prochaine ouverture de session ou au prochain redémarrage du service.
* **Exemple simple pour tester le traitement des liens symboliques (Linux)** :
  ```bash
  mkdir -p /tmp/archive-slip-test /tmp/archive-slip-outside
  ln -s /tmp/archive-slip-outside /tmp/archive-slip-test/evil
  cd /tmp/archive-slip-test
  zip -y exploit.zip evil   # -y preserves symlinks
  7z x exploit.zip -o/tmp/archive-slip-target
  ```
  Cette archive contient une entrée de lien symbolique pointant hors du répertoire d’extraction ; utilisez une cible jetable et vérifiez que l’extracteur ne la suit pas. Un test d’écriture à travers le lien nécessite également une entrée de fichier ordinaire située sous le lien symbolique.

### <span class="translation-source-anchor" id="go-mholtarchiver-unarchive-symlink-collision-cve-2025-3445"></span>Collision de lien symbolique dans `Unarchive()` de Go mholt/archiver (CVE-2025-3445)
* **Bogue** : `archiver.Unarchive()` peut extraire un lien symbolique ZIP, puis le suivre lorsqu’un membre ordinaire ultérieur porte le même nom, transformant une écriture apparemment confinée au répertoire en une écriture hors de celui-ci.<sup>[[2]](#references)</sup>
* **Versions concernées** : `github.com/mholt/archiver` ≤ 3.5.1 (projet désormais obsolète).<sup>[[2]](#references)</sup>
* **Correctif** : passez à `mholt/archives` ≥ 0.1.0, ou rejetez les liens et résolvez à nouveau chaque destination juste avant de l’ouvrir.<sup>[[2]](#references)</sup>
* **Générateur minimal de collision** (puis appelez `archiver.Unarchive("exploit.zip", "/tmp/safe")`) :<sup>[[2]](#references)</sup>
  ```python
  import zipfile

  with zipfile.ZipFile("exploit.zip", "w") as z:
      link = zipfile.ZipInfo("./x")
      link.create_system = 3
      link.external_attr = 0o120777 << 16
      z.writestr(link, "../../../tmp/PWNED")
      z.writestr("./x", b"owned\n")
  ```

### <span class="translation-source-anchor" id="cpython-filtered-tar-extraction-bypass-cve-2026-11940"></span>Contournement du filtrage de l’extraction TAR de CPython (CVE-2026-11940)

Même `tarfile.extractall(filter="data")` et `filter="tar"` ont été contournés par des attaques exploitant l’ordre des liens. Dans ce cas, un lien physique faisait référence à un lien symbolique archivé à un chemin plus profond ; l’extraction de secours validait le lien symbolique relatif à cet emplacement profond, mais le recréait à l’emplacement moins profond du lien physique, où la même cible relative permettait de sortir du répertoire. Il s’agit d’un test général utile : faites en sorte que la validation et la matérialisation ne s’accordent pas sur le répertoire de base ou le type final du membre.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="node-tar-hardlink-target-escape-through-a-symlink-chain-ghsa-83g3-92jg-28cx"></span>Évasion via une chaîne de liens symboliques de la cible d’un lien physique dans Node `tar` (GHSA-83g3-92jg-28cx)

La méthode `tar.extract()` du paquet Node.js `tar` acceptait un lien physique dont la cible semblait contenue dans le chemin, mais qui aboutissait hors de la racine d’extraction en passant par deux liens symboliques antérieurs. L’attaque fonctionne avec les options d’extraction par défaut : les vérifications du répertoire parent de destination couvraient le nom du lien physique situé dans la racine, tandis que la cible du lien physique était transmise au système de fichiers sans que la chaîne complète soit résolue pour vérifier qu’elle restait dans cette racine. `tar` ≤ 7.5.7 est concerné ; la version 7.5.8 corrige le problème.<sup>[[13]](#references)</sup>

Le dispositif de test important est la **relation ordonnée** entre les membres, et non ces noms littéraux :<sup>[[13]](#references)</sup>

```text
a/b/c/up     -> ../..                          (symlink)
a/b/escape   -> c/up/../..                     (symlink)
exfil        => a/b/escape/<path-from-parent>  (hardlink)
```

Si l’extraction réussit, `exfil` reste visiblement dans l’arborescence de sortie, mais partage un inode avec le fichier extérieur choisi ; sa lecture divulgue ce fichier et son écriture modifie l’original. Ce contournement montre pourquoi vérifier uniquement le chemin d’accès final, supprimer les préfixes absolus ou bloquer `..` dans l’en-tête du lien dur ne suffit pas : validez les cibles des liens après avoir appliqué l’état du système de fichiers créé par toutes les extractions précédentes.<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="detection-tips"></span>Conseils de détection

* **Inspection statique** – Répertoriez les noms des membres et les cibles des liens. Signalez `../`, `..\\`, les chemins absolus ou enracinés, les liens symboliques, les liens durs, les fichiers spéciaux, les noms en double, les changements de type et les collisions dues à des équivalences de casse ou d’Unicode. Conservez l’ordre des entrées pendant l’examen, car l’exploitation peut dépendre de membres antérieurs.<sup>[[11]](#references)</sup>

  ```bash
  bsdtar -tvf suspect.tar       # ordered TAR members, types and link targets
  7z l -slt suspect.7z          # technical metadata, one field per line
  zipinfo -v suspect.zip        # ZIP central-directory metadata and offsets
  ```

* **Canonicalisation** – Vérifiez que le parent résolu et le nom de base final restent sous la destination résolue (comparez les composants du chemin, et non un préfixe de chaîne brut). Effectuez une nouvelle vérification après chaque membre précédent ; un test ponctuel de `realpath(join(dest, name))` est vulnérable au remplacement de liens et peut échouer si le fichier de destination n’a pas encore été créé.<sup>[[3]](#references)[[11]](#references)</sup>
* **Extraction en bac à sable** – Décompressez dans un nouveau répertoire jetable à l’aide d’un outil d’extraction qui vérifie les chemins et les liens symboliques (par exemple, les contrôles de sécurité activés par défaut dans bsdtar ou 7-Zip ≥ 25.00), puis vérifiez que l’arborescence obtenue ne contient aucun lien vers l’extérieur. L’isolation doit empêcher une évasion déjà déclenchée d’atteindre les chemins de l’hôte.<sup>[[1]](#references)[[9]](#references)</sup>
* **Les lectures ultérieures comptent** – Un lien symbolique ou dur subsistant peut permettre de lire arbitrairement des fichiers lorsqu’un outil d’aperçu, un CDN, un navigateur de fichiers ou un pipeline de paquets ouvre ou sert ultérieurement le nom extrait, même si l’extraction elle-même n’a créé aucun fichier à l’extérieur.<sup>[[11]](#references)</sup>
* **Surveillance des points de terminaison** – Déclenchez une alerte en cas d’écriture de nouveaux exécutables dans les emplacements `Startup`/`Run`/`cron` peu après l’ouverture d’une archive par WinRAR/7-Zip/etc.

## <span class="translation-source-anchor" id="mitigation--hardening"></span>Atténuation et renforcement de la sécurité

1. **Mettez à jour l’outil d’extraction** – WinRAR 7.13+, 7-Zip 25.00+ et Node `tar` 7.5.8+ incluent des correctifs pour les problèmes cités de chemins, de liens symboliques et de cibles de liens.<sup>[[1]](#references)[[5]](#references)[[13]](#references)</sup>
2. Extrayez les archives avec « **Ne pas extraire les chemins** » / « **Ignorer les chemins** » lorsque c’est possible. Pour les entrées non fiables, rejetez les liens symboliques, les liens durs, les périphériques et les tubes FIFO, sauf si l’application en a explicitement besoin.<sup>[[9]](#references)[[11]](#references)</sup>
3. Extrayez dans un **nouveau répertoire vide**. Ne fusionnez pas des membres non fiables dans une arborescence contenant des chemins que l’attaquant peut remplacer, et ne réutilisez pas un répertoire créé par une archive antérieure.<sup>[[11]](#references)</sup>
4. Sous Unix, réduisez les privilèges et isolez la destination dans un **espace de noms chroot/montage** ; sous Windows, utilisez **AppContainer** ou un bac à sable. Une analyse effectuée uniquement après l’extraction ne suffit pas, car une écriture échappant au répertoire se produit avant l’analyse.<sup>[[11]](#references)</sup>
5. Dans le code personnalisé, appliquez les règles de séparateur, de casse et d’Unicode du système d’exploitation cible, et validez à la fois le membre et la cible du lien. Résolvez et ouvrez la destination sans suivre les liens ; ne dissociez pas une vérification de confinement d’une opération ultérieure de création ou de remplacement. Le validateur doit utiliser exactement la même base et la même sémantique d’émulation des liens que le processus d’écriture.<sup>[[11]](#references)[[12]](#references)</sup>

## <span class="translation-source-anchor" id="additional-affected--historical-cases"></span>Autres cas concernés et cas historiques

* 2018 – Avis massif de Snyk sur *Zip-Slip* , concernant de nombreuses bibliothèques Java/Go/JS.<sup>[[6]](#references)</sup>
* 2025 – Traversée de répertoires lors de l’extraction TAR des slugs de HashiCorp `go-slug` (CVE-2025-0377 ; corrigée dans la version v0.16.3).<sup>[[7]](#references)</sup>
* Toute logique d’extraction personnalisée qui valide les chaînes d’en-tête, mais pas les cibles des liens ni le chemin final du système de fichiers utilisé pour chaque écriture.<sup>[[11]](#references)[[12]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Trend Micro ZDI-25-949 – Traversée d’archive ZIP par lien symbolique dans 7-Zip (CVE-2025-11001)](https://www.zerodayinitiative.com/advisories/ZDI-25-949/)
- [2] [Recherche JFrog – Zip-Slip dans mholt/archiver (CVE-2025-3445)](https://research.jfrog.com/vulnerabilities/archiver-zip-slip/)
- [3] [Meziantou – Prévenir Zip Slip dans .NET](https://www.meziantou.net/prevent-zip-slip-in-dotnet.htm)
- [4] [0xdf – Chaîne ZipSlip → détournement de DLL dans HTB Bruno](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [5] [Recherche ESET – Mettez à jour les outils WinRAR dès maintenant : RomCom et d’autres exploitent une vulnérabilité zero-day (CVE-2025-8088)](https://www.welivesecurity.com/en/eset-research/update-winrar-tools-now-romcom-and-others-exploiting-zero-day-vulnerability/)
- [6] [Snyk – Divulgation publique d’une vulnérabilité critique d’écrasement arbitraire de fichiers : Zip Slip](https://snyk.io/blog/zip-slip-vulnerability/)
- [7] [HashiCorp – HCSEC-2025-01 : go-slug vulnérable à une attaque Zip Slip (CVE-2025-0377)](https://discuss.hashicorp.com/t/hcsec-2025-01-hashicorp-go-slug-vulnerable-to-zip-slip-attack/72719)
- [8] [Microsoft Learn – Méthode Path.Combine](https://learn.microsoft.com/en-us/dotnet/api/system.io.path.combine?view=net-7.0)
- [9] [libarchive – Options d’extraction sécurisée de bsdtar](https://github.com/libarchive/libarchive/blob/master/tar/bsdtar.c)
- [10] [NHS England Digital – Exploit de preuve de concept signalé pour CVE-2025-11001 dans 7-Zip](https://digital.nhs.uk/cyber-alerts/2025/cc-4719)
- [11] [Joshua Rogers – S’amuser à pirater avec les Zip-Slip, les tar-slip, les liens symboliques et physiques, les collisions et plus encore](https://joshua.hu/tarslip-zipslip-symlink-hardlink-generator)
- [12] [Annonce de sécurité Python – Contournement du filtre d’extraction tarfile CVE-2026-11940](https://mail.python.org/archives/list/security-announce@python.org/thread/LD6QIISNQFQYOIEPJNEUIPV7S3V76FZH/)
- [13] [Avis de sécurité GitHub – Échappement de la cible d’un lien physique dans node-tar via une chaîne de liens symboliques](https://github.com/isaacs/node-tar/security/advisories/GHSA-83g3-92jg-28cx)
- [14] [PoC CVE de Rhino Security Labs – Répertoire racine d’extraction SCORM contrôlé par l’utilisateur](https://raw.githubusercontent.com/RhinoSecurityLabs/CVEs/master/CVE-2026-39405/README.md)
- [15] [Rhino Security Labs – Multiples vulnérabilités dans Frappe LMS menant à une exécution de code à distance](https://rhinosecuritylabs.com/research/multiple-vulnerabilities-in-frappe-lms-leading-to-remote-code-execution/)
{{#include ../banners/hacktricks-training.md}}
