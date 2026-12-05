# <span class="translation-source-anchor" id="partitionsfile-systemscarving"></span>Partitions/Systèmes de fichiers/Carving

{{#include ../../../banners/hacktricks-training.md}}

## Partitions

Un disque peut contenir plusieurs **partitions** : des plages logiques de blocs, et non des espaces de stockage physiquement distincts. Le début et la longueur des partitions sont mesurés en **secteurs logiques** ; ne supposez pas que chaque image utilise des secteurs de 512 octets, car il existe aussi des secteurs logiques de 4096 octets.<sup>[[4]](#references)</sup>

### MBR (Master Boot Record)

Le MBR occupe le premier secteur logique (LBA 0) ; ses quatre entrées de partition de 16 octets commencent à l’octet 446. La zone précédente contient le code d’amorçage et peut inclure une signature de disque.<sup>[[4]](#references)</sup>\
Il permet jusqu’à **4 partitions** (au plus **une seule** peut être active/**amorçable**). Toutefois, si vous avez besoin de davantage de partitions, vous pouvez utiliser des **partitions étendues**. Les **deux derniers octets** du MBR de 512 octets constituent la signature d’amorçage **0x55 0xAA**. Une seule partition peut être marquée comme active.\
Avec des secteurs logiques de 512 octets, les champs de secteur de 32 bits du MBR limitent l’adressage à environ **2 Tio** (2,2 To).<sup>[[4]](#references)</sup>

![Partitions - MBR (Master Boot Record) : le MBR permet une capacité maximale de 2,2 To](<../../../images/image (350).png>)

![Partitions - MBR (Master Boot Record) : le MBR permet une capacité maximale de 2,2 To](<../../../images/image (304).png>)

Aux **octets 440 à 443** du MBR, vous pouvez trouver la **signature de disque Windows** (si Windows est utilisé). La lettre de lecteur logique du disque dur dépend de la signature de disque Windows. La modification de cette signature pourrait empêcher Windows de démarrer (outil : [**Active Disk Editor**](https://www.disk-editor.org/index.html)).

![Partitions - MBR (Master Boot Record) : aux octets 440 à 443 du MBR, vous pouvez trouver la signature de disque Windows (si Windows est utilisé). La lettre de lecteur logique du disque dur...](<../../../images/image (310).png>)

**Formater**

| Décalage      | Longueur     | Élément                |
| ----------- | ---------- | ------------------- |
| 0 (0x00)    | 446(0x1BE) | Code d’amorçage           |
| 446 (0x1BE) | 16 (0x10)  | Première partition     |
| 462 (0x1CE) | 16 (0x10)  | Deuxième partition    |
| 478 (0x1DE) | 16 (0x10)  | Troisième partition     |
| 494 (0x1EE) | 16 (0x10)  | Quatrième partition    |
| 510 (0x1FE) | 2 (0x2)    | Signature 0x55 0xAA |

**Format de l'enregistrement de partition**

| Décalage    | Longueur   | Élément                                                   |
| --------- | -------- | ------------------------------------------------------ |
| 0 (0x00)  | 1 (0x01) | Indicateur actif (0x80 = amorçable)                          |
| 1 (0x01)  | 1 (0x01) | Tête de départ                                             |
| 2 (0x02)  | 1 (0x01) | Secteur de début (bits 0-5) ; bits de poids fort du cylindre (6-7) |
| 3 (0x03)  | 1 (0x01) | 8 bits de poids faible du cylindre de début                           |
| 4 (0x04)  | 1 (0x01) | Code de type de partition (0x83 = Linux)                     |
| 5 (0x05)  | 1 (0x01) | Tête de fin                                               |
| 6 (0x06)  | 1 (0x01) | Secteur de fin (bits 0-5) ; bits de poids fort du cylindre (6-7)   |
| 7 (0x07)  | 1 (0x01) | 8 bits de poids faible du cylindre de fin                             |
| 8 (0x08)  | 4 (0x04) | Secteurs précédant la partition (little endian)            |
| 12 (0x0C) | 4 (0x04) | Secteurs de la partition                                   |

Pour inspecter une partition dans une image MBR de disque entier, commencez par obtenir son LBA de départ et la taille de secteur logique. `mount` attend un **décalage en octets**, et non un LBA ; l’exemple ci-dessous n’est valable que pour une image avec des secteurs de 512 octets dont la partition commence au LBA 63. Pour les images non fiables ou les systèmes de fichiers journalisés, utilisez plutôt la procédure isolée en lecture seule décrite dans [Acquisition et montage d’images](../image-acquisition-and-mount.md).<sup>[[5]](#references)[[11]](#references)</sup>

![Partitions - MBR (Master Boot Record) : pour monter un MBR sous Linux, vous devez d’abord obtenir le décalage de départ (vous pouvez utiliser fdisk et la commande p)](<../../../images/image (413) (3) (3) (3) (2) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1).png>)

```bash
mmls -b 512 /path/to/image.dd  # Confirm the start LBA from this image
sudo mount -o ro,loop,offset=$((63 * 512)),noatime /path/to/image.dd /media/part/
```

**Adressage par blocs logiques (LBA)**

**L’adressage par blocs logiques** (**LBA**) est un schéma courant utilisé pour **indiquer l’emplacement des blocs** de données stockées sur des périphériques de stockage informatique, généralement des systèmes de stockage secondaire tels que les disques durs. Le LBA est un schéma d’adressage linéaire particulièrement simple : **les blocs sont repérés par un indice entier**, le premier bloc étant le LBA 0, le deuxième le LBA 1, et ainsi de suite.

### <span class="translation-source-anchor" id="gpt-guid-partition-table"></span>GPT (table de partition GUID)

La table de partition GUID (GPT) stocke un GUID unique pour chaque partition et utilise des métadonnées principales et de sauvegarde. Sa disposition diffère de celle du MBR comme suit :<sup>[[4]](#references)</sup>

- **Emplacement et taille** : le LBA 0 contient un **MBR protecteur**. L’en-tête GPT principal se trouve au LBA 1 ; le tableau des entrées de partition vient ensuite, tandis qu’un tableau de sauvegarde et son en-tête se trouvent à la fin du disque. GPT utilise des champs LBA de 64 bits, tandis que les entrées de partition MBR utilisent des champs LBA de 32 bits.
- **Limites de partition** : un tableau d’entrées courant de 16 Kio contient **128 entrées de 128 octets**, mais le nombre d’entrées est indiqué dans l’en-tête plutôt que fixé par GPT. La taille adressable dépend également de la taille des secteurs logiques (environ **9,4 Zio** avec des secteurs de 512 octets).<sup>[[4]](#references)</sup>
- **Noms des partitions** : permet de nommer les partitions avec jusqu’à 36 caractères Unicode.

**Résilience et récupération des données** :

- **Redondance** : contrairement au MBR, GPT ne limite pas les données de partitionnement et de démarrage à un seul emplacement. Ces données sont répliquées sur le disque, ce qui améliore leur intégrité et leur résilience.
- **Contrôle de redondance cyclique (CRC)** : l’en-tête et le tableau des entrées de partition possèdent chacun un CRC32. Un CRC détecte les incohérences ; il ne surveille pas le disque en continu et ne le répare pas lui-même. Si la copie principale est invalide, validez la sauvegarde au dernier LBA avant toute récupération sur une copie de travail.<sup>[[4]](#references)</sup>

**MBR protecteur (LBA 0)** :

- GPT assure la rétrocompatibilité grâce à un MBR protecteur. Cette fonctionnalité réside dans l’espace MBR hérité, mais elle est conçue pour empêcher les anciens utilitaires fondés sur le MBR d’écraser par erreur les disques GPT, préservant ainsi l’intégrité des données sur les disques au format GPT.

![Disposition d’un disque GPT avec un MBR protecteur, la table de partition principale et la table de sauvegarde à la fin du disque](<../../../images/image (1062).png>)

Kbolino / Scorpiuss · [Wikimedia Commons](https://commons.wikimedia.org/wiki/File:GUID_Partition_Table_Scheme.svg) · [CC BY-SA 2.5](https://creativecommons.org/licenses/by-sa/2.5/) · PNG, 240 × 330.

**MBR hybride (LBA 0 + GPT)**

[De Wikipédia](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

Dans les systèmes d’exploitation qui prennent en charge le **démarrage fondé sur GPT via les services du BIOS** , plutôt que ceux de l’EFI, le premier secteur peut également servir à stocker le premier étage du code du **chargeur d’amorçage** , mais il doit être **modifié** pour reconnaître les **partitions** **GPT**. Le chargeur d’amorçage du MBR ne doit pas supposer que la taille des secteurs est de 512 octets.

**En-tête de la table de partition (LBA 1)**

[De Wikipédia](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

L’en-tête de la table de partitions définit les blocs utilisables sur le disque. Il définit également le nombre et la taille des entrées de partition qui composent la table de partitions (décalages 80 et 84 dans la table).

| Décalage    | Longueur   | Contenu                                                                                                                                                                     |
| --------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0 (0x00)  | 8 octets  | Signature (« EFI PART », 45h 46h 49h 20h 50h 41h 52h 54h ou 0x5452415020494645ULL[ ](https://en.wikipedia.org/wiki/GUID_Partition_Table#cite_note-8)sur les machines little-endian) |
| 8 (0x08)  | 4 octets  | Révision 1.0 (00h 00h 01h 00h) pour UEFI 2.8                                                                                                                                  |
| 12 (0x0C) | 4 octets  | Taille de l’en-tête en little-endian (en octets, généralement 5Ch 00h 00h 00h ou 92 octets)                                                                                                 |
| 16 (0x10) | 4 octets  | [CRC32](https://en.wikipedia.org/wiki/CRC32) de l’en-tête (du décalage +0 jusqu’à la taille de l’en-tête), en little-endian, avec ce champ mis à zéro lors du calcul                             |
| 20 (0x14) | 4 octets  | Réservé ; doit être égal à zéro                                                                                                                                                       |
| 24 (0x18) | 8 octets  | LBA actuel (emplacement de cette copie de l’en-tête)                                                                                                                                   |
| 32 (0x20) | 8 octets  | LBA de sauvegarde (emplacement de l’autre copie de l’en-tête)                                                                                                                               |
| 40 (0x28) | 8 octets  | Premier LBA utilisable pour les partitions (dernier LBA de la table de partitions principale + 1)                                                                                                       |
| 48 (0x30) | 8 octets  | Dernier LBA utilisable (premier LBA de la table de partitions secondaire − 1)                                                                                                                    |
| 56 (0x38) | 16 octets | GUID du disque en ordre mixte des octets                                                                                                                                                    |
| 72 (0x48) | 8 octets  | LBA de début d’un tableau d’entrées de partition (toujours 2 dans la copie principale)                                                                                                     |
| 80 (0x50) | 4 octets  | Nombre d’entrées de partition dans le tableau                                                                                                                                         |
| 84 (0x54) | 4 octets  | Taille d’une entrée de partition (généralement 80h ou 128)                                                                                                                        |
| 88 (0x58) | 4 octets  | CRC32 du tableau d’entrées de partition en ordre little-endian                                                                                                                            |
| 92 (0x5C) | \*       | Réservé ; doit être rempli de zéros pour le reste du bloc (420 octets pour une taille de secteur de 512 octets, mais peut être plus important avec des secteurs de plus grande taille)                                      |

**Entrées de partition (LBA 2–33)**

| Format d’entrée de partition GUID |          |                                                                                                               |
| --------------------------- | -------- | ------------------------------------------------------------------------------------------------------------- |
| Décalage                      | Longueur   | Contenu                                                                                                      |
| 0 (0x00)                    | 16 octets | [GUID du type de partition](https://en.wikipedia.org/wiki/GUID_Partition_Table#Partition_type_GUIDs) (boutisme mixte) |
| 16 (0x10)                   | 16 octets | GUID de partition unique (boutisme mixte)                                                                          |
| 32 (0x20)                   | 8 octets  | Premier LBA ([petit-boutiste](https://en.wikipedia.org/wiki/Little_endian))                                      |
| 40 (0x28)                   | 8 octets  | Dernier LBA (inclus, généralement impair)                                                                             |
| 48 (0x30)                   | 8 octets  | Indicateurs d’attributs (p. ex., le bit 60 indique une partition en lecture seule)                                                               |
| 56 (0x38)                   | 72 octets | Nom de la partition (36 unités de code [UTF-16](https://en.wikipedia.org/wiki/UTF-16)LE)                               |

**Types de partition**

![MBR (Master Boot Record) - GPT (GUID Partition Table) : 56 (0x38) | 72 octets | Nom de partition (36 unités de code UTF-16LE)](<../../../images/image (83).png>)

Plus de types de partitions dans [https://en.wikipedia.org/wiki/GUID_Partition_Table](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="inspecting"></span>Inspection

Après avoir monté l’image forensique avec [**ArsenalImageMounter**](https://arsenalrecon.com/downloads/), vous pouvez inspecter le premier secteur à l’aide de l’outil Windows [**Active Disk Editor**](https://www.disk-editor.org/index.html). Dans l’image suivante, un **MBR** a été détecté sur le **secteur 0** et interprété :

![GPT (GUID Partition Table) - Inspection : après avoir monté l’image forensique avec ArsenalImageMounter, vous pouvez inspecter le premier secteur à l’aide de l’outil Windows Active Disk Editor. Dans le...](<../../../images/image (354).png>)

Pour GPT, recherchez la signature _EFI PART_ dans l’en-tête principal à **LBA 1** ; LBA 0 contient toujours le MBR protecteur.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="finding-data-outside-listed-partitions"></span>Recherche de données en dehors des partitions répertoriées

Une entrée de partition supprimée ou un espace délibérément inutilisé peut laisser un système de fichiers en dehors de la carte de partitions actuelle. Sur une **copie de travail brute vérifiée**, répertoriez les plages non allouées, puis testez un LBA de début candidat comme système de fichiers. `mmls` et `fsstat` utilisent des **décalages en secteurs** ; indiquez la taille réelle du secteur logique pour les deux. Ne confondez pas les secteurs de métadonnées GPT avec un volume caché.<sup>[[5]](#references)[[6]](#references)</sup>

```bash
mmls -b 512 -A disk.img                # Unallocated ranges: Start and Length
fsstat -b 512 -o 2048 disk.img       # Replace 2048 with a candidate Start LBA
```

Si `fsstat` ne peut pas identifier de système de fichiers au début de l’espace libre, utilisez TestDisk **Analyse → Quick Search**, puis **Deeper Search** si nécessaire. Appuyez sur `P` sur une partition candidate pour inspecter les fichiers ; ne sélectionnez pas **Write** sur les preuves. Sur les images GPT, `sgdisk --verify disk.img` vérifie les CRC et la concordance entre les en-têtes principal et de sauvegarde, mais un en-tête de sauvegarde peut être obsolète après un repartitionnement, il faut donc confirmer les limites candidates à l’aide des structures du système de fichiers avant la récupération.<sup>[[9]](#references)[[10]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="file-systems"></span>Systèmes de fichiers

### <span class="translation-source-anchor" id="windows-file-systems-list"></span>Liste des systèmes de fichiers Windows

- **FAT12/16** : MSDOS, WIN95/98/NT/200
- **FAT32** : 95/2000/XP/2003/VISTA/7/8/10
- **ExFAT** : 2008/2012/2016/VISTA/7/8/10
- **NTFS** : XP/2003/2008/2012/VISTA/7/8/10
- **ReFS** : 2012/2016

### FAT

Le système de fichiers **FAT (File Allocation Table, table d’allocation des fichiers)** est conçu autour de son composant central, la table d’allocation des fichiers, située au début du volume. Un volume comporte généralement **deux copies de la FAT**, bien que le BPB en autorise une seule. FAT12/16 placent le répertoire racine dans une région fixe ; FAT32 stocke son répertoire racine dans la zone de données, au cluster indiqué par `BPB_RootClus`.<sup>[[7]](#references)</sup>

L’unité d’allocation est un **cluster** : `BPB_BytsPerSec × BPB_SecPerClus`, et ne correspond pas nécessairement à 512 octets. Le type de FAT est déterminé par le nombre de clusters de données, et non par une chaîne de version dans le secteur de démarrage. Les limites du nombre de clusters sont les suivantes :<sup>[[7]](#references)</sup>

- **FAT12** : moins de 4 085 clusters de données.
- **FAT16** : de 4 085 à 65 524 clusters de données.
- **FAT32** : au moins 65 525 clusters de données ; seuls 28 bits de chaque entrée FAT de 32 bits sont utilisés pour le numéro de cluster.

Le champ de taille de fichier de 32 bits limite la taille d’un fichier ordinaire à **2³²−1 octets** (un peu moins de 4 Gio).<sup>[[7]](#references)</sup>

Les principaux composants du répertoire racine, en particulier pour FAT12 et FAT16, comprennent :

- **Nom du fichier/dossier** (jusqu’à 8 caractères)
- **Attributs**
- **Dates de création, de modification et de dernier accès**
- **Adresse de la table FAT** (indiquant le cluster de départ du fichier)
- **Taille du fichier**

### EXT

**Ext2** est le système de fichiers le plus courant pour les partitions **sans journalisation** (**les partitions qui changent peu**), comme la partition de démarrage. **Ext3/4** prennent en charge la **journalisation** et sont généralement utilisés pour les **autres partitions**.

## <span class="translation-source-anchor" id="metadata"></span>**Métadonnées**

Certains fichiers contiennent des métadonnées. Ces informations portent sur le contenu du fichier et peuvent parfois intéresser un analyste. Selon le type de fichier, elles peuvent contenir des renseignements tels que :

- Titre
- Version de MS Office utilisée
- Auteur
- Dates de création et de dernière modification
- Modèle de l’appareil photo
- Coordonnées GPS
- Informations sur l’image

Vous pouvez utiliser des outils comme [**exiftool**](https://exiftool.org) et [**Metadiver**](https://www.easymetadata.com/metadiver-2/) pour obtenir les métadonnées d’un fichier.

## <span class="translation-source-anchor" id="deleted-files-recovery"></span>**Récupération des fichiers supprimés**

### <span class="translation-source-anchor" id="logged-deleted-files"></span>Fichiers supprimés enregistrés

Comme on l’a vu précédemment, le fichier reste enregistré à plusieurs endroits même après avoir été « supprimé ». En effet, la suppression d’un fichier dans un système de fichiers consiste généralement à le marquer comme supprimé, sans toucher aux données. Il est alors possible d’inspecter les registres des fichiers (comme la MFT) et de retrouver les fichiers supprimés.<sup>[[2]](#references)</sup>

De plus, le système d’exploitation enregistre généralement beaucoup d’informations sur les modifications apportées au système de fichiers et les sauvegardes. Il est donc possible d’essayer de les utiliser pour récupérer le fichier ou autant d’informations que possible.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="file-carving"></span>**Récupération par carving**

Le **carving de fichiers** est une technique qui vise à **retrouver des fichiers dans un bloc de données**. Les outils de ce type fonctionnent principalement de trois façons : **en se basant sur les en-têtes et pieds de fichier**, sur les **structures** des types de fichiers ou sur le **contenu** lui-même.

Le carving simple fondé sur les en-têtes et pieds de fichier suppose que les blocs sont contigus et peut ne renvoyer qu’un fragment si un fichier est fragmenté. Ce n’est pas une limite absolue : PhotoRec propose l’option **Paranoid → bruteforce** , très gourmande en processeur, pour certains fichiers JPEG fragmentés, tandis que la réassemblage des fragments tenant compte du format permet de récupérer d’autres types pris en charge. Consultez les [outils de carving et de récupération de fichiers](file-data-carving-recovery-tools.md#scalpel3-fragmented-carving) pour découvrir une méthode actuelle de réassemblage des fragments.<sup>[[8]](#references)</sup>

Il existe plusieurs outils de carving de fichiers auxquels vous pouvez indiquer les types de fichiers à rechercher.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="data-stream-carving"></span>Carving de **flux de données**

Le carving de flux de données est similaire au carving de fichiers, mais **au lieu de rechercher des fichiers complets, il recherche des fragments d’information intéressants** .\
Par exemple, au lieu de rechercher un fichier complet contenant des URL enregistrées, cette technique recherche des URL.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="secure-deletion"></span>Suppression sécurisée

Il existe évidemment des moyens de **supprimer « de manière sécurisée » des fichiers ainsi que certaines traces de leur présence**. Par exemple, il est possible de **remplacer le contenu** d’un fichier plusieurs fois par des données sans valeur, puis de **supprimer** les **journaux** du fichier dans **$MFT** et **$LOGFILE** , et de **supprimer les clichés instantanés de volume**.<sup>[[3]](#references)</sup>\
Vous remarquerez peut-être que même après cette opération, **d’autres traces de l’existence du fichier peuvent subsister**. C’est effectivement le cas, et les retrouver fait partie du travail des spécialistes en criminalistique numérique.



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Table de partition GUID — Wikipédia](https://en.wikipedia.org/wiki/GUID_Partition_Table)
- [2] [Comment analyser les entrées de répertoire NTFS $I30 pour trouver des preuves de fichiers supprimés](https://www.osforensics.com/faqs-and-tutorials/how-to-scan-ntfs-i30-entries-deleted-files.html)
- [3] [Service de clichés instantanés de volumes (VSS)](https://docs.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [4] [Spécification UEFI : disposition des disques GPT](https://uefi.org/specs/UEFI/2.9_A/05_GUID_Partition_Table_Format.html)
- [5] [Manuel mmls de The Sleuth Kit](https://sleuthkit.org/sleuthkit/man/mmls.html)
- [6] [Manuel fsstat de The Sleuth Kit](https://www.sleuthkit.org/sleuthkit/man/fsstat.html)
- [7] [Spécification FAT de Microsoft](https://academy.cba.mit.edu/classes/networking_communications/SD/FAT.pdf)
- [8] [Options de récupération de PhotoRec](https://www.cgsecurity.org/testdisk_doc/photorec.html)
- [9] [Récupération de partitions supprimées avec TestDisk](https://www.cgsecurity.org/testdisk_doc/partition_recovery.html)
- [10] [Manuel de sgdisk](https://manpages.debian.org/trixie/gdisk/sgdisk.8.en.html)
- [11] [Manuel de mount(8)](https://man7.org/linux/man-pages/man8/mount.8.html)
{{#include ../../../banners/hacktricks-training.md}}
