# <span class="translation-source-anchor" id="uefi-ifr-and-nvram-security-setting-patching"></span>Correction des paramètres de sécurité UEFI IFR et NVRAM

{{#include ../../banners/hacktricks-training.md}}

Un mot de passe de configuration protège l’interface utilisateur du micrologiciel, mais n’authentifie pas nécessairement les octets de configuration stockés dans la mémoire flash SPI. Avec un accès physique en écriture, un évaluateur peut faire correspondre un paramètre UEFI masqué ou verrouillé, depuis sa **représentation interne des formulaires (IFR) de l’infrastructure d’interface humaine (HII)** jusqu’à la variable NVRAM correspondante, modifier cette valeur hors ligne, puis réécrire la mémoire flash. Sur un système Dell concerné, cela a modifié l’état de l’IOMMU avant le démarrage alors que l’interface graphique de configuration indiquait toujours que la protection DMA était activée.<sup>[[3]](#references)</sup>

> [!CAUTION]
> Les écritures dans le micrologiciel peuvent rendre la cible définitivement inutilisable. Travaillez sur un appareil de test autorisé et récupérable ; conservez l’image d’origine et obtenez au moins trois lectures indépendantes dont les empreintes cryptographiques correspondent avant toute modification.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="acquire-the-firmware-image"></span>Acquérir l’image du micrologiciel

Ne lisez que la région BIOS lorsque le descripteur flash Intel autorise l’accès depuis l’hôte, ou utilisez un programmateur externe à la tension appropriée avec une pince pour circuit en place. Un programmateur externe est généralement nécessaire pour restaurer une machine qui ne démarre plus.<sup>[[3]](#references)[[9]](#references)</sup>

```bash
flashrom -p internal -r dump.bin --ifd -i bios
sha256sum dump*.bin
```

Ne partez pas du principe qu’une capsule de mise à jour du fabricant équivaut au contenu de la puce : elle peut omettre la NVRAM, contenir des données encapsulées ou être chiffrée. [UEFITool](https://github.com/LongSoft/UEFITool) peut analyser une image UEFI brute pour en extraire les volumes, fichiers et sections du micrologiciel.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="map-an-ifr-question-to-nvram"></span>Faire correspondre une question IFR à la NVRAM

[IFRExtractor-RS](https://github.com/LongSoft/IFRExtractor-RS) convertit les paquets de formulaires HII en texte et révèle les paramètres que l’interface graphique du fabricant masque, renomme ou supprime. Sa sortie peut identifier la question, le magasin de variables, le décalage en octets, la largeur de stockage, les valeurs valides et les conditions de visibilité.<sup>[[8]](#references)</sup>

1. Ouvrez le vidage dans UEFITool, recherchez le fichier du micrologiciel nommé `Setup`, développez-le jusqu’à la section d’image PE32 et choisissez **Extraire le corps**.
2. Exécutez IFRExtractor-RS sur le corps EFI/PE32 extrait, puis recherchez dans le texte généré des paramètres tels que `DMA`, `IOMMU`, `VT-d`, `Secure Boot` ou le libellé affiché par le fabricant.
3. Notez `VarStoreId`, `VarOffset`, `Size`, les options valides et l’identifiant de la question. Ne déduisez pas la signification des valeurs à partir de `Flags` seulement.
4. Trouvez la déclaration `VarStore`/`VarStoreEfi` correspondante et faites correspondre l’identifiant numérique du magasin au **nom et au GUID** de sa variable.
5. Recherchez ce GUID dans UEFITool jusqu’à trouver l’objet NVRAM correspondant. Ouvrez **Vue hexadécimale du corps** et accédez à `VarOffset` par rapport au corps de la variable, et non à l’image flash entière.<sup>[[3]](#references)</sup>

```bash
./ifrextractor Section_PE32_image_Setup_body.efi
rg -i 'dma|iommu|vt-d|secure boot' *.ifr.txt
```

Par exemple, dans une image Dell, la question concernée était décrite comme `Control Iommu Pre-boot Behavior`, avec `VarStoreId: 0x1`, `VarOffset: 0x975` et un champ de 8 bits. Le magasin `0x1` correspondait à la variable `Setup` et au GUID `EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9` ; des vidages comparatifs ont établi que `01` signifiait activé et `00` désactivé sur ce micrologiciel.<sup>[[3]](#references)</sup>

> [!WARNING]
> Les GUID, les décalages, les dispositions des structures, les instances de variables dupliquées et les encodages de valeurs peuvent varier selon les modèles et les versions du micrologiciel. Ne réutilisez jamais le décalage de l’exemple comme valeur universelle pour les systèmes Dell.

## <span class="translation-source-anchor" id="validate-with-differential-dumps"></span>Valider au moyen de vidages comparatifs

Lorsque l’interface de configuration est disponible sur une unité de test équivalente, créez un vidage avec l’option activée et un autre avec l’option désactivée. Comparez le corps de la variable identifié à partir de l’IFR et confirmez que seul le champ attendu change. Cela permet de déterminer l’encodage réel et de distinguer une variable active des copies obsolètes, par défaut ou de récupération. Modifiez une copie de l’image d’origine vérifiée, rouvrez-la dans UEFITool et confirmez que la modification se situe hors des plages de code authentifiées ou mesurées avant de réécrire la mémoire flash.<sup>[[3]](#references)[[4]](#references)</sup>

Une modification ciblée peut avoir moins d’effets secondaires que l’effacement d’un mot de passe de micrologiciel, qui peut rétablir l’état usine, nécessiter la ressaisie de données propres à l’appareil ou modifier les mesures PCR du TPM. Cependant, une modification hors ligne ciblée peut aussi créer une dangereuse **divergence entre l’état affiché et l’état effectif** : l’interface utilisateur et les outils de gestion peuvent afficher l’ancienne valeur, alors que le micrologiciel précoce utilise l’octet modifié. La modification présentée n’a pas déclenché de récupération BitLocker et a résisté à une mise à jour du BIOS du fabricant, car celle-ci a préservé l’état NVRAM modifié.<sup>[[3]](#references)</sup>

Le [correcteur UEFI Dell](https://github.com/craigsblackie/Dell_UEFI_Patcher) de l’auteur illustre un outil de correction propre à un modèle, qui détecte les plages Intel Boot Guard Initial Boot Block et refuse les écritures ordinaires à l’intérieur de celles-ci. Utilisez son mode d’analyse avant `--apply`, examinez chaque correspondance candidate et considérez ses valeurs par défaut comme des exemples plutôt que comme des décalages universels.<sup>[[4]](#references)</sup>

```bash
python3 dell_bios_patcher.py bios_dump.bin
python3 dell_bios_patcher.py bios_dump.bin patched.bin --apply
```

## <span class="translation-source-anchor" id="automate-the-mapping-with-nvramap"></span>Automatiser le mappage avec NVRAMap

[NVRAMap](https://github.com/PN-Tester/NVRAMap) automatise l’extraction IFR, associe le `VarStoreId` d’une question au GUID/nom NVRAM, affiche les valeurs actuelles des options et peut modifier le champ sélectionné. L’outil peut utiliser un vidage complet du micrologiciel ou des blocs EFI et NVRAM extraits séparément.<sup>[[5]](#references)</sup>

```bash
# EFI question -> backing NVRAM value
python3 NVRAMap.py -mode 1 -firmware dump.bin -terms DMA,IOMMU --dump-ifr ifr.txt

# Interactive editor after reviewing the mapping
python3 NVRAMap.py -mode 1 -firmware dump.bin -terms DMA,IOMMU --modify
```

L’automatisation ne dispense pas d’avoir des vidages concordants, du matériel de récupération, de vérifier l’intégrité des régions ni de valider le résultat après le flashage.

## <span class="translation-source-anchor" id="chaining-a-pre-boot-iommu-downgrade-into-windows-dma-access"></span>Enchaîner une rétrogradation de l’IOMMU au pré-démarrage et l’accès DMA sous Windows

Si la valeur modifiée autorise le DMA PCIe avant ExitBootServices, [DMAReaper](https://github.com/PN-Tester/DMAReaper) peut parcourir la chaîne depuis la table système EFI jusqu’aux tables racines ACPI, localiser la table `DMAR` et la remplacer avant que Windows ne l’analyse. En l’absence de données DMAR utilisables, Windows peut ne pas parvenir à initialiser la protection DMA du noyau reposant sur l’IOMMU. DMAReaper ne désactive **pas** VBS/HVCI à lui seul.<sup>[[1]](#references)</sup>

Dans la chaîne présentée, la cible a ensuite démarré en mode sans échec afin de supprimer la barrière VBS restante, puis [PCILeech](https://github.com/ufrisk/pcileech) a modifié la mémoire physique à l’aide d’une signature Sticky Keys :<sup>[[2]](#references)[[3]](#references)</sup>

```bash
sudo ./pcileech patch -sig stickykeys_cmd_win
```

Après une modification réussie et compatible avec la version, l’activation de Sticky Keys depuis l’écran de connexion Windows a lancé une invite de commandes en tant que `NT AUTHORITY\SYSTEM`. Les signatures et les plages mémoire accessibles dépendent de la cible, de la version et du matériel ; une correspondance signalée ne prouve pas que toutes les versions de Windows sont vulnérables.<sup>[[2]](#references)[[3]](#references)</sup>

Ne considérez pas le menu du micrologiciel comme une validation. Vérifiez **Informations système (`msinfo32.exe`) → Protection DMA du noyau**, vérifiez séparément VBS, contrôlez si le système d’exploitation a reçu une table DMAR valide et testez l’accessibilité réelle par DMA. Windows ne signale la protection DMA du noyau que si la plateforme et le micrologiciel prennent en charge la configuration IOMMU requise.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [DMAReaper - Désactiver la protection DMA du noyau en remplaçant la table DMAR au pré-démarrage](https://github.com/PN-Tester/DMAReaper)
- [2] [PCILeech - Logiciel d’attaque par accès direct à la mémoire](https://github.com/ufrisk/pcileech)
- [3] [MDSec - Désactivation des fonctions de sécurité dans un BIOS verrouillé](https://mdsec.co.uk/2026/03/disabling-security-features-in-a-locked-bios)
- [4] [Correcteur UEFI Dell - Modification NVRAM tenant compte de l’IBB](https://github.com/craigsblackie/Dell_UEFI_Patcher)
- [5] [NVRAMap - Associer les paramètres EFI aux valeurs NVRAM](https://github.com/PN-Tester/NVRAMap)
- [6] [Microsoft Learn - Protection DMA du noyau](https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt)
- [7] [UEFITool - Visualiseur et analyseur d’images de micrologiciel UEFI](https://github.com/LongSoft/UEFITool)
- [8] [IFRExtractor-RS - Extraire l’IFR UEFI en texte lisible par un humain](https://github.com/LongSoft/IFRExtractor-RS)
- [9] [manuel de flashrom - programmateurs et opérations de lecture/écriture](https://flashrom.org/classic_cli_manpage.html)

{{#include ../../banners/hacktricks-training.md}}
