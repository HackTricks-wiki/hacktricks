# SPI

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informations de base

SPI (Serial Peripheral Interface, interface périphérique série) est un bus série synchrone couramment utilisé pour les communications à courte distance entre circuits intégrés. Un contrôleur fournit l’horloge et sélectionne un périphérique, tel qu’une EEPROM, un capteur ou un dispositif de contrôle, au moyen d’un signal de sélection de puce.<sup>[[1]](#references)</sup>

Plusieurs périphériques peuvent partager les lignes d’horloge et de données, généralement avec une ligne de sélection de puce distincte pour chacun. Le contrôleur orchestre les transferts ; les périphériques ne communiquent généralement pas directement entre eux sur le bus SPI. La polarité et la temporisation du signal de sélection de puce dépendent du périphérique ; une sélection active à l’état bas est courante, mais pas universelle. SPI ne définit ni la découverte, ni l’adressage, ni les commandes, ni une longueur maximale unique de transfert ; consultez donc toujours la fiche technique du périphérique cible.<sup>[[1]](#references)</sup>

MOSI/COPI transporte les données du contrôleur vers le périphérique, et MISO/CIPO celles du périphérique vers le contrôleur. Les deux directions peuvent transmettre des bits simultanément. Le périphérique, et non SPI, définit le lien entre une commande, une adresse, les cycles fictifs et les données renvoyées ; cela dépend de la polarité et de la phase de l’horloge (modes 0 à 3). Ne partez pas du principe que la sortie commence exactement une horloge après la fin de l’entrée.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dumping-firmware-from-eeproms"></span>Extraction du micrologiciel des EEPROM

L’extraction du micrologiciel peut être utile pour l’analyser et y trouver des vulnérabilités. L’image adéquate peut être introuvable en ligne ou varier selon le modèle, la révision matérielle ou la version ; l’extraire directement de l’appareil physique fournit donc une cible d’évaluation exacte.

Une console série peut être utile, mais son système de fichiers peut être en lecture seule et la cible peut ne pas disposer d’outils d’analyse, notamment des utilitaires nécessaires pour envoyer/recevoir du trafic de test ou extraire facilement des fichiers binaires. Une image hors ligne conserve l’intégralité de la disposition de la mémoire flash et permet d’extraire le système de fichiers et de procéder à la rétro-ingénierie sans modifier la cible en cours d’exécution.

Lors d’une évaluation physique autorisée, une copie vérifiée peut également servir à réaliser des tests contrôlés de modification et de réécriture. Cela comprend la modification de fichiers ou l’injection d’une charge utile/de porte dérobée de test afin de démontrer la persistance au niveau du micrologiciel. Conservez plusieurs lectures concordantes ainsi que l’image d’origine avant toute écriture : une tension, une sélection de puce, une disposition ou une image incorrecte peut rendre l’appareil inutilisable.

### <span class="translation-source-anchor" id="ch341a-eeprom-programmer-and-reader"></span>Programmateur et lecteur EEPROM CH341A

Cet outil USB peu coûteux permet d’extraire et de réécrire le contenu des EEPROM série et des mémoires flash SPI compatibles. Il est couramment utilisé avec les puces de mémoire flash SPI NOR qui stockent le micrologiciel BIOS/UEFI des PC et s’avère pratique lorsque l’accès physique est limité dans le temps.

![dessin](../../images/board_image_ch341a.jpg)

Connectez la mémoire flash au CH341A, puis branchez le programmateur à l’ordinateur. Si le programmateur lui-même n’est pas détecté, vérifiez le câble USB, les autorisations du système d’exploitation et le pilote CH341A approprié avant de rechercher un problème avec la puce cible. Vérifiez la tension de la puce, la broche 1, le câblage de l’adaptateur et la sortie du programmateur à l’aide des fiches techniques ou d’un multimètre — ne vous fiez **pas** à une règle telle que placer VCC à l’opposé du connecteur USB. Une orientation incorrecte ou l’application de 5 V à un composant de 3,3/1,8 V peut le détruire. Les lectures en circuit peuvent également échouer parce que le reste de la carte charge le bus ou l’alimente.<sup>[[2]](#references)</sup>

![dessin](../../images/connect_wires_ch341a.jpg) ![dessin](../../images/eeprom_plugged_ch341a.jpg)

Utilisez un logiciel tel que `flashrom` ou G-Flash pour lire la puce. G-Flash est une interface graphique minimaliste qui peut détecter automatiquement les appareils compatibles, ce qui peut être pratique lors d’une acquisition rapide, mais vérifiez vous-même le modèle détecté et la tension. Indiquez le programmateur exact et, si nécessaire, le modèle exact de la puce ; effectuez au moins deux lectures et comparez leurs empreintes avant de considérer une image comme fiable.<sup>[[2]](#references)</sup>

![dessin](../../images/connected_status_ch341a.jpg)

Une fois le micrologiciel extrait, l’analyse peut être effectuée sur les fichiers binaires. Des outils comme strings, hexdump, xxd et binwalk peuvent servir à extraire de nombreuses informations sur le micrologiciel ainsi que sur l’ensemble du système de fichiers.

Pour le tri initial, Binwalk peut rechercher des signatures connues et extraire les contenus intégrés pris en charge :

```
binwalk -e <filename>
```

Le fichier de sortie peut porter l’extension `.bin`, `.rom` ou une autre ; son extension ne permet pas d’établir son format.

> [!CAUTION]
> Notez que l’extraction du micrologiciel est un processus délicat qui demande beaucoup de patience. Toute manipulation incorrecte risque d’endommager le micrologiciel, voire de l’effacer complètement et de rendre l’appareil inutilisable. Il est recommandé d’étudier l’appareil concerné avant toute tentative d’extraction du micrologiciel.

### <span class="translation-source-anchor" id="bus-pirate--flashrom"></span>Bus Pirate et flashrom

![Programmateur et lecteur EEPROM CH341A - Bus Pirate + flashrom : Bus Pirate + flashrom](<../../images/image (910).png>)

Certaines fiches techniques désignent les broches de la cible par `DI` et `DO` : pour une connexion flash classique à une seule ligne de données, **MOSI/COPI du contrôleur se connecte à DI** et **MISO/CIPO du contrôleur se connecte à DO**. Consultez la fiche technique de la cible, car les composants à E/S double ou quadruple réutilisent les broches dans d’autres modes.

![Programmateur et lecteur EEPROM CH341A - Bus Pirate + flashrom : notez que même si le brochage du Bus Pirate indique des broches MOSI et MISO à connecter au SPI, certains composants SPI peuvent...](<../../images/image (360).png>)

Sous Windows ou Linux, vous pouvez utiliser le programme [**`flashrom`**](https://www.flashrom.org/Flashrom) pour extraire le contenu de la mémoire flash, avec une commande du type :

```bash
# In this command we are indicating:
# -VV Verbose
# -c <chip> Exact chip model (omit it to let flashrom probe candidates)
# -p <programmer> Programmer configuration; here, the Bus Pirate connection
# -r <file> Image to save in the filesystem
flashrom -VV -c "W25Q64.V" -p buspirate_spi:dev=COM3 -r flash_content.img
```

La documentation récente de Bus Pirate présente également les paramètres facultatifs `serialspeed` et `spispeed`. Commencez prudemment si de longs fils ou la charge en circuit rendent les lectures instables.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="in-circuit-reads-when-the-controller-shares-the-flash-bus"></span>Lectures en circuit lorsque le contrôleur partage le bus flash

Une pince SOIC peut alimenter le reste du circuit imprimé à partir de la puce flash. Si le microcontrôleur est alors alimenté et accède à la même puce, ses transferts SPI peuvent entrer en collision avec ceux du programmateur externe. Un résultat `No EEPROM/flash device found` ne prouve donc pas que la mémoire flash est absente ou non prise en charge. Vérifiez d’abord le brochage, la tension et le contact, puis déterminez si le contrôleur embarqué est également actif.<sup>[[4]](#references)</sup>

Si un point de test de réinitialisation est disponible, vérifiez sa polarité et sa tension à l’aide d’un multimètre avant de l’activer. Maintenir le microcontrôleur en état de réinitialisation peut laisser la mémoire flash accessible tout en arrêtant le contrôleur SPI concurrent. On peut aussi dessouder la puce ou enregistrer passivement les lectures du microcontrôleur ; cette dernière méthode ne permet pas d’accéder aux zones non lues ni d’écrire sur la puce, et le câblage supplémentaire des sondes peut perturber un bus rapide. Une intervention sur l’oscillateur ou le mode de démarrage dépend de la cible et ne remplace pas la vérification du schéma et des signaux.<sup>[[4]](#references)</sup>

Lorsque le MCU est maintenu inactif, un Raspberry Pi doté d’une interface `spidev` activée peut lire la mémoire flash avec le programmateur `linux_spi` de flashrom. Remplacez `-p` par celui d’un autre adaptateur. Répétez la lecture et comparez les empreintes avant de vous y fier ; l’autodétection SFDP et une lecture réussie ne **garantissent pas** que les opérations d’effacement, d’écriture, ou de protection en écriture fonctionnent sur une puce par ailleurs non prise en charge.<sup>[[4]](#references)[[2]](#references)</sup>

```bash
sudo flashrom -p linux_spi:dev=/dev/spidev0.0 -r flash-1.bin
sudo flashrom -p linux_spi:dev=/dev/spidev0.0 -r flash-2.bin
sha256sum flash-1.bin flash-2.bin
```

### <span class="translation-source-anchor" id="reconstructing-spi-flash-reads-with-a-logic-analyzer"></span>Reconstituer les lectures de mémoire flash SPI avec un analyseur logique

Lorsque la lecture active est impossible, capturez le signal de sélection de puce, l’horloge, les données du contrôleur vers la mémoire flash et celles de la mémoire flash vers le contrôleur pendant le démarrage ou une action choisie dans l’interface. Dans PulseView, repérez d’abord l’intervalle où la sélection de puce est active et l’horloge, puis configurez les canaux de données du décodeur SPI à partir du brochage de la mémoire flash et vérifiez qu’une commande/adresse plausible est suivie d’octets renvoyés. Exportez les octets **MISO/sortie de la mémoire flash** avec Binary Decoder Output View et conservez les adresses de lecture décodées afin de placer chaque réponse à l’offset correspondant dans la mémoire flash. La capture des seules lectures déclenchées par les menus ne fournit que les régions demandées, pas une image complète de la mémoire flash ; ne concaténez pas les réponses comme si elles étaient contiguës sans vérifier les adresses.<sup>[[4]](#references)</sup>

Si un dump semble contenir des graphiques plutôt que du code exécutable, poursuivez avec le [triage des ressources graphiques brutes](../firmware-analysis/#raw-display-assets-in-external-flash).<sup>[[4]](#references)</sup>

#### <span class="translation-source-anchor" id="scapy-and-mixed-spiqspi-captures"></span>Scapy et les captures SPI/QSPI mixtes

Pour les sondes sans étiquette, distinguez MOSI de MISO en repérant la ligne qui transporte l’opcode avant les données de réponse, puis vérifiez la commande dans la fiche technique de la mémoire flash. Les impulsions plus courtes qu’un cycle d’horloge peuvent être du bruit de sonde plutôt que des bits échantillonnés, et des fils supplémentaires sur les pinces peuvent rendre les captures à haute vitesse peu fiables.<sup>[[5]](#references)</sup>

L’export CSV SPI de Saleae utilise `enable` et `disable` pour délimiter un intervalle de sélection de puce, et les octets MOSI/MISO apparaissent dans les lignes `result`. Regroupez les octets par intervalle avant de les décoder ; concaténer toutes les données MISO fait perdre les adresses des transactions.<sup>[[5]](#references)</sup> Un `Packet` Scapy peut modéliser l’en-tête MOSI avec un opcode `ByteEnumField` et des champs conditionnels pour l’adresse et les données factices. Pour les lectures NOR sur 24 bits, `0x03` comprend un opcode et trois octets d’adresse, tandis que `0x0B` ajoute un octet factice. `len(req.self_build())` donne la longueur de l’en-tête modélisé : lors d’une lecture sur une seule ligne, `miso[header_length:]` correspond à la réponse de la mémoire flash, tandis que les données MOSI après l’en-tête sont sans importance côté contrôleur.<sup>[[5]](#references)</sup> Placez les réponses aux adresses décodées dans une image remplie de `0xFF` et suivez séparément les offsets couverts. Un octet non observé ne prouve pas que la mémoire flash contenait `0xFF` à cet emplacement.<sup>[[5]](#references)[[6]](#references)</sup>

Une lecture `0x6B` de type W25Q (1-1-4) utilise une seule ligne pour l’opcode et l’adresse, mais IO0–IO3 pour les données de réponse. L’activité sur les anciennes broches `/WP` et `/HOLD` constitue un indice plus solide d’un passage en mode quad qu’une simple augmentation de la fréquence d’horloge ; un analyseur à une seule ligne peut mal décoder la réponse quad.<sup>[[5]](#references)</sup> Exportez cette phase avec un analyseur QSPI configuré pour le nombre de lignes et les cycles factices de la commande, puis fusionnez les lectures sur une et quatre lignes par adresse de mémoire flash.<sup>[[5]](#references)[[7]](#references)</sup> `spidump` détecte automatiquement les deux formats d’export, écarte les lectures décodées avec un nombre de lignes incorrect, et indique la couverture des lectures.<sup>[[6]](#references)</sup> Depuis son dépôt, après avoir installé ses dépendances, fusionnez les captures avec :<sup>[[6]](#references)</sup>

```bash
python main.py single_lane_boot.csv --merge quad_boot.txt -o recovered_flash.bin -v
```

Le résultat reste une observation éparse, et non un dump complet de la puce.<sup>[[5]](#references)[[6]](#references)</sup> Pour examiner séparément les écritures, mettez en corrélation l’activation de l’écriture `0x06`, les interrogations du registre d’état `0x05`, les opcodes d’effacement et les commandes de programmation de page `0x02`. Les données de programmation de page suivent l’adresse sur MOSI et ne sont pas incluses dans une reconstitution fondée uniquement sur les lectures.<sup>[[5]](#references)</sup> Analysez l’image obtenue avec l’[analyse de micrologiciel](../firmware-analysis/) tout en conservant les informations de couverture des lectures.

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Analog Devices — Introduction à l’interface SPI](https://www.analog.com/en/resources/analog-dialogue/articles/introduction-to-spi-interface.html)
- [2] [Manuel de flashrom — programmateur SPI CH341A et options de lecture/écriture](https://flashrom.org/classic_cli_manpage.html)
- [3] [Documentation de Bus Pirate — flashrom](https://docs.buspirate.com/docs/software/flashrom/)
- [4] [VoidStar Security — Perfectionner ses compétences en piratage matériel, partie 2](https://voidstarsec.com/blog/brushing-up-part-2)
- [5] [VoidStar Security — Étendre Scapy à la rétro-ingénierie matérielle](https://voidstarsec.com/blog/scapy-spi-reconstruction)
- [6] [spidump — capture et reconstitution de traces SPI/QSPI](https://github.com/wrongbaud/spidump)
- [7] [Analyseur QSPI pour Saleae Logic/KingstVIS](https://github.com/AddioElectronics/QSPI-Analyzer)

{{#include ../../banners/hacktricks-training.md}}
