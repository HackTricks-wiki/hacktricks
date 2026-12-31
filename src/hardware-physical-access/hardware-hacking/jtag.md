# <span class="translation-source-anchor" id="jtag-and-swd"></span>JTAG et SWD

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="jtag-and-boundary-scan"></span>JTAG et balayage des frontières

JTAG (IEEE 1149.1) permet de réaliser des tests par balayage des frontières au moyen de cellules placées autour des broches d’E/S d’un appareil. De nombreux processeurs exposent également des fonctions de débogage propres au fabricant via le même port d’accès au test (TAP) ; le balayage des frontières et le débogage du processeur sont deux utilisations liées de JTAG, mais ne sont pas synonymes.<sup>[[7]](#references)</sup>

La norme JTAG définit **des commandes spécifiques pour effectuer des balayages des frontières**, notamment les suivantes :

- **BYPASS** sélectionne un registre de contournement d’un bit afin d’accéder aux autres appareils d’une chaîne de balayage avec un minimum de surcharge.
- **SAMPLE/PRELOAD** capture les valeurs des broches en fonctionnement normal et peut précharger le registre de balayage des frontières avant une autre instruction.
- **EXTEST** définit et lit l’état des broches.

Il peut également prendre en charge d’autres commandes, telles que :

- **IDCODE** pour identifier un appareil
- **INTEST** pour tester l’appareil en interne

Vous pouvez rencontrer ces instructions en utilisant un outil comme le JTAGulator.

### <span class="translation-source-anchor" id="the-test-access-port"></span>Le port d’accès au test

Le **port d’accès au test (TAP)** permet d’accéder à la logique de test JTAG d’un composant. Quatre signaux sont requis et `TRST` est facultatif :<sup>[[7]](#references)</sup>

- Entrée d’horloge de test (**TCK**) TCK est l’**horloge** qui détermine la fréquence à laquelle le contrôleur TAP exécute une action (autrement dit, passe à l’état suivant de la machine à états).
- Entrée de sélection du mode de test (**TMS**) TMS contrôle la **machine à états finis**. À chaque cycle d’horloge, le contrôleur TAP JTAG de l’appareil vérifie la tension sur la broche TMS. Si la tension est inférieure à un certain seuil, le signal est considéré comme bas et interprété comme un 0 ; si elle est supérieure à un certain seuil, il est considéré comme haut et interprété comme un 1.
- Entrée de données de test (**TDI**) Elle transmet en série une instruction ou des données de test au registre TAP sélectionné. La norme IEEE 1149.1 définit le comportement des transferts TAP, tandis que les fabricants définissent les instructions facultatives et les registres de débogage.
- Sortie de données de test (**TDO**) TDO est la broche qui envoie les **données hors de la puce**.
- Entrée de réinitialisation de test (**TRST**) L’entrée TRST facultative réinitialise la machine à états finis **dans un état valide connu**. Sinon, si TMS est maintenu à 1 pendant cinq cycles d’horloge consécutifs, une réinitialisation est déclenchée, comme avec la broche TRST, ce qui explique pourquoi TRST est facultatif.

Il est parfois possible de repérer ces broches sur le circuit imprimé. Dans d’autres cas, vous devrez peut-être **les trouver**.

## <span class="translation-source-anchor" id="serial-wire-debug-swd"></span>Débogage série par fil (SWD)

SWD est l’interface de débogage d’Arm, à deux broches et fondée sur des paquets.<sup>[[10]](#references)</sup>

L’interface utilise **SWDIO** bidirectionnel pour les données et **SWCLK** pour l’horloge. De nombreux appareils implémentent un **port de débogage Serial Wire/JTAG (SWJ-DP)** qui permet de choisir entre SWD et JTAG sur des broches partagées.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="safer-pin-hunting-and-hardware-setup"></span>Repérage plus sûr des broches et configuration matérielle

- Identifiez d’abord Vtref et GND à l’aide d’un multimètre. De nombreux adaptateurs ont besoin de Vtref pour régler la tension d’E/S.
- Adaptation de niveau : privilégiez les convertisseurs de niveau bidirectionnels conçus pour les signaux push-pull (les lignes JTAG ne sont pas à drain ouvert). Évitez les convertisseurs I2C à direction automatique pour JTAG.
- Adaptateurs utiles : cartes FT2232H/FT232H (par ex. Tigard), CMSIS-DAP, J-Link, ST-LINK (spécifique au fabricant), ESP-USB-JTAG (sur ESP32-Sx). Connectez au minimum TCK, TMS, TDI, TDO, GND et Vtref ; éventuellement TRST et SRST.

Pour un connecteur non documenté, identifiez GND en vérifiant la continuité avec un plan de masse connu **lorsque la cible n’est pas alimentée**. Après être passé en mode tension et avoir mis la carte sous tension, ne considérez pas toute broche à l’état haut comme Vtref : les entrées numériques à l’état haut peuvent sembler identiques au multimètre. Suivez les rails candidats jusqu’aux condensateurs de découplage voisins et comparez leurs formes d’onde à la mise sous tension et à la coupure à l’aide d’un oscilloscope. Une montée ou une descente plus lente, caractéristique d’un condensateur, indique qu’il pourrait s’agir d’un réseau d’alimentation ou de référence ; vérifiez toutefois la tension et le câblage avant de connecter une sonde avec adaptation de niveau. Sur PiFex, une référence externe de tension plus basse pour la cible peut être sélectionnée via `VCCA_IN` au lieu du réglage par défaut de 3,3 V.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="identifying-jtag-pins"></span>Identification des broches JTAG

Une solution rapide et spécialement conçue à cet effet, mais relativement coûteuse, pour détecter les ports JTAG est le **JTAGulator**, qui peut également identifier le brochage UART.<sup>[[8]](#references)</sup>

Il dispose de **24 canaux** qui peuvent être connectés aux points de test de la carte. Il énumère les combinaisons de broches candidates à l’aide de balayages **IDCODE** et **BYPASS** , puis indique les canaux correspondant aux signaux JTAG détectés.

Une méthode moins coûteuse, mais beaucoup plus lente, pour identifier le brochage JTAG consiste à utiliser [**JTAGenum**](https://github.com/cyphunk/JTAGenum/), chargé sur un microcontrôleur compatible avec Arduino.

Avec **JTAGenum**, définissez d’abord les broches du microcontrôleur de sondage utilisées pour l’énumération. Consultez son brochage, puis connectez ces broches aux points de test candidats de la carte cible.<sup>[[9]](#references)</sup>

Une **troisième méthode** pour identifier les broches JTAG consiste à **inspecter le circuit imprimé** afin d’y repérer une empreinte connue. Certaines cartes présentent une empreinte **Tag-Connect** , mais Tag-Connect est un système de connecteur pouvant transporter du JTAG, du SWD, de l’UART ou une autre interface : sa présence ne prouve pas à elle seule que les broches sont des broches JTAG. Les fiches techniques des composants et les mesures de continuité permettent ensuite d’identifier les signaux réels.<sup>[[11]](#references)</sup>

### JTAGenum

**JTAGenum** est un outil que vous pouvez charger sur un microcontrôleur compatible avec Arduino ou, à titre expérimental, sur un Raspberry Pi pour rechercher par force brute des brochages JTAG inconnus et énumérer les registres d’instructions.<sup>[[3]](#references)</sup>

- Arduino : connectez les broches numériques D2–D11 à un maximum de 10 pastilles ou points de test JTAG présumés, et la broche GND de l’Arduino à GND de la cible. Alimentez la cible séparément, sauf si vous savez que le rail ne présente aucun risque. Privilégiez une logique 3,3 V (par ex. Arduino Due) ou utilisez un convertisseur de niveau/des résistances en série pour sonder des cibles de 1,8 à 3,3 V.
- Raspberry Pi : la version pour Pi expose moins de GPIO utilisables (les balayages sont donc plus lents) ; consultez le dépôt pour connaître le brochage et les contraintes actuels.

Une fois le programme téléversé, ouvrez le moniteur série à 115200 bauds et envoyez `h` pour obtenir de l’aide. Déroulement habituel :

- `l` rechercher les boucles de retour pour éviter les faux positifs
- `r` activer ou désactiver les résistances de rappel internes si nécessaire
- `s` balayer TCK/TMS/TDI/TDO (et parfois TRST/SRST)
- `y` forcer l’IR pour découvrir les opcodes non documentés
- `x` instantané boundary-scan de l’état des broches

![JTAG - JTAGenum : x instantané boundary-scan de l’état des broches](<../../images/image (939).png>)

![JTAG - JTAGenum : x instantané boundary-scan de l’état des broches](<../../images/image (578).png>)

![JTAG - JTAGenum : x instantané boundary-scan de l’état des broches](<../../images/image (774).png>)



Si un TAP valide est détecté, des lignes commençant par `FOUND!` indiquent les broches découvertes.

#### <span class="translation-source-anchor" id="jtagenum-safety-tips"></span>Conseils de sécurité pour JTAGenum

- Reliez toujours les masses et ne faites jamais dépasser à des broches inconnues la tension Vtref de la cible. En cas de doute, ajoutez des résistances série de 100 à 470 Ω sur les broches candidates.
- Si l’appareil utilise SWD/SWJ plutôt que le JTAG à 4 fils, JTAGenum risque de ne pas le détecter ; essayez des outils SWD ou un adaptateur compatible avec SWJ-DP.

### <span class="translation-source-anchor" id="gpio-pin-discovery-with-go-jtagenum"></span>Découverte des broches GPIO avec go-jtagenum

Sur une cible alimentée, avec une masse commune vérifiée et une tension d’E/S compatible, `go-jtagenum` peut énumérer les signaux JTAG candidats à partir des GPIO du Raspberry Pi. Le JSON `-pins` associe des libellés aux **numéros GPIO**, et non aux positions physiques du connecteur.<sup>[[5]](#references)</sup> Dans l’exemple du SSD, le premier balayage IDCODE a également signalé une chaîne de valeurs changeantes d’une longueur invraisemblable : une ligne TDO candidate qui change ne suffit pas à prouver qu’il s’agit d’un TAP valide. Vérifiez à nouveau un résultat plausible avec un balayage BYPASS, qui décale un motif de bits connu de TDI vers TDO à travers le registre de contournement d’un bit.<sup>[[4]](#references)</sup>

```bash
PINS='{ "pin2": 2, "pin3": 3, "pin9": 9, "pin10": 10, "pin14": 14, "pin15": 15 }'
go-jtagenum -pins "$PINS" -command scan_idcode -delay-tck 50
go-jtagenum -pins "$PINS" -command scan_bypass -delay-tck 50
```

Pour cette carte, BYPASS a confirmé `TCK=10`, `TMS=14`, `TDI=9` et `TDO=15` ; les broches supplémentaires n’étaient que des candidates **possibles** pour nTRST. Si une candidate renvoie uniquement des zéros ou un motif incohérent, vérifiez le contact, l’alimentation de la cible, les résistances de rappel, ainsi que les délais d’horloge et de réinitialisation avant de lui attribuer un signal.<sup>[[4]](#references)[[5]](#references)</sup> L’outil accepte également `-known-pins` avec `test_bypass` pour retester une correspondance retrouvée.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="characterize-an-undocumented-tap-with-urjtag"></span>Caractériser un TAP non documenté avec UrJTAG

La découverte du brochage ne permet pas d’identifier les opcodes du registre d’instructions (IR) ni les largeurs des registres de données (DR) nécessaires au débogage. Avec une version d’UrJTAG compatible avec le câble GPIO du Raspberry Pi, définissez la correspondance retrouvée et exécutez `idcode`, `detect`, puis `discover`. L’exemple du SSD a renvoyé un TAP, un IR de quatre bits et des largeurs de DR différentes selon les valeurs de l’IR. Une longueur de DR de `-1` ou « TDO bloqué à 0 » ne constitue pas une définition de registre exploitable ; examinez la temporisation, le câblage et l’instruction sélectionnée au lieu de lui attribuer une largeur.<sup>[[4]](#references)</sup>

```text
jtag> cable gpio tck=10 tdi=9 tms=14 tdo=15
jtag> idcode
jtag> detect
jtag> discover
```

Il s’agit d’une reconnaissance du TAP, et non d’une identification automatique du processeur : comparez l’IDCODE obtenu avec la documentation de l’appareil et les cibles OpenOCD prises en charge. La base de données locale des fabricants d’UrJTAG peut indiquer comme inconnue une ID pourtant valide.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="first-contact-with-openocd-scan-and-idcode"></span>Premier contact avec OpenOCD (balayage et IDCODE)

OpenOCD est l’outil libre de facto pour le JTAG/SWD. Avec un adaptateur pris en charge, vous pouvez balayer la chaîne et lire les IDCODE :<sup>[[1]](#references)</sup>

- Exemple générique avec un J-Link :
```
openocd -f interface/jlink.cfg -c "transport select jtag; adapter speed 1000" \
  -c "init; scan_chain; shutdown"
```
- JTAG USB intégré à l’ESP32-S3 (aucune sonde externe requise) :<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg -c "init; scan_chain; shutdown"
```
### <span class="translation-source-anchor" id="notes"></span>Remarques

- Si vous obtenez un IDCODE composé uniquement de « 1 » ou de « 0 », vérifiez le câblage, l’alimentation, Vtref et que le port n’est pas verrouillé par des fusibles ou des octets d’option.
- Consultez les commandes bas niveau `irscan`/`drscan` d’OpenOCD pour interagir manuellement avec le TAP lors de la mise en service de chaînes inconnues.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bring-an-undocumented-target-into-openocd"></span>Ajouter une cible non documentée à OpenOCD

Une fois l’ID du TAP et la longueur de l’IR connues, examinez les scripts `cpu/`, `target/` et `board/` d’OpenOCD pour trouver une **architecture de processeur correspondante**, puis créez des configurations distinctes pour l’adaptateur et la cible.<sup>[[4]](#references)[[6]](#references)</sup> Le mappage GPIO du Pi et la cible ARCv2 ci-dessous sont l’exemple SSD testé, et non une configuration JTAG universelle. Le choix de la cible ARC et des paramètres de débogage reposait sur des hypothèses qui ont fonctionné avec cet appareil ; sur une autre carte, remplacez-les par l’ID, la longueur IR, l’architecture et les numéros GPIO mesurés pour la cible.<sup>[[4]](#references)</sup>

```tcl
# raspberrypi-io.cfg
source [find interface/raspberrypi-native.cfg]
transport select jtag
adapter gpio tck -chip 0 10
adapter gpio tms -chip 0 14
adapter gpio tdi -chip 0 9
adapter gpio tdo -chip 0 15
adapter speed 100
```

```tcl
# target.cfg: ARCv2 example only
source [find cpu/arc/hs.tcl]
set _CHIPNAME arc-em
set _TARGETNAME $_CHIPNAME.cpu
jtag newtap $_CHIPNAME cpu -irlen 4 -ircapture 0x1 -expected-id 0x100434b1
target create $_TARGETNAME arcv2 -chain-position $_TARGETNAME
$_TARGETNAME configure -coreid 0
$_TARGETNAME configure -dbgbase 0
$_TARGETNAME configure -event reset-assert "arc_hs_reset $_TARGETNAME"
arc_hs_init_regs
$_TARGETNAME arc cache l2 auto 1
```

Exécutez `openocd -f raspberrypi-io.cfg -f target.cfg` et vérifiez que l’examen du TAP réussit avant de lire la mémoire. L’exemple a ouvert Telnet sur le port `4444` et un serveur GDB sur le port `3333` ; le fait d’obtenir un IDCODE reconnu ne prouve pas à lui seul que la cible CPU choisie peut être examinée ou déboguée.<sup>[[4]](#references)</sup> Les GPIO du Raspberry Pi ne sont pas nécessairement les broches étiquetées JTAG sur une carte d’extension lorsque l’adaptateur permet le remappage avec `adapter gpio`.<sup>[[4]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="halting-the-cpu-and-dumping-memoryflash"></span>Arrêter le processeur et vider la mémoire ou la mémoire flash

Une fois le TAP reconnu et un script de cible choisi, vous pouvez arrêter le cœur et vider des régions mémoire ou la mémoire flash interne. Exemples (adaptez la cible, les adresses de base et les tailles) :<sup>[[1]](#references)</sup>

- Cible générique après l’initialisation :
```
openocd -f interface/jlink.cfg -f target/stm32f1x.cfg \
  -c "init; reset halt; mdw 0x08000000 4; dump_image flash.bin 0x08000000 0x00100000; shutdown"
```
- SoC RISC-V (privilégiez SBA si disponible) :
```
openocd -f interface/ftdi/ft232h.cfg -f target/riscv.cfg \
  -c "init; riscv set_prefer_sba on; halt; dump_image sram.bin 0x80000000 0x20000; shutdown"
```
- ESP32-S3, programmation ou lecture via l’assistant OpenOCD :<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg \
  -c "program_esp app.bin 0x10000 verify exit"
```

### <span class="translation-source-anchor" id="memory-dumping-tips"></span>Conseils pour vider la mémoire

- Utilisez `mdw/mdh/mdb` pour vérifier rapidement la mémoire avant les vidages de longue durée.
- Pour les chaînes à plusieurs appareils, configurez BYPASS sur les cibles non visées ou utilisez un fichier de carte qui définit tous les TAP.

Pour une carte mémoire non documentée, la recherche sur le SSD a vérifié un vidage de 1 Mio à la recherche de chaînes reconnaissables du contrôleur, puis utilisé GDB, avec prise en charge de l’architecture et via OpenOCD, pour examiner `$pc`, le désassemblage et les registres. Ces adresses en temps réel ont guidé le vidage d’une deuxième région, qui a été comparé aux instructions correspondantes dans une version de Ghidra prenant en charge ARC. Les chaînes seules constituent uniquement une vérification de plausibilité, et non une preuve que l’image est complète ou correctement cartographiée.<sup>[[4]](#references)</sup> Consultez [l’analyse de firmware](../firmware-analysis/) pour découvrir d’autres étapes d’analyse statique.

## <span class="translation-source-anchor" id="boundaryscan-tricks-extestsample"></span>Astuces de boundary scan (EXTEST/SAMPLE)

Même lorsque l’accès au débogage du processeur est verrouillé, le boundary scan peut rester accessible. Avec UrJTAG/OpenOCD, vous pouvez :<sup>[[1]](#references)</sup>
- Utiliser SAMPLE pour capturer l’état des broches pendant que le système fonctionne (repérer l’activité du bus, confirmer le brochage).
- Utiliser EXTEST pour piloter les broches (par exemple, bit-banger les lignes d’une mémoire flash SPI externe via le microcontrôleur afin de la lire hors ligne, si le câblage de la carte le permet).

Flux UrJTAG minimal avec un adaptateur FT2232x :
```
jtag> cable ft2232 vid=0x0403 pid=0x6010 interface=1
jtag> frequency 100000
jtag> detect
jtag> bsdl path /path/to/bsdl/files
jtag> instruction EXTEST
jtag> shift ir
jtag> dr  <bit pattern for boundary register>
```
Vous avez besoin du BSDL du périphérique pour connaître l’ordre des bits du registre boundary. Attention : certains fabricants verrouillent les cellules boundary scan en production.

## <span class="translation-source-anchor" id="modern-targets-and-notes"></span>Cibles modernes et remarques

- Les ESP32-S3/C3 intègrent un pont USB-JTAG natif ; OpenOCD peut communiquer directement par USB, sans sonde externe. Très pratique pour le triage et les dumps.<sup>[[2]](#references)</sup>
- Le débogage RISC-V (v0.13+) est largement pris en charge par OpenOCD ; préférez SBA pour l’accès mémoire lorsque le cœur ne peut pas être arrêté en toute sécurité.
- De nombreux microcontrôleurs implémentent l’authentification du débogage et des états de cycle de vie. Si le JTAG semble inactif alors que l’alimentation est correcte, le composant est peut-être verrouillé à l’état fermé par fusible, ou nécessite une sonde authentifiée.

## <span class="translation-source-anchor" id="defenses-and-hardening-what-to-expect-on-real-devices"></span>Défenses et sécurisation (à quoi s’attendre sur les appareils réels)

- Désactiver ou verrouiller définitivement JTAG/SWD en production (par exemple, niveau RDP 2 sur STM32, eFuses ESP désactivant le JTAG sur les broches PAD, APPROTECT/DPAP de NXP/Nordic).
- Exiger un débogage authentifié (authentification du débogage ARMv8.2-A ADIv6, défi-réponse géré par le fabricant) tout en conservant l’accès pour la fabrication.
- Éviter de router des pastilles de test facilement accessibles ; enfouir les vias de test, retirer/poser des résistances pour isoler le TAP, utiliser des connecteurs détrompés ou des montages à broches pogo.
- Verrouillage du débogage à la mise sous tension : placer le TAP derrière la ROM de démarrage, qui applique le démarrage sécurisé.

Pour les autres interfaces de carte et les tâches d’analyse de signaux, consultez la [vue d’ensemble du piratage matériel](README.md).

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Guide de l’utilisateur OpenOCD – Commandes et configuration JTAG](https://openocd.org/doc-release/html/JTAG-Commands.html)
- [2] [Débogage JTAG de l’Espressif ESP32-S3 (USB-JTAG, utilisation d’OpenOCD)](https://docs.espressif.com/projects/esp-idf/en/latest/esp32s3/api-guides/jtag-debugging/)
- [3] [JTAGenum – Scanner de brochage JTAG basé sur Arduino](https://github.com/cyphunk/JTAGenum)
- [4] [VoidStar Security — Piratage JTAG avec un Raspberry Pi](https://voidstarsec.com/blog/jtag-pifex)
- [5] [gremwell/go-jtagenum — Énumération JTAG via GPIO](https://github.com/gremwell/go-jtagenum)
- [6] [Guide de l’utilisateur OpenOCD — Configuration de l’adaptateur de débogage](https://openocd.org/doc-release/html/Debug-Adapter-Configuration.html)
- [7] [Groupe de travail IEEE 1149.1 — JTAG et boundary scan](https://sagroups.ieee.org/1149/1/)
- [8] [Documentation de JTAGulator](https://github.com/grandideastudio/jtagulator/wiki)
- [9] [JTAGenum — énumération des broches JTAG avec Arduino](https://github.com/cyphunk/JTAGenum/)
- [10] [Arm — Interfaces de débogage à faible nombre de broches pour systèmes multicomposants](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Low_Pin-Count_Debug_Interfaces_for_Multi-device_Systems.pdf)
- [11] [Tag-Connect — Empreintes pour câbles de débogage et de programmation](https://www.tag-connect.com/info/)

{{#include ../../banners/hacktricks-training.md}}
