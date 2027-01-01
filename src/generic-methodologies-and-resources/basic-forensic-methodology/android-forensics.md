# <span class="translation-source-anchor" id="android-forensics"></span>Informatique légale Android

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="locked-device"></span>Appareil verrouillé

Privilégiez les méthodes d’acquisition qui préservent l’état de l’appareil et consignez chaque action. Si l’appareil est verrouillé, les options disponibles dépendent du modèle, de la version d’Android, du niveau de correctif et de la configuration de l’accès avant la saisie. Le NIST recommande de choisir une méthode en fonction de l’appareil et de l’autorité encadrant l’examen.<sup>[[1]](#references)</sup>

- Vérifiez si le débogage USB était activé et si le poste de travail d’acquisition est déjà autorisé. L’accès ADB exige normalement que l’utilisateur déverrouille l’appareil et confirme la clé RSA du poste de travail.<sup>[[3]](#references)</sup>
- Vérifiez si l’accès biométrique reste disponible au regard des règles juridiques et procédurales applicables.
- Une **attaque par traces de doigts** peut révéler un schéma de déverrouillage graphique grâce aux résidus sur l’écran, bien que les manipulations ultérieures et le nettoyage réduisent sa fiabilité.<sup>[[2]](#references)</sup>
- Lorsque des outils autorisés prennent en charge exactement l’appareil et sa version logicielle, ils peuvent tenter de récupérer ou de deviner par force brute un code PIN, un mot de passe ou un schéma. La vérification des identifiants par matériel sécurisé, les délais entre les tentatives et les politiques d’effacement rendent cette opération très spécifique à chaque appareil. Ne remplacez donc pas les preuves de prise en charge d’un appareil Android par une technique ou un résultat concernant un iPhone.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="data-acquisition"></span>Acquisition des données

Sur les appareils plus anciens, une [sauvegarde ADB](../../mobile-pentesting/android-app-pentesting/adb-commands.md#legacy-adb-backup) héritée peut produire un fichier `.backup` qu’Android Backup Extractor peut décompresser :<sup>[[6]](#references)</sup>

```bash
java -jar abe.jar unpack file.backup file.tar
```

Ne partez pas du principe que toutes les applications seront ainsi capturées. ADB indique que cette commande est obsolète, et Android 12 exclut les données des applications ciblant le niveau d’API 31 ou supérieur, sauf si l’application est débogable.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="root-or-physical-debug-access"></span>Accès root ou débogage physique

Avec un accès root sur un appareil en fonctionnement, commencez par répertorier les partitions et les points de montage ; les commandes ci-dessous ne s’appliquent pas directement à une acquisition JTAG physique. Le périphérique bloc approprié dépend du matériel ; ne supposez donc pas qu’il s’agit toujours de `mmcblk0`. Créez une image uniquement de la source vérifiée vers un stockage distinct :<sup>[[1]](#references)</sup>

Une acquisition JTAG utilise plutôt l’interface matérielle d’accès aux tests de l’appareil et un équipement d’acquisition compatible pour lire la mémoire accessible. Le brochage, la prise en charge du jeu de composants, l’état de l’appareil et la distinction entre les cibles volatiles et non volatiles varient selon l’appareil. Consignez le chemin matériel et suivez une procédure validée pour ce modèle.<sup>[[1]](#references)</sup>

```bash
cat /proc/partitions
df /data
dd if=/dev/block/<verified-device> of=/sdcard/device.img bs=4096
```

Par exemple, si l’inventaire des partitions confirme que `/dev/block/mmcblk0` correspond à l’ensemble du périphérique flash et que la destination dispose d’un espace suffisant, la commande d’acquisition initiale devient :<sup>[[1]](#references)</sup>

```bash
dd if=/dev/block/mmcblk0 of=/sdcard/blk0.img bs=4096
```

Ici, `df /data` aide à associer `/data` à son système de fichiers monté ; cela ne prouve pas que `mmcblk0` est la bonne source pour l’ensemble du périphérique ni que `4096` est la seule taille de bloc valide pour `dd`.

Calculez l’empreinte du résultat et consignez la commande exacte, les identifiants de l’appareil, l’heure et toute modification effectuée pendant l’acquisition.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory"></span>Mémoire

LiME peut acquérir la mémoire physique sous Linux et sur certains appareils Android, mais son module noyau doit être compilé pour le noyau cible et chargé avec des privilèges suffisants. La signature des modules, le verrouillage du noyau et les mécanismes de sécurité renforcés des versions modernes d’Android peuvent empêcher son chargement.<sup>[[5]](#references)</sup>

Le workflow Android du projet pousse le module correspondant avec ADB, redirige un port TCP, charge le module depuis un shell root et capture le flux sur l’hôte d’examen :<sup>[[5]](#references)</sup>

```bash
adb push lime.ko /sdcard/lime.ko
adb forward tcp:4444 tcp:4444
adb shell
su
insmod /sdcard/lime.ko "path=tcp:4444 format=lime"
```

```bash
nc localhost 4444 > ram.lime
```

LiME peut aussi écrire sur le stockage de l’appareil avec `path=/sdcard/ram.lime`, mais cela modifie le stockage de l’appareil et nécessite suffisamment d’espace libre. Consignez cet effet secondaire et calculez l’empreinte de l’image acquise.<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

Pour les points d’entrée de l’analyse d’images mémoire et des vidages sur incident dans le livre, consultez [Analyse des vidages mémoire](memory-dump-analysis/README.md#choose-by-evidence-or-task).

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [NIST SP 800-101 Rev. 1 - Lignes directrices sur l’analyse forensique des appareils mobiles](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-101r1.pdf)
- [2] [USENIX WOOT 2010 - Attaques par traces sur les écrans tactiles des smartphones](https://www.usenix.org/legacy/event/woot10/tech/full_papers/Aviv.pdf)
- [3] [Développeurs Android - Android Debug Bridge](https://developer.android.com/tools/adb)
- [4] [Développeurs Android - Restriction des sauvegardes ADB dans Android 12](https://developer.android.com/about/versions/12/behavior-changes-12#adb-backup-restrictions)
- [5] [504ensicsLabs - Extracteur de mémoire Linux (LiME)](https://github.com/504ensicsLabs/LiME)
- [6] [Extracteur de sauvegardes Android](https://sourceforge.net/projects/adbextractor/)

{{#include ../../banners/hacktricks-training.md}}
