# <span class="translation-source-anchor" id="mediatek-bl2_ext-secure-boot-bypass-el3-code-execution"></span>Contournement du démarrage sécurisé de MediaTek bl2_ext (exécution de code EL3)

{{#include ../../banners/hacktricks-training.md}}

Cette page documente une attaque pratique contre le démarrage sécurisé sur plusieurs plateformes MediaTek, exploitant une lacune de vérification lorsque la configuration du chargeur de démarrage de l’appareil (seccfg) est « déverrouillée ». La faille permet d’exécuter un bl2_ext modifié au niveau ARM EL3 afin de désactiver la vérification des signatures en aval, de briser la chaîne de confiance et de permettre le chargement arbitraire de TEE/GZ/LK/noyaux non signés.<sup>[[1]](#references)</sup>

> Attention : une modification précoce du démarrage peut briquer définitivement les appareils si les décalages sont incorrects. Conservez toujours des vidages complets et un moyen de récupération fiable.

## <span class="translation-source-anchor" id="affected-boot-flow-mediatek"></span>Flux de démarrage concerné (MediaTek)

- Parcours normal : BootROM → Preloader → bl2_ext (EL3, vérifié) → TEE → GenieZone (GZ) → LK/AEE → noyau Linux (EL1)
- Parcours vulnérable : lorsque seccfg est défini sur « déverrouillé », Preloader peut ignorer la vérification de bl2_ext. Preloader saute tout de même vers bl2_ext au niveau EL3 ; un bl2_ext conçu à cet effet peut donc charger ensuite des composants non vérifiés.

Limite de confiance essentielle :
- bl2_ext s’exécute au niveau EL3 et est chargé de vérifier TEE, GenieZone, LK/AEE et le noyau. Si bl2_ext lui-même n’est pas authentifié, le reste de la chaîne est trivialement contourné.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="root-cause"></span>Cause première

Sur les appareils concernés, Preloader n’impose pas l’authentification de la partition bl2_ext lorsque seccfg indique un état « déverrouillé ». Cela permet de flasher un bl2_ext contrôlé par un attaquant, qui s’exécute au niveau EL3.

Dans bl2_ext, la fonction de stratégie de vérification peut être modifiée pour indiquer systématiquement que la vérification n’est pas nécessaire (ou qu’elle réussit toujours), ce qui force la chaîne de démarrage à accepter les images TEE/GZ/LK/noyau non signées. Comme cette modification s’exécute au niveau EL3, elle est efficace même si les composants en aval effectuent leurs propres contrôles.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-exploit-chain"></span>Chaîne d’exploitation pratique

1. Récupérer les partitions du chargeur de démarrage (Preloader, bl2_ext, LK/AEE, etc.) à partir de paquets OTA/de micrologiciel, par lecture EDL/DA ou par extraction matérielle.
2. Repérer la routine de vérification de bl2_ext et la modifier pour qu’elle ignore ou accepte toujours la vérification.
3. Flasher le bl2_ext modifié au moyen de fastboot, de DA ou d’autres canaux de maintenance encore autorisés sur les appareils déverrouillés.
4. Redémarrer ; Preloader saute vers le bl2_ext modifié au niveau EL3, qui charge alors des images en aval non signées (TEE/GZ/LK/noyau modifiés) et désactive l’application de la vérification des signatures.<sup>[[1]](#references)</sup>

Si l’appareil est configuré comme verrouillé (seccfg locked), Preloader est censé vérifier bl2_ext. Dans cette configuration, cette attaque échouera, sauf si une autre vulnérabilité permet de charger un bl2_ext non signé.

## <span class="translation-source-anchor" id="triage-expdb-boot-logs"></span>Triage (journaux de démarrage expdb)

- Extraire les journaux de démarrage/expdb autour du chargement de bl2_ext. Si `img_auth_required = 0` et que le temps de vérification du certificat est d’environ 0 ms, la vérification est probablement ignorée.<sup>[[1]](#references)</sup>

Extrait de journal :

```
[PART] img_auth_required = 0
[PART] Image with header, name: bl2_ext, addr: FFFFFFFFh, mode: FFFFFFFFh, size:654944, magic:58881688h
[PART] part: lk_a img: bl2_ext cert vfy(0 ms)
```

- Certains appareils ignorent la vérification de bl2_ext même lorsqu’ils sont verrouillés ; les chemins du chargeur de démarrage secondaire lk2 présentent la même lacune. Si, après une OTA, Preloader journalise `img_auth_required = 1` pour bl2_ext alors que l’appareil est déverrouillé, l’application de la vérification a probablement été rétablie.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="verification-logic-locations"></span>Emplacements de la logique de vérification

- La vérification concernée se trouve généralement dans l’image bl2_ext, au sein de fonctions nommées de façon similaire à `verify_img` ou `sec_img_auth`.
- La version modifiée force la fonction à renvoyer un succès ou à contourner complètement l’appel de vérification.<sup>[[1]](#references)</sup>

Exemple d’approche de modification (conceptuelle) :
- Localisez la fonction qui appelle `sec_img_auth` pour les images TEE, GZ, LK et kernel.
- Remplacez son corps par un stub qui renvoie immédiatement un succès, ou écrasez le branchement conditionnel qui gère l’échec de la vérification.

Veillez à ce que la modification préserve la configuration de la pile et du cadre de pile, et renvoie aux fonctions appelantes les codes d’état attendus.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="fenrir-poc-workflow-nothingcmf"></span>Flux de travail de la PoC Fenrir (Nothing/CMF)

Fenrir est une boîte à outils de référence pour modifier le micrologiciel et corriger ce problème (prise en charge complète du Nothing Phone (2a) ; prise en charge partielle du CMF Phone 1).<sup>[[1]](#references)</sup> En bref :
- Placez l’image du chargeur de démarrage de l’appareil à l’emplacement `bin/<device>.bin`.
- Créez une image modifiée qui désactive la politique de vérification de bl2_ext.
- Flashez la charge utile obtenue (un utilitaire fastboot est fourni).

```bash
./build.sh pacman                    # build from bin/pacman.bin
./build.sh pacman /path/to/boot.bin  # build from a custom bootloader path
./flash.sh                           # flash via fastboot
```

Utilisez un autre canal de flashage si fastboot n’est pas disponible.

## <span class="translation-source-anchor" id="el3-patching-notes"></span>Remarques sur la modification d’EL3

- bl2_ext s’exécute en ARM EL3. Un plantage à ce niveau peut rendre un appareil inutilisable jusqu’à son reflashage via EDL/DA ou des points de test.
- Utilisez les journaux/UART propres à la carte pour valider le chemin d’exécution et diagnostiquer les plantages.
- Conservez des sauvegardes de toutes les partitions modifiées et effectuez d’abord les tests sur du matériel dont vous pouvez vous passer.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="implications"></span>Conséquences

- Exécution de code en EL3 après le Preloader et effondrement complet de la chaîne de confiance pour le reste du processus de démarrage.
- Possibilité de démarrer un TEE/GZ/LK/Kernel non signé, en contournant les exigences de démarrage sécurisé/vérifié et en permettant une compromission persistante.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="device-notes"></span>Remarques sur les appareils

- Prise en charge confirmée : Nothing Phone (2a) (Pacman)
- Fonctionne, d’après les informations disponibles (prise en charge incomplète) : CMF Phone 1 (Tetris)
- Observation : le Vivo X80 Pro n’aurait pas vérifié bl2_ext, même lorsqu’il était verrouillé<sup>[[1]](#references)</sup>
- NothingOS 4 stable (BP2A.250605.031.A3, nov. 2025) a réactivé la vérification de bl2_ext ; fenrir `pacman-v2.0` rétablit le contournement en combinant le Preloader bêta avec un LK modifié<sup>[[3]](#references)</sup>
- La couverture du secteur met en évidence d’autres fournisseurs basés sur lk2 qui expédient la même faille logique ; attendez-vous donc à d’autres recoupements parmi les versions MTK de 2024–2025.<sup>[[2]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="mtk-da-readback-and-seccfg-manipulation-with-penumbra"></span>Lecture de données DA et manipulation de seccfg sur MTK avec Penumbra

Penumbra est une crate/bibliothèque Rust, une CLI et une TUI qui automatise l’interaction avec le preloader/bootrom MTK via USB pour les opérations en mode DA. Avec un accès physique à un appareil vulnérable (extensions DA autorisées), l’outil peut détecter le port USB MTK, charger un blob Download Agent (DA) et envoyer des commandes privilégiées, comme le déverrouillage de seccfg et la lecture des partitions.<sup>[[5]](#references)</sup>

- **Configuration de l’environnement et des pilotes** : sous Linux, installez `libudev`, ajoutez l’utilisateur au groupe `dialout` et créez des règles udev, ou lancez le programme avec `sudo` si le nœud de périphérique n’est pas accessible. La prise en charge de Windows n’est pas fiable ; elle ne fonctionne parfois qu’après le remplacement du pilote MTK par WinUSB à l’aide de Zadig (selon les recommandations du projet).
- **Procédure** : lisez une charge utile DA (par exemple `std::fs::read("../DA_penangf.bin")`), recherchez le port MTK avec `find_mtk_port()`, puis créez une session à l’aide de `DeviceBuilder::with_mtk_port(...).with_da_data(...)`. Une fois que `init()` a effectué la négociation et recueilli les informations sur l’appareil, vérifiez les protections dans les champs de bits de `dev_info.target_config()` (bit 0 activé → SBC activé). Passez en mode DA et tentez `set_seccfg_lock_state(LockFlag::Unlock)` — cette opération ne réussit que si l’appareil accepte les extensions. Les partitions peuvent être extraites avec `read_partition("lk_a", &mut progress_cb, &mut writer)` pour une analyse ou une modification hors ligne.
- **Impact sur la sécurité** : le déverrouillage réussi de seccfg rétablit les possibilités de flashage d’images de démarrage non signées, ce qui permet des compromissions persistantes, comme la modification EL3 de bl2_ext décrite ci-dessus. La lecture des partitions fournit des éléments de micrologiciel utiles à la rétro-ingénierie et à la création d’images modifiées.

<details>
<summary>Session DA Rust + déverrouillage de seccfg + extraction de partition (Penumbra)</summary>

```rust
use tokio::fs::File;
use anyhow::Result;
use penumbra::{DeviceBuilder, LockFlag, find_mtk_port};
use tokio::io::{AsyncWriteExt, BufWriter};

#[tokio::main]
async fn main() -> Result<()> {
    let da = std::fs::read("../DA_penangf.bin")?;
    let mtk_port = loop {
        if let Some(port) = find_mtk_port().await {
            break port;
        }
    };

    let mut dev = DeviceBuilder::default()
        .with_mtk_port(mtk_port)
        .with_da_data(da)
        .build()?;

    dev.init().await?;
    let cfg = dev.dev_info.target_config().await;
    println!("SBC: {}", (cfg & 0x1) != 0);

    dev.set_seccfg_lock_state(LockFlag::Unlock).await?;

    let mut progress = |_read: usize, _total: usize| {};
    let mut writer = BufWriter::new(File::create("lk_a.bin")?);
    dev.read_partition("lk_a", &mut progress, &mut writer).await?;
    writer.flush().await?;
    Ok(())
}
```
</details>

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Fenrir – Contournement du démarrage sécurisé bl2_ext de MediaTek (preuve de concept)](https://github.com/R0rt1z2/fenrir)
- [2] [Cyber Security News – Publication d’une preuve de concept d’exploitation d’une vulnérabilité permettant l’exécution de code sur un Nothing Phone](https://cybersecuritynews.com/nothing-phone-code-execution-vulnerability/)
- [3] [Version pacman-v2.0 de Fenrir (ensemble d’outils de contournement de NothingOS 4)](https://github.com/R0rt1z2/fenrir/releases/tag/pacman-v2.0)
- [4] [The Cyber Express – La preuve de concept Fenrir contourne le démarrage sécurisé sur Nothing Phone 2a/CMF1](https://thecyberexpress.com/fenrir-poc-for-nothing-phone-2a-cmf1/)
- [5] [Penumbra – Outils de flashage/lecture DA et de gestion de seccfg sur MTK](https://github.com/shomykohai/penumbra)

{{#include ../../banners/hacktricks-training.md}}
