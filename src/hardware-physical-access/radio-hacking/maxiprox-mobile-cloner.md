# <span class="translation-source-anchor" id="building-a-portable-hid-maxiprox-125-khz-mobile-cloner"></span>Construire un cloneur mobile portable HID MaxiProx 125 kHz

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="goal"></span>Objectif
Transformez un lecteur longue portée HID MaxiProx 5375 alimenté sur secteur, fonctionnant à 125 kHz, en un cloneur de badges alimenté par batterie et déployable sur le terrain, qui collecte discrètement les cartes de proximité lors d’évaluations de la sécurité physique.

La conversion présentée ici s’appuie sur la série de recherches de TrustedSec « Let’s Clone a Cloner – Part 3: Putting It All Together » et tient compte des aspects mécaniques, électriques et RF afin que l’appareil final puisse être glissé dans un sac à dos et utilisé immédiatement sur place.<sup>[[1]](#references)</sup>

> [!warning]
> La manipulation d’équipements alimentés sur secteur et de batteries externes lithium-ion peut être dangereuse. Vérifiez chaque connexion **avant** de mettre le circuit sous tension et conservez les antennes, le câble coaxial et les plans de masse exactement comme dans la conception d’origine afin d’éviter de désaccorder le lecteur.

## <span class="translation-source-anchor" id="bill-of-materials-bom"></span>Nomenclature (BOM)

* Lecteur HID MaxiProx 5375 (ou tout lecteur longue portée HID Prox® 12 V)
* ESP RFID Tool v2.2 (renifleur/enregistreur Wiegand basé sur ESP32)
* Module déclencheur USB-PD (Power Delivery) capable de négocier 12 V à ≥3 A
* Batterie externe USB-C de 100 W (sortie avec profil PD 12 V)
* Fil de câblage à gaine silicone de calibre 26 AWG – rouge/blanc
* Interrupteur à bascule SPST à montage sur panneau (pour couper le bip)
* Protection d’interrupteur NKK AT4072 / capuchon anti-déclenchement accidentel
* Fer à souder, tresse à dessouder et pompe à dessouder
* Outils manuels adaptés à l’ABS : scie à chantourner, cutter, limes plates et demi-rondes
* Forets de 1/16″ (1,5 mm) et de 1/8″ (3 mm)
* Ruban adhésif double face 3 M VHB et colliers de serrage

## <span class="translation-source-anchor" id="1-power-sub-system"></span>1. Sous-système d’alimentation

1. Dessoudez et retirez la carte fille du convertisseur abaisseur d’origine, utilisée pour produire le 5 V destiné au circuit logique.
2. Fixez un déclencheur USB-PD à côté de l’ESP RFID Tool et faites passer le connecteur USB-C du déclencheur vers l’extérieur du boîtier.
3. Le déclencheur PD négocie une tension de 12 V avec la batterie externe et l’envoie directement au MaxiProx (le lecteur accepte nativement 10 à 14 V). Un rail secondaire de 5 V est prélevé sur la carte ESP pour alimenter d’éventuels accessoires.
4. Le bloc-batterie de 100 W est plaqué contre l’entretoise interne, de sorte qu’**aucun** câble d’alimentation ne passe au-dessus de l’antenne en ferrite, afin de préserver les performances RF.

## <span class="translation-source-anchor" id="2-beeper-kill-switch--silent-operation"></span>2. Interrupteur de coupure du bip – Fonctionnement silencieux

1. Repérez les deux pastilles du haut-parleur sur la carte logique du MaxiProx.
2. Nettoyez *les deux* pastilles à la tresse à dessouder, puis ressoudez uniquement la pastille **négative** .
3. Soudez des fils de calibre 26 AWG (blanc = négatif, rouge = positif) aux pastilles du buzzer et faites-les passer par une fente nouvellement découpée jusqu’à un interrupteur SPST à montage sur panneau.
4. Lorsque l’interrupteur est ouvert, le circuit du buzzer est coupé et le lecteur fonctionne dans un silence complet — idéal pour récolter discrètement des badges.
5. Installez un capuchon de sécurité à ressort NKK AT4072 sur le levier. Agrandissez soigneusement l’alésage à l’aide d’une scie à chantourner et d’une lime jusqu’à ce que le capuchon s’enclenche sur le corps de l’interrupteur. Le protège-interrupteur évite toute activation accidentelle dans un sac à dos.

## <span class="translation-source-anchor" id="3-enclosure--mechanical-work"></span>3. Boîtier et travaux mécaniques

• Utilisez une pince coupante à ras, puis un couteau et une lime pour *retirer* la « bosse » interne en ABS afin que la grosse batterie USB-C repose à plat sur l’entretoise.
• Creusez deux rainures parallèles dans la paroi du boîtier pour le câble USB-C ; cela maintient la batterie en place et élimine tout mouvement/vibration.
• Créez une ouverture rectangulaire pour le bouton **d’alimentation** de la batterie :
  1. Fixez un gabarit en papier à l’emplacement voulu avec du ruban adhésif.
  2. Percez des trous pilotes de 1/16″ dans les quatre coins.
  3. Agrandissez-les avec un foret de 1/8″.
  4. Reliez les trous à l’aide d’une scie à chantourner, puis finissez les bords avec une lime.  
  ✱  Un outil rotatif Dremel a été *écarté* – la fraise à grande vitesse fait fondre l’ABS épais et laisse un bord disgracieux.

## <span class="translation-source-anchor" id="4-final-assembly"></span>4. Assemblage final

1. Réinstallez la carte logique MaxiProx et ressoudez le câble coaxial SMA à la pastille de masse du circuit imprimé du lecteur.
2. Fixez l’ESP RFID Tool et le déclencheur USB-PD avec du ruban adhésif 3M VHB.
3. Attachez tout le câblage avec des serre-câbles, en éloignant **nettement** les fils d’alimentation de la boucle d’antenne.
4. Serrez les vis du boîtier jusqu’à ce que la batterie soit légèrement comprimée ; la friction interne empêche le bloc de bouger lorsque l’appareil recule après chaque lecture de carte.

## <span class="translation-source-anchor" id="5-range--shielding-tests"></span>5. Tests de portée et de blindage

* Avec une carte de test **Pupa** de 125 kHz, le duplicateur portable a obtenu des lectures fiables à **≈ 8 cm** en champ libre — comme lorsqu’il est alimenté sur secteur.<sup>[[1]](#references)</sup>
* Placer le lecteur dans une boîte métallique à parois minces (pour simuler un comptoir d’accueil de banque) a réduit la portée à ≤ 2 cm, confirmant que les boîtiers métalliques massifs font office de blindages RF efficaces.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="usage-workflow"></span>Procédure d’utilisation

1. Chargez la batterie USB-C, branchez-la et basculez l’interrupteur d’alimentation principal.
2. (Facultatif) Ouvrez le protège-buzzer et activez le retour sonore lors des tests sur établi ; verrouillez-le avant toute utilisation discrète sur le terrain.
3. Passez devant le porteur du badge ciblé : le MaxiProx alimentera la carte et l’ESP RFID Tool capturera le flux Wiegand.
4. Récupérez les identifiants capturés via Wi-Fi ou USB-UART, puis rejouez-les/clonez-les si nécessaire.

## <span class="translation-source-anchor" id="troubleshooting"></span>Dépannage

| Symptôme | Cause probable | Correction |
|---------|--------------|------|
| Le lecteur redémarre lorsqu’une carte est présentée | Le déclencheur PD a négocié 9 V au lieu de 12 V | Vérifiez les cavaliers du déclencheur / essayez un câble USB-C plus puissant |
| Aucune portée de lecture | Batterie ou câblage placé *au-dessus* de l’antenne | Réacheminez les câbles et gardez un dégagement de 2 cm autour de la boucle de ferrite |
| Le bippeur émet toujours un signal sonore | Interrupteur câblé sur le fil positif plutôt que sur le négatif | Déplacez l’interrupteur d’arrêt pour couper la piste **négative** du haut-parleur |

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Clonons un cloneur – Partie 3 (TrustedSec)](https://trustedsec.com/blog/lets-clone-a-cloner-part-3-putting-it-all-together)

{{#include ../../banners/hacktricks-training.md}}