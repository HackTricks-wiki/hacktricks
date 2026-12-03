# <span class="translation-source-anchor" id="whatsapp-prekey-bundle-depletion-and-refill-side-channel"></span>Épuisement et réapprovisionnement du lot de préclés WhatsApp : canal auxiliaire

{{#include ../banners/hacktricks-training.md}}

WhatsApp stocke une clé d’identité, une préclé signée et une réserve de préclés à usage unique pour chaque appareil. La récupération du lot d’un appareil consomme une préclé à usage unique stockée sur le serveur, même si le demandeur n’envoie aucun message. Cela fournit à un attaquant possédant un compte WhatsApp et le numéro de téléphone cible une sonde **côté serveur** , distincte de la [mesure du délai des accusés de réception côté client](side-channel-attacks-on-messaging-protocols.md). L’absence d’une préclé à usage unique affaiblit également la confidentialité persistante des messages *initiaux* d’une session nouvellement établie ; elle n’expose pas à elle seule les textes en clair.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="inspect-a-targets-device-bundles"></span>Examiner les lots de préclés d’une cible

L’[outil Prekey Pogo](https://github.com/sbaresearch/prekey-pogo) s’associe comme session compagnon WhatsApp et permet d’interroger **manuellement** les appareils et les préclés. Associez-le à un compte de test, puis utilisez ses commandes interactives `target`, `devices`, `prekey` (appareil principal) et `combine` (tous les appareils). L’outil publié omet délibérément les fonctions d’épuisement automatisé et de saturation du serveur.<sup>[[1]](#references)[[3]](#references)</sup>

```bash
git clone https://github.com/sbaresearch/prekey-pogo
cd prekey-pogo
./setup.sh
go run .
```

Pour chaque réponse, notez le JID de l’appareil, l’horodatage du lot `t`, l’ID de la préclé signée `skey.id` et la présence ou non de la préclé à usage unique `key.id`. L’ID d’appareil `0` correspond au téléphone ; les ID non nuls correspondent aux appareils compagnons. Dans les implémentations testées pour l’article, l’ID initial de la préclé signée permet aussi de distinguer certains clients : Android commence à `0`, iOS et macOS utilisent une valeur aléatoire, tandis que WhatsApp Web et WhatsApp Desktop pour Windows commencent à `1`. Considérez cela comme une empreinte d’implémentation, et non comme une règle de protocole immuable.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="turn-refills-into-an-online-status-oracle"></span>Faire des réapprovisionnements un oracle de statut en ligne

Commencez par effectuer un étalonnage sur un appareil que vous contrôlez : demandez son lot à plusieurs reprises jusqu’à ce que le serveur cesse de renvoyer une préclé à usage unique `key`, en notant le dernier horodatage et les derniers ID de clé. Pour un appareil cible, répétez l’épuisement et effectuez une nouvelle requête après un intervalle contrôlé : une nouvelle clé à usage unique et un horodatage de lot plus récent indiquent que l’appareil a téléversé un nouveau lot. Lors des tests WhatsApp rapportés, le serveur a demandé un réapprovisionnement lorsqu’il restait moins de 11 clés, et les clients ont téléversé 812 nouvelles clés. Appliquez la procédure à chaque JID d’appareil pour distinguer le téléphone des appareils compagnons. Un réapprovisionnement tardif **suggère** seulement qu’un appareil est hors ligne : la planification des tâches en arrière-plan, une perte de réseau et la latence de réapprovisionnement propre au client peuvent produire la même observation. Contrairement à un RTT d’accusé de réception, cette sonde ne nécessite ni la remise d’un texte chiffré ni un accusé de réception du côté de la victime.<sup>[[1]](#references)[[2]](#references)</sup>

Chaque requête consomme une clé à usage unique ; un oracle durable nécessite donc un client personnalisé capable de récupérer des préclés à répétition. L’outil public ne fait que démontrer des requêtes manuelles. Maintenir la réserve vide peut amener d’autres utilisateurs à établir de nouvelles sessions sans préclé à usage unique. Cela réduit la confidentialité persistante des messages initiaux jusqu’à une nouvelle étape du ratchet, mais l’exploitation de textes chiffrés enregistrés nécessite également d’accéder aux textes chiffrés E2EE, puis de compromettre les clés privées pertinentes à long et moyen terme. Les sessions déjà établies ne sont pas automatiquement rétrogradées.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Prekey Pogo : étude des problèmes de sécurité et de confidentialité dans le mécanisme de négociation de WhatsApp](https://www.usenix.org/system/files/woot25-gegenhuber.pdf)
- [2] [Le protocole d’accord de clés X3DH](https://signal.org/docs/specifications/x3dh/)
- [3] [Artefacts Prekey Pogo](https://github.com/sbaresearch/prekey-pogo)
{{#include ../banners/hacktricks-training.md}}
