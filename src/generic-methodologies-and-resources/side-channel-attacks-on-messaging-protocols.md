# <span class="translation-source-anchor" id="delivery-receipt-side-channel-attacks-in-e2ee-messengers"></span>Attaques par canal auxiliaire via les accusés de réception dans les messageries chiffrées de bout en bout

{{#include ../banners/hacktricks-training.md}}

Les accusés de réception sont indispensables dans les messageries modernes chiffrées de bout en bout (E2EE), car les clients doivent savoir quand un texte chiffré a été déchiffré afin de pouvoir supprimer l’état de ratchet et les clés éphémères. Le serveur transmet des blobs opaques ; les accusés de réception des appareils (deux coches) sont donc émis par le destinataire après le déchiffrement réussi. La mesure du temps aller-retour (RTT) entre une action déclenchée par un attaquant et l’accusé de réception correspondant révèle un canal temporel à haute résolution, qui divulgue l’état de l’appareil et la présence en ligne, et peut être exploité pour provoquer un déni de service furtif. Les déploiements « client-fanout » multi-appareils amplifient la fuite, car chaque appareil enregistré déchiffre la sonde et renvoie son propre accusé de réception.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="delivery-receipt-sources-vs-user-visible-signals"></span>Sources des accusés de réception et signaux visibles par l’utilisateur

Choisissez des types de message qui génèrent toujours un accusé de réception, sans laisser de trace dans l’interface de la victime. Le tableau ci-dessous récapitule les comportements confirmés empiriquement :<sup>[[1]](#references)</sup>

| Messagerie | Action | Accusé de réception | Notification de la victime | Remarques |
|-----------|--------|------------------|---------------------|-------|
| **WhatsApp** | Message texte | ● | ● | Toujours visible → utile uniquement pour amorcer l’état. |
| | Réaction | ● | ◐ (uniquement en réaction au message de la victime) | Les réactions à ses propres messages et leur suppression restent invisibles. |
| | Modification | ● | Notification push silencieuse selon la plateforme | Fenêtre de modification ≈ 20 min ; l’accusé de réception est tout de même envoyé après expiration. |
| | Supprimer pour tout le monde | ● | ○ | L’interface permet de le faire pendant environ 60 h, mais les paquets envoyés ensuite sont quand même acquittés. |
| **Signal** | Message texte | ● | ● | Mêmes limitations que WhatsApp. |
| | Réaction | ● | ◐ | Les réactions à soi-même sont invisibles pour la victime. |
| | Edit/Delete | ● | ○ | Le serveur impose une fenêtre d’environ 48 h, autorise jusqu’à 10 modifications, mais les paquets tardifs sont tout de même acquittés. |
| **Threema** | Message texte | ● | ● | Les accusés de réception multi-appareils sont agrégés : un seul RTT par sonde devient donc visible. |

Légende : ● = toujours, ◐ = conditionnel, ○ = jamais. Le comportement de l’interface dépendant de la plateforme est indiqué en ligne. Désactivez les accusés de lecture si nécessaire, mais les accusés de livraison ne peuvent pas être désactivés dans WhatsApp ou Signal.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="attacker-goals-and-models"></span>Objectifs et modèles d’attaquants

* **G1 – Empreinte de l’appareil :** Compter le nombre d’accusés de réception par sonde, regrouper les RTT pour déduire le système d’exploitation ou le client (Android, iOS ou ordinateur), et surveiller les transitions entre les états en ligne et hors ligne.
* **G2 – Surveillance comportementale :** Traiter la série de RTT à haute fréquence (≈ 1 Hz est stable) comme une série chronologique et en déduire si l’écran est allumé ou éteint, si l’application est au premier plan ou en arrière-plan, les heures de trajet ou de travail, etc.
* **G3 – Épuisement des ressources :** Maintenir éveillés les radios et processeurs de tous les appareils des victimes en envoyant des sondes silencieuses sans fin, afin d’épuiser la batterie et les données et de dégrader la qualité des appels vidéo.<sup>[[1]](#references)</sup>

Deux acteurs malveillants suffisent à décrire la surface d’abus :<sup>[[1]](#references)</sup>

1. **Compagnon inquiétant :** partage déjà une conversation avec la victime et abuse des réactions à soi-même, de la suppression de réactions ou de modifications/suppressions répétées liées à des identifiants de message existants.
2. **Inconnu sinistre :** crée un compte jetable et envoie des réactions faisant référence à des identifiants de message inexistants dans la conversation locale ; WhatsApp et Signal les déchiffrent et les accusent tout de même réception, même si l’interface ignore le changement d’état, de sorte qu’aucune conversation préalable n’est nécessaire.

## <span class="translation-source-anchor" id="tooling-for-raw-protocol-access"></span>Outils d’accès au protocole brut

S’appuyer sur des clients qui exposent suffisamment le protocole E2EE sous-jacent pour créer des paquets pris en charge hors des contraintes de l’interface et consigner des horodatages précis ; les identifiants de message arbitraires nécessitent de vérifier chaque implémentation :

* **WhatsApp :** [whatsmeow](https://github.com/tulir/whatsmeow) (API mult appareil WhatsApp Web en Go) documente l’envoi et la réception des accusés de livraison ; [Cobalt](https://github.com/Auties00/Cobalt) (API Web et mobile non officielle en Java/Kotlin) documente les opérations sur les messages, comme réagir, modifier et supprimer. Utilisez leurs API documentées plutôt que de supposer que chaque trame interne est exposée.<sup>[[3]](#references)[[4]](#references)</sup>
* **Signal :** [signal-cli](https://github.com/AsamK/signal-cli) expose des interfaces CLI, JSON-RPC et D-Bus, tandis que [libsignal-service-java](https://github.com/signalapp/libsignal-service-java) est une bibliothèque Java permettant de communiquer avec Signal.<sup>[[5]](#references)[[7]](#references)</sup> La syntaxe actuelle de `signal-cli` utilise `sendReaction RECIPIENT --target-author --target-timestamp` ; laissez `receive` ou `daemon` en cours d’exécution pour que les mises à jour du protocole continuent d’être traitées.<sup>[[6]](#references)</sup> Exemple de bascule de réaction à soi-même :
  ```bash
  signal-cli -a +12025550100 sendReaction +12025550123 --target-author +12025550100 \
      --target-timestamp 1712345678901 --emoji "👍"
  signal-cli -a +12025550100 sendReaction +12025550123 --target-author +12025550100 \
      --target-timestamp 1712345678901 --remove
  ```
* **Threema :** Les mesures de l’article Careless Whisper ont révélé que les accusés de réception sont synchronisés entre les appareils : un seul accusé par message est donc exposé, même dans une configuration multi-appareils.<sup>[[1]](#references)</sup>
* **PoC prêtes à l’emploi :** [device-activity-tracker](https://github.com/gommzystudio/device-activity-tracker) fournit des backends WhatsApp/Signal et utilise par défaut des sondes de suppression silencieuses, et distingue `active` de `standby` à l’aide d’un seuil fondé sur la médiane glissante (`RTT < 0.9 * median`).<sup>[[8]](#references)</sup> [careless-whisper-python](https://github.com/ctrlsam/careless-whisper-python) est une CLI plus légère, axée sur WhatsApp, avec `--delay`, `--concurrent`, des exportateurs CSV/Prometheus et une sortie compatible avec Grafana.<sup>[[9]](#references)</sup> Considérez ces deux outils comme des aides à la reconnaissance plutôt que comme des références protocolaires ; l’essentiel à retenir est qu’il suffit de très peu de code dès lors que l’on dispose d’un accès direct au client.

Lorsque des outils personnalisés ne sont pas disponibles, les clients officiels ou les outils de développement du navigateur peuvent tout de même déclencher des actions silencieuses et révéler le minutage du trafic chiffré ; les API brutes éliminent les délais de l’interface et permettent les opérations non valides.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="creepy-companion-silent-sampling-loop"></span>Complice inquiétant : boucle d’échantillonnage silencieuse

1. Choisissez dans la conversation un ancien message que vous avez écrit, afin que la victime ne voie jamais les bulles de « réaction » changer.
2. Alternez entre un emoji visible et une charge utile de réaction vide (encodée sous la forme `""` dans les protobufs WhatsApp ou `--remove` dans signal-cli). Chaque transmission produit un accusé de réception de l’appareil, même si l’interface de la victime ne change pas.
3. Horodatez l’envoi et l’arrivée de chaque accusé de réception. Une boucle à 1 Hz comme celle qui suit fournit indéfiniment des séries de RTT par appareil :
   ```python
   while True:
       send_reaction(msg_id, "👍")
       log_receipts()
       send_reaction(msg_id, "")  # removal
       log_receipts()
       time.sleep(0.5)
   ```
4. WhatsApp et Signal acceptant un nombre illimité de mises à jour de réaction, l’attaquant n’a jamais besoin de publier de nouveau contenu dans la conversation ni de se préoccuper des délais de modification.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="spooky-stranger-probing-arbitrary-phone-numbers"></span>Inconnu inquiétant : sonder des numéros de téléphone arbitraires

1. Créez un nouveau compte WhatsApp/Signal et récupérez les clés d’identité publiques correspondant au numéro ciblé (cette opération est effectuée automatiquement lors de la configuration de la session).
2. Créez un paquet de réaction faisant référence à un `message_id` aléatoire, inconnu des deux parties ; l’article indique que WhatsApp et Signal acceptent ces réactions et génèrent tout de même des accusés de réception.<sup>[[1]](#references)</sup>
3. Envoyez le paquet même s’il n’existe aucune conversation. Les appareils de la victime le déchiffrent, ne parviennent pas à retrouver le message d’origine, ignorent le changement d’état, mais accusent tout de même réception du texte chiffré entrant, renvoyant ainsi des accusés de réception d’appareil à l’attaquant.
4. Répétez l’opération en continu pour établir des séries de RTT sans conversation préalable ni notification visible.<sup>[[1]](#references)</sup>

Si vous devez d’abord découvrir quels numéros sont enregistrés ou souhaitez constituer à grande échelle un inventaire des appareils, combinez cette méthode avec des [oracles de découverte de contacts / d’enregistrement](../pentesting-web/registration-vulnerabilities.md), plutôt que de deviner manuellement des plages E.164 aléatoires.

Les travaux publiés sur la découverte de contacts montrent pourquoi cela compte sur le plan opérationnel : avec des tables précises de préfixes téléphoniques et des ressources modestes, les chercheurs ont pu interroger environ `10%` des numéros de mobile américains sur WhatsApp et `100%` sur Signal avant de passer au sondage ciblé.<sup>[[11]](#references)</sup> En pratique, le filtrage préalable des comptes actifs permet de concentrer le budget de sondes silencieuses sur les numéros qui déchiffreront effectivement les paquets.

Les versions récentes de WhatsApp proposent également `Settings -> Privacy -> Advanced -> Block unknown account messages`.<sup>[[10]](#references)</sup> Considérez cette option comme un limiteur de débit : la documentation du traqueur indique que WhatsApp bloque les messages en grand nombre provenant de comptes inconnus, sans toutefois préciser le seuil ; cette mesure n’empêche donc pas complètement les réactions de sondage.<sup>[[8]](#references)</sup>

## <span class="translation-source-anchor" id="recycling-edits-and-deletes-as-covert-triggers"></span>Réutiliser les modifications et suppressions comme déclencheurs discrets

* **Suppressions répétées :** Une fois un message supprimé pour tout le monde, les paquets de suppression suivants faisant référence au même `message_id` n’ont aucun effet dans l’interface, mais chaque appareil les déchiffre et les accuse tout de même réception.
* **Opérations hors délai :** WhatsApp impose dans l’interface des délais d’environ 60 h pour la suppression et 20 min pour la modification ; Signal impose un délai d’environ 48 h. Les messages de protocole forgés en dehors de ces délais sont ignorés sans notification sur l’appareil de la victime, mais des accusés de réception sont transmis : les attaquants peuvent donc sonder indéfiniment, longtemps après la fin de la conversation.
* **Charges utiles invalides :** L’article indique que les messages invalides peuvent tout de même être acquittés ; le comportement exact pour les corps malformés ou les ID purgés dépend de l’implémentation. Faites donc des tests avant de vous y fier.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="multi-device-amplification--fingerprinting"></span>Amplification multiappareil et empreinte numérique

* Sur WhatsApp et Signal, chaque appareil associé (téléphone, application de bureau, navigateur compagnon) déchiffre la sonde de manière indépendante et renvoie son propre accusé de réception. Le nombre d’accusés par sonde révèle le nombre exact d’appareils.<sup>[[1]](#references)</sup>
* Si un appareil est hors ligne, son accusé est mis en file d’attente et envoyé lors de sa reconnexion. Les interruptions révèlent donc les cycles de connexion et de déconnexion, voire les horaires de déplacement (par exemple, les accusés de l’ordinateur de bureau cessent pendant les trajets).
* Les distributions de RTT diffèrent selon la plateforme et l’environnement, car le système d’exploitation, le modèle, le client et les conditions réseau influent sur la temporisation. Regroupez les RTT (par exemple, avec k-means sur les caractéristiques de médiane et de variance) pour attribuer des étiquettes telles que « téléphone Android », « téléphone iOS », « ordinateur de bureau Electron », etc.
* Comme l’expéditeur doit récupérer l’inventaire des clés du destinataire avant le chiffrement, l’attaquant peut aussi observer l’association de nouveaux appareils ; une hausse soudaine du nombre d’appareils ou l’apparition d’un nouveau groupe de RTT constitue un indicateur fort.<sup>[[1]](#references)</sup>

**Empreinte basée sur les accusés de réception mis en file d’attente :** Envoyez plusieurs sondes avec des ID de message distincts alors que l’appareil cible est hors ligne. Lorsqu’il se reconnecte, corrélez les ID dans les accusés de réception de livraison renvoyés et vérifiez s’ils sont distincts ou regroupés dans un seul accusé, et si les ID regroupés conservent ou inversent l’ordre d’envoi. Dans les clients testés, WhatsApp sur Android/iOS a renvoyé des accusés de réception de livraison distincts, tandis que Web, Windows et macOS les ont regroupés ; macOS a inversé l’ordre des ID regroupés. Signal Desktop a regroupé les accusés, contrairement à ses clients mobiles. Cela permet de classer un client qui se reconnecte même lorsque les distributions de RTT se chevauchent. Ne confondez pas les accusés de réception de livraison avec les accusés de lecture, dont les règles de regroupement diffèrent.<sup>[[1]](#references)</sup>

Pour une sonde WhatsApp distincte qui lit les **réapprovisionnements de clés préliminaires côté serveur** sans livrer de messages, consultez [Canal auxiliaire de déplétion et de réapprovisionnement du bundle de clés préliminaires](whatsapp-prekey-bundle-side-channel.md).

## <span class="translation-source-anchor" id="sampling-cadence-queueing-and-stacked-receipts"></span>Cadence d’échantillonnage, mise en file d’attente et accusés regroupés

* **Tolérance aux rafales de WhatsApp :** Des mesures publiées indiquent que WhatsApp acceptait des rafales de réactions silencieuses allant jusqu’à une sonde toutes les `50 ms` sans mise en file d’attente côté serveur manifeste. C’est utile pour de courtes rafales d’étalonnage, un décompte rapide des appareils ou une montée en charge rapide d’une attaque par épuisement.
* **Mise en file d’attente à long terme dans Signal :** Signal tolère les rafales courtes, mais commence à mettre en file d’attente un trafic soutenu de plusieurs sondes par seconde. Pour une surveillance de longue durée, maintenez la cadence autour de `1 Hz` (ou moins) afin que chaque accusé reflète toujours l’état actuel de l’appareil plutôt que la vidange d’une file d’attente.
* **Artefacts à la reconnexion :** Lorsqu’un appareil revient en ligne, certains clients regroupent ou envoient rapidement plusieurs accusés retardés. Considérez ces rafales d’accusés de réception comme un marqueur de transition d’état plutôt que comme des échantillons RTT indépendants, sinon votre classificateur de regroupement / `active` vs `idle` sera surajusté au bruit de reconnexion.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="behaviour-inference-from-rtt-traces"></span>Déduction du comportement à partir des traces RTT

1. Échantillonnez à ≥1 Hz pour capturer les effets de l’ordonnancement du système d’exploitation. Avec WhatsApp sur iOS, les RTT <1 s sont fortement corrélés à un écran allumé/une application au premier plan, tandis que les RTT >1 s sont associés à un écran éteint/à une limitation en arrière-plan.
2. Créez des classificateurs simples (seuil ou k-means à deux groupes) qui étiquettent chaque RTT comme « actif » ou « inactif ». Regroupez les étiquettes en séquences pour déduire les heures de coucher, les trajets, les heures de travail ou les périodes d’activité de l’application compagnon sur ordinateur.
3. Corrélez des sondes simultanées vers chaque appareil pour voir quand les utilisateurs passent du mobile à l’ordinateur, quand les appareils compagnons se déconnectent et si l’application est limitée en débit par les notifications push ou par une socket persistante.
4. Dans les réseaux réels, évitez un seuil unique codé en dur de `1 s`. Initialisez chaque appareil avec une courte période de chauffe et maintenez une référence glissante (par exemple, la preuve de concept device-activity-tracker utilise `threshold = 0.9 * median RTT`) afin que les variations entre Wi-Fi et réseau cellulaire ne faussent pas le classificateur.<sup>[[1]](#references)[[8]](#references)</sup>

## <span class="translation-source-anchor" id="location-inference-from-delivery-rtt"></span>Inférence de localisation à partir du RTT de livraison

Le même mécanisme de mesure du temps peut être réutilisé pour déterminer où se trouve le destinataire, et pas seulement s'il est actif. Les travaux `Hope of Delivery` ont montré qu'un entraînement sur les distributions de RTT correspondant à des emplacements connus du destinataire permet ensuite à un attaquant de classer l'emplacement de la victime à partir des seules confirmations de livraison :<sup>[[2]](#references)</sup>

* Établissez une référence pour la même cible lorsqu'elle se trouve dans plusieurs lieux connus (domicile, bureau, campus, pays A ou pays B, etc.).
* Pour chaque lieu, recueillez de nombreux RTT de messages ordinaires et extrayez des caractéristiques simples, comme la médiane, la variance ou des catégories de percentiles.
* Lors de l'attaque réelle, comparez les nouvelles séries de sondes aux groupes appris. L'article indique que même des lieux situés dans la même ville peuvent souvent être distingués, avec une précision de `>80%` dans un scénario à 3 lieux.
* Cette méthode fonctionne mieux lorsque l'attaquant contrôle l'environnement d'envoi et envoie des sondes dans des conditions réseau similaires, car le trajet mesuré comprend le réseau d'accès du destinataire, la latence de réveil et l'infrastructure de la messagerie.<sup>[[2]](#references)</sup>

Contrairement aux attaques silencieuses par réaction, modification ou suppression décrites plus haut, l'inférence de localisation ne nécessite ni identifiants de message invalides ni paquets furtifs modifiant l'état. Des messages ordinaires avec des confirmations de livraison normales suffisent : le compromis est donc une discrétion moindre, mais une applicabilité plus large à différentes messageries.

## <span class="translation-source-anchor" id="stealthy-resource-exhaustion"></span>Épuisement furtif des ressources

Comme chaque sonde silencieuse doit être déchiffrée et acquittée, l'envoi continu de bascules de réaction, de modifications invalides ou de paquets de suppression pour tous crée un déni de service au niveau applicatif :<sup>[[1]](#references)</sup>

* Force l'émetteur-récepteur radio/le modem à émettre et recevoir chaque seconde → décharge notable de la batterie, surtout sur les téléphones inactifs.
* Génère du trafic montant et descendant qui consomme les forfaits de données mobiles et peut concurrencer des fonctions sensibles à la latence, comme les appels vidéo.<sup>[[1]](#references)</sup>
* Les charges utiles invalides de grande taille augmentent le travail de traitement, mais l'article indique que la cryptographie ne représente qu'une part négligeable de la consommation de la batterie.<sup>[[1]](#references)</sup>
* Sur WhatsApp, les réactions invalides acceptent beaucoup plus de données que ne le laisse penser un émoji ordinaire : des mesures publiées ont révélé une acceptation côté serveur pouvant atteindre environ `1 MB` par réaction.
* Les réactions surdimensionnées cessent de produire des accusés de réception fiables lorsque leur contenu dépasse environ `30 bytes`, mais elles sont tout de même transférées et traitées avant d'être rejetées. Gardez le contenu des réactions minuscule lorsque vous avez besoin d'ACK ; augmentez-le uniquement si l'objectif est un simple épuisement des ressources ou un transport unidirectionnel clandestin.
* Les mesures publiques ont atteint environ `3.7 MB/s` (`~13.3 GB/h`) de trafic sur l'appareil de la victime dans ce mode.



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Careless Whisper : exploiter les accusés de réception silencieux pour surveiller les utilisateurs des messageries instantanées mobiles](https://arxiv.org/html/2411.11194v4)
- [2] [Hope of Delivery : extraire la localisation des utilisateurs à partir des messageries instantanées mobiles](https://www.ndss-symposium.org/wp-content/uploads/2023-188-paper.pdf)
- [3] [whatsmeow](https://github.com/tulir/whatsmeow)
- [4] [Cobalt](https://github.com/Auties00/Cobalt)
- [5] [signal-cli](https://github.com/AsamK/signal-cli)
- [6] [page de manuel de signal-cli](https://github.com/AsamK/signal-cli/blob/master/man/signal-cli.1.adoc)
- [7] [libsignal-service-java](https://github.com/signalapp/libsignal-service-java)
- [8] [device-activity-tracker](https://github.com/gommzystudio/device-activity-tracker)
- [9] [careless-whisper-python](https://github.com/ctrlsam/careless-whisper-python)
- [10] [Comment bloquer un grand nombre de messages inconnus | Centre d’aide WhatsApp](https://faq.whatsapp.com/3379690015658337)
- [11] [Tous les numéros sont américains : abus à grande échelle de la découverte de contacts dans les messageries mobiles](https://www.ndss-symposium.org/ndss-paper/all-the-numbers-are-us-large-scale-abuse-of-contact-discovery-in-mobile-messengers/)
{{#include ../banners/hacktricks-training.md}}
