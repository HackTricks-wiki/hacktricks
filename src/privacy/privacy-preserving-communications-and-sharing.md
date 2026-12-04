# <span class="translation-source-anchor" id="privacy-preserving-communications-and-sharing"></span>Communications et partage préservant la confidentialité

{{#include ../banners/hacktricks-training.md}}

Le chiffrement de bout en bout protège le contenu. Il ne masque pas automatiquement le compte, le numéro de téléphone, le graphe des contacts, l’adresse IP, le jeton de notification push, l’aperçu des notifications, le moment des échanges, les métadonnées des fichiers ni le comportement des destinataires. Choisissez un outil en fonction des métadonnées qu’il supprime et des observateurs qu’il introduit.

En matière de fuites de métadonnées propres aux messageries, [le minutage des accusés de réception](../generic-methodologies-and-resources/side-channel-attacks-on-messaging-protocols.md) permet d’inférer l’activité des clients et leur localisation sur WhatsApp, Signal et Threema, tandis que [l’épuisement des lots de préclés WhatsApp](../generic-methodologies-and-resources/whatsapp-prekey-bundle-side-channel.md) constitue un oracle de rechargement distinct côté serveur, qui ne nécessite pas que des messages soient livrés.

## <span class="translation-source-anchor" id="compare-communication-models"></span>Comparer les modèles de communication

| Tool/model | Propriété utile | Observateurs et limites persistants |
|---|---|---|
| Signal | Chiffrement de bout en bout éprouvé ; les noms d’utilisateur permettent d’engager le contact sans partager son numéro ; l’expéditeur scellé réduit les métadonnées visibles par le service | Un numéro de téléphone est requis pour l’inscription ; le service, le fournisseur de notifications push, les contacts et les terminaux conservent certaines informations |
| SimpleX | Aucun identifiant utilisateur global ; files d’attente par contact ; transport Tor facultatif | Minutage et transport via relais, service de notifications push, invitations et terminaux ; écosystème plus récent et plus restreint |
| Briar | Synchronisation directe ; Tor lorsque l’appareil est en ligne ; Bluetooth/Wi-Fi hors ligne ; aucun stockage central des messages | Contacts et terminaux ; observateurs locaux des transmissions radio ; conçu principalement pour Android ; les deux parties doivent être disponibles ou utiliser Mailbox |
| OnionShare | Partage direct de fichiers, réception, clavardage ou hébergement de site via un service onion temporaire ; aucun fournisseur de stockage | L’ordinateur de l’expéditeur fait office de service ; toute personne disposant du lien peut y accéder ; le minutage et les terminaux restent visibles |
| fichier chiffré de `age` | Chiffrement simple avec la clé du destinataire, indépendant du transport | Le transport voit l’expéditeur, le destinataire, le minutage et la taille ; les noms de fichiers, les métadonnées d’archive et les terminaux restent visibles |
| Courriel ordinaire + TLS | Chiffrement du canal entre serveurs | Les deux fournisseurs de messagerie peuvent généralement lire le contenu et conserver les métadonnées de routage et de compte |

## <span class="translation-source-anchor" id="signal-private-contact-without-number-disclosure"></span>Signal : contacter quelqu’un en privé sans divulguer son numéro

Les noms d’utilisateur Signal permettent d’entamer une conversation sans révéler le numéro de téléphone de l’utilisateur au nouveau contact, mais un numéro de téléphone reste nécessaire pour s’inscrire.<sup>[[1]](#references)</sup> L’expéditeur scellé constitue une protection supplémentaire des métadonnées, et non une protection contre toute corrélation fondée sur l’adresse IP ou le minutage.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="workflow"></span>Flux de travail

1. Installez Signal depuis la boutique d’applications ou le site officiel du projet, et mettez d’abord le système d’exploitation à jour.
2. Inscrivez-vous avec un numéro que vous êtes légalement autorisé à utiliser. N’utilisez pas de numéros loués pour recevoir des SMS d’activation, le numéro d’une autre personne ni un compte fournisseur obtenu sous une fausse identité.
3. Dans **Paramètres → Confidentialité → Numéro de téléphone**, choisissez qui peut voir le numéro et qui peut retrouver le compte à l’aide du numéro, en fonction du modèle de menace.
4. Créez un nom d’utilisateur pour être trouvé par de nouveaux contacts. Partagez son lien ou code QR exact par un canal déjà authentifié ; les noms d’utilisateur peuvent changer et ne correspondent pas au nom du profil.
5. Désactivez l’importation des contacts et les autorisations correspondantes si le confort ne justifie pas le risque de recoupement, et ajoutez les contacts manuellement lorsque la plateforme le permet.
6. Ouvrez les détails du contact et comparez le numéro de sécurité ou le code QR en personne ou par un second canal avant d’échanger du contenu sensible.
7. Vérifiez les appareils associés, le verrouillage de l’inscription ou le code PIN, les aperçus des notifications, la sécurité de l’écran, le relais des appels, les paramètres par défaut des messages éphémères et le fonctionnement des sauvegardes.
8. Envoyez un message et passez un appel de test sans contenu sensible. Vérifiez les traces sur les écrans verrouillés, les ordinateurs, les objets connectés et les notifications dans le cloud, des deux côtés.
9. Considérez tout changement de numéro de sécurité ou tout appareil associé inattendu comme un motif d’enquête, et non comme une alerte à écarter automatiquement.

N’associez pas une photo de profil, une biographie, des appartenances à des groupes ou un emploi du temps sous pseudonyme à un contexte Signal permettant de vous identifier.

## <span class="translation-source-anchor" id="simplex-per-contact-connections-without-a-global-identifier"></span>SimpleX : des connexions par contact sans identifiant global

SimpleX achemine les messages par des files d’attente unidirectionnelles et n’attribue pas d’identifiant utilisateur à l’échelle du réseau. Sa propre politique décrit néanmoins les sessions de transport, les données temporaires des serveurs, les compromis liés aux notifications push et la responsabilité de l’utilisateur concernant ses appareils.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-1"></span>Flux de travail

1. Téléchargez un client maintenu depuis le site officiel du projet ou sa boutique, et vérifiez l’éditeur. Utilisez un profil distinct du système d’exploitation ou de l’application lorsque les identités ne doivent pas être mélangées.
2. Créez un profil **local** avec un nom d’affichage et une image adaptés au contexte. Supprimer l’application sans sauvegarde peut entraîner la perte du profil et des connexions.
3. Au premier lancement, choisissez délibérément le mode de notification. Les notifications push mobiles instantanées peuvent exposer des métadonnées supplémentaires aux infrastructures d’Apple et de Google.
4. Créez un lien d’invitation à usage unique pour un seul contact. Transférez-le par un canal authentifié ; toute personne qui obtient une invitation encore valide peut essayer de l’utiliser.
5. Après la connexion, ouvrez les détails du contact et comparez le code de sécurité en personne ou par un canal indépendant et vérifié.<sup>[[4]](#references)</sup>
6. Utilisez un profil incognito distinct pour chaque groupe lorsque cette option est prise en charge, plutôt que de réutiliser le même profil dans des groupes sans lien entre eux.
7. Configurez le transport Tor pris en charge par le client si vous ne souhaitez pas que le réseau local ou le serveur voie l’adresse IP directe. Vérifiez la connexion après la modification ; ne forcez pas un proxy système non pris en charge.
8. Vérifiez les accusés de réception, les aperçus de liens, les appels, les téléchargements automatiques et l’exportation/la sauvegarde de la base de données. Chacun de ces éléments modifie les métadonnées ou l’exposition des terminaux.
9. Testez la récupération sur un appareil de réserve isolé, sans exécuter de copie du profil en production ; le projet avertit que des copies simultanées peuvent perturber les conversations.

L’absence d’identifiant global n’empêche pas un contact d’identifier l’utilisateur à partir du contenu, de la réutilisation du profil, de la transmission d’invitations, du timing ou du graphe social.

## <span class="translation-source-anchor" id="briar-direct-and-disruption-resistant-messaging"></span>Briar : messagerie directe et résistante aux perturbations

Briar synchronise directement les appareils, via Tor lorsque la connexion Internet est disponible et via Bluetooth/Wi-Fi lors des coupures locales. Le modèle de menace officiel ne suppose qu’une surveillance adversaire limitée des communications radio à courte portée ; les connexions sans fil locales ne sont donc pas invisibles.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-2"></span>Flux de travail

1. Installez Briar depuis sa distribution officielle et vérifiez la source du paquet. Utilisez un appareil Android pris en charge et doté des dernières mises à jour de sécurité.
2. Créez un compte local avec un pseudonyme unique adapté au contexte et un mot de passe robuste. Il n’existe aucun moyen de réinitialiser le mot de passe ; vérifiez que le secret de déverrouillage peut être récupéré.
3. Ajoutez des contacts en personne en scannant les codes QR de chacun, si possible. Cela authentifie le contact et évite d’envoyer un lien par un canal susceptible d’être corrélé.
4. Dans les paramètres de connectivité, activez uniquement les moyens de communication nécessaires : Tor/Internet, Wi-Fi et/ou Bluetooth. Désactivez les radios locales lorsque vous n’en avez pas besoin.
5. Pour la remise asynchrone des messages, envisagez Briar Mailbox sur un appareil dédié et alimenté en permanence ; répertoriez-le et protégez-le physiquement comme un serveur de messagerie.
6. Envoyez un message de test sans risque lorsque l’accès à Internet est disponible, puis testez le scénario de coupure prévu, avec Internet désactivé dans un lieu dont le propriétaire vous a autorisé l’accès.
7. Examinez les sauvegardes Android, les aperçus de notifications, les captures d’écran et le contenu exporté. Le stockage local chiffré est exposé lorsque le terminal est déverrouillé ou compromis.
8. Supprimez les contacts/appareils perdus et abandonnez tout le contexte si l’appareil a été physiquement compromis ou si le mot de passe du compte a été compromis.

## <span class="translation-source-anchor" id="onionshare-direct-temporary-transfer"></span>OnionShare : transfert direct et temporaire

OnionShare exécute un service onion sur l’ordinateur de l’expéditeur/du destinataire ; les fichiers ne sont pas téléversés vers un fournisseur de stockage et le trafic est chiffré de bout en bout à l’intérieur de Tor.<sup>[[6]](#references)</sup> L’URL onion complète est un jeton d’accès et doit être protégée.

### <span class="translation-source-anchor" id="gui-file-sharing-workflow"></span>Procédure de partage de fichiers avec l’interface graphique

1. Installez OnionShare depuis sa distribution officielle signée, ainsi que Tor Browser du côté du destinataire.
2. Placez des **copies assainies** des fichiers dans un répertoire de préparation dédié. N’indiquez pas à OnionShare un répertoire personnel.
3. Ouvrez **Partager des fichiers**, ajoutez uniquement les fichiers préparés, laissez la clé privée/la protection d’accès activée et gardez l’option **Arrêter le partage après l’envoi des fichiers** activée pour un seul destinataire.
4. Démarrez le partage et envoyez l’URL onion complète par un canal E2EE déjà authentifié. Ne la collez pas dans un e-mail, un outil de suivi des problèmes ou un salon public.
5. Le destinataire ouvre l’URL dans Tor Browser, vérifie auprès de l’expéditeur que les noms et la taille des fichiers sont ceux attendus, puis les télécharge.
6. Pour garantir l’intégrité lorsque le fichier constitue la frontière de sécurité, les deux parties comparent une empreinte SHA-256 convenue à l’avance ou transmise séparément.
7. Vérifiez qu’OnionShare s’est arrêté après le téléchargement ; sinon, arrêtez-le manuellement et fermez l’application.
8. Supprimez la copie préparée conformément à la politique de conservation et vérifiez l’historique et les paramètres de journalisation d’OnionShare pour détecter toute divulgation involontaire de noms de fichiers.

### <span class="translation-source-anchor" id="cli-workflow"></span>Flux de travail en ligne de commande

L’interface officielle en ligne de commande accepte les fichiers comme arguments positionnels et s’arrête après le partage unique terminé par défaut. Sur un hôte où l’interface officielle en ligne de commande et Tor sont installés :

```bash
# Inspect the installed version and options first
onionshare-cli --help

# Share one sanitized file; stop after one hour even if unused
onionshare-cli --auto-stop-timer 3600 ./staging/report-clean.pdf
```

Transmettez l’URL complète obtenue de manière sécurisée. N’ajoutez pas `--public`, `--no-autostop-sharing`, de journalisation détaillée des noms de fichiers ni de mécanisme de persistance, sauf si le modèle de menace exige explicitement l’exposition qui en résulte.<sup>[[7]](#references)</sup>

Considérez les documents reçus comme hostiles. Ouvrez-les dans une machine virtuelle jetable ou un outil de rendu de type Dangerzone, plutôt que sur l’hôte lié à votre identité.

## <span class="translation-source-anchor" id="encrypt-a-file-independently-with-age"></span>Chiffrer un fichier séparément avec `age`

Le chiffrement indépendant du moyen de transport est utile lorsqu’un fournisseur de stockage ou de messagerie peut voir le fichier. Il ne masque pas l’expéditeur, le destinataire, la taille, l’heure ni le nom du fichier, à moins que ces éléments ne soient traités séparément.

### <span class="translation-source-anchor" id="recipient-setup"></span>Configuration du destinataire

```bash
# Creates a secret identity file; protect its permissions and backup
age-keygen -o recipient-identity.txt

# Derive a public recipient file safe to share
age-keygen -y recipient-identity.txt > recipient-public.txt
```

Vérifiez la chaîne publique du destinataire par un canal secondaire. L’expéditeur exécute ensuite :

```bash
age -R recipient-public.txt -o package.tar.age package.tar
```

Le destinataire déchiffre le fichier vers un nouveau chemin :

```bash
age --decrypt -i recipient-identity.txt -o package-restored.tar package.tar.age
```

L’interface officielle en ligne de commande avertit que `-o` écrase un fichier de sortie existant ; utilisez donc un nouveau répertoire et vérifiez le condensat ou le contenu avant de déplacer le fichier.<sup>[[8]](#references)</sup> N’envoyez jamais le fichier d’identité avec le texte chiffré.

## <span class="translation-source-anchor" id="reproducible-file-sanitization-pipeline"></span>Pipeline reproductible d’assainissement des fichiers

La suppression des métadonnées dépend du format. Conservez une copie originale chiffrée lorsque l’authenticité, l’analyse forensique ou la chaîne de possession est importante ; travaillez sur une copie.

### <span class="translation-source-anchor" id="jpeg-example"></span>Exemple JPEG

```bash
mkdir -p ./clean

# Inventory embedded metadata
exiftool -a -u -g1 ./original/photo.jpg

# Write a new JPEG while retaining color-profile/color-space information
exiftool -all= --icc_profile:all -tagsfromfile @ -colorspacetags \
  -o ./clean/photo.jpg ./original/photo.jpg

# Re-inspect the output
exiftool -a -u -g1 ./clean/photo.jpg
```

Cette méthode suit les recommandations plus sûres d’ExifTool pour les fichiers JPEG : supprimer aveuglément toutes les balises peut également supprimer des informations sur les couleurs.<sup>[[9]](#references)</sup> Examinez ensuite visuellement les pixels pour repérer les visages, les reflets, les écrans, les repères géographiques et les motifs de dommages ou de bruit distinctifs.

### <span class="translation-source-anchor" id="officepdf-workflow"></span>Flux de travail pour les documents Office et PDF

1. Conservez l’original modifiable chiffré et hors ligne, à l’écart du contexte de publication.
2. Supprimez les commentaires, les modifications suivies, les diapositives ou feuilles masquées, les fichiers intégrés, les modèles personnels et les propriétés du document dans l’application de création.
3. Exportez un nouveau PDF depuis un profil propre dédié ; ne passez pas par une imprimante cloud.
4. Examinez le document à l’aide d’outils adaptés au format et d’un outil de rendu visuel jetable :

```bash
exiftool -a -u -g1 ./clean/report.pdf
pdfinfo ./clean/report.pdf
```

5. Recherchez dans le rendu les noms, chemins d’accès, adresses e-mail et textes de révision. La rastérisation peut supprimer les structures actives, mais nuit à l’accessibilité et à la recherche, et ne supprime ni le contenu visible ni le style d’écriture.
6. Calculez le condensat du fichier final et transférez **uniquement** cette copie par le compartiment de publication.

## <span class="translation-source-anchor" id="privacy-pass-anonymous-authorization-for-service-designers"></span>Privacy Pass : autorisation anonyme pour les concepteurs de services

Privacy Pass sépare l’**émission** du jeton de sa **présentation**. Une origine peut apprendre qu’un client possède un jeton approuvé par un émetteur sans connaître l’interaction précise du client lors de l’émission. La réutilisation d’un jeton, des métadonnées uniques, le minutage ou la collusion peuvent réintroduire la possibilité de faire des liens entre ces éléments.<sup>[[10]](#references)</sup>

Modèle de déploiement sécurisé :

1. Définissez l’assertion que le jeton prouve (par exemple, l’admissibilité à une limitation du débit), et non une identité globale cachée.
2. Utilisez l’architecture et les protocoles d’émission normalisés ; n’implémentez pas la cryptographie à signature aveugle à partir de zéro.
3. Séparez l’administration de l’émetteur/de l’attestateur et celle de l’origine lorsque la propriété recherchée l’exige.
4. Réduisez au minimum les métadonnées publiques et privées des jetons et veillez à ce que les ensembles d’anonymat soient suffisamment grands.
5. Émettez des lots avant leur utilisation lorsque cela est possible, afin que l’heure d’émission ne corresponde pas de façon évidente à l’heure d’échange.
6. N’utilisez chaque jeton qu’une fois, validez le défi lié à l’origine et supprimez l’état des jetons expirés.
7. Veillez à ce que les cookies, la journalisation des adresses IP et les comptes d’application ne compromettent pas discrètement la protection de la vie privée assurée par les jetons.
8. Vérifiez si les journaux de l’émetteur et de l’origine permettent de rapprocher un événement contrôlé d’émission et d’échange à l’aide de l’horodatage, des métadonnées ou d’erreurs uniques.

Privacy Pass est une fonctionnalité de l’application, et non quelque chose qu’un utilisateur peut ajouter à n’importe quel compte.

## <span class="translation-source-anchor" id="communications-verification-checklist"></span>Liste de vérification de la sécurité des communications

- [ ] Le contact, l’invitation ou la clé a été authentifié de manière indépendante.
- [ ] L’exposition du numéro de téléphone, du nom d’utilisateur, du profil, des groupes et des contacts importés est comprise.
- [ ] Les observateurs directs des adresses IP, des relais, de Tor, des fournisseurs de notifications push et des communications radio locales sont répertoriés.
- [ ] Les aperçus des notifications, les appareils connectés, les ordinateurs de bureau associés et les sauvegardes ont été testés.
- [ ] Les fichiers ont été nettoyés, chiffrés si nécessaire et ouverts dans un environnement jetable.
- [ ] La récupération fonctionne sans relier des identités sans rapport entre elles.
- [ ] Les journaux, l’historique et les services de partage temporaires sont soumis à une règle de fermeture et de conservation.

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Signal — Confidentialité du numéro de téléphone et noms d’utilisateur](https://support.signal.org/hc/en-us/articles/6829998083994-Phone-Number-Privacy-and-Usernames-Deeper-Dive)
- [2] [Signal — Expéditeur scellé](https://signal.org/blog/sealed-sender/)
- [3] [SimpleX — Politique de confidentialité et conditions d’utilisation](https://simplex.chat/privacy/) et [Conception du protocole](https://simplex.chat/docs/simplex.html)
- [4] [SimpleX — Guide sur la confidentialité et la sécurité](https://simplex.chat/docs/guide/privacy-security.html)
- [5] [Briar — Fonctionnement](https://briarproject.org/how-it-works/) et [Démarrage rapide](https://briarproject.org/quick-start/)
- [6] [OnionShare — Conception de la sécurité](https://docs.onionshare.org/2.6/en/security.html)
- [7] [OnionShare 2.6.3 — Utilisation avancée et interface en ligne de commande](https://docs.onionshare.org/2.6.3/en/advanced.html)
- [8] [`age` — interface en ligne de commande officielle et utilisation](https://github.com/FiloSottile/age)
- [9] [FAQ d’ExifTool — Suppression sécurisée des métadonnées](https://exiftool.org/faq.html#Q32)
- [10] [RFC 9576 — Architecture de Privacy Pass](https://www.rfc-editor.org/rfc/rfc9576.html), [RFC 9577 — Authentification HTTP](https://www.rfc-editor.org/rfc/rfc9577.html), et [RFC 9578 — Protocoles d’émission](https://www.rfc-editor.org/rfc/rfc9578.html)
{{#include ../banners/hacktricks-training.md}}
