# <span class="translation-source-anchor" id="offensive-infrastructure-and-attribution-evasion"></span>Infrastructure offensive et évasion de l’attribution

{{#include ../banners/hacktricks-training.md}}

Un opérateur obtient rarement un anonymat significatif avec un seul proxy. Les véritables campagnes construisent un **graphe de séparation** : l’opérateur atteint un nœud d’accès, des nœuds de transit dissimulent ce nœud à la sortie, des redirections protègent le véritable C2 et des noms jetables pointent vers le point d’accès public.

Consultez le [catalogue des techniques d’accès anonyme à Internet](anonymous-internet-access-techniques.md) pour une vue normalisée des avantages, des inconvénients, du déploiement et de la détection de chaque parcours. Cette page approfondit la composition des infrastructures adverses.

```text
operator -> access relay -> traversal mesh -> exit/redirector -> target
                |                 |                |
          account/provider   relay operator   target telemetry
```

La dernière adresse observée par une cible constitue donc une preuve du parcours suivi, et non la preuve de l’identité de la personne aux commandes. MITRE associe les principaux composants aux techniques Acquire Infrastructure (T1583), Compromise Infrastructure (T1584), Proxy (T1090), Dynamic Resolution (T1568) et Web Service (T1102).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="infrastructure-classes"></span>Catégories d’infrastructure

| Catégorie | Pourquoi un acteur l’utilise | Exposition durable | Meilleur pivot pour les défenseurs |
|---|---|---|---|
| VPS/cloud loué | Rapide, prévisible, accessible par routage, facile à recréer | Historique des locataires, de la facturation, de la console, des connexions sources et des images | Événements de compte et du plan de contrôle, empreinte serveur récurrente |
| VPN commercial/Tor | Grand ensemble partagé de sorties ; aucune administration de serveur | Visibilité du fournisseur/des nœuds de garde et chronologie de bout en bout | Comportement de destination, éléments de preuve sur les terminaux et corrélation des flux |
| Proxy résidentiel/mobile | ASN grand public et plausibilité géographique | Dossiers des courtiers et des clients ; comportement des logiciels proxy ou des hôtes infectés | Déplacements impossibles, protocoles proxy et rotation des adresses par session |
| Serveur/routeur/objet connecté compromis | Emprunte la réputation et la juridiction de la victime | Implant, flux de gestion et contrôleur amont récurrent | la télémétrie des appareils et la topologie ORB, et non une seule IP de sortie |
| CDN/redirector | Sépare la périphérie publique du C2 dorsal | syntaxe TLS/HTTP, certificat, routage et artefacts de comptes cloud | corrélation entre la périphérie et l’origine, et regroupement par forme des requêtes |
| Service Web légitime | Se fond dans le trafic autorisé de GitHub, du cloud et des réseaux sociaux | jeton d’API, identifiants de locataire/d’objet et lignage inhabituel des processus | processus du terminal et sémantique du service/de l’API |
| Trajet physique/cellulaire/satellite | Modifie l’origine physique apparente | données RF, de l’opérateur, de l’abonné, de l’appareil et de localisation | éléments de preuve radio/physiques et réseau combinés |

## <span class="translation-source-anchor" id="operational-relay-box-networks"></span>Réseaux de boîtiers relais opérationnels

Un **réseau ORB** est une flotte de proxys gérée, utilisée comme service intermédiaire. Mandiant les répartit en réseaux provisionnés, composés de serveurs loués, en réseaux non provisionnés, composés de routeurs/objets connectés compromis, et en réseaux hybrides. Une topologie mature comporte quatre rôles logiques :<sup>[[2]](#references)</sup>

1. **Serveur d’administration (ACOS) :** gère l’inventaire, les identifiants, l’état de santé et les règles de routage.
2. **Nœud d’accès/de relais :** authentifie les clients ou les opérateurs ; il constitue le point d’entrée stable vers un maillage en évolution.
3. **Nœuds de transit :** un ou plusieurs systèmes loués ou compromis relaient des connexions opaques.
4. **Nœud de sortie/de staging :** présente l’adresse source finale aux cibles de reconnaissance, d’exploitation ou de C2.

Le maillage peut choisir les sorties en fonction du pays, de l’ASN, de la latence ou de la disponibilité, et remplacer les nœuds défaillants. Plusieurs groupes de menaces peuvent louer le même réseau. Mandiant a observé qu’une adresse IPv4 restait associée à certains ORB pendant seulement 31 jours ; l’entreprise recommande donc de considérer le **réseau comme une entité évolutive semblable à un acteur**, plutôt que de bloquer une liste obsolète d’adresses IP.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="what-this-buysand-what-it-leaks"></span>Ce que cela apporte — et ce que cela révèle

- La cible voit une sortie qui peut être géographiquement proche et sembler être une adresse résidentielle.
- La sortie voit la cible et le saut précédent, mais pas nécessairement l’opérateur.
- Le service d’accès voit le client et la demande de routage. Un maillage géré indépendamment peut séparer le client des points de sortie, mais il crée une trace importante chez un tiers.
- La répétition des ports, l’ordre de la négociation, les bannières des serveurs, les certificats, les plages de disponibilité et les relations avec le contrôleur peuvent révéler l’ensemble du réseau, même lorsque les adresses IP changent.
- Un routeur compromis ne dispose souvent pas de télémétrie sur les terminaux, mais son FAI possède toujours les données d’abonné et de flux ; une saisie révèle les artefacts de l’implant et de sa configuration.

{% hint style="info" %}
Dans le cadre d’un exercice autorisé, reproduisez la topologie avec des machines virtuelles ou des routeurs appartenant à l’organisation et conservez la table d’attribution du contrôleur. Ne recrutez pas de proxys ouverts ni d’appareils tiers. Le [guide de laboratoire](authorized-adversary-emulation-labs.md#lab-1-owned-orb-and-redirector-chain) reproduit la même structure de sauts visible par les défenseurs sans faire de victimes parmi les intermédiaires.
{% endhint %}

## <span class="translation-source-anchor" id="residential-and-mobile-proxy-networks"></span>Réseaux de proxys résidentiels et mobiles

Les services de proxys résidentiels attribuent les sessions à des adresses de connexions haut débit grand public ; les proxys mobiles sortent par des pools de NAT d’opérateur. L’offre peut provenir d’appareils inscrits explicitement, de SDK ou de logiciels proxy intégrés à des applications grand public, de revendeurs ou de logiciels malveillants. Ces origines ne sont pas équivalentes : l’absence de consentement éclairé transforme un service de confidentialité en infrastructure compromise.

Les modes de rotation influent sur la détection :

- **la rotation à chaque requête** entraîne des changements rapides d’adresse IP, d’ASN et de géographie, tandis que l’identité aux couches supérieures reste stable ;
- **les sessions persistantes** conservent un point de sortie pendant quelques minutes ou quelques heures, à la manière d’un abonné ordinaire ;
- **les passerelles de rebond** présentent au client un seul point de terminaison de courtier et choisissent les points de sortie en interne ;
- **les pools mobiles** placent de nombreux abonnés authentiques derrière un petit nombre d’adresses NAT d’opérateur, ce qui rend le blocage d’une adresse IP coûteux.

Les défenseurs doivent corréler l’adresse IP avec la session authentifiée, l’empreinte TLS/client, l’ordre des requêtes HTTP, le cookie de l’appareil et le comportement. Une connexion censée provenir d’une adresse résidentielle locale, suivie d’une connexion depuis un autre pays alors que toutes les caractéristiques des couches supérieures restent identiques, constitue un indice plus probant que la seule réputation. À l’inverse, le partage d’adresses et les changements de relais mobile entraînent une rotation légitime ; ne considérez donc jamais la classification résidentielle ou proxy comme un verdict.

### <span class="translation-source-anchor" id="proxyware-control-planes-and-reseller-overlap"></span>Plans de contrôle des logiciels proxy et chevauchement des revendeurs

Ne modélisez pas un pool résidentiel comme une simple liste de points de sortie. L’analyse de l’écosystème IPIDEA a révélé un **plan de contrôle à deux niveaux** réutilisable : un SDK intégré signale d’abord les métadonnées de l’appareil et de son inscription à un domaine de niveau un, puis reçoit des paramètres de planification ainsi que des paires IP:port de niveau deux `connect`/`proxy`. Le nœud interroge périodiquement le port connect de niveau deux pour récupérer une tâche encodée, ouvre une deuxième connexion au port proxy associé et relaie les octets fournis vers la destination demandée. Des SDK et des marques de proxy théoriquement distincts utilisaient des domaines de découverte séparés, mais convergeaient vers une infrastructure partagée de niveau deux et des pools de points de sortie qui se chevauchaient, en raison de liens de propriété et de revente communs.<sup>[[13]](#references)</sup>

```text
enrolled node -> Tier One domain        -> Tier Two IP:port pairs
enrolled node -> Tier Two connect port  -> destination + connection ID
enrolled node -> Tier Two proxy port   <-> customer bytes -> destination
```

Cela fournit des pistes de recherche plus durables qu’un blocage d’adresses IP résidentielles :<sup>[[13]](#references)</sup>

- un processus inattendu d’utilitaire, de VPN, de jeu ou d’appareil intégré envoie un identifiant d’appareil ou une clé client stable et reçoit une liste de serveurs changeante ;
- le point de terminaison interroge une adresse IP directe sur un port inhabituel, puis se connecte à un autre port sur la même adresse juste avant d’ouvrir une nouvelle socket de destination ;
- plusieurs marques apparentes partagent des adresses de niveau deux, une grammaire de protocole, du code SDK ou des nœuds de sortie communs ;
- des applications distinctes qui contactent différents domaines de niveau un reçoivent des adresses issues du même pool de niveau deux.

Ce chevauchement limite également l’attribution : voir une adresse IP dans le pool annoncé par un fournisseur ne permet pas d’établir quel revendeur, client ou acteur malveillant l’a utilisée au moment pertinent. Conservez les horodatages des flux, la filiation des processus, les corps des réponses de niveau un et les identifiants des tâches de niveau deux.<sup>[[13]](#references)</sup> Dans le cadre d’un exercice autorisé, n’émulez cette hiérarchie qu’avec des points de terminaison appartenant à l’organisation ; n’inscrivez jamais des appareils grand public ni des logiciels proxy tiers.

## <span class="translation-source-anchor" id="multi-hop-proxy-chains"></span>Chaînes de proxys à plusieurs sauts

MITRE distingue les proxys externes des **proxys à plusieurs sauts (T1090.003)**. La propriété importante n’est pas le nombre de sauts, mais la séparation des connaissances et de l’administration.<sup>[[3]](#references)</sup>

```text
operator --encrypted--> entry A --encrypted/relayed--> exit B --> target
              sees source                         sees destination
```

Si une même partie exploite A et B, des journaux partagés ou la synchronisation des flux peuvent permettre de reconstituer le circuit. Ajouter des VPN commerciaux successifs à partir du même point de terminaison ou compte peut augmenter la latence, tout en laissant des traces communes liées à l’identité, au paiement et au minutage. Tor réduit ce problème grâce à des relais sélectionnés indépendamment et à une conception client partagée, mais un réseau interactif à faible latence ne peut garantir une résistance à un observateur qui mesure les deux extrémités.

Les défaillances courantes sont les contournements DNS ou IPv6, les applications qui ouvrent leurs propres sockets, le trafic de gestion qui atteint directement les relais, les activités synchronisées, la réutilisation de clés SSH et la connexion à des comptes permettant d’identifier l’utilisateur. La bonne vérification consiste à tester les défaillances : arrêtez chaque relais à tour de rôle et vérifiez que la charge de travail ne peut pas basculer vers une voie en clair.

### <span class="translation-source-anchor" id="tunnel-collapse-and-upstream-leakage"></span>Effondrement du tunnel et fuite vers l’amont

Une architecture de relais est souvent plus facile à attribuer lorsqu’elle tombe en panne. Unit 42 a documenté un itinéraire d’espionnage à plusieurs niveaux utilisant des VPS orientés vers les victimes, des VPS relais, des proxys résidentiels, Tor et d’autres services proxy ; lorsqu’un tunnel était omis ou s’effondrait, l’infrastructure amont dissimulée se connectait directement aux systèmes relais et à ceux orientés vers les victimes. La même enquête a également utilisé comme pivot entre les niveaux un certificat X.509 brièvement exposé sur l’infrastructure amont.<sup>[[14]](#references)</sup>

Séparez le **plan de données** (`victim <-> exit`) du **plan de contrôle** (`operator/upstream -> relay administration`). Conservez les journaux d’entrée et d’authentification à chaque niveau que vous contrôlez, l’historique des certificats et les connexions courtes ayant échoué — pas seulement les sessions C2 réussies. Une source qui n’apparaît que lors des pannes de relais ou qui administre directement plusieurs nœuds orientés vers les victimes constitue un meilleur candidat pour l’amont qu’un simple nœud de sortie, mais son ASN ou sa géolocalisation reste une hypothèse, et non une preuve de l’identité d’un opérateur.

Un laboratoire autorisé doit configurer la charge de travail pour qu’elle échoue de manière sécurisée. Pour une charge de travail isolée dans un espace de noms réseau Linux, la première route doit emprunter le tunnel ; après son retrait, la requête et la recherche de route doivent toutes deux échouer au lieu de choisir la liaison montante physique :

```bash
ip netns exec workload ip route get "$OWNED_TEST_IP"  # expect: dev wg0
ip -n workload link set wg0 down
ip netns exec workload curl --fail --connect-timeout 3 \
  --resolve "$OWNED_TEST_HOST:443:$OWNED_TEST_IP" "https://$OWNED_TEST_HOST/health"
ip netns exec workload ip route get "$OWNED_TEST_IP"  # expect: unreachable
```

Répétez le test pour le DNS et IPv6, ainsi qu’à chaque frontière de relais. Si une sonde aboutit, consignez l’interface et l’adresse source réelles avant de corriger le routage par politique ou le pare-feu ; cette observation constitue la fuite d’attribution qu’un enquêteur verrait.

## <span class="translation-source-anchor" id="redirector-tiers-and-traffic-shaping"></span>Niveaux de redirecteurs et façonnage du trafic

Un **redirecteur** public accepte le trafic correspondant à une grammaire propre à une opération et le transmet à un serveur d’équipe protégé. Tout le reste peut être rejeté ou recevoir du contenu anodin.

```text
implant/browser -> CDN or redirector -> relay -> team server
                       |
                 request policy
           host + path + method + header + time
```

Plusieurs niveaux limitent l’exposition : la compromission d’un domaine public ne doit pas nécessairement révéler le serveur d’équipe. Les CDN ajoutent une capacité anycast et un domaine externe réputé, mais le compte CDN et les journaux de périphérie deviennent des points d’attribution. Les empreintes TLS, l’historique des certificats, les chemins distinctifs et l’ordre des en-têtes, les tailles des réponses, le comportement des redirections et les listes d’autorisation des origines peuvent regrouper des façades supposément sans lien.

Pour la détection, consignez les champs du proxy inverse avant leur normalisation, comparez SNI/Host/authority, examinez les combinaisons rares d’en-têtes, regroupez les corps de réponse et les empreintes TLS, et recherchez les chevauchements de configuration dans les journaux d’audit du cloud et du CDN. Pour les équipes rouges autorisées, évitez de copier une véritable marque ou de placer la collecte d’identifiants derrière un tiers sans lien.

## <span class="translation-source-anchor" id="domain-fronting-and-domainless-fronting"></span>Domain fronting et domain fronting sans nom de domaine

Avec le **domain fronting classique (T1090.004)**, la connexion TLS annonce un domaine frontal autorisé dans SNI, tandis que le `Host` HTTP chiffré ou le `:authority` HTTP/2 demande un autre domaine de serveur dorsal. Un CDN coopératif effectue le routage à partir de la valeur interne. Un observateur réseau sans déchiffrement TLS voit le domaine frontal ; le CDN voit les deux valeurs et l’origine. Dans les variantes sans nom de domaine, SNI peut être vide tandis qu’un autre champ de routage sélectionne la destination.<sup>[[4]](#references)</sup>

Il ne s’agit pas d’une usurpation magique : cela ne fonctionne que si l’intermédiaire autorise intentionnellement ou accidentellement cette discordance et sait acheminer le nom interne. Les principaux fournisseurs ont restreint le domain fronting entre comptes. L’Encrypted ClientHello (ECH) modifie ce qu’un observateur sur le chemin peut voir, mais n’efface pas les enregistrements du CDN, du point de terminaison ou de l’application.

Les éléments à surveiller pour la détection comprennent :

- la filiation des processus du point de terminaison et une destination inattendue pour cette application ;
- une discordance entre SNI et l’autorité HTTP, lorsque l’inspection TLS est légale et disponible ;
- des journaux CDN indiquant qu’un locataire/domaine frontal achemine le trafic vers une autre autorité/origine ;
- des sessions inhabituellement longues ou périodiques vers un service normalement interactif ;
- des tailles et une périodicité stables des flux chiffrés malgré le changement des domaines frontaux.

Le laboratoire sécurisé simule la discordance de routage sur un proxy inverse contrôlé ; il n’exploite pas un CDN public.

## <span class="translation-source-anchor" id="dynamic-resolution-ddns-dga-and-fast-flux"></span>Résolution dynamique : DDNS, DGA et fast flux

La résolution dynamique dissocie un service logique d’une infrastructure fixe :

- **DDNS :** un client authentifié met à jour un nom stable après un changement d’adresse.
- **DGA :** le point de terminaison dérive des noms de domaine à partir d’une graine, souvent l’heure ou une clé, mais parfois un contenu public mutable ; l’opérateur configure le DNS pour le nom actif.<sup>[[17]](#references)</sup>
- **Fast flux :** un nom renvoie un ensemble d’adresses compromises/de proxy qui change rapidement, souvent avec des TTL faibles.
- **Double flux :** les adresses des services et celles des serveurs de noms faisant autorité changent toutes deux, dissimulant également la couche de contrôle.

Le fast flux est un schéma de répartition de charge utilisé à des fins malveillantes, et pas simplement « de nombreuses réponses DNS ». Des indices plus probants associent un TTL faible, un grand nombre d’adresses uniques, une large dispersion entre ASN et zones géographiques, une courte durée de vie des nœuds, un comportement applicatif répété et un historique d’enregistrement suspect. Les CDN partagent légitimement plusieurs de ces propriétés. MITRE recommande de corréler le comportement DNS avec le processus et les connexions ultérieures.<sup>[[5]](#references)</sup>

Un DGA peut être détecté grâce à l’entropie lexicale, aux motifs de consonnes et de chiffres, aux rafales de réponses NXDOMAIN, aux domaines apparus pour la première fois de manière synchronisée et au contexte du processus. Les DGA fondés sur des listes de mots et les modèles génératifs déjouent les règles simples basées sur l’entropie, ce qui rend plus importants le regroupement temporel à l’échelle de toute la flotte et la filiation des processus sur les terminaux.

### <span class="translation-source-anchor" id="mutable-image-seed-for-a-wordlist-dga"></span>Graine d’image modifiable pour un DGA fondé sur une liste de mots

Un DGA n’a pas nécessairement besoin de dépendre du temps. Un chargeur récupère la page publique d’une chaîne Telegram, lit le `src` de son élément `tgme_page_photo_image`, télécharge l’image de profil et hache ses **50 derniers octets** plutôt que ses pixels décodés. Quatre graines de hachage sélectionnent un adjectif, un nom, un verbe et un nombre. La modification de l’image change le nom DNS dérivé sans qu’il soit nécessaire de distribuer un nouveau client. Conservez exactement les octets de l’image téléchargée et le même ordre de liste de mots des deux côtés ; réencoder l’image ou réordonner une liste produit des noms différents.<sup>[[17]](#references)</sup>

Avec les listes de mots récupérées depuis le client, cela reproduit l’étape de sélection du nom. Le hachage octet par octet de la source utilise un accumulateur de 64 bits, un multiplicateur `0x1000193` et des graines distinctes pour chaque composant :<sup>[[17]](#references)</sup>

<details>
<summary>Reproduire la sélection du nom fondée sur une liste de mots et une image comme graine</summary>

```python
def wordlist_domain(image: bytes, adjectives: list[str], nouns: list[str], verbs: list[str], suffix: str) -> str:
    if len(image) < 50:
        raise ValueError("Image must contain at least 50 bytes")
    tail = image[-50:]
    def hashed(seed: int) -> int:
        value = seed
        for byte in tail:
            value = ((value ^ byte) * 0x1000193) & 0xFFFFFFFFFFFFFFFF
        return value
    a = adjectives[hashed(0x811C9DC5) % len(adjectives)]
    n = nouns[hashed(0xAF0154A5) % len(nouns)]
    v = verbs[hashed(0xFE5439E4) % len(verbs)]
    digit = hashed(0xFFA7471A) % 1000
    return f"{a}-{n}-{v}-{digit}.{suffix}"
```

</details>

Contrairement à un [résolveur à dépôt mort](#web-services-and-dead-drop-resolvers) qui publie directement le point de terminaison, l’objet public ne fournit ici qu’une graine modifiable ; le client dérive le point de terminaison localement.

Le nom généré est ensuite utilisé pour demander un enregistrement TXT DNS via `https://dns.google/resolve?name=<domain>&type=TXT`. Le client décode en Base64 le champ `data` de la réponse JSON, vérifie une signature Ed25519 à l’aide de sa clé publique intégrée, puis déchiffre la commande avec AES-ECB. Le texte en clair observé commence par un sélecteur de méthode et une URL vers une charge utile chiffrée. La vérification de signature signifie qu’un enregistrement TXT résoluble ne suffit pas, à lui seul, à fournir des tâches acceptées.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="compromised-domains-and-domain-shadowing"></span>Domaines compromis et détournement de sous-domaines

Un acteur peut détourner un compte de bureau d’enregistrement ou de DNS, prendre le contrôle d’un sous-domaine abandonné ou ajouter des enregistrements sous un domaine par ailleurs réputé. Le **détournement de sous-domaines** préserve le domaine apex légitime, tandis qu’un grand nombre de sous-domaines contrôlés par l’attaquant pointent vers des hôtes de distribution ou de C2 changeants. Cette technique tire parti de l’ancienneté et de la réputation du domaine et peut échapper au blocage à l’échelle du domaine.<sup>[[6]](#references)</sup>

Les défenseurs ont besoin des journaux d’audit des bureaux d’enregistrement et du DNS faisant autorité, de l’authentification multifacteur, de verrous au niveau du registre et du bureau d’enregistrement, d’alertes concernant les nouvelles délégations, les jetons d’API et les serveurs de noms, d’une surveillance de la transparence des certificats et d’un inventaire des ressources cloud référencées par le DNS. Examinez l’historique de résolution et de certificats d’un sous-domaine indépendamment de la réputation du domaine apex.

## <span class="translation-source-anchor" id="web-services-and-dead-drop-resolvers"></span>Services Web et résolveurs à dépôt mort

Un **résolveur à dépôt mort (T1102.001)** stocke un pointeur encodé vers le C2 actuel dans une publication, un profil, un document, un dépôt, un objet cloud ou un champ de blockchain légitime. Le logiciel malveillant récupère l’objet public, décode un domaine ou une adresse IP, puis contacte l’étape suivante. Les variantes bidirectionnelles échangent des commandes ou des fichiers via les API des services.<sup>[[7]](#references)</sup>

Une variante spécifique à GitHub de ce résolveur utilise l’API de recherche des Issues uniquement lorsqu’un canal de dépôt authentifié échoue. Le client recherche les problèmes correspondant à la date du jour, au dépôt et au type de problème, suit l’URL des commentaires de chaque problème et extrait le texte chiffré entre les marqueurs `<!--` et `-->`. Après le déchiffrement par hôte, dérivé de la date, des champs tels que `Owner`, `LicRepo` et `LicToken` remplacent le propriétaire, le chemin et le jeton du dépôt principal. Cela permet à l’opérateur de renouveler les identifiants et les points de terminaison sans remplacer le client ; le commentaire du problème sert de résolveur, tandis que les fichiers du dépôt restent le canal de commande.<sup>[[15]](#references)</sup>

Une variante Android sélectionne au démarrage l’une de deux pages Telegram publiques et extrait le texte chiffré entre deux occurrences d’un marqueur intégré à l’APK. Elle décode la valeur en Base64URL et la déchiffre avec AES-128-CBC : les 16 premiers octets de `SHA-256(marker)` constituent la clé et les 16 suivants, le vecteur d’initialisation (IV). Le texte en clair correspond à l’URL de base C2 réelle, et non à l’URL de la page Telegram. Pour reproduire la résolution, préservez le contenu de la page et le marqueur exact ; modifier la page publique permet de renouveler le point de terminaison sans reconstruire l’APK.<sup>[[16]](#references)</sup>

Cette méthode améliore la résilience et masque le C2 en arrière-plan lors de l’analyse statique du binaire. Elle crée également des identifiants stables d’objet, de locataire, de dépôt, d’API et de schéma d’accès. Les défenseurs doivent corréler :

1. le processus qui a contacté le service ;
2. le chemin d’API/l’objet exact et le hachage de la réponse ;
3. l’activité de décodage ou de traitement des chaînes ;
4. la nouvelle connexion sortante peu après ; et
5. un comportement identique ailleurs dans le parc.

Bloquer l’ensemble de GitHub, du stockage cloud ou des réseaux sociaux est rarement viable. Une politique de sortie adaptée aux services et la corrélation au niveau des processus sont plus efficaces qu’un blocage fondé uniquement sur les domaines.

## <span class="translation-source-anchor" id="personas-accounts-and-procurement-compartments"></span>Personas, comptes et compartiments d’approvisionnement

L’anonymat de l’infrastructure est compromis lorsqu’un persona, une adresse de récupération, un numéro de téléphone, un moyen de paiement, un navigateur ou une adresse IP d’administration relie des compartiments. Les opérations liées à des États ont cultivé des profils sociaux, des identités de messagerie et des comptes cloud bien avant de les utiliser ; ATT&CK consigne cette tactique sous le nom d’établissement de comptes (T1585), avec des sous-techniques visant les réseaux sociaux, la messagerie et le cloud.<sup>[[8]](#references)</sup>

Un défenseur ou un enquêteur établit un graphe à partir des éléments suivants :

- date de création et première connexion, paramètres régionaux, fuseau horaire et horaires de travail ;
- informations de récupération, appareils MFA, pièces d’identité et moyens de paiement ;
- empreintes du navigateur/TLS et historique des réseaux sources ;
- réutilisation d’avatars, provenance des images, style rédactionnel et évolution du graphe social ;
- titulaire de domaine, serveur de noms, certificat, identifiant d’analyse ou commit de dépôt partagés ;
- actions effectuées sur le plan de gestion qui contournent l’architecture de relais public.

Pour une équipe rouge autorisée, les personas synthétiques doivent être documentés auprès du contrôleur de l’exercice, utiliser des canaux de récupération et de paiement appartenant à l’organisation, éviter d’usurper l’identité de personnes réelles non impliquées et prévoir leur retrait. Le SOC peut rester dans l’ignorance ; l’opération ne doit pas devenir incontrôlable.

## <span class="translation-source-anchor" id="emerging-compound-patterns-to-threat-model"></span>Nouvelles combinaisons à prendre en compte dans la modélisation des menaces

Les éléments suivants sont des **combinaisons élaborées par les défenseurs**, et non des affirmations selon lesquelles un acteur nommé aurait déployé chacune de ces conceptions exactes. Ils associent des mécanismes déjà observés et constituent des hypothèses utiles pour les équipes purple.

### <span class="translation-source-anchor" id="asymmetric-one-way-tasking"></span>Tâches asymétriques à sens unique

Les commandes arrivent par une source publique, de diffusion ou en ajout uniquement, tandis que les résultats sont transmis par un canal sans lien, après un délai. Parmi les exemples de ce mécanisme figurent la communication à sens unique via un service Web et les dépôts morts. Cette séparation empêche un flux unique de paraître bidirectionnel et complique les corrélations simples entre requêtes et réponses.<sup>[[9]](#references)</sup>

**Détection :** conservez les lectures au niveau des objets, puis mettez-les en corrélation avec les changements d’état des processus et les transferts sortants ultérieurs sur une fenêtre temporelle plus large. Recherchez un processus rare qui lit le même objet public, même si aucune réponse immédiate ne suit.

### <span class="translation-source-anchor" id="multi-stage-channel-promotion"></span>Promotion des canaux en plusieurs étapes

Une première étape discrète effectue un inventaire et ne fait passer que certains systèmes à un canal de deuxième étape sans lien avec le premier. Le deuxième point de terminaison, le protocole et le processus peuvent ne partager aucune infrastructure avec le premier. Cela limite l’exposition de l’infrastructure à capacités avancées et est explicitement modélisé dans ATT&CK sous T1104.<sup>[[10]](#references)</sup>

**Détection :** faites le rapprochement de `first network process -> downloaded/configured state -> new process or injection -> unrelated destination` ; ne clôturez pas l’incident après avoir bloqué le premier domaine.

### <span class="translation-source-anchor" id="cross-protocol-relay-translation"></span>Relais avec traduction interprotocoles

Les différents relais traduisent les protocoles HTTPS, QUIC, WebSocket, DNS, SSH ou une API de file d’attente de messages, au lieu de transférer les paquets de manière transparente. La traduction efface une empreinte de protocole unique de bout en bout, mais crée des passerelles aux caractéristiques distinctives en matière de temporisation, de mise en mémoire tampon et de conversion sémantique. Le tunneling de protocoles (T1572) peut être combiné à des proxys et à l’usurpation de services.<sup>[[11]](#references)</sup>

**Détection :** recherchez les hôtes passerelles qui reçoivent un protocole et en initient un autre, avec des comportements étroitement corrélés en volume et en durée ; comparez l’intention du point de terminaison au protocole réellement transporté.

### <span class="translation-source-anchor" id="passive-activation-on-edge-devices"></span>Activation passive sur les appareils en périphérie

Au lieu d’émettre des balises, un implant surveille le trafic qui atteint déjà un routeur ou un VPN et ne s’active qu’à la réception d’une valeur magique, d’un motif de port source ou d’un jeton authentifié. Le trafic normal continue d’être acheminé vers le véritable service. ATT&CK désigne cette technique sous le nom de Traffic Signaling (T1205) et cite des exemples documentés impliquant des appareils réseau et des groupes APT.<sup>[[12]](#references)</sup>

**Détection :** vérifiez l’intégrité du micrologiciel et des fichiers, effectuez une capture brute des paquets lors d’une investigation autorisée, et recherchez les filtres de socket inattendus ainsi que les différences de comportement du service. L’absence de balise périodique ne prouve pas qu’un appareil périphérique est sain.

### <span class="translation-source-anchor" id="serverless-and-ephemeral-origin-rotation"></span>Rotation d’origines sans serveur et éphémères

Une façade conserve une identité logique stable, tandis que des fonctions ou conteneurs éphémères gèrent différentes étapes dans plusieurs régions ou comptes. Cela réduit la durée de vie sur disque et le recours à des adresses IP d’origine fixes, mais les données de télémétrie du plan de contrôle — création, image/couche, rôle, secret, ID de requête et facturation — deviennent le graphe persistant.

**Détection :** conservez les journaux d’audit du cloud et d’invocation hors de la charge de travail ; regroupez les modèles de déploiement, les rôles, les clés d’environnement et les relations entre façades et origines.

### <span class="translation-source-anchor" id="privacy-layer-diversity"></span>Diversité des couches de confidentialité

Une opération peut délibérément éviter une chaîne homogène : par exemple, un canal utilise un relais loué, le pilotage s’appuie sur un objet public, la sortie passe par une liaison cellulaire d’un laboratoire détenu et l’administration utilise le réseau d’une autre organisation. Cela réduit l’intérêt de compromettre un seul fournisseur, mais accroît les risques liés à la corrélation temporelle entre les couches et aux erreurs opérationnelles.

**Détection :** établissez des chronologies de campagne à partir des données des capteurs d’identité, DNS, SaaS, réseau et cloud. Recherchez des transitions d’état synchronisées plutôt que des indicateurs identiques.

### <span class="translation-source-anchor" id="decentralized-or-transparency-log-dead-drops"></span>Boîtes mortes décentralisées ou reposant sur des journaux de transparence

Un acteur peut déposer un petit pointeur chiffré dans n’importe quel système public durable en ajout seul, stockage adressable par contenu ou flux de type journal de transparence. L’objet public est résilient, mais son index exact ou son hachage de contenu, ainsi que le comportement d’interrogation périodique du client, deviennent des identifiants stables.

**Détection :** consignez les identifiants complets des API et des objets ainsi que les hachages des réponses ; déclenchez une alerte lorsque des processus non standards interrogent des objets immuables, puis procèdent à un décodage ou établissent de nouvelles connexions.

### <span class="translation-source-anchor" id="delayed-store-and-forward-operations"></span>Opérations différées de stockage et retransmission

Un C2 interactif crée une forte corrélation temporelle. Une conception de stockage et retransmission regroupe les tâches chiffrées et renvoie les résultats quelques minutes ou quelques heures plus tard, par l’intermédiaire d’une autre file d’attente ou d’un transfert physique. Elle sacrifie la réactivité au profit d’une corrélation temporelle de bout en bout plus faible.

**Détection :** élargissez les fenêtres de corrélation, modélisez les accès périodiques aux files d’attente et examinez le stockage intermédiaire sur les terminaux. Le traitement par lots déplace le signal du minutage des paquets vers le comportement planifié des processus et des fichiers ; il ne le fait pas disparaître.

## <span class="translation-source-anchor" id="design-review-think-in-observers"></span>Revue de conception : raisonnez en termes d’observateurs

Pour chaque chemin, remplissez ce tableau avant le déploiement et après la collecte :

| Couche | Voit la source ? | Voit la destination ? | Voit le contenu ? | Identifiants stables | Responsable de la conservation/des obligations légales |
|---|---:|---:|---:|---|---|
| réseau local/opérateur | | | | | |
| service d’entrée/d’accès | | | | | |
| opérateur(s) de transit | | | | | |
| exit/redirector/CDN | | | | | |
| DNS faisant autorité/bureau d’enregistrement | | | | | |
| cible | | | | | |
| fournisseur de compte/de paiement | | | | | |

Si un seul fournisseur ordinaire peut remplir toutes les colonnes, l’architecture dissimule l’activité à la cible, mais n’assure pas une séparation robuste. Si aucun responsable interne ne peut relier l’activité à une mission, cette architecture ne convient pas à une équipe professionnelle de red team.

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [MITRE ATT&CK — Acquisition d’infrastructure (T1583), compromission d’infrastructure (T1584) et proxy (T1090)](https://attack.mitre.org/techniques/T1584/)
- [2] [Google Cloud/Mandiant — Des acteurs d’espionnage liés à la Chine utilisent des réseaux ORB](https://cloud.google.com/blog/topics/threat-intelligence/china-nexus-espionage-orb-networks)
- [3] [MITRE ATT&CK — Proxy à plusieurs sauts (T1090.003)](https://attack.mitre.org/techniques/T1090/003/)
- [4] [MITRE ATT&CK — Fronting de domaine (T1090.004)](https://attack.mitre.org/techniques/T1090/004/)
- [5] [MITRE ATT&CK — DNS à flux rapide (T1568.001)](https://attack.mitre.org/techniques/T1568/001/)
- [6] [MITRE ATT&CK — Compromission d’infrastructure : domaines (T1584.001)](https://attack.mitre.org/techniques/T1584/001/)
- [7] [MITRE ATT&CK — Service Web : résolveur de dépôt mort (T1102.001)](https://attack.mitre.org/techniques/T1102/001/)
- [8] [MITRE ATT&CK — Création de comptes (T1585)](https://attack.mitre.org/techniques/T1585/)
- [9] [MITRE ATT&CK — Service Web : communication unidirectionnelle (T1102.003)](https://attack.mitre.org/techniques/T1102/003/)
- [10] [MITRE ATT&CK — Canaux à plusieurs étapes (T1104)](https://attack.mitre.org/techniques/T1104/)
- [11] [MITRE ATT&CK — Tunnellisation de protocole (T1572)](https://attack.mitre.org/techniques/T1572/)
- [12] [MITRE ATT&CK — Signalisation du trafic (T1205)](https://attack.mitre.org/techniques/T1205/)
- [13] [Google Threat Intelligence Group — Démantèlement du plus grand réseau de proxy résidentiel au monde](https://cloud.google.com/blog/topics/threat-intelligence/disrupting-largest-residential-proxy-network)
- [14] [Unit 42 — Les campagnes de l’ombre : révéler l’espionnage mondial](https://unit42.paloaltonetworks.com/shadow-campaigns-uncovering-global-espionage/)
- [15] [Unit 42 - La campagne Blinder Tunnel cible les infrastructures irakiennes](https://unit42.paloaltonetworks.com/blinder-tunnel-targets-critical-infrastructure/)
- [16] [RemControl : l’IA a créé les superpositions. Les victimes perdent leurs codes PIN](https://www.group-ib.com/blog/remcontrol-android-banking-trojan/)
- [17] [Check Point Research — Des astuces d’antan déployées via des binaires signés de ChatGPT et Claude](https://research.checkpoint.com/2026/tricks-from-the-past-deployed-via-signed-chatgpt-and-claude-binaries/)

{{#include ../banners/hacktricks-training.md}}
