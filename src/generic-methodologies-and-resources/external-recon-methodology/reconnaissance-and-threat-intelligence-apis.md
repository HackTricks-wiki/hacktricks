# <span class="translation-source-anchor" id="reconnaissance-and-threat-intelligence-apis"></span>API de reconnaissance et de renseignement sur les menaces

{{#include ../../banners/hacktricks-training.md}}

Ces services prennent en charge les processus de reconnaissance, de réputation, de recherche de fuites de données ou d’enrichissement. Leurs API, quotas, tarifs et utilisations autorisées changent fréquemment ; consultez la documentation actuelle du fournisseur et vérifiez que l’intervention est autorisée avant d’envoyer des identifiants client ou des données sensibles. Pour la séquence de découverte des actifs, consultez la [méthodologie de reconnaissance externe](README.md).

## <span class="translation-source-anchor" id="project-honey-pot-1"></span>[Projet Pot de miel](https://www.projecthoneypot.org/) <sup>[[1]](#references)</sup>

Vérifier si une adresse IP a été associée à une activité suspecte ou malveillante. L’accès peut nécessiter un compte ou une clé API.

## [**BotScout**](https://botscout.com/api.htm) <sup>[[2]](#references)</sup>

Vérifier si une adresse IP, un nom d’utilisateur ou une adresse e-mail a été associé à la création automatisée de comptes ou à d’autres activités de robots signalées.

## [Hunter](https://hunter.io/) <sup>[[3]](#references)</sup>

Trouver et vérifier des adresses e-mail professionnelles ainsi que les modèles de contact associés à un domaine. Consultez l’offre actuelle pour connaître les limites de requêtes et les utilisations autorisées.

## [AlienVault OTX](https://otx.alienvault.com/api) <sup>[[4]](#references)</sup>

Rechercher des indicateurs de renseignement sur les menaces et les activités associées à des adresses IP et à des domaines.

## [Clearbit](https://dashboard.clearbit.com/) <sup>[[5]](#references)</sup>

Enrichir une adresse e-mail, un domaine ou une entreprise avec les données professionnelles ou de profil disponibles. La couverture, l’accès et les contraintes de confidentialité dépendent du produit et de l’offre actuels.

## [BuiltWith](https://builtwith.com/) <sup>[[6]](#references)</sup>

Identifier les technologies détectées sur les sites web et obtenir des données historiques ou relationnelles lorsque l’offre choisie le permet.

## [FraudGuard](https://fraudguard.io/) <sup>[[7]](#references)</sup>

Vérifier si une adresse IP est associée à une activité suspecte ou malveillante. Confirmer les offres et les limites actuelles de l’API.

## [FortiGuard](https://fortiguard.com/) <sup>[[8]](#references)</sup>

Consulter la catégorisation et les renseignements sur les menaces de FortiGuard pour des domaines, des URL ou des adresses IP. La disponibilité varie selon le service.

## [SpamCop](https://www.spamcop.net/) <sup>[[9]](#references)</sup>

Vérifier si une adresse IP figure sur une liste pour des activités de spam signalées.

## [myWOT](https://www.mywot.com/) <sup>[[10]](#references)</sup>

Obtenir la réputation d’un domaine à partir de la communauté du service et d’autres signaux.

## [IPinfo](https://ipinfo.io/) <sup>[[11]](#references)</sup>

Obtenez la géolocalisation, l’ASN, l’organisation et d’autres métadonnées associées à une adresse IP. Consultez le forfait actuel pour connaître les quotas.

## [SecurityTrails](https://securitytrails.com/app/account) <sup>[[12]](#references)</sup>

Cette plateforme fournit des renseignements sur le DNS et l’infrastructure, notamment les résolutions historiques, les domaines associés aux adresses IP ou aux serveurs de noms, ainsi que les enregistrements connexes. L’historique DNS peut révéler une ancienne adresse d’origine, mais ne permet pas de contourner de manière fiable un CDN et doit être vérifié.

## [FullContact](https://www.fullcontact.com/) <sup>[[13]](#references)</sup>

Enrichissez une adresse e-mail, un domaine ou un nom d’entreprise à l’aide des attributs d’identité et d’entreprise disponibles. Traitez les données personnelles conformément aux autorisations et aux exigences en matière de confidentialité.

## <span class="translation-source-anchor" id="riskiq--microsoft-defender-threat-intelligence-legacy-transition-14"></span>RiskIQ / Microsoft Defender Threat Intelligence (transition de l’offre historique) <sup>[[14]](#references)</sup>

Les fonctionnalités PassiveTotal de RiskIQ ont été intégrées à Microsoft Defender Threat Intelligence. L’accès aux produits, les API et les fonctionnalités conservées ont changé ; consultez donc la documentation actuelle de Microsoft plutôt que de vous fier aux hypothèses concernant l’ancienne offre PassiveTotal.

## [Intelligence X](https://intelx.io/) <sup>[[15]](#references)</sup>

Recherchez des domaines, des adresses IP, des adresses e-mail et des données historiques ou divulguées indexées, sous réserve des contrôles d’accès du service.

## <span class="translation-source-anchor" id="ibm-x-force-exchange-16"></span>[Échange IBM X-Force](https://exchange.xforce.ibmcloud.com/) <sup>[[16]](#references)</sup>

Recherchez des adresses IP et d’autres indicateurs afin d’obtenir des renseignements sur les menaces et la réputation.

## [GreyNoise](https://viz.greynoise.io/) <sup>[[17]](#references)</sup>

Recherchez des adresses IP ou des plages pour trouver des observations d’analyses Internet et d’activités courantes de services. Consultez les conditions actuelles d’essai et d’accès communautaire.

## [Shodan](https://www.shodan.io/) <sup>[[18]](#references)</sup>

Obtenez des informations sur les analyses Internet et les services associés à une adresse IP, un hôte ou une requête de recherche. L’accès à l’API dépend du forfait du compte.

## [Censys](https://censys.io/) <sup>[[19]](#references)</sup>

Recherchez dans des jeux de données sur les hôtes, les certificats, les domaines et les services Internet ; son modèle de données et sa couverture diffèrent de ceux de Shodan.

## <span class="translation-source-anchor" id="grayhatwarfare-bucket-search-20"></span>[Recherche dans les compartiments GrayHatWarfare](https://buckets.grayhatwarfare.com/) <sup>[[20]](#references)</sup>

Recherchez par mot-clé dans l’index du fournisseur, qui recense les objets et compartiments de stockage cloud observés publiquement.

## [DeHashed](https://www.dehashed.com/data) <sup>[[21]](#references)</sup>

Recherchez dans les données de fuites indexées des adresses e-mail, des noms d’utilisateur, des domaines et des enregistrements connexes. N’utilisez ce service qu’avec autorisation et évitez toute exposition inutile de données issues de fuites.

## [psbdmp](https://psbdmp.ws/) <sup>[[22]](#references)</sup>

Recherchez dans les contenus de paste indexés les occurrences d’une adresse e-mail ou d’un autre terme. Vérifiez que le service est toujours disponible avant de l’intégrer.

## [EmailRep](https://emailrep.io/key) <sup>[[23]](#references)</sup>

Récupérez des indicateurs de réputation et de risque pour une adresse e-mail.

## <span class="translation-source-anchor" id="ghostproject-historical-24"></span>GhostProject (historique) <sup>[[24]](#references)</sup>

Proposait historiquement des recherches dans des données divulguées associant adresses e-mail et mots de passe. Considérez ce service comme un tiers à haut risque et vérifiez sa disponibilité, sa légalité et l’autorisation requise avant de l’utiliser.

## <span class="translation-source-anchor" id="binaryedge-discontinued-25"></span>BinaryEdge (abandonné) <sup>[[25]](#references)</sup>

Fournissait des données d’analyse d’Internet, d’exposition et de veille sur les menaces concernant les adresses IP et les actifs associés. Son site redirige désormais vers un avis de transition de Coalition et l’API refuse les requêtes ; considérez donc le service comme indisponible.

## <span class="translation-source-anchor" id="have-i-been-pwned-26"></span>[Ai-je été piraté ?](https://haveibeenpwned.com/) <sup>[[26]](#references)</sup>

Vérifiez si une adresse e-mail ou un domaine vérifié apparaît dans des fuites de données connues. Le service distinct Pwned Passwords vérifie les empreintes de mots de passe à l’aide d’un préfixe ; il ne révèle **pas** les mots de passe en clair.

## <span class="translation-source-anchor" id="have-i-been-ransomed-33"></span>[Ai-je été victime d’une rançonlogiciel ?](https://haveibeenransom.com/) <sup>[[33]](#references)</sup>

Vérifiez si une adresse e-mail, un numéro de téléphone, un nom d’utilisateur ou un domaine apparaît dans des données de fuite de rançongiciels, des journaux de logiciels voleurs d’informations ou des violations de données. L’API nécessite le jeton personnel fourni avec un forfait payant, transmis sous la forme `Authorization: Bearer <token>`.

## [Breach House](https://breach.house/) <sup>[[34]](#references)</sup>

Recherchez des publications sur les rançongiciels et les violations de données recueillies sur des sites de fuite, avec la source et la date de découverte de chaque publication. L’accès à l’API est inclus dans le forfait Professional ; le jeton se place dans `Authorization: Bearer <token>` ou dans l’en-tête `X-API-Key`.

### [IP2Location.io](https://www.ip2location.io/) <sup>[[27]](#references)</sup>

Récupérez la géolocalisation IP, les données sur les centres de données, l’ASN, les proxys/VPN et les champs d’enrichissement associés. Les quotas dépendent de l’offre en vigueur.

### [IPQuery.io](https://www.ipquery.io/) <sup>[[28]](#references)</sup>
Géolocalisation IP et enrichissement orienté OSINT avec certains points de données. Consultez les conditions en vigueur pour connaître les modalités d’utilisation commerciale.

### [NetAPI](https://netapi.com/) <sup>[[32]](#references)</sup>
Recherchez un domaine (bureau d’enregistrement, dates d’enregistrement et d’expiration, serveurs de noms, IP et pays d’hébergement) ou une adresse IP (les autres domaines hébergés sur cette adresse), et vérifiez si un domaine ou une adresse IP figure sur ses listes gratuites d’éléments compromis : domaines d’hameçonnage et domaines malveillants redirigés vers des puits de données, ainsi que les adresses ayant attaqué ses capteurs honeypot au cours des dernières 48 heures. Les recherches sur le Web et l’API de vérification des éléments compromis ne nécessitent pas de compte ; l’accès par API aux recherches exige une offre payante.


[DNSDumpster](https://dnsdumpster.com/) fournit des résultats de reconnaissance DNS.<sup>[[29]](#references)</sup>

[Netcraft](https://www.netcraft.com/) fournit des renseignements sur les sites, l’hébergement et l’infrastructure Internet.<sup>[[30]](#references)</sup>

[NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/) propose une interface en ligne de découverte de sous-domaines.<sup>[[31]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Projet Honey Pot](https://www.projecthoneypot.org/)
- [2] [BotScout API](https://botscout.com/api.htm)
- [3] [Hunter API](https://hunter.io/api-documentation)
- [4] [API AlienVault OTX](https://otx.alienvault.com/api)
- [5] [Clearbit](https://dashboard.clearbit.com/)
- [6] [BuiltWith](https://builtwith.com/)
- [7] [FraudGuard](https://fraudguard.io/)
- [8] [FortiGuard Labs](https://www.fortiguard.com/)
- [9] [SpamCop](https://www.spamcop.net/)
- [10] [Toile de confiance](https://www.mywot.com/)
- [11] [IPinfo](https://ipinfo.io/)
- [12] [SecurityTrails](https://securitytrails.com/)
- [13] [FullContact](https://www.fullcontact.com/)
- [14] [Renseignements sur les menaces Microsoft Defender](https://learn.microsoft.com/en-us/defender/threat-intelligence/what-is-microsoft-defender-threat-intelligence-defender-ti)
- [15] [Intelligence X](https://intelx.io/)
- [16] [Échange IBM X-Force](https://exchange.xforce.ibmcloud.com/)
- [17] [GreyNoise](https://www.greynoise.io/)
- [18] [Shodan](https://www.shodan.io/)
- [19] [Censys](https://censys.com/)
- [20] [GrayHatWarfare](https://buckets.grayhatwarfare.com/)
- [21] [DeHashed](https://www.dehashed.com/)
- [22] [psbdmp](https://psbdmp.ws/)
- [23] [EmailRep](https://emailrep.io/)
- [24] [Recherche de Cornell — Protocoles de vérification des identifiants compromis (inclut GhostProject)](https://rist.tech.cornell.edu/papers/c3.pdf)
- [25] [BinaryEdge](https://www.binaryedge.io/)
- [26] [API Have I Been Pwned](https://haveibeenpwned.com/API/v3)
- [27] [IP2Location.io](https://www.ip2location.io/)
- [28] [IPQuery](https://www.ipquery.io/)
- [29] [DNSDumpster](https://dnsdumpster.com/)
- [30] [Netcraft](https://www.netcraft.com/)
- [31] [Outil de recherche de sous-domaines NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/)
- [32] [Documentation de l’API NetAPI](https://netapi.com/help/api/)
- [33] [Ai-je été rançonné ? API](https://haveibeenransom.com/howapi)
- [34] [Documentation de l’API Breach House](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
