# <span class="translation-source-anchor" id="industrial-control-systems-hacking"></span>Piratage des systèmes de contrôle industriels

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="about-this-section"></span>À propos de cette section

Cette section présente les composants, les architectures, les protocoles et les méthodes d’évaluation de la sécurité des systèmes de contrôle industriels (ICS). Les ICS font partie du domaine plus vaste des technologies opérationnelles (OT) : des systèmes et dispositifs programmables qui surveillent des processus physiques ou les modifient. Parmi les exemples courants figurent les systèmes de contrôle et d’acquisition de données (SCADA), les systèmes de contrôle distribués (DCS) et les automates programmables industriels (API).<sup>[[1]](#references)</sup>

Les travaux de sécurité dans ces environnements doivent tenir compte d’exigences différentes de celles de l’informatique conventionnelle, notamment en matière de sécurité des procédés, de fiabilité, de disponibilité, de fonctionnement déterministe et de durée de vie des équipements. Une mesure de sécurité techniquement valable peut néanmoins être inadaptée si elle perturbe le processus physique ; les tests et les mesures correctives doivent donc être coordonnés avec le propriétaire du système et le personnel d’exploitation.<sup>[[1]](#references)</sup>

Une compromission ou une perturbation accidentelle peut interrompre la production, endommager des équipements, entraîner le rejet de matières dangereuses, nuire à l’environnement ou causer des blessures et des pertes humaines. Ce risque d’impact physique explique pourquoi il faut comprendre le processus contrôlé et ses limites de fonctionnement en toute sécurité avant de procéder à des tests actifs.<sup>[[1]](#references)</sup>

De nombreux déploiements OT conservent des systèmes d’exploitation, des applications et des protocoles anciens, car les équipements ont une longue durée de vie et toute modification nécessite des tests opérationnels et de sécurité. Certains protocoles ont été conçus sans mécanismes modernes d’authentification ou de chiffrement, et l’application de correctifs peut être limitée par le soutien du fournisseur ou les fenêtres de maintenance ; lorsque les mises à niveau directes sont impossibles, compensez ces lacunes par la segmentation, le contrôle d’accès et la surveillance.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="assessment-priorities"></span>Priorités de l’évaluation

Commencez par comprendre le processus contrôlé, les limites du système, la topologie du réseau, les actifs, les flux de données, les relations de confiance et les connexions externes. Des types d’appareils similaires peuvent avoir des fonctions différentes selon les sites ; évitez donc de supposer que l’architecture ou le modèle d’impact d’un déploiement s’applique à un autre.<sup>[[1]](#references)</sup>

Privilégiez, dans la mesure du possible, la découverte passive et la documentation technique existante. Toute analyse active ou exploitation doit suivre un plan de test approuvé qui définit les contraintes de sécurité, les fenêtres de maintenance, les procédures de reprise et les conditions d’arrêt. Les résultats doivent être évalués en fonction de leur impact sur la cybersécurité et de leurs effets potentiels sur le processus physique.<sup>[[1]](#references)</sup>

Les mêmes connaissances architecturales contribuent aux activités défensives telles que l’inventaire des actifs, la segmentation du réseau, la surveillance, la réponse aux incidents et la gestion des vulnérabilités fondée sur les risques.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>Détournement du contrôleur central de réfrigération

Un gestionnaire de système de réfrigération coordonne les compresseurs et les contrôleurs des vitrines réfrigérées, mais ne refroidit pas lui-même les vitrines. L’accès à son interface de gestion peut donc donner le contrôle de nombreux appareils subordonnés par le biais de la distribution normale des configurations. Cela diffère de la modification d’un seul thermostat ou du pilotage direct d’un compresseur.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>Connexion avec un code de maintenance dérivé de la date

Sur les gestionnaires de système Danfoss concernés, une connexion XML alternative accepte un code dérivé de la date du contrôleur plutôt que le mot de passe d’un compte.<sup>[[2]](#references)[[3]](#references)</sup> Sur les SM800 et SC255, Synacktiv a suivi les attributs `eds_only` et `quantum_only` via `xml_load_file` et `check_authorize` jusqu’à `check_code_of_day`. Son avis indique également que `read_date_time` sur `xml.cgi` divulgue la date du contrôleur sans authentification.<sup>[[2]](#references)</sup> Claroty a trouvé une voie `getauth` correspondante sur l’AK-SM 800A, mais a expurgé les attributs qui la déclenchent ; il ne faut pas supposer que les noms d’attributs des anciens modèles fonctionneront sur cette plateforme.<sup>[[3]](#references)</sup>

Synacktiv décrit comme suit la requête de date sans authentification :<sup>[[2]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

Le code ne comporte aucun secret propre à l’appareil : retrouver l’algorithme à partir du [micrologiciel](../hardware-physical-access/firmware-analysis/) peut permettre d’obtenir un identifiant valide à une date donnée pour les appareils utilisant la même implémentation vulnérable .<sup>[[2]](#references)[[3]](#references)</sup> Vérifiez d’abord le modèle et le micrologiciel. Une réponse contenant une date ne prouve pas à elle seule que l’autre méthode de connexion est disponible ni qu’une session a été établie.

### <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>Configuration groupée et détournement des résistances de dégivrage

Après avoir obtenu un accès administratif, repérez les régulateurs de meubles frigorifiques associés au gestionnaire de système et vérifiez si sa fonction de distribution de configuration peut les mettre à jour simultanément. Une modification de la consigne d’un meuble frigorifique ne le réchauffe généralement que jusqu’à la température ambiante. Pour le chauffer au-delà de la température ambiante, l’élément de commande concerné est la résistance électrique de dégivrage de l’évaporateur du régulateur du meuble : le dégivrage arrête le refroidissement et active cette résistance jusqu’à ce qu’un capteur ou une minuterie mette fin au cycle. Modifier la méthode de dégivrage, la programmation, la température de fin de dégivrage et la durée maximale peut maintenir la résistance activée. Le gestionnaire peut diffuser ces modifications à de nombreux meubles et désactiver les alarmes associées, transformant ainsi la compromission d’un seul système de supervision en modification des processus à l’échelle du magasin.<sup>[[4]](#references)</sup>

Il s’agit d’un danger pour le processus physique, et non d’une preuve de concept pouvant être testée sans risque sur un système en service. Le cas échéant, les limiteurs thermiques peuvent restreindre le fonctionnement de la résistance, mais un fonctionnement continu peut tout de même provoquer la surchauffe d’une connexion électrique déjà fragilisée. Ne validez la configuration et ses effets que dans un laboratoire autorisé ou conformément au plan de sécurité des processus de l’exploitant.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="protocol-entry-points"></span>Points d’entrée des protocoles

Les chapitres de test propres à chaque protocole se trouvent dans la section Services réseau ; choisissez le protocole observé sur la cible plutôt que de considérer cet aperçu de l’évaluation OT comme un substitut aux vérifications de ses services :

- [La découverte DDS/RTPS et l’usurpation de services](../network-services-pentesting/dds-rtps-security.md#ddsrtps-attack-surface) couvrent les frontières de confiance des participants, des sujets et des passerelles de service en robotique et dans d’autres systèmes en temps réel.
- [Modbus (variantes TCP et série)](../network-services-pentesting/pentesting-modbus.md) traite des codes de fonction et de l’accès aux registres.
- [IEC 61850 MMS](../network-services-pentesting/102-pentesting-iec-61850-mms.md) traite du service MMS et du trafic GOOSE/SV associé.
- [IEC 60870-5-104](../network-services-pentesting/2404-pentesting-iec-60870-5-104.md) traite de l’énumération des services et des points de commande.
- [DNP3](../network-services-pentesting/20000-pentesting-dnp3.md) traite des codes de fonction et de la sémantique des commandes.
- [EtherNet/IP (CIP)](../network-services-pentesting/44818-ethernetip.md) traite de l’identité des appareils et de l’énumération CIP.
- [PROFINET IO](../network-services-pentesting/pentesting-profinet.md) traite de DCP, RT et CM-RPC.
- [OPC UA](../network-services-pentesting/4840-pentesting-opc-ua.md) traite du service d’échange de données industrielles.
- [BACnet](../network-services-pentesting/47808-udp-bacnet.md) couvre les réseaux de commande des systèmes d’automatisation des bâtiments.

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [NIST SP 800-82 Rev. 3 - Guide de sécurité des technologies opérationnelles (OT)](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
- [2] [Synacktiv - Contournement de l’authentification dans les System-Managers SM800 et SC255 de Danfoss](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [3] [Claroty Team82 - Geler le contrôleur, décongeler les aliments](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [4] [Pen Test Partners - Pas besoin d’un État-nation pour réchauffer un réfrigérateur](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
