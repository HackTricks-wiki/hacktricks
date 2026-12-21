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

Pour un exemple propre à un modèle de commande de supervision des meubles frigorifiques, consultez [la connexion par code de maintenance dérivé de la date et l’exploitation abusive de la configuration groupée/des résistances de dégivrage](supervisory-refrigeration-controller-abuse.md).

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

{{#include ../banners/hacktricks-training.md}}
