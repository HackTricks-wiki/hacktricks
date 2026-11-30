# <span class="translation-source-anchor" id="macos-kernel--system-extensions"></span>Kernel et extensions système de macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xnu-kernel"></span>Kernel XNU

Le **cœur de macOS est XNU**, sigle de « X is Not Unix ». Ce noyau hybride associe Mach, des composants de BSD et le framework I/O Kit de pilotes en C++. Apple publie l’arborescence du code source de XNU, dont les sous-systèmes `osfmk`, `bsd` et `iokit`. <sup>[[1]](#references)</sup><sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>

Du point de vue d’un chercheur en sécurité ou d’un développeur Unix, **macOS** peut sembler assez **similaire** à un système **FreeBSD** doté d’une interface graphique élégante et d’un grand nombre d’applications personnalisées. La plupart des applications développées pour BSD se compileront et fonctionneront sur macOS sans modifications, car les outils en ligne de commande familiers aux utilisateurs Unix sont tous présents dans macOS. Cependant, puisque le kernel XNU intègre Mach, il existe des différences importantes entre un système traditionnel de type Unix et macOS, et ces différences peuvent causer des problèmes potentiels ou offrir des avantages uniques.

Les versions open source de XNU sont disponibles dans le dépôt officiel d’Apple. <sup>[[1]](#references)</sup>

### Mach

Mach est un **microkernel** conçu pour être **compatible avec UNIX**. L’un de ses principes de conception essentiels était de **minimiser** la quantité de **code** exécutée dans l’espace du **kernel** et de permettre à de nombreuses fonctions typiques du kernel, telles que le système de fichiers, le réseau et les entrées-sorties, de **s’exécuter sous forme de tâches au niveau utilisateur**.

Dans XNU, Mach est **responsable de nombreuses opérations critiques de bas niveau** généralement prises en charge par un kernel, comme la planification des processeurs, le multitâche et la gestion de la mémoire virtuelle.

### BSD

Le **kernel** XNU **intègre** également une quantité importante de code dérivé du projet **FreeBSD**. Ce code **s’exécute comme une partie du kernel avec Mach**, dans le même espace d’adressage. Cependant, le code FreeBSD présent dans XNU peut différer considérablement du code FreeBSD original, car des modifications étaient nécessaires pour garantir sa compatibilité avec Mach. FreeBSD contribue à de nombreuses opérations du kernel, notamment :

- Gestion des processus
- Gestion des signaux
- Mécanismes de sécurité de base, notamment la gestion des utilisateurs et des groupes
- Infrastructure des appels système
- Stack TCP/IP et sockets
- Firewall et filtrage des paquets

Comprendre l’interaction entre BSD et Mach peut être complexe en raison de leurs cadres conceptuels différents. Par exemple, BSD utilise les processus comme unité d’exécution fondamentale, tandis que Mach fonctionne à partir de threads. Cette différence est résolue dans XNU en **associant chaque processus BSD à une tâche Mach** contenant exactement un thread Mach. Lorsque l’appel système fork() de BSD est utilisé, le code BSD du kernel utilise des fonctions Mach pour créer une tâche et une structure de thread.

De plus, **Mach et BSD suivent des modèles de sécurité différents**. Celui de Mach repose sur les droits associés aux ports, tandis que celui de BSD tient compte des identifiants et du propriétaire des processus. Des écarts à la frontière entre ces modèles ont déjà permis des élévations locales de privilèges. L’espace utilisateur communique avec ces couches par les traps de Mach et les appels système de BSD. Ces éléments forment l’architecture hybride du noyau de macOS.<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

### I/O Kit - Drivers

I/O Kit est le framework open source et orienté objet de XNU pour les pilotes de périphériques. Les extensions du noyau l’utilisaient historiquement pour charger du code modulaire dans le noyau de façon dynamique. Les versions modernes de macOS déplacent de plus en plus de pilotes compatibles vers des extensions DriverKit dans l’espace utilisateur. I/O Kit expose aussi des interfaces de client utilisateur qui permettent aux processus de communiquer avec les pilotes. La page dédiée décrit son registre, son modèle de correspondance, ses clients utilisateur et sa surface d’attaque.<sup>[[1]](#references)</sup><sup>[[3]](#references)</sup>


{{#ref}}
macos-iokit.md
{{#endref}}

### <span class="translation-source-anchor" id="coprocessors-and-dedicated-security-hardware"></span><span class="translation-source-anchor" id="coprocesseurs-dans-larchitecture-de-macos"></span>Coprocesseurs et matériel de sécurité dédié

Les Mac dotés d’une puce Apple silicon ou T2 disposent d’un **Secure Enclave**, avec sa propre ROM de démarrage et son moteur AES. Il prend en charge la génération et le stockage sécurisés des clés, le traitement biométrique et la hiérarchie des clés utilisée par les fonctions de protection des données. Les plateformes Apple emploient aussi d’autres coprocesseurs pour décharger les cœurs principaux du processeur des tâches sensibles à la latence et isoler les fonctions critiques pour la sécurité. Leurs rôles et leurs interfaces varient selon le modèle et la version du système. Les détails de bas niveau du firmware et des files de messages dépendent donc de l’implémentation et doivent être confirmés sur l’appareil concerné. <sup>[[2]](#references)</sup>

Dans une analyse de sécurité, la surface d’attaque de macOS s’étend au-delà des processus utilisateur ordinaires et du noyau XNU. Les pilotes, les analyseurs de firmware, les interfaces de mémoire partagée et les clients utilisateur I/O Kit ou DriverKit peuvent contrôler l’accès au matériel dédié. Vérifiez le composant, la génération matérielle et la frontière de confiance avant de tirer des conclusions sur l’impact d’une exploitation.

Le tableau suivant présente des pistes de vérification de bas niveau dont la pertinence varie d’un Mac à l’autre. Apple documente le Secure Enclave et sa frontière de sécurité matérielle. Asahi Linux et `m1n1` fournissent des références de rétro-ingénierie sur les appareils Apple silicon et les échanges avec leurs coprocesseurs. <sup>[[2]](#references)</sup><sup>[[7]](#references)</sup><sup>[[8]](#references)</sup>

| Composant | Architecture et éléments de la surface d’attaque à vérifier sur l’appareil | Impact possible d’une compromission |
| --- | --- | --- |
| **Secure Enclave Processor (SEP)** | Processeur ARM dédié doté de son propre micronoyau, d’une ROM de démarrage et d’une chaîne de démarrage sécurisé. On le décrit généralement comme opérant dans un environnement sécurisé distinct. L’usage précis des niveaux d’exception dépend du SoC. Examinez les mises à jour du firmware du SEP, les pilotes macOS qui communiquent avec ses files de messages et les intermédiaires de l’espace utilisateur tels que `seputil` et `securityd`. | Exposition de clés à long terme, contournement de la politique biométrique ou affaiblissement des protections de FileVault et d’Apple Pay. |
| **System Management Controller (SMC)** | Firmware propriétaire sur un contrôleur extérieur au modèle habituel de niveaux d’exception ARM du processeur d’applications. macOS accède à ses services par des pilotes de plateforme et I/O Kit. Examinez l’alimentation USB-C, la gestion des ventilateurs et de la batterie, les interfaces de capteurs et les mécanismes de mise à jour du firmware. | Contournement des limites thermiques, manipulation de l’alimentation, données de capteur falsifiées, déni de service ou persistance dans le firmware ou la NVRAM. |
| **Puces de sécurité T1/T2** | SoC Apple distincts qui exécutent bridgeOS, avec leurs propres environnements d’exécution ARM et mécanismes de démarrage sécurisé. Ils communiquent avec macOS par des canaux généralement décrits comme analogues à PCIe ou USB, via des pilotes I/O Kit. Examinez les mécanismes de DFU et de restauration, les échanges IPC associés à `tccd`, les chaînes de traitement multimédia qui traversent le pont et les services d’entrée. | Affaiblissement du démarrage sécurisé, exposition des clés du SSD, abus des contrôles d’accès à la caméra ou au microphone, ou émulation d’entrées HID. |
| **Display Coprocessor (DCP)** | Les travaux de rétro-ingénierie décrivent un firmware d’affichage exécuté dans un environnement isolé, avec des tampons de descripteurs partagés, des interfaces de service DCP et la protection de l’IOMMU DART. Recherchez les interfaces associées à `DCPAVService` et les analyseurs d’images de firmware. Confirmez le SoC avant d’attribuer un niveau d’exception précis à ce firmware. | Injection d’images arbitraires, exposition du framebuffer ou déni de service dans la chaîne d’affichage. |
| **Apple Neural Engine (ANE)** | Grappes de calcul dédiées à l’apprentissage automatique, distinctes d’un cœur ARM généraliste. macOS y accède via Core ML, des services de compilation tels que `ANECompilerService`, des modèles `.ane` compilés, des interfaces I/O Kit et des chargeurs de firmware. | Exposition de modèles ou de données audio ou visuelles traitées, manipulation de l’inférence ou élévation de privilèges via une faille d’un analyseur ou d’un pilote. |
| **GPU AGX** | Le firmware s’exécute sur des cœurs GPU personnalisés dotés de leur propre ordonnanceur. Les applications en EL0 soumettent des commandes Metal et des tampons partagés via des interfaces que le noyau valide, notamment des composants de pilote et de firmware AGX comme `com.apple.AGXFirmware`. | Exposition de mémoire accessible par DMA, évasion du bac à sable par un pilote GPU ou compromission persistante du firmware. |
| **Apple Video Encoder et moteurs multimédias** | Les travaux de rétro-ingénierie situent le firmware multimédia dans un environnement isolé analogue à EL1. Les flux binaires des codecs, les ensembles de paramètres, les tampons contrôlés par l’utilisateur, VideoToolbox et les familles de pilotes comme `AppleAVE2` sont des surfaces d’analyse importantes. | Exposition d’images non compressées, contournement des DRM ou exécution de code ayant accès aux moteurs DMA. |
| **Image Signal Processor (ISP)** | Le firmware sécurisé de traitement de la caméra est associé au groupe de moteurs multimédias, tandis que les pilotes de caméra de macOS s’exécutent sur le processeur d’applications. Examinez les HAL de caméra, les descripteurs d’images brutes, les files de configuration de l’ISP, les interfaces I/O Kit et les mises à jour du firmware. | Capture discrète d’images brutes, contournement des indicateurs de confidentialité, production d’images falsifiées ou compromission d’un pilote ou du firmware. |
| **Unités matricielles AMX** | Ces unités proches de coprocesseurs sont accessibles par des instructions propres à l’architecture, utilisables par du code généré pour l’espace utilisateur ou le noyau. Examinez la virtualisation de l’état AMX par le noyau, les changements de contexte, `thread_set_state` et la génération de code dans l’espace utilisateur. | Fuite de registres matriciels entre processus, identification de charges de travail ou élévation de privilèges par corruption de la gestion de l’état du noyau. |

Ces coprocesseurs participent à la chaîne de confiance de la plateforme. Apple documente des processus de démarrage sécurisé distincts pour la puce T2 et le Secure Enclave, l’autorisation des mises à jour signées par Apple et la protection de l’intégrité du firmware des coprocesseurs. Des composants étudiés par rétro-ingénierie peuvent aussi utiliser des protocoles authentifiés entre files de messages ou pilotes. Vérifiez tout échange de défi-réponse sur le matériel et le firmware concernés, car son implémentation peut varier. <sup>[[2]](#references)</sup><sup>[[10]](#references)</sup><sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="ipc---inter-process-communication"></span>IPC - Communication interprocessus

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/
{{#endref}}

## <span class="translation-source-anchor" id="macos-kernel-extensions"></span>Kernel Extensions de macOS

macOS est **très restrictif lorsqu’il s’agit de charger des Kernel Extensions** (.kext), en raison des privilèges élevés avec lesquels ce code s’exécute. En réalité, par défaut, cela est pratiquement impossible (sauf si un bypass est découvert).

La page suivante explique également comment récupérer le `.kext` que macOS charge dans son **kernelcache** :

{{#ref}}
macos-kernel-extensions.md
{{#endref}}

### <span class="translation-source-anchor" id="macos-system-extensions"></span>System Extensions de macOS

macOS propose les extensions système et DriverKit pour exécuter de nombreux composants de sécurité et de réseau, ainsi que des pilotes, dans l’espace utilisateur plutôt que dans le noyau. Apple recommande ces mécanismes chaque fois qu’ils répondent aux besoins fonctionnels. <sup>[[3]](#references)</sup>

{{#ref}}
macos-system-extensions.md
{{#endref}}


### <span class="translation-source-anchor" id="cryptexes-and-rapid-security-responses"></span><span class="translation-source-anchor" id="rapid-security-response-rsr"></span>Cryptexes et RSR (Rapid Security Response)

Un **cryptex** (extension scellée cryptographiquement) est une image disque scellée qui permet à Apple de distribuer et de monter certains composants du système indépendamment du volume système scellé. Les Rapid Security Responses exploitaient ce mécanisme pour distribuer des correctifs importants entre les mises à jour complètes sur les versions compatibles. L’agencement exact du cryptex, son intégration au démarrage et la disponibilité des réponses varient selon la version. Vérifiez ces détails sur le système concerné avant de prendre une disposition historique comme référence. <sup>[[4]](#references)</sup><sup>[[9]](#references)</sup>

Voici quelques détails d’implémentation documentés pour les systèmes Apple compatibles avec les RSR :

- Les frameworks, bibliothèques partagées et applications éligibles aux Rapid Security Responses ont été déplacés vers des images disque optimisées et scellées cryptographiquement sur le volume Preboot.
- Une RSR peut corriger l’image disque du cryptex sans resceller l’ensemble du volume système.
- Le contenu du cryptex est initialisé après le noyau. Les sceaux du système de fichiers, les mesures et les caches de confiance sont représentés dans un ticket Image4 distinct.
- À l’exécution, le contenu validé du cryptex est monté ou intégré à l’espace de noms du système pour que les applications trouvent les versions fournies par le cryptex. Les descriptions techniques du démarrage retracent aussi la validation du manifeste et du hachage racine avant la mise à disposition de tous les services système.
- Lors de l’installation d’une RSR, l’appareil demande au service de signature d’Apple un manifeste Image4 Cryptex1 lié à l’appareil. Le ticket de démarrage existant du processeur d’applications est conservé.
- Sur macOS, certains composants corrigés, par exemple ceux de Safari, peuvent entrer en service après la relance de l’application, sans redémarrer complètement le Mac.
- Apple peut retirer une réponse problématique. Sur un système compatible, l’utilisateur peut également supprimer une RSR, puis l’appliquer de nouveau.
- Les descriptions techniques des premières RSR appellent **antipatch** le composant de restauration, qui ramène le contenu du cryptex à sa forme dans la version de base du système.
- Les RSR sont généralement moins volumineuses que les mises à jour complètes du système. Historiquement, leurs conditions d’installation étaient moins restrictives, notamment pour le niveau de batterie minimal. Ces règles peuvent évoluer.


## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Apple Open Source - XNU](https://github.com/apple-oss-distributions/xnu)
- [2] [Sécurité des plateformes Apple - Présentation de la sécurité matérielle](https://support.apple.com/guide/security/hardware-security-overview-secf020d1074/web)
- [3] [Apple Developer - Extensions système](https://developer.apple.com/documentation/systemextensions)
- [4] [Assistance Apple - Rapid Security Responses](https://support.apple.com/en-us/102657)
- [5] [The Mac Hacker's Handbook](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/)
- [6] [The Art of Mac Malware, Vol. 1 - Analysis](https://taomm.org/)
- [7] [Asahi Linux - Documentation de la plateforme Apple silicon](https://asahilinux.org/docs/)
- [8] [Asahi Linux - Outils d’expérimentation `m1n1` pour Apple silicon](https://github.com/AsahiLinux/m1n1)
- [9] [Sécurité des plateformes Apple - Rapid Security Responses dans les systèmes Apple](https://support.apple.com/guide/security/sec87fc038c2/web)
- [10] [Sécurité des plateformes Apple - Mises à jour logicielles sécurisées](https://support.apple.com/guide/security/secure-software-updates-secf683e0b36/web)
- [11] [Sécurité des plateformes Apple - Intégrité du système d’exploitation](https://support.apple.com/guide/security/sec8b776536b/web)

{{#include ../../../banners/hacktricks-training.md}}
