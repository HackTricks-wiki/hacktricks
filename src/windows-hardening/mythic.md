# Mythic

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="what-is-mythic"></span>Qu’est-ce que Mythic ?

Mythic est un framework de commandement et de contrôle (C2) modulaire, collaboratif et open source conçu pour les opérations Red Team. Il permet aux opérateurs de gérer et de déployer des agents (charges utiles) sur différents systèmes d’exploitation, notamment Windows, Linux et macOS. Mythic fournit une interface web permettant la gestion des tâches par plusieurs opérateurs, la gestion des fichiers, celle de SOCKS/rpfwd et la génération de charges utiles.

Contrairement aux frameworks monolithiques, le dépôt Mythic lui-même ne fournit **pas** de types de charges utiles ni de profils C2. Les agents, les wrappers et les profils C2 sont généralement installés en tant que composants externes et peuvent être mis à jour indépendamment du cœur de Mythic.

### Installation

Pour installer Mythic, suivez les instructions du **[dépôt Mythic](https://github.com/its-a-feature/Mythic)** officiel. Une procédure d’amorçage courante à partir du répertoire Mythic est la suivante :

```bash
sudo make
sudo ./mythic-cli start
```

Si Mythic est déjà en cours d’exécution, vous pouvez généralement ajouter un nouvel agent ou profil avec `./mythic-cli install github ...`, puis redémarrer Mythic ou simplement démarrer directement le nouveau composant.

### Agents

Mythic prend en charge plusieurs agents, c’est-à-dire les **charges utiles qui exécutent des tâches sur les systèmes compromis**. Chaque agent peut être adapté à des besoins spécifiques et fonctionner sur différents systèmes d’exploitation.

Par défaut, aucun agent n’est installé dans Mythic. Les agents communautaires open source se trouvent sur [**https://github.com/MythicAgents**](https://github.com/MythicAgents), et la [**matrice des fonctionnalités de la communauté**](https://mythicmeta.github.io/overview/agent_matrix.html) permet de vérifier rapidement les systèmes d’exploitation, les formats de charge utile, les wrappers et les profils C2 pris en charge.<sup>[[1]](#references)</sup>

Pour installer un agent de cette organisation, vous pouvez exécuter :

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/<agent-name>
sudo ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
sudo -E ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

La forme `sudo -E` est utile lorsque vous procédez à l’installation depuis un environnement sans privilèges root. Vous pouvez ajouter de nouveaux agents avec la commande précédente même si Mythic est déjà en cours d’exécution.

### <span class="translation-source-anchor" id="c2-profiles"></span>Profils C2

Les profils C2 de Mythic définissent **la manière dont les agents communiquent avec le serveur Mythic**. Ils précisent le protocole de communication, les méthodes de chiffrement et d’autres paramètres. Vous pouvez créer et gérer des profils C2 depuis l’interface web de Mythic.

Par défaut, Mythic est installé sans aucun profil. Il est toutefois possible de télécharger certains profils depuis le dépôt [**https://github.com/MythicC2Profiles**](https://github.com/MythicC2Profiles) en exécutant :

```bash
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/<c2-profile>
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/http
```

Profils actuellement à connaître pour les opérateurs :

- [`http`](https://github.com/MythicC2Profiles/http) : trafic GET/POST asynchrone élémentaire.
- [`httpx`](https://github.com/MythicC2Profiles/httpx) : trafic HTTP plus flexible, avec plusieurs domaines de rappel, une rotation de basculement/à tour de rôle, des en-têtes et paramètres de requête personnalisés, ainsi que des transformations de messages (`base64`, `base64url`, `xor`, `netbios`, `prepend`, `append`) placées dans les cookies, les en-têtes, les paramètres de requête ou le corps.
- [`dynamichttp`](https://github.com/MythicC2Profiles/dynamichttp) : mise en forme des messages HTTP pilotée par JSON/TOML lorsque le profil statique `http` est trop reconnaissable.

### <span class="translation-source-anchor" id="current-platform-notes"></span>Notes actuelles sur les plateformes

- De nombreux agents et profils publics s’installent désormais avec des images de conteneur distantes précompilées.
  Si vous créez un fork d’un composant ou le modifiez localement et que Mythic continue d’utiliser l’ancien
  comportement, examinez les entrées `.env` générées pour `*_REMOTE_IMAGE`,
  `*_USE_BUILD_CONTEXT` et `*_USE_VOLUME` ; activer
  `*_USE_BUILD_CONTEXT="true"` permet généralement à Mythic de reconstruire à partir de votre
  contexte Docker local plutôt que de réutiliser discrètement l’image distante.
- Les scripts de navigateur sont l’une des fonctionnalités qui améliorent le plus le confort d’utilisation de Mythic
  pour les opérateurs : ils peuvent transformer la sortie brute des commandes en tableaux, en visionneuses
  de captures d’écran, en liens de téléchargement, en liens de recherche et en boutons qui lancent des tâches de suivi
  directement depuis l’interface utilisateur. Les versions actuelles de Mythic permettent à chaque opérateur de conserver
  ses propres scripts, de les activer ou désactiver globalement ou pour chaque tâche, et d’obtenir les meilleurs résultats
  lorsque les agents renvoient du JSON structuré plutôt que du texte brut. C’est particulièrement
  utile pour les flux de travail répétitifs liés à `ls`, `ps`, au triage et à l’explorateur de fichiers.<sup>[[4]](#references)[[6]](#references)</sup>
- Les versions plus récentes de Mythic prennent également en charge les tâches interactives et les modèles Push C2
  qui réduisent le besoin d’interroger périodiquement avec `sleep 0` lors des opérations fortement axées sur PTY/SOCKS/rpfwd
  . Lorsqu’un agent ou un profil le prend en charge, cette méthode consomme généralement moins de ressources
  que d’inonder le serveur de vérifications constantes uniquement pour maintenir un canal
  interactif utilisable.<sup>[[3]](#references)</sup>
- Les générateurs Mythic actuels de l’ère 3.4 tiennent davantage compte du contexte que ne le
  laissent entendre les anciens guides : les paramètres de génération peuvent désormais être regroupés ou masqués en fonction du système d’exploitation sélectionné
  ou d’autres options de génération, et les types de charge utile peuvent déclarer s’ils prennent en charge
  plusieurs profils C2 ou plusieurs instances du même C2 dans une génération, et
  les dérogations aux paramètres C2 permettent à un agent de masquer les champs qu’il ne
  prend pas réellement en charge. C’est important lorsque vous passez de `http` à `httpx`, `smb`,
  `tcp` ou `websocket`, car les options de génération sûres et valides ne se présentent plus sous la forme d’un
  formulaire statique uniforme.<sup>[[5]](#references)</sup>
- Si vous créez une paire agent/profil personnalisée et que vous ne souhaitez pas utiliser le format de message JSON de Mythic
  ni son chiffrement par défaut sur le réseau, utilisez un
  `translation_container` : Mythic retire l’UUID et transmet le blob chiffré ainsi que
  le matériel de clé au traducteur via gRPC, puis attend en retour des octets au format natif de l’agent
  . C’est la solution idéale pour prendre en charge les protocoles binaires, le cadrage personnalisé ou
  le chiffrement côté agent sans réécrire l’ensemble du serveur.
- N’oubliez pas que les callbacks liés/P2P ne se contentent pas de relayer les tâches. Le flux 
  `get_tasking` de Mythic peut également transporter des réponses ainsi que des données `delegates`, `socks`,
  `rpfwd` et `interactive`. En pratique, un callback de sortie peut desservir
  des callbacks internes et des canaux de pivotement dans la même boucle d’interrogation ; si les agents
  enfants effectuent leurs propres vérifications périodiques, `get_delegate_tasks=false` empêche
  le parent de consommer accidentellement les tâches en attente du callback interne.

### <span class="translation-source-anchor" id="wrapper-payloads"></span>Charges utiles enveloppes

Les charges utiles enveloppes permettent de conserver la même logique d’agent tout en modifiant la représentation sur disque qui sera livrée ou persistée.

- `service_wrapper` : transforme une autre charge utile en exécutable de service Windows, ce qui est utile lorsque le chemin d’exécution exige un binaire de service valide.
- `scarecrow_wrapper` : enveloppe un shellcode compatible avec le chargeur ScareCrow afin de générer des sorties reposant sur un chargeur, telles que EXE/DLL/CPL.

## <span class="translation-source-anchor" id="apollo-agent"></span>[Agent Apollo](https://github.com/MythicAgents/Apollo)

Apollo est un agent Windows écrit en C# avec .NET Framework 4.0, conçu pour être utilisé dans les offres de formation de SpecterOps.<sup>[[2]](#references)</sup>

Installez-le avec :

```bash
./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes"></span>Remarques sur les versions et profils actuels

- Apollo peut actuellement générer des charges utiles `WinExe`, `Shellcode`, `Service` et `Source`.
- Les profils Apollo couramment utilisés sont `http`, `httpx`, `smb`, `tcp` et `websocket`.
- `httpx` est généralement l’option la plus flexible lorsque vous avez besoin de rotation de domaines, de prise en charge des proxys, du placement personnalisé des messages et de transformations de messages, plutôt que de l’ancien profil statique `http`.
- Apollo est l’un des agents communautaires les plus complets en fonctionnalités et expose actuellement des intégrations côté Mythic telles que des scripts de navigateur, des vues de navigation des fichiers et des processus, des captures d’écran, l’enregistrement des frappes, SOCKS, rpfwd, Push C2 et le routage P2P.
- Apollo prend en charge des charges utiles d’encapsulation telles que `service_wrapper` et `scarecrow_wrapper`.
- Apollo prend en charge le chargement dynamique de commandes : vous pouvez ainsi garder la charge utile initiale légère et charger des commandes supplémentaires ou des modules Forge ultérieurement, au lieu de compiler toutes les capacités post-exploitation dans la première version.
- Lors de la génération d’une sortie shellcode, le générateur actuel d’Apollo propose également des formats Donut (`Binary`, `Base64`, `C`, `Ruby`, `Python`, `Powershell`, `C#`, `Hex`) ainsi que des comportements de contournement Donut (`None`, `Abort on fail`, `Continue on fail`). C’est utile si l’objectif final est d’encapsuler à nouveau le shellcode avec `service_wrapper`, `scarecrow_wrapper` ou un chargeur personnalisé.
- `register_file` et `register_assembly` sont les primitives de mise en mémoire intermédiaire pour `execute_assembly`, `execute_pe`, `inline_assembly`, `execute_coff`, `powershell_import` et `powerpick`. Dans les versions actuelles d’Apollo, ces artefacts intermédiaires sont mis en cache côté client sous forme de blobs AES256 protégés par DPAPI.
- Les résultats de `ls` et `ps` s’intègrent particulièrement bien aux scripts de navigateur et à l’interface de navigation des fichiers et des processus de Mythic, ce qui accélère sensiblement le triage des opérateurs lors d’opérations collaboratives.
- Les tâches fork-and-run d’Apollo héritent des paramètres de processus sacrifiable de
  `spawnto_x86` / `spawnto_x64`, héritent de la sélection du processus parent depuis `ppid`, puis
  utilisent la primitive d’injection actuellement sélectionnée. En pratique, cela signifie que
  votre réglage OPSEC pour une commande affecte souvent simultanément `execute_assembly`,
  `powerpick`, `mimikatz`, `pth`, `dcsync`, `execute_pe` et `spawn`.
- Les moteurs d’injection Apollo actuellement documentés comprennent `CreateRemoteThread`,
  `QueueUserAPC` (style early-bird) et `NtCreateThreadEx` via des appels système. Utilisez
  `get_injection_techniques` avant les opérations post-exploitation bruyantes, et
  `set_injection_technique` si vous devez remplacer une primitive qui
  est incompatible avec la cible ou la commande à exécuter.
- `blockdlls` ne concerne que les processus sacrifiables créés pour les tâches
  post-exploitation. Combiné à une cible `spawnto_x64` moins suspecte que le simple
  `rundll32.exe` utilisé par défaut, c’est l’un des changements les plus faciles à effectuer côté Apollo
  avant d’exécuter des tâches faisant largement appel à l’assembly ou à PowerShell.

### <span class="translation-source-anchor" id="detection-aware-net-agent-build-pipeline"></span>Pipeline de génération d’agents .NET tenant compte de la détection

Un fork d’Apollo conçu pour tenir compte de la détection doit être traité comme un **problème portant sur l’ensemble du système de génération**, et non comme une étape finale `obfuscate.exe`. Cette étude de cas complète la [méthodologie générale de contournement des antivirus](av-bypass.md) et les [outils d’inspection .NET](../reversing/reversing-tools-basic-methods/README.md) : les modifications apportées aux identifiants du protocole, aux métadonnées IL, à l’empaquetage des dépendances, à la réflexion et aux tâches compilées dynamiquement constituent une seule frontière de compatibilité.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="yara-aware-protocol-mutation"></span>Mutation du protocole tenant compte de YARA

Examinez les règles publiques portant sur les fichiers et la mémoire avant de modifier le code. Par exemple, la règle Elastic `Multi_Trojan_Mythic_4beb7e17` correspond lorsque **7 des 11** chaînes JSON/action Mythic sont présentes, notamment `task_id`, `post_response`, `c2_profile`, `get_tasking` et `get_delegate_tasks`. Renommer suffisamment de champs peut permettre de contourner ce seuil, mais il s’agit de valeurs du protocole, et non de symboles cosmétiques : l’agent et l’implémentation serveur/profil correspondante doivent être modifiés ensemble.<sup>[[7]](#references)[[8]](#references)</sup>

Cela ne supprime qu’un seul ensemble statique de caractéristiques. La fréquence des communications de contrôle, la structure des messages, le flux des tâches et des réponses, ainsi que la reconstruction des chaînes à l’exécution peuvent rester des indicateurs comportementaux ou présents en mémoire ; par conséquent, validez à la fois l’artefact généré et une communication de rappel effectuée, au lieu de considérer une analyse des chaînes sans résultat comme une réussite.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="merge-before-applying-global-transforms"></span>Fusionner avant d’appliquer les transformations globales

L’incorporation de ressources à l’aide d’outils tels que Costura laisse les assemblys compagnons sous forme de ressources compressées. Un obfuscateur qui ne parcourt que le module externe ignore donc leurs noms de types et leurs métadonnées ; obfusquer chaque DLL indépendamment peut au contraire attribuer des noms incompatibles aux contrats inter-assemblys. Fusionnez d’abord les sorties de compilation au niveau IL (par exemple avec [ILRepack](https://github.com/gluck/il-repack)), puis appliquez une seule table de renommage au module obtenu.<sup>[[8]](#references)</sup>

```text
agent.exe + dependency DLLs
          -> ILRepack -> merged.exe
          -> dnlib IL/metadata transforms
          -> AsmResolver PE/resource patching
          -> final payload
```

Une passe personnalisée peut utiliser [dnlib](https://github.com/0xd4d/dnlib) pour les transformations d’IL et de métadonnées managés, et [AsmResolver](https://github.com/Washi1337/AsmResolver) pour la modification des ressources/PE après écriture. Dans l’étude de cas, les instructions `ldstr` admissibles ont été converties en appels à un déchiffreur utilisant des jetons entiers, avec une nouvelle clé XOR glissante de 16 octets, tandis que les symboles et les espaces de noms ont été renommés de manière à évoquer des noms d’entreprise plausibles plutôt que des identifiants courts et séquentiels. D’autres passes ont supprimé certains attributs du compilateur et du débogueur, effacé les références à la fusion et à l’incorporation, renommé les ressources et modifié les informations de version. Réinitialisez les noms, le code mort et le matériel de chiffrement à chaque compilation indépendante : modifier le texte chiffré supprime les octets stables, mais un déchiffreur stable ou un motif de transformation reconnaissable constitue en soi une signature.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="keep-dynamic-tasks-synchronized-with-the-payload"></span>Synchroniser les tâches dynamiques avec la charge utile

Apollo peut compiler le code source d’une tâche côté serveur, envoyer les octets de la DLL et la charger avec `Assembly.Load()`. Une fois les types publics de l’agent de base renommés, les tâches compilées ultérieurement à partir de l’API d’origine ne sont plus résolues. Traitez la table de renommage exportée comme un artefact ABI propre à la charge utile :<sup>[[8]](#references)</sup>

1. Associez la table et le contexte des types à l’identifiant exact de la charge utile/de la compilation.
2. Pour chaque compilation de tâche, récupérez cette table et réécrivez une arborescence source temporaire.
3. Ne réécrivez que les références résolues aux espaces de noms, types, types imbriqués/génériques, champs et propriétés, puis compilez avec l’assembly fusionné et obfusqué.
4. Rejetez les tables manquantes ou incompatibles avant la livraison de la tâche, puis effectuez un test d’initialisation après la compilation.

Le remplacement global aveugle est risqué, car un identifiant peut aussi apparaître dans une chaîne, une déclaration locale, un accès à un membre, un type du framework ou un espace de noms sans rapport. Si vous conservez un réécrivain basé sur du texte/des expressions régulières, protégez explicitement ces contextes et effectuez des tests de régression chaque fois que le schéma de la table ou une passe de renommage change.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="make-reflection-contracts-namespace-independent"></span>Rendre les contrats de réflexion indépendants des espaces de noms

Le code de découverte qui vérifie `t.FullName.StartsWith("Tasks.")` rend l’espace de noms déterminant et échoue après le remappage des espaces de noms. Effectuez plutôt la découverte à partir d’une relation stable entre les types, tout en conservant les noms des classes de commandes si la répartition utilise toujours `t.Name` :<sup>[[8]](#references)</sup>

```csharp
foreach (Type t in _tasksAsm.GetExportedTypes())
{
    if (t.IsSubclassOf(typeof(Tasking)) && !t.IsAbstract)
        _loadedTaskTypes[t.Name] = t;
}
```

Tenez à jour une liste d’autorisation explicite des noms visibles par réflexion, des champs de sérialiseur, des points d’entrée et des API inter-assemblys qui ne doivent pas être renommés. Enfin, décompilez le résultat avec ILSpy/dnSpy, analysez les représentations sur disque et en mémoire, et testez tous les chemins de commande/chargeur dans un laboratoire EDR ; une compilation qui démarre correctement peut tout de même contenir des tâches brisées par le renommage ou des comportements détectés uniquement après l’exécution.<sup>[[8]](#references)</sup>

Cet agent possède de nombreuses commandes qui le rendent très similaire au Beacon de Cobalt Strike, avec quelques fonctionnalités supplémentaires. Parmi celles-ci, il prend en charge :

### <span class="translation-source-anchor" id="common-actions"></span>Actions courantes

- `cat` : affiche le contenu d’un fichier
- `cd` : change le répertoire de travail actuel
- `cp` : copier un fichier d’un emplacement à un autre
- `ls` : afficher les fichiers et répertoires du répertoire actuel ou du chemin spécifié
- `ifconfig` : obtenir des informations sur les adaptateurs et interfaces réseau
- `netstat` : obtenir des informations sur les connexions TCP et UDP
- `pwd` : afficher le répertoire de travail actuel
- `ps` : répertorier les processus en cours d’exécution sur le système cible (avec des informations supplémentaires)
- `jobs` : répertorier toutes les tâches en cours d’exécution associées à des tâches de longue durée
- `download` : télécharger un fichier du système cible vers la machine locale
- `upload` : téléverser un fichier de la machine locale vers le système cible
- `reg_query` : interroger les clés et valeurs du registre sur le système cible
- `reg_write_value` : écrire une nouvelle valeur dans une clé de registre spécifiée
- `sleep` : modifier l’intervalle de veille de l’agent, qui détermine la fréquence à laquelle il contacte le serveur Mythic
- Et bien d’autres encore. Utilisez `help` pour afficher la liste complète des commandes disponibles.

### <span class="translation-source-anchor" id="privilege-escalation"></span>Élévation de privilèges

- `getprivs` : activer autant de privilèges que possible dans le jeton du thread actuel
- `getsystem` : ouvrir un handle sur winlogon et dupliquer le jeton, ce qui élève effectivement les privilèges au niveau SYSTEM
- `make_token` : créer une nouvelle session de connexion et l’appliquer à l’agent afin de permettre l’usurpation de l’identité d’un autre utilisateur
- `steal_token` : voler un jeton principal d’un autre processus afin de permettre à l’agent d’usurper l’identité de l’utilisateur de ce processus
- `pth` : attaque Pass-the-Hash, qui permet à l’agent de s’authentifier en tant qu’utilisateur au moyen de son hachage NTLM, sans avoir besoin du mot de passe en clair
- `mimikatz` : exécuter des commandes Mimikatz pour extraire des identifiants, des hachages et d’autres informations sensibles de la mémoire ou de la base de données SAM
- `rev2self` : rétablir le jeton principal de l’agent, ce qui ramène effectivement les privilèges à leur niveau initial
- `ppid` : modifier le processus parent des tâches de post-exploitation en spécifiant un nouvel ID de processus parent, afin de mieux contrôler le contexte d’exécution des tâches
- `printspoofer` : exécuter des commandes PrintSpoofer pour contourner les mesures de sécurité du spouleur d’impression et permettre l’élévation de privilèges ou l’exécution de code
- `dcsync` : synchronise les clés Kerberos d’un utilisateur sur la machine locale, ce qui permet de casser le mot de passe hors ligne ou de mener d’autres attaques
- `ticket_cache_add` : ajoute un ticket Kerberos à la session de connexion actuelle ou à une session spécifiée, ce qui permet de réutiliser le ticket ou d’usurper une identité

### <span class="translation-source-anchor" id="process-execution"></span>Exécution de processus

- `assembly_inject` : permet d’injecter un chargeur d’assembly .NET dans un processus distant
- `blockdlls` : empêche le chargement de DLL non signées par Microsoft dans les tâches post-exploitation
- `execute_assembly` : exécute un assembly .NET dans le contexte de l’agent
- `execute_coff` : exécute un fichier COFF en mémoire, ce qui permet d’exécuter du code compilé en mémoire
- `execute_pe` : exécute un exécutable non géré (PE)
- `keylog_inject` : injecte un enregistreur de frappe dans un autre processus et transmet les frappes à l’affichage des frappes de Mythic
- `screenshot` / `screenshot_inject` : capture directement le bureau actuel ou
  en injectant un assembly de capture d’écran dans un processus/une session cible
- `get_injection_techniques` : affiche les techniques d’injection disponibles et celle actuellement sélectionnée
- `inline_assembly` : exécute un assembly .NET dans un AppDomain temporaire, ce qui permet d’exécuter du code provisoirement sans affecter le processus principal de l’agent
- `register_assembly` : enregistre un assembly .NET pour une exécution ultérieure
- `register_file` : enregistre un fichier dans le cache de l’agent pour une tâche ultérieure `execute_*` ou PowerShell
- `run` : exécute un binaire sur le système cible en utilisant le PATH du système pour trouver l’exécutable
- `set_injection_technique` : modifie la primitive d’injection utilisée par les tâches post-exploitation
- `shinject` : injecte du shellcode dans un processus distant, ce qui permet d’exécuter du code arbitraire en mémoire
- `inject` : injecte le shellcode de l’agent dans un processus distant, ce qui permet d’exécuter le code de l’agent en mémoire
- `spawn` : lance une nouvelle session d’agent dans l’exécutable spécifié, ce qui permet d’exécuter du shellcode dans un nouveau processus
- `spawnto_x64` et `spawnto_x86` : modifient le binaire par défaut utilisé par les tâches post-exploitation en indiquant un chemin spécifique, au lieu d’utiliser `rundll32.exe` sans paramètres, ce qui est très bruyant.

### <span class="translation-source-anchor" id="mythic-forge"></span>Forge mythique

Cela permet de **charger des fichiers COFF/BOF** depuis le Mythic Forge, un dépôt de charges utiles et d’outils précompilés qui peuvent être exécutés sur le système cible. Grâce à toutes les commandes qui peuvent être chargées, il sera possible d’effectuer des actions courantes en les exécutant dans le processus de l’agent actuel sous forme de BOF (généralement avec un OPSEC plus efficace que lors du lancement d’un processus distinct).

Commencez leur installation avec :

```bash
./mythic-cli install github https://github.com/MythicAgents/forge.git
```

Ensuite, utilisez `forge_collections` pour afficher les modules COFF/BOF de Mythic Forge afin de pouvoir les sélectionner et les charger dans la mémoire de l’agent pour les exécuter. Par défaut, les 2 collections suivantes sont ajoutées dans Apollo :

- `forge_collections {"collectionName":"SharpCollection"}`
- `forge_collections {"collectionName":"SliverArmory"}`

Une fois un module chargé, il apparaît dans la liste comme une commande supplémentaire, par exemple `forge_bof_sa-whoami` ou `forge_bof_sa-netuser`.

Pour les BOF, n’oubliez pas que Forge ne se contente **pas** de transmettre une chaîne d’arguments unique et plate
 à Apollo. Il convertit les paramètres BOF au format de tableau typé de Mythic, puis
 les transmet au flux `execute_coff` d’Apollo. Si un BOF chargé par Forge se comporte
 de manière étrange, vérifiez les types d’arguments et le point d’entrée attendus du BOF, plutôt que de vous fier uniquement
 à la ligne de commande saisie. Notez également que le chargeur de BOF plus récent d’Apollo a modifié
 la gestion des arguments par rapport aux versions beaucoup plus anciennes de l’ère 2.3.1 ; des BOF obsolètes ou
 d’anciennes collections peuvent donc échouer simplement parce que les attentes en matière de sérialisation ont changé.

### <span class="translation-source-anchor" id="powershell--scripting-execution"></span>Exécution de PowerShell et de scripts

- `powershell_import` : importe un nouveau script PowerShell (.ps1) dans le cache de l’agent pour une exécution ultérieure
- `powershell` : exécute une commande PowerShell dans le contexte de l’agent, ce qui permet des scripts et une automatisation avancés
- `powerpick` : injecte un assembly chargeur PowerShell dans un processus sacrifiable et exécute une commande PowerShell (sans journalisation PowerShell).
- `psinject` : exécute PowerShell dans un processus spécifié, permettant l’exécution ciblée de scripts dans le contexte d’un autre processus
- `shell` : exécute une commande shell dans le contexte de l’agent, comme lors de l’exécution d’une commande dans cmd.exe

### <span class="translation-source-anchor" id="lateral-movement"></span>Mouvement latéral

- `jump_psexec` : utilise la technique PsExec pour se déplacer latéralement vers un nouvel hôte, en copiant d’abord l’exécutable de l’agent Apollo (apollo.exe), puis en l’exécutant.
- `jump_wmi` : utilise la technique WMI pour se déplacer latéralement vers un nouvel hôte, en copiant d’abord l’exécutable de l’agent Apollo (apollo.exe), puis en l’exécutant.
- `link` et `unlink` : créent et interrompent des liaisons P2P (par exemple via SMB/TCP) entre les callbacks.
- `wmiexecute` : exécute une commande sur le système local ou sur un système distant spécifié à l’aide de WMI, avec des identifiants facultatifs pour l’usurpation d’identité.
- `net_dclist` : récupère la liste des contrôleurs de domaine du domaine spécifié, ce qui est utile pour identifier des cibles potentielles de mouvement latéral.
- `net_localgroup` : répertorie les groupes locaux sur l’ordinateur spécifié ; utilise localhost par défaut si aucun ordinateur n’est indiqué.
- `net_localgroup_member` : récupère les membres d’un groupe local spécifié sur l’ordinateur local ou distant, ce qui permet de recenser les utilisateurs de groupes particuliers.
- `net_shares` : répertorie les partages distants et leur accessibilité sur l’ordinateur spécifié, ce qui est utile pour identifier des cibles potentielles de mouvement latéral.
- `socks` : active un proxy compatible SOCKS 5 sur le réseau cible, permettant de faire transiter le trafic par l’hôte compromis. Compatible avec des outils comme proxychains.
- `rpfwd` : commence à écouter sur un port spécifié de l’hôte cible et redirige le trafic via Mythic vers une adresse IP et un port distants, permettant l’accès à distance aux services du réseau cible.
- `listpipes` : répertorie tous les tubes nommés du système local, ce qui peut être utile pour le mouvement latéral ou l’élévation de privilèges en interagissant avec des mécanismes IPC.

Pour les primitives d’exécution WMI de bas niveau utilisées par `jump_wmi` ou `wmiexecute`, consultez [WmiExec](lateral-movement/wmiexec.md). Pour des techniques de pivotement plus générales, consultez [Tunneling and Port Forwarding](../generic-hacking/tunneling-and-port-forwarding.md).

### <span class="translation-source-anchor" id="miscellaneous-commands"></span>Commandes diverses
- `help` : affiche des informations détaillées sur des commandes spécifiques ou des informations générales sur toutes les commandes disponibles dans l’agent.
- `clear` : marque les tâches comme « effacées » afin que les agents ne puissent pas les récupérer. Vous pouvez spécifier `all` pour effacer toutes les tâches ou `task Num` pour effacer une tâche spécifique.  


## <span class="translation-source-anchor" id="poseidon-agent"></span>[Agent Poseidon](https://github.com/MythicAgents/poseidon)

Poseidon est un agent écrit en Go qui se compile en exécutables pour **Linux et macOS** .

```bash
./mythic-cli install github https://github.com/MythicAgents/poseidon.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes-1"></span>Remarques sur les versions et profils actuels

- Les versions actuelles de Poseidon ciblent Linux et macOS sur les architectures `x86_64` et `arm64`.
- Les formats de sortie pris en charge comprennent les exécutables natifs ainsi que les formats de bibliothèque partagée, comme `dylib` et `so`.
- Poseidon prend en charge `http`, `websocket`, `tcp` et `dynamichttp`, et les outils de compilation actuels exposent des paramètres de sortie multiple, tels que `egress_order`, ainsi que des seuils de basculement.
- Les métadonnées de capacités actuelles de Poseidon annoncent également des scripts de navigateur, l’intégration au navigateur de fichiers/processus, l’exécution interactive de tâches, l’enregistrement des frappes clavier, les captures d’écran, Push C2, SOCKS, rpfwd et P2P ; il peut donc servir de véritable nœud de pivotement Linux/macOS plutôt que de simple shell distant.
- Les options de compilation telles que `proxy_bypass` et `garble` méritent d’être examinées si vous avez besoin d’un comportement réseau plus discret ou d’une obfuscation supplémentaire des binaires Go.
- `pty` est l’une des nouvelles commandes les plus pratiques pour les opérations Linux/macOS
   : elle ouvre un PTY interactif et peut exposer un port côté Mythic
  pour une interaction plus complète avec le terminal, sans recourir à l’ancienne solution de contournement SOCKS `sleep 0`
  + Solution de contournement SOCKS.
- La documentation actuelle de Poseidon est particulièrement intéressante pour les techniques d’opération axées sur macOS
   : `jxa` exécute en mémoire du JavaScript for Automation,
  `screencapture` capture le bureau de l’utilisateur connecté, et `clipboard_monitor` diffuse
  les changements du presse-papiers ; `execute_library` charge une dylib locale et appelle une
  fonction qu’elle contient, et `libinject` force un processus distant à charger une dylib
  stockée sur le disque.
- Pour les tâches de longue durée, gardez à l’esprit que Poseidon exécute les opérations post-exploitation
  dans des goroutines/threads coopératifs, qui ne peuvent pas être interrompus de force. La
  documentation précise également qu’il n’existe actuellement aucune obfuscation intégrée à l’agent
   ; les techniques liées à la compilation et au profil comptent donc davantage qu’avec des implants commerciaux fortement
  obfusqués.

Pour les techniques spécifiques à macOS dans le cadre d’opérations pilotées par Mythic, de l’exploitation de JAMF ou des idées de MDM comme C2, consultez [Red Teaming sur macOS](../macos-hardening/macos-red-teaming/README.md).

Sous Linux ou macOS, il propose quelques commandes intéressantes :

### <span class="translation-source-anchor" id="common-actions-1"></span>Actions courantes

- `cat` : affiche le contenu d’un fichier
- `cd` : change le répertoire de travail actuel
- `chmod` : modifie les permissions d’un fichier
- `config` : afficher la configuration actuelle et les informations sur l’hôte
- `cp` : copier un fichier d’un emplacement à un autre
- `curl` : exécuter une requête Web unique avec des en-têtes et une méthode facultatifs
- `upload` : téléverser un fichier sur la cible
- `download` : télécharger un fichier du système cible vers la machine locale
- Et bien plus encore

### <span class="translation-source-anchor" id="search-sensitive-information"></span>Rechercher des informations sensibles

- `triagedirectory` : rechercher des fichiers intéressants dans un répertoire sur un hôte, tels que des fichiers sensibles ou des identifiants.
- `getenv` : récupérer toutes les variables d’environnement actuelles.

### <span class="translation-source-anchor" id="macos-specific-tradecraft"></span>Techniques spécifiques à macOS

- `jxa` : exécuter en mémoire du JavaScript for Automation via `OSAScript`, ce qui est
  utile pour les opérations post-exploitation natives sur macOS sans déposer de fichiers de script séparés
  .
- `clipboard_monitor` : surveiller le presse-papiers et transmettre les changements à Mythic,
  pratique pour les opérations de vol d’identifiants ou de jetons reposant sur le copier-coller.
- `screencapture` : capturer le bureau de l’utilisateur sur macOS.
- `execute_library` : charger une dylib depuis le disque et appeler une fonction exportée spécifique.
- `libinject` : injecter un stub de shellcode qui force un autre processus macOS à charger une dylib depuis le disque.
- `persist_launchd` : créer une persistance LaunchAgent / LaunchDaemon directement depuis l’agent.

### <span class="translation-source-anchor" id="move-laterally"></span>Mouvement latéral

- `ssh` : se connecter à un hôte par SSH avec les identifiants désignés et ouvrir un PTY sans lancer ssh.
- `sshauth` : se connecter au ou aux hôtes spécifiés par SSH avec les identifiants désignés. Vous pouvez également l’utiliser pour exécuter une commande spécifique sur les hôtes distants via SSH ou pour transférer des fichiers avec SCP.
- `link_tcp` : établir une liaison avec un autre agent via TCP, permettant une communication directe entre les agents.
- `link_webshell` : établir une liaison avec un agent à l’aide du profil P2P webshell, permettant un accès à distance à l’interface Web de l’agent.
- `rpfwd` : démarrer ou arrêter une redirection de port inversée, permettant l’accès à distance aux services du réseau cible.
- `socks` : démarrer ou arrêter un proxy SOCKS5 sur le réseau cible, permettant de faire transiter le trafic par l’hôte compromis. Compatible avec des outils tels que proxychains.
- `portscan` : analyser le ou les hôtes à la recherche de ports ouverts, afin d’identifier d’éventuelles cibles pour un mouvement latéral ou d’autres attaques.

### <span class="translation-source-anchor" id="process-execution-1"></span>Exécution de processus

- `shell` : exécute une commande shell unique via /bin/sh, permettant l’exécution directe de commandes sur le système cible.
- `run` : exécute une commande depuis le disque avec des arguments, permettant d’exécuter des binaires ou des scripts sur le système cible.
- `pty` : ouvre un PTY interactif, permettant d’interagir directement avec le shell sur le système cible.

## <span class="translation-source-anchor" id="sage-supervised-tasking-through-mythic"></span>Sage : exécution de tâches supervisée via Mythic

[Sage](https://github.com/MythicAgents/sage) est un conteneur de conversation Mythic, et non un implant ou un outil d’accès initial. Il nécessite Mythic v4.0.15 ou une version ultérieure, ainsi que des identifiants de fournisseur de modèle ou un point de terminaison compatible avec OpenAI. Les actions sur les cibles nécessitent également un rappel actif de charge utile. Installez Sage depuis le répertoire Mythic, créez un canal de discussion avec le modèle `Sage`, puis configurez le modèle et ses identifiants. Commencez en mode `conversation` en lecture seule ; passez en mode `supervised` uniquement lorsque vous êtes prêt à approuver l’exécution de tâches.<sup>[[9]](#references)[[10]](#references)</sup>

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/sage
```

Pour une opération AD autorisée et guidée par un objectif, suivez ce flux de travail :<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

1. Vérifiez que le rappel prévu est actif. Connectez BloodHound si Sage doit interroger les [chemins d’attaque](active-directory-methodology/bloodhound.md) ; le clavardage supervisé peut fonctionner sans cela. La capacité `collect-graph` collecte les données de l’annuaire via un rappel et les importe dans BloodHound, mais la collecte automatisée nécessite un profil de charge utile pris en charge. Les profils documentés sont Apollo et Merlin ; seul Apollo a été qualifié en conditions réelles.
2. Réglez le canal sur `supervised` et utilisez `/goal <scoped objective>` pour conserver un objectif d’une requête à l’autre. Pour une tâche directe, examinez le rappel, la commande et les arguments sur sa carte d’approbation Mythic. Une carte de capacité peut approuver plusieurs tâches Mythic sous-jacentes ; examinez donc sa portée avant de l’accepter. Rejeter ignore cette action ; Répondre fournit des indications pour une nouvelle proposition.
3. Examinez `/state` après chaque étape. Sage ne marque une capacité comme atteinte que lorsqu’un vérificateur peut la relier à la sortie d’une tâche Mythic, à des fichiers, des identifiants ou des enregistrements de rappel, ou à des données BloodHound collectées par la charge utile. Une ligne en attente ne satisfait pas aux prérequis d’une capacité ultérieure. Si une tâche approuvée atteint son délai d’attente sans sortie confirmée, examinez son ID de tâche Mythic avant d’approuver une nouvelle tentative ; le résultat reste inconnu.

Sage découvre les agents installés et leurs schémas de commande à partir de Mythic, au lieu d’exiger une charge utile prédéfinie pour les tâches directes. Il vérifie la commande proposée par rapport aux commandes chargées du rappel et à son schéma de paramètres. Les capacités automatisées dépendent toujours d’adaptateurs propres à la charge utile ; la découverte d’une commande ne prouve pas que chaque capacité fonctionne avec cet agent.<sup>[[9]](#references)[[10]](#references)</sup> Une modification du schéma ou de l’association d’un fichier enregistré bloque une tâche directe jusqu’à l’obtention d’une nouvelle approbation. Le jeton de canal doit également inclure le périmètre Mythic correspondant (`task.write` pour les tâches, par exemple) ; sinon, cet outil protégé est désactivé.<sup>[[9]](#references)[[11]](#references)</sup>

La couche de capacités de Sage sélectionne des actions à partir de l’état observé de Mythic et de BloodHound, et n’enregistre les effets qu’après vérification. Ses capacités `gpo-controlled-system-exec`, `adcs-esc-certificate-enroll` et `dcsync-account` nécessitent toujours les accès requis ; elles ne remplacent pas les prérequis sous-jacents liés à l’[abus de GPO](active-directory-methodology/acl-persistence-abuse/#sharpgpoabuse---abuse-gpo), à l’[AD CS](active-directory-methodology/ad-certificates.md) ou à [DCSync](active-directory-methodology/dcsync.md).<sup>[[9]](#references)[[11]](#references)</sup>

Pour les actions faisant appel à des outils, placez un binaire approuvé dans le répertoire de dépôt de Sage `Payload_Type/sage/tools/`. La commande `/tools staged` répertorie les fichiers disponibles. En mode supervisé, Sage peut déposer un fichier manquant dans le stockage de fichiers de l’opération Mythic avec `file.write`, sans carte d’approbation distincte ; cela ne le téléverse pas vers un callback et ne l’exécute pas sur une cible. Une tâche de callback ultérieure nécessite une approbation.<sup>[[9]](#references)[[11]](#references)</sup>

Le mode `auto` supprime l’approbation pour chaque action et n’a été testé que dans un laboratoire GOAD. Un objectif de canal en mode `supervised` ne supprime **pas** les approbations.<sup>[[9]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Matrice des fonctionnalités des agents de la communauté Mythic](https://mythicmeta.github.io/overview/agent_matrix.html)
- [2] [Fichier README d’Apollo](https://github.com/MythicAgents/Apollo/blob/master/README.md)
- [3] [Points forts de Mythic v3.2 : tâches interactives, C2 Push et explorateur de fichiers dynamique](https://posts.specterops.io/mythic-v3-2-highlights-interactive-tasking-push-c2-and-dynamic-file-browser-7035065e2b3d)
- [4] [Scripts de navigateur - Documentation Mythic](https://docs.mythic-c2.net/operational-pieces/browser-scripts)
- [5] [Mises à jour de Mythic 3.3->3.4](https://docs.mythic-c2.net/updating/mythic-3.3-greater-than-3.4-updates)
- [6] [Transformer les opérations Red Team grâce aux pépites cachées de Mythic : les scripts de navigateur](https://specterops.io/blog/2025/08/21/transforming-red-team-ops-with-mythics-hidden-gems-browser-scripting/)
- [7] [Elastic protections-artifacts : règles YARA Multi_Trojan_Mythic](https://github.com/elastic/protections-artifacts/blob/main/yara/rules/Multi_Trojan_Mythic.yar)
- [8] [Du fork au framework : ce que la modification d’Apollo nous a appris sur l’invasion des agents](https://bishopfox.com/blog/from-fork-to-framework-what-modifying-apollo-taught-us-about-agent-invasion)
- [9] [README de Sage](https://github.com/MythicAgents/sage)
- [10] [Sage : l’IA pour les opérations en environnement compromis, intégrée à Mythic](https://specterops.io/blog/2026/11/10/sage-ai-for-assumed-breach-operations-built-into-mythic/)
- [11] [Référence des outils et des capacités de Sage](https://github.com/MythicAgents/sage/blob/main/docs/reference/TOOLS_AND_CAPABILITIES.md)
