# <span class="translation-source-anchor" id="macos-xpc_connection_get_audit_token-attack"></span>Attaque macOS xpc_connection_get_audit_token

{{#include ../../../../../../banners/hacktricks-training.md}}

**Pour plus d’informations, consultez la publication originale :** [**https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/**](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/). Voici un résumé :<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="mach-messages-basic-info"></span>Informations de base sur les messages Mach

Si vous ne savez pas ce que sont les messages Mach, commencez par consulter cette page :


{{#ref}}
../../
{{#endref}}

Pour l’instant, retenez ceci ([définition tirée d’ici](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)) :<sup>[[1]](#references)</sup>\
Les messages Mach sont envoyés via un _port Mach_, un canal de communication **à récepteur unique et expéditeurs multiples** intégré au noyau Mach. **Plusieurs processus peuvent envoyer des messages** à un port Mach, mais à tout moment, **un seul processus peut en lire les messages**. Tout comme les descripteurs de fichiers et les sockets, les ports Mach sont alloués et gérés par le noyau. Les processus ne voient qu’un entier qu’ils peuvent utiliser pour indiquer au noyau lequel de leurs ports Mach ils veulent utiliser.

## <span class="translation-source-anchor" id="xpc-connection"></span>Connexion XPC

Si vous ne savez pas comment établir une connexion XPC, consultez :


{{#ref}}
../
{{#endref}}

## <span class="translation-source-anchor" id="vuln-summary"></span>Résumé de la vulnérabilité

Il est intéressant de savoir que **l’abstraction XPC repose sur une connexion un-à-un**, mais qu’elle s’appuie sur une technologie qui **peut avoir plusieurs expéditeurs, donc :**

- Les ports Mach ont un seul récepteur et **plusieurs expéditeurs**.
- Le jeton d’audit d’une connexion XPC est le jeton d’audit **copié depuis le message reçu le plus récemment**.
- Obtenir le **jeton d’audit** d’une connexion XPC est essentiel pour de nombreux **contrôles de sécurité**.<sup>[[1]](#references)</sup>

Bien que la situation précédente semble prometteuse, certains scénarios ne posent pas de problème ([source](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)) :<sup>[[1]](#references)</sup>

- Les jetons d’audit servent souvent à effectuer un contrôle d’autorisation afin de décider s’il faut accepter une connexion. Comme cela se fait au moyen d’un message envoyé au port du service, **aucune connexion n’est encore établie**. Les messages suivants envoyés à ce port seront simplement traités comme des demandes de connexion supplémentaires. Par conséquent, **les contrôles effectués avant l’acceptation d’une connexion ne sont pas vulnérables** (cela signifie également que, dans `-listener:shouldAcceptNewConnection:`, le jeton d’audit est fiable). Nous **recherchons donc des connexions XPC qui vérifient des actions spécifiques**.
- Les gestionnaires d’événements XPC sont exécutés de manière synchrone. Cela signifie que le gestionnaire d’événements d’un message doit avoir terminé avant qu’il ne soit appelé pour le suivant, même sur des files de dispatch concurrentes. Ainsi, dans un **gestionnaire d’événements XPC, le jeton d’audit ne peut pas être écrasé** par d’autres messages normaux (sans réponse!).<sup>[[1]](#references)</sup>

Deux méthodes différentes permettant d’exploiter cette faille :

1. Variant1:
   - L’**exploit** se **connecte** au service **A** et au service **B**
     - Le service **B** peut appeler une **fonctionnalité privilégiée** du service A à laquelle l’utilisateur ne peut pas accéder
   - Le service **A** appelle **`xpc_connection_get_audit_token`** alors qu’il n’est _**pas**_ dans le **gestionnaire d’événements** d’une connexion dans un **`dispatch_async`**.
     - Un **autre** message pourrait donc **écraser le jeton d’audit** , car il est distribué de manière asynchrone en dehors du gestionnaire d’événements.
   - L’exploit transmet au **service B le droit SEND vers le service A**.
     - Le service **B** va donc en fait **envoyer** les **messages** au service **A**.
   - L’**exploit** tente d’**appeler** l’**action privilégiée.** Dans un service RC, **A** **vérifie** l’autorisation de cette **action** alors que le **service B a écrasé le jeton d’audit** (donnant à l’exploit l’accès nécessaire pour appeler l’action privilégiée).
2. Variante 2 :
   - Le service **B** peut appeler une **fonctionnalité privilégiée** du service A à laquelle l’utilisateur ne peut pas accéder
   - L’exploit se connecte au **service A** , qui lui **envoie** un **message attendant une réponse** sur un **port** de **relecture** spécifique.
   - L’exploit envoie au **service** B un message transmettant **ce port de réponse**.
   - Lorsque le service **B répond**, il **envoie le message au service A**, **tandis que** l’**exploit** envoie un autre **message au service A** pour tenter d’**accéder à une fonctionnalité privilégiée** , en espérant que la réponse du service B écrase le jeton d’audit au moment idéal (condition de concurrence).

## Variante 1 : appel de xpc_connection_get_audit_token en dehors d’un gestionnaire d’événements <a href="#variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler" id="variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler"></a>

Scenario:

- Deux services Mach **`A`** et **`B`** auxquels nous pouvons tous deux nous connecter (selon le profil de bac à sable et les vérifications d’autorisation effectuées avant l’acceptation de la connexion).
- _**A**_ doit effectuer une **vérification d’autorisation** pour une action spécifique que **`B`** peut effectuer (mais pas notre application).
  - Par exemple, si B possède certains **droits** ou s’exécute en tant que **root**, il peut être autorisé à demander à A d’effectuer une action privilégiée.
- Pour cette vérification d’autorisation, **`A`** obtient le jeton d’audit de manière asynchrone, par exemple en appelant `xpc_connection_get_audit_token` depuis **`dispatch_async`**.

> [!CAUTION]
> Dans ce cas, un attaquant pourrait déclencher une **condition de concurrence** pour créer un **exploit** qui **demande à A d’effectuer une action** plusieurs fois, tout en faisant **envoyer des messages par B à `A`**. Lorsque la condition de concurrence est **remportée**, le **jeton d’audit** de **B** est copié en mémoire **pendant que** la requête de notre **exploit** est **traitée** par A, ce qui lui **donne accès à l’action privilégiée que seul B peut demander**.

Cela s’est produit avec **`A`** correspondant à `smd` et **`B`** à `diagnosticd`. La fonction [`SMJobBless`](https://developer.apple.com/documentation/servicemanagement/1431078-smjobbless?language=objc) de smb peut être utilisée pour installer un nouvel outil auxiliaire privilégié (en tant que **root**). Si un **processus exécuté en tant que root contacte** **smd**, aucune autre vérification ne sera effectuée.

Par conséquent, le service **B** est **`diagnosticd`** , car il s’exécute en tant que **root** et peut être utilisé pour **surveiller** un processus, de sorte qu’une fois la surveillance lancée, il **envoie plusieurs messages par seconde.**

Pour effectuer l’attaque :

1. Établissez une **connexion** au service nommé `smd` à l’aide du protocole XPC standard.
2. Établissez une deuxième **connexion** à `diagnosticd`. Contrairement à la procédure habituelle, au lieu de créer et d’envoyer deux nouveaux ports Mach, le droit d’envoi du port client est remplacé par un doublon du **droit d’envoi** associé à la connexion `smd`.
3. Par conséquent, les messages XPC peuvent être envoyés à `diagnosticd`, mais les réponses de `diagnosticd` sont redirigées vers `smd`. Pour `smd`, les messages de l’utilisateur et de `diagnosticd` semblent provenir de la même connexion.

![Image illustrant le processus d’exploitation](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/exploit.png)

4. L’étape suivante consiste à demander à `diagnosticd` de lancer la surveillance d’un processus choisi (éventuellement celui de l’utilisateur). Simultanément, une avalanche de messages 1004 ordinaires est envoyée à `smd`. L’objectif est d’installer un outil avec des privilèges élevés.
5. Cette action déclenche une condition de concurrence dans la fonction `handle_bless`. Le minutage est essentiel : l’appel de la fonction `xpc_connection_get_pid` doit renvoyer le PID du processus de l’utilisateur (car l’outil privilégié se trouve dans le bundle d’app de l’utilisateur). Cependant, la fonction `xpc_connection_get_audit_token`, plus précisément dans la sous-routine `connection_is_authorized`, doit faire référence au jeton d’audit appartenant à `diagnosticd`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="variant-2-reply-forwarding"></span>Variante 2 : transfert des réponses

Dans un environnement XPC (communication interprocessus), bien que les gestionnaires d’événements ne s’exécutent pas simultanément, le traitement des messages de réponse présente un comportement particulier. Plus précisément, il existe deux méthodes distinctes pour envoyer des messages qui attendent une réponse :

1. **`xpc_connection_send_message_with_reply`** : ici, le message XPC est reçu et traité sur une file d’attente désignée.
2. **`xpc_connection_send_message_with_reply_sync`** : à l’inverse, avec cette méthode, le message XPC est reçu et traité sur la file d’attente de distribution actuelle.

Cette distinction est cruciale, car elle permet aux **paquets de réponse d’être analysés simultanément à l’exécution d’un gestionnaire d’événements XPC**. Il convient de noter que `_xpc_connection_set_creds` implémente bien un verrouillage pour empêcher l’écrasement partiel du jeton d’audit, mais que cette protection ne s’étend pas à l’objet de connexion dans son ensemble. Cela crée donc une vulnérabilité permettant de remplacer le jeton d’audit entre l’analyse d’un paquet et l’exécution de son gestionnaire d’événements.

Pour exploiter cette vulnérabilité, la configuration suivante est nécessaire :

- Deux services Mach, désignés par **`A`** et **`B`**, pouvant tous deux établir une connexion.
- Le service **`A`** doit inclure une vérification d’autorisation pour une action particulière que seul **`B`** peut effectuer (pas l’application de l’utilisateur).
- Le service **`A`** doit envoyer un message qui attend une réponse.
- L’utilisateur peut envoyer un message à **`B`** , auquel le service répondra.

Le processus d’exploitation comprend les étapes suivantes :

1. Attendre que le service **`A`** envoie un message qui attend une réponse.
2. Au lieu de répondre directement à **`A`**, le port de réponse est détourné et utilisé pour envoyer un message au service **`B`**.
3. Ensuite, un message impliquant l’action interdite est envoyé, en espérant qu’il sera traité simultanément avec la réponse de **`B`**.<sup>[[1]](#references)</sup>

Voici une représentation visuelle du scénario d’attaque décrit :

<figure><img src="../../../../../../images/image (33).png" alt="https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/variant2.png" width="563"><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="discovery-problems"></span>Problèmes de découverte

- **Difficultés à localiser les instances** : Il était difficile de rechercher les utilisations de `xpc_connection_get_audit_token`, tant statiquement que dynamiquement.
- **Méthodologie** : Frida a été utilisé pour intercepter la fonction `xpc_connection_get_audit_token` et filtrer les appels qui ne provenaient pas de gestionnaires d’événements. Cette méthode était toutefois limitée au processus intercepté et nécessitait une utilisation active.
- **Outils d’analyse** : Des outils comme IDA/Ghidra ont servi à examiner les services mach accessibles, mais le processus prenait beaucoup de temps et était compliqué par les appels impliquant le cache partagé dyld.
- **Limites de la création de scripts** : Les tentatives d’automatisation de l’analyse des appels à `xpc_connection_get_audit_token` depuis des blocs `dispatch_async` ont été entravées par la complexité de l’analyse des blocs et des interactions avec le cache partagé dyld.<sup>[[1]](#references)</sup>

## Le correctif <a href="#the-fix" id="the-fix"></a>

- **Problèmes signalés** : Un rapport détaillant les problèmes généraux et spécifiques relevés dans `smd` a été soumis à Apple.
- **Réponse d’Apple** : Apple a corrigé le problème dans `smd` en remplaçant `xpc_connection_get_audit_token` par `xpc_dictionary_get_audit_token`.<sup>[[1]](#references)[[2]](#references)</sup>
- **Nature du correctif** : La fonction `xpc_dictionary_get_audit_token` est considérée comme sûre, car elle récupère directement le jeton d’audit du message mach associé au message XPC reçu. Elle ne fait toutefois pas partie de l’API publique, tout comme `xpc_connection_get_audit_token`.
- **Absence de correctif plus général** : On ne sait toujours pas pourquoi Apple n’a pas mis en œuvre un correctif plus complet, par exemple en rejetant les messages qui ne correspondent pas au jeton d’audit enregistré pour la connexion. La possibilité que le jeton d’audit change légitimement dans certains cas (par exemple lors de l’utilisation de `setuid`) pourrait être un facteur.
- **État actuel** : Le problème persiste dans iOS 17 et macOS 14, ce qui complique la tâche de ceux qui cherchent à le repérer et à le comprendre.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="finding-vulnerable-code-paths-in-practice-20242025"></span>Repérer les chemins de code vulnérables en pratique (2024–2025)

Lors de l’audit de services XPC pour détecter cette catégorie de bogues, concentrez-vous sur les autorisations vérifiées en dehors du gestionnaire d’événements du message ou simultanément au traitement de la réponse.

Indices pour le triage statique :
- Recherchez les appels à `xpc_connection_get_audit_token` accessibles depuis des blocs mis en file d’attente au moyen de `dispatch_async`/`dispatch_after` ou d’autres files d’attente de traitement qui s’exécutent en dehors du gestionnaire de messages.
- Recherchez les fonctions d’autorisation qui combinent des états propres à la connexion et au message (par exemple, récupérer le PID avec `xpc_connection_get_pid`, mais le jeton d’audit avec `xpc_connection_get_audit_token`).
- Dans le code NSXPC, vérifiez que les contrôles sont effectués dans `-listener:shouldAcceptNewConnection:` ou, pour les contrôles propres à chaque message, que l’implémentation utilise un jeton d’audit associé au message (par exemple, le dictionnaire du message avec `xpc_dictionary_get_audit_token` dans le code de plus bas niveau).

Conseils pour le triage dynamique :
- Interceptez `xpc_connection_get_audit_token` et signalez les appels dont la pile utilisateur ne comprend pas le chemin de distribution des événements (par ex. `_xpc_connection_mach_event`). Exemple de hook Frida :

```javascript
Interceptor.attach(Module.getExportByName(null, 'xpc_connection_get_audit_token'), {
  onEnter(args) {
    const bt = Thread.backtrace(this.context, Backtracer.ACCURATE)
      .map(DebugSymbol.fromAddress).join('\n');
    if (!bt.includes('_xpc_connection_mach_event')) {
      console.log('[!] xpc_connection_get_audit_token outside handler\n' + bt);
    }
  }
});
```

Notes:
- Sur macOS, l’instrumentation de binaires protégés ou d’Apple peut nécessiter la désactivation du SIP ou un environnement de développement ; privilégiez les tests sur vos propres versions ou sur des services en espace utilisateur.
- Pour les courses de transfert de réponse (variante 2), surveillez l’analyse concurrente des paquets de réponse en faisant varier les délais de `xpc_connection_send_message_with_reply` par rapport aux requêtes normales, et vérifiez si le jeton d’audit effectif utilisé lors de l’autorisation peut être influencé.

## <span class="translation-source-anchor" id="exploitation-primitives-you-will-likely-need"></span>Primitives d’exploitation dont vous aurez probablement besoin

- Configuration multi-émetteur (variante 1) : créez des connexions vers A et B ; dupliquez le droit d’envoi du port client de A et utilisez-le comme port client de B, afin que les réponses de B soient remises à A.

```c
// Duplicate a SEND right you already hold
mach_port_t dup;
mach_port_insert_right(mach_task_self(), a_client, a_client, MACH_MSG_TYPE_MAKE_SEND);
dup = a_client; // use `dup` when crafting B’s connect packet instead of a fresh client port
```

- Détournement de réponse (variante 2) : capturez le droit d’envoi unique de la requête en attente de A (port de réponse), puis envoyez un message forgé à B à l’aide de ce port de réponse, de sorte que la réponse de B aboutisse à A pendant l’analyse de votre requête privilégiée.

Ces opérations nécessitent la création de messages Mach de bas niveau pour les formats d’amorçage et de message XPC ; consultez les pages d’introduction à Mach/XPC de cette section pour connaître la disposition exacte des paquets et les indicateurs.

## <span class="translation-source-anchor" id="useful-tooling"></span>Outils utiles

- Capture/analyse dynamique de XPC : gxpc (un renifleur XPC open source) peut aider à répertorier les connexions et à observer le trafic afin de valider les configurations multi-émetteur et les délais. Exemple : `gxpc -p <PID> --whitelist <service-name>`.
- Interposition classique de dyld pour libxpc : interposez-vous sur `xpc_connection_send_message*` et `xpc_connection_get_audit_token` afin de consigner les sites d’appel et les piles lors des tests en boîte noire.



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Secteur 7 – Ne parlez pas tous en même temps!Élévation des privilèges sur macOS par usurpation de jeton d’audit](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [2] [Apple – À propos du contenu de sécurité de macOS Ventura 13.4 (CVE‑2023‑32405)](https://support.apple.com/en-us/106333)


{{#include ../../../../../../banners/hacktricks-training.md}}

