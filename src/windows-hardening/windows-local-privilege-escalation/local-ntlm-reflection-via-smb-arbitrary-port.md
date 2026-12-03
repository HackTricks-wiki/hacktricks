# <span class="translation-source-anchor" id="local-ntlm-reflection-via-smb-arbitrary-port"></span>Réflexion NTLM locale via un port SMB arbitraire

{{#include ../../banners/hacktricks-training.md}}

Les versions récentes de Windows ont introduit la **prise en charge par le client SMB de ports TCP alternatifs**. Cette fonctionnalité peut être exploitée pour transformer une **authentification NTLM locale** en une **élévation locale de privilèges vers SYSTEM** lorsque l’attaquant peut :<sup>[[1]](#references)</sup>

1. Ouvrir une connexion SMB vers un écouteur contrôlé par l’attaquant sur un **port autre que 445**
2. Maintenir cette connexion TCP active
3. Contraindre un **client local privilégié** à accéder au **même chemin de partage SMB**
4. Relayer l’**authentification NTLM locale** ainsi obtenue vers le véritable service SMB de la machine

C’est le mécanisme à l’origine de **CVE-2026-24294**, corrigée en **mars 2026**.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="why-it-works"></span>Pourquoi cela fonctionne

L’ancienne technique de réflexion CMTI / SPN sérialisé est présentée ici :

{{#ref}}
../ntlm/README.md
{{#endref}}

Cette nouvelle variante n’a **pas** besoin d’un nom d’hôte marshalé. Elle exploite plutôt deux comportements du client SMB :<sup>[[1]](#references)</sup>

- La **prise en charge des ports alternatifs** sous **Windows 11 24H2** et **Windows Server 2025**, accessible aux utilisateurs avec `net use \\host\share /tcpport:<port>`
- La **réutilisation / le multiplexage des connexions SMB**, qui permet à plusieurs sessions authentifiées d’utiliser la même connexion TCP

Cela signifie qu’un utilisateur peu privilégié peut d’abord établir une connexion TCP du client SMB vers un serveur SMB contrôlé par l’attaquant sur un port élevé, puis contraindre un service privilégié à accéder à l’**exact même chemin UNC**. Si Windows décide de réutiliser la connexion TCP existante, l’échange NTLM privilégié est envoyé via le transport contrôlé par l’attaquant et peut être relayé vers le serveur SMB local.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="preconditions"></span>Préconditions

- La cible prend en charge les ports SMB alternatifs :<sup>[[2]](#references)</sup>
  - **Windows 11 24H2** ou version ultérieure
  - **Windows Server 2025** ou version ultérieure
- L’attaquant peut exécuter un serveur SMB local ou distant sur un port élevé de son choix
- L’attaquant peut contraindre un service privilégié à accéder à un chemin UNC
- L’authentification privilégiée doit être une **authentification NTLM locale**
- La cible doit permettre le relais :<sup>[[1]](#references)</sup>
  - Synacktiv a indiqué que cela fonctionnait par défaut sous **Windows Server 2025**
  - Leur chaîne ne fonctionnait **pas** sous **Windows 11 24H2** , car la signature SMB sortante y est activée par défaut

## <span class="translation-source-anchor" id="userland-and-internals"></span>Espace utilisateur et composants internes

Depuis la ligne de commande, la fonctionnalité paraît simple :

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

Du point de vue programmatique, le client utilise `WNetAddConnection4W` avec des données `lpUseOptions` non documentées. L’option pertinente est `TraP` (paramètres de transport), qui finit par atteindre le client SMB du noyau via un FSCTL et est analysée par `mrxsmb`.<sup>[[1]](#references)[[3]](#references)</sup>

Points pratiques importants :<sup>[[1]](#references)</sup>

- **La syntaxe UNC ne comporte toujours pas de champ de port**
- **`net use` est propre à la session d’ouverture de session**
- Le contournement fonctionne toujours, car **la connexion TCP et la session SMB sont des objets distincts**
- La réutilisation du **même chemin de partage** est obligatoire si l’exploit repose sur la réutilisation par le client SMB de la connexion TCP précédemment créée

## <span class="translation-source-anchor" id="exploitation-flow"></span>Déroulement de l’exploitation

### <span class="translation-source-anchor" id="1-create-the-attacker-controlled-smb-transport"></span>1. Créer le transport SMB contrôlé par l’attaquant

Exécuter un serveur SMB sur un port élevé et faire en sorte que Windows s’y connecte :

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

Le serveur peut accepter n’importe quelle paire d’identifiants que vous contrôlez, par exemple `user:user`. L’objectif de cette étape n’est pas encore d’élever les privilèges, mais uniquement d’amener le client SMB de Windows à ouvrir et à conserver une connexion TCP réutilisable vers votre écouteur.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2-coerce-a-privileged-service-to-the-same-unc-path"></span>2. Forcer un service privilégié à utiliser le même chemin UNC

Utilisez une méthode de coercition telle que **PetitPotam** contre le chemin `\\192.168.56.3\share` **identique** . Si le client contraint dispose de privilèges et que le nom cible est local (`localhost` ou une adresse IP/un nom d’hôte local), Windows effectue une **authentification NTLM locale**.

Comme la connexion TCP est réutilisée, cet échange NTLM privilégié est acheminé vers le service SMB de l’attaquant plutôt que directement vers le véritable serveur SMB local.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="3-relay-the-privileged-authentication-back-to-local-smb"></span>3. Relayer l’authentification privilégiée vers le SMB local

Le service SMB contrôlé par l’attaquant transmet l’échange NTLM privilégié à `ntlmrelayx.py`, qui le relaie vers l’écouteur SMB réel de la machine et obtient une session en tant que `NT AUTHORITY\SYSTEM`.<sup>[[1]](#references)</sup>

Outils généralement utilisés dans la publication d’origine :<sup>[[1]](#references)</sup>

- `smbserver.py` sur un port personnalisé pour recevoir l’authentification privilégiée via la connexion TCP réutilisée
- `ntlmrelayx.py` pour relayer l’authentification NTLM capturée vers le SMB local
- `PetitPotam.exe` ou une autre méthode de coercition pour forcer l’authentification privilégiée

## <span class="translation-source-anchor" id="operator-notes"></span>Notes à l’intention de l’opérateur

- Il s’agit d’une technique d’**élévation locale de privilèges** , et non d’une méthode générique de relais à distance<sup>[[1]](#references)</sup>
- Le service SMB contrôlé par l’attaquant doit gérer l’authentification privilégiée sur la **même connexion TCP** que celle utilisée initialement pour monter le partage<sup>[[1]](#references)</sup>
- Si l’accès forcé cible un **chemin de partage différent**, Windows peut établir une connexion différente et la chaîne est rompue<sup>[[1]](#references)</sup>
- Les exigences de signature SMB peuvent faire échouer le relais, même si l’étape utilisant un port arbitraire fonctionne<sup>[[1]](#references)</sup>
- Si vous ne disposez que d’éléments Kerberos ou ne pouvez pas forcer l’utilisation de NTLM local, cette variante précise ne suffit pas<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="detection-and-hardening"></span>Détection et renforcement de la sécurité

- Appliquez le correctif de **CVE-2026-24294** publié lors du **Patch Tuesday de mars 2026**<sup>[[4]](#references)</sup>
- Surveillez l’utilisation de `net use` ou de `New-SmbMapping` avec des **ports SMB non standard**<sup>[[1]](#references)</sup>
- Déclenchez une alerte en cas de trafic SMB sortant inhabituel depuis des postes de travail ou des serveurs vers des **ports TCP élevés**<sup>[[1]](#references)</sup>
- Examinez les possibilités de coercition, telles que les déclencheurs de type **EFSRPC / PetitPotam** <sup>[[1]](#references)</sup>
- Imposez la signature SMB lorsque c’est possible ; Synacktiv indique précisément que celle-ci a bloqué leur relais sous Windows 11 24H2<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Synacktiv - Contournement des mesures d’atténuation du reflet de l’authentification Windows pour obtenir des shells SYSTEM - Partie 1](https://www.synacktiv.com/en/publications/bypassing-windows-authentication-reflection-mitigations-for-system-shells-part-1.html)
- [2] [Microsoft Learn - Configurer des ports SMB alternatifs pour Windows Server 2025](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ports)
- [3] [Documentation Microsoft - WNetAddConnection4W](https://learn.microsoft.com/en-us/windows/win32/api/winnetwk/nf-winnetwk-wnetaddconnection4w)
- [4] [MSRC - CVE-2026-24294](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-24294)

{{#include ../../banners/hacktricks-training.md}}
