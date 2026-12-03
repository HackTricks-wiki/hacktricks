# <span class="translation-source-anchor" id="windows-service-triggers-enumeration-and-abuse"></span>Déclencheurs de services Windows : énumération et exploitation

{{#include ../../banners/hacktricks-training.md}}

Les déclencheurs de services Windows permettent au Gestionnaire de contrôle des services (SCM) de démarrer ou d’arrêter un service lorsqu’une condition se produit (par exemple, lorsqu’une adresse IP devient disponible, qu’une connexion à un canal nommé est tentée ou qu’un événement ETW est publié). Même si vous ne disposez pas des droits SERVICE_START sur un service cible, vous pouvez peut-être quand même le démarrer en déclenchant son déclencheur.<sup>[[1]](#references)</sup>

Cette page porte sur l’énumération utile aux attaquants et sur des moyens simples d’activer les déclencheurs courants.

> Conseil : démarrer un service intégré privilégié (par exemple, RemoteRegistry, WebClient/WebDAV ou EFS) peut exposer de nouveaux écouteurs RPC/de canal nommé et ouvrir la voie à d’autres chaînes d’exploitation.

## <span class="translation-source-anchor" id="enumerating-service-triggers"></span>Énumération des déclencheurs de services

- sc.exe (machine locale)
  - Lister les déclencheurs d’un service : `sc.exe qtriggerinfo <ServiceName>`
- Registre (local)
  - Les déclencheurs se trouvent sous : `HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo`
  - Effectuer un vidage récursif : `reg query HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo /s`
- API Win32 (local)
  - Appelez QueryServiceConfig2 avec SERVICE_CONFIG_TRIGGER_INFO (8) pour récupérer SERVICE_TRIGGER_INFO.
    - Documentation : QueryServiceConfig2[W/A] et SERVICE_TRIGGER/SERVICE_TRIGGER_SPECIFIC_DATA<sup>[[2]](#references)</sup>
- RPC via MS‑SCMR (à distance)
  - Il est possible d’interroger le SCM à distance via MS‑SCMR pour récupérer les informations sur les déclencheurs. L’outil Titanis de TrustedSec expose cette fonctionnalité : `Scm.exe qtriggers`.
  - Impacket définit les structures dans msrpc MS-SCMR ; vous pouvez vous en servir pour implémenter une requête à distance.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>
- PowerShell (énumération en masse)
  - Lister rapidement chaque service qui expose une clé `TriggerInfo` :
    ```powershell
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' |
      Where-Object { Test-Path "$($_.PSPath)\TriggerInfo" } |
      ForEach-Object { sc.exe qtriggerinfo $_.PSChildName }
    ```
- PowerShell (programmation)
  - Le module `NtObjectManager` de James Forshaw expose `Get-Win32ServiceTrigger` pour analyser les métadonnées des déclencheurs sans extraire la sortie de `sc.exe`.

## <span class="translation-source-anchor" id="high-value-trigger-types-and-how-to-activate-them"></span>Types de déclencheurs importants et méthodes d’activation

### <span class="translation-source-anchor" id="network-endpoint-triggers"></span>Déclencheurs de points de terminaison réseau

Ils démarrent un service lorsqu’un client tente de communiquer avec un point de terminaison IPC. Ils sont utiles aux utilisateurs disposant de faibles privilèges, car le SCM démarre automatiquement le service avant que votre client puisse réellement s’y connecter.<sup>[[1]](#references)</sup>

- Déclencheur de canal nommé
  - Comportement : une tentative de connexion d’un client à \\.\pipe\<PipeName> amène le SCM à démarrer le service pour qu’il puisse commencer à écouter.
  - Activation (PowerShell) :
    ```powershell
    $pipe = new-object System.IO.Pipes.NamedPipeClientStream('.', 'PipeNameFromTrigger', [System.IO.Pipes.PipeDirection]::InOut)
    try { $pipe.Connect(1000) } catch {}
    $pipe.Dispose()
    ```
  - Note interne : les déclencheurs de canal nommé reposent sur `npsvctrig.sys`, un minifiltre de système de fichiers qui surveille les tentatives d’ouverture des noms de canal de déclenchement enregistrés. C’est pourquoi la tentative d’ouverture peut démarrer le service avant même que celui-ci ait créé le canal ou commencé à l’écouter.<sup>[[5]](#references)</sup>
  - Voir aussi : usurpation d’identité du client de canal nommé pour les abus après le démarrage.

- Déclencheur de point de terminaison RPC (mappage des points de terminaison)
  - Comportement : l’interrogation du mappage des points de terminaison (EPM, TCP/135) pour un UUID d’interface associé à un service amène le SCM à démarrer celui-ci afin qu’il puisse enregistrer son point de terminaison.
  - Activation (Impacket) :
    ```bash
    # Queries local EPM; replace UUID with the service interface GUID
    python3 rpcdump.py @127.0.0.1 -uuid <INTERFACE-UUID>
    ```

### <span class="translation-source-anchor" id="custom-etw-triggers"></span>Déclencheurs personnalisés (ETW)

Un service peut enregistrer un déclencheur associé à un fournisseur ou à un événement ETW. Si aucun filtre supplémentaire (mot-clé/niveau/binaire/chaîne) n’est configuré, tout événement de ce fournisseur démarrera le service.<sup>[[1]](#references)</sup>

- Exemple (WebClient/WebDAV) : fournisseur {22B6D684-FA63-4578-87C9-EFFCBE6643C7}<sup>[[6]](#references)</sup>
  - Lister le déclencheur : `sc.exe qtriggerinfo webclient`
  - Vérifier que le fournisseur est enregistré : `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`
  - L’émission d’événements correspondants nécessite généralement du code qui journalise des événements auprès de ce fournisseur ; en l’absence de filtres, n’importe quel événement suffit.
  - Structure C minimale pour déclencher le fournisseur (lorsqu’aucun filtre ETW supplémentaire n’est configuré) :
    ```c
    GUID g = {0x22B6D684,0xFA63,0x4578,{0x87,0xC9,0xEF,0xFC,0xBE,0x66,0x43,0xC7}};
    REGHANDLE h; EVENT_DESCRIPTOR d;
    EventRegister(&g, NULL, NULL, &h);
    EventDescCreate(&d, 1, 0, 0, 4, 0, 0, 0);
    EventWrite(h, &d, 0, NULL);
    EventUnregister(h);
    ```

### <span class="translation-source-anchor" id="group-policy-triggers"></span>Déclencheurs de stratégie de groupe

Sous-types : ordinateur/utilisateur. Sur les hôtes joints à un domaine où la stratégie correspondante existe, le déclencheur s’exécute au démarrage. `gpupdate` seul ne le déclenchera pas en l’absence de modifications, mais :<sup>[[1]](#references)</sup>

- Activation : `gpupdate /force`
  - Si le type de stratégie pertinent existe, cela déclenche de manière fiable le déclencheur et démarre le service.

### <span class="translation-source-anchor" id="ip-address-available"></span>Adresse IP disponible

Se déclenche lors de l’obtention de la première adresse IP (ou de la perte de la dernière). Se produit souvent au démarrage.<sup>[[1]](#references)</sup>

- Activation : basculer la connectivité pour déclencher à nouveau, par exemple :
  ```cmd
  netsh interface set interface name="Ethernet" admin=disabled
  netsh interface set interface name="Ethernet" admin=enabled
  ```

### <span class="translation-source-anchor" id="device-interface-arrival"></span>Arrivée d’une interface de périphérique

Démarre un service lorsqu’une interface de périphérique correspondante apparaît. Si aucun élément de données n’est spécifié, tout périphérique correspondant au GUID de sous-type du déclencheur déclenchera celui-ci. Évalué au démarrage et lors du branchement à chaud.<sup>[[1]](#references)</sup>

- Activation : connecter/insérer un appareil (physique ou virtuel) correspondant à la classe/l’ID matériel indiqué par le sous-type de déclencheur.

### <span class="translation-source-anchor" id="domain-join-state"></span>État de jonction au domaine

Malgré la formulation déroutante de MSDN, cela évalue l’état du domaine au démarrage :<sup>[[1]](#references)</sup>
- DOMAIN_JOIN_GUID → démarrer le service si l’ordinateur est joint à un domaine
- DOMAIN_LEAVE_GUID → démarrer le service uniquement si l’ordinateur n’est PAS joint à un domaine

### <span class="translation-source-anchor" id="system-state-change--wnf-undocumented"></span>Changement d’état du système – WNF (non documenté)

Certains services utilisent des déclencheurs basés sur WNF non documentés (SERVICE_TRIGGER_TYPE 0x7). L’activation nécessite la publication de l’état WNF correspondant ; les détails dépendent du nom de l’état. Pour en savoir plus : fonctionnement interne de Windows Notification Facility.

### <span class="translation-source-anchor" id="aggregate-service-triggers-undocumented"></span>Déclencheurs de service agrégés (non documentés)

Observé sous Windows 11 pour certains services (par exemple, CDPSvc). La configuration agrégée est stockée dans :

- HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents

La valeur Trigger d’un service est un GUID ; la sous-clé portant ce GUID définit l’événement agrégé. Le déclenchement de n’importe quel événement constitutif démarre le service.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="firewall-port-event-quirks-and-dos-risk"></span>Événement de port de pare-feu (comportements atypiques et risque de DoS)

On a observé qu’un déclencheur associé à un port/protocole spécifique se déclenche à chaque modification d’une règle de pare-feu (désactivation/suppression/ajout), et pas seulement pour le port spécifié. Pire encore, configurer un port sans protocole peut corrompre le démarrage de BFE après plusieurs redémarrages, entraînant une cascade de défaillances de services et empêchant la gestion du pare-feu. À utiliser avec une extrême prudence.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-workflow"></span>Procédure pratique

1) Énumérez les déclencheurs des services intéressants (RemoteRegistry, WebClient, EFS, …) :
- `sc.exe qtriggerinfo <Service>`
- `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`

2) Si un déclencheur de point de terminaison réseau existe :
- Canal nommé → tenter une ouverture côté client vers \\.\pipe\<PipeName>
- Point de terminaison RPC → effectuer une recherche dans l’Endpoint Mapper pour obtenir l’UUID de l’interface

3) Si un déclencheur ETW existe :
- Vérifiez le fournisseur et les filtres avec `sc.exe qtriggerinfo` ; en l’absence de filtres, tout événement de ce fournisseur démarrera le service

4) Pour les déclencheurs de stratégie de groupe/IP/appareil/domaine :
- Utilisez des leviers liés à l’environnement : `gpupdate /force`, désactivez puis réactivez les cartes réseau, connectez des appareils à chaud, etc.

## <span class="translation-source-anchor" id="related"></span>Articles connexes

- Après avoir démarré un service privilégié via un déclencheur de canal nommé, vous pourrez peut-être l’usurper :

{{#ref}}
named-pipe-client-impersonation.md
{{#endref}}

## <span class="translation-source-anchor" id="quick-command-recap"></span>Récapitulatif rapide des commandes

- Lister les déclencheurs (localement) : `sc.exe qtriggerinfo <Service>`
- Vue du registre : `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`
- API Win32 : `QueryServiceConfig2(..., SERVICE_CONFIG_TRIGGER_INFO, ...)`
- RPC distant (Titanis) : `Scm.exe qtriggers`
- Vérification du fournisseur ETW (WebClient) : `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`

## <span class="translation-source-anchor" id="gotchas--operator-notes"></span>Pièges et remarques pour les opérateurs

- Vérifiez d’abord le type de démarrage du service avec `sc.exe qc <Service>`. S’il est `DISABLED`, déclencher le service ne suffit pas ; vous devez d’abord trouver un moyen de modifier sa configuration.
- Les services démarrés par déclencheur peuvent s’arrêter de nouveau lorsqu’ils deviennent inactifs. Si l’action qui suit dépend d’un écouteur éphémère (RPC/canal nommé/WebDAV), déclenchez-le et utilisez-le immédiatement.
- `sc.exe qtriggerinfo` ne reconnaît pas pleinement tous les types de déclencheurs non documentés. Pour les déclencheurs agrégés sur les versions récentes de Windows, vérifiez le GUID sous-jacent et les événements constitutifs dans `HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents`.

## <span class="translation-source-anchor" id="detection-and-hardening-notes"></span>Remarques sur la détection et le renforcement de la sécurité

- Établissez une référence et auditez TriggerInfo pour l’ensemble des services. Examinez également HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents pour les déclencheurs agrégés.
- Surveillez les recherches EPM suspectes visant des UUID de services privilégiés ainsi que les tentatives de connexion à des canaux nommés précédant le démarrage de services.
- Limitez les personnes autorisées à modifier les déclencheurs de services ; considérez comme suspectes les défaillances inattendues de BFE après des modifications de déclencheurs.

## <span class="translation-source-anchor" id="references"></span>Références
- [1] [Il existe plusieurs façons de déclencher un service Windows (TrustedSec)](https://trustedsec.com/blog/theres-more-than-one-way-to-trigger-a-windows-service)
- [2] [Fonction QueryServiceConfig2 (API Win32)](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceconfig2a)
- [3] [MS-SCMR : protocole distant du gestionnaire de contrôle des services – QueryServiceConfig2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/705b624a-13de-43cc-b8a2-99573da3635f)
- [4] [TrustedSec Titanis (énumération des déclencheurs SCM)](https://github.com/trustedsec/Titanis)
- [5] [Rétro-ingénierie de npsvctrig.sys - Déclencheurs de service par canal nommé (Inbits)](https://inbits-sec.com/posts/npsvctrig-notes/)
- [6] [Démarrer le service WebClient par programmation (Tyranid)](https://www.tiraniddo.dev/2015/03/starting-webclient-service.html)

{{#include ../../banners/hacktricks-training.md}}
