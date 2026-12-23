# <span class="translation-source-anchor" id="windows-event-log-analysis"></span>Analyse des journaux d’événements Windows

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="log-locations-and-viewers"></span>Emplacements et visionneuses des journaux

Selon le fournisseur, les événements Windows peuvent contenir :

- Ce qui s’est passé
- Un horodatage `TimeCreated`, à interpréter en fonction du schéma de l’événement et du contexte temporel de l’hôte
- Utilisateurs concernés
- Hôtes concernés (nom d’hôte, adresse IP)
- Ressources consultées (fichiers, dossiers, imprimantes ou services).<sup>[[6]](#references)</sup>

Avant Windows Vista, les journaux d’événements utilisaient généralement l’ancien format binaire dans `C:\Windows\System32\config` ; Vista et les versions ultérieures utilisent le format Windows Event Log, généralement dans `C:\Windows\System32\winevt\Logs`, les fichiers `.evtx` contenant les données d’événement rendues en XML.<sup>[[3]](#references)[[4]](#references)</sup>

La ruche SYSTEM du registre stocke la configuration des canaux dans **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`**, notamment le chemin d’accès du fichier configuré et les paramètres de conservation.<sup>[[4]](#references)</sup>

Ils peuvent être consultés avec l’Observateur d’événements Windows (**`eventvwr.msc`**) ou des outils tels que [**Event Log Explorer**](https://eventlogxp.com) et [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md).<sup>[[1]](#references)[[5]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Comprendre la journalisation des événements de sécurité Windows

Sous Vista et les versions ultérieures, le canal Security est généralement stocké dans `C:\Windows\System32\winevt\Logs\Security.evtx`. Sa taille maximale et sa stratégie de rétention sont configurables ; avec la journalisation circulaire, les anciens enregistrements peuvent être écrasés lorsque le fichier atteint sa limite. Le canal peut enregistrer des événements d’authentification, de fermeture de session, de privilèges, de stratégie d’audit et d’accès aux objets lorsque l’audit correspondant est activé.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>Principaux ID d’événement pour l’authentification des utilisateurs :

- **ID d’événement 4624** : ouverture de session réussie.<sup>[[7]](#references)</sup>
- **ID d’événement 4625** : échec d’ouverture de session.<sup>[[8]](#references)</sup>
- **ID d’événement 4634** : une session d’ouverture de session a été terminée.<sup>[[9]](#references)</sup>
- **ID d’événement 4647** : un utilisateur a lancé une fermeture de session.<sup>[[10]](#references)</sup>
- **ID d’événement 4672** : des privilèges spéciaux ont été attribués à une nouvelle ouverture de session ; c’est courant pour les comptes système et administrateur, et ne constitue donc pas à lui seul une preuve d’activité malveillante.<sup>[[11]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>Types d’ouverture de session couramment consignés dans les événements 4624, 4625, 4634 et 4647 :

- **Interactive (2)** : ouverture de session locale interactive.
- **Network (3)** : accès à une ressource partagée.
- **Batch (4)** : ouverture de session d’un processus par lots.
- **Service (5)** : ouverture de session d’un service.
- **Unlock (7)** : déverrouillage d’un poste de travail.
- **NetworkCleartext (8)** : ouverture de session réseau qui transmet les identifiants en clair au package d’authentification.
- **NewCredentials (9)** : ouverture de session utilisant d’autres identifiants fournis pour les connexions sortantes.
- **RemoteInteractive (10)** : ouverture de session via le Bureau à distance ou les Services Terminal Server.
- **CachedInteractive (11)** : ouverture de session interactive utilisant des identifiants de domaine mis en cache.
- **CachedRemoteInteractive (12)** : ouverture de session interactive à distance mise en cache.
- **CachedUnlock (13)** : Un déverrouillage à l’aide d’informations d’identification mises en cache.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>Codes d’état et de sous-état pour l’événement 4625 :

- **0xC0000064** : utilisateur inexistant.
- **0xC000006A** : Nom d’utilisateur correct, mais mot de passe incorrect.
- **0xC0000234** : Compte verrouillé.
- **0xC0000072** : Compte désactivé.
- **0xC000006F** : Connexion en dehors des heures autorisées.
- **0xC0000070** : Violation d’une restriction de poste de travail.
- **0xC0000193** : Compte expiré.
- **0xC0000071** : Mot de passe expiré.
- **0xC0000133** : L’écart entre l’heure du client et celle du serveur est trop important.
- **0xC0000224** : Le compte doit changer son mot de passe.
- **0xC0000225** : `STATUS_NOT_FOUND` ; le code seul ne permet pas d’identifier un bogue système ou une attaque.
- **0xC000015B** : Le type d’ouverture de session demandé n’est pas accordé au compte.<sup>[[8]](#references)[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>ID d’événement 4616 :

- **Changement d’heure** : l’heure du système a été modifiée. De nombreux événements reflètent une correction normale du service de synchronisation horaire ; corrélez donc l’auteur et la source horaire avant d’y voir une falsification.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>ID d’événement 12, 13, 1074, 6005, 6006, 6008 et 6009 :

- **Contexte d’alimentation et de service** : L’événement 12 enregistre le démarrage du système d’exploitation, le 13 son arrêt, le 1074 un arrêt ou redémarrage planifié, le 6008 signale un arrêt inattendu et le 6009 enregistre la version de Windows au démarrage. Les événements 6005 et 6006 indiquent respectivement le démarrage et l’arrêt du service Journal des événements ; ils ne prouvent pas, à eux seuls, le démarrage et l’arrêt du système d’exploitation.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>ID d’événement 1102 :

- **Suppression du journal** : l’événement 1102 consigne l’effacement du journal d’audit de sécurité ; examinez l’auteur et les événements environnants plutôt que de présumer une intention sur la seule base de cet événement.<sup>[[19]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>ID d’événement pour le suivi des périphériques USB :

- **20001 / 20003** : événements d’installation de périphérique `UserPnp` qui peuvent aider à établir une première utilisation ou une activité d’installation.
- **10000 / 10100** : événements `DriverFrameworks-UserMode` pouvant accompagner l’activité d’un périphérique.
- **ID d’événement 112** : activité `DeviceSetupManager/Admin` pouvant fournir des horodatages liés à l’insertion.
- La signification des fournisseurs, des canaux et des événements varie selon la version de Windows ; vérifiez le nom du fournisseur et les données de l’événement avant de lui attribuer une signification.<sup>[[16]](#references)</sup>

Pour des exemples pratiques concernant les types d’ouverture de session et les éléments d’authentification associés, consultez [le guide détaillé d’Altered Security](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them).<sup>[[17]](#references)</sup>

Les détails de l’événement, notamment le type d’ouverture de session, l’état, le sous-état, l’adresse source et les champs du processus, fournissent le contexte de l’ID d’événement 4625 ; un code d’état ou une répétition d’échecs constitue une piste d’enquête, et non une conclusion.<sup>[[8]](#references)[[12]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Récupération des événements Windows

Les journaux d’événements étant généralement circulaires, les enregistrements écrasés par le journaliseur peuvent être irrécupérables. Préservez une image forensique ou une copie de travail avant toute interaction avec un système en fonctionnement ; n’utilisez un analyseur ou un outil de récupération validé tel que **Bulk_extractor** qu’après avoir confirmé que la version de l’outil prend en charge les données `.evtx` ciblées, et ne débranchez pas un système en fonctionnement dans le seul but d’essayer de récupérer des événements.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Repérer les attaques courantes à l’aide des événements Windows

Pour consulter une référence pratique des ID d’événement, reportez-vous au lien existant [Red Team Recipe](https://redteamrecipe.com/event-codes/) et vérifiez ses exemples à l’aide de la documentation du fournisseur ci-dessus.

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>Attaques par force brute

Corrélez les échecs répétés associés à l’ID d’événement 4625 avec une réussite ultérieure associée à l’ID 4624, le type d’ouverture de session, l’état, la source et le contexte du compte ; cette séquence constitue un indice à examiner, et non la preuve d’une attaque.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>Modification de l’heure

L’ID d’événement 4616 consigne les changements de l’heure système, qui peuvent compliquer l’analyse chronologique ; comparez-le aux données du service de synchronisation horaire et de l’hôte.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>Suivi des périphériques USB

Les ID d’événement USB sont propres à chaque fournisseur ; corrélez `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100 et `DeviceSetupManager/Admin` 112 avec [SetupAPI](README.md#setupapi) et les [artefacts du registre](interesting-windows-registry-keys.md#usb-information).<sup>[[2]](#references)[[16]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>Événements d’alimentation du système

Utilisez les événements 12/13/1074/6008/6009 pour obtenir le contexte du démarrage, de l’arrêt, du redémarrage du système d’exploitation et des coupures de courant inattendues ; les événements 6005/6006 indiquent le démarrage/l’arrêt du service Journal des événements.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>Suppression du journal

L’ID d’événement de sécurité 1102 indique que le journal d’audit de sécurité a été effacé et doit être corrélé au compte et au processus responsables.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="related-windows-artifacts"></span>Artefacts Windows associés

Pour les preuves liées au système de fichiers, aux applications et au registre, consultez le [catalogue des artefacts Windows](README.md#choose-by-evidence-type).

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Outils d’analyse forensique d’Eric Zimmerman](https://ericzimmerman.github.io/#!index.md)
- [2] [Entrées du journal d’installation des périphériques SetupAPI](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [3] [Format des fichiers du journal des événements](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [4] [Clé de registre Eventlog](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [5] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [6] [Propriété d’événement TimeCreated](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [7] [Événement 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [8] [Événement 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [9] [Événement 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [10] [Événement 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [11] [Événement 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [12] [MS-ERREF : valeurs NTSTATUS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [13] [Événement 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [14] [Résoudre les redémarrages inattendus à l’aide des journaux d’événements système](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [15] [Résoudre les problèmes d’arrêt en cours](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [16] [Analyse forensique des périphériques de stockage USB sous Windows 10](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [17] [Les types d’ouverture de session Windows, c’est fantastique](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [18] [Explorateur du journal des événements](https://eventlogxp.com)
- [19] [Événement 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)

{{#include ../../../banners/hacktricks-training.md}}
