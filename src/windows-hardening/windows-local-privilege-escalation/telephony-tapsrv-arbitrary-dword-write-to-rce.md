# <span class="translation-source-anchor" id="telephony-tapsrv-arbitrary-dword-write-to-rce-tapi-server-mode"></span>Écriture DWORD arbitraire via Telephony tapsrv menant à une exécution de code à distance (mode serveur TAPI)

{{#include ../../banners/hacktricks-training.md}}

Lorsque le service Téléphonie de Windows (TapiSrv, `tapisrv.dll`) est configuré comme **serveur TAPI**, il expose l’**interface MSRPC `tapsrv` via le canal nommé `\pipe\tapsrv`** aux clients SMB authentifiés. La CVE-2026-20931, qui concerne la transmission asynchrone d’événements, permet à un attaquant de transformer un handle présenté comme celui d’un mailslot en **écriture contrôlée de 4 octets dans un fichier préexistant accessible en écriture par `NETWORK SERVICE`**. La chaîne publiée écrase la liste des administrateurs Téléphonie, puis permet d’atteindre le chargement d’une DLL réservé aux administrateurs et d’exécuter du code en tant que `NETWORK SERVICE`.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="attack-surface"></span>Surface d’attaque

- **Exposition à distance uniquement si la fonctionnalité est activée** : `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Telephony\Server\DisableSharing` doit autoriser le partage (ou être configuré via `TapiMgmt.msc` / `tcmsetup /c <server>`). Par défaut, `tapsrv` est réservé à un usage local.
- Interface : MS-TRP (`tapsrv`) via un **canal nommé SMB** ; l’attaquant doit donc disposer d’identifiants SMB valides.
- Compte de service : `NETWORK SERVICE` (démarrage manuel, à la demande).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-mailslot-path-confusion--arbitrary-dword-write"></span>Primitif : confusion sur le chemin du mailslot → écriture DWORD arbitraire
- `ClientAttach(pszDomainUser, pszMachine, ...)` initialise la transmission asynchrone des événements. En mode extraction, le service effectue ce qui suit :
  ```c
  CreateFileW(pszDomainUser, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  ```
  sans vérifier que `pszDomainUser` est un chemin de mailslot (`\\*\MAILSLOT\...`). Tout **chemin de système de fichiers existant** accessible en écriture par `NETWORK SERVICE` est accepté.
- Chaque écriture d’événement asynchrone stocke un seul **`DWORD` = `InitContext`** (contrôlé par l’attaquant dans la requête `Initialize` suivante) dans le handle ouvert, ce qui permet une **écriture à l’emplacement choisi de la valeur choisie (4 octets)**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="forcing-deterministic-writes"></span>Forcer des écritures déterministes
1. **Ouvrir le fichier cible** : `ClientAttach` avec `pszDomainUser = <existing writable path>` (par exemple, `C:\Windows\TAPI\tsec.ini`).
2. Pour chaque `DWORD` à écrire, exécuter la séquence RPC suivante via `ClientRequest` :
   - `Initialize` (`Req_Func 47`) : définir `InitContext = <4-byte value>` et `pszModuleName = DIALER.EXE` (ou une autre entrée en tête de la liste de priorité par utilisateur).
   - `LRegisterRequestRecipient` (`Req_Func 61`) : `dwRequestMode = LINEREQUESTMODE_MAKECALL`, `bEnable = 1` (enregistre l’application de ligne et recalcule le destinataire ayant la priorité la plus élevée).
   - `TRequestMakeCall` (`Req_Func 121`) : force l’appel à `NotifyHighestPriorityRequestRecipient`, ce qui génère l’événement asynchrone.
   - `GetAsyncEvents` (`Req_Func 0`) : retire l’événement de la file et termine l’écriture.
   - Rappeler `LRegisterRequestRecipient` avec `bEnable = 0` (désenregistrement).
   - `Shutdown` (`Req_Func 86`) pour démanteler l’application de ligne.
- Contrôle de priorité : le destinataire « prioritaire » est choisi en comparant `pszModuleName` à `HKCU\Software\Microsoft\Windows\CurrentVersion\Telephony\HandoffPriorities\RequestMakeCall` (lu pendant l’emprunt d’identité du client). Si nécessaire, insérer le nom de votre module via `LSetAppPriority` (`Req_Func 69`).
- Le fichier **doit déjà exister** , car `OPEN_EXISTING` est utilisé. Parmi les fichiers courants accessibles en écriture par `NETWORK SERVICE` : `C:\Windows\System32\catroot2\dberr.txt`, `C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Temp\MpCmdRun.log`, `...\MpSigStub.log`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="from-dword-write-to-rce-inside-tapisrv"></span>De l’écriture DWORD à l’exécution de code à distance dans TapiSrv
1. **Vous accorder les droits d’« administrateur » de téléphonie** : cibler `C:\Windows\TAPI\tsec.ini` et ajouter `[TapiAdministrators]\r\n<DOMAIN\\user>=1` à l’aide des écritures de 4 octets ci-dessus. Démarrer une **nouvelle** session (`ClientAttach`) pour que le service relise le fichier INI et définisse `ptClient->dwFlags |= 9` pour votre compte.
2. **Chargement de DLL réservé aux administrateurs** : envoyer `GetUIDllName` avec `dwObjectType = TUISPIDLL_OBJECT_PROVIDERID` et fournir un chemin via `dwProviderFilenameOffset`. Pour les administrateurs, le service exécute `LoadLibrary(path)`, puis appelle l’export `TSPI_providerUIIdentify` :
   - Fonctionne avec les chemins UNC vers un véritable partage SMB Windows ; certains serveurs SMB d’attaquants échouent avec `ERROR_SMB_GUEST_LOGON_BLOCKED`.
   - Autre possibilité : déposer lentement une DLL locale à l’aide de la même primitive d’écriture de 4 octets, puis la charger.
3. **Charge utile** : l’export s’exécute sous `NETWORK SERVICE`. Une DLL minimale peut exécuter `cmd.exe /c whoami /all > C:\Windows\Temp\poc.txt` et renvoyer une valeur non nulle (par exemple `0x1337`) afin que le service décharge la DLL, ce qui confirme son exécution.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hardening--detection-notes"></span>Notes sur le renforcement de la sécurité et la détection
- Installez la mise à jour de sécurité Microsoft pour CVE-2026-20931. Désactivez également le mode serveur TAPI, sauf s’il est nécessaire, et bloquez l’accès distant à `\pipe\tapsrv`.
- Validez l’espace de noms des mailslots (`\\*\MAILSLOT\`) avant d’ouvrir les chemins fournis par les clients.
- Verrouillez les ACL de `C:\Windows\TAPI\tsec.ini` et surveillez les modifications ; déclenchez une alerte en cas d’appels à `GetUIDllName` chargeant des chemins non définis par défaut.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Qui est au bout du fil ? Exploiter une exécution de code à distance dans le service de téléphonie Windows (CVE-2026-20931)](https://swarm.ptsecurity.com/whos-on-the-line-exploiting-rce-in-windows-telephony-service/)
- [2] [Centre de réponse de sécurité Microsoft — CVE-2026-20931](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-20931)

{{#include ../../banners/hacktricks-training.md}}
