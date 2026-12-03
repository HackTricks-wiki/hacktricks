# <span class="translation-source-anchor" id="admin-protection-bypasses-via-uiaccess"></span>Contournements de la protection des administrateurs via UIAccess

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Présentation
- AppInfo de Windows expose le chemin interne `RAiLaunchAdminProcess` utilisé pour démarrer les applications UIAccess à des fins d’accessibilité. UIAccess permet à certaines applications d’interagir au-delà des limites de l’isolation des privilèges de l’interface utilisateur (UIPI) ; il ne contourne pas toutes les limites de sécurité des processus.<sup>[[1]](#references)[[3]](#references)</sup>
- L’activation directe de UIAccess nécessite `NtSetInformationToken(TokenUIAccess)` avec **SeTcbPrivilege** ; les appelants à faibles privilèges s’appuient donc sur le service. Avant d’activer UIAccess, le service effectue trois vérifications sur le binaire cible :
  - Le manifeste intégré contient `uiAccess="true"`.
  - Signé par n’importe quel certificat approuvé par le magasin racine de l’ordinateur local (aucune exigence d’EKU ou de signature Microsoft).
  - Situé dans un chemin du lecteur système accessible uniquement aux administrateurs (par ex. `C:\Windows`, `C:\Windows\System32`, `C:\Program Files`, à l’exclusion de certains sous-chemins accessibles en écriture).
- `RAiLaunchAdminProcess` ne demande aucun consentement pour les lancements UIAccess (sinon, les outils d’accessibilité ne pourraient pas interagir avec la demande).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="token-shaping-and-integrity-levels"></span>Ajustement du jeton et niveaux d’intégrité
- Si les vérifications réussissent, AppInfo **copie le jeton de l’appelant**, active UIAccess et augmente le niveau d’intégrité (IL) :
  - Utilisateur administrateur limité (l’utilisateur appartient au groupe Administrateurs, mais s’exécute avec un jeton filtré) ➜ **IL élevé**.
  - Utilisateur non administrateur ➜ augmentation de l’IL de **+16 niveaux** , jusqu’à la limite **Élevé** (l’IL Système n’est jamais attribué).
  - Si le jeton de l’appelant dispose déjà de UIAccess, l’IL reste inchangé.
- Astuce du « cliquet » : un processus UIAccess peut désactiver UIAccess pour lui-même, se relancer via `RAiLaunchAdminProcess` et gagner une nouvelle augmentation de 16 niveaux d’IL. Passer de Moyen à Élevé nécessite 255 relances (c’est bruyant, mais ça fonctionne).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="why-uiaccess-enables-an-admin-protection-escape"></span>Pourquoi UIAccess permet de contourner la protection des administrateurs
- UIAccess permet à un processus dont l’IL est inférieur d’envoyer des messages de fenêtre à des fenêtres dont l’IL est supérieur (en contournant les filtres UIPI). À **IL égal**, les primitives d’interface classiques telles que `SetWindowsHookEx` **permettent bien l’injection de code et le chargement de DLL** dans tout processus possédant une fenêtre (y compris les **fenêtres réservées aux messages** utilisées par COM). 
- La protection des administrateurs lance le processus UIAccess sous **l’identité de l’utilisateur limité** , mais avec un **IL élevé**, sans avertissement. Une fois qu’un code arbitraire s’exécute dans ce processus UIAccess à IL élevé, l’attaquant peut l’injecter dans d’autres processus à IL élevé sur le bureau (même ceux appartenant à d’autres utilisateurs), ce qui compromet la séparation prévue.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hwnd-to-process-handle-primitive-getprocesshandlefromhwnd--ntusergetwindowprocesshandle"></span>Primitive permettant d’obtenir un handle de processus à partir d’un HWND (`GetProcessHandleFromHwnd` / `NtUserGetWindowProcessHandle`)
- Dans Windows 10 version 1803 et ultérieures, l’API a été déplacée dans Win32k (`NtUserGetWindowProcessHandle`) et peut ouvrir un handle de processus avec un `DesiredAccess` fourni par l’appelant. Le chemin d’exécution du noyau utilise `ObOpenObjectByPointer(..., KernelMode, ...)`, ce qui contourne les vérifications d’accès normales en mode utilisateur.<sup>[[2]](#references)</sup>
- En pratique, les préconditions sont les suivantes : la fenêtre cible doit se trouver sur le même bureau et les vérifications UIPI doivent réussir. Historiquement, un appelant disposant de UIAccess pouvait contourner un échec UIPI et obtenir malgré tout un handle en mode noyau (corrigé par CVE-2023-41772).
- Impact historique : un handle de fenêtre devenait une **capacité** permettant d’accéder au processus, par exemple avec `PROCESS_DUP_HANDLE`, `PROCESS_VM_READ`, `PROCESS_VM_WRITE` ou `PROCESS_VM_OPERATION`, alors que l’appelant n’aurait normalement pas pu obtenir ces droits. Avant les correctifs documentés, cela pouvait franchir les limites des environnements isolés et des processus protégés lorsqu’une cible exposait une fenêtre, y compris une fenêtre réservée aux messages.<sup>[[2]](#references)</sup>
- Déroulement pratique de l’abus : énumérer ou localiser les HWND (par ex. `EnumWindows`/`FindWindowEx`), résoudre le PID propriétaire (`GetWindowThreadProcessId`), appeler `GetProcessHandleFromHwnd`, puis utiliser le handle retourné pour lire/écrire en mémoire ou recourir à des primitives de détournement de code.
- Comportement après correctif : UIAccess n’accorde plus d’ouvertures en mode noyau en cas d’échec UIPI, et les droits d’accès autorisés sont limités à l’ensemble d’anciens hooks ; Windows 11 24H2 ajoute des contrôles de protection des processus et des voies plus sûres activées par indicateur de fonctionnalité. Désactiver UIPI à l’échelle du système (`EnforceUIPI=0`) affaiblit ces protections.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="secure-directory-validation-weaknesses-appinfo-aichecksecureapplicationdirectory"></span>Faiblesses de validation des répertoires sécurisés (AppInfo `AiCheckSecureApplicationDirectory`)
AppInfo résout le chemin fourni via `GetFinalPathNameByHandle`, puis applique des **vérifications de chaîne d’autorisation/de refus** à l’aide de racines/exclusions codées en dur. Plusieurs catégories de contournement découlent de cette validation simpliste :
- **Flux nommés de répertoire** : les répertoires accessibles en écriture exclus (par ex. `C:\Windows\tracing`) peuvent être contournés à l’aide d’un flux nommé sur le répertoire lui-même, par ex. `C:\Windows\tracing:file.exe`. Les vérifications de chaîne voient `C:\Windows\` et ne détectent pas le sous-chemin exclu.
- **Fichier/répertoire accessible en écriture dans une racine autorisée** : `CreateProcessAsUser` **n’exige pas l’extension `.exe`**. Remplacer n’importe quel fichier accessible en écriture sous une racine autorisée par une charge utile exécutable fonctionne ; copier un EXE signé avec `uiAccess="true"` dans n’importe quel sous-répertoire accessible en écriture (par ex. des restes de mises à jour comme `Tasks_Migrated`, s’ils sont présents) lui permet de passer la vérification du chemin sécurisé.
- **MSIX dans `C:\Program Files\WindowsApps` (corrigé)** : les utilisateurs non administrateurs pouvaient installer des packages MSIX signés qui se retrouvaient dans `WindowsApps`, un emplacement qui n’était pas exclu. Emballer un binaire UIAccess dans le MSIX, puis le lancer via `RAiLaunchAdminProcess`, permettait d’obtenir un **processus UIAccess à IL élevé sans invite**. Microsoft a atténué le problème en excluant ce chemin ; la capacité restreinte `uiAccess` de MSIX exigeait déjà une installation par un administrateur.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="attack-workflow-high-il-without-a-prompt"></span>Flux d’attaque (IL élevé sans invite)
1. Obtenir/créer un **binaire UIAccess signé** (manifeste `uiAccess="true"`). Pour une évaluation réaliste, effectuer les tests avec du matériel de confiance et des chemins explicitement autorisés pour le laboratoire ; ne pas ajouter un certificat d’attaquant au magasin racine de l’ordinateur local d’une machine de production.
2. Le placer à un emplacement accepté par la liste d’autorisation d’AppInfo (ou exploiter un cas limite de validation de chemin/un artefact accessible en écriture, comme ci-dessus).
3. Appeler `RAiLaunchAdminProcess` pour le lancer **sans invite** avec UIAccess et un IL élevé.
4. Depuis ce point d’appui à IL élevé, cibler un autre processus à IL élevé sur le bureau à l’aide de **hooks de fenêtre/injection de DLL** ou d’autres primitives au même IL pour compromettre entièrement le contexte administrateur.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="enumerating-candidate-writable-paths"></span>Énumération des chemins accessibles en écriture potentiels
Exécuter l’utilitaire PowerShell pour découvrir les objets accessibles en écriture/modifiables dans des racines nominalement sécurisées, du point de vue d’un jeton choisi :<sup>[[1]](#references)</sup>

```powershell
$paths = "C:\\Windows","C:\\Program Files","C:\\Program Files (x86)"
Get-AccessibleFile -Win32Path $paths -Access Execute,WriteData `
  -DirectoryAccess AddFile -Recurse -ProcessId <PID>
```

- L’exécuter en tant qu’administrateur pour obtenir une visibilité plus large ; définir `-ProcessId` sur un processus à faibles privilèges pour reproduire les accès de son jeton.
- Filtrer manuellement les sous-répertoires connus comme non autorisés avant d’utiliser les candidats avec `RAiLaunchAdminProcess`.

## <span class="translation-source-anchor" id="related"></span>Articles connexes

LPE par propagation du registre d’accessibilité du Bureau sécurisé (RegPwn) :

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Contourner la protection de l’administrateur en exploitant UI Access](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [Analyse approfondie de GetProcessHandleFromHwnd (GPHFH)](https://projectzero.google/2026/02/gphfh-deep-dive.html)
- [3] [Microsoft Learn — applications UIAccess](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works#uiaccess-applications)

{{#include ../../banners/hacktricks-training.md}}
