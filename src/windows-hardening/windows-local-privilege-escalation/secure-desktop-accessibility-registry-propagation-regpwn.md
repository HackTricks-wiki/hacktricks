# <span class="translation-source-anchor" id="secure-desktop-accessibility-registry-propagation-lpe-regpwn"></span>Propagation des paramètres d’accessibilité du Bureau sécurisé dans le Registre : LPE (RegPwn)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Présentation

Cette page décrit le **comportement avant correctif** : MDSec a signalé que RegPwn a été corrigé dans les **mises à jour du Patch Tuesday de mars 2026**.<sup>[[1]](#references)</sup>

Les fonctionnalités d’accessibilité de Windows enregistrent la configuration de l’utilisateur sous HKCU et la propagent vers des emplacements HKLM propres à chaque session. Lors d’une transition vers le **Bureau sécurisé** (écran de verrouillage ou invite UAC), les composants **SYSTEM** recopient ces valeurs. Si **la clé HKLM propre à la session est accessible en écriture par l’utilisateur**, elle devient un point de passage privilégié pour les écritures, qui peut être redirigé à l’aide de **liens symboliques du Registre**, permettant ainsi une **écriture arbitraire dans le Registre en tant que SYSTEM**.<sup>[[1]](#references)</sup>

La technique RegPwn exploite cette chaîne de propagation grâce à une brève fenêtre de course, stabilisée par un **verrou opportuniste (oplock)** sur un fichier utilisé par `osk.exe`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="registry-propagation-chain-accessibility---secure-desktop"></span>Chaîne de propagation du Registre (Accessibilité -> Bureau sécurisé)

Exemple de fonctionnalité : **clavier visuel** (`osk`). Les emplacements concernés sont les suivants :

- **Liste des fonctionnalités à l’échelle du système** :
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs`
- **Configuration par utilisateur (accessible en écriture par l’utilisateur)** :
  - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
- **Configuration HKLM propre à la session (créée par `winlogon.exe`, accessible en écriture par l’utilisateur)** :
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- **Ruche de profil LocalSystem (contexte SYSTEM)** :
  - `HKU\.DEFAULT\Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`

`HKU\.DEFAULT` est la **ruche de profil LocalSystem**, et non le modèle de profil par défaut utilisé pour créer de nouveaux profils utilisateur (`C:\Users\Default\NTUSER.DAT`).<sup>[[3]](#references)[[4]](#references)</sup>

Propagation lors d’une transition vers le Bureau sécurisé (version simplifiée) :

1. **L’utilisateur `atbroker.exe`** copie `HKCU\...\ATConfig\osk` vers `HKLM\...\Session<session id>\ATConfig\osk`.
2. **SYSTEM `atbroker.exe`** copie `HKLM\...\Session<session id>\ATConfig\osk` vers `HKU\.DEFAULT\...\ATConfig\osk`.
3. **SYSTEM `osk.exe`** recopie `HKU\.DEFAULT\...\ATConfig\osk` vers `HKLM\...\Session<session id>\ATConfig\osk`.

Si la sous-arborescence HKLM de la session est accessible en écriture par l’utilisateur, les étapes 2 et 3 permettent une écriture SYSTEM via un emplacement que l’utilisateur peut remplacer.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-arbitrary-system-registry-write-via-registry-links"></span>Primitive : écriture arbitraire dans le Registre en tant que SYSTEM via des liens du Registre

Remplacez la clé propre à la session, accessible en écriture par l’utilisateur, par un **lien symbolique du Registre** pointant vers une destination choisie par l’attaquant. Lors de la copie effectuée par SYSTEM, le lien est suivi et des valeurs contrôlées par l’attaquant sont écrites dans la clé cible arbitraire.

Idée clé :

- Cible de l’écriture de la victime (accessible en écriture par l’utilisateur) :
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- L’attaquant remplace cette clé par un **lien du Registre** vers n’importe quelle autre clé.
- SYSTEM effectue la copie et écrit dans la clé choisie par l’attaquant avec les autorisations SYSTEM.

Cela permet d’obtenir une primitive d’**écriture arbitraire dans le Registre avec les autorisations SYSTEM** .<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="winning-the-race-window-with-oplocks"></span>Gagner la fenêtre de course grâce aux oplocks

Il existe une courte fenêtre de temps entre le démarrage de **`osk.exe` avec les autorisations SYSTEM** et l’écriture de la clé propre à la session. Pour fiabiliser l’opération, l’exploit place un **oplock** sur :

```
C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml
```

Lorsque l’oplock se déclenche, l’attaquant remplace la clé HKLM propre à la session par un lien de registre, laisse l’écriture SYSTEM s’effectuer, puis supprime le lien.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="example-exploitation-flow-high-level"></span>Exemple de déroulement de l’exploitation (vue d’ensemble)

1. Récupérer l’**ID de session** actuel à partir du jeton d’accès.
2. Démarrer une instance masquée de `osk.exe`, puis attendre brièvement (pour s’assurer que l’oplock se déclenchera).
3. Écrire les valeurs contrôlées par l’attaquant dans :
   - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
4. Définir un **oplock** sur `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`.
5. Déclencher le **Bureau sécurisé** (`LockWorkstation()`), ce qui entraîne le démarrage de `atbroker.exe` / `osk.exe` par SYSTEM.
6. Au déclenchement de l’oplock, remplacer `HKLM\...\Session<session id>\ATConfig\osk` par un **lien de registre** pointant vers une cible arbitraire.
7. Attendre brièvement la fin de la copie effectuée par SYSTEM, puis supprimer le lien.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="converting-the-primitive-to-system-execution"></span>Transformer la primitive en exécution avec les autorisations SYSTEM

Une méthode simple consiste à écraser une valeur de **configuration de service** (par exemple, `ImagePath`), puis à démarrer le service. Le PoC RegPwn écrase `ImagePath` de **`msiserver`** et le déclenche en instanciant l’**objet COM MSI**, ce qui entraîne l’exécution de code avec les autorisations **SYSTEM** .<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="related"></span>Articles connexes

Pour les stratégies qui contrôlent les invites d’élévation de l’UAC, consultez [UAC - Contrôle de compte d’utilisateur](../authentication-credentials-uac-and-efs/uac-user-account-control.md#uac).

Pour en savoir plus sur les autres comportements du Bureau sécurisé et d’UIAccess, consultez :

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Adieu, RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [2] [PoC RegPwn](https://github.com/mdsecactivebreach/RegPwn)
- [3] [L’utilisateur .Default n’est pas l’utilisateur par défaut - The Old New Thing](https://devblogs.microsoft.com/oldnewthing/20070302-00/?p=27783)
- [4] [Personnaliser le profil utilisateur par défaut à l’aide de CopyProfile - Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/customize-the-default-user-profile-by-using-copyprofile?view=windows-11)

{{#include ../../banners/hacktricks-training.md}}
