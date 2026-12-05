# <span class="translation-source-anchor" id="macos-keychain"></span>Trousseaux macOS

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-keychains"></span>Trousseaux principaux

- Le **trousseau de l’utilisateur** (`~/Library/Keychains/login.keychain-db`), qui sert à stocker les **identifiants propres à l’utilisateur** , comme les mots de passe des applications et des services Internet, les certificats générés par l’utilisateur, les mots de passe réseau et les clés publiques/privées générées par l’utilisateur.
- Le **trousseau système** (`/Library/Keychains/System.keychain`), qui stocke les **identifiants à l’échelle du système** , tels que les mots de passe Wi-Fi, les certificats racines du système, les clés privées du système et les mots de passe des applications système.<sup>[[1]](#references)</sup>
  - Il est possible de trouver d’autres composants, comme des certificats, dans `/System/Library/Keychains/*`
- Le **trousseau de protection des données** propre à chaque utilisateur apparaît sous le nom **Éléments locaux** ou **iCloud** dans Trousseaux d’accès. Il est distinct de `login.keychain-db` et comprend des éléments uniquement locaux ainsi que des éléments synchronisables ; `security` est principalement un outil destiné aux trousseaux basés sur des fichiers, donc un résultat succinct de `dump-keychain` ne permet pas d’exclure la présence d’identifiants ici.<sup>[[5]](#references)</sup>
- Sous **iOS** , il n’existe qu’un seul **trousseau** , situé dans `/private/var/Keychains/`. Ce dossier contient également des bases de données pour le `TrustStore`, les autorités de certification (`caissuercache`) et les entrées OSCP (`ocspache`).
  - Les apps sont limitées à leur espace privé dans le trousseau, selon leur identifiant d’application.

### <span class="translation-source-anchor" id="password-keychain-access"></span>Accès aux mots de passe du trousseau

Un trousseau **basé sur un fichier** copié n’est pas en clair. Le déchiffrement hors ligne de ses éléments protégés nécessite le mot de passe du trousseau ou du matériel cryptographique équivalent ; [**Chainbreaker**](https://github.com/n0fate/chainbreaker) cible ce format.<sup>[[1]](#references)</sup> Cela diffère d’une lecture en direct dans une session utilisateur déverrouillée, où les contrôles d’accès aux éléments peuvent autoriser la lecture ou déclencher une demande de confirmation sans qu’il soit nécessaire de saisir à nouveau le mot de passe de connexion. Le trousseau de protection des données repose sur un modèle différent de protection et de groupes d’accès.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="keychain-entries-protections"></span>Protections des entrées du trousseau

### <span class="translation-source-anchor" id="file-based-keychain-acls"></span>Listes de contrôle d’accès des trousseaux basés sur des fichiers

Les règles ACL de `SecAccess` et de liste de partitions ci-dessous décrivent les trousseaux **basés sur des fichiers** . Les éléments du trousseau de protection des données utilisent plutôt des groupes d’accès liés à la signature du code et des conditions facultatives `SecAccessControl` ; ne déduisez pas leur accessibilité d’un vidage des ACL d’un trousseau basé sur un fichier.<sup>[[5]](#references)</sup>

Chaque entrée d’un trousseau basé sur un fichier est régie par des **listes de contrôle d’accès (ACL)** , qui définissent qui peut effectuer différentes actions sur l’entrée du trousseau, notamment :<sup>[[1]](#references)[[2]](#references)</sup>

- **`kSecACLAuthorizationExportClear`** : autorise le détenteur à obtenir le secret en clair.
- **`kSecACLAuthorizationExportWrapped`** : autorise le détenteur à obtenir le secret en clair, chiffré à l’aide d’un autre mot de passe fourni.
- **`kSecACLAuthorizationAny`** : autorise le détenteur à effectuer n’importe quelle action.

Les ACL sont également associées à une **liste d’applications approuvées** pouvant effectuer ces actions sans demander de confirmation. Cette liste peut être :<sup>[[1]](#references)</sup>

- **N`il`** (aucune autorisation requise, **tout le monde est approuvé**)
- Une liste **vide** (**personne** n’est approuvé)
- **Liste** des **applications** spécifiques.

L’entrée peut également contenir la clé **`kSecACLAuthorizationPartitionID`,** qui sert à identifier le **teamid, apple,** et le **cdhash.**<sup>[[1]](#references)[[2]](#references)</sup>

- Si le **teamid** est spécifié, l’application doit avoir le **même teamid** pour **accéder à la valeur de l’entrée** **sans** **invite**.
- Si **apple** est spécifié, l’application doit être **signée** par **Apple**.
- Si le **cdhash** est indiqué, l’**application** doit avoir le **cdhash** spécifié.

### <span class="translation-source-anchor" id="creating-a-file-based-keychain-entry"></span>Créer une entrée de trousseau basée sur un fichier

Lorsqu’une **nouvelle** **entrée** est créée à l’aide de **`Keychain Access.app`**, les règles suivantes s’appliquent :<sup>[[1]](#references)</sup>

- Toutes les applications peuvent chiffrer.
- **Aucune application** ne peut exporter/déchiffrer (sans demander confirmation à l’utilisateur).
- Toutes les applications peuvent voir le contrôle d’intégrité.
- Aucune application ne peut modifier les ACL.
- Le **partitionID** est défini sur **`apple`**.

Lorsqu’une **application crée une entrée dans le trousseau**, les règles sont légèrement différentes :<sup>[[1]](#references)</sup>

- Toutes les applications peuvent chiffrer.
- Seule l’**application à l’origine de la création** (ou toute autre application ajoutée explicitement) peut exporter/déchiffrer (sans demander confirmation à l’utilisateur).
- Toutes les applications peuvent voir le contrôle d’intégrité.
- Aucune application ne peut modifier les ACL.
- Le **partitionID** est défini sur **`teamid:[teamID here]`**.

## <span class="translation-source-anchor" id="accessing-the-keychain"></span>Accéder au trousseau

### `security`

```bash
# List keychains
security list-keychains

# Dump all metadata and decrypted secrets (a lot of pop-ups)
security dump-keychain -a -d

# Find generic password for the "Slack" account and print the secrets
security find-generic-password -a "Slack" -g

# Change the specified entry's PartitionID value
security set-generic-password-partition-list \
  -s "test service" -a "test account" \
  -S 'apple-tool:,apple:,teamid:TEAMID' \
  -k 'KEYCHAIN_PASSWORD' ~/Library/Keychains/login.keychain-db

# Dump specifically the user keychain
security dump-keychain ~/Library/Keychains/login.keychain-db
```

`-S` définit la liste de partitions de l’élément, tandis que `-k` fournit le mot de passe actuel du trousseau nécessaire pour effectuer cette modification ; l’option qui demande le mot de passe est obsolète.<sup>[[4]](#references)</sup> Une mise à jour réussie ne prouve pas qu’une lecture ultérieure se fera sans invite : un prototype observé, bien que désactivé, a tout de même déclenché une demande de confirmation lorsqu’il a interrogé l’élément via `Security.framework`. Un ID de partition correspondant n’est qu’un élément parmi les contrôles ACL et les vérifications des applications de confiance décrits ci-dessus ; vérifiez donc le chemin de lecture réel.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="apis"></span>API

> [!TIP]
> L’**énumération et l’extraction des secrets du trousseau** qui **ne déclenchent pas d’invite** peuvent être effectuées avec l’outil [**LockSmith**](https://github.com/its-a-feature/LockSmith)
>
> Les autres points de terminaison de l’API se trouvent dans le code source de [**SecKeyChain.h**](https://opensource.apple.com/source/libsecurity_keychain/libsecurity_keychain-55017/lib/SecKeychain.h.auto.html).

Lister et obtenir des **informations** sur chaque entrée du trousseau à l’aide du **framework Security** , ou consulter aussi l’outil en ligne de commande open source d’Apple [**security**](https://opensource.apple.com/source/Security/Security-59306.61.1/SecurityTool/macOS/security.c.auto.html). Quelques exemples d’API :<sup>[[1]](#references)</sup>

- L’API **`SecItemCopyMatching`** fournit des informations sur chaque entrée. Voici certains attributs que vous pouvez définir lors de son utilisation :
  - **`kSecReturnData`** : si cette valeur est vraie, l’API tente de déchiffrer les données (définissez-la sur false pour éviter les fenêtres contextuelles éventuelles).
  - **`kSecReturnRef`** : obtenir une référence d’objet pour une clé, un certificat ou une identité ; les éléments de mot de passe n’ont pas cette représentation d’objet. Utilisez `kSecReturnPersistentRef` pour identifier un mot de passe lors d’une requête ciblée ultérieure.<sup>[[6]](#references)</sup>
  - **`kSecReturnAttributes`** : obtenir les métadonnées des entrées
  - **`kSecMatchLimit`** : nombre de résultats à renvoyer
  - **`kSecClass`** : type d’entrée du trousseau

Obtenir les **ACL** de chaque entrée :<sup>[[1]](#references)</sup>

- Avec l’API **`SecAccessCopyACLList`** , vous pouvez obtenir l’**ACL de l’élément du trousseau**. Elle renvoie une liste d’ACL (comme `kSecACLAuthorizationExportClear` et les autres mentionnées précédemment), où chaque entrée contient :<sup>[[1]](#references)[[2]](#references)</sup>
  - Description
  - **Liste des applications approuvées**. Il peut s’agir de :
    - Une app : /Applications/Slack.app
    - Un binaire : /usr/libexec/airportd
    - Un groupe : group://AirPort

Exporter les données :<sup>[[1]](#references)</sup>

- L’API **`SecKeychainItemCopyContent`** récupère le texte en clair
- L’API **`SecItemExport`** exporte les clés et les certificats, mais il peut être nécessaire de définir des mots de passe pour exporter le contenu chiffré.

Voici les **conditions requises** pour pouvoir **exporter un secret sans invite** :<sup>[[1]](#references)</sup>

- Si au moins **1 application approuvée** est répertoriée :
  - Des **autorisations** appropriées sont requises (**`Nil`**, ou être un **membre** de la liste des applications autorisées dans l’autorisation d’accéder aux informations secrètes).
  - La signature du code doit correspondre au **PartitionID**
  - La signature du code doit correspondre à celle d’une **application approuvée** (ou être membre du KeychainAccessGroup approprié).
- Si **toutes les applications sont approuvées** :
  - Les **autorisations** appropriées sont nécessaires
  - La signature du code doit correspondre au **PartitionID**
    - S'il n'y a **aucun PartitionID**, ce n'est pas nécessaire

> [!CAUTION]
> Par conséquent, s'il y a **1 application répertoriée**, vous devez **injecter du code dans cette application**.
>
> Si **apple** est indiqué dans le **partitionID**, vous pouvez y accéder avec **`osascript`** , car tout élément qui fait confiance à toutes les applications ayant apple dans le partitionID sera accessible. **`Python`** peut également être utilisé à cette fin.

### <span class="translation-source-anchor" id="two-additional-attributes"></span>Deux attributs supplémentaires

- **Invisible** : c'est un indicateur booléen qui permet de **masquer** l'entrée dans l'application Trousseau de **l'interface utilisateur** <sup>[[1]](#references)</sup>
- **General** : cet attribut sert à stocker des **métadonnées** (elles ne sont donc PAS CHIFFRÉES)<sup>[[1]](#references)</sup>
  - Microsoft stockait en texte brut tous les jetons d'actualisation permettant d'accéder aux points de terminaison sensibles.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="data-protection-keychain-enumerate-then-query-one-item"></span>Trousseau de protection des données : énumérer, puis interroger un élément

Exécutez `SecItemCopyMatching` depuis une **application signée dans le contexte de connexion de l’utilisateur cible** avec `kSecUseDataProtectionKeychain: true` ; ne supposez pas que `security dump-keychain` ou une requête SecItem par défaut a interrogé ce trousseau. L'appelant ne voit que ses groupes d'accès autorisés.<sup>[[5]](#references)</sup>

Si le code de test s'exécute dans un autre processus, son accès au trousseau de protection des données dépend des droits de l'exécutable hôte. Examinez les droits réellement signés avec `codesign -d --entitlements - /path/to/Target.app` et consultez les [droits de signature de code de macOS](../macos-security-and-privilege-escalation/macos-security-protections/macos-dangerous-entitlements.md) pour les vérifications connexes.<sup>[[7]](#references)</sup>

Demandez d'abord **uniquement les attributs** pour une classe d'éléments. `kSecAttrSynchronizableAny` inclut les résultats locaux et ceux synchronisés avec iCloud ; son omission exclut les éléments synchronisables.<sup>[[8]](#references)</sup> `kSecUseAuthenticationUISkip` évite l'affichage de l'interface d'authentification lors d'une énumération générale, au prix de l'exclusion des éléments protégés.<sup>[[9]](#references)</sup> Répétez avec `kSecClassInternetPassword` si nécessaire.

```swift
import Security
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecUseDataProtectionKeychain as String: true,
    kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
    kSecMatchLimit as String: kSecMatchLimitAll,
    kSecReturnAttributes as String: true,
    kSecUseAuthenticationUI as String: kSecUseAuthenticationUISkip
]
var result: CFTypeRef?
let status = SecItemCopyMatching(query as CFDictionary, &result)
print(status)
if status == errSecSuccess, let items = result as? [[String: Any]] {
    for item in items { print(item) }
}
```

Pour lire un secret de manière autorisée, créez une **nouvelle** requête ciblée pour l'élément sélectionné (par exemple, classe, service et compte), définissez `kSecReturnData: true` et `kSecMatchLimit: kSecMatchLimitOne`, et attendez-vous à une authentification propre à l'élément ou à une erreur. Ne **combinez pas** `kSecReturnData` avec `kSecMatchLimitAll` pour les éléments de mot de passe.<sup>[[10]](#references)</sup> Un résultat `errSecItemNotFound` peut également indiquer un mauvais trousseau, un filtre de synchronisation incorrect, ou l'absence du droit de groupe d'accès plutôt que l'absence d'un identifiant.<sup>[[5]](#references)[[7]](#references)[[8]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [#OBTS v5.0 : « Lock Picking the macOS Keychain » - Cody Thomas](https://www.youtube.com/watch?v=jKE1ZW33JpY)
- [2] [Développeur Apple — kSecACLAuthorizationExportClear](https://developer.apple.com/documentation/security/ksecaclauthorizationexportclear)
- [3] [Kaspersky Securelist - Une nouvelle version du voleur macOS MacSync cible les passionnés de cryptomonnaies et les développeurs](https://securelist.com/macsync-new-version/121383/)
- [4] [Copie miroir de la page de manuel Apple security(1)](https://keith.github.io/xcode-man-pages/security.1.html)
- [5] [Apple TN3137 — À propos des API et des implémentations du trousseau sur Mac](https://developer.apple.com/documentation/Technotes/tn3137-on-mac-keychains)
- [6] [Forums des développeurs Apple — SecItem : principes fondamentaux](https://developer.apple.com/forums/thread/724023)
- [7] [Forums des développeurs Apple — SecItem : pièges et bonnes pratiques](https://developer.apple.com/forums/thread/724013)
- [8] [Développeur Apple — kSecAttrSynchronizable](https://developer.apple.com/documentation/security/ksecattrsynchronizable)
- [9] [Apple Developer — Accéder aux éléments du trousseau avec Face ID ou Touch ID](https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id)
- [10] [Développeur Apple — SecItemCopyMatching](https://developer.apple.com/documentation/security/secitemcopymatching%28_%3A_%3A%29)
{{#include ../../banners/hacktricks-training.md}}
