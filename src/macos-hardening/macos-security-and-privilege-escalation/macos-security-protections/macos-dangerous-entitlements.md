# <span class="translation-source-anchor" id="macos-dangerous-entitlements--tcc-perms"></span>Autorisations dangereuses et permissions TCC de macOS

{{#include ../../../banners/hacktricks-training.md}}

Les autorisations déclarent les capacités et les exceptions de sécurité que le système d’exploitation accorde au code signé. Les entrées ci-dessous se concentrent sur celles qui sont particulièrement utiles lors d’un audit offensif.<sup>[[13]](#references)</sup>

> [!WARNING]
> Notez que les autorisations commençant par **`com.apple`** ne sont pas accessibles aux tiers : seul Apple peut les accorder... Ou, si vous utilisez un certificat d’entreprise, vous pourriez en fait créer vos propres autorisations commençant par **`com.apple`** et contourner les protections qui s’appuient sur cela.

## <span class="translation-source-anchor" id="high"></span>Élevé

### `com.apple.rootless.install.heritable`

L’autorisation **`com.apple.rootless.install.heritable`** permet à un processus de **contourner SIP**. Consultez [cette page pour en savoir plus](macos-sip.md#com.apple.rootless.install.heritable).

### **`com.apple.rootless.install`**

L’autorisation **`com.apple.rootless.install`** permet à un processus de **contourner SIP**. Consultez [cette page pour en savoir plus](macos-sip.md#com.apple.rootless.install).

### <span class="translation-source-anchor" id="comapplesystem-task-ports-previously-called-task_for_pid-allow"></span>**`com.apple.system-task-ports` (anciennement appelé `task_for_pid-allow`)**

Cette autorisation permet à un processus d’obtenir le **port de tâche de n’importe quel** processus, à l’exception du noyau. Consultez [**cette page pour en savoir plus**](../macos-proces-abuse/macos-ipc-inter-process-communication/index.html).

### `com.apple.security.get-task-allow`

Cette autorisation permet à d’autres processus possédant l’autorisation **`com.apple.security.cs.debugger`** d’obtenir le port de tâche du processus exécuté par le binaire doté de cette autorisation et d’**y injecter du code**. Consultez [**cette page pour en savoir plus**](../macos-proces-abuse/macos-ipc-inter-process-communication/index.html).

### `com.apple.security.cs.debugger`

Les applications dotées de l’autorisation d’outil de débogage peuvent appeler `task_for_pid()` pour récupérer un port de tâche valide pour les applications non signées et tierces dont l’autorisation `Get Task Allow` est définie sur `true`. Toutefois, même avec l’autorisation d’outil de débogage, un débogueur **ne peut pas obtenir les ports de tâche** des processus qui **ne possèdent pas l’autorisation `Get Task Allow`** et qui sont donc protégés par la protection de l’intégrité du système. Consultez [**cette page pour en savoir plus**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_debugger).<sup>[[3]](#references)</sup>

### `com.apple.security.cs.disable-library-validation`

Cette autorisation permet à une application de **charger des frameworks, des plug-ins ou des bibliothèques sans qu’ils aient besoin d’être signés par Apple ou avec le même identifiant d’équipe que l’exécutable principal** . Un attaquant pourrait donc exploiter le chargement arbitraire d’une bibliothèque pour injecter du code. Consultez [**cette page pour en savoir plus**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation).<sup>[[4]](#references)</sup>

### `com.apple.private.security.clear-library-validation`

Cette autorisation est très similaire à **`com.apple.security.cs.disable-library-validation`** , mais, **au lieu** de **désactiver directement** la validation des bibliothèques, elle permet au processus d’**appeler un appel système `csops` pour la désactiver** à l’exécution.

Le nom de l’autorisation est codé en dur dans XNU, à côté de l’opération `csops` qui l’utilise :<sup>[[1]](#references)</sup>

```c
/* bsd/sys/codesign.h */
#define CLEAR_LV_ENTITLEMENT "com.apple.private.security.clear-library-validation"
...
#define CS_OPS_CLEAR_LV     15  /* clear the library validation flag */
```

Le gestionnaire du noyau pour `CS_OPS_CLEAR_LV` (`bsd/kern/kern_proc.c`) montre précisément à quel point cette primitive est limitée :<sup>[[2]](#references)</sup>

```c
case CS_OPS_CLEAR_LV: {
#if !defined(XNU_TARGET_OS_OSX)
        // We only support dropping library validation on macOS
        error = ENOTSUP;
#else
        if (forself == 1 && IOTaskHasEntitlement(proc_task(pt), CLEAR_LV_ENTITLEMENT)) {
                proc_lock(pt);
                if (!(proc_getcsflags(pt) & CS_INSTALLER) && (pt->p_subsystem_root_path == NULL)) {
                        proc_csflags_clear(pt, CS_REQUIRE_LV | CS_FORCED_LV);
                        error = 0;
```

Ainsi, l’opération :

- Est **réservée à macOS** (`ENOTSUP` sur toutes les autres plateformes).
- Ne fonctionne que sur **le processus lui-même** (`forself == 1`) — elle ne permet pas de supprimer la validation des bibliothèques d’un autre processus.
- Exige que le processus **possède effectivement l’autorisation** et refuse d’agir si le processus est marqué `CS_INSTALLER` ou s’exécute sous un chemin racine de sous-système.
- Efface **`CS_REQUIRE_LV | CS_FORCED_LV`** des indicateurs de signature de code du processus.

Le commentaire de XNU explique le cas d’utilisation prévu, ainsi que la raison pour laquelle il est intéressant pour un attaquant :

> Cette option permet de supprimer la validation des bibliothèques d’un processus en cours d’exécution. Elle est utilisée dans les architectures de plug-ins lorsqu’un programme doit charger des bibliothèques non fiables. [...] Une fois la bibliothèque non fiable chargée par un processus, il ne sera plus efficace de s’appuyer sur la validation des bibliothèques.

Autrement dit, **tout binaire doté de cette autorisation est une cible d’injection de dylib** : faites exécuter du code à l’intérieur de celui-ci (ou convainquez-le de charger votre plug-in) après qu’il a désactivé `CS_REQUIRE_LV`, et vous héritez de toutes les capacités auxquelles le processus hôte est autorisé.

### `com.apple.security.cs.allow-dyld-environment-variables`

Cette autorisation permet d’**utiliser les variables d’environnement DYLD** , qui peuvent servir à injecter des bibliothèques et du code. Consultez [**cette page pour en savoir plus**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables).<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="comappleprivatetccmanager-or-comapplerootlessstoragetcc"></span>`com.apple.private.tcc.manager` ou `com.apple.rootless.storage`.`TCC`

[**Selon cet article de blog**](https://objective-see.org/blog/blog_0x4C.html) **et** [**cet article de blog**](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/), ces autorisations permettent à un processus de **modifier** la base de données **TCC** .<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="authorization-rights-systeminstallapple-software-and-systeminstallapple-softwarestandard-user"></span>Droits d’autorisation **`system.install.apple-software`** et **`system.install.apple-software.standard-user`**

Ces droits des services d’autorisation régissent l’installation des logiciels fournis par Apple. Un processus autorisé à les obtenir peut contourner le flux d’autorisation habituel, ce qui peut faciliter l’**élévation de privilèges**.<sup>[[14]](#references)</sup>

### `com.apple.private.security.kext-management`

Autorisation nécessaire pour demander au **noyau de charger une extension du noyau**.

### **`com.apple.private.icloud-account-access`**

L’autorisation **`com.apple.private.icloud-account-access`** permet de communiquer avec le service XPC **`com.apple.iCloudHelper`** , qui **fournira des jetons iCloud**.

**iMovie** et **Garageband** disposaient de cette autorisation.

Pour plus d’**informations** sur l’exploitation permettant d’**obtenir des jetons iCloud** grâce à cette autorisation, consultez la conférence : [**#OBTS v5.0 : « What Happens on your Mac, Stays on Apple's iCloud?! » - Wojciech Regula**](https://www.youtube.com/watch?v=_6e2LhmxVc0)<sup>[[8]](#references)</sup>

### `com.apple.private.tcc.manager.check-by-audit-token`

TODO : je ne sais pas ce que cela permet de faire

### `com.apple.private.apfs.revert-to-snapshot`

TODO : [**Ce rapport**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) mentionne que cette autorisation pourrait servir à mettre à jour des contenus protégés par SSV après un redémarrage. Si vous savez comment faire, envoyez une PR!<sup>[[9]](#references)</sup>

### `com.apple.private.apfs.create-sealed-snapshot`

TODO : [**Le même rapport**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) mentionne que la création d’un instantané scellé pourrait servir à mettre à jour des contenus protégés par SSV après un redémarrage. Si vous savez comment faire, envoyez une PR!<sup>[[9]](#references)</sup>

### `keychain-access-groups`

Cette liste d’autorisations répertorie les groupes **de trousseau** auxquels l’application a accès :

```xml
<key>keychain-access-groups</key>
<array>
        <string>ichat</string>
        <string>apple</string>
        <string>appleaccount</string>
        <string>InternetAccounts</string>
        <string>IMCore</string>
</array>
```

### **`kTCCServiceSystemPolicyAllFiles`**

Accorde les autorisations d’**accès complet au disque** , l’un des niveaux d’autorisation TCC les plus élevés.

### **`kTCCServiceAppleEvents`**

Permet à l’application d’envoyer des événements à d’autres applications couramment utilisées pour **automatiser des tâches**. En contrôlant d’autres applications, elle peut abuser des autorisations qui leur ont été accordées.

Par exemple, leur faire demander son mot de passe à l’utilisateur :

```bash
osascript -e 'tell app "App Store" to activate' -e 'tell app "App Store" to activate' -e 'tell app "App Store" to display dialog "App Store requires your password to continue." & return & return default answer "" with icon 1 with hidden answer with title "App Store Alert"'
```

Ou leur faire effectuer des **actions arbitraires**.

### **`kTCCServiceEndpointSecurityClient`**

Permet, entre autres, d’**écrire dans la base de données TCC des utilisateurs**.

### **`kTCCServiceSystemPolicySysAdminFiles`**

Permet de **modifier** l’attribut **`NFSHomeDirectory`** d’un utilisateur, ce qui change le chemin de son dossier personnel et permet donc de **contourner TCC**.

### **`kTCCServiceSystemPolicyAppBundles`**

Permet de modifier des fichiers à l’intérieur du paquet d’une application (dans app.app), ce qui est **interdit par défaut**.

<figure><img src="../../../images/image (31).png" alt=""><figcaption></figcaption></figure>

Il est possible de vérifier quelles personnes disposent de cet accès dans _Réglages Système_ > _Confidentialité et sécurité_ > _Gestion des apps._

### `kTCCServiceAccessibility`

Le processus pourra **abuser des fonctionnalités d’accessibilité de macOS**, ce qui signifie qu’il pourra, par exemple, saisir des touches. Il pourra donc demander l’autorisation de contrôler une application comme le Finder et approuver la boîte de dialogue lui accordant cette autorisation.

## <span class="translation-source-anchor" id="trustcachecdhash-related-entitlements"></span>Autorisations liées à Trustcache/CDhash

Certaines autorisations peuvent être utilisées pour contourner les protections Trustcache/CDhash, qui empêchent l’exécution de versions rétrogradées des binaires Apple.

## <span class="translation-source-anchor" id="medium"></span>Moyen

### `com.apple.security.cs.allow-jit`

Cette autorisation permet à un processus de **créer une zone mémoire à la fois accessible en écriture et exécutable** en passant l’indicateur `MAP_JIT` à la fonction système `mmap()`. Consultez [**ce lien pour en savoir plus**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit).<sup>[[10]](#references)</sup>

### `com.apple.security.cs.allow-unsigned-executable-memory`

Cette autorisation permet de **remplacer ou de corriger du code C**, d’utiliser **`NSCreateObjectFileImageFromMemory`** , une fonction abandonnée depuis longtemps (et fondamentalement non sécurisée), ou d’utiliser le framework **DVDPlayback** . Consultez [**ce lien pour en savoir plus**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory).<sup>[[11]](#references)</sup>

> [!CAUTION]
> L’ajout de cette autorisation expose votre application aux vulnérabilités courantes des langages de programmation dont la gestion de la mémoire n’est pas sûre. Déterminez soigneusement si votre application a besoin de cette exception.

### `com.apple.security.cs.disable-executable-page-protection`

Cette autorisation permet de **modifier des sections de ses propres fichiers exécutables** sur le disque afin de forcer leur arrêt. Consultez [**ce lien pour en savoir plus**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-executable-page-protection).<sup>[[12]](#references)</sup>

> [!CAUTION]
> L’autorisation de désactivation de la protection de la mémoire exécutable est une autorisation extrême qui supprime une protection de sécurité fondamentale de votre application. Un attaquant peut ainsi réécrire le code exécutable de votre application sans être détecté. Privilégiez des autorisations plus ciblées si possible.

### `com.apple.security.cs.allow-relative-library-loads`

À FAIRE

### `com.apple.private.nullfs_allow`

Cette autorisation permet de monter un système de fichiers nullfs (interdit par défaut). Outil : [**mount_nullfs**](https://github.com/JamaicanMoose/mount_nullfs/tree/master).

### `kTCCServiceAll`

Selon cet article de blog, cette autorisation TCC se présente généralement sous la forme suivante :

```
[Key] com.apple.private.tcc.allow-prompting
	[Value]
		[Array]
			[String] kTCCServiceAll
```

Permet au processus de **demander toutes les autorisations TCC**.

### **`kTCCServicePostEvent`**

Permet **d’injecter des événements clavier et souris synthétiques** à l’échelle du système via `CGEventPost()`. Un processus doté de cette autorisation peut simuler des frappes au clavier, des clics de souris et des défilements dans n’importe quelle application, ce qui lui confère de fait le **contrôle à distance** du bureau.

Cette autorisation est particulièrement dangereuse lorsqu’elle est associée à `kTCCServiceAccessibility` ou à `kTCCServiceListenEvent`, car elle permet à la fois de lire les entrées et d’en injecter.

```objc
// Inject a keystroke (Enter key)
CGEventRef keyDown = CGEventCreateKeyboardEvent(NULL, kVK_Return, true);
CGEventPost(kCGSessionEventTap, keyDown);
```

### **`kTCCServiceListenEvent`**

Permet **d’intercepter tous les événements clavier et souris** à l’échelle du système (surveillance des entrées / enregistrement des frappes). Un processus peut enregistrer un `CGEventTap` pour capturer chaque frappe saisie dans n’importe quelle application, y compris les mots de passe, les numéros de carte bancaire et les messages privés.

Pour connaître les techniques d’exploitation en détail, consultez :

{{#ref}}
macos-input-monitoring-screen-capture-accessibility.md
{{#endref}}

### **`kTCCServiceScreenCapture`**

Permet **de lire le tampon d’affichage** — de prendre des captures d’écran et d’enregistrer des vidéos de l’écran de n’importe quelle application, y compris les champs de texte sécurisés. Associée à la reconnaissance optique de caractères (OCR), cette capacité permet d’extraire automatiquement les mots de passe et les données sensibles affichés à l’écran.

> [!WARNING]
> Depuis macOS Sonoma, la capture d’écran affiche un indicateur persistant dans la barre des menus. Sur les versions antérieures, l’enregistrement de l’écran peut être totalement silencieux.

### **`kTCCServiceCamera`**

Permet **de prendre des photos et des vidéos** avec la caméra intégrée ou des caméras USB connectées. L’injection de code dans un binaire autorisé à accéder à la caméra permet une surveillance visuelle discrète.

### **`kTCCServiceMicrophone`**

Permet **d’enregistrer du son** à partir de tous les périphériques d’entrée. Des démons en arrière-plan ayant accès au microphone permettent une surveillance audio ambiante persistante sans fenêtre d’application visible.

### **`kTCCServiceLocation`**

Permet d’interroger l’appareil pour connaître sa **position géographique** grâce à la triangulation Wi-Fi ou aux balises Bluetooth. Une surveillance continue révèle les adresses du domicile et du lieu de travail, les déplacements et les habitudes quotidiennes.

### **`kTCCServiceAddressBook`** / **`kTCCServiceCalendar`** / **`kTCCServicePhotos`**

Accès aux **Contacts** (noms, adresses e-mail, numéros de téléphone — utiles pour le harponnage), au **Calendrier** (horaires des réunions, listes des participants) et aux **Photos** (photos personnelles, captures d’écran susceptibles de contenir des identifiants, métadonnées de localisation).

Pour connaître les techniques complètes d’exploitation du vol d’identifiants via les autorisations TCC, voir :

{{#ref}}
macos-tcc/macos-tcc-credential-and-data-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="sandbox--code-signing-entitlements"></span>Droits d’accès du bac à sable et de signature de code

### `com.apple.security.temporary-exception.mach-lookup.global-name`

Les **exceptions temporaires du bac à sable** affaiblissent l’App Sandbox en autorisant la communication avec les services Mach/XPC à l’échelle du système que le bac à sable bloque normalement. Il s’agit du **principal mécanisme d’évasion du bac à sable** : une application compromise dans le bac à sable peut utiliser les exceptions mach-lookup pour accéder à des démons privilégiés et exploiter leurs interfaces XPC.

```bash
# Find apps with mach-lookup exceptions
find /Applications -name "*.app" -exec sh -c '
  binary="$1/Contents/MacOS/$(defaults read "$1/Contents/Info.plist" CFBundleExecutable 2>/dev/null)"
  [ -f "$binary" ] && codesign -d --entitlements - "$binary" 2>&1 | grep -q "mach-lookup" && echo "$(basename "$1")"
' _ {} \; 2>/dev/null
```

Pour consulter la chaîne d’exploitation détaillée — application dans le bac à sable → exception mach-lookup → démon vulnérable → évasion du bac à sable — voir :

{{#ref}}
macos-code-signing-weaknesses-and-sandbox-escapes.md
{{#endref}}

### `com.apple.developer.driverkit`

Les **droits DriverKit** permettent aux pilotes en espace utilisateur de communiquer directement avec le noyau via les interfaces IOKit. Les binaires DriverKit gèrent le matériel : périphériques USB, Thunderbolt, PCIe et HID, audio et réseau.

La compromission d’un binaire DriverKit permet :
- **Surface d’attaque du noyau** via des appels `IOConnectCallMethod` malformés
- **Usurpation de périphérique USB** (émulation d’un clavier pour injecter des entrées HID)
- **Attaques DMA** via les interfaces PCIe/Thunderbolt

```bash
# Find DriverKit binaries
find / -name "*.dext" -type d 2>/dev/null
systemextensionsctl list
```

Pour en savoir plus sur l’exploitation détaillée d’IOKit/DriverKit, voir :

{{#ref}}
../mac-os-architecture/macos-iokit.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [XNU — `bsd/sys/codesign.h` (opérations `CS_OPS_*` et `CLEAR_LV_ENTITLEMENT`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [2] [XNU — `bsd/kern/kern_proc.c` (gestionnaire `csops` / `CS_OPS_CLEAR_LV`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [3] [Apple Developer — Droit de débogage des outils (`com.apple.security.cs.debugger`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_debugger)
- [4] [Apple Developer — Droit de désactivation de la validation des bibliothèques](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation)
- [5] [Apple Developer — Droit d’autorisation des variables d’environnement DYLD](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [6] [Objective-See — CVE-2020-9934 : contourner TCC](https://objective-see.org/blog/blog_0x4C.html)
- [7] [Wojciech Reguła — Écouter de la musique et contourner TCC, alias CVE-2020-29621](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [8] [#OBTS v5.0 : « Ce qui se passe sur votre Mac reste-t-il sur le iCloud d’Apple ?! » - Wojciech Regula (YouTube)](https://www.youtube.com/watch?v=_6e2LhmxVc0)
- [9] [Le cauchemar de la mise à jour OTA d’Apple : contourner la vérification de signature et prendre le contrôle du noyau](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [10] [Apple Developer — Droit d’autorisation de l’exécution de code compilé à la volée (JIT) (`com.apple.security.cs.allow-jit`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit)
- [11] [Apple Developer — Droit d’autorisation de mémoire exécutable non signée](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory)
- [12] [Apple Developer — Droit de désactivation de la protection de la mémoire exécutable](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-executable-page-protection)
- [13] [Apple Developer — Droits](https://developer.apple.com/documentation/bundleresources/entitlements)
- [14] [Archives Apple Developer — Guide de programmation des services d’autorisation](https://developer.apple.com/library/archive/documentation/Security/Conceptual/authorization_concepts/01introduction/introduction.html)

{{#include ../../../banners/hacktricks-training.md}}
