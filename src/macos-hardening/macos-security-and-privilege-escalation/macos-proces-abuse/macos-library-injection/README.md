# <span class="translation-source-anchor" id="macos-library-injection"></span>Injection de bibliothèques dans macOS

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> Le code de **dyld est libre** et est disponible sur [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/) ; il peut être téléchargé sous forme d’archive tar à l’aide d’une **URL telle que** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Processus Dyld**

Découvrez comment Dyld charge les bibliothèques dans les binaires dans :


{{#ref}}
macos-dyld-process.md
{{#endref}}

Voir aussi : [Chargement Mach-O réflexif](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Cela ressemble à [**LD_PRELOAD sous Linux**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Cela permet d’indiquer à un processus qui va être lancé de charger une bibliothèque spécifique depuis un chemin donné (si la variable d’environnement est activée)<sup>[[4]](#references)</sup>

Cette technique peut également être **utilisée comme technique ASEP** , car chaque application installée possède un plist nommé « Info.plist » qui permet d’**attribuer des variables d’environnement** à l’aide d’une clé appelée `LSEnvironmental`.

> [!TIP]
> Depuis 2012, **Apple a considérablement réduit la portée** de **`DYLD_INSERT_LIBRARIES`**. Un processus est considéré comme **restreint** — et `dyld` supprime alors toutes les variables `DYLD_*` de son environnement — lorsque l’une des conditions suivantes est remplie :
>
> - Le binaire est `setuid/setgid`
> - Le Mach-O comporte une section **`__RESTRICT/__restrict`**
> - Le binaire est signé avec le runtime renforcé et AMFI ne lui accorde pas les autorisations « path/print variables », c’est-à-dire qu’il ne possède pas [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - Vérifiez les **autorisations** d’un binaire avec : `codesign -dv --entitlements :- </path/to/bin>`
>
> Dans la version actuelle de `dyld`, cette décision n’est plus prise par `dyld` seul : `ProcessConfig::Security::Security()` interroge **AMFI** via `amfi_check_dyld_policy_self()`, puis appelle `pruneEnvVars()`. Le code exact est détaillé dans la section [Élagage des variables d’environnement `DYLD_*`](#prune-dyld_-env-variables) ci-dessous.

### <span class="translation-source-anchor" id="library-validation"></span>Validation des bibliothèques

Même si le binaire autorise la variable d’environnement **`DYLD_INSERT_LIBRARIES`** , il ne chargera pas de bibliothèque personnalisée s’il vérifie la signature de la bibliothèque.

Pour charger une bibliothèque personnalisée, le binaire doit posséder **l’une des autorisations suivantes** :

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

ou le binaire **ne doit pas** avoir l’**indicateur de runtime renforcé** ni l’**indicateur de validation des bibliothèques**.

Vous pouvez vérifier si un binaire possède le **runtime renforcé** avec `codesign --display --verbose <bin>` en vérifiant l’indicateur de runtime dans **`CodeDirectory`** , par exemple : **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Vous pouvez également charger une bibliothèque si elle est **signée avec le même certificat que le binaire**.

Découvrez un exemple d’utilisation (abusive) de cette méthode et vérifiez les restrictions dans :


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Détournement de dylib

> [!CAUTION]
> N’oubliez pas que les **restrictions précédentes de validation des bibliothèques s’appliquent également** aux attaques par détournement de dylib.

Comme sous Windows, sous macOS, vous pouvez **détourner des dylib** pour faire en sorte que des **applications exécutent du code arbitraire**. Avec un compte utilisateur ordinaire, cela peut ne pas être possible, car l’écriture dans un bundle `.app` pour détourner une bibliothèque peut nécessiter une autorisation TCC.\
Cependant, la manière dont les applications **macOS** **chargent** les bibliothèques est **plus restrictive** que sous Windows. Les développeurs de logiciels malveillants peuvent tout de même utiliser cette technique pour se faire **discrets**, mais il est beaucoup moins probable qu’ils en abusent pour élever leurs privilèges.

Tout d’abord, il est **plus courant** que les **binaires MacOS indiquent le chemin complet** des bibliothèques à charger. Ensuite, **MacOS ne recherche jamais** de bibliothèques dans les dossiers du **$PATH** .

La partie **principale** du **code** lié à cette fonctionnalité se trouve dans **`ImageLoader::recursiveLoadLibraries`** , dans `ImageLoader.cpp`.

Un binaire macho peut utiliser **4 commandes d’en-tête différentes** pour charger des bibliothèques :

- La commande **`LC_LOAD_DYLIB`** est la commande habituelle pour charger une dylib.
- La commande **`LC_LOAD_WEAK_DYLIB`** fonctionne comme la précédente, mais si la dylib est introuvable, l’exécution se poursuit sans erreur.
- La commande **`LC_REEXPORT_DYLIB`** sert d’intermédiaire pour les symboles d’une autre bibliothèque (ou les réexporte).
- La commande **`LC_LOAD_UPWARD_DYLIB`** est utilisée lorsque deux bibliothèques dépendent l’une de l’autre (on parle alors de _dépendance ascendante_).

Cependant, il existe **2 types de détournement de dylib** :

- **Bibliothèques faiblement liées manquantes** : cela signifie que l’application tentera de charger une bibliothèque inexistante, configurée avec **LC_LOAD_WEAK_DYLIB**. Ensuite, **si un attaquant place une dylib à l’emplacement prévu, elle sera chargée**.
  - Le fait que la liaison soit « faible » signifie que l’application continuera à fonctionner même si la bibliothèque est introuvable.
  - Le **code associé** se trouve dans la fonction `ImageLoaderMachO::doGetDependentLibraries` de `ImageLoaderMachO.cpp`, où `lib->required` n’est `false` que lorsque `LC_LOAD_WEAK_DYLIB` est vrai.
  - **Rechercher les bibliothèques faiblement liées** dans les binaires avec (un exemple de création de bibliothèques de détournement est donné plus loin) :
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Configuré avec @rpath** : les binaires Mach-O peuvent comporter les commandes **`LC_RPATH`** et **`LC_LOAD_DYLIB`**. Selon les **valeurs** de ces commandes, les **bibliothèques** seront **chargées** depuis **différents répertoires**.
  - **`LC_RPATH`** contient les chemins de certains dossiers utilisés par le binaire pour charger des bibliothèques.
  - **`LC_LOAD_DYLIB`** contient le chemin d’accès aux bibliothèques spécifiques à charger. Ces chemins peuvent contenir **`@rpath`**, qui sera **remplacé** par les valeurs de **`LC_RPATH`**. S’il y a plusieurs chemins dans **`LC_RPATH`** , chacun sera utilisé pour rechercher la bibliothèque à charger. Exemple :
    - Si **`LC_LOAD_DYLIB`** contient `@rpath/library.dylib` et que **`LC_RPATH`** contient `/application/app.app/Contents/Framework/v1/` et `/application/app.app/Contents/Framework/v2/`. Les deux dossiers seront utilisés pour charger `library.dylib`. Si la bibliothèque n’existe pas dans `[...]/v1/` et qu’un attaquant peut l’y placer pour détourner le chargement de la bibliothèque dans `[...]/v2/`, car l’ordre des chemins dans **`LC_LOAD_DYLIB`** est respecté.
  - **Rechercher les chemins rpath et les bibliothèques** dans les binaires avec : `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`** : il s’agit du **chemin** vers le répertoire contenant le **fichier exécutable principal**.
>
> **`@loader_path`** : il s’agit du **chemin** vers le **répertoire** contenant le **binaire Mach-O** qui contient la commande de chargement.
>
> - Dans un exécutable, **`@loader_path`** est effectivement **la même chose** que **`@executable_path`**.
> - Dans une **bibliothèque dynamique**, **`@loader_path`** indique le **chemin** vers la **bibliothèque dynamique**.

La manière d’**élever les privilèges** en exploitant cette fonctionnalité serait, dans le cas rare où une **application** exécutée **par** **root** **recherche** une **bibliothèque dans un dossier où l’attaquant dispose des droits d’écriture.**

> [!TIP]
> Un **outil d’analyse** pratique pour trouver les **bibliothèques manquantes** dans les applications est [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) ou une [**version en ligne de commande**](https://github.com/pandazheng/DylibHijack).\
> Vous trouverez [**ici**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x) un **rapport détaillé sur le plan technique** concernant cette technique.

**Exemple**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="symlinked-executable-and-app-translocation"></span>Exécutable lié par un lien symbolique et App Translocation

Au premier lancement depuis une image disque ou une archive ZIP téléchargée, [App Translocation](../../macos-security-protections/macos-gatekeeper.md) exécute normalement l’application depuis un emplacement aléatoire en lecture seule. Les fichiers externes référencés relativement au bundle d’origine deviennent alors indisponibles.<sup>[[6]](#references)</sup> Lors d’une démonstration sur macOS 26, l’ouverture d’un **lien symbolique vers l’exécutable de l’application** au lieu du fichier `.app` a lancé l’application depuis le chemin d’origine de l’image disque. Cela permet de garder accessible un emplacement relatif externe pour une bibliothèque dynamique et de réaliser un détournement qui serait autrement valide.<sup>[[5]](#references)</sup>

Pour tester cette variante, commencez par repérer une application de confiance qui recherche une bibliothèque dynamique externe via un chemin relatif, puis vérifiez les conditions de [validation des bibliothèques](#library-validation). Ne modifiez pas l’application signée. Placez la bibliothèque dynamique candidate à l’emplacement antérieur que le chargeur parcourra, puis créez un lien symbolique relatif vers l’exécutable `Contents/MacOS` de l’application avant de créer le conteneur de test. Après avoir téléchargé et monté le conteneur, ouvrez ce lien symbolique dans le Finder et examinez le chemin du processus et les images chargées ; un chemin sous `AppTranslocation` signifie que le contournement n’a pas eu lieu. Utilisez [l’exemple de création du détournement](macos-dyld-hijacking-and-dyld_insert_libraries.md#dyld-hijacking-example) pour faire correspondre les versions des bibliothèques et leurs symboles exportés.<sup>[[5]](#references)</sup>

```bash
STAGE=/path/to/staging-directory
BIN="$STAGE/Trusted.app/Contents/MacOS/Trusted"
otool -l "$BIN" | grep -A3 -E 'LC_RPATH|LC_LOAD_(WEAK_)?DYLIB'
codesign -dv --verbose=4 "$BIN" 2>&1 | grep -E 'flags=|TeamIdentifier='
codesign -d --entitlements :- "$BIN" 2>/dev/null | grep 'disable-library-validation'
ln -s 'Trusted.app/Contents/MacOS/Trusted' "$STAGE/Launch Trusted"
# After packaging/download, open the symlink in Finder and inspect its PID:
ps -p <pid> -o command=
lsof -p <pid> | grep '\.dylib'
```

Cela ne concerne que la translocation. L’évaluation par Gatekeeper, la notarisation et la validation des bibliothèques peuvent toujours rejeter l’application ou la bibliothèque dynamique ; l’absence de `AppTranslocation` dans `ps` ne prouve pas que la bibliothèque malveillante a été chargée.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Détournement par Dlopen

> [!CAUTION]
> N’oubliez pas que les **restrictions précédentes de validation des bibliothèques s’appliquent également** aux attaques par détournement de Dlopen.

D’après **`man dlopen`** :

- Lorsque le chemin **ne contient pas de barre oblique** (c.-à-d. qu’il s’agit uniquement d’un nom de fichier), **dlopen() effectue une recherche**. Si **`$DYLD_LIBRARY_PATH`** était défini au lancement, dyld va d’abord **rechercher dans ce répertoire**. Ensuite, si le fichier mach-o appelant ou l’exécutable principal spécifie un **`LC_RPATH`**, dyld va **rechercher dans ces** répertoires. Ensuite, si le processus est **sans restrictions**, dyld va rechercher dans le **répertoire de travail actuel**. Enfin, pour les anciens binaires, dyld essaiera quelques solutions de repli. Si **`$DYLD_FALLBACK_LIBRARY_PATH`** était défini au lancement, dyld recherchera dans **ces répertoires**, sinon, dyld recherchera dans **`/usr/local/lib/`** (si le processus est sans restrictions), puis dans **`/usr/lib/`** (ces informations proviennent de **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD` (si le processus est sans restrictions)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (si le processus est sans restrictions)
  6. `/usr/lib/`

> [!CAUTION]
> S’il n’y a pas de barre oblique dans le nom, il y aurait deux façons de détourner le chargement :
>
> - Si un **`LC_RPATH`** est **accessible en écriture** (mais la signature est vérifiée ; il faut donc aussi que le binaire soit sans restrictions)
> - Si le binaire est **sans restrictions** , il est alors possible de charger quelque chose depuis le répertoire de travail actuel (ou d’abuser de l’une des variables d’environnement mentionnées)

- Lorsque le chemin **ressemble à un chemin de framework** (par ex. `/stuff/foo.framework/foo`), si **`$DYLD_FRAMEWORK_PATH`** était défini au lancement, dyld recherchera d’abord dans ce répertoire le **chemin partiel du framework** (par ex. `foo.framework/foo`). Ensuite, dyld essaiera le **chemin fourni tel quel** (en utilisant le répertoire de travail actuel pour les chemins relatifs). Enfin, pour les anciens binaires, dyld essaiera quelques solutions de repli. Si **`$DYLD_FALLBACK_FRAMEWORK_PATH`** était défini au lancement, dyld recherchera dans ces répertoires. Sinon, il recherchera dans **`/Library/Frameworks`** (sur macOS si le processus est sans restrictions), puis dans **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. chemin fourni (en utilisant le répertoire de travail actuel pour les chemins relatifs si le processus est sans restrictions)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (si le processus est sans restrictions)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Pour un chemin de framework, le détournement se ferait ainsi :
>
> - Si le processus est **sans restrictions**, en abusant du **chemin relatif depuis le répertoire de travail actuel** ou des variables d’environnement mentionnées (même si la documentation ne précise pas que, lorsque le processus est restreint, DYLD\_\* les variables d’environnement sont supprimées)

- Lorsque le chemin **contient une barre oblique, mais ne correspond pas à un chemin de framework** (c.-à-d. un chemin complet ou partiel vers une dylib), dlopen() recherche d’abord (si elle est définie) dans **`$DYLD_LIBRARY_PATH`** (en utilisant la partie finale du chemin). Ensuite, dyld **essaie le chemin fourni** (en utilisant le répertoire de travail actuel pour les chemins relatifs (mais uniquement pour les processus sans restrictions)). Enfin, pour les anciens binaires, dyld essaiera des solutions de repli. Si **`$DYLD_FALLBACK_LIBRARY_PATH`** était défini au lancement, dyld recherchera dans ces répertoires ; sinon, dyld recherchera dans **`/usr/local/lib/`** (si le processus est sans restrictions), puis dans **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. chemin fourni (en utilisant le répertoire de travail actuel pour les chemins relatifs si le processus est sans restrictions)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (si non restreint)
  5. `/usr/lib/`

> [!CAUTION]
> Si le nom contient des barres obliques et qu’il ne s’agit pas d’un framework, voici comment le détourner :
>
> - Si le binaire est **non restreint** , il est alors possible de charger quelque chose depuis le répertoire de travail courant (CWD) ou `/usr/local/lib` (ou d’exploiter l’une des variables d’environnement mentionnées).

> [!TIP]
> Remarque : il n’existe **aucun** fichier de configuration permettant de **contrôler la recherche effectuée par dlopen**.
>
> Remarque : les exécutables setuid/setgid ou les autres processus qu’AMFI considère comme restreints voient leurs variables **`DYLD_*` supprimées**, mais pas toutes leurs variables d’environnement. Les droits seuls n’impliquent pas cette restriction ; vérifiez séparément [la suppression effectuée par AMFI](#prune-dyld_-env-variables) et [la validation des bibliothèques](#library-validation).<sup>[[1]](#references)</sup>
>
> Remarque : les plateformes Apple utilisent des fichiers « universels » pour regrouper des bibliothèques 32 bits et 64 bits. Cela signifie qu’il n’existe **pas de chemins de recherche distincts pour les architectures 32 bits et 64 bits**.
>
> Remarque : sur les plateformes Apple, la plupart des bibliothèques dynamiques du système sont **regroupées dans le cache dyld** et n’existent pas sur le disque. Par conséquent, appeler **`stat()`** pour vérifier au préalable si une bibliothèque dynamique du système existe **ne fonctionnera pas**. Cependant, **`dlopen_preflight()`** suit les mêmes étapes que **`dlopen()`** pour trouver un fichier mach-o compatible.

**Vérifier les chemins**

Vérifions toutes les options à l’aide du code suivant :

```c
// gcc dlopentest.c -o dlopentest -Wl,-rpath,/tmp/test
#include <dlfcn.h>
#include <stdio.h>

int main(void)
{
    void* handle;

    fprintf("--- No slash ---\n");
    handle = dlopen("just_name_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Relative framework ---\n");
    handle = dlopen("a/framework/rel_framework_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Abs framework ---\n");
    handle = dlopen("/a/abs/framework/abs_framework_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Relative Path ---\n");
    handle = dlopen("a/folder/rel_folder_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Abs Path ---\n");
    handle = dlopen("/a/abs/folder/abs_folder_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    return 0;
}
```

Si vous le compilez et l’exécutez, vous pouvez voir **où chaque bibliothèque a été recherchée sans succès**. Vous pouvez également **filtrer les journaux du système de fichiers** :

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Détournement de chemin relatif

Si un **binaire/une application privilégié(e)** (comme un SUID ou un binaire doté de droits puissants) **charge une bibliothèque via un chemin relatif** (par exemple avec `@executable_path` ou `@loader_path`) et que la **validation des bibliothèques est désactivée**, il pourrait être possible de déplacer le binaire vers un emplacement où l’attaquant pourrait **modifier la bibliothèque chargée via le chemin relatif**, puis l’exploiter pour injecter du code dans le processus.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Supprimer les variables d’environnement `DYLD_*`

Les anciennes versions de `dyld` (`dyld2.cpp`) prenaient cette décision dans le processus à l’aide de `issetugid()`, `hasRestrictedSegment()` et `csops(CS_OPS_STATUS)`. Dans le **`dyld` actuel, cette décision est déléguée à AMFI**, et le code se trouve dans `ProcessConfig::Security::Security()`, dans `dyld/DyldProcessConfig.cpp` :<sup>[[1]](#references)</sup>

```cpp
    const uint64_t amfiFlags = getAMFI(process, syscall);
    this->allowAtPaths              = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_AT_PATH);
    this->allowEnvVarsPrint         = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_PRINT_VARS);
    this->allowEnvVarsPath          = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_PATH_VARS);
    this->allowEnvVarsSharedCache   = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_CUSTOM_SHARED_CACHE);
    this->allowClassicFallbackPaths = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_FALLBACK_PATHS);
    this->allowInsertFailures       = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_FAILED_LIBRARY_INSERTION);
    this->allowInterposing          = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING);
    this->allowEmbeddedVars         = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_EMBEDDED_VARS);
    this->allowDevelopmentVars      = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_DEVELOPMENT_VARS);
    this->allowLibSystemOverrides   = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_LIBSYSTEM_OVERRIDE);
    ...
    // env vars are only pruned on macOS
    switch ( process.platform.value() ) {
        case PLATFORM_MACOS:
        case PLATFORM_IOSMAC:
        case PLATFORM_DRIVERKIT:
            break;
        default:
            return;
    }

    // env vars are only pruned when process is restricted
    if ( this->allowEnvVarsPrint || this->allowEnvVarsPath || this->allowEnvVarsSharedCache )
        return;

    this->pruneEnvVars(process);
```

Deux éléments méritent d’être retenus :

- La suppression n’a lieu que sur **macOS / Mac Catalyst / DriverKit** — et uniquement lorsqu’AMFI n’a accordé **aucun** des droits `allowEnvVarsPrint`, `allowEnvVarsPath` et `allowEnvVarsSharedCache`.
- La requête adressée à AMFI utilise les propriétés propres à l’exécutable :

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

où `isRestricted()` correspond littéralement à la vérification du segment `__RESTRICT` (`mach_o/UnsafeHeader.cpp`) :<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

`pruneEnvVars()` supprime ensuite **toutes** les variables dont le nom commence par `DYLD_` et décale les paramètres `apple[]`, de sorte que les processus enfants d’un processus restreint ne les héritent pas non plus :

```cpp
    // For security, setuid programs ignore DYLD_* environment variables.
    // Additionally, the DYLD_* environment variables are removed
    // from the environment, so that any child processes doesn't see them.
    for ( const char* const* s = proc.envp; *s != NULL; s++ ) {
        if ( strncmp(*s, "DYLD_", 5) != 0 ) {
            *d++ = *s;
        }
        ...
```

> [!TIP]
> Conséquence pratique : **`DYLD_*` est supprimé lorsque le processus est restreint** — setuid/setgid, une section `__RESTRICT/__restrict`, ou des binaires à runtime renforcé/avec droits auxquels AMFI refuse d’accorder les indicateurs de chemin/d’affichage. Si le processus ne possède que la **validation de bibliothèque** (`CS_REQUIRE_LV`), les variables sont conservées, mais la dylib insérée doit être signée par le **même Team ID** (ou par Apple) ; il faut donc l’un des droits qui désactivent la validation des bibliothèques pour pouvoir effectivement injecter du code.

Puisque la décision relève désormais d’AMFI, le moyen le plus rapide de savoir ce qu’un binaire donné obtiendra consiste à examiner les éléments sur lesquels AMFI se fonde — les droits et les indicateurs de signature — plutôt que `dyld` lui-même :

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Vérifier les restrictions

### <span class="translation-source-anchor" id="suid--sgid"></span>SUID et SGID

```bash
# Make it owned by root and suid
sudo chown root hello
sudo chmod +s hello
# Insert the library
DYLD_INSERT_LIBRARIES=inject.dylib ./hello

# Remove suid
sudo chmod -s hello
```

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>Section `__RESTRICT` avec le segment `__restrict`

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### <span class="translation-source-anchor" id="hardened-runtime"></span>Runtime renforcé

Créez un nouveau certificat dans le trousseau et utilisez-le pour signer le binaire :

```bash
# Apply runtime protection
codesign -s <cert-name> --option=runtime ./hello
DYLD_INSERT_LIBRARIES=inject.dylib ./hello #Library won't be injected

# Apply library validation
codesign -f -s <cert-name> --option=library ./hello
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed #Will throw an error because signature of binary and library aren't signed by same cert (signs must be from a valid Apple-signed developer certificate)

# Sign it
## If the signature is from an unverified developer the injection will still work
## If it's from a verified developer, it won't
codesign -f -s <cert-name> inject.dylib
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed

# Apply CS_RESTRICT protection
codesign -f -s <cert-name> --option=restrict hello-signed
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed # Won't work
```

> [!CAUTION]
> Notez que même les binaires signés avec les indicateurs **`0x0(none)`** peuvent se voir attribuer dynamiquement l’indicateur **`CS_RESTRICT`** lors de leur exécution ; cette technique ne fonctionnera donc pas avec eux.
>
> Vous pouvez vérifier si un processus possède cet indicateur avec (obtenez [**csops ici**](https://github.com/axelexic/CSOps)) :
>
> ```bash
> csops -status <pid>
> ```
>
> puis vérifiez si l’indicateur 0x800 est activé.

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (vérification de `isRestricted()` / `__RESTRICT`)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (démarrage du processus et insertion de bibliothèques)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [5] [Patrick Wardle — Détournement de dylib sur macOS : mort ou vif ?](https://speakerdeck.com/patrickwardle/dylib-hijacking-on-macos-dead-or-alive-66e98af6-a27a-4bcc-b749-fd0f22f7e2c6)
- [6] [Apple Developer — Préparer les logiciels Mac pour la distribution](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution.md)

{{#include ../../../../banners/hacktricks-training.md}}
