# <span class="translation-source-anchor" id="macos-library-injection"></span>Injection de bibliothèques sous macOS

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> Le code de **dyld est open source** et se trouve sur [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/). Il peut également être téléchargé sous forme d’archive tar à l’aide d’une **URL telle que** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Processus Dyld**

Découvrez comment Dyld charge les bibliothèques dans les binaires dans :


{{#ref}}
macos-dyld-process.md
{{#endref}}

Voir aussi : [Chargement réflexif de Mach-O](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Ce mécanisme est comparable à [**LD_PRELOAD sous Linux**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Il permet d’indiquer à un processus sur le point d’être exécuté qu’il doit charger une bibliothèque donnée depuis un chemin précis (si la variable d’environnement est activée)<sup>[[4]](#references)</sup>

Cette technique peut également **être utilisée comme technique ASEP** : chaque application installée possède un fichier plist appelé « Info.plist », qui permet **d’attribuer des variables d’environnement** au moyen d’une clé appelée `LSEnvironmental`.

> [!TIP]
> Depuis 2012, **Apple a considérablement réduit la portée** de **`DYLD_INSERT_LIBRARIES`**. Un processus est considéré comme **restreint** — et `dyld` supprime alors toutes les variables `DYLD_*` de son environnement — si l’une des conditions suivantes est remplie :
>
> - Le binaire est `setuid/setgid`
> - Le Mach-O possède une section **`__RESTRICT/__restrict`**
> - Le binaire est signé avec le hardened runtime et AMFI ne lui accorde pas les autorisations « path/print variables », c’est-à-dire qu’il ne possède pas l’entitlement [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - Vérifiez les **entitlements** d’un binaire avec : `codesign -dv --entitlements :- </path/to/bin>`
>
> Dans la version actuelle de `dyld`, cette décision n’est plus prise par `dyld` seul : `ProcessConfig::Security::Security()` interroge **AMFI** au moyen de `amfi_check_dyld_policy_self()`, puis appelle `pruneEnvVars()`. Le code exact est analysé plus bas dans [Suppression des variables d’environnement `DYLD_*`](#prune-dyld_-env-variables).

### <span class="translation-source-anchor" id="library-validation"></span>Validation des bibliothèques

Même si le binaire autorise la variable d’environnement **`DYLD_INSERT_LIBRARIES`**, il ne chargera pas de bibliothèque personnalisée s’il valide la signature de cette bibliothèque.

Pour charger une bibliothèque personnalisée, le binaire doit posséder **l’un des entitlements suivants** :

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

ou le binaire **ne doit pas** posséder le **flag hardened runtime** ni le **flag library validation**.

Vous pouvez vérifier si un binaire utilise le **hardened runtime** avec `codesign --display --verbose <bin>` en recherchant le flag runtime dans **`CodeDirectory`**, par exemple : **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Vous pouvez également charger une bibliothèque si elle est **signée avec le même certificat que le binaire**.

Vous trouverez un exemple montrant comment exploiter ce mécanisme et vérifier les restrictions dans :


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Détournement de dylib

> [!CAUTION]
> N’oubliez pas que **les restrictions de validation des bibliothèques mentionnées précédemment s’appliquent également** aux attaques de détournement de dylib.

Comme sous Windows, sous macOS, vous pouvez **détourner des dylibs** pour amener des **applications à exécuter du code arbitraire**. Depuis un compte utilisateur ordinaire, cela peut être impossible, car écrire dans un bundle `.app` pour détourner une bibliothèque peut nécessiter une autorisation TCC.\
Cependant, la façon dont les applications **macOS** **chargent** les bibliothèques est **plus restrictive** que sous Windows. Les auteurs de malwares peuvent toujours utiliser cette technique pour **rester furtifs**, mais il est beaucoup moins probable qu’ils puissent l’exploiter pour élever leurs privilèges.

Tout d’abord, il est **plus courant** que les **binaires MacOS indiquent le chemin complet** des bibliothèques à charger. Ensuite, **MacOS ne recherche jamais** les bibliothèques dans les dossiers du **$PATH**.

La partie **principale** du **code** liée à cette fonctionnalité se trouve dans **`ImageLoader::recursiveLoadLibraries`**, dans `ImageLoader.cpp`.

Un binaire Mach-O peut utiliser **4 commandes d’en-tête différentes** pour charger des bibliothèques :

- La commande **`LC_LOAD_DYLIB`** est la commande habituelle pour charger une dylib.
- La commande **`LC_LOAD_WEAK_DYLIB`** fonctionne comme la précédente, mais si la dylib est introuvable, l’exécution se poursuit sans erreur.
- La commande **`LC_REEXPORT_DYLIB`** sert d’intermédiaire pour les symboles d’une autre bibliothèque (ou les réexporte).
- La commande **`LC_LOAD_UPWARD_DYLIB`** est utilisée lorsque deux bibliothèques dépendent l’une de l’autre (on parle de _dépendance ascendante_).

Il existe toutefois **2 types de détournement de dylib** :

- **Bibliothèques liées faiblement manquantes** : cela signifie que l’application tente de charger une bibliothèque inexistante, configurée avec **LC_LOAD_WEAK_DYLIB**. Ainsi, **si un attaquant place une dylib à l’emplacement attendu, elle sera chargée**.
  - Le fait que la liaison soit « faible » signifie que l’application continuera de fonctionner même si la bibliothèque est introuvable.
  - Le **code correspondant** se trouve dans la fonction `ImageLoaderMachO::doGetDependentLibraries` de `ImageLoaderMachO.cpp`, où `lib->required` vaut `false` uniquement lorsque `LC_LOAD_WEAK_DYLIB` vaut true.
  - **Recherchez les bibliothèques liées faiblement** dans les binaires avec la commande suivante (vous trouverez plus loin un exemple montrant comment créer des bibliothèques pour ce détournement) :
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Configurés avec @rpath** : les binaires Mach-O peuvent contenir les commandes **`LC_RPATH`** et **`LC_LOAD_DYLIB`**. Selon les **valeurs** de ces commandes, les **bibliothèques** seront **chargées** depuis **différents répertoires**.
  - **`LC_RPATH`** contient les chemins de certains dossiers utilisés par le binaire pour charger des bibliothèques.
  - **`LC_LOAD_DYLIB`** contient le chemin des bibliothèques à charger. Ces chemins peuvent contenir **`@rpath`**, qui sera **remplacé** par les valeurs de **`LC_RPATH`**. Si **`LC_RPATH`** contient plusieurs chemins, chacun sera utilisé pour rechercher la bibliothèque à charger. Exemple :
    - Si **`LC_LOAD_DYLIB`** contient `@rpath/library.dylib` et que **`LC_RPATH`** contient `/application/app.app/Contents/Framework/v1/` et `/application/app.app/Contents/Framework/v2/`, les deux dossiers seront utilisés pour charger `library.dylib`. Si la bibliothèque n’existe pas dans `[...]/v1/`, un attaquant pourrait l’y placer pour détourner le chargement de la bibliothèque située dans `[...]/v2/`, puisque l’ordre des chemins dans **`LC_LOAD_DYLIB`** est suivi.
  - **Trouvez les chemins rpath et les bibliothèques** dans les binaires avec : `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`** : c’est le **chemin** du répertoire contenant le **fichier exécutable principal**.
>
> **`@loader_path`** : c’est le **chemin** du **répertoire** contenant le **binaire Mach-O** qui contient la commande de chargement.
>
> - Lorsqu’il est utilisé dans un exécutable, **`@loader_path`** est en pratique **identique** à **`@executable_path`**.
> - Lorsqu’il est utilisé dans une **dylib**, **`@loader_path`** donne le **chemin** de la **dylib**.

Pour **élever ses privilèges** en exploitant cette fonctionnalité, il faudrait le cas rare où une **application** exécutée **par** **root** **recherche** une **bibliothèque dans un dossier où l’attaquant dispose de droits d’écriture.**

> [!TIP]
> Un bon **scanner** pour trouver les **bibliothèques manquantes** dans les applications est [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) ou sa [**version CLI**](https://github.com/pandazheng/DylibHijack).\
> Un bon **rapport contenant des détails techniques** sur cette technique se trouve [**ici**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**Exemple**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Détournement de Dlopen

> [!CAUTION]
> N’oubliez pas que **les restrictions de validation des bibliothèques mentionnées précédemment s’appliquent également** aux attaques par détournement de Dlopen.

D’après **`man dlopen`** :

- Lorsque le chemin **ne contient pas de barre oblique** (c’est-à-dire qu’il ne s’agit que d’un nom de fichier), **dlopen() effectue une recherche**. Si **`$DYLD_LIBRARY_PATH`** a été définie au lancement, dyld **cherchera d’abord dans ce répertoire**. Ensuite, si le fichier Mach-O appelant ou l’exécutable principal spécifie un **`LC_RPATH`**, dyld **cherchera dans ces** répertoires. Ensuite, si le processus est **sans restrictions**, dyld cherchera dans le **répertoire de travail courant**. Enfin, pour les anciens binaires, dyld essaiera certains emplacements de repli. Si **`$DYLD_FALLBACK_LIBRARY_PATH`** a été définie au lancement, dyld cherchera dans **ces répertoires** ; sinon, dyld cherchera dans **`/usr/local/lib/`** (si le processus est sans restrictions), puis dans **`/usr/lib/`** (ces informations proviennent de **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(si le processus est sans restrictions)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (si le processus est sans restrictions)
  6. `/usr/lib/`

> [!CAUTION]
> Si le nom ne contient aucune barre oblique, il y a deux façons de détourner le chargement :
>
> - Si un **`LC_RPATH`** est **accessible en écriture** (mais la signature est vérifiée, il faut donc également que le binaire soit sans restrictions)
> - Si le binaire est **sans restrictions**, il est alors possible de charger quelque chose depuis le CWD (ou en exploitant l’une des variables d’environnement mentionnées)

- Lorsque le chemin **ressemble à un chemin de framework** (par exemple, `/stuff/foo.framework/foo`), si **`$DYLD_FRAMEWORK_PATH`** a été définie au lancement, dyld cherchera d’abord dans ce répertoire le **chemin partiel du framework** (par exemple, `foo.framework/foo`). Ensuite, dyld essaiera le **chemin fourni tel quel** (en utilisant le répertoire de travail courant pour les chemins relatifs). Enfin, pour les anciens binaires, dyld essaiera certains emplacements de repli. Si **`$DYLD_FALLBACK_FRAMEWORK_PATH`** a été définie au lancement, dyld cherchera dans ces répertoires. Sinon, il cherchera dans **`/Library/Frameworks`** (sur macOS, si le processus est sans restrictions), puis dans **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. chemin fourni (en utilisant le répertoire de travail courant pour les chemins relatifs si le processus est sans restrictions)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (si le processus est sans restrictions)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> S’il s’agit d’un chemin de framework, la façon de détourner son chargement serait :
>
> - Si le processus est **sans restrictions**, d’exploiter le **chemin relatif depuis le CWD** ou les variables d’environnement mentionnées (même si la documentation ne le précise pas, les variables d’environnement DYLD\_\* sont supprimées lorsque le processus est soumis à des restrictions)

- Lorsque le chemin **contient une barre oblique sans être un chemin de framework** (c’est-à-dire un chemin complet ou partiel vers une dylib), dlopen() cherche d’abord, si elle est définie, dans **`$DYLD_LIBRARY_PATH`** (avec le dernier composant du chemin). Ensuite, dyld **essaie le chemin fourni** (en utilisant le répertoire de travail courant pour les chemins relatifs, mais uniquement pour les processus sans restrictions). Enfin, pour les anciens binaires, dyld essaiera des emplacements de repli. Si **`$DYLD_FALLBACK_LIBRARY_PATH`** a été définie au lancement, dyld cherchera dans ces répertoires ; sinon, dyld cherchera dans **`/usr/local/lib/`** (si le processus est sans restrictions), puis dans **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. chemin fourni (en utilisant le répertoire de travail courant pour les chemins relatifs si le processus est sans restrictions)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (si le processus est sans restrictions)
  5. `/usr/lib/`

> [!CAUTION]
> Si le nom contient des barres obliques sans désigner un framework, la façon de détourner le chargement serait :
>
> - Si le binaire est **sans restrictions**, il est alors possible de charger quelque chose depuis le CWD ou `/usr/local/lib` (ou en exploitant l’une des variables d’environnement mentionnées)

> [!TIP]
> Remarque : il n’existe **aucun** fichier de configuration permettant de **contrôler la recherche de dlopen**.
>
> Remarque : si l’exécutable principal est un **binaire set\[ug]id ou signé avec des entitlements**, alors **toutes les variables d’environnement sont ignorées** et seul un chemin complet peut être utilisé ([consultez les restrictions de DYLD_INSERT_LIBRARIES](macos-dyld-hijacking-and-dyld_insert_libraries.md#check-dyld_insert_librery-restrictions) pour plus de détails).
>
> Remarque : les plateformes Apple utilisent des fichiers « universels » pour réunir les bibliothèques 32 bits et 64 bits. Cela signifie qu’il n’existe **pas de chemins de recherche distincts pour les versions 32 bits et 64 bits**.
>
> Remarque : sur les plateformes Apple, la plupart des dylibs du système d’exploitation sont **regroupées dans le cache dyld** et n’existent pas sur le disque. Par conséquent, appeler **`stat()`** pour vérifier au préalable l’existence d’une dylib du système d’exploitation **ne fonctionnera pas**. En revanche, **`dlopen_preflight()`** suit les mêmes étapes que **`dlopen()`** pour trouver un fichier Mach-O compatible.

**Vérifier les chemins**

Vérifions toutes les possibilités avec le code suivant :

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

Si vous le compilez et l’exécutez, vous pouvez voir **à quels emplacements chaque bibliothèque a été recherchée sans succès**. Vous pouvez également **filtrer les journaux du système de fichiers** :

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Détournement de chemin relatif

Si un **binaire ou une application privilégié(e)** (comme un binaire SUID ou un binaire disposant de puissants droits) **charge une bibliothèque par un chemin relatif** (par exemple à l’aide de `@executable_path` ou de `@loader_path`) et que la **validation des bibliothèques est désactivée**, il peut être possible de déplacer le binaire vers un emplacement où l’attaquant peut **modifier la bibliothèque chargée par ce chemin relatif**, puis d’en tirer parti pour injecter du code dans le processus.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Suppression des variables d’environnement `DYLD_*`

Les anciennes versions de `dyld` (`dyld2.cpp`) prenaient cette décision au sein du processus à l’aide de `issetugid()`, `hasRestrictedSegment()` et `csops(CS_OPS_STATUS)`. Dans **la version actuelle de `dyld`, la décision est déléguée à AMFI**, et le code se trouve dans `ProcessConfig::Security::Security()`, dans `dyld/DyldProcessConfig.cpp` :<sup>[[1]](#references)</sup>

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

Deux points importants en ressortent :

- L’épuration n’a lieu que sur **macOS / Mac Catalyst / DriverKit** — et uniquement si AMFI n’a accordé **aucune** des autorisations `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache`.
- La requête adressée à AMFI utilise les propriétés propres à l’exécutable :

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

où `isRestricted()` vérifie littéralement la présence du segment `__RESTRICT` (`mach_o/UnsafeHeader.cpp`) :<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

`pruneEnvVars()` supprime ensuite **toutes** les variables dont le nom commence par `DYLD_` et décale les paramètres `apple[]` vers le bas, de sorte que les processus enfants d’un processus restreint n’en héritent pas non plus :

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
> Conséquence pratique : **`DYLD_*` est supprimé lorsque le processus est soumis à des restrictions** — un binaire setuid/setgid, une section `__RESTRICT/__restrict`, ou un binaire doté du runtime renforcé ou de droits auquel AMFI refuse d’accorder les indicateurs d’accès au chemin ou d’affichage. Si, en revanche, le processus est seulement soumis à la **validation des bibliothèques** (`CS_REQUIRE_LV`), les variables subsistent, mais la dylib insérée doit être signée avec le **même Team ID** (ou par Apple). Il faut donc l’un des droits désactivant la validation des bibliothèques pour parvenir à exécuter du code.

Comme la décision relève désormais d’AMFI, le moyen le plus rapide de savoir ce qui sera autorisé pour un binaire donné est d’examiner les éléments sur lesquels AMFI se fonde — les droits et les indicateurs de signature — plutôt que `dyld` lui-même :

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Vérifier les restrictions

### SUID & SGID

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

Créez un nouveau certificat dans le Trousseau d’accès et utilisez-le pour signer le binaire :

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
> Notez que même si des binaires sont signés avec les flags **`0x0(none)`**, ils peuvent recevoir le flag **`CS_RESTRICT`** dynamiquement lors de leur exécution ; cette technique ne fonctionnera donc pas avec eux.
>
> Vous pouvez vérifier si un processus possède ce flag avec (récupérez [**csops ici**](https://github.com/axelexic/CSOps)) :
>
> ```bash
> csops -status <pid>
> ```
>
> puis vérifiez si le flag 0x800 est activé.

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (vérification de `isRestricted()` / `__RESTRICT`)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (démarrage du processus et insertion de bibliothèques)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)

{{#include ../../../../banners/hacktricks-training.md}}
