# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informations de base

L’I/O Kit est un **framework de pilotes de périphériques** open source et orienté objet, intégré au noyau XNU, qui gère les **pilotes de périphériques chargés dynamiquement**. Il permet d’ajouter du code modulaire au noyau à la volée, afin de prendre en charge divers matériels.

Les pilotes IOKit **exportent des fonctions du noyau**. Les **types** des paramètres de ces fonctions sont **prédéfinis** et vérifiés. De plus, comme XPC, IOKit n’est qu’une couche supplémentaire **au-dessus des messages Mach**.

**Le code IOKit du noyau XNU** est publié en open source par Apple à l’adresse [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit). De plus, les composants IOKit en espace utilisateur sont également open source : [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser).

Toutefois, **aucun pilote IOKit** n’est open source. Il arrive néanmoins qu’une version d’un pilote soit publiée avec des symboles qui facilitent son débogage. Découvrez comment [**obtenir les extensions de pilotes à partir du firmware ici**](macos-kernel-extensions.md#download)**.**

Il est écrit en **C++**. Vous pouvez obtenir les noms démanglés des symboles C++ avec :

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> Les **fonctions exposées** d’IOKit peuvent effectuer des **vérifications de sécurité supplémentaires** lorsqu’un client tente d’appeler une fonction. Toutefois, les applications sont généralement **limitées** par la **sandbox** quant aux fonctions IOKit avec lesquelles elles peuvent interagir.

## <span class="translation-source-anchor" id="drivers"></span>Pilotes

Dans macOS, ils se trouvent dans :

- **`/System/Library/Extensions`**
  - Fichiers KEXT intégrés au système d’exploitation OS X.
- **`/Library/Extensions`**
  - Fichiers KEXT installés par des logiciels tiers.

Dans iOS, ils se trouvent dans :

- **`/System/Library/Extensions`**

```bash
#Use kextstat to print the loaded drivers
kextstat
Executing: /usr/bin/kmutil showloaded
No variant specified, falling back to release
Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>
    1  142 0                  0          0          com.apple.kpi.bsd (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    2   11 0                  0          0          com.apple.kpi.dsep (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    3  170 0                  0          0          com.apple.kpi.iokit (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    4    0 0                  0          0          com.apple.kpi.kasan (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    5  175 0                  0          0          com.apple.kpi.libkern (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    6  154 0                  0          0          com.apple.kpi.mach (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    7   88 0                  0          0          com.apple.kpi.private (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    8  106 0                  0          0          com.apple.kpi.unsupported (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    9    2 0xffffff8003317000 0xe000     0xe000     com.apple.kec.Libm (1) 6C1342CC-1D74-3D0F-BC43-97D5AD38200A <5>
   10   12 0xffffff8003544000 0x92000    0x92000    com.apple.kec.corecrypto (11.1) F5F1255F-6552-3CF4-A9DB-D60EFDEB4A9A <8 7 6 5 3 1>
```

Jusqu’au numéro 9, les pilotes répertoriés sont **chargés à l’adresse 0**. Cela signifie qu’il ne s’agit pas de véritables pilotes, mais qu’ils **font partie du noyau et ne peuvent pas être déchargés**.

Pour trouver des extensions spécifiques, vous pouvez utiliser :

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

Pour charger et décharger des extensions du noyau, procédez comme suit :

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

L’**IORegistry** est un élément essentiel du framework IOKit dans macOS et iOS. Il sert de base de données représentant la configuration et l’état du matériel du système. Il s’agit d’une **collection hiérarchique d’objets représentant l’ensemble du matériel et des pilotes** chargés sur le système, ainsi que les relations entre eux.

Vous pouvez obtenir l’IORegistry à l’aide de l’outil en ligne de commande **`ioreg`** afin de l’inspecter depuis la console (particulièrement utile pour iOS).

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

Vous pouvez télécharger **`IORegistryExplorer`** depuis **Xcode Additional Tools** sur [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) et examiner le **macOS IORegistry** au moyen d’une interface **graphique**.

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

Dans IORegistryExplorer, les « plans » servent à organiser et à afficher les relations entre les différents objets de l’IORegistry. Chaque plan représente un type de relation précis ou une vue particulière de la configuration matérielle et des pilotes du système. Voici quelques-uns des plans courants que vous pourriez rencontrer dans IORegistryExplorer :

1. **IOService Plane** : Il s’agit du plan le plus général. Il affiche les objets de service qui représentent les pilotes et les nubs (canaux de communication entre pilotes). Il montre les relations fournisseur-client entre ces objets.
2. **IODeviceTree Plane** : Ce plan représente les connexions physiques entre les périphériques tels qu’ils sont reliés au système. Il sert souvent à visualiser la hiérarchie des périphériques connectés par des bus comme USB ou PCI.
3. **IOPower Plane** : Il affiche les objets et leurs relations du point de vue de la gestion de l’alimentation. Il peut montrer quels objets influent sur l’état d’alimentation des autres, ce qui est utile pour déboguer les problèmes liés à l’alimentation.
4. **IOUSB Plane** : Ce plan est consacré aux périphériques USB et à leurs relations. Il montre la hiérarchie des hubs USB et des périphériques connectés.
5. **IOAudio Plane** : Ce plan représente les périphériques audio et leurs relations au sein du système.
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>Exemple de code de communication avec un pilote

Le code suivant se connecte au service IOKit `YourServiceNameHere` et appelle le sélecteur 0 :

- Il appelle d’abord **`IOServiceMatching`** et **`IOServiceGetMatchingServices`** pour obtenir le service.
- Il établit ensuite une connexion en appelant **`IOServiceOpen`**.
- Enfin, il appelle une fonction à l’aide de **`IOConnectCallScalarMethod`**, en indiquant le sélecteur 0 (le sélecteur est le numéro attribué à la fonction que vous souhaitez appeler).

<details>
<summary>Exemple d’appel d’un sélecteur de pilote depuis l’espace utilisateur</summary>

```objectivec
#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        // Get a reference to the service using its name
        CFMutableDictionaryRef matchingDict = IOServiceMatching("YourServiceNameHere");
        if (matchingDict == NULL) {
            NSLog(@"Failed to create matching dictionary");
            return -1;
        }

        // Obtain an iterator over all matching services
        io_iterator_t iter;
        kern_return_t kr = IOServiceGetMatchingServices(kIOMasterPortDefault, matchingDict, &iter);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to get matching services");
            return -1;
        }

        // Get a reference to the first service (assuming it exists)
        io_service_t service = IOIteratorNext(iter);
        if (!service) {
            NSLog(@"No matching service found");
            IOObjectRelease(iter);
            return -1;
        }

        // Open a connection to the service
        io_connect_t connect;
        kr = IOServiceOpen(service, mach_task_self(), 0, &connect);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to open service");
            IOObjectRelease(service);
            IOObjectRelease(iter);
            return -1;
        }

        // Call a method on the service
        // Assume the method has a selector of 0, and takes no arguments
        kr = IOConnectCallScalarMethod(connect, 0, NULL, 0, NULL, NULL);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to call method");
        }

        // Cleanup
        IOServiceClose(connect);
        IOObjectRelease(service);
        IOObjectRelease(iter);
    }
    return 0;
}
```

</details>

Il existe **d’autres** fonctions permettant d’appeler des fonctions IOKit en plus de **`IOConnectCallScalarMethod`**, comme **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>Rétro-ingénierie du point d’entrée du pilote

Vous pouvez les obtenir, par exemple, à partir d’une [**image de firmware (ipsw)**](macos-kernel-extensions.md#download). Chargez-la ensuite dans votre décompilateur préféré.

Vous pouvez commencer par décompiler la fonction **`externalMethod`**, car c’est la fonction du pilote qui reçoit l’appel et appelle la fonction appropriée :

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

Cet appel peu lisible, une fois les noms démanglés, signifie :

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Notez que, dans la définition précédente, le paramètre **`self`** est absent ; la bonne définition serait :

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

En fait, vous pouvez trouver la véritable définition dans [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388) :

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

Avec ces informations, vous pouvez réécrire Ctrl+Right -> `Edit function signature` et définir les types connus :

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

Le nouveau code décompilé ressemblera à ceci :

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

Pour l’étape suivante, nous devons avoir défini la structure **`IOExternalMethodDispatch2022`**. Elle est disponible en open source à l’adresse [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176), et vous pouvez la définir ainsi :

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

Maintenant, en suivant `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray`, vous pouvez voir beaucoup de données :

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

Remplacez le type de données par **`IOExternalMethodDispatch2022:`**

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

Après la modification :

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

Et comme nous savons maintenant qu’il s’agit d’un **tableau de 7 éléments** (vérifiez le code décompilé final), cliquez pour créer un tableau de 7 éléments :

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

Une fois le tableau créé, vous pouvez voir toutes les fonctions exportées :

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Si vous vous souvenez bien, pour **appeler** une fonction **exportée** depuis l’espace utilisateur, nous n’avons pas besoin d’appeler la fonction par son nom, mais d’utiliser son **numéro de sélecteur**. Ici, vous pouvez voir que le sélecteur **0** correspond à la fonction **`initializeDecoder`**, le sélecteur **1** à **`startDecoder`**, le sélecteur **2** à **`initializeEncoder`**...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>Surface d’attaque récente d’IOKit (2023–2025)

- **Capture des frappes au clavier via IOHIDFamily** – CVE-2024-27799 (14.5) a montré qu’un client `IOHIDSystem` aux permissions trop larges pouvait récupérer les événements HID même lorsque la saisie sécurisée était activée ; veillez à ce que les gestionnaires `externalMethod` vérifient les droits d’accès au lieu de se fonder uniquement sur le type de client utilisateur.<sup>[[2]](#references)</sup>
- **Corruption de mémoire dans IOGPUFamily** – CVE-2024-44197 et CVE-2025-24257 ont corrigé des écritures hors limites accessibles depuis des applications sandboxées qui transmettent des données de longueur variable malformées aux clients utilisateur du GPU ; le problème habituel est une vérification insuffisante des limites des arguments `IOConnectCallStructMethod`.<sup>[[1]](#references)</sup>
- **Surveillance des frappes au clavier dans les composants hérités** – CVE-2023-42891 (14.2) a confirmé que les clients utilisateur HID restent un vecteur d’évasion de sandbox ; soumettez au fuzzing tout pilote exposant des files d’attente d’événements ou de frappes au clavier.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>Conseils pour le triage rapide et le fuzzing

- Énumérez toutes les méthodes externes d’un client utilisateur depuis l’espace utilisateur pour fournir des entrées initiales à un fuzzer :

```bash
# list selectors for a service
python3 - <<'PY'
from ioreg import IORegistry
svc = 'IOHIDSystem'
reg = IORegistry()
obj = reg.get_service(svc)
for sel, name in obj.external_methods():
    print(f"{sel:02d} {name}")
PY
```

- Lors de la rétro-ingénierie, faites attention au nombre de `IOExternalMethodDispatch2022`. Un type de bogue courant dans les CVE récentes est une incohérence entre `structureInputSize`/`structureOutputSize` et la longueur réelle de `copyin`, entraînant un accès hors limites dans le tas au sein de `IOConnectCallStructMethod`.
- L’accessibilité depuis la sandbox dépend toujours des entitlements. Avant de consacrer du temps à une cible, vérifiez si le client est autorisé depuis une application tierce :

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- Pour les bugs GPU/iomfb, le passage de tableaux surdimensionnés via `IOConnectCallMethod` suffit souvent à provoquer des erreurs de vérification des limites. Harnais minimal (sélecteur X) pour déclencher une confusion sur la taille :

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — pilotes en espace utilisateur

### <span class="translation-source-anchor" id="driverkit-basics"></span>Principes de base de DriverKit

**DriverKit** remplace les extensions de noyau (kexts) d’Apple par des pilotes en espace utilisateur depuis macOS 10.15. Les binaires DriverKit (bundles `.dext`) s’exécutent sous forme de processus en espace utilisateur, mais communiquent directement avec le noyau au moyen d’une interface IOKit privilégiée.<sup>[[4]](#references)</sup>

Les extensions DriverKit gèrent le matériel :
- Les contrôleurs et périphériques **USB**
- Les périphériques **Thunderbolt** / PCIe
- Les périphériques **HID** (claviers, souris, manettes de jeu)
- Le matériel **audio**
- Les interfaces **réseau**
- Les périphériques **série** et de **stockage par blocs**

Contrairement aux kexts (qui nécessitaient un démarrage avec SIP désactivé ou une notarisation), les extensions DriverKit sont installées via `SystemExtensions.framework` et ne nécessitent qu’**une approbation unique de l’utilisateur**.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>Découverte et énumération

```bash
# List all installed system extensions (includes DriverKit)
systemextensionsctl list

# Find all DriverKit extension bundles
find / -name "*.dext" -type d 2>/dev/null

# Check a binary's DriverKit entitlements
codesign -d --entitlements - /path/to/binary.dext/binary 2>&1 | grep driverkit

# Common DriverKit entitlements:
# com.apple.developer.driverkit                    — Base DriverKit
# com.apple.developer.driverkit.transport.usb      — USB device access
# com.apple.developer.driverkit.transport.hid      — HID device access
# com.apple.developer.driverkit.transport.pci      — PCIe device access
# com.apple.developer.driverkit.transport.serial   — Serial port access
# com.apple.developer.driverkit.family.networking  — Network interface
# com.apple.developer.driverkit.family.audio       — Audio device
```

### <span class="translation-source-anchor" id="security-implications"></span>Implications pour la sécurité

> [!WARNING]
> Les binaires DriverKit disposent d’un **canal de communication direct avec le noyau**. L’envoi de messages malformés par ce canal peut déclencher des vulnérabilités du noyau. Chaque pilote enregistre des classes de clients utilisateurs spécifiques, et des appels `IOConnectCallMethod` malformés peuvent provoquer une corruption de la mémoire du noyau.

**Surface d’attaque :**
1. **Fuzzing des messages IOKit du noyau** — Chaque client utilisateur DriverKit expose des sélecteurs appelables depuis l’espace utilisateur. Des arguments malformés déclenchent des bugs du noyau.
2. **Usurpation de périphérique USB** — Un binaire DriverKit USB compromis peut présenter un profil de périphérique USB malveillant (par exemple, émuler un clavier pour une injection HID).
3. **Attaques DMA** — Les extensions DriverKit PCIe/Thunderbolt peuvent potentiellement accéder à la mémoire physique par DMA.
4. **Persistance** — Une fois installés en tant qu’extensions système, les binaires DriverKit persistent après les redémarrages et les mises à jour des applications.

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>Fuzzing des clients utilisateurs IOKit de DriverKit

```bash
# Enumerate DriverKit user-client classes from entitlements
codesign -d --entitlements - /path/to/binary.dext/binary 2>&1 \
  | grep -A5 "com.apple.developer.driverkit.transport"

# List IOService matching for DriverKit drivers
ioreg -l | grep -i "UserClientClass" | sort -u

# Check if the driver's user-client is reachable from a sandboxed app
ioreg -c IOService -r -d 1 | grep -E '"IOClass"|"CFBundleIdentifier"' | head -40

# Minimal fuzzing harness for a DriverKit selector:
```

```c
#include <IOKit/IOKitLib.h>

io_connect_t conn;
// ... open connection to the DriverKit service ...

// Fuzz selector X with oversized struct input
uint8_t buf[0x2000];
memset(buf, 'A', sizeof(buf));
size_t outSz = sizeof(buf);
kern_return_t kr = IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
// If the driver doesn't validate structureInputSize, this causes kernel OOB
```

### <span class="translation-source-anchor" id="driverkit-cves"></span>CVE de DriverKit

| CVE | Description |
|---|---|
| CVE-2022-26766 | Vulnérabilité de la pile USB de DriverKit — exécution de code dans le noyau |
| CVE-2021-30838 | Confusion de types dans un client utilisateur IOKit des pilotes graphiques |
| CVE-2024-44197 | Écriture hors limites dans IOGPUFamily au moyen d’arguments DriverKit malformés |

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Mises à jour de sécurité d’Apple – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – résumé de la CVE-2024-27799 d’IOHIDFamily](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Mises à jour de sécurité d’Apple - macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple Developer — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple Developer — Extensions système](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
