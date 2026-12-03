# <span class="translation-source-anchor" id="virtualized-payload-execution-and-custom-vm-evasion"></span>Exécution virtualisée de charges utiles et contournement personnalisé des VM

{{#include ../banners/hacktricks-training.md}}

La virtualisation d’une charge utile compile la logique offensive en un jeu d’instructions invité, puis l’exécute à l’aide d’un interpréteur natif. Contrairement à un packer, qui doit finir par exposer les instructions natives d’origine en mémoire, une charge utile virtualisée peut conserver la logique protégée sous forme de bytecode pendant toute son exécution. Cela supprime cette fenêtre précise de décompression, mais ne **masque pas** les comportements visibles par l’hôte, tels que les appels système, l’activité réseau ou la frontière entre la VM et le code natif.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="webassembly-re-hosting-for-static-analysis-evasion"></span>Réhébergement de WebAssembly pour échapper à l’analyse statique

Au lieu de modifier un outil Go fortement détecté par ses signatures, il est possible de le compiler en tant qu’invité `wasip1` et de l’intégrer à un chargeur natif distinct. L’invité est compilé avec un GOROOT modifié, dans lequel les opérations non prises en charge, telles que `net.Dial`, `net.Listen`, `os/exec` et `os.Pipe`, sont redirigées via `//go:wasmimport` ; un module hôte Wazero implémente alors les sockets, les opérations sur les processus, les appels Win32 et les appels aux frameworks macOS. L’utilisation des API Go du projet d’origine reste ainsi intacte, tandis que l’essentiel de sa logique est déplacé dans un module WASM chiffré que les outils d’analyse statique des fichiers PE pourraient ne pas comprendre.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="bridging-linear-memory-to-native-apis"></span>Relier la mémoire linéaire aux API natives

Un pointeur invité est un décalage de 32 bits dans la mémoire linéaire WASM, et non une adresse virtuelle de l’hôte. Avant un appel natif, le pont peut traduire un argument uniquement s’il est marqué comme pointeur local et se trouve dans la plage `0x10000 <= value < wasmMemorySize`, ce qui produit `wasmMemoryBase + value`. La borne inférieure évite de réécrire les petits handles, les indicateurs et `nil` ; des masques propres à chaque API, générés à partir de `win32metadata`, distinguent les véritables pointeurs des handles, des tailles et des adresses de processus distants, avec des exceptions pour les métadonnées inexactes ou ambiguës.<sup>[[4]](#references)</sup>

Les API natives peuvent également renvoyer des pointeurs de l’hôte via des tampons de sortie de l’invité. Une table miroir peut attribuer à ces objets des représentations en mémoire invitée et conserver une correspondance inverse vers l’adresse d’origine sur l’hôte. COM nécessite de mettre en miroir à la fois l’interface et sa vtable : les pointeurs de données peuvent être suivis et mis en miroir, tandis que les pointeurs exécutables dans les régions `MEM_IMAGE` doivent rester des jetons opaques, car WASM ne peut pas exécuter d’instructions natives. Ce modèle ne prend pas directement en charge les API de rappel de l’hôte vers l’invité, telles que `EnumWindows` ou `SetWindowsHookEx`.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="per-build-wasm-vm-polymorphism"></span>Polymorphisme de la VM WASM à chaque compilation

L’environnement d’exécution et la charge utile peuvent être transformés ensemble à chaque compilation : mélanger la table de correspondance des opcodes et de leurs gestionnaires, réécrire chaque opcode invité selon la nouvelle correspondance, randomiser les identifiants de section, remplacer la signature standard `\0asm` par un marqueur propre à la compilation et modifier la signature du cache d’exécution. Un même code source produit alors des modules différents octet par octet, et les outils WASM ordinaires ne peuvent pas analyser la charge utile tant que l’analyste n’a pas retrouvé la correspondance personnalisée et le cadrage à partir du chargeur hôte.<sup>[[4]](#references)</sup>

Pour procéder à une rétro-ingénierie, commencez par examiner l’hôte natif plutôt que de rechercher uniquement `\0asm` : identifiez le marqueur compilé, le chemin de déchiffrement du module, la table de dispatch des opcodes et les enregistrements des fonctions hôtes `env`, puis reconstruisez un module standard ou instrumentez la frontière des imports. Le pont reste un point de contrôle comportemental utile, car les appels liés au réseau, à la création de processus, à l’accès au registre, au chargement dynamique et à la distribution générique de Win32 le traversent, même lorsque le bytecode intégré change d’une compilation à l’autre.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="camouflaging-the-outer-go-executable"></span>Camoufler l’exécutable Go externe

Modifier uniquement l’invité laisse un chargeur reconnaissable. Les transformations démontrées du binaire externe insèrent dans `gopclntab` des profils de symboles denses extraits de projets Go légitimes, font tourner un petit ensemble plausible d’importations de DLL et font varier les chaînes d’identité PE `VERSIONINFO` et Authenticode. Ces transformations ciblent les caractéristiques statiques et d’apprentissage automatique du conteneur ; elles ne suppriment pas le comportement à l’exécution exposé par les shims de l’hôte.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="execution-model"></span>Modèle d’exécution

Un chargeur virtualisé compact peut répartir l’exécution en couches comme suit.<sup>[[3]](#references)</sup>

1. Compiler du C autonome, du code source BOF ou des bibliothèques d’exécution via LLVM vers un jeu d’instructions de bytecode personnalisé.
2. Démarrer un petit interpréteur natif et initialiser un mappage d’opcodes propre à la compilation.
3. Exécuter le chargeur-éditeur de liens PE lui-même sous forme de bytecode : analyser les en-têtes, mapper les sections, appliquer les relocalisations, résoudre les imports et remplir l’IAT.
4. Maintenir les appels d’invité à invité dans l’interpréteur. Acheminer les cibles situées hors de la région de bytecode, telles que les fonctions de DLL importées, via un thunk d’appel natif vers l’hôte.
5. Faire passer les composants auxiliaires, tels que le cadrage HTTP, TLS et certaines parties de l’environnement d’exécution C, derrière la même frontière d’interprétation.

Ce modèle évite d’allouer une région de code natif distincte pour chaque plug-in et empêche la charge utile d’origine d’apparaître sous la forme d’un flux d’instructions x86-64 reconnaissable. Il s’agit toujours d’une frontière d’évasion et d’obfuscation, et non d’une frontière de sécurité : l’interpréteur natif et chaque effet externe restent observables.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="shared-memory-host-bridge"></span>Pont hôte à mémoire partagée

Une VM isolée représente les pointeurs sous forme de décalages dans un tampon invité ; chaque passage par une API de l’hôte nécessite donc une traduction des pointeurs et un traitement spécial des paramètres de sortie. Une VM à mémoire partagée fait plutôt en sorte que les adresses invitées soient des adresses valides dans le processus hôte. Les lectures et les écritures peuvent donc utiliser des opérations de type `memcpy`, et un pointeur renvoyé par un ECALL d’allocation native peut être directement déréférencé par le bytecode. RISC-Y Business a montré que cette conception permet de réduire le pont à l’obtention du PEB et à l’émission d’appels arbitraires à l’hôte.<sup>[[1]](#references)</sup>

Sous Windows x64, le fichier de registres virtuels peut refléter l’ABI : placer les quatre premiers arguments entiers ou pointeurs dans `RCX`, `RDX`, `R8` et `R9`, puis placer les arguments suivants et l’espace de shadow sur la pile. Lorsqu’un `CALL` virtuel aboutit hors de la plage de bytecode, un thunk universel transmet cet état à un appel natif et recopie la valeur de retour dans la VM. Cela permet les appels IAT, l’allocation du tas et les opérations sur les sockets sans correction des pointeurs.<sup>[[2]](#references)[[3]](#references)</sup>

Le compromis est une perte totale de l’isolation. Une corruption de la mémoire invitée peut affecter directement l’hôte, les fonctions natives appelées peuvent conserver ou modifier des pointeurs invités, et l’interpréteur doit considérer le bytecode comme entièrement fiable. Les rappels du natif vers la VM nécessitent également un pont en sens inverse ; une VM qui ne prend en charge que les appels sortants ne peut pas répondre directement aux API reposant sur des rappels, telles que `EnumWindows`.<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="per-build-isa-polymorphism"></span>Polymorphisme du jeu d’instructions par compilation

Un jeu d’instructions personnalisé à largeur fixe simplifie le décodage, le dispatch, la relocalisation et le mappage des registres virtuels. Centurion utilise un format d’instruction de 18 octets inspiré du x86-64, qui privilégie la prévisibilité de l’analyse au détriment de la densité du code et ouvre également une voie possible pour traduire en bytecode des artefacts x86-64 existants.<sup>[[3]](#references)</sup>

La randomisation du mappage opcodes-gestionnaires à chaque compilation fait produire des séquences d’octets différentes à une même logique invitée. Chiffrer la table de correspondance et ne la récupérer qu’à l’exécution élimine davantage la présence sur disque d’un dictionnaire d’opcodes stable. Cela complique les signatures fixes et les règles de désassemblage réutilisables, mais ne rend pas automatiquement polymorphes le répartiteur natif, la routine de déchiffrement de la table ni la frontière des appels à l’hôte.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="bringing-the-execution-environment-into-the-vm"></span>Intégrer l’environnement d’exécution à la machine virtuelle

Le processus hôte peut être réduit aux primitives de mémoire, d’appels système et de sockets, tandis que des bibliothèques autonomes fournissent des services de plus haut niveau à l’intérieur de la machine virtuelle. Par exemple, FreeRTOS coreHTTP peut gérer le cadrage HTTP et mbedTLS peut gérer TLS sans faire appel à WinHTTP ni à une API TLS du système d’exploitation. Les sockets bruts via `afd.sys` ou une interface similaire deviennent alors la frontière réseau native la plus étroite.<sup>[[3]](#references)</sup>

Cette architecture **Bring Your Own Execution Environment (BYOEE)** peut également intégrer le chargement des fichiers PE, la prise en charge à l’exécution et un système de fichiers en mémoire derrière l’interpréteur. Elle réduit le nombre d’implémentations natives reconnaissables, sans pour autant éliminer la télémétrie : les opérations sur sockets bruts restent visibles, et les environnements qui exigent des proxys explicites ou l’interception TLS peuvent empêcher cette architecture réseau de fonctionner.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="selective-native-acceleration"></span>Accélération native sélective

Interpréter chaque instruction coûte particulièrement cher en cryptographie à clé publique. Une répartition pratique consiste à utiliser les hooks `MBEDTLS_ALT` de mbedTLS comme interface de coprocesseur logiciel : conserver l’état TLS, l’analyse des certificats, la négociation, l’allocation et le code bignum de haut niveau en bytecode, mais exécuter les noyaux arithmétiques les plus sollicités de `bignum_core.c` via des ECALL natifs. Dans le prototype Centurion, `bignum.c`, `bignum_mod.c` et `bignum_mod_raw.c` sont restés virtualisés, tandis que les boucles internes s’exécutaient nativement, ramenant une négociation ECDHE de plusieurs minutes à quelques secondes.<sup>[[3]](#references)</sup>

Rendez les accélérateurs facultatifs afin que les charges utiles qui n’ont pas besoin de TLS omettent les points d’entrée natifs supplémentaires. Ce modèle s’applique à toute charge de travail interprétée : commencez par profiler, puis exposez la primitive native la plus réduite possible au lieu de sortir tout un sous-système de la machine virtuelle.<sup>[[3]](#references)</sup>

Centurion a validé l’ensemble de la chaîne avec un shell de liaison TLS 1.2 : le chargeur de bytecode a mappé le fichier PE, les appels de socket ont transité par le thunk universel, mbedTLS a géré le protocole à l’intérieur de la machine virtuelle et des ECALL natifs ont accéléré les calculs ECDHE. L’interpréteur natif d’environ 18 Ko a ainsi pris en charge un canal de commande chiffré sans matérialiser la charge utile sous forme de code x86-64 natif.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="reversing-and-detection-anchors"></span>Points d’ancrage pour l’analyse et la détection

Les éléments suivants sont des points d’ancrage pratiques pour l’analyse, déduits de l’architecture ; la virtualisation change l’endroit où les analystes observent le comportement, mais ne supprime pas le comportement lui-même.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

- Repérez la boucle de récupération, de décodage et de distribution, le compteur ordinal virtuel, le fichier de registres et l’avancement répétitif par instructions de largeur fixe.
- Extrayez la table des opcodes après son déchiffrement à l’exécution et associez les adresses des gestionnaires aux opérations sémantiques, plutôt que de chercher à faire correspondre le bytecode chiffré sur le disque.
- Placez un point d’arrêt sur le thunk universel ou le répartiteur ECALL afin de consigner la cible native, les registres d’arguments virtuels, les arguments de pile et la valeur de retour.
- Suivez l’accès au PEB, la résolution des exports, l’analyse des en-têtes PE, les écritures de relocalisation et le remplissage de l’IAT, même lorsque l’implémentation du chargeur est en bytecode.
- Mettez en corrélation la création de sockets et le trafic `afd.sys` avec l’absence des appels WinHTTP ou TLS natifs attendus ; l’absence d’importations de haut niveau est un indice, pas une preuve d’un comportement bénin.
- Considérez les accélérateurs arithmétiques natifs comme des points de passage sémantiques : leurs appelants peuvent révéler les échanges de clés et les activités de validation des certificats, alors que la machine à états TLS environnante reste virtualisée.

Pour les workflows d’analyse qui partent du répartiteur plutôt que du graphe de flot de contrôle d’origine, consultez les [conseils d’analyse des malwares pour virtualiser les packers](../generic-methodologies-and-resources/basic-forensic-methodology/malware-analysis.md#virtualizing-packers-and-no-labels-obfuscation).

## <span class="translation-source-anchor" id="operational-constraints"></span>Contraintes opérationnelles

La virtualisation entraîne un surcoût lié à l’interprétation, accroît la complexité de la chaîne d’outils et de l’ABI, et ne résout pas le problème de la détection comportementale. La mémoire partagée est dangereuse par conception, la mise en réseau par sockets brutes peut échouer derrière des proxys obligatoires, et les API Win32 riches en callbacks nécessitent des trampolines natif-vers-VM. L’interpréteur, le pont d’appels système et les éventuels accélérateurs natifs constituent également une empreinte native conventionnelle que les défenseurs peuvent identifier par signature ou instrumenter.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="related-pages"></span>Pages associées

Pour l’analyse du packing avec VMProtect 3.x, consultez [le dépaquetage émulé et la réparation des imports](../generic-methodologies-and-resources/basic-forensic-methodology/malware-analysis.md#vmprotect-3x-emulated-unpacking-and-import-repair).

{{#ref}}
../reversing/common-api-used-in-malware.md
{{#endref}}

{{#ref}}
../generic-hacking/reverse-shells/README.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [RISC-Y Business : création d’une machine virtuelle RISC-V pour l’obfuscation de charges utiles](https://secret.club/2023/12/24/riscy-business.html)
- [2] [Fox-IT : Red Teaming à l’ère de l’EDR — évasion grâce à la virtualisation des malwares](https://blog.fox-it.com/2024/09/25/red-teaming-in-the-age-of-edr-evasion-of-endpoint-detection-through-malware-virtualisation/)
- [3] [Praetorian : Centurion — apportez votre propre environnement d’exécution](https://praetorian.com/blog/virtualized-loader-centurion/)
- [4] [Praetorian - À la découverte de WasmForge : compiler Sliver en WebAssembly](https://praetorian.com/blog/wasmforge-sliver-webassembly)

{{#include ../banners/hacktricks-training.md}}
