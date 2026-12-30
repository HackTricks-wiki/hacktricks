# <span class="translation-source-anchor" id="windows-kernel-debugging-with-kernelflirt"></span>Débogage du noyau Windows avec KernelFlirt

{{#include ../../banners/hacktricks-training.md}}

KernelFlirt est un débogueur Windows x64 destiné aux laboratoires de rétro-ingénierie contrôlés. Une interface WPF côté hôte ou `KfConsole.exe` envoie des commandes à `KfRelay.exe` dans une VM Windows signée pour les tests. Le relais les convertit en requêtes `DeviceIoControl` adressées à `KernelFlirt.sys`, qui fournit des opérations sur la mémoire, les registres, les points d’arrêt, le contrôle de l’exécution et les modules du noyau. Le pilote modifie également le chemin de débogage du noyau au moyen d’un hook inline `KdpStub`/`KdTrap` ; utilisez-le donc uniquement dans une VM jetable.<sup>[[1]](#references)</sup>

```text
Host UI / KfConsole
        |
        | TCP 31337 (CMD + debug-event channels)
        v
KfRelay.exe -- DeviceIoControl/IOCTL --> KernelFlirt.sys
        ^
        |
KfLoader.exe -- SCM load/unload/status
```

Le relais constitue une frontière de débogage privilégiée, et non un service distant ordinaire. Gardez TCP `31337` sur un réseau isolé réservé à l’hôte et n’exposez jamais le pilote signé pour les tests ni le relais à un réseau non fiable.<sup>[[1]](#references)</sup>

Choisissez une tâche de recherche sur les pilotes dans l’[index de recherche sur le noyau Windows](../../binary-exploitation/windows-kernel-exploitation/README.md). Techniques d’exploitation Windows associées :

{{#ref}}
../../binary-exploitation/windows-exploiting-basic-guide-oscp-lvl.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="lab-setup-and-first-stop"></span>Configuration du labo et premier arrêt

La compilation nécessite Windows 10/11 x64, Visual Studio 2022 avec C++, WDK 10.0.26100.0 ou une version ultérieure, et .NET 9. Chargez le pilote et le relais dans la VM, puis connectez-vous depuis l’hôte. L’interface peut ouvrir un fichier EXE ou SYS distant, et la vue **Modules du noyau** permet de placer des points d’arrêt dans les pilotes déjà chargés.<sup>[[1]](#references)</sup>

```bat
:: VM
KfLoader.exe load
KfLoader.exe status
KfRelay.exe

:: Host
KernelFlirt.exe
:: Connect -> <VM-IP>
```

Utilisez `KfLoader.exe unload` une fois le labo terminé. La console prend en charge un REPL non connecté, l’accès direct à un périphérique local et l’accès au relais ; seul le mode relais implémente le flux de travail déterministe `open` décrit ci-dessous.<sup>[[2]](#references)</sup>

```bat
KfConsole.exe
KfConsole.exe local
KfConsole.exe 10.100.102.6
KfConsole.exe 10.100.102.6:31337
```

Un flux de travail minimal dans la console est le suivant :<sup>[[2]](#references)</sup>

```text
connect 10.100.102.6:31337
open C:\Temp\target.exe
bp ntdll!NtCreateFile if rcx != 0
g
u rip 8
dq rsp 8
r
detach
```

Les adresses sont des expressions. Les nombres sans préfixe sont en hexadécimal, et les expressions peuvent utiliser des registres, des opérations arithmétiques, des déréférencements tels que `[rsp]` et des symboles tels que `ntdll!NtCreateFile`. Les points d’arrêt symboliques ne doivent être ajoutés qu’après que `open` ou `attach` a énuméré les modules et chargé leurs fichiers PDB.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="deterministic-entry-point-trapping-with-eb-fe"></span>Interception déterministe du point d’entrée avec `EB FE`

La commande `open` côté relais crée le processus cible en état suspendu, enregistre les premiers octets de son point d’entrée, écrit `EB FE`, reprend le thread d’entrée et effectue des vérifications répétées jusqu’à ce que son pointeur d’instruction atteigne cette adresse. `EB FE` est un saut court de deux octets vers lui-même, ce qui intercepte l’exécution sans dépendre de la réception d’une exception de débogage en mode utilisateur. Le relais restaure ensuite les octets d’origine et laisse le processus cible arrêté à son point d’entrée.<sup>[[2]](#references)</sup>

Cette méthode est également utile lorsqu’il faut observer un chemin de chargement précoce avant la fin de la configuration normale du débogueur.<sup>[[2]](#references)</sup>

1. Créez le processus en état suspendu et résolvez son point d’entrée réel après le mappage de l’image.
2. Enregistrez les octets d’origine du point d’entrée et remplacez-les par la boucle sur elle-même de deux octets.
3. Reprenez le thread d’entrée et surveillez son pointeur d’instruction jusqu’à ce qu’il atteigne l’adresse modifiée.
4. Suspendez le processus cible et restaurez exactement les octets d’origine avant de poursuivre l’analyse.

Cette technique est délibérément intrusive. Si le débogueur ou le relais se ferme avant la restauration, le processus cible peut rester bloqué dans une boucle. Le mode local de KernelFlirt ne permet pas de modifier le point d’entrée côté relais ; démarrez le processus manuellement et utilisez `attach <pid>` à la place.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="choose-the-breakpoint-primitive"></span>Choisir la primitive de point d’arrêt

KernelFlirt propose plusieurs mécanismes de point d’arrêt aux effets secondaires différents. Les commandes suivantes permettent à un analyste de changer de primitive lorsque du code compressé se réécrit, que les pages exécutables sont en lecture seule ou que les octets des points d’arrêt logiciels font l’objet d’une vérification d’intégrité.<sup>[[1]](#references)[[2]](#references)</sup>

| Primitive | Commande | Mécanisme et utilisation |
| --- | --- | --- |
| Logiciel | `bp <expr>` | `INT3` adossé à MDL ; peut instrumenter les pages RX `.text` |
| Logiciel conditionnel | `bp <expr> if <condition>` | Évalue la condition à chaque déclenchement et reprend silencieusement si elle est fausse |
| Exécution matérielle | `ba e1 <expr>` | Utilise l’un des registres DR0 à DR3 sans modifier les octets du code |
| Données matérielles | `ba w4 <expr>` / `ba r8 <expr>` | Surveille les écritures ou les lectures/écritures de 1, 2, 4 ou 8 octets |
| Page de garde | `bm <expr> [size]` | Utilise `PAGE_GUARD` pour un point d’arrêt sur une plage mémoire |
| Temporaire | `g <expr>`, `p` ou `o` | Point d’arrêt auxiliaire pour exécuter jusqu’à une adresse, passer par-dessus une fonction ou en sortir |

Utilisez `bl` pour distinguer les entrées logicielles, matérielles, mémoire et temporaires, et `bc <address|handle|all>` pour les supprimer. Les emplacements matériels sont rares et s’appliquent via l’état des registres de débogage, tandis que les pages de garde couvrent une plage plus large, mais se déclenchent lors d’accès sans rapport à la même page.

## <span class="translation-source-anchor" id="native-x64-versus-wow64-stepping"></span>Pas à pas natif x64 et WoW64

Le pas à pas natif x64 active le drapeau de piège du processeur via `IOCTL_KF_SINGLE_STEP`. Step Over décode l’instruction courante et place des points d’arrêt temporaires aux adresses suivantes possibles. Step Out lit l’adresse de retour au sommet de la pile courante. Au prologue d’une fonction, cette hypothèse sur la pile peut être erronée ; privilégiez donc un point d’arrêt interne connu.<sup>[[2]](#references)</sup>

Le hook `KdTrap` n’intercepte pas les exceptions 32 bits de la même manière. Pour les cibles WoW64, le débogueur décode l’instruction avec Iced, écrit `EB FE` à l’`EIP` suivante calculée et interroge les pointeurs d’instruction des threads. Par conséquent, `g <address>` n’est pas disponible pour WoW64, et un `g` simple bloque la console jusqu’à ce qu’un point d’arrêt soit atteint. Définissez d’abord un point d’arrêt accessible et évitez une exécution indéfinie, car `Ctrl+C` met fin à la console au lieu d’annuler l’interrogation.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="memory-register-and-symbol-assisted-analysis"></span>Analyse assistée par la mémoire, les registres et les symboles

La console peut combiner un arrêt symbolique avec l’inspection de la mémoire et l’application contrôlée d’un correctif. Les appels de recherche acceptent les jokers d’octets, l’ASCII ou l’UTF-16 et sont limités à 4 Mo et à 256 correspondances signalées au maximum. Les commandes d’allocation et de protection correspondent aux IOCTL d’allocation, de libération et de protection du pilote.<sup>[[2]](#references)</sup>

```text
s 7ff700000000 100000 48 8b ?? c3
s 7ff700000000 100000 "MZ"
d rip 40
r rax
r rip=module!Function+5
e rip 90 90
.alloc 1000 rwx
.protect <addr> 1000 rx
.free <addr>
```

Le chargement des PDB lit le répertoire de débogage PE de chaque module distant, extrait son identifiant RSDS, recherche la PDB correspondante via DbgHelp/SymSrv et vérifie qu’elle a bien été chargée en tant que PDB. Placez les PDB privées à côté de la cible sur la machine relais ou ajoutez leur répertoire à `_NT_SYMBOL_PATH` sur l’hôte.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="kernel-backed-anti-debug-state-changes"></span>Modifications de l’état anti-débogage prises en charge par le noyau

L’accès au noyau permet au débogueur de supprimer des indicateurs qu’un débogueur en mode utilisateur ne peut pas masquer de manière fiable. Appliquez une modification à la fois, vérifiez le contrôle de la cible et rétablissez le hook correspondant avant de terminer la session.<sup>[[2]](#references)</sup>

```text
!peb
ad clr_debug_port
ad clr_thread_hide
ad ntqsi on
ad spoof on
stats
ad spoof off
ad ntqsi off
```

- `clr_debug_port` efface `EPROCESS.DebugPort`.
- `clr_thread_hide` supprime `HideFromDebugger` des threads de la cible.
- `ntqsi on` usurpe la classe `0x23` (`SystemKernelDebuggerInformation`) de `NtQuerySystemInformation`.
- `spoof on` fait en sorte que les lectures en mode utilisateur de `KUSER_SHARED_DATA.KdDebuggerEnabled` renvoient false, tout en conservant l’état du noyau nécessaire au mécanisme de piège.
- `stats` vérifie les compteurs de hook ainsi que l’état enregistré de `KiDebugRoutine`, `KdpStub` et `KdTrap`.

Ces opérations modifient l’état du processus et du noyau. Un plantage, un hook inline obsolète, un décalage de structure incorrect ou une restauration de correctif inachevée peut déstabiliser la machine virtuelle ; c’est pourquoi les instantanés et un environnement isolé avec signature de test sont indispensables.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Dépôt KernelFlirt et documentation principale](https://github.com/AkaTorich/KernelFlirt)
- [2] [Référence de la console KernelFlirt](https://github.com/AkaTorich/KernelFlirt/blob/main/docs/cli.md)

{{#include ../../banners/hacktricks-training.md}}
