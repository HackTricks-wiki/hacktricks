# <span class="translation-source-anchor" id="macos-nvram"></span>NVRAM de macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informations de base

La **NVRAM** (mémoire vive non volatile à accès aléatoire) stocke l’état du micrologiciel et du démarrage initial en dehors du système de fichiers macOS habituel. Son impact sur la sécurité dépend à la fois de la variable et de l’architecture de démarrage :

| Variable | Rôle / pertinence pour la sécurité |
|---|---|
| `boot-args` | Arguments transmis au noyau. Les arguments de débogage ou qui réduisent la sécurité sont filtrés, sauf si la politique de démarrage les autorise. |
| `csr-active-config` | Masque de bits SIP sur les Mac Intel. Sur les Mac à puce Apple, la politique équivalente figure dans la `LocalPolicy` propre à chaque volume et n’est pas directement considérée comme fiable à partir de cette variable. |
| `efi-boot-device` / `efi-boot-device-data` | Cible de démarrage EFI sur Intel. |
| `boot-volume` | État de sélection du volume de démarrage sur les Mac à puce Apple. |
| `SystemAudioVolume`, `prev-lang:kbd` | Exemples de réglages persistants ordinaires. |

La distinction importante se situe entre les **données stockées dans la NVRAM** et une **politique de sécurité acceptée par la chaîne de démarrage**. Sur les Mac à puce Apple, le Secure Enclave signe une `LocalPolicy` propre à chaque groupe de volumes de démarrage ; un nonce conservé dans le composant de stockage sécurisé assure la protection contre les rejeux. Par conséquent, modifier une propriété NVRAM portant un nom similaire ne réécrit pas à elle seule la politique de démarrage acceptée.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="nvram-access-from-user-space"></span>Accès à la NVRAM depuis l’espace utilisateur

### <span class="translation-source-anchor" id="reading-and-baseline-collection"></span>Lecture et collecte de référence

```bash
# List variables (values are separated from names by a tab)
nvram -p

# Read individual variables. Absence is normal on many configurations.
nvram boot-args
nvram csr-active-config

# Export typed values as an XML plist; useful for diffing two acquisitions
nvram -xp > "nvram-$(date +%Y%m%d-%H%M%S).plist"

# The same properties as exposed through the IODeviceTree plane
ioreg -lw0 -p IODeviceTree -n options

# Effective SIP status
csrutil status
```

Ne considérez pas chaque clé inconnue comme malveillante. Le matériel, recoveryOS, les mises à jour, Localiser et les échecs de démarrage créent tous des variables qui varient selon le modèle et la version. Comparez une capture à une référence antérieure du **même Mac**, et considérez les objets binaires inattendus, les changements de sélection de démarrage ou les arguments qui réduisent la sécurité comme des pistes, non comme des preuves de compromission.

### <span class="translation-source-anchor" id="writing-nvram"></span>Écriture dans la NVRAM

L’utilisateur root peut créer ou modifier de nombreuses variables ordinaires, mais les variables protégées dépendent également de l’espace de noms de la variable, de SIP, des règles du noyau propres à chaque variable et d’autorisations Apple restreintes. Par conséquent, le fait que `sudo` fonctionne pour une clé personnalisée sans danger ne prouve **pas** que le processus peut modifier `boot-args`, SIP ou les variables de la région système.

```bash
# Harmless test variable (perform only on a disposable test host)
sudo nvram HTTest='persistence-value'
nvram HTTest
sudo nvram -d HTTest

# Delete one variable
sudo nvram -d variable-name
```

> [!CAUTION]
> Évitez `nvram -c` pendant les tests : cette commande demande la suppression de toutes les variables supprimables et peut modifier le comportement de démarrage/récupération. Certaines variables sont réservées au noyau, protégées par des autorisations, masquées à la lecture ou supprimables uniquement lors d’une réinitialisation de la NVRAM.

## <span class="translation-source-anchor" id="nvram-entitlements-and-cs_nvram_unrestricted"></span>Autorisations NVRAM et `CS_NVRAM_UNRESTRICTED`

Au moment de l’exécution, XNU associe `com.apple.rootless.restricted-nvram-variables.heritable` à l’indicateur de processus **`CS_NVRAM_UNRESTRICTED`** (`0x00008000`). Cela n’équivaut pas à la vérification ordinaire de l’UID effectif 0. Il existe également des autorisations privées plus restreintes pour certaines variables ou opérations.

Examinez les autorisations plutôt que de vous fier à la ligne d’indicateurs générique affichée par `codesign` :

```bash
# Static entitlements embedded in a Mach-O signature
codesign -d --entitlements :- /path/to/binary 2>&1

# Quickly highlight NVRAM-related entitlements
codesign -d --entitlements :- /path/to/binary 2>&1 |
  grep -Ei 'nvram|restricted-nvram'

# The nvram CLI itself normally asks the IOKit service to enforce the caller's
# privilege; possession of /usr/sbin/nvram is not an entitlement bypass.
codesign -d --entitlements :- /usr/sbin/nvram 2>&1
```

Lors de l’audit d’un utilitaire privilégié, retracez **l’identité réelle du client et le chemin de la requête**. Une faille du mandataire confus dans un service habilité peut être plus exploitable que l’appel direct à `nvram`, mais XNU peut tout de même restreindre la variable ou l’opération accessible.

## <span class="translation-source-anchor" id="intel-sip-state-vs-apple-silicon-localpolicy"></span>État du SIP sur Intel et `LocalPolicy` sur Apple Silicon

### <span class="translation-source-anchor" id="intel-csr-active-config"></span>Intel : `csr-active-config`

Sur Intel, `csr-active-config` encode les exceptions `CSR_ALLOW_*`. Les positions de bits les plus pertinentes sont :

```text
0x001  untrusted kexts                 0x002  unrestricted filesystem
0x004  task_for_pid                    0x008  kernel debugger
0x010  Apple-internal behavior         0x020  unrestricted DTrace
0x040  unrestricted NVRAM              0x080  device configuration
0x100  any recovery OS                 0x200  unapproved kexts
0x400  executable-policy override      0x800  unauthenticated root (SSV)
```

Consultez le paramètre effectif avec `csrutil status` ; la sortie brute de `nvram` peut utiliser des octets little-endian encodés en pourcentage. Voir [la SIP de macOS](../macos-security-protections/macos-sip.md) pour comprendre les protections et les conséquences des contournements.

```bash
nvram csr-active-config 2>/dev/null
csrutil status
```

### <span class="translation-source-anchor" id="apple-silicon-inspect-the-accepted-boot-policy"></span>Apple Silicon : inspecter la politique de démarrage acceptée

Sur Apple silicon, `sip0` dans `LocalPolicy`, signée par la Secure Enclave, contient les bits de politique SIP auparavant stockés dans la NVRAM. Les autres champs de politique pertinents sont `sip1` (autoriser l’échec de vérification du hachage racine SSV), `sip2` (ne pas verrouiller la mémoire du noyau avec CTRR) et `sip3` (désactiver la liste d’autorisation `boot-args` d’iBoot). Ces champs ne peuvent être modifiés que depuis One True recoveryOS (1TR) jumelé ; l’activation de `sip3` exige également de passer à la sécurité permissive.<sup>[[4]](#references)</sup>

Lors de l’énumération, utilisez uniquement les opérations d’affichage :

```bash
# Apple silicon: show the selected volume group's LocalPolicy
sudo bputil -d

# Machine-readable display, or display every bootable OS policy
sudo bputil -d -j
sudo bputil -e -j

# Map policy output to APFS volume groups when multiple OSes are installed
diskutil apfs listVolumeGroups
```

> [!WARNING]
> N’utilisez pas les options de `bputil` qui modifient la politique lors d’un audit. Une compromission ordinaire de macOS ne devrait pas pouvoir activer silencieusement les champs ci-dessus : la procédure de rétrogradation exige délibérément un accès physique à 1TR jumelé et l’authentification du propriétaire.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="security-implications"></span>Conséquences en matière de sécurité

### <span class="translation-source-anchor" id="boot-args-as-a-post-compromise-amplifier"></span>`boot-args` comme amplificateur après compromission

Des arguments tels que les options de débogage du noyau, `kcsuffix=development` ou `amfi_get_out_of_my_way=1` peuvent affaiblir les étapes de démarrage ultérieures, mais uniquement si la plateforme les accepte. Sur Apple silicon en mode Sécurité complète ou réduite, iBoot filtre les arguments qui réduisent la sécurité ; les arguments sans restriction nécessitent la rétrogradation de la politique `sip3` décrite ci-dessus. Sur Intel, la restriction de la NVRAM imposée par SIP empêche de même de considérer qu’un shell root permet automatiquement de contrôler `boot-args`.

```bash
# Enumerate, do not assume that a value shown here was accepted by iBoot
nvram boot-args 2>/dev/null

# Confirm what the running kernel reports it received
sysctl kern.bootargs

# Search for common security-reducing/debug strings
{ nvram boot-args 2>/dev/null; sysctl -n kern.bootargs 2>/dev/null; } |
  grep -Ei 'amfi|cs_enforcement|debug|kcsuffix|keepsyms|ktrace|rc\.trampoline'
```

Consultez plutôt [AMFI](../macos-security-protections/macos-amfi-applemobilefileintegrity.md) et [le débogage du noyau](macos-kernel-extensions.md), au lieu de supposer qu’un argument historique se comporte de la même manière dans toutes les versions de macOS.

### <span class="translation-source-anchor" id="nvram-backed-rctrampoline-execution"></span>Exécution de `rc.trampoline` à partir de données de la NVRAM

Des recherches récentes ont documenté un consommateur concret de données de la NVRAM : le binaire de la plateforme Apple `/System/Library/CoreServices/rc.trampoline`. Lorsque launchd détecte l’argument de démarrage `rc.trampoline=1`, cette tâche de démarrage lit la propriété `apple-trusted-trampoline` dans `IODeviceTree:/options`, l’écrit dans un exécutable temporaire, le démarre en état suspendu, vérifie son état de signature de code, le dissocie, puis le reprend. La tâche de démarrage bloque launchd jusqu’à la fin du processus enfant.<sup>[[5]](#references)</sup>

Il s’agit d’un **mécanisme de persistance après rétrogradation, et non d’un contournement de SIP**. La voie démontrée exigeait que SIP soit désactivée pour que la tâche de démarrage s’exécute et que `boot-args` puisse être défini. Les recherches ont également observé une limite de taille de valeur d’environ 390 Ko. Son intérêt est que des octets exécutables peuvent résider en dehors du système de fichiers normal et être matérialisés au démarrage, après qu’un attaquant a déjà obtenu la rétrogradation de sécurité requise.<sup>[[5]](#references)</sup>

Recherchez les deux artefacts requis ainsi que l’événement launchd :

```bash
# Print names only so a large binary value is not dumped to the terminal
nvram -p | cut -f1 | grep -E '^(apple-trusted-trampoline|boot-args)$'
nvram boot-args 2>/dev/null | grep -F 'rc.trampoline='

# The research-observed execution produces an rc.trampoline boot-task event
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"'
```

Les variables NVRAM personnalisées arbitraires ne sont autrement que du **stockage** : elles n’exécutent rien, sauf si le micrologiciel, un composant de démarrage Apple ou un mécanisme de persistance distinct les utilise. Cette distinction évite de présenter à tort un marqueur tel que `nvram attacker-config=...` comme une exécution de code du micrologiciel.

## <span class="translation-source-anchor" id="enumeration-script"></span>Script d’énumération

<details>
<summary>Audit de la NVRAM et de la politique de démarrage des puces Apple</summary>

```bash
#!/bin/bash
set -u

echo '=== NVRAM / boot-policy audit ==='
echo '[*] Architecture:'
uname -m

echo '[*] Effective SIP:'
csrutil status 2>&1

echo '[*] Stored and effective boot arguments:'
nvram boot-args 2>/dev/null || echo 'boot-args: <not set/readable>'
sysctl kern.bootargs 2>/dev/null || true

echo '[*] Intel SIP variable (absence on Apple silicon is expected):'
nvram csr-active-config 2>/dev/null || echo 'csr-active-config: <not set/readable>'

echo '[*] High-signal NVRAM names:'
nvram -p 2>/dev/null | cut -f1 |
  grep -E '^(apple-trusted-trampoline|boot-args|csr-active-config|efi-boot-device(-data)?|boot-volume)$' || true

echo '[*] rc.trampoline log evidence:'
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"' 2>/dev/null | tail -20

if [[ "$(uname -m)" == 'arm64' ]] && command -v bputil >/dev/null; then
  echo '[*] Apple silicon LocalPolicy (read-only display):'
  bputil -d -j 2>&1
fi
```

</details>



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Guide de sécurité des plateformes Apple — Processus de démarrage](https://support.apple.com/guide/security/boot-process-secac71d5623/web)
- [2] [Mises à jour de sécurité Apple — CVE liées à la NVRAM](https://support.apple.com/en-us/HT201222)
- [3] [Duo Labs — Sécurité de l’Apple T2](https://duo.com/labs/research/apple-t2-xpc)
- [4] [Sécurité des plateformes Apple — Contenu d’un fichier LocalPolicy pour un Mac doté d’une puce Apple](https://support.apple.com/guide/security/contents-a-localpolicy-file-mac-apple-silicon-secc745a0845/web)
- [5] [Au-delà des bons vieux LaunchAgents — Persister via la NVRAM avec apple-trusted-trampoline](https://theevilbit.github.io/beyond/beyond_0035/)
{{#include ../../../banners/hacktricks-training.md}}
