# WinRM

{{#include ../../banners/hacktricks-training.md}}

WinRM est l’un des moyens de **déplacement latéral** les plus pratiques dans les environnements Windows, car il fournit un shell distant via **WS-Man/HTTP(S)** sans avoir recours aux astuces de création de services SMB. Si la cible expose **5985/5986** et que votre principal est autorisé à utiliser l’accès à distance, vous pouvez souvent passer très rapidement de « identifiants valides » à « shell interactif ».

Pour l’**énumération des protocoles/services**, les écouteurs, l’activation de WinRM, `Invoke-Command` et l’utilisation générale du client, consultez :

{{#ref}}
../../network-services-pentesting/5985-5986-pentesting-winrm.md
{{#endref}}

## <span class="translation-source-anchor" id="why-operators-like-winrm"></span>Pourquoi les opérateurs apprécient WinRM

- Utilise **HTTP/HTTPS** plutôt que SMB/RPC ; il fonctionne donc souvent là où l’exécution de type PsExec est bloquée.
- Avec **Kerberos**, il évite d’envoyer des identifiants réutilisables à la cible.
- Fonctionne parfaitement avec les outils **Windows**, **Linux** et **Python** (`winrs`, `evil-winrm`, `pypsrp`, `netexec`).
- La méthode interactive d’accès à distance PowerShell lance **`wsmprovhost.exe`** sur la cible dans le contexte de l’utilisateur authentifié, ce qui diffère, sur le plan opérationnel, de l’exécution fondée sur les services.

## <span class="translation-source-anchor" id="access-model-and-prerequisites"></span>Modèle d’accès et prérequis

En pratique, la réussite d’un déplacement latéral via WinRM dépend de **trois** éléments :

1. La cible dispose d’un **écouteur WinRM** (`5985`/`5986`) et de règles de pare-feu qui autorisent l’accès.
2. Le compte peut s’**authentifier** auprès du point de terminaison.
3. Le compte est autorisé à **ouvrir une session d’accès à distance**.

Moyens courants d’obtenir cet accès :

- **Administrateur local** sur la cible.
- Appartenance au groupe **Utilisateurs de gestion à distance** sur les systèmes récents ou au groupe **WinRMRemoteWMIUsers__** sur les systèmes/composants qui prennent encore ce groupe en charge.
- Droits d’accès à distance explicitement délégués via les descripteurs de sécurité locaux / des modifications des ACL d’accès à distance PowerShell.

Si vous contrôlez déjà une machine avec des droits d’administrateur, n’oubliez pas que vous pouvez également **déléguer l’accès WinRM sans appartenir au groupe des administrateurs** en utilisant les techniques décrites ici :

{{#ref}}
../active-directory-methodology/security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="authentication-gotchas-that-matter-during-lateral-movement"></span>Pièges liés à l’authentification à connaître lors d’un déplacement latéral

- **Kerberos exige un nom d’hôte/FQDN**. Si vous vous connectez par adresse IP, le client bascule généralement vers **NTLM/Negotiate**.
- Dans les cas particuliers de **groupe de travail** ou de relations d’approbation entre domaines, NTLM exige souvent soit **HTTPS** , soit que la cible soit ajoutée à **TrustedHosts** sur le client.
- Avec des **comptes locaux** via Negotiate dans un groupe de travail, les restrictions d’accès distant d’UAC peuvent empêcher l’accès, sauf si le compte Administrateur intégré est utilisé ou si `LocalAccountTokenFilterPolicy=1`.
- L’accès à distance PowerShell utilise par défaut le **`HTTP/<host>` SPN**. Dans les environnements où `HTTP/<host>` est déjà enregistré pour un autre compte de service, Kerberos WinRM peut échouer avec `0x80090322` ; utilisez un SPN qualifié par le port ou passez à **`WSMAN/<host>`** si ce SPN existe.<sup>[[3]](#references)</sup>

Si vous obtenez des identifiants valides lors d’une pulvérisation de mots de passe, les valider via WinRM est souvent le moyen le plus rapide de vérifier s’ils donnent accès à un shell :

{{#ref}}
../active-directory-methodology/password-spraying.md
{{#endref}}

## <span class="translation-source-anchor" id="linux-to-windows-lateral-movement"></span>Mouvement latéral de Linux vers Windows

### <span class="translation-source-anchor" id="netexec--crackmapexec-for-validation-and-one-shot-execution"></span>NetExec / CrackMapExec pour la validation et l’exécution en une seule commande

```bash
# Validate creds and execute a simple command
netexec winrm <HOST_FQDN> -u <USER> -p '<PASSWORD>' -x "whoami /all"

# Pass-the-Hash
netexec winrm <HOST_FQDN> -u <USER> -H <NTHASH> -x "hostname"

# PowerShell command instead of cmd.exe
netexec winrm <HOST_FQDN> -u <USER> -H <NTHASH> -X '$PSVersionTable'
```

### <span class="translation-source-anchor" id="evil-winrm-for-interactive-shells"></span>Evil-WinRM pour les shells interactifs

`evil-winrm` reste l’option interactive la plus pratique depuis Linux, car il prend en charge les **mots de passe**, les **hachages NT**, les **tickets Kerberos**, les **certificats client**, le transfert de fichiers et le chargement en mémoire de PowerShell/.NET.

```bash
# Password
evil-winrm -i <HOST_FQDN> -u <USER> -p '<PASSWORD>'

# Pass-the-Hash
evil-winrm -i <HOST_FQDN> -u <USER> -H <NTHASH>

# Kerberos using an existing ccache/kirbi
export KRB5CCNAME=./user.ccache
evil-winrm -i <HOST_FQDN> -r <REALM.LOCAL>
```

### <span class="translation-source-anchor" id="kerberos-spn-edge-case-http-vs-wsman"></span>Cas particulier des SPN Kerberos : `HTTP` ou `WSMAN`

Lorsque le SPN **`HTTP/<host>`** par défaut provoque des échecs Kerberos, essayez plutôt de demander ou d’utiliser un ticket **`WSMAN/<host>`** . Ce cas se présente dans des environnements d’entreprise renforcés ou atypiques où `HTTP/<host>` est déjà associé à un autre compte de service.<sup>[[3]](#references)</sup>

```bash
# Example: use a WSMAN ticket instead of the default HTTP SPN
export KRB5CCNAME=administrator@WSMAN_srv01.domain.local@DOMAIN.LOCAL.ccache
evil-winrm -i srv01.domain.local -r DOMAIN.LOCAL --spn WSMAN
```

Cette méthode est également utile après un abus de **RBCD / S4U** lorsque vous avez précisément falsifié ou demandé un ticket de service **WSMAN** , plutôt qu’un ticket `HTTP` générique.

### <span class="translation-source-anchor" id="certificate-based-authentication"></span>Authentification par certificat

WinRM prend également en charge **l’authentification par certificat client**, mais le certificat doit être associé à un **compte local** sur la cible. Du point de vue offensif, c’est important lorsque :

- vous avez volé ou exporté un certificat client valide et sa clé privée, déjà associés à WinRM ;
- vous avez abusé de **AD CS / Pass-the-Certificate** pour obtenir un certificat au nom d’un principal, puis vous orienter vers une autre méthode d’authentification ;
- vous intervenez dans des environnements qui évitent délibérément l’accès distant par mot de passe.

```bash
evil-winrm -i <HOST_FQDN> -S -c user.crt -k user.key
```

L’authentification WinRM par certificat client est beaucoup moins courante que l’authentification par mot de passe, hachage ou Kerberos, mais, lorsqu’elle est disponible, elle peut offrir une voie de **mouvement latéral sans mot de passe** qui reste opérationnelle après la rotation des mots de passe.

### <span class="translation-source-anchor" id="python--automation-with-pypsrp"></span>Python et automatisation avec `pypsrp`

Si vous avez besoin d’automatisation plutôt que d’un shell d’opérateur, `pypsrp` vous permet d’utiliser WinRM/PSRP depuis Python et prend en charge **NTLM**, **l’authentification par certificat**, **Kerberos** et **CredSSP** .<sup>[[2]](#references)</sup>

```python
from pypsrp.client import Client

client = Client(
    "srv01.domain.local",
    username="DOMAIN\\user",
    password="Password123!",
    ssl=False,
)
stdout, stderr, rc = client.execute_cmd("whoami /all")
print(stdout, stderr, rc)
```


Si vous avez besoin d’un contrôle plus précis qu’avec le wrapper de haut niveau `Client`, les API de plus bas niveau `WSMan` et `RunspacePool` sont utiles pour résoudre deux problèmes fréquents des opérateurs :

- forcer **`WSMAN`** comme service/SPN Kerberos au lieu de l’attente par défaut `HTTP` utilisée par de nombreux clients PowerShell ;
- se connecter à un **point de terminaison PSRP non standard** , par exemple une configuration de session **JEA** ou personnalisée, plutôt qu’à `Microsoft.PowerShell`.

```python
from pypsrp.wsman import WSMan
from pypsrp.powershell import PowerShell, RunspacePool

wsman = WSMan(
    "srv01.domain.local",
    auth="kerberos",
    ssl=False,
    negotiate_service="WSMAN",
)

with wsman, RunspacePool(wsman, configuration_name="MyJEAEndpoint") as pool, PowerShell(pool) as ps:
    ps.add_script("whoami; Get-Command")
    output = ps.invoke()
    print(output)
```

### <span class="translation-source-anchor" id="custom-psrp-endpoints-and-jea-matter-during-lateral-movement"></span>Les points de terminaison PSRP personnalisés et JEA comptent lors des mouvements latéraux

Une authentification WinRM réussie ne signifie **pas** toujours que vous accédez au point de terminaison `Microsoft.PowerShell` par défaut, sans restriction. Les environnements matures peuvent exposer des **configurations de session personnalisées** ou des points de terminaison **JEA** , avec leurs propres ACL et comportements d’exécution sous un autre compte.<sup>[[1]](#references)</sup>

Si vous avez déjà obtenu l’exécution de code sur un hôte Windows et souhaitez connaître les interfaces de communication à distance disponibles, énumérez les points de terminaison enregistrés :

```powershell
Get-PSSessionConfiguration | Select-Object Name, Permission
```

Lorsqu’un point de terminaison utile existe, ciblez-le explicitement au lieu d’utiliser le shell par défaut :

```powershell
Enter-PSSession -ComputerName srv01.domain.local -ConfigurationName MyJEAEndpoint
```

Conséquences pratiques du point de vue offensif :

- Un point de terminaison **restreint** peut néanmoins suffire pour un déplacement latéral s’il expose juste les bonnes applets de commande/fonctions pour le contrôle des services, l’accès aux fichiers, la création de processus ou l’exécution de commandes .NET/arbitraires externes.
- Un rôle **JEA mal configuré** est particulièrement intéressant lorsqu’il expose des commandes dangereuses telles que `Start-Process`, des caractères génériques trop larges, des fournisseurs accessibles en écriture ou des fonctions proxy personnalisées qui permettent de contourner les restrictions prévues.
- Les points de terminaison reposant sur des **comptes virtuels RunAs** ou des **gMSA** modifient le contexte de sécurité effectif des commandes que vous exécutez. En particulier, un point de terminaison reposant sur un gMSA peut fournir une **identité réseau au deuxième saut** , même lorsqu’une session WinRM normale se heurterait au problème classique de délégation.

Pour un point de terminaison restreint personnalisé, examinez séparément les autorisations effectives sur les commandes et les scripts : une courte liste `Get-Command` ne prouve pas à elle seule qu’un fichier `.ps1` existant ne peut pas être exécuté. Les [capacités de rôle JEA](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/role-capabilities) contrôlent explicitement les chemins de script pouvant être invoqués ; d’autres points de terminaison personnalisés peuvent appliquer des règles de session différentes. Si un script autorisé utilise un `SecureString` enregistré pour créer des identifiants destinés à un autre hôte, un blob créé sans clé explicite utilise [Windows DPAPI](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring) et nécessite généralement le contexte de l’utilisateur et de l’ordinateur ayant assuré sa protection pour être déchiffré. Vérifiez la liste de contrôle d’accès du script, les modalités d’invocation autorisées, l’identité d’exécution et les droits sur les identifiants en aval avant de considérer une source modifiable ou un blob copié comme un vecteur d’élévation de privilèges entre hôtes. N’affichez pas la valeur protégée pendant l’énumération passive.

Pour une fonction personnalisée JEA qui accepte un chemin de fichier, examinez conjointement la liste de contrôle d’accès du point de terminaison enregistré, la capacité de rôle associée et l’identité d’exécution effective. Un appelant peut être soumis à `NoLanguage` alors que le corps de la fonction s’exécute dans le mode de langage par défaut du système ; un compte virtuel peut également disposer de droits d’administrateur local. Si la fonction vérifie qu’un répertoire est autorisé à l’aide d’un préfixe de chaîne brut, puis lit le chemin fourni, les composants `..` peuvent conduire hors de ce répertoire. La limite correspond au chemin résolu sous l’identité de la fonction, et non au mode de langage de l’appelant ni au préfixe apparent. Confirmez quelle fonction est accessible et comment elle valide le chemin final avant de considérer la lecture d’un fichier `.psrc` ou `.pssc` comme une vulnérabilité de lecture de fichier privilégiée. Consultez les recommandations de Microsoft sur les [capacités de rôle JEA](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/role-capabilities) et les [considérations de sécurité](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/security-considerations).

## <span class="translation-source-anchor" id="windows-native-winrm-lateral-movement"></span>Déplacement latéral avec WinRM natif sous Windows

### `winrs.exe`

`winrs.exe` est intégré et utile lorsque vous souhaitez une **exécution de commandes WinRM native** sans ouvrir de session interactive d’administration à distance PowerShell :

```cmd
winrs -r:srv01.domain.local cmd /c whoami
winrs -r:https://srv01.domain.local:5986 -u:DOMAIN\\user -p:Password123! hostname
```

Deux indicateurs sont faciles à oublier et importants en pratique :

- `/noprofile` est souvent nécessaire lorsque le principal distant **n’est pas** administrateur local.
- `/allowdelegate` permet à l’interpréteur de commandes distant d’utiliser vos identifiants auprès d’un **troisième hôte** (par exemple, lorsque la commande doit accéder à `\\fileserver\share`).

```cmd
winrs -r:srv01.domain.local /noprofile cmd /c set
winrs -r:srv01.domain.local /allowdelegate cmd /c dir \\fileserver.domain.local\share
```

Sur le plan opérationnel, `winrs.exe` entraîne souvent une chaîne de processus distante similaire à :

```text
svchost.exe (DcomLaunch) -> winrshost.exe -> cmd.exe /c <command>
```

Il est utile de s’en souvenir, car cela diffère de l’exécution basée sur les services et des sessions PSRP interactives.

### <span class="translation-source-anchor" id="winrmcmd--ws-man-com-instead-of-powershell-remoting"></span>`winrm.cmd` / COM WS-Man au lieu de l’administration à distance PowerShell

Vous pouvez également exécuter des commandes via le **transport WinRM** , sans utiliser `Enter-PSSession`, en invoquant des classes WMI via WS-Man. Le transport reste ainsi WinRM, tandis que le mécanisme d’exécution à distance devient **WMI `Win32_Process.Create`** :

```cmd
winrm invoke Create wmicimv2/Win32_Process @{CommandLine="cmd.exe /c whoami > C:\\Windows\\Temp\\who.txt"} -r:srv01.domain.local
```

Cette approche est utile lorsque :

- La journalisation PowerShell fait l’objet d’une surveillance étroite.
- Vous voulez utiliser le **transport WinRM** , mais pas un flux de travail classique de remoting PowerShell.
- Vous développez ou utilisez des outils personnalisés autour de l’objet COM **`WSMan.Automation`** .

## <span class="translation-source-anchor" id="ntlm-relay-to-winrm-ws-man"></span>Relais NTLM vers WinRM (WS-Man)

Lorsque la signature bloque le relais SMB et que le relais LDAP est limité, **WS-Man/WinRM** peut rester une cible de relais intéressante. Les versions récentes de `ntlmrelayx.py` incluent des **serveurs de relais WinRM** et permettent de relayer vers des cibles **`wsman://`** ou **`winrms://`** .

```bash
# Relay to HTTP WinRM
ntlmrelayx.py -t wsman://srv01.domain.local --no-smb-server -smb2support

# Relay to HTTPS WinRM
ntlmrelayx.py -t winrms://srv01.domain.local --no-smb-server -smb2support
```

Deux remarques pratiques :

- Le relais est surtout utile lorsque la cible accepte **NTLM** et que le principal relayé est autorisé à utiliser WinRM.
- Le code récent d’Impacket gère spécifiquement les requêtes **`WSMANIDENTIFY: unauthenticated`** , afin que les sondes de type `Test-WSMan` ne perturbent pas le flux du relais.

Pour les contraintes liées aux sauts multiples après l’établissement d’une première session WinRM, consultez :

{{#ref}}
../active-directory-methodology/kerberos-double-hop-problem.md
{{#endref}}

## <span class="translation-source-anchor" id="opsec-and-detection-notes"></span>Remarques sur l’OPSEC et la détection

- Le **remoting PowerShell interactif** crée généralement **`wsmprovhost.exe`** sur la cible.
- **`winrs.exe`** crée généralement **`winrshost.exe`** , puis le processus enfant demandé.
- Les points de terminaison **JEA** personnalisés peuvent exécuter des actions sous des comptes virtuels **`WinRM_VA_*`** ou sous un compte **gMSA** configuré, ce qui modifie à la fois la télémétrie et le comportement du second saut par rapport à un shell exécuté dans le contexte d’un utilisateur normal.<sup>[[1]](#references)</sup>
- Si vous utilisez PSRP plutôt que `cmd.exe` en mode brut, attendez-vous à des événements de télémétrie de **connexion réseau** , des événements du service WinRM et à la journalisation opérationnelle/script-block de PowerShell.
- Si vous n’avez besoin que d’exécuter une seule commande, `winrs.exe` ou une exécution WinRM ponctuelle peut être plus discrète qu’une longue session de remoting interactive.
- Si Kerberos est disponible, privilégiez **FQDN + Kerberos** plutôt que IP + NTLM, afin de réduire les problèmes de confiance ainsi que les modifications peu pratiques de `TrustedHosts` côté client.

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Microsoft : considérations de sécurité pour JEA](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/security-considerations?view=powershell-7.6)
- [2] [Fichier README de pypsrp](https://github.com/jborean93/pypsrp)
- [3] [Microsoft : erreur `0x80090322` lors de la connexion de PowerShell à un serveur distant via WinRM](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/error-0x80090322-when-connecting-powershell-to-remote-server-via-winrm)


{{#include ../../banners/hacktricks-training.md}}
