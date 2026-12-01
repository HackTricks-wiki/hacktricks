# <span class="translation-source-anchor" id="golden-gmsadmsa-attack-offline-derivation-of-managed-service-account-passwords"></span>Attaque Golden gMSA/dMSA (dérivation hors ligne des mots de passe des comptes de service gérés)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Vue d’ensemble

Les comptes de service gérés Windows sont des principaux de domaine destinés à exécuter des services sans qu’un administrateur ait à gérer un mot de passe de longue durée :

1. **gMSA** (compte de service géré de groupe) peut être utilisé par les ordinateurs autorisés au moyen de `msDS-GroupMSAMembership` / `PrincipalsAllowedToRetrieveManagedPassword`.
2. **dMSA** (compte de service géré délégué) a été introduit dans **Windows Server 2025**. Il lie l’authentification normale aux identités de machines autorisées et peut remplacer un ancien compte de service au moyen d’un processus de migration.

Ne confondez pas **Golden dMSA** avec **BadSuccessor**. Golden dMSA nécessite la compromission du matériel de clé racine KDS et dérive les clés des comptes gérés ; [BadSuccessor](badsuccessor-dmsa-migration-abuse.md) exploite plutôt le contrôle d’un objet dMSA et de ses attributs de migration.

Un contrôleur de domaine (DC) ne stocke pas un mot de passe en clair généré indépendamment pour chaque gMSA. Il dérive le mot de passe du compte à partir d’une **clé racine KDS**, d’une clé du protocole GKDI (Group Key Distribution Protocol) indexée dans le temps et du SID du compte. Les objets de clé racine sont des objets `msKds-ProvRootKey` situés sous `CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,...` ; la valeur sensible est `msKds-RootKeyData`. `msDS-ManagedPasswordId` n’est **pas un GUID** : c’est un identifiant de clé binaire contenant le GUID de la clé racine KDS, les index GKDI `L0`/`L1`/`L2`, ainsi que des métadonnées du domaine et de la forêt. Le DC applique la KDF avec le libellé `GMSA PASSWORD` et le SID binaire comme contexte, puis ne fournit un `MSDS-MANAGEDPASSWORD_BLOB` qu’aux principaux autorisés à récupérer le mot de passe d’un gMSA.<sup>[[2]](#references)</sup>

Le fonctionnement d’un dMSA est normalement différent : son secret est censé rester sur le DC, et le KDC délivre des identifiants à une machine autorisée. Toutefois, les dMSA réutilisent la dérivation sous-jacente des mots de passe KDS/GKDI. Golden dMSA reconstitue directement ce secret et contourne ainsi le processus prévu, lié à la machine, ainsi que Credential Guard sur l’hôte du service.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="golden-gmsa--golden-dmsa-attack"></span>Attaque Golden gMSA / Golden dMSA

Après avoir extrait une clé racine KDS, un attaquant peut dériver les mots de passe des comptes liés à cette clé sans lire `msDS-ManagedPassword`. Cela contourne l’ACL de récupération du mot de passe propre à chaque compte et reste efficace après les rotations ordinaires des mots de passe gérés tant que la clé racine compromise demeure utilisée. Pour les gMSA, le champ lisible `msDS-ManagedPasswordId` fournit normalement l’identifiant de clé exact. Pour les dMSA dont l’accès est restreint par une ACL, Golden dMSA réduit l’identifiant manquant à seulement **1 024 candidats**.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="prerequisites"></span>Prérequis

* L’objet de clé racine KDS concerné, généralement obtenu avec des droits d’administrateur d’entreprise (Enterprise Admin) ou d’administrateur du domaine racine de la forêt (Domain Admin), `SYSTEM` sur un DC accessible en écriture, ou à partir d’une base de données ou d’une sauvegarde exposée d’un DC accessible en écriture.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>
* Le SID du compte cible, le domaine DNS, le nom de la forêt et `sAMAccountName`.<sup>[[1]](#references)[[2]](#references)</sup>
* Pour le calcul direct d’un gMSA, sa valeur `msDS-ManagedPasswordId` encodée en base64 ; pour Golden dMSA, elle peut à la place être devinée.<sup>[[1]](#references)[[2]](#references)</sup>
* Un hôte Windows x64 doté de .NET Framework 4.7.2 pour [`GoldenDMSA`](https://github.com/Semperis/GoldenDMSA).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="phase-1---extract-the-kds-root-key"></span>Phase 1 - Extraire la clé racine KDS

`GoldenDMSA` et [`GoldenGMSA`](https://github.com/Semperis/GoldenGMSA) exportent les champs de l’objet de clé racine sous forme de blob encodé en base64. Sans argument de domaine, les outils interrogent la racine de la forêt et nécessitent les droits d’accès privilégiés appropriés à l’annuaire.<sup>[[1]](#references)[[2]](#references)</sup> Avec l’argument de domaine ou de forêt, `SYSTEM` sur un DC accessible en écriture peut interroger la réplique locale du contexte de nommage Configuration de ce DC.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>

```cmd
:: GoldenDMSA: Enterprise Admin, or SYSTEM on a writable DC with --domain
GoldendMSA.exe kds
GoldendMSA.exe kds -g KDS_ROOT_KEY_GUID
GoldendMSA.exe kds --domain child.example.local

:: GoldenGMSA equivalents
GoldenGMSA.exe kdsinfo
GoldenGMSA.exe kdsinfo --guid KDS_ROOT_KEY_GUID
```

Consignez à la fois le GUID de la clé racine et le blob de clé racine encodé en base64. Une exportation de ruche de registre `SECURITY`/`SYSTEM` ne constitue pas à elle seule la clé racine KDS : les données faisant autorité se trouvent dans la partition Configuration d’AD.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="phase-2---enumerate-gmsa--dmsa-objects"></span>Phase 2 - Énumérer les objets gMSA / dMSA

Pour les gMSA, récupérez `sAMAccountName`, `objectSid` et `msDS-ManagedPasswordId` sous forme binaire. Ce dernier est normalement lisible même lorsque l’appelant n’est pas autorisé à récupérer `msDS-ManagedPassword`.<sup>[[2]](#references)</sup>

```powershell
Get-ADServiceAccount -Filter * -Properties objectSid,msDS-ManagedPasswordId |
    Select-Object sAMAccountName,objectSid,msDS-ManagedPasswordId

GoldenGMSA.exe gmsainfo --domain example.local
```

L’ACL par défaut d’un dMSA peut empêcher l’énumération LDAP par des utilisateurs disposant de faibles privilèges. `GoldenDMSA info` peut soit interroger LDAP, soit énumérer les RIDs candidats et résoudre les SIDs via `LsaLookupSids` sur `\PIPE\lsarpc`, puis distinguer les dMSA des comptes d’ordinateur et des gMSA.<sup>[[1]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe info -d example.local -m ldap
GoldendMSA.exe info -d example.local -m brute -u alice -p PASSWORD -o EXAMPLE -r 5000
```

### <span class="translation-source-anchor" id="phase-3---reconstruct-or-guess-msds-managedpasswordid"></span>Phase 3 - Reconstruire ou deviner `msDS-ManagedPasswordId`

L’identifiant de clé comprend `L0Index`, `L1Index` et `L2Index`, et non un horodatage de création de compte suivi de bits aléatoires. Semperis a constaté que le processus de génération du mot de passe n’utilise pas le candidat `L0Index`, tandis que `L1Index` et `L2Index` sont chacun limités aux valeurs `0..31`. Par conséquent, un attaquant qui connaît le GUID de la clé racine, le domaine, la forêt et le SID peut construire les `32 * 32 = 1,024` identifiants candidats.<sup>[[1]](#references)</sup>

```cmd
:: Write 1,024 base64 ManagedPasswordId candidates to KDS_ROOT_KEY_GUID.txt
GoldendMSA.exe wordlist -s DMSA_SID -d example.local -f example.local -k KDS_ROOT_KEY_GUID

:: Derive and validate candidates; -t caches the successful TGT
GoldendMSA.exe bruteforce -s DMSA_SID -i KDS_ROOT_KEY_GUID -k KDS_ROOT_KEY_BASE64 -d example.local -u svc_dmsa$ -t
```

Les dérivations s’effectuent hors ligne, mais l’identification du candidat actif nécessite généralement des tentatives d’authentification. Cela peut provoquer une rafale d’échecs de préauthentification Kerberos ou de validation NTLM avant que la clé valide soit trouvée. Pour les clés AES Kerberos, le sel du compte géré utilisé par l’outil est `UPPERCASE.DNS.DOMAIN` + `host` + l’UPN du compte en minuscules, sans le suffixe `$` (par exemple, `EXAMPLE.LOCALhostsvc_dmsa.example.local`).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="phase-4---compute-and-use-the-password"></span>Phase 4 - Calculer et utiliser le mot de passe

Si l’identifiant exact est connu, calculez le tampon de mot de passe de 256 octets et convertissez-le en matériel cryptographique NTLM/AES. La valeur en base64 affichée par ces outils est le tampon de mot de passe encodé, **pas** l’attribut LDAP `MSDS-MANAGEDPASSWORD_BLOB` lui-même.<sup>[[2]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe compute -s ACCOUNT_SID -k KDS_ROOT_KEY_BASE64 -d example.local -m MANAGED_PASSWORD_ID_BASE64
GoldendMSA.exe convert -d example.local -u svc_account$ -p BASE64_PASSWORD

GoldenGMSA.exe compute --sid ACCOUNT_SID --kdskey KDS_ROOT_KEY_BASE64 --pwdid MANAGED_PASSWORD_ID_BASE64
```

Le résultat NTLM peut être utilisé là où NTLM est accepté ; la clé AES peut servir aux requêtes overpass-the-hash / TGT lorsque le compte géré n’utilise qu’AES. Cela confère les privilèges, les SPN, la configuration de délégation et l’accès aux ressources du compte de service géré compromis, sans ajouter la machine de l’attaquant à `PrincipalsAllowedToRetrieveManagedPassword`.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="offline-derivation-from-a-dc-database-backup"></span>Dérivation hors ligne à partir d’une sauvegarde de la base de données d’un DC

Pour l’acquisition de la base de données, consultez [l’extraction des identifiants Windows](../stealing-credentials/).

Si vous disposez déjà d’une copie de `ntds.dit` provenant d’un DC **accessible en écriture**, DSInternals `Get-ADDBServiceAccount` lit les objets gMSA/dMSA et les clés racines KDS dans cette copie, puis dérive le hash NT et les clés Kerberos des comptes gérés sans requêtes LDAP ni boucle de validation en ligne des candidats dMSA.<sup>[[6]](#references)[[7]](#references)</sup> Une ruche `SYSTEM` ou une BootKey n’est pas nécessaire, car ces données ne sont pas chiffrées dans la base de données.<sup>[[7]](#references)</sup>

```powershell
Import-Module DSInternals
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit'
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit' -EffectiveTime (Get-Date).AddMonths(1)
```

`-EffectiveTime` sélectionne le cycle de clé à dériver ; même une ancienne sauvegarde peut donc fournir une clé actuelle ou future **si** elle contient le compte et la clé racine KDS encore utilisés.<sup>[[6]](#references)[[7]](#references)</sup> Cette méthode ne fonctionne pas avec une sauvegarde de RODC : `msKds-RootKeyData` fait partie de l’ensemble des attributs filtrés des RODC, et la cmdlet ne prend pas en charge les bases de données des RODC.<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="cross-domain-configuration-partition-abuse"></span>Abus interdomaines de la partition Configuration

Les objets de clé racine KDS se trouvent dans le contexte de nommage Configuration de la forêt.<sup>[[5]](#references)</sup> Leurs données de clé sont répliquées vers les contrôleurs de domaine accessibles en écriture des domaines enfants, mais `msKds-RootKeyData` est filtré des RODC.<sup>[[5]](#references)[[6]](#references)</sup> Par conséquent, `SYSTEM` sur un contrôleur de domaine accessible en écriture d’un domaine enfant peut lire les données KDS de la racine de la forêt depuis la réplique locale, même si les administrateurs du domaine enfant ne peuvent pas lire directement l’objet depuis un contrôleur de domaine de la racine de la forêt.<sup>[[5]](#references)</sup> Si l’attaquant peut également lire le `msDS-ManagedPasswordId` d’un gMSA du domaine parent, GoldenGMSA peut calculer le mot de passe de ce compte parent ; le filtrage des SID n’empêche pas cette attaque cryptographique.<sup>[[5]](#references)</sup>

```cmd
:: Run as SYSTEM on a writable child.example.local DC
GoldenGMSA.exe kdsinfo --forest child.example.local

:: Query target metadata in the parent, then combine both inputs
GoldenGMSA.exe gmsainfo --domain example.local
GoldenGMSA.exe compute --sid PARENT_GMSA_SID --domain example.local --forest child.example.local
```

## <span class="translation-source-anchor" id="detection-containment-and-recovery"></span>Détection, confinement et récupération

* Configurez une SACL sur le conteneur **Master Root Keys**, héritée par les objets `msKds-ProvRootKey`, pour auditer les lectures réussies de `msKds-RootKeyData`. Lorsque l’audit des accès au service d’annuaire est activé, une extraction en ligne génère l’événement de sécurité **4662** ; examinez les comptes à l’origine de ces accès s’il ne s’agit pas de contrôleurs de domaine attendus ou d’opérateurs de niveau 0. Auditez également les modifications apportées à ces SACL et aux ACL des objets de clé racine.<sup>[[1]](#references)[[2]](#references)[[4]](#references)</sup>
* Une attaque du domaine enfant vers le domaine parent lit l’objet KDS depuis la réplique locale du contrôleur de domaine enfant compromis ; le domaine racine de la forêt peut donc ne pas observer cette lecture. Dans le domaine parent, auditez les lectures réussies de `msDS-ManagedPasswordId` (GUID de schéma `0e78295a-c6d3-0a40-b491-d62251ffa0a6`) sur les objets `msDS-GroupManagedServiceAccount` et examinez les lectures effectuées par des entités de sécurité provenant d’un autre domaine.<sup>[[5]](#references)</sup>
* Corrélez les accès aux objets KDS avec les ouvertures de session inhabituelles de comptes gérés et les pics d’échecs Kerberos/NTLM pour les comptes de service dont le nom se termine par `$`. Un calcul hors ligne effectué après un vol antérieur de base de données ou de sauvegarde n’est pas visible pour un contrôleur de domaine en fonctionnement.<sup>[[1]](#references)[[3]](#references)</sup>
* La rotation ordinaire des mots de passe ne suffit pas après l’exposition d’une clé racine. La procédure de récupération actuelle de Microsoft consiste à créer une nouvelle clé racine KDS, à redémarrer KDS sur tous les contrôleurs de domaine concernés et à associer les comptes affectés à cette clé. Si la portée ou la date de l’exposition est inconnue et qu’attendre une rotation sûre est inacceptable, remplacez chaque gMSA qui utilisait la clé compromise ; si la portée est connue, Microsoft documente une procédure de restauration faisant autorité pour imposer une rotation sûre. Vérifiez le GUID de la nouvelle clé dans `msDS-ManagedPasswordId` avant de supprimer l’ancienne.<sup>[[4]](#references)</sup>
* Traitez l’accès aux bases de données et aux sauvegardes des contrôleurs de domaine, la réplication de la partition Configuration et l’administration des clés racines KDS comme des opérations de niveau 0. Réduire `ManagedPasswordIntervalInDays` limite certaines fenêtres de récupération, mais ne révoque pas une clé racine déjà compromise.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tooling"></span>Outils

* [`DSInternals`](https://github.com/MichaelGrafnetter/DSInternals) - dérivation hors ligne des clés de comptes gérés à partir d’une sauvegarde de la base de données d’un contrôleur de domaine accessible en écriture.<sup>[[7]](#references)</sup>
* [`Semperis/GoldenDMSA`](https://github.com/Semperis/GoldenDMSA) - énumération des dMSA/gMSA, génération d’identifiants, validation de 1 024 candidats, calcul des mots de passe et conversion en clés NTLM/AES.<sup>[[3]](#references)</sup>
* [`Semperis/GoldenGMSA`](https://github.com/Semperis/GoldenGMSA/) - énumération des gMSA/KDS et calcul des mots de passe en ligne, hors ligne et entre domaines.<sup>[[2]](#references)</sup>
* [`Rubeus`](https://github.com/GhostPack/Rubeus) et [`Impacket`](https://github.com/fortra/impacket) - utilisation ou validation des clés NTLM/AES dérivées dans le cadre de tests autorisés.



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Golden dMSA - contournement de l’authentification pour les comptes de service gérés délégués](https://www.semperis.com/blog/golden-dmsa-what-is-dmsa-authentication-bypass/)
- [2] [Attaques contre les gMSA dans Active Directory](https://www.semperis.com/blog/golden-gmsa-attack/)
- [3] [Dépôt GitHub Semperis/GoldenDMSA](https://github.com/Semperis/GoldenDMSA)
- [4] [Microsoft - Comment se remettre d’une attaque Golden gMSA](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/recover-from-golden-gmsa-attack)
- [5] [Le filtrage des SID constitue-t-il une frontière de sécurité entre les domaines ? Partie 5 - Attaque Golden gMSA contre une relation d’approbation](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [6] [SpecterOps - Exploiter les fichiers ntds.dit jusqu’à la dernière goutte](https://specterops.io/blog/2025/08/14/juicing-ntds-dit-files-last-drop-dsinternals-powershell-active-directory-offline-attacks/)
- [7] [DSInternals - Documentation de Get-ADDBServiceAccount](https://github.com/MichaelGrafnetter/DSInternals/blob/master/Documentation/PowerShell/Get-ADDBServiceAccount.md)
{{#include ../../banners/hacktricks-training.md}}
