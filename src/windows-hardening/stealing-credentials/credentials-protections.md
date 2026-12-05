# <span class="translation-source-anchor" id="windows-credentials-protections"></span>Protections des identifiants Windows

{{#include ../../banners/hacktricks-training.md}}

## WDigest

Le protocole [WDigest](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>), introduit avec Windows XP, est conçu pour l’authentification via le protocole HTTP et est **activé par défaut de Windows XP à Windows 8.0 et de Windows Server 2003 à Windows Server 2012**. Ce paramètre par défaut entraîne le **stockage des mots de passe en texte brut dans LSASS** (Local Security Authority Subsystem Service). Un attaquant peut utiliser Mimikatz pour **extraire ces identifiants** en exécutant :<sup>[[8]](#references)</sup>

```bash
sekurlsa::wdigest
```

Pour **activer ou désactiver cette fonctionnalité**, les clés de registre _**UseLogonCredential**_ et _**Negotiate**_ dans _**HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\WDigest**_ doivent être définies sur « 1 ». Si ces clés sont **absentes ou définies sur « 0 »**, WDigest est **désactivé** :

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential
```

## <span class="translation-source-anchor" id="lsa-protection-pp--ppl-protected-processes"></span>Protection LSA (processus protégés PP et PPL)

**Protected Process (PP)** et **Protected Process Light (PPL)** sont des **protections au niveau du noyau Windows** conçues pour empêcher l’accès non autorisé à des processus sensibles comme **LSASS**. Introduit dans **Windows Vista**, le **modèle PP** a été initialement créé pour appliquer les règles de **DRM** et ne permettait de protéger que les binaires signés avec un **certificat multimédia spécial** . Un processus marqué comme **PP** ne peut être accessible que par d’autres processus qui sont **également PP** et possèdent un **niveau de protection égal ou supérieur** ; même dans ce cas, l’accès est **limité à certains droits** , sauf autorisation spécifique.

**PPL**, introduit dans **Windows 8.1**, est une version plus flexible de PP. Il permet une **plus grande variété de cas d’utilisation** (par exemple, LSASS et Defender) en introduisant des **« niveaux de protection »** fondés sur le champ **EKU (Enhanced Key Usage) de la signature numérique** . Le niveau de protection est stocké dans le champ `EPROCESS.Protection`, qui est une structure `PS_PROTECTION` comportant :
- **Type** (`Protected` ou `ProtectedLight`)
- **Signer** (par exemple, `WinTcb`, `Lsa`, `Antimalware`, etc.)

Cette structure tient sur un seul octet et détermine **qui peut accéder à qui** :
- **Les processus ayant une valeur de signataire plus élevée peuvent accéder à ceux qui en ont une plus faible**
- **Les PPL ne peuvent pas accéder aux PP**
- **Les processus non protégés ne peuvent accéder à aucun PPL/PP**
  
### <span class="translation-source-anchor" id="what-you-need-to-know-from-an-offensive-perspective"></span>Ce qu’il faut savoir du point de vue offensif

- Lorsque **LSASS s’exécute en tant que PPL**, les tentatives d’ouverture du processus à l’aide de `OpenProcess(PROCESS_VM_READ | QUERY_INFORMATION)` depuis un contexte administrateur normal **échouent avec `0x5 (Access Denied)`**, même si `SeDebugPrivilege` est activé.
- Vous pouvez **vérifier le niveau de protection de LSASS** à l’aide d’outils comme Process Hacker ou par programmation en lisant la valeur `EPROCESS.Protection`.
- LSASS aura généralement le niveau `PsProtectedSignerLsa-Light` (`0x41`), auquel **seuls les processus signés par un signataire de niveau supérieur** peuvent accéder, comme `WinTcb` (`0x61` ou `0x62`).
- PPL est une **restriction qui s’applique uniquement en mode utilisateur** ; le **code exécuté au niveau du noyau peut la contourner complètement**.
- Le fait que LSASS soit protégé par PPL **n’empêche pas l’extraction d’identifiants si vous pouvez exécuter du code shell dans le noyau** ou **tirer parti d’un processus hautement privilégié disposant des accès appropriés**.
- **Activer ou désactiver PPL** nécessite un redémarrage ou une modification des **paramètres Secure Boot/UEFI**, qui peuvent maintenir le paramètre PPL même après l’annulation des modifications du registre.
  
### <span class="translation-source-anchor" id="create-a-ppl-process-at-launch-documented-api"></span>Créer un processus PPL au lancement (API documentée)

Windows propose une méthode documentée pour demander un niveau Protected Process Light pour un processus enfant lors de sa création, à l’aide de la liste des attributs de démarrage étendue. Cela ne contourne pas les exigences de signature : l’image cible doit être signée pour la classe de signataire demandée.

Flux minimal en C/C++ :

```c
// Request a PPL protection level for the child process at creation time
// Requires Windows 8.1+ and a properly signed image for the selected level
#include <windows.h>

int wmain(int argc, wchar_t **argv) {
    STARTUPINFOEXW si = {0};
    PROCESS_INFORMATION pi = {0};
    si.StartupInfo.cb = sizeof(si);

    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attrSize);
    si.lpAttributeList = (PPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, attrSize);
    if (!si.lpAttributeList) return 1;

    if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attrSize)) return 1;

    DWORD level = PROTECTION_LEVEL_ANTIMALWARE_LIGHT; // or WINDOWS_LIGHT/LSA_LIGHT/WINTCB_LIGHT
    if (!UpdateProcThreadAttribute(
            si.lpAttributeList, 0,
            PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL,
            &level, sizeof(level), NULL, NULL)) {
        return 1;
    }

    DWORD flags = EXTENDED_STARTUPINFO_PRESENT;
    if (!CreateProcessW(L"C\\Windows\\System32\\notepad.exe", NULL, NULL, NULL, FALSE,
                        flags, NULL, NULL, &si.StartupInfo, &pi)) {
        // If the image isn't signed appropriately for the requested level,
        // CreateProcess will fail with ERROR_INVALID_IMAGE_HASH (577).
        return 1;
    }

    // cleanup
    DeleteProcThreadAttributeList(si.lpAttributeList);
    HeapFree(GetProcessHeap(), 0, si.lpAttributeList);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
```

Remarques et contraintes :
- Utilisez `STARTUPINFOEX` avec `InitializeProcThreadAttributeList` et `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL, ...)`, puis transmettez `EXTENDED_STARTUPINFO_PRESENT` à `CreateProcess*`.<sup>[[2]](#references)[[3]](#references)[[4]](#references)</sup>
- Le `DWORD` de protection peut être défini sur des constantes telles que `PROTECTION_LEVEL_WINTCB_LIGHT`, `PROTECTION_LEVEL_WINDOWS`, `PROTECTION_LEVEL_WINDOWS_LIGHT`, `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` ou `PROTECTION_LEVEL_LSA_LIGHT`.
- Le processus enfant ne démarre en tant que PPL que si son image est signée pour cette classe de signataire ; sinon, la création du processus échoue, généralement avec `ERROR_INVALID_IMAGE_HASH (577)` / `STATUS_INVALID_IMAGE_HASH (0xC0000428)`.
- Il ne s’agit pas d’un contournement : c’est une API prise en charge, destinée aux images correctement signées. Elle est utile pour renforcer la sécurité des outils ou valider des configurations protégées par PPL.

Exemple d’interface en ligne de commande avec un chargeur minimal :<sup>[[1]](#references)</sup>
- Signataire antimalware : `CreateProcessAsPPL.exe 3 C:\Tools\agent.exe --svc`
- Signataire LSA-light : `CreateProcessAsPPL.exe 4 C:\Windows\System32\notepad.exe`

**Options pour contourner les protections PPL :**

Si vous souhaitez vider LSASS malgré PPL, vous avez 3 options principales :
1. **Utiliser un pilote de noyau signé (par ex. Mimikatz + mimidrv.sys)** pour **supprimer l’indicateur de protection de LSASS** :

![Sortie du pilote mimidrv de Mimikatz montrant une interaction avec la protection des identifiants](../../images/mimidrv.png)

2. **Apporter votre propre pilote vulnérable (BYOVD)** pour exécuter du code personnalisé dans le noyau et désactiver la protection. Des outils comme **PPLKiller**, **gdrv-loader** ou **kdmapper** rendent cela possible.
3. **Voler un handle existant vers LSASS** depuis un autre processus qui en possède un ouvert (par ex. un processus antivirus), puis le **dupliquer** dans votre processus. C’est le principe de la technique `pypykatz live lsa --method handledup`.
4. **Abuser d’un processus privilégié** qui vous permet de charger du code arbitraire dans son espace d’adressage ou dans celui d’un autre processus privilégié, contournant ainsi les restrictions PPL. Vous pouvez consulter un exemple dans [bypassing-lsa-protection-in-userland](https://blog.scrt.ch/2021/04/22/bypassing-lsa-protection-in-userland/) ou [https://github.com/itm4n/PPLdump](https://github.com/itm4n/PPLdump).

**Vérifier l’état actuel de la protection LSA (PPL/PP) pour LSASS** :

```bash
reg query HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA /v RunAsPPL
```

Lors de l’exécution de **`mimikatz privilege::debug sekurlsa::logonpasswords`**, la commande échouera probablement avec le code d’erreur `0x00000005` à cause de cette protection.

- Pour plus d’informations sur cette vérification, consultez [https://itm4n.github.io/lsass-runasppl/](https://itm4n.github.io/lsass-runasppl/)<sup>[[5]](#references)</sup>


## Credential Guard

**Credential Guard**, une fonctionnalité réservée à **Windows 10 (éditions Entreprise et Éducation)**, renforce la sécurité des informations d’identification de la machine grâce au **mode sécurisé virtuel (VSM)** et à la **sécurité basée sur la virtualisation (VBS)**. Elle exploite les extensions de virtualisation du processeur pour isoler les processus clés dans un espace mémoire protégé, à l’abri du système d’exploitation principal. Cette isolation garantit que même le noyau ne peut pas accéder à la mémoire du VSM, protégeant ainsi efficacement les informations d’identification contre des attaques telles que le **pass-the-hash**. L’**autorité de sécurité locale (LSA)** s’exécute dans cet environnement sécurisé sous la forme d’un trustlet, tandis que le processus **LSASS** du système d’exploitation principal sert uniquement à communiquer avec la LSA du VSM.

Par défaut, **Credential Guard** n’est pas actif et doit être activé manuellement au sein d’une organisation. Cette fonctionnalité est essentielle pour renforcer la sécurité contre des outils comme **Mimikatz**, dont la capacité à extraire des informations d’identification est entravée. Cependant, des vulnérabilités peuvent toujours être exploitées en ajoutant des **fournisseurs de support de sécurité (SSP)** personnalisés afin de capturer les informations d’identification en clair lors des tentatives de connexion.

Pour vérifier si **Credential Guard** est activé, vous pouvez examiner la clé de Registre _**LsaCfgFlags**_ sous _**HKLM\System\CurrentControlSet\Control\LSA**_ . La valeur « **1** » indique une activation avec **verrouillage UEFI**, « **2** » sans verrouillage, et « **0** » indique que la fonctionnalité n’est pas activée. Cette vérification du Registre, bien qu’elle soit un indicateur fiable, ne constitue pas la seule étape nécessaire à l’activation de Credential Guard. Des instructions détaillées et un script PowerShell permettant d’activer cette fonctionnalité sont disponibles en ligne.

```bash
reg query HKLM\System\CurrentControlSet\Control\LSA /v LsaCfgFlags
```

Pour en savoir plus et découvrir comment activer **Credential Guard** dans Windows 10 et comment il s’active automatiquement sur les systèmes compatibles avec **Windows 11 Entreprise et Éducation (version 22H2)**, consultez [la documentation de Microsoft](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage).<sup>[[9]](#references)</sup>

Pour plus de détails sur la mise en œuvre de SSP personnalisés afin de capturer des informations d’identification, consultez [ce guide](../active-directory-methodology/custom-ssp.md).

## <span class="translation-source-anchor" id="rdp-restrictedadmin-mode"></span>Mode RDP RestrictedAdmin

**Windows 8.1 et Windows Server 2012 R2** ont introduit plusieurs nouvelles fonctionnalités de sécurité, notamment le _**mode Restricted Admin pour RDP**_. Ce mode a été conçu pour renforcer la sécurité en atténuant les risques liés aux attaques par [**pass the hash**](https://blog.ahasayen.com/pass-the-hash/).

Traditionnellement, lors d’une connexion à un ordinateur distant via RDP, vos informations d’identification sont stockées sur la machine cible. Cela représente un risque de sécurité important, en particulier lorsque des comptes dotés de privilèges élevés sont utilisés. Toutefois, avec l’introduction du _**mode Restricted Admin**_, ce risque est considérablement réduit.

Lorsqu’une connexion RDP est initiée à l’aide de la commande **mstsc.exe /RestrictedAdmin**, l’authentification auprès de l’ordinateur distant s’effectue sans que vos informations d’identification y soient stockées. Cette approche garantit qu’en cas d’infection par un logiciel malveillant ou si un utilisateur malveillant accède au serveur distant, vos identifiants ne sont pas compromis, car ils ne sont pas stockés sur le serveur.

Il est important de noter qu’en **mode d’administration restreint**, les tentatives d’accès aux ressources réseau depuis la session RDP n’utilisent pas vos identifiants personnels ; c’est plutôt **l’identité de la machine** qui est utilisée.

Cette fonctionnalité constitue une avancée importante dans la sécurisation des connexions Bureau à distance et la protection des informations sensibles contre toute exposition en cas de faille de sécurité.

![Schéma de la mémoire RAM de Windows dans le contexte de l’extraction d’identifiants](../../images/RAM.png)

Pour obtenir plus d’informations, consultez [cette ressource](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/).<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="cached-credentials"></span>Identifiants mis en cache

Windows sécurise les **identifiants de domaine** par l’intermédiaire de **l’autorité de sécurité locale (LSA)**, qui prend en charge les processus d’ouverture de session à l’aide de protocoles de sécurité tels que **Kerberos** et **NTLM**. Windows peut notamment mettre en cache les **dix dernières ouvertures de session sur le domaine** , afin que les utilisateurs puissent toujours accéder à leur ordinateur même si **le contrôleur de domaine est hors ligne** — un avantage pour les utilisateurs d’ordinateurs portables souvent éloignés du réseau de leur entreprise.

Le nombre d’ouvertures de session mises en cache peut être modifié à l’aide d’une **clé de registre ou d’une stratégie de groupe** spécifique. La commande suivante permet d’afficher ou de modifier ce paramètre :

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

L’accès à ces identifiants mis en cache est strictement contrôlé : seul le compte **SYSTEM** dispose des autorisations nécessaires pour les consulter. Les administrateurs qui doivent accéder à ces informations doivent le faire avec les privilèges de l’utilisateur SYSTEM. Les identifiants sont stockés dans : `HKEY_LOCAL_MACHINE\SECURITY\Cache`

**Mimikatz** peut être utilisé pour extraire ces identifiants mis en cache à l’aide de la commande `lsadump::cache`.

Pour plus de détails, la [source](http://juggernaut.wikidot.com/cached-credentials) d’origine fournit des informations complètes.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="protected-users"></span>Utilisateurs protégés

L’appartenance au **groupe Utilisateurs protégés** apporte plusieurs améliorations de sécurité, offrant aux utilisateurs une meilleure protection contre le vol et l’utilisation abusive de leurs identifiants :

- **Délégation des identifiants (CredSSP)** : même si le paramètre de stratégie de groupe **Autoriser la délégation des identifiants par défaut** est activé, les identifiants en texte brut des utilisateurs protégés ne seront pas mis en cache.
- **Windows Digest** : à partir de **Windows 8.1 et Windows Server 2012 R2**, le système ne mettra pas en cache les identifiants en texte brut des utilisateurs protégés, quel que soit l’état de Windows Digest.
- **NTLM** : le système ne mettra en cache ni les identifiants en texte brut des utilisateurs protégés, ni leurs fonctions à sens unique NT (NTOWF).
- **Kerberos** : pour les utilisateurs protégés, l’authentification Kerberos ne génère pas de **clés DES** ni de **clés RC4** et ne met en cache ni les identifiants en texte brut ni les clés à long terme au-delà de l’obtention initiale du ticket d’octroi de tickets (TGT).
- **Ouverture de session hors ligne** : aucun vérificateur mis en cache n’est créé lors de l’ouverture de session ou du déverrouillage pour les utilisateurs protégés ; l’ouverture de session hors ligne n’est donc pas prise en charge pour ces comptes.

Ces protections sont activées dès qu’un utilisateur membre du **groupe Utilisateurs protégés** ouvre une session sur l’appareil. Elles garantissent la mise en place de mesures de sécurité essentielles contre différentes méthodes de compromission des identifiants.

Pour obtenir plus d’informations, consultez la [documentation](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group) officielle.<sup>[[10]](#references)</sup>

**Tableau extrait** [**de la documentation**](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory).<sup>[[11]](#references)</sup>

| Windows Server 2003, version de mise en fabrication | Windows Server 2003 SP1 et versions ultérieures | `Windows Server 2012`<br>`Windows Server 2008 R2`<br>`Windows Server 2008` | Windows Server 2016          |
| ----------------------- | ------------------------ | ----------------------------------------------------------------------------- | ---------------------------- |
| Opérateurs de comptes       | Opérateurs de comptes        | Opérateurs de comptes                                                             | Opérateurs de comptes            |
| Administrateur           | Administrateur            | Administrateur                                                                 | Administrateur                |
| Administrateurs          | Administrateurs           | Administrateurs                                                                | Administrateurs               |
| Opérateurs de sauvegarde        | Opérateurs de sauvegarde         | Opérateurs de sauvegarde                                                              | Opérateurs de sauvegarde             |
| Éditeurs de certificats         |                          |                                                                               |                              |
| Administrateurs du domaine           | Administrateurs du domaine            | Administrateurs du domaine                                                                 | Administrateurs du domaine                |
| Contrôleurs de domaine      | Contrôleurs de domaine       | Contrôleurs de domaine                                                            | Contrôleurs de domaine           |
| Administrateurs de l’entreprise       | Administrateurs de l’entreprise        | Administrateurs de l’entreprise                                                             | Administrateurs de l’entreprise            |
|                         |                          |                                                                               | Administrateurs des clés de l’entreprise        |
|                         |                          |                                                                               | Administrateurs des clés                   |
| Krbtgt                  | Krbtgt                   | Krbtgt                                                                        | Krbtgt                       |
| Opérateurs d’impression         | Opérateurs d’impression          | Opérateurs d’impression                                                               | Opérateurs d’impression              |
|                         |                          | Contrôleurs de domaine en lecture seule                                                  | Contrôleurs de domaine en lecture seule |
| Réplicateur              | Réplicateur               | Réplicateur                                                                    | Réplicateur                   |
| Administrateurs du schéma           | Administrateurs du schéma            | Administrateurs du schéma                                                                 | Administrateurs du schéma                |
| Opérateurs de serveur        | Opérateurs de serveur         | Opérateurs de serveur                                                              | Opérateurs de serveur             |

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [CreateProcessAsPPL – lanceur de processus PPL minimal](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [2] [Structure STARTUPINFOEX (API Win32)](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-startupinfoexw)
- [3] [InitializeProcThreadAttributeList (API Win32)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-initializeprocthreadattributelist)
- [4] [UpdateProcThreadAttribute (API Win32)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [5] [LSASS RunAsPPL – contexte et fonctionnement interne](https://itm4n.github.io/lsass-runasppl/)
- [6] [Mode d’administration restreint pour RDP](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/)
- [7] [Identifiants mis en cache - Wiki AppSec Juggernaut](http://juggernaut.wikidot.com/cached-credentials)
- [8] [Authentification WDigest (Microsoft TechNet)](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>)
- [9] [Gérer Credential Guard de Windows Defender (Microsoft Learn)](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage)
- [10] [Groupe de sécurité Utilisateurs protégés (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- [11] [Annexe C : comptes et groupes protégés dans Active Directory (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

{{#include ../../banners/hacktricks-training.md}}
