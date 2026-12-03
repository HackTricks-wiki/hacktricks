# <span class="translation-source-anchor" id="bloodhound--other-active-directory-enumeration-tools"></span>BloodHound et autres outils d’énumération d’Active Directory

{{#include ../../banners/hacktricks-training.md}}

{{#ref}}
adws-enumeration.md
{{#endref}}

> REMARQUE : cette page regroupe certains des utilitaires les plus utiles pour **énumérer** et **visualiser** les relations dans Active Directory. Pour la collecte via le canal discret **Active Directory Web Services (ADWS)** , consultez la référence ci-dessus.

---

## AD Explorer

[AD Explorer](https://docs.microsoft.com/en-us/sysinternals/downloads/adexplorer) (Sysinternals) est un **outil avancé de visualisation et de modification d’AD** qui permet :

* de parcourir l’arborescence de l’annuaire à l’aide d’une interface graphique
* de modifier les attributs des objets et les descripteurs de sécurité
* de créer des instantanés et de les comparer pour une analyse hors ligne

### <span class="translation-source-anchor" id="quick-usage"></span>Utilisation rapide

1. Lancez l’outil et connectez-vous à `dc01.corp.local` avec n’importe quels identifiants de domaine.
2. Créez un instantané hors ligne via `File ➜ Create Snapshot`.
3. Comparez deux instantanés avec `File ➜ Compare` pour repérer les changements d’autorisations.

---

## ADRecon

[ADRecon](https://github.com/adrecon/ADRecon) extrait un grand nombre d’artefacts d’un domaine (ACL, GPO, relations d’approbation, modèles d’autorité de certification…) et produit un **rapport Excel**.

```powershell
# On a Windows host in the domain
PS C:\> .\ADRecon.ps1 -OutputDir C:\Temp\ADRecon
```

---

## <span class="translation-source-anchor" id="bloodhound-graph-visualisation"></span>BloodHound (visualisation graphique)

[BloodHound](https://github.com/SpecterOps/BloodHound) s’appuie sur la théorie des graphes pour révéler les relations de privilèges cachées dans AD sur site, Entra ID, ainsi que dans toute donnée supplémentaire relative à la surface d’attaque que vous ingérez via OpenGraph.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="deployment-docker-ce"></span>Déploiement (Docker CE)

```bash
curl -L https://ghst.ly/getbhce | docker compose -f - up
# Web UI ➜ http://localhost:8080  (user: admin / password from logs)
```

### <span class="translation-source-anchor" id="collectors"></span>Collecteurs

* `SharpHound.exe` / `Invoke-BloodHound` – variante native ou PowerShell
* `RustHound-CE` – collecteur CE multiplateforme pour Linux, macOS et Windows
* `NetExec --bloodhound` – collecte rapide pilotée par LDAP depuis Linux
* `AzureHound` – énumération d’Entra ID
* **SoaPy + BOFHound** – collecte via ADWS (voir le lien en haut de page)

> BloodHound CE `v8+` a modifié le format de sortie des collecteurs avec l’arrivée d’OpenGraph. Après une mise à niveau depuis BloodHound classique ou une ancienne installation CE, relancez la découverte avec les collecteurs actuels avant d’importer les données.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="common-sharphound-modes"></span>Modes SharpHound courants

```powershell
SharpHound.exe --CollectionMethods All               # Full sweep (noisy)
SharpHound.exe --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
SharpHound.exe --Stealth --LDAP                      # Low noise LDAP only
SharpHound.exe --CollectionMethods Session --Loop --Loopduration 03:09:41
```

Les collecteurs génèrent du JSON qui est ingéré via l’interface graphique de BloodHound.

#### <span class="translation-source-anchor" id="sharphound-from-a-non-domain-joined-windows-host"></span>SharpHound depuis un hôte Windows non joint au domaine

Si votre machine virtuelle d’opérateur n’est pas jointe au domaine cible, configurez le DNS pour qu’il pointe vers un contrôleur de domaine, démarrez un shell **réseau uniquement** , vérifiez que vous pouvez voir `SYSVOL`/`NETLOGON` sur un contrôleur de domaine, puis lancez la collecte sur le domaine distant :

```cmd
runas /netonly /user:CORP\svc_bh cmd.exe
net view \\dc01.corp.local
SharpHound.exe -d corp.local --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
```

Cette méthode est utile pour les machines de rebond temporaires ou les postes de travail des opérateurs qui ne doivent pas être joints au domaine.

#### <span class="translation-source-anchor" id="cross-platform-collection-from-linuxmacos"></span>Collecte multiplateforme depuis Linux/macOS

```bash
# CE-compatible ZIP from Linux/macOS/Windows
rusthound-ce -d corp.local -u svc.collector@corp.local -p 'Passw0rd!' -z

# Quick LDAP-driven BloodHound dump from Linux
nxc ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --bloodhound --collection All
```

`RustHound-CE` est un bon choix par défaut lorsque vous souhaitez obtenir une sortie compatible avec CE depuis un hôte autre que Windows.<sup>[[2]](#references)</sup> `NetExec` est pratique si vous l’utilisez déjà pour valider LDAP ou effectuer du password spraying et que vous souhaitez importer rapidement un graphe. Pour les jeux de données non-AD, BloodHound OpenGraph peut être étendu avec des collecteurs tels que [ShareHound](../../network-services-pentesting/pentesting-smb/README.md).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="adpathfinder-opengraph-path-prioritisation"></span>ADPathFinder (priorisation des chemins OpenGraph)

[ADPathFinder](https://github.com/NetSPI/AD-PathFinder) s’appuie sur BloodHound CE/OpenGraph lorsque le graphe est trop volumineux pour permettre une exploration manuelle. Au lieu de seulement se demander si un principal peut atteindre une cible, l’outil calcule les chemins les plus courts entre de nombreux utilisateurs et ordinateurs peu privilégiés et des objets à forte valeur, regroupe les chemins qui réutilisent les mêmes arêtes, et met en évidence le point de blocage commun à corriger en priorité.<sup>[[4]](#references)</sup>

```bash
adpathfinder --setup-bloodhound-api
adpathfinder -i SharpHound.zip --ad
adpathfinder -i SharpHound.zip MSSQLHound.zip ConfigManBearPig.zip --ad --pwd Contoso,ContosoIT --ntds ntds.txt -p hashcat.potfile
```

Une fois les données de `MSSQLHound` et `ConfigManBearPig` importées, un même constat peut traverser [AD CS](ad-certificates.md), [l’abus de MSSQL AD](abusing-ad-mssql.md), et [les chemins d’attaque SCCM](sccm-management-point-relay-sql-policy-secrets.md) au lieu de les laisser comme des pistes distinctes.<sup>[[4]](#references)</sup> Exemple de chemin commun :

```text
J.REPORTER > MSSQL_HasLogin > j.reporter > MSSQL_ExecuteAs > ReportSvc >
MSSQL_Connect > lab-sql01.training.local > MSSQL_LinkedAsAdmin > sccmdb.training.local >
MSSQL_ExecuteOnHost (as DA@TRAINING.LOCAL) > SCCMDB.TRAINING.LOCAL >
SCCM_AssignAllPermissions > SCCM_Site(TRN)
```

- Suivez le **contexte de sécurité effectif** à chaque arête. Un chemin devient critique pour le domaine dès qu’une transition s’exécute avec l’identité d’un compte de domaine privilégié, même s’il a commencé avec un utilisateur standard.
- Les constats regroupés sont idéaux pour la **correction des points de blocage** : la suppression d’une autorisation d’emprunt d’identité SQL, d’une relation de confiance avec un serveur lié, d’un chemin d’abus de modèle de certificat ou d’une affectation SCCM peut éliminer d’un coup de nombreux chemins les plus courts.
- Repriorisez les constats « moyens » en tenant compte du **contexte du graphe**. La signature SMB désactivée, l’exposition de WebClient, les erreurs de délégation ou les serveurs SQL vulnérables au relais NTLM méritent une priorité supérieure lorsque le nœud compromis permet d’atteindre des administrateurs du domaine, des contrôleurs de domaine, des autorités de certification ou des serveurs de site SCCM.
- Si vous disposez également de la sortie `NTDS.dit` et d’un fichier potfile de hashcat, `--pwd` associe les mots de passe déchiffrés aux propriétés BloodHound afin de distinguer rapidement la réutilisation ordinaire de mots de passe des identifiants déchiffrés associés à des comptes privilégiés, Kerberoastables, vulnérables à l’AS-REP Roasting ou pertinents pour un chemin d’attaque.

### <span class="translation-source-anchor" id="privilege--logon-right-collection"></span>Collecte des privilèges et des droits d’ouverture de session

Les **privilèges de jeton** Windows (par exemple `SeBackupPrivilege`, `SeDebugPrivilege`, `SeImpersonatePrivilege`, `SeAssignPrimaryTokenPrivilege`) peuvent contourner les vérifications DACL ; leur cartographie à l’échelle du domaine révèle donc des chemins d’élévation de privilèges locaux que les graphes fondés uniquement sur les ACL ne détectent pas. Les **droits d’ouverture de session** (`SeInteractiveLogonRight`, `SeRemoteInteractiveLogonRight`, `SeNetworkLogonRight`, `SeServiceLogonRight`, `SeBatchLogonRight` et leurs équivalents `SeDeny*`) sont appliqués par LSA avant même la création d’un jeton, et les refus sont prioritaires ; ils limitent donc concrètement les mouvements latéraux (ouverture de session RDP/SMB, via une tâche planifiée ou un service).<sup>[[3]](#references)</sup>

**Exécutez les collecteurs avec des privilèges élevés** dans la mesure du possible : l’UAC crée un jeton filtré pour les administrateurs interactifs (via `NtFilterToken`), en supprimant les privilèges sensibles et en marquant les SID d’administrateur comme « deny-only ». Si vous énumérez les privilèges depuis un shell sans élévation, les privilèges à forte valeur seront invisibles et BloodHound n’ingérera pas les arêtes correspondantes.<sup>[[3]](#references)</sup>

Il existe désormais deux stratégies de collecte SharpHound complémentaires :<sup>[[3]](#references)</sup>

- **Analyse de GPO/SYSVOL (discrète, avec peu de privilèges) :**
  1. Énumérez les GPO via LDAP (`(objectCategory=groupPolicyContainer)`) et lisez le `gPCFileSysPath` de chacune.
  2. Récupérez `MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf` depuis SYSVOL et analysez la section `[Privilege Rights]`, qui associe les noms des privilèges/droits d’ouverture de session à des SID.
  3. Résolvez les liens GPO via `gPLink` sur les OU, sites et domaines, répertoriez les ordinateurs dans les conteneurs liés et attribuez ces droits aux machines concernées.
  4. Avantage : fonctionne avec un utilisateur standard et reste discrète ; inconvénient : ne détecte que les droits déployés via GPO (les modifications locales ne sont pas prises en compte).

- **Énumération LSA RPC (bruyante, précise) :**
  - Depuis un contexte disposant des droits d’administrateur local sur la cible, ouvrez la stratégie de sécurité locale et appelez `LsaEnumerateAccountsWithUserRight` pour chaque privilège/droit d’ouverture de session afin d’énumérer via RPC les principaux auxquels il est attribué.
  - Avantage : détecte les droits définis localement ou en dehors des GPO ; inconvénient : trafic réseau bruyant et droits d’administrateur requis sur chaque hôte.

**Exemple de voie d’exploitation révélée par ces relations :** `CanRDP` ➜ hôte où votre utilisateur dispose aussi de `SeBackupPrivilege` ➜ lancer un interpréteur de commandes avec élévation pour éviter les jetons filtrés ➜ utiliser la sémantique de sauvegarde pour lire les ruches `SAM` et `SYSTEM` malgré les DACL restrictives ➜ exfiltrer les ruches et exécuter `secretsdump.py` hors ligne pour récupérer le hachage NT du compte Administrateur local et l’utiliser pour se déplacer latéralement/élever ses privilèges.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="prioritising-kerberoasting-with-bloodhound"></span>Prioriser le Kerberoasting avec BloodHound

Utilisez le contexte du graphe pour cibler le Kerberoasting :

1. Effectuez une collecte unique à l’aide d’un collecteur compatible avec ADWS, puis travaillez hors ligne :
   ```bash
   rusthound-ce -d corp.local -u svc.collector -p 'Passw0rd!' -c All -z
   ```
2. Importez le ZIP, marquez le principal compromis comme étant sous votre contrôle et lancez les requêtes intégrées (*Utilisateurs vulnérables au Kerberoasting*, *Chemins les plus courts vers les administrateurs du domaine*) pour repérer les comptes SPN disposant de droits d’administration ou d’infrastructure.
3. Priorisez les SPN selon leur rayon d’impact ; vérifiez `pwdLastSet`, `lastLogon` et les types de chiffrement autorisés avant le cassage.
4. Ne demandez que les tickets sélectionnés, cassez-les hors ligne, puis relancez une requête dans BloodHound avec les nouveaux accès :
   ```bash
   netexec ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --kerberoasting kerberoast.txt --spn svc-sql
   ```

## Group3r

[Group3r](https://github.com/Group3r/Group3r) énumère les **objets de stratégie de groupe** et signale les erreurs de configuration.

```bash
# Execute inside the domain
Group3r.exe -f gpo.log   # -s to stdout
```

---

## PingCastle

[PingCastle](https://www.pingcastle.com/documentation/) effectue un **bilan de santé** d’Active Directory et génère un rapport HTML avec une évaluation des risques.

```powershell
PingCastle.exe --healthcheck --server corp.local --user bob --password "P@ssw0rd!"
```

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [BloodHound Community Edition v8 est lancé avec OpenGraph : chemins d’attaque liés aux identités au-delà d’Active Directory et d’Entra ID](https://specterops.io/blog/2025/07/29/bloodhound-community-edition-v8-launches-with-opengraph-identity-attack-paths-beyond-active-directory-entra-id/)
- [2] [RustHound-CE](https://github.com/g0h4n/RustHound-CE)
- [3] [Au-delà des ACL : cartographier les chemins d’élévation de privilèges Windows avec BloodHound](https://www.synacktiv.com/en/publications/beyond-acls-mapping-windows-privilege-escalation-paths-with-bloodhound.html)
- [4] [ADPathFinder : cartographie des chemins d’attaque OpenGraph dans BloodHound CE](https://www.netspi.com/blog/technical-blog/network-pentesting/adpathfinder-opengraph-attack-path-mapping-in-bloodhound-ce/)

{{#include ../../banners/hacktricks-training.md}}
