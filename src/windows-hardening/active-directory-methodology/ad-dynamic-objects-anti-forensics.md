# <span class="translation-source-anchor" id="ad-dynamic-objects-dynamicobject-anti-forensics"></span>Objets dynamiques AD (dynamicObject) — anti-investigation numérique

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mechanics--detection-basics"></span>Mécanismes et notions de détection

- Tout objet créé avec la classe auxiliaire **`dynamicObject`** reçoit **`entryTTL`** (compte à rebours en secondes) et **`msDS-Entry-Time-To-Die`** (date d’expiration absolue). Lorsque `entryTTL` atteint 0 **et que l’objet n’a aucun descendant**, le Garbage Collector le supprime sans tombstone ni corbeille de recyclage, effaçant le créateur et les horodatages et empêchant toute récupération.<sup>[[4]](#references)</sup>
- **`entryTTL` est un attribut opérationnel/construit** : demandez-le explicitement dans les requêtes LDAP. Le TTL peut être renouvelé en mettant à jour `entryTTL` avant son expiration ou via l’OID de renouvellement TTL LDAP **`1.3.6.1.4.1.1466.101.119.1`**.
- Les valeurs minimale et par défaut du TTL sont des AVA à l’échelle de la forêt dans **`CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,...` → `msDS-Other-Settings`** : `DynamicObjectMinTTLSeconds=<seconds>` et `DynamicObjectDefaultTTLSeconds=<seconds>`. Microsoft indique que le TTL par défaut est de **86400s** et que le TTL minimal valide par défaut est de **900s** ; la plage de valeurs du schéma `entryTTL` est de **1–31557600s** (d’une seconde à un an).<sup>[[3]](#references)</sup> Les objets dynamiques ne sont **pas pris en charge dans les partitions Configuration/Schema**.
- Il n’existe **aucune conversion statique → dynamique** et aucune phase de tombstone après l’expiration. Les équipes de réponse aux incidents ne peuvent pas compter sur les contrôles des objets supprimés ni sur la corbeille de recyclage ; elles doivent capturer l’objet actif et ses métadonnées avant sa suppression par le GC.
- Le renouvellement est **sensible aux réplicas** : si le TTL est renouvelé trop près de son expiration, un autre réplica inscriptible ou le GC peut quand même supprimer l’objet localement avant la réplication du renouvellement. Les TTL très courts sont donc plus efficaces lorsque l’attaquant sait quel contrôleur de domaine traitera l’abus, tandis que les défenseurs doivent interroger **tous les contextes de nommage et tous les réplicas** pendant le triage.
- Sur les contrôleurs de domaine ayant une courte durée de fonctionnement (<24h), la suppression peut prendre quelques minutes ; il reste alors une brève fenêtre pour interroger ou sauvegarder les attributs. Détectez ces objets en **déclenchant une alerte sur les nouveaux objets portant `entryTTL`/`msDS-Entry-Time-To-Die`** et en corrélant avec les SID orphelins et les liens rompus.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="expiry-graph-and-reference-cleanup-edge-cases"></span>Cas particuliers des courbes d’expiration et du nettoyage des références

- Chaque descendant d’un objet dynamique doit lui-même être dynamique. Un parent dynamique expiré n’est collecté par le garbage collector qu’une fois devenu une feuille ; si un descendant a une valeur `msDS-Entry-Time-To-Die` ultérieure, le contrôleur de domaine repousse l’expiration du parent au-delà de la date d’expiration maximale de ses descendants. Par conséquent, un sous-arbre dynamique inscriptible peut **retenir/prolonger la durée de vie d’un parent qui semble sur le point de disparaître** : énumérez l’intégralité de son sous-arbre et ne prenez pas la valeur `entryTTL` observée sur le parent comme échéance de nettoyage.<sup>[[4]](#references)</sup>
- Le nettoyage à l’expiration tient compte des liens définis par le schéma (**schema-link-aware**). Les réplicas suppriment les valeurs d’attribut avec lien qui référencent l’objet dynamique supprimé, mais conservent les valeurs sans lien. Les appartenances ordinaires via les liens avant/arrière devraient être nettoyées, tandis que les références sous forme d’entier, de SID ou de chaîne, telles que `primaryGroupID`, les SID intégrés dans `nTSecurityDescriptor` ou le texte `gPLink`, peuvent subsister comme traces forensiques.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="fast-enumeration--live-triage"></span>Énumération rapide / triage en direct

- Interrogez **tous les `namingContexts` de RootDSE**, et pas uniquement le NC du domaine. Les abus d’objets dynamiques peuvent se trouver dans **`DomainDnsZones`/`ForestDnsZones`** (`dnsNode`) ou dans des partitions applicatives.
- Tant que l’objet est encore actif, exportez immédiatement les **métadonnées de réplication** , ainsi que tous les attributs liés et les ACL. Après expiration, il ne peut rester que des **valeurs `gPLink` rompues, des SID orphelins ou des réponses DNS mises en cache**.<sup>[[1]](#references)</sup>

```powershell
(Get-ADForest).Domains | ForEach-Object {
  Get-ADDomainController -Filter * -Server $_ | ForEach-Object {
    $dc = $_.HostName
    (Get-ADRootDSE -Server $dc).namingContexts | ForEach-Object {
      Get-ADObject -Server $dc -LDAPFilter '(objectClass=dynamicObject)' -SearchBase $_ `
        -Properties entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID |
        Select-Object @{n='DC';e={$dc}},DistinguishedName,entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID
    }
  }
}
repadmin /showobjmeta <DC> <distinguishedName>
```

## <span class="translation-source-anchor" id="maq-evasion-with-self-deleting-computers"></span>Contournement de MAQ avec des ordinateurs à suppression automatique

- La valeur par défaut **`ms-DS-MachineAccountQuota` = 10** permet à tout utilisateur authentifié de créer des comptes d’ordinateur. Ajoutez `dynamicObject` lors de la création pour que l’ordinateur se supprime automatiquement et **libère le quota** tout en effaçant les preuves.
- Modification de Powermad dans `New-MachineAccount` (liste objectClass) :
  ```powershell
  $request.Attributes.Add((New-Object "System.DirectoryServices.Protocols.DirectoryAttribute" -ArgumentList "objectClass", "dynamicObject", "Computer")) > $null
  ```
- Si le TTL demandé est **inférieur à `DynamicObjectMinTTL`**, attendez-vous à un ajustement côté serveur ou à un rejet selon la méthode de création ; dans de nombreux domaines, le seuil effectif est de **900s** et la valeur de repli/par défaut reste **86400s**. ADUC peut masquer `entryTTL`, mais les requêtes LDP/LDAP permettent de le consulter.
- Tant que l’objet existe, les défenseurs peuvent encore retrouver le créateur non privilégié à partir de **`msDS-CreatorSID`** sur l’objet ordinateur. Une fois l’ordinateur dynamique expiré, cette attribution disparaît avec l’objet.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="stealth-primary-group-membership"></span>Appartenance furtive au groupe principal

- Créez un **groupe de sécurité dynamique**, puis définissez le **`primaryGroupID`** d’un utilisateur sur le RID de ce groupe pour lui conférer une appartenance effective qui **n’apparaît pas dans `memberOf`** , mais qui est prise en compte dans Kerberos et les jetons d’accès.<sup>[[1]](#references)</sup>
- À l’expiration du TTL, le groupe est **supprimé malgré la protection contre la suppression des groupes principaux**, laissant à l’utilisateur un `primaryGroupID` corrompu pointant vers un RID inexistant, sans objet supprimé permettant de déterminer comment le privilège a été accordé.
- Les résultats dépendent de l’outil : **`Get-ADGroupMember` / `net group`** résolvent généralement les appartenances dérivées du groupe principal, contrairement à **`memberOf`** et **`Get-ADGroup -Properties member`** . Pour approfondir les techniques liées à `primaryGroupID`, consultez [cette autre page sur DCShadow et l’abus de PGID](dcshadow.md).
- Pour les cibles **non protégées par AdminSDHolder** , les attaquants peuvent combiner l’astuce du groupe dynamique avec un **refus de lecture de `primaryGroupID` dans la DACL** (ou de l’attribut `member` du groupe) afin de masquer le lien à de nombreux outils et flux de travail LDAP/PowerShell, même avant l’expiration du groupe.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="adminsdholder-orphan-sid-pollution"></span>Pollution d’AdminSDHolder par des SID orphelins

- Ajoutez des ACE pour un **utilisateur/groupe dynamique à durée de vie courte** à **`CN=AdminSDHolder,CN=System,...`**. À l’expiration du TTL, le SID devient **impossible à résoudre (« SID inconnu »)** dans la liste de contrôle d’accès du modèle, et **SDProp (environ 60 min)** propage ce SID orphelin à tous les objets protégés de niveau 0.
- L’analyse forensique ne permet plus d’attribuer l’action, car le principal a disparu (aucun DN d’objet supprimé). Surveillez l’apparition de **nouveaux principaux dynamiques et de SID orphelins soudains dans AdminSDHolder/les ACL privilégiées**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-gpo-execution-with-self-destructing-evidence"></span>Exécution dynamique de GPO avec preuves autodestructrices

- Créez un objet **`groupPolicyContainer` dynamique** avec un **`gPCFileSysPath`** malveillant (par exemple, un partage SMB comme avec GPODDITY) et **liez-le via `gPLink`** à une OU cible.
- Les clients appliquent la stratégie et récupèrent le contenu depuis le partage SMB de l’attaquant. À l’expiration du TTL, l’objet GPO (et `gPCFileSysPath`) disparaît ; il ne reste qu’un GUID de **`gPLink` rompu** , ce qui supprime les preuves LDAP de la charge utile exécutée.
- Le nettoyage est plus simple sur le plan opérationnel qu’avec la méthode classique de type **GPODDITY** : au lieu de restaurer vous-même le `gPCFileSysPath` d’origine, AD supprime automatiquement le GPC malveillant à l’expiration du minuteur.<sup>[[1]](#references)</sup> Consultez la page [Abus de la persistance des ACL](acl-persistence-abuse/README.md#gpcfilesyspath-poisoning-with-gpoddity) pour les détails sur le protocole et les outils, plutôt que de les répéter ici.

## <span class="translation-source-anchor" id="ephemeral-ad-integrated-dns-redirection"></span>Redirection DNS intégrée à AD éphémère

- Les enregistrements DNS AD sont des objets **`dnsNode`** dans **DomainDnsZones/ForestDnsZones**. Les créer en tant qu’**objets dynamiques** permet une redirection temporaire d’hôte (capture d’identifiants/attaque MITM). Les clients mettent en cache la réponse A/AAAA malveillante ; l’enregistrement s’autosupprime ensuite, laissant la zone propre (il peut être nécessaire de recharger la zone dans le Gestionnaire DNS pour actualiser l’affichage).
- Détection : déclenchez une alerte sur **tout enregistrement DNS contenant `dynamicObject`/`entryTTL`** à partir des journaux de réplication/d’événements ; les enregistrements éphémères apparaissent rarement dans les journaux DNS standard.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hybrid-entra-id-delta-sync-gap-note"></span>Lacune de la synchronisation delta hybride d’Entra ID (remarque)

- La synchronisation delta d’Entra Connect s’appuie sur les **objets supprimés (tombstones)** pour détecter les suppressions. Un **utilisateur dynamique local** peut être synchronisé avec Entra ID, expirer et être supprimé sans objet supprimé ; la synchronisation delta ne supprimera alors pas le compte cloud, laissant un **utilisateur Entra actif orphelin** jusqu’à ce qu’une **synchronisation initiale/complète** soit forcée ou qu’un nettoyage manuel du cloud soit effectué.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Objets dynamiques dans Active Directory : la menace furtive](https://www.tenable.com/blog/active-directory-dynamic-objects-stealthy-threat)
- [2] [Aventures autour du comportement du groupe principal, de la création de rapports et de l’exploitation](https://trustedsec.com/blog/adventures-in-primary-group-behavior-reporting-and-exploitation)
- [3] [Configuration des limites TTL](https://learn.microsoft.com/en-us/windows/win32/ad/configuration-of-ttl-limits)
- [4] [[MS-ADTS] : exigences relatives aux objets dynamiques](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/a0ea4e75-4b34-4f97-ae06-a8b19a5aaa5b)
{{#include ../../banners/hacktricks-training.md}}
