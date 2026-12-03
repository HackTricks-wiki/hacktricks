# <span class="translation-source-anchor" id="kerberos-authentication"></span>Authentification Kerberos

{{#include ../../banners/hacktricks-training.md}}

Pour une présentation détaillée au niveau du protocole des échanges résumés ci-dessous, consultez l’article de Tarlogic sur Kerberos.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="tldr-for-attackers"></span>En bref, pour les attaquants
- Kerberos est le protocole d’authentification AD par défaut ; la plupart des chaînes de déplacement latéral y feront appel.
- Pensez en **trois phases opérationnelles** :<sup>[[3]](#references)</sup>
  - **AS-REQ / AS-REP** → mot de passe/hash/certificat pour obtenir un **TGT**. C’est à cette étape qu’interviennent **l’AS-REP roasting**, **over-pass-the-hash / pass-the-key** et **PKINIT** .
  - **TGS-REQ / TGS-REP** → utiliser un TGT pour obtenir des **tickets de service**. C’est à cette étape que deviennent pertinents **le Kerberoasting**, **l’abus de S4U**, **l’abus de délégation** et la plupart des **techniques de falsification de tickets** .
  - **AP-REQ / AP-REP** → présenter le ticket au service. C’est à cette étape qu’interviennent **pass-the-ticket** et le déplacement latéral spécifique au service.
- Pour des fiches pratiques (AS-REP/Kerberoasting, falsification de tickets, abus de délégation, etc.), consultez :
{{#ref}}
../../network-services-pentesting/pentesting-kerberos-88/README.md
{{#endref}}
- Utilisez cette page comme index **récapitulatif / « ce qui a changé récemment »** , puis consultez les pages dédiées à [Kerberoast](kerberoast.md), à la [délégation contrainte basée sur les ressources](resource-based-constrained-delegation.md), aux [certificats AD / abus de PKINIT](ad-certificates.md) ou à [BadSuccessor / l’abus de dMSA](acl-persistence-abuse/BadSuccessor.md).

## <span class="translation-source-anchor" id="fresh-attack-notes-2024-2026"></span>Nouvelles notes sur les attaques (2024-2026)
- **Le renforcement de RC4 a modifié les valeurs par défaut, pas Kerberos lui-même** – le renforcement moderne des contrôleurs de domaine porte sur les **types de chiffrement présumés par défaut** pour les comptes qui ne définissent **pas** explicitement `msDS-SupportedEncryptionTypes`. Après le déploiement de 2026, ces comptes utilisent de plus en plus **AES uniquement** par défaut sur les contrôleurs de domaine corrigés, si bien que les hypothèses de Kerberoasting à l’aveugle avec `/rc4` échouent plus souvent. Cependant, **les comptes de service explicitement configurés pour RC4 restent d’excellentes cibles pour le craquage hors ligne**.<sup>[[1]](#references)</sup>
- **L’application de la validation PAC est importante pour les tickets falsifiés** – le renforcement de la signature PAC en 2024 implique que les **abus de type golden/diamond/sapphire/extraSID** nécessitent des données PAC plus réalistes et le contexte de signature approprié. Les domaines non corrigés ou maintenus dans des configurations de compatibilité ou d’audit restent des cibles plus vulnérables.<sup>[[2]](#references)</sup>
- **Kerberos basé sur les certificats a connu deux changements** :
  - **La liaison forte des certificats** (calendrier de KB5014754) rend les associations approximatives entre certificats et comptes moins fiables dans les environnements où l’application est pleinement activée.
  - **CVE-2025-26647** a ajouté une couche de renforcement supplémentaire aux associations `altSecurityIdentities` qui utilisent l’identifiant de clé publique d’un certificat. Le niveau de correctifs, l’état d’application ou d’audit, ainsi que la configuration des associations explicites sont donc importants pour évaluer pass-the-certificate et les parcours associés basés sur des certificats.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup> Pour PKINIT, le KDC valide également la chaîne de certificats et vérifie que l’émetteur est approuvé via le magasin NTAuth.<sup>[[8]](#references)</sup>
- **Les abus de délégation interdomaines / interforêts restent bien présents** – Windows prend en charge les flux interdomaines modernes **S4U2Self/S4U2Proxy** , si bien que les attributs de délégation modifiables dans un autre domaine restent précieux. Le principal obstacle tient généralement à la fidélité des outils et aux détails des approbations et des stratégies, et non à la prise en charge du protocole.
- **La RBCD récursive sur plusieurs domaines est importante en pratique** – dans les forêts comportant au moins trois domaines, **S4U2Self/S4U2Proxy** peut se propager récursivement via les renvois d’approbation, et l’abus **sans SPN** peut nécessiter un dernier saut **`S4U2Self+U2U`** ainsi qu’un traitement des tickets dépendant de RC4. Voir [Délégation contrainte basée sur les ressources](resource-based-constrained-delegation.md).<sup>[[4]](#references)</sup>
- **Windows Server 2025 a introduit les comptes de service gérés délégués (dMSA)** et leur logique de migration. Si vous repérez des droits délégués sur des unités d’organisation ou des objets de compte de service dans un domaine 2025, consultez la [page dédiée à BadSuccessor](acl-persistence-abuse/BadSuccessor.md) au lieu de considérer cela comme « un gMSA de plus ».<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="fast-operator-checks-in-modern-domains"></span>Vérifications rapides pour les opérateurs dans les domaines modernes

Avant de choisir une voie d’attaque Kerberos, répondez rapidement à quatre questions :

1. **Quels comptes acceptent encore RC4 ?**
2. **Quels utilisateurs ne nécessitent pas de préauthentification ?**
3. **Quels objets permettent des abus de délégation ?**
4. **Quelles parties du domaine sont suffisamment récentes pour appliquer les derniers renforcements de sécurité ?**

```powershell
# 1) Service accounts explicitly pinned to RC4 / legacy etypes
Get-ADObject -LDAPFilter '(|(msDS-SupportedEncryptionTypes=4)(msDS-SupportedEncryptionTypes=12))' \
  -Properties samAccountName,servicePrincipalName,msDS-SupportedEncryptionTypes

# 2) Service accounts with no explicit etype config
#    (these increasingly inherit AES-only defaults on patched 2026 DCs)
Get-ADObject -LDAPFilter '(&(servicePrincipalName=*)(!(msDS-SupportedEncryptionTypes=*)))' \
  -Properties samAccountName,servicePrincipalName

# 3) AS-REP roastable users
Get-ADUser -LDAPFilter '(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=4194304))' \
  -Properties userAccountControl

# 4) Delegation hot spots
Get-ADComputer -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' \
  -Properties msDS-AllowedToActOnBehalfOfOtherIdentity
Get-ADObject -LDAPFilter '(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(userAccountControl:1.2.840.113556.1.4.803:=16777216))' \
  -Properties samAccountName,servicePrincipalName,userAccountControl

# 5) DC-side RC4 hardening / compatibility clues
Get-WinEvent -LogName System | Where-Object {
  $_.ProviderName -eq 'Microsoft-Windows-Kerberos-Key-Distribution-Center' -and $_.Id -in 201..209
}
```

Interprétation pratique :
- Si **les comptes SPN intéressants prennent explicitement en charge RC4**, le Kerberoasting reste rapide et peu coûteux.
- Si la plupart des comptes de service n’ont **aucune configuration explicite des types de chiffrement**, attendez-vous à un fonctionnement **AES uniquement** sur les contrôleurs de domaine 2026 mis à jour et prévoyez une récupération hors ligne des mots de passe plus lente ou une autre voie.
- Si **RBCD / KCD / la délégation non contrainte** est présente, S4U est souvent plus efficace que la force brute.
- Si **l’authentification par certificat** est utilisée, n’oubliez pas qu’un échec de la voie PKINIT ne signifie **pas** toujours que le certificat est inutilisable ; dans de nombreux environnements, le même certificat fonctionne toujours pour les abus **Schannel/LDAPS** (voir [Certificats AD / abus de PKINIT](ad-certificates.md)).

## <span class="translation-source-anchor" id="common-kerberos-errors-that-change-the-attack-plan"></span>Erreurs Kerberos courantes qui modifient le plan d’attaque
- **`KDC_ERR_ETYPE_NOTSUPP`** → Le compte cible / contrôleur de domaine n’utilisera pas le type de chiffrement demandé. Ne réessayez pas uniquement avec RC4 ; fournissez des **clés AES** ou demandez plutôt des éléments de roast **AES** .
- **`KRB_AP_ERR_MODIFIED`** → Vous avez probablement la **mauvaise clé de service**, le **mauvais SPN**, ou un ticket forgé qui ne correspond pas au compte de service qui le déchiffre réellement.
- **`KRB_AP_ERR_SKEW`** → Votre horloge est décalée. Synchronisez-vous avec le contrôleur de domaine avant de déboguer quoi que ce soit d’autre.
- **`KDC_ERR_BADOPTION`** pendant les flux S4U / de délégation → signifie souvent que les utilisateurs sont **sensibles / non délégables**, que le modèle de délégation est incorrect ou que vous tentez d’utiliser la **KCD classique** alors que seule la **RBCD** accepterait un ticket S4U2Self non transférable.

## <span class="translation-source-anchor" id="references"></span>Références
- [1] [Microsoft Learn - Détecter et corriger l’utilisation de RC4 dans Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [2] [Support Microsoft - Dernières recommandations de renforcement de Windows et dates clés](https://support.microsoft.com/en-us/topic/latest-windows-hardening-guidance-and-key-dates-eb1bd411-f68c-4d74-a4e1-456721a6551b)
- [3] [Kerberos (I) : Comment fonctionne Kerberos ? – Théorie](https://www.tarlogic.com/en/blog/how-kerberos-works/)
- [4] [Synacktiv - Exploiter RBCD dans les environnements interdomaines et interforêts : partie 2](https://www.synacktiv.com/publications/exploiter-la-rbcd-en-environnements-cross-domain-cross-forest-partie-2)
- [5] [Support Microsoft - KB5014754 : modifications de l’authentification par certificat](https://support.microsoft.com/help/5014754)
- [6] [Microsoft - CVE-2025-26647 : vulnérabilité de mappage des certificats Kerberos](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-26647)
- [7] [Microsoft Learn - Présentation des comptes de service gérés délégués](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview)
- [8] [Microsoft Learn - Exigences relatives aux certificats de carte à puce et validation KDC](https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-certificate-requirements-and-enumeration)

{{#include ../../banners/hacktricks-training.md}}
