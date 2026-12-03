# <span class="translation-source-anchor" id="information-in-printers"></span>प्रिंटरों में जानकारी

{{#include ../../banners/hacktricks-training.md}}

सहेजे गए LDAP क्रेडेंशियल वाला प्रिंटर उन्हें उजागर कर सकता है, यदि उसकी सर्वर सेटिंग बदल दी जाए और फिर वह किसी दुष्ट एंडपॉइंट से प्रमाणित हो।<sup>[[2]](#references)</sup> नतीजा बाइंड विधि पर निर्भर करता है: असुरक्षित साधारण बाइंड पासवर्ड उजागर कर देता है, जबकि SASL चैलेंज-रिस्पॉन्स बाइंड उसे सादे पाठ के रूप में उजागर नहीं करता।<sup>[[8]](#references)</sup> देखें [LDAP प्रमाणीकरण और ट्रांसपोर्ट सुरक्षा](../../network-services-pentesting/pentesting-ldap.md#cleartext-credentials-and-tls-downgrade-risks)।

इसके अलावा, कई प्रिंटरों में **उपयोगकर्ता नामों वाले लॉग** होते हैं या वे डोमेन कंट्रोलर से **सभी उपयोगकर्ता नाम डाउनलोड** करने में सक्षम हो सकते हैं।

यह सारी **संवेदनशील जानकारी** और सुरक्षा की आम **कमी** प्रिंटरों को हमलावरों के लिए बहुत आकर्षक बनाती है।

इस विषय पर कुछ शुरुआती ब्लॉग:

- [https://www.ceos3c.com/hacking/obtaining-domain-credentials-printer-netcat/](https://www.ceos3c.com/hacking/obtaining-domain-credentials-printer-netcat/)<sup>[[4]](#references)</sup>
- [https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)<sup>[[5]](#references)</sup>

---

## <span class="translation-source-anchor" id="printer-configuration"></span>प्रिंटर कॉन्फ़िगरेशन

- **स्थान**: LDAP सर्वर सूची आम तौर पर वेब इंटरफ़ेस में मिलती है (उदा. *नेटवर्क ➜ LDAP सेटिंग ➜ LDAP सेटअप*)।
- **व्यवहार**: कई एम्बेडेड वेब सर्वर **क्रेडेंशियल दोबारा दर्ज किए बिना** LDAP सर्वर में बदलाव की अनुमति देते हैं (उपयोग-सुविधा → सुरक्षा जोखिम)।
- **शोषण**: LDAP सर्वर का पता हमलावर के नियंत्रण वाले होस्ट पर रीडायरेक्ट करें और प्रिंटर को आपसे बाइंड करने के लिए *कनेक्शन जाँचें* / *पता-पुस्तिका सिंक* बटन का उपयोग करें।

---

## <span class="translation-source-anchor" id="capturing-credentials"></span>क्रेडेंशियल कैप्चर करना

### <span class="translation-source-anchor" id="method-1--netcat-listener"></span>विधि 1 – Netcat लिसनर

```bash
sudo nc -k -v -l -p 389     # Plain LDAP only
```

एक साधारण BindRequest, BER स्ट्रीम में बाइंड DN और पासवर्ड उजागर कर सकता है, भले ही सर्वर बाद में लॉगिन अस्वीकार कर दे। केवल अनाम लुकअप या SASL नेगोशिएशन से वह सहेजा हुआ पासवर्ड उजागर नहीं होता।<sup>[[8]](#references)</sup>

636/3269 पोर्ट पर साधारण `nc` लिसनर को LDAP बाइंड नहीं, बल्कि TLS हैंडशेक दिखाई देता है। LDAPS के लिए TLS-सक्षम एंडपॉइंट चाहिए। केवल प्रमाणपत्र सत्यापन से पास-बैक नहीं रुकता, यदि प्रिंटर बदले हुए होस्टनाम को स्वीकार करता है और नए एंडपॉइंट के पास उस होस्टनाम के लिए वैध प्रमाणपत्र है; क्लाइंट को यह भी सीमित करना चाहिए कि सहेजे गए क्रेडेंशियल को प्राप्त करने के लिए कौन-सा सर्वर अधिकृत है।<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="method-2--full-rogue-ldap-server-recommended"></span>विधि 2 – पूर्ण दुष्ट LDAP सर्वर (अनुशंसित)

प्रिंटर बाइंड करने की कोशिश से पहले वैध LDAP प्रतिक्रिया की माँग कर सकता है।<sup>[[10]](#references)</sup> एक पूर्ण LDAP सर्वर इस शुरुआती संवाद को संभाल सकता है, लेकिन यह किसी ऐसे क्लाइंट से पासवर्ड नहीं निकलवा सकता जो मज़बूत SASL तंत्र या इच्छित TLS सर्वर पर पिन किया गया हो।<sup>[[8]](#references)[[10]](#references)</sup>

```bash
# Debian/Ubuntu example
sudo apt install slapd ldap-utils
sudo dpkg-reconfigure slapd   # use a base DN compatible with the printer lookup

# run slapd in foreground / debug 2
slapd -d 2 -h "ldap:///"      # only LDAP, no LDAPS
```

लुकअप को कनेक्शन का प्रमाण मानें, पासवर्ड उजागर होने का प्रमाण नहीं। पासवर्ड तभी उजागर होता है, जब क्लाइंट पासवर्ड सहित सादा-पाठ बाइंड भेजता है; वास्तविक बाइंड तंत्र और TLS की स्थिति जाँचें।<sup>[[8]](#references)</sup>

> 💡 Responder में दुष्ट LDAP और SMB प्रमाणीकरण सेवाएँ शामिल हैं। साधारण LDAP बाइंड कॉन्फ़िगर किया गया पासवर्ड उजागर कर सकता है, जबकि NTLM प्रमाणीकरण से चैलेंज-रिस्पॉन्स सामग्री मिलती है; इन दोनों नतीजों को सादे-पाठ पासवर्ड के रूप में न बताएँ।

### <span class="translation-source-anchor" id="sasl-mechanism-selection"></span>SASL तंत्र का चयन

कुछ प्रिंटर LDAP क्लाइंट LDAP सर्वर द्वारा विज्ञापित तंत्रों में से चुनते हैं।<sup>[[8]](#references)[[10]](#references)</sup> शोध से पता चला कि विज्ञापित सादे-पाठ SASL तंत्र स्वीकार करने वाला क्लाइंट पासवर्ड भेज सकता है, जबकि उसका सामान्य NTLM नेगोशिएशन केवल चैलेंज-रिस्पॉन्स डेटा देता।<sup>[[9]](#references)[[10]](#references)</sup> यह **क्लाइंट-नीति की विफलता** है, सभी SASL बाइंड की विशेषता नहीं: ऐसे क्लाइंट को, जो अधिक मज़बूत तंत्र की माँग करता है या इच्छित TLS सर्वर पर पिन किया गया है, इसके बजाय सुरक्षित रूप से विफल होना चाहिए।<sup>[[8]](#references)</sup> OpenLDAP डिफ़ॉल्ट रूप से सादे-पाठ-सक्षम SASL तंत्रों को निष्क्रिय रखता है, इसलिए डिफ़ॉल्ट डेमन से यह साबित नहीं होता कि प्रिंटर में ऐसा व्यवहार मौजूद है।<sup>[[11]](#references)</sup>

---

## <span class="translation-source-anchor" id="recent-pass-back-vulnerabilities-2024-2025"></span>हाल की पास-बैक कमजोरियाँ (2024–2025)

पास-बैक *कोई* सैद्धांतिक समस्या नहीं है – विक्रेता 2024/2025 में लगातार ऐसी सलाह प्रकाशित कर रहे हैं, जिनमें इस हमले के प्रकार का बिल्कुल यही वर्णन है।

### <span class="translation-source-anchor" id="xerox-versalink--cve-2024-12510--cve-2024-12511"></span>Xerox VersaLink – CVE-2024-12510 और CVE-2024-12511

Xerox VersaLink C70xx MFP के फ़र्मवेयर ≤ 57.69.91 में प्रमाणित व्यवस्थापक (या डिफ़ॉल्ट क्रेडेंशियल अब भी इस्तेमाल होने पर कोई भी व्यक्ति) यह कर सकता था:

* **CVE-2024-12510 – LDAP पास-बैक**: LDAP सर्वर का पता बदलकर लुकअप शुरू करें, जिससे डिवाइस कॉन्फ़िगर किए गए Windows क्रेडेंशियल हमलावर के नियंत्रण वाले होस्ट को भेज देता है।
* **CVE-2024-12511 – SMB/FTP पास-बैक**: *फ़ोल्डर में स्कैन* गंतव्यों के ज़रिए यही समस्या होती है, जिससे NetNTLMv2 या FTP क्रेडेंशियल सादे पाठ में लीक हो जाते हैं।<sup>[[2]](#references)</sup>

इस तरह का एक साधारण लिसनर:

```bash
sudo nc -k -v -l -p 389     # capture LDAP bind
```

या एक दुष्ट SMB सर्वर (`impacket-smbserver`) क्रेडेंशियल हासिल करने के लिए पर्याप्त है।  

### <span class="translation-source-anchor" id="canon-imagerunner--imageclass--advisory-20-may-2025"></span>Canon imageRUNNER / imageCLASS – 20 मई 2025 की सुरक्षा सलाह

Canon ने दर्जनों Laser और MFP उत्पाद श्रेणियों में **SMTP/LDAP पास-बैक** की कमजोरी की पुष्टि की। व्यवस्थापक पहुँच वाला हमलावर सर्वर कॉन्फ़िगरेशन में बदलाव करके LDAP **या** SMTP के लिए संग्रहीत क्रेडेंशियल हासिल कर सकता है (कई संगठन स्कैन-टू-मेल की सुविधा देने के लिए विशेषाधिकार प्राप्त खाते का उपयोग करते हैं)।<sup>[[3]](#references)</sup>

विक्रेता के दिशानिर्देशों में स्पष्ट रूप से ये सुझाव दिए गए हैं:

1. उपलब्ध होते ही पैच किया हुआ फ़र्मवेयर इंस्टॉल करें।
2. मज़बूत और विशिष्ट व्यवस्थापक पासवर्ड इस्तेमाल करें।
3. प्रिंटर एकीकरण के लिए विशेषाधिकार प्राप्त AD खातों का उपयोग न करें।

---

### <span class="translation-source-anchor" id="brother-devices-and-oem-variants--serial-derived-admin-access-to-service-credentials"></span>Brother डिवाइस और OEM वेरिएंट – सीरियल नंबर से सेवा क्रेडेंशियल तक व्यवस्थापक पहुँच

2025 में हुए एक समन्वित प्रकटीकरण में प्रभावित Brother डिवाइसों पर एक खास तौर पर उपयोगी हमले की श्रृंखला दिखाई गई; कमजोरियों के इस समूह के कुछ हिस्से OEM मॉडल को भी प्रभावित करते हैं, इसलिए मॉडल की पुष्टि संबंधित विक्रेता की सुरक्षा सलाह से करें। कमज़ोर फ़र्मवेयर पर अनधिकृत हमलावर HTTP/HTTPS/IPP के ज़रिए डिवाइस का सीरियल नंबर हासिल कर सकता है; इसके अलावा, SNMP या PJL जैसे प्रबंधन प्रोटोकॉल से भी सीरियल नंबर उपलब्ध हो सकते हैं। अगर फ़ैक्टरी पासवर्ड कभी बदला ही नहीं गया, तो सीरियल नंबर से व्यवस्थापक पासवर्ड निश्चित रूप से निकाला जा सकता है। प्रमाणीकरण के बाद, अलग पास-बैक खामी CVE-2024-51984 कॉन्फ़िगर की गई बाहरी सेवाओं, जैसे LDAP या FTP, के पासवर्ड सादे पाठ में उजागर कर देती है। इससे प्रिंटर-प्रबंधन की पहुँच पुनः इस्तेमाल किए जा सकने वाले नेटवर्क क्रेडेंशियल में बदल जाती है। फ़र्मवेयर अपडेट सेवा-पासवर्ड के प्रकटीकरण को ठीक करता है, लेकिन पहले से निर्मित डिवाइसों में ऑपरेटर को सीरियल नंबर से निकले शुरुआती व्यवस्थापक पासवर्ड को अब भी बदलना होगा।<sup>[[6]](#references)</sup>

मौजूदा Metasploit में एक सहायक मॉड्यूल शामिल है, जो HTTP, SNMP या PJL के ज़रिए सीरियल नंबर खोजता है, संभावित शुरुआती पासवर्ड बनाता है और वैकल्पिक रूप से उसे वेब कंसोल पर सत्यापित करता है। `DiscoverSerialVia=AUTO` समर्थित खोज पथ आज़माता है; अगर एसेट इन्वेंटरी में सीरियल नंबर पहले से मौजूद है, तो इसके बजाय `TargetSerial` दें।<sup>[[7]](#references)</sup>

```text
msfconsole -q
use auxiliary/admin/misc/brother_default_admin_auth_bypass_cve_2024_51978
set RHOSTS <printer-ip>
set DiscoverSerialVia AUTO
run
```

परिणाम का उपयोग केवल अधिकृत एसेट की पुष्टि के लिए करें। पासवर्ड काम करेगा या नहीं, यह सटीक मॉडल और, सबसे अहम, इस बात पर निर्भर करता है कि फ़ैक्टरी का व्यवस्थापक पासवर्ड पहले बदला गया है या नहीं।<sup>[[6]](#references)[[7]](#references)</sup>

---

## <span class="translation-source-anchor" id="automated-enumeration--exploitation-tools"></span>स्वचालित गणना / शोषण के टूल

| टूल | उद्देश्य | उदाहरण |
|------|---------|---------|
| **PRET** (प्रिंटर एक्सप्लॉइटेशन टूलकिट) | PostScript/PJL/PCL का दुरुपयोग, फ़ाइल-सिस्टम तक पहुँच, डिफ़ॉल्ट क्रेडेंशियल की जाँच, *SNMP खोज*; देखें [PJL आकलन](../../network-services-pentesting/9100-pjl.md) | `python pret.py 192.168.1.50 pjl` |
| **Praeda** | HTTP/HTTPS के माध्यम से कॉन्फ़िगरेशन (पता पुस्तिकाओं और LDAP क्रेडेंशियल सहित) प्राप्त करें | `perl praeda.pl -t 192.168.1.50` |
| **Responder / ntlmrelayx** | दुष्ट प्रमाणीकरण सेवाएँ चलाएँ और SMB कॉलबैक से NetNTLM कैप्चर/रिले करें | `sudo responder -I eth0 -v` |
| **Metasploit Brother सहायक मॉड्यूल** | सीरियल नंबर खोजें, फ़ैक्टरी व्यवस्थापक पासवर्ड का संभावित मान निकालें, और वेब-कंसोल पहुँच सत्यापित करें | `use auxiliary/admin/misc/brother_default_admin_auth_bypass_cve_2024_51978` |

---

## <span class="translation-source-anchor" id="hardening--detection"></span>सुरक्षा सुदृढ़ीकरण और पहचान

1. MFP को तुरंत **पैच / फ़र्मवेयर अपडेट** करें (विक्रेता के PSIRT बुलेटिन देखें)।
2. **फ़ैक्टरी व्यवस्थापक पासवर्ड बदलें** – केवल फ़र्मवेयर अपडेट से पहले से निर्मित प्रभावित Brother/OEM डिवाइसों के सीरियल नंबर से निकाले गए शुरुआती पासवर्ड नहीं हटते।<sup>[[6]](#references)</sup>
3. **न्यूनतम विशेषाधिकार वाले सेवा खाते** – LDAP/SMB/SMTP के लिए कभी भी Domain Admin का उपयोग न करें; इन्हें *केवल-पठन* OU दायरों तक सीमित रखें।
4. **प्रबंधन पहुँच प्रतिबंधित करें** – प्रिंटर के वेब/IPP/SNMP इंटरफ़ेस को प्रबंधन VLAN में रखें या ACL/VPN के पीछे रखें।
5. **प्रिंटर के बाहरी नेटवर्क कनेक्शन सीमित करें** – प्रत्येक डिवाइस को केवल अपेक्षित DC/LDAP, मेल, DNS/NTP, प्रिंट और स्कैन-फ़ाइल गंतव्यों से संपर्क करने दें। पास-बैक के लिए हमलावर द्वारा चुने गए एंडपॉइंट पर कॉलबैक आवश्यक है।
6. **अप्रयुक्त प्रोटोकॉल बंद करें** – FTP, Telnet, raw-9100, पुराने SSL सिफ़र।
7. **ऑडिट लॉगिंग सक्षम करें** – कुछ डिवाइस LDAP/SMTP विफलताओं को syslog में लॉग कर सकते हैं; अप्रत्याशित बाइंड का मिलान करें।
8. **प्रमाणीकरण के गंतव्यों की निगरानी करें** – जब कोई प्रिंटर अपनी अनुमति-सूची से बाहर के होस्ट से LDAP, SMB, SMTP या FTP कनेक्शन शुरू करे, तो अलर्ट दें; खासकर प्रबंधन लॉगिन या कॉन्फ़िगरेशन में बदलाव के तुरंत बाद।
9. **SNMPv3 का उपयोग करें या SNMP अक्षम करें** – कम्युनिटी `public` से अक्सर डिवाइस और सीरियल नंबर की जानकारी लीक होती है।

---



---



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [यह तो बस एक प्रिंटर है… सबसे बुरा क्या हो सकता है?](https://grimhacker.com/2018/03/09/just-a-printer/)
- [2] [Xerox Versalink C7025 मल्टीफ़ंक्शन प्रिंटर: पास-बैक हमले की कमज़ोरियाँ (ठीक की गईं)](https://www.rapid7.com/blog/post/2025/02/14/xerox-versalink-c7025-multifunction-printer-pass-back-attack-vulnerabilities-fixed/)
- [3] [उत्पादन प्रिंटर, कार्यालय/छोटे कार्यालय के मल्टीफ़ंक्शन प्रिंटर और लेज़र प्रिंटर के लिए CP2025-004 कमज़ोरी का शमन/उपचार](https://psirt.canon/advisory-information/cp2025-004/)
- [4] [Netcat के ज़रिए डोमेन क्रेडेंशियल प्राप्त करना](https://www.ceos3c.com/hacking/obtaining-domain-credentials-printer-netcat/)
- [5] [पेनेट्रेशन टेस्ट के दौरान मल्टीफ़ंक्शन प्रिंटर का शोषण](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)
- [6] [कई Brother डिवाइस: कई कमज़ोरियाँ (ठीक की गईं)](https://www.rapid7.com/blog/post/multiple-brother-devices-multiple-vulnerabilities-fixed/)
- [7] [Metasploit: Brother के डिफ़ॉल्ट एडमिनिस्ट्रेटर प्रमाणीकरण को बायपास करने वाला मॉड्यूल](https://github.com/rapid7/metasploit-framework/blob/master/modules/auxiliary/admin/misc/brother_default_admin_auth_bypass_cve_2024_51978.rb)
- [8] [RFC 4513 – LDAP प्रमाणीकरण विधियाँ और सुरक्षा तंत्र](https://datatracker.ietf.org/doc/html/rfc4513)
- [9] [LDAP पासबैक Docker सर्वर](https://github.com/cybertrinchera/ldap-passback-docker)
- [10] [LDAP पासबैक हमला – ACCEIS](https://www.acceis.fr/ldap-pass-back-attack/)
- [11] [slapd-config(5) – SASL सुरक्षा गुण](https://man7.org/linux/man-pages/man5/slapd-config.5.html)
{{#include ../../banners/hacktricks-training.md}}
