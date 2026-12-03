# <span class="translation-source-anchor" id="local-ntlm-reflection-via-smb-arbitrary-port"></span>SMB मनमाने पोर्ट के ज़रिए स्थानीय NTLM रिफ्लेक्शन

{{#include ../../banners/hacktricks-training.md}}

हाल के Windows बिल्ड में **वैकल्पिक TCP पोर्ट के लिए SMB क्लाइंट समर्थन** जोड़ा गया है। इस सुविधा का दुरुपयोग करके **स्थानीय NTLM प्रमाणीकरण** को **SYSTEM स्तर के स्थानीय विशेषाधिकार-वृद्धि** में बदला जा सकता है, जब हमलावर ये कर सके:<sup>[[1]](#references)</sup>

1. हमलावर के नियंत्रण वाले लिसनर से **गैर-445 पोर्ट** पर SMB कनेक्शन खोलना
2. उस TCP कनेक्शन को चालू बनाए रखना
3. किसी **विशेषाधिकार-प्राप्त स्थानीय क्लाइंट** को **उसी SMB शेयर पथ** तक पहुँचने के लिए मजबूर करना
4. इसके बाद मिले **स्थानीय NTLM प्रमाणीकरण** को मशीन की वास्तविक SMB सेवा तक रिले करना

यही **CVE-2026-24294** के पीछे की बुनियादी तकनीक है, जिसे **मार्च 2026** में पैच किया गया।<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="why-it-works"></span>यह क्यों काम करता है

पुरानी CMTI / सीरियलाइज़्ड-SPN रिफ्लेक्शन युक्ति यहाँ बताई गई है:

{{#ref}}
../ntlm/README.md
{{#endref}}

इस नए वेरिएंट में मार्शल किए गए होस्टनेम की **ज़रूरत नहीं** है। इसके बजाय, यह SMB क्लाइंट के दो व्यवहारों का दुरुपयोग करता है:<sup>[[1]](#references)</sup>

- **वैकल्पिक पोर्ट समर्थन** , जो **Windows 11 24H2** और **Windows Server 2025** में उपलब्ध है और उपयोगकर्ताओं के लिए `net use \\host\share /tcpport:<port>` के साथ खोला गया है
- **SMB कनेक्शन का पुनः उपयोग / मल्टीप्लेक्सिंग**, जिसमें कई प्रमाणीकृत सत्र एक ही TCP कनेक्शन का इस्तेमाल कर सकते हैं

इसका मतलब है कि कम विशेषाधिकार वाला उपयोगकर्ता पहले SMB क्लाइंट से किसी ऊँचे पोर्ट पर हमलावर के SMB सर्वर तक TCP कनेक्शन बना सकता है, फिर किसी विशेषाधिकार-प्राप्त सेवा को **ठीक उसी UNC पथ** तक पहुँचने के लिए मजबूर कर सकता है। अगर Windows मौजूदा TCP कनेक्शन का फिर से उपयोग करने का निर्णय लेता है, तो विशेषाधिकार-प्राप्त NTLM एक्सचेंज हमलावर के नियंत्रण वाले ट्रांसपोर्ट से भेजा जाएगा और उसे स्थानीय SMB सर्वर तक रिले किया जा सकता है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="preconditions"></span>पूर्वापेक्षाएँ

- लक्ष्य SMB के वैकल्पिक पोर्टों का समर्थन करता हो:<sup>[[2]](#references)</sup>
  - **Windows 11 24H2** या बाद का संस्करण
  - **Windows Server 2025** या बाद का संस्करण
- हमलावर चुने हुए ऊँचे पोर्ट पर स्थानीय या दूरस्थ SMB सर्वर चला सकता हो
- हमलावर किसी विशेषाधिकार-प्राप्त सेवा को UNC पथ तक पहुँचने के लिए मजबूर कर सकता हो
- विशेषाधिकार-प्राप्त प्रमाणीकरण **स्थानीय NTLM प्रमाणीकरण** होना चाहिए
- लक्ष्य को रिले किए जाने योग्य होना चाहिए:<sup>[[1]](#references)</sup>
  - Synacktiv ने बताया कि यह **Windows Server 2025** पर डिफ़ॉल्ट रूप से काम करता था
  - उनकी चेन काम **नहीं** करती थी **Windows 11 24H2** पर, क्योंकि वहाँ डिफ़ॉल्ट रूप से आउटबाउंड SMB साइनिंग लागू होती है

## <span class="translation-source-anchor" id="userland-and-internals"></span>यूज़र-स्पेस और आंतरिक कार्यप्रणाली

कमांड लाइन से यह सुविधा सरल दिखती है:

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

प्रोग्राम के ज़रिए, क्लाइंट `WNetAddConnection4W` का इस्तेमाल अनदस्तावेज़ित `lpUseOptions` डेटा के साथ करता है। संबंधित विकल्प `TraP` (ट्रांसपोर्ट पैरामीटर) है, जो अंततः FSCTL के ज़रिए कर्नेल SMB क्लाइंट तक पहुँचता है और `mrxsmb` द्वारा पार्स किया जाता है।<sup>[[1]](#references)[[3]](#references)</sup>

काम में ध्यान रखने योग्य बातें:<sup>[[1]](#references)</sup>

- **UNC सिंटैक्स में अब भी पोर्ट फ़ील्ड नहीं है**
- **`net use` प्रति लॉगऑन सत्र के लिए होता है**
- यह तरीका अब भी काम करता है, क्योंकि **TCP कनेक्शन और SMB सत्र अलग-अलग ऑब्जेक्ट हैं**
- अगर एक्सप्लॉइट SMB क्लाइंट द्वारा पहले से बनाए गए TCP कनेक्शन को दोबारा इस्तेमाल करने पर निर्भर है, तो **उसी शेयर पाथ** का दोबारा इस्तेमाल करना अनिवार्य है

## <span class="translation-source-anchor" id="exploitation-flow"></span>एक्सप्लॉइटेशन की प्रक्रिया

### <span class="translation-source-anchor" id="1-create-the-attacker-controlled-smb-transport"></span>1. हमलावर-नियंत्रित SMB ट्रांसपोर्ट बनाएँ

किसी ऊँचे पोर्ट पर SMB सर्वर चलाएँ और Windows से उससे कनेक्ट करवाएँ:

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

सर्वर आपके नियंत्रण में मौजूद कोई भी क्रेडेंशियल जोड़ी स्वीकार कर सकता है, उदाहरण के लिए `user:user`। इस चरण का उद्देश्य अभी विशेषाधिकार बढ़ाना नहीं, बल्कि Windows SMB क्लाइंट से आपके लिसनर तक एक पुनः इस्तेमाल किया जा सकने वाला TCP कनेक्शन खुलवाना और बनाए रखना है।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2-coerce-a-privileged-service-to-the-same-unc-path"></span>2. किसी विशेषाधिकार-प्राप्त सेवा को उसी UNC पाथ पर जाने के लिए बाध्य करें

**PetitPotam** जैसे coercion primitive का इस्तेमाल करके **उसी** `\\192.168.56.3\share` पाथ पर अनुरोध भेजें। यदि बाध्य किया गया क्लाइंट विशेषाधिकार-प्राप्त है और लक्ष्य का नाम स्थानीय है (`localhost` या कोई स्थानीय IP/होस्ट), तो Windows **NTLM स्थानीय प्रमाणीकरण** करता है।

TCP कनेक्शन का दोबारा इस्तेमाल होने के कारण, विशेषाधिकार-प्राप्त NTLM एक्सचेंज सीधे असली स्थानीय SMB सर्वर तक जाने के बजाय हमलावर की SMB सेवा तक पहुँचता है।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="3-relay-the-privileged-authentication-back-to-local-smb"></span>3. विशेषाधिकार-प्राप्त प्रमाणीकरण को वापस स्थानीय SMB तक रिले करें

हमलावर-नियंत्रित SMB सेवा विशेषाधिकार-प्राप्त NTLM एक्सचेंज को `ntlmrelayx.py` तक फ़ॉरवर्ड करती है, जो उसे मशीन के असली SMB लिसनर तक रिले करके `NT AUTHORITY\SYSTEM` के रूप में एक सत्र हासिल करता है।<sup>[[1]](#references)</sup>

प्रकाशित लेख में इस्तेमाल किए गए आम टूल:<sup>[[1]](#references)</sup>

- दोबारा इस्तेमाल किए गए TCP कनेक्शन पर विशेषाधिकार-प्राप्त प्रमाणीकरण प्राप्त करने के लिए कस्टम पोर्ट पर `smbserver.py`
- कैप्चर किए गए NTLM को स्थानीय SMB तक रिले करने के लिए `ntlmrelayx.py`
- विशेषाधिकार-प्राप्त प्रमाणीकरण को बाध्य करने के लिए `PetitPotam.exe` या कोई अन्य coercion primitive

## <span class="translation-source-anchor" id="operator-notes"></span>ऑपरेटर के लिए नोट्स

- यह **स्थानीय विशेषाधिकार वृद्धि** की तकनीक है, कोई सामान्य रिमोट रिले तरकीब नहीं<sup>[[1]](#references)</sup>
- हमलावर-नियंत्रित SMB सेवा को शेयर माउंट के लिए मूल रूप से इस्तेमाल किए गए **उसी TCP कनेक्शन** पर विशेषाधिकार-प्राप्त प्रमाणीकरण संभालना होगा<sup>[[1]](#references)</sup>
- यदि ज़बरन किया गया एक्सेस **अलग शेयर पथ** तक पहुँचता है, तो Windows एक अलग कनेक्शन स्थापित कर सकता है और यह कड़ी टूट जाती है<sup>[[1]](#references)</sup>
- SMB साइनिंग की आवश्यकताएँ रिले को विफल कर सकती हैं, भले ही मनमाने पोर्ट वाला चरण काम करे<sup>[[1]](#references)</sup>
- यदि आपके पास केवल Kerberos सामग्री है या आप स्थानीय NTLM को बाध्य नहीं कर सकते, तो यह विशिष्ट तरीका पर्याप्त नहीं है<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="detection-and-hardening"></span>पहचान और सुरक्षा-कठोरता

- **मार्च 2026 पैच मंगलवार** से **CVE-2026-24294** का पैच लागू करें<sup>[[4]](#references)</sup>
- **गैर-डिफ़ॉल्ट SMB पोर्ट** का उपयोग करने वाले `net use` या `New-SmbMapping` पर नज़र रखें<sup>[[1]](#references)</sup>
- वर्कस्टेशन या सर्वर से **उच्च TCP पोर्ट** पर जाने वाले असामान्य आउटबाउंड SMB पर अलर्ट करें<sup>[[1]](#references)</sup>
- **EFSRPC / PetitPotam-शैली** के ट्रिगर जैसे ज़बरन प्रमाणीकरण के अवसरों की समीक्षा करें<sup>[[1]](#references)</sup>
- जहाँ संभव हो, SMB साइनिंग लागू करें; Synacktiv ने विशेष रूप से बताया है कि इससे Windows 11 24H2 पर उनका रिले रुक गया था<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Synacktiv - SYSTEM शेल के लिए Windows प्रमाणीकरण रिफ्लेक्शन मिटिगेशन को बायपास करना - भाग 1](https://www.synacktiv.com/en/publications/bypassing-windows-authentication-reflection-mitigations-for-system-shells-part-1.html)
- [2] [Microsoft Learn - Windows Server 2025 के लिए वैकल्पिक SMB पोर्ट कॉन्फ़िगर करना](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ports)
- [3] [Microsoft Learn - WNetAddConnection4W](https://learn.microsoft.com/en-us/windows/win32/api/winnetwk/nf-winnetwk-wnetaddconnection4w)
- [4] [MSRC - CVE-2026-24294](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-24294)

{{#include ../../banners/hacktricks-training.md}}
