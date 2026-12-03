# <span class="translation-source-anchor" id="kerberos-authentication"></span>Kerberos प्रमाणीकरण

{{#include ../../banners/hacktricks-training.md}}

नीचे संक्षेप में बताए गए एक्सचेंजों का प्रोटोकॉल-स्तरीय विवरण देखने के लिए, Tarlogic का Kerberos लेख देखें।<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="tldr-for-attackers"></span>हमलावरों के लिए संक्षेप में
- Kerberos, AD का डिफ़ॉल्ट प्रमाणीकरण प्रोटोकॉल है; पार्श्व गति की ज़्यादातर शृंखलाएँ इससे होकर गुजरती हैं।
- इसे **ऑपरेटर के तीन चरणों** में समझें:<sup>[[3]](#references)</sup>
  - **AS-REQ / AS-REP** → **TGT** पाने के लिए पासवर्ड/हैश/प्रमाणपत्र। यहीं **AS-REP रोस्टिंग**, **ओवर-पास-द-हैश / पास-द-की**, और **PKINIT** आते हैं।
  - **TGS-REQ / TGS-REP** → **सेवा टिकट** पाने के लिए TGT का उपयोग करें। यहीं **Kerberoasting**, **S4U का दुरुपयोग**, **डेलिगेशन का दुरुपयोग**, और **टिकट गढ़ने की अधिकांश तकनीकें** प्रासंगिक होती हैं।
  - **AP-REQ / AP-REP** → सेवा को टिकट प्रस्तुत करें। यहीं **पास-द-टिकट** और सेवा-विशिष्ट पार्श्व गति होती है।
- व्यावहारिक चीटशीट (AS-REP/Kerberoasting, टिकट फ़र्ज़ीकरण, डेलिगेशन का दुरुपयोग आदि) के लिए देखें:
{{#ref}}
../../network-services-pentesting/pentesting-kerberos-88/README.md
{{#endref}}
- इस पृष्ठ को **अवलोकन / “हाल में क्या बदला”** वाली अनुक्रमणिका के रूप में इस्तेमाल करें, फिर इनके समर्पित पृष्ठों पर जाएँ: [Kerberoast](kerberoast.md), [संसाधन-आधारित प्रतिबंधित डेलिगेशन](resource-based-constrained-delegation.md), [AD प्रमाणपत्र / PKINIT का दुरुपयोग](ad-certificates.md), या [BadSuccessor / dMSA का दुरुपयोग](acl-persistence-abuse/BadSuccessor.md)।

## <span class="translation-source-anchor" id="fresh-attack-notes-2024-2026"></span>नए हमले संबंधी नोट्स (2024-2026)
- **RC4 को सख़्त करने से डिफ़ॉल्ट बदले, Kerberos नहीं** – आधुनिक DC हार्डनिंग उन खातों के लिए **डिफ़ॉल्ट माने जाने वाले एन्क्रिप्शन प्रकारों** पर केंद्रित है, जो स्पष्ट रूप से `msDS-SupportedEncryptionTypes` सेट **नहीं** करते। 2026 के रोलआउट के बाद, पैच किए गए DC पर ऐसे खातों में तेज़ी से **केवल AES** डिफ़ॉल्ट हो रहा है, इसलिए आँख मूँदकर `/rc4` मानकर Kerberoast करने की धारणाएँ अधिक बार विफल होती हैं। हालाँकि, **स्पष्ट रूप से RC4-सक्षम सेवा खाते ऑफ़लाइन क्रैकिंग के लिए अब भी बेहतरीन लक्ष्य हैं**।<sup>[[1]](#references)</sup>
- **गढ़े हुए टिकटों के लिए PAC सत्यापन लागू करना महत्वपूर्ण है** – 2024 में PAC हस्ताक्षर को सख़्त करने के बाद **golden/diamond/sapphire/extraSID-शैली के दुरुपयोग** के लिए अधिक यथार्थवादी PAC डेटा और सही हस्ताक्षर-संदर्भ की ज़रूरत होती है। बिना पैच वाले डोमेन या संगतता/ऑडिट-शैली की तैनाती पर छोड़े गए डोमेन अब भी आसान लक्ष्य बने रहते हैं।<sup>[[2]](#references)</sup>
- **प्रमाणपत्र-आधारित Kerberos में दो बार बदलाव हुआ**:
  - **मज़बूत प्रमाणपत्र बाइंडिंग** (KB5014754 की समय-सीमा) पूरी तरह से लागू वातावरणों में प्रमाणपत्र और खाते की लापरवाही से की गई मैपिंग को कम भरोसेमंद बनाती है।
  - **CVE-2025-26647** ने प्रमाणपत्र के Subject Key Identifier का उपयोग करने वाली `altSecurityIdentities` मैपिंग पर सुरक्षा की एक और परत जोड़ी। इसलिए, पास-द-सर्टिफिकेट और उससे जुड़े प्रमाणपत्र-आधारित तरीकों का आकलन करते समय पैच स्तर, प्रवर्तन या ऑडिट स्थिति, और स्पष्ट मैपिंग कॉन्फ़िगरेशन महत्वपूर्ण हैं।<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup> PKINIT के लिए, KDC प्रमाणपत्र पथ को भी सत्यापित करता है और जाँचता है कि जारीकर्ता NTAuth स्टोर के ज़रिए विश्वसनीय है।<sup>[[8]](#references)</sup>
- **डोमेन-पार / फ़ॉरेस्ट-पार डेलिगेशन का दुरुपयोग अब भी व्यापक है** – Windows आधुनिक क्रॉस-रियल्म **S4U2Self/S4U2Proxy** फ़्लो का समर्थन करता है, इसलिए किसी दूसरे डोमेन में लिखे जा सकने वाले डेलिगेशन एट्रिब्यूट अब भी मूल्यवान हैं। आम तौर पर रुकावट टूलिंग की सटीकता और ट्रस्ट/नीति संबंधी बारीकियाँ होती हैं, प्रोटोकॉल का समर्थन नहीं।
- **रिकर्सिव मल्टी-डोमेन RBCD परिचालन की दृष्टि से महत्वपूर्ण है** – 3 या अधिक डोमेन वाले फ़ॉरेस्ट में, **S4U2Self/S4U2Proxy** ट्रस्ट रेफ़रल के ज़रिए रिकर्स कर सकता है, और **SPN-विहीन** दुरुपयोग के लिए अंतिम **`S4U2Self+U2U`** हॉप के साथ RC4-निर्भर टिकट हैंडलिंग की ज़रूरत पड़ सकती है। [संसाधन-आधारित सीमित डेलिगेशन](resource-based-constrained-delegation.md) देखें।<sup>[[4]](#references)</sup>
- **Windows Server 2025 में डेलिगेटेड मैनेज्ड सर्विस अकाउंट (dMSA) और उनका माइग्रेशन लॉजिक आया।** अगर 2025 डोमेन में आपको OU या सर्विस-अकाउंट ऑब्जेक्ट पर डेलिगेटेड अधिकार दिखें, तो इसे “बस एक और gMSA” मानने के बजाय समर्पित [BadSuccessor पेज](acl-persistence-abuse/BadSuccessor.md) देखें।<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="fast-operator-checks-in-modern-domains"></span>आधुनिक डोमेन में ऑपरेटरों के लिए त्वरित जाँच

Kerberos हमले का रास्ता चुनने से पहले, चार सवालों के तुरंत जवाब दें:

1. **कौन-से खाते अब भी RC4 के अनुकूल हैं?**
2. **किन उपयोगकर्ताओं के लिए प्री-ऑथ आवश्यक नहीं है?**
3. **किन ऑब्जेक्ट में डेलिगेशन के दुरुपयोग की गुंजाइश है?**
4. **डोमेन के कौन-से हिस्से हाल के सुरक्षा सुदृढ़ीकरण को लागू करने के लिए पर्याप्त नए हैं?**

```powershell
# 1) Service accounts explicitly pinned to RC4 / legacy etypes
Get-ADObject -LDAPFilter '(|(msDS-SupportedEncryptionTypes=4)(msDS-SupportedEncryptionTypes=12))' \
  -Properties samAccountName,servicePrincipalName,msDS-SupportedEncryptionTypes

# 2) Service accounts with no explicit etype config
#    (these increasingly inherit AES-only defaults on patched 2026 DCs)
Get-ADObject -LDAPFilter '(&(servicePrincipalName=*)(!(msDS-SupportedEncryptionTypes=*)))' \
  -Properties samAccountName,servicePrincipalName

# 3) AS-REP roastable users
Get-ADUser -LDAPFilter '(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=4194304))' \
  -Properties userAccountControl

# 4) Delegation hot spots
Get-ADComputer -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' \
  -Properties msDS-AllowedToActOnBehalfOfOtherIdentity
Get-ADObject -LDAPFilter '(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(userAccountControl:1.2.840.113556.1.4.803:=16777216))' \
  -Properties samAccountName,servicePrincipalName,userAccountControl

# 5) DC-side RC4 hardening / compatibility clues
Get-WinEvent -LogName System | Where-Object {
  $_.ProviderName -eq 'Microsoft-Windows-Kerberos-Key-Distribution-Center' -and $_.Id -in 201..209
}
```

व्यावहारिक अर्थ:
- अगर **दिलचस्प SPN खाते स्पष्ट रूप से RC4-सक्षम हैं**, तो Kerberoasting सस्ता और तेज़ बना रहता है।
- अगर ज़्यादातर सर्विस खातों में **कोई स्पष्ट etype कॉन्फ़िगरेशन नहीं है**, तो अपडेट किए गए 2026 DCs पर **केवल AES** व्यवहार की अपेक्षा करें और धीमी ऑफ़लाइन क्रैकिंग या किसी दूसरे रास्ते की योजना बनाएँ।
- अगर **RBCD / KCD / अनियंत्रित डेलिगेशन** मौजूद है, तो S4U अक्सर ब्रूट-फ़ोर्स से बेहतर होता है।
- अगर **सर्टिफ़िकेट ऑथेंटिकेशन** शामिल है, तो याद रखें कि PKINIT का रास्ता विफल होने का **यह ज़रूरी नहीं** कि सर्टिफ़िकेट बेकार हो; कई परिवेशों में वही सर्टिफ़िकेट अब भी **Schannel/LDAPS** दुरुपयोग के लिए काम करता है ([AD सर्टिफ़िकेट / PKINIT दुरुपयोग](ad-certificates.md) देखें)।

## <span class="translation-source-anchor" id="common-kerberos-errors-that-change-the-attack-plan"></span>Kerberos की आम त्रुटियाँ जो हमले की योजना बदल देती हैं
- **`KDC_ERR_ETYPE_NOTSUPP`** → लक्ष्य खाता / DC आपके माँगे हुए एन्क्रिप्शन प्रकार का उपयोग नहीं करेगा। केवल RC4 के साथ फिर से प्रयास करना बंद करें; **AES कुंजियाँ** दें या इसके बजाय **AES** रोस्ट सामग्री माँगें।
- **`KRB_AP_ERR_MODIFIED`** → संभवतः आपके पास **गलत सर्विस कुंजी**, **गलत SPN**, या ऐसा फ़र्ज़ी टिकट है जो वास्तव में उसे डिक्रिप्ट करने वाले सर्विस खाते से मेल नहीं खाता।
- **`KRB_AP_ERR_SKEW`** → आपका समय गलत है। किसी और चीज़ की जाँच करने से पहले DC के साथ समय सिंक करें।
- S4U / डेलिगेशन फ़्लो के दौरान **`KDC_ERR_BADOPTION`** → अक्सर इसका मतलब **संवेदनशील/डेलिगेशन-अयोग्य उपयोगकर्ता**, गलत डेलिगेशन मॉडल, या **क्लासिक KCD** के तहत ऐसा करने की कोशिश है जहाँ केवल **RBCD** ही नॉन-फ़ॉरवर्डेबल S4U2Self टिकट स्वीकार करेगा।

## <span class="translation-source-anchor" id="references"></span>संदर्भ
- [1] [Microsoft Learn - Kerberos में RC4 के उपयोग का पता लगाएँ और उसे सुधारें](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [2] [Microsoft Support - Windows सुरक्षा सुदृढ़ीकरण के नवीनतम दिशानिर्देश और प्रमुख तिथियाँ](https://support.microsoft.com/en-us/topic/latest-windows-hardening-guidance-and-key-dates-eb1bd411-f68c-4d74-a4e1-456721a6551b)
- [3] [Kerberos (I): Kerberos कैसे काम करता है? – सिद्धांत](https://www.tarlogic.com/en/blog/how-kerberos-works/)
- [4] [Synacktiv - क्रॉस-डोमेन और क्रॉस-फ़ॉरेस्ट परिवेशों में RBCD का दोहन: भाग 2](https://www.synacktiv.com/publications/exploiter-la-rbcd-en-environnements-cross-domain-cross-forest-partie-2)
- [5] [Microsoft सहायता - KB5014754 प्रमाणपत्र-आधारित प्रमाणीकरण में बदलाव](https://support.microsoft.com/help/5014754)
- [6] [Microsoft - CVE-2025-26647 Kerberos प्रमाणपत्र मैपिंग की भेद्यता](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-26647)
- [7] [Microsoft Learn - Delegated Managed Service Accounts का अवलोकन](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview)
- [8] [Microsoft Learn - स्मार्ट-कार्ड प्रमाणपत्र आवश्यकताएँ और KDC सत्यापन](https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-certificate-requirements-and-enumeration)

{{#include ../../banners/hacktricks-training.md}}
