# <span class="translation-source-anchor" id="secure-desktop-accessibility-registry-propagation-lpe-regpwn"></span>सिक्योर डेस्कटॉप ऐक्सेसिबिलिटी रजिस्ट्री प्रोपेगेशन LPE (RegPwn)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>अवलोकन

यह पृष्ठ **फ़िक्स से पहले के व्यवहार** का वर्णन करता है: MDSec ने बताया कि RegPwn को **मार्च 2026 के पैच ट्यूज़डे अपडेट** में ठीक किया गया था।<sup>[[1]](#references)</sup>

Windows की ऐक्सेसिबिलिटी सुविधाएँ उपयोगकर्ता कॉन्फ़िगरेशन को HKCU में बनाए रखती हैं और उसे प्रति-सत्र HKLM स्थानों में पहुँचाती हैं। **सिक्योर डेस्कटॉप** पर जाने के दौरान (लॉक स्क्रीन या UAC प्रॉम्प्ट), **SYSTEM** घटक इन मानों को फिर से कॉपी करते हैं। यदि **प्रति-सत्र HKLM कुंजी उपयोगकर्ता द्वारा लिखने योग्य है**, तो वह एक विशेषाधिकार-प्राप्त लेखन बिंदु बन जाती है, जिसे **रजिस्ट्री सिम्बॉलिक लिंक** से दूसरी ओर मोड़ा जा सकता है, जिससे **मनमाने SYSTEM रजिस्ट्री लेखन** की सुविधा मिलती है।<sup>[[1]](#references)</sup>

RegPwn तकनीक इस प्रोपेगेशन शृंखला का दुरुपयोग करती है। इसमें एक छोटी रेस विंडो को `osk.exe` द्वारा उपयोग की जाने वाली फ़ाइल पर **ऑपर्च्यूनिस्टिक लॉक (oplock)** के ज़रिए स्थिर किया जाता है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="registry-propagation-chain-accessibility---secure-desktop"></span>रजिस्ट्री प्रोपेगेशन शृंखला (ऐक्सेसिबिलिटी -> सिक्योर डेस्कटॉप)

उदाहरण सुविधा: **ऑन-स्क्रीन कीबोर्ड** (`osk`)। इससे संबंधित स्थान हैं:

- **सिस्टम-व्यापी सुविधा सूची**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs`
- **प्रति-उपयोगकर्ता कॉन्फ़िगरेशन (उपयोगकर्ता द्वारा लिखने योग्य)**:
  - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
- **प्रति-सत्र HKLM कॉन्फ़िगरेशन (`winlogon.exe` द्वारा बनाया गया, उपयोगकर्ता द्वारा लिखने योग्य)**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- **LocalSystem प्रोफ़ाइल हाइव (SYSTEM संदर्भ)**:
  - `HKU\.DEFAULT\Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`

`HKU\.DEFAULT` **LocalSystem प्रोफ़ाइल हाइव** है, न कि नया उपयोगकर्ता प्रोफ़ाइल बनाने के लिए इस्तेमाल किया जाने वाला डिफ़ॉल्ट प्रोफ़ाइल टेम्पलेट (`C:\Users\Default\NTUSER.DAT`)।<sup>[[3]](#references)[[4]](#references)</sup>

सिक्योर डेस्कटॉप पर जाने के दौरान प्रोपेगेशन (सरलीकृत):

1. **उपयोगकर्ता `atbroker.exe`** , `HKCU\...\ATConfig\osk` को `HKLM\...\Session<session id>\ATConfig\osk` पर कॉपी करता है।
2. **SYSTEM `atbroker.exe`** , `HKLM\...\Session<session id>\ATConfig\osk` को `HKU\.DEFAULT\...\ATConfig\osk` पर कॉपी करता है।
3. **SYSTEM `osk.exe`** , `HKU\.DEFAULT\...\ATConfig\osk` को वापस `HKLM\...\Session<session id>\ATConfig\osk` पर कॉपी करता है।

यदि सत्र का HKLM सबट्री उपयोगकर्ता द्वारा लिखने योग्य है, तो चरण 2/3 ऐसी जगह के माध्यम से SYSTEM को लिखने की सुविधा देते हैं, जिसे उपयोगकर्ता बदल सकता है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-arbitrary-system-registry-write-via-registry-links"></span>प्रिमिटिव: रजिस्ट्री लिंक के ज़रिए मनमाना SYSTEM रजिस्ट्री लेखन

उपयोगकर्ता द्वारा लिखने योग्य प्रति-सत्र कुंजी को **रजिस्ट्री सिम्बॉलिक लिंक** से बदलें, जो हमलावर द्वारा चुने गए किसी गंतव्य की ओर इंगित करता हो। जब SYSTEM कॉपी करता है, तो वह लिंक का अनुसरण करता है और हमलावर-नियंत्रित मानों को मनमानी लक्ष्य कुंजी में लिखता है।

मुख्य विचार:

- पीड़ित का लेखन लक्ष्य (उपयोगकर्ता द्वारा लिखने योग्य):
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- हमलावर उस कुंजी को किसी अन्य कुंजी की ओर इंगित करने वाले **रजिस्ट्री लिंक** से बदल देता है।
- SYSTEM कॉपी करता है और हमलावर द्वारा चुनी गई कुंजी में SYSTEM अनुमतियों के साथ लिखता है।

इससे **मनमानी SYSTEM रजिस्ट्री में लिखने** की क्षमता मिलती है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="winning-the-race-window-with-oplocks"></span>Oplock के साथ रेस विंडो में जीतना

**SYSTEM `osk.exe`** के शुरू होने और प्रति-सत्र कुंजी में लिखने के बीच समय की एक छोटी-सी विंडो होती है। इसे भरोसेमंद बनाने के लिए, एक्सप्लॉइट यहाँ **oplock** लगाता है:

```
C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml
```

Oplock ट्रिगर होने पर, हमलावर प्रति-सत्र HKLM कुंजी को रजिस्ट्री लिंक से बदल देता है, SYSTEM को लिखने देता है, फिर लिंक हटा देता है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="example-exploitation-flow-high-level"></span>एक्सप्लॉइटेशन का उदाहरण प्रवाह (उच्च स्तर पर)

1. एक्सेस टोकन से वर्तमान **सेशन ID** प्राप्त करें।
2. एक छिपा हुआ `osk.exe` इंस्टेंस शुरू करें और थोड़ी देर प्रतीक्षा करें (ताकि oplock ट्रिगर हो सके)।
3. हमलावर-नियंत्रित मान यहाँ लिखें:
   - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
4. `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml` पर एक **oplock** सेट करें।
5. **Secure Desktop** ट्रिगर करें (`LockWorkstation()`), जिससे SYSTEM `atbroker.exe` / `osk.exe` शुरू हों।
6. Oplock ट्रिगर होने पर, `HKLM\...\Session<session id>\ATConfig\osk` को किसी भी मनमाने लक्ष्य के **रजिस्ट्री लिंक** से बदलें।
7. SYSTEM की कॉपी पूरी होने के लिए थोड़ी देर प्रतीक्षा करें, फिर लिंक हटा दें।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="converting-the-primitive-to-system-execution"></span>इस क्षमता को SYSTEM निष्पादन में बदलना

एक सीधा तरीका है **सेवा कॉन्फ़िगरेशन** मान (उदाहरण के लिए, `ImagePath`) को ओवरराइट करना और फिर सेवा शुरू करना। RegPwn PoC, **`msiserver`** का `ImagePath` ओवरराइट करता है और **MSI COM object** का इंस्टेंस बनाकर इसे ट्रिगर करता है, जिसके परिणामस्वरूप **SYSTEM** कोड निष्पादन होता है।<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="related"></span>संबंधित

UAC एलिवेशन प्रॉम्प्ट नियंत्रित करने वाली नीतियों के लिए, [UAC - उपयोगकर्ता खाता नियंत्रण](../authentication-credentials-uac-and-efs/uac-user-account-control.md#uac) देखें।

Secure Desktop / UIAccess के अन्य व्यवहारों के लिए, देखें:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [2] [RegPwn PoC](https://github.com/mdsecactivebreach/RegPwn)
- [3] [.Default उपयोगकर्ता डिफ़ॉल्ट उपयोगकर्ता नहीं है - The Old New Thing](https://devblogs.microsoft.com/oldnewthing/20070302-00/?p=27783)
- [4] [CopyProfile का उपयोग करके डिफ़ॉल्ट उपयोगकर्ता प्रोफ़ाइल को अनुकूलित करें - Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/customize-the-default-user-profile-by-using-copyprofile?view=windows-11)

{{#include ../../banners/hacktricks-training.md}}
