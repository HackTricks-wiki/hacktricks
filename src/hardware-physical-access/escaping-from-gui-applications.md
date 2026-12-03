# <span class="translation-source-anchor" id="escaping-from-kiosks"></span>KIOSKs से बाहर निकलना

{{#include ../banners/hacktricks-training.md}}

---

## <span class="translation-source-anchor" id="check-physical-device"></span>भौतिक डिवाइस की जाँच करें

| घटक    | कार्रवाई                                                             |
| ------------ | ------------------------------------------------------------------ |
| पावर बटन | डिवाइस को बंद करके फिर से चालू करने से स्टार्ट स्क्रीन दिखाई दे सकती है    |
| पावर केबल  | जाँचें कि थोड़ी देर के लिए बिजली कटने पर डिवाइस रीबूट होता है या नहीं |
| USB पोर्ट    | अधिक शॉर्टकट वाली भौतिक कीबोर्ड कनेक्ट करें                      |
| ईथरनेट     | नेटवर्क स्कैन या स्निफ़िंग से आगे का शोषण संभव हो सकता है           |

## <span class="translation-source-anchor" id="check-for-possible-actions-inside-the-gui-application"></span>GUI एप्लिकेशन के भीतर संभावित कार्रवाइयों की जाँच करें

**सामान्य डायलॉग** वे विकल्प हैं जिनसे **फ़ाइल सहेजी** या **फ़ाइल खोली** जाती है, फ़ॉन्ट या रंग चुना जाता है... इनमें से अधिकांश **एक्सप्लोरर की पूरी कार्यक्षमता प्रदान करते** हैं। इसका अर्थ है कि यदि आप इन विकल्पों तक पहुँच सकते हैं, तो आप एक्सप्लोरर की सुविधाओं तक पहुँच पाएँगे:

- बंद करें/इस रूप में बंद करें
- खोलें/इसके साथ खोलें
- प्रिंट करें
- Export/Import
- खोजें
- स्कैन करें

आपको जाँचना चाहिए कि क्या आप:

- फ़ाइलों में बदलाव कर सकते हैं या नई फ़ाइलें बना सकते हैं
- सिम्बॉलिक लिंक बना सकते हैं
- प्रतिबंधित क्षेत्रों तक पहुँच प्राप्त कर सकते हैं
- अन्य ऐप चला सकते हैं

### <span class="translation-source-anchor" id="command-execution"></span>कमांड निष्पादन

शायद **`Open with` विकल्प का उपयोग करके** आप किसी प्रकार का शेल खोल/निष्पादित कर सकते हैं।

#### <span class="translation-source-anchor" id="windows"></span>विंडोज़

उदाहरण के लिए _cmd.exe, command.com, Powershell/Powershell ISE, mmc.exe, at.exe, taskschd.msc..._ ऐसे और बाइनरी खोजें जिनका उपयोग कमांड निष्पादित करने (और अप्रत्याशित कार्रवाइयाँ करने) के लिए किया जा सकता है: [https://lolbas-project.github.io/](https://lolbas-project.github.io)

#### \*NIX \_\_

_bash, sh, zsh..._ और जानकारी यहाँ: [https://gtfobins.github.io/](https://gtfobins.github.io)

## <span class="translation-source-anchor" id="windows-1"></span>विंडोज़

### <span class="translation-source-anchor" id="bypassing-path-restrictions"></span>पथ प्रतिबंधों को दरकिनार करना

- **पर्यावरण चर**: ऐसे कई पर्यावरण चर हैं जो किसी पथ की ओर संकेत करते हैं
- **अन्य प्रोटोकॉल**: _about:, data:, ftp:, file:, mailto:, news:, res:, telnet:, view-source:_
- **प्रतीकात्मक लिंक**
- **शॉर्टकट**: CTRL+N (नया सत्र खोलें), CTRL+R (कमांड निष्पादित करें), CTRL+SHIFT+ESC (टास्क मैनेजर), Windows+E (एक्सप्लोरर खोलें), CTRL-B, CTRL-I (पसंदीदा), CTRL-H (इतिहास), CTRL-L, CTRL-O (फ़ाइल/खोलें संवाद), CTRL-P (प्रिंट संवाद), CTRL-S (इस रूप में सहेजें)
  - छिपा हुआ प्रशासनिक मेनू: CTRL-ALT-F8, CTRL-ESC-F9
- **शेल URI**: _shell:Administrative Tools, shell:DocumentsLibrary, shell:Librariesshell:UserProfiles, shell:Personal, shell:SearchHomeFolder, shell:Systemshell:NetworkPlacesFolder, shell:SendTo, shell:UsersProfiles, shell:Common Administrative Tools, shell:MyComputerFolder, shell:InternetFolder_
- **UNC पथ**: साझा फ़ोल्डरों से कनेक्ट करने के पथ। आपको स्थानीय मशीन के C$ से कनेक्ट करने का प्रयास करना चाहिए ("\\\127.0.0.1\c$\Windows\System32")
  - **अन्य UNC पथ:**

| UNC                       | UNC            | UNC                  |
| ------------------------- | -------------- | -------------------- |
| %ALLUSERSPROFILE%         | %APPDATA%      | %CommonProgramFiles% |
| %COMMONPROGRAMFILES(x86)% | %COMPUTERNAME% | %COMSPEC%            |
| %HOMEDRIVE%               | %HOMEPATH%     | %LOCALAPPDATA%       |
| %LOGONSERVER%             | %PATH%         | %PATHEXT%            |
| %ProgramData%             | %ProgramFiles% | %ProgramFiles(x86)%  |
| %PROMPT%                  | %PSModulePath% | %Public%             |
| %SYSTEMDRIVE%             | %SYSTEMROOT%   | %TEMP%               |
| %TMP%                     | %USERDOMAIN%   | %USERNAME%           |
| %USERPROFILE%             | %WINDIR%       |                      |

### <span class="translation-source-anchor" id="restricted-desktop-breakouts-citrixrdsvdi"></span>प्रतिबंधित डेस्कटॉप से बाहर निकलने के रास्ते (Citrix/RDS/VDI)

- **डायलॉग बॉक्स के ज़रिए नेविगेट करना**: *खोलें/सहेजें/फ़ाइल में प्रिंट करें* डायलॉग को Explorer के हल्के विकल्प की तरह इस्तेमाल करें। फ़ाइलनाम फ़ील्ड में `*.*` / `*.exe` आज़माएँ, फ़ोल्डरों पर राइट-क्लिक करके **नई विंडो में खोलें** चुनें, और नेविगेशन का दायरा बढ़ाने के लिए **गुण → फ़ाइल का स्थान खोलें** का उपयोग करें।<sup>[[1]](#references)</sup>
- **डायलॉग से निष्पादन पथ बनाएँ**: एक नई फ़ाइल बनाएँ और उसका नाम बदलकर `.CMD` या `.BAT` रखें, या `%WINDIR%\System32` (या किसी विशिष्ट बाइनरी, जैसे `%WINDIR%\System32\cmd.exe`) की ओर संकेत करने वाला शॉर्टकट बनाएँ।
- **शेल लॉन्च के वैकल्पिक तरीके**: यदि आप `cmd.exe` तक ब्राउज़ कर सकते हैं, तो प्रॉम्प्ट लॉन्च करने के लिए किसी भी फ़ाइल को उस पर **खींचकर छोड़ें**। यदि टास्क मैनेजर उपलब्ध है (`CTRL+SHIFT+ESC`), तो **नया कार्य चलाएँ** का उपयोग करें।
- **टास्क शेड्यूलर से बचाव**: यदि इंटरैक्टिव शेल ब्लॉक हैं, लेकिन शेड्यूलिंग की अनुमति है, तो `cmd.exe` चलाने के लिए एक टास्क बनाएँ (GUI `taskschd.msc` या `schtasks.exe`)।
- **कमज़ोर अनुमति-सूचियाँ**: यदि **फ़ाइलनाम/एक्सटेंशन** के आधार पर निष्पादन की अनुमति है, तो अपने पेलोड का नाम बदलकर अनुमति-प्राप्त नाम रखें। यदि **डायरेक्टरी** के आधार पर अनुमति है, तो पेलोड को किसी अनुमति-प्राप्त प्रोग्राम फ़ोल्डर में कॉपी करें और वहीं चलाएँ।
- **लिखने योग्य स्टेजिंग पथ खोजें**: `%TEMP%` से शुरुआत करें और Sysinternals AccessChk से लिखने योग्य फ़ोल्डरों की सूची बनाएँ।

```cmd
echo %TEMP%
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
```

- **अगला कदम**: यदि आपको शेल मिल जाता है, तो Windows LPE चेकलिस्ट पर जाएँ:
{{#ref}}
../windows-hardening/checklist-windows-privilege-escalation.md
{{#endref}}

### <span class="translation-source-anchor" id="download-your-binaries"></span>अपने बाइनरी डाउनलोड करें

कंसोल: [https://sourceforge.net/projects/console/](https://sourceforge.net/projects/console/)\
एक्सप्लोरर: [https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/](https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/)\
रजिस्ट्री संपादक: [https://sourceforge.net/projects/uberregedit/](https://sourceforge.net/projects/uberregedit/)

### <span class="translation-source-anchor" id="accessing-filesystem-from-the-browser"></span>ब्राउज़र से फ़ाइल सिस्टम तक पहुँचना

| PATH                | PATH              | PATH               | PATH                |
| ------------------- | ----------------- | ------------------ | ------------------- |
| File:/C:/windows    | File:/C:/windows/ | फ़ाइल:/C:/windows\\ | फ़ाइल:/C:\windows    |
| फ़ाइल:/C:\windows\\  | फ़ाइल:/C:\windows/ | File://C:/windows  | File://C:/windows/  |
| फ़ाइल://C:/windows\\ | फ़ाइल://C:\windows | फ़ाइल://C:\windows/ | फ़ाइल://C:\windows\\ |
| C:/windows          | C:/windows/       | C:/windows\\       | C:\windows          |
| C:\windows\\        | C:\windows/       | %WINDIR%           | %TMP%               |
| %TEMP%              | %SYSTEMDRIVE%     | %SYSTEMROOT%       | %APPDATA%           |
| %HOMEDRIVE%         | %HOMESHARE        |                    | <p><br></p>         |

### <span class="translation-source-anchor" id="shortcuts"></span>शॉर्टकट

- स्टिकी कीज़ – SHIFT 5 बार दबाएँ
- माउस कीज़ – SHIFT+ALT+NUMLOCK
- उच्च कंट्रास्ट – SHIFT+ALT+PRINTSCN
- टॉगल कीज़ – NUMLOCK को 5 सेकंड तक दबाए रखें
- फ़िल्टर कीज़ – दायाँ SHIFT 12 सेकंड तक दबाए रखें
- WINDOWS+F1 – Windows खोज
- WINDOWS+D – डेस्कटॉप दिखाएँ
- WINDOWS+E – Windows Explorer लॉन्च करें
- WINDOWS+R – चलाएँ
- WINDOWS+U – पहुँच-योग्यता केंद्र
- WINDOWS+F – खोजें
- SHIFT+F10 – संदर्भ मेनू
- CTRL+SHIFT+ESC – कार्य प्रबंधक
- CTRL+ALT+DEL – Windows के नए संस्करणों में स्प्लैश स्क्रीन
- F1 – सहायता F3 – खोज
- F6 – पता बार
- F11 – Internet Explorer में पूर्ण स्क्रीन टॉगल करें
- CTRL+H – Internet Explorer का इतिहास
- CTRL+T – Internet Explorer – नया टैब
- CTRL+N – Internet Explorer – नया पेज
- CTRL+O – फ़ाइल खोलें
- CTRL+S – सहेजें CTRL+N – नया RDP / Citrix

### <span class="translation-source-anchor" id="swipes"></span>स्वाइप

- सभी खुली हुई Windows देखने के लिए बाईं ओर से दाईं ओर स्वाइप करें। इससे KIOSK ऐप छोटा हो जाएगा और आप सीधे पूरे OS तक पहुँच सकेंगे;
- Action Center खोलने के लिए दाईं ओर से बाईं ओर स्वाइप करें। इससे KIOSK ऐप छोटा हो जाएगा और आप सीधे पूरे OS तक पहुँच सकेंगे;
- पूर्ण स्क्रीन मोड में खुले ऐप का शीर्षक बार दिखाने के लिए ऊपर के किनारे से अंदर की ओर स्वाइप करें;
- पूर्ण स्क्रीन ऐप में टास्कबार दिखाने के लिए नीचे से ऊपर की ओर स्वाइप करें।

### <span class="translation-source-anchor" id="internet-explorer-tricks"></span>Internet Explorer की तरकीबें

#### <span class="translation-source-anchor" id="image-toolbar"></span>'इमेज टूलबार'

यह एक टूलबार है, जो किसी इमेज पर क्लिक करने पर उसके ऊपरी-बाएँ हिस्से में दिखाई देता है। आप Explorer में सहेजें, प्रिंट करें, मेल करें और "मेरी तस्वीरें" खोलें जैसे विकल्प इस्तेमाल कर सकेंगे। Kiosk में Internet Explorer का उपयोग होना चाहिए।

#### <span class="translation-source-anchor" id="shell-protocol"></span>Shell प्रोटोकॉल

Explorer दृश्य पाने के लिए ये URL टाइप करें:

- `shell:Administrative Tools`
- `shell:DocumentsLibrary`
- `shell:Libraries`
- `shell:UserProfiles`
- `shell:Personal`
- `shell:SearchHomeFolder`
- `shell:NetworkPlacesFolder`
- `shell:SendTo`
- `shell:UserProfiles`
- `shell:Common Administrative Tools`
- `shell:MyComputerFolder`
- `shell:InternetFolder`
- `Shell:Profile`
- `Shell:ProgramFiles`
- `Shell:System`
- `Shell:ControlPanelFolder`
- `Shell:Windows`
- `shell:::{21EC2020-3AEA-1069-A2DD-08002B30309D}` --> नियंत्रण कक्ष
- `shell:::{20D04FE0-3AEA-1069-A2D8-08002B30309D}` --> मेरा कंप्यूटर
- `shell:::{{208D2C60-3AEA-1069-A2D7-08002B30309D}}` --> मेरे नेटवर्क स्थान
- `shell:::{871C5380-42A0-1069-A2EA-08002B30309D}` --> इंटरनेट एक्सप्लोरर

### <span class="translation-source-anchor" id="show-file-extensions"></span>फ़ाइल एक्सटेंशन दिखाएँ

अधिक जानकारी के लिए यह पेज देखें: [https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="browsers-tricks"></span>ब्राउज़र की तरकीबें

iKat के बैकअप संस्करण:

[http://swin.es/k/](http://swin.es/k/)\
[http://www.ikat.kronicd.net/](http://www.ikat.kronicd.net)

JavaScript का उपयोग करके एक सामान्य डायलॉग बनाएँ और फ़ाइल एक्सप्लोरर तक पहुँचें: `document.write('<input/type=file>')`<sup>[[2]](#references)</sup>\
स्रोत: https://medium.com/@Rend\_/give-me-a-browser-ill-give-you-a-shell-de19811defa0

## iPad

### <span class="translation-source-anchor" id="gestures-and-bottoms"></span>जेस्चर और बटन

- चार (या पाँच) उँगलियों से ऊपर की ओर स्वाइप करें / होम बटन पर दो बार टैप करें: मल्टीटास्क दृश्य देखने और ऐप बदलने के लिए
- चार या पाँच उँगलियों से किसी भी दिशा में स्वाइप करें: अगले/पिछले ऐप पर जाने के लिए
- पाँच उँगलियों से स्क्रीन को पिंच करें / होम बटन दबाएँ / स्क्रीन के निचले किनारे से एक उँगली को तेज़ी से ऊपर की ओर स्वाइप करें: होम स्क्रीन पर जाने के लिए
- स्क्रीन के निचले किनारे से एक उँगली को केवल 1–2 इंच तक (धीरे) स्वाइप करें: डॉक दिखाई देगा
- डिस्प्ले के ऊपर से एक उँगली से नीचे की ओर स्वाइप करें: अपनी सूचनाएँ देखने के लिए
- स्क्रीन के ऊपरी-दाएँ कोने से एक उँगली से नीचे की ओर स्वाइप करें: iPad Pro का कंट्रोल सेंटर देखने के लिए
- स्क्रीन के बाएँ किनारे से एक उँगली को 1–2 इंच तक स्वाइप करें: आज दृश्य देखने के लिए
- स्क्रीन के बीच से एक उँगली को तेज़ी से दाएँ या बाएँ स्वाइप करें: अगले/पिछले ऐप पर जाने के लिए
- **बंद**/स्लीप बटन को **iPad के ऊपरी-दाएँ कोने में** दबाकर रखें + स्लाइड करके **बंद करें** स्लाइडर को पूरी तरह दाईं ओर ले जाएँ: पावर बंद करने के लिए
- **बंद**/स्लीप बटन को **iPad के ऊपरी-दाएँ कोने में और होम बटन को कुछ सेकंड तक** दबाएँ: ज़बरदस्ती पूरी तरह बंद करने के लिए
- **बंद**/स्लीप बटन को **iPad के ऊपरी-दाएँ कोने में और होम बटन को जल्दी से** दबाएँ: स्क्रीनशॉट लेने के लिए, जो डिस्प्ले के निचले-बाएँ कोने में दिखाई देगा। दोनों बटन एक साथ बहुत थोड़ी देर दबाएँ; यदि उन्हें कुछ सेकंड तक दबाकर रखेंगे, तो डिवाइस ज़बरदस्ती पूरी तरह बंद हो जाएगा।<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="shortcuts-1"></span>शॉर्टकट

आपके पास iPad कीबोर्ड या USB कीबोर्ड अडैप्टर होना चाहिए। यहाँ केवल वे शॉर्टकट दिखाए जाएँगे जो ऐप्लिकेशन से बाहर निकलने में मदद कर सकते हैं।<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

| कुंजी | नाम         |
| --- | ------------ |
| ⌘   | कमांड      |
| ⌥   | ऑप्शन (Alt) |
| ⇧   | शिफ़्ट        |
| ↩   | रिटर्न       |
| ⇥   | टैब          |
| ^   | कंट्रोल      |
| ←   | बायाँ तीर   |
| →   | दायाँ तीर  |
| ↑   | ऊपर तीर     |
| ↓   | नीचे तीर   |

#### <span class="translation-source-anchor" id="system-shortcuts"></span>सिस्टम शॉर्टकट

iPad के उपयोग के आधार पर, ये शॉर्टकट विज़ुअल सेटिंग और ध्वनि सेटिंग के लिए हैं।

| शॉर्टकट | क्रिया                                                                         |
| -------- | ------------------------------------------------------------------------------ |
| F1       | स्क्रीन की चमक कम करें                                                                    |
| F2       | स्क्रीन की चमक बढ़ाएँ                                                                |
| F7       | पिछला गाना                                                                  |
| F8       | Play/pause                                                                     |
| F9       | गाना छोड़ें                                                                      |
| F10      | म्यूट करें                                                                           |
| F11      | आवाज़ कम करें                                                                |
| F12      | वॉल्यूम बढ़ाएँ                                                                |
| ⌘ स्पेस  | उपलब्ध भाषाओं की सूची दिखाएँ; किसी एक को चुनने के लिए, स्पेस बार फिर से दबाएँ। |

#### <span class="translation-source-anchor" id="ipad-navigation"></span>iPad नेविगेशन

| शॉर्टकट                                           | कार्रवाई                                                  |
| -------------------------------------------------- | ------------------------------------------------------- |
| ⌘H                                                 | होम पर जाएँ                                              |
| ⌘⇧H (कमांड-शिफ्ट-H)                              | होम पर जाएँ                                              |
| ⌘ (स्पेस)                                          | Spotlight खोलें                                          |
| ⌘⇥ (कमांड-टैब)                                   | पिछली बार इस्तेमाल किए गए दस ऐप्स की सूची                                 |
| ⌘\~                                                | आखिरी ऐप पर जाएँ                                       |
| ⌘⇧3 (कमांड-शिफ्ट-3)                              | स्क्रीनशॉट (इसे सहेजने या इस पर कार्रवाई करने के लिए यह नीचे बाईं ओर दिखाई देता है) |
| ⌘⇧4                                                | स्क्रीनशॉट लें और उसे एडिटर में खोलें                    |
| ⌘ को दबाकर रखें                                   | ऐप के लिए उपलब्ध शॉर्टकट की सूची                 |
| ⌘⌥D (कमांड-ऑप्शन/ऑल्ट-D)                         | डॉक दिखाता है                                      |
| ^⌥H (कंट्रोल-ऑप्शन-H)                             | होम बटन                                             |
| ^⌥H H (कंट्रोल-ऑप्शन-H-H)                         | मल्टीटास्क बार दिखाएँ                                      |
| ^⌥I (कंट्रोल-ऑप्शन-i)                             | आइटम चयनकर्ता                                            |
| एस्केप                                             | वापस बटन                                             |
| → (दायाँ तीर)                                    | अगला आइटम                                               |
| ← (बायाँ तीर)                                     | पिछला आइटम                                           |
| ↑↓ (ऊपर का तीर, नीचे का तीर)                          | चयनित आइटम पर एक साथ टैप करें                        |
| ⌥ ↓ (ऑप्शन-नीचे का तीर)                            | नीचे स्क्रॉल करें                                             |
| ⌥↑ (ऑप्शन-ऊपर का तीर)                               | ऊपर स्क्रॉल करें                                               |
| ⌥← या ⌥→ (ऑप्शन-बायाँ तीर या ऑप्शन-दायाँ तीर) | बाएँ या दाएँ स्क्रॉल करें                                    |
| ^⌥S (कंट्रोल-ऑप्शन-S)                             | VoiceOver वाणी चालू या बंद करें                         |
| ⌘⇧⇥ (कमांड-शिफ़्ट-टैब)                            | पिछले ऐप पर स्विच करें                              |
| ⌘⇥ (कमांड-टैब)                                   | मूल ऐप पर वापस स्विच करें                         |
| ←+→, फिर Option + ← या Option+→                   | Dock में नेविगेट करें                                   |

#### <span class="translation-source-anchor" id="safari-shortcuts"></span>Safari शॉर्टकट

| शॉर्टकट                | कार्रवाई                                           |
| ----------------------- | ------------------------------------------------ |
| ⌘L (कमांड-L)          | स्थान खोलें                                    |
| ⌘T                      | नया टैब खोलें                                   |
| ⌘W                      | मौजूदा टैब बंद करें                            |
| ⌘R                      | मौजूदा टैब रीफ़्रेश करें                          |
| ⌘.                      | मौजूदा टैब की लोडिंग रोकें                     |
| ^⇥                      | अगले टैब पर जाएँ                           |
| ^⇧⇥ (कंट्रोल-शिफ्ट-टैब) | पिछले टैब पर जाएँ                         |
| ⌘L                      | बदलने के लिए टेक्स्ट इनपुट/URL फ़ील्ड चुनें     |
| ⌘⇧T (कमांड-शिफ़्ट-T)   | हाल ही में बंद किया गया टैब खोलें (कई बार इस्तेमाल किया जा सकता है) |
| ⌘\[                     | आपके ब्राउज़िंग इतिहास में एक पेज पीछे जाता है      |
| ⌘]                      | आपके ब्राउज़िंग इतिहास में एक पेज आगे जाता है   |
| ⌘⇧R                     | रीडर मोड सक्रिय करें                             |

#### <span class="translation-source-anchor" id="mail-shortcuts"></span>मेल शॉर्टकट

| शॉर्टकट                   | कार्रवाई                       |
| -------------------------- | ---------------------------- |
| ⌘L                         | स्थान खोलें                |
| ⌘T                         | नया टैब खोलें               |
| ⌘W                         | मौजूदा टैब बंद करें        |
| ⌘R                         | मौजूदा टैब रीफ़्रेश करें      |
| ⌘.                         | मौजूदा टैब की लोडिंग रोकें |
| ⌘⌥F (कमांड-ऑप्शन/ऑल्ट-F) | अपने मेलबॉक्स में खोजें       |

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [सिट्रिक्स और अन्य प्रतिबंधित डेस्कटॉप वातावरणों से बाहर निकलना](https://www.pentestpartners.com/security-blog/breaking-out-of-citrix-and-other-restricted-desktop-environments/)
- [2] [मुझे एक ब्राउज़र दो, मैं तुम्हें एक शेल दूँगा](https://medium.com/@Rend_/give-me-a-browser-ill-give-you-a-shell-de19811defa0)
- [3] [केवल iPad के लिए 6 जेस्चर, जिन्हें आपको जानना चाहिए](https://www.macworld.com/article/2975857/6-only-for-ipad-gestures-you-need-to-know.html)
- [4] [iPad शॉर्टकट गाइड](https://www.tomsguide.com/us/ipad-shortcuts,news-18205.html)
- [5] [iPad के बेहतरीन कीबोर्ड शॉर्टकट](https://thesweetsetup.com/best-ipad-keyboard-shortcuts/)
- [6] [iPad कीबोर्ड शॉर्टकट](http://www.iphonehacks.com/2018/03/ipad-keyboard-shortcuts.html)
- [7] [howtohaven.com - Windows Explorer में फ़ाइल एक्सटेंशन दिखाएँ](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)

{{#include ../banners/hacktricks-training.md}}
