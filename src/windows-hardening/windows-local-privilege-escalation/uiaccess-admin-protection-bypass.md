# <span class="translation-source-anchor" id="admin-protection-bypasses-via-uiaccess"></span>UIAccess के ज़रिए Admin Protection को बायपास करना

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>अवलोकन
- Windows AppInfo, एक्सेसिबिलिटी के लिए UIAccess एप्लिकेशन शुरू करने में इस्तेमाल होने वाला आंतरिक `RAiLaunchAdminProcess` पथ उपलब्ध कराता है। UIAccess, चुनिंदा इंटरैक्शन को User Interface Privilege Isolation (UIPI) सीमाओं के पार जाने देता है; यह हर प्रक्रिया-सुरक्षा सीमा को सामान्य रूप से बायपास करने का तरीका नहीं है।<sup>[[1]](#references)[[3]](#references)</sup>
- UIAccess को सीधे सक्षम करने के लिए **SeTcbPrivilege** के साथ `NtSetInformationToken(TokenUIAccess)` की ज़रूरत होती है, इसलिए कम-विशेषाधिकार वाले कॉलर सेवा पर निर्भर करते हैं। UIAccess सेट करने से पहले सेवा लक्ष्य बाइनरी की तीन जाँचें करती है:
  - एम्बेडेड मैनिफ़ेस्ट में `uiAccess="true"` मौजूद हो।
  - Local Machine रूट स्टोर द्वारा विश्वसनीय किसी भी प्रमाणपत्र से हस्ताक्षरित हो (EKU/Microsoft की कोई आवश्यकता नहीं)।
  - सिस्टम ड्राइव पर केवल एडमिनिस्ट्रेटर के लिए उपलब्ध पथ में स्थित हो (जैसे, `C:\Windows`, `C:\Windows\System32`, `C:\Program Files`; कुछ खास लिखने योग्य उप-पथ इसमें शामिल नहीं हैं)।
- UIAccess लॉन्च के लिए `RAiLaunchAdminProcess` कोई सहमति-सूचना नहीं दिखाता (अन्यथा एक्सेसिबिलिटी टूल उस सूचना को नियंत्रित नहीं कर सकते)।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="token-shaping-and-integrity-levels"></span>टोकन का रूप-निर्धारण और इंटेग्रिटी स्तर
- जाँचें सफल होने पर, AppInfo **कॉलर टोकन की प्रतिलिपि बनाता है**, UIAccess सक्षम करता है और Integrity Level (IL) बढ़ाता है:
  - सीमित एडमिन उपयोगकर्ता (उपयोगकर्ता Administrators समूह में है, लेकिन फ़िल्टर किए हुए टोकन के साथ चल रहा है) ➜ **High IL**।
  - गैर-एडमिन उपयोगकर्ता ➜ IL को **+16 स्तर** बढ़ाया जाता है, अधिकतम सीमा **High** तक (System IL कभी नहीं दिया जाता)।
  - अगर कॉलर टोकन में पहले से UIAccess है, तो IL अपरिवर्तित रहता है।
- “रैचेट” तरकीब: UIAccess प्रक्रिया खुद पर UIAccess को अक्षम कर सकती है, `RAiLaunchAdminProcess` के ज़रिए फिर से लॉन्च कर सकती है और IL को 16 स्तर और बढ़ा सकती है। Medium➜High तक पहुँचने के लिए 255 बार फिर से लॉन्च करना पड़ता है (काफ़ी शोरगुल वाला, लेकिन काम करता है)।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="why-uiaccess-enables-an-admin-protection-escape"></span>UIAccess, Admin Protection से बच निकलने का रास्ता क्यों देता है
- UIAccess, कम IL वाली प्रक्रिया को अधिक IL वाली विंडो पर विंडो संदेश भेजने देता है (UIPI फ़िल्टर को बायपास करके)। **समान IL** पर, `SetWindowsHookEx` जैसे क्लासिक UI प्रिमिटिव किसी भी विंडो वाली प्रक्रिया में **कोड इंजेक्शन/DLL लोड करने की अनुमति देते हैं** (COM द्वारा इस्तेमाल की जाने वाली **केवल-संदेश विंडो** समेत)। 
- Admin Protection, UIAccess प्रक्रिया को चुपचाप **सीमित उपयोगकर्ता की पहचान** के तहत, लेकिन **High IL** पर लॉन्च करता है। High-IL UIAccess प्रक्रिया के भीतर मनमाना कोड चलने के बाद, हमलावर डेस्कटॉप पर मौजूद दूसरी High-IL प्रक्रियाओं में इंजेक्शन कर सकता है (भले ही वे अलग-अलग उपयोगकर्ताओं की हों), जिससे तय किया गया पृथक्करण टूट जाता है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hwnd-to-process-handle-primitive-getprocesshandlefromhwnd--ntusergetwindowprocesshandle"></span>HWND से प्रक्रिया हैंडल पाने का प्रिमिटिव (`GetProcessHandleFromHwnd` / `NtUserGetWindowProcessHandle`)
- Windows 10 1803+ में API Win32k (`NtUserGetWindowProcessHandle`) में चला गया और कॉलर द्वारा दिए गए `DesiredAccess` का इस्तेमाल करके प्रक्रिया हैंडल खोल सकता है। कर्नेल पथ `ObOpenObjectByPointer(..., KernelMode, ...)` का इस्तेमाल करता है, जो सामान्य यूज़र-मोड ऐक्सेस जाँचों को बायपास करता है।<sup>[[2]](#references)</sup>
- व्यवहार में ज़रूरी शर्तें: लक्ष्य विंडो उसी डेस्कटॉप पर होनी चाहिए और UIPI जाँचें पास होनी चाहिए। पहले UIAccess वाला कॉलर UIPI विफलता को बायपास करके फिर भी कर्नेल-मोड हैंडल पा सकता था (CVE-2023-41772 में ठीक किया गया)।
- ऐतिहासिक प्रभाव: विंडो हैंडल, प्रक्रिया ऐक्सेस के लिए एक **क्षमता** बन गया—जैसे `PROCESS_DUP_HANDLE`, `PROCESS_VM_READ`, `PROCESS_VM_WRITE` या `PROCESS_VM_OPERATION`—जो कॉलर सामान्यतः हासिल नहीं कर सकता था। दस्तावेज़ीकृत सुधारों से पहले, लक्ष्य द्वारा विंडो दिखाए जाने पर—जिसमें केवल-संदेश विंडो भी शामिल है—यह सैंडबॉक्स और संरक्षित-प्रक्रिया की सीमाएँ पार कर सकता था।<sup>[[2]](#references)</sup>
- व्यावहारिक दुरुपयोग प्रवाह: HWNDs की गणना करें या उन्हें खोजें (जैसे, `EnumWindows`/`FindWindowEx`), स्वामी PID का पता लगाएँ (`GetWindowThreadProcessId`), `GetProcessHandleFromHwnd` कॉल करें, फिर लौटाए गए हैंडल का उपयोग मेमोरी पढ़ने/लिखने या कोड हाइजैक करने के तरीकों के लिए करें।
- सुधार के बाद का व्यवहार: UIPI विफल होने पर UIAccess अब कर्नेल-मोड ओपन की अनुमति नहीं देता और अनुमत पहुँच अधिकार पुराने हुक सेट तक सीमित हैं; Windows 11 24H2 में प्रक्रिया-सुरक्षा जाँच और फ़ीचर-फ़्लैग वाले अधिक सुरक्षित रास्ते जोड़े गए हैं। सिस्टम-व्यापी UIPI को अक्षम करना (`EnforceUIPI=0`) इन सुरक्षा उपायों को कमज़ोर करता है।<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="secure-directory-validation-weaknesses-appinfo-aichecksecureapplicationdirectory"></span>सुरक्षित डायरेक्टरी सत्यापन की कमज़ोरियाँ (AppInfo `AiCheckSecureApplicationDirectory`)
AppInfo दिए गए पथ को `GetFinalPathNameByHandle` के ज़रिए हल करता है और फिर हार्डकोड किए गए रूट/अपवर्जनों के विरुद्ध **स्ट्रिंग की अनुमति/अस्वीकृति जाँच** करता है। इस सरलीकृत सत्यापन से कई तरह के बायपास संभव होते हैं:
- **डायरेक्टरी के नामित स्ट्रीम**: अपवर्जित, लिखने योग्य डायरेक्टरी (जैसे, `C:\Windows\tracing`) को खुद डायरेक्टरी पर नामित स्ट्रीम के ज़रिए बायपास किया जा सकता है, जैसे `C:\Windows\tracing:file.exe`। स्ट्रिंग जाँच में `C:\Windows\` दिखाई देता है और अपवर्जित सबपाथ छूट जाता है।
- **अनुमत रूट के अंदर लिखने योग्य फ़ाइल/डायरेक्टरी**: `CreateProcessAsUser` के लिए **`.exe` एक्सटेंशन आवश्यक नहीं है**। अनुमत रूट के अंतर्गत किसी भी लिखने योग्य फ़ाइल को एक्ज़ीक्यूटेबल पेलोड से अधिलेखित करना काम करता है; या हस्ताक्षरित `uiAccess="true"` EXE को किसी भी लिखने योग्य सबडायरेक्टरी में कॉपी करने से (जैसे, मौजूद होने पर अपडेट के बचे हुए हिस्से जैसे `Tasks_Migrated`) वह सुरक्षित-पथ जाँच पार कर लेता है।
- **MSIX को `C:\Program Files\WindowsApps` में रखना (ठीक किया गया)**: गैर-व्यवस्थापक हस्ताक्षरित MSIX पैकेज इंस्टॉल कर सकते थे, जो `WindowsApps` में पहुँचते थे; यह पथ अपवर्जित नहीं था। MSIX के भीतर UIAccess बाइनरी पैकेज करके फिर उसे `RAiLaunchAdminProcess` के ज़रिए लॉन्च करने पर **बिना प्रॉम्प्ट वाला High-IL UIAccess प्रोसेस** मिलता था। Microsoft ने इस पथ को अपवर्जित करके जोखिम कम किया; प्रतिबंधित MSIX क्षमता `uiAccess` के लिए स्वयं भी व्यवस्थापक द्वारा इंस्टॉल करना आवश्यक है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="attack-workflow-high-il-without-a-prompt"></span>हमला कार्यप्रवाह (बिना प्रॉम्प्ट के High IL)
1. एक **हस्ताक्षरित UIAccess बाइनरी** प्राप्त करें/बनाएँ (मैनिफ़ेस्ट `uiAccess="true"`)। वास्तविक आकलन के लिए, लैब हेतु स्पष्ट रूप से अधिकृत विश्वास सामग्री और पथों के साथ परीक्षण करें; हमलावर का प्रमाणपत्र किसी उत्पादन मशीन के Local Machine रूट स्टोर में न जोड़ें।
2. इसे ऐसी जगह रखें जिसे AppInfo की अनुमति-सूची स्वीकार करती हो (या ऊपर बताए गए पथ-सत्यापन के किनारे के मामले/लिखने योग्य आर्टिफ़ैक्ट का दुरुपयोग करें)।
3. UIAccess + उन्नत IL के साथ इसे **चुपचाप** शुरू करने के लिए `RAiLaunchAdminProcess` कॉल करें।
4. उस High-IL आधार से, डेस्कटॉप पर किसी अन्य High-IL प्रोसेस को **विंडो हुक/DLL इंजेक्शन** या समान-IL के अन्य तरीकों से निशाना बनाकर व्यवस्थापक संदर्भ पर पूरी तरह कब्ज़ा करें।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="enumerating-candidate-writable-paths"></span>संभावित लिखने योग्य पथों की गणना
चुने गए टोकन के दृष्टिकोण से सामान्यतः सुरक्षित रूट के भीतर लिखने योग्य/अधिलेखित किए जा सकने वाले ऑब्जेक्ट खोजने के लिए PowerShell हेल्पर चलाएँ:<sup>[[1]](#references)</sup>

```powershell
$paths = "C:\\Windows","C:\\Program Files","C:\\Program Files (x86)"
Get-AccessibleFile -Win32Path $paths -Access Execute,WriteData `
  -DirectoryAccess AddFile -Recurse -ProcessId <PID>
```

- अधिक व्यापक दृश्यता के लिए Administrator के रूप में चलाएँ; उस टोकन की पहुँच का अनुकरण करने हेतु `-ProcessId` को कम विशेषाधिकार वाले प्रोसेस पर सेट करें।
- `RAiLaunchAdminProcess` के साथ उम्मीदवारों का उपयोग करने से पहले, ज्ञात निषिद्ध सबडायरेक्टरी को मैन्युअल रूप से फ़िल्टर करके निकाल दें।

## <span class="translation-source-anchor" id="related"></span>संबंधित

सिक्योर डेस्कटॉप एक्सेसिबिलिटी रजिस्ट्री प्रोपेगेशन LPE (RegPwn):

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [UI Access का दुरुपयोग करके Administrator Protection को बायपास करना](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [GetProcessHandleFromHwnd (GPHFH) का गहन विश्लेषण](https://projectzero.google/2026/02/gphfh-deep-dive.html)
- [3] [Microsoft Learn — UIAccess अनुप्रयोग](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works#uiaccess-applications)

{{#include ../../banners/hacktricks-training.md}}
