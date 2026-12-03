# <span class="translation-source-anchor" id="windows-exception-driven-control-flow-and-anti-debugging"></span>Windows अपवाद-चालित नियंत्रण प्रवाह और एंटी-डिबगिंग

{{#include ../banners/hacktricks-training.md}}

एक संरक्षित Windows प्रोग्राम जानबूझकर उत्पन्न अपवाद को शाखा के रूप में इस्तेमाल कर सकता है: त्रुटि उत्पन्न करने वाला निर्देश केवल एक हैंडलर का प्रवेश-बिंदु होता है, जो उपयोगकर्ता-कोड का अगला पता चुनता है। इससे रैखिक डिसअसेंबली में नियंत्रण-प्रवाह की कड़ियाँ छिप जाती हैं और अगला चरण अपवाद प्रेषण में चला जाता है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dispatch-matters"></span>प्रेषण मायने रखता है

प्रक्रिया से जुड़ा डिबगर, एप्लिकेशन हैंडलरों से पहले **पहले अवसर** वाला अपवाद प्राप्त करता है। यदि वह घटना को बिना संभाले आगे भेजता है, तो Windows प्रक्रिया के हैंडलर खोजता है; यदि किसी अपवाद का कोई हैंडलर नहीं मिलता, तो वह **अंतिम अवसर** के रूप में डिबगर के पास लौटता है। इसलिए, ब्रेकपॉइंट या सिंगल-स्टेप घटना को अपने हाथ में लेने वाला डिबगर यह बदल सकता है कि प्रोग्राम का हैंडलर चलेगा या नहीं।<sup>[[2]](#references)</sup>

`AddVectoredExceptionHandler(1, handler)` प्रक्रिया-व्यापी VEH को वेक्टर्ड सूची के सबसे आगे पंजीकृत करता है। यह फ़्रेम-आधारित SEH से पहले चलता है, लेकिन बाद में किया गया कोई अन्य प्रथम-प्राथमिकता पंजीकरण किसी दूसरे हैंडलर को इससे आगे कर सकता है। `EXCEPTION_CONTINUE_SEARCH` लौटाने से अपवाद अन्य हैंडलरों के लिए उपलब्ध रहता है; `EXCEPTION_CONTINUE_EXECUTION` सहेजे गए `CONTEXT` से निष्पादन फिर शुरू करता है, जिसमें हैंडलर द्वारा किए गए रजिस्टर परिवर्तन भी शामिल हैं।<sup>[[3]](#references)[[4]](#references)[[7]](#references)</sup>

क्लासिक x86 SEH में स्टैक से जुड़ी पंजीकरण प्रविष्टियाँ होती हैं, जिन्हें `!exchain` से देखा जा सकता है। नेटिव x64 में वह x86 चेन नहीं होती; इसमें `RUNTIME_FUNCTION` प्रविष्टियाँ `.pdata` में और अनवाइंड डेटा `.xdata` में होता है। नेटिव x64 प्रक्रिया पर [x86 SEH ओवरराइट कार्यप्रवाह](../binary-exploitation/stack-overflow/windows-seh-overflow.md) लागू न करें।<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="turn-a-fault-into-a-control-flow-edge"></span>त्रुटि को नियंत्रण-प्रवाह की कड़ी में बदलें

उदाहरण के लिए, शून्य भाजक जानबूझकर `EXCEPTION_INT_DIVIDE_BY_ZERO` अपवाद उत्पन्न कर सकता है; यह किसी बग का संकेत होना ज़रूरी नहीं है। हैंडलर को अपवाद और त्रुटि-पते की पहचान करनी चाहिए, फिर लौटने से पहले `ContextRecord->Rip` (या x86 पर `Eip`) को किसी मान्य अगले पते पर सेट करना चाहिए और `EXCEPTION_CONTINUE_EXECUTION` लौटाना चाहिए।<sup>[[5]](#references)[[7]](#references)[[10]](#references)</sup>

```asm
xor ecx, ecx
div ecx                 ; deliberate fault, not a normal fall-through
```

नीचे दिया गया हैंडलर कोर मानता है कि `fault_site` और `continuation` एक ही नियंत्रण-प्रवाह संदर्भ में ज्ञात पते हैं। वास्तविक कार्यान्वयन में अपेक्षित स्टैक और रजिस्टरों को सुरक्षित रखना आवश्यक है; उसी त्रुटि उत्पन्न करने वाले निर्देश पर फिर से निष्पादन शुरू न करें, वरना त्रुटि दोबारा होगी।<sup>[[7]](#references)</sup>

```c
if (e->ExceptionRecord->ExceptionCode == EXCEPTION_INT_DIVIDE_BY_ZERO &&
    e->ExceptionRecord->ExceptionAddress == fault_site) {
#ifdef _M_X64
    e->ContextRecord->Rip = (DWORD64)continuation;
#else
    e->ContextRecord->Eip = (DWORD)continuation;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
return EXCEPTION_CONTINUE_SEARCH;
```

यही तंत्र जानबूझकर किए गए `INT3`/`__debugbreak()` (`EXCEPTION_BREAKPOINT`) को संभालकर निष्पादन को दूसरी जगह भेज सकता है। "ब्रेकपॉइंट छोड़ने" के लिए `Rip` को आँख मूँदकर **न** बढ़ाएँ: सहेजा गया पता और आवश्यक समायोजन ट्रैप, निर्देश की एन्कोडिंग और डिबगर के व्यवहार पर निर्भर करते हैं। अगला पता चुनने से पहले `ExceptionRecord->ExceptionAddress` की तुलना सहेजे गए इंस्ट्रक्शन पॉइंटर से करें और बाइटों को डिसअसेंबल करें।<sup>[[8]](#references)</sup> [वेक्टर्ड ओवरलोडिंग लोडर](../binary-exploitation/windows-vectored-overloading.md) एक अलग हार्डवेयर-ब्रेकपॉइंट उदाहरण है, जो लोडर सिस्टम कॉल की वापसी स्थिति बदलता है।

## <span class="translation-source-anchor" id="fault-driven-page-materialization"></span>त्रुटि-चालित पेज सामग्रीकरण

VEH पेज फ़ॉल्ट को केवल जम्प नहीं, बल्कि **लेज़ी लोडर** में बदल सकता है। एक निजी इमेज रेंज आरक्षित करें, जिसके पेज अभी कमिट न किए गए हों; या जहाँ समर्थित हो, मैप किए गए पेजों पर गार्ड लगाएँ। इमेज चलाने से पहले, रिलोकेशन साइटों और IAT थंक्स को उनके गंतव्य पेज के अनुसार अनुक्रमित करें। इस सीमा के भीतर किसी फ़ॉल्ट पर, हैंडलर छुए गए पेज को कमिट करता है या उसे लिखने योग्य बनाता है, उसके सेक्शन बाइट्स कॉपी करता है, उस पेज के रिलॉकेशन और इंपोर्ट लागू करता है, उसकी अंतिम सुरक्षा सेट करता है, और `EXCEPTION_CONTINUE_EXECUTION` लौटाता है। मूल निर्देश फिर से आज़माया जाता है; फ़ॉल्ट को छोड़ने वाले हैंडलर की तरह `Rip` को **आगे न** बढ़ाएँ। जिन पेजों को कभी छुआ ही नहीं गया, उनके लिए पेलोड का मेमोरी में मौजूद होना ज़रूरी नहीं है।<sup>[[11]](#references)</sup>

एक्सेस वायलेशन में, `ExceptionRecord->ExceptionAddress` उस **निर्देश** की पहचान करता है जिसमें फ़ॉल्ट हुआ, जबकि `ExceptionInformation[1]` एक्सेस किए गए पते की पहचान करता है।<sup>[[10]](#references)</sup> अपवाद कोड की जाँच करें, पेज को मेमोरी में लाने से पहले पैरामीटर की संख्या और एक्सेस किए गए पते की सीमा की जाँच करें; अन्यथा किसी असंबंधित फ़ॉल्ट को लोडर अनुरोध समझा जा सकता है।<sup>[[10]](#references)[[11]](#references)</sup> `PAGE_GUARD` पहली बार एक्सेस होने पर `STATUS_GUARD_PAGE_VIOLATION` (`0x80000001`) उत्पन्न करता है और Windows अपने-आप गार्ड बिट हटा देता है, इसलिए गार्ड को फिर से सक्रिय करना अलग चरण है, लगातार चलने वाला हुक नहीं।<sup>[[12]](#references)</sup> डिस्पैच के दौरान VEH और उसके लिए ज़रूरी मेटाडेटा सुलभ रखें।<sup>[[11]](#references)</sup> x64 पर, पहले फ़ॉल्ट से पहले अनवाइंड डेटा उपलब्ध होना ज़रूरी हो सकता है; संदर्भित लोडर आरंभीकरण की रेस से बचने के लिए `DllMain` को कॉल करने से पहले ही पेजों को मेमोरी में लाता है।<sup>[[11]](#references)</sup> निर्देश कैश को फ़्लश करें कोड लिखने के बाद और उसे चलाने से पहले।<sup>[[13]](#references)</sup>

इस प्रवाह को रिवर्स करते समय पुनः समझने के लिए, पहली बार होने वाले गार्ड-पेज वायलेशन और एक्सेस वायलेशन पर ब्रेक करें, अपवाद रिकॉर्ड की जाँच करें, फिर `gn` के साथ घटना को एप्लिकेशन के हैंडलर तक पहुँचाएँ।<sup>[[14]](#references)[[16]](#references)[[17]](#references)</sup> एक्सेस किए गए पते पर `!vprot` का उपयोग करके उसकी मौजूदा पेज सुरक्षा देखें।<sup>[[15]](#references)</sup>

```text
sxe 80000001
sxe av
.exr -1
!vprot <fault-address>
gn
```

हैंडलर द्वारा पेज को मेमोरी में लाने के बाद, उसके बाइट्स डंप करें और उनकी तुलना फ़ाइल इमेज से करें।<sup>[[11]](#references)</sup> फ़ॉल्ट के बाद किया गया `!vprot` यह साबित नहीं कर सकता कि पेज पहले गार्ड किया हुआ था, क्योंकि गार्ड स्थिति एक बार इस्तेमाल होने वाली है।<sup>[[11]](#references)[[12]](#references)</sup> असंबंधित फ़ॉल्ट से बचने के लिए, संबंधित इमेज रेंज पता चलने के बाद अपवाद फ़िल्टर या हैंडलर ब्रेकपॉइंट सीमित करें।<sup>[[16]](#references)</sup> फ़िल्टर सेटअप के लिए देखें फ़िल्टर सेटअप के लिए [WinDbg अपवाद स्वचालन](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception) देखें।<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="trap-flag-as-a-debugger-dependent-gate"></span>डिबगर पर निर्भर गेट के रूप में ट्रैप फ़्लैग

`EFLAGS`/`RFLAGS` में बिट `0x100` ट्रैप फ़्लैग (TF) है। इसे सेट करने पर अगले निर्देश की सीमा पर `STATUS_SINGLE_STEP` (`0x80000004`) उत्पन्न होता है। VEH या SEH शाखा यह पहचान सकती है कि सिंगल-स्टेप घटना एप्लिकेशन तक पहुँचाई गई है या डिबगर ने उसे संभाल लिया है, लेकिन यह **डिबगर की अपवाद नीति से नियंत्रित एक अनुमान** है, इस बात का भरोसेमंद प्रमाण नहीं कि डिबगर मौजूद है।<sup>[[2]](#references)[[8]](#references)[[9]](#references)</sup>

```asm
pushfq
or qword ptr [rsp], 100h
popfq
```

यदि हैंडलर को केवल एक कदम चाहिए, तो जारी रखने से पहले फिर से शुरू किए जा रहे कॉन्टेक्स्ट के `EFlags` में `0x100` साफ़ करें। TF से संचालित कदमों और हार्डवेयर ब्रेकपॉइंट घटनाओं में भी अंतर करें—ट्रिगर करने वाले पते और डिबग स्थिति की जाँच करें; दोनों `EXCEPTION_SINGLE_STEP` के रूप में दिखाई दे सकते हैं।<sup>[[8]](#references)[[9]](#references)</sup> WinDbg की `sxe` के लिए, पहले और दूसरे अवसर की सेटिंग `sxd` और `sxi` के लिए [WinDbg अपवाद स्वचालन](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception) देखें।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [चेक पॉइंट रिसर्च - एंटी-डिबग: अपवाद](https://anti-debug.checkpoint.com/techniques/exceptions.html)
- [2] [Microsoft Learn - डिबगर अपवाद प्रबंधन](https://learn.microsoft.com/en-us/windows/win32/debug/debugger-exception-handling)
- [3] [Microsoft Learn — AddVectoredExceptionHandler](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-addvectoredexceptionhandler)
- [4] [Microsoft Learn - वेक्टर्ड एक्सेप्शन हैंडलिंग](https://learn.microsoft.com/en-us/windows/win32/debug/vectored-exception-handling)
- [5] [Microsoft Learn - x64 एक्सेप्शन हैंडलिंग](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170)
- [6] [Microsoft Learn - !एक्सचेंज](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exchain)
- [7] [Microsoft Learn - वेक्टर्ड एक्सेप्शन हैंडलर का उपयोग](https://learn.microsoft.com/en-us/windows/win32/debug/using-a-vectored-exception-handler)
- [8] [Check Point Research - एंटी-डिबग: असेंबली निर्देश](https://anti-debug.checkpoint.com/techniques/assembly.html)
- [9] [Microsoft Learn - x86 आर्किटेक्चर](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/x86-architecture)
- [10] [Microsoft लर्न - EXCEPTION_RECORD](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-exception_record)
- [11] [Eidolon - फ़ॉल्ट-ड्रिवन इमेज लोडिंग](https://github.com/rafaelwdornelas/Eidolon)
- [12] [Microsoft Learn - गार्ड पेज बनाना](https://learn.microsoft.com/en-us/windows/win32/memory/creating-guard-pages)
- [13] [Microsoft सीखें - VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [14] [Microsoft Learn - .exr (एक्सेप्शन रिकॉर्ड प्रदर्शित करें)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exr--display-exception-record-)
- [15] [माइक्रोसॉफ्ट लर्न - !vprot](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-vprot)
- [16] [Microsoft Learn - sx एक्सेप्शन फ़िल्टर](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/sx--sxd--sxe--sxi--sxn--sxr--sx---set-exceptions-)
- [17] [Microsoft Learn - gn (बिना हैंडल किए गए एक्सेप्शन के साथ आगे बढ़ें)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/gn--gn--go-with-exception-not-handled-)
{{#include ../banners/hacktricks-training.md}}
