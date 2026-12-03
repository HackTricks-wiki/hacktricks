# <span class="translation-source-anchor" id="writable-system-path--dll-hijacking-privilege-escalation"></span>लिखने योग्य सिस्टम PATH + DLL हाइजैकिंग से विशेषाधिकार वृद्धि

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="introduction"></span>परिचय

यदि आप **सिस्टम-व्यापी `PATH` की किसी डायरेक्टरी में लिख सकते हैं** (सिर्फ़ अपने उपयोगकर्ता `PATH` में नहीं), तो आप सिस्टम पर **विशेषाधिकार बढ़ा सकते हैं**।

इसका दुरुपयोग **DLL हाइजैकिंग** के ज़रिए किया जा सकता है, जब अधिक विशेषाधिकार वाली कोई सेवा या प्रक्रिया ऐसी DLL लोड करने की कोशिश करती है जो उसके खोज के शुरुआती स्थानों में मौजूद नहीं होती और अंततः लिखने योग्य सिस्टम `PATH` डायरेक्टरी में खोजती है।

लिखने योग्य Machine `PATH` प्रविष्टि केवल एक **आधारभूत क्षमता** है, कोड निष्पादन का प्रमाण नहीं। मानक खोज क्रम का उपयोग करने वाले अनपैकेज्ड ऐप्लिकेशन में, `PATH` तक पहुँचने से पहले रीडायरेक्शन, API सेट, SxS, लोड किए गए मॉड्यूल की सूची, KnownDLLs, ऐप्लिकेशन और Windows डायरेक्टरी, तथा मौजूदा डायरेक्टरी खोजी जाती हैं। पूरा पथ या `LOAD_LIBRARY_SEARCH_*` / `SetDefaultDllDirectories` नीति `PATH` को पूरी तरह बाहर रख सकती है।<sup>[[4]](#references)</sup>

**DLL हाइजैकिंग** के बारे में अधिक जानकारी के लिए देखें:

{{#ref}}
./
{{#endref}}

## <span class="translation-source-anchor" id="privesc-with-dll-hijacking"></span>DLL हाइजैकिंग से विशेषाधिकार वृद्धि

### <span class="translation-source-anchor" id="finding-a-missing-dll"></span>गुम DLL ढूँढ़ना

सबसे पहले, **ऐसी प्रक्रिया पहचानें** जो **अधिक विशेषाधिकारों** के साथ चल रही हो और **लिखने योग्य सिस्टम `PATH` डायरेक्टरी से DLL लोड करने की कोशिश करती हो**।

ध्यान रखें कि यह तकनीक **Machine/System PATH** प्रविष्टि पर निर्भर करती है, केवल आपके **User PATH** पर नहीं। इसलिए, Procmon पर समय लगाने से पहले **Machine PATH** प्रविष्टियों की सूची बनाना और यह जाँचना उचित है कि उनमें से कौन-सी लिखने योग्य हैं:<sup>[[1]](#references)</sup>

```powershell
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine") -split ';' | Where-Object { $_ }
$machinePath | ForEach-Object {
    $path = $_.Trim()
    if ($path) {
        Write-Host "`n[*] $path"
        icacls $path 2>$null
    }
}
```

ACL का पाठ भ्रामक हो सकता है, क्योंकि समूह सदस्यता, deny ACE और विरासत में मिली अनुमतियाँ परिणाम को प्रभावित करती हैं। अधिकृत परीक्षण में, create/delete जाँच **मौजूदा टोकन की प्रभावी पहुँच** जाँचती है (यह सिस्टम में हस्तक्षेप करती है और अलर्ट उत्पन्न कर सकती है):<sup>[[1]](#references)</sup>

```powershell
$dirs = [Environment]::GetEnvironmentVariable('Path','Machine') -split ';' |
    ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Trim().Trim('"')) } |
    Where-Object { $_ } | Sort-Object -Unique
foreach ($dir in $dirs) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { continue }
    $probe = Join-Path $dir ('.ht-write-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try { [IO.File]::WriteAllBytes($probe, [byte[]]@()); Remove-Item -LiteralPath $probe -Force; "[WRITABLE] $dir" }
    catch { }
}
```

### <span class="translation-source-anchor" id="confirm-the-targets-effective-path"></span>लक्ष्य का प्रभावी `PATH` पुष्ट करें

रजिस्ट्री से पढ़ा गया Machine `PATH` कॉन्फ़िगरेशन डेटा है; लोडर **लक्ष्य प्रक्रिया** के environment block का उपयोग करता है। हर प्रक्रिया का अपना environment block होता है, और सामान्यतः कोई चाइल्ड प्रक्रिया अपने पैरेंट के environment की एक कॉपी विरासत में पाती है। इसलिए, लंबे समय से चल रही सेवा में पुराना मान बना रह सकता है, और कस्टम environment के साथ शुरू की गई सेवा का मान आपके शेल में दिखने वाले मान से अलग हो सकता है। लक्ष्य PID द्वारा ठीक उसी डायरेक्टरी की Procmon जाँच को वास्तविक स्थिति मानें; लैब में `PATH` बदलने के बाद, यह निष्कर्ष निकालने से पहले कि खोज नहीं होती, संबंधित प्रक्रिया ट्री को रीस्टार्ट करें या कंप्यूटर रीबूट करें।<sup>[[5]](#references)</sup>

इन मामलों में समस्या यह है कि वे प्रक्रियाएँ शायद पहले से चल रही होती हैं। सेवाएँ जिन DLL को लोड करने की कोशिश करती हैं और लोड नहीं कर पातीं, उन्हें पहचानने के लिए Procmon को जितना हो सके उतनी जल्दी (प्रक्रियाएँ शुरू होने से पहले) लॉन्च करें, फिर:

> [!WARNING]
> Machine `PATH` में उपयोगकर्ता द्वारा लिखी जा सकने वाली डायरेक्टरी जोड़ने से **कमज़ोर स्थिति बनती है**। यह केवल किसी पृथक शोध VM में करें, ताकि पता चल सके कि कौन-सी विशेषाधिकार-प्राप्त प्रक्रियाएँ `PATH` तक पहुँचती हैं; आकलन किए जा रहे होस्ट पर, सिस्टम कॉन्फ़िगरेशन बदले बिना मौजूदा लिखने योग्य प्रविष्टि की निगरानी करें।<sup>[[1]](#references)</sup>

- फ़ोल्डर `C:\privesc_hijacking` **बनाएँ** और **System Path env variable** में `C:\privesc_hijacking` पथ जोड़ें। आप यह **मैन्युअल रूप से** या **PS** से कर सकते हैं:

```bash
# Set the folder path to create and check events for
$folderPath = "C:\privesc_hijacking"

# Create the folder if it does not exist
if (!(Test-Path $folderPath -PathType Container)) {
    New-Item -ItemType Directory -Path $folderPath | Out-Null
}

# Set the folder path in the System environment variable PATH
$envPath = [Environment]::GetEnvironmentVariable("PATH", "Machine")
if ($envPath -notlike "*$folderPath*") {
    $newPath = "$envPath;$folderPath"
    [Environment]::SetEnvironmentVariable("PATH", $newPath, "Machine")
}
```

- **`procmon`** लॉन्च करें और **`Options`** --> **`Enable boot logging`** पर जाएँ, फिर प्रॉम्प्ट में **`OK`** दबाएँ।
- इसके बाद, **रीबूट** करें। कंप्यूटर के रीस्टार्ट होने पर **`procmon`** जल्द से जल्द इवेंट **रिकॉर्ड करना** शुरू कर देगा।
- जब **Windows** **शुरू हो जाए, तो `procmon` को फिर से चलाएँ**। यह बताएगा कि यह पहले से चल रहा था और **पूछेगा कि क्या आप** घटनाओं को किसी फ़ाइल में सहेजना चाहते हैं। **हाँ** कहें और **घटनाओं को फ़ाइल में सहेजें**।
- **फ़ाइल** **बन** **जाने के** **बाद** , खुली हुई **`procmon`** विंडो **बंद करें और घटनाओं वाली फ़ाइल खोलें**।
- लिखने योग्य System Path फ़ोल्डर से किसी **प्रक्रिया द्वारा लोड करने की कोशिश की गई** सभी DLL ढूँढ़ने के लिए ये **फ़िल्टर** जोड़ें:

<figure><img src="../../../images/image (945).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> **बूट लॉगिंग की ज़रूरत केवल उन सेवाओं के लिए होती है जो इतनी जल्दी शुरू होती हैं** कि उन्हें अन्यथा देख पाना संभव नहीं होता। अगर आप **लक्ष्य सेवा/प्रोग्राम को ज़रूरत पड़ने पर शुरू कर सकते हैं** (उदाहरण के लिए, उसके COM इंटरफ़ेस से इंटरैक्ट करके, सेवा को रीस्टार्ट करके या शेड्यूल किए गए टास्क को फिर से लॉन्च करके), तो आम तौर पर **`Path contains .dll`**, **`Result is NAME NOT FOUND`** और **`Path begins with <writable_machine_path>`** जैसे फ़िल्टर के साथ सामान्य Procmon कैप्चर रखना ज़्यादा तेज़ रहता है।

### <span class="translation-source-anchor" id="missed-dlls"></span>छूट गई DLLs

एक मुफ़्त **वर्चुअल (vmware) Windows 11 मशीन** पर इसे चलाने पर मुझे ये नतीजे मिले:

<figure><img src="../../../images/image (607).png" alt=""><figcaption></figcaption></figure>

इस मामले में, `.exe` के नतीजों को अनदेखा करें। DLL न मिलने की जाँचें इनसे आई थीं:

| सेवा                         | DLL                | CMD लाइन                                                             |
| ------------------------------- | ------------------ | -------------------------------------------------------------------- |
| कार्य शेड्यूलर (शेड्यूल)       | WptsExtensions.dll | `C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`          |
| निदान नीति सेवा (DPS) | Unknown.DLL        | `C:\Windows\System32\svchost.exe -k LocalServiceNoNetwork -p -s DPS` |
| ???                             | SharedRes.dll      | `C:\Windows\system32\svchost.exe -k UnistackSvcGroup`                |

यह उदाहरण इस लेख में बताई गई तकनीक का उपयोग करता है: [**विशेषाधिकार बढ़ाने के लिए `WptsExtensions.dll` का दुरुपयोग**](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll)।<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="other-candidates-worth-triaging"></span>जाँच के योग्य अन्य संभावित विकल्प

`WptsExtensions.dll` इसका एक अच्छा उदाहरण है, लेकिन यह एकमात्र बार-बार दिखाई देने वाली **फ़ैंटम DLL** नहीं है जो विशेषाधिकार प्राप्त सेवाओं में दिखती है। आधुनिक हंटिंग नियम और सार्वजनिक हाइजैक कैटलॉग अब भी ऐसे नामों पर नज़र रखते हैं:<sup>[[2]](#references)</sup>

| सेवा / परिदृश्य | गुम DLL | टिप्पणियाँ |
| --- | --- | --- |
| कार्य शेड्यूलर (`Schedule`) | `WptsExtensions.dll` | क्लाइंट सिस्टम पर एक पारंपरिक **SYSTEM** उम्मीदवार। यह तब उपयोगी है जब लिखने योग्य डायरेक्टरी **Machine PATH** में हो और सेवा स्टार्टअप के दौरान DLL की तलाश करती हो। |
| Windows Server पर NetMan | `wlanhlp.dll` / `wlanapi.dll` | **सर्वर संस्करणों** के बारे में यह दिलचस्प है, क्योंकि सेवा **SYSTEM** के रूप में चलती है और कुछ बिल्ड में **एक सामान्य उपयोगकर्ता द्वारा मांग पर ट्रिगर की जा सकती है** , जिससे यह केवल रीबूट वाले मामलों से बेहतर बनती है। |
| कनेक्टेड डिवाइसेज़ प्लेटफ़ॉर्म सेवा (`CDPSvc`) | `cdpsgshims.dll` | आमतौर पर पहले **`NT AUTHORITY\LOCAL SERVICE`** मिलता है। यह अक्सर पर्याप्त होता है, क्योंकि इस टोकन में **`SeImpersonatePrivilege`** होता है; इसलिए आप इसे [RoguePotato / PrintSpoofer](../roguepotato-and-printspoofer.md) के साथ जोड़ सकते हैं। |

इन नामों को **प्रारंभिक जाँच के संकेत** मानें, पक्की सफलता नहीं: ये **SKU/बिल्ड पर निर्भर** हैं, और Microsoft रिलीज़ों के बीच व्यवहार बदल सकता है। मुख्य बात यह है कि **विशेषाधिकार-युक्त सेवाओं में अनुपलब्ध DLL खोजें, जो Machine PATH में खोज करती हैं**, खासकर यदि सेवा को **बिना रीबूट किए फिर से ट्रिगर किया जा सकता हो**।

### <span class="translation-source-anchor" id="validate-a-candidate-before-weaponizing-it"></span>उसे हथियार बनाने से पहले संभावित विकल्प की पुष्टि करें

सिर्फ़ `NAME NOT FOUND` इवेंट पर्याप्त नहीं है। पेलोड रखने से पहले पूरी प्रक्रिया की पुष्टि करें:<sup>[[1]](#references)[[4]](#references)</sup>

1. इवेंट अपेक्षित **PID, कमांड लाइन, सेवा खाते और इंटिग्रिटी स्तर** से संबंधित है, और अनुपलब्ध पथ Machine `PATH` की वही सटीक लिखने योग्य डायरेक्टरी है।
2. उसी DLL बेसनेम के लिए, इससे पहले की कोई डायरेक्टरी `SUCCESS` नहीं लौटाती, और मॉड्यूल लोड किए गए मॉड्यूलों की सूची, KnownDLLs, रीडायरेक्शन या SxS मैनिफ़ेस्ट से उपलब्ध नहीं होता।
3. कम विशेषाधिकार वाला उपयोगकर्ता अपेक्षित ट्रिगर चलाता है, तो यह प्रोब दोहराया जाता है। केवल बूट के समय होने वाली खोज का उपयोग किया जा सकता है, लेकिन संचालन के लिहाज़ से यह मांग पर होने वाले विकल्प से बहुत खराब है।
4. पेलोड का आर्किटेक्चर प्रक्रिया से मेल खाता है। यदि एप्लिकेशन बाद में एक्सपोर्ट्स को रिज़ॉल्व करता है, तो वैध DLL को प्रॉक्सी करें या अपेक्षित सिंबल एक्सपोर्ट करें; देखें [DLL बनाना और कंपाइल करना](README.md#creating-and-compiling-dlls)।
5. पहले एक अहानिकर कैनरी DLL इस्तेमाल करें, जो PID, पहचान और टाइमस्टैम्प दर्ज करे। Procmon में, यह मानने के बजाय कि पहले की फ़ाइल प्रोब से कोड चला, लगाए गए पथ से सफल **`Load Image`** होना आवश्यक मानें।

### <span class="translation-source-anchor" id="exploitation"></span>दुरुपयोग

**विशेषाधिकार बढ़ाने** के लिए **`WptsExtensions.dll`** को हाइजैक करें। एक बार **पथ** और **नाम** पता चल जाएँ, तो दुर्भावनापूर्ण DLL बनाएँ।

आप [**इनमें से कोई भी उदाहरण आज़मा सकते हैं**](README.md#creating-and-compiling-dlls)। आप ऐसे पेलोड चला सकते हैं: रिवर्स शेल प्राप्त करना, उपयोगकर्ता जोड़ना, बीकन चलाना...

> [!WARNING]
> ध्यान दें कि **सभी सेवाएँ नहीं चलतीं** **`NT AUTHORITY\SYSTEM`** के रूप में। कुछ **`NT AUTHORITY\LOCAL SERVICE`** के रूप में चलती हैं, जिसके पास **कम विशेषाधिकार** होते हैं; इसलिए ऐसी किसी सेवा का दुरुपयोग करने से आप नया उपयोगकर्ता नहीं बना पाएँगे।\
> हालाँकि, उस खाते को **`SeImpersonatePrivilege`** उपयोगकर्ता अधिकार प्राप्त है, इसलिए आप [**विशेषाधिकार बढ़ाने के लिए Potato suite का उपयोग कर सकते हैं**](../roguepotato-and-printspoofer.md)। इस मामले में, उपयोगकर्ता बनाने की कोशिश करने की तुलना में रिवर्स शेल बेहतर विकल्प है।

**Task Scheduler** सेवा आम तौर पर **`NT AUTHORITY\SYSTEM`** के रूप में चलती है, लेकिन वास्तविक डिप्लॉयमेंट की पुष्टि करें और केवल सेवा के नाम से निष्पादन की पहचान का अनुमान न लगाएँ:<sup>[[3]](#references)</sup>

```powershell
Get-CimInstance Win32_Service -Filter "Name='Schedule'" | Select-Object Name, StartName, State, PathName
```

**दुर्भावनापूर्ण Dll बनाने के बाद** (_मेरे मामले में मैंने x64 रिवर्स शेल इस्तेमाल किया और मुझे शेल वापस मिला, लेकिन Defender ने उसे मार दिया क्योंकि वह msfvenom से था_), इसे लिखने योग्य System Path में **WptsExtensions.dll** नाम से सहेजें और कंप्यूटर को **रीस्टार्ट** करें (या सेवा रीस्टार्ट करें अथवा प्रभावित सेवा/प्रोग्राम को फिर से चलाने के लिए जो भी करना पड़े, वह करें)।

सेवा दोबारा शुरू होने पर, **DLL लोड और निष्पादित होना चाहिए** (यह जाँचने के लिए कि **लाइब्रेरी अपेक्षा के अनुसार लोड हुई**, आप **Procmon** वाली तरकीब **दोबारा इस्तेमाल** कर सकते हैं)।

> [!NOTE]
> ट्रिगर करने से पहले सफ़ाई की योजना बनाएँ। कोई सेवा DLL को मैप करके रख सकती है और उसके रुकने तक फ़ाइल को लॉक कर सकती है; `WptsExtensions.dll` के लिए, Task Scheduler को रोकने हेतु उन्नत अधिकारों की आवश्यकता होती है। वांछित संदर्भ प्राप्त करने के बाद, लक्ष्य को सुरक्षित रूप से रोकें, पेलोड हटाएँ और केवल लैब के लिए किए गए किसी भी `PATH` बदलाव को वापस करें।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="remediation--detection"></span>उपचार / पहचान

Machine `PATH` की हर डायरेक्टरी से कमज़ोर लेखन अनुमतियाँ हटाएँ और पुरानी प्रविष्टियाँ मिटाएँ। डेवलपरों को पूरी पाथ के ज़रिए विश्वसनीय लाइब्रेरी लोड करनी चाहिए या `SetDefaultDllDirectories` / `LoadLibraryEx` के खोज फ़्लैग से रिज़ॉल्यूशन सीमित करना चाहिए। डिफेंडर, Machine `PATH` में बदलावों का उन विशेषाधिकार-प्राप्त प्रक्रियाओं से संबंध जोड़ सकते हैं जो गैर-सिस्टम, उपयोगकर्ता-लेखनीय डायरेक्टरी से DLL लोड करती हैं।<sup>[[2]](#references)[[4]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Windows DLL Hijacking (उम्मीद है) स्पष्ट किया गया](https://itm4n.github.io/windows-dll-hijacking-clarified/)
- [2] [स्थायित्व या विशेषाधिकार वृद्धि के लिए संदिग्ध DLL लोड की गई](https://www.elastic.co/guide/en/security/current/suspicious-dll-loaded-for-persistence-or-privilege-escalation.html)
- [3] [DLL Hijacking – Windows में विशेषाधिकार वृद्धि](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll)
- [4] [डायनामिक-लिंक लाइब्रेरी का खोज क्रम](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [5] [पर्यावरण चर](https://learn.microsoft.com/en-us/windows/win32/procthread/environment-variables)
{{#include ../../../banners/hacktricks-training.md}}
