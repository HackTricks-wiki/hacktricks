# <span class="translation-source-anchor" id="kerberos-double-hop-problem"></span>Kerberos डबल हॉप समस्या

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="introduction"></span>परिचय

Kerberos प्रमाणीकरण का **दो** **हॉप** पर उपयोग करने पर Kerberos "डबल हॉप" समस्या उत्पन्न होती है, उदाहरण के लिए **PowerShell**/**WinRM** का उपयोग करते समय।

जब **प्रमाणीकरण** **Kerberos** के माध्यम से होता है, तो **क्रेडेंशियल** **मेमोरी में** कैश **नहीं** होते। इसलिए, यदि आप mimikatz चलाते हैं, तो मशीन में उपयोगकर्ता के **क्रेडेंशियल नहीं मिलेंगे** , भले ही वह प्रक्रियाएँ चला रहा हो।

ऐसा इसलिए है क्योंकि Kerberos से कनेक्ट करते समय ये चरण होते हैं:<sup>[[1]](#references)</sup>

1. User1 क्रेडेंशियल देता है और **डोमेन नियंत्रक** User1 को Kerberos **TGT** लौटाता है।
2. User1, **TGT** का उपयोग करके Server1 से **कनेक्ट** होने के लिए **सेवा टिकट** का अनुरोध करता है।
3. User1, **Server1** से **कनेक्ट** होता है और **सेवा टिकट** देता है।
4. **Server1** के पास User1 के **क्रेडेंशियल** या User1 का **TGT** कैश **नहीं** है। इसलिए, जब Server1 से User1 दूसरे सर्वर में लॉगिन करने की कोशिश करता है, तो वह **प्रमाणीकरण नहीं कर पाता**।

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>अप्रतिबंधित डेलिगेशन

यदि PC में **अप्रतिबंधित डेलिगेशन** सक्षम है, तो ऐसा नहीं होगा, क्योंकि **सर्वर** उस तक पहुँचने वाले प्रत्येक उपयोगकर्ता का **TGT** **प्राप्त** कर लेगा। इसके अलावा, यदि अप्रतिबंधित डेलिगेशन का उपयोग किया जाता है, तो संभवतः आप इसके ज़रिए **डोमेन नियंत्रक को अपने नियंत्रण में ले सकते हैं**।\
[**अप्रतिबंधित डेलिगेशन पृष्ठ पर अधिक जानकारी**](unconstrained-delegation.md)।

### CredSSP

इस समस्या से बचने का एक और तरीका, जो [**खास तौर पर असुरक्षित**](https://docs.microsoft.com/en-us/powershell/module/microsoft.wsman.management/enable-wsmancredssp?view=powershell-7) है, **Credential Security Support Provider** है। Microsoft के अनुसार:

> CredSSP प्रमाणीकरण उपयोगकर्ता के क्रेडेंशियल स्थानीय कंप्यूटर से दूरस्थ कंप्यूटर को सौंपता है। इस तरीके से दूरस्थ ऑपरेशन का सुरक्षा जोखिम बढ़ जाता है। यदि दूरस्थ कंप्यूटर से छेड़छाड़ की जाती है, तो उसे क्रेडेंशियल सौंपे जाने पर उनका उपयोग नेटवर्क सत्र को नियंत्रित करने के लिए किया जा सकता है।

सुरक्षा संबंधी चिंताओं के कारण, उत्पादन प्रणालियों, संवेदनशील नेटवर्कों और ऐसे ही परिवेशों में **CredSSP** को अक्षम रखने की पुरज़ोर सिफारिश की जाती है। यह पता लगाने के लिए कि **CredSSP** सक्षम है या नहीं, `Get-WSManCredSSP` कमांड चलाया जा सकता है। यह कमांड **CredSSP की स्थिति की जाँच** करने देता है और इसे दूरस्थ रूप से भी चलाया जा सकता है, बशर्ते **WinRM** सक्षम हो।

```bash
Invoke-Command -ComputerName bizintel -Credential ta\redsuit -ScriptBlock {
    Get-WSManCredSSP
}
```

### <span class="translation-source-anchor" id="remote-credential-guard-rcg"></span>रिमोट क्रेडेंशियल गार्ड (RCG)

**Remote Credential Guard** उपयोगकर्ता का TGT मूल वर्कस्टेशन पर ही रखता है, और साथ ही RDP सत्र को अगले हॉप पर नए Kerberos सेवा टिकटों का अनुरोध करने देता है। **कंप्यूटर कॉन्फ़िगरेशन > प्रशासनिक टेम्पलेट > सिस्टम > क्रेडेंशियल डेलिगेशन > दूरस्थ सर्वरों को क्रेडेंशियल सौंपना प्रतिबंधित करें** सक्षम करें और **Remote Credential Guard आवश्यक करें** चुनें, इसके बाद CredSSP पर निर्भर होने के बजाय `mstsc.exe /remoteGuard /v:server1` का उपयोग करके कनेक्ट करें।

Microsoft ने Windows 11 22H2+ पर मल्टी-हॉप एक्सेस के लिए RCG को **अप्रैल 2024 के संचयी अपडेट** (KB5036896/KB5036899/KB5036894) आने तक तोड़ दिया था। क्लाइंट और मध्यवर्ती सर्वर को पैच करें, वरना दूसरा हॉप फिर भी विफल होगा।<sup>[[5]](#references)</sup> त्वरित हॉटफ़िक्स जाँच:

```powershell
("KB5036896","KB5036899","KB5036894") | ForEach-Object {
    Get-HotFix -Id $_ -ErrorAction SilentlyContinue
}
```

इन बिल्ड्स के इंस्टॉल होने पर, RDP हॉप पहले सर्वर पर दोबारा इस्तेमाल किए जा सकने वाले सीक्रेट उजागर किए बिना, आगे के Kerberos चैलेंज पूरे कर सकता है।

## <span class="translation-source-anchor" id="workarounds"></span>वैकल्पिक उपाय

### <span class="translation-source-anchor" id="invoke-command"></span>कमांड चलाएँ

डबल-हॉप समस्या को हल करने के लिए, नेस्टेड `Invoke-Command` वाली विधि प्रस्तुत की गई है। इससे समस्या सीधे हल नहीं होती, लेकिन विशेष कॉन्फ़िगरेशन की आवश्यकता के बिना एक वैकल्पिक उपाय मिलता है। इस तरीके से शुरुआती हमलावर मशीन से चलाए गए PowerShell कमांड के ज़रिए, या पहले सर्वर के साथ पहले से स्थापित PS-Session के माध्यम से, द्वितीयक सर्वर पर कमांड (`hostname`) चलाया जा सकता है। यह ऐसे किया जाता है:<sup>[[2]](#references)</sup>

```bash
$cred = Get-Credential ta\redsuit
Invoke-Command -ComputerName bizintel -Credential $cred -ScriptBlock {
    Invoke-Command -ComputerName secdev -Credential $cred -ScriptBlock {hostname}
}
```

वैकल्पिक रूप से, पहले सर्वर के साथ PS-Session स्थापित करके और कार्यों को केंद्रीकृत करने के लिए `$cred` का उपयोग करते हुए `Invoke-Command` चलाने का सुझाव दिया गया है।

### <span class="translation-source-anchor" id="register-pssession-configuration"></span>PSSession कॉन्फ़िगरेशन रजिस्टर करें

डबल-हॉप समस्या को बायपास करने के एक समाधान में `Register-PSSessionConfiguration` को `Enter-PSSession` के साथ इस्तेमाल करना शामिल है। इस तरीके के लिए `evil-winrm` से अलग तरीका अपनाना पड़ता है और इससे ऐसा सेशन मिलता है जो डबल-हॉप की सीमा से प्रभावित नहीं होता।<sup>[[3]](#references)[[4]](#references)</sup>

```bash
Register-PSSessionConfiguration -Name doublehopsess -RunAsCredential domain_name\username
Restart-Service WinRM
Enter-PSSession -ConfigurationName doublehopsess -ComputerName TARGET_PC -Credential domain_name\username
klist
```

### <span class="translation-source-anchor" id="portforwarding"></span>पोर्ट फ़ॉरवर्डिंग

मध्यवर्ती लक्ष्य पर स्थानीय प्रशासकों के लिए, पोर्ट फ़ॉरवर्डिंग से अंतिम सर्वर को अनुरोध भेजे जा सकते हैं। `netsh` का उपयोग करके पोर्ट फ़ॉरवर्डिंग का नियम जोड़ा जा सकता है; साथ ही, फ़ॉरवर्ड किए गए पोर्ट की अनुमति देने के लिए Windows फ़ायरवॉल का नियम भी जोड़ा जा सकता है।<sup>[[2]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenport=5446 listenaddress=10.35.8.17 connectport=5985 connectaddress=10.35.8.23
netsh advfirewall firewall add rule name=fwd dir=in action=allow protocol=TCP localport=5446
```

#### winrs.exe

WinRM अनुरोध फ़ॉरवर्ड करने के लिए `winrs.exe` का उपयोग किया जा सकता है। यदि PowerShell की निगरानी चिंता का विषय हो, तो यह संभवतः कम आसानी से पता चलने वाला विकल्प है।<sup>[[2]](#references)</sup> नीचे दिया गया कमांड इसका उपयोग दिखाता है:

```bash
winrs -r:http://bizintel:5446 -u:ta\redsuit -p:2600leet hostname
```

### OpenSSH

पहले सर्वर पर OpenSSH इंस्टॉल करने से डबल-हॉप समस्या का एक वैकल्पिक उपाय मिलता है, जो खास तौर पर जंप बॉक्स परिदृश्यों में उपयोगी है। इस तरीके में CLI के ज़रिए OpenSSH for Windows इंस्टॉल और सेट अप करना आवश्यक है। Password Authentication के लिए कॉन्फ़िगर करने पर, मध्यवर्ती सर्वर उपयोगकर्ता की ओर से TGT प्राप्त कर सकता है।<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="openssh-installation-steps"></span>OpenSSH इंस्टॉलेशन के चरण

1. OpenSSH की नवीनतम रिलीज़ की zip फ़ाइल डाउनलोड करें और उसे लक्ष्य सर्वर पर ले जाएँ।
2. फ़ाइल को अनज़िप करें और `Install-sshd.ps1` स्क्रिप्ट चलाएँ।
3. पोर्ट 22 खोलने के लिए फ़ायरवॉल नियम जोड़ें और जाँचें कि SSH सेवाएँ चल रही हैं।

`Connection reset` त्रुटियों को ठीक करने के लिए, OpenSSH डायरेक्टरी पर सभी को पढ़ने और चलाने की अनुमति देने हेतु अनुमतियाँ अपडेट करनी पड़ सकती हैं।

```bash
icacls.exe "C:\Users\redsuit\Documents\ssh\OpenSSH-Win64" /grant Everyone:RX /T
```

### <span class="translation-source-anchor" id="lsa-whisperer-cachelogon-advanced"></span>LSA Whisperer CacheLogon (उन्नत)

**LSA Whisperer** (2024) `msv1_0!CacheLogon` पैकेज कॉल को उजागर करता है, ताकि आप `LogonUser` के साथ नया सत्र बनाने के बजाय किसी मौजूदा *नेटवर्क लॉगऑन* में ज्ञात NT हैश डाल सकें। लॉगऑन सत्र में हैश डालकर, जिसे WinRM/PowerShell ने पहले ही हॉप #1 पर खोला है, वह होस्ट स्पष्ट क्रेडेंशियल संग्रहीत किए बिना या अतिरिक्त 4624 इवेंट बनाए बिना हॉप #2 पर प्रमाणित हो सकता है।<sup>[[6]](#references)</sup>

1. LSASS के अंदर कोड निष्पादन प्राप्त करें (या तो PPL को अक्षम/दुरुपयोग करें या अपने नियंत्रण वाले लैब VM पर चलाएँ)।
2. लॉगऑन सत्रों की गणना करें (जैसे `lsa.exe sessions`) और अपने रिमोटिंग संदर्भ से संबंधित LUID कैप्चर करें।
3. NT हैश पहले से गणना करके उसे `CacheLogon` को दें, फिर काम पूरा होने पर उसे साफ़ कर दें।

```powershell
lsa.exe cachelogon --session 0x3e4 --domain ta --username redsuit --nthash a7c5480e8c1ef0ffec54e99275e6e0f7
lsa.exe cacheclear --session 0x3e4
```

कैश सीड करने के बाद, हॉप #1 से `Invoke-Command`/`New-PSSession` फिर से चलाएँ: LSASS दूसरे हॉप की Kerberos/NTLM चुनौतियों को पूरा करने के लिए डाला गया हैश फिर से इस्तेमाल करेगा, जिससे डबल-हॉप की बाधा आसानी से पार हो जाएगी। इसका समझौता अधिक टेलीमेट्री (LSASS में कोड निष्पादन) है, इसलिए इसे उन कठिन-प्रतिबंधित परिवेशों के लिए रखें जहाँ CredSSP/RCG की अनुमति नहीं है।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Kerberos डबल हॉप को समझना - Microsoft Community Hub](https://techcommunity.microsoft.com/t5/ask-the-directory-services-team/understanding-kerberos-double-hop/ba-p/395463?lightbox-message-images-395463=102145i720503211E78AC20)
- [2] [Kerberos डबल-हॉप के समाधान](https://posts.slayerlabs.com/double-hop/)
- [3] [मल्टी-हॉप PowerShell रिमोटिंग का एक और समाधान](https://learn.microsoft.com/en-gb/archive/blogs/sergey_babkins_blog/another-solution-to-multi-hop-powershell-remoting)
- [4] [CredSSP का उपयोग किए बिना PowerShell मल्टी-हॉप समस्या हल करें](https://4sysops.com/archives/solve-the-powershell-multi-hop-problem-without-using-credssp/)
- [5] [9 अप्रैल, 2024—KB5036896 (OS Build 17763.5696)](https://support.microsoft.com/en-au/topic/april-9-2024-kb5036896-os-build-17763-5696-efb580f1-2ce4-4695-b76c-d2068a00fb92)
- [6] [LSA Whisperer](https://specterops.io/blog/2024/04/17/lsa-whisperer/)

{{#include ../../banners/hacktricks-training.md}}
