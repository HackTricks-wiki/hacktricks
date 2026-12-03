# <span class="translation-source-anchor" id="local-cloud-storage"></span>स्थानीय क्लाउड स्टोरेज

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="local-storage-emulators-and-account-keys"></span>स्थानीय स्टोरेज एमुलेटर और खाते की कुंजियाँ

कंटेनर में चल रहा Azure-संगत Blob एमुलेटर अपने होस्ट या ब्रिज नेटवर्क से पहुँच योग्य हो सकता है, भले ही स्टोरेज सेवा बाहरी रूप से उपलब्ध न हो। खाते का नाम और कुंजी खोजने के लिए पढ़ने योग्य स्थानीय कॉन्फ़िगरेशन और बैकअप फ़ाइल के मेटाडेटा की समीक्षा करें, लेकिन सामान्य सूचीकरण के दौरान कुंजी न दिखाएँ। [Azurite कस्टम स्थानीय खाता कुंजियों का समर्थन करता है](https://learn.microsoft.com/en-us/azure/storage/common/storage-connect-azurite); [Shared Key प्राधिकरण](https://learn.microsoft.com/en-us/azure/storage/common/authorize-data-access) संबंधित खाते के डेटा तक व्यापक पहुँच दे सकता है। केवल कुंजी फ़ाइल से यह सिद्ध नहीं होता कि विशेषाधिकार बढ़ाए जा सकते हैं: पुष्टि करें कि एंडपॉइंट पहुँच योग्य है, खाता और कुंजी स्वीकार किए जाते हैं, और विशिष्ट Blob में वास्तव में उच्च विशेषाधिकार वाली पहचान के लिए उपयोगी क्रेडेंशियल मौजूद है। यदि उसमें SSH निजी कुंजी है, तो उस पहचान के लिए संबंधित सार्वजनिक कुंजी भी अधिकृत होनी चाहिए और SSH पहुँच की अनुमति होनी चाहिए। एक बार उजागर होने की पुष्टि हो जाने पर कुंजी को सुरक्षित रखें और बदल दें।

## <span class="translation-source-anchor" id="onedrive"></span>वनड्राइव

Windows में, आप OneDrive फ़ोल्डर `\Users\<username>\AppData\Local\Microsoft\OneDrive` में पा सकते हैं। और `logs\Personal` के अंदर `SyncDiagnostics.log` फ़ाइल मिल सकती है, जिसमें सिंक्रनाइज़ की गई फ़ाइलों से जुड़ा कुछ दिलचस्प डेटा होता है:<sup>[[3]](#references)</sup>

- बाइट में आकार
- निर्माण की तारीख
- संशोधन की तारीख
- क्लाउड में फ़ाइलों की संख्या
- फ़ोल्डर में फ़ाइलों की संख्या
- **CID**: OneDrive उपयोगकर्ता की विशिष्ट ID
- रिपोर्ट तैयार करने का समय
- OS की हार्ड डिस्क का आकार

CID मिल जाने पर, **इस ID वाली फ़ाइलें खोजना** उचित है। आपको इस नाम वाली फ़ाइलें मिल सकती हैं: _**\<CID>.ini**_ और _**\<CID>.dat**_ , जिनमें दिलचस्प जानकारी हो सकती है, जैसे उन फ़ाइलों के नाम जो OneDrive के साथ सिंक्रनाइज़ की गई हैं।<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="google-drive"></span>गूगल ड्राइव

Windows पर पुराने Google Drive Backup and Sync क्लाइंट के आर्टिफ़ैक्ट `\Users\<username>\AppData\Local\Google\Drive\user_default` में ढूँढ़ें। `sync_log.log` फ़ाइल क्लाइंट के सिंक्रनाइज़ेशन सत्रों और फ़ाइल बनाने, संशोधित करने तथा हटाने की घटनाओं का रिकॉर्ड रखती है।<sup>[[4]](#references)[[6]](#references)</sup>

**`Cloud_graph\Cloud_graph.db`** फ़ाइल एक SQLite डेटाबेस है।<sup>[[6]](#references)</sup> इसमें **`cloud_graph_entry`** तालिका होती है। इस तालिका में आप **सिंक की गई** **फ़ाइलों** के **नाम**, संशोधन का समय, आकार और फ़ाइलों का MD5 चेकसम देख सकते हैं।

संबंधित **`snapshot.db`** डेटाबेस की **`cloud_entry`** तालिका में हटाए गए रिकॉर्ड फ़ाइल नामों, टाइमस्टैम्प, आकार और चेकसम सहित बने रह सकते हैं।<sup>[[4]](#references)</sup>

**`Sync_config.db`** डेटाबेस की तालिका में खाते का ईमेल पता, साझा किए गए फ़ोल्डरों का पथ और Google Drive का संस्करण होता है।<sup>[[3]](#references)[[6]](#references)</sup>

## Dropbox

Dropbox फ़ाइलों को प्रबंधित करने के लिए **SQLite डेटाबेस** का उपयोग करता है।<sup>[[2]](#references)</sup> इसमें\
आप डेटाबेस इन फ़ोल्डरों में पा सकते हैं:

- `\Users\<username>\AppData\Local\Dropbox`
- `\Users\<username>\AppData\Local\Dropbox\Instance1`
- `\Users\<username>\AppData\Roaming\Dropbox`

और मुख्य डेटाबेस हैं:

- Sigstore.dbx
- Filecache.dbx
- Deleted.dbx
- Config.dbx

".dbx" एक्सटेंशन का मतलब है कि **डेटाबेस** **एन्क्रिप्टेड** हैं। Dropbox **DPAPI** ([https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN](<https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN>)) का उपयोग करता है।<sup>[[1]](#references)</sup>

Dropbox द्वारा उपयोग किए जाने वाले एन्क्रिप्शन को बेहतर ढंग से समझने के लिए, [https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html) पढ़ें।<sup>[[1]](#references)[[2]](#references)</sup>

हालाँकि, मुख्य जानकारी यह है:<sup>[[1]](#references)</sup>

- **एंट्रॉपी**: d114a55212655f74bd772e37e64aee9b
- **सॉल्ट**: 0D638C092E8B82FC452883F95F355B8E
- **एल्गोरिदम**: PBKDF2
- **इटरेशन**: 1066

इस जानकारी के अलावा, डेटाबेस को डिक्रिप्ट करने के लिए आपको अभी भी इनकी ज़रूरत होगी:<sup>[[2]](#references)</sup>

- **एन्क्रिप्ट की गई DPAPI कुंजी**: यह रजिस्ट्री में `NTUSER.DAT\Software\Dropbox\ks\client` के अंदर मिल सकती है (इस डेटा को बाइनरी के रूप में एक्सपोर्ट करें)
- **`SYSTEM`** और **`SECURITY`** हाइव्स
- **DPAPI मास्टर कुंजियाँ**: ये `\Users\<username>\AppData\Roaming\Microsoft\Protect` में मिल सकती हैं
- Windows उपयोगकर्ता का **उपयोगकर्ता नाम** और **पासवर्ड**

इसके बाद आप [**DataProtectionDecryptor**](https://nirsoft.net/utils/dpapi_data_decryptor.html)**:** टूल का उपयोग कर सकते हैं

![Google Drive - Dropbox: इसके बाद आप DataProtectionDecryptor टूल का उपयोग कर सकते हैं](<../../../images/image (443).png>)

अगर सब कुछ अपेक्षा के अनुसार होता है, तो टूल वह **प्राथमिक कुंजी** बताएगा जिसे आपको **मूल कुंजी वापस पाने के लिए उपयोग करना होगा**। मूल कुंजी वापस पाने के लिए, बस इस [cyber_chef रेसिपी](<https://gchq.github.io/CyberChef/index.html#recipe=Derive_PBKDF2_key(%7B'option':'Hex','string':'98FD6A76ECB87DE8DAB4623123402167'%7D,128,1066,'SHA1',%7B'option':'Hex','string':'0D638C092E8B82FC452883F95F355B8E'%7D)>) का उपयोग करें और रेसिपी में "पासफ़्रेज़" के रूप में प्राथमिक कुंजी डालें।

परिणामी हेक्स, डेटाबेस को एन्क्रिप्ट करने के लिए उपयोग की जाने वाली अंतिम कुंजी है, जिन्हें इससे डिक्रिप्ट किया जा सकता है:<sup>[[2]](#references)</sup>

```bash
sqlite -k <Obtained Key> config.dbx ".backup config.db" #This decompress the config.dbx and creates a clear text backup in config.db
```

**`config.dbx`** डेटाबेस में यह जानकारी होती है:

- **ईमेल**: उपयोगकर्ता का ईमेल
- **usernamedisplayname**: उपयोगकर्ता का नाम
- **dropbox_path**: वह पथ जहाँ ड्रॉपबॉक्स फ़ोल्डर स्थित है
- **Host_id: Hash** का उपयोग क्लाउड पर प्रमाणित करने के लिए किया जाता है। इसे केवल वेब से ही रद्द किया जा सकता है।
- **Root_ns**: उपयोगकर्ता पहचानकर्ता

**`filecache.db`** डेटाबेस में ड्रॉपबॉक्स के साथ सिंक्रनाइज़ की गई सभी फ़ाइलों और फ़ोल्डरों की जानकारी होती है। तालिका `File_journal` में सबसे उपयोगी जानकारी है:<sup>[[5]](#references)</sup>

- **Server_path**: सर्वर में फ़ाइल का स्थान बताने वाला पथ (इस पथ से पहले क्लाइंट का `host_id` आता है)।
- **local_sjid**: फ़ाइल का संस्करण
- **local_mtime**: संशोधन की तारीख
- **local_ctime**: निर्माण की तारीख

इस डेटाबेस की अन्य तालिकाओं में अधिक दिलचस्प जानकारी होती है:

- **block_cache**: ड्रॉपबॉक्स की सभी फ़ाइलों और फ़ोल्डरों का हैश
- **block_ref**: तालिका `block_cache` की हैश ID को तालिका `file_journal` में मौजूद फ़ाइल ID से जोड़ता है
- **mount_table**: ड्रॉपबॉक्स के साझा फ़ोल्डर
- **deleted_fields**: ड्रॉपबॉक्स की हटाई गई फ़ाइलें
- **date_added**

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [ड्रॉपबॉक्स सॉफ़्टवेयर सुरक्षा का एक आलोचनात्मक विश्लेषण (hack.lu 2012)](http://archive.hack.lu/2012/Dropbox%20security.pdf)
- [2] [ड्रॉपबॉक्स DBX डिक्रिप्शन पर अपनी जानकारी ताज़ा करें](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html)
- [3] [क्लाउड स्टोरेज का फोरेंसिक विश्लेषण (डैरेन क्विक, 2012)](https://studylib.net/doc/9417205/cloud-storage-forensic-analysis)
- [4] [NIST CFReDS डेटा लीक मामला: लीक के उत्तर](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf)
- [5] [ड्रॉपबॉक्स फोरेंसिक्स](https://www.forensicfocus.com/articles/dropbox-forensics/)
- [6] [विंडोज़ में Google Drive के उपयोग के अवशेष](https://digitalinvestigator.blogspot.com/2021/03/artifacts-of-google-drive-usage-on.html)

{{#include ../../../banners/hacktricks-training.md}}
