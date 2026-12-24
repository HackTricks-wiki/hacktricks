# <span class="translation-source-anchor" id="file-integrity-monitoring"></span>फ़ाइल अखंडता की निगरानी

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="baseline"></span>बेसलाइन

बेसलाइन में सिस्टम के कुछ हिस्सों का स्नैपशॉट लेना शामिल है, ताकि **भविष्य की स्थिति से उसकी तुलना करके बदलावों को उजागर किया जा सके**।

उदाहरण के लिए, आप फ़ाइल सिस्टम की हर फ़ाइल का हैश निकालकर संग्रहीत कर सकते हैं, ताकि पता लगाया जा सके कि किन फ़ाइलों में बदलाव किया गया।\
यह काम बनाए गए उपयोगकर्ता खातों, चल रही प्रक्रियाओं, सेवाओं और ऐसी किसी भी अन्य चीज़ के साथ भी किया जा सकता है जिसमें बहुत कम या बिल्कुल बदलाव नहीं होना चाहिए।

एक **उपयोगी बेसलाइन** में आम तौर पर केवल डाइजेस्ट से अधिक जानकारी संग्रहीत होती है: अनुमतियाँ, स्वामी, समूह, टाइमस्टैम्प, इनोड, सिमलिंक लक्ष्य, ACL और चुने हुए विस्तारित एट्रिब्यूट भी ट्रैक करने लायक हैं।<sup>[[4]](#references)</sup> हमलावरों की तलाश के नज़रिए से, इससे **केवल-अनुमति में छेड़छाड़**, **एटॉमिक फ़ाइल प्रतिस्थापन** और **बदली गई सेवा/यूनिट फ़ाइलों के ज़रिए स्थायित्व** का पता लगाने में मदद मिलती है, भले ही सबसे पहले सामग्री का हैश न बदले।

### <span class="translation-source-anchor" id="file-integrity-monitoring-1"></span>फ़ाइल अखंडता की निगरानी

फ़ाइल अखंडता निगरानी (FIM) एक महत्वपूर्ण सुरक्षा तकनीक है, जो फ़ाइलों में होने वाले बदलावों को ट्रैक करके IT परिवेशों और डेटा की सुरक्षा करती है। इसमें आम तौर पर ये शामिल होते हैं:<sup>[[1]](#references)[[3]](#references)</sup>

1. **बेसलाइन तुलना:** भविष्य में तुलना के लिए मेटाडेटा और क्रिप्टोग्राफ़िक चेकसम (अधिमानतः `SHA-256` या उससे बेहतर) संग्रहीत करें।
2. **रीयल-टाइम सूचनाएँ:** यह जानने के लिए OS के मूल फ़ाइल इवेंट की सदस्यता लें कि **कौन-सी फ़ाइल कब बदली और आदर्श रूप से किस प्रक्रिया/उपयोगकर्ता ने उसे छुआ**।
3. **समय-समय पर फिर से स्कैन:** रीबूट, छूटे हुए इवेंट, एजेंट आउटेज या जानबूझकर की गई एंटी-फॉरेंसिक गतिविधि के बाद भरोसा फिर से स्थापित करें।

खतरे की तलाश के लिए, FIM आम तौर पर **उच्च-मूल्य वाले पथों** पर केंद्रित होने पर अधिक उपयोगी होता है, जैसे:

- `/etc`, `/boot`, `/usr/local/bin`, `/usr/local/sbin`
- `systemd` यूनिट, क्रॉन लोकेशन, SSH सामग्री, PAM मॉड्यूल, वेब रूट
- Windows के स्थायित्व वाले स्थान, सेवा बाइनरी, निर्धारित कार्यों की फ़ाइलें, स्टार्टअप फ़ोल्डर
- कंटेनर की लिखने योग्य लेयर और बाइंड-माउंट किए गए सीक्रेट/कॉन्फ़िगरेशन

## <span class="translation-source-anchor" id="real-time-backends--blind-spots"></span>रीयल-टाइम बैकएंड और ब्लाइंड स्पॉट

### Linux

डेटा संग्रह का बैकएंड मायने रखता है:<sup>[[2]](#references)[[9]](#references)</sup>

- **`inotify` / `fsnotify`**: आसान और आम, लेकिन वॉच की सीमाएँ समाप्त हो सकती हैं और कुछ विशेष स्थितियाँ छूट जाती हैं।
- **`auditd` / ऑडिट फ़्रेमवर्क**: जब आपको यह जानना हो कि **फ़ाइल किसने बदली** (लॉगिन UID, प्रोसेस ID और प्रोसेस का नाम), तब बेहतर है।
- **`eBPF` / `kprobes`**: आधुनिक FIM स्टैक में इवेंट को अधिक समृद्ध बनाने और साधारण `inotify` डिप्लॉयमेंट की कुछ परिचालन कठिनाइयाँ कम करने के लिए इस्तेमाल किए जाने वाले नए विकल्प।

कुछ व्यावहारिक सावधानियाँ:<sup>[[1]](#references)[[5]](#references)</sup>

- यदि कोई प्रोग्राम `write temp -> rename` से किसी फ़ाइल को **बदल देता है** , तो केवल उस फ़ाइल की निगरानी करना उपयोगी नहीं रह सकता। केवल फ़ाइल की नहीं, बल्कि **पैरेंट डायरेक्टरी की निगरानी करें**।
- `inotify`-आधारित कलेक्टर **बहुत बड़े डायरेक्टरी ट्री**, **हार्ड-लिंक गतिविधि** के दौरान या **निगरानी की जा रही फ़ाइल हटाए जाने** के बाद इवेंट चूक सकते हैं या उनका प्रदर्शन घट सकता है।
- बहुत बड़े रिकर्सिव वॉच सेट चुपचाप विफल हो सकते हैं, यदि `fs.inotify.max_user_watches`, `max_user_instances` या `max_queued_events` का मान बहुत कम हो।
- `inotify`-आधारित निगरानी में, नेटवर्क फ़ाइल सिस्टम एक ऐसा ब्लाइंड स्पॉट हैं जहाँ दूरस्थ बदलावों की रिपोर्ट नहीं की जाती।

AIDE के साथ बेसलाइन और सत्यापन का उदाहरण:<sup>[[4]](#references)</sup>

```bash
aide --init
mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db
aide --check
```

हमलावर के बने रहने के रास्तों पर केंद्रित `osquery` FIM कॉन्फ़िगरेशन का उदाहरण:<sup>[[1]](#references)</sup>

```json
{
  "schedule": {
    "fim": {
      "query": "SELECT * FROM file_events;",
      "interval": 300,
      "removed": false
    }
  },
  "file_paths": {
    "etc": ["/etc/%%"],
    "systemd": ["/etc/systemd/system/%%", "/usr/lib/systemd/system/%%"],
    "ssh": ["/root/.ssh/%%", "/home/%/.ssh/%%"]
  }
}
```

यदि आपको केवल पाथ-स्तर के बदलावों के बजाय **प्रोसेस का स्रोत निर्धारण** चाहिए, तो `osquery` `process_file_events` या Wazuh `whodata` मोड जैसी ऑडिट-समर्थित टेलीमेट्री को प्राथमिकता दें।<sup>[[1]](#references)[[3]](#references)[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="io_uring-syscall-telemetry-is-not-fim"></span>`io_uring`: सिस्टम कॉल टेलीमेट्री FIM नहीं है

आधुनिक Linux में, `openat(2)`, `write(2)` या अन्य सिस्टम कॉल एंट्री पॉइंट की निगरानी करना **परिणामस्वरूप होने वाली फ़ाइल सिस्टम कार्रवाई की निगरानी के बराबर नहीं है**। 2025 के **Curing** प्रूफ़ ऑफ़ कॉन्सेप्ट ने `io_uring` के ज़रिए फ़ाइल और नेटवर्क अनुरोध कतार में लगाए, इसलिए केवल संबंधित प्रति-ऑपरेशन सिस्टम कॉल एंट्री से जुड़े उत्पादों या नीतियों को प्रोसेस टेलीमेट्री नहीं मिली। इन्हीं परीक्षणों में, पाथ-सीमित FIM घटक ने फ़ाइल में हुए बदलावों को फिर भी देखा, जिससे पता चलता है कि यह **हुक-स्थापन का ब्लाइंड स्पॉट** है, न कि अनुमति को दरकिनार करना या हर FIM बैकएंड को निष्क्रिय करने का तरीका।<sup>[[10]](#references)</sup>

सेंसर का सत्यापन करते समय, उसी कैनरी में कई तरीकों से बदलाव करें: सामान्य `write`, `mmap` + `msync`, `truncate`, `sendfile`/`copy_file_range`, एटॉमिक प्रतिस्थापन और `io_uring`। जाँचें कि अंतिम हैश में बदलाव का पता चला है या नहीं, और यह भी कि इवेंट में ज़िम्मेदार प्रोसेस, कंटेनर/cgroup, नेमस्पेस में दिखाई देने वाला पाथ, इनोड और नाम बदलने वाली फ़ाइलों की जोड़ी सुरक्षित रहती है या नहीं। रीयल-टाइम इवेंट का न मिलना और उसके बाद आवधिक स्कैन में विसंगति दिखना **टेलीमेट्री की हानि** माना जाना चाहिए, न कि एक सामान्य, अस्पष्ट बदलाव।<sup>[[10]](#references)[[11]](#references)</sup>

eBPF-आधारित निगरानी के लिए, सिस्टम कॉल एंट्री प्रोब की सूची के बजाय सामान्य कर्नेल प्रवर्तन बिंदुओं को प्राथमिकता दें। उदाहरण के लिए, Tetragon की फ़ाइल-एक्सेस नीति सामान्य I/O, `sendfile`, `copy_file_range`, AIO और `io_uring` को कवर करने के लिए `security_file_permission` का उपयोग करती है; यह मेमोरी मैपिंग के लिए `security_mmap_file` और आकार में बदलाव के लिए `security_path_truncate` को अलग से कवर करती है। यह भी दिखाता है कि एक हुक से शायद ही कभी पूरी कवरेज मिलती है।<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="windows"></span>विंडोज़

Windows पर, **बदलाव जर्नल** को **उच्च-सिग्नल प्रोसेस/फ़ाइल टेलीमेट्री** के साथ जोड़ने पर FIM अधिक प्रभावी होता है:<sup>[[6]](#references)[[7]](#references)</sup>

- **NTFS USN Journal** फ़ाइल बदलावों का प्रति-वॉल्यूम स्थायी लॉग प्रदान करता है।
- **Sysmon Event ID 11** फ़ाइल बनाने/ओवरराइट करने की पहचान में उपयोगी है।
- **Sysmon Event ID 2** **टाइमस्टॉम्प में हेरफेर** का पता लगाने में मदद करता है।
- **Sysmon Event ID 15** **नामित वैकल्पिक डेटा स्ट्रीम (ADS)** के लिए उपयोगी है, जैसे `Zone.Identifier` या छिपी हुई पेलोड स्ट्रीम।

USN की त्वरित प्रारंभिक जाँच के उदाहरण:<sup>[[7]](#references)</sup>

```cmd
fsutil usn queryjournal C:
fsutil usn readjournal C:
fsutil usn readdata C:\Windows\Temp\sample.bin
```

**टाइमस्टैम्प में हेरफेर**, **ADS के दुरुपयोग** और **USN से छेड़छाड़** से जुड़ी उन्नत एंटी-फॉरेंसिक तकनीकों के लिए [एंटी-फॉरेंसिक तकनीकें](anti-forensic-techniques.md) देखें।

### <span class="translation-source-anchor" id="containers"></span>कंटेनर

कंटेनर FIM अक्सर वास्तविक लेखन पथ का पता नहीं लगा पाता। Docker `overlay2` के साथ, कंटेनर फ़ाइल सिस्टम केवल-पढ़ने योग्य इमेज की `lowerdir` परतों को लिखने योग्य **ऊपरी परत** (`upperdir`/`diff`) के साथ जोड़ता है, और इमेज फ़ाइलों में लिखे गए बदलाव उस ऊपरी परत में कॉपी किए जाते हैं।<sup>[[8]](#references)</sup> इसलिए:

- अल्पकालिक कंटेनर के **भीतर** के पथों की ही निगरानी करने पर, कंटेनर दोबारा बनाए जाने के बाद हुए बदलाव छूट सकते हैं।
- लिखने योग्य परत या संबंधित बाइंड-माउंटेड वॉल्यूम को आधार देने वाले **होस्ट पथ** की निगरानी करना अक्सर अधिक उपयोगी होता है।
- इमेज की परतों पर FIM करना, चल रहे कंटेनर फ़ाइल सिस्टम पर FIM करने से अलग है।

जाँच के दौरान स्नैपशॉट की तुलना के लिए, [Docker कंटेनर और इमेज संशोधन विश्लेषण](docker-forensics.md#container-modification) देखें।

## <span class="translation-source-anchor" id="attacker-oriented-hunting-notes"></span>हमलावर-केंद्रित हंटिंग नोट्स

- **सेवा परिभाषाओं** और **कार्य शेड्यूलरों** को भी बाइनरी फ़ाइलों जितनी सावधानी से ट्रैक करें। हमलावर अक्सर `/bin/sshd` में पैच लगाने के बजाय यूनिट फ़ाइल, cron प्रविष्टि या टास्क XML में बदलाव करके सिस्टम में अपनी मौजूदगी बनाए रखते हैं।
- केवल कंटेंट हैश पर्याप्त नहीं है। कई बार समझौते के शुरुआती संकेत **स्वामी/मोड/xattr/ACL में बदलाव** के रूप में दिखते हैं।
- अगर आपको किसी गंभीर घुसपैठ का संदेह है, तो दोनों करें: नई गतिविधि के लिए **रीयल-टाइम FIM** और विश्वसनीय मीडिया से **कोल्ड बेसलाइन तुलना**।
- अगर हमलावर के पास रूट या कर्नेल-स्तर पर कोड चलाने की सुविधा है, तो FIM एजेंट और उसके डेटाबेस को अविश्वसनीय मानें। जब भी संभव हो, लॉग और बेसलाइन दूरस्थ रूप से या केवल-पढ़ने योग्य मीडिया पर संग्रहीत करें।<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>टूल

- [AIDE](https://aide.github.io/)
- [osquery](https://osquery.io/)
- [Wazuh FIM / Syscheck](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html).<sup>[[3]](#references)</sup>
- [Elastic Auditbeat फ़ाइल इंटेग्रिटी मॉड्यूल](https://www.elastic.co/docs/reference/beats/auditbeat/auditbeat-module-file_integrity)
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [osquery के साथ फ़ाइल इंटेग्रिटी मॉनिटरिंग](https://osquery.readthedocs.io/en/stable/deployment/file-integrity-monitoring/)
- [2] [Linux का ट्रेसिंग: फ़ाइल इंटेग्रिटी मॉनिटरिंग का एक उपयोग-मामला (Elastic)](https://www.elastic.co/blog/tracing-linux-file-integrity-monitoring-use-case)
- [3] [Wazuh फ़ाइल इंटेग्रिटी मॉनिटरिंग (Syscheck और whodata मोड)](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html)
- [4] [AIDE मैनुअल संस्करण 0.16.2](https://aide.github.io/doc/)
- [5] [inotify(7) Linux मैनुअल पृष्ठ](https://man7.org/linux/man-pages/man7/inotify.7.html)
- [6] [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [7] [fsutil usn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-usn)
- [8] [OverlayFS स्टोरेज ड्राइवर](https://docs.docker.com/engine/storage/drivers/overlayfs-driver/)
- [9] [Wazuh FIM की उन्नत सेटिंग](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/advanced-settings.html)
- [10] [io_uring रूटकिट Linux सुरक्षा उपकरणों को चकमा देता है (ARMO)](https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security/)
- [11] [फ़ाइलनाम तक पहुँच: सिंक्रोनस, एसिंक्रोनस, मैप किए गए और ट्रंकेशन पथों को कवर करना (Tetragon)](https://tetragon.io/docs/use-cases/filename-access/)

{{#include ../../banners/hacktricks-training.md}}
