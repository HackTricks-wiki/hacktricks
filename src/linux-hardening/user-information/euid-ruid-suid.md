# <span class="translation-source-anchor" id="euid-ruid-suid"></span>ईयूआईडी, आरयूआईडी, एसयूआईडी

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="user-identification-variables"></span>उपयोगकर्ता पहचान चर

- **`ruid`**: **वास्तविक उपयोगकर्ता ID** उस उपयोगकर्ता को दर्शाती है जिसने प्रक्रिया शुरू की थी।<sup>[[1]](#references)</sup>
- **`euid`**: **प्रभावी उपयोगकर्ता ID** के रूप में जानी जाने वाली यह उपयोगकर्ता पहचान दर्शाती है, जिसका उपयोग सिस्टम प्रक्रिया के विशेषाधिकार निर्धारित करने के लिए करता है। आम तौर पर, `euid`, `ruid` के समान होती है। इसका अपवाद SetUID बाइनरी का निष्पादन जैसी स्थितियाँ हैं (जब set-user-ID संक्रमण लागू होता है), जिनमें `euid` फ़ाइल के स्वामी की पहचान अपना लेती है और इस तरह कुछ विशेष परिचालन अनुमतियाँ मिल जाती हैं।<sup>[[1]](#references)[[5]](#references)</sup>
- **`suid`**: यह **सहेजी गई उपयोगकर्ता ID** तब महत्वपूर्ण होती है, जब उच्च विशेषाधिकार वाली प्रक्रिया (आमतौर पर root के रूप में चल रही) को कुछ कार्य करने के लिए अस्थायी रूप से अपने विशेषाधिकार छोड़ने हों और बाद में अपनी मूल उन्नत स्थिति फिर से प्राप्त करनी हो।<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="important-note"></span>महत्वपूर्ण सूचना

गैर-विशेषाधिकार प्राप्त प्रक्रिया अपनी `euid` को केवल मौजूदा `ruid`, `euid` या `suid` के बराबर ही कर सकती है।<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="understanding-setuid-functions"></span>set\*uid फ़ंक्शन को समझना

- **`setuid`**: शुरुआती धारणाओं के विपरीत, `setuid` कॉल करने वाली प्रक्रिया की `euid` सेट करता है। विशेषाधिकार प्राप्त प्रक्रिया के लिए, यह `ruid` और `suid` को भी निर्दिष्ट उपयोगकर्ता पर सेट करता है; सभी ID को root पर सेट कर दिए जाने के बाद, प्रक्रिया `setuid` का उपयोग करके पिछली पहचान फिर से प्राप्त नहीं कर सकती। विस्तृत जानकारी [setuid मैन पेज](https://man7.org/linux/man-pages/man2/setuid.2.html) में मिल सकती है।<sup>[[2]](#references)</sup>
- **`setreuid`** और **`setresuid`**: `setreuid`, `ruid` और `euid` बदलता है, जबकि `setresuid` तीनों ID बदलता है। गैर-विशेषाधिकार प्राप्त प्रक्रिया के लिए, `setresuid` प्रत्येक लक्ष्य को मौजूदा `ruid`, `euid` या `suid` तक सीमित करता है; `setreuid`, `euid` को इन्हीं मानों तक और `ruid` को मौजूदा `ruid` या `euid` तक सीमित करता है। `CAP_SETUID` वाली प्रक्रिया प्रत्येक कॉल द्वारा समर्थित ID को मनमाने मान दे सकती है। अधिक जानकारी [setresuid मैन पेज](https://man7.org/linux/man-pages/man2/setresuid.2.html) और [setreuid मैन पेज](https://man7.org/linux/man-pages/man2/setreuid.2.html) में मिल सकती है।<sup>[[3]](#references)[[4]](#references)</sup>

इन कार्यों को सुरक्षा तंत्र के रूप में नहीं, बल्कि इच्छित परिचालन प्रवाह को आसान बनाने के लिए बनाया गया है, जैसे किसी प्रोग्राम द्वारा अपनी प्रभावी उपयोगकर्ता ID बदलकर किसी दूसरे उपयोगकर्ता की पहचान अपनाना।<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

ध्यान दें कि विशेषाधिकार प्राप्त प्रक्रिया द्वारा `setuid` कॉल किए जाने पर तीनों ID सेट की जा सकती हैं, जबकि `setreuid` और `setresuid` अलग-अलग नियंत्रण देते हैं; उपयोगकर्ता-ID संक्रमणों को समझने के लिए इन फ़ंक्शन के बीच अंतर जानना महत्वपूर्ण है।<sup>[[1]](#references)[[2]](#references)[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="program-execution-mechanisms-in-linux"></span>Linux में प्रोग्राम निष्पादन के तंत्र

#### <span class="translation-source-anchor" id="execve-system-call"></span>**`execve` सिस्टम कॉल**

- **कार्यक्षमता**: `execve` पहला आर्ग्युमेंट निर्धारित प्रोग्राम शुरू करता है। इसमें दो ऐरे आर्ग्युमेंट होते हैं: आर्ग्युमेंट के लिए `argv` और वातावरण के लिए `envp`।<sup>[[5]](#references)</sup>
- **व्यवहार**: यह कॉल करने वाले की मेमोरी स्पेस को बनाए रखता है, लेकिन स्टैक, हीप और डेटा सेगमेंट को ताज़ा करता है। प्रोग्राम का कोड नए प्रोग्राम से बदल दिया जाता है।<sup>[[5]](#references)</sup>
- **उपयोगकर्ता ID का संरक्षण**:
  - `ruid` और पूरक समूह ID अपरिवर्तित रहते हैं।<sup>[[5]](#references)</sup>
  - `euid` सामान्यतः अपरिवर्तित रहता है, लेकिन नए प्रोग्राम में SetUID बिट सेट होने पर बदल सकता है।<sup>[[5]](#references)</sup>
  - निष्पादन के बाद `euid` से `suid` अपडेट हो जाता है।<sup>[[5]](#references)</sup>
- **दस्तावेज़ीकरण**: विस्तृत जानकारी [`execve` मैन पेज](https://man7.org/linux/man-pages/man2/execve.2.html) पर मिल सकती है।<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="system-function"></span>**`system` फ़ंक्शन**

- **कार्यप्रणाली**: `execve` के विपरीत, `system` ऐसा व्यवहार करता है मानो वह `fork` का उपयोग करके एक चाइल्ड प्रक्रिया बनाता है और उस चाइल्ड प्रक्रिया के भीतर `execl` का उपयोग करके कमांड निष्पादित करता है।<sup>[[6]](#references)</sup>
- **कमांड निष्पादन**: `sh` के माध्यम से कमांड निष्पादित करता है: `execl("/bin/sh", "sh", "-c", command, (char *) NULL);`।<sup>[[6]](#references)</sup>
- **व्यवहार**: चूँकि `execl` `exec` परिवार की कॉल है, यह नई चाइल्ड प्रक्रिया के संदर्भ में `execve` की तरह काम करता है।<sup>[[1]](#references)[[5]](#references)[[6]](#references)</sup>
- **दस्तावेज़ीकरण**: अधिक जानकारी [`system` मैन पेज](https://man7.org/linux/man-pages/man3/system.3.html) पर उपलब्ध है।<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="behavior-of-bash-and-sh-with-suid"></span>**SUID के साथ `bash` और `sh` का व्यवहार**

- **`bash`**:
  - इसमें एक `-p` विकल्प है, जो `euid` और `ruid` के साथ किए जाने वाले व्यवहार को प्रभावित करता है।<sup>[[7]](#references)</sup>
  - `-p` के बिना, यदि वे शुरू में अलग हों, तो `bash` `euid` को `ruid` के बराबर कर देता है।<sup>[[7]](#references)</sup>
  - `-p` के साथ, प्रारंभिक `euid` सुरक्षित रहता है।<sup>[[7]](#references)</sup>
  - अधिक जानकारी [`bash` मैन पेज](https://linux.die.net/man/1/bash) पर मिल सकती है।<sup>[[7]](#references)</sup>
- **`sh`**:
  - POSIX `sh` में Bash-जैसा विशेषाधिकार-संरक्षण विकल्प `-p` परिभाषित नहीं है।<sup>[[8]](#references)</sup>
  - इसके POSIX विकल्पों की सूची में `-i` शामिल है, जो इंटरैक्टिव मोड चुनता है और वास्तविक तथा प्रभावी ID अलग होने पर अस्वीकार किया जा सकता है।<sup>[[8]](#references)</sup>
  - अतिरिक्त जानकारी [`sh` मैन पेज](https://man7.org/linux/man-pages/man1/sh.1p.html) पर उपलब्ध है।<sup>[[8]](#references)</sup>

ये तंत्र, जो एक-दूसरे से अलग ढंग से काम करते हैं, प्रोग्राम निष्पादित करने और उनके बीच संक्रमण के लिए कई विकल्प देते हैं; साथ ही, इनमें उपयोगकर्ता ID के प्रबंधन और उन्हें सुरक्षित रखने के तरीके की विशिष्ट बारीकियाँ हैं।

### <span class="translation-source-anchor" id="testing-user-id-behaviors-in-executions"></span>निष्पादन में उपयोगकर्ता ID के व्यवहार का परीक्षण

उदाहरण https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail, से लिए गए हैं; अधिक जानकारी के लिए इसे देखें।<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-1-using-setuid-with-system"></span>मामला 1: `setuid` का `system` के साथ उपयोग

**उद्देश्य**: `setuid` के साथ `system` और `bash` के `sh` के रूप में उपयोग के प्रभाव को समझना।

**C कोड**:

```c
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    system("id");
    return 0;
}
```

**कम्पाइलेशन और अनुमतियाँ:**

```bash
oxdf@hacky$ gcc a.c -o /mnt/nfsshare/a;
oxdf@hacky$ chmod 4755 /mnt/nfsshare/a
```

```bash
bash-4.2$ $ ./a
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**विश्लेषण:**

- `ruid` और `euid` क्रमशः 99 (nobody) और 1000 (frank) से शुरू होते हैं।
- इस अप्रिविलेज्ड संदर्भ में, `setuid(1000)` `ruid` को 99 पर और `euid` को 1000 पर बनाए रखता है।<sup>[[1]](#references)</sup>
- sh से bash तक के सिमलिंक के कारण `system`, `/bin/bash -c id` निष्पादित करता है।
- `bash`, `-p` के बिना, `euid` को `ruid` से मेल खाने के लिए समायोजित करता है, जिससे दोनों 99 (nobody) हो जाते हैं।<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-2-using-setreuid-with-system"></span>केस 2: system के साथ setreuid का उपयोग

**C कोड**:

```c
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setreuid(1000, 1000);
    system("id");
    return 0;
}
```

**कंपाइलेशन और अनुमतियाँ:**

```bash
oxdf@hacky$ gcc b.c -o /mnt/nfsshare/b; chmod 4755 /mnt/nfsshare/b
```

**निष्पादन और परिणाम:**

```bash
bash-4.2$ $ ./b
uid=1000(frank) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**विश्लेषण:**

- `setreuid`, ruid और euid दोनों को 1000 पर सेट करता है।
- `system` bash को चलाता है, जो यूज़र आईडी समान होने के कारण उन्हें बनाए रखता है और प्रभावी रूप से frank के रूप में काम करता है।<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-3-using-setuid-with-execve"></span>केस 3: execve के साथ setuid का उपयोग

उद्देश्य: setuid और execve के बीच परस्पर क्रिया का अन्वेषण करना।

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    execve("/usr/bin/id", NULL, NULL);
    return 0;
}
```

**निष्पादन और परिणाम:**

```bash
bash-4.2$ $ ./c
uid=99(nobody) gid=99(nobody) euid=1000(frank) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**विश्लेषण:**

- `ruid` 99 पर बना रहता है, लेकिन setuid के प्रभाव के अनुसार euid को 1000 पर सेट किया जाता है।<sup>[[1]](#references)</sup>

**C कोड उदाहरण 2 (Bash को कॉल करना):**

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    execve("/bin/bash", NULL, NULL);
    return 0;
}
```

**निष्पादन और परिणाम:**

```bash
bash-4.2$ $ ./d
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**विश्लेषण:**

- हालाँकि `setuid` द्वारा `euid` को 1000 पर सेट किया जाता है, `-p` न होने के कारण `bash`, euid को `ruid` (99) पर रीसेट कर देता है।<sup>[[1]](#references)</sup>

**C कोड उदाहरण 3 (bash -p का उपयोग):**

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    char *const paramList[10] = {"/bin/bash", "-p", NULL};
    setuid(1000);
    execve(paramList[0], paramList, NULL);
    return 0;
}
```

**निष्पादन और परिणाम:**

```bash
bash-4.2$ $ ./e
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) euid=1000(frank)
```

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [SetUID की भूलभुलैया - 0xdf](https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail)
- [2] [man7.org - setuid मैन पेज](https://man7.org/linux/man-pages/man2/setuid.2.html)
- [3] [man7.org - setresuid मैन पेज](https://man7.org/linux/man-pages/man2/setresuid.2.html)
- [4] [man7.org - setreuid मैन पेज](https://man7.org/linux/man-pages/man2/setreuid.2.html)
- [5] [man7.org - execve मैन पेज](https://man7.org/linux/man-pages/man2/execve.2.html)
- [6] [man7.org - system मैन पेज](https://man7.org/linux/man-pages/man3/system.3.html)
- [7] [man7.org - bash मैन पेज](https://man7.org/linux/man-pages/man1/bash.1.html)
- [8] [man7.org - POSIX sh मैन पेज](https://man7.org/linux/man-pages/man1/sh.1p.html)

{{#include ../../banners/hacktricks-training.md}}
