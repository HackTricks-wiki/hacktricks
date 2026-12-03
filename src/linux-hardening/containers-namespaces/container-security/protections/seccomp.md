# seccomp

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>अवलोकन

**seccomp** वह तंत्र है जिसके ज़रिए कर्नेल किसी प्रक्रिया द्वारा किए जा सकने वाले सिस्टम कॉल पर फ़िल्टर लागू करता है। कंटेनरीकृत परिवेशों में, seccomp का इस्तेमाल आम तौर पर फ़िल्टर मोड में किया जाता है, ताकि प्रक्रिया को केवल अस्पष्ट अर्थ में "प्रतिबंधित" न चिह्नित किया जाए, बल्कि उस पर एक ठोस सिस्टम कॉल नीति लागू हो। यह महत्वपूर्ण है, क्योंकि कंटेनर से बाहर निकलने के कई हमलों के लिए कर्नेल के कुछ खास इंटरफ़ेस तक पहुँचना ज़रूरी होता है। यदि प्रक्रिया संबंधित सिस्टम कॉल सफलतापूर्वक नहीं कर सकती, तो हमलों का एक बड़ा वर्ग किसी भी नेमस्पेस या क्षमता की बारीकियों के प्रासंगिक होने से पहले ही निष्प्रभावी हो जाता है।

मुख्य अवधारणा सरल है: नेमस्पेस तय करते हैं कि **प्रक्रिया क्या देख सकती है**, क्षमताएँ तय करती हैं कि **प्रक्रिया को नाममात्र रूप से किन विशेषाधिकार-प्राप्त कार्रवाइयों का प्रयास करने की अनुमति है**, और seccomp तय करता है कि **कर्नेल उस कार्रवाई के लिए सिस्टम कॉल के प्रवेश-बिंदु को स्वीकार भी करेगा या नहीं**। इसीलिए seccomp अक्सर उन हमलों को रोकता है जो केवल क्षमताओं के आधार पर संभव लगते।

## <span class="translation-source-anchor" id="security-impact"></span>सुरक्षा पर प्रभाव

कर्नेल की कई खतरनाक सुविधाओं तक केवल अपेक्षाकृत कम सिस्टम कॉल के ज़रिए पहुँचा जा सकता है। कंटेनर को सुरक्षित बनाने में बार-बार प्रासंगिक होने वाले उदाहरणों में `mount`, `unshare`, खास फ़्लैग के साथ `clone` या `clone3`, `bpf`, `ptrace`, `keyctl` और `perf_event_open` शामिल हैं। जो हमलावर इन सिस्टम कॉल तक पहुँच सकता है, वह नए नेमस्पेस बना सकता है, कर्नेल के उपतंत्रों में हेरफेर कर सकता है या ऐसे हमले-सतह से संपर्क कर सकता है जिसकी किसी सामान्य एप्लिकेशन कंटेनर को बिल्कुल ज़रूरत नहीं होती।

इसीलिए रनटाइम के डिफ़ॉल्ट seccomp प्रोफ़ाइलें इतनी महत्वपूर्ण हैं। वे केवल "अतिरिक्त सुरक्षा" नहीं हैं। कई परिवेशों में, यही फ़र्क तय करती हैं कि कोई कंटेनर कर्नेल की व्यापक कार्यक्षमता का इस्तेमाल कर सकता है या उसे ऐसी सिस्टम कॉल सीमा तक बाँधा गया है जो एप्लिकेशन की वास्तविक ज़रूरतों के अधिक अनुरूप है।

## <span class="translation-source-anchor" id="modes-and-filter-construction"></span>मोड और फ़िल्टर का निर्माण

ऐतिहासिक रूप से seccomp में एक सख्त मोड था, जिसमें केवल बहुत कम सिस्टम कॉल उपलब्ध रहते थे; लेकिन आधुनिक कंटेनर रनटाइम के लिए प्रासंगिक मोड seccomp फ़िल्टर मोड है, जिसे अक्सर **seccomp-bpf** कहा जाता है। इस मॉडल में, कर्नेल एक फ़िल्टर प्रोग्राम का मूल्यांकन करता है जो तय करता है कि सिस्टम कॉल की अनुमति दी जानी चाहिए, errno के साथ अस्वीकार किया जाना चाहिए, ट्रैप किया जाना चाहिए, लॉग किया जाना चाहिए, या प्रक्रिया को समाप्त कर देना चाहिए।<sup>[[1]](#references)</sup> कंटेनर रनटाइम इस तंत्र का उपयोग करते हैं, क्योंकि यह सामान्य एप्लिकेशन व्यवहार को जारी रखते हुए खतरनाक सिस्टम कॉल के व्यापक वर्गों को रोकने के लिए पर्याप्त अभिव्यंजक है।

दो निम्न-स्तरीय उदाहरण उपयोगी हैं, क्योंकि वे इस तंत्र को किसी जादू के बजाय ठोस रूप में दिखाते हैं। सख्त मोड पुराने "केवल न्यूनतम सिस्टम कॉल ही उपलब्ध रहते हैं" मॉडल को दर्शाता है:

```c
#include <fcntl.h>
#include <linux/seccomp.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

int main(void) {
  int output = open("output.txt", O_WRONLY);
  const char *val = "test";
  prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT);
  write(output, val, strlen(val) + 1);
  open("output.txt", O_RDONLY);
}
```

अंतिम `open` प्रक्रिया को समाप्त कर देता है, क्योंकि यह सख्त मोड के न्यूनतम सेट का हिस्सा नहीं है।

libseccomp फ़िल्टर का उदाहरण आधुनिक नीति-मॉडल को अधिक स्पष्ट रूप से दिखाता है:

```c
#include <errno.h>
#include <seccomp.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
  scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(exit_group), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EBADF), SCMP_SYS(getpid), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(brk), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(write), 2,
    SCMP_A0(SCMP_CMP_EQ, 1),
    SCMP_A2(SCMP_CMP_LE, 512));
  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EBADF), SCMP_SYS(write), 1,
    SCMP_A0(SCMP_CMP_NE, 1));
  seccomp_load(ctx);
  seccomp_release(ctx);
  printf("pid=%d\n", getpid());
}
```

रनटाइम seccomp प्रोफ़ाइलों के बारे में सोचते समय अधिकांश पाठकों को इसी तरह की नीति की कल्पना करनी चाहिए।

## <span class="translation-source-anchor" id="lab"></span>लैब

किसी कंटेनर में seccomp सक्रिय है या नहीं, इसकी पुष्टि करने का एक आसान तरीका है:

```bash
docker run --rm debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
docker run --rm --security-opt seccomp=unconfined debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
```

आप ऐसा ऑपरेशन भी आज़मा सकते हैं जिसे डिफ़ॉल्ट प्रोफ़ाइलें आम तौर पर प्रतिबंधित करती हैं:

```bash
docker run --rm debian:stable-slim sh -c 'apt-get update >/dev/null 2>&1 && apt-get install -y util-linux >/dev/null 2>&1 && unshare -Ur true'
```

अगर कंटेनर सामान्य डिफ़ॉल्ट seccomp प्रोफ़ाइल के तहत चल रहा है, तो `unshare`-शैली के ऑपरेशन अक्सर ब्लॉक होते हैं। यह एक उपयोगी प्रदर्शन है, क्योंकि इससे पता चलता है कि इमेज के अंदर यूज़रस्पेस टूल मौजूद होने पर भी, उसे जिस कर्नेल पथ की ज़रूरत है वह उपलब्ध न हो सकता है।
अगर कंटेनर सामान्य डिफ़ॉल्ट seccomp प्रोफ़ाइल के तहत चल रहा है, तो `unshare`-शैली के ऑपरेशन अक्सर ब्लॉक होते हैं, भले ही यूज़रस्पेस टूल इमेज के अंदर मौजूद हो।

प्रोसेस की स्थिति का अधिक सामान्य रूप से निरीक्षण करने के लिए, यह चलाएँ:

```bash
grep -E 'Seccomp|NoNewPrivs' /proc/self/status
```

## <span class="translation-source-anchor" id="runtime-का-उपयोग"></span><span class="translation-source-anchor" id="runtime-usage"></span>रनटाइम में उपयोग

Docker डिफ़ॉल्ट और कस्टम, दोनों तरह की seccomp प्रोफ़ाइलों का समर्थन करता है और प्रशासकों को `--security-opt seccomp=unconfined` से उन्हें निष्क्रिय करने देता है।<sup>[[2]](#references)</sup> Podman में भी ऐसा ही समर्थन है और वह अक्सर seccomp को रूटलेस निष्पादन के साथ जोड़ता है, जो डिफ़ॉल्ट रूप से बहुत ही उचित सुरक्षा स्थिति प्रदान करता है। Kubernetes वर्कलोड कॉन्फ़िगरेशन के ज़रिए seccomp उपलब्ध कराता है। इसमें `RuntimeDefault` आम तौर पर एक विवेकपूर्ण आधाररेखा है, जबकि `Unconfined` को सुविधा के लिए इस्तेमाल होने वाले टॉगल के बजाय ऐसा अपवाद मानना चाहिए जिसके लिए औचित्य देना ज़रूरी हो।<sup>[[3]](#references)</sup>

containerd और CRI-O पर आधारित परिवेशों में प्रक्रिया के चरण अधिक परतदार होते हैं, लेकिन सिद्धांत वही है: उच्च-स्तरीय इंजन या ऑर्केस्ट्रेटर तय करता है कि क्या होना चाहिए, और रनटाइम अंततः कंटेनर प्रोसेस के लिए परिणामी seccomp नीति स्थापित करता है। नतीजा अब भी कर्नेल तक पहुँचने वाले अंतिम रनटाइम कॉन्फ़िगरेशन पर निर्भर करता है।

### <span class="translation-source-anchor" id="custom-policy-का-उदाहरण"></span><span class="translation-source-anchor" id="custom-policy-example"></span>कस्टम नीति का उदाहरण

Docker और इसी तरह के इंजन JSON से कस्टम seccomp प्रोफ़ाइल लोड कर सकते हैं। ऐसा न्यूनतम उदाहरण, जो बाकी सबकी अनुमति देते हुए `chmod` को अस्वीकार करता है, इस तरह दिखता है:

```json
{
  "defaultAction": "SCMP_ACT_ALLOW",
  "syscalls": [
    {
      "name": "chmod",
      "action": "SCMP_ACT_ERRNO"
    }
  ]
}
```

इसे इस कमांड से लागू करें:

```bash
docker run --rm -it --security-opt seccomp=/path/to/profile.json busybox chmod 400 /etc/hosts
```

कमांड `Operation not permitted` के साथ विफल होता है। इससे पता चलता है कि प्रतिबंध सामान्य फ़ाइल अनुमतियों के बजाय syscall नीति से आता है। वास्तविक सुरक्षा-सुदृढ़ीकरण में, permissive डिफ़ॉल्ट के साथ छोटी-सी ब्लैकलिस्ट की तुलना में allowlist आम तौर पर अधिक मज़बूत होती है।

## <span class="translation-source-anchor" id="misconfigurations"></span>ग़लत कॉन्फ़िगरेशन

सबसे बड़ी भूल यह है कि किसी एप्लिकेशन के डिफ़ॉल्ट नीति के तहत विफल होने पर seccomp को **unconfined** पर सेट कर दिया जाए। समस्या-निवारण के दौरान ऐसा अक्सर किया जाता है, लेकिन स्थायी समाधान के रूप में यह बेहद ख़तरनाक है। फ़िल्टर हटते ही, syscall-आधारित कई ब्रेकआउट तरीके फिर से उपलब्ध हो जाते हैं—खासकर तब, जब शक्तिशाली क्षमताएँ या होस्ट नेमस्पेस साझा करना भी मौजूद हो।

एक और आम समस्या है ऐसा **अनुमतिपूर्ण कस्टम प्रोफ़ाइल** इस्तेमाल करना, जिसे किसी ब्लॉग या आंतरिक अस्थायी समाधान से बिना सावधानीपूर्वक समीक्षा के कॉपी किया गया हो। कभी-कभी टीमें लगभग सभी ख़तरनाक syscalls को बनाए रखती हैं, क्योंकि प्रोफ़ाइल इस सोच के आधार पर बनाई गई थी कि “ऐप को क्रैश होने से रोकें”, न कि “ऐप को केवल वही दें जिसकी उसे वास्तव में ज़रूरत है”। तीसरी ग़लतफ़हमी यह है कि गैर-रूट कंटेनरों के लिए seccomp कम महत्वपूर्ण है। असल में, प्रोसेस का UID 0 न होने पर भी कर्नेल के हमले के लिए खुले हिस्से का काफ़ी बड़ा भाग प्रासंगिक रहता है।

## <span class="translation-source-anchor" id="abuse"></span>दुरुपयोग

यदि seccomp मौजूद नहीं है या बहुत कमजोर कर दिया गया है, तो हमलावर नेमस्पेस बनाने वाले syscall चला सकता है, `bpf` या `perf_event_open` के ज़रिए पहुँच योग्य कर्नेल अटैक सतह का विस्तार कर सकता है, `keyctl` का दुरुपयोग कर सकता है, या उन syscall पथों को `CAP_SYS_ADMIN` जैसी ख़तरनाक क्षमताओं के साथ जोड़ सकता है। कई वास्तविक हमलों में seccomp ही एकमात्र अनुपस्थित नियंत्रण नहीं होता, लेकिन इसके न होने से शोषण का रास्ता काफ़ी छोटा हो जाता है, क्योंकि इससे उन कुछ बचावों में से एक हट जाता है जो बाकी विशेषाधिकार मॉडल के प्रभावी होने से पहले ही जोखिमपूर्ण syscall को रोक सकते हैं।

सबसे उपयोगी व्यावहारिक जाँच यह है कि उन सटीक syscall परिवारों को चलाकर देखें जिन्हें डिफ़ॉल्ट प्रोफ़ाइल आमतौर पर रोकती हैं। अगर वे अचानक काम करने लगें, तो कंटेनर की सुरक्षा स्थिति काफ़ी बदल गई है:

```bash
grep Seccomp /proc/self/status
unshare -Ur true 2>/dev/null && echo "unshare works"
unshare -m true 2>/dev/null && echo "mount namespace creation works"
```

यदि `CAP_SYS_ADMIN` या कोई अन्य शक्तिशाली क्षमता मौजूद है, तो जाँचें कि क्या माउंट-आधारित दुरुपयोग से पहले seccomp ही एकमात्र अवरोध है:

```bash
capsh --print | grep cap_sys_admin
mkdir -p /tmp/m
mount -t tmpfs tmpfs /tmp/m 2>/dev/null && echo "tmpfs mount works"
mount -t proc proc /tmp/m 2>/dev/null && echo "proc mount works"
```

कुछ लक्ष्यों पर, तत्काल लाभ पूर्ण एस्केप नहीं, बल्कि जानकारी जुटाना और कर्नेल अटैक सतह का विस्तार करना होता है। ये कमांड यह निर्धारित करने में मदद करते हैं कि क्या विशेष रूप से संवेदनशील syscall पथों तक पहुँचा जा सकता है:

```bash
which unshare nsenter strace 2>/dev/null
strace -e bpf,perf_event_open,keyctl true 2>&1 | tail
```

यदि seccomp मौजूद नहीं है और कंटेनर अन्य तरीकों से भी विशेषाधिकार-प्राप्त है, तो पुराने कंटेनर-एस्केप पृष्ठों में पहले से दर्ज अधिक विशिष्ट ब्रेकआउट तकनीकों की ओर बढ़ना उचित है।

### <span class="translation-source-anchor" id="full-example-seccomp-was-the-only-thing-blocking-unshare"></span>पूरा उदाहरण: seccomp ही `unshare` को रोक रहा था

कई लक्ष्यों पर, seccomp हटाने का व्यावहारिक असर यह होता है कि नेमस्पेस बनाने वाले या माउंट syscall अचानक काम करने लगते हैं। यदि कंटेनर के पास `CAP_SYS_ADMIN` भी है, तो निम्नलिखित क्रम संभव हो सकता है:

```bash
grep Seccomp /proc/self/status
capsh --print | grep cap_sys_admin
mkdir -p /tmp/nsroot
unshare -m sh -c '
  mount -t tmpfs tmpfs /tmp/nsroot &&
  mkdir -p /tmp/nsroot/proc &&
  mount -t proc proc /tmp/nsroot/proc &&
  mount | grep /tmp/nsroot
'
```

अपने आप में यह अभी होस्ट से एस्केप नहीं है, लेकिन यह दिखाता है कि seccomp ही माउंट-संबंधी शोषण को रोकने वाला अवरोध था।

### <span class="translation-source-anchor" id="पूरण-उदाहरण-seccomp-disabled--cgroup-v1-release_agent"></span><span class="translation-source-anchor" id="full-example-seccomp-disabled--cgroup-v1-release_agent"></span>पूरा उदाहरण: seccomp अक्षम + cgroup v1 `release_agent`

यदि seccomp अक्षम है और कंटेनर cgroup v1 हायरार्की माउंट कर सकता है, तो cgroups अनुभाग में दी गई `release_agent` तकनीक तक पहुँचना संभव हो जाता है:

```bash
grep Seccomp /proc/self/status
mount | grep cgroup
unshare -UrCm sh -c '
  mkdir /tmp/c
  mount -t cgroup -o memory none /tmp/c
  echo 1 > /tmp/c/notify_on_release
  echo /proc/self/exe > /tmp/c/release_agent
  (sleep 1; echo 0 > /tmp/c/cgroup.procs) &
  while true; do sleep 1; done
'
```

यह केवल seccomp पर निर्भर शोषण नहीं है। बात यह है कि seccomp के अप्रतिबंधित होते ही, syscall-प्रधान ब्रेकआउट चेन, जो पहले अवरुद्ध थीं, लिखे अनुसार काम करने लग सकती हैं।

## <span class="translation-source-anchor" id="checks"></span>जाँच

इन जाँचों का उद्देश्य यह पता लगाना है कि seccomp सक्रिय है या नहीं, क्या उसके साथ `no_new_privs` भी लागू है, और क्या रनटाइम कॉन्फ़िगरेशन में seccomp को स्पष्ट रूप से अक्षम दिखाया गया है।

```bash
grep Seccomp /proc/self/status                               # Current seccomp mode from the kernel
cat /proc/self/status | grep NoNewPrivs                      # Whether exec-time privilege gain is also blocked
docker inspect <container> | jq '.[0].HostConfig.SecurityOpt'   # Runtime security options, including seccomp overrides
```

यहाँ दिलचस्प बात:

- गैर-शून्य `Seccomp` मान का मतलब है कि फ़िल्टरिंग सक्रिय है; `0` का आमतौर पर मतलब है कि seccomp सुरक्षा मौजूद नहीं है।
- यदि रनटाइम सुरक्षा विकल्पों में `seccomp=unconfined` शामिल है, तो वर्कलोड ने syscall-स्तर के अपने सबसे उपयोगी बचावों में से एक खो दिया है।
- `NoNewPrivs` स्वयं seccomp नहीं है, लेकिन दोनों को साथ देखना आमतौर पर किसी भी को न देखने की तुलना में अधिक सावधानीपूर्वक सुदृढ़ीकरण का संकेत देता है।

यदि किसी कंटेनर में पहले से संदिग्ध माउंट, व्यापक क्षमताएँ या साझा होस्ट नेमस्पेस हैं और seccomp भी अप्रतिबंधित है, तो इस संयोजन को विशेषाधिकार-वृद्धि का बड़ा संकेत मानना चाहिए। कंटेनर को तोड़ना अब भी आसान न हो, लेकिन हमलावर के लिए उपलब्ध कर्नेल प्रवेश-बिंदुओं की संख्या तेज़ी से बढ़ गई है।

## <span class="translation-source-anchor" id="runtime-defaults"></span>रनटाइम के डिफ़ॉल्ट

| रनटाइम / प्लेटफ़ॉर्म | डिफ़ॉल्ट स्थिति | डिफ़ॉल्ट व्यवहार | कमज़ोर करने के आम मैन्युअल तरीके |
| --- | --- | --- | --- |
| Docker Engine | आमतौर पर डिफ़ॉल्ट रूप से सक्षम | ओवरराइड न किए जाने पर Docker की अंतर्निहित डिफ़ॉल्ट seccomp प्रोफ़ाइल का उपयोग करता है | `--security-opt seccomp=unconfined`, `--security-opt seccomp=/path/profile.json`, `--privileged` |
| Podman | आमतौर पर डिफ़ॉल्ट रूप से सक्षम | ओवरराइड न किए जाने पर रनटाइम की डिफ़ॉल्ट seccomp प्रोफ़ाइल लागू करता है | `--security-opt seccomp=unconfined`, `--security-opt seccomp=profile.json`, `--seccomp-policy=image`, `--privileged` |
| Kubernetes | **डिफ़ॉल्ट रूप से इसकी गारंटी नहीं है** | यदि `securityContext.seccompProfile` सेट नहीं है, तो डिफ़ॉल्ट `Unconfined` होता है, जब तक कि kubelet `--seccomp-default` सक्षम न करे; अन्यथा `RuntimeDefault` या `Localhost` स्पष्ट रूप से सेट करना होगा | `securityContext.seccompProfile.type: Unconfined`, उन क्लस्टरों पर seccomp को अनसेट छोड़ना जहाँ `seccompDefault` नहीं है, `privileged: true` |
| Kubernetes के अंतर्गत containerd / CRI-O | Kubernetes नोड और Pod सेटिंग का पालन करता है | जब Kubernetes `RuntimeDefault` का अनुरोध करता है या kubelet seccomp डिफ़ॉल्ट सेटिंग सक्षम होती है, तब रनटाइम प्रोफ़ाइल का उपयोग किया जाता है | Kubernetes वाली पंक्ति के समान; सीधे CRI/OCI कॉन्फ़िगरेशन में seccomp को पूरी तरह छोड़ा भी जा सकता है |

Kubernetes का व्यवहार ही वह है जो अक्सर ऑपरेटरों को चौंका देता है। कई क्लस्टरों में, seccomp अब भी अनुपस्थित रहता है, जब तक कि Pod इसका अनुरोध न करे या kubelet को `RuntimeDefault` को डिफ़ॉल्ट बनाने के लिए कॉन्फ़िगर न किया गया हो।<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Linux kernel दस्तावेज़: Seccomp BPF (फ़िल्टरों के साथ सुरक्षित कंप्यूटिंग)](https://docs.kernel.org/userspace-api/seccomp_filter.html)
- [2] [Docker Docs: Seccomp security profiles for Docker](https://docs.docker.com/engine/security/seccomp/)
- [3] [Kubernetes दस्तावेज़: seccomp के साथ कंटेनर के सिस्टम कॉल प्रतिबंधित करें](https://kubernetes.io/docs/tutorials/security/seccomp/)

{{#include ../../../../banners/hacktricks-training.md}}
