# macOS NVRAM

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>मूल जानकारी

**NVRAM** (नॉन-वोलेटाइल रैंडम-एक्सेस मेमोरी) फ़र्मवेयर और शुरुआती बूट की स्थिति को सामान्य macOS फ़ाइल सिस्टम के बाहर संग्रहीत करती है। इसका सुरक्षा पर प्रभाव, वेरिएबल और बूट आर्किटेक्चर—दोनों पर निर्भर करता है:

| वेरिएबल | उद्देश्य / सुरक्षा संबंधी महत्व |
|---|---|
| `boot-args` | कर्नेल को दिए जाने वाले आर्ग्युमेंट। डीबग या सुरक्षा कम करने वाले आर्ग्युमेंट तब तक फ़िल्टर किए जाते हैं, जब तक बूट नीति उनकी अनुमति न दे। |
| `csr-active-config` | Intel Mac पर SIP बिटमास्क। Apple silicon पर इसके समकक्ष नीति प्रति-वॉल्यूम `LocalPolicy` में होती है; इस वेरिएबल से सीधे मिली जानकारी पर भरोसा नहीं किया जाता। |
| `efi-boot-device` / `efi-boot-device-data` | Intel EFI बूट लक्ष्य। |
| `boot-volume` | Apple silicon पर बूट वॉल्यूम चुनने की स्थिति। |
| `SystemAudioVolume`, `prev-lang:kbd` | सामान्य स्थायी सेटिंग के उदाहरण। |

महत्वपूर्ण अंतर **NVRAM में संग्रहीत डेटा** और **बूट चेन द्वारा स्वीकार की गई सुरक्षा नीति** के बीच है। Apple silicon पर, Secure Enclave प्रति-बूट-वॉल्यूम-ग्रुप `LocalPolicy` पर हस्ताक्षर करता है; Secure Storage Component में रखा नॉन्स रीप्ले हमलों से सुरक्षा देता है। इसलिए, इसी नाम वाली NVRAM प्रॉपर्टी को बदलने से अपने-आप स्वीकृत बूट नीति फिर से नहीं लिखी जाती।<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="nvram-access-from-user-space"></span>यूज़र स्पेस से NVRAM तक पहुँच

### <span class="translation-source-anchor" id="reading-and-baseline-collection"></span>पठन और बेसलाइन संग्रह

```bash
# List variables (values are separated from names by a tab)
nvram -p

# Read individual variables. Absence is normal on many configurations.
nvram boot-args
nvram csr-active-config

# Export typed values as an XML plist; useful for diffing two acquisitions
nvram -xp > "nvram-$(date +%Y%m%d-%H%M%S).plist"

# The same properties as exposed through the IODeviceTree plane
ioreg -lw0 -p IODeviceTree -n options

# Effective SIP status
csrutil status
```

हर अपरिचित कुंजी को दुर्भावनापूर्ण न मानें। हार्डवेयर, recoveryOS, अपडेट, Find My और बूट विफलताओं से मॉडल और संस्करण के अनुसार अलग-अलग वेरिएबल बनते हैं। किसी कैप्चर की तुलना **उसी Mac** की पहले की बेसलाइन से करें। अप्रत्याशित बाइनरी ब्लॉब, बदला हुआ बूट चयन या सुरक्षा घटाने वाले आर्ग्युमेंट को समझौते का सबूत नहीं, बल्कि आगे जाँच के संकेत मानें।

### <span class="translation-source-anchor" id="writing-nvram"></span>NVRAM में लिखना

रूट कई सामान्य वेरिएबल बना या बदल सकता है, लेकिन संरक्षित वेरिएबल के लिए वेरिएबल नेमस्पेस, SIP, हर वेरिएबल के कर्नेल नियमों और सीमित Apple एंटाइटलमेंट पर भी निर्भरता होती है। इसलिए, किसी हानिरहित कस्टम कुंजी के लिए `sudo` का सफल होना यह **साबित नहीं** करता कि प्रक्रिया `boot-args`, SIP या सिस्टम-क्षेत्र के वेरिएबल बदल सकती है।

```bash
# Harmless test variable (perform only on a disposable test host)
sudo nvram HTTest='persistence-value'
nvram HTTest
sudo nvram -d HTTest

# Delete one variable
sudo nvram -d variable-name
```

> [!CAUTION]
> परीक्षण के दौरान `nvram -c` से बचें: यह हटाई जा सकने वाली सभी कुंजियों को हटाने का अनुरोध करता है और बूट/रिकवरी व्यवहार बदल सकता है। कुछ वेरिएबल केवल कर्नेल द्वारा बदले जा सकते हैं, एंटाइटलमेंट से सुरक्षित होते हैं, पढ़ने पर छिपे रहते हैं या केवल NVRAM रीसेट के दौरान ही हटाए जा सकते हैं।

## <span class="translation-source-anchor" id="nvram-entitlements-and-cs_nvram_unrestricted"></span>NVRAM एंटाइटलमेंट और `CS_NVRAM_UNRESTRICTED`

exec के समय XNU, `com.apple.rootless.restricted-nvram-variables.heritable` को प्रोसेस फ़्लैग **`CS_NVRAM_UNRESTRICTED`** (`0x00008000`) से मैप करता है। यह सामान्य प्रभावी UID 0 जाँच के बराबर नहीं है। खास वेरिएबल या कार्रवाइयों के लिए अधिक सीमित निजी एंटाइटलमेंट भी हैं।

`codesign` द्वारा दिखाई गई सामान्य फ़्लैग पंक्ति पर निर्भर रहने के बजाय एंटाइटलमेंट की जाँच करें:

```bash
# Static entitlements embedded in a Mach-O signature
codesign -d --entitlements :- /path/to/binary 2>&1

# Quickly highlight NVRAM-related entitlements
codesign -d --entitlements :- /path/to/binary 2>&1 |
  grep -Ei 'nvram|restricted-nvram'

# The nvram CLI itself normally asks the IOKit service to enforce the caller's
# privilege; possession of /usr/sbin/nvram is not an entitlement bypass.
codesign -d --entitlements :- /usr/sbin/nvram 2>&1
```

किसी विशेषाधिकार-प्राप्त हेल्पर का ऑडिट करते समय, **वास्तविक क्लाइंट पहचान और अनुरोध पथ** का पता लगाएँ। किसी अधिकार-प्राप्त सेवा में confused-deputy बग, सीधे `nvram` चलाने से अधिक उपयोगी हो सकता है, लेकिन XNU द्वारा उस तक पहुँच योग्य वेरिएबल/ऑपरेशन फिर भी प्रतिबंधित हो सकता है।

## <span class="translation-source-anchor" id="intel-sip-state-vs-apple-silicon-localpolicy"></span>Intel SIP स्थिति बनाम Apple Silicon `LocalPolicy`

### Intel: `csr-active-config`

Intel पर, `csr-active-config` `CSR_ALLOW_*` अपवादों को एन्कोड करता है। आम तौर पर प्रासंगिक बिट स्थितियाँ हैं:

```text
0x001  untrusted kexts                 0x002  unrestricted filesystem
0x004  task_for_pid                    0x008  kernel debugger
0x010  Apple-internal behavior         0x020  unrestricted DTrace
0x040  unrestricted NVRAM              0x080  device configuration
0x100  any recovery OS                 0x200  unapproved kexts
0x400  executable-policy override      0x800  unauthenticated root (SSV)
```

प्रभावी सेटिंग को `csrutil status` से पढ़ें; `nvram` का कच्चा आउटपुट प्रतिशत-एन्कोड किए गए little-endian बाइट इस्तेमाल कर सकता है। सुरक्षा और बायपास संबंधी प्रभावों के लिए [macOS SIP](../macos-security-protections/macos-sip.md) देखें।

```bash
nvram csr-active-config 2>/dev/null
csrutil status
```

### <span class="translation-source-anchor" id="apple-silicon-inspect-the-accepted-boot-policy"></span>Apple Silicon: स्वीकृत बूट नीति की जाँच करें

Apple silicon पर, Secure Enclave द्वारा हस्ताक्षरित `LocalPolicy` में `sip0` वे SIP नीति बिट रखता है जो पहले NVRAM में संग्रहीत होते थे। नीति के अन्य प्रासंगिक फ़ील्ड हैं `sip1` (SSV रूट-हैश सत्यापन विफलता की अनुमति), `sip2` (CTRR से कर्नेल मेमोरी लॉक न करना), और `sip3` (iBoot की `boot-args` अनुमति-सूची अक्षम करना)। इन फ़ील्ड में बदलाव केवल युग्मित One True recoveryOS (1TR) से किया जा सकता है; `sip3` सक्षम करने के लिए Permissive Security में डाउनग्रेड करना भी आवश्यक है।<sup>[[4]](#references)</sup>

गणना के दौरान केवल डिस्प्ले ऑपरेशन इस्तेमाल करें:

```bash
# Apple silicon: show the selected volume group's LocalPolicy
sudo bputil -d

# Machine-readable display, or display every bootable OS policy
sudo bputil -d -j
sudo bputil -e -j

# Map policy output to APFS volume groups when multiple OSes are installed
diskutil apfs listVolumeGroups
```

> [!WARNING]
> ऑडिट के दौरान नीति बदलने वाले `bputil` विकल्प इस्तेमाल न करें। सामान्य macOS समझौता इन फ़ील्ड को चुपचाप चालू नहीं कर पाना चाहिए: डाउनग्रेड पथ में जानबूझकर युग्मित 1TR में भौतिक रूप से प्रवेश करना और स्वामी का प्रमाणीकरण आवश्यक है।<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="security-implications"></span>सुरक्षा संबंधी प्रभाव

### <span class="translation-source-anchor" id="boot-args-as-a-post-compromise-amplifier"></span>समझौते के बाद प्रभाव बढ़ाने वाले साधन के रूप में `boot-args`

कर्नेल-डिबगिंग विकल्प, `kcsuffix=development`, या `amfi_get_out_of_my_way=1` जैसे तर्क बाद के बूट चरणों की सुरक्षा कमज़ोर कर सकते हैं, लेकिन केवल तभी जब प्लेटफ़ॉर्म उन्हें स्वीकार करे। Apple silicon पर Full या Reduced Security में, iBoot सुरक्षा कम करने वाले तर्कों को फ़िल्टर करता है; अप्रतिबंधित तर्कों के लिए ऊपर बताया गया `sip3` नीति डाउनग्रेड आवश्यक है। Intel पर, SIP का NVRAM प्रतिबंध भी इसी तरह रोकता है कि रूट शेल को `boot-args` पर स्वतः नियंत्रण मान लिया जाए।

```bash
# Enumerate, do not assume that a value shown here was accepted by iBoot
nvram boot-args 2>/dev/null

# Confirm what the running kernel reports it received
sysctl kern.bootargs

# Search for common security-reducing/debug strings
{ nvram boot-args 2>/dev/null; sysctl -n kern.bootargs 2>/dev/null; } |
  grep -Ei 'amfi|cs_enforcement|debug|kcsuffix|keepsyms|ktrace|rc\.trampoline'
```

यह मान लेने के बजाय कि कोई ऐतिहासिक तर्क हर macOS रिलीज़ में एक जैसा व्यवहार करता है, [AMFI](../macos-security-protections/macos-amfi-applemobilefileintegrity.md) और [कर्नेल डिबगिंग](macos-kernel-extensions.md) देखें।

### <span class="translation-source-anchor" id="nvram-backed-rctrampoline-execution"></span>NVRAM-समर्थित `rc.trampoline` निष्पादन

हालिया शोध ने NVRAM डेटा के एक ठोस उपभोक्ता का दस्तावेज़ीकरण किया: Apple प्लेटफ़ॉर्म बाइनरी `/System/Library/CoreServices/rc.trampoline`। जब launchd को `rc.trampoline=1` बूट तर्क दिखता है, तो यह बूट टास्क `IODeviceTree:/options` से `apple-trusted-trampoline` प्रॉपर्टी पढ़ता है, उसे अस्थायी एक्ज़ीक्यूटेबल में लिखता है, उसे निलंबित अवस्था में शुरू करता है, उसकी कोड-साइनिंग स्थिति जाँचता है, उसे अनलिंक करता है और फिर उसे दोबारा चलाता है। यह बूट टास्क, चाइल्ड के बाहर निकलने तक launchd को रोकता है।<sup>[[5]](#references)</sup>

यह **डाउनग्रेड के बाद बने रहने का एक प्रिमिटिव है, SIP बायपास नहीं**। प्रदर्शित पथ के लिए SIP अक्षम होना आवश्यक था, ताकि बूट टास्क चल सके और `boot-args` सेट किए जा सकें। शोध में मान के आकार की लगभग 390 KB की अधिकतम सीमा भी देखी गई। इसका महत्व यह है कि निष्पादन योग्य बाइट सामान्य फ़ाइल सिस्टम के बाहर रह सकते हैं और तब बूट के दौरान मूर्त रूप ले सकते हैं, जब हमलावर आवश्यक सुरक्षा डाउनग्रेड पहले ही हासिल कर चुका हो।<sup>[[5]](#references)</sup>

दोनों आवश्यक आर्टिफ़ैक्ट और launchd इवेंट खोजें:

```bash
# Print names only so a large binary value is not dumped to the terminal
nvram -p | cut -f1 | grep -E '^(apple-trusted-trampoline|boot-args)$'
nvram boot-args 2>/dev/null | grep -F 'rc.trampoline='

# The research-observed execution produces an rc.trampoline boot-task event
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"'
```

मनमाने कस्टम NVRAM वैरिएबल अन्यथा केवल **स्टोरेज** होते हैं: वे कुछ भी निष्पादित नहीं करते, जब तक कि फ़र्मवेयर, Apple का कोई बूट घटक या कोई अलग पर्सिस्टेंस मैकेनिज़्म उनका उपयोग न करे। यह अंतर `nvram attacker-config=...` जैसे मार्कर को फ़र्मवेयर कोड निष्पादन के रूप में बढ़ा-चढ़ाकर पेश करने से बचाता है।

## <span class="translation-source-anchor" id="enumeration-script"></span>एन्यूमरेशन स्क्रिप्ट

<details>
<summary>NVRAM और Apple silicon की बूट-पॉलिसी ऑडिट</summary>

```bash
#!/bin/bash
set -u

echo '=== NVRAM / boot-policy audit ==='
echo '[*] Architecture:'
uname -m

echo '[*] Effective SIP:'
csrutil status 2>&1

echo '[*] Stored and effective boot arguments:'
nvram boot-args 2>/dev/null || echo 'boot-args: <not set/readable>'
sysctl kern.bootargs 2>/dev/null || true

echo '[*] Intel SIP variable (absence on Apple silicon is expected):'
nvram csr-active-config 2>/dev/null || echo 'csr-active-config: <not set/readable>'

echo '[*] High-signal NVRAM names:'
nvram -p 2>/dev/null | cut -f1 |
  grep -E '^(apple-trusted-trampoline|boot-args|csr-active-config|efi-boot-device(-data)?|boot-volume)$' || true

echo '[*] rc.trampoline log evidence:'
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"' 2>/dev/null | tail -20

if [[ "$(uname -m)" == 'arm64' ]] && command -v bputil >/dev/null; then
  echo '[*] Apple silicon LocalPolicy (read-only display):'
  bputil -d -j 2>&1
fi
```

</details>



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Apple Platform Security Guide — बूट प्रक्रिया](https://support.apple.com/guide/security/boot-process-secac71d5623/web)
- [2] [Apple Security Updates — NVRAM-संबंधी CVE](https://support.apple.com/en-us/HT201222)
- [3] [Duo Labs — Apple T2 सुरक्षा](https://duo.com/labs/research/apple-t2-xpc)
- [4] [Apple Platform Security — Apple silicon वाले Mac की LocalPolicy फ़ाइल की सामग्री](https://support.apple.com/guide/security/contents-a-localpolicy-file-mac-apple-silicon-secc745a0845/web)
- [5] [सामान्य LaunchAgents से आगे — apple-trusted-trampoline के साथ NVRAM के ज़रिए पर्सिस्ट करें](https://theevilbit.github.io/beyond/beyond_0035/)
{{#include ../../../banners/hacktricks-training.md}}
