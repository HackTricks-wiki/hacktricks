# <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>स्वयं-होस्टेड LLM इन्फ़रेंस को सुरक्षित बनाना

{{#include ../banners/hacktricks-training.md}}

गोपनीय डेटा के लिए स्थानीय LLM सर्वर चलाने से क्लाउड-होस्ट किए गए API की तुलना में एक अलग अटैक सरफेस बनता है: इन्फ़रेंस/डीबग एंडपॉइंट प्रॉम्प्ट लीक कर सकते हैं, सर्विंग स्टैक में आम तौर पर रिवर्स प्रॉक्सी खुला रहता है, और GPU डिवाइस नोड बड़े `ioctl()` सरफेस तक पहुँच देते हैं। यदि आप ऑन-प्रिमाइसेस इन्फ़रेंस सेवा का आकलन या परिनियोजन कर रहे हैं, तो कम-से-कम निम्नलिखित बिंदुओं की समीक्षा करें।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>डीबग और मॉनिटरिंग एंडपॉइंट के ज़रिए प्रॉम्प्ट लीक होना

अनुमान API को **बहु-उपयोगकर्ता संवेदनशील सेवा** मानें। डिबगिंग या निगरानी रूट से प्रॉम्प्ट की सामग्री, स्लॉट की स्थिति, मॉडल का मेटाडेटा या आंतरिक कतार की जानकारी उजागर हो सकती है।<sup>[[1]](#references)</sup>

वर्तमान `llama.cpp` में, `GET /slots` डिफ़ॉल्ट रूप से सक्षम होता है, लेकिन सामान्यतः प्रसंस्करण मेट्रिक्स और सैंपलिंग सेटिंग लौटाता है, पूरे प्रॉम्प्ट नहीं।<sup>[[2]](#references)[[5]](#references)</sup> `LLAMA_SERVER_SLOTS_DEBUG` को शून्य से अधिक मान पर सेट करने से स्लॉट प्रतिक्रियाओं में प्रॉम्प्ट और जनरेट किया गया टेक्स्ट फिर से दिखाई देने लगता है।<sup>[[6]](#references)</sup> साझा डिप्लॉयमेंट में इसे सेट न करें या शून्य पर रखें; सुलभ `/slots` प्रतिक्रिया मात्र से यह साबित नहीं होता कि प्रॉम्प्ट उजागर हुए हैं।<sup>[[6]](#references)[[1]](#references)</sup>

उजागर मॉडल रनर और उनसे जुड़ी AI सेवाओं की ब्लैक-बॉक्स फ़िंगरप्रिंटिंग और परीक्षण के लिए, [स्व-होस्ट की गई उजागर AI सेवाएँ](AI-Exposed-Self-Hosted-AI-Services.md) देखें।

- इन्फ़रेंस सर्वर के आगे रिवर्स प्रॉक्सी लगाएँ और **डिफ़ॉल्ट रूप से अस्वीकार करें**।
- केवल उन सटीक HTTP मेथड + पाथ संयोजनों को अनुमति-सूची में रखें जिनकी क्लाइंट/UI को ज़रूरत है।
- जहाँ संभव हो, बैकएंड में ही इंट्रोस्पेक्शन एंडपॉइंट बंद करें, उदाहरण के लिए `llama-server --no-slots`।<sup>[[2]](#references)</sup>
- रिवर्स प्रॉक्सी को `127.0.0.1` से बाँधें और उसे LAN पर प्रकाशित करने के बजाय SSH लोकल पोर्ट फ़ॉरवर्डिंग जैसे प्रमाणित ट्रांसपोर्ट के ज़रिए उपलब्ध कराएँ।

nginx के साथ अनुमति-सूची का उदाहरण:

```nginx
map "$request_method:$uri" $llm_whitelist {
    default 0;

    "GET:/health"              1;
    "GET:/v1/models"           1;
    "POST:/v1/completions"     1;
    "POST:/v1/chat/completions" 1;
}

server {
    listen 127.0.0.1:80;

    location / {
        if ($llm_whitelist = 0) { return 403; }
        proxy_pass http://unix:/run/llama-cpp/llama-cpp.sock:;
    }
}
```

## <span class="translation-source-anchor" id="rootless-containers-with-no-network-and-unix-sockets"></span>बिना नेटवर्क और UNIX सॉकेट वाले रूटलेस कंटेनर

यदि अनुमान डेमॉन UNIX सॉकेट पर सुनने का समर्थन करता है, तो TCP के बजाय उसे प्राथमिकता दें और कंटेनर को **नेटवर्क कनेक्टिविटी के बिना अलग-थलग नेटवर्क नेमस्पेस** में चलाएँ।<sup>[[9]](#references)</sup>

CUDA उदाहरण के लिए जनरेट की गई NVIDIA CDI विशिष्टता और मैप किए गए कंटेनर उपयोगकर्ता हेतु होस्ट डिवाइस की अनुमतियाँ आवश्यक हैं। सभी GPU का नियंत्रण सौंपने के बजाय स्पष्ट रूप से एक GPU चुनें।<sup>[[7]](#references)</sup>

```bash
podman run --rm -d \
  --network none \
  --user 1000:1000 \
  --userns=keep-id \
  --umask=007 \
  --device nvidia.com/gpu=0 \
  --volume /var/lib/models:/models:ro \
  --volume /srv/llm/socks:/run/llama-cpp \
  ghcr.io/ggml-org/llama.cpp:server-cuda13 \
    --host /run/llama-cpp/llama-cpp.sock \
    --model /models/model.gguf \
    --parallel 4 \
    --no-slots
```

Benefits:
- `--network none` इनबाउंड/आउटबाउंड TCP/IP एक्सपोज़र हटाता है और उन यूज़र-मोड हेल्पर से बचाता है जिनकी रूटलेस कंटेनरों को अन्यथा ज़रूरत पड़ती।
- UNIX सॉकेट आपको सॉकेट पाथ पर POSIX अनुमतियों/ACL का उपयोग करके उसे पहली एक्सेस-कंट्रोल परत बनाने देता है।
- `--userns=keep-id` और रूटलेस Podman कंटेनर से बाहर निकलने के असर को कम करते हैं, क्योंकि कंटेनर का रूट होस्ट का रूट नहीं होता।
- केवल-पढ़ने योग्य मॉडल माउंट कंटेनर के अंदर से मॉडल के साथ छेड़छाड़ की संभावना घटाते हैं।

स्थायी परिनियोजनों के लिए, इन्हीं प्रतिबंधों को Podman Quadlet यूनिट के रूप में व्यक्त किया जा सकता है। यदि GPU एक्सेस को Container Device Interface के ज़रिए सौंपा गया है, तो हर एक्सेलरेटर नोड उजागर करने के बजाय CDI डिवाइस विनिर्देश को यथासंभव सीमित रखें।<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="gpu-device-node-minimization"></span>GPU डिवाइस नोड्स को न्यूनतम रखना

GPU-आधारित इन्फ़रेंस के लिए, `/dev/nvidia*` फ़ाइलें उच्च-मूल्य वाले स्थानीय अटैक सरफेस हैं, क्योंकि वे बड़े ड्राइवर `ioctl()` हैंडलर और संभावित रूप से साझा GPU मेमोरी-मैनेजमेंट पाथ उजागर करती हैं।<sup>[[1]](#references)</sup>

- `/dev/nvidia*` को सभी के लिए लिखने योग्य न छोड़ें।
- `NVreg_DeviceFileUID/GID/Mode` और `/dev/nvidia[0-9]*` तथा `/dev/nvidiactl` के लिए मैप किए गए उपयोगकर्ता के ACL का उपयोग करें, लेकिन `/dev/nvidia-uvm` और `/dev/nvidia-uvm-tools` पर अनुमतियाँ अलग से लागू करें, क्योंकि इन्हें बनाने का `nvidia-modprobe` पथ उन मॉड्यूल पैरामीटर को नहीं पढ़ता।<sup>[[8]](#references)[[1]](#references)</sup>
- हेडलेस इन्फ़रेंस होस्ट पर अनावश्यक मॉड्यूल, जैसे `nvidia_drm`, `nvidia_modeset` और `nvidia_peermem`, ब्लैकलिस्ट करें।
- बूट के समय केवल आवश्यक मॉड्यूल प्रीलोड करें, बजाय इसके कि रनटाइम इन्फ़रेंस शुरू होते समय उन्हें मनमाने ढंग से `modprobe` करे।

मुख्य NVIDIA डिवाइस नोड के लिए उदाहरण `/etc/modprobe.d/nvidia-devices.conf`:<sup>[[8]](#references)[[1]](#references)</sup>

```text
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

यह न मानें कि ऊपर दी गई मॉड्यूल सेटिंग से UVM नोड सुरक्षित हो गए हैं। डिवाइस-निर्माण नियम या सेवा के ज़रिए उनका मोड और मैप किए गए उपयोगकर्ता के ACL अलग से लागू करें, फिर ड्राइवर को रीलोड करने और रीबूट के बाद प्रभावी अनुमतियों की पुष्टि करें।<sup>[[8]](#references)[[1]](#references)</sup>

समीक्षा का एक महत्वपूर्ण बिंदु है **`/dev/nvidia-uvm`**। भले ही वर्कलोड स्पष्ट रूप से `cudaMallocManaged()` का इस्तेमाल न करता हो, फिर भी नए CUDA रनटाइम को `nvidia-uvm` की ज़रूरत पड़ सकती है। चूँकि यह डिवाइस साझा है और GPU वर्चुअल मेमोरी प्रबंधन संभालता है, इसे अलग-अलग किरायेदारों के बीच डेटा उजागर होने के संभावित माध्यम के रूप में देखें। अगर इन्फ़रेंस बैकएंड इसका समर्थन करता है, तो Vulkan बैकएंड एक दिलचस्प समझौता हो सकता है, क्योंकि इससे कंटेनर में `nvidia-uvm` को उजागर करने से पूरी तरह बचा जा सकता है।<sup>[[1]](#references)</sup>

नेमस्पेस और डिवाइस-अभिगम की बुनियादी सीमाओं के लिए, [कंटेनर सुरक्षा](../linux-hardening/containers-namespaces/container-security/) देखें।

## <span class="translation-source-anchor" id="lsm-confinement-for-inference-workers"></span>इन्फ़रेंस वर्करों के लिए LSM प्रतिबंध

इन्फ़रेंस प्रक्रिया के चारों ओर सुरक्षा की अतिरिक्त परत के रूप में AppArmor/SELinux/seccomp का उपयोग करें:<sup>[[1]](#references)</sup>

- केवल उन साझा लाइब्रेरी, मॉडल पथों, सॉकेट डायरेक्टरी और GPU डिवाइस नोड्स की अनुमति दें जिनकी वास्तव में आवश्यकता है।
- `sys_admin`, `sys_module`, `sys_rawio` और `sys_ptrace` जैसी उच्च-जोखिम क्षमताओं को स्पष्ट रूप से अस्वीकार करें।
- मॉडल डायरेक्टरी को केवल-पढ़ने योग्य रखें और लिखने योग्य पथों को केवल रनटाइम सॉकेट/कैश डायरेक्टरी तक सीमित रखें।
- अस्वीकृति लॉग की निगरानी करें, क्योंकि जब मॉडल सर्वर या पोस्ट-एक्सप्लॉइटेशन पेलोड अपने अपेक्षित व्यवहार से बाहर निकलने की कोशिश करता है, तो वे उपयोगी पहचान-संबंधी टेलीमेट्री देते हैं।

GPU-समर्थित वर्कर के लिए AppArmor नियमों का उदाहरण:

```text
deny capability sys_admin,
deny capability sys_module,
deny capability sys_rawio,
deny capability sys_ptrace,

/usr/lib/x86_64-linux-gnu/** mr,
/dev/nvidiactl rw,
/dev/nvidia0 rw,
/var/lib/models/** r,
owner /srv/llm/** rw,
```

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Synacktiv - ऑन-प्रिमाइसेस कम विशेषाधिकार वाले LLM सर्वर की तैनाती का गहन विश्लेषण](https://www.synacktiv.com/en/publications/deep-dive-into-the-deployment-of-an-on-premise-low-privileged-llm-server.html)
- [2] [llama.cpp सर्वर README](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)
- [3] [Podman क्वाडलेट: podman-systemd.unit](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
- [4] [CNCF कंटेनर डिवाइस इंटरफ़ेस (CDI) विनिर्देश](https://github.com/cncf-tags/container-device-interface/blob/main/SPEC.md)
- [5] [llama.cpp — केवल मेट्रिक्स वाला जवाब देकर स्लॉट मॉनिटरिंग डिफ़ॉल्ट रूप से सक्षम करें](https://github.com/ggml-org/llama.cpp/commit/0d161f021aa33ec0e90cce96f5d1a88925557327)
- [6] [llama.cpp — स्लॉट सीरियलाइज़ेशन और डीबग-मोड नियंत्रण](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/server-context.cpp)
- [7] [NVIDIA Container Toolkit — CDI समर्थन](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/cdi-support.html)
- [8] [NVIDIA nvidia-modprobe — डिवाइस-नोड अनुमति आरंभीकरण और UVM निर्माण](https://github.com/NVIDIA/nvidia-modprobe/blob/e5512245994c07cb0aaaa22c1d3cbf72f452cb01/modprobe-utils/nvidia-modprobe-utils.c)
- [9] [Podman run — नेटवर्क नेमस्पेस और डिवाइस तक पहुँच](https://docs.podman.io/en/latest/markdown/podman-run.1.html)

{{#include ../banners/hacktricks-training.md}}
