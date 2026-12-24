# <span class="translation-source-anchor" id="docker-forensics"></span>डॉकर फॉरेंसिक्स

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="container-modification"></span>कंटेनर में बदलाव

निरंतर निगरानी के लिए, न कि स्नैपशॉट की तुलना के लिए, [कंटेनर की राइटेबल लेयर्स और बाइंड माउंट्स के लिए फ़ाइल इंटेग्रिटी मॉनिटरिंग](file-integrity-monitoring.md#containers) देखें।

संदेह है कि कोई डॉकर कंटेनर समझौता करके प्रभावित किया गया है:

```bash
docker ps
CONTAINER ID        IMAGE               COMMAND             CREATED             STATUS              PORTS               NAMES
cc03e43a052a        lamp-wordpress      "./run.sh"          2 minutes ago       Up 2 minutes        80/tcp              wordpress
```

आप आसानी से **इस कंटेनर के बनाए जाने के बाद इसके फ़ाइल सिस्टम में हुए बदलाव ढूँढ** सकते हैं:<sup>[[1]](#references)</sup>

```bash
docker diff wordpress
C /var
C /var/lib
C /var/lib/mysql
A /var/lib/mysql/ib_logfile0
A /var/lib/mysql/ib_logfile1
A /var/lib/mysql/ibdata1
A /var/lib/mysql/mysql
A /var/lib/mysql/mysql/time_zone_leap_second.MYI
A /var/lib/mysql/mysql/general_log.CSV
...
```

पिछली कमांड में **C** का अर्थ **बदला गया** और **A** का अर्थ **जोड़ा गया** है।<sup>[[1]](#references)</sup>\
अगर आपको पता चलता है कि `/etc/shadow` जैसी कोई दिलचस्प फ़ाइल बदली गई थी, तो दुर्भावनापूर्ण गतिविधि की जाँच करने के लिए आप उसे इस कमांड से कंटेनर से डाउनलोड कर सकते हैं:<sup>[[2]](#references)</sup>

```bash
docker cp wordpress:/etc/shadow shadow
```

आप नया कंटेनर चलाकर और उसमें से फ़ाइल निकालकर **इसकी मूल फ़ाइल से तुलना** भी कर सकते हैं:<sup>[[2]](#references)[[3]](#references)</sup>

```bash
docker run -d lamp-wordpress
docker cp b5d53e8b468e:/etc/shadow original_shadow #Get the file from the newly created container
diff original_shadow shadow
```

अगर आपको पता चलता है कि **कोई संदिग्ध फ़ाइल जोड़ी गई है** , तो आप कंटेनर तक पहुँचकर उसकी जाँच कर सकते हैं:<sup>[[4]](#references)</sup>

```bash
docker exec -it wordpress bash
```

## <span class="translation-source-anchor" id="images-modifications"></span>इमेज में बदलाव

जब आपको एक्सपोर्ट की गई डॉकर इमेज (संभवतः `.tar` फ़ॉर्मैट में) दी जाए, तो आप [**container-diff**](https://github.com/GoogleContainerTools/container-diff/releases) का उपयोग करके **बदलावों का सारांश निकाल** सकते हैं:<sup>[[5]](#references)[[6]](#references)</sup>

```bash
docker save <image> > image.tar #Export the image to a .tar file
container-diff analyze -t sizelayer image.tar
container-diff analyze -t history image.tar
container-diff analyze -t metadata image.tar
```

इसके बाद, आप इमेज को **डीकंप्रेस** करके **ब्लॉब्स तक पहुँच** सकते हैं और बदलावों के इतिहास में मिली संदिग्ध फ़ाइलों को खोज सकते हैं:<sup>[[7]](#references)</sup>

```bash
tar -xf image.tar
```

### <span class="translation-source-anchor" id="basic-analysis"></span>बुनियादी विश्लेषण

आप इस कमांड को चलाकर इमेज की **बुनियादी जानकारी** प्राप्त कर सकते हैं:<sup>[[8]](#references)</sup>

```bash
docker inspect <image>
```

आप इस कमांड से बदलावों का **इतिहास** भी देख सकते हैं:<sup>[[9]](#references)</sup>

```bash
docker history --no-trunc <image>
```

आप इस कमांड से **इमेज से डॉकरफ़ाइल** भी बना सकते हैं:<sup>[[10]](#references)</sup>

```bash
alias dfimage="docker run -v /var/run/docker.sock:/var/run/docker.sock --rm alpine/dfimage"
dfimage -sV=1.36 madhuakula/k8s-goat-hidden-in-layers
```

### <span class="translation-source-anchor" id="dive"></span>डुबकी लगाएँ

डॉकर इमेज में जोड़ी या बदली गई फ़ाइलें ढूँढने के लिए आप [**dive**](https://github.com/wagoodman/dive) यूटिलिटी ([**रिलीज़**](https://github.com/wagoodman/dive/releases/tag/v0.10.0) से डाउनलोड करें) का भी उपयोग कर सकते हैं:<sup>[[11]](#references)[[12]](#references)</sup>

इमेज टैग को dive में खोलने से पहले, सेव किए गए आर्काइव को Docker में लोड करें:<sup>[[11]](#references)[[13]](#references)</sup>

```bash
#First you need to load the image in your docker repo
sudo docker load < image.tar
Loaded image: flask:latest

#And then open it with dive:
sudo dive flask:latest
```

इससे आप **डॉकर इमेज के अलग-अलग ब्लॉब्स में जा** सकते हैं और देख सकते हैं कि कौन-सी फ़ाइलें बदलीं, जोड़ी गईं या हटाई गईं। दूसरे दृश्य पर जाने के लिए **tab** और फ़ोल्डर को समेटने/खोलने के लिए **space** दबाएँ।<sup>[[11]](#references)</sup>

dive की मदद से आप इमेज के अलग-अलग चरणों की सामग्री तक नहीं पहुँच पाएँगे। ऐसा करने के लिए आपको **हर लेयर को डीकंप्रेस करके उस तक पहुँचना** होगा।\
जिस डायरेक्टरी में इमेज को डीकंप्रेस किया गया है, वहाँ से यह कमांड चलाकर इमेज की सभी लेयर्स को डीकंप्रेस किया जा सकता है:

```bash
tar -xf image.tar
for d in `find * -maxdepth 0 -type d`; do cd $d; tar -xf ./layer.tar; cd ..; done
```

## <span class="translation-source-anchor" id="credentials-from-memory"></span>मेमोरी से क्रेडेंशियल

Linux पर, होस्ट का पूर्वज PID नेमस्पेस कंटेनर के चाइल्ड PID नेमस्पेस में चल रही प्रक्रियाएँ देख सकता है, इसलिए `ps -ef` जैसी होस्ट प्रोसेस लिस्टिंग में वे दिखाई दे सकती हैं।<sup>[[14]](#references)</sup>

जब होस्ट क्रेडेंशियल, क्षमताएँ और LSM/ptrace नीति इसकी अनुमति दें, तो पर्याप्त विशेषाधिकार वाला होस्ट जाँचकर्ता **प्रोसेस की मेमोरी डंप** कर सकता है और **क्रेडेंशियल** खोज सकता है, ठीक [**जैसा कि अगले उदाहरण में दिखाया गया है**](../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#process-memory)।<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Docker container diff](https://docs.docker.com/reference/cli/docker/container/diff/)
- [2] [Docker container cp](https://docs.docker.com/reference/cli/docker/container/cp/)
- [3] [Docker container run](https://docs.docker.com/reference/cli/docker/container/run)
- [4] [Docker container exec](https://docs.docker.com/reference/cli/docker/container/exec)
- [5] [GoogleContainerTools/container-diff](https://github.com/GoogleContainerTools/container-diff)
- [6] [container-diff विश्लेषक परिभाषाएँ](https://github.com/GoogleContainerTools/container-diff/blob/master/differs/differs.go)
- [7] [Docker image save](https://docs.docker.com/reference/cli/docker/image/save/)
- [8] [Docker image inspect](https://docs.docker.com/reference/cli/docker/image/inspect/)
- [9] [Docker image history](https://docs.docker.com/reference/cli/docker/image/history/)
- [10] [alpine-docker/dfimage](https://github.com/alpine-docker/dfimage)
- [11] [Dive v0.10.0 README](https://github.com/wagoodman/dive/blob/v0.10.0/README.md)
- [12] [Dive v0.10.0 रिलीज़](https://github.com/wagoodman/dive/releases/tag/v0.10.0)
- [13] [Docker image load](https://docs.docker.com/reference/cli/docker/image/load/)
- [14] [pid_namespaces(7)](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)
- [15] [ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html)

{{#include ../../banners/hacktricks-training.md}}
