# <span class="translation-source-anchor" id="authorized-adversary-emulation-labs"></span>अधिकृत एडवर्सरी-इम्यूलेशन लैब

{{#include ../banners/hacktricks-training.md}}

ये अभ्यास **देखी जा सकने वाली संरचना** को पुनरुत्पादित करते हैं, अनधिकृत सेंधमारी को नहीं। इन्हें Docker वाले समर्पित Linux लैब होस्ट पर चलाएँ; वहाँ कोई संवेदनशील क्रेडेंशियल न हों और तीसरे पक्ष के लक्ष्यों तक कोई मार्ग न हो। नाम निश्चित रखे गए हैं, ताकि उन्हें स्पष्ट रूप से हटाया जा सके।

{% hint style="danger" %}
नीचे दिए गए स्वामित्व वाले कंटेनरों, AP, राउटर, खातों या कृत्रिम लेन-देन की जगह सार्वजनिक प्रॉक्सी, पड़ोसी के Wi-Fi, ऐसे प्रोडक्शन CDN टेनेंट जिस पर आपका नियंत्रण नहीं है, या वास्तविक अवैध धन का उपयोग न करें। लिखित अनुमति में हर सिस्टम और रेडियो वातावरण शामिल होना चाहिए।
{% endhint %}

## <span class="translation-source-anchor" id="lab-1-owned-orb-and-redirector-chain"></span>लैब 1: स्वामित्व वाली ORB और रीडायरेक्टर चेन

**उद्देश्य:** दिखाना कि लक्ष्य केवल एग्ज़िट को दर्ज करता है, जबकि हर रिले को केवल उससे जुड़े अगले हॉप दिखते हैं। यह T1090.003/T1584 संरचना का अनुकरण करता है, बिना किसी डिवाइस से समझौता किए।

**आवश्यकताएँ:** Docker Engine और `ht-orb-` से शुरू होने वाले अप्रयुक्त कंटेनर नाम।

### <span class="translation-source-anchor" id="build"></span>बनाएँ

```bash
docker network create ht-orb-entry
docker network create ht-orb-transit
docker network create ht-orb-target

docker run -d --name ht-orb-target --network ht-orb-target nginx:alpine

docker run -d --name ht-orb-r2 --network ht-orb-transit \
  alpine/socat -d -d TCP-LISTEN:8080,fork,reuseaddr TCP:ht-orb-target:80
docker network connect ht-orb-target ht-orb-r2

docker run -d --name ht-orb-r1 --network ht-orb-entry \
  alpine/socat -d -d TCP-LISTEN:8080,fork,reuseaddr TCP:ht-orb-r2:8080
docker network connect ht-orb-transit ht-orb-r1

docker run --rm --network ht-orb-entry curlimages/curl:latest \
  -sS http://ht-orb-r1:8080/ >/dev/null
```

### <span class="translation-source-anchor" id="verify-the-visibility-boundaries"></span>दृश्यता की सीमाओं की पुष्टि करें

```bash
docker logs ht-orb-target
docker logs ht-orb-r1
docker logs ht-orb-r2
docker inspect -f '{{range .NetworkSettings.Networks}}{{.NetworkID}} {{.IPAddress}}{{println}}{{end}}' \
  ht-orb-r1 ht-orb-r2 ht-orb-target
```

अपेक्षित परिणाम: Nginx, `ht-orb-target` पर `ht-orb-r2` का पता दर्ज करता है, एक बार चलने वाले क्लाइंट का नहीं। रिले लॉग में केवल उनके आसन्न नेटवर्क से आए कनेक्शन दिखते हैं। Docker कंट्रोल-प्लेन का निरीक्षण अब भी पूरा पथ पुनर्निर्मित कर सकता है—यह प्रदाता/कंट्रोलर के साक्ष्य के समान है।

### <span class="translation-source-anchor" id="detection-experiments"></span>डिटेक्शन प्रयोग

1. हर 60 सेकंड में अनुरोध दोहराएँ और अनुरोधों के बीच का समय तथा बाइट ग्राफ़ में दिखाएँ।
2. `ht-orb-r2` को नए नाम वाले कंटेनर/पते से बदलें, लेकिन वही आवृत्ति और एप्लिकेशन अनुरोध बनाए रखें; पुष्टि करें कि केवल IP पर आधारित नियम चेन को पहचानना बंद कर देता है, जबकि व्यवहार अब भी उसे जोड़ता है।
3. लैब होस्ट पर `tcpdump` से तीन Docker ब्रिज पर कैप्चर करें और टाइमस्टैम्प की तुलना करें।
4. `ht-orb-r2` रोकें; पुष्टि करें कि एंट्री से लक्ष्य तक कोई सीधा फ़ॉलबैक नहीं है।

### <span class="translation-source-anchor" id="teardown"></span>हटाएँ

```bash
docker rm -f ht-orb-r1 ht-orb-r2 ht-orb-target
docker network rm ht-orb-entry ht-orb-transit ht-orb-target
```

## <span class="translation-source-anchor" id="lab-2-snihost-mismatch-and-redirector-logging"></span>लैब 2: SNI/Host बेमेल और रीडायरेक्टर लॉगिंग

**उद्देश्य:** निजी स्थानीय एज पर डोमेन फ्रंटिंग के पीछे मौजूद रूटिंग प्रिमिटिव को पुनरुत्पादित करना और दिखाना कि यह कहाँ दिखाई देता है। इसमें कोई सार्वजनिक CDN शामिल नहीं है।

### <span class="translation-source-anchor" id="build-a-local-tls-edge"></span>स्थानीय TLS एज बनाएँ

```bash
ht_front_dir="$(mktemp -d)"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj '/CN=front.lab' \
  -keyout "$ht_front_dir/key.pem" -out "$ht_front_dir/cert.pem"

cat >"$ht_front_dir/default.conf" <<'EOF'
log_format routing '$remote_addr sni=$ssl_server_name host=$host request="$request"';
server {
    listen 443 ssl;
    server_name front.lab;
    ssl_certificate /etc/nginx/tls/cert.pem;
    ssl_certificate_key /etc/nginx/tls/key.pem;
    access_log /var/log/nginx/access.log routing;
    location / {
        if ($host != origin.lab) { return 404; }
        proxy_pass http://ht-front-target:80;
    }
}
EOF

docker network create ht-front-net
docker run -d --name ht-front-target --network ht-front-net nginx:alpine
docker run -d --name ht-front-edge --network ht-front-net -p 127.0.0.1:8443:443 \
  -v "$ht_front_dir/default.conf:/etc/nginx/conf.d/default.conf:ro" \
  -v "$ht_front_dir:/etc/nginx/tls:ro" nginx:alpine
```

### <span class="translation-source-anchor" id="send-and-observe-the-mismatch"></span>बेमेल अनुरोध भेजें और उसका निरीक्षण करें

```bash
curl -k --resolve front.lab:8443:127.0.0.1 \
  -H 'Host: origin.lab' https://front.lab:8443/
docker logs ht-front-edge
```

अपेक्षित लॉग फ़ील्ड में `sni=front.lab host=origin.lab` शामिल हैं। क्लाइंट से एज तक का पैकेट कैप्चर SNI दिखाता है, जब तक ECH का उपयोग न हो; उस लिंक पर HTTP Host एन्क्रिप्टेड होता है। TLS समाप्त करने वाला एज दोनों देखता है।

अब सामान्य अनुरोध भेजें और पुष्टि करें कि नीति उसे अस्वीकार करती है:

```bash
curl -k --resolve front.lab:8443:127.0.0.1 https://front.lab:8443/
```

### <span class="translation-source-anchor" id="detection-assertion"></span>डिटेक्शन की पुष्टि

पोर्ट/केस सामान्यीकृत करने और ज्ञात रिवर्स-प्रॉक्सी अपवादों की जाँच करने के बाद ही `sni != host` पर अलर्ट करें। गंभीरता निर्धारित करने से पहले प्रक्रिया और टेनेंट/ओरिजिन का संदर्भ जोड़ें।

### <span class="translation-source-anchor" id="teardown-1"></span>हटाएँ

```bash
docker rm -f ht-front-edge ht-front-target
docker network rm ht-front-net
rm -rf -- "$ht_front_dir"
```

## <span class="translation-source-anchor" id="lab-3-fast-flux-dns-telemetry"></span>लैब 3: फ़ास्ट-फ़्लक्स DNS टेलीमेट्री

**उद्देश्य:** सुरक्षित, कम-TTL/बहु-ASN-जैसा DNS डेटासेट बनाएँ और एक एनालिटिक की पुष्टि करें। लौटाए गए RFC 5737 दस्तावेज़ीकरण पते इस उद्देश्य के लिए रूटेबल नहीं हैं।

### <span class="translation-source-anchor" id="run-an-authoritative-server"></span>एक आधिकारिक सर्वर चलाएँ

```bash
ht_dns_dir="$(mktemp -d)"
cat >"$ht_dns_dir/Corefile" <<'EOF'
.:53 {
    log
    errors
    file /zones/db.lab lab
}
EOF

mkdir -p "$ht_dns_dir/zones"
cat >"$ht_dns_dir/zones/db.lab" <<'EOF'
$ORIGIN lab.
@ 60 IN SOA ns.lab. hostmaster.lab. 1 60 60 60 5
@ 60 IN NS ns.lab.
ns 60 IN A 192.0.2.53
flux 5 IN A 192.0.2.10
flux 5 IN A 198.51.100.20
flux 5 IN A 203.0.113.30
EOF

docker run -d --name ht-flux-dns -p 127.0.0.1:1053:53/udp \
  -v "$ht_dns_dir/Corefile:/Corefile:ro" \
  -v "$ht_dns_dir/zones:/zones:ro" coredns/coredns:latest -conf /Corefile

for query_number in 1 2 3 4 5; do
  dig @127.0.0.1 -p 1053 flux.lab A +noall +answer
done
docker logs ht-flux-dns
```

अपेक्षित परिणाम: हर उत्तर में तीन दस्तावेज़ीकरण IP और 5-सेकंड का TTL होगा। वास्तविक फ़ास्ट फ़्लक्स में समय के साथ सबसेट भी बदलते हैं; कई युग बनाने के लिए ज़ोन सीरियल/पते बदलें और इस डिस्पोज़ेबल सर्वर को पुनः शुरू करें।

### <span class="translation-source-anchor" id="analytic-validation"></span>एनालिटिक की पुष्टि

पाँच मिनट की विंडो के लिए `median(TTL)`, अलग-अलग उत्तरों की संख्या, अलग-अलग सिंथेटिक ASN/भूगोल लेबल और उत्तरों में बदलाव की गणना करें। कम-से-कम दो संदिग्ध आयामों के साथ कोई प्रक्रिया/अनुवर्ती घटना भी आवश्यक रखें। झूठे सकारात्मक परिणाम मापने के लिए उसी एनालिटिक को एक ज्ञात CDN नमूने पर चलाएँ।

### <span class="translation-source-anchor" id="teardown-2"></span>सफ़ाई

```bash
docker rm -f ht-flux-dns
rm -rf -- "$ht_dns_dir"
```

## <span class="translation-source-anchor" id="lab-4-nearest-neighbor-wireless-pivot"></span>लैब 4: निकटतम पड़ोसी के माध्यम से वायरलेस पिवट

**उद्देश्य:** अपने स्वामित्व वाले दो “संगठनों” के साथ APT28 सीमा-असंगति को दोहराएँ। चूँकि Wi-Fi हार्डवेयर/ड्राइवर कमांड अलग-अलग होते हैं, यह लैब सत्यापन योग्य भूमिकाएँ और साक्ष्य निर्दिष्ट करती है, न कि यह दिखावा करती है कि एक `hostapd` कमांड हर रेडियो के लिए उपयुक्त है।

### <span class="translation-source-anchor" id="equipment"></span>उपकरण

- आपके स्वामित्व वाले दो AP, अलग-थलग लैब चैनलों/SSID `HT-NEIGHBOR` और `HT-TARGET` पर;
- एक लक्ष्य सेवा, जो केवल `HT-TARGET` से पहुँच योग्य हो;
- आपके स्वामित्व वाला एक डुअल-रेडियो Linux पिवट, जो दोनों AP से जुड़ सकता हो;
- `HT-NEIGHBOR` के पीछे एक रिमोट-कंट्रोल वर्कस्टेशन;
- RADIUS/NAC या AP एसोसिएशन लॉग, DHCP लॉग और पिवट ऑडिट/प्रोसेस लॉग।

### <span class="translation-source-anchor" id="procedure"></span>प्रक्रिया

1. व्यवस्था को भौतिक रूप से अलग रखें या सिग्नल कमज़ोर करें, ताकि कोई भी SSID अधिकृत क्षेत्र से बाहर न पहुँचे। सर्वेक्षण करके इसकी पुष्टि करें।
2. `HT-TARGET` को अभ्यास पहचान के साथ कॉन्फ़िगर करें और पहले रन में जानबूझकर डिवाइस-सर्टिफ़िकेट/पोश्चर सत्यापन छोड़ दें। इसे परीक्षणाधीन स्थिति के रूप में दर्ज करें।
3. पिवट का पहला इंटरफ़ेस `HT-NEIGHBOR` से और दूसरा इंटरफ़ेस `HT-TARGET` से जोड़ें। सामान्य ब्रिज **नहीं** चालू करें; होस्ट फ़ायरवॉल के माध्यम से केवल लक्ष्य सेवा/पोर्ट को अनुमति दें।
4. वर्कस्टेशन से पिवट तक एक प्रमाणीकृत टनल खोलें और उसके माध्यम से लक्ष्य सेवा का अनुरोध करें।
5. पिवट प्रोसेस/इंटरफ़ेस निर्माण, दोनों AP एसोसिएशन, लक्ष्य RADIUS घटना, DHCP लीज़ और लक्ष्य स्रोत पते को दर्ज करें।
6. डिटेक्शन टीम से कंट्रोलर मैप के बिना इस घटनाक्रम को पुनर्निर्मित करने के लिए कहें।
7. `HT-TARGET` पर EAP-TLS/प्रबंधित-डिवाइस पोश्चर सक्षम करें, पिवट का स्वीकृत लक्ष्य सर्टिफ़िकेट हटाएँ और दोबारा प्रयास करें। प्रवेश के समय पहुँच विफल होनी चाहिए।
8. पहली बार दिखे रैंडमाइज़्ड MAC के साथ दोहराएँ। पुष्टि करें कि सर्टिफ़िकेट/डिवाइस संबंधी निर्णय फिर भी काम करता है और कोई नियम केवल MAC को पहचान नहीं मानता।

### <span class="translation-source-anchor" id="success-criteria"></span>सफलता के मानदंड

- लक्ष्य को शुरुआत में वर्कस्टेशन के बजाय स्थानीय वाई-फ़ाई क्लाइंट दिखाई देता है।
- जुड़ा हुआ टेलीमेट्री डेटा एक ऐसे पिवट की पहचान करता है जिसके पास पड़ोसी-नियंत्रण और लक्ष्य-रेडियो—दोनों के रास्ते एक साथ मौजूद हैं।
- प्रमाणपत्र/डिवाइस-आधारित प्रवेश दूसरी बार के प्रयास को रोक देता है।
- कोई पैकेट पृथक लैब के बाहर स्थित नेटवर्क तक नहीं पहुँचता।

## <span class="translation-source-anchor" id="lab-5-dead-drop-resolver-sequence"></span>लैब 5: डेड-ड्रॉप रिज़ॉल्वर क्रम

**उद्देश्य:** ऐसी प्रक्रिया का पता लगाना जो किसी सामान्य दिखने वाली वस्तु को पढ़ती है, एक पॉइंटर को डिकोड करती है और तुरंत दूसरी सेवा से संपर्क करती है।

### <span class="translation-source-anchor" id="build-1"></span>बनाएँ

```bash
docker network create ht-ddr-net
docker run -d --name ht-ddr-c2 --network ht-ddr-net nginx:alpine

docker run -d --name ht-ddr-web --network ht-ddr-net python:3-alpine \
  sh -c 'mkdir -p /srv && printf aHR0cDovL2h0LWRkci1jMjo4MC8= > /srv/profile.txt && python -m http.server 8000 -d /srv'

docker run --rm --name ht-ddr-client --network ht-ddr-net python:3-alpine \
  python -c 'import base64,urllib.request; p=urllib.request.urlopen("http://ht-ddr-web:8000/profile.txt").read(); u=base64.b64decode(p).decode(); print(urllib.request.urlopen(u).status)'

docker logs ht-ddr-web
docker logs ht-ddr-c2
```

एन्कोड की गई सामग्री `http://ht-ddr-c2:80/` है। प्रभावी पहचान में उसी अल्पकालिक प्रक्रिया/कंटेनर को जोड़कर देखा जाता है, जो `/profile.txt` पढ़ता है, सामग्री को डिकोड करता है और कुछ ही सेकंड में `ht-ddr-c2` से संपर्क करता है। ऑब्जेक्ट की प्रतिक्रिया का हैश बनाएँ और उसे सुरक्षित रखें।

### <span class="translation-source-anchor" id="teardown-3"></span>सफ़ाई

```bash
docker rm -f ht-ddr-web ht-ddr-c2
docker network rm ht-ddr-net
```

## <span class="translation-source-anchor" id="lab-6-synthetic-peel-chain-and-bridge-graph"></span>लैब 6: सिंथेटिक पील-चेन और ब्रिज ग्राफ़

**उद्देश्य:** वास्तविक संसाधनों, खातों या सेवाओं के बिना मूल्य का पता लगाने का अभ्यास करना।

### <span class="translation-source-anchor" id="create-and-trace-the-dataset"></span>डेटासेट बनाएँ और उसका पता लगाएँ

```bash
ht_graph_dir="$(mktemp -d)"
cat >"$ht_graph_dir/edges.csv" <<'EOF'
time,chain,source,destination,amount,label
10:00,A,theft,a1,100,source
10:10,A,a1,shop1,3,payment
10:10,A,a1,a2,96.9,change
10:20,A,a2,shop2,4,payment
10:20,A,a2,a3,92.8,change
10:30,A,a3,bridge_in,90,bridge_deposit
10:36,X,bridge_in,bridge_out,89.5,bridge_link_inference
10:36,B,bridge_out,b1,89.5,bridge_withdrawal
10:50,B,b1,exchange,89,service_deposit
EOF

python3 - "$ht_graph_dir/edges.csv" <<'PY'
import csv, sys
edges = list(csv.DictReader(open(sys.argv[1], newline="")))
frontier, seen = {"theft"}, set()
while frontier:
    src = frontier.pop()
    for e in edges:
        if e["source"] == src and (src, e["destination"]) not in seen:
            seen.add((src, e["destination"]))
            print(f'{e["time"]} {e["chain"]}: {src} -> {e["destination"]} {e["amount"]} [{e["label"]}]')
            frontier.add(e["destination"])
PY
```

विश्लेषकों को पील/परिवर्तन पैटर्न की पहचान करनी चाहिए, ब्रिज लिंक को अलग से समर्थित अनुमान के रूप में देखना चाहिए, शुल्क/मूल्य के अंतर की गणना करनी चाहिए और एक्सचेंज को ऑफ़-चेन साक्ष्य अनुरोध के रूप में चिह्नित करना चाहिए। एक मान/समय बदलें और दर्ज करें कि विश्वास का स्तर कैसे बदलता है।

### <span class="translation-source-anchor" id="teardown-4"></span>सफ़ाई

```bash
rm -rf -- "$ht_graph_dir"
```

## <span class="translation-source-anchor" id="lab-7-passive-traffic-signaling-sensor"></span>लैब 7: निष्क्रिय ट्रैफ़िक-सिग्नलिंग सेंसर

**उद्देश्य:** बिना शेल, स्थायित्व या रिमोट एक्सेस बनाए, मैजिक-वैल्यू से सक्रिय होने वाले निष्क्रिय इम्प्लांट के नेटवर्क हस्ताक्षर का अनुकरण करना। लिसनर केवल लूपबैक पर बाइंड होता है और एक निरापद इवेंट दर्ज करता है।

```bash
ht_signal_dir="$(mktemp -d)"
cat >"$ht_signal_dir/listener.py" <<'PY'
import hmac, socket

token = b"HT-LAB-ACTIVATE"
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", 45679))
for _ in range(2):
    data, peer = sock.recvfrom(1024)
    if hmac.compare_digest(data, token):
        print(f"authorized lab activation from {peer[0]}", flush=True)
PY

python3 "$ht_signal_dir/listener.py" >"$ht_signal_dir/events.log" &
ht_signal_pid=$!
sleep 1

python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b"ordinary-traffic", ("127.0.0.1", 45679))
s.sendto(b"HT-LAB-ACTIVATE", ("127.0.0.1", 45679))
PY

wait "$ht_signal_pid"
cat "$ht_signal_dir/events.log"
rm -rf -- "$ht_signal_dir"
```

अपेक्षित परिणाम: सामान्य ट्रैफ़िक से कोई एप्लिकेशन इवेंट नहीं बनता; केवल निर्धारित टोकन से बनता है। रन के दौरान लूपबैक ट्रैफ़िक कैप्चर करें और पुष्टि करें कि नेटवर्क सेंसर अब भी दोनों डेटाग्राम देख सकता है। फिर ऐसे होस्ट नियंत्रणों का मूल्यांकन करें जो किसी अप्रत्याशित, लंबे समय तक चलने वाले पैकेट लिसनर या पैकेट-कैप्चर फ़िल्टर का पता लगाते हैं। वास्तविक RedPenguin निष्क्रिय इम्प्लांट राउटर पर ट्रैफ़िक का निरीक्षण करते थे और खतरनाक कार्यक्षमता देते थे; यह लैब जानबूझकर इनमें से कुछ भी नहीं करती।

## <span class="translation-source-anchor" id="exercise-report-template"></span>अभ्यास रिपोर्ट का टेम्पलेट

हर लैब के लिए दर्ज करें:

- प्राधिकरण और पृथक दायरा;
- परिकल्पना और ATT&CK तकनीक;
- टोपोलॉजी और ऑब्ज़र्वर तालिका;
- सटीक प्रारंभ/समाप्ति समय और कॉन्फ़िगरेशन हैश;
- प्रत्येक सेंसर के लिए अपेक्षित इवेंट;
- वास्तव में देखे गए इवेंट और डेटा-रिटेंशन में अंतराल;
- एनालिटिक्स लॉजिक, थ्रेशोल्ड और फ़ॉल्स-पॉज़िटिव नमूना;
- क्या लक्षित टीम ने मार्ग का पुनर्निर्माण किया;
- शमन के बाद दोबारा परीक्षण का परिणाम; और
- टियरडाउन/पुनर्प्राप्ति के प्रमाण।

अभ्यास तब तक अधूरा है, जब तक शमन के बाद डिटेक्शन को फिर से चलाया न जाए और लैब के सभी संसाधन हटा न दिए जाएँ।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [MITRE ATT&CK — मल्टी-हॉप प्रॉक्सी (T1090.003)](https://attack.mitre.org/techniques/T1090/003/)
- [2] [MITRE ATT&CK — डोमेन फ्रंटिंग (T1090.004)](https://attack.mitre.org/techniques/T1090/004/)
- [3] [MITRE ATT&CK — फ़ास्ट फ़्लक्स DNS (T1568.001)](https://attack.mitre.org/techniques/T1568/001/)
- [4] [Volexity — द नियरेस्ट नेबर अटैक](https://www.volexity.com/blog/2024/11/22/the-nearest-neighbor-attack-how-a-russian-apt-weaponized-nearby-wi-fi-networks-for-covert-access/)
- [5] [MITRE ATT&CK — डेड ड्रॉप रिज़ॉल्वर (T1102.001)](https://attack.mitre.org/techniques/T1102/001/)
- [6] [MITRE ATT&CK — ट्रैफ़िक सिग्नलिंग (T1205)](https://attack.mitre.org/techniques/T1205/)
{{#include ../banners/hacktricks-training.md}}
