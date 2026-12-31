# <span class="translation-source-anchor" id="local-network-and-socket-triage"></span>Uchunguzi wa Mtandao wa Ndani na Soketi

{{#include ../../banners/hacktricks-training.md}}

Baada ya kupata shell kwenye seva pangishi ya Linux, shabaha muhimu zaidi za mtandao mara nyingi huwa hazionekani kutoka nje. Huduma zinazofikiwa kupitia loopback pekee, mitandao ya veth, soketi za Unix, wasikilizaji wa muda, kunasa pakiti na sheria za ngome za ndani zinaweza kufichua hati tambulishi au maeneo ya mashambulizi yanayopatikana ndani pekee.

Ukurasa huu unalenga mbinu za vitendo za baada ya unyonyaji ndani ya mfumo, wala si upimaji wa jumla wa kupenya kwa mtandao wa mbali. Tazama [Taarifa za Mtandao](./) kwa taratibu zinazohusiana.

## <span class="translation-source-anchor" id="loopback-and-local-service-enumeration"></span>Uhesabuji wa Loopback na Huduma za Ndani

Anza kwa kutambua huduma zinazosikiliza, anwani zinazoifungia na mchakato unaoimiliki, pale ruhusa zinaporuhusu.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
ss -lntup
ss -lnx
ip addr
ip route
```

Miundo muhimu:

- `127.0.0.1:<port>` au `[::1]:<port>`: kwa chaguomsingi, hufikiwa tu kutoka kwa seva pangishi.<sup>[[3]](#references)[[4]](#references)</sup>
- `0.0.0.0:<port>`: hufikiwa kupitia violesura vyote vya IPv4 isipokuwa ikizuiwa.<sup>[[3]](#references)</sup>
- `10.0.0.0/8`, `172.16.0.0/12`, au `192.168.0.0/16` kwenye `veth*`, `docker*`, `br-*`, `cni*`: huenda ni mitandao ya kontena au maabara ya ndani.<sup>[[23]](#references)[[24]](#references)</sup>
- Soketi za Unix zilizo chini ya `/run`, `/var/run`, `/tmp` au saraka za programu: maeneo ya mawasiliano ya ndani kati ya michakato (IPC).<sup>[[5]](#references)</sup>

Kwa suala la kihistoria la [uchanganuzi wa soketi ya snapd, CVE-2019-7304](https://ubuntu.com/security/vulnerabilities/snap-socket-parsing), kagua daemon inayoendesha, soketi yake ya API ya ndani na toleo la kifurushi au snap kilichosakinishwa, kisha linganisha na marekebisho ya usambazaji huo. Hitilafu ilikuwa katika uthibitishaji wa snapd wa anwani ya soketi ya rika, si katika `snap-confine`; faili ya `snap-confine` yenye set-user-ID au mfuatano wa toleo la upstream pekee haviwezi kuthibitisha kuwa mfumo uko hatarini. Ubuntu ilitoa marekebisho kupitia matoleo ya vifurushi mahususi kwa kila toleo la mfumo, na snapd huenda ilisasishwa kutoka snap bila kutegemea kifurushi cha usambazaji. Thibitisha toleo halisi linaloendesha na ufikikaji wa soketi ya ndani kabla ya kutathmini mpaka wa API yenye ruhusa za juu. Uhesabuji tulivu haupaswi kutuma ombi la soketi lililotengenezwa mahsusi wala kusakinisha snap.

Msikilizaji wa loopback ulioanzishwa kupitia [`socat` yenye `EXEC`](https://man7.org/linux/man-pages/man1/socat.1.html) unaweza kuelekeza ingizo la mteja wa ndani kwa programu tofauti. Linganisha amri ya msikilizaji, njia ya faili inayotekelezeka, utambulisho halisi wa mchakato mtoto, ufikikaji wa ndani na uthibitishaji kabla ya kuchukulia huduma maalum inayomilikiwa na root kuwa kiashiria cha uwezekano wa kupandisha ruhusa. Dosari ya usalama wa kumbukumbu au njia isiyo salama kutoka kwa ingizo hadi amri inahitaji ushahidi kutoka kwa faili inayotekelezeka na toleo mahususi; nambari ya mlango, mchakato wa `socat` au umiliki wa root pekee havithibitishi dosari hiyo. Uhesabuji tulivu unapaswa kuishia kwenye metadata ya michakato, soketi na faili, badala ya kutuma ingizo kwa huduma.

Salt master ya ndani inaweza kusikiliza kwenye TCP 4505 na 4506, ikiwemo kupitia loopback au mlango wa seva pangishi uliochapishwa na kontena. [Maelezo ya toleo la 3000.2 la Salt](https://docs.saltproject.io/en/latest/topics/releases/3000.2.html) yanaeleza dosari ya ufikiaji wa mbinu bila uthibitishaji, CVE-2020-11651, iliyorekebishwa kwenye matoleo ya upstream 2019.2.4 na 3000.2. Linganisha msikilizaji na mchakato halisi wa `salt-master`, kiolesura kinachofikika, kifurushi kilichosakinishwa na viraka vya muuzaji, pamoja na utambulisho wake halisi ndani ya kontena au kwenye seva pangishi, kabla ya kuuchukulia kama kiashiria cha uwezekano wa kupandisha ruhusa; mlango au toleo la upstream pekee si uthibitisho. Ikiwa master inaendeshwa ndani ya kontena, athari kwa root ya seva pangishi ni mpaka tofauti: thibitisha kuwa soketi ya API ya runtime ya seva pangishi inayoweza kutumika imewekwa ndani na inafikika kutoka kwenye kontena hilo. Uhesabuji tulivu haupaswi kuuliza seva ya maombi ya Salt wala kuunda kontena ili kubaini kama mfumo uko hatarini. Tazama [nyaraka za port za Salt](https://docs.saltproject.io/salt/install-guide/en/latest/topics/before-you-start/check-network-ports.html) na [uchunguzi wa awali wa API wakati wa utekelezaji](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md).

Ramani za port za ndani kwa kutumia uchunguzi mwepesi.<sup>[[6]](#references)[[7]](#references)</sup>

```bash
for p in 80 443 8000 8080 8081 9000 5000; do
  timeout 1 bash -c "echo >/dev/tcp/127.0.0.1/$p" 2>/dev/null && echo "open: $p"
done
```

Tumia `nmap` ndani ya mfumo inapopatikana.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn -p- 127.0.0.1
nmap -sT -Pn --open 127.0.0.1
```

## <span class="translation-source-anchor" id="socket-activated-services-and-inherited-network-access"></span>Huduma zinazoanzishwa na soketi na ufikiaji wa mtandao uliorithiwa

Kisikiaji kinachomilikiwa na systemd kinaweza kuanzisha huduma ambayo haifanyi kazi kwa sasa muunganisho wa kwanza unapoingia. Usiondoe endpoint kwa sababu tu daemon yake haipo kwenye `ps`.<sup>[[29]](#references)</sup>

Unganisha anwani za soketi na vitengo vinavyoanzishwa nazo. `--all` hujumuisha vitengo vya soketi visivyotumika, kwa hiyo linganisha orodha hiyo na `ActiveState` na visikilizaji vinavyotumika. Amri ya kidhibiti cha mtumiaji inahusu kidhibiti cha mtumiaji wa sasa pekee, si soketi za kila mtumiaji.<sup>[[30]](#references)[[1]](#references)</sup>

```bash
ss -lntup
ss -lnxp
systemctl list-sockets --all --no-pager
systemctl --user list-sockets --all --no-pager
systemctl show app.socket -p ActiveState -p Listen -p Accept -p Triggers
systemctl cat app.socket
```

Badilisha `app.socket` kwa kitengo kilichogunduliwa na ufuatilie lengo lake la `ACTIVATES`/`Triggers`. Kwa `Accept=yes`, kagua kiolezo kinacholingana cha `app@.service` na tukio lolote linalotumika badala ya kudhani kuwa ni `app.service`.<sup>[[29]](#references)</sup> Soma faili zote mbili za vitengo na faili za drop-in kwa kutumia `cat`, kisha linganisha sifa zilizopakiwa na `show`: faili zilizohaririwa bila kupakia upya kidhibiti zinaweza kutofautiana na usanidi uliopakiwa.<sup>[[30]](#references)</sup>

```bash
systemctl cat app.service
systemctl show app.service -p User -p Group -p ExecStart -p MainPID
systemctl show app.service -p PrivateNetwork -p NetworkNamespacePath -p RestrictAddressFamilies
systemctl show app.service app.socket -p Id -p IPAddressAllow -p IPAddressDeny -p Slice
```

Tafuta vidhibiti vilivyowekwa kwenye mpaka usiofaa:

- **`PrivateNetwork=yes` kwenye huduma:** kwa kawaida soketi za uanzishaji hutoka kwenye nafasi ya majina ya mtandao ya seva pangishi na hubaki kutumika kwa huduma iliyotengwa. Jaribu kutoka kwenye nafasi ya majina ya soketi, si loopback ya faragha ya huduma; angalia ikiwa kitengo cha soketi chenyewe kinachagua nafasi nyingine ya majina.<sup>[[29]](#references)[[31]](#references)</sup>
- **`RestrictAddressFamilies=AF_UNIX` kwenye huduma:** hii haizuii soketi ya TCP iliyorithiwa. Huzuia uundaji wa soketi badala ya matumizi ya maelezo ya soketi za uanzishaji.<sup>[[31]](#references)[[34]](#references)</sup>
- **`IPAddressDeny=any` kwenye huduma pekee:** orodha yake ya ufikiaji wa IP haichuji maelezo yanayopokelewa kupitia uanzishaji wa soketi. Kagua orodha za kuruhusu/kukataa za kitengo cha soketi chenyewe na vipande vyake vya mzazi kabla ya kuhitimisha kuwa endpoint imezuiwa. Vichujio hivi vya IP havihusu soketi za Unix.<sup>[[32]](#references)</sup>

Baada ya kutambua kisikilizaji cha HTTP, jaribu ufikikaji wake kama akaunti ya foothold bila kubadilisha vitengo au sheria za ngome. Ombi hilo linaweza kuanzisha huduma.<sup>[[29]](#references)</sup> Zima matumizi ya proksi kwa jaribio hili la moja kwa moja na weka kikomo cha muda wake.<sup>[[14]](#references)</sup>

```bash
curl --noproxy '*' --max-time 3 -i http://127.0.0.1:8080/
```

Jibu linathibitisha ufikikaji, si ruhusa ya kutekeleza shughuli za API zenye mamlaka ya juu. Endelea na [mwingiliano wa soketi ya Unix](#unix-socket-interaction-and-command-injection) au [uingizaji wa amri kupitia soketi](socket-command-injection.md) kulingana na hali. [Vitengo vya huduma/soketi vinavyoweza kuandikwa](../interesting-files-permissions/write-to-root.md#service--socket-files) ni njia tofauti ya kupata mamlaka ya juu.

Ubuntu 24.04 LTS ni mfano wa vitendo wa usanidi wa kisikilizaji unaozalishwa: jenereta yake ya soketi ya SSH hupata mipangilio ya port/anwani kutoka kwenye usanidi wa daemon ya SSH. Kagua faili za drop-in za soketi na visikilizaji vilivyopakiwa badala ya kutegemea faili ya usanidi ya daemon pekee.<sup>[[33]](#references)</sup>

## <span class="translation-source-anchor" id="hidden-veth-and-container-subnets"></span>Veth Zilizofichwa na Mitandao Midogo ya Kontena

Mazingira ya kontena au maabara mara nyingi huonyesha huduma kwenye mtandao mdogo wa bridge au veth pekee. Orodhesha violesura na njia za mtandao kabla ya kudhani huduma haifikiki.<sup>[[2]](#references)</sup>

```bash
ip -br addr
ip route
ip neigh
```

Tafuta mitandao midogo ya ndani inayowezekana.<sup>[[2]](#references)</sup>

```bash
ip -o -4 addr show | awk '{print $2, $4}'
```

Chunguza mtandao mdogo uliogunduliwa kwa uangalifu.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn --open 172.17.0.0/24
nmap -sT -Pn -p 80,443,8000,8080,9000 172.17.0.0/24
```

Mbinu hii inafaa wakati paneli ya wavuti, endpoint ya utatuzi, au huduma saidizi imefichwa kwa uchanganuzi wa nje lakini inafikika kutoka kwa seva pangishi iliyoathiriwa au mtandao wa kontena.

## <span class="translation-source-anchor" id="notebook-service-tokens-across-user-boundaries"></span>Tokeni za huduma ya Notebook katika mipaka ya watumiaji

Huduma ya Notebook inayosikiliza kwenye loopback inaweza kuthibitisha utambulisho kwa tokeni ya kuanzisha inayoandikwa kwenye matokeo ya mchakato wake. Matokeo hayo yakielekezwa kwenye logi inayoweza kusomwa na akaunti nyingine ya ndani, tokeni inaweza kuvuka mpaka wa mtumiaji na kuruhusu utekelezaji wa msimbo katika akaunti ya seva ya Notebook. Linganisha mmiliki wa mchakato unaosikiliza, mahali logi inakopelekwa na ruhusa zake, usanidi wa sasa wa tokeni na vidhibiti vya ufikiaji wa Notebook kabla ya kuchukulia njia ya logi kama kidokezo cha kupata mamlaka ya juu. Orodhesha metadata ya logi wakati wa uchunguzi usioingilia; usichapishe tokeni wala kuunganisha kwenye huduma kwa lengo la kuainisha tu mashine.

Huduma ya Jupyter Lab inaweza pia kufichua tokeni yake kwenye `ExecStart` ya systemd inayosomeka au kwenye mstari wa amri wa mchakato unaoendelea (`ps auxww`), badala ya kuionyesha kwenye logi za kuanzisha pekee. Katika mfano ulioripotiwa, `User=analyst` na `--ServerApp.token` vilibainisha kitambulisho na akaunti iliyo nyuma ya huduma inayosikiliza kwenye `127.0.0.1:8888`. Kwa ufikiaji wa mashine, tokeni na `ssh -L 8888:127.0.0.1:8888 user@host` ziliruhusu ufikiaji wa Terminal ya Jupyter Lab kama mtumiaji wa huduma hiyo. Kagua pamoja mtumiaji halisi wa kitengo, hoja za mchakato, huduma inayosikiliza na uhalali wa tokeni; kufungamana na loopback pekee si mpaka wa uidhinishaji.<sup>[[28]](#references)</sup>

## <span class="translation-source-anchor" id="local-pivot-with-socat-or-ssh"></span>Uelekezaji wa Ndani kwa socat au SSH

Ikiwa huduma imefungamanishwa na loopback, ifikie kupitia njia inayoruhusiwa badala ya kubadilisha huduma yenyewe.

Elekeza huduma ya HTTP ya ndani pekee kwa kutumia SSH.<sup>[[11]](#references)</sup>

```bash
ssh -L 8080:127.0.0.1:8080 user@target
```

Unganisha lango la ndani kwa kutumia `socat` ikiwa tayari una ufikiaji wa shell.<sup>[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18080,fork,reuseaddr TCP:127.0.0.1:8080
```

Elekeza soketi ya Unix kwenda TCP kwa majaribio ya ndani.<sup>[[5]](#references)[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18081,fork,reuseaddr UNIX-CONNECT:/run/app/app.sock
```

Hili halitumii udhaifu wowote lenyewe. Hufanya uso unaopatikana ndani pekee uweze kufikiwa na zana zako ili uweze kuwasiliana nao kama huduma ya kawaida.

## <span class="translation-source-anchor" id="banner-grabbing-and-simple-protocols"></span>Kupata Mabango na Itifaki Rahisi

Si kila huduma ni HTTP. Huduma nyingi za ndani hufichua taarifa za kutosha kupitia bango au itifaki ya mstari mmoja.

Ukaguzi wa msingi.<sup>[[13]](#references)</sup>

```bash
nc -nv 127.0.0.1 9000
printf 'help\n' | nc -nv 127.0.0.1 9000
printf 'version\n' | nc -nv 127.0.0.1 9000
```

Ukaguzi wa HTTP bila kivinjari.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' | nc -nv 127.0.0.1 8080
curl -i http://127.0.0.1:8080/
```

Kwa TLS.<sup>[[14]](#references)[[15]](#references)</sup>

```bash
openssl s_client -connect 127.0.0.1:8443 -servername localhost
curl -k -i https://127.0.0.1:8443/
```

Lengo ni kutambua itifaki, utaratibu wa uthibitishaji, toleo na iwapo huduma inaamini wateja wa ndani.

Kwa huduma inayosikiliza ya aiohttp, kagua usanidi wa njia tuli pamoja na toleo lake. CVE-2024-23334 huathiri aiohttp kabla ya toleo la 3.9.2 wakati njia tuli inawezesha `follow_symlinks=True`: maombi kwa njia hiyo yanaweza kusoma faili zilizo nje ya mzizi tuli. Ikiwa huduma inaendeshwa kama root, inaweza kufichua faili ambazo root anaweza kusoma, mradi tu njia hiyo inaweza kufikiwa. Bango la toleo au kufunga kwenye loopback pekee hakuthibitishi usanidi ulio hatarini wala ufikiaji wa faili.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="capturing-loopback-traffic"></span>Kunasa Trafiki ya Loopback

Trafiki ya ndani inaweza kufichua vichwa, tokeni za bearer, vitambulisho vya Basic Auth, au siri mahususi za programu.<sup>[[17]](#references)[[25]](#references)</sup> Nasa trafiki katika mazingira yaliyoidhinishwa pekee.

Nasa trafiki ya HTTP ya loopback.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -A -s0 'tcp port 80 or tcp port 8080'
```

Nasa trafiki ya huduma mahususi ya ndani.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/loopback.pcap 'tcp port 8080'
```

Fumbua Basic Auth kutoka kwenye kichwa kilichonaswa au kurekodiwa.<sup>[[17]](#references)[[18]](#references)</sup>

```bash
printf '%s' 'dXNlcjpwYXNz' | base64 -d
```

Mifuatano muhimu ya kutafuta kwenye kunasa maandishi:

```bash
grep -Ei 'Authorization:|Cookie:|Bearer|Basic|token|api[_-]?key|password' /tmp/capture.txt
```

## <span class="translation-source-anchor" id="tls-key-logging"></span>Kurekodi Vifunguo vya TLS

Ikiwa unaweza kudhibiti mazingira ya mchakato wa mteja katika maabara, `SSLKEYLOGFILE` inaweza kuwezesha kufumbua vipindi vya TLS katika Wireshark au zana zinazooana.<sup>[[19]](#references)[[20]](#references)</sup> Hii ni muhimu kwa kuelewa trafiki ya ndani ya HTTPS bila kushambulia TLS yenyewe.

Endesha mteja huku ukirekodi vifunguo.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
export SSLKEYLOGFILE=/tmp/sslkeys.log
curl -k https://127.0.0.1:8443/
ls -l /tmp/sslkeys.log
```

Nasa trafiki kwa wakati huohuo.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/tls.pcap 'tcp port 8443'
```

Kisha pakia `/tmp/tls.pcap` na `/tmp/sslkeys.log` katika Wireshark. Hii hufanya kazi tu wakati maktaba ya mteja inaunga mkono kurekodi vifunguo kwa mtindo wa NSS na unaweza kuweka mazingira kabla ya muunganisho kuanzishwa.<sup>[[20]](#references)[[21]](#references)</sup>

## <span class="translation-source-anchor" id="unix-socket-interaction-and-command-injection"></span>Mwingiliano na Soketi za Unix na Uingizaji wa Amri

Soketi za Unix ni ncha za IPC za ndani.<sup>[[5]](#references)</sup> Zinaweza kufichua API za HTTP, itifaki maalum, au vidhibiti amri visivyo salama.<sup>[[12]](#references)[[14]](#references)</sup>

Soketi inayomilikiwa na root yenye ruhusa ya kuandikia ya kikundi ni mpaka wa uidhinishaji, si udhaifu yenyewe. Linganisha kikundi na hali yake na akaunti ya sasa, tambua mchakato unaosikiliza, na uhakiki kile ambacho mchakato huo hukubali kutoka kwa wateja kabla ya kubainisha kiwango cha hatari. Hasa, huduma yenye mapendeleo inayotekeleza PHP iliyowasilishwa inaweza kuvuka mpaka wa pili ikiwa pia inaamini njia ya `php.ini` iliyochaguliwa na mpigaji au inamruhusu mpigaji kubadilisha `disable_functions` au `open_basedir`; kagua usanidi unaotumika na njia ya uthibitishaji wa huduma. [Mwongozo wa usanidi wa PHP](../../network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/README.md) unaeleza maagizo hayo. Metadata ya soketi pekee haithibitishi utekelezaji wa msimbo.

Tafuta soketi.<sup>[[1]](#references)[[5]](#references)</sup>

```bash
ss -lnx
find /run /var/run /tmp -type s -ls 2>/dev/null
```

Wasiliana kupitia HTTP kwa kutumia soketi ya Unix.<sup>[[14]](#references)</sup>

```bash
curl --unix-socket /run/app/app.sock http://localhost/
curl --unix-socket /run/app/app.sock -i http://localhost/admin
```

Wasiliana na soketi ghafi.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
printf 'status\n' | socat - UNIX-CONNECT:/run/app/app.sock
printf 'help\n' | nc -U /run/app/app.sock
```

Ikiwa ingizo la soketi linalodhibitiwa na mtumiaji linapitishwa kwa shell au programu saidizi yenye mapendeleo, linaweza kusababisha uingizaji wa amri.<sup>[[26]](#references)</sup> Kwa mfano mahususi, angalia [Uingizaji wa Amri kupitia Soketi](socket-command-injection.md).

## <span class="translation-source-anchor" id="nftables-review-and-authorized-rule-changes"></span>Ukaguzi wa nftables na Mabadiliko ya Kanuni Zilizoidhinishwa

Sheria za ndani za ngome zinaweza kueleza kwa nini huduma inaonekana ndani lakini imezuiwa kutoka mbali, au kwa nini porti ya juu haifikiki kupitia kiolesura kimoja.<sup>[[22]](#references)</sup>

Kagua sheria.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset
sudo nft list tables
sudo nft list chains
```

Tafuta sheria za kudondosha trafiki zinazoathiri porti lengwa.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset | grep -Ei 'drop|reject|dport|tcp|udp'
```

Katika maabara iliyoidhinishwa, ondoa sheria mahususi ya kuzuia kwa kutumia kishikio chake.<sup>[[22]](#references)</sup>

```bash
sudo nft -a list chain inet filter input
sudo nft delete rule inet filter input handle <handle>
```

Pendelea kufuta kishikio husika badala ya kufuta majedwali yote. Mbinu ni kutambua kichujio hususa kinachosababisha tabia hiyo na kubadilisha sheria hiyo pekee.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="quick-workflow"></span>Mtiririko wa Kazi wa Haraka

```bash
ss -lntup
ss -lnx
ip -br addr
ip route
nmap -sT -Pn --open 127.0.0.1
find /run /var/run /tmp -type s -ls 2>/dev/null
sudo nft list ruleset 2>/dev/null | head -n 80
```

Tanguliza huduma zinazopatikana ndani pekee, zinazoendeshwa na mtumiaji mwenye ruhusa za juu zaidi, zinazofichua utendaji wa usimamizi/utatuzi, au zinazoamini wateja wa loopback/mtandao wa kontena.



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [ss(8) — ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man8/ss.8.html)
- [2] [ip(8) — ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man8/ip.8.html)
- [3] [ip(7) — ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man7/ip.7.html)
- [4] [RFC 4291: Usanifu wa Uwekaji Anwani wa IP Toleo la 6](https://www.rfc-editor.org/info/rfc4291/)
- [5] [unix(7) — ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man7/unix.7.html)
- [6] [Uelekezaji Upya (Mwongozo wa Marejeo wa Bash)](https://www.gnu.org/s/bash/manual/html_node/Redirections.html)
- [7] [utumiaji wa timeout (GNU Coreutils)](https://www.gnu.org/s/coreutils/timeout)
- [8] [Mbinu za Kuchanganua Porti (Mwongozo wa Marejeo wa Nmap)](https://nmap.org/book/man-port-scanning-techniques.html)
- [9] [Ugunduzi wa Wenyeji (Mwongozo wa Marejeo wa Nmap)](https://nmap.org/book/man-host-discovery.html)
- [10] [Uainishaji wa Porti na Mpangilio wa Uchanganuzaji (Mwongozo wa Marejeo wa Nmap)](https://nmap.org/book/man-port-specification.html)
- [11] [ssh(1) — ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man1/ssh.1.html)
- [12] [socat(1) — ukurasa wa mwongozo wa Linux](https://www.man7.org/linux/man-pages/man1/socat.1.html)
- [13] [nc(1) — ukurasa wa mwongozo wa OpenBSD](https://man.openbsd.org/nc.1)
- [14] [curl command line tool manual](https://curl.se/docs/manpage.html?category=23)
- [15] [openssl-s_client — Hati za OpenSSL](https://docs.openssl.org/3.0/man1/openssl-s_client/)
- [16] [tcpdump(8) — ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man8/tcpdump.8.html)
- [17] [RFC 7617: Mpango wa Uthibitishaji wa HTTP wa 'Basic'](https://www.rfc-editor.org/rfc/rfc7617.html)
- [18] [utumiaji wa base64 (GNU Coreutils)](https://www.gnu.org/software/coreutils/manual/html_node/base64-invocation.html)
- [19] [openssl-env — Nyaraka za OpenSSL](https://docs.openssl.org/master/man7/openssl-env/)
- [20] [TLS — Wiki ya Wireshark](https://wiki.wireshark.org/tls)
- [21] [Mwongozo wa Mtumiaji wa Wireshark](https://www.wireshark.org/docs/wsug_html/)
- [22] [Mwongozo wa nftables](https://netfilter.org/projects/nftables/manpage.html)
- [23] [Ugawaji wa Anwani kwa Mitandao ya Kibinafsi (RFC 1918)](https://www.rfc-editor.org/rfc/rfc1918.html)
- [24] [ip-link(8) — ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man8/ip-link.8.html)
- [25] [Muundo wa Uidhinishaji wa OAuth 2.0: Matumizi ya Tokeni ya Mmiliki (RFC 6750)](https://www.rfc-editor.org/rfc/rfc6750.html)
- [26] [CWE-78: Kutoweka Salama kwa Vipengele Maalum Vinavyotumiwa katika Amri ya Mfumo wa Uendeshaji](https://cwe.mitre.org/data/definitions/78.html)
- [27] [Ilani ya mtunzaji wa aiohttp: upenyaji wa njia tuli kwa kutumia follow_symlinks](https://github.com/aio-libs/aiohttp/security/advisories/GHSA-5h86-8mv2-jq9f)
- [28] [HTB: DevHub — tokeni ya Jupyter imefichuliwa kupitia systemd na hoja za mchakato](https://0xdf.gitlab.io/2026/10/10/htb-devhub.html)
- [29] [systemd.socket — usanidi wa kitengo cha soketi](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
- [30] [systemctl — Kagua vitengo, soketi na sifa zilizopakiwa](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)
- [31] [systemd.exec — Nafasi za majina za mtandao na vizuizi vya familia za anwani](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [32] [systemd.resource-control — Orodha za ufikiaji wa IP za soketi na huduma](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
- [33] [Ubuntu: SSHd sasa hutumia uanzishaji unaotegemea soketi](https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189)
- [34] [Ukaguzi wa Linux: mpangilio wa RestrictAddressFamilies](https://linux-audit.com/systemd/settings/units/restrictaddressfamilies/)
{{#include ../../banners/hacktricks-training.md}}
