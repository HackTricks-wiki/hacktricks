# <span class="translation-source-anchor" id="traffic-capture-firewall-and-egress-triage"></span>Ukamataji wa Trafiki, Firewall na Uchunguzi wa Awali wa Trafiki Inayotoka

{{#include ../../banners/hacktricks-training.md}}

Baada ya kupata [wasikilizaji wa ndani na soketi za Unix](local-network-and-socket-triage.md), kagua ni violesura vipi vinavyobeba trafiki yao na ni sheria zipi za firewall au proksi zinazoathiri ufikikaji. Huduma inayopatikana kupitia loopback pekee inaweza kubeba vichwa vya HTTP nyeti hata kama haiwezi kufikiwa kutoka kwa seva pangishi nyingine.

## <span class="translation-source-anchor" id="check-capture-permissions-and-choose-an-interface"></span>Angalia ruhusa za kunasa trafiki na uchague kiolesura

```bash
ip -br addr
ip route
getcap "$(command -v dumpcap)" 2>/dev/null
tcpdump -D 2>/dev/null
```

`dumpcap` inaweza kuwa na uwezo wa kunasa paketi hata kama mtumiaji wa sasa hana ufikiaji wa sudo. Kagua uwezo halisi wa kitekelezi na ruhusa za kikundi. Nasa trafiki kutoka kiolesura, kwa muda na kwa kichujio vinavyotosha tu; kunasa kunaweza kujumuisha vitambulisho vya kuingia au data binafsi.

```bash
sudo tcpdump -i lo -s 0 -w /tmp/loopback.pcap 'tcp port 8080'
tshark -r /tmp/loopback.pcap -Y 'http.request' -T fields -e ip.src -e http.host -e http.request.uri
tcpflow -r /tmp/loopback.pcap 2>/dev/null
```

`tcpflow` huunda upya mitiririko ya TCP ya maandishi wazi; `tshark` inaweza kuchuja na kutoa sehemu kutoka kwenye kunasa. Kwa trafiki ya TLS, usimbuaji fiche kuondolewa huhitaji funguo za kifaa cha mwisho au mteja anayetumika aliyesanidiwa kwa `SSLKEYLOGFILE` kabla ya muunganisho. [Ukurasa wa uchunguzi wa awali wa mtandao wa ndani](local-network-and-socket-triage.md#tls-key-logging) unaonyesha utaratibu huo. Usichukulie kunasa kwa njia fiche kuwa maandishi wazi yanayosomeka.

Vibaki vya tukio vilivyohifadhiwa vinaweza kubadili tathmini hiyo. [Faili msingi ya Linux ni taswira ya kumbukumbu ya mchakato](https://man7.org/linux/man-pages/man5/core.5.html), ambayo inaweza kuhifadhi ufunguo wa kipindi; ikiwa faili ya kumbukumbu inayosomeka na kunasa paketi vilitoka kwa mchakato na kipindi kilekile, mchambuzi anaweza kuweza kuondoa usimbuaji fiche wa trafiki hiyo. Kwanza orodhesha njia za vibaki na ruhusa zake, kisha thibitisha kando utambulisho wa mchakato, muda wa kunasa, itifaki na umbizo la ufunguo. Trafiki iliyofichuliwa usimbuaji fiche au kumbukumbu iliyorejeshwa ni kidokezo cha uwezekano wa kufichuliwa, si uthibitisho wa ufikiaji wa akaunti nyingine: sehemu yoyote ya nyenzo za ufunguo wa SSH bado inahitaji kuunganishwa upya, kulinganishwa na ufunguo wa umma unaolingana, na kukubaliwa na sera ya SSH ya akaunti hiyo. Epuka kutoa maudhui ya faili za kumbukumbu au mizigo ya kunasa katika matokeo ya uorodheshaji mpana.

## <span class="translation-source-anchor" id="identify-firewall-layers"></span>Tambua tabaka za firewall

```bash
sudo nft list ruleset 2>/dev/null
sudo iptables-save 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null
```

`nftables` na `iptables` zinaweza kuonekana kupitia vifungashio vya usambazaji kama vile UFW au firewalld. Soma sheria zinazotumika na usanidi endelevu wa kifungashio; sheria inayoonekana katika uwakilishaji mmoja inaweza kuwa ilitengenezwa na zana nyingine. Kagua kiolesura, mwelekeo, chanzo, lengwa, itifaki, lango na hali ya muunganisho kabla ya kuhusisha huduma iliyozuiwa na sheria fulani. Tazama [ukaguzi wa sheria za nftables](local-network-and-socket-triage.md#nftables-review-and-authorized-rule-changes) kwa mfano mahususi.

Kwa marejeo ya sheria, tazama [minyororo ya iptables, uchujaji na uhifadhi wa usanidi](iptables-and-suricata.md#iptables). Kwa usakinishaji wa IDS/IPS, usanidi wa ndani ya mtiririko na sahihi, tazama [usanidi na sheria za Suricata](iptables-and-suricata.md#suricata).

## <span class="translation-source-anchor" id="test-egress-and-proxy-behavior"></span>Jaribu trafiki inayotoka na tabia ya proksi

```bash
ip route get 1.1.1.1
getent hosts example.com
curl -I --connect-timeout 3 https://example.com/
printenv http_proxy https_proxy all_proxy no_proxy 2>/dev/null
```

Tenganisha hitilafu ya DNS na hitilafu za TCP, TLS au proksi. Jaribu lengwa na itifaki mahususi zinazohusika na tathmini; kufikika kwa ICMP hakumaanishi kuwa TCP au UDP zimeruhusiwa. Ikiwa proksi imesanidiwa, linganisha ombi lililokusudiwa kupitia proksi na ombi lilelile kwa lengwa hilo chini ya sheria zinazotumika za `no_proxy`. Usambazaji wa lango la ndani pia unaweza kufanya huduma ya loopback ipatikane mahali pengine, kwa hiyo kagua wasikilizaji wanaotumika na vichuguu vya SSH pale mwonekano wa firewall na ufichuaji ulioonekana vinapokinzana.
{{#include ../../banners/hacktricks-training.md}}
