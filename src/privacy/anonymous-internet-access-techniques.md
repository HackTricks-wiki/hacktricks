# <span class="translation-source-anchor" id="katalogi-ya-mbinu-za-ufikiaji-wa-intaneti-bila-kutambulika"></span><span class="translation-source-anchor" id="anonymous-internet-access-technique-catalog"></span>Katalogi ya Mbinu za Ufikiaji wa Intaneti Bila Kujulikana

{{#include ../banners/hacktricks-training.md}}

Hii ndiyo orodha rasmi ya njia za ufikiaji. Inajumuisha **familia** za itifaki na utendakazi, wala si kila jina la muuzaji. Hakuna njia ya Intaneti inayohakikisha kutokujulikana: ushahidi wa akaunti, kivinjari, kifaa cha mwisho, muda, malipo, safu ya udhibiti wa wingu na ushahidi wa kimwili unaweza kufichua njia hata ikiwa inaonekana kamilifu.

Kila ingizo linatumia sehemu zilezile. “Utaratibu” unamaanisha uwekaji unaokubalika kisheria au uigaji katika maabara unayomiliki. Pale ambapo mbinu halisi inategemea kuhujumu kipanga njia, kuiba ufikiaji au kutumia vibaya mpatanishi asiyekubali, uigaji hutumia mifumo inayomilikiwa na zoezi hilo.

## <span class="translation-source-anchor" id="coverage-matrix"></span>Jedwali la ufunikaji

| Familia | Anakopelekewa huona | Sifa yenye nguvu zaidi | Kasi | Matibabu |
|---|---|---|---|---|
| NAT/CGNAT ya pamoja | anwani ya umma ya pamoja | utata kati ya wateja | ya juu | inaweza kutekelezwa |
| VPN, VPS, proksi ya SOCKS/HTTP/SSH | anwani ya relay | utenganishaji wa haraka wa anwani ya chanzo | ya juu | inaweza kutekelezwa |
| Relay za njia nyingi/zilizogawanywa, MASQUE | proksi ya mwisho | mgawanyo wa maarifa au handaki la IP kamili | ya juu/wastani | inaweza kutekelezwa kwa kutumia relay zinazoaminika |
| Tor, bridge, huduma ya onion | utambulisho wa exit au onion | njia ya wahusika wengi na kivinjari cha pamoja | wastani | inaweza kutekelezwa |
| I2P, GNUnet, mixnet | peer/gateway ya overlay | overlay au ukinzani dhidi ya uchanganuzi wa muda | ya chini/inayobadilika | mahususi kwa programu |
| OHTTP/ODoH, Private Relay | gateway/egress | mgawanyo wa chanzo/ombi | ya juu | programu zinazoiunga mkono pekee |
| Wi-Fi ya umma, kipanga njia cha usafiri | anwani ya eneo/handaki | mabadiliko ya eneo/njia ya ufikiaji | ya juu | ruhusa inahitajika |
| Simu ya mkononi/eSIM, setilaiti | anwani ya mtoa huduma/mtoa huduma wa mtandao | uplink huru ya kimwili | ya juu/inayobadilika | mtoa huduma/usajili huonekana |
| Kivinjari cha mbali/hosti ya kurukia | nafasi ya kazi ya mbali | utenganishaji wa kifaa cha mwisho na egress | ya juu | inaweza kutekelezwa |
| Proksi ya makazi/simu ya mkononi | anwani ya mtandao wa watumiaji/mtoa huduma | mwonekano wa mtandao wa watumiaji | ya juu | idhini/chanzo cha proksi ni muhimu sana |
| ORB/relay iliyohujumiwa | anwani ya mwathiriwa mwingine | kuficha chanzo na kutumia sifa ya mwingine | ya juu | uigaji katika maabara unayomiliki pekee |
| CDN/fronting/redirector | anwani ya CDN/front | hulinda miundombinu ya back-end | ya juu | idhini ya mtoa huduma/mmiliki inahitajika |
| Fast flux/DGA/dead drop | nodi/huduma inayobadilika | ukinzani dhidi ya ugunduzi wa miundombinu | inayobadilika | uigaji katika maabara unayomiliki pekee |
| Drop/nearest-neighbor | anwani ya karibu na lengwa la eneo | huvuka mpaka wa kijiografia/mtandao | ya juu | maabara ya tovuti inayomilikiwa pekee |
| Store-and-forward/nje ya mtandao | gateway au mpokeaji wa kimwili | hupunguza uhusishaji wa muda wa mawasiliano ya moja kwa moja | ya chini | mahususi kwa programu |
| Usafirishaji unaoweza kuchomekwa/refraction | ingizo la Tor au proksi ya diversion inayoshirikiana | ufikiaji unaostahimili udhibiti wa mawasiliano | inayobadilika | mteja anayeiunga mkono au maabara ya utafiti |
| Gateway ya IPFS/PIR/mtoa data wa mbali | gateway au huduma ya programu | mgawanyo wa mchapishaji/ulizo/ombi | inayobadilika | programu yenye mipaka pekee |
| Anycast/QUIC/MPTCP | broker thabiti au subflow nyingi | rendezvous na mwendelezo wa kipindi | ya juu | upatikanaji, si kutokujulikana |
| Kifanyakazi cha CI/CD cha uendeshaji kiotomatiki | anwani ya runner mwenyeji | egress inayoweza kutupwa na inayowajibika | ya juu | workflow inayomilikiwa pekee |
| Hop ya kwanza ya ndani isiyo ya IP | gateway ya shirika | huondoa stack ya Intaneti kwenye kihisi | ya chini | uwekaji ulioidhinishwa na mmiliki |

## <span class="translation-source-anchor" id="direct-shared-nat-and-carrier-grade-nat"></span>NAT ya moja kwa moja ya pamoja na NAT ya kiwango cha mtoa huduma

**Utaratibu:** watumiaji kadhaa hushiriki anwani moja ya umma; mtoa huduma wa ufikiaji hupanga anwani na port za upande wa mteja na tuple ya umma.

**Faida:** haraka; hakuna mteja maalumu; IP ya upande wa lengwa pekee inaweza kutambua tu kaya, eneo au kundi la mtoa huduma.

**Hasara:** mtoa huduma anaweza kuhifadhi ulinganifu wa mteja/port/muda; akaunti na alama tambulishi hubaki; watumiaji wengine wanaweza kuharibu sifa ya anwani.

**Utaratibu:** (1) thibitisha kama ufikiaji ulioidhinishwa unatumia NAT/CGNAT; (2) rekodi IP halisi ya umma na port ya chanzo kwenye kifaa cha mwisho unachomiliki; (3) tenga utambulisho wa programu; (4) usichukulie anwani ya pamoja kama udhibiti wa faragha; (5) tumia njia imara zaidi ikiwa ISP haipaswi kujua maeneo unayotembelea.

**Ugunduzi:** maeneo lengwa yahifadhi port ya chanzo na muda sahihi, wala si IP pekee. Watoa huduma hulinganisha kumbukumbu za ugawaji wa NAT; wachunguzi huunganisha ushahidi wa akaunti/kifaa/kivinjari.

## <span class="translation-source-anchor" id="commercial-vpn"></span>VPN ya kibiashara

**Utaratibu:** muunganisho uliosimbwa wa handaki kamili huishia kwenye VPN; maeneo lengwa huona egress yake. Kwa kawaida VPN inaweza kuhusisha chanzo, muda na maeneo lengwa.

**Faida:** ya haraka; rahisi; hulinda dhidi ya ufuatiliaji fiche wa ndani; exit thabiti au za pamoja; nzuri kwa egress inayodhibitiwa ya timu nyekundu.

**Hasara:** uaminifu uliojikita sehemu moja; telemetry ya malipo/kuingia; hitilafu za kill-switch/DNS/IPv6; exit za pamoja mara nyingi huzuiwa kwa sababu ya sifa.

**Utaratibu:** (1) tambua mtoa huduma, mmiliki, mamlaka ya kisheria, muda wa kuhifadhi data na sera ya tathmini; (2) sakinisha mteja rasmi uliotiwa saini; (3) washa handaki kamili, hali ya kuwashwa kila wakati na tabia ya kusitisha ikiwa salama; (4) elekeza DNS na IPv6 kwa makusudi; (5) thibitisha IPv4/IPv6/DNS zinazoonekana kwenye kifaa cha mwisho unachomiliki; (6) simamisha/unganisha tena handaki na uthibitishe kuwa hakuna njia mbadala iliyo wazi.<sup>[[1]](#references)</sup>

**Ugunduzi:** mitandao ya ndani huona mtiririko mrefu uliosimbwa kwenda kwenye miundombinu ya VPN; watoa huduma wana kumbukumbu za uthibitishaji/miunganisho; maeneo lengwa hutumia ASN/sifa pamoja na ulinganifu wa akaunti, TLS/kivinjari na tabia.

## <span class="translation-source-anchor" id="self-hosted-vpn-or-rented-vps-egress"></span>VPN inayojipangia mwenyewe au egress ya VPS iliyokodishwa

**Utaratibu:** mwendeshaji hudhibiti gateway ya WireGuard/OpenVPN au husafirisha trafiki kupitia seva iliyokodishwa.

**Faida:** kasi ya juu inayotabirika; anwani isiyobadilika inayoweza kuwekwa kwenye orodha ya kuruhusiwa; kumbukumbu/firewall maalumu; udhibiti mzuri wa matukio.

**Hasara:** kundi dogo la kutokujulikana; mpangaji wa wingu, malipo, kuingia kwa chanzo, API na historia ya image humhusisha mwendeshaji; seva mpya yenye sifa bainifu ni rahisi kuunganisha na nyingine.

**Utaratibu:** (1) tengeneza mradi wa shirika maalumu kwa kazi husika; (2) weka image inayoungwa mkono na anwani isiyobadilika; (3) zuia usimamizi kwa uthibitishaji wa MFA/ufunguo; (4) sanidi egress ya handaki kamili na DNS; (5) ruhusu maeneo lengwa yaliyoainishwa pekee pale inapowezekana; (6) jaribu uvujaji/tabia ya hitilafu; (7) hifadhi kumbukumbu za ukaguzi za kidhibiti; (8) futa vitambulisho na rasilimali wakati wa kufunga kazi.

**Ugunduzi:** linganisha ASN ya mwenyeji, anwani iliyoonekana kwa mara ya kwanza, alama ya kidole ya cheti/huduma na tabia ya kuchanganua; wamiliki wa wingu hutumia kumbukumbu za control-plane, console, malipo na mtiririko.

## <span class="translation-source-anchor" id="http-connect-socks-and-ssh-forwarding"></span>HTTP CONNECT, SOCKS na usambazaji wa SSH

**Utaratibu:** programu huomba proksi ifungue mtiririko wa TCP; SOCKS inaweza pia kuwasilisha utatuzi wa majina na UDP kutegemea toleo; SSH husambaza mitiririko ndani ya kipindi kimoja kilichosimbwa.

**Faida:** nyepesi; kwa kila programu; ya haraka; muhimu kwa kuunganisha proksi na kufikia mitandao iliyogawanywa.

**Hasara:** programu zinaweza kuipita; DNS inaweza kuvuja; proksi huona maeneo ya karibu; hali ya kivinjari hubaki; proksi zilizo wazi zinaweza kuwa mitego au mifumo iliyohujumiwa.

**Utaratibu:** (1) weka proksi kwenye hosti unayomiliki; (2) hitaji uthibitishaji na uzuie chanzo/lengwa; (3) sanidi wasifu mmoja wa programu unaoweza kutupwa; (4) hakikisha utatuzi wa DNS wa mbali pale unapohitajika; (5) thibitisha kwa kutumia kifaa cha mwisho cha DNS/HTTP unachomiliki; (6) zuia egress ya moja kwa moja kwa mzigo wa kazi; (7) kagua na badilisha vitambulisho vya proksi.

**Ugunduzi:** tambua michakato inayoweza kuunda handaki, mazungumzo ya CONNECT/SOCKS, vipindi virefu vya SSH na maeneo lengwa yasiyolingana na programu; kumbukumbu za proksi huunda upya mitiririko.

## <span class="translation-source-anchor" id="url-rewriting-web-proxy-and-browser-proxy-extension"></span>Proksi ya wavuti inayobadilisha URL na kiendelezi cha proksi cha kivinjari

**Utaratibu:** tovuti huchukua maudhui ya eneo lengwa na kubadilisha viungo/fomu zipitie origin yake, au kiendelezi huelekeza maombi ya kivinjari kwenye proksi. Eneo lengwa huona huduma, huku huduma ikiweza kuona maandishi wazi baada ya kusitisha TLS na kuingiza au kuhifadhi maudhui.

**Faida:** hakuna mteja wa mfumo mzima; haraka kwa kuvinjari rahisi; hufanya kazi mahali ambapo haiwezekani kusakinisha VPN.

**Hasara:** proksi inaweza kusoma vitambulisho/maudhui, kubadilisha vipakuliwa na kutengeneza alama tambulishi za watumiaji; hati/WebSocket/vipakuliwa vinaweza kukwepa; kiendelezi cha kivinjari kina ruhusa pana; kundi dogo la kutokujulikana na vizuizi vya mara kwa mara.

**Utaratibu:** (1) tumia proksi inayoendeshwa na shirika pekee kwa majaribio yaliyoidhinishwa; (2) itenge kwenye kivinjari kinachoweza kutupwa kisicho na akaunti binafsi; (3) kataza kuingiza nywila na kupakua faili nyeti; (4) thibitisha kila rasilimali ndogo kwenye ukurasa unaomiliki inapitia proksi; (5) jaribu tabia ya WebSocket, upakuaji na fomu; (6) ondoa kiendelezi/wasifu baada ya matumizi.

**Ugunduzi:** lengwa huhifadhi kumbukumbu ya proksi; orodha ya proksi/DNS za biashara na viendelezi hutambua huduma; usalama/utoaji taarifa wa maudhui au rasilimali ndogo za canary unazomiliki hufichua njia za moja kwa moja zinazokwepa; kumbukumbu za proksi huunganisha kipindi cha mtumiaji na malengo.

## <span class="translation-source-anchor" id="multi-hop-proxy-or-provider-multi-hop-vpn"></span>Proksi za njia nyingi au VPN ya mtoa huduma yenye njia nyingi

**Utaratibu:** ingizo huona chanzo, huku relay moja au zaidi za kati zikikitenganisha na exit inayoona lengwa.

**Faida:** hakuna relay ya kawaida inayohitaji kujua ncha zote mbili; kushindwa/kukamatwa kwa nodi moja hufichua machache; jiografia inayoweza kubadilika.

**Hasara:** usimamizi/kumbukumbu za pamoja huvunja mgawanyo; muda wa kusubiri; ulinganifu wa muda; njia nyingi zaidi za hitilafu na DNS; akaunti/malipo yaleyale yanaweza kuunganisha kila hop.

**Utaratibu:** (1) fafanua ni mwangalizi gani anayeondolewa na kila hop; (2) tumia relay zinazomilikiwa/kuidhinishwa na zinazosimamiwa kwa kujitegemea pale utenganishaji ni muhimu; (3) tekeleza ufikiaji wa ingizo pekee kutoka kwa mzigo wa kazi; (4) hakikisha kila relay inaweza kufikia hop inayofuata pekee; (5) thibitisha kumbukumbu katika kila safu; (6) simamisha kila hop na uthibitishe tabia ya kusitisha ikiwa salama. Iga kwa kutumia [Maabara 1](authorized-adversary-emulation-labs.md#lab-1-owned-orb-and-redirector-chain).

**Ugunduzi:** linganisha muda/kiasi cha NetFlow iliyo karibu, miamala ya mara kwa mara ya proksi na miundombinu ya kawaida ya vidhibiti; usihitimishe jiografia ya mwendeshaji kutokana na exit.

## <span class="translation-source-anchor" id="split-knowledge-application-relay-and-ohttp"></span>Relay ya programu yenye maarifa yaliyogawanywa na OHTTP

**Utaratibu:** mteja husimba ujumbe wa HTTP usio na hali kwa gateway na kuutuma kupitia relay. Relay huona IP ya mteja lakini si ombi; gateway huona ombi lakini kwa kawaida huona IP ya relay pekee.

**Faida:** mgawanyo imara wa faragha unaoweza kukaguliwa kwa maombi yanayoungwa mkono; gharama ndogo kuliko mitandao ya jumla ya kutokujulikana.

**Hasara:** si kuvinjari kwa madhumuni yote; vidakuzi/uthibitishaji vinaweza kuunganisha tena; ushirikiano wa relay/gateway na uchanganuzi wa trafiki bado vipo; programu lazima itekeleze.

**Utaratibu:** (1) chagua programu inayounga mkono RFC 9458 waziwazi; (2) thibitisha funguo za gateway kupitia njia rasmi ya usanidi; (3) epuka sehemu thabiti za kila mtumiaji; (4) tuma ombi lisilo na hali linaloungwa mkono pekee; (5) linganisha kumbukumbu za relay, gateway na lengwa; (6) jaribu ubadilishaji wa funguo/hitilafu bila njia mbadala ya moja kwa moja.<sup>[[2]](#references)</sup>

**Ugunduzi:** vifaa vya mwisho vya biashara hufichua mchakato ulioanzisha na relay ya OHTTP; gateway hutambua trafiki isiyo sahihi/iliyochezwa tena; muda na sehemu thabiti za mzigo/akaunti zinaweza kuunganisha maombi.

## <span class="translation-source-anchor" id="masque-connect-udpconnect-ip-and-http-privacy-proxies"></span>MASQUE CONNECT-UDP/CONNECT-IP na proksi za faragha za HTTP

**Utaratibu:** HTTP Extended CONNECT kupitia TLS/QUIC hubeba pakiti za UDP au IP kupitia proksi. Inaweza kutekeleza handaki la kisasa linalofanana na VPN na kuchanganya usafirishaji na HTTP/3, lakini proksi hubaki mwangalizi.<sup>[[3]](#references)</sup>

**Faida:** ufanisi wa kuchanganya miunganisho na kuhama; huunga mkono UDP au IP kamili; huwekwa kupitia miundombinu ya kisasa ya HTTP.

**Hasara:** si mtandao wa kutokujulikana; proksi/akaunti huona chanzo na maeneo lengwa; alama za kidole za QUIC/HTTP na njia zinazojulikana huonekana kwa vifaa vya mwisho/watoa huduma.

**Utaratibu:** (1) tumia mteja/huduma inayoeleza uungwaji mkono wa RFC 9298/9484; (2) thibitisha cheti/usimamizi wa proksi; (3) fafanua njia za lengwa zinazoruhusiwa; (4) washa DNS iliyosimbwa ndani ya njia; (5) thibitisha UDP, TCP, IPv6 na ubadilishaji wa njia za hitilafu dhidi ya vifaa vya mwisho unavyomiliki; (6) kagua kumbukumbu za maombi na mitiririko za proksi.

**Ugunduzi:** vifaa vya mwisho huona mchakato wa mteja na kiolesura pepe; mitandao inaweza kuainisha TLS/QUIC endelevu kwenda kwenye proksi; kumbukumbu za proksi hufichua lengwa/njia za CONNECT na njia zilizokabidhiwa.

## Tor Browser

**Utaratibu:** Tor huchagua relay ya guard, middle na exit; usimbaji wa tabaka hupunguza taarifa anayoiona kila relay. Tor Browser huongeza kivinjari sanifu kilichokusudiwa kupinga utengenezaji wa alama tambulishi.

**Faida:** kundi kubwa la umma la kutokujulikana; hakuna relay moja ya kawaida inayojua ncha zote mbili; kutoweza kuunganisha lengwa na chanzo bila kuendesha seva.

**Hasara:** polepole zaidi; hulenga TCP; sifa/vizuizi vya exit; kuingia katika akaunti na kufichua taarifa humtambua mtumiaji; ulinganifu wa muda wa kasi ndogo bado upo.

**Utaratibu:** (1) pakua na uthibitishe Tor Browser kutoka kwa mradi; (2) hifadhi mipangilio ya msingi na epuka viendelezi; (3) chagua kiwango cha usalama kinachofaa; (4) tengeneza utambulisho/kipindi tofauti; (5) epuka akaunti zinazotambulisha na hati za nje zinazotumika; (6) tumia HTTPS au huduma za onion zilizothibitishwa; (7) thibitisha exit kwa kifaa cha mwisho unachomiliki pekee.<sup>[[4]](#references)</sup>

**Ugunduzi:** mitandao ya ndani inaweza kutambua trafiki ya guard inayojulikana isipokuwa bridge/usafirishaji utumike; maeneo lengwa huona exit na tabia ya Tor Browser; waangalizi wa ncha hadi ncha huunganisha muda/kiasi.

## <span class="translation-source-anchor" id="tor-bridges-and-pluggable-transports"></span>Tor bridges na usafirishaji unaoweza kuchomekwa

**Utaratibu:** bridge isiyo ya umma huchukua nafasi ya guard ya umma; obfs4, Snowflake au WebTunnel hubadilisha usafirishaji wa hop ya kwanza ili kupinga vizuizi/uchunguzi rahisi.

**Faida:** hukwepa udhibiti wa mawasiliano na kuficha maeneo ya relay ya umma yaliyo wazi; huhifadhi mzunguko wa Tor baada ya kuingia.

**Hasara:** mifumo ya usafirishaji/ugunduzi wa bridge bado inawezekana; utendaji hubadilika; haiongezi ulinzi dhidi ya akaunti au ulinganifu wa kimataifa wa muda.

**Utaratibu:** (1) jaribu Tor ya moja kwa moja kwanza; (2) kwenye mipangilio ya Muunganisho ya Tor Browser chagua usafirishaji uliojengewa ndani unaoungwa mkono au omba bridge rasmi; (3) usitumie binary/orodha za kubahatisha; (4) unganisha na uendeshe jaribio lisilo hatari; (5) jaribu kuunganisha tena na saa; (6) hifadhi mipangilio mingine yote ya kivinjari kuwa ya kawaida.<sup>[[5]](#references)</sup>

**Ugunduzi:** vidhibiti vya mawasiliano hutumia ugunduzi wa maeneo lengwa, uainishaji wa itifaki/mtiririko na uchunguzi wa moja kwa moja; watetezi wanapaswa kutofautisha matumizi ya kukwepa vizuizi na udukuzi, na kutegemea mchakato/muktadha wa kifaa cha mwisho.

## <span class="translation-source-anchor" id="vpn-before-tor-and-tor-before-vpn"></span>VPN kabla ya Tor na Tor kabla ya VPN

**Utaratibu:** VPN-kabla-ya-Tor huficha matumizi ya moja kwa moja ya Tor kutoka kwa ISP ya ufikiaji lakini huonyesha chanzo kwa VPN. Tor-kabla-ya-VPN huipa VPN trafiki ya baada ya Tor na mara nyingi utambulisho thabiti wa mteja/handaki.

**Faida:** huondoa mwangalizi mahususi inapoundwa kwa usahihi; inaweza kufikia mitandao inayozuia safu moja.

**Hasara:** utata, alama ya kidole isiyo ya kawaida, uvujaji, kundi dogo la kutokujulikana na kujiamini kwa uongo; Tor Project huzichukulia mchanganyiko huu kuwa wa kiwango cha juu.<sup>[[6]](#references)</sup>

**Utaratibu:** (1) andika mwangalizi anayeondolewa na mwangalizi mpya anayeletwa; (2) tumia mazingira yanayoweza kutupwa; (3) anzisha njia ya nje iliyokusudiwa pekee; (4) tekeleza njia za firewall; (5) thibitisha DNS/IPv4/IPv6 na mpangilio wa kila hitilafu; (6) linganisha taarifa zinazoonekana kwa watoa huduma wote wawili; (7) acha kutumia mnyororo huo ikiwa hauna faida inayoweza kupimika.

**Ugunduzi:** waangalizi wa ndani/VPN/Tor huona tabaka tofauti zilizo karibu; muda hubaki wa ncha hadi ncha; alama za kidole za handaki zilizofuatana zisizo za kawaida na akaunti za watoa huduma zinaweza kuunganisha vipindi.

## <span class="translation-source-anchor" id="onion-service"></span>Huduma ya onion

**Utaratibu:** mteja na huduma hujenga mizunguko ya Tor hadi kwenye rendezvous, na kuficha IP ya huduma na kuepuka exit.

**Faida:** ulinzi wa chanzo na eneo la huduma; uthibitishaji wa onion wa ncha hadi ncha; hakuna port ya umma inayoingia; uidhinishaji wa hiari wa mteja.

**Hasara:** masasisho/uchanganuzi/makosa yanaweza kufichua chanzo; ufunguo wa onion ni muhimu sana; utambulisho/muda wa programu na kuingiliwa kwa hosti bado ni hatari.

**Utaratibu:** (1) tenga programu na uifunge kwenye loopback/socket pekee; (2) sakinisha Tor inayoungwa mkono; (3) sanidi huduma ya onion ya v3 kwa kutumia maelekezo rasmi; (4) linda/hifadhi nakala ya ufunguo wake ikiwa utambulisho thabiti unahitajika; (5) ongeza uidhinishaji wa mteja kwa matumizi yaliyofungwa; (6) ondoa upakuaji wa wahusika wengine; (7) thibitisha kutoka nje kwamba chanzo hakiwezi kufikiwa.<sup>[[7]](#references)</sup>

**Ugunduzi:** watetezi wa hosti/mtandao hupata mchakato/usanidi wa Tor na mizunguko ya kutoka; hitilafu za programu, DNS, vyeti au rasilimali za wahusika wengine zinaweza kufichua chanzo.

## <span class="translation-source-anchor" id="i2p-internal-services"></span>Huduma za ndani za I2P

**Utaratibu:** I2P hutumia handaki tofauti za kuingia/kutoka za mwelekeo mmoja kwa maeneo lengwa yaliyo ndani ya overlay; outproxy za Intaneti ya umma huongeza sehemu ya uaminifu.

**Faida:** uchapishaji wa ndani uliogatuliwa; hakuna utegemezi wa exit rasmi; njia tofauti za kuingia/kutoka.

**Hasara:** si mbadala wa jumla wa wavuti; mfumo ikolojia mdogo; tabia ya peer ya muda mrefu; outproxy inaweza kuona kuvinjari kwa umma.

**Utaratibu:** (1) sakinisha kutoka kwenye chanzo rasmi; (2) tumia muktadha maalumu; (3) ruhusu muunganisho/utulivu wa kipimo data; (4) fikia huduma ya asili ya I2P unayomiliki; (5) epuka outproxy isipokuwa inahitajika waziwazi; (6) thibitisha kuwa kuzima hakusababishi njia mbadala ya moja kwa moja; (7) kagua kumbukumbu za peer na huduma za ndani.<sup>[[8]](#references)</sup>

**Ugunduzi:** mitandao ya ndani huona trafiki ya peer ya muda mrefu na tabia ya kuanzisha muunganisho; vifaa vya mwisho hufichua michakato ya kipanga njia/programu; outproxy huhifadhi kumbukumbu za egress.

## <span class="translation-source-anchor" id="mixnets"></span>Mixnet

**Utaratibu:** pakiti za ukubwa usiobadilika, kupanga mafungu, ucheleweshaji, kupanga upya na trafiki ya kufunika hupunguza ulinganifu wa muda; gateway huunganisha programu.

**Faida:** ukinzani bora dhidi ya uchanganuzi wa muda kuliko proksi za kasi ndogo; muhimu kwa ujumbe/muamala usio wa papo hapo.

**Hasara:** ucheleweshaji, gharama ya ziada ya kipimo data, uwekaji mdogo na mipaka ya programu; metadata ya gateway/akaunti inaweza kubaki.

**Utaratibu:** (1) chagua mteja anayodumishwa na programu inayotumika; (2) soma modeli halisi ya vitisho; (3) sakinisha katika sehemu tofauti; (4) tuma data isiyo na madhara kwenye endpoint unayomiliki; (5) pima muda wa kusubiri/utegemewaji na njia ya majibu; (6) jaribu hitilafu ya lango; (7) usiwahi kuzima ucheleweshaji/traffic ya kuficha kwa ajili ya kasi tu.<sup>[[9]](#references)</sup>

**Ugunduzi:** endpoint hutambua mteja; mitandao ya ufikiaji inaweza kuainisha mageti/nakati za pakiti; mageti na nodi za kutoka huona majukumu yaliyo karibu, ilhali ulinganishaji mpana zaidi unahitaji vipindi virefu vya takwimu.

## <span class="translation-source-anchor" id="gnunet-anonymous-file-sharing"></span>GNUnet kushiriki faili bila kujulikana

**Mbinu:** GNUnet inaweza kuelekeza maombi ya kuchapisha/kutafuta/kupakua kupitia wenzao na kuongeza traffic ya kuficha kulingana na kiwango cha kutokujulikana. Nyaraka zake zenyewe zinaonya kwamba kiwango chaguomsingi cha 1 hakihitaji traffic ya kuficha na kwamba uchanganuzi wenye nguvu wa traffic unaweza kutambua chanzo.<sup>[[10]](#references)</sup>

**Faida:** kushiriki bila kujulikana kwa njia iliyogatuliwa na iliyojengewa ndani ya programu; hitaji la traffic ya kuficha linaloweza kurekebishwa.

**Hasara:** si ufikiaji wa kawaida wa wavuti bila kujulikana; gharama ya utendaji/uhifadhi; vikwazo vya wenzao na uchanganuzi wa traffic; nyaraka za GNUnet VPN zinasema kwamba mfuniko wake wa IP hautoi kiwango kizuri cha kutokujulikana.

**Utaratibu:** (1) sakinisha build rasmi inayodumishwa; (2) tenga peer ya majaribio; (3) weka kikomo cha kipimo data/uhifadhi; (4) chapisha faili ya kipekee ya majaribio isiyo na madhara kwa kutumia kiwango ulichochagua cha kutokujulikana; (5) ipakue kutoka peer nyingine unayomiliki; (6) rekodi traffic ya kuficha na muda wa kusubiri; (7) epuka kudai kwamba kipengele cha IP VPN kinatoa kiwango sawa cha kutokujulikana.

**Ugunduzi:** bootstrap ya peer, traffic ya overlay, hifadhi ya data/mchakato na vitambulishi vya faili vya ndani; mwangalizi mpana anaweza kuchanganua ujazo wa traffic ikilinganishwa na traffic ya kuficha.

## <span class="translation-source-anchor" id="encrypted-dns-odoh-and-ech"></span>DNS iliyosimbwa kwa njia fiche, ODoH na ECH

**Mbinu:** DoH/DoT/DoQ husimba kwa njia fiche mawasiliano kwenda kwa resolver; ODoH hutenganisha anwani ya mteja na swali kati ya proksi na resolver; ECH husimba kwa njia fiche ClientHello/jina la seva la TLS la ndani.

**Faida:** huondoa DNS/SNI iliyo wazi kwa baadhi ya waangalizi wa ndani; ODoH hugawa maarifa ya chanzo/swali.

**Hasara:** si njia ya kutokujulikana kwa IP; resolver/proksi/seva bado zina majukumu; anwani ya lengwa/muda/ujazo na endpoint bado hubaki wazi; njia mbadala inaweza kufichua taarifa.

**Utaratibu:** (1) chagua ikiwa OS, programu au tunnel itasimamia DNS; (2) wezesha hali fiche kali au ODoH inayotumika; (3) jaribu domain ya kipekee unayomiliki; (4) rekodi traffic ya ndani ili kuthibitisha kwamba hakuna swali lililo wazi; (5) hitilafisha resolver na uthibitishe tabia inayokusudiwa; (6) kwa ECH, thibitisha kwamba uchunguzi wa seva unaonyesha kukubaliwa kwa ClientHello ya ndani.<sup>[[11]](#references)</sup>

**Ugunduzi:** kumbukumbu za endpoint/resolver hufichua maswali; mitandao hutambua endpoint za resolver iliyosimbwa kwa njia fiche na mtiririko wa kwenda kwenye malengo; hali ya ECH huonekana kwenye endpoint/CDN hata inapofichwa njiani.

## <span class="translation-source-anchor" id="split-provider-privacy-relay"></span>Relay ya faragha ya watoa huduma tofauti

**Mbinu:** bidhaa kama iCloud Private Relay hutumia ingizo linalojua mteja na towe linaloendeshwa kwa kujitegemea linalojua lengwa, pamoja na kushughulikia eneo kwa ukadiriaji mpana.

**Faida:** mgawanyo wa maarifa unaohitaji juhudi ndogo; kasi; ulinzi jumuishi wa DNS/wavuti kwa traffic inayotumika.

**Hasara:** wigo wa bidhaa/programu ni mdogo; mtoa huduma wa akaunti/jukwaa bado humtambua mteja; si kutokujulikana kwa mfumo mzima kiholela; hatari za kula njama/kisheria na za muda.

**Utaratibu:** (1) thibitisha programu na aina halisi za traffic zinazotumika; (2) wezesha kipengele chini ya muktadha maalum wa jukwaa inapofaa; (3) chagua tabia ya eneo; (4) jaribu Safari/DNS na programu zisizotumika kando; (5) kagua anwani ya lengwa; (6) jaribu kubadilisha mtandao/hitilafu.<sup>[[12]](#references)</sup>

**Ugunduzi:** mtandao wa ufikiaji huona ingizo; lengwa huona towe; kumbukumbu za jukwaa/relay na rekodi za akaunti huhusisha tabaka zao husika; programu zisizotumika hufichua njia za kawaida.

## <span class="translation-source-anchor" id="remote-browser-vdi-rdp-or-organization-jump-host"></span>Kivinjari cha mbali, VDI, RDP au seva pangishi ya kurukia ya shirika

**Mbinu:** shughuli za kuvinjari/kuendesha zana hufanyika kwenye mfumo wa mbali; lengwa huona towe lake ilhali mtoa huduma wa nafasi ya kazi huona muunganisho wa mwendeshaji na control plane.

**Faida:** kasi; hutenga maudhui hatari; towe thabiti linalodhibitiwa; hali inayoweza kutupwa na ukaguzi madhubuti wa shirika.

**Hasara:** mtoa huduma/msimamizi anaweza kuona kipindi/akaunti; njia za skrini/clipboard/faili huvuja; alama za kipekee za kivinjari cha mbali zinaweza kutambulika; si kutokujulikana kwa mmiliki wa nafasi ya kazi.

**Utaratibu:** (1) unda nafasi moja ya kazi inayomilikiwa na shirika kwa kila ushiriki; (2) hitaji MFA na uweke vizuizi kwa usimamizi; (3) zima au punguza matumizi ya clipboard/upakiaji/upakuaji; (4) elekeza kupitia towe lisilobadilika lililoidhinishwa; (5) usitumie IdP/sawazishaji ya kibinafsi; (6) hamisha tu ushahidi uliokaguliwa; (7) haribu nafasi ya kazi na vitambulisho kwa ratiba iliyowekwa.

**Ugunduzi:** kumbukumbu za mtoa huduma na IdP huunganisha mtumiaji na kipindi; malengo huweka pamoja trafiki ya towe/kiųvinjari ya nafasi ya kazi; watetezi wa biashara hutambua itifaki za udhibiti wa mbali na vipindi vya wingu visivyo vya kawaida.

## <span class="translation-source-anchor" id="public-or-guest-wi-fi"></span>Wi-Fi ya umma au ya wageni

**Mbinu:** traffic hutoka kupitia NAT ya eneo au tunnel iliyoanzishwa hapo.

**Faida:** kasi ya juu na anwani inayoshirikiwa ambayo si ya nyumbani; hakuna miundombinu maalum.

**Hasara:** ushahidi wa uhusiano na eneo/ugawaji wa DHCP/portal, kamera, ununuzi na eneo; peers/AP hasimu; masharti; hatari za kimwili.

**Utaratibu:** (1) pata ufikiaji unaotolewa kwa wageni na uthibitishe SSID kwa wafanyakazi; (2) tumia kifaa chenye viraka na kiwango kidogo cha uaminifu; (3) zima kushiriki/kujiunga kiotomatiki na washa MAC ya faragha; (4) kamilisha portal bila kutumia utambulisho uliotumika tena; (5) anzisha njia ya VPN/Tor inayozuia trafiki inaposhindwa; (6) thibitisha traffic iliyounganishwa kwa tethering; (7) sahau mtandao.

**Ugunduzi:** eneo huunganisha AP, MAC, DHCP, portal na muda; lengwa huona eneo/tunnel; wachunguzi huunganisha ushahidi wa kimwili na wa kifaa. Usipite kamwe vizuizi vya udhibiti wa ufikiaji.

## <span class="translation-source-anchor" id="travel-router"></span>Ruta ya kusafiri

**Mbinu:** ruta inayomilikiwa na mwendeshaji hujiunga na Wi-Fi/Ethernet ya eneo na kutoa mtandao wa ndani uliotengwa wenye sera ya tunnel inayotekelezwa.

**Faida:** hutenga vituo vya kazi; swichi ya kukata muunganisho/DNS ya kati; mtandao thabiti wa mteja; hulinda endpoint zenye mamlaka dhidi ya matangazo ya ndani.

**Hasara:** ruta huwa alama thabiti ya redio/DHCP; huongeza eneo la kushambuliwa; portal za kuingia na tethering vinaweza kukwepa tunnel.

**Utaratibu:** (1) sasisha firmware inayotumika; (2) weka vitambulisho vya kipekee vya usimamizi na uzime usimamizi wa WAN/WPS/UPnP; (3) sanidi MAC ya faragha ya mtandao wa juu pale inaporuhusiwa; (4) unda SSID tofauti ya ndani; (5) tekeleza sera ya firewall ya full-tunnel DNS/IPv6; (6) jaribu portal, kuunganisha upya na hitilafu ya tunnel.

**Ugunduzi:** eneo huona muunganisho wa ruta na muundo wa traffic; utambuzi wa alama za RF/DHCP za ndani huitambua; mtoa huduma wa VPN huona chanzo cha eneo.

## <span class="translation-source-anchor" id="cellular-prepaid-sim-and-esim"></span>Simu za mkononi, SIM ya kulipia kabla na eSIM

**Mbinu:** modemu hutumia ufikiaji wa redio ya mtoa huduma na kwa kawaida NAT ya mtoa huduma; tabaka la VPN/Tor linaweza kubadilisha nodi ya kutoka inayoonekana kwa lengwa.

**Faida:** huru na mtandao wa ndani wa waya/Wi-Fi; ya kubebeka; kasi ya juu; hufaa kama muunganisho wa nyuma kwa shughuli zilizoidhinishwa za uwekaji wa vifaa.

**Hasara:** mtoa huduma anajua mteja/eSIM, IMSI, IMEI, minara ya simu, muda na milango iliyogawiwa; sheria za usajili hutofautiana; kuwa pamoja na simu ya kibinafsi huunganisha vifaa.

**Utaratibu:** (1) pata huduma kihalali kwa kutoa maelezo sahihi yanayohitajika; (2) tumia modemu/kifaa tofauti kinachomilikiwa na shirika; (3) isajili kwa msimamizi wa zoezi; (4) zima redio/akaunti zisizohusiana; (5) anzisha tunnel iliyoidhinishwa; (6) jaribu ikiwa wateja waliounganishwa kwa tethering wanaifuata kweli; (7) thibitisha dhana kuhusu mtoa huduma na muda wa kuhifadhi data kabla ya safari.<sup>[[13]](#references)</sup>

**Ugunduzi:** rekodi za mtoa huduma na eneo la RF; orodha za USB/PCI/MDM za biashara na ukaguzi wa hotspot zisizoidhinishwa; muda wa lengwa/tunnel.

## <span class="translation-source-anchor" id="satellite-internet-and-satellite-downlink-abuse"></span>Intaneti ya satelaiti na matumizi mabaya ya kiungo cha chini cha satelaiti

**Mbinu:** huduma ya kawaida hutumia terminal/mtoa huduma iliyosajiliwa. Matumizi mabaya ya zamani ya DVB-S ya njia moja yaliwezesha kipokezi ndani ya eneo la mawimbi kuona traffic ya kiungo cha chini isiyosimbwa kwa njia fiche iliyolengwa kwa mteja halali, huku kikitumia njia nyingine kwa maombi ya kutoka.

**Faida:** eneo pana la huduma; kiungo cha mwisho huru; matumizi mabaya ya kihistoria ya njia moja yangeweza kuelekeza kimakosa C2 kwenye jiografia ya mteja.

**Hasara:** rekodi za vifaa/RF/mtoa huduma; muda wa kusubiri na eneo la huduma; mifumo ya kisasa ya njia mbili hutofautiana; njia ya kutoka na uelekezaji usiolingana bado huacha ushahidi.

**Utaratibu:** kwa ufikiaji halali, sajili terminal unayomiliki na elekeza traffic kupitia tunnel kama inavyohitajika. Ili kuiga tabia ya kihistoria ya Turla, rudia rekodi za pakiti za njia moja za sintetiki ndani ya maabara isiyo na RF na ujaribu ikiwa wachanganuzi hutambua jibu kwa seva pangishi ambayo haikutuma ombi; usinase traffic ya moja kwa moja ya satelaiti.<sup>[[14]](#references)</sup>

**Ugunduzi:** telemetry ya mtoa huduma/terminal, kutafuta mwelekeo wa RF, mtiririko usiowezekana/usio linganifu, kutolingana kwa RTT/upelekezaji na usanidi wa programu hasidi.

## <span class="translation-source-anchor" id="residentialmobile-proxy-or-consented-proxyware"></span>Proksi ya makazi/simu au proxyware ya ridhaa

**Mbinu:** lango la backconnect hugawa nodi za kutoka za broadband/simu za watumiaji, ama za kudumu ama zinazobadilika. Upatikanaji unaweza kuwa wa ridhaa, kuunganishwa kwa njia ya udanganyifu au wa nia hasidi.

**Faida:** kasi ya juu; chaguo la eneo; ASN ya watumiaji huepuka baadhi ya vizuizi vya hosting; mabwawa makubwa.

**Hasara:** hatari za asili/ridhaa na kisheria; dalali humjua mteja; nodi za kutoka zilizoambukizwa huwadhuru waathiriwa; mabadiliko huleta hitilafu zisizo za kawaida; gharama kubwa na kutotegemewa.

**Utaratibu:** tumia tu mawakala wanaomilikiwa na shirika walio na ridhaa iliyoandikwa na iliyofahamishwa kwa ajili ya uigaji: (1) sajili endpoint za majaribio; (2) orodhesha wamiliki/anwani za IP; (3) sanidi lango; (4) badilisha kati ya hali za kudumu/kwa kila ombi; (5) tuma tu kwa lengwa unalomiliki; (6) linganisha kumbukumbu za lango/nodi ya kutoka/lengwa; (7) ondoa kila wakala.

**Ugunduzi:** kusafiri kusikowezekana, kivinjari/akaunti thabiti licha ya mabadiliko ya haraka ya IP/ASN, itifaki za backconnect, vitu vya ushahidi vya mchakato/mtandao wa proxyware na uhusiano wa dalali/mkidhibiti.

## <span class="translation-source-anchor" id="orb-botnet-and-compromised-edge-device-relays"></span>ORB, botnet na relay za vifaa vya pembeni vilivyoingiliwa

**Mbinu:** ruta/IoT/seva zilizokodishwa au zilizoingiliwa huunda majukumu ya ufikiaji, upitishaji na kutoka yanayosimamiwa kama kundi. Wateja wengi wa APT wanaweza kushiriki kundi hilo.

**Faida:** sifa/jiografia iliyokopwa; nodi za kutoka za muda mfupi; mesh ya njia nyingi inayostahimili hitilafu; uhusiano dhaifu wa moja kwa moja kati ya mhusika na IP.

**Hasara:** kuwadhuru waathiriwa kwa njia ya uhalifu; mifumo ya implant/mkidhibiti na kundi; kunyang’anywa kwa mpatanishi; utendaji usiolingana; rekodi za huduma za mwendeshaji/mteja.

**Utaratibu:** usiingilie kamwe vifaa halisi. Tumia [Maabara 1](authorized-adversary-emulation-labs.md#lab-1-owned-orb-and-redirector-chain): (1) unda mitandao iliyotengwa ya ingizo/usafirishaji/lengwa; (2) unganisha kontena za relay za pande mbili zinazomilikiwa; (3) elekeza tu mlango mmoja wa majaribio; (4) tuma ombi lisilo na madhara; (5) thibitisha kwamba lengwa linaona nodi ya kutoka pekee; (6) badilisha nodi ya kutoka; (7) zima mali zote zilizotajwa.<sup>[[15]](#references)</sup>

**Ugunduzi:** fuatilia topolojia, milango/huduma, uhusiano wa vidhibiti, alama za implant na mzunguko wa maisha wa nodi; weka telemetry ya usanidi/mtiririko/uadilifu wa vifaa vya pembeni mahali pamoja; usilinganishe anwani ya nodi ya kutoka na mhusika.

## <span class="translation-source-anchor" id="cdn-redirector-domain-fronting-and-domainless-fronting"></span>Kielekezaji upya cha CDN, domain fronting na domainless fronting

**Mbinu:** edge ya umma huelekeza mbele traffic inayolingana tu na sarufi; fronting hutumia SNI ya nje isiyo na madhara na mamlaka tofauti ya HTTP ya ndani, au SNI tupu, pale mpatanishi anaporuhusu.

**Faida:** huficha/kulinda back-end; edge ya kimataifa yenye kasi; huchanganya lengwa na huduma inayoshirikiwa; uhamishaji wa haraka.

**Hasara:** CDN huona uelekezaji wote na tenant; watoa huduma wengi hukataza fronting ya kuvuka tenant; SNI/Host/mchakato/mtiririko na vitu vya ushahidi vya akaunti; matumizi tena ya usanidi huunganisha kampeni.

**Utaratibu:** iga tu kwenye proksi ya reverse unayomiliki kwa kutumia [Maabara 2](authorized-adversary-emulation-labs.md#lab-2-snihost-mismatch-and-redirector-logging): unda cheti/edge ya ndani, elekeza Host moja isiyolingana kwenye lengwa unalomiliki, rekodi SNI na Host, tuma maombi ya kawaida/yasiyolingana, kisha ondoa kontena.<sup>[[16]](#references)</sup>

**Ugunduzi:** linganisha SNI/ECH/Host/`:authority` kwenye endpoint au edge inayositisha muunganisho; unganisha mchakato ulioanzisha muunganisho, tenant/origin, sarufi ya ombi na marudio ya mtiririko.

## <span class="translation-source-anchor" id="dynamic-dns-dga-fast-flux-and-double-flux"></span>DNS inayobadilika, DGA, fast flux na double flux

**Mbinu:** DDNS husasisha jina thabiti; DGA huzalisha majina ya mgombea yanayobadilika; fast flux huzungusha anwani za huduma kwa TTL fupi; double flux huzungusha pia seva za majina.

**Faida:** ugunduzi unaostahimili hitilafu; uingizwaji wa haraka wa miundombinu; huficha kidhibiti nyuma ya nodi nyingi.

**Hasara:** DNS huunda telemetry ya kati; entropy/NXDOMAIN/mabadiliko ya mara kwa mara; TTL fupi na mifumo mipana ya ASN; usajili na miundombinu ya mamlaka bado hubaki.

**Utaratibu:** tumia [Maabara 3](authorized-adversary-emulation-labs.md#lab-3-fast-flux-dns-telemetry): toa zone unayomiliki inayorejesha anwani za RFC 5737 zenye TTL ya sekunde tano, iulize mara kwa mara, badilisha epoch ya sintetiki, na uthibitishe uchanganuzi. Usielekeze rekodi za majaribio kwa wahusika wengine kamwe.<sup>[[17]](#references)</sup>

**Ugunduzi:** majibu ya kipekee ya dirisha linalosogea/ASN, TTL ya wastani, jiografia, mabadiliko ya mamlaka, makundi ya DGA ya NXDOMAIN/msamiati/muda na mfuatano wa shughuli ya mchakato; tenganisha CDN halali kwa kutumia muktadha.

## <span class="translation-source-anchor" id="legitimate-web-service-dead-drop-resolver-and-one-way-tasking"></span>Huduma halali ya wavuti, resolver ya dead-drop na tasking ya njia moja

**Mbinu:** chapisho, hazina, hati, kitu au feed ya umma huwa na endpoint au task ya sasa iliyosimbwa. Mteja anaweza kurejesha matokeo kupitia chaneli nyingine.

**Faida:** huduma inayoruhusiwa yenye sifa nzuri; TLS; kubadilisha endpoint bila kubadilisha binary; tasking isiyolingana hutatiza ulinganishaji rahisi wa mtiririko.

**Hasara:** vitambulishi thabiti vya kitu/akaunti/API; rekodi za mtoa huduma; mlolongo wa kufasiri endpoint/kufuatilia kinachofuata; maudhui yanaweza kunaswa au kubadilishwa.

**Utaratibu:** tumia [Maabara 5](authorized-adversary-emulation-labs.md#lab-5-dead-drop-resolver-sequence): pangisha kielekezi kilichosimbwa kwenye kontena moja unalomiliki, kipakue/kifasiri kutoka kwa mteja wa muda mfupi, wasiliana na huduma ya pili unayomiliki, hifadhi kumbukumbu zote mbili, kisha zima.

**Ugunduzi:** unganisha mchakato usio wa kawaida → usomaji thabiti wa kitu → ufafanuzi → lengwa jipya; hash/hifadhi maudhui na tunza njia kamili za vitu, si domain pekee.

## <span class="translation-source-anchor" id="serverless-ephemeral-container-and-cloud-nat-egress"></span>Towe la serverless, kontena la muda mfupi na cloud-NAT

**Mbinu:** functions/jobs za muda mfupi huendeshwa nyuma ya NAT ya mtoa huduma au front; huduma ya kimantiki hubaki thabiti ilhali instansi na anwani huzunguka.

**Faida:** uanzishaji/uharibifu wa haraka; towe la pamoja la kiwango cha mtoa huduma; diski ndogo ya ndani; uelekezaji wa kikanda unaobadilika kulingana na mahitaji.

**Hasara:** tenant, jukumu, API, image, siri, mwito, bili na kumbukumbu za front-to-origin ni za kudumu; alama za cold-start na jukwaa; sera ya mtoa huduma.

**Utaratibu:** (1) tumia tenant ya zoezi inayomilikiwa na shirika; (2) peleka function isiyo na madhara inayoomba tu endpoint unayomiliki; (3) rekodi project/role/image/config; (4) iite kwenye instansi kadhaa; (5) linganisha IP za lengwa na vitambulishi vya ukaguzi/ombi; (6) jaribu muda wa kuhifadhi kumbukumbu; (7) ondoa function, roles na secrets.

**Ugunduzi:** kumbukumbu za ukaguzi/mwito za wingu, uundaji usio wa kawaida wa jukumu, towe la pamoja pamoja na sarufi thabiti ya ombi, matumizi tena ya image/layer na secret, na ulinganishaji wa front-origin.

## <span class="translation-source-anchor" id="authorized-on-site-drop"></span>Uwekaji kifaa halali kwenye eneo

**Mbinu:** kompyuta ndogo iliyoorodheshwa hutumia mtandao wa ndani wa waya/Wi-Fi na muunganisho wa rendezvous wa VPN/simu unaotoka, ikiwasilisha chanzo cha ndani.

**Faida:** majaribio halisi ya chanzo cha ndani; kasi ya juu; inaweza kujaribu NAC, orodha za vifaa vya kimwili na vidhibiti vya towe.

**Hasara:** kugunduliwa/kuibiwa kimwili; ushahidi wa serial/MAC/USB/DHCP/PoE/RF na kamera; kupotea kunaweza kufichua vitambulisho.

**Utaratibu:** fuata [Nodi za Eneo Zilizoidhinishwa Zinazostahimili Kunasa](capture-resilient-authorized-field-nodes.md): (1) pata idhini sahihi iliyoandikwa ya uwekaji; (2) rekodi serial, MAC, picha, eneo na muda wa kurejesha; (3) tumia picha ndogo iliyotiwa saini na vitambulisho vya muda mfupi vya pande zote; (4) zuia maeneo lengwa/uwezo wa trafiki inayotoka pekee; (5) ongeza karantini ya upande wa seva na vikomo vya kipimo data; (6) jaribu mwonekano wa SOC na mwitikio wa upotevu; (7) rejesha kifaa, hifadhi ushahidi unaohitajika, kisha kifute salama kulingana na sera ya mzunguko wa maisha iliyokubaliwa. Usifiche kamwe kifaa katika eneo lisilotoa ridhaa.

**Ugunduzi:** NAC/802.1X, switchport/PoE/DHCP, orodha ya USB, ukaguzi wa RF, tunnel inayojirudia, ukaguzi wa eneo la kupokea/kamera na ukaguzi wa kimwili.

## <span class="translation-source-anchor" id="nearest-neighbor-wireless-pivot"></span>Kuhamia kwa redio isiyotumia waya kupitia jirani wa karibu

**Mbinu:** mhusika hudhibiti seva pangishi iliyo ndani ya masafa ya redio ya lengwa, kisha hutumia vitambulisho vya Wi-Fi vya lengwa kuvuka mpaka kwa mbali. APT28 ilitumia mashirika jirani yaliyokuwa yameingiliwa kwa njia hii.<sup>[[18]](#references)</sup>

**Faida:** mwendeshaji hahitaji kusafiri; lengwa huona chanzo cha redio cha eneo husika; hukwepa vidhibiti vinavyotumika tu kwa ingizo la Intaneti.

**Hasara:** huhitaji seva pangishi iliyo karibu iliyoingiliwa/inayomilikiwa yenye redio mbili na ufikiaji halali; ushahidi wa RADIUS/NAC/AP na endpoint ya jirani; hitilafu za mawimbi/kifaa.

**Utaratibu:** iga tu kwa [Maabara 4 ya AP mbili zinazomilikiwa](authorized-adversary-emulation-labs.md#lab-4-nearest-neighbor-wireless-pivot): unganisha pivot inayomilikiwa kwenye SSID za maabara za jirani na lengwa, elekeza huduma moja pekee, kusanya kumbukumbu za AP/pivot zote mbili, kisha wezesha EAP-TLS/kiwango cha usalama wa kifaa na uthibitishe kwamba jaribio la pili linashindwa.

**Ugunduzi:** unganisha utambulisho wa RADIUS, cheti/kiwango cha usalama cha kifaa kinachodhibitiwa, kifaa kilichoonekana kwa mara ya kwanza, ukingo/nguvu ya mawimbi ya AP, kuingia kwa wakati mmoja na uwepo wa kimwili; tafuta endpoint zilizo karibu zenye redio zinazofanya kazi kwa wakati mmoja, uelekezaji na tunnel.

## <span class="translation-source-anchor" id="community-mesh-delay-tolerant-and-offline-store-and-forward"></span>Mesh ya jamii, inayovumilia ucheleweshaji na hifadhi-na-usambazaji nje ya mtandao

**Mbinu:** traffic hupitia peers za ndani, mageti yasiyosawazishwa, midia inayoweza kutolewa au foleni zilizopangwa badala ya kipindi kimoja cha Intaneti cha mawasiliano ya papo hapo.

**Faida:** hufanya kazi wakati wa kukatika kwa huduma/kudhibitiwa kwa maudhui; uwasilishaji wa kuchelewa/uliopangwa kwa mafungu hudhoofisha ulinganishaji rahisi wa muda; hakuna kiungo cha mwisho cha kati kwa mawasiliano ya ndani.

**Hasara:** ucheleweshaji mkubwa; seti ndogo ya kutokujulikana; metadata ya umiliki/mahali halisi; peers hasidi; data hatimaye hufika kwenye gateway inayoiona.

**Utaratibu:** (1) jenga mesh ya nodi tatu inayomilikiwa na kutengwa, au foleni ya faili; (2) simba maudhui kwa njia fiche na uyathibitishe kutoka mwisho hadi mwisho; (3) ondoa njia za moja kwa moja za Internet kutoka kwenye chanzo; (4) pitisha faili isiyo na madhara baada ya ucheleweshaji unaodhibitiwa; (5) thibitisha kuwa gateway pekee ndiyo inayowasiliana na lengwa linalomilikiwa; (6) linganisha kumbukumbu za umiliki na mihuri ya muda; (7) hifadhi ushahidi unaohitajika, kisha safisha midia/foleni za muda wakati wa kufunga kazi kulikokubaliwa.

**Utambuzi:** shughuli za faili/mchakato kwenye endpoint, viungo vya redio vya peer, ukaguzi wa midia inayoweza kutolewa, marudio ya foleni/gateway na vitambulishi vya maudhui. Madirisha marefu zaidi ya ulinganishaji huchukua nafasi ya uchanganuzi wa mtiririko shirikishi.

## <span class="translation-source-anchor" id="turn-relay-and-forced-relay-webrtc"></span>Relay ya TURN na WebRTC inayolazimisha relay

**Mifumo ya utendaji:** Traversal Using Relays around NAT (TURN) hutenga anwani ya relay ya umma na kubeba trafiki ya UDP, TCP au TLS kati ya mteja na peers. Sera ya ICE inaweza kulazimisha matumizi ya relay badala ya kufichua candidate ya moja kwa moja. TURN hutatua ufikikaji, si kutokujulikana kwa jumla: seva humthibitisha mteja na huona allocations, peers, muda na kiasi cha trafiki.<sup>[[19]](#references)</sup>

**Faida:** imetekelezwa kwa upana; hushughulikia NAT zenye vizuizi; husaidia WebRTC ya simu; peer haipokei anwani ya usafirishaji ya moja kwa moja ya mteja wakati sera ya relay-only imetekelezwa ipasavyo.

**Hasara:** mwendeshaji wa TURN huona pande zote mbili zilizo jirani; utambulisho wa programu, fingerprint ya media na signaling hubaki; relay-only hugharimu bandwidth na kuongeza ucheleweshaji; usanidi usio sahihi bado unaweza kukusanya candidates za host au server-reflexive.

**Utaratibu:** (1) peleka huduma ya TURN inayomilikiwa na shirika kwa TLS na sifa za muda mfupi; (2) weka vizuizi kwa realms, peers, ports, quotas na muda wa kuisha; (3) weka programu ya majaribio itumie ICE ya relay-only; (4) piga simu kwa peer inayomilikiwa; (5) kagua `getStats()` na kunasa pakiti ili kuthibitisha kuwa candidates za relay pekee ndizo zilizobeba media; (6) zima relay na uthibitishe kuwa hakuna njia mbadala ya moja kwa moja; (7) hifadhi kumbukumbu za allocations kwa ajili ya zoezi.

**Utambuzi:** signaling, mchakato wa kivinjari na allocations za TURN huunganisha kipindi na relay; mitandao huona mtiririko endelevu kwenda kwenye ports za TURN au endpoints za TLS; peer huona relay iliyotengwa. **Nodi iliyotekwa:** hali ya programu na sifa za muda za TURN zinaweza kufichua realm na huduma ya rendezvous. Punguza ufichuaji kwa kutumia sifa za kila kifaa za muda mfupi na uhifadhi uthibitishaji wa mwendeshaji kwenye controller pekee.

## <span class="translation-source-anchor" id="outbound-only-rendezvous-or-reverse-overlay"></span>Rendezvous ya kutoka tu au overlay ya kurudi nyuma

**Mifumo ya utendaji:** nodi iliyo nyuma ya NAT huanzisha muunganisho uliothibitishwa kwa broker inayodhibitiwa na shirika. Mwendeshaji hujithibitisha kivyake kwa broker, ambayo huidhinisha njia finyu ya usimamizi; hakuna haja ya usambazaji wa port zinazoingia wala njia ya moja kwa moja kutoka kwa mwendeshaji hadi kwenye nodi.

**Faida:** thabiti nyuma ya NAT na viunganishi vya mwisho vinavyodhibitiwa; kufuta idhini na ukaguzi wa kati; mabadiliko ya anwani ya nodi ya eneo hayaathiri ugunduzi wa mwendeshaji; hutenganisha vizuri utambulisho wa mwendeshaji na sifa ya nodi.

**Hasara:** broker huwa kituo muhimu sana cha ulinganishaji; keepalive za mara kwa mara hutambulika; tunnel pana inaweza kuwa njia hatari ya kuingia kwenye mitandao mingine; broker ikipotea, usimamizi hukoma.

**Utaratibu:** fuata [Nodi za Eneo Zilizoidhinishwa Zinazostahimili Kutekwa](capture-resilient-authorized-field-nodes.md#step-4-stable-outbound-rendezvous): toa utambulisho mmoja wa kifaa wenye wigo mdogo, ruhusu broker inayomilikiwa pekee na huduma ya usimamizi iliyoidhinishwa, tumia keepalive iliyothibitishwa, tekeleza uelekezaji unaozuia trafiki inaposhindikana, jaribu mabadiliko ya anwani na urejeshaji baada ya kuwasha upya, na futa utambulisho wakati wa jaribio la kupotea. WireGuard inaeleza keepalive endelevu ya sekunde 25 kama muda wa NAT unaofaa kwa matumizi mengi inapohitajika kweli.<sup>[[20]](#references)</sup>

**Utambuzi:** kumbukumbu za broker na mtoa huduma wa utambulisho huonyesha pande zote mbili; mtandao wa ufikiaji huona lengwa fiche linalorudiwa kwa mpangilio maalum; orodha ya vifaa vya endpoint huonyesha wakala wa overlay. **Nodi iliyotekwa:** chukulia kuwa ufunguo wa kifaa, jina la broker, anwani za tunnel na data ya kazi iliyohifadhiwa kwenye akiba vimefichuliwa. Haipaswi kuwa na ufunguo binafsi wa mwendeshaji, akaunti binafsi au tokeni ya controller inayoweza kutumika tena.

## <span class="translation-source-anchor" id="pull-mailbox-message-queue-or-object-store-rendezvous"></span>Rendezvous ya kisanduku cha barua cha kuvuta, foleni ya ujumbe au hifadhi ya vitu

**Mifumo ya utendaji:** mzigo wa kazi wa eneo hukagua kisanduku cha barua kilichothibitishwa kwa kazi zilizosainiwa na kuidhinishwa awali, kisha hutuma matokeo yenye ukomo. Mwendeshaji huandika kwenye foleni kupitia control plane tofauti; hakuna soketi shirikishi kati yao.

**Faida:** huvumilia viungo visivyo vya kudumu; hutenganisha muda na anwani; quotas na schemas zinaweza kuweka mipaka ya uwezo; ukaguzi na kufuta idhini kwa urahisi kutoka sehemu moja.

**Hasara:** marudio ya ukaguzi na majina thabiti ya vitu/foleni hutambulisha mfumo; kumbukumbu za mtoa huduma huunganisha mtayarishaji na mtumiaji; udhibiti huchelewa; data ya foleni iliyotekwa inaweza kufichua zoezi.

**Utaratibu:** (1) tengeneza foleni moja ya zoezi na utambulisho mmoja wa kifaa; (2) fafanua schema iliyosainiwa ya kazi zisizo na madhara na zilizo na wigo ulioainishwa wazi; (3) weka TTL ya ujumbe, ukubwa wa juu zaidi wa matokeo na kiwango cha utumaji; (4) ruhusu nodi kuvuta kutoka kwenye foleni yake pekee na kuandika kwenye kiambishi awali cha matokeo yake pekee; (5) jaribu mkusanyiko wakati kifaa hakiko mtandaoni, uwasilishaji unaojirudia na kufuta idhini; (6) weka kumbukumbu zisizobadilika za ufikiaji sehemu moja; (7) futa foleni baada ya kutimiza mahitaji ya muda wa kuhifadhi.

**Utambuzi:** tafuta miito ya API ya mara kwa mara kutoka kwa mchakato usio wa kawaida, njia thabiti za bucket/object/queue, tabia inayofanana ya user-agent au TLS, na mfuatano wa kuleta data kisha kuanzisha muunganisho mpya. **Nodi iliyotekwa:** akiba ya ndani inaweza kufichua kazi zinazosubiri na majina ya vitu; weka akiba ikiwa imesimbwa, ina mipaka na inaweza kutupwa, huku ukihifadhi kumbukumbu rasmi za controller.

## <span class="translation-source-anchor" id="dual-uplink-failover-and-connection-migration"></span>Uhamishaji wa kushindwa kati ya viunganishi viwili na uhamishaji wa muunganisho

**Mifumo ya utendaji:** nodi ya eneo iliyoidhinishwa ina viunganishi viwili huru—kama vile Ethernet/Wi-Fi ya eneo na simu za mkononi za shirika—na hudumisha kipindi chake cha udhibiti kupitia overlay au broker ya ujumbe wakati njia zinabadilika. Huu ni usanifu wa upatikanaji, si kutokujulikana.

**Faida:** hustahimili kushindwa kwa mtoa huduma mmoja, AP moja au portal moja ya ufikiaji inayodhibitiwa; husaidia matengenezo yaliyopangwa; huruhusu kutenga haraka njia inayoshukiwa.

**Hasara:** watoa huduma wawili huunda rekodi mbili za mahali/akaunti; matumizi ya wakati mmoja hurahisisha ulinganishaji; uvujaji wa njia na DNS wakati wa uhamishaji wa kushindwa; ushahidi wa kuwa pamoja na simu za mkononi hubaki.

**Utaratibu:** (1) sajili violesura na watoa huduma wote wawili wanaomilikiwa na shirika; (2) weka vipaumbele vya njia vinavyotabirika na ukaguzi wa hali kwa endpoints zinazomilikiwa; (3) elekeza DNS na usimamizi kupitia overlay; (4) zuia njia ya pili kukubali trafiki inayoingia; (5) chomoa kila njia na uthibitishe urejeshaji wa kipindi, sera ya chanzo na kutokuwepo kwa ufikiaji wa moja kwa moja wa lengwa; (6) toa tahadhari kuhusu mabadiliko ya njia yasiyopangwa; (7) andika matumizi ya data na mipaka ya roaming.

**Utambuzi:** linganisha cheti kilekile cha kifaa, muundo wa maombi na muda katika ASNs; orodha ya ndani huona redio zote mbili; watoa huduma na maeneo huhifadhi kumbukumbu zao wenyewe. **Nodi iliyotekwa:** vitambulishi vya SIM/vifaa vyote viwili na SSIDs zinazojulikana vinaweza kuonekana; tumia vifaa vya shirika na usiweke nodi pamoja wala kuiunganisha na vifaa binafsi.

## <span class="translation-source-anchor" id="organization-private-apn-or-managed-cellular-tunnel"></span>APN binafsi ya shirika au tunnel ya simu za mkononi inayosimamiwa

**Mifumo ya utendaji:** APN binafsi ya mtoa huduma huweka SIM zilizosajiliwa kwenye kikoa cha uelekezaji binafsi au kuelekeza trafiki kupitia tunnel hadi kwenye gateway ya biashara. Hutenganisha kifaa na Internet ya simu za mkononi ya umma lakini hakikifiche kwa mtoa huduma au shirika linaloingia mkataba.

**Faida:** anwani binafsi thabiti; usajili na sera ya trafiki katika kiwango cha mtoa huduma; huepuka kufichua ufikiaji wa umma unaoingia; hufaa kwa vifaa vya mbali vilivyoidhinishwa.

**Hasara:** uhusishaji wa mteja, IMSI/IMEI, minara ya simu na bili ni thabiti; muda mrefu wa ununuzi na gharama; hitilafu ya mtoa huduma/gateway; hakitoi kutokujulikana kwa mwendeshaji.

**Utaratibu:** (1) fanya mkataba wa APN kwa jina la shirika linalofanya tathmini; (2) ruhusu SIM zilizosajiliwa na viambishi awali vya gateway pekee; (3) ongeza uthibitishaji wa pande zote katika safu ya programu; (4) punguza njia za APN ziishie kwenye rendezvous na huduma za masasisho pekee; (5) jaribu kuondoa SIM, roaming, kutoka kwenye Internet ya umma na kufuta idhini; (6) fuatilia kumbukumbu za mtoa huduma na gateway; (7) ghairi au weka karantini kila SIM wakati wa kufunga kazi.

**Utambuzi:** orodha ya vifaa vya mtoa huduma na telemetry ya minara ya simu, mtiririko wa gateway ya APN, kutolingana kwa SIM/IMEI na rekodi za mali za biashara. **Nodi iliyotekwa:** SIM na modem hutambulisha mkataba hata hifadhi ikiwa imesimbwa; kwa hiyo ustahimilivu wa kutekwa humaanisha kusimamisha haraka na kutoa idhini finyu, si kukanusha.

## <span class="translation-source-anchor" id="long-range-point-to-point-wireless-bridge"></span>Kiungo cha redio cha masafa marefu cha point-to-point

**Mifumo ya utendaji:** Wi-Fi ya mwelekeo maalum au redio nyingine ya point-to-point yenye leseni/isiyo na leseni huunganisha maeneo mawili yaliyoidhinishwa na wamiliki, huku ufikiaji wa Internet ukiwa kwenye eneo la mbali. Inaweza kubadilisha mahali panapoonekana kwenye IP bila kutumia proxy ya kibiashara.

**Faida:** uwezo mkubwa wa upitishaji; haitegemei watoa huduma wa waya wa kati; RF na uelekezaji vinavyoweza kudhibitiwa; hufaa kwa kupima utenganishaji wa mitandao na ufuatiliaji wa maeneo ya mbali.

**Hasara:** mahitaji ya mwonekano wa moja kwa moja, masafa ya redio, mwenye jengo na kanuni; utoaji wa RF na vifaa vinavyotambulika kwa upekee; endpoints zote mbili ni ushahidi halisi; hali ya hewa/nguvu/mwelekeo huathiri uthabiti.

**Utaratibu:** (1) pata ruhusa iliyoandikwa kwa maeneo yote mawili na uthibitishe kanuni za masafa/nguvu; (2) kagua njia bila kusambaza nje ya vigezo vilivyoidhinishwa; (3) tumia usimbaji fiche uliothibitishwa na VLAN ya usimamizi; (4) zuia kiungo kwenye rendezvous inayomilikiwa au subnet ya majaribio; (5) jaribu uhamishaji wa kushindwa, mwelekeo, urejeshaji wa nguvu na udhibiti wa RF; (6) weka lebo na orodhesha redio zote mbili; (7) ziondoe na uthibitishe uwekaji upya wa usanidi baada ya zoezi.

**Utambuzi:** ukaguzi wa RF, uchanganuzi wa masafa, ukaguzi wa paa/eneo, MAC/OUI ya kiungo, trafiki ya usimamizi na kumbukumbu za kutoka Internet za eneo la mbali. **Nodi iliyotekwa:** usanidi hufichua peer yake na kikoa cha usimamizi; tumia sifa za kipekee za zoezi, usitumie akaunti binafsi za usimamizi na futa haraka ufunguo wa peer.

## <span class="translation-source-anchor" id="consented-cooperative-or-community-exit"></span>Relay ya hiari ya ushirikiano au jumuiya

**Mifumo ya utendaji:** watu wa kujitolea au mashirika washirika huendesha relay kwa kujua na chini ya sera iliyochapishwa. Trafiki hutoka kupitia kundi la pamoja la jumuiya, huku safu ya uratibu ikisimamia matumizi mabaya na kufuta idhini.

**Faida:** mitandao isiyo ya cloud iliyo tofauti; ridhaa iliyo wazi ni salama zaidi kuliko proxyware; utawala wa pamoja unaweza kusambaza uaminifu; hufaa kwa tafiti na uchunguzi wa ustahimilivu dhidi ya udhibiti wa maudhui.

**Hasara:** makundi madogo na rekodi za wanachama hupunguza kutokujulikana; waendeshaji wa exit hupokea malalamiko na huona metadata ya trafiki; washiriki hasidi, upatikanaji unaobadilika na tofauti za mamlaka.

**Utaratibu:** (1) chapisha sera ya matumizi yanayokubalika na uwekaji wa kumbukumbu; (2) pata ridhaa ya hiari iliyoeleweka kutoka kwa kila mwendeshaji; (3) toa utambulisho wa kipekee wa relay na weka mipaka ya lengwa/viwango; (4) toa utaratibu wa kushughulikia matumizi mabaya na kufuta idhini kwa hatua moja; (5) tuma trafiki iliyoidhinishwa pekee kwenye endpoints zinazomilikiwa wakati wa majaribio; (6) pima mabadiliko ya washiriki na uwezekano wa ulinganishaji; (7) ondoa relay kwa usafi ridhaa inapoisha.

**Utambuzi:** kumbukumbu za wanachama/control plane, vyeti vya relay, fingerprint ya programu inayofanana na tabia ya exit hutambulisha kundi. **Nodi iliyotekwa:** usanidi wa relay unaweza kutambulisha ushirikiano lakini haupaswi kuwa na utambulisho wa wateja; hifadhi uwajibikaji wa mteja-kwa-kipindi kwenye controller iliyoidhinishwa chini ya udhibiti wa ufikiaji.

## <span class="translation-source-anchor" id="ipv6-temporary-addresses-and-prefix-rotation"></span>Anwani za muda za IPv6 na mzunguko wa prefix

**Mifumo ya utendaji:** viendelezi vya faragha vya IPv6 huunda vitambulishi vya muda vya kiolesura ili anwani thabiti isitumike tena kwa kila muunganisho unaotoka. Mabadiliko ya prefix ya mtoa huduma yanaweza kuongeza mzunguko, lakini prefix iliyokabidhiwa, rekodi ya mteja na fingerprint ya safu za juu hubaki.<sup>[[21]](#references)</sup>

**Faida:** hupunguza ufuatiliaji wa muda mrefu wa kimyakimya kupitia kitambulishi thabiti cha kiolesura; imejengewa ndani kwenye mifumo mingi ya uendeshaji; haina gharama ya relay.

**Hasara:** haitoi kutokujulikana kwa chanzo; ISP na mtandao wa ndani bado wanajua prefix/kifaa; DNS, akaunti na hali ya kivinjari huunganisha vipindi; kubadilika kwa anwani hutatiza allowlists na uwekaji wa kumbukumbu.

**Utaratibu:** (1) kagua anwani za sasa thabiti na za muda kwenye mteja anayomilikiwa; (2) washa chaguo-msingi la anwani za faragha linaloungwa mkono na OS badala ya udanganyifu wa anwani wa wahusika wengine; (3) tuma maombi mara kwa mara kutoka kwa endpoint ya IPv6 inayomilikiwa katika vipindi tofauti vya uhai wa anwani; (4) thibitisha kuwa huduma zinazoingia zimefungwa kwenye anwani thabiti zilizokusudiwa pekee; (5) hifadhi kumbukumbu sahihi za DHCPv6/RA/neighbor na za endpoint; (6) jaribu tabia ya VPN/firewall kwa kila anwani ya IPv6.

**Utambuzi:** linganisha prefix iliyokabidhiwa, utambulisho wa safu ya 2, ugunduzi wa neighbor, akaunti na telemetry ya endpoint badala ya kuchukulia anwani moja kuwa kifaa kimoja. **Nodi iliyotekwa:** profaili za mtandao na vitambulishi vya kiolesura hubaki; anwani za muda huzuia kitambulishi kimoja cha kimyakimya, si uhusishaji wa kiuchunguzi.

## <span class="translation-source-anchor" id="tor-pluggable-transports-snowflake-webtunnel-obfs4-and-meek"></span>Usafirishaji unaoweza kubadilishwa wa Tor: Snowflake, WebTunnel, obfs4 na meek

**Mifumo ya utendaji:** usafirishaji unaoweza kubadilishwa hubadilisha jinsi muunganisho wa kwanza wa Tor unavyoonekana au jinsi unavyofikia bridge. Snowflake hutumia proxy za WebRTC za watu wa kujitolea za muda mfupi, WebTunnel hufanana na HTTPS ya kawaida, obfs4 hustahimili utambuzi rahisi wa itifaki na uchunguzi wa moja kwa moja, na meek huelekeza kupitia miundombinu ya wavuti inayoungwa mkono. Hizi ni njia za kuingia Tor za kukwepa udhibiti wa maudhui, si safu za ziada za kutokujulikana kutoka mwisho hadi mwisho.<sup>[[22]](#references)</sup>

**Faida:** hufaa wakati Tor ya moja kwa moja au relay zinazojulikana zimezuiwa; Snowflake huepuka anwani thabiti ya umma ya bridge; zimejumuishwa kwenye wateja wa Tor wanaodumishwa; lengwa bado hupokea sifa za kawaida za Tor.

**Hasara:** utendaji wa chini au unaobadilika; broker/front/bridge na mtandao wa ndani huona metadata tofauti; fingerprint za usafirishaji na vizuizi bado vinawezekana; proxy ya mtu wa kujitolea haichukui nafasi ya Tor na haipaswi kuaminiwa kwa plaintext ya programu.

**Utaratibu:** (1) sakinisha na uthibitishe Tor Browser rasmi au mteja wa Tor anayeungwa mkono; (2) chagua usafirishaji uliojengewa ndani kwenye Connection/Bridges; (3) unganisha tu kwenye ukurasa wa uchunguzi unaomilikiwa; (4) thibitisha kuwa ukurasa unaona Tor exit, si peer ya Snowflake/WebTunnel; (5) linganisha uanzishaji na utendaji; (6) shindwa kwa usafirishaji na uthibitishe kuwa mteja haujiunganishi kimyakimya moja kwa moja; (7) rudi kwenye usanidi wa kawaida unaoungwa mkono baada ya jaribio.

**Utambuzi:** mdhibiti wa maudhui anaweza kuchanganya orodha zinazoruhusu destinations, tabia ya TLS/WebRTC, ugunduzi wa broker na uchanganuzi wa mtiririko; endpoints hufichua usanidi wa Tor na usafirishaji. **OPSEC inayostahimili kutekwa:** tumia mteja wa kawaida, usinakili kamwe hali ya kivinjari binafsi ndani yake, na chukulia kuwa historia ya bridge/broker inaweza kurejeshwa. **Ufuatiliaji:** fuatilia kumbukumbu za uanzishaji wa Tor, majaribio yasiyotarajiwa ya DNS/miunganisho ya moja kwa moja na uchunguzi wa ukurasa unaomilikiwa upande wa controller; kushindwa kwa usafirishaji si uthibitisho wa kugunduliwa.

## <span class="translation-source-anchor" id="refraction-networking-or-decoy-routing"></span>Mitandao ya refraction au uelekezaji wa decoy

**Mifumo ya utendaji:** mwendeshaji wa mtandao mshirika hutambua ishara fiche katika trafiki inayoonekana kuelekezwa kwa decoy inayoruhusiwa na kuelekeza mtiririko kwenye proxy ya kukwepa vizuizi. Utekelezaji unahitaji miundombinu iliyo kwenye njia ya mtandao; si jambo ambalo mteja anaweza kuunda kwa kuchagua tu tovuti isiyo na madhara.<sup>[[23]](#references)</sup>

**Faida:** lengwa linaloonekana linaweza kuwa gumu kwa mdhibiti kulizuia bila madhara ya pembeni; hakuna haja ya kusambaza anwani ya umma ya bridge; hufaa kama modeli ya utafiti ya kukwepa vizuizi kwa usaidizi wa mtandao wa njia.

**Hasara:** ushiriki maalum wa ISP/usafirishaji; uwezekano wa utekelezaji na utendaji hutegemea uelekezaji; mtiririko kutoka kwa mteja hadi decoy na shughuli za upande wa proxy hubaki; mwangalizi wa kimataifa au mshirika anaweza kulinganisha muda.

**Utaratibu:** usitume ishara kupitia mitandao isiyohusika. Zalisha upya usanifu huo kwenye maabara iliyotengwa: (1) tengeneza maeneo ya majina ya mteja, router, decoy na proxy zinazomilikiwa; (2) tumia ombi la majaribio lenye tag isiyo na madhara; (3) ruhusu router inayomilikiwa kuelekeza tag hiyo pekee kwenye proxy; (4) weka kumbukumbu za tuples za kabla/baada ya uelekezaji na vitambulishi vya maombi; (5) linganisha mitiririko ya kawaida na iliyoashiriwa; (6) jaribu matokeo chanya ya uongo na uondoaji; (7) futa njia za maabara.

**Utambuzi:** waendeshaji wa mtandao walioidhinishwa wanaweza kukagua tofauti za uelekezaji, tabia isiyo ya kawaida ya client hello/tag na tofauti kati ya mitiririko ya decoy na back-end. **OPSEC inayostahimili kutekwa:** mteja wa utafiti anapaswa kuwa na funguo za majaribio na anwani za nyaraka pekee. **Ufuatiliaji:** linganisha maamuzi yaliyosainiwa ya router ya maabara na miwasilio ya proxy; usichunguze watoa huduma wa usafirishaji wa uzalishaji ili kubaini kama wamegundua uashiriaji.

## <span class="translation-source-anchor" id="content-addressed-gateway-or-cached-peer-retrieval"></span>Gateway ya maudhui yenye anwani ya maudhui au urejeshaji kutoka kwa peer iliyoakibishwa

**Mifumo ya utendaji:** gateway ya HTTP hurejesha kitambulishi cha maudhui cha IPFS (CID), ikiwezekana kutoka kwenye akiba yake au kwa peers, kisha hurudisha maudhui yanayoweza kuthibitishwa kwa mteja. Mchapishaji wa awali anaweza kuona gateway au peers wengine badala ya msomaji wa mwisho; gateway huona IP ya msomaji na CID iliyoombwa. Urejeshaji wa asili wa peer-to-peer humfichua mteja kwa peers na washiriki wa DHT/uelekezaji.<sup>[[24]](#references)</sup>

**Faida:** wachapishaji na wasomaji wanaweza kutenganishwa na akiba; maudhui yasiyobadilika yanaweza kuthibitishwa kwa hash; data iliyorudiwa hudumu hata host moja ikipotea; wateja wa HTTP hawahitaji stack ya asili ya peer.

**Hasara:** CID za umma na kumbukumbu za gateway hufichua mambo yanayovutia watumiaji; muda wa urejeshaji wa kwanza unaweza kuunganisha mchapishaji na msomaji; maudhui hasidi ya wavuti na hatari za same-origin za mtindo wa path; gateway za umma hutolewa kwa kadiri inavyowezekana na huzuia matumizi mabaya.

**Utaratibu:** (1) chapisha faili ya majaribio isiyo na madhara kwenye IPFS swarm binafsi inayomilikiwa au gateway inayomilikiwa; (2) rekodi CID yake; (3) irejeshe kupitia gateway tofauti ya HTTP inayomilikiwa kwa kutumia utenganishaji wa subdomain; (4) thibitisha baiti dhidi ya CID; (5) rudia baada ya kuweka kwenye akiba; (6) linganisha kumbukumbu za mchapishaji, peer na gateway; (7) ondoa pin na ufute maudhui ya majaribio muda wa kuhifadhi unapoisha.

**Utambuzi:** gateway huweka kumbukumbu ya chanzo/CID; miunganisho ya DHT na peer hufichua urejeshaji; historia ya endpoint na hash za faili hutambulisha maudhui. **OPSEC inayostahimili kutekwa:** usihifadhi ufunguo binafsi wa uchapishaji kwenye mteja wa eneo wa kusoma pekee na simba maudhui nyeti kwa njia fiche kabla ya kuyapa anwani ya maudhui. **Ufuatiliaji:** toa tahadhari kuhusu kuweka pin kusikotarajiwa, mabadiliko ya seti ya peers, maombi ya CID nje ya allowlist au arifa za akaunti ya gateway.

## <span class="translation-source-anchor" id="private-information-retrieval-service"></span>Huduma ya urejeshaji wa taarifa binafsi

**Mifumo ya utendaji:** Private Information Retrieval (PIR) humwezesha mteja kurejesha rekodi moja kutoka kwenye hifadhidata huku akificha kwa njia ya kriptografia faharasa iliyochaguliwa dhidi ya seva, chini ya modeli maalum ya tishio ya seva moja au seva nyingi. Hulinda uteuzi wa hoja kwa hifadhidata yenye mipaka; si ufikiaji wa jumla wa wavuti wala kutokujulikana kwa IP.<sup>[[25]](#references)</sup>

**Faida:** faragha imara ya maswali mahususi kwa programu; modeli ya uvujaji inayoweza kupimwa; inafaa kwa saraka za funguo, orodha za vizuizi au hifadhidata ndogo za umma; inaweza kupunguza haja ya kufichua maneno halisi ya utafutaji.

**Hasara:** gharama ya ziada ya ukokotoaji/upitishaji data; seva hujifunza muda wa muunganisho/IP isipounganishwa na relay; toleo la seti ya data, ukubwa wa jibu na hali ya programu vinaweza kutenganisha watumiaji katika makundi; ukomavu wa utekelezaji hutofautiana.

**Utaratibu:** (1) tekeleza utekelezaji wa PIR uliokaguliwa dhidi ya hifadhidata sintetiki inayomilikiwa; (2) chapisha toleo la seti ya data na vigezo; (3) pata faharasa kadhaa kupitia maombi yenye ukubwa unaofanana; (4) thibitisha usahihi ndani ya kifaa; (5) linganisha kumbukumbu za seva na uthibitishe kuwa faharasa haipo; (6) jaribu majibu hasidi/yaliyokatizwa na kutolingana kwa matoleo; (7) andika dhana halisi ya faragha badala ya kuiita kuvinjari bila kujulikana.

**Ugunduzi:** mitandao huona matumizi ya huduma na kiasi cha data; telemetry ya endpoint hufichua mteja na matumizi ya rekodi ya mwisho; seva iliyodukuliwa inaweza kubadilisha seti za data au muda. **OPSEC inayostahimili kunaswa:** hifadhi tu vigezo vya hifadhidata ya umma na kache yenye kikomo kwenye mteja. **Ufuatiliaji:** thibitisha mizizi ya seti ya data iliyotiwa sahihi, maumbo ya maombi yasiyobadilika, mabadiliko ya kiwango cha hitilafu na mabadiliko ya funguo za seva.

## <span class="translation-source-anchor" id="constrained-server-side-fetcher-preview-or-rendering-service"></span>Kichota data cha upande wa seva chenye vizuizi, huduma ya onyesho la awali au uwasilishaji

**Mbinu:** huduma ya mbali huchota au kutoa URL na kurudisha picha ya skrini, metadata au maudhui yaliyosafishwa. Lengwa huona anwani ya kichota data; huduma huona mwombaji, URL na matokeo. Kutumia vibaya roboti za onyesho la awali la viungo, vichanganuzi vya usalama au vichota URL vya wahusika wengine si matumizi ya proksi yaliyoidhinishwa.

**Faida:** hutenga maudhui tendaji na kituo cha kazi; lengwa hupokea alama ya kichota data inayodhibitiwa; inaweza kuweka vikomo vya aina ya faili, ukubwa, lengwa na uwasilishaji; mazingira ya utekelezaji yanayoweza kutupwa.

**Hasara:** huduma ina ufahamu kamili wa ombi; rekodi za akaunti/API/malipo; hatari ya SSRF na utoaji wa data nje; hati, uthibitishaji na tovuti shirikishi huenda zisifanye kazi; URL za kipekee huhusisha mwombaji na uchotaji.

**Utaratibu:** (1) tekeleza kichota data kinachomilikiwa na shirika chenye orodha kali ya ruhusa ya vikoa vya majaribio vinavyomilikiwa; (2) zuia anwani za faragha, za kiungo cha ndani, za metadata na zinazoelekezwa upya kwenda kwenye anwani zisizoidhinishwa; (3) weka vikomo vya mbinu, uelekezaji upya, baiti na muda wa uwasilishaji; (4) ondoa vitambulisho vya kuingia/vikuki; (5) wasilisha URL inayomilikiwa; (6) linganisha kumbukumbu za mwombaji, kichota data na lengwa; (7) haribu mfano wa uwasilishaji na hifadhi ukaguzi mkuu kulingana na sera.

**Ugunduzi:** lengwa huona ASN/alama ya huduma; kumbukumbu za mtoa huduma na kidhibiti huunganisha mwombaji na URL; michakato ya endpoint/wito wa API huonyesha uwasilishaji. **OPSEC inayostahimili kunaswa:** tumia tokeni moja ya mradi ya muda mfupi isiyo na mamlaka ya kwenda kwenye lengwa lolote kiholela. **Ufuatiliaji:** toa tahadhari kwa kukataliwa kwa orodha ya ruhusa, ukiukaji wa uelekezaji upya, uchotaji usio na kitambulisho cha kazi ya kidhibiti na notisi za matumizi mabaya ya mtoa huduma.

## <span class="translation-source-anchor" id="anycast-rendezvous-pool"></span>Bwawa la rendezvous la Anycast

**Mbinu:** nodi nyingi zinazodhibitiwa na shirika hutangaza au kuweka mbele anwani moja thabiti ya huduma, na uelekezaji huchagua mfano ulio karibu. Anycast huboresha upatikanaji na kumficha mteja seva-tanzu mahususi, lakini mwendeshaji bado hudhibiti mifano yote na anwani ya huduma ni thabiti.<sup>[[26]](#references)</sup>

**Faida:** njia ya kuingilia ya kikanda inayostahimili hitilafu; hakuna haja ya kusanidi upya eneo wakati mfano mmoja unaposhindwa; usambazaji wa DDoS/mzigo; sera kuu inaweza kuhamisha vipindi kati ya nodi zinazojulikana.

**Hasara:** rekodi za BGP/CDN na mtoa huduma hutambua shirika; mabadiliko ya njia yanaweza kuvunja vipindi vinavyohifadhi hali; ufuatiliaji hutofautiana kulingana na eneo la mteja; anwani moja thabiti huzuiwa au kuunganishwa kwa urahisi kwenye makundi ya sifa.

**Utaratibu:** tumia mradi wa shirika unaoungwa mkono na mtoa huduma au maabara ya uelekezaji iliyotengwa: (1) tekeleza endpoint mbili zinazofanana za afya zilizothibitishwa; (2) weka wazi anwani moja ya huduma iliyorekodiwa; (3) hifadhi hali ya kipindi kwenye broker badala ya ukingo; (4) ondoa tangazo la nodi moja na uthibitishe muunganisho upya; (5) jaribu uthabiti wa cheti, sera na kumbukumbu; (6) toa tahadhari kuhusu asili/eneo lisiloidhinishwa; (7) ondoa matangazo na vitambulisho wakati wa kufunga kazi.

**Ugunduzi:** BGP/RPKI/historia, upangaji wa mtoa huduma, vyeti na tabia ya huduma inayofanana hutambua bwawa. **OPSEC inayostahimili kunaswa:** ukingo huhifadhi utambulisho wa huduma ya kikanda pekee na hauna ufunguo wa mwendeshaji au wa kusajili kundi zima la vifaa. **Ufuatiliaji:** kagua kila eneo kutoka kwa vichunguzi vilivyoidhinishwa, linganisha asili ya njia na digest ya usanidi, na chukulia asili isiyotarajiwa kama tukio.

## <span class="translation-source-anchor" id="quic-migration-and-multipath-tcp-continuity"></span>Uendelezaji wa QUIC na mwendelezo wa Multipath TCP

**Mbinu:** vitambulisho vya muunganisho vya QUIC vinaweza kudumisha kipindi cha mteja wakati wa kubadilika kwa NAT au mabadiliko ya anwani; Multipath TCP inaweza kusafirisha mtiririko mmoja wa baiti unaotegemewa kupitia vijitiririko vidogo vingi. Huboresha mwendelezo wakati wa kuhama kati ya Wi-Fi/mtandao wa simu, lakini huonyesha njia za zamani na mpya kwa rika lilelile na zinaweza kurahisisha zaidi uhusishaji kati ya njia.<sup>[[27]](#references)</sup>

**Faida:** urejeshaji wa haraka wakati wa mabadiliko ya uplink; kipindi cha programu hakihitaji kuanza upya; MPTCP inaweza kuchanganya ustahimilivu na upitishaji data; ni muhimu kwa nodi za uwandani zilizoidhinishwa.

**Hasara:** si kutokujulikana; rika huona uhamaji/vijitiririko vidogo; vitambulisho vya muunganisho na trafiki ya wakati mmoja huunganisha njia; usaidizi wa middlebox/mtoa huduma hutofautiana; rekodi nyingi za watoa huduma huongeza ufichuzi.

**Utaratibu:** (1) washa usafirishaji unaotumika kati ya mteja wa uwandani unaomilikiwa na rendezvous pekee; (2) thibitisha programu bila kutegemea IP; (3) anza uhamishaji wenye kikomo kupitia Wi-Fi iliyoidhinishwa; (4) hamia kwenye mtandao wa simu wa shirika; (5) thibitisha uthibitishaji wa njia, uadilifu wa data na kutokuwepo kwa njia mbadala ya moja kwa moja/isiyo wazi; (6) jaribu muda wa kutotumika na kurejea; (7) hifadhi kumbukumbu za broker za kila mabadiliko ya njia.

**Ugunduzi:** rika huona moja kwa moja uhamaji wa anwani au vijitiririko vidogo vya MPTCP; watoa huduma wa ufikiaji huona sehemu zao; vitambulisho vya muunganisho, utambulisho wa TLS na muda huunganisha vyote. **OPSEC inayostahimili kunaswa:** hifadhi nyenzo za kipindi zilizofungamanishwa na kifaa pekee na muda wa hali inayoweza kurejeshwa uwe mfupi. **Ufuatiliaji:** toa tahadhari kwa mabadiliko ya njia yasiyowezekana, mitandao isiyoidhinishwa ya wakati mmoja, dhoruba za uhamaji na urejeshaji wa kipindi baada ya kuwekwa karantini.

## <span class="translation-source-anchor" id="managed-cicd-or-ephemeral-automation-runner-egress"></span>Egress ya CI/CD inayosimamiwa au runner ya otomatiki ya muda mfupi

**Mbinu:** mtiririko wa kazi unaomilikiwa na shirika hutekeleza ukaguzi wa mtandao wenye kikomo kwenye runner iliyopangishwa. Lengwa huona anwani ya runner ya wingu huku mfumo ukihifadhi utambulisho wa hazina, mhusika, mtiririko wa kazi, tokeni, kumbukumbu na malipo. Huku ni utekelezaji wa mbali wenye egress inayoweza kuhusishwa na mhusika, si kutokujulikana kwa mtoa huduma.<sup>[[28]](#references)</sup>

**Faida:** mazingira safi yanayoweza kutupwa; ufafanuzi wa kazi unaoweza kurudiwa; hakuna muunganisho unaoingia; inafaa kwa ukaguzi wa upatikanaji uliosambazwa kijiografia; ukaguzi thabiti wa kidhibiti.

**Hasara:** jukwaa na shirika hutambua mwanzilishi; tokeni pana za mtiririko wa kazi na maombi ya kuvuta yasiyoaminika ni hatari; sifa ya IP ya pamoja; kumbukumbu/vitu vya matokeo vinaweza kuhifadhi siri au data ya lengwa.

**Utaratibu:** (1) tengeneza hazina ya shirika ya faragha na mazingira ya tathmini; (2) ruhusu kazi zisizo na madhara tu, zisizobadilika na zilizoidhinishwa kwa mikono, dhidi ya endpoint zinazomilikiwa; (3) tumia ruhusa za mtiririko wa kazi zilizo za chini kabisa na za kusoma tu, bila siri za uzalishaji; (4) endesha ukaguzi; (5) linganisha kumbukumbu za mtiririko wa kazi, mtoa huduma na lengwa; (6) thibitisha kuwa vitu vya matokeo havina vitambulisho vya kuingia; (7) futa tokeni ya mazingira na hifadhi ukaguzi unaohitajika.

**Ugunduzi:** ukaguzi wa mtoa huduma na kumbukumbu za mtiririko wa kazi hutoa uhusishaji wa moja kwa moja; malengo hutambua ASN/masafa ya runner na muundo thabiti wa maombi. **OPSEC inayostahimili kunaswa:** usiweke kamwe siri za kifaa cha uwandani, utiaji sahihi, pochi au msimamizi wa wingu kwenye vigezo vya runner. **Ufuatiliaji:** hitaji idhini ya tawi/mazingira na toa tahadhari kuhusu mabadiliko ya mtiririko wa kazi, utekelezaji wa fork, usomaji wa siri na malengo yasiyotarajiwa.

## <span class="translation-source-anchor" id="non-ip-local-first-hop-to-an-owned-gateway"></span>Njia ya kwanza ya ndani isiyotumia IP kwenda kwenye lango linalomilikiwa

**Mbinu:** Bluetooth mesh, Wi-Fi Aware/Direct, redio yenye matumizi madogo ya nishati au kiungo cha serial/optical husafirisha ujumbe wenye kikomo kutoka kwenye kihisi kilicho karibu hadi kwenye lango la Intaneti lililoidhinishwa na mmiliki. Kifaa cha uwandani chenyewe hakina njia ya Intaneti; lango pekee ndilo linalotoa egress. Masafa ya redio na vikomo vya itifaki hufanya huu kuwa usanifu wa telemetry/kuhifadhi na kusambaza, si Intaneti shirikishi isiyojulikana.

**Faida:** huondoa mpororo wa itifaki ya Intaneti na vitambulisho vya kuingia kwenye kifaa kidogo zaidi cha uwandani; matumizi madogo ya nishati; lango huweka sera kuu; linaweza kuvuka maeneo ya muda yasiyo na huduma.

**Hasara:** ugunduzi wa RF/kimwili, uoanisha na vitambulisho vya vifaa; kipimo data na masafa madogo; lango bado huunganisha ujumbe wote; vizuizi vya masafa na usimbaji fiche hutofautiana; kunaswa kunaweza kufichua data iliyo kwenye foleni.

**Utaratibu:** (1) pata idhini ya eneo na matumizi ya masafa; (2) oanisha kihisi kimoja kinachomilikiwa na lango moja linalomilikiwa kwa kutumia funguo za kipekee; (3) fafanua aina za ujumbe zenye ukubwa usiobadilika zilizotiwa sahihi, TTL na kiwango; (4) usipe kihisi njia chaguomsingi ya IP; (5) ruhusu lango kusambaza tu kwa mkusanyaji data anayemilikiwa; (6) jaribu uchezaji upya, kupotea kwa masafa na hitilafu ya lango; (7) orodhesha na kurejesha vifaa vyote viwili.

**Ugunduzi:** uchunguzi wa RF, hifadhidata ya uoanishaji, ukaguzi wa kimwili na kumbukumbu za mchakato/mtiririko wa lango hufichua njia. **OPSEC inayostahimili kunaswa:** kihisi huhifadhi ufunguo wake wa jozi pekee na foleni fiche yenye kikomo, wala kamwe vitambulisho vya mwendeshaji, Wi-Fi, mtandao wa simu au kidhibiti. **Ufuatiliaji:** toa tahadhari kuhusu rika jipya, kurudi nyuma kwa mfuatano, hitilafu ya ufunguo, kiwango kisicho cha kawaida cha RF na ujumbe unaofika kupitia lango lisilosajiliwa.

## <span class="translation-source-anchor" id="capturecompromise-exposure-matrix"></span>Matriki ya ufichuzi wa kunaswa/kuingiliwa

Jedwali hili hutumia ukaguzi wa ustahimilivu wa kunaswa kwa kila kundi lililo hapo juu. “Punguza” humaanisha kupunguza siri na eneo la athari kwenye rasilimali zilizoidhinishwa; kamwe haimaanishi kufuta ushahidi au kujificha dhidi ya uchunguzi.

| Familia ya mbinu | Endpoint/relay iliyokamatwa inaweza kufichua | Udhibiti wa chini kabisa ulioidhinishwa |
|---|---|---|
| NAT/CGNAT, Wi-Fi ya umma, rauta ya usafiri | mitandao inayojulikana, historia ya DHCP/portal, MAC, rika la handaki | kifaa tofauti cha shirika; MAC ya faragha inapoungwa mkono; hakuna akaunti binafsi; orodha ya vifaa ya kidhibiti |
| VPN, VPS, HTTP/SOCKS/SSH, njia nyingi | mtoa huduma/majina ya host, funguo, njia, kumbukumbu na hop jirani | utambulisho mmoja kwa kila kazi; TTL fupi; njia finyu; kubatilisha kupitia broker; hakuna funguo kuu |
| OHTTP/ODoH, MASQUE, relay ya watoa huduma tofauti | usanidi wa relay/lango, vitambulisho vya programu na maombi yaliyowekwa kwenye kache | punguza vitambulisho vya malipo; funga kwenye usanidi ulioidhinishwa; kache yenye kikomo; njia mbadala ya moja kwa moja izuiwe kabisa |
| Tor, daraja, huduma ya onion, I2P, mixnet, GNUnet | programu iliyosakinishwa, nyenzo za daraja/onion, hali ya ndani na historia ya rika | mteja sanifu; funguo tofauti za huduma; hali fiche na ndogo; zungusha utambulisho wa huduma ulioathiriwa |
| Kivinjari cha mbali/VDI/host ya kurukia | tokeni ya eneo la kazi, ubao wa kunakili/faili na mpangaji wa mbali | MFA inayostahimili wizi wa hadaa kwenye lango; njia za uhamishaji zimezimwa; kubatilisha kipindi haraka |
| Mtandao wa simu, setilaiti, APN binafsi | SIM/eSIM, utambulisho wa IMEI/terminal, mtoa huduma na eneo la takriban | mkataba wa shirika; hakuna kuwepo pamoja na matumizi binafsi; sera finyu ya APN/overlay; utaratibu wa kusimamisha huduma kwa mtoa huduma |
| Proksi ya makazi/ushirika, maabara ya ORB | utambulisho wa wakala, kidhibiti/hop inayofuata, trafiki iliyowekwa kwenye kache | nodi zilizoidhinishwa/zinazomilikiwa tu; wakala aliyetiwa sahihi; kitambulisho kwa kila nodi; ramani ya washiriki ihifadhiwe na kidhibiti |
| CDN/fronting, fast flux, serverless | mpangaji/asili/usanidi, tokeni za API, marejeo ya utekelezaji na malipo | mradi maalum; jukumu lenye ruhusa ndogo kabisa; tokeni ya utekelezaji ya muda mfupi; ukaguzi wa mtoa huduma uhifadhiwe katikati |
| Dead drop, kisanduku cha barua cha pull, uhifadhi-na-usambazaji | majina ya vitu, foleni, kazi/matokeo yaliyowekwa kwenye kache na data ya utunzaji | kazi zilizotiwa sahihi zenye mipaka; TTL; kache fiche; utambulisho tofauti wa mtayarishaji; kumbukumbu za seva zisizobadilika |
| Drop, jirani wa karibu, daraja la masafa marefu | serial/redio/SSID/rika, ufunguo wa kifaa, mabaki ya uwekaji halisi | uwekaji wa maandishi; utambulisho wa kifaa wa kipekee; hakuna siri ya mwendeshaji; telemetry ya kuingiliwa/hali; batilisha na kurejesha |
| TURN, overlay ya kurudi nyuma, uplink mbili | realm/broker, kitambulisho cha kifaa, rika/njia na wasifu wa uplink | huduma finyu ya trafiki inayotoka pekee; kitambulisho cha kifaa cha muda mfupi; kuingia kwa mwendeshaji kwa kujitegemea; njia zifeli kwa usalama |
| Anwani za muda za IPv6 | wasifu, historia ya kiambishi awali na hali ya endpoint/programu | zichukulie kama hatua ya kuzuia ufuatiliaji pekee; hifadhi kumbukumbu za mtandao; ziunganishe na utenganishaji wa endpoint |
| Usafirishaji unaoweza kubadilishwa/maabara ya refraction | mipangilio ya daraja/broker/decoy, hali ya Tor na funguo za utafiti | mteja sanifu au maabara iliyotengwa; hakuna hali ya kivinjari binafsi; hakuna ishara za uzalishaji |
| IPFS/PIR/kichota data | CID/hoja iliyoombwa na mteja, maudhui yaliyowekwa kwenye kache, lango au tokeni ya huduma | kache fiche yenye kikomo; vigezo vya umma pekee; tokeni ya huduma iliyoruhusiwa kwa muda mfupi |
| Anycast/QUIC/MPTCP | nodi za huduma, vitambulisho vya muunganisho, hali inayoweza kurejeshwa na kila njia inayojulikana | utambulisho wa kikanda pekee; muda mfupi wa kurejesha kipindi; kubatilisha njia/vipindi kupitia kituo kikuu |
| Runner ya CI/CD inayosimamiwa | hazina, mtiririko wa kazi, tokeni ya mtoa huduma, kumbukumbu na vitu vya matokeo | mtiririko wa kazi wenye ruhusa ndogo kabisa; hakuna siri za uzalishaji/uwandani/pochi; idhini ya mazingira |
| Njia ya ndani isiyotumia IP | rika la redio, ufunguo wa jozi, ujumbe ulio kwenye foleni na utambulisho wa lango | ufunguo wa jozi wa kipekee; muundo thabiti wa ujumbe; hakuna kitambulisho cha Wi-Fi/mtandao wa simu/mwendeshaji |

## <span class="translation-source-anchor" id="monitoring-possible-discovery-for-every-access-family"></span>Ufuatiliaji wa uwezekano wa kugunduliwa kwa kila familia ya ufikiaji

Hakuna jaribio la upande wa mteja linalothibitisha kuwa mchunguzi au mlinzi anafuatilia. Fuatilia mabadiliko katika mifumo inayomilikiwa na kazi, yathibitishe kwa kidhibiti/mteja, na usimame badala ya kuchunguza wanaokuchunguza. Safu zilizo hapa chini zinajumuisha kila mbinu iliyo hapo juu; zichanganye na [hali za tahadhari za nodi za uwandani na utaratibu wa kukabiliana](capture-resilient-authorized-field-nodes.md#monitoring-for-discovery-loss-or-compromise).

| Mbinu zilizojumuishwa | Ishara salama za upande wa kidhibiti | Sharti la kuweka karantini/kusimamisha |
|---|---|---|
| NAT/CGNAT, Wi-Fi ya umma/ya wageni, rauta ya usafiri, mtandao wa simu/eSIM, setilaiti, APN binafsi | ukodishaji/sesheni ya portal/mtoa huduma, tuple ya umma, mabadiliko ya BSSID/seli/njia, notisi ya mtoa huduma | mtandao/SIM/kifaa kisichoidhinishwa, kuhamishwa kusikoelezeka au ongezeko la hatua za mtoa huduma/SOC |
| VPN/VPS, HTTP/SOCKS/SSH, njia nyingi, proksi ya makazi/ushirika | uthibitishaji wa rika, hali ya handaki, uvujaji wa njia/DNS, tukio jipya la msimamizi/API, malalamiko | kitambulisho kilichorudiwa/kuibiwa, msimamizi asiyejulikana, njia mbadala ya moja kwa moja au egress iliyo nje ya wigo |
| OHTTP/ODoH/ECH, MASQUE, relay ya watoa huduma tofauti, TURN | mgao wa relay/lango, toleo la ufunguo/usanidi, muunganisho wa moja kwa moja usiotumika, kiwango cha hitilafu/uchezaji upya | kutolingana kwa ufunguo, njia mbadala ya moja kwa moja, realm/rika isiyojulikana au notisi ya matumizi mabaya ya mtoa huduma |
| Tor Browser, madaraja, Snowflake/WebTunnel/obfs4/meek, VPN±Tor, huduma ya onion | hali ya kuanzisha, hitilafu ya saketi, afya ya maelezo ya onion/huduma na ukurasa wa canary unaomilikiwa | matumizi ya akaunti binafsi kuvuka mipaka, muunganisho usiotarajiwa usiotumia Tor au ufunguo wa huduma ulioathiriwa |
| I2P, mixnet, GNUnet, mesh/kuhifadhi-na-kusambaza, njia ya ndani isiyotumia IP | seti ya rika, umri/mfuatano wa foleni, kuwasili kwenye lango, uhusiano wa redio na hash ya maudhui | rika/lango lisilojulikana, kurudi nyuma kwa mfuatano, maudhui yasiyoidhinishwa au rekodi ya utunzaji iliyokosekana |
| Kivinjari cha mbali/VDI/host ya kurukia, runner ya CI/CD, serverless | kipindi cha IdP, mabadiliko ya mtiririko wa kazi/picha/usanidi, matumizi mapya ya tokeni, ukaguzi wa vitu vya matokeo/uhamishaji na wingu | kuingia/uhariri wa mtiririko wa kazi usiojulikana, usomaji wa siri, lengwa lisilotarajiwa au kupandishwa kwa jukumu la mradi |
| Maabara ya ORB, fast flux/DGA, CDN/fronting, dead drop/kisanduku cha barua cha pull | orodha ya nodi zinazomilikiwa, ufikiaji wa DNS/ukingo/kitu, grafu ya kidhibiti, sahihi ya kazi na TTL | nodi/asili/mwandikaji wa kitu asiyejulikana, kazi isiyotiwa sahihi/iliyochezwa upya, topolojia kutoka nje ya maabara |
| Drop/daraja la jirani wa karibu/masafa marefu/overlay ya trafiki inayotoka/uplink mbili | heartbeat iliyotiwa sahihi, hash ya kuwasha/usanidi, hali ya kifuniko, muktadha wa AP/swichi, utambulisho ulionakiliwa | nodi iliyohamishwa/kufunguliwa, kuwasha/hash/njia isiyotarajiwa, matumizi ya sentinel au ripoti ya eneo |
| Anwani za muda za IPv6, uhamaji wa QUIC, MPTCP | kiambishi awali kilichokabidhiwa, kitambulisho cha muunganisho/vijitiririko vidogo, uthibitishaji wa njia na kipindi cha broker | uhamaji usiowezekana, njia zisizoidhinishwa za wakati mmoja au urejeshaji wa kipindi baada ya kubatilishwa |
| IPFS/kache, PIR, kichota data chenye vizuizi | CID/umbo la hoja/toleo la mzizi, mabadiliko ya rika/lango, uelekezaji upya/kukataliwa kwa orodha ya ruhusa | pin/hoja/lengwa lisilotarajiwa, mzizi wa seti ya data usiotiiwa sahihi au notisi ya matumizi mabaya ya mtoa huduma |
| Maabara ya uelekezaji wa refraction/decoy, rendezvous ya Anycast | uamuzi wa uelekezaji kando unaomilikiwa, kuwasili kwa proksi, asili ya BGP/RPKI, digest ya usanidi wa kikanda | ishara ya njia ya uzalishaji, asili ya njia isiyojulikana, kutolingana kwa eneo/usanidi |

## <span class="translation-source-anchor" id="choosing-and-testing-a-path"></span>Kuchagua na kujaribu njia

1. Taja mchunguzi unayetaka kumwondoa na data unayotaka kuficha.
2. Chagua familia isiyo changamani zaidi inayomwondoa.
3. Chora wachunguzi wa chanzo, kiingilio, njia ya kupita, njia ya kutoka, DNS, akaunti na malipo.
4. Tumia utambulisho tofauti wa endpoint/programu.
5. Thibitisha IPv4, IPv6, DNS, WebRTC/kukwepa kwa programu na mwonekano wa lengwa.
6. Vunja kila hop na uthibitishe kuwa hitilafu inafungwa kwa usalama.
7. Linganisha kumbukumbu za kila kipengele unachodhibiti.
8. Rekodi mabaki ya miunganiko ya muda, mtoa huduma, endpoint na kimwili.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [EFF — Kuchagua VPN inayokufaa](https://ssd.eff.org/module/choosing-vpn-thats-right-you)
- [2] [RFC 9458 — HTTP Isiyojulikana](https://www.rfc-editor.org/rfc/rfc9458.html)
- [3] [RFC 9298 — Kuelekeza UDP kupitia HTTP](https://www.rfc-editor.org/rfc/rfc9298.html) and [RFC 9484 — Proxying IP in HTTP](https://www.rfc-editor.org/rfc/rfc9484.html)
- [4] [Tor Project — Ulinzi wa Tor](https://support.torproject.org/about-tor/introduction/protections/) and [Tor specification introduction](https://spec.torproject.org/intro/)
- [5] [Tor Project — Kuondoa vizuizi vya Tor](https://support.torproject.org/tor-browser/circumvention/unblocking-tor/)
- [6] [Tor Project — Kutumia Tor Browser pamoja na VPN](https://support.torproject.org/tor-browser/general/vpn-with-tor/)
- [7] [Tor Project — Muhtasari wa huduma za Onion](https://community.torproject.org/onion-services/overview/)
- [8] [I2P — Muundo wa tishio](https://www.i2p.net/en/docs/overview/threat-model/)
- [9] [Katzenpost — Muundo wa tishio](https://katzenpost.network/docs/threat_model/)
- [10] [GNUnet — Kushiriki faili bila kujulikana](https://docs.gnunet.org/master/users/fs.html) and [GNUnet VPN limitations](https://docs.gnunet.org/latest/users/vpn.html)
- [11] [RFC 9230 — DoH Isiyojulikana](https://www.rfc-editor.org/rfc/rfc9230.html) and [RFC 9849 — Encrypted Client Hello](https://www.rfc-editor.org/rfc/rfc9849.html)
- [12] [Usalama wa Majukwaa ya Apple — Usalama wa iCloud Private Relay](https://support.apple.com/guide/security/secad8ce3233/web)
- [13] [GSMA — Usajili wa lazima wa SIM](https://www.gsma.com/solutions-and-impact/connectivity-for-good/mobile-for-development/programme/digital-identity/mandatory-sim-registration-policy-and-regulatory-perspectives-in-the-absence-of-data-protection-laws/)
- [14] [Kaspersky Securelist — Satellite Turla](https://securelist.com/satellite-turla-apt-command-and-control-in-the-sky/72081/)
- [15] [Google Cloud/Mandiant — Wahusika wa ujasusi wanaohusishwa na China wanatumia mitandao ya ORB](https://cloud.google.com/blog/topics/threat-intelligence/china-nexus-espionage-orb-networks)
- [16] [MITRE ATT&CK — Kuficha kikoa cha mbele (T1090.004)](https://attack.mitre.org/techniques/T1090/004/)
- [17] [MITRE ATT&CK — Fast Flux DNS (T1568.001)](https://attack.mitre.org/techniques/T1568/001/)
- [18] [Volexity — Shambulio la Jirani wa Karibu](https://www.volexity.com/blog/2024/11/22/the-nearest-neighbor-attack-how-a-russian-apt-weaponized-nearby-wi-fi-networks-for-covert-access/)
- [19] [RFC 8656 — Uvukaji kwa Kutumia Relay kuzunguka NAT (TURN)](https://www.rfc-editor.org/rfc/rfc8656.html)
- [20] [WireGuard — Mwanzo wa Haraka: Kudumisha Uvukaji wa NAT na Firewall](https://www.wireguard.com/quickstart/)
- [21] [RFC 8981 — Viendelezi vya Anwani za Muda kwa Usanidi Otomatiki wa Anwani Isiyo na Hali katika IPv6](https://www.rfc-editor.org/rfc/rfc8981.html)
- [22] [Tor Project — Usafirishaji unaoweza kubadilishwa na madaraja](https://support.torproject.org/tor-browser/circumvention/unblocking-tor/) and [Using Snowflake](https://support.torproject.org/anti-censorship/how-can-i-use-snowflake/)
- [23] [Refraction Networking — Utafiti wa mradi na utekelezaji](https://refraction.network/) and [Running Refraction Networking for Real](https://refraction.network/papers/deployment-pets20.pdf)
- [24] [IPFS — Dhana za HTTP Gateway na mzunguko wa ombi](https://docs.ipfs.tech/concepts/ipfs-gateway/)
- [25] [IETF PEARG — Muhtasari wa Urejeshaji wa Taarifa Binafsi](https://datatracker.ietf.org/meeting/121/materials/slides-121-pearg-call-me-by-my-name-simple-practical-private-information-retrieval-for-keyword-queries-00)
- [26] [RFC 4786 — Uendeshaji wa Huduma za Anycast](https://www.rfc-editor.org/rfc/rfc4786.html)
- [27] [RFC 9000 — Uhamishaji wa muunganisho wa QUIC](https://www.rfc-editor.org/rfc/rfc9000.html) and [RFC 8684 — Multipath TCP](https://www.rfc-editor.org/rfc/rfc8684.html)
- [28] [GitHub — Marejeleo ya runners zinazopangishwa na GitHub](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
{{#include ../banners/hacktricks-training.md}}
