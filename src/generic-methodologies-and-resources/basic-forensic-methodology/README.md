# <span class="translation-source-anchor" id="basic-forensic-methodology"></span>Mbinu za Msingi za Uchunguzi wa Kiforensiki

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>Chagua kulingana na aina ya ushahidi

Tumia sehemu ya **Uchunguzi wa Kidijitali** katika urambazaji wa kitabu, au chagua mahali pa kuanzia kulingana na ushahidi ulionao. Sehemu zilizo hapa chini pia zina viungo vya mabaki mahususi ya mifumo na uchanganuzi wa programu hasidi.

| Ushahidi au kazi | Anzia hapa |
| --- | --- |
| Kifaa au taswira ya diski ya kupata | [Upatikanaji na uthibitishaji wa taswira](image-acquisition-and-mount.md#acquisition) |
| Taswira ya kupachika kwa uchunguzi | [Kupachika taswira na kushughulikia mifumo ya faili hasidi](image-acquisition-and-mount.md#mount) |
| Kupata kumbukumbu ya mfumo unaoendesha | [Njia za kuanzisha upatikanaji wa kumbukumbu kwa kila jukwaa](memory-dump-analysis/README.md#choose-by-evidence-or-task) |
| Taswira ya kumbukumbu | [Uchanganuzi wa dump ya kumbukumbu na Volatility](memory-dump-analysis/README.md#volatility) |
| Dump ndogo ya hitilafu | [Ukaguzi wa ripoti za hitilafu za minidump](memory-dump-analysis/README.md#mini-dump-crash-report) |
| Kinasa cha mtandao | [Ukaguzi wa PCAP na utoaji wa taarifa](pcap-inspection/README.md#extract-information) |
| Kumbukumbu za Zeek | [Uchanganuzi wa kumbukumbu za miunganisho na DNS za Zeek](network-log-analysis.md#connection-durations-counts-and-beacons) |
| Ushahidi wa mfumo wa faili, programu, au sajili ya Windows | [Katalogi ya mabaki ya Windows](windows-forensics/README.md#choose-by-evidence-type) |
| Kumbukumbu za matukio za Windows (EVTX) | [Mahali pa kumbukumbu, vitazamaji, na uchanganuzi wa matukio](windows-forensics/windows-event-logs.md#log-locations-and-viewers) |
| Kumbukumbu za mfumo/uthibitishaji na historia za Linux | [Faili za kumbukumbu za Linux na data za historia](linux-log-analysis.md#system-and-authentication-log-files) |
| Jalada za systemd za Linux au rekodi za ukaguzi | [Uhifadhi wa jarida, ukaguzi bila mtandao na uchujaji](linux-log-analysis.md#systemd-journal-triage-journalctl); [uhusishaji wa auditd na utafutaji kwa kutumia funguo](linux-log-analysis.md#audit-framework-triage-auditd) |
| Mabadiliko ya faili au tofauti na hali ya msingi | [Ufuatiliaji wa uadilifu wa faili (FIM) na ulinganishaji na hali ya msingi](file-integrity-monitoring.md#baseline) |
| Mabaki yaliyorejeshwa ya programu au umbizo la faili | [Ukaguzi mahususi wa programu na aina ya faili](specific-software-file-type-tricks/README.md) |

## <span class="translation-source-anchor" id="creating-and-mounting-an-image"></span>Kuunda na Kuweka Picha ya Diski


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/image-acquisition-and-mount.md
{{#endref}}

## <span class="translation-source-anchor" id="malware-analysis"></span>Uchambuzi wa Programu Hasidi

Hili **si lazima liwe hatua ya kwanza ya kufanya baada ya kupata picha**. Lakini unaweza kutumia mbinu hizi za uchanganuzi wa programu hasidi kwa kujitegemea ikiwa una faili, picha ya mfumo wa faili, picha ya kumbukumbu, pcap... kwa hiyo ni vizuri **kuyazingatia mambo haya**:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="inspecting-an-image"></span>Kukagua Picha ya Diski

ukipewa **picha ya kiforensiki** ya kifaa, unaweza kuanza **kuchanganua sehemu za diski na mfumo wa faili** uliotumika, na **kurejesha** **faili zinazovutia** (hata zilizofutwa). Jifunze jinsi ya kufanya hivyo katika:


{{#ref}}
partitions-file-systems-carving/
{{#endref}}

Kulingana na mifumo endeshi iliyotumika na hata jukwaa, vielelezo tofauti vya kuvutia vinapaswa kutafutwa:


{{#ref}}
windows-forensics/
{{#endref}}


{{#ref}}
linux-forensics.md
{{#endref}}


{{#ref}}
docker-forensics.md
{{#endref}}


{{#ref}}
ios-backup-forensics.md
{{#endref}}

Kwa kifaa cha Android kilichofungwa, njia za kupata data na upigaji picha wa kumbukumbu, angalia [uchunguzi wa kiforensiki wa Android](android-forensics.md).

## <span class="translation-source-anchor" id="deep-inspection-of-specific-file-types-and-software"></span>Ukaguzi wa Kina wa Aina Mahususi za Faili na Programu

Ikiwa una **faili** **inayotiliwa shaka sana**, basi **kulingana na aina ya faili na programu** iliyoiumba, mbinu kadhaa za **uchunguzi** zinaweza kusaidia.\
Soma ukurasa ufuatao ili ujifunze mbinu kadhaa za kuvutia:


{{#ref}}
specific-software-file-type-tricks/
{{#endref}}

Kwa picha, sauti, hati au faili nyingine iliyorejeshwa ambayo huenda inaficha data, tumia [mtiririko wa kazi wa uchunguzi wa awali wa steganografia](../../stego/workflow/README.md#quick-triage-checklist) kabla ya kutoa data kwa kutumia mbinu mahususi za umbizo.

Ningependa kutaja hasa ukurasa huu:


{{#ref}}
specific-software-file-type-tricks/browser-artifacts.md
{{#endref}}

## <span class="translation-source-anchor" id="memory-dump-inspection"></span>Ukaguzi wa Dampo la Kumbukumbu


{{#ref}}
memory-dump-analysis/
{{#endref}}

## <span class="translation-source-anchor" id="pcap-inspection"></span>Ukaguzi wa Pcap


{{#ref}}
pcap-inspection/
{{#endref}}

## <span class="translation-source-anchor" id="anti-forensic-techniques"></span>**Mbinu za Kupinga Uchunguzi wa Kiforensiki**

Kumbuka uwezekano wa kutumika kwa mbinu za kupinga uchunguzi wa kiforensiki:


{{#ref}}
anti-forensic-techniques.md
{{#endref}}

## <span class="translation-source-anchor" id="file-integrity-monitoring-and-baselines"></span>Ufuatiliaji wa Uadilifu wa Faili na Viwango vya Msingi


{{#ref}}
file-integrity-monitoring.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Marejeleo

{{#include ../../banners/hacktricks-training.md}}
