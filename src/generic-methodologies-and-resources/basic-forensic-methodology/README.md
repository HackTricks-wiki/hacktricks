# <span class="translation-source-anchor" id="basic-forensic-methodology"></span>Mbinu za Msingi za Uchunguzi wa Kiforensiki

{{#include ../../banners/hacktricks-training.md}}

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

## <span class="translation-source-anchor" id="threat-hunting"></span>Uwindaji wa Vitisho


{{#ref}}
file-integrity-monitoring.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Marejeleo

{{#include ../../banners/hacktricks-training.md}}
