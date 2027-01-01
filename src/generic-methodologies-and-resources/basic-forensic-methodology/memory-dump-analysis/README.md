# <span class="translation-source-anchor" id="memory-dump-analysis"></span>Uchambuzi wa nakala ya kumbukumbu

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Chagua kulingana na ushahidi au kazi

Chagua njia ya uchambuzi kwa ushahidi ulio nao tayari, au fuata viungo vya upatikanaji mahususi kwa mfumo. Masharti ya ukusanyaji na vikwazo vimejumuishwa katika kila utaratibu.

| Ushahidi au kazi | Anzia hapa |
| --- | --- |
| Picha ya kumbukumbu ya mfumo iliyopatikana | [Muhtasari wa Volatility](#volatility) na [Alama na profaili za OS](volatility-cheatsheet.md#os-profiles) |
| Dump ndogo ya hitilafu | [Ukaguzi wa ripoti za hitilafu za minidump](#mini-dump-crash-report) |
| Pata kumbukumbu kutoka kwa mfumo wa Linux unaoendesha | [Upatikanaji wa LiME, vichwa vya kernel vinavyolingana, na miundo ya matokeo](../linux-forensics.md#memory-dump) |
| Pata kumbukumbu halisi ya Android | [Upatikanaji wa LiME na masharti ya kifaa/kernel](../android-forensics.md#memory) |
| Pata kumbukumbu halisi kutoka kwa Mac ya zamani ya Intel inayotumika | [Utaratibu wa osxpmem na vikwazo vya macOS za kisasa](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#dumping-memory-with-osxpmem) |
| Nasa kiini cha mchakato wa macOS | [Utupaji wa mchakato kwa LLDB na masharti ya kuambatisha](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#live-process-dumping-with-lldb) |
| Nasa au kagua picha ya heap/VM ya macOS | [Nasa `.memgraph`, kagua nje ya mtandao, na chambua tofauti](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#heap--vm-snapshots-with-memgraph) |

## [Volatility](volatility-cheatsheet.md)

**Volatility ni mfumo huria wa uchambuzi wa nakala za kumbukumbu**. Zana hii ya Python huchambua nakala kutoka vyanzo vya nje au mashine pepe za VMware, na kubaini data kama michakato na nywila kulingana na profaili ya OS ya nakala hiyo. Inaweza kupanuliwa kwa programu-jalizi, na kuifanya iwe yenye matumizi mengi katika uchunguzi wa kisayansi.<sup>[[1]](#references)[[2]](#references)</sup>

[**Pata jedwali la marejeo ya haraka hapa**](volatility-cheatsheet.md)

## <span class="translation-source-anchor" id="mini-dump-crash-report"></span>Ripoti ya hitilafu ya minidump

Dampo inapokuwa ndogo (KB chache tu, labda MB chache), huenda ikawa ripoti ya hitilafu ya minidump badala ya dampo kamili la kumbukumbu.<sup>[[3]](#references)</sup>

![Volatility - Ripoti ya hitilafu ya minidump: Faili ndogo ya dampo iliyotambuliwa kama ripoti ya hitilafu ya Mini DuMP](<../../../images/image (532).png>)

Ikiwa Visual Studio imesakinishwa, unaweza kufungua faili hii ili kuona taarifa za msingi kama vile jina la mchakato, usanifu, maelezo ya hitilafu na moduli zilizopakiwa:<sup>[[4]](#references)</sup>

![Volatility - Ripoti ya hitilafu ya minidump: Ikiwa Visual Studio imesakinishwa, unaweza kufungua faili hii na kupata taarifa za msingi kama vile jina la mchakato, usanifu, maelezo ya hitilafu na...](<../../../images/image (263).png>)

Unaweza pia kukagua hitilafu na kuona disassembly ya moduli.<sup>[[4]](#references)</sup>

![Kidirisha cha Vitendo cha minidump katika Visual Studio chenye chaguo za kutatua hitilafu asilia na kuweka njia za alama za urekebishaji](<../../../images/image (142).png>)

![Disassembly ya maagizo kutoka kwa hitilafu ya minidump katika Visual Studio](<../../../images/image (610).png>)

Hata hivyo, Visual Studio si zana bora zaidi ya kuchanganua dump kwa kina.

Unapaswa **kuifungua** ukitumia **IDA** au **Radare** ili kuikagua kwa **kina**.

## <span class="translation-source-anchor" id="related-pcap-evidence"></span>Ushahidi unaohusiana wa PCAP

Anza **kutafuta** **programu hasidi** ndani ya pcap. Tumia **zana** zilizotajwa katika [**Uchambuzi wa Programu Hasidi**](../malware-analysis.md).

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Framework ya Volatility](https://github.com/volatilityfoundation/volatility)
- [2] [Matumizi ya Volatility](https://github.com/volatilityfoundation/volatility/wiki/volatility-usage)
- [3] [Faili za Minidump](https://learn.microsoft.com/en-us/windows/win32/debug/minidump-files)
- [4] [Tumia faili za dump katika kitatuzi cha Visual Studio](https://learn.microsoft.com/en-us/visualstudio/debugger/using-dump-files?view=visualstudio)

{{#include ../../../banners/hacktricks-training.md}}
