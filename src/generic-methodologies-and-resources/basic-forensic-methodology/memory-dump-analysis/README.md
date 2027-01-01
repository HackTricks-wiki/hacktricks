# <span class="translation-source-anchor" id="memory-dump-analysis"></span>Geheuestorting-analise

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Kies volgens bewyse of taak

Kies ’n ontledingspad vir die bewyse waaroor jy reeds beskik, of volg die platformspesifieke verkrygingskakels. Versamelingsvoorvereistes en beperkings word by elke werkvloei aangedui.

| Bewyse of taak | Begin hier |
| --- | --- |
| Verkrygde stelselgeheuebeeld | [Oorsig van Volatility](#volatility) en [OS-simbole en -profiele](volatility-cheatsheet.md#os-profiles) |
| Klein omvalstorting | [Inspeksie van minidump-omvalverslae](#mini-dump-crash-report) |
| Verkry geheue van ’n lopende Linux-stelsel | [LiME-verkryging, ooreenstemmende kernkoplêers en uitvoerformate](../linux-forensics.md#memory-dump) |
| Verkry Android-fisiese geheue | [LiME-verkryging en toestel-/kernvoorvereistes](../android-forensics.md#memory) |
| Verkry fisiese geheue van ’n ondersteunde ouer Intel-Mac | [osxpmem-werkvloei en beperkings van moderne macOS](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#dumping-memory-with-osxpmem) |
| Vaslegging van ’n macOS-proseskernlêer | [LLDB-prosesdumping en aanhegtingsvoorvereistes](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#live-process-dumping-with-lldb) |
| Vang ’n macOS-heap-/VM-kiekie vas of inspekteer dit | [`.memgraph`-vaslegging, vanlyn inspeksie en differensiële triage](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#heap--vm-snapshots-with-memgraph) |

## [Volatility](volatility-cheatsheet.md)

**Volatility is ’n oopbronraamwerk vir geheuestorting-analise**. Hierdie Python-nutsding ontleed stortings van eksterne bronne of VMware-VM’s en identifiseer data soos prosesse en wagwoorde op grond van die storting se OS-profiel. Dit kan met inproppe uitgebrei word, wat dit baie veelsydig maak vir forensiese ondersoeke.<sup>[[1]](#references)[[2]](#references)</sup>

[**Vind hier ’n шпiekbrief**](volatility-cheatsheet.md)

## <span class="translation-source-anchor" id="mini-dump-crash-report"></span>Minidump-ongelukverslag

Wanneer die dump klein is (net ’n paar KB, dalk ’n paar MB), kan dit ’n minidump-ongelukverslag wees eerder as ’n volledige geheuedump.<sup>[[3]](#references)</sup>

![Volatility - Minidump-ongelukverslag: ’n Klein dump-lêer wat as ’n Mini DuMP-ongelukverslag geïdentifiseer is](<../../../images/image (532).png>)

As Visual Studio geïnstalleer is, kan jy hierdie lêer oopmaak om basiese inligting soos die prosesnaam, argitektuur, uitsonderingsbesonderhede en gelaaide modules te sien:<sup>[[4]](#references)</sup>

![Volatility - Minidump-ongelukverslag: As Visual Studio geïnstalleer is, kan jy hierdie lêer oopmaak om basiese inligting soos die prosesnaam, argitektuur, uitsonderingsinligting en ... te sien](<../../../images/image (263).png>)

Jy kan ook die uitsondering ondersoek en die module se disassemblering bekyk.<sup>[[4]](#references)</sup>

![Visual Studio se Minidump-aksiepaneel met opsies om oorspronklik te ontfout en simboolpaaie in te stel](<../../../images/image (142).png>)

![Visual Studio se disassemblering van instruksies uit die minidump-uitsondering](<../../../images/image (610).png>)

Visual Studio is in elk geval nie die beste hulpmiddel om die dump deeglik te ontleed nie.

Jy behoort dit met **IDA** of **Radare** **oop te maak** om dit **deeglik** te ondersoek.

## <span class="translation-source-anchor" id="related-pcap-evidence"></span>Verwante PCAP-bewyse

Begin om **na** **wanware** in die pcap te **soek** . Gebruik die nutsmiddels wat in [**Wanware-analise**](../malware-analysis.md) genoem word.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Volatility-raamwerk](https://github.com/volatilityfoundation/volatility)
- [2] [Volatility-gebruik](https://github.com/volatilityfoundation/volatility/wiki/volatility-usage)
- [3] [Minidump-lêers](https://learn.microsoft.com/en-us/windows/win32/debug/minidump-files)
- [4] [Gebruik dump-lêers in die Visual Studio-ontfouter](https://learn.microsoft.com/en-us/visualstudio/debugger/using-dump-files?view=visualstudio)

{{#include ../../../banners/hacktricks-training.md}}
