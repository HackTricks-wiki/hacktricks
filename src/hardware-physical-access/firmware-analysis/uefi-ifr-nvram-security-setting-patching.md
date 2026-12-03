# <span class="translation-source-anchor" id="uefi-ifr-and-nvram-security-setting-patching"></span>UEFI IFR- en NVRAM-sekuriteitinstellingspleistering

{{#include ../../banners/hacktricks-training.md}}

’n Opstellingwagwoord beskerm die firmware-gebruikerskoppelvlak, maar verifieer nie noodwendig die konfigurasiegreepies wat in SPI-flitsgeheue gestoor is nie. Met fisiese skryftoegang kan ’n assessor ’n versteekte of geslote UEFI-instelling vanaf die **Human Interface Infrastructure (HII) Internal Forms Representation (IFR)** na die ondersteunende NVRAM-veranderlike herlei, daardie waarde vanlyn pleister en dit weer flits. Op ’n geraakte Dell-stelsel het dit die IOMMU-toestand voor selflaai verander terwyl die grafiese opstelling steeds DMA-beskerming as geaktiveer vertoon het.<sup>[[3]](#references)</sup>

> [!CAUTION]
> Firmware-skryfbewerkings kan die teiken permanent onbruikbaar maak. Werk op ’n gemagtigde, herstelbare toetstoestel; bewaar die oorspronklike beeld; en verkry minstens drie onafhanklike lesings waarvan die kriptografiese hutswaardes ooreenstem voordat enigiets gewysig word.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="acquire-the-firmware-image"></span>Verkry die firmwarebeeld

Lees slegs die BIOS-streek wanneer die Intel-flitsbeskrywer toegang deur die gasheer toelaat, of gebruik ’n eksterne programmeerder met die korrekte spanning en ’n inkringknippie. ’n Eksterne programmeerder is gewoonlik nodig om ’n masjien te herstel wat nie meer selflaai nie.<sup>[[3]](#references)[[9]](#references)</sup>

```bash
flashrom -p internal -r dump.bin --ifd -i bios
sha256sum dump*.bin
```

Moenie aanvaar dat ’n verskafferopdateringskapsule gelykstaande is aan die inhoud van die skyfie nie: dit kan NVRAM weglaat, inkapseling bevat of geënkripteer wees. [UEFITool](https://github.com/LongSoft/UEFITool) kan ’n rou UEFI-beeld in firmwarevolumes, lêers en afdelings ontleed.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="map-an-ifr-question-to-nvram"></span>Koppel ’n IFR-vraag aan NVRAM

[IFRExtractor-RS](https://github.com/LongSoft/IFRExtractor-RS) skakel HII-vormpakkette om na teks en wys instellings bloot wat ’n verskaffer se grafiese koppelvlak versteek, hernoem of onderdruk. Die uitvoer kan die vraag, veranderlikestoor, greepverskuiwing, stoorwydte, geldige waardes en voorwaardelike sigbaarheid identifiseer.<sup>[[8]](#references)</sup>

1. Maak die storting in UEFITool oop, soek die firmwarelêer met die naam `Setup`, vou dit uit na die PE32-beeldafdeling en gebruik **Onttrek inhoud**.
2. Voer IFRExtractor-RS op die onttrekte EFI/PE32-inhoud uit, en soek dan in die gegenereerde teks na kontroles soos `DMA`, `IOMMU`, `VT-d`, `Secure Boot` of die etiket wat die verskaffer gebruik.
3. Teken `VarStoreId`, `VarOffset`, `Size`, geldige opsies en die vraag-ID aan. Moenie die betekenis van waardes slegs uit `Flags` aflei nie.
4. Vind die ooreenstemmende `VarStore`/`VarStoreEfi`-verklaring en koppel die numeriese stoor-ID aan die veranderlike se **naam en GUID**.
5. Soek daardie GUID in UEFITool totdat die ooreenstemmende NVRAM-objek bereik word. Maak **Hexaansig van inhoud** oop en navigeer na `VarOffset` relatief tot die veranderlike se inhoud—nie die hele flitsbeeld nie.<sup>[[3]](#references)</sup>

```bash
./ifrextractor Section_PE32_image_Setup_body.efi
rg -i 'dma|iommu|vt-d|secure boot' *.ifr.txt
```

Een Dell-beeld het byvoorbeeld die betrokke vraag beskryf as `Control Iommu Pre-boot Behavior`, met `VarStoreId: 0x1`, `VarOffset: 0x975` en ’n 8-bis-veld. Stoor `0x1` is gekoppel aan veranderlike `Setup` en GUID `EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9`; differensiële stortings het vasgestel dat `01` geaktiveer en `00` gedeaktiveer beteken het op daardie firmware.<sup>[[3]](#references)</sup>

> [!WARNING]
> GUID’s, greepverskuiwings, struktuuruitlegte, duplikaatveranderlike-instansies en waarde-enkoderings kan tussen modelle en firmwareweergawes verskil. Moet nooit die voorbeeldgreepverskuiwing as ’n universele Dell-waarde hergebruik nie.

## <span class="translation-source-anchor" id="validate-with-differential-dumps"></span>Valideer met differensiële stortings

Wanneer die opstellingskoppelvlak op ’n vergelykbare toetseenheid beskikbaar is, maak een storting met die opsie geaktiveer en ’n ander met die opsie gedeaktiveer. Vergelyk die IFR-afgeleide veranderlike-inhoud en bevestig dat slegs die verwagte veld verander. Dit bepaal die werklike enkodering en onderskei ’n aktiewe veranderlike van verouderde-/verstek-/herstelkopieë. Pleister ’n kopie van die geverifieerde oorspronklike beeld, maak dit weer in UEFITool oop en bevestig dat die wysiging buite geverifieerde of gemete kode-omvangs val voordat dit weer geflits word.<sup>[[3]](#references)[[4]](#references)</sup>

’n Gerigte wysiging kan minder newe-effekte hê as om ’n firmwarewagwoord uit te vee, wat die stelsel moontlik na ’n fabriekstoestand terugstel, vereis dat toestelspesifieke data weer ingevoer word, of TPM-PCR-metings verander. ’n Gerigte vanlyn wysiging kan egter ook ’n gevaarlike **verskil tussen vertoonde toestand en effektiewe toestand** skep: die UI en bestuursnutsgoed kan die ou waarde wys terwyl vroeë firmware die aangepaste greep gebruik. Die gedemonstreerde verandering het nie BitLocker-herstel aangevra nie en het ’n BIOS-opdatering van die vervaardiger oorleef omdat die opdatering die veranderde NVRAM-toestand behou het.<sup>[[3]](#references)</sup>

Die outeur se [Dell UEFI Patcher](https://github.com/craigsblackie/Dell_UEFI_Patcher) is ’n voorbeeld van ’n modelspesifieke pleisterinstrument wat Intel Boot Guard Initial Boot Block-reekse opspoor en normale skrywings daarin weier. Gebruik die ontledingsmodus voordat jy `--apply` gebruik, inspekteer elke moontlike passing en beskou die verstekwaardes as voorbeelde eerder as oordraagbare verrekenings.<sup>[[4]](#references)</sup>

```bash
python3 dell_bios_patcher.py bios_dump.bin
python3 dell_bios_patcher.py bios_dump.bin patched.bin --apply
```

## <span class="translation-source-anchor" id="automate-the-mapping-with-nvramap"></span>Outomatiseer die kartering met NVRAMap

[NVRAMap](https://github.com/PN-Tester/NVRAMap) outomatiseer IFR-onttrekking, koppel ’n vraag se `VarStoreId` aan die NVRAM-GUID/naam, vertoon huidige opsiewaardes en kan die geselekteerde veld wysig. Dit kan met ’n volledige firmwarestorting of afsonderlik onttrekte EFI- en NVRAM-blobs werk.<sup>[[5]](#references)</sup>

```bash
# EFI question -> backing NVRAM value
python3 NVRAMap.py -mode 1 -firmware dump.bin -terms DMA,IOMMU --dump-ifr ifr.txt

# Interactive editor after reviewing the mapping
python3 NVRAMap.py -mode 1 -firmware dump.bin -terms DMA,IOMMU --modify
```

Outomatisering skakel nie die behoefte aan ooreenstemmende stortings, herstelhardeware, kontroles van streekintegriteit of validering ná flitsing uit nie.

## <span class="translation-source-anchor" id="chaining-a-pre-boot-iommu-downgrade-into-windows-dma-access"></span>Koppel ’n IOMMU-afgradering voor selflaai aan DMA-toegang in Windows

As die aangepaste waarde PCIe-DMA vóór ExitBootServices toelaat, kan [DMAReaper](https://github.com/PN-Tester/DMAReaper) vanaf die EFI-stelseltabel deur die ACPI-worteltabelle loop, die `DMAR`-tabel opspoor en dit oorskryf voordat Windows dit ontleed. Sonder bruikbare DMAR-data kan Windows moontlik nie IOMMU-gesteunde kern-DMA-beskerming inisialiseer nie. DMAReaper deaktiveer **nie** VBS/HVCI op sy eie nie.<sup>[[1]](#references)</sup>

In die gedemonstreerde ketting is die teiken daarna in Veilige modus gelaai om die oorblywende VBS-versperring te verwyder, en [PCILeech](https://github.com/ufrisk/pcileech) het fisiese geheue met ’n Sticky Keys-handtekening aangepas:<sup>[[2]](#references)[[3]](#references)</sup>

```bash
sudo ./pcileech patch -sig stickykeys_cmd_win
```

Ná ’n suksesvolle pleister wat met die bouversie versoenbaar is, het die oproep van Sticky Keys by die Windows-aanmeldskerm ’n opdragprompt as `NT AUTHORITY\SYSTEM` begin. Handtekeninge en bereikbare geheuegebiede hang van die teiken, bouversie en hardeware af; ’n gerapporteerde passing is nie bewys dat elke Windows-weergawe kwesbaar is nie.<sup>[[2]](#references)[[3]](#references)</sup>

Moenie die firmwarekieslys as validering vertrou nie. Gaan **Stelselinligting (`msinfo32.exe`) → Kern-DMA-beskerming** na, verifieer VBS afsonderlik, ondersoek of die bedryfstelsel ’n geldige DMAR-tabel ontvang het en toets werklike DMA-bereikbaarheid. Windows rapporteer Kern-DMA-beskerming slegs wanneer die platform en firmware die vereiste IOMMU-konfigurasie ondersteun.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [DMAReaper - Deaktiveer Kern-DMA-beskerming deur DMAR voor selflaai te oorskryf](https://github.com/PN-Tester/DMAReaper)
- [2] [PCILeech - Sagteware vir direkte geheuetoegang-aanvalle](https://github.com/ufrisk/pcileech)
- [3] [MDSec - Deaktiveer sekuriteitskenmerke in ’n geslote BIOS](https://mdsec.co.uk/2026/03/disabling-security-features-in-a-locked-bios)
- [4] [Dell UEFI Patcher - IBB-bewuste NVRAM-pleistering](https://github.com/craigsblackie/Dell_UEFI_Patcher)
- [5] [NVRAMap - Koppel EFI-instellings aan NVRAM-waardes](https://github.com/PN-Tester/NVRAMap)
- [6] [Microsoft Learn - Kern-DMA-beskerming](https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt)
- [7] [UEFITool - UEFI-firmwarebeeldkyker en -ontleder](https://github.com/LongSoft/UEFITool)
- [8] [IFRExtractor-RS – Onttrek UEFI IFR na mensleesbare teks](https://github.com/LongSoft/IFRExtractor-RS)
- [9] [flashrom-handleiding – programmeerders en lees-/skryfbewerkings](https://flashrom.org/classic_cli_manpage.html)

{{#include ../../banners/hacktricks-training.md}}
