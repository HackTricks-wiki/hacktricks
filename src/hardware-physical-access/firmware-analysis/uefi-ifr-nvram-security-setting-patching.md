# <span class="translation-source-anchor" id="uefi-ifr-and-nvram-security-setting-patching"></span>Kurekebisha Mipangilio ya Usalama ya UEFI IFR na NVRAM

{{#include ../../banners/hacktricks-training.md}}

Nenosiri la usanidi hulinda kiolesura cha mtumiaji cha programu dhibiti, lakini si lazima lithibitishe uhalisi wa baiti za usanidi zilizohifadhiwa kwenye SPI flash. Akiwa na ufikiaji wa kimwili wa kuandika, mkaguzi anaweza kuoanisha mpangilio uliofichwa au uliofungwa wa UEFI kutoka kwenye **Uwakilishi wa Ndani wa Fomu za Miundombinu ya Kiolesura cha Binadamu (HII) (IFR)** na kigezo cha NVRAM kinachouhifadhi, kubadilisha thamani hiyo nje ya mtandao, kisha kuiandika upya kwenye flash. Kwenye mfumo wa Dell ulioathiriwa, hili lilibadilisha hali ya IOMMU kabla ya kuwasha, huku usanidi wa picha ukiendelea kuonyesha kuwa ulinzi wa DMA umewashwa.<sup>[[3]](#references)</sup>

> [!CAUTION]
> Uandishi kwenye programu dhibiti unaweza kuifanya kifaa lengwa kisifanye kazi kabisa. Fanyia kazi kifaa cha majaribio kilichoidhinishwa na kinachoweza kurejeshwa; hifadhi picha asili; na kabla ya kurekebisha chochote, pata angalau usomaji tatu huru zenye heshi za kriptografia zinazolingana.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="acquire-the-firmware-image"></span>Pata picha ya programu dhibiti

Soma eneo la BIOS pekee pale ambapo kifafanuzi cha flash cha Intel kinaruhusu ufikiaji kutoka kwa mfumo mwenyeji, au tumia kifaa cha nje cha kupanga programu chenye volti sahihi na klipu ya kuunganisha kwenye saketi. Kwa kawaida, kifaa cha nje cha kupanga programu huhitajika kurejesha mashine ambayo haiwaki tena.<sup>[[3]](#references)[[9]](#references)</sup>

```bash
flashrom -p internal -r dump.bin --ifd -i bios
sha256sum dump*.bin
```

Usidhani kwamba kifurushi cha sasisho cha mtengenezaji ni sawa na yaliyomo kwenye chipu: kinaweza kuacha NVRAM, kuwa na data iliyofungwa kwenye kifurushi, au kusimbwa kwa njia fiche. [UEFITool](https://github.com/LongSoft/UEFITool) inaweza kuchanganua picha ghafi ya UEFI na kuitenganisha kuwa majuzuu ya programu dhibiti, faili na sehemu.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="map-an-ifr-question-to-nvram"></span>Oanisha swali la IFR na NVRAM

[IFRExtractor-RS](https://github.com/LongSoft/IFRExtractor-RS) hubadilisha vifurushi vya fomu za HII kuwa maandishi na kufichua mipangilio ambayo kiolesura cha picha cha mtengenezaji huficha, kuipa majina mapya, au kuizuia isionekane. Matokeo yake yanaweza kubainisha swali, hifadhi ya vigezo, nafasi ya baiti, upana wa hifadhi, thamani halali na masharti ya kuonekana.<sup>[[8]](#references)</sup>

1. Fungua nakala ya kumbukumbu kwenye UEFITool, tafuta faili ya programu dhibiti inayoitwa `Setup`, ifungue hadi sehemu ya picha ya PE32, kisha utumie **Extract body**.
2. Endesha IFRExtractor-RS kwenye kiini cha EFI/PE32 kilichotolewa, kisha tafuta katika maandishi yaliyotengenezwa vidhibiti kama vile `DMA`, `IOMMU`, `VT-d`, `Secure Boot`, au lebo inayoonyeshwa na mtengenezaji.
3. Rekodi `VarStoreId`, `VarOffset`, `Size`, chaguo halali na kitambulisho cha swali. Usikisie maana ya thamani kwa kutegemea `Flags` pekee.
4. Tafuta tamko linalolingana la `VarStore`/`VarStoreEfi` na uoanishe kitambulisho cha nambari cha hifadhi na **jina na GUID** ya kigezo chake.
5. Tafuta GUID hiyo kwenye UEFITool hadi ufikie kipengee kinacholingana cha NVRAM. Fungua **Body hex view** na uende kwenye `VarOffset` ukianzia kwenye kiini cha kigezo—si picha nzima ya flash.<sup>[[3]](#references)</sup>

```bash
./ifrextractor Section_PE32_image_Setup_body.efi
rg -i 'dma|iommu|vt-d|secure boot' *.ifr.txt
```

Kwa mfano, picha moja ya Dell ilieleza swali husika kama `Control Iommu Pre-boot Behavior`, ikiwa na `VarStoreId: 0x1`, `VarOffset: 0x975`, na sehemu ya biti 8. Hifadhi `0x1` ilioanishwa na kigezo `Setup` na GUID `EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9`; ulinganisho wa nakala za kumbukumbu ulithibitisha kuwa `01` inamaanisha imewashwa na `00` imezimwa kwenye programu dhibiti hiyo.<sup>[[3]](#references)</sup>

> [!WARNING]
> GUID, nafasi za data, miundo ya data, nakala rudufu za vigezo na usimbaji wa thamani vinaweza kubadilika kulingana na modeli na toleo la programu dhibiti. Usitumie tena nafasi ya mfano kana kwamba ni thamani ya jumla kwa Dell zote.

## <span class="translation-source-anchor" id="validate-with-differential-dumps"></span>Thibitisha kwa kulinganisha nakala za kumbukumbu

Kiolesura cha usanidi kinapopatikana kwenye kifaa sawia cha majaribio, tengeneza nakala ya kumbukumbu chaguo likiwa limewashwa na nyingine likiwa limezimwa. Linganisha kiini cha kigezo kilichobainishwa kutoka kwa IFR na uthibitishe kuwa ni sehemu inayotarajiwa pekee inayobadilika. Hili hubainisha usimbaji halisi na kutofautisha kigezo kinachotumika na nakala zilizopitwa na wakati, chaguomsingi au za urejeshaji. Rekebisha nakala ya picha asili iliyothibitishwa, ifungue tena kwenye UEFITool, na uthibitishe kuwa mabadiliko yako nje ya maeneo ya msimbo yaliyothibitishwa au kupimwa kabla ya kuiandika upya kwenye flash.<sup>[[3]](#references)[[4]](#references)</sup>

Uhariri unaolenga kipengele mahususi unaweza kuwa na athari chache za ziada kuliko kuondoa nenosiri la programu dhibiti, jambo linaloweza kuingiza kifaa katika hali ya kiwandani, kuhitaji data mahususi ya kifaa iingizwe tena, au kubadilisha vipimo vya TPM PCR. Hata hivyo, uhariri lengwa wa nje ya mtandao pia unaweza kusababisha **kutofautiana hatari kati ya hali inayoonyeshwa na hali inayotumika**: kiolesura cha mtumiaji na zana za usimamizi zinaweza kuonyesha thamani ya zamani huku programu dhibiti ya awali ikitumia baiti iliyorekebishwa. Mabadiliko yaliyoonyeshwa hayakuomba urejeshaji wa BitLocker na yaliendelea kuwepo baada ya sasisho la BIOS la mtengenezaji kwa sababu sasisho hilo lilihifadhi hali iliyobadilishwa ya NVRAM.<sup>[[3]](#references)</sup>

[Kiraka cha UEFI cha Dell](https://github.com/craigsblackie/Dell_UEFI_Patcher) cha mwandishi kinaonyesha kiraka maalum kwa modeli kinachotambua safu za Intel Boot Guard Initial Boot Block na kukataa uandishi wa kawaida ndani yake. Tumia hali yake ya uchanganuzi kabla ya `--apply`, kagua kila ulinganifu unaowezekana, na uchukulie mipangilio yake ya chaguo-msingi kuwa mifano badala ya nafasi zinazoweza kutumika kwa mifumo mingine.<sup>[[4]](#references)</sup>

```bash
python3 dell_bios_patcher.py bios_dump.bin
python3 dell_bios_patcher.py bios_dump.bin patched.bin --apply
```

## <span class="translation-source-anchor" id="automate-the-mapping-with-nvramap"></span>Otomatisha ulinganishaji kwa NVRAMap

[NVRAMap](https://github.com/PN-Tester/NVRAMap) huotomatisha utoaji wa IFR, hubainisha GUID/jina la NVRAM inayolingana na `VarStoreId` ya swali, huonyesha thamani za sasa za chaguo, na inaweza kuhariri sehemu iliyochaguliwa. Inaweza kufanya kazi kwa kutumia dump kamili ya programu dhibiti au blob za EFI na NVRAM zilizotolewa kando.<sup>[[5]](#references)</sup>

```bash
# EFI question -> backing NVRAM value
python3 NVRAMap.py -mode 1 -firmware dump.bin -terms DMA,IOMMU --dump-ifr ifr.txt

# Interactive editor after reviewing the mapping
python3 NVRAMap.py -mode 1 -firmware dump.bin -terms DMA,IOMMU --modify
```

Otomatiki haiondoi hitaji la dump zinazolingana, vifaa vya urejeshaji, ukaguzi wa uadilifu wa sehemu, au uthibitishaji baada ya kuwasha programu dhibiti.

## <span class="translation-source-anchor" id="chaining-a-pre-boot-iommu-downgrade-into-windows-dma-access"></span>Kuunganisha kushushwa kwa kiwango cha IOMMU kabla ya kuwasha na ufikiaji wa DMA wa Windows

Ikiwa thamani iliyorekebishwa inaruhusu DMA ya PCIe kabla ya ExitBootServices, [DMAReaper](https://github.com/PN-Tester/DMAReaper) inaweza kupitia kutoka kwenye Jedwali la Mfumo la EFI hadi kwenye majedwali msingi ya ACPI, kutafuta jedwali la `DMAR`, na kulibatilisha kabla Windows haijalichanganua. Bila data ya DMAR inayoweza kutumika, Windows inaweza kushindwa kuanzisha Ulinzi wa DMA wa Kernel unaotegemea IOMMU. DMAReaper **hai** zimi VBS/HVCI yenyewe.<sup>[[1]](#references)</sup>

Katika mfuatano ulioonyeshwa, kifaa lengwa kisha kilianzishwa katika Hali Salama ili kuondoa kizuizi kilichosalia cha VBS, na [PCILeech](https://github.com/ufrisk/pcileech) ikarekebisha kumbukumbu halisi kwa kutumia saini ya Sticky Keys:<sup>[[2]](#references)[[3]](#references)</sup>

```bash
sudo ./pcileech patch -sig stickykeys_cmd_win
```

Baada ya kiraka kufanikiwa na kuendana na build husika, kuwasha Sticky Keys kwenye skrini ya kuingia ya Windows kulifungua kidokezo cha amri kama `NT AUTHORITY\SYSTEM`. Saini na safu za kumbukumbu zinazofikika hutegemea kifaa lengwa/build/vifaa; ulinganifu ulioripotiwa si ushahidi kwamba kila toleo la Windows linaweza kushambuliwa.<sup>[[2]](#references)[[3]](#references)</sup>

Usiichukulie menyu ya programu dhibiti kuwa uthibitisho. Kagua **Maelezo ya Mfumo (`msinfo32.exe`) → Ulinzi wa DMA wa Kernel**, thibitisha VBS kando, kagua ikiwa mfumo wa uendeshaji ulipokea jedwali halali la DMAR, na ujaribu ufikikaji halisi wa DMA. Windows huripoti Ulinzi wa DMA wa Kernel tu wakati jukwaa na programu dhibiti vinaunga mkono usanidi unaohitajika wa IOMMU.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [DMAReaper - Zima Ulinzi wa DMA wa Kernel kwa kubatilisha DMAR kabla ya kuwasha](https://github.com/PN-Tester/DMAReaper)
- [2] [PCILeech - Programu ya mashambulizi ya Ufikiaji wa Kumbukumbu wa Moja kwa Moja](https://github.com/ufrisk/pcileech)
- [3] [MDSec - Kuzima Vipengele vya Usalama katika BIOS Iliyofungwa](https://mdsec.co.uk/2026/03/disabling-security-features-in-a-locked-bios)
- [4] [Kiraka cha UEFI cha Dell - Urekebishaji wa NVRAM unaozingatia IBB](https://github.com/craigsblackie/Dell_UEFI_Patcher)
- [5] [NVRAMap - Linganisha mipangilio ya EFI na thamani za NVRAM](https://github.com/PN-Tester/NVRAMap)
- [6] [Microsoft Learn - Ulinzi wa DMA wa Kernel](https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt)
- [7] [UEFITool - Kitazamaji na kichanganuzi cha picha za programu dhibiti ya UEFI](https://github.com/LongSoft/UEFITool)
- [8] [IFRExtractor-RS – Toa UEFI IFR kuwa maandishi yanayosomeka na binadamu](https://github.com/LongSoft/IFRExtractor-RS)
- [9] [mwongozo wa flashrom – vifaa vya kupanga programu na shughuli za kusoma/kuandika](https://flashrom.org/classic_cli_manpage.html)

{{#include ../../banners/hacktricks-training.md}}
