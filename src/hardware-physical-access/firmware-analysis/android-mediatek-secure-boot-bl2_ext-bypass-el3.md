# <span class="translation-source-anchor" id="mediatek-bl2_ext-secure-boot-bypass-el3-code-execution"></span>Kupita kwa MediaTek bl2_ext Secure-Boot (Utekelezaji wa Msimbo wa EL3)

{{#include ../../banners/hacktricks-training.md}}

Ukurasa huu unaeleza uvunjaji wa vitendo wa secure boot kwenye mifumo mingi ya MediaTek, kwa kutumia mwanya wa uthibitishaji unaotokea usanidi wa kipakiaji cha kifaa (seccfg) unapokuwa "unlocked". Hitilafu hii huruhusu kuendesha bl2_ext iliyorekebishwa kwenye ARM EL3 ili kuzima uthibitishaji wa sahihi katika hatua zinazofuata, na hivyo kuvunja mnyororo wa uaminifu na kuwezesha upakiaji holela wa TEE/GZ/LK/Kernel zisizo na sahihi.<sup>[[1]](#references)</sup>

> Tahadhari: Kurekebisha mfumo wakati wa kuwasha mapema kunaweza kuharibu vifaa kabisa ikiwa nafasi za marekebisho si sahihi. Hifadhi nakala kamili na uwe na njia ya kuaminika ya kurejesha kifaa kila wakati.

## <span class="translation-source-anchor" id="affected-boot-flow-mediatek"></span>Mtiririko wa kuwasha unaoathiriwa (MediaTek)

- Njia ya kawaida: BootROM → Preloader → bl2_ext (EL3, imethibitishwa) → TEE → GenieZone (GZ) → LK/AEE → kernel ya Linux (EL1)
- Njia iliyo hatarini: seccfg inapowekwa kuwa unlocked, Preloader inaweza kuruka uthibitishaji wa bl2_ext. Preloader bado hurukia bl2_ext kwenye EL3, kwa hiyo bl2_ext iliyoundwa mahsusi inaweza kupakia vipengele visivyothibitishwa kuanzia hapo.

Mpaka mkuu wa uaminifu:
- bl2_ext hutekelezwa kwenye EL3 na ina jukumu la kuthibitisha TEE, GenieZone, LK/AEE na kernel. Ikiwa bl2_ext yenyewe haijathibitishwa, mnyororo uliobaki unaweza kupitwa kwa urahisi.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="root-cause"></span>Chanzo kikuu

Kwenye vifaa vilivyoathiriwa, Preloader hailazimishi uthibitishaji wa kizigeu cha bl2_ext wakati seccfg inaonyesha hali ya "unlocked". Hii huruhusu ku-flash bl2_ext inayodhibitiwa na mshambuliaji na kutekelezwa kwenye EL3.

Ndani ya bl2_ext, kitendaji cha sera ya uthibitishaji kinaweza kurekebishwa ili kuripoti kila mara kwamba uthibitishaji hauhitajiki (au kwamba umefaulu kila wakati), na hivyo kulazimisha mnyororo wa kuwasha kukubali picha za TEE/GZ/LK/Kernel zisizo na sahihi. Kwa kuwa kiraka hiki hutekelezwa kwenye EL3, hufanya kazi hata ikiwa vipengele vya hatua zinazofuata vina ukaguzi wao wenyewe.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-exploit-chain"></span>Mlolongo wa unyonyaji wa vitendo

1. Pata vipengee vya kizigeu cha kipakiaji cha kuwasha (Preloader, bl2_ext, LK/AEE, n.k.) kupitia vifurushi vya OTA/firmware, usomaji wa EDL/DA, au uvunaji wa data moja kwa moja kutoka kwenye maunzi.
2. Tambua utaratibu wa uthibitishaji wa bl2_ext na uurekebishe ili uruke/kukubali uthibitishaji kila wakati.
3. Flash bl2_ext iliyorekebishwa kwa kutumia fastboot, DA, au njia zinazofanana za matengenezo ambazo bado zinaruhusiwa kwenye vifaa vilivyo unlocked.
4. Washa upya; Preloader hurukia bl2_ext iliyorekebishwa kwenye EL3, ambayo kisha hupakia picha zisizo na sahihi za vipengele vinavyofuata (TEE/GZ/LK/Kernel zilizorekebishwa) na kuzima ulazimishaji wa sahihi.<sup>[[1]](#references)</sup>

Ikiwa kifaa kimesanidiwa kuwa locked (seccfg locked), Preloader inatarajiwa kuthibitisha bl2_ext. Katika usanidi huo, shambulio hili litashindwa isipokuwa kuwe na udhaifu mwingine unaoruhusu kupakia bl2_ext isiyo na sahihi.

## <span class="translation-source-anchor" id="triage-expdb-boot-logs"></span>Uchunguzi wa awali (kumbukumbu za kuwasha za expdb)

- Dumisha kumbukumbu za kuwasha/expdb zinazohusu upakiaji wa bl2_ext. Ikiwa `img_auth_required = 0` na muda wa uthibitishaji wa cheti ni takriban ms 0, huenda uthibitishaji umerukwa.<sup>[[1]](#references)</sup>

Dondoo la mfano la kumbukumbu:

```
[PART] img_auth_required = 0
[PART] Image with header, name: bl2_ext, addr: FFFFFFFFh, mode: FFFFFFFFh, size:654944, magic:58881688h
[PART] part: lk_a img: bl2_ext cert vfy(0 ms)
```

- Baadhi ya vifaa huruka uthibitishaji wa bl2_ext hata vikiwa locked; njia za kipakiaji cha pili cha kuwasha cha lk2 zimeonyesha mwanya huohuo. Ikiwa Preloader baada ya OTA itaandika `img_auth_required = 1` kwa bl2_ext wakati kifaa kiko unlocked, huenda ulazimishaji wa uthibitishaji ulirejeshwa.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="verification-logic-locations"></span>Mahali pa mantiki ya uthibitishaji

- Ukaguzi husika kwa kawaida huwa ndani ya picha ya bl2_ext, katika vitendaji vyenye majina yanayofanana na `verify_img` au `sec_img_auth`.
- Toleo lililorekebishwa hulazimisha kitendaji kurudisha hali ya mafanikio au kupita kabisa simu ya uthibitishaji.<sup>[[1]](#references)</sup>

Mbinu ya mfano ya kuweka kiraka (kimawazo):
- Tafuta kitendaji kinachokiita `sec_img_auth` kwenye picha za TEE, GZ, LK na kernel.
- Badilisha mwili wake kwa kitendaji tupu kinachorudisha hali ya mafanikio mara moja, au andika upya tawi la masharti linaloshughulikia hitilafu ya uthibitishaji.

Hakikisha kiraka kinahifadhi usanidi wa stack/frame na kurudisha misimbo ya hali inayotarajiwa kwa vitendaji vilivyokiita.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="fenrir-poc-workflow-nothingcmf"></span>Mtiririko wa kazi wa Fenrir PoC (Nothing/CMF)

Fenrir ni zana ya marejeleo ya kuweka viraka kwa tatizo hili (Nothing Phone (2a) inaungwa mkono kikamilifu; CMF Phone 1 inaungwa mkono kwa sehemu).<sup>[[1]](#references)</sup> Kwa muhtasari:
- Weka picha ya bootloader ya kifaa kama `bin/<device>.bin`.
- Tengeneza picha iliyowekewa kiraka inayozima sera ya uthibitishaji ya bl2_ext.
- Washa payload iliyotengenezwa (zana saidizi ya fastboot imetolewa).

```bash
./build.sh pacman                    # build from bin/pacman.bin
./build.sh pacman /path/to/boot.bin  # build from a custom bootloader path
./flash.sh                           # flash via fastboot
```

Tumia njia nyingine ya kuwasha ikiwa fastboot haipatikani.

## <span class="translation-source-anchor" id="el3-patching-notes"></span>Maelezo kuhusu kuweka viraka vya EL3

- bl2_ext hutekelezwa katika ARM EL3. Mivurugo hapa inaweza kufanya kifaa kisiwashe hadi kiandikwe upya kupitia EDL/DA au sehemu za majaribio.
- Tumia zana za uandikaji kumbukumbu/UART mahususi kwa ubao ili kuthibitisha njia ya utekelezaji na kutambua chanzo cha mivurugo.
- Hifadhi nakala za sehemu zote zinazorekebishwa na ujaribu kwanza kwenye maunzi ambayo si muhimu.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="implications"></span>Athari

- Utekelezaji wa msimbo wa EL3 baada ya Preloader na kuporomoka kabisa kwa mnyororo wa uaminifu kwa sehemu iliyosalia ya mchakato wa kuwasha.
- Uwezo wa kuwasha TEE/GZ/LK/Kernel ambazo hazijasainiwa, na hivyo kupita matarajio ya kuwasha salama/kulikoidhinishwa na kuwezesha uvamizi wa kudumu.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="device-notes"></span>Maelezo kuhusu kifaa

- Imethibitishwa kuwa inaungwa mkono: Nothing Phone (2a) (Pacman)
- Inajulikana kufanya kazi (msaada haujakamilika): CMF Phone 1 (Tetris)
- Imeonekana: Inaripotiwa kuwa Vivo X80 Pro haikuthibitisha bl2_ext hata ikiwa imefungwa<sup>[[1]](#references)</sup>
- NothingOS 4 stable (BP2A.250605.031.A3, Nov 2025) imewezesha tena uthibitishaji wa bl2_ext; fenrir `pacman-v2.0` hurejesha njia ya kuupita kwa kuchanganya Preloader ya beta na LK iliyowekewa kiraka<sup>[[3]](#references)</sup>
- Taarifa za sekta zinaangazia wauzaji wengine wanaotumia lk2 na kusafirisha bidhaa zenye hitilafu hiyo hiyo ya mantiki, kwa hiyo tarajia mwingiliano zaidi katika matoleo ya MTK ya 2024–2025.<sup>[[2]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="mtk-da-readback-and-seccfg-manipulation-with-penumbra"></span>Kusoma data kutoka MTK DA na kurekebisha seccfg kwa kutumia Penumbra

Penumbra ni kifurushi cha Rust/CLI/TUI kinachorahisisha mwingiliano na preloader/bootrom ya MTK kupitia USB kwa shughuli za hali ya DA. Kwa ufikiaji wa kimwili wa simu iliyo hatarini (inayoruhusu viendelezi vya DA), kinaweza kugundua mlango wa USB wa MTK, kupakia blob ya Download Agent (DA), na kutoa amri za upendeleo wa juu kama vile kubadilisha hali ya kufunga ya seccfg na kusoma data kutoka kwenye sehemu.<sup>[[5]](#references)</sup>

- **Usanidi wa mazingira/viendeshi**: Kwenye Linux sakinisha `libudev`, mwongeze mtumiaji kwenye kikundi cha `dialout`, na uunde sheria za udev au endesha kwa `sudo` ikiwa kifaa hakiwezi kufikiwa. Usaidizi wa Windows si wa kutegemewa; wakati mwingine hufanya kazi tu baada ya kubadilisha kiendeshi cha MTK na kuweka WinUSB kwa kutumia Zadig (kulingana na mwongozo wa mradi).
- **Mtiririko wa kazi**: Soma payload ya DA (kwa mfano, `std::fs::read("../DA_penangf.bin")`), tafuta mlango wa MTK kwa kutumia `find_mtk_port()`, na uunde kipindi kwa kutumia `DeviceBuilder::with_mtk_port(...).with_da_data(...)`. Baada ya `init()` kukamilisha mawasiliano ya awali na kukusanya maelezo ya kifaa, kagua ulinzi kupitia sehemu za biti za `dev_info.target_config()` (biti ya 0 ikiwa imewekwa → SBC imewezeshwa). Ingia katika hali ya DA na ujaribu `set_seccfg_lock_state(LockFlag::Unlock)`—hili hufaulu tu ikiwa kifaa kinakubali viendelezi. Sehemu zinaweza kutolewa kwa kutumia `read_partition("lk_a", &mut progress_cb, &mut writer)` kwa uchanganuzi au urekebishaji wa baadaye.
- **Athari za usalama**: Kufungua seccfg kwa mafanikio hufungua tena njia za kuwasha kwa picha za boot ambazo hazijasainiwa, na kuwezesha uvamizi unaodumu kama vile urekebishaji wa EL3 wa bl2_ext ulioelezwa hapo juu. Kusoma data kutoka kwenye sehemu hutoa nakala za programu dhibiti kwa ajili ya uhandisi wa kinyume na kuunda picha zilizorekebishwa.

<details>
<summary>Kipindi cha Rust DA + kufungua seccfg + kutupa nakala ya sehemu (Penumbra)</summary>

```rust
use tokio::fs::File;
use anyhow::Result;
use penumbra::{DeviceBuilder, LockFlag, find_mtk_port};
use tokio::io::{AsyncWriteExt, BufWriter};

#[tokio::main]
async fn main() -> Result<()> {
    let da = std::fs::read("../DA_penangf.bin")?;
    let mtk_port = loop {
        if let Some(port) = find_mtk_port().await {
            break port;
        }
    };

    let mut dev = DeviceBuilder::default()
        .with_mtk_port(mtk_port)
        .with_da_data(da)
        .build()?;

    dev.init().await?;
    let cfg = dev.dev_info.target_config().await;
    println!("SBC: {}", (cfg & 0x1) != 0);

    dev.set_seccfg_lock_state(LockFlag::Unlock).await?;

    let mut progress = |_read: usize, _total: usize| {};
    let mut writer = BufWriter::new(File::create("lk_a.bin")?);
    dev.read_partition("lk_a", &mut progress, &mut writer).await?;
    writer.flush().await?;
    Ok(())
}
```
</details>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Fenrir – Njia ya kupita ulinzi wa kuwasha salama wa MediaTek bl2_ext (PoC)](https://github.com/R0rt1z2/fenrir)
- [2] [Cyber Security News – PoC ya unyonyaji imetolewa kwa ajili ya udhaifu wa utekelezaji wa msimbo kwenye Nothing Phone](https://cybersecuritynews.com/nothing-phone-code-execution-vulnerability/)
- [3] [Toleo la Fenrir pacman-v2.0 (kifurushi cha njia ya kupita ulinzi cha NothingOS 4)](https://github.com/R0rt1z2/fenrir/releases/tag/pacman-v2.0)
- [4] [The Cyber Express – PoC ya Fenrir yavunja ulinzi wa kuwasha salama kwenye Nothing Phone 2a/CMF1](https://thecyberexpress.com/fenrir-poc-for-nothing-phone-2a-cmf1/)
- [5] [Penumbra – zana za kuwasha/kusoma data za MTK DA na seccfg](https://github.com/shomykohai/penumbra)

{{#include ../../banners/hacktricks-training.md}}
