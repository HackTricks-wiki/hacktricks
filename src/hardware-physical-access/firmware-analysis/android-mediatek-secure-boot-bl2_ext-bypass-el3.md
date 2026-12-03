# <span class="translation-source-anchor" id="mediatek-bl2_ext-secure-boot-bypass-el3-code-execution"></span>MediaTek bl2_ext Veilige-selflaai-omseiling (EL3-kode-uitvoering)

{{#include ../../banners/hacktricks-training.md}}

Hierdie bladsy dokumenteer ’n praktiese omseiling van veilige selflaai op verskeie MediaTek-platforms deur ’n verifikasiemislukking uit te buit wanneer die toestel se selflaaiprogramkonfigurasie (seccfg) "ontsluit" is. Die kwesbaarheid maak dit moontlik om ’n aangepaste bl2_ext by ARM EL3 uit te voer om daaropvolgende handtekeningverifikasie te deaktiveer, wat die vertrouensketting in duie laat stort en die laai van arbitrêre, ongetekende TEE/GZ/LK/Kernel moontlik maak.<sup>[[1]](#references)</sup>

> Waarskuwing: Vroeë-selflaaiprogrampleistering kan toestelle permanent onbruikbaar maak as die afsets verkeerd is. Hou altyd volledige geheuestortings en ’n betroubare herstelroete.

## <span class="translation-source-anchor" id="affected-boot-flow-mediatek"></span>Geaffekteerde selflaaivloei (MediaTek)

- Normale pad: BootROM → Preloader → bl2_ext (EL3, geverifieer) → TEE → GenieZone (GZ) → LK/AEE → Linux-kern (EL1)
- Kwesbare pad: Wanneer seccfg op ontsluit gestel is, kan Preloader die verifikasie van bl2_ext oorslaan. Preloader spring steeds na bl2_ext by EL3, dus kan ’n spesiaal vervaardigde bl2_ext daarna ongeverifieerde komponente laai.

Belangrike vertrouensgrens:
- bl2_ext loop by EL3 en is verantwoordelik vir die verifikasie van TEE, GenieZone, LK/AEE en die kern. As bl2_ext self nie geverifieer is nie, kan die res van die ketting maklik omseil word.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="root-cause"></span>Grondoorsaak

Op geaffekteerde toestelle dwing Preloader nie verifikasie van die bl2_ext-partisie af wanneer seccfg ’n "ontsluit"-toestand aandui nie. Dit maak dit moontlik om ’n bl2_ext wat deur ’n aanvaller beheer word en by EL3 loop, te flits.

Binne bl2_ext kan die verifikasiebeleidsfunksie gelap word om onvoorwaardelik te meld dat verifikasie nie vereis word nie (of altyd slaag), wat die selflaaiketting dwing om ongetekende TEE/GZ/LK/Kernel-beelde te aanvaar. Omdat hierdie pleister by EL3 loop, is dit doeltreffend selfs al voer daaropvolgende komponente hul eie kontroles uit.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-exploit-chain"></span>Praktiese uitbuitingsketting

1. Verkry selflaaiprogram-partisies (Preloader, bl2_ext, LK/AEE, ens.) via OTA-/fermwarepakkette, EDL/DA-teruglees of hardeware-uittrekkings.
2. Identifiseer die bl2_ext-verifikasieroetine en lap dit om verifikasie altyd oor te slaan/te aanvaar.
3. Flits die gewysigde bl2_ext met fastboot, DA of soortgelyke instandhoudingskanale wat steeds op ontsluit toestelle toegelaat word.
4. Herbegin; Preloader spring na die gelapte bl2_ext by EL3, wat dan ongetekende daaropvolgende beelde (gelapte TEE/GZ/LK/Kernel) laai en handtekeningafdwinging deaktiveer.<sup>[[1]](#references)</sup>

As die toestel as gesluit opgestel is (seccfg locked), word daar verwag dat Preloader bl2_ext verifieer. In daardie opstelling sal hierdie aanval misluk, tensy ’n ander kwesbaarheid dit moontlik maak om ’n ongetekende bl2_ext te laai.

## <span class="translation-source-anchor" id="triage-expdb-boot-logs"></span>Triage (expdb-selflaailogboeke)

- Stort selflaai-/expdb-logboeke rondom die bl2_ext-laai. As `img_auth_required = 0` en die sertifikaatverifikasietyd ongeveer 0 ms is, is verifikasie waarskynlik oorgeslaan.<sup>[[1]](#references)</sup>

Voorbeeld van ’n loguittreksel:

```
[PART] img_auth_required = 0
[PART] Image with header, name: bl2_ext, addr: FFFFFFFFh, mode: FFFFFFFFh, size:654944, magic:58881688h
[PART] part: lk_a img: bl2_ext cert vfy(0 ms)
```

- Sommige toestelle slaan bl2_ext-verifikasie oor selfs wanneer hulle gesluit is; lk2-sekondêre selflaaiprogram-paaie toon dieselfde leemte. As ’n Preloader ná ’n OTA `img_auth_required = 1` vir bl2_ext aanteken terwyl die toestel ontsluit is, is afdwinging waarskynlik herstel.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="verification-logic-locations"></span>Liggings van verifikasielogika

- Die betrokke kontrole is gewoonlik in die bl2_ext-beeld, in funksies met name soos `verify_img` of `sec_img_auth`.
- Die gepatchte weergawe dwing die funksie om sukses terug te gee of om die verifikasie-aanroep heeltemal te omseil.<sup>[[1]](#references)</sup>

Voorbeeld van ’n patch-benadering (konseptueel):
- Vind die funksie wat `sec_img_auth` op TEE-, GZ-, LK- en kernbeelde aanroep.
- Vervang die funksieliggaam met ’n stub wat onmiddellik sukses teruggee, of oorskryf die voorwaardelike sprong wat verifikasiefaling hanteer.

Maak seker dat die patch die opstelling van die stapel/raamwerk behou en die verwagte statuskodes aan aanroepers teruggee.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="fenrir-poc-workflow-nothingcmf"></span>Fenrir-PoC-werkvloei (Nothing/CMF)

Fenrir is ’n verwysingshulpmiddelstel vir die patching van hierdie probleem (Nothing Phone (2a) word ten volle ondersteun; CMF Phone 1 gedeeltelik).<sup>[[1]](#references)</sup> Op hoë vlak:
- Plaas die toestel se selflaaiprogrambeeld as `bin/<device>.bin`.
- Bou ’n gepatchte beeld wat die bl2_ext-verifikasiebeleid deaktiveer.
- Flits die gevolglike loonvrag (’n fastboot-hulpmiddel word verskaf).

```bash
./build.sh pacman                    # build from bin/pacman.bin
./build.sh pacman /path/to/boot.bin  # build from a custom bootloader path
./flash.sh                           # flash via fastboot
```

Gebruik ’n ander flitskanaal as fastboot nie beskikbaar is nie.

## <span class="translation-source-anchor" id="el3-patching-notes"></span>Notas oor EL3-patching

- bl2_ext word in ARM EL3 uitgevoer. Om hier vas te val, kan ’n toestel onbruikbaar maak totdat dit via EDL/DA of toetspunte herflits word.
- Gebruik bordspesifieke aantekening/UART om die uitvoeringspad te bekragtig en vasvalle te diagnoseer.
- Hou rugsteunkopieë van alle partisies wat gewysig word en toets eers op hardeware wat jy kan bekostig om te verloor.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="implications"></span>Implikasies

- Kode-uitvoering in EL3 ná Preloader en die volledige ineenstorting van die vertrouensketting vir die res van die selflaaipad.
- Die vermoë om ongetekende TEE/GZ/LK/Kernel te selflaai, wat verwagtinge van veilige/geverifieerde selflaai omseil en volgehoue kompromittering moontlik maak.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="device-notes"></span>Toestelnotas

- Bevestig ondersteun: Nothing Phone (2a) (Pacman)
- Bekend as werkend (onvolledige ondersteuning): CMF Phone 1 (Tetris)
- Waargeneem: Na bewering het Vivo X80 Pro nie bl2_ext geverifieer nie, selfs wanneer dit gesluit was<sup>[[1]](#references)</sup>
- NothingOS 4 stable (BP2A.250605.031.A3, Nov 2025) het bl2_ext-verifikasie weer geaktiveer; fenrir `pacman-v2.0` herstel die omseiling deur die beta-Preloader met ’n gepatchte LK te kombineer<sup>[[3]](#references)</sup>
- Bedryfsdekking beklemtoon bykomende lk2-gebaseerde verskaffers wat dieselfde logiese fout gebruik, so verwag verdere oorvleueling tussen MTK-vrystellings in 2024–2025.<sup>[[2]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="mtk-da-readback-and-seccfg-manipulation-with-penumbra"></span>MTK DA-teruglees en seccfg-manipulasie met Penumbra

Penumbra is ’n Rust-crate/CLI/TUI wat interaksie met MTK-preloader/bootrom oor USB vir DA-modus-bewerkings outomatiseer. Met fisiese toegang tot ’n kwesbare toestel (waar DA-uitbreidings toegelaat word), kan dit die MTK-USB-poort opspoor, ’n Download Agent (DA)-blob laai en bevoorregte opdragte uitvoer, soos om seccfg-slotstatus te verander en partisies terug te lees.<sup>[[5]](#references)</sup>

- **Omgewing-/bestuurderopstelling**: Installeer `libudev` op Linux, voeg die gebruiker by die `dialout`-groep en skep udev-reëls of voer met `sudo` uit as die toestelnode nie toeganklik is nie. Windows-ondersteuning is onbetroubaar; soms werk dit slegs nadat die MTK-bestuurder met WinUSB vervang is deur Zadig te gebruik (volgens projekriglyne).
- **Werkvloei**: Lees ’n DA-loonvrag (bv. `std::fs::read("../DA_penangf.bin")`), wag totdat die MTK-poort beskikbaar is met `find_mtk_port()` en bou ’n sessie met `DeviceBuilder::with_mtk_port(...).with_da_data(...)`. Nadat `init()` die handdruk voltooi en toestelbesonderhede versamel het, kontroleer beskermings via die bisvelde van `dev_info.target_config()` (bis 0 gestel → SBC geaktiveer). Gaan na DA-modus en probeer `set_seccfg_lock_state(LockFlag::Unlock)`—dit slaag slegs as die toestel uitbreidings aanvaar. Partisies kan gestort word met `read_partition("lk_a", &mut progress_cb, &mut writer)` vir vanlyn-ontleding of pleisterwerk.
- **Sekuriteitsimpak**: Suksesvolle seccfg-ontsluiting heropen flitspaaie vir ongetekende selflaaibeelde, wat volgehoue kompromittering moontlik maak, soos die bl2_ext EL3-pleisterwerk wat hierbo beskryf is. Teruglees van partisies lewer fermware-artefakte vir omgekeerde ingenieurswese en die saamstel van gewysigde beelde.

<details>
<summary>Rust-DA-sessie + seccfg-ontsluiting + partisiedump (Penumbra)</summary>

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

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Fenrir – MediaTek bl2_ext-omseiling van veilige selflaai (PoC)](https://github.com/R0rt1z2/fenrir)
- [2] [Cyber Security News – PoC-uitbuiting vrygestel vir kwesbaarheid wat kode-uitvoering op Nothing Phone moontlik maak](https://cybersecuritynews.com/nothing-phone-code-execution-vulnerability/)
- [3] [Fenrir pacman-v2.0-vrystelling (NothingOS 4-omseilingsbundel)](https://github.com/R0rt1z2/fenrir/releases/tag/pacman-v2.0)
- [4] [The Cyber Express – Fenrir PoC breek veilige selflaai op Nothing Phone 2a/CMF1](https://thecyberexpress.com/fenrir-poc-for-nothing-phone-2a-cmf1/)
- [5] [Penumbra – MTK DA-flits-/teruglees- en seccfg-nutsgoed](https://github.com/shomykohai/penumbra)

{{#include ../../banners/hacktricks-training.md}}
