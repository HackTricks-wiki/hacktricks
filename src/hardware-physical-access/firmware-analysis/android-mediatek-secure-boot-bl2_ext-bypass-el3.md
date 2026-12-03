# <span class="translation-source-anchor" id="mediatek-bl2_ext-secure-boot-bypass-el3-code-execution"></span>Zaobilaženje bezbednog pokretanja MediaTek bl2_ext (izvršavanje koda na EL3)

{{#include ../../banners/hacktricks-training.md}}

Ova stranica dokumentuje praktično narušavanje bezbednog pokretanja na više MediaTek platformi, zloupotrebom propusta u proveri kada je konfiguracija pokretačkog programa uređaja (seccfg) „otključana“. Propust omogućava pokretanje izmenjenog bl2_ext-a na ARM EL3 nivou radi onemogućavanja provere potpisa u narednim fazama, čime se ruši lanac poverenja i omogućava učitavanje proizvoljnih nepotpisanih TEE/GZ/LK/Kernel komponenti.<sup>[[1]](#references)</sup>

> Oprez: Izmene u ranoj fazi pokretanja mogu trajno da onesposobe uređaje ako su pomeraji pogrešni. Uvek sačuvajte potpune kopije i pouzdan način oporavka.

## <span class="translation-source-anchor" id="affected-boot-flow-mediatek"></span>Tok pokretanja podložan napadu (MediaTek)

- Uobičajeni tok: BootROM → Preloader → bl2_ext (EL3, verifikovan) → TEE → GenieZone (GZ) → LK/AEE → Linux kernel (EL1)
- Ranjivi tok: Kada je seccfg podešen na otključano, Preloader može da preskoči proveru bl2_ext-a. Preloader i dalje prelazi na bl2_ext na EL3 nivou, pa prilagođeni bl2_ext može zatim da učita neproverene komponente.

Ključna granica poverenja:
- bl2_ext se izvršava na EL3 nivou i odgovoran je za proveru TEE, GenieZone, LK/AEE i kernela. Ako sam bl2_ext nije autentifikovan, ostatak lanca može se trivijalno zaobići.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="root-cause"></span>Osnovni uzrok

Na pogođenim uređajima, Preloader ne zahteva autentifikaciju particije bl2_ext kada seccfg označava stanje „otključano“. To omogućava flešovanje bl2_ext-a pod kontrolom napadača, koji se izvršava na EL3 nivou.

Unutar bl2_ext-a, funkcija koja određuje pravila provere može se izmeniti tako da bezuslovno prijavljuje da provera nije potrebna (ili da uvek uspeva), čime se lanac pokretanja primorava da prihvati nepotpisane TEE/GZ/LK/Kernel slike. Pošto se ova izmena izvršava na EL3 nivou, delotvorna je čak i ako naredne komponente sprovode sopstvene provere.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-exploit-chain"></span>Praktičan lanac napada

1. Nabavite particije pokretačkog programa (Preloader, bl2_ext, LK/AEE itd.) iz OTA/firmverskih paketa, putem EDL/DA čitanja ili hardverskog pravljenja kopija.
2. Pronađite rutinu za proveru bl2_ext-a i izmenite je tako da uvek preskače/prihvata proveru.
3. Flešujte izmenjeni bl2_ext koristeći fastboot, DA ili slične kanale za održavanje koji su i dalje dostupni na otključanim uređajima.
4. Ponovo pokrenite uređaj; Preloader prelazi na izmenjeni bl2_ext na EL3 nivou, koji zatim učitava nepotpisane slike narednih komponenti (izmenjene TEE/GZ/LK/Kernel) i onemogućava obaveznu proveru potpisa.<sup>[[1]](#references)</sup>

Ako je uređaj podešen kao zaključan (seccfg locked), očekuje se da Preloader proveri bl2_ext. U tom podešavanju, ovaj napad neće uspeti osim ako neka druga ranjivost ne omogući učitavanje nepotpisanog bl2_ext-a.

## <span class="translation-source-anchor" id="triage-expdb-boot-logs"></span>Analiza (zapisi pokretanja expdb)

- Izdvojite zapise pokretanja/expdb oko učitavanja bl2_ext-a. Ako je `img_auth_required = 0`, a provera sertifikata traje oko 0 ms, verovatno je preskočena provera.<sup>[[1]](#references)</sup>

Primer isečka iz dnevnika:

```
[PART] img_auth_required = 0
[PART] Image with header, name: bl2_ext, addr: FFFFFFFFh, mode: FFFFFFFFh, size:654944, magic:58881688h
[PART] part: lk_a img: bl2_ext cert vfy(0 ms)
```

- Neki uređaji preskaču proveru bl2_ext-a čak i kada su zaključani; isti propust uočen je i u putanjama sekundarnog pokretačkog programa lk2. Ako Preloader nakon OTA ažuriranja zabeleži `img_auth_required = 1` za bl2_ext dok je uređaj otključan, verovatno je ponovo uspostavljena obavezna provera.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="verification-logic-locations"></span>Mesta na kojima se nalazi logika provere

- Relevantna provera se obično nalazi u slici bl2_ext, u funkcijama sa nazivima poput `verify_img` ili `sec_img_auth`.
- Zakrpljena verzija primorava funkciju da vrati uspeh ili u potpunosti zaobilazi poziv za proveru.<sup>[[1]](#references)</sup>

Primer pristupa zakrpljivanju (konceptualno):
- Pronađite funkciju koja poziva `sec_img_auth` za TEE, GZ, LK i kernel slike.
- Zamenite njeno telo pomoćnom funkcijom koja odmah vraća uspeh ili prepišite uslovni skok koji obrađuje neuspešnu proveru.

Pazite da zakrpa sačuva podešavanje steka/okvira i da pozivaocima vrati očekivane statusne kodove.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="fenrir-poc-workflow-nothingcmf"></span>Fenrir PoC tok rada (Nothing/CMF)

Fenrir je referentni alat za zakrpljivanje ovog problema (Nothing Phone (2a) je u potpunosti podržan; CMF Phone 1 delimično).<sup>[[1]](#references)</sup> Ukratko:
- Postavite sliku pokretačkog programa uređaja kao `bin/<device>.bin`.
- Napravite zakrpljenu sliku koja onemogućava smernice za proveru bl2_ext.
- Učitajte dobijeni sadržaj (obezbeđen je pomoćni fastboot alat).

```bash
./build.sh pacman                    # build from bin/pacman.bin
./build.sh pacman /path/to/boot.bin  # build from a custom bootloader path
./flash.sh                           # flash via fastboot
```

Ako fastboot nije dostupan, koristite drugi kanal za flešovanje.

## <span class="translation-source-anchor" id="el3-patching-notes"></span>Napomene o zakrpljivanju EL3

- bl2_ext se izvršava u ARM EL3. Padovi ovde mogu da blokiraju uređaj dok se ponovo ne flešuje putem EDL/DA ili testnih tačaka.
- Koristite zapisivanje/UART specifične za ploču da biste proverili putanju izvršavanja i dijagnostikovali padove.
- Napravite rezervne kopije svih particija koje menjate i prvo testirajte na uređaju koji nije namenjen za upotrebu.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="implications"></span>Implikacije

- Izvršavanje koda u EL3 nakon Preloader-a i potpuni kolaps lanca poverenja za ostatak putanje pokretanja.
- Mogućnost pokretanja nepotpisanih TEE/GZ/LK/kernel komponenti, zaobilaženja očekivanog bezbednog/verifikovanog pokretanja i omogućavanja trajnog kompromitovanja.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="device-notes"></span>Napomene o uređajima

- Potvrđeno da je podržan: Nothing Phone (2a) (Pacman)
- Poznato da radi (nepotpuna podrška): CMF Phone 1 (Tetris)
- Zapaženo: navodno Vivo X80 Pro nije proveravao bl2_ext čak ni kada je bio zaključan<sup>[[1]](#references)</sup>
- NothingOS 4 stable (BP2A.250605.031.A3, novembar 2025) ponovo je omogućio proveru bl2_ext; fenrir `pacman-v2.0` ponovo uspostavlja zaobilaženje kombinovanjem beta Preloader-a sa zakrpljenim LK<sup>[[3]](#references)</sup>
- Industrijski izveštaji ukazuju na dodatne dobavljače zasnovane na lk2 koji isporučuju istu logičku grešku, pa očekujte dalje preklapanje u izdanjima MTK-a tokom 2024–2025.<sup>[[2]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="mtk-da-readback-and-seccfg-manipulation-with-penumbra"></span>Čitanje MTK DA podataka i manipulacija seccfg-om pomoću Penumbre

Penumbra je Rust paket/CLI/TUI koji automatizuje interakciju sa MTK preloaderom/bootrom-om preko USB-a za operacije u DA režimu. Uz fizički pristup ranjivom telefonu (koji dozvoljava DA ekstenzije), može da pronađe MTK USB port, učita blob agenta za preuzimanje (DA) i izda privilegovane komande, kao što su promena stanja zaključavanja seccfg-a i čitanje particija.<sup>[[5]](#references)</sup>

- **Podešavanje okruženja/drivera**: Na Linuxu instalirajte `libudev`, dodajte korisnika u grupu `dialout` i kreirajte udev pravila ili pokrenite program pomoću `sudo` ako čvor uređaja nije dostupan. Podrška za Windows je nepouzdana; ponekad radi samo nakon zamene MTK drivera sa WinUSB-om pomoću programa Zadig (prema uputstvima projekta).
- **Tok rada**: Učitajte DA sadržaj (npr. `std::fs::read("../DA_penangf.bin")`), proveravajte dostupnost MTK porta pomoću `find_mtk_port()` i napravite sesiju pomoću `DeviceBuilder::with_mtk_port(...).with_da_data(...)`. Kada `init()` dovrši rukovanje i prikupi podatke o uređaju, proverite zaštite pomoću bitnih polja `dev_info.target_config()` (ako je bit 0 postavljen → SBC je omogućen). Uđite u DA režim i pokušajte da pozovete `set_seccfg_lock_state(LockFlag::Unlock)`—ovo uspeva samo ako uređaj prihvata ekstenzije. Particije se mogu sačuvati u datoteku pomoću `read_partition("lk_a", &mut progress_cb, &mut writer)` radi analize van mreže ili zakrpe.
- **Uticaj na bezbednost**: Uspešno otključavanje seccfg-a ponovo otvara puteve za flešovanje nepotpisanih slika za pokretanje sistema, što omogućava trajno kompromitovanje, poput bl2_ext EL3 zakrpe opisane iznad. Čitanje particija pruža artefakte firmvera za reverzno inženjerstvo i pravljenje izmenjenih slika.

<details>
<summary>Rust DA sesija + otključavanje seccfg-a + ispis particije (Penumbra)</summary>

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

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Fenrir – zaobilaženje bezbednog pokretanja pomoću MediaTek bl2_ext (PoC)](https://github.com/R0rt1z2/fenrir)
- [2] [Cyber Security News – Objavljen PoC exploit za ranjivost koja omogućava izvršavanje koda na telefonu Nothing](https://cybersecuritynews.com/nothing-phone-code-execution-vulnerability/)
- [3] [Izlazak Fenrir pacman-v2.0 (paket za zaobilaženje zaštite u NothingOS 4)](https://github.com/R0rt1z2/fenrir/releases/tag/pacman-v2.0)
- [4] [The Cyber Express – Fenrirov PoC narušava bezbedno pokretanje na telefonu Nothing 2a/CMF1](https://thecyberexpress.com/fenrir-poc-for-nothing-phone-2a-cmf1/)
- [5] [Penumbra – alati za MTK DA flešovanje/čitanje i rad sa seccfg-om](https://github.com/shomykohai/penumbra)

{{#include ../../banners/hacktricks-training.md}}
