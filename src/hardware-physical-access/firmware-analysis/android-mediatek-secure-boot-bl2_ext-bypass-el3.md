# <span class="translation-source-anchor" id="mediatek-bl2_ext-secure-boot-bypass-el3-code-execution"></span>MediaTek bl2_ext Secure-Boot-Umgehung (EL3-Codeausführung)

{{#include ../../banners/hacktricks-training.md}}

Diese Seite dokumentiert einen praktischen Secure-Boot-Angriff auf mehrere MediaTek-Plattformen, bei dem eine Verifikationslücke ausgenutzt wird, wenn die Bootloader-Konfiguration des Geräts (seccfg) „entsperrt“ ist. Die Schwachstelle ermöglicht es, ein modifiziertes bl2_ext auf ARM EL3 auszuführen und dadurch die nachgelagerte Signaturprüfung zu deaktivieren. So wird die Vertrauenskette unterbrochen und das Laden beliebiger unsignierter TEE-/GZ-/LK-/Kernel-Images ermöglicht.<sup>[[1]](#references)</sup>

> Vorsicht: Änderungen in der frühen Bootphase können Geräte dauerhaft unbrauchbar machen, wenn Offsets falsch sind. Erstellen Sie immer vollständige Dumps und sorgen Sie für eine zuverlässige Wiederherstellungsmöglichkeit.

## <span class="translation-source-anchor" id="affected-boot-flow-mediatek"></span>Betroffener Bootablauf (MediaTek)

- Normaler Ablauf: BootROM → Preloader → bl2_ext (EL3, verifiziert) → TEE → GenieZone (GZ) → LK/AEE → Linux-Kernel (EL1)
- Anfälliger Ablauf: Wenn seccfg auf „entsperrt“ gesetzt ist, überspringt der Preloader möglicherweise die Verifizierung von bl2_ext. Der Preloader springt dennoch zu bl2_ext auf EL3, sodass ein präpariertes bl2_ext anschließend nicht verifizierte Komponenten laden kann.

Zentrale Vertrauensgrenze:
- bl2_ext wird auf EL3 ausgeführt und ist für die Verifizierung von TEE, GenieZone, LK/AEE und dem Kernel zuständig. Wenn bl2_ext selbst nicht authentifiziert wird, lässt sich der Rest der Vertrauenskette problemlos umgehen.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="root-cause"></span>Ursache

Bei betroffenen Geräten erzwingt der Preloader keine Authentifizierung der bl2_ext-Partition, wenn seccfg den Status „entsperrt“ angibt. Dadurch kann ein vom Angreifer kontrolliertes bl2_ext geflasht werden, das auf EL3 ausgeführt wird.

In bl2_ext kann die Funktion für die Verifizierungsrichtlinie so gepatcht werden, dass sie stets meldet, eine Verifizierung sei nicht erforderlich (oder stets erfolgreich ist). Dadurch wird die Bootkette gezwungen, unsignierte TEE-/GZ-/LK-/Kernel-Images zu akzeptieren. Da dieser Patch auf EL3 ausgeführt wird, ist er auch dann wirksam, wenn nachgelagerte Komponenten eigene Prüfungen implementieren.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-exploit-chain"></span>Praktische Angriffskette

1. Bootloader-Partitionen (Preloader, bl2_ext, LK/AEE usw.) über OTA-/Firmware-Pakete, EDL-/DA-Auslesen oder Hardware-Dumps beschaffen.
2. Die Verifizierungsroutine von bl2_ext ermitteln und so patchen, dass die Verifizierung immer übersprungen oder akzeptiert wird.
3. Das modifizierte bl2_ext über Fastboot, DA oder ähnliche Wartungskanäle flashen, die auf entsperrten Geräten weiterhin verfügbar sind.
4. Neustarten; der Preloader springt zu dem gepatchten bl2_ext auf EL3, das anschließend unsignierte nachgelagerte Images (gepatchte TEE-/GZ-/LK-/Kernel-Images) lädt und die Durchsetzung der Signaturprüfung deaktiviert.<sup>[[1]](#references)</sup>

Ist das Gerät als gesperrt konfiguriert (seccfg locked), sollte der Preloader bl2_ext verifizieren. In dieser Konfiguration schlägt dieser Angriff fehl, sofern keine andere Schwachstelle das Laden eines unsignierten bl2_ext ermöglicht.

## <span class="translation-source-anchor" id="triage-expdb-boot-logs"></span>Triage (expdb-Bootprotokolle)

- Boot-/expdb-Protokolle rund um das Laden von bl2_ext auslesen. Wenn `img_auth_required = 0` gilt und die Zertifikatsverifizierung ~0 ms dauert, wird die Verifizierung wahrscheinlich übersprungen.<sup>[[1]](#references)</sup>

Beispiel eines Protokollauszugs:

```
[PART] img_auth_required = 0
[PART] Image with header, name: bl2_ext, addr: FFFFFFFFh, mode: FFFFFFFFh, size:654944, magic:58881688h
[PART] part: lk_a img: bl2_ext cert vfy(0 ms)
```

- Bei einigen Geräten wird die Verifizierung von bl2_ext selbst im gesperrten Zustand übersprungen; bei den sekundären lk2-Bootloader-Pfaden wurde dieselbe Lücke beobachtet. Wenn ein Preloader nach einem OTA-Update für bl2_ext im entsperrten Zustand `img_auth_required = 1` protokolliert, wurde die Durchsetzung wahrscheinlich wiederhergestellt.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="verification-logic-locations"></span>Fundstellen der Verifizierungslogik

- Die betreffende Prüfung befindet sich in der Regel im bl2_ext-Image in Funktionen mit Namen wie `verify_img` oder `sec_img_auth`.
- Die gepatchte Version erzwingt, dass die Funktion Erfolg zurückgibt oder den Aufruf der Verifizierungsfunktion vollständig umgeht.<sup>[[1]](#references)</sup>

Beispiel für einen Patch-Ansatz (konzeptionell):
- Die Funktion finden, die `sec_img_auth` für TEE-, GZ-, LK- und Kernel-Images aufruft.
- Ihren Funktionsrumpf durch einen Stub ersetzen, der sofort Erfolg zurückgibt, oder den bedingten Sprung überschreiben, der einen Verifizierungsfehler behandelt.

Sicherstellen, dass der Patch den Stack-/Frame-Aufbau beibehält und den aufrufenden Funktionen die erwarteten Statuscodes zurückgibt.<sup>[[1]](#references)</sup>

## Fenrir-PoC-Workflow (Nothing/CMF)

Fenrir ist ein Referenz-Patching-Toolkit für dieses Problem (Nothing Phone (2a) vollständig unterstützt; CMF Phone 1 teilweise).<sup>[[1]](#references)</sup> Auf hoher Ebene:
- Das Bootloader-Image des Geräts an der Stelle ablegen `bin/<device>.bin`.
- Ein gepatchtes Image erstellen, das die bl2_ext-Verifizierungsrichtlinie deaktiviert.
- Die resultierende Payload flashen (Fastboot-Hilfsprogramm wird bereitgestellt).

```bash
./build.sh pacman                    # build from bin/pacman.bin
./build.sh pacman /path/to/boot.bin  # build from a custom bootloader path
./flash.sh                           # flash via fastboot
```

Einen anderen Flash-Kanal verwenden, falls Fastboot nicht verfügbar ist.

## <span class="translation-source-anchor" id="el3-patching-notes"></span>Hinweise zum EL3-Patching

- bl2_ext wird in ARM EL3 ausgeführt. Abstürze an dieser Stelle können ein Gerät unbrauchbar machen, bis es per EDL/DA oder über Testpunkte neu geflasht wird.
- Board-spezifische Protokollierung/UART verwenden, um den Ausführungspfad zu überprüfen und Abstürze zu diagnostizieren.
- Sicherungen aller zu ändernden Partitionen aufbewahren und zunächst auf entbehrlicher Hardware testen.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="implications"></span>Auswirkungen

- Codeausführung in EL3 nach dem Preloader und vollständiger Zusammenbruch der Vertrauenskette für den restlichen Bootvorgang.
- Möglichkeit, nicht signiertes TEE/GZ/LK/Kernel zu booten, wodurch die Erwartungen an Secure Boot/verifiziertes Booten umgangen und dauerhafte Kompromittierungen ermöglicht werden.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="device-notes"></span>Gerätehinweise

- Bestätigt unterstützt: Nothing Phone (2a) (Pacman)
- Bekannt funktionsfähig (unvollständige Unterstützung): CMF Phone 1 (Tetris)
- Beobachtung: Beim Vivo X80 Pro wurde Berichten zufolge bl2_ext selbst im gesperrten Zustand nicht verifiziert<sup>[[1]](#references)</sup>
- NothingOS 4 Stable (BP2A.250605.031.A3, Nov. 2025) hat die bl2_ext-Verifizierung wieder aktiviert; fenrir `pacman-v2.0` stellt die Umgehung wieder her, indem der Beta-Preloader mit einem gepatchten LK kombiniert wird<sup>[[3]](#references)</sup>
- Branchenberichte heben weitere auf lk2 basierende Anbieter hervor, die denselben Logikfehler ausliefern. Daher ist mit weiteren Überschneidungen bei MTK-Releases von 2024 bis 2025 zu rechnen.<sup>[[2]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="mtk-da-readback-and-seccfg-manipulation-with-penumbra"></span>MTK-DA-Readback und seccfg-Manipulation mit Penumbra

Penumbra ist ein Rust-Crate/eine CLI/eine TUI, das die Interaktion mit dem MTK-Preloader/Boot-ROM über USB für Vorgänge im DA-Modus automatisiert. Mit physischem Zugriff auf ein anfälliges Mobiltelefon (DA-Erweiterungen müssen zulässig sein) kann es den MTK-USB-Port ermitteln, einen Download-Agent- (DA-)Blob laden und privilegierte Befehle ausführen, etwa das Ändern des seccfg-Sperrstatus und das Auslesen von Partitionen.<sup>[[5]](#references)</sup>

- **Umgebungs-/Treiberkonfiguration**: Installieren Sie unter Linux `libudev`, fügen Sie den Benutzer der Gruppe `dialout` hinzu und erstellen Sie udev-Regeln oder führen Sie den Vorgang mit `sudo` aus, falls der Zugriff auf den Geräteknoten nicht möglich ist. Die Windows-Unterstützung ist unzuverlässig; manchmal funktioniert sie nur, nachdem der MTK-Treiber mithilfe von Zadig durch WinUSB ersetzt wurde (gemäß Projekthinweisen).
- **Arbeitsablauf**: Lesen Sie eine DA-Nutzlast (z. B. `std::fs::read("../DA_penangf.bin")`), warten Sie mit `find_mtk_port()` auf den MTK-Port und erstellen Sie eine Sitzung mit `DeviceBuilder::with_mtk_port(...).with_da_data(...)`. Nach Abschluss des Handshakes und dem Erfassen der Geräteinformationen durch `init()` können Sie den Schutz anhand der Bitfelder von `dev_info.target_config()` überprüfen (Bit 0 gesetzt → SBC aktiviert). Wechseln Sie in den DA-Modus und versuchen Sie `set_seccfg_lock_state(LockFlag::Unlock)` – dies gelingt nur, wenn das Gerät Erweiterungen akzeptiert. Partitionen lassen sich mit `read_partition("lk_a", &mut progress_cb, &mut writer)` für Offline-Analysen oder zum Patchen auslesen.
- **Sicherheitsauswirkungen**: Durch erfolgreiches Entsperren von seccfg werden Flash-Pfade für unsignierte Boot-Images wieder geöffnet. Dadurch werden dauerhafte Kompromittierungen ermöglicht, etwa durch das oben beschriebene bl2_ext-EL3-Patching. Das Auslesen von Partitionen liefert Firmware-Artefakte für Reverse Engineering und die Erstellung modifizierter Images.

<details>
<summary>Rust-DA-Sitzung + seccfg-Entsperrung + Partitionsdump (Penumbra)</summary>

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

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Fenrir – Umgehung des MediaTek-bl2_ext-Secure-Boots (PoC)](https://github.com/R0rt1z2/fenrir)
- [2] [Cyber Security News – PoC-Exploit für die Codeausführungsschwachstelle im Nothing Phone veröffentlicht](https://cybersecuritynews.com/nothing-phone-code-execution-vulnerability/)
- [3] [Fenrir-pacman-v2.0-Release (NothingOS-4-Umgehungspaket)](https://github.com/R0rt1z2/fenrir/releases/tag/pacman-v2.0)
- [4] [The Cyber Express – Fenrir-PoC umgeht Secure Boot auf Nothing Phone 2a/CMF1](https://thecyberexpress.com/fenrir-poc-for-nothing-phone-2a-cmf1/)
- [5] [Penumbra – MTK-DA-Flash-/Readback- und seccfg-Tools](https://github.com/shomykohai/penumbra)

{{#include ../../banners/hacktricks-training.md}}
