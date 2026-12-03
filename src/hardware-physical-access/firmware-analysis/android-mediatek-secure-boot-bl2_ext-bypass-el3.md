# <span class="translation-source-anchor" id="mediatek-bl2_ext-secure-boot-bypass-el3-code-execution"></span>Bypass del Secure Boot di MediaTek bl2_ext (esecuzione di codice EL3)

{{#include ../../banners/hacktricks-training.md}}

Questa pagina documenta una violazione pratica del Secure Boot su diverse piattaforme MediaTek, ottenuta sfruttando una lacuna di verifica quando la configurazione del bootloader del dispositivo (seccfg) è "sbloccata". La falla consente di eseguire un bl2_ext modificato ad ARM EL3 per disabilitare la verifica delle firme nei componenti successivi, annullando la catena di fiducia e consentendo il caricamento di TEE/GZ/LK/Kernel arbitrari e non firmati.<sup>[[1]](#references)</sup>

> Attenzione: le modifiche nelle prime fasi dell'avvio possono rendere i dispositivi definitivamente inutilizzabili se gli offset sono errati. Conservare sempre dump completi e una procedura di ripristino affidabile.

## <span class="translation-source-anchor" id="affected-boot-flow-mediatek"></span>Flusso di avvio vulnerabile (MediaTek)

- Percorso normale: BootROM → Preloader → bl2_ext (EL3, verificato) → TEE → GenieZone (GZ) → LK/AEE → kernel Linux (EL1)
- Percorso vulnerabile: quando seccfg è impostato su unlocked, Preloader potrebbe ignorare la verifica di bl2_ext. Preloader avvia comunque bl2_ext a EL3, quindi un bl2_ext appositamente predisposto può caricare in seguito componenti non verificati.

Confine di fiducia fondamentale:
- bl2_ext viene eseguito a EL3 ed è responsabile della verifica di TEE, GenieZone, LK/AEE e del kernel. Se bl2_ext non è autenticato, è facile aggirare il resto della catena.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="root-cause"></span>Causa principale

Nei dispositivi interessati, Preloader non impone l'autenticazione della partizione bl2_ext quando seccfg indica uno stato "sbloccato". Ciò consente di installare un bl2_ext controllato da un utente malintenzionato, che viene eseguito a EL3.

All'interno di bl2_ext, è possibile modificare la funzione che definisce i criteri di verifica affinché segnali sempre che la verifica non è necessaria (o che ha sempre esito positivo), costringendo la catena di avvio ad accettare immagini TEE/GZ/LK/Kernel non firmate. Poiché questa modifica viene eseguita a EL3, è efficace anche se i componenti successivi implementano controlli propri.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-exploit-chain"></span>Catena di exploit pratica

1. Ottenere le partizioni del bootloader (Preloader, bl2_ext, LK/AEE ecc.) tramite pacchetti OTA/firmware, lettura EDL/DA o dump hardware.
2. Individuare la routine di verifica di bl2_ext e modificarla affinché ignori o accetti sempre la verifica.
3. Installare il bl2_ext modificato tramite fastboot, DA o canali di manutenzione simili ancora consentiti sui dispositivi sbloccati.
4. Riavviare; Preloader avvia il bl2_ext modificato a EL3, che quindi carica immagini successive non firmate (TEE/GZ/LK/Kernel modificati) e disabilita l'imposizione della verifica delle firme.<sup>[[1]](#references)</sup>

Se il dispositivo è configurato come bloccato (seccfg locked), Preloader dovrebbe verificare bl2_ext. In tale configurazione, questo attacco fallirà, a meno che un'altra vulnerabilità non consenta di caricare un bl2_ext non firmato.

## <span class="translation-source-anchor" id="triage-expdb-boot-logs"></span>Analisi iniziale (log di avvio expdb)

- Esaminare i log di avvio/expdb relativi al caricamento di bl2_ext. Se `img_auth_required = 0` e il tempo di verifica del certificato è di circa 0 ms, è probabile che la verifica venga ignorata.<sup>[[1]](#references)</sup>

Esempio di estratto del log:

```
[PART] img_auth_required = 0
[PART] Image with header, name: bl2_ext, addr: FFFFFFFFh, mode: FFFFFFFFh, size:654944, magic:58881688h
[PART] part: lk_a img: bl2_ext cert vfy(0 ms)
```

- Alcuni dispositivi ignorano la verifica di bl2_ext anche quando sono bloccati; è stata riscontrata la stessa lacuna nei percorsi del bootloader secondario lk2. Se, dopo un aggiornamento OTA, Preloader registra `img_auth_required = 1` per bl2_ext mentre il dispositivo è sbloccato, è probabile che l'applicazione della verifica sia stata ripristinata.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="verification-logic-locations"></span>Posizioni della logica di verifica

- Il controllo pertinente si trova in genere nell’immagine bl2_ext, in funzioni denominate in modo simile a `verify_img` o `sec_img_auth`.
- La versione modificata forza la funzione a restituire un esito positivo oppure aggira completamente la chiamata di verifica.<sup>[[1]](#references)</sup>

Approccio di esempio alla patch (concettuale):
- Individua la funzione che chiama `sec_img_auth` sulle immagini TEE, GZ, LK e kernel.
- Sostituiscine il corpo con uno stub che restituisca immediatamente un esito positivo, oppure sovrascrivi il ramo condizionale che gestisce l’errore di verifica.

Assicurati che la patch preservi la configurazione dello stack/frame e restituisca ai chiamanti i codici di stato previsti.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="fenrir-poc-workflow-nothingcmf"></span>Flusso di lavoro della PoC Fenrir (Nothing/CMF)

Fenrir è un toolkit di riferimento per applicare patch a questo problema (supporto completo per Nothing Phone (2a); supporto parziale per CMF Phone 1).<sup>[[1]](#references)</sup> In breve:
- Inserisci l’immagine del bootloader del dispositivo come `bin/<device>.bin`.
- Crea un’immagine modificata che disabiliti i criteri di verifica di bl2_ext.
- Esegui il flashing del payload risultante (è disponibile un helper fastboot).

```bash
./build.sh pacman                    # build from bin/pacman.bin
./build.sh pacman /path/to/boot.bin  # build from a custom bootloader path
./flash.sh                           # flash via fastboot
```

Se fastboot non è disponibile, usa un altro canale di flashing.

## <span class="translation-source-anchor" id="el3-patching-notes"></span>Note sulle patch EL3

- bl2_ext viene eseguito in ARM EL3. Un arresto anomalo in questa fase può rendere inutilizzabile il dispositivo finché non viene rieseguito il flashing tramite EDL/DA o punti di test.
- Usa logging/UART specifici della scheda per convalidare il percorso di esecuzione e diagnosticare gli arresti anomali.
- Conserva copie di backup di tutte le partizioni modificate e fai prima i test su hardware sacrificabile.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="implications"></span>Implicazioni

- Esecuzione di codice EL3 dopo il Preloader e completo collasso della catena di fiducia per il resto del percorso di avvio.
- Possibilità di avviare TEE/GZ/LK/kernel non firmati, aggirando le garanzie previste dall’avvio sicuro/verificato e consentendo una compromissione persistente.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="device-notes"></span>Note sui dispositivi

- Supporto confermato: Nothing Phone (2a) (Pacman)
- Funzionante (supporto incompleto): CMF Phone 1 (Tetris)
- Osservazione: secondo quanto riferito, Vivo X80 Pro non verificava bl2_ext nemmeno quando era bloccato<sup>[[1]](#references)</sup>
- NothingOS 4 stabile (BP2A.250605.031.A3, novembre 2025) ha riattivato la verifica di bl2_ext; fenrir `pacman-v2.0` ripristina l’aggiramento combinando il Preloader beta con un LK modificato<sup>[[3]](#references)</sup>
- La copertura del settore evidenzia altri fornitori basati su lk2 che distribuiscono la stessa falla logica; sono quindi previste ulteriori sovrapposizioni tra le versioni MTK del 2024–2025.<sup>[[2]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="mtk-da-readback-and-seccfg-manipulation-with-penumbra"></span>Lettura dei dati DA e manipolazione di seccfg su MTK con Penumbra

Penumbra è un crate/CLI/TUI Rust che automatizza l'interazione via USB con il preloader/bootrom MTK per le operazioni in modalità DA. Con accesso fisico a un dispositivo vulnerabile (che consenta le estensioni DA), può individuare la porta USB MTK, caricare un blob Download Agent (DA) ed eseguire comandi privilegiati, come modificare lo stato di blocco di seccfg e leggere le partizioni.<sup>[[5]](#references)</sup>

- **Configurazione dell'ambiente e dei driver**: su Linux, installare `libudev`, aggiungere l'utente al gruppo `dialout` e creare regole udev oppure eseguire con `sudo` se il nodo del dispositivo non è accessibile. Il supporto Windows non è affidabile; a volte funziona solo dopo aver sostituito il driver MTK con WinUSB tramite Zadig (secondo le istruzioni del progetto).
- **Procedura**: leggere un payload DA (ad es. `std::fs::read("../DA_penangf.bin")`), cercare la porta MTK con `find_mtk_port()` e creare una sessione usando `DeviceBuilder::with_mtk_port(...).with_da_data(...)`. Dopo che `init()` completa l'handshake e raccoglie le informazioni sul dispositivo, verificare le protezioni tramite i campi di bit `dev_info.target_config()` (bit 0 impostato → SBC abilitato). Entrare in modalità DA e tentare `set_seccfg_lock_state(LockFlag::Unlock)`: l'operazione riesce solo se il dispositivo accetta le estensioni. È possibile eseguire il dump delle partizioni con `read_partition("lk_a", &mut progress_cb, &mut writer)` per analizzarle o applicarvi patch offline.
- **Impatto sulla sicurezza**: lo sblocco di seccfg consente di nuovo il flashing di immagini di avvio non firmate, rendendo possibili compromissioni persistenti, come l'applicazione di patch EL3 a bl2_ext descritta sopra. La lettura delle partizioni fornisce artefatti firmware utili per il reverse engineering e la creazione di immagini modificate.

<details>
<summary>Sessione DA Rust + sblocco seccfg + dump delle partizioni (Penumbra)</summary>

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

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Fenrir – Bypass del secure boot bl2_ext di MediaTek (PoC)](https://github.com/R0rt1z2/fenrir)
- [2] [Cyber Security News – Pubblicata una PoC per la vulnerabilità di esecuzione di codice sui telefoni Nothing](https://cybersecuritynews.com/nothing-phone-code-execution-vulnerability/)
- [3] [Rilascio di Fenrir pacman-v2.0 (pacchetto di bypass per NothingOS 4)](https://github.com/R0rt1z2/fenrir/releases/tag/pacman-v2.0)
- [4] [The Cyber Express – La PoC di Fenrir aggira il secure boot su Nothing Phone 2a/CMF1](https://thecyberexpress.com/fenrir-poc-for-nothing-phone-2a-cmf1/)
- [5] [Penumbra – Strumenti MTK DA per flashing/lettura e seccfg](https://github.com/shomykohai/penumbra)

{{#include ../../banners/hacktricks-training.md}}
