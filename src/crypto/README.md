# <span class="translation-source-anchor" id="crypto"></span>Crittografia

{{#include ../banners/hacktricks-training.md}}

Questa sezione si concentra sulla crittografia pratica per i test di sicurezza e i CTF: riconoscere schemi comuni, scegliere gli strumenti adatti e applicare attacchi noti.

Per le tecniche che nascondono dati nei file, consulta la sezione **Steganografia** .

## <span class="translation-source-anchor" id="how-to-use-this-section"></span>Come usare questa sezione

Inizia identificando la primitiva e i suoi parametri. Poi determina quali elementi l’attaccante può controllare o osservare, come un oracolo, un valore trapelato o il riutilizzo di un nonce, prima di scegliere un attacco.

### <span class="translation-source-anchor" id="ctf-workflow"></span>Flusso di lavoro per i CTF

{{#ref}}
ctf-workflow/README.md
{{#endref}}

### <span class="translation-source-anchor" id="symmetric-cryptography"></span>Crittografia simmetrica

{{#ref}}
symmetric/README.md
{{#endref}}

### <span class="translation-source-anchor" id="hashes-macs-and-kdfs"></span>Hash, MAC e KDF

{{#ref}}
hashes/README.md
{{#endref}}

### <span class="translation-source-anchor" id="public-key-cryptography"></span>Crittografia a chiave pubblica

{{#ref}}
public-key/README.md
{{#endref}}

### <span class="translation-source-anchor" id="tls-and-certificates"></span>TLS e certificati

{{#ref}}
tls-and-certificates/README.md
{{#endref}}

### <span class="translation-source-anchor" id="cryptography-in-malware"></span>Crittografia nei malware

{{#ref}}
crypto-in-malware/README.md
{{#endref}}

### <span class="translation-source-anchor" id="miscellaneous"></span>Varie

{{#ref}}
ctf-misc/README.md
{{#endref}}

## <span class="translation-source-anchor" id="quick-setup"></span>Configurazione rapida

Crea un ambiente Python isolato e installa i pacchetti comunemente usati. La documentazione di PyCryptodome consiglia di installare `pycryptodome` con `pip`; SageMath fornisce istruzioni di installazione separate per ciascuna piattaforma supportata.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install pycryptodome gmpy2 sympy pwntools
```

SageMath è spesso utile per calcoli algebrici, su reticoli, RSA e curve ellittiche.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Documentazione di PyCryptodome - Installazione](https://www.pycryptodome.org/src/installation)
- [2] [Documentazione di SageMath - Guida all’installazione](https://doc.sagemath.org/html/en/installation/)

{{#include ../banners/hacktricks-training.md}}
