# <span class="translation-source-anchor" id="audio-steganography"></span>Steganografia audio

{{#include ../../banners/hacktricks-training.md}}

Schemi comuni:

- Messaggi nello spettrogramma
- Incorporamento LSB in WAV
- Codifica DTMF / toni di selezione
- Payload nei metadati

## <span class="translation-source-anchor" id="quick-triage"></span>Triage rapida

Prima di ricorrere a strumenti specializzati:

- Verifica i dettagli del codec e del contenitore, nonché eventuali anomalie:
  - `file audio`
  - `ffmpeg -v info -i audio -f null -`
- Se l’audio contiene suoni simili a rumore o una struttura tonale, esamina subito uno spettrogramma.

```bash
ffmpeg -v info -i stego.mp3 -f null -
```

## <span class="translation-source-anchor" id="spectrogram-steganography"></span>Steganografia nello spettrogramma

### <span class="translation-source-anchor" id="technique"></span>Tecnica

La steganografia nello spettrogramma nasconde i dati modellando l’energia nel tempo e in frequenza, in modo che diventi visibile in un grafico tempo-frequenza, mentre l’audio può sembrare composto da toni o rumore.<sup>[[3]](#references)</sup>

### Sonic Visualiser

Strumento principale per esaminare gli spettrogrammi:

- [Sonic Visualiser](https://www.sonicvisualiser.org/)<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="alternatives"></span>Alternative

- Audacity (vista spettrogramma e filtri).<sup>[[6]](#references)</sup>
- `sox` può generare spettrogrammi dalla riga di comando:

```bash
sox input.wav -n spectrogram -o spectrogram.png
```

## <span class="translation-source-anchor" id="fsk--modem-decoding"></span>Decodifica FSK / modem

L’audio a modulazione FSK appare spesso nello spettrogramma come una successione di singoli toni alternati. Dopo aver stimato approssimativamente la frequenza centrale, la deviazione e il baud rate, prova a forza bruta con `minimodem`:<sup>[[1]](#references)</sup>

```bash
# Visualize the band to pick baud/frequency
sox noise.wav -n spectrogram -o spec.png

# Try common bauds until printable text appears
minimodem -f noise.wav 45
minimodem -f noise.wav 300
minimodem -f noise.wav 1200
minimodem -f noise.wav 2400
```

`minimodem` supporta Bell e altre modalità FSK, oltre a frequenze mark/space personalizzate; consulta le opzioni anziché presumere che ogni registrazione possa essere rilevata automaticamente. Prova `--rx-invert`, una modalità baud esplicita oppure `--samplerate <Hz>` se l’output è illeggibile.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="wav-lsb"></span>LSB in WAV

### <span class="translation-source-anchor" id="technique-1"></span>Tecnica

Per il PCM non compresso (WAV), ogni campione è un numero intero. Modificare i bit meno significativi cambia la forma d’onda in modo impercettibile, quindi gli attaccanti possono nascondere:

- 1 bit per campione (o più)
- Intercalati tra i canali
- Con un passo o una permutazione

Altre tecniche di occultamento audio che potresti incontrare:

- Codifica di fase
- Occultamento tramite eco
- Incorporamento a spettro espanso
- Canali laterali del codec (dipendenti dal formato e dagli strumenti)

### WavSteg

I comandi seguenti usano WavSteg del toolkit `ragibson/Steganography`.<sup>[[2]](#references)</sup>

```bash
python3 WavSteg.py -r -b 1 -s sound.wav -o out.bin
python3 WavSteg.py -r -b 2 -s sound.wav -o out.bin
```

### DeepSound

- Repository ufficiale e release di DeepSound.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="dtmf--dial-tones"></span>DTMF / toni di composizione

### <span class="translation-source-anchor" id="technique-2"></span>Tecnica

Il DTMF rappresenta ogni segnale della tastiera usando una frequenza di un gruppo basso e una di un gruppo alto. Se l’audio ricorda i toni di una tastiera o dei bip regolari a doppia frequenza, prova subito a decodificare il DTMF.<sup>[[5]](#references)</sup>

Decoder online:

- Strumento browser `dtmf-detect`.<sup>[[8]](#references)</sup>
- `ribt/dtmf-decoder`, un decoder offline per file audio.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Flagvent 2025 (Medio) — pink, Santa’s Wishlist, Christmas Metadata, Captured Noise](https://0xdf.gitlab.io/flagvent2025/medium)
- [2] [ragibson/Steganography](https://github.com/ragibson/Steganography#WavSteg)
- [3] [Sonic Visualiser — documentazione](https://www.sonicvisualiser.org/documentation.html)
- [4] [kamalmostafa/minimodem — modem FSK a riga di comando](https://github.com/kamalmostafa/minimodem)
- [5] [Raccomandazione ITU-T Q.23 — caratteristiche tecniche degli apparecchi telefonici a tastiera](https://www.itu.int/rec/T-REC-Q.23/en)
- [6] [Audacity](https://www.audacityteam.org/)
- [7] [Jpinsoft/DeepSound — repository ufficiale e versioni](https://github.com/Jpinsoft/DeepSound)
- [8] [`dtmf-detect`](https://unframework.github.io/dtmf-detect/)
- [9] [ribt/dtmf-decoder](https://github.com/ribt/dtmf-decoder)

{{#include ../../banners/hacktricks-training.md}}
