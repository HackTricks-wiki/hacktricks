# Esteganografía de audio

{{#include ../../banners/hacktricks-training.md}}

Patrones comunes:

- Mensajes en espectrogramas
- Ocultación de datos LSB en WAV
- Codificación mediante DTMF / tonos de marcado
- Cargas útiles en metadatos

## Evaluación rápida

Antes de usar herramientas especializadas:

- Confirma los detalles del códec/contenedor y las anomalías:
  - `file audio`
  - `ffmpeg -v info -i audio -f null -`
- Si el audio contiene ruido o una estructura tonal, inspecciona pronto un espectrograma.

```bash
ffmpeg -v info -i stego.mp3 -f null -
```

## Esteganografía de espectrograma

### Técnica

La esteganografía en espectrogramas oculta datos modelando la energía a lo largo del tiempo y la frecuencia para que sea visible en un gráfico tiempo-frecuencia, mientras que el audio puede sonar como tonos o ruido.<sup>[[3]](#references)</sup>

### Sonic Visualiser

Herramienta principal para inspeccionar espectrogramas:

- [Sonic Visualiser](https://www.sonicvisualiser.org/)<sup>[[3]](#references)</sup>

### Alternativas

- Audacity (vista de espectrograma y filtros).<sup>[[6]](#references)</sup>
- `sox` puede generar espectrogramas desde la CLI:

```bash
sox input.wav -n spectrogram -o spectrogram.png
```

## Decodificación FSK / de módem

El audio con modulación por desplazamiento de frecuencia suele verse como tonos individuales alternos en un espectrograma. Cuando tengas una estimación aproximada de la frecuencia central, el desplazamiento y la tasa de baudios, prueba todas las posibilidades con `minimodem`:<sup>[[1]](#references)</sup>

```bash
# Visualize the band to pick baud/frequency
sox noise.wav -n spectrogram -o spec.png

# Try common bauds until printable text appears
minimodem -f noise.wav 45
minimodem -f noise.wav 300
minimodem -f noise.wav 1200
minimodem -f noise.wav 2400
```

`minimodem` admite Bell y otros modos FSK, además de frecuencias mark/space personalizadas; consulta sus opciones en lugar de asumir que cualquier grabación se puede autodetectar. Prueba `--rx-invert`, un modo de baud explícito o `--samplerate <Hz>` si la salida está distorsionada.<sup>[[4]](#references)</sup>

## WAV LSB

### Técnica

En PCM sin comprimir (WAV), cada muestra es un número entero. Modificar los bits menos significativos cambia la forma de onda muy ligeramente, así que los atacantes pueden ocultar:

- 1 bit por muestra (o más)
- Intercalados entre canales
- Con un paso o una permutación

Otras familias de ocultación en audio que puedes encontrar:

- Codificación de fase
- Ocultación mediante eco
- Inserción de espectro ensanchado
- Canales laterales del códec (según el formato y la herramienta)

### WavSteg

Los siguientes comandos usan WavSteg del toolkit `ragibson/Steganography`.<sup>[[2]](#references)</sup>

```bash
python3 WavSteg.py -r -b 1 -s sound.wav -o out.bin
python3 WavSteg.py -r -b 2 -s sound.wav -o out.bin
```

### DeepSound

- Repositorio oficial y versiones de DeepSound.<sup>[[7]](#references)</sup>

## DTMF / tonos de marcación

### Técnica

DTMF representa cada señal del teclado mediante una frecuencia de un grupo bajo y otra de un grupo alto. Si el audio se parece a tonos de teclado o a pitidos regulares de dos frecuencias, prueba a decodificar DTMF cuanto antes.<sup>[[5]](#references)</sup>

Decodificadores en línea:

- Herramienta de navegador `dtmf-detect`.<sup>[[8]](#references)</sup>
- `ribt/dtmf-decoder`, un decodificador de archivos de audio sin conexión.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Flagvent 2025 (Medium) — pink, la lista de deseos de Santa, metadatos navideños, ruido capturado](https://0xdf.gitlab.io/flagvent2025/medium)
- [2] [ragibson/Steganography](https://github.com/ragibson/Steganography#WavSteg)
- [3] [Sonic Visualiser — documentación](https://www.sonicvisualiser.org/documentation.html)
- [4] [kamalmostafa/minimodem — módem FSK de línea de comandos](https://github.com/kamalmostafa/minimodem)
- [5] [Recomendación Q.23 de ITU-T — características técnicas de los teléfonos de teclado](https://www.itu.int/rec/T-REC-Q.23/en)
- [6] [Audacity](https://www.audacityteam.org/)
- [7] [Jpinsoft/DeepSound — repositorio oficial y versiones](https://github.com/Jpinsoft/DeepSound)
- [8] [`dtmf-detect`](https://unframework.github.io/dtmf-detect/)
- [9] [ribt/dtmf-decoder](https://github.com/ribt/dtmf-decoder)

{{#include ../../banners/hacktricks-training.md}}
