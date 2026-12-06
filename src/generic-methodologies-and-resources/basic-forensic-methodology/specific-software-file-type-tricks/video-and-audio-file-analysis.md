# <span class="translation-source-anchor" id="video-and-audio-file-analysis"></span>Análisis de archivos de vídeo y audio

{{#include ../../../banners/hacktricks-training.md}}

**La manipulación de archivos de audio y vídeo** es habitual en los **retos de análisis forense de CTF**, donde se aprovechan la **esteganografía** y el análisis de metadatos para ocultar o revelar mensajes secretos. Herramientas como **[mediainfo](https://mediaarea.net/en/MediaInfo)** y **`exiftool`** son esenciales para inspeccionar los metadatos de los archivos e identificar los tipos de contenido.<sup>[[1]](#references)</sup>

En los retos de audio, **[Audacity](http://www.audacityteam.org/)** destaca como una herramienta de primer nivel para visualizar formas de onda y analizar espectrogramas, algo esencial para descubrir texto codificado en el audio. Se recomienda especialmente **[Sonic Visualiser](http://www.sonicvisualiser.org/)** para el análisis detallado de espectrogramas. **Audacity** permite manipular el audio, por ejemplo, ralentizar las pistas o reproducirlas al revés para detectar mensajes ocultos. **[Sox](http://sox.sourceforge.net/)**, una utilidad de línea de comandos, destaca en la conversión y edición de archivos de audio.<sup>[[1]](#references)</sup>

La manipulación de **bits menos significativos (LSB)** es una técnica común en la esteganografía de audio y vídeo, que aprovecha los fragmentos de tamaño fijo de los archivos multimedia para incrustar datos discretamente. **[Multimon-ng](http://tools.kali.org/wireless-attacks/multimon-ng)** es útil para decodificar mensajes ocultos como **tonos DTMF** o **código Morse**.<sup>[[1]](#references)</sup>

Para consultar procedimientos específicos de audio para extraer espectrogramas, LSB de WAV y DTMF, véase [Esteganografía de audio](../../../stego/audio/README.md).

Los retos de vídeo suelen implicar formatos contenedores que agrupan flujos de audio y vídeo. **[FFmpeg](http://ffmpeg.org/)** es la herramienta de referencia para analizar y manipular estos formatos, y permite demultiplexar y reproducir el contenido. Para los desarrolladores, **[ffmpy](http://ffmpy.readthedocs.io/en/latest/examples.html)** integra las capacidades de FFmpeg en Python para permitir interacciones avanzadas mediante scripts.<sup>[[1]](#references)</sup>

Esta variedad de herramientas pone de relieve la versatilidad que exigen los retos de CTF, en los que los participantes deben emplear un amplio abanico de técnicas de análisis y manipulación para descubrir datos ocultos en archivos de audio y vídeo.

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Análisis de archivos de vídeo y audio: Guía de campo de CTF de Trail of Bits](https://trailofbits.github.io/ctf/forensics/)

{{#include ../../../banners/hacktricks-training.md}}
