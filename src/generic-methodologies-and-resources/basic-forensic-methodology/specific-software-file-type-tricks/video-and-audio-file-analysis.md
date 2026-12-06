# <span class="translation-source-anchor" id="video-and-audio-file-analysis"></span>Uchambuzi wa Faili za Video na Sauti

{{#include ../../../banners/hacktricks-training.md}}

**Uchakataji wa faili za sauti na video** ni sehemu muhimu ya **changamoto za uchunguzi wa kidijitali za CTF**, unaotumia **steganografia** na uchanganuzi wa metadata kuficha au kufichua ujumbe wa siri. Zana kama vile **[mediainfo](https://mediaarea.net/en/MediaInfo)** na **`exiftool`** ni muhimu kwa kukagua metadata ya faili na kutambua aina za maudhui.<sup>[[1]](#references)</sup>

Kwa changamoto za sauti, **[Audacity](http://www.audacityteam.org/)** ni zana bora ya kutazama maumbo ya mawimbi na kuchanganua spektrogramu, jambo muhimu katika kugundua maandishi yaliyosimbwa ndani ya sauti. **[Sonic Visualiser](http://www.sonicvisualiser.org/)** inapendekezwa sana kwa uchanganuzi wa kina wa spektrogramu. **Audacity** huruhusu uchakataji wa sauti, kama vile kupunguza kasi au kurudisha nyuma nyimbo, ili kugundua ujumbe uliofichwa. **[Sox](http://sox.sourceforge.net/)**, zana ya kutumia kwenye mstari wa amri, ni bora katika kubadilisha na kuhariri faili za sauti.<sup>[[1]](#references)</sup>

Uchakataji wa **biti zenye umuhimu mdogo zaidi (LSB)** ni mbinu ya kawaida katika steganografia ya sauti na video, inayotumia vipande vya ukubwa usiobadilika vya faili za midia kupachika data kwa siri. **[Multimon-ng](http://tools.kali.org/wireless-attacks/multimon-ng)** ni muhimu kwa kusimbua ujumbe uliofichwa kama **toni za DTMF** au **msimbo wa Morse**.<sup>[[1]](#references)</sup>

Kwa taratibu za uchimbaji wa spektrogramu mahususi za sauti, LSB za WAV na DTMF, tazama [Steganografia ya Sauti](../../../stego/audio/README.md).

Changamoto za video mara nyingi huhusisha miundo ya kontena inayounganisha mitiririko ya sauti na video. **[FFmpeg](http://ffmpeg.org/)** ndiyo zana inayopendelewa kwa kuchanganua na kuchakata miundo hii, na inaweza kutenganisha mitiririko na kucheza maudhui. Kwa wasanidi programu, **[ffmpy](http://ffmpy.readthedocs.io/en/latest/examples.html)** huunganisha uwezo wa FFmpeg katika Python kwa mwingiliano wa hali ya juu unaoweza kuandikwa kama hati.<sup>[[1]](#references)</sup>

Wingi huu wa zana unaonyesha uwezo mbalimbali unaohitajika katika changamoto za CTF, ambapo washiriki lazima watumie mbinu mbalimbali za uchanganuzi na uchakataji ili kugundua data iliyofichwa ndani ya faili za sauti na video.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Uchambuzi wa faili za Video na Sauti – Mwongozo wa CTF wa Trail of Bits](https://trailofbits.github.io/ctf/forensics/)

{{#include ../../../banners/hacktricks-training.md}}
