# <span class="translation-source-anchor" id="video-and-audio-file-analysis"></span>Ontleding van video- en oudiolêers

{{#include ../../../banners/hacktricks-training.md}}

**Manipulering van oudio- en videolêers** is ’n belangrike deel van **CTF-forensiese uitdagings**, waar **steganografie** en metadata-ontleding gebruik word om geheime boodskappe weg te steek of te onthul. Gereedskap soos **[mediainfo](https://mediaarea.net/en/MediaInfo)** en **`exiftool`** is noodsaaklik om lêermetadata te ondersoek en inhoudtipes te identifiseer.<sup>[[1]](#references)</sup>

Vir oudio-uitdagings is **[Audacity](http://www.audacityteam.org/)** ’n uitstekende hulpmiddel om golfvorms te bekyk en spektrogramme te ontleed, wat noodsaaklik is om teks te ontbloot wat in oudio geënkodeer is. **[Sonic Visualiser](http://www.sonicvisualiser.org/)** word sterk aanbeveel vir gedetailleerde spektrogramontleding. **Audacity** maak oudiomanipulering moontlik, soos om snitte stadiger te speel of om te keer, sodat versteekte boodskappe opgespoor kan word. **[Sox](http://sox.sourceforge.net/)**, ’n opdragreëlhulpmiddel, is uitstekend om oudiolêers om te skakel en te redigeer.<sup>[[1]](#references)</sup>

Manipulering van **Least Significant Bits (LSB)** is ’n algemene tegniek in oudio- en videosteganografie. Dit benut die vaste-grootte segmente van medialêers om data ongemerk in te bed. **[Multimon-ng](http://tools.kali.org/wireless-attacks/multimon-ng)** is nuttig om boodskappe te dekodeer wat as **DTMF-tone** of **Morsekode** versteek is.<sup>[[1]](#references)</sup>

Vir prosedures om oudio-spesifieke spektrogramme, WAV-LSB en DTMF te onttrek, sien [Oudiosteganografie](../../../stego/audio/README.md).

Video-uitdagings behels dikwels houerformate wat oudio- en videostrome saamvoeg. **[FFmpeg](http://ffmpeg.org/)** is die voorkeurhulpmiddel om hierdie formate te ontleed en te manipuleer, en kan inhoud demultiplekseer en terugspeel. Vir ontwikkelaars integreer **[ffmpy](http://ffmpy.readthedocs.io/en/latest/examples.html)** FFmpeg se vermoëns in Python vir gevorderde, skripbare interaksies.<sup>[[1]](#references)</sup>

Hierdie verskeidenheid hulpmiddels beklemtoon die veelsydigheid wat in CTF-uitdagings nodig is, waar deelnemers ’n breë spektrum ontleding- en manipulasietegnieke moet gebruik om versteekte data in oudio- en videolêers te ontbloot.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Ontleding van video- en oudiolêers – Trail of Bits CTF Field Guide](https://trailofbits.github.io/ctf/forensics/)

{{#include ../../../banners/hacktricks-training.md}}
