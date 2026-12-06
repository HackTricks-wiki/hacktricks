# <span class="translation-source-anchor" id="video-and-audio-file-analysis"></span>Analiza video i audio datoteka

{{#include ../../../banners/hacktricks-training.md}}

**Manipulacija audio i video datotekama** je čest element u **forenzičkim CTF izazovima**, gde se koriste **steganografija** i analiza metapodataka za skrivanje ili otkrivanje tajnih poruka. Alati kao što su **[mediainfo](https://mediaarea.net/en/MediaInfo)** i **`exiftool`** ključni su za pregled metapodataka datoteka i utvrđivanje tipova sadržaja.<sup>[[1]](#references)</sup>

U audio izazovima, **[Audacity](http://www.audacityteam.org/)** se izdvaja kao vrhunski alat za prikaz talasnih oblika i analizu spektrograma, što je ključno za otkrivanje teksta kodiranog u audio-zapisu. **[Sonic Visualiser](http://www.sonicvisualiser.org/)** se naročito preporučuje za detaljnu analizu spektrograma. **Audacity** omogućava obradu zvuka, na primer usporavanje ili obrtanje numera radi otkrivanja skrivenih poruka. **[Sox](http://sox.sourceforge.net/)**, pomoćni program za komandnu liniju, odličan je za konvertovanje i uređivanje audio datoteka.<sup>[[1]](#references)</sup>

Manipulacija **najmanje značajnim bitovima (LSB)** uobičajena je tehnika u audio i video steganografiji, koja iskorišćava blokove fiksne veličine u medijskim datotekama za diskretno ugrađivanje podataka. **[Multimon-ng](http://tools.kali.org/wireless-attacks/multimon-ng)** je koristan za dekodiranje poruka skrivenih u obliku **DTMF tonova** ili **Morzeove azbuke**.<sup>[[1]](#references)</sup>

Postupke za izdvajanje audio-specifičnih spektrograma, WAV LSB podataka i DTMF tonova potražite u odeljku [Audio steganografija](../../../stego/audio/README.md).

Video izazovi često uključuju formate kontejnera koji objedinjuju audio i video tokove. **[FFmpeg](http://ffmpeg.org/)** je prvi izbor za analizu i obradu ovih formata; može da demultipleksira i reprodukuje sadržaj. Za programere, **[ffmpy](http://ffmpy.readthedocs.io/en/latest/examples.html)** integriše mogućnosti FFmpeg-a u Python radi napredne interakcije putem skripti.<sup>[[1]](#references)</sup>

Ovaj skup alata naglašava raznovrsnost potrebnu u CTF izazovima, gde učesnici moraju da primenjuju širok spektar tehnika analize i obrade kako bi otkrili skrivene podatke u audio i video datotekama.

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Analiza video i audio datoteka – CTF terenski vodič Trail of Bits](https://trailofbits.github.io/ctf/forensics/)

{{#include ../../../banners/hacktricks-training.md}}
