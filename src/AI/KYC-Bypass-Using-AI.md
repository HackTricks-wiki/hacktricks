# <span class="translation-source-anchor" id="kyc-bypass-using-ai"></span>Zaobilaženje KYC-a pomoću veštačke inteligencije

{{#include ../banners/hacktricks-training.md}}

Generativni modeli mogu da se koriste za **zaobilaženje procesa KYC provere, potvrde starosti i biometrijske provere živosti zasnovanih na pregledaču**. Slaba tačka često **nije** prenos podataka niti dobavljač usluge provere živosti u oblaku, već **granica poverenja kamere**: pregledač na računaru obično veruje svakom uređaju koji `getUserMedia()` izloži kao veb-kameru.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-attack-chain"></span>Praktični lanac napada

1. **Generisati medijski sadržaj koji ispunjava zahteve izazova** pomoću modela za pretvaranje videa u video, koristeći snimak izvornog glumca i referentnu sliku žrtve.<sup>[[1]](#references)</sup>
2. **Ubaciti falsifikovani tok pre potpisivanja ili otpremanja**, na primer preko virtuelne kamere za Linux napravljene pomoću `v4l2loopback` i napajane iz OBS-a ili FFmpeg-a.<sup>[[3]](#references)</sup>
3. Pustiti da pregledač i SDK dobavljača (WebRTC, AWS itd.) **snime, potpišu i otpreme kadrove pod kontrolom napadača kao da potiču sa prave veb-kamere**.<sup>[[2]](#references)</sup>

Ovo je važno tokom procena, jer potpisani delovi WebSocket poruka ili vlasničko kadriranje SDK-a mogu učiniti **neovlašćeno menjanje na mrežnom sloju** nepraktičnim, dok **ubacivanje na sloju kamere** i dalje funkcioniše.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="high-value-testing-angles"></span>Prioritetne oblasti testiranja

- **Prihvatanje virtuelne veb-kamere**: ako tok funkcioniše u pregledaču na računaru, proveriti da li se OBS, `v4l2loopback` ili virtuelne kamere dobavljača prihvataju kao uobičajeni periferni uređaji.<sup>[[1]](#references)</sup>
- **Preusmeravanje API-ja kamere na mobilnom uređaju**: izvorni tokovi mogu i dalje biti ranjivi kada instrumentacija tokom izvršavanja, poput Frida-e, presreće API-je kamere i zamenjuje baferе senzora kadrovima iz MP4 datoteke ili virtuelne kamere zasnovane na emulatoru. Za ovo je potrebna kontrola nad okruženjem u kom se klijent izvršava, pa bi to trebalo procenjivati zajedno sa signalima root/jailbreak statusa i integriteta aplikacije.<sup>[[1]](#references)</sup>
- **Ublažavanje ograničenja**: stranice koje zahtevaju tačne vrednosti za `deviceId`, `frameRate`, `width`, `height` ili `facingMode` ponekad se mogu zaobići presretanjem i izmenom funkcije `navigator.mediaDevices.getUserMedia` i zamenom strogih ograničenja širim opsezima.<sup>[[4]](#references)</sup>
- **Generisanje niskog kvaliteta uz naknadnu obradu**: testirati da li se jeftino generisani video može dovoljno kvalitetno povećati ili mu interpolirati kadrove pomoću FFmpeg-a kako bi ispunio ograničenja snimanja.<sup>[[1]](#references)</sup>
- **Predvidljivi aktivni izazovi**: sekvence ponavljanih pokreta glave ili bljeskova svetlosti vredi snimiti i reprodukovati kroz generativni postupak.
- **Slabo otkrivanje ponovne reprodukcije**: jednostavne izmene scene, kao što su pomeranje izreza ili položaja, promene preklapanja ili blagi pokreti, mogu biti dovoljne ako logika zaštite od ponovne reprodukcije proverava samo površnu sličnost kadrova.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="mobile-vs-desktop-trust-differences"></span>Razlike u poverenju između mobilnih uređaja i računara

Izvorne mobilne aplikacije mogu povećati troškove napadača pomoću:<sup>[[1]](#references)</sup>

- **signala porekla ili atestacije potkrepljenih hardverom**, uključujući dokaze potkrepljene bezbednosnim elementom, kada ih platforma i stek za snimanje zaista izlažu;
- signala **integriteta izvršavanja** , kao što su **Play Integrity** ili **App Attest**;<sup>[[5]](#references)[[6]](#references)</sup>
- **korelacije kretanja** između videa i telemetrije akcelerometra ili žiroskopa.

Veb-tokovima na računarima obično nedostaje ekvivalentan lanac poverenja kamere, pa su oni uglavnom put najmanjeg otpora.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="defensive-review-notes"></span>Napomene za bezbednosni pregled

Pri pregledu KYC integracije ili integracije provere živosti, proverite da li ona:<sup>[[1]](#references)</sup>

- omogućava **rezervnu opciju za desktop pregledač** u procesu koji je modelovan u pogledu pretnji samo za mobilno snimanje;
- uglavnom se oslanja na **algoritamsku proveru živosti** bez snažne ljudske eskalacije za sumnjive sesije;
- koristi **stabilne ili predvidljive izazove** koji se mogu unapred snimiti i proslediti u proces generisanja;
- otkriva **monkeypatching funkcije `getUserMedia`**, virtuelne kamere, nedosledne telemetrijske podatke o hardveru pregledača ili nedostatak atestacije uređaja.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Synacktiv — KYC: zaobilaženje provere starosti pomoću generativnih video modela](https://www.synacktiv.com/en/publications/kyc-bypass-age-verification-using-generative-video-models.html)
- [2] [Amazon Rekognition – provera živosti lica](https://docs.aws.amazon.com/rekognition/latest/dg/face-liveness.html)
- [3] [v4l2loopback](https://github.com/v4l2loopback/v4l2loopback)
- [4] [MDN — MediaDevices.getUserMedia()](https://developer.mozilla.org/en-US/docs/Web/API/MediaDevices/getUserMedia)
- [5] [Android програмери — Play Integrity API](https://developer.android.com/google/play/integrity)
- [6] [Apple Developer — Потврда апликације](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity)

{{#include ../banners/hacktricks-training.md}}
