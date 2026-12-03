# <span class="translation-source-anchor" id="kyc-bypass-using-ai"></span>KYC-omseiling met KI

{{#include ../banners/hacktricks-training.md}}

Generatiewe modelle kan gebruik word om **blaaiergebaseerde KYC-, ouderdomsverifikasie- en biometriese lewendigheidskontroles te omseil**. Die swak punt is dikwels **nie** die vervoerlaag of die wolkverskaffer van lewendigheidskontroles nie, maar die **vertrouensgrens van die kamera**: ’n rekenaarblaaier vertrou gewoonlik enige toestel wat `getUserMedia()` as ’n webkamera aanbied.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-attack-chain"></span>Praktiese aanvalsketting

1. **Genereer media wat aan die uitdaging voldoen** met ’n video-na-video-model, gebaseer op ’n bronakteur en ’n verwysingsbeeld van die slagoffer.<sup>[[1]](#references)</sup>
2. **Spuit die vervalste stroom in voordat dit onderteken of opgelaai word**, byvoorbeeld deur ’n virtuele Linux-kamera te skep met `v4l2loopback` en dit deur OBS of FFmpeg te voed.<sup>[[3]](#references)</sup>
3. Laat die blaaier en verskaffer se SDK (WebRTC, AWS, ens.) **die aanvallerbeheerde rame vaslê, onderteken en oplaai asof hulle van ’n regte webkamera afkomstig is**.<sup>[[2]](#references)</sup>

Dit is belangrik tydens assesserings omdat ondertekende WebSocket-brokkies of eie SDK-raamformatering **peutering op die netwerklaag** onprakties kan maak, terwyl **inspuiting op die kameralag** steeds werk.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="high-value-testing-angles"></span>Toetsgeleenthede met hoë waarde

- **Aanvaarding van virtuele webkameras**: as die werkvloei vanuit ’n rekenaarblaaier werk, toets of OBS, `v4l2loopback` of virtuele kameras van verskaffers as gewone randtoestelle aanvaar word.<sup>[[1]](#references)</sup>
- **Herverwysing van die kamera-API op mobiele toestelle**: oorspronklike toepassings kan steeds kwesbaar wees wanneer looptydinstrumentasie, soos Frida, kamera-API’s onderskep en sensorbuffers vervang met rame van ’n MP4-lêer of ’n virtuele kamera wat deur ’n emulator verskaf word. Dit vereis beheer oor die kliënt se uitvoeringsomgewing en behoort saam met wortel-/jailbreak- en toepassingintegriteitseine beoordeel te word.<sup>[[1]](#references)</sup>
- **Verslapping van beperkings**: bladsye wat presiese `deviceId`, `frameRate`, `width`, `height` of `facingMode` vereis, kan soms omseil word deur `navigator.mediaDevices.getUserMedia` te monkeypatch en streng beperkings met ruimer reekse te vervang.<sup>[[4]](#references)</sup>
- **Generering van lae gehalte plus naverwerking**: toets of goedkoop gegenereerde video genoegsaam opgeskaal of met FFmpeg geraamtegeïnterpoleer kan word om aan die vasleggingsbeperkings te voldoen.<sup>[[1]](#references)</sup>
- **Voorspelbare aktiewe uitdagings**: herhaalde reekse met kopbewegings of ligflitse is die moeite werd om op te neem en deur ’n generatiewe werkvloei af te speel.
- **Swak opsporing van herhaling**: eenvoudige veranderinge aan die toneel, soos verskuiwings in uitsnyding of posisie, veranderinge in oorleggings of effense beweging, kan genoeg wees wanneer die teenherhalingslogika slegs oppervlakkige ooreenkomste tussen rame nagaan.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="mobile-vs-desktop-trust-differences"></span>Verskille in vertroue tussen mobiele toestelle en rekenaars

Oorspronklike mobiele toepassings kan die aanvaller se koste verhoog met:<sup>[[1]](#references)</sup>

- **bewyse van herkoms of attestasieseine wat deur hardeware beveilig word**, insluitend bewyse wat deur ’n Secure Element beveilig word waar die platform en vasleggingsketting dit inderdaad beskikbaar stel;
- seine van **uitvoeringsintegriteit** , soos **Play Integrity** of **App Attest**;<sup>[[5]](#references)[[6]](#references)</sup>
- **bewegingskorrelasie** tussen video en telemetrie van ’n versnellingsmeter of giroskoop.

Webwerkvloeie op rekenaars het gewoonlik nie ’n gelykwaardige ketting van vertroue vir die kamera nie, en is dus oor die algemeen die maklikste weg.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="defensive-review-notes"></span>Notas vir verdedigende hersiening

Kontroleer tydens ’n hersiening van ’n KYC- of lewendigheidsintegrasie of dit:<sup>[[1]](#references)</sup>

- laat ’n **terugvalopsie vir rekenaarblaaiers** toe vir ’n werkvloei wat slegs vir mobiele vaslegging bedreigingsmodelleer is;
- steun meestal op **algoritmiese lewendigheidskontroles** sonder sterk menslike eskalasie vir verdagte sessies;
- gebruik **stabiele of voorspelbare uitdagings** wat vooraf opgeneem en in ’n genereringspyplyn ingevoer kan word;
- bespeur **`getUserMedia`-monkeypatching**, virtuele kameras, teenstrydige blaaierhardeware-telemetrie of ontbrekende toestelattestering.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Synacktiv - KYC: Ouderdomsverifikasie omseil met generatiewe videomodelle](https://www.synacktiv.com/en/publications/kyc-bypass-age-verification-using-generative-video-models.html)
- [2] [Amazon Rekognition se gesiglewenskragkontrole](https://docs.aws.amazon.com/rekognition/latest/dg/face-liveness.html)
- [3] [v4l2loopback](https://github.com/v4l2loopback/v4l2loopback)
- [4] [MDN - MediaDevices.getUserMedia()](https://developer.mozilla.org/en-US/docs/Web/API/MediaDevices/getUserMedia)
- [5] [Android-ontwikkelaars — Play Integrity API](https://developer.android.com/google/play/integrity)
- [6] [Apple-ontwikkelaar — App Attest](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity)

{{#include ../banners/hacktricks-training.md}}
