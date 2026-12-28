# <span class="translation-source-anchor" id="public-key-crypto"></span>Crittografia a chiave pubblica

{{#include ../../banners/hacktricks-training.md}}

Molte sfide avanzate di crittografia nei CTF riguardano RSA, la crittografia a curve ellittiche (ECC), ECDSA, i reticoli o la generazione di numeri casuali debole.

## <span class="translation-source-anchor" id="recommended-tooling"></span>Strumenti consigliati

- [SageMath](https://www.sagemath.org/) per l’aritmetica modulare, le curve ellittiche e la riduzione dei reticoli<sup>[[1]](#references)</sup>
- [RsaCtfTool](https://github.com/RsaCtfTool/RsaCtfTool) per verificare le vulnerabilità RSA più comuni<sup>[[2]](#references)</sup>
- [FactorDB](https://factordb.com/) per verificare se un intero ha fattori noti<sup>[[3]](#references)</sup>
- La libreria Python [`ecdsa`](https://ecdsa.readthedocs.io/) per analizzare chiavi, firmare e verificare<sup>[[7]](#references)</sup>

## RSA

Inizia da qui quando una sfida fornisce `n`, `e` e `c`, oltre a un indizio come un modulo condiviso, un esponente basso, bit parziali della chiave o messaggi correlati.

{{#ref}}
rsa/README.md
{{#endref}}

## ECC / ECDSA

Se sono coinvolte delle firme, verifica prima il riutilizzo, la distorsione o la fuga di informazioni sul nonce, prima di supporre che sia necessario risolvere il problema del logaritmo discreto sottostante.

### <span class="translation-source-anchor" id="ecdsa-nonce-reuse--bias"></span>Riutilizzo / distorsione del nonce ECDSA

ECDSA richiede un numero segreto `k` nuovo per ogni messaggio. Se lo stesso `k` firma gli hash di due messaggi diversi, è possibile recuperare la chiave privata dai valori pubblici delle firme.<sup>[[4]](#references)</sup>

Anche quando `k` non è identico, la distorsione o la fuga di bit del nonce in molte firme può consentire il recupero tramite reticoli.<sup>[[5]](#references)</sup>

Procedura tecnica per il recupero quando `k` viene riutilizzato:<sup>[[4]](#references)</sup>

Equazioni delle firme ECDSA (ordine del gruppo `n`):

- `r = (kG)_x mod n`
- `s = k^{-1}(h(m) + r*d) mod n`

Se lo stesso `k` viene riutilizzato per due messaggi `m1, m2`, generando le firme `(r, s1)` e `(r, s2)`:

- `k = (h(m1) - h(m2)) * (s1 - s2)^{-1} mod n`
- `d = (s1*k - h(m1)) * r^{-1} mod n`

### <span class="translation-source-anchor" id="invalid-curve-attacks"></span>Attacchi con curve non valide

Se un protocollo non verifica che un punto in ingresso appartenga alla curva prevista e al sottogruppo corretto, un aggressore può forzare operazioni in un gruppo più debole e recuperare informazioni su uno scalare segreto. SEC 1 specifica i controlli di convalida delle chiavi pubbliche volti a prevenire input di questo tipo.<sup>[[6]](#references)</sup>

Nota tecnica:

- Verifica che i punti non siano il punto all’infinito, abbiano coordinate valide, soddisfino l’equazione della curva e appartengano al sottogruppo richiesto.<sup>[[6]](#references)</sup>
- Nelle sfide CTF, spesso il problema viene modellato come un server che moltiplica un punto scelto dall’aggressore per uno scalare segreto e restituisce un valore derivato.

## <span class="translation-source-anchor" id="malformed-ml-dsa-signing-keys-and-rejection-sampling-leakage"></span>Chiavi di firma ML-DSA malformate e fuga di informazioni tramite campionamento con rifiuto

La chiave privata espansa di ML-DSA codifica vettori di polinomi `s1` e `s2` con coefficienti in `[-η, η]`. FIPS 204 osserva che la decodifica di byte malformati della chiave segreta può produrre coefficienti al di fuori di questo intervallo. L'algoritmo di firma non richiede di per sé un controllo aggiuntivo di coerenza della chiave privata.<sup>[[8]](#references)</sup>

Il prerequisito pertinente è avere il controllo di una **chiave di firma espansa prima che venga importata o usata per firmare**, non di una chiave pubblica malformata inviata a un verificatore. Un percorso di importazione permissivo può accettare coefficienti impacchettati alterati e produrre comunque firme verificabili. Confronta l'accettazione in fase di importazione e di firma, quindi controlla le firme risultanti, usando il [flusso di lavoro di fuzzing per la codifica delle chiavi crittografiche](../../generic-methodologies-and-resources/fuzzing.md#differential-fuzzing-of-cryptographic-key-encodings).<sup>[[9]](#references)[[10]](#references)</sup>

La firma calcola `z = y + c·s1` e `r0 = LowBits(w − c·s2)`, rifiutando un candidato quando `||z||∞ ≥ γ1 − β` oppure `||r0||∞ ≥ γ2 − β`. Questi controlli rendono gli output accettati indipendenti dai segreti validi di piccola entità. Coefficienti segreti fuori intervallo possono compromettere l'argomentazione basata sul campionamento con rifiuto e introdurre una distorsione dipendente dal segreto. Si tratta di un meccanismo di fuga di informazioni condizionale, **non** di un recupero completo della chiave dimostrato sulla base della discrepanza segnalata tra le librerie.<sup>[[8]](#references)[[10]](#references)</sup>

La convalida della chiave privata è distinta dalla verifica della firma. Nel confronto segnalato, OpenSSL, BoringSSL e SymCrypt applicavano controlli aggiuntivi sulla chiave privata, mentre liboqs accettava chiavi espanse malformate durante la firma; il suo componente sottostante `mldsa-native` fornisce un validatore `pk_from_sk()` che liboqs non esponeva. FIPS 204 non impone questi controlli di convalida aggiuntivi.<sup>[[9]](#references)[[10]](#references)</sup>

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [SageMath](https://www.sagemath.org/)
- [2] [RsaCtfTool](https://github.com/RsaCtfTool/RsaCtfTool)
- [3] [FactorDB](https://factordb.com/)
- [4] [NIST FIPS 186-5: Standard per le firme digitali](https://csrc.nist.gov/pubs/fips/186-5/final)
- [5] [Breitner e Heninger: Nonce distorti — attacchi reticolari contro firme ECDSA deboli](https://eprint.iacr.org/2019/023)
- [6] [SEC 1 v2.0: Crittografia a curve ellittiche](https://www.secg.org/sec1-v2.pdf)
- [7] [Documentazione Python di `ecdsa`](https://ecdsa.readthedocs.io/)
- [8] [NIST FIPS 204: Standard per le firme digitali basate su reticoli modulari](https://doi.org/10.6028/NIST.FIPS.204)
- [9] [Controlli mancanti per le chiavi ML-DSA e ML-KEM - issue #2517 di liboqs](https://github.com/open-quantum-safe/liboqs/issues/2517)
- [10] [Stato delle implementazioni della crittografia post-quantistica](http://blog.quarkslab.com/state-of-post-quantum-cryptography-implementations.html)
