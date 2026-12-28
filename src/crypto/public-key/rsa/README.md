# <span class="translation-source-anchor" id="rsa-attacks"></span>Attacchi RSA

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="fast-triage"></span>Triage rapido

Collect:

- `n`, `e`, `c` (e qualsiasi ciphertext aggiuntivo)
- Eventuali relazioni tra i messaggi (stesso testo in chiaro? modulo condiviso? testo in chiaro strutturato?)
- Eventuali fughe di informazioni (`p/q` parziali, bit di `d`, `dp/dq`, padding noto)

Poi prova:

- Controllo della fattorizzazione (Factordb / `sage: factor(n)` per numeri non troppo grandi)
- Schemi con esponente basso (`e=3`, broadcast)
- Modulo condiviso / primi ripetuti
- Metodi reticolari (Coppersmith/LLL) quando qualcosa è quasi noto

## <span class="translation-source-anchor" id="common-rsa-attacks"></span>Attacchi RSA comuni

### <span class="translation-source-anchor" id="common-modulus"></span>Modulo condiviso

Se due ciphertext `c1, c2` cifrano lo **stesso messaggio** con lo **stesso modulo** `n`, ma con esponenti diversi `e1, e2` (e `gcd(e1,e2)=1`), puoi recuperare `m` usando l'algoritmo euclideo esteso:

`m = c1^a * c2^b mod n` dove `a*e1 + b*e2 = 1`.

Schema dell'esempio:

1. Calcola `(a, b) = xgcd(e1, e2)` in modo che `a*e1 + b*e2 = 1`
2. Se `a < 0`, interpreta `c1^a` come `inv(c1)^{-a} mod n` (lo stesso vale per `b`)
3. Moltiplica e riduci modulo `n`

### <span class="translation-source-anchor" id="shared-primes-across-moduli"></span>Primi condivisi tra i moduli

Se hai più moduli RSA provenienti dalla stessa sfida, controlla se condividono un primo:

- `gcd(n1, n2) != 1` implica un errore catastrofico nella generazione delle chiavi.

Questo capita spesso nei CTF con frasi come "abbiamo generato molte chiavi in fretta" o "casualità scadente".

### <span class="translation-source-anchor" id="sparse--short-sleeve-moduli"></span>Moduli sparsi / a maniche corte

Alcuni generatori di interi grandi difettosi inseriscono direttamente una struttura nel modulo pubblico: ogni limb contiene solo un piccolo sottocampo casuale e i bit rimanenti sono `0`. In pratica, si manifesta con **blocchi di zeri equidistanti** in `n`, spesso allineati a limb da 32 o 128 bit.<sup>[[1]](#references)</sup>

Controlli rapidi:

- Esporta `n` in esadecimale e cerca finestre di zeri ripetute a intervalli fissi.
- Suddividi di nuovo `n` in limb (`2^32`, `2^64`, `2^128`) e verifica se ciascun limb è insolitamente piccolo.
- Verifica le chiavi SSH/TLS pubbliche con strumenti come **badkeys** se sospetti una generazione debole delle chiavi host.<sup>[[2]](#references)</sup><sup>[[3]](#references)</sup>

È più grave di una distorsione statistica: se entrambi i fattori privati `p` e `q` hanno limb corti, il modulo potrebbe diventare **facile da fattorizzare**.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="polynomial-factorization-of-structured-rsa-keys"></span>Fattorizzazione polinomiale di chiavi RSA strutturate

Per una larghezza dei limb sospetta `w`, scrivi il modulo in base `B = 2^w`:

- `n = Σ_i n_i B^i`
- `f_n(x) = Σ_i n_i x^i`

Poiché la valutazione è moltiplicativa, `f_a(B) * f_c(B) = (f_a * f_c)(B)`. Se anche i fattori hanno coefficienti dei limb sparsi, allora:

- `n = p*q`
- `f_n(x) = f_p(x) * f_q(x)`

Schema dell’attacco:

1. Indovina la larghezza dei limb `w`.
2. Converti il modulo pubblico `n` in `f_n(x)` usando la base `2^w`.
3. Fattorizza `f_n(x)` sugli interi.
4. Valuta nuovamente i fattori candidati in `B = 2^w`.
5. Verifica quali candidati si moltiplicano per ottenere `n`.

Questo **non compromette l’RSA normale**. Funziona solo quando i fattori primi hanno coefficienti dei limb molto piccoli e altamente strutturati.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="shifted-limb-leakage"></span>Perdita di informazioni sui limb traslati

I byte sparsi non sono sempre allineati all’estremità inferiore di ciascun limb. Se la conversione diretta in base `2^w` produce coefficienti grandi, cerca traslazioni `i,j` tali che `2^i p` e `2^j q` diventino sparsi in quella base per limb. Il polinomio prodotto può comunque essere ricavato dal modulo pubblico, fattorizzato e ricombinato per ottenere i fattori interi originali.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="implementation-smell-byte-to-limb-rng-bug"></span>Indicatore di un problema di implementazione: bug nella conversione da byte a limb

Un modello pericoloso consiste nel calcolare il numero di **limb a 32 bit**, allocare solo quel numero di **byte** e copiarli nell’array dei limb:

```csharp
int numLimbs = bits / 32;
byte[] array = new byte[numLimbs];
rngProvider.GetNonZeroBytes(array);
Array.Copy(array, 0, bignumLimbs, 0, numLimbs);
bignumLimbs[numLimbs - 1] |= 0x80000000;
```

In questo modo ogni limb a 32 bit ha solo **8 bit di entropia** , oltre a un bit più significativo forzato nell’ultimo limb. Spesso è possibile riconoscere e fattorizzare i primi RSA risultanti usando solo la chiave pubblica.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="related-dsa-failure-mode"></span>Modalità di errore DSA correlata

Se la stessa routine difettosa per i grandi interi viene riutilizzata per generare l’esponente privato DSA, la chiave pubblica `y = g^x` può rivelare uno spazio di ricerca per `x` **drasticamente ridotto e strutturato** . Una volta noto il pattern delle cifre, gli attacchi con logaritmi discreti come **baby-step giant-step** possono diventare praticabili contro i parametri pubblici.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="håstad-broadcast--low-exponent"></span>Broadcast di Håstad / esponente basso

Se lo stesso testo in chiaro viene inviato a più destinatari con un valore piccolo di `e` (spesso `e=3`) e senza un padding adeguato, è possibile recuperare `m` tramite CRT e radice intera.

Condizione tecnica:

Se si hanno `e` testi cifrati dello stesso messaggio con moduli coprimi a coppie `n_i`:

- Usa il CRT per recuperare `M = m^e` modulo il prodotto `N = Π n_i`
- Se `m^e < N`, allora `M` è la vera potenza intera e `m = integer_root(M, e)`

### <span class="translation-source-anchor" id="wiener-attack-small-private-exponent"></span>Attacco di Wiener: esponente privato piccolo

Se `d` è troppo piccolo, è possibile ricavarlo da `e/n` tramite frazioni continue.

### <span class="translation-source-anchor" id="textbook-rsa-pitfalls"></span>Insidie dell’RSA da manuale

Se si nota:

- assenza di OAEP/PSS, esponenziazione modulare diretta
- crittografia deterministica

allora gli attacchi algebrici e l’abuso degli oracoli diventano molto più probabili.

### <span class="translation-source-anchor" id="tools"></span>Strumenti

- RsaCtfTool: https://github.com/Ganapati/RsaCtfTool
- SageMath (CRT, radici, frazioni continue): https://www.sagemath.org/

## <span class="translation-source-anchor" id="related-message-patterns"></span>Schemi con messaggi correlati

Se si osservano due testi cifrati con lo stesso modulo, i cui messaggi sono correlati algebricamente (ad es. `m2 = a*m1 + b`), si cercano attacchi ai «messaggi correlati» come quello di Franklin–Reiter. In genere richiedono:

- stesso modulo `n`
- stesso esponente `e`
- relazione nota tra i testi in chiaro

In pratica, spesso si risolve con Sage definendo polinomi modulo `n` e calcolando un MCD.

## <span class="translation-source-anchor" id="lattices--coppersmith"></span>Reticoli / Coppersmith

Ricorri a questo approccio quando hai informazioni parziali, testo in chiaro strutturato o valori strettamente correlati che rendono piccola la parte sconosciuta.

I metodi reticolari (LLL/Coppersmith) sono utili ogni volta che hai informazioni parziali:

- Testo in chiaro parzialmente noto (messaggio strutturato con una parte finale sconosciuta)
- `p`/`q` parzialmente noti (sono trapelati i bit più significativi)
- Piccole differenze sconosciute tra valori correlati

### <span class="translation-source-anchor" id="what-to-recognize"></span>Cosa riconoscere

Indizi tipici nelle challenge:

- «Sono trapelati i bit più significativi/meno significativi di p»
- «La flag è incorporata così: `m = bytes_to_long(b\"HTB{\" + unknown + b\"}\")`»
- «Abbiamo usato RSA, ma con un padding casuale di piccole dimensioni»

### <span class="translation-source-anchor" id="tooling"></span>Strumenti

In pratica userai Sage per LLL e un modello noto per l'istanza specifica.

Buoni punti di partenza:

- Modelli Sage per le challenge CTF di crittografia: https://github.com/defund/coppersmith
- Una risorsa di riferimento in stile panoramica: https://martinralbrecht.wordpress.com/2013/05/06/coppersmiths-method/

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Trail of Bits - Fattorizzare chiavi RSA «a maniche corte» con i polinomi](https://blog.trailofbits.com/2026/06/12/factoring-short-sleeve-rsa-keys-with-polynomials/)
- [2] [badkeys](https://badkeys.info/)
- [3] [strumento autonomo badkeys](https://github.com/badkeys/badkeys)

{{#include ../../../banners/hacktricks-training.md}}

