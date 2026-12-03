# <span class="translation-source-anchor" id="rsa-attacks"></span>RSA-aanvalle

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="fast-triage"></span>Vinnige triage

Collect:

- `n`, `e`, `c` (en enige bykomende syferskrifte)
- Enige verwantskappe tussen boodskappe (dieselfde helder teks? gedeelde modulus? gestruktureerde helder teks?)
- Enige lekkasies (gedeeltelike `p/q`, bisse van `d`, `dp/dq`, bekende opvulling)

Probeer dan:

- Faktoriseringkontrole (Factordb / `sage: factor(n)` vir redelik klein getalle)
- Patrone met lae eksponente (`e=3`, uitsaai)
- Gemeenskaplike modulus / herhaalde priemgetalle
- Roostermetodes (Coppersmith/LLL) wanneer iets byna bekend is

## <span class="translation-source-anchor" id="common-rsa-attacks"></span>Algemene RSA-aanvalle

### <span class="translation-source-anchor" id="common-modulus"></span>Gemeenskaplike modulus

As twee syferskrifte `c1, c2` dieselfde **boodskap** enkripteer onder dieselfde **modulus** `n` maar met verskillende eksponente `e1, e2` (en `gcd(e1,e2)=1`), kan jy `m` met die uitgebreide Euklidiese algoritme herwin:

`m = c1^a * c2^b mod n` waar `a*e1 + b*e2 = 1`.

Voorbeeldskets:

1. Bereken `(a, b) = xgcd(e1, e2)` sodat `a*e1 + b*e2 = 1`
2. As `a < 0`, vertolk `c1^a` as `inv(c1)^{-a} mod n` (dieselfde vir `b`)
3. Vermenigvuldig en verminder modulo `n`

### <span class="translation-source-anchor" id="shared-primes-across-moduli"></span>Gedeelde priemgetalle oor moduli heen

As jy verskeie RSA-moduli van dieselfde uitdaging het, kyk of hulle ’n priemgetal deel:

- `gcd(n1, n2) != 1` dui op ’n katastrofiese mislukking in sleutelgenerering.

Dit kom dikwels in CTF’s voor as “ons het baie sleutels vinnig gegenereer” of “swak ewekansigheid”.

### <span class="translation-source-anchor" id="sparse--short-sleeve-moduli"></span>Yl / kortmou-moduli

Sommige gebrekkige heelgetalgenerators lek struktuur direk in die publieke modulus in: elke deelwoord bevat slegs ’n klein ewekansige deelveld, en die res van die bisse is `0`. In die praktyk verskyn dit as **gereeld gespasieerde nulblokke** oor `n`, dikwels in lyn met 32-bis- of 128-bis-deelwoorde.<sup>[[1]](#references)</sup>

Vinnige kontroles:

- Stort `n` in heksadesimaal en soek na herhaalde nulvensters met ’n vaste stapgrootte.
- Sny `n` weer op in limbs (`2^32`, `2^64`, `2^128`) en kyk of enige limb buitengewoon klein is.
- Oudit openbare SSH/TLS-sleutels met nutsprogramme soos **badkeys** wanneer jy swak gasheersleutelgenerering vermoed.<sup>[[2]](#references)</sup><sup>[[3]](#references)</sup>

Dit is ernstiger as ’n statistiese vooroordeel: as albei private faktore `p` en `q` kort moue het, kan die modulus **maklik faktoriseerbaar** word.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="polynomial-factorization-of-structured-rsa-keys"></span>Polinoomfaktorisering van gestruktureerde RSA-sleutels

Vir ’n vermoedelike limb-breedte `w`, skryf die modulus in grondtal `B = 2^w`:

- `n = Σ_i n_i B^i`
- `f_n(x) = Σ_i n_i x^i`

Omdat evaluering vermenigvuldigend is, geld `f_a(B) * f_c(B) = (f_a * f_c)(B)`. As die faktore ook yl limbkoëffisiënte het, dan:

- `n = p*q`
- `f_n(x) = f_p(x) * f_q(x)`

Aanvalskets:

1. Raai die limb-breedte `w`.
2. Skakel die openbare modulus `n` om na `f_n(x)` met grondtal `2^w`.
3. Faktoriseer `f_n(x)` oor die heelgetalle.
4. Evalueer kandidaatfaktore weer by `B = 2^w`.
5. Verifieer watter kandidate, wanneer hulle vermenigvuldig word, `n` oplewer.

Dit **breek nie gewone RSA nie**. Dit werk slegs wanneer die priemfaktore self baie klein, hoogs gestruktureerde limbkoëffisiënte het.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="shifted-limb-leakage"></span>Verskuiwingslekkasie in limbs

Die yl grepe is nie altyd aan die lae kant van elke limb in lyn nie. As direkte omskakeling na grondtal `2^w` groot koëffisiënte oplewer, soek na verskuiwings `i,j` waarvoor `2^i p` en `2^j q` yl word in daardie limb-basis. Die produkpolinoom kan steeds uit die openbare modulus afgelei, gefaktoriseer en weer saamgestel word tot die oorspronklike heelgetalfaktore.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="implementation-smell-byte-to-limb-rng-bug"></span>Implementeringswaarskuwing: fout in greep-na-limb-RNG

’n Gevaarlike patroon is om die aantal **32-bis-limbs** te bereken, net daardie aantal **grepe** toe te ken en dit na die limb-skikking te kopieer:

```csharp
int numLimbs = bits / 32;
byte[] array = new byte[numLimbs];
rngProvider.GetNonZeroBytes(array);
Array.Copy(array, 0, bignumLimbs, 0, numLimbs);
bignumLimbs[numLimbs - 1] |= 0x80000000;
```

Dit gee elke 32-bis-limb slegs **8 bisse entropie** , plus ’n afgedwonge boonste bis in die laaste limb. Die resulterende RSA-priemgetalle kan dikwels herken en uit die openbare sleutel alleen gefaktoriseer word.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="related-dsa-failure-mode"></span>Verwante DSA-mislukkingsmodus

As dieselfde gebrekkige grootheelgetalroetine hergebruik word om die DSA-private eksponent te genereer, kan die publieke sleutel `y = g^x` ’n **drasties verkleinde en gestruktureerde** soekruimte vir `x` blootlê. Sodra die ledpatroon bekend is, kan diskrete-log-aanvalle soos **baby-step giant-step** prakties raak teen die publieke parameters.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="håstad-broadcast--low-exponent"></span>Håstad-uitsending / klein eksponent

As dieselfde helder teks aan verskeie ontvangers gestuur word met klein `e` (dikwels `e=3`) en sonder behoorlike opvulling, kan jy `m` met CRT en ’n heelgetalwortel herwin.

Tegniese voorwaarde:

As jy `e` syfers van dieselfde boodskap onder paarsgewys relatief priem-moduli `n_i` het:

- Gebruik CRT om `M = m^e` oor die produk `N = Π n_i` te herwin
- As `m^e < N`, is `M` die ware heelgetalmag, en `m = integer_root(M, e)`

### <span class="translation-source-anchor" id="wiener-attack-small-private-exponent"></span>Wiener-aanval: klein private eksponent

As `d` te klein is, kan voortgesette breuke dit uit `e/n` herwin.

### <span class="translation-source-anchor" id="textbook-rsa-pitfalls"></span>Slaggate van RSA volgens die handboek

As jy die volgende sien:

- Geen OAEP/PSS nie, rou modulêre eksponensiëring
- Deterministiese enkripsie

dan is algebraïese aanvalle en misbruik van orakels baie waarskynliker.

### <span class="translation-source-anchor" id="tools"></span>Gereedskap

- RsaCtfTool: https://github.com/Ganapati/RsaCtfTool
- SageMath (CRT, wortels, CF): https://www.sagemath.org/

## <span class="translation-source-anchor" id="related-message-patterns"></span>Patrone met verwante boodskappe

As jy twee syfers onder dieselfde modulus sien met boodskappe wat algebraïes verwant is (bv. `m2 = a*m1 + b`), soek na aanvalle met "verwante boodskappe", soos Franklin–Reiter. Dit vereis gewoonlik:

- dieselfde modulus `n`
- dieselfde eksponent `e`
- bekende verwantskap tussen die helder tekste

In die praktyk word dit dikwels met Sage opgelos deur polinome modulo `n` op te stel en ’n GGVD te bereken.

## <span class="translation-source-anchor" id="lattices--coppersmith"></span>Roosters / Coppersmith

Gebruik dit wanneer jy gedeeltelike stukkies, gestruktureerde gewone teks of noue verwantskappe het wat die onbekende klein maak.

Roostermetodes (LLL/Coppersmith) kom ter sprake wanneer jy gedeeltelike inligting het:

- Gedeeltelik bekende gewone teks (gestruktureerde boodskap met ’n onbekende agterste deel)
- Gedeeltelik bekende `p`/`q` (hoë bisse het uitgelek)
- Klein onbekende verskille tussen verwante waardes

### <span class="translation-source-anchor" id="what-to-recognize"></span>Wat om te herken

Tipiese leidrade in uitdagings:

- “Die boonste/onderste bisse van p het uitgelek”
- “Die vlag is ingebed soos volg: `m = bytes_to_long(b\"HTB{\" + unknown + b\"}\")`”
- “Ons het RSA gebruik, maar met ’n klein ewekansige opvulling”

### <span class="translation-source-anchor" id="tooling"></span>Gereedskap

In die praktyk sal jy Sage vir LLL gebruik en ’n bekende sjabloon vir die spesifieke geval.

Goeie beginpunte:

- Sage-sjablone vir CTF-kripto: https://github.com/defund/coppersmith
- ’n Oorsigagtige verwysing: https://martinralbrecht.wordpress.com/2013/05/06/coppersmiths-method/

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Trail of Bits - Faktoriseer “kortmou”-RSA-sleutels met polinome](https://blog.trailofbits.com/2026/06/12/factoring-short-sleeve-rsa-keys-with-polynomials/)
- [2] [badkeys](https://badkeys.info/)
- [3] [badkeys selfstandige nutsding](https://github.com/badkeys/badkeys)

{{#include ../../../banners/hacktricks-training.md}}

