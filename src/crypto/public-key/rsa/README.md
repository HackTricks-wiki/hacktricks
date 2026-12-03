# <span class="translation-source-anchor" id="rsa-attacks"></span>RSA Saldırıları

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="fast-triage"></span>Hızlı ön değerlendirme

Collect:

- `n`, `e`, `c` (ve varsa ek şifreli metinler)
- Mesajlar arasında herhangi bir ilişki var mı (aynı açık metin mi? ortak modül mü? yapısal açık metin mi?)
- Herhangi bir sızıntı var mı (kısmi `p/q`, `d` bitleri, `dp/dq`, bilinen dolgu)

Ardından şunları deneyin:

- Çarpanlara ayırma kontrolü (Factordb / küçük sayılar için `sage: factor(n)`)
- Düşük üs örüntüleri (`e=3`, yayın saldırısı)
- Ortak modül / yinelenen asal sayılar
- Bir şey neredeyse biliniyorsa kafes yöntemleri (Coppersmith/LLL)

## <span class="translation-source-anchor" id="common-rsa-attacks"></span>Yaygın RSA saldırıları

### <span class="translation-source-anchor" id="common-modulus"></span>Ortak modül

İki şifreli metin `c1, c2`, farklı üslerle `e1, e2` (ve `gcd(e1,e2)=1`) aynı **mesajı** aynı **modül** `n` altında şifreliyorsa, genişletilmiş Öklid algoritmasını kullanarak `m`'yi elde edebilirsiniz:

`m = c1^a * c2^b mod n`; burada `a*e1 + b*e2 = 1`.

Örnek taslağı:

1. `(a, b) = xgcd(e1, e2)` değerini hesaplayarak `a*e1 + b*e2 = 1` olduğunu bulun.
2. `a < 0` `c1^a` ifadesini `inv(c1)^{-a} mod n` olarak yorumlayın (`b` için de aynı şekilde).
3. Çarpın ve `n` modülüne göre indirgeme yapın.

### <span class="translation-source-anchor" id="shared-primes-across-moduli"></span>Modüller arasında ortak asal sayılar

Aynı görevden birden fazla RSA modülünüz varsa, ortak bir asal sayı içerip içermediklerini kontrol edin:

- `gcd(n1, n2) != 1` olması, anahtar üretiminde yıkıcı bir hata olduğunu gösterir.

Bu durum CTF'lerde sık sık "çok sayıda anahtarı hızla ürettik" veya "kötü rastgelelik" şeklinde karşınıza çıkar.

### <span class="translation-source-anchor" id="sparse--short-sleeve-moduli"></span>Seyrek / kısa kollu modüller

Bazı bozuk büyük tamsayı üreteçleri, yapıyı doğrudan açık modüle sızdırır: her limb yalnızca küçük bir rastgele alt alan içerir ve geri kalan bitler `0` olur. Uygulamada bu, `n` boyunca çoğunlukla 32 bitlik veya 128 bitlik limb sınırlarına hizalanmış **düzenli aralıklarla yer alan sıfır blokları** şeklinde görülür.<sup>[[1]](#references)</sup>

Hızlı kontroller:

- `n`'yi onaltılık biçimde dökün ve sabit aralıklarla tekrarlanan sıfır pencereleri arayın.
- `n`'yi uzuvlar (`2^32`, `2^64`, `2^128`) olarak yeniden dilimleyin ve her uzvun olağandışı derecede küçük olup olmadığını inceleyin.
- Zayıf ana makine anahtarı üretiminden şüpheleniyorsanız, **badkeys** gibi araçlarla genel SSH/TLS anahtarlarını denetleyin.<sup>[[2]](#references)</sup><sup>[[3]](#references)</sup>

Bu, istatistiksel bir yanlılıktan daha ciddidir: özel çarpanların ikisi de, `p` ve `q`, kısa kolluysa modülü **çarpanlarına ayırmak kolay** olabilir.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="polynomial-factorization-of-structured-rsa-keys"></span>Yapılandırılmış RSA anahtarlarının polinom çarpanlarına ayrılması

Şüphelenilen `w` uzuv genişliği için modülü `B = 2^w` tabanında yazın:

- `n = Σ_i n_i B^i`
- `f_n(x) = Σ_i n_i x^i`

Değerleme çarpımsal olduğundan, `f_a(B) * f_c(B) = (f_a * f_c)(B)`. Çarpanların uzuv katsayıları da seyrekse:

- `n = p*q`
- `f_n(x) = f_p(x) * f_q(x)`

Saldırı taslağı:

1. Uzuv genişliği `w`'yi tahmin edin.
2. Genel modül `n`'yi, `2^w` tabanını kullanarak `f_n(x)`'e dönüştürün.
3. `f_n(x)`'i tam sayılar üzerinde çarpanlarına ayırın.
4. Aday çarpanları `B = 2^w` için yeniden değerlendirin.
5. Hangi adayların çarpımının `n` olduğunu doğrulayın.

Bu, **normal RSA'yı kırmaz**. Yalnızca asal çarpanların kendileri çok küçük, son derece yapılandırılmış uzuv katsayılarına sahip olduğunda işe yarar.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="shifted-limb-leakage"></span>Kaydırılmış uzuv sızıntısı

Seyrek baytlar her zaman her uzvun alt ucuyla hizalı olmaz. Doğrudan `2^w` tabanına dönüştürme büyük katsayılar üretiyorsa, `2^i p` ve `2^j q`'nun bu uzuv tabanında seyrek hâle geldiği `i,j` kaydırmalarını arayın. Çarpım polinomu yine de genel modülden türetilebilir, çarpanlarına ayrılabilir ve özgün tam sayı çarpanları hâlinde yeniden birleştirilebilir.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="implementation-smell-byte-to-limb-rng-bug"></span>Uygulama kokusu: bayttan uzva RNG hatası

Tehlikeli bir örüntü; **32 bitlik uzuvların** sayısını hesaplayıp yalnızca o kadar **bayt** ayırmak ve bunları uzuv dizisine kopyalamaktır:

```csharp
int numLimbs = bits / 32;
byte[] array = new byte[numLimbs];
rngProvider.GetNonZeroBytes(array);
Array.Copy(array, 0, bignumLimbs, 0, numLimbs);
bignumLimbs[numLimbs - 1] |= 0x80000000;
```

Bu, her 32 bitlik uzva yalnızca **8 bit entropi** ve son uzuvda zorlanmış bir üst bit sağlar. Ortaya çıkan RSA asalları çoğu zaman yalnızca genel anahtardan tanınabilir ve çarpanlarına ayrılabilir.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="related-dsa-failure-mode"></span>İlgili DSA hata türü

Aynı bozuk büyük tamsayı yordamı DSA özel üs üretiminde yeniden kullanılırsa, genel anahtar `y = g^x`, `x` için **çarpıcı biçimde küçültülmüş ve yapılandırılmış** bir arama uzayını açığa çıkarabilir. Uzuv kalıbı bilindiğinde, **baby-step giant-step** gibi ayrık logaritma saldırıları herkese açık parametrelere karşı uygulanabilir hâle gelebilir.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="håstad-broadcast--low-exponent"></span>Håstad yayın saldırısı / düşük üs

Aynı açık metin küçük `e` değeriyle (çoğunlukla `e=3`) birden fazla alıcıya gönderilir ve uygun dolgulama kullanılmazsa, CRT ve tam sayı köküyle `m` değerini kurtarabilirsiniz.

Teknik koşul:

Aynı mesajın, ikişer ikişer aralarında asal modüller `n_i` altında şifrelenmiş `e` şifreli metnine sahipseniz:

- Çarpım `N = Π n_i` üzerinde `M = m^e` değerini kurtarmak için CRT'yi kullanın.
- `m^e < N` ise, `M` gerçek tam sayı kuvvetidir ve `m = integer_root(M, e)`

### <span class="translation-source-anchor" id="wiener-attack-small-private-exponent"></span>Wiener saldırısı: küçük özel üs

`d` çok küçükse, sürekli kesirler `e/n` değerinden onu kurtarabilir.

### <span class="translation-source-anchor" id="textbook-rsa-pitfalls"></span>Kitap RSA'sının tuzakları

Şunları görürseniz:

- OAEP/PSS yok, ham modüler üs alma
- Deterministik şifreleme

cebirsel saldırılar ve oracle'ların kötüye kullanımı çok daha olası hâle gelir.

### <span class="translation-source-anchor" id="tools"></span>Araçlar

- RsaCtfTool: https://github.com/Ganapati/RsaCtfTool
- SageMath (CRT, kökler, CF): https://www.sagemath.org/

## <span class="translation-source-anchor" id="related-message-patterns"></span>İlişkili mesaj kalıpları

Aynı modül altında, mesajları cebirsel olarak ilişkili (ör. `m2 = a*m1 + b`) iki şifreli metin görürseniz, Franklin–Reiter gibi "ilişkili mesaj" saldırılarını araştırın. Bunlar genellikle şunları gerektirir:

- aynı modül `n`
- aynı üs `e`
- açık metinler arasında bilinen ilişki

Pratikte bu işlem, çoğunlukla Sage ile `n` modunda polinomlar tanımlanıp EBOB hesaplanarak çözülür.

## <span class="translation-source-anchor" id="lattices--coppersmith"></span>Kafesler / Coppersmith

Bilinmeyen kısmın küçük olmasını sağlayan kısmi bitler, yapılandırılmış düz metinler veya yakın ilişkiler söz konusu olduğunda bu yönteme başvurun.

Kısmi bilgiye sahip olduğunuz her durumda kafes yöntemleri (LLL/Coppersmith) karşınıza çıkar:

- Kısmen bilinen düz metin (son kısmı bilinmeyen yapılandırılmış mesaj)
- Kısmen bilinen `p`/`q` (yüksek bitler sızdırılmış)
- İlişkili değerler arasındaki küçük bilinmeyen farklar

### <span class="translation-source-anchor" id="what-to-recognize"></span>Neleri tanımak gerekir

Meydan okumalardaki tipik ipuçları:

- "p'nin üst/alt bitlerini sızdırdık"
- "Bayrak şu şekilde gömülü: `m = bytes_to_long(b\"HTB{\" + unknown + b\"}\")`"
- "RSA kullandık ama küçük bir rastgele dolgu ekledik"

### <span class="translation-source-anchor" id="tooling"></span>Araçlar

Uygulamada LLL için Sage'i ve ilgili örneğe uygun bilinen bir şablonu kullanırsınız.

İyi başlangıç kaynakları:

- Sage CTF kriptografi şablonları: https://github.com/defund/coppersmith
- Anket tarzı bir kaynak: https://martinralbrecht.wordpress.com/2013/05/06/coppersmiths-method/

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Trail of Bits - Polinomlarla "kısa kollu" RSA anahtarlarının çarpanlara ayrılması](https://blog.trailofbits.com/2026/06/12/factoring-short-sleeve-rsa-keys-with-polynomials/)
- [2] [badkeys](https://badkeys.info/)
- [3] [badkeys bağımsız aracı](https://github.com/badkeys/badkeys)

{{#include ../../../banners/hacktricks-training.md}}

