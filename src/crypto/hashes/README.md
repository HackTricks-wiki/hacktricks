# <span class="translation-source-anchor" id="hashes-macs--kdfs"></span>Karma Özetleri, MAC’ler ve KDF’ler

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="common-ctf-patterns"></span>Yaygın CTF kalıpları

- “İmza” aslında `hash(secret || message)` → uzunluk genişletme.
- Tuzlanmamış parola özetleri → daha hızlı tekrarlı kırma ve önceden hesaplanmış arama tablosu saldırıları.
- Özet ile MAC’i karıştırmak (özet != kimlik doğrulama).

## <span class="translation-source-anchor" id="chosen-input-md5-hash-searches"></span>Seçilen MD5 özet son ekleri için arama

Bu Python örnekleri iki farklı çıktı kalıbını arar: seçilen bir MD5 son eki ve yalnızca rakamlardan oluşan, `0e` ile başlayan bir MD5 değeri. İkinci kalıp, bir uygulamanın sayısal dizeleri gevşek biçimde karşılaştırdığı durumlarda önemlidir; PHP’ye özgü davranışı ve sürüm uyarıları için [PHP’de gevşek karşılaştırmalar](../../network-services-pentesting/pentesting-web/php-tricks-esp/README.md#loose-comparisons-and-type-juggling) bölümüne bakın.

### <span class="translation-source-anchor" id="md5-hash-suffix-brute-force"></span>MD5 özet son eki için kaba kuvvet araması

```python
import hashlib

target = '2f2e2e' #/..
candidate = 0
while True:
    plaintext = str(candidate)
    hash = hashlib.md5(plaintext.encode('ascii')).hexdigest()
    if hash[-1*(len(target)):] == target: #End in target
        print('plaintext:"' + plaintext + '", md5:' + hash)
        break
    candidate = candidate + 1
```

### <span class="translation-source-anchor" id="md5-0e-hash-generation-for-loose-comparisons"></span>Gevşek karşılaştırmalar için MD5 0e özeti üretme

```python
#From isHaacK
import hashlib
from multiprocessing import Process, Queue, cpu_count


def loose_comparison(queue, num):
	target = '0e'
	plaintext = f"a_prefix{str(num)}a_suffix"
	hash = hashlib.md5(plaintext.encode('ascii')).hexdigest()

	if hash[:len(target)] == target and not any(x in "abcdef" for x in hash[2:]):
		print('plaintext: ' + plaintext + ', md5: ' + hash)
		queue.put("done") # triggers program exit

def worker(queue, thread_i, threads):
	for num in range(thread_i, 100**50, threads):
		loose_comparison(queue, num)

def main():
	procs = []
	queue = Queue()
	threads = cpu_count() # 2

	for thread_i in range(threads):
		proc = Process(target=worker, args=(queue, thread_i, threads ))
		proc.daemon = True # kill all subprocess when main process exits.
		procs.append(proc)
		proc.start()

	while queue.empty(): # exits when a subprocess is done
		pass
	return 0

main()
```

## <span class="translation-source-anchor" id="hash-length-extension-attack"></span>Özet uzunluğu genişletme saldırısı

### <span class="translation-source-anchor" id="technique"></span>Teknik

Sunucu aşağıdakine benzer bir “imza” hesaplıyorsa uzunluk genişletme saldırısı mümkün olabilir:

`sig = HASH(secret || message)`

ve MD5, SHA-1 veya SHA-256 gibi bir Merkle-Damgård özeti kullanıyorsa.

Şunları biliyorsanız:

- `message`
- `sig`
- özet işlevi
- (veya `len(secret)` değerini kaba kuvvetle bulabiliyorsanız)

Şunun için geçerli bir imza hesaplayabilirsiniz:

`message || padding || appended_data`

sırrı bilmeden.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="important-limitation-hmac-is-not-affected"></span>Önemli sınırlama: HMAC etkilenmez

Uzunluk genişletme saldırıları, `HASH(secret || message)` gibi savunmasız önek yapılarına uygulanır. Ayrı iç ve dış özet uygulamalarıyla bir anahtarı birleştiren HMAC yapısını (örneğin HMAC-SHA256) açığa çıkarmazlar.<sup>[[1]](#references)[[2]](#references)</sup>

Web API’lerinde bu imzaları bulma ve sınama hakkında bilgi için [İstek ve parametre imzaları](../../pentesting-web/web-api-pentesting.md#request-and-parameter-signatures) bölümüne bakın.

### <span class="translation-source-anchor" id="tools"></span>Araçlar

- [`hash_extender`](https://github.com/iagox86/hash_extender)<sup>[[3]](#references)</sup>
- [`hashpumpy`](https://pypi.org/project/hashpumpy/), HashPump uzunluk genişletme aracı için Python bağlamaları<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="good-explanation"></span>İyi açıklama

[Hash uzunluğu genişletme saldırıları hakkında bilmeniz gereken her şey](https://www.skullsecurity.org/2012/everything-you-need-to-know-about-hash-length-extension-attacks)<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="ambiguous-tuple-hashing-and-macs"></span>Belirsiz demet karma işlemi ve MAC'ler

### <span class="translation-source-anchor" id="boundary-confusion-attack"></span>Sınır karışıklığı saldırısı

Artımlı karma API'leri çağrı sınırlarını doğrulamaz. `update(A); update(B)`, `update(A + B)` ile aynı bayt dizisinin özetini üretir. Bu nedenle, ham birleştirme üzerinde özet veya MAC hesaplamak bir demeti doğrulamaz. Bitişik alanların uzunlukları değişkense saldırgan, alttaki özette çakışma bulmadan baytları farklı bir demet oluşturacak şekilde yeniden bölümlendirebilir:<sup>[[8]](#references)[[9]](#references)</sup>

```python
import hashlib

def raw_hash(parts):
    h = hashlib.sha256()
    for part in parts:
        h.update(part)
    return h.digest()

assert raw_hash([b"alice", b"admin"]) == raw_hash([b"aliceadmin", b""])
```

Bu durum, doğrulayıcının özetin alanların anlamlarını bağladığını düşündüğü, ancak saldırganın denetimindeki girdinin farklı sınırlar belirleyen başka bir ayrıştırıcıya veya protokol adımına ulaşabildiği durumlarda istismar edilebilir. Taahhütlerin alternatif açılımları olabilir ve Fiat–Shamir transkriptleri farklı ifadeler olarak yorumlanabilir. HMAC, [hash uzunluğu genişletme](#hash-length-extension-attack) saldırısını önler; ancak `HMAC(K, A || B)` demet kodlamasındaki bu belirsizliği yine de taşır, çünkü her iki demet de aynı ileti baytlarını üretir.<sup>[[8]](#references)[[9]](#references)</sup>

Belirsiz bir demet kodlamasının güvenlik sınırını aşıp aşmadığını sınamak için bu denetim iş akışını kullanın.<sup>[[8]](#references)[[9]](#references)</sup>

1. `HASH(A || B)`, `HMAC(K, A || B)` ve iki veya daha fazla alan üzerinde ardışık `update()`/`Write()` çağrıları arayın.
2. Saldırganın denetimindeki veya uzunluğu değişken olan her alanı işaretleyin. Birleştirilmiş dizenin tamamını aynı tutarken her sınırın ötesine bayt taşımayı deneyin. Boş alanları da dahil edin.
3. Sınırlayıcı düzenlerini; girdilerin içerebileceği sınırlayıcı baytlar, kaçışlama uyuşmazlıkları ve yalnızca bazı alanları uzunlukla kodlayan tasarımlar açısından denetleyin.
4. Doğrulanmış baytları her tüketicinin nasıl ayrıştırdığını izleyin. Alternatif bir bölümleme ancak bir güvenlik kararını, ispat ifadesini, kaydı, işlemi veya taahhüt açılımını değiştiriyorsa anlamlıdır. Sabit genişlikli alanlar ya da kanonik ve bire bir bir serileştirme bu özel saldırıyı önler.
5. Aynı kodlanmış özetin başka bir protokol sürümünde, ileti türünde, turda veya uygulamada kabul edilip edilmediğini denetleyin. Bu bağlamları, çağıranların birbirinden ayrı tutmasına güvenmek yerine açıkça bağlayın.

### <span class="translation-source-anchor" id="sequencehash-and-sequencemac"></span>SequenceHash ve SequenceMAC

SequenceHash, bayt dizilerinden oluşan diziler için özet algoritmasından bağımsız bir yapıdır. Her `add()` işlemi atomiktir: değeri ve sabit uzunluktaki 16 baytlık, little-endian bir uzunluk sonekini iç özetin sonuna ekler. Boş değerler ayrı nesneler olarak kalır. Dış özet, uzunluk genişletmeye elverişli bir iç durumun açığa çıkmasını önlerken isteğe bağlı bir özelleştirme dizesi etki alanı ayrımı sağlar. `add()` yerine temel özet API'sinin sıradan yazma işlemlerini kullanmayın.<sup>[[8]](#references)[[9]](#references)</sup>

```python
import sequencehash

h = sequencehash.SequenceHash.new("sha256")
h.add(b"alice")
h.add(b"admin")
digest = h.result_with_customizer(b"example:v1:user-record")
```

Özelleştiriciyi protokol tanımının bir parçası olarak seçin; uygulamayı, protokol sürümünü, ileti türünü ve turu birbirinden ayırmaya yetecek bilgiyi ekleyin. SequenceHash yine de tüm tarafların alan sırası, bayt kodlaması ve kanonik serileştirme üzerinde anlaşmasını gerektirir ve atlanmış bir alanı koruyamaz. Bağlantı noktaları C2SP ara ve nihai test vektörlerine göre denetlenmelidir.<sup>[[8]](#references)[[11]](#references)</sup>

Kimlik doğrulama için SequenceMAC aynı atomik kodlama ve özelleştirme arayüzünü sunar. En az 32 baytlık bir anahtar gerektirir. HMAC anahtar ön işlemesinden farklı olarak başlıkları tam anahtar uzunluğunu taahhüt eder: uzun bir ham anahtar, önceden hash'lenmiş hâliyle eşdeğer değildir ve sıfır bayt eklemek anahtarı değiştirir. Bu ayrım, bileşenler farklı anahtar gösterimlerini veya uzunluk üst verilerini kabul ettiğinde önemlidir.<sup>[[8]](#references)[[9]](#references)</sup>

```python
key = b"\x00" * 32
mac = sequencehash.SequenceMAC.new(key, digestmod="sha256")
mac.add(header_bytes)
mac.add(body_bytes)
tag = mac.result_with_customizer(b"example:v1:request-mac")
```

Python API'si ile eşdeğer Go ve Rust uygulamaları başvuru olarak kullanılabilir; ancak protokol uygulamaları, bu özetteki kodlamayı yeniden oluşturmaya çalışmak yerine güncel C2SP spesifikasyonunu izlemelidir.<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="password-hashing-and-cracking"></span>Parola karma oluşturma ve kırma

### <span class="translation-source-anchor" id="first-questions4"></span>İlk sorular<sup>[[4]](#references)</sup>

- **Tuzlanmış** mı? (`salt$hash` biçimlerini arayın)
- **Hızlı bir hash** (MD5/SHA1/SHA256) mi, yoksa **yavaş bir KDF** (bcrypt/scrypt/argon2/PBKDF2) mi?
- Bir **biçim ipucunuz** var mı (hashcat modu / John biçimi)?

### <span class="translation-source-anchor" id="practical-workflow56"></span>Uygulamalı iş akışı<sup>[[5]](#references)[[6]](#references)</sup>

1. Hash'i belirleyin:
   - `hashid <hash>`
   - `hashcat --example-hashes | rg -n "<pattern>"`
2. Tuzlanmamış ve yaygınsa: çevrimiçi veritabanlarını ve kripto iş akışı bölümündeki tanımlama araçlarını deneyin.
3. Aksi hâlde kırın:
   - `hashcat -m <mode> -a 0 hashes.txt wordlist.txt`
   - `john --wordlist=wordlist.txt --format=<fmt> hashes.txt`

### <span class="translation-source-anchor" id="common-mistakes-you-can-exploit"></span>İstismar edebileceğiniz yaygın hatalar

- Aynı parola farklı kullanıcılar tarafından yeniden kullanılmış → birini kırın, oradan ilerleyin.
- Kesilmiş hash'ler / özel dönüşümler → normalleştirip yeniden deneyin.
- Zayıf KDF parametreleri (ör. düşük PBKDF2 yineleme sayısı) → yine de kırılabilir.

### <span class="translation-source-anchor" id="chosen-input-bcrypt-oracle-with-an-appended-secret"></span>Sona eklenmiş gizli bir değerle seçilmiş girdili bcrypt oracle'ı

`bcrypt(user_input || secret)` döndüren çağrılabilir bir yardımcı işlev, bcrypt uygulaması girdiyi 72 **bayttan** sonra sessizce kesiyorsa, sona eklenmiş bir gizli değer hakkında bilgi açığa çıkarabilir. UTF-8 kodlamasından önce uygulanan karakter sayısı sınırı bu bayt sınırını sağlamaz: çok baytlı karakterler bcrypt girdisini doldururken gizli değerin yalnızca küçük bir öneki için yer bırakabilir. Seçilmiş girdiler ve bunlara döndürülen hash'ler, aday sonek baytlarının çevrimdışı olarak sınanmasına olanak tanıyabilir. Bunun için yardımcı işlevin girdisi üzerinde denetim, tam dönüşümünün ve kodlamasının bilinmesi ve gerçekten kesme yapan bir uygulama gerekir; yalnızca çağrılabilir bir yardımcı işlevin veya bcrypt hash'inin varlığı bu zinciri kanıtlamaz. [pyca/bcrypt belgelerinde](https://github.com/pyca/bcrypt#maximum-password-length), güncel `hashpw` işlevinin 72 baytı aşan girdiler için hata verdiği, önceki davranışın ise bu girdileri sessizce kestiği belirtiliyor. Diğer sarmalayıcılar uzun girdileri önceden hash'leyebilir veya reddedebilir; bu nedenle kesme varsayımında bulunmak yerine yüklü uygulamayı doğrulayın.

Kurtarılmış bir sırrı farklı bir hesaba karşı kullanmak için, açığa çıkan hash'in **aynı** sır ve dönüşümle oluşturulduğuna dair kanıtın yanı sıra ayrı bir kimlik bilgisi veya oturum açma yolu da gerekir. Root yetkisiyle çalışan bir hash yardımcı aracı, yalnızca daha düşük yetkili kullanıcı etkin politika kapsamında onu çalıştırabiliyorsa bir oracle olarak değerlendirilmelidir; pasif ana bilgisayar envanterinin bu aracı çağırması veya seçilmiş parolalar göndermesi gerekmez.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [SkullSecurity - Hash uzunluğu genişletme saldırıları hakkında bilmeniz gereken her şey](https://www.skullsecurity.org/2012/everything-you-need-to-know-about-hash-length-extension-attacks)
- [2] [NIST FIPS 198-1 - Anahtarlı Hash Mesaj Kimlik Doğrulama Kodu](https://csrc.nist.gov/pubs/fips/198-1/final)
- [3] [hash_extender](https://github.com/iagox86/hash_extender)
- [4] [OWASP Parola Depolama Hile Sayfası](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [5] [Hashcat örnek hash'leri](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [6] [John the Ripper komut satırı seçenekleri](https://www.openwall.com/john/doc/OPTIONS.shtml)
- [7] [PyPI: `hashpumpy`, HashPump için Python bağlamaları](https://pypi.org/project/hashpumpy/)
- [8] [C2SP - SequenceHash ve SequenceMAC belirtimi](https://c2sp.org/sequencehash)
- [9] [Trail of Bits - SequenceHash: geri kalanımız için çoklu hashing](https://blog.trailofbits.com/2026/10/02/sequencehash-multihashing-for-the-rest-of-us/)
- [10] [Trail of Bits - SequenceHash Python uygulaması](https://github.com/trailofbits/sequencehash-py)
- [11] [C2SP CCTV - SequenceHash test vektörleri](https://github.com/C2SP/CCTV/tree/main/sequencehash)
