# <span class="translation-source-anchor" id="rust-basics"></span>Rust Temelleri

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="ownership-of-variables"></span>Değişkenlerin sahipliği

Bellek, derleyicinin derleme zamanında denetlediği şu kurallara sahip bir sahiplik sistemiyle yönetilir:

1. Rust'ta her değerin, sahibi olarak adlandırılan bir değişkeni vardır.
2. Aynı anda yalnızca bir sahibi olabilir.
3. Sahibin kapsamı sona erdiğinde değer bellekten silinir.

```rust
fn main() {
    let student_age: u32 = 20;
    { // Scope of a variable is within the block it is declared in, which is denoted by brackets
        let teacher_age: u32 = 41;
        println!("The student is {} and teacher is {}", student_age, teacher_age);
    } // when an owning variable goes out of scope, it will be dropped

    // println!("the teacher is {}", teacher_age); // this will not work as teacher_age has been dropped
}
```



### <span class="translation-source-anchor" id="generic-types"></span>Genel Türler

Değerlerinden birinin herhangi bir türde olabileceği bir yapı oluşturma

```rust
struct Wrapper<T> {
    value: T,
}

impl<T> Wrapper<T> {
    pub fn new(value: T) -> Self {
        Wrapper { value }
    }
}

Wrapper::new(42).value
Wrapper::new("Foo").value, "Foo"
```

### <span class="translation-source-anchor" id="option-some--none"></span>Option, Some ve None

Option türü, değerin Some türünde (bir şey var) veya None olabileceği anlamına gelir:

```rust
pub enum Option<T> {
    None,
    Some(T),
}
```

Option değerini denetlemek için `is_some()` veya `is_none()` gibi işlevleri kullanabilirsiniz.


### <span class="translation-source-anchor" id="result-ok--err"></span>Result, Ok ve Err

Hataları döndürmek ve iletmek için kullanılır

```rust
pub enum Result<T, E> {
    Ok(T),
    Err(E),
}
```

Sonuç değerini denetlemek için `is_ok()` veya `is_err()` gibi işlevleri kullanabilirsiniz

Bir değerin var olmayabileceği (`None` olabileceği) durumlarda `Option` enum'u kullanılmalıdır.
Yanlış gidebilecek bir şey yaptığınız durumlarda `Result` enum'u kullanılmalıdır


### <span class="translation-source-anchor" id="macros"></span>Makrolar

Makrolar, yazdığınız koddan daha fazla kod üretecek şekilde genişletildikleri için işlevlerden daha güçlüdür. Örneğin, bir işlev imzası işlevin sahip olduğu parametrelerin sayısını ve türünü bildirmelidir. Öte yandan makrolar değişken sayıda parametre alabilir: `println!("hello")` çağrısını tek bir bağımsız değişkenle veya `println!("hello {}", name)` çağrısını iki bağımsız değişkenle yapabiliriz. Ayrıca makrolar, derleyici kodun anlamını yorumlamadan önce genişletilir; bu nedenle bir makro, örneğin belirli bir tür için bir trait uygulayabilir. Bir işlev bunu yapamaz; çünkü çalışma zamanında çağrılır ve bir trait'in derleme zamanında uygulanması gerekir.

```rust
macro_rules! my_macro {
    () => {
        println!("Check out my macro!");
    };
    ($val:expr) => {
        println!("Look at this other macro: {}", $val);
    }
}
fn main() {
    my_macro!();
    my_macro!(7777);
}

// Export a macro from a module
mod macros {
    #[macro_export]
    macro_rules! my_macro {
        () => {
            println!("Check out my macro!");
        };
    }
}
```

### <span class="translation-source-anchor" id="iterate"></span>Yineleme

```rust
// Iterate through a vector
let my_fav_fruits = vec!["banana", "raspberry"];
let mut my_iterable_fav_fruits = my_fav_fruits.iter();
assert_eq!(my_iterable_fav_fruits.next(), Some(&"banana"));
assert_eq!(my_iterable_fav_fruits.next(), Some(&"raspberry"));
assert_eq!(my_iterable_fav_fruits.next(), None); // When it's over, it's none
 
// One line iteration with action
my_fav_fruits.iter().map(|x| capitalize_first(x)).collect()

// Hashmap iteration
for (key, hashvalue) in &*map {
for key in map.keys() {
for value in map.values() {
```

### <span class="translation-source-anchor" id="recursive-box"></span>Özyinelemeli Box

Özyinelemeli bir enum, boyutunun derleme zamanında bilinmesi için dolaylılık gerektirir; `List`'i doğrudan `List` içinde saklamak derlenmez.<sup>[[10]](#references)</sup>

```rust
enum List {
    Cons(i32, Box<List>),
    Nil,
}

use List::{Cons, Nil};

fn main() {
    let _list = Cons(1, Box::new(Cons(2, Box::new(Cons(3, Box::new(Nil))))));
}
```

### <span class="translation-source-anchor" id="conditionals"></span>Koşullu istek başlıkları

#### <span class="translation-source-anchor" id="if"></span>eğer

```rust
let n = 5;
if n < 0 {
    print!("{} is negative", n);
} else if n > 0 {
    print!("{} is positive", n);
} else {
    print!("{} is zero", n);
}
```

#### <span class="translation-source-anchor" id="match"></span>eşleşme

```rust
match number {
    // Match a single value
    1 => println!("One!"),
    // Match several values
    2 | 3 | 5 | 7 | 11 => println!("This is a prime"),
    // TODO ^ Try adding 13 to the list of prime values
    // Match an inclusive range
    13..=19 => println!("A teen"),
    // Handle the rest of cases
    _ => println!("Ain't special"),
}

let boolean = true;
// Match is an expression too
let binary = match boolean {
    // The arms of a match must cover all the possible values
    false => 0,
    true => 1,
    // TODO ^ Try commenting out one of these arms
};
```

#### <span class="translation-source-anchor" id="loop-infinite"></span>döngü (sonsuz)

```rust
loop {
    count += 1;
    if count == 3 {
        println!("three");
        continue;
    }
    println!("{}", count);
    if count == 5 {
        println!("OK, that's enough");
        break;
    }
}
```

#### <span class="translation-source-anchor" id="while"></span>iken

```rust
let mut n = 1;
while n < 101 {
    if n % 15 == 0 {
        println!("fizzbuzz");
    } else if n % 5 == 0 {
        println!("buzz");
    } else {
        println!("{}", n);
    }
    n += 1;
}
```

#### <span class="translation-source-anchor" id="for"></span>için

```rust
for n in 1..101 {
    if n % 15 == 0 {
        println!("fizzbuzz");
    } else {
        println!("{}", n);
    }
}

// Use "..=" to make inclusive both ends
for n in 1..=100 {
    if n % 15 == 0 {
        println!("fizzbuzz");
    } else if n % 3 == 0 {
        println!("fizz");
    } else if n % 5 == 0 {
        println!("buzz");
    } else {
        println!("{}", n);
    }
}

// ITERATIONS

let names = vec!["Bob", "Frank", "Ferris"];
//iter - Doesn't consume the collection
for name in names.iter() {
    match name {
        &"Ferris" => println!("There is a rustacean among us!"),
        _ => println!("Hello {}", name),
    }
}
//into_iter - COnsumes the collection
for name in names.into_iter() {
    match name {
        "Ferris" => println!("There is a rustacean among us!"),
        _ => println!("Hello {}", name),
    }
}
//iter_mut - This mutably borrows each element of the collection
for name in names.iter_mut() {
    *name = match name {
        &mut "Ferris" => "There is a rustacean among us!",
        _ => "Hello",
    }
}
```

#### if let

İçindeki değeri bağlamak için `Some` ile eşleşin; düz bir değişken kalıbı hem `Some` hem de `None` ile eşleşir, bu nedenle `else` dalı hiçbir zaman çalışmaz.<sup>[[11]](#references)</sup>

```rust
let optional_word = Some(String::from("rustlings"));
if let Some(word) = optional_word {
    println!("The word is: {}", word);
} else {
    println!("The optional word doesn't contain anything");
}
```

#### while let

```rust
let mut optional = Some(0);
// This reads: "while `let` destructures `optional` into
// `Some(i)`, evaluate the block (`{}`). Else `break`.
while let Some(i) = optional {
    if i > 9 {
        println!("Greater than 9, quit!");
        optional = None;
    } else {
        println!("`i` is `{:?}`. Try again.", i);
        optional = Some(i + 1);
    }
    // ^ Less rightward drift and doesn't require
    // explicitly handling the failing case.
}
```

### <span class="translation-source-anchor" id="traits"></span>Trait'ler

Bir tür için yeni bir metot oluşturma

```rust
trait AppendBar {
    fn append_bar(self) -> Self;
}

impl AppendBar for String {
    fn append_bar(self) -> Self{
        format!("{}Bar", self)
    }
}

let s = String::from("Foo");
let s = s.append_bar();
println!("s: {}", s);
```

### <span class="translation-source-anchor" id="tests"></span>Testler

```rust
#[cfg(test)]
mod tests {
    #[test]
    fn you_can_assert() {
        assert!(true);
        assert_eq!(true, true);
        assert_ne!(true, false);
    }
}
```

### <span class="translation-source-anchor" id="threading"></span>İş parçacıkları

#### Arc

Bir Arc, nesneye yönelik daha fazla referans oluşturmak ve bunları iş parçacıklarına aktarmak için Clone kullanabilir. Bir değere yönelik son referans işaretçisi kapsam dışına çıktığında değişken düşürülür.

```rust
use std::sync::Arc;
let apple = Arc::new("the same apple");
for _ in 0..10 {
    let apple = Arc::clone(&apple);
    thread::spawn(move || {
        println!("{:?}", apple);
    });
}
```

#### <span class="translation-source-anchor" id="threads"></span>İş parçacıkları

Bu durumda iş parçacığına değiştirebileceği bir değişken aktaracağız

```rust
fn main() {
    let status = Arc::new(Mutex::new(JobStatus { jobs_completed: 0 }));
    let status_shared = Arc::clone(&status);
    thread::spawn(move || {
        for _ in 0..10 {
            thread::sleep(Duration::from_millis(250));
            let mut status = status_shared.lock().unwrap();
            status.jobs_completed += 1;
        }
    });
    while status.lock().unwrap().jobs_completed < 10 {
        println!("waiting... ");
        thread::sleep(Duration::from_millis(500));
    }
}
```


### <span class="translation-source-anchor" id="security-essentials"></span>Güvenlik Temelleri

Rust varsayılan olarak güçlü bellek güvenliği garantileri sunar, ancak `unsafe` kod, bağımlılık sorunları veya mantık hataları yoluyla yine de kritik güvenlik açıkları oluşturabilirsiniz. Aşağıdaki mini başvuru kılavuzu, Rust yazılımlarının saldırı odaklı veya savunma amaçlı güvenlik incelemelerinde en sık kullanacağınız temel öğeleri bir araya getiriyor. Dile özgü diğer araçlar için bkz. [Kod İnceleme Araçları](code-review-tools.md#rust).

#### <span class="translation-source-anchor" id="unsafe-code--memory-safety"></span>Unsafe kod ve bellek güvenliği

`unsafe`, derleyicinin güvenlik sözleşmelerini doğrulayamadığı işlemlere izin verir; sıradan ödünç alma veya sınır denetimlerini **devre dışı bırakmaz** . Güvenli olmayan bir işlem, güvenli bir API olarak sunulan bir işlevin içinde bile, sözleşmesini ihlal ettiğinde bellek bozulması mümkün hâle gelir.<sup>[[3]](#references)</sup>

Kaynak kod incelemesinde, denetlenmeyen işlemleri bulun ve saldırganın kontrolündeki işaretçileri ve uzunlukları, herkese açık çağıranlarından başlayarak izleyin:<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
rg -n 'unsafe|from_raw_parts|set_len|copy_nonoverlapping|transmute|unsafe impl|extern "C"' src
```

* `slice::from_raw_parts` için işaretçinin null olmadığını ve hizalı olduğunu, başlatılmış **tüm** aralığın tek bir canlı tahsis içinde bulunduğunu ve döndürülen dilimin bu tahsis süresini aşmadığını kanıtlayın. Sıfır uzunluklu bir dilim bile null işaretçi kullanamaz.
* `Vec::set_len` için yeni uzunluğun gerçek kapasiteyi aşmadığını ve yeni açığa çıkarılan her öğenin başlatılmış olduğunu kanıtlayın. Hem tahsis boyutunu hem de kopyalanan öğe sayısını izleyin; `with_capacity` öğeleri başlatmaz.
* Güvenli çağıranlara vaat edilen değişmezlere göre her `unsafe impl` `Send` veya `Sync` uygulamasını ve her FFI imzasını denetleyin. `#![forbid(unsafe_code)]` bir crate içindeki unsafe kodu reddeder; `#![deny(unsafe_op_in_unsafe_fn)]` ise unsafe fonksiyonların **içinde** açık unsafe bloklar kullanılmasını zorunlu kılar; unsafe kodu yasaklamaz. İkinci lint, Rust 2024'te varsayılan olarak uyarı verir.<sup>[[3]](#references)[[7]](#references)[[12]](#references)</sup>

Ham işaretçilerle oluşturulan örnek taşma:
```rust
use std::ptr;

fn vuln_copy(src: &[u8]) -> Vec<u8> {
    let mut dst = Vec::with_capacity(4);
    unsafe {
        // ❌ copies *src.len()* bytes, the destination only reserves 4.
        ptr::copy_nonoverlapping(src.as_ptr(), dst.as_mut_ptr(), src.len());
        dst.set_len(src.len());
    }
    dst
}
```
`dst.capacity()` değerinden uzun bir girdi, yukarıdaki örnekte hem kopyalama sınırını hem de `set_len` sözleşmesini ihlal eder. Hedef ayırıcı için aşırı büyük bir girdiyle test ekleyin, ardından testi Miri altında çalıştırın. Miri, çalıştırılan yolları tanımsız davranış açısından denetler; ancak desteklenmeyen yabancı çağrılar, FFI sınırını sınamasını engelleyebilir.<sup>[[5]](#references)[[6]](#references)</sup>

```bash
rustup +nightly component add miri
cargo +nightly miri test
```

#### <span class="translation-source-anchor" id="auditing-dependencies-with-rustsec--cargo-audit"></span>RustSec / cargo-audit ile bağımlılıkları denetleme

Gerçek dünyadaki Rust güvenlik açıklarının çoğu üçüncü taraf crate'lerde bulunur. Topluluk tarafından desteklenen RustSec güvenlik duyuruları veritabanı yerel olarak sorgulanabilir:<sup>[[1]](#references)</sup>
```bash
cargo install cargo-audit
cargo audit              # flags vulnerable versions listed in Cargo.lock
```
Bunu CI'ya entegre edin ve `--deny warnings` ile hatada başarısız olun.

`cargo deny check advisories` benzer işlevlerin yanı sıra lisans ve yasaklı liste denetimleri de sunar.

#### <span class="translation-source-anchor" id="code-coverage-with-cargo-tarpaulin"></span>cargo-tarpaulin ile kod kapsamı

`cargo tarpaulin`, Cargo derleme sistemi için bir kod kapsamı raporlama aracıdır.

```bash
cargo binstall cargo-tarpaulin
cargo tarpaulin              # no options are required, if no root directory is defined Tarpaulin will run in the current working directory.
```
Linux'ta Tarpaulin'in varsayılan izleme arka ucu hâlâ Ptrace'tir ve yalnızca x86_64 işlemcilerde çalışır. Bu, `--engine llvm` ile llvm kapsam enstrümantasyonuna değiştirilebilir. Mac ve Windows'ta varsayılan toplama yöntemi budur.

#### <span class="translation-source-anchor" id="supply-chain-verification-with-cargo-vet"></span>cargo-vet ile tedarik zinciri doğrulaması

`cargo vet`, yerel denetimleri, güvenilir içe aktarımları veya açık muafiyetleri kullanarak bağımlılıkları yapılandırılmış denetim ölçütlerine göre kontrol eder. `cargo vet init`, `supply-chain/` meta verilerini oluşturur ve denetlenmemiş mevcut bağımlılıkları muaf tutar, bu nedenle ilk denetimin başarılı olması her crate'in incelendiği anlamına **gelmez** . Muafiyetleri inceleyin ve bunları ele almak için `cargo vet suggest` komutunu kullanın; `--locked` içe aktarılan denetim kümelerinin yenilenmesini önler.<sup>[[8]](#references)</sup>

```bash
cargo install cargo-vet
cargo vet init
cargo vet suggest
cargo vet --locked
```

#### <span class="translation-source-anchor" id="fuzzing-your-api-surface-cargo-fuzz"></span>API yüzeyinizi fuzz testine tabi tutma (cargo-fuzz)

Fuzz hedefleri API'yi üretilmiş girdilerle çalıştırır ve panikleri ve bellek güvenliği hatalarını ortaya çıkarabilir. Üretilen hedef `fuzz/fuzz_targets/` altında bulunur; çalıştırmadan önce varsayılan gövdesini incelenen API'yi çağıracak şekilde değiştirin.<sup>[[9]](#references)</sup>
```bash
cargo install cargo-fuzz
cargo fuzz init              # creates fuzz/fuzz_targets/
cargo fuzz run fuzz_target_1 # builds with libFuzzer & runs continuously
```
Fuzz hedefini deponuza ekleyin ve işlem hattınızda çalıştırın.



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [RustSec Güvenlik Duyuruları Veritabanı](https://rustsec.org)
- [2] [Cargo-vet: "Rust Bağımlılıklarınızı Denetleme"](https://mozilla.github.io/cargo-vet/)
- [3] [Rust Programlama Dili: Güvensiz Rust](https://doc.rust-lang.org/stable/book/ch20-01-unsafe-rust.html)
- [4] [Rust standart kütüphanesi: slice::from_raw_parts](https://doc.rust-lang.org/std/slice/fn.from_raw_parts.html)
- [5] [Rust standart kütüphanesi: Vec](https://doc.rust-lang.org/std/vec/struct.Vec.html)
- [6] [Miri README](https://github.com/rust-lang/miri/blob/master/README.md)
- [7] [Rust 2024: unsafe_op_in_unsafe_fn uyarısı](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-op-in-unsafe-fn.html)
- [8] [Cargo Vet komutları](https://mozilla.github.io/cargo-vet/commands.html)
- [9] [Rust Fuzz Kitabı: cargo-fuzz eğitimi](https://rust-fuzz.github.io/book/cargo-fuzz/tutorial.html)
- [10] [Rust Programlama Dili: Box ve özyinelemeli türler](https://doc.rust-lang.org/book/ch15-01-box.html)
- [11] [Rust Programlama Dili: if let](https://doc.rust-lang.org/book/ch06-03-if-let.html)

- [12] [Rust 2024: Güvensiz extern blokları](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-extern.html)
{{#include ../banners/hacktricks-training.md}}
