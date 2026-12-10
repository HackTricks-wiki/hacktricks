# <span class="translation-source-anchor" id="rust-basics"></span>Misingi ya Rust

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="ownership-of-variables"></span>Umiliki wa vigeu

Kumbukumbu hudhibitiwa kupitia mfumo wa umiliki wenye kanuni zifuatazo, ambazo kikusanyaji hukagua wakati wa kukusanya msimbo:

1. Kila thamani katika Rust ina kigeu kinachoitwa mmiliki wake.
2. Kunaweza kuwa na mmiliki mmoja tu kwa wakati mmoja.
3. Mmiliki anapotoka katika upeo, thamani itafutwa.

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



### <span class="translation-source-anchor" id="generic-types"></span>Aina za Jumla

Unda muundo ambapo thamani 1 kati ya thamani zake inaweza kuwa ya aina yoyote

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

### <span class="translation-source-anchor" id="option-some--none"></span>Option, Some na None

Aina ya Option inamaanisha kuwa thamani inaweza kuwa ya aina ya Some (kuna kitu) au None:

```rust
pub enum Option<T> {
    None,
    Some(T),
}
```

Unaweza kutumia vitendaji kama `is_some()` au `is_none()` ili kuangalia thamani ya Option.


### <span class="translation-source-anchor" id="result-ok--err"></span>Result, Ok na Err

Hutumika kurejesha na kusambaza makosa

```rust
pub enum Result<T, E> {
    Ok(T),
    Err(E),
}
```

Unaweza kutumia vitendaji kama `is_ok()` au `is_err()` ili kuangalia thamani ya result

Enum ya `Option` inapaswa kutumiwa katika hali ambazo thamani huenda isiwepo (iwe `None`).
Enum ya `Result` inapaswa kutumiwa katika hali ambapo unafanya jambo ambalo huenda likakosea


### <span class="translation-source-anchor" id="macros"></span>Makro

Makro zina nguvu zaidi kuliko vitendaji kwa sababu hupanuka na kutoa msimbo mwingi zaidi ya ule ulioandika mwenyewe. Kwa mfano, sahihi ya kitendaji lazima itaje idadi na aina za vigezo vya kitendaji hicho. Kwa upande mwingine, makro zinaweza kupokea idadi tofauti ya vigezo: tunaweza kuita `println!("hello")` kwa hoja moja au `println!("hello {}", name)` kwa hoja mbili. Pia, makro hupanuliwa kabla ya kikusanyaji kutafsiri maana ya msimbo, kwa hivyo makro inaweza, kwa mfano, kutekeleza trait kwenye aina fulani. Kitendaji hakiwezi kufanya hivyo, kwa sababu huitwa wakati wa utekelezaji na trait inahitaji kutekelezwa wakati wa kukusanya msimbo.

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

### <span class="translation-source-anchor" id="iterate"></span>Rudia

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

### <span class="translation-source-anchor" id="recursive-box"></span>Box ya Kujirudia

Enum ya kujirudia inahitaji uelekezaji usio wa moja kwa moja ili ukubwa wake ujulikane wakati wa kukusanya msimbo; kuhifadhi `List` moja kwa moja ndani ya `List` hakukusanyiki.<sup>[[10]](#references)</sup>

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

### <span class="translation-source-anchor" id="conditionals"></span>Vigezo vya masharti

#### <span class="translation-source-anchor" id="if"></span>ikiwa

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

#### <span class="translation-source-anchor" id="match"></span>ulinganifu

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

#### <span class="translation-source-anchor" id="loop-infinite"></span>kitanzi (kisicho na kikomo)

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

#### <span class="translation-source-anchor" id="while"></span>wakati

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

#### <span class="translation-source-anchor" id="for"></span>kwa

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

#### <span class="translation-source-anchor" id="if-let"></span>ikiwa let

Linganisha `Some` ili kufunga thamani yake ya ndani; muundo wa kigezo wa kawaida hulinganisha `Some` na `None`, kwa hiyo tawi la `else` halitatekelezwa kamwe.<sup>[[11]](#references)</sup>

```rust
let optional_word = Some(String::from("rustlings"));
if let Some(word) = optional_word {
    println!("The word is: {}", word);
} else {
    println!("The optional word doesn't contain anything");
}
```

#### <span class="translation-source-anchor" id="while-let"></span>wakati let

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

### <span class="translation-source-anchor" id="traits"></span>Sifa

Unda mbinu mpya kwa aina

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

### <span class="translation-source-anchor" id="tests"></span>Majaribio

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

### <span class="translation-source-anchor" id="threading"></span>Uwekaji nyuzi

#### <span class="translation-source-anchor" id="arc"></span>Safu

Arc inaweza kutumia Clone kuunda marejeleo zaidi ya kitu hicho ili kuyapitisha kwa nyuzi. Kielekezi cha mwisho cha rejeleo la thamani kinapotoka nje ya wigo, kigezo huondolewa.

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

#### <span class="translation-source-anchor" id="threads"></span>Nyuzi

Katika hali hii tutapitisha kwa nyuzi kigezo ambacho itaweza kukirekebisha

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


### <span class="translation-source-anchor" id="security-essentials"></span>Mambo Muhimu ya Usalama

Rust hutoa dhamana thabiti za usalama wa kumbukumbu kwa chaguomsingi, lakini bado unaweza kuleta udhaifu mkubwa kupitia msimbo wa `unsafe`, matatizo ya vitegemezi au makosa ya mantiki. Karatasi hii fupi ya marejeleo inakusanya vipengele vya msingi utakavyokutana navyo mara nyingi unapokagua usalama wa programu za Rust kwa mtazamo wa kushambulia au kujilinda. Kwa zana nyingine mahususi za lugha, angalia [Zana za Kukagua Msimbo](code-review-tools.md#rust).

#### <span class="translation-source-anchor" id="unsafe-code--memory-safety"></span>Msimbo usio salama na usalama wa kumbukumbu

`unsafe` huruhusu shughuli ambazo masharti yake ya usalama hayawezi kuthibitishwa na kikusanyaji; **hai** zimi ukaguzi wa kawaida wa ukopaji au mipaka. Uharibifu wa kumbukumbu unaweza kutokea pale shughuli isiyo salama inapokiuka masharti yake, ikiwemo ndani ya chaguo la kukokotoa linalotolewa kama API salama.<sup>[[3]](#references)</sup>

Katika ukaguzi wa msimbo chanzo, tafuta shughuli zisizokaguliwa na ufuatilie vielekezi na urefu unaodhibitiwa na mshambuliaji kutoka kwa wapigaji wake wa umma:<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
rg -n 'unsafe|from_raw_parts|set_len|copy_nonoverlapping|transmute|unsafe impl|extern "C"' src
```

* Kwa `slice::from_raw_parts`, thibitisha kuwa kielekezi si null na kimepangiliwa ipasavyo, kwamba eneo **zima** lililoanzishwa liko ndani ya mgao mmoja ulio hai, na kwamba kipande kinachorejeshwa hakiwezi kuishi zaidi ya mgao huo. Hata kipande chenye urefu wa sifuri hakiwezi kutumia kielekezi cha null.
* Kwa `Vec::set_len`, thibitisha kuwa urefu mpya hauzidi uwezo halisi na kwamba kila kipengele kipya kinachofichuliwa kilianzishwa. Fuatilia ukubwa wa mgao na idadi ya nakala; `with_capacity` haianzishi vipengele.
* Kagua kila `unsafe impl` ya `Send` au `Sync` na kila sahihi ya FFI kulingana na vigezo visivyobadilika vilivyoahidiwa kwa wapigaji salama. `#![forbid(unsafe_code)]` hukataa msimbo usio salama ndani ya kreti; `#![deny(unsafe_op_in_unsafe_fn)]` badala yake huhitaji vizuizi vya unsafe vilivyo wazi **ndani** ya vitendaji unsafe, si kupiga marufuku msimbo usio salama. Lint hii ya pili hutoa onyo kwa chaguomsingi katika Rust 2024.<sup>[[3]](#references)[[7]](#references)[[12]](#references)</sup>

Mfano wa overflow uliosababishwa na vielekezi ghafi:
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
Ingizo refu kuliko `dst.capacity()` linakiuka mipaka ya kunakili na mkataba wa `set_len` katika mfano ulio hapo juu. Ongeza jaribio lenye ingizo kubwa kupita kiasi kwa aloketa lengwa, kisha liendeshe chini ya Miri. Miri hukagua njia zilizotekelezwa ili kubaini tabia isiyobainishwa, lakini miito ya kigeni isiyotumika inaweza kuizuia kujaribu mpaka wa FFI.<sup>[[5]](#references)[[6]](#references)</sup>

```bash
rustup +nightly component add miri
cargo +nightly miri test
```

#### <span class="translation-source-anchor" id="auditing-dependencies-with-rustsec--cargo-audit"></span>Kukagua vitegemezi kwa RustSec / cargo-audit

Udhaifu mwingi wa Rust katika matumizi halisi hupatikana kwenye kreti za wahusika wengine. Hifadhidata ya ushauri ya RustSec (inayoendeshwa na jumuiya) inaweza kuulizwa ndani ya kifaa:<sup>[[1]](#references)</sup>
```bash
cargo install cargo-audit
cargo audit              # flags vulnerable versions listed in Cargo.lock
```
Iunganishe kwenye CI na ushindwe inapokutana na `--deny warnings`.

`cargo deny check advisories` hutoa utendaji unaofanana pamoja na ukaguzi wa leseni na orodha ya marufuku.

#### <span class="translation-source-anchor" id="code-coverage-with-cargo-tarpaulin"></span>Kukadiria ufunikaji wa msimbo kwa cargo-tarpaulin

`cargo tarpaulin` ni zana ya kuripoti ufunikaji wa msimbo kwa mfumo wa ujenzi wa Cargo

```bash
cargo binstall cargo-tarpaulin
cargo tarpaulin              # no options are required, if no root directory is defined Tarpaulin will run in the current working directory.
```
Kwenye Linux, mfumo-msingi wa ufuatiliaji wa Tarpaulin bado ni Ptrace na hufanya kazi tu kwenye vichakataji vya x86_64. Hili linaweza kubadilishwa kuwa uwekaji ala wa ufunikaji wa llvm kwa kutumia `--engine llvm`. Kwa Mac na Windows, hii ndiyo njia-msingi ya ukusanyaji.

#### <span class="translation-source-anchor" id="supply-chain-verification-with-cargo-vet"></span>Uthibitishaji wa mnyororo wa ugavi kwa cargo-vet

`cargo vet` hukagua vitegemezi kwa kutumia vigezo vya ukaguzi vilivyosanidiwa, kupitia ukaguzi wa ndani, uingizaji unaoaminika, au misamaha iliyo wazi. `cargo vet init` huunda metadata ya `supply-chain/` na kutoa msamaha kwa vitegemezi vilivyopo ambavyo havijakaguliwa, kwa hiyo kufaulu kwa ukaguzi wa mwanzo **hakumaanishi** kuwa kila crate imekaguliwa. Chunguza misamaha na utumie `cargo vet suggest` kuyashughulikia; `--locked` huzuia kusasisha seti za ukaguzi zilizoingizwa.<sup>[[8]](#references)</sup>

```bash
cargo install cargo-vet
cargo vet init
cargo vet suggest
cargo vet --locked
```

#### <span class="translation-source-anchor" id="fuzzing-your-api-surface-cargo-fuzz"></span>Kufanya fuzzing ya uso wa API yako (cargo-fuzz)

Malengo ya fuzzing hujaribu API kwa kutumia ingizo zinazozalishwa na yanaweza kufichua paniki na hitilafu za usalama wa kumbukumbu. Lengo linalozalishwa huwekwa chini ya `fuzz/fuzz_targets/`; badilisha sehemu yake ya mwili-msingi kwa mwito wa API inayokaguliwa kabla ya kuliendesha.<sup>[[9]](#references)</sup>
```bash
cargo install cargo-fuzz
cargo fuzz init              # creates fuzz/fuzz_targets/
cargo fuzz run fuzz_target_1 # builds with libFuzzer & runs continuously
```
Ongeza lengo la fuzzing kwenye repo yako na uliendeshe katika mchakato wako wa pipeline.



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Hifadhidata ya Ushauri ya RustSec](https://rustsec.org)
- [2] [Cargo-vet: "Kukagua vitegemezi vyako vya Rust"](https://mozilla.github.io/cargo-vet/)
- [3] [Lugha ya Programu ya Rust: Rust Isiyo Salama](https://doc.rust-lang.org/stable/book/ch20-01-unsafe-rust.html)
- [4] [Maktaba ya kawaida ya Rust: slice::from_raw_parts](https://doc.rust-lang.org/std/slice/fn.from_raw_parts.html)
- [5] [Maktaba ya kawaida ya Rust: Vec](https://doc.rust-lang.org/std/vec/struct.Vec.html)
- [6] [README ya Miri](https://github.com/rust-lang/miri/blob/master/README.md)
- [7] [Rust 2024: onyo la unsafe_op_in_unsafe_fn](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-op-in-unsafe-fn.html)
- [8] [Amri za Cargo Vet](https://mozilla.github.io/cargo-vet/commands.html)
- [9] [Kitabu cha Rust Fuzz: mafunzo ya cargo-fuzz](https://rust-fuzz.github.io/book/cargo-fuzz/tutorial.html)
- [10] [Lugha ya Programu ya Rust: Box na aina zinazojirejelea](https://doc.rust-lang.org/book/ch15-01-box.html)
- [11] [Lugha ya Programu ya Rust: if let](https://doc.rust-lang.org/book/ch06-03-if-let.html)

- [12] [Rust 2024: Vitalu vya extern visivyo salama](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-extern.html)
{{#include ../banners/hacktricks-training.md}}
