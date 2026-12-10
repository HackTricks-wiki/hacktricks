# <span class="translation-source-anchor" id="rust-basics"></span>Osnove Rust-a

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="ownership-of-variables"></span>Vlasništvo nad promenljivama

Memorijom se upravlja pomoću sistema vlasništva sa sledećim pravilima, koja kompajler proverava tokom kompajliranja:

1. Svaka vrednost u Rust-u ima promenljivu koja se naziva njenim vlasnikom.
2. U jednom trenutku može postojati samo jedan vlasnik.
3. Kada vlasnik izađe iz opsega, vrednost će biti odbačena.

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



### <span class="translation-source-anchor" id="generic-types"></span>Generički tipovi

Napravite strukturu u kojoj jedna od vrednosti može biti bilo kog tipa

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

### <span class="translation-source-anchor" id="option-some--none"></span>Option, Some i None

Tip Option znači da vrednost može biti tipa Some (postoji nešto) ili None:

```rust
pub enum Option<T> {
    None,
    Some(T),
}
```

Možete koristiti funkcije kao što su `is_some()` ili `is_none()` da biste proverili vrednost tipa Option.


### <span class="translation-source-anchor" id="result-ok--err"></span>Result, Ok i Err

Koristi se za vraćanje i prosleđivanje grešaka

```rust
pub enum Result<T, E> {
    Ok(T),
    Err(E),
}
```

Možete koristiti funkcije kao što su `is_ok()` ili `is_err()` da biste proverili vrednost rezultata

Enum `Option` treba koristiti u situacijama kada vrednost možda ne postoji (tj. kada je `None`).
Enum `Result` treba koristiti u situacijama kada radite nešto što može poći naopako


### <span class="translation-source-anchor" id="macros"></span>Makroi

Makroi su moćniji od funkcija jer se proširuju tako da generišu više koda nego što ste ručno napisali. Na primer, potpis funkcije mora da navede broj i tip parametara koje funkcija ima. Makroi, s druge strane, mogu da prihvate promenljiv broj parametara: možemo da pozovemo `println!("hello")` sa jednim argumentom ili `println!("hello {}", name)` sa dva argumenta. Pored toga, makroi se proširuju pre nego što kompajler protumači značenje koda, pa makro može, na primer, da implementira osobinu za dati tip. Funkcija to ne može, jer se poziva tokom izvršavanja, a osobina mora da se implementira tokom kompajliranja.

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

### <span class="translation-source-anchor" id="iterate"></span>Iteriranje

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

### <span class="translation-source-anchor" id="recursive-box"></span>Rekurzivni Box

Rekurzivnom enum-u je potrebna indirekcija kako bi njegova veličina bila poznata tokom kompajliranja; direktno smeštanje tipa `List` unutar tipa `List` ne može da se kompajlira.<sup>[[10]](#references)</sup>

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

### <span class="translation-source-anchor" id="conditionals"></span>Условни захтеви

#### <span class="translation-source-anchor" id="if"></span>ako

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

#### <span class="translation-source-anchor" id="match"></span>poklapanje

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

#### <span class="translation-source-anchor" id="loop-infinite"></span>beskonačna petlja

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

#### <span class="translation-source-anchor" id="while"></span>dok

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

#### <span class="translation-source-anchor" id="for"></span>za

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

#### <span class="translation-source-anchor" id="if-let"></span>ako je

Uparite `Some` da biste vezali njegovu unutrašnju vrednost; običan obrazac promenljive odgovara i `Some` i `None`, pa se grana `else` nikada ne bi izvršila.<sup>[[11]](#references)</sup>

```rust
let optional_word = Some(String::from("rustlings"));
if let Some(word) = optional_word {
    println!("The word is: {}", word);
} else {
    println!("The optional word doesn't contain anything");
}
```

#### <span class="translation-source-anchor" id="while-let"></span>dok je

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

### <span class="translation-source-anchor" id="traits"></span>Osobine

Kreiranje nove metode za tip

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

### <span class="translation-source-anchor" id="tests"></span>Testovi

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

### <span class="translation-source-anchor" id="threading"></span>Nitnost

#### Arc

Arc može da koristi Clone za kreiranje dodatnih referenci na objekat i njihovo prosleđivanje nitima. Kada pokazivač na poslednju referencu neke vrednosti izađe iz opsega, promenljiva se odbacuje.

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

#### <span class="translation-source-anchor" id="threads"></span>Niti

U ovom slučaju prosledićemo niti promenljivu koju će moći da menja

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


### <span class="translation-source-anchor" id="security-essentials"></span>Osnove bezbednosti

Rust podrazumevano pruža snažne garancije bezbednosti memorije, ali i dalje možete uvesti kritične ranjivosti pomoću koda `unsafe`, problema sa zavisnostima ili logičkih grešaka. Sledeći kratki podsetnik obuhvata primitivne elemente na koje ćete najčešće nailaziti tokom ofanzivnih ili defanzivnih bezbednosnih pregleda Rust softvera. Za alate specifične za druge jezike pogledajte [Alati za pregled koda](code-review-tools.md#rust).

#### <span class="translation-source-anchor" id="unsafe-code--memory-safety"></span>Nebezbedan kod i bezbednost memorije

`unsafe` dozvoljava operacije čije bezbednosne uslove kompajler ne može da dokaže; ono **ne** isključuje uobičajene provere pozajmljivanja ili granica. Do oštećenja memorije može doći kada nebezbedna operacija prekrši svoje uslove, uključujući i slučajeve unutar funkcije izložene kao bezbedan API.<sup>[[3]](#references)</sup>

Pri pregledu izvornog koda pronađite operacije bez provera i pratite pokazivače i dužine pod kontrolom napadača od njihovih javnih pozivalaca:<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
rg -n 'unsafe|from_raw_parts|set_len|copy_nonoverlapping|transmute|unsafe impl|extern "C"' src
```

* За `slice::from_raw_parts`, докажите да показивач није null и да је правилно поравнат, да је **цео** иницијализовани опсег унутар једне живе алокације и да добијени исечак не може да живи дуже од ње. Чак ни исечак дужине нула не може да користи null показивач.
* За `Vec::set_len`, докажите да нова дужина не премашује стварни капацитет и да је сваки новоизложени елемент иницијализован. Пратите и величину алокације и број копираних елемената; `with_capacity` не иницијализује елементе.
* Проверите сваку `unsafe impl` имплементацију `Send` или `Sync`, као и сваки FFI потпис, у односу на инваријанте обећане безбедним позиваоцима. `#![forbid(unsafe_code)]` одбацује небезбедан код у креијту; `#![deny(unsafe_op_in_unsafe_fn)]` уместо тога захтева изричите небезбедне блокове **унутар** небезбедних функција, али не забрањује небезбедан код. Ова друга lint провера подразумевано издаје упозорење у Rust 2024.<sup>[[3]](#references)[[7]](#references)[[12]](#references)</sup>

Пример прекорачења изазваног сировим показивачима:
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
Улаз дужи од `dst.capacity()` крши и ограничење копирања и уговор функције `set_len` у горњем примеру. Додајте тест са превеликим улазом за циљни алокатор, а затим га покрените под Miri-јем. Miri проверава извршене путање на недефинисано понашање, али неподржани позиви страног кода могу да онемогуће проверу FFI границе.<sup>[[5]](#references)[[6]](#references)</sup>

```bash
rustup +nightly component add miri
cargo +nightly miri test
```

#### <span class="translation-source-anchor" id="auditing-dependencies-with-rustsec--cargo-audit"></span>Провера зависности помоћу RustSec-а / cargo-audit-а

Већина рањивости у стварним Rust пројектима налази се у креијтовима трећих страна. Базу безбедносних препорука RustSec (коју одржава заједница) можете да претражујете локално:<sup>[[1]](#references)</sup>
```bash
cargo install cargo-audit
cargo audit              # flags vulnerable versions listed in Cargo.lock
```
Интегришите га у CI и прекидајте извршавање помоћу `--deny warnings`.

`cargo deny check advisories` нуди сличну функционалност, уз проверу лиценци и листе забрањених креијтова.

#### <span class="translation-source-anchor" id="code-coverage-with-cargo-tarpaulin"></span>Покривеност кода помоћу cargo-tarpaulin-а

`cargo tarpaulin` је алат за извештавање о покривености кода за систем за изградњу Cargo

```bash
cargo binstall cargo-tarpaulin
cargo tarpaulin              # no options are required, if no root directory is defined Tarpaulin will run in the current working directory.
```
На Linux-у је подразумевани позадински механизам за праћење у Tarpaulin-у и даље Ptrace и ради само на процесорима x86_64. Може се пребацити на LLVM инструментацију покривености помоћу `--engine llvm`. На Mac-у и Windows-у, ово је подразумевани начин прикупљања података.

#### <span class="translation-source-anchor" id="supply-chain-verification-with-cargo-vet"></span>Провера ланца снабдевања помоћу cargo-vet-а

`cargo vet` проверава зависности према конфигурисаним критеријумима ревизије, користећи локалне ревизије, поуздане увезене ревизије или изричита изузећа. `cargo vet init` прави метаподатке у `supply-chain/` и изузима постојеће неревидиране зависности, тако да почетна успешна провера **не** значи да је сваки креијт прегледан. Прегледајте изузећа и користите `cargo vet suggest` да их обрадите; `--locked` спречава освежавање увезених скупова ревизија.<sup>[[8]](#references)</sup>

```bash
cargo install cargo-vet
cargo vet init
cargo vet suggest
cargo vet --locked
```

#### <span class="translation-source-anchor" id="fuzzing-your-api-surface-cargo-fuzz"></span>Фазно тестирање API површине (cargo-fuzz)

Циљеви фазног тестирања испитују API генерисаним улазима и могу да открију панике и грешке у безбедности меморије. Генерисани циљ се налази у `fuzz/fuzz_targets/`; замените његово подразумевано тело позивом API-ја који проверавате пре покретања.<sup>[[9]](#references)</sup>
```bash
cargo install cargo-fuzz
cargo fuzz init              # creates fuzz/fuzz_targets/
cargo fuzz run fuzz_target_1 # builds with libFuzzer & runs continuously
```
Додајте циљ фазног тестирања у своје спремиште и покрените га у процесном току.



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [База безбедносних препорука RustSec](https://rustsec.org)
- [2] [Cargo-vet: „Провера Rust зависности”](https://mozilla.github.io/cargo-vet/)
- [3] [Програмски језик Rust: небезбедни Rust](https://doc.rust-lang.org/stable/book/ch20-01-unsafe-rust.html)
- [4] [Стандардна библиотека Rust: slice::from_raw_parts](https://doc.rust-lang.org/std/slice/fn.from_raw_parts.html)
- [5] [Rust standardna biblioteka: Vec](https://doc.rust-lang.org/std/vec/struct.Vec.html)
- [6] [Датотека README за Miri](https://github.com/rust-lang/miri/blob/master/README.md)
- [7] [Rust 2024: упозорење unsafe_op_in_unsafe_fn](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-op-in-unsafe-fn.html)
- [8] [Команде за Cargo Vet](https://mozilla.github.io/cargo-vet/commands.html)
- [9] [Књига о Rust фузовању: упутство за cargo-fuzz](https://rust-fuzz.github.io/book/cargo-fuzz/tutorial.html)
- [10] [Програмски језик Rust: Box и рекурзивни типови](https://doc.rust-lang.org/book/ch15-01-box.html)
- [11] [Програмски језик Rust: if let](https://doc.rust-lang.org/book/ch06-03-if-let.html)

- [12] [Rust 2024: небезбедни extern блокови](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-extern.html)
{{#include ../banners/hacktricks-training.md}}
