# <span class="translation-source-anchor" id="rust-basics"></span>Основи Rust

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="ownership-of-variables"></span>Володіння змінними

Керування пам’яттю здійснюється за допомогою системи володіння, правила якої компілятор перевіряє під час компіляції:

1. Кожне значення в Rust має змінну, яка називається його власником.
2. Одночасно може бути лише один власник.
3. Коли власник виходить за межі області видимості, значення буде видалено.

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



### <span class="translation-source-anchor" id="generic-types"></span>Узагальнені типи

Створення структури, одне зі значень якої може мати будь-який тип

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

### <span class="translation-source-anchor" id="option-some--none"></span>Option, Some і None

Тип Option означає, що значення може мати тип Some (щось є) або None:

```rust
pub enum Option<T> {
    None,
    Some(T),
}
```

Для перевірки значення Option можна використовувати такі функції, як `is_some()` або `is_none()`.


### <span class="translation-source-anchor" id="result-ok--err"></span>Result, Ok і Err

Використовується для повернення та поширення помилок

```rust
pub enum Result<T, E> {
    Ok(T),
    Err(E),
}
```

Для перевірки значення result можна використовувати такі функції, як `is_ok()` або `is_err()`

Перелік `Option` слід використовувати в ситуаціях, коли значення може бути відсутнім (`None`).
Перелік `Result` слід використовувати в ситуаціях, коли ви виконуєте дію, яка може завершитися невдало.


### <span class="translation-source-anchor" id="macros"></span>Макроси

Макроси потужніші за функції, адже вони розгортаються, створюючи більше коду, ніж той, який ви написали вручну. Наприклад, у сигнатурі функції потрібно вказати кількість і тип параметрів, які вона приймає. Макроси ж можуть приймати змінну кількість параметрів: ми можемо викликати `println!("hello")` з одним аргументом або `println!("hello {}", name)` із двома аргументами. Крім того, макроси розгортаються до того, як компілятор інтерпретує значення коду, тому макрос може, наприклад, реалізувати трейт для заданого типу. Функція цього зробити не може, оскільки її викликають під час виконання, а трейт потрібно реалізувати під час компіляції.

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

### <span class="translation-source-anchor" id="iterate"></span>Ітерація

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

### <span class="translation-source-anchor" id="recursive-box"></span>Рекурсивний Box

Рекурсивному переліку потрібна непряма адресація, щоб його розмір був відомий під час компіляції; зберігання `List` безпосередньо всередині `List` не компілюється.<sup>[[10]](#references)</sup>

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

### <span class="translation-source-anchor" id="conditionals"></span>Умовні запити

#### <span class="translation-source-anchor" id="if"></span>якщо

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

#### <span class="translation-source-anchor" id="match"></span>зіставлення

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

#### <span class="translation-source-anchor" id="loop-infinite"></span>цикл (нескінченний)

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

#### <span class="translation-source-anchor" id="while"></span>поки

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

#### <span class="translation-source-anchor" id="for"></span>для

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

#### <span class="translation-source-anchor" id="if-let"></span>якщо нехай

Зіставте `Some`, щоб прив’язати його внутрішнє значення; звичайний шаблон змінної відповідає і `Some`, і `None`, тому гілка `else` ніколи не виконається.<sup>[[11]](#references)</sup>

```rust
let optional_word = Some(String::from("rustlings"));
if let Some(word) = optional_word {
    println!("The word is: {}", word);
} else {
    println!("The optional word doesn't contain anything");
}
```

#### <span class="translation-source-anchor" id="while-let"></span>поки нехай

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

### <span class="translation-source-anchor" id="traits"></span>Трейти

Створити новий метод для типу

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

### <span class="translation-source-anchor" id="tests"></span>Тести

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

### <span class="translation-source-anchor" id="threading"></span>Потоковість

#### Arc

За допомогою Clone об’єкт Arc може створювати додаткові посилання на об’єкт, щоб передавати їх потокам. Коли вказівник на останнє посилання на значення виходить за межі області видимості, змінна видаляється.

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

#### <span class="translation-source-anchor" id="threads"></span>Потоки

У цьому випадку ми передамо потоку змінну, яку він зможе змінювати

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


### <span class="translation-source-anchor" id="security-essentials"></span>Основи безпеки

Rust за замовчуванням забезпечує надійні гарантії безпеки пам’яті, але критичні вразливості все ще можуть виникнути через код `unsafe`, проблеми із залежностями або логічні помилки. У цій короткій шпаргалці зібрано примітиви, з якими ви найчастіше матимете справу під час наступальних або захисних перевірок безпеки програмного забезпечення на Rust. Інструменти для перевірки коду для інших мов див. у розділі [Інструменти перевірки коду](code-review-tools.md#rust).

#### <span class="translation-source-anchor" id="unsafe-code--memory-safety"></span>Небезпечний код і безпека пам’яті

`unsafe` дає змогу виконувати операції, безпеку яких компілятор не може довести; воно **не** вимикає звичайні перевірки запозичень або меж. Пошкодження пам’яті стає можливим, коли небезпечна операція порушує свій контракт, зокрема всередині функції, доступної через безпечний API.<sup>[[3]](#references)</sup>

Під час перевірки вихідного коду знайдіть операції без перевірок і простежте за вказівниками та довжинами, контрольованими зловмисником, від їхніх публічних викликів:<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
rg -n 'unsafe|from_raw_parts|set_len|copy_nonoverlapping|transmute|unsafe impl|extern "C"' src
```

* Для `slice::from_raw_parts` доведіть, що вказівник не є нульовим і вирівняний, **увесь** ініціалізований діапазон міститься в одному чинному виділенні пам’яті, а повернений зріз не може пережити його. Навіть зріз нульової довжини не може використовувати нульовий вказівник.
* Для `Vec::set_len` доведіть, що нова довжина не перевищує фактичну місткість і кожен щойно відкритий елемент було ініціалізовано. Перевірте розмір виділення та кількість копій; `with_capacity` не ініціалізує елементи.
* Перевірте кожну `unsafe impl` для `Send` чи `Sync` і кожну сигнатуру FFI на відповідність інваріантам, гарантованим безпечним викликачам. `#![forbid(unsafe_code)]` забороняє небезпечний код у крейті; Натомість `#![deny(unsafe_op_in_unsafe_fn)]` вимагає явних небезпечних блоків **усередині** небезпечних функцій, а не забороняє небезпечний код. У Rust 2024 цей lint за замовчуванням видає попередження.<sup>[[3]](#references)[[7]](#references)[[12]](#references)</sup>

Приклад переповнення, спричиненого використанням сирих вказівників:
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
Вхідні дані, довші за `dst.capacity()`, порушують і межу копіювання, і контракт `set_len` у наведеному вище прикладі. Додайте тест із завеликими вхідними даними для цільового алокатора, а потім запустіть його під Miri. Miri перевіряє виконані шляхи на невизначену поведінку, але непідтримувані зовнішні виклики можуть завадити перевірити межу FFI.<sup>[[5]](#references)[[6]](#references)</sup>

```bash
rustup +nightly component add miri
cargo +nightly miri test
```

#### <span class="translation-source-anchor" id="auditing-dependencies-with-rustsec--cargo-audit"></span>Аудит залежностей за допомогою RustSec / cargo-audit

Більшість уразливостей у реальних Rust-проєктах міститься у сторонніх крейтах. До бази рекомендацій RustSec, яку підтримує спільнота, можна звертатися локально:<sup>[[1]](#references)</sup>
```bash
cargo install cargo-audit
cargo audit              # flags vulnerable versions listed in Cargo.lock
```
Інтегруйте це в CI і завершуйте перевірку з помилкою за допомогою `--deny warnings`.

`cargo deny check advisories` пропонує подібну функціональність, а також перевірки ліцензій і списків заборонених залежностей.

#### <span class="translation-source-anchor" id="code-coverage-with-cargo-tarpaulin"></span>Покриття коду за допомогою cargo-tarpaulin

`cargo tarpaulin` — це інструмент для звітування про покриття коду в системі збирання Cargo.

```bash
cargo binstall cargo-tarpaulin
cargo tarpaulin              # no options are required, if no root directory is defined Tarpaulin will run in the current working directory.
```
У Linux стандартний бекенд трасування Tarpaulin і досі використовує Ptrace і працює лише на процесорах x86_64. Його можна переключити на інструментування покриття llvm за допомогою `--engine llvm`. На Mac і Windows це стандартний метод збору даних.

#### <span class="translation-source-anchor" id="supply-chain-verification-with-cargo-vet"></span>Перевірка ланцюжка постачання за допомогою cargo-vet

`cargo vet` перевіряє залежності за налаштованими критеріями аудиту, використовуючи локальні аудити, довірені імпортовані аудити або явні винятки. `cargo vet init` створює метадані `supply-chain/` і додає винятки для наявних неаудованих залежностей, тому успішна початкова перевірка **не** означає, що кожен крейт пройшов перевірку. Перегляньте винятки й використайте `cargo vet suggest`, щоб опрацювати їх; `--locked` запобігає оновленню імпортованих наборів аудитів.<sup>[[8]](#references)</sup>

```bash
cargo install cargo-vet
cargo vet init
cargo vet suggest
cargo vet --locked
```

#### <span class="translation-source-anchor" id="fuzzing-your-api-surface-cargo-fuzz"></span>Фаззинг поверхні API (cargo-fuzz)

Цілі фаззингу тестують API згенерованими вхідними даними й можуть виявляти паніки та помилки безпеки пам’яті. Згенерована ціль міститься в `fuzz/fuzz_targets/`; перш ніж запускати її, замініть стандартне тіло викликом API, що перевіряється.<sup>[[9]](#references)</sup>
```bash
cargo install cargo-fuzz
cargo fuzz init              # creates fuzz/fuzz_targets/
cargo fuzz run fuzz_target_1 # builds with libFuzzer & runs continuously
```
Додайте ціль фаззингу до свого репозиторію та запускайте її у своєму конвеєрі.



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [База рекомендацій RustSec](https://rustsec.org)
- [2] [Cargo-vet: «Аудит ваших залежностей Rust»](https://mozilla.github.io/cargo-vet/)
- [3] [Мова програмування Rust: небезпечний Rust](https://doc.rust-lang.org/stable/book/ch20-01-unsafe-rust.html)
- [4] [Стандартна бібліотека Rust: slice::from_raw_parts](https://doc.rust-lang.org/std/slice/fn.from_raw_parts.html)
- [5] [Стандартна бібліотека Rust: Vec](https://doc.rust-lang.org/std/vec/struct.Vec.html)
- [6] [README Miri](https://github.com/rust-lang/miri/blob/master/README.md)
- [7] [Rust 2024: попередження unsafe_op_in_unsafe_fn](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-op-in-unsafe-fn.html)
- [8] [Команди Cargo Vet](https://mozilla.github.io/cargo-vet/commands.html)
- [9] [Книга Rust Fuzz: посібник із cargo-fuzz](https://rust-fuzz.github.io/book/cargo-fuzz/tutorial.html)
- [10] [Мова програмування Rust: Box і рекурсивні типи](https://doc.rust-lang.org/book/ch15-01-box.html)
- [11] [Мова програмування Rust: if let](https://doc.rust-lang.org/book/ch06-03-if-let.html)

- [12] [Rust 2024: небезпечні блоки extern](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-extern.html)
{{#include ../banners/hacktricks-training.md}}
