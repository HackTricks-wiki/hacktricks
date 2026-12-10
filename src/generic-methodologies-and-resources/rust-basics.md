# <span class="translation-source-anchor" id="rust-basics"></span>Rust 기초

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="ownership-of-variables"></span>변수의 소유권

메모리는 컴파일러가 컴파일 시점에 확인하는 다음 규칙을 따르는 소유권 시스템으로 관리됩니다.

1. Rust의 각 값에는 소유자라고 하는 변수가 있습니다.
2. 한 번에 소유자는 하나만 있을 수 있습니다.
3. 소유자의 범위를 벗어나면 값은 삭제됩니다.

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



### <span class="translation-source-anchor" id="generic-types"></span>제네릭 타입

값 중 하나가 어떤 타입이든 될 수 있는 구조체 만들기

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

### <span class="translation-source-anchor" id="option-some--none"></span>Option, Some 및 None

Option 타입은 값이 Some 타입(무언가가 있음)일 수도 있고 None일 수도 있음을 의미합니다.

```rust
pub enum Option<T> {
    None,
    Some(T),
}
```

Option의 값을 확인하려면 `is_some()` 또는 `is_none()`과 같은 함수를 사용할 수 있습니다.


### <span class="translation-source-anchor" id="result-ok--err"></span>Result, Ok 및 Err

오류를 반환하고 전파하는 데 사용됩니다

```rust
pub enum Result<T, E> {
    Ok(T),
    Err(E),
}
```

result의 값을 확인하려면 `is_ok()` 또는 `is_err()`과 같은 함수를 사용할 수 있습니다.

값이 존재하지 않을 수도 있는(`None`일 수도 있는) 상황에서는 `Option` 열거형을 사용해야 합니다.
문제가 발생할 수도 있는 작업을 할 때는 `Result` 열거형을 사용해야 합니다.


### <span class="translation-source-anchor" id="macros"></span>매크로

매크로는 작성한 코드보다 더 많은 코드를 생성하도록 확장되므로 함수보다 강력합니다. 예를 들어 함수 시그니처에는 함수의 매개변수 개수와 타입을 선언해야 합니다. 반면 매크로는 매개변수 개수를 가변적으로 지정할 수 있습니다. 인수 하나로 `println!("hello")`를 호출하거나 인수 두 개로 `println!("hello {}", name)`을 호출할 수 있습니다. 또한 매크로는 컴파일러가 코드의 의미를 해석하기 전에 확장되므로, 예를 들어 주어진 타입에 트레잇을 구현할 수 있습니다. 함수는 런타임에 호출되고 트레잇은 컴파일 시점에 구현되어야 하므로 그렇게 할 수 없습니다.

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

### <span class="translation-source-anchor" id="iterate"></span>반복하기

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

### <span class="translation-source-anchor" id="recursive-box"></span>재귀 Box

재귀 열거형은 컴파일 시점에 크기를 알 수 있도록 간접 참조가 필요합니다. `List` 안에 `List`를 직접 저장하면 컴파일되지 않습니다.<sup>[[10]](#references)</sup>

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

### <span class="translation-source-anchor" id="conditionals"></span>조건부 요청

#### if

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

#### <span class="translation-source-anchor" id="match"></span>일치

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

#### <span class="translation-source-anchor" id="loop-infinite"></span>무한 루프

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

#### <span class="translation-source-anchor" id="while"></span>동안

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

#### <span class="translation-source-anchor" id="for"></span>~을 위해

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

내부 값을 바인딩하려면 `Some`과 일치시킵니다. 일반 변수 패턴은 `Some`과 `None` 모두와 일치하므로 `else` 분기는 실행되지 않습니다.<sup>[[11]](#references)</sup>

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

### <span class="translation-source-anchor" id="traits"></span>트레이트

타입에 새 메서드 만들기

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

### <span class="translation-source-anchor" id="tests"></span>테스트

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

### <span class="translation-source-anchor" id="threading"></span>스레딩

#### Arc

Arc는 Clone을 사용해 객체에 대한 참조를 더 많이 만들어 스레드에 전달할 수 있습니다. 값에 대한 마지막 참조 포인터가 범위를 벗어나면 변수가 삭제됩니다.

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

#### <span class="translation-source-anchor" id="threads"></span>스레드

이 경우 스레드에 수정할 수 있는 변수를 전달합니다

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


### <span class="translation-source-anchor" id="security-essentials"></span>보안 필수 사항

Rust는 기본적으로 강력한 메모리 안전성을 보장하지만, `unsafe` 코드, 종속성 문제 또는 로직 실수로 여전히 심각한 취약점이 발생할 수 있습니다. 다음 미니 치트시트에는 Rust 소프트웨어의 공격적 또는 방어적 보안 검토 중 가장 자주 다루게 될 기본 요소를 정리했습니다. 언어별 다른 도구는 [코드 검토 도구](code-review-tools.md#rust)를 참조하세요.

#### <span class="translation-source-anchor" id="unsafe-code--memory-safety"></span>안전하지 않은 코드 및 메모리 안전성

`unsafe`는 컴파일러가 안전성 계약을 증명할 수 없는 작업을 허용하지만, 일반적인 대여 또는 범위 검사를 **비활성화하지는** 않습니다. 안전하지 않은 작업이 계약을 위반하면 메모리 손상이 발생할 수 있으며, 여기에는 안전한 API로 노출된 함수 내부에서 발생하는 경우도 포함됩니다.<sup>[[3]](#references)</sup>

소스 코드를 검토할 때는 검사되지 않은 작업을 찾아 공개 호출자부터 공격자가 제어하는 포인터와 길이를 추적하세요:<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
rg -n 'unsafe|from_raw_parts|set_len|copy_nonoverlapping|transmute|unsafe impl|extern "C"' src
```

* `slice::from_raw_parts`의 경우 포인터가 널이 아니고 올바르게 정렬되어 있으며, 초기화된 **전체** 범위가 하나의 유효한 할당 영역 안에 있고, 반환된 슬라이스의 수명이 해당 영역을 넘지 않음을 증명하세요. 길이가 0인 슬라이스도 널 포인터를 사용할 수 없습니다.
* `Vec::set_len`의 경우 새 길이가 실제 용량을 초과하지 않고, 새로 노출되는 모든 요소가 초기화되었음을 증명하세요. 할당 크기와 복사 횟수를 모두 추적하세요. `with_capacity`는 요소를 초기화하지 않습니다.
* 모든 `unsafe impl`의 `Send` 또는 `Sync` 구현과 각 FFI 시그니처가 안전한 호출자에게 보장하는 불변 조건을 충족하는지 확인하세요. `#![forbid(unsafe_code)]`는 크레이트에서 unsafe 코드를 거부합니다. 반면 `#![deny(unsafe_op_in_unsafe_fn)]`은 unsafe 함수 **내부에** 명시적인 unsafe 블록을 요구할 뿐, unsafe 코드를 금지하지는 않습니다. 후자의 린트는 Rust 2024에서 기본적으로 경고를 표시합니다.<sup>[[3]](#references)[[7]](#references)[[12]](#references)</sup>

원시 포인터로 발생시킨 오버플로 예시:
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
`dst.capacity()`보다 긴 입력은 위 예시에서 복사 범위와 `set_len` 계약을 모두 위반합니다. 대상 할당자를 사용해 지나치게 큰 입력을 넣는 테스트를 추가한 다음 Miri에서 실행하세요. Miri는 실행된 경로에서 정의되지 않은 동작을 검사하지만, 지원되지 않는 외부 함수 호출 때문에 FFI 경계까지 실행하지 못할 수 있습니다.<sup>[[5]](#references)[[6]](#references)</sup>

```bash
rustup +nightly component add miri
cargo +nightly miri test
```

#### <span class="translation-source-anchor" id="auditing-dependencies-with-rustsec--cargo-audit"></span>RustSec / cargo-audit으로 의존성 감사하기

실제 Rust 취약점은 대부분 서드파티 크레이트에서 발생합니다. 커뮤니티가 관리하는 RustSec 권고 데이터베이스는 로컬에서 조회할 수 있습니다.<sup>[[1]](#references)</sup>
```bash
cargo install cargo-audit
cargo audit              # flags vulnerable versions listed in Cargo.lock
```
CI에 통합하고 `--deny warnings`를 사용해 실패 처리하세요.

`cargo deny check advisories`도 비슷한 기능을 제공하며, 라이선스 및 금지 목록 검사도 수행합니다.

#### <span class="translation-source-anchor" id="code-coverage-with-cargo-tarpaulin"></span>cargo-tarpaulin으로 코드 커버리지 측정하기

`cargo tarpaulin`은 Cargo 빌드 시스템을 위한 코드 커버리지 보고 도구입니다.

```bash
cargo binstall cargo-tarpaulin
cargo tarpaulin              # no options are required, if no root directory is defined Tarpaulin will run in the current working directory.
```
Linux에서 Tarpaulin의 기본 추적 백엔드는 여전히 Ptrace이며 x86_64 프로세서에서만 작동합니다. `--engine llvm`을 사용하면 llvm 커버리지 계측 방식으로 변경할 수 있습니다. Mac과 Windows에서는 이것이 기본 수집 방식입니다.

#### <span class="translation-source-anchor" id="supply-chain-verification-with-cargo-vet"></span>cargo-vet으로 공급망 검증하기

`cargo vet`은 로컬 감사, 신뢰된 가져오기 또는 명시적 면제를 사용해 설정된 감사 기준에 따라 의존성을 검사합니다. `cargo vet init`은 `supply-chain/` 메타데이터를 만들고 기존에 감사되지 않은 의존성을 면제합니다. 따라서 처음 검사에서 통과하더라도 모든 크레이트가 검토되었다는 뜻은 **아닙니다** . 면제 항목을 살펴보고 `cargo vet suggest`를 사용해 처리하세요. `--locked`를 사용하면 가져온 감사 세트가 새로 고쳐지지 않습니다.<sup>[[8]](#references)</sup>

```bash
cargo install cargo-vet
cargo vet init
cargo vet suggest
cargo vet --locked
```

#### <span class="translation-source-anchor" id="fuzzing-your-api-surface-cargo-fuzz"></span>API 표면 퍼징하기 (cargo-fuzz)

퍼즈 타깃은 생성된 입력으로 API를 실행해 패닉과 메모리 안전성 오류를 드러낼 수 있습니다. 생성된 타깃은 `fuzz/fuzz_targets/` 아래에 있습니다. 실행하기 전에 기본 본문을 검토 대상 API를 호출하도록 바꾸세요.<sup>[[9]](#references)</sup>
```bash
cargo install cargo-fuzz
cargo fuzz init              # creates fuzz/fuzz_targets/
cargo fuzz run fuzz_target_1 # builds with libFuzzer & runs continuously
```
퍼즈 타깃을 저장소에 추가하고 파이프라인에서 실행하세요.



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [RustSec 권고 데이터베이스](https://rustsec.org)
- [2] [Cargo-vet: "Rust 의존성 감사하기"](https://mozilla.github.io/cargo-vet/)
- [3] [Rust 프로그래밍 언어: 안전하지 않은 Rust](https://doc.rust-lang.org/stable/book/ch20-01-unsafe-rust.html)
- [4] [Rust 표준 라이브러리: slice::from_raw_parts](https://doc.rust-lang.org/std/slice/fn.from_raw_parts.html)
- [5] [Rust 표준 라이브러리: Vec](https://doc.rust-lang.org/std/vec/struct.Vec.html)
- [6] [Miri README](https://github.com/rust-lang/miri/blob/master/README.md)
- [7] [Rust 2024: unsafe_op_in_unsafe_fn 경고](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-op-in-unsafe-fn.html)
- [8] [Cargo Vet 명령어](https://mozilla.github.io/cargo-vet/commands.html)
- [9] [Rust 퍼즈 북: cargo-fuzz 튜토리얼](https://rust-fuzz.github.io/book/cargo-fuzz/tutorial.html)
- [10] [Rust 프로그래밍 언어: Box 및 재귀 타입](https://doc.rust-lang.org/book/ch15-01-box.html)
- [11] [Rust 프로그래밍 언어: if let](https://doc.rust-lang.org/book/ch06-03-if-let.html)

- [12] [Rust 2024: unsafe extern 블록](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-extern.html)
{{#include ../banners/hacktricks-training.md}}
