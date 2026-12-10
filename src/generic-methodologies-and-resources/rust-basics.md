# <span class="translation-source-anchor" id="rust-basics"></span>Rust 基础

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="ownership-of-variables"></span>变量的所有权

内存通过所有权系统进行管理，该系统遵循以下规则，并由编译器在编译时检查：

1. Rust 中的每个值都有一个变量，称为它的所有者。
2. 同一时间只能有一个所有者。
3. 所有者超出作用域时，该值将被丢弃。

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



### <span class="translation-source-anchor" id="generic-types"></span>泛型类型

创建一个结构体，其中一个值可以是任意类型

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

### <span class="translation-source-anchor" id="option-some--none"></span>Option、Some 和 None

Option 类型表示值可能是 Some 类型（存在某个值），也可能是 None：

```rust
pub enum Option<T> {
    None,
    Some(T),
}
```

你可以使用 `is_some()` 或 `is_none()` 等函数来检查 Option 的值。


### <span class="translation-source-anchor" id="result-ok--err"></span>Result、Ok 和 Err

用于返回和传播错误

```rust
pub enum Result<T, E> {
    Ok(T),
    Err(E),
}
```

你可以使用 `is_ok()` 或 `is_err()` 等函数来检查 result 的值

在值可能不存在（即为 `None`）的情况下，应使用 `Option` 枚举。
在执行可能出错的操作时，应使用 `Result` 枚举


### <span class="translation-source-anchor" id="macros"></span>宏

宏比函数更强大，因为宏会展开并生成比你手动编写的代码更多的代码。例如，函数签名必须声明函数参数的数量和类型。而宏可以接受可变数量的参数：我们可以用一个参数调用 `println!("hello")`，也可以用两个参数调用 `println!("hello {}", name)`。此外，宏会在编译器解释代码含义之前展开，因此，宏可以例如为给定类型实现一个 trait。函数则不能这样做，因为函数是在运行时调用的，而 trait 必须在编译时实现。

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

### <span class="translation-source-anchor" id="iterate"></span>迭代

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

### <span class="translation-source-anchor" id="recursive-box"></span>递归 Box

递归枚举需要间接引用，以便其大小在编译时可确定；直接在 `List` 中存储 `List` 无法通过编译。<sup>[[10]](#references)</sup>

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

### <span class="translation-source-anchor" id="conditionals"></span>条件请求

#### <span class="translation-source-anchor" id="if"></span>如果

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

#### <span class="translation-source-anchor" id="match"></span>匹配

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

#### <span class="translation-source-anchor" id="loop-infinite"></span>循环（无限）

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

#### <span class="translation-source-anchor" id="while"></span>当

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

#### <span class="translation-source-anchor" id="for"></span>对于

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

#### <span class="translation-source-anchor" id="if-let"></span>如果 let

匹配 `Some` 以绑定其内部值；普通变量模式同时匹配 `Some` 和 `None`，因此 `else` 分支永远不会运行。<sup>[[11]](#references)</sup>

```rust
let optional_word = Some(String::from("rustlings"));
if let Some(word) = optional_word {
    println!("The word is: {}", word);
} else {
    println!("The optional word doesn't contain anything");
}
```

#### <span class="translation-source-anchor" id="while-let"></span>当 let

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

### <span class="translation-source-anchor" id="traits"></span>特征

为类型创建新方法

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

### <span class="translation-source-anchor" id="tests"></span>测试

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

### <span class="translation-source-anchor" id="threading"></span>线程处理

#### <span class="translation-source-anchor" id="arc"></span>弧形

Arc 可以使用 Clone 创建更多指向对象的引用，并将这些引用传递给线程。当指向某个值的最后一个引用指针超出作用域时，该变量就会被丢弃。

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

#### <span class="translation-source-anchor" id="threads"></span>线程

在这种情况下，我们会传递一个线程能够修改的变量给它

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


### <span class="translation-source-anchor" id="security-essentials"></span>安全基础知识

Rust 默认提供强大的内存安全保证，但你仍可能通过 `unsafe` 代码、依赖项问题或逻辑错误引入严重漏洞。以下迷你速查表汇总了在对 Rust 软件进行攻防安全审查时最常用到的基本机制。有关其他特定于语言的工具，请参阅 [代码审查工具](code-review-tools.md#rust)。

#### <span class="translation-source-anchor" id="unsafe-code--memory-safety"></span>不安全代码与内存安全

`unsafe` 允许执行编译器无法证明其安全性的操作；它**不会**关闭常规借用检查或边界检查。如果不安全操作违反了其安全约定，就可能造成内存损坏，包括在作为安全 API 暴露的函数内部。<sup>[[3]](#references)</sup>

审查源代码时，请找出未经检查的操作，并从其公开调用方追踪由攻击者控制的指针和长度：<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
rg -n 'unsafe|from_raw_parts|set_len|copy_nonoverlapping|transmute|unsafe impl|extern "C"' src
```

* 对于 `slice::from_raw_parts`，请证明指针非空且对齐，**整个**已初始化范围都位于同一块仍有效的分配中，并且返回的切片不会比该分配存活得更久。即使长度为零，切片也不能使用空指针。
* 对于 `Vec::set_len`，请证明新长度不超过实际容量，并且每个新暴露的元素都已初始化。追踪分配大小和任何复制计数；`with_capacity` 不会初始化元素。
* 检查每个 `unsafe impl` 的 `Send` 或 `Sync`，以及每个 FFI 签名是否符合对安全调用方承诺的不变量。`#![forbid(unsafe_code)]` 会禁止 crate 中的 unsafe 代码；`#![deny(unsafe_op_in_unsafe_fn)]` 则要求在 unsafe 函数**内部**显式使用 unsafe 块，而不是禁止 unsafe 代码。后一条 lint 在 Rust 2024 中默认会发出警告。<sup>[[3]](#references)[[7]](#references)[[12]](#references)</sup>

使用裸指针造成的溢出示例：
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
长度超过 `dst.capacity()` 的输入会同时违反复制边界和上例中的 `set_len` 契约。针对目标分配器添加一个输入过大的测试，然后在 Miri 下运行。Miri 会检查已执行路径中是否存在未定义行为，但不受支持的外部调用可能导致它无法检验 FFI 边界。<sup>[[5]](#references)[[6]](#references)</sup>

```bash
rustup +nightly component add miri
cargo +nightly miri test
```

#### <span class="translation-source-anchor" id="auditing-dependencies-with-rustsec--cargo-audit"></span>使用 RustSec / cargo-audit 审计依赖项

现实中的大多数 Rust 漏洞都存在于第三方 crate 中。RustSec 公告数据库（由社区维护）可以在本地查询：<sup>[[1]](#references)</sup>
```bash
cargo install cargo-audit
cargo audit              # flags vulnerable versions listed in Cargo.lock
```
将其集成到 CI 中，并在出现 `--deny warnings` 时使构建失败。

`cargo deny check advisories` 提供类似功能，还能检查许可证和禁用列表。

#### <span class="translation-source-anchor" id="code-coverage-with-cargo-tarpaulin"></span>使用 cargo-tarpaulin 进行代码覆盖率统计

`cargo tarpaulin` 是 Cargo 构建系统的代码覆盖率报告工具

```bash
cargo binstall cargo-tarpaulin
cargo tarpaulin              # no options are required, if no root directory is defined Tarpaulin will run in the current working directory.
```
在 Linux 上，Tarpaulin 默认的跟踪后端仍为 Ptrace，且仅适用于 x86_64 处理器。可通过 `--engine llvm` 将其改为 LLVM 覆盖率插桩。在 Mac 和 Windows 上，这是默认的收集方式。

#### <span class="translation-source-anchor" id="supply-chain-verification-with-cargo-vet"></span>使用 cargo-vet 验证供应链

`cargo vet` 会依据配置的审计标准，通过本地审计、可信导入或明确豁免来检查依赖项。`cargo vet init` 会创建 `supply-chain/` 元数据，并豁免现有的未审计依赖项， 因此，初次检查通过**并不**意味着每个 crate 都经过了审查。检查各项豁免，并使用 `cargo vet suggest` 逐一处理；`--locked` 可避免刷新导入的审计集合。<sup>[[8]](#references)</sup>

```bash
cargo install cargo-vet
cargo vet init
cargo vet suggest
cargo vet --locked
```

#### <span class="translation-source-anchor" id="fuzzing-your-api-surface-cargo-fuzz"></span>模糊测试你的 API 表面（cargo-fuzz）

模糊测试目标会使用生成的输入调用 API，从而发现 panic 和内存安全问题。生成的目标位于 `fuzz/fuzz_targets/` 下；运行前，请将其默认函数体替换为对待审查 API 的调用。<sup>[[9]](#references)</sup>
```bash
cargo install cargo-fuzz
cargo fuzz init              # creates fuzz/fuzz_targets/
cargo fuzz run fuzz_target_1 # builds with libFuzzer & runs continuously
```
将模糊测试目标加入代码仓库，并在流水线中运行。



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [RustSec 公告数据库](https://rustsec.org)
- [2] [Cargo-vet：《审计你的 Rust 依赖项》](https://mozilla.github.io/cargo-vet/)
- [3] [《Rust 程序设计语言》：不安全 Rust](https://doc.rust-lang.org/stable/book/ch20-01-unsafe-rust.html)
- [4] [Rust 标准库：slice::from_raw_parts](https://doc.rust-lang.org/std/slice/fn.from_raw_parts.html)
- [5] [Rust 标准库：Vec](https://doc.rust-lang.org/std/vec/struct.Vec.html)
- [6] [Miri 自述文件](https://github.com/rust-lang/miri/blob/master/README.md)
- [7] [Rust 2024：unsafe_op_in_unsafe_fn 警告](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-op-in-unsafe-fn.html)
- [8] [Cargo Vet 命令](https://mozilla.github.io/cargo-vet/commands.html)
- [9] [Rust 模糊测试手册：cargo-fuzz 教程](https://rust-fuzz.github.io/book/cargo-fuzz/tutorial.html)
- [10] [《Rust 程序设计语言》：Box 和递归类型](https://doc.rust-lang.org/book/ch15-01-box.html)
- [11] [《Rust 程序设计语言》：if let](https://doc.rust-lang.org/book/ch06-03-if-let.html)

- [12] [Rust 2024：不安全 extern 块](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-extern.html)
{{#include ../banners/hacktricks-training.md}}
