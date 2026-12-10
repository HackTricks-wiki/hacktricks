# <span class="translation-source-anchor" id="rust-basics"></span>रस्ट की मूल बातें

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="ownership-of-variables"></span>वेरिएबल का स्वामित्व

मेमोरी का प्रबंधन स्वामित्व की एक प्रणाली के माध्यम से किया जाता है, जिसके निम्नलिखित नियमों की जाँच कंपाइलर कंपाइल करते समय करता है:

1. रस्ट में हर मान का एक वेरिएबल होता है, जिसे उसका स्वामी कहा जाता है।
2. एक समय में केवल एक ही स्वामी हो सकता है।
3. जब स्वामी का स्कोप समाप्त हो जाता है, तो मान हटा दिया जाता है।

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



### <span class="translation-source-anchor" id="generic-types"></span>जेनेरिक प्रकार

ऐसा स्ट्रक्ट बनाएँ, जिसके किसी एक मान का प्रकार कुछ भी हो सकता है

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

### <span class="translation-source-anchor" id="option-some--none"></span>Option, Some और None

Option प्रकार का अर्थ है कि मान Some प्रकार का हो सकता है (कुछ मौजूद है) या None:

```rust
pub enum Option<T> {
    None,
    Some(T),
}
```

Option का मान जाँचने के लिए आप `is_some()` या `is_none()` जैसे फ़ंक्शन इस्तेमाल कर सकते हैं।


### <span class="translation-source-anchor" id="result-ok--err"></span>Result, Ok और Err

त्रुटियाँ लौटाने और आगे भेजने के लिए इस्तेमाल किया जाता है

```rust
pub enum Result<T, E> {
    Ok(T),
    Err(E),
}
```

रिज़ल्ट का मान जाँचने के लिए आप `is_ok()` या `is_err()` जैसे फ़ंक्शन इस्तेमाल कर सकते हैं

`Option` enum का इस्तेमाल उन स्थितियों में किया जाना चाहिए जहाँ कोई मान मौजूद न भी हो सकता है (`None`)।
 `Result` enum का इस्तेमाल उन स्थितियों में किया जाना चाहिए जहाँ आप कुछ ऐसा करते हैं जो गड़बड़ा सकता है


### <span class="translation-source-anchor" id="macros"></span>मैक्रो

मैक्रो फ़ंक्शन से अधिक शक्तिशाली होते हैं, क्योंकि वे आपके हाथ से लिखे कोड से अधिक कोड बनाने के लिए उसका विस्तार करते हैं। उदाहरण के लिए, फ़ंक्शन सिग्नेचर में फ़ंक्शन के पैरामीटरों की संख्या और प्रकार घोषित करना ज़रूरी है। दूसरी ओर, मैक्रो पैरामीटरों की बदलती हुई संख्या ले सकते हैं: हम `println!("hello")` को एक आर्ग्युमेंट के साथ या `println!("hello {}", name)` को दो आर्ग्युमेंट के साथ कॉल कर सकते हैं। इसके अलावा, कंपाइलर द्वारा कोड का अर्थ समझने से पहले मैक्रो का विस्तार किया जाता है, इसलिए मैक्रो, उदाहरण के लिए, दिए गए प्रकार पर किसी ट्रेट को लागू कर सकता है। फ़ंक्शन ऐसा नहीं कर सकता, क्योंकि उसे रनटाइम पर कॉल किया जाता है, जबकि ट्रेट को कंपाइल-टाइम पर लागू करना पड़ता है।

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

### <span class="translation-source-anchor" id="iterate"></span>इटरेट करें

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

### <span class="translation-source-anchor" id="recursive-box"></span>रिकर्सिव बॉक्स

रिकर्सिव enum को indirection की ज़रूरत होती है, ताकि कंपाइल-टाइम पर उसका आकार ज्ञात हो; `List` को सीधे `List` के अंदर रखने से कोड कंपाइल नहीं होता।<sup>[[10]](#references)</sup>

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

### <span class="translation-source-anchor" id="conditionals"></span>शर्त-आधारित अनुरोध

#### <span class="translation-source-anchor" id="if"></span>यदि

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

#### <span class="translation-source-anchor" id="match"></span>मैच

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

#### <span class="translation-source-anchor" id="loop-infinite"></span>लूप (अनंत)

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

#### <span class="translation-source-anchor" id="while"></span>जब तक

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

#### <span class="translation-source-anchor" id="for"></span>के लिए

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

#### <span class="translation-source-anchor" id="if-let"></span>यदि let

इसके अंदर का मान बाँधने के लिए `Some` से मिलान करें; एक साधारण वेरिएबल पैटर्न `Some` और `None` दोनों से मेल खाता है, इसलिए `else` शाखा कभी नहीं चलेगी।<sup>[[11]](#references)</sup>

```rust
let optional_word = Some(String::from("rustlings"));
if let Some(word) = optional_word {
    println!("The word is: {}", word);
} else {
    println!("The optional word doesn't contain anything");
}
```

#### <span class="translation-source-anchor" id="while-let"></span>जब तक let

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

### <span class="translation-source-anchor" id="traits"></span>ट्रेट्स

किसी प्रकार के लिए एक नई मेथड बनाएँ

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

### <span class="translation-source-anchor" id="tests"></span>परीक्षण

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

### <span class="translation-source-anchor" id="threading"></span>थ्रेडिंग

#### <span class="translation-source-anchor" id="arc"></span>चाप

किसी ऑब्जेक्ट के और संदर्भ बनाकर उन्हें थ्रेड्स में भेजने के लिए Arc, Clone का उपयोग कर सकता है। जब किसी मान का अंतिम संदर्भ-पॉइंटर स्कोप से बाहर हो जाता है, तो वेरिएबल ड्रॉप हो जाता है।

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

#### <span class="translation-source-anchor" id="threads"></span>थ्रेड्स

इस मामले में हम थ्रेड को ऐसा वेरिएबल देंगे जिसे वह संशोधित कर सके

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


### <span class="translation-source-anchor" id="security-essentials"></span>सुरक्षा की मूल बातें

Rust डिफ़ॉल्ट रूप से मेमोरी-सुरक्षा की मज़बूत गारंटियाँ देता है, लेकिन फिर भी `unsafe` कोड, निर्भरता संबंधी समस्याओं या लॉजिक की गलतियों के ज़रिए गंभीर कमज़ोरियाँ आ सकती हैं। यह छोटी चीटशीट उन प्रिमिटिव्स का संकलन करती है जिनका Rust सॉफ़्टवेयर की आक्रामक या रक्षात्मक सुरक्षा समीक्षाओं के दौरान आप सबसे अधिक उपयोग करेंगे। अन्य भाषा-विशिष्ट टूलिंग के लिए, [कोड समीक्षा के टूल](code-review-tools.md#rust) देखें।

#### <span class="translation-source-anchor" id="unsafe-code--memory-safety"></span>असुरक्षित कोड और मेमोरी सुरक्षा

`unsafe` उन कार्रवाइयों की अनुमति देता है जिनकी सुरक्षा-संबंधी शर्तों को कंपाइलर सत्यापित नहीं कर सकता; यह सामान्य borrow या bounds जाँचों को **बंद नहीं** करता। जब कोई असुरक्षित कार्रवाई अपनी शर्तों का उल्लंघन करती है, तो मेमोरी करप्शन संभव हो जाता है—इसमें किसी सुरक्षित API के रूप में उपलब्ध फ़ंक्शन के भीतर ऐसा होना भी शामिल है।<sup>[[3]](#references)</sup>

स्रोत कोड की समीक्षा करते समय, बिना जाँच वाली कार्रवाइयों को खोजें और सार्वजनिक कॉलर से नियंत्रित होने वाले पॉइंटर्स और लंबाइयों का पता लगाएँ:<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
rg -n 'unsafe|from_raw_parts|set_len|copy_nonoverlapping|transmute|unsafe impl|extern "C"' src
```

* `slice::from_raw_parts` के लिए, साबित करें कि पॉइंटर नॉन-नल और सही अलाइनमेंट पर है, पूरा **आरंभित** रेंज एक ही जीवित एलोकेशन में है, और लौटाया गया स्लाइस उस एलोकेशन से अधिक समय तक जीवित नहीं रह सकता। शून्य लंबाई वाला स्लाइस भी नल पॉइंटर का उपयोग नहीं कर सकता।
* `Vec::set_len` के लिए, साबित करें कि नई लंबाई वास्तविक क्षमता के भीतर है और हर नया उजागर किया गया एलिमेंट आरंभित था। एलोकेशन का आकार और कॉपी की गई संख्या—दोनों का पता लगाएँ; `with_capacity` एलिमेंट्स को आरंभित नहीं करता।
* हर `unsafe impl` `Send` या `Sync` के लिए, और प्रत्येक FFI सिग्नेचर के लिए, उन इनवेरिएंट्स की जाँच करें जिनका सुरक्षित कॉलर से वादा किया गया है। `#![forbid(unsafe_code)]` किसी क्रेट में unsafe कोड को अस्वीकार करता है; `#![deny(unsafe_op_in_unsafe_fn)]` इसके बजाय unsafe फ़ंक्शनों **के भीतर** स्पष्ट unsafe ब्लॉक्स आवश्यक करता है; यह unsafe कोड पर प्रतिबंध नहीं लगाता। बाद वाला लिंट Rust 2024 में डिफ़ॉल्ट रूप से चेतावनी देता है।<sup>[[3]](#references)[[7]](#references)[[12]](#references)</sup>

रॉ पॉइंटर्स से हुआ ओवरफ़्लो उदाहरण:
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
`dst.capacity()` से लंबा इनपुट, ऊपर दिए गए उदाहरण में कॉपी की सीमा और `set_len` के कॉन्ट्रैक्ट—दोनों का उल्लंघन करता है। लक्ष्य एलोकेटर के लिए बहुत बड़े इनपुट वाला एक टेस्ट जोड़ें, फिर उसे Miri के तहत चलाएँ। Miri निष्पादित पाथ में अपरिभाषित व्यवहार की जाँच करता है, लेकिन असमर्थित फ़ॉरेन कॉल उसे FFI सीमा का परीक्षण करने से रोक सकते हैं।<sup>[[5]](#references)[[6]](#references)</sup>

```bash
rustup +nightly component add miri
cargo +nightly miri test
```

#### <span class="translation-source-anchor" id="auditing-dependencies-with-rustsec--cargo-audit"></span>RustSec / cargo-audit से डिपेंडेंसी का ऑडिट

वास्तविक दुनिया की ज़्यादातर Rust भेद्यताएँ थर्ड-पार्टी क्रेट्स में होती हैं। RustSec सलाहकार डेटाबेस (समुदाय द्वारा संचालित) को स्थानीय रूप से क्वेरी किया जा सकता है:<sup>[[1]](#references)</sup>
```bash
cargo install cargo-audit
cargo audit              # flags vulnerable versions listed in Cargo.lock
```
इसे CI में एकीकृत करें और `--deny warnings` पर बिल्ड विफल करें।

`cargo deny check advisories` समान कार्यक्षमता के साथ लाइसेंस और प्रतिबंध-सूची की जाँच भी देता है।

#### <span class="translation-source-anchor" id="code-coverage-with-cargo-tarpaulin"></span>cargo-tarpaulin से कोड कवरेज

`cargo tarpaulin` Cargo बिल्ड सिस्टम के लिए कोड कवरेज रिपोर्टिंग टूल है

```bash
cargo binstall cargo-tarpaulin
cargo tarpaulin              # no options are required, if no root directory is defined Tarpaulin will run in the current working directory.
```
Linux पर Tarpaulin का डिफ़ॉल्ट ट्रेसिंग बैकएंड अब भी Ptrace है और केवल x86_64 प्रोसेसर पर काम करता है। इसे `--engine llvm` के साथ llvm कवरेज इंस्ट्रूमेंटेशन में बदला जा सकता है। Mac और Windows पर, यही डिफ़ॉल्ट संग्रह विधि है।

#### <span class="translation-source-anchor" id="supply-chain-verification-with-cargo-vet"></span>cargo-vet से सप्लाई-चेन सत्यापन

`cargo vet` स्थानीय ऑडिट, विश्वसनीय इम्पोर्ट या स्पष्ट छूटों के आधार पर कॉन्फ़िगर किए गए ऑडिट मानदंडों के विरुद्ध डिपेंडेंसी जाँचता है। `cargo vet init` `supply-chain/` मेटाडेटा बनाता है और मौजूदा, बिना ऑडिट की गई डिपेंडेंसी को छूट देता है, इसलिए शुरुआत में सफल होने वाली जाँच का अर्थ यह **नहीं** है कि हर क्रेट की समीक्षा की गई है। छूटों की जाँच करें और उन्हें हल करने के लिए `cargo vet suggest` का उपयोग करें; `--locked` इम्पोर्ट किए गए ऑडिट सेट को रीफ़्रेश होने से रोकता है।<sup>[[8]](#references)</sup>

```bash
cargo install cargo-vet
cargo vet init
cargo vet suggest
cargo vet --locked
```

#### <span class="translation-source-anchor" id="fuzzing-your-api-surface-cargo-fuzz"></span>अपने API सतह की फ़ज़िंग (cargo-fuzz)

फ़ज़ टार्गेट जनरेट किए गए इनपुट से API का अभ्यास करते हैं और पैनिक तथा मेमोरी-सुरक्षा संबंधी दोष उजागर कर सकते हैं। जनरेट किया गया टार्गेट `fuzz/fuzz_targets/` के अंतर्गत होता है; चलाने से पहले उसके डिफ़ॉल्ट बॉडी को समीक्षा के अधीन API के कॉल से बदलें।<sup>[[9]](#references)</sup>
```bash
cargo install cargo-fuzz
cargo fuzz init              # creates fuzz/fuzz_targets/
cargo fuzz run fuzz_target_1 # builds with libFuzzer & runs continuously
```
फ़ज़ टार्गेट को अपने रेपो में जोड़ें और उसे अपनी पाइपलाइन में चलाएँ।



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [RustSec सलाहकार डेटाबेस](https://rustsec.org)
- [2] [Cargo-vet: "आपकी Rust निर्भरताओं का ऑडिट"](https://mozilla.github.io/cargo-vet/)
- [3] [Rust प्रोग्रामिंग भाषा: असुरक्षित Rust](https://doc.rust-lang.org/stable/book/ch20-01-unsafe-rust.html)
- [4] [Rust मानक लाइब्रेरी: slice::from_raw_parts](https://doc.rust-lang.org/std/slice/fn.from_raw_parts.html)
- [5] [Rust मानक लाइब्रेरी: Vec](https://doc.rust-lang.org/std/vec/struct.Vec.html)
- [6] [Miri README](https://github.com/rust-lang/miri/blob/master/README.md)
- [7] [Rust 2024: unsafe_op_in_unsafe_fn चेतावनी](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-op-in-unsafe-fn.html)
- [8] [Cargo Vet कमांड](https://mozilla.github.io/cargo-vet/commands.html)
- [9] [Rust Fuzz Book: cargo-fuzz ट्यूटोरियल](https://rust-fuzz.github.io/book/cargo-fuzz/tutorial.html)
- [10] [Rust प्रोग्रामिंग भाषा: Box और रिकर्सिव प्रकार](https://doc.rust-lang.org/book/ch15-01-box.html)
- [11] [Rust प्रोग्रामिंग भाषा: if let](https://doc.rust-lang.org/book/ch06-03-if-let.html)

- [12] [Rust 2024: असुरक्षित extern ब्लॉक](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-extern.html)
{{#include ../banners/hacktricks-training.md}}
