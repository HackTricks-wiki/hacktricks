# <span class="translation-source-anchor" id="mediatek-bl2_ext-secure-boot-bypass-el3-code-execution"></span>Обхід Secure Boot MediaTek bl2_ext (виконання коду на EL3)

{{#include ../../banners/hacktricks-training.md}}

На цій сторінці описано практичний спосіб зламу Secure Boot на кількох платформах MediaTek через використання прогалини у перевірці, коли конфігурацію завантажувача пристрою (seccfg) встановлено в стан «розблоковано». Недолік дає змогу запустити модифікований bl2_ext на ARM EL3, щоб вимкнути подальшу перевірку підписів, зруйнувати ланцюжок довіри та завантажувати довільні непідписані TEE/GZ/LK/ядро.<sup>[[1]](#references)</sup>

> Застереження: модифікація на ранньому етапі завантаження може безповоротно вивести пристрої з ладу, якщо зміщення вказано неправильно. Завжди зберігайте повні дампи та надійний спосіб відновлення.

## <span class="translation-source-anchor" id="affected-boot-flow-mediatek"></span>Вразливий процес завантаження (MediaTek)

- Звичайний шлях: BootROM → Preloader → bl2_ext (EL3, перевірений) → TEE → GenieZone (GZ) → LK/AEE → ядро Linux (EL1)
- Вразливий шлях: коли для seccfg встановлено значення «розблоковано», Preloader може пропустити перевірку bl2_ext. Preloader усе одно передає керування bl2_ext на EL3, тож спеціально підготовлений bl2_ext може завантажувати неперевірені компоненти.

Ключова межа довіри:
- bl2_ext виконується на EL3 і відповідає за перевірку TEE, GenieZone, LK/AEE та ядра. Якщо сам bl2_ext не автентифікований, решту ланцюжка легко обійти.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="root-cause"></span>Першопричина

На вразливих пристроях Preloader не вимагає автентифікації розділу bl2_ext, коли seccfg вказує на стан «розблоковано». Це дає змогу прошити контрольований зловмисником bl2_ext, який виконується на EL3.

У bl2_ext можна змінити функцію політики перевірки так, щоб вона безумовно повідомляла, що перевірка не потрібна (або завжди успішна), змушуючи ланцюжок завантаження приймати непідписані образи TEE/GZ/LK/ядра. Оскільки цей патч виконується на EL3, він діє, навіть якщо наступні компоненти реалізують власні перевірки.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-exploit-chain"></span>Практичний ланцюжок експлойта

1. Отримайте розділи завантажувача (Preloader, bl2_ext, LK/AEE тощо) з пакетів OTA/прошивки, зчитавши їх через EDL/DA або створивши апаратний дамп.
2. Знайдіть процедуру перевірки bl2_ext і змініть її так, щоб вона завжди пропускала або приймала перевірку.
3. Прошийте модифікований bl2_ext через fastboot, DA або подібні сервісні канали, доступні на розблокованих пристроях.
4. Перезавантажте пристрій; Preloader передасть керування модифікованому bl2_ext на EL3, який завантажить непідписані наступні образи (модифіковані TEE/GZ/LK/ядро) та вимкне перевірку підписів.<sup>[[1]](#references)</sup>

Якщо пристрій налаштовано як заблокований (seccfg locked), очікується, що Preloader перевірить bl2_ext. У такій конфігурації ця атака не спрацює, якщо інша вразливість не дає змоги завантажити непідписаний bl2_ext.

## <span class="translation-source-anchor" id="triage-expdb-boot-logs"></span>Аналіз (журнали завантаження expdb)

- Збережіть журнали boot/expdb щодо завантаження bl2_ext. Якщо `img_auth_required = 0`, а перевірка сертифіката триває приблизно 0 мс, імовірно, її пропущено.<sup>[[1]](#references)</sup>

Приклад фрагмента журналу:

```
[PART] img_auth_required = 0
[PART] Image with header, name: bl2_ext, addr: FFFFFFFFh, mode: FFFFFFFFh, size:654944, magic:58881688h
[PART] part: lk_a img: bl2_ext cert vfy(0 ms)
```

- На деяких пристроях перевірка bl2_ext пропускається, навіть коли пристрій заблоковано; у шляхах завантаження вторинного завантажувача lk2 спостерігалася така сама прогалина. Якщо після OTA Preloader записує `img_auth_required = 1` для bl2_ext у розблокованому стані, імовірно, примусову перевірку відновлено.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="verification-logic-locations"></span>Розташування логіки перевірки

- Відповідна перевірка зазвичай міститься в образі bl2_ext у функціях із назвами на кшталт `verify_img` або `sec_img_auth`.
- Виправлена версія змушує функцію повертати успішний результат або повністю обходити виклик перевірки.<sup>[[1]](#references)</sup>

Приклад підходу до виправлення (концептуально):
- Знайдіть функцію, яка викликає `sec_img_auth` для образів TEE, GZ, LK і ядра.
- Замініть її тіло заглушкою, яка негайно повертає успішний результат, або перезапишіть умовний перехід, що обробляє помилку перевірки.

Переконайтеся, що виправлення зберігає налаштування стека/кадру та повертає викликачам очікувані коди стану.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="fenrir-poc-workflow-nothingcmf"></span>Робочий процес PoC Fenrir (Nothing/CMF)

Fenrir — це набір інструментів для створення еталонних виправлень цієї проблеми (повністю підтримується Nothing Phone (2a); частково — CMF Phone 1).<sup>[[1]](#references)</sup> Загальний опис:
- Розмістіть образ завантажувача пристрою як `bin/<device>.bin`.
- Створіть виправлений образ, який вимикає політику перевірки bl2_ext.
- Прошийте отримане корисне навантаження (надається допоміжний інструмент fastboot).

```bash
./build.sh pacman                    # build from bin/pacman.bin
./build.sh pacman /path/to/boot.bin  # build from a custom bootloader path
./flash.sh                           # flash via fastboot
```

Якщо fastboot недоступний, скористайтеся іншим каналом прошивання.

## <span class="translation-source-anchor" id="el3-patching-notes"></span>Примітки щодо виправлення EL3

- bl2_ext виконується в ARM EL3. Збої тут можуть вивести пристрій з ладу, доки його не буде перепрошито через EDL/DA або тестові точки.
- Використовуйте засоби журналювання плати/UART, специфічні для конкретної моделі, щоб перевірити шлях виконання та діагностувати збої.
- Створіть резервні копії всіх розділів, які змінюватимете, і спочатку тестуйте на пристрої, який не шкода пошкодити.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="implications"></span>Наслідки

- Виконання коду EL3 після Preloader і повний крах ланцюжка довіри для решти процесу завантаження.
- Можливість завантажувати непідписані TEE/GZ/LK/ядро, обходячи вимоги безпечного/перевіреного завантаження та створюючи умови для постійної компрометації.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="device-notes"></span>Примітки щодо пристроїв

- Підтверджена підтримка: Nothing Phone (2a) (Pacman)
- Працює (підтримка неповна): CMF Phone 1 (Tetris)
- За наявними даними: Vivo X80 Pro, імовірно, не перевіряв bl2_ext навіть із заблокованим завантажувачем<sup>[[1]](#references)</sup>
- У стабільній версії NothingOS 4 (BP2A.250605.031.A3, листопад 2025 року) перевірку bl2_ext було знову ввімкнено; fenrir `pacman-v2.0` відновлює обхід, поєднуючи бета-версію Preloader із виправленим LK<sup>[[3]](#references)</sup>
- Огляд галузі висвітлює інших постачальників на базі lk2, які постачають той самий логічний дефект, тож очікуйте подальшого перетину в релізах MTK за 2024–2025 роки.<sup>[[2]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="mtk-da-readback-and-seccfg-manipulation-with-penumbra"></span>Зчитування даних MTK DA та маніпуляції з seccfg за допомогою Penumbra

Penumbra — це крейт/CLI/TUI на Rust, який автоматизує взаємодію з MTK preloader/bootrom через USB для операцій у режимі DA. За наявності фізичного доступу до вразливого пристрою (з дозволеними розширеннями DA) він може виявити USB-порт MTK, завантажити двійковий файл Download Agent (DA) і виконувати привілейовані команди, як-от перемикання блокування seccfg і зчитування розділів.<sup>[[5]](#references)</sup>

- **Налаштування середовища/драйверів**: У Linux встановіть `libudev`, додайте користувача до групи `dialout` і створіть правила udev або запустіть із `sudo`, якщо вузол пристрою недоступний. Підтримка Windows ненадійна; іноді все працює лише після заміни драйвера MTK на WinUSB за допомогою Zadig (згідно з рекомендаціями проєкту).
- **Робочий процес**: Прочитайте корисне навантаження DA (наприклад, `std::fs::read("../DA_penangf.bin")`), виконуйте опитування порту MTK за допомогою `find_mtk_port()` і створіть сеанс за допомогою `DeviceBuilder::with_mtk_port(...).with_da_data(...)`. Після завершення рукостискання та отримання інформації про пристрій функцією `init()` перевірте захист за допомогою бітових полів `dev_info.target_config()` (біт 0 встановлено → SBC увімкнено). Перейдіть у режим DA та спробуйте виконати `set_seccfg_lock_state(LockFlag::Unlock)` — це вдасться лише за умови, що пристрій приймає розширення. Розділи можна зберегти у файл для офлайн-аналізу або внесення змін за допомогою `read_partition("lk_a", &mut progress_cb, &mut writer)`.
- **Вплив на безпеку**: Успішне розблокування seccfg знову відкриває можливості прошивання непідписаних завантажувальних образів, що дає змогу здійснювати постійні компрометації, як-от описане вище виправлення bl2_ext на рівні EL3. Зчитування розділів надає артефакти прошивки для зворотного інжинірингу та створення модифікованих образів.

<details>
<summary>Сеанс Rust DA + розблокування seccfg + збереження розділу (Penumbra)</summary>

```rust
use tokio::fs::File;
use anyhow::Result;
use penumbra::{DeviceBuilder, LockFlag, find_mtk_port};
use tokio::io::{AsyncWriteExt, BufWriter};

#[tokio::main]
async fn main() -> Result<()> {
    let da = std::fs::read("../DA_penangf.bin")?;
    let mtk_port = loop {
        if let Some(port) = find_mtk_port().await {
            break port;
        }
    };

    let mut dev = DeviceBuilder::default()
        .with_mtk_port(mtk_port)
        .with_da_data(da)
        .build()?;

    dev.init().await?;
    let cfg = dev.dev_info.target_config().await;
    println!("SBC: {}", (cfg & 0x1) != 0);

    dev.set_seccfg_lock_state(LockFlag::Unlock).await?;

    let mut progress = |_read: usize, _total: usize| {};
    let mut writer = BufWriter::new(File::create("lk_a.bin")?);
    dev.read_partition("lk_a", &mut progress, &mut writer).await?;
    writer.flush().await?;
    Ok(())
}
```
</details>

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Fenrir – обхід безпечного завантаження MediaTek bl2_ext (PoC)](https://github.com/R0rt1z2/fenrir)
- [2] [Cyber Security News – опубліковано PoC-експлойт для вразливості, що дає змогу виконувати код на Nothing Phone](https://cybersecuritynews.com/nothing-phone-code-execution-vulnerability/)
- [3] [Реліз Fenrir pacman-v2.0 (пакет для обходу NothingOS 4)](https://github.com/R0rt1z2/fenrir/releases/tag/pacman-v2.0)
- [4] [The Cyber Express – PoC Fenrir обходить безпечне завантаження на Nothing Phone 2a/CMF1](https://thecyberexpress.com/fenrir-poc-for-nothing-phone-2a-cmf1/)
- [5] [Penumbra – інструментарій для прошивання/зчитування MTK DA та роботи з seccfg](https://github.com/shomykohai/penumbra)

{{#include ../../banners/hacktricks-training.md}}
