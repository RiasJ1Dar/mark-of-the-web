# mark-of-the-web

[English](README.en.md)

Читання й запис **Mark-of-the-Web** у Windows — альтернативного потоку
`Zone.Identifier` (`ZoneId`, `ReferrerUrl`, `HostUrl`), за яким SmartScreen,
захищений перегляд Office і попередження «файл отримано з іншого комп'ютера»
знають, що файл завантажено з мережі.

- `mark_internet(path, host_url, referrer_url)` — позначити файл, як це
  робить браузер (`ZoneId=3`);
- `read` / `write` / `remove` («Розблокувати») з типізованим
  `ZoneIdentifier`;
- `ZoneIdentifier::parse` / `to_ini` — формат потоку: поблажливий на вході
  (CRLF чи LF, будь-який регістр, BOM, UTF-16LE), на виході — як у браузера,
  невідомі ключі зберігаються при читанні й записі;
- без залежностей, без `unsafe`, без WinAPI: потік пишеться як файл
  `<шлях>:Zone.Identifier`.

## Навіщо

Програма для завантажень, яка не ставить мітку, — це обхід SmartScreen: те,
що вона завантажила, запускається без попередження, і рано чи пізно
антивіруси позначають уже саму програму. Поставити мітку — кілька рядків, а
от деталі — ні: відсутній файл не має виглядати «непозначеним», `HostUrl` із
переносом рядка не має змоги дописати `ZoneId=0`, а диск FAT32 має дати
помилку, яку викликач запише в журнал, а не мовчазне «нічого не сталося».

### Платформи

Код формату працює на будь-якій ОС (CI ганяє тести на Linux і Windows). Функції
для файлів є на всіх цілях, тож кросплатформний код збирається без `cfg`, але
поза Windows вони повертають `Error::Unsupported` (перевірка —
`Error::is_unsupported()`). На Windows файлова система мусить підтримувати
альтернативні потоки (NTFS, ReFS); FAT32/exFAT і чимало мережевих дисків
дають `Error::Io`.

### Чим відрізняється від альтернатив

Є інші шляхи: крейт [`windows`](https://crates.io/crates/windows) дає
COM-інтерфейс `IZoneIdentifier` (зберігається через `IPersistFile`), а записати
потік вручну — десяток рядків. Цей крейт — невелика середина без залежностей:
без ініціалізації COM, з розбором, який можна тестувати на будь-якій ОС, і з
обробленими та протестованими крайніми випадками, описаними вище.

## Встановлення

```toml
[dependencies]
mark-of-the-web = "0.1"
```

## Приклад

```rust
use mark_of_the_web::{Zone, ZoneIdentifier, mark_internet, read};

let file = std::env::temp_dir().join("motw-readme-example.zip");
std::fs::write(&file, b"payload")?;

match mark_internet(&file, Some("https://cdn.example.com/file.zip"), Some("https://example.com/")) {
    Ok(()) => {
        let mark = read(&file)?.expect("щойно записано");
        assert_eq!(mark.zone, Zone::Internet);
    }
    Err(e) if e.is_unsupported() => { /* не Windows: позначати нічого */ }
    // Завантаження не валимо, але й не мовчимо.
    Err(e) => eprintln!("попередження: {e}"),
}

// Сам формат працює всюди.
let parsed: ZoneIdentifier = "[ZoneTransfer]\r\nZoneId=3\r\n".parse()?;
assert!(parsed.zone.is_untrusted());

std::fs::remove_file(&file)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

MSRV: Rust 1.88.

## Ліцензія

На ваш вибір: [Apache License, Version 2.0](LICENSE-APACHE) або
[MIT](LICENSE-MIT).

Якщо ви явно не вказали іншого, будь-який внесок, свідомо надісланий для
включення в цей крейт, у значенні ліцензії Apache-2.0, ліцензується подвійно,
як зазначено вище, без додаткових умов.

---

Винесено з [Downloader](https://github.com/RiasJ1Dar/downloader)
(Extracted from https://github.com/RiasJ1Dar/downloader).
