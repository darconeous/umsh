# Localizing the Android app

The app's text lives in `app/src/main/res/values/strings.xml`, plurals
included. English is the source language and, for now, the only one: the
build keeps only English resources (`localeFilters += "en"` in
`app/build.gradle.kts`), so a phone set to another language reads the whole
app in English, the libraries' sheet and dialog labels included, rather than
a mix. Debug builds also carry the `en-XA` and `ar-XB` pseudolocales for the
checks below. Per-app language is on (`generateLocaleConfig`).

There is no shared catalog with iOS. Android's English for a shared concept
is copied from the iOS catalog ("Delivery unconfirmed", "Repeater hint",
"Unnamed node"), so a translation memory carries one platform's work to the
other, and the user-facing terms table in `mobile-guidelines.md` is the
glossary for both. When translations come, `strings.xml` is what translators
get, and `localeFilters` gains their languages.

## Rules for new and changed code

These are the iOS rules (`apps/ios/LOCALIZATION.md`) for Android
resources. Lint enforces the first, the second's `joinToString` case and the
dialog rule in CI.

1. **Every visible string is a resource,** read with `stringResource` or
   `pluralStringResource`. Lint's `HardcodedText` and the app's
   `ComposeLiteralText` check fail the build on a literal in `Text`, a
   content description, a pane title, a notification, a notification channel,
   a reply label, a chooser title or a clip label.
2. **Never assemble sentences.** Whole sentences with positional placeholders
   (`%1$s`) wrapped in `<xliff:g>`. Lists use `ListJoin` (ICU's
   `ListFormatter`); a pair shown with a middle dot is one format string. A
   `joinToString` with a literal separator in `features/` or `designsystem/`
   fails lint (`JoinedWithSeparator`). A function that formats an
   identifier is annotated `@IdentifierFormat`; a key that is never shown
   carries `@Suppress("JoinedWithSeparator")` with its reason.
3. **Plurals live in `<plurals>`.** Never a ternary. A decimal picks its form
   from ICU's `PluralRules` for the number as drawn ("1.0 decibels").
4. **Numbers and units go through ICU.** `MeasureFormat` for lengths, times
   and speeds; `Lengths` picks metric or imperial, a person's `-u-ms-`
   regional keyword first, then the region's system. dBm and dB have no ICU
   unit, so they live in one place, `SignalPresentation`, as plurals around a
   locale-formatted number. Every number box takes a `FieldUnit`, which
   gives it its symbol and its spoken name ("Frequency in kilohertz").
5. **Lengths follow the reader, stored values do not change.** Altitude and
   cell sizes are shown in the locale's measurement system (iOS still shows
   them as the device gives them; its twin is a follow-up). The
   device keeps meters: an editable altitude shows and takes feet where the
   locale counts in feet, and only a value the person typed is converted and
   written back, so a conversion never rounds what the device holds.
6. **Dates use formatters:** `DateUtils` or ICU's
   `RelativeDateTimeFormatter`, and `DateTimeFormatter.ofLocalized*`. A word
   around a date is its own string.
7. **The Rust core never supplies display text.** It sends codes and enums;
   Kotlin names them (`PeerRole.label()`, `capabilities.named()`).
8. **Identifiers are never translated.** Addresses, hints, hex and `umsh:`
   links are not resources. They are wrapped in an LTR isolate
   (`IdentifierText`, `isolated()`) so Base58 stays left to right inside
   right-to-left text; names people chose take a first-strong isolate
   (`userIsolated()`). Hex goes through the one `hex()` helper, which writes
   ASCII digits whatever the locale.
9. **Comment anything a translator could misread,** with an XML comment on
   the string: "Route" is a noun, "Ping" a verb on a button and a noun as a
   title, "Flood" a routing mode.
10. **Layouts take long and right-to-left text.**
    - Start and end only, never left and right (lint's `Rtl*` checks are
      errors).
    - Icons that point along the reading direction are `autoMirrored`;
      anything that points at the world, like the bearing arrow, is not.
    - No fixed text widths. List rows are `ReflowingRow`s, which reflow at
      large text.
    - Names align to the layout's start whatever their script; message
      bodies follow their content.
11. **Sorting by name is native:** an ICU `Collator` at secondary strength
    (`AndroidCollation`). The time-zone list sorts with the locale's
    `java.text.Collator`, so its JVM tests run the same code.
12. **Spoken words are American English** whatever the phone's English
    (`wordsLocale`), since the strings are.
13. **Tests find elements by `testTag`,** never by their English text.
14. **Dialogs are `UmshAlertDialog`.** A raw `AlertDialog` outside
    `designsystem/` fails lint (`RawAlertDialog`); the shared one scrolls its
    body so the buttons stay on screen at large text.

## Checking a screen

Run a screen's Shots class under each pseudolocale (API 33 and up, so on
`umsh-api36`), with the Accessibility Test Framework on, on one emulator:

```sh
make android-shots CLASS=SettingsShots LOCALE=ar-XB A11Y=1
make android-shots CLASS=SettingsShots LOCALE=en-XA FONTSCALE=2.0 DENSITY=540 A11Y=1
```

In `ar-XB` everything except the bearing arrow mirrors, identifiers and
IP addresses stay left to right, and a negative number keeps ICU's sign
placement. In `en-XA` at 200% with Display size Largest (`DENSITY=540` on the
Pixel 7 image), nothing truncates and every English word is bracketed; an
unbracketed one is text that did not come from a resource. `WINDOW=tablet`
(or `medium`, `fold`, `landscape`) repeats a pass at another size. Each shot
lands in `build/android-shots` with its ATF results beside it as
`-a11y.json`; a result is a defect, or it is suppressed in
`A11yValidator` with its reason (ADR 0011).
