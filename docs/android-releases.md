# Android releases

How the Android app is signed, built and published. Google Play is the main
channel; GitHub Releases carry the same app as an APK for people who install
it directly. F-Droid is not set up yet.

## Keys

The app has two signing keys, both RSA, both in hardware (YubiKey PIV slots)
rather than in files.

| Key | Signs | Who holds it | If it is lost |
|---|---|---|---|
| App signing key | Every APK a phone installs | Google (uploaded once) and the maintainer, offline | Updates stop for good: no build signed with another key installs over the app |
| Upload key | Each app bundle sent to Play | The maintainer | Play support can register a new one; installed apps are unaffected |

Play checks the upload key's signature on each upload, strips it, and signs
the APKs it delivers with the app signing key. A phone only ever sees the app
signing key.

**Android identifies the app by its signing certificate, not only the key.**
Updates install only when the whole certificate matches, so the certificate is
kept alongside the key's backup. Recreating a key without that exact
certificate (a new serial number, new dates) counts as a different signer. The
certificate is public: it can also be read back from any published APK with
`keytool -printcert -jarfile`.

The certificate's subject is public as well, and is built into every APK.

## One-time setup

### Creating the keys

Play requires RSA of 2048 bits or more for both keys; the app signing key is
4096. A certificate is self-signed over the key and valid well past Play's
minimum (it must outlast 2033-10-22):

```bash
openssl req -new -x509 -key key.pem -sha256 -days 36500 -subj "/CN=UMSH/O=..." -out cert.pem
```

Each key and its certificate go into a PIV slot. Slot `9c` asks for the PIN on
every signature and an APK carries several, so use `9a` or a retired slot
(`82`–`95`), with the PIN asked once per session:

```bash
ykman piv keys import --pin-policy once --touch-policy never <slot> key.pem
```

```bash
ykman piv certificates import <slot> cert.pem
```

The signing targets need ykcs11 (`brew install yubico-piv-tool`).
`make android-upload-keys` lists the keys ykcs11 sees.

### Play App Signing

This must be done before any app bundle is uploaded. If a bundle goes first,
Play generates its own app signing key, and the choice is gone.

1. Create the app in the Play Console.
2. Open Test and release → Setup → App signing, choose to use a different app
   signing key, then **Export and upload a key from Java keystore**.
3. PEPK reads a keystore file, so make a temporary PKCS#12 from the app
   signing key and its **existing** certificate:

   ```bash
   openssl pkcs12 -export -inkey key.pem -in cert.pem -name app-signing -out app-signing.p12
   ```

4. Run the PEPK command the page shows, copied from the page, since its flags
   change. Upload the encrypted file it writes.
5. Register the upload certificate if the page offers to; otherwise the first
   upload registers it. `ykman piv certificates export <slot> upload-cert.pem`
   exports it.
6. Delete the private key file and the `.p12`.
7. Compare the app signing certificate's SHA-256 on the page with
   `openssl x509 -in cert.pem -noout -fingerprint -sha256`.

## Cutting a release

1. **Set the version name**, `versionName` in
   `apps/android/app/build.gradle.kts`, when it should change. The
   `versionCode` is the commit count of HEAD, the same number `ios-archive`
   gives the iOS build. Play refuses a `versionCode` it has seen, so a release
   cut from a side branch shorter than an earlier one needs
   `ANDROID_BUILD_NUMBER=<n>` on the `make` line in step 2.
2. **Build and sign the bundle** with the upload key:

   ```bash
   make android-sign-bundle UPLOAD_KEY_SLOT=<slot>
   ```

   This builds the release bundle, signs it into `app-release-signed.aab`
   (jarsigner asks for the PIN), verifies it, and prints the signer's SHA-256,
   which must be the upload certificate's. `UPLOAD_KEY_SLOT` takes `9a`, `9c`,
   `9d`, `9e` or `82`–`95`. `make android-bundle` builds the unsigned bundle
   alone.
3. **Upload** in the Play Console: Test and release → Testing → the track →
   Create new release. Add the bundle and
   `apps/android/app/build/outputs/mapping/release/mapping.txt`; R8 renames
   classes, and without the mapping file Play's crash reports are unreadable.
   Play's warning about missing native debug symbols does not block a release.
4. **Roll out.** Internal testing (up to 100 testers, no review) is available
   at once. Closed and open testing go through review; a personal developer
   account needs 12 testers in a closed test for 14 days before production.
   Closed testers join through the track's opt-in link. The public beta is
   the open testing track, which installs from the app's store listing; that
   listing is `android_beta_url` in `site/config.toml`, which every page of
   the site reads. README.md keeps its own copy.

## GitHub Releases

An app bundle cannot be installed, and it carries the upload key's signature,
not the app's. The APK on GitHub is Play's **signed universal APK**: in the
Play Console, App bundle explorer → the version → Downloads. Play builds it
from the uploaded bundle and signs it with the app signing key, so a phone can
move between the GitHub and Play builds in either direction, as long as the
version code goes up.

Attach the APK to the release with its SHA-256 in the notes. People install it
after allowing "install unknown apps" for their browser or file manager.

An APK signed by any other key (a debug build, an F-Droid build) installs only
after the Play or GitHub build is removed, and removing the app erases its
identity.
