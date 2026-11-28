# LocalPass

A password manager with **no cloud**. Your vault lives only on your devices and
syncs directly between them whenever they share a network: home Wi-Fi, office
LAN, or a phone hotspot.

Typical flow: create the vault on your phone, pair your home laptop, later pair
your work laptop at the office. When the work laptop comes home it syncs with
the home laptop directly, even if the phone is off. Changes hop between
devices, so they all converge.

## Layout

| Path | What it is |
|---|---|
| `crates/lp-core` | Crypto, signed op format, CRDT materializer, device roster, password generator, TOTP |
| `crates/lp-store` | SQLite storage: op-log, metadata, peer address book |
| `crates/lp-sync` | Noise transport, sync protocol, SPAKE2 pairing, mDNS discovery, background service |
| `crates/lp-engine` | The API every front end uses for vaults, items, pairing, recovery, import/export and sync |
| `crates/lp-import` | Bitwarden JSON/CSV, KeePass `.kdbx`, browser CSV import; Bitwarden-format export |
| `crates/lp-broker` | The local pipe between the app and the browser extension or the Windows passkey provider: pairing, requests, the native-messaging helper |
| `crates/lp-winauth` | Windows passkey provider: the COM server Windows starts, which relays requests to the app through the broker |
| `crates/lp-cli` | `lp`: headless sync peer and test harness |
| `app/` | Desktop app: Tauri 2 + React + TypeScript + Tailwind (also builds the Android app) |
| `extension/` | Chrome and Edge extension (TypeScript, built with Bun): autofill, saving logins, passkeys |

## Running

Prerequisites: Rust (stable), [bun](https://bun.sh), and WebView2 (preinstalled on Windows 11).

```sh
cd app
bun install
bun run tauri dev           # desktop app with hot reload
```

To run a second instance on the same PC (for example, to try pairing), build
once and start it with its own profile:

```sh
cargo build -p localpass --features custom-protocol
set LOCALPASS_PROFILE=second && target\debug\localpass.exe
```

Release installer (NSIS, per-user): `cd app && bun run tauri build`.

### Android

You need Android Studio (its SDK and bundled JDK), the NDK (r27), and the Rust
Android targets (listed in `rust-toolchain.toml`). On Windows, also turn on
**Developer Mode** (Settings → System → For developers): the Tauri CLI links the
compiled library into the Gradle project with a symlink, which Windows only
allows with it.

```sh
set JAVA_HOME=C:\Program Files\Android\Android Studio\jbr
set ANDROID_HOME=%LOCALAPPDATA%\Android\Sdk
set NDK_HOME=%ANDROID_HOME%\ndk\27.3.13750724
cd app
bun run tauri android dev                                   # run on a phone connected by USB
bun run tauri android build --debug --target aarch64 --apk  # installable debug APK
```

Test on a real phone with USB debugging on. The Android emulator sits behind
its own NAT and can't see your laptop's network, so pairing and sync can't be
tried there.

To install the signed release APK on a phone and turn on autofill and passkeys, follow
[docs/android-setup.md](docs/android-setup.md).

### Release builds

```powershell
cd app
bun run tauri build                                   # Windows: target\release\bundle\nsis\LocalPass_<version>_x64-setup.exe
bun run tauri android build --target aarch64 --apk    # phone: app-universal-release.apk (add x86_64 to also run on the emulator)
adb install -r src-tauri\gen\android\app\build\outputs\apk\universal\release\app-universal-release.apk
```

Both take 10 to 20 minutes the first time (full optimisation). The Android release APK has to be
signed before a phone will install it. Gradle signs it when
`app/src-tauri/gen/android/keystore.properties` exists (git-ignored; keys `password`, `keyAlias`,
`storeFile`). Create the key once with `keytool -genkeypair -keystore <file>.jks -alias localpass
-keyalg RSA -keysize 4096 -validity 10000`, and keep it: an update only installs over an app
signed with the same key. Release builds don't shrink code with R8, which crashed at startup on
Android 17 and isn't worth the risk for this reflection-heavy stack.

### Installing and updating

LocalPass has no updater and never connects to the internet to look for one (by design). Releases are
published on the [GitHub release page](https://github.com/testapp00001/localpass/releases); Settings has a
**Releases** link that opens it in your browser. Looking for a new version is up to you. A release is
six files: the Windows installer (`LocalPass_<version>_x64-setup.exe`), the Fedora RPM
(`localpass-<version>-1.x86_64.rpm`), the Android APK
(`localpass-<version>-universal-release.apk`, for 64-bit ARM phones and x86_64 emulators), the Chrome and
Edge extension (`localpass-extension-<version>.zip`), the signed Firefox extension
(`localpass-firefox-<version>.xpi`) and `SHA256SUMS.txt`. The app and the extension share one
version number; update both together. Download the files (or copy them to each device by USB stick or shared
folder) and check them first:

```powershell
(Get-FileHash .\LocalPass_<version>_x64-setup.exe -Algorithm SHA256).Hash.ToLower()    # must equal the line in SHA256SUMS.txt
```

**Windows.** The installer is not signed with a code-signing certificate. If it came through a browser
download, Windows SmartScreen says "Windows protected your PC": choose **More info → Run anyway**. Files
copied by USB stick or from a shared folder usually show no warning. To update, quit LocalPass (tray icon → Quit) and run the new installer. It notices the installed version and
asks how to install; **choose "Do not uninstall"** (the second option, not the preselected "Uninstall before
installing"). The files are then replaced in place and everything stays: your vault and settings (they live in your
user profile, not in the install folder), the browser registration, the Windows passkeys registration and
start at login. With the preselected choice the installer first runs the old uninstaller, which removes the
browser registration (Settings → Browser extension → Set up again), the Windows passkeys registration (Settings →
Windows passkeys → Set up, turn the Windows switch on, Pair) and the start-at-login entry; the vault is not
touched. After the update, reload the extension: open `chrome://extensions` (or `edge://extensions`) and click
**Reload** on LocalPass; the extension you loaded from Settings → Browser extension → Open is the folder inside the
install folder, which the installer has just replaced. Keep the install folder the same, because the Windows passkey
provider and the browser registration point into it; if Windows passkeys stop working after an update, choose
**Set up again** in Settings → Windows passkeys.

**Fedora Linux.** Install the RPM with `sudo dnf install ./localpass-<version>-1.x86_64.rpm`. The same command
with a newer RPM updates it in place, and everything per user stays: the vault and settings
(`~/.local/share/app.localpass`), the browser registrations (`~/.mozilla/native-messaging-hosts` and
`~/.config/<browser>/NativeMessagingHosts`) and the start-at-login entry (`~/.config/autostart`). The RPM is not signed; check its SHA-256 line first. GNOME shows
the tray icon only with the extension *AppIndicator and KStatusNotifierItem Support*.
`sudo dnf remove localpass` removes only the program files and those per-user files stay, so before removing
it turn off Settings → Browser extension and start at login, and delete the data folder yourself if you want
the vault gone from that computer. Look at the folder before deleting it: it is the only copy on that device.
To update the Firefox extension, install the new `.xpi` the same way as the first one (see "Firefox on Fedora Linux");
after an RPM update it is also at `/usr/lib/localpass/firefox/localpass-firefox.xpi` when the release has a signed add-on.
To update the extension in Chrome or a Chromium browser, click **Reload** on LocalPass in `chrome://extensions`
after the RPM update: it was loaded from `/usr/lib/localpass/extension`, which the update has just replaced.

**Android.** Copy the APK to the phone and open it; Android asks once to allow installing from that app.
To update, install the new APK over the old one. This works because every release is signed with the same
key and has a higher version code (the version code comes from the version number: 0.2.0 is 2000), and your
vault stays. If Android refuses with a signature conflict, the APK was signed with a different key: do not
uninstall the app to get past it, because that deletes the vault on that phone (it comes back by pairing and
syncing with another device only if another device still has it).

**Optional, Android:** [Obtainium](https://github.com/ImranR98/Obtainium) can watch the GitHub release page
above, tell you about new APKs and install them. It is a separate app that does the looking; LocalPass itself
stays offline.

**Checking where a file came from.** Every release file has a build attestation made by the release workflow:
`gh attestation verify <file> --repo testapp00001/localpass`.

### Upgrading an existing vault to 0.4.0

Update the app on every device, reload or install the matching browser extension, and update the Windows
passkey provider with the desktop installer. The new sync and pairing protocols require 0.4.0 on both
devices. The extension and Windows provider also require the matching app. Earlier releases cannot open
or sync the replacement vault.

1. Before upgrading, sync your trusted devices and make an encrypted backup from the most complete
   trusted copy. Work through recovery with a test vault before replacing your personal vault.
2. On the device with that copy, unlock with your master password and open **Settings → Vault recovery →
   Upgrade**. The old-format vault is read-only and sync stays paused until you upgrade. Review the
   preview and confirm. LocalPass creates a new vault with fresh keys and keeps the old copy as a
   private archive on that device.
3. On the device with the replacement vault, open **Devices → Add device**. On each other trusted
   device, open **Settings → Vault recovery → Join a replacement vault** and enter the new pairing code.
   Review the changes that device has which the replacement lacks, including any conflicts, and choose
   which ones to bring over. Use the **Vault recovery** status to track devices that still need to rejoin.
4. Verify your data and each trusted device before deleting any recovery archive. Turn on quick unlock
   again if you used it before. Previously paired browser and Windows provider credentials can carry
   over. Reopen their pending requests after vault replacement.

To remove a lost or compromised device after upgrading, use **Settings → Vault recovery → Replace this
vault** from the best trusted copy, then rejoin only the devices you still trust. The replacement keys
protect future vault data. Change any passwords and revoke any passkeys the missing device may already
have copied at the websites where you used them.

### Making a release (maintainers)

Releases are built by GitHub Actions, not on a laptop. Commit messages follow
[Conventional Commits](https://www.conventionalcommits.org) (`feat:`, `fix:`, `security:`, `docs:` ...), which is
what the changelog is generated from.

```powershell
bun scripts/release.ts 0.3.0     # bumps every version file, regenerates CHANGELOG.md, commits "chore(release): v0.3.0", tags v0.3.0
git push origin main v0.3.0      # the tag starts .github/workflows/release.yml
```

The workflow checks the tag against the version files, builds the installer and the extension zip on Windows and
the Fedora RPM and the signed APK on Linux, has Mozilla sign the Firefox add-on (repository secrets
`AMO_JWT_ISSUER` and `AMO_JWT_SECRET`; without them the release has no `.xpi`; the RPM job waits for this
step and puts a signed `.xpi` into the RPM as well), adds `SHA256SUMS.txt` and build attestations, and creates a **draft** release with the
changelog section as its notes. Open the draft on GitHub, check the files, then press **Publish**. The Android
signing key is stored as the secrets `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD` and
`ANDROID_KEY_ALIAS` of the repository environment `release`; the build fails if the APK is signed with any key
other than the one pinned in the workflow (`ANDROID_CERT_SHA256`). `.github/workflows/ci.yml` runs formatting,
clippy and all tests on every push and pull request.

### CLI

```sh
cargo run -p lp-cli -- --help
lp --data-dir A init --name Phone                  # create a vault
lp --data-dir A invite                             # shows a pairing code
lp --data-dir B join 1234-5678 --name Laptop       # on another device/directory
lp --data-dir B serve                              # background sync until Ctrl+C
lp doctor                                          # what does this network allow?
```

### Tests

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cd app && bun run build
```

`crates/lp-engine/tests/scenario.rs` runs the phone → home → work story end to
end over real TCP. It also covers recovery, wrong pairing codes, sync while
locked, conflicts, and import/backup.

## Browser extension (Windows: Chrome and Edge; Fedora: Firefox, Chrome, Chromium, Brave, Edge, Vivaldi)

The extension fills logins from your vault and offers to save new ones. It talks to the LocalPass
app on the same computer through the browser's native-messaging mechanism; nothing goes over a network.

1. Build it once: `cd extension && bun install && bun run build`.
2. In LocalPass open Settings → Browser extension and choose **Set up**. This registers LocalPass as
   the extension's helper for Chrome and Edge (per user, no administrator rights).
3. In the browser open `chrome://extensions` (or `edge://extensions`), turn on Developer mode, choose
   **Load unpacked**, and pick the `extension/dist` folder (the Settings page has an Open button).
4. Unlock LocalPass and choose **Pair a browser** in Settings → Browser extension. Click the LocalPass
   icon in the browser toolbar and choose **Pair**. Approve the request in the app after checking that
   the browser and app show the same code.

**Chrome and the Chromium browsers on Fedora Linux** (Google Chrome, Chromium, Brave, Microsoft Edge, Vivaldi,
installed from an RPM or the vendor's repository) work the same way with the Fedora app. Start each browser once,
then choose **Set up** in Settings → Browser extension: it writes `app.localpass.host.json` into the
`NativeMessagingHosts` folder of each of these browsers that has a settings folder in `~/.config`, and Firefox's
file as described below; a browser installed later needs **Set up** again. Load the extension with **Load
unpacked** as in step 3, from the folder the Settings page shows (with the RPM it is `/usr/lib/localpass/extension`).
Where Windows asks for Windows Hello, these browsers get the **Confirm it is you** dialog in the app, as in Firefox.
Browsers installed as a Flatpak or Snap cannot reach LocalPass: their sandbox does not let them start it.

You choose, save and confirm in the **LocalPass toolbar panel**, in every browser: the small LocalPass badge in a
login field opens it to choose a login to fill (and, for a form that asks for a new password, to generate one), and
an offer to save a login or a passkey request opens it by itself. The badge is the only thing LocalPass puts into a
web page, and clicking it only opens the panel, so a page cannot turn a click on something it hides, covers or
restyles into a fill, a save or a signature. Esc, clicking outside, changing tabs or navigating closes the login
picker without filling. Clicking outside a save offer or a passkey request closes the panel and puts a badge on
that tab's LocalPass toolbar icon. Click the icon to see the pending request. Save offers can wait for up to
10 minutes, including while a newer request uses the panel. A passkey request can wait for up to two minutes
and ends if its page leaves or withdraws it. Use Esc, **Not now** or **Cancel** to dismiss a request. If Unlock moves the focus
to the app, the panel opens again by itself when you are back in that tab. The panel shows the site the browser
reported, never the password. When a page caused the panel to open (the badge, a save offer, a passkey request), its
rows and buttons do nothing for a moment after it appears or regains focus, so a key you were already pressing cannot
choose for you; when you open it yourself (the toolbar icon or the shortcut), they act at once, except the first
time you see a save offer or passkey request that a page left waiting behind the toolbar icon: the page chose that
moment, so that first showing waits too. In the panel, Up and Down move between the rows, Enter (or Space) picks the one with the focus, and Esc closes it. **Alt+Shift+L** opens
the LocalPass toolbar panel or popup (change it at `chrome://extensions/shortcuts` or, in Firefox, Add-ons, Manage
Extension Shortcuts). When you open the popup yourself, the Fill button of the first login for the page has the focus, so
Alt+Shift+L and then Enter fills it; a login saved for another site asks once more in the popup ("Fill anyway") before
the app's own check. A popup that LocalPass opened by itself waits the same moment before its buttons act, and focuses
nothing. Chrome and Edge need version 127 or newer.

Passwords are only sent to the page when you pick a login in the panel or popup, never when a page
loads, and only to the site the login was saved for. Logins for other sites, pages on plain http
(except localhost) and login forms inside other sites' frames are not filled. The popup can also turn off
the browser's own password saving. Disconnect a browser in Settings at any time: it loses access at once,
even if a page was already open.

Two things always ask you first. Searching the whole vault from the popup, or filling a login saved for
a different website than the page, needs Windows Hello every time (the extension cannot do it
silently, even with the vault unlocked). In the popup, **Show all my logins** is one prompt (then you
filter the list in the popup; reopening the popup within two minutes keeps it), and filling a login
from that list asks again. If you say no, nothing is shown or filled. And when a page asks to save a password that would replace one
you already have (also one saved for another address of the same site, such as `example.com` and
`login.example.com`), or to create a passkey for an account that already has one, LocalPass shows a
**Replace?** question in its window. A new login is written after you choose **Save**, and a new passkey
is written after you approve its creation.

When you submit a sign-in, the extension offers **Save this login?**. A recent fill that you submit
unchanged on the same site can be skipped. After you choose **Save**, the app reports whether it saved
a new login, updated one, or already had the submitted password. The extension waits for your choice
before checking the vault and holds up to three save offers per tab and twelve across the browser.

### Passkeys in the browser

On sites that support passkeys the extension offers to create one in your vault and to sign in with
it. A passkey is a vault item like any other, so it syncs to your other devices, and its private key
never leaves the LocalPass app: the extension only receives the signed response. Passkeys use the
ES256 algorithm. Security keys, other algorithms and sites a passkey can't be used on are left to
the browser's own dialog. LocalPass asks in its toolbar panel; on a site that offers passkey sign-in from its
username field, the panel that the field's badge opens lists your passkeys for that site above the logins (Chrome
and Edge; Firefox leaves those requests to its own flow). By default Windows Hello confirms each passkey use
(Settings → Browser extension). The popup has a **Use LocalPass for passkeys** switch.

For Firefox on Fedora see the next subsection; for other apps and browsers on Windows see the section after it.

### Firefox on Fedora Linux

The same extension, built for Firefox, works with the Fedora app. (For Chrome and the Chromium browsers on
Fedora see the browser extension section above.)

1. Install the signed `localpass-firefox-<version>.xpi` from the release page: in Firefox open `about:addons`,
   choose the gear → **Install Add-on From File**, pick the file. (Mozilla signed it as a private add-on; it is
   not on addons.mozilla.org and Firefox does not update it, so install each new `.xpi` the same way.) The RPM
   of a release with a signed add-on also carries it as `/usr/lib/localpass/firefox/localpass-firefox.xpi`;
   Settings → Browser extension then shows that file, and its **Open** button shows it in the file manager.
2. In LocalPass open Settings → Browser extension and choose **Set up**. This writes
   `~/.mozilla/native-messaging-hosts/app.localpass.host.json`, which lets Firefox start LocalPass as the
   extension's helper. Firefox reads this folder also when it keeps its profiles in `~/.config/mozilla`.
   **Remove** deletes it again (and the files of the Chromium browsers).
3. Unlock LocalPass and choose **Pair a browser** in Settings → Browser extension. Click the LocalPass
   icon in the browser toolbar and choose **Pair**, then compare the codes before approving in the app.

Firefox 149 and newer use the same **LocalPass toolbar panel** for every decision as the other browsers (see the
browser extension section above); older Firefox versions use separate LocalPass windows for these decisions. What
Firefox does not get: passkey sign-in from the username field (Firefox's own flow handles those requests). Where
Windows asks for Windows Hello, LocalPass on Linux asks for your master password in a
**Confirm it is you** dialog in the app (searching the whole vault, filling a login saved for another site).
Saving and replacing logins and passkeys follow the same approval steps as on Windows.

When a browser needs the app (Unlock from the panel, **Confirm it is you**, **Replace?**, a pairing request), the
LocalPass window comes to the front (the unlock screen with the cursor in the master password field, and naming the
browser that is waiting). If the window was in the tray, it goes back there when you are done and the browser gets
the focus back. If the window was already open behind the browser, it stays open, so click back into the browser.
Either way, after an Unlock the panel opens again by itself. This is how it was measured on GNOME (Wayland) with Firefox and Chrome.

## Windows passkeys (any app or browser, Windows 11)

LocalPass can also appear in Windows' own passkey sheet, so any app or browser that uses Windows'
passkey support (not only Chrome and Edge with the extension) can save passkeys in LocalPass and sign
in with them. The private key still never leaves the LocalPass app: a small provider program that
Windows starts only relays the request, and Windows Hello confirms each use in LocalPass.

**Needs:** Windows 11 with build 26100.6725 or later (24H2 with the September 2025 update), **Developer
Mode** on (Settings → System → For developers; LocalPass is not signed with a certificate Windows trusts, so
Windows only installs the provider in that mode, and the settings page tells you when it is off) and
Windows Hello.

Do the set-up at the PC itself. Over Remote Desktop, Windows answered "not supported" (0x80090029) when LocalPass
tried to add itself; the same steps worked once done at the keyboard.

**Set up:** in LocalPass open Settings → **Windows passkeys** and follow the one button at a time:

1. **Set up** adds LocalPass to Windows' list of passkey providers (switched off).
2. **Turn on in Windows settings** opens Settings → Accounts → Passkeys → Advanced options. Switch
   LocalPass on and confirm with Windows Hello. Only you can do this step; an app cannot.
3. **Pair** connects Windows to the app once: confirm the 6-digit code in the LocalPass dialog.

If you also use the browser extension, turn off its **Use LocalPass for passkeys** switch (extension
popup), or the browser asks twice. The app starts (minimized) when Windows needs it and it is closed;
a locked vault is unlocked on the way. Passkeys that arrive from your phone or are deleted reach
Windows' list a few seconds after the change, while LocalPass is unlocked. **Remove** in the same
place takes LocalPass out of Windows' list again; uninstalling LocalPass does it too.

**Limits:** ES256 passkeys only. When several LocalPass passkeys exist for one website, Windows sign-in
may fail (there is no account picker yet); use the browser extension there. The provider belongs to
the folder LocalPass is installed in: if you move LocalPass or run another copy (a development build),
choose **Set up again** there, which turns the Windows switch off until you turn it on again.
What other programs running as you can read or change here is listed under Security notes and limits.

## Passkeys and autofill on Android

On Android 14 and later LocalPass can be the phone's passkey provider, and on any Android version
it can be the autofill service for passwords. Both work only in web browsers, for the website in
front, and only in browsers on Google's trusted-browser list (bundled with the app; nothing is
downloaded). Chrome is the one tested; the other listed browsers should work the same way.

Passkeys and autofill follow one rule: the browser says which website a page belongs to, and
LocalPass believes it only when the app in front is a browser whose package name and signing
certificate (SHA-256) are on that list. Any other app, even one that shows a web view claiming to
be a bank, gets no logins, no unlock prompt and no save offer; the screen that opens after you pick
a login checks this again from the screen the system hands it, not from what the request says.
What is left: the trusted browser reports the page's domain and LocalPass cannot check that
itself, so it trusts that browser to be right; a browser that is not on the list gets nothing;
native (non-browser) apps are not supported. LocalPass never fills on its own: it hands over a
password only after you pick that login.

1. Turn them on from LocalPass → Settings → **Autofill and passkeys**: its buttons open Android's
   own pages (**Preferred service**, **Passwords & passkeys**), where you choose LocalPass. Android
   does not let an app see whether it is a passkey provider, so that row shows no status. The
   section also shows whether the Android 17 local-network permission is allowed. Step by step:
   [docs/android-setup.md](docs/android-setup.md).
2. For passwords in Chrome, also open Chrome → Settings → **Autofill services** and choose
   **Autofill using another service**.
3. A passkey is created or used after a fingerprint or screen-lock check. If the vault is locked,
   LocalPass first asks for the fingerprint (or the master password) in the passkey list, and that
   one check covers the passkey you pick from that list, once; an unlock done for autofill or for
   saving a password never counts for a passkey. **Passkeys need a screen lock** (PIN, pattern,
   password or fingerprint): on a phone without one LocalPass shows "Set a screen lock to use
   passkeys" and refuses, instead of making a passkey that claims the owner was checked; Settings
   shows the same warning. Passwords and autofill do not need it. If a site asks to make a passkey
   for an account that already has one in LocalPass, LocalPass asks "Replace your passkey?" before
   replacing it. The prompts name the website (the browser's, checked by LocalPass) first; the names
   a site gives itself are shortened. Passwords are only handed to the page after you pick that login.

4. After you sign in to a website with a login LocalPass does not have, or with a changed password,
   Android asks "Save to LocalPass?". Tap **Save** and the login is stored in the vault (a new item
   named after the site, or the password of the existing login for that username updated; the
   same password again changes nothing). Backing out of the prompt saves nothing. If the vault is
   locked, LocalPass opens its unlock screen (fingerprint, else master password) first and saves
   after that; if you back out of it, nothing is saved. On Android 8 to 8.1, which cannot open a
   screen from the prompt, a locked vault only shows a message and nothing is saved. Only forms
   with a username and a password field are offered, never a search box or a lone password field.

Passkeys and saved logins created on the phone sync to your other devices like any item. The
website for a saved login comes from the browser in front exactly as for filling, so only a
trusted browser can name it (see above). The password is only held in memory, and only while the vault is
locked and the unlock screen is open (at most two minutes); it is never written to a file, log or
notification.

## How it works

- **Op-log CRDT.** Each device appends signed ops to its own log. Sync swaps
  version vectors and sends the missing ops. Fields merge last-writer-wins by
  a logical counter in the current vault format. Older values are kept as history, and concurrent edits
  are flagged so you can pick a version. Nothing is silently lost.
- **Keys.**
  - The vault key encrypts item data (XChaCha20-Poly1305). On each device it is
    wrapped by an Argon2id key derived from that device's master password.
  - Sync only moves ciphertext and checks Ed25519 signatures, so it runs while
    the vault is locked.
  - The network key and the device's Noise key are protected by a device secret
    (DPAPI on Windows).
- **Trust.** Every device carries a short signed proof that an existing member
  added it. A device that has never met another member can still prove it
  belongs to the vault.
- **Transport.** `Noise_XXpsk0` over TCP (default port 47821). Devices check possession
  of the vault's network key and an authenticated membership proof before exchanging sync
  state or items. Outbound sync uses private and link-local addresses.
- **Discovery.** mDNS with random names and hourly-rotating tags, so devices
  can't be tracked across networks. Remembered addresses and manual addresses
  are fallbacks.
- **Pairing.** An 8-digit code (or QR) drives SPAKE2: an attacker gets one
  online guess per attempt, and the inviter stops after 3 wrong tries. The new
  device must also be approved on the inviting device.

## Security notes and limits

- A working vault copy or an encrypted backup can preserve your data. Recovery
  from a vault copy requires its master password and recovery from a backup requires its
  backup password. Make encrypted backups (Settings →
  Encrypted backup). The encrypted backup is also the only export that carries
  your passkeys, private keys included, so keep it as safe as the vault. The
  plain JSON export (for moving to another password manager) leaves passkeys
  out: no other manager could use them, and a private key does not belong in an
  unencrypted file. Settings and `lp export --plain` tell you how many were left
  out. A backup made by this version keeps the whole vault: item ids, earlier
  values and conflicting versions, the trash and deleted folders. Backups from
  0.3.0 and earlier still restore, but they only ever held the current values
  of the items outside the trash, so that history cannot be reconstructed from
  them.
- LocalPass creates exports, backups and device-key files with permissions for
  the current user. Choose a destination on a filesystem that supports private
  permissions. Use its direct path if the selected path contains a symbolic link
  or a Windows junction.
- LocalPass does not protect you from malware that already runs as your own
  Windows user. Such a program can read the memory of the unlocked app, log what
  you type, and read the browser extension's pairing secret (kept in the browser's
  profile folder) to talk to the app as if it were your paired browser. The
  approvals described in this file (confirming a pairing code, Windows Hello for
  logins saved for another site, **Replace?**) stop web pages and programs that
  were never paired. They do not stop a program that already has your user's
  access. Keep your PC free of untrusted software and your Windows account locked.
- Office and guest networks often block device-to-device traffic or multicast.
  Use "Connect by address" or a phone hotspot. `lp doctor` shows what is blocked.
- Windows Firewall asks to allow LocalPass the first time it listens. Allow it
  on private networks, or the other devices can't start a sync with this one.
- On Android, edits sync right away while the app is open. In the background,
  Android only lets LocalPass run about every 15 minutes (later while the phone
  is dozing), so changes from your laptop can take that long to reach a closed
  app. Opening the app syncs at once. The first time, Android 17 asks to allow
  access to devices on your local network; allow it.
- Scanning QR codes on Android (pairing, 2FA setup) uses the camera through
  Google's ML Kit and Play services. Recognition runs on the phone, but Play
  services may download its scanning model the first time, and phones without
  Play services can't scan. Everything else works without Google services; type
  the pairing code or the 2FA key instead.
- On the desktop, a 2FA setup QR code is read from a picture: a screenshot you
  paste (Ctrl+V), the screen, or an image file. LocalPass decodes it itself, writes
  nothing to disk and empties the clipboard afterwards. But a screenshot of a QR
  code is the 2FA secret, and programs outside LocalPass may keep a copy: a
  clipboard manager or Windows clipboard history, or the screenshot tool's own
  file (GNOME's PrtSc saves one in Pictures/Screenshots; "Scan QR on screen" on
  Linux deletes the file its own screenshot makes). Delete those copies, or turn
  off clipboard history for the moment.
- The current vault format orders edits independently of the devices' wall clocks.
- Pairing can be slowed down by someone else on the same network: a host there
  can keep one pairing attempt waiting for up to about 15 seconds at a time. That
  is a nuisance, not a way around the code (see Pairing above). If pairing hangs,
  cancel and try again, or pair over a phone hotspot.
- External imports and KeePass key files are limited to 64 MiB each. KeePass
  databases can expand to at most 256 MiB, including compressed attachments.
  LocalPass allows up to 256 MiB of Argon2 memory, 10 Argon2 iterations, 8 Argon2
  lanes or 10 million AES-KDF rounds. External imports accept up to 100,000 records
  and also cap nesting and expanded folder paths. A rejected import leaves your vault
  unchanged. Only LocalPass encrypted backups can restore passkeys. The import
  report lists unsupported data found in the file.
- Matching logins to websites uses the registrable domain: a login saved for
  `example.com` is also offered on `login.example.com` and `shop.example.com`,
  never on `example.org` or `example.com.evil.test`. The match is https only
  (plain http only on localhost). A saved address without a port matches the
  site on any port; one saved with a port (`https://example.com:8443`) matches
  only that port. Saving a password that would replace one stored for another
  address of the same site asks first (the **Replace?** question).
- **Fedora: programs running as you.** As on Windows, LocalPass does not defend itself against other programs
  running as your Linux user. The key that protects its device files lives in your login keyring (Secret
  Service); a program that may use your unlocked keyring can read it. If the keyring entry is deleted or the
  keyring is replaced, LocalPass cannot open its device files and does not make up new ones. The data folder is
  kept private to your user (mode 0700). The clipboard hint that keeps a copied password out of clipboard
  history is honoured by KDE's Klipper and similar tools, but GNOME clipboard-history extensions usually ignore it.
- **The badge in a login field is not proof that you saw it.** A page can hide, cover or restyle the badge, or lay a
  see-through layer over it to get your click on it. That click only opens the LocalPass toolbar panel (a separate
  window on Firefox below 149), which shows the site the browser reported; nothing is filled, saved or signed until
  you choose there, and the panel is out of the page's reach. A page can also open the panel by itself when it asks
  for a passkey. A request from a background tab puts a badge on the toolbar icon. **Cancel** or Esc ends it. A page can
  claim that its form asks for a new password; the worst it gets is a "Generate a strong password" row, whose
  password goes into that page's own form. A request the page left waiting behind the toolbar icon is held for a
  moment the first time you see it, even when your own click on the icon or **Alt+Shift+L** shows it.
- **Browser secret delivery.** Your choice in the panel or popup authorizes a fill, passkey signature or save.
  The extension binds a password fill to the browser document and website that requested it. The badge uses
  only whether LocalPass has logins for the site. Save offers use the same wording before the vault is checked,
  and stay queued when a passkey request interrupts the panel.
- The Firefox add-on is signed by Mozilla but not published there, and Firefox does not update it: install each
  new `.xpi` yourself.
- On Fedora the "Confirm it is you" check is your master password, in a dialog in the app (five wrong tries
  end that request). It proves that someone knows the master password, not that you are at the screen.
- **Windows: programs running as you.** LocalPass does not defend the Windows
  passkey provider against other programs running as you. What they can read or
  change there:
  - Windows keeps its own list of your LocalPass passkeys (website, user name
    and credential id, never a private key) so its sign-in sheet can show them.
    Any program running as you can read that list, also while the vault is
    locked.
  - The provider's files (in LocalPass's install folder), its command alias and
    the recorded location of the LocalPass app can be changed by any program
    running as you, and nothing checks them. Windows would run a replaced
    provider as the passkey provider and hand it the create and sign-in
    requests; the app would still ask Windows Hello for each use.
  - The provider's COM server (the part Windows starts) accepts calls from any
    program running as you. Create and sign-in requests carry Windows' signature
    and are checked. Programs running as you can call the provider's cancel or
    lock-status methods. Its routine log records the operation, transaction ID and outcome code.
- LocalPass retries a failed connection listener for the browser extension and Windows
  provider. If it still cannot start, open **Settings → Browser extension → Try again**.
- If Windows or the browser cancels a passkey request at the last moment (for
  example you close the sheet just as the passkey is being made), the passkey
  LocalPass already created stays in the vault although the website never got
  it. It is unused: delete that item.
- On Android, passkeys and autofill trust the website reported by the trusted browser in front.
  Autofill checks the browser-reported domain of the selected form and refuses cross-origin frames,
  missing domains and ambiguous forms. LocalPass hands over a password after you pick a login.
  Turning off the screen locks LocalPass. When Android restricts background clipboard access,
  LocalPass waits until it has focus to clear a password it copied, and checks that the clip still
  belongs to that copy.
