# OctoVault

**Encrypted local vaults and independent encrypted backups, managed from a native GNOME application or the command line.** Developed by [Vast Development Method](https://www.vdm.io), part of the [OctoLeo Suite](https://github.com/octoleo).

OctoVault provides two independent tracks. Vaults protect local working folders; backups preserve recoverable versions in local, SFTP, S3-compatible, or REST repositories. A backup can also follow a vault event, but neither track requires the other.

## Install

### OctoLeo APT updates

When `octovault` appears in the [OctoLeo installation guide](https://get.vastdevelopmentmethod.com/assets/install.html?owner=octoleo), select Ubuntu 24.04 (`noble`) or 26.04 (`resolute`), component `main`, architecture `amd64`. Compare the registry key’s full primary fingerprint with the [fingerprint in this repository](.github/vdm-apt-fingerprint) before enrolling. OctoVault and OctoShield share this source, so a computer enrolled for either application needs only one subscription.

Keep a single OctoLeo entry in `/etc/apt/sources.list.d/`. To avoid requests
for the `i386` index, check its format and keep the suite and keyring unchanged.

- In a `.sources` file, add `Architectures: amd64` above `Signed-By:` if missing.
- In `gitea.list`, put `arch=amd64` before `signed-by=` inside the brackets on the OctoLeo line.

After enrolling, these commands show the selected feed, install OctoVault, and upgrade it on subsequent releases:

```bash
sudo apt update
apt-cache policy octovault
sudo apt install octovault
sudo apt install --only-upgrade octovault
```

To remove the application, run `sudo apt remove octovault`. Your registered vaults and backup data stay on disk. Existing subscribers can continue using the OctoVault GitHub Pages feed. The versioned GitHub downloads are also available during rollout.

### Download a Debian package

Download the `.deb` and checksum manifest matching **your Ubuntu release and CPU architecture** from [Releases](https://github.com/octoleo/octovault/releases). CI builds and tests separate Ubuntu 24.04 LTS and 26.04 LTS packages for amd64, with GNOME as the tested desktop. Open the matching package in the desktop package installer, or use APT.

**Ubuntu 24.04:**

```bash
sha256sum --check SHA256SUMS-ubuntu24.04
sudo apt install ./octovault_1.6.0_ubuntu24.04_amd64.deb
```

**Ubuntu 26.04:**

```bash
sha256sum --check SHA256SUMS-ubuntu26.04
sudo apt install ./octovault_1.6.0_ubuntu26.04_amd64.deb
```

APT installs the required encryption, backup, desktop, and system-integration dependencies. The checksum detects damaged or changed downloads; it is not an independent publisher signature. A downloaded Debian package does not enroll the computer into an automatic update repository.

**After upgrading, restart your computer.** OctoVault displays a reminder until you reboot. The previous desktop observer can no longer report screen locks or request unlock prompts reliably once the package replaces it. Reopening the dashboard alone does not reload that observer.

Launch **OctoVault** from GNOME, or run `octovault-gtk`. Run both interfaces as your regular user. Running `sudo octovault` selects the root account's configuration, not your normal account; an administrator approving your request does not become the owner of your vaults or backups.

## Authorization and personal access

New accounts start with the administrator prompt. Upgrading keeps your existing login method. The locked window reveals no vaults, backups, or activity. Cancelling returns to that window. Choose **Lock application** to hide the dashboard again. Mounted vaults follow their own close policies.

Dashboard vault cards start collapsed. Select a vault's heading to see its mounted paths and other details. Actions and warnings stay visible while collapsed, and each vault remembers its expanded state through dashboard refreshes until the application locks.

In **Settings → Application security… → Open OctoVault with**, choose any combination of administrator password, OctoVault PIN and FIDO2 security key, or no application prompt. To require all three, select **Administrator password + OctoVault PIN + security key**. Approve the system prompt, then enter your OctoVault PIN and the security key's own PIN and touch the key when it flashes. Methods without administrator approval give you personal access when granted, otherwise a view-only dashboard.

Under **Authenticate again**, choose **Same as opening OctoVault**, a different method or **No extra prompt** for each action. The default repeats your opening method for backup recovery, credential edits, restores and snapshot copies, deletion and pruning, vault key export or replacement, passphrase changes, security key management and security settings. For example, you can open the dashboard with your PIN and require both PIN and security key to reveal recovery information. With no prompt, anyone at your unlocked desktop can perform those actions within your existing permissions. Scheduling and vault unlock requirements stay independent.

Changing security settings or personal grants requires fresh administrator approval. Removing or replacing a PIN or key also requires proof of the existing factor or the application recovery code. Save any new code outside OctoVault. Application security keys are enrolled separately from the keys used to open individual vaults.

Use **Settings → Manage personal access…** to grant eligible local accounts permission to manage their own personal vaults and backups. The configured application lock still applies. Personal backup and restore processes run under the resource owner's account. Choosing to open the application without a prompt keeps system administration behind its own authorization.

Authorization belongs to the connection and its active, local, unlocked login session. Locking the application or desktop, changing policy, disconnecting, suspending, or reaching the session limit ends dashboard access. The maximum session lifetime is eight hours.

Saved schedules do not need an open management session. Personal schedules still require the owner's administrator-approved personal grant. Revocation prevents future personal scheduled backups; running jobs finish, and saved vault safety-close policies remain in effect. Existing records retain their original execution scope: records created before this feature remain administrator-managed, and granting personal access does not silently convert them. See the [authorization model](docs/authorization.md) for the boundaries.

## Vaults

Creating a vault makes an **empty encrypted container**. It does not select, move, or protect your existing Documents folder. Give the container a **Vault file name**, choose the **Folder for the encrypted vault file**, and set its capacity in decimal GB. For example, `Document_vault` saved in `/home/alex` creates `/home/alex/Document_vault`. The filename includes exactly the extension you enter. To rename an existing container, lock it, choose **More actions → Change Tomb Name**, edit the filename, and select **Save**. Its registration and backup plans follow the new path. Your protected folders can have different names; `Documents` does not need to be renamed to `Document_vault`.

In **Advanced options**, choose how the vault handles active system swap. **Require secure swap** verifies every active swap area before handling vault keys. You can also explicitly bypass Tomb’s check or disable swap for the whole computer. Disabling swap leaves it off when the vault closes. If you defer the choice, OctoVault asks at the first unlock with active swap and preselects **Require secure swap**. Change the saved choice later under **More actions → Vault settings → Advanced options**.

### Set up secure swap

Open **Settings → Manage system swap…**. Review the active devices, capacity, and any required Ubuntu kernel package. **Set up secure swap** needs management authorization and confirmation because it changes memory management for every user. Close open Tomb vaults before setup or undo.

OctoVault adds compressed RAM swap and keeps verified encrypted areas active. On a supported dedicated Linux swap partition it preserves the original header and activates an encrypted mapping with a fresh random key each boot. Plaintext swapfiles are taken offline. If your only disk swap is a plaintext file, you lose that disk capacity while enrolled. The new zram device can hold the smaller of half your RAM or 4 GiB of uncompressed pages. The confirmation shows both sizes. Hibernation, hybrid sleep, and suspend-then-hibernate are unavailable while this setup is active. Ordinary suspend remains available.

Inspect the proposed setup and enable it from a terminal.

```bash
octovault --json system secure-swap-status
octovault --system system secure-swap-enable --confirmed
```

To undo it later, run `octovault --system system secure-swap-undo --confirmed`.

**Restore previous swap** in Settings restores the recorded sources and removes OctoVault’s RAM device and encrypted mappings. Previously installed or shared Ubuntu kernel modules stay installed. Encryption protects new writes. Data written to plaintext swap before setup may still exist on disk.


The vault card lists its protected locations separately from storage capacity. Available space is reduced by the filesystem and reserved space even before documents are added; it does not establish that Documents has been protected.

These locations serve different purposes:

| Item | What it contains | Where it is used |
| --- | --- | --- |
| Encrypted container, such as `Document_vault` | The encrypted filesystem and its protected files | Stays in the storage folder chosen during creation, whether the vault is locked or unlocked |
| Encrypted key file or image/text key carrier | The key needed to unlock that container | Stored separately; OctoVault manages its location automatically by default |
| Unlocked vault folder | The decrypted view of the container while it is open | Managed automatically under `~/.local/share/octovault/mounts/` |
| Protected original path, such as `~/Documents` | The protected folder while unlocked; a separate ordinary folder while locked | Remains the familiar path your applications use after folder protection succeeds |

OctoVault generates a new encryption key automatically. Choose a passphrase and confirm it. OctoVault remembers the encrypted key's location and leaves you in charge of the passphrase. The private managed key folder is accessible only to your account. Select **Reuse an existing vault key file** only when you want to reuse an existing compatible vault key or protected carrier. Capacity is converted to whole MiB for the underlying engine. Filesystem overhead reduces usable space.

Choose how the generated key is protected. **Passphrase (encrypted key file)** is the default. **Key hidden in an image** asks for a cover image and saves a separate protected copy; the original image is unchanged. **Key hidden in text** generates a text carrier automatically, so no source text is needed. The image or generated text still requires your passphrase. **Software OpenPGP key** and **OpenPGP security key** are separate choices. OctoVault generates the vault key and encrypts it for the selected recipient. GnuPG handles the private-key passphrase or token PIN; touch the token when its policy requires it.

The OpenPGP security key option requires a usable OpenPGP encryption key and its matching public key in your GnuPG keyring. FIDO-only devices, including the Security Key NFC, use the separate FIDO2 option described below. An SSH security-key credential is a signing credential and cannot be selected as a Tomb key file. OctoVault checks the selected key, token when required, and an actual decryption challenge before allocating a new vault. A detected USB device or a public key alone does not establish that you can unlock it. Resolve the specific authentication error before trying creation again.

**FIDO2 security key** gives you a second way to open a passphrase-protected vault. Choose **Add FIDO2 security key…** or **Change FIDO2 security key…** in the vault menu. Under **Protection method**, choose **Independent Tomb key** (recommended) to protect a separate copy of the Tomb key without saving your passphrase, or **Encrypted passphrase** to keep the original method. Both require a key with `hmac-secret`, a FIDO2 PIN and touch.

You can switch either way by entering the current vault passphrase and device PIN, then touching the key when prompted. Each vault keeps its existing method until the replacement is verified. Package upgrades leave your registrations in place. **Use the recovery passphrase instead** remains available. See [FIDO2 recovery](docs/recovery.md#fido2-security-keys).

**Reuse an existing vault key file** refers to an existing encrypted vault key file or carrier created by Tomb or OctoVault. It does not mean that you already own a YubiKey or an OpenPGP key. Leave it unchecked when creating a new vault using your existing token; OctoVault will create and manage the vault key file for you. When reusing a vault key, OctoVault first checks that it can be decrypted.

To share a key when creating another vault, select **Use the key from another vault** and choose the existing vault. Both containers then use that encrypted key and its passphrase. The unlock dialog can **Also unlock other vaults using this key** and lists the matching vaults. This choice applies only to the current sequence; the passphrase stays in memory while those unlocks run and is cleared afterward. For vaults with different keys but the same passphrase, explicitly select **Use this passphrase for the remaining vaults** in the current sequence. A failed unlock returns to that vault's own prompt.

OctoVault chooses the folder where the unlocked contents appear automatically. This is the vault's mount location; it is separate from the folder holding the encrypted container and does not need to be configured in the creation form. An existing vault can be registered without converting its format. Unlock prompts and automatic lock policies are available in the creation form's **Advanced options** and later in vault settings.

Keep a separate recovery copy of the generated key or carrier using **Export key**, together with the passphrase in your password manager. Automatic key management means you do not have to locate the key for everyday unlocking; the passphrase alone cannot recover a vault if its only key copy is lost. Software OpenPGP keys and hardware tokens need their own recovery arrangements.

### Choose when a vault asks to unlock

Under **Vault settings… → Advanced options → Offer to unlock**, choose one option per vault. You can still unlock it manually at any time.

- **Keyboard shortcut** skips the login prompt for this vault. Choose **Record shortcut…**, press a unique combination such as Ctrl+Alt+V and save. Press it on your unlocked GNOME desktop to open the vault dialog even with the dashboard closed. Cancel dismisses it until you press the shortcut again. The binding is visible in GNOME's custom shortcuts.
- **Security key** prompts when OctoVault detects the device you select. Connect an OpenPGP card or a USB FIDO key with a stable serial number and choose it from the list. You can use this with a passphrase-only vault. The device triggers the prompt only. The vault keeps its existing unlock method.
- **Selected drive** prompts when the chosen filesystem mounts. **After desktop login** waits for the desktop to be ready. **Only when I choose** leaves prompting off.
- **Screen unlock** and **wake from sleep** apply only when OctoVault closed this vault for the matching event. Enable **Screen locks** or **Suspend or hibernate** under **Lock automatically** as appropriate. A vault you locked yourself stays closed. Prompts wait for an active, unlocked desktop.

Each dialog asks for the vault's usual credentials and any required system approval for the mount. The dashboard keeps its own sign-in requirements. Multiple prompts appear one at a time.

**Upgrading from 1.5** keeps a saved login or drive choice. A generic key prompt switches to manual until you choose a specific device. If the previous choice was manual, a saved wake or screen-unlock offer becomes the trigger, with wake taking priority when both were enabled.

### Locking a vault and protecting folders

Under **Applications to close before locking this vault**, select **Firefox**, **Google Chrome**, **Chromium**, or **Ptyxis** individually. For example, if the vault holds only your Firefox profile, select Firefox alone. The same choices are available in **Advanced options** when creating or importing a vault. All four start unchecked for new vaults and vaults upgraded from 1.5.0. Save your work first. Selecting an application can close all its windows in the vault owner's account, including windows working outside the vault.

For Firefox, OctoVault can ask a single verified local X11 or XWayland window to close. Multiple windows or a native Wayland session may require you to choose **Firefox → Quit**. When OctoVault cannot verify the browser saved its profile, it leaves the affected vault open and records the reason. You can still lock the vault after quitting the browser manually.

Manual Lock and automatic close policies use the saved selection. OctoVault requests a graceful exit, allows up to 60 seconds for processes to finish, then checks for five quiet seconds. It checks again before unmounting. If a selected application is still running, that vault stays open, including when force closing is enabled. Other eligible vaults can finish locking. A failed sleep guard stops a normal systemd suspend. During shutdown, OctoVault runs before filesystem unmounting, but the operating system can continue shutting down after a failed close. Activity’s saved diagnostic reports identify failed automatic closes. The separate force-close setting can terminate processes using the mount and discard unsaved work.

To protect an existing folder or file:

1. Create the empty vault, then unlock it.
2. Close applications using the folder or file. Choose **Protect…** and select the existing path, such as `~/Documents`.
3. OctoVault keeps the folder or file name automatically, such as `Documents`. **Advanced options** lets you choose a different name inside the vault when needed.
4. Let OctoVault finish copying, mapping, closing, reopening, and checking the files. Keep the application running until it reports completion. A temporary original remains available until the verification succeeds.
5. Work through `~/Documents` while the vault is unlocked. Lock the vault to hide that protected view; unlock it to show those same protected files at `~/Documents` again.

**Browse files** opens the protected original path when exactly one mapping is active. With multiple mappings, or none, it opens the vault folder. A new or unlinked vault may contain only `lost+found`; locking that empty container does not hide ordinary files in `~/Documents`.

OctoVault writes folder mappings to the native `bind-hooks` file at the root of the vault. Tomb reads it when opening the vault and removes its mounts when closing. You can also copy files directly into an unlocked vault. The dashboard shows when it contains data, even if no files are mapped into your home directory. After editing `bind-hooks`, reopen the vault to apply the new mappings.

Open the vault to configure its unlock and before-lock scripts. OctoVault copies the selected scripts into the encrypted filesystem and uses Tomb’s executable `exec-hooks` file to dispatch the `open` and `close` events. The scripts travel with the vault and receive Tomb’s mountpoint as their second argument. Edit a hand-written `exec-hooks` directly inside the vault. OctoVault recognizes it and preserves its contents. The optional **after-lock** script stays outside the vault and runs after OctoVault verifies closure.

If an earlier OctoVault release stored your script paths outside the vault, unlock it and open **Vault settings… → Advanced options**. Review the suggested paths, enable **Trust scripts stored inside this vault** for scripts you trust, and choose **Save**. Tomb uses the copied scripts on subsequent close and open events.

After successful protection, the original folder remains present when the vault locks. It starts empty. You can put separate files there while locked, but those files are **outside the encrypted vault**. Unlocking covers that ordinary folder with the protected contents; locking reveals the ordinary folder again. OctoVault does not monitor, erase, merge, or reconcile files written there. A mapped individual file similarly has a separate underlying file while locked.

If the original folder disappears or a `.octovault-staging-…` folder remains, protection has not finished normally. That staging folder is a retained, unencrypted original, not the encrypted container. Do not delete it or repeat protection on it. Open **Folder protection & recovery** for the recorded operation and follow the [interrupted protection guidance](docs/recovery.md#interrupted-folder-protection). **Resume protection…** finishes the move into the vault. **Restore original location…** cancels protection and leaves ordinary files at their original path; choose **Protect…** again to protect those restored files.

A vault protects the working copy in its container. It does not create versioned backups or protect against losing the only container and key. Configure a separate backup plan for recoverable copies. When copying a closed vault for recovery, preserve both its encrypted container and its encrypted key or carrier, with the required passphrase or OpenPGP recovery arrangement.

## Backups and recovery

Choose **Create backup** for guided setup. Give the backup a name, choose an existing storage location or add one, save the generated recovery information, then select the files and folders to protect. You can select multiple files and multiple folders and add more selections before saving. New guided backups default to a daily schedule; you can choose a different schedule or run them manually. The final step offers to run the first backup immediately.

Storage can be a local directory, an S3-compatible endpoint and bucket, an SFTP server, or a REST server. Each type shows its relevant connection fields. Local storage uses a folder picker; server paths refer to folders on the remote server. Remote access is separate from the repository's encryption password. For SFTP, verify the server host-key fingerprint with the server administrator or provider.

Create a repository within that destination or register an existing repository with its password. A new repository receives a generated password. **Recovery information…** applies your recovery rule before fetching the repository address, password and applicable storage credentials. Choose **Reveal recovery information** before copying. Save the complete record in a password manager outside this computer. Clipboard history may keep copies.

Before removing a storage registration, confirm you have a working recovery record. Removal retires its unshared credentials on this computer and leaves the backup data in place. After changing credentials, update your saved record.

The **Advanced options** checkbox exposes exclusions, filesystem boundaries, encrypted container backups, power and network preferences, and retention. You can collapse these options without losing changes you made to the plan. Retention keeps all snapshots until you choose a policy; pruning is a separate action.

Plans can run manually, on a calendar, after boot, while idle, after a configured drive arrives, or following a vault opening or closing. Schedule-specific fields appear when that schedule is selected. Calendar schedules offer hourly, daily, weekly and monthly choices; custom calendar expressions are available under Advanced options. Power and metered-network preferences apply to automatic runs. Timed plans become systemd units, so scheduling does not require leaving the GUI open. Experienced users can also manage destinations, repositories and plans separately.

To back up files when a Tomb opens, add their usual paths under **Files and folders**, choose **Run backup → After the linked vault opens**, then select the Tomb under **Linked vault**. You can select the open vault’s mount folder, a folder mounted into your home through a bind hook, unrelated files, or any combination. No additional mapping is required. Restic backs up those paths while the vault remains open. If it locks during the backup, OctoVault stops the run.

To back up selected paths after the Tomb closes, choose **After the linked vault locks**. OctoVault reads what is visible at those paths while the vault is locked and stops the run if it reopens. At a bind-hook location, that can mean the underlying folder. To copy the encrypted Tomb file itself, explicitly choose **Advanced options → Vault backup mode → Closed encrypted container**.

Restic checks which files changed and reuses its cache. After a successful backup, OctoVault runs `restic forget` with the plan's retention settings if you configured them. Pruning remains a separate operation.

Closing a vault stops only backups that need that vault open. Interrupted scheduled runs can retry when the required state returns and the plan allows it. External Tomb changes are checked periodically, so a quick close and reopen can go undetected. Applications such as databases may also need an application-consistent export for recovery.

Choose **Restore files…** on a backup plan. On another computer, use **Connect existing backup…** with the destination and the saved repository credentials. You can recover directly from the original computer’s dated snapshots without creating a plan.

Select files or folders, restore a dated search result, or choose **Restore entire snapshot**. Selecting a path preserves its literal name, including characters such as brackets. Advanced include patterns use Restic’s pattern syntax. Choose the original location or preview the paths under another folder, then review the overwrite setting. Restic verifies the files it restores. Personal recoveries use your account’s filesystem permissions. Administrator-managed recoveries can preserve system ownership. [Recovery instructions](docs/recovery.md#restore-on-another-computer)

The repository menu also offers snapshot comparisons, storage statistics, integrity checks and retention previews. Unregistering a destination, repository or vault removes its OctoVault record and preserves the underlying data.

Choose **Backups → Backup storage & recovery → Check…** to check a repository in the background. A normal check verifies repository structure. Select **Read and verify all stored data** for a full data check. The job row shows the repository, status and elapsed time and lets you cancel. You can continue using other vaults and repositories while a check runs.

## Command line

```bash
octovault --help
octovault access status
octovault vault list
octovault repository list
octovault backup list
octovault --json vault list
```

Use `octovault access configure --mode admin-pin-key` to require all three sign-in credentials. For vault prompts, `--open-on` selects one trigger. For example, use `--open-on shortcut --shortcut '<Control><Alt>v'` in your GNOME session. For `--open-on token`, run `/usr/libexec/octovault/key-devices` as your regular user and pass the chosen device's `id` with `--token-id`. See `man octovault` for the other choices.

For a new passphrase-protected vault, the CLI can also generate and manage the key:

```bash
octovault vault create --name Personal --directory "$HOME" --size-gb 10 --password
```

`--password` prompts securely. To reuse a key, add `--use-existing-key --key-file /absolute/path/to/key`. New image protection uses `--auth image --image-source /absolute/path/to/cover.jpg`; text uses `--auth text`. A new OpenPGP-protected key uses `--auth gpg --recipient FINGERPRINT` and GnuPG's authentication instead of `--password`. Advanced callers may use `--file` for an explicit container filename instead of `--directory`.

The command structure is `octovault GROUP ACTION`. Options use `--hyphenated-names`; arrays use repeated `--source`, `--exclude`, `--include`, or `--close-on`. Use the actual record IDs returned by list operations. Secret options such as `--password`, `--secret-key`, and `--ssh-private-key` **take no command-line value**: they prompt without terminal echo. Automated callers can supply a complete JSON request through standard input using `octovault --json request -`. Avoid persisting secret requests in shell history or world-readable files.

The CLI requests application authorization for inventory, diagnostics and configuration. Use `--system` to request administrative scope explicitly. Opening a known vault with `octovault vault open --id ID --password` and running a saved plan with `octovault backup run --id ID` use a single-operation authorization and never open a dashboard session. Headless calls can run supported saved tasks with operating-system approval. Protected management under a PIN or key policy requires an active, unlocked local login session.

`access status` inspects the current connection, `access users` lists eligible local accounts, and `access list` lists personal grants. `access grant --user LOGIN` and `access revoke --user LOGIN` select an account by its actual login name and require fresh administrator approval. `access unlock` and `access lock` affect only the calling connection: a standalone `octovault access unlock` exits immediately and does not authorize later CLI invocations or the desktop application. Normally run the operation you need and let the CLI authorize its own connection.

GUI and CLI share the same service, records, authorization checks, asynchronous jobs, and adapters. See `man octovault` for available groups. An error returns a nonzero status; cancellation requests stop the worker and its subprocesses while preserving recovery material.

**Activity** keeps an encrypted history for each account and shows the newest operations first. It includes work performed while the dashboard was closed. Open an older archive in Activity, or archive completed entries manually. Completed entries also move into archives automatically. Current and archived entries use the installation's systemd credential encryption.

Backend failures include the specific error and any recorded retained-file locations. Open **Technical details** or choose **Copy diagnostic report** in the error dialog. The most recent 100 private summaries remain available through **Activity → Saved diagnostic reports**, including after restarting the application. The CLI can also read them:

```bash
octovault diagnostic list
octovault --json vault list
```

These summaries describe the failed stage and recovery locations without saving passwords, PINs, decrypted keys, or raw engine output. An authentication failure before allocation creates no new container. If a later failure retained files, inspect the reported paths and vault state before retrying; do not delete the only copy of a key or container to clear an error. See [failed vault creation](docs/recovery.md#failed-vault-creation) for recovery details.

## Security and maintenance

OctoVault uses encrypted systemd credentials rather than compiling secrets into a script. Host-bound protection is used where available; TPM-backed protection depends on the computer's support and systemd configuration. Secrets still have to be available to the authorized process during use. **A fully compromised running root account can access active secrets and decrypted data.** No local unattended-backup design can honestly guarantee otherwise. The [security guide](docs/security.md) describes the boundaries.

Upgrading with a newer matching `.deb` preserves configuration, encrypted credentials, vaults, repositories, personal access grants, and migration recovery state. Existing vault and backup records remain administrator-managed unless they were explicitly created with personal scope. Removal and purge remove the software without intentionally deleting your data. Generated backup schedules are disabled when the program is removed. Installing the software does not create vaults or backup repositories, migrate folders, grant personal access, or grant access to remote servers.

## Development and release

Read [packaging and release](docs/packaging.md), [security](docs/security.md), and [recovery](docs/recovery.md). CI builds the real GUI and CLI, tests the backend and service, runs native GTK smoke checks as an ordinary user, and verifies Debian install/upgrade/removal behavior. Tests run on pull requests; public release publication occurs only after a new version is merged into `main` and the required workflow jobs pass. Existing published versions are never overwritten.

The release workflow publishes stable GitHub assets to the OctoLeo APT registry when the organization enables publishing. Its Ubuntu VMs verify the served packages and exercise vault access and backup restore across a package upgrade. The existing GitHub Pages APT publication has its own signing and deployment settings. See the [publisher setup](docs/packaging.md).

## Credits and licenses

OctoVault is licensed under [Apache-2.0](LICENSE). Its independently installed engines are [Tomb](https://github.com/dyne/Tomb) (GPL-3.0-or-later) and [Restic](https://github.com/restic/restic) (BSD-2-Clause). Desktop integration uses GTK, libadwaita, GLib, D-Bus, PolicyKit, and systemd under their respective licenses. Installed dependency notices remain in `/usr/share/doc/PACKAGE/copyright`. OctoVault orchestrates these tools and preserves their native data formats.
