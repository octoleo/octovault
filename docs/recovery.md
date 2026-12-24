# Recovery and portability


## Application PIN or security key

If the application PIN is forgotten or the enrolled security key is unavailable, choose **Recover application access…** at the extra-credential prompt. Approve the change with an administrator account and enter the application recovery code saved during enrollment. After recovery, unlock OctoVault with administrator authentication and configure a new PIN or key in **Settings → Application security…**. Save the newly issued code separately from the computer. Application recovery changes how the dashboard opens. Each vault and backup repository retains its own decryption credentials.

## Before a failure

Save each repository's recovery information outside this computer. Preserve the repository address, endpoint and bucket or server path, region when applicable, remote credentials, SSH private key and its passphrase when applicable, trusted server fingerprint, and repository encryption password. A backup password and its remote access key have different purposes; both may be needed.

Keep an independently stored copy of a vault's key or supported key carrier and its passphrase. For hardware-token authentication, keep your own tested OpenPGP recovery arrangement. OctoVault cannot recreate a lost private key, hardware token, or passphrase. Do not put the only vault key inside the vault that it opens.

Keys generated during creation are stored under your private `~/.local/share/octovault/keys/` directory. The vault record remembers the exact path. Use **Export key** to save a recovery copy independently of this computer. For an image key, preserve the generated carrier. For a text key, preserve the generated text and its word map. Keep your passphrase safe. Remembering it is sufficient for everyday unlocking while the key remains available, but cannot replace a lost key during recovery. A software OpenPGP private key is supported as well as a compatible hardware token.

Text key carriers also require the exact word map used to create them. OctoVault includes its original 66-word map at `/usr/share/octovault/cloak-ciphers/words`; preserve a copy with your recovery materials, especially when using a custom map. This stable data file only translates the already encrypted key into words. OctoVault's native `text-carrier` helper performs this Tomb-compatible conversion on Ubuntu 24.04 and 26.04; the encrypted key and its passphrase are unchanged. Tomb releases providing `cloakify` and `decloakify` can read and write the same carrier format.

## Authorization and recovery credentials

**Authorize management** permits administrative operations during the application session. It cannot replace a vault passphrase, YubiKey PIN, OpenPGP private key or repository password. **Recovery information…** applies the rule in **Settings → Application security…** before obtaining backup secrets. Use **Reveal recovery information** to enable copying. Save your record outside this computer before removing a repository or destination. The last registration using a credential may remove it from this computer. A repository password change requires updating your saved recovery information.

If the header shows **Read-only** after a lock, session change, or expiry, authorize again before attempting a protected operation. Populated setup forms retain their nonsecret entries. Ending management authorization does not close an open vault or cancel work already running. Use the vault's lock action and check its actual state; saved safety-close policies remain independent of the header's authorization status.

A revoked personal grant prevents new personal sessions and future personal scheduled backups, but does not delete containers, repositories, or recovery material. Ask an administrator to review the account's access. Already-running jobs finish and saved vault safety-close policies remain in effect. Records created before personal access was introduced remain administrator-managed; enabling personal access does not convert them. Use management authorization for those records, or `--system` for the CLI operation that needs them.

## Failed vault creation

Read the specific error and failed stage before retrying. OctoVault checks OpenPGP authentication before allocating a new container: a missing public key, unavailable token, failed PIN prompt, or unsuccessful decryption challenge must be resolved first. **Software OpenPGP key** uses your local OpenPGP private key; **OpenPGP security key** requires the matching OpenPGP encryption key on the connected token. Having used a YubiKey for web sign-in does not by itself configure its OpenPGP application.

For a new vault, leave **Reuse an existing vault key file** unchecked even if you already own the token. That checkbox means that you are supplying an existing encrypted vault key file or carrier, not an existing OpenPGP identity. A token's private key decrypts the vault key file; both are needed to open the vault.

Use **Technical details** or **Copy diagnostic report** in the error dialog. Backend failure summaries are stored privately under `/var/lib/octovault/users/UID/diagnostics/`, where `UID` is your account's numeric user ID. The most recent 100 reports are available through **Activity → Saved diagnostic reports**. The application exposes them through the service; run the following as your regular user to review them and the registered vaults:

```bash
octovault diagnostic list
octovault --json vault list
```

A summary records the error code, readable explanation, failed stage when available, and any known retained-file paths. It does not contain the PIN, passphrase, private key, decrypted vault key, or raw engine output. Its location is a diagnostic report, not a replacement recovery key. Service logs in the system journal can help with service startup or authorization problems, but are not an archive of raw Tomb or GnuPG errors.

If authentication failed before allocation, correct the reported problem and retry. If creation already allocated files, keep the reported container and key until you have checked their state. The container is in the folder selected during setup; automatically managed encrypted keys are under `~/.local/share/octovault/keys/`. A vault marked incomplete has not completed initialization. Retrying the same name will not overwrite an existing container, and importing an uninitialized container cannot make it a usable vault. Do not delete or rename files as a blind retry procedure.

Older versions displayed “Existing recovery material has been retained” for unrelated validation errors, even when no recovery files had been created. That message alone does not establish that any files exist or that a diagnostic report was saved. Inspect the selected storage folder, the managed key folder, and the vault list before deciding how to recover an earlier attempt.

## FIDO2 security keys

If connecting a key no longer opens a dialog, unlock the vault manually. In **Vault settings… → Advanced options → Offer to unlock**, select the device again. Earlier generic key prompts switch to manual on upgrade. USB FIDO keys without a stable serial number may still work for authentication even when unavailable as a prompt trigger.

FIDO2 unlocking requires a device that advertises the `hmac-secret` extension. Register a dedicated OctoVault credential on the device; an existing SSH credential is not a Tomb decryption key. OpenPGP and FIDO2 are separate methods, and a FIDO-only key cannot pass an OpenPGP detection check.

If the device is missing or has been reset, choose **Use the recovery passphrase instead** in the unlock dialog. Keep the encrypted container, the original Tomb key or carrier and its current passphrase available for recovery. Those three items also let you open the vault on another computer without the old registration.

**Choosing or switching methods.** Existing registrations keep working after an upgrade. In the vault menu, choose **Change FIDO2 security key…** and select **Independent Tomb key** or **Encrypted passphrase**. The first protects a separate Tomb key copy. The second stores an encrypted copy of your passphrase, just as in 1.5.3. You can switch in either direction. Enter the current vault passphrase and device PIN, then touch the device when prompted. Cancellation or failed verification leaves your previous registration intact.

**Replacing or removing a device.** Use **Change FIDO2 security key…** with the replacement device. To delete the registration and its protected copy from the current record, choose **Remove FIDO2 security key…** and confirm the current vault passphrase. The original key file remains usable. Earlier backups can still hold old registrations.

**Changing the vault passphrase.** Tomb re-encrypts the key file. All vaults sharing that file use the new passphrase. Independent Tomb key registrations remain usable. OctoVault clears encrypted passphrase registrations that refer to the changed file. Register the device again for those vaults and refresh your exported recovery copy.

If someone may have an older key file and its passphrase, or a usable device and its old registration, use **Replace key…** with a fresh Tomb key for each affected vault. Changing only the passphrase leaves earlier copies capable of opening the vault. Save a recovery copy of the new key and enroll your device again after replacement.

## Restore on another computer

Open OctoVault and choose **Connect existing backup…**. Select or add the storage destination, enter the path of the existing Restic repository and its saved credentials, and connect. The snapshot list includes backups from the original computer. An existing installation can also use **Restore files…** on a backup plan. Connecting for recovery leaves the repository and backup schedules unchanged.

Choose the dated snapshot for the source computer and paths you need. Select files and folders across directories, restore a dated search match, or choose **Restore entire snapshot**. A file or folder selection is literal, including brackets and wildcards in its name. Review the output paths and overwrite choice before starting. **Restore to original location** puts the data back at its recorded absolute paths. **Restore to another folder** keeps the snapshot hierarchy beneath the folder you choose.

If an archived filename is shown with a replacement character (�), Restic’s listing may represent more than one filename with the same text. Select its containing folder or restore the entire snapshot to recover the original filename bytes.

**Keep existing files** is the default. Ubuntu 24.04’s system Restic 0.16.4 can use this option when OctoVault creates a new destination folder. For the original location or any folder that already exists, select **Overwrite existing files** to approve the restore. Ubuntu 26.04’s system Restic also supports **Keep existing files** in an existing folder and the native **if-newer** and **if-changed** policies. Restic verifies the files it restores.

Personal repositories and their destinations and plans must all use personal scope. Personal restore runs as your account and can write only where that account is allowed; it cannot restore arbitrary system ownership. Restoring protected system files requires an administrator-managed repository and system authorization. Existing personal records keep their scope even when operated from a management session.

The underlying repository can also be accessed directly with Restic and the saved credentials. Likewise, a vault can be opened directly with a compatible Tomb version and its key. OctoVault records add management information; they are not a proprietary data format required to decrypt the content.

## Interrupted folder protection

A missing original folder, such as `~/Documents`, together with a nearby `.octovault-staging-…` folder means that folder protection may have stopped partway through. The staging folder contains the retained original data and is not encrypted by the vault. Its presence does not prove that the encrypted copy or its mapping has been completed. The vault can be open even when protection of a selected folder has failed.

Keep the staging folder in place and avoid editing its files while recovering the move. OctoVault uses this retained original directly and removes it only after successful verification. It contains ordinary readable files until recovery completes.

Updating OctoVault keeps your existing vault, key, and protection records, including earlier interrupted operations. Open the vault card's **Folder protection & recovery** action and match the original path and retained-original path to the affected folder; you do not need another vault.

**Resume protection…** finishes moving the files into the vault and removes staging only after the reopened mapping and content have been verified. **Restore original location…** cancels protection and leaves ordinary files at their original path. Locking or unlocking the vault will not hide those restored files: choose **Protect a folder or file…** again to protect them. An already restored operation cannot be resumed. Restore is available only before mapping when the recorded state permits safe rollback; it refuses to overwrite existing files.

The CLI can inspect the same records without changing them:

```bash
octovault --json vault list
octovault --json migration list --id VAULT_ID
octovault diagnostic list
```

Use the actual vault `id` and the operation's `migration_id` returned by these commands. To continue a selected operation, run `octovault migration recover --id VAULT_ID --migration-id MIGRATION_ID --action resume --password` for a passphrase-protected key. `--password` prompts securely. OpenPGP-protected keys use their normal GnuPG or token authentication. The alternative `--action rollback` is accepted only for stages that can safely restore the original; recovery never overwrites an existing original path.

If the record is missing, the recorded path no longer matches the files on disk, or recovery reports a conflict, preserve all surviving copies and inspect the actual mount state before any manual move. A retained staging folder must not be treated as disposable cache. Do not create a new vault or remove the existing registration merely to clear the error.

After successful protection, locking should reveal the ordinary underlying folder at the original path. New content written there is independent of the content in the vault. OctoVault deliberately does not delete or merge it. Review both views independently before any manual reconciliation.

## Browse files shows only lost+found

With exactly one active folder mapping, **Browse files** opens that protected original path, such as `~/Documents`. With multiple active mappings, or none, it opens the vault folder. An empty vault may contain only `lost+found`, a normal filesystem folder. It can also show less available space than its capacity because the filesystem uses and reserves space. The space figure is not evidence that your documents are inside. Restoring files to their original location does not link them to this container; protect them again to make vault lock and unlock control that path.

## The vault opens, but Browse files fails

An error containing `Portal operation not allowed: Unable to open /proc/PID/root` concerns desktop file-manager launching. It does not by itself mean that vault creation, decryption, or the container filesystem failed. The application protects its process from inspection because it handles secrets; desktop portals can reject requests from that protected process. Folder-protection recovery is a separate operation and must still be checked when the original path is missing.

Current versions open the vault folder through the desktop file manager directly, with a direct directory-application fallback. Keep the container, key, and any staging original. If an older version shows this portal error, open your file manager as your regular account and enter the unlocked vault folder shown in the vault's details. Do not use `sudo` to start the file manager, weaken process protection, or change global portal settings as a workaround.

## Busy vaults

Close applications using the vault and retry normal locking. Requesting forced locking or enabling its policy requires management authorization and may terminate processes. An administrator-approved saved force-close policy can run independently of an open management session. Personal access cannot enable that policy or request forced closure. Check the actual mounted state after a failed close; a failed command must not be interpreted as a securely closed vault. Native engine tools remain available for diagnosis and recovery.

If OctoVault reports that a selected browser or terminal is still running, save your work in that application, quit it and retry Lock. The vault settings list the selected groups under Advanced options. If Activity reports that the vault closed with a script warning, OctoVault has verified detachment and dispatched the configured close-triggered backup. Review the named script and check the backup result in Activity.

## Upgrades, removal, and machine migration

Package upgrades retain private state under `/var/lib/octovault`, including personal access grants, and do not intentionally close vaults or remove repositories. A restarted service requires a new authorization session. Existing record execution scope remains unchanged; records without an explicit scope retain system access. Installing a newer compatible package upgrades the application through Debian's package manager. Removing or purging OctoVault retains encrypted data, secrets, and configuration. Generated backup timers are disabled so they do not repeatedly invoke missing software; reinstall and synchronize schedules to restore them.

Restart your computer after upgrading. The running desktop observer may still be using the previous executable, so screen-lock automation and unlock prompts may be unavailable. A reminder on the login screen and dashboard clears on reboot. You do not need to close each vault before restarting.

Copying `/var/lib/octovault` alone is not a portable credentials migration. Encrypted systemd credentials can be bound to the original host and TPM. Use your saved recovery information to register repositories on the replacement system. If you intentionally migrate the original operating system and its host credential keys, assess that migration's security implications separately.

Personal access grants match local account names and numeric user IDs. Have an administrator review enrollment on the replacement computer; copying an access-policy file is not a substitute for checking that the intended local accounts exist and have the correct permissions.

Deleting an OctoVault registration is different from deleting its actual container or remote repository. Verify which action you are taking before removing data. No recovery procedure can recover deliberately deleted repository data without another surviving copy.
