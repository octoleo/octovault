# OctoVault implementation contract

OctoVault is a native GNOME vault and independent backup manager by Vast Development Method, part of the OctoLeo Suite.

## Accepted behaviour

- Vault size input is decimal GB; convert internally to whole MiB.
- Folder protection copies and verifies content inside the open vault while the original remains at its familiar path. Only then does it rename the original to adjacent staging and immediately create the original-path placeholder. It writes native bind-hooks, closes and reopens, verifies the mounted content, then deletes staging only on successful verification. Interrupted or failed verification retains recovery material; legacy staged records recreate missing placeholders when resumed.
- Closed-vault underlying locations are independent writable contents. Never monitor, block, erase or reconcile their changes.
- Tests belong in CI. Hardware/manual testing is optional user work, not an approval gate.
- Tomb and Restic remain dependencies and portable recovery formats. Secrets are encrypted using systemd credentials; no SHC security claims.

## Runtime contract

D-Bus service `io.vdm.OctoVault1`, object `/io/vdm/OctoVault1`, interface `io.vdm.OctoVault1`. Methods `Submit(s request)->s job_id`, `SubmitPrivate(s request,h descriptor)->s job_id`, `GetJob(s job_id)->s job_json`, `Cancel(s job_id)->b`. The service derives UID from the sender, checks the caller’s scope and applies the configured authentication policy, and invokes `/usr/libexec/octovault/backend UID` with the complete request on stdin. Only the daemon chooses UID. Service jobs are asynchronous and results are private to their owner. Never put secrets in argv/logs. Completed results containing secrets expire.

Application profiles may contain an `actions` object. Missing rules and `inherit` follow the login method. Both sign-in and action rules accept `admin`, `pin` (admin and PIN), `key` (admin and key), `admin-pin-key` (all three), `pin-only`, `key-only`, `pin-key` and `none`. Polkit handles administrator approval. The service maps operations to rules in `security-policy.h`. For a PIN or FIDO2 requirement it returns `AUTH_ACTION_REQUIRED` with the challenge in `data`. The caller resubmits the same operation on the same connection with a top-level `action_proof` containing the challenge and requested PIN or assertion, or both. The service consumes this proof before starting the worker. Vault FIDO2 enrollment sends the current passphrase and device PIN together over the private descriptor after authorization.

Worker request: `{"op":"vault.list","params":{}}`. Response: `{"ok":true,"data":...}` or `{"ok":false,"error":{"code":"...","message":"..."}}`; one compact JSON document on stdout. Progress on stderr is JSON `{"stage":"...","message":"...","percent":0}` without secrets. Workers return nonzero on errors. All external commands use arrays and a fixed PATH, never eval.

State root `/var/lib/octovault/users/UID`; collections `vaults`, `destinations`, `repositories`, `plans`, with UUID-like safe IDs matching `[a-zA-Z0-9_-]{1,64}`. JSON files are root-owned mode 0600, directories 0700. Root service jobs and backend operations run with per-user locking. Parameters must never supply UID/home or executable overrides. Names and original paths may contain spaces. State schema version 1; each record has `id`, `name`, `schema_version:1`, `created_at`, `updated_at`.

Authorized closure jobs use the fixed `priority-backend` launcher. It defers new scheduled jobs during closure. The container lock signals a pending transition to readers of that Tomb. Unrelated backups continue. Shutdown stops scheduled jobs across the account. An interrupted scheduled run leaves a retry record for the next eligible event. An automatic closure receives priority only when its stored policy matches the event.

Shared Bash `lib/octovault/common.sh`: worker variables `OV_UID`, `OV_USER`, `OV_HOME`, `OV_ROOT`, `OV_PARAMS`, `OV_OP`; functions `ov_fail CODE MESSAGE`, `ov_ok JSON`, `ov_progress STAGE MESSAGE [PERCENT]`, `ov_param NAME [DEFAULT]`, `ov_require NAME`, `ov_id ID`, `ov_load COLLECTION ID` (sets OV_RECORD), `ov_save COLLECTION ID JSON`, `ov_list COLLECTION`, `ov_now`, `ov_new_id`, `ov_as_user COMMAND...`, `ov_run COMMAND...` (stdout diverted to stderr), `ov_credential_set NAME VALUE`, `ov_credential_get NAME` (stdout plaintext, callers never log). Backend sources root-owned modules, routes vault.* and migration.* to `ov_vault_dispatch`, destination.*, repository.*, backup.* to `ov_backup_dispatch`, event.* / schedule.* to `ov_event_dispatch`.

## Objects and operations

Vault fields include `name`, `file`, `key_file`, `auth` (`key`, `gpg`, `image`, `text`), `recipient`, `cipher_file`, `mountpoint`, `size_gb`, `force_close`, `trust_native_hooks` and `hooks`.

Each vault has one `open_on` value. A prompt requests the ordinary single-vault unlock dialog. It grants no dashboard access.

| `open_on` | Condition or additional field |
| --- | --- |
| `login` | Desktop ready after login (default for new records) |
| `manual` | No event-driven offer |
| `drive` | Mounted filesystem matching `drive_uuid` |
| `token` | Device matching `token_id` from `/usr/libexec/octovault/key-devices`, run as the vault owner |
| `screen-unlock` | Return after automatic closure for `screen-lock` |
| `resume` | Return after automatic closure for `sleep` |
| `shortcut` | Unique GTK accelerator in `shortcut`, for example `<Control><Alt>v`, bound in the user's GNOME settings |

The helper identifies an OpenPGP card by its application identifier or a USB FIDO key by a digest of its vendor ID and stable serial number. It omits ambiguous IDs. Device selection is independent of application and vault key enrollment.

`vault-prompt.jq` normalizes older records on read and edit. A saved primary trigger takes precedence. A generic token trigger without a device ID becomes manual. For a manual choice, `prompt_after_resume` takes priority over `prompt_after_unlock`. Create, import and update requests must use `open_on` instead of those flags.

`close_on` remains an array of `screen-lock`, `logout`, `sleep` and `shutdown`. The optional `close_apps` array accepts `firefox`, `chrome`, `chromium` and `ptyxis` and defaults to empty. The legacy aliases `browsers` and `terminals` expand to their member applications.

Native bind-hooks remain in the vault. Imported native executable hooks require explicit trust and always execute as the vault owner. On an open vault, `vault.update` accepts `native_scripts.open` and `native_scripts.close` as absolute paths. Each selected file is copied as the owner into a private directory inside the vault. Omitted keys preserve the current event and an empty string removes it. The executable `exec-hooks` dispatcher uses only POSIX sh and Tomb's event and mountpoint arguments. Hand-written dispatchers can be edited directly inside the vault. `vault.get` and `vault.list` report `exec_hook_state` and the currently installed `native_scripts` paths while mounted. The external `hooks.after_close` path is evaluated only after OctoVault verifies closure. Owners with external scripts in older records can review and save them in Advanced options while the vault is open to copy them inside.

Creation accepts `directory` plus `name`, using that name verbatim, or the existing explicit `file` parameter; these location choices are mutually exclusive. `use_existing_key` is a boolean defaulting to false. With a new key and no explicit `key_file`, the adapter creates a private managed directory under `~/.local/share/octovault/keys/ID`, writes only encrypted key material or its image/text carrier, and saves the resulting path. `image_source` selects an existing cover image for a separate generated carrier. With `use_existing_key:true`, `key_file` is the existing input and is never regenerated. `recipient` is required for a new OpenPGP key, while decryption of an existing OpenPGP key determines its recipient from the encrypted key. Creation requests never persist `password`; the stored `mountpoint` is chosen automatically unless an advanced caller supplies it. The create form and existing-vault import form use different location and key-selection controls.
`vault.list`, `vault.get {id}`, `vault.create` (fields above), `vault.import` (same fields without size), `vault.open {id}`, `vault.close {id,force}`, `vault.update {id,...fields}`, `vault.rename {id,filename}` (closed container, same directory, no overwrite), `vault.remove {id}` (unregister only), `vault.resize {id,size_gb}`, `vault.passwd {id}`, `vault.setkey {id,new_key_file}`, `vault.key-export {id,format,output}`, `vault.index {id}`, `vault.search {id,query}`, `migration.add {id,source,relative}`, `migration.list {id}`, `migration.recover {id,migration_id,action}`.

Vault FIDO2 enrollment uses `vault.update` with `fido2_method` set to `tomb-key` (default, version 2) or `passphrase` (version 1). The worker verifies the current passphrase against the container. For version 2 it uses Tomb's `passwd` on a private copy and verifies the new key. For version 1 the helper protects the passphrase with the device-derived secret. Private inputs travel through descriptors. The worker commits one registration per vault after verification. Inventory exposes `fido2_version`, `fido2_credential` and `fido2_generation` for status and stale request checks. See [FIDO2 recovery](recovery.md#fido2-security-keys).

`swap_policy` accepts `ask` (the default), `ignore`, or `disable` on create, import and update. List and get responses include a live `swap_active` boolean, or null if unavailable. With active swap, an undecided open returns `swap_policy_required` before contacting Tomb. Supply `swap_policy` as `ignore` or `disable` on that unlock (including a migration that reopens a vault) to save the decision. Configuring or performing system-wide swapoff requires administrator access. The same policy applies when creating a new key. With the choice deferred to first unlock, key generation uses the default of keeping swap enabled.

Destination fields: name,type (`s3`,`sftp`,`local`,`rest`),endpoint,region,bucket,host,port,user,path,host_fingerprint. Secrets supplied only in params: access_key,secret_key,ssh_private_key,ssh_passphrase,rest_username,rest_password. Encrypted credential references persisted, never plaintext secrets.
`destination.list`, `.get {id}`, `.save` (optional id), `.test {id}`, `.remove {id}`.
Repository fields: name,destination_id,path,repository,credential_id,repository_id. `repository.list`, `.create {name,destination_id,path}`, `.import {name,destination_id,path,password}`, `.recovery {id}` (explicit authorized reveal), `.check {id,read_data}`, `.stats {id}`, `.snapshots {id}`, `.files {id,snapshot,path}`, `.find {id,pattern}`, `.diff {id,snapshot_a,snapshot_b}`, `.restore {id,snapshot,target,include,overwrite}`, `.forget {id,keep_daily,keep_weekly,keep_monthly,dry_run}`, `.prune {id}`, `.password {id,password}`, `.copy {id,target_id,snapshot}`, `.remove {id}` (unregister only).
Plan fields: name,repository_id,sources (array),excludes (array),one_file_system boolean,vault_id,vault_mode (`none`,`open-files`,`closed-container`),trigger (`manual`,`calendar`,`boot`,`idle`,`vault-open`,`vault-close`,`drive`),calendar,boot_delay_sec,idle_sec,drive_uuid,on_battery boolean,metered boolean,retention object.
`backup.list`, `.save` (optional id), `.remove {id}`, `.run {id}`, `.history {id}`.
`schedule.sync` rebuilds owner timers from approved plans. Only fixed root launchers can invoke `event.handle {event,id}`. The observer submits `event.session` for desktop events. Drive, token and shortcut events include `drive_uuid`, `token_id` and `shortcut_id` (the vault UUID), respectively. The backend matches the saved prompt and checks the selected drive or key again. Event completion must verify actual mount and device state. An unknown kernel state is never reported as safely closed.

Restic uses a private per-owner cache. OctoVault streams aggregate progress, records the backup summary and runs tag-scoped `restic forget` after success when retention is enabled. The default preserves all snapshots. Restore `overwrite` accepts `never`, `if-newer`, `if-changed`, or `always`. The `vault-open` and `vault-close` triggers select a Tomb by `vault_id`. Source paths can be inside or outside that vault, including bind-hook paths. The `open-files` mode also requires an open vault for schedules without a vault event. Only `closed-container` selects the encrypted container itself.

GUI offers native forms for all public operations, readable JSON-free lists/details, cancellable jobs and recovery reveal/copy. Guided backup setup connects destination selection or creation, encrypted repository creation and recovery display, source selection and scheduling, and an optional first run. Existing destinations and repositories remain reusable. Each operation still uses the same service contract; the guide does not introduce a separate backup engine. New guided plans default to a daily schedule. Source pickers accept multiple files and folders with additive selection.

Setup forms place optional tuning behind an Advanced options checkbox. Required fields remain visible for the selected authentication, destination and schedule type. For new records, hidden advanced fields use safe defaults; when editing, hiding advanced fields preserves the stored settings. Irrelevant conditional fields must not add stale overrides to requests. Recovery secrets are revealed only in the protected recovery view, never copied into the guide's state.

CLI maps `GROUP ACTION --hyphenated-key VALUE` to underscore keys in params; supports arrays through repeated source/include/exclude/close-on/close-apps options and explicit JSON request input. `--json` emits machine output; errors preserve nonzero exit. Passwords/secrets prompt securely or come from stdin JSON, not secret CLI values.
