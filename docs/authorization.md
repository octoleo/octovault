# Authorization sessions and personal access

OctoVault's desktop interface and command-line client run as the signed-in user. The system service derives that user's identity from the system bus and performs a fixed set of privileged operations. Administrator authentication never changes the owner of a vault to the administrator who supplied credentials.

## Management sessions

Application access defaults to a native administrator prompt for each account. Cancelling or losing the grant returns to the lock screen. The service protects inventory, diagnostic reports and job details. In Settings an administrator can require one additional credential (application PIN or FIDO2 key), or explicitly permit opening without a prompt. A prompt-free dashboard session confers only the resource permissions already granted to that account. OctoVault receives the Polkit decision and never handles the administrator password.

A management grant belongs to the verified caller UID, its unique system-bus connection, and its actual local login session. The service verifies each operation against that grant and the operation's resource permissions. Grants end on explicit cancellation, connection loss, desktop lock or loss of the active session, logout, suspend, service restart, policy change, revocation, or expiry. The default maximum lifetime is eight hours. Desktop lock monitoring is distinct from merely checking whether any session of a user is active.

Locking clears the visible inventory, forms and activity. Open vaults continue to follow their individual close policies. Existing backup jobs can finish. Saved automatic unlocks use a dedicated credential dialog scoped to one vault and the active desktop session. The service checks the resource permissions for that mount and returns a minimal operation result. Accessing the dashboard again requires its own authorization. While the graphical session is active and unlocked, a pending offer can be renewed after a temporary failure. The observer serializes credential dialogs. Cancelling a vault dismisses its offer for that event.

Each vault can independently select Firefox, Google Chrome, Chromium and Ptyxis to close first. The application guard scans and signals processes under the vault owner’s operating-system identity. It waits for matching programs and observed descendants, including terminal shells, so they can finish writing before detachment. A saved force-close policy still requires the selected applications to exit.

The CLI authorizes its own connection. Requests to inspect or change configuration follow the application policy. Known vault opens and saved backup runs can use a one-operation grant. Under enhanced application authentication a remote caller can still run a supported saved task with fresh administrator approval. Remote callers cannot obtain a reusable dashboard session.

## Administrator-approved personal access

An administrator can grant a selected local account personal access without adding it to sudo. The service stores the grant in root-owned state and verifies it when starting a personal session. Revocation invalidates active personal sessions.

Changing enrollment also ends current management authorization so the next operation uses the updated policy. Personal scheduled backups check enrollment when starting; revocation prevents future starts. Previously approved safety policies may still close a vault, including after its owner's desktop locks.

Personal backup and restore processes run with the owner's operating-system identity. Their source reads, repository writes, SSH connections, and restore targets therefore remain subject to that user's permissions. Credential preparation and state persistence stay in the privileged service; credentials needed by a permitted user process are temporarily accessible to that identity. This does not protect secrets against other malicious code already running as that same user or as root.

Records retain their execution scope. Existing records without a scope retain administrator-managed behavior. Personal access cannot silently upgrade a resource to system execution or modify a system-scope plan. The same checks apply when a saved plan runs unattended. Imported vault filesystems must be mounted with nodev and nosuid so their contents cannot grant privileges through devices, setuid executables, or file capabilities.

## Separate sensitive operations

Changing another account's access requires fresh administrator authorization. Recovery disclosure has its own authentication action; a personal session recovering a personal-scope repository authenticates the owner, while a management session requires administrator authentication. Forced closure and operations that affect protected system resources require administrator scope and explicit confirmation. OpenPGP and FIDO2 PIN/touch requirements remain independent of operating-system authorization. A login unlock offer does not bypass either boundary.

The service reports the current capabilities for the authenticated connection. Changing application security requires fresh administrator authentication. A change involving an existing PIN or key additionally requires that credential or its saved application recovery code. Policy changes revoke active dashboard access.

## Verification requirements

The implementation must be tested with a real system D-Bus, Polkit, PAM, and logind using distinct administrator and non-sudo accounts. A compile-time Polkit bypass is suitable for isolated framing tests, but does not validate authorization behavior.

Required integration coverage includes one administrator authentication serving multiple operations; denial and cancellation; personal enrollment and revocation; isolation between users and bus connections; expiry and session lock; rejection of protected filesystem access and symlink escapes; safe personal backup and restore; retained execution scope in schedules; and unchanged YubiKey cryptographic authentication.
