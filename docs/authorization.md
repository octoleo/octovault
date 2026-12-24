# Authorization sessions and personal access

OctoVault's desktop interface and command-line client run as the signed-in user. The system service derives that user's identity from the system bus and performs a fixed set of privileged operations. Administrator authentication never changes the owner of a vault to the administrator who supplied credentials.

## Management sessions

Application access defaults to administrator approval. Sign-in and all nine action rules support any combination of administrator approval, OctoVault PIN and application security key, including all three or no prompt. Existing profiles retain their original requirements. Login without administrator approval grants personal scope to an enrolled account and view-only access otherwise. Requests for system management always require administrator approval.

With `admin-pin-key`, Polkit handles the administrator password at sign-in. OctoVault then verifies both the application PIN and a fresh assertion from the enrolled key. A denial, cancellation or incomplete response leaves the application locked. The existing `pin-key` option continues to require the PIN and key without adding administrator approval.

A management grant belongs to the verified caller UID, its unique system-bus connection, and its actual local login session. The service verifies each operation against that grant and the operation's resource permissions. Grants end on explicit cancellation, connection loss, desktop lock or loss of the active session, logout, suspend, service restart, policy change, revocation, or expiry. The default maximum lifetime is eight hours. Desktop lock monitoring is distinct from merely checking whether any session of a user is active.

Locking clears the visible inventory, forms and activity. Open vaults continue to follow their individual close policies. Existing backup jobs can finish.

Desktop events and keyboard shortcuts request a dedicated credential dialog scoped to one vault and the active, unlocked desktop session. The service checks the resource permissions for that mount and returns a minimal operation result. Neither the shortcut nor a device identifier grants access. The vault still requires its usual credentials and the dashboard keeps its own authorization. The observer presents one dialog at a time. Cancel dismisses that offer. For another shortcut request, press the combination again.

Each vault can independently select Firefox, Google Chrome, Chromium and Ptyxis to close first. The application guard scans and signals processes under the vault owner’s operating-system identity. It waits for matching programs and observed descendants, including terminal shells, so they can finish writing before detachment. A saved force-close policy still requires the selected applications to exit.

The CLI authorizes its own connection. Requests to inspect or change configuration follow the application policy. Known vault opens and saved backup runs can use a one-operation grant. Under enhanced application authentication a remote caller can still run a supported saved task with fresh administrator approval. Remote callers cannot obtain a reusable dashboard session.

## Administrator-approved personal access

An administrator can grant a selected local account personal access without adding it to sudo. The service stores the grant in root-owned state and verifies it when starting a personal session. Revocation invalidates active personal sessions.

Changing enrollment also ends current management authorization so the next operation uses the updated policy. Personal scheduled backups check enrollment when starting; revocation prevents future starts. Previously approved safety policies may still close a vault, including after its owner's desktop locks.

Personal backup and restore processes run with the owner's operating-system identity. Their source reads, repository writes, SSH connections, and restore targets therefore remain subject to that user's permissions. Credential preparation and state persistence stay in the privileged service; credentials needed by a permitted user process are temporarily accessible to that identity. This does not protect secrets against other malicious code already running as that same user or as root.

Records retain their execution scope. Existing records without a scope retain administrator-managed behavior. Personal access cannot silently upgrade a resource to system execution or modify a system-scope plan. The same checks apply when a saved plan runs unattended. Imported vault filesystems must be mounted with nodev and nosuid so their contents cannot grant privileges through devices, setuid executables, or file capabilities.

## Separate sensitive operations

The service classifies the requested operation before launching a worker. Each action inherits the sign-in method unless the account selects a specific method or no extra prompt. The recovery action controls disclosure of the repository password and storage credentials. For personal recovery with no application profile, the original account-owner prompt remains in effect. A configured administrator rule requests administrator authentication. A personal session may only use a personal repository and its personal destination.

A PIN or security key challenge belongs to one action, request, connection, scope and login session. It expires after three minutes and is consumed when the proof is checked. It cannot extend the session. The service checks the required PIN and security key and obtains any required Polkit approval before starting work. A headless request requiring an application factor must be completed from an active local session. Existing scheduled backups and single-operation vault unlocks retain their separate permissions.

Personal grants and security policy changes require fresh administrator approval even if the extra prompt is off. Reducing existing PIN or key protection requires the affected credentials. The recovery code can reset the complete set of factors with administrator approval. Replacing a factor generates a new recovery code. Saving a policy revokes existing dashboard access.

Use **Settings → Application security… → Authenticate again** to review all nine rules. A retention preview leaves the repository unchanged and needs no extra approval. Manual snapshot removal and pruning use the deletion rule. Automatic retention continues to run unattended. Removing a repository or destination uses the credential rule. Removing a vault registration uses the security key rule because this also removes any hardware enrollment.

## Verification requirements

The implementation must be tested with a real system D-Bus, Polkit, PAM, and logind using distinct administrator and non-sudo accounts. A compile-time Polkit bypass is suitable for isolated framing tests, but does not validate authorization behavior.

Required integration coverage includes one administrator authentication serving multiple operations; denial and cancellation; personal enrollment and revocation; isolation between users and bus connections; expiry and session lock; rejection of protected filesystem access and symlink escapes; safe personal backup and restore; retained execution scope in schedules; and unchanged YubiKey cryptographic authentication.
