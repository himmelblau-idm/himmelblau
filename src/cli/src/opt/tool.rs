/*
   Unix Azure Entra ID implementation
   Copyright (C) David Mulder <dmulder@samba.org> 2024

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/
use clap::Subcommand;
use libc::gid_t;
use libc::uid_t;

#[derive(Debug, Subcommand)]
pub enum IdmapOpt {
    /// Add a static user mapping to the idmap cache. This maps an Entra ID user (by UPN or
    /// SAM-compatible name) to a fixed UID and primary group GID.
    UserAdd {
        #[clap(short, long)]
        debug: bool,
        #[clap(short = 'D', long = "name")]
        account_id: String,
        #[clap(short = 'u', long = "uid")]
        uid: uid_t,
        #[clap(short = 'g', long = "gid")]
        gid: gid_t,
    },
    /// Add a static group mapping to the idmap cache. This maps an Entra ID group (by Object Id
    /// GUID) to a fixed GID. This can be used to maintain group identity and membership
    /// compatibility after moving to Entra ID.
    GroupAdd {
        #[clap(short, long)]
        debug: bool,
        #[clap(short = 'D', long = "object_id")]
        object_id: String,
        #[clap(short = 'g', long = "gid")]
        gid: gid_t,
    },
    /// Clear the contents of the idmap static cache.
    Clear {
        #[clap(short, long)]
        debug: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ApplicationOpt {
    /// Lists Entra ID application registrations in the current tenant.
    ///
    /// This command performs a delegated Microsoft Graph API request using an access
    /// token acquired via the specified client application (`--client-id`), which must
    /// have `Application.Read.All` permissions in the tenant.
    ///
    /// If the `--name` parameter is omitted, the command authenticates as the currently
    /// logged-in user via the Himmelblau SSO broker. If the `--name` parameter is
    /// provided, the command attempts to authenticate as the specified Entra ID user.
    /// In this case, the command must be run as `root` to impersonate another user.
    ///
    /// This command must be run from a device that has already been joined to Entra ID.
    List {
        #[clap(short, long)]
        debug: bool,
        #[clap(short = 'D', long = "name")]
        account_id: Option<String>,
        #[clap(long = "client-id")]
        client_id: String,
    },
    /// Creates a new Entra ID application registration in the current tenant.
    ///
    /// This command performs a delegated Microsoft Graph API request using an access
    /// token acquired via the specified client application (`--client-id`), which must
    /// have `Application.ReadWrite.All` permissions in the tenant.
    ///
    /// The new application will be created with the provided `--display-name`.
    ///
    /// You may specify one or more `--redirect-uri` options to configure redirect URIs
    /// for the application (used for public client authentication). If no redirect
    /// URIs are provided, the application will not include any by default.
    ///
    /// Use the `--user-read-write` and/or `--group-read-write` flags to grant the
    /// application additional Microsoft Graph API permissions at registration time,
    /// including `User.ReadWrite.All` and `Group.ReadWrite.All`.
    ///
    /// NOTE: If you grant these permissions, it is strongly recommended that you restrict
    /// access to the application to specific administrators or groups:
    ///
    /// 1. In the Microsoft Entra admin portal, go to Entra ID -> Enterprise
    ///    applications and find your app's entry.
    ///
    /// 2. Under Properties, set "Assignment required?" to Yes.
    ///
    /// 3. Go to Users and groups, click Add, and assign only the specific users
    ///    or groups you want to have access.
    ///
    /// If the `--name` parameter is omitted, the command authenticates as the currently
    /// logged-in user via the Himmelblau SSO broker. If the `--name` parameter is
    /// provided, the command attempts to authenticate as the specified Entra ID user.
    /// In this case, the command must be run as `root` to impersonate another user.
    ///
    /// This command must be run from a device that has already been joined to Entra ID.
    #[command(verbatim_doc_comment)]
    Create {
        #[clap(short, long)]
        debug: bool,
        #[clap(short = 'D', long = "name")]
        account_id: Option<String>,
        #[clap(long = "client-id")]
        client_id: String,
        #[clap(long = "display-name")]
        display_name: String,
        #[clap(long = "redirect-uri", value_name = "URI")]
        redirect_uris: Vec<String>,
        #[clap(long = "user-read-write")]
        user_read_write: bool,
        #[clap(long = "group-read-write")]
        group_read_write: bool,
    },
    /// Lists the schema extension attributes registered on an Entra ID application.
    ///
    /// This command retrieves the directory extension attributes (e.g., `uidNumber`, `gidNumber`,
    /// etc.) that have been added to the application identified by `--schema-app-object-id`.
    ///
    /// The `--schema-app-object-id` parameter must be the Object ID of the application
    /// (not the Client ID), as shown in the Entra Admin Center. This value corresponds to the
    /// `id` field in Microsoft Graph and is required to query extension properties.
    ///
    /// You must also supply a separate `--client-id` that grants `Application.Read.All`
    /// or `Application.ReadWrite.All` permissions in the tenant to perform this query.
    ///
    /// If the `--name` parameter is omitted, the command authenticates as the currently
    /// logged-in user via the Himmelblau SSO broker. If the `--name` parameter is provided,
    /// the command attempts to authenticate as the specified Entra ID user.
    /// In this case, the command must be run as `root` to impersonate another user.
    ///
    /// This command must be run from a device that has already been joined to Entra ID.
    ListSchemaExtensions {
        #[clap(short, long)]
        debug: bool,
        #[clap(short = 'D', long = "name")]
        account_id: Option<String>,
        #[clap(long = "client-id")]
        client_id: String,
        #[clap(long = "schema-app-object-id")]
        schema_app_object_id: String,
    },
    /// Adds a standard set of POSIX-related schema extensions to an existing Entra ID application.
    ///
    /// This command registers directory extension attributes (e.g., `uidNumber`, `gidNumber`,
    /// `unixHomeDirectory`, `loginShell`, `gecos`) on the application specified by `--schema-app-object-id`.
    /// These extensions will be usable on user and/or group objects, as appropriate.
    ///
    /// The application specified by `--schema-app-object-id` must already exist in the tenant,
    /// and must be identified by its Object ID (not the Client ID). This value is labeled
    /// as "Object ID" in the Entra Admin Center and corresponds to the `id` field in Graph API responses.
    ///
    /// You must also supply a separate `--client-id` that grants `Application.ReadWrite.All`
    /// permissions to perform the extension registration.
    ///
    /// If the `--name` parameter is omitted, the command authenticates as the currently
    /// logged-in user via the Himmelblau SSO broker. If the `--name` parameter is provided,
    /// the command attempts to authenticate as the specified Entra ID user.
    /// In this case, the command must be run as `root` to impersonate another user.
    ///
    /// This command must be run from a device that has already been joined to Entra ID.
    AddSchemaExtensions {
        #[clap(short, long)]
        debug: bool,
        #[clap(short = 'D', long = "name")]
        account_id: Option<String>,
        #[clap(long = "client-id")]
        client_id: String,
        #[clap(long = "schema-app-object-id")]
        schema_app_object_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum UserOpt {
    /// Sets POSIX-related attributes on a specified Entra ID user object.
    ///
    /// This command updates POSIX attributes (`uidNumber`, `gidNumber`, `unixHomeDirectory`,
    /// `loginShell`, and `gecos`) on the Entra ID user identified by `--user-id`, which must be
    /// a valid Object ID or UPN.
    ///
    /// You must also provide the `--schema-client-id`, which identifies the application
    /// where the extension properties were registered. This value must be the Client ID of the
    /// application used for schema registration. The application associated with
    /// `--schema-client-id` must supply `User.ReadWrite.All` permissions in the tenant.
    ///
    /// If the `--name` parameter is omitted, the command authenticates as the currently
    /// logged-in user via the Himmelblau SSO broker. If the `--name` parameter is provided,
    /// the command must be run as `root` to impersonate another user.
    ///
    /// This command must be run from a device that has already been joined to Entra ID.
    SetPosixAttrs {
        #[clap(short, long)]
        debug: bool,
        #[clap(short = 'D', long = "name")]
        account_id: Option<String>,
        #[clap(long = "schema-client-id")]
        schema_client_id: String,
        #[clap(long = "user-id")]
        user_id: String,
        #[clap(long = "uid")]
        uid: Option<u32>,
        #[clap(long = "gid")]
        gid: Option<u32>,
        #[clap(long = "home")]
        home: Option<String>,
        #[clap(long = "shell")]
        shell: Option<String>,
        #[clap(long = "gecos")]
        gecos: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum GroupOpt {
    /// Sets POSIX-related attributes on a specified Entra ID group object.
    ///
    /// This command updates the `gidNumber` attribute on the Entra ID group identified by
    /// `--group-id`, which must be a valid Object ID.
    ///
    /// You must also provide the `--schema-client-id`, which identifies the application
    /// where the extension properties were registered. This value must be the Client ID of the
    /// application used for schema registration. The application associated with
    /// `--schema-client-id` must supply `Group.ReadWrite.All` permissions in the tenant.
    ///
    /// If the `--name` parameter is omitted, the command authenticates as the currently
    /// logged-in user via the Himmelblau SSO broker. If the `--name` parameter is provided,
    /// the command must be run as `root` to impersonate another user.
    ///
    /// This command must be run from a device that has already been joined to Entra ID.
    SetPosixAttrs {
        #[clap(short, long)]
        debug: bool,
        #[clap(short = 'D', long = "name")]
        account_id: Option<String>,
        #[clap(long = "schema-client-id")]
        schema_client_id: String,
        #[clap(long = "group-id")]
        group_id: String,
        #[clap(long = "gid")]
        gid: u32,
    },
}

#[derive(Debug, Subcommand)]
pub enum CredOpt {
    /// Store a client secret for confidential client authentication.
    ///
    /// To set this up:
    ///
    /// 1. In the Entra ID portal, navigate to Azure Active Directory
    ///    -> App registrations, then open (or create) your application.
    ///
    /// 2. Under Manage > Certificates & secrets, go to the Client secrets tab.
    ///
    /// 3. Click New client secret, choose an expiry, and click Add.
    ///
    /// 4. Copy the Value (not Secret ID) immediately. You won't be able to see it again.
    ///
    /// 5. Use that value with this command to store it in Himmelblau's encrypted cache.
    ///
    /// When this cred needs renewed in the future, simple run this command
    /// again to replace the expired secret.
    ///
    /// Example:
    ///     aad-tool cred secret --client-id <CLIENT_ID> --secret <SECRET_VALUE>
    #[command(verbatim_doc_comment)]
    Secret {
        #[clap(short, long)]
        debug: bool,
        /// The Azure AD application (client) ID this secret is associated with.
        #[arg(long)]
        client_id: String,
        /// The tenant domain this secret is associated with.
        #[arg(long)]
        domain: String,
        /// The client secret value copied from the Entra ID portal.
        #[arg(long)]
        secret: String,
    },

    /// Generate an RS256 HSM-backed key pair with a self-signed certificate
    /// for confidential client authentication.
    ///
    /// To set this up:
    ///
    /// 1. In the Entra ID portal, navigate to Azure Active Directory
    ///    -> App registrations, then open (or create) your application.
    ///
    /// 2. Under Manage > Certificates & secrets, go to the Certificates tab.
    ///
    /// 3. Click Upload certificate and select the PEM file generated by this command.
    ///
    /// 4. Azure will store this cert for authenticating via public key.
    ///
    /// The private key never leaves your TPM (or SoftHSM).
    ///
    /// When this cred needs renewed in the future, simple run this command
    /// again to replace the expired certificate.
    ///
    /// Example:
    ///     aad-tool cred cert --client-id <CLIENT_ID> --valid-days 365 --cert-out /tmp/my-cert.crt
    #[command(verbatim_doc_comment)]
    Cert {
        #[clap(short, long)]
        debug: bool,
        /// The Azure AD application (client) ID this certificate is associated with.
        #[arg(long)]
        client_id: String,
        /// The tenant domain this certificate is associated with.
        #[arg(long)]
        domain: String,
        /// Number of days the self-signed certificate will be valid.
        #[arg(long)]
        valid_days: u64,
        /// Path to write the generated PEM certificate file.
        /// This is the file you will upload to Entra ID.
        #[arg(long)]
        cert_out: String,
    },
    /// Delete confidential client credentials (secret, certificate, or both)
    ///
    /// This deletes stored confidential client credentials from Himmelblau's
    /// encrypted cache. If neither `--secret` nor `--cert` is specified,
    /// both will be deleted.
    ///
    /// Example:
    ///     aad-tool cred delete --domain <DOMAIN>
    ///     aad-tool cred delete --domain <DOMAIN> --secret
    ///     aad-tool cred delete --domain <DOMAIN> --cert
    #[command(verbatim_doc_comment)]
    Delete {
        #[clap(short, long)]
        debug: bool,
        /// The tenant domain whose creds will be deleted.
        #[arg(long)]
        domain: String,
        /// Delete only the client secret (not the certificate).
        #[arg(long)]
        secret: bool,
        /// Delete only the client certificate (not the secret).
        #[arg(long)]
        cert: bool,
    },
    /// List the presence of confidential client credentials
    ///
    /// This checks Himmelblau's encrypted cache to see whether a client secret
    /// and/or client certificate exists for the given domain.
    ///
    /// Example:
    ///     aad-tool cred list --domain <DOMAIN>
    #[command(verbatim_doc_comment)]
    List {
        #[clap(short, long)]
        debug: bool,
        #[arg(long)]
        domain: String,
    },
}

#[derive(Debug, Subcommand)]
#[clap(about = "Himmelblau Management Utility")]
pub enum HimmelblauUnixOpt {
    /// Manage Entra ID application registrations, including creation, listing, and extension
    /// schema configuration.
    #[clap(subcommand)]
    Application(ApplicationOpt),
    /// Test authentication of a user via the himmelblaud resolver "pam" channel. This does not
    /// test that your pam configuration is correct - only that himmelblaud is correctly processing
    /// and validating authentications.
    AuthTest {
        #[clap(short, long)]
        debug: bool,
        #[clap(short = 'D', long = "name")]
        account_id: String,
        /// Force a full re-authentication (MFA/FIDO/password), bypassing the cached
        /// Hello key. Use this to manually satisfy Entra conditional access sign-in
        /// frequency requirements.
        #[clap(long)]
        force_reauth: bool,
    },
    /// Clear or invalidate the himmelblaud resolver cache.
    ///
    /// By default, this marks all cached user and group entries as stale,
    /// forcing them to refresh immediately when next used.
    ///
    /// Specify --nss or --mapped to clear these individual
    /// caches as well. Omit both these to clear them all.
    ///
    /// Use `--full` to completely purge the user and group cache entries and unjoin the host
    /// from Entra ID.
    /// This is irreversible.
    CacheClear {
        #[clap(short, long)]
        debug: bool,
        /// Only clear the nss cache
        #[clap(long)]
        nss: bool,
        /// Only clear the mapped name cache
        #[clap(long)]
        mapped: bool,
        /// Force a full cache wipe and unjoin the host from Entra ID. This is probably not what you want.
        #[clap(long)]
        full: bool,
    },
    /// (Deprecated) Previously used to mark cache entries as stale for immediate refresh.
    /// Now behaves identically to `cache-clear` and will be removed in a future release.
    CacheInvalidate {
        #[clap(short, long)]
        debug: bool,
        #[clap(long)]
        nss: bool,
        #[clap(long)]
        mapped: bool,
        #[clap(long)]
        full: bool,
    },
    /// Trigger an Intune compliance check for the calling user.
    ///
    /// This sends a request to the himmelblaud daemon, which acquires the
    /// necessary tokens from the user's active session and runs the Intune
    /// policy check. The user must have an active, authenticated session
    /// (typically by having logged in and unsealed their Hello secret) and
    /// the broker/daemon must be reachable for this to succeed.
    ///
    /// Exits with 0 on success, non-zero on failure.
    ComplianceCheck {
        #[clap(short, long)]
        debug: bool,
    },
    /// Configure PAM to use pam_himmelblau
    ConfigurePam {
        #[clap(short, long)]
        debug: bool,
        #[clap(long)]
        really: bool,
        #[clap(long = "auth-file")]
        auth_file: Option<String>,
        #[clap(long = "account-file")]
        account_file: Option<String>,
        #[clap(long = "session-file")]
        session_file: Option<String>,
        #[clap(long = "password-file")]
        password_file: Option<String>,
        /// Only add an optional try_unseal auth line to unseal secrets at login,
        /// without modifying the standard PAM auth/account/session/password stacks.
        #[clap(long)]
        try_unseal: bool,
    },
    /// Manage confidential client credentials for authenticating to Entra ID.
    ///
    /// This command supports storing (`secret` or `cert`), deleting, and listing
    /// credentials in Himmelblau's encrypted cache.
    ///
    /// These credentials are used to securely query Entra ID for user and group
    /// attributes (such as rfc2307 uid/gid or group memberships).
    #[clap(subcommand)]
    Cred(CredOpt),
    /// Enumerate all users and groups in Entra ID that have `rfc2307` attributes,
    /// and cache their values locally. This addresses the issue where UID/GID
    /// mappings are needed before authentication can succeed, but are normally
    /// only retrievable after login.
    ///
    /// The `--client-id` parameter is optional and must refer to a registered
    /// Entra ID application with `User.Read.All` and `Group.Read.All` permissions.
    /// If omitted, the command will authenticate using the app_id set in your
    /// himmelblau.conf file.
    ///
    /// The `--name` parameter specifies the Entra ID user on whose behalf the token
    /// is requested, enabling delegated access through the specified client application.
    ///
    /// This command can only be executed from an Entra Id enrolled host.
    Enumerate {
        #[clap(short, long)]
        debug: bool,
        #[clap(short = 'D', long = "name")]
        account_id: Option<String>,
        #[clap(long = "client-id")]
        client_id: Option<String>,
    },
    /// Manage Entra ID user accounts, including POSIX attribute assignment and UID mapping.
    #[clap(subcommand)]
    User(UserOpt),
    /// Manage Entra ID groups, including POSIX attribute assignment and GID mapping.
    #[clap(subcommand)]
    Group(GroupOpt),
    /// Manage the static idmapping cache used to map Entra ID accounts to static UID/GID values.
    /// This is useful for migrations from on-prem AD to Entra ID, where existing UID/GID mappings
    /// need to be preserved.
    #[clap(subcommand)]
    Idmap(IdmapOpt),

    /// Acquire Kerberos tickets for an Entra ID principal.
    ///
    /// Authenticates the principal, then sends a dedicated Kinit request to
    /// himmelblaud. On success the daemon loads that principal's tickets into
    /// the calling user's credential cache and writes the related Kerberos
    /// configuration. It does not run normal login actions such as logon
    /// scripts or home-directory setup.
    ///
    /// Requires `enable_kerberos_cache = true`. The principal is an Entra ID
    /// account name or UPN accepted by the configured name mapper.
    ///
    /// Examples:
    ///     aad-tool kinit admin@example.com
    ///     aad-tool kinit --force-reauth admin@example.com
    ///     aad-tool kinit -C admin@example.com
    #[command(verbatim_doc_comment)]
    Kinit {
        #[clap(short, long)]
        debug: bool,
        /// Verbose output. Prints whether the Kinit request succeeded or failed
        /// for the requested principal. Does not print credentials.
        #[clap(short = 'V', long = "verbose")]
        verbose: bool,
        /// Request forwardable tickets.
        ///
        /// Unsupported. The Kinit request cannot set the forwardable ticket flag.
        #[clap(short = 'f', long = "forwardable", conflicts_with = "not_forwardable")]
        forwardable: bool,
        /// Do not request forwardable tickets.
        ///
        /// Unsupported. The Kinit request cannot set the forwardable ticket flag.
        #[clap(short = 'F', long = "not-forwardable", conflicts_with = "forwardable")]
        not_forwardable: bool,
        /// Request proxiable tickets.
        ///
        /// Unsupported MIT kinit compatibility option.
        #[clap(short = 'p', long = "proxiable", conflicts_with = "not_proxiable")]
        proxiable: bool,
        /// Do not request proxiable tickets.
        ///
        /// Unsupported MIT kinit compatibility option.
        #[clap(short = 'P', long = "not-proxiable", conflicts_with = "proxiable")]
        not_proxiable: bool,
        /// Request tickets restricted to local addresses.
        ///
        /// Unsupported MIT kinit compatibility option.
        #[clap(short = 'a', long = "addresses", conflicts_with = "no_addresses")]
        request_addresses: bool,
        /// Request addressless tickets.
        ///
        /// Accepted for command-line compatibility. Himmelblau does not apply
        /// address restrictions, so this flag does not change the request.
        #[clap(
            short = 'A',
            long = "no-addresses",
            conflicts_with = "request_addresses"
        )]
        no_addresses: bool,
        /// Request canonicalization.
        ///
        /// Accepted for MIT kinit command-line compatibility. Himmelblau always
        /// resolves the supplied name through its configured Entra ID mapping.
        #[clap(short = 'C', long = "canonicalize")]
        canonicalize: bool,
        /// Force a full re-authentication (MFA/FIDO/password), bypassing the cached
        /// Hello key.
        #[clap(long)]
        force_reauth: bool,
        /// Do not use the cached Hello key; require an online authentication flow.
        #[clap(long)]
        no_hello_pin: bool,
        /// Unsupported MIT kinit credential cache option.
        #[clap(short = 'c', long = "cache", value_name = "CACHE_NAME")]
        cache: Option<String>,
        /// Unsupported MIT kinit lifetime option.
        #[clap(short = 'l', long = "lifetime", value_name = "LIFETIME")]
        lifetime: Option<String>,
        /// Unsupported MIT kinit renewable lifetime option.
        #[clap(short = 'r', long = "renewable-life", value_name = "LIFETIME")]
        renewable_life: Option<String>,
        /// Unsupported MIT kinit start time option.
        #[clap(short = 's', long = "start-time", value_name = "START_TIME")]
        start_time: Option<String>,
        /// Unsupported MIT kinit service option.
        #[clap(short = 'S', long = "service", value_name = "SERVICE_NAME")]
        service_name: Option<String>,
        /// Unsupported MIT kinit keytab option.
        #[clap(short = 'k', long = "keytab")]
        keytab: bool,
        /// Unsupported MIT kinit client keytab option.
        #[clap(short = 'i', long = "client-keytab", value_name = "KEYTAB")]
        client_keytab: Option<String>,
        /// Unsupported MIT kinit anonymous option.
        #[clap(short = 'n', long = "anonymous")]
        anonymous: bool,
        /// Unsupported MIT kinit enterprise principal option.
        #[clap(short = 'E', long = "enterprise")]
        enterprise: bool,
        /// Unsupported MIT kinit validate option.
        #[clap(short = 'v', long = "validate")]
        validate: bool,
        /// Unsupported MIT kinit renew option.
        #[clap(short = 'R', long = "renew")]
        renew: bool,
        /// Unsupported MIT kinit keytab name option.
        #[clap(short = 't', long = "keytab-file", value_name = "KEYTAB")]
        keytab_file: Option<String>,
        /// Unsupported MIT kinit input credential cache option.
        #[clap(short = 'I', long = "input-cache", value_name = "CACHE_NAME")]
        input_cache: Option<String>,
        /// Unsupported MIT kinit FAST armor cache option.
        #[clap(short = 'T', long = "armor-cache", value_name = "CACHE_NAME")]
        armor_cache: Option<String>,
        /// Unsupported MIT kinit pre-authentication attribute option.
        #[clap(short = 'X', long = "preauth-attr", value_name = "ATTR=VALUE")]
        preauth_attrs: Vec<String>,
        /// Entra ID account name or UPN to authenticate.
        principal: String,
    },
    /// Activate or deactivate Himmelblau's offline breakglass mode.
    ///
    /// This command enables temporary offline password authentication when Azure Entra ID
    /// is unreachable. When invoked, Himmelblau enters a controlled "breakglass" state,
    /// allowing cached Entra ID user passwords to be used for login until the TTL expires.
    ///
    /// Breakglass mode can only be activated if it was previously enabled in
    /// `/etc/himmelblau/himmelblau.conf` under the `[offline_breakglass]` section. If the feature
    /// was disabled, calling this command will have no effect, and no password verifiers
    /// will have been cached.
    ///
    /// Once activated, Himmelblau will:
    ///   - Allow cached Entra ID users to log in using their known password.
    ///   - Automatically exit breakglass mode after the TTL expires or once Entra ID connectivity
    ///     has been restored.
    ///
    /// Use `--ttl` to override the configured duration for this session. The TTL value
    /// accepts a time unit suffix (`m`, `h`, or `d`) and defaults to the value defined in
    /// `himmelblau.conf` if omitted.
    ///
    /// To manually exit breakglass mode before TTL expiry, run:
    ///     aad-tool offline-breakglass --ttl 0
    ///
    /// Examples:
    ///
    ///     # Activate breakglass mode for 2 hours
    ///     aad-tool offline-breakglass --ttl 2h
    ///
    ///     # Force disable breakglass mode immediately
    ///     aad-tool offline-breakglass --ttl 0
    ///
    ///     # Use the configured default TTL (from himmelblau.conf)
    ///     aad-tool offline-breakglass
    ///
    /// Notes:
    ///   - If `[offline_breakglass] enabled = false` in himmelblau.conf, this command will do nothing.
    ///   - Himmelblau will not cache Entra ID password hashes unless offline breakglass has
    ///     been explicitly enabled in advance.
    ///   - This feature should only be used for emergency access during verified outages.
    #[command(verbatim_doc_comment)]
    OfflineBreakglass {
        #[clap(short, long)]
        debug: bool,
        #[clap(long)]
        ttl: Option<String>,
    },
    /// Check that the himmelblaud daemon is online and able to connect correctly to the himmelblaud server.
    Status {
        #[clap(short, long)]
        debug: bool,
    },
    /// Check whether Himmelblau is utilizing the TPM
    Tpm {
        #[clap(short, long)]
        debug: bool,
    },
    /// Show the version of this tool.
    Version {
        #[clap(short, long)]
        debug: bool,
    },
}

#[derive(Debug, clap::Parser)]
#[clap(about = "Himmelblau Management Utility")]
pub struct HimmelblauUnixParser {
    #[clap(subcommand)]
    pub commands: HimmelblauUnixOpt,
}
