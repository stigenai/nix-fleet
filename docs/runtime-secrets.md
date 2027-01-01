# Runtime secret migration (F01 / F04)

These options are opt-in. No host settings, listener defaults, existing Dolt
accounts, passwords, or grants are changed by this migration automatically.
Legacy inline passwords and webhook secrets are still supported.
Local users can read inline secrets in Nix store artifacts.

Provision runtime files through the existing encrypted-secret mechanism or
another trusted process. Use string paths (e.g. `"/run/private/key"`), never Nix
path literals, `builtins.readFile`, or managed-file `text`/`source` containing
plaintext secrets. Keep parent directories private and owned by the intended
administrator. Do not point these options into the Nix store.

## Dolt

For an existing authenticated host such as gti, preserve its SQL accounts and
passwords. First verify that the intended accounts already have the necessary
SQL and `CLONE_ADMIN` grants. Then opt out of legacy provisioning:

```nix
nixfleet.modules.dolt = {
  enable = true;
  provisionRemoteRoot = false;
  serverConfigFile = "/run/private/dolt-server.yaml";
  password = "";
};
```

`serverConfigFile` is a complete, externally provisioned Dolt YAML configuration,
readable by the Dolt service user only (e.g. 0600 dolt:dolt). It replaces all
generated YAML settings, including user, listener, behavior, data_dir, cfg_dir,
and remotesapi. Keep data_dir/cfg_dir consistent with the module's `dataDir` and
preserve the current ports/listener/authentication settings during migration.
The module still manages the Unix account, directory, and service. If runtime
files are provisioned at boot, arrange provisioning before dolt-server starts.
No runtime YAML file is created or overwritten by this module.

With legacy provisioning enabled, **new** `root@%` receives the configured
legacy password. `CREATE USER IF NOT EXISTS` never resets an existing password,
including an existing empty password. The default empty password and network
listener remain unchanged for compatibility. Disabling provisioning neither
revokes grants nor deletes accounts. Existing passwordless remote accounts need
an explicit owner-managed migration; this change does not silently secure them.

## Skipped PKI subcase

F04's PKI subcase was not confirmed reachable against the current core module.
Importing `modules/pki.nix` fails because `nixfleet.environment` is undeclared.
After experimentally removing that blocker, the default-disabled rotation hook
still emits the undeclared `nixfleet.hooks.pre-cert-reload` option. Enabled
rotation also uses a unit schema incompatible with the core text-unit option.
No PKI option, profile, or rotation changes are included in this fix.

## Pull-mode webhook

Deploy a nixfleet binary containing `pull-mode webhook-signature` before opting
in. Provision a root-only key file on each destination, then use either:

```nix
nixfleet.pullMode.webhook = {
  url = "https://example.invalid/hook";
  secretFile = "/run/private/webhook-key";
  secret = null;
};
```

Or install pull mode with `--webhook-secret-file /run/private/webhook-key`
instead of `--webhook-secret`. The flag is a **remote** path; the installer does
not read or transfer its contents. Use a persistent file or arrange boot-time
provisioning before the pull timer runs.

The signer reads the key at notification time and accepts payload bytes on
stdin. Only the path and HMAC signature appear in arguments. If the signer
fails, the script logs `WARNING: webhook signer failed, notification not sent`.
The script skips that webhook and continues the pull.
Key bytes are used verbatim: do not add a trailing newline unless it is part of
the receiver's key.

In legacy inline mode, the pull script keeps the key out of process arguments on
the host. `nixfleet pull-mode install` installs the script with mode 0700.
The Nix-generated script includes `webhook.secret` in the Nix store.
Use `webhook.secretFile` to keep the key out of that script.

If the inline signer fails, the script does not send the notification. It logs
`WARNING: webhook signer failed, notification not sent` and the pull continues.

Run `nixfleet pull-mode install` again with the updated binary on hosts with an older CLI-installed script.
Review who could read the old script or Nix store artifacts.
Rotate exposed keys and coordinate cleanup of old artifacts.
