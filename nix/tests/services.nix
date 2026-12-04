# Evaluation fixture consumed by scripts/test_nixos_services.py; no packages are built.
{
  nixpkgs ? <nixpkgs>,
  chromiumEnable ? null,
  tpmEnabled ? true,
  tcti ? "device:/dev/tpmrm0",
  tssGroup ? "tss",
  pinPath ? "/var/lib/himmelblaud/hsm-pin",
  tryUnseal ? false,
  dropInTarget ? "himmelblau/himmelblau.conf.d/90-test.conf",
  customPinentry ? false,
  shell ? null,
  emptyCorePackages ? false,
  loginIntegration ? "integrated",
}:
let
  pkgs = import nixpkgs { };
  evaluated = import (pkgs.path + "/nixos/lib/eval-config.nix") {
    system = builtins.currentSystem;
    modules = [
      ../modules/himmelblau.nix
      {
        services.himmelblau = {
          enable = true;
          daemonPackage = pkgs.emptyDirectory;
          aadToolPackage = pkgs.writeShellScriptBin "aad-tool" "";
          ssoPackage = pkgs.emptyDirectory;
          brokerPackage = pkgs.emptyDirectory;
          pinentryPackage = pkgs.lib.mkIf customPinentry pkgs.pinentry-qt;
          pamPackage = pkgs.emptyDirectory // { lib = pkgs.emptyDirectory; };
          nssPackage = pkgs.emptyDirectory;
          settings = {
            login_integration = loginIntegration;
            tpm_tcti_name = tcti;
            hsm_pin_path = pinPath;
          } // pkgs.lib.optionalAttrs (shell != null) { inherit shell; };
          tryUnsealFlag = tryUnseal;
        };
        security.tpm2 = {
          enable = tpmEnabled;
          inherit tssGroup;
        };
        programs.chromium = pkgs.lib.mkIf (chromiumEnable != null) {
          enable = chromiumEnable;
        };
        environment.corePackages = pkgs.lib.mkIf emptyCorePackages (pkgs.lib.mkForce [ ]);
        environment.etc."fixture-drop-in" = {
          target = dropInTarget;
          text = ''
            [global]
            logon_script = /run/current-system/sw/bin/false
          '';
        };
      }
    ];
  };
  cfg = evaluated.config;
in
{
  version = cfg.systemd.package.version;
  firefoxPolicies = {
    extensions = cfg.programs.firefox.policies.Extensions or null;
    extensionSettings = pkgs.lib.filterAttrs (
      id: _: id == "linux-entra-sso@example.com"
    ) (cfg.programs.firefox.policies.ExtensionSettings or { });
  };
  nscdEnabled = cfg.services.nscd.enable;
  hsmPinPath = cfg.services.himmelblau.settings.hsm_pin_path;
  restartTriggers = {
    daemon = map toString cfg.systemd.services.himmelblaud.restartTriggers;
    tasks = map toString cfg.systemd.services.himmelblaud-tasks.restartTriggers;
  };
  defaultShell = cfg.services.himmelblau.settings.shell;
  bashPackage = toString pkgs.bashInteractive;
  systemPackages = map toString cfg.environment.systemPackages;
  allowedShells = cfg.environment.etc.shells.text;
  corePackages = map toString cfg.environment.corePackages;
  tmpfilesRules = cfg.systemd.tmpfiles.rules;
  chromiumPolicies = pkgs.lib.genAttrs [
    "chromium/policies/managed/default.json"
    "opt/chrome/policies/managed/default.json"
  ] (path: cfg.environment.etc.${path}.text or null);
  warnings = cfg.warnings;
  assertions = map (assertion: assertion.message) (
    builtins.filter (assertion: !assertion.assertion) cfg.assertions
  );
  # Independent paths for projecting packaged commands and NixOS's environment.
  paths = {
    daemon = toString cfg.services.himmelblau.daemonPackage;
    aadTool = toString cfg.services.himmelblau.aadToolPackage;
    broker = toString cfg.services.himmelblau.brokerPackage;
    brokerTools = map toString [
      pkgs.pinentry-gnome3
      pkgs.xdg-utils
    ];
    customPinentry = toString pkgs.pinentry-qt;
    config = toString cfg.environment.etc."himmelblau/himmelblau.conf".source;
    dropIn = toString cfg.environment.etc."fixture-drop-in".source;
    dropInTarget = cfg.environment.etc."fixture-drop-in".target;
    localeArchive = "${cfg.i18n.glibcLocales}/lib/locale/locale-archive";
    timezone = "${pkgs.tzdata}/share/zoneinfo";
    nssModules = cfg.system.nssModules.path;
    defaultTools = map toString [
      pkgs.coreutils
      pkgs.findutils
      pkgs.gnugrep
      pkgs.gnused
      pkgs.systemd
    ];
    initializerTools = map toString [
      pkgs.coreutils
      pkgs.gnugrep
      pkgs.openssl
      pkgs.systemd
      pkgs.tpm2-tools
    ];
    tasksTools = map toString [
      pkgs.shadow
      pkgs.bash
      pkgs.util-linux
    ];
  };
  units = pkgs.lib.mapAttrs (name: unit: unit.text) (
    pkgs.lib.filterAttrs (name: unit: pkgs.lib.hasPrefix "himmelblau" name) cfg.systemd.units
  );
  userUnits = pkgs.lib.mapAttrs (name: unit: unit.text) (
    pkgs.lib.filterAttrs (name: unit: pkgs.lib.hasPrefix "himmelblau" name) cfg.systemd.user.units
  );
  pamLoginAuthModules = pkgs.lib.mapAttrs (name: rule: rule.modulePath) (
    pkgs.lib.filterAttrs (
      name: rule: pkgs.lib.hasPrefix "himmelblau" name
    ) cfg.security.pam.services.login.rules.auth
  );
  loginIntegration = {
    nss = builtins.filter (name: name == "himmelblau") cfg.system.nssDatabases.passwd;
    pam = pkgs.lib.mapAttrs (_: service: {
      auth = builtins.attrNames service.rules.auth;
      account = builtins.attrNames service.rules.account;
      session = builtins.attrNames service.rules.session;
      password = builtins.attrNames service.rules.password;
    }) cfg.security.pam.services;
  };
}
