{
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.services.mumblersd;
  tomlFormat = pkgs.formats.toml {};

  selfSignedCertPath = "certs/mumblers.crt";
  selfSignedKeyPath = "certs/mumblers.key";

  effectiveCertificate =
    if (cfg.settings ? certificate)
    then cfg.settings.certificate
    else selfSignedCertPath;

  effectivePrivateKey =
    if (cfg.settings ? private_key)
    then cfg.settings.private_key
    else selfSignedKeyPath;

  effectiveSettings =
    cfg.settings
    // {
      certificate = effectiveCertificate;
      private_key = effectivePrivateKey;
    };

  backup = cfg.backup;
  backupScripts = pkgs.runCommand "mumblers-backup-tools" {} ''
    mkdir -p $out
    cp ${../../tools/managed_backup.py} $out/managed_backup.py
    cp ${../../tools/scheduled_backup.py} $out/scheduled_backup.py
  '';
  backupCommand = "${pkgs.python3}/bin/python3 -B ${backupScripts}/scheduled_backup.py";
  generatedToml = tomlFormat.generate "mumblers.toml" effectiveSettings;
in {
  options.services.mumblersd = {
    enable = lib.mkEnableOption "mumblersd (Mumble server daemon)";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ../package.nix {};
      defaultText = "pkgs.callPackage ./nix/package.nix {}";
      description = "The mumblersd package to run.";
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Open the configured TCP/UDP ports in the firewall.";
    };

    generateSelfSignedCerts = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Generate a self-signed certificate into the service StateDirectory
        when no certificate/key exist.
      '';
    };

    automaticRenewal = lib.mkEnableOption "reload TLS when the StateDirectory renewal marker changes";
    backup = {
      enable = lib.mkEnableOption "scheduled encrypted backups (stops the service briefly)";
      calendar = lib.mkOption {
        type = lib.types.str;
        default = "daily";
      };
      keep = lib.mkOption {
        type = lib.types.ints.between 1 365;
        default = 7;
      };
      recipientsFile = lib.mkOption {
        type = lib.types.str;
        default = "";
        description = "External age recipients; no decryption key is loaded.";
      };
    };
    privateConfigFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Absolute runtime path to a private TOML file outside the Nix store. Replaces settings; provision TLS files separately.";
    };

    settings = lib.mkOption {
      type = lib.types.attrs;
      default = {
        bind_host = "127.0.0.1";
        bind_port = 64738;
        udp_bind_port = 64738;
        server_name = "mumblers";
        welcome_text = "Welcome";
        max_bandwidth = 72000;
        allow_anonymous = true;
        default_channel = "Root";
        channels = [];
        # Matches `0x8000_000b_u32 as i32` in the Rust defaults.
        codec_alpha = -2147483637;
        codec_beta = -2147483637;
        codec_prefer_alpha = true;
        enable_opus = true;
      };
      description = ''
        Server configuration written to TOML and passed to `mumblersd serve`.

        Keys correspond to the `ServerConfig` TOML fields (e.g. `bind_host`,
        `bind_port`, `udp_bind_port`, `certificate`, `private_key`).
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = !backup.enable || (cfg.privateConfigFile != null && lib.hasPrefix "/" backup.recipientsFile && !(lib.hasPrefix "/nix/store/" backup.recipientsFile));
        message = "Scheduled backups require privateConfigFile and an external age recipientsFile.";
      }
      {
        assertion = cfg.privateConfigFile == null || (lib.hasPrefix "/" cfg.privateConfigFile && !(lib.hasPrefix "/nix/store/" cfg.privateConfigFile) && !cfg.openFirewall);
        message = "privateConfigFile requires an absolute runtime path and openFirewall = false";
      }
      {
        assertion = !(cfg.settings ? password || cfg.settings ? groups || cfg.settings ? managed_directory);
        message = "Use privateConfigFile for passwords, tokens and managed operation.";
      }
      {
        assertion = cfg.privateConfigFile != null || cfg.generateSelfSignedCerts || ((cfg.settings ? certificate) && (cfg.settings ? private_key));
        message = "services.mumblersd: set services.mumblersd.settings.certificate and services.mumblersd.settings.private_key (or keep generateSelfSignedCerts = true).";
      }
    ];

    networking.firewall = lib.mkIf cfg.openFirewall {
      allowedTCPPorts = [(cfg.settings.bind_port or 64738)];
      allowedUDPPorts = [(cfg.settings.udp_bind_port or (cfg.settings.bind_port or 64738))];
    };

    systemd.timers.mumblersd-backup = lib.mkIf backup.enable {
      wantedBy = ["timers.target"];
      timerConfig = {
        OnCalendar = backup.calendar;
        Persistent = true;
      };
    };
    systemd.services.mumblersd-backup = lib.mkIf backup.enable {
      description = "Offline encrypted mumblersd backup (temporary downtime)";
      path = [pkgs.age pkgs.systemd];
      serviceConfig = {
        Type = "oneshot";
        RuntimeDirectory = "mumblersd-backup";
        RuntimeDirectoryMode = "0700";
        RuntimeDirectoryPreserve = "yes"; # Keep pending recovery across failed jobs.
        StateDirectory = "mumblersd-backups";
        StateDirectoryMode = "0700";
        LoadCredential = "recipients:${backup.recipientsFile}";
        ExecStart = "${backupCommand} --keep ${toString backup.keep}";
        ExecStopPost = "${backupCommand} --resume";
        TimeoutStartSec = "15min";
        TimeoutStopSec = "2min";
        UMask = "0077";
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        RestrictAddressFamilies = ["AF_UNIX"];
        CapabilityBoundingSet = ["CAP_DAC_READ_SEARCH"];
      };
    };
    systemd.services.mumblersd = {
      description = "Mumblers Mumble server daemon";
      after = ["network-online.target"];
      wants = ["network-online.target"];
      wantedBy = ["multi-user.target"];

      preStart = lib.mkBefore (
        if cfg.privateConfigFile != null
        then ''
          ${pkgs.coreutils}/bin/install -m 0600 -T "$CREDENTIALS_DIRECTORY/config" "$STATE_DIRECTORY/mumblers.toml"
        ''
        else ''
          set -euo pipefail

          state_dir="$STATE_DIRECTORY"
          mkdir -p "$state_dir"

          if ${lib.boolToString cfg.generateSelfSignedCerts}; then
            if [ ! -f "$state_dir/${selfSignedCertPath}" ] || [ ! -f "$state_dir/${selfSignedKeyPath}" ]; then
              ${cfg.package}/bin/mumblersd config --init --path "$state_dir/mumblers.toml" --force
            fi
          fi

          ${pkgs.coreutils}/bin/install -m 0600 -T ${generatedToml} "$state_dir/mumblers.toml"
        ''
      );

      serviceConfig = {
        LoadCredential = lib.optional (cfg.privateConfigFile != null) "config:${cfg.privateConfigFile}";
        StateDirectoryMode = "0700";
        Type = "notify";
        NotifyAccess = "main";
        DynamicUser = true;
        StateDirectory = "mumblersd";
        WorkingDirectory = "%S/mumblersd";

        ExecStart = "${cfg.package}/bin/mumblersd serve --config %S/mumblersd/mumblers.toml${lib.optionalString cfg.automaticRenewal " --renewal-marker %S/mumblersd/renewed"}";
        Restart = "on-failure";
        RestartSec = 1;

        CPUQuota = lib.mkDefault "200%";
        MemoryMax = lib.mkDefault "1G";
        TasksMax = lib.mkDefault 128;
        LimitNOFILE = lib.mkDefault 2048;
        CapabilityBoundingSet = "";
        PrivateDevices = true;
        ProtectClock = true;
        ProtectKernelLogs = true;
        RestrictSUIDSGID = true;
        ExecReload = "${pkgs.coreutils}/bin/kill -HUP $MAINPID";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        RestrictRealtime = true;

        # Allow binding to the configured ports and basic filesystem IO.
        RestrictAddressFamilies = ["AF_INET" "AF_INET6" "AF_UNIX"];
        SystemCallFilter = ["@system-service" "~@privileged" "~@resources"];
        UMask = "0077";
      };
    };
  };
}
