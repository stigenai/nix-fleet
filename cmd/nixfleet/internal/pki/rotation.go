package pki

import (
	"fmt"
	"regexp"
)

var (
	systemdServicePath = regexp.MustCompile(`^/[A-Za-z0-9/._+@=:-]*$`)
	systemdUnitName    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:@-]*$`)
	// No backslash: at the end of a line, systemd joins the next line to it.
	systemdSchedule = regexp.MustCompile(`^[A-Za-z0-9*@][A-Za-z0-9 *:,./~@+_-]*$`)
)

// SystemdService returns the service unit if all paths contain only supported characters.
func SystemdService(nixfleetPath, configFile, pkiDir string, identities []string) (string, error) {
	if !systemdServicePath.MatchString(nixfleetPath) {
		return "", fmt.Errorf("unsupported executable path %q", nixfleetPath)
	}
	if !systemdServicePath.MatchString(pkiDir) {
		return "", fmt.Errorf("unsupported --pki-dir path %q", pkiDir)
	}
	identityArgs := ""
	for _, id := range identities {
		if !systemdServicePath.MatchString(id) {
			return "", fmt.Errorf("unsupported --identity path %q", id)
		}
		identityArgs += fmt.Sprintf(" --identity %s", id)
	}

	configArg := ""
	if configFile != "" {
		if !systemdServicePath.MatchString(configFile) {
			return "", fmt.Errorf("unsupported --config path %q", configFile)
		}
		configArg = fmt.Sprintf(" --config %s", configFile)
	}

	return fmt.Sprintf(`[Unit]
Description=NixFleet PKI Certificate Rotation
Documentation=https://github.com/nixfleet/nixfleet
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=%s pki renew --pki-dir %s%s%s
# Run as root to access age identity files
User=root
# Prevent accidental exposure of secrets
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=%s

[Install]
WantedBy=multi-user.target
`, nixfleetPath, pkiDir, identityArgs, configArg, pkiDir), nil
}

// SystemdTimer returns the systemd timer unit content
func SystemdTimer(onCalendar string) (string, error) {
	if onCalendar == "" {
		onCalendar = "daily" // Default: run once per day
	}
	if !systemdSchedule.MatchString(onCalendar) {
		return "", fmt.Errorf("unsupported --schedule %q", onCalendar)
	}

	return fmt.Sprintf(`[Unit]
Description=NixFleet PKI Certificate Rotation Timer
Documentation=https://github.com/nixfleet/nixfleet

[Timer]
OnCalendar=%s
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
`, onCalendar), nil
}

// SystemdUnitPaths returns the paths for the systemd units
func SystemdUnitPaths(unitName string) (servicePath, timerPath string, err error) {
	if !systemdUnitName.MatchString(unitName) {
		return "", "", fmt.Errorf("unsupported --unit-name %q", unitName)
	}
	servicePath = fmt.Sprintf("/etc/systemd/system/%s.service", unitName)
	timerPath = fmt.Sprintf("/etc/systemd/system/%s.timer", unitName)
	return servicePath, timerPath, nil
}
