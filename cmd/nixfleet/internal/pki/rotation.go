package pki

import "fmt"

// SystemdService returns the systemd service unit content
func SystemdService(nixfleetPath, pkiDir string, identities, recipients []string) string {
	identityArgs := ""
	for _, id := range identities {
		identityArgs += fmt.Sprintf(" --identity %s", id)
	}

	recipientArgs := ""
	for _, recipient := range recipients {
		recipientArgs += fmt.Sprintf(" --recipient %s", recipient)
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
`, nixfleetPath, pkiDir, identityArgs, recipientArgs, pkiDir)
}

// SystemdTimer returns the systemd timer unit content
func SystemdTimer(onCalendar string) string {
	if onCalendar == "" {
		onCalendar = "daily" // Default: run once per day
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
`, onCalendar)
}

// SystemdUnitPaths returns the paths for the systemd units
func SystemdUnitPaths(unitName string) (servicePath, timerPath string) {
	servicePath = fmt.Sprintf("/etc/systemd/system/%s.service", unitName)
	timerPath = fmt.Sprintf("/etc/systemd/system/%s.timer", unitName)
	return
}
