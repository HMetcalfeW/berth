package security

import (
	"fmt"
	"slices"
	"strings"

	"berth.io/berth/internal/config"
)

const (
	// AppArmorProfileDir is the guest directory holding managed AppArmor profiles.
	AppArmorProfileDir = "/etc/apparmor.d"
	// AppArmorProfilePrefix namespaces berth-managed unprivileged userns profiles.
	AppArmorProfilePrefix = "berth-userns-"
	// AppArmorLoaderUnitPath is the guest systemd unit that loads managed userns profiles before k3s.
	AppArmorLoaderUnitPath = "/etc/systemd/system/berth-apparmor-userns.service"

	maxAppArmorNameLen = 64
)

// AppArmorProfile describes a single rendered guest AppArmor userns profile file.
type AppArmorProfile struct {
	Name    string
	Path    string
	Content string
}

// RenderAppArmorProfiles renders deterministic generic Ubuntu 24.04 AppArmor 4.0
// unprivileged userns profile files for spec.Security.AppArmorUsernsProfiles.
// Returns nil, nil when no profiles are configured.
func RenderAppArmorProfiles(spec *config.ClusterSpec) ([]AppArmorProfile, error) {
	if err := validateSpec(spec); err != nil {
		return nil, err
	}
	if len(spec.Security.AppArmorUsernsProfiles) == 0 {
		return nil, nil
	}

	sorted := slices.Clone(spec.Security.AppArmorUsernsProfiles)
	slices.Sort(sorted)

	profiles := make([]AppArmorProfile, 0, len(sorted))
	for _, raw := range sorted {
		if err := validateAppArmorProfileName(raw); err != nil {
			return nil, fmt.Errorf("security.appArmorUsernsProfiles %q: %w", raw, err)
		}
		name := AppArmorProfilePrefix + raw
		profiles = append(profiles, AppArmorProfile{
			Name:    name,
			Path:    AppArmorProfileDir + "/" + name,
			Content: renderUsernsProfileContent(name, raw),
		})
	}
	return profiles, nil
}

// RenderAppArmorLoaderUnit renders the systemd oneshot unit that loads every
// configured AppArmor userns profile before k3s starts. Returns "", nil when no
// profiles are configured.
func RenderAppArmorLoaderUnit(spec *config.ClusterSpec) (string, error) {
	profiles, err := RenderAppArmorProfiles(spec)
	if err != nil {
		return "", err
	}
	if len(profiles) == 0 {
		return "", nil
	}

	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=Load berth-managed AppArmor userns profiles\n")
	b.WriteString("After=local-fs.target apparmor.service\n")
	b.WriteString("Wants=apparmor.service\n")
	b.WriteString("Before=k3s.service\n\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=oneshot\n")
	b.WriteString("RemainAfterExit=yes\n")
	for _, p := range profiles {
		b.WriteString("ExecStart=/sbin/apparmor_parser -r -W ")
		b.WriteString(p.Path)
		b.WriteByte('\n')
	}
	b.WriteString("\n[Install]\n")
	b.WriteString("WantedBy=multi-user.target\n")
	return b.String(), nil
}

func renderUsernsProfileContent(profileName, binaryName string) string {
	return "# Managed by berth; generic AppArmor 4.0 unprivileged userns profile.\n" +
		"abi <abi/4.0>,\n" +
		"include <tunables/global>\n\n" +
		"profile " + profileName + " /{usr/local/bin,usr/bin}/" + binaryName + " flags=(unconfined) {\n" +
		"  userns,\n" +
		"}\n"
}

func validateAppArmorProfileName(name string) error {
	if len(name) == 0 || len(name) > maxAppArmorNameLen {
		return fmt.Errorf("length must be between 1 and %d", maxAppArmorNameLen)
	}
	if strings.Contains(name, "..") {
		return fmt.Errorf("must not contain %q", "..")
	}
	for i := range len(name) {
		c := name[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if isAlphaNum {
			continue
		}
		if i > 0 && (c == '.' || c == '_' || c == '-') {
			continue
		}
		return fmt.Errorf("contains disallowed character %q", c)
	}
	return nil
}
