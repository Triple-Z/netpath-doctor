// Command netpath-doctor diagnoses the network path of an AI / developer tool
// chain on a machine where several proxies, VPNs and TUN devices coexist.
package main

import (
	"os"
	"runtime/debug"
	"strings"

	"github.com/Triple-Z/netpath-doctor/internal/cli"
)

// defaultCLIVersion mirrors the built-in default of cli.Version. A binary
// installed with "go install ...@vX.Y.Z" has no link-time version stamp, so
// the module version embedded by the Go toolchain is used as a fallback.
const defaultCLIVersion = "0.1.0"

func main() {
	applyModuleVersion()
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}

// applyModuleVersion fills cli.Version from Go's embedded build info when the
// version was not stamped explicitly at link time.
func applyModuleVersion() {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	cli.Version = resolveVersion(cli.Version, info.Main.Version)
}

// resolveVersion picks the version string to display. An explicitly stamped
// version always wins. Otherwise a real module version (as embedded by
// "go install pkg@vX.Y.Z") is used with any leading "v" removed; the "(devel)"
// sentinel produced by local builds is ignored.
func resolveVersion(current, moduleVersion string) string {
	if current != "" && current != defaultCLIVersion {
		return current
	}
	if moduleVersion == "" || moduleVersion == "(devel)" {
		return current
	}
	return strings.TrimPrefix(moduleVersion, "v")
}
