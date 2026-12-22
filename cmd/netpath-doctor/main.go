// Command netpath-doctor diagnoses the network path of an AI / developer tool
// chain on a machine where several proxies, VPNs and TUN devices coexist.
package main

import (
	"os"

	"github.com/Triple-Z/netpath-doctor/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
