// Command netshieldd is the NetShield control-plane daemon.
package main

import (
	"flag"
	"fmt"
	"os"
)

// version is overridden at build time with -ldflags "-X main.version=...".
var version = "dev"

func run(args []string, out *os.File) int {
	fs := flag.NewFlagSet("netshieldd", flag.ContinueOnError)
	showVersion := fs.Bool("version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintln(out, version)
		return 0
	}
	fmt.Fprintln(out, "netshieldd: no services implemented yet")
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}
