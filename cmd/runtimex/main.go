// Command runtimex is the RuntimeX binary.
//
// P0 status: only the version command exists. The serve, migrate, policy,
// verify, and mcp subcommands arrive with the milestones that implement them;
// they are deliberately absent rather than stubbed, so that a command which
// exists always does what it says.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
)

// Version is the release version, set at build time with:
//
//	-ldflags "-X main.Version=v0.1.0"
//
// It defaults to "dev" so an unstamped build is identifiable as such rather
// than claiming to be a release. The engine version is recorded in every
// Decision, so a decision can be reproduced against the code that made it.
var Version = "dev"

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "runtimex:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("runtimex", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.Usage = func() {
		fmt.Fprint(out, usage)
	}
	if err := fs.Parse(args); err != nil {
		return err
	}

	if fs.NArg() == 0 {
		fs.Usage()
		return fmt.Errorf("no command given")
	}

	switch cmd := fs.Arg(0); cmd {
	case "version":
		fmt.Fprintf(out, "runtimex %s (%s %s/%s)\n",
			Version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		if bi, ok := debug.ReadBuildInfo(); ok {
			for _, s := range bi.Settings {
				if s.Key == "vcs.revision" {
					fmt.Fprintf(out, "commit %s\n", s.Value)
				}
			}
		}
		return nil
	default:
		fs.Usage()
		return fmt.Errorf("unknown command %q", cmd)
	}
}

const usage = `RuntimeX - the authorization and accountability layer for consequential AI actions.

Usage:
  runtimex <command>

Commands:
  version   Print the build version

`
