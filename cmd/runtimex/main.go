// Command runtimex is the RuntimeX binary.
//
// Commands are added only when the capability behind them exists. A command
// that is present always does what it says.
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
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "runtimex:", err)
		os.Exit(1)
	}
}

func run(args []string, out, errOut io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(out, usage)
		return fmt.Errorf("no command given")
	}

	switch cmd := args[0]; cmd {
	case "version":
		return cmdVersion(out)
	case "serve":
		return cmdServe(args[1:], out, errOut)
	case "verify":
		return cmdVerify(args[1:], out)
	case "anchor":
		return cmdAnchor(args[1:], out)
	case "keygen":
		return cmdKeygen(args[1:], out)
	case "admin":
		return cmdAdmin(args[1:], os.Stdin, out)
	case "mcp":
		return cmdMCP(args[1:], os.Stdin, out, errOut)
	case "dashboard":
		return cmdDashboard(args[1:], out)
	case "policy":
		return cmdPolicy(args[1:], out)
	case "help", "-h", "--help":
		fmt.Fprint(out, usage)
		return nil
	default:
		fmt.Fprint(out, usage)
		return fmt.Errorf("unknown command %q", cmd)
	}
}

func cmdVersion(out io.Writer) error {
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
}

func newFlagSet(name string, out io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(out)
	return fs
}

const usage = `RuntimeX - the authorization and accountability layer for consequential AI actions.

Usage:
  runtimex <command> [flags]

Commands:
  serve     Run the enforcement gateway
  verify    Independently verify a decision evidence chain
  anchor    Publish external anchors committing to the evidence chain
  keygen    Generate an Ed25519 anchor signing keypair
  admin     Provision keys, subjects, tools, grants and secrets
  mcp       Proxy an MCP server through RuntimeX (pin, run)
  dashboard Serve the read-only operator dashboard
  policy    Compile and lint policy packs
  version   Print the build version

Run "runtimex <command> -h" for command flags.
`
