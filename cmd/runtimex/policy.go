package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	"github.com/chrisokeke147/runtimex/internal/enforcement/policy"
)

// cmdPolicy compiles and lints policy packs.
//
// Printing the generated Cedar is a deliberate feature, not a debug aid: an
// auditor comparing the YAML a team wrote against the Cedar RuntimeX actually
// evaluates is a meaningful review step, and it keeps the compiler honest.
func cmdPolicy(args []string, out io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(out, policyUsage)
		return fmt.Errorf("policy: no subcommand given")
	}
	switch args[0] {
	case "compile":
		return policyCompile(args[1:], out, true)
	case "lint":
		return policyCompile(args[1:], out, false)
	case "fields":
		for _, f := range policy.SupportedFields() {
			fmt.Fprintln(out, f)
		}
		return nil
	default:
		fmt.Fprint(out, policyUsage)
		return fmt.Errorf("policy: unknown subcommand %q", args[0])
	}
}

func policyCompile(args []string, out io.Writer, showCedar bool) error {
	fs := newFlagSet("policy", out)
	dirs := fs.String("packs", "policies", "directory to search for policy packs")
	if err := fs.Parse(args); err != nil {
		return err
	}

	paths, err := findPacks(*dirs)
	if err != nil {
		return err
	}
	if len(paths) == 0 {
		return fmt.Errorf("policy: no packs found under %s", *dirs)
	}

	var packs []policy.Pack
	for _, p := range paths {
		data, err := os.ReadFile(filepath.Clean(p))
		if err != nil {
			return fmt.Errorf("policy: cannot read %s: %w", p, err)
		}
		pack, err := policy.ParsePack(data)
		if err != nil {
			return fmt.Errorf("policy: %s: %w", p, err)
		}
		fmt.Fprintf(out, "loaded %-52s %s@%d (%d rules)\n",
			p, pack.Metadata.Name, pack.Metadata.Version, len(pack.Rules))
		packs = append(packs, pack)
	}

	engine, err := policy.NewEngine(packs...)
	if err != nil {
		return err
	}

	fmt.Fprintf(out, "\nbundle digest %s\nrules         %d\n",
		engine.Bundle().Digest(), engine.Bundle().RuleCount())

	warnings := engine.Lint()
	if len(warnings) > 0 {
		fmt.Fprintf(out, "\nlint warnings (%d):\n", len(warnings))
		for _, w := range warnings {
			fmt.Fprintf(out, "  - %s\n", w)
		}
	} else {
		fmt.Fprintln(out, "\nlint: no warnings")
	}

	if showCedar {
		fmt.Fprintln(out, "\n--- generated Cedar ---")
		fmt.Fprintln(out, engine.Bundle().CedarSource())
	}
	return nil
}

func findPacks(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if ext := filepath.Ext(path); ext == ".yaml" || ext == ".yml" {
			out = append(out, filepath.ToSlash(path))
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("policy: cannot search %s: %w", root, err)
	}
	sort.Strings(out)
	return out, nil
}

const policyUsage = `Usage:
  runtimex policy compile [-packs DIR]   Compile packs and print the generated Cedar
  runtimex policy lint    [-packs DIR]   Compile packs and report lint warnings
  runtimex policy fields                 List the policy field paths RuntimeX supports
`
