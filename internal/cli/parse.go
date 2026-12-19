package cli

import (
	"fmt"
	"strconv"
	"strings"
)

// flagDef describes a single command line flag.
type flagDef struct {
	long  string
	short string
	arg   string // placeholder for the value; empty for boolean flags
	usage string
	set   func(value string) error

	// optValue marks flags whose value may be omitted (for example
	// "--autocomplete URL" means auto mode plus a positional target).
	// acceptNext decides whether the following argument should be consumed as
	// the flag's value when no "=value" was given.
	optValue   bool
	acceptNext func(next string) bool
}

// parseArgs parses GNU-style flags interspersed with positional arguments.
//
// Supported forms:
//
//	--flag value   --flag=value   --bool   --bool=false
//	-f value       -f=value       -fvalue  -f        (short flags, bools may be grouped: -kn)
//
// Everything after "--" is treated as positional.
func parseArgs(args []string, defs []*flagDef) (positional []string, err error) {
	byLong := make(map[string]*flagDef, len(defs))
	byShort := make(map[string]*flagDef, len(defs))
	for _, d := range defs {
		if d.long != "" {
			if _, dup := byLong[d.long]; dup {
				return nil, fmt.Errorf("internal error: duplicate flag --%s", d.long)
			}
			byLong[d.long] = d
		}
		if d.short != "" {
			if _, dup := byShort[d.short]; dup {
				return nil, fmt.Errorf("internal error: duplicate flag -%s", d.short)
			}
			byShort[d.short] = d
		}
	}

	i := 0
	for i < len(args) {
		a := args[i]
		i++

		switch {
		case a == "--":
			positional = append(positional, args[i:]...)
			return positional, nil

		case strings.HasPrefix(a, "--"):
			name, val, hasVal := strings.Cut(a[2:], "=")
			d := byLong[name]
			if d == nil {
				return nil, fmt.Errorf("unknown flag --%s", name)
			}
			switch {
			case d.arg == "":
				if !hasVal {
					val = "true"
				}
			case hasVal:
				// value attached with "="
			case d.optValue:
				if i < len(args) && (d.acceptNext == nil || d.acceptNext(args[i])) {
					val = args[i]
					i++
				}
			default:
				if i >= len(args) {
					return nil, fmt.Errorf("flag --%s requires a value", name)
				}
				val = args[i]
				i++
			}
			if err := d.set(val); err != nil {
				return nil, fmt.Errorf("flag --%s: %w", name, err)
			}

		case strings.HasPrefix(a, "-") && a != "-":
			rest := a[1:]
			for len(rest) > 0 {
				ch := rest[:1]
				rest = rest[1:]
				d := byShort[ch]
				if d == nil {
					return nil, fmt.Errorf("unknown flag -%s", ch)
				}
				if d.arg == "" {
					if err := d.set("true"); err != nil {
						return nil, fmt.Errorf("flag -%s: %w", ch, err)
					}
					continue
				}
				var val string
				switch {
				case len(rest) > 0:
					val = strings.TrimPrefix(rest, "=")
					rest = ""
				case d.optValue:
					if i < len(args) && (d.acceptNext == nil || d.acceptNext(args[i])) {
						val = args[i]
						i++
					}
				default:
					if i >= len(args) {
						return nil, fmt.Errorf("flag -%s requires a value", ch)
					}
					val = args[i]
					i++
				}
				if err := d.set(val); err != nil {
					return nil, fmt.Errorf("flag -%s: %w", ch, err)
				}
			}

		default:
			positional = append(positional, a)
		}
	}
	return positional, nil
}

func parseBool(v string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "t", "true", "yes", "y", "on":
		return true, nil
	case "0", "f", "false", "no", "n", "off":
		return false, nil
	}
	return false, fmt.Errorf("invalid boolean value %q", v)
}

func boolFlag(dst *bool) func(string) error {
	return func(v string) error {
		b, err := parseBool(v)
		if err != nil {
			return err
		}
		*dst = b
		return nil
	}
}

func countFlag(dst *int) func(string) error {
	return func(v string) error {
		b, err := parseBool(v)
		if err != nil {
			return err
		}
		if b {
			*dst++
		}
		return nil
	}
}

// negBoolFlag sets *dst to the opposite of the parsed boolean, for flags such
// as --no-full-url that turn off a default-on behaviour.
func negBoolFlag(dst *bool) func(string) error {
	return func(v string) error {
		b, err := parseBool(v)
		if err != nil {
			return err
		}
		*dst = !b
		return nil
	}
}

func stringFlag(dst *string) func(string) error {
	return func(v string) error {
		*dst = v
		return nil
	}
}

// optionalStringFlag records whether the flag was explicitly provided, even if
// the provided value is the empty string.
func optionalStringFlag(dst **string) func(string) error {
	return func(v string) error {
		val := v
		*dst = &val
		return nil
	}
}

func intFlag(dst *int) func(string) error {
	return func(v string) error {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid integer %q", v)
		}
		*dst = n
		return nil
	}
}

func sliceFlag(dst *[]string) func(string) error {
	return func(v string) error {
		*dst = append(*dst, v)
		return nil
	}
}
