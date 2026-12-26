package harbor

import (
	"regexp"
	"strings"
)

// ADBInvocation is the result of parsing an adb command line's global flags.
type ADBInvocation struct {
	Serial      string
	TransportID string
	UseUSB      bool
	UseEmulator bool
	Command     string
	// Rest holds the arguments after Command (e.g. the shell command line).
	Rest []string
}

// Global adb flags that consume a value.
var valueFlags = map[string]bool{
	"-s": true, "-t": true, "-H": true, "-P": true, "-L": true,
	"--one-device": true,
}

// Commands that never target a specific device and pass straight through.
var devicelessCmds = map[string]bool{
	"": true, "help": true, "--help": true, "version": true, "--version": true,
	"devices": true, "start-server": true, "kill-server": true,
	"connect": true, "disconnect": true, "pair": true, "mdns": true,
	"keygen": true, "reconnect": true, "host-features": true,
	// Answered by the adb server without touching the device.
	"get-state": true, "get-serialno": true, "get-devpath": true,
}

func ParseInvocation(args []string) ADBInvocation {
	inv := ADBInvocation{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			inv.Command = a
			inv.Rest = args[i+1:]
			break
		}
		switch {
		case a == "-s" && i+1 < len(args):
			inv.Serial = args[i+1]
			i++
		case a == "-t" && i+1 < len(args):
			inv.TransportID = args[i+1]
			i++
		case a == "-d":
			inv.UseUSB = true
		case a == "-e":
			inv.UseEmulator = true
		case valueFlags[a] && i+1 < len(args):
			i++
		}
	}
	return inv
}

func (inv ADBInvocation) NeedsDevice() bool {
	return !devicelessCmds[inv.Command]
}

// IsExemptReadOnly mirrors the proxy's read-only exemption for shim-side
// shell/exec-out invocations, so `adb shell getprop ...` is instant at both
// layers even while another session holds the device.
func (inv ADBInvocation) IsExemptReadOnly(prefixes []string) bool {
	if inv.Command != "shell" && inv.Command != "exec-out" {
		return false
	}
	return isReadOnlyCommand(strings.Join(inv.Rest, " "), prefixes)
}

// harmlessRedirect matches, at a ">", the redirections that cannot write to a
// file: to /dev/null, or to the other output.
var harmlessRedirect = regexp.MustCompile(`^>(?:[ \t]*/dev/null|&[12])(?:[\s;|&]|$)`)

// outputFilters only read their input, so they are fine in a pipe after a
// read-only command ("dumpsys battery | grep level").
var outputFilters = map[string]bool{
	"grep": true, "head": true, "tail": true, "wc": true, "cut": true, "tr": true,
	"sort": true, "true": true,
}

// queryOnly commands read when used alone, but change the device when given a
// value ("wm size 1080x1920").
var queryOnly = map[string]bool{"wm size": true, "wm density": true}

// isReadOnlyCommand reports whether every part of a device shell command line
// is on the read-only list. Looking at the start alone would let
// "getprop x; input tap 1 2" run on a phone another session holds.
func isReadOnlyCommand(cmd string, prefixes []string) bool {
	if strings.TrimSpace(cmd) == "" {
		return false // interactive shell
	}
	parts, ok := splitShell(cmd)
	if !ok {
		return false
	}
	for _, part := range parts {
		if part != "" && !isReadOnlyPart(part, prefixes) {
			return false
		}
	}
	return true
}

func isReadOnlyPart(part string, prefixes []string) bool {
	for _, p := range prefixes {
		rest, found := strings.CutPrefix(part, p)
		if !found {
			continue
		}
		if queryOnly[p] {
			if rest == "" {
				return true
			}
			continue
		}
		// Whole words only: "echo=1 input tap 1 2" runs input.
		if rest == "" || strings.HasSuffix(p, " ") || rest[0] == ' ' || rest[0] == '\t' {
			return true
		}
	}
	words := strings.Fields(part)
	if len(words) == 0 || !outputFilters[words[0]] {
		return false
	}
	if words[0] == "sort" { // -o writes to a file
		if strings.ContainsAny(part, "'\"\\${*?[") {
			return false
		}
		for _, w := range words[1:] {
			if strings.HasPrefix(w, "-") && strings.Contains(w, "o") {
				return false
			}
		}
	}
	return true
}

// splitShell cuts a command line at its unquoted operators and drops harmless
// redirections. ok is false for anything that could hide another command or
// write to a file (substitution, functions, subshells, redirection) and for
// syntax not understood here; such a command then simply takes a lease.
func splitShell(cmd string) (parts []string, ok bool) {
	var part strings.Builder
	quote := byte(0)
	flush := func() {
		parts = append(parts, strings.Trim(part.String(), " \t"))
		part.Reset()
	}
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		next := byte(0)
		if i+1 < len(cmd) {
			next = cmd[i+1]
		}
		if quote == '\'' {
			if c == '\'' {
				quote = 0
			}
			part.WriteByte(c)
			continue
		}
		switch {
		case c == '\\':
			if next == 0 || next == '\n' {
				return nil, false
			}
			part.WriteByte(c)
			part.WriteByte(next)
			i++
			continue
		case c == '`', c == '$' && strings.IndexByte("({[", next) >= 0 && next != 0:
			return nil, false
		case quote == '"':
			if c == '"' {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '$' && (next == '\'' || next == '"'): // other quoting rules
			return nil, false
		case strings.IndexByte("()<#", c) >= 0:
			return nil, false
		case c == '>':
			m := harmlessRedirect.FindString(cmd[i:])
			if m == "" {
				return nil, false
			}
			// Drop the number in front ("2>") and the redirection itself.
			if t := part.String(); len(t) >= 2 && (t[len(t)-1] == '1' || t[len(t)-1] == '2') && (t[len(t)-2] == ' ' || t[len(t)-2] == '\t') {
				part.Reset()
				part.WriteString(t[:len(t)-1])
			}
			i += strings.LastIndexAny(m, "l12") // last character of the target
			part.WriteByte(' ')
			continue
		case strings.IndexByte(";|&\n", c) >= 0:
			flush()
			continue
		}
		part.WriteByte(c)
	}
	flush()
	return parts, quote == 0
}
