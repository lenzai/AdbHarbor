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

// quietRedirect matches the two redirections that cannot write to a file.
var quietRedirect = regexp.MustCompile(`2>(/dev/null|&1)(\s|[;|&]|$)`)

// outputFilters only read their input, so they are fine after a read-only
// command ("dumpsys battery | grep level").
var outputFilters = map[string]bool{
	"grep": true, "head": true, "tail": true, "wc": true, "cut": true, "tr": true,
}

// isReadOnlyCommand reports whether every part of a device shell command line
// is on the read-only list. Looking at the start alone would let
// "getprop x; input tap 1 2" run on a phone another session holds.
//
// It does not parse quotes: an operator inside quotes also splits the line.
// That errs on the safe side, as the command then simply takes a lease.
func isReadOnlyCommand(cmd string, prefixes []string) bool {
	cmd = quietRedirect.ReplaceAllString(cmd, "$2")
	if strings.ContainsAny(cmd, "<>`") || strings.Contains(cmd, "$(") || strings.Contains(cmd, "${") {
		return false
	}
	if strings.TrimSpace(cmd) == "" {
		return false // interactive shell
	}
	for {
		i := strings.IndexAny(cmd, ";|&\n")
		part := cmd
		if i >= 0 {
			part = cmd[:i]
		}
		if part = strings.TrimSpace(part); part != "" && !hasReadOnlyStart(part, prefixes) {
			return false
		}
		if i < 0 {
			return true
		}
		cmd = cmd[i+1:]
	}
}

func hasReadOnlyStart(part string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(part, p) {
			return true
		}
	}
	return outputFilters[strings.Fields(part)[0]]
}
