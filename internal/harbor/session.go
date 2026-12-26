package harbor

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// DetectSession derives a stable session key for the calling agent.
//
// Priority: explicit env override, then a walk up the process tree looking
// for a known agent process (each Claude/Codex/etc. session is one
// long-lived process, while the shells it spawns per command are ephemeral).
// The nearest matching ancestor gives "name-pid", which stays stable across
// every command that agent runs and differs between two agents even of the
// same kind. Fallback: the nearest durable ancestor (skipping ephemeral adb
// clients, short-lived shells and helpers such as timeout). A script started
// by launchd has no such ancestor: the shell running the script is the key.
func DetectSession(cfg *Config) string {
	s, _ := DetectSessionObserver(cfg)
	return s
}

// DetectSessionForPID walks the process tree from pid (inclusive) looking
// for a known agent process; used both by the shim (from its parent) and by
// the ADB server proxy (from the connecting client's pid).
func DetectSessionForPID(pid int, cfg *Config) string {
	s, _ := classifyPID(pid, cfg)
	return s
}

// classifyPID resolves the session key for a process and whether it belongs
// to an observer tool (scrcpy and friends). The walk checks each ancestor
// against both lists; the NEAREST match wins, so scrcpy spawned by an agent
// is still an observer.
func classifyPID(pid int, cfg *Config) (session string, observer bool) {
	cur := pid
	for depth := 0; depth < 25 && cur > 1; depth++ {
		name, ppid, ok := psInfo(cur)
		if !ok {
			break
		}
		if isObserverProc(name, cfg.ObserverProcs) {
			return fmt.Sprintf("%s-%d", name, cur), true
		}
		if matchesAgent(name, cfg.AgentProcs) {
			return fmt.Sprintf("%s-%d", name, cur), false
		}
		cur = ppid
	}
	// No agent ancestor: key on the nearest durable ancestor, skipping
	// ephemeral adb clients and short-lived shells.
	cur = pid
	// script is the session key of the shell found so far, child its pid, and
	// shell the pid of its parent.
	script, child, shell := "", 0, 0
	for depth := 0; depth < 25; depth++ {
		name, ppid, ok := psInfo(cur)
		if !ok {
			break
		}
		if isSessionRoot(cur, name) {
			if script != "" {
				return script, false
			}
			return fmt.Sprintf("pid-%d", pid), false
		}
		if !isEphemeralSessionProc(name) {
			return fmt.Sprintf("%s-%d", name, cur), false
		}
		if isShell(name) {
			// The nearest shell, or the one it is a subshell of: "( adb ... )"
			// and "adb ... &" fork a shell with the same command line. A script
			// started by another script keeps its own name.
			if shell == 0 || cur == shell && sameCommand(cur, child) {
				script, child = fmt.Sprintf("%s-%d", name, cur), cur
				shell = ppid
			}
		}
		if ppid <= 0 || ppid == cur {
			break
		}
		cur = ppid
	}
	return fmt.Sprintf("pid-%d", pid), false
}

func isEphemeralSessionProc(name string) bool {
	switch name {
	case "adb", "timeout", "gtimeout", "time", "xargs":
		return true
	default:
		return isShell(name)
	}
}

func isShell(name string) bool {
	return name == "sh" || name == "bash" || name == "zsh"
}

func isSessionRoot(pid int, name string) bool {
	return pid == 1 || name == "launchd"
}

// DetectSessionObserver is DetectSession plus the observer flag for the
// calling context (shim): observer commands must not take leases.
func DetectSessionObserver(cfg *Config) (string, bool) {
	if v := os.Getenv("ADB_HARBOR_SESSION"); v != "" {
		return sanitizeKey(v), false
	}
	if v := os.Getenv("CLAUDE_SESSION_ID"); v != "" {
		if len(v) > 8 {
			v = v[:8]
		}
		return "claude-" + sanitizeKey(v), false
	}
	return classifyPID(os.Getppid(), cfg)
}

// HolderDesc is the human-readable owner label shown to other sessions.
func HolderDesc(session string) string {
	wd, err := os.Getwd()
	if err != nil {
		return session
	}
	return fmt.Sprintf("%s (%s)", session, filepath.Base(wd))
}

// psInfoHook is set by tests to stub the process tree.
var psInfoHook func(pid int) (name string, ppid int, ok bool)

func psInfo(pid int) (name string, ppid int, ok bool) {
	if psInfoHook != nil {
		return psInfoHook(pid)
	}
	out, err := exec.Command("ps", "-o", "ppid=,comm=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return "", 0, false
	}
	line := strings.TrimSpace(string(out))
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return "", 0, false
	}
	ppid, err = strconv.Atoi(fields[0])
	if err != nil {
		return "", 0, false
	}
	comm := strings.Join(fields[1:], " ")
	name = strings.ToLower(filepath.Base(comm))
	return name, ppid, true
}

// sameCommand reports whether two processes have the same command line, as a
// shell and its subshell do. Two "bash -s" also match; that is rare.
func sameCommand(a, b int) bool {
	args := psArgs(a)
	return args != "" && args == psArgs(b)
}

// psArgsHook is set by tests, like psInfoHook.
var psArgsHook func(pid int) string

func psArgs(pid int) string {
	if psArgsHook != nil {
		return psArgsHook(pid)
	}
	out, _ := exec.Command("ps", "-ww", "-o", "args=", "-p", strconv.Itoa(pid)).Output()
	return strings.TrimSpace(string(out))
}

// scriptOf names the script behind a session called after its Python
// interpreter ("python-123") with its folder, "billing/collect.py", or returns "". It is only for the label people
// see: the session key must not depend on a lookup that can fail. No other
// argument is used, since those can be private.
func scriptOf(session string) string {
	i := strings.LastIndex(session, "-")
	if i < 0 || !strings.HasPrefix(session, "python") {
		return ""
	}
	pid, err := strconv.Atoi(session[i+1:])
	if err != nil {
		return ""
	}
	args := strings.Fields(psArgs(pid))
	// A path with spaces cannot be told apart here: no name then.
	if len(args) < 2 || !strings.HasPrefix(strings.ToLower(filepath.Base(args[0])), "python") {
		return ""
	}
	for i := 1; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-W" || a == "-X":
			i++ // its value
		case strings.HasPrefix(a, "--"):
		case strings.HasPrefix(a, "-"):
			// "-c code", "-m module" or "-" (stdin), also joined: "-Ic"
			if a == "-" || a[1] != 'W' && a[1] != 'X' && strings.ContainsAny(a, "cm") {
				return ""
			}
		default:
			return scriptLabel(a, pid)
		}
	}
	return ""
}

// commonFolders say little about whose script it is.
var commonFolders = map[string]bool{
	"app": true, "apps": true, "bin": true, "cmd": true, "code": true, "cron": true,
	"job": true, "jobs": true, "lib": true, "libs": true, "main": true, "packages": true,
	"python": true, "script": true, "scripts": true, "src": true, "task": true, "tasks": true,
	"test": true, "tests": true, "tool": true, "tools": true, "util": true, "utils": true,
}

// scriptLabel is the script's file name and the folder it is in, and one more
// folder when that one has a common name: "billing/scripts/run.py". A relative
// path is taken from where the process runs.
func scriptLabel(path string, pid int) string {
	if !filepath.IsAbs(path) {
		if cwd := procCwd(pid); cwd != "" {
			path = filepath.Join(cwd, path)
		}
	}
	label := sanitizeKey(filepath.Base(path))
	dir := filepath.Dir(path)
	for level := 0; level < 2; level++ {
		folder := filepath.Base(dir)
		if folder == "/" || folder == "." || folder == ".." {
			break
		}
		label = sanitizeKey(folder) + "/" + label
		if !commonFolders[strings.ToLower(folder)] {
			break
		}
		dir = filepath.Dir(dir)
	}
	return label
}

// procCwdHook is set by tests, like psInfoHook.
var procCwdHook func(pid int) string

// procCwd is the folder a process runs in, or "" when it cannot be told.
func procCwd(pid int) string {
	if procCwdHook != nil {
		return procCwdHook(pid)
	}
	out, _ := exec.Command("lsof", "-a", "-p", strconv.Itoa(pid), "-d", "cwd", "-Fn").Output()
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "n/") {
			return line[1:]
		}
	}
	return ""
}

func matchesAgent(name string, agents []string) bool {
	for _, a := range agents {
		if name == a {
			return true
		}
		// Substring match only for distinctive names ("claude" matches
		// "Claude Code Helper"); short generic ones need exact match.
		if len(a) >= 5 && strings.Contains(name, a) {
			return true
		}
	}
	return false
}

func sanitizeKey(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '-', r == '_', r == '.':
			return r
		}
		return '-'
	}, s)
}
