package harbor

import "testing"

func TestParseInvocation(t *testing.T) {
	cases := []struct {
		args    []string
		serial  string
		command string
		needs   bool
	}{
		{[]string{"devices"}, "", "devices", false},
		{[]string{"-s", "ABC", "shell", "ls"}, "ABC", "shell", true},
		{[]string{"-s", "ABC", "install", "app.apk"}, "ABC", "install", true},
		{[]string{"version"}, "", "version", false},
		{[]string{"kill-server"}, "", "kill-server", false},
		{[]string{"-H", "host", "-P", "5037", "-s", "X", "logcat"}, "X", "logcat", true},
		{[]string{"-d", "shell"}, "", "shell", true},
		{[]string{"connect", "192.168.1.5:5555"}, "", "connect", false},
		{[]string{}, "", "", false},
		{[]string{"-s", "ABC", "get-state"}, "ABC", "get-state", false},
		{[]string{"wait-for-device", "shell", "ls"}, "", "wait-for-device", true},
		{[]string{"push", "a", "/sdcard/"}, "", "push", true},
	}
	for _, c := range cases {
		inv := ParseInvocation(c.args)
		if inv.Serial != c.serial || inv.Command != c.command || inv.NeedsDevice() != c.needs {
			t.Errorf("ParseInvocation(%v) = {serial:%q command:%q needs:%v}, want {%q %q %v}",
				c.args, inv.Serial, inv.Command, inv.NeedsDevice(), c.serial, c.command, c.needs)
		}
	}
}

func TestParseInvocationFlags(t *testing.T) {
	inv := ParseInvocation([]string{"-d", "shell"})
	if !inv.UseUSB {
		t.Error("-d should set UseUSB")
	}
	inv = ParseInvocation([]string{"-e", "shell"})
	if !inv.UseEmulator {
		t.Error("-e should set UseEmulator")
	}
	inv = ParseInvocation([]string{"-t", "7", "shell"})
	if inv.TransportID != "7" {
		t.Error("-t should set TransportID")
	}
}

func TestMatchesAgent(t *testing.T) {
	agents := DefaultConfig().AgentProcs
	for name, want := range map[string]bool{
		"claude":             true,
		"claude code helper": true, // substring match for distinctive names
		"node":               true,
		"codex":              true,
		"zsh":                false,
		"bash":               false,
		"nodenv":             false, // "node" is exact-match only
		"terminal":           false,
	} {
		if got := matchesAgent(name, agents); got != want {
			t.Errorf("matchesAgent(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestSanitizeKey(t *testing.T) {
	if got := sanitizeKey("my session/1!"); got != "my-session-1-" {
		t.Errorf("sanitizeKey = %q", got)
	}
}

func TestReadOnlyExemptionSortAndSpaces(t *testing.T) {
	for _, cmd := range []string{"echo b|sort {-o,/sdcard/f}", "getprop | sort *", "wm size \f", "getprop a; \f"} {
		if isReadOnlyCommand(cmd, DefaultConfig().ExemptShell) {
			t.Errorf("%q is called read-only", cmd)
		}
	}
}

func TestReadOnlyExemptionChecksEveryPart(t *testing.T) {
	prefixes := DefaultConfig().ExemptShell
	for cmd, want := range map[string]bool{
		"getprop ro.product.model":                    true,
		"getprop a; getprop b":                        true,
		"getprop a;":                                  true,
		"dumpsys battery | grep level":                true,
		"dumpsys window 2>/dev/null | grep -E mFocus": true,
		"dumpsys power 2>&1 && uptime":                true,
		"":                                            false,
		"getprop a; input tap 1 2":                    false,
		"getprop a;input tap 1 2":                     false,
		"getprop a && input tap 1 2":                  false,
		"getprop a || input tap 1 2":                  false,
		"getprop a & input tap 1 2":                   false,
		"getprop a\ninput tap 1 2":                    false,
		"echo 'input tap 1 2' | sh":                   false,
		"echo $(input tap 1 2)":                       false,
		"echo `input tap 1 2`":                        false,
		"echo \"${ input tap 1 2; }\"":                false,
		"echo x > /sdcard/f":                          false,
		"echo x 2>/dev/nullx":                         false,
		"echo x 2>&1; input tap 1 2":                  false,
		"dumpsys window | grep -E 'a|b'":              true,
		"dumpsys window | grep 'a\\|b'":               true,
		"dumpsys window | grep a\\|b":                 true,
		"dumpsys window | grep \"a;b\"":               true,
		"getprop a 2> /dev/null":                      true,
		"getprop a >/dev/null 2>&1":                   true,
		"getprop a>/dev/null":                         true,
		"wm size 2>/dev/null":                         true,
		"wm size; wm density":                         true,
		"getprop a || true":                           true,
		"pm list packages | sort | head -5":           true,
		"echo \"it's\"; getprop a":                    true,
		"wm size 1080x1920":                           false,
		"wm density 300":                              false,
		"wm size reset":                               false,
		"echo=1 input tap 1 2":                        false,
		"uptime=5 input tap 1 2":                      false,
		"echo() (input tap 1 2); echo x":              false,
		"echo () (input tap 1 2); echo x":             false,
		"getprop() { input tap 1 2; }; getprop":       false,
		"getprop a # '\ninput tap 1 2 # '":            false,
		"getprop $'\\''; input tap 1 2; echo '":       false,
		"getprop 'a":                                  false,
		"getprop a\\\n; input tap 1 2":                false,
		"echo \"$(input tap 1 2)\"":                   false,
		"echo \"`input tap 1 2`\"":                    false,
		"echo x >/dev/null/../x":                      false,
		"echo x >> /sdcard/f":                         false,
		"echo x >/dev/null input; input tap 1 2":      false,
		"getprop | sort -o /sdcard/f":                 false,
		"getprop | sort -ro /sdcard/f":                false,
		"getprop | sort '-o' /sdcard/f":               false,
		"getpropx":                                    false,
		"getprop | sh":                                false,
		"(input tap 1 2)":                             false,
		"true=1 input tap 1 2":                        false,
		"grep=1 input tap 1 2":                        false,
		"echo '' '; input tap 1 2' ; input tap 1 2":   false,
	} {
		if got := isExemptService("shell:"+cmd, prefixes); got != want {
			t.Errorf("isExemptService(shell:%q) = %v, want %v", cmd, got, want)
		}
		inv := ParseInvocation([]string{"-s", "X", "shell", cmd})
		if got := inv.IsExemptReadOnly(prefixes); got != want {
			t.Errorf("IsExemptReadOnly(%q) = %v, want %v", cmd, got, want)
		}
	}
}
